#include "CaptureTargetScope.h"
#include "../../../shared/ApiMonitorCapture.h"

#include <algorithm>
#include <charconv>
#include <limits>
#include <map>
#include <new>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {

// 输入系统FILETIME，返回同一100ns UTC整数，不经浮点或本地时区。
std::uint64_t FileTimeValue(const FILETIME& value)
{
    return (static_cast<std::uint64_t>(value.dwHighDateTime) << 32) | value.dwLowDateTime;
}

// 只取本worker当前UTC；必须在存活检查之前调用，不能用检查之后的时间外推寿命。
std::uint64_t UtcNow()
{
    FILETIME value{}; // 当前墙钟的原始FILETIME。
    GetSystemTimePreciseAsFileTime(&value);
    return FileTimeValue(value);
}

// 本账复制句柄的唯一析构动作；从不终止或恢复目标。
struct HandleCloser {
    void operator()(void* handle) const
    {
        if (handle && handle != INVALID_HANDLE_VALUE)
        {
            CloseHandle(handle);
        }
    }
};
using PinnedHandle = std::unique_ptr<void, HandleCloser>; // 仅持query/sync副本。

// 输入JSON对象字段，严格读取本格式的十进制u64字符串；不接受浮点、符号或前导零。
bool ReadU64(const Evidence::JsonValue& object, std::string_view name, std::uint64_t& out)
{
    const auto* field = object.find(name); // 本次指定字段，不按其它类型自动转换。
    std::string text; // 原无损十进制整数表示。
    if (!field || field->type() != Evidence::JsonType::String || !field->tryGetString(text) || text.empty() ||
        (text.size() > 1 && text.front() == '0') ||
        std::any_of(text.begin(), text.end(), [](char digit) { return digit < '0' || digit > '9'; }))
    {
        return false;
    }
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), out); // 检测溢出与未消费尾字节。
    return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size();
}

// 输入JSON对象字段，严格读取本格式的u32数值身份，拒绝字符串或越界值。
bool ReadU32(const Evidence::JsonValue& object, std::string_view name, std::uint32_t& out)
{
    const auto* field = object.find(name); // PID/TID字段必须保持JSON UInt。
    std::uint64_t number = 0; // 先以无符号64位承接，再核对u32上界。
    if (!field || field->type() != Evidence::JsonType::UInt || !field->tryGetU64(number) ||
        number > (std::numeric_limits<std::uint32_t>::max)())
    {
        return false;
    }
    out = static_cast<std::uint32_t>(number);
    return true;
}

// 输入JSON对象字段和唯一允许的标签；只认本格式版本、角色和时钟，不解释其它协议。
bool HasText(const Evidence::JsonValue& object, std::string_view name, std::string_view expected)
{
    const auto* field = object.find(name); // 固定标签字段。
    std::string text; // 原标签文本，不执行任何内容。
    return field && field->type() == Evidence::JsonType::String && field->tryGetString(text) && text == expected;
}

// 输入原准入借来的句柄及所需查询权限，输出本账副本；失败返回空，不OpenPID/TID。
PinnedHandle CopyHandle(HANDLE borrowed, DWORD access)
{
    HANDLE copied = nullptr; // 只在DuplicateHandle成功后交给RAII负责。
    if (!borrowed || borrowed == INVALID_HANDLE_VALUE ||
        !DuplicateHandle(GetCurrentProcess(), borrowed, GetCurrentProcess(), &copied, access, FALSE, 0))
    {
        return {};
    }
    return PinnedHandle(copied);
}

// 输入单个窗口及完整时间桶，返回时间是否足够；不在此处决定进程/线程授权关系。
CaptureScopeDecision WindowTime(const CaptureScopeWindow& window, std::uint64_t first, std::uint64_t last)
{
    if (last < window.fromUtc || (window.closed && window.endUtc && first >= window.endUtc))
    {
        return CaptureScopeDecision::Filtered;
    }
    if (!window.fromUtc || !window.throughUtc || first < window.fromUtc ||
        last > window.throughUtc || (window.closed && (!window.endUtc || last >= window.endUtc)))
    {
        return CaptureScopeDecision::Unknown;
    }
    return CaptureScopeDecision::Accepted;
}

} // namespace

CaptureScopeDecision CaptureScopeSnapshot::Evaluate(std::uint32_t pid, std::uint64_t creation,
    std::uint32_t tid, std::uint64_t sourceUtc, std::uint32_t resolution100ns) const
{
    if (!pid || !sourceUtc || !resolution100ns)
    {
        return CaptureScopeDecision::Unknown;
    }
    const auto first = sourceUtc - sourceUtc % resolution100ns; // 来源时间桶的包含起点。
    const auto width = static_cast<std::uint64_t>(resolution100ns) - 1; // 桶内最后一个100ns偏移。
    if (first > (std::numeric_limits<std::uint64_t>::max)() - width)
    {
        return CaptureScopeDecision::Unknown;
    }
    const auto last = first + width; // 整桶必须覆盖，不能只按毫秒桶起点接受。
    // 排除是独立的否定范围：先处理全部排除，再取授权并集，不能被完整进程授权短路。
    for (const auto& window : windows)
    {
        if (!window.excluded || window.pid != pid || (creation && window.processCreation != creation) ||
            (tid && window.tid != tid)) continue;
        const auto time = WindowTime(window, first, last); // 没有TID只能确认范围未知，不能猜测线程归属。
        if (time != CaptureScopeDecision::Filtered)
            return tid && time == CaptureScopeDecision::Accepted ? CaptureScopeDecision::Filtered : CaptureScopeDecision::Unknown;
    }
    bool uncertain = false; // 有匹配身份但时间不足，或网络落在仅线程授权中。
    bool threadAccepted = false; // 先遍历完进程授权，保证Process窗口优先。
    bool hasScope = false; // 有可对应的身份范围时，确定越界仍可Filtered。
    for (const auto& window : windows)
    {
        if (window.excluded || window.pid != pid || (creation && window.processCreation != creation) ||
            (tid && window.tid && window.tid != tid))
        {
            continue;
        }
        hasScope = true;
        const auto time = WindowTime(window, first, last); // 仅用快照值核对授权与寿命交集。
        if (time == CaptureScopeDecision::Filtered)
        {
            continue;
        }
        if (!window.tid && time == CaptureScopeDecision::Accepted)
        {
            return CaptureScopeDecision::Accepted;
        }
        if (window.tid && tid && time == CaptureScopeDecision::Accepted)
        {
            threadAccepted = true;
        }
        else
        {
            uncertain = true;
        }
    }
    if (threadAccepted)
    {
        return CaptureScopeDecision::Accepted;
    }
    return uncertain || (!hasScope && identityFailures) ? CaptureScopeDecision::Unknown : CaptureScopeDecision::Filtered;
}

std::optional<CaptureScopeWindow> CaptureScopeSnapshot::AuthorizedThreadWindow(std::uint32_t pid,
    std::uint64_t creation, std::uint32_t tid, std::uint64_t sourceUtc, std::uint32_t resolution100ns) const
{
    // 失败计数没有逐身份归属，不能证明未发布的矛盾/排除与本TID无关。
    if (!pid || !creation || !tid || !sourceUtc || !resolution100ns || identityFailures ||
        Evaluate(pid, creation, tid, sourceUtc, resolution100ns) != CaptureScopeDecision::Accepted)
        return std::nullopt;
    const auto first = sourceUtc - sourceUtc % resolution100ns;
    const auto width = static_cast<std::uint64_t>(resolution100ns) - 1;
    if (first < creation || first > (std::numeric_limits<std::uint64_t>::max)() - width)
        return std::nullopt;
    const auto last = first + width;
    const CaptureScopeWindow* candidate = nullptr;
    for (const auto& window : windows)
    {
        // TID是系统范围编号；同TID其它进程/创建代次的可能重叠也必须排除。
        const bool sameTid = window.tid == tid;
        const bool reusedPid = window.pid == pid && window.processCreation != creation;
        if ((!sameTid && !reusedPid) || WindowTime(window, first, last) == CaptureScopeDecision::Filtered)
            continue;
        if (reusedPid || window.pid != pid || window.processCreation != creation || window.excluded ||
            !window.threadCreation || window.threadCreation < creation || window.threadCreation > first ||
            window.fromUtc < window.threadCreation || window.throughUtc < window.fromUtc ||
            (window.closed ? window.endUtc <= window.throughUtc : window.endUtc != 0) ||
            WindowTime(window, first, last) != CaptureScopeDecision::Accepted || candidate)
            return std::nullopt;
        candidate = &window;
    }
    return candidate ? std::optional<CaptureScopeWindow>(*candidate) : std::nullopt;
}

Evidence::JsonValue CaptureScopeSnapshot::Json() const
{
    using Value = Evidence::JsonValue; // 复用项目无损JSON值，不建立新协议或序列化器。
    Evidence::JsonArray rows; // 各段授权区间，数字身份保持十进制字符串。
    if (windows.size() > rows.max_size()) throw std::length_error("capture-scope-json-capacity");
    rows.reserve(windows.size());
    for (const auto& window : windows)
    {
        rows.push_back(Value::makeObject({
            {"pid", Value::makeUInt(window.pid)}, {"tid", Value::makeUInt(window.tid)},
            {"processCreation", Value::makeString(std::to_string(window.processCreation))},
            {"threadCreation", Value::makeString(std::to_string(window.threadCreation))},
            {"fromUtc", Value::makeString(std::to_string(window.fromUtc))},
            {"throughUtc", Value::makeString(std::to_string(window.throughUtc))},
            {"endUtc", Value::makeString(std::to_string(window.endUtc))},
            {"closed", Value::makeBool(window.closed)}, {"excluded", Value::makeBool(window.excluded)}
        }));
    }
    return Value::makeObject({
        {"kind", Value::makeString("capture-target-scope-v2")},
        {"role", Value::makeString("header-context")},
        {"clock", Value::makeString("filetime-utc-100ns")},
        {"revision", Value::makeString(std::to_string(revision))},
        {"identityFailures", Value::makeString(std::to_string(identityFailures))},
        {"windows", Value::makeArray(std::move(rows))}
    });
}

std::optional<CaptureScopeSnapshot> CaptureScopeSnapshot::Read(const Evidence::JsonValue& value)
try {
    const auto* object = value.asObject(); // 顶层必须恰为本版本六个字段。
    const auto* rowsValue = value.find("windows"); // 授权历史数组，不包含可调用的目标句柄。
    const auto* rows = rowsValue ? rowsValue->asArray() : nullptr;
    CaptureScopeSnapshot snapshot; // 只在全部字段通过后返回完整纯值。
    const bool version2 = HasText(value, "kind", "capture-target-scope-v2"); // v1无排除字段，保持旧档可读。
    if (!object || object->size() != 6 || !rows || rows->size() > snapshot.windows.max_size() ||
        (!version2 && !HasText(value, "kind", "capture-target-scope-v1")) || !HasText(value, "role", "header-context") ||
        !HasText(value, "clock", "filetime-utc-100ns") || !ReadU64(value, "revision", snapshot.revision) ||
        !ReadU64(value, "identityFailures", snapshot.identityFailures))
    {
        return std::nullopt;
    }
    snapshot.windows.reserve(rows->size());
    for (const auto& row : *rows)
    {
        const auto* fields = row.asObject(); // 单个窗口必须恰为约定八个字段。
        const auto* closedValue = row.find("closed"); // 关闭标记必须为JSON Bool。
        CaptureScopeWindow window; // 当前待核验的强身份和UTC区间。
        const auto* excluded = row.find("excluded"); // 新格式每个窗口明确其授权/排除角色。
        if (!fields || fields->size() != (version2 ? 9 : 8) || !closedValue || closedValue->type() != Evidence::JsonType::Bool ||
            (version2 && (!excluded || excluded->type() != Evidence::JsonType::Bool || !excluded->tryGetBool(window.excluded))) ||
            !closedValue->tryGetBool(window.closed) || !ReadU32(row, "pid", window.pid) ||
            !ReadU32(row, "tid", window.tid) || !ReadU64(row, "processCreation", window.processCreation) ||
            !ReadU64(row, "threadCreation", window.threadCreation) || !ReadU64(row, "fromUtc", window.fromUtc) ||
            !ReadU64(row, "throughUtc", window.throughUtc) || !ReadU64(row, "endUtc", window.endUtc))
        {
            return std::nullopt;
        }
        // Process没有线程身份；Thread必须双字段完整，授权不得早于任一对象创建。
        if (!window.pid || !window.processCreation || (window.excluded && !window.tid) || (window.tid == 0) != (window.threadCreation == 0) ||
            window.fromUtc < window.processCreation || window.fromUtc < window.threadCreation ||
            window.throughUtc < window.fromUtc ||
            (window.closed ? window.endUtc <= window.throughUtc : window.endUtc != 0))
        {
            return std::nullopt;
        }
        snapshot.windows.push_back(window);
    }
    return snapshot;
}
catch (const std::bad_alloc&) { return std::nullopt; } // 真实分配失败，不返回部分已读窗口。
catch (const std::length_error&) { return std::nullopt; } // 真实容器容量失败，不替换为条数门槛。

class CaptureTargetScope::Impl {
public:
    using Key = std::tuple<std::uint32_t, std::uint64_t, std::uint32_t, std::uint64_t>; // 双强身份定位scope。
    struct Entry {
        Key key; // 真实PID/创建代次/TID/创建代次。
        PinnedHandle process; // 原准入进程句柄的query/sync副本。
        PinnedHandle thread; // 可选线程query/sync副本，无终止或挂起权限。
        std::vector<CaptureScopeWindow> windows; // 此scope历次授权，不覆盖旧from。
        std::vector<CaptureScopeWindow> exclusions; // 同一强线程的排除历史，独立于授权者并集。
        std::uint64_t through = 0; // 最近确认对象存活到的UTC，或实际退出前一刻。
        std::uint64_t end = 0; // 进程/线程最早已知退出时刻。
        bool alive = false; // 最近一次刷新确认双方仍活着，供Authorize使用。
        bool refreshFailed = false; // 同一连续失败只累计一次诊断，恢复后允许再次计错。
        bool historyFailed = false; // 不可表示的时间矛盾只记错一次，不把矛盾区间发布为可信授权。
    };
    std::map<Key, std::unique_ptr<Entry>> entries; // 本worker持有的精确scope及原对象副本。
    std::uint64_t revision = 0; // 对外值版本，不按事件递增。
    std::uint64_t identityFailures = 0; // Pin失败及寿命读取失败累计，独立于来源丢失。
    bool resourceFailed = false; // 容量/分配/计数溢出使本账不再足以证明完整范围，不能继续发布正向资格。
    bool closed = false; // 全局关闭后禁止任何新授权，但仍刷新历史寿命。
    std::map<std::pair<std::uint32_t, std::uint64_t>, std::shared_ptr<ks::winapi_monitor::CaptureThreadScope>> agentScopes;
    bool agentScopesDirty = true; // 仅授权/排除改变时刷新发送范围，不随历史寿命水位重建配置。
    std::map<Key, bool> agentPreparations;

    // 对一次身份错误计数，供Pin失败或新一轮连续刷新失败调用。
    void Failure() noexcept
    {
        if (identityFailures != (std::numeric_limits<std::uint64_t>::max)()) ++identityFailures;
        else resourceFailed = true; // 饱和保留原计数，不能回绕成无身份失败。
        if (revision != (std::numeric_limits<std::uint64_t>::max)()) ++revision;
        else resourceFailed = true;
        if (resourceFailed) agentScopesDirty = true;
    }

    // 真实资源失败只记首个不可恢复缺口；原历史不删减，后续查询拒绝把缺失范围认作完整。
    void ResourceFailure() noexcept
    {
        if (resourceFailed) return;
        resourceFailed = true;
        agentScopesDirty = true;
        Failure();
    }

    // 仅在实际改动后提交修订；达到u64容量时保留最大值并让本次结果失败。
    bool Changed() noexcept
    {
        if (revision == (std::numeric_limits<std::uint64_t>::max)()) {
            ResourceFailure();
            return false;
        }
        ++revision;
        return !resourceFailed;
    }

    // 值快照不能携带部分成功；资源不足交原worker已有异常清退，保持现有JSON版本。
    void RequireCompleteHistory() const
    {
        if (resourceFailed) throw std::length_error("capture-scope-history-resource-failure");
    }

    // 原对象句柄持续持有，不会变成复用PID/TID的另一代次。创建时间只核首次，退出后只读一次寿命。
    bool Refresh(Entry& entry)
    {
        if (resourceFailed) { entry.alive = false; return false; }
        if (entry.end) return true; // 首次退出已收紧所有历史窗口；原对象不可能重新存活。
        const auto before = UtcNow(); // 必须先取时间，再检查对象存活，避免外推通过点。
        const auto processWait = WaitForSingleObject(entry.process.get(), 0); // 原进程当前等待结果。
        const auto threadWait = entry.thread ? WaitForSingleObject(entry.thread.get(), 0) : WAIT_TIMEOUT;
        const bool first = !entry.through;
        const auto processCreation = std::get<1>(entry.key), threadCreation = std::get<3>(entry.key);
        FILETIME created{}, exited{}, kernel{}, user{}; // 本次查询的进程原始时间。
        FILETIME threadCreated{}, threadExited{}, threadKernel{}, threadUser{}; // 可选线程原始时间。
        const bool valid = (processWait == WAIT_TIMEOUT || processWait == WAIT_OBJECT_0) &&
            (threadWait == WAIT_TIMEOUT || threadWait == WAIT_OBJECT_0) &&
            before >= processCreation && (!entry.thread || before >= threadCreation) &&
            ((!first && processWait == WAIT_TIMEOUT) ||
                (GetProcessTimes(entry.process.get(), &created, &exited, &kernel, &user) &&
                    FileTimeValue(created) == processCreation)) &&
            (!entry.thread || (!first && threadWait == WAIT_TIMEOUT) ||
                (GetThreadTimes(entry.thread.get(), &threadCreated, &threadExited, &threadKernel, &threadUser) &&
                    FileTimeValue(threadCreated) == threadCreation));
        if (!valid || (processWait == WAIT_OBJECT_0 && FileTimeValue(exited) < processCreation) ||
            (threadWait == WAIT_OBJECT_0 && FileTimeValue(threadExited) < threadCreation))
        {
            entry.alive = false;
            if (!entry.refreshFailed)
            {
                Failure();
            }
            entry.refreshFailed = true;
            return false;
        }
        entry.refreshFailed = false;
        entry.alive = processWait == WAIT_TIMEOUT && threadWait == WAIT_TIMEOUT;
        const auto processEnd = processWait == WAIT_OBJECT_0 ? FileTimeValue(exited) : 0; // 仅退出后采信退出时刻。
        const auto threadEnd = threadWait == WAIT_OBJECT_0 ? FileTimeValue(threadExited) : 0; // 同一已pin线程退出上界。
        const auto end = processEnd && threadEnd ? (std::min)(processEnd, threadEnd) : processEnd ? processEnd : threadEnd;
        if (end)
        {
            entry.end = end;
            entry.through = end - 1;
        }
        else
        {
            entry.through = (std::max)(entry.through, before);
        }
        // 授权上界与对象寿命分别保存；退出只会收紧旧区间，不把撤销后的时间重新加入授权。
        for (auto& window : entry.windows)
        {
            bool changed = false; // 只有对外窗口实际变化才推进版本。
            if (entry.end && (!window.closed || entry.end < window.endUtc))
            {
                window.closed = true;
                window.endUtc = entry.end;
                agentScopesDirty = true;
                changed = true;
            }
            const auto through = window.closed ? (std::min)(entry.through, window.endUtc - 1) : entry.through;
            if (window.throughUtc != through)
            {
                window.throughUtc = through;
                changed = true;
            }
            if (changed)
            {
                if (!Changed()) { entry.alive = false; return false; }
            }
        }
        for (auto& window : entry.exclusions)
        {
            // 排除同样只覆盖已核验对象寿命；线程退出后不影响复用该TID的新实例。
            bool changed = false; // 排除寿命变化同样推进快照修订，不能只更新授权版本。
            if (entry.end && (!window.closed || entry.end < window.endUtc))
            {
                window.closed = true;
                window.endUtc = entry.end;
                agentScopesDirty = true;
                changed = true;
            }
            const auto through = window.closed ? (std::min)(entry.through, window.endUtc - 1) : entry.through;
            if (window.throughUtc != through)
            {
                window.throughUtc = through;
                changed = true;
            }
            if (changed && !Changed()) { entry.alive = false; return false; }
        }
        return true;
    }

    // 输入同一scope条目和实际撤销UTC；关闭当前窗口，不删除已归档尾队列所需历史。
    void RevokeEntry(Entry& entry, std::uint64_t now)
    {
        const bool hadOpenWindow = !entry.windows.empty() && !entry.windows.back().closed; // 刷新前是否仍在授权。
        Refresh(entry);
        if (!hadOpenWindow)
        {
            return;
        }
        auto& window = entry.windows.back(); // 每个强scope最多一个当前授权窗口。
        const auto revokeEnd = (std::max)(now, window.fromUtc); // 不因墙钟回退产生反向授权。
        window.endUtc = window.closed ? (std::min)(window.endUtc, revokeEnd) : revokeEnd;
        window.closed = true;
        agentScopesDirty = true;
        window.throughUtc = (std::min)(entry.through, window.endUtc ? window.endUtc - 1 : 0);
        (void)Changed();
    }
};

CaptureTargetScope::CaptureTargetScope() : impl_(std::make_unique<Impl>()) {}
CaptureTargetScope::~CaptureTargetScope() = default;

std::shared_ptr<ks::winapi_monitor::CaptureThreadScope> CaptureTargetScope::AgentScope(std::uint32_t pid, std::uint64_t creation)
try {
    impl_->RequireCompleteHistory();
    const auto found = impl_->agentScopes.find({pid, creation}); // 已有通道不产生新分配或空槽。
    if (found != impl_->agentScopes.end()) return found->second;
    if (impl_->agentScopes.size() == impl_->agentScopes.max_size())
        throw std::length_error("capture-scope-agent-capacity");
    auto scope = std::make_shared<ks::winapi_monitor::CaptureThreadScope>(creation); // 成功构造后才登记。
    impl_->agentScopes.emplace(std::make_pair(pid, creation), scope);
    impl_->agentScopesDirty = true;
    return scope;
}
catch (const std::bad_alloc&) { impl_->ResourceFailure(); throw; }
catch (const std::length_error&) { impl_->ResourceFailure(); throw; }

void CaptureTargetScope::SyncAgentScopes()
try {
    if (!impl_->agentScopesDirty) return;
    for (const auto& [process, channel] : impl_->agentScopes) {
        ks::winapi_monitor::MonitorThreadScope value;
        value.processCreation = process.second;
        if (!impl_->closed && !impl_->resourceFailed) for (const auto& [key, entry] : impl_->entries) {
            if (std::get<0>(key) != process.first || std::get<1>(key) != process.second) continue;
            const auto tid = std::get<2>(key);
            const auto creation = std::get<3>(key);
            if ((!entry->windows.empty() && !entry->windows.back().closed) ||
                (entry->alive && impl_->agentPreparations.contains(key))) {
                if (!tid) value.wholeProcess = true;
                else value.included.emplace_back(tid, creation);
            }
            if (tid && !entry->exclusions.empty() && !entry->exclusions.back().closed)
                value.excluded.emplace_back(tid, creation);
        }
        if (value.wholeProcess) value.included.clear(); // 全进程并集不因冗余Thread授权产生无效修订/等待。
        channel->Set(std::move(value));
    }
    impl_->agentScopesDirty = false;
}
catch (const std::bad_alloc&) { impl_->ResourceFailure(); throw; } // 不能把不完整的配置当已发布成功。
catch (const std::length_error&) { impl_->ResourceFailure(); throw; }

bool CaptureTargetScope::PrepareAgentScope(std::uint32_t pid, std::uint64_t creation,
    std::uint32_t tid, std::uint64_t threadCreation)
try {
    const Impl::Key key{pid, creation, tid, threadCreation};
    const auto found = impl_->entries.find(key);
    if (impl_->closed || impl_->resourceFailed || found == impl_->entries.end() ||
        !impl_->Refresh(*found->second) || !found->second->alive)
        return false;
    if (!impl_->agentPreparations.contains(key) && impl_->agentPreparations.size() == impl_->agentPreparations.max_size()) {
        impl_->ResourceFailure();
        return false;
    }
    if (impl_->agentPreparations.try_emplace(key, true).second) impl_->agentScopesDirty = true;
    (void)AgentScope(pid, creation);
    SyncAgentScopes();
    return true;
}
catch (const std::bad_alloc&) { impl_->ResourceFailure(); return false; }
catch (const std::length_error&) { impl_->ResourceFailure(); return false; }

void CaptureTargetScope::RevokeAgentPreparation(std::uint32_t pid, std::uint64_t creation)
{
    if (impl_->agentPreparations.erase({pid, creation, 0, 0})) impl_->agentScopesDirty = true;
}

bool CaptureTargetScope::Pin(HANDLE process, HANDLE thread, std::uint32_t pid, std::uint64_t creation,
    std::uint32_t tid, std::uint64_t threadCreation)
try {
    if (impl_->resourceFailed) return false;
    if (impl_->closed || !pid || !creation || (tid && !threadCreation) || (!tid && threadCreation))
    {
        impl_->Failure();
        return false;
    }
    const Impl::Key key{pid, creation, tid, threadCreation}; // 按双强身份复用已pin对象，不重复复制。
    if (impl_->entries.contains(key))
    {
        return true;
    }
    if (impl_->entries.size() == impl_->entries.max_size())
    {
        impl_->ResourceFailure();
        return false;
    }
    auto entry = std::make_unique<Impl::Entry>(); // 失败只销毁本次复制句柄，不影响原准入对象。
    entry->key = key;
    entry->process = CopyHandle(process, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE);
    if (tid)
    {
        entry->thread = CopyHandle(thread, THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE);
    }
    if (!entry->process || GetProcessId(entry->process.get()) != pid ||
        (tid && (!entry->thread || GetThreadId(entry->thread.get()) != tid ||
            GetProcessIdOfThread(entry->thread.get()) != pid)))
    {
        impl_->Failure();
        return false;
    }
    // 创建代次由副本的原对象时间核验；Refresh失败已经记录一次identityFailures。
    if (!impl_->Refresh(*entry))
    {
        return false;
    }
    impl_->entries.emplace(key, std::move(entry));
    return impl_->Changed();
}
catch (const std::bad_alloc&) { impl_->ResourceFailure(); return false; }
catch (const std::length_error&) { impl_->ResourceFailure(); return false; }

bool CaptureTargetScope::Authorize(std::uint32_t pid, std::uint64_t creation,
    std::uint32_t tid, std::uint64_t threadCreation)
try {
    const auto found = impl_->entries.find({pid, creation, tid, threadCreation}); // 只能授权已pin强实例。
    if (impl_->closed || impl_->resourceFailed || found == impl_->entries.end())
    {
        return false;
    }
    auto& entry = *found->second; // 原worker私有身份账，不向ETW回调暴露句柄。
    const auto now = UtcNow(); // 首次授权起点，先取时刻再确认对象存活，不补采之前队列。
    if (!impl_->Refresh(entry) || !entry.alive || now < creation || (tid && now < threadCreation))
    {
        return false;
    }
    if (!entry.windows.empty() && !entry.windows.back().closed)
    {
        if (impl_->agentPreparations.erase(entry.key)) impl_->agentScopesDirty = true;
        return true;
    }
    if (entry.windows.size() == entry.windows.max_size())
    {
        impl_->ResourceFailure();
        return false;
    }
    entry.windows.push_back({pid, tid, creation, threadCreation, now, entry.through, 0, false});
    impl_->agentPreparations.erase(entry.key);
    impl_->agentScopesDirty = true;
    return impl_->Changed();
}
catch (const std::bad_alloc&) { impl_->ResourceFailure(); return false; }
catch (const std::length_error&) { impl_->ResourceFailure(); return false; }

void CaptureTargetScope::Revoke(std::uint32_t pid, std::uint64_t creation,
    std::uint32_t tid, std::uint64_t threadCreation)
{
    if (impl_->agentPreparations.erase({pid, creation, tid, threadCreation})) impl_->agentScopesDirty = true;
    const auto found = impl_->entries.find({pid, creation, tid, threadCreation}); // 只撤指定scope，不撤同PID其它授权。
    if (found != impl_->entries.end())
    {
        impl_->RevokeEntry(*found->second, UtcNow());
    }
}

void CaptureTargetScope::RevokeProcess(std::uint32_t pid, std::uint64_t creation)
{
    if (std::erase_if(impl_->agentPreparations, [&](const auto& item) {
        return std::get<0>(item.first) == pid && std::get<1>(item.first) == creation;
    })) impl_->agentScopesDirty = true;
    const auto now = UtcNow(); // 同一撤销动作共享时刻，线程区间与进程区间共同收口。
    for (auto& [key, entry] : impl_->entries)
    {
        if (std::get<0>(key) == pid && std::get<1>(key) == creation)
        {
            impl_->RevokeEntry(*entry, now);
        }
    }
}

bool CaptureTargetScope::SetThreadTracking(std::uint32_t pid, std::uint64_t creation,
    std::uint32_t tid, std::uint64_t threadCreation, bool tracking)
try {
    const auto found = impl_->entries.find({pid, creation, tid, threadCreation}); // 必须已经持有同一真实线程对象。
    if (impl_->closed || impl_->resourceFailed || !tid || !threadCreation || found == impl_->entries.end()) return false;
    auto& entry = *found->second; // 只操作该线程的排除历史，不修改任何授权者。
    const auto now = UtcNow(); // 生效边界从本次worker应用开始，不追溯补采。
    if (!impl_->Refresh(entry) || !entry.alive || now < creation || now < threadCreation) return false;
    const bool excluded = !entry.exclusions.empty() && !entry.exclusions.back().closed;
    if (tracking && excluded)
    {
        auto& window = entry.exclusions.back(); // 恢复关闭排除区间，旧间隙永久保留。
        window.endUtc = (std::max)(now, window.fromUtc);
        window.closed = true;
        window.throughUtc = (std::min)(entry.through, window.endUtc - 1);
        impl_->agentScopesDirty = true;
        return impl_->Changed();
    }
    else if (!tracking && !excluded)
    {
        if (entry.exclusions.size() == entry.exclusions.max_size())
        {
            impl_->ResourceFailure();
            return false;
        }
        entry.exclusions.push_back({pid, tid, creation, threadCreation, now, entry.through, 0, false, true});
        impl_->agentScopesDirty = true;
        return impl_->Changed();
    }
    return true;
}
catch (const std::bad_alloc&) { impl_->ResourceFailure(); return false; }
catch (const std::length_error&) { impl_->ResourceFailure(); return false; }

bool CaptureTargetScope::ThreadTrackingAllowed(std::uint32_t pid, std::uint64_t creation,
    std::uint32_t tid, std::uint64_t threadCreation) const
{
    if (impl_->resourceFailed) return false;
    for (const auto& [key, entry] : impl_->entries)
    {
        if (std::get<0>(key) != pid || std::get<1>(key) != creation || entry->exclusions.empty() ||
            entry->exclusions.back().closed) continue;
        // 旧协议没有来源线程身份时不能绕过已生效的线程排除。
        if (!tid || (std::get<2>(key) == tid && (!threadCreation || std::get<3>(key) == threadCreation))) return false;
    }
    return true;
}

bool CaptureTargetScope::ThreadAuthorized(std::uint32_t pid, std::uint64_t creation,
    std::uint32_t tid, std::uint64_t threadCreation)
{
    if (impl_->closed || impl_->resourceFailed || !pid || !creation || !tid || !threadCreation) return false;
    for (auto& [key, entry] : impl_->entries)
    {
        if (std::get<0>(key) != pid || std::get<1>(key) != creation ||
            (std::get<2>(key) && (std::get<2>(key) != tid || std::get<3>(key) != threadCreation)) ||
            entry->windows.empty() || entry->windows.back().closed) continue;
        if (impl_->Refresh(*entry) && entry->alive && !entry->windows.back().closed) return true;
    }
    return false;
}

CaptureScopeDecision CaptureTargetScope::ThreadWasAuthorized(std::uint32_t pid, std::uint64_t processCreation,
    std::uint32_t tid, std::uint64_t threadCreation, std::uint64_t originalUtc)
{
    if (impl_->resourceFailed || !pid || !processCreation || !tid || !threadCreation || !originalUtc ||
        threadCreation < processCreation || originalUtc < threadCreation)
        return CaptureScopeDecision::Unknown;

    const auto threadFound = impl_->entries.find({pid, processCreation, tid, threadCreation}); // 不能用裸TID或另一代线程替代。
    const auto processFound = impl_->entries.find({pid, processCreation, 0, 0}); // 同代全进程授权覆盖所有真实线程。
    auto* threadEntry = threadFound == impl_->entries.end() ? nullptr : threadFound->second.get(); // 原Pin线程及其全部历史。
    auto* processEntry = processFound == impl_->entries.end() ? nullptr : processFound->second.get(); // 原Pin进程及其全部历史。
    if (!threadEntry && !processEntry) return CaptureScopeDecision::Unknown;

    if (threadEntry) {
        // 只在旧水位不够时查询原句柄；已退出对象仍能证明退出之前的注册，不要求当前alive。
        if (!threadEntry->end && originalUtc > threadEntry->through && !impl_->Refresh(*threadEntry))
            return CaptureScopeDecision::Unknown;
        if (impl_->resourceFailed || threadEntry->historyFailed) return CaptureScopeDecision::Unknown;
        if (threadEntry->end && originalUtc >= threadEntry->end) return CaptureScopeDecision::Filtered;
        if (originalUtc > threadEntry->through) return CaptureScopeDecision::Unknown;
        for (const auto& window : threadEntry->exclusions) {
            // 仅该强线程注册时的排除生效；当前entry线程的停止/排除由原调用方另外核验。
            if (window.closed && window.endUtc == window.fromUtc) continue; // 明确零时长排除没有时间成员。
            if (window.throughUtc < window.fromUtc || (window.closed && window.endUtc <= window.throughUtc))
                return CaptureScopeDecision::Unknown;
            const auto time = WindowTime(window, originalUtc, originalUtc); // 注册时刻采用原100ns UTC，不替换为当前时刻。
            if (time == CaptureScopeDecision::Accepted) return CaptureScopeDecision::Filtered;
            if (time == CaptureScopeDecision::Unknown) return CaptureScopeDecision::Unknown;
        }
    }

    const auto authorizedAt = [&](Impl::Entry* entry) { // 只遍历这两个已定位条目的原窗口，不复制或扫描全账。
        if (!entry || entry->windows.empty()) return CaptureScopeDecision::Filtered;
        if (entry->historyFailed) return CaptureScopeDecision::Unknown;
        if (!entry->end && originalUtc > entry->through && !impl_->Refresh(*entry))
            return CaptureScopeDecision::Unknown;
        if (impl_->resourceFailed) return CaptureScopeDecision::Unknown;
        bool uncertain = false; // 时间水位不足与明确越界分别保留。
        for (const auto& window : entry->windows) {
            if (window.closed && window.endUtc == window.fromUtc) continue; // 同一时刻授权/撤销不构造虚假区间。
            if (window.throughUtc < window.fromUtc || (window.closed && window.endUtc <= window.throughUtc)) {
                uncertain = true;
                continue;
            }
            const auto time = WindowTime(window, originalUtc, originalUtc); // 包含from/through，排除end。
            if (time == CaptureScopeDecision::Accepted) return time;
            if (time == CaptureScopeDecision::Unknown) uncertain = true;
        }
        return uncertain ? CaptureScopeDecision::Unknown : CaptureScopeDecision::Filtered;
    };
    const auto processDecision = authorizedAt(processEntry); // 全进程历史与精确线程历史取正向授权并集。
    if (impl_->resourceFailed) return CaptureScopeDecision::Unknown;
    if (processDecision == CaptureScopeDecision::Accepted) return processDecision;
    const auto threadDecision = authorizedAt(threadEntry); // 不借用同号其它创建代次的历史。
    if (impl_->resourceFailed) return CaptureScopeDecision::Unknown;
    if (threadDecision == CaptureScopeDecision::Accepted) return threadDecision;
    return processDecision == CaptureScopeDecision::Unknown || threadDecision == CaptureScopeDecision::Unknown ?
        CaptureScopeDecision::Unknown : CaptureScopeDecision::Filtered;
}

bool CaptureTargetScope::ThreadHandoffAllowed(std::uint32_t pid, std::uint64_t creation,
    std::uint32_t tid, std::uint64_t threadCreation, std::uint64_t requestedUtc) const
{
    if (impl_->closed || impl_->resourceFailed) return false;
    for (const auto& [key, entry] : impl_->entries)
    {
        if (std::get<0>(key) != pid || std::get<1>(key) != creation || entry->exclusions.empty() ||
            (tid && (std::get<2>(key) != tid || (threadCreation && std::get<3>(key) != threadCreation)))) continue;
        const auto& last = entry->exclusions.back(); // 旧队列不能因当前范围重开而重新获得准入。
        if (!last.closed || !requestedUtc || requestedUtc < last.endUtc) return false;
    }
    return true;
}

void CaptureTargetScope::Close()
{
    if (impl_->closed)
    {
        return;
    }
    impl_->closed = true;
    impl_->agentScopesDirty = true;
    (void)impl_->Changed();
    const auto now = UtcNow(); // 全局停止授权的唯一时刻，保留pin供后续尾队列刷新寿命。
    for (auto& [key, entry] : impl_->entries)
    {
        impl_->RevokeEntry(*entry, now);
    }
}

CaptureScopeDecision CaptureTargetScope::EvaluatePacket(std::uint32_t pid, std::uint64_t creation,
    std::uint32_t tid, std::uint64_t sourceUtc)
{
    if (impl_->resourceFailed || !pid || !creation || !sourceUtc) return CaptureScopeDecision::Unknown;
    auto exclusion = impl_->entries.lower_bound({pid, creation, 0, 0}); // 先核对精确进程内的排除，再计算授权并集。
    for (; exclusion != impl_->entries.end(); ++exclusion)
    {
        auto& entry = *exclusion->second;
        if (std::get<0>(entry.key) != pid || std::get<1>(entry.key) != creation) break;
        if (entry.exclusions.empty() || (tid && std::get<2>(entry.key) != tid)) continue;
        if (!entry.end && sourceUtc > entry.through) impl_->Refresh(entry);
        if (impl_->resourceFailed) return CaptureScopeDecision::Unknown;
        for (const auto& window : entry.exclusions)
        {
            const auto time = WindowTime(window, sourceUtc, sourceUtc);
            if (time != CaptureScopeDecision::Filtered)
                return tid && time == CaptureScopeDecision::Accepted ? CaptureScopeDecision::Filtered : CaptureScopeDecision::Unknown;
        }
    }
    bool uncertain = false;
    bool hasScope = false;
    // 同PID不同创建代次的授权不能互用；进程窗口优先，线程窗口按真实TID取并集。
    auto current = impl_->entries.lower_bound({pid, creation, 0, 0});
    for (; current != impl_->entries.end(); ++current)
    {
        auto& entry = *current->second;
        if (std::get<0>(entry.key) != pid || std::get<1>(entry.key) != creation) break;
        const auto scopeTid = std::get<2>(entry.key);
        if ((tid && scopeTid && scopeTid != tid) || entry.windows.empty()) continue;
        hasScope = true;
        if (!entry.end && sourceUtc > entry.through &&
            std::any_of(entry.windows.begin(), entry.windows.end(), [&](const auto& window) {
                return sourceUtc >= window.fromUtc && (!window.closed || sourceUtc < window.endUtc);
            }))
        {
            // 一批已经排队的包共用已确认水位。退出后仍借原句柄核验真实退出上界。
            impl_->Refresh(entry);
        }
        if (impl_->resourceFailed) return CaptureScopeDecision::Unknown;
        for (const auto& window : entry.windows)
        {
            const auto time = WindowTime(window, sourceUtc, sourceUtc);
            if (time == CaptureScopeDecision::Filtered) continue;
            if (time == CaptureScopeDecision::Accepted && (!scopeTid || tid))
                return CaptureScopeDecision::Accepted;
            uncertain = true;
        }
    }
    return uncertain || (!hasScope && impl_->identityFailures) ?
        CaptureScopeDecision::Unknown : CaptureScopeDecision::Filtered;
}

CaptureScopeSnapshot CaptureTargetScope::Snapshot()
try {
    impl_->RequireCompleteHistory();
    CaptureScopeSnapshot snapshot; // 返回的完全独立纯值，消费者不再访问本账或句柄。
    for (auto& [key, entry] : impl_->entries)
    {
        impl_->Refresh(*entry);
        for (const auto& window : entry->windows)
        {
            // 极短空区间或墙钟矛盾不能伪造through；账内保留原值，只发布可重验窗口。
            if (window.throughUtc < window.fromUtc || (window.closed && window.endUtc <= window.throughUtc))
            {
                if (!entry->historyFailed)
                {
                    impl_->Failure();
                    entry->historyFailed = true;
                }
                continue;
            }
            if (snapshot.windows.size() == snapshot.windows.max_size())
                throw std::length_error("capture-scope-snapshot-capacity");
            snapshot.windows.push_back(window);
        }
        for (const auto& window : entry->exclusions)
        {
            // 排除边界也进入原header-context；零时长不产生不存在的观测区间。
            if (window.throughUtc >= window.fromUtc && (!window.closed || window.endUtc > window.throughUtc))
            {
                if (snapshot.windows.size() == snapshot.windows.max_size())
                    throw std::length_error("capture-scope-snapshot-capacity");
                snapshot.windows.push_back(window);
            }
            else if (!window.closed || window.endUtc != window.fromUtc)
            {
                if (!entry->historyFailed)
                {
                    impl_->Failure(); // 不可表示的排除不能静默消失并被上层认作完整进程授权。
                    entry->historyFailed = true;
                }
            }
        }
    }
    impl_->RequireCompleteHistory(); // 刷新/计错期间的修订溢出也不能返回部分成功。
    snapshot.revision = impl_->revision;
    snapshot.identityFailures = impl_->identityFailures;
    return snapshot;
}
catch (const std::bad_alloc&) { impl_->ResourceFailure(); throw; }
catch (const std::length_error&) { impl_->ResourceFailure(); throw; }

} // namespace Ksword::BehaviorAnalysis
