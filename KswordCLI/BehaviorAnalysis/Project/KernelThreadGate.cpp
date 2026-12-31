#include "KernelThreadGate.h"

#include <algorithm>
#include <cstring>

namespace Ksword::BehaviorAnalysis {
namespace {
using V = Evidence::JsonValue;

// 仅显示有符号原生状态的原始32位值，不把PENDING当最终成功。
V Status(long value)
{
    return V::makeUInt(static_cast<unsigned long>(value));
}
}

KernelThreadGate::KernelThreadGate(std::uint32_t rootPid, std::uint64_t rootCreation, bool wholeProcess,
    Admission admission, SourceAllowed sourceAllowed)
    : admission_(std::move(admission)), sourceAllowed_(std::move(sourceAllowed)), wholeProcess_(wholeProcess)
{
    identity_.version = KSWORD_ARK_THREAD_GATE_VERSION;
    identity_.size = static_cast<unsigned long>(sizeof(identity_));
    identity_.rootPid = rootPid;
    identity_.rootCreation = rootCreation;
}

// 输入操作及原事实，输出真实driver响应；不自动重开、重试或按当前PID补身份。
bool KernelThreadGate::Call(unsigned long operation, unsigned long reason,
    const KSWORD_ARK_THREAD_NOTIFY_FACT* fact, KSWORD_ARK_THREAD_GATE_RESPONSE& output)
{
    if (!device_ || !device_->isValid()) return false;
    auto request = identity_; // 当前会话固定身份的本地请求。
    request.operation = operation;
    request.reason = reason;
    if (fact)
    {
        request.targetPid = fact->targetPid;
        request.targetTid = fact->targetTid;
        request.targetProcessCreation = fact->targetProcessCreation;
        request.targetThreadCreation = fact->targetThreadCreation;
    }
    const auto io = client_.controlThreadGate(*device_, request, output);
    if (!io.ok)
    {
        if (!error_) error_ = io.win32Error ? io.win32Error : ERROR_GEN_FAILURE;
        if (active_) incomplete_ = true;
        return false;
    }
    status_ = output.status;
    if (active_)
    {
        misses_ = (std::max)(misses_, output.capacityMisses);
        if (misses_) incomplete_ = true;
    }
    return true;
}

// 原source baseline已取得真实epoch后运行，不能把之前已发生的线程追认为持有。
void KernelThreadGate::Start(ksword::ark::DriverHandle& device, const unsigned char* epoch)
{
    if (started_) return;
    started_ = true;
    device_ = &device;
    if (!wholeProcess_ || !identity_.rootPid || !identity_.rootCreation || !sourceAllowed_ ||
        !sourceAllowed_(identity_.rootPid, identity_.rootCreation, 0, 0)) return;
    std::memcpy(identity_.captureEpoch, epoch, sizeof(identity_.captureEpoch));
    KSWORD_ARK_THREAD_GATE_RESPONSE response{}; // 先验证原driver支持能力，不因老驱动破坏只读事实。
    if (!Call(KSWORD_ARK_THREAD_GATE_QUERY, 0, nullptr, response) || response.status || !response.supported) return;
    supported_ = true;
    if (!Call(KSWORD_ARK_THREAD_GATE_OPEN, 0, nullptr, response) || response.status || !response.active || !response.session)
    {
        incomplete_ = true;
        return;
    }
    identity_.session = response.session; // 只使用内核实际生成的会话号。
    active_ = rootAllowed_ = true;
}

// 只在原来源strict写入前核同目标记录；不将gate记录替代原环发现或归档。
void KernelThreadGate::Track(const KSWORD_ARK_THREAD_NOTIFY_FACT& fact)
{
    if (!active_ || closed_) return;
    if (entries_.size() >= KSWORD_ARK_THREAD_GATE_CAPACITY)
    {
        incomplete_ = true;
        return;
    }
    KSWORD_ARK_THREAD_GATE_RESPONSE response{}; // 原文件及四强身份定位唯一记录。
    if (!Call(KSWORD_ARK_THREAD_GATE_READ, 0, &fact, response) || response.status || !response.record.state)
    {
        incomplete_ = true; // 原driver未预约此事实，不能后补屏障。
        return;
    }
    auto original = response.record.fact; // gate预约发生在原环分配sequence之前。
    original.sequence = fact.sequence; // 仅比较其余原96字节事实；不把此副本写回产品原档。
    if (std::memcmp(&original, &fact, sizeof(fact)) != 0)
    {
        incomplete_ = true;
        if (!error_) error_ = ERROR_INVALID_DATA;
        return;
    }
    entries_.push_back({fact, response.record}); // 原环seq保留在entry.fact中。
}

// 输入当前来源资格，只查询原ExplicitTargets已产生的结果；本函数绝不代做业务或Continue。
bool KernelThreadGate::Poll(const KernelThreadSource::Eligibility& eligible)
{
    if (!active_ || closed_) return false;
    bool changed = false; // 无状态变化不反复归档相同控制快照。
    KSWORD_ARK_THREAD_GATE_RESPONSE response{}; // 每次操作都完整验证wire。
    const bool rootAllowed = sourceAllowed_ && sourceAllowed_(identity_.rootPid, identity_.rootCreation, 0, 0);
    if (rootAllowed != rootAllowed_)
    {
        if (Call(KSWORD_ARK_THREAD_GATE_SCOPE, rootAllowed ? KSWORD_ARK_THREAD_GATE_ADMITTED :
            KSWORD_ARK_THREAD_GATE_CANCELLED, nullptr, response) && response.status == 0)
            rootAllowed_ = rootAllowed;
        else incomplete_ = true;
        changed = true;
    }
    for (auto& entry : entries_)
    {
        const auto before = entry.record; // 同次只比较真实响应，不推断内核操作成功。
        if (!entry.terminal)
        {
            const auto admitted = admission_ ? admission_(entry.fact) : ERROR_NOT_SUPPORTED;
            const bool cancelled = !eligible || !eligible(entry.fact) ||
                (admitted != ERROR_SUCCESS && admitted != ERROR_IO_PENDING);
            const auto operation = cancelled || admitted == ERROR_SUCCESS ?
                KSWORD_ARK_THREAD_GATE_RELEASE : KSWORD_ARK_THREAD_GATE_READ;
            if (!Call(operation, operation == KSWORD_ARK_THREAD_GATE_RELEASE ?
                (cancelled ? KSWORD_ARK_THREAD_GATE_CANCELLED : KSWORD_ARK_THREAD_GATE_ADMITTED) : 0,
                &entry.fact, response) || response.status < 0)
            {
                incomplete_ = true;
                continue; // 不重试OPEN，后续固定期限/文件Cleanup承担归还。
            }
            entry.record = response.record;
            entry.terminal = entry.record.state == KSWORD_ARK_THREAD_GATE_RELEASED ||
                entry.record.state == KSWORD_ARK_THREAD_GATE_BYPASSED;
            if (entry.terminal)
            {
                entry.sourceAllowed = entry.record.state == KSWORD_ARK_THREAD_GATE_RELEASED &&
                    entry.record.reason == KSWORD_ARK_THREAD_GATE_ADMITTED && !entry.record.acquireStatus &&
                    !entry.record.releaseStatus && entry.record.releasePreviousCount;
                if (!entry.sourceAllowed) incomplete_ = true;
            }
        }
        if (entry.terminal && entry.record.reason == KSWORD_ARK_THREAD_GATE_ADMITTED)
        {
            const bool allowed = sourceAllowed_ && sourceAllowed_(entry.fact.targetPid, entry.fact.targetProcessCreation,
                entry.fact.targetTid, entry.fact.targetThreadCreation);
            if (allowed != entry.sourceAllowed)
            {
                if (Call(KSWORD_ARK_THREAD_GATE_SCOPE, allowed ? KSWORD_ARK_THREAD_GATE_ADMITTED :
                    KSWORD_ARK_THREAD_GATE_CANCELLED, &entry.fact, response) && response.status == 0)
                    entry.sourceAllowed = allowed;
                else incomplete_ = true;
                changed = true;
            }
        }
        changed = changed || std::memcmp(&before, &entry.record, sizeof(before)) != 0;
    }
    return changed;
}

// 显式Close先STOP再读各原记录；异常也不妨碍source随后关闭设备文件。
void KernelThreadGate::Close() noexcept
{
    if (closed_) return;
    closed_ = true;
    try
    {
        if (!active_) return;
        KSWORD_ARK_THREAD_GATE_RESPONSE response{};
        if (!Call(KSWORD_ARK_THREAD_GATE_STOP, 0, nullptr, response) || response.status) incomplete_ = true;
        for (auto& entry : entries_)
        {
            if (Call(KSWORD_ARK_THREAD_GATE_READ, 0, &entry.fact, response) && !response.status)
            {
                entry.record = response.record;
                if (entry.record.state == KSWORD_ARK_THREAD_GATE_HELD || entry.record.state == KSWORD_ARK_THREAD_GATE_CREATED)
                    incomplete_ = true;
            }
            else incomplete_ = true;
            entry.sourceAllowed = false;
        }
        active_ = rootAllowed_ = false;
    }
    catch (...) { incomplete_ = true; }
}

bool KernelThreadGate::Incomplete() const { return incomplete_; }

// 与原source状态同段保存原生操作实值；preExecutionBarrier继续false直到现场即时业务有证据。
Evidence::JsonValue KernelThreadGate::Describe() const
{
    Evidence::JsonArray rows; // 只投影实际已匹配的原通知，不从候选图逆造控制。
    for (const auto& entry : entries_)
    {
        const auto& r = entry.record;
        rows.push_back(V::makeObject({{"sequence", V::makeString(std::to_string(entry.fact.sequence))},
            {"pid", V::makeUInt(entry.fact.targetPid)}, {"tid", V::makeUInt(entry.fact.targetTid)},
            {"processCreation", V::makeString(std::to_string(entry.fact.targetProcessCreation))},
            {"threadCreation", V::makeString(std::to_string(entry.fact.targetThreadCreation))},
            {"state", V::makeUInt(r.state)}, {"reason", V::makeUInt(r.reason)},
            {"acquireStatus", Status(r.acquireStatus)}, {"releaseStatus", Status(r.releaseStatus)},
            {"acquirePreviousCount", V::makeUInt(r.acquirePreviousCount)},
            {"releasePreviousCount", V::makeUInt(r.releasePreviousCount)},
            {"enteredQpc", V::makeString(std::to_string(r.enteredQpc))},
            {"acquiredQpc", V::makeString(std::to_string(r.acquiredQpc))},
            {"releasedQpc", V::makeString(std::to_string(r.releasedQpc))},
            {"sourceAllowed", V::makeBool(entry.sourceAllowed)}}));
    }
    return V::makeObject({{"started", V::makeBool(started_)}, {"supported", V::makeBool(supported_)},
        {"active", V::makeBool(active_)}, {"closed", V::makeBool(closed_)}, {"rootAllowed", V::makeBool(rootAllowed_)},
        {"session", V::makeString(std::to_string(identity_.session))}, {"holdMilliseconds", V::makeUInt(3000)},
        {"error", V::makeUInt(error_)}, {"status", Status(status_)}, {"capacityMisses", V::makeUInt(misses_)},
        {"incomplete", V::makeBool(incomplete_)}, {"records", V::makeArray(std::move(rows))}});
}

} // namespace Ksword::BehaviorAnalysis
