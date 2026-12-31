#include "ApiMonitorLightSession.h"
#include "../../Ui/BackgroundWork.h"
#include "../../../shared/ApiMonitorInjection.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"

#include <deque>
#include <algorithm>
#include <map>
#include <stdexcept>
#include <thread>

namespace Ksword::Features::Monitor {
namespace {

namespace Api = ks::winapi_monitor;
constexpr std::size_t kRetainedRows = 5000; // 和CLI默认窗口一致，淘汰数独立显示。

// 原采集期间保留冻结进程对象；作用域结束关闭句柄，不终止或更改目标。
struct ProcessHandle {
    HANDLE value = nullptr; // 本次后台开始时打开的真实进程对象。
    ~ProcessHandle() {
        if (value) ::CloseHandle(value);
    }
};

// 原包字段格式化入口；输入固定协议，输出后台拥有型表行，不查询现场。
Ui::VirtualListRow EventRow(const Api::ApiMonitorEventPacket& packet, std::uint64_t sequence) {
    Ui::VirtualListRow row; // 单包投影，不从文本猜返回值或进程名。
    row.stableKey = std::to_wstring(packet.pid) + L"/" + std::to_wstring(packet.sessionIdentity) + L"/" + std::to_wstring(sequence);
    row.cells = {std::to_wstring(packet.timestamp100ns), std::to_wstring(packet.pid), std::to_wstring(packet.tid),
        Api::CliEventFilter::field(packet.moduleName), Api::CliEventFilter::field(packet.apiName),
        std::to_wstring(packet.resultCode), Api::CliEventFilter::field(packet.detailText)};
    return row;
}
}

// 串行采集worker拥有所有原包和覆盖接收器；UI仅请求投影、停止和读取不可变结果。
struct LightApiMonitorSession::Shared {
    std::atomic_bool cancel{false}; // 原采集器的唯一取消令牌。
    std::atomic_bool active{true}; // 捕获及清退全部返回后才归零。
    std::atomic_bool projecting{false}; // 终态投影只保留一个在途worker。
    std::atomic<std::shared_ptr<const LightApiMonitorProjection>> published; // UI无锁读取已完成快照。
    std::shared_ptr<const LightApiMonitorProjection> previous; // 新来源未交回数据时保留上一轮及其来源。
    bool sourceObserved = false; // 真实原包或已启动回执到达后才替换上一轮结果。
    std::mutex requestMutex; // 只保护查询词和清空意图，不在锁内构造大表。
    std::wstring query; // 最近一次用户文字查询。
    bool requested = true, clear = false; // 查看请求合并，不停止采样。
    std::deque<Api::ApiMonitorEventPacket> retained; // 仅worker访问的有界事件窗口。
    std::deque<std::uint64_t> sequences; // 每个保留包的原接收序号，不因拒收或清空重编号。
    std::map<std::pair<DWORD, std::uint64_t>, Api::CoverageSnapshotReceiver> receivers; // 每个真实管道的原覆盖接收器。
    std::shared_ptr<LightApiFilterStore> filters = ApiMonitorLightFilters(); // 与独立筛选配置共用。
    std::uint64_t received = 0, prefiltered = 0, evicted = 0, generation = 0; // 原接收/拒收/窗口淘汰分开。
    ULONGLONG lastPublication = 0; // 限制后台构造频率，非业务时钟。
    DWORD pid = 0; // 本次Start冻结的目标PID。
    std::uint64_t creation = 0; // 原进程实例创建时间，不从当前PID列表反查。
    std::uint64_t coverageReceived = 0; // 覆盖包更新也需要刷新，不能依赖业务包数量。
    std::uint64_t shownRevision = 0, shownReceived = 0, shownCoverage = 0; // 无变化不重复构造列表。

    // 原onVerifiedPacket同步调用，覆盖先由共享接收器校验，业务包再经过原前置规则。
    void Packet(const Api::ApiMonitorEventPacket& packet) {
        sourceObserved = true;
        if (Api::isCoverageEvent(packet.eventKind)) {
            const auto key = std::pair{packet.pid, packet.sessionIdentity}; // 已由采集器核验的管道身份。
            auto [iterator, inserted] = receivers.try_emplace(key, packet.pid, packet.sessionIdentity);
            (void)inserted;
            iterator->second.consume(packet);
            ++coverageReceived;
            return;
        }
        if (packet.category == static_cast<std::uint32_t>(Api::EventCategory::Internal)) return; // Agent控制事实只进终态诊断，不计作业务事件。
        ++received;
        const auto snapshot = filters->Read(); // 前置在保留前读同一份原生规则。
        if (snapshot->rules.pre.excludes(packet)) { ++prefiltered; return; }
        if (retained.size() == kRetainedRows) {
            retained.pop_front();
            sequences.pop_front();
            ++evicted;
        }
        retained.push_back(packet);
        sequences.push_back(received);
    }

    // 在原worker内生成完整有界投影；force用于终态，空批次仍可更新规则和清空。
    void Project(bool force = false, const Api::CaptureResult* final = nullptr) {
        if (!force && ::GetTickCount64() - lastPublication < 250) return;
        const auto snapshot = filters->Read(); // 后置规则只控制visible，不丢原包。
        std::wstring keyword; // 请求时冻结的显示筛选词。
        {
            std::lock_guard lock(requestMutex);
            if (!force && !requested && shownRevision == snapshot->revision && shownReceived == received && shownCoverage == coverageReceived) return;
            if (clear) {
                retained.clear();
                sequences.clear();
                if (!sourceObserved && previous) {
                    auto emptied = std::make_shared<LightApiMonitorProjection>(*previous); // 失败后的旧窗口也能明确清空，不影响覆盖事实。
                    emptied->packets.clear();
                    emptied->events = std::make_shared<const std::vector<Ui::VirtualListRow>>();
                    emptied->visible.clear();
                    previous = std::move(emptied);
                }
                clear = false;
            }
            keyword = query;
            requested = false;
        }
        auto next = std::make_shared<LightApiMonitorProjection>(); // 同版本事件和显示索引一起发布。
        auto rows = std::make_shared<std::vector<Ui::VirtualListRow>>();
        next->packets.assign(retained.begin(), retained.end());
        rows->reserve(next->packets.size());
        for (std::size_t index = 0; index < next->packets.size(); ++index)
            rows->push_back(EventRow(next->packets[index], sequences[index]));
        next->visible = Ui::VirtualListView::FilterRowIndexes(*rows, keyword);
        std::erase_if(next->visible, [&](std::size_t index) { return snapshot->rules.post.excludes(next->packets[index]); });
        next->events = std::move(rows);
        auto coverage = std::make_shared<std::vector<Ui::VirtualListRow>>(); // 完整覆盖与业务事件不共用计数。
        for (const auto& [identity, receiver] : receivers) {
            for (const auto& packet : receiver.items()) {
                auto row = EventRow(packet, packet.snapshotIndex); // 原覆盖字段保留其安装状态及失败原因。
                row.stableKey += L"/coverage/" + std::to_wstring(packet.snapshotRevision); // 不把下一覆盖修订当作旧选中项目。
                row.cells = {std::to_wstring(identity.first), Api::CliEventFilter::field(packet.moduleName),
                    Api::CliEventFilter::field(packet.apiName), std::to_wstring(packet.hookKind),
                    std::to_wstring(packet.coverageState), Api::CliEventFilter::field(packet.detailText),
                    receiver.stale() ? L"快照不完整" : L"完整快照"};
                coverage->push_back(std::move(row));
            }
        }
        next->coverageVisible = Ui::VirtualListView::FilterRowIndexes(*coverage, keyword);
        next->coverage = std::move(coverage);
        if (final && final->started) sourceObserved = true;
        if (!sourceObserved && previous) {
            *next = *previous; // 启动失败或仍在启动时，旧结果继续保留原身份和详情。
            next->visible = Ui::VirtualListView::FilterRowIndexes(*next->events, keyword);
            std::erase_if(next->visible, [&](std::size_t index) {
                return index < next->packets.size() && snapshot->rules.post.excludes(next->packets[index]);
            });
            next->coverageVisible = Ui::VirtualListView::FilterRowIndexes(*next->coverage, keyword);
        }
        next->active = !force;
        next->generation = ++generation;
        const auto retainedStatus = !sourceObserved && previous ? L" · 保留上次结果（" + previous->status + L"）" : std::wstring{};
        next->status = L"PID " + std::to_wstring(pid) + L" / 创建 " + std::to_wstring(creation) + (force ? L" · 采集已结束" : L" · 采集中") +
            L" · 事件 " + std::to_wstring(received) + L" · 前置拒收 " + std::to_wstring(prefiltered) +
            L" · 窗口淘汰 " + std::to_wstring(evicted) + retainedStatus;
        if (final) {
            next->status += final->cleanupComplete ? L" · 清退完成" : L" · 清退未完成";
            next->diagnostics = L"采集返回码：" + std::to_wstring(final->code) + L"\r\n";
            for (const auto& error : final->errors) next->diagnostics += error + L"\r\n";
            for (const auto& process : final->processes) {
                next->diagnostics += L"PID " + std::to_wstring(process.pid) + L" / 创建 " + std::to_wstring(process.creation) +
                    L" / session " + std::to_wstring(process.session) + L" / pipe错误 " + std::to_wstring(process.pipeError) +
                    L" / Agent丢包 " + std::to_wstring(process.agentDropped) +
                    (process.connected ? L" / 管道已连接" : L" / 管道未连接") +
                    (process.sessionReady ? L" / Agent会话就绪" : L" / Agent会话未就绪") +
                    (process.installed ? L" / 安装已回传" : L" / 安装未确认") +
                    (process.removed ? L" / 卸载已回传" : L" / 卸载未确认") +
                    (process.partialHooks ? L" / 部分Hook" : L"") + (process.coverageStale ? L" / 覆盖快照陈旧" : L"") + L"\r\n";
            }
        }
        else if (force) {
            const auto finalProjection = published.load(); // 结束后的显示投影沿用采集终态和清退事实。
            if (finalProjection) {
                next->status = finalProjection->status;
                next->diagnostics = finalProjection->diagnostics;
            }
        }
        published.store(std::move(next));
        shownRevision = snapshot->revision;
        shownReceived = received;
        shownCoverage = coverageReceived;
        lastPublication = ::GetTickCount64();
    }

    // 异常处理本身不能越过线程入口；尽可能保留原结果，内存不足时保持最后已发布快照。
    void Fail(const wchar_t* status, const char* detail = nullptr) noexcept {
        try {
            try { Project(true); } catch (...) {}
            const auto current = published.load();
            auto failed = current ? std::make_shared<LightApiMonitorProjection>(*current) :
                previous ? std::make_shared<LightApiMonitorProjection>(*previous) : std::make_shared<LightApiMonitorProjection>();
            failed->active = false;
            failed->status = status;
            if (!sourceObserved && previous) failed->status += L"；保留上次结果：" + previous->status;
            if (detail) failed->diagnostics += L"\r\n" + ks::r3::process::Utf8ToWide(detail);
            failed->generation = ++generation;
            published.store(std::move(failed));
        } catch (...) {}
    }
};

LightApiMonitorSession::~LightApiMonitorSession() { Stop(); }

DWORD LightApiMonitorSession::Start(Api::CaptureRequest request) {
    if (Busy()) return ERROR_BUSY;
    const auto lease = Ui::TryAcceptBackgroundWork(); // 接入Light既有后台任务/退出等待。
    if (!lease) return ERROR_SHUTDOWN_IN_PROGRESS;
    const auto next = std::make_shared<Shared>(); // 新轮次不覆盖旧worker的状态。
    next->pid = request.pid;
    next->previous = Read(); // 旧来源在新来源启动失败时仍可查看、搜索和导出。
    try {
        std::thread([next, lease, request = std::move(request)]() mutable {
            try {
                ValidateLightApiOptions(request.options); // 原INI草稿完整校验成功后才触碰目标。
                next->filters->Load(); // 文件读取在原后台线程执行。
                if (!next->filters->Read()->valid) throw std::runtime_error("API filter configuration unavailable");
                ProcessHandle target; // 开始时冻结目标对象并保留到原清退完成。
                target.value = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, request.pid);
                if (!target.value) throw std::runtime_error("cannot open API Monitor target");
                next->creation = Api::processCreationIdentity(target.value);
                if (!next->creation || ::WaitForSingleObject(target.value, 0) != WAIT_TIMEOUT)
                    throw std::runtime_error("API Monitor target already exited");
                request.eventLimit = 1; // 原回调保留5000包；采集器仅保留末包满足普通监控契约。
                request.onVerifiedPacket = [next](const Api::ApiMonitorEventPacket& packet) { next->Packet(packet); };
                request.onControlPoll = [next] { next->Project(); }; // 复用原采集节拍，不增加旁路线程。
                const auto result = Api::captureApiMonitor(request, next->cancel);
                next->Project(true, &result); // 清退返回后才发布终态。
            } catch (const std::exception& error) {
                next->Fail(L"API Monitor启动或采集失败", error.what());
            } catch (...) {
                next->Fail(L"API Monitor采集异常");
            }
            while (true) {
                {
                    std::lock_guard lock(next->requestMutex); // 同锁交还投影权，避免最终投影与UI请求之间漏一次搜索。
                    if (!next->requested) {
                        next->active.store(false);
                        break;
                    }
                }
                try {
                    next->Project(true); // 停止前最后到达的查询仍由原worker排空。
                } catch (...) {
                    next->Fail(L"显示筛选失败，原结果保留；可重新编辑搜索词重试。");
                    std::lock_guard lock(next->requestMutex); // 异常退出也交还原worker的投影所有权。
                    next->active.store(false);
                    break;
                }
            }
        }).detach();
    } catch (...) {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    state_ = next;
    return ERROR_SUCCESS;
}

void LightApiMonitorSession::Stop() {
    if (state_) state_->cancel.store(true);
}

bool LightApiMonitorSession::Active() const {
    return state_ && state_->active.load();
}

bool LightApiMonitorSession::Busy() const {
    return state_ && (state_->active.load() || state_->projecting.load());
}

void LightApiMonitorSession::RequestProjection(std::wstring query, bool clear) {
    if (!state_) return;
    {
        std::lock_guard lock(state_->requestMutex); // 只修改显示请求，不访问系统和后台结果。
        state_->query = std::move(query);
        state_->clear = state_->clear || clear;
        state_->requested = true;
        if (state_->active.load() || state_->projecting.exchange(true)) return;
    }
    const auto next = state_; // 已停会话也允许后台重做显示筛选，不启动新采集。
    const auto lease = Ui::TryAcceptBackgroundWork();
    if (!lease) {
        next->projecting.store(false);
        return;
    }
    try {
        std::thread([next, lease] {
            while (true) {
                try {
                    next->Project(true);
                } catch (...) {
                    next->Fail(L"显示筛选失败，原结果保留；可重新编辑搜索词重试。");
                    std::lock_guard lock(next->requestMutex);
                    next->projecting.store(false);
                    return;
                }
                std::lock_guard lock(next->requestMutex); // 原查询在投影期间变化时合并再做一次。
                if (!next->requested) {
                    next->projecting.store(false);
                    return;
                }
            }
        }).detach();
    } catch (...) {
        next->projecting.store(false);
    }
}

std::shared_ptr<const LightApiMonitorProjection> LightApiMonitorSession::Read() const {
    return state_ ? state_->published.load() : nullptr;
}

} // namespace Ksword::Features::Monitor
