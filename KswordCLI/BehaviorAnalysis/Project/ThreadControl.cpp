#include "ThreadControl.h"
#include "ProjectStorage.h"
#include "../../../shared/ApiMonitorCapture.h"
#include <algorithm>
#include <map>

namespace Ksword::BehaviorAnalysis {
namespace n = ks::cli::behavior_analysis::control;
using Control = ApiTransferControl;

// 从已打开的原对象读取创建代次；仅用于身份核验，不读取或修改线程上下文。
static std::uint64_t CreationTime(HANDLE object, bool thread)
{
    FILETIME creation{}, exited{}, kernel{}, user{}; // Windows FILETIME以无损100ns值比较。
    const auto ok = thread ? GetThreadTimes(object, &creation, &exited, &kernel, &user) :
        GetProcessTimes(object, &creation, &exited, &kernel, &user);
    return ok ? (std::uint64_t(creation.dwHighDateTime) << 32) | creation.dwLowDateTime : 0;
}

class ThreadControl::Impl {
public:
    struct Entry {
        Control::ThreadState state; // 端侧请求及实际票据状态，同一完整owner/线程身份不可跨代迁移。
        Control::ThreadIntent intent;
        ProjectStorage::Handle process; // 保留原进程对象，不能仅凭TID重新定位另一代进程。
        ProjectStorage::Handle thread; // 只有这个强句柄可用于归还本账的一次挂起。
        bool suspendAccess = false; // 当前线程句柄是否具有本账明确申请的挂起权限。
        std::uint64_t suspendAttemptRevision = 0; // 只在新的明确Pause/Resume修订执行一次；范围等待不重试挂起。
        ULONGLONG nextRecovery = 0; // 沿原worker重试节流，不新建查询线程或定时器。
        std::optional<n::NativeEventKey> stopAtExclusion; // 取消时已持有的停点绝不因排除而自动消费。
        bool nativeScopeGapObserved = false; // NX部分能力曾实际出现，恢复不抹去本次历史缺口。
    };
    std::shared_ptr<Control> control; // 原采样共享控制对象，UI只发布内存意图。
    std::map<Control::ThreadKey, Entry> entries; // 只有用户实际查询/控制的线程，不逐轮枚举进程全部线程。
    std::shared_ptr<CaptureTargetScope> scope; // 原采样唯一范围账，排除优先于进程授权并集。
    ThreadControl::Ready ready; // 只由同worker调用现有Agent就绪路径。
    ThreadControl::NativeTracking nativeTracking;

    Impl(std::shared_ptr<Control> shared, std::shared_ptr<CaptureTargetScope> ranges, ThreadControl::Ready sourceReady,
        ThreadControl::NativeTracking native)
        : control(std::move(shared)), scope(std::move(ranges)), ready(std::move(sourceReady)), nativeTracking(std::move(native)) {}

    // 最新错误可在后续恢复成功后清除，首错保留，不能把最终清退成功写成从未失败。
    static void Fail(Entry& entry, DWORD error, const char* stage)
    {
        entry.state.error = error ? error : ERROR_GEN_FAILURE;
        if (!entry.state.firstError) entry.state.firstError = entry.state.error;
        entry.state.stage = stage;
    }

    // 原集合的相同owner必须仍附加；单线程监控站点不能借进程身份扩展至其它线程。
    static bool Eligible(const Entry& entry, const n::ExecutionGroupResult& current,
        const std::vector<Control::MemberState>& members)
    {
        const auto& target = entry.state.target;
        const auto displayed = std::find_if(members.begin(), members.end(), [&](const auto& member) {
            return member.pid == target.pid && member.creationFileTime == target.processCreation &&
                member.sampleId == target.sampleId && member.sessionId == target.sessionId &&
                member.epoch == target.epoch && member.backendInstanceId == target.backendInstanceId &&
                member.active && member.tracking && member.trackingRequested && !member.cleanupPending;
        });
        if (displayed == members.end()) return false;
        return std::any_of(current.members.begin(), current.members.end(), [&](const auto& member) {
            return member.site.pid == target.pid && member.site.creationFileTime == target.processCreation &&
                member.owner.sampleId == target.sampleId && member.owner.sessionId == target.sessionId &&
                member.owner.epoch == target.epoch && member.owner.backendInstanceId == target.backendInstanceId &&
                member.attachAccepted && member.control.attached && !member.control.clean && !member.control.firstRecoveryFailure &&
                (!member.site.monitoredTid || (member.site.monitoredTid == target.tid &&
                    member.site.monitoredThreadCreation == target.threadCreation));
        });
    }

    // 原worker先打开真实对象并双重核验所属进程及两个创建代次；拒绝控制本宿主或自身worker。
    static DWORD Open(Entry& entry, bool suspendAccess)
    {
        const auto& target = entry.state.target;
        if (target.pid == GetCurrentProcessId() || target.tid == GetCurrentThreadId()) return ERROR_ACCESS_DENIED;
        const auto process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, target.pid);
        if (!process) return GetLastError();
        entry.process = ProjectStorage::Handle(process); // OpenProcess的null不能按INVALID_HANDLE_VALUE包装判断。
        if (GetProcessId(process) != target.pid || CreationTime(process, false) != target.processCreation)
            return ERROR_INVALID_HANDLE;
        const auto thread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | (suspendAccess ? THREAD_SUSPEND_RESUME : 0),
            FALSE, target.tid);
        if (!thread) return GetLastError();
        entry.thread = ProjectStorage::Handle(thread);
        entry.suspendAccess = suspendAccess; // Query及仅范围动作取得query/sync权限即可。
        if (GetThreadId(thread) != target.tid || GetProcessIdOfThread(thread) != target.pid ||
            CreationTime(thread, true) != target.threadCreation) return ERROR_INVALID_HANDLE;
        if (WaitForSingleObject(process, 0) != WAIT_TIMEOUT || WaitForSingleObject(thread, 0) != WAIT_TIMEOUT)
            return ERROR_PROCESS_ABORTED;
        return ERROR_SUCCESS;
    }

    // 退出本身结清挂起；对象未退出时只Resume一次，不按其它来源的挂起计数循环恢复到零。
    static bool Release(Entry& entry)
    {
        if (!entry.state.suspendOwned) return true;
        if (WaitForSingleObject(entry.thread.get(), 0) == WAIT_OBJECT_0 ||
            WaitForSingleObject(entry.process.get(), 0) == WAIT_OBJECT_0)
        {
            entry.state.exited = true;
            entry.state.suspendOwned = entry.state.cleanupPending = false;
            entry.state.stage = "thread-control-exited";
            return true;
        }
        const auto previous = ResumeThread(entry.thread.get()); // 全局、成员及外部线程暂停计数均不得消费。
        if (previous == static_cast<DWORD>(-1))
        {
            Fail(entry, GetLastError(), "thread-control-resume-pending");
            entry.state.cleanupPending = true;
            return false;
        }
        entry.state.suspendOwned = entry.state.cleanupPending = false;
        if (!previous)
        {
            Fail(entry, ERROR_INVALID_STATE, "thread-control-suspension-missing"); // 自有票据被外部消耗，不能再补一次Resume。
        }
        else
        {
            entry.state.error = 0;
            entry.state.stage = "thread-control-own-suspend-released";
        }
        return true;
    }

    // 输入同一worker的线程账和当前原owner快照；仅处理尚未确认的明确范围请求。
    // 返回是否已应用；失败只更新追踪错误，保留暂停/清退错误和既有首错。
    bool ApplyTracking(Entry& entry, const n::ExecutionGroupResult& current)
    {
        if (!entry.intent.trackingRevision || entry.state.trackingAppliedRevision == entry.intent.trackingRevision)
        {
            return true; // Query/Pause不能默认恢复另一owner留下的线程排除。
        }
        const auto& target = entry.state.target; // 本请求原强实例，不用活成员的别的TID补齐。
        const auto reject = [&](DWORD error, const char* stage)
        {
            entry.state.trackingError = error;
            entry.state.trackingStage = stage;
            entry.state.sourceScopeIncomplete = true;
            if (error != ERROR_IO_PENDING && !entry.state.firstError)
            {
                entry.state.firstError = error;
            }
            return false;
        };
        // 每次继续追踪都重验持有对象及原Agent Ready；旧Ready或裸TID不开放范围。
        if (GetProcessIdOfThread(entry.thread.get()) != target.pid ||
            CreationTime(entry.process.get(), false) != target.processCreation ||
            CreationTime(entry.thread.get(), true) != target.threadCreation ||
            WaitForSingleObject(entry.thread.get(), 0) != WAIT_TIMEOUT ||
            WaitForSingleObject(entry.process.get(), 0) != WAIT_TIMEOUT)
        {
            return reject(ERROR_INVALID_HANDLE, "thread-tracking-instance-ended");
        }
        if (!scope || !scope->Pin(entry.process.get(), entry.thread.get(), target.pid, target.processCreation,
            target.tid, target.threadCreation))
        {
            return reject(ERROR_INVALID_HANDLE, "thread-tracking-scope-unavailable");
        }
        if (entry.intent.tracking)
        {
            if (!scope->ThreadAuthorized(target.pid, target.processCreation, target.tid, target.threadCreation))
            {
                return reject(ERROR_INVALID_STATE, "thread-tracking-authorization-unavailable");
            }
            const auto error = ready ? ready(target.pid, target.processCreation) : ERROR_NOT_READY; // 原来源纯回读。
            if (error)
            {
                return reject(error, error == ERROR_IO_PENDING ? "thread-tracking-awaiting-source" :
                    "thread-tracking-source-not-ready"); // 下一轮仍由原worker等待，排除保持开放。
            }
        }
        // 取消保留当时全部原停点；恢复前再保留停止期间新到达的用户单步/精确断点。
        {
            for (const auto& member : current.members)
            {
                if (member.owner.backendInstanceId != target.backendInstanceId || !member.control.pending ||
                    member.control.pending->tid != target.tid) continue;
                const bool userStop = member.control.stopReason == n::NativeStopReason::NativeStep ||
                    (member.control.stopReason == n::NativeStopReason::Breakpoint &&
                        (!member.control.breakpoint || !member.control.breakpoint->rangeBytes));
                if (entry.intent.tracking && !userStop) continue; // 自动NX进入仍由原worker的原策略排空。
                const bool sameThread = std::any_of(member.control.frozenThreads.begin(), member.control.frozenThreads.end(),
                    [&](const auto& thread) { return thread.tid == target.tid && thread.creationTime == target.threadCreation; });
                if (sameThread)
                {
                    entry.stopAtExclusion = member.control.pending->event; // 同强线程，不能按裸TID跨代保留。
                }
            }
        }
        if (!entry.intent.tracking && !scope->SetThreadTracking(target.pid, target.processCreation,
            target.tid, target.threadCreation, false))
        {
            return reject(ERROR_INVALID_STATE, "thread-tracking-range-not-applied");
        }
        scope->SyncAgentScopes(); // 同worker只发布不可变值；实际文件由原Agent采集线程原子刷新。
        const auto nativeError = nativeTracking ? nativeTracking(target, entry.intent.tracking) : ERROR_NOT_SUPPORTED;
        entry.nativeScopeGapObserved = entry.nativeScopeGapObserved || nativeError == ERROR_NOT_SUPPORTED;
        entry.state.sourceScopeIncomplete = entry.nativeScopeGapObserved || nativeError != ERROR_SUCCESS;
        if (nativeError && nativeError != ERROR_NOT_SUPPORTED)
            return reject(nativeError, nativeError == ERROR_IO_PENDING ? "thread-tracking-awaiting-native-step" :
                "thread-tracking-native-range-not-applied");
        if (entry.intent.tracking) {
            // 重新登记失败时保持原排除；不能先重开Agent和writer再冒充原生恢复完成。
            if (!scope->SetThreadTracking(target.pid, target.processCreation, target.tid, target.threadCreation, true))
                return reject(ERROR_INVALID_STATE, "thread-tracking-range-not-applied");
            scope->SyncAgentScopes();
        }
        if (!scope->AgentScope(target.pid, target.processCreation)->Applied()) {
            entry.state.sourceScopeIncomplete = true;
            return reject(ERROR_IO_PENDING, "thread-tracking-awaiting-agent-scope");
        }
        // 恢复追踪不解除取消时保留的原停点；只有用户显式Continue/Close才消费该事件。
        entry.state.trackingError = 0;
        entry.state.trackingStage = entry.state.sourceScopeIncomplete ? "thread-tracking-agent-applied-native-page-scope-retained" :
            entry.intent.tracking ? "thread-tracking-ready" : "thread-tracking-excluded";
        entry.state.trackingAppliedRevision = entry.intent.trackingRevision;
        return true;
    }

    // 输入新修订或原来源等待中的意图；范围与自有挂起各自应用，二者完成才确认总修订。
    // 重复调用不重复Suspend，不让后来的Pause/Query吞掉尚未兑现的追踪意图。
    void Apply(Entry& entry, const n::ExecutionGroupResult& current)
    {
        const bool applyPause = entry.intent.pauseRevision > entry.suspendAttemptRevision; // 合并槽仍分别处理未见的Pause。
        if (applyPause || (entry.intent.action == Control::ThreadAction::Query && !entry.intent.paused &&
            !entry.state.cleanupPending && !entry.state.suspendOwned))
        {
            entry.state.error = 0;
            if (applyPause) entry.suspendAttemptRevision = entry.intent.pauseRevision;
        }
        if (!entry.thread)
        {
            if (const auto error = Open(entry, false))
            {
                entry.thread.reset(); // 身份不完整时，不保留可供后续动作误用的半组句柄。
                entry.process.reset();
                Fail(entry, error, "thread-control-identity-rejected");
                return;
            }
        }
        const bool trackingApplied = ApplyTracking(entry, current); // Ready等待不妨碍独立暂停/恢复继续结账。
        // 原一次挂起尚在时保留其唯一句柄；只有明确需要新的挂起责任才重新申请该权限。
        if (applyPause && entry.intent.paused && !entry.state.suspendOwned && !entry.suspendAccess)
        {
            entry.thread.reset();
            entry.process.reset();
            if (const auto error = Open(entry, true))
            {
                entry.thread.reset();
                entry.process.reset();
                Fail(entry, error, "thread-control-pause-access-rejected");
                return;
            }
        }
        if (applyPause && entry.intent.paused && !entry.state.suspendOwned)
        {
            const auto previous = SuspendThread(entry.thread.get()); // 唯一现场暂停动作，只操作所选强线程。
            if (previous == static_cast<DWORD>(-1))
            {
                Fail(entry, GetLastError(), "thread-control-pause-failed");
                return;
            }
            entry.state.suspendOwned = true; // 取得一次责任，无论之前是否另有全局、成员或外部暂停。
        }
        else if (applyPause && !entry.intent.paused && !Release(entry)) return; // 仅新的Resume明确归还本账一次挂起。
        if (trackingApplied && !entry.state.error && entry.state.suspendOwned == entry.intent.paused)
        {
            entry.state.appliedRevision = entry.intent.revision;
        }
        if (!entry.state.error) entry.state.stage = entry.state.suspendOwned ? "thread-control-own-suspend-held" : "thread-control-no-owned-suspend";
    }
};

ThreadControl::ThreadControl(std::shared_ptr<Control> control, std::shared_ptr<CaptureTargetScope> scope, Ready ready,
    NativeTracking nativeTracking)
    : impl_(std::make_unique<Impl>(std::move(control), std::move(scope), std::move(ready), std::move(nativeTracking))) {}
ThreadControl::~ThreadControl()
{
    // 正常路径原handoff已结清；异常离栈时仍保留这个原worker，不能靠关闭句柄遗弃一次挂起。
    while (!Clean())
    {
        for (auto& [key, entry] : impl_->entries) Impl::Release(entry);
        if (!Clean()) Sleep(100);
    }
}

void ThreadControl::Poll(const n::ExecutionGroupResult& current, bool closing)
{
    auto& self = *impl_; // 本方法仅原handoff worker调用，不将原生操作移交UI或另一个owner。
    if (!self.control) return;
    const auto members = self.control->ReadMembers(); // 与现有进程能力使用同一原成员状态源。
    for (const auto& request : self.control->ReadThreadIntents())
    {
        auto& entry = self.entries[Control::Key(request.target)];
        const bool changed = entry.intent.revision != request.revision;
        entry.state.target = request.target;
        entry.state.requestRevision = request.revision;
        entry.state.pausedRequested = request.paused;
        entry.state.trackingRequested = request.tracking;
        entry.state.trackingRequestRevision = request.trackingRevision;
        entry.intent = request;
        entry.state.active = !closing && Impl::Eligible(entry, current, members);
        if (entry.state.active && (changed || (entry.state.trackingError == ERROR_IO_PENDING &&
            entry.state.appliedRevision != request.revision))) self.Apply(entry, current);
        else if (changed && !closing) Impl::Fail(entry, ERROR_INVALID_STATE, "thread-control-owner-retired");
    }
    std::vector<Control::ThreadState> states; // 发布真实票据，不把调试事件Held或进程Pause冒充线程自有暂停。
    for (auto& [key, entry] : self.entries)
    {
        entry.state.active = !closing && Impl::Eligible(entry, current, members) && static_cast<bool>(entry.thread);
        if (entry.thread && (WaitForSingleObject(entry.thread.get(), 0) == WAIT_OBJECT_0 ||
            WaitForSingleObject(entry.process.get(), 0) == WAIT_OBJECT_0))
        {
            entry.state.exited = true;
            entry.state.active = false;
        }
        const bool release = closing || !entry.state.active || entry.state.exited || !entry.intent.paused;
        if (release && entry.state.suspendOwned && GetTickCount64() >= entry.nextRecovery)
        {
            entry.nextRecovery = GetTickCount64() + 100; // 恢复失败的票据不丢失，沿同一原循环保留并重试。
            if (Impl::Release(entry) && entry.state.active && !entry.state.error &&
                entry.state.suspendOwned == entry.intent.paused && entry.state.trackingAppliedRevision == entry.intent.trackingRevision)
                entry.state.appliedRevision = entry.intent.revision;
        }
        entry.state.cleanupPending = release && entry.state.suspendOwned;
        entry.state.canPause = entry.state.active && !entry.state.exited && !entry.state.suspendOwned && !entry.state.cleanupPending;
        entry.state.canResume = entry.state.active && !entry.state.exited && entry.state.suspendOwned;
        // 实际范围从原排除账回读；进程owner保持不变，其它线程与暂停票据完全独立。
        const auto& target = entry.state.target;
        entry.state.trackingControlSupported = static_cast<bool>(self.scope);
        const bool authorized = entry.state.active && self.scope && self.scope->ThreadAuthorized(
            target.pid, target.processCreation, target.tid, target.threadCreation);
        entry.state.trackingExcluded = self.scope && !self.scope->ThreadTrackingAllowed(
            target.pid, target.processCreation, target.tid, target.threadCreation);
        entry.state.tracking = authorized && !entry.state.trackingExcluded && self.ready &&
            !self.ready(target.pid, target.processCreation) && self.scope->AgentScope(target.pid, target.processCreation)->Applied() &&
            (!entry.intent.trackingRevision || entry.state.trackingAppliedRevision == entry.intent.trackingRevision);
        if (!entry.intent.trackingRevision) entry.state.trackingRequested = entry.state.tracking;
        const bool waiting = entry.state.trackingError == ERROR_IO_PENDING; // 等Ready不是失败；允许取消这次恢复意图。
        const bool settled = entry.state.requestRevision == entry.state.appliedRevision || entry.state.error ||
            (entry.state.trackingError && !waiting);
        entry.state.canStopTracking = entry.state.active && self.scope && !entry.state.cleanupPending &&
            ((settled && entry.state.tracking) || (waiting && entry.intent.tracking));
        entry.state.canResumeTracking = authorized && entry.state.trackingExcluded && settled && !entry.state.cleanupPending;
        if (entry.state.trackingControlSupported && (entry.state.trackingStage == Control::kThreadTrackingStage ||
            (!entry.state.trackingError && entry.state.trackingAppliedRevision == entry.intent.trackingRevision)))
        {
            entry.state.trackingError = 0;
            entry.state.trackingStage = entry.state.sourceScopeIncomplete ? "thread-tracking-agent-applied-native-page-scope-retained" :
                entry.state.tracking ? "thread-tracking-ready" : entry.state.trackingExcluded ?
                "thread-tracking-excluded" : "thread-tracking-not-ready";
        }
        entry.state.recovery = entry.state.cleanupPending ? Control::ThreadRecovery::AwaitCleanup :
            entry.state.canResume ? Control::ThreadRecovery::ResumeOwnedSuspend :
            closing || entry.state.exited ? Control::ThreadRecovery::ViewInstanceDetails :
            !entry.state.active ? Control::ThreadRecovery::ReselectCurrentOwner : Control::ThreadRecovery::ViewInstanceDetails;
        if (closing && !entry.state.suspendOwned && !entry.state.error) entry.state.stage = "thread-control-session-closed";
        else if (!entry.state.active && !entry.state.suspendOwned && !entry.state.error)
            entry.state.stage = entry.state.exited ? "thread-control-exited" : "thread-control-owner-retired";
        states.push_back(entry.state);
    }
    self.control->PublishThreadStates(std::move(states));
}

bool ThreadControl::Clean() const
{
    return std::none_of(impl_->entries.begin(), impl_->entries.end(), [](const auto& entry) {
        return entry.second.state.suspendOwned;
    }); // 只检查本账取得的挂起，不以其它暂停责任延长清退。
}

bool ThreadControl::Incomplete() const
{
    return !Clean() || std::any_of(impl_->entries.begin(), impl_->entries.end(), [](const auto& entry) {
        const auto& state = entry.second.state;
        return state.firstError || state.sourceScopeIncomplete || state.requestRevision != state.appliedRevision;
    }); // 后续恢复成功仍保留先前失败，不让部分结果伪装为完整控制成功。
}

Evidence::JsonValue ThreadControl::Describe() const
{
    using V = Evidence::JsonValue;
    Evidence::JsonArray rows; // 复用原活动回执，不创建独立归档或查询通道。
    for (const auto& [key, entry] : impl_->entries)
    {
        const auto& state = entry.state;
        const auto& target = state.target;
        rows.push_back(V::makeObject({{"sampleId", V::makeString(target.sampleId)},
            {"sessionId", V::makeString(target.sessionId)}, {"epoch", V::makeString(target.epoch)},
            {"backendInstanceId", V::makeString(target.backendInstanceId)}, {"pid", V::makeUInt(target.pid)},
            {"processCreation", V::makeString(std::to_string(target.processCreation))}, {"tid", V::makeUInt(target.tid)},
            {"threadCreation", V::makeString(std::to_string(target.threadCreation))},
            {"requestRevision", V::makeString(std::to_string(state.requestRevision))},
            {"appliedRevision", V::makeString(std::to_string(state.appliedRevision))},
            {"active", V::makeBool(state.active)}, {"pauseRequested", V::makeBool(state.pausedRequested)},
            {"suspendOwned", V::makeBool(state.suspendOwned)}, {"cleanupPending", V::makeBool(state.cleanupPending)},
            {"exited", V::makeBool(state.exited)}, {"canPause", V::makeBool(state.canPause)},
            {"canResume", V::makeBool(state.canResume)}, {"canStopTracking", V::makeBool(state.canStopTracking)},
            {"canResumeTracking", V::makeBool(state.canResumeTracking)},
            {"trackingControlSupported", V::makeBool(state.trackingControlSupported)}, {"trackingError", V::makeUInt(state.trackingError)},
            {"trackingRequested", V::makeBool(state.trackingRequested)}, {"tracking", V::makeBool(state.tracking)},
            {"trackingExcluded", V::makeBool(state.trackingExcluded)},
            {"trackingRequestRevision", V::makeString(std::to_string(state.trackingRequestRevision))},
            {"trackingAppliedRevision", V::makeString(std::to_string(state.trackingAppliedRevision))},
            {"sourceScopeIncomplete", V::makeBool(state.sourceScopeIncomplete)},
            {"apiScope", V::makeString("agent-strong-thread-prefilter-with-applied-revision-and-writer-history")},
            {"nativeScope", V::makeString(state.sourceScopeIncomplete ? "native-page-scope-retained-or-scope-pending" :
                "owner-strong-thread-dr0-registration-user-stops-retained")},
            {"etwNetworkScope", V::makeString("missing-tid-overlapping-exclusion-is-unknown")},
            {"trackingStage", V::makeString(state.trackingStage)},
            {"recoveryAction", V::makeString(state.recovery == Control::ThreadRecovery::AwaitCleanup ? "await-cleanup" :
                state.recovery == Control::ThreadRecovery::ResumeOwnedSuspend ? "resume-owned-suspend" :
                state.recovery == Control::ThreadRecovery::ReselectCurrentOwner ? "reselect-current-owner" : "view-thread-instance-details")},
            {"error", V::makeUInt(state.error)},
            {"firstError", V::makeUInt(state.firstError)}, {"stage", V::makeString(state.stage)}}));
    }
    return V::makeArray(std::move(rows));
}

bool ThreadControl::TrackingAllowed(std::uint32_t pid, std::uint64_t creation, std::uint32_t tid, std::uint64_t threadCreation) const
{
    return !impl_->scope || impl_->scope->ThreadTrackingAllowed(pid, creation, tid, threadCreation);
}

bool ThreadControl::RetainsStop(std::uint32_t pid, std::uint64_t creation, std::uint32_t tid,
    std::uint64_t threadCreation, const n::NativeEventKey& event) const
{
    return std::any_of(impl_->entries.begin(), impl_->entries.end(), [&](const auto& item) {
        const auto& entry = item.second; // 只保留取消时的原事件，后来的同TID不能借用。
        const auto& target = entry.state.target;
        return target.pid == pid && target.processCreation == creation && target.tid == tid &&
            target.threadCreation == threadCreation && entry.stopAtExclusion && *entry.stopAtExclusion == event;
    });
}

} // namespace Ksword::BehaviorAnalysis
