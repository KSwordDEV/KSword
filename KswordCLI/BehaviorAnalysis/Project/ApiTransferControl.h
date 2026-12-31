#pragma once
#include "ApiTargetAdmission.h"
#include "../Control/OwnedExecutionGroup.h"

#include <cstdint>
#include <mutex>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>
#include <tuple>
#include <functional>
#include <memory>

namespace Ksword::BehaviorAnalysis {

// 一轮活采共享最后控制意图；UI/CLI只发布请求，原writer独占应用原生暂停及恢复。
class ApiTransferControl final : public std::enable_shared_from_this<ApiTransferControl> {
public:
    enum class MemberAction { Pause, Resume, StopTracking, ResumeTracking };

    // 完整显示票据随请求冻结；原capture worker串行应用，不产生第二调试owner。
    enum class ExecutionAction { BindImage, Resume, StepInto, StepOver, StepOut, CancelStep };
    // 输入执行动作，返回三端及CLI共用的稳定名称；未知枚举不得退化成Resume。
    static const char* ExecutionActionName(ExecutionAction action) noexcept
    {
        switch (action)
        {
        case ExecutionAction::BindImage: return "BindImage";
        case ExecutionAction::Resume: return "Resume";
        case ExecutionAction::StepInto: return "StepInto";
        case ExecutionAction::StepOver: return "StepOver";
        case ExecutionAction::StepOut: return "StepOut";
        case ExecutionAction::CancelStep: return "CancelStep";
        }
        return nullptr;
    }
    // 输入动作，输出是否沿原owner启动用户步进；取消属于独立控制请求。
    static bool IsExecutionStep(ExecutionAction action) noexcept
    {
        return action == ExecutionAction::StepInto || action == ExecutionAction::StepOver || action == ExecutionAction::StepOut;
    }
    struct ExecutionRequest {
        std::uint64_t revision = 0;
        ExecutionAction action = ExecutionAction::BindImage;
        ks::cli::behavior_analysis::control::ExecutionGroupSessionEntry displayed;
        std::wstring modulePath;
        std::optional<std::uint32_t> rva;
        std::string exactExport;
        ks::cli::behavior_analysis::control::ExceptionDisposition exceptionDisposition =
            ks::cli::behavior_analysis::control::ExceptionDisposition::Default;
        std::string sessionTokenSignature; // 规范化原票据，仅用于同修订重放去重，不授owner或停止资格。
    };
    struct ExecutionState {
        ExecutionRequest request;
        bool completed = false;
        std::uint32_t error = ERROR_IO_PENDING;
        std::string stage = "execution-control-queued";
        std::optional<ks::cli::behavior_analysis::control::NativeStepReceipt> step; // 原owner实测回执，Running不代表完成。
        std::optional<ks::cli::behavior_analysis::control::ReleaseRecord> release; // 原Continue回执，缺失不补成功。
        std::optional<std::string> releaseRequestId;
    };

    bool PublishExecution(ExecutionRequest request)
    {
        const auto& entry = request.displayed;
        const auto& owner = entry.owner;
        const bool bind = request.action == ExecutionAction::BindImage;
        using namespace ks::cli::behavior_analysis::control;
        if (!request.revision || !ExecutionActionName(request.action) ||
            !ValidExceptionDisposition(request.exceptionDisposition) ||
            (request.action != ExecutionAction::Resume && request.exceptionDisposition != ExceptionDisposition::Default) ||
            (request.exceptionDisposition != ExceptionDisposition::Default &&
                entry.control.stopReason != NativeStopReason::BreakpointException) ||
            owner.sampleId.empty() || owner.sessionId.empty() || owner.epoch.empty() || owner.backendInstanceId.empty() ||
            entry.control.pid <= 4 || !entry.control.processCreationTime ||
            (bind && (request.modulePath.empty() || request.modulePath.find(L'\0') != std::wstring::npos ||
                (request.rva && !*request.rva) || request.exactExport.find('\0') != std::string::npos ||
                (request.rva.has_value() == !request.exactExport.empty()))) ||
            (!bind && (!request.modulePath.empty() || request.rva || !request.exactExport.empty()))) return false;
        const std::lock_guard lock(mutex_);
        const auto member = states_.find({entry.control.pid, entry.control.processCreationTime});
        if (closed_ || member == states_.end() || !member->second.active || !member->second.tracking ||
            !member->second.trackingRequested || member->second.cleanupPending ||
            member->second.sampleId != owner.sampleId || member->second.sessionId != owner.sessionId ||
            member->second.epoch != owner.epoch || member->second.backendInstanceId != owner.backendInstanceId) return false;
        const auto previous = executionStates_.find(owner.backendInstanceId);
        if (previous != executionStates_.end() && request.revision == previous->second.request.revision) {
            const auto& original = previous->second.request;
            // 同票据/动作/处置/修订重放只读原结果，改变任一输入均冲突，不再派发Continue。
            return !request.sessionTokenSignature.empty() && request.sessionTokenSignature == original.sessionTokenSignature &&
                request.action == original.action && request.exceptionDisposition == original.exceptionDisposition &&
                request.modulePath == original.modulePath && request.rva == original.rva && request.exactExport == original.exactExport &&
                owner == original.displayed.owner;
        }
        // 只有携带同一已提交Running步进票据的CancelStep可以与原步进并存；保留原修订直到真实终态。
        const bool cancelling = previous != executionStates_.end() && !previous->second.completed &&
            IsExecutionStep(previous->second.request.action) && previous->second.step && entry.control.step &&
            request.action == ExecutionAction::CancelStep &&
            previous->second.step->state == ks::cli::behavior_analysis::control::NativeStepState::Running &&
            previous->second.step->request == entry.control.step->request;
        if (previous != executionStates_.end() && ((!previous->second.completed && !cancelling) ||
            request.revision <= previous->second.request.revision)) return false;
        if (cancelling && interruptedExecutionStates_.contains(owner.backendInstanceId)) return false;
        const auto interrupted = interruptedExecutionStates_.find(owner.backendInstanceId); // 原修订尚未结清时不发下一笔步进。
        const bool retryCancel = previous != executionStates_.end() && previous->second.completed &&
            interrupted != interruptedExecutionStates_.end() && !interrupted->second.completed && interrupted->second.step &&
            request.action == ExecutionAction::CancelStep && entry.control.step &&
            interrupted->second.step->request == entry.control.step->request;
        if (!cancelling && !retryCancel && interrupted != interruptedExecutionStates_.end() && !interrupted->second.completed) return false;
        ExecutionState state;
        const auto key = owner.backendInstanceId;
        state.request = std::move(request);
        executionRequests_.push_back(state.request);
        try
        {
            if (cancelling) interruptedExecutionStates_.insert_or_assign(key, previous->second);
            executionStates_.insert_or_assign(key, std::move(state));
        }
        catch (...)
        {
            if (cancelling) interruptedExecutionStates_.erase(key);
            executionRequests_.pop_back();
            throw;
        }
        if (!cancelling && !retryCancel) interruptedExecutionStates_.erase(key); // 下一动作替换历史终态，仍只保留每owner有界回执。
        return true;
    }
    std::vector<ExecutionRequest> TakeExecutionRequests()
    {
        const std::lock_guard lock(mutex_);
        std::vector<ExecutionRequest> result;
        result.swap(executionRequests_);
        return result;
    }
    void PublishExecutionState(ExecutionState state)
    {
        const std::lock_guard lock(mutex_);
        const auto found = executionStates_.find(state.request.displayed.owner.backendInstanceId);
        if (!closed_ && found != executionStates_.end() && found->second.request.revision == state.request.revision)
            found->second = std::move(state);
        else if (!closed_)
        {
            const auto interrupted = interruptedExecutionStates_.find(state.request.displayed.owner.backendInstanceId);
            if (interrupted != interruptedExecutionStates_.end() && interrupted->second.request.revision == state.request.revision)
                interrupted->second = std::move(state); // CancelStep不能让被取消的原修订永久Running。
        }
    }
    std::vector<ExecutionState> ReadExecutionStates() const
    {
        const std::lock_guard lock(mutex_);
        std::vector<ExecutionState> result;
        for (const auto& [key, state] : executionStates_) result.push_back(state);
        for (const auto& [key, state] : interruptedExecutionStates_) result.push_back(state);
        return result;
    }
    std::vector<ks::cli::behavior_analysis::control::ExecutionGroupSessionEntry> ReadExecutionEntries() const
    {
        const std::lock_guard lock(mutex_);
        return executionEntries_;
    }
    void PublishExecutionEntries(std::vector<ks::cli::behavior_analysis::control::ExecutionGroupSessionEntry> entries)
    {
        const std::lock_guard lock(mutex_);
        if (closed_) executionEntries_.clear();
        else executionEntries_ = std::move(entries);
    }

    // 端侧提交明确目标，原worker串行消费；同一流水只接纳一次，停止后拒绝所有新请求。
    bool SubmitTarget(ApiTargetRequest request)
    {
        const bool launch = request.kind == ApiTargetKind::LaunchImage || request.kind == ApiTargetKind::PowerShell;
        if (!request.requestId || (!launch && (!request.target.pid || !request.target.processCreation)) ||
            (request.kind != ApiTargetKind::Process && request.kind != ApiTargetKind::Thread &&
                request.kind != ApiTargetKind::ExecutionRange && request.kind != ApiTargetKind::Shellcode && !launch) ||
            (request.kind == ApiTargetKind::LaunchImage && request.executable.empty()) ||
            (request.kind == ApiTargetKind::PowerShell && request.powerShellCommand.empty()) ||
            (launch && (request.target.pid || request.target.processCreation || request.address || request.bytes)) ||
            !ValidApiTargetImageSelection(request) ||
            (request.kind == ApiTargetKind::Thread && (!request.target.tid || !request.target.threadCreation)) ||
            (request.kind == ApiTargetKind::Thread && request.bytes) ||
            (request.kind == ApiTargetKind::ExecutionRange && (!request.address || !request.bytes)) ||
            (request.kind == ApiTargetKind::Shellcode && (request.shellcode.empty() || request.address || request.bytes)) ||
            (request.bytes && !request.address)) return false;
        const std::lock_guard lock(mutex_);
        if (closed_ || targetStates_.contains(request.requestId)) return false;
        ApiTargetState state; // Queued只是原意图接纳，尚无owner资格或现场副作用。
        state.requestId = request.requestId;
        state.target = request.target;
        state.modulePath = request.modulePath;
        state.executionRva = request.executionRva;
        targetRequests_.push_back(std::move(request));
        try { targetStates_.emplace(state.requestId, state); }
        catch (...) { targetRequests_.pop_back(); throw; } // 分配失败不遗留可被再次执行的半条注入请求。
        return true;
    }

    std::optional<ApiTargetState> ReadTargetState(std::uint64_t requestId) const
    {
        const std::lock_guard lock(mutex_);
        const auto found = targetStates_.find(requestId);
        return found == targetStates_.end() ? std::nullopt : std::optional<ApiTargetState>{found->second};
    }
    bool ReleaseTarget(std::uint64_t requestId)
    {
        const std::lock_guard lock(mutex_);
        const auto found = targetStates_.find(requestId);
        if (closed_ || found == targetStates_.end() || !found->second.active || !found->second.heldForUser) return false;
        targetReleases_[requestId] = true; // 只发布明确放行意图，原worker仍须核验Ready及强身份。
        return true;
    }
    bool TargetReleaseRequested(std::uint64_t requestId) const
    {
        const std::lock_guard lock(mutex_);
        return !closed_ && targetReleases_.contains(requestId);
    }
    std::vector<ApiTargetState> ReadTargets() const
    {
        const std::lock_guard lock(mutex_);
        std::vector<ApiTargetState> states;
        for (const auto& [requestId, state] : targetStates_) states.push_back(state);
        return states;
    }

    // 仅原worker调用：短锁转移所有拥有型输入，现场核验/注入在锁外进行。
    std::vector<ApiTargetRequest> TakeTargetRequests()
    {
        const std::lock_guard lock(mutex_);
        std::vector<ApiTargetRequest> requests;
        requests.swap(targetRequests_);
        return requests;
    }

    void PublishTargetState(ApiTargetState state)
    {
        const std::lock_guard lock(mutex_);
        if (closed_) state.active = false;
        const auto found = targetStates_.find(state.requestId);
        if (found == targetStates_.end()) return;
        if (found->second.bootstrapOwnsSuspend)
        {
            // 目标准入只拥有原执行成员，不能用自己的副本覆盖bootstrap真实持有/归还的一次挂起。
            state.bootstrapOwnsSuspend = true;
            state.heldForUser = found->second.heldForUser;
            state.initialSuspendReleased = found->second.initialSuspendReleased;
            state.bootstrapSuspendReleased = found->second.bootstrapSuspendReleased;
            state.entryHoldReleased = found->second.entryHoldReleased;
            state.cleanupComplete = state.cleanupComplete && !state.heldForUser;
            if (found->second.error && !state.error)
            {
                state.error = found->second.error;
                state.stage = found->second.stage;
                state.active = false;
            }
        }
        found->second = std::move(state);
    }

    // 仅原launch worker调用：输入真实创建身份和bootstrap事实，不提交Resume、不改变全局/成员意图。
    bool PublishBootstrapTarget(std::uint64_t requestId, const ApiTargetIdentity& identity,
        bool heldForUser, bool released, std::uint32_t error)
    {
        const std::lock_guard lock(mutex_);
        const auto found = targetStates_.find(requestId);
        if (found == targetStates_.end() || found->second.target.pid != identity.pid ||
            found->second.target.processCreation != identity.processCreation) return false;
        auto& state = found->second; // 只补本次根创建对象的挂起责任，原owner身份和Ready仍由原目标worker发布。
        state.bootstrapOwnsSuspend = true;
        state.heldForUser = heldForUser;
        state.initialSuspendReleased = released;
        state.bootstrapSuspendReleased = true;
        state.entryHoldReleased = released;
        if (heldForUser) state.cleanupComplete = false; // owner清退事实仍由原目标worker发布，bootstrap只追加自己的未结责任。
        if (error && !state.error)
        {
            state.error = error;
            state.stage = error == ERROR_CANCELLED || error == ERROR_OPERATION_ABORTED
                ? ApiTargetStage::Cancelled : ApiTargetStage::Failed;
        }
        if (closed_ || state.error) state.active = false;
        return true;
    }

    // 单成员意图使用PID+创建FILETIME，暂停责任独立于全局；追踪开关不停止API采集。
    struct MemberIntent {
        std::uint32_t pid = 0; // 原已接管成员进程编号。
        std::uint64_t creationFileTime = 0; // 同一进程实例创建代次。
        std::uint64_t revision = 0; // 本成员单调修订，与全局修订各自独立。
        bool paused = false; // 本成员自己的用户暂停责任。
        bool tracking = true; // false要求清退执行owner并拒绝该实例的新准入。
    };

    struct Intent {
        std::uint64_t revision = 0; // 非零递增的请求修订，不是实际Held证明。
        bool paused = false; // 本修订希望保留全部既有与随后加入的执行成员。
        std::vector<MemberIntent> members; // 原worker一次读回的全部成员意图，不含原生控制票据。
    };

    struct MemberThreadIdentity {
        std::uint32_t tid = 0; // 原owner完整Held快照中的线程，不枚举或推测现场。
        std::uint64_t creationFileTime = 0; // 同一冻结线程的创建FILETIME。
    };

    // 只由原worker从实际控制回执发布；active表示本轮仍可接受对应成员操作，不代表已附加。
    // tracking/held/clean是原owner实际值，*Requested是意图，can*才是端侧动作资格。
    struct MemberState {
        std::uint32_t pid = 0;
        std::uint64_t creationFileTime = 0;
        std::string sampleId; // 原集合实际sample，与Qt原会话范围再次匹配。
        std::string sessionId; // 原成员owner身份，重开后更新，旧值不得跨代授权。
        std::string epoch;
        std::string backendInstanceId;
        bool active = false; // 停止、退出、失败清退后撤销；取消追踪后仅可保留恢复准入资格。
        bool tracking = false; // 原owner实际attached且未clean，清退期间可能仍为true。
        bool held = false;
        bool heldComplete = false;
        bool clean = true;
        bool pausePending = false;
        bool globalPauseRequested = false;
        bool memberPauseRequested = false;
        bool trackingRequested = true;
        bool cleanupPending = false;
        bool awaitingRequest = false; // 继续追踪已恢复准入，尚未由新真实请求完成重开。
        bool canPause = false;
        bool canResume = false; // 只归还成员自己的暂停；全局暂停仍保留。
        bool canStopTracking = false;
        bool canResumeTracking = false;
        std::uint64_t requestRevision = 0;
        std::uint64_t appliedRevision = 0;
        std::uint64_t globalRequestRevision = 0;
        std::uint64_t globalAppliedRevision = 0;
        std::uint32_t error = 0; // 本成员请求/应用错误，不将发布成功当作已应用。
        std::uint32_t nativeError = 0; // 原owner实际错误，另保留请求错误。
        std::string stage; // 诊断阶段，不需要端侧解析此字符串判断资格。
        std::vector<MemberThreadIdentity> heldThreads; // 仅完整Held时发布已核验强线程，空不代表没有线程。
    };

    enum class ThreadAction { Query, Pause, Resume, StopTracking, ResumeTracking }; // 追踪意图与一次挂起责任分别保存。

    // 线程追踪能力与暂停动作错误分开：unsupported不污染自有挂起的恢复及原partial结果。
    enum class ThreadRecovery { ViewInstanceDetails, ReselectCurrentOwner, ResumeOwnedSuspend, AwaitCleanup };
    static constexpr std::uint32_t kThreadTrackingError = ERROR_NOT_SUPPORTED;
    static constexpr const char* kThreadTrackingStage = "thread-tracking-unsupported";

    struct ThreadTarget {
        std::string sampleId; // 点击时当前采样及原owner完整身份，禁止用历史图节点补齐。
        std::string sessionId;
        std::string epoch;
        std::string backendInstanceId;
        std::uint32_t pid = 0; // 进程和线程均携带真实创建FILETIME，不接受裸编号。
        std::uint64_t processCreation = 0;
        std::uint32_t tid = 0;
        std::uint64_t threadCreation = 0;
    };
    struct ThreadIntent {
        ThreadTarget target; // 原请求值副本；重新打开owner后不能沿用旧请求。
        std::uint64_t revision = 0; // 每一完整线程/owner身份内独立递增。
        ThreadAction action = ThreadAction::Query;
        bool paused = false; // Query不改变已接纳的线程暂停意图。
        bool tracking = true; // 排除不修改paused；恢复追踪也不隐式恢复线程运行。
        std::uint64_t trackingRevision = 0; // 只由追踪动作递增；后来的Query/Pause不能吞掉未应用范围意图。
        std::uint64_t pauseRevision = 0; // 暂停动作单独保留，追踪开关不重试以前失败的Suspend。
    };
    struct ThreadState {
        ThreadTarget target; // 原worker核验的同一实例与owner身份。
        std::uint64_t requestRevision = 0; // 接纳请求与实际动作完成分别回报。
        std::uint64_t appliedRevision = 0;
        bool active = false;
        bool pausedRequested = false;
        bool suspendOwned = false; // 仅本轮取得的一次SuspendThread责任，不代表所有暂停来源。
        bool cleanupPending = false;
        bool exited = false;
        bool canPause = false;
        bool canResume = false;
        bool canStopTracking = false; // 原worker实际就绪且当前未排除才能取消。
        bool canResumeTracking = false;
        std::uint32_t trackingError = kThreadTrackingError; // 能力缺口，不覆盖error/firstError动作结果。
        std::string trackingStage = kThreadTrackingStage; // 三端使用同一明确unsupported原因。
        ThreadRecovery recovery = ThreadRecovery::ReselectCurrentOwner; // 原worker按真实责任发布已有恢复入口。
        bool trackingRequested = true; // 意图与实际范围分别发布，不把请求接纳当作已应用。
        std::uint64_t trackingRequestRevision = 0; // 本强线程最近一次明确范围请求，0表示仅查询/暂停。
        std::uint64_t trackingAppliedRevision = 0; // 原worker实际改变范围后确认，与挂起动作修订独立。
        bool tracking = false; // 当前原scope实际允许该强线程。
        bool trackingExcluded = false; // 当前强线程仍有开放排除；未Ready或会话结束不能冒充已取消。
        bool trackingControlSupported = false; // 由原worker提供范围账及就绪回读后才为true。
        bool sourceScopeIncomplete = false; // Agent范围未确认或原生页保护不可逐线程撤销；无TID来源另保留Unknown。
        std::function<bool(bool)> requestTracking; // 原控制器弱引用回调，只投递意图；Qt/Light复用现有状态回读链。
        std::function<bool()> requestQuery; // 明确重新选择失败实例时投递新Query，不能被端侧旧意图永久去重。
        std::uint32_t error = 0; // 最近应用错误，后续成功不删除firstError。
        std::uint32_t firstError = 0;
        std::string stage = "thread-control-unresolved";
    };
    using ThreadKey = std::tuple<std::string, std::string, std::string, std::string,
        std::uint32_t, std::uint64_t, std::uint32_t, std::uint64_t>;

    static ThreadKey Key(const ThreadTarget& target)
    {
        return {target.sampleId, target.sessionId, target.epoch, target.backendInstanceId,
            target.pid, target.processCreation, target.tid, target.threadCreation}; // 完整身份参与匹配，不能按TID跨代授权。
    }

    // UI只发布拥有型意图；原worker再打开并核验强线程，不调用进程Pause或改动全局/成员意图。
    bool PublishThread(std::uint64_t revision, const ThreadTarget& target, ThreadAction action)
    {
        if (!revision || target.pid <= 4 || !target.processCreation || !target.tid || !target.threadCreation ||
            target.sampleId.empty() || target.sessionId.empty() || target.epoch.empty() || target.backendInstanceId.empty() ||
            (action != ThreadAction::Query && action != ThreadAction::Pause && action != ThreadAction::Resume &&
                action != ThreadAction::StopTracking && action != ThreadAction::ResumeTracking)) return false;
        const std::lock_guard lock(mutex_);
        if (closed_) return false;
        const auto member = states_.find({target.pid, target.processCreation}); // 入口即拒绝已停止或换owner的请求。
        if (member == states_.end() || !member->second.active || !member->second.tracking ||
            !member->second.trackingRequested || member->second.cleanupPending ||
            member->second.sampleId != target.sampleId || member->second.sessionId != target.sessionId ||
            member->second.epoch != target.epoch || member->second.backendInstanceId != target.backendInstanceId) return false;
        const auto key = Key(target);
        const auto previous = threadIntents_.find(key);
        if (previous != threadIntents_.end() && revision <= previous->second.revision) return false;
        ThreadIntent next{target, revision, action, previous != threadIntents_.end() && previous->second.paused};
        next.tracking = previous == threadIntents_.end() || previous->second.tracking;
        next.trackingRevision = previous == threadIntents_.end() ? 0 : previous->second.trackingRevision;
        next.pauseRevision = previous == threadIntents_.end() ? 0 : previous->second.pauseRevision;
        if (action == ThreadAction::Pause) next.paused = true;
        if (action == ThreadAction::Resume) next.paused = false;
        if (action == ThreadAction::Pause || action == ThreadAction::Resume) next.pauseRevision = revision;
        if (action == ThreadAction::StopTracking) next.tracking = false;
        if (action == ThreadAction::ResumeTracking) next.tracking = true;
        if (action == ThreadAction::StopTracking || action == ThreadAction::ResumeTracking)
        {
            next.trackingRevision = revision; // 同一槽位仍只保留最新意图，两类责任分别确认。
        }
        threadIntents_.insert_or_assign(key, std::move(next));
        return true;
    }

    // 输入冻结的八字段目标和追踪意图；只分配原线程修订，worker仍负责全部现场核验与应用。
    bool RequestThreadTracking(const ThreadTarget& target, bool tracking)
    {
        std::uint64_t revision = 0; // 锁外Publish若遇到竞争新修订会拒绝，不覆盖它。
        {
            const std::lock_guard lock(mutex_);
            const auto key = Key(target); // 包含原owner，不能借新owner补齐旧菜单。
            const auto state = threadStates_.find(key);
            if (closed_ || state == threadStates_.end() || !state->second.active ||
                !(tracking ? state->second.canResumeTracking : state->second.canStopTracking)) return false;
            const auto intent = threadIntents_.find(key);
            revision = intent == threadIntents_.end() ? state->second.requestRevision : intent->second.revision;
            if (revision > state->second.requestRevision || revision == UINT64_MAX) return false;
        }
        return PublishThread(revision + 1, target, tracking ? ThreadAction::ResumeTracking : ThreadAction::StopTracking);
    }

    // 输入用户重新选择的完整强线程；仅失败状态可重查，返回值只表示新Query已接纳。
    bool RetryThreadQuery(const ThreadTarget& target)
    {
        std::uint64_t revision = 0; // 锁外Publish仍复查owner和单调修订，不覆盖竞争请求。
        {
            const std::lock_guard lock(mutex_);
            const auto key = Key(target); // 历史线程不能补齐新owner身份。
            const auto state = threadStates_.find(key);
            if (closed_ || state == threadStates_.end() || state->second.exited || state->second.cleanupPending ||
                (!state->second.error && (!state->second.trackingError || state->second.trackingError == ERROR_IO_PENDING))) return false;
            const auto intent = threadIntents_.find(key); // 已有新意图尚未回读时不再叠加Query。
            revision = intent == threadIntents_.end() ? state->second.requestRevision : intent->second.revision;
            if (revision > state->second.requestRevision || revision == UINT64_MAX) return false;
        }
        return PublishThread(revision + 1, target, ThreadAction::Query);
    }

    std::vector<ThreadIntent> ReadThreadIntents() const
    {
        const std::lock_guard lock(mutex_); // 原worker锁外执行现场操作，不持锁Suspend或Resume。
        std::vector<ThreadIntent> result;
        for (const auto& [key, intent] : threadIntents_) result.push_back(intent);
        return result;
    }
    std::optional<ThreadState> ReadThreadState(const ThreadTarget& target) const
    {
        const std::lock_guard lock(mutex_); // 端侧只读typed事实，未查询的线程返回nullopt。
        const auto found = threadStates_.find(Key(target));
        return found == threadStates_.end() ? std::nullopt : std::optional<ThreadState>{ProjectThread(found->second)};
    }
    std::vector<ThreadState> ReadThreads() const
    {
        const std::lock_guard lock(mutex_);
        std::vector<ThreadState> result;
        for (const auto& [key, state] : threadStates_) result.push_back(ProjectThread(state));
        return result;
    }
    void PublishThreadStates(std::vector<ThreadState> states)
    {
        const std::lock_guard lock(mutex_); // 原worker完整发布；结束后保留事实但不得恢复动作资格。
        threadStates_.clear();
        for (auto& state : states)
        {
            // 回调只弱引用本采样控制器；页面销毁或关闭后不会续命worker或执行现场动作。
            const auto weak = weak_from_this();
            const auto target = state.target; // 回调冻结完整强身份，不读取后来选中的对象。
            state.requestTracking = [weak, target](bool tracking) {
                const auto control = weak.lock();
                return control && control->RequestThreadTracking(target, tracking);
            };
            state.requestQuery = [weak, target] {
                const auto control = weak.lock(); // 只延续本采样弱引用，不拥有worker生命周期。
                return control && control->RetryThreadQuery(target);
            };
            if (closed_)
            {
                state.active = state.canPause = state.canResume = false;
                state.canStopTracking = state.canResumeTracking = false;
                state.requestTracking = {};
                state.requestQuery = {};
                state.recovery = state.suspendOwned ? ThreadRecovery::AwaitCleanup : ThreadRecovery::ViewInstanceDetails;
            }
            const auto key = Key(state.target); // 先冻结键，不能依赖emplace参数求值顺序读取已移动的target。
            threadStates_.emplace(key, std::move(state));
        }
    }

    // 输入新修订和暂停意图，接纳返回true；旧修订不覆盖当前请求。
    bool Publish(std::uint64_t revision, bool paused)
    {
        const std::lock_guard lock(mutex_); // 同步发布两个字段，防止读到跨修订组合。
        if (closed_ || !revision || revision <= intent_.revision) {
            return false;
        }
        intent_.revision = revision;
        intent_.paused = paused;
        return true;
    }

    // 发布单成员最后意图，不调用原生owner；true仅表示接纳，实际Held/clean看原进度回执。
    // Pause/Resume只改本成员暂停；Stop/ResumeTracking只改追踪，不消费全局暂停。
    bool PublishMember(std::uint64_t revision, std::uint32_t pid, std::uint64_t creationFileTime,
        MemberAction action)
    {
        if (!revision || pid <= 4 || !creationFileTime ||
            (action != MemberAction::Pause && action != MemberAction::Resume &&
                action != MemberAction::StopTracking && action != MemberAction::ResumeTracking))
        {
            return false;
        }
        const std::lock_guard lock(mutex_); // 仅保护短小意图发布，不跨线程操作原生会话。
        if (closed_) return false;
        auto& member = members_[{pid, creationFileTime}]; // 不同创建代次独立保存意图。
        if (revision <= member.revision)
        {
            return false;
        }
        member.pid = pid;
        member.creationFileTime = creationFileTime;
        member.revision = revision;
        switch (action)
        {
        case MemberAction::Pause: member.paused = true; break;
        case MemberAction::Resume: member.paused = false; break;
        case MemberAction::StopTracking: member.tracking = false; break;
        case MemberAction::ResumeTracking: member.tracking = true; break;
        }
        return true;
    }

    // 返回拥有型快照；调用者不能持锁执行原生控制或文件读取。
    Intent Read() const
    {
        const std::lock_guard lock(mutex_); // 只保护短小内存复制，不等待目标线程。
        auto result = intent_; // 全局字段与全部成员字段在同一把锁内冻结。
        for (const auto& [identity, member] : members_)
        {
            result.members.push_back(member);
        }
        return result;
    }

    // UI只读纯内存拥有型副本；缺成员返回nullopt，严禁用JSON或历史目录补造资格。
    std::optional<MemberState> ReadMemberState(std::uint32_t pid, std::uint64_t creationFileTime) const
    {
        const std::lock_guard lock(mutex_);
        const auto found = states_.find({pid, creationFileTime});
        return found == states_.end() ? std::nullopt : std::optional<MemberState>{found->second};
    }

    std::vector<MemberState> ReadMembers() const
    {
        const std::lock_guard lock(mutex_);
        std::vector<MemberState> result;
        result.reserve(states_.size());
        for (const auto& [identity, state] : states_) result.push_back(state);
        return result;
    }

    // 仅原worker每轮应用后发布完整成员目录；替换时移除已不属于本轮的旧资格。
    void PublishMemberStates(std::vector<MemberState> states)
    {
        std::map<std::pair<std::uint32_t, std::uint64_t>, MemberState> next;
        for (auto& state : states)
        {
            const auto key = std::make_pair(state.pid, state.creationFileTime);
            next.emplace(key, std::move(state));
        }
        const std::lock_guard lock(mutex_);
        if (closed_)
        {
            for (auto& [identity, state] : next) Revoke(state);
        }
        states_.swap(next);
    }

    // 停止一开始就撤销全部资格，后续原worker仍可发布最终clean/错误，永远不能恢复active。
    void DeactivateMembers()
    {
        const std::lock_guard lock(mutex_);
        closed_ = true;
        executionEntries_.clear();
        executionRequests_.clear();
        for (auto& [key, state] : executionStates_)
        {
            if (state.completed) continue;
            state.completed = true;
            state.error = ERROR_OPERATION_ABORTED;
            state.stage = "execution-control-cancelled";
        }
        for (auto& [key, state] : interruptedExecutionStates_)
        {
            if (state.completed) continue;
            state.completed = true;
            state.error = ERROR_OPERATION_ABORTED;
            state.stage = "execution-control-cancelled";
        }
        for (auto& [identity, state] : states_) Revoke(state);
        for (auto& [identity, state] : threadStates_)
        {
            // 先撤销全部动作资格；自有挂起交原worker归还，不能保留旧的“可恢复”用户动作。
            state.active = state.canPause = state.canResume = state.canStopTracking = state.canResumeTracking = false;
            state.requestTracking = {}; // 关闭时立即撤回可调用入口，历史值仍只读保留。
            state.requestQuery = {};
            state.recovery = state.suspendOwned ? ThreadRecovery::AwaitCleanup : ThreadRecovery::ViewInstanceDetails;
        }
        for (auto& [requestId, state] : targetStates_)
        {
            state.active = false; // 最终结果可读，绝不能借历史Ready授权新一轮。
            if (state.stage == ApiTargetStage::Queued)
            {
                state.stage = ApiTargetStage::Cancelled;
                state.error = ERROR_OPERATION_ABORTED;
            }
        }
    }

private:
    // 已持mutex_时按最新接纳意图投影只读状态；worker未见新修订期间撤销旧菜单资格。
    // 输入worker事实，返回值副本；不修改已应用修订，不调用现场动作。
    ThreadState ProjectThread(ThreadState state) const
    {
        const auto intent = threadIntents_.find(Key(state.target)); // 查找同一完整线程/owner身份。
        if (intent != threadIntents_.end() && intent->second.revision > state.requestRevision)
        {
            state.requestRevision = intent->second.revision;
            state.pausedRequested = intent->second.paused;
            state.trackingRequested = intent->second.tracking;
            state.trackingRequestRevision = intent->second.trackingRevision;
            state.canPause = state.canResume = state.canStopTracking = state.canResumeTracking = false;
        }
        return state;
    }

    static void Revoke(MemberState& state)
    {
        state.active = false;
        state.canPause = state.canResume = state.canStopTracking = state.canResumeTracking = false;
        state.heldThreads.clear(); // 保留历史结果，但历史线程身份不再作为当前动作资格。
    }
    mutable std::mutex mutex_; // 发布端与原采集worker间的唯一同步责任。
    Intent intent_; // 本轮最后接纳意图，销毁后不影响下一轮采样。
    std::map<std::pair<std::uint32_t, std::uint64_t>, MemberIntent> members_; // 本轮原worker共享的强实例意图。
    std::map<std::pair<std::uint32_t, std::uint64_t>, MemberState> states_; // 原worker发布的typed实际结果。
    bool closed_ = false; // 本轮对象停止后不重用，避免迟到快照恢复授权。
    std::vector<ApiTargetRequest> targetRequests_; // 待原worker消费的同采样请求，不在UI执行现场动作。
    std::map<std::uint64_t, ApiTargetState> targetStates_; // 唯一请求结果，防止重复注入。
    std::map<std::uint64_t, bool> targetReleases_; // 用户放行不调用现场动作，不自动归还其它暂停责任。
    std::map<ThreadKey, ThreadIntent> threadIntents_; // 同一原worker的线程请求，不另设执行线程。
    std::map<ThreadKey, ThreadState> threadStates_; // 线程能力及独立一次挂起的实际应用状态。
    std::vector<ExecutionRequest> executionRequests_;
    std::map<std::string, ExecutionState> executionStates_; // 按原backend保留最新明确动作回执。
    std::map<std::string, ExecutionState> interruptedExecutionStates_; // 取消在途时保留原步进修订，同Close发布终态。
    std::vector<ks::cli::behavior_analysis::control::ExecutionGroupSessionEntry> executionEntries_;
};

} // namespace Ksword::BehaviorAnalysis
