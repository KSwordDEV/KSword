#include "LightDataWatchSession.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/OwnedExecutionGroup.h" // 复用原owner完整票据匹配，不另造部分绑定比较。

#include "../../Ui/BackgroundWork.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectApiCheckpoint.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis {

// 与页面共用写后资格，只读取原owner已经发布的完整快照。
bool LightDataWatchCanFollowImageExecution(const ks::cli::behavior_analysis::control::NativeControlResult& state)
{
    namespace native = ks::cli::behavior_analysis::control;
    return state.attached && state.status == native::NativeControlStatus::Held && state.group &&
        !state.group->historical && state.group->state == native::GroupState::HeldComplete &&
        native::DataWatchHeldStop(state) && state.breakpoint && state.breakpoint->imageWritePages &&
        state.breakpoint->state == native::NativeBreakpointState::Held && state.breakpoint->imageWrite &&
        state.breakpoint->imageWrite->completed; // 写前即使已有完整票据也不能转换。
}

void LightDataWatchSession::BindCapture(const std::shared_ptr<LightNativeControlPort>& port)
{
    capturePort_ = port;
}

LightCaptureExecutionSnapshot LightDataWatchSession::ReadCaptureExecution() const
{
    const auto port = capturePort_.lock();
    return port ? port->ReadExecution() : LightCaptureExecutionSnapshot{};
}

bool LightDataWatchSession::HasCaptureOwner(DWORD pid, std::uint64_t creation) const
{
    const auto port = capturePort_.lock();
    return port && port->HasCaptureOwner(pid, creation);
}

bool LightDataWatchSession::SubmitCaptureExecution(Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionRequest& request)
{
    const auto port = capturePort_.lock();
    if (retiring_ || ReadStatus().active || !port) return false;
    return port->SubmitExecution(request);
}

// 纯值映射复用于最近命中和当前/历史停点正文；不从写入变化、API创建或当前线程数推算来源。
std::optional<ks::cli::behavior_analysis::control::NativeThreadEnrollment> LightDataWatchThreadEnrollment(
    const ks::cli::behavior_analysis::control::NativeControlResult& state)
{
    if (!state.pending || !state.responsibility || !state.threadEnrollment ||
        state.responsibility->event != state.pending->event)
    {
        return std::nullopt;
    }
    const auto thread = std::find_if(state.frozenThreads.begin(), state.frozenThreads.end(), [&](const auto& member)
    {
        return member.identity == state.responsibility->actualEventThread &&
            member.tid == state.pending->tid && member.creationTime;
    }); // 事件责任中的强线程必须仍能对应同次冻结成员。
    const auto& source = *state.threadEnrollment; // 已知0原样保留，缺来源只返回nullopt。
    if (thread == state.frozenThreads.end() || source.thread.identity != thread->identity ||
        source.thread.tid != thread->tid || source.thread.creationTime != thread->creationTime)
    {
        return std::nullopt;
    }
    return source;
}

namespace {

using namespace ks::cli::behavior_analysis::control;
using NativeStopSnapshot = std::shared_ptr<const NativeControlResult>;
namespace rules = Ksword::BehaviorAnalysis::Rules;

std::wstring Widen(std::string_view text) { return {text.begin(), text.end()}; }

const EventResponsibility* WritableStop(const NativeControlResult& result) {
    const auto& group = result.group;
    const auto& event = result.pending;
    const auto& responsibility = result.responsibility;
    if (!result.attached || !group || group->historical || !group->origin ||
        group->origin->phase != StopPhase::DataWriteObserved || !result.breakpointHit || !result.breakpointHit->dataChange ||
        !event || !event->ledgerOwned || event->continuationIndeterminate || !responsibility ||
        (responsibility->state != EventState::Held && responsibility->state != EventState::Retryable) ||
        responsibility->event != event->event || responsibility->groupId != group->groupId) return nullptr;
    return &*responsibility;
}

// 输入当前原生事件与已核对责任，输出写入或执行命中的冻结身份；不读取新的线程列表。
LightDataWatchHit DescribeHit(const NativeControlResult& result, const EventResponsibility& stop) {
    const auto& change = result.breakpointHit->dataChange; // 执行入口保留空值，不冒充写入变化。
    const auto origin = std::find_if(result.frozenThreads.begin(), result.frozenThreads.end(), [&](const auto& thread) {
        return thread.identity == stop.actualEventThread && thread.tid == result.pending->tid;
    });
    return {Widen(stop.stopId) + L" · 修订 " + std::to_wstring(result.group->stateRevision) + L" · 停止组 " +
        Widen(stop.groupId) + L" · 事件 " + Widen(stop.event.backendInstanceId) + L" / " + std::to_wstring(stop.event.serial),
        result.pending->tid, origin == result.frozenThreads.end() ? 0 : origin->creationTime,
        change ? change->changedByteMask : 0, LightDataWatchThreadEnrollment(result),
        !change.has_value(), result.breakpointHit->address};
}

bool Terminal(const NativeControlResult& result) {
    if (!result.clean || result.attached) return false;
    return result.status == NativeControlStatus::Rejected || result.status == NativeControlStatus::Closed ||
        result.status == NativeControlStatus::Detached || result.status == NativeControlStatus::Ended ||
        result.status == NativeControlStatus::Idle;
}

} // namespace

struct LightDataWatchSession::Shared {
    struct Command {
        NativeStopSnapshot pauseSession; // 原Armed显示副本，与继续/相机/API共用唯一命令槽。
        NativeStopSnapshot continueStop;
        std::optional<NativeStepMode> stepMode; // 非空表示按此模式释放同一个停止事件。
        NativeStopSnapshot cancelStep; // 仅携带待取消的冻结步进身份。
        NativeStopSnapshot memoryStop; // 显式读取或执行保存的原完整停点。
        std::optional<ks::cli::behavior_analysis::memory::Plan> memoryPlan; // 点击时范围草稿。
        std::shared_ptr<const ProcessMemorySnapshotResult> saveMemory; // 点击时不可变capture。
        bool saveExecution = false; // 不与普通条件Query混用。
        bool followExecution = false; // 独立转换动作借用continueStop授权，但不执行Continue。
        std::optional<std::uint64_t> imageExecutionAddress; // 明确入口与完整stop同次冻结，不借用原写范围起点。
        bool dumpMemory = false; // 相机读取和保存属于同一串行命令，中间不插入Continue或Query。
        std::optional<std::pair<std::uint64_t, std::uint64_t>> addRange; // 起点/字节随continueStop冻结，只借用命令槽。
        std::optional<Ksword::BehaviorAnalysis::NativeBoundApiRequest> api;
        Ksword::BehaviorAnalysis::NativeBoundApiTarget apiTarget;
        std::string apiSample;
        std::optional<LightPrivateExecutionCandidatesRequest> candidates;
        std::shared_ptr<const private_execution::PrivateExecutionRangeDraft> rangeOrigin;
        std::uint64_t closeAttempt = 0;
    };

    mutable std::mutex mutex;
    std::condition_variable changed;
    LightDataWatchSnapshot status;
    Command queued;
    std::uint64_t requestedClose = 0;
    std::uint64_t failedClose = 0;
    bool closeRequested = false;
    std::atomic_bool apiCancel = false; // 关闭线程只置位，原采集worker在排空后串行关闭native。
    std::weak_ptr<Ui::BackgroundCleanup> retirement; // Registration ownership stays with the registry.

    // 线程仅接收本次启动的冻结参数和表达式；完成后发布实际清退结果。
    void Run(const LightDataWatchRequest& request, rules::PreparedPredicate condition);

    Command TakeCommand() {
        using namespace std::chrono_literals;
        std::unique_lock lock(mutex);
        changed.wait_for(lock, 100ms, [&] { return queued.closeAttempt || queued.pauseSession || queued.continueStop || queued.cancelStep ||
            queued.memoryStop || queued.saveMemory || queued.api || queued.candidates; });
        return std::exchange(queued, {});
    }

    void RecordCleanupFailure(std::uint64_t attempt) {
        {
            std::lock_guard lock(mutex);
            failedClose = attempt;
        }
        changed.notify_all();
    }

    bool Retire() {
        std::unique_lock lock(mutex);
        if (!status.active) return true;
        apiCancel.store(true); // 原后台清退入口也取消在途API，不等待有限区间自然结束。
        const auto attempt = ++requestedClose;
        queued.closeAttempt = attempt;
        status.state = LightDataWatchState::Closing;
        changed.notify_all();
        changed.wait(lock, [&] { return !status.active || failedClose >= attempt; });
        return !status.active;
    }

    // 调用者已持mutex，同本轮归档值一起原子发布；只为确切可继续事件生成UI令牌。
    void Publish(NativeControlResult result, const DataWatchConditionReport& condition,
        bool terminal, bool commandCompleted, bool cleanupFailed, bool withoutCondition = false) {
        if (!status.pid && result.pid && result.processCreationTime) {
            status.pid = result.pid;
            status.creation = result.processCreationTime;
        }
        if (result.breakpoint) status.enrolledThreads = result.breakpoint->enrolledThreads;
        status.binding = result.breakpoint;
        status.nativeTarget = {result.pid, result.processCreationTime, result.attached};
        status.stopReason = result.stopReason;
        status.nativeClean = result.clean;
        if (result.firstRecoveryFailure) status.firstRecoveryFailure = result.firstRecoveryFailure;
        if (result.retirement) status.retirement = result.retirement;
        if (result.armedPause) status.armedPause = result.armedPause; // 普通回读/命令拒绝不擦除独立暂停回执。
        const auto& armed = status.displayedSession;
        if (!closeRequested && CanPauseDataWatchSession(result)) {
            if (!armed || !OwnedExecutionGroup::MatchesPause(*armed, result) ||
                (armed->armedPause ? armed->armedPause->request.requestId : std::string{}) !=
                    (result.armedPause ? result.armedPause->request.requestId : std::string{})) {
                status.displayedSession = std::make_shared<const NativeControlResult>(result);
            }
        } else status.displayedSession.reset();
        status.condition = condition;
        status.step = result.step;
        if (!closeRequested && result.step && result.step->state == NativeStepState::Running &&
            OwnedExecutionGroup::MatchesStep(result, result)) {
            if (!status.displayedStep || !OwnedExecutionGroup::MatchesStep(*status.displayedStep, result)) {
                status.displayedStep = std::make_shared<const NativeControlResult>(result); // 同回合完整控制值，不能用历史step拼当前owner。
            }
        } else status.displayedStep.reset();
        status.nativeStage = result.stage; // 保留实际后端stage，成功和受限推进均有来源。
        status.executionFollow = result.executionFollow; // 只增加操作回执，不改写lastHit中的原写入事实。
        if (result.imageExecutionFollow) status.imageExecutionFollow = result.imageExecutionFollow; // 普通回读不擦除转换结果。
        if (result.executionRange) status.executionRange = result.executionRange; // 普通轮询不擦掉最近范围事务回执。
        const auto* stop = DataWatchHeldStop(result); // 写入、执行、步进及精确ManualPause共用原owner停止资格。
        status.conditionStopObservation.reset();
        status.conditionEvaluationSkipped = false;
        if (stop && result.stopReason != NativeStopReason::ManualPause && !IsDataWatchStepStop(result) &&
            !status.request.condition.empty()) {
            const auto& decision = condition.last;
            const bool matchingFinalTrue = decision && result.group && decision->event == stop->event &&
                decision->groupId == stop->groupId && decision->stateRevision == result.group->stateRevision &&
                decision->evaluation.truth == rules::Truth::True &&
                decision->evaluation.fault == rules::EvaluationFault::None && !decision->failureStage;
            if (!matchingFinalTrue) {
                // API只读查询可能观察到新停点；同事件、组和修订的条件结果确认前只保留观察身份。
                status.conditionStopObservation = std::make_shared<const NativeControlResult>(result);
                status.conditionEvaluationSkipped = withoutCondition;
                stop = nullptr;
            }
        }
        // DataWatchHeldStop也识别恢复快照中的责任；发布操作令牌仍须原状态明确Held且无未决释放。
        if (result.status != NativeControlStatus::Held || cleanupFailed ||
            (failedClose && failedClose == requestedClose) || (condition.last && condition.last->failureStage)) {
            stop = nullptr;
        }
        const auto& prior = status.displayedStop;
        const auto& last = status.lastDisplayedStop; // 操作资格临时撤销不改变最近真实事件的身份。
        const bool newEvent = stop && (!last || last->responsibility->event != stop->event ||
            last->responsibility->stopId != stop->stopId); // 真实事件变化与同Held绑定变化分别判断。
        const bool newStop = stop && !closeRequested && (!prior || !OwnedExecutionGroup::Matches(*prior, result) ||
            (prior->breakpoint && result.breakpoint &&
                (prior->breakpoint->writeWatchBytes != result.breakpoint->writeWatchBytes ||
                    prior->breakpoint->imageWrite.has_value() != result.breakpoint->imageWrite.has_value() ||
                    (prior->breakpoint->imageWrite && result.breakpoint->imageWrite &&
                        (prior->breakpoint->imageWrite->sequence != result.breakpoint->imageWrite->sequence ||
                            prior->breakpoint->imageWrite->completed != result.breakpoint->imageWrite->completed)))));
        if (newStop) {
            if (result.breakpoint && result.breakpoint->imageWritePages && result.breakpoint->imageWrite) {
                status.lastImageWriteStop = std::make_shared<const NativeControlResult>(result); // 独立保留最近映像写阶段的原owner快照。
            }
            if (newEvent && result.stopReason != NativeStopReason::ManualPause &&
                (WritableStop(result) || (!IsDataWatchStepStop(result) && result.breakpointHit))) {
                status.lastHit = DescribeHit(result, *stop); // 写入与执行分别标记，普通step不伪造进入尝试。
            }
            status.displayedStop = std::make_shared<NativeControlResult>(result); // 同Held重绑刷新完整操作票据，参数草稿和旧事实不变。
            status.lastDisplayedStop = status.displayedStop; // 同一事件的寄存器与完整停点一起保留，不另行Query。
        } else if (!stop || closeRequested) {
            status.displayedStop.reset();
        }
        if (commandCompleted) status.continuing = false;

        if (result.win32Error || cleanupFailed) {
            // 结论在前，内部阶段名与 Win32 错误码放在末尾括号里。
            status.diagnostic = cleanupFailed ? L"结束并恢复没有确认完成（阶段 " : L"最近一次操作失败（阶段 ";
            status.diagnostic += Widen(result.stage);
            if (result.win32Error) status.diagnostic += L"，Win32 " + std::to_wstring(result.win32Error);
            status.diagnostic += L"）";
        } else if (commandCompleted || terminal || newStop) {
            status.diagnostic.clear();
        }

        if (terminal) {
            switch (result.status) {
            case NativeControlStatus::Closed:
            case NativeControlStatus::Detached: status.state = LightDataWatchState::Closed; break;
            case NativeControlStatus::Ended: status.state = LightDataWatchState::Exited; break;
            case NativeControlStatus::Idle: status.state = closeRequested ? LightDataWatchState::Cancelled : LightDataWatchState::Failed; break;
            default: status.state = LightDataWatchState::Failed; break;
            }
        } else if (cleanupFailed || (failedClose && failedClose == requestedClose) ||
            result.status == NativeControlStatus::RecoveryRequired ||
            (!result.clean && condition.last && condition.last->failureStage)) {
            status.state = LightDataWatchState::RecoveryRequired;
        } else if (closeRequested || result.status == NativeControlStatus::ClosePending) {
            status.state = LightDataWatchState::Closing;
        } else if (status.conditionStopObservation) {
            status.state = LightDataWatchState::Held; // 原生观察到停止，但未获最终条件结果，不授予操作资格。
        } else if (stop) {
            status.state = LightDataWatchState::Held;
        } else if (result.step && result.step->state == NativeStepState::Running) {
            status.state = LightDataWatchState::Stepping;
        } else if (result.breakpoint && result.breakpoint->state == NativeBreakpointState::Armed) {
            status.state = LightDataWatchState::Armed;
        } else if (result.breakpoint && result.breakpoint->state == NativeBreakpointState::Installing &&
            result.breakpoint->waitingForModule) {
            // 初次等待和主动暂停后继续都回到安装中，不沿用旧Held或Armed状态。
            status.state = LightDataWatchState::Starting;
        }
    }
};

void LightDataWatchSession::Shared::Run(const LightDataWatchRequest& request, rules::PreparedPredicate condition) {
    std::optional<OwnedDataWatchSession> backend; // 初始化失败尚无原生责任，必须在线程内发布失败。
    try {
        backend.emplace();
    } catch (...) {
        std::lock_guard lock(mutex);
        status.state = LightDataWatchState::Failed;
        status.diagnostic = L"监视没有开始：初始化失败，目标未启动也未附加。";
        status.active = false;
        changed.notify_all();
        return;
    }
    LightNativeStopArchive archive; // 与原session同一串行worker持有，清退后释放项目租约。
    NativeControlResult currentState; // 保存内存时沿用最近控制快照，不能用默认Idle冒充清退。
    auto effectiveSource = request.condition; // 原worker保留实际冻结条件，后续Query回执沿用。
    std::uint64_t closeAttempt = 0;
    bool start = true;
    while (backend) {
        const auto command = start ? Command{} : TakeCommand();
        try {
            NativeControlResult result;
            std::wstring dumpDiagnostic; // 与本轮capture/归档值一起发布，避免新回执配上旧memory。
            std::shared_ptr<const Ksword::BehaviorAnalysis::NativeBoundApiResult> apiResult;
            if (std::exchange(start, false)) {
                bool cancelled = false;
                {
                    std::lock_guard lock(mutex);
                    cancelled = closeRequested;
                }
                if (!cancelled) {
                    if (archive.Prepare(request.projectDirectory, request.openExistingProject) &&
                        archive.ValidateImageDefinition(request.definitionId, request.definitionProjectId, request.executable,
                            request.imageRva, effectiveSource, condition)) {
                        // 模块附加优先于旧启动分支，沿用本worker、项目采样及唯一原生所有者。
                        result = request.suspendedImageLaunch
                            ? backend->StartSuspendedImage(request.executable, request.imageRva,
                                std::move(condition), archive.SampleId())
                            : request.imageExecutionAttachment
                            ? backend->AttachImageExecution(request.targetPid, request.targetCreationFileTime,
                                request.executable, request.imageRva, request.exportName, std::move(condition),
                                archive.SampleId(), archive.ImageSha256(), true) // 未加载模块由原owner等待真实事件，核验散列后设点。
                            : request.privateAddress
                            ? backend->AttachPrivateAddress(request.targetPid, request.targetCreationFileTime,
                                request.privateAddress, request.bytes, std::move(condition), archive.SampleId(), request.privateRangeBytes,
                                false, 0, 0, request.imageWritePages)
                            : request.privateExecution
                            ? backend->StartPrivateExecution(request.executable, request.exportName,
                                std::move(condition), archive.SampleId())
                            : backend->Start(request.executable, request.exportName, request.bytes,
                                std::move(condition), request.indirect, archive.SampleId());
                    } else {
                        result.status = NativeControlStatus::Rejected;
                        result.stage = "light-data-watch-project-failed";
                        result.win32Error = archive.ProjectView().projectResult.nativeError;
                    }
                }
            } else if (command.closeAttempt) {
                closeAttempt = command.closeAttempt;
                (void)archive.DrainExceptions(*backend, true); // 显式关闭先恢复旧事务，不以失败跳过原生清退。
                result = backend->Close();
            } else if (command.pauseSession) {
                result = backend->Pause(*command.pauseSession); // 原owner主动下断，不Continue、不打开合作Gate。
            } else if (command.continueStop) {
                result = command.addRange ? backend->AddPrivateExecutionRange(*command.continueStop, command.addRange->first, command.addRange->second)
                    : command.imageExecutionAddress ? backend->FollowImageExecution(*command.continueStop, *command.imageExecutionAddress)
                    : command.followExecution ? backend->FollowPrivateExecution(*command.continueStop)
                    : command.stepMode ? backend->Step(*command.continueStop, *command.stepMode)
                    : backend->Continue(*command.continueStop);
            } else if (command.cancelStep) {
                result = backend->CancelStep(*command.cancelStep);
            } else if (command.candidates) {
                archive.ReadExecutionCandidates(*command.candidates); // 原writer/document/sample的只读投影，不生成新租约。
                result = currentState; // 候选读取本身不触发条件自动继续或其它控制。
            } else if (command.api) {
                result = backend->QueryWithoutCondition(); // 真实目标回读不ApplyCondition、不开Gate、不自动Continue。
                const Ksword::BehaviorAnalysis::NativeBoundApiTarget target{result.pid, result.processCreationTime, result.attached};
                if (archive.SampleId() != command.apiSample || !target.attached || target.pid != command.apiTarget.pid ||
                    target.creationFileTime != command.apiTarget.creationFileTime) {
                    Ksword::BehaviorAnalysis::NativeBoundApiResult rejected;
                    rejected.request = *command.api;
                    rejected.nativeTarget = target;
                    rejected.sampleId = command.apiSample;
                    rejected.rejection = Ksword::BehaviorAnalysis::NativeBoundApiRejection::NativeUnavailable;
                    rejected.admission = {Ksword::BehaviorAnalysis::ProjectError::InvalidArgument, 0, "lightNativeApiSessionChanged"};
                    apiResult = std::make_shared<const Ksword::BehaviorAnalysis::NativeBoundApiResult>(std::move(rejected));
                } else {
                    archive.CaptureApi(*command.api, target, apiCancel,
                        [this](const Ksword::BehaviorAnalysis::NativeBoundApiProgress& progress) {
                            // 与原ReadStatus共用小型值锁；不查询native、不调用GUI、不创建控制线程。
                            const auto snapshot = std::make_shared<const Ksword::BehaviorAnalysis::NativeBoundApiProgress>(progress);
                            std::lock_guard lock(mutex); // 原采集在锁外执行，因此关闭请求始终可以置位取消。
                            status.apiStartup = snapshot;
                        },
                        [this](const Ksword::BehaviorAnalysis::SampleInfo& sample,
                            const Ksword::BehaviorAnalysis::ProjectApiCheckpoint& checkpoint,
                            const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt& rules) {
                            // 只接受当前项目采样的提交回调，旧采样不能覆盖页面已确认的来源。
                            std::lock_guard lock(mutex);
                            if (sample.sampleId != status.memoryProject.sampleId) return;
                            status.apiCheckpoint = std::make_shared<const Ksword::BehaviorAnalysis::ProjectApiCheckpoint>(checkpoint);
                            status.apiRules = std::make_shared<const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt>(rules);
                        },
                        [this](const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt& transfers) {
                            // 转移回执已经由同一writer裁剪，页面只保存不可变值，不重新匹配原包。
                            std::lock_guard lock(mutex);
                            status.apiTransfers = std::make_shared<const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt>(transfers);
                        });
                    apiResult = archive.ApiView();
                    result = backend->QueryWithoutCondition(); // 采集期间可能真实命中；回投实际native状态，不ApplyCondition/自动Continue。
                }
            } else if (command.memoryStop) {
                if (command.saveExecution) {
                    archive.SaveExecution(*backend, *command.memoryStop);
                } else if (command.memoryPlan) {
                    const auto previous = archive.Latest(); // 冻结旧结果身份，读取失败绝不保存它。
                    archive.Capture(*backend, *command.memoryStop, *command.memoryPlan);
                    if (command.dumpMemory) {
                        const auto captured = archive.Latest(); // 只取得紧接Capture生成的完整capture。
                        if (!captured || captured == previous || !captured->snapshot || !captured->snapshot->round ||
                            captured->snapshot->round->pages.empty()) {
                            dumpDiagnostic = L"内存转储没有读到可保存的数据，未保存（之前的内存快照也没有被拿来代替）。";
                        } else {
                            archive.SaveMemory(captured); // 保留读前/读后停点及缺页，不要求completeRange为真。
                            const auto view = archive.ProjectView();
                            dumpDiagnostic = view.projectResult && view.archive && view.archive->verified && view.archiveSource == captured
                                ? L"内存转储已保存到项目。" : L"内存已读取，但没有确认保存成功；请查看完整记录里的保存结果。";
                        }
                        if (captured && captured != previous) {
                            dumpDiagnostic += L"（读取阶段 " + Widen(captured->stage) + L"，Win32 " + std::to_wstring(captured->win32Error) + L"）";
                        }
                    }
                }
                result = *command.memoryStop; // 不经ApplyCondition或Continue，原stop仅供显示。
            } else if (command.saveMemory) {
                archive.SaveMemory(command.saveMemory);
                result = currentState; // 即使目标已继续运行，也不产生额外Query条件副作用。
            } else {
                result = closeAttempt ? backend->Close() : backend->Query(); // 初次ClosePending仍在途，持续原关闭回读直到clean或明确恢复失败。
            }

            const bool archiveReady = archive.DrainExceptions(*backend, false,
                result.clean && !result.attached); // 普通轮询和Close后排空，retired只来自真实clean。
            const bool terminal = Terminal(result) && archiveReady && archive.ExceptionsComplete();
            currentState = result;
            const bool cleanupFailed = closeAttempt && !terminal &&
                (result.status != NativeControlStatus::ClosePending || !archiveReady);
            {
                std::lock_guard lock(mutex); // 读取及保存完成后同回合发布不可变capture。
                status.memoryProject = archive.ProjectView();
                status.request.condition = effectiveSource; // 显示实际继承条件，不能将空手填误报为无条件。
                status.projectId = archive.ProjectId();
                status.candidates = archive.CandidateView();
                if (command.candidates) status.candidatesDiagnostic.clear();
                if (command.addRange) status.executionRangeOrigin = command.rangeOrigin;
                status.memory = archive.Latest();
                status.execution = archive.ExecutionView();
                status.launch = backend->LaunchReceipt(); // 只回读启动核心，不由Armed猜测首次Resume或Agent状态。
                if (command.dumpMemory) status.memoryDumpDiagnostic = std::move(dumpDiagnostic);
                if (command.api) {
                    status.apiCapturing = false;
                    status.api = std::move(apiResult);
                    status.apiStartup.reset(); // 最终回执接替阶段，不把Ready误显示成完整区间。
                    status.apiDiagnostic = status.api ? L"" : L"API 采集没有返回结果，不能算作完成。";
                }
                Publish(std::move(result), backend->ConditionReport(), terminal,
                    command.pauseSession != nullptr || command.continueStop != nullptr || command.cancelStep != nullptr || command.memoryStop != nullptr ||
                         command.saveMemory != nullptr || command.api.has_value() || command.candidates.has_value(),
                    cleanupFailed || !archiveReady, command.api.has_value());
            }
            if (terminal) backend.reset(); // The terminal value proves native obligations are clear.
            if (cleanupFailed) RecordCleanupFailure(std::exchange(closeAttempt, 0));
        } catch (...) {
            {
                std::lock_guard lock(mutex);
                status.continuing = false;
                status.displayedStop.reset();
                status.displayedSession.reset();
                status.displayedStep.reset(); // 异常撤销动作资格，已显示的历史步进回执仍独立保留。
                status.state = LightDataWatchState::RecoveryRequired;
                status.diagnostic = L"后台操作失败；请点“结束并恢复”，再查看完整记录里的结束结果。";
                // 自动继续调用抛出前，共享owner已登记判断及未确认释放；异常同样发布这份最新账。
                status.condition = backend->ConditionReport();
                status.request.condition = effectiveSource;
                const auto& decision = status.condition.last; // 不重查目标、不重求值、不重发同事件Continue。
                if (decision && decision->failureStage) {
                    status.nativeStage = decision->failureStage;
                    status.diagnostic = L"条件判定后自动继续没有成功；请点“结束并恢复”（阶段 " + Widen(decision->failureStage) + L"，Win32 " +
                        std::to_wstring(decision->releaseError) + L"）";
                }
                if (command.pauseSession) status.diagnostic = L"手动暂停出错，没有确认目标已停下；请点“结束并恢复”，再查看完整记录。";
                if (command.dumpMemory) status.memoryDumpDiagnostic = L"内存转储出错，没有保存（之前的内存快照也没有被拿来代替）；请查看完整记录。";
                if (command.api)
                {
                    status.apiCapturing = false;
                    status.apiStartup.reset(); // 异常不延续在途状态，旧最终回执继续保留。
                    status.apiDiagnostic = L"API 采集出错，采集、卸载和保存都没有确认完成；之前的结果保留。";
                }
                if (command.candidates) status.candidatesDiagnostic = L"读取候选出错；之前的结果保留，可以重新读取。";
            }
            if (closeAttempt) RecordCleanupFailure(std::exchange(closeAttempt, 0));
        }
    }
    archive.CloseProject(); // 同worker先释放writer，再向GUI与清退登记发布可重新启动。
    {
        std::lock_guard lock(mutex);
        status.active = false;
    }
    changed.notify_all();
}

LightDataWatchSession::~LightDataWatchSession() {
    BeginRetirement();
}

DWORD LightDataWatchSession::Start(LightDataWatchRequest request, rules::PreparedPredicate condition) {
    if (retiring_ || !Ready()) return ERROR_BUSY;
    if (HasCaptureOwner(request.targetPid, request.targetCreationFileTime)) return ERROR_BUSY;
    // 按本次冻结强实例再读原owner；历史选样不能开放重复附加，拒绝发生在独立worker创建前。
    if (request.suspendedImageLaunch) {
        // 通用启动不混入既有实例、合作导出或私有范围；可选RVA为空时读取PE入口。
        if (request.executable.empty() || request.imageExecutionAttachment || request.targetPid ||
            request.targetCreationFileTime || request.privateAddress || request.privateRangeBytes ||
            request.bytes || request.indirect || request.privateExecution || request.imageWritePages || !request.exportName.empty() ||
            !request.definitionId.empty() || (request.imageRva && !*request.imageRva)) {
            return ERROR_INVALID_PARAMETER;
        }
    } else if (request.imageWritePages) {
        // 映像写只能是无条件的连续显式页请求，禁止与其它绑定草稿混用。
        if (!request.targetPid || !request.targetCreationFileTime || !request.privateAddress ||
            !request.privateRangeBytes || request.privateAddress % 4096 || request.privateRangeBytes % 4096 ||
            request.privateAddress > UINT64_MAX - request.privateRangeBytes ||
            request.bytes || request.imageExecutionAttachment || request.suspendedImageLaunch ||
            request.privateExecution || request.indirect || !request.executable.empty() || !request.exportName.empty() ||
            request.imageRva || !request.definitionId.empty() || !request.definitionProjectId.empty() ||
            !request.condition.empty() || condition.valid()) {
            return ERROR_INVALID_PARAMETER;
        }
    } else if (request.imageExecutionAttachment) {
        // 仅接受完整实例及一种模块内位置；隐藏的私有/合作草稿不能污染附加请求。
        const bool asciiExport = !request.exportName.empty() && request.exportName.size() <= 255 &&
            std::all_of(request.exportName.begin(), request.exportName.end(),
            [](unsigned char character) { return character >= 33 && character <= 126; });
        if (!request.targetPid || !request.targetCreationFileTime || request.executable.empty() || request.bytes ||
            request.indirect || request.privateExecution || request.privateAddress || request.privateRangeBytes ||
            (request.imageRva ? !*request.imageRva || !request.exportName.empty() : !asciiExport)) {
            return ERROR_INVALID_PARAMETER;
        }
    } else if (request.imageRva) {
        return ERROR_INVALID_PARAMETER; // 模块RVA只能交给显式模块附加，不静默落入合作启动。
    } else if (request.targetPid || request.targetCreationFileTime || request.privateAddress || request.privateRangeBytes) {
        const bool writeWidth = request.bytes == 1 || request.bytes == 2 || request.bytes == 4 || request.bytes == 8;
        if (!request.targetPid || !request.targetCreationFileTime || !request.privateAddress ||
            !request.executable.empty() || !request.exportName.empty() || request.indirect ||
            (request.privateExecution ? request.bytes != 0 : !writeWidth) ||
            (request.privateRangeBytes && (request.privateRangeBytes % 4096 || !request.privateExecution ||
                request.privateAddress % 4096 != 0 || request.privateAddress > UINT64_MAX - request.privateRangeBytes))) {
            return ERROR_INVALID_PARAMETER; // 拒绝不完整身份或混用导出草稿，不回退为启动新程序。
        }
    }
    try {
        auto lease = Ui::TryAcceptBackgroundWork();
        if (!lease) return ERROR_OPERATION_ABORTED;
        auto next = std::make_shared<Shared>();
        next->status.sessionIdentity = std::make_shared<const std::uint8_t>(static_cast<std::uint8_t>(0)); // 显式转换避免 int 窄化警告。
        next->status.request = request;
        next->status.active = true;
        next->status.state = LightDataWatchState::Starting;
        std::thread([next, lease = std::move(lease), request = std::move(request), condition = std::move(condition)]() mutable {
            next->Run(request, std::move(condition));
        }).detach();
        session_ = std::move(next);
    } catch (...) {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    return ERROR_SUCCESS;
}

bool LightDataWatchSession::Pause(const NativeStopSnapshot& displayedSession) {
    if (!session_ || retiring_) return false;
    {
        std::lock_guard lock(session_->mutex);
        auto& status = session_->status;
        if (!displayedSession || !status.active || session_->closeRequested || status.continuing ||
            status.state != LightDataWatchState::Armed || status.displayedSession != displayedSession ||
            !CanPauseDataWatchSession(*displayedSession)) return false;
        session_->queued.pauseSession = displayedSession;
        status.continuing = true;
    }
    session_->changed.notify_all();
    return true;
}

bool LightDataWatchSession::Continue(const NativeStopSnapshot& displayedStop) {
    if (!session_ || retiring_) return false;
    {
        std::lock_guard lock(session_->mutex);
        auto& status = session_->status;
        if (!displayedStop || !status.active || session_->closeRequested || status.continuing ||
            status.displayedStop != displayedStop) return false;
        session_->queued.continueStop = displayedStop;
        status.continuing = true;
    }
    session_->changed.notify_all();
    return true;
}

bool LightDataWatchSession::FollowPrivateExecution(const NativeStopSnapshot& displayedStop)
{
    if (!session_ || retiring_)
    {
        return false;
    }
    {
        std::lock_guard lock(session_->mutex); // 转换与原Continue/Step/Close使用唯一命令槽。
        auto& status = session_->status; // 只访问已发布值，不在UI线程读目标上下文。
        if (!displayedStop || !status.active || session_->closeRequested || status.continuing ||
            status.displayedStop != displayedStop || !CanFollowDataWatchPrivateExecution(*displayedStop))
        {
            return false;
        }
        session_->queued.continueStop = displayedStop;
        session_->queued.followExecution = true;
        status.continuing = true;
    }
    session_->changed.notify_all();
    return true;
}

bool LightDataWatchSession::FollowImageExecution(const NativeStopSnapshot& displayedStop, std::uint64_t address)
{
    if (!session_ || retiring_ || !address) return false;
    {
        std::lock_guard lock(session_->mutex); // 原Continue/Step/Close共用同一命令槽及忙状态。
        auto& status = session_->status; // 入队前只核对已发布值，原owner再次验证完整身份和实际入口。
        if (!displayedStop || !status.active || session_->closeRequested || status.continuing ||
            status.displayedStop != displayedStop || !LightDataWatchCanFollowImageExecution(*displayedStop)) return false;
        session_->queued.continueStop = displayedStop;
        session_->queued.imageExecutionAddress = address;
        status.continuing = true;
    }
    session_->changed.notify_all();
    return true;
}

bool LightDataWatchSession::Step(const NativeStopSnapshot& displayedStop, NativeStepMode mode) {
    if (!session_ || retiring_) return false;
    {
        std::lock_guard lock(session_->mutex); // 与 Continue 使用相同入队槽及显示身份检查。
        auto& status = session_->status; // 不访问工作线程持有的原生句柄。
        if (!displayedStop || !status.active || session_->closeRequested || status.continuing ||
            status.displayedStop != displayedStop || displayedStop->stopReason == NativeStopReason::ManualPause) return false;
        session_->queued.continueStop = displayedStop;
        session_->queued.stepMode = mode;
        status.continuing = true;
    }
    session_->changed.notify_all();
    return true;
}

bool LightDataWatchSession::CancelStep(const NativeStopSnapshot& displayedStep) {
    if (!session_ || retiring_) return false;
    {
        std::lock_guard lock(session_->mutex); // 当前请求完成或被替换后不再接受旧取消。
        auto& status = session_->status; // 回执按值发布，不重新查询目标。
        if (!status.active || session_->closeRequested || status.continuing || !displayedStep || !status.displayedStep ||
            !displayedStep->step || displayedStep->step->state != NativeStepState::Running ||
            !OwnedExecutionGroup::MatchesStep(*displayedStep, *status.displayedStep)) return false;
        session_->queued.cancelStep = displayedStep; // 原worker接收点击时的整份票据，不用当前字段补足旧请求。
        status.continuing = true;
    }
    session_->changed.notify_all();
    return true;
}

bool LightDataWatchSession::ReadMemory(const NativeStopSnapshot& displayedStop,
    const ks::cli::behavior_analysis::memory::Plan& plan)
{
    if (!session_ || retiring_) {
        return false;
    }
    {
        std::lock_guard lock(session_->mutex); // 与Continue/Step使用同一入队互斥和忙状态。
        auto& status = session_->status;
        if (!displayedStop || !status.active || session_->closeRequested || status.continuing ||
            status.displayedStop != displayedStop) {
            return false;
        }
        session_->queued.memoryStop = displayedStop;
        session_->queued.memoryPlan = plan;
        status.continuing = true;
    }
    session_->changed.notify_all();
    return true;
}

bool LightDataWatchSession::DumpMemory(const NativeStopSnapshot& displayedStop,
    const ks::cli::behavior_analysis::memory::Plan& plan)
{
    if (!session_ || retiring_) return false;
    {
        std::lock_guard lock(session_->mutex); // 本次完整停点、原sample及范围一次入队，不拆成两个UI动作。
        auto& status = session_->status;
        if (!displayedStop || !status.active || session_->closeRequested || status.continuing ||
            status.displayedStop != displayedStop || !displayedStop->group || displayedStop->group->historical ||
            displayedStop->group->state != GroupState::HeldComplete || !DataWatchHeldStop(*displayedStop) ||
            status.memoryProject.sampleId.empty() || status.memoryProject.archiveBlocked ||
            plan.sampleId != status.memoryProject.sampleId || plan.sampleId != displayedStop->group->sampleId) {
            return false;
        }
        session_->queued.memoryStop = displayedStop;
        session_->queued.memoryPlan = plan;
        session_->queued.dumpMemory = true;
        status.memoryDumpDiagnostic = L"正在读取并保存内存。";
        status.continuing = true;
    }
    session_->changed.notify_all();
    return true;
}

bool LightDataWatchSession::AddPrivateExecutionRange(const NativeStopSnapshot& displayedStop,
    std::uint64_t address, std::uint64_t bytes, std::shared_ptr<const private_execution::PrivateExecutionRangeDraft> origin)
{
    if (!session_ || retiring_ || !address || address % 4096 || !bytes || bytes % 4096 ||
        address > UINT64_MAX - bytes) return false;
    {
        std::lock_guard lock(session_->mutex); // 与相机/继续共用唯一槽，后端再核验事件、重叠及allocation。
        auto& status = session_->status;
        if (!displayedStop || !status.active || session_->closeRequested || status.continuing ||
            status.displayedStop != displayedStop || !displayedStop->group || displayedStop->group->historical ||
            displayedStop->group->state != GroupState::HeldComplete || !DataWatchHeldStop(*displayedStop) ||
            !displayedStop->breakpoint || !displayedStop->breakpoint->rangeBytes || displayedStop->breakpoint->writeWatchBytes ||
            displayedStop->breakpoint->state != NativeBreakpointState::Held) return false;
        if (origin && (origin->projectId != status.projectId || origin->sampleId != status.memoryProject.sampleId ||
            origin->targetPid != status.nativeTarget.pid || origin->targetCreationFileTime != status.nativeTarget.creationFileTime ||
            origin->address != address || origin->bytes != bytes)) return false;
        session_->queued.continueStop = displayedStop;
        session_->queued.addRange = std::make_pair(address, bytes);
        session_->queued.rangeOrigin = std::move(origin);
        status.continuing = true;
    }
    session_->changed.notify_all();
    return true;
}

bool LightDataWatchSession::ReadExecutionCandidates(const std::shared_ptr<const std::uint8_t>& identity,
    const LightPrivateExecutionCandidatesRequest& request) {
    if (!session_ || retiring_ || !request.throughOrdinal || request.throughOrdinal > 128) return false;
    {
        std::lock_guard lock(session_->mutex);
        auto& status = session_->status;
        if (!identity || identity != status.sessionIdentity || !status.active || session_->closeRequested || status.continuing ||
            status.state == LightDataWatchState::RecoveryRequired || request.projectId.empty() || request.projectId != status.projectId ||
            request.sampleId.empty() || request.sampleId != status.memoryProject.sampleId ||
            request.after.has_value() != !request.expectedSnapshot.empty()) return false;
        if (request.after && (!status.candidates || !status.candidates->page ||
            status.candidates->page->snapshot != request.expectedSnapshot || status.candidates->page->nextAfter != request.after ||
            status.candidates->page->throughOrdinal != request.throughOrdinal)) return false;
        session_->queued.candidates = request;
        status.continuing = true;
        status.candidatesDiagnostic = L"正在读取私有范围候选…";
    }
    session_->changed.notify_all();
    return true;
}

bool LightDataWatchSession::CaptureApi(const LightDataWatchSnapshot& confirmedSession,
    const Ksword::BehaviorAnalysis::NativeBoundApiRequest& request)
{
    if (!session_ || retiring_ || !request.confirmed) return false;
    {
        std::lock_guard lock(session_->mutex);
        auto& status = session_->status;
        if (!status.active || status.continuing || session_->closeRequested || !confirmedSession.sessionIdentity ||
            status.sessionIdentity != confirmedSession.sessionIdentity || status.memoryProject.sampleId.empty() ||
            status.memoryProject.projectDirectory.empty() || status.memoryProject.sampleId != confirmedSession.memoryProject.sampleId ||
            status.nativeTarget.pid != confirmedSession.nativeTarget.pid ||
            status.nativeTarget.creationFileTime != confirmedSession.nativeTarget.creationFileTime ||
            Ksword::BehaviorAnalysis::ValidateNativeBoundApiRequest(request, status.nativeTarget) != Ksword::BehaviorAnalysis::NativeBoundApiRejection::None) return false;
        session_->queued.api = request;
        session_->apiCancel.store(false);
        status.apiCapturing = true;
        session_->queued.apiSample = status.memoryProject.sampleId;
        session_->queued.apiTarget = status.nativeTarget;
        status.apiStartup.reset(); // 新请求尚未完成任何启动阶段，不借用旧Ready快照。
        status.apiCheckpoint.reset(); // 新请求不沿用上一轮已提交checkpoint。
        status.apiRules.reset(); // 新请求不沿用上一轮规则回执。
        status.apiTransfers.reset(); // 新请求不沿用上一轮转移窗口。
        status.apiDiagnostic = L"正在注入 Agent 并采集 API；点“停止 API 采集”可以提前结束，调试会话不受影响。";
        status.continuing = true;
    }
    session_->changed.notify_all();
    return true;
}

bool LightDataWatchSession::SaveMemory(const std::shared_ptr<const ProcessMemorySnapshotResult>& displayed)
{
    if (!session_ || retiring_) {
        return false;
    }
    {
        std::lock_guard lock(session_->mutex); // 保存同一个实际显示的capture，不重读地址控件。
        auto& status = session_->status;
        if (!status.active || session_->closeRequested || status.continuing || !displayed ||
            status.memory != displayed || status.memoryProject.sampleId.empty() || status.memoryProject.archiveBlocked) {
            return false;
        }
        session_->queued.saveMemory = displayed;
        status.continuing = true;
    }
    session_->changed.notify_all();
    return true;
}

bool LightDataWatchSession::SaveExecution(const NativeStopSnapshot& displayedStop)
{
    if (!session_ || retiring_) {
        return false;
    }
    {
        std::lock_guard lock(session_->mutex); // 原事件身份、项目资格和入队动作一次冻结。
        auto& status = session_->status;
        if (!displayedStop || !status.active || session_->closeRequested || status.continuing ||
            status.displayedStop != displayedStop || status.memoryProject.sampleId.empty() ||
            status.execution.blocked || displayedStop->stopReason == NativeStopReason::ManualPause ||
            (!NativeExecutionFromOwnedStop(*displayedStop) && !NativeImageWriteFromOwnedStop(*displayedStop))) {
            return false;
        }
        session_->queued.memoryStop = displayedStop;
        session_->queued.saveExecution = true;
        status.continuing = true;
    }
    session_->changed.notify_all();
    return true;
}

void LightDataWatchSession::StopApi()
{
    if (!session_) return;
    std::lock_guard lock(session_->mutex);
    if (session_->status.apiCapturing) session_->apiCancel.store(true);
}

void LightDataWatchSession::Close() {
    const auto owner = session_;
    if (!owner) return;
    {
        std::lock_guard lock(owner->mutex);
        if (!owner->status.active) return;
        owner->closeRequested = true;
        owner->apiCancel.store(true); // 不把原native关闭责任交给GUI，只请求采集器尽早清退。
        owner->queued.pauseSession.reset(); // 已派发的暂停及恢复责任仍交原worker的Close结算。
        owner->queued.continueStop.reset();
        owner->queued.stepMode.reset();
        owner->queued.followExecution = false; // 取消未派发转换，已在途回合由原worker结算。
        owner->queued.imageExecutionAddress.reset(); // 未派发入口随完整停点一起撤销。
        owner->queued.addRange.reset();
        owner->queued.rangeOrigin.reset();
        owner->queued.candidates.reset();
        owner->queued.cancelStep.reset();
        owner->queued.memoryStop.reset(); // 只取消未派发请求，在途读取由同worker结算后清退。
        owner->queued.memoryPlan.reset();
        owner->queued.saveMemory.reset();
        owner->queued.saveExecution = false;
        owner->queued.dumpMemory = false;
        owner->queued.api.reset(); // 未派发请求撤销；在途API用apiCancel进入原排空，再由同worker关闭native。
        owner->status.displayedStop.reset();
        owner->status.displayedSession.reset();
        owner->status.displayedStep.reset(); // 清退立即撤销取消入口，原Running回执仍用于只读显示。
        owner->status.continuing = false;
        owner->status.state = LightDataWatchState::Closing;
    }
    if (!owner->retirement.expired()) {
        Ui::BackgroundWorkRegistry::global().retry(true);
    } else {
        owner->retirement = Ui::RunBackgroundRetirement([owner] { return owner->Retire(); });
    }
}

void LightDataWatchSession::BeginRetirement() {
    retiring_ = true;
    Close();
}

bool LightDataWatchSession::Ready() const {
    if (!session_) return true;
    std::lock_guard lock(session_->mutex);
    return !session_->status.active;
}

void LightDataWatchSession::CancelRetirement() {
    retiring_ = false;
}

LightDataWatchSnapshot LightDataWatchSession::ReadStatus() const {
    if (!session_) return {};
    if (const auto cleanup = session_->retirement.lock(); cleanup &&
        cleanup->failure() == Ui::BackgroundWorkRegistry::Failure::ThreadCreation) {
        Ui::BackgroundWorkRegistry::global().retry();
    }
    std::lock_guard lock(session_->mutex);
    return session_->status;
}

} // namespace Ksword::Features::BehaviorAnalysis
