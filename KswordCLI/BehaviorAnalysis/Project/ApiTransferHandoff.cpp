#include "ApiTransferHandoff.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"
#include "../Control/NativeImageWriteContinuity.h"
#include "../Control/NativeImageWriteMonitor.h"
#include "ApiTransferEvidence.h"
#include "ApiExplicitTargets.h"
#include "ApiTargetImageSite.h"
#include "ApiCallbackEntryAdmission.h"
#include "ApiNativeProcessCreateAdmission.h"
#include "ApiSectionReferenceReceiver.h"
#include "ApiSectionReferenceHistory.h"
#include "ApiSectionReferencePresentation.h"
#include "ThreadControl.h"
#include "ApiTransferAgentCapture.h"
#include "CooperativeApiCapture.h"
#include "ProjectStorage.h"
#include "ProjectMemorySnapshot.h"
#include "NetworkTrafficRead.h"
#include "ProjectNativeException.h"
#include "ExecutionGroupImageLoadArchive.h"
#include "MemorySnapshotReader.h"
#include "../Control/OwnedExecutionGroup.h"
#include "../Control/NativeDebugAdmission.h"
#include "../Cli/ExecutionGroupProtocol.h"
#include "../Control/NativeBreakpointImage.h"
#include "../Control/ProcessGroupMemorySnapshot.h"
#include "../Detection/StackBehaviorAnalysis.h"
#include "../Detection/StackBehaviorRules.h"
#include "../../../shared/evidence/ApiInjectionFields.h"
#include "../../../shared/evidence/ApiWindowHookFields.h"
#include "../../../shared/evidence/ApiProcessCreateFields.h"
#include "../../../shared/evidence/ApiContextRestoreFields.h"
#include "../../../shared/evidence/ApiThreadResumeFields.h"
#include "../../../shared/evidence/ApiMemoryLifecycleFields.h"
#include "../../../shared/evidence/ApiSectionMapProjection.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"
#include "../../../shared/evidence/NativeStackInstructionArchive.h"
#include <sddl.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <new>
#include <deque>
#include <exception>
#include <set>
#include <tuple>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace n = ks::cli::behavior_analysis::control;
namespace m = ks::winapi_monitor;
namespace memory = ks::cli::behavior_analysis::memory;
using V = Evidence::JsonValue;
using ProjectStorage::Handle;

V BreakpointBindingStatusDocument(const std::optional<n::NativeBreakpointBinding>& binding)
{
    if (!binding) return V::makeNull();
    return V::makeObject({
        {"state", V::makeUInt(static_cast<unsigned>(binding->state))},
        {"stage", binding->stage ? V::makeString(binding->stage) : V::makeNull()},
        {"error", V::makeUInt(binding->win32Error)},
        {"address", V::makeString(std::to_string(binding->address))},
        {"waitingForModule", V::makeBool(binding->waitingForModule)}});
}

V NativeSnapshotDocument(const n::NativeControlResult& state)
{
    constexpr const char* stages[]{"thread-snapshot", "thread-coverage", "page-verification", "stop-capture",
        "resume-preparation", "control-publication", "image-load-snapshot", "event-wait", "event-receive",
        "thread-query-system", "thread-query-toolhelp", "thread-objects",
        "event-idle-wait", "held-command-wait", "continue-call", "continued-event-held"};
    static_assert(std::size(stages) == static_cast<std::size_t>(n::NativeOwnerTimingStage::Count));
    Evidence::JsonArray intervals;
    for (std::size_t i = 0; i < state.ownerTiming.size(); ++i) {
        const auto& timing = state.ownerTiming[i];
        intervals.push_back(V::makeObject({{"stage", V::makeString(stages[i])},
            {"calls", V::makeString(std::to_string(timing.calls))},
            {"totalNs", V::makeString(std::to_string(timing.totalNs))},
            {"maxNs", V::makeString(std::to_string(timing.maxNs))}}));
    }
    return V::makeObject({{"mode", V::makeString(!state.cachedSnapshot ? "owner-command-receipt" :
        !state.snapshotPublicationRevision ? "not-published;last-command-receipt-retained" :
        state.snapshotWorkerExited ? "cached-owner-history" : "cached-worker-publication")},
        {"publicationRevision", V::makeString(std::to_string(state.snapshotPublicationRevision))},
        {"publishedQpc", state.snapshotPublishedQpc ? V::makeString(std::to_string(*state.snapshotPublishedQpc)) : V::makeNull()},
        {"qpcFrequency", V::makeString(std::to_string(state.snapshotQpcFrequency))},
        {"workerExited", V::makeBool(state.snapshotWorkerExited)}, {"publicationError", V::makeUInt(state.snapshotPublicationError)},
        {"currentControlProof", V::makeBool(false)},
        {"ownerTiming", V::makeObject({{"measurement", V::makeString("inclusive-monotonic-elapsed-ns; nested intervals overlap")},
            {"intervals", V::makeArray(std::move(intervals))}})}}); // 动作另沿原worker核原票据，缓存发布时间不是事件时间。
}

V FailurePendingEventDocument(const std::optional<n::NativePendingEvent>& pending)
{
    if (!pending) return V::makeNull();
    const auto& event = *pending; // 原失败快照已冻结的事件，不查询现场或借用上一条step。
    const auto number = [](const std::optional<std::uint64_t>& value) {
        return value ? V::makeString(std::to_string(*value)) : V::makeNull();
    };
    const auto code = [](const std::optional<std::uint32_t>& value) {
        return value ? V::makeUInt(*value) : V::makeNull();
    };
    V information = V::makeNull();
    if (event.exceptionParameterCount) {
        Evidence::JsonArray parameters;
        const auto count = (std::min)(static_cast<std::size_t>(*event.exceptionParameterCount), event.exceptionInformation.size());
        for (std::size_t i = 0; i < count; ++i)
            parameters.push_back(V::makeString(std::to_string(event.exceptionInformation[i])));
        information = V::makeArray(std::move(parameters)); // 已知0项是空数组；没有采集的参数表仍为null。
    }
    return V::makeObject({
        {"serial", V::makeString(std::to_string(event.event.serial))},
        {"tid", V::makeUInt(event.tid)}, {"eventCode", V::makeUInt(event.eventCode)},
        {"ledgerOwned", V::makeBool(event.ledgerOwned)},
        {"exceptionCode", code(event.exceptionCode)}, {"exceptionFlags", code(event.exceptionFlags)},
        {"exceptionFirstChance", event.exceptionFirstChance ? V::makeBool(*event.exceptionFirstChance) : V::makeNull()},
        {"exceptionAddress", number(event.exceptionAddress)}, {"exceptionParameterCount", code(event.exceptionParameterCount)},
        {"exceptionInformation", std::move(information)},
        {"exceptionThreadCreationFileTime", number(event.exceptionThreadCreationTime)},
        {"exceptionThreadInstructionPointer", number(event.exceptionThreadInstructionPointer)},
        {"exceptionThreadStackPointer", number(event.exceptionThreadStackPointer)},
        {"exceptionDebugContext", NativeExceptionDebugContextDocument(event.exceptionDebugContext)},
        {"exceptionContextError", event.eventCode == EXCEPTION_DEBUG_EVENT ? V::makeUInt(event.exceptionContextError) : V::makeNull()}});
}

V ObservationAttachDocument(const std::optional<n::NativeObservationAttachReceipt>& receipt)
{
    if (!receipt) return V::makeNull();
    return V::makeObject({
        {"stage", V::makeString("observation-ready-after-verified-helper-exit")},
        {"backendInstanceId", V::makeString(receipt->event.backendInstanceId)},
        {"eventSerial", V::makeString(std::to_string(receipt->event.serial))},
        {"tid", V::makeUInt(receipt->tid)},
        {"threadCreationFileTime", V::makeString(std::to_string(receipt->threadCreationTime))},
        {"exitCode", V::makeUInt(receipt->exitCode)},
        {"continueDisposition", V::makeUInt(receipt->continueDisposition)}});
}

V AttachFailureDocument(const n::NativeRecoveryFailure* failure)
{
    if (!failure || !failure->attach) return V::makeNull();
    const auto& trace = *failure->attach; // 原owner首错时冻结的纯值，终档不查询活进程或当前窗口。
    const auto count = [](const std::optional<std::uint64_t>& value) {
        return value ? V::makeString(std::to_string(*value)) : V::makeNull();
    };
    const auto code = [](const std::optional<std::uint32_t>& value) {
        return value ? V::makeUInt(*value) : V::makeNull();
    };
    Evidence::JsonArray events;
    for (const auto& event : trace.events) {
        events.push_back(V::makeObject({
            {"serial", V::makeString(std::to_string(event.serial))}, {"observedQpc", count(event.observedQpc)},
            {"eventCode", V::makeUInt(event.eventCode)}, {"tid", V::makeUInt(event.tid)},
            {"threadCreationFileTime", count(event.threadCreationTime)},
            {"threadIdentityError", V::makeUInt(event.threadIdentityError)},
            {"threadStartAddress", count(event.threadStartAddress)}, {"moduleBase", count(event.moduleBase)},
            {"threadExitCode", code(event.threadExitCode)}, {"exceptionCode", code(event.exceptionCode)},
            {"exceptionFirstChance", event.exceptionFirstChance ? V::makeBool(*event.exceptionFirstChance) : V::makeNull()},
            {"exceptionAddress", count(event.exceptionAddress)},
            {"exceptionThreadInstructionPointer", count(event.exceptionThreadInstructionPointer)},
            {"exceptionContextError", V::makeUInt(event.exceptionContextError)},
            {"interruptHelperSelected", V::makeBool(event.interruptHelperSelected)},
            {"continueDisposition", code(event.continueDisposition)}}));
    }
    return V::makeObject({
        {"failureObservedQpc", count(trace.failureObservedQpc)}, {"qpcFrequency", count(trace.qpcFrequency)},
        {"processVerified", V::makeBool(trace.processVerified)},
        {"awaitingAttachBreak", V::makeBool(trace.awaitingAttachBreak)},
        {"awaitingLoaderBreak", V::makeBool(trace.awaitingLoaderBreak)},
        {"interruptRequested", V::makeBool(trace.interruptRequested)}, {"installed", V::makeBool(trace.installed)},
        {"systemBreakAddress", V::makeString(std::to_string(trace.systemBreakAddress))},
        {"systemBreakThreadAddress", V::makeString(std::to_string(trace.systemBreakThreadAddress))},
        {"interruptTid", V::makeUInt(trace.interruptTid)}, {"loaderTid", V::makeUInt(trace.loaderTid)},
        {"eventLimit", V::makeUInt(64)}, {"eventsTruncated", V::makeBool(trace.eventsTruncated)},
        {"events", V::makeArray(std::move(events))}});
}

// 只从原owner确认本次完整持有；Accepted、部分成员或仅请求Pause均不确认整组暂停。
bool FullyHeld(const n::NativeControlResult& state)
{
    return !state.clean && state.status == n::NativeControlStatus::Held && state.group &&
        state.group->state == n::GroupState::HeldComplete && n::DataWatchHeldStop(state);
}

// Bind选择活绑定而非消费某个停点；自动追踪可在请求入队前放行显示中的事件。
// 只允许同一绑定继续演进，实际转换仍使用原owner新回读的完整Held，绝不复用旧释放票据。
bool BindSessionMatches(const n::NativeControlResult& displayed, const n::NativeControlResult& actual,
    const char** mismatch)
{
    if (displayed.group && displayed.group->historical) {
        if (mismatch) *mismatch = "execution-bind-historical-session";
        return false;
    }
    if (n::OwnedExecutionGroup::Matches(displayed, actual, mismatch) ||
        n::OwnedExecutionGroup::MatchesPause(displayed, actual)) return true;
    if (!(n::OwnedExecutionGroup::Matches(displayed, displayed) || n::OwnedExecutionGroup::MatchesPause(displayed, displayed)) ||
        !(n::OwnedExecutionGroup::Matches(actual, actual) || n::OwnedExecutionGroup::MatchesPause(actual, actual)) ||
        actual.firstRecoveryFailure || !actual.breakpoint ||
        (actual.pending && actual.pending->continuationIndeterminate) || displayed.pid != actual.pid ||
        displayed.processCreationTime != actual.processCreationTime ||
        displayed.processInstanceId != actual.processInstanceId) return false;
    const auto& selected = *displayed.breakpoint;
    const auto& live = *actual.breakpoint;
    return selected.requestId == live.requestId && selected.address == live.address &&
        selected.writeWatchBytes == live.writeWatchBytes && selected.pointerExportAddress == live.pointerExportAddress &&
        selected.explicitPrivateAddress == live.explicitPrivateAddress && selected.executePointerExport == live.executePointerExport &&
        selected.explicitImageAddress == live.explicitImageAddress && selected.independentImageEntry == live.independentImageEntry &&
        selected.imageBindingRevision == live.imageBindingRevision && selected.imageEntryBytes == live.imageEntryBytes &&
        selected.imageWritePages == live.imageWritePages && selected.imageSha256 == live.imageSha256 &&
        n::SameNativeImageWriteWatch(selected.retainedImageWriteWatch, live.retainedImageWriteWatch) &&
        selected.rangeBytes == live.rangeBytes && selected.memoryType == live.memoryType &&
        selected.executionRanges == live.executionRanges;
}

// 已恢复组仅用于历史显示；运行会话的控制票据不携带旧组、旧线程冻结和旧暂停事件。
n::NativeControlResult ControlSession(const n::NativeControlResult& actual)
{
    auto state = actual;
    if (n::OwnedExecutionGroup::MatchesPause(actual, actual) && actual.group && actual.group->historical)
    {
        state.group.reset();
        state.frozenThreads.clear();
        state.armedPause.reset();
        state.stopReason = n::NativeStopReason::None;
    }
    return state;
}

// 延后回执单独表达系统REPLY_LATER与自有挂起债，不把旧事件投影成应用已处理。
V DeferredExecutionDocument(const n::NativeDeferredExecutionReceipt& receipt)
{
    const auto& key = receipt.key;
    return V::makeObject({
        {"backendInstanceId", V::makeString(key.owner.backendInstanceId)},
        {"eventSerial", V::makeString(std::to_string(key.event.serial))},
        {"pid", V::makeUInt(key.pid)},
        {"creationFileTime", V::makeString(std::to_string(key.processCreationTime))},
        {"tid", V::makeUInt(key.thread.tid)},
        {"threadCreationFileTime", V::makeString(std::to_string(key.thread.creationTime))},
        {"groupId", V::makeString(key.groupId)}, {"stopId", V::makeString(key.stopId)},
        {"bindingRequestId", V::makeString(key.bindingRequestId)},
        {"bindingRevision", V::makeString(std::to_string(key.bindingRevision))},
        {"membershipRevision", V::makeString(std::to_string(key.membershipRevision))},
        {"instructionAddress", V::makeString(std::to_string(key.address))},
        {"deferred", V::makeBool(receipt.deferred)},
        {"suspendOwned", V::makeBool(receipt.suspendOwned)},
        {"suspendReleased", V::makeBool(receipt.suspendReleased)},
        {"awaitingReplay", V::makeBool(receipt.awaitingReplay)},
        {"retiredOnExit", V::makeBool(receipt.retiredOnExit)},
        {"replayedEventSerial", receipt.replayedEvent ? V::makeString(std::to_string(receipt.replayedEvent->serial)) : V::makeNull()},
        {"continueDisposition", V::makeUInt(receipt.continueDisposition)},
        {"stage", receipt.stage ? V::makeString(receipt.stage) : V::makeNull()},
        {"error", V::makeUInt(receipt.win32Error)},
        {"firstFailureStage", receipt.firstFailureStage ? V::makeString(receipt.firstFailureStage) : V::makeNull()},
        {"firstError", V::makeUInt(receipt.firstError)}});
}

V DeferredExecutionsDocument(const n::NativeControlResult& control)
{
    Evidence::JsonArray active;
    for (const auto& receipt : control.deferredExecutions)
        active.push_back(DeferredExecutionDocument(receipt));
    const auto& rejection = control.deferredExecutionRejection;
    return V::makeObject({
        {"latest", control.deferredExecution ? DeferredExecutionDocument(*control.deferredExecution) : V::makeNull()},
        {"rejection", rejection ? V::makeObject({
            {"backendInstanceId", V::makeString(rejection->event.backendInstanceId)},
            {"eventSerial", V::makeString(std::to_string(rejection->event.serial))},
            {"coldInitialEntry", V::makeBool(rejection->coldInitialEntry)},
            {"coldEntryExceptionApplied", V::makeBool(rejection->coldEntryExceptionApplied)},
            {"executionPageMissing", V::makeBool(rejection->executionPageMissing)},
            {"watchesImageWrites", V::makeBool(rejection->watchesImageWrites)},
            {"retiring", V::makeBool(rejection->retiring)}, {"notInstalled", V::makeBool(rejection->notInstalled)},
            {"pageAdvancing", V::makeBool(rejection->pageAdvancing)},
            {"internalPageAdvance", V::makeBool(rejection->internalPageAdvance)},
            {"unobservedPageAdvance", V::makeBool(rejection->unobservedPageAdvance)},
            {"advancingImageWrite", V::makeBool(rejection->advancingImageWrite)},
            {"awaitingAttachBreak", V::makeBool(rejection->awaitingAttachBreak)},
            {"interruptTidPresent", V::makeBool(rejection->interruptTidPresent)},
            {"interruptThreadPresent", V::makeBool(rejection->interruptThreadPresent)},
            {"attachOrInterruptGateBlocked", V::makeBool(rejection->attachOrInterruptGateBlocked)},
            {"awaitingLoaderBreak", V::makeBool(rejection->awaitingLoaderBreak)},
            {"loaderBreakGateBlocked", V::makeBool(rejection->loaderBreakGateBlocked)},
            {"interruptRequested", V::makeBool(rejection->interruptRequested)},
            {"initialEntryPatched", V::makeBool(rejection->initialEntryPatched)},
            {"initialEntryProtectionOwned", V::makeBool(rejection->initialEntryProtectionOwned)},
            {"initialEntryFlushPending", V::makeBool(rejection->initialEntryFlushPending)},
            {"initialEntryRewindPending", V::makeBool(rejection->initialEntryRewindPending)},
            {"retryEventContext", V::makeBool(rejection->retryEventContext)},
            {"stepSubmitting", V::makeBool(rejection->stepSubmitting)},
            {"stepRunning", V::makeBool(rejection->stepRunning)},
            {"stepHasResources", V::makeBool(rejection->stepHasResources)},
            {"stepPageTrapOwned", V::makeBool(rejection->stepPageTrapOwned)},
            {"armedPausePending", V::makeBool(rejection->armedPausePending)},
            {"currentEventContinueFailed", V::makeBool(rejection->currentEventContinueFailed)},
            {"anyScopeSuspendOwned", V::makeBool(rejection->anyScopeSuspendOwned)}}) : V::makeNull()},
        {"pending", V::makeArray(std::move(active))}});
}

// 输出原暂停失败同伴的即时强身份和生命周期查询，两端复用同一只读诊断。
V StepPeerFailureDocument(const std::optional<n::NativeStepPeerFailure>& value)
{
    if (!value) return V::makeNull();
    const auto& failure = *value; // 保留查询错误与未知，不用所选线程填充失败同伴。
    return V::makeObject({
        {"pid", V::makeUInt(failure.pid)}, {"tid", V::makeUInt(failure.tid)},
        {"creationFileTime", V::makeString(std::to_string(failure.creationTime))},
        {"preparing", V::makeBool(failure.preparing)},
        {"nativeStatus", V::makeUInt(failure.nativeStatus)}, {"terminating", V::makeBool(failure.terminating)},
        {"waitResult", V::makeUInt(failure.waitResult)}, {"waitError", V::makeUInt(failure.waitError)},
        {"exitFileTime", failure.exitTime ? V::makeString(std::to_string(*failure.exitTime)) : V::makeNull()},
        {"timesError", V::makeUInt(failure.timesError)},
        {"exitCode", failure.exitCode ? V::makeUInt(*failure.exitCode) : V::makeNull()},
        {"exitCodeError", V::makeUInt(failure.exitCodeError)},
        {"resumePreviousCount", failure.resumePreviousCount ? V::makeUInt(*failure.resumePreviousCount) : V::makeNull()}});
}

// 输入原owner实际步进回执，输出只读JSON；不以发布受理补造完成、停点或资源恢复。
V ExecutionStepDocument(const std::optional<n::NativeStepReceipt>& value)
{
    if (!value) return V::makeNull();
    const auto& step = *value; // 冻结原生回执中的请求、观察事件与恢复状态。
    const auto& request = step.request; // requestId及原owner来源只用于回读关联。
    return V::makeObject({
        {"requestId", V::makeString(request.release.requestId)},
        {"backendInstanceId", V::makeString(request.release.owner.backendInstanceId)},
        {"mode", V::makeUInt(static_cast<unsigned>(request.mode))},
        {"tid", V::makeUInt(request.tid)},
        {"threadCreationFileTime", V::makeString(std::to_string(request.threadCreationTime))},
        {"state", V::makeUInt(static_cast<unsigned>(step.state))},
        {"stage", step.stage ? V::makeString(step.stage) : V::makeNull()},
        {"error", V::makeUInt(step.win32Error)},
        {"startIp", V::makeString(std::to_string(step.startIp))},
        {"startSp", V::makeString(std::to_string(step.startSp))},
        // 目的地与观察坐标全部保留可空；CALL返回边界不冒充单条TF完成。
        {"destination", step.destination ? V::makeString(std::to_string(*step.destination)) : V::makeNull()},
        {"observedIp", step.observedIp ? V::makeString(std::to_string(*step.observedIp)) : V::makeNull()},
        {"observedSp", step.observedSp ? V::makeString(std::to_string(*step.observedSp)) : V::makeNull()},
        {"observedEvent", step.observedEvent ? V::makeObject({
            {"backendInstanceId", V::makeString(step.observedEvent->backendInstanceId)},
            {"serial", V::makeString(std::to_string(step.observedEvent->serial))}}) : V::makeNull()},
        {"stopGroupId", step.stopGroupId ? V::makeString(*step.stopGroupId) : V::makeNull()},
        {"resourcesRestored", V::makeBool(step.resourcesRestored)},
        {"peerFailure", StepPeerFailureDocument(step.peerFailure)}});
}

V ColdBoundaryTokenDocument(const std::optional<n::NativeColdExecutionBoundaryToken>& value)
{
    if (!value) return V::makeNull();
    const auto& token = *value;
    return V::makeObject({{"sampleId", V::makeString(token.owner.sampleId)},
        {"sessionId", V::makeString(token.owner.sessionId)}, {"epoch", V::makeString(token.owner.epoch)},
        {"backendInstanceId", V::makeString(token.owner.backendInstanceId)},
        {"eventSerial", V::makeString(std::to_string(token.originalEvent.serial))},
        {"eventBackendInstanceId", V::makeString(token.originalEvent.backendInstanceId)},
        {"pid", V::makeUInt(token.pid)}, {"processCreationTime", V::makeString(std::to_string(token.processCreationTime))},
        {"threadId", V::makeString(token.eventThread.identity.threadId)},
        {"processInstanceId", V::makeString(token.eventThread.identity.processInstanceId)},
        {"tid", V::makeUInt(token.eventThread.tid)},
        {"threadCreationTime", V::makeString(std::to_string(token.eventThread.creationTime))},
        {"requestSetRevision", V::makeString(std::to_string(token.requestSetRevision))},
        {"initialImageEntry", V::makeString(std::to_string(token.initialImageEntry))},
        {"initialImageBase", V::makeString(std::to_string(token.initialImageBase))},
        {"initialThreadStartAddress", V::makeString(std::to_string(token.initialThreadStartAddress))}});
}

V ColdBoundaryDocument(const std::optional<n::NativeColdExecutionSnapshot>& value)
{
    if (!value) return V::makeNull();
    const auto& state = *value;
    // Describe只投影边界水位；每个安装回执随原transfer冻结，不逐轮复制完整请求目录。
    return V::makeObject({{"state", V::makeUInt(static_cast<unsigned>(state.boundaryState))},
        {"boundary", ColdBoundaryTokenDocument(state.boundary)}, {"releaseToken", ColdBoundaryTokenDocument(state.releaseToken)},
        {"closing", V::makeBool(state.closing)}, {"recoveryRequired", V::makeBool(state.recoveryRequired)},
        {"cleanupConfirmed", V::makeBool(state.cleanupConfirmed)},
        {"initialEntryConsumedEvent", V::makeString(std::to_string(state.initialEntryConsumedEvent))},
        {"initialEntryProtectionRestored", V::makeBool(state.initialEntryProtectionRestored)},
        {"firstFailureStage", state.firstFailureStage ? V::makeString(state.firstFailureStage) : V::makeNull()},
        {"firstError", V::makeUInt(state.firstError)}, {"continueDisposition", V::makeUInt(state.continueDisposition)}});
}

bool PipeSecurity(PSECURITY_DESCRIPTOR* out)
{
    // 输出仅当前用户及SYSTEM可连接的ACL；描述符由调用方LocalFree。
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) return false;
    Handle token(raw);
    DWORD bytes = 0;
    GetTokenInformation(raw, TokenUser, nullptr, 0, &bytes);
    std::vector<unsigned char> buffer(bytes);
    if (!bytes || !GetTokenInformation(raw, TokenUser, buffer.data(), bytes, &bytes)) return false;
    wchar_t* sid = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid, &sid)) return false;
    const auto acl = L"D:P(A;;GA;;;SY)(A;;GA;;;" + std::wstring(sid) + L")";
    LocalFree(sid);
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(), SDDL_REVISION_1, out, nullptr) != FALSE;
}
bool Covered(const n::ExecutionGroupMember& member, std::uint64_t base, std::uint64_t bytes)
{
    // 输入同owner回读及完整范围，核对原NX绑定；不把请求已接受当作Armed。
    if (!member.control.attached || !member.control.breakpoint || member.control.firstRecoveryFailure ||
        member.control.pid != member.site.pid || member.control.processCreationTime != member.site.creationFileTime ||
        member.owner.backendInstanceId.empty() || member.owner.sessionId.empty()) return false;
    const auto& binding = *member.control.breakpoint;
    if (binding.state != n::NativeBreakpointState::Armed && binding.state != n::NativeBreakpointState::Held) return false;
    if (!bytes || base > UINT64_MAX - bytes) return false; // 覆盖判断只接受可表示的非空半开区间。
    return std::any_of(binding.executionRanges.begin(), binding.executionRanges.end(), [&](const auto& range) {
        return !range.imageEntry && base >= range.base && base - range.base <= range.bytes && bytes <= range.bytes - (base - range.base);
    });
}

const n::NativeExecutionRange* ImageRange(const n::NativeBreakpointBinding& binding, std::uint64_t address)
{
    const auto found = std::find_if(binding.executionRanges.begin(), binding.executionRanges.end(), [&](const auto& range) {
        return range.siteRequestId.empty() && range.imageEntry == address && range.imageRevision && !range.imageEntryBytes.empty();
    });
    return found == binding.executionRanges.end() ? nullptr : &*found;
}

std::uint64_t ImageRevision(const n::NativeBreakpointBinding& binding, std::uint64_t address)
{
    if (const auto* range = ImageRange(binding, address)) return range->imageRevision;
    return !binding.rangeBytes && binding.explicitImageAddress && binding.address == address ? binding.imageBindingRevision : 0;
}

// 精确映像只承诺登记的地址；写入/保护范围不能调用此入口获得执行资格。
bool ImageCovered(const n::ExecutionGroupMember& member, std::uint64_t address)
{
    if (!member.control.attached || member.control.clean || member.control.firstRecoveryFailure ||
        !member.control.breakpoint || member.control.pid != member.site.pid ||
        member.control.processCreationTime != member.site.creationFileTime)
    {
        return false;
    }
    const auto& binding = *member.control.breakpoint; // 原owner安装并读回后的实际绑定。
    return ImageRevision(binding, address) &&
        !binding.writeWatchBytes && !binding.observationOnly && binding.enrolledThreads &&
        (binding.state == n::NativeBreakpointState::Armed || binding.state == n::NativeBreakpointState::Held);
}

// ACK前复核同owner发布的映像属性和有限入口字节，不凭旧成功或同名模块重新布防。
DWORD VerifyArmedImage(HANDLE process, const n::ExecutionGroupMember& member, std::uint64_t address)
{
    if (!ImageCovered(member, address))
    {
        return ERROR_INVALID_STATE;
    }
    const auto& binding = *member.control.breakpoint; // 冻结映射和内容来自本次成功转换。
    const auto* range = ImageRange(binding, address);
    if (range)
    {
        MEMORY_BASIC_INFORMATION memory{};
        if (VirtualQueryEx(process, reinterpret_cast<const void*>(address), &memory, sizeof(memory)) != sizeof(memory) ||
            memory.State != MEM_COMMIT || memory.Type != MEM_IMAGE ||
            reinterpret_cast<std::uint64_t>(memory.AllocationBase) != range->allocationBase ||
            (memory.Protect & PAGE_GUARD)) return ERROR_INVALID_STATE;
        if (memory.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))
            return member.control.pageAdvance && member.control.pageAdvance->receipt.state == n::NativeStepState::Running &&
                !member.control.pageAdvance->receipt.resourcesRestored ? ERROR_IO_PENDING : ERROR_INVALID_STATE;
    }
    else
    {
        const n::NativeImageSite site{static_cast<std::uintptr_t>(binding.moduleBase),
            static_cast<std::uintptr_t>(binding.address), binding.rva, 0,
            static_cast<std::uintptr_t>(binding.allocationBase), static_cast<std::uintptr_t>(binding.regionBase),
            static_cast<std::size_t>(binding.regionBytes), binding.regionProtection, binding.allocationProtection};
        if (const auto error = n::VerifyNativeImageExecutionSite(process, site)) return error;
    }
    const auto& entryBytes = range ? range->imageEntryBytes : binding.imageEntryBytes;
    std::array<std::uint8_t, 16> observed{}; // 与原owner同预算，不读取整个写范围。
    SIZE_T read = 0; // 部分读取不能确认入口仍是冻结内容。
    if (entryBytes.empty() || entryBytes.size() > observed.size() ||
        !ReadProcessMemory(process, reinterpret_cast<const void*>(address), observed.data(),
            entryBytes.size(), &read) || read != entryBytes.size() ||
        !std::equal(entryBytes.begin(), entryBytes.end(), observed.begin()))
    {
        return ERROR_INVALID_DATA;
    }
    return ERROR_SUCCESS;
}
DWORD VerifyArmedRange(HANDLE process, const n::ExecutionGroupMember& member, std::uint64_t base,
    std::uint64_t bytes, bool* executableNeedsRearm = nullptr)
{
    // 输入真实目标句柄、原owner成员和冻结范围；输出核验错误，并可选标记该范围已登记但被改回基础X保护。
    if (executableNeedsRearm) *executableNeedsRearm = false;
    // ACK前重读整段当前内存状态；旧owner登记和同地址的新分配都不能代替实际NX保护。
    const auto& ranges = member.control.breakpoint->executionRanges;
    const auto binding = std::find_if(ranges.begin(), ranges.end(), [&](const auto& range) {
        return !range.imageEntry && base >= range.base && base - range.base <= range.bytes && bytes <= range.bytes - (base - range.base);
    });
    if (binding == ranges.end()) return ERROR_INVALID_STATE;
    for (auto address = base; address < base + bytes;) {
        MEMORY_BASIC_INFORMATION memory{};
        if (!VirtualQueryEx(process, reinterpret_cast<void*>(address), &memory, sizeof(memory))) return GetLastError();
        const auto region = reinterpret_cast<std::uint64_t>(memory.BaseAddress);
        const auto expectedType = binding->memoryType ? binding->memoryType : MEM_PRIVATE; // 旧非映像档沿原私有范围语义。
        if (memory.State != MEM_COMMIT || (expectedType != MEM_PRIVATE && expectedType != MEM_MAPPED) ||
            memory.Type != expectedType || !memory.RegionSize ||
            region > address || memory.RegionSize > UINT64_MAX - region ||
            region + memory.RegionSize <= address ||
            reinterpret_cast<std::uint64_t>(memory.AllocationBase) != binding->allocationBase ||
            (memory.Protect & PAGE_GUARD))
            return ERROR_INVALID_STATE;
        if (memory.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))
        {
            // 同一范围的前一次命中正在内部TF推进时，NX暂时开放且同伴仍由原owner暂停。
            // 新调用保持在Hook屏障内，等原owner关回NX再核对；不把暂开窗口当成旧ACK失效后放行。
            const auto& advance = member.control.pageAdvance; // 只采用本次真实owner的运行状态。
            if (advance && advance->receipt.state == n::NativeStepState::Running &&
                !advance->receipt.resourcesRestored) return ERROR_IO_PENDING;
            // 三种可逆基础X保护由调用者请求原owner冻结并重设NX；其它保护变化仍是失效状态。
            if (executableNeedsRearm && (memory.Protect == PAGE_EXECUTE ||
                memory.Protect == PAGE_EXECUTE_READ || memory.Protect == PAGE_EXECUTE_READWRITE))
            {
                *executableNeedsRearm = true;
                return ERROR_SUCCESS;
            }
            return ERROR_INVALID_STATE;
        }
        address = std::min(base + bytes, region + static_cast<std::uint64_t>(memory.RegionSize));
    }
    return ERROR_SUCCESS;
}
}

class ApiTransferHandoff::Impl {
public:
    ProjectDocument& project; // 借用原采集writer，所有归档均在该worker执行。
    std::shared_ptr<const SampleRecord> nativeWriterSample; // 既有文件级固定登记；失败仍由ReadSample全量核验。
    std::string sample; // 本轮采样身份，目标owner沿用同一sample。
    DWORD sourcePid; // 原主capture已认证来源，递归来源另按真实Ready登记。
    std::uint64_t sourceCreation; // 来源创建时间，防止PID复用。
    std::uint64_t originalSession = 0, originalRevision = 0;
    bool originalReady = false, originalStopping = false, originalEnded = false;
    std::uint64_t originalAdmissionClosedUtc = 0, originalAdmissionClosedQpc = 0;
    std::uint64_t originalAuthenticationRevokedUtc = 0, originalAuthenticationRevokedQpc = 0, originalStopQpcFrequency = 0;
    const std::atomic_bool& cancel; // 原采集取消位，不新建停止任务。
    m::InjectionEndpoint endpoint; // 本轮独立的同步交接端点。
    HANDLE pipe = INVALID_HANDLE_VALUE;
    OVERLAPPED io{};
    enum class Phase { Connect, Read, Reply, Release } phase = Phase::Connect;
    bool pending = false, immediate = false, started = false, closing = false;
    const char* closeReason = "explicit-close";
    bool closeWaitTimedOut = false;
    bool nativeGroupCloseSubmitted = false; // 整体Close一旦接管，成员轮询只回读原恢复责任。
    std::set<std::string> nativeMemberCloses; // 单次显式Close之间不重复提交不确定的成员清退。
    DWORD immediateBytes = 0, setupError = 0, lastError = 0;
    DWORD firstPipeError = 0;
    const char* firstPipeFailurePhase = nullptr; // 首个真实IO失败阶段；不由末次成功或退休回包改写。
    std::uint64_t pipeFailures = 0;
    ULONGLONG ioStarted = 0;
    m::WindowHookHandoffRequest requestWire{}; // Full message storage; legacy/ASR1 still use their exact lengths.
    m::TransferHandoffRequest& request = requestWire.request;
    static_assert(sizeof(m::ImageProtectionHandoffRequest) <= sizeof(m::WindowHookHandoffRequest));
    m::TransferHandoffResponse response{};
    m::SectionReferenceResponse sectionResponse{}; // ASR1使用独立72B回复，不能按旧ACK截断。
    bool sectionReply = false;
    ApiSectionReferenceReceiver sectionReferences; // 与原串行worker/管道同寿命，不建立第二监听者。
    ApiSectionReferenceHistory sectionReferenceHistory; // 冻结退休前实际关联及Compare；不提供当前控制资格。
    bool sectionReferencesInitialized = false, sectionReferencesRetired = false;
    std::optional<Detection::SampleScope> sectionReferenceScope; // 原实读机器/启动期，仅在成功初始化后保存。
    DWORD sectionReferenceSetupError = ERROR_NOT_READY, sectionReferenceSourceError = 0;
    Handle originalSectionProcess; // 从原采集准入对象本地复制，不按请求PID另开。
    std::set<ApiSectionAliasMapKey> sectionReferenceMaps; // 只存原路由键，展示每次从receiver取当前资格，不能缓存旧positive。
    mutable std::optional<V> sectionReferenceHistoryDocument; // 接收器退休/管道关闭后构造历史；无变化的Describe共用不可变JSON。
    std::optional<ApiSectionAliasMapKey> lastSectionReferenceMap; // 进度只回读最后一键；全历史留在原档与receiver。
    struct DeferredSectionArchive {
        m::ApiMonitorEventPacket packet; // 未Ready或退休后的原终批仍保留最终原包，不借此重开引用接收。
        Detection::EvidenceRef evidence;
        bool presented = false; // 只在原source准入后交一次；资源失败仍保留待原请求重试。
        bool processObservationAttempted = false; // 目的进程观察独立于节引用receiver准入。
    };
    std::map<ApiSectionAliasMapKey, std::vector<DeferredSectionArchive>> deferredSectionArchives;
    V sectionReferenceLast = V::makeNull(); // 原ASR1处理回执，不包含token或可复制的源句柄数值。
    n::OwnedExecutionGroup group; // 自动发现成员的唯一集合及原恢复责任。
    n::ExecutionGroupResult current; // 最近原owner回读，不接受外来反序列化控制。
    std::shared_ptr<const Detection::StackBehaviorRuleDatabase> stackRules; // 本轮会话冻结一次，Describe不读文件。
    std::uint64_t requests = 0, armed = 0, rejected = 0, saved = 0;
    std::uint64_t nativeOrdinal = 0;
    ProjectRawContinuation nativeExecutionContinuation; // 仅最近已刷盘/核验的原段；其它原生writer插段会自动失配重读。
    std::array<m::CaptureIntervalTiming, 14> workerTiming{};
    std::optional<std::uint64_t> previousSequence = 0; // 新采样原生lane从已知空前缀开始，首条可为异常或栈事实。
    ProjectResult archiveStatus;
    ProjectResult firstExecutionArchiveFailure; // 首次失败独立保留，原事务恢复成功不抹掉诊断。
    struct PendingExecutionAppend {
        n::ExecutionGroupMember member; // 原Owner/原Held事件的值快照，重试不借最新停点。
        n::NativeExecutionEvidence execution;
        std::optional<n::NativeImageWriteEvidence> imageWrite; // 写停点不伪造执行证据，仍复用同一冻结writer事务。
        std::optional<Evidence::CapturedProcessImage> image;
        std::optional<NativeWindowHookSource> windowHook;
        std::uint64_t ordinal = 0;
        std::optional<std::uint64_t> previous;
        ProjectNativeExecutionReceipt receipt;
        bool appendAttempted = false, chainAdvanced = false, payloadAttempted = false;
        bool releaseReadbackPinned = false; // 写盘前保留原组，目标在存储期间退出也不丢回读。
    };
    std::optional<PendingExecutionAppend> pendingExecutionAppend; // 独占原raw-native下一段，只有显式Close恢复失败事务。
    struct ImageWriteProgress {
        n::NativeImageWriteMonitorState transactions;
        n::NativeEventKey savedEvent;
        bool continueAttempted = false;
        const char* failure = nullptr;
        V lastSaved = V::makeNull();
    };
    std::map<std::string, ImageWriteProgress> imageWrites; // 逐原backend配对，不把不同owner写序号合并。
    bool ImageWritesIncomplete() const {
        return std::any_of(imageWrites.begin(), imageWrites.end(), [](const auto& item) {
            return item.second.failure || item.second.transactions.Pending();
        });
    }
    V DescribeImageWrites() const {
        Evidence::JsonArray rows;
        for (const auto& [backend, progress] : imageWrites) rows.push_back(V::makeObject({
            {"backendInstanceId", V::makeString(backend)}, {"strategy", V::makeString("remove-write-permission")},
            {"savedBefore", V::makeString(std::to_string(progress.transactions.BeforeCount()))},
            {"savedCompleted", V::makeString(std::to_string(progress.transactions.CompletedCount()))},
            {"pendingWrite", V::makeBool(progress.transactions.Pending())},
            {"failure", progress.failure ? V::makeString(progress.failure) : V::makeNull()},
            {"lastSaved", progress.lastSaved}, {"continueAttempted", V::makeBool(progress.continueAttempted)}}));
        return V::makeArray(std::move(rows));
    }
    bool ExecutionArchiveFatal() const {
        return pendingExecutionAppend && !pendingExecutionAppend->appendAttempted &&
            pendingExecutionAppend->receipt.rejectedMetadata.has_value() &&
            archiveStatus.error == ProjectError::InvalidArgument;
    }
    struct WindowHookEntryRelease {
        n::OwnerIdentity owner;
        n::NativeExecutionEvidence execution;
        std::optional<NativeWindowHookSource> source;
        V entry;
        std::string requestId;
        std::optional<n::ReleaseRecord> release;
        std::uint64_t submittedRevision = 0;
        bool originalQueryObserved = false;
        std::uint64_t originalQueryRevision = 0;
        std::string cleanupRequestId;
        std::optional<n::ReleaseRecord> cleanupRelease;
        std::map<std::string, n::ReleaseRecord, std::less<>> cleanupAttempts; // 显式恢复可产生新请求；保留每次原回执。
        bool submitAttempted = false, actionAttempted = false, conflict = false;
        bool cleanupRequested = false;
        bool readbackPinned = false, readbackAcknowledged = false, eventResolved = false, eventRetiredOnExit = false;
        std::uint32_t queryError = 0;
        V firstContinueExclusion = V::makeNull(); // 实际本次原事件的首个排除门；后来状态不倒填。
        V siteRetirement = V::makeNull(), firstSiteRetirementFailure = V::makeNull(), continueDispatch = V::makeNull();
    };
    std::map<std::pair<std::string, std::uint64_t>, WindowHookEntryRelease> windowHookEntryReleases;
    struct PendingExceptionAppend {
        std::shared_ptr<const n::NativeExceptionRecord> record; // 精确队首原项，跨写入与ACK失败保持。
        ProjectNativeExceptionAppend transaction; // 与其它原生记录共用同一ordinal及writer。
        ProjectNativeExecutionReceipt receipt; // 真实刷盘及回读成功坐标，ACK重试不得再写。
        bool chainAdvanced = false; // 只推进一次共享链，ACK失败仍保留原成功坐标。
    };
    std::optional<PendingExceptionAppend> pendingException;
    Detection::NativeExceptionContextJournal exceptionContext; // 原writer逐强线程保留已精确ACK的Continue前序。
    ProjectResult exceptionArchiveStatus; // 异常存储错误与执行存储错误分别报告。
    bool exceptionArchiveBlocked = false; // 真实存储/确认失败后仅显式Close重试，常驻轮询不反复写盘。
    bool exceptionArchivePending = false; // 最新排空未完成，不用控制clean替代确认。
    bool nativePublicationPending = false, nativeFinalDrainConfirmed = false;
    bool exceptionCoverageIncomplete = false; // 真实资源缺口永久保留，后续成功不覆盖。
    std::uint64_t savedExceptionRecords = 0; // 只计实际刷盘、完整核验且ACK成功的记录。
    Evidence::NativeStackInstructionArchive stackInstructionArchive; // 同writer的原单步事实流，持久事务沿原owner精确ACK。
    ExecutionGroupImageLoadArchive imageLoadArchive; // 逐完整owner的最终loader来源，同原raw-native游标。
    std::map<std::string, n::NativeEventKey> observed;
    std::map<std::string, V> observedEntries; // 各owner当前已归档事件的原坐标，供晚到API返回包按强线程关联。
    struct DebugThreadEntrySave {
        n::OwnerIdentity owner;
        n::NativeDebugThreadEntry source;
        n::NativeControlResult stopped; // 原单个持有事件；不是第二个队列/owner，ACK后释放副本。
        ProjectNativeExecutionReceipt receipt;
        std::uint64_t generation = 0;
        std::uint32_t memoryType = 0, error = 0;
        std::string disposition;
        bool prepared = false, archived = false, ackAttempted = false, acknowledged = false, releaseAttempted = false;
        V entryEvidence; // 只关联后续独立真实执行原档，不由CREATE生成。
        std::shared_ptr<const n::NativeDebugThreadContinue> continueResult;
        ProjectNativeExecutionReceipt continueReceipt;
        bool continueArchived = false;
        // projectId：创建入口时记下的项目 ID。结束监控后项目会关闭，project.Info() 变为空指针，
        // 生成会话状态说明时改用这份副本，不再读取已关闭的项目（曾因此在结束监控时崩溃）。
        std::string projectId;
    };
    // 同owner/强线程保存来源档坐标，晚到API也不把它变成跨进程因果。没有新采集或事件队列。
    std::map<std::tuple<std::string, std::uint32_t, std::uint64_t>, DebugThreadEntrySave> debugThreadEntries;
    bool debugThreadEntryIncomplete = false;
    bool DebugThreadEntriesIncomplete() const {
        return debugThreadEntryIncomplete || std::any_of(debugThreadEntries.begin(), debugThreadEntries.end(), [](const auto& entry) {
            return entry.second.releaseAttempted && !entry.second.continueArchived;
        }) || std::any_of(current.members.begin(), current.members.end(), [](const auto& member) {
            return member.control.debugThreadEntryIncomplete;
        });
    }
    V DescribeDebugThreadEntries() const {
        Evidence::JsonArray rows;
        // openProject：项目仍打开时的项目信息；结束监控后项目关闭，这里为空指针，不能直接解引用。
        const auto* openProject = project.Info();
        for (const auto& [key, source] : debugThreadEntries) {
            (void)key;
            // continueProjectId：优先用创建入口时记下的项目 ID，其次用仍打开的项目；都没有时不生成续行文档。
            const std::string_view continueProjectId = !source.projectId.empty()
                ? std::string_view(source.projectId)
                : (openProject != nullptr ? std::string_view(openProject->projectId) : std::string_view());
            rows.push_back(V::makeObject({{"backendInstanceId", V::makeString(source.owner.backendInstanceId)},
                {"sourceKind", V::makeString("native-debug-owner-create-thread")},
                {"createEventSerial", V::makeString(std::to_string(source.source.event.serial))},
                {"tid", V::makeUInt(source.source.thread.tid)},
                {"threadCreation", V::makeString(std::to_string(source.source.thread.creationTime))},
                {"reportedStartAddress", V::makeString(std::to_string(source.source.reportedStartAddress))},
                {"disposition", V::makeString(source.disposition)}, {"error", V::makeUInt(source.error)},
                {"mappingGeneration", V::makeString(std::to_string(source.generation))},
                {"sourceArchived", V::makeBool(source.archived)}, {"sourceAcknowledged", V::makeBool(source.acknowledged)},
                {"sourceSegment", source.archived ? V::makeString(std::to_string(source.receipt.ordinal)) : V::makeNull()},
                 {"sourceSha256", source.archived ? V::makeString(source.receipt.sha256) : V::makeNull()},
                 {"createContinue", source.continueResult && !continueProjectId.empty()
                     ? NativeDebugThreadContinueDocument(continueProjectId, *source.continueResult, source.receipt)
                     : V::makeNull()},
                 {"continueArchived", V::makeBool(source.continueArchived)},
                 {"continueEvidence", source.continueArchived ? V::makeObject({
                     {"segmentOrdinal", V::makeString(std::to_string(source.continueReceipt.ordinal))},
                     {"recordSequence", V::makeString(std::to_string(source.continueReceipt.raw.flushed->lastSequence))},
                     {"sha256", V::makeString(source.continueReceipt.sha256)}}) : V::makeNull()},
                 {"entryEvidence", source.entryEvidence}}));
        }
        return V::makeArray(std::move(rows));
    }

    const n::ExecutionGroupMember* DebugMember(const n::OwnerIdentity& owner) const {
        const auto found = std::find_if(current.members.begin(), current.members.end(), [&](const auto& member) { return member.owner == owner; });
        return found == current.members.end() ? nullptr : &*found;
    }
    bool DebugEntryTracks(const n::ExecutionGroupMember& member, const n::NativeExecutionEvidence& execution) {
        if (execution.kind != n::NativeExecutionKind::EnterAttempt) return false;
        const auto found = debugThreadEntries.find({member.owner.backendInstanceId, execution.thread.tid, execution.thread.creationTime});
        if (found == debugThreadEntries.end()) return false;
        const auto& savedSource = found->second;
        if (!savedSource.archived || !savedSource.acknowledged || !savedSource.continueArchived ||
            !savedSource.continueResult || !savedSource.continueResult->succeeded ||
            !savedSource.continueResult->sourceAcknowledged || savedSource.disposition != "armed" ||
            !n::NativeDebugThreadEntryHasBoundary(savedSource.source, member.control.processInstanceId, member.control.processCreationTime) ||
            savedSource.owner != member.owner || !execution.binding ||
            savedSource.source.thread.identity != execution.thread.identity ||
            execution.event.backendInstanceId != savedSource.source.event.backendInstanceId ||
            (savedSource.entryEvidence.isNull() && savedSource.source.reportedStartAddress != execution.instructionAddress) ||
            !n::NativeExecutionAddressInBinding(*execution.binding, execution.instructionAddress,
                execution.thread.tid, execution.thread.creationTime) ||
            !member.control.breakpointHit || savedSource.generation != member.control.breakpointHit->mappingGeneration ||
            !execution.mappingGeneration || savedSource.generation != *execution.mappingGeneration ||
            execution.event.serial <= savedSource.source.event.serial) return false;
        const auto mapping = group.CheckMapping({member.owner, member.control},
            {execution.instructionAddress, 1}, savedSource.generation);
        return !mapping.win32Error && mapping.decision.executionAuthorized;
    }

    // 消费原owner的实际返回，不查询RIP、不再Continue；成功/失败都追加后置事实，不改原来源段。
    void ObserveDebugThreadContinueResults() {
        if (pendingExecutionAppend || pendingException || stackInstructionArchive.HasPendingTransaction() ||
            imageLoadArchive.HasPendingTransaction()) return; // Close中的直接调用也不能越过其它冻结事务。
        for (const auto& member : current.members) {
            const auto& result = member.control.debugThreadContinue;
            if (!result) continue;
            const auto found = debugThreadEntries.find({result->release.request.owner.backendInstanceId,
                result->source.thread.tid, result->source.thread.creationTime});
            if (found == debugThreadEntries.end()) continue; // 没有本handoff保存的来源，不构造替代来源或坐标。
            auto& item = found->second;
            if (!n::NativeDebugThreadContinueValid(*result) || result->release.request.owner != member.owner ||
                result->release.request.owner != item.owner || result->source != item.source ||
                (item.continueResult && item.continueResult != result)) {
                debugThreadEntryIncomplete = true; lastError = ERROR_INVALID_DATA; continue;
            }
            item.continueResult = result;
            if (!result->succeeded || !result->sourceAcknowledged) debugThreadEntryIncomplete = true;
            if (item.continueArchived || !archiveStatus) continue;
            if (!item.archived) { debugThreadEntryIncomplete = true; continue; }
            if (nativeOrdinal == UINT64_MAX) {
                archiveStatus = {ProjectError::LimitExceeded, 0, "debugThreadContinueOrdinalOverflow"};
                debugThreadEntryIncomplete = true; continue;
            }
            archiveStatus = WriteNativeDebugThreadContinue(project, nativeOrdinal + 1, previousSequence,
                *result, item.receipt, item.continueReceipt);
            if (!archiveStatus || !item.continueReceipt.verified || !item.continueReceipt.raw.flushed) {
                debugThreadEntryIncomplete = true; continue; // 首写失败锁存，不重调用系统Continue或伪造成功归档。
            }
            nativeOrdinal = item.continueReceipt.ordinal;
            previousSequence = item.continueReceipt.raw.flushed->lastSequence;
            item.continueArchived = true;
        }
    }

    // 只有原owner已持有的目的CREATE；原writer/ordinal串行使用，失败保留原事件及首错。
    void ObserveDebugThreadEntries() {
        if (pendingExecutionAppend || pendingException || stackInstructionArchive.HasPendingTransaction() ||
            imageLoadArchive.HasPendingTransaction()) return;
        debugThreadEntryIncomplete = DebugThreadEntriesIncomplete();
        const auto snapshot = current.members;
        for (const auto& initial : snapshot) {
            if (!n::NativeDebugThreadEntryHeld(initial.control)) continue;
            const auto source = *initial.control.debugThreadEntry;
            auto [position, inserted] = debugThreadEntries.try_emplace(
                std::tuple{initial.owner.backendInstanceId, source.thread.tid, source.thread.creationTime});
            auto& item = position->second;
            if (inserted) {
                item.owner = initial.owner;
                item.source = source;
                // 趁项目仍打开记下项目 ID，结束监控后生成状态说明时使用。
                if (const auto* openProject = project.Info()) item.projectId = openProject->projectId;
            }
            if (item.source != source || item.owner != initial.owner) {
                debugThreadEntryIncomplete = true; lastError = ERROR_INVALID_DATA; continue;
            }
            const auto* member = DebugMember(item.owner);
            if (!member || !n::NativeDebugThreadEntryHeld(member->control)) { debugThreadEntryIncomplete = true; continue; }
            if (!item.prepared) {
                auto* loader = AgentLoaderFor(initial.site.pid, initial.site.creationFileTime,
                    source.thread.tid, source.thread.creationTime);
                if (!closing && !cancel.load() && (AgentLoaderIdentityPending(initial.site.pid, initial.site.creationFileTime) ||
                    (loader && !loader->error && loader->registeredOwner != initial.owner.backendInstanceId))) continue;
                item.prepared = true; // 每个真实CREATE只执行一次安装，失败不在常驻轮询中重试副作用。
                item.disposition = "unsupported"; item.error = ERROR_NOT_SUPPORTED;
                const auto& state = member->control;
                const auto address = source.reportedStartAddress;
                if (loader && !loader->error && loader->registeredOwner == initial.owner.backendInstanceId) {
                    item.disposition = "product-agent-loader"; item.error = ERROR_SUCCESS;
                } else if (loader && loader->error) {
                    item.disposition = "identity-unavailable"; item.error = loader->error;
                } else if (closing || cancel.load() || !TrackingAllowed(state.pid, state.processCreationTime) ||
                    (threadControl && !threadControl->TrackingAllowed(state.pid, state.processCreationTime,
                        source.thread.tid, source.thread.creationTime))) {
                    item.disposition = "tracking-stopped"; item.error = ERROR_OPERATION_ABORTED;
                } else if (explicitExecutionOwners.contains(item.owner.backendInstanceId)) {
                    item.disposition = "binding-conflict"; item.error = ERROR_BUSY; // 用户显式站点不被自动来源改型。
                } else if (intent.paused || TargetPaused(state.pid, state.processCreationTime) ||
                    retainedOwners.contains(item.owner.backendInstanceId) ||
                    (threadControl && threadControl->RetainsStop(state.pid, state.processCreationTime,
                        source.thread.tid, source.thread.creationTime, source.event))) {
                    item.prepared = false; continue; // 原用户保留不授予新的执行范围；恢复意图后才推进。
                } else if (state.breakpoint && state.breakpoint->imageWriteProcess) {
                    item.disposition = "observation-only"; item.error = ERROR_SUCCESS;
                    // 写页owner继续保留原CREATE及ACK，不用写页代次冒充线程取指设防。
                } else if (!address) {
                    item.disposition = "address-unavailable"; item.error = ERROR_INVALID_ADDRESS;
                } else if (!state.breakpoint || state.breakpoint->monitoredTid || state.breakpoint->writeWatchBytes ||
                    state.breakpoint->imageWritePages || (!state.breakpoint->observationOnly && !state.breakpoint->rangeBytes)) {
                    item.disposition = "binding-conflict"; item.error = ERROR_BUSY;
                } else {
                    Handle process(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, state.pid));
                    Handle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, source.thread.tid));
                    FILETIME created{}, exited{}, kernel{}, user{}, threadCreated{}, threadExited{}, threadKernel{}, threadUser{};
                    MEMORY_BASIC_INFORMATION region{};
                    const auto number = [](FILETIME value) { return (std::uint64_t{value.dwHighDateTime} << 32) | value.dwLowDateTime; };
                    const bool identity = process && thread && GetProcessIdOfThread(thread.get()) == state.pid &&
                        GetProcessTimes(process.get(), &created, &exited, &kernel, &user) && number(created) == state.processCreationTime &&
                        GetThreadTimes(thread.get(), &threadCreated, &threadExited, &threadKernel, &threadUser) &&
                        number(threadCreated) == source.thread.creationTime;
                    const auto wait = identity ? WaitForSingleObject(thread.get(), 0) : WAIT_FAILED;
                    if (!identity) {
                        item.disposition = "identity-unavailable"; item.error = ERROR_INVALID_HANDLE;
                    } else if (wait == WAIT_OBJECT_0) {
                        item.disposition = "thread-exited"; item.error = ERROR_PROCESS_ABORTED;
                    } else if (wait != WAIT_TIMEOUT) {
                        item.disposition = "unsupported"; item.error = GetLastError();
                        if (!item.error) item.error = ERROR_GEN_FAILURE;
                    } else if (address < 0x0000800000000000ULL &&
                        VirtualQueryEx(process.get(), reinterpret_cast<const void*>(address), &region, sizeof(region)) == sizeof(region) &&
                        region.State == MEM_COMMIT && !(region.Protect & PAGE_GUARD) &&
                        (region.Type == MEM_IMAGE || region.Type == MEM_PRIVATE || region.Type == MEM_MAPPED)) {
                        item.memoryType = region.Type;
                        const auto displayed = member->control; // current会被原操作替换，不跨操作持借用引用。
                        for (const auto& range : displayed.breakpoint->executionRanges)
                            if (address >= range.base && address - range.base < range.bytes &&
                                (!range.imageEntry || range.imageEntry == address) && range.memoryType == region.Type && range.mappingGeneration &&
                                (range.siteRequestId.empty() || (range.monitoredTid == item.source.thread.tid && range.monitoredThreadCreation == item.source.thread.creationTime))) {
                                const auto checked = group.CheckMapping({item.owner, displayed}, {address, 1}, range.mappingGeneration);
                                if (!checked.win32Error && checked.decision.executionAuthorized) item.generation = range.mappingGeneration;
                            }
                        if (!item.generation) {
                            if (region.Type == MEM_IMAGE) current = group.FollowImageExecution({item.owner, displayed}, address, true);
                            else current = group.AddRange(displayed, address & ~std::uint64_t{4095}, 4096);
                        }
                        const auto* updated = DebugMember(item.owner);
                        item.error = item.generation ? 0 : current.operation && current.operation->win32Error ? current.operation->win32Error :
                            updated && updated->control.win32Error ? updated->control.win32Error : 0;
                        // 拒绝操作的快照不替代原实际Held；只从原owner重新回读恢复责任及成功范围。
                        current = group.QueryCachedWithoutCondition();
                        updated = DebugMember(item.owner);
                        if (updated && n::NativeDebugThreadEntryHeld(updated->control) && !updated->control.firstRecoveryFailure &&
                            updated->control.breakpoint && !updated->control.win32Error && !item.error) {
                            for (const auto& range : updated->control.breakpoint->executionRanges)
                                if (address >= range.base && address - range.base < range.bytes &&
                                    (!range.imageEntry || range.imageEntry == address) && range.mappingGeneration && range.memoryType == region.Type &&
                                    (range.siteRequestId.empty() || (range.monitoredTid == item.source.thread.tid && range.monitoredThreadCreation == item.source.thread.creationTime))) {
                                    const auto mapping = group.CheckMapping({item.owner, updated->control}, {address, 1}, range.mappingGeneration);
                                    if (!mapping.win32Error && mapping.decision.executionAuthorized) item.generation = range.mappingGeneration;
                                }
                        }
                        item.disposition = item.generation ? "armed" : item.error == ERROR_BUSY ? "binding-conflict" : "unsupported";
                        if (!item.generation && !item.error) item.error = ERROR_INVALID_STATE;
                    }
                }
                member = DebugMember(item.owner);
                if (!member || !n::NativeDebugThreadEntryHeld(member->control) || member->control.firstRecoveryFailure) {
                    debugThreadEntryIncomplete = true; lastError = ERROR_INVALID_STATE; continue; // 原Close恢复，不发ACK。
                }
                item.stopped = member->control; // 安装后的原同事件、真实范围代次，先于档案写入冻结。
                if (item.error) debugThreadEntryIncomplete = true;
            }
            if (!item.archived) {
                if (!archiveStatus) continue;
                if (nativeOrdinal == UINT64_MAX) { archiveStatus = {ProjectError::LimitExceeded, 0, "debugThreadEntryOrdinalOverflow"}; continue; }
                archiveStatus = WriteNativeDebugThreadEntry(project, item.owner, nativeOrdinal + 1, previousSequence,
                    item.stopped, item.generation, item.memoryType, item.disposition, item.error, item.receipt);
                if (!archiveStatus || !item.receipt.verified || !item.receipt.raw.flushed) { debugThreadEntryIncomplete = true; continue; }
                nativeOrdinal = item.receipt.ordinal; previousSequence = item.receipt.raw.flushed->lastSequence;
                item.archived = true; // 共享顺序只推进一次；ACK失败不能重复写同一段。
            }
            if (!item.acknowledged) {
                if (item.ackAttempted) continue; // 失败保留原档/原事件，交原Close清退，不后台重试确认。
                item.ackAttempted = true;
                item.acknowledged = group.AcknowledgeDebugThreadEntry({item.owner, item.stopped});
                if (!item.acknowledged) { debugThreadEntryIncomplete = true; lastError = ERROR_INVALID_STATE; continue; }
                item.stopped = {}; // ACK以后只留归档坐标/强来源，用户保留的停点也不复制整组历史。
            }
            if (item.releaseAttempted || closing || cancel.load() || intent.paused) continue;
            member = DebugMember(item.owner);
            if (!member || TargetPaused(member->site.pid, member->site.creationFileTime) ||
                !TrackingAllowed(member->site.pid, member->site.creationFileTime) ||
                retainedOwners.contains(item.owner.backendInstanceId) || explicitExecutionOwners.contains(item.owner.backendInstanceId) ||
                (threadControl && threadControl->RetainsStop(member->site.pid, member->site.creationFileTime,
                    source.thread.tid, source.thread.creationTime, source.event))) continue;
            item.releaseAttempted = true;
            const n::ExecutionGroupSessionEntry release{item.owner, member->control};
             current = ContinueSavedEntries(std::span(&release, 1), false); // 消费原CREATE，不置TF、不开放页；独立取指由原NX捕获。
             ObserveDebugThreadContinueResults(); // 先保存原实际返回，再准许后续独立执行形成生产关联。
            member = DebugMember(item.owner);
            if (!member || member->control.win32Error || member->control.status == n::NativeControlStatus::RecoveryRequired) {
                debugThreadEntryIncomplete = true; lastError = member ? member->control.win32Error : ERROR_INVALID_STATE;
            }
        }
    }
    struct MemoryPayload {
        n::NativeExecutionRange range; // 原登记范围或精确映像入口所在页与冻结区域的交集。
        std::uint64_t imageBindingRevision = 0; // 非零为同owner精确映像绑定；不是映像装载或内容代次。
        std::uint64_t mappingGeneration = 0; // 原执行命中的本地准入代；同址重新准入不能命中旧内容缓存。
        std::optional<n::NativeMappingContentKey> contentKey; // 原owner完整身份、代次和范围；使用前仍重核资格。
        V execution; // 同sample的原生段坐标及强实例；历史目录不保存可调用的控制票据。
        Evidence::JsonArray chunks; // 每段均复用raw-memory格式，只有核验成功段才发布可读取坐标。
        std::uint64_t capturedBytes = 0, archivedBytes = 0, visitedBytes = 0;
        const char* stage = "memory-payload-extraction-interrupted";
        DWORD error = ERROR_GEN_FAILURE;
        bool completeRange = false, heldAtBothChecks = false;
    };
    using PayloadKey = std::tuple<std::string, std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t>;
    std::map<PayloadKey, MemoryPayload> memoryPayloads; // 不随准入窗口淘汰；原私有范围/映像绑定各取首个真实入口停点。
    std::uint64_t memoryOrdinal = 0;
    std::optional<std::uint64_t> memoryPrevious = 0;
    ProjectResult memoryArchiveStatus;
    bool memoryLaneReady = false, memoryAppendBlocked = false, memoryIncomplete = false;
    V memoryMappingFailure = V::makeNull(); // 最近一次原代次拒绝的实际范围和原因，不按当前地址替换旧代。
    std::uint64_t mappingLifecycleAccepted = 0, mappingLifecycleRevoked = 0; // 真实接纳/撤资格回执计数，不代表已归档。
    std::uint64_t mappingProtectionObservedEvents = 0, mappingProtectionCoverageLossEvents = 0;
    std::uint64_t mappingLifecycleArchiveVerifiedEvents = 0, mappingLifecycleArchiveBindingFailures = 0;
    bool mappingLifecycleCounterOverflow = false; // 真实u64计数耗尽单独公开，不把饱和值冒充精确总量。
    V mappingLifecycleLast = V::makeNull(); // 已认证生命周期包的最近owner回执；原包由API writer归档，按operationId核对。
    bool automaticThreadScopeIncomplete = false; // 实际执行线程未能发布范围时保留停点与真实缺口。
    std::map<std::string, ULONGLONG> failedOwnerRecovery; // 原owner下一次允许重试清退的时刻；存在即永久撤销本轮准入资格。
    V lastRetiredTargetRejection = V::makeNull(); // 最近一次已认证来源向清退实例发出的迟到请求；不由拒绝总数推断。
    std::wstring agentPath; // 主capture使用的同一产品Agent路径，不另接受用户DLL参数。
    const std::map<std::wstring, std::wstring> rawOptions; // 根实际发布的四项Raw值，本轮全部递归来源只继承此副本。
    SourcePacket onPacket; // 借原worker合并到唯一API归档流。
    TargetDiscovered onTarget; // 同一worker登记网络目标，不等待目标首个API包。
    bool callbacksDetached = false;
    std::map<std::pair<DWORD, std::uint64_t>, std::optional<Evidence::CapturedProcessImage>> processImages;
    // 每个已核验强实例只查询一次；失败也缓存未知，不随事件和范围追加反复访问现场。
    const std::optional<Evidence::CapturedProcessImage>& RememberImage(HANDLE process, DWORD pid, std::uint64_t creation)
    {
        const auto key = std::make_pair(pid, creation); // 不同创建代次即使PID相同也不能共用名称。
        const auto [entry, inserted] = processImages.try_emplace(key); // 原worker串行访问的值缓存。
        if (inserted)
        {
            entry->second = CaptureVerifiedProcessImage(process, pid, creation);
        }
        return entry->second;
    }
    struct Source {
        DWORD pid = 0;
        std::uint64_t creation = 0, session = 0, revision = 0, dropped = 0, deliveryDropped = 0;
        std::uint64_t cleanupOnlyPackets = 0; // 封存后只排空清退包，不补写原归档或伪称原业务完整。
        bool ready = false, ended = false, failed = false;
        bool stopping = false; // 已请求停止的采集器只排空尾包，不再授予来源认证或Ready资格。
        DWORD error = 0;
        Handle sectionProcess; // 原准入对象的本地副本，供Ready后转交receiver，不用裸PID补开。
        bool sectionRetired = false; // 退休只执行一次，不在每轮采集扫描全部引用历史。
        std::optional<m::CaptureStartupProgress> startup;
        std::optional<m::CaptureResult> result;
        std::optional<ApiTransferAgentCapture::StopRequest> firstStop;
        std::unique_ptr<ApiTransferAgentCapture> capture;
        std::optional<ApiTransferAgentCapture::Batch> draining; // 原worker持有尚未处理的原FIFO，不重复入队或换writer。
        std::size_t drainingOffset = 0;
    };
    std::map<std::pair<DWORD, std::uint64_t>, Source> sources; // 强实例各持一份控制器，旧PID尾队列不覆盖新代次。
    struct AgentLoader {
        m::CaptureAgentLoaderThread identity;
        std::string registeredOwner;
        DWORD error = 0;
    };
    std::vector<AgentLoader> agentLoaders;
    AgentLoader* AgentLoaderFor(DWORD pid, std::uint64_t creation, DWORD tid, std::uint64_t threadCreation) {
        const auto found = std::find_if(agentLoaders.begin(), agentLoaders.end(), [&](const auto& value) {
            const auto& id = value.identity;
            return id.pid == pid && id.processCreation == creation && id.tid == tid && id.threadCreation == threadCreation;
        });
        return found == agentLoaders.end() ? nullptr : &*found;
    }
    bool AgentLoaderIdentityPending(DWORD pid, std::uint64_t creation) const {
        const auto source = sources.find({pid, creation});
        return source != sources.end() && !source->second.ready && !source->second.failed && !source->second.ended &&
            (!source->second.startup || (!source->second.startup->reusedResident && !source->second.startup->agentModuleVerified)) &&
            std::none_of(agentLoaders.begin(), agentLoaders.end(), [&](const auto& value) {
                return value.identity.pid == pid && value.identity.processCreation == creation;
            });
    }
    void ApplyAgentLoaderIdentities() {
        for (auto& loader : agentLoaders) {
            auto& id = loader.identity;
            if (loader.error || !id.process || !id.thread) continue;
            const auto member = std::find_if(current.members.begin(), current.members.end(), [&](const auto& value) {
                return value.site.pid == id.pid && value.site.creationFileTime == id.processCreation && !value.control.clean;
            });
            if (member == current.members.end() || !member->control.attached || !member->attachAccepted ||
                loader.registeredOwner == member->owner.backendInstanceId || WaitForSingleObject(id.thread.get(), 0) == WAIT_OBJECT_0) continue;
            loader.error = group.RegisterAgentLoaderThread(member->owner,
                reinterpret_cast<std::uintptr_t>(id.process.get()), reinterpret_cast<std::uintptr_t>(id.thread.get()));
            if (!loader.error) {
                loader.registeredOwner = member->owner.backendInstanceId;
                id.process.reset(); id.thread.reset(); // 原owner已复制真实线程；本worker不继续占查询副本。
            }
            else {
                const auto source = sources.find({id.pid, id.processCreation});
                if (source != sources.end()) { source->second.failed = true; source->second.error = loader.error; }
                lastError = loader.error;
            }
        }
    }
    enum class Admission { Initial, Armed, Paused, Rearming, Running, Done };
    static const char* AdmissionName(Admission stage)
    {
        switch (stage) {
        case Admission::Initial: return "initial";
        case Admission::Armed: return "owner-armed";
        case Admission::Paused: return "range-paused";
        case Admission::Rearming: return "range-rearming";
        case Admission::Running: return "range-running";
        case Admission::Done: return "completed";
        }
        return "unknown";
    }
    struct Transfer {
        m::TransferHandoffRequest request;
        DWORD source = 0, error = ERROR_IO_PENDING;
        std::uint64_t base = 0, bytes = 0;
        ULONGLONG started = 0;
        Handle target; // 保留从准入到ACK的真实目标对象。
        Admission stage = Admission::Initial;
        const char* failedStage = nullptr; // 异步首错发生阶段，Done不会覆盖。
        const char* failedDetail = nullptr; // 具体拒绝分支，区分同为initial/170的不同原因。
        V failureSnapshot = V::makeNull(); // Finish当次实际使用的状态，后续Describe不改写。
        V targetLifetimeFailure = V::makeNull(); // 原目标句柄在准入拒绝当次的等待/代次/退出回执。
        bool ownPause = false;
        bool trackingCancelled = false; // 用户仅撤执行追踪，不将此请求归为API来源故障。
        std::string admittedOwner; // 成功ACK绑定实际owner代次，重开后不得复用旧成功。
        bool rearmTrackedRange = false; // 本次API操作把已登记页恢复为X，需冻结目标并由原owner重设NX。
        bool rearmedTrackedRange = false; // 原owner在Held事件内已成功重设NX并通过完整范围回读。
        std::optional<m::ImageProtectionHandoffFields> imageProtection;
        std::vector<std::pair<n::NativeMappingSpan, std::uint64_t>> imageProtectionMappings;
        std::uint64_t imageProtectionAllocation = 0, imageProtectionLoadSerial = 0;
        V imageProtectionStop = V::makeNull();
        V imageProtectionInitialInstallWait = V::makeNull(); // 首次实际等待快照，不由之后的成功状态补证。
        bool imageProtectionMappingsFrozen = false;
        std::string pauseRequestId; // 只结清本次主动暂停票据，不按ManualPause标签释放其它请求。
        V entryObservation = V::makeNull(); // 精确请求入口的首份已核验执行坐标，不借用同进程最后一个停点。
        struct ThreadEntry {
            std::uint64_t eventSerial = 0; // 已刷盘原生入口的事件号，不从API返回推断执行。
            std::optional<std::uint64_t> observedQpc; // 原owner观察时刻，不是CPU精确取指时刻。
            std::uint64_t qpcFrequency = 0;
            V observation; // 原raw-native段坐标；返回包迟到后仍指向已保存的同线程入口。
        };
        std::map<std::pair<DWORD, std::uint64_t>, std::vector<ThreadEntry>> pendingThreadEntries; // 保留晚到返回前实际入口，调用前首事件不能遮掉后续有效观察。
        V rangeObservation = V::makeNull(); // 内存操作没有调度入口，单独保留登记范围内的首份真实执行观察。
        bool imageExecution = false; // 精确MEM_IMAGE地址独立准入，不放宽原私有NX判断。
        std::optional<n::ExecutionGroupSite> initialImageSite; // 原API地址→当前远程模块/RVA；普通DR直接首准入。
        bool initialImageOwner = false; // 仅Prepare时无owner可创建一次；已有owner绝不重开/转换。
        std::optional<n::OwnerIdentity> initialImageOwnerIdentity;
        std::optional<std::uint64_t> initialProcessObservationRequest; // 实际先提交的whole-process job，不是额外授权或owner占位。
        V initialProcessObservationOwner = V::makeNull(); // 原job Ready与实际owner一致后才记录复用。
        std::string initialImageBindingId; // 普通DR沿原requestId及mappingGeneration，不伪造转换revision。
        std::unique_ptr<m::WindowHookModule> windowHook;
        Handle windowHookFile; // Freeze the verified source file against replacement until owner retirement.
        bool windowHookWaitingAccepted = false, windowHookRevoked = false, windowHookCleanupComplete = false;
        bool windowHookReusedObservation = false, windowHookSharedPages = false;
        bool windowHookObservationComplete = false, windowHookHardwareEntry = false; // 入口原事件ACK/真实槽归还，与实际Unhook分开。
        bool windowHookQualificationRevoked = false, windowHookProtectionRetained = false;
        std::string windowHookSiteId;
        const char* windowHookRetirement = nullptr;
        std::uint64_t windowHookAddress = 0, windowHookLoadEvent = 0;
        std::optional<n::NativeEventKey> windowHookRetainedEvent; // 撤权时已经Held的原事件，只保留保存责任。
        V windowHookBinding = V::makeNull(); // Original owner load event and independently resolved target VA.
        V windowHookMappingFailure = V::makeNull(); // 原CheckMapping失败的同次结果，不从终态推原因。
        std::optional<m::ApiMonitorEventPacket> windowHookUnhook;
        std::optional<Detection::EvidenceRef> windowHookUnhookArchive;
        bool processCreation = false; // kind7本身不授执行资格；strict成功返回另开API观察，挂起入口另由原CREATE设防。
        bool processObservationAuthorized = false, processCreateArchiveConflict = false;
        V processCreateArchive = V::makeNull(); // 同成功创建原包的正式strict坐标；不作为执行事实。
        std::uint64_t sourceSession = 0; // 创建准入冻结原capture会话，迟到Resume不跨会话解除CREATE。
        bool observationOwnerEstablished = false; // 真实观察附加已就绪；等待Agent不再独占后续范围更改。
        bool rangeAcknowledged = false; // 成功仅确认同原owner真实NX范围，独立于Agent Ready与执行线程授权。
        bool agentReadyAtAcknowledgement = false; // 冻结ACK时的真实Ready状态，不随晚到Ready改写。
        bool observationBootstrap = false; // 旧回执字段保留；新映像首准入直接绑定，不再建立观察owner。
        std::string coldRequestId; // 原CREATE中的精确安装事务；普通Pause/范围请求不复用此身份。
        V coldAdmission = V::makeNull(); // 冻结该安装事务的原回执，后续边界水位不改写它。
        V nativeProcessCreateEvidence = V::makeNull(); // 同强来源/操作号的ANPC1原文；不以创建成功证明执行。
        bool nativeProcessCreateConflict = false; // 合法原包或kind7身份矛盾永久保留，不能被重发消除。
        V coldResumeReturn = V::makeNull(); // 原AATR1成功返回及CREATE释放回执；不表示Ready、scope或执行。
        bool coldCreateBoundaryReleased = false; // 只表示原CREATE调试事件已归还，不消费调用方挂起计数。
        std::uint64_t coldCreateEntryAddress = 0, coldCreateEntryRevision = 0; // 只记录原CREATE中实际安装的精确映像入口。
        std::uint64_t imageBindingRevision = 0; // ACK固定实际转换代次，不借后来的同址站点。
        std::uint64_t mappingGeneration = 0; // 本请求首次取得真实设防时冻结；ACK重连不得按地址换成新代。
        V imageConversion = V::makeNull(); // 冻结本请求转换结果，不随目标最后一次回读改写历史。
        std::optional<n::NativeEventKey> imageFailureEvent; // 转换失败时仍属原owner的事件，不被普通自动继续消费。
        std::optional<n::NativeEventKey> rolledBackImagePause; // 完整回滚后仅可归还本请求原手动暂停，不释放执行停点。
        bool threadApiObserved = false, threadApiOutcomeKnown = false, threadApiCallFailed = false;
        bool threadApiSucceeded = false, threadApiStrong = false;
        bool threadApiExecutionEligible = false; // 原返回另满足该类关联条件；Resume须释放最后一次挂起。
        std::optional<m::ApiMonitorEventPacket> threadApiPacket; // 正式回读须与原实时返回的业务字段相等。
        std::optional<Detection::EvidenceRef> threadApiArchive; // 原writer严格回读后的API坐标，不由operationId生成。
        std::uint64_t threadApiEnterQpc = 0, threadApiReturnQpc = 0; // 原API调用窗口，不使用接包时刻。
        bool threadApiConflict = false; // 重复/矛盾原包不能被后到值覆盖成确认。
        std::uint32_t threadApiTid = 0;
        std::uint64_t threadApiCreation = 0;
        V threadApiEvidence = V::makeNull(); // 同一原包、同一操作号核验的强线程身份。
        std::wstring restoreRequestBody; // AACR1固定请求正文；重复矛盾不由后到请求覆盖。
        V threadExecutionEvidence = V::makeNull(); // 与该原包强线程身份相等的原owner执行停点。
    };
    std::deque<Transfer> transfers; // 处理中请求与终态短窗口；Hook重连不会重复建owner。
    std::set<std::pair<DWORD, std::uint64_t>> protectionCleanupSources;
    std::uint64_t protectionCleanupTimeouts = 0;
    ApiCallbackEntryAdmissions callbackEntries; // 已认证AACB1先于同步请求到达时保留原观察，绝不按地址猜关系。
    ApiNativeProcessCreateAdmissions nativeProcessCreates; // ANPC1与kind7可先后到达，只关联原值，不另建准入等待。
    struct ProcessCreateArchive {
        m::ApiMonitorEventPacket packet;
        Detection::EvidenceRef evidence;
        bool conflict = false;
    };
    std::map<std::tuple<DWORD, std::uint64_t, std::uint64_t>, ProcessCreateArchive> processCreateArchives;
    // 键依次为来源PID/创建代次/会话、目标PID/创建代次、初始TID/创建代次。
    using ColdResumeKey = std::tuple<DWORD, std::uint64_t, std::uint64_t, DWORD, std::uint64_t, DWORD, std::uint64_t>;
    struct ColdResumeReturn {
        Evidence::ApiThreadResumeFieldsV1 fields; // 原句柄回读的强进程/线程身份，IP可以合法缺失。
        std::uint64_t operationId = 0; // 没有前置IP交接时为零，不借用创建操作号补造关联。
        bool nativeApi = false; // 只区别原NtResumeThread与ResumeThread，两个接口各按真实返回约定核验。
    };
    std::map<ColdResumeKey, ColdResumeReturn> coldResumeReturns; // 首份真实成功返回可早于kind7；同强线程只保存一次。
    bool callbackFailed = false;
    const char* prepareStage = "request-envelope"; // 本次请求的实际拒绝阶段，不随后续ACK清零。
    DWORD prepareClient = 0; // 管道提供的真实来源PID，不能用请求正文冒充。
    bool prepareAuthenticated = false;
    std::optional<m::ImageProtectionHandoffFields> prepareProtection;
    V prepareTimeValidation = V::makeNull(); // 仅本次同步Prepare的原比较值；异步拒绝不能借用。
    V prepareImageLoadValidation = V::makeNull(); // 原发布值与同owner串行回读分别记录，未知不是日志丢失。
    V firstRejectedRequest = V::makeNull(), lastRejectedRequest = V::makeNull(); // 首错永久保留，仅保存首尾两份。
    void RecordRejectedRequest(const m::TransferHandoffRequest& rejectedRequest, DWORD source,
        bool authenticated, const char* stage, DWORD error, bool asynchronous)
    {
        FILETIME rejectedUtc{};
        GetSystemTimePreciseAsFileTime(&rejectedUtc);
        LARGE_INTEGER rejectedQpc{}, frequency{};
        QueryPerformanceCounter(&rejectedQpc);
        QueryPerformanceFrequency(&frequency);
        lastRejectedRequest = V::makeObject({
            {"stage", V::makeString(stage)}, {"error", V::makeUInt(error)},
            {"asynchronous", V::makeBool(asynchronous)},
            {"sourcePid", source ? V::makeUInt(source) : V::makeNull()},
            {"sourceAuthenticated", V::makeBool(authenticated)},
            {"sourceCreationFileTime", V::makeString(std::to_string(rejectedRequest.sourceCreation))},
            {"sourceTid", V::makeUInt(rejectedRequest.sourceTid)},
            {"sourceThreadCreationFileTime", V::makeString(std::to_string(rejectedRequest.sourceThreadCreation))},
            {"targetPid", V::makeUInt(rejectedRequest.targetPid)},
            {"targetCreationFileTime", V::makeString(std::to_string(rejectedRequest.targetCreation))},
            {"address", V::makeString(std::to_string(rejectedRequest.address))},
            {"handoffKind", V::makeUInt(rejectedRequest.kind)},
            {"requestOperationId", V::makeString(std::to_string(rejectedRequest.operationId))},
            {"requestUtc", V::makeString(std::to_string(rejectedRequest.requestedUtc))},
            {"rejectedUtc100ns", V::makeString(std::to_string((static_cast<std::uint64_t>(rejectedUtc.dwHighDateTime) << 32) | rejectedUtc.dwLowDateTime))},
            {"rejectedQpc", rejectedQpc.QuadPart > 0 ? V::makeString(std::to_string(rejectedQpc.QuadPart)) : V::makeNull()},
            {"qpcFrequency", frequency.QuadPart > 0 ? V::makeString(std::to_string(frequency.QuadPart)) : V::makeNull()},
            {"imageProtectionPhase", !asynchronous && prepareProtection ? V::makeUInt(prepareProtection->phase) : V::makeNull()},
            {"requestOrdinal", asynchronous ? V::makeNull() : V::makeString(std::to_string(requests))},
            {"requestTimeValidation", asynchronous ? V::makeNull() : prepareTimeValidation},
            {"imageLoadValidation", asynchronous ? V::makeNull() : prepareImageLoadValidation}});
        if (firstRejectedRequest.type() == Evidence::JsonType::Null) firstRejectedRequest = lastRejectedRequest;
    }
    std::shared_ptr<ApiTransferControl> control; // 本轮最后意图对象，原worker独占原生应用。
    ApiTransferControl::Intent intent; // 当前worker已读请求，与实际Held分别报告。
    std::uint64_t appliedControlRevision = 0; // 全体成员达到请求状态后才推进。
    ULONGLONG controlTick = GetTickCount64(); // 暂停区间不计入交接准入预算。
    std::set<std::string> retainedOwners; // 用户暂停保留的原owner，内部Continue不得释放。
    std::set<std::string> explicitExecutionOwners; // 用户绑定及步进停点只由精确执行动作放行，普通Resume不消费。
    std::map<std::string, n::NativeEventKey> deferredAttempts; // 同一原事件只尝试一次，失败不在常驻轮询中重复Continue。
    DWORD deferredExecutionError = 0;
    struct PendingExecution {
        ApiTransferControl::ExecutionState state;
        ULONGLONG started = GetTickCount64();
        bool admitted = false;
        std::string pauseRequestId;
        std::optional<n::NativeStepRequest> stepRequest; // 原owner实际生成的步进身份，回读不能认领下一笔步进。
    };
    std::map<std::pair<std::string, std::uint64_t>, PendingExecution> pendingExecutions; // 原步进与其CancelStep分别保留修订。

    using MemberKey = std::pair<DWORD, std::uint64_t>; // 进程编号与创建代次共同定位成员。
    struct MemberControl {
        ApiTransferControl::MemberIntent intent; // 原worker已经读取的成员请求。
        std::uint64_t appliedRevision = 0; // 真正达到Held/运行/clean或等待新请求后才推进。
        bool accepted = false; // 至少核验过本集合的真实成员，裸PID请求不得控制其它实例。
        bool cleanupPending = false; // 取消追踪引入的清退责任，不被随后ResumeTracking抹掉。
        bool reopenPending = false; // 已clean；继续追踪仅允许后续真实请求重新准入。
        ULONGLONG nextClose = 0; // 原采集循环中的有界重试节流，不创建新定时器或循环。
        std::string retiredOwner; // 已请求清退的原owner，重开后仍保留其历史身份。
        std::uint64_t apiReadmissionAfterQpc = 0; // worker实际接纳恢复追踪的同机QPC；此前已返回的迟到包不重建owner。
        const char* stage = "member-control-unresolved"; // 请求阶段，不假装已暂停或已附加。
        DWORD error = 0; // 原owner精确错误或未找到实例。
    };
    std::map<MemberKey, MemberControl> memberControls; // 同一worker独占应用，UI只发布纯意图。
    std::vector<n::ExecutionGroupMember> retiredMembers; // 重开前保存旧clean原回执，不把旧请求指向新owner。
    std::unique_ptr<ApiExplicitTargets> explicitTargets; // 原worker显式请求处理段，借用现有集合及writer。
    std::unique_ptr<KernelThreadSource> kernelThreadSource; // 原worker只读既有driver线程事实，不影响原API来源认证。
    DWORD apiThreadObservationError = ERROR_SUCCESS; // 普通返回补接实际提交首错，独立于同步范围ACK和驱动来源。
    DWORD apiSectionMapObservationError = ERROR_SUCCESS; // 节映射目的进程观察的首个提交/身份错误。
    DWORD apiWriteObservationError = ERROR_SUCCESS; // 已确认跨进程写入的目的观察错误，与执行设防分开。

    // 来源归属来自原callback冻结的双强实例，授权来自原sample历史窗口；不要求伪API包或成功事件。
    bool KernelThreadEligible(const KSWORD_ARK_THREAD_NOTIFY_FACT& fact)
    {
        return automaticTransfers && !closing && !cancel.load() && captureScope &&
            fact.timeUtc100ns > 0 && fact.sourcePid != fact.targetPid &&
            TrackingAllowed(fact.sourcePid, fact.sourceProcessCreation) &&
            TrackingAllowed(fact.targetPid, fact.targetProcessCreation) &&
            !TargetPaused(fact.sourcePid, fact.sourceProcessCreation) &&
            !TargetPaused(fact.targetPid, fact.targetProcessCreation) &&
            captureScope->ThreadTrackingAllowed(fact.targetPid, fact.targetProcessCreation,
                fact.targetTid, fact.targetThreadCreation) &&
            (!threadControl || threadControl->TrackingAllowed(fact.targetPid, fact.targetProcessCreation,
                fact.targetTid, fact.targetThreadCreation)) &&
            captureScope->ThreadHandoffAllowed(fact.sourcePid, fact.sourceProcessCreation, fact.sourceTid,
                fact.sourceThreadCreation, static_cast<std::uint64_t>(fact.timeUtc100ns)) &&
            captureScope->ThreadWasAuthorized(fact.sourcePid, fact.sourceProcessCreation, fact.sourceTid,
                fact.sourceThreadCreation, static_cast<std::uint64_t>(fact.timeUtc100ns)) == CaptureScopeDecision::Accepted;
    }
    std::shared_ptr<CaptureTargetScope> captureScope; // 与原capture共享身份历史，仅原worker可访问。
    std::unique_ptr<ThreadControl> threadControl; // 原worker线程票据账，只持本轮自己一次Suspend责任，不创建第二owner。
    bool automaticTransfers = true; // 未选自动接续仍可显式添加目标，不开放Hook自动纳入。
    bool holdBreakpointExceptions = false; // 构造时冻结的明确策略，自动跟踪本身不启用。

    Handle CopySectionSource(HANDLE process, DWORD pid, std::uint64_t creation)
    {
        // 只复制已准入且仍存活的原对象；可选复制权限不足不破坏普通API采集。
        if (!process || process == INVALID_HANDLE_VALUE || GetProcessId(process) != pid ||
            m::transferProcessCreation(process) != creation || WaitForSingleObject(process, 0) != WAIT_TIMEOUT)
        {
            sectionReferenceSourceError = ERROR_INVALID_HANDLE;
            return {};
        }
        HANDLE copied = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), process, GetCurrentProcess(), &copied,
            0, FALSE, DUPLICATE_SAME_ACCESS))
        {
            sectionReferenceSourceError = GetLastError();
            return {};
        }
        return Handle(copied);
    }

    // packetSourcePid/packetSourceCreation：本包来源进程的 PID 与创建时间，区别于成员 sourcePid/sourceCreation（原主来源）。
    DWORD SubmitSectionMapObservation(DWORD packetSourcePid, std::uint64_t packetSourceCreation,
        const m::ApiMonitorEventPacket& packet, const Detection::EvidenceRef& evidence)
    {
        if (!automaticTransfers || closing || cancel.load()) return ERROR_SUCCESS;
        if (!explicitTargets) return ERROR_NOT_READY;
        const auto mapping = Evidence::ReadApiSectionMapEvidence(packet);
        if (!mapping.returned) return ERROR_INVALID_DATA; // 旧AASM1或损坏AASM2没有目的观察所需的强返回。
        if (mapping.outcome != Evidence::ApiSectionMapOutcome::Accepted) return ERROR_SUCCESS; // 失败映射只保留原API事实。
        constexpr std::uint64_t required = Evidence::ApiSectionMapReturnActorIdentity |
            Evidence::ApiSectionMapReturnTargetIdentity | Evidence::ApiSectionMapReturnTargetStable;
        const auto& fields = *mapping.returned;
        if (packetSourcePid != packet.pid || !packetSourceCreation || (fields.flags & required) != required ||
            fields.actorCreationFileTime != packetSourceCreation || fields.targetPid > MAXDWORD || !fields.targetPid ||
            fields.targetPid == packetSourcePid || !fields.targetCreationFileTime) return ERROR_INVALID_DATA;

        ApiExplicitTargets::ApiProcessObservation source;
        source.packet = packet;
        source.sourceCreation = packetSourceCreation;
        source.evidence = evidence;
        source.targetPid = static_cast<DWORD>(fields.targetPid);
        source.targetCreation = fields.targetCreationFileTime;
        return explicitTargets->SubmitApiProcess(source,
            [this](const ApiExplicitTargets::ApiProcessObservation& original) {
                return ApiProcessObservationEligible(original);
            });
    }

    DWORD AdmitSectionSource(DWORD pid, std::uint64_t creation, std::uint64_t session)
    {
        if (sectionReferencesRetired) return ERROR_OPERATION_ABORTED;
        if (!session || !SourceReady(pid, creation) || !SourceAuthenticated(pid, creation) ||
            SourceSession(pid, creation) != session) return ERROR_IO_PENDING;
        auto archived = deferredSectionArchives.lower_bound({pid, creation, session, 0});
        for (auto it = archived; it != deferredSectionArchives.end() && it->first.sourcePid == pid &&
            it->first.sourceCreationFileTime == creation && it->first.sourceSession == session; ++it)
        {
            for (auto& original : it->second)
            {
                if (original.processObservationAttempted || !automaticTransfers) continue;
                original.processObservationAttempted = true;
                const auto observationError = SubmitSectionMapObservation(pid, creation, original.packet, original.evidence);
                if (observationError && observationError != ERROR_ALREADY_EXISTS && !apiSectionMapObservationError)
                    apiSectionMapObservationError = observationError;
            }
        }
        if (!sectionReferencesInitialized) return sectionReferenceSetupError;
        HANDLE process = nullptr;
        if (pid == sourcePid && creation == sourceCreation) process = originalSectionProcess.get();
        else if (const auto found = sources.find({pid, creation}); found != sources.end())
            process = found->second.sectionProcess.get();
        if (!process) return sectionReferenceSourceError ? sectionReferenceSourceError : ERROR_NOT_READY;
        const auto error = sectionReferences.AdmitSource(process, session);
        if (error) sectionReferenceSourceError = error;
        else
        {
            archived = deferredSectionArchives.lower_bound({pid, creation, session, 0});
            for (; archived != deferredSectionArchives.end() && archived->first.sourcePid == pid &&
                archived->first.sourceCreationFileTime == creation && archived->first.sourceSession == session;)
            {
                for (auto& original : archived->second)
                {
                    if (original.presented) continue;
                    sectionReferenceHistoryDocument.reset();
                    const auto receipt = sectionReferences.BindArchived(archived->first, original.packet, original.evidence);
                    sectionReferenceHistory.Archived(archived->first, original.packet, original.evidence, receipt, sectionReferences);
                    original.presented = receipt.error != ERROR_NOT_ENOUGH_MEMORY && receipt.error != ERROR_OUTOFMEMORY &&
                        receipt.error != ERROR_NOT_READY && receipt.error != ERROR_IO_PENDING;
                    if (receipt.error) sectionReferenceSourceError = receipt.error;
                }
                std::erase_if(archived->second, [](const auto& original) { return original.presented; });
                if (archived->second.empty()) archived = deferredSectionArchives.erase(archived);
                else ++archived; // 成功原文已由receiver拥有，不再逐请求扫描/复制完整已交历史。
            }
        }
        return error;
    }

    void RetireSectionSource(DWORD pid, std::uint64_t creation, std::uint64_t session)
    {
        // 已认证但未Ready的会话也保留退休墓碑，使其原pin能够得到清退回复。
        if (sectionReferencesInitialized && session)
        {
            sectionReferenceHistoryDocument.reset();
            (void)sectionReferences.RetireSource(pid, creation, session);
        }
    }

    m::SectionReferenceResponse PrepareSectionReference(const m::SectionReferenceRequest& reference,
        DWORD bytes, bool cleanupOnly)
    {
        m::SectionReferenceResponse reply; // 无真实准入/身份时保留Retry，不能让源端误清未转交引用。
        reply.pinId = reference.pinId;
        reply.session = reference.sourceSession;
        reply.operationId = reference.mapOperationId;
        if (!m::ValidSectionReferenceRequest(reference, bytes)) return reply;
        ULONG client = 0;
        if (std::wstring_view(reference.token) != endpoint.token ||
            !GetNamedPipeClientProcessId(pipe, &client) || client != reference.sourcePid)
        {
            reply.error = ERROR_ACCESS_DENIED;
            return reply;
        }
        try
        {
            const auto session = SourceSession(reference.sourcePid, reference.sourceCreation);
            if (!session || session != reference.sourceSession) { reply.error = ERROR_NOT_READY; return reply; }
            if (!sectionReferencesInitialized)
            {
                reply.error = sectionReferenceSetupError;
                // 此capture已永久关闭引用接收，且来源会话来自原认证采集；没有候选需要源端继续持有。
                if (sectionReferencesRetired) reply.disposition = m::SectionReferenceDisposition::Unknown;
                return reply;
            }
            const auto found = sources.find({reference.sourcePid, reference.sourceCreation});
            const bool root = reference.sourcePid == sourcePid && reference.sourceCreation == sourceCreation;
            const bool ending = cleanupOnly || sectionReferencesRetired ||
                (root ? originalStopping || originalEnded : found != sources.end() &&
                    (found->second.failed || found->second.ended || found->second.stopping));
            if (ending || !TrackingAllowed(reference.sourcePid, reference.sourceCreation))
                RetireSectionSource(reference.sourcePid, reference.sourceCreation, session);
            else if (const auto admitted = AdmitSectionSource(reference.sourcePid, reference.sourceCreation, session); admitted)
            {
                reply.error = admitted;
                return reply;
            }
            FILETIME now{};
            GetSystemTimeAsFileTime(&now);
            const auto utc = (static_cast<std::uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
            DWORD scopeError = reference.pinCapturedUtc > utc ? ERROR_INVALID_DATA : ERROR_SUCCESS;
            if (!scopeError && (!explicitTargets || !explicitTargets->AllowsAutomaticSource(reference.sourcePid,
                reference.sourceCreation, reference.sourceTid, reference.sourceThreadCreation, reference.pinCapturedUtc)))
                scopeError = ERROR_NOT_SUPPORTED; // 原历史线程范围；不会因异步sender改成当前全进程授权。
            const ApiSectionAliasMapKey key{reference.sourcePid, reference.sourceCreation,
                reference.sourceSession, reference.mapOperationId};
            sectionReferenceMaps.insert(key); // 包含引用先到/取消/Unknown，不只保留最后已归档map。
            sectionReferenceHistoryDocument.reset();
            reply = sectionReferences.Receive(pipe, reference, bytes, scopeError); // Cancel仍由receiver按原认证清退。
            sectionReferenceHistory.Received(key, sectionReferences.Lookup(key), sectionReferences);
            lastSectionReferenceMap = key;
            sectionReferenceLast = V::makeObject({
                {"sourcePid", V::makeUInt(reference.sourcePid)},
                {"sourceCreationFileTime", V::makeString(std::to_string(reference.sourceCreation))},
                {"sourceSessionIdentity", V::makeString(std::to_string(session))},
                {"operationId", V::makeString(std::to_string(reference.mapOperationId))},
                {"pinId", V::makeString(std::to_string(reference.pinId))},
                {"action", V::makeUInt(static_cast<DWORD>(reference.action))},
                {"scopeError", V::makeUInt(scopeError)},
                {"disposition", V::makeUInt(static_cast<DWORD>(reply.disposition))},
                {"error", V::makeUInt(reply.error)}});
        }
        catch (const std::bad_alloc&) { reply.error = ERROR_NOT_ENOUGH_MEMORY; }
        catch (...) { reply.error = ERROR_GEN_FAILURE; }
        return reply;
    }

    DWORD EnsureExplicitAgent(DWORD pid, std::uint64_t creation)
    {
        if (cancel.load() || closing) return ERROR_OPERATION_ABORTED;
        if (pid == sourcePid && creation == sourceCreation)
            return originalStopping || originalEnded ? ERROR_BROKEN_PIPE : originalReady ? ERROR_SUCCESS : ERROR_IO_PENDING;
        auto found = sources.find({pid, creation});
        if (found == sources.end())
        {
            // 此处仍是原显式准入打开；可选复制权限用于该来源后续同包创建目标名称，不扩大授权范围。
            constexpr DWORD sourceAccess = PROCESS_QUERY_INFORMATION | SYNCHRONIZE; // 原准入所需权限不变。
            Handle process(OpenProcess(sourceAccess | PROCESS_DUP_HANDLE, FALSE, pid));
            if (!process)
            {
                process = Handle(OpenProcess(sourceAccess, FALSE, pid)); // 可选权限被拒绝不阻止原显式准入。
            }
            if (!process || m::transferProcessCreation(process.get()) != creation ||
                WaitForSingleObject(process.get(), 0) != WAIT_TIMEOUT) return ERROR_INVALID_HANDLE;
            const auto& image = RememberImage(process.get(), pid, creation);
            if (onTarget) onTarget(pid, creation, image, process.get()); // 借本次已核验句柄Pin，不在发现时授Process范围。
            Source source;
            source.pid = pid;
            source.creation = creation;
            source.sectionProcess = CopySectionSource(process.get(), pid, creation);
            const auto owner = std::find_if(current.members.begin(), current.members.end(), [&](const auto& member) {
                return member.site.pid == pid && member.site.creationFileTime == creation;
            }); // 仅已有owner的冻结范围能在Agent提前排除自身DLL；未知保持原完整交接。
            source.capture = std::make_unique<ApiTransferAgentCapture>(pid, creation,
                automaticTransfers ? endpoint : m::InjectionEndpoint{}, endpoint, agentPath,
                captureScope->AgentScope(pid, creation), rawOptions,
                owner != current.members.end() && owner->site.observationOnly,
                owner == current.members.end() || owner->site.imageWriteProcess);
            found = sources.emplace(std::make_pair(pid, creation), std::move(source)).first;
            if (!found->second.capture->Start())
            {
                found->second.failed = true;
                found->second.error = ERROR_NOT_ENOUGH_MEMORY;
            }
        }
        if (found->second.creation != creation || found->second.failed || found->second.ended || found->second.stopping)
            return found->second.error ? found->second.error : ERROR_INVALID_STATE;
        return SourceReady(pid, creation) ? ERROR_SUCCESS : ERROR_IO_PENDING;
    }

    // 只读取已认证成员的最后意图；未找到真实owner的请求不改变未来陌生实例准入。
    const MemberControl* ControlFor(DWORD pid, std::uint64_t creation) const
    {
        const auto found = memberControls.find({pid, creation}); // 不接受仅PID匹配。
        return found != memberControls.end() && found->second.accepted ? &found->second : nullptr;
    }
    bool TrackingAllowed(DWORD pid, std::uint64_t creation) const
    {
        if (originalStopping && pid == sourcePid && creation == sourceCreation) return false;
        const auto* member = ControlFor(pid, creation); // 请求停止后立即封闭准入，清退仍在原循环推进。
        return !member || (member->intent.tracking && !member->cleanupPending);
    }
    bool TargetPaused(DWORD pid, std::uint64_t creation) const
    {
        const auto* member = ControlFor(pid, creation); // 全局与成员暂停是两个独立责任。
        return intent.paused || (member && member->intent.paused);
    }
    bool TargetRetained(DWORD pid, std::uint64_t creation) const
    {
        return std::any_of(current.members.begin(), current.members.end(), [&](const auto& member) {
            return member.site.pid == pid && member.site.creationFileTime == creation &&
                (retainedOwners.contains(member.owner.backendInstanceId) ||
                    explicitExecutionOwners.contains(member.owner.backendInstanceId));
        }); // 仅阻止该成员，不以其它成员暂停冻结整个集合。
    }

    // 新成员意图只在原集合确有该强实例时接纳；不打开进程或创建第二owner。
    void ReadMemberIntents()
    {
        for (const auto& desired : intent.members)
        {
            auto& state = memberControls[{desired.pid, desired.creationFileTime}]; // 原worker应用状态。
            if (state.intent.revision == desired.revision)
            {
                continue;
            }
            const auto found = std::find_if(current.members.begin(), current.members.end(), [&](const auto& member) {
                return member.site.pid == desired.pid && member.site.creationFileTime == desired.creationFileTime &&
                    member.owner.sampleId == sample;
            });
            const bool resumedTracking = state.accepted && !state.intent.tracking && desired.tracking;
            state.intent = desired;
            if (found == current.members.end() || (!state.accepted && found->control.clean))
            {
                state.error = ERROR_NOT_FOUND;
                state.stage = "member-control-not-found"; // 本修订拒绝后不预约未来成员，须由端侧重新显式发布。
                continue;
            }
            state.accepted = true;
            state.error = 0;
            if (!desired.tracking) state.apiReadmissionAfterQpc = 0;
            else if (resumedTracking)
            {
                LARGE_INTEGER now{}; // 与原Agent同机QPC时域，系统墙钟调整不能把停止前返回变成新来源。
                state.apiReadmissionAfterQpc = QueryPerformanceCounter(&now) && now.QuadPart > 0 ?
                    static_cast<std::uint64_t>(now.QuadPart) : 0;
            }
            if (!desired.tracking && !found->control.clean)
            {
                state.cleanupPending = true;
                state.retiredOwner = found->owner.backendInstanceId;
            }
            state.stage = state.cleanupPending ? "member-tracking-cleanup-pending" : "member-control-pending";
        }
    }

    Impl(ProjectDocument& p, std::string s, DWORD pid, std::uint64_t creation, const std::atomic_bool& c,
        const std::wstring& path, SourcePacket packets, TargetDiscovered targets,
        std::shared_ptr<ApiTransferControl> requestedControl, const std::map<std::wstring, std::wstring>& options)
        : project(p), sample(std::move(s)), sourcePid(pid), sourceCreation(creation), cancel(c),
          agentPath(path), rawOptions(options), onPacket(std::move(packets)), onTarget(std::move(targets)),
           control(std::move(requestedControl))
    {
        nativeWriterSample = project.PinWriterSample(sample); // 同一writer生命周期，提交新head会撤销项目内借用。
        stackRules = Detection::LoadStackBehaviorRuleDatabase(); // 缺失或坏包也冻结本轮明确失败，不借旧库。
        stackInstructionArchive.Initialize(stackRules); // 异常与单步使用同一会话冻结库，重试不另读规则包。
    }
    ~Impl() { ClosePipe(); if (io.hEvent) CloseHandle(io.hEvent); }

    void PipeFailure(DWORD error)
    {
        lastError = error;
        if (!firstPipeError) {
            firstPipeError = error;
            firstPipeFailurePhase = phase == Phase::Connect ? "connect" : phase == Phase::Read ? "read" :
                phase == Phase::Reply ? "reply" : "release";
        }
        ++pipeFailures;
    }

    void ClosePipe()
    {
        // 取消并排空当前overlapped操作后关闭；不让栈上缓冲仍被内核使用。
        if (pipe == INVALID_HANDLE_VALUE) return;
        if (pending) {
            CancelIoEx(pipe, &io);
            DWORD ignored = 0;
            GetOverlappedResult(pipe, &io, &ignored, TRUE);
        }
        pending = immediate = false;
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        pipe = INVALID_HANDLE_VALUE;
    }
    void Begin(Phase next)
    {
        // 沿同一事件驱动Connect→Read→Reply，不创建专门的轮询线程。
        phase = next;
        const auto event = io.hEvent;
        io = {};
        io.hEvent = event;
        ResetEvent(io.hEvent);
        pending = immediate = false;
        DWORD bytes = 0;
        const BOOL ok = next == Phase::Connect ? ConnectNamedPipe(pipe, &io) : next == Phase::Read
            ? ReadFile(pipe, &requestWire, sizeof(requestWire), &bytes, &io)
            : WriteFile(pipe, sectionReply ? static_cast<const void*>(&sectionResponse) : static_cast<const void*>(&response),
                sectionReply ? sizeof(sectionResponse) : sizeof(response), &bytes, &io);
        const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
        if (ok || (next == Phase::Connect && error == ERROR_PIPE_CONNECTED)) {
            immediate = true; immediateBytes = bytes;
        } else if (error == ERROR_IO_PENDING) pending = true;
        else { PipeFailure(error); DisconnectNamedPipe(pipe); }
        ioStarted = GetTickCount64();
    }
    bool Start()
    {
        // 为当前采样发布唯一私有管道；配置发布前完成创建，失败不装载Agent。
        if (agentPath.empty() || !onPacket) { setupError = ERROR_INVALID_PARAMETER; return false; }
        std::string id;
        if (!ProjectStorage::NewId(id)) { setupError = ERROR_GEN_FAILURE; return false; }
        endpoint.hostPid = GetCurrentProcessId();
        endpoint.hostCreation = m::transferProcessCreation(GetCurrentProcess());
        endpoint.token.assign(id.begin(), id.end());
        endpoint.pipeName = L"\\\\.\\pipe\\KswordTransfer_" + endpoint.token;
        io.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!io.hEvent) { setupError = GetLastError(); return false; }
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!PipeSecurity(&descriptor)) { setupError = GetLastError(); return false; }
        SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
        pipe = CreateNamedPipeW(endpoint.pipeName.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1,
            static_cast<DWORD>((std::max)(sizeof(response), sizeof(sectionResponse))), sizeof(requestWire), 0, &security);
        setupError = pipe == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
        LocalFree(descriptor);
        if (setupError) return false;
        started = true;
        Begin(Phase::Connect);
        return true;
    }
    const n::ExecutionGroupMember* Member(const m::TransferHandoffRequest& r) const
    {
        // 用请求冻结PID+创建时间定位本集合成员；返回值只借用到下次回读。
        const auto found = std::find_if(current.members.begin(), current.members.end(), [&](const auto& member) {
            return member.site.pid == r.targetPid && member.site.creationFileTime == r.targetCreation &&
                member.owner.sampleId == sample;
        });
        return found == current.members.end() ? nullptr : &*found;
    }
    bool SourceReady(DWORD pid, std::uint64_t creation) const
    {
        if (pid == sourcePid && creation == sourceCreation) return originalReady && !originalStopping && !originalEnded;
        const auto found = sources.find({pid, creation});
        return found != sources.end() && found->second.creation == creation && found->second.ready &&
            !found->second.failed && !found->second.ended && !found->second.stopping;
    }
    bool SourcePreparing(DWORD pid, std::uint64_t creation) const
    {
        if (pid == sourcePid && creation == sourceCreation)
            return !originalReady && !originalStopping && !originalEnded;
        const auto found = sources.find({pid, creation});
        return found == sources.end() || (!found->second.failed && !found->second.ended && !found->second.stopping);
    }
    bool SourceAuthenticated(DWORD pid, std::uint64_t creation) const
    {
        // 身份准入与观察就绪分开：递归Agent安装Hook后、Ready前也可能产生下一跳调用。
        // 已由本轮创建的精确来源先进入Pending，Advance仍要求真实Ready，不能直接发成功ACK。
        if (pid == sourcePid && creation == sourceCreation)
        {
            return !originalStopping && !originalEnded;
        }
        const auto found = sources.find({pid, creation}); // 只接受本轮已登记的强实例，不凭端点token新增来源。
        return found != sources.end() && found->second.creation == creation && found->second.capture &&
            !found->second.failed && !found->second.ended && !found->second.stopping;
    }
    // 输入已认证强来源，输出原capture的实际会话；零仅表示Ready/首包尚未发布会话。
    std::uint64_t SourceSession(DWORD pid, std::uint64_t creation) const
    {
        if (pid == sourcePid && creation == sourceCreation) return originalSession;
        const auto found = sources.find({pid, creation});
        return found == sources.end() ? 0 : found->second.session;
    }
    // 仅AACB1独立观察绕过普通业务scope。来源认证仍归原capture，不从包正文新增来源。
    // 输入原管道已核验的packet及创建代次；返回true只准许保存原包，不授执行或线程范围。
    bool ObserveCallbackEntryPacket(const m::ApiMonitorEventPacket& packet, std::uint64_t creation)
    {
        if (!SourceAuthenticated(packet.pid, creation)) return false;
        const auto history = Evidence::ReadApiCallbackEntryHistory(packet);
        if (!history || history->fields.currentProcessCreationFileTime != creation) return false;
        const auto session = SourceSession(packet.pid, creation);
        if (session && session != packet.sessionIdentity) return false;
        // 首包会话已由下层capture认证；矛盾原包也保留归档，缓存永久标记冲突并撤资格。
        (void)callbackEntries.Observe(packet, packet.pid, creation, session ? session : packet.sessionIdentity);
        for (auto& transfer : transfers) {
            if (transfer.source == packet.pid && transfer.request.sourceCreation == creation &&
                transfer.request.operationId == packet.operationId) RecordCallbackEntryEvidence(transfer);
        }
        return true;
    }
    // 输入同步请求的强当前线程与原观察，输出原注册历史/当前排除的准入结论。
    // 不重新打开已退出注册线程；缺原包等待，历史不足明确未就绪，不能借当前池线程授权。
    DWORD CallbackEntryEligibility(DWORD pid, const m::TransferHandoffRequest& value)
    {
        const auto* observation = callbackEntries.Find(pid, value.sourceCreation, value.operationId);
        if (!observation) return ERROR_IO_PENDING;
        if (!ApiCallbackEntryRequestMatches(*observation, pid, value)) return ERROR_INVALID_DATA;
        const auto session = SourceSession(pid, value.sourceCreation);
        if (!SourceAuthenticated(pid, value.sourceCreation) ||
            (session && observation->history.sessionIdentity != session)) return ERROR_ACCESS_DENIED;
        if (!captureScope || cancel.load() || closing) return ERROR_OPERATION_ABORTED;
        const auto& fields = observation->history.fields; // 注册与entry的两套线程身份分别核验。
        if (!TrackingAllowed(pid, value.sourceCreation) ||
            !captureScope->ThreadHandoffAllowed(pid, value.sourceCreation, static_cast<DWORD>(fields.registeringTid),
                fields.registeringThreadCreationFileTime, fields.registrationUtc) ||
            !captureScope->ThreadHandoffAllowed(pid, value.sourceCreation, value.sourceTid,
                value.sourceThreadCreation, value.requestedUtc)) return ERROR_OPERATION_ABORTED;
        const auto decision = captureScope->ThreadWasAuthorized(pid, value.sourceCreation,
            static_cast<DWORD>(fields.registeringTid), fields.registeringThreadCreationFileTime,
            fields.registrationUtc);
        if (decision == CaptureScopeDecision::Unknown) return ERROR_NOT_READY;
        return decision == CaptureScopeDecision::Accepted ? ERROR_SUCCESS : ERROR_NOT_SUPPORTED;
    }
    // 输入已缓存的原观察更新本请求的历史正文；只授同强entry的关联资格，原callback结果恒未知。
    void RecordCallbackEntryEvidence(Transfer& transfer)
    {
        if (transfer.request.kind != static_cast<DWORD>(m::TransferHandoffKind::CallbackEntry)) return;
        const auto* observation = callbackEntries.Find(transfer.source, transfer.request.sourceCreation,
            transfer.request.operationId);
        if (!observation) return;
        transfer.threadApiObserved = true;
        transfer.threadApiOutcomeKnown = transfer.threadApiCallFailed = transfer.threadApiSucceeded = false;
        if (!ApiCallbackEntryRequestMatches(*observation, transfer.source, transfer.request)) {
            transfer.threadApiConflict = true; // 矛盾不能由后续重发恢复，原实际执行坐标也不回填成功。
            transfer.threadApiStrong = transfer.threadApiExecutionEligible = false;
            transfer.threadApiTid = 0;
            transfer.threadApiCreation = 0;
            transfer.threadExecutionEvidence = V::makeNull();
            transfer.pendingThreadEntries.clear();
        }
        else if (!transfer.threadApiConflict) {
            transfer.threadApiStrong = transfer.threadApiExecutionEligible = true;
            transfer.threadApiTid = static_cast<DWORD>(observation->history.fields.currentTid);
            transfer.threadApiCreation = observation->history.fields.currentThreadCreationFileTime;
        }
        transfer.threadApiEvidence = V::makeObject({
            {"operationId", V::makeString(std::to_string(transfer.request.operationId))},
            {"phase", V::makeString("callback-pre-entry")},
            {"callOutcomeKnown", V::makeBool(false)}, {"callOutcome", V::makeString("unknown")},
            {"strongThreadIdentity", V::makeBool(transfer.threadApiStrong && !transfer.threadApiConflict)},
            {"conflictingOriginalPackets", V::makeBool(transfer.threadApiConflict)},
            {"sourceDocument", Evidence::ApiCallbackEntrySourceDocument(observation->history)},
            {"sourceSession", V::makeString(std::to_string(observation->history.sessionIdentity))}});
        AssociateArchivedThreadEntry(transfer); // 只能关联另行落盘的原生入口，不把pre-entry当执行。
    }
    // 输入原kind7事务，从已认证的ANPC1缓存取得规范来源；不改变owner、Cold或线程授权。
    void RecordNativeProcessCreateEvidence(Transfer& transfer)
    {
        if (!transfer.processCreation) return;
        const auto& transferRequest = transfer.request; // 该请求创建时冻结的完整身份，不能借当前目标补齐。
        const auto* observation = nativeProcessCreates.Find(transfer.source, transferRequest.sourceCreation,
            transferRequest.operationId);
        if (!observation) return; // Win32创建及尚未收到ANPC1的请求均不伪造原NT观察。
        const auto session = SourceSession(transfer.source, transferRequest.sourceCreation); // 同一capture的实际会话。
        const bool matches = (!session || session == observation->sourceSession) &&
            ApiNativeProcessCreateRequestMatches(*observation, transfer.source, transferRequest);
        transfer.nativeProcessCreateConflict = transfer.nativeProcessCreateConflict || observation->conflict || !matches;
        transfer.nativeProcessCreateEvidence = V::makeObject({
            {"sourceDocument", Evidence::ApiNativeProcessCreateSourceDocument(observation->fields)},
            {"sourceSession", V::makeString(std::to_string(observation->sourceSession))},
            {"requestMatches", V::makeBool(matches && !transfer.nativeProcessCreateConflict)},
            {"conflictingOriginalPackets", V::makeBool(transfer.nativeProcessCreateConflict)}});
    }
    // Receipt serialization only. A committed archive reference may have
    // arrived after the first observation, or become ambiguous since then.
    V NativeProcessCreateLog(const Transfer& transfer) const
    {
        const auto& original = transfer.nativeProcessCreateEvidence;
        if (!transfer.processCreation || !transfer.processObservationAuthorized || transfer.nativeProcessCreateConflict ||
            transfer.processCreateArchiveConflict || !transfer.processCreateArchive.asObject() || !original.asObject())
            return original;
        const auto& r = transfer.request;
        const auto* observation = nativeProcessCreates.Find(transfer.source, r.sourceCreation, r.operationId);
        const auto archived = processCreateArchives.find({transfer.source, r.sourceCreation, r.operationId});
        if (!observation || archived == processCreateArchives.end() || archived->second.conflict) return original;
        auto timing = ApiNativeProcessCreateTimingDocument(*observation, archived->second.packet);
        if (timing.isNull()) return original;
        auto fields = *original.asObject();
        fields.emplace_back("controllerTiming", std::move(timing));
        return V::makeObject(std::move(fields));
    }
    bool BindCreatedProcessObservation(Transfer& transfer)
    {
        const auto& r = transfer.request;
        const auto found = processCreateArchives.find({transfer.source, r.sourceCreation, r.operationId});
        if (found == processCreateArchives.end()) return false;
        const auto& original = found->second;
        const auto& packet = original.packet;
        bool matches = !original.conflict && packet.pid == transfer.source && packet.tid == r.sourceTid &&
            packet.operationId == r.operationId && packet.sessionIdentity &&
            packet.timestamp100ns >= r.sourceThreadCreation && packet.timestamp100ns >= r.targetCreation &&
            (!transfer.sourceSession || packet.sessionIdentity == transfer.sourceSession);
        if (const auto fields = Evidence::ReadApiProcessCreateFields(packet)) {
            constexpr auto required = Evidence::ApiProcessCreateActorIdentity | Evidence::ApiProcessCreateTargetIdentity;
            matches = matches && packet.hookAddress && !packet.resultCode && (fields->flags & required) == required &&
                fields->actorCreationFileTime == r.sourceCreation && fields->targetPid == r.targetPid &&
                fields->targetCreationFileTime == r.targetCreation && fields->targetTid == r.targetTid &&
                fields->targetThreadCreationFileTime == r.targetThreadCreation && r.creationFlagsKnown &&
                fields->creationFlags == r.creationFlags &&
                ((fields->flags & Evidence::ApiProcessCreateMonitorSuspended) != 0) == m::monitorSuspendedProcessCreate(r);
        } else if (const auto nativeFields = Evidence::ReadApiNativeProcessCreateFields(packet)) {
            // nativeFields：NT 原生创建进程字段；上一分支的 fields 是 Win32 创建进程字段。
            matches = matches && ApiNativeProcessCreateRequestMatches({*nativeFields, packet.sessionIdentity, original.conflict},
                transfer.source, r);
        } else matches = false;
        transfer.processCreateArchiveConflict = transfer.processCreateArchiveConflict || !matches;
        const auto& ref = original.evidence;
        transfer.processCreateArchive = V::makeObject({{"projectId", V::makeString(ref.projectId)},
            {"sampleId", V::makeString(ref.sampleId)}, {"sourceId", V::makeString(ref.sourceId)},
            {"sourceEpoch", V::makeString(ref.sourceEpoch)}, {"sourceGroup", V::makeString(ref.sourceGroup)},
            {"sourceSession", V::makeString(std::to_string(packet.sessionIdentity))},
            {"operationId", V::makeString(std::to_string(packet.operationId))},
            {"sourcePid", V::makeUInt(packet.pid)}, {"sourceCreationFileTime", V::makeString(std::to_string(r.sourceCreation))},
            {"sourceTid", V::makeUInt(packet.tid)}, {"sourceThreadCreationFileTime", V::makeString(std::to_string(r.sourceThreadCreation))},
            {"targetPid", V::makeUInt(r.targetPid)}, {"targetCreationFileTime", V::makeString(std::to_string(r.targetCreation))},
            {"targetTid", V::makeUInt(r.targetTid)}, {"targetThreadCreationFileTime", V::makeString(std::to_string(r.targetThreadCreation))},
            {"segmentOrdinal", V::makeString(std::to_string(ref.raw->segmentOrdinal))},
            {"sequence", V::makeString(std::to_string(ref.raw->sequence))},
            {"sourceSequence", V::makeString(std::to_string(*ref.sourceSequence))},
            {"requestMatches", V::makeBool(!transfer.processCreateArchiveConflict)}, {"execution", V::makeNull()}});
        if (transfer.processCreateArchiveConflict) {
            if (explicitTargets) explicitTargets->RetireCreatedProcessObservation(r.targetPid, r.targetCreation);
            return false;
        }
        if (transfer.processObservationAuthorized && captureScope->ThreadAuthorized(r.targetPid, r.targetCreation, 0, 0)) return true;
        if (closing || cancel.load() || callbacksDetached || !explicitTargets || !TrackingAllowed(r.targetPid, r.targetCreation)) return false;
        if (!explicitTargets->AuthorizeCreatedProcessObservation(r.targetPid, r.targetCreation, transfer.target.get())) return false;
        transfer.processObservationAuthorized = true;
        captureScope->SyncAgentScopes();
        return true;
    }
    // 输入原capture已接受的完整包和来源代次，缓存NT返回并更新已到达的同操作kind7。
    // 只保存关联历史，不绕过普通业务scope，也不以入队/接包宣称原档已经刷盘。
    void ObserveNativeProcessCreatePacket(const m::ApiMonitorEventPacket& packet, std::uint64_t creation)
    {
        // Observer entry is downstream of dispatch. No clock here measures
        // pipe arrival, service scheduling or a final admission decision.
        ApiNativeProcessCreateTiming timing;
        const bool timed = packet.category == static_cast<std::uint32_t>(m::EventCategory::Process) &&
            Evidence::ApiNativeProcessCreateDetail::Text(packet.apiName) == L"NtCreateUserProcess";
        const auto qpc = []() -> std::uint64_t {
            LARGE_INTEGER now{};
            return QueryPerformanceCounter(&now) && now.QuadPart > 0 ? static_cast<std::uint64_t>(now.QuadPart) : 0;
        };
        if (timed) {
            timing.observerEnteredQpc = qpc();
            FILETIME utc{};
            GetSystemTimePreciseAsFileTime(&utc);
            timing.observerEnteredUtc100ns = (static_cast<std::uint64_t>(utc.dwHighDateTime) << 32) | utc.dwLowDateTime;
            LARGE_INTEGER frequency{};
            if (QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0)
                timing.frequency = static_cast<std::uint64_t>(frequency.QuadPart);
        }
        if (!SourceAuthenticated(packet.pid, creation)) return;
        const auto fields = Evidence::ReadApiNativeProcessCreateFields(packet); // 原格式严格核验，不解析摘要补事实。
        if (!fields || fields->creatorCreationFileTime != creation) return;
        const auto session = SourceSession(packet.pid, creation); // 首包会话由下层capture已核验。
        if (!packet.sessionIdentity || (session && session != packet.sessionIdentity)) return;
        if (timed) timing.observationProcessingQpc = qpc();
        (void)nativeProcessCreates.Observe(packet, packet.pid, creation,
            session ? session : packet.sessionIdentity, timing);
        for (auto& transfer : transfers)
        {
            if (transfer.source == packet.pid && transfer.request.sourceCreation == creation &&
                transfer.request.operationId == packet.operationId)
            {
                RecordNativeProcessCreateEvidence(transfer);
            }
        }
    }
    const Transfer* ProtectionBegin(DWORD client, const m::TransferHandoffRequest& incoming,
        const m::ImageProtectionHandoffFields& fields) const
    {
        const auto found = std::find_if(transfers.begin(), transfers.end(), [&](const auto& item) {
            return item.imageProtection && item.imageProtection->phase == 1 && item.request.version >= 8 &&
                item.source == client && item.request.sourceCreation == incoming.sourceCreation &&
                item.request.sourceTid == incoming.sourceTid && item.request.sourceThreadCreation == incoming.sourceThreadCreation &&
                item.request.targetPid == incoming.targetPid && item.request.targetCreation == incoming.targetCreation &&
                item.request.address == incoming.address && item.request.operationId == incoming.operationId &&
                item.imageProtection->bytes == fields.bytes && item.imageProtection->protection == fields.protection &&
                (fields.phase == 1 ? item.request.requestedUtc == incoming.requestedUtc :
                    incoming.requestedUtc >= item.request.requestedUtc);
        });
        return found == transfers.end() ? nullptr : &*found;
    }
    DWORD BindImageProtectionLoad(Transfer& transfer, const n::ExecutionGroupMember& member, const char*& stage) const
    {
        stage = "image-protection-load-source-pending";
        if (!member.control.imageLoads) return ERROR_IO_PENDING; // 原CREATE尚未发布时保留请求，不成功ACK。
        stage = "image-protection-load-journal-incomplete";
        if (!member.control.imageLoads->JournalComplete()) return ERROR_INVALID_STATE;
        const auto& loads = member.control.imageLoads->Loads();
        const auto load = std::find_if(loads.begin(), loads.end(), [&](const auto& item) {
            return item.state == n::NativeImageLoadRecordState::EligibleInObservedStream && item.load.imageBase &&
                *item.load.imageBase == transfer.imageProtectionAllocation &&
                // site保留owner启动时冻结的请求；当前binding在追加代码页后会清除observationOnly。
                // 与ApplyImageProtectionRequest/CollectProcessImageWriteRanges的原请求范围一致，先拒绝未选择DLL，避免先暂停再恢复。
                (!member.site.observationOnly || item.load.kind == n::NativeImageLoadKind::ProcessCreate);
        });
        stage = "image-protection-load-not-eligible";
        if (load == loads.end() || !load->load.source.event.serial) return ERROR_NOT_SUPPORTED;
        if (!ProtectionBegin(transfer.source, transfer.request, *transfer.imageProtection) &&
            member.control.imageProtectionCalls.empty()) {
            // 没有原begin或在途保护事务时，才可按默认代码范围排除普通数据。
            MEMORY_BASIC_INFORMATION memory{}; // 同一原目标句柄的当前区域，不替代原装载来源。
            if (VirtualQueryEx(transfer.target.get(), reinterpret_cast<const void*>(transfer.base),
                    &memory, sizeof(memory)) == sizeof(memory) &&
                reinterpret_cast<std::uint64_t>(memory.AllocationBase) == transfer.imageProtectionAllocation &&
                n::native_owner_detail::ExcludesOrdinaryImageDataProtection(*member.control.breakpoint,
                    memory, {transfer.base, transfer.bytes}, load->load.source.event.serial,
                    transfer.imageProtection->protection)) {
                stage = "image-protection-ordinary-data-excluded";
                return ERROR_NOT_SUPPORTED; // 不取得暂停／保护登记；原API及其归档照常执行。
            }
        }
        if (transfer.request.version >= 8 && transfer.imageProtection->phase != 1) {
            const auto* begin = ProtectionBegin(transfer.source, transfer.request, *transfer.imageProtection);
            stage = "image-protection-terminal-begin-mismatch";
            if (!begin || !begin->rearmedTrackedRange || begin->admittedOwner != transfer.admittedOwner ||
                begin->imageProtectionAllocation != transfer.imageProtectionAllocation ||
                begin->imageProtectionLoadSerial != load->load.source.event.serial) return ERROR_INVALID_STATE;
            const auto active = std::find_if(member.control.imageProtectionCalls.begin(), member.control.imageProtectionCalls.end(),
                [&](const auto& call) {
                    return call.range.base == transfer.base && call.range.bytes == transfer.bytes &&
                        call.protection == transfer.imageProtection->protection && call.operationId == transfer.request.operationId &&
                        call.sourcePid == transfer.source && call.sourceCreation == transfer.request.sourceCreation &&
                        call.sourceTid == transfer.request.sourceTid && call.sourceThreadCreation == transfer.request.sourceThreadCreation &&
                        call.beforeCallRequired && call.imageLoadSerial == load->load.source.event.serial;
                });
            stage = "image-protection-terminal-call-missing";
            if (active == member.control.imageProtectionCalls.end()) return ERROR_NOT_FOUND;
        }
        transfer.imageProtectionLoadSerial = load->load.source.event.serial;
        return ERROR_SUCCESS;
    }
    DWORD Prepare(DWORD requestBytes, bool cleanupOnly = false)
    {
        prepareStage = "request-envelope";
        prepareClient = 0;
        prepareAuthenticated = false;
        prepareProtection.reset();
        prepareTimeValidation = V::makeNull(); // 下一请求不继承上一笔失败比较或接收时刻。
        prepareImageLoadValidation = V::makeNull();
        // 输入已接收请求；先核验来源和目标对象，再查询入口真实非映像执行映射。
        ULONG client = 0;
        const bool clientKnown = GetNamedPipeClientProcessId(pipe, &client) != FALSE;
        if (clientKnown) prepareClient = client;
        const bool hookRequest = requestBytes == sizeof(requestWire) && request.size == sizeof(requestWire) &&
            request.kind == static_cast<DWORD>(m::TransferHandoffKind::WindowHook) &&
            (request.version >= 6 && request.version <= m::kTransferHandoffVersion);
        const bool protectionRequest = requestBytes == sizeof(m::ImageProtectionHandoffRequest) &&
            request.size == sizeof(m::ImageProtectionHandoffRequest) && request.version >= 7 && request.version <= m::kTransferHandoffVersion &&
            request.kind == static_cast<DWORD>(m::TransferHandoffKind::ImageProtection);
        const bool sectionObservationRequest = request.kind == static_cast<DWORD>(m::TransferHandoffKind::SectionObservation);
        const bool writePreparation = request.kind == static_cast<DWORD>(m::TransferHandoffKind::WriteObservationPrepare);
        m::ImageProtectionHandoffFields protectionFields;
        if (protectionRequest) std::memcpy(&protectionFields, &requestWire.module, sizeof(protectionFields));
        if (protectionRequest) prepareProtection = protectionFields;
        const bool endingSource = protectionCleanupSources.contains({client, request.sourceCreation});
        const bool cleanupProtection = protectionRequest && request.version >= 8 && endingSource &&
            ProtectionBegin(client, request, protectionFields);
        // 只排空本轮已认证的调用；端点token不能在清退时新增begin、执行准入或来源。
        if ((cleanupOnly || endingSource) && !cleanupProtection) return ERROR_OPERATION_ABORTED;
        const bool currentRequest = (hookRequest || protectionRequest || (requestBytes == sizeof(request) && request.size == sizeof(request))) &&
            (request.version >= 6 && request.version <= m::kTransferHandoffVersion);
        const bool utcRequest = requestBytes == m::kTransferHandoffUtcRequestSize &&
            request.size == m::kTransferHandoffUtcRequestSize && request.version == 5;
        const bool threadRequest = requestBytes == m::kTransferHandoffThreadRequestSize &&
            request.size == m::kTransferHandoffThreadRequestSize && request.version == 4;
        const bool legacyRequest = requestBytes == m::kTransferHandoffLegacyRequestSize &&
            request.size == m::kTransferHandoffLegacyRequestSize &&
            (request.version == 2 || request.version == 3);
        if (legacyRequest)
        {
            // v2/v3的token紧随operationId；先移到当前结构，不能把前16字节误读为线程字段。
            std::memmove(request.token, &request.sourceTid, sizeof(request.token));
            request.sourceTid = request.reserved = 0;
            request.sourceThreadCreation = 0;
        }
        if (!currentRequest) {
            request.targetTid = request.creationFlags = request.creationFlagsKnown = request.reservedV6 = 0;
            request.targetThreadCreation = 0; // 旧ABI没有这些事实，不能从接收缓冲尾部补齐。
        }
        if ((!currentRequest && !utcRequest && !threadRequest && !legacyRequest) ||
            request.kind < 1 || request.kind > static_cast<DWORD>(m::TransferHandoffKind::WriteObservationPrepare) ||
            (sectionObservationRequest && (!currentRequest || request.version < 9 || request.targetTid)) ||
            (writePreparation && (!currentRequest || request.version < 10 || request.targetTid)) ||
            ((request.kind == static_cast<DWORD>(m::TransferHandoffKind::WindowHook)) != hookRequest) ||
            ((request.kind == static_cast<DWORD>(m::TransferHandoffKind::ImageProtection)) != protectionRequest) ||
            (protectionRequest && (protectionFields.phase > 2 || (request.version < 8 && protectionFields.phase) ||
                !protectionFields.bytes || request.address % 4096 ||
                protectionFields.bytes % 4096 || request.address > UINTPTR_MAX ||
                protectionFields.bytes > UINTPTR_MAX - request.address || request.targetTid)) ||
            !std::wmemchr(request.token, 0, std::size(request.token)) ||
            ((currentRequest || utcRequest || threadRequest) && (request.reserved || !request.sourceTid || !request.sourceThreadCreation)) ||
            (currentRequest && ((request.reservedV6 &&
                (!m::monitorSuspendedProcessCreate(request) || !request.creationFlagsKnown ||
                    (request.creationFlags & (CREATE_SUSPENDED | DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS)) ||
                    !request.targetTid || !request.targetThreadCreation)) || request.creationFlagsKnown > 1 ||
                (request.kind != static_cast<DWORD>(m::TransferHandoffKind::ProcessCreate) &&
                    (request.creationFlagsKnown || request.creationFlags)) ||
                (!request.creationFlagsKnown && request.creationFlags) ||
                ((request.targetTid == 0) != (request.targetThreadCreation == 0)))) ||
            request.token != endpoint.token || !clientKnown ||
            (!cleanupProtection && !SourceAuthenticated(client, request.sourceCreation)) || !request.operationId ||
            (hookRequest ? (request.address != 0 || !request.targetTid || request.targetPid == client) :
            (request.kind == static_cast<DWORD>(m::TransferHandoffKind::ProcessCreate) || sectionObservationRequest || writePreparation)
                ? ((!currentRequest && !utcRequest) || request.address != 0 || request.targetPid == client) : !request.address) ||
            (request.kind == static_cast<DWORD>(m::TransferHandoffKind::CallbackEntry) &&
                (!currentRequest || request.targetPid != client || request.targetCreation != request.sourceCreation ||
                    request.targetTid != request.sourceTid || request.targetThreadCreation != request.sourceThreadCreation)) ||
            request.targetPid <= 4 || request.targetPid == GetCurrentProcessId() ||
              !request.targetCreation) return ERROR_ACCESS_DENIED;
        prepareAuthenticated = true;
        // 未开启自动接续只允许来源自身的保护同步；后续还必须命中已存在的映像写owner。
        // 不通过此端点发现目标、装载新Agent或获取跨进程接续资格。
        if (!automaticTransfers && (!protectionRequest || request.targetPid != client ||
            request.targetCreation != request.sourceCreation)) return ERROR_NOT_SUPPORTED;
        prepareStage = "request-time";
        if (currentRequest || utcRequest)
        {
            FILETIME now{}; // 不接受晚于本worker观察时刻或早于来源实例的调用时间。
            GetSystemTimePreciseAsFileTime(&now);
            const auto utc = (std::uint64_t(now.dwHighDateTime) << 32) | now.dwLowDateTime;
            const bool missingUtc = !request.requestedUtc;
            const bool beforeProcess = request.requestedUtc < request.sourceCreation;
            const bool beforeThread = request.requestedUtc < request.sourceThreadCreation;
            const bool afterReceiver = request.requestedUtc > utc;
            if (missingUtc || beforeProcess || beforeThread || afterReceiver) {
                // 保存实际用于本次拒绝的数值，不能由事后TransferHandoff包时间重建首因。
                // 不放宽时序边界，不把请求认证或时间有效性当作线程准入/实际执行。
                prepareTimeValidation = V::makeObject({
                    {"requestedUtc", V::makeString(std::to_string(request.requestedUtc))},
                    {"receiverUtc", V::makeString(std::to_string(utc))},
                    {"sourceCreationFileTime", V::makeString(std::to_string(request.sourceCreation))},
                    {"sourceThreadCreationFileTime", V::makeString(std::to_string(request.sourceThreadCreation))},
                    {"missingRequestedUtc", V::makeBool(missingUtc)},
                    {"beforeSourceCreation", V::makeBool(beforeProcess)},
                    {"beforeSourceThreadCreation", V::makeBool(beforeThread)},
                    {"afterReceiverUtc", V::makeBool(afterReceiver)}});
                return ERROR_INVALID_DATA;
            }
        }
        prepareStage = "source-scope";
        if (request.kind == static_cast<DWORD>(m::TransferHandoffKind::CallbackEntry)) {
            // 池线程可以尚无业务scope；仅从原注册者的强历史资格取得设防请求资格。
            // 原包还在原队列中时等待同一请求重连，不建立没有原观察的准入事务。
            prepareStage = "callback-registration-scope";
            if (const auto error = CallbackEntryEligibility(client, request)) return error;
        }
        else if (!cleanupProtection && explicitTargets && !explicitTargets->AllowsAutomaticSource(client, request.sourceCreation,
            request.sourceTid, request.sourceThreadCreation, request.requestedUtc)) return ERROR_NOT_SUPPORTED;
        // 单成员取消追踪只撤执行owner；原API采集仍在，但不再为该目标确认接管。
        if (!cleanupProtection && !TrackingAllowed(request.targetPid, request.targetCreation)) return ERROR_OPERATION_ABORTED;
        // 单成员清退后旧Agent可能尚未卸钩；同实例的新请求不能重用恢复中的NX owner。
        const auto retiring = std::any_of(current.members.begin(), current.members.end(), [&](const auto& member) {
            return member.site.pid == request.targetPid && member.site.creationFileTime == request.targetCreation &&
                failedOwnerRecovery.contains(member.owner.backendInstanceId);
        });
        if (retiring && !cleanupProtection)
        {
            // 来源已通过本轮管道认证；这里保留请求身份，不声称目标当前仍存活或原API执行失败。
            lastRetiredTargetRejection = V::makeObject({
                {"sourcePid", V::makeUInt(client)},
                {"sourceCreationFileTime", V::makeString(std::to_string(request.sourceCreation))},
                {"targetPid", V::makeUInt(request.targetPid)},
                {"targetCreationFileTime", V::makeString(std::to_string(request.targetCreation))},
                {"address", V::makeString(std::to_string(request.address))},
                {"handoffKind", V::makeUInt(request.kind)},
                {"requestOperationId", V::makeString(std::to_string(request.operationId))},
                {"error", V::makeUInt(ERROR_OPERATION_ABORTED)},
                {"requestOrdinal", V::makeString(std::to_string(requests))}});
            return ERROR_OPERATION_ABORTED;
        }
        prepareStage = "process-identity";
        const auto sourceHandle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, client);
        if (!sourceHandle) return GetLastError();
        Handle source(sourceHandle);
        // 自动准入的原对象也可能成为后续创建API来源；只在这次打开申请可选句柄复制权限。
        constexpr DWORD targetAccess = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE; // 既有观察/内存核验权限。
        auto targetHandle = OpenProcess(targetAccess | PROCESS_DUP_HANDLE, FALSE, request.targetPid);
        if (!targetHandle)
        {
            targetHandle = OpenProcess(targetAccess, FALSE, request.targetPid); // 读名称权限不足不改变原接续结果。
        }
        if (!targetHandle) return GetLastError();
        Handle target(targetHandle);
        if (m::transferProcessCreation(source.get()) != request.sourceCreation ||
            m::transferProcessCreation(target.get()) != request.targetCreation ||
            WaitForSingleObject(source.get(), 0) != WAIT_TIMEOUT ||
            WaitForSingleObject(target.get(), 0) != WAIT_TIMEOUT) return ERROR_INVALID_HANDLE;
        if (currentRequest || utcRequest || threadRequest)
        {
            prepareStage = "source-thread-identity";
            Handle sourceThread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, request.sourceTid));
            if (!sourceThread || GetProcessIdOfThread(sourceThread.get()) != client ||
                m::transferThreadCreation(sourceThread.get()) != request.sourceThreadCreation ||
                WaitForSingleObject(sourceThread.get(), 0) != WAIT_TIMEOUT) return ERROR_INVALID_HANDLE;
        }
        if (currentRequest && request.targetTid) {
            prepareStage = "target-thread-identity";
            Handle targetThread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, request.targetTid));
            if (!targetThread || GetProcessIdOfThread(targetThread.get()) != request.targetPid ||
                m::transferThreadCreation(targetThread.get()) != request.targetThreadCreation ||
                WaitForSingleObject(targetThread.get(), 0) != WAIT_TIMEOUT) return ERROR_INVALID_HANDLE;
        }
        if ((request.kind == static_cast<DWORD>(m::TransferHandoffKind::ContextRestore) ||
                request.kind == static_cast<DWORD>(m::TransferHandoffKind::CallbackEntry)) &&
            (!currentRequest || request.targetPid != client || request.targetCreation != request.sourceCreation ||
                request.targetTid != request.sourceTid || request.targetThreadCreation != request.sourceThreadCreation))
            return ERROR_INVALID_DATA;
        if (sectionObservationRequest) {
            prepareStage = "section-observation-ready";
            if (!explicitTargets) return ERROR_NOT_READY;
            if (TargetPaused(request.targetPid, request.targetCreation)) return m::kTransferHandoffPaused;
            return explicitTargets->ConfirmSectionObservation(client, request.sourceCreation, request.sourceTid,
                request.sourceThreadCreation, SourceSession(client, request.sourceCreation), request.operationId,
                request.targetPid, request.targetCreation);
        }
        if (writePreparation) {
            prepareStage = "write-observation-prepare";
            if (!explicitTargets) return ERROR_NOT_READY;
            if (TargetPaused(request.targetPid, request.targetCreation)) return m::kTransferHandoffPaused;
            return explicitTargets->PrepareApiObservation(client, SourceSession(client, request.sourceCreation), request,
                [this, client, request = request] {
                    return !closing && !cancel.load() && SourceAuthenticated(client, request.sourceCreation) &&
                        TrackingAllowed(request.targetPid, request.targetCreation) && explicitTargets &&
                        explicitTargets->AllowsAutomaticSource(client, request.sourceCreation,
                            request.sourceTid, request.sourceThreadCreation, request.requestedUtc);
                }); // 同一原worker推进job；Pending只让原API继续等待，不创建执行范围。
        }
        // 使用刚刚核验过的原句柄冻结资料；请求重连与后续事件均只读缓存。
        RememberImage(source.get(), client, request.sourceCreation);
        const auto& targetImage = RememberImage(target.get(), request.targetPid, request.targetCreation);
        // Pending返回只让Hook重连，原API仍同步等待最终ACK；释放单实例管道服务安装期间的其它请求。
        prepareStage = "existing-admission";
        const auto existing = std::find_if(transfers.begin(), transfers.end(), [&](const auto& t) {
            return t.source == client && t.request.sourceCreation == request.sourceCreation &&
                t.request.targetPid == request.targetPid && t.request.targetCreation == request.targetCreation &&
                t.request.address == request.address && t.request.kind == request.kind &&
                t.request.operationId == request.operationId && (!protectionRequest ||
                    (t.imageProtection && t.imageProtection->phase == protectionFields.phase));
        });
        if (existing != transfers.end()) {
            if (protectionRequest && (!existing->imageProtection || *existing->imageProtection != protectionFields))
                return ERROR_INVALID_DATA;
            if (existing->request.sourceTid != request.sourceTid ||
                existing->request.sourceThreadCreation != request.sourceThreadCreation ||
                existing->request.requestedUtc != request.requestedUtc ||
                existing->request.targetTid != request.targetTid ||
                existing->request.targetThreadCreation != request.targetThreadCreation ||
                existing->request.creationFlagsKnown != request.creationFlagsKnown ||
                existing->request.creationFlags != request.creationFlags ||
                existing->request.reservedV6 != request.reservedV6) return ERROR_INVALID_DATA;
            if (hookRequest) {
                if (!existing->windowHook || std::memcmp(existing->windowHook.get(), &requestWire.module,
                    sizeof(requestWire.module)) != 0) return ERROR_INVALID_DATA;
                if (existing->windowHookRevoked) return ERROR_OPERATION_ABORTED;
                if (existing->stage == Admission::Done && existing->error) return existing->error;
                if (!existing->windowHookWaitingAccepted) return ERROR_IO_PENDING;
                const auto* original = Member(request);
                if (!original || original->owner.backendInstanceId != existing->admittedOwner ||
                    original->control.clean || !original->control.attached || original->control.firstRecoveryFailure)
                    return ERROR_INVALID_STATE;
                response.rangeBase = response.rangeBytes = 0; // Waiting ACK has no execution address.
                return ERROR_SUCCESS;
            }
            if (existing->processCreation)
            {
                if (existing->stage == Admission::Done && existing->error) return existing->error;
                if (TargetPaused(request.targetPid, request.targetCreation) || TargetRetained(request.targetPid, request.targetCreation))
                    return m::kTransferHandoffPaused;
                // CREATE 调试事件必须已归还；调用方原有的 CREATE_SUSPENDED 计数仍由调用方恢复。
                // 不能等后续 ResumeThread 才首次归还该事件，因为常见调用顺序是先等 CreateProcess 返回。
                if (!m::coldProcessCreate(request)) return ERROR_SUCCESS;
                if (!existing->coldCreateEntryAddress || !existing->coldCreateBoundaryReleased) return ERROR_IO_PENDING;
                const auto* member = Member(request);
                if (!member || member->owner.backendInstanceId != existing->admittedOwner || member->control.clean ||
                    !member->control.attached || !member->control.breakpoint || member->control.firstRecoveryFailure ||
                    !ImageCovered(*member, existing->coldCreateEntryAddress) ||
                    ImageRevision(*member->control.breakpoint, existing->coldCreateEntryAddress) != existing->coldCreateEntryRevision)
                    return ERROR_INVALID_STATE;
                if (const auto error = VerifyArmedImage(target.get(), *member, existing->coldCreateEntryAddress); error)
                    return error;
                if (!existing->processObservationAuthorized || existing->processCreateArchiveConflict)
                    return ERROR_INVALID_STATE;
                // Both suspend owners must be able to return from the original create call:
                // the product RAII releases its one count after this ACK, while a caller-owned
                // CREATE_SUSPENDED count remains untouched. The armed PE-entry stop then defers
                // first application execution until the same Agent is Ready and scope is Applied.
                return ERROR_SUCCESS;
            }
            if (!cleanupProtection && TargetPaused(request.targetPid, request.targetCreation) && request.version >= 3) return m::kTransferHandoffPaused;
            if (existing->stage != Admission::Done)
                return !cleanupProtection && TargetPaused(request.targetPid, request.targetCreation) && request.version >= 3 ? m::kTransferHandoffPaused : ERROR_IO_PENDING;
            if (existing->error) return existing->error;
            // 范围ACK重试只复核原owner和真实NX；Agent生命周期独立，不能让早鸟调用等待首次Resume。
            current = group.QueryCachedWithoutCondition();
            const auto* member = Member(request);
            if (!existing->rangeAcknowledged || !member ||
                existing->admittedOwner != member->owner.backendInstanceId) return ERROR_INVALID_STATE;
            if (existing->imageProtection) {
                if (const auto error = VerifyImageProtection(*existing, *member, false)) return error;
                response.rangeBase = existing->base; response.rangeBytes = existing->bytes;
                return ERROR_SUCCESS;
            }
            if (const auto mappingError = CheckTransferMapping(*existing, *member, false); mappingError)
                return mappingError; // 原ACK重连只核冻结代，不因同址新准入恢复旧请求。
            if (existing->imageExecution)
            {
                if (!TransferImageBindingMatches(*existing, *member))
                {
                    return ERROR_INVALID_STATE;
                }
                const auto error = VerifyTransferImage(*existing, *member); // 旧ACK不跨站点/owner或映射变化复用。
                if (error) return error;
                response.rangeBase = request.address;
                response.rangeBytes = 1; // 协议返回精确单地址宽度，不冒充整个映像范围。
                return ERROR_SUCCESS;
            }
            if (!Covered(*member, existing->base, existing->bytes)) return ERROR_INVALID_STATE;
            bool executableNeedsRearm = false; // 旧调用重连仅复核成功态，不代替新调用触发修复。
            const auto protectionError = VerifyArmedRange(target.get(), *member,
                existing->base, existing->bytes, &executableNeedsRearm);
            if (protectionError) return protectionError;
            if (executableNeedsRearm) return ERROR_INVALID_STATE;
            response.rangeBase = existing->base; response.rangeBytes = existing->bytes;
            return ERROR_SUCCESS;
        }
        // 保留完整准入历史及原恢复归属；只由真实容器容量或分配失败拒绝，不按固定条数淘汰。
        if (request.kind == static_cast<DWORD>(m::TransferHandoffKind::ProcessCreate))
        {
            Transfer transfer; // 同sample、同集合接续子进程，复用原Agent归档与清退。
            transfer.request = request;
            transfer.source = client;
            transfer.started = GetTickCount64();
            transfer.target = std::move(target);
            transfer.processCreation = true;
            transfer.sourceSession = SourceSession(client, request.sourceCreation);
            transfers.push_back(std::move(transfer));
            RecordNativeProcessCreateEvidence(transfers.back()); // ANPC1先到时仍接回同一原请求，不要求第二次发包。
            if (explicitTargets) explicitTargets->RememberAutomaticProcess(request.targetPid, request.targetCreation);
            if (onTarget) onTarget(request.targetPid, request.targetCreation, targetImage, transfers.back().target.get());
            // 只等原CREATE内实际设防便允许创建者返回/Resume，不等待依赖Resume的装载器或Agent Ready。
            // 非挂起/缺原初始线程的创建仍仅确认入队，保持原创建成功事实与后续覆盖边界。
            return m::coldProcessCreate(request) ? ERROR_IO_PENDING : ERROR_SUCCESS;
        }
        if (hookRequest) {
            prepareStage = "window-hook-module";
            const auto& module = requestWire.module;
            if (module.size != sizeof(module) || (module.machine != IMAGE_FILE_MACHINE_AMD64 && module.machine != IMAGE_FILE_MACHINE_I386) ||
                !Evidence::SupportedWindowHook(module.hookId) || !module.sourceModule ||
                module.sourceProcedure < module.sourceModule || module.sourceProcedure - module.sourceModule != module.rva ||
                !module.fileBytes || !module.fileIndex || !module.lastWrite || module.sha256[64] ||
                !std::all_of(module.sha256, module.sha256 + 64, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }) ||
                !std::wmemchr(module.path, 0, std::size(module.path)) || wcsncmp(module.path, L"\\\\?\\", 4)) return ERROR_INVALID_DATA;
            USHORT machine = 0, native = 0;
            // 条件表达式结果为 int（USHORT 提升），module.machine 是 DWORD；先转成 DWORD 再比较，值域非负故结果不变。
            if (!IsWow64Process2(target.get(), &machine, &native) || native != IMAGE_FILE_MACHINE_AMD64 ||
                static_cast<DWORD>(machine == IMAGE_FILE_MACHINE_UNKNOWN ? IMAGE_FILE_MACHINE_AMD64 : machine) != module.machine) return ERROR_NOT_SUPPORTED;
            Handle file(CreateFileW(module.path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
            if (!file) return GetLastError();
            char hash[65]{};
            if (!m::WindowHookFileIdentity(file.get(), module)) return ERROR_FILE_INVALID;
            if (const auto error = m::HashWindowHookFile(file.get(), hash)) return error;
            if (std::memcmp(hash, module.sha256, sizeof(hash)) || !m::WindowHookFileIdentity(file.get(), module)) return ERROR_FILE_INVALID;
            // The wire retains GetFinalPathNameByHandleW's file-object identity. The existing
            // module resolver accepts local DOS paths; translate only that exact namespace.
            // UNC/device paths remain unsupported rather than guessed into another file.
            const std::wstring_view finalPath(module.path);
            if (finalPath.size() < 7 ||
                !((finalPath[4] >= L'A' && finalPath[4] <= L'Z') || (finalPath[4] >= L'a' && finalPath[4] <= L'z')) ||
                finalPath[5] != L':' || finalPath[6] != L'\\') return ERROR_NOT_SUPPORTED;
            const std::wstring ownerPath(finalPath.substr(4));
            Handle ownerFile(CreateFileW(ownerPath.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
            if (!ownerFile) return GetLastError();
            if (!m::WindowHookFileIdentity(ownerFile.get(), module)) return ERROR_FILE_INVALID;
            current = group.QueryCachedWithoutCondition();
            Transfer transfer;
            transfer.request = request; transfer.source = client; transfer.started = GetTickCount64();
            transfer.target = std::move(target); transfer.sourceSession = SourceSession(client, request.sourceCreation);
            if (!transfer.sourceSession || !SourceReady(client, request.sourceCreation)) return ERROR_INVALID_STATE;
            transfer.windowHook = std::make_unique<m::WindowHookModule>(module);
            transfer.windowHookSiteId = "window-hook/" + std::to_string(client) + "/" + std::to_string(request.sourceCreation) +
                "/" + std::to_string(transfer.sourceSession) + "/" + std::to_string(request.operationId);
            transfer.windowHookFile = std::move(file);
            n::ExecutionGroupSite site;
            site.pid = request.targetPid; site.creationFileTime = request.targetCreation;
            site.modulePath = ownerPath; site.rva = module.rva; site.imageSha256 = std::string(module.sha256);
            site.monitoredTid = request.targetTid; site.monitoredThreadCreation = request.targetThreadCreation;
            site.waitForModule = true; site.holdBreakpointExceptions = holdBreakpointExceptions;
            transfer.initialImageSite = std::move(site); // No expectedImageSite: the owner must resolve LOAD_DLL itself.
            transfers.push_back(std::move(transfer));
            if (onTarget) onTarget(request.targetPid, request.targetCreation, targetImage, transfers.back().target.get());
            return ERROR_IO_PENDING;
        }
        // 首次Resume可能仍指向系统启动桩；先归还同初始强线程的真实CREATE，
        // 再沿原地址过滤处理该API，不能因拒绝系统入口留下CREATE等待环。
        if (request.kind == static_cast<DWORD>(m::TransferHandoffKind::ThreadResume)) {
            prepareStage = "cold-create-release";
            const auto error = ReleaseColdCreateForResume(request);
            if (error) return error;
        }
        prepareStage = "target-memory";
        MEMORY_BASIC_INFORMATION memory{};
        if (!VirtualQueryEx(target.get(), reinterpret_cast<void*>(request.address), &memory, sizeof(memory))) return GetLastError();
        auto base = reinterpret_cast<std::uint64_t>(memory.BaseAddress);
        auto bytes = static_cast<std::uint64_t>(memory.RegionSize);
        current = group.QueryCachedWithoutCondition();
        const auto* member = Member(request);
        if (protectionRequest) {
            prepareStage = "image-protection-request";
            if (!member) return ERROR_NOT_SUPPORTED;
            auto original = *member;
            original.control = group.QueryMemberWithoutCondition(original.owner);
            const auto publishedThrough = member->control.imageLoads ? member->control.imageLoads->ObservedThrough() : std::nullopt;
            const auto ownerThrough = original.control.imageLoads ? original.control.imageLoads->ObservedThrough() : std::nullopt;
            prepareImageLoadValidation = V::makeObject({
                {"publishedSourcePresent", V::makeBool(member->control.imageLoads != nullptr)},
                {"publishedJournalComplete", member->control.imageLoads ? V::makeBool(member->control.imageLoads->JournalComplete()) : V::makeNull()},
                {"publishedObservedThroughSerial", publishedThrough ? V::makeString(std::to_string(publishedThrough->serial)) : V::makeNull()},
                {"publicationRevision", V::makeString(std::to_string(member->control.snapshotPublicationRevision))},
                {"publicationError", V::makeUInt(member->control.snapshotPublicationError)},
                {"ownerSourcePresent", V::makeBool(original.control.imageLoads != nullptr)},
                {"ownerObservedThroughSerial", ownerThrough ? V::makeString(std::to_string(ownerThrough->serial)) : V::makeNull()},
                {"ownerJournalComplete", original.control.imageLoads ? V::makeBool(original.control.imageLoads->JournalComplete()) : V::makeNull()}});
            member = &original; // 原owner串行回读，不能以缓存缺来源拒绝真实首调用。
            if (memory.Type != MEM_IMAGE || memory.State != MEM_COMMIT || !member || member->control.clean ||
                !member->control.breakpoint || !member->control.breakpoint->imageWriteProcess ||
                member->control.firstRecoveryFailure) {
                if (request.version >= 11 && protectionFields.phase == 1)
                    response.reserved = m::kImageProtectionBeginNotRegistered;
                return ERROR_NOT_SUPPORTED; // 尚未登记或调用owner，无需终结不存在的begin。
            }
            Transfer transfer;
            transfer.request = request; transfer.source = client; transfer.started = GetTickCount64();
            transfer.base = request.address; transfer.bytes = protectionFields.bytes;
            transfer.target = std::move(target); transfer.imageProtection = protectionFields;
            transfer.admittedOwner = member->owner.backendInstanceId;
            transfer.imageProtectionAllocation = reinterpret_cast<std::uint64_t>(memory.AllocationBase);
            const auto loadError = BindImageProtectionLoad(transfer, *member, prepareStage);
            if (loadError && loadError != ERROR_IO_PENDING) {
                // 尚未放入transfers且未调用owner；仅此明确策略拒绝可声明本次begin没有登记。
                // 旧客户端仍收到reserved=0；应用后错误/ACK丢失继续要求原terminal。
                if (request.version >= 11 && protectionFields.phase == 1 && loadError == ERROR_NOT_SUPPORTED)
                    response.reserved = m::kImageProtectionBeginNotRegistered;
                return loadError;
            }
            for (const auto& range : member->control.breakpoint->executionRanges) {
                const auto begin = (std::max)(transfer.base, range.base);
                const auto end = (std::min)(transfer.base + transfer.bytes, range.base + range.bytes);
                if (!range.imageEntry && range.memoryType == MEM_IMAGE && begin < end)
                    transfer.imageProtectionMappings.push_back({{begin, end - begin}, range.mappingGeneration});
            }
            transfers.push_back(std::move(transfer));
            return ERROR_IO_PENDING;
        }
        if (memory.Type == MEM_IMAGE)
        {
            prepareStage = "image-execution-request";
            const bool exactEntry = request.kind == static_cast<DWORD>(m::TransferHandoffKind::ThreadCreate) ||
                request.kind == static_cast<DWORD>(m::TransferHandoffKind::Apc) ||
                request.kind == static_cast<DWORD>(m::TransferHandoffKind::Context) ||
                request.kind == static_cast<DWORD>(m::TransferHandoffKind::ThreadResume) ||
                request.kind == static_cast<DWORD>(m::TransferHandoffKind::ContextRestore) ||
                request.kind == static_cast<DWORD>(m::TransferHandoffKind::CallbackEntry); // 调用前输入仅作为设防线索。
            if (!exactEntry) return ERROR_NOT_SUPPORTED; // 写范围只保留原范围语义，不能猜测入口。
            if (member && (member->control.clean || member->owner.sampleId != sample))
            {
                return ERROR_INVALID_STATE; // 已退役owner不能被新的自动请求偷偷重开。
            }
            if (request.kind == static_cast<DWORD>(m::TransferHandoffKind::ThreadCreate) && client == request.targetPid &&
                member && member->site.observationOnly && member->site.retainDebugThreadEntries &&
                !member->site.monitoredTid && !explicitExecutionOwners.contains(member->owner.backendInstanceId) &&
                member->control.attached && member->control.breakpoint && !member->control.firstRecoveryFailure &&
                !member->control.win32Error && !member->control.breakpoint->imageWriteProcess &&
                SourceReady(request.targetPid, request.targetCreation)) {
                // 原CREATE_THREAD事件会冻结尚未运行的新线程，并沿独立DR0接纳真实入口。
                // 此时调用前尚无新线程身份，重复给整个DLL页撤X只会把Shell/CRT变成逐指令推进。
                prepareStage = "local-image-thread-awaits-original-create";
                return ERROR_NOT_SUPPORTED; // 不发执行成功ACK；原API包及真实CREATE来源分别保留。
            }
            if (request.kind == static_cast<DWORD>(m::TransferHandoffKind::ThreadResume) ||
                request.kind == static_cast<DWORD>(m::TransferHandoffKind::ContextRestore))
            {
                // 恢复前的IP可仍是系统通用启动包装器；命中它不能证明进入了调用方的目标代码。
                // 沿目标自己的精确系统映像解析，不使用宿主地址、固定RVA或整个ntdll排除。
                wchar_t directory[MAX_PATH]{};
                const auto length = GetSystemDirectoryW(directory, MAX_PATH);
                if (!length || length >= MAX_PATH - 11) return ERROR_BAD_PATHNAME;
                const auto path = std::wstring(directory, length) + L"\\ntdll.dll";
                n::NativeImageSite startup;
                for (const auto name : {"RtlUserThreadStart", "LdrInitializeThunk"}) {
                    if (const auto error = n::ResolveNativeImageSite(target.get(), request.targetPid, path,
                        std::nullopt, name, startup)) return error;
                    if (request.address == startup.address) {
                        prepareStage = request.kind == static_cast<DWORD>(m::TransferHandoffKind::ContextRestore)
                            ? "system-thread-start-restore-not-execution-target" : "system-thread-start-resume-not-execution-target";
                        // 已有创建链仍须先让loader运行；这里不等待其依赖的Agent，避免重建启动等待环。
                        const bool pendingCreate = std::any_of(transfers.begin(), transfers.end(), [&](const auto& prior) {
                            return prior.processCreation && prior.request.targetPid == request.targetPid &&
                                prior.request.targetCreation == request.targetCreation && prior.stage != Admission::Done;
                        });
                        if (request.kind == static_cast<DWORD>(m::TransferHandoffKind::ThreadResume) &&
                            !pendingCreate && client != request.targetPid && explicitTargets &&
                            (!member || !explicitExecutionOwners.contains(member->owner.backendInstanceId))) {
                            prepareStage = "system-thread-start-resume-observation";
                            const auto ready = explicitTargets->PrepareApiObservation(client,
                                SourceSession(client, request.sourceCreation), request,
                                [this, client, original = request] {
                                    return !closing && !cancel.load() && SourceAuthenticated(client, original.sourceCreation) &&
                                        TrackingAllowed(original.targetPid, original.targetCreation) && explicitTargets &&
                                        explicitTargets->AllowsAutomaticSource(client, original.sourceCreation,
                                            original.sourceTid, original.sourceThreadCreation, original.requestedUtc);
                                });
                            if (ready) return ready; // 原调用仍在Hook内；只等待其强线程观察Ready，不取得执行站点。
                        }
                        return ERROR_NOT_SUPPORTED; // 原Resume照常执行；后台观察及真实私有入口继续接续。
                    }
                }
            }
            if (request.kind == static_cast<DWORD>(m::TransferHandoffKind::ThreadResume) &&
                !SourceReady(request.targetPid, request.targetCreation) &&
                std::any_of(transfers.begin(), transfers.end(), [&](const auto& prior) {
                    return prior.processCreation && prior.stage != Admission::Done &&
                        prior.request.targetPid == request.targetPid &&
                        prior.request.targetCreation == request.targetCreation;
                }))
            {
                // 创建接续尚在等loader/Agent；映像恢复不能排在它后面，阻止创建者实际恢复初始线程。
                // 明确拒绝此次设防而非成功ACK；原Resume继续，后台创建接续、私有脏页及执行准入不变。
                prepareStage = "created-process-image-resume-before-ready";
                return ERROR_NOT_READY;
            }
            const n::NativeExecutionRange* ownedPage = nullptr;
            if (member && member->control.breakpoint)
            {
                const auto& ranges = member->control.breakpoint->executionRanges;
                const auto found = std::find_if(ranges.begin(), ranges.end(), [&](const auto& range) {
                    return range.imageEntry && request.address >= range.base && request.address - range.base < range.bytes &&
                        range.allocationBase == reinterpret_cast<std::uint64_t>(memory.AllocationBase);
                });
                if (found != ranges.end()) ownedPage = &*found;
            }
            if (ownedPage)
            {
                // 同页的第二入口沿原owner的NX页取得资格，不能要求已撤掉的X位重新出现。
                if (const auto error = VerifyArmedImage(target.get(), *member, ownedPage->imageEntry)) return error;
            }
            else
            {
                n::NativeImageSite site; // 新页必须本来可执行，最终仍在Held内重新冻结。
                if (const auto error = n::FreezeNativeImageExecutionAddress(target.get(), request.address, site)) return error;
            }
            Transfer transfer; // 同一worker、同一sample、同一来源Agent的准入事务。
            // 无owner首准入直接选择当前远程模块；已有普通DR只接受同实际站点及原线程范围。
            // 原NX/观察owner继续自己的原路径，不能由这条首准入路径换掉绑定。
            if (!member || (member->control.breakpoint && !member->control.breakpoint->observationOnly &&
                !member->control.breakpoint->explicitPrivateAddress && !member->control.breakpoint->explicitImageAddress &&
                !member->control.breakpoint->rangeBytes && !member->control.breakpoint->writeWatchBytes &&
                !member->control.breakpoint->imageWritePages && member->control.breakpoint->executionRanges.empty()))
            {
                prepareStage = "initial-image-module-site";
                if (request.targetTid && (!captureScope->ThreadTrackingAllowed(request.targetPid, request.targetCreation,
                    request.targetTid, request.targetThreadCreation) || (threadControl && !threadControl->TrackingAllowed(
                        request.targetPid, request.targetCreation, request.targetTid, request.targetThreadCreation))))
                    return ERROR_OPERATION_ABORTED;
                n::ExecutionGroupSite site;
                n::NativeImageSite selected;
                USHORT actualMachine = 0, nativeMachine = 0;
                if (!IsWow64Process2(target.get(), &actualMachine, &nativeMachine)) return GetLastError();
                if (nativeMachine != IMAGE_FILE_MACHINE_AMD64 ||
                    (actualMachine != IMAGE_FILE_MACHINE_UNKNOWN && actualMachine != IMAGE_FILE_MACHINE_I386)) return ERROR_NOT_SUPPORTED;
                const auto expectedMachine = actualMachine == IMAGE_FILE_MACHINE_UNKNOWN ? IMAGE_FILE_MACHINE_AMD64 : actualMachine;
                if (const auto error = n::ResolveNativeImageExecutionAddress(target.get(), request.targetPid,
                    request.address, site.modulePath, selected, expectedMachine)) return error;
                site.pid = request.targetPid;
                site.creationFileTime = request.targetCreation;
                site.rva = selected.rva;
                site.waitForModule = false;
                site.expectedImageSite = selected;
                site.monitoredTid = member ? member->site.monitoredTid : request.targetTid;
                site.monitoredThreadCreation = member ? member->site.monitoredThreadCreation : request.targetThreadCreation;
                // 普通DR自身沿CREATE_THREAD登记同站点；不请求为其它出生地址改型的原NX入口机制。
                site.retainDebugThreadEntries = false;
                site.holdBreakpointExceptions = holdBreakpointExceptions && !site.monitoredTid;
                if (member) {
                    if (!member->attachAccepted || !member->control.attached || member->control.win32Error ||
                        member->control.firstRecoveryFailure || member->control.retirement ||
                        (site.monitoredTid && (site.monitoredTid != request.targetTid ||
                            site.monitoredThreadCreation != request.targetThreadCreation)) ||
                        !ApiTargetImageBindingMatches(selected, *member->control.breakpoint,
                            site.monitoredTid, site.monitoredThreadCreation)) return ERROR_BUSY;
                    transfer.initialImageOwnerIdentity = member->owner;
                    transfer.initialImageBindingId = member->control.breakpoint->requestId;
                }
                transfer.initialImageSite = std::move(site);
                transfer.initialImageOwner = !member;
            }
            transfer.request = request;
            transfer.source = client;
            transfer.base = request.address;
            transfer.bytes = 1;
            transfer.started = GetTickCount64();
            transfer.target = std::move(target);
            transfer.imageExecution = true;
            transfer.sourceSession = SourceSession(client, request.sourceCreation);
            transfer.admittedOwner = member ? member->owner.backendInstanceId : std::string{};
            transfers.push_back(std::move(transfer));
            RecordCallbackEntryEvidence(transfers.back()); // 原观察可先于本次请求，不等待第二份包。
            if (!member)
            {
                if (explicitTargets) explicitTargets->RememberAutomaticProcess(request.targetPid, request.targetCreation);
                if (onTarget) onTarget(request.targetPid, request.targetCreation, targetImage, transfers.back().target.get());
            } // 已有指定线程范围不因另一入口请求被扩为全进程。
            return TargetPaused(request.targetPid, request.targetCreation) && request.version >= 3
                ? m::kTransferHandoffPaused : ERROR_IO_PENDING;
        }
        prepareStage = "non-image-execution-range";
        bool covered = false;
        if (memory.State == MEM_COMMIT && (memory.Type == MEM_PRIVATE || memory.Type == MEM_MAPPED) &&
            member && member->control.breakpoint &&
            !(memory.Protect & PAGE_GUARD))
        {
            // 撤X及内部TF临时还X都会拆合VirtualQuery区域。先沿原owner目录解析入口，
            // 不把临时合并后的RegionSize当成新范围；最终ACK仍由VerifyArmedRange确认实际NX。
            for (const auto& range : member->control.breakpoint->executionRanges)
            {
                if (!range.imageEntry && memory.Type == (range.memoryType ? range.memoryType : MEM_PRIVATE) &&
                    request.address >= range.base && request.address - range.base < range.bytes &&
                    range.allocationBase == reinterpret_cast<std::uint64_t>(memory.AllocationBase) &&
                     Covered(*member, range.base, range.bytes))
                {
                    base = range.base; bytes = range.bytes; covered = true;
                    break;
                }
            }
        }
        // 非映像页按真实private/mapped类型设防；COW保护未接入可逆转换时保持明确拒绝。
        if (!covered && (memory.State != MEM_COMMIT || (memory.Type != MEM_PRIVATE && memory.Type != MEM_MAPPED) ||
            (memory.Protect != PAGE_EXECUTE && memory.Protect != PAGE_EXECUTE_READ && memory.Protect != PAGE_EXECUTE_READWRITE) ||
            !bytes || base % 4096 || bytes % 4096 || base > UINT64_MAX - bytes ||
            request.address < base || request.address - base >= bytes)) return ERROR_NOT_SUPPORTED;
        if (!covered && member && member->control.pageAdvance &&
            member->control.pageAdvance->receipt.state == n::NativeStepState::Running &&
            !member->control.pageAdvance->receipt.resourcesRestored)
        {
            // 新入口不在原目录内时，临时还X可能使其区域与旧页合并。保持Hook等待，
            // 关回NX后重新查询新区域，不能冻结一个与旧范围重叠的追加请求。
            return ERROR_IO_PENDING;
        }
        Transfer transfer;
        transfer.request = request; transfer.source = client;
        transfer.base = base; transfer.bytes = bytes; transfer.started = GetTickCount64();
        transfer.target = std::move(target);
        transfers.push_back(std::move(transfer));
        RecordCallbackEntryEvidence(transfers.back());
        if (explicitTargets) explicitTargets->RememberAutomaticProcess(request.targetPid, request.targetCreation);
        if (onTarget) onTarget(request.targetPid, request.targetCreation, targetImage, transfers.back().target.get());
        return TargetPaused(request.targetPid, request.targetCreation) && request.version >= 3 ? m::kTransferHandoffPaused : ERROR_IO_PENDING;
    }
    // 原worker每轮读取最后意图；暂停仍归档和排空，仅停止准入推进和自动放行。
    bool AdmissionRetainsPause(const n::ExecutionGroupMember& member) const
    {
        if (explicitTargets && explicitTargets->RetainsPause(member)) return true;
        // 全局Resume只归还用户的保留，不能抢先消费追加范围/重设NX正在使用的原暂停票据。
        // 否则Admission::Paused会重新看见运行中的目标，既不能AddRange也不会再次请求Pause。
        const auto& pause = member.control.armedPause;
        if (!pause || member.control.firstRecoveryFailure ||
            (pause->state != n::NativeArmedPauseState::Pending &&
                pause->state != n::NativeArmedPauseState::Held)) return false;
        if (pause->state == n::NativeArmedPauseState::Held &&
            member.control.stopReason != n::NativeStopReason::ManualPause) return false;
        return std::any_of(transfers.begin(), transfers.end(), [&](const auto& transfer) {
            return transfer.ownPause && !transfer.pauseRequestId.empty() &&
                transfer.pauseRequestId == pause->request.requestId &&
                transfer.request.targetPid == member.site.pid &&
                transfer.request.targetCreation == member.site.creationFileTime &&
                (transfer.stage == Admission::Paused || transfer.stage == Admission::Rearming);
        }); // 原票据及目标强实例同时匹配，不借同PID的另一请求认领暂停责任。
    }

    void ApplyControl()
    {
        m::CaptureIntervalScope timing(workerTiming[5]);
        if (cancel.load() || closing) return; // 已请求停止时不再提交用户Pause/Continue，统一由Close结账。
        const auto now = GetTickCount64(); // 按上轮真实暂停区间扣除预算，不依赖CLI采样频率。
        for (auto& transfer : transfers) {
            if (transfer.stage != Admission::Done && TargetPaused(transfer.request.targetPid, transfer.request.targetCreation))
                transfer.started += now - controlTick;
        }
        controlTick = now;
        if (control) intent = control->Read();
        if (current.collectionId.empty()) {
            ReadMemberIntents(); // 没有已接管成员时发布明确not-found，不伪造控制已应用。
            if (!intent.paused) appliedControlRevision = intent.revision; // 空集合不能确认全局挂起已完成。
            return;
        }
        current = group.QueryCachedWithoutCondition();
        ReadMemberIntents(); // 同一查询快照核验成员存在性，再应用本次独立意图。
        // 每个成员分别操作，失败成员不能阻止其它可暂停成员进入真实Held。
        std::vector<n::OwnerIdentity> owners; // Query/操作会替换current，先冻结身份避免失效引用。
        for (const auto& member : current.members) owners.push_back(member.owner);
        bool complete = !intent.paused || !owners.empty(); // 只有所有仍活跃成员满足意图才确认应用修订。
        bool activeMember = false; // 全部成员已经清退也不能报告全局暂停成功。
        for (const auto& owner : owners) {
            if (cancel.load() || closing)
            {
                // 原owner回读期间收到停止时，不再对后续成员提交控制。
                return;
            }
            const auto found = std::find_if(current.members.begin(), current.members.end(), [&](const auto& member) {
                return member.owner.backendInstanceId == owner.backendInstanceId;
            });
            if (found == current.members.end() || found->control.clean) {
                retainedOwners.erase(owner.backendInstanceId);
                continue;
            }
            if (!TrackingAllowed(found->site.pid, found->site.creationFileTime)) continue;
            activeMember = true;
            const n::ExecutionGroupSessionEntry entry{found->owner, found->control}; // 当前原owner冻结控制票据。
            if (TargetPaused(found->site.pid, found->site.creationFileTime)) {
                retainedOwners.insert(owner.backendInstanceId);
                if (FullyHeld(found->control)) continue;
                if (intent.paused) complete = false;
                if (!cancel.load() && !closing && n::CanPauseDataWatchSession(found->control))
                {
                    current = group.Pause(std::span(&entry, 1), false);
                }
            } else if (explicitExecutionOwners.contains(owner.backendInstanceId)) {
                retainedOwners.erase(owner.backendInstanceId); // 只撤回普通暂停意图；显式函数停点仍由独立集合保留。
            } else if (retainedOwners.contains(owner.backendInstanceId)) {
                if (AdmissionRetainsPause(*found)) {
                    // 用户意图已恢复，内部准入仍有独立恢复责任；交还给原Admission继续安装/NX核验。
                    // 先移除用户保留，避免Advance与RestoreRequestPauses因全局保留互相等待。
                    retainedOwners.erase(owner.backendInstanceId);
                } else if (n::CanPauseDataWatchSession(found->control)) {
                    retainedOwners.erase(owner.backendInstanceId);
                } else {
                    complete = false;
                    // Resume可能恰好早于本轮Observe看见新的NX事件。用户恢复也必须遵守
                    // “原事件先归档、目标Agent已Ready再放行”，不能绕过自动追踪的保存屏障。
                    const auto execution = n::NativeExecutionFromOwnedStop(found->control);
                    const auto savedEvent = observed.find(owner.backendInstanceId);
                    const bool readyToRelease = !execution || (archiveStatus &&
                        SourceReady(found->site.pid, found->site.creationFileTime) &&
                        savedEvent != observed.end() && savedEvent->second == execution->event);
                    if (!cancel.load() && !closing && readyToRelease &&
                        found->control.stopReason != n::NativeStopReason::BreakpointException &&
                        n::OwnedExecutionGroup::CanContinueMember(*found))
                    {
                        current = ContinueSavedEntries(std::span(&entry, 1), false);
                        // 原事件确已释放就结清用户保留；内部TF推进或下一次NX命中不是这次用户暂停。
                        // 不等待再次出现可Pause的运行态，否则新停点会让全局准入一直被旧保留挡住。
                        if (current.operation && current.operation->admitted && entry.control.group &&
                            std::any_of(current.operation->outcomes.begin(), current.operation->outcomes.end(), [&](const auto& outcome) {
                                return outcome.actionAttempted && outcome.pid == entry.control.pid &&
                                    outcome.creationFileTime == entry.control.processCreationTime && outcome.control.group &&
                                    outcome.control.group->groupId == entry.control.group->groupId &&
                                    outcome.control.group->nativeEventState == n::EventState::Released &&
                                    outcome.control.release && outcome.control.release->receipt &&
                                    outcome.control.release->receipt->result == n::ReleaseResult::Continued;
                            }))
                        {
                            retainedOwners.erase(owner.backendInstanceId);
                        }
                    }
                }
            }
        }
        if (intent.paused && !activeMember) complete = false;
        if (complete) appliedControlRevision = intent.revision;
    }
    bool BootstrapRetainsSuspend(const n::ExecutionGroupMember& member) const
    {
        if (!control) return false;
        const auto targets = control->ReadTargets();
        return std::any_of(targets.begin(), targets.end(), [&](const auto& target) {
            return target.target.pid == member.site.pid &&
                target.target.processCreation == member.site.creationFileTime &&
                target.bootstrapOwnsSuspend && target.heldForUser && !target.initialSuspendReleased;
        }); // 根bootstrap的一次主线程挂起只归release-target原入口，不借执行停点Resume归还。
    }
    bool IterationArchiveReady(const n::ExecutionGroupMember& member, DWORD& error)
    {
        error = ERROR_SUCCESS;
        if (!member.control.step || member.control.step->state != n::NativeStepState::IterationObserved) return true;
        if (!stackInstructionArchive.ReadyToRelease()) {
            if (const auto* failure = stackInstructionArchive.ReleaseFailure())
                error = failure->nativeError ? failure->nativeError : ERROR_WRITE_FAULT;
            return false; // 原事务和停点仍保留；已知失败不再永久显示为等待归档。
        }
        // Poll 的控制先于 Observe；归档器上一轮的 ready 不能代替当前 owner
        // 已新排队窗口的 ACK 水位。这里只查真实小型覆盖快照，不复制或重写事实。
        const auto coverage = group.ReadStackInstructionCoverage();
        for (const auto& snapshot : coverage) {
            if (snapshot.owner != member.owner) continue;
            const auto& step = *member.control.step;
            if (step.observedEvent && snapshot.Acknowledges(*step.observedEvent, step.request.release.requestId)) return true;
            // Empty after a failed enqueue is not an archive receipt. An earlier
            // loss does not poison a later exact ACK, which is checked above.
            if (!snapshot.pendingRecords && (snapshot.coverage.missingRecords || snapshot.coverage.counterOverflow))
                error = snapshot.coverage.firstError ? snapshot.coverage.firstError : ERROR_INVALID_DATA;
            return false;
        }
        return false;
    }
    // 输入已提交请求与同owner最新回读，输出真实步进终态；真实执行事件必须先经原Observe归档。
    // executionEntry：待处理的执行控制条目（区别于成员 pending 管道挂起标志）。
    void ObserveExecutionStep(PendingExecution& executionEntry, const n::ExecutionGroupMember& member)
    {
        auto& state = executionEntry.state; // 本修订回执，保留原请求及实测step。
        const auto& actual = member.control; // 原worker无条件回读，不从显示票据补造完成状态。
        if (!executionEntry.stepRequest || !actual.step || actual.step->request != *executionEntry.stepRequest)
        {
            state.completed = true;
            state.error = ERROR_INVALID_STATE;
            state.stage = "execution-step-request-changed";
            return;
        }
        state.step = actual.step;
        if (actual.firstRecoveryFailure)
        {
            state.completed = true;
            state.error = actual.firstRecoveryFailure->win32Error
                ? actual.firstRecoveryFailure->win32Error : ERROR_INVALID_STATE;
            state.stage = "execution-step-native-failed";
            return;
        }
        if (actual.step->state == n::NativeStepState::Running)
        {
            state.stage = state.request.action == ApiTransferControl::ExecutionAction::CancelStep
                ? "execution-step-cancel-pending" : "execution-step-running";
            return;
        }
        // Completed/Cancelled/Interrupted是原机制的不同结果；恢复失败不升级成完成。
        if (actual.step->win32Error || !actual.step->resourcesRestored ||
            actual.step->state == n::NativeStepState::RecoveryRequired ||
            actual.step->state == n::NativeStepState::Exited)
        {
            state.completed = true;
            state.error = actual.step->win32Error ? actual.step->win32Error : ERROR_INVALID_STATE;
            state.stage = "execution-step-native-failed";
            return;
        }
        if (!FullyHeld(actual) || !actual.pending || actual.step->observedEvent != actual.pending->event ||
            !actual.group || actual.step->stopGroupId != actual.group->groupId)
        {
            state.stage = "execution-step-awaiting-held";
            return;
        }
        DWORD iterationArchiveError = ERROR_SUCCESS;
        if (!IterationArchiveReady(member, iterationArchiveError)) {
            state.completed = iterationArchiveError != ERROR_SUCCESS;
            state.error = iterationArchiveError;
            state.stage = iterationArchiveError ? "execution-step-stack-archive-missing" : "execution-step-awaiting-stack-archive";
            return;
        }
        const auto execution = n::NativeExecutionFromOwnedStop(actual); // 仅原分类器认可的事件才是执行证据。
        const auto savedEvent = observed.find(member.owner.backendInstanceId); // 同sample原归档坐标，非受理回执。
        if (execution && (!archiveStatus || savedEvent == observed.end() || savedEvent->second != execution->event))
        {
            state.stage = "execution-step-awaiting-archive";
            if (!archiveStatus)
            {
                state.completed = true;
                state.error = archiveStatus.nativeError ? archiveStatus.nativeError : ERROR_WRITE_FAULT;
                state.stage = "execution-step-archive-failed";
            }
            return;
        }
        const bool cancelling = state.request.action == ApiTransferControl::ExecutionAction::CancelStep; // 分开判断取消结果。
        const bool succeeded = actual.step->state == (cancelling ? n::NativeStepState::Cancelled : n::NativeStepState::Completed);
        const bool iteration = !cancelling && actual.step->state == n::NativeStepState::IterationObserved;
        state.completed = true;
        state.error = succeeded || iteration ? ERROR_SUCCESS : actual.step->win32Error ? actual.step->win32Error : ERROR_OPERATION_ABORTED;
        state.stage = iteration ? "execution-step-iteration-observed-held" : succeeded ? (cancelling ? "execution-step-cancelled-held" : "execution-step-completed-held")
            : actual.step->state == n::NativeStepState::Cancelled ? "execution-step-cancelled" : "execution-step-interrupted";
    }
    // 原采集循环调用；仅派发一次原生动作，后续轮次回读同请求及归档，不阻塞等待新停点。
    void ApplyExecutionControl()
    {
        m::CaptureIntervalScope timing(workerTiming[6]);
        if (!control || closing || cancel.load()) return;
        // takenRequest：本轮取出的执行控制请求；newEntry：为它新建的待处理条目。
        for (auto& takenRequest : control->TakeExecutionRequests()) {
            const auto key = std::make_pair(takenRequest.displayed.owner.backendInstanceId, takenRequest.revision);
            PendingExecution newEntry;
            newEntry.state.request = std::move(takenRequest);
            pendingExecutions.insert_or_assign(key, std::move(newEntry));
        }
        if (pendingExecutions.empty()) return;
        current = group.QueryCachedWithoutCondition();
        for (auto it = pendingExecutions.begin(); it != pendingExecutions.end();) {
            // executionEntry：当前待处理条目；executionRequest：条目冻结的原请求（均区别于同名成员）。
            auto& executionEntry = it->second;
            auto& state = executionEntry.state;
            const auto& executionRequest = state.request;
            const auto& displayed = executionRequest.displayed;
            const auto& backend = displayed.owner.backendInstanceId; // owner与修订分别标识实例及本次请求。
            const bool stepping = ApiTransferControl::IsExecutionStep(executionRequest.action); // 三种步进共用原owner入口。
            const bool cancelling = executionRequest.action == ApiTransferControl::ExecutionAction::CancelStep;
            const auto member = std::find_if(current.members.begin(), current.members.end(), [&](const auto& value) {
                return value.owner == displayed.owner && value.site.pid == displayed.control.pid &&
                    value.site.creationFileTime == displayed.control.processCreationTime;
            });
            const auto finish = [&](DWORD error, const char* stage) {
                state.error = error; state.stage = stage; state.completed = true;
            };
            if (member == current.members.end() ||
                !TrackingAllowed(displayed.control.pid, displayed.control.processCreationTime)) {
                finish(ERROR_INVALID_STATE, "execution-control-owner-unavailable");
            } else if ((stepping || cancelling) && executionEntry.admitted) {
                ObserveExecutionStep(executionEntry, *member); // Running不终结；完成、取消及真实新停点按原回执核对。
            } else if (member->control.clean || member->control.firstRecoveryFailure) {
                finish(ERROR_INVALID_STATE, "execution-control-owner-unavailable");
            } else if (GetTickCount64() - executionEntry.started > 15000) {
                finish(ERROR_TIMEOUT, "execution-control-timeout"); // 保留暂停责任，交给显式Resume或Close。
            } else if (stepping || cancelling) {
                const auto& actual = member->control; // 所有控制只使用请求中冻结的完整displayed。
                const bool held = FullyHeld(actual); // Held要求完整Matches，Running取消要求MatchesStep。
                const bool matches = held ? n::OwnedExecutionGroup::Matches(displayed.control, actual) :
                    cancelling && actual.step && actual.step->state == n::NativeStepState::Running &&
                    n::OwnedExecutionGroup::MatchesStep(displayed.control, actual);
                const bool imageWriteBefore = actual.breakpoint && actual.breakpoint->imageWritePages &&
                    actual.breakpoint->imageWrite && !actual.breakpoint->imageWrite->completed;
                if (!matches || (stepping && (!held || actual.stopReason == n::NativeStopReason::ManualPause)) ||
                    (cancelling && (!displayed.control.step || !actual.step ||
                        !n::OwnedExecutionGroup::MatchesStep(displayed.control, actual)))) {
                    finish(ERROR_INVALID_STATE, "execution-step-stale-token");
                } else if (executionRequest.action == ApiTransferControl::ExecutionAction::StepOut && imageWriteBefore) {
                    finish(ERROR_NOT_SUPPORTED, "execution-step-out-unavailable"); // 沿现有canStepOut，不为写前停点另造步出。
                } else if (stepping && (TargetPaused(member->site.pid, member->site.creationFileTime) ||
                    BootstrapRetainsSuspend(*member) || AdmissionRetainsPause(*member) ||
                    (explicitTargets && explicitTargets->RetainsPause(*member)))) {
                    finish(ERROR_BUSY, "execution-step-independent-pause-retained");
                } else {
                    const auto execution = n::NativeExecutionFromOwnedStop(actual); // 放行前仍须先保存原停点。
                    const auto imageWrite = n::NativeImageWriteFromOwnedStop(actual);
                    const auto savedEvent = observed.find(backend);
                    DWORD iterationArchiveError = ERROR_SUCCESS;
                    if (stepping && imageWrite && !ImageWriteCanAdvance(displayed)) {
                        state.stage = "execution-step-awaiting-image-write-archive";
                    } else if (stepping && execution && (!archiveStatus || savedEvent == observed.end() || savedEvent->second != execution->event)) {
                        state.stage = "execution-step-awaiting-archive";
                    } else if (stepping && !IterationArchiveReady(*member, iterationArchiveError)) {
                        if (iterationArchiveError) finish(iterationArchiveError, "execution-step-stack-archive-missing");
                        else state.stage = "execution-step-awaiting-stack-archive";
                    } else if (stepping && !SourceReady(member->site.pid, member->site.creationFileTime)) {
                        state.stage = "execution-step-awaiting-source";
                    } else {
                        explicitExecutionOwners.insert(backend); // 先保留后派发，Observe/普通Resume不能消费新步进停点。
                        const auto mode = executionRequest.action == ApiTransferControl::ExecutionAction::StepOver ? n::NativeStepMode::OverCall :
                            executionRequest.action == ApiTransferControl::ExecutionAction::StepOut ? n::NativeStepMode::Out : n::NativeStepMode::Into;
                        if (stepping && imageWrite) imageWrites.at(backend).continueAttempted = true;
                        current = cancelling ? group.CancelStep(displayed.control) : group.Step(displayed.control, mode);
                        if (stepping && imageWrite) RecordImageWriteRelease(displayed, current);
                        const auto updated = std::find_if(current.members.begin(), current.members.end(), [&](const auto& value) {
                            return value.owner == displayed.owner;
                        }); // 变更集合后重新定位，不能继续借用旧member引用。
                        const auto& op = current.operation;
                        const bool attempted = op && op->admitted && std::any_of(op->outcomes.begin(), op->outcomes.end(), [&](const auto& out) {
                            return out.actionAttempted && out.pid == displayed.control.pid &&
                                out.creationFileTime == displayed.control.processCreationTime && out.control.status != n::NativeControlStatus::Rejected;
                        });
                        if (!attempted || updated == current.members.end() || !updated->control.step ||
                            (cancelling ? updated->control.step->request != displayed.control.step->request :
                                updated->control.step->request.release.event != displayed.control.pending->event ||
                                updated->control.step->request.mode != mode)) {
                            finish(op && op->win32Error ? op->win32Error : updated != current.members.end() && updated->control.win32Error
                                ? updated->control.win32Error : ERROR_INVALID_STATE, "execution-step-rejected");
                        } else {
                            executionEntry.admitted = true;
                            executionEntry.stepRequest = updated->control.step->request;
                            state.step = updated->control.step; // 受理与完成分别发布；下一轮按原回执确认终态。
                            state.stage = cancelling ? "execution-step-cancel-pending" : "execution-step-running";
                        }
                    }
                }
            } else if (executionRequest.action == ApiTransferControl::ExecutionAction::Resume) {
                if (!FullyHeld(member->control) || !n::OwnedExecutionGroup::Matches(displayed.control, member->control)) {
                    finish(ERROR_INVALID_STATE, "execution-resume-stale-stop");
                } else if (executionRequest.exceptionDisposition != n::ExceptionDisposition::Default &&
                    member->control.stopReason != n::NativeStopReason::BreakpointException) {
                    finish(ERROR_INVALID_PARAMETER, "execution-disposition-requires-breakpoint-exception");
                } else if (TargetPaused(member->site.pid, member->site.creationFileTime) || BootstrapRetainsSuspend(*member) ||
                    AdmissionRetainsPause(*member) ||
                    (explicitTargets && explicitTargets->RetainsPause(*member))) {
                    finish(ERROR_BUSY, "execution-resume-independent-pause-retained");
                } else {
                    const auto execution = n::NativeExecutionFromOwnedStop(member->control);
                    const auto savedEvent = observed.find(backend);
                    DWORD iterationArchiveError = ERROR_SUCCESS;
                    if (!DrainExceptionRecords()) {
                        finish(exceptionArchiveStatus.nativeError ? exceptionArchiveStatus.nativeError : ERROR_WRITE_FAULT,
                            "execution-resume-exception-archive-failed");
                    } else if (execution && (!archiveStatus || savedEvent == observed.end() || savedEvent->second != execution->event)) {
                        state.stage = "execution-resume-awaiting-archive";
                    } else if (!IterationArchiveReady(*member, iterationArchiveError)) {
                        if (iterationArchiveError) finish(iterationArchiveError, "execution-resume-stack-archive-missing");
                        else state.stage = "execution-resume-awaiting-stack-archive";
                    } else if (!SourceReady(member->site.pid, member->site.creationFileTime)) {
                        state.stage = "execution-resume-awaiting-source";
                    } else {
                        current = ContinueSavedEntries(std::span(&displayed, 1), false, executionRequest.exceptionDisposition);
                        const auto& op = current.operation;
                        if (op) for (const auto& outcome : op->outcomes) {
                            if (outcome.actionAttempted && outcome.pid == displayed.control.pid &&
                                outcome.creationFileTime == displayed.control.processCreationTime) {
                                state.release = outcome.control.release;
                                state.releaseRequestId = outcome.control.releaseRequestId;
                            }
                        }
                        const bool released = op && op->admitted && std::any_of(op->outcomes.begin(), op->outcomes.end(), [&](const auto& out) {
                            return out.actionAttempted && out.pid == displayed.control.pid &&
                                out.creationFileTime == displayed.control.processCreationTime && out.control.release &&
                                out.control.release->exceptionDisposition == executionRequest.exceptionDisposition &&
                                out.control.release->receipt && out.control.release->receipt->result == n::ReleaseResult::Continued;
                        });
                        finish(released ? ERROR_SUCCESS : op && op->win32Error ? op->win32Error : ERROR_INVALID_STATE,
                            released ? "execution-resumed" : "execution-resume-rejected");
                        if (released) retainedOwners.erase(backend);
                    }
                }
            } else {
                const char* mismatch = nullptr;
                if (!executionEntry.admitted) {
                    if (!BindSessionMatches(displayed.control, member->control, &mismatch)) {
                        finish(ERROR_INVALID_STATE, mismatch ? mismatch : "execution-bind-stale-session");
                    } else if (BootstrapRetainsSuspend(*member) ||
                        (explicitTargets && explicitTargets->RetainsPause(*member)) || AdmissionRetainsPause(*member)) {
                        finish(ERROR_BUSY, "execution-bind-independent-pause-retained");
                    } else {
                        executionEntry.admitted = true;
                        explicitExecutionOwners.insert(backend); // 必须早于Observe，异步暂停期间也不自动继续。
                        state.stage = "execution-bind-awaiting-held";
                        if (!FullyHeld(member->control)) {
                            const n::ExecutionGroupSessionEntry entry{member->owner, member->control};
                            current = group.Pause(std::span(&entry, 1), false);
                            const auto updated = std::find_if(current.members.begin(), current.members.end(), [&](const auto& value) {
                                return value.owner == displayed.owner;
                            });
                            if (!current.operation || !current.operation->admitted || updated == current.members.end() ||
                                !updated->control.armedPause) {
                                finish(current.operation && current.operation->win32Error ? current.operation->win32Error : ERROR_INVALID_STATE,
                                    "execution-bind-pause-rejected");
                            } else executionEntry.pauseRequestId = updated->control.armedPause->request.requestId;
                        }
                    }
                }
                // Pause只提交一次，下一轮从原owner回读完整Held；不在工作线程嵌套等待。
                else if (FullyHeld(member->control)) {
                    if (!BindSessionMatches(displayed.control, member->control, &mismatch)) {
                        finish(ERROR_INVALID_STATE, mismatch ? mismatch : "execution-bind-stale-session");
                    } else if (!executionEntry.pauseRequestId.empty() && (!member->control.armedPause ||
                        member->control.armedPause->request.requestId != executionEntry.pauseRequestId)) {
                        finish(ERROR_INVALID_STATE, "execution-bind-pause-changed");
                    } else {
                        const n::ExecutionGroupSessionEntry held{member->owner, member->control};
                        current = group.BindImageExecution(held, executionRequest.modulePath, executionRequest.rva, executionRequest.exactExport);
                        const auto updated = std::find_if(current.members.begin(), current.members.end(), [&](const auto& value) {
                            return value.owner == displayed.owner;
                        });
                        const auto* receipt = updated != current.members.end() && updated->control.imageExecutionFollow
                            ? &*updated->control.imageExecutionFollow : nullptr;
                        const bool bound = current.operation && current.operation->admitted && receipt && receipt->converted &&
                            updated != current.members.end() && FullyHeld(updated->control);
                        finish(bound ? ERROR_SUCCESS : receipt && receipt->win32Error ? receipt->win32Error :
                            current.operation && current.operation->win32Error ? current.operation->win32Error : ERROR_INVALID_STATE,
                            bound ? "execution-image-bound-held" : "execution-image-bind-rejected");
                    }
                }
            }
            control->PublishExecutionState(state);
            if (state.completed) it = pendingExecutions.erase(it); else ++it;
        }
    }
    bool TransferImageBindingMatches(const Transfer& transfer, const n::ExecutionGroupMember& member) const
    {
        if (!transfer.initialImageSite)
            return ImageCovered(member, transfer.request.address) &&
                ImageRevision(*member.control.breakpoint, transfer.request.address) == transfer.imageBindingRevision;
        const auto& site = *transfer.initialImageSite;
        return transfer.initialImageOwnerIdentity && member.owner == *transfer.initialImageOwnerIdentity &&
            member.owner.sampleId == sample && member.attachAccepted && member.control.attached &&
            !member.control.clean && !member.control.retirement && !member.control.win32Error &&
            !member.control.firstRecoveryFailure && member.control.breakpoint &&
            !transfer.initialImageBindingId.empty() &&
            member.control.breakpoint->requestId == transfer.initialImageBindingId &&
            member.control.breakpoint->enrolledThreads &&
            ApiTargetImageBindingMatches(*site.expectedImageSite, *member.control.breakpoint,
                site.monitoredTid, site.monitoredThreadCreation);
    }
    bool TransferExecutionBindingMatches(const Transfer& transfer, const n::NativeBreakpointBinding& binding) const
    {
        if (!transfer.initialImageSite)
            return transfer.imageBindingRevision && ImageRevision(binding, transfer.request.address) == transfer.imageBindingRevision;
        const auto& site = *transfer.initialImageSite;
        return !transfer.initialImageBindingId.empty() && binding.requestId == transfer.initialImageBindingId &&
            ApiTargetImageBindingMatches(*site.expectedImageSite, binding, site.monitoredTid, site.monitoredThreadCreation);
    }
    DWORD VerifyTransferImage(const Transfer& transfer, const n::ExecutionGroupMember& member) const
    {
        if (!TransferImageBindingMatches(transfer, member)) return ERROR_INVALID_STATE;
        if (transfer.initialImageSite)
            return n::VerifyNativeImageExecutionSite(transfer.target.get(), *transfer.initialImageSite->expectedImageSite);
        return VerifyArmedImage(transfer.target.get(), member, transfer.request.address);
    }
    // 输入本请求和原owner快照；首次真实设防可冻结原代，之后只复核该代，不查询当前地址补票。
    DWORD CheckTransferMapping(Transfer& transfer, const n::ExecutionGroupMember& member, bool freezeOriginal)
    {
        if (transfer.processCreation) return ERROR_SUCCESS; // 创建观察不带执行范围，不能据此取得映射资格。
        if (!member.control.breakpoint || member.owner.backendInstanceId != transfer.admittedOwner)
            return ERROR_INVALID_STATE;
        if (transfer.initialImageSite && (!transfer.initialImageOwnerIdentity ||
            member.owner != *transfer.initialImageOwnerIdentity || !TransferImageBindingMatches(transfer, member)))
            return ERROR_INVALID_STATE;
        const auto& binding = *member.control.breakpoint; // 此调用实际收到的同一原owner回执。
        const n::NativeMappingSpan range{transfer.imageExecution ? transfer.request.address : transfer.base,
            transfer.imageExecution ? 1 : transfer.bytes}; // ACK保持原精确地址或完整NX请求范围。
        auto generation = transfer.mappingGeneration; // 非零后永不由后来绑定覆盖。
        if (!generation && freezeOriginal)
        {
            if (transfer.imageExecution)
            {
                const auto* image = ImageRange(binding, transfer.request.address); // 追加映像页沿原范围保存代次。
                generation = image ? image->mappingGeneration : binding.mappingGeneration;
            }
            else
            {
                const auto selected = std::find_if(binding.executionRanges.begin(), binding.executionRanges.end(),
                    [&](const auto& item)
                    {
                        return !item.imageEntry && range.base >= item.base && range.bytes &&
                            range.base - item.base <= item.bytes && range.bytes <= item.bytes - (range.base - item.base);
                    });
                if (selected != binding.executionRanges.end()) generation = selected->mappingGeneration;
            }
        }
        if (!generation) return ERROR_INVALID_STATE;
        const n::ExecutionGroupSessionEntry displayed{member.owner, member.control}; // 完整原身份/快照交回原owner核验。
        const auto checked = group.CheckMapping(displayed, range, generation); // 不重建独立地址账，也不执行Continue。
        if (!checked.decision.acknowledgementEligible)
            return checked.win32Error ? checked.win32Error : ERROR_INVALID_STATE;
        if (!transfer.mappingGeneration) transfer.mappingGeneration = generation;
        return ERROR_SUCCESS;
    }
    DWORD VerifyImageProtection(Transfer& transfer, const n::ExecutionGroupMember& member, bool freezeOriginal)
    {
        if (!transfer.imageProtection || !transfer.rearmedTrackedRange ||
            member.owner.backendInstanceId != transfer.admittedOwner || !member.control.attached || member.control.clean ||
            member.control.firstRecoveryFailure || !member.control.breakpoint || !member.control.breakpoint->imageWriteProcess ||
            !member.control.imageLoads || !member.control.imageLoads->JournalComplete()) return ERROR_INVALID_STATE;
        const auto& fields = *transfer.imageProtection;
        const auto& loads = member.control.imageLoads->Loads();
        const auto load = std::find_if(loads.begin(), loads.end(), [&](const auto& item) {
            return item.state == n::NativeImageLoadRecordState::EligibleInObservedStream && item.load.imageBase &&
                *item.load.imageBase == transfer.imageProtectionAllocation;
        });
        if (load == loads.end() || !load->load.source.event.serial) return ERROR_INVALID_STATE;
        if (!transfer.imageProtectionLoadSerial && freezeOriginal) transfer.imageProtectionLoadSerial = load->load.source.event.serial;
        if (transfer.imageProtectionLoadSerial != load->load.source.event.serial) return ERROR_INVALID_STATE;
        const bool writable = n::NativeImageProtectionAllowsWrite(fields.protection);
        if (fields.phase) {
            const auto active = std::find_if(member.control.imageProtectionCalls.begin(), member.control.imageProtectionCalls.end(),
                [&](const auto& call) {
                    return call.range.base == transfer.base && call.range.bytes == transfer.bytes &&
                        call.protection == fields.protection && call.operationId == transfer.request.operationId &&
                        call.sourcePid == transfer.source && call.sourceCreation == transfer.request.sourceCreation &&
                        call.sourceTid == transfer.request.sourceTid && call.sourceThreadCreation == transfer.request.sourceThreadCreation &&
                        call.beforeCallRequired == (transfer.request.version >= 8) && call.imageLoadSerial == transfer.imageProtectionLoadSerial;
                });
            if ((fields.phase == 1) != (active != member.control.imageProtectionCalls.end())) return ERROR_INVALID_STATE;
            for (const auto& [span, generation] : transfer.imageProtectionMappings) {
                const auto checked = group.CheckMapping({member.owner, member.control}, span, generation);
                if (!checked.decision.acknowledgementEligible) return checked.win32Error ? checked.win32Error : ERROR_INVALID_STATE;
            }
            return ERROR_SUCCESS; // Before/failed-return ACK has no successful-protect or write evidence.
        }
        DWORD expected = fields.protection;
        if (writable && !n::NativeImageWriteReadonlyProtection(fields.protection, expected)) return ERROR_NOT_SUPPORTED;
        if (writable && freezeOriginal && !transfer.imageProtectionMappingsFrozen) {
            std::vector<std::pair<n::NativeMappingSpan, std::uint64_t>> mappings;
            for (const auto& range : member.control.breakpoint->executionRanges) {
                if (range.imageEntry || range.memoryType != MEM_IMAGE ||
                    range.allocationBase != transfer.imageProtectionAllocation) continue;
                const auto begin = (std::max)(transfer.base, range.base);
                const auto end = (std::min)(transfer.base + transfer.bytes, range.base + range.bytes);
                if (begin < end) {
                    if (!range.mappingGeneration) return ERROR_INVALID_STATE;
                    mappings.push_back({{begin, end - begin}, range.mappingGeneration});
                }
            }
            transfer.imageProtectionMappings.swap(mappings);
        }
        if (writable) for (const auto& [span, generation] : transfer.imageProtectionMappings) {
            if (!generation) return ERROR_INVALID_STATE;
            const auto checked = group.CheckMapping({member.owner, member.control}, span, generation);
            if (!checked.decision.acknowledgementEligible) return checked.win32Error ? checked.win32Error : ERROR_INVALID_STATE;
        }
        if (freezeOriginal) transfer.imageProtectionMappingsFrozen = true;
        if (member.control.pageAdvance && member.control.pageAdvance->receipt.state == n::NativeStepState::Running &&
            !member.control.pageAdvance->receipt.resourcesRestored) return ERROR_IO_PENDING;
        for (auto cursor = transfer.base; cursor < transfer.base + transfer.bytes;) {
            MEMORY_BASIC_INFORMATION memory{};
            if (VirtualQueryEx(transfer.target.get(), reinterpret_cast<const void*>(cursor), &memory, sizeof(memory)) != sizeof(memory))
                return GetLastError() ? GetLastError() : ERROR_PARTIAL_COPY;
            const auto base = reinterpret_cast<std::uint64_t>(memory.BaseAddress);
            if (memory.Type != MEM_IMAGE || memory.State != MEM_COMMIT ||
                reinterpret_cast<std::uint64_t>(memory.AllocationBase) != transfer.imageProtectionAllocation ||
                !memory.RegionSize || base > cursor || memory.RegionSize > UINT64_MAX - base || base + memory.RegionSize <= cursor)
                return ERROR_INVALID_DATA;
            if (writable) {
                const auto& ranges = member.control.breakpoint->executionRanges;
                const auto range = std::find_if(ranges.begin(), ranges.end(), [&](const auto& item) {
                    return !item.imageEntry && item.memoryType == MEM_IMAGE && cursor >= item.base && cursor - item.base < item.bytes &&
                        std::any_of(transfer.imageProtectionMappings.begin(), transfer.imageProtectionMappings.end(), [&](const auto& frozen) {
                            return frozen.second == item.mappingGeneration && cursor >= frozen.first.base && cursor - frozen.first.base < frozen.first.bytes;
                        });
                });
                // The original owner deliberately leaves ordinary writable data alone.
                // Verify every requested page, applying remove-W only to its admitted code intersections.
                const auto actualExpected = range == ranges.end() ? fields.protection : expected;
                if (!n::NativeImageProtectionRequestMatches(actualExpected, memory.Protect)) return ERROR_INVALID_DATA;
                cursor += 4096;
            } else {
                if (!n::NativeImageProtectionRequestMatches(expected, memory.Protect)) return ERROR_INVALID_DATA;
                cursor = (std::min)(transfer.base + transfer.bytes, base + memory.RegionSize);
            }
        }
        return ERROR_SUCCESS;
    }
    void Finish(Transfer& transfer, DWORD error, const char* detail = nullptr)
    {
        // 创建后的生命周期确认仍要求Ready；调用前范围ACK只证明已设防，不授线程或进程范围。
        if (!error && transfer.processCreation && !SourceReady(transfer.request.targetPid, transfer.request.targetCreation))
        {
            error = ERROR_INVALID_STATE;
        }
        if (!error && transfer.processCreation && captureScope) {
            if (!transfer.processObservationAuthorized || transfer.processCreateArchiveConflict) return;
            captureScope->SyncAgentScopes();
            if (!captureScope->AgentScope(transfer.request.targetPid, transfer.request.targetCreation)->Applied()) return;
        }
        if (transfer.admittedOwner.empty())
        {
            const auto* member = Member(transfer.request); // 原范围或创建观察核验完成后的真实owner。
            transfer.admittedOwner = member ? member->owner.backendInstanceId : std::string{};
        }
        if (!error && !transfer.processCreation)
        {
            const auto* member = Member(transfer.request); // 最后在同一原owner确认NX，旧成功不跨页恢复复用。
            if (!member || member->owner.backendInstanceId != transfer.admittedOwner || transfer.ownPause)
            {
                error = ERROR_INVALID_STATE;
            }
            else if (transfer.imageProtection)
            {
                error = VerifyImageProtection(transfer, *member, true);
            }
            else if (transfer.imageExecution)
            {
                error = VerifyTransferImage(transfer, *member);
            }
            else
            {
                bool needsRearm = false; // 实际仍可执行的旧范围不能取得范围ACK。
                error = Covered(*member, transfer.base, transfer.bytes)
                    ? VerifyArmedRange(transfer.target.get(), *member, transfer.base, transfer.bytes, &needsRearm)
                    : ERROR_INVALID_STATE;
                if (!error && needsRearm) error = ERROR_INVALID_STATE;
            }
            if (error == ERROR_IO_PENDING) return; // 原TF临时开页，只等原owner重设NX，不发布终态失败。
            if (!error && !transfer.imageProtection) error = CheckTransferMapping(transfer, *member, true); // 首次ACK与重试均绑定同一原准入代。
            if (!error)
            {
                transfer.rangeAcknowledged = true;
                transfer.agentReadyAtAcknowledgement = SourceReady(transfer.request.targetPid, transfer.request.targetCreation);
            }
        }
        if (error)
        {
            const auto* member = Member(transfer.request); // 失败只保留同一原owner的实际未归还事件。
            if (member && member->owner.backendInstanceId == transfer.admittedOwner)
            {
                const auto& state = member->control; // 冻结失败分支使用的原快照，不从之后最新状态补证。
                const auto& pause = state.armedPause;
                transfer.failureSnapshot = V::makeObject({
                    {"backendInstanceId", V::makeString(member->owner.backendInstanceId)},
                    {"ownerStage", state.stage ? V::makeString(state.stage) : V::makeNull()},
                    {"ownerError", V::makeUInt(state.win32Error)}, {"status", V::makeUInt(static_cast<unsigned>(state.status))},
                    {"breakpoint", BreakpointBindingStatusDocument(state.breakpoint)},
                    {"fullyHeld", V::makeBool(FullyHeld(state))}, {"canPause", V::makeBool(n::CanPauseDataWatchSession(state))},
                    {"stopReason", V::makeUInt(static_cast<unsigned>(state.stopReason))},
                    {"pending", FailurePendingEventDocument(state.pending)},
                    {"groupState", state.group ? V::makeUInt(static_cast<unsigned>(state.group->state)) : V::makeNull()},
                    {"expectedPauseRequestId", V::makeString(transfer.pauseRequestId)}, {"ownPause", V::makeBool(transfer.ownPause)},
                    {"pause", pause ? V::makeObject({
                        {"requestId", V::makeString(pause->request.requestId)},
                        {"state", V::makeUInt(static_cast<unsigned>(pause->state))},
                        {"stage", V::makeString(pause->stage)}, {"error", V::makeUInt(pause->win32Error)}}) : V::makeNull()},
                    {"pageAdvance", state.pageAdvance ? ExecutionStepDocument(state.pageAdvance->receipt) : V::makeNull()},
                    {"latestGroupOperation", current.operation ? V::makeObject({
                        {"admitted", V::makeBool(current.operation->admitted)},
                        {"stage", V::makeString(current.operation->stage)},
                        {"error", V::makeUInt(current.operation->win32Error)}}) : V::makeNull()}});
            }
            if (transfer.imageExecution && member && member->owner.backendInstanceId == transfer.admittedOwner &&
                member->control.pending && member->control.pending->ledgerOwned &&
                transfer.rolledBackImagePause != member->control.pending->event)
            {
                transfer.imageFailureEvent = member->control.pending->event;
            }
        }
        if (error) {
            transfer.failedStage = AdmissionName(transfer.stage);
            transfer.failedDetail = detail;
            RecordRejectedRequest(transfer.request, transfer.source, true,
                detail ? detail : transfer.failedStage, error, true);
        }
        transfer.error = error;
        transfer.stage = Admission::Done;
        lastError = error;
        if (error) ++rejected; else ++armed;
        const bool sharedProcessObservation = error && std::any_of(transfers.begin(), transfers.end(), [&](const auto& other) {
            return &other != &transfer && other.processCreation && !other.trackingCancelled &&
                (other.stage != Admission::Done || !other.error) &&
                other.request.targetPid == transfer.request.targetPid && other.request.targetCreation == transfer.request.targetCreation;
        }); // 同强实例另一个创建观察仍需该API来源；某执行站点拒绝不终结它的装载。
        // 临时Hook不申请目标Agent；其原生站点失败不能取消同实例ProcessObserve的在途装载。
        // Hook自己的撤权/站点归还由RevokeWindowHook和RetireWindowHooks负责。
        if (error && !transfer.imageProtection && !transfer.windowHook && !sharedProcessObservation &&
            (!transfer.imageExecution || transfer.observationBootstrap || transfer.initialImageOwner)) {
            captureScope->RevokeAgentPreparation(transfer.request.targetPid, transfer.request.targetCreation);
            const auto found = sources.find({transfer.request.targetPid, transfer.request.targetCreation});
            if (found != sources.end() && !found->second.ready && found->second.creation == transfer.request.targetCreation) {
                found->second.failed = true;
                found->second.stopping = true;
                if (!found->second.error) found->second.error = error;
                found->second.capture->Stop("ApiTransferHandoff::Finish", closing ? closeReason :
                    detail ? detail : cancel.load() ? "capture-cancelled" : transfer.failedStage,
                    error, transfer.request.operationId);
                // 过期准入不能由清退期晚到Ready重新授予执行资格。
            }
        }
    }
    // 用户取消追踪不会停止仍在采包的Agent；只终结该实例在途执行准入，恢复归原owner.Close。
    void CancelTrackingTransfer(Transfer& transfer, bool retainRequestPause = false)
    {
        if (transfer.stage == Admission::Done) return;
        if (transfer.admittedOwner.empty())
        {
            const auto* member = Member(transfer.request); // 保存被取消准入对应的原owner，重开不改变来源。
            transfer.admittedOwner = member ? member->owner.backendInstanceId : std::string{};
        }
        transfer.trackingCancelled = true;
        captureScope->RevokeAgentPreparation(transfer.request.targetPid, transfer.request.targetCreation);
        transfer.error = ERROR_OPERATION_ABORTED;
        transfer.stage = Admission::Done;
        if (!retainRequestPause) transfer.ownPause = false; // 线程排除不关闭目标owner，原请求暂停仍须沿RestoreRequestPauses归还。
    }
    void DrainSources(bool cleanupOnly = false)
    {
        m::CaptureIntervalScope timing(workerTiming[4]);
        // 后台仅发布纯值；原包和终态归档始终回到原worker，不申请第二项目writer。
        for (auto& [instance, source] : sources) {
            if (!source.draining) {
                source.draining = source.capture->Drain();
                source.drainingOffset = 0;
            } else {
                // 严格Ready和首错是原capture已确认的控制值；旧coverage批次仍按FIFO归档，
                // 但其8ms排空片不能把随后已发布的Ready/停止/错误冻结数秒。
                source.capture->RefreshProgress(*source.draining);
            }
            auto& batch = *source.draining;
            for (auto& identity : batch.loaderThreads) agentLoaders.push_back({std::move(identity)});
            batch.loaderThreads.clear();
            source.startup = batch.startup; // 原capture最新值；不移动原包或提前消费其finished终态。
            source.firstStop = batch.firstStop;
            source.dropped = batch.dropped;
            if (batch.ready) {
                if (source.session && source.session != batch.session) {
                    source.failed = true;
                    if (!source.error) source.error = ERROR_INVALID_DATA;
                }
                source.ready = true;
                source.session = batch.session;
                source.revision = batch.coverageRevision;
            }
            if (batch.queueError || source.dropped) {
                source.failed = true;
                if (!source.error) source.error = batch.queueError ? batch.queueError : ERROR_BUFFER_OVERFLOW;
            } // 真实入队首错直接公开，不能把分配失败改报为固定容量溢出。
            // captureApiMonitor 已先核对协议、PID 与底层会话。递归 Agent 在
            // Ready 前仍会发送 SessionReady、覆盖快照及 HooksInstalled；不能因
            // 控制器尚未收到 onResidentReady 就把这些正常启动包判成错来源。
            const auto drainStarted = GetTickCount64();
            const auto firstOffset = source.drainingOffset;
            for (; source.drainingOffset < batch.packets.size();) {
                // 覆盖快照突发不能在调试事件Held期间独占原worker数秒。只分调度片，
                // 原包顺序、归档及终态不变；Close仍一次排空当前批，不能提前确认清退。
                if (!closing && source.drainingOffset != firstOffset && GetTickCount64() - drainStarted >= 8) break;
                const auto& packet = batch.packets[source.drainingOffset++];
                if (packet.pid != source.pid || !packet.sessionIdentity ||
                    (source.session && source.session != packet.sessionIdentity)) {
                    source.failed = true;
                    if (!source.error) source.error = ERROR_INVALID_DATA;
                    ++source.deliveryDropped;
                    continue;
                }
                // 底层capture已认证真实目标和包会话，Ready不是归档准入门。
                // 首包冻结来源session；即使安装失败或永远未Ready也保存已收到的原证据。
                source.session = packet.sessionIdentity;
                if (callbacksDetached || cleanupOnly) { ++source.cleanupOnlyPackets; continue; }
                if (callbackFailed) { ++source.deliveryDropped; continue; }
                try
                {
                    if (m::isCoverageEvent(packet.eventKind)) {
                        onPacket(source.pid, source.creation, packet, V::makeNull());
                        continue; // 已认证完整快照原包仅入coverage流，不逐项尝试内存/回调/线程返回解码。
                    }
                    const auto mappingLifecycleReceipt = ObserveSourceMappingLifecycle(source.pid, source.creation, packet);
                    // 资格撤销不依赖普通业务线程是否被展示；回执随同一原包交给唯一writer。
                    if (WindowHookPacketKnown(source.pid, source.creation, packet) || ObserveCallbackEntryPacket(packet, source.creation) ||
                        !explicitTargets || explicitTargets->AcceptPacket(packet, source.creation))
                    {
                        onPacket(source.pid, source.creation, packet, mappingLifecycleReceipt);
                        RecordThreadApiEvidence(source.pid, source.creation, packet); // 仅已提交的原包可关联返回线程。
                    }
                }
                catch (...) {
                    callbackFailed = source.failed = true;
                    if (!source.error) source.error = ERROR_WRITE_FAULT;
                    ++source.deliveryDropped;
                    for (auto& [otherPid, other] : sources) other.capture->Stop(
                        "ApiTransferHandoff::DrainSources", "source-packet-archive-callback-failed", ERROR_WRITE_FAULT);
                }
            }
            const bool drained = source.drainingOffset == batch.packets.size();
            if (drained && batch.finished) {
                source.ended = true;
                source.result = std::move(batch.finished);
                const auto& result = *source.result;
                // 持续采集由本轮Close取消，不拿code=6/未到时作为伪失败，也不掩盖清退和实际丢失。
                bool failed = !result.started || !result.cleanupComplete || result.exception || result.code == 3 ||
                    result.bufferDropped || result.invalidPackets;
                const bool stopRequested = closing || source.stopping || result.cancelled; // 只有本轮明确请求停止才允许预期Stop诊断。
                failed = failed || std::any_of(result.errors.begin(), result.errors.end(), [&](const auto& message) {
                    return !stopRequested || message != L"Agent stopped before requested interval";
                }); // 自发停钩仍判失败；请求停止也不能覆盖其它控制器错误。
                bool exited = false;
                for (const auto& process : result.processes)
                {
                    // HooksPartial is a non-fatal installation diagnostic: this source
                    // already crossed the strict Ready barrier and the transfer request
                    // itself proves the relevant observation hook is active.  Do not
                    // revoke an otherwise valid handoff because an unrelated optional
                    // hook was unavailable; pipe loss, install failure and stale coverage
                    // remain hard failures.
                    // 精确的预期Stop诊断已在上方排除；管道、安装和覆盖仍由结构化事实判失败。
                    failed = failed || process.pipeError || process.agentDropped ||
                        process.installFailed || !process.installed || !process.coverageComplete || process.coverageStale ||
                        (process.connected && !process.cleanPipeEof);
                    exited = exited || process.exited;
                }
                if (failed || (!closing && !exited)) {
                    source.failed = true;
                    if (!source.error) source.error = failed ? ERROR_GEN_FAILURE : ERROR_BROKEN_PIPE;
                }
            }
            if (drained) { source.draining.reset(); source.drainingOffset = 0; }
            if (!source.sectionRetired && (source.failed || source.ended || source.stopping))
            {
                if (explicitTargets) explicitTargets->RetireCreatedProcessObservation(source.pid, source.creation);
                RetireSectionSource(source.pid, source.creation, source.session);
                source.sectionProcess = Handle{};
                source.sectionRetired = true;
            }
        }
    }
    // 原认证来源交付完整AAIM包；只将相关目标传给其原owner，包未封段时不伪造归档坐标。
    // packetSourcePid/packetSourceCreation：本包来源进程的 PID 与创建时间，区别于成员 sourcePid/sourceCreation（原主来源）。
    V ObserveSourceMappingLifecycle(DWORD packetSourcePid, std::uint64_t packetSourceCreation,
        const m::ApiMonitorEventPacket& packet)
    {
        const auto fields = Evidence::ReadApiMemoryLifecycleFields(packet); // 仅借严格解码的强目标字段路由。
        if (!fields || (!Evidence::IsApiMemoryFree(*fields) &&
            fields->operation != Evidence::ApiMemoryOperation::Protect &&
            fields->operation != Evidence::ApiMemoryOperation::ProtectWin32 &&
            !Evidence::IsApiMemoryUnmap(*fields))) return V::makeNull();
        Evidence::JsonArray ownerReceipts;
        for (const auto& member : current.members)
        {
            if (member.site.pid != fields->targetPid || member.site.creationFileTime != fields->targetCreationFileTime)
                continue;
            const auto receipt = group.ObserveMappingLifecycle(member.owner, packetSourcePid, packetSourceCreation,
                packet.sessionIdentity, packet); // 身份/来源/原包仍由原owner独立核验，失败只撤资格不授新范围。
            const auto count = [&](std::uint64_t& value) // 计数溢出不是历史淘汰或分析门槛。
            {
                if (value == UINT64_MAX) mappingLifecycleCounterOverflow = true;
                else ++value;
            };
            if (receipt.accepted && !receipt.duplicate) count(mappingLifecycleAccepted);
            if (receipt.qualificationRevoked && !receipt.duplicate) count(mappingLifecycleRevoked);
            if (receipt.protectionChange && receipt.accepted && !receipt.duplicate) count(mappingProtectionObservedEvents);
            if (receipt.imageWriteCoverageLost && receipt.accepted && !receipt.duplicate) count(mappingProtectionCoverageLossEvents);
            auto ownerReceipt = V::makeObject({
                {"backendInstanceId", V::makeString(member.owner.backendInstanceId)},
                {"sourcePid", V::makeUInt(packetSourcePid)},
                {"sourceCreationFileTime", V::makeString(std::to_string(packetSourceCreation))},
                {"sourceSessionIdentity", V::makeString(std::to_string(packet.sessionIdentity))},
                {"sourceTid", V::makeUInt(packet.tid)},
                {"operationId", V::makeString(std::to_string(packet.operationId))},
                {"targetPid", V::makeUInt(member.site.pid)},
                {"targetCreationFileTime", V::makeString(std::to_string(member.site.creationFileTime))},
                {"accepted", V::makeBool(receipt.accepted)}, {"duplicate", V::makeBool(receipt.duplicate)},
                {"conflict", V::makeBool(receipt.conflict)},
                {"qualificationRevoked", V::makeBool(receipt.qualificationRevoked)},
                {"protectionChange", receipt.protectionChange ? V::makeObject({
                    {"api", V::makeString(receipt.protectionWin32Api
                        ? (receipt.protectionExtendedApi ? "VirtualProtectEx" : "VirtualProtect")
                        : "NtProtectVirtualMemory")},
                    {"base", V::makeString(std::to_string(receipt.protectionBase))},
                    {"bytes", V::makeString(std::to_string(receipt.protectionBytes))},
                    {"oldProtection", V::makeUInt(receipt.oldProtection)},
                    {"newProtection", V::makeUInt(receipt.newProtection)},
                    {"returnValid", V::makeBool(receipt.protectionReturnValid)},
                    {"status", V::makeInt(receipt.protectionStatus)},
                    {"succeeded", V::makeBool(receipt.protectionReturnValid && receipt.protectionSucceeded)},
                    {"requestedProtectionAllowsWrite", V::makeBool(receipt.requestedProtectionAllowsWrite)},
                    {"imageWriteWatchOverlap", V::makeBool(receipt.imageWriteWatchOverlap)},
                    {"pagesOverlapped", V::makeString(std::to_string(receipt.protectionPagesOverlapped))},
                    {"pagesVerified", V::makeString(std::to_string(receipt.protectionPagesVerified))},
                    {"pagesUnverified", V::makeString(std::to_string(receipt.protectionPagesUnverified))},
                    {"firstUnverifiedPage", receipt.firstUnverifiedProtectionPage
                        ? V::makeString(std::to_string(receipt.firstUnverifiedProtectionPage)) : V::makeNull()},
                    {"firstUnverifiedExpectedProtection", receipt.firstUnverifiedProtectionPage
                        ? V::makeUInt(receipt.firstUnverifiedExpectedProtection) : V::makeNull()},
                    {"firstUnverifiedActualProtection", receipt.firstUnverifiedProtectionPage &&
                        receipt.firstUnverifiedActualProtectionKnown ? V::makeUInt(receipt.firstUnverifiedActualProtection) : V::makeNull()},
                {"coverageLost", V::makeBool(receipt.imageWriteCoverageLost)},
                {"verificationError", V::makeUInt(receipt.protectionVerificationError)}}) : V::makeNull()},
                {"error", V::makeUInt(receipt.win32Error)}}); // 原包和失效历史归owner保留，这里只公开实际回执。
            ownerReceipts.push_back(ownerReceipt);
        }
        if (ownerReceipts.empty()) return V::makeNull();
        auto receipt = V::makeObject({
            {"kind", V::makeString("mapping-lifecycle-owner-receipt-v1")},
            {"sourcePid", V::makeUInt(packetSourcePid)},
            {"sourceCreationFileTime", V::makeString(std::to_string(packetSourceCreation))},
            {"sourceSessionIdentity", V::makeString(std::to_string(packet.sessionIdentity))},
            {"sourceTid", V::makeUInt(packet.tid)},
            {"operationId", V::makeString(std::to_string(packet.operationId))},
            {"targetPid", V::makeUInt(fields->targetPid)},
            {"targetCreationFileTime", V::makeString(std::to_string(fields->targetCreationFileTime))},
            {"owners", V::makeArray(std::move(ownerReceipts))},
            {"archiveState", V::makeString("unverified-at-receipt")},
            {"archive", V::makeNull()}});
        mappingLifecycleLast = receipt; // 到严格检查点提交后才可附加真实raw坐标。
        return receipt;
    }
    V ThreadApiArchiveDocument(const Transfer& transfer) const
    {
        if (!transfer.threadApiArchive) return V::makeNull();
        const auto& ref = *transfer.threadApiArchive; // 只有BindArchivedThreadPacket接受的原writer回执。
        return V::makeObject({
            {"projectId", V::makeString(ref.projectId)}, {"sampleId", V::makeString(ref.sampleId)},
            {"sourceId", V::makeString(ref.sourceId)}, {"sourceEpoch", V::makeString(ref.sourceEpoch)},
            {"sourceGroup", V::makeString(ref.sourceGroup)},
            {"sourceSequence", V::makeString(std::to_string(*ref.sourceSequence))},
            {"segmentOrdinal", V::makeString(std::to_string(ref.raw->segmentOrdinal))},
            {"recordSequence", V::makeString(std::to_string(ref.raw->sequence))}});
    }
    void RevokeThreadApiAssociation(Transfer& transfer)
    {
        transfer.threadApiObserved = true;
        transfer.threadApiConflict = true;
        transfer.threadApiStrong = transfer.threadApiExecutionEligible = false;
        transfer.threadApiTid = 0;
        transfer.threadApiCreation = 0;
        transfer.threadExecutionEvidence = V::makeNull();
        transfer.pendingThreadEntries.clear(); // 原API及native原档仍保留；只撤本事务的关联资格。
        if (transfer.request.kind == static_cast<DWORD>(m::TransferHandoffKind::ThreadCreate))
            transfer.entryObservation = V::makeNull();
        if (const auto* prior = transfer.threadApiEvidence.asObject()) {
            auto fields = *prior;
            bool marked = false;
            for (auto& [key, value] : fields) {
                if (key == "strongThreadIdentity" || key == "executionAssociationEligible") value = V::makeBool(false);
                if (key == "conflictingOriginalPackets") { value = V::makeBool(true); marked = true; }
            }
            if (!marked) fields.emplace_back("conflictingOriginalPackets", V::makeBool(true));
            transfer.threadApiEvidence = V::makeObject(std::move(fields));
        }
    }
    void RevokeWindowHook(Transfer& transfer, const char* reason)
    {
        if (!transfer.windowHook || transfer.windowHookRevoked) return;
        transfer.windowHookRevoked = true;
        transfer.windowHookRetirement = reason;
        if (transfer.initialImageOwnerIdentity && !current.collectionId.empty()) {
            current = group.QueryCachedWithoutCondition();
            const auto* member = DebugMember(*transfer.initialImageOwnerIdentity);
            if (member) {
                const auto held = n::NativeExecutionFromOwnedStop(member->control);
                if (held) {
                    UpdateWindowHookBinding(transfer, *member); // 只核既有LOAD_DLL，不附加或重授资格。
                    if (WindowHookEntryMatches(transfer, member->owner, *held)) transfer.windowHookRetainedEvent = held->event;
                }
            }
        }
        // Historical entry/return references remain immutable. Future qualification is closed.
        if (!transfer.windowHookWaitingAccepted && transfer.stage != Admission::Done)
            Finish(transfer, ERROR_OPERATION_ABORTED, reason);
    }
    bool WindowHookPacketKnown(DWORD pid, std::uint64_t creation, const m::ApiMonitorEventPacket& packet) const
    {
        const auto fields = Evidence::ReadApiWindowHookFields(packet);
        if (!fields || fields->actorCreationFileTime != creation) return false;
        return std::any_of(transfers.begin(), transfers.end(), [&](const auto& transfer) {
            return transfer.windowHook && transfer.source == pid && transfer.request.sourceCreation == creation &&
                transfer.request.operationId == fields->registrationOperationId &&
                (!transfer.sourceSession || transfer.sourceSession == packet.sessionIdentity);
        });
    }
    void RecordWindowHookPacket(DWORD pid, std::uint64_t creation, const m::ApiMonitorEventPacket& packet,
        const Detection::EvidenceRef* committed)
    {
        const auto fields = Evidence::ReadApiWindowHookFields(packet);
        if (!fields || fields->actorCreationFileTime != creation) return;
        const bool remove = Evidence::ApiMonitorPacketText(packet.apiName) == L"UnhookWindowsHookEx";
        for (auto& transfer : transfers) {
            const auto& r = transfer.request;
            if (!transfer.windowHook || transfer.source != pid || r.sourceCreation != creation ||
                r.operationId != fields->registrationOperationId) continue;
            const auto& module = *transfer.windowHook;
            const bool identity = packet.pid == pid && packet.sessionIdentity &&
                (!transfer.sourceSession || packet.sessionIdentity == transfer.sourceSession) &&
                fields->targetPid == r.targetPid && fields->targetCreationFileTime == r.targetCreation &&
                fields->targetTid == r.targetTid && fields->targetThreadCreationFileTime == r.targetThreadCreation &&
                fields->hookId == module.hookId && fields->sourceModule == module.sourceModule &&
                fields->sourceProcedure == module.sourceProcedure && fields->rva == module.rva &&
                std::memcmp(fields->imageSha256.data(), module.sha256, 65) == 0;
            if (remove) {
                // A failed unhook does not retire the registration. Another caller thread is allowed.
                const auto registered = transfer.threadApiPacket ? Evidence::ReadApiWindowHookFields(*transfer.threadApiPacket) :
                    std::optional<Evidence::ApiWindowHookFieldsV1>{};
                if (!identity || (registered && registered->hookHandle != fields->hookHandle)) {
                    RevokeThreadApiAssociation(transfer); RevokeWindowHook(transfer, "window-hook-unhook-conflict"); continue;
                }
                if (packet.hookAddress && !packet.resultCode) {
                    if (transfer.windowHookUnhook && std::memcmp(&*transfer.windowHookUnhook, &packet, sizeof(packet))) {
                        RevokeThreadApiAssociation(transfer); RevokeWindowHook(transfer, "window-hook-unhook-conflict"); continue;
                    }
                    transfer.windowHookUnhook = packet;
                    if (committed && !transfer.windowHookUnhookArchive) transfer.windowHookUnhookArchive = *committed;
                    RevokeWindowHook(transfer, "window-hook-unhook-succeeded-callback-completion-unknown");
                }
                continue;
            }
            if (!identity || packet.tid != r.sourceTid || packet.operationId != r.operationId ||
                (transfer.threadApiPacket && std::memcmp(&*transfer.threadApiPacket, &packet, sizeof(packet)))) {
                RevokeThreadApiAssociation(transfer); RevokeWindowHook(transfer, "window-hook-return-conflict"); continue;
            }
            if (transfer.threadApiConflict) continue;
            transfer.threadApiPacket = packet;
            if (committed && !transfer.threadApiArchive) transfer.threadApiArchive = *committed;
            transfer.threadApiObserved = transfer.threadApiOutcomeKnown = true;
            transfer.threadApiSucceeded = packet.hookAddress && !packet.resultCode;
            transfer.threadApiCallFailed = !transfer.threadApiSucceeded;
            transfer.threadApiStrong = (fields->flags & Evidence::kWindowHookIdentity) == Evidence::kWindowHookIdentity;
            transfer.threadApiExecutionEligible = transfer.threadApiSucceeded && transfer.threadApiStrong &&
                (fields->flags & Evidence::kWindowHookExecution) == Evidence::kWindowHookExecution && transfer.windowHookWaitingAccepted;
            transfer.threadApiTid = r.targetTid; transfer.threadApiCreation = r.targetThreadCreation;
            transfer.threadApiEnterQpc = fields->enterQpc; transfer.threadApiReturnQpc = fields->returnQpc;
            transfer.threadApiEvidence = V::makeObject({
                {"operationId", V::makeString(std::to_string(r.operationId))},
                {"sourceSession", V::makeString(std::to_string(packet.sessionIdentity))},
                {"callOutcomeKnown", V::makeBool(true)}, {"callSucceeded", V::makeBool(transfer.threadApiSucceeded)},
                {"callFailed", V::makeBool(transfer.threadApiCallFailed)},
                {"strongThreadIdentity", V::makeBool(transfer.threadApiStrong)},
                {"executionAssociationEligible", V::makeBool(transfer.threadApiExecutionEligible)},
                {"sourceDocument", Evidence::ApiWindowHookSourceDocument(*fields)}});
            if (!transfer.threadApiExecutionEligible) RevokeWindowHook(transfer,
                transfer.threadApiCallFailed ? "window-hook-registration-failed" : "window-hook-return-unqualified");
            else AssociateArchivedThreadEntry(transfer);
        }
    }
    // The existing owner resolves and hashes its original LOAD_DLL, never the source lpfn VA.
    void AdvanceWindowHook(Transfer& transfer)
    {
        if (transfer.windowHookObservationComplete) return;
        if (!transfer.windowHook || transfer.windowHookRevoked) return;
        const auto& r = transfer.request;
        const auto fail = [&](DWORD error, const char* reason) {
            if (transfer.stage != Admission::Done) Finish(transfer, error, reason);
            RevokeWindowHook(transfer, reason);
        };
        if (closing || cancel.load() || !SourceAuthenticated(transfer.source, r.sourceCreation) ||
            !SourceReady(transfer.source, r.sourceCreation) || SourceSession(transfer.source, r.sourceCreation) != transfer.sourceSession ||
            !TrackingAllowed(r.targetPid, r.targetCreation) || !TrackingAllowed(transfer.source, r.sourceCreation) ||
            (explicitTargets && !explicitTargets->AllowsAutomaticSource(transfer.source, r.sourceCreation,
                r.sourceTid, r.sourceThreadCreation, r.requestedUtc)) ||
            !captureScope->ThreadTrackingAllowed(r.targetPid, r.targetCreation, r.targetTid, r.targetThreadCreation) ||
            (threadControl && !threadControl->TrackingAllowed(r.targetPid, r.targetCreation, r.targetTid, r.targetThreadCreation))) {
            fail(ERROR_OPERATION_ABORTED, "window-hook-source-or-target-retired"); return;
        }
        Handle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, r.targetTid));
        if (!thread || GetProcessIdOfThread(thread.get()) != r.targetPid ||
            m::transferThreadCreation(thread.get()) != r.targetThreadCreation || WaitForSingleObject(thread.get(), 0) != WAIT_TIMEOUT ||
            WaitForSingleObject(transfer.target.get(), 0) != WAIT_TIMEOUT) {
            fail(ERROR_PROCESS_ABORTED, "window-hook-target-exited"); return;
        }
        current = group.QueryCachedWithoutCondition();
        const auto* member = Member(r);
        if (member && !transfer.initialImageOwnerIdentity && transfer.windowHook) {
            if (intent.paused || TargetPaused(r.targetPid, r.targetCreation) || retainedOwners.contains(member->owner.backendInstanceId)) return;
            if (explicitExecutionOwners.contains(member->owner.backendInstanceId)) {
                fail(ERROR_BUSY, "window-hook-user-execution-site-conflict"); return;
            }
            if (!member->attachAccepted || !member->control.attached) return;
            if (member->control.clean || member->control.firstRecoveryFailure || member->control.retirement) {
                fail(ERROR_INVALID_STATE, "window-hook-existing-owner-retired"); return;
            }
            const n::NativeObservationImageSiteRequest site{transfer.windowHookSiteId,
                transfer.initialImageSite->modulePath, transfer.windowHook->rva, r.targetTid, r.targetThreadCreation,
                std::string(transfer.windowHook->sha256)};
            const auto result = group.BindObservationImageSite(member->owner, site);
            if (result.win32Error == ERROR_IO_PENDING) return;
            if (result.win32Error) { fail(result.win32Error, "window-hook-existing-site-conflict"); return; }
            transfer.windowHookReusedObservation = true;
            transfer.windowHookSharedPages = result.observationImageSite.has_value() ||
                std::any_of(result.observationImageSites.begin(), result.observationImageSites.end(), [&](const auto& binding) {
                    return binding.requestId == transfer.windowHookSiteId; });
            transfer.admittedOwner = member->owner.backendInstanceId;
            transfer.initialImageOwnerIdentity = member->owner;
            current = group.QueryCachedWithoutCondition();
            member = Member(r);
            if (!member) { fail(ERROR_INVALID_STATE, "window-hook-existing-owner-unavailable"); return; }
        }
        if (!member) {
            if (!transfer.admittedOwner.empty() || !transfer.initialImageSite) {
                fail(ERROR_INVALID_STATE, "window-hook-owner-unavailable"); return;
            }
            if (TargetPaused(r.targetPid, r.targetCreation)) return;
            n::ExecutionGroupSite observation;
            observation.pid = r.targetPid; observation.creationFileTime = r.targetCreation;
            observation.observationOnly = true; observation.retainDebugThreadEntries = true;
            observation.holdBreakpointExceptions = holdBreakpointExceptions;
            if (current.collectionId.empty()) current = group.Start({observation}, true,
                n::NativeTargetDisposition::ResumeAndDetach, sample, false, true);
            else current = group.AppendMembers({observation}, true, current.collectionId);
            member = Member(r);
            if (!current.operation || !current.operation->admitted || !member) {
                fail(current.operation && current.operation->win32Error ? current.operation->win32Error : ERROR_INVALID_STATE,
                    "window-hook-owner-attach-rejected"); return;
            }
            return; // 原观察附加先完整消费，下一轮在同owner内安装独立精确入口。
        }
        if (!transfer.initialImageOwnerIdentity || member->owner != *transfer.initialImageOwnerIdentity ||
            member->control.clean || member->control.retirement || member->control.firstRecoveryFailure || member->control.win32Error) {
            fail(member->control.win32Error ? member->control.win32Error : ERROR_INVALID_STATE, "window-hook-owner-retired"); return;
        }
        UpdateWindowHookBinding(transfer, *member);
    }
    // 只消费原owner已有的模块/映射事实；撤权后仅用于保存当时Held的入口。
    void UpdateWindowHookBinding(Transfer& transfer, const n::ExecutionGroupMember& original)
    {
        if (transfer.windowHookObservationComplete) return;
        const auto* member = &original;
        const auto& r = transfer.request;
        const auto fail = [&](DWORD error, const char* reason) {
            if (transfer.stage != Admission::Done) Finish(transfer, error, reason);
            RevokeWindowHook(transfer, reason);
        };
        auto binding = transfer.windowHookSharedPages ? member->control.observationImageSite : member->control.breakpoint;
        // candidateSite：owner 已登记的共享页观察站点，按 windowHookSiteId 挑出本 Hook 的那一项。
        if (transfer.windowHookSharedPages) for (const auto& candidateSite : member->control.observationImageSites)
            if (candidateSite.requestId == transfer.windowHookSiteId) { binding = candidateSite; break; }
        if (transfer.windowHookSharedPages && !binding && transfer.initialImageOwnerIdentity) {
            fail(ERROR_INVALID_STATE, "window-hook-owned-entry-retired"); return;
        }
        if (binding) transfer.windowHookHardwareEntry = binding->independentImageEntry;
        if (binding && binding->win32Error) { fail(binding->win32Error, binding->stage); return; }
        if (!member->control.attached || !binding ||
            (binding->state == n::NativeBreakpointState::Installing && !binding->waitingForModule)) {
            if (!transfer.windowHookWaitingAccepted && GetTickCount64() - transfer.started >= 12000)
                fail(ERROR_TIMEOUT, "window-hook-owner-wait-timeout");
            return;
        }
        if (binding->monitoredTid != r.targetTid || binding->monitoredThreadCreation != r.targetThreadCreation || binding->monitoredThreadExited) {
            fail(ERROR_INVALID_STATE, "window-hook-thread-binding-changed"); return;
        }
        if (binding->waitingForModule && !binding->address) {
            if (!transfer.windowHookRevoked && !transfer.windowHookWaitingAccepted) {
                transfer.windowHookWaitingAccepted = true; transfer.stage = Admission::Done;
                transfer.error = ERROR_SUCCESS;
            }
            return; // No address, slots, execution evidence, or target Agent Ready is implied.
        }
        if (!binding->imageSha256 || *binding->imageSha256 != transfer.windowHook->sha256 || !binding->moduleBase ||
            binding->address < binding->moduleBase || binding->address - binding->moduleBase != transfer.windowHook->rva ||
            binding->memoryType != MEM_IMAGE || binding->rangeBytes || binding->writeWatchBytes || binding->imageWritePages ||
            binding->explicitPrivateAddress || (binding->explicitImageAddress && !binding->independentImageEntry) || binding->executePointerExport || !binding->enrolledThreads) {
            fail(ERROR_INVALID_DATA, "window-hook-loaded-binding-unqualified"); return;
        }
        std::optional<n::NativeImageLoadRecord> load;
        // The active owner's control snapshot carries its original event stream.
        // ReadImageLoadSources only caches retired owners for final archival.
        const auto& source = member->control.imageLoads;
        if (source && source->Identity().owner == member->owner && source->JournalComplete())
            load = source->ObservedLoadAt(binding->moduleBase);
        if (!load || load->state != n::NativeImageLoadRecordState::EligibleInObservedStream ||
            load->load.kind != n::NativeImageLoadKind::ModuleLoad || load->load.debugEventCode != LOAD_DLL_DEBUG_EVENT ||
            load->load.file != n::NativeImageLoadFile::PresentInOriginalEvent || !load->load.source.event.serial) {
            fail(ERROR_INVALID_DATA, "window-hook-original-load-missing"); return;
        }
        if (transfer.windowHookAddress && (transfer.windowHookAddress != binding->address ||
            transfer.windowHookLoadEvent != load->load.source.event.serial || transfer.initialImageBindingId != binding->requestId)) {
            fail(ERROR_INVALID_STATE, "window-hook-original-load-changed"); return;
        }
        transfer.windowHookHardwareEntry = binding->independentImageEntry;
        transfer.windowHookAddress = binding->address; transfer.windowHookLoadEvent = load->load.source.event.serial;
        transfer.initialImageBindingId = binding->requestId;
        // Reuse the original mapping ledger for the resolved target address. The wire address stays zero.
        if (!transfer.mappingGeneration) transfer.mappingGeneration = binding->mappingGeneration;
        const auto checked = group.CheckMapping({member->owner, member->control}, {binding->address, 1}, transfer.mappingGeneration);
        if (checked.win32Error || !checked.decision.executionAuthorized) {
            if (transfer.windowHookMappingFailure.isNull()) {
                const auto& decision = checked.decision;
                transfer.windowHookMappingFailure = V::makeObject({
                    {"backendInstanceId", V::makeString(member->owner.backendInstanceId)},
                    {"requestId", V::makeString(transfer.windowHookSiteId)},
                    {"address", V::makeString(std::to_string(binding->address))}, {"bytes", V::makeUInt(1)},
                    {"requestedGeneration", V::makeString(std::to_string(transfer.mappingGeneration))},
                    {"decisionGeneration", V::makeString(std::to_string(decision.generation))},
                    {"qualification", V::makeUInt(static_cast<unsigned>(decision.qualification))},
                    {"reason", V::makeUInt(static_cast<unsigned>(decision.reason))},
                    {"scope", V::makeUInt(static_cast<unsigned>(decision.scope))},
                    {"executionAuthorized", V::makeBool(decision.executionAuthorized)},
                    {"acknowledgementEligible", V::makeBool(decision.acknowledgementEligible)},
                    {"contentCacheEligible", V::makeBool(decision.contentCacheEligible)},
                    {"protectionRecoveryUnresolved", V::makeBool(decision.protectionRecoveryUnresolved)},
                    {"win32Error", V::makeUInt(checked.win32Error)},
                    {"event", member->control.pending ? V::makeString(std::to_string(member->control.pending->event.serial)) : V::makeNull()},
                    {"stateRevision", member->control.group ? V::makeString(std::to_string(member->control.group->stateRevision)) : V::makeNull()}});
            }
            fail(checked.win32Error ? checked.win32Error : ERROR_INVALID_STATE, "window-hook-mapping-unqualified"); return;
        }
        transfer.windowHookBinding = V::makeObject({
            {"sampleId", V::makeString(member->owner.sampleId)}, {"sessionId", V::makeString(member->owner.sessionId)},
            {"epoch", V::makeString(member->owner.epoch)}, {"backendInstanceId", V::makeString(member->owner.backendInstanceId)},
            {"loadEventSerial", V::makeString(std::to_string(transfer.windowHookLoadEvent))},
            {"moduleBase", V::makeString(std::to_string(binding->moduleBase))},
            {"instructionAddress", V::makeString(std::to_string(binding->address))},
            {"rva", V::makeUInt(transfer.windowHook->rva)}, {"imageSha256", V::makeString(*binding->imageSha256)},
            {"bindingRequestId", V::makeString(binding->requestId)},
            {"mappingGeneration", V::makeString(std::to_string(transfer.mappingGeneration))}});
        if (!transfer.windowHookRevoked && !transfer.windowHookWaitingAccepted) {
            transfer.windowHookWaitingAccepted = true; transfer.stage = Admission::Done; transfer.error = ERROR_SUCCESS;
        }
    }
    bool WindowHookEntryMatches(const Transfer& transfer, const n::OwnerIdentity& owner,
        const n::NativeExecutionEvidence& execution) const
    {
        if (!(transfer.windowHook && transfer.windowHookWaitingAccepted && transfer.windowHookAddress &&
            transfer.initialImageOwnerIdentity && owner == *transfer.initialImageOwnerIdentity &&
            owner.backendInstanceId == transfer.admittedOwner &&
            execution.pid == transfer.request.targetPid && execution.processCreationFileTime == transfer.request.targetCreation &&
            execution.thread.tid == transfer.request.targetTid && execution.thread.creationTime == transfer.request.targetThreadCreation &&
            execution.kind == n::NativeExecutionKind::EnterAttempt && execution.instructionAddress == transfer.windowHookAddress &&
            execution.event.serial > transfer.windowHookLoadEvent && execution.binding && execution.mappingGeneration &&
            *execution.mappingGeneration == transfer.mappingGeneration)) return false;
        if (transfer.windowHookSharedPages) {
            const auto* entry = n::NativeExecutionRangeFor(*execution.binding, execution.instructionAddress,
                execution.thread.tid, execution.thread.creationTime);
            return entry && entry->siteRequestId == transfer.windowHookSiteId &&
                entry->imageSha256 == transfer.windowHook->sha256 && entry->imageLoadEventSerial == transfer.windowHookLoadEvent &&
                entry->mappingGeneration == transfer.mappingGeneration;
        }
        return execution.binding->requestId == transfer.initialImageBindingId && execution.binding->imageSha256 &&
            *execution.binding->imageSha256 == transfer.windowHook->sha256;
    }
    bool WindowHookArchiveMatches(const Transfer& transfer, const n::ExecutionGroupMember& member,
        const n::NativeExecutionEvidence& execution) const
    {
        return WindowHookEntryMatches(transfer, member.owner, execution) && (!transfer.windowHookRevoked ||
            (transfer.windowHookRetainedEvent && *transfer.windowHookRetainedEvent == execution.event));
    }
    bool WindowHookTracks(const Transfer& transfer, const n::ExecutionGroupMember& member,
        const n::NativeExecutionEvidence& execution) const
    {
        return !transfer.windowHookRevoked && !transfer.threadApiCallFailed && !transfer.threadApiConflict &&
            WindowHookEntryMatches(transfer, member.owner, execution);
    }
    void RetireWindowHooks()
    {
        for (auto& transfer : transfers) {
            if (!transfer.windowHook || !transfer.windowHookRevoked || transfer.windowHookCleanupComplete) continue;
            if (transfer.windowHookObservationComplete) {
                transfer.windowHookCleanupComplete = true; transfer.windowHookFile = {};
                continue; // actual revoked already came from its original source path; no fabricated Unhook receipt.
            }
            if (!transfer.initialImageOwnerIdentity) {
                // 准入仍Pending或真实BUSY时从未取得站点。Finish保存的目标owner仅是失败来源，
                // 不是Hook清退所有权，不能据此Close同实例ProcessObserve的原观察者。
                transfer.windowHookCleanupComplete = true; transfer.windowHookFile = {};
                continue;
            }
            const auto* member = Member(transfer.request);
            if (!member || member->owner.backendInstanceId != transfer.admittedOwner) {
                if (transfer.admittedOwner.empty()) { transfer.windowHookCleanupComplete = true; transfer.windowHookFile = {}; }
                continue;
            }
            if (!closing && !cancel.load() && transfer.windowHookReusedObservation) {
                const auto held = n::NativeExecutionFromOwnedStop(member->control);
                if (held && held->binding && held->binding->independentImageEntry &&
                    WindowHookEntryMatches(transfer, member->owner, *held)) {
                    RetireSavedWindowHookEntry(transfer, member->owner);
                    continue; // 原事件归此精确释放账；失败/用户保留不能再落旧分支重试或接管为Close。
                }
            }
            if (transfer.windowHookQualificationRevoked) {
                transfer.windowHookProtectionRetained = std::find(member->control.observationImageProtectionPending.begin(),
                    member->control.observationImageProtectionPending.end(), transfer.windowHookSiteId) !=
                    member->control.observationImageProtectionPending.end();
                if (!transfer.windowHookProtectionRetained) transfer.windowHookCleanupComplete = true;
                continue;
            }
            if (!member->control.clean) {
                // Archive an owned entry before Close restores/continues it; a failed write retains that event.
                const auto held = n::NativeExecutionFromOwnedStop(member->control);
                const auto savedEvent = observed.find(member->owner.backendInstanceId); // 该owner已归档的事件坐标。
                if (held && (savedEvent == observed.end() || savedEvent->second != held->event)) continue;
                const auto owner = member->owner;
                if (transfer.windowHookReusedObservation && !closing && !cancel.load()) {
                    if (held && WindowHookEntryMatches(transfer, member->owner, *held) &&
                        !TargetPaused(member->site.pid, member->site.creationFileTime) && !intent.paused &&
                        !retainedOwners.contains(owner.backendInstanceId) && !explicitExecutionOwners.contains(owner.backendInstanceId) &&
                        n::OwnedExecutionGroup::CanContinueMember(*member) &&
                        (!threadControl || !threadControl->RetainsStop(held->pid, held->processCreationFileTime,
                            held->thread.tid, held->thread.creationTime, held->event))) {
                        const n::ExecutionGroupSessionEntry displayed{owner, member->control};
                        current = ContinueSavedEntries(std::span(&displayed, 1), false);
                    }
                    const auto restored = group.RetireObservationImageSite(owner, transfer.windowHookSiteId);
                    current = group.QueryCachedWithoutCondition();
                    ObserveWindowHookReleases();
                    const auto* readback = DebugMember(owner);
                    const bool sharedEntryRemoved = transfer.windowHookSharedPages && readback &&
                        (!readback->control.observationImageSite || readback->control.observationImageSite->requestId != transfer.windowHookSiteId) &&
                        std::none_of(readback->control.observationImageSites.begin(), readback->control.observationImageSites.end(),
                            [&](const auto& binding) { return binding.requestId == transfer.windowHookSiteId; }) &&
                        (transfer.windowHookHardwareEntry || (readback->control.breakpoint &&
                            std::none_of(readback->control.breakpoint->executionRanges.begin(), readback->control.breakpoint->executionRanges.end(),
                                [&](const auto& range) { return range.siteRequestId == transfer.windowHookSiteId; })));
                    const bool observationRestored = readback && ((!readback->control.attached && readback->control.clean) || sharedEntryRemoved ||
                        (readback->control.attached && !readback->control.firstRecoveryFailure && readback->control.breakpoint &&
                            readback->control.breakpoint->observationOnly && !readback->control.breakpoint->enrolledThreads));
                    if (!restored.win32Error && std::string_view(restored.stage) == "observation-image-site-restored" && observationRestored) {
                        transfer.windowHookQualificationRevoked = true;
                        transfer.windowHookProtectionRetained = readback && std::find(readback->control.observationImageProtectionPending.begin(),
                            readback->control.observationImageProtectionPending.end(), transfer.windowHookSiteId) !=
                            readback->control.observationImageProtectionPending.end();
                        transfer.windowHookCleanupComplete = !transfer.windowHookProtectionRetained; transfer.windowHookFile = {};
                    } else if (restored.win32Error != ERROR_IO_PENDING) lastError = restored.win32Error;
                    continue;
                }
                CloseSavedMember(owner);
                member = Member(transfer.request);
            }
            if (member && member->control.clean && !member->control.attached) {
                transfer.windowHookCleanupComplete = true; transfer.windowHookFile = {};
            }
        }
    }
    bool UnsavedWindowHookEntry(const n::ExecutionGroupMember& member) const
    {
        if (closing && ExecutionArchiveFatal()) return false; // 仅正常Close归还原事件；不伪造执行归档或业务Continue。
        if (pendingExecutionAppend && pendingExecutionAppend->imageWrite &&
            pendingExecutionAppend->member.owner == member.owner) return true;
        if (const auto write = n::NativeImageWriteFromOwnedStop(member.control)) {
            const auto savedWrite = imageWrites.find(member.owner.backendInstanceId); // 该owner的写停点归档进度。
            if (savedWrite == imageWrites.end() || savedWrite->second.savedEvent != write->event) return true;
        }
        if (pendingExecutionAppend && pendingExecutionAppend->windowHook &&
            pendingExecutionAppend->member.owner == member.owner) return true;
        if (std::none_of(transfers.begin(), transfers.end(), [&](const auto& transfer) {
            return transfer.windowHook && transfer.initialImageOwnerIdentity &&
                *transfer.initialImageOwnerIdentity == member.owner;
        })) return false;
        const auto held = n::NativeExecutionFromOwnedStop(member.control);
        if (!held) return false;
        const auto savedEvent = observed.find(member.owner.backendInstanceId); // 该owner已归档的事件坐标。
        return savedEvent == observed.end() || savedEvent->second != held->event;
    }
    WindowHookEntryRelease* WindowHookReleaseFor(const n::ExecutionGroupSessionEntry& displayed)
    {
        if (!displayed.control.pending) return nullptr;
        const auto found = windowHookEntryReleases.find({displayed.owner.backendInstanceId,
            displayed.control.pending->event.serial});
        if (found == windowHookEntryReleases.end() || found->second.owner != displayed.owner ||
            found->second.execution.event != displayed.control.pending->event) return nullptr;
        return &found->second;
    }
    bool WindowHookReleaseSnapshotMatches(const WindowHookEntryRelease& entry, const n::NativeControlResult& state) const
    {
        const auto& owner = entry.owner;
        const auto& execution = entry.execution;
        if (execution.event.backendInstanceId != owner.backendInstanceId || !state.group ||
            state.pid != execution.pid || state.processCreationTime != execution.processCreationFileTime ||
            state.processInstanceId != execution.thread.identity.processInstanceId ||
            state.group->sampleId != owner.sampleId || state.group->sessionId != owner.sessionId ||
            state.group->epoch != owner.epoch || state.group->groupId != execution.groupId ||
            state.group->stateRevision < execution.stateRevision) return false;
        // QueryRelease routes the frozen group through the original owner. A newer pending event
        // in that owner is deliberately not used to identify this historical release.
        return std::any_of(state.group->members.begin(), state.group->members.end(), [&](const auto& member) {
            return member.threadId == execution.thread.identity.threadId && member.stopId == execution.stopId;
        });
    }
    void ConsumeWindowHookRelease(WindowHookEntryRelease& entry, const n::NativeControlResult& state,
        bool original, bool queried)
    {
        if (!WindowHookReleaseSnapshotMatches(entry, state)) {
            entry.queryError = state.win32Error ? state.win32Error : ERROR_INVALID_DATA;
            return;
        }
        // An exited process can retire the frozen event before any release is issued.
        if (queried && state.group->nativeEventState == n::EventState::RetiredOnExit) {
            entry.eventRetiredOnExit = true; entry.eventResolved = true;
            entry.queryError = 0;
        }
        if (!state.releaseRequestId || !state.release || state.releaseRequestId->empty()) {
            if (original && !entry.eventResolved) entry.queryError = state.win32Error ? state.win32Error : ERROR_NOT_FOUND;
            if (entry.eventResolved && entry.readbackPinned &&
                group.AcknowledgeReleaseReadback(entry.owner, entry.execution.groupId)) {
                entry.readbackPinned = false; entry.readbackAcknowledged = true;
            }
            return; // Close may still be restoring the original binding, with no release accepted yet.
        }
        const auto priorCleanup = entry.cleanupAttempts.find(*state.releaseRequestId);
        const n::ReleaseRecord* prior = original ? (entry.release ? &*entry.release : nullptr) :
            priorCleanup == entry.cleanupAttempts.end() ? nullptr : &priorCleanup->second;
        if ((original && !entry.requestId.empty() && entry.requestId != *state.releaseRequestId) ||
            (original && (entry.submittedRevision == UINT64_MAX ||
                state.release->issuedRevision != entry.submittedRevision + 1)) ||
            (!original && state.release->issuedRevision <= entry.execution.stateRevision) ||
            (prior && (prior->issuedRevision != state.release->issuedRevision ||
                prior->exceptionDisposition != state.release->exceptionDisposition ||
                (prior->receipt && prior->receipt != state.release->receipt) ||
                (prior->readback && prior->readback != state.release->readback)))) {
            entry.conflict = true; entry.queryError = ERROR_INVALID_DATA; return;
        }
        if (!original) entry.cleanupAttempts.insert_or_assign(*state.releaseRequestId, *state.release);
        auto& requestId = original ? entry.requestId : entry.cleanupRequestId;
        auto& record = original ? entry.release : entry.cleanupRelease;
        requestId = *state.releaseRequestId;
        record = state.release; // 原receipt与独立readback同时保留，submitted不冒实际continued。
        entry.queryError = 0;
        if (original && queried) {
            entry.originalQueryObserved = true;
            entry.originalQueryRevision = state.group->stateRevision;
        }
        // Continue的即时回执先保留。必须向原owner精确Query该请求后，才可ACK并释放回读责任。
        // ReleaseRecord::readback专指不确定系统调用的后续判定，正常成功时允许它为空。
        if (!queried) return;
        const auto proof = record->readback ? record->readback : record->receipt;
        if (proof && proof->result == n::ReleaseResult::Continued) entry.eventResolved = true;
        if (record->eventRetiredOnExit) {
            entry.eventRetiredOnExit = true; entry.eventResolved = true;
        }
        if (entry.eventResolved && entry.readbackPinned &&
            group.AcknowledgeReleaseReadback(entry.owner, entry.execution.groupId)) {
            entry.readbackPinned = false; entry.readbackAcknowledged = true;
        }
    }
    void CompleteImageEntryObservations()
    {
        for (const auto& [key, entry] : windowHookEntryReleases) {
            (void)key;
            if (!entry.eventResolved || !entry.readbackAcknowledged || !entry.execution.binding ||
                !entry.execution.binding->independentImageEntry) continue;
            for (auto& transfer : transfers) {
                if (!WindowHookEntryMatches(transfer, entry.owner, entry.execution)) continue;
                transfer.windowHookObservationComplete = true;
                // Qualification is closed by the exact entry ACK, not by an application Unhook return.
                transfer.windowHookQualificationRevoked = true;
                transfer.windowHookProtectionRetained = false;
            }
        }
    }
    void ObserveWindowHookReleases()
    {
        for (auto& [key, entry] : windowHookEntryReleases) {
            (void)key;
            if (entry.eventResolved) {
                if (entry.readbackPinned && group.AcknowledgeReleaseReadback(entry.owner, entry.execution.groupId)) {
                    entry.readbackPinned = false; entry.readbackAcknowledged = true;
                }
                continue;
            }
            if (!entry.requestId.empty()) {
                const auto state = group.QueryRelease(entry.owner, entry.execution.groupId, entry.requestId);
                ConsumeWindowHookRelease(entry, state, true, true);
            }
            if (entry.eventResolved) continue;
            // Only the original group is queried; Close may have accepted its own recovery release.
            // Preserve the first Continue result separately instead of replacing StillPending.
            const auto state = group.QueryRelease(entry.owner, entry.execution.groupId, {});
            if (state.releaseRequestId && *state.releaseRequestId == entry.requestId) continue;
            ConsumeWindowHookRelease(entry, state, false, true); // 同组真实退出/owner自行恢复也保留，不要求用户先提交Continue。
        }
        CompleteImageEntryObservations();
    }
    bool ImageWriteCanAdvance(const n::ExecutionGroupSessionEntry& displayed) const
    {
        const auto write = n::NativeImageWriteFromOwnedStop(displayed.control);
        if (!write) return true;
        const auto savedWrite = imageWrites.find(displayed.owner.backendInstanceId); // 该owner的写停点归档进度。
        return savedWrite != imageWrites.end() && savedWrite->second.savedEvent == write->event &&
            !savedWrite->second.failure && !savedWrite->second.continueAttempted;
    }
    void RecordImageWriteRelease(const n::ExecutionGroupSessionEntry& displayed, const n::ExecutionGroupResult& result)
    {
        const auto write = n::NativeImageWriteFromOwnedStop(displayed.control);
        if (!write) return;
        auto& progress = imageWrites.at(displayed.owner.backendInstanceId);
        const n::ExecutionGroupOutcome* outcome = nullptr;
        if (result.operation) for (const auto& value : result.operation->outcomes)
            if (value.pid == write->pid && value.creationFileTime == write->processCreationFileTime) { outcome = &value; break; }
        const auto* state = outcome ? &outcome->control : nullptr;
        const bool released = result.operation && result.operation->admitted && outcome && outcome->actionAttempted &&
            state->status != n::NativeControlStatus::Rejected && state->status != n::NativeControlStatus::RecoveryRequired &&
            state->group && displayed.control.group && state->group->sampleId == displayed.owner.sampleId &&
            state->group->sessionId == displayed.owner.sessionId && state->group->epoch == displayed.owner.epoch &&
            state->group->groupId == displayed.control.group->groupId && state->releaseRequestId &&
            !state->releaseRequestId->empty() && state->release && displayed.control.group->stateRevision != UINT64_MAX &&
            state->release->issuedRevision == displayed.control.group->stateRevision + 1 && state->release->receipt &&
            state->release->receipt->result == n::ReleaseResult::Continued;
        if (!released && !progress.failure) progress.failure = "image-monitor-continue-failed";
    }
    n::ExecutionGroupResult ContinueSavedEntries(std::span<const n::ExecutionGroupSessionEntry> entries, bool all,
        n::ExceptionDisposition disposition = n::ExceptionDisposition::Default)
    {
        std::vector<n::ExecutionGroupSessionEntry> selected;
        std::vector<WindowHookEntryRelease*> releases;
        selected.reserve(entries.size()); releases.reserve(entries.size());
        for (const auto& displayed : entries) {
            if (!ImageWriteCanAdvance(displayed)) {
                lastError = ERROR_IO_PENDING;
                continue; // 所有Continue入口都必须先有原strict写记录和同一事务核验。
            }
            auto* entry = WindowHookReleaseFor(displayed);
            const auto execution = n::NativeExecutionFromOwnedStop(displayed.control);
            const bool hookEntry = execution && std::any_of(transfers.begin(), transfers.end(), [&](const auto& transfer) {
                return WindowHookEntryMatches(transfer, displayed.owner, *execution);
            });
            // 共享owner中的出生入口保留自己的原归档/ACK/Continue；只有当前精确Hook事件
            // 或其已存在的放行责任才进专用门。真实Hook缺少release仍拒绝，撤权也不抹旧责任。
            if (entry || hookEntry) {
                if (!entry || entry->submitAttempted || entry->cleanupRequested || entry->eventResolved || entry->conflict ||
                    !WindowHookReleaseSnapshotMatches(*entry, displayed.control) ||
                    (!entry->readbackPinned && !group.RetainReleaseReadback(displayed))) {
                    lastError = ERROR_IO_PENDING;
                    const auto* member = DebugMember(displayed.owner);
                    if (member) RecordContinueExclusion(*member, !entry ? "saved-release-record-missing" :
                        entry->cleanupRequested ? "cleanup-release-already-requested" : entry->conflict ? "original-release-conflict" :
                        entry->eventResolved ? "original-event-already-resolved" : entry->submitAttempted ? "original-continue-already-submitted" :
                        "original-release-snapshot-or-pin-unconfirmed");
                    continue; // 同事件只提交一次；其它自动Continue入口不能认领此Hook停点。
                }
                entry->readbackPinned = true;
                releases.push_back(entry);
            }
            selected.push_back(displayed);
        }
        if (selected.empty() || (all && selected.size() != entries.size())) {
            auto rejectedResult = current; // 以当前回读为底、标记本次Continue被保留拒绝的结果。
            rejectedResult.operation = n::ExecutionGroupOperation{n::ExecutionGroupAction::Continue, false,
                "window-hook-release-retained", ERROR_IO_PENDING, {}};
            return rejectedResult;
        }
        for (auto* entry : releases) {
            entry->submitAttempted = true;
            const auto displayed = std::find_if(selected.begin(), selected.end(), [&](const auto& value) {
                return value.owner == entry->owner;
            });
            entry->submittedRevision = displayed->control.group->stateRevision;
        }
        for (const auto& displayed : selected)
            if (n::NativeImageWriteFromOwnedStop(displayed.control))
                imageWrites.at(displayed.owner.backendInstanceId).continueAttempted = true; // 副作用前冻结，失败不后台重发。
        auto result = [&] {
            m::CaptureIntervalScope timing(workerTiming[2]);
            return group.Continue(selected, all, disposition);
        }();
        for (const auto& displayed : selected) RecordImageWriteRelease(displayed, result);
        if (result.operation) for (auto* entry : releases) {
            const auto& operation = *result.operation;
            entry->continueDispatch = V::makeObject({{"admitted", V::makeBool(operation.admitted)},
                {"stage", V::makeString(operation.stage ? operation.stage : "")}, {"win32Error", V::makeUInt(operation.win32Error)}});
        }
        if (result.operation) for (const auto& outcome : result.operation->outcomes) {
            if (!outcome.actionAttempted) continue;
            for (auto* entry : releases) {
                if (outcome.pid != entry->execution.pid || outcome.creationFileTime != entry->execution.processCreationFileTime ||
                    !WindowHookReleaseSnapshotMatches(*entry, outcome.control)) continue;
                entry->actionAttempted = true;
                ConsumeWindowHookRelease(*entry, outcome.control, true, false);
            }
        }
        return result;
    }
    void RecordContinueExclusion(const n::ExecutionGroupMember& member, const char* reason)
    {
        auto* entry = WindowHookReleaseFor({member.owner, member.control});
        if (!entry || entry->submitAttempted || !entry->firstContinueExclusion.isNull()) return;
        entry->firstContinueExclusion = V::makeObject({{"reason", V::makeString(reason)},
            {"stateRevision", member.control.group ? V::makeString(std::to_string(member.control.group->stateRevision)) : V::makeNull()},
            {"status", V::makeUInt(static_cast<unsigned>(member.control.status))},
            {"win32Error", V::makeUInt(member.control.win32Error)},
            {"groupState", member.control.group ? V::makeUInt(static_cast<unsigned>(member.control.group->state)) : V::makeNull()},
            {"nativeEventState", member.control.group && member.control.group->nativeEventState ?
                V::makeUInt(static_cast<unsigned>(*member.control.group->nativeEventState)) : V::makeNull()},
            {"recoveryRequired", V::makeBool(member.control.firstRecoveryFailure.has_value())}});
    }
    const char* SavedEntryPolicyExclusion(const n::ExecutionGroupMember& member,
        const n::NativeExecutionEvidence& execution, const Transfer* retiring = nullptr) const
    {
        if (closing) return "capture-closing";
        if (cancel.load()) return "capture-cancelled";
        if (intent.paused) return "global-pause";
        if (TargetPaused(member.site.pid, member.site.creationFileTime)) return "target-pause";
        if (retainedOwners.contains(member.owner.backendInstanceId)) return "user-retained-owner";
        if (explicitExecutionOwners.contains(member.owner.backendInstanceId)) return "user-explicit-execution-site";
        if (ImageFailureRetainsStop(member, retiring)) return "original-image-failure-retains-stop";
        if (explicitTargets && explicitTargets->RetainsPause(member)) return "explicit-target-retains-pause";
        if (!TrackingAllowed(member.site.pid, member.site.creationFileTime)) return "target-tracking-stopped";
        if (threadControl && threadControl->RetainsStop(execution.pid, execution.processCreationFileTime,
            execution.thread.tid, execution.thread.creationTime, execution.event)) return "user-retained-thread-stop";
        if (threadControl && !threadControl->TrackingAllowed(execution.pid, execution.processCreationFileTime,
            execution.thread.tid, execution.thread.creationTime)) return "thread-tracking-stopped";
        return nullptr;
    }
    bool RetireSavedWindowHookEntry(Transfer& transfer, n::OwnerIdentity owner)
    {
        const auto* member = DebugMember(owner);
        if (!member) return false;
        const auto held = n::NativeExecutionFromOwnedStop(member->control);
        if (!held || !held->binding || !held->binding->independentImageEntry ||
            !WindowHookEntryMatches(transfer, owner, *held)) return false;
        auto* entry = WindowHookReleaseFor({owner, member->control});
        const auto savedEvent = observed.find(owner.backendInstanceId); // 该owner已归档的事件坐标。
        if (!entry || entry->entry.isNull() || savedEvent == observed.end() || savedEvent->second != held->event) return false;
        if (const auto* reason = SavedEntryPolicyExclusion(*member, *held, &transfer)) {
            RecordContinueExclusion(*member, reason); return false;
        }
        if (entry->submitAttempted || entry->eventResolved) return false;
        if (entry->cleanupRequested) { RecordContinueExclusion(*member, "cleanup-release-already-requested"); return false; }
        // 新映射/执行资格已撤销，先仅归还此来源实际槽。原事件/归档和原Continue票据不消费。
        const auto retired = group.RetireObservationImageSite(owner, transfer.windowHookSiteId);
        entry->siteRetirement = V::makeObject({{"requestId", V::makeString(transfer.windowHookSiteId)},
            {"stage", V::makeString(retired.stage ? retired.stage : "")}, {"win32Error", V::makeUInt(retired.win32Error)},
            {"eventSerial", V::makeString(std::to_string(held->event.serial))}});
        if (retired.win32Error && entry->firstSiteRetirementFailure.isNull())
            entry->firstSiteRetirementFailure = entry->siteRetirement;
        current = group.QueryCachedWithoutCondition();
        member = DebugMember(owner);
        if (retired.win32Error || !member) {
            if (member) RecordContinueExclusion(*member, "original-slot-retirement-not-confirmed");
            return false;
        }
        const bool sourceGone = std::none_of(member->control.observationImageSites.begin(), member->control.observationImageSites.end(),
            [&](const auto& value) { return value.requestId == transfer.windowHookSiteId; }) &&
            (!member->control.observationImageSite || member->control.observationImageSite->requestId != transfer.windowHookSiteId);
        if (std::string_view(retired.stage ? retired.stage : "") != "observation-image-site-restored" || !sourceGone) {
            RecordContinueExclusion(*member, "original-slot-retirement-readback-unconfirmed"); return false;
        }
        transfer.windowHookQualificationRevoked = true;
        transfer.windowHookProtectionRetained = false; // 独立硬件槽；不声明同页NX或实际Unhook成功。
        const auto after = n::NativeExecutionFromOwnedStop(member->control);
        if (!after || after->event != held->event || after->groupId != held->groupId || after->stopId != held->stopId ||
            !WindowHookReleaseSnapshotMatches(*entry, member->control)) {
            RecordContinueExclusion(*member, "original-stop-changed-during-retirement"); return false;
        }
        const n::ExecutionGroupSessionEntry displayed{owner, member->control};
        // 不用第二份CanContinue预筛悄悄丢放行；原group.Continue仍核原完整授权及条件并记录真实拒绝。
        current = ContinueSavedEntries(std::span(&displayed, 1), false);
        return true;
    }
    void PrepareWindowHookClose(const n::OwnerIdentity& owner)
    {
        const auto* member = DebugMember(owner);
        for (auto& [key, entry] : windowHookEntryReleases) {
            (void)key;
            if (entry.owner != owner || entry.eventResolved) continue;
            if (!entry.readbackPinned && member && member->control.pending &&
                member->control.pending->event == entry.execution.event)
                entry.readbackPinned = group.RetainReleaseReadback({member->owner, member->control});
            entry.cleanupRequested = true;
        }
    }
    bool CloseSavedMember(const n::OwnerIdentity& owner)
    {
        const auto* member = DebugMember(owner);
        if (!member || UnsavedWindowHookEntry(*member) || ProtectionCleanupPending(*member)) return false;
        if (member->control.clean || nativeGroupCloseSubmitted || nativeMemberCloses.contains(owner.backendInstanceId)) {
            ObserveWindowHookReleases();
            return true; // 原成员或整体Close已接管；Query驱动恢复，不重复提交或把拒绝当成功。
        }
        PrepareWindowHookClose(owner);
        nativeMemberCloses.insert(owner.backendInstanceId); // 副作用前登记，不确定返回仍保责任。
        current = group.CloseMember(owner);
        ObserveWindowHookReleases();
        const bool admitted = current.operation && current.operation->action == n::ExecutionGroupAction::Close &&
            current.operation->admitted;
        if (!admitted) nativeMemberCloses.erase(owner.backendInstanceId);
        return admitted;
    }
    bool WindowHookReleasesPending() const
    {
        return std::any_of(windowHookEntryReleases.begin(), windowHookEntryReleases.end(), [](const auto& value) {
            return !value.second.eventResolved || value.second.readbackPinned;
        });
    }
    bool WindowHookReleasesIncomplete() const
    {
        return WindowHookReleasesPending() || std::any_of(windowHookEntryReleases.begin(), windowHookEntryReleases.end(), [](const auto& value) {
            const auto& entry = value.second;
            const auto failed = [](const auto& record) {
                return record && record->receipt && record->receipt->result != n::ReleaseResult::Continued;
            };
            return entry.conflict || entry.queryError || failed(entry.release) || failed(entry.cleanupRelease) ||
                std::any_of(entry.cleanupAttempts.begin(), entry.cleanupAttempts.end(), [&](const auto& attempt) {
                    return attempt.second.receipt && attempt.second.receipt->result != n::ReleaseResult::Continued;
                });
        });
    }
    V DescribeWindowHookReleases() const
    {
        const auto receiptDocument = [](const std::optional<n::ReleaseReceipt>& receipt) {
            return receipt ? V::makeObject({
                {"result", V::makeString(receipt->result == n::ReleaseResult::Continued ? "continued" :
                    receipt->result == n::ReleaseResult::StillPending ? "still-pending" : "indeterminate")},
                {"win32Error", receipt->nativeError ? V::makeUInt(*receipt->nativeError) : V::makeNull()}}) : V::makeNull();
        };
        const auto releaseDocument = [&](const std::string& requestId, const std::optional<n::ReleaseRecord>& release) {
            return V::makeObject({{"requestId", requestId.empty() ? V::makeNull() : V::makeString(requestId)},
                {"issuedRevision", release ? V::makeString(std::to_string(release->issuedRevision)) : V::makeNull()},
                {"exceptionDisposition", release ? V::makeString(n::ExceptionDispositionName(release->exceptionDisposition)) : V::makeNull()},
                {"receipt", release ? receiptDocument(release->receipt) : V::makeNull()},
                {"readback", release ? receiptDocument(release->readback) : V::makeNull()},
                {"eventRetiredOnExit", V::makeBool(release && release->eventRetiredOnExit)}});
        };
        Evidence::JsonArray rows;
        rows.reserve(windowHookEntryReleases.size());
        for (const auto& [key, entry] : windowHookEntryReleases) {
            (void)key;
            Evidence::JsonArray cleanupAttempts;
            for (const auto& [requestId, release] : entry.cleanupAttempts)
                cleanupAttempts.push_back(releaseDocument(requestId, release));
            rows.push_back(V::makeObject({
                {"sampleId", V::makeString(entry.owner.sampleId)}, {"sessionId", V::makeString(entry.owner.sessionId)},
                {"epoch", V::makeString(entry.owner.epoch)}, {"backendInstanceId", V::makeString(entry.owner.backendInstanceId)},
                {"groupId", V::makeString(entry.execution.groupId)}, {"stopId", V::makeString(entry.execution.stopId)},
                {"eventSerial", V::makeString(std::to_string(entry.execution.event.serial))},
                {"savedStateRevision", V::makeString(std::to_string(entry.execution.stateRevision))},
                {"entryEvidence", entry.entry}, {"archiveVerified", V::makeBool(!entry.entry.isNull())},
                {"firstContinueExclusion", entry.firstContinueExclusion},
                {"siteRetirement", entry.siteRetirement}, {"firstSiteRetirementFailure", entry.firstSiteRetirementFailure},
                {"continueDispatch", entry.continueDispatch},
                {"independentImageEntry", V::makeBool(entry.execution.binding && entry.execution.binding->independentImageEntry)},
                {"submitted", V::makeBool(entry.submitAttempted)},
                {"actionAttempted", V::makeBool(entry.actionAttempted)},
                {"submittedRevision", entry.submitAttempted ? V::makeString(std::to_string(entry.submittedRevision)) : V::makeNull()},
                {"originalContinue", releaseDocument(entry.requestId, entry.release)},
                {"originalQueryObserved", V::makeBool(entry.originalQueryObserved)},
                {"originalQueryRevision", entry.originalQueryObserved ?
                    V::makeString(std::to_string(entry.originalQueryRevision)) : V::makeNull()},
                {"cleanupRequested", V::makeBool(entry.cleanupRequested)},
                {"cleanupRelease", releaseDocument(entry.cleanupRequestId, entry.cleanupRelease)},
                {"cleanupAttempts", V::makeArray(std::move(cleanupAttempts))},
                {"eventResolved", V::makeBool(entry.eventResolved)}, {"eventRetiredOnExit", V::makeBool(entry.eventRetiredOnExit)},
                {"readbackPinned", V::makeBool(entry.readbackPinned)},
                {"readbackAcknowledged", V::makeBool(entry.readbackAcknowledged)},
                {"conflict", V::makeBool(entry.conflict)}, {"queryError", V::makeUInt(entry.queryError)}}));
        }
        return V::makeArray(std::move(rows));
    }
    void CloseNativeMembers()
    {
        if (current.collectionId.empty()) return;
        if (nativeGroupCloseSubmitted) {
            // Only the explicit ApiTransferHandoff::Close entry calls this helper.
            // Poll and the bounded Close loop query below; a later explicit Close
            // must re-enter the original sessions to retry their restoration debt.
            current = current.clean ? group.QueryCachedWithoutCondition() : group.Close();
            ObserveWindowHookReleases();
            return; // Reuse the original owner; never reopen or submit member Close after group takeover.
        }
        if (current.clean) { ObserveWindowHookReleases(); return; }
        if (std::none_of(current.members.begin(), current.members.end(), [&](const auto& member) {
            return UnsavedWindowHookEntry(member) || ProtectionCleanupPending(member);
        })) {
            for (const auto& member : current.members) PrepareWindowHookClose(member.owner);
            nativeGroupCloseSubmitted = true; // 先记接管；同步调用异常也不能改走成员Close重发。
            current = group.Close();
            ObserveWindowHookReleases();
            return;
        }
        std::vector<n::OwnerIdentity> owners;
        for (const auto& member : current.members)
            if (!member.control.clean && !UnsavedWindowHookEntry(member)) owners.push_back(member.owner);
        for (const auto& owner : owners) {
            CloseSavedMember(owner);
        }
        ObserveWindowHookReleases();
        // Failed original entry writes retain that owner's stop/recovery and the project writer.
    }
    void ReleaseWindowHookFiles()
    {
        for (auto& transfer : transfers) {
            if (!transfer.windowHook || transfer.windowHookCleanupComplete) continue;
            const auto* member = Member(transfer.request);
            if (transfer.admittedOwner.empty() || (member && member->owner.backendInstanceId == transfer.admittedOwner &&
                member->control.clean && !member->control.attached)) {
                transfer.windowHookFile = {};
                transfer.windowHookCleanupComplete = true;
            }
        }
    }
    // packetSourcePid/packetSourceCreation：本包来源进程的 PID 与创建时间，区别于成员 sourcePid/sourceCreation（原主来源）。
    void RecordThreadApiEvidence(DWORD packetSourcePid, std::uint64_t packetSourceCreation,
        const m::ApiMonitorEventPacket& packet, const Detection::EvidenceRef* committed = nullptr)
    {
        if (Evidence::ReadApiWindowHookFields(packet)) {
            RecordWindowHookPacket(packetSourcePid, packetSourceCreation, packet, committed); return;
        }
        if (!committed) {
            ObserveNativeProcessCreatePacket(packet, packetSourceCreation); // kind7不是线程调度，独立保留原NT创建来源。
            RecordColdResumeReturn(packetSourcePid, packetSourceCreation, packet); // CREATE释放只需原强线程成功恢复，不依赖可读IP。
        } // 终批严格回读只补历史，不重新消费创建/恢复控制来源。
        if (const auto restore = Evidence::ReadApiContextRestoreFields(packet)) {
            RecordContextRestoreEvidence(packetSourcePid, packetSourceCreation, packet, *restore);
            return;
        }
        const auto returned = ReadApiTransferThreadReturn(packet);
        if (!returned) return;
        // 四类调度准入都发生在原调用前；操作号接回同类原返回，不凭地址/时间猜测因果。
        for (auto& transfer : transfers)
        {
            if (transfer.request.kind != static_cast<DWORD>(returned->kind) ||
                transfer.source != packetSourcePid || transfer.request.sourceCreation != packetSourceCreation ||
                !packet.operationId || packet.operationId != transfer.request.operationId || transfer.threadApiConflict)
            {
                continue;
            }
            const auto expectedSession = SourceSession(packetSourcePid, packetSourceCreation); // 原capture保留的实际会话，清退不换代。
            if ((transfer.threadApiPacket && std::memcmp(&*transfer.threadApiPacket, &packet, sizeof(packet)) != 0) ||
                packet.pid != packetSourcePid || packet.tid != transfer.request.sourceTid || !packet.sessionIdentity ||
                (expectedSession && packet.sessionIdentity != expectedSession) ||
                (transfer.sourceSession && packet.sessionIdentity != transfer.sourceSession))
            {
                RevokeThreadApiAssociation(transfer);
                continue; // 相同操作号不允许不同原包正文、返回位或会话覆盖原来源。
            }
            if (!transfer.threadApiPacket) transfer.threadApiPacket = packet;
            if (committed && !transfer.threadApiArchive) transfer.threadApiArchive = *committed; // 相同全文重发保留首次真实坐标。
            transfer.threadApiEnterQpc = returned->enterQpc;
            transfer.threadApiReturnQpc = returned->returnQpc;
            const bool previouslyObserved = transfer.threadApiObserved;
            const bool previousKnown = transfer.threadApiOutcomeKnown; // 未知和明确失败不能互相覆盖。
            const bool previousFailed = transfer.threadApiCallFailed;
            const bool previousSucceeded = transfer.threadApiSucceeded;
            const bool previousStrong = transfer.threadApiStrong;
            const bool previousEligible = transfer.threadApiExecutionEligible; // 相互矛盾的恢复计数不能升级关联。
            const auto previousTid = transfer.threadApiTid;
            const auto previousCreation = transfer.threadApiCreation;
            transfer.threadApiObserved = true;
            const auto& fields = returned->fields;
            const auto outcome = returned->outcome;
            transfer.threadApiOutcomeKnown = outcome != Evidence::ApiInjectionOutcome::Unknown;
            transfer.threadApiCallFailed = outcome == Evidence::ApiInjectionOutcome::Failed;
            transfer.threadApiSucceeded = outcome == Evidence::ApiInjectionOutcome::Succeeded;
            const bool strong = ApiTransferThreadIdentityMatches(packetSourcePid, packetSourceCreation,
                transfer.request, packet, *returned);
            transfer.threadApiStrong = transfer.threadApiSucceeded && strong;
            transfer.threadApiExecutionEligible = transfer.threadApiStrong && returned->executionEligible;
            const auto tid = strong ? static_cast<std::uint32_t>(fields->targetTid) : 0;
            const auto creation = strong ? fields->targetThreadCreationFileTime : 0;
            if (previouslyObserved && (previousKnown != transfer.threadApiOutcomeKnown ||
                previousFailed != transfer.threadApiCallFailed || previousSucceeded != transfer.threadApiSucceeded ||
                previousStrong != transfer.threadApiStrong || previousEligible != transfer.threadApiExecutionEligible ||
                (previousStrong && (previousTid != tid || previousCreation != creation))))
            {
                RevokeThreadApiAssociation(transfer);
                transfer.threadApiEvidence = V::makeObject({
                    {"operationId", V::makeString(std::to_string(packet.operationId))},
                    {"observed", V::makeBool(true)}, {"callOutcomeKnown", V::makeBool(transfer.threadApiOutcomeKnown)},
                    {"callFailed", V::makeBool(transfer.threadApiCallFailed)},
                    {"callSucceeded", V::makeBool(transfer.threadApiSucceeded)},
                    {"strongThreadIdentity", V::makeBool(false)}, {"conflictingOriginalPackets", V::makeBool(true)}});
                continue;
            }
            if (!transfer.threadApiSucceeded)
            {
                if (transfer.threadApiCallFailed) transfer.pendingThreadEntries.clear();
                transfer.threadApiEvidence = V::makeObject({
                    {"operationId", V::makeString(std::to_string(packet.operationId))},
                    {"observed", V::makeBool(true)}, {"callOutcomeKnown", V::makeBool(transfer.threadApiOutcomeKnown)},
                    {"callFailed", V::makeBool(transfer.threadApiCallFailed)},
                    {"callSucceeded", V::makeBool(false)},
                    {"strongThreadIdentity", V::makeBool(false)},
                    {"resultCode", V::makeUInt(static_cast<std::uint32_t>(packet.resultCode))}});
                continue;
            }
            if (!strong)
            {
                transfer.threadApiEvidence = V::makeObject({
                    {"operationId", V::makeString(std::to_string(packet.operationId))},
                    {"observed", V::makeBool(true)}, {"callOutcomeKnown", V::makeBool(true)},
                    {"callFailed", V::makeBool(false)}, {"callSucceeded", V::makeBool(true)},
                    {"strongThreadIdentity", V::makeBool(false)}, {"targetPid", V::makeUInt(fields->targetPid)},
                    {"targetCreationFileTime", V::makeString(std::to_string(fields->targetCreationFileTime))},
                    {"startAddress", V::makeString(std::to_string(fields->address))}});
                continue;
            }
            transfer.threadApiTid = tid;
            transfer.threadApiCreation = creation;
            transfer.threadApiEvidence = V::makeObject({
                {"operationId", V::makeString(std::to_string(packet.operationId))},
                {"sourcePid", V::makeUInt(packetSourcePid)},
                {"sourceCreationFileTime", V::makeString(std::to_string(packetSourceCreation))},
                {"targetPid", V::makeUInt(fields->targetPid)},
                {"targetCreationFileTime", V::makeString(std::to_string(fields->targetCreationFileTime))},
                {"targetTid", V::makeUInt(tid)},
                {"targetThreadCreationFileTime", V::makeString(std::to_string(creation))},
                {"startAddress", V::makeString(std::to_string(fields->address))},
                {"observed", V::makeBool(true)}, {"callOutcomeKnown", V::makeBool(true)},
                {"callFailed", V::makeBool(false)}, {"callSucceeded", V::makeBool(true)},
                {"strongThreadIdentity", V::makeBool(true)},
                {"executionAssociationEligible", V::makeBool(transfer.threadApiExecutionEligible)},
                {"sourceSession", V::makeString(std::to_string(packet.sessionIdentity))}});
            if (!transfer.threadApiExecutionEligible)
            {
                transfer.pendingThreadEntries.clear(); // 原返回成功仍保留；不构造错误ABI或非最后恢复的执行关联。
                continue;
            }
            AssociateArchivedThreadEntry(transfer); // 返回包可能在入口自动继续后才到，不再要求原停点仍Held。
        }
    }
    bool ApiThreadObservationEligible(const ApiExplicitTargets::ApiThreadObservation& source)
    {
        if (!automaticTransfers || closing || cancel.load() || callbacksDetached || !explicitTargets) return false;
        const auto& packet = source.packet;
        const auto target = ReadApiTransferObservationTarget(packet, source.sourceCreation);
        const auto* sourceControl = ControlFor(packet.pid, source.sourceCreation);
        if (!target || target->targetPid == GetCurrentProcessId() ||
            SourceSession(packet.pid, source.sourceCreation) != packet.sessionIdentity ||
            (sourceControl && (!sourceControl->intent.tracking || sourceControl->cleanupPending)) ||
            !TrackingAllowed(static_cast<DWORD>(target->targetPid), target->targetCreationFileTime) ||
            !explicitTargets->AcceptPacket(packet, source.sourceCreation)) return false;
        // 来源包已经原capture认证及正式writer回读；后续只复核历史范围与当前停止意图。
        // 源线程代次不在原包中，不按当前TID查询补造；历史排除使用原包时刻。
        return captureScope && captureScope->ThreadHandoffAllowed(packet.pid, source.sourceCreation,
            packet.tid, 0, packet.timestamp100ns) &&
            captureScope->ThreadHandoffAllowed(static_cast<DWORD>(target->targetPid), target->targetCreationFileTime,
                static_cast<DWORD>(target->targetTid), target->targetThreadCreationFileTime, packet.timestamp100ns) &&
            captureScope->ThreadTrackingAllowed(static_cast<DWORD>(target->targetPid), target->targetCreationFileTime,
                static_cast<DWORD>(target->targetTid), target->targetThreadCreationFileTime) &&
            (!threadControl || threadControl->TrackingAllowed(static_cast<DWORD>(target->targetPid),
                target->targetCreationFileTime, static_cast<DWORD>(target->targetTid), target->targetThreadCreationFileTime));
    }
    bool ApiProcessObservationEligible(const ApiExplicitTargets::ApiProcessObservation& source)
    {
        if (!automaticTransfers || closing || cancel.load() || callbacksDetached || !explicitTargets || !captureScope) return false;
        const auto target = ReadApiProcessObservationTarget(source.packet, source.sourceCreation);
        if (!target || source.targetPid == GetCurrentProcessId() || source.packet.pid == GetCurrentProcessId() ||
            target->pid != source.targetPid || target->creation != source.targetCreation ||
            SourceSession(source.packet.pid, source.sourceCreation) != source.packet.sessionIdentity) return false;
        const auto* sourceControl = ControlFor(source.packet.pid, source.sourceCreation);
        if (sourceControl && (!sourceControl->intent.tracking || sourceControl->cleanupPending)) return false;
        if (!TrackingAllowed(source.targetPid, source.targetCreation) ||
            !explicitTargets->AcceptPacket(source.packet, source.sourceCreation)) return false;
        const auto time = source.packet.timestamp100ns;
        return captureScope->ThreadHandoffAllowed(source.packet.pid, source.sourceCreation,
                source.packet.tid, 0, time) &&
            captureScope->ThreadHandoffAllowed(source.targetPid, source.targetCreation, 0, 0, time) &&
            captureScope->ThreadTrackingAllowed(source.targetPid, source.targetCreation, 0, 0) &&
            (!threadControl || threadControl->TrackingAllowed(source.targetPid, source.targetCreation, 0, 0));
    }
    // packetSourcePid/packetSourceCreation：本包来源进程的 PID 与创建时间，区别于成员 sourcePid/sourceCreation（原主来源）。
    void RecordContextRestoreEvidence(DWORD packetSourcePid, std::uint64_t packetSourceCreation,
        const m::ApiMonitorEventPacket& packet, const Evidence::ApiContextRestoreFieldsV1& fields)
    {
        // requiredFlags：上下文恢复包必须同时带齐的字段位（区别于成员 control 控制意图对象）。
        constexpr auto requiredFlags = Evidence::ApiContextRestoreContextFlags | Evidence::ApiContextRestoreControlRegisters |
            Evidence::ApiContextRestoreEnterQpc;
        for (auto& transfer : transfers) {
            const auto& r = transfer.request;
            if (r.kind != static_cast<DWORD>(m::TransferHandoffKind::ContextRestore) ||
                transfer.source != packetSourcePid || r.sourceCreation != packetSourceCreation ||
                r.operationId != packet.operationId || transfer.threadApiConflict) continue;
            const std::wstring body(packet.detailText, Evidence::kApiContextRestoreTextLength);
            const bool identity = fields.currentPid == packetSourcePid && fields.currentProcessCreationFileTime == packetSourceCreation &&
                fields.currentTid == r.sourceTid && fields.currentThreadCreationFileTime == r.sourceThreadCreation &&
                r.targetPid == packetSourcePid && r.targetCreation == packetSourceCreation &&
                r.targetTid == fields.currentTid && r.targetThreadCreation == fields.currentThreadCreationFileTime;
            const bool requestMatches = identity && (fields.flags & requiredFlags) == requiredFlags &&
                fields.contextArchitecture == 64 && fields.requestedIp == r.address &&
                (!fields.requestedUtc || fields.requestedUtc == r.requestedUtc);
            if (!requestMatches || (!transfer.restoreRequestBody.empty() && transfer.restoreRequestBody != body)) {
                transfer.threadApiObserved = true;
                transfer.threadApiConflict = true;
                transfer.threadApiStrong = transfer.threadApiExecutionEligible = false;
                transfer.threadApiTid = 0;
                transfer.threadApiCreation = 0;
                transfer.threadExecutionEvidence = V::makeNull();
                transfer.pendingThreadEntries.clear();
                transfer.threadApiEvidence = V::makeObject({{"operationId", V::makeString(std::to_string(packet.operationId))},
                    {"phase", V::makeString("context-restore-request")}, {"callOutcomeKnown", V::makeBool(false)},
                    {"strongThreadIdentity", V::makeBool(false)}, {"conflictingOriginalPackets", V::makeBool(true)}});
                continue;
            }
            transfer.restoreRequestBody = body;
            transfer.threadApiObserved = transfer.threadApiStrong = transfer.threadApiExecutionEligible = true;
            transfer.threadApiOutcomeKnown = transfer.threadApiCallFailed = transfer.threadApiSucceeded = false;
            transfer.threadApiTid = static_cast<DWORD>(fields.currentTid);
            transfer.threadApiCreation = fields.currentThreadCreationFileTime;
            transfer.threadApiEvidence = V::makeObject({{"operationId", V::makeString(std::to_string(packet.operationId))},
                {"phase", V::makeString("context-restore-request")}, {"callOutcomeKnown", V::makeBool(false)},
                {"callOutcome", V::makeString("unknown")}, {"strongThreadIdentity", V::makeBool(true)},
                {"targetPid", V::makeUInt(static_cast<DWORD>(fields.currentPid))},
                {"targetCreationFileTime", V::makeString(std::to_string(fields.currentProcessCreationFileTime))},
                {"targetTid", V::makeUInt(static_cast<DWORD>(fields.currentTid))},
                {"targetThreadCreationFileTime", V::makeString(std::to_string(fields.currentThreadCreationFileTime))},
                {"requestedIp", V::makeString(std::to_string(fields.requestedIp))},
                {"requestedSp", V::makeString(std::to_string(fields.requestedSp))},
                {"requestedUtc", V::makeString(std::to_string(fields.requestedUtc))},
                {"enterQpc", V::makeString(std::to_string(fields.enterQpc))},
                {"contextArchitecture", V::makeUInt(fields.contextArchitecture)},
                {"contextFlags", V::makeString(std::to_string(fields.contextFlags))},
                {"inputContextAddress", V::makeString(std::to_string(fields.inputContextAddress))},
                {"restoreOperation", V::makeUInt(static_cast<unsigned>(fields.operation))},
                {"sourceDocument", Evidence::ApiContextRestoreSourceDocument(fields)},
                {"sourceSession", V::makeString(std::to_string(packet.sessionIdentity))}});
            AssociateArchivedThreadEntry(transfer); // 实际原生入口仍独立，始终不回填原API成功。
        }
    }
    // 输入同一请求的原API返回身份，只与此前保存的同owner/入口/强线程事实关联。
    // 不查询活线程，也不将调用成功、相同地址或其它线程的入口当作本线程执行证据。
    void AssociateArchivedThreadEntry(Transfer& transfer)
    {
        const bool entryRequest = transfer.request.kind == static_cast<DWORD>(m::TransferHandoffKind::ContextRestore) ||
            transfer.request.kind == static_cast<DWORD>(m::TransferHandoffKind::CallbackEntry);
        if ((!entryRequest && !transfer.threadApiSucceeded) || !transfer.threadApiStrong || !transfer.threadApiExecutionEligible ||
            transfer.threadApiConflict || transfer.trackingCancelled ||
            (transfer.stage == Admission::Done && transfer.error) ||
            (!entryRequest && (!transfer.threadApiArchive || !transfer.threadApiEnterQpc ||
                transfer.threadApiReturnQpc < transfer.threadApiEnterQpc)) ||
            transfer.threadExecutionEvidence.type() != Evidence::JsonType::Null)
        {
            return;
        }
        if (entryRequest) {
            const auto* member = Member(transfer.request); // 原entry-only路径仍核当前原代；四类返回使用已冻结的命中当次核验。
            if (!member || CheckTransferMapping(transfer, *member, false)) return;
        }
        // savedEntries：返回线程名下已保存的原生入口事实。
        const auto savedEntries = transfer.pendingThreadEntries.find({transfer.threadApiTid, transfer.threadApiCreation});
        if (savedEntries == transfer.pendingThreadEntries.end())
        {
            transfer.pendingThreadEntries.clear(); // 已知返回线程后，其它强线程的事实不再占本请求的等待账。
            return;
        }
        const auto first = std::find_if(savedEntries->second.begin(), savedEntries->second.end(), [&](const auto& entry) {
            return entryRequest || (entry.observedQpc && entry.qpcFrequency &&
                *entry.observedQpc >= transfer.threadApiEnterQpc);
        }); // 原生观察可发生在API返回之前；不把returnQpc当目的执行的下界。
        if (first == savedEntries->second.end()) {
            transfer.pendingThreadEntries.clear(); // 明确更早或缺时钟的事件不能占住本事务；后续新事件仍可独立进入。
            return;
        }
        if (transfer.request.kind == static_cast<DWORD>(m::TransferHandoffKind::ThreadCreate))
        {
            transfer.entryObservation = first->observation; // 创建链保留原字段含义；其它路径的地址观察独立保留。
        }
        transfer.threadExecutionEvidence = V::makeObject({
            {"operationId", V::makeString(std::to_string(transfer.request.operationId))},
            {"backendInstanceId", V::makeString(transfer.admittedOwner)},
            {"eventSerial", V::makeString(std::to_string(first->eventSerial))},
            {"targetPid", V::makeUInt(transfer.request.targetPid)},
            {"targetCreationFileTime", V::makeString(std::to_string(transfer.request.targetCreation))},
            {"targetTid", V::makeUInt(transfer.threadApiTid)},
            {"targetThreadCreationFileTime", V::makeString(std::to_string(transfer.threadApiCreation))},
            {"instructionAddress", V::makeString(std::to_string(transfer.windowHook ? transfer.windowHookAddress : transfer.request.address))},
            {"windowHookBinding", transfer.windowHook ? transfer.windowHookBinding : V::makeNull()},
            {"association", V::makeString("same-operation-target-thread-entry-consistency")},
            {"originalApiReturn", ThreadApiArchiveDocument(transfer)},
            {"apiEnterQpc", entryRequest ? V::makeNull() : V::makeString(std::to_string(transfer.threadApiEnterQpc))},
            {"apiReturnQpc", entryRequest ? V::makeNull() : V::makeString(std::to_string(transfer.threadApiReturnQpc))},
            {"nativeObservedQpc", first->observedQpc ? V::makeString(std::to_string(*first->observedQpc)) : V::makeNull()},
            {"nativeQpcFrequency", first->qpcFrequency ? V::makeString(std::to_string(first->qpcFrequency)) : V::makeNull()},
            {"nativeObservationTiming", entryRequest ? V::makeNull() : V::makeString(
                *first->observedQpc < transfer.threadApiReturnQpc ? "during-api-call" : "at-or-after-api-return")},
            {"nativeEntryObservation", first->observation}});
        transfer.pendingThreadEntries.clear(); // 已发布首份原入口，后续命中不改写该请求的执行身份。
    }
    void AssociateThreadExecutionEvidence(const n::ExecutionGroupMember& member,
        const n::NativeExecutionEvidence& execution)
    {
        if (execution.kind != n::NativeExecutionKind::EnterAttempt) return; // 用户单步回执不是新调度入口。
        for (auto& transfer : transfers)
        {
            if (transfer.windowHook) {
                if (!WindowHookArchiveMatches(transfer, member, execution) || !transfer.threadExecutionEvidence.isNull()) continue;
                const auto savedEvent = observed.find(member.owner.backendInstanceId);
                const auto entry = observedEntries.find(member.owner.backendInstanceId);
                if (savedEvent == observed.end() || savedEvent->second != execution.event || entry == observedEntries.end()) continue;
                // savedEntries：该线程名下已保存的原生入口事实，同一事件只登记一次。
                auto& savedEntries = transfer.pendingThreadEntries[{execution.thread.tid, execution.thread.creationTime}];
                if (std::none_of(savedEntries.begin(), savedEntries.end(), [&](const auto& value) { return value.eventSerial == execution.event.serial; }))
                    savedEntries.push_back({execution.event.serial, execution.observedQpc, execution.qpcFrequency, entry->second});
                AssociateArchivedThreadEntry(transfer);
                continue;
            }
            const auto kind = static_cast<m::TransferHandoffKind>(transfer.request.kind); // 仅扩展既有四类精确调度请求。
            if ((kind != m::TransferHandoffKind::ThreadCreate && kind != m::TransferHandoffKind::Apc &&
                     kind != m::TransferHandoffKind::Context && kind != m::TransferHandoffKind::ThreadResume &&
                      kind != m::TransferHandoffKind::ContextRestore && kind != m::TransferHandoffKind::CallbackEntry) ||
                transfer.threadApiCallFailed || transfer.threadApiConflict || transfer.trackingCancelled ||
                (transfer.stage == Admission::Done && transfer.error) ||
                (transfer.threadApiObserved && !transfer.threadApiExecutionEligible) ||
                transfer.admittedOwner != member.owner.backendInstanceId ||
                transfer.request.targetPid != execution.pid ||
                transfer.request.targetCreation != execution.processCreationFileTime ||
                transfer.request.address != execution.instructionAddress ||
                (transfer.threadApiStrong && (transfer.threadApiTid != execution.thread.tid ||
                    transfer.threadApiCreation != execution.thread.creationTime)) ||
                (transfer.imageExecution && (!execution.binding || !TransferExecutionBindingMatches(transfer, *execution.binding))) ||
                transfer.threadExecutionEvidence.type() != Evidence::JsonType::Null)
            {
                continue;
            }
            // 原注册后若停跟/排除或发生会话冲突，旧pre-entry不能借后来原生入口重放关系。
            // 真实NX事件仍独立保留，普通dirty线程接续继续受原当前线程门禁管理。
            if (kind == m::TransferHandoffKind::CallbackEntry &&
                CallbackEntryEligibility(transfer.source, transfer.request)) continue;
            if (!member.control.breakpointHit ||
                member.control.breakpointHit->mappingGeneration != transfer.mappingGeneration ||
                CheckTransferMapping(transfer, member, false)) continue; // 原生新代命中不能关联旧调度请求。
            const auto savedEvent = observed.find(member.owner.backendInstanceId);
            const auto entry = observedEntries.find(member.owner.backendInstanceId);
            if (savedEvent == observed.end() || savedEvent->second != execution.event || entry == observedEntries.end()) continue;
            transfer.pendingThreadEntries[{execution.thread.tid, execution.thread.creationTime}].push_back(
                Transfer::ThreadEntry{execution.event.serial, execution.observedQpc, execution.qpcFrequency, entry->second});
            // 只在命中当次完成owner/映射代次核验后冻结；终批返回迟到不借当前成员或新代映射补票。
            AssociateArchivedThreadEntry(transfer);
        }
    }
    void AddRange(Transfer& transfer, const n::ExecutionGroupMember& member)
    {
        // 追加可能由Pause回读后进入；已收到停止时保留暂停账交给Close，不再扩展执行范围。
        if (cancel.load() || closing) { Finish(transfer, ERROR_OPERATION_ABORTED); return; }
        current = group.AddRange(member.control, transfer.base, transfer.bytes);
        const auto* updated = Member(transfer.request);
        const bool added = updated && updated->control.executionRange &&
            updated->control.executionRange->added && Covered(*updated, transfer.base, transfer.bytes);
        const auto error = updated && updated->control.win32Error ? updated->control.win32Error : ERROR_NOT_SUPPORTED;
        // 仅归还本请求主动暂停；真实NX事件必须走归档，并等Agent Ready后才继续。
        if (!cancel.load() && !closing && !TargetPaused(transfer.request.targetPid, transfer.request.targetCreation) &&
            !TargetRetained(transfer.request.targetPid, transfer.request.targetCreation) &&
            transfer.ownPause && updated && updated->control.armedPause &&
            updated->control.armedPause->request.requestId == transfer.pauseRequestId &&
            updated->control.stopReason == n::NativeStopReason::ManualPause &&
            n::OwnedExecutionGroup::CanContinueMember(*updated)) {
            const n::ExecutionGroupSessionEntry entry{updated->owner, updated->control};
            current = ContinueSavedEntries(std::span(&entry, 1), false);
        }
        if (!added) Finish(transfer, error);
        else transfer.stage = Admission::Running;
    }
    void AdvanceImageProtection(Transfer& transfer, const n::ExecutionGroupMember& member)
    {
        if (!member.control.breakpoint || !member.control.breakpoint->imageWriteProcess ||
            member.owner.backendInstanceId != transfer.admittedOwner || member.control.clean || !member.control.attached) {
            Finish(transfer, ERROR_INVALID_STATE, "image-protection-original-owner-unavailable"); return;
        }
        if (!transfer.imageProtectionLoadSerial) {
            const char* stage = nullptr;
            const auto error = BindImageProtectionLoad(transfer, member, stage);
            if (error == ERROR_IO_PENDING) return; // 沿原12秒准入预算等待原CREATE；不猜装载代次。
            if (error) { Finish(transfer, error, stage); return; }
        }
        const n::NativeImageProtectionRequest protection{{transfer.base, transfer.bytes},
            transfer.imageProtection->protection, transfer.request.operationId, transfer.source,
            transfer.request.sourceTid, transfer.request.sourceCreation, transfer.request.sourceThreadCreation,
            transfer.imageProtection->phase, transfer.request.version >= 8, transfer.imageProtectionLoadSerial};
        if (!transfer.rearmedTrackedRange) {
            if (FullyHeld(member.control)) {
                const n::ExecutionGroupSessionEntry displayed{member.owner, member.control};
                current = group.RearmPrivateExecutionPages(displayed, &protection);
                const auto* updated = Member(transfer.request);
                if (!updated || !current.operation || !current.operation->admitted || updated->control.win32Error ||
                    updated->control.firstRecoveryFailure || !FullyHeld(updated->control)) {
                    Finish(transfer, updated && updated->control.win32Error ? updated->control.win32Error : ERROR_INVALID_STATE,
                        "image-protection-owner-apply-failed"); return;
                }
                transfer.rearmedTrackedRange = true;
                transfer.stage = transfer.ownPause ? Admission::Rearming : Admission::Running;
                const auto& state = updated->control;
                if (!state.imageProtection || state.imageProtection->request != protection ||
                    state.imageProtection->event.backendInstanceId != transfer.admittedOwner ||
                    !state.imageProtection->event.serial || (transfer.ownPause &&
                        state.imageProtection->pauseRequestId != transfer.pauseRequestId)) {
                    Finish(transfer, ERROR_INVALID_DATA, "image-protection-application-receipt-missing"); return;
                }
                transfer.imageProtectionStop = V::makeObject({
                    {"backendInstanceId", V::makeString(updated->owner.backendInstanceId)},
                    {"applicationEventSerial", V::makeString(std::to_string(state.imageProtection->event.serial))},
                    {"applicationQpc", state.imageProtection->appliedQpc ?
                        V::makeString(std::to_string(*state.imageProtection->appliedQpc)) : V::makeNull()},
                    {"pauseRequestId", V::makeString(state.imageProtection->pauseRequestId)},
                    {"eventSerial", state.pending ? V::makeString(std::to_string(state.pending->event.serial)) : V::makeNull()},
                    {"eventObservedQpc", state.timing.eventObservedQpc ? V::makeString(std::to_string(*state.timing.eventObservedQpc)) : V::makeNull()},
                    {"enrolledThreads", V::makeUInt(state.breakpoint->enrolledThreads)},
                    {"coverageInterruptionPossible", V::makeBool(true)},
                    {"phase", V::makeUInt(protection.phase)},
                    {"openProtectionCalls", V::makeUInt(state.imageProtectionCalls.size())},
                    {"executionGranted", V::makeBool(false)}});
                if (const auto error = VerifyImageProtection(transfer, *updated, true)) {
                    Finish(transfer, error, "image-protection-held-readback-failed");
                }
                return;
            }
            if (member.control.pageAdvance && member.control.pageAdvance->receipt.state == n::NativeStepState::Running &&
                !member.control.pageAdvance->receipt.resourcesRestored) return;
            if (transfer.ownPause && member.control.armedPause &&
                member.control.armedPause->request.requestId == transfer.pauseRequestId &&
                member.control.armedPause->state == n::NativeArmedPauseState::Pending) return;
            if (!n::CanPauseDataWatchSession(member.control)) {
                const auto& state = member.control;
                const auto& binding = *state.breakpoint;
                // 原CREATE已可发布装载身份，但附加助手尚未完成初次安装。只等待原owner，
                // 不把Installing变为可暂停，不提前ACK，也不重置Advance的原12秒预算。
                if (member.attachAccepted && state.status == n::NativeControlStatus::Accepted &&
                    !state.win32Error && !state.firstRecoveryFailure && !state.retirement && !state.pending &&
                    !state.group && !state.armedPause && !state.step && !state.pageAdvance && !transfer.ownPause &&
                    binding.state == n::NativeBreakpointState::Installing && !binding.win32Error &&
                    !binding.address && !binding.waitingForModule) {
                    if (transfer.imageProtectionInitialInstallWait.isNull())
                        transfer.imageProtectionInitialInstallWait = V::makeObject({
                            {"backendInstanceId", V::makeString(member.owner.backendInstanceId)},
                            {"ownerStage", state.stage ? V::makeString(state.stage) : V::makeNull()},
                            {"ownerError", V::makeUInt(state.win32Error)},
                            {"status", V::makeUInt(static_cast<unsigned>(state.status))},
                            {"breakpoint", BreakpointBindingStatusDocument(state.breakpoint)},
                            {"elapsedMs", V::makeString(std::to_string(GetTickCount64() - transfer.started))},
                            {"publicationRevision", V::makeString(std::to_string(state.snapshotPublicationRevision))},
                            {"rangeAcknowledged", V::makeBool(transfer.rangeAcknowledged)}});
                    return;
                }
                Finish(transfer, ERROR_BUSY, "image-protection-owner-not-pausable"); return;
            }
            const auto previous = member.control.armedPause ? member.control.armedPause->request.requestId : std::string{};
            const n::ExecutionGroupSessionEntry displayed{member.owner, member.control};
            current = group.PauseForImageProtection(displayed, protection);
            const auto* paused = Member(transfer.request);
            if (current.operation && current.operation->admitted && paused && paused->control.armedPause &&
                paused->owner == displayed.owner && paused->control.armedPause->request.requestId != previous &&
                (paused->control.armedPause->state == n::NativeArmedPauseState::Pending ||
                    paused->control.armedPause->state == n::NativeArmedPauseState::Held)) {
                transfer.pauseRequestId = paused->control.armedPause->request.requestId;
                transfer.ownPause = !transfer.pauseRequestId.empty(); transfer.stage = Admission::Paused;
                return;
            }
            if (paused && !paused->control.win32Error && !paused->control.firstRecoveryFailure &&
                (FullyHeld(paused->control) || n::CanPauseDataWatchSession(paused->control))) return;
            Finish(transfer, paused && paused->control.win32Error ? paused->control.win32Error : ERROR_BUSY,
                "image-protection-pause-rejected"); return;
        }
        const auto error = VerifyImageProtection(transfer, member, false);
        if (error == ERROR_IO_PENDING) return;
        if (error) { Finish(transfer, error, "image-protection-running-readback-failed"); return; }
        if (transfer.ownPause) {
            const auto& pause = member.control.armedPause;
            if (n::CanPauseDataWatchSession(member.control)) transfer.ownPause = false;
            else if (FullyHeld(member.control) && pause && pause->request.requestId == transfer.pauseRequestId &&
                pause->state == n::NativeArmedPauseState::Held && member.control.stopReason == n::NativeStopReason::ManualPause &&
                n::OwnedExecutionGroup::CanContinueMember(member)) {
                const n::ExecutionGroupSessionEntry displayed{member.owner, member.control};
                current = ContinueSavedEntries(std::span(&displayed, 1), false); return;
            } else if (pause && pause->request.requestId == transfer.pauseRequestId &&
                (pause->state == n::NativeArmedPauseState::Pending || pause->state == n::NativeArmedPauseState::RecoveryRequired)) return;
            else if (pause && pause->request.requestId == transfer.pauseRequestId && pause->state == n::NativeArmedPauseState::Rejected) {
                Finish(transfer, pause->win32Error ? pause->win32Error : ERROR_INVALID_STATE, "image-protection-pause-rejected"); return;
            } else transfer.ownPause = false; // 原票据已归还或被真实命中取代，不释放替代事件。
        }
        transfer.stage = Admission::Running;
        Finish(transfer, ERROR_SUCCESS);
    }
    bool ProtectionCleanupPending(const n::ExecutionGroupMember& member, DWORD source = 0, std::uint64_t creation = 0) const
    {
        if (member.control.clean) return false;
        return std::any_of(member.control.imageProtectionCalls.begin(), member.control.imageProtectionCalls.end(), [&](const auto& call) {
            return !source || (call.sourcePid == source && call.sourceCreation == creation);
        }) || std::any_of(transfers.begin(), transfers.end(), [&](const auto& transfer) {
            return transfer.imageProtection && transfer.stage != Admission::Done &&
                (!source || (transfer.source == source && transfer.request.sourceCreation == creation)) &&
                transfer.admittedOwner == member.owner.backendInstanceId;
        });
    }
    void BeginProtectionCleanup()
    {
        protectionCleanupSources.emplace(sourcePid, sourceCreation);
        for (const auto& [instance, source] : sources) protectionCleanupSources.emplace(source.pid, source.creation);
    }
    bool SourceProtectionCleanupPending(DWORD pid, std::uint64_t creation) const
    {
        return std::any_of(current.members.begin(), current.members.end(), [&](const auto& member) {
            return ProtectionCleanupPending(member, pid, creation);
        });
    }
    void StopCleanupSources()
    {
        for (auto& [instance, source] : sources) {
            if (source.stopping || SourceProtectionCleanupPending(source.pid, source.creation)) continue;
            source.stopping = true;
            source.capture->Stop("ApiTransferHandoff::Close", closeReason, ERROR_OPERATION_ABORTED);
        }
    }
    void AdvanceProtectionCleanup(Transfer& transfer)
    {
        // 调用在业务范围仍有效时已接收。清退只允许原进程/线程、原owner及原装载代结账。
        const auto& r = transfer.request;
        Handle source(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, transfer.source));
        Handle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, r.sourceTid));
        if (!source || !thread || m::transferProcessCreation(source.get()) != r.sourceCreation ||
            GetProcessIdOfThread(thread.get()) != transfer.source ||
            m::transferThreadCreation(thread.get()) != r.sourceThreadCreation ||
            WaitForSingleObject(source.get(), 0) != WAIT_TIMEOUT || WaitForSingleObject(thread.get(), 0) != WAIT_TIMEOUT ||
            m::transferProcessCreation(transfer.target.get()) != r.targetCreation ||
            WaitForSingleObject(transfer.target.get(), 0) != WAIT_TIMEOUT) {
            Finish(transfer, ERROR_PROCESS_ABORTED, "image-protection-cleanup-instance-ended"); return;
        }
        const auto* member = Member(r);
        if (!member || member->control.firstRecoveryFailure) {
            Finish(transfer, member && member->control.firstRecoveryFailure ?
                member->control.firstRecoveryFailure->win32Error : ERROR_NOT_FOUND,
                "image-protection-cleanup-owner-unavailable"); return;
        }
        AdvanceImageProtection(transfer, *member);
    }
    bool PollProtectionCleanup(DWORD pid = 0, std::uint64_t creation = 0)
    {
        if (current.collectionId.empty()) return false;
        current = group.QueryCachedWithoutCondition();
        if (DrainExceptionRecords()) ArchiveHeldExecutions();
        for (auto it = transfers.begin(); it != transfers.end(); ++it) {
            if (!it->imageProtection || it->stage == Admission::Done ||
                !protectionCleanupSources.contains({it->source, it->request.sourceCreation}) ||
                (pid && (it->source != pid || it->request.sourceCreation != creation))) continue;
            if (std::any_of(transfers.begin(), it, [&](const auto& prior) {
                return prior.imageProtection && prior.stage != Admission::Done && prior.admittedOwner == it->admittedOwner;
            })) continue;
            AdvanceProtectionCleanup(*it);
        }
        // 原调用可能被真实写AV截住。只推进已经严格入档的写事务，不放行执行入口、
        // 用户暂停或新业务准入；完整同伴发现及写后重新撤W仍由原owner执行。
        std::vector<n::ExecutionGroupSessionEntry> writes;
        for (const auto& member : current.members) {
            if (!ProtectionCleanupPending(member, pid, creation)) continue;
            const auto write = n::NativeImageWriteFromOwnedStop(member.control);
            const auto savedWrite = imageWrites.find(member.owner.backendInstanceId); // 该owner的写停点归档进度。
            if (write && savedWrite != imageWrites.end() && savedWrite->second.savedEvent == write->event &&
                !savedWrite->second.failure && !savedWrite->second.continueAttempted && n::OwnedExecutionGroup::CanContinueMember(member))
                writes.push_back({member.owner, member.control});
        }
        if (!writes.empty()) current = ContinueSavedEntries(writes, false);
        PollPipe(closing || cancel.load()); // 其它尚在采集的来源保持原准入；endingSource只结原调用。
        current = group.QueryCachedWithoutCondition();
        return std::any_of(current.members.begin(), current.members.end(), [&](const auto& member) {
            return ProtectionCleanupPending(member, pid, creation);
        });
    }
    void RequestTrackedRangeRearm(Transfer& transfer, const n::ExecutionGroupMember& member)
    {
        // 输入正在等ACK的准入及其原owner快照；请求原owner暂停，更新transfer阶段/票据，不创建新成员。
        // 目标线程恢复前必须由原owner确认NX；失败写入transfer.error并结束准入。
        transfer.rearmTrackedRange = true;
        transfer.stage = Admission::Rearming;
        if (!n::CanPauseDataWatchSession(member.control))
        {
            if (member.control.status == n::NativeControlStatus::Held &&
                n::DataWatchHeldStop(member.control))
            {
                // 已有停点不能再申请第二张pause票据。保持本操作Pending；该原事件恢复前，
                // NativeDebugOwner::PrepareBreakpointResume会先让同一页owner回读并重设NX。
                return;
            }
            Finish(transfer, ERROR_INVALID_STATE);
            return;
        }
        const n::ExecutionGroupSessionEntry entry{member.owner, member.control}; // 冻结完整原owner与当前状态。
        current = group.Pause(std::span(&entry, 1), false); // 暂停仅作用于已有目标，不增加集合成员。
        const auto* paused = Member(transfer.request); // 回读原成员，拒绝依PID重建owner。
        if (paused && paused->control.armedPause &&
            (paused->control.armedPause->state == n::NativeArmedPauseState::Pending ||
                paused->control.armedPause->state == n::NativeArmedPauseState::Held))
        {
            transfer.pauseRequestId = paused->control.armedPause->request.requestId;
            transfer.ownPause = !transfer.pauseRequestId.empty();
            if (transfer.ownPause) return;
        }
        if (paused && (paused->control.status == n::NativeControlStatus::Held &&
            n::DataWatchHeldStop(paused->control) || paused->control.pageAdvance &&
            paused->control.pageAdvance->receipt.state == n::NativeStepState::Running &&
            !paused->control.pageAdvance->receipt.resourcesRestored))
        {
            return; // Pause提交与回读之间被真实NX事件抢先；不把该事件记成本请求的暂停债。
        }
        Finish(transfer, paused && paused->control.win32Error ? paused->control.win32Error : ERROR_BUSY);
    }
    // 当前远程模块已由Prepare精确选择；首owner直接AttachImageExecution，不先建观察owner/Pause/转换。
    void AdvanceInitialImage(Transfer& transfer)
    {
        const auto& r = transfer.request;
        const auto& site = *transfer.initialImageSite;
        if (!transfer.sourceSession || SourceSession(transfer.source, r.sourceCreation) != transfer.sourceSession) {
            Finish(transfer, ERROR_INVALID_DATA, "initial-image-source-session-changed"); return;
        }
        if (r.targetTid && (!captureScope->ThreadTrackingAllowed(r.targetPid, r.targetCreation,
            r.targetTid, r.targetThreadCreation) || (threadControl && !threadControl->TrackingAllowed(
                r.targetPid, r.targetCreation, r.targetTid, r.targetThreadCreation))))
        {
            CancelTrackingTransfer(transfer);
            return;
        }
        const auto* member = Member(r);
        if (r.targetTid) {
            Handle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, r.targetTid));
            if (!thread || GetProcessIdOfThread(thread.get()) != r.targetPid ||
                m::transferThreadCreation(thread.get()) != r.targetThreadCreation ||
                WaitForSingleObject(thread.get(), 0) != WAIT_TIMEOUT) {
                Finish(transfer, ERROR_INVALID_HANDLE, "initial-image-target-thread-unavailable"); return;
            }
        }
        if (!member) {
            if (!transfer.initialImageOwner || transfer.initialImageOwnerIdentity || transfer.stage != Admission::Initial) {
                Finish(transfer, ERROR_INVALID_STATE, "initial-image-owner-unavailable"); return;
            }
            if (const auto error = n::VerifyNativeImageExecutionSite(transfer.target.get(), *site.expectedImageSite)) {
                Finish(transfer, error, "initial-image-site-changed"); return;
            }
            if (cancel.load() || closing) { Finish(transfer, ERROR_OPERATION_ABORTED); return; }
            if (current.collectionId.empty())
                current = group.Start({site}, true, n::NativeTargetDisposition::ResumeAndDetach, sample, false, true);
            else current = group.AppendMembers({site}, true, current.collectionId);
            member = Member(r); // Start即使部分失败也保留原member和恢复责任，不能另附加。
            if (member) {
                transfer.admittedOwner = member->owner.backendInstanceId;
                transfer.initialImageOwnerIdentity = member->owner;
            }
            if (!current.operation || !current.operation->admitted || !member || member->control.win32Error) {
                Finish(transfer, member && member->control.win32Error ? member->control.win32Error :
                    current.operation && current.operation->win32Error ? current.operation->win32Error : ERROR_INVALID_STATE,
                    "initial-image-attach-rejected"); return;
            }
            transfer.stage = Admission::Armed;
        }
        if (!transfer.initialImageOwnerIdentity || member->owner != *transfer.initialImageOwnerIdentity ||
            member->owner.sampleId != sample || !member->attachAccepted || member->control.clean ||
            member->control.retirement || member->control.win32Error || member->control.firstRecoveryFailure) {
            Finish(transfer, member->control.win32Error ? member->control.win32Error : ERROR_INVALID_STATE,
                "initial-image-owner-changed-or-failed"); return;
        }
        const auto& binding = member->control.breakpoint;
        if (!binding || binding->state == n::NativeBreakpointState::Installing) return; // 原附加/loader门尚未通过。
        if (!member->control.attached || !binding->enrolledThreads ||
            !ApiTargetImageBindingMatches(*site.expectedImageSite, *binding, site.monitoredTid, site.monitoredThreadCreation)) {
            Finish(transfer, ERROR_BUSY, "initial-image-binding-conflict"); return;
        }
        if (transfer.initialImageBindingId.empty()) transfer.initialImageBindingId = binding->requestId;
        if (const auto error = VerifyTransferImage(transfer, *member)) {
            Finish(transfer, error, "initial-image-binding-changed"); return;
        }
        if (const auto error = CheckTransferMapping(transfer, *member, true)) {
            Finish(transfer, error, "initial-image-mapping-unqualified"); return;
        }
        if (!SourceReady(r.targetPid, r.targetCreation)) {
            // 普通DR不借NX的REPLY_LATER能力。Held时不盲装Agent，不把范围ACK当Ready。
            if (!n::CanPauseDataWatchSession(member->control)) {
                Finish(transfer, ERROR_BUSY, "initial-image-agent-requires-running-owner"); return;
            }
            if (!captureScope->Pin(transfer.target.get(), nullptr, r.targetPid, r.targetCreation)) {
                Finish(transfer, ERROR_INVALID_HANDLE); return;
            }
            const auto agent = EnsureExplicitAgent(r.targetPid, r.targetCreation); // 同一递归来源，不另开会话。
            if (agent && agent != ERROR_IO_PENDING) { Finish(transfer, agent); return; }
            // Agent未Ready时不发布成功ACK；普通DR没有NX延迟执行的保证。
            if (agent == ERROR_IO_PENDING) return;
        }
        transfer.stage = Admission::Running;
        Finish(transfer, ERROR_SUCCESS); // 沿原事务、writer、返回资格和native命中关联，不生成转换revision。
    }

    // 精确映像在现有成员内推进；NX成员追加入口页，不创建第二个owner、Agent或sample。
    void AdvanceImage(Transfer& transfer, const n::ExecutionGroupMember& member)
    {
        const auto& r = transfer.request; // 经过同一私有管道认证的原精确调度请求。
        if (member.owner.backendInstanceId != transfer.admittedOwner || member.control.clean)
        {
            Finish(transfer, ERROR_INVALID_STATE);
            return;
        }
        if (explicitTargets && explicitTargets->RetainsPause(member))
        {
            return; // 用户启动挂起/显式暂停的保留独立于本请求，不能自动消费。
        }
        if (transfer.stage == Admission::Initial || transfer.stage == Admission::Paused)
        {
            if (ImageCovered(member, r.address))
            {
                transfer.imageBindingRevision = ImageRevision(*member.control.breakpoint, r.address);
                transfer.stage = Admission::Running;
            }
            else
            {
                const auto& binding = member.control.breakpoint; // 单site冲突在请求Pause之前明确拒绝。
                if (!binding || binding->waitingForModule ||
                    (!binding->rangeBytes && !binding->observationOnly && !binding->writeWatchBytes))
                {
                    Finish(transfer, ERROR_BUSY, "image-admission-binding-conflict");
                    return;
                }
                if (FullyHeld(member.control))
                {
                    if (member.control.stopReason == n::NativeStopReason::ManualPause &&
                        (!transfer.ownPause || !member.control.armedPause ||
                            member.control.armedPause->request.requestId != transfer.pauseRequestId))
                    {
                        Finish(transfer, ERROR_BUSY, "image-admission-independent-pause"); // 不借其它人的ManualPause转换并自动继续。
                        return;
                    }
                    const n::ExecutionGroupSessionEntry displayed{member.owner, member.control}; // 完整原事件授权。
                    current = group.FollowImageExecution(displayed, r.address, true);
                    const auto* updated = Member(r); // 原集合调用后旧成员引用已失效。
                    const auto* receipt = updated && updated->control.imageExecutionFollow
                        ? &*updated->control.imageExecutionFollow : nullptr; // 本事务原回执，不靠阶段字符串猜成功。
                    transfer.imageConversion = receipt ? V::makeObject({
                        {"requestId", V::makeString(receipt->request.stop.requestId)},
                        {"converted", V::makeBool(receipt->converted)},
                        {"retainExecutionPages", V::makeBool(receipt->request.retainExecutionPages)},
                        {"rollbackComplete", V::makeBool(receipt->rollbackComplete)},
                        {"previousAddress", V::makeString(std::to_string(receipt->previousAddress))},
                        {"eventSerial", V::makeString(std::to_string(receipt->request.stop.event.serial))},
                        {"stage", V::makeString(receipt->stage)},
                        {"error", V::makeUInt(receipt->win32Error)}}) : V::makeNull();
                    if (!current.operation || !current.operation->admitted || !updated || !receipt ||
                        !receipt->converted || !ImageCovered(*updated, r.address))
                    {
                        if (receipt && !receipt->converted && receipt->rollbackComplete && updated &&
                            !updated->control.firstRecoveryFailure && FullyHeld(updated->control) &&
                            transfer.ownPause && updated->control.stopReason == n::NativeStopReason::ManualPause &&
                            updated->control.armedPause && updated->control.armedPause->state == n::NativeArmedPauseState::Held &&
                            updated->control.armedPause->request.requestId == transfer.pauseRequestId &&
                            receipt->request.stop.owner == displayed.owner &&
                            updated->control.pending && receipt->request.stop.event == updated->control.pending->event)
                            transfer.rolledBackImagePause = updated->control.pending->event;
                        Finish(transfer, receipt && receipt->win32Error ? receipt->win32Error :
                            current.operation && current.operation->win32Error ? current.operation->win32Error : ERROR_INVALID_STATE,
                            "image-admission-conversion-failed");
                        return; // 完整回滚只归还自有手动暂停；执行停点/未完成恢复仍由原保留路径结清。
                    }
                    transfer.imageBindingRevision = ImageRevision(*updated->control.breakpoint, r.address);
                    transfer.stage = Admission::Running;
                    return; // 下一轮先读取用户Pause意图，再考虑归还本请求自己的票据。
                }
                if (transfer.stage == Admission::Paused)
                {
                    if (member.control.armedPause && member.control.armedPause->request.requestId == transfer.pauseRequestId &&
                        member.control.armedPause->state == n::NativeArmedPauseState::Pending)
                    {
                        return;
                    }
                    // 原Pause可能被真实事件抢先并已恢复，或原内部TF仍在收口；都不等于转换失败。
                    if (!member.control.win32Error && member.control.pageAdvance &&
                        member.control.pageAdvance->receipt.state == n::NativeStepState::Running &&
                        !member.control.pageAdvance->receipt.resourcesRestored) return;
                    if (!member.control.win32Error && n::CanPauseDataWatchSession(member.control))
                    {
                        transfer.ownPause = false;
                        transfer.pauseRequestId.clear();
                        transfer.stage = Admission::Initial; // 只重走同一准入，不消费已恢复的旧票据。
                        return;
                    }
                    Finish(transfer, member.control.win32Error ? member.control.win32Error : ERROR_INVALID_STATE,
                        "image-admission-paused-state-unavailable");
                    return;
                }
                if (!n::CanPauseDataWatchSession(member.control))
                {
                    // 前一精确入口或同页其它指令仍在TF推进；保留原Hook屏障，等待原owner关回NX。
                    if (member.control.pageAdvance &&
                        member.control.pageAdvance->receipt.state == n::NativeStepState::Running &&
                        !member.control.pageAdvance->receipt.resourcesRestored) return;
                    Finish(transfer, ERROR_BUSY, "image-admission-owner-not-pausable");
                    return;
                }
                const n::ExecutionGroupSessionEntry displayed{member.owner, member.control}; // 原owner的唯一主动暂停入口。
                const auto previousPauseId = member.control.armedPause
                    ? member.control.armedPause->request.requestId : std::string{}; // 区分本次新票据与旧Held历史。
                current = group.Pause(std::span(&displayed, 1), false);
                const auto* paused = Member(r); // 暂停接纳仍不表示已经Held。
                const bool pauseAttempted = current.operation && current.operation->admitted &&
                    current.operation->action == n::ExecutionGroupAction::Pause &&
                    std::any_of(current.operation->outcomes.begin(), current.operation->outcomes.end(), [&](const auto& outcome) {
                        return outcome.actionAttempted && outcome.pid == r.targetPid &&
                            outcome.creationFileTime == r.targetCreation;
                    }); // already-held或批次拒绝均不能取得本请求的暂停所有权。
                if (pauseAttempted && paused && paused->control.armedPause &&
                    paused->control.armedPause->owner == displayed.owner &&
                    paused->control.armedPause->request.requestId != previousPauseId &&
                    (paused->control.armedPause->state == n::NativeArmedPauseState::Pending ||
                        paused->control.armedPause->state == n::NativeArmedPauseState::Held))
                {
                    transfer.pauseRequestId = paused->control.armedPause->request.requestId;
                    transfer.ownPause = !transfer.pauseRequestId.empty();
                    transfer.stage = Admission::Paused;
                    return;
                }
                // 提交Pause与原owner回读之间也可能开始内部TF；未取得暂停债时仍按同一请求等待。
                if (paused && paused->control.pageAdvance &&
                    paused->control.pageAdvance->receipt.state == n::NativeStepState::Running &&
                    !paused->control.pageAdvance->receipt.resourcesRestored) return;
                // 批次前置回读若已换到真实Held/运行态，下一轮用新状态处理，不认领旧票据。
                if (!pauseAttempted && paused && paused->owner == displayed.owner &&
                    !paused->control.win32Error && !paused->control.firstRecoveryFailure &&
                    (FullyHeld(paused->control) || n::CanPauseDataWatchSession(paused->control))) return;
                Finish(transfer, paused && paused->control.win32Error ? paused->control.win32Error : ERROR_BUSY,
                    "image-admission-pause-not-held");
                return;
            }
        }
        if (transfer.stage != Admission::Running)
        {
            return;
        }
        if (!ImageCovered(member, r.address) ||
            ImageRevision(*member.control.breakpoint, r.address) != transfer.imageBindingRevision)
        {
            Finish(transfer, ERROR_INVALID_STATE);
            return;
        }
        if (const auto error = VerifyArmedImage(transfer.target.get(), member, r.address))
        {
            if (error == ERROR_IO_PENDING) return; // 原内部推进暂开本页，关回NX后再确认。
            Finish(transfer, error);
            return;
        }
        if (transfer.ownPause)
        {
            // Continue后的快照仍保留原armedPause=Held回执；先核对当前运行状态，
            // 避免反复Continue历史票据而永远不发ACK。
            if (!n::CanPauseDataWatchSession(member.control))
            {
                const auto& pause = member.control.armedPause; // 只归还本请求冻结的原票据。
                if (FullyHeld(member.control) && pause && pause->request.requestId == transfer.pauseRequestId &&
                    pause->state == n::NativeArmedPauseState::Held)
                {
                    if (member.control.stopReason != n::NativeStopReason::ManualPause ||
                        !n::OwnedExecutionGroup::CanContinueMember(member))
                    {
                        Finish(transfer, ERROR_INVALID_STATE);
                        return;
                    }
                    const n::ExecutionGroupSessionEntry displayed{member.owner, member.control}; // 不使用旧转换前的绑定快照。
                    current = ContinueSavedEntries(std::span(&displayed, 1), false);
                }
                return; // 实际归还后再回读确认Armed；真实入口事件先由Observe归档。
            }
            transfer.ownPause = false;
        }
        Finish(transfer, ERROR_SUCCESS); // 同owner、绑定代次、映射/字节和NX已核验；Ready另行确认。
    }

    // RecordThreadApiEvidence传入已核验并接受的原包及来源强身份，输出同会话首次成功恢复缓存。
    // 没有THREAD_GET_CONTEXT的合法原句柄仍可恢复；该事实不能被当作精确执行入口。
    void RecordColdResumeReturn(DWORD pid, std::uint64_t creation, const m::ApiMonitorEventPacket& packet)
    {
        if (packet.pid != pid || !SourceAuthenticated(pid, creation))
        {
            return;
        }
        const auto fields = Evidence::ReadApiThreadResumeFields(packet); // 原AATR1正文，缺字段不借请求补值。
        // CREATE释放只需要已认证的强目标对象和稳定返回，不要求控制IP或最后一次挂起计数。
        constexpr auto required = Evidence::ApiThreadResumeActorIdentity | Evidence::ApiThreadResumeTargetIdentity |
            Evidence::ApiThreadResumeThreadIdentity | Evidence::ApiThreadResumeTargetStable;
        const auto session = SourceSession(pid, creation); // 已认证管道的实际会话，不从创建操作号猜Resume关联。
        if (!fields || !packet.sessionIdentity || (session && session != packet.sessionIdentity) ||
            fields->actorCreationFileTime != creation || (fields->flags & required) != required ||
            Evidence::ApiThreadResumeCallOutcome(packet) != Evidence::ApiThreadResumeOutcome::Succeeded)
        {
            return;
        }
        // 返回可先于kind7到达；原capture已核验会话，同强线程的后续恢复不覆盖首次事实。
        const ColdResumeKey key{pid, creation, packet.sessionIdentity, static_cast<DWORD>(fields->targetPid),
            fields->targetCreationFileTime, static_cast<DWORD>(fields->targetTid), fields->targetThreadCreationFileTime};
        coldResumeReturns.try_emplace(key, ColdResumeReturn{*fields, packet.operationId,
            std::wstring_view(packet.apiName) == L"NtResumeThread"});
    }

    // 前置Resume请求或原返回接续传入kind7及恢复线程双代次，返回原CREATE释放的Win32结果。
    // 只归还同初始强线程的真实CREATE事件，不调用ResumeThread或消耗创建者的挂起计数。
    DWORD ReleaseColdCreateBoundary(Transfer& created, DWORD tid, std::uint64_t threadCreation)
    {
        // createdRequest：区别于成员 request（当前管道请求），这里是创建事务冻结的原请求。
        const auto& createdRequest = created.request; // 原kind7持有的强进程与初始线程，不重开裸PID补身份。
        if (tid != createdRequest.targetTid || threadCreation != createdRequest.targetThreadCreation) return ERROR_INVALID_DATA;
        if (created.processCreateArchiveConflict) return ERROR_INVALID_DATA;
        if (!created.processObservationAuthorized) return ERROR_IO_PENDING; // 先有原创建包严格归档及同实例授权。
        if (TargetPaused(createdRequest.targetPid, createdRequest.targetCreation) || TargetRetained(createdRequest.targetPid, createdRequest.targetCreation))
            return m::kTransferHandoffPaused;
        if (cancel.load() || closing) return ERROR_OPERATION_ABORTED;
        current = group.QueryCachedWithoutCondition();
        const auto* member = Member(createdRequest); // 原集合中同强目标的唯一owner，释放后必须重新取得。
        if (!member) return created.stage == Admission::Done && created.error ? created.error : ERROR_IO_PENDING;
        if (!member->control.coldExecutionState) return ERROR_NOT_SUPPORTED;
        if (created.nativeProcessCreateConflict) return ERROR_INVALID_DATA;
        // 前置Resume和无IP的原返回都必须先安装入口；只释放空CREATE会让短命子在Agent启动前跑完。
        if (!created.coldCreateEntryAddress)
        {
            if (AdvanceColdExecution(created, *member))
                return created.stage == Admission::Done ? created.error : ERROR_IO_PENDING;
            member = Member(createdRequest); // 安装会替换集合快照，解除必须使用新请求集对应的releaseToken。
            if (!member || !member->control.coldExecutionState || !created.coldCreateEntryAddress)
                return ERROR_INVALID_STATE;
        }
        const auto& state = *member->control.coldExecutionState; // 本次原CREATE边界和完整恢复责任。
        if (state.recoveryRequired || state.firstError || state.closing)
            return state.firstError ? state.firstError : ERROR_INVALID_STATE;
        if (state.boundaryState == n::NativeColdBoundaryState::Waiting) return ERROR_IO_PENDING;
        // 前置请求可能已经释放；幂等成功也须核对同owner、同初始强线程及真实Continue处置。
        if ((state.boundaryState != n::NativeColdBoundaryState::Retained &&
            state.boundaryState != n::NativeColdBoundaryState::Released) || !state.boundary)
            return ERROR_NOT_SUPPORTED;
        if (state.boundary->owner != member->owner || state.boundary->pid != createdRequest.targetPid ||
            state.boundary->processCreationTime != createdRequest.targetCreation ||
            state.boundary->eventThread.tid != tid ||
            state.boundary->eventThread.creationTime != threadCreation) return ERROR_INVALID_DATA;
        if (state.boundaryState == n::NativeColdBoundaryState::Released)
        {
            if (state.continueDisposition != DBG_CONTINUE) return ERROR_INVALID_STATE;
            created.coldCreateBoundaryReleased = true;
            return ERROR_SUCCESS;
        }
        if (!state.releaseToken) return ERROR_IO_PENDING;
        const auto token = *state.releaseToken; // 调用后current整体更新，不能借用旧snapshot中的token。
        current = group.ReleaseColdExecutionBoundary(token);
        member = Member(createdRequest);
        if (!member || member->owner != token.owner || !member->control.coldExecutionState) return ERROR_INVALID_STATE;
        const auto& released = *member->control.coldExecutionState; // 原系统Continue返回后的实际边界回执。
        if (released.boundaryState == n::NativeColdBoundaryState::Released &&
            released.continueDisposition == DBG_CONTINUE && !released.recoveryRequired)
        {
            created.coldCreateBoundaryReleased = true;
            return ERROR_SUCCESS;
        }
        return released.firstError ? released.firstError : member->control.win32Error ?
            member->control.win32Error : ERROR_INVALID_STATE;
    }

    // 有可读IP的原前置请求继续使用同一释放路径；缺IP时由原AATR1成功返回接续。
    DWORD ReleaseColdCreateForResume(const m::TransferHandoffRequest& resume)
    {
        const auto created = std::find_if(transfers.begin(), transfers.end(), [&](const auto& prior) {
            return prior.processCreation && prior.request.targetPid == resume.targetPid &&
                prior.request.targetCreation == resume.targetCreation && prior.request.creationFlagsKnown &&
                (prior.request.creationFlags & CREATE_SUSPENDED) && prior.request.targetTid &&
                prior.request.targetThreadCreation;
        });
        if (created == transfers.end()) return ERROR_SUCCESS;
        if (resume.targetTid != created->request.targetTid ||
            resume.targetThreadCreation != created->request.targetThreadCreation) return ERROR_SUCCESS;
        return ReleaseColdCreateBoundary(*created, resume.targetTid, resume.targetThreadCreation);
    }

    // 冷态范围只使用原CREATE安装；安装ACK与Agent Ready/执行线程授权分别处理。
    bool AdvanceColdExecution(Transfer& transfer, const n::ExecutionGroupMember& member)
    {
        if (!member.control.coldExecutionState) return false;
        const auto& cold = *member.control.coldExecutionState;
        if (cold.boundaryState == n::NativeColdBoundaryState::Released) return false;
        if (cold.firstError || cold.recoveryRequired || cold.closing) {
            Finish(transfer, cold.firstError ? cold.firstError : ERROR_INVALID_STATE, "cold-boundary-unavailable");
            return true;
        }
        if (cold.boundaryState == n::NativeColdBoundaryState::Waiting) return true;
        if (cold.boundaryState != n::NativeColdBoundaryState::Retained) {
            Finish(transfer, ERROR_NOT_SUPPORTED, "cold-boundary-missed");
            return true;
        }
        const bool createdEntry = transfer.processCreation;
        if (createdEntry && (!cold.boundary || cold.boundary->owner != member.owner ||
            cold.boundary->pid != transfer.request.targetPid ||
            cold.boundary->processCreationTime != transfer.request.targetCreation ||
            cold.boundary->eventThread.tid != transfer.request.targetTid ||
            cold.boundary->eventThread.creationTime != transfer.request.targetThreadCreation ||
            !cold.boundary->initialImageEntry))
        {
            Finish(transfer, ERROR_INVALID_DATA, "cold-create-entry-unavailable");
            return true;
        }
        if (createdEntry && !captureScope->Pin(transfer.target.get(), nullptr,
            transfer.request.targetPid, transfer.request.targetCreation))
        {
            Finish(transfer, ERROR_INVALID_HANDLE, "cold-create-entry-target-unavailable");
            return true;
        }
        // coldRequest：提交给原owner的冷态安装请求（区别于成员 request 管道请求）。
        n::NativeColdExecutionRequest coldRequest;
        coldRequest.owner = member.owner;
        coldRequest.pid = transfer.request.targetPid;
        coldRequest.processCreationTime = transfer.request.targetCreation;
        coldRequest.kind = transfer.imageExecution || createdEntry ? n::NativeColdExecutionKind::ImageEntry : n::NativeColdExecutionKind::MemoryRange;
        coldRequest.address = createdEntry ? cold.boundary->initialImageEntry : transfer.imageExecution ? transfer.request.address : transfer.base;
        coldRequest.bytes = transfer.imageExecution || createdEntry ? 0 : transfer.bytes;
        const bool submitted = !transfer.coldRequestId.empty();
        if (!submitted) transfer.coldRequestId = "auto-cold/" + std::to_string(transfer.source) + "/" +
            std::to_string(transfer.request.sourceCreation) + "/" + std::to_string(transfer.request.kind) + "/" +
            std::to_string(transfer.request.operationId) + "/" + std::to_string(transfer.request.requestedUtc);
        coldRequest.requestId = transfer.coldRequestId;
        transfer.admittedOwner = member.owner.backendInstanceId;
        current = submitted ? group.QueryColdExecution(coldRequest.owner, coldRequest.requestId) : group.SubmitColdExecution(coldRequest);
        const auto* updated = Member(transfer.request);
        if (!updated || updated->owner != coldRequest.owner || !updated->control.coldExecution ||
            updated->control.coldExecution->request != coldRequest) {
            Finish(transfer, current.operation && current.operation->win32Error ? current.operation->win32Error : ERROR_INVALID_STATE,
                "cold-install-receipt-missing");
            return true;
        }
        const auto& receipt = *updated->control.coldExecution;
        transfer.coldAdmission = V::makeObject({{"requestId", V::makeString(receipt.request.requestId)},
            {"backendInstanceId", V::makeString(receipt.request.owner.backendInstanceId)},
            {"pid", V::makeUInt(receipt.request.pid)},
            {"processCreationTime", V::makeString(std::to_string(receipt.request.processCreationTime))},
            {"kind", V::makeUInt(static_cast<unsigned>(receipt.request.kind))},
            {"address", V::makeString(std::to_string(receipt.request.address))},
            {"requestedBytes", V::makeString(std::to_string(receipt.request.bytes))},
            {"state", V::makeUInt(static_cast<unsigned>(receipt.state))},
            {"boundary", ColdBoundaryTokenDocument(receipt.boundary)},
            {"installed", V::makeBool(receipt.installed)}, {"rollbackComplete", V::makeBool(receipt.rollbackComplete)},
            {"cancelRequested", V::makeBool(receipt.cancelRequested)},
            {"base", V::makeString(std::to_string(receipt.base))}, {"bytes", V::makeString(std::to_string(receipt.bytes))},
            {"imageBindingRevision", V::makeString(std::to_string(receipt.imageBindingRevision))},
            {"stage", receipt.stage ? V::makeString(receipt.stage) : V::makeNull()}, {"error", V::makeUInt(receipt.win32Error)}});
        if (receipt.state == n::NativeColdExecutionState::PendingBoundary ||
            receipt.state == n::NativeColdExecutionState::Prepared) return true;
        if (receipt.state != n::NativeColdExecutionState::Installed || !receipt.installed || receipt.win32Error ||
            receipt.cancelRequested || !updated->control.coldExecutionState ||
            updated->control.coldExecutionState->closing || updated->control.coldExecutionState->recoveryRequired) {
            Finish(transfer, receipt.win32Error ? receipt.win32Error : ERROR_INVALID_STATE, "cold-install-failed");
            return true;
        }
        if (createdEntry)
        {
            if (!receipt.imageBindingRevision || !updated->control.breakpoint ||
                !ImageCovered(*updated, coldRequest.address) ||
                ImageRevision(*updated->control.breakpoint, coldRequest.address) != receipt.imageBindingRevision ||
                VerifyArmedImage(transfer.target.get(), *updated, coldRequest.address))
            {
                Finish(transfer, ERROR_INVALID_STATE, "cold-create-entry-not-armed");
                return true;
            }
            transfer.coldCreateEntryAddress = coldRequest.address;
            transfer.coldCreateEntryRevision = receipt.imageBindingRevision;
            return false; // 只取得同owner的入口设防；原Resume、实际执行和Agent Ready仍各走原责任链。
        }
        if (transfer.imageExecution) transfer.imageBindingRevision = receipt.imageBindingRevision;
        transfer.stage = Admission::Running;
        Finish(transfer, ERROR_SUCCESS); // Finish仍对完整范围/入口字节及实际NX做原核验。
        return true;
    }

    // 原控制链只确认真实观察owner；附加尚未完成返回Pending，不把Agent Ready作为装页前置。
    DWORD EnsureObservationOwner(Transfer& transfer)
    {
        const auto& r = transfer.request; // 已在管道核验的强进程、来源线程和冻结调用时间。
        const auto* member = Member(r); // current由原worker回读，不新建控制器或writer。
        if (!member && transfer.stage == Admission::Initial)
        {
            n::ExecutionGroupSite site; // 纯观察站点不修改入口、内存保护或用户断点。
            site.retainDebugThreadEntries = automaticTransfers;
            site.holdBreakpointExceptions = holdBreakpointExceptions;
            site.pid = r.targetPid;
            site.creationFileTime = r.targetCreation;
            site.observationOnly = true;
            if (m::coldProcessCreate(r))
                site.coldExecutionArm.boundaryPolicy = n::NativeColdBoundaryPolicy::RetainCreate;
            if (current.collectionId.empty())
                current = group.Start({site}, true, n::NativeTargetDisposition::ResumeAndDetach, sample, false, true);
            else
                current = group.AppendMembers({site}, true, current.collectionId);
            if (!current.operation || !current.operation->admitted)
            {
                return current.operation && current.operation->win32Error
                    ? current.operation->win32Error : ERROR_INVALID_STATE;
            }
            transfer.stage = Admission::Armed;
            return ERROR_IO_PENDING;
        }
        // 观察owner仍须真实附加且可运行；已停点不盲装LoadLibrary，不放行用户保留。
        if (!member || member->control.clean || member->control.win32Error)
        {
            return member && member->control.win32Error ? member->control.win32Error : ERROR_INVALID_STATE;
        }
        if (!member->attachAccepted) return ERROR_IO_PENDING;
        if (!transfer.admittedOwner.empty() && transfer.admittedOwner != member->owner.backendInstanceId)
            return ERROR_INVALID_STATE;
        transfer.admittedOwner = member->owner.backendInstanceId;
        const bool coldRetained = member->control.coldExecutionState &&
            member->control.coldExecutionState->boundaryState == n::NativeColdBoundaryState::Retained;
        if (!member->control.attached || (!member->control.breakpoint && !coldRetained)) return ERROR_IO_PENDING;
        transfer.observationOwnerEstablished = true;
        return ERROR_SUCCESS;
    }

    // 在原owner已附加的基础上推进唯一Agent；返回真实Ready，不授予入口或线程范围。
    DWORD EnsureObservationAgent(Transfer& transfer)
    {
        const auto owner = EnsureObservationOwner(transfer); // 安装与Ready独立，后续范围请求可复用该owner。
        if (owner) return owner;
        const auto& r = transfer.request; // 已核验原请求，不能以裸PID启动另一个capture。
        const auto* member = Member(r); // EnsureObservationOwner可能刷新current，必须重新取指针。
        if (SourceReady(r.targetPid, r.targetCreation)) return ERROR_SUCCESS;
        if (!n::CanPauseDataWatchSession(member->control)) return ERROR_IO_PENDING;
        if (!captureScope->Pin(transfer.target.get(), nullptr, r.targetPid, r.targetCreation))
        {
            return ERROR_INVALID_HANDLE;
        }
        return EnsureExplicitAgent(r.targetPid, r.targetCreation); // 原递归Agent入口包含唯一会话及失败清退。
    }

    // Advance传入原创建事务，先推进观察owner，再消费同会话Resume并更新真实Ready/失败状态。
    void AdvanceCreatedProcess(Transfer& transfer)
    {
        BindCreatedProcessObservation(transfer);
        if (transfer.processCreateArchiveConflict) { Finish(transfer, ERROR_INVALID_DATA, "process-create-archive-conflict"); return; }
        const auto owner = EnsureObservationOwner(transfer); // 先建立原owner，缓存早到Resume不能阻止第一次附加。
        if (owner == ERROR_IO_PENDING)
        {
            return;
        }
        if (owner)
        {
            Finish(transfer, owner);
            return;
        }
        // createdRequest：区别于成员 request（当前管道请求），这里是创建事务冻结的原请求。
        const auto& createdRequest = transfer.request; // 创建时冻结的真实标志及初始线程，不按目标现状推断Cold资格。
        if (m::coldProcessCreate(createdRequest))
        {
            if (!transfer.coldCreateEntryAddress)
            {
                const auto* member = Member(createdRequest);
                if (!member) { Finish(transfer, ERROR_INVALID_STATE); return; }
                if (AdvanceColdExecution(transfer, *member)) return;
                if (!transfer.coldCreateEntryAddress) { Finish(transfer, ERROR_INVALID_STATE, "cold-create-entry-not-installed"); return; }
            }
            if (!transfer.coldCreateBoundaryReleased)
            {
                // 监控器挂起或调用方原挂起都仍挡住初始线程；先归还系统CREATE事件，
                // 让远程Agent初始化线程可运行。只在原创建包归档、同owner入口已设防后释放。
                if (!transfer.processObservationAuthorized) return;
                const auto released = ReleaseColdCreateBoundary(transfer, createdRequest.targetTid, createdRequest.targetThreadCreation);
                if (released == ERROR_IO_PENDING || released == m::kTransferHandoffPaused) return;
                if (released) { Finish(transfer, released, "cold-create-boundary-release-failed"); return; }
            }
            const auto session = transfer.sourceSession ? transfer.sourceSession :
                SourceSession(transfer.source, createdRequest.sourceCreation); // 原创建capture的实际会话。
            const auto resumed = coldResumeReturns.find(ColdResumeKey{transfer.source, createdRequest.sourceCreation, session,
                createdRequest.targetPid, createdRequest.targetCreation, createdRequest.targetTid, createdRequest.targetThreadCreation}); // 原强初始线程的首次成功返回。
            if (resumed != coldResumeReturns.end() && transfer.coldResumeReturn.type() == Evidence::JsonType::Null)
            {
                if (transfer.nativeProcessCreateConflict)
                {
                    Finish(transfer, ERROR_INVALID_DATA, "cold-create-source-conflict");
                    return;
                }
                transfer.sourceSession = session; // 首包先于Ready时只在真实同会话返回命中后冻结，不借当前新会话重绑。
                const auto released = transfer.coldCreateBoundaryReleased ? ERROR_SUCCESS :
                    ReleaseColdCreateBoundary(transfer, createdRequest.targetTid, createdRequest.targetThreadCreation);
                // 实际 ResumeThread 回执与 CREATE 调试事件释放分开保存；不消费调用方原挂起计数。
                transfer.coldResumeReturn = V::makeObject({
                    {"sourceSession", V::makeString(std::to_string(session))},
                    {"operationId", V::makeString(std::to_string(resumed->second.operationId))},
                    {"api", V::makeString(resumed->second.nativeApi ? "NtResumeThread" : "ResumeThread")},
                    {"sourceDocument", Evidence::ApiThreadResumeSourceDocument(resumed->second.fields, Evidence::ApiThreadResumeOutcome::Succeeded)},
                    {"releaseError", V::makeUInt(released)}, {"originalCreateReleased", V::makeBool(released == ERROR_SUCCESS)}});
                if (released == ERROR_IO_PENDING || released == m::kTransferHandoffPaused)
                {
                    return;
                }
                if (released)
                {
                    Finish(transfer, released, "cold-create-resume-return-release-failed");
                    return;
                }
            }
            // 原CREATE调试边界已经归还，但产品/调用方仍持有初始线程挂起；此时可在
            // loader 已取得运行机会的同时启动唯一子Agent。不能先要求SourceReady：
            // 普通创建没有预先存在的source，source正由EnsureObservationAgent创建。
            // 初始线程随后仍须在精确PE入口被DeferExecution，只有这里建立的Agent真实
            // Ready且scope Applied后，ResumeReadyDeferredExecutions才会放行首次业务。
        }
        const DWORD ready = EnsureObservationAgent(transfer);
        if (ready == ERROR_IO_PENDING) return;
        Finish(transfer, ready); // 成功仍经过统一授权及Agent范围应用ACK，不能仅凭注入返回。
    }

    void Advance(Transfer& transfer)
    {
        const auto& r = transfer.request;
        if (transfer.imageProtection && protectionCleanupSources.contains({transfer.source, r.sourceCreation})) {
            AdvanceProtectionCleanup(transfer);
            return; // 原调用结账不经过已撤销的业务scope，也不建立新执行范围。
        }
        if (cancel.load() || closing) { Finish(transfer, ERROR_OPERATION_ABORTED); return; }
        if (!transfer.processCreation && !SourceAuthenticated(transfer.source, r.sourceCreation)) {
            Finish(transfer, ERROR_ACCESS_DENIED); return;
        } // 创建请求已经核验并入队，父进程退出不取消仍存活子进程的接续。
        if (r.kind == static_cast<DWORD>(m::TransferHandoffKind::CallbackEntry)) {
            const auto eligibility = CallbackEntryEligibility(transfer.source, r);
            if (eligibility == ERROR_IO_PENDING) return;
            if (eligibility) { Finish(transfer, eligibility, "callback-registration-scope"); return; }
        }
        else if (transfer.processCreation) {
            // Prepare已在原认证管道上核验来源范围；来源自然退出并撤去当前观察范围，
            // 不撤销已接收的子进程创建。显式停跟和原请求时刻的线程排除仍即时生效。
            const auto* sourceControl = ControlFor(transfer.source, r.sourceCreation);
            if ((sourceControl && (!sourceControl->intent.tracking || sourceControl->cleanupPending)) ||
                !captureScope->ThreadHandoffAllowed(transfer.source, r.sourceCreation,
                    r.sourceTid, r.sourceThreadCreation, r.requestedUtc)) {
                CancelTrackingTransfer(transfer, true); return;
            }
        }
        else if (explicitTargets && !explicitTargets->AllowsAutomaticSource(transfer.source, r.sourceCreation,
            r.sourceTid, r.sourceThreadCreation, r.requestedUtc)) { CancelTrackingTransfer(transfer, true); return; } // 排除也撤销已排队请求的后续准入。
        if (!TrackingAllowed(r.targetPid, r.targetCreation)) { CancelTrackingTransfer(transfer); return; }
        // 用户绑定的执行站点持续保留，但不能把原ResumeThread永远挡在Hook中。
        // 等待IP不是新函数入口；明确拒绝该自动转换，原API继续由现有显式控制器接管。
        // 不发“精确入口已武装”的成功ACK，也不改写用户选择的模块/RVA和线程范围。
        if (transfer.imageExecution && r.kind == static_cast<DWORD>(m::TransferHandoffKind::ThreadResume))
        {
            const auto* explicitMember = Member(r);
            if (explicitMember && !transfer.initialImageSite && explicitExecutionOwners.contains(explicitMember->owner.backendInstanceId))
            {
                transfer.imageConversion = V::makeObject({
                    {"converted", V::makeBool(false)},
                    {"stage", V::makeString("thread-resume-explicit-binding-preserved")},
                    {"error", V::makeUInt(ERROR_NOT_SUPPORTED)}});
                Finish(transfer, ERROR_NOT_SUPPORTED);
                return;
            }
        }
        if (TargetPaused(r.targetPid, r.targetCreation) || TargetRetained(r.targetPid, r.targetCreation)) return;
        if (GetTickCount64() - transfer.started >= 12000) { Finish(transfer, ERROR_TIMEOUT); return; }
        if (!transfer.processCreation && !SourceReady(transfer.source, r.sourceCreation)) return;
        const auto targetWait = WaitForSingleObject(transfer.target.get(), 0);
        const auto targetWaitError = targetWait == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
        const auto targetCreation = m::transferProcessCreation(transfer.target.get());
        if (targetWait != WAIT_TIMEOUT || targetCreation != r.targetCreation) {
            DWORD exitCode = 0;
            const bool exitKnown = GetExitCodeProcess(transfer.target.get(), &exitCode) != FALSE;
            const auto exitError = exitKnown ? ERROR_SUCCESS : GetLastError();
            transfer.targetLifetimeFailure = V::makeObject({
                {"wait", V::makeUInt(targetWait)}, {"waitError", V::makeUInt(targetWaitError)},
                {"creationFileTime", V::makeString(std::to_string(targetCreation))},
                {"exitCode", exitKnown ? V::makeUInt(exitCode) : V::makeNull()},
                {"exitCodeError", V::makeUInt(exitError)}});
            // 真实退出是准入未完成的生命周期结果；不把仍有效的已退出进程句柄报告为坏句柄。
            Finish(transfer, targetWait == WAIT_OBJECT_0 ? ERROR_PROCESS_ABORTED : ERROR_INVALID_HANDLE,
                targetWait == WAIT_OBJECT_0 ? "target-exited-before-admission" : "target-instance-unavailable");
            return;
        }
        current = group.QueryCachedWithoutCondition();
        // owner回读可跨越取消到达时点；新建owner、Pause及后续安装前重新确认本轮仍在执行。
        if (cancel.load() || closing) { Finish(transfer, ERROR_OPERATION_ABORTED); return; }
        const auto* member = Member(r);
        if (!transfer.processCreation && transfer.stage == Admission::Initial && transfer.admittedOwner.empty() &&
            !transfer.initialImageOwnerIdentity && explicitTargets) {
            // pendingObservation：同目标尚未完成的显式进程观察请求（区别于成员 pending 管道挂起标志）。
            if (const auto pendingObservation = explicitTargets->PendingProcessObservation(r.targetPid, r.targetCreation)) {
                // 原显式进程观察先取得其真实scope owner。自动来源仍保留原字节/时钟，
                // 不让较早到达的Agent内部Resume抢成线程owner，再令原job错误地BUSY。
                transfer.initialProcessObservationRequest = pendingObservation;
                return;
            }
        }
        if (transfer.initialProcessObservationRequest && transfer.initialImageSite && transfer.initialImageOwner &&
            !transfer.initialImageOwnerIdentity && transfer.stage == Admission::Initial && member && control) {
            const auto original = control->ReadTargetState(*transfer.initialProcessObservationRequest);
            if (original && original->stage == ApiTargetStage::Ready && original->active && original->cleanupComplete &&
                !original->error && original->ownerReady && original->agentReady &&
                original->target.pid == r.targetPid && original->target.processCreation == r.targetCreation &&
                member->owner.sampleId == original->sampleId && member->owner.sessionId == original->sessionId &&
                member->owner.epoch == original->epoch && member->owner.backendInstanceId == original->backendInstanceId &&
                member->attachAccepted && member->control.attached && !member->control.clean && !member->control.retirement &&
                !member->control.win32Error && !member->control.firstRecoveryFailure && member->control.breakpoint &&
                member->control.breakpoint->observationOnly && !member->control.breakpoint->monitoredTid &&
                !member->control.breakpoint->monitoredThreadCreation) {
                transfer.initialProcessObservationOwner = V::makeObject({
                    {"requestId", V::makeString(std::to_string(original->requestId))},
                    {"backendInstanceId", V::makeString(member->owner.backendInstanceId)},
                    {"stage", V::makeString("original-process-observation-owner-ready")}});
                // 尚未安装/暂停的首准入计划交回既有观察owner路径；原API地址、强线程、
                // 来源坐标和预算不变，新的执行资格仍由AdvanceImage实际冻结/安装/回读。
                transfer.initialImageSite.reset();
                transfer.initialImageOwner = false;
                transfer.admittedOwner = member->owner.backendInstanceId;
            }
        }
        if (member && member->control.firstRecoveryFailure) {
            const auto error = member->control.firstRecoveryFailure->win32Error;
            Finish(transfer, error ? error : ERROR_GEN_FAILURE); return;
        }
        if (transfer.processCreation)
        {
            AdvanceCreatedProcess(transfer);
            return;
        }
        if (transfer.imageProtection) {
            if (!member) Finish(transfer, ERROR_NOT_FOUND, "image-protection-owner-missing");
            else AdvanceImageProtection(transfer, *member);
            return;
        }
        if (member && AdvanceColdExecution(transfer, *member)) return;
        if (transfer.imageExecution)
        {
            if (transfer.initialImageSite) { AdvanceInitialImage(transfer); return; }
            if (!member) Finish(transfer, ERROR_NOT_FOUND);
            else AdvanceImage(transfer, *member);
            return;
        }
        if (member && member->control.clean && transfer.stage == Admission::Initial)
        {
            auto policy = memberControls.find({r.targetPid, r.targetCreation}); // 仅显式取消后恢复的同实例可重新准入。
            if (policy == memberControls.end() || !policy->second.reopenPending)
            {
                Finish(transfer, ERROR_INVALID_STATE);
                return;
            }
            n::ExecutionGroupSite site; // 范围来自本次VirtualQuery核验，不复用旧停止时点。
            site.retainDebugThreadEntries = automaticTransfers;
            site.holdBreakpointExceptions = holdBreakpointExceptions;
            site.pid = r.targetPid;
            site.creationFileTime = r.targetCreation;
            site.address = transfer.base;
            site.rangeBytes = transfer.bytes;
            const auto oldOwner = member->owner; // 重开后current替换，先冻结原clean身份。
            const auto retired = *member; // 重开会替换集合槽位，保留原owner最终实际回执。
            current = group.ReopenCleanMember(oldOwner, std::move(site), current.collectionId);
            if (!current.operation || !current.operation->admitted)
            {
                Finish(transfer, current.operation && current.operation->win32Error
                    ? current.operation->win32Error : ERROR_INVALID_STATE);
                return;
            }
            policy->second.reopenPending = false;
            retiredMembers.push_back(retired);
            policy->second.stage = "member-tracking-readmission-pending";
            observed.erase(oldOwner.backendInstanceId);
            retainedOwners.erase(oldOwner.backendInstanceId);
            transfer.stage = Admission::Armed;
            return; // 后续仍须原Armed/范围核验，执行放行另等Agent Ready，不能立即发成功ACK。
        }
        if (member && !member->control.clean && transfer.admittedOwner.empty())
        {
            transfer.admittedOwner = member->owner.backendInstanceId; // 准入一旦取得原owner，就冻结其历史归属。
        }
        if (transfer.stage == Admission::Initial) {
            if (!member) {
                // 回跳原来源也可在此新增NX owner；来源Agent仍复用原capture，不创建双会话。
                n::ExecutionGroupSite site;
                site.retainDebugThreadEntries = automaticTransfers;
                site.holdBreakpointExceptions = holdBreakpointExceptions;
                site.pid = r.targetPid; site.creationFileTime = r.targetCreation;
                site.address = transfer.base; site.rangeBytes = transfer.bytes;
                if (current.collectionId.empty())
                    current = group.Start({site}, true, n::NativeTargetDisposition::ResumeAndDetach, sample, false, true);
                else current = group.AppendMembers({site}, true, current.collectionId);
                if (current.operation && !current.operation->admitted) {
                    Finish(transfer, current.operation->win32Error ? current.operation->win32Error : ERROR_ACCESS_DENIED); return;
                }
                transfer.stage = Admission::Armed;
                return;
            }
            if (Covered(*member, transfer.base, transfer.bytes)) transfer.stage = Admission::Running;
            else if (n::CanPauseDataWatchSession(member->control)) {
                const n::ExecutionGroupSessionEntry entry{member->owner, member->control};
                current = group.Pause(std::span(&entry, 1), false);
                const auto* paused = Member(r);
                if (paused && paused->control.armedPause &&
                    (paused->control.armedPause->state == n::NativeArmedPauseState::Pending ||
                        paused->control.armedPause->state == n::NativeArmedPauseState::Held &&
                        paused->control.stopReason == n::NativeStopReason::ManualPause))
                {
                    transfer.pauseRequestId = paused->control.armedPause->request.requestId;
                    transfer.ownPause = !transfer.pauseRequestId.empty();
                }
                // Pause再次回读前可能已命中NX；此时没有本请求的手动暂停债，
                // 直接沿真实Held追加，后续由Observe保存事件并执行原继续策略。
                if (!transfer.ownPause && paused && n::OwnedExecutionGroup::CanAddRangeMember(*paused))
                {
                    AddRange(transfer, *paused);
                    return;
                }
                if (!transfer.ownPause && paused && paused->control.pageAdvance &&
                    paused->control.pageAdvance->receipt.state == n::NativeStepState::Running &&
                    !paused->control.pageAdvance->receipt.resourcesRestored)
                {
                    return; // 请求尚未取得暂停责任，保持Initial等内部推进完成。
                }
                if (!transfer.ownPause) {
                    Finish(transfer, paused && paused->control.win32Error ? paused->control.win32Error : ERROR_INVALID_STATE);
                    return;
                }
                transfer.stage = Admission::Paused;
                return;
            } else if (n::OwnedExecutionGroup::CanAddRangeMember(*member)) { AddRange(transfer, *member); return; }
            else if (member->control.pageAdvance &&
                member->control.pageAdvance->receipt.state == n::NativeStepState::Running &&
                !member->control.pageAdvance->receipt.resourcesRestored)
            {
                // 前一NX命中正推进一条指令，暂时不能Pause/AddRange不代表下一范围准入失败。
                // 请求仍留在原Hook屏障内，沿已有时限等待原owner关回NX并归还同伴暂停。
                return;
            }
            else { Finish(transfer, member->control.win32Error ? member->control.win32Error : ERROR_BUSY); return; }
        }
        if (transfer.stage == Admission::Armed) {
            if (!member) { Finish(transfer, ERROR_INVALID_STATE); return; }
            if (!member->attachAccepted || member->control.win32Error) {
                Finish(transfer, member->control.win32Error ? member->control.win32Error : ERROR_ACCESS_DENIED); return;
            }
            if (!Covered(*member, transfer.base, transfer.bytes)) return;
            transfer.stage = Admission::Running;
        }
        if (transfer.stage == Admission::Rearming) {
            if (!member) { Finish(transfer, ERROR_INVALID_STATE); return; }
            if (!Covered(*member, transfer.base, transfer.bytes)) {
                Finish(transfer, ERROR_INVALID_STATE); return;
            }
            bool executableNeedsRearm = false;
            const auto protectionError = VerifyArmedRange(transfer.target.get(), *member,
                transfer.base, transfer.bytes, &executableNeedsRearm);
            if (protectionError == ERROR_IO_PENDING) return;
            if (protectionError) { Finish(transfer, protectionError); return; }
            if (executableNeedsRearm)
            {
                if (member->control.status == n::NativeControlStatus::Held && n::DataWatchHeldStop(member->control))
                {
                    // Held后外部仍可改保护，不能等待第二个事件；先在原事件内重设NX，保持原暂停不动。
                    const n::ExecutionGroupSessionEntry held{member->owner, member->control};
                    current = group.RearmPrivateExecutionPages(held);
                    const auto* rearmed = Member(r); // 集合回读后重新定位，不借用失效成员指针。
                    if (!current.operation || !current.operation->admitted || !rearmed || rearmed->control.win32Error)
                    {
                        const auto error = rearmed && rearmed->control.win32Error ? rearmed->control.win32Error :
                            current.operation && current.operation->win32Error ? current.operation->win32Error : ERROR_INVALID_STATE;
                        Finish(transfer, error);
                    }
                    return; // 下一轮整段NX回读通过后，才结清本请求的Pause并进入ACK路径。
                }
                if (transfer.ownPause && member->control.armedPause &&
                    member->control.armedPause->request.requestId == transfer.pauseRequestId)
                {
                    const auto& pause = *member->control.armedPause;
                    if (pause.state == n::NativeArmedPauseState::Pending ||
                        pause.state == n::NativeArmedPauseState::RecoveryRequired) return;
                    if (pause.state == n::NativeArmedPauseState::Rejected)
                    {
                        Finish(transfer, pause.win32Error ? pause.win32Error : ERROR_INVALID_STATE);
                        return;
                    }
                }
                RequestTrackedRangeRearm(transfer, *member);
                return;
            }
            transfer.rearmedTrackedRange = true; // 无论重设发生在已有停点还是本请求暂停，均以完整范围NX回读为准。
            if (transfer.ownPause)
            {
                const auto& pause = member->control.armedPause;
                if (pause && pause->request.requestId == transfer.pauseRequestId &&
                    pause->state == n::NativeArmedPauseState::Held)
                {
                    if (member->control.stopReason != n::NativeStopReason::ManualPause ||
                        !n::OwnedExecutionGroup::CanContinueMember(*member))
                    {
                        Finish(transfer, ERROR_INVALID_STATE);
                        return; // 失败不丢弃本请求仍持有的暂停债。
                    }
                    if (cancel.load() || closing) { Finish(transfer, ERROR_OPERATION_ABORTED); return; }
                    const n::ExecutionGroupSessionEntry entry{member->owner, member->control};
                    current = ContinueSavedEntries(std::span(&entry, 1), false);
                    transfer.stage = Admission::Running;
                    return; // 原暂停实际归还后，Running才能发ACK。
                }
                if (pause && pause->request.requestId == transfer.pauseRequestId &&
                    (pause->state == n::NativeArmedPauseState::Pending ||
                        pause->state == n::NativeArmedPauseState::RecoveryRequired)) return;
                if (pause && pause->request.requestId == transfer.pauseRequestId &&
                    pause->state == n::NativeArmedPauseState::Rejected)
                {
                    Finish(transfer, pause->win32Error ? pause->win32Error : ERROR_INVALID_STATE);
                    return;
                }
                transfer.ownPause = false; // 原票据已归还或被真实事件取代；不释放替代事件。
                transfer.pauseRequestId.clear();
            }
            transfer.stage = Admission::Running;
            return;
        }
        if (transfer.stage == Admission::Paused) {
            if (!member) { Finish(transfer, ERROR_INVALID_STATE); return; }
            if (n::OwnedExecutionGroup::CanAddRangeMember(*member)) AddRange(transfer, *member);
            else if (member->control.win32Error) Finish(transfer, member->control.win32Error);
            else if (n::CanPauseDataWatchSession(member->control))
            {
                // 原暂停可能在上轮全局Resume或已完成的原生恢复中归还；重新走同一owner的准入，
                // 不把已运行状态永远留在只能等待Held的Paused阶段，也不重建采集或扩大目标范围。
                transfer.ownPause = false;
                transfer.pauseRequestId.clear();
                transfer.stage = Admission::Initial;
            }
            return;
        }
        if (transfer.stage == Admission::Running) {
            if (!member || !Covered(*member, transfer.base, transfer.bytes)) return;
            bool executableNeedsRearm = false; // 只让当前新操作识别“已登记范围被重新设为X”。
            const auto protectionError = VerifyArmedRange(transfer.target.get(), *member,
                transfer.base, transfer.bytes, &executableNeedsRearm);
            if (protectionError == ERROR_IO_PENDING) return;
            if (protectionError)
            {
                Finish(transfer, protectionError);
                return;
            }
            if (executableNeedsRearm)
            {
                if (transfer.rearmTrackedRange)
                {
                    Finish(transfer, ERROR_INVALID_STATE);
                    return;
                }
                // 新的执行调度同样必须补回已登记范围的NX，不能依赖此前一定捕获到了保护API。
                // 仅作用于精确登记范围；旧operationId重连仍只复核，不冒充新的保护恢复请求。
                RequestTrackedRangeRearm(transfer, *member);
                return;
            }
            if (transfer.ownPause)
            {
                // 追加范围的保护已生效，但本请求主动暂停尚未确认归还时不能发成功ACK。
                // RestoreRequestPauses继续处理原票据，下一轮只接受真实Armed运行状态。
                if (!n::CanPauseDataWatchSession(member->control)) return;
                transfer.ownPause = false;
            }
            if (SourceReady(r.targetPid, r.targetCreation)) { Finish(transfer, ERROR_SUCCESS); return; }
            auto found = sources.find({r.targetPid, r.targetCreation});
            if (found == sources.end()) {
                if (r.targetPid == sourcePid && r.targetCreation == sourceCreation) {
                    // 原capture还未Ready可等它正常推进；已经结束不能重装来冒充原会话仍在采集。
                    if (originalEnded) Finish(transfer, ERROR_BROKEN_PIPE);
                    return;
                }
                // NX设防后原owner须已恢复运行。持真实debug停点盲装LoadLibrary会冻结其helper。
                if (!n::CanPauseDataWatchSession(member->control)) {
                    // 首次跨进程准入可能已被真实NX入口抢先，Agent此时尚未创建。
                    // 只确认原范围ACK；Observe先刷盘该原事件，再沿原REPLY_LATER
                    // 挂起债启动唯一Agent。不得在Held中装Agent或把范围ACK当Ready。
                    const auto execution = n::NativeExecutionFromOwnedStop(member->control);
                    if (transfer.source != r.targetPid && execution &&
                        execution->kind == n::NativeExecutionKind::EnterAttempt &&
                        execution->pid == r.targetPid && execution->processCreationFileTime == r.targetCreation &&
                        execution->binding && execution->binding->rangeBytes &&
                        !execution->binding->writeWatchBytes && !execution->binding->imageWritePages &&
                        member->control.pending && member->control.breakpointHit &&
                        member->control.pending->exceptionCode == EXCEPTION_ACCESS_VIOLATION &&
                        transfer.bytes && execution->instructionAddress >= transfer.base &&
                        execution->instructionAddress - transfer.base < transfer.bytes &&
                        n::OwnedExecutionGroup::CanContinueMember(*member))
                    {
                        const auto mappingError = CheckTransferMapping(transfer, *member, true);
                        if (mappingError) { Finish(transfer, mappingError); return; }
                        if (member->control.breakpointHit->mappingGeneration != transfer.mappingGeneration)
                        {
                            Finish(transfer, ERROR_INVALID_STATE);
                            return;
                        }
                        Finish(transfer, ERROR_SUCCESS); // 仍由原Finish重核完整NX/原owner/映射代；不消费事件。
                        return;
                    }
                    Finish(transfer, ERROR_BUSY); return;
                }
                Source source;
                source.pid = r.targetPid; source.creation = r.targetCreation;
                source.sectionProcess = CopySectionSource(transfer.target.get(), r.targetPid, r.targetCreation);
                if (!captureScope->Pin(transfer.target.get(), nullptr, r.targetPid, r.targetCreation)) {
                    Finish(transfer, ERROR_INVALID_HANDLE); return;
                } // Agent先以空线程并集附加；设防和写入本身不能授权目标其它线程。
                source.capture = std::make_unique<ApiTransferAgentCapture>(r.targetPid, r.targetCreation, endpoint, endpoint, agentPath,
                    captureScope->AgentScope(r.targetPid, r.targetCreation), rawOptions, member->site.observationOnly,
                    member->site.imageWriteProcess);
                found = sources.emplace(std::make_pair(r.targetPid, r.targetCreation), std::move(source)).first;
                // 构造capture尚未装载Agent；取消时删除未启动对象，避免Close等待不存在的worker。
                if (cancel.load() || closing)
                {
                    sources.erase(found);
                    Finish(transfer, ERROR_OPERATION_ABORTED);
                    return;
                }
                if (!found->second.capture->Start()) {
                    found->second.failed = true; found->second.error = ERROR_NOT_ENOUGH_MEMORY;
                    Finish(transfer, ERROR_NOT_ENOUGH_MEMORY); return;
                }
            }
            if (found->second.creation != r.targetCreation || found->second.failed || found->second.ended) {
                Finish(transfer, found->second.error ? found->second.error : ERROR_INVALID_STATE); return;
            }
            Finish(transfer, ERROR_SUCCESS); // Agent正在原capture推进；同步调用只等真实NX范围ACK。
            return;
        }
    }
    void AdvanceTransfers()
    {
        m::CaptureIntervalScope timing(workerTiming[7]);
        for (auto currentTransfer = transfers.begin(); currentTransfer != transfers.end(); ++currentTransfer) {
            if (currentTransfer->windowHook) {
                try { AdvanceWindowHook(*currentTransfer); }
                catch (const std::bad_alloc&) {
                    if (currentTransfer->stage != Admission::Done) Finish(*currentTransfer, ERROR_NOT_ENOUGH_MEMORY);
                    RevokeWindowHook(*currentTransfer, "window-hook-resource-failure");
                } catch (...) {
                    if (currentTransfer->stage != Admission::Done) Finish(*currentTransfer, ERROR_GEN_FAILURE);
                    RevokeWindowHook(*currentTransfer, "window-hook-observation-failed");
                }
                continue;
            }
            if (currentTransfer->stage == Admission::Done) continue;
            // 同强实例的范围更改串行；只等Agent Ready的创建观察不占住后续APC/Resume布防。
            if (std::any_of(transfers.begin(), currentTransfer, [&](const auto& prior) {
                if (prior.stage == Admission::Done || prior.request.targetPid != currentTransfer->request.targetPid ||
                    prior.request.targetCreation != currentTransfer->request.targetCreation) return false;
                const auto* member = Member(prior.request); // 原观察owner必须仍存在且无恢复故障。
                const bool onlyAgent = prior.processCreation && prior.observationOwnerEstablished && !prior.ownPause &&
                    member && member->owner.backendInstanceId == prior.admittedOwner && member->control.attached &&
                    !member->control.clean && !member->control.firstRecoveryFailure && !member->control.win32Error;
                return !onlyAgent;
            })) continue;
            try
            {
                Advance(*currentTransfer);
                // 原安装/追加调用返回后立即冻结已取得的代次，不留到下一批来源包之后按地址补认。
                if (!currentTransfer->processCreation && !currentTransfer->imageProtection && currentTransfer->stage != Admission::Done)
                {
                    const auto* member = Member(currentTransfer->request); // Advance可能替换集合快照，重新取原成员。
                    const bool covered = member && (currentTransfer->imageExecution
                        ? currentTransfer->initialImageSite ? TransferImageBindingMatches(*currentTransfer, *member)
                            : ImageCovered(*member, currentTransfer->request.address)
                        : Covered(*member, currentTransfer->base, currentTransfer->bytes));
                    if (covered)
                    {
                        const auto error = CheckTransferMapping(*currentTransfer, *member, true);
                        if (error) Finish(*currentTransfer, error, "mapping-admission-generation-unqualified");
                    }
                }
            }
            catch (const std::bad_alloc&) { Finish(*currentTransfer, ERROR_NOT_ENOUGH_MEMORY); }
            catch (...) { Finish(*currentTransfer, ERROR_GEN_FAILURE); }
        }
    }
    void RestoreRequestPauses()
    {
        m::CaptureIntervalScope timing(workerTiming[8]);
        // 超时/拒绝不能遗留本请求引入的手动暂停；真实执行停点仍由归档及Ready策略持有。
        for (auto& transfer : transfers) {
            if (cancel.load() || closing) return;
            if (TargetPaused(transfer.request.targetPid, transfer.request.targetCreation) ||
                TargetRetained(transfer.request.targetPid, transfer.request.targetCreation) ||
                !TrackingAllowed(transfer.request.targetPid, transfer.request.targetCreation)) continue;
            if (!transfer.ownPause || (transfer.imageExecution && !transfer.trackingCancelled &&
                    !(transfer.stage == Admission::Done && transfer.error && transfer.rolledBackImagePause)) ||
                transfer.stage == Admission::Paused || transfer.stage == Admission::Rearming) continue;
            current = group.QueryCachedWithoutCondition();
            const auto* member = Member(transfer.request);
            if (member && member->owner.backendInstanceId != transfer.admittedOwner)
            {
                transfer.ownPause = false; // 原owner已经退役，不能把本请求暂停归还给新owner。
                continue;
            }
            if (transfer.rolledBackImagePause && member && member->control.pending &&
                member->control.pending->event != *transfer.rolledBackImagePause) continue;
            if (!member || member->control.clean || n::CanPauseDataWatchSession(member->control)) {
                transfer.ownPause = false;
                continue;
            }
            if (member->control.armedPause && !transfer.pauseRequestId.empty() &&
                member->control.armedPause->request.requestId != transfer.pauseRequestId) {
                transfer.ownPause = false;
                continue;
            }
            if (member->control.armedPause && member->control.armedPause->state != n::NativeArmedPauseState::Pending &&
                member->control.armedPause->state != n::NativeArmedPauseState::Held &&
                member->control.armedPause->state != n::NativeArmedPauseState::RecoveryRequired) {
                transfer.ownPause = false; // 请求被真实命中抢先或已拒绝；不释放替代事件。
                continue;
            }
            if (!transfer.pauseRequestId.empty() && member->control.armedPause &&
                member->control.armedPause->request.requestId == transfer.pauseRequestId &&
                member->control.stopReason == n::NativeStopReason::ManualPause &&
                n::OwnedExecutionGroup::CanContinueMember(*member)) {
                if (cancel.load() || closing) return;
                const n::ExecutionGroupSessionEntry entry{member->owner, member->control};
                current = ContinueSavedEntries(std::span(&entry, 1), false);
            }
        }
    }
    bool PrepareMemoryLane()
    {
        // bound sample也可能已有显式内存快照；沿已核验前缀选择新段，不覆盖或跳过坏尾。
        if (memoryLaneReady)
        {
            return !memoryAppendBlocked;
        }
        memoryLaneReady = true;
        memoryAppendBlocked = true;
        memoryArchiveStatus = ProjectStorage::Failure(ProjectError::IoError, "handoffMemoryPrefixInterrupted");
        while (memoryOrdinal != UINT64_MAX)
        {
            ArchivedMemorySnapshot previous; // 当前前序段的核验结果，用其真实末序号连接下一段。
            memoryArchiveStatus = ReadMemorySnapshot(project, sample, memoryOrdinal + 1, memoryPrevious, previous);
            if (memoryArchiveStatus.error == ProjectError::NotFound)
            {
                memoryArchiveStatus = {};
                memoryAppendBlocked = false;
                return true;
            }
            if (!memoryArchiveStatus)
            {
                memoryAppendBlocked = true;
                return false;
            }
            ++memoryOrdinal;
            memoryPrevious = previous.boundary.lastSequence;
        }
        memoryArchiveStatus = ProjectStorage::Failure(ProjectError::LimitExceeded, "handoffMemoryOrdinalLimit");
        memoryAppendBlocked = true;
        return false;
    }
    void ExtractMemoryPayload(const n::ExecutionGroupMember& member,
        const n::NativeExecutionEvidence& execution, const ProjectNativeExecutionReceipt& native)
    {
        // 只读取原owner真实执行事件中的登记范围或精确映像入口页；不由API请求猜测写入内容。
        if (execution.kind != n::NativeExecutionKind::EnterAttempt || !execution.binding || member.owner.sampleId != sample ||
            execution.pid != member.site.pid || execution.processCreationFileTime != member.site.creationFileTime)
        {
            return;
        }
        const auto& binding = *execution.binding;
        SYSTEM_INFO system{}; // 同一页大小用于映像入口限界和共享读取器分段。
        GetSystemInfo(&system);
        const auto selectedRange = n::NativeExecutionPayloadRange(execution, system.dwPageSize);
        if (!selectedRange)
        {
            if (binding.explicitImageAddress && n::NativeExecutionAddressInBinding(binding, execution.instructionAddress))
                memoryIncomplete = true;
            return;
        }
        const auto& selected = *selectedRange; // 本次命中的原登记项；追加其它入口不改写此项的映像修订。
        const auto imageRevision = selected.imageRevision;
        // 载荷只消费本次原入口命中保存的代次；当前绑定或同址新准入不能回填原命中。
        const auto& hit = member.control.breakpointHit;
        const auto generation = hit && hit->address == execution.instructionAddress ? hit->mappingGeneration : 0;
        const n::ExecutionGroupSessionEntry displayed{member.owner, member.control}; // 完整原owner和同一Held快照。
        const n::NativeMappingSpan mappingRange{selected.base, selected.bytes}; // 缓存覆盖完整实际读取范围。
        const auto checked = group.CheckMapping(displayed, mappingRange, generation);
        const auto mappingFailure = [&](const n::NativeMappingCheckResult& result, const char* stage)
        {
            memoryIncomplete = true;
            memoryMappingFailure = V::makeObject({
                {"stage", V::makeString(stage)},
                {"backendInstanceId", V::makeString(member.owner.backendInstanceId)},
                {"eventSerial", V::makeString(std::to_string(execution.event.serial))},
                {"mappingGeneration", V::makeString(std::to_string(generation))},
                {"rangeBase", V::makeString(std::to_string(selected.base))},
                {"rangeBytes", V::makeString(std::to_string(selected.bytes))},
                {"qualification", V::makeUInt(static_cast<std::uint32_t>(result.decision.qualification))},
                {"reason", V::makeUInt(static_cast<std::uint32_t>(result.decision.reason))},
                {"error", V::makeUInt(result.win32Error ? result.win32Error : ERROR_INVALID_STATE)}});
        };
        if (!checked.decision.contentCacheEligible || !checked.contentKey)
        {
            mappingFailure(checked, "memory-payload-original-mapping-unqualified");
            return;
        }
        const PayloadKey key{member.owner.backendInstanceId, selected.base, selected.bytes,
            selected.allocationBase, imageRevision, generation}; // 同址、同页或同映像修订的新代均不借旧内容。
        if (const auto cached = memoryPayloads.find(key); cached != memoryPayloads.end())
        {
            if (cached->second.contentKey != checked.contentKey)
                mappingFailure(checked, "memory-payload-cache-identity-mismatch");
            return;
        }
        auto& payload = memoryPayloads.try_emplace(key).first->second; // 先占记录，异常后不重复读取或追加不明尾段。
        payload.range = selected;
        payload.imageBindingRevision = imageRevision;
        payload.mappingGeneration = generation;
        payload.contentKey = checked.contentKey;
        try
        {
            payload.execution = V::makeObject({
                {"sampleId", V::makeString(sample)}, {"backendInstanceId", V::makeString(member.owner.backendInstanceId)},
                {"eventSerial", V::makeString(std::to_string(execution.event.serial))},
                {"pid", V::makeUInt(execution.pid)},
                {"creationFileTime", V::makeString(std::to_string(execution.processCreationFileTime))},
                {"tid", V::makeUInt(execution.thread.tid)},
                {"threadCreationFileTime", V::makeString(std::to_string(execution.thread.creationTime))},
                {"instructionAddress", V::makeString(std::to_string(execution.instructionAddress))},
                {"mappingGeneration", V::makeString(std::to_string(generation))},
                {"mappingScope", V::makeString("owner-local")},
                {"observation", V::makeString(execution.kind == n::NativeExecutionKind::EnterAttempt
                    ? "execution-enter-attempt" : "instruction-completed")},
                {"stream", V::makeString("raw-native")},
                {"segmentOrdinal", V::makeString(std::to_string(native.ordinal))},
                {"recordSequence", V::makeString(std::to_string(native.raw.flushed->lastSequence))},
                {"sha256", V::makeString(native.sha256)}});
            if (!PrepareMemoryLane())
            {
                payload.stage = "memory-payload-archive-unavailable";
                payload.error = memoryArchiveStatus.nativeError ? memoryArchiveStatus.nativeError : ERROR_WRITE_FAULT;
                memoryIncomplete = true;
                return;
            }
            if (!system.dwPageSize)
            {
                payload.stage = "memory-payload-page-size-unavailable";
                payload.error = ERROR_NOT_SUPPORTED;
                memoryIncomplete = true;
                return;
            }
            const auto end = payload.range.base + payload.range.bytes; // 已核对无溢出的实际范围末端，不包含该地址。
            payload.error = ERROR_SUCCESS;
            // address始终指向下一段起点，连续推进至实际范围末端。
            for (auto address = payload.range.base; address < end;)
            {
                if (cancel.load())
                {
                    payload.stage = "memory-payload-cancelled";
                    payload.error = ERROR_OPERATION_ABORTED;
                    break;
                }
                const auto before = group.CheckMapping(displayed, mappingRange, generation);
                if (!before.decision.contentCacheEligible || before.contentKey != payload.contentKey)
                {
                    mappingFailure(before, "memory-payload-mapping-changed-before-read");
                    payload.stage = "memory-payload-mapping-changed-before-read";
                    payload.error = before.win32Error ? before.win32Error : ERROR_INVALID_STATE;
                    break;
                }
                memory::Plan plan; // 当前分段冻结的采样、强实例与绝对读取范围。
                plan.sampleId = sample;
                // created保留本段独立trackingEpoch的生成结果，失败时不启动读取。
                if (const auto created = ProjectStorage::NewId(plan.trackingEpoch); !created)
                {
                    payload.stage = "memory-payload-epoch-unavailable";
                    payload.error = created.nativeError ? created.nativeError : ERROR_GEN_FAILURE;
                    break;
                }
                // machineId/bootId仅为本轮sample-local标签，不代表实际系统机器或启动身份。
                plan.target.machineId = sample;
                plan.target.bootId = sample;
                plan.target.pid = execution.pid;
                plan.target.creationFileTime100ns = execution.processCreationFileTime;
                plan.target.processInstanceId = std::to_string(execution.pid) + ":" +
                    std::to_string(execution.processCreationFileTime);
                plan.range = {address, end - address}; // 读取实际剩余范围，不再按固定64页拆分或限额。
                plan.rounds.reset(); // 单次Capture自行Stop；不让轮数终态覆盖共享快照的完整读取判定。
                plan.authorizedOwnedProcess = true; // 仅来自本轮已授权集合的原owner，不接受历史或外来计划。
                const auto capture = group.CaptureMemory(displayed, plan, &cancel); // 原会话返回的逐页读取及读前后停点核对结果。
                const auto after = group.CheckMapping(displayed, mappingRange, generation);
                const bool mappingHeld = after.decision.contentCacheEligible && after.contentKey == payload.contentKey;
                if (!mappingHeld) mappingFailure(after, "memory-payload-mapping-changed-after-read");
                payload.heldAtBothChecks = (payload.chunks.empty() || payload.heldAtBothChecks) && capture.heldAtBothChecks;
                const auto* snapshot = capture.snapshot ? &*capture.snapshot : nullptr; // 借用本次实际快照，未进入读取时为空。
                const bool observedPages = snapshot && snapshot->round && !snapshot->round->pages.empty(); // 是否存在可归档的真实页观察。
                std::uint64_t capturedBytes = 0; // 本段完整成功页的原字节总数，不计缺口或填零。
                if (snapshot)
                {
                    for (const auto& page : snapshot->captured)
                    {
                        // page为完整成功捕获的页内子范围，字节已由共享读取器核验。
                        capturedBytes += page.bytes.size();
                    }
                    if (snapshot->round)
                    {
                        for (const auto& page : snapshot->round->pages)
                        {
                            // page保留成功或失败的真实访问范围，供整段覆盖统计使用。
                            payload.visitedBytes += page.sampledRange.length;
                        }
                    }
                }
                payload.capturedBytes += capturedBytes;
                ProjectMemorySnapshotReceipt receipt; // 本段写入、刷盘和同步回读核验的独立回执。
                ProjectResult written; // 本次归档调用的实际结果，与读取是否完整分别记录。
                if (observedPages)
                {
                    // 写入失败或异常后禁止越过坏尾；这条独立归档责任不改变原停止/恢复策略。
                    memoryAppendBlocked = true;
                    memoryArchiveStatus = ProjectStorage::Failure(ProjectError::IoError, "handoffMemoryWriteInterrupted");
                    if (memoryOrdinal == UINT64_MAX)
                    {
                        written = ProjectStorage::Failure(ProjectError::LimitExceeded, "handoffMemoryOrdinalLimit");
                    }
                    else
                    {
                        written = WriteProcessGroupMemorySnapshot(project, sample, memoryOrdinal + 1,
                            memoryPrevious, capture, receipt);
                        if (written && (!receipt.verified || !receipt.raw.flushed))
                        {
                            written = ProjectStorage::Failure(ProjectError::Corrupt, "handoffMemoryNotVerified");
                        }
                    }
                    memoryArchiveStatus = written;
                    if (written)
                    {
                        memoryOrdinal = receipt.ordinal;
                        memoryPrevious = receipt.raw.flushed->lastSequence;
                        memoryAppendBlocked = false;
                        payload.archivedBytes += receipt.capturedBytes;
                    }
                }
                payload.chunks.push_back(V::makeObject({
                    {"trackingEpoch", V::makeString(plan.trackingEpoch)},
                    {"rangeBase", V::makeString(std::to_string(plan.range.base))},
                    {"rangeBytes", V::makeString(std::to_string(plan.range.length))},
                    {"stage", V::makeString(capture.stage)}, {"error", V::makeUInt(capture.win32Error)},
                    {"outcome", V::makeString(!observedPages ? "not-read" : !capture.heldAtBothChecks ? "stop-changed" :
                        snapshot->completeRange ? "complete" : capturedBytes ? "partial" : "read-failed")},
                    {"readState", snapshot ? V::makeUInt(static_cast<std::uint32_t>(snapshot->status.state)) : V::makeNull()},
                    {"readIssueStage", snapshot ? V::makeUInt(static_cast<std::uint32_t>(snapshot->status.issue.stage)) : V::makeNull()},
                    {"readError", snapshot ? V::makeUInt(snapshot->status.issue.win32Error) : V::makeNull()},
                    {"observedPages", V::makeBool(observedPages)}, {"capturedBytes", V::makeString(std::to_string(capturedBytes))},
                    {"unavailablePages", snapshot ? V::makeUInt(snapshot->status.unavailablePages) : V::makeNull()},
                    {"completeRange", V::makeBool(snapshot && snapshot->completeRange)},
                    {"heldAtBothChecks", V::makeBool(capture.heldAtBothChecks)},
                    {"mappingGeneration", V::makeString(std::to_string(generation))},
                    {"mappingHeldAtBothChecks", V::makeBool(mappingHeld)},
                    {"archiveVerified", V::makeBool(observedPages && written && receipt.verified)},
                    {"archiveError", V::makeString(ProjectErrorName(written.error))},
                    {"archiveNativeError", V::makeUInt(written.nativeError)},
                    {"archiveDetail", V::makeString(written.detail)},
                    {"segmentOrdinal", receipt.ordinal ? V::makeString(std::to_string(receipt.ordinal)) : V::makeNull()},
                    {"lastSequence", receipt.raw.flushed ? V::makeString(std::to_string(receipt.raw.flushed->lastSequence)) : V::makeNull()},
                    {"sha256", receipt.verified ? V::makeString(receipt.sha256) : V::makeNull()}}));
                if (!written || !observedPages || !capture.heldAtBothChecks || !mappingHeld)
                {
                    payload.stage = !written ? "memory-payload-archive-failed" :
                        !capture.heldAtBothChecks ? "memory-payload-stop-not-held" :
                        !mappingHeld ? "memory-payload-mapping-changed-after-read" : "memory-payload-not-read";
                    payload.error = !written ? (written.nativeError ? written.nativeError : ERROR_WRITE_FAULT) :
                        !mappingHeld ? (after.win32Error ? after.win32Error : ERROR_INVALID_STATE) :
                        capture.win32Error ? capture.win32Error : snapshot && snapshot->status.issue.win32Error
                            ? snapshot->status.issue.win32Error : ERROR_PARTIAL_COPY;
                    break;
                }
                address += plan.range.length;
            }
            payload.completeRange = payload.capturedBytes == payload.range.bytes &&
                payload.archivedBytes == payload.range.bytes && payload.visitedBytes == payload.range.bytes &&
                payload.heldAtBothChecks && !payload.error;
            if (!payload.error)
            {
                payload.stage = payload.completeRange ? "memory-payload-complete" :
                    payload.archivedBytes ? "memory-payload-partial" : "memory-payload-read-failed";
                if (!payload.completeRange)
                {
                    payload.error = ERROR_PARTIAL_COPY;
                }
            }
        }
        catch (const std::bad_alloc&)
        {
            payload.stage = "memory-payload-allocation-failed";
            payload.error = ERROR_NOT_ENOUGH_MEMORY;
        }
        catch (...)
        {
            payload.stage = "memory-payload-extraction-interrupted";
            payload.error = ERROR_GEN_FAILURE;
        }
        memoryIncomplete = memoryIncomplete || !payload.completeRange;
    }
    // 映像失败不改变原事件恢复人；显式Continue/Close后，旧事件不再阻止后续事件自动推进。
    bool ImageFailureRetainsStop(const n::ExecutionGroupMember& member, const Transfer* retiring = nullptr) const
    {
        return !member.control.clean && std::any_of(transfers.begin(), transfers.end(), [&](const auto& transfer) {
            if (!transfer.imageExecution || transfer.stage != Admission::Done || !transfer.error ||
                transfer.trackingCancelled || transfer.admittedOwner != member.owner.backendInstanceId)
            {
                return false;
            }
            const bool originalEvent = transfer.imageFailureEvent && member.control.pending &&
                member.control.pending->event == *transfer.imageFailureEvent; // 原事件序号不跨下一次真实停点。
            const auto& pause = member.control.armedPause; // 失败可能早于主动下断到达，仍保留本请求的原暂停票据。
            const bool originalPause = transfer.ownPause && pause && !transfer.pauseRequestId.empty() &&
                pause->request.requestId == transfer.pauseRequestId &&
                (pause->state == n::NativeArmedPauseState::Pending || pause->state == n::NativeArmedPauseState::Held ||
                    pause->state == n::NativeArmedPauseState::RecoveryRequired);
            // 原已保存Hook在撤权后只归还自己的槽并释放同事件；该来源失败仍留档。
            // 其它失败来源和任何实际手动暂停票据继续保留原停点。
            return (originalEvent && &transfer != retiring) || originalPause;
        });
    }
    // 只消费原owner已经冻结的事实，不做条件、业务Continue或调用外部采集回调。
    bool DrainExceptionRecords(bool retry = false)
    {
        if (current.collectionId.empty()) return true;
        if (!SavePendingExecution(retry)) return false; // 原执行事务先归还同一lane，不允许任何新记录越段。
        if (!DrainImageLoadSources(retry, true)) return false;
        // 已准备异常事务拥有下一段；先完成它，再让新事实取得共享流水。
        if (pendingException && !DrainExceptionQueue(retry, true)) return false;
        const bool publishedOnly = !closing && !cancel.load() && !retry;
        if (publishedOnly && !group.ReadPublishedExceptionCoverage()) {
            nativePublicationPending = true;
            return true; // 明确等原发布，不把未发布/失败转成空队列或归档成功终态。
        }
        nativePublicationPending = false;
        const auto nextBefore = nativeOrdinal == UINT64_MAX ? UINT64_MAX : nativeOrdinal + 1;
        auto next = nextBefore;
        const bool stackDrained = stackInstructionArchive.DrainGroup(&project, sample, next, previousSequence,
            group, retry, closing && current.clean, !archiveStatus || nativeOrdinal == UINT64_MAX, publishedOnly);
        // 归档成功但ACK失败也可能已经推进；先保存真实游标，不能下轮重复使用原段号。
        if (next > nextBefore) nativeOrdinal = next - 1;
        if (!stackDrained) return false;
        if (!DrainExceptionQueue(retry)) return false;
        const bool imageDrained = DrainImageLoadSources(retry);
        if (imageDrained && closing && current.clean && !exceptionArchivePending && !pendingException &&
            stackInstructionArchive.ReadyToRelease() && imageLoadArchive.ReadyToRelease()) nativeFinalDrainConfirmed = true;
        return imageDrained;
    }

    bool DrainImageLoadSources(bool retry = false, bool pendingOnly = false)
    {
        if (pendingExecutionAppend) return false;
        const auto before = nativeOrdinal == UINT64_MAX ? UINT64_MAX : nativeOrdinal + 1;
        auto next = before; // shared归档API接收“下一个可用号”，nativeOrdinal保留“最近成功号”。
        // imageLoadsDrained：本轮映像装载归档是否全部写完（区别于成员 saved 计数）。
        const bool imageLoadsDrained = pendingOnly ? imageLoadArchive.ResumePending(&project, sample, next, previousSequence,
            retry, !archiveStatus || nativeOrdinal == UINT64_MAX) : imageLoadArchive.DrainGroup(&project, sample,
                next, previousSequence, group, retry, !archiveStatus || nativeOrdinal == UINT64_MAX,
                !closing && !cancel.load() && !retry);
        if (next > before) nativeOrdinal = next - 1; // 即使后一个owner失败，前面已验证的段也只推进一次。
        return imageLoadsDrained;
    }

    bool DrainExceptionQueue(bool retry, bool pendingOnly = false)
    {
        if (pendingExecutionAppend) return false;
        if (current.collectionId.empty()) return true;
        if (exceptionArchiveBlocked && !retry) return false;
        if (retry) exceptionArchiveBlocked = false;
        const bool publishedOnly = !closing && !cancel.load() && !retry && !pendingOnly;
        if (publishedOnly && !group.ReadPublishedExceptionCoverage()) {
            nativePublicationPending = true; exceptionArchivePending = true;
            return true; // 未发布不是空队列；保Pending，最终清退改走实际reader。
        }
        struct FailureLatch {
            bool& blocked;
            bool complete = false;
            ~FailureLatch() { if (!complete) blocked = true; }
        } latch{exceptionArchiveBlocked}; // 所有失败出口保留原事务，下一轮轮询只返回原错误。
        try
        {
            const auto refreshCoverage = [&]() {
                auto published = publishedOnly ? group.ReadPublishedExceptionCoverage() :
                    std::optional<std::vector<n::NativeExceptionCoverageSnapshot>>{};
                if (publishedOnly && !published) {
                    nativePublicationPending = true; exceptionArchivePending = true; return;
                }
                const auto snapshots = publishedOnly ? std::move(*published) : group.ReadExceptionCoverage();
                exceptionArchivePending = pendingException.has_value();
                for (const auto& snapshot : snapshots)
                {
                    exceptionArchivePending = exceptionArchivePending || snapshot.pendingRecords != 0;
                    const auto& coverage = snapshot.coverage; // 资源缺口独立于磁盘失败和控制恢复失败。
                    exceptionCoverageIncomplete = exceptionCoverageIncomplete || coverage.missingObservations ||
                        coverage.missingContinuations || coverage.firstError || coverage.counterOverflow;
                }
            };
            refreshCoverage();
            if (!archiveStatus)
            {
                if (exceptionArchivePending)
                    exceptionArchiveStatus = {ProjectError::RecoveryRequired, 0, "nativeExceptionPreviousAppendFailed"};
                latch.complete = !exceptionArchivePending;
                return latch.complete; // 执行写入坏尾也不能被异常新段越过。
            }
            if (!exceptionArchivePending)
            {
                exceptionArchiveStatus = {};
                latch.complete = true;
                return true;
            }
            const auto batches = group.ReadExceptionRecords(publishedOnly); // 只按发布的正水位取原事实；事实/ACK仍原owner。
            const auto savePending = [&]() {
                auto& pending = *pendingException; // 原项在ACK前一直由原队列和本事务共同持有。
                if (!pending.record || !pending.record->snapshot)
                {
                    exceptionArchiveStatus = {ProjectError::Corrupt, 0, "nativeExceptionMissingSnapshot"};
                    return false;
                }
                const auto& snapshot = *pending.record->snapshot;
                if (!pending.transaction.Prepared())
                {
                    if (nativeOrdinal == UINT64_MAX)
                    {
                        exceptionArchiveStatus = {ProjectError::LimitExceeded, 0, "nativeExceptionOrdinalOverflow"};
                        return false;
                    }
                    const auto image = processImages.find({snapshot.exception.pid, snapshot.processCreationTime});
                    const auto* predecessor = exceptionContext.Prepare(*pending.record); // 原事务准备前分配，失败不消费前序。
                    exceptionArchiveStatus = PrepareNativeExceptionAppend(project, nativeOrdinal + 1, previousSequence,
                        *pending.record, pending.transaction, stackRules.get(),
                        image == processImages.end() ? std::nullopt : image->second, predecessor);
                    if (!exceptionArchiveStatus) return false;
                }
                exceptionArchiveStatus = WriteNativeException(project, pending.transaction, pending.receipt);
                if (!exceptionArchiveStatus || !pending.receipt.verified || !pending.receipt.raw.flushed)
                {
                    if (exceptionArchiveStatus)
                        exceptionArchiveStatus = {ProjectError::RecoveryRequired, 0, "nativeExceptionReadbackUnconfirmed"};
                    return false;
                }
                if (!pending.chainAdvanced)
                {
                    nativeOrdinal = pending.receipt.ordinal;
                    previousSequence = pending.receipt.raw.flushed->lastSequence;
                    pending.chainAdvanced = true;
                }
                if (!group.AcknowledgeExceptionRecord(snapshot.owner, pending.record->key))
                {
                    exceptionArchiveStatus = {ProjectError::RecoveryRequired, 0, "nativeExceptionAcknowledgeFailed"};
                    return false; // 成功坐标保持，下次只确认同一原队首，不重复追加。
                }
                if (savedExceptionRecords != UINT64_MAX) ++savedExceptionRecords;
                exceptionContext.Commit(); // 只有原队首精确ACK成功才推进；失败重试复用已冻结正文和坐标。
                pendingException.reset();
                return true;
            };
            // 先恢复上次事务；本次批次可能仍含同一原项，精确键跳过已确认的那一份。
            std::shared_ptr<const n::NativeExceptionRecord> recovered;
            if (pendingException)
            {
                recovered = pendingException->record;
                if (!savePending()) return false;
            }
            if (pendingOnly)
            {
                refreshCoverage(); // 仅归还已冻结事务的lane，后续新异常让位于待写单步事实。
                exceptionArchiveStatus = {};
                latch.complete = true;
                return true;
            }
            for (const auto& batch : batches)
            {
                for (const auto& record : batch.records)
                {
                    if (recovered && record == recovered) continue;
                    pendingException.emplace(); // 任何准备/写入异常都保留原项和事务以供显式重试。
                    pendingException->record = record;
                    if (!savePending()) return false;
                }
            }
            refreshCoverage(); // ACK后只取真实水位；期间新增事件留到下轮，不能把旧批排空写成当前队列为空。
            exceptionArchiveStatus = {};
            latch.complete = true;
            return true;
        }
        catch (const std::bad_alloc&)
        {
            exceptionArchiveStatus = {ProjectError::IoError, ERROR_NOT_ENOUGH_MEMORY, "nativeExceptionDrainAllocationFailed"};
        }
        catch (...)
        {
            exceptionArchiveStatus = {ProjectError::IoError, 0, "nativeExceptionDrainInterrupted"};
        }
        exceptionArchivePending = true;
        return false;
    }

    // 原CREATE的真实入口停点独立于kind7的Ready终态；只允许精确初始强线程沿原延后链启动Agent。
    bool ColdCreatedEntryMatches(const Transfer& transfer, const n::ExecutionGroupMember& member,
        const n::NativeExecutionEvidence& execution) const
    {
        return transfer.processCreation && !transfer.trackingCancelled &&
            (transfer.stage != Admission::Done || !transfer.error) && !transfer.nativeProcessCreateConflict &&
            transfer.coldCreateEntryAddress && transfer.coldCreateEntryRevision &&
            transfer.admittedOwner == member.owner.backendInstanceId &&
            transfer.request.targetPid == execution.pid && transfer.request.targetCreation == execution.processCreationFileTime &&
            transfer.request.targetTid == execution.thread.tid &&
            transfer.request.targetThreadCreation == execution.thread.creationTime &&
            execution.kind == n::NativeExecutionKind::EnterAttempt && execution.binding &&
            execution.instructionAddress == transfer.coldCreateEntryAddress &&
            ImageRevision(*execution.binding, execution.instructionAddress) == transfer.coldCreateEntryRevision;
    }

    // Ready只允许归还本owner取得的一次挂起债；真实重投递仍须重新归档与发布线程范围。
    void ResumeReadyDeferredExecutions()
    {
        if (closing || cancel.load() || intent.paused) return;
        std::vector<n::NativeDeferredExecutionKey> release;
        for (const auto& member : current.members)
        {
            if (member.control.win32Error || member.control.firstRecoveryFailure ||
                !SourceReady(member.site.pid, member.site.creationFileTime) ||
                TargetPaused(member.site.pid, member.site.creationFileTime) ||
                !TrackingAllowed(member.site.pid, member.site.creationFileTime) ||
                retainedOwners.contains(member.owner.backendInstanceId) ||
                explicitExecutionOwners.contains(member.owner.backendInstanceId) ||
                ImageFailureRetainsStop(member) || (explicitTargets && explicitTargets->RetainsPause(member))) continue;
            const bool coldCreatedProcess = std::any_of(transfers.begin(), transfers.end(), [&](const auto& transfer) {
                return transfer.processCreation && transfer.coldCreateEntryAddress && !transfer.trackingCancelled &&
                    transfer.admittedOwner == member.owner.backendInstanceId &&
                    transfer.request.targetPid == member.site.pid && transfer.request.targetCreation == member.site.creationFileTime;
            });
            if (coldCreatedProcess && !captureScope->AgentScope(member.site.pid, member.site.creationFileTime)->Applied())
                continue; // 启动入口的原挂起不能只凭Ready或范围已发布就归还。
            for (const auto& receipt : member.control.deferredExecutions)
            {
                if (!receipt.deferred || !receipt.suspendOwned || !receipt.awaitingReplay ||
                    receipt.win32Error || receipt.firstError || receipt.key.owner != member.owner ||
                    receipt.key.pid != member.site.pid || receipt.key.processCreationTime != member.site.creationFileTime) continue;
                if (threadControl && (!threadControl->TrackingAllowed(receipt.key.pid, receipt.key.processCreationTime,
                    receipt.key.thread.tid, receipt.key.thread.creationTime) ||
                    threadControl->RetainsStop(receipt.key.pid, receipt.key.processCreationTime,
                        receipt.key.thread.tid, receipt.key.thread.creationTime, receipt.key.event))) continue;
                release.push_back(receipt.key); // 先冻结完整键，后续group回读不能使遍历引用失效。
            }
        }
        for (const auto& key : release)
        {
            if (cancel.load()) return;
            current = group.ResumeDeferredExecution(key);
            const auto member = std::find_if(current.members.begin(), current.members.end(), [&](const auto& value) {
                return value.owner == key.owner;
            });
            if (member == current.members.end() || !member->control.deferredExecution ||
                member->control.deferredExecution->key.event != key.event ||
                member->control.deferredExecution->win32Error)
            {
                if (!deferredExecutionError) deferredExecutionError = member != current.members.end() &&
                    member->control.deferredExecution && member->control.deferredExecution->win32Error
                        ? member->control.deferredExecution->win32Error : ERROR_INVALID_STATE;
            }
        }
    }

    bool SavePendingExecution(bool retry = false)
    {
        if (!pendingExecutionAppend) return true;
        if (ExecutionArchiveFatal()) return false; // 同一冻结的格式拒绝不可由重复写盘修复。
        if (!archiveStatus && !retry) return false;
        m::CaptureIntervalScope timing(workerTiming[1]);
        // appendItem：已冻结的待写原生执行项（区别于成员 pending 管道挂起标志）。
        auto& appendItem = *pendingExecutionAppend;
        const auto& member = appendItem.member;
        const auto* execution = &appendItem.execution;
        auto& receipt = appendItem.receipt;
        try {
            if ((appendItem.windowHook || (execution->binding && execution->binding->independentImageEntry)) && !appendItem.releaseReadbackPinned) {
                if (!group.RetainReleaseReadback({member.owner, member.control})) {
                    archiveStatus = {ProjectError::RecoveryRequired, 0, "windowHookReleaseReadbackNotRetained"};
                    if (firstExecutionArchiveFailure) firstExecutionArchiveFailure = archiveStatus;
                    return false;
                }
                appendItem.releaseReadbackPinned = true;
            }
            if (!appendItem.chainAdvanced && (nativeOrdinal == UINT64_MAX || nativeOrdinal + 1 != appendItem.ordinal ||
                previousSequence != appendItem.previous)) {
                archiveStatus = {ProjectError::RecoveryRequired, 0, "nativeExecutionFrozenCursorChanged"};
            } else if (!receipt.verified || !receipt.raw.flushed) {
                archiveStatus = WriteNativeExecution(project, member.owner, appendItem.ordinal, appendItem.previous,
                    member.control, receipt, appendItem.image, appendItem.windowHook ? &*appendItem.windowHook : nullptr,
                    appendItem.appendAttempted, &appendItem.appendAttempted, &nativeExecutionContinuation);
                if (archiveStatus && (!receipt.verified || !receipt.raw.flushed))
                    archiveStatus = {ProjectError::RecoveryRequired, 0, "nativeExecutionReadbackUnconfirmed"};
            } else archiveStatus = {};
            if (!archiveStatus) {
                if (firstExecutionArchiveFailure) firstExecutionArchiveFailure = archiveStatus;
                if (ExecutionArchiveFatal()) {
                    if (appendItem.releaseReadbackPinned) {
                        const auto key = std::make_pair(member.owner.backendInstanceId, execution->event.serial);
                        auto [position, inserted] = windowHookEntryReleases.try_emplace(key);
                        if (inserted) {
                            auto& entry = position->second;
                            entry.owner = member.owner; entry.execution = *execution; entry.source = appendItem.windowHook;
                            entry.readbackPinned = true; // 仅保原Close/Query/ACK账；entry证据仍为null。
                        }
                    }
                }
                return false;
            }
            if (!appendItem.chainAdvanced) {
                nativeOrdinal = receipt.ordinal;
                previousSequence = receipt.raw.flushed->lastSequence;
                ++saved;
                appendItem.chainAdvanced = true;
            }
            if (appendItem.imageWrite) {
                const auto& write = *appendItem.imageWrite;
                auto& progress = imageWrites[member.owner.backendInstanceId];
                if (progress.savedEvent != write.event) {
                    if (!progress.failure) {
                        if (const auto reason = progress.transactions.Check(write.write, write.event.serial, write.pid))
                            progress.failure = reason; // 不支持的原AV仍已strict保存，随后仅沿原Close恢复。
                        else progress.transactions.Commit(write.write, write.event.serial);
                    }
                    progress.savedEvent = write.event;
                    progress.continueAttempted = false;
                }
                progress.lastSaved = V::makeObject({{"sampleId", V::makeString(member.owner.sampleId)},
                    {"sessionId", V::makeString(member.owner.sessionId)}, {"epoch", V::makeString(member.owner.epoch)},
                    {"backendInstanceId", V::makeString(member.owner.backendInstanceId)},
                    {"pid", V::makeUInt(write.pid)}, {"creationFileTime", V::makeString(std::to_string(write.processCreationFileTime))},
                    {"eventSerial", V::makeString(std::to_string(write.event.serial))},
                    {"observation", V::makeString(write.write.completed ? "image-write-completed" : "image-write-before")},
                    {"segmentOrdinal", V::makeString(std::to_string(receipt.ordinal))},
                    {"recordSequence", V::makeString(std::to_string(receipt.raw.flushed->lastSequence))},
                    {"sha256", V::makeString(receipt.sha256)}});
                pendingExecutionAppend.reset();
                return true;
            }
            if (!appendItem.payloadAttempted) {
                appendItem.payloadAttempted = true; // 即使目录分配失败也不重复读取/追加不明尾段。
                try { ExtractMemoryPayload(member, *execution, receipt); }
                catch (...) { memoryIncomplete = true; }
            }
            // projectInfo：刚写入成功时项目应仍打开；防御性判空，项目已关闭时写空值，下游比对按不匹配处理。
            const auto* projectInfo = project.Info();
            observedEntries[member.owner.backendInstanceId] = V::makeObject({
                {"projectId", projectInfo != nullptr ? V::makeString(projectInfo->projectId) : V::makeNull()},
                {"sampleId", V::makeString(member.owner.sampleId)},
                {"sessionId", V::makeString(member.owner.sessionId)}, {"epoch", V::makeString(member.owner.epoch)},
                {"backendInstanceId", V::makeString(member.owner.backendInstanceId)},
                {"eventSerial", V::makeString(std::to_string(execution->event.serial))},
                {"groupId", V::makeString(execution->groupId)}, {"stopId", V::makeString(execution->stopId)},
                {"stateRevision", V::makeString(std::to_string(execution->stateRevision))},
                {"observedQpc", execution->observedQpc ? V::makeString(std::to_string(*execution->observedQpc)) : V::makeNull()},
                {"qpcFrequency", V::makeString(std::to_string(execution->qpcFrequency))},
                {"instructionAddress", V::makeString(std::to_string(execution->instructionAddress))},
                {"observation", V::makeString(execution->kind == n::NativeExecutionKind::EnterAttempt
                    ? "execution-enter-attempt" : "instruction-completed")},
                {"pid", V::makeUInt(execution->pid)},
                {"creationFileTime", V::makeString(std::to_string(execution->processCreationFileTime))},
                {"tid", V::makeUInt(execution->thread.tid)},
                {"threadCreationFileTime", V::makeString(std::to_string(execution->thread.creationTime))},
                {"segmentOrdinal", V::makeString(std::to_string(receipt.ordinal))},
                {"recordSequence", V::makeString(std::to_string(receipt.raw.flushed->lastSequence))},
                {"sha256", V::makeString(receipt.sha256)}});
            if (execution->mappingGeneration) {
                auto fields = *observedEntries.at(member.owner.backendInstanceId).asObject();
                fields.emplace_back("executionMapping", V::makeObject({{"scope", V::makeString("owner-local")},
                    {"generation", V::makeString(std::to_string(*execution->mappingGeneration))}}));
                observedEntries[member.owner.backendInstanceId] = V::makeObject(std::move(fields));
            }
            if (appendItem.windowHook || (execution->binding && execution->binding->independentImageEntry)) {
                const auto key = std::make_pair(member.owner.backendInstanceId, execution->event.serial);
                if (!windowHookEntryReleases.contains(key)) {
                    WindowHookEntryRelease entry;
                    entry.owner = member.owner; entry.execution = *execution;
                    entry.source = appendItem.windowHook;
                    entry.entry = observedEntries.at(member.owner.backendInstanceId);
                    windowHookEntryReleases.emplace(key, std::move(entry)); // 构造完才发布；分配失败沿原事务恢复。
                }
                auto& entry = windowHookEntryReleases.at(key);
                if (!entry.eventResolved) entry.readbackPinned = appendItem.releaseReadbackPinned;
            }
            observed[member.owner.backendInstanceId] = execution->event;
            if (DebugEntryTracks(member, *execution)) {
                auto& source = debugThreadEntries.at({member.owner.backendInstanceId, execution->thread.tid, execution->thread.creationTime});
                if (source.entryEvidence.isNull()) source.entryEvidence = observedEntries.at(member.owner.backendInstanceId);
            }
            for (auto& transfer : transfers) {
                if (transfer.windowHook || transfer.request.targetPid != execution->pid ||
                    transfer.request.targetCreation != execution->processCreationFileTime) continue;
                if (transfer.request.kind == static_cast<DWORD>(m::TransferHandoffKind::ThreadCreate)) continue;
                if (transfer.imageExecution && (transfer.admittedOwner != member.owner.backendInstanceId || !execution->binding ||
                    !TransferExecutionBindingMatches(transfer, *execution->binding))) continue;
                if (!member.control.breakpointHit || member.control.breakpointHit->mappingGeneration != transfer.mappingGeneration ||
                    CheckTransferMapping(transfer, member, false)) continue;
                const bool rangeRequest = transfer.request.kind == static_cast<DWORD>(m::TransferHandoffKind::ExecutableRegion) ||
                    transfer.request.kind == static_cast<DWORD>(m::TransferHandoffKind::ExecutableWritePrepare);
                auto& observation = rangeRequest ? transfer.rangeObservation : transfer.entryObservation;
                if (!observation.isNull()) continue;
                if (rangeRequest) {
                    if (!transfer.bytes || execution->instructionAddress < transfer.base ||
                        execution->instructionAddress - transfer.base >= transfer.bytes) continue;
                } else if (transfer.request.address != execution->instructionAddress) continue;
                observation = observedEntries.at(member.owner.backendInstanceId);
            }
            AssociateThreadExecutionEvidence(member, *execution);
            pendingExecutionAppend.reset();
            return true;
        } catch (const std::bad_alloc&) {
            archiveStatus = {ProjectError::IoError, ERROR_NOT_ENOUGH_MEMORY, "nativeExecutionAppendAllocationFailed"};
        } catch (...) {
            archiveStatus = {ProjectError::IoError, 0, "nativeExecutionAppendInterrupted"};
        }
        if (firstExecutionArchiveFailure) firstExecutionArchiveFailure = archiveStatus;
        return false;
    }
    // 只保存当前已持有事实；Close恢复调用不附加目标、不授范围、不触发业务或借用回调。
    bool ArchiveHeldExecutions()
    {
        for (const auto& member : current.members) {
            const auto execution = n::NativeExecutionFromOwnedStop(member.control);
            if (const auto write = n::NativeImageWriteFromOwnedStop(member.control)) {
                const auto savedWrite = imageWrites.find(member.owner.backendInstanceId); // 该owner的写停点归档进度。
                if (savedWrite != imageWrites.end() && savedWrite->second.savedEvent == write->event) continue;
                if (!archiveStatus) return false;
                if (nativeOrdinal == UINT64_MAX) {
                    archiveStatus = {ProjectError::LimitExceeded, 0, "nativeImageWriteOrdinalOverflow"};
                    return false;
                }
                PendingExecutionAppend newAppend; // 本次新冻结的写停点待写项。
                newAppend.member = member; newAppend.imageWrite = *write;
                const auto image = processImages.find({write->pid, write->processCreationFileTime});
                newAppend.image = image == processImages.end() ? std::nullopt : image->second;
                newAppend.ordinal = nativeOrdinal + 1; newAppend.previous = previousSequence;
                pendingExecutionAppend = std::move(newAppend);
                if (!SavePendingExecution()) return false;
                continue;
            }
            if (!execution && member.control.status == n::NativeControlStatus::Held && member.control.imageContentExecution) {
                // 原owner已形成完成来源，但消费契约不符；保留当前原快照及具体首错，不能静默跳过。
                if (archiveStatus) archiveStatus = {ProjectError::RecoveryRequired, ERROR_INVALID_DATA,
                    "nativeImageContentCompletionNotClassified"};
                if (firstExecutionArchiveFailure) firstExecutionArchiveFailure = archiveStatus;
                lastError = ERROR_INVALID_DATA;
                RecordContinueExclusion(member, "image-content-completion-not-classified");
                return false;
            }
            if (!execution) continue;
            if (!execution->imageContentExecution && threadControl && !threadControl->TrackingAllowed(execution->pid, execution->processCreationFileTime,
                execution->thread.tid, execution->thread.creationTime) && !threadControl->RetainsStop(execution->pid,
                    execution->processCreationFileTime, execution->thread.tid, execution->thread.creationTime,
                    execution->event) && !UnsavedWindowHookEntry(member)) continue; // 原Hook Held的保存责任不随撤权消失。
            AssociateThreadExecutionEvidence(member, *execution); // 原包可能晚于停点到达，复用已归档入口坐标关联。
            if (observed.contains(member.owner.backendInstanceId) &&
                observed.at(member.owner.backendInstanceId) == execution->event) continue;
            if (!archiveStatus) continue; // 写失败保留原事件和首错，不自动放行未保存停点。
            if (nativeOrdinal == UINT64_MAX)
            {
                archiveStatus = {ProjectError::LimitExceeded, 0, "nativeExecutionOrdinalOverflow"};
                continue;
            }
            const auto image = processImages.find({execution->pid, execution->processCreationFileTime}); // 原准入已采值。
            std::optional<NativeWindowHookSource> hookSource;
            for (const auto& transfer : transfers) {
                if (!WindowHookArchiveMatches(transfer, member, *execution)) continue;
                const auto& r = transfer.request;
                hookSource = NativeWindowHookSource{transfer.source, r.sourceTid, transfer.windowHook->hookId,
                    r.sourceCreation, r.sourceThreadCreation, transfer.sourceSession, r.operationId, r.requestedUtc,
                    transfer.windowHookLoadEvent};
                break; // Exactly one original owner/site belongs to this registration.
            }
            PendingExecutionAppend newAppend; // 本次新冻结的执行停点待写项。
            newAppend.member = member; newAppend.execution = *execution;
            newAppend.image = image == processImages.end() ? std::nullopt : image->second;
            newAppend.windowHook = hookSource; newAppend.ordinal = nativeOrdinal + 1; newAppend.previous = previousSequence;
            pendingExecutionAppend = std::move(newAppend); // 首次写入前冻结完整原项，失败后不能借新停点/新段。
            if (!SavePendingExecution()) return false;
        }
        return true;
    }
    void Observe()
    {
        m::CaptureIntervalScope timing(workerTiming[9]);
        // 输入原集合最新停点，按同一原事件去重写raw-native；失败保留现场与首错。
        if (current.collectionId.empty()) return;
        {
            m::CaptureIntervalScope queryTiming(workerTiming[3]); // 单独计量原集合回读耗时；外层 timing 计量整轮 Observe。
            current = group.QueryCachedWithoutCondition(); // 条件自动Continue不能绕过本轮用户暂停保留。
        }
        ApplyAgentLoaderIdentities(); // 原CREATE可能先到；注册原对象后才决定是否为其增加执行范围。
        // A LOAD_DLL and first DR hit may arrive between two polls; freeze its real binding before archiving that hit.
        for (auto& transfer : transfers) if (transfer.windowHook && !transfer.windowHookRevoked) AdvanceWindowHook(transfer);
        if (!DrainExceptionRecords()) {
            for (const auto& member : current.members) RecordContinueExclusion(member, "original-native-archive-drain-incomplete");
            return; // 未确认事务独占共享下一ordinal，执行写入不能越过它。
        }
        ObserveDebugThreadContinueResults(); // Close或原恢复路径的最近实际返回也保留原键，不借新事件。
        ObserveDebugThreadEntries(); // 原CREATE自己的来源档/ACK；不进入API Prepare，也不生成执行事件。
        ResumeReadyDeferredExecutions(); // 仅恢复原挂起债；本轮随后也只消费真实重投递事件。
        if (!ArchiveHeldExecutions()) {
            for (const auto& member : current.members) RecordContinueExclusion(member, "original-held-execution-archive-incomplete");
            return;
        }
        if (closing || cancel.load() || intent.paused)
        {
            for (const auto& member : current.members) RecordContinueExclusion(member,
                closing ? "capture-closing" : cancel.load() ? "capture-cancelled" : "global-pause");
            // 取消可能早于Close到达；只保存已持有事件，随后由Close恢复/脱离，不再开页或置TF。
            return;
        }
        // 追踪模式只在执行停点保存后沿原NX owner的TF/重设防路径继续，不伪造令牌。
        std::vector<n::ExecutionGroupSessionEntry> resume;
        std::vector<n::ExecutionGroupSessionEntry> defer;
        for (const auto& member : current.members) {
            const char* policyExclusion = TargetPaused(member.site.pid, member.site.creationFileTime) ? "target-pause" :
                member.control.stopReason == n::NativeStopReason::BreakpointException ? "application-breakpoint-policy" :
                retainedOwners.contains(member.owner.backendInstanceId) ? "user-retained-owner" :
                explicitExecutionOwners.contains(member.owner.backendInstanceId) ? "user-explicit-execution-site" :
                ImageFailureRetainsStop(member) ? "original-image-failure-retains-stop" :
                (explicitTargets && explicitTargets->RetainsPause(member)) ? "explicit-target-retains-pause" :
                !TrackingAllowed(member.site.pid, member.site.creationFileTime) ? "target-tracking-stopped" : nullptr;
            if (policyExclusion) { RecordContinueExclusion(member, policyExclusion); continue; }
            if (const auto write = n::NativeImageWriteFromOwnedStop(member.control)) {
                const auto savedWrite = imageWrites.find(member.owner.backendInstanceId); // 该owner的写停点归档进度。
                if (savedWrite != imageWrites.end() && savedWrite->second.savedEvent == write->event && !savedWrite->second.failure &&
                    !savedWrite->second.continueAttempted && n::OwnedExecutionGroup::CanContinueMember(member) &&
                    (!threadControl || !threadControl->RetainsStop(write->pid, write->processCreationFileTime,
                        write->thread.tid, write->thread.creationTime, write->event)))
                    resume.push_back({member.owner, member.control});
                continue; // 写后自身单步完成事实不进入取指/跨进程关联或自动线程授权。
            }
            const auto execution = n::NativeExecutionFromOwnedStop(member.control);
            const auto found = observed.find(member.owner.backendInstanceId);
            const bool windowHookEntry = execution && std::any_of(transfers.begin(), transfers.end(), [&](const auto& transfer) {
                return WindowHookTracks(transfer, member, *execution);
            });
            if (windowHookEntry && found != observed.end() && found->second == execution->event) {
                if (const auto* reason = SavedEntryPolicyExclusion(member, *execution)) {
                    RecordContinueExclusion(member, reason); continue;
                }
                if (!n::OwnedExecutionGroup::CanContinueMember(member)) {
                    RecordContinueExclusion(member, "original-continue-not-eligible"); continue;
                }
                resume.push_back({member.owner, member.control});
                continue; // 原group仍核完整授权/条件；未取得资格时保存首门，撤权退休另沿原责任释放。
            }
            if (execution) {
                if (auto* entry = WindowHookReleaseFor({member.owner, member.control}); entry && entry->source && !entry->submitAttempted) {
                    const char* reason = "window-hook-source-binding-unmatched";
                    for (const auto& transfer : transfers) if (WindowHookEntryMatches(transfer, member.owner, *execution)) {
                        reason = transfer.windowHookRevoked ? "window-hook-qualification-revoked" :
                            transfer.threadApiCallFailed ? "window-hook-original-call-failed" :
                            transfer.threadApiConflict ? "window-hook-original-call-conflict" : "window-hook-entry-not-selected";
                        break;
                    }
                    RecordContinueExclusion(member, reason);
                }
            }
            const bool coldCreatedEntry = execution && std::any_of(transfers.begin(), transfers.end(), [&](const auto& transfer) {
                return ColdCreatedEntryMatches(transfer, member, *execution);
            });
            // CREATE来源与API交接可以指向同一个真实入口。已确认的交接范围仍须走
            // Ready/重投递/线程scope链，不能被下方仅原生观察的CREATE放行分支截走。
            const bool automaticTransferEntry = execution && std::any_of(transfers.begin(), transfers.end(), [&](const auto& transfer) {
                return transfer.stage == Admission::Done && transfer.rangeAcknowledged && !transfer.error &&
                    !transfer.trackingCancelled && transfer.admittedOwner == member.owner.backendInstanceId &&
                    transfer.request.targetPid == execution->pid &&
                    transfer.request.targetCreation == execution->processCreationFileTime &&
                    (transfer.imageExecution ? transfer.request.address == execution->instructionAddress :
                        transfer.bytes && execution->instructionAddress >= transfer.base &&
                        execution->instructionAddress - transfer.base < transfer.bytes);
            });
            if (execution && execution->imageContentExecution) {
                // 内部内容TF与页写共用先归档后Continue责任，不扩大线程采集范围。
                if (found != observed.end() && found->second == execution->event &&
                    n::OwnedExecutionGroup::CanContinueMember(member) &&
                    (!threadControl || !threadControl->RetainsStop(execution->pid, execution->processCreationFileTime,
                        execution->thread.tid, execution->thread.creationTime, execution->event)))
                    resume.push_back({member.owner, member.control});
                continue;
            }
            if (execution && execution->kind == n::NativeExecutionKind::InstructionCompleted) continue; // 用户TF回执不归自动追踪消费。
            if (!coldCreatedEntry && !automaticTransferEntry && execution && execution->kind == n::NativeExecutionKind::EnterAttempt && DebugEntryTracks(member, *execution) &&
                found != observed.end() && found->second == execution->event && n::OwnedExecutionGroup::CanContinueMember(member) &&
                (!threadControl || (!threadControl->RetainsStop(execution->pid, execution->processCreationFileTime,
                    execution->thread.tid, execution->thread.creationTime, execution->event) &&
                    threadControl->TrackingAllowed(execution->pid, execution->processCreationFileTime,
                        execution->thread.tid, execution->thread.creationTime)))) {
                resume.push_back({member.owner, member.control});
                continue; // 仅原生入口跟踪，无Agent Ready/API采集承诺，不发布或扩大API scope。
            }
            if (execution && threadControl && threadControl->RetainsStop(execution->pid, execution->processCreationFileTime,
                execution->thread.tid, execution->thread.creationTime, execution->event)) continue; // 继续追踪不是用户Continue。
            if (execution && threadControl && !threadControl->TrackingAllowed(execution->pid, execution->processCreationFileTime,
                execution->thread.tid, execution->thread.creationTime))
            {
                // 仅原自动私有范围的进入事件可排空；用户单步、显式断点和未确认范围保持原停点。
                const bool automaticRange = execution->kind == n::NativeExecutionKind::EnterAttempt && execution->binding &&
                    execution->binding->rangeBytes && execution->binding->explicitPrivateAddress && member.control.pending &&
                    member.control.pending->exceptionCode == EXCEPTION_ACCESS_VIOLATION &&
                    member.control.stopReason == n::NativeStopReason::Breakpoint &&
                    std::any_of(transfers.begin(), transfers.end(), [&](const auto& transfer) {
                        return !transfer.imageExecution && transfer.stage == Admission::Done && !transfer.error &&
                            !transfer.trackingCancelled && transfer.admittedOwner == member.owner.backendInstanceId &&
                            transfer.request.targetPid == execution->pid && transfer.request.targetCreation == execution->processCreationFileTime &&
                            transfer.base && transfer.bytes && execution->instructionAddress >= transfer.base &&
                            execution->instructionAddress - transfer.base < transfer.bytes;
                    }); // 共享页仍会产生内部异常，此限制不能声明线程级原生设防已完全撤销。
                if (automaticRange && SourceReady(member.site.pid, member.site.creationFileTime) &&
                    n::OwnedExecutionGroup::CanContinueMember(member))
                {
                    resume.push_back({member.owner, member.control});
                }
                continue;
            }
            if (execution && execution->kind == n::NativeExecutionKind::EnterAttempt &&
                !SourceReady(member.site.pid, member.site.creationFileTime) &&
                (SourcePreparing(member.site.pid, member.site.creationFileTime) || coldCreatedEntry) &&
                found != observed.end() && found->second == execution->event &&
                n::OwnedExecutionGroup::CanContinueMember(member) && execution->binding &&
                member.control.pending &&
                execution->binding->rangeBytes && !execution->binding->writeWatchBytes &&
                !execution->binding->imageWritePages &&
                (coldCreatedEntry || automaticTransferEntry))
            {
                const auto attempted = deferredAttempts.find(member.owner.backendInstanceId);
                if (attempted == deferredAttempts.end() || attempted->second != execution->event)
                    defer.push_back({member.owner, member.control});
                continue; // 未Ready绝不走普通Continue；原owner还会核验真实NX及全部恢复责任。
            }
            if (execution && SourceReady(member.site.pid, member.site.creationFileTime) &&
                found != observed.end() && found->second == execution->event &&
                // 调试事件冻结同进程API生产线程；自动追踪不能等该线程先发送返回包才继续。
                // 原入口已归档，用户暂停/显式断点/线程范围仍由上方原资格判断保持。
                n::OwnedExecutionGroup::CanContinueMember(member))
            {
                if (coldCreatedEntry && !captureScope->AgentScope(execution->pid, execution->processCreationFileTime)->Applied())
                    continue; // 实际重投递仍独立核对已应用的进程范围，不能由出生线程入口分支提前放行。
                // 只使用已落盘的真实执行进入事件，不因写入/ThreadCreate请求猜测目标线程。
                // 原NX范围对其它线程同样设防，T2进入时复用同一owner并扩展强线程并集。
                if (!explicitTargets || !explicitTargets->AuthorizeAutomaticThread(execution->pid,
                    execution->processCreationFileTime, execution->thread.tid, execution->thread.creationTime))
                {
                    automaticThreadScopeIncomplete = true;
                    lastError = ERROR_INVALID_STATE;
                    continue; // 不能放行一个尚未取得采集范围的执行线程。
                }
                captureScope->SyncAgentScopes(); // 必须先发布到Agent可即时读取的范围，再继续本事件。
                if (!captureScope->AgentScope(execution->pid, execution->processCreationFileTime)->Published())
                {
                    automaticThreadScopeIncomplete = true;
                    lastError = ERROR_WRITE_FAULT;
                    continue; // 共享控制值或原会话发布失败，保留原停点等待清退。
                }
                resume.push_back({member.owner, member.control});
            }
        }
        // 归档和构造继续列表期间也可能收到取消；提交前再次检查，避免继续已经要求停止的采样。
        if (!resume.empty() && !cancel.load()) current = ContinueSavedEntries(resume, false);
        for (const auto& displayed : defer)
        {
            if (cancel.load() || closing) return;
            const auto& event = displayed.control.pending->event; // 上方真实EnterAttempt的原事件。
            deferredAttempts[displayed.owner.backendInstanceId] = event; // 分配先于原生副作用。
            current = group.DeferExecution(displayed);
            const auto member = std::find_if(current.members.begin(), current.members.end(), [&](const auto& value) {
                return value.owner == displayed.owner;
            });
            if (member == current.members.end() || !member->control.deferredExecution ||
                member->control.deferredExecution->key.event != event || !member->control.deferredExecution->deferred ||
                member->control.win32Error || member->control.firstRecoveryFailure ||
                member->control.deferredExecution->firstError)
            {
                if (!deferredExecutionError) deferredExecutionError = member != current.members.end() && member->control.win32Error
                    ? member->control.win32Error : ERROR_INVALID_STATE;
                continue; // 原事件及可能的恢复债保留，失败仅由显式恢复或Close处理。
            }
            // 事件已REPLY_LATER，故障线程仍挂起；此时才允许尚未启动的原Agent安装继续。
            const auto agent = EnsureExplicitAgent(displayed.control.pid, displayed.control.processCreationTime);
            if (agent && agent != ERROR_IO_PENDING && !deferredExecutionError) deferredExecutionError = agent;
        }
    }
    // 原执行事件已经由Observe保存后才清退；取消追踪不停止API来源和同采样归档。
    void ApplyMemberTracking()
    {
        m::CaptureIntervalScope timing(workerTiming[13]);
        if (closing || cancel.load()) return;
        for (auto& [key, state] : memberControls)
        {
            if (!state.accepted) continue;
            const auto findMember = [&]() { // current会随原owner操作替换，每次重新按强实例定位。
                return std::find_if(current.members.begin(), current.members.end(), [&](const auto& member) {
                    return member.site.pid == key.first && member.site.creationFileTime == key.second;
                });
            };
            auto found = findMember();
            if (found == current.members.end()) continue;
            if (state.cleanupPending)
            {
                for (auto& transfer : transfers) // 拒绝该实例在途准入，恢复账交给原owner.Close。
                {
                    if (transfer.stage != Admission::Done && transfer.request.targetPid == key.first &&
                        transfer.request.targetCreation == key.second)
                    {
                        CancelTrackingTransfer(transfer);
                    }
                }
                if (found->owner.backendInstanceId != state.retiredOwner)
                {
                    state.error = ERROR_INVALID_STATE;
                    state.stage = "member-tracking-owner-changed";
                    continue;
                }
                if (!found->control.clean && GetTickCount64() >= state.nextClose)
                {
                    if (UnsavedWindowHookEntry(*found)) { state.stage = "window-hook-entry-archive-retained"; continue; }
                    state.nextClose = GetTickCount64() + 500;
                    const auto owner = found->owner; // 原会话完整身份，不从PID重建控制票据。
                    CloseSavedMember(owner);
                    found = findMember();
                }
                if (found == current.members.end()) continue;
                state.error = found->control.win32Error;
                if (!found->control.clean)
                {
                    state.stage = "member-tracking-cleanup-pending";
                    continue;
                }
                state.cleanupPending = false;
                state.reopenPending = !found->control.firstRecoveryFailure;
                retainedOwners.erase(state.retiredOwner); // clean才结清用户保留，失败历史仍留在原回执。
            }
            if (found->control.firstRecoveryFailure)
            {
                state.error = found->control.firstRecoveryFailure->win32Error;
                state.stage = "member-control-recovery-failed";
                continue;
            }
            if (failedOwnerRecovery.contains(found->owner.backendInstanceId))
            {
                state.reopenPending = false;
                state.error = found->control.win32Error ? found->control.win32Error : ERROR_OPERATION_ABORTED;
                state.stage = "member-control-target-retired";
                continue; // 原失败清退不被继续追踪请求覆盖，不能重新授予故障实例准入。
            }
            if (!state.intent.tracking)
            {
                state.stage = "member-tracking-stopped";
                if (found->control.clean) state.appliedRevision = state.intent.revision;
            }
            else if (found->control.clean)
            {
                state.stage = state.reopenPending ? "member-tracking-awaiting-request" : "member-control-target-ended";
                if (state.reopenPending) state.appliedRevision = state.intent.revision;
            }
            else if (state.intent.paused)
            {
                state.stage = FullyHeld(found->control) ? "member-pause-held" : "member-pause-pending";
                if (FullyHeld(found->control)) state.appliedRevision = state.intent.revision;
            }
            else if (intent.paused)
            {
                state.stage = "member-resume-global-pause-retained";
                state.appliedRevision = state.intent.revision; // 只清除了成员自己的暂停意图，未消费全局责任。
            }
            else if (!retainedOwners.contains(found->owner.backendInstanceId))
            {
                state.stage = SourceReady(key.first, key.second) ? "member-tracking-active" : "member-tracking-readmission-pending";
                state.appliedRevision = state.intent.revision;
            }
            else state.stage = "member-resume-pending";
        }
    }

    // 每轮实际应用后发布typed快照。UI仅复制内存，不解析归档JSON，不调用owner或枚举现场。
    void PublishControlStates()
    {
        m::CaptureIntervalScope timing(workerTiming[10]);
        if (!control) return;
        std::vector<n::ExecutionGroupSessionEntry> entries;
        if (!closing && !cancel.load()) {
            for (const auto& member : current.members) {
                if (!member.control.clean && !(originalStopping && member.site.pid == sourcePid &&
                    member.site.creationFileTime == sourceCreation))
                    entries.push_back({member.owner, ControlSession(member.control)});
            }
        }
        control->PublishExecutionEntries(std::move(entries));
        std::vector<ApiTransferControl::MemberState> states;
        states.reserve(current.members.size() + memberControls.size());
        const auto requestFields = [&](ApiTransferControl::MemberState& state, const MemberControl* policy) {
            state.globalPauseRequested = intent.paused;
            state.globalRequestRevision = intent.revision;
            state.globalAppliedRevision = appliedControlRevision;
            if (!policy) return;
            state.requestRevision = policy->intent.revision;
            state.appliedRevision = policy->appliedRevision;
            state.memberPauseRequested = policy->intent.paused;
            state.trackingRequested = policy->intent.tracking;
            state.cleanupPending = policy->cleanupPending;
            state.awaitingRequest = policy->intent.tracking && policy->reopenPending;
            state.error = policy->error;
            state.stage = policy->stage;
        }; // 请求修订与实际应用修订分别发布，不借发布成功推断Held或附加。
        for (const auto& member : current.members)
        {
            ApiTransferControl::MemberState state;
            state.pid = member.site.pid;
            state.creationFileTime = member.site.creationFileTime;
            state.sampleId = member.owner.sampleId;
            state.sessionId = member.owner.sessionId;
            state.epoch = member.owner.epoch;
            state.backendInstanceId = member.owner.backendInstanceId;
            state.clean = member.control.clean;
            state.nativeError = member.control.win32Error;
            state.stage = member.control.stage ? member.control.stage : "member-control-unavailable";
            const auto policy = memberControls.find({state.pid, state.creationFileTime});
            requestFields(state, policy == memberControls.end() ? nullptr : &policy->second);
            const auto* applied = ControlFor(state.pid, state.creationFileTime); // 只有已认证请求改变实际暂停责任。
            const bool retired = failedOwnerRecovery.contains(member.owner.backendInstanceId) ||
                member.control.firstRecoveryFailure.has_value();
            const bool exited = member.control.retirement &&
                member.control.retirement->kind == n::NativeRetirementKind::ExitEventContinued;
            const bool identity = member.owner.sampleId == sample && !member.owner.sessionId.empty() &&
                !member.owner.epoch.empty() && !member.owner.backendInstanceId.empty() &&
                member.control.pid == state.pid && member.control.processCreationTime == state.creationFileTime;
            const bool nativeTracking = identity && member.attachAccepted && member.control.attached && !state.clean;
            const bool canReopen = applied && applied->reopenPending && state.clean && !exited &&
                SourceAuthenticated(state.pid, state.creationFileTime);
            state.active = started && !closing && !cancel.load() && !retired && !exited && identity &&
                !(originalStopping && state.pid == sourcePid && state.creationFileTime == sourceCreation) &&
                (nativeTracking || canReopen);
            state.tracking = nativeTracking; // 清退进行中仍可能附加，不能提前宣称已停止。
            state.held = !state.clean && member.control.status == n::NativeControlStatus::Held;
            state.heldComplete = FullyHeld(member.control);
            state.pausePending = member.control.armedPause &&
                member.control.armedPause->state == n::NativeArmedPauseState::Pending;
            const bool memberPaused = applied && applied->intent.paused;
            const bool requestedTracking = !applied || applied->intent.tracking;
            const bool cleanup = applied && applied->cleanupPending;
            state.canPause = state.active && nativeTracking && requestedTracking && !cleanup && !memberPaused &&
                n::OwnedExecutionGroup::CanPauseMember(member);
            state.canResume = state.active && nativeTracking && requestedTracking && !cleanup && memberPaused &&
                (state.heldComplete || state.pausePending || n::OwnedExecutionGroup::CanContinueMember(member));
            state.canStopTracking = state.active && nativeTracking && requestedTracking && !cleanup;
            state.canResumeTracking = state.active && applied && !requestedTracking && (cleanup || canReopen);
            if (member.control.firstRecoveryFailure && !state.error)
                state.error = member.control.firstRecoveryFailure->win32Error;
            if (!state.error) state.error = state.nativeError;
            if (state.active && state.heldComplete)
            {
                for (const auto& thread : member.control.frozenThreads)
                {
                    if (thread.tid && thread.creationTime)
                        state.heldThreads.push_back({thread.tid, thread.creationTime});
                }
            } // 只带原owner本次完整Held的强线程；运行态不沿用历史线程授予资格。
            states.push_back(std::move(state));
        }
        for (const auto& [key, policy] : memberControls)
        {
            if (std::any_of(current.members.begin(), current.members.end(), [&](const auto& member) {
                return member.site.pid == key.first && member.site.creationFileTime == key.second;
            })) continue;
            ApiTransferControl::MemberState state; // 未找到成员也发布typed拒绝，全部操作资格保持false。
            state.pid = key.first;
            state.creationFileTime = key.second;
            state.sampleId = sample;
            requestFields(state, &policy);
            states.push_back(std::move(state));
        }
        control->PublishMemberStates(std::move(states));
    }

    void RecoverFailedTargets()
    {
        m::CaptureIntervalScope timing(workerTiming[11]);
        // API来源失败只撤API资格；原观察owner的异常流不依赖Agent Ready。
        // 原owner确有恢复故障时仍沿同一成员清退，不能用API状态覆盖原生恢复责任。
        if (closing || current.collectionId.empty() || !archiveStatus) return;
        // 集合成员保留完整恢复责任，不能依赖会淘汰的最近准入窗口。
        // CloseMember会替换current；先冻结身份，再逐个回读对应成员。
        std::vector<n::OwnerIdentity> owners;
        for (const auto& member : current.members) owners.push_back(member.owner);
        for (const auto& owner : owners)
        {
            const auto member = std::find_if(current.members.begin(), current.members.end(), [&](const auto& entry) {
                return entry.owner.backendInstanceId == owner.backendInstanceId;
            });
            if (member == current.members.end() || owner.backendInstanceId.empty()) continue;
            if (ImageFailureRetainsStop(*member)) continue; // 回滚未确认也不能把失败转换变成自动Close/放行。
            const auto recovery = failedOwnerRecovery.find(owner.backendInstanceId); // 原身份的恢复责任不随准入记录淘汰。
            if (recovery != failedOwnerRecovery.end())
            {
                // 首次Close可能只提交恢复请求或返回可重试失败；沿同一会话继续，不能用“已请求”代替clean。
                const auto now = GetTickCount64(); // 仅限制重试频率，不改变恢复错误和原生票据。
                if (!member->control.clean && now >= recovery->second)
                {
                    recovery->second = now + 500;
                    CloseSavedMember(owner);
                }
                continue;
            }
            const auto pid = member->site.pid;
            const auto creation = member->site.creationFileTime;
            const auto source = sources.find({pid, creation});
            const bool sourceFailed = source != sources.end() &&
                source->second.creation == creation && source->second.failed;
            const auto imageWrite = imageWrites.find(owner.backendInstanceId);
            const bool ownerFailed = member->control.firstRecoveryFailure.has_value() ||
                (imageWrite != imageWrites.end() && imageWrite->second.failure);
            const bool admissionFailed = std::any_of(transfers.begin(), transfers.end(), [&](const auto& transfer) {
                return !transfer.windowHook && transfer.stage == Admission::Done && transfer.error && !transfer.trackingCancelled &&
                    transfer.request.targetPid == pid && transfer.request.targetCreation == creation;
            });
            const auto& native = member->control;
            const bool failedColdCreation = std::any_of(transfers.begin(), transfers.end(), [&](const auto& transfer) {
                return transfer.processCreation && ((transfer.stage == Admission::Done && transfer.error) || sourceFailed) &&
                    transfer.admittedOwner == owner.backendInstanceId && m::coldProcessCreate(transfer.request) &&
                    transfer.request.targetPid == pid && transfer.request.targetCreation == creation;
            });
            if (!ownerFailed && !failedColdCreation &&
                ((!admissionFailed && !sourceFailed) || SourceReady(pid, creation))) continue;
            const bool reliableObservation = member->site.observationOnly && member->attachAccepted &&
                native.attached && !native.clean && !native.retirement && !ownerFailed && !failedColdCreation && native.breakpoint &&
                (native.breakpoint->state == n::NativeBreakpointState::Installing ||
                    native.breakpoint->state == n::NativeBreakpointState::Armed || native.breakpoint->state == n::NativeBreakpointState::Held) &&
                (native.status == n::NativeControlStatus::Accepted || native.status == n::NativeControlStatus::Held ||
                    native.status == n::NativeControlStatus::Released);
            if (reliableObservation) {
                // 只停止失败的API控制器，不同步等被冻结的装载/卸钩线程；CREATE、异常、
                // 临时Hook站点和真实ACK/Continue继续由原owner推进，直到原退出或显式清退。
                if (sourceFailed && !source->second.stopping) {
                    source->second.stopping = true;
                    source->second.capture->Stop("ApiTransferHandoff::RecoverFailedTargets",
                        "failed-api-source-native-observation-retained", source->second.error);
                }
                continue;
            }
            const auto pendingTarget = std::any_of(transfers.begin(), transfers.end(), [&](const auto& other) {
                return other.stage != Admission::Done && other.request.targetPid == pid &&
                    other.request.targetCreation == creation;
            }); // 同一实例尚有准入在推进时，不撤掉其仍需使用的NX范围。
            if (pendingTarget && !failedColdCreation && !ownerFailed) continue;
            failedOwnerRecovery.emplace(owner.backendInstanceId, GetTickCount64() + 500);
            if (failedColdCreation && explicitTargets) explicitTargets->RetireCreatedProcessObservation(pid, creation);
            if (source != sources.end() && source->second.creation == creation)
            {
                // 先撤来源资格并通知停止，再撤NX/debug owner；不能同步等待被冻结的卸钩helper。
                source->second.stopping = true;
                source->second.capture->Stop("ApiTransferHandoff::RecoverFailedTargets",
                    failedColdCreation ? "cold-process-admission-failed" : ownerFailed ? "native-owner-failed" :
                    "target-admission-or-source-failed", source->second.error);
            }
            if (!member->control.clean) CloseSavedMember(owner);
        }
    }
    void Poll()
    {
        m::CaptureIntervalScope timing(workerTiming[0]);
        if (closing || cancel.load()) BeginProtectionCleanup();
        // 控制/范围先沿原owner更新；管道末尾仅有界排空已完成阶段，未完成立即返回原循环。
        DrainSources();
        StopOriginalOwner(); // 根API排空仍沿本循环推进原native恢复，不等待根控制器先返回。
        ApplyControl();
        PublishControlStates(); // 原owner先回读并发布，线程意图不能使用上一轮换代前资格。
        ApplyExecutionControl();
        if (threadControl) threadControl->Poll(current, closing || cancel.load()); // 排除先于本轮准入和自动Continue生效。
        if (explicitTargets) explicitTargets->AcceptSubmittedRequests(); // 已提交whole-process job先入原队列，再让自动来源取得owner。
        AdvanceTransfers();
        RestoreRequestPauses();
        Observe();
        ObserveWindowHookReleases();
        RetireWindowHooks(); // Observe saves any owned entry first; Close retains all original recovery obligations.
        ReleaseWindowHookFiles();
        if (kernelThreadSource && !closing && !cancel.load()) kernelThreadSource->Poll(); // 已Held原事件先归档，随后只做post-notify发现。
        if (explicitTargets) explicitTargets->Poll(); // 已持有入口先沿原writer归档，再推进自有入口清退/重开。
        ApplyMemberTracking(); // 已持有事件先落盘，再沿原owner清退单成员。
        RecoverFailedTargets(); // 已持有停点先归档，再沿原owner恢复；不借Continue伪造Agent就绪。
        if (explicitTargets) explicitTargets->RefreshScopes(); // 追踪/清退改变owner后立即按授权并集收口。
        if (!closing && !cancel.load()) for (auto& transfer : transfers) {
            if (transfer.processCreation && transfer.processObservationAuthorized && !transfer.processCreateArchiveConflict &&
                transfer.stage == Admission::Done && !transfer.error && SourceReady(transfer.request.targetPid, transfer.request.targetCreation) &&
                TrackingAllowed(transfer.request.targetPid, transfer.request.targetCreation) &&
                !captureScope->ThreadAuthorized(transfer.request.targetPid, transfer.request.targetCreation, 0, 0))
                BindCreatedProcessObservation(transfer); // 原强child仍活跃且用户已恢复，从新时刻开API观察窗口。
        }
        if (captureScope) captureScope->SyncAgentScopes();
        PublishControlStates(); // 发布本轮Bind/Resume/线程控制后的真实票据，不沿用操作前快照。
        PollPipe(closing || cancel.load()); // 根capture取消后仍沿原progress排空ASR1，不能等其sender先退出。
    }

    void PollPipe(bool cleanupOnly = false)
    {
        m::CaptureIntervalScope timing(workerTiming[12]);
        // 清退回复原ASR1和已登记保护调用；其它业务中止，不重新授执行资格。
        if (!started || pipe == INVALID_HANDLE_VALUE || (!cleanupOnly && (closing || cancel.load()))) return;
        // 一个连接最多Connect/Read/Reply/Release四次无等待推进；不能把已就绪的ACK再延后一整个owner/归档回合。
        // 不在此等待新IO或循环服务其它连接，原控制/停止意图仍先于每轮消息处理。
        for (unsigned step = 0; step < 4; ++step) {
            if (phase == Phase::Release) {
                // overlapped写完成只表示入管道，不能马上Disconnect丢掉尚未被Hook读取的ACK。
                DWORD available = 0;
                const bool connected = PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr) != FALSE;
                if (connected) {
                    if (GetTickCount64() - ioStarted < 15000) return;
                    PipeFailure(ERROR_TIMEOUT); // 已写回但客户端始终不归还连接，不能在终态默认为完整。
                } else {
                    const auto error = GetLastError();
                    if (error != ERROR_BROKEN_PIPE && error != ERROR_NO_DATA) PipeFailure(error);
                    // 仅完整Reply后的对端正常关闭可释放该连接；Read/Reply阶段的相同错误仍是真实失败。
                }
                DisconnectNamedPipe(pipe); Begin(Phase::Connect); return;
            }
            DWORD bytes = immediateBytes;
            if (pending) {
                if (WaitForSingleObject(io.hEvent, 0) != WAIT_OBJECT_0) {
                    if (GetTickCount64() - ioStarted < 15000 || phase == Phase::Connect) return;
                    CancelIoEx(pipe, &io);
                    DWORD ignored = 0; GetOverlappedResult(pipe, &io, &ignored, TRUE);
                    PipeFailure(ERROR_TIMEOUT);
                    pending = false; DisconnectNamedPipe(pipe); Begin(Phase::Connect); return;
                }
                const bool ok = GetOverlappedResult(pipe, &io, &bytes, FALSE) != FALSE;
                pending = false;
                if (!ok) { PipeFailure(GetLastError()); DisconnectNamedPipe(pipe); Begin(Phase::Connect); return; }
            } else if (!immediate) { Begin(Phase::Connect); return; }
            immediate = false;
            if (phase == Phase::Connect) { requestWire = {}; sectionReply = false; Begin(Phase::Read); }
            else if (phase == Phase::Read) {
                std::array<DWORD, 2> header{}; // 先读实际消息头；ASR1布局不通过旧kind/version解释。
                if (bytes >= sizeof(header)) std::memcpy(header.data(), &request, sizeof(header));
                sectionReply = bytes >= sizeof(header) && header[1] == m::kSectionReferenceTag;
                if (sectionReply)
                {
                    static_assert(sizeof(request) >= sizeof(m::SectionReferenceRequest));
                    m::SectionReferenceRequest reference{};
                    if (bytes == sizeof(reference)) std::memcpy(&reference, &request, sizeof(reference));
                    sectionResponse = PrepareSectionReference(reference, bytes, cleanupOnly);
                    Begin(Phase::Reply);
                    continue;
                }
                response = {};
                response.version = request.version < m::kTransferHandoffVersion ? request.version : m::kTransferHandoffVersion;
                if (!cleanupOnly) ++requests;
                try
                {
                    response.error = Prepare(bytes, cleanupOnly);
                }
                catch (const std::bad_alloc&)
                {
                    response.error = ERROR_NOT_ENOUGH_MEMORY; // owner仍留在集合内，清退沿原账继续。
                }
                catch (...)
                {
                    response.error = ERROR_GEN_FAILURE;
                }
                if (!cleanupOnly && response.error && response.error != ERROR_IO_PENDING && response.error != m::kTransferHandoffPaused) {
                    lastError = response.error;
                    ++rejected;
                    RecordRejectedRequest(request, prepareClient, prepareAuthenticated, prepareStage, response.error, false);
                }
                Begin(Phase::Reply);
            } else {
                if (bytes != (sectionReply ? sizeof(sectionResponse) : sizeof(response))) PipeFailure(ERROR_INVALID_DATA);
                phase = Phase::Release; ioStarted = GetTickCount64();
            }
        }
    }

    // 根来源先撤本进程的执行owner，再由原API控制器确认卸钩/EOF；其它进程来源继续原区间。
    void StopOriginalOwner()
    {
        if (!originalStopping || current.collectionId.empty()) return;
        if (std::any_of(current.members.begin(), current.members.end(), [&](const auto& value) {
            return value.site.pid == sourcePid && value.site.creationFileTime == sourceCreation && value.control.clean;
        })) return; // 同原owner已clean，不在其它来源继续采集时重复进入清退回读。
        current = group.QueryCachedWithoutCondition();
        const auto member = std::find_if(current.members.begin(), current.members.end(), [&](const auto& value) {
            return value.site.pid == sourcePid && value.site.creationFileTime == sourceCreation &&
                value.owner.sampleId == sample;
        });
        if (member != current.members.end() && !member->control.clean)
        {
            const auto owner = member->owner;
            CloseSavedMember(owner); // Close沿原恢复账撤保护/DR/事件，不伪造用户Continue或重建owner。
        }
    }
};

ApiTransferHandoff::ApiTransferHandoff(ProjectDocument& project, std::string sampleId,
    DWORD pid, std::uint64_t creation, const std::atomic_bool& cancel,
    const std::wstring& agentPath, SourcePacket onPacket, TargetDiscovered onTarget,
    std::shared_ptr<ApiTransferControl> control, bool automaticTransfers, ApiExplicitTargets::RootScope rootScope,
    std::shared_ptr<CaptureTargetScope> captureScope, const std::map<std::wstring, std::wstring>& rawOptions,
    bool holdBreakpointExceptions, bool captureKernelThreads)
    : impl_(std::make_unique<Impl>(project, std::move(sampleId), pid, creation, cancel, agentPath,
        std::move(onPacket), std::move(onTarget), std::move(control), rawOptions))
{
    impl_->automaticTransfers = automaticTransfers;
    impl_->holdBreakpointExceptions = holdBreakpointExceptions;
    impl_->captureScope = std::move(captureScope);
    auto* self = impl_.get();
    if (!self->captureScope) self->captureScope = std::make_shared<CaptureTargetScope>(); // API-only也需要真实线程排除账。
    self->threadControl = std::make_unique<ThreadControl>(self->control, self->captureScope,
        [self](DWORD pid, std::uint64_t creation) {
            // 继续追踪仅读取原来源实际Ready；缺来源明确失败，不在此处创建第二Agent采集。
            if (self->closing || self->cancel.load()) return DWORD{ERROR_OPERATION_ABORTED};
            if (pid == self->sourcePid && creation == self->sourceCreation)
                return static_cast<DWORD>(self->originalStopping || self->originalEnded ? ERROR_BROKEN_PIPE :
                    self->originalReady ? ERROR_SUCCESS : ERROR_IO_PENDING);
            const auto found = self->sources.find({pid, creation}); // 同一强进程的原采集来源。
            if (found == self->sources.end()) return DWORD{ERROR_NOT_READY};
            const auto& source = found->second; // 不装载、不重开、不改变来源生命周期。
            if (source.failed || source.ended || source.stopping)
                return DWORD{source.error ? source.error : ERROR_INVALID_STATE};
            return static_cast<DWORD>(self->SourceReady(pid, creation) ? ERROR_SUCCESS : ERROR_IO_PENDING);
        },
        [self](const ApiTransferControl::ThreadTarget& target, bool tracking) {
            const n::OwnerIdentity owner{target.sampleId, target.sessionId, target.epoch, target.backendInstanceId};
            const auto error = self->group.SetThreadTracking(owner, target.tid, target.threadCreation, tracking);
            self->current = self->group.QueryCachedWithoutCondition(); // 同owner回读，不在范围操作中消费停点。
            return error;
        });
    impl_->explicitTargets = std::make_unique<ApiExplicitTargets>(self->group, self->current, self->sample,
        self->cancel, self->control,
        [self](DWORD pid, std::uint64_t creation) { return self->EnsureExplicitAgent(pid, creation); },
        [self](DWORD pid, std::uint64_t creation) { return self->TrackingAllowed(pid, creation); },
        [self](DWORD pid, std::uint64_t creation) { return self->TargetPaused(pid, creation) || self->TargetRetained(pid, creation); },
        [self](const n::ExecutionGroupMember& member) {
            self->retiredMembers.push_back(member); // 原owner最终回执继续进入同一Handoff历史归档。
            const auto policy = self->memberControls.find({member.site.pid, member.site.creationFileTime});
            if (policy != self->memberControls.end() && policy->second.reopenPending &&
                policy->second.retiredOwner == member.owner.backendInstanceId)
            {
                policy->second.reopenPending = false; // 新job已由原集合提交，不能残留旧owner的待请求票据。
                policy->second.stage = "member-tracking-readmission-pending";
                self->observed.erase(member.owner.backendInstanceId);
                self->retainedOwners.erase(member.owner.backendInstanceId);
            }
        }, rootScope, self->captureScope,
        [self](const n::ExecutionGroupMember& member, std::uint64_t sourceReturnQpc) {
            // 仅读本Handoff当前显式停跟/恢复账；普通clean、失败清退或退出都不能自行触发重新附加。
            if (self->closing || self->cancel.load() || self->callbacksDetached || !self->automaticTransfers ||
                !self->TrackingAllowed(member.site.pid, member.site.creationFileTime) ||
                self->failedOwnerRecovery.contains(member.owner.backendInstanceId)) return false;
            const auto policy = self->memberControls.find({member.site.pid, member.site.creationFileTime});
            return policy != self->memberControls.end() && policy->second.accepted && policy->second.intent.tracking &&
                !policy->second.cleanupPending && policy->second.reopenPending && !policy->second.error &&
                policy->second.apiReadmissionAfterQpc && sourceReturnQpc > policy->second.apiReadmissionAfterQpc &&
                policy->second.retiredOwner == member.owner.backendInstanceId;
        }, [self](const n::OwnerIdentity& owner) { return self->CloseSavedMember(owner); }, holdBreakpointExceptions);
    if (automaticTransfers && captureKernelThreads)
    {
        self->kernelThreadSource = std::make_unique<KernelThreadSource>(self->project, self->sample,
            [self](const KSWORD_ARK_THREAD_NOTIFY_FACT& fact) { return self->KernelThreadEligible(fact); },
            [self](const KernelThreadAdmission& source) {
                return self->explicitTargets->SubmitKernelThread(source,
                    [self](const KSWORD_ARK_THREAD_NOTIFY_FACT& fact) {
                        return self->kernelThreadSource && self->kernelThreadSource->Available() && self->KernelThreadEligible(fact);
                    }); // 源丢失/停采/取消使未完成job沿原恢复账退出，已Ready目标不借源失效伪造退出。
            }, rootScope.pid, rootScope.processCreation, rootScope.wholeProcess,
            [self](const KSWORD_ARK_THREAD_NOTIFY_FACT& fact) {
                return self->explicitTargets->KernelThreadAdmissionState(fact); // 只读原job，不代为推进或Continue。
            }, [self](std::uint32_t pid, std::uint64_t creation, std::uint32_t tid, std::uint64_t threadCreation) {
                FILETIME currentUtc{}; // 当前来源资格检查时刻；旧通知准入仍单独使用原事实UTC。
                GetSystemTimePreciseAsFileTime(&currentUtc);
                const auto requestedUtc = (static_cast<std::uint64_t>(currentUtc.dwHighDateTime) << 32) |
                    currentUtc.dwLowDateTime; // 保持暂停后重开窗口的原时间语义。
                return !self->closing && !self->cancel.load() && self->captureScope &&
                    self->TrackingAllowed(pid, creation) && !self->TargetPaused(pid, creation) &&
                    self->captureScope->ThreadTrackingAllowed(pid, creation, tid, threadCreation) &&
                    (tid ? self->captureScope->ThreadAuthorized(pid, creation, tid, threadCreation) :
                        self->explicitTargets->AllowsAutomaticSource(pid, creation, 0, 0, requestedUtc)) &&
                    self->captureScope->ThreadHandoffAllowed(pid, creation, tid, threadCreation, requestedUtc) &&
                    (!tid || !self->threadControl || self->threadControl->TrackingAllowed(pid, creation, tid, threadCreation));
            }); // 保持原唯一owner/Agent/范围账，根A之外的目标只能来自实际通知。
    }
}
ApiTransferHandoff::~ApiTransferHandoff() { if (!CleanupTerminal()) Close("handoff-destructor"); }
bool ApiTransferHandoff::Start()
{
    auto& self = *impl_;
    if (!self.Start()) return false;
    try
    {
        const auto* environment = self.project.FrozenSamplingEnvironment(); // 与原采集writer共用捕获时环境，不再次观测。
        if (!environment || environment->machineId.empty() || environment->bootId.empty()) {
            self.sectionReferenceSetupError = ERROR_NOT_READY;
            self.sectionReferencesRetired = true;
            return true;
        }
        const auto* info = self.project.Info();
        if (!info) { self.sectionReferenceSetupError = ERROR_INVALID_STATE; self.sectionReferencesRetired = true; return true; }
        InitializeSectionReferences({info->projectId, self.sample, environment->machineId, environment->bootId});
    }
    catch (const std::bad_alloc&) { self.sectionReferenceSetupError = ERROR_NOT_ENOUGH_MEMORY; }
    catch (...) { self.sectionReferenceSetupError = ERROR_GEN_FAILURE; }
    if (!self.sectionReferencesInitialized) self.sectionReferencesRetired = true;
    return true; // 节身份不可用如实Unknown，不阻止已有普通采集。
}
void ApiTransferHandoff::Poll()
{
    if (impl_->callbacksDetached) return; // 解除借用后只允许显式Close恢复，不重新进入采集/归档。
    // 清信号必须先于读取任何owner快照：随后发布的事件留信号，之前发布的值由本轮消费。
    if (const auto event = NativePublicationEvent()) ResetEvent(event);
    impl_->Poll();
    impl_->PublishControlStates(); // 包括提前返回的原采集轮次，失败/取消后同步撤销当前资格。
    if (impl_->threadControl) impl_->threadControl->Poll(impl_->current, impl_->closing || impl_->cancel.load());
}
HANDLE ApiTransferHandoff::NativePublicationEvent() const noexcept { return impl_->group.PublicationEvent(); }
void ApiTransferHandoff::OriginalSourceImage(const std::optional<Evidence::CapturedProcessImage>& image)
{
    // 只接收原根实例；未知也登记，后续逐事件及交接重连不再为名称访问现场。
    if (!image || (image->pid == impl_->sourcePid && image->creationFileTime == impl_->sourceCreation))
    {
        impl_->processImages.try_emplace(std::make_pair(impl_->sourcePid, impl_->sourceCreation), image);
    }
}
void ApiTransferHandoff::InitializeSectionReferences(const Detection::SampleScope& scope)
{
    auto& self = *impl_;
    if (self.sectionReferencesInitialized || self.sectionReferencesRetired) return;
    const auto* info = self.project.Info();
    if (!self.started || !info || scope.projectId != info->projectId || scope.sampleId != self.sample ||
        scope.machineId.empty() || scope.bootId.empty())
    {
        self.sectionReferenceSetupError = ERROR_INVALID_DATA;
        return;
    }
    std::string domain;
    const auto created = ProjectStorage::NewId(domain); // 仅registry域是新随机标识，机器/启动身份必须来自可信原采样。
    if (!created)
    {
        self.sectionReferenceSetupError = created.nativeError ? created.nativeError : ERROR_GEN_FAILURE;
        return;
    }
    auto observedScope = scope; // 先完成所有可能分配；不能在receiver成功后因副本失败留下不一致初始化状态。
    const auto status = self.sectionReferences.Initialize(scope, domain, self.endpoint);
    self.sectionReferencesInitialized = status == ApiSectionAliasObjectStatus::Accepted;
    if (self.sectionReferencesInitialized) self.sectionReferenceScope = std::move(observedScope);
    self.sectionReferenceSetupError = self.sectionReferencesInitialized ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}
void ApiTransferHandoff::OriginalSourceProcess(HANDLE process)
{
    auto& self = *impl_;
    if (self.originalSectionProcess || self.closing || self.originalStopping || self.originalEnded) return;
    self.originalSectionProcess = self.CopySectionSource(process, self.sourcePid, self.sourceCreation);
}
void ApiTransferHandoff::AgentLoaderThread(m::CaptureAgentLoaderThread identity)
{
    if (impl_->closing || impl_->callbacksDetached) return;
    impl_->agentLoaders.push_back({std::move(identity)});
}
void ApiTransferHandoff::BindArchivedSectionMapPacket(DWORD sourcePid, std::uint64_t sourceCreation,
    const m::ApiMonitorEventPacket& packet, const Detection::EvidenceRef& evidence)
{
    auto& self = *impl_;
    if (!Evidence::DeclaresApiSectionMapReturn(packet)) return; // AASM1无实际offset，保持原历史解释，不生成新pin关联。
    const ApiSectionAliasMapKey key{sourcePid, sourceCreation, packet.sessionIdentity, packet.operationId};
    self.sectionReferenceMaps.insert(key);
    self.sectionReferenceHistoryDocument.reset();
    self.lastSectionReferenceMap = key;
    const auto admitted = self.AdmitSectionSource(sourcePid, sourceCreation, packet.sessionIdentity);
    const bool sourceAuthenticated = self.SourceAuthenticated(sourcePid, sourceCreation);
    bool processObservationAttempted = false;
    if (sourceAuthenticated && self.automaticTransfers)
    {
        processObservationAttempted = true;
        const auto observationError = self.SubmitSectionMapObservation(sourcePid, sourceCreation, packet, evidence);
        if (observationError && observationError != ERROR_ALREADY_EXISTS && !self.apiSectionMapObservationError)
            self.apiSectionMapObservationError = observationError;
    }
    if (admitted || !sourceAuthenticated)
    {
        auto& history = self.deferredSectionArchives[key];
        const auto prior = std::find_if(history.begin(), history.end(), [&](const auto& original) {
            return original.evidence == evidence && m::SameSectionReferencePacket(original.packet, packet);
        });
        if (prior == history.end())
            history.push_back({packet, evidence, false, processObservationAttempted}); // 引用与目的观察各自保留原提交状态。
        else if (processObservationAttempted) prior->processObservationAttempted = true;
        return;
    }
    // writer传原路由强身份和同一最终包；坏AASM2仍交receiver撤旧资格，不能降级借用旧成功。
    const auto association = self.sectionReferences.BindArchived(key, packet, evidence);
    self.sectionReferenceHistory.Archived(key, packet, evidence, association, self.sectionReferences);
    if (association.error) self.sectionReferenceSourceError = association.error;
}
void ApiTransferHandoff::BindArchivedThreadPacket(DWORD sourcePid, std::uint64_t sourceCreation,
    const m::ApiMonitorEventPacket& packet, const Detection::EvidenceRef& evidence)
{
    auto& self = *impl_;
    if (!self.automaticTransfers || sourcePid != packet.pid) return;
    const auto* info = self.project.Info();
    if (!info || evidence.projectId != info->projectId || evidence.sampleId != self.sample ||
        evidence.sourceId != "api-monitor-follow:" + std::to_string(packet.sessionIdentity) ||
        evidence.sourceEpoch.empty() || !evidence.raw || !evidence.raw->segmentOrdinal ||
        !evidence.raw->sequence || !evidence.sourceSequence || !*evidence.sourceSequence) return;
    if (Evidence::ReadApiProcessCreateFields(packet) || Evidence::ReadApiNativeProcessCreateFields(packet)) {
        const auto key = std::tuple{sourcePid, sourceCreation, packet.operationId};
        if (!packet.operationId) return;
        const auto [position, inserted] = self.processCreateArchives.try_emplace(key, Impl::ProcessCreateArchive{packet, evidence});
        if (!inserted && (std::memcmp(&position->second.packet, &packet, sizeof(packet)) || position->second.evidence != evidence))
            position->second.conflict = true;
        for (auto& transfer : self.transfers) if (transfer.processCreation && transfer.source == sourcePid &&
            transfer.request.sourceCreation == sourceCreation && transfer.request.operationId == packet.operationId)
            self.BindCreatedProcessObservation(transfer);
        return;
    }
    const auto processTarget = ReadApiProcessObservationTarget(packet, sourceCreation);
    if (processTarget && processTarget->kind == ApiProcessObservationKind::MemoryWrite) {
        if (self.closing || self.cancel.load() || self.callbacksDetached || !self.explicitTargets ||
            !self.SourceAuthenticated(sourcePid, sourceCreation)) return;
        const ApiExplicitTargets::ApiProcessObservation source{packet, sourceCreation, evidence,
            processTarget->pid, processTarget->creation};
        if (!self.ApiProcessObservationEligible(source)) return;
        const auto error = self.explicitTargets->SubmitApiProcess(source,
            [state = &self](const ApiExplicitTargets::ApiProcessObservation& original) {
                return state->ApiProcessObservationEligible(original);
            });
        if (error && error != ERROR_ALREADY_EXISTS && !self.apiWriteObservationError)
            self.apiWriteObservationError = error;
        return;
    }
    const auto returned = ReadApiTransferThreadReturn(packet);
    if (Evidence::ReadApiWindowHookFields(packet)) {
        self.RecordWindowHookPacket(sourcePid, sourceCreation, packet, &evidence);
        return;
    }
    if (!returned) return;
    const auto prior = packet.operationId ? std::find_if(self.transfers.begin(), self.transfers.end(), [&](const auto& transfer) {
        return transfer.source == sourcePid && transfer.request.sourceCreation == sourceCreation &&
            transfer.request.operationId == packet.operationId &&
            transfer.request.kind == static_cast<DWORD>(returned->kind);
    }) : self.transfers.end();
    if (prior != self.transfers.end()) {
        // 原调用前事务必须消费同一writer的strict坐标。终批可晚于Stop/Close/DetachCallbacks；
        // 此处只补原历史/冲突及已冻结native的关联，不重新附加、授scope或继续任何停点。
        self.RecordThreadApiEvidence(sourcePid, sourceCreation, packet, &evidence);
        // 调用前设防失败不抹掉随后成功的原API返回。只观察复用已有强线程准入，
        // 不把失败ACK改成成功，不补认执行，不重试设防或替换尚有恢复责任的owner。
        if (prior->stage != Impl::Admission::Done || !prior->error || prior->threadApiConflict ||
            prior->trackingCancelled || prior->threadApiArchive != evidence) return;
    }
    if (self.closing || self.cancel.load() || self.callbacksDetached || !self.explicitTargets ||
        !self.SourceAuthenticated(sourcePid, sourceCreation) || !self.TrackingAllowed(sourcePid, sourceCreation) ||
        !ReadApiTransferObservationTarget(packet, sourceCreation)) return;
    const ApiExplicitTargets::ApiThreadObservation source{packet, sourceCreation, evidence};
    if (!self.ApiThreadObservationEligible(source)) return;
    const auto error = self.explicitTargets->SubmitApiThread(source,
        [state = &self](const ApiExplicitTargets::ApiThreadObservation& original) {
            return state->ApiThreadObservationEligible(original);
        });
    if (error && error != ERROR_ALREADY_EXISTS && !self.apiThreadObservationError) self.apiThreadObservationError = error;
}

void ApiTransferHandoff::OriginalSourceReady(std::uint64_t session, std::uint64_t coverageRevision)
{
    if (impl_->closing || impl_->originalStopping || impl_->originalEnded || !session || !coverageRevision) return;
    impl_->originalSession = session;
    impl_->originalRevision = coverageRevision;
    impl_->originalReady = true;
    (void)impl_->AdmitSectionSource(impl_->sourcePid, impl_->sourceCreation, session);
}
void ApiTransferHandoff::OriginalSourceFinished()
{
    impl_->originalEnded = true;
    impl_->RetireSectionSource(impl_->sourcePid, impl_->sourceCreation, impl_->originalSession);
}
void ApiTransferHandoff::OriginalSourceStopping()
{
    auto& self = *impl_;
    if (self.originalStopping) return;
    std::exception_ptr failure;
    const auto attempt = [&](auto&& action) {
        try { action(); }
        catch (...) { if (!failure) failure = std::current_exception(); }
    }; // 归档或显示异常不能跳过原native清退；首个异常仍交回共享capture独立记录。
    attempt([&] {
        self.protectionCleanupSources.emplace(self.sourcePid, self.sourceCreation); // 先拒绝根的新业务，只接受原调用结账。
        FILETIME utc{};
        LARGE_INTEGER qpc{}, frequency{};
        GetSystemTimePreciseAsFileTime(&utc);
        QueryPerformanceCounter(&qpc);
        QueryPerformanceFrequency(&frequency);
        self.originalAdmissionClosedUtc = (static_cast<std::uint64_t>(utc.dwHighDateTime) << 32) | utc.dwLowDateTime;
        self.originalAdmissionClosedQpc = qpc.QuadPart > 0 ? static_cast<std::uint64_t>(qpc.QuadPart) : 0;
        self.originalStopQpcFrequency = frequency.QuadPart > 0 ? static_cast<std::uint64_t>(frequency.QuadPart) : 0;
        const auto drainStarted = GetTickCount64();
        bool pending = false;
        do {
            pending = self.PollProtectionCleanup(self.sourcePid, self.sourceCreation);
            if (pending && GetTickCount64() - drainStarted < 10000) Sleep(5);
        } while (pending && GetTickCount64() - drainStarted < 10000);
        if (pending) ++self.protectionCleanupTimeouts; // 超时保留原债，不猜保护、不伪造失败返回、不先Close。
    });
    self.originalStopping = true;
    FILETIME utc{};
    LARGE_INTEGER qpc{};
    GetSystemTimePreciseAsFileTime(&utc);
    QueryPerformanceCounter(&qpc);
    self.originalAuthenticationRevokedUtc = (static_cast<std::uint64_t>(utc.dwHighDateTime) << 32) | utc.dwLowDateTime;
    self.originalAuthenticationRevokedQpc = qpc.QuadPart > 0 ? static_cast<std::uint64_t>(qpc.QuadPart) : 0;
    attempt([&] { self.RetireSectionSource(self.sourcePid, self.sourceCreation, self.originalSession); });
    attempt([&] { if (!self.callbacksDetached) self.Observe(); });
    attempt([&] { self.StopOriginalOwner(); });
    attempt([&] { self.DrainExceptionRecords(); }); // 根owner清退产生的末次应用异常和Continue也须保留。
    attempt([&] { if (self.threadControl) self.threadControl->Poll(self.current, self.closing || self.cancel.load()); });
    attempt([&] { self.PublishControlStates(); });
    if (failure) std::rethrow_exception(failure);
}
void ApiTransferHandoff::DetachCallbacks() noexcept
{
    impl_->callbacksDetached = true;
    impl_->onPacket = {};
    impl_->onTarget = {};
}
bool ApiTransferHandoff::CleanupTerminal() const
{
    if (CleanupComplete()) return true;
    const auto& self = *impl_;
    // 格式失败仍保留冻结候选、未归档队列和失败码。只有全部真实资源/事件及原Query/ACK
    // 已归还后才允许worker失败终态；绝不把未完成的final drain或归档声明成成功。
    return self.ExecutionArchiveFatal() && self.closing && self.pipe == INVALID_HANDLE_VALUE &&
        (self.current.collectionId.empty() || self.current.clean) && !self.WindowHookReleasesPending() &&
        std::all_of(self.transfers.begin(), self.transfers.end(), [](const auto& transfer) {
            return !transfer.windowHook || transfer.windowHookCleanupComplete;
        }) && self.sectionReferences.PendingReferenceCount() == 0 &&
        (!self.threadControl || self.threadControl->Clean()) &&
        (!self.explicitTargets || !self.explicitTargets->HasPending()) &&
        std::all_of(self.sources.begin(), self.sources.end(), [](const auto& entry) {
            return entry.second.capture->CleanupComplete();
        });
}
bool ApiTransferHandoff::CleanupComplete() const
{
    const auto& self = *impl_;
    return self.closing && self.pipe == INVALID_HANDLE_VALUE &&
        !self.pendingExecutionAppend && !self.WindowHookReleasesPending() &&
        (self.current.collectionId.empty() || self.nativeFinalDrainConfirmed) &&
        std::all_of(self.transfers.begin(), self.transfers.end(), [](const auto& transfer) {
            return !transfer.windowHook || transfer.windowHookCleanupComplete;
        }) &&
        self.sectionReferences.PendingReferenceCount() == 0 &&
        (self.current.collectionId.empty() || self.current.clean) &&
        !self.exceptionArchivePending && !self.pendingException && self.exceptionArchiveStatus &&
        (self.current.collectionId.empty() || self.stackInstructionArchive.ReadyToRelease()) &&
        (self.current.collectionId.empty() || self.imageLoadArchive.ReadyToRelease()) &&
        (!self.threadControl || self.threadControl->Clean()) &&
        (!self.explicitTargets || !self.explicitTargets->HasPending()) &&
        std::all_of(self.sources.begin(), self.sources.end(), [](const auto& entry) {
            return entry.second.capture->CleanupComplete();
        });
}
void ApiTransferHandoff::Close(const char* reason)
{
    auto& self = *impl_;
    const bool firstClose = !self.closing;
    if (firstClose) self.closeReason = reason;
    const auto closeStarted = GetTickCount64(); // 线程控制、来源和native清退共用一次总等待预算。
    constexpr ULONGLONG closeBudgetMs = 10000;
    self.closeWaitTimedOut = false;
    self.nativeMemberCloses.clear(); // 只有新的显式Close允许重试原成员恢复，内部轮询不重发。
    if (firstClose && self.captureScope) self.captureScope->Snapshot();
    self.closing = true;
    self.BeginProtectionCleanup();
    if (firstClose && self.kernelThreadSource) self.kernelThreadSource->Close();
    self.sectionReferenceHistoryDocument.reset();
    self.sectionReferences.RetireAll();
    self.sectionReferencesRetired = true; // 先撤所有候选；原管道保留到源sender清退，以回复原票据终态。
    if (self.explicitTargets) self.explicitTargets->BeginClose(); // 先撤自有未放行线程，再统一恢复原owner。
    if (self.control) self.control->DeactivateMembers(); // 等待清退前立即撤资格，迟到结果不得恢复active。
    for (auto& transfer : self.transfers) {
        if (transfer.windowHook) self.RevokeWindowHook(transfer, "window-hook-capture-closing");
        else if (transfer.stage != Impl::Admission::Done && !transfer.imageProtection) self.Finish(transfer, ERROR_OPERATION_ABORTED);
    }
    bool protectionPending = false;
    do {
        protectionPending = self.PollProtectionCleanup();
        if (protectionPending && GetTickCount64() - closeStarted < closeBudgetMs) Sleep(5);
    } while (protectionPending && GetTickCount64() - closeStarted < closeBudgetMs);
    if (protectionPending) ++self.protectionCleanupTimeouts;
    self.StopCleanupSources(); // 未决保护调用仍需原sender提交真实终态，不能提前卸钩。
    // 首次与恢复都先完成冻结事务，再保存当前Held；恢复不调用Observe或借用回调。
    if (!self.current.collectionId.empty()) self.current = self.group.QueryCachedWithoutCondition();
    if (self.DrainExceptionRecords(true)) self.ArchiveHeldExecutions();
    if (self.threadControl) self.threadControl->Poll(self.current, true); // 原owner尚保留停点时先归还线程自有挂起。
    std::vector<n::OwnerIdentity> deferredMemberCloses;
    for (const auto& member : self.current.members)
        if (!member.control.clean && (self.UnsavedWindowHookEntry(member) || self.ProtectionCleanupPending(member)))
            deferredMemberCloses.push_back(member.owner);
    self.CloseNativeMembers(); // 未保存的Hook入口保原停点，其它成员独立清退。
    self.DrainExceptionRecords(); // 本次Close已用过一次显式恢复，内部轮询不反复重试失败事务。
    self.ObserveDebugThreadContinueResults();
    if (self.explicitTargets) self.explicitTargets->Poll(); // 统一Close已提交后再结清目标，不逐job重复Close同一成员。
    for (auto& [instance, source] : self.sources) source.capture->RetryCleanup();
    const auto waiting = [&] {
        return (!self.current.collectionId.empty() && !self.current.clean) || self.WindowHookReleasesPending() ||
            (self.threadControl && !self.threadControl->Clean()) ||
            (self.explicitTargets && self.explicitTargets->HasPending()) ||
            std::any_of(self.sources.begin(), self.sources.end(), [](const auto& entry) {
                return !entry.second.capture->Finished() || entry.second.draining || !entry.second.ended;
            });
    };
    do {
        // 至少排空一次终批；归档若在这一轮完成，仍在本次预算内接上原成员清退。
        self.DrainSources(!firstClose); // 首次沿原writer保存尾包；恢复不调用已交还的借用回调。
        self.PollProtectionCleanup();
        self.StopCleanupSources(); // 排空后才撤该来源，超时保留原调用、owner和管道。
        if (!self.current.collectionId.empty()) self.current = self.group.QueryCachedWithoutCondition();
        if (self.DrainExceptionRecords()) self.ArchiveHeldExecutions();
        for (auto it = deferredMemberCloses.begin(); it != deferredMemberCloses.end();) {
            const auto* member = self.DebugMember(*it);
            if (member && member->control.clean) it = deferredMemberCloses.erase(it);
            else if (self.CloseSavedMember(*it)) it = deferredMemberCloses.erase(it);
            else ++it; // 原归档仍未成功时保留；成功后只补交一次原成员Close。
        }
        self.ObserveWindowHookReleases();
        self.DrainExceptionRecords(); // 成员Close产生的末次事实先排空，再判断联合终态。
        self.ObserveDebugThreadContinueResults();
        if (self.threadControl) self.threadControl->Poll(self.current, true);
        if (self.explicitTargets) self.explicitTargets->Poll();
        if (!self.current.collectionId.empty()) self.current = self.group.QueryCachedWithoutCondition(); // 回读末次ACK和原Close结果。
        self.ObserveWindowHookReleases();
        // 末次回读可能首次确认全部owner已clean；必须用该真实终态再排空原队列/ACK，
        // 才能由既有Drain门确认nativeFinalDrain。不能退出后把已就绪的终态永远留待再次stop。
        self.DrainExceptionRecords();
        if (waiting() && GetTickCount64() - closeStarted < closeBudgetMs) Sleep(5);
    } while (waiting() && GetTickCount64() - closeStarted < closeBudgetMs);
    self.closeWaitTimedOut = waiting() && GetTickCount64() - closeStarted >= closeBudgetMs;
    // 超时仍保原对象、pipe和writer；本轮最后排空已在上面的同预算清退循环中完成。
    for (auto& [key, state] : self.memberControls)
    {
        if (!state.accepted) continue;
        const auto member = std::find_if(self.current.members.begin(), self.current.members.end(), [&](const auto& item) {
            return item.site.pid == key.first && item.site.creationFileTime == key.second;
        }); // 结束时仅整理原owner最终状态，不再发布暂停/继续或恢复准入。
        state.reopenPending = false;
        state.cleanupPending = member != self.current.members.end() && !member->control.clean;
        state.stage = state.cleanupPending ? "member-control-session-cleanup-pending" : "member-control-session-closed";
        state.error = member == self.current.members.end() ? ERROR_NOT_FOUND : member->control.win32Error;
    }
    self.ReleaseWindowHookFiles();
    self.PublishControlStates(); // 最终clean与错误保留，ApiTransferControl已关闭故不会再授予资格。
    if (self.explicitTargets) self.explicitTargets->Poll(); // 原group已清退后释放未执行的自有分配。
    if ((self.current.collectionId.empty() || self.current.clean) &&
        std::all_of(self.sources.begin(), self.sources.end(), [](const auto& entry) {
        return entry.second.capture->CleanupComplete(); })) self.ClosePipe();
    if (self.current.clean) for (auto& loader : self.agentLoaders) {
        loader.identity.process.reset(); loader.identity.thread.reset();
    }
}
m::InjectionEndpoint ApiTransferHandoff::Endpoint() const { return impl_->started ? impl_->endpoint : m::InjectionEndpoint{}; }
bool ApiTransferHandoff::Incomplete() const
{
    const auto& self = *impl_; // 只读取冻结回执，不再向原owner发新控制。
    return !self.started || self.setupError || self.rejected || self.pipeFailures || self.callbackFailed || !self.archiveStatus ||
        std::any_of(self.agentLoaders.begin(), self.agentLoaders.end(), [](const auto& loader) { return loader.error != 0; }) ||
        self.pendingExecutionAppend || !self.firstExecutionArchiveFailure || self.WindowHookReleasesIncomplete() ||
        self.nativePublicationPending || (self.closing && !self.current.collectionId.empty() && !self.nativeFinalDrainConfirmed) ||
        !self.exceptionArchiveStatus || self.exceptionArchivePending || self.pendingException || self.exceptionCoverageIncomplete ||
        (!self.current.collectionId.empty() && !self.stackInstructionArchive.ReadyToRelease()) ||
        self.imageLoadArchive.Failed() ||
        (self.closing && !self.current.collectionId.empty() && !self.imageLoadArchive.ReadyToRelease()) ||
        self.stackInstructionArchive.CoverageIncomplete() ||
        (self.explicitTargets && self.explicitTargets->Incomplete()) ||
        (self.kernelThreadSource && self.kernelThreadSource->Incomplete()) || self.apiThreadObservationError ||
        self.apiSectionMapObservationError || self.apiWriteObservationError ||
        self.DebugThreadEntriesIncomplete() ||
        (self.threadControl && self.threadControl->Incomplete()) ||
        self.memoryIncomplete || self.memoryAppendBlocked || !self.memoryArchiveStatus || self.automaticThreadScopeIncomplete ||
        self.deferredExecutionError || self.ImageWritesIncomplete() || self.mappingProtectionCoverageLossEvents != 0 ||
        self.mappingLifecycleArchiveBindingFailures != 0 ||
        self.sectionReferenceHistory.Error() ||
        std::any_of(self.transfers.begin(), self.transfers.end(), [](const auto& transfer) {
            return transfer.nativeProcessCreateConflict || transfer.threadApiConflict; // 所有原调度返回的矛盾均保留，不能被Ready或清退掩盖。
        }) ||
         (self.closing && std::any_of(self.transfers.begin(), self.transfers.end(), [](const auto& transfer) {
             return transfer.threadApiPacket && !transfer.threadApiArchive; // 已接原返回却没有writer严格回读坐标，不能完整收口。
         })) ||
        (self.closing && std::any_of(self.transfers.begin(), self.transfers.end(), [](const auto& transfer) {
            return transfer.windowHook && (!transfer.windowHookCleanupComplete ||
                (transfer.windowHookWaitingAccepted && !transfer.threadApiObserved) ||
                (transfer.windowHookUnhook && !transfer.windowHookUnhookArchive));
        })) ||
        std::any_of(self.transfers.begin(), self.transfers.end(), [](const auto& transfer) {
            return transfer.stage == Impl::Admission::Done && !transfer.error &&
                transfer.request.kind == static_cast<DWORD>(m::TransferHandoffKind::ThreadCreate) &&
                (!transfer.threadApiObserved || !transfer.threadApiOutcomeKnown || (transfer.threadApiSucceeded &&
                    (!transfer.threadApiStrong || transfer.threadApiConflict)));
        }) ||
        std::any_of(self.sources.begin(), self.sources.end(), [](const auto& entry) {
            const auto& source = entry.second;
            return source.failed || source.dropped || source.deliveryDropped || source.cleanupOnlyPackets || !source.ready ||
                !source.ended || !source.result || !source.result->cleanupComplete;
        }) ||
        (!self.current.collectionId.empty() && !self.current.clean) ||
        std::any_of(self.current.members.begin(), self.current.members.end(), [](const auto& member) {
            // 资源最终归还与执行期间故障分别报告；Close成功不能抹掉真实恢复失败。
            return member.control.firstRecoveryFailure.has_value();
        });
}
bool ApiTransferHandoff::HasActiveAgents() const
{
    const auto& self = *impl_;
    return !self.closing && ((self.explicitTargets && self.explicitTargets->HasPending()) || std::any_of(self.sources.begin(), self.sources.end(), [](const auto& entry) {
        return !entry.second.ended;
    }) || std::any_of(self.transfers.begin(), self.transfers.end(), [](const auto& transfer) {
        return transfer.stage != Impl::Admission::Done || (transfer.windowHook && !transfer.windowHookCleanupComplete);
    }));
}
bool ApiTransferHandoff::AcceptPacket(const m::ApiMonitorEventPacket& packet, std::uint64_t creation,
    Evidence::JsonValue* mappingLifecycleReceipt)
{
    auto& self = *impl_;
    if (mappingLifecycleReceipt) *mappingLifecycleReceipt = Evidence::JsonValue::makeNull();
    if (m::isCoverageEvent(packet.eventKind)) return true; // 原capture已认证；专用writer仍校验/保存每个原包。
    if (packet.pid == self.sourcePid && creation == self.sourceCreation && packet.sessionIdentity &&
        (!self.originalSession || packet.sessionIdentity == self.originalSession))
    {
        if (!self.originalSession) self.originalSession = packet.sessionIdentity; // 底层已认证首包会话，不从ASR1自报补值。
        auto receipt = self.ObserveSourceMappingLifecycle(packet.pid, creation, packet); // 生命周期观察先于业务包专用路由。
        if (mappingLifecycleReceipt) *mappingLifecycleReceipt = std::move(receipt);
    }
    if (self.WindowHookPacketKnown(packet.pid, creation, packet)) {
        self.RecordWindowHookPacket(packet.pid, creation, packet, nullptr);
        return true; // An already admitted registration's return/retirement must reach the original writer.
    }
    if (self.ObserveCallbackEntryPacket(packet, creation)) return true; // 仅独立pre-entry原包，普通业务仍走原范围。
    if (self.explicitTargets && !self.explicitTargets->AcceptPacket(packet, creation)) return false;
    if (packet.pid == self.sourcePid && creation == self.sourceCreation && packet.sessionIdentity &&
        (!self.originalSession || packet.sessionIdentity == self.originalSession))
    {
        self.RecordThreadApiEvidence(packet.pid, creation, packet); // 根管道在原采集回调内提供已核验原包。
    }
    return true;
}
bool ApiTransferHandoff::BindArchivedMappingLifecycleReceipt(DWORD sourcePid, std::uint64_t sourceCreation,
    const m::ApiMonitorEventPacket& packet, const Evidence::JsonValue& receipt, const Detection::EvidenceRef& evidence)
{
    auto& self = *impl_;
    const auto fields = Evidence::ReadApiMemoryLifecycleFields(packet);
    const auto* receiptObject = receipt.asObject();
    const auto* ownersValue = receipt.find("owners");
    const auto* owners = ownersValue ? ownersValue->asArray() : nullptr;
    const auto* raw = evidence.raw ? &*evidence.raw : nullptr;
    const auto readNumber = [](const V& object, std::string_view key, std::uint64_t& out) {
        const auto* value = object.find(key);
        return value && value->tryGetU64(out);
    };
    const auto readText = [](const V& object, std::string_view key, std::string& out) {
        const auto* value = object.find(key);
        return value && value->tryGetString(out);
    };
    std::uint64_t value = 0;
    std::string kind;
    const bool identityMatches = fields && receiptObject && receiptObject->size() == 11 && owners && !owners->empty() &&
        readText(receipt, "kind", kind) && kind == "mapping-lifecycle-owner-receipt-v1" &&
        readNumber(receipt, "sourcePid", value) && value == sourcePid && sourcePid == packet.pid &&
        readNumber(receipt, "sourceCreationFileTime", value) && value == sourceCreation &&
        readNumber(receipt, "sourceSessionIdentity", value) && value == packet.sessionIdentity &&
        readNumber(receipt, "sourceTid", value) && value == packet.tid &&
        readNumber(receipt, "operationId", value) && value == packet.operationId &&
        readNumber(receipt, "targetPid", value) && value == fields->targetPid &&
        readNumber(receipt, "targetCreationFileTime", value) && value == fields->targetCreationFileTime &&
        self.project.Info() && evidence.projectId == self.project.Info()->projectId && evidence.sampleId == self.sample &&
        evidence.sourceId == "api-monitor-follow:" + std::to_string(packet.sessionIdentity) &&
        evidence.sourceGroup == "api-monitor" && evidence.sourceSequence && *evidence.sourceSequence &&
        !evidence.sourceEpoch.empty() && raw && raw->segmentOrdinal && raw->sequence;
    if (!identityMatches)
    {
        if (self.mappingLifecycleArchiveBindingFailures != UINT64_MAX) ++self.mappingLifecycleArchiveBindingFailures;
        else self.mappingLifecycleCounterOverflow = true;
        return false;
    }
    if (self.mappingLifecycleArchiveVerifiedEvents != UINT64_MAX) ++self.mappingLifecycleArchiveVerifiedEvents;
    else self.mappingLifecycleCounterOverflow = true;

    std::uint64_t lastOperation = 0, lastSourcePid = 0, lastSourceTid = 0, lastTargetPid = 0;
    if (readNumber(self.mappingLifecycleLast, "operationId", lastOperation) && lastOperation == packet.operationId &&
        readNumber(self.mappingLifecycleLast, "sourcePid", lastSourcePid) && lastSourcePid == sourcePid &&
        readNumber(self.mappingLifecycleLast, "sourceTid", lastSourceTid) && lastSourceTid == packet.tid &&
        readNumber(self.mappingLifecycleLast, "targetPid", lastTargetPid) && lastTargetPid == fields->targetPid &&
        readNumber(self.mappingLifecycleLast, "sourceCreationFileTime", value) && value == sourceCreation &&
        readNumber(self.mappingLifecycleLast, "sourceSessionIdentity", value) && value == packet.sessionIdentity &&
        readNumber(self.mappingLifecycleLast, "targetCreationFileTime", value) && value == fields->targetCreationFileTime)
    {
        self.mappingLifecycleLast = V::makeObject({
            {"kind", V::makeString("mapping-lifecycle-owner-receipt-v1")},
            {"sourcePid", V::makeUInt(sourcePid)},
            {"sourceCreationFileTime", V::makeString(std::to_string(sourceCreation))},
            {"sourceSessionIdentity", V::makeString(std::to_string(packet.sessionIdentity))},
            {"sourceTid", V::makeUInt(packet.tid)},
            {"operationId", V::makeString(std::to_string(packet.operationId))},
            {"targetPid", V::makeUInt(fields->targetPid)},
            {"targetCreationFileTime", V::makeString(std::to_string(fields->targetCreationFileTime))},
            {"owners", *ownersValue},
            {"archiveState", V::makeString("strict-readback-verified")},
            {"archive", V::makeObject({
                {"projectId", V::makeString(evidence.projectId)},
                {"sampleId", V::makeString(evidence.sampleId)},
                {"sourceId", V::makeString(evidence.sourceId)},
                {"sourceEpoch", V::makeString(evidence.sourceEpoch)},
                {"sourceGroup", V::makeString(evidence.sourceGroup)},
                {"sourceSequence", V::makeString(std::to_string(*evidence.sourceSequence))},
                {"segmentOrdinal", V::makeString(std::to_string(raw->segmentOrdinal))},
                {"recordSequence", V::makeString(std::to_string(raw->sequence))}})}});
    }
    return true;
}
Evidence::JsonValue ApiTransferHandoff::Describe() const
{
    const auto& s = *impl_;
    // 活快照与终段共用同一采集值；此处不读取句柄，也不按PID寻找其它创建代次。
    const auto imageDocument = [&s](DWORD pid, std::uint64_t creation) {
        const auto found = s.processImages.find({pid, creation}); // 原准入缓存的精确实例。
        return Evidence::CapturedProcessImageDocument(found == s.processImages.end() ? std::nullopt : found->second);
    };
    Evidence::JsonArray sources;
    sources.push_back(V::makeObject({{"pid", V::makeUInt(s.sourcePid)},
        {"processImage", imageDocument(s.sourcePid, s.sourceCreation)},
        {"creationFileTime", V::makeString(std::to_string(s.sourceCreation))}, {"original", V::makeBool(true)},
        {"ready", V::makeBool(s.originalReady)}, {"stopping", V::makeBool(s.originalStopping)},
        {"ended", V::makeBool(s.originalEnded)},
        {"newAdmissionClosedUtc100ns", s.originalAdmissionClosedUtc ? V::makeString(std::to_string(s.originalAdmissionClosedUtc)) : V::makeNull()},
        {"newAdmissionClosedQpc", s.originalAdmissionClosedQpc ? V::makeString(std::to_string(s.originalAdmissionClosedQpc)) : V::makeNull()},
        {"authenticationRevokedUtc100ns", s.originalAuthenticationRevokedUtc ? V::makeString(std::to_string(s.originalAuthenticationRevokedUtc)) : V::makeNull()},
        {"authenticationRevokedQpc", s.originalAuthenticationRevokedQpc ? V::makeString(std::to_string(s.originalAuthenticationRevokedQpc)) : V::makeNull()},
        {"stopQpcFrequency", s.originalStopQpcFrequency ? V::makeString(std::to_string(s.originalStopQpcFrequency)) : V::makeNull()},
        {"session", V::makeString(std::to_string(s.originalSession))},
        {"coverageRevision", V::makeString(std::to_string(s.originalRevision))}}));
    for (const auto& [instance, source] : s.sources) {
        Evidence::JsonArray errors, processes;
        if (source.result) {
            for (const auto& error : source.result->errors) {
                const auto bytes = WideCharToMultiByte(CP_UTF8, 0, error.data(), static_cast<int>(error.size()), nullptr, 0, nullptr, nullptr);
                std::string text(bytes > 0 ? bytes : 0, '\0');
                if (bytes > 0) WideCharToMultiByte(CP_UTF8, 0, error.data(), static_cast<int>(error.size()), text.data(), bytes, nullptr, nullptr);
                errors.push_back(V::makeString(text));
            }
            for (const auto& process : source.result->processes)
                processes.push_back(V::makeObject({{"pid", V::makeUInt(process.pid)},
                    {"creationFileTime", V::makeString(std::to_string(process.creation))},
                    {"session", V::makeString(std::to_string(process.session))},
                    {"connected", V::makeBool(process.connected)}, {"installed", V::makeBool(process.installed)},
                    {"removed", V::makeBool(process.removed)}, {"exited", V::makeBool(process.exited)},
                    {"termination", ApiCaptureTerminationJson(process)},
                    {"exitCode", process.exited && process.exitCode ? V::makeUInt(*process.exitCode) : V::makeNull()},
                    {"exitCodeError", process.exitCodeError ? V::makeUInt(process.exitCodeError) : V::makeNull()},
                    {"sessionReady", V::makeBool(process.sessionReady)}, {"cleanPipeEof", V::makeBool(process.cleanPipeEof)},
                    {"coverageComplete", V::makeBool(process.coverageComplete)}, {"coverageStale", V::makeBool(process.coverageStale)},
                    {"partialHooks", V::makeBool(process.partialHooks)}, {"installFailed", V::makeBool(process.installFailed)},
                    {"agentDropped", V::makeUInt(process.agentDropped)}, {"pipeError", V::makeUInt(process.pipeError)}}));
        }
        const auto stop = source.firstStop ? source.firstStop : source.capture->ReadStop();
        sources.push_back(V::makeObject({{"pid", V::makeUInt(source.pid)},
            {"processImage", imageDocument(source.pid, source.creation)},
            {"creationFileTime", V::makeString(std::to_string(source.creation))},
            {"ready", V::makeBool(source.ready)}, {"session", V::makeString(std::to_string(source.session))},
            {"stopRequested", V::makeBool(source.stopping)},
            {"firstStop", stop ? V::makeObject({
                {"caller", stop->caller ? V::makeString(stop->caller) : V::makeNull()},
                {"reason", stop->reason ? V::makeString(stop->reason) : V::makeNull()},
                {"error", V::makeUInt(stop->error)},
                {"operationId", V::makeString(std::to_string(stop->operationId))},
                {"utc100ns", V::makeString(std::to_string(stop->utc100ns))},
                {"qpc", stop->qpc ? V::makeString(std::to_string(stop->qpc)) : V::makeNull()},
                {"qpcFrequency", stop->qpcFrequency ? V::makeString(std::to_string(stop->qpcFrequency)) : V::makeNull()},
                {"tickMs", V::makeString(std::to_string(stop->tickMs))},
                {"startupStage", stop->startupStage ? V::makeString(stop->startupStage) : V::makeNull()},
                {"ready", V::makeBool(stop->ready)}, {"workerFinished", V::makeBool(stop->workerFinished)}}) : V::makeNull()},
            {"startup", source.startup ? V::makeObject({
                {"elapsedMs", V::makeString(std::to_string(source.startup->elapsedMs))},
                {"utc100ns", V::makeString(std::to_string(source.startup->utc100ns))},
                {"qpc", source.startup->qpc ? V::makeString(std::to_string(source.startup->qpc)) : V::makeNull()},
                {"qpcFrequency", source.startup->qpcFrequency ? V::makeString(std::to_string(source.startup->qpcFrequency)) : V::makeNull()}}) : V::makeNull()},
            {"coverageRevision", V::makeString(std::to_string(source.revision))}, {"ended", V::makeBool(source.ended)},
            {"failed", V::makeBool(source.failed)}, {"error", V::makeUInt(source.error)},
            {"queueDropped", V::makeUInt(source.dropped)}, {"deliveryDropped", V::makeUInt(source.deliveryDropped)},
            {"cleanupOnlyPackets", V::makeUInt(source.cleanupOnlyPackets)},
            {"cleanupComplete", V::makeBool(source.capture->CleanupComplete())},
            {"startupStage", source.startup ? V::makeString(m::CaptureStartupStageName(source.startup->stage)) : V::makeNull()},
            {"captureCode", source.result ? V::makeUInt(source.result->code) : V::makeNull()},
            {"attachmentIdentityVerified", V::makeBool(source.result ? source.result->attachmentIdentityVerified :
                source.startup && source.startup->attachmentIdentityVerified)},
            {"agentModuleVerified", V::makeBool(source.result ? source.result->agentModuleVerified :
                source.startup && source.startup->agentModuleVerified)},
            {"started", V::makeBool(source.result ? source.result->started : source.ready)},
            {"cancelled", V::makeBool(source.result && source.result->cancelled)},
            {"captureCleanupComplete", V::makeBool(source.result && source.result->cleanupComplete)},
            {"stopWritten", V::makeBool(source.result && source.result->stopWritten)},
            {"invalidPackets", V::makeUInt(source.result ? source.result->invalidPackets : 0)},
            {"bufferDropped", V::makeUInt(source.result ? source.result->bufferDropped : 0)},
            {"received", V::makeUInt(source.result ? source.result->received : 0)},
            {"errors", V::makeArray(std::move(errors))}, {"processes", V::makeArray(std::move(processes))}}));
    }
    Evidence::JsonArray admissions;
    for (const auto& transfer : s.transfers)
    {
        const auto* member = s.Member(transfer.request); // 活准入使用当前原owner；终态只解释原owner代次。
        if (!transfer.admittedOwner.empty() &&
            (!member || member->owner.backendInstanceId != transfer.admittedOwner))
        {
            const auto retired = std::find_if(s.retiredMembers.begin(), s.retiredMembers.end(), [&](const auto& prior) {
                return prior.owner.backendInstanceId == transfer.admittedOwner;
            });
            member = retired == s.retiredMembers.end() ? nullptr : &*retired;
        }
        else if (transfer.stage == Impl::Admission::Done && transfer.admittedOwner.empty())
        {
            member = nullptr; // 未取得owner的拒绝不借后续同实例owner解释为已接管。
        }
        const n::NativeBreakpointBinding* hookBinding = member && member->control.breakpoint ? &*member->control.breakpoint : nullptr;
        if (transfer.windowHookSharedPages) {
            hookBinding = member && member->control.observationImageSite ? &*member->control.observationImageSite : nullptr;
            if (member) for (const auto& binding : member->control.observationImageSites)
                if (binding.requestId == transfer.windowHookSiteId) { hookBinding = &binding; break; }
        }
        const auto* recovery = member && member->control.firstRecoveryFailure
            ? &*member->control.firstRecoveryFailure : nullptr;
        V pageAdvance = V::makeNull();
        if (member && member->control.pageAdvance)
        {
            const auto& advance = *member->control.pageAdvance;
            pageAdvance = V::makeObject({{"stage", V::makeString(advance.receipt.stage)},
                {"error", V::makeUInt(advance.receipt.win32Error)},
                {"tid", V::makeUInt(advance.receipt.request.tid)},
                {"threadCreationFileTime", V::makeString(std::to_string(advance.receipt.request.threadCreationTime))},
                {"startIp", V::makeString(std::to_string(advance.receipt.startIp))},
                {"observedIp", advance.receipt.observedIp ? V::makeString(std::to_string(*advance.receipt.observedIp)) : V::makeNull()},
                {"observedDr6", V::makeString(std::to_string(advance.observedDr6))},
                {"observedFlags", V::makeUInt(advance.observedFlags)},
                {"observedDr7", V::makeString(std::to_string(advance.observedDr7))},
                {"continuation", V::makeUInt(advance.continuation)},
                {"resourcesRestored", V::makeBool(advance.receipt.resourcesRestored)},
                {"peerFailure", StepPeerFailureDocument(advance.receipt.peerFailure)}});
        }
        admissions.push_back(V::makeObject({{"sourcePid", V::makeUInt(transfer.source)},
            {"sourceProcessImage", imageDocument(transfer.source, transfer.request.sourceCreation)},
            {"targetProcessImage", imageDocument(transfer.request.targetPid, transfer.request.targetCreation)},
            {"sourceCreationFileTime", V::makeString(std::to_string(transfer.request.sourceCreation))},
            {"sourceTid", V::makeUInt(transfer.request.sourceTid)},
            {"requestUtc", V::makeString(std::to_string(transfer.request.requestedUtc))},
            {"sourceThreadCreationFileTime", V::makeString(std::to_string(transfer.request.sourceThreadCreation))},
            {"targetPid", V::makeUInt(transfer.request.targetPid)},
            {"targetCreationFileTime", V::makeString(std::to_string(transfer.request.targetCreation))},
            {"targetTid", transfer.request.targetTid ? V::makeUInt(transfer.request.targetTid) : V::makeNull()},
            {"targetThreadCreationFileTime", transfer.request.targetThreadCreation
                ? V::makeString(std::to_string(transfer.request.targetThreadCreation)) : V::makeNull()},
            {"creationFlags", transfer.request.creationFlagsKnown ? V::makeUInt(transfer.request.creationFlags) : V::makeNull()},
            {"monitorStartupSuspend", V::makeBool(m::monitorSuspendedProcessCreate(transfer.request))},
            {"coldCreateBoundaryReleased", V::makeBool(transfer.coldCreateBoundaryReleased)},
            {"address", V::makeString(std::to_string(transfer.request.address))},
            {"requestOperationId", V::makeString(std::to_string(transfer.request.operationId))},
            {"rangeBase", V::makeString(std::to_string(transfer.base))},
            {"rangeBytes", V::makeString(std::to_string(transfer.bytes))},
            {"trackedRangeRearmed", V::makeBool(transfer.rearmedTrackedRange)},
            {"imageProtection", transfer.imageProtection ? V::makeObject({
                {"phase", V::makeUInt(transfer.imageProtection->phase)},
                {"phaseName", V::makeString(transfer.imageProtection->phase == 1 ? "before-call" :
                    transfer.imageProtection->phase == 2 ? "failed-return" : "successful-return")},
                {"requestedProtection", V::makeUInt(transfer.imageProtection->protection)},
                {"allowsWrite", V::makeBool(n::NativeImageProtectionAllowsWrite(transfer.imageProtection->protection))},
                {"allocationBase", V::makeString(std::to_string(transfer.imageProtectionAllocation))},
                {"loadEventSerial", V::makeString(std::to_string(transfer.imageProtectionLoadSerial))},
                {"initialInstallWait", transfer.imageProtectionInitialInstallWait},
                {"stop", transfer.imageProtectionStop}}) : V::makeNull()},
            {"rangeAcknowledged", V::makeBool(transfer.rangeAcknowledged)},
            {"agentReadyAtAcknowledgement", V::makeBool(transfer.agentReadyAtAcknowledgement)},
            {"targetAgentReady", V::makeBool(s.SourceReady(transfer.request.targetPid, transfer.request.targetCreation))},
            {"bindingKind", V::makeString(transfer.imageProtection ? "image-protection-monitoring" : transfer.windowHook ? "window-hook-module-wait" : transfer.processCreation ? "process-observation" :
                transfer.imageExecution ? "image-exact-execution" : "non-image-execution-range")},
            {"observationBootstrap", V::makeBool(transfer.observationBootstrap)},
            {"initialProcessObservationRequest", transfer.initialProcessObservationRequest ?
                V::makeString(std::to_string(*transfer.initialProcessObservationRequest)) : V::makeNull()},
            {"initialProcessObservationOwner", transfer.initialProcessObservationOwner},
            {"windowHookWaitingAccepted", V::makeBool(transfer.windowHookWaitingAccepted)},
            {"windowHookReusedObservation", V::makeBool(transfer.windowHookReusedObservation)},
            {"windowHookBinding", transfer.windowHookBinding},
            {"windowHookMappingFailure", transfer.windowHookMappingFailure},
            {"windowHookModule", transfer.windowHook ? V::makeObject({
                {"modulePath", V::makeString(ks::str::Utf16ToUtf8(transfer.windowHook->path))},
                {"sourceModule", V::makeString(std::to_string(transfer.windowHook->sourceModule))},
                {"sourceProcedure", V::makeString(std::to_string(transfer.windowHook->sourceProcedure))},
                {"rva", V::makeUInt(transfer.windowHook->rva)}, {"hookId", V::makeUInt(transfer.windowHook->hookId)},
                {"imageSha256", V::makeString(transfer.windowHook->sha256)},
                {"volume", V::makeString(std::to_string(transfer.windowHook->volume))},
                {"fileIndex", V::makeString(std::to_string(transfer.windowHook->fileIndex))},
                {"fileBytes", V::makeString(std::to_string(transfer.windowHook->fileBytes))},
                {"lastWrite", V::makeString(std::to_string(transfer.windowHook->lastWrite))}}) : V::makeNull()},
            {"windowHookArmed", V::makeBool(transfer.windowHook && !transfer.windowHookRevoked && !transfer.windowHookObservationComplete && member &&
                member->owner.backendInstanceId == transfer.admittedOwner && hookBinding && hookBinding->requestId == transfer.initialImageBindingId &&
                !member->control.clean && member->control.attached && transfer.windowHookAddress &&
                !hookBinding->waitingForModule && hookBinding->enrolledThreads &&
                (hookBinding->state == n::NativeBreakpointState::Armed || hookBinding->state == n::NativeBreakpointState::Held))},
            {"windowHookRevoked", V::makeBool(transfer.windowHookRevoked)},
            {"windowHookRetirement", transfer.windowHookRetirement ? V::makeString(transfer.windowHookRetirement) : V::makeNull()},
            {"windowHookCleanupComplete", V::makeBool(transfer.windowHookCleanupComplete ||
                (transfer.windowHook && member && member->control.clean && !member->control.attached))},
            {"windowHookCallbackCompletionKnown", V::makeBool(false)},
            {"windowHookSharedExecutionPages", V::makeBool(transfer.windowHookSharedPages && !transfer.windowHookHardwareEntry)},
            {"windowHookIndependentHardwareEntry", V::makeBool(transfer.windowHookHardwareEntry && transfer.windowHookAddress)},
            {"windowHookObservationComplete", V::makeBool(transfer.windowHookObservationComplete)},
            {"windowHookEntryQualificationRevoked", V::makeBool(transfer.windowHookQualificationRevoked)},
            {"windowHookProtectionRecoveryPending", V::makeBool(transfer.windowHookProtectionRetained && member &&
                std::find(member->control.observationImageProtectionPending.begin(), member->control.observationImageProtectionPending.end(),
                    transfer.windowHookSiteId) != member->control.observationImageProtectionPending.end())},
            {"windowHookUnhookArchive", transfer.windowHookUnhookArchive ? V::makeObject({
                {"projectId", V::makeString(transfer.windowHookUnhookArchive->projectId)},
                {"sampleId", V::makeString(transfer.windowHookUnhookArchive->sampleId)},
                {"sourceId", V::makeString(transfer.windowHookUnhookArchive->sourceId)},
                {"sourceEpoch", V::makeString(transfer.windowHookUnhookArchive->sourceEpoch)},
                {"segmentOrdinal", V::makeString(std::to_string(transfer.windowHookUnhookArchive->raw->segmentOrdinal))},
                {"recordSequence", V::makeString(std::to_string(transfer.windowHookUnhookArchive->raw->sequence))}}) : V::makeNull()},
            {"initialImageBinding", transfer.initialImageSite && transfer.initialImageSite->expectedImageSite ? V::makeObject({
                {"newOwner", V::makeBool(transfer.initialImageOwner)},
                {"modulePath", V::makeString(ks::str::Utf16ToUtf8(transfer.initialImageSite->modulePath))},
                {"moduleBase", V::makeString(std::to_string(transfer.initialImageSite->expectedImageSite->base))},
                {"rva", V::makeUInt(*transfer.initialImageSite->rva)},
                {"bindingRequestId", V::makeString(transfer.initialImageBindingId)},
                {"monitoredTid", V::makeUInt(transfer.initialImageSite->monitoredTid)},
                {"monitoredThreadCreation", V::makeString(std::to_string(transfer.initialImageSite->monitoredThreadCreation))}
                }) : V::makeNull()},
            {"imageBindingRevision", transfer.imageExecution && !transfer.initialImageSite
                ? V::makeString(std::to_string(transfer.imageBindingRevision)) : V::makeNull()},
            {"mappingGeneration", transfer.mappingGeneration ?
                V::makeString(std::to_string(transfer.mappingGeneration)) : V::makeNull()},
            {"imageConversion", transfer.imageConversion},
            {"coldAdmission", transfer.coldAdmission},
            {"originalNativeProcessCreateEvidence", s.NativeProcessCreateLog(transfer)},
            {"originalProcessCreateArchive", transfer.processCreateArchive},
            {"processObservationAuthorized", V::makeBool(transfer.processObservationAuthorized)},
            {"processCreateArchiveConflict", V::makeBool(transfer.processCreateArchiveConflict)},
            {"originalNativeProcessCreateEvidenceConflict", V::makeBool(transfer.nativeProcessCreateConflict)},
            {"coldCreateResumeReturn", transfer.coldResumeReturn},
            {"nativeColdBoundary", member ? ColdBoundaryDocument(member->control.coldExecutionState) : V::makeNull()},
            {"handoffKind", V::makeUInt(transfer.request.kind)},
            {"processFollowState", transfer.processCreation ? V::makeString(
                transfer.stage != Impl::Admission::Done ? "queued" : transfer.error ? "failed" : "agent-ready") : V::makeNull()},
            {"processFollowCoverage", transfer.processCreation
                ? V::makeString("after-create-agent-ready;pre-injection-calls-not-covered") : V::makeNull()},
            {"handoffPhase", V::makeString(transfer.processCreation ? "after-process-create" :
                transfer.request.kind == static_cast<DWORD>(m::TransferHandoffKind::ExecutableRegion)
                ? "after-memory-operation-before-return" :
                transfer.request.kind == static_cast<DWORD>(m::TransferHandoffKind::ExecutableWritePrepare)
                    ? "before-memory-write" : "before-execution-dispatch")},
            {"entryObservation", transfer.entryObservation},
            {"rangeObservation", transfer.rangeObservation},
            {"originalThreadApiEvidence", transfer.threadApiEvidence},
            {"originalThreadApiArchive", s.ThreadApiArchiveDocument(transfer)},
            {"originalThreadExecutionEvidence", transfer.threadExecutionEvidence},
            {"originalThreadEvidenceObserved", V::makeBool(transfer.threadApiObserved)},
            {"originalThreadCallOutcomeKnown", transfer.threadApiObserved ? V::makeBool(transfer.threadApiOutcomeKnown) : V::makeNull()},
            {"originalThreadCallFailed", transfer.threadApiObserved ? V::makeBool(transfer.threadApiCallFailed) : V::makeNull()},
            {"originalThreadCallSucceeded", transfer.threadApiObserved ? V::makeBool(transfer.threadApiSucceeded) : V::makeNull()},
            {"originalThreadStrongIdentity", V::makeBool(transfer.threadApiStrong && !transfer.threadApiConflict)},
            {"originalThreadExecutionAssociationEligible", transfer.threadApiObserved
                ? V::makeBool(transfer.threadApiExecutionEligible && !transfer.threadApiConflict) : V::makeNull()},
            {"originalThreadExecutionAssociated", V::makeBool(transfer.threadExecutionEvidence.type() != Evidence::JsonType::Null)},
            {"originalThreadEvidenceConflict", V::makeBool(transfer.threadApiConflict)},
            {"nativePageAdvanceScope", V::makeString("target-owner-latest")},
            {"requestPauseOutstanding", V::makeBool(transfer.ownPause)},
            {"trackingCancelled", V::makeBool(transfer.trackingCancelled)},
            {"backendInstanceId", V::makeString(transfer.admittedOwner)},
            {"completed", V::makeBool(transfer.stage == Impl::Admission::Done)}, {"error", V::makeUInt(transfer.error)},
            {"admissionStage", V::makeString(Impl::AdmissionName(transfer.stage))},
            {"failedAdmissionStage", transfer.failedStage ? V::makeString(transfer.failedStage) : V::makeNull()},
            {"failedAdmissionDetail", transfer.failedDetail ? V::makeString(transfer.failedDetail) : V::makeNull()},
            {"failureSnapshot", transfer.failureSnapshot},
            {"targetLifetimeFailure", transfer.targetLifetimeFailure},
            {"nativeOwnerStage", member && member->control.stage
                ? V::makeString(member->control.stage) : V::makeNull()},
            {"nativeOwnerError", V::makeUInt(member ? member->control.win32Error : 0)},
            {"nativeSnapshot", member ? NativeSnapshotDocument(member->control) : V::makeNull()},
            {"nativeDebugConflict", member && member->control.breakpoint
                ? NativeThreadDebugConflictDocument(member->control.breakpoint->debugConflict) : V::makeNull()},
            {"failedTargetRecoveryRequested", V::makeBool(member &&
                s.failedOwnerRecovery.contains(member->owner.backendInstanceId))},
            {"nativePageAdvance", std::move(pageAdvance)},
            {"nativeExitCode", member && member->control.retirement && member->control.retirement->exitCode
                ? V::makeUInt(*member->control.retirement->exitCode) : V::makeNull()},
            {"nativeRecoveryFailureStage", recovery && recovery->stage
                ? V::makeString(recovery->stage) : V::makeNull()},
            {"nativeAttachFailure", AttachFailureDocument(recovery)},
            {"nativePageMappingFailure", recovery ? ks::cli::behavior_analysis::execution_group::NativePageMappingFailureDocument(recovery->pageMapping) : V::makeNull()},
            {"nativeRegisterWrite", recovery ? ks::cli::behavior_analysis::execution_group::NativeRegisterWriteDiagnosticDocument(recovery->registerWrite) : V::makeNull()},
            {"nativeObservationAttach", member ? ObservationAttachDocument(member->control.observationAttach) : V::makeNull()},
            {"nativeRecoveryFailureError", V::makeUInt(recovery ? recovery->win32Error : 0)}}));
    }
    // 完整成员目录与准入历史分别保留；每个原owner的恢复归属始终使用强身份。
    Evidence::JsonArray targets; // 同一worker已经持有的快照，不为展示调用Query或打开进程。
    for (const auto& member : s.current.members)
    {
        const auto* recovery = member.control.firstRecoveryFailure
            ? &*member.control.firstRecoveryFailure : nullptr; // 首次恢复错误不会被后续clean抹掉。
        const bool retiring = s.failedOwnerRecovery.contains(member.owner.backendInstanceId); // 永久撤销本轮该实例准入。
        const auto* memberControl = s.ControlFor(member.site.pid, member.site.creationFileTime); // 精确单成员意图。
        auto selected = member;
        selected.control = ControlSession(member.control);
        targets.push_back(V::makeObject({
            {"targetPid", V::makeUInt(member.site.pid)},
            {"processImage", imageDocument(member.site.pid, member.site.creationFileTime)},
            {"targetCreationFileTime", V::makeString(std::to_string(member.site.creationFileTime))},
            {"backendInstanceId", V::makeString(member.owner.backendInstanceId)},
            {"sampleId", V::makeString(member.owner.sampleId)},
            {"sessionId", V::makeString(member.owner.sessionId)},
            {"epoch", V::makeString(member.owner.epoch)}, // 与同一原成员owner绑定，不从当前PID或采集会话补值。
            {"sessionToken", ks::cli::behavior_analysis::execution_group::SessionToken(selected)},
            {"holdBreakpointExceptions", V::makeBool(member.site.holdBreakpointExceptions)},
            {"stackBehavior", member.control.pending
                ? Detection::NativeStackBehaviorDocument(member.control, *member.control.pending, s.stackRules.get()) : V::makeNull()},
            {"lastUnhandledStackBehavior", member.control.lastUnhandledException
                ? Detection::NativeStackBehaviorDocument(member.control, *member.control.lastUnhandledException, s.stackRules.get()) : V::makeNull()},
            {"step", ExecutionStepDocument(member.control.step)},
            {"nativeColdBoundary", ColdBoundaryDocument(member.control.coldExecutionState)},
            {"failedTargetRecoveryRequested", V::makeBool(retiring)},
            {"clean", V::makeBool(member.control.clean)},
            {"nativeDebugConflict", member.control.breakpoint
                ? NativeThreadDebugConflictDocument(member.control.breakpoint->debugConflict) : V::makeNull()},
            {"held", V::makeBool(!member.control.clean && member.control.status == n::NativeControlStatus::Held)},
            {"heldComplete", V::makeBool(FullyHeld(member.control))},
            {"controlRetained", V::makeBool(s.retainedOwners.contains(member.owner.backendInstanceId))},
            {"executionControlRetained", V::makeBool(s.explicitExecutionOwners.contains(member.owner.backendInstanceId))},
            {"globalPauseRequested", V::makeBool(s.intent.paused)},
            {"memberPauseRequested", V::makeBool(memberControl && memberControl->intent.paused)},
            {"trackingRequested", V::makeBool(!memberControl || memberControl->intent.tracking)},
            {"trackingCleanupPending", V::makeBool(memberControl && memberControl->cleanupPending)},
            {"trackingAwaitingRequest", V::makeBool(memberControl && memberControl->intent.tracking && memberControl->reopenPending)},
            {"memberControlRevision", V::makeString(std::to_string(memberControl ? memberControl->intent.revision : 0))},
            {"appliedMemberControlRevision", V::makeString(std::to_string(memberControl ? memberControl->appliedRevision : 0))},
            {"memberControlStage", memberControl ? V::makeString(memberControl->stage) : V::makeNull()},
            {"pausePending", V::makeBool(member.control.armedPause &&
                member.control.armedPause->state == n::NativeArmedPauseState::Pending)},
            {"nativeOwnerStage", member.control.stage ? V::makeString(member.control.stage) : V::makeNull()},
            {"nativeOwnerError", V::makeUInt(member.control.win32Error)},
            {"nativeSnapshot", NativeSnapshotDocument(member.control)},
            {"nativeRecoveryFailureStage", recovery && recovery->stage ? V::makeString(recovery->stage) : V::makeNull()},
            {"nativeAttachFailure", AttachFailureDocument(recovery)},
            {"nativePageMappingFailure", recovery ? ks::cli::behavior_analysis::execution_group::NativePageMappingFailureDocument(recovery->pageMapping) : V::makeNull()},
            {"nativeRegisterWrite", recovery ? ks::cli::behavior_analysis::execution_group::NativeRegisterWriteDiagnosticDocument(recovery->registerWrite) : V::makeNull()},
            {"nativeObservationAttach", ObservationAttachDocument(member.control.observationAttach)},
            {"nativeDeferredExecution", DeferredExecutionsDocument(member.control)},
            {"nativeRecoveryFailureError", V::makeUInt(recovery ? recovery->win32Error : 0)}}));
    }
    // 重开只替换clean槽位，旧owner最终回执仍随原进度保留，旧准入不借用新owner状态。
    Evidence::JsonArray retiredTargets;
    for (const auto& member : s.retiredMembers)
    {
        retiredTargets.push_back(V::makeObject({
            {"targetPid", V::makeUInt(member.site.pid)},
            {"targetCreationFileTime", V::makeString(std::to_string(member.site.creationFileTime))},
            {"sampleId", V::makeString(member.owner.sampleId)},
            {"backendInstanceId", V::makeString(member.owner.backendInstanceId)},
            {"sessionId", V::makeString(member.owner.sessionId)},
            {"epoch", V::makeString(member.owner.epoch)}, // 保留退役代次，仅作历史解释，不授予新请求资格。
            {"clean", V::makeBool(member.control.clean)},
            {"nativeDeferredExecution", DeferredExecutionsDocument(member.control)},
            {"nativeOwnerStage", member.control.stage ? V::makeString(member.control.stage) : V::makeNull()},
            {"nativeOwnerError", V::makeUInt(member.control.win32Error)}}));
    }
    // 成员意图独立回执也保留not-found和等待新请求；不以UI发布成功代替原owner实际状态。
    Evidence::JsonArray memberControls;
    for (const auto& [key, state] : s.memberControls)
    {
        memberControls.push_back(V::makeObject({
            {"pid", V::makeUInt(key.first)},
            {"creationFileTime", V::makeString(std::to_string(key.second))},
            {"revision", V::makeString(std::to_string(state.intent.revision))},
            {"appliedRevision", V::makeString(std::to_string(state.appliedRevision))},
            {"memberVerified", V::makeBool(state.accepted)},
            {"pauseRequested", V::makeBool(state.intent.paused)},
            {"globalPauseRequested", V::makeBool(s.intent.paused)},
            {"trackingRequested", V::makeBool(state.intent.tracking)},
            {"cleanupPending", V::makeBool(state.cleanupPending)},
            {"awaitingRequest", V::makeBool(state.intent.tracking && state.reopenPending)},
            {"retiredBackendInstanceId", V::makeString(state.retiredOwner)},
            {"stage", V::makeString(state.stage)},
            {"error", V::makeUInt(state.error)}}));
    }
    Evidence::JsonArray payloads;
    for (const auto& [key, payload] : s.memoryPayloads)
    {
        payloads.push_back(V::makeObject({
            {"kind", V::makeString("memory-payload-extraction-v1")},
            {"policy", V::makeString(payload.imageBindingRevision ? "first-execution-stop-per-image-binding" :
                "first-execution-stop-per-registered-range")},
            {"classification", V::makeString("memory-payload")},
            {"rangeOrigin", V::makeString(payload.imageBindingRevision ? "image-entry-page-within-bound-region" :
                "registered-execution-range")},
            {"imageBindingRevision", payload.imageBindingRevision ?
                V::makeString(std::to_string(payload.imageBindingRevision)) : V::makeNull()},
            {"contentObservation", V::makeString("execution-stop-snapshot")},
            {"mappingGeneration", V::makeString(std::to_string(payload.mappingGeneration))},
            {"mappingScope", V::makeString("owner-local")},
            {"execution", payload.execution}, {"stream", V::makeString("raw-memory")},
            {"rangeBase", V::makeString(std::to_string(payload.range.base))},
            {"rangeBytes", V::makeString(std::to_string(payload.range.bytes))},
            {"allocationBase", V::makeString(std::to_string(payload.range.allocationBase))},
            {"allocationGenerationVerified", V::makeBool(false)}, {"atomicProcessSnapshot", V::makeBool(false)},
            {"stage", V::makeString(payload.stage)}, {"error", V::makeUInt(payload.error)},
            {"completeRange", V::makeBool(payload.completeRange)},
            {"heldAtBothChecks", V::makeBool(payload.heldAtBothChecks)},
            {"visitedBytes", V::makeString(std::to_string(payload.visitedBytes))},
            {"capturedBytes", V::makeString(std::to_string(payload.capturedBytes))},
            {"archivedBytes", V::makeString(std::to_string(payload.archivedBytes))},
            {"chunks", V::makeArray(payload.chunks)}}));
    }
    Evidence::JsonArray explicitTargets; // 原进度通知的变化检测包含主动添加状态，静默API时也通知桌面。
    if (s.control)
    {
        for (const auto& target : s.control->ReadTargets())
        {
            explicitTargets.push_back(V::makeObject({
                {"requestId", V::makeString(std::to_string(target.requestId))},
                {"sampleId", V::makeString(target.sampleId)},
                // 直接投影WaitingOwner已冻结的真实owner；Ready缺字段不能伪装成owner不匹配。
                {"sessionId", target.sessionId.empty() ? V::makeNull() : V::makeString(target.sessionId)},
                {"epoch", target.epoch.empty() ? V::makeNull() : V::makeString(target.epoch)},
                {"backendInstanceId", target.backendInstanceId.empty() ? V::makeNull() : V::makeString(target.backendInstanceId)},
                {"pid", V::makeUInt(target.target.pid)},
                {"processCreation", V::makeString(std::to_string(target.target.processCreation))},
                {"tid", V::makeUInt(target.target.tid)},
                {"threadCreation", V::makeString(std::to_string(target.target.threadCreation))},
                {"modulePath", V::makeString(ks::str::Utf16ToUtf8(target.modulePath))},
                {"executionRva", target.executionRva ? V::makeUInt(*target.executionRva) : V::makeNull()},
                {"address", V::makeString(std::to_string(target.address))},
                {"moduleBase", V::makeString(std::to_string(target.moduleBase))},
                {"stage", V::makeUInt(static_cast<unsigned>(target.stage))},
                {"active", V::makeBool(target.active)}, {"ownerReady", V::makeBool(target.ownerReady)},
                {"executionArmed", V::makeBool(target.executionArmed)}, {"agentReady", V::makeBool(target.agentReady)},
                {"initialSuspendReleased", V::makeBool(target.initialSuspendReleased)},
                {"heldForUser", V::makeBool(target.heldForUser)},
                {"bootstrapSuspendReleased", V::makeBool(target.bootstrapSuspendReleased)},
                {"entryHoldReleased", V::makeBool(target.entryHoldReleased)},
                {"cleanupComplete", V::makeBool(target.cleanupComplete)}, {"error", V::makeUInt(target.error)}}));
        }
    }
    Evidence::JsonArray executionControls;
    if (s.control) for (const auto& state : s.control->ReadExecutionStates()) {
        executionControls.push_back(V::makeObject({
            {"backendInstanceId", V::makeString(state.request.displayed.owner.backendInstanceId)},
            {"revision", V::makeUInt(state.request.revision)},
            {"action", V::makeString(ApiTransferControl::ExecutionActionName(state.request.action))},
            {"exceptionDisposition", V::makeString(n::ExceptionDispositionName(state.request.exceptionDisposition))},
            {"sessionToken", ks::cli::behavior_analysis::execution_group::SessionToken(state.request.displayed)},
            {"release", state.release ? V::makeObject({
                {"requestId", state.releaseRequestId ? V::makeString(*state.releaseRequestId) : V::makeNull()},
                {"issuedRevision", V::makeString(std::to_string(state.release->issuedRevision))},
                {"exceptionDisposition", V::makeString(n::ExceptionDispositionName(state.release->exceptionDisposition))},
                {"result", state.release->receipt ? V::makeString(state.release->receipt->result == n::ReleaseResult::Continued
                    ? "continued" : state.release->receipt->result == n::ReleaseResult::StillPending ? "still-pending" : "indeterminate") : V::makeNull()},
                {"win32Error", state.release->receipt && state.release->receipt->nativeError
                    ? V::makeUInt(*state.release->receipt->nativeError) : V::makeNull()}}) : V::makeNull()},
            {"step", ExecutionStepDocument(state.step)},
            {"completed", V::makeBool(state.completed)}, {"error", V::makeUInt(state.error)}, {"stage", V::makeString(state.stage)}}));
    }
    Evidence::JsonArray exceptionCoverage; // 原owner逐流覆盖，不能用末次成功或control.clean抹掉缺口。
    for (const auto& stream : s.current.exceptionCoverage)
    {
        exceptionCoverage.push_back(NativeExceptionCoverageDocument(stream.owner, stream.coverage,
            stream.pendingRecords, stream.retired || (s.closing && s.current.clean)));
    }
    const auto archiveReference = [](const Detection::EvidenceRef& ref)
    {
        return V::makeObject({{"projectId", V::makeString(ref.projectId)}, {"sampleId", V::makeString(ref.sampleId)},
            {"sourceId", V::makeString(ref.sourceId)}, {"sourceEpoch", V::makeString(ref.sourceEpoch)},
            {"sourceGroup", V::makeString(ref.sourceGroup)},
            {"eventOrdinal", ref.eventOrdinal ? V::makeString(std::to_string(*ref.eventOrdinal)) : V::makeNull()},
            {"segmentOrdinal", ref.raw ? V::makeString(std::to_string(ref.raw->segmentOrdinal)) : V::makeNull()},
            {"sequence", ref.raw ? V::makeString(std::to_string(ref.raw->sequence)) : V::makeNull()},
            {"sourceSequence", ref.sourceSequence ? V::makeString(std::to_string(*ref.sourceSequence)) : V::makeNull()}});
    };
    V lastSectionAssociation, lastSectionAssociationDetail, deferredSectionArchive;
    if (s.lastSectionReferenceMap)
    {
        const auto& key = *s.lastSectionReferenceMap;
        const auto association = s.sectionReferences.Lookup(key); // 只读一键的当前资格；退休后不发布缓存的旧value。
        lastSectionAssociationDetail = ApiSectionReferenceAssociationDocument(key, association);
        lastSectionAssociation = V::makeObject({
            {"sourcePid", V::makeUInt(key.sourcePid)},
            {"sourceCreationFileTime", V::makeString(std::to_string(key.sourceCreationFileTime))},
            {"sourceSessionIdentity", V::makeString(std::to_string(key.sourceSession))},
            {"operationId", V::makeString(std::to_string(key.mapOperationId))},
            {"state", V::makeUInt(static_cast<std::uint32_t>(association.state))},
            {"error", V::makeUInt(association.error)},
            {"referenceDomain", association.value ? V::makeString(association.value->referenceDomain) : V::makeNull()},
            {"referenceId", association.value ? V::makeString(std::to_string(association.value->referenceId)) : V::makeNull()},
            {"sectionObjectId", association.value ? V::makeString(std::to_string(association.value->sectionObjectId)) : V::makeNull()},
            {"firstMap", association.firstMap ? archiveReference(association.firstMap->evidence) : V::makeNull()},
            {"conflictingMap", association.conflictingMap ? archiveReference(association.conflictingMap->evidence) : V::makeNull()},
            {"conflictDetailsIncomplete", V::makeBool(association.conflictDetailsIncomplete)},
            {"viewBinding", V::makeNull()}, {"viewContinuity", V::makeNull()}, {"execution", V::makeNull()}});
        if (const auto found = s.deferredSectionArchives.find(key);
            found != s.deferredSectionArchives.end() && !found->second.empty())
        {
            const auto& original = found->second.back(); // 全部矛盾仍保留；进度只投影最后一份，不扫描全部历史。
            const auto fields = Evidence::ReadApiSectionMapEvidence(original.packet);
            deferredSectionArchive = V::makeObject({
                {"evidence", archiveReference(original.evidence)},
                {"source", fields.common ? Evidence::ApiSectionMapSourceDocument(*fields.common,
                    fields.returned, fields.outcome, fields.packet) : V::makeNull()},
                {"receiverRetired", V::makeBool(s.sectionReferencesRetired)},
                {"identityAssociated", V::makeBool(false)}}); // 原终批仍可定位，但不重开pin或执行授权。
        }
    }
    const bool sectionHistoryReady = s.closing && s.sectionReferencesRetired && s.pipe == INVALID_HANDLE_VALUE;
    if (sectionHistoryReady && !s.sectionReferenceHistoryDocument)
    {
        // 全量仅在接收器停止接收后发布；其它owner恢复失败不应抹去已持有的节引用历史。
        // 正常采集轮次不随已观察map增长而重复扫描/序列化全历史。
        Evidence::JsonArray maps;
        maps.reserve(s.sectionReferenceMaps.size());
        for (const auto& key : s.sectionReferenceMaps)
        {
            Evidence::JsonArray archives;
            if (const auto found = s.deferredSectionArchives.find(key); found != s.deferredSectionArchives.end())
            {
                archives.reserve(found->second.size());
                for (const auto& original : found->second)
                {
                    const auto fields = Evidence::ReadApiSectionMapEvidence(original.packet);
                    archives.push_back(V::makeObject({
                        {"evidence", section_reference_presentation::EvidenceDocument(original.evidence)},
                        {"source", fields.common ? Evidence::ApiSectionMapSourceDocument(*fields.common,
                            fields.returned, fields.outcome, fields.packet) : V::makeNull()},
                        {"identityAssociated", V::makeBool(false)}}));
                }
            }
            maps.push_back(V::makeObject({
                {"association", ApiSectionReferenceAssociationDocument(key, s.sectionReferences.Lookup(key))},
                {"deferredArchives", V::makeArray(std::move(archives))}}));
        }
        s.sectionReferenceHistoryDocument = V::makeArray(std::move(maps)); // 构造失败不发布半份，也不丢原键或坐标。
    }
    Evidence::JsonArray agentLoaderThreads;
    for (const auto& loader : s.agentLoaders) {
        const auto& id = loader.identity;
        agentLoaderThreads.push_back(V::makeObject({{"source", V::makeString("controller-existing-agent-loader-return")},
            {"pid", V::makeUInt(id.pid)}, {"creationFileTime", V::makeString(std::to_string(id.processCreation))},
            {"tid", V::makeUInt(id.tid)}, {"threadCreationFileTime", V::makeString(std::to_string(id.threadCreation))},
            {"registeredOwner", loader.registeredOwner.empty() ? V::makeNull() : V::makeString(loader.registeredOwner)},
            {"error", V::makeUInt(loader.error)}, {"execution", V::makeNull()}}));
    }
    Evidence::JsonArray workerIntervals;
    constexpr const char* workerStages[]{"handoff-poll", "execution-archive", "native-continue", "owner-snapshot",
        "source-drain", "control-apply", "execution-control", "admission-advance", "request-pause-restore",
        "event-observation", "control-publication", "failed-target-recovery", "handoff-pipe", "member-tracking"};
    static_assert(std::size(workerStages) == std::tuple_size_v<decltype(s.workerTiming)>);
    for (std::size_t i = 0; i < s.workerTiming.size(); ++i) {
        const auto& timing = s.workerTiming[i];
        workerIntervals.push_back(V::makeObject({{"stage", V::makeString(workerStages[i])},
            {"calls", V::makeString(std::to_string(timing.calls))},
            {"totalMs", V::makeString(std::to_string(timing.totalMs))},
            {"maxMs", V::makeString(std::to_string(timing.maxMs))},
            {"maxBegin100ns", timing.calls ? V::makeString(std::to_string(timing.maxBegin100ns)) : V::makeNull()},
            {"maxEnd100ns", timing.calls ? V::makeString(std::to_string(timing.maxEnd100ns)) : V::makeNull()}}));
    }
    return V::makeObject({{"kind", V::makeString("api-transfer-handoff-v1")}, {"enabled", V::makeBool(s.started)},
        {"automaticTransfers", V::makeBool(s.automaticTransfers)}, // 与自身映像保护同步分别报告实际授权。
        {"workerTiming", V::makeObject({{"measurement", V::makeString("inclusive-monotonic-elapsed-ms; nested intervals overlap")},
            {"intervals", V::makeArray(std::move(workerIntervals))}})},
        {"agentLoaderThreads", V::makeArray(std::move(agentLoaderThreads))},
        {"imageWritesIncomplete", V::makeBool(s.ImageWritesIncomplete())},
        {"imageWrites", s.DescribeImageWrites()},
        {"cleanupComplete", V::makeBool(CleanupComplete())}, {"cleanupTerminal", V::makeBool(CleanupTerminal())},
        {"archiveIncomplete", V::makeBool(s.pendingExecutionAppend.has_value() || !s.archiveStatus || (s.closing && !s.current.collectionId.empty() && !s.nativeFinalDrainConfirmed))},
        {"executionArchiveFatal", V::makeBool(s.ExecutionArchiveFatal())}, {"callbacksDetached", V::makeBool(s.callbacksDetached)},
        {"closeWaitTimedOut", V::makeBool(s.closeWaitTimedOut)},
        {"imageProtectionCleanupTimeouts", V::makeString(std::to_string(s.protectionCleanupTimeouts))},
        {"windowHookReleasesPending", V::makeBool(s.WindowHookReleasesPending())},
        {"windowHookReleasesIncomplete", V::makeBool(s.WindowHookReleasesIncomplete())},
        {"windowHookEntryReleases", s.DescribeWindowHookReleases()},
        {"executionArchivePending", V::makeBool(s.pendingExecutionAppend.has_value())},
        {"rejectedExecutionMetadata", s.pendingExecutionAppend && s.pendingExecutionAppend->receipt.rejectedMetadata ?
            *s.pendingExecutionAppend->receipt.rejectedMetadata : V::makeNull()},
        {"rejectedExecutionOrdinal", s.pendingExecutionAppend && s.pendingExecutionAppend->receipt.rejectedMetadata ?
            V::makeString(std::to_string(s.pendingExecutionAppend->ordinal)) : V::makeNull()},
        {"rejectedExecutionAppendAttempted", s.pendingExecutionAppend && s.pendingExecutionAppend->receipt.rejectedMetadata ?
            V::makeBool(s.pendingExecutionAppend->appendAttempted) : V::makeNull()},
        {"firstExecutionArchiveResult", V::makeString(ProjectErrorName(s.firstExecutionArchiveFailure.error))},
        {"firstExecutionArchiveError", V::makeUInt(s.firstExecutionArchiveFailure.nativeError)},
        {"firstExecutionArchiveDetail", V::makeString(s.firstExecutionArchiveFailure.detail)},
        {"executionControls", V::makeArray(std::move(executionControls))},
        {"explicitTargetsIncomplete", V::makeBool(s.explicitTargets && s.explicitTargets->Incomplete())},
        {"captureKernelThreads", V::makeBool(s.kernelThreadSource != nullptr)},
        {"kernelThreadSource", s.kernelThreadSource ? s.kernelThreadSource->Describe() : V::makeNull()},
        {"debugThreadEntryIncomplete", V::makeBool(s.DebugThreadEntriesIncomplete())},
        {"debugThreadEntries", s.DescribeDebugThreadEntries()},
        {"kernelThreadTargets", s.explicitTargets ? s.explicitTargets->DescribeKernelThreads() : V::makeArray({})},
        {"apiThreadTargets", s.explicitTargets ? s.explicitTargets->DescribeApiThreads() : V::makeArray({})},
        {"apiThreadObservationError", V::makeUInt(s.apiThreadObservationError)},
        {"apiSectionMapTargets", s.explicitTargets ? s.explicitTargets->DescribeApiProcesses(ApiProcessObservationKind::SectionMap) : V::makeArray({})},
        {"apiSectionMapObservationError", V::makeUInt(s.apiSectionMapObservationError)},
        {"apiWriteTargets", s.explicitTargets ? s.explicitTargets->DescribeApiProcesses(ApiProcessObservationKind::MemoryWrite) : V::makeArray({})},
        {"apiWritePreparations", s.explicitTargets ? s.explicitTargets->DescribeApiPreparations(m::TransferHandoffKind::WriteObservationPrepare) : V::makeArray({})},
        {"apiResumePreparations", s.explicitTargets ? s.explicitTargets->DescribeApiPreparations(m::TransferHandoffKind::ThreadResume) : V::makeArray({})},
        {"apiWriteObservationError", V::makeUInt(s.apiWriteObservationError)},
        {"explicitTargets", V::makeArray(std::move(explicitTargets))},
        {"controlRevision", V::makeString(std::to_string(s.intent.revision))},
        {"appliedControlRevision", V::makeString(std::to_string(s.appliedControlRevision))},
        {"pauseRequested", V::makeBool(s.intent.paused)},
        {"memberControls", V::makeArray(std::move(memberControls))},
        {"threadControls", s.threadControl ? s.threadControl->Describe() : V::makeArray({})},
        {"retiredTargets", V::makeArray(std::move(retiredTargets))},
        {"heldMembers", V::makeUInt(std::count_if(s.current.members.begin(), s.current.members.end(), [](const auto& member) {
            return !member.control.clean && member.control.status == n::NativeControlStatus::Held;
        }))},
        {"sourcePid", V::makeUInt(s.sourcePid)}, {"sourceCreationFileTime", V::makeString(std::to_string(s.sourceCreation))},
        {"requests", V::makeUInt(s.requests)}, {"armed", V::makeUInt(s.armed)}, {"rejected", V::makeUInt(s.rejected)},
        {"firstRejectedRequest", s.firstRejectedRequest}, {"lastRejectedRequest", s.lastRejectedRequest},
        {"savedExecutionStops", V::makeUInt(s.saved)}, {"setupError", V::makeUInt(s.setupError)},
        {"savedExceptionRecords", V::makeUInt(s.savedExceptionRecords)},
        {"exceptionArchivePending", V::makeBool(s.exceptionArchivePending || s.pendingException.has_value())},
        {"nativePublicationPending", V::makeBool(s.nativePublicationPending)},
        {"nativeFinalDrainConfirmed", V::makeBool(s.nativeFinalDrainConfirmed)},
        {"exceptionArchiveBlocked", V::makeBool(s.exceptionArchiveBlocked)},
        {"exceptionArchiveResult", V::makeString(ProjectErrorName(s.exceptionArchiveStatus.error))},
        {"exceptionArchiveError", V::makeUInt(s.exceptionArchiveStatus.nativeError)},
        {"exceptionArchiveDetail", V::makeString(s.exceptionArchiveStatus.detail)},
        {"exceptionCoverageIncomplete", V::makeBool(s.exceptionCoverageIncomplete)},
        {"exceptionCoverage", V::makeArray(std::move(exceptionCoverage))},
        {"stackInstructionArchive", s.stackInstructionArchive.Describe()},
        {"imageLoadJournals", s.imageLoadArchive.Describe()},
        {"memoryPayloads", V::makeArray(std::move(payloads))},
        {"memoryPayloadExtractionIncomplete", V::makeBool(s.memoryIncomplete)},
        {"memoryMappingFailure", s.memoryMappingFailure},
        {"mappingLifecycleAccepted", V::makeString(std::to_string(s.mappingLifecycleAccepted))},
        {"mappingLifecycleRevoked", V::makeString(std::to_string(s.mappingLifecycleRevoked))},
        {"mappingProtectionObservedEvents", V::makeString(std::to_string(s.mappingProtectionObservedEvents))},
        {"mappingProtectionCoverageLossEvents", V::makeString(std::to_string(s.mappingProtectionCoverageLossEvents))},
        {"mappingLifecycleArchiveVerifiedEvents", V::makeString(std::to_string(s.mappingLifecycleArchiveVerifiedEvents))},
        {"mappingLifecycleArchiveBindingFailures", V::makeString(std::to_string(s.mappingLifecycleArchiveBindingFailures))},
        {"mappingLifecycleCounterOverflow", V::makeBool(s.mappingLifecycleCounterOverflow)},
        {"mappingLifecycleLast", s.mappingLifecycleLast},
        {"sectionReferencesInitialized", V::makeBool(s.sectionReferencesInitialized)},
        {"sectionReferencesRetired", V::makeBool(s.sectionReferencesRetired)},
        {"sectionReferenceSetupError", V::makeUInt(s.sectionReferenceSetupError)},
        {"sectionReferenceSourceError", V::makeUInt(s.sectionReferenceSourceError)},
        {"sectionReferenceMapCount", V::makeUInt(s.sectionReferenceMaps.size())},
        {"sectionReferenceDeferredMapCount", V::makeUInt(s.deferredSectionArchives.size())},
        {"sectionReferenceMachineId", s.sectionReferenceScope ? V::makeString(s.sectionReferenceScope->machineId) : V::makeNull()},
        {"sectionReferenceBootId", s.sectionReferenceScope ? V::makeString(s.sectionReferenceScope->bootId) : V::makeNull()},
        {"sectionReferenceLast", s.sectionReferenceLast},
        {"sectionReferenceLastAssociation", std::move(lastSectionAssociation)},
        {"sectionReferenceLastDetail", std::move(lastSectionAssociationDetail)},
        {"sectionReferenceDeferredLastArchive", std::move(deferredSectionArchive)},
        {"sectionReferenceHistoryState", V::makeString(sectionHistoryReady ? "retired-snapshot" : "awaiting-cleanup")},
        {"sectionReferenceObservedHistory", sectionHistoryReady && s.sectionReferenceScope ?
            s.sectionReferenceHistory.Document(*s.sectionReferenceScope) : V::makeNull()},
        {"sectionReferenceHistory", sectionHistoryReady && s.sectionReferenceHistoryDocument ?
            *s.sectionReferenceHistoryDocument : V::makeNull()},
        {"automaticThreadScopeIncomplete", V::makeBool(s.automaticThreadScopeIncomplete)},
        {"deferredExecutionError", V::makeUInt(s.deferredExecutionError)},
        {"memoryAppendBlocked", V::makeBool(s.memoryAppendBlocked)},
        {"memoryArchiveError", V::makeString(ProjectErrorName(s.memoryArchiveStatus.error))},
        {"memoryArchiveNativeError", V::makeUInt(s.memoryArchiveStatus.nativeError)},
        {"memoryArchiveDetail", V::makeString(s.memoryArchiveStatus.detail)},
        {"lastError", V::makeUInt(s.lastError)}, {"archiveError", V::makeUInt(s.archiveStatus.nativeError)},
        {"archiveResult", V::makeString(ProjectErrorName(s.archiveStatus.error))},
        {"archiveDetail", V::makeString(s.archiveStatus.detail)},
        {"pipeFailures", V::makeUInt(s.pipeFailures)}, {"firstPipeError", V::makeUInt(s.firstPipeError)},
        {"firstPipeFailurePhase", s.firstPipeFailurePhase ? V::makeString(s.firstPipeFailurePhase) : V::makeNull()},
        {"collectionId", V::makeString(s.current.collectionId)}, {"members", V::makeUInt(s.current.members.size())},
        {"acceptingTargets", V::makeBool(!s.closing && !s.cancel.load() && s.current.acceptingMembers)},
        {"clean", V::makeBool(s.current.clean)}, {"callbackFailed", V::makeBool(s.callbackFailed)},
        {"activeAgents", V::makeBool(HasActiveAgents())}, {"sources", V::makeArray(std::move(sources))},
        {"admissions", V::makeArray(std::move(admissions))},
        {"targets", V::makeArray(std::move(targets))},
        {"lastRetiredTargetRejection", s.lastRetiredTargetRejection},
        {"recursiveAgentReady", V::makeBool(!s.sources.empty() && std::all_of(s.sources.begin(), s.sources.end(),
            [](const auto& entry) {
                return entry.second.ready && !entry.second.failed && !entry.second.ended && !entry.second.stopping;
            }))}});
}
}
