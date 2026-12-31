#include "ImageWriteMonitor.h"
#include "../Control/NativeExecutionEvidence.h"

namespace ks::cli::behavior_analysis {
namespace {
using V = JsonValue;
V Text(std::string_view text) { return V::makeString(std::string(text)); }
V Count(std::uint64_t value) { return Text(std::to_string(value)); }
} // namespace

void ImageWriteMonitor::Start(std::uint64_t now) noexcept
{
    startedAt_ = now;
    started_ = true;
    reason_ = "observing";
}

bool ImageWriteMonitor::Expired(std::uint64_t now) const noexcept
{
    return started_ && durationMs_ != 0 && now - startedAt_ >= durationMs_;
}

void ImageWriteMonitor::Stop(std::string_view reason) noexcept
{
    if (stopped_) return; // 后续Close不得覆盖原到期、取消、归档或保护失败原因。
    stopped_ = true;
    stoppedAt_ = GetTickCount64();
    reason_ = reason;
    incomplete_ = incomplete_ || transactions_.Pending() || !armedObserved_ ||
        (reason != "image-monitor-duration-elapsed" && reason != "image-monitor-target-ended" &&
         reason != "requested" && reason != "closing" && reason != "eof");
}

const char* ImageWriteMonitor::Pump(const control::NativeControlResult& state,
    control::NativeDebugOwner& owner, NativeExecutionJournal& journal,
    const control::OwnerIdentity& identity, std::uint64_t& releaseSequence,
    std::optional<JsonValue>& saved)
{
    saved.reset(); // 不能把上一轮保存回执误报成本次新写。
    if (stopped_) return nullptr;
    const auto fail = [this](const char* stage) {
        incomplete_ = true;
        Stop(stage);
        return stage;
    };
    if (state.firstRecoveryFailure || state.status == control::NativeControlStatus::RecoveryRequired ||
        state.status == control::NativeControlStatus::Rejected)
        return fail("image-monitor-owner-failed");
    if (state.status == control::NativeControlStatus::Ended || state.status == control::NativeControlStatus::Closed ||
        state.status == control::NativeControlStatus::Detached)
        return "image-monitor-target-ended";
    if (!state.breakpoint || !state.breakpoint->imageWritePages)
        return fail("image-monitor-binding-lost");
    if (state.breakpoint->state == control::NativeBreakpointState::Retiring ||
        state.breakpoint->state == control::NativeBreakpointState::Retired)
        return fail("image-monitor-coverage-ended");
    armedObserved_ = armedObserved_ || state.breakpoint->state == control::NativeBreakpointState::Armed ||
        state.breakpoint->state == control::NativeBreakpointState::Held;
    if (state.status != control::NativeControlStatus::Held)
        return Expired(GetTickCount64()) ? "image-monitor-duration-elapsed" : nullptr;

    // 只使用原事件、原停止组和强线程身份；普通读、执行及应用异常不转成写入。
    const auto evidence = control::NativeImageWriteFromOwnedStop(state);
    const auto execution = evidence ? std::optional<control::NativeExecutionEvidence>{} : control::NativeExecutionFromOwnedStop(state);
    if (!evidence && (!execution || !execution->imageContentExecution)) return fail("image-monitor-unexpected-held-event");
    const auto& event = evidence ? evidence->event : execution->event;
    const auto& stopId = evidence ? evidence->stopId : execution->stopId;
    const auto& groupId = evidence ? evidence->groupId : execution->groupId;
    const auto revision = evidence ? evidence->stateRevision : execution->stateRevision;
    if (event.serial <= lastAttemptedEvent_) return fail("image-monitor-event-already-attempted");
    lastAttemptedEvent_ = event.serial; // 首次失败后仍禁止自动重试保存/Continue。
    Request request; // 原writer的内部值请求，不向目标注入任何命令或数据。
    request.params = V::makeArray({Text(stopId), Count(revision)});
    auto reply = journal.Save(request, false, identity, owner); // 原raw-native writer与原strict读回完整复用。
    saved = std::move(reply.result);
    if (!reply.ok) return fail("image-monitor-archive-failed");
    if (evidence) {
        if (const auto stage = transactions_.Check(evidence->write, event.serial, evidence->pid))
            return fail(stage); // 不支持解码仍先保存真实AV，然后停止覆盖并沿原Close恢复。
        transactions_.Commit(evidence->write, event.serial);
    } else {
        if (transactions_.Pending()) return fail("image-monitor-content-execution-during-pending-write");
        ++completedContentExecutions_;
    }
    // writer/strict可能耗时；到期后只保留已提交事实，原Close恢复，不再开下一写窗口。
    if (Expired(GetTickCount64())) return "image-monitor-duration-elapsed";
    if (releaseSequence == UINT64_MAX) return fail("image-monitor-continue-sequence-exhausted");
    const auto requestId = std::string(control::kSequencedReleasePrefix) + std::to_string(++releaseSequence);
    const auto released = owner.Continue({identity, groupId, stopId,
        event, requestId, revision}); // 本次exact stop只提交一次。
    if (!released.release || !released.release->receipt ||
        released.release->receipt->result != control::ReleaseResult::Continued ||
        released.status == control::NativeControlStatus::RecoveryRequired)
        return fail("image-monitor-continue-failed");
    return nullptr;
}

JsonValue ImageWriteMonitor::Describe() const
{
    return V::makeObject({{"strategy", Text("remove-write-permission")},
        {"state", Text(stopped_ ? "stopped" : started_ ? "observing" : "not-started")},
        {"reason", Text(reason_)}, {"durationMs", Count(durationMs_)},
        {"elapsedMs", started_ ? Count((stopped_ ? stoppedAt_ : GetTickCount64()) - startedAt_) : V::makeNull()},
        {"armedObserved", V::makeBool(armedObserved_)},
        {"savedBefore", Count(transactions_.BeforeCount())},
        {"savedCompleted", Count(transactions_.CompletedCount())},
        {"savedContentInstructionCompleted", Count(completedContentExecutions_)},
        {"pendingWrite", V::makeBool(transactions_.Pending())}, {"incomplete", V::makeBool(Incomplete())},
        {"lastAttemptedEvent", Count(lastAttemptedEvent_)},
        {"accessScope", Text("debuggee user-mode writes to owner-admitted image pages while owned protection remains intact")},
        {"window", Text("one decoded write; original owner holds peer threads and rearms before releasing its suspend increments")},
        {"protectionValidation", Text("at native event/control boundaries and idle owner checks; asynchronous changes may precede detection")},
        {"uncovered", Text("external/kernel/alias writes; unobserved protection replacement or same-address remapping; transitions outside the debug event boundary")},
        {"mappingContinuityGuaranteed", V::makeBool(false)}, {"crossCoreWindowFree", V::makeBool(false)},
        {"cleanup", Text("original native owner Close; failed protection/thread restoration retains original responsibility")}});
}

} // namespace ks::cli::behavior_analysis
