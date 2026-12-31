#include "NativeStackSlotObservation.h"
#include "NativeStackInstructionEffects.h"
#include "NativeStackStringWrite.h"
#include "NativeStackVectorWriteEffects.h"

#include <algorithm>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace ks::cli::behavior_analysis::control {
namespace {
bool ReadComplete(const NativeStackOperandReadPhase& phase, const NativeEventKey& event,
    std::uint64_t address) noexcept
{
    if (phase.event != event || phase.clockDomain != event.backendInstanceId || phase.count != 1) return false;
    const auto& r = phase.reads[0];
    return r.attempted && r.succeeded && !r.nativeError && r.transferredBytes == 8 &&
        r.memory.complete && r.memory.count == 8 && r.memory.address == address && r.memory.event == event;
}
bool SameRead(const NativeStackOperandReadPhase& a, const NativeStackOperandReadPhase& b) noexcept
{
    return a.event == b.event && a.reads[0].memory.address == b.reads[0].memory.address &&
        a.reads[0].memory.bytes == b.reads[0].memory.bytes;
}
bool SameRegion(const NativeStackRegionFacts& a, const NativeStackRegionFacts& b) noexcept
{
    // Attribute equality is a snapshot check, NEVER a mapping generation proof.
    return a.allocationBase == b.allocationBase && a.regionBase == b.regionBase && a.regionBytes == b.regionBytes &&
        a.stackLimit == b.stackLimit && a.stackBase == b.stackBase && a.memoryState == b.memoryState &&
        a.memoryType == b.memoryType && a.protection == b.protection;
}
bool SameTarget(const NativeStackFrozenFacts& a, const NativeStackFrozenFacts& b) noexcept
{
    return a.owner == b.owner && a.thread == b.thread && a.pid == b.pid && a.tid == b.tid &&
        a.processCreationTime == b.processCreationTime && a.threadCreationTime == b.threadCreationTime;
}
bool Window(const NativeStackPreFacts& pre, const NativeStackPostFacts& post) noexcept
{
    const auto& a = pre.frozen; const auto& b = post.frozen; const auto& c = post.completion;
    return pre.semanticVersion == 2 && a.nativeAmd64 && b.nativeAmd64 &&
        a.registersComplete && b.registersComplete && a.flagsComplete && b.flagsComplete &&
        a.pid && a.tid && a.processCreationTime && a.threadCreationTime &&
        !a.owner.sampleId.empty() && !a.owner.sessionId.empty() && !a.owner.epoch.empty() &&
        !a.owner.backendInstanceId.empty() && !a.thread.threadId.empty() && !a.thread.processInstanceId.empty() &&
        SameTarget(a, b) && a.event.backendInstanceId == a.owner.backendInstanceId &&
        b.event.backendInstanceId == a.event.backendInstanceId && a.event.serial && b.event.serial > a.event.serial &&
        pre.request.mode == NativeStepMode::Into && pre.request.release.owner == a.owner &&
        pre.request.release.event == a.event && pre.request.thread == a.thread &&
        pre.request.tid == a.tid && pre.request.threadCreationTime == a.threadCreationTime &&
        !pre.request.release.requestId.empty() && !pre.request.release.stopId.empty() &&
        pre.heldEventVerified && pre.instructionVerifiedAtDispatch && pre.operandBytesVerifiedAtDispatch &&
        pre.instructionBytes && pre.instructionBytes <= pre.instruction.size() && !(a.flags & 0x100) &&
        c.request == pre.request && (c.state == NativeStepState::Completed || c.state == NativeStepState::IterationObserved) &&
        !c.win32Error && !c.destination &&
        c.startIp == a.registers.ip && c.startSp == a.registers.gpr[4] && c.observedIp == b.registers.ip &&
        c.observedSp == b.registers.gpr[4] && c.observedEvent == b.event && c.stopGroupId && !c.stopGroupId->empty() &&
        c.resourcesRestored && !c.peerFailure && post.eventCode == EXCEPTION_DEBUG_EVENT &&
        post.exceptionCode == EXCEPTION_SINGLE_STEP && post.firstChance &&
        (post.observedDr6 & 0xe00f) == 0x4000 && post.ownSingleInstructionTrapVerified &&
        post.selectedThreadOnlyExecutionVerified;
}
bool InRegion(const NativeStackRegionFacts& s, std::uint64_t address) noexcept
{
    return address && address <= UINT64_MAX - 8 && address >= s.stackLimit && address + 8 <= s.stackBase &&
        address >= s.regionBase && address - s.regionBase <= s.regionBytes &&
        s.regionBytes - (address - s.regionBase) >= 8;
}
} // namespace

bool NativeStackSlotDispatchEqual(const NativeStackSlotReads& a, const NativeStackSlotReads& b) noexcept
{
    if (!a.status.Complete() || !b.status.Complete() || a.slots.size() != b.slots.size()) return false;
    for (std::size_t i = 0; i < a.slots.size(); ++i) {
        const auto& left = a.slots[i]; const auto& right = b.slots[i];
        if (!ReadComplete(left, left.event, left.reads[0].memory.address) ||
            !ReadComplete(right, left.event, left.reads[0].memory.address) || !SameRead(left, right)) return false;
    }
    return true;
}

// This member deliberately uses the ORIGINAL frames_ container. A detached vector
// below owns the same elements during the old semantic call, not a second ledger.
// Historical candidates are never supplied to any semantic Observe method.
NativeStackFactResult NativeStackInstructionFacts::ObserveSlotWindow(const NativeStackPreFacts& pre,
    const NativeStackPostFacts& post, const NativeStackStringInput* string,
    const NativeStackVectorWriteInput* vector) noexcept
{
    const auto semantic = [&]() {
        return string ? ObserveString(*string) : vector ? ObserveVector(*vector) : Observe(pre, post);
    };
    if (!pre.slotPrepare && !pre.slotDispatch && !post.slotAfter) {
        // Old documents cannot continue or resurrect new snapshot history.
        if (slotHistoryOnly_) Invalidate(NativeStackGap::IntervalBroken);
        slotLast_.reset();
        return semantic();
    }
    try {
        auto report = std::make_shared<NativeStackSlotObservation>();
        report->prepare = pre.slotPrepare; report->dispatch = pre.slotDispatch; report->after = post.slotAfter;
        report->historyOnlyAtEntry = slotHistoryOnly_;
        const bool chained = !slotLast_ || (SameTarget(*slotLast_, pre.frozen) &&
            slotLast_->event == pre.frozen.event && slotLast_->registers == pre.frozen.registers &&
            slotLast_->flagsComplete && !((slotLast_->flags ^ pre.frozen.flags) & ~std::uint32_t{0x10100}) &&
            SameRegion(slotLast_->stack, pre.frozen.stack));
        report->originalWindowCertified = Window(pre, post) && chained;
        const bool all = pre.slotPrepare && pre.slotDispatch && post.slotAfter &&
            pre.slotPrepare->status.Complete() && pre.slotDispatch->status.Complete() && post.slotAfter->status.Complete() &&
            pre.slotPrepare->slots.size() == frames_.size() && pre.slotDispatch->slots.size() == frames_.size() &&
            post.slotAfter->slots.size() == frames_.size();
        report->fullLedgerCaptured = all;
        report->slots.reserve(frames_.size());
        bool dispatchEqual = all;
        for (std::size_t i = 0; i < frames_.size(); ++i) {
            NativeStackSlotComparison row;
            row.call = frames_[i];
            const auto address = row.call.key.slotAddress;
            row.bytesComparable = all && ReadComplete(pre.slotPrepare->slots[i], pre.frozen.event, address) &&
                ReadComplete(pre.slotDispatch->slots[i], pre.frozen.event, address) &&
                ReadComplete(post.slotAfter->slots[i], post.frozen.event, address);
            row.prepareDispatchEqual = row.bytesComparable && SameRead(pre.slotPrepare->slots[i], pre.slotDispatch->slots[i]);
            if (row.bytesComparable) row.contentChanged = pre.slotDispatch->slots[i].reads[0].memory.bytes !=
                post.slotAfter->slots[i].reads[0].memory.bytes;
            dispatchEqual = dispatchEqual && row.prepareDispatchEqual;
            report->slots.push_back(std::move(row));
        }
        const bool physicalRange = SameRegion(pre.frozen.stack, post.frozen.stack) &&
            std::all_of(frames_.begin(), frames_.end(), [&](const auto& frame) {
                return InRegion(pre.frozen.stack, frame.key.slotAddress) && InRegion(post.frozen.stack, frame.key.slotAddress);
            });
        const auto plan = PlanNativeStackInstructionV2(pre);
        const bool unsupported = plan.gap == NativeStackGap::InstructionUnsupported;
        const bool historical = slotHistoryOnly_ || unsupported;
        const auto previousCount = frames_.size();
        std::vector<NativeStackFrameFact> detached;
        if (historical) detached = std::move(frames_);
        auto result = semantic(); // All original ISA results/invalidations remain authoritative.
        if (!result.evidence) {
            Invalidate(result.gap == NativeStackGap::None ? NativeStackGap::IncompleteCapture : result.gap);
            return result; // Preserve the canonical original gap-only receipt.
        }
        const bool semanticOkay = result.gap == NativeStackGap::None && result.lifetimeContinuous &&
            (result.instructionCompleted || result.iterationObserved);
        const bool unsupportedOnly = unsupported && result.gap == NativeStackGap::InstructionUnsupported;
        const auto readFailure = [&]() {
            for (const auto& phase : {pre.slotPrepare, pre.slotDispatch, post.slotAfter})
                if (phase && !phase->status.Complete()) return phase->status.gap;
            return NativeStackGap::IncompleteCapture;
        };
        report->gap = !all ? readFailure() : !dispatchEqual ? NativeStackGap::ResultMismatch :
            !report->originalWindowCertified ? NativeStackGap::CompletionUnproven :
            !physicalRange ? NativeStackGap::MappingContinuityUnknown :
            (semanticOkay || unsupportedOnly) ? NativeStackGap::None :
            result.gap == NativeStackGap::None ? NativeStackGap::FrameUnproven : result.gap;
        report->maySubmitNextInto = report->gap == NativeStackGap::None && result.evidence.has_value();
        // Only the original semantic lifetime grants a live comparison; it never
        // grants a writer identity from differences. History remains historical.
        for (auto& row : report->slots) row.lifetimeCertified = !historical && semanticOkay &&
            report->originalWindowCertified && row.prepareDispatchEqual && physicalRange &&
            std::any_of(frames_.begin(), frames_.end(), [&](const auto& live) {
                return live.key.callCompletedEvent == row.call.key.callCompletedEvent &&
                    live.key.owner == row.call.key.owner && live.key.thread == row.call.key.thread &&
                    live.key.slotAddress == row.call.key.slotAddress;
            });
        if (historical && report->maySubmitNextInto) {
            if (result.createdFrame) {
                // A NEW original CALL can replace historical candidates. They
                // cannot become live again by matching their old address/value.
                slotHistoryOnly_ = false;
            } else {
                bool boundary = pre.frozen.registers.gpr[4] != post.frozen.registers.gpr[4] ||
                    plan.kind == NativeStackInstructionKind::Ret || plan.kind == NativeStackInstructionKind::Call;
                if (result.evidence && result.evidence->effects)
                    boundary = boundary || result.evidence->effects->evaluation.resolved.spTransitionCount != 0;
                if (!boundary) { frames_ = std::move(detached); slotHistoryOnly_ = !frames_.empty(); }
                else { frames_.clear(); slotHistoryOnly_ = false; }
            }
            // Semantic unknown still invalidates all formerly LIVE frames.
            if (unsupported && !report->historyOnlyAtEntry) result.invalidatedFrames = previousCount;
        }
        if (!report->maySubmitNextInto) Invalidate(report->gap);
        else slotLast_ = post.frozen;
        report->historyOnlyAfter = slotHistoryOnly_;
        result.slotObservation = std::move(report);
        return result;
    } catch (const std::bad_alloc&) {
        Invalidate(NativeStackGap::ResourceFailure);
    } catch (const std::length_error&) {
        Invalidate(NativeStackGap::ResourceFailure);
    }
    NativeStackFactResult failure;
    failure.semanticVersion = 2;
    failure.gap = NativeStackGap::ResourceFailure;
    return failure; // Original gap-only failure path, no partial positive rows.
}

bool NativeStackSlotObservationAllowsNext(const NativeStackFactResult& result) noexcept
{
    return result.slotObservation && result.slotObservation->revision == 1 &&
        result.slotObservation->gap == NativeStackGap::None && result.slotObservation->originalWindowCertified &&
        result.slotObservation->fullLedgerCaptured && result.slotObservation->maySubmitNextInto;
}
} // namespace ks::cli::behavior_analysis::control
