#include "NativeStackStringWrite.h"

#include <stdexcept>
#include <utility>

namespace ks::cli::behavior_analysis::control {

// Method declaration is supplied as a shared header hunk. This is the same owning
// ledger, never a parallel CALL tracker or a caller-supplied live-frame seed.
NativeStackFactResult NativeStackInstructionFacts::ObserveString(const NativeStackStringInput& input) noexcept
{
    NativeStackFactResult result;
    result.semanticVersion = 2;
    const auto originalFrames = frames_.size();
    const auto unknown = [&](NativeStackGap gap) noexcept {
        Invalidate(gap);
        result.gap = gap; result.iterationObserved = result.instructionCompleted = result.lifetimeContinuous = false;
        result.invalidatedFrames = result.evidence ? originalFrames : 0;
        return std::move(result);
    };
    try {
        if (input.pre.semanticVersion != 2 || !NativeStackStringRevisionSupported(input.revision) ||
            input.pre.stringWriteRevision != input.revision) return unknown(NativeStackGap::InstructionUnsupported);
        if (semanticVersion_ && semanticVersion_ != 2) Invalidate(NativeStackGap::IntervalBroken);
        semanticVersion_ = 2;
        NativeStackStringEvidence evidence;
        evidence.input = input;
        evidence.result = AnalyzeNativeStackStringWrite(evidence.input, frames_);
        result.evidence = NativeStackInstructionEvidence{input.pre, input.post, NativeStackStringInstructionPlan(input.pre)};
        result.evidence->stringEffects = std::make_shared<const NativeStackStringEvidence>(std::move(evidence));
        const auto& before = input.pre.frozen;
        if (newestCompletion_ && (before.event.backendInstanceId != newestCompletion_->backendInstanceId ||
            before.event.serial < newestCompletion_->serial)) return unknown(NativeStackGap::IntervalBroken);
        if (last_ && (last_->owner != before.owner || last_->thread != before.thread || last_->pid != before.pid ||
            last_->tid != before.tid || last_->processCreationTime != before.processCreationTime ||
            last_->threadCreationTime != before.threadCreationTime || last_->event != before.event ||
            last_->registers != before.registers || last_->stack != before.stack || !last_->flagsComplete ||
            !before.flagsComplete || ((last_->flags ^ before.flags) & ~std::uint32_t{0x10100})))
            return unknown(NativeStackGap::IntervalBroken);
        const auto& analyzed = result.evidence->stringEffects->result;
        if (analyzed.gap != NativeStackStringGap::None)
            return unknown(NativeStackStringFactGap(analyzed.gap));
        std::size_t overlaps = 0;
        for (const auto& i : analyzed.intersections) {
            if (i.gap != NativeStackStringGap::None || !i.frameAliveAtWrite) return unknown(NativeStackGap::FrameUnproven);
            if (!i.after.empty()) ++overlaps;
        }
        if (overlaps > budget_.slotWriteFacts) return unknown(NativeStackGap::BudgetExceeded);
        // Source string store may cover more than one slot. Keep its complete bytes and
        // each exact intersection in stringEffects, never squeeze into scalar byte arrays.
        std::optional<NativeStackFrozenFacts> next(input.post.frozen);
        std::optional<NativeEventKey> completion(input.post.frozen.event);
        last_ = std::move(next); newestCompletion_ = std::move(completion); lastGap_ = NativeStackGap::None;
        result.instructionCompleted = analyzed.instructionCompleted;
        result.iterationObserved = analyzed.extent == NativeStackStringExtent::IterationObserved;
        result.lifetimeContinuous = true;
        return result;
    } catch (const std::exception&) { return unknown(NativeStackGap::ResourceFailure); }
}
} // namespace ks::cli::behavior_analysis::control
