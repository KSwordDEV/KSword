#include "NativeStackRuntimeFacts.h"
#include "NativeStackStringWriteCapture.h"
#include "NativeStackSlotObservation.h"

#include <algorithm>
#include <new>
#include <stdexcept>
#include <utility>

namespace ks::cli::behavior_analysis::control {
namespace {
bool SameRegionObservation(const NativeStackRegionFacts& a, const NativeStackRegionFacts& b) noexcept
{
    return a.allocationBase == b.allocationBase && a.regionBase == b.regionBase && a.regionBytes == b.regionBytes &&
        a.stackLimit == b.stackLimit && a.stackBase == b.stackBase && a.memoryState == b.memoryState &&
        a.memoryType == b.memoryType && a.protection == b.protection;
}
bool SameMemory(const NativeStackFrozenFacts& a, const NativeStackFrozenFacts& b) noexcept
{
    if (a.memoryCount != b.memoryCount || a.memoryCount > a.memory.size()) return false;
    for (std::size_t i = 0; i < a.memoryCount; ++i) {
        const auto& left = a.memory[i];
        const auto& right = b.memory[i];
        if (!left.complete || !right.complete || left.event != right.event || left.address != right.address ||
            left.count != right.count || left.count > left.bytes.size() ||
            !std::equal(left.bytes.begin(), left.bytes.begin() + left.count, right.bytes.begin())) return false;
    }
    return true;
}
} // namespace

std::shared_ptr<const NativeStackFactResult> NativeStackFactGap(NativeStackGap gap) noexcept
{
    constexpr auto count = static_cast<std::size_t>(NativeStackGap::ResourceFailure) + 1;
    static const auto records = [] {
        std::array<NativeStackFactResult, count> values{};
        for (std::size_t i = 0; i < values.size(); ++i) {
            values[i].gap = static_cast<NativeStackGap>(i);
            values[i].semanticVersion = 2;
        }
        return values;
    }();
    auto index = static_cast<std::size_t>(gap);
    if (!index || index >= records.size()) index = static_cast<std::size_t>(NativeStackGap::IncompleteCapture);
    return {std::shared_ptr<const NativeStackFactResult>{}, &records[index]};
}

bool NativeStackRuntimeFacts::Configure(const OwnerIdentity& owner, DWORD pid, std::uint64_t creation,
    const NativeStepRequest& request, const NativeEventKey& event, const DEBUG_EVENT& held,
    std::size_t readBudget) noexcept
{
    configured_ = dispatched_ = finalized_ = false;
    failureStage_ = nullptr;
    dispatchedStatusSlot_ = false;
    pre_.reset(); postFrozen_.reset(); postOperands_.reset();
    slotPrepare_.reset(); slotDispatch_.reset(); slotAfter_.reset();
    armedDr6_.reset(); dispatchDr6_.reset();
    postVectorOperands_.reset();
    dispatchStringOperands_.reset(); postStringOperands_.reset();
    result_ = NativeStackFactGap(NativeStackGap::IncompleteCapture);
    if (request.mode != NativeStepMode::Into || request.release.requestId.empty() || request.release.owner != owner ||
        request.release.event != event || event.backendInstanceId != owner.backendInstanceId || !event.serial ||
        !pid || !creation || held.dwProcessId != pid || held.dwThreadId != request.tid ||
        held.dwDebugEventCode != EXCEPTION_DEBUG_EVENT) {
        Invalidate(NativeStackGap::InvalidIdentity);
        return false;
    }
    try {
        origin_ = {owner, event, request, pid, creation};
        held_ = held;
        budget_ = {readBudget, 0};
        gap_ = NativeStackGap::None;
        configured_ = true;
        return true;
    } catch (const std::bad_alloc&) { Invalidate(NativeStackGap::ResourceFailure); }
    catch (const std::length_error&) { Invalidate(NativeStackGap::ResourceFailure); }
    return false;
}

bool NativeStackRuntimeFacts::Matches(const NativeStepRequest& request) const noexcept
{
    return configured_ && request == origin_.request;
}

void NativeStackRuntimeFacts::Invalidate(NativeStackGap gap, const char* stage) noexcept
{
    // 同一缺口再次经过Continue清退时保留具体原因，不被笼统的失败覆盖。
    if (stage || gap != gap_) failureStage_ = stage;
    facts_.Invalidate(gap);
    scopeLast_.reset();
    scopeId_.clear();
    gap_ = gap == NativeStackGap::None ? NativeStackGap::IntervalBroken : gap;
    dispatched_ = false;
    armedDr6_.reset(); dispatchDr6_.reset();
    result_ = NativeStackFactGap(gap_);
}

void NativeStackRuntimeFacts::Prepare(HANDLE process, HANDLE thread, const CONTEXT& context) noexcept
{
    if (!configured_ || gap_ == NativeStackGap::BudgetExceeded || gap_ == NativeStackGap::ResourceFailure) return;
    armedDr6_.reset(); dispatchDr6_.reset();
    pre_ = CaptureNativeStackPre(process, thread, origin_, held_, context, budget_, true);
    if (!pre_->status.Complete()) { Invalidate(pre_->status.gap, pre_->status.stage); return; }
    try {
        slotPrepare_ = std::make_shared<const NativeStackSlotReads>(
            CaptureNativeStackSlots(process, thread, origin_, held_, facts_.SlotCandidates()));
        if (!slotPrepare_->status.Complete()) Invalidate(slotPrepare_->status.gap, slotPrepare_->status.stage);
    } catch (const std::bad_alloc&) { Invalidate(NativeStackGap::ResourceFailure, "stack-slots-prepare-allocation"); }
    catch (const std::length_error&) { Invalidate(NativeStackGap::ResourceFailure, "stack-slots-prepare-capacity"); }
}

void NativeStackRuntimeFacts::FreezeArmDebugContext(const CONTEXT& context, bool ownsStatusSlot) noexcept
{
#if defined(_M_X64)
    if (!pre_ || !pre_->status.Complete() || !pre_->facts || gap_ != NativeStackGap::None) return;
    const auto& original = pre_->frozen.originalContext;
    constexpr DWORD64 reasons = 0xe00f; // 与原runtime的B0..B3/BD/BS/BT分派范围一致。
    const auto owned = DWORD64{0x4000} | (ownsStatusSlot ? DWORD64{2} : 0);
    // B0只能来自本次同地址、单独L0执行槽的原首机会事件；其它槽/BD/BT不得借Set清除。
    const bool sourceB0 = held_.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && held_.u.Exception.dwFirstChance &&
        held_.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_SINGLE_STEP &&
        (original.Dr6 & DWORD64{1}) && original.Rip == original.Dr0 &&
        (original.Dr7 & DWORD64{0xf0003}) == DWORD64{1};
    const auto allowedClears = owned | (sourceB0 ? DWORD64{1} : 0);
    if ((context.ContextFlags & CONTEXT_DEBUG_REGISTERS) != CONTEXT_DEBUG_REGISTERS ||
        (context.Dr6 & owned) || ((context.Dr6 & ~original.Dr6) & reasons) ||
        ((original.Dr6 & ~context.Dr6) & reasons & ~allowedClears)) {
        Invalidate(NativeStackGap::ResultMismatch, "stack-arm-debug-readback-mismatch");
        return;
    }
    // SetThreadContext可规范化OS拥有的字段。保留原pre和本次完整回读，不伪称请求值已被保留。
    armedDr6_ = dispatchDr6_ = context.Dr6;
#else
    (void)context;
    (void)ownsStatusSlot;
#endif
}

bool NativeStackRuntimeFacts::RecheckDispatch(HANDLE process, HANDLE thread, const CONTEXT& context,
    bool ownsStatusSlot, DWORD resumeFlagsAdded, DWORD64 resumeDr6Cleared) noexcept
{
    if (!pre_ || !pre_->status.Complete() || !pre_->facts || dispatched_ ||
        gap_ == NativeStackGap::BudgetExceeded || gap_ == NativeStackGap::ResourceFailure) return false;
#if defined(_M_X64)
    if (!armedDr6_ || !dispatchDr6_) {
        if (gap_ == NativeStackGap::None)
            Invalidate(NativeStackGap::IncompleteCapture, "stack-dispatch-arm-readback-missing");
        return false; // 保留Arm已返回的首错，不用再次采集把它覆盖成分派错误。
    }
#endif
    auto checked = CaptureNativeStackPre(process, thread, origin_, held_, context, budget_, true);
    dispatchStringOperands_ = std::move(checked.stringOperands); // Actual reread, never copied prepare bytes.
    // Keep this actual reread independently, even when a later comparison fails.
    // Moving the owning receipt does not substitute its bytes/timing for Prepare.
    if (checked.facts) pre_->facts->operandDispatch = std::move(checked.facts->operandPrepare);
    if (checked.facts) {
        pre_->facts->vectorMemoryDispatch = std::move(checked.facts->vectorMemoryPrepare);
        pre_->facts->vectorReadDispatch = std::move(checked.facts->vectorReadPrepare);
    }
    if (!checked.status.Complete() || !checked.facts) {
        Invalidate(checked.status.gap, checked.status.stage);
        return false;
    }
    auto& original = *pre_->facts;
    const auto& now = *checked.facts;
#if defined(_M_X64)
    // 地址/控制仍对原pre；DR6对同一原Arm/恢复的实际回读，不从旧异常状态反推OS写回值。
    const auto& debug = pre_->frozen.originalContext;
    constexpr DWORD64 slotControl = 0x00f0000c;
    const auto expectedDr7 = ownsStatusSlot ? (debug.Dr7 & ~slotControl) | DWORD64{4} : debug.Dr7;
    // RF/B0仅能来自runtime对原owner真实读改写路径的核验，不能全局忽略这两位。
    if ((resumeFlagsAdded & ~DWORD{0x10000}) || (resumeDr6Cleared & ~DWORD64{1})) {
        Invalidate(NativeStackGap::ResultMismatch, "stack-dispatch-unexpected-resume-delta");
        return false;
    }
    if ((debug.ContextFlags & CONTEXT_DEBUG_REGISTERS) != CONTEXT_DEBUG_REGISTERS ||
        (context.ContextFlags & CONTEXT_DEBUG_REGISTERS) != CONTEXT_DEBUG_REGISTERS ||
        (original.frozen.flags & 0x100) || context.Dr0 != debug.Dr0 || context.Dr2 != debug.Dr2 ||
        context.Dr3 != debug.Dr3 || context.Dr1 != (ownsStatusSlot ? 0 : debug.Dr1) ||
        NativeStackComparableDr7(context.Dr7) != NativeStackComparableDr7(expectedDr7) ||
        context.Dr6 != *dispatchDr6_) {
        Invalidate(NativeStackGap::ResultMismatch, "stack-dispatch-debug-context-mismatch");
        return false;
    }
#else
    (void)ownsStatusSlot;
#endif
    // 逐项保留失败位置；仅排除Windows CONTEXT的保留bit1，不放宽程序状态或指令完成条件。
    const char* mismatch = nullptr;
    if (original.frozen.registers != now.frozen.registers) mismatch = "stack-dispatch-registers-mismatch";
    else if (original.frozen.xmm != now.frozen.xmm) mismatch = "stack-dispatch-xmm-mismatch";
    else if (!original.frozen.flagsComplete || !now.frozen.flagsComplete ||
        (NativeStackComparableFlags(original.frozen.flags | std::uint32_t{0x100} | resumeFlagsAdded) !=
            NativeStackComparableFlags(now.frozen.flags)))
        mismatch = "stack-dispatch-flags-mismatch";
    else if (original.semanticVersion != now.semanticVersion || original.effectDecoderRevision != now.effectDecoderRevision)
        mismatch = "stack-dispatch-semantic-revision-mismatch";
    else if (original.instructionBytes != now.instructionBytes || original.instruction != now.instruction)
        mismatch = "stack-dispatch-instruction-mismatch";
    else if (!SameMemory(original.frozen, now.frozen)) mismatch = "stack-dispatch-memory-mismatch";
    else if (original.vectorWriteRevision != now.vectorWriteRevision ||
        original.vectorMemoryPrepare.size() != original.vectorMemoryDispatch.size())
        mismatch = "stack-dispatch-vector-memory-count-mismatch";
    else if (!SameRegionObservation(original.frozen.stack, now.frozen.stack)) mismatch = "stack-dispatch-region-mismatch";
    if (!mismatch) {
        for (std::size_t i = 0; i < original.vectorMemoryPrepare.size(); ++i) {
            const auto& a = original.vectorMemoryPrepare[i];
            const auto& b = original.vectorMemoryDispatch[i];
            if (!a.complete || !b.complete || a.event != b.event || a.address != b.address ||
                a.count != b.count || !a.count || a.count > a.bytes.size() ||
                !std::equal(a.bytes.begin(), a.bytes.begin() + a.count, b.bytes.begin())) {
                mismatch = "stack-dispatch-vector-memory-mismatch";
                break;
            }
        }
    }
    if (mismatch) {
        Invalidate(NativeStackGap::ResultMismatch, mismatch);
        return false;
    }
    try {
        slotDispatch_ = std::make_shared<const NativeStackSlotReads>(
            CaptureNativeStackSlots(process, thread, origin_, held_, facts_.SlotCandidates()));
        if (!slotPrepare_ || !slotDispatch_->status.Complete() ||
            !NativeStackSlotDispatchEqual(*slotPrepare_, *slotDispatch_)) {
            Invalidate(slotDispatch_->status.Complete() ? NativeStackGap::ResultMismatch : slotDispatch_->status.gap,
                "stack-slots-dispatch-mismatch-or-failure");
            return false;
        }
        original.slotPrepare = slotPrepare_;
        original.slotDispatch = slotDispatch_;
    } catch (const std::bad_alloc&) {
        Invalidate(NativeStackGap::ResourceFailure, "stack-slots-dispatch-allocation"); return false;
    } catch (const std::length_error&) {
        Invalidate(NativeStackGap::ResourceFailure, "stack-slots-dispatch-capacity"); return false;
    }
    if (pre_->plan.kind == NativeStackInstructionKind::StringStore &&
        (!pre_->stringOperands || !dispatchStringOperands_ ||
            !NativeStackStringDispatchMatches(original, *pre_->stringOperands, *dispatchStringOperands_))) {
        Invalidate(NativeStackGap::ResultMismatch, "stack-string-dispatch-memory-mismatch");
        return false;
    }
    original.heldEventVerified = true; // configured original Held, rechecked in dispatch path
    original.instructionVerifiedAtDispatch = true;
    original.operandBytesVerifiedAtDispatch = true;
    dispatchedStatusSlot_ = ownsStatusSlot;
    dispatched_ = true;
    return true;
}

void NativeStackRuntimeFacts::CapturePost(HANDLE process, HANDLE thread, const NativeEventKey& key,
    const DEBUG_EVENT& event, const CONTEXT& context) noexcept
{
    if (!configured_ || !dispatched_ || !pre_ || !pre_->facts || finalized_ ||
        gap_ == NativeStackGap::BudgetExceeded || gap_ == NativeStackGap::ResourceFailure) return;
    // 只保存首个完成候选上下文；后来的事件不能覆盖先前失败/真实 post。
    if (postFrozen_) {
        if (!postFrozen_->facts || postFrozen_->facts->event != key) {
            Invalidate(NativeStackGap::IntervalBroken);
        }
        return;
    }
#if defined(_M_X64)
    // 支持的 CPU 指令不修改 DR。原 BS 交付前比较非自有调试状态，恢复后不重建。
    const auto& debug = pre_->frozen.originalContext;
    constexpr DWORD64 slotControl = 0x00f0000c;
    const auto expectedDr7 = dispatchedStatusSlot_ ? (debug.Dr7 & ~slotControl) | DWORD64{4} : debug.Dr7;
    if ((context.ContextFlags & CONTEXT_DEBUG_REGISTERS) != CONTEXT_DEBUG_REGISTERS ||
        context.Dr0 != debug.Dr0 || context.Dr2 != debug.Dr2 || context.Dr3 != debug.Dr3 ||
        context.Dr1 != (dispatchedStatusSlot_ ? 0 : debug.Dr1) ||
        NativeStackComparableDr7(context.Dr7) != NativeStackComparableDr7(expectedDr7)) {
        Invalidate(NativeStackGap::CompletionUnproven);
        return;
    }
#endif
    try {
        auto postOrigin = origin_;
        postOrigin.event = key;
        postFrozen_ = CaptureNativeStackFrozen(process, thread, postOrigin, event, context, budget_);
        postEvent_ = event;
        if (!postFrozen_->status.Complete() || !postFrozen_->facts) {
            Invalidate(postFrozen_->status.gap);
            return;
        }
        slotAfter_ = std::make_shared<const NativeStackSlotReads>(
            CaptureNativeStackSlots(process, thread, postOrigin, event, facts_.SlotCandidates()));
        if (!slotAfter_->status.Complete()) {
            Invalidate(slotAfter_->status.gap, slotAfter_->status.stage); return;
        }
        const auto& plan = pre_->plan;
        if (plan.kind == NativeStackInstructionKind::StringStore) {
            postStringOperands_ = CaptureNativeStackStringAfter(process, thread, postOrigin, event,
                *pre_->facts, *postFrozen_->facts, budget_);
            if (postStringOperands_->gap != NativeStackStringGap::None)
                Invalidate(NativeStackStringFactGap(postStringOperands_->gap), "stack-string-post-capture");
            return;
        }
        if (plan.kind == NativeStackInstructionKind::VectorStore) {
            postVectorOperands_ = CaptureNativeStackVectorOperands(process, thread, postOrigin, event,
                plan.writeAddress, plan.writeBytes, budget_);
            if (!postVectorOperands_->status.Complete()) Invalidate(postVectorOperands_->status.gap);
            return;
        }
        postOperands_ = CaptureNativeStackOperands(process, thread, postOrigin, event,
            std::span<const NativeStackReadRange>(plan.postReads.data(), plan.postReadCount), budget_);
        if (!postOperands_->status.Complete()) Invalidate(postOperands_->status.gap);
    } catch (const std::bad_alloc&) { Invalidate(NativeStackGap::ResourceFailure); }
    catch (const std::length_error&) { Invalidate(NativeStackGap::ResourceFailure); }
}

bool NativeStackRuntimeFacts::ApplyScopedLifetime(NativeStackPreFacts& pre, NativeStackPostFacts& post)
{
    if (!SameRegionObservation(pre.frozen.stack, post.frozen.stack)) return false;
    if (scopeLast_ && (scopeLast_->owner != pre.frozen.owner || scopeLast_->thread != pre.frozen.thread ||
        scopeLast_->event != pre.frozen.event || scopeLast_->pid != pre.frozen.pid ||
        scopeLast_->processCreationTime != pre.frozen.processCreationTime ||
        scopeLast_->threadCreationTime != pre.frozen.threadCreationTime ||
        !scopeLast_->flagsComplete || !pre.frozen.flagsComplete ||
        ((scopeLast_->flags ^ pre.frozen.flags) & ~std::uint32_t{0x10100}) ||
        scopeLast_->registers != pre.frozen.registers || !SameRegionObservation(scopeLast_->stack, pre.frozen.stack))) {
        scopeLast_.reset(); scopeId_.clear();
        // Let the SAME pure Observe input invalidate the old frame ledger. A
        // silent reset followed by a new CALL here would not replay identically.
        return false;
    }
    if (scopeId_.empty()) scopeId_ = pre.frozen.event.backendInstanceId + "/into/" + std::to_string(pre.frozen.event.serial);
    auto& before = pre.frozen.stack;
    if (scopeLast_) before = scopeLast_->stack;
    else {
        before.stackInstanceId = scopeId_ + "/stack";
        before.mappingLifetimeId = scopeId_ + "/region";
        before.regionVersion = scopeId_ + "/1";
        // These IDs describe only this owner's supported instruction scope.
        // No claim of OS allocation generations or external/kernel monitoring.
        before.lifetimeSource = "native-owner-supported-into-scope/no-external-writer-coverage";
        before.lifetimeRecordId = scopeId_ + "/event/" + std::to_string(pre.frozen.event.serial);
        before.lifetimeVerified = true;
    }
    auto& after = post.frozen.stack;
    after.stackInstanceId = before.stackInstanceId;
    after.mappingLifetimeId = before.mappingLifetimeId;
    after.regionVersion = before.regionVersion;
    after.lifetimeSource = before.lifetimeSource;
    after.lifetimeRecordId = scopeId_ + "/event/" + std::to_string(post.frozen.event.serial);
    after.lifetimeVerified = true;
    after.continuousFromEvent = pre.frozen.event;
    return true;
}

void NativeStackRuntimeFacts::Finalize(const NativeStepReceipt& receipt, const NativeStackWindowCertificate& proof) noexcept
{
    if (finalized_ || !configured_) return;
    finalized_ = true;
    try {
        if (gap_ == NativeStackGap::BudgetExceeded || gap_ == NativeStackGap::ResourceFailure) {
            result_ = NativeStackFactGap(gap_);
            facts_.Invalidate(gap_);
            return;
        }
        const bool vector = pre_ && pre_->plan.kind == NativeStackInstructionKind::VectorStore;
        const bool string = pre_ && pre_->plan.kind == NativeStackInstructionKind::StringStore;
        if (!dispatched_ || !pre_ || !pre_->facts || !postFrozen_ || !postFrozen_->facts ||
            !postFrozen_->status.Complete() ||
            (string ? (!pre_->stringOperands || !dispatchStringOperands_ || !postStringOperands_ ||
                pre_->stringOperands->gap != NativeStackStringGap::None || dispatchStringOperands_->gap != NativeStackStringGap::None ||
                postStringOperands_->gap != NativeStackStringGap::None) :
             vector ? (!postVectorOperands_ || !postVectorOperands_->status.Complete()) :
                (!postOperands_ || !postOperands_->status.Complete()))) {
            result_ = NativeStackFactGap(gap_ == NativeStackGap::None ? NativeStackGap::IncompleteCapture : gap_);
            facts_.Invalidate(result_->gap);
            return;
        }
        auto pre = *pre_->facts;
        NativeStackPostFacts post;
        post.completion = NativeStackCompletionFacts(receipt);
        post.frozen = *postFrozen_->facts;
        post.slotAfter = slotAfter_;
        if (vector) {
            post.vectorMemory = postVectorOperands_->memory;
            post.vectorRead = postVectorOperands_->reads;
        } else if (!string) {
            post.frozen.memory = postOperands_->memory;
            post.frozen.memoryCount = postOperands_->memoryCount;
            post.operandRead = postOperands_->readCapture;
        }
        post.eventCode = postEvent_.dwDebugEventCode;
        post.exceptionCode = postEvent_.u.Exception.ExceptionRecord.ExceptionCode;
        post.firstChance = postEvent_.u.Exception.dwFirstChance != 0;
#if defined(_M_X64)
        post.observedDr6 = postFrozen_->originalContext.Dr6;
#endif
        post.ownSingleInstructionTrapVerified = proof.ownBs;
        post.selectedThreadOnlyExecutionVerified = proof.allTargetPeersHeld && proof.eventChainCertified;
        if (post.selectedThreadOnlyExecutionVerified && proof.ownBs && dispatched_) {
            if (!ApplyScopedLifetime(pre, post)) {
                scopeLast_.reset(); scopeId_.clear();
            }
        } else {
            scopeLast_.reset(); scopeId_.clear();
        }
        NativeStackFactResult observed;
        if (string) {
            NativeStackStringInput input;
            input.revision = pre.stringWriteRevision; // Preserve the producing window's revision, including old non-REP records.
            input.pre = std::move(pre); input.post = std::move(post);
            input.prepare = *pre_->stringOperands; input.dispatch = *dispatchStringOperands_; input.after = *postStringOperands_;
            // Inputs are owning copies, identical to the enclosing raw evidence.
            observed = facts_.ObserveSlotWindow(input.pre, input.post, &input);
        } else observed = facts_.ObserveSlotWindow(pre, post);
        if (observed.lifetimeContinuous && observed.evidence) scopeLast_ = observed.evidence->post.frozen;
        else { scopeLast_.reset(); scopeId_.clear(); }
        result_ = std::make_shared<const NativeStackFactResult>(std::move(observed));
        gap_ = result_->gap;
    } catch (const std::bad_alloc&) {
        Invalidate(NativeStackGap::ResourceFailure);
    } catch (const std::length_error&) {
        Invalidate(NativeStackGap::ResourceFailure);
    }
}

} // namespace ks::cli::behavior_analysis::control
