#include "NativeStackInstructionFacts.h"
#include "NativeStackSse2Effects.h"
#include "NativeStackStringWrite.h"
#include "NativeStackInstructionEffects.h"
#include "NativeStackVectorWriteEffects.h"

#include <algorithm>
#include <new>
#include <stdexcept>
#include <utility>

namespace ks::cli::behavior_analysis::control {
namespace {
constexpr std::uint64_t UserEnd = 0x0000800000000000ULL;
constexpr std::uint64_t DebugReasons = 0xe00f, SingleStepReason = 0x4000;
constexpr std::uint32_t ExceptionEvent = 1, SingleStepException = 0x80000004;
constexpr std::uint32_t Committed = 0x1000, PrivateMemory = 0x20000;

bool Address(std::uint64_t value) noexcept { return value && value < UserEnd; }
bool Range(std::uint64_t base, std::size_t bytes) noexcept
{
    return Address(base) && bytes && bytes <= UserEnd - base;
}
bool Displace(std::uint64_t base, std::int64_t displacement, std::uint64_t& out) noexcept
{
    if (displacement < 0) {
        const auto magnitude = static_cast<std::uint64_t>(-(displacement + 1)) + 1;
        if (base < magnitude) return false;
        out = base - magnitude;
    } else {
        const auto delta = static_cast<std::uint64_t>(displacement);
        if (base >= UserEnd || delta >= UserEnd - base) return false;
        out = base + delta;
    }
    return Address(out);
}

bool Event(const NativeEventKey& event) noexcept
{
    return event.serial && !event.backendInstanceId.empty();
}
bool Owner(const OwnerIdentity& owner) noexcept
{
    return !owner.sampleId.empty() && !owner.sessionId.empty() &&
        !owner.epoch.empty() && !owner.backendInstanceId.empty();
}
bool Identity(const NativeStackFrozenFacts& facts) noexcept
{
    return Owner(facts.owner) && Event(facts.event) &&
        facts.event.backendInstanceId == facts.owner.backendInstanceId &&
        !facts.thread.threadId.empty() && !facts.thread.processInstanceId.empty() &&
        facts.pid && facts.tid && facts.processCreationTime &&
        facts.threadCreationTime >= facts.processCreationTime && facts.nativeAmd64;
}
bool SameTarget(const NativeStackFrozenFacts& left, const NativeStackFrozenFacts& right) noexcept
{
    return left.owner == right.owner && left.thread == right.thread &&
        left.pid == right.pid && left.tid == right.tid &&
        left.processCreationTime == right.processCreationTime &&
        left.threadCreationTime == right.threadCreationTime;
}
bool RequestMatches(const NativeStepRequest& request, const NativeStackFrozenFacts& facts) noexcept
{
    const auto& release = request.release;
    return request.mode == NativeStepMode::Into && release.owner == facts.owner &&
        release.event == facts.event && !release.requestId.empty() &&
        !release.groupId.empty() && !release.stopId.empty() &&
        request.thread == facts.thread && request.tid == facts.tid &&
        request.threadCreationTime == facts.threadCreationTime;
}
bool Region(const NativeStackFrozenFacts& facts) noexcept
{
    const auto& s = facts.stack;
    const auto protection = s.protection & 0xff;
    return s.lifetimeVerified && !s.stackInstanceId.empty() && !s.mappingLifetimeId.empty() &&
        !s.regionVersion.empty() && !s.lifetimeSource.empty() && !s.lifetimeRecordId.empty() &&
        s.capturedEvent == facts.event && s.memoryState == Committed && s.memoryType == PrivateMemory &&
        !(s.protection & ~std::uint32_t{0xff}) && (protection == 4 || protection == 0x40) &&
        s.allocationBase && s.allocationBase <= s.regionBase && s.regionBase < UserEnd && s.regionBytes &&
        s.regionBytes <= UserEnd - s.regionBase && s.stackLimit && s.stackLimit < s.stackBase &&
        s.stackBase <= UserEnd && facts.registers.gpr[4] >= s.stackLimit &&
        facts.registers.gpr[4] < s.stackBase;
}
bool SameRegion(const NativeStackRegionFacts& left, const NativeStackRegionFacts& right) noexcept
{
    // Proven source lifecycle IDs are required in addition to visible attributes.
    // Stack growth/layout changes deliberately end this minimal interval.
    return left.stackInstanceId == right.stackInstanceId && left.mappingLifetimeId == right.mappingLifetimeId &&
        left.regionVersion == right.regionVersion && left.lifetimeSource == right.lifetimeSource &&
        left.allocationBase == right.allocationBase && left.regionBase == right.regionBase &&
        left.regionBytes == right.regionBytes && left.stackLimit == right.stackLimit &&
        left.stackBase == right.stackBase && left.memoryState == right.memoryState &&
        left.memoryType == right.memoryType && left.protection == right.protection;
}
bool InStack(const NativeStackRegionFacts& stack, std::uint64_t address, std::size_t bytes) noexcept
{
    return Range(address, bytes) && address >= stack.stackLimit && address < stack.stackBase &&
        bytes <= stack.stackBase - address && address >= stack.regionBase &&
        address - stack.regionBase < stack.regionBytes && bytes <= stack.regionBytes - (address - stack.regionBase);
}

// Every supplied window must belong to this event. Contradictory duplicate
// windows are rejected instead of selecting whichever one happens to be first.
bool MemoryValid(const NativeStackFrozenFacts& facts) noexcept
{
    if (facts.memoryCount > facts.memory.size()) return false;
    for (std::size_t i = 0; i < facts.memoryCount; ++i) {
        const auto& a = facts.memory[i];
        if (!a.complete || a.event != facts.event || a.count > a.bytes.size() || !Range(a.address, a.count)) return false;
        for (std::size_t j = 0; j < i; ++j) {
            const auto& b = facts.memory[j];
            const auto begin = (std::max)(a.address, b.address);
            const auto end = (std::min)(a.address + a.count, b.address + b.count);
            for (auto cursor = begin; cursor < end; ++cursor)
                if (a.bytes[static_cast<std::size_t>(cursor - a.address)] !=
                    b.bytes[static_cast<std::size_t>(cursor - b.address)]) return false;
        }
    }
    return true;
}
bool Read(const NativeStackFrozenFacts& facts, std::uint64_t address, std::size_t count,
    std::array<std::uint8_t, 8>& bytes) noexcept
{
    if (!Range(address, count) || count > bytes.size()) return false;
    // Two exact windows can also jointly supply an operand; missing bytes stay unknown.
    for (std::size_t i = 0; i < count; ++i) {
        bool found = false;
        for (std::size_t j = 0; j < facts.memoryCount; ++j) {
            const auto& window = facts.memory[j];
            if (address + i >= window.address && address + i - window.address < window.count) {
                bytes[i] = window.bytes[static_cast<std::size_t>(address + i - window.address)];
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}
std::uint64_t Number(const std::array<std::uint8_t, 8>& bytes, std::size_t count = 8) noexcept
{
    std::uint64_t result = 0;
    for (std::size_t i = 0; i < count; ++i) result |= std::uint64_t{bytes[i]} << (i * 8);
    return result;
}
void Bytes(std::uint64_t value, std::array<std::uint8_t, 8>& out, std::size_t count) noexcept
{
    for (std::size_t i = 0; i < count; ++i) out[i] = static_cast<std::uint8_t>(value >> (i * 8));
}

class Decoder final {
public:
    explicit Decoder(const NativeStackPreFacts& pre) noexcept : pre_(pre) {}
    bool Read(unsigned count, std::uint64_t& value) noexcept
    {
        if (at_ > pre_.instructionBytes || count > pre_.instructionBytes - at_) return false;
        value = 0;
        for (unsigned i = 0; i < count; ++i) value |= std::uint64_t{pre_.instruction[at_++]} << (8 * i);
        return true;
    }
    bool Signed(unsigned count, std::int64_t& value) noexcept
    {
        std::uint64_t encoded = 0;
        if (!Read(count, encoded)) return false; // Only 1/4-byte signed values are requested.
        const auto sign = std::uint64_t{1} << (count * 8 - 1);
        value = (encoded & sign) ? static_cast<std::int64_t>(encoded) - static_cast<std::int64_t>(sign * 2) :
            static_cast<std::int64_t>(encoded);
        return true;
    }
    bool Finished() const noexcept { return at_ == pre_.instructionBytes; }
    bool Memory(std::uint64_t modrm, unsigned rex, std::uint64_t nextIp, std::uint64_t& address) noexcept
    {
        const auto mod = static_cast<unsigned>(modrm >> 6), rm = static_cast<unsigned>(modrm & 7);
        if (mod == 3) return false;
        unsigned displacementBytes = mod == 1 ? 1u : mod == 2 ? 4u : 0u;
        std::uint64_t base = 0, index = 0;
        bool absolute = false;
        if (rm == 4) {
            std::uint64_t sib = 0;
            if (!Read(1, sib)) return false;
            const auto baseReg = static_cast<unsigned>(sib & 7), indexReg = static_cast<unsigned>((sib >> 3) & 7);
            const auto scale = static_cast<unsigned>(sib >> 6);
            if (mod == 0 && baseReg == 5) { displacementBytes = 4; absolute = true; }
            else base = pre_.frozen.registers.gpr[baseReg + ((rex & 1) ? 8u : 0u)];
            if (indexReg != 4 || (rex & 2)) {
                index = pre_.frozen.registers.gpr[indexReg + ((rex & 2) ? 8u : 0u)];
                if (index > ((std::numeric_limits<std::uint64_t>::max)() >> scale)) return false;
                index <<= scale;
                absolute = false;
            }
        } else if (mod == 0 && rm == 5) {
            base = nextIp;
            displacementBytes = 4; // RIP-relative even when REX.B is set.
        } else base = pre_.frozen.registers.gpr[rm + ((rex & 1) ? 8u : 0u)];
        std::int64_t displacement = 0;
        if (displacementBytes && !Signed(displacementBytes, displacement)) return false;
        if (absolute) {
            address = static_cast<std::uint64_t>(displacement);
            return Address(address);
        }
        if (base > (std::numeric_limits<std::uint64_t>::max)() - index) return false;
        return Displace(base + index, displacement, address);
    }
private:
    const NativeStackPreFacts& pre_;
    std::size_t at_ = 0;
};

NativeStackInstructionPlan UnknownPlan(NativeStackGap gap) noexcept
{
    NativeStackInstructionPlan result;
    result.gap = gap;
    return result;
}
NativeStackTransferFact Transfer(const NativeStackPreFacts& pre, const NativeStackPostFacts& post,
    NativeStackInstructionKind kind)
{
    NativeStackTransferFact result;
    result.kind = kind;
    result.fromEvent = pre.frozen.event;
    result.completedEvent = post.frozen.event;
    result.fromIp = pre.frozen.registers.ip;
    result.toIp = post.frozen.registers.ip;
    result.fromSp = pre.frozen.registers.gpr[4];
    result.toSp = post.frozen.registers.gpr[4];
    result.actualTransferObserved = true;
    const auto& validation = post.targetValidation;
    if (validation && validation->event == post.frozen.event && validation->targetIp == result.toIp &&
        (validation->validity == NativeStackTargetValidity::Valid ||
            validation->validity == NativeStackTargetValidity::Invalid) &&
        !validation->source.empty() && !validation->recordId.empty()) {
        result.targetValidity = validation->validity;
        result.validation = validation;
    }
    return result;
}
} // namespace

NativeStackCompletionFacts::NativeStackCompletionFacts(const NativeStepReceipt& original)
    : request(original.request), state(original.state), stage(original.stage ? original.stage : ""),
      win32Error(original.win32Error), startIp(original.startIp), startSp(original.startSp),
      destination(original.destination), observedIp(original.observedIp), observedSp(original.observedSp),
      observedEvent(original.observedEvent), stopGroupId(original.stopGroupId),
      resourcesRestored(original.resourcesRestored), peerFailure(original.peerFailure),
      stackCaptureFailureStage(original.stackCaptureFailureStage ?
          std::optional<std::string>(original.stackCaptureFailureStage) : std::nullopt)
{
}

NativeStackInstructionPlan PlanNativeStackInstruction(const NativeStackPreFacts& pre) noexcept
{
    const auto& registers = pre.frozen.registers;
    if (!pre.frozen.nativeAmd64 || !pre.frozen.registersComplete || !Address(registers.ip) ||
        !Address(registers.gpr[4]) || !pre.instructionBytes || pre.instructionBytes > pre.instruction.size())
        return UnknownPlan(NativeStackGap::IncompleteCapture);
    NativeStackInstructionPlan plan;
    plan.instructionBytes = pre.instructionBytes;
    if (!Displace(registers.ip, static_cast<std::int64_t>(pre.instructionBytes), plan.nextIp))
        return UnknownPlan(NativeStackGap::ArithmeticOverflow);
    plan.expectedSp = registers.gpr[4];
    Decoder decoder(pre);
    std::uint64_t op = 0;
    if (!decoder.Read(1, op)) return UnknownPlan(NativeStackGap::InstructionUnsupported);
    bool operand16 = false;
    unsigned rex = 0;
    if (op == 0x66) {
        operand16 = true;
        if (!decoder.Read(1, op)) return UnknownPlan(NativeStackGap::InstructionUnsupported);
    }
    if (op >= 0x40 && op <= 0x4f) {
        rex = static_cast<unsigned>(op);
        if (!decoder.Read(1, op)) return UnknownPlan(NativeStackGap::InstructionUnsupported);
    }
    if (op == 0xe8 && !operand16 && !rex) {
        std::int64_t displacement = 0;
        std::uint64_t target = 0;
        if (!decoder.Signed(4, displacement) || !Displace(plan.nextIp, displacement, target))
            return UnknownPlan(NativeStackGap::InstructionUnsupported);
        plan.callTarget = target;
        plan.kind = NativeStackInstructionKind::Call;
    } else if (op == 0xff && !operand16) {
        std::uint64_t modrm = 0, address = 0;
        if (!decoder.Read(1, modrm) || ((modrm >> 3) & 7) != 2)
            return UnknownPlan(NativeStackGap::InstructionUnsupported);
        if ((modrm >> 6) == 3) {
            const auto reg = static_cast<unsigned>(modrm & 7) + ((rex & 1) ? 8u : 0u);
            if (!Address(registers.gpr[reg])) return UnknownPlan(NativeStackGap::ArithmeticOverflow);
            plan.callTarget = registers.gpr[reg];
        } else {
            if (!decoder.Memory(modrm, rex, plan.nextIp, address) || !Range(address, 8))
                return UnknownPlan(NativeStackGap::InstructionUnsupported);
            plan.indirectPointerAddress = address;
            plan.preReads[plan.preReadCount++] = {address, 8};
        }
        plan.kind = NativeStackInstructionKind::Call;
    } else if ((op == 0xc3 || op == 0xc2) && !operand16 && !rex) {
        std::uint64_t popBytes = 0;
        if (op == 0xc2 && !decoder.Read(2, popBytes)) return UnknownPlan(NativeStackGap::InstructionUnsupported);
        if (!Displace(registers.gpr[4], static_cast<std::int64_t>(8 + popBytes), plan.expectedSp))
            return UnknownPlan(NativeStackGap::ArithmeticOverflow);
        plan.kind = NativeStackInstructionKind::Ret;
        plan.slotAddress = registers.gpr[4];
        plan.preReads[plan.preReadCount++] = {plan.slotAddress, 8};
    } else if ((op == 0x81 || op == 0x83) && !operand16 && rex == 0x48) {
        std::uint64_t modrm = 0;
        std::int64_t immediate = 0;
        if (!decoder.Read(1, modrm) || (modrm != 0xc4 && modrm != 0xec) ||
            !decoder.Signed(op == 0x83 ? 1u : 4u, immediate) ||
            !Displace(registers.gpr[4], modrm == 0xec ? -immediate : immediate, plan.expectedSp))
            return UnknownPlan(NativeStackGap::InstructionUnsupported);
        plan.kind = NativeStackInstructionKind::StackAdjust;
    } else if (op == 0x90 && !operand16 && !rex) {
        plan.kind = NativeStackInstructionKind::Nop;
    } else if (op == 0x88 || op == 0x89 || op == 0xc6 || op == 0xc7 || op == 0xa2 || op == 0xa3) {
        const bool byte = op == 0x88 || op == 0xc6 || op == 0xa2;
        plan.writeBytes = byte ? 1u : (rex & 8) ? 8u : operand16 ? 2u : 4u;
        std::uint64_t value = 0;
        if (op == 0xa2 || op == 0xa3) {
            if (!decoder.Read(8, plan.writeAddress)) return UnknownPlan(NativeStackGap::InstructionUnsupported);
            value = registers.gpr[0];
        } else {
            std::uint64_t modrm = 0;
            if (!decoder.Read(1, modrm) || !decoder.Memory(modrm, rex, plan.nextIp, plan.writeAddress))
                return UnknownPlan(NativeStackGap::InstructionUnsupported);
            const auto group = static_cast<unsigned>((modrm >> 3) & 7);
            if (op == 0xc6 || op == 0xc7) {
                if (group) return UnknownPlan(NativeStackGap::InstructionUnsupported);
                const auto count = static_cast<unsigned>((std::min)(plan.writeBytes, std::size_t{4}));
                if (!decoder.Read(count, value)) return UnknownPlan(NativeStackGap::InstructionUnsupported);
                if (plan.writeBytes == 8 && (value & 0x80000000ULL)) value |= 0xffffffff00000000ULL;
            } else {
                const auto reg = group + ((rex & 4) ? 8u : 0u);
                value = byte && !rex && group >= 4 ? registers.gpr[group - 4] >> 8 : registers.gpr[reg];
            }
        }
        if (!Range(plan.writeAddress, plan.writeBytes)) return UnknownPlan(NativeStackGap::ArithmeticOverflow);
        Bytes(value, plan.storeBytes, plan.writeBytes);
        plan.preReads[plan.preReadCount++] = {plan.writeAddress, plan.writeBytes};
        plan.postReads[plan.postReadCount++] = {plan.writeAddress, plan.writeBytes};
        plan.kind = NativeStackInstructionKind::MovStore;
    } else return UnknownPlan(NativeStackGap::InstructionUnsupported);
    if (!decoder.Finished()) return UnknownPlan(NativeStackGap::InstructionUnsupported);
    if (plan.kind == NativeStackInstructionKind::Call) {
        if (!Displace(registers.gpr[4], -8, plan.expectedSp)) return UnknownPlan(NativeStackGap::ArithmeticOverflow);
        plan.slotAddress = plan.expectedSp;
        plan.preReads[plan.preReadCount++] = {plan.slotAddress, 8};
        plan.postReads[plan.postReadCount++] = {plan.slotAddress, 8};
    }
    plan.gap = NativeStackGap::None;
    return plan;
}

NativeStackInstructionFacts::NativeStackInstructionFacts(NativeStackFactBudget budget) noexcept : budget_(budget) {}

void NativeStackInstructionFacts::Invalidate(NativeStackGap gap) noexcept
{
    slotHistoryOnly_ = false;
    slotLast_.reset();
    frames_.clear();
    last_.reset();
    lastGap_ = gap == NativeStackGap::None ? NativeStackGap::IntervalBroken : gap;
}

NativeStackFactResult NativeStackInstructionFacts::Observe(const NativeStackPreFacts& pre,
    const NativeStackPostFacts& post) noexcept
{
    // 版本切换只能清退旧资格；旧 v1 分支的 opcode/flags 解释保持不变。
    if (semanticVersion_ && semanticVersion_ != pre.semanticVersion) {
        Invalidate(NativeStackGap::IntervalBroken);
    }
    semanticVersion_ = pre.semanticVersion;
    if (pre.semanticVersion == 2) {
        if (pre.vectorWriteRevision && pre.vectorWriteRevision <= NativeStackVectorWriteCurrent &&
            PlanNativeStackInstructionV2(pre).kind == NativeStackInstructionKind::VectorStore) {
            try {
                NativeStackVectorWriteInput input;
                input.pre = pre;
                input.post = post;
                return ObserveVector(input);
            } catch (const std::exception&) {
                Invalidate(NativeStackGap::ResourceFailure);
                NativeStackFactResult result;
                result.semanticVersion = 2;
                result.gap = NativeStackGap::ResourceFailure;
                return result;
            }
        }
        return ObserveV2(pre, post);
    }
    NativeStackFactResult result;
    const auto originalLiveFrames = frames_.size();
    const auto unknown = [this, &result, originalLiveFrames](NativeStackGap gap) noexcept {
        Invalidate(gap);
        result.instructionCompleted = false;
        result.lifetimeContinuous = false;
        result.gap = gap;
        result.invalidatedFrames = originalLiveFrames;
        result.createdFrame.reset();
        result.retiredFrame.reset();
        result.slotWrites.clear();
        result.transfer.reset();
        return std::move(result);
    };
    try {
        const auto plan = PlanNativeStackInstruction(pre);
        result.evidence = NativeStackInstructionEvidence{pre, post, plan};
        if (pre.semanticVersion != 1) {
            return unknown(NativeStackGap::InstructionUnsupported);
        }
        const auto& before = pre.frozen;
        const auto& after = post.frozen;
        const auto& receipt = post.completion;
        if (!Identity(before) || !Identity(after) || !SameTarget(before, after))
            return unknown(NativeStackGap::InvalidIdentity);
        if (!RequestMatches(pre.request, before) || receipt.request != pre.request)
            return unknown(NativeStackGap::NotExplicitInto);
        if (newestCompletion_ && (before.event.backendInstanceId != newestCompletion_->backendInstanceId ||
            before.event.serial < newestCompletion_->serial))
            return unknown(NativeStackGap::IntervalBroken);
        if (!pre.heldEventVerified || !pre.instructionVerifiedAtDispatch ||
            !before.registersComplete || !after.registersComplete || !MemoryValid(before) || !MemoryValid(after))
            return unknown(NativeStackGap::IncompleteCapture);
        if (receipt.state != NativeStepState::Completed || receipt.win32Error ||
            receipt.destination ||
            receipt.startIp != before.registers.ip || receipt.startSp != before.registers.gpr[4] ||
            receipt.observedEvent != after.event || receipt.observedIp != after.registers.ip ||
            receipt.observedSp != after.registers.gpr[4] || !receipt.stopGroupId || receipt.stopGroupId->empty() ||
            post.eventCode != ExceptionEvent ||
            post.exceptionCode != SingleStepException || !post.firstChance ||
            (post.observedDr6 & DebugReasons) != SingleStepReason || !post.ownSingleInstructionTrapVerified ||
            !receipt.resourcesRestored ||
            after.event.serial <= before.event.serial || !Address(after.registers.ip))
            return unknown(NativeStackGap::CompletionUnproven);
        if (plan.gap != NativeStackGap::None) return unknown(plan.gap);
        if (plan.preReadCount && !pre.operandBytesVerifiedAtDispatch)
            return unknown(NativeStackGap::IncompleteCapture);
        if (after.registers.gpr[4] != plan.expectedSp) return unknown(NativeStackGap::ResultMismatch);
        // Every supported instruction leaves all other integer registers intact.
        for (std::size_t i = 0; i < before.registers.gpr.size(); ++i)
            if (i != 4 && before.registers.gpr[i] != after.registers.gpr[i])
                return unknown(NativeStackGap::ResultMismatch);
        for (std::size_t i = 0; i < plan.preReadCount; ++i) {
            std::array<std::uint8_t, 8> bytes{};
            if (!Read(before, plan.preReads[i].address, plan.preReads[i].bytes, bytes))
                return unknown(NativeStackGap::MemoryUnavailable);
        }
        for (std::size_t i = 0; i < plan.postReadCount; ++i) {
            std::array<std::uint8_t, 8> bytes{};
            if (!Read(after, plan.postReads[i].address, plan.postReads[i].bytes, bytes))
                return unknown(NativeStackGap::MemoryUnavailable);
        }
        // Mapping lifetime is independent of the CPU completion. A real RET
        // remains an actual transfer even when no old frame can be trusted.
        if (!post.selectedThreadOnlyExecutionVerified)
            result.gap = NativeStackGap::CompletionUnproven;
        else if (!Region(before) || !Region(after) || after.stack.continuousFromEvent != before.event)
            result.gap = NativeStackGap::MappingContinuityUnknown;
        else if (!SameRegion(before.stack, after.stack)) result.gap = NativeStackGap::StackChanged;
        else if (last_ && (!SameTarget(*last_, before) || last_->event != before.event ||
            last_->registers != before.registers || last_->stack != before.stack))
            result.gap = NativeStackGap::IntervalBroken;
        bool lifetimeUsable = result.gap == NativeStackGap::None;
        std::optional<NativeStackFrameFact> append;
        bool retire = false, loseFrames = !lifetimeUsable;
        if (plan.kind == NativeStackInstructionKind::Call) {
            auto target = plan.callTarget;
            std::array<std::uint8_t, 8> slot{};
            if (plan.indirectPointerAddress) {
                if (!Read(before, *plan.indirectPointerAddress, 8, slot)) return unknown(NativeStackGap::MemoryUnavailable);
                target = Number(slot);
            }
            if (!target || !Address(*target) || after.registers.ip != *target ||
                !Read(after, plan.slotAddress, 8, slot) || Number(slot) != plan.nextIp)
                return unknown(NativeStackGap::ResultMismatch);
            result.transfer = Transfer(pre, post, plan.kind);
            if (lifetimeUsable && !InStack(before.stack, plan.slotAddress, 8)) {
                result.gap = NativeStackGap::StackChanged;
                lifetimeUsable = false;
                loseFrames = true;
            }
            if (lifetimeUsable) {
                for (const auto& frame : frames_)
                    if (plan.slotAddress < frame.key.slotAddress + 8 && frame.key.slotAddress < plan.slotAddress + 8)
                        return unknown(NativeStackGap::StackChanged);
                if (frames_.size() >= budget_.liveFrames || frames_.size() == frames_.max_size())
                    return unknown(NativeStackGap::BudgetExceeded);
                NativeStackFrameFact frame;
                frame.key = {before.owner, before.thread, after.event, before.stack.stackInstanceId,
                    before.stack.mappingLifetimeId, before.stack.regionVersion, plan.slotAddress};
                frame.callStartEvent = before.event;
                frame.callRequestId = pre.request.release.requestId;
                frame.callIp = before.registers.ip;
                frame.calleeIp = after.registers.ip;
                frame.returnIp = plan.nextIp;
                frame.initialSlotBytes = slot;
                result.createdFrame = frame;
                append = std::move(frame);
            }
        } else if (plan.kind == NativeStackInstructionKind::Ret) {
            std::array<std::uint8_t, 8> slot{};
            if (!Read(before, plan.slotAddress, 8, slot) ||
                Number(slot) != after.registers.ip) return unknown(NativeStackGap::ResultMismatch);
            result.transfer = Transfer(pre, post, plan.kind);
            if (lifetimeUsable && InStack(before.stack, plan.slotAddress, 8) &&
                !frames_.empty() && frames_.back().key.slotAddress == plan.slotAddress) {
                result.retiredFrame = frames_.back();
                result.transfer->differsFromCallReturn = after.registers.ip != frames_.back().returnIp;
                retire = true; // Consumed real slot retires even when its value was overwritten.
                // A diverted return proves consumption of this slot, but not
                // that execution resumed the enclosing caller's frame lifetime.
                if (*result.transfer->differsFromCallReturn) loseFrames = true;
                // RET imm16 must not silently skip a still-live enclosing slot.
                if (frames_.size() > 1 && after.registers.gpr[4] > frames_[frames_.size() - 2].key.slotAddress)
                    loseFrames = true;
            } else {
                if (result.gap == NativeStackGap::None) result.gap = NativeStackGap::FrameUnproven;
                loseFrames = true; // Keep the real RET transfer, never invent the departed frame.
            }
        } else {
            if (after.registers.ip != plan.nextIp) return unknown(NativeStackGap::ResultMismatch);
            if (plan.kind == NativeStackInstructionKind::MovStore) {
                std::array<std::uint8_t, 8> oldBytes{}, newBytes{};
                if (!Read(before, plan.writeAddress, plan.writeBytes, oldBytes) ||
                    !Read(after, plan.writeAddress, plan.writeBytes, newBytes) ||
                    !std::equal(newBytes.begin(), newBytes.begin() + plan.writeBytes, plan.storeBytes.begin()))
                    return unknown(NativeStackGap::ResultMismatch);
                for (const auto& frame : frames_) {
                    if (!lifetimeUsable) break;
                    const auto begin = (std::max)(plan.writeAddress, frame.key.slotAddress);
                    const auto end = (std::min)(plan.writeAddress + plan.writeBytes, frame.key.slotAddress + 8);
                    if (begin >= end) continue;
                    if (!InStack(before.stack, plan.writeAddress, plan.writeBytes)) {
                        result.gap = NativeStackGap::MappingContinuityUnknown;
                        loseFrames = true;
                        break;
                    }
                    if (result.slotWrites.size() >= budget_.slotWriteFacts)
                        return unknown(NativeStackGap::BudgetExceeded);
                    result.slotWrites.push_back({frame, after.event, plan.writeAddress, begin,
                        plan.writeBytes, static_cast<std::size_t>(end - begin), oldBytes, newBytes, true, true});
                }
            } else if (lifetimeUsable && plan.kind == NativeStackInstructionKind::StackAdjust && !frames_.empty() &&
                after.registers.gpr[4] > frames_.back().key.slotAddress) {
                // An ADD that abandons the current slot cannot leave that frame alive.
                loseFrames = true;
                result.gap = NativeStackGap::FrameUnproven;
            }
        }
        // Prepare every allocating value before publishing a state transition.
        // Failure yields Unknown and discards all live-frame authority.
        std::optional<NativeStackFrozenFacts> next(after);
        std::optional<NativeEventKey> nextCompletion(after.event);
        // vector growth may still allocate; failure is caught and invalidates the
        // entire interval. Let vector retain geometric growth for nested CALLs.
        if (append) frames_.push_back(std::move(*append));
        if (retire) frames_.pop_back();
        if (loseFrames) {
            result.invalidatedFrames = frames_.size();
            frames_.clear();
            if (result.gap == NativeStackGap::None) result.gap = NativeStackGap::FrameUnproven;
        }
        if (loseFrames) last_.reset();
        else last_ = std::move(next);
        newestCompletion_ = std::move(nextCompletion);
        result.instructionCompleted = true;
        result.lifetimeContinuous = !loseFrames;
        lastGap_ = result.gap;
        return result;
    } catch (const std::bad_alloc&) {
        return unknown(NativeStackGap::ResourceFailure);
    } catch (const std::length_error&) {
        return unknown(NativeStackGap::ResourceFailure);
    }
}

// v2 的通用采集计划只映射旧消费者必需的 CALL/RET/读写范围。
// ScalarEffect是既有非转移效果容器，不等同完整CPU已验证；revision13向量搬运
// 在独立effects.verificationScope保留XMM未观察，不能伪装为v1 NOP或StackAdjust。
NativeStackInstructionPlan PlanNativeStackInstructionV2(const NativeStackPreFacts& pre) noexcept
{
    try {
        if (pre.stringWriteRevision) {
            if (pre.stringWriteRevision > NativeStackStringWriteRevision) return UnknownPlan(NativeStackGap::InstructionUnsupported);
            const auto string = PlanNativeStackStringWrite(pre);
            if (string.kind != NativeStackStringKind::Unknown || string.gap != NativeStackStringGap::NotStringWrite)
                return NativeStackStringInstructionPlan(pre);
        }
        if (pre.vectorWriteRevision > NativeStackVectorWriteCurrent) return UnknownPlan(NativeStackGap::InstructionUnsupported);
        const bool sse2 = pre.effectDecoderRevision >= NativeStackEffectDecoderSse2Context &&
            NativeStackSse2Operation(PlanNativeStackInstructionEffects(NativeStackEffectInputFromPre(pre)).operation);
        if (pre.vectorWriteRevision && !sse2) {
            const auto vector = PlanNativeStackVectorWrite(pre, DecodeNativeStackVectorWrite(pre));
            if (vector.gap == NativeStackVectorWriteGap::ResourceFailure)
                return UnknownPlan(NativeStackGap::ResourceFailure);
            if (vector.gap == NativeStackVectorWriteGap::None) {
                NativeStackInstructionPlan plan;
                plan.kind = NativeStackInstructionKind::VectorStore;
                plan.gap = NativeStackGap::None;
                plan.instructionBytes = pre.instructionBytes;
                plan.nextIp = vector.nextIp;
                plan.expectedSp = pre.frozen.registers.gpr[4];
                plan.writeAddress = vector.address;
                plan.writeBytes = vector.bytes;
                return plan;
            }
        }
        const auto input = NativeStackEffectInputFromPre(pre);
        const auto effect = PlanNativeStackInstructionEffects(input);
        NativeStackInstructionPlan plan;
        plan.gap = effect.gap;
        plan.instructionBytes = effect.instructionBytes;
        plan.nextIp = effect.nextIp;
        plan.preReads = effect.preReads;
        plan.preReadCount = effect.preReadCount;
        plan.postReads = effect.postReads;
        plan.postReadCount = effect.postReadCount;
        if (effect.gap != NativeStackGap::None) {
            return plan;
        }
        using Op = NativeStackEffectOperation;
        plan.kind = effect.operation == Op::Call ? NativeStackInstructionKind::Call :
            effect.operation == Op::Ret ? NativeStackInstructionKind::Ret :
            effect.operation == Op::Nop ? NativeStackInstructionKind::Nop :
            sse2 ? NativeStackInstructionKind::Sse2Effect : NativeStackInstructionKind::ScalarEffect;
        const auto resolved = ResolveNativeStackInstructionEffects(input);
        if (resolved.gap == NativeStackGap::None) {
            plan.expectedSp = resolved.expectedRegisters.gpr[4];
            plan.slotAddress = resolved.returnSlot.value_or(0);
            if (effect.operation == Op::Call) {
                plan.callTarget = resolved.transferTarget;
            }
            if (resolved.write) {
                plan.writeAddress = resolved.write->address;
                plan.writeBytes = resolved.write->bytes;
                plan.storeBytes = resolved.write->expected;
            }
            if (resolved.sse2Write) {
                plan.writeAddress = resolved.sse2Write->address;
                plan.writeBytes = 16;
                // storeBytes stays the old scalar field, zero and not a vector source.
            }
        }
        return plan;
    } catch (const std::exception&) {
        return UnknownPlan(NativeStackGap::ResourceFailure);
    }
}

NativeStackFactResult NativeStackInstructionFacts::ObserveVector(const NativeStackVectorWriteInput& input) noexcept
{
    NativeStackFactResult result;
    result.semanticVersion = 2;
    const auto originalFrames = frames_.size();
    const auto unknown = [&](NativeStackGap gap) noexcept {
        Invalidate(gap);
        result.gap = gap;
        result.instructionCompleted = result.lifetimeContinuous = false;
        result.invalidatedFrames = result.evidence ? originalFrames : 0;
        return std::move(result);
    };
    try {
        const auto& pre = input.pre;
        const auto& post = input.post;
        if (pre.semanticVersion != 2 || !pre.vectorWriteRevision || pre.vectorWriteRevision > NativeStackVectorWriteCurrent)
            return unknown(NativeStackGap::InstructionUnsupported);
        if (semanticVersion_ && semanticVersion_ != 2) Invalidate(NativeStackGap::IntervalBroken);
        semanticVersion_ = 2;
        NativeStackVectorWriteEvidence vector;
        vector.input = input;
        // The current frozen bytes are the sole decoder input, never a caller's success bool/EA.
        vector.input.decoded = DecodeNativeStackVectorWrite(pre);
        vector.input.before.clear();
        vector.input.after.clear();
        const auto append = [&](const auto& windows, auto& destination) {
            for (const auto& window : windows) {
                NativeStackVectorMemoryBytes bytes;
                bytes.event = window.event;
                bytes.requestId = pre.request.release.requestId;
                bytes.address = window.address;
                if (window.count <= window.bytes.size())
                    bytes.bytes.assign(window.bytes.begin(), window.bytes.begin() + window.count);
                bytes.complete = window.complete && window.count && window.count <= window.bytes.size();
                destination.push_back(std::move(bytes));
            }
        };
        append(pre.vectorMemoryPrepare, vector.input.before);
        append(post.vectorMemory, vector.input.after);
        vector.result = AnalyzeNativeStackVectorWrite(vector.input, frames_);
        result.evidence = NativeStackInstructionEvidence{pre, post, PlanNativeStackInstructionV2(pre), {},
            std::make_shared<const NativeStackVectorWriteEvidence>(std::move(vector))};
        if (pre.vectorMemoryPrepare.empty() || pre.vectorMemoryPrepare.size() != pre.vectorMemoryDispatch.size())
            return unknown(NativeStackGap::IncompleteCapture);
        for (std::size_t i = 0; i < pre.vectorMemoryPrepare.size(); ++i) {
            const auto& a = pre.vectorMemoryPrepare[i];
            const auto& b = pre.vectorMemoryDispatch[i];
            if (!a.complete || !b.complete || !a.count || a.count > a.bytes.size() || a.count != b.count ||
                a.event != pre.frozen.event || b.event != a.event || a.address != b.address ||
                !std::equal(a.bytes.begin(), a.bytes.begin() + a.count, b.bytes.begin()))
                return unknown(NativeStackGap::ResultMismatch);
        }
        if (newestCompletion_ && (pre.frozen.event.backendInstanceId != newestCompletion_->backendInstanceId ||
            pre.frozen.event.serial < newestCompletion_->serial)) return unknown(NativeStackGap::IntervalBroken);
        if (last_ && (!SameTarget(*last_, pre.frozen) || last_->event != pre.frozen.event ||
            last_->registers != pre.frozen.registers || last_->stack != pre.frozen.stack ||
            !last_->flagsComplete || ((last_->flags ^ pre.frozen.flags) & ~std::uint32_t{0x10100})))
            return unknown(NativeStackGap::IntervalBroken);
        const auto& analyzed = result.evidence->vectorEffects->result;
        if (analyzed.gap != NativeStackVectorWriteGap::None || !analyzed.store) {
            using G = NativeStackVectorWriteGap;
            const auto gap = analyzed.gap == G::ResourceFailure ? NativeStackGap::ResourceFailure :
                analyzed.gap == G::InvalidIdentity ? NativeStackGap::InvalidIdentity :
                analyzed.gap == G::CompletionUnproven ? NativeStackGap::CompletionUnproven :
                analyzed.gap == G::StackContinuityUnknown ? NativeStackGap::MappingContinuityUnknown :
                analyzed.gap == G::OutsideCurrentStack ? NativeStackGap::StackChanged :
                analyzed.gap == G::CpuResultMismatch || analyzed.gap == G::SourceResultMismatch ? NativeStackGap::ResultMismatch :
                NativeStackGap::IncompleteCapture;
            return unknown(gap);
        }
        std::size_t overlaps = 0;
        for (const auto& slot : analyzed.slots) {
            if (slot.gap != NativeStackVectorWriteGap::None || !slot.frameAliveAtWrite)
                return unknown(NativeStackGap::FrameUnproven);
            if (slot.bytes) ++overlaps;
        }
        if (overlaps > budget_.slotWriteFacts) return unknown(NativeStackGap::BudgetExceeded);
        // Packed stores leave SP and all live frame identities unchanged. Keep full wide facts
        // in vectorEffects; never squeeze their bytes into the scalar eight-byte slotWrites.
        std::optional<NativeStackFrozenFacts> next(post.frozen);
        std::optional<NativeEventKey> completion(post.frozen.event);
        last_ = std::move(next);
        newestCompletion_ = std::move(completion);
        lastGap_ = NativeStackGap::None;
        result.instructionCompleted = result.lifetimeContinuous = true;
        return result;
    } catch (const std::exception&) {
        return unknown(NativeStackGap::ResourceFailure);
    }
}

// 完整 v2 原始事实状态机：所有肯定 CPU 事实先过原 Into 回执与值校验；
// 帧/槽事实另要求有序前缀和原 owner 隔离窗口。失败原子清退全部帧资格。
NativeStackFactResult NativeStackInstructionFacts::ObserveV2(const NativeStackPreFacts& pre,
    const NativeStackPostFacts& post) noexcept
{
    NativeStackFactResult result;
    result.semanticVersion = 2;
    const auto originalLiveFrames = frames_.size();
    const auto unknown = [&](NativeStackGap gap) noexcept {
        Invalidate(gap);
        result.instructionCompleted = false;
        result.lifetimeContinuous = false;
        result.gap = gap;
        // 分配发生在 evidence 冻结前时使用规范 gap-only 哨兵，不声称可重放计数。
        result.invalidatedFrames = result.evidence ? originalLiveFrames : 0;
        result.createdFrame.reset();
        result.retiredFrame.reset();
        result.slotWrites.clear();
        result.sse2SlotWrites.clear();
        result.transfer.reset();
        return std::move(result);
    };
    try {
        NativeStackEffectEvidence effects;
        effects.input = NativeStackEffectInputFromPre(pre);
        effects.post = NativeStackEffectSnapshotFromFrozen(post.frozen);
        effects.evaluation = EvaluateNativeStackInstructionEffects(effects.input, effects.post);
        result.evidence = NativeStackInstructionEvidence{pre, post, PlanNativeStackInstructionV2(pre),
            std::make_shared<const NativeStackEffectEvidence>(std::move(effects))};
        if (pre.vectorWriteRevision > NativeStackVectorWriteCurrent) return unknown(NativeStackGap::InstructionUnsupported);
        const auto& before = pre.frozen;
        const auto& after = post.frozen;
        const auto& receipt = post.completion;
        const auto& effect = *result.evidence->effects;
        const auto& evaluation = effect.evaluation;
        if (!Identity(before) || !Identity(after) || !SameTarget(before, after)) {
            return unknown(NativeStackGap::InvalidIdentity);
        }
        if (!RequestMatches(pre.request, before) || receipt.request != pre.request) {
            return unknown(NativeStackGap::NotExplicitInto);
        }
        if (newestCompletion_ && (before.event.backendInstanceId != newestCompletion_->backendInstanceId ||
            before.event.serial < newestCompletion_->serial)) {
            return unknown(NativeStackGap::IntervalBroken);
        }
        if (!pre.heldEventVerified || !pre.instructionVerifiedAtDispatch ||
            !before.registersComplete || !after.registersComplete || !before.flagsComplete || !after.flagsComplete ||
            !MemoryValid(before) || !MemoryValid(after) ||
            (evaluation.plan.preReadCount && !pre.operandBytesVerifiedAtDispatch)) {
            return unknown(NativeStackGap::IncompleteCapture);
        }
        if (receipt.state != NativeStepState::Completed || receipt.win32Error || receipt.destination ||
            receipt.startIp != before.registers.ip || receipt.startSp != before.registers.gpr[4] ||
            receipt.observedEvent != after.event || receipt.observedIp != after.registers.ip ||
            receipt.observedSp != after.registers.gpr[4] || !receipt.stopGroupId || receipt.stopGroupId->empty() ||
            post.eventCode != ExceptionEvent || post.exceptionCode != SingleStepException || !post.firstChance ||
            (post.observedDr6 & DebugReasons) != SingleStepReason || !post.ownSingleInstructionTrapVerified ||
            !receipt.resourcesRestored || after.event.serial <= before.event.serial || !Address(after.registers.ip)) {
            return unknown(NativeStackGap::CompletionUnproven);
        }
        if (!evaluation.postMatches) {
            return unknown(evaluation.gap);
        }
        // revision13精确向量load/copy只证明已观察栈相关状态；原完成/排它/帧分类
        // 仍逐项执行。本路径不保存XMM值、不创建vector source或传播凭据。
        // 原 runtime 拒绝既有 TF；v2 不把带竞争 TF 的输入重算成自有 Into。
        if (before.flags & 0x100) {
            return unknown(NativeStackGap::CompletionUnproven);
        }
        if (!post.selectedThreadOnlyExecutionVerified) {
            result.gap = NativeStackGap::CompletionUnproven;
        } else if (!Region(before) || !Region(after) ||
            !InStack(before.stack, before.registers.gpr[4], 1) || !InStack(after.stack, after.registers.gpr[4], 1) ||
            after.stack.continuousFromEvent != before.event) {
            result.gap = NativeStackGap::MappingContinuityUnknown;
        } else if (!SameRegion(before.stack, after.stack)) {
            result.gap = NativeStackGap::StackChanged;
        } else if (last_ && (!SameTarget(*last_, before) || last_->event != before.event ||
            last_->registers != before.registers || last_->stack != before.stack ||
            !last_->flagsComplete || ((last_->flags ^ before.flags) & ~std::uint32_t{0x10100}))) {
            result.gap = NativeStackGap::IntervalBroken;
        }
        bool loseFrames = result.gap != NativeStackGap::None;
        using Op = NativeStackEffectOperation;
        const auto operation = evaluation.plan.operation;
        if (operation == Op::Call || operation == Op::Ret) {
            result.transfer = Transfer(pre, post, operation == Op::Call ? NativeStackInstructionKind::Call : NativeStackInstructionKind::Ret);
        }
        std::optional<NativeStackFrameFact> append;
        bool retire = false;
        if (!loseFrames) {
            // 写入、RSP 中间变化和返回消费分别判断；不只比较最终 SP/IP。
            for (const auto& frame : frames_) {
                const auto disposition = ClassifyNativeStackEffectFrame(frame, pre, post, effect);
                if (disposition.aliveAtWrite && disposition.overlapBytes && evaluation.resolved.sse2Write) {
                    if (result.sse2SlotWrites.size() >= budget_.slotWriteFacts ||
                        result.sse2SlotWrites.size() == result.sse2SlotWrites.max_size()) return unknown(NativeStackGap::BudgetExceeded);
                    const auto& write = *evaluation.resolved.sse2Write;
                    result.sse2SlotWrites.push_back({frame, after.event, write.address, disposition.overlapAddress,
                        disposition.overlapBytes, write.before, write.expected, true, true});
                }
                if (disposition.aliveAtWrite && disposition.overlapBytes && evaluation.resolved.write) {
                    if (result.slotWrites.size() >= budget_.slotWriteFacts || result.slotWrites.size() == result.slotWrites.max_size()) {
                        return unknown(NativeStackGap::BudgetExceeded);
                    }
                    const auto& write = *evaluation.resolved.write;
                    result.slotWrites.push_back({frame, after.event, write.address, disposition.overlapAddress,
                        write.bytes, disposition.overlapBytes, write.before, write.expected, true, true});
                }
                const bool topRet = operation == Op::Ret && &frame == &frames_.back() && disposition.consumedByRet;
                if (topRet) {
                    retire = true;
                    result.retiredFrame = frame;
                    result.transfer->differsFromCallReturn = disposition.differsFromCallReturn;
                    if (disposition.differsFromCallReturn.value_or(false)) {
                        loseFrames = true;
                    }
                } else if (!disposition.aliveAfter) {
                    loseFrames = true;
                }
                if (disposition.gap != NativeStackGap::None && !topRet) {
                    result.gap = disposition.gap;
                    loseFrames = true;
                }
            }
            // 空帧账也检查所有中间 RSP，不能凭最终回落掩盖栈切换。
            for (std::size_t i = 0; i < evaluation.resolved.spTransitionCount; ++i) {
                if (!InStack(before.stack, evaluation.resolved.spTransitions[i].value, 1)) {
                    result.gap = NativeStackGap::StackChanged;
                    loseFrames = true;
                }
            }
            if (operation == Op::Ret && !retire) {
                result.gap = NativeStackGap::FrameUnproven;
                loseFrames = true;
            }
            if (operation == Op::Call && !loseFrames) {
                const auto slot = evaluation.resolved.returnSlot.value();
                if (!InStack(before.stack, slot, 8)) {
                    result.gap = NativeStackGap::StackChanged;
                    loseFrames = true;
                } else {
                    if (frames_.size() >= budget_.liveFrames || frames_.size() == frames_.max_size()) {
                        return unknown(NativeStackGap::BudgetExceeded);
                    }
                    NativeStackFrameFact frame;
                    frame.key = {before.owner, before.thread, after.event, before.stack.stackInstanceId,
                        before.stack.mappingLifetimeId, before.stack.regionVersion, slot};
                    frame.callStartEvent = before.event;
                    frame.callRequestId = pre.request.release.requestId;
                    frame.callIp = before.registers.ip;
                    frame.calleeIp = after.registers.ip;
                    frame.returnIp = evaluation.plan.nextIp;
                    frame.initialSlotBytes = evaluation.resolved.write->expected;
                    result.createdFrame = frame;
                    append = std::move(frame);
                }
            }
        }
        std::optional<NativeStackFrozenFacts> next(after);
        std::optional<NativeEventKey> completion(after.event);
        if (append) {
            frames_.push_back(std::move(*append));
        }
        if (retire) {
            frames_.pop_back();
        }
        if (loseFrames) {
            result.invalidatedFrames = frames_.size();
            frames_.clear();
            last_.reset();
            if (result.gap == NativeStackGap::None) {
                result.gap = NativeStackGap::FrameUnproven;
            }
        } else {
            last_ = std::move(next);
        }
        newestCompletion_ = std::move(completion);
        result.instructionCompleted = true;
        result.lifetimeContinuous = !loseFrames;
        lastGap_ = result.gap;
        return result;
    } catch (const std::bad_alloc&) {
        return unknown(NativeStackGap::ResourceFailure);
    } catch (const std::length_error&) {
        return unknown(NativeStackGap::ResourceFailure);
    }
}

} // namespace ks::cli::behavior_analysis::control
