#include "NativeStackVectorWriteEffects.h"

#include <algorithm>
#include <utility>

namespace ks::cli::behavior_analysis::control {
namespace {
using Gap = NativeStackVectorWriteGap;
constexpr std::uint64_t UserEnd = 0x0000800000000000ULL;
constexpr std::uint32_t PreservedFlags = 0x8d5u | 0x200u | 0x400u | 0x3000u | 0x4000u |
    0x20000u | 0x40000u | 0x80000u | 0x100000u | 0x200000u;

bool Range(std::uint64_t at, std::uint64_t bytes) noexcept
{
    return at && at < UserEnd && bytes && bytes <= UserEnd - at;
}
bool Event(const NativeEventKey& event, const OwnerIdentity& owner) noexcept
{
    return !owner.backendInstanceId.empty() && event.backendInstanceId == owner.backendInstanceId && event.serial;
}

bool Identity(const NativeStackPreFacts& pre, const NativeStackPostFacts& post) noexcept
{
    const auto& a = pre.frozen; const auto& b = post.frozen;
    return !a.owner.sampleId.empty() && !a.owner.sessionId.empty() && !a.owner.epoch.empty() &&
        !a.thread.threadId.empty() && !a.thread.processInstanceId.empty() && a.pid && a.tid &&
        a.processCreationTime && a.threadCreationTime >= a.processCreationTime &&
        Event(a.event, a.owner) && Event(b.event, a.owner) && b.event.serial > a.event.serial &&
        a.owner == b.owner && a.thread == b.thread && a.pid == b.pid && a.tid == b.tid &&
        a.processCreationTime == b.processCreationTime && a.threadCreationTime == b.threadCreationTime &&
        pre.request.release.owner == a.owner && pre.request.release.event == a.event &&
        !pre.request.release.groupId.empty() && !pre.request.release.stopId.empty() &&
        !pre.request.release.requestId.empty() && pre.request.thread == a.thread &&
        pre.request.tid == a.tid && pre.request.threadCreationTime == a.threadCreationTime;
}
bool Completed(const NativeStackPreFacts& pre, const NativeStackPostFacts& post) noexcept
{
    const auto& r = post.completion;
    return pre.request.mode == NativeStepMode::Into && pre.heldEventVerified && pre.instructionVerifiedAtDispatch &&
        pre.operandBytesVerifiedAtDispatch && r.request == pre.request && r.state == NativeStepState::Completed &&
        !r.win32Error && !r.destination && !r.peerFailure && r.startIp == pre.frozen.registers.ip &&
        r.startSp == pre.frozen.registers.gpr[4] && r.observedIp == post.frozen.registers.ip &&
        r.observedSp == post.frozen.registers.gpr[4] && r.observedEvent == post.frozen.event &&
        r.stopGroupId && !r.stopGroupId->empty() && r.resourcesRestored && post.eventCode == 1 &&
        post.exceptionCode == 0x80000004u && post.firstChance && (post.observedDr6 & 0xe00f) == 0x4000 &&
        post.ownSingleInstructionTrapVerified && post.selectedThreadOnlyExecutionVerified;
}
bool Region(const NativeStackFrozenFacts& frozen, unsigned revision) noexcept
{
    const auto& s = frozen.stack;
    const bool bounds = revision == NativeStackVectorWriteLegacy ?
        (s.stackLimit >= s.regionBase && s.stackBase <= s.regionBase + s.regionBytes) :
        (s.stackLimit && s.stackBase <= UserEnd && frozen.registers.gpr[4] >= s.stackLimit &&
            frozen.registers.gpr[4] < s.stackBase && frozen.registers.gpr[4] >= s.regionBase &&
            frozen.registers.gpr[4] - s.regionBase < s.regionBytes && !(s.protection & ~std::uint32_t{0xff}));
    return s.capturedEvent == frozen.event && s.lifetimeVerified && !s.stackInstanceId.empty() &&
        !s.mappingLifetimeId.empty() && !s.regionVersion.empty() && !s.lifetimeSource.empty() && !s.lifetimeRecordId.empty() &&
        Range(s.regionBase, s.regionBytes) && s.allocationBase && s.allocationBase <= s.regionBase &&
        s.stackLimit < s.stackBase && bounds &&
        s.memoryState == MEM_COMMIT && s.memoryType == MEM_PRIVATE && !(s.protection & (PAGE_GUARD | PAGE_NOACCESS)) &&
        ((s.protection & 0xff) == PAGE_READWRITE || (s.protection & 0xff) == PAGE_EXECUTE_READWRITE);
}
bool InStack(const NativeStackRegionFacts& s, std::uint64_t at, std::size_t bytes, unsigned revision) noexcept
{
    return Range(at, bytes) && at >= s.stackLimit && at < s.stackBase && bytes <= s.stackBase - at &&
        (revision == NativeStackVectorWriteLegacy ||
            (at >= s.regionBase && at - s.regionBase < s.regionBytes && bytes <= s.regionBytes - (at - s.regionBase)));
}
bool Continuous(const NativeStackFrozenFacts& pre, const NativeStackFrozenFacts& post, unsigned revision) noexcept
{
    const auto& a = pre.stack; const auto& b = post.stack;
    return Region(pre, revision) && Region(post, revision) && b.continuousFromEvent == pre.event &&
        (revision == NativeStackVectorWriteLegacy || a.lifetimeSource == b.lifetimeSource) &&
        a.stackInstanceId == b.stackInstanceId && a.mappingLifetimeId == b.mappingLifetimeId && a.regionVersion == b.regionVersion &&
        a.allocationBase == b.allocationBase && a.regionBase == b.regionBase && a.regionBytes == b.regionBytes &&
        a.stackLimit == b.stackLimit && a.stackBase == b.stackBase && a.memoryState == b.memoryState &&
        a.memoryType == b.memoryType && a.protection == b.protection;
}

// 覆盖整个operand；缺口/失败块不能由另一块成功读取悄悄补成完整。重复覆盖必须同值。
Gap Bytes(const std::vector<NativeStackVectorMemoryBytes>& windows, const NativeEventKey& event,
    const std::string& request, const NativeStackVectorWritePlan& plan, std::vector<std::uint8_t>& output, Gap missing)
{
    output.assign(plan.bytes, 0);
    std::vector<bool> known(plan.bytes, false);
    for (const auto& w : windows) {
        if (w.event != event || w.requestId != request) return Gap::SnapshotBindingMismatch;
        if (!w.complete || !Range(w.address, w.bytes.size())) return missing;
        const auto first = (std::max)(plan.address, w.address);
        const auto end = (std::min)(plan.address + plan.bytes, w.address + w.bytes.size());
        for (auto at = first; at < end; ++at) {
            const auto i = static_cast<std::size_t>(at - plan.address);
            const auto value = w.bytes[static_cast<std::size_t>(at - w.address)];
            if (known[i] && output[i] != value) return Gap::ConflictingBytes;
            known[i] = true; output[i] = value;
        }
    }
    return std::all_of(known.begin(), known.end(), [](bool v) { return v; }) ? Gap::None : missing;
}

NativeStackVectorSlotIntersection Slot(const NativeStackFrameFact& frame, const NativeStackVectorWriteInput& input,
    const NativeStackVectorStoreFact& store)
{
    NativeStackVectorSlotIntersection out; out.frame = frame;
    const auto& before = input.pre.frozen;
    const auto& key = frame.key;
    if (key.owner != before.owner || key.thread != before.thread || !Event(key.callCompletedEvent, before.owner) ||
        key.callCompletedEvent.serial > before.event.serial || !Event(frame.callStartEvent, before.owner) ||
        frame.callStartEvent.serial >= key.callCompletedEvent.serial || frame.callRequestId.empty() ||
        key.stackInstanceId != before.stack.stackInstanceId || key.mappingLifetimeId != before.stack.mappingLifetimeId ||
        key.regionVersion != before.stack.regionVersion || !InStack(before.stack, key.slotAddress, 8, input.pre.vectorWriteRevision) ||
        before.registers.gpr[4] > key.slotAddress) return out;
    out.gap = Gap::None; out.frameAliveAtWrite = true; // packed store没有RSP中间转移；CPU相等已核。
    const auto first = (std::max)(store.address, key.slotAddress);
    const auto end = (std::min)(store.address + store.before.size(), key.slotAddress + 8);
    if (first < end) {
        out.address = first; out.bytes = static_cast<std::size_t>(end - first);
        const auto begin = static_cast<std::size_t>(first - store.address);
        out.before.assign(store.before.begin() + begin, store.before.begin() + begin + out.bytes);
        out.after.assign(store.after.begin() + begin, store.after.begin() + begin + out.bytes);
    }
    return out;
}
} // namespace

NativeStackVectorDecodeReceipt DecodeNativeStackVectorWrite(const NativeStackPreFacts& pre) noexcept
{
    NativeStackVectorDecodeReceipt out;
    try {
        out.event = pre.frozen.event; out.registers = pre.frozen.registers;
        out.fetch.address = pre.frozen.registers.ip; out.fetch.bytes = pre.instruction;
        out.fetch.length = pre.instructionBytes;
        if (!pre.frozen.nativeAmd64 || !pre.frozen.registersComplete) {
            out.error = ERROR_INVALID_PARAMETER; out.decodeGap = NativeFrozenWriteGap::InvalidInput; return out;
        }
        CONTEXT context{};
#if defined(_M_X64)
        const auto& g = pre.frozen.registers.gpr;
        context.Rip = pre.frozen.registers.ip; context.EFlags = pre.frozen.flags;
        context.Rax = g[0]; context.Rcx = g[1]; context.Rdx = g[2]; context.Rbx = g[3];
        context.Rsp = g[4]; context.Rbp = g[5]; context.Rsi = g[6]; context.Rdi = g[7];
        context.R8 = g[8]; context.R9 = g[9]; context.R10 = g[10]; context.R11 = g[11];
        context.R12 = g[12]; context.R13 = g[13]; context.R14 = g[14]; context.R15 = g[15];
#endif
        const auto decoded = ConsumeFrozenInstruction(context, out.fetch);
        out.error = decoded.error; out.decodeGap = decoded.gap; out.kind = decoded.kind;
        out.writeAddress = decoded.writeAddress; out.writeBytes = decoded.writeBytes;
        out.nextIp = decoded.nextIp; out.sourceRegisterIndex = decoded.sourceRegisterIndex;
    } catch (...) {
        out.error = ERROR_NOT_ENOUGH_MEMORY; out.decodeGap = NativeFrozenWriteGap::InvalidInput;
        out.writeAddress = 0; out.writeBytes = 0; out.nextIp = 0; out.sourceRegisterIndex = 0;
    }
    return out;
}

NativeStackVectorWritePlan PlanNativeStackVectorWrite(const NativeStackPreFacts& pre,
    const NativeStackVectorDecodeReceipt& decoded) noexcept
{
    const auto actual = DecodeNativeStackVectorWrite(pre);
    NativeStackVectorWritePlan out;
    out.decoderError = actual.error;
    if (pre.vectorWriteRevision != NativeStackVectorWriteLegacy && pre.vectorWriteRevision != NativeStackVectorWriteCurrent) {
        out.gap = Gap::UnsupportedRevision; return out;
    }
    if (!pre.frozen.nativeAmd64 || !pre.frozen.registersComplete) { out.gap = Gap::IncompleteRegisters; return out; }
    if (actual.error == ERROR_NOT_ENOUGH_MEMORY) { out.gap = Gap::ResourceFailure; return out; }
    if (decoded.event != actual.event || decoded.registers != actual.registers || decoded.fetch.address != actual.fetch.address ||
        decoded.fetch.length != actual.fetch.length || decoded.fetch.bytes != actual.fetch.bytes || decoded.error != actual.error ||
        decoded.decodeGap != actual.decodeGap || decoded.kind != actual.kind || decoded.writeAddress != actual.writeAddress ||
        decoded.writeBytes != actual.writeBytes || decoded.nextIp != actual.nextIp || decoded.sourceRegisterIndex != actual.sourceRegisterIndex) {
        out.gap = Gap::DecoderBindingMismatch; return out;
    }
    if (actual.error) {
        out.gap = actual.decodeGap == NativeFrozenWriteGap::MaskedEncoding ? Gap::MaskedEncoding :
            actual.decodeGap == NativeFrozenWriteGap::AlignmentInvalid ? Gap::AlignmentInvalid :
            actual.error == ERROR_NOT_SUPPORTED ? Gap::UnsupportedEncoding : Gap::DecoderUnavailable;
        return out;
    }
    if (actual.kind != NativeFrozenWriteKind::PackedVector) { out.gap = Gap::NotVectorStore; return out; }
    if (!Range(actual.writeAddress, actual.writeBytes) || !Range(actual.fetch.address, actual.fetch.length)) {
        out.gap = Gap::DecoderBindingMismatch; return out;
    }
    out.gap = Gap::None; out.address = actual.writeAddress; out.bytes = actual.writeBytes;
    out.nextIp = actual.nextIp; out.sourceRegisterIndex = actual.sourceRegisterIndex;
    return out;
}

NativeStackVectorWritePlan PlanNativeStackVectorWrite(const NativeStackPreFacts& pre) noexcept
{
    return PlanNativeStackVectorWrite(pre, DecodeNativeStackVectorWrite(pre));
}

NativeStackVectorWriteResult AnalyzeNativeStackVectorWrite(const NativeStackVectorWriteInput& input,
    std::span<const NativeStackFrameFact> liveFrames) noexcept
{
    NativeStackVectorWriteResult out;
    out.plan = PlanNativeStackVectorWrite(input.pre, input.decoded); out.gap = out.plan.gap;
    out.originalDecoderError = out.plan.decoderError;
    if (out.gap != Gap::None) return out;
    const auto& pre = input.pre; const auto& post = input.post;
    const auto& a = pre.frozen; const auto& b = post.frozen;
    if (!Identity(pre, post)) { out.gap = Gap::InvalidIdentity; return out; }
    if (!Completed(pre, post)) { out.gap = Gap::CompletionUnproven; return out; }
    if (!b.nativeAmd64 || !b.registersComplete || !a.flagsComplete || !b.flagsComplete) { out.gap = Gap::IncompleteRegisters; return out; }
    if (a.registers.gpr != b.registers.gpr || b.registers.ip != out.plan.nextIp || ((a.flags ^ b.flags) & PreservedFlags)) {
        out.gap = Gap::CpuResultMismatch; return out;
    }
    if (!Continuous(a, b, pre.vectorWriteRevision)) { out.gap = Gap::StackContinuityUnknown; return out; }
    if (!InStack(a.stack, out.plan.address, out.plan.bytes, pre.vectorWriteRevision) ||
        !InStack(a.stack, a.registers.gpr[4], 1, pre.vectorWriteRevision)) {
        out.gap = Gap::OutsideCurrentStack; return out;
    }
    try {
        NativeStackVectorStoreFact store;
        store.fromEvent = a.event; store.completedEvent = b.event; store.address = out.plan.address;
        out.gap = Bytes(input.before, a.event, pre.request.release.requestId, out.plan, store.before, Gap::BeforeBytesUnavailable);
        if (out.gap != Gap::None) return out;
        out.gap = Bytes(input.after, b.event, pre.request.release.requestId, out.plan, store.after, Gap::AfterBytesUnavailable);
        if (out.gap != Gap::None) return out;
        if (input.source) {
            const auto& source = *input.source;
            if (source.event != a.event || source.registerIndex != out.plan.sourceRegisterIndex) { out.gap = Gap::SnapshotBindingMismatch; return out; }
            if (!source.complete || source.bytes.size() != out.plan.bytes) { out.gap = Gap::SourceRegisterIncomplete; return out; }
            if (source.bytes != store.after) { out.gap = Gap::SourceResultMismatch; return out; }
            store.sourceVerified = true; store.expectedFromSource = source.bytes;
        }
        for (std::size_t i = 0; i < out.plan.bytes; ++i)
            if (store.before[i] != store.after[i]) store.changes.push_back({i, store.before[i], store.after[i]});
        store.actualStoreCompleted = true;
        for (const auto& frame : liveFrames) out.slots.push_back(Slot(frame, input, store));
        out.store = std::move(store);
    } catch (...) {
        out.gap = Gap::ResourceFailure; out.store.reset(); out.slots.clear();
    }
    return out;
}
} // namespace ks::cli::behavior_analysis::control
