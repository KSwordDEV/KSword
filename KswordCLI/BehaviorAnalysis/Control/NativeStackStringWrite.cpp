#include "NativeStackStringWrite.h"
#include "NativeStepRuntime.h" // Existing Windows constants; no control methods are called here.

#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace ks::cli::behavior_analysis::control {
namespace {
using G = NativeStackStringGap;
constexpr std::uint64_t UserEnd = 0x0000800000000000ULL;
bool Range(NativeStackReadRange r) noexcept
{
    return r.bytes && r.address && r.address < UserEnd && r.bytes <= UserEnd - r.address;
}
bool Event(const NativeEventKey& e, const OwnerIdentity& o) noexcept
{
    return !o.backendInstanceId.empty() && e.backendInstanceId == o.backendInstanceId && e.serial;
}
bool Identity(const NativeStackPreFacts& p, const NativeStackPostFacts& q) noexcept
{
    const auto& a = p.frozen; const auto& b = q.frozen;
    return !a.owner.sampleId.empty() && !a.owner.sessionId.empty() && !a.owner.epoch.empty() &&
        !a.thread.threadId.empty() && !a.thread.processInstanceId.empty() && a.pid && a.tid && a.processCreationTime &&
        a.threadCreationTime >= a.processCreationTime && Event(a.event, a.owner) && Event(b.event, a.owner) &&
        b.event.serial > a.event.serial && a.owner == b.owner && a.thread == b.thread && a.pid == b.pid && a.tid == b.tid &&
        a.processCreationTime == b.processCreationTime && a.threadCreationTime == b.threadCreationTime &&
        p.request.release.owner == a.owner && p.request.release.event == a.event &&
        !p.request.release.requestId.empty() && !p.request.release.groupId.empty() && !p.request.release.stopId.empty() &&
        p.request.thread == a.thread && p.request.tid == a.tid && p.request.threadCreationTime == a.threadCreationTime;
}
bool WindowObserved(const NativeStackPreFacts& p, const NativeStackPostFacts& q,
    const NativeStackStringProgress& progress) noexcept
{
    const auto& r = q.completion;
    return p.request.mode == NativeStepMode::Into && p.heldEventVerified && p.instructionVerifiedAtDispatch &&
        p.operandBytesVerifiedAtDispatch && !(p.frozen.flags & 0x100u) && r.request == p.request &&
        (progress.repeatPending ? (r.state == NativeStepState::IterationObserved &&
            r.stage == "step-string-iteration-observed") : r.state == NativeStepState::Completed) &&
        !r.win32Error && !r.destination && !r.peerFailure &&
        (p.stringWriteRevision == NativeStackStringWriteLegacyRevision || !r.stackCaptureFailureStage) &&
        r.startIp == p.frozen.registers.ip && r.startSp == p.frozen.registers.gpr[4] &&
        r.observedIp == q.frozen.registers.ip && r.observedSp == q.frozen.registers.gpr[4] &&
        r.observedEvent == q.frozen.event && r.stopGroupId && !r.stopGroupId->empty() && r.resourcesRestored &&
        q.eventCode == EXCEPTION_DEBUG_EVENT && q.exceptionCode == EXCEPTION_SINGLE_STEP && q.firstChance &&
        (q.observedDr6 & 0xe00fu) == 0x4000u && q.ownSingleInstructionTrapVerified && q.selectedThreadOnlyExecutionVerified;
}
bool Region(const NativeStackFrozenFacts& f) noexcept
{
    const auto& s = f.stack;
    return s.capturedEvent == f.event && s.lifetimeVerified && !s.stackInstanceId.empty() &&
        !s.mappingLifetimeId.empty() && !s.regionVersion.empty() && !s.lifetimeSource.empty() && !s.lifetimeRecordId.empty() &&
        s.regionBytes <= (std::numeric_limits<std::size_t>::max)() &&
        Range({s.regionBase, static_cast<std::size_t>(s.regionBytes)}) && s.allocationBase && s.allocationBase <= s.regionBase &&
        s.stackLimit && s.stackLimit < s.stackBase && s.stackBase <= UserEnd &&
        s.memoryState == MEM_COMMIT && s.memoryType == MEM_PRIVATE && !(s.protection & ~std::uint32_t{0xff}) &&
        ((s.protection & 0xff) == PAGE_READWRITE || (s.protection & 0xff) == PAGE_EXECUTE_READWRITE) &&
        NativeStackStringDestinationInStack(f, {f.registers.gpr[4], 1});
}
bool Continuous(const NativeStackFrozenFacts& a, const NativeStackFrozenFacts& b) noexcept
{
    const auto& x = a.stack; const auto& y = b.stack;
    return Region(a) && Region(b) && y.continuousFromEvent == a.event && x.stackInstanceId == y.stackInstanceId &&
        x.mappingLifetimeId == y.mappingLifetimeId && x.regionVersion == y.regionVersion && x.lifetimeSource == y.lifetimeSource &&
        x.allocationBase == y.allocationBase && x.regionBase == y.regionBase && x.regionBytes == y.regionBytes &&
        x.stackLimit == y.stackLimit && x.stackBase == y.stackBase && x.memoryState == y.memoryState &&
        x.memoryType == y.memoryType && x.protection == y.protection;
}
bool Footprint(std::uint64_t start, std::uint64_t elements, unsigned width, bool backwards,
    unsigned bits, NativeStackReadRange& range) noexcept
{
    range = {};
    if (!elements) return true;
    const auto max = bits == 32 ? std::uint64_t{UINT32_MAX} : std::uint64_t{UINT64_MAX};
    if (elements > max / width || elements > (std::numeric_limits<std::size_t>::max)() / width) return false;
    const auto delta = elements * width;
    // This revision explicitly rejects pointer wrap, including the final update.
    // It never turns a wrapped string into one contiguous linear capture.
    if (backwards ? start < delta : start > max - delta) return false;
    range = {backwards ? start - (elements - 1) * width : start, static_cast<std::size_t>(delta)};
    return Range(range) && (bits != 32 || range.bytes - 1 <= UINT32_MAX - range.address);
}

G Bytes(const std::vector<NativeStackOperandReadPhase>& phases, const NativeEventKey& event,
    NativeStackReadRange range, std::vector<std::uint8_t>& bytes)
{
    bytes.clear();
    if (!range.bytes) return phases.empty() ? G::None : G::CaptureBindingMismatch;
    bytes.reserve(range.bytes);
    std::uint64_t cursor = range.address;
    for (const auto& phase : phases) {
        if (phase.event != event || phase.clockDomain != event.backendInstanceId ||
            !phase.count || phase.count > phase.reads.size()) return G::CaptureBindingMismatch;
        for (std::size_t i = 0; i < phase.count; ++i) {
            const auto& r = phase.reads[i]; const auto& m = r.memory;
            if (!r.attempted || !r.succeeded || r.nativeError || !m.complete || m.event != event ||
                m.address != cursor || !m.count || m.count > m.bytes.size() || r.transferredBytes != m.count ||
                m.count > range.bytes - bytes.size()) return G::CaptureBindingMismatch;
            const bool clock = r.qpcFrequency && *r.qpcFrequency && r.beginQpc && r.endQpc;
            if (r.clockState == NativeStackReadClockState::Observed && (!clock || *r.beginQpc > *r.endQpc))
                return G::CaptureBindingMismatch;
            if (r.clockState == NativeStackReadClockState::NotAttempted ||
                (r.clockState == NativeStackReadClockState::Unavailable && clock) ||
                (r.clockState == NativeStackReadClockState::Unordered && (!clock || *r.beginQpc <= *r.endQpc)))
                return G::CaptureBindingMismatch;
            bytes.insert(bytes.end(), m.bytes.begin(), m.bytes.begin() + m.count);
            cursor += m.count;
        }
    }
    return bytes.size() == range.bytes ? G::None : G::CaptureBindingMismatch;
}
bool KnownOverlap(const NativeStackReadRange& a, const std::vector<std::uint8_t>& left,
    const NativeStackReadRange& b, const std::vector<std::uint8_t>& right)
{
    if (!a.bytes || !b.bytes) return true;
    const auto begin = (std::max)(a.address, b.address);
    const auto end = (std::min)(a.address + a.bytes, b.address + b.bytes);
    for (auto at = begin; at < end; ++at)
        if (left[static_cast<std::size_t>(at - a.address)] != right[static_cast<std::size_t>(at - b.address)]) return false;
    return true;
}
bool ReadOrder(const NativeStackStringInput& input) noexcept
{
    std::optional<std::uint64_t> frequency, previousEnd;
    const auto visit = [&](const std::vector<NativeStackOperandReadPhase>& phases) {
        for (const auto& phase : phases) {
            if (phase.count > phase.reads.size()) return false;
            for (std::size_t i = 0; i < phase.count; ++i) {
                const auto& read = phase.reads[i];
                constexpr auto maxQpc = static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)());
                if ((read.qpcFrequency && (!*read.qpcFrequency || *read.qpcFrequency > maxQpc)) ||
                    (read.beginQpc && *read.beginQpc > maxQpc) || (read.endQpc && *read.endQpc > maxQpc)) return false;
                if (read.qpcFrequency) {
                    if (frequency && frequency != read.qpcFrequency) return false;
                    frequency = read.qpcFrequency;
                }
                if (read.clockState == NativeStackReadClockState::Observed) {
                    if (!read.beginQpc || !read.endQpc || (previousEnd && *previousEnd > *read.beginQpc)) return false;
                    previousEnd = read.endQpc;
                } else if (read.clockState != NativeStackReadClockState::Unavailable &&
                    read.clockState != NativeStackReadClockState::Unordered) return false;
            }
        }
        return true;
    };
    return visit(input.prepare.destination) && visit(input.prepare.source) && visit(input.dispatch.destination) &&
        visit(input.dispatch.source) && visit(input.after.destination) && visit(input.after.source);
}
NativeStackStringIntersection Intersection(const NativeStackFrameFact& frame, const NativeStackPreFacts& pre,
    const NativeStackStringStore& store)
{
    NativeStackStringIntersection out; out.frame = frame;
    const auto& f = pre.frozen; const auto& key = frame.key;
    if (key.owner != f.owner || key.thread != f.thread || !Event(key.callCompletedEvent, f.owner) ||
        !Event(frame.callStartEvent, f.owner) || frame.callStartEvent.serial >= key.callCompletedEvent.serial ||
        key.callCompletedEvent.serial > f.event.serial || frame.callRequestId.empty() ||
        key.stackInstanceId != f.stack.stackInstanceId || key.mappingLifetimeId != f.stack.mappingLifetimeId ||
        key.regionVersion != f.stack.regionVersion || !NativeStackStringDestinationInStack(f, {key.slotAddress, 8}) ||
        f.registers.gpr[4] > key.slotAddress) return out;
    out.gap = G::None; out.frameAliveAtWrite = true;
    const auto begin = (std::max)(store.address, key.slotAddress);
    const auto end = (std::min)(store.address + store.after.size(), key.slotAddress + 8);
    if (begin < end) {
        out.address = begin;
        const auto offset = static_cast<std::size_t>(begin - store.address);
        const auto count = static_cast<std::size_t>(end - begin);
        out.before.assign(store.before.begin() + offset, store.before.begin() + offset + count);
        out.after.assign(store.after.begin() + offset, store.after.begin() + offset + count);
    }
    return out;
}
} // namespace

NativeStackStringPlan PlanNativeStackStringWrite(const NativeStackPreFacts& pre) noexcept
{
    NativeStackStringPlan out;
    const auto size = pre.instructionBytes;
    if (!size || size > pre.instruction.size()) { out.gap = G::InexactEncoding; return out; }
    // Classification must not intercept prefixed scalar/vector instructions in the
    // shared planner. Unsupported string prefixes are rejected only for strings.
    std::size_t candidate = 0;
    for (; candidate < size; ++candidate) {
        const auto b = pre.instruction[candidate];
        if (b == 0x66 || b == 0x67 || b == 0xf0 || b == 0xf2 || b == 0xf3 ||
            b == 0x26 || b == 0x2e || b == 0x36 || b == 0x3e || b == 0x64 || b == 0x65 ||
            (b >= 0x40 && b <= 0x4f)) continue;
        break;
    }
    if (candidate == size || (pre.instruction[candidate] != 0xa4 && pre.instruction[candidate] != 0xa5 &&
        pre.instruction[candidate] != 0xaa && pre.instruction[candidate] != 0xab)) return out;
    std::size_t at = 0; bool op16 = false, addr32 = false, rep = false, rex = false;
    std::uint8_t rexValue = 0;
    for (; at < size; ++at) {
        const auto b = pre.instruction[at];
        if (b == 0x66) { if (op16 || rex) break; op16 = true; }
        else if (b == 0x67) { if (addr32 || rex) break; addr32 = true; }
        else if (b == 0xf3) { if (rep || rex) break; rep = true; }
        else if (b >= 0x40 && b <= 0x4f) { if (rex) break; rex = true; rexValue = b; }
        else break;
    }
    const auto op = at < size ? pre.instruction[at] : 0;
    if (op != 0xa4 && op != 0xa5 && op != 0xaa && op != 0xab) {
        // A prefix-like first rejection remains distinguishable from an unrelated instruction.
        out.gap = op == 0xf0 || op == 0xf2 || op == 0x66 || op == 0x67 || op == 0xf3 ||
            (op >= 0x40 && op <= 0x4f) || op == 0x26 || op == 0x2e || op == 0x36 || op == 0x3e || op == 0x64 || op == 0x65 ?
            G::UnsupportedPrefix : G::NotStringWrite;
        return out;
    }
    if (++at != size) { out.gap = G::InexactEncoding; return out; }
    if (!pre.frozen.nativeAmd64 || !pre.frozen.registersComplete || !pre.frozen.flagsComplete) {
        out.gap = G::IncompleteRegisters; return out;
    }
    out.kind = op == 0xa4 || op == 0xa5 ? NativeStackStringKind::Movs : NativeStackStringKind::Stos;
    out.repeat = rep; out.backwards = (pre.frozen.flags & 0x400u) != 0; out.addressBits = addr32 ? 32u : 64u;
    out.elementBytes = op == 0xa4 || op == 0xaa ? 1u : (rexValue & 8u) ? 8u : op16 ? 2u : 4u;
    const auto& r = pre.frozen.registers;
    const auto address = [&](std::uint64_t value) { return addr32 ? std::uint64_t{static_cast<std::uint32_t>(value)} : value; };
    out.elements = rep ? address(r.gpr[1]) : 1;
    out.sourceStart = out.kind == NativeStackStringKind::Movs ? address(r.gpr[6]) : 0;
    out.destinationStart = address(r.gpr[7]);
    if (!Range({r.ip, size}) || r.ip > UserEnd - size ||
        !Footprint(out.destinationStart, out.elements, out.elementBytes, out.backwards, out.addressBits, out.destination) ||
        (out.kind == NativeStackStringKind::Movs &&
            !Footprint(out.sourceStart, out.elements, out.elementBytes, out.backwards, out.addressBits, out.source))) {
        out.gap = G::AddressWrapUnsupported; return out;
    }
    // Keep revision 1's historical refusal. Revision 2 admits a zero-count window
    // only if all registers (including the high halves) remain unchanged.
    if (pre.stringWriteRevision == NativeStackStringWriteLegacyRevision && rep && addr32 && !out.elements && (r.gpr[1] >> 32 || r.gpr[7] >> 32 ||
        (out.kind == NativeStackStringKind::Movs && r.gpr[6] >> 32))) {
        out.gap = G::AddressWrapUnsupported; return out;
    }
    out.nextIp = r.ip + size; out.gap = G::None;
    return out;
}

NativeStackStringProgress PlanNativeStackStringProgress(const NativeStackPreFacts& pre,
    const NativeStackFrozenFacts& post) noexcept
{
    NativeStackStringProgress out;
    const auto p = PlanNativeStackStringWrite(pre);
    if (p.gap != G::None) { out.gap = p.gap; return out; }
    if (!post.nativeAmd64 || !post.registersComplete || !post.flagsComplete) { out.gap = G::IncompleteRegisters; return out; }
    const auto& before = pre.frozen.registers; const auto& after = post.registers;
    std::uint64_t completed = 1;
    if (p.repeat) {
        const auto count = p.addressBits == 32 ? std::uint64_t{static_cast<std::uint32_t>(after.gpr[1])} : after.gpr[1];
        if (count > p.elements) return out;
        completed = p.elements - count;
        if (p.elements && !completed) return out; // No progress is not an observed iteration.
    }
    auto expected = before.gpr;
    const auto delta = completed * p.elementBytes;
    if (completed) {
        expected[7] = p.backwards ? p.destinationStart - delta : p.destinationStart + delta;
        if (p.kind == NativeStackStringKind::Movs) expected[6] = p.backwards ? p.sourceStart - delta : p.sourceStart + delta;
        if (p.repeat) expected[1] = p.elements - completed;
    }
    const bool pending = p.repeat && completed < p.elements;
    if (expected != after.gpr || after.ip != (pending ? before.ip : p.nextIp) ||
        ((pre.frozen.flags ^ post.flags) & ~(pre.stringWriteRevision == NativeStackStringWriteLegacyRevision ?
            std::uint32_t{0x10102} : std::uint32_t{0x10100}))) return out;
    if (!Footprint(p.destinationStart, completed, p.elementBytes, p.backwards, p.addressBits, out.destination) ||
        (p.kind == NativeStackStringKind::Movs &&
            !Footprint(p.sourceStart, completed, p.elementBytes, p.backwards, p.addressBits, out.source))) {
        out.gap = G::AddressWrapUnsupported; return out;
    }
    out.elements = completed; out.repeatPending = pending; out.gap = G::None;
    return out;
}

bool NativeStackStringDestinationInStack(const NativeStackFrozenFacts& f, NativeStackReadRange r) noexcept
{
    const auto& s = f.stack;
    return Range(r) && r.address >= s.stackLimit && r.address < s.stackBase && r.bytes <= s.stackBase - r.address &&
        r.address >= s.regionBase && r.address - s.regionBase < s.regionBytes &&
        r.bytes <= s.regionBytes - (r.address - s.regionBase);
}

NativeStackStringResult AnalyzeNativeStackStringWrite(const NativeStackStringInput& in,
    std::span<const NativeStackFrameFact> frames) noexcept
{
    NativeStackStringResult out;
    const auto fail = [&](G gap) { out.gap = gap; return std::move(out); };
    if (!NativeStackStringRevisionSupported(in.revision) || in.pre.semanticVersion != 2 ||
        in.pre.stringWriteRevision != in.revision) return fail(G::UnsupportedRevision);
    out.plan = PlanNativeStackStringWrite(in.pre);
    if (out.plan.gap != G::None) return fail(out.plan.gap);
    out.progress = PlanNativeStackStringProgress(in.pre, in.post.frozen);
    // Historical revision 1 never had an iteration producer; it is not reinterpreted.
    if (out.plan.repeat && in.revision == NativeStackStringWriteLegacyRevision) return fail(G::RepeatProducerUnavailable);
    if (!Identity(in.pre, in.post)) return fail(G::InvalidIdentity);
    if (in.revision == NativeStackStringWriteLegacyRevision && !WindowObserved(in.pre, in.post, out.progress))
        return fail(G::CompletionUnproven);
    if (out.progress.gap != G::None) return fail(out.progress.gap);
    if (in.revision != NativeStackStringWriteLegacyRevision && !WindowObserved(in.pre, in.post, out.progress))
        return fail(G::CompletionUnproven);
    if (!Continuous(in.pre.frozen, in.post.frozen)) return fail(G::StackContinuityUnknown);
    if (out.plan.destination.bytes && !NativeStackStringDestinationInStack(in.pre.frozen, out.plan.destination))
        return fail(G::OutsideCurrentStack);
    for (const auto* window : {&in.prepare, &in.dispatch, &in.after}) {
        if (window->gap == G::BudgetExceeded || window->gap == G::ResourceFailure) return fail(window->gap);
        if (window->gap != G::None || window->nativeError) return fail(G::CaptureFailed);
    }
    if (!ReadOrder(in)) return fail(G::CaptureBindingMismatch);
    try {
        std::vector<std::uint8_t> before, destination, source, dispatchSource, after;
        auto gap = Bytes(in.prepare.destination, in.pre.frozen.event, out.plan.destination, before);
        if (gap == G::None) gap = Bytes(in.dispatch.destination, in.pre.frozen.event, out.plan.destination, destination);
        if (gap == G::None) gap = Bytes(in.prepare.source, in.pre.frozen.event, out.plan.source, source);
        if (gap == G::None) gap = Bytes(in.dispatch.source, in.pre.frozen.event, out.plan.source, dispatchSource);
        if (gap == G::None) gap = Bytes(in.after.destination, in.post.frozen.event, out.progress.destination, after);
        if (gap != G::None || !in.after.source.empty()) return fail(G::CaptureBindingMismatch);
        if (before != destination || source != dispatchSource ||
            !KnownOverlap(out.plan.destination, destination, out.plan.source, dispatchSource)) return fail(G::PrepareDispatchMismatch);
        if (out.progress.elements) {
            NativeStackStringStore store;
            store.address = out.progress.destination.address; store.elements = out.progress.elements;
            const auto offset = static_cast<std::size_t>(store.address - out.plan.destination.address);
            store.before.assign(destination.begin() + offset, destination.begin() + offset + out.progress.destination.bytes);
            store.after = std::move(after); store.expected = store.before;
            // Each MOVS element reads before it writes, including sub-element aliases.
            // Previously written elements override the initial dispatch source. The
            // written interval is contiguous in either DF direction: O(actual bytes).
            for (std::uint64_t element = 0; element < store.elements; ++element) {
                const auto delta = element * out.plan.elementBytes;
                const auto dst = out.plan.backwards ? out.plan.destinationStart - delta : out.plan.destinationStart + delta;
                const auto src = out.plan.backwards ? out.plan.sourceStart - delta : out.plan.sourceStart + delta;
                const auto writtenBegin = out.plan.backwards ? out.plan.destinationStart - delta + out.plan.elementBytes :
                    out.plan.destinationStart;
                const auto writtenEnd = out.plan.backwards ? out.plan.destinationStart + out.plan.elementBytes :
                    out.plan.destinationStart + delta;
                std::array<std::uint8_t, 8> value{};
                for (unsigned byte = 0; byte < out.plan.elementBytes; ++byte) {
                    if (out.plan.kind == NativeStackStringKind::Stos)
                        value[byte] = static_cast<std::uint8_t>(in.pre.frozen.registers.gpr[0] >> (8 * byte));
                    else {
                        const auto address = src + byte;
                        value[byte] = element && address >= writtenBegin && address < writtenEnd ?
                            store.expected[static_cast<std::size_t>(address - store.address)] :
                            dispatchSource[static_cast<std::size_t>(address - out.plan.source.address)];
                    }
                }
                std::copy_n(value.begin(), out.plan.elementBytes,
                    store.expected.begin() + static_cast<std::size_t>(dst - store.address));
            }
            if (store.expected != store.after) return fail(G::SourceResultMismatch);
            store.sourceVerified = true;
            for (const auto& frame : frames) out.intersections.push_back(Intersection(frame, in.pre, store));
            out.store = std::move(store);
        }
        out.gap = G::None; out.repeatPending = out.progress.repeatPending;
        out.extent = out.repeatPending ? NativeStackStringExtent::IterationObserved : NativeStackStringExtent::InstructionCompleted;
        out.instructionCompleted = !out.repeatPending;
    } catch (const std::bad_alloc&) { out = {}; out.gap = G::ResourceFailure; }
    catch (const std::length_error&) { out = {}; out.gap = G::ResourceFailure; }
    return out;
}

NativeStackGap NativeStackStringFactGap(G gap) noexcept
{
    switch (gap) {
    case G::None: return NativeStackGap::None;
    case G::InvalidIdentity: return NativeStackGap::InvalidIdentity;
    case G::CompletionUnproven: return NativeStackGap::CompletionUnproven;
    case G::StackContinuityUnknown: return NativeStackGap::MappingContinuityUnknown;
    case G::OutsideCurrentStack: return NativeStackGap::StackChanged;
    case G::CpuResultMismatch: case G::PrepareDispatchMismatch: case G::SourceResultMismatch: return NativeStackGap::ResultMismatch;
    case G::FrameUnproven: return NativeStackGap::FrameUnproven;
    case G::BudgetExceeded: return NativeStackGap::BudgetExceeded;
    case G::ResourceFailure: return NativeStackGap::ResourceFailure;
    case G::CaptureFailed: case G::CaptureBindingMismatch: return NativeStackGap::IncompleteCapture;
    default: return NativeStackGap::InstructionUnsupported;
    }
}
NativeStackInstructionPlan NativeStackStringInstructionPlan(const NativeStackPreFacts& pre) noexcept
{
    NativeStackInstructionPlan out;
    const auto plan = PlanNativeStackStringWrite(pre);
    out.gap = NativeStackStringFactGap(plan.gap);
    if (plan.gap != G::None) return out;
    if (!NativeStackStringRevisionSupported(pre.stringWriteRevision) || pre.semanticVersion != 2 ||
        (plan.repeat && pre.stringWriteRevision == NativeStackStringWriteLegacyRevision)) {
        out.gap = NativeStackGap::InstructionUnsupported; return out;
    }
    out.kind = NativeStackInstructionKind::StringStore; // Declared by the coordinator's shared header hunk.
    out.instructionBytes = pre.instructionBytes; out.nextIp = plan.nextIp;
    out.expectedSp = pre.frozen.registers.gpr[4];
    out.writeAddress = plan.destination.address; out.writeBytes = plan.destination.bytes;
    return out;
}
} // namespace ks::cli::behavior_analysis::control
