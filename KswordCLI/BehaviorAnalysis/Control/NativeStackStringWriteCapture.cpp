#include "NativeStackStringWriteCapture.h"

#include <algorithm>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace ks::cli::behavior_analysis::control {
namespace {
using G = NativeStackStringGap;
G Gap(NativeStackGap gap) noexcept
{
    return gap == NativeStackGap::None ? G::None : gap == NativeStackGap::BudgetExceeded ? G::BudgetExceeded :
        gap == NativeStackGap::ResourceFailure ? G::ResourceFailure : gap == NativeStackGap::InvalidIdentity ? G::InvalidIdentity : G::CaptureFailed;
}
bool Origin(const NativeStackCaptureOrigin& origin, const NativeStackPreFacts& pre,
    const NativeStackFrozenFacts& at) noexcept
{
    const auto& f = pre.frozen;
    return origin.owner == f.owner && origin.request == pre.request && origin.event == at.event &&
        origin.pid == f.pid && origin.processCreationTime == f.processCreationTime &&
        at.owner == f.owner && at.thread == f.thread && at.pid == f.pid && at.tid == f.tid &&
        at.processCreationTime == f.processCreationTime && at.threadCreationTime == f.threadCreationTime;
}
bool Budget(NativeStackReadRange destination, NativeStackReadRange source, NativeStackCaptureBudget& budget) noexcept
{
    const auto max = (std::numeric_limits<std::size_t>::max)();
    return destination.bytes <= max - source.bytes && destination.bytes + source.bytes <= budget.remainingReadBytes &&
        destination.bytes + source.bytes <= max - budget.chargedReadBytes;
}
bool Read(HANDLE process, HANDLE thread, const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& event,
    NativeStackReadRange range, NativeStackCaptureBudget& budget, std::vector<NativeStackOperandReadPhase>& phases,
    NativeStackStringWindows& result)
{
    std::size_t offset = 0;
    while (offset < range.bytes) {
        std::array<NativeStackReadRange, 2> requests{};
        std::size_t count = 0;
        while (count < requests.size() && offset < range.bytes) {
            const auto bytes = (std::min)(std::size_t{8}, range.bytes - offset);
            requests[count++] = {range.address + offset, bytes}; offset += bytes;
        }
        auto read = CaptureNativeStackOperands(process, thread, origin, event,
            std::span<const NativeStackReadRange>(requests.data(), count), budget);
        phases.push_back(std::move(read.readCapture)); // Preserve failed attempts; never publish a complete prefix.
        if (!read.status.Complete()) {
            result.gap = Gap(read.status.gap); result.nativeError = read.status.nativeError;
            return false;
        }
    }
    return true;
}
NativeStackStringWindows Capture(HANDLE process, HANDLE thread, const NativeStackCaptureOrigin& origin,
    const DEBUG_EVENT& event, NativeStackReadRange destination, NativeStackReadRange source,
    NativeStackCaptureBudget& budget) noexcept
{
    NativeStackStringWindows result;
    if (!Budget(destination, source, budget)) {
        result.gap = G::BudgetExceeded; result.nativeError = ERROR_NOT_ENOUGH_QUOTA; return result;
    }
    try {
        if (!Read(process, thread, origin, event, destination, budget, result.destination, result)) return result;
        if (!Read(process, thread, origin, event, source, budget, result.source, result)) return result;
        result.gap = G::None;
    } catch (const std::bad_alloc&) { result.gap = G::ResourceFailure; result.nativeError = ERROR_NOT_ENOUGH_MEMORY; }
    catch (const std::length_error&) { result.gap = G::ResourceFailure; result.nativeError = ERROR_NOT_ENOUGH_MEMORY; }
    return result;
}
bool Same(const std::vector<NativeStackOperandReadPhase>& a, const std::vector<NativeStackOperandReadPhase>& b,
    const NativeEventKey& event, NativeStackReadRange range) noexcept
{
    if (a.size() != b.size()) return false;
    std::size_t copied = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const auto& x = a[i]; const auto& y = b[i];
        if (x.event != event || y.event != event || x.clockDomain != event.backendInstanceId || y.clockDomain != x.clockDomain ||
            !x.count || x.count > x.reads.size() || y.count != x.count) return false;
        for (std::size_t j = 0; j < x.count; ++j) {
            const auto& left = x.reads[j]; const auto& right = y.reads[j];
            const auto& u = left.memory; const auto& v = right.memory;
            if (!left.attempted || !right.attempted || !left.succeeded || !right.succeeded || left.nativeError || right.nativeError ||
                !u.complete || !v.complete || !u.count || u.count > u.bytes.size() || u.count != v.count ||
                u.event != event || v.event != event || u.address != range.address + copied || v.address != u.address ||
                u.count > range.bytes - copied || left.transferredBytes != u.count || right.transferredBytes != v.count ||
                !std::equal(u.bytes.begin(), u.bytes.begin() + u.count, v.bytes.begin())) return false;
            // When both windows carry an observed clock, dispatch must be a subsequent read.
            if (left.clockState == NativeStackReadClockState::Observed && right.clockState == NativeStackReadClockState::Observed &&
                (!left.qpcFrequency || !right.qpcFrequency || left.qpcFrequency != right.qpcFrequency || !left.endQpc ||
                    !right.beginQpc || *left.endQpc > *right.beginQpc)) return false;
            copied += u.count;
        }
    }
    return copied == range.bytes;
}
} // namespace

NativeStackStringWindows CaptureNativeStackStringBefore(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& heldEvent,
    const NativeStackPreFacts& pre, NativeStackCaptureBudget& budget) noexcept
{
    const auto p = PlanNativeStackStringWrite(pre);
    if (p.gap != G::None) return {p.gap, ERROR_NOT_SUPPORTED};
    if (!NativeStackStringRevisionSupported(pre.stringWriteRevision) || pre.semanticVersion != 2)
        return {G::UnsupportedRevision, ERROR_NOT_SUPPORTED};
    if (p.repeat && pre.stringWriteRevision == NativeStackStringWriteLegacyRevision)
        return {G::RepeatProducerUnavailable, ERROR_NOT_SUPPORTED};
    if (!Origin(origin, pre, pre.frozen) || pre.request.release.event != origin.event)
        return {G::InvalidIdentity, ERROR_INVALID_DATA};
    if (p.destination.bytes && !NativeStackStringDestinationInStack(pre.frozen, p.destination))
        return {G::OutsideCurrentStack, ERROR_INVALID_ADDRESS};
    return Capture(process, thread, origin, heldEvent, p.destination, p.source, budget);
}

NativeStackStringWindows CaptureNativeStackStringAfter(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& heldEvent,
    const NativeStackPreFacts& pre, const NativeStackFrozenFacts& post, NativeStackCaptureBudget& budget) noexcept
{
    const auto p = PlanNativeStackStringWrite(pre);
    if (p.gap != G::None) return {p.gap, ERROR_NOT_SUPPORTED};
    if (!NativeStackStringRevisionSupported(pre.stringWriteRevision) || pre.semanticVersion != 2)
        return {G::UnsupportedRevision, ERROR_NOT_SUPPORTED};
    if (p.repeat && pre.stringWriteRevision == NativeStackStringWriteLegacyRevision)
        return {G::RepeatProducerUnavailable, ERROR_NOT_SUPPORTED};
    if (!Origin(origin, pre, post) || post.event.backendInstanceId != pre.frozen.event.backendInstanceId ||
        post.event.serial <= pre.frozen.event.serial) return {G::InvalidIdentity, ERROR_INVALID_DATA};
    const auto progress = PlanNativeStackStringProgress(pre, post);
    if (progress.gap != G::None) return {progress.gap, ERROR_INVALID_DATA};
    if (progress.destination.bytes && !NativeStackStringDestinationInStack(post, progress.destination))
        return {G::OutsideCurrentStack, ERROR_INVALID_ADDRESS};
    return Capture(process, thread, origin, heldEvent, progress.destination, {}, budget);
}

bool NativeStackStringDispatchMatches(const NativeStackPreFacts& pre, const NativeStackStringWindows& prepare,
    const NativeStackStringWindows& dispatch) noexcept
{
    const auto p = PlanNativeStackStringWrite(pre);
    return p.gap == G::None && pre.semanticVersion == 2 && NativeStackStringRevisionSupported(pre.stringWriteRevision) &&
        (!p.repeat || pre.stringWriteRevision == NativeStackStringWriteRevision) && prepare.gap == G::None && dispatch.gap == G::None &&
        !prepare.nativeError && !dispatch.nativeError && Same(prepare.destination, dispatch.destination, pre.frozen.event, p.destination) &&
        Same(prepare.source, dispatch.source, pre.frozen.event, p.source);
}
} // namespace ks::cli::behavior_analysis::control
