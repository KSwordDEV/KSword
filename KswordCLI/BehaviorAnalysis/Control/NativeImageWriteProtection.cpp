#include "NativeImageWriteProtection.h"

namespace ks::cli::behavior_analysis::control {

bool NativeImageWriteReadonlyProtection(DWORD protection, DWORD& readonlyProtection) noexcept
{
    readonlyProtection = 0;
    switch (protection) {
    case PAGE_READWRITE: case PAGE_WRITECOPY: readonlyProtection = PAGE_READONLY; return true;
    case PAGE_EXECUTE_READWRITE: case PAGE_EXECUTE_WRITECOPY: readonlyProtection = PAGE_EXECUTE_READ; return true;
    default: return false;
    }
}

bool NativeImageExecutionNxProtection(DWORD memoryType, DWORD protection, DWORD& nxProtection) noexcept
{
    nxProtection = 0;
    switch (protection) {
    case PAGE_EXECUTE: nxProtection = PAGE_NOACCESS; return true;
    case PAGE_EXECUTE_READ: nxProtection = PAGE_READONLY; return true;
    case PAGE_EXECUTE_READWRITE: nxProtection = PAGE_READWRITE; return true;
    case PAGE_EXECUTE_WRITECOPY:
        if (memoryType != MEM_IMAGE) return false; // 普通MEM_MAPPED COW的拒绝边界不变。
        nxProtection = PAGE_WRITECOPY; return true; // 只撤X，保留原文件映像的COW访问语义。
    default: return false;
    }
}

bool NativeImageWriteArmedProtection(DWORD original, DWORD armed) noexcept
{
    DWORD readonlyProtection = 0, nxProtection = 0;
    return NativeImageWriteReadonlyProtection(original, readonlyProtection) &&
        (armed == readonlyProtection ||
            (NativeImageExecutionNxProtection(MEM_IMAGE, readonlyProtection, nxProtection) && armed == nxProtection));
}

bool NativeImageWriteProtectionSpanMatches(const NativeImageWriteProtectionObservation& p, bool completed) noexcept
{
    if (p.invalidated || !p.sequence || !p.writeEventSerial || !p.pid || !p.tid || !p.threadCreation ||
        !p.writeAddress || !p.writeBytes || p.writeBytes > 64 || p.writeBytes > UINT64_MAX - p.writeAddress) return false;
    const auto first = p.writeAddress & ~std::uint64_t{4095};
    const auto last = (p.writeAddress + p.writeBytes - 1) & ~std::uint64_t{4095};
    const auto count = first == last ? std::size_t{1} : std::size_t{2};
    if (p.pageCount != count) return false;
    const auto verified = [](const NativeImageWriteProtectionChange& c, DWORD desired) {
        return c.attempted && c.requested == desired && c.nativeAttempted && c.nativeSucceeded &&
            c.observedBefore && c.returnedPrevious && *c.returnedPrevious == *c.observedBefore && c.observedAfter &&
            NativeImageProtectionRequestMatches(desired, *c.observedAfter) && c.verified &&
            !c.error && !c.nativeError && !c.queryError;
    };
    for (std::size_t i = 0; i < count; ++i) {
        const auto& page = p.pages[i];
        if (page.address != (i ? last : first) || page.memoryType != MEM_IMAGE || !page.allocationBase ||
            page.allocationBase % 4096 || page.allocationBase > page.address ||
            !NativeImageWriteArmedProtection(page.originalProtection, page.armedProtection)) return false;
        if (!completed) { if (page.open.attempted || page.rearm.attempted) return false; continue; }
        if (!verified(page.open, page.originalProtection) || !verified(page.rearm, page.armedProtection) ||
            page.open.expectedBefore != page.armedProtection || *page.open.observedBefore != page.armedProtection ||
            !NativeImageProtectionRequestMatches(page.originalProtection, page.rearm.expectedBefore) ||
            (*page.rearm.observedBefore != page.rearm.expectedBefore &&
                !NativeImageCopyProtectionTransition(page.rearm.expectedBefore, *page.rearm.observedBefore))) return false;
    }
    return true;
}

bool NativeImageProtectionAllowsWrite(DWORD protection) noexcept
{
    switch (protection & 0xff) {
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
        return true;
    default:
        return false;
    }
}

bool NativeImageCopyProtectionTransition(DWORD before, DWORD after) noexcept
{
    return (before == PAGE_WRITECOPY && after == PAGE_READWRITE) ||
        (before == PAGE_EXECUTE_WRITECOPY && after == PAGE_EXECUTE_READWRITE);
}

bool NativeImageProtectionRequestMatches(DWORD requested, DWORD observed) noexcept
{
    return requested == observed || NativeImageCopyProtectionTransition(requested, observed) ||
        NativeImageCopyProtectionTransition(observed, requested);
}

bool NativeImageWriteRestoreRequestMatched(const NativeImageWriteRestorePage& page) noexcept
{
    if (page.responsibilityOutstanding || page.processExited || page.supersededBy || page.attempts.empty()) return false;
    const auto& attempt = page.attempts.back();
    const auto& change = attempt.change;
    if (attempt.conflict || attempt.responsibilityOutstanding || attempt.wholePageFree || attempt.beforeQueryError ||
        attempt.mappingQueryError || change.requested != page.originalProtection || !change.attempted ||
        !change.verified || change.error || change.queryError || change.nativeError ||
        !change.observedBefore || !change.observedAfter) return false;
    if (change.nativeAttempted ? (!change.nativeSucceeded || !change.returnedPrevious ||
        *change.returnedPrevious != *change.observedBefore) :
        (change.nativeSucceeded || change.returnedPrevious || *change.observedBefore != page.originalProtection ||
            *change.observedAfter != page.originalProtection)) return false;
    return NativeImageProtectionRequestMatches(page.originalProtection, *change.observedAfter);
}

bool NativeImageWriteRestoreExact(const NativeImageWriteRestorePage& page) noexcept
{
    return NativeImageWriteRestoreRequestMatched(page) &&
        *page.attempts.back().change.observedAfter == page.originalProtection;
}

} // namespace ks::cli::behavior_analysis::control
