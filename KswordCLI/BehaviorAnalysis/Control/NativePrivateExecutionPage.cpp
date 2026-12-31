#include "NativePrivateExecutionPage.h"
#include "NativeImageWriteInstruction.h"
#include "NativeBreakpointImage.h"

#include <algorithm>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace ks::cli::behavior_analysis::control {
namespace {
constexpr std::uint64_t kPageBytes = 4096;
DWORD LastError() { const auto error = GetLastError(); return error ? error : ERROR_GEN_FAILURE; }
bool SameProtectionCall(const NativeImageProtectionRequest& a, const NativeImageProtectionRequest& b) noexcept {
    return a.range == b.range && a.protection == b.protection && a.operationId == b.operationId &&
        a.sourcePid == b.sourcePid && a.sourceTid == b.sourceTid && a.sourceCreation == b.sourceCreation &&
        a.sourceThreadCreation == b.sourceThreadCreation && a.beforeCallRequired == b.beforeCallRequired &&
        a.imageLoadSerial == b.imageLoadSerial;
}
}

void NativePrivateExecutionPage::BindMappingLedger(const NativeMappingAdmissionLedger* ledger,
    const NativeMappingLedgerIdentity* identity) noexcept
{
    mappingLedger_ = ledger;
    mappingIdentity_ = identity;
}

void NativePrivateExecutionPage::CloseMappingAdmission() noexcept
{
    ClearContentHistory();
    mappingAdmissionClosed_ = true; // 只关闭用途资格，owned/original/pendingProtection原样保留。
}

void NativePrivateExecutionPage::SetMappingGeneration(NativeMappingSpan range, std::uint64_t generation,
    std::optional<NativeMappingSpan> allocationExtent) noexcept
{
    for (auto& page : pages_) {
        const auto address = page.site.site.address;
        if (page.active && !page.retiredImageWrite && !page.mappingRevoked && address >= range.base && address - range.base < range.bytes) {
            if (page.mappingGeneration != generation)
                InvalidateContentHistory({page.site.site.address, kPageBytes});
            page.mappingGeneration = generation;
            if (allocationExtent) page.mappingAllocationExtent = allocationExtent;
        }
    }
    const auto assignRange = [&](auto& selected) {
        if (!selected.mappingGeneration && selected.base >= range.base && selected.bytes <= range.bytes &&
            selected.base - range.base <= range.bytes - selected.bytes) selected.mappingGeneration = generation;
    };
    for (auto& selected : ranges_) assignRange(selected);
    for (auto& selected : stagedImageRanges_) assignRange(selected);
}

bool NativePrivateExecutionPage::HasMappingGeneration(NativeMappingSpan range, std::uint64_t generation) const noexcept
{
    if (mappingAdmissionClosed_ || !generation || !range.base || !range.bytes || range.bytes > UINT64_MAX - range.base)
        return false;
    std::uint64_t cursor = range.base;
    while (cursor < range.base + range.bytes) {
        const auto* page = FindPage(cursor);
        if (!page || page->mappingGeneration != generation) return false;
        cursor = (std::min)(range.base + range.bytes, page->site.site.address + kPageBytes);
    }
    return true;
}

DWORD NativePrivateExecutionPage::VerifyMappingRange(HANDLE process, NativeMappingSpan range) const
{
    if (mappingAdmissionClosed_ || !range.base || !range.bytes || range.bytes > UINT64_MAX - range.base)
        return ERROR_INVALID_STATE;
    std::uint64_t cursor = range.base;
    while (cursor < range.base + range.bytes) {
        const auto* page = FindPage(cursor);
        if (!page && !stagedImageRanges_.empty()) {
            for (std::size_t i = stagedImageStart_; i < pages_.size(); ++i) {
                const auto& candidate = pages_[i];
                if (candidate.pendingImageWrite && !candidate.mappingRevoked && cursor >= candidate.site.site.address &&
                    cursor - candidate.site.site.address < kPageBytes) { page = &candidate; break; }
            }
        }
        if (!page) return ERROR_INVALID_ADDRESS;
        if (const auto error = VerifyPage(process, *page)) return error;
        cursor = (std::min)(range.base + range.bytes, page->site.site.address + kPageBytes);
    }
    return ERROR_SUCCESS;
}

// 仅计算旧登记可能受影响的范围；请求长度从不转成actualRange，缺范围不借当前映射补认旧view。
bool NativePrivateExecutionPage::LifecycleTouches(const NativeMappingLifecycleFact& fact, NativeMappingSpan range,
    std::uint64_t allocationBase, std::optional<NativeMappingSpan> extent, std::uint64_t pageSize) noexcept
{
    const auto contains = [](NativeMappingSpan value, std::uint64_t address) {
        return value.bytes && address >= value.base && address - value.base < value.bytes;
    };
    const auto overlaps = [](NativeMappingSpan first, NativeMappingSpan second) {
        return first.bytes && second.bytes && first.bytes <= UINT64_MAX - first.base &&
            second.bytes <= UINT64_MAX - second.base && first.base < second.base + second.bytes &&
            second.base < first.base + first.bytes;
    };
    if (fact.actualRange) return overlaps(range, *fact.actualRange);
    if (fact.allocationBase && *fact.allocationBase == allocationBase) return true;
    if (!fact.addressHint) return true; // 已认证同强目标但连base也未知；不能证明任何旧登记不受影响。
    const auto address = *fact.addressHint;
    if (fact.kind == NativeMappingLifecycleKind::Release || fact.kind == NativeMappingLifecycleKind::LoaderUnload)
        return address == allocationBase || contains(range, address);
    if (fact.kind == NativeMappingLifecycleKind::Unmap)
        return address == allocationBase || contains(range, address) || (extent && contains(*extent, address)) ||
            (!extent && address >= allocationBase); // 未冻结完整view边界时，只能保守撤可能受影响的旧view。
    if (!fact.requestedBytes || !*fact.requestedBytes || !pageSize)
        return address == allocationBase || contains(range, address) || (extent && contains(*extent, address));
    const auto bytes = *fact.requestedBytes;
    if (bytes > UINT64_MAX - address) return address == allocationBase || (extent && contains(*extent, address));
    const auto begin = address - address % pageSize;
    const auto end = address + bytes;
    const auto padding = end % pageSize ? pageSize - end % pageSize : 0;
    if (padding > UINT64_MAX - end) return overlaps(range, {begin, end - begin});
    return overlaps(range, {begin, end + padding - begin});
}

bool NativePrivateExecutionPage::RevokeMapping(const NativeMappingLifecycleFact& fact) noexcept
{
    bool affected = false;
    SYSTEM_INFO system{};
    GetSystemInfo(&system); // 真正系统页大小，不能把未知输入默认作4KiB。
    for (auto& page : restoredEntryPages_)
        if (LifecycleTouches(fact, {page.site.site.address, kPageBytes}, page.site.site.allocationBase,
            page.mappingAllocationExtent, system.dwPageSize)) page.mappingRevoked = true;
    for (auto& call : imageProtectionCalls_) {
        for (const auto& region : call.regions) {
            if (!LifecycleTouches(fact, region.range, region.allocationBase, std::nullopt, system.dwPageSize)) continue;
            call.mappingRevoked = true;
            affected = true;
            break;
        }
    }
    for (auto& page : pages_) {
        if (page.retiredImageWrite) continue;
        if (!LifecycleTouches(fact, {page.site.site.address, kPageBytes}, page.site.site.allocationBase,
            page.mappingAllocationExtent, system.dwPageSize)) continue;
        affected = true;
        InvalidateContentHistory({page.site.site.address, kPageBytes});
        page.mappingRevoked = true;
        page.active = false; // 只撤目录用途，保护债继续由Restore/ProcessExited独立结算。
    }
    if (affected) {
        instruction_.reset(); externalFetchPage_.reset(); InvalidateWriteWindow();
        try {
            std::vector<NativeExecutionRange> retained;
            for (const auto& range : ranges_) {
                std::uint64_t run = 0;
                for (std::uint64_t offset = 0; offset < range.bytes; offset += kPageBytes) {
                    const auto address = range.base + offset;
                    const auto* live = FindPage(address);
                    const bool same = live && live->mappingGeneration == range.mappingGeneration;
                    if (same && !run) run = address;
                    if (run && (!same || offset + kPageBytes == range.bytes)) {
                        auto fragment = range; // 只裁原目录；完整原事实仍在ledger/原停点，不给新页继承旧入口。
                        fragment.base = run;
                        fragment.bytes = address - run + (same ? kPageBytes : 0);
                        if (!fragment.imageEntry || (fragment.imageEntry >= fragment.base &&
                            fragment.imageEntry - fragment.base < fragment.bytes)) retained.push_back(std::move(fragment));
                        run = 0;
                    }
                }
            }
            ranges_.swap(retained);
        } catch (const std::bad_alloc&) {
            mappingAdmissionError_ = ERROR_NOT_ENOUGH_MEMORY;
            CloseMappingAdmission();
        } catch (const std::length_error&) {
            mappingAdmissionError_ = ERROR_ARITHMETIC_OVERFLOW;
            CloseMappingAdmission();
        }
    }
    return affected;
}

NativeImageProtectionWatchReceipt NativePrivateExecutionPage::ObserveProtectionChange(HANDLE process,
    NativeMappingSpan range, DWORD requestedProtection) const noexcept
{
    NativeImageProtectionWatchReceipt receipt;
    if (!imageWrites_ || !range.bytes || range.bytes > UINT64_MAX - range.base) {
        receipt.verificationError = ERROR_INVALID_PARAMETER;
        receipt.coverageLost = imageWrites_;
        return receipt;
    }
    receipt.requestedProtectionAllowsWrite = NativeImageProtectionAllowsWrite(requestedProtection);
    const auto end = range.base + range.bytes;
    for (const auto& page : pages_) {
        if (page.retiredImageWrite || page.site.memoryType != MEM_IMAGE) continue;
        const auto address = static_cast<std::uint64_t>(page.site.site.address);
        if (address >= end || range.base >= address + kPageBytes) continue;
        if (receipt.overlappingPages != UINT64_MAX) ++receipt.overlappingPages;
        else receipt.coverageLost = true;
        if (receipt.requestedProtectionAllowsWrite) receipt.coverageLost = true;

        DWORD actual = 0;
        NativePageMappingFailure mapping;
        DWORD error = ReadProtection(process, page, actual, &mapping);
        const bool armed = !error && page.active && page.owned && !page.mappingRevoked &&
            !page.writeWindow && !page.indeterminate && !page.conflict &&
            page.expected == page.nonExecutable && actual == page.expected;
        if (armed) {
            if (receipt.verifiedPages != UINT64_MAX) ++receipt.verifiedPages;
            else receipt.coverageLost = true;
            continue;
        }
        if (receipt.unverifiedPages != UINT64_MAX) ++receipt.unverifiedPages;
        else receipt.coverageLost = true;
        receipt.coverageLost = true;
        if (!receipt.firstUnverifiedAddress) {
            receipt.firstUnverifiedAddress = address;
            receipt.firstUnverifiedExpected = page.expected;
            receipt.firstUnverifiedActual = mapping.actualProtection;
            receipt.firstUnverifiedActualKnown = mapping.actualKnown;
        }
        if (!error) error = ERROR_INVALID_DATA;
        if (!receipt.verificationError) receipt.verificationError = error;
    }
    return receipt;
}

// 同一新增范围属于一个真实allocation；各次新增可来自不同私有/映射allocation，逐页独立冻结Type。
DWORD NativePrivateExecutionPage::ParseRange(HANDLE process, DWORD pid, std::uint64_t address, std::uint64_t bytes,
    std::vector<Page>& resolved) const
{
    if (!address || address % kPageBytes || !bytes || bytes % kPageBytes ||
        bytes > (std::numeric_limits<std::uintptr_t>::max)() ||
        address > (std::numeric_limits<std::uintptr_t>::max)() - bytes) return ERROR_INVALID_PARAMETER;
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    if (system.dwPageSize != kPageBytes) return ERROR_NOT_SUPPORTED;
    // 只按容器可表示容量拒绝；实际分配失败转换成原所有者可发布的Win32错误。
    const auto pageCount = bytes / kPageBytes; // 整页数量保持64位，不截断成控件整数。
    if (pageCount > resolved.max_size()) return ERROR_NOT_ENOUGH_MEMORY;
    try
    {
        resolved.reserve(static_cast<std::size_t>(pageCount));
    }
    catch (const std::bad_alloc&)
    {
        return ERROR_NOT_ENOUGH_MEMORY; // 分配失败发生在任何页保护改动之前。
    }
    for (std::uint64_t offset = 0; offset < bytes; offset += kPageBytes) {
        Page page; // 当前页尚未取得保护责任，先冻结真实内存类型及区域属性。
        if (const auto error = ResolveNativeExplicitMemorySite(process, pid, address + offset, 0, page.site)) return error;
        const auto& selected = page.site.site; // 原查询返回的页及分配身份，不从初始范围补值。
        if (selected.address < selected.regionBase || selected.regionBytes < kPageBytes ||
            selected.address - selected.regionBase > selected.regionBytes - kPageBytes) return ERROR_INVALID_ADDRESS;
        if (!resolved.empty() && (selected.allocationBase != resolved.front().site.site.allocationBase ||
            page.site.allocationProtection != resolved.front().site.allocationProtection ||
            page.site.memoryType != resolved.front().site.memoryType)) return ERROR_INVALID_ADDRESS;
        // 不提升读写权限；首版拒绝GUARD、WRITECOPY及所有保护修饰位。
        switch (selected.regionProtection) {
        case PAGE_EXECUTE: page.nonExecutable = PAGE_NOACCESS; break;
        case PAGE_EXECUTE_READ: page.nonExecutable = PAGE_READONLY; break;
        case PAGE_EXECUTE_READWRITE: page.nonExecutable = PAGE_READWRITE; break;
        default: return ERROR_NOT_SUPPORTED;
        }
        page.original = page.expected = selected.regionProtection;
        resolved.push_back(page);
    }
    return ERROR_SUCCESS;
}

// 初始普通执行范围仅复用X/RX/RWX的NX映射，映像写关注与精确映像入口仍从各自入口建立。
DWORD NativePrivateExecutionPage::Resolve(HANDLE process, DWORD pid, std::uint64_t address, std::uint64_t bytes)
{
    if (OwnsProtection()) return ERROR_INVALID_STATE;
    imageWrites_ = false;
    writeProtection_.reset();
    std::vector<Page> resolved;
    if (const auto error = ParseRange(process, pid, address, bytes, resolved)) return error;
    std::vector<NativeExecutionRange> ranges; // 在取得任何保护责任之前准备完整初始目录。
    try
    {
        ranges.push_back({address, bytes, resolved.front().site.site.allocationBase});
        ranges.back().memoryType = resolved.front().site.memoryType; // 新采范围必须发布原实际类型，0只留旧档解释。
    }
    catch (const std::bad_alloc&)
    {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    site_ = resolved.front().site; // 绑定元数据保留起始页的原区域，rangeBytes另外描述整个关注范围。
    pages_ = std::move(resolved);
    ranges_ = std::move(ranges);
    return ERROR_SUCCESS;
}

DWORD NativePrivateExecutionPage::ParseImageWriteRanges(HANDLE process, DWORD pid,
    const std::vector<NativeMappingSpan>& spans, std::vector<Page>& resolved,
    std::vector<NativeExecutionRange>& ranges) const
{
    if (!pid || GetProcessId(process) != pid || spans.empty()) return ERROR_INVALID_PARAMETER;
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    if (system.dwPageSize != kPageBytes) return ERROR_NOT_SUPPORTED;
    try {
        for (const auto& span : spans) {
            const auto address = span.base, bytes = span.bytes;
            if (!address || address % kPageBytes || !bytes || bytes % kPageBytes ||
                bytes > UINTPTR_MAX || address > UINTPTR_MAX - bytes) return ERROR_INVALID_PARAMETER;
            for (const auto& existing : ranges)
                if (address < existing.base + existing.bytes && existing.base < address + bytes)
                    return ERROR_ALREADY_EXISTS;
            if (bytes / kPageBytes > resolved.max_size() - resolved.size()) return ERROR_NOT_ENOUGH_MEMORY;
            resolved.reserve(resolved.size() + static_cast<std::size_t>(bytes / kPageBytes));
        NativeImageWriteLayout layout;
        const auto start = resolved.size();
        for (std::uint64_t offset = 0; offset < bytes; offset += kPageBytes) {
            MEMORY_BASIC_INFORMATION region{};
            const auto current = address + offset;
            if (VirtualQueryEx(process, reinterpret_cast<const void*>(current), &region, sizeof(region)) != sizeof(region))
                return LastError();
            const auto base = reinterpret_cast<std::uintptr_t>(region.BaseAddress);
            const auto allocation = reinterpret_cast<std::uintptr_t>(region.AllocationBase);
            if (region.State != MEM_COMMIT || region.Type != MEM_IMAGE || current < base ||
                region.RegionSize < kPageBytes || current - base > region.RegionSize - kPageBytes ||
                !allocation || current < allocation || current - allocation > MAXDWORD) return ERROR_INVALID_ADDRESS;
            if (resolved.size() != start && allocation != resolved[start].site.site.allocationBase) return ERROR_INVALID_ADDRESS;
            if (resolved.size() == start && !processCodeRanges_) {
                if (const auto error = ReadNativeImageWriteLayout(process, allocation, layout)) return error;
            }
            // A writable shared PE section can start as RW/XRW, yet restoring
            // the same protection after removing W produces WC/XWC. That
            // changes sharing semantics and cannot be undone by this owner.
            // Reject it before acquiring any page responsibility or changing W.
            const auto pageRva = current - allocation;
            for (const auto& section : layout.sections) {
                const auto begin = std::uint64_t{section.virtualAddress};
                const auto end = begin + (std::max)(section.effectiveVirtualSize, section.sizeOfRawData);
                if ((section.characteristics & (IMAGE_SCN_MEM_SHARED | IMAGE_SCN_MEM_WRITE)) ==
                    (IMAGE_SCN_MEM_SHARED | IMAGE_SCN_MEM_WRITE) &&
                    pageRva < end && begin < pageRva + kPageBytes) return ERROR_NOT_SUPPORTED;
            }
            Page page;
            // 映像COW仍为MEM_IMAGE；撤写不改变原读/执行权限，也不接受GUARD等修饰位。
            if (!NativeImageWriteReadonlyProtection(region.Protect, page.nonExecutable)) return ERROR_NOT_SUPPORTED;
            page.writeReadonly = page.nonExecutable;
            page.site.site = {allocation, static_cast<std::uintptr_t>(current), static_cast<std::uint32_t>(current - allocation),
                0, allocation, base, region.RegionSize, region.Protect, region.AllocationProtect};
            page.site.allocationProtection = region.AllocationProtect;
            page.site.memoryType = region.Type; // MEM_IMAGE写关注独立准入，不借普通mapped执行策略。
            page.original = page.expected = region.Protect;
            resolved.push_back(page);
        }
            ranges.push_back({address, bytes, resolved[start].site.site.allocationBase});
            ranges.back().memoryType = MEM_IMAGE;
        }
    } catch (const std::bad_alloc&) { return ERROR_NOT_ENOUGH_MEMORY; }
      catch (const std::length_error&) { return ERROR_NOT_ENOUGH_MEMORY; }
    return ERROR_SUCCESS;
}

DWORD NativePrivateExecutionPage::ResolveImageWrites(HANDLE process, DWORD pid, std::uint64_t address, std::uint64_t bytes,
    bool collectContentExecution)
{
    try { return ResolveImageWriteRanges(process, pid, {{address, bytes}}, collectContentExecution); }
    catch (const std::bad_alloc&) { return ERROR_NOT_ENOUGH_MEMORY; }
}

DWORD NativePrivateExecutionPage::ResolveImageWriteRanges(HANDLE process, DWORD pid,
    const std::vector<NativeMappingSpan>& spans, bool collectContentExecution, bool processCodeRanges)
{
    if (OwnsProtection() || !stagedImageRanges_.empty()) return ERROR_INVALID_STATE;
    if (!pid || GetProcessId(process) != pid || (spans.empty() && !processCodeRanges)) return ERROR_INVALID_PARAMETER;
    std::vector<Page> resolved;
    std::vector<NativeExecutionRange> ranges;
    const auto previousPolicy = processCodeRanges_;
    processCodeRanges_ = processCodeRanges;
    if (!spans.empty()) if (const auto error = ParseImageWriteRanges(process, pid, spans, resolved, ranges)) {
        processCodeRanges_ = previousPolicy;
        return error;
    }
    ClearContentHistory();
    processImageLayouts_.clear();
    site_ = resolved.empty() ? NativeExplicitMemorySite{} : resolved.front().site;
    contentExecutionArmed_ = false; // Resolve is allowed only without any original protection debt.
    pages_ = std::move(resolved);
    ranges_ = std::move(ranges);
    imageWrites_ = true;
    collectContentExecution_ = collectContentExecution;
    restoreReceiptError_ = ERROR_SUCCESS;
    write_.reset(); writeProtection_.reset(); writeInstruction_.reset(); stringWrite_.reset(); instruction_.reset(); externalFetchPage_.reset();
    return ERROR_SUCCESS;
}

DWORD NativePrivateExecutionPage::RetainProcessImageLayout(const NativeImageWriteLayout& layout)
{
    if (!imageWrites_ || !processCodeRanges_ || layout.revision != 2 || layout.error ||
        !layout.allocationBase || !layout.loadEventSerial || layout.layoutEventSerial < layout.loadEventSerial)
        return ERROR_INVALID_STATE;
    try { processImageLayouts_.try_emplace(layout.allocationBase, layout); }
    catch (const std::bad_alloc&) { return ERROR_NOT_ENOUGH_MEMORY; }
    catch (const std::length_error&) { return ERROR_NOT_ENOUGH_MEMORY; }
    return ERROR_SUCCESS;
}

DWORD NativePrivateExecutionPage::BeginImageProtectionCall(HANDLE process, const NativeImageProtectionRequest& request)
{
    if (!imageWrites_ || mappingAdmissionClosed_ || request.phase != 1 || !request.operationId || !request.sourcePid || !request.sourceTid ||
        !request.sourceCreation || !request.sourceThreadCreation || !request.imageLoadSerial || !request.range.base || !request.range.bytes ||
        request.range.base % kPageBytes || request.range.bytes % kPageBytes ||
        request.range.base > UINTPTR_MAX || request.range.bytes > UINTPTR_MAX - request.range.base ||
        (write_ && !write_->completed) || !stagedImageRanges_.empty()) return ERROR_INVALID_STATE;
    DWORD armed = request.protection;
    if (NativeImageProtectionAllowsWrite(request.protection) ?
        !NativeImageWriteReadonlyProtection(request.protection, armed) :
        (armed != PAGE_NOACCESS && armed != PAGE_READONLY && armed != PAGE_EXECUTE && armed != PAGE_EXECUTE_READ))
        return ERROR_NOT_SUPPORTED;
    for (const auto& call : imageProtectionCalls_) {
        if (SameProtectionCall(call.request, request)) return call.mappingRevoked ? ERROR_INVALID_STATE : ERROR_SUCCESS;
        if (call.request.range.base < request.range.base + request.range.bytes &&
            request.range.base < call.request.range.base + call.request.range.bytes) return ERROR_BUSY;
    }
    if (const auto error = Verify(process)) return error;
    try {
        ImageProtectionCall call{request, {}};
        std::uint64_t allocation = 0;
        for (auto cursor = request.range.base; cursor < request.range.base + request.range.bytes;) {
            MEMORY_BASIC_INFORMATION memory{};
            if (VirtualQueryEx(process, reinterpret_cast<const void*>(cursor), &memory, sizeof(memory)) != sizeof(memory))
                return LastError();
            const auto base = reinterpret_cast<std::uint64_t>(memory.BaseAddress);
            const auto image = reinterpret_cast<std::uint64_t>(memory.AllocationBase);
            if (!allocation) allocation = image;
            if (!image || image != allocation || memory.Type != MEM_IMAGE || memory.State != MEM_COMMIT ||
                base > cursor || !memory.RegionSize || memory.RegionSize > UINT64_MAX - base || base + memory.RegionSize <= cursor)
                return ERROR_INVALID_ADDRESS;
            const auto end = (std::min)(request.range.base + request.range.bytes, base + memory.RegionSize);
            call.regions.push_back({{cursor, end - cursor}, image, memory.AllocationProtect, memory.Protect});
            cursor = end;
        }
        imageProtectionCalls_.push_back(std::move(call));
        InvalidateContentHistory(request.range); // Even a failed call left a real transition interval.
    }
    catch (const std::bad_alloc&) { return ERROR_NOT_ENOUGH_MEMORY; }
    catch (const std::length_error&) { return ERROR_NOT_ENOUGH_MEMORY; }
    return ERROR_SUCCESS;
}

DWORD NativePrivateExecutionPage::ValidateImageProtectionCall(HANDLE process, const NativeImageProtectionRequest& request) const
{
    const auto found = std::find_if(imageProtectionCalls_.begin(), imageProtectionCalls_.end(),
        [&](const auto& call) { return SameProtectionCall(call.request, request); });
    if (found == imageProtectionCalls_.end()) {
        if (request.beforeCallRequired || request.phase) return ERROR_NOT_FOUND;
        for (const auto& call : imageProtectionCalls_)
            if (call.request.range.base < request.range.base + request.range.bytes &&
                request.range.base < call.request.range.base + call.request.range.bytes) return ERROR_BUSY;
        return ERROR_SUCCESS; // v7 successful-return compatibility has no transition coverage claim.
    }
    if (mappingAdmissionClosed_ || found->mappingRevoked || (request.phase != 0 && request.phase != 2)) return ERROR_INVALID_STATE;
    for (const auto& frozen : found->regions) {
        for (auto cursor = frozen.range.base; cursor < frozen.range.base + frozen.range.bytes;) {
            MEMORY_BASIC_INFORMATION memory{};
            if (VirtualQueryEx(process, reinterpret_cast<const void*>(cursor), &memory, sizeof(memory)) != sizeof(memory))
                return LastError();
            const auto base = reinterpret_cast<std::uint64_t>(memory.BaseAddress);
            if (memory.State != MEM_COMMIT || memory.Type != MEM_IMAGE ||
                reinterpret_cast<std::uint64_t>(memory.AllocationBase) != frozen.allocationBase ||
                memory.AllocationProtect != frozen.allocationProtection || base > cursor || !memory.RegionSize ||
                memory.RegionSize > UINT64_MAX - base || base + memory.RegionSize <= cursor ||
                (request.phase == 2 ? memory.Protect != frozen.beforeProtection :
                    !NativeImageProtectionRequestMatches(request.protection, memory.Protect))) return ERROR_INVALID_DATA;
            cursor = (std::min)(frozen.range.base + frozen.range.bytes, base + memory.RegionSize);
        }
    }
    return ERROR_SUCCESS;
}

DWORD NativePrivateExecutionPage::CancelImageProtectionCall(HANDLE process, const NativeImageProtectionRequest& request)
{
    if (request.phase != 2) return ERROR_INVALID_PARAMETER;
    if (const auto error = ValidateImageProtectionCall(process, request)) return error;
    // A failed native call cannot supersede the application baseline. Confirm the
    // old armed value without using this call's transitional verification allowance.
    for (const auto& page : pages_) {
        if (page.retiredImageWrite && !page.owned) continue;
        if (page.site.site.address < request.range.base || page.site.site.address - request.range.base >= request.range.bytes) continue;
        DWORD actual = 0;
        if (const auto error = ReadProtection(process, page, actual)) return error;
        if (page.indeterminate || page.conflict || (actual != page.expected && !IsOwnedCopyOnWrite(page, actual)))
            return ERROR_INVALID_DATA;
    }
    if (const auto error = Verify(process)) return error;
    CompleteImageProtectionCall(request);
    return RefreshContentExecutionPages(process);
}

void NativePrivateExecutionPage::CompleteImageProtectionCall(const NativeImageProtectionRequest& request) noexcept
{
    std::erase_if(imageProtectionCalls_, [&](const auto& call) { return SameProtectionCall(call.request, request); });
}

std::vector<NativeImageProtectionRequest> NativePrivateExecutionPage::ImageProtectionCalls() const
{
    std::vector<NativeImageProtectionRequest> requests;
    requests.reserve(imageProtectionCalls_.size());
    for (const auto& call : imageProtectionCalls_) requests.push_back(call.request);
    return requests;
}

DWORD NativePrivateExecutionPage::ApplyImageProtection(HANDLE process, NativeMappingSpan span, DWORD protection,
    std::uint64_t operationId, std::uint64_t eventSerial)
{
    if (!imageWrites_ || mappingAdmissionClosed_ || !stagedImageRanges_.empty() ||
        !operationId || !eventSerial || (write_ && !write_->completed) || !span.base || span.base % kPageBytes ||
        !span.bytes || span.bytes % kPageBytes || span.base > UINTPTR_MAX || span.bytes > UINTPTR_MAX - span.base)
        return ERROR_INVALID_STATE;
    const bool writable = NativeImageProtectionAllowsWrite(protection);
    InvalidateContentHistory(span); // Also covers legacy successful-return-only protection evidence.
    DWORD armed = protection;
    if (writable ? !NativeImageWriteReadonlyProtection(protection, armed) :
        (protection != PAGE_NOACCESS && protection != PAGE_READONLY &&
            protection != PAGE_EXECUTE && protection != PAGE_EXECUTE_READ)) return ERROR_NOT_SUPPORTED;
    const auto overlaps = [&](const Page& page) {
        return page.site.site.address >= span.base && page.site.site.address - span.base < span.bytes;
    };
    try {
        std::vector<std::pair<std::size_t, DWORD>> changed;
        std::vector<NativeImageWriteRestorePage> superseded;
        std::vector<NativeExecutionRange> retained;
        // Validate the whole existing directory before accepting any new baseline.
        // ReadProtection checks the frozen allocation; the ledger checks its generation.
        for (std::size_t i = 0; i < pages_.size(); ++i) {
            const auto& page = pages_[i];
            if (page.retiredImageWrite && !page.owned) continue;
            if (!overlaps(page)) {
                if (const auto error = VerifyPage(process, page)) return error;
                continue;
            }
            if (!page.active || page.mappingRevoked || page.indeterminate || page.conflict || page.writeWindow ||
                !mappingLedger_ || !mappingIdentity_ || !page.mappingGeneration ||
                !mappingLedger_->Check(*mappingIdentity_, page.mappingGeneration,
                    {page.site.site.address, kPageBytes}).executionAuthorized) return ERROR_INVALID_STATE;
            DWORD actual = 0;
            if (const auto error = ReadProtection(process, page, actual)) return error;
            if (!NativeImageProtectionRequestMatches(protection, actual)) return ERROR_INVALID_DATA;
            changed.emplace_back(i, actual);
            if (page.restoreBaselineRevision == UINT64_MAX) return ERROR_ARITHMETIC_OVERFLOW;
            auto previous = FreezeImageRestorePage(page, i + 1);
            previous.supersededBy = NativeImageWriteApplicationProtection{operationId, eventSerial, protection, actual};
            previous.responsibilityOutstanding = false;
            superseded.push_back(std::move(previous));
        }
        if (!writable) for (const auto& range : ranges_) {
            const auto end = range.base + range.bytes;
            if (range.base >= span.base + span.bytes || span.base >= end) { retained.push_back(range); continue; }
            if (range.base < span.base) { auto prefix = range; prefix.bytes = span.base - range.base; retained.push_back(std::move(prefix)); }
            if (end > span.base + span.bytes) {
                auto suffix = range; suffix.base = span.base + span.bytes; suffix.bytes = end - suffix.base;
                retained.push_back(std::move(suffix));
            }
        }
        // Allocate history before replacing baselines or acquiring new protection debt.
        for (const auto& [index, actual] : changed) {
            (void)actual;
            pages_[index].restoreHistory.reserve(pages_[index].restoreHistory.size() + 1);
        }
        // The successful application protect has superseded our previous protection.
        // Adopt every affected page before acquiring any new debt, so a later failure
        // cannot restore the pre-API protection on pages not yet rearmed.
        std::size_t historyIndex = 0;
        for (const auto& [index, actual] : changed) {
            auto& page = pages_[index];
            page.restoreHistory.push_back(std::move(superseded[historyIndex++]));
            ++page.restoreBaselineRevision;
            page.restoreAttempts.clear();
            page.restoreProcessExited = false;
            page.applicationProtection = NativeImageWriteApplicationProtection{operationId, eventSerial, protection, actual};
            page.original = protection;
            page.expected = actual;
            page.nonExecutable = armed;
            page.writeReadonly = armed;
            page.contentNx = page.contentNxDrain = page.executionWindow = false;
            page.owned = false;
            page.pendingProtection = 0;
            if (!writable) { page.active = false; page.retiredImageWrite = true; }
        }
        if (!writable) { ranges_.swap(retained); return ERROR_SUCCESS; }
        writeProtection_.reset(); // A protect operation cannot append to a completed write's receipt.
        for (const auto& [index, actual] : changed) {
            (void)actual;
            if (const auto error = Change(process, pages_[index], armed)) return error;
        }
        return Verify(process);
    } catch (const std::bad_alloc&) { return ERROR_NOT_ENOUGH_MEMORY; }
      catch (const std::length_error&) { return ERROR_NOT_ENOUGH_MEMORY; }
}

DWORD NativePrivateExecutionPage::StageImageWriteRanges(HANDLE process, DWORD pid,
    const std::vector<NativeMappingSpan>& spans, DWORD applicationProtection,
    std::uint64_t operationId, std::uint64_t eventSerial)
{
    if (!imageWrites_ || !stagedImageRanges_.empty() || (write_ && !write_->completed) ||
        (applicationProtection && (!operationId || !eventSerial))) return ERROR_INVALID_STATE;
    if (const auto error = Verify(process)) return error;
    std::vector<Page> incoming;
    std::vector<NativeExecutionRange> ranges;
    if (const auto error = ParseImageWriteRanges(process, pid, spans, incoming, ranges)) return error;
    if (applicationProtection) {
        for (auto& page : incoming) {
            if (!NativeImageProtectionRequestMatches(applicationProtection, page.expected)) return ERROR_INVALID_DATA;
            // Preserve the successful application's latest request for cleanup even
            // when an already-private image page reads back the corresponding RW form.
            page.original = applicationProtection;
            page.applicationProtection = NativeImageWriteApplicationProtection{
                operationId, eventSerial, applicationProtection, page.expected};
        }
    }
    for (const auto& candidate : incoming)
        for (const auto& page : pages_)
            if (page.site.site.address == candidate.site.site.address && (page.active || page.owned))
                return ERROR_ALREADY_EXISTS;
    try {
        if (incoming.size() > pages_.max_size() - pages_.size() || ranges.size() > ranges_.max_size() - ranges_.size())
            return ERROR_NOT_ENOUGH_MEMORY;
        pages_.reserve(pages_.size() + incoming.size());
        ranges_.reserve(ranges_.size() + ranges.size());
        stagedImageStart_ = pages_.size();
        for (auto& page : incoming) { page.pendingImageWrite = true; pages_.push_back(std::move(page)); }
        stagedImageRanges_ = std::move(ranges);
    } catch (const std::bad_alloc&) { return ERROR_NOT_ENOUGH_MEMORY; }
      catch (const std::length_error&) { return ERROR_NOT_ENOUGH_MEMORY; }
    return ERROR_SUCCESS;
}

void NativePrivateExecutionPage::AbortImageWriteRanges() noexcept
{
    if (stagedImageRanges_.empty()) return;
    // Only unarmed staged entries can be discarded. Any protection debt remains in pages_.
    for (std::size_t i = stagedImageStart_; i < pages_.size(); ++i) {
        pages_[i].pendingImageWrite = false;
        pages_[i].active = false;
        pages_[i].retiredImageWrite = true;
    }
    const auto first = pages_.begin() + static_cast<std::ptrdiff_t>(stagedImageStart_);
    pages_.erase(std::remove_if(first, pages_.end(), [](const auto& page) {
        return !page.owned && page.restoreAttempts.empty();
    }), pages_.end());
    stagedImageRanges_.clear();
}

DWORD NativePrivateExecutionPage::CommitImageWriteRanges(HANDLE process, bool& rollbackComplete)
{
    rollbackComplete = true;
    if (!imageWrites_ || stagedImageRanges_.empty() || !mappingLedger_ || !mappingIdentity_ || mappingAdmissionClosed_)
        return ERROR_INVALID_STATE;
    for (const auto& range : stagedImageRanges_) if (!range.mappingGeneration) return ERROR_INVALID_STATE;
    for (std::size_t i = stagedImageStart_; i < pages_.size(); ++i) {
        const auto& page = pages_[i];
        if (!page.mappingGeneration || page.mappingRevoked || !page.pendingImageWrite || page.owned ||
            !mappingLedger_->Check(*mappingIdentity_, page.mappingGeneration,
                {page.site.site.address, kPageBytes}).executionAuthorized) return ERROR_INVALID_STATE;
        if (const auto error = VerifyPage(process, page)) return error;
    }
    DWORD failure = ERROR_SUCCESS;
    for (std::size_t i = stagedImageStart_; i < pages_.size(); ++i) {
        if ((failure = Change(process, pages_[i], pages_[i].nonExecutable)) != ERROR_SUCCESS) break;
    }
    if (!failure) {
        for (std::size_t i = stagedImageStart_; i < pages_.size(); ++i) {
            if ((failure = VerifyPage(process, pages_[i])) != ERROR_SUCCESS) break;
        }
    }
    if (failure) {
        for (std::size_t i = stagedImageStart_; i < pages_.size(); ++i)
            if (RestorePage(process, pages_[i])) rollbackComplete = false;
        AbortImageWriteRanges();
        return failure;
    }
    for (std::size_t i = stagedImageStart_; i < pages_.size(); ++i) pages_[i].pendingImageWrite = false;
    for (auto& range : stagedImageRanges_) ranges_.push_back(std::move(range));
    stagedImageRanges_.clear();
    return ERROR_SUCCESS;
}

DWORD NativePrivateExecutionPage::RetireImageWriteRange(HANDLE process, NativeMappingSpan span, std::uint64_t generation)
{
    if (!imageWrites_ || !stagedImageRanges_.empty() || !generation || (write_ && !write_->completed))
        return ERROR_INVALID_STATE;
    const auto range = std::find_if(ranges_.begin(), ranges_.end(), [&](const auto& value) {
        return value.base == span.base && value.bytes == span.bytes && value.mappingGeneration == generation;
    });
    if (range == ranges_.end()) return ERROR_NOT_FOUND;
    InvalidateContentHistory(span);
    // Validate the original mapping before restoring. A revoked generation must only
    // use the existing revoked-page cleanup, which never writes to a replacement.
    for (const auto& page : pages_) if (page.active && page.site.site.address >= span.base &&
        page.site.site.address - span.base < span.bytes) {
        if (page.mappingGeneration != generation) return ERROR_INVALID_STATE;
        if (const auto error = VerifyPage(process, page)) return error;
    }
    DWORD first = ERROR_SUCCESS;
    for (auto& page : pages_) if (page.active && page.site.site.address >= span.base &&
        page.site.site.address - span.base < span.bytes) {
        const auto error = RestorePage(process, page);
        if (!first && error) first = error;
        page.active = false;
        page.retiredImageWrite = true;
    }
    ranges_.erase(range);
    return first;
}


DWORD NativePrivateExecutionPage::RetireRevokedImageWritePages(HANDLE process)
{
    if (!imageWrites_ || !stagedImageRanges_.empty()) return ERROR_INVALID_STATE;
    DWORD first = ERROR_SUCCESS;
    for (auto& page : pages_) {
        if (!page.mappingRevoked || page.retiredImageWrite) continue;
        // RestorePage's revoked-image path performs only VirtualQueryEx; it
        // never writes a replacement mapping and settles debt only for MEM_FREE.
        const auto error = RestorePage(process, page);
        if (error) { if (!first) first = error; continue; }
        if (page.owned) { if (!first) first = ERROR_INVALID_STATE; continue; }
        page.active = false;
        page.retiredImageWrite = true;
    }
    return first;
}

DWORD NativePrivateExecutionPage::CaptureWriteFault(HANDLE process, HANDLE thread, const DEBUG_EVENT& event,
    std::uint64_t eventSerial)
{
    if (!imageWrites_ || event.dwDebugEventCode != EXCEPTION_DEBUG_EVENT ||
        event.u.Exception.ExceptionRecord.ExceptionInformation[0] != 1 ||
        !IsExecuteFault(event, reinterpret_cast<std::uintptr_t>(event.u.Exception.ExceptionRecord.ExceptionAddress)))
        return ERROR_INVALID_DATA;
    if (const auto error = Verify(process)) return error;
    if (GetProcessIdOfThread(thread) != GetProcessId(process) || GetThreadId(thread) != event.dwThreadId)
        return ERROR_INVALID_HANDLE;
    CONTEXT context{};
    context.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetThreadContext(thread, &context) || !GetThreadTimes(thread, &created, &exited, &kernel, &user)) return LastError();
    NativeImageWriteObservation observed;
    if (write_ && write_->sequence == UINT64_MAX) return ERROR_ARITHMETIC_OVERFLOW;
    observed.sequence = write_ ? write_->sequence + 1 : 1;
    observed.instructionAddress = reinterpret_cast<std::uintptr_t>(event.u.Exception.ExceptionRecord.ExceptionAddress);
    observed.faultAddress = event.u.Exception.ExceptionRecord.ExceptionInformation[1];
    observed.tid = event.dwThreadId;
    observed.threadCreation = (std::uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime;
    NativeInstructionFetch fetch;
    std::uint32_t width = 0;
    NativeImageStringWritePlan stringPlan;
    observed.decodeEvidence.emplace();
    auto& diagnostic = *observed.decodeEvidence;
    observed.decodeError = DecodeNativeImageWrite(process, context, observed.faultAddress, fetch,
        observed.writeAddress, width, &stringPlan, &diagnostic);
    writeInstruction_.reset();
    stringWrite_.reset();
    if (!observed.decodeError && stringPlan.kind != NativeImageStringWriteKind::Unsupported) {
        NativeImageStringWriteTransaction transaction;
        observed.decodeError = transaction.Prepare(fetch, context, event, observed.threadCreation, eventSerial);
        if (observed.decodeError) diagnostic.stage = "image-write-string-prepare-rejected";
        if (!observed.decodeError) stringWrite_ = transaction;
    }
    if (!observed.decodeError) {
        // 单指令只开放真实写范围内且全部已登记的页，不按故障地址猜宽度。
        for (const auto& call : imageProtectionCalls_) {
            if (observed.writeAddress < call.request.range.base + call.request.range.bytes &&
                call.request.range.base < observed.writeAddress + width) {
                diagnostic.stage = "image-write-protection-call-unresolved";
                diagnostic.rejectedAddress = observed.writeAddress;
                observed.decodeError = ERROR_BUSY;
                break;
            }
        }
    }
    if (!observed.decodeError) {
        {
            const auto* first = FindPage(observed.writeAddress);
            if (!first) {
                diagnostic.stage = "image-write-destination-page-missing";
                diagnostic.rejectedAddress = observed.writeAddress;
                observed.decodeError = ERROR_NOT_SUPPORTED;
            }
            else {
                // Do not advertise an advance that OpenWrite would reject: the
                // complete destination must retain one original mapping identity.
                for (std::uint32_t index = 0; index < width; ++index) {
                    const auto* page = FindPage(observed.writeAddress + index);
                    if (!page || page->site.site.allocationBase != first->site.site.allocationBase ||
                        page->mappingGeneration != first->mappingGeneration) {
                        diagnostic.stage = !page ? "image-write-destination-page-missing" :
                            page->site.site.allocationBase != first->site.site.allocationBase ?
                            "image-write-allocation-mismatch" : "image-write-generation-mismatch";
                        diagnostic.rejectedAddress = observed.writeAddress + index;
                        diagnostic.expectedAllocationBase = first->site.site.allocationBase;
                        diagnostic.observedAllocationBase = page ? page->site.site.allocationBase : 0;
                        diagnostic.expectedMappingGeneration = first->mappingGeneration;
                        diagnostic.observedMappingGeneration = page ? page->mappingGeneration : 0;
                        observed.decodeError = ERROR_NOT_SUPPORTED;
                        break;
                    }
                }
                // Some legacy direct page users have no owner ledger. When one
                // is bound, zero is unknown and cannot authorize an advance.
                if (!observed.decodeError && mappingLedger_ &&
                    !HasMappingGeneration({observed.writeAddress, width}, first->mappingGeneration)) {
                    diagnostic.stage = "image-write-mapping-ledger-rejected";
                    diagnostic.rejectedAddress = observed.writeAddress;
                    diagnostic.expectedAllocationBase = diagnostic.observedAllocationBase = first->site.site.allocationBase;
                    diagnostic.expectedMappingGeneration = diagnostic.observedMappingGeneration = first->mappingGeneration;
                    observed.decodeError = ERROR_NOT_SUPPORTED;
                }
            }
        }
        if (!observed.decodeError) {
            try { observed.before.resize(width); }
            catch (const std::bad_alloc&) {
                diagnostic.stage = "image-write-before-allocation-failed";
                observed.decodeError = ERROR_NOT_ENOUGH_MEMORY;
            }
            if (!observed.decodeError) {
                SIZE_T read = 0;
                const bool okay = ReadProcessMemory(process, reinterpret_cast<const void*>(observed.writeAddress),
                    observed.before.data(), width, &read) != FALSE;
                const auto readError = okay ? ERROR_SUCCESS : LastError();
                if (!okay || read != width) {
                    diagnostic.stage = "image-write-before-read-failed";
                    observed.decodeError = readError ? readError : ERROR_PARTIAL_COPY;
                    observed.before.resize((std::min)(read, static_cast<SIZE_T>(width)));
                    diagnostic.beforePrefix = std::move(observed.before);
                } else {
                    observed.advanceSupported = true;
                    diagnostic.stage = "image-write-ready";
                    writeInstruction_ = fetch;
                }
            }
        }
    }
    if (observed.decodeError) {
        stringWrite_.reset(); // 候选范围只留诊断，不发布正式写范围或保留推进事务。
        observed.writeAddress = 0;
        observed.before.clear();
    }
    write_ = std::move(observed); // 不支持的指令仍保存真实写前异常，不能自动继续。
    const auto* mapped = FindPage(write_->writeAddress);
    writeMappingGeneration_ = mapped ? mapped->mappingGeneration : 0;
    if (write_->advanceSupported && mapped && writeMappingGeneration_) {
        try {
            write_->rangeContent = rangeContentHistory_.Begin({write_->writeAddress, write_->before.size()},
                mapped->site.site.allocationBase, writeMappingGeneration_, write_->sequence, write_->before);
        }
        catch (const std::bad_alloc&) { ClearContentHistory(); return ERROR_NOT_ENOUGH_MEMORY; }
        catch (const std::exception&) { ClearContentHistory(); return ERROR_INVALID_DATA; }
    } else if (!write_->advanceSupported) ClearContentHistory();
    if (write_->advanceSupported && mapped) {
        NativeImageWriteLayout layout;
        const auto frozen = processImageLayouts_.find(mapped->site.site.allocationBase);
        DWORD error = ERROR_SUCCESS;
        if (processCodeRanges_) {
            if (frozen == processImageLayouts_.end()) error = ERROR_INVALID_STATE;
            else layout = frozen->second;
        } else error = ReadNativeImageWriteLayout(process, mapped->site.site.allocationBase, layout);
        layout.writeEventSerial = eventSerial;
        layout.allocationBase = mapped->site.site.allocationBase;
        layout.error = error;
        write_->layout = std::move(layout); // 元数据读取失败不抹掉原before或解除原恢复责任。
    }
    return FreezeWriteProtections(GetProcessId(process), eventSerial);
}

DWORD NativePrivateExecutionPage::OpenWrite(HANDLE process, HANDLE thread, bool& opened)
{
    opened = std::any_of(pages_.begin(), pages_.end(), [](const auto& page) {
        return !page.retiredImageWrite && (page.expected != page.nonExecutable || page.indeterminate || page.conflict);
    });
    if (const auto error = Verify(process)) return error;
    if (opened) return ERROR_BUSY;
    if (!write_ || write_->completed) return ERROR_SUCCESS; // 写后停点/普通暂停继续不开放写窗口。
    if (!write_->advanceSupported || !writeInstruction_) return ERROR_NOT_SUPPORTED;
    for (const auto& call : imageProtectionCalls_)
        if (write_->writeAddress < call.request.range.base + call.request.range.bytes &&
            call.request.range.base < write_->writeAddress + write_->before.size()) return ERROR_BUSY;
    // 恢复/竞争已撤掉原事务资格；标量/SIMD也不能沿旧before再次开放原页。
    // 只拦执行，不改写前事实或保护债，Close仍可按原页账恢复。
    if (writeProtection_ && writeProtection_->invalidated) return ERROR_INVALID_STATE;
    if (mappingLedger_ && !HasMappingGeneration({write_->writeAddress, write_->before.size()}, writeMappingGeneration_))
        return ERROR_INVALID_STATE;
    CONTEXT context{};
    context.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(thread, &context)) return LastError();
    FILETIME created{}, exited{}, kernel{}, user{};
    if (GetThreadId(thread) != write_->tid || GetProcessIdOfThread(thread) != GetProcessId(process) ||
        !GetThreadTimes(thread, &created, &exited, &kernel, &user) ||
        ((std::uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime) != write_->threadCreation) return ERROR_INVALID_HANDLE;
    NativeInstructionFetch fetch;
    std::uint64_t address = 0;
    std::uint32_t width = 0;
    if (const auto error = DecodeNativeImageWrite(process, context, write_->faultAddress, fetch, address, width)) return error;
    if (address != write_->writeAddress || width != write_->before.size() || fetch.address != writeInstruction_->address ||
        fetch.length != writeInstruction_->length || fetch.bytes != writeInstruction_->bytes) return ERROR_INVALID_DATA;
    if (stringWrite_ && !stringWrite_->MatchesPre(context)) return ERROR_INVALID_DATA;
    std::vector<std::uint8_t> before;
    try { before.resize(width); }
    catch (const std::bad_alloc&) { return ERROR_NOT_ENOUGH_MEMORY; }
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<const void*>(address), before.data(), width, &read)) return LastError();
    if (read != width || !std::equal(write_->before.begin(), write_->before.end(), before.begin())) return ERROR_INVALID_DATA;
    if (stringWrite_ && !stringWrite_->Open()) return ERROR_NOT_SUPPORTED; // 中断/第二次推进不能复用旧写前计划。
    instruction_ = fetch;
    opened = true;
    const auto first = address & ~std::uint64_t{4095}, last = (address + width - 1) & ~std::uint64_t{4095};
    for (auto& page : pages_) {
        if (!page.active || page.pendingImageWrite || page.mappingRevoked || page.retiredImageWrite ||
            (page.site.site.address != first && page.site.site.address != last)) continue;
        page.writeWindow = true; // 先登记本条指令的精确目标页，再开放受控写权限。
        if (const auto error = Change(process, page, page.original)) {
            const auto rollback = SetExecutable(process, false); // 回滚失败时由原owner继续持有窗口责任。
            opened = rollback != ERROR_SUCCESS || std::any_of(pages_.begin(), pages_.end(), [](const auto& candidate) {
                return !candidate.retiredImageWrite && (candidate.expected != candidate.nonExecutable || candidate.indeterminate || candidate.conflict);
            });
            return error;
        }
    }
    // The store may itself be fetched from a different NX image page. Restore X
    // only for its actual decoded instruction; keep remove-W on that fetch page.
    const auto fetchFirst = fetch.address & ~std::uint64_t{4095};
    const auto fetchLast = (fetch.address + fetch.length - 1) & ~std::uint64_t{4095};
    for (auto& page : pages_) {
        if (!page.active || page.mappingRevoked || page.retiredImageWrite || !page.contentNx || page.writeWindow ||
            (page.site.site.address != fetchFirst && page.site.site.address != fetchLast)) continue;
        page.executionWindow = true;
        if (const auto error = Change(process, page, page.writeReadonly)) return error;
    }
    return ERROR_SUCCESS;
}

DWORD NativePrivateExecutionPage::CompleteWrite(HANDLE process, HANDLE thread, bool ownerTfPost)
{
    if (!imageWrites_ || !write_ || !writeInstruction_ || !write_->advanceSupported || write_->completed) return ERROR_INVALID_STATE;
    if (writeProtection_ && writeProtection_->invalidated) return ERROR_INVALID_STATE;
    if (!ownerTfPost) return ERROR_INVALID_DATA; // 标量也必须有原Runtime确认的本端TF，RIP相等不是完成证明。
    if (mappingLedger_ && !HasMappingGeneration({write_->writeAddress, write_->before.size()}, writeMappingGeneration_))
        return ERROR_INVALID_STATE;
    if (const auto error = Verify(process)) return error;
    for (const auto& page : pages_) if (!page.retiredImageWrite && page.expected != page.nonExecutable) return ERROR_INVALID_STATE;
    CONTEXT context{};
    context.ContextFlags = CONTEXT_CONTROL;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (GetThreadId(thread) != write_->tid || GetProcessIdOfThread(thread) != GetProcessId(process) ||
        !GetThreadTimes(thread, &created, &exited, &kernel, &user) ||
        ((std::uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime) != write_->threadCreation)
        return ERROR_INVALID_HANDLE;
    if (!GetThreadContext(thread, &context)) return LastError();
#if defined(_M_X64)
    if (stringWrite_) {
        const auto validation = stringWrite_->Validate(ownerTfPost); // 原事件恢复前保存的完整post及DR6，不使用此处晚读现场补证。
        if (!validation.known || validation.repeatPending || validation.completedElements != 1 ||
            validation.writeAddress != write_->writeAddress || validation.writeBytes != write_->before.size()) {
            // 失败的是原post证明，不是已冻结的解码/before。保留写前供中断归档，
            // 通过原invalidated撤执行资格，不能造出decode失败但before非空的互斥事实。
            InvalidateWriteWindow();
            return ERROR_NOT_SUPPORTED; // Unknown不读回/发布after，不把候选范围当作实际完成。
        }
    } else if (context.Rip != writeInstruction_->address + writeInstruction_->length) return ERROR_INVALID_DATA;
#else
    return ERROR_NOT_SUPPORTED;
#endif
    std::vector<std::uint8_t> after;
    try { after.resize(write_->before.size()); }
    catch (const std::bad_alloc&) { return ERROR_NOT_ENOUGH_MEMORY; }
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<const void*>(write_->writeAddress), after.data(), after.size(), &read)) return LastError();
    if (read != after.size()) return ERROR_PARTIAL_COPY;
    write_->after = std::move(after);
    if (write_->rangeContent) {
        try { rangeContentHistory_.Complete(*write_->rangeContent, write_->sequence, write_->before, write_->after); }
        catch (const std::bad_alloc&) { ClearContentHistory(); write_->after.clear(); return ERROR_NOT_ENOUGH_MEMORY; }
        catch (const std::exception&) { ClearContentHistory(); write_->after.clear(); return ERROR_INVALID_DATA; }
    }
    write_->completed = true;
    stringWrite_.reset(); // 完成已写入原观察，不再为后续无关事件读取字符串post。
    return ERROR_SUCCESS;
}

DWORD NativePrivateExecutionPage::BeginWriteContinue(HANDLE process, HANDLE thread, const DEBUG_EVENT& event,
    std::uint64_t eventSerial, DWORD disposition, bool ownerTf) noexcept
{
    writeContinueStage_ = "image-write-continue-ready";
    if (contentExecutionAdvance_) return ERROR_SUCCESS; // No write transaction is opened by an execute AV.
    if (writeProtection_ && writeProtection_->invalidated) {
        writeContinueStage_ = "image-write-continue-window-invalidated";
        return ERROR_INVALID_STATE;
    }
    if (!stringWrite_) return ERROR_SUCCESS; // 原标量/SIMD没有新增事务证书要求。
    if (!thread || !write_ || !writeInstruction_ || GetThreadId(thread) != write_->tid ||
        GetProcessIdOfThread(thread) != GetProcessId(process)) {
        writeContinueStage_ = "image-write-continue-thread-handle-invalid";
        InvalidateWriteWindow();
        return ERROR_INVALID_HANDLE;
    }
    FILETIME created{}, exited{}, kernel{}, user{};
    CONTEXT armed{};
    armed.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadTimes(thread, &created, &exited, &kernel, &user)) {
        const auto error = LastError();
        writeContinueStage_ = "image-write-continue-thread-times-failed";
        InvalidateWriteWindow();
        return error;
    }
    if (!GetThreadContext(thread, &armed)) {
        const auto error = LastError();
        writeContinueStage_ = "image-write-continue-read-armed-failed";
        InvalidateWriteWindow();
        return error;
    }
    if (((std::uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime) != write_->threadCreation) {
        writeContinueStage_ = "image-write-continue-thread-creation-changed";
        InvalidateWriteWindow();
        return ERROR_INVALID_HANDLE;
    }
    if (const auto error = VerifyInstruction(process, writeInstruction_->address)) {
        writeContinueStage_ = "image-write-continue-instruction-changed";
        InvalidateWriteWindow();
        return error;
    }
    const auto accepted = stringWrite_->BeginContinue(event, eventSerial, disposition, &armed, ownerTf);
    writeContinueStage_ = stringWrite_->ContinueStage();
    return accepted ? ERROR_SUCCESS : ERROR_NOT_SUPPORTED;
}

void NativePrivateExecutionPage::ObserveWriteEvent(HANDLE thread, const DEBUG_EVENT& event,
    std::uint64_t eventSerial) noexcept
{
    if (!stringWrite_) return;
    CONTEXT post{};
    post.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS;
    FILETIME created{}, exited{}, kernel{}, user{};
    const bool complete = thread && GetThreadId(thread) == event.dwThreadId &&
        GetProcessIdOfThread(thread) == event.dwProcessId &&
        GetThreadTimes(thread, &created, &exited, &kernel, &user) && GetThreadContext(thread, &post);
    const auto creation = (std::uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime;
    stringWrite_->ObserveEvent(event, eventSerial, creation, complete ? &post : nullptr);
}

void NativePrivateExecutionPage::InvalidateWriteWindow() noexcept
{
    ClearContentHistory();
    if (write_ && !write_->completed) write_->rangeContent.reset();
    if (stringWrite_) stringWrite_->Invalidate();
    if (writeProtection_ && write_ && !write_->completed) writeProtection_->invalidated = true;
}

DWORD NativePrivateExecutionPage::AddRange(HANDLE process, DWORD pid, std::uint64_t address, std::uint64_t bytes,
    bool& rollbackComplete, bool automaticThreadEntry)
{
    rollbackComplete = true;
    if (imageWrites_) return ERROR_NOT_SUPPORTED;
    if (const auto error = Verify(process)) return error;
    if (!address || address % kPageBytes || !bytes || bytes % kPageBytes ||
        bytes > (std::numeric_limits<std::uintptr_t>::max)() ||
        address > (std::numeric_limits<std::uintptr_t>::max)() - bytes) return ERROR_INVALID_PARAMETER;
    for (const auto& page : pages_) {
        if (page.mappingRevoked) continue; // 退役页只留恢复债，不阻止真正的新范围重新核验。
        if (!page.active || !page.owned || page.expected != page.nonExecutable) return ERROR_INVALID_STATE;
        if (page.site.site.address >= address && page.site.site.address - address < bytes) return ERROR_ALREADY_EXISTS;
    }
    // 用剩余容器容量比较，避免累计页数先相加后溢出；不设固定页数额度。
    if (bytes / kPageBytes > pages_.max_size() - pages_.size() || ranges_.size() == ranges_.max_size())
        return ERROR_NOT_ENOUGH_MEMORY;
    std::vector<Page> resolved;
    if (const auto error = ParseRange(process, pid, address, bytes, resolved)) return error;
    const auto originalCount = pages_.size();
    try
    {
        pages_.reserve(originalCount + resolved.size());
        ranges_.reserve(ranges_.size() + 1); // 所有存储先取得，再开始保护事务。
    }
    catch (const std::bad_alloc&)
    {
        return ERROR_NOT_ENOUGH_MEMORY; // 原范围和保护保持原样，交原回执发布真实失败。
    }
    NativeExecutionRange range{address, bytes, resolved.front().site.site.allocationBase}; // 本次原allocation的独立范围。
    range.memoryType = resolved.front().site.memoryType; // 可与已有范围不同，绝不沿用初始页的类型。
    range.automaticThreadEntry = automaticThreadEntry;
    pages_.insert(pages_.end(), resolved.begin(), resolved.end()); // 先登记原Protect及责任位置再Set。
    DWORD failure = ERROR_SUCCESS;
    for (std::size_t i = originalCount; i < pages_.size(); ++i) {
        failure = Change(process, pages_[i], pages_[i].nonExecutable);
        if (failure) break;
    }
    if (!failure) failure = Verify(process); // Set后再次核对原页与本次新增页。
    if (!failure) {
        ranges_.push_back(range);
        return ERROR_SUCCESS;
    }
    for (std::size_t i = originalCount; i < pages_.size(); ++i) {
        pages_[i].active = false;
        if (RestorePage(process, pages_[i])) rollbackComplete = false;
    }
    // 只移除本批确已恢复的页；未知/冲突页仍在原owner，Close逐页继续恢复。
    const auto firstAdded = pages_.begin() + static_cast<std::ptrdiff_t>(originalCount);
    pages_.erase(std::remove_if(firstAdded, pages_.end(), [](const auto& page) { return !page.owned; }), pages_.end());
    return failure;
}

DWORD NativePrivateExecutionPage::AddImageEntry(HANDLE process, std::uint64_t address,
    std::uint64_t revision, const std::vector<std::uint8_t>& entryBytes, bool& rollbackComplete,
    const NativeExecutionRange* scopedEntry, bool automaticThreadEntry)
{
    rollbackComplete = true;
    if (imageWrites_ || !revision || entryBytes.empty() || entryBytes.size() > 16) return ERROR_INVALID_PARAMETER;
    if (scopedEntry && (scopedEntry->siteRequestId.empty() || !scopedEntry->monitoredTid ||
        !scopedEntry->monitoredThreadCreation || scopedEntry->imageSha256.size() != 64 || !scopedEntry->imageLoadEventSerial))
        return ERROR_INVALID_PARAMETER;
    if (scopedEntry && std::any_of(ranges_.begin(), ranges_.end(), [&](const auto& range) {
        return range.siteRequestId == scopedEntry->siteRequestId;
    })) return ERROR_ALREADY_EXISTS;
    const bool first = pages_.empty();
    if (!first) { if (const auto error = Verify(process)) return error; }
    else if (!ranges_.empty()) return ERROR_INVALID_STATE;
    const auto pageBase = address & ~std::uint64_t{4095};
    // 同一页可登记多个精确入口；已经持有的页不再次改保护。
    const auto existing = FindPage(pageBase);
    NativeImageSite image;
    if (existing) {
        if (!existing->imageExecution) return ERROR_INVALID_ADDRESS;
        image = existing->site.site;
        image.address = address;
        image.rva = static_cast<std::uint32_t>(address - image.allocationBase);
    } else if (const auto error = FreezeNativeImageExecutionAddress(process, address, image)) return error;
    if (std::any_of(pages_.begin(), pages_.end(), [](const auto& page) {
        if (page.mappingRevoked) return false;
        return !page.active || !page.owned || page.expected != page.nonExecutable;
    })) return ERROR_INVALID_STATE;
    Page page;
    page.imageExecution = true;
    page.site.site = image;
    page.site.site.address = pageBase;
    page.site.allocationProtection = image.allocationProtection;
    page.site.memoryType = MEM_IMAGE; // FreezeNativeImageExecutionAddress已核验的独立映像入口。
    page.original = page.expected = image.regionProtection;
    if (!NativeImageExecutionNxProtection(page.site.memoryType, page.original, page.nonExecutable)) return ERROR_NOT_SUPPORTED;
    try {
        NativeExecutionRange range{pageBase, kPageBytes, image.allocationBase, address, revision, entryBytes};
        range.memoryType = page.site.memoryType; // 首个和后续精确入口均明确为MEM_IMAGE。
        range.automaticThreadEntry = automaticThreadEntry;
        if (scopedEntry) {
            range.siteRequestId = scopedEntry->siteRequestId; range.monitoredTid = scopedEntry->monitoredTid;
            range.monitoredThreadCreation = scopedEntry->monitoredThreadCreation;
            range.imageSha256 = scopedEntry->imageSha256; range.imageLoadEventSerial = scopedEntry->imageLoadEventSerial;
        }
        ranges_.reserve(ranges_.size() + 1);
        if (!existing) pages_.reserve(pages_.size() + 1);
        if (existing) { ranges_.push_back(std::move(range)); return ERROR_SUCCESS; }
        if (first) site_ = page.site; // 首映像页同样保留原分配身份；失败保护仍归此对象恢复。
        pages_.push_back(std::move(page)); // 保护操作前登记恢复责任。
        auto& added = pages_.back();
        auto error = Change(process, added, added.nonExecutable);
        if (!error) error = Verify(process);
        if (!error) { ranges_.push_back(std::move(range)); return ERROR_SUCCESS; }
        added.active = false;
        rollbackComplete = RestorePage(process, added) == ERROR_SUCCESS;
        if (rollbackComplete) pages_.pop_back();
        return error;
    } catch (const std::bad_alloc&) { return ERROR_NOT_ENOUGH_MEMORY; }
}

DWORD NativePrivateExecutionPage::ConsumeColdImageEntry(HANDLE process, std::uint64_t address,
    std::vector<NativeExecutionRange>& published, bool& protectionRestored)
{
    protectionRestored = false;
    if (imageWrites_ || instruction_ || !address) return ERROR_INVALID_STATE;
    if (const auto error = Verify(process)) return error;
    const auto found = std::find_if(ranges_.begin(), ranges_.end(), [&](const auto& range) {
        return range.imageEntry == address && range.siteRequestId.empty() && !range.automaticThreadEntry;
    });
    if (found == ranges_.end()) return ERROR_NOT_FOUND;
    const auto base = found->base;
    const auto page = std::find_if(pages_.begin(), pages_.end(), [&](const auto& value) {
        return value.site.site.address == base && value.imageExecution && value.owned &&
            value.mappingGeneration == found->mappingGeneration;
    });
    if (page == pages_.end() || !page->mappingGeneration) return ERROR_INVALID_STATE;
    try {
        auto remaining = ranges_;
        remaining.erase(remaining.begin() + (found - ranges_.begin()));
        auto nextPublished = remaining;
        const bool referenced = std::any_of(remaining.begin(), remaining.end(), [&](const auto& range) {
            return base >= range.base && base - range.base < range.bytes;
        });
        if (!referenced) {
            restoredEntryPages_.reserve(restoredEntryPages_.size() + 1); // 原生恢复后不再分配。
            if (const auto error = RestorePage(process, *page)) return error;
            if (!page->active || page->mappingRevoked || page->expected != page->original) return ERROR_INVALID_ADDRESS;
            restoredEntryPages_.push_back(std::move(*page));
            pages_.erase(page);
            protectionRestored = true;
        }
        ranges_.swap(remaining); published.swap(nextPublished);
        return ERROR_SUCCESS;
    } catch (const std::bad_alloc&) { return ERROR_NOT_ENOUGH_MEMORY; }
}

bool NativePrivateExecutionPage::IsRestoredEntryFault(const DEBUG_EVENT& event, std::uint64_t rip) const noexcept
{
    if (imageWrites_ || mappingAdmissionClosed_ || event.dwDebugEventCode != EXCEPTION_DEBUG_EVENT ||
        !event.u.Exception.dwFirstChance) return false;
    const auto& ex = event.u.Exception.ExceptionRecord;
    if (ex.ExceptionCode != EXCEPTION_ACCESS_VIOLATION || ex.NumberParameters < 2 ||
        ex.ExceptionInformation[0] != 8 || reinterpret_cast<std::uint64_t>(ex.ExceptionAddress) != rip) return false;
    const auto fault = ex.ExceptionInformation[1];
    if (fault < rip || fault - rip >= 15 || FindPage(fault)) return false;
    return std::any_of(restoredEntryPages_.begin(), restoredEntryPages_.end(), [&](const auto& page) {
        return !page.mappingRevoked && page.mappingGeneration && fault >= page.site.site.address &&
            fault - page.site.site.address < kPageBytes;
    });
}

DWORD NativePrivateExecutionPage::VerifyRestoredEntryFault(HANDLE process, const DEBUG_EVENT& event, std::uint64_t rip) const
{
    if (!IsRestoredEntryFault(event, rip)) return ERROR_INVALID_DATA;
    const auto fault = event.u.Exception.ExceptionRecord.ExceptionInformation[1];
    const auto found = std::find_if(restoredEntryPages_.rbegin(), restoredEntryPages_.rend(), [&](const auto& page) {
        return !page.mappingRevoked && fault >= page.site.site.address && fault - page.site.site.address < kPageBytes;
    });
    if (found == restoredEntryPages_.rend() || !mappingLedger_ || !mappingIdentity_) return ERROR_INVALID_STATE;
    if (!mappingLedger_->Check(*mappingIdentity_, found->mappingGeneration,
        {found->site.site.address, kPageBytes}).executionAuthorized) return ERROR_INVALID_STATE;
    DWORD actual = 0;
    if (const auto error = ReadProtection(process, *found, actual)) return error;
    if (actual != found->original) return ERROR_INVALID_DATA; // 新的应用NX不是旧排队事件。
    NativeInstructionFetch fetch;
    if (const auto error = NativeStepRuntime::DecodeInstructionFetch(process, rip, fetch); error) return error.code;
    if (!fetch.length || fault - rip >= fetch.length) return ERROR_INVALID_DATA;
    // 跨页指令的另一部分同样必须实际可执行；不借已恢复的故障页吞掉新的取指失败。
    for (auto address = rip; address < rip + fetch.length;) {
        MEMORY_BASIC_INFORMATION region{};
        if (VirtualQueryEx(process, reinterpret_cast<const void*>(address), &region, sizeof(region)) != sizeof(region))
            return LastError();
        const auto base = reinterpret_cast<std::uint64_t>(region.BaseAddress);
        DWORD nx = 0;
        if (region.State != MEM_COMMIT || address < base || address - base >= region.RegionSize ||
            !NativeImageExecutionNxProtection(region.Type, region.Protect, nx)) return ERROR_INVALID_DATA;
        address += (std::min)(static_cast<std::uint64_t>(fetch.length) - (address - rip),
            static_cast<std::uint64_t>(region.RegionSize) - (address - base));
    }
    return ERROR_SUCCESS;
}

DWORD NativePrivateExecutionPage::RemoveImageEntry(HANDLE process, std::string_view requestId,
    std::vector<NativeExecutionRange>& published, bool& protectionRetained)
{
    protectionRetained = false;
    if (requestId.empty() || imageWrites_ || instruction_) return ERROR_INVALID_STATE;
    if (const auto error = Verify(process)) return error;
    const auto found = std::find_if(ranges_.begin(), ranges_.end(), [&](const auto& range) {
        return range.siteRequestId == requestId;
    });
    if (found == ranges_.end()) return ERROR_NOT_FOUND;
    const auto base = found->base;
    try {
        auto remaining = ranges_;
        std::erase_if(remaining, [&](const auto& range) { return range.siteRequestId == requestId; });
        auto nextPublished = remaining; // 分配先于撤权，失败不丢原入口或保护责任。
        protectionRetained = std::none_of(remaining.begin(), remaining.end(), [&](const auto& range) {
            return base >= range.base && base - range.base < range.bytes;
        });
        ranges_.swap(remaining); published.swap(nextPublished);
        // 页仍在pages_，原代/原NX不改；无授权入口的故障只沿既有内部TF排空。
        // 原MEM_FREE/UNLOAD及Close负责最终Restore，不能把队列未知冒充已物理撤净。
        return ERROR_SUCCESS;
    } catch (const std::bad_alloc&) { return ERROR_NOT_ENOUGH_MEMORY; }
}

bool NativePrivateExecutionPage::OwnsProtectionAt(std::uint64_t base, std::uint64_t generation) const noexcept
{
    return std::any_of(pages_.begin(), pages_.end(), [&](const auto& page) {
        return page.site.site.address == base && page.mappingGeneration == generation && page.owned;
    });
}

DWORD NativePrivateExecutionPage::OwnedImageOriginalProtection(std::uint64_t address) const noexcept
{
    const auto* page = FindPage(address);
    return page && page->imageExecution && page->owned && !page->indeterminate && !page->conflict &&
        page->expected == page->nonExecutable ? page->original : 0;
}

DWORD NativePrivateExecutionPage::RearmExecutablePages(HANDLE process)
{
    // A staged page may only be armed by CommitImageWriteRanges after the
    // original owner admits its mapping generation. Ordinary operations must
    // not bypass that transaction, even before any page is owned.
    if (!stagedImageRanges_.empty() || std::any_of(pages_.begin(), pages_.end(),
        [](const auto& page) { return page.pendingImageWrite; })) return ERROR_INVALID_STATE;
    if (pages_.empty()) return imageWrites_ && processCodeRanges_ ? ERROR_SUCCESS : ERROR_INVALID_STATE;
    if (imageWrites_) {
        // 映像没有私有执行页的“采纳外部X保护”语义。只核对已经撤写的本端账，
        // 外部重开W/变更X均保留真实核对错误，不能以重布防覆盖或重设original。
        for (const auto& page : pages_) {
            if (page.retiredImageWrite && !page.owned) continue;
            if (!page.owned || page.writeWindow || page.expected != page.nonExecutable) return ERROR_INVALID_STATE;
        }
        return Verify(process);
    }
    // 输入一页的实际可执行保护，输出同等读写权限的NX保护；不接受未知修饰位。
    const auto nonExecutableFor = [](DWORD memoryType, DWORD executable, DWORD& nonExecutable) {
        return NativeImageExecutionNxProtection(memoryType, executable, nonExecutable);
    };

    // 先验证全目录身份和每页可接受的当前态，再改任一页，避免把未知修改半途当作合法重布防。
    for (const auto& page : pages_)
    {
        if (page.mappingRevoked) continue;
        if (!page.active || !page.owned || page.indeterminate || page.conflict) return ERROR_INVALID_STATE;
        if (mappingAdmissionClosed_ || page.mappingRevoked) return ERROR_INVALID_STATE;
        if (mappingLedger_ && page.mappingGeneration && !mappingLedger_->Check(*mappingIdentity_,
            page.mappingGeneration, {page.site.site.address, kPageBytes}).executionAuthorized) return ERROR_INVALID_STATE;
        DWORD actual = 0; // 真实当前页保护，由原目标句柄的VirtualQueryEx读取。
        if (const auto error = ReadProtection(process, page, actual)) return error;
        DWORD ignored = 0; // 仅用于确认可执行保护可安全映射，不写入owner状态。
        if (actual != page.nonExecutable && !nonExecutableFor(page.site.memoryType, actual, ignored)) return ERROR_INVALID_DATA;
    }

    for (auto& page : pages_)
    {
        if (page.mappingRevoked) continue;
        DWORD actual = 0; // 该页修改前实际保护，用于保留API最终请求语义。
        if (const auto error = ReadProtection(process, page, actual)) return error;
        if (actual == page.nonExecutable)
        {
            page.expected = page.nonExecutable;
            continue;
        }
        DWORD nonExecutable = 0; // 当前可执行保护对应的NX形式。
        if (!nonExecutableFor(page.site.memoryType, actual, nonExecutable)) return ERROR_INVALID_DATA;

        page.original = actual;
        page.nonExecutable = nonExecutable;
        page.indeterminate = true; // 首次写保护前登记最新保护与NX恢复责任。
        DWORD previous = 0; // VirtualProtectEx回读的先前保护，用于检测并发外部修改。
        const BOOL changed = VirtualProtectEx(process, reinterpret_cast<void*>(page.site.site.address),
            static_cast<SIZE_T>(kPageBytes), nonExecutable, &previous);
        const DWORD changeError = changed ? ERROR_SUCCESS : LastError(); // API失败保留原生错误码。
        if (!changed) return changeError;
        if (previous != actual)
        {
            page.conflict = true;
            return ERROR_INVALID_DATA;
        }
        DWORD observed = 0; // 写保护后的实际回读值。
        if (const auto error = ReadProtection(process, page, observed)) return error;
        if (observed != nonExecutable) return ERROR_INVALID_DATA;

        // 更新此页最后一次由调用者请求的可执行保护；Close仍恢复该API的有效最终语义。
        page.expected = nonExecutable;
        page.indeterminate = false;
    }
    return Verify(process);
}

std::vector<NativePrivateExecutionPage::MappingPage> NativePrivateExecutionPage::MappingPages() const
{
    std::vector<MappingPage> result;
    result.reserve(pages_.size());
    for (const auto& page : pages_)
        if (page.mappingGeneration && !page.mappingRevoked && page.owned)
            result.push_back({{page.site.site.address, kPageBytes}, page.mappingGeneration});
    return result;
}

NativePageMappingFailure NativePrivateExecutionPage::MappingObservation(const Page& page) const noexcept
{
    NativePageMappingFailure value;
    value.address = page.site.site.address; value.allocationBase = page.site.site.allocationBase;
    value.mappingGeneration = page.mappingGeneration;
    value.registeredRegionBase = page.site.site.regionBase; value.registeredRegionBytes = page.site.site.regionBytes;
    value.memoryType = page.site.memoryType; value.allocationProtection = page.site.allocationProtection;
    value.originalProtection = page.original; value.expectedProtection = page.expected;
    value.imageExecution = page.imageExecution; value.imageWrites = imageWrites_;
    return value;
}

DWORD NativePrivateExecutionPage::ReadProtection(HANDLE process, const Page& page, DWORD& protection,
    NativePageMappingFailure* observation) const
{
    auto value = MappingObservation(page);
    MEMORY_BASIC_INFORMATION region{};
    const auto address = page.site.site.address;
    value.queryReturnedBytes = VirtualQueryEx(process, reinterpret_cast<const void*>(address), &region, sizeof(region));
    value.queryError = value.queryReturnedBytes == sizeof(region) ? ERROR_SUCCESS : LastError();
    value.actualKnown = value.queryReturnedBytes == sizeof(region);
    if (value.actualKnown) {
        value.actualBase = reinterpret_cast<std::uint64_t>(region.BaseAddress); value.actualBytes = region.RegionSize;
        value.actualAllocationBase = reinterpret_cast<std::uint64_t>(region.AllocationBase);
        value.actualState = region.State; value.actualType = region.Type; value.actualProtection = region.Protect;
        value.actualAllocationProtection = region.AllocationProtect;
    }
    const auto fail = [&](DWORD error) {
        value.verificationError = error;
        lastMappingFailure_ = value;
        if (observation) *observation = value;
        return error;
    };
    if (!value.actualKnown) return fail(value.queryError);
    const auto base = reinterpret_cast<std::uintptr_t>(region.BaseAddress);
    // 自有保护允许Region拆合，类型必须逐页精确相等；不同策略也须匹配已冻结的实际Type。
    const bool imagePage = imageWrites_ || page.imageExecution; // 映像页只允许从已有独立入口取得责任。
    const auto frozenType = page.site.memoryType; // 原allocation真实类型，不因初始范围模式而变化。
    const bool allowedType = imagePage ? frozenType == MEM_IMAGE :
        (frozenType == MEM_PRIVATE || frozenType == MEM_MAPPED); // 普通分支不能接管MEM_IMAGE。
    if (region.State != MEM_COMMIT || !allowedType || region.Type != frozenType ||
        reinterpret_cast<std::uintptr_t>(region.AllocationBase) != page.site.site.allocationBase ||
        region.AllocationProtect != page.site.allocationProtection || address < base ||
        region.RegionSize < kPageBytes || address - base > region.RegionSize - kPageBytes) return fail(ERROR_INVALID_ADDRESS);
    protection = region.Protect;
    if (observation) *observation = value;
    return ERROR_SUCCESS;
}

DWORD NativePrivateExecutionPage::VerifyPage(HANDLE process, const Page& page) const
{
    if (!restoringProtection_ && (mappingAdmissionClosed_ || page.mappingRevoked)) return ERROR_INVALID_STATE;
    if (!restoringProtection_ && mappingLedger_ && page.mappingGeneration && !mappingLedger_->Check(*mappingIdentity_,
        page.mappingGeneration, {page.site.site.address, kPageBytes}).executionAuthorized) return ERROR_INVALID_STATE;
    DWORD actual = 0;
    NativePageMappingFailure observation;
    if (const auto error = ReadProtection(process, page, actual, &observation)) return error;
    const auto error = page.indeterminate || page.conflict ? ERROR_INVALID_STATE :
        actual == page.expected || IsOwnedCopyOnWrite(page, actual) || (!restoringProtection_ && imageWrites_ &&
            std::any_of(imageProtectionCalls_.begin(), imageProtectionCalls_.end(), [&](const auto& call) {
                return !call.mappingRevoked && page.site.site.address >= call.request.range.base &&
                    page.site.site.address - call.request.range.base < call.request.range.bytes &&
                    NativeImageProtectionRequestMatches(call.request.protection, actual);
            })) ? ERROR_SUCCESS : ERROR_INVALID_DATA;
    if (error) { observation.verificationError = error; lastMappingFailure_ = observation; }
    return error;
}

DWORD NativePrivateExecutionPage::Verify(HANDLE process) const
{
    lastMappingFailure_.reset();
    if (mappingAdmissionClosed_) return ERROR_INVALID_STATE;
    for (const auto& call : imageProtectionCalls_)
        if (call.mappingRevoked) return ERROR_INVALID_STATE;
    if (pages_.empty()) return imageWrites_ && processCodeRanges_ ? ERROR_SUCCESS : ERROR_INVALID_STATE;
    for (const auto& page : pages_) {
        if (page.pendingImageWrite) return ERROR_INVALID_STATE;
        if (page.retiredImageWrite && !page.owned) continue;
        if (page.mappingRevoked) {
            if (imageWrites_) return ERROR_INVALID_STATE; // 显式写范围任一页失效即结束覆盖，不冒空目录仍有效。
            continue; // 旧代执行目录不参与执行；Restore仍逐项处理原债。
        }
        if (!page.active) return ERROR_INVALID_STATE; // 失败批次残留仅准Close，不能重新作为可执行业务使用。
        // 初次线程登记在SetExecutable(false)之前；未取得保护责任的原始页并非写窗口。
        if (imageWrites_ && page.owned && page.expected != page.nonExecutable) {
            const auto writeBytes = write_ ? write_->before.size() : 0;
            const bool overlapsWrite = write_ && !write_->completed && write_->advanceSupported && writeBytes &&
                write_->writeAddress < page.site.site.address + kPageBytes &&
                write_->writeAddress + writeBytes > page.site.site.address;
            const bool fetchWindow = page.executionWindow && instruction_ &&
                (page.site.site.address == (instruction_->address & ~std::uint64_t{4095}) ||
                    page.site.site.address == ((instruction_->address + instruction_->length - 1) & ~std::uint64_t{4095})) &&
                page.expected == page.writeReadonly;
            if ((!page.writeWindow || !overlapsWrite) && !fetchWindow) return ERROR_INVALID_STATE;
        }
        if (const auto error = VerifyPage(process, page)) return error;
    }
    return ERROR_SUCCESS;
}

DWORD NativePrivateExecutionPage::RetireReleasedPages(HANDLE process,
    std::vector<NativeExecutionRange>& bindingRanges)
{
    if (imageWrites_) return ERROR_INVALID_ADDRESS; // 写事务的页消失仍是原写监控恢复错误。
    try {
        std::vector<std::uint64_t> released;
        for (const auto& page : pages_) {
            // 仅结束稳定NX页的责任；开放窗口、未核实Set及失败批次仍走原恢复链。
            if ((!page.active && !page.mappingRevoked) || !page.owned || page.indeterminate || page.conflict ||
                page.writeWindow || page.expected != page.nonExecutable) continue;
            MEMORY_BASIC_INFORMATION region{};
            const auto address = page.site.site.address;
            if (VirtualQueryEx(process, reinterpret_cast<const void*>(address), &region, sizeof(region)) != sizeof(region))
                return LastError();
            const auto base = reinterpret_cast<std::uintptr_t>(region.BaseAddress);
            if (region.State == MEM_FREE && address >= base && region.RegionSize >= kPageBytes &&
                address - base <= region.RegionSize - kPageBytes) released.push_back(address);
        }
        if (released.empty()) return ERROR_INVALID_ADDRESS;
        std::sort(released.begin(), released.end());
        const auto retired = [&](std::uint64_t address) {
            return std::binary_search(released.begin(), released.end(), address);
        };
        std::vector<NativeExecutionRange> ranges;
        // 原范围可能部分释放；仅保留仍登记的连续页，不把空洞或同址新分配继续当关注范围。
        for (const auto& range : ranges_) {
            if (range.imageEntry) {
                if (!retired(range.base)) ranges.push_back(range);
                continue;
            }
            std::uint64_t run = 0;
            for (std::uint64_t offset = 0; offset < range.bytes; offset += kPageBytes) {
                const auto address = range.base + offset;
                if (!retired(address)) {
                    if (!run) run = address;
                } else if (run) {
                    auto retained = range; // 分段保留原allocation及memoryType，不用首范围类型补写。
                    retained.base = run; retained.bytes = address - run;
                    ranges.push_back(std::move(retained));
                    run = 0;
                }
            }
            if (run) {
                auto retained = range; // 尾段同样保留原类型，已释放空洞不产生新的可执行页身份。
                retained.base = run; retained.bytes = range.base + range.bytes - run;
                ranges.push_back(std::move(retained));
            }
        }
        auto published = ranges; // 所有可能失败的分配先完成，目录和公开绑定一起更新。
        pages_.erase(std::remove_if(pages_.begin(), pages_.end(), [&](const auto& page) {
            return retired(page.site.site.address);
        }), pages_.end());
        ranges_.swap(ranges);
        bindingRanges.swap(published);
        return ERROR_SUCCESS;
    } catch (const std::bad_alloc&) { return ERROR_NOT_ENOUGH_MEMORY; }
}

DWORD NativePrivateExecutionPage::SetExecutable(HANDLE process, bool executable, std::uint64_t address, std::size_t instructionBytes)
{
    // A staged page may only be armed by CommitImageWriteRanges after the
    // original owner admits its mapping generation. Ordinary operations must
    // not bypass that transaction, even before any page is owned.
    if (!stagedImageRanges_.empty() || std::any_of(pages_.begin(), pages_.end(),
        [](const auto& page) { return page.pendingImageWrite; })) return ERROR_INVALID_STATE;
    if (executable) {
        if (imageWrites_ && !contentExecutionAdvance_) return ERROR_NOT_SUPPORTED;
        if (const auto error = Verify(process)) return error;
        if (!instruction_ || instruction_->address != address || instructionBytes != (instruction_->length ? instruction_->length : 1))
            return ERROR_INVALID_DATA; // 只有同一冻结指令能授权第二页，不接受调用方猜测长度。
        if (!instructionBytes || instructionBytes > 15 || address > (std::numeric_limits<std::uintptr_t>::max)() - (instructionBytes - 1))
            return ERROR_INVALID_PARAMETER;
        const auto first = address & ~std::uint64_t{4095};
        const auto last = (address + instructionBytes - 1) & ~std::uint64_t{4095};
        if (!FindPage(address) && !FindPage(address + instructionBytes - 1)) return ERROR_INVALID_ADDRESS;
        for (const auto& page : pages_) {
            if (page.expected != page.nonExecutable) return ERROR_BUSY; // 每条指令开始前原窗口必须已完全关回NX。
        }
        for (auto& page : pages_) {
            if (page.mappingRevoked) continue;
            const auto base = page.site.site.address;
            if (base != first && base != last) continue;
            if (imageWrites_) page.executionWindow = true;
            if (const auto error = Change(process, page, imageWrites_ ? page.writeReadonly : page.original)) {
                (void)SetExecutable(process, false); // 部分打开时逐页回NX，失败仍保留原owner责任。
                return error;
            }
        }
        return ERROR_SUCCESS;
    }
    const bool initial = !OwnsProtection();
    DWORD firstError = ERROR_SUCCESS;
    for (auto& page : pages_) {
        if (page.mappingRevoked || page.retiredImageWrite) continue; // Retired pages never acquire protection again.
        const auto error = page.active ? Change(process, page, page.nonExecutable) : ERROR_INVALID_STATE;
        if (!firstError && error) firstError = error; // 一页冲突不跳过其它临时开放页。
        if (!error && imageWrites_) page.writeWindow = page.executionWindow = false;
    }
    if (firstError && initial) (void)Restore(process);
    if (!firstError) { instruction_.reset(); externalFetchPage_.reset(); }
    return firstError;
}

DWORD NativePrivateExecutionPage::OpenInstruction(HANDLE process, HANDLE thread, bool& opened)
{
    if (imageWrites_ && !contentExecutionAdvance_) return OpenWrite(process, thread, opened);
    opened = std::any_of(pages_.begin(), pages_.end(), [](const auto& page) {
        return !page.retiredImageWrite && (page.expected != page.nonExecutable || page.indeterminate || page.conflict);
    }); // 重试不能用false覆盖前一轮尚未确认关回的窗口责任。
    if (const auto error = Verify(process)) return error;
    if (opened) return ERROR_BUSY;
    if (GetProcessIdOfThread(thread) != GetProcessId(process)) return ERROR_INVALID_DATA;
    CONTEXT context{};
    context.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(thread, &context)) return LastError();
#if defined(_M_X64)
    const auto rip = context.Rip;
#else
    const auto rip = context.Eip;
#endif
    NativeInstructionFetch fetch;
    fetch.address = rip;
    const auto room = 4096 - (rip & std::uint64_t{4095});
    instruction_.reset(); externalFetchPage_.reset();
    if (!Contains(rip) && (room >= 15 || !Contains((rip & ~std::uint64_t{4095}) + 4096))) return ERROR_SUCCESS;
    // 只有页尾14字节可能涉及第二页；其它位置继续保留原TF-only普通指令入口。
    if (room < 15 || contentExecutionAdvance_) {
        if (const auto error = NativeStepRuntime::DecodeInstructionFetch(process, rip, fetch); error) return error.code;
    }
    const auto length = fetch.length ? fetch.length : std::size_t{1};
    const auto end = rip + length - 1;
    if (!Contains(rip) && !Contains(end)) return ERROR_SUCCESS;
    instruction_ = fetch;
    externalFetchPage_.reset();
    const auto firstBase = rip & ~std::uint64_t{4095}, lastBase = end & ~std::uint64_t{4095};
    for (const auto base : {firstBase, lastBase}) {
        if (FindPage(base)) continue;
        MEMORY_BASIC_INFORMATION region{};
        if (VirtualQueryEx(process, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(base)), &region, sizeof(region)) != sizeof(region))
            return LastError();
        const auto protect = region.Protect & 0xff;
        if (region.State != MEM_COMMIT || (region.Protect & PAGE_GUARD) ||
            (protect != PAGE_EXECUTE && protect != PAGE_EXECUTE_READ && protect != PAGE_EXECUTE_READWRITE && protect != PAGE_EXECUTE_WRITECOPY))
            return ERROR_INVALID_ADDRESS;
        externalFetchPage_ = ExternalFetchPage{base, region}; // 最多一张未登记页；不取得其保护责任。
    }
    if (const auto error = VerifyInstruction(process, rip)) return error;
    context.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(thread, &context)) return LastError();
#if defined(_M_X64)
    if (context.Rip != rip) return ERROR_INVALID_DATA;
#else
    if (context.Eip != rip) return ERROR_INVALID_DATA;
#endif
    opened = true; // 首次Set前登记窗口责任，部分失败也必须由原owner先回NX再归还peer。
    const auto error = SetExecutable(process, true, rip, length);
    if (error) return error;
    return VerifyInstruction(process, rip);
}

DWORD NativePrivateExecutionPage::VerifyInstruction(HANDLE process, std::uint64_t rip) const
{
    if (!instruction_ || instruction_->address != rip) return ERROR_INVALID_DATA;
    if (const auto error = Verify(process)) return error;
    if (externalFetchPage_) {
        MEMORY_BASIC_INFORMATION actual{};
        const auto address = externalFetchPage_->address;
        if (VirtualQueryEx(process, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)), &actual, sizeof(actual)) != sizeof(actual)) return LastError();
        const auto& frozen = externalFetchPage_->mapping;
        const auto base = reinterpret_cast<std::uintptr_t>(actual.BaseAddress);
        // 相邻登记页撤X/还X可能拆合区域，未登记页本身的分配、整页覆盖和保护必须不变。
        if (address < base || actual.RegionSize < 4096 || address - base > actual.RegionSize - 4096 || actual.AllocationBase != frozen.AllocationBase ||
            actual.AllocationProtect != frozen.AllocationProtect || actual.State != frozen.State || actual.Type != frozen.Type || actual.Protect != frozen.Protect)
            return ERROR_INVALID_DATA;
    }
    if (!instruction_->length) return ERROR_SUCCESS;
    std::array<std::uint8_t, 15> bytes{};
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(rip)), bytes.data(), instruction_->length, &read)) return LastError();
    return read == instruction_->length && std::equal(bytes.begin(), bytes.begin() + instruction_->length, instruction_->bytes.begin())
        ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}

// Close/回滚逐页调用：输入原目标句柄和本端责任，恢复仍存活的原页，或回读确认页已释放后结束责任。
// 成功只说明本端保护责任已结束；原owner的firstRecoveryFailure及业务失败历史由上层保留。
DWORD NativePrivateExecutionPage::RestorePage(HANDLE process, Page& page)
{
    struct RecoveryScope {
        bool& value;
        bool previous;
        explicit RecoveryScope(bool& flag) : value(flag), previous(flag) { value = true; }
        ~RecoveryScope() { value = previous; }
    } recovery(restoringProtection_); // 不重新开执行门；作用域结束立即恢复用途门检查。
    if (!page.owned) return ERROR_SUCCESS;
    if (imageWrites_) return RestoreImageWritePage(process, page);
    if (page.mappingRevoked) {
        // 生命周期已破坏原映射连续性；只在原句柄实际查见整页MEM_FREE时结束债，不写替代内存。
        MEMORY_BASIC_INFORMATION region{};
        const auto address = page.site.site.address;
        if (VirtualQueryEx(process, reinterpret_cast<const void*>(address), &region, sizeof(region)) != sizeof(region))
            return LastError();
        const auto base = reinterpret_cast<std::uint64_t>(region.BaseAddress);
        if (region.State != MEM_FREE || address < base || region.RegionSize < kPageBytes ||
            address - base > region.RegionSize - kPageBytes) return ERROR_INVALID_ADDRESS;
        page.owned = page.indeterminate = page.writeWindow = false;
        page.pendingProtection = 0;
        return ERROR_SUCCESS;
    }
    if (page.conflict) return ERROR_INVALID_DATA;
    DWORD actual = 0; // 当前原分配的保护；已释放页只能结束责任，不能恢复旧保护。
    if (const auto error = ReadProtection(process, page, actual))
    {
        if (error != ERROR_INVALID_ADDRESS)
        {
            return error;
        }
        // 实测中外部在真实Held期间释放原分配，Continue保留首恢复错误后会进入这里。
        // 只确认当前整页MEM_FREE；同址已提交/保留的替代分配仍拒绝，不写保护或重建内存。
        MEMORY_BASIC_INFORMATION region{}; // 由原目标句柄直接回读的完整内存区域。
        const auto address = page.site.site.address; // 仍使用登记页坐标，绝不按新分配重绑定。
        if (VirtualQueryEx(process, reinterpret_cast<const void*>(address), &region, sizeof(region)) != sizeof(region))
        {
            return LastError();
        }
        const auto base = reinterpret_cast<std::uintptr_t>(region.BaseAddress); // 当前空闲范围的实际起点。
        if (region.State != MEM_FREE || address < base || region.RegionSize < kPageBytes ||
            address - base > region.RegionSize - kPageBytes)
        {
            return error;
        }
        page.active = false; // 原页已消失，不再允许该目录项参与执行匹配或重新设防。
        page.owned = false; // 没有本端保护残留；不是宣称恢复了已释放内存或原业务执行。
        page.indeterminate = false;
        page.pendingProtection = 0;
        page.writeWindow = false;
        return ERROR_SUCCESS;
    }
    if (actual != page.original && actual != page.nonExecutable) return ERROR_INVALID_DATA;
    if (actual != page.original) {
        page.indeterminate = true;
        DWORD previous = 0;
        if (!VirtualProtectEx(process, reinterpret_cast<void*>(page.site.site.address),
            static_cast<SIZE_T>(kPageBytes), page.original, &previous)) return LastError();
        if (previous != page.nonExecutable) { page.conflict = true; return ERROR_INVALID_DATA; }
    }
    if (const auto error = ReadProtection(process, page, actual)) return error;
    if (actual != page.original) return ERROR_INVALID_DATA;
    page.expected = page.original;
    page.owned = page.indeterminate = false;
    page.pendingProtection = 0;
    return ERROR_SUCCESS;
}

DWORD NativePrivateExecutionPage::Restore(HANDLE process)
{
    InvalidateWriteWindow(); // 中断/Close不能借下一次Continue或TF重新补全旧字符串写事务。
    DWORD first = imageProtectionCalls_.empty() ? ERROR_SUCCESS : ERROR_IO_INCOMPLETE;
    for (auto& page : pages_) {
        const auto error = RestorePage(process, page); // 一页失败不能跳过其它页，不能把失败页清账。
        if (!first && error) first = error;
    }
    if (!first) { instruction_.reset(); externalFetchPage_.reset(); contentExecutionArmed_ = false; }
    return first;
}

bool NativePrivateExecutionPage::OwnsProtection() const noexcept
{
    return !imageProtectionCalls_.empty() || std::any_of(pages_.begin(), pages_.end(), [](const auto& page) { return page.owned; });
}

void NativePrivateExecutionPage::ProcessExited() noexcept
{
    restoredEntryPages_.clear();
    InvalidateWriteWindow();
    contentExecutionArmed_ = false; // Exact process exit ends the original address space.
    imageProtectionCalls_.clear();
    for (auto& page : pages_) {
        if (imageWrites_ && page.owned) page.restoreProcessExited = true; // 只标记由退出免除的债，已核实恢复不被后续退出抹掉。
        page.owned = page.indeterminate = page.writeWindow = false;
        page.pendingProtection = 0;
    }
    instruction_.reset(); externalFetchPage_.reset();
}

bool NativePrivateExecutionPage::Contains(std::uint64_t address) const noexcept
{
    return FindPage(address) != nullptr;
}

// 只读已冻结页目录，供Owner绑定及范围归档按原类型记录，不创建采集或控制旁路。
const NativeExplicitMemorySite* NativePrivateExecutionPage::ImageWriteSite(std::uint64_t address) const noexcept
{
    if (!imageWrites_) return nullptr;
    const auto* page = FindPage(address);
    if (!page || !page->owned || !page->mappingGeneration || page->indeterminate || page->conflict ||
        page->retiredImageWrite || page->site.memoryType != MEM_IMAGE) return nullptr;
    return &page->site;
}

DWORD NativePrivateExecutionPage::MemoryType(std::uint64_t address) const noexcept
{
    const auto* page = FindPage(address); // 原活动页，失败/已释放范围不提供可执行类型身份。
    return page ? page->site.memoryType : 0;
}

const NativePrivateExecutionPage::Page* NativePrivateExecutionPage::FindPage(std::uint64_t address) const noexcept
{
    if (mappingAdmissionClosed_) return nullptr;
    for (const auto& page : pages_) {
        if (page.active && !page.pendingImageWrite && !page.mappingRevoked && address >= page.site.site.address &&
            address - page.site.site.address < kPageBytes) return &page;
    }
    return nullptr;
}

bool NativePrivateExecutionPage::IsExecuteFault(const DEBUG_EVENT& event, std::uint64_t rip) const noexcept
{
    if (event.dwDebugEventCode != EXCEPTION_DEBUG_EVENT || !event.u.Exception.dwFirstChance) return false;
    const auto& exception = event.u.Exception.ExceptionRecord;
    const auto access = exception.ExceptionInformation[0];
    if (exception.ExceptionCode != EXCEPTION_ACCESS_VIOLATION || exception.NumberParameters < 2 ||
        (imageWrites_ ? access != 1 && access != 8 : access != 8) || !Contains(exception.ExceptionInformation[1]) ||
        reinterpret_cast<std::uintptr_t>(exception.ExceptionAddress) != rip) return false;
    const auto* page = FindPage(exception.ExceptionInformation[1]); // 不依赖初始范围的连续偏移。
    const auto fault = exception.ExceptionInformation[1];
    if (access == 8 && !Contains(rip) && (fault <= rip || fault - rip >= 15 ||
        (fault & ~std::uint64_t{4095}) != (rip & ~std::uint64_t{4095}) + 4096)) return false;
    if (!page || !page->owned || page->indeterminate || page->conflict) return false;
    if (imageWrites_ && access == 8) {
        if (!page->contentNx && !page->contentNxDrain) return false;
        if (page->expected == page->nonExecutable) return true;
        return (page->executionWindow && page->expected == page->writeReadonly) ||
            (page->writeWindow && (page->expected == page->original || IsOwnedCopyOnWrite(*page, page->expected)));
    }
    if (page->expected == page->nonExecutable) return true;
    // 其它线程的NX异常可能已在本端开窗前排队；暂停同伴不会撤销这个原生事件。
    // 只认当前冻结指令实际开放的同一页，不能把它因暂时恢复X而转交为应用AV。
    // 调用方仍核对全页目录，并在恢复原step/同伴前先关回NX。
    if (imageWrites_) {
        if (page->executionWindow && page->expected == page->writeReadonly) return true;
        // 对端写AV可能已在开窗前排队；只认本次真实写跨度内已开放的原页。
        // Owner先确认并保留原peer暂停债，消费AV后仍由原writer的TF负责回关，不能覆盖write_。
        return page->writeWindow && write_ && !write_->completed && write_->advanceSupported &&
            instruction_ && !write_->before.empty() &&
            (page->expected == page->original || IsOwnedCopyOnWrite(*page, page->expected)) &&
            write_->writeAddress < page->site.site.address + kPageBytes &&
            write_->writeAddress + write_->before.size() > page->site.site.address;
    }
    if (!instruction_ || page->expected != page->original) return false;
    const auto first = instruction_->address & ~std::uint64_t{4095};
    const auto length = instruction_->length ? instruction_->length : std::size_t{1};
    const auto last = (instruction_->address + length - 1) & ~std::uint64_t{4095};
    return page->site.site.address == first || page->site.site.address == last;
}

DWORD NativePrivateExecutionPage::VerifyFaultSpan(HANDLE process, const DEBUG_EVENT& event, std::uint64_t rip) const
{
    if (!IsExecuteFault(event, rip)) return ERROR_INVALID_DATA;
    if (const auto error = Verify(process)) return error;
    if (imageWrites_ && event.u.Exception.ExceptionRecord.ExceptionInformation[0] == 1) return ERROR_SUCCESS;
    const auto fault = event.u.Exception.ExceptionRecord.ExceptionInformation[1];
    if ((rip & ~std::uint64_t{4095}) == (fault & ~std::uint64_t{4095})) return ERROR_SUCCESS;
    NativeInstructionFetch fetch;
    if (const auto error = NativeStepRuntime::DecodeInstructionFetch(process, rip, fetch); error) return error.code;
    if (fault < rip || fault - rip >= fetch.length) return ERROR_INVALID_DATA;
    if (!Contains(rip)) {
        MEMORY_BASIC_INFORMATION region{};
        if (VirtualQueryEx(process, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(rip)), &region, sizeof(region)) != sizeof(region)) return LastError();
        const auto protection = region.Protect & 0xff;
        if (region.State != MEM_COMMIT || (region.Protect & PAGE_GUARD) || (protection != PAGE_EXECUTE &&
            protection != PAGE_EXECUTE_READ && protection != PAGE_EXECUTE_READWRITE && protection != PAGE_EXECUTE_WRITECOPY)) return ERROR_INVALID_ADDRESS;
    }
    return ERROR_SUCCESS;
}

} // namespace ks::cli::behavior_analysis::control
