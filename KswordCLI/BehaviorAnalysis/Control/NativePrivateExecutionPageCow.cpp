#include "NativePrivateExecutionPage.h"
#include "NativeImageWriteInstruction.h"
#include <algorithm>
#include <new>
#include <stdexcept>

namespace ks::cli::behavior_analysis::control {
namespace {
constexpr std::uint64_t kPageBytes = 4096;
DWORD ProtectionError() noexcept { const auto error = GetLastError(); return error ? error : ERROR_GEN_FAILURE; }
}

DWORD NativePrivateExecutionPage::FreezeWriteProtections(DWORD pid, std::uint64_t eventSerial) noexcept
{
    writeProtection_.reset();
    if (!write_ || !write_->advanceSupported) return ERROR_SUCCESS; // 未解码的写AV不补造目标页/宽度。
    const auto bytes = write_->before.size();
    if (!pid || !eventSerial || !NativeImageWriteWidth(bytes) || bytes - 1 > UINT64_MAX - write_->writeAddress)
        return ERROR_INVALID_DATA;
    NativeImageWriteProtectionObservation observed;
    observed.sequence = write_->sequence;
    observed.writeEventSerial = eventSerial;
    observed.pid = pid;
    observed.tid = write_->tid;
    observed.threadCreation = write_->threadCreation;
    observed.writeAddress = write_->writeAddress;
    observed.writeBytes = static_cast<std::uint32_t>(bytes);
    const auto first = write_->writeAddress & ~(kPageBytes - 1);
    const auto last = (write_->writeAddress + bytes - 1) & ~(kPageBytes - 1);
    for (auto address = first;; address += kPageBytes) {
        const auto* page = FindPage(address);
        if (!page || page->site.memoryType != MEM_IMAGE || page->writeWindow ||
            page->expected != page->nonExecutable || observed.pageCount == observed.pages.size())
            return ERROR_INVALID_STATE;
        auto& frozen = observed.pages[observed.pageCount++];
        frozen.address = address;
        frozen.allocationBase = page->site.site.allocationBase;
        frozen.mappingGeneration = page->mappingGeneration;
        frozen.memoryType = page->site.memoryType;
        frozen.allocationProtection = page->site.allocationProtection;
        frozen.originalProtection = page->original;
        frozen.armedProtection = page->expected;
        if (address == last) break;
    }
    writeProtection_ = observed; // 只复制原页账；CaptureWriteFault已在同一原事件中Verify完整目录。
    return ERROR_SUCCESS;
}

NativeImageWriteProtectionChange* NativePrivateExecutionPage::BeginWriteProtectionChange(
    const Page& page, DWORD desired) noexcept
{
    if (!imageWrites_ || restoringProtection_ || !write_ || write_->completed || !page.writeWindow ||
        !writeProtection_ || writeProtection_->sequence != write_->sequence) return nullptr;
    for (std::size_t index = 0; index < writeProtection_->pageCount; ++index) {
        auto& frozen = writeProtection_->pages[index];
        if (frozen.address != page.site.site.address) continue;
        auto* change = desired == page.original ? &frozen.open :
            desired == page.nonExecutable ? &frozen.rearm : nullptr;
        if (!change || change->attempted) return nullptr; // 只保首次实际调用；清退重试不能洗掉首错。
        change->attempted = true;
        change->requested = desired;
        change->expectedBefore = page.expected;
        return change;
    }
    return nullptr;
}

bool NativePrivateExecutionPage::IsOwnedCopyOnWrite(const Page& page, DWORD protection) const noexcept
{
    // 只允许原owner已开放的、未完成单目标写事务触及的MEM_IMAGE页出现WC->RW保护表示。
    // 不是物理复制证书；稳定只读账和纯执行NX窗口不使用此例外，也不授予任何写者/传播结论。
    if (!imageWrites_ || page.site.memoryType != MEM_IMAGE || !page.owned || !page.writeWindow ||
        !write_ || write_->completed || !write_->advanceSupported || !writeInstruction_ || write_->before.empty()) return false;
    return NativeImageCopyProtectionTransition(page.expected, protection) &&
        write_->writeAddress < page.site.site.address + kPageBytes &&
        write_->writeAddress + write_->before.size() > page.site.site.address;
}

bool NativePrivateExecutionPage::MatchesProtectionChange(DWORD requested, DWORD observed) const noexcept
{
    if (requested == observed) return true;
    // 该方法只在原映像写模式的Set成功/previous匹配之后使用，不能用于稳定页的宽松Verify。
    return imageWrites_ && NativeImageProtectionRequestMatches(requested, observed);
}

DWORD NativePrivateExecutionPage::Change(HANDLE process, Page& page, DWORD desired,
    NativeImageWriteProtectionChange* restoration)
{
    auto* recorded = restoration ? restoration : BeginWriteProtectionChange(page, desired);
    const auto finish = [recorded](DWORD error) {
        if (recorded) recorded->error = error;
        return error;
    };
    // Restore已在同一调用栈完成唯一前query并保存observedBefore；不能再查询并覆盖该回执。
    if (!restoration) if (const auto error = VerifyPage(process, page)) return finish(error);
    if (imageWrites_ && !restoration) {
        DWORD actual = 0;
        if (const auto error = ReadProtection(process, page, actual)) {
            if (recorded) recorded->queryError = error;
            return finish(error);
        }
        if (recorded) recorded->observedBefore = actual; // 关窗前保留原WC及实读RW，两者不互相覆盖。
        if (actual != page.expected && !IsOwnedCopyOnWrite(page, actual)) return finish(ERROR_INVALID_DATA);
        page.expected = actual; // 仅采纳本次已授权写窗口的允许表示；original仍是冻结恢复请求。
    }
    if (page.expected == desired) {
        if (recorded) { recorded->observedAfter = page.expected; recorded->verified = true; }
        return finish(ERROR_SUCCESS);
    }
    page.owned = true;
    page.indeterminate = true;
    page.pendingProtection = 0;
    const auto before = page.expected;
    DWORD previous = 0;
    if (recorded) recorded->nativeAttempted = true;
    const auto changed = VirtualProtectEx(process, reinterpret_cast<void*>(page.site.site.address),
        static_cast<SIZE_T>(kPageBytes), desired, &previous);
    const auto failure = changed ? ERROR_SUCCESS : ProtectionError();
    if (recorded) {
        recorded->nativeSucceeded = changed != FALSE;
        recorded->nativeError = failure;
        if (changed) recorded->returnedPrevious = previous;
    }
    if (changed && previous != before) page.conflict = true;
    if (changed) page.pendingProtection = desired;
    DWORD actual = 0;
    const auto read = ReadProtection(process, page, actual);
    if (recorded) {
        recorded->queryError = read;
        if (!read) recorded->observedAfter = actual;
    }
    if (imageWrites_ && read == ERROR_INVALID_ADDRESS) page.conflict = true; // 已失去原页核验，后续不能靠同址同属性重写旧保护。
    if (!read && !page.conflict) {
        if (changed ? MatchesProtectionChange(desired, actual) : actual == before) {
            page.expected = actual;
            page.indeterminate = false;
            page.pendingProtection = 0;
        } else page.conflict = true; // 未知保护不能在Close时冒充本端可恢复态。
    }
    if (recorded) recorded->verified = !failure && !read && !page.indeterminate && !page.conflict;
    if (failure) return finish(failure);
    return finish(read ? read : !page.indeterminate && !page.conflict ? ERROR_SUCCESS : ERROR_INVALID_DATA);
}

DWORD NativePrivateExecutionPage::RestoreImageWritePage(HANDLE process, Page& page)
{
    // 先取得回执槽，再执行任何恢复动作；分配失败保留原页债，后续Close可再尝试。
    try { page.restoreAttempts.emplace_back(); }
    catch (const std::bad_alloc&) { restoreReceiptError_ = ERROR_NOT_ENOUGH_MEMORY; return restoreReceiptError_; }
    catch (const std::length_error&) { restoreReceiptError_ = ERROR_NOT_ENOUGH_MEMORY; return restoreReceiptError_; }
    auto& attempt = page.restoreAttempts.back();
    auto& change = attempt.change;
    change.attempted = true;
    change.requested = page.original; // 唯一最终请求；不以COW表示/AllocationProtect改写。
    change.expectedBefore = page.expected;
    const auto finish = [&](DWORD error) {
        change.error = error;
        attempt.conflict = page.conflict;
        attempt.responsibilityOutstanding = page.owned;
        return error;
    };
    const auto retiredPage = [&]() {
        MEMORY_BASIC_INFORMATION region{};
        const auto address = page.site.site.address;
        if (VirtualQueryEx(process, reinterpret_cast<const void*>(address), &region, sizeof(region)) != sizeof(region)) {
            attempt.mappingQueryError = ProtectionError();
            return attempt.mappingQueryError;
        }
        attempt.memoryState = region.State;
        const auto base = reinterpret_cast<std::uint64_t>(region.BaseAddress);
        attempt.wholePageFree = region.State == MEM_FREE && address >= base && region.RegionSize >= kPageBytes &&
            address - base <= region.RegionSize - kPageBytes;
        if (!attempt.wholePageFree) {
            page.conflict = true; // 原页核验已失败；同址非空映射不能在下次恢复时重新继承旧保护债。
            return DWORD{ERROR_INVALID_ADDRESS};
        }
        page.active = false;
        page.owned = page.indeterminate = page.writeWindow = false;
        page.pendingProtection = 0;
        return DWORD{ERROR_SUCCESS}; // 只结消失页资源债；verified/exact仍为false。
    };
    if (page.mappingRevoked) return finish(retiredPage());
    DWORD actual = 0;
    attempt.beforeQueryError = ReadProtection(process, page, actual);
    if (attempt.beforeQueryError)
        return finish(attempt.beforeQueryError == ERROR_INVALID_ADDRESS ? retiredPage() : attempt.beforeQueryError);
    change.observedBefore = actual;
    const auto pending = std::find_if(imageProtectionCalls_.begin(), imageProtectionCalls_.end(), [&](const auto& call) {
        return page.site.site.address >= call.request.range.base &&
            page.site.site.address - call.request.range.base < call.request.range.bytes;
    });
    if (pending != imageProtectionCalls_.end()) {
        const auto& request = pending->request;
        attempt.blockedByProtectionCall = NativeImageWriteUnresolvedProtectionCall{request.range.base, request.range.bytes,
            request.operationId, request.protection, request.sourcePid, request.sourceTid, request.sourceCreation,
            request.sourceThreadCreation, request.imageLoadSerial, pending->mappingRevoked};
        return finish(ERROR_IO_INCOMPLETE); // The native return is unknown; never restore a guessed pre-call baseline.
    }
    if (page.conflict) return finish(ERROR_INVALID_DATA); // 冲突不再写保护，但允许上方整页MEM_FREE查询结债。
    const bool expected = page.pendingProtection ? MatchesProtectionChange(page.pendingProtection, actual) :
        actual == page.expected || IsOwnedCopyOnWrite(page, actual);
    if (!expected) { page.conflict = true; return finish(ERROR_INVALID_DATA); }
    page.expected = actual;
    page.indeterminate = false;
    page.pendingProtection = 0;
    // 前query只在上方执行一次；Change继续记录BOOL/error/previous/后query，不与open/rearm混用。
    if (const auto error = Change(process, page, page.original, &change)) return finish(error);
    page.owned = page.writeWindow = false;
    return finish(ERROR_SUCCESS); // 允许表示匹配不冒充逐位恢复；快照分别发布。
}

NativeImageWriteRestorePage NativePrivateExecutionPage::FreezeImageRestorePage(const Page& page, std::uint64_t pageRecord)
{
    NativeImageWriteRestorePage frozen;
    frozen.address = page.site.site.address;
    frozen.allocationBase = page.site.site.allocationBase;
    frozen.mappingGeneration = page.mappingGeneration;
    frozen.memoryType = page.site.memoryType;
    frozen.allocationProtection = page.site.allocationProtection;
    frozen.originalProtection = page.original;
    frozen.armedProtection = page.nonExecutable;
    frozen.attempts = page.restoreAttempts;
    frozen.responsibilityOutstanding = page.owned;
    frozen.processExited = page.restoreProcessExited;
    frozen.pageRecord = pageRecord;
    frozen.baselineRevision = page.restoreBaselineRevision;
    frozen.retired = page.retiredImageWrite;
    frozen.applicationProtection = page.applicationProtection;
    return frozen;
}

std::optional<NativeImageWriteRestoration> NativePrivateExecutionPage::ImageWriteRestoration() const
{
    if (!imageWrites_) return {};
    NativeImageWriteRestoration result;
    result.receiptError = restoreReceiptError_ ? restoreReceiptError_ :
        imageProtectionCalls_.empty() ? ERROR_SUCCESS : ERROR_IO_INCOMPLETE;
    for (const auto& call : imageProtectionCalls_) {
        const auto& request = call.request;
        result.unresolvedProtectionCalls.push_back({request.range.base, request.range.bytes, request.operationId,
            request.protection, request.sourcePid, request.sourceTid, request.sourceCreation,
            request.sourceThreadCreation, request.imageLoadSerial, call.mappingRevoked});
    }
    result.pages.reserve(pages_.size());
    for (std::size_t index = 0; index < pages_.size(); ++index) {
        const auto& page = pages_[index];
        for (const auto& historical : page.restoreHistory) result.pages.push_back(historical);
        result.pages.push_back(FreezeImageRestorePage(page, index + 1));
    }
    return result;
}

} // namespace ks::cli::behavior_analysis::control
