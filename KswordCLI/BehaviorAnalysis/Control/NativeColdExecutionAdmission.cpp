#include "NativeColdExecutionAdmission.h"
#include "NativeBreakpointImage.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace ks::cli::behavior_analysis::control::native_owner_detail {
namespace {
// 当前原生owner仅接AMD64；接线时须核验真实系统页大小，不用于其它架构。
constexpr std::uint64_t kAmd64PageBytes = 4096;

NativeColdExecutionDecision Reject(const char* stage, DWORD error,
    LedgerResult result = LedgerResult::InvalidTransition) noexcept {
    return {result, stage, error};
}
bool Terminal(NativeColdBoundaryState state) noexcept {
    return state == NativeColdBoundaryState::Unavailable || state == NativeColdBoundaryState::ReleasePending || state == NativeColdBoundaryState::Released ||
        state == NativeColdBoundaryState::Indeterminate || state == NativeColdBoundaryState::RetiredOnExit;
}
} // namespace

NativeColdExecutionAdmission::NativeColdExecutionAdmission(OwnerIdentity owner, std::uint32_t pid, std::uint64_t creation)
    : owner_(std::move(owner)), pid_(pid), creation_(creation) {}

bool NativeColdExecutionAdmission::SameProcess(const NativeColdExecutionRequest& r) const noexcept {
    return r.owner == owner_ && r.pid == pid_ && r.processCreationTime == creation_;
}

NativeColdExecutionDecision NativeColdExecutionAdmission::Submit(const NativeColdExecutionRequest& request) {
    if (!SameProcess(request)) return Reject("cold-execution-foreign-instance", ERROR_INVALID_DATA, LedgerResult::IdentityMismatch);
    if (state_ == NativeColdBoundaryState::Released || state_ == NativeColdBoundaryState::Unavailable)
        return Reject("cold-execution-original-boundary-unavailable", ERROR_NOT_SUPPORTED); // 旧回执只能Query，不给已Continue的CREATE补ACK。
    if (const auto old = requests_.find(request.requestId); old != requests_.end()) {
        last_ = &old->second;
        return old->second.request == request ? NativeColdExecutionDecision{LedgerResult::Duplicate, "cold-execution-request-replayed", 0} :
            Reject("cold-execution-request-conflict", ERROR_INVALID_PARAMETER, LedgerResult::Conflict);
    }
    if (state_ == NativeColdBoundaryState::Unavailable)
        return Reject("cold-execution-original-boundary-unavailable", firstError_ ? firstError_ : ERROR_NOT_SUPPORTED);
    if (closing_ || recoveryRequired_ || Terminal(state_)) return Reject("cold-execution-admission-closed", ERROR_INVALID_STATE);
    if (!pid_ || !creation_ || owner_.backendInstanceId.empty() || request.requestId.empty() || !request.address ||
        (request.kind != NativeColdExecutionKind::MemoryRange && request.kind != NativeColdExecutionKind::ImageEntry) ||
        (request.kind == NativeColdExecutionKind::ImageEntry ? request.bytes != 0 :
            (!request.bytes || request.address % kAmd64PageBytes || request.bytes % kAmd64PageBytes ||
                request.address > UINT64_MAX - request.bytes)))
        return Reject("cold-execution-invalid-request", ERROR_INVALID_PARAMETER, LedgerResult::InvalidEvidence);
    if (revision_ == (std::numeric_limits<std::uint64_t>::max)())
        return Reject("cold-execution-revision-exhausted", ERROR_ARITHMETIC_OVERFLOW, LedgerResult::Capacity);
    if (requests_.size() == requests_.max_size() || unfinishedRequests_ == (std::numeric_limits<std::size_t>::max)())
        return Reject("cold-execution-container-capacity-exhausted", ERROR_NOT_ENOUGH_MEMORY, LedgerResult::Capacity);
    NativeColdExecutionReceipt receipt;
    receipt.request = request;
    last_ = &requests_.emplace(request.requestId, std::move(receipt)).first->second; // 分配失败不修改已有请求。
    ++unfinishedRequests_;
    ++revision_;
    if (boundary_) boundary_->requestSetRevision = revision_;
    return {};
}

void NativeColdExecutionAdmission::BoundaryUnavailable(std::uint32_t error) noexcept {
    if (state_ != NativeColdBoundaryState::Waiting || boundary_) return;
    state_ = NativeColdBoundaryState::Unavailable;
    Failure("cold-execution-original-boundary-unavailable", error ? error : ERROR_NOT_SUPPORTED);
    for (auto& [id, receipt] : requests_) {
        (void)id;
        if (receipt.state != NativeColdExecutionState::PendingBoundary) continue;
        receipt.state = NativeColdExecutionState::Rejected;
        receipt.stage = firstFailureStage_;
        receipt.win32Error = firstError_;
    }
}

NativeColdExecutionDecision NativeColdExecutionAdmission::RetainCreateBoundary(NativeColdExecutionBoundaryToken token) {
    if (closing_ || recoveryRequired_ || Terminal(state_)) return Reject("cold-execution-boundary-unavailable", ERROR_INVALID_STATE);
    if (token.owner != owner_ || token.originalEvent.backendInstanceId != owner_.backendInstanceId || !token.originalEvent.serial ||
        token.pid != pid_ || !pid_ || token.processCreationTime != creation_ || !creation_ || !token.eventThread.tid ||
        token.eventThread.creationTime < creation_ || token.eventThread.identity.threadId.empty() ||
        token.eventThread.identity.processInstanceId.empty())
        return Reject("cold-execution-boundary-identity-invalid", ERROR_INVALID_DATA, LedgerResult::IdentityMismatch);
    if (boundary_) return SameBoundary(token) ? NativeColdExecutionDecision{LedgerResult::Duplicate, "cold-execution-boundary-already-retained", 0} :
        Reject("cold-execution-boundary-conflict", ERROR_INVALID_DATA, LedgerResult::Conflict);
    token.requestSetRevision = revision_;
    boundary_.emplace(std::move(token));
    state_ = NativeColdBoundaryState::Retained;
    return {};
}

NativeColdExecutionDecision NativeColdExecutionAdmission::PrepareInstall(std::string_view requestId) {
    const auto found = requests_.find(requestId);
    if (found == requests_.end()) return Reject("cold-execution-request-not-found", ERROR_NOT_FOUND, LedgerResult::MissingGroup);
    if (closing_ || recoveryRequired_ || state_ != NativeColdBoundaryState::Retained || !boundary_)
        return Reject("cold-execution-real-boundary-required", ERROR_IO_PENDING);
    auto& receipt = found->second;
    last_ = &receipt;
    if (receipt.state != NativeColdExecutionState::PendingBoundary)
        return Reject("cold-execution-install-already-prepared", ERROR_INVALID_STATE, LedgerResult::Conflict);
    if (std::any_of(requests_.begin(), requests_.end(), [](const auto& item) {
        return item.second.state == NativeColdExecutionState::Prepared;
    })) return Reject("cold-execution-install-in-flight", ERROR_BUSY);
    // 安装完成不会再递增修订，提前预留完成对应修订，避免native副作用后的溢出/分配窗口。
    if (revision_ == (std::numeric_limits<std::uint64_t>::max)())
        return Reject("cold-execution-revision-exhausted", ERROR_ARITHMETIC_OVERFLOW, LedgerResult::Capacity);
    auto token = *boundary_;
    token.requestSetRevision = revision_ + 1;
    receipt.boundary.emplace(std::move(token));
    ++revision_;
    boundary_->requestSetRevision = revision_;
    receipt.state = NativeColdExecutionState::Prepared;
    receipt.stage = "cold-execution-install-prepared";
    return {};
}

void NativeColdExecutionAdmission::Failure(const char* stage, std::uint32_t error) noexcept {
    if (!firstError_) { firstError_ = error; firstFailureStage_ = stage; }
}

NativeColdExecutionDecision NativeColdExecutionAdmission::CompleteInstall(std::string_view requestId,
    std::uint64_t base, std::uint64_t bytes, std::uint64_t imageRevision,
    const char* stage, std::uint32_t error, bool rollbackComplete) noexcept {
    const auto found = requests_.find(requestId);
    if (found == requests_.end() || found->second.state != NativeColdExecutionState::Prepared)
        return Reject("cold-execution-result-without-preparation", ERROR_INVALID_STATE);
    auto& receipt = found->second;
    const auto& request = receipt.request;
    const bool rangeValid = request.kind == NativeColdExecutionKind::MemoryRange ?
        base == request.address && bytes == request.bytes && !imageRevision :
        base == (request.address & ~(kAmd64PageBytes - 1)) && bytes == kAmd64PageBytes && imageRevision;
    if (!error && (!rangeValid || !rollbackComplete)) {
        error = ERROR_INVALID_DATA;
        stage = "cold-execution-install-result-invalid";
        rollbackComplete = false; // 已发生原生操作但提交不一致，不允许解除边界。
    }
    receipt.base = base; receipt.bytes = bytes; receipt.imageBindingRevision = imageRevision;
    receipt.win32Error = error; receipt.rollbackComplete = rollbackComplete;
    receipt.installed = !error;
    receipt.state = error ? NativeColdExecutionState::Rejected : NativeColdExecutionState::Installed;
    if (!error && !receipt.cancelRequested) --unfinishedRequests_; // 只从Prepared真实成功退休；错误/取消永远不减作成功。
    receipt.stage = stage ? stage : error ? "cold-execution-install-failed" : "cold-execution-installed";
    if (error) Failure(receipt.stage, error);
    if (!rollbackComplete) recoveryRequired_ = true;
    return error ? Reject(receipt.stage, error) : NativeColdExecutionDecision{};
}

const NativeColdExecutionReceipt* NativeColdExecutionAdmission::Query(std::string_view requestId) const noexcept {
    const auto found = requests_.find(requestId);
    return found == requests_.end() ? nullptr : &found->second;
}

NativeDebugError NativeColdExecutionAdmission::ApplyPending(HANDLE process, const std::string& processInstance,
    const NativeDebugThreadIds& identities, NativeBreakpointBinding& binding, NativeDebugSlots& slots,
    std::optional<NativePrivateExecutionPage>& page, std::uint64_t membershipRevision) {
    for (auto& [id, receipt] : requests_) {
        if (receipt.state != NativeColdExecutionState::PendingBoundary) continue;
        NativeDebugError error;
        try {
            const auto prepared = PrepareInstall(id); // 原事件键/目录分配先于native副作用。
            if (!prepared) return {prepared.stage, prepared.win32Error};
            error = Install(receipt, process, processInstance, identities, binding, slots, page, membershipRevision);
        } catch (const std::bad_alloc&) { error = {"cold-execution-allocation-failed", ERROR_NOT_ENOUGH_MEMORY}; }
        catch (const std::length_error&) { error = {"cold-execution-capacity-exhausted", ERROR_ARITHMETIC_OVERFLOW}; }
        if (receipt.state != NativeColdExecutionState::Prepared) {
            Failure(error.stage, error.code); // Prepare失败没有native副作用；保留Pending供原Close取消。
            return error;
        }
        if (error && binding.observationOnly) {
            // 首范围尚未发布；部分scopeOnly登记不含挂起/DR债。原页对象仍是唯一恢复账。
            if (page && page->OwnsProtection())
                receipt.rollbackComplete = !page->Restore(process) && !page->OwnsProtection();
            if (receipt.rollbackComplete) { page.reset(); slots.clear(); }
        }
        const auto completed = CompleteInstall(id, receipt.base, receipt.bytes, receipt.imageBindingRevision,
            error ? error.stage : "cold-execution-installed-at-original-create", error.code, receipt.rollbackComplete);
        if (!completed) return {completed.stage, completed.win32Error}; // 失败项保留，不越过它装其它页或发releaseToken。
    }
    return {};
}

NativeDebugError NativeColdExecutionAdmission::Install(NativeColdExecutionReceipt& receipt, HANDLE process,
    const std::string& processInstance, const NativeDebugThreadIds& identities,
    NativeBreakpointBinding& binding, NativeDebugSlots& slots,
    std::optional<NativePrivateExecutionPage>& page, std::uint64_t membershipRevision) {
    const auto& request = receipt.request;
    const bool first = binding.observationOnly;
    if ((!first && !page) || binding.writeWatchBytes || binding.imageWritePages ||
        (page && page->WatchesImageWrites()) || (first && (page || !slots.empty())))
        return {"cold-execution-binding-conflict", ERROR_BUSY};
    if (page) {
        if (const auto error = page->Verify(process)) return {"cold-execution-existing-pages-changed", error};
        for (const auto& existing : binding.executionRanges) {
            const bool covered = request.kind == NativeColdExecutionKind::ImageEntry ? existing.imageEntry == request.address :
                !existing.imageEntry && request.address >= existing.base && request.address - existing.base <= existing.bytes &&
                    request.bytes <= existing.bytes - (request.address - existing.base);
            if (!covered) continue;
            if (existing.imageEntry) {
                auto observed = existing.imageEntryBytes;
                SIZE_T read = 0;
                if (observed.empty() || !ReadProcessMemory(process, reinterpret_cast<const void*>(request.address),
                    observed.data(), observed.size(), &read) || read != observed.size() || observed != existing.imageEntryBytes)
                    return {"cold-execution-existing-entry-changed", ERROR_INVALID_DATA};
            }
            receipt.base = existing.imageEntry ? existing.base : request.address;
            receipt.bytes = existing.imageEntry ? existing.bytes : request.bytes;
            receipt.imageBindingRevision = existing.imageRevision;
            return {};
        }
    }
    auto draft = binding; // 所有绑定字段及页目录在改保护前准备。
    std::vector<NativeDebugFrozenThread> threads;
    if (const auto error = CaptureThreads(request.pid, processInstance, identities, threads); error) return error;
    NativeImageSite site;
    NativeExecutionRange range;
    std::optional<NativePrivateExecutionPage> resolved;
    std::vector<std::uint8_t> entryBytes;
    DWORD allocationProtection = 0;
    if (request.kind == NativeColdExecutionKind::ImageEntry) {
        if (binding.imageBindingRevision == UINT64_MAX)
            return {"cold-execution-image-revision-exhausted", ERROR_ARITHMETIC_OVERFLOW};
        MEMORY_BASIC_INFORMATION memory{};
        if (VirtualQueryEx(process, reinterpret_cast<const void*>(request.address), &memory, sizeof(memory)) != sizeof(memory) ||
            memory.State != MEM_COMMIT || memory.Type != MEM_IMAGE || (memory.Protect & PAGE_GUARD))
            return {"cold-execution-image-mapping-invalid", ERROR_INVALID_ADDRESS};
        if (first) {
            if (const auto error = FreezeNativeImageExecutionAddress(process, request.address, site))
                return {"cold-execution-image-site-invalid", error};
            allocationProtection = site.allocationProtection;
        }
        const auto base = reinterpret_cast<std::uint64_t>(memory.BaseAddress);
        if (request.address < base || request.address - base >= memory.RegionSize)
            return {"cold-execution-image-address-invalid", ERROR_INVALID_ADDRESS};
        entryBytes.resize((std::min)(std::size_t{16}, memory.RegionSize - static_cast<SIZE_T>(request.address - base)));
        SIZE_T read = 0;
        if (!ReadProcessMemory(process, reinterpret_cast<const void*>(request.address), entryBytes.data(), entryBytes.size(), &read) ||
            read != entryBytes.size()) return {"cold-execution-image-entry-read-failed", ERROR_PARTIAL_COPY};
        range = {request.address & ~(kAmd64PageBytes - 1), kAmd64PageBytes,
            reinterpret_cast<std::uint64_t>(memory.AllocationBase), request.address, binding.imageBindingRevision + 1, entryBytes, MEM_IMAGE};
        draft.imageBindingRevision = range.imageRevision;
    } else {
        resolved.emplace(); // Resolve只读真实映射，不要求ntdll/loader已经就绪。
        if (const auto error = resolved->Resolve(process, request.pid, request.address, request.bytes))
            return {"cold-execution-range-resolve-failed", error};
        range = resolved->Ranges().front();
        if (first) { site = resolved->Site().site; allocationProtection = resolved->Site().allocationProtection; }
    }
    draft.executionRanges.push_back(range);
    if (first) {
        draft.moduleBase = site.base;
        draft.address = request.kind == NativeColdExecutionKind::ImageEntry ? request.address : range.base;
        draft.rva = site.rva;
        draft.allocationBase = site.allocationBase;
        draft.regionBase = site.regionBase;
        draft.regionBytes = site.regionBytes;
        draft.regionProtection = site.regionProtection;
        draft.allocationProtection = allocationProtection;
        draft.memoryType = range.memoryType;
        draft.rangeBytes = range.bytes;
        draft.observationOnly = false;
        draft.explicitPrivateAddress = request.kind == NativeColdExecutionKind::MemoryRange;
        draft.explicitImageAddress = request.kind == NativeColdExecutionKind::ImageEntry;
        draft.imageEntryBytes = entryBytes;
    }
    for (const auto& thread : threads) {
        if (const auto error = EnrollNativeBreakpointThread(slots, request.pid, thread.member.tid,
            thread.handle.Get(), draft.address, 0, membershipRevision, true); error) return error;
    }
    if (slots.empty()) return {"cold-execution-no-live-threads", ERROR_NOT_FOUND};
    draft.enrolledThreads = slots.size();
    draft.state = NativeBreakpointState::Armed;
    draft.stage = "cold-execution-pages-installed";
    if (first) {
        if (resolved) page.emplace(std::move(*resolved));
        else page.emplace(); // 在任何写保护前把恢复账交给原owner，失败绝不丢给局部析构。
    }
    bool rollback = true;
    auto error = request.kind == NativeColdExecutionKind::ImageEntry ?
        page->AddImageEntry(process, request.address, range.imageRevision, entryBytes, rollback) :
        first ? page->SetExecutable(process, false) : page->AddRange(process, request.pid, request.address, request.bytes, rollback);
    if (!error) {
        error = page->Verify(process);
        if (error && !first) rollback = false; // 新增已成功但核验失败，仍由原页账显式恢复。
    }
    if (error) {
        if (first) rollback = !page->Restore(process) && !page->OwnsProtection();
        receipt.rollbackComplete = rollback;
        return {"cold-execution-page-install-failed", error};
    }
    binding = std::move(draft); // 发布不分配；后续回执填充同样不分配。
    receipt.base = range.base;
    receipt.bytes = range.bytes;
    receipt.imageBindingRevision = range.imageRevision;
    return {};
}

NativeColdExecutionSnapshot NativeColdExecutionAdmission::Snapshot(bool includeRequests) const {
    NativeColdExecutionSnapshot result;
    result.boundaryState = state_; result.boundary = boundary_;
    if (CanRelease()) result.releaseToken = boundary_; // 不过滤失败/取消项，也不要求至少一个范围。
    result.closing = closing_; result.recoveryRequired = recoveryRequired_;
    result.requestCount = requests_.size(); result.unfinishedRequests = unfinishedRequests_;
    result.cleanupConfirmed = cleanupConfirmed_;
    result.initialEntryConsumedEvent = initialEntryConsumedEvent_;
    result.initialEntryProtectionRestored = initialEntryProtectionRestored_;
    result.firstError = firstError_; result.firstFailureStage = firstFailureStage_;
    result.continueDisposition = disposition_;
    if (includeRequests) {
        result.requests.reserve(requests_.size());
        for (const auto& [id, receipt] : requests_) { (void)id; result.requests.push_back(receipt); }
    }
    return result;
}

bool NativeColdExecutionAdmission::SameBoundary(const NativeColdExecutionBoundaryToken& token) const noexcept {
    return boundary_ && token.owner == boundary_->owner && token.originalEvent == boundary_->originalEvent && token.pid == boundary_->pid &&
        token.processCreationTime == boundary_->processCreationTime && token.eventThread.identity == boundary_->eventThread.identity &&
        token.eventThread.tid == boundary_->eventThread.tid && token.eventThread.creationTime == boundary_->eventThread.creationTime &&
        token.requestSetRevision == boundary_->requestSetRevision && token.initialImageEntry == boundary_->initialImageEntry &&
        token.initialImageBase == boundary_->initialImageBase && token.initialThreadStartAddress == boundary_->initialThreadStartAddress;
}

bool NativeColdExecutionAdmission::CanRelease() const noexcept {
    return !closing_ && !recoveryRequired_ && state_ == NativeColdBoundaryState::Retained && boundary_ &&
        unfinishedRequests_ == 0; // 常规Snapshot不扫描目录；空请求集可解除，失败请求从不删除/减作成功。
}

NativeColdExecutionDecision NativeColdExecutionAdmission::BeginRelease(const NativeColdExecutionBoundaryToken& token) noexcept {
    if (closing_ || recoveryRequired_ || state_ != NativeColdBoundaryState::Retained)
        return Reject("cold-execution-boundary-release-unavailable", ERROR_INVALID_STATE);
    if (!SameBoundary(token)) return Reject("cold-execution-boundary-token-stale", ERROR_INVALID_DATA, LedgerResult::StaleRevision);
    if (!CanRelease()) return Reject("cold-execution-boundary-has-unfinished-requests", ERROR_NOT_READY);
    state_ = NativeColdBoundaryState::ReleasePending;
    return {};
}

NativeColdExecutionDecision NativeColdExecutionAdmission::CompleteCleanup(const NativeColdExecutionBoundaryToken& token,
    std::uint32_t error) noexcept {
    if (!closing_ || state_ != NativeColdBoundaryState::Retained)
        return Reject("cold-execution-cleanup-boundary-unavailable", ERROR_INVALID_STATE);
    if (!SameBoundary(token)) return Reject("cold-execution-cleanup-token-stale", ERROR_INVALID_DATA, LedgerResult::StaleRevision);
    if (std::any_of(requests_.begin(), requests_.end(), [](const auto& item) {
        return item.second.state == NativeColdExecutionState::Prepared;
    })) return Reject("cold-execution-cleanup-install-unsettled", ERROR_BUSY);
    if (error) {
        cleanupConfirmed_ = false;
        recoveryRequired_ = true;
        Failure("cold-execution-cleanup-failed", error);
        return Reject("cold-execution-cleanup-failed", error);
    }
    cleanupConfirmed_ = true; // 只记录原owner的实际恢复结果，不改历史安装/回滚回执。
    recoveryRequired_ = false;
    return {};
}

NativeColdExecutionDecision NativeColdExecutionAdmission::BeginCleanupRelease(const NativeColdExecutionBoundaryToken& token) noexcept {
    if (!closing_ || !cleanupConfirmed_ || recoveryRequired_ || state_ != NativeColdBoundaryState::Retained)
        return Reject("cold-execution-cleanup-boundary-unavailable", ERROR_INVALID_STATE);
    if (!SameBoundary(token)) return Reject("cold-execution-cleanup-token-stale", ERROR_INVALID_DATA, LedgerResult::StaleRevision);
    if (std::any_of(requests_.begin(), requests_.end(), [](const auto& item) {
        return item.second.state == NativeColdExecutionState::Prepared;
    })) return Reject("cold-execution-cleanup-install-unsettled", ERROR_BUSY);
    // 只有原owner显式恢复并核验后允许清退；原首错和失败回执仍保留。
    state_ = NativeColdBoundaryState::ReleasePending;
    return {};
}

void NativeColdExecutionAdmission::CompleteRelease(bool continued, std::uint32_t disposition, std::uint32_t error) noexcept {
    if (state_ != NativeColdBoundaryState::ReleasePending) return;
    if (continued) { state_ = NativeColdBoundaryState::Released; disposition_ = disposition; }
    else {
        state_ = NativeColdBoundaryState::Indeterminate;
        recoveryRequired_ = true;
        Failure("cold-execution-boundary-continue-failed", error ? error : ERROR_GEN_FAILURE);
    }
}

void NativeColdExecutionAdmission::CancelPending(std::uint32_t error) noexcept {
    closing_ = true;
    for (auto& [id, receipt] : requests_) {
        (void)id;
        if (receipt.state == NativeColdExecutionState::Prepared) {
            receipt.cancelRequested = true; // 继续持有原安装事务，不得凭取消伪造rollbackComplete。
            continue;
        }
        if (receipt.state != NativeColdExecutionState::PendingBoundary) continue;
        receipt.cancelRequested = true;
        receipt.state = NativeColdExecutionState::Cancelled;
        receipt.stage = "cold-execution-request-cancelled";
        receipt.win32Error = error ? error : ERROR_OPERATION_ABORTED;
    }
}

void NativeColdExecutionAdmission::RetireOnProcessExit() noexcept {
    CancelPending(ERROR_PROCESS_ABORTED);
    state_ = NativeColdBoundaryState::RetiredOnExit;
}

} // namespace ks::cli::behavior_analysis::control::native_owner_detail
