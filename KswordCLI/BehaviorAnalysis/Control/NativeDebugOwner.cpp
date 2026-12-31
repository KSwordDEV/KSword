#include "NativeDebugOwner.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include "NativeBreakpointImage.h"
#include "NativeBreakpointImageIdentity.h"
#include "NativePrivateExecutionSite.h"
#include "NativeExplicitMemorySite.h"
#include "NativePrivateExecutionPage.h"
#include "NativeImageWriteContinuity.h"
#include "NativeDebugAdmission.h"
#include "NativeDebugHelperThreads.h"
#include "NativeWriteExecutionTransition.h"
#include "NativeStepRuntime.h"
#include "NativeStopStack.h"
#include "NativeExecutionEvidence.h"
#include "NativeExceptionQueue.h"
#include "NativeExceptionStack.h"
#include "NativeDeferredExecution.h"
#include "NativeColdExecutionAdmission.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <future>
#include <limits>
#include <list>
#include <mutex>
#include <new>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <utility>

#pragma comment(lib, "onecore.lib")

namespace ks::cli::behavior_analysis::control {
namespace {

constexpr DWORD kWaitMs = 10;
constexpr DWORD kAttachDeadlineMs = 5000;
constexpr DWORD kPageAdvanceDeadlineMs = 5000;
constexpr std::size_t kStackFactReadBudget = 64 * 1024; // per explicit Into; exhaustion is an evidence gap
constexpr std::string_view kClosePrefix = "native-owner-close/";
constexpr DWORD64 kDr0Control = 0x000f0003;
constexpr DWORD64 kDr0Local = 1; // 槽位 0 的当前线程启用位及对应的命中标志。
constexpr DWORD64 kDr6Reasons = 0xe00f;
constexpr DWORD kResumeFlag = 0x10000;

using Handle = native_owner_detail::NativeDebugHandle;
using NativeError = native_owner_detail::NativeDebugError;

class OwnerIntervalScope final {
public:
    OwnerIntervalScope(NativeOwnerTiming& timing, NativeOwnerTimingStage stage) noexcept
        : value_(timing[static_cast<std::size_t>(stage)]), started_(std::chrono::steady_clock::now()) {}
    ~OwnerIntervalScope() noexcept {
        const auto error = GetLastError();
        const auto elapsed = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - started_).count());
        ++value_.calls; value_.totalNs += elapsed; value_.maxNs = (std::max)(value_.maxNs, elapsed);
        SetLastError(error);
    }
private:
    NativeOwnerIntervalTiming& value_;
    std::chrono::steady_clock::time_point started_;
};

// Only the thread already verified for this DEBUG_EVENT is queried. Stack bounds are
// observations of its current NT_TIB (including a current fiber), never control authority.
void CaptureExceptionStackBounds(HANDLE process, HANDLE thread, NativePendingEvent& observed, std::uint64_t* sourceTeb = nullptr)
{
    observed.exceptionStackBoundsAttempted = true;
#if defined(_M_X64)
    struct ThreadBasicInformation {
        LONG exitStatus;
        void* teb;
        struct { HANDLE process, thread; } client;
        ULONG_PTR affinity;
        LONG priority, basePriority;
    } basic{};
    using QueryThread = LONG(NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
    const auto query = reinterpret_cast<QueryThread>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
        "NtQueryInformationThread"));
    if (!query) { observed.exceptionStackBoundsError = ERROR_PROC_NOT_FOUND; return; }
    if (query(thread, 0, &basic, sizeof(basic), nullptr) < 0 || !basic.teb ||
        reinterpret_cast<ULONG_PTR>(basic.client.process) != observed.pid ||
        reinterpret_cast<ULONG_PTR>(basic.client.thread) != observed.tid) {
        observed.exceptionStackBoundsError = ERROR_INVALID_DATA;
        return;
    }
    NT_TIB tib{};
    if (sourceTeb) *sourceTeb = reinterpret_cast<std::uint64_t>(basic.teb);
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, basic.teb, &tib, sizeof(tib), &read) || read != sizeof(tib)) {
        observed.exceptionStackBoundsError = GetLastError();
        if (!observed.exceptionStackBoundsError) observed.exceptionStackBoundsError = ERROR_PARTIAL_COPY;
        return;
    }
    const auto base = reinterpret_cast<std::uint64_t>(tib.StackBase);
    const auto limit = reinterpret_cast<std::uint64_t>(tib.StackLimit);
    if (!limit || limit >= base || base > 0x0000800000000000ULL) {
        observed.exceptionStackBoundsError = ERROR_INVALID_DATA;
        return;
    }
    observed.exceptionStackBase = base;
    observed.exceptionStackLimit = limit;
    MEMORY_BASIC_INFORMATION region{};
    if (VirtualQueryEx(process, tib.StackLimit, &region, sizeof(region)) != sizeof(region)) {
        observed.exceptionStackBoundsError = GetLastError();
        if (!observed.exceptionStackBoundsError) observed.exceptionStackBoundsError = ERROR_INVALID_DATA;
        return;
    }
    const auto allocation = reinterpret_cast<std::uint64_t>(region.AllocationBase);
    if (!allocation || allocation > limit || region.State == MEM_FREE) {
        observed.exceptionStackBoundsError = ERROR_INVALID_DATA;
        return;
    }
    observed.exceptionStackAllocationBase = allocation;
#else
    (void)process; (void)thread; (void)sourceTeb;
    observed.exceptionStackBoundsError = ERROR_NOT_SUPPORTED;
#endif
}
using native_owner_detail::CheckAdmission;
using native_owner_detail::CheckOwnedChild;
using native_owner_detail::CheckProcessIdentity;
using native_owner_detail::NewId;
using native_owner_detail::BreakpointId;
using native_owner_detail::MembershipHash;
using native_owner_detail::CaptureThreads;
using native_owner_detail::DebugControl;
using native_owner_detail::InstructionPointer;
using native_owner_detail::FileTime;
using native_owner_detail::ReadQpc;
using native_owner_detail::AbsoluteModulePath;
using FrozenThread = native_owner_detail::NativeDebugFrozenThread;
using ThreadIds = native_owner_detail::NativeDebugThreadIds;

NativeEntryMappingQuery QueryImageEntryMapping(HANDLE process, std::uint64_t address) noexcept
{
    NativeEntryMappingQuery result;
    LARGE_INTEGER begin{}, end{};
    if (QueryPerformanceCounter(&begin) && begin.QuadPart > 0)
        result.beginQpc = static_cast<std::uint64_t>(begin.QuadPart);
    MEMORY_BASIC_INFORMATION region{};
    const auto returned = VirtualQueryEx(process, reinterpret_cast<const void*>(address), &region, sizeof(region));
    const auto error = returned == sizeof(region) ? ERROR_SUCCESS : GetLastError();
    if (QueryPerformanceCounter(&end) && end.QuadPart > 0)
        result.endQpc = static_cast<std::uint64_t>(end.QuadPart);
    result.succeeded = returned == sizeof(region);
    if (result.succeeded) {
        result.regionBase = reinterpret_cast<std::uint64_t>(region.BaseAddress);
        result.regionBytes = region.RegionSize;
        result.allocationBase = reinterpret_cast<std::uint64_t>(region.AllocationBase);
        result.allocationProtection = region.AllocationProtect;
        result.state = region.State;
        result.type = region.Type;
        result.protection = region.Protect;
    } else result.error = error ? error : ERROR_GEN_FAILURE;
    return result;
}

// Same RPM/BOOL/count. Mapping queries only observe this original held-event read.
BOOL ReadImageEntry(HANDLE process, std::uint64_t address, std::uint8_t* buffer, SIZE_T requested,
    SIZE_T& transferred, NativeImageEntryRead* observation)
{
    LARGE_INTEGER frequency{}, begin{}, end{};
    const bool hasFrequency = observation && QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0;
    NativeEntryMappingQuery mappingBefore;
    if (observation) mappingBefore = QueryImageEntryMapping(process, address);
    const bool hasBegin = observation && QueryPerformanceCounter(&begin) && begin.QuadPart > 0;
    const auto succeeded = ReadProcessMemory(process, reinterpret_cast<const void*>(address), buffer, requested, &transferred);
    const auto error = succeeded ? ERROR_SUCCESS : GetLastError(); // 必须先于结束时钟和分配保存。
    const bool hasEnd = observation && QueryPerformanceCounter(&end) && end.QuadPart > 0;
    if (observation) {
        observation->mappingQueries = std::array<NativeEntryMappingQuery, 2>{mappingBefore, QueryImageEntryMapping(process, address)};
        observation->address = address;
        observation->requestedBytes = requested;
        observation->transferredBytes = transferred;
        observation->attempted = true;
        observation->succeeded = succeeded != FALSE;
        observation->nativeError = error;
        if (hasFrequency) observation->qpcFrequency = static_cast<std::uint64_t>(frequency.QuadPart);
        if (hasBegin) observation->beginQpc = static_cast<std::uint64_t>(begin.QuadPart);
        if (hasEnd) observation->endQpc = static_cast<std::uint64_t>(end.QuadPart);
        observation->clock = hasBegin && hasEnd && end.QuadPart < begin.QuadPart ? NativeImageEntryReadClock::Unordered :
            hasFrequency && hasBegin && hasEnd ? NativeImageEntryReadClock::Observed : NativeImageEntryReadClock::Unavailable;
        try {
            observation->bytes.assign(buffer, buffer + (std::min)(transferred, requested));
        } catch (const std::bad_alloc&) {
            observation->bytes.clear(); // 保留已尝试标志，不能因分配失败再读一次。
        }
    }
    if (!succeeded) SetLastError(error); // Query clocks/mapping never replace the RPM failure seen by its caller.
    return succeeded;
}

NativeError WinError(const char* stage) noexcept {
    const DWORD error = GetLastError();
    return {stage, error ? error : ERROR_GEN_FAILURE};
}

// This independent evidence lane lives in the original owner. It neither copies
// fact bodies nor retires unacknowledged items with the rolling step history.
class NativeStackInstructionQueue final {
public:
    void Publish(const NativeStackInstructionRecord& origin, const NativeEventKey& event,
        std::shared_ptr<const NativeStackFactResult> facts) noexcept {
        Increment(coverage_.observedRecords);
        if (sequence_ == (std::numeric_limits<std::uint64_t>::max)()) {
            coverage_.counterOverflow = true;
            Missing(event.serial, ERROR_ARITHMETIC_OVERFLOW);
            return;
        }
        try {
            auto record = std::make_shared<NativeStackInstructionRecord>(origin);
            record->key.event = event;
            record->key.sequence = sequence_ + 1;
            record->facts = std::move(facts);
            records_.push_back(std::move(record));
            ++sequence_;
            Increment(coverage_.queuedRecords);
        } catch (const std::bad_alloc&) { Missing(event.serial, ERROR_NOT_ENOUGH_MEMORY); }
        catch (const std::length_error&) { Missing(event.serial, ERROR_ARITHMETIC_OVERFLOW); }
    }
    NativeStackInstructionBatch Read(const OwnerIdentity& owner, bool retired) const {
        return {owner, {records_.begin(), records_.end()}, coverage_, retired};
    }
    NativeStackInstructionCoverageSnapshot ReadCoverage(const OwnerIdentity& owner, bool retired) const {
        return {owner, coverage_, Pending(), retired, lastAck_};
    }
    const NativeStackInstructionCoverage& Coverage() const noexcept { return coverage_; }
    std::uint64_t Pending() const noexcept { return static_cast<std::uint64_t>(records_.size()); }
    bool Acknowledge(const NativeStackInstructionRecordKey& key) {
        if (lastAck_ && *lastAck_ == key) return true;
        if (records_.empty() || records_.front()->key != key) return false;
        auto acknowledged = key; // allocate before removing the original item
        lastAck_ = std::move(acknowledged);
        records_.pop_front();
        Increment(coverage_.acknowledgedRecords);
        return true;
    }
private:
    void Increment(std::uint64_t& count) noexcept {
        if (count == (std::numeric_limits<std::uint64_t>::max)()) coverage_.counterOverflow = true;
        else ++count;
    }
    void Missing(std::uint64_t event, std::uint32_t error) noexcept {
        Increment(coverage_.missingRecords);
        if (!coverage_.firstError) { coverage_.firstMissingEvent = event; coverage_.firstError = error; }
    }
    std::list<std::shared_ptr<const NativeStackInstructionRecord>> records_;
    std::optional<NativeStackInstructionRecordKey> lastAck_;
    NativeStackInstructionCoverage coverage_;
    std::uint64_t sequence_ = 0;
};

} // namespace

class NativeDebugOwner::Impl final {
public:
    explicit Impl(OwnerIdentity owner, HANDLE publicationEvent)
        : owner_(std::move(owner)), publicationEvent_(publicationEvent), ledger_(owner_), thread_([this] { Run(); }) {}
    ~Impl() {
        exceptionUnwindCancel_.store(true, std::memory_order_relaxed); // 先中断只读回溯，再沿原队列清退。
        (void)Invoke([this] { return Close(); });
        thread_.join();
    }

    template<class Function>
    std::invoke_result_t<Function> Invoke(Function operation, bool publish = true) {
        using Result = std::invoke_result_t<Function>; // 同一命令队列也服务非控制性的异常读取及ACK。
        const std::lock_guard callLock(caller_);
        std::unique_lock lock(queueMutex_);
        if (threadFinished_) {
            // Closure seals admission. Historical queries and their replays no longer need the debug thread.
            lock.unlock();
            if constexpr (std::is_void_v<Result>) {
                operation(); if (publish) snapshotDirty_ = true; PublishControlIfDirty(true); return;
            } else {
                auto value = operation(); if (publish) snapshotDirty_ = true; PublishControlIfDirty(true); return value;
            }
        }
        auto job = std::make_shared<std::packaged_task<Result()>>([this, operation = std::move(operation), publish]() mutable -> Result {
            try {
                if constexpr (std::is_void_v<Result>) {
                    operation(); if (publish) snapshotDirty_ = true; PublishControlIfDirty(); return;
                } else {
                    auto value = operation(); if (publish) snapshotDirty_ = true; PublishControlIfDirty(); return value;
                }
            }
            catch (const std::bad_alloc&) { MarkSelectedStackLoss(); CloseMappingAdmission(); snapshotDirty_ = true; PublishControlIfDirty(); throw; }
            catch (const std::length_error&) { MarkSelectedStackLoss(); CloseMappingAdmission(); snapshotDirty_ = true; PublishControlIfDirty(); throw; }
        }); // 命令中的真实资源失败先关闭本owner资格；保留原异常及所有恢复责任。
        auto result = job->get_future();
        queued_ = [job] { (*job)(); };
        if (commandReady_) SetEvent(commandReady_.Get()); // 与队列同锁发布，空闲对象等待也能立即接收原命令。
        lock.unlock();
        wake_.notify_one();
        return result.get();
    }

    NativeControlResult Pause(const NativePauseRequest& request);
    NativeControlPublication ReadPublishedControl() const noexcept {
        return {publishedControl_.load(std::memory_order_acquire),
            publicationError_.load(std::memory_order_acquire)};
    }
    NativeControlResult PauseArmed(const OwnerIdentity& owner, const NativePauseRequest& request,
        const NativeImageProtectionRequest* protection);
    NativeControlResult QueryArmedPause(std::string_view requestId) const;
    NativeControlResult ArmBreakpoint(const NativeBreakpointRequest& request);
    NativeControlResult SetThreadTracking(const OwnerIdentity& owner, DWORD tid, std::uint64_t creation, bool tracking);
    DWORD RegisterAgentLoaderThread(const OwnerIdentity& owner, HANDLE process, HANDLE thread);
    NativeControlResult BindObservationImageSite(const OwnerIdentity& owner, const NativeObservationImageSiteRequest& request);
    NativeControlResult RetireObservationImageSite(const OwnerIdentity& owner, std::string_view requestId);
    NativeError RestoreObservationImageSite();
    NativeControlResult FollowPrivateExecution(const NativeExecutionFollowRequest& request); // 同owner串行转换，不释放事件。
    NativeControlResult FollowImageExecution(const NativeImageExecutionRequest& request); // 同Held映像事务，不新增owner。
    NativeControlResult AddPrivateExecutionRange(const NativeExecutionRangeRequest& request);
    bool AcknowledgeDebugThreadEntry(const OwnerIdentity& owner, const NativeControlResult& displayed);
    NativeMappingCheckResult CheckMapping(const OwnerIdentity& owner, const NativeControlResult& displayed,
        NativeMappingSpan range, std::uint64_t generation) const;
    NativeMappingLifecycleReceipt ObserveMappingLifecycle(const OwnerIdentity& owner, DWORD sourcePid,
        std::uint64_t sourceCreation, std::uint64_t sourceSessionIdentity,
        const ks::winapi_monitor::ApiMonitorEventPacket& packet);
    NativeControlResult RearmPrivateExecutionPages(const OwnerIdentity& owner, const NativeControlResult& displayedStop,
        const NativeImageProtectionRequest* protection);
    NativeControlResult DeferExecution(const OwnerIdentity& owner, const NativeControlResult& displayedStop);
    NativeControlResult ResumeDeferredExecution(const NativeDeferredExecutionKey& key);
    NativeControlResult SubmitColdExecution(const NativeColdExecutionRequest& request);
    NativeControlResult QueryColdExecution(const OwnerIdentity& owner, std::string_view requestId) const;
    NativeControlResult ReleaseColdExecutionBoundary(const NativeColdExecutionBoundaryToken& token);
    NativeControlResult Query(std::string_view groupId, std::string_view releaseRequestId = {}) const;
    bool RetainReleaseReadback(const OwnerIdentity& owner, std::string_view groupId, const NativeEventKey& event) {
        return owner == owner_ && ledger_.RetainReleaseReadback(groupId, event);
    }
    bool AcknowledgeReleaseReadback(const OwnerIdentity& owner, std::string_view groupId);
    NativeExceptionBatch ReadExceptionRecords() const { return exceptions_.Read(owner_); } // 读取不触发条件或Continue。
    NativeExceptionCoverageSnapshot ReadExceptionCoverage() const { return exceptions_.ReadCoverage(owner_); }
    std::shared_ptr<const NativeImageLoadEvidence> ReadImageLoadSource() const {
        OwnerIntervalScope timing(ownerTiming_, NativeOwnerTimingStage::ImageLoadSnapshot);
        if (!imageLoads_) return nullptr;
        auto source = std::make_shared<NativeImageLoadEvidence>(*imageLoads_);
        if (breakpoint_ && breakpoint_->executionPage && breakpoint_->executionPage->WatchesImageWrites())
            source->SetImageWriteRestoration(breakpoint_->executionPage->ImageWriteRestoration());
        // 原页账保留到owner销毁；退休session必须先成功读取此快照才可释放。
        return source;
    }
    bool AcknowledgeExceptionRecord(const OwnerIdentity& owner, const NativeExceptionRecordKey& key);
    NativeStackInstructionBatch ReadStackInstructionRecords() const { return stackInstructions_.Read(owner_, IsClean()); }
    NativeSelectedStackBatch ReadSelectedStackRecords() const {
        NativeSelectedStackBatch batch;
        batch.records.assign(selectedStackRecords_.begin(), selectedStackRecords_.end());
        if (selectedStackLossPending_) batch.records.push_back(selectedStackEmergency_);
        batch.incomplete = selectedStackIncomplete_; batch.clean = IsClean(); batch.acknowledged = selectedStackAck_;
        batch.active = selectedStackCurrent_ && selectedStackCurrent_->qualified && !selectedStackRetired_;
        return batch;
    }
    NativeSelectedStackEvidenceBatch ReadSelectedStackEvidence() const {
        return {{selectedEvidencePending_.begin(), selectedEvidencePending_.end()}, selectedEvidenceIncomplete_};
    }
    bool AcknowledgeSelectedStackEvidence(const OwnerIdentity& owner, std::uint64_t sequence) {
        if (owner != owner_ || !sequence) return false;
        if (sequence == selectedEvidenceAck_) return true;
        if (selectedEvidencePending_.empty() || selectedEvidencePending_.front()->sequence != sequence) return false;
        selectedEvidencePending_.pop_front(); selectedEvidenceAck_ = sequence; return true;
    }
    NativeSelectedStackAckResult AcknowledgeSelectedStackRecord(const NativeSelectedStackRecord& record,
        const NativeSelectedStackAckLocation& location);
    bool AcknowledgeSelectedStackRecord(const OwnerIdentity& owner, std::string_view lease, std::uint64_t sequence) {
        if (owner != owner_ || lease != selectedStackLease_ || !sequence) return false;
        if (sequence == selectedStackAck_) return true;
        if (selectedStackRecords_.empty()) {
            if (!selectedStackLossPending_ || selectedStackEmergency_->sequence != sequence) return false;
            selectedStackAckRecord_ = selectedStackEmergency_;
            selectedStackLossPending_ = false; selectedStackAck_ = sequence; return true;
        }
        if (selectedStackRecords_.front()->sequence != sequence) return false;
        selectedStackAckRecord_ = selectedStackRecords_.front();
        selectedStackRecords_.pop_front(); selectedStackAck_ = sequence; return true;
    }
    NativeControlResult EndSelectedStackLease(const OwnerIdentity& owner, std::string_view lease) {
        if (owner != owner_ || lease.empty() || lease != selectedStackLease_)
            return Reject({"selected-stack-lease-identity-mismatch", ERROR_INVALID_PARAMETER}, LedgerResult::IdentityMismatch);
        if (breakpoint_ && !breakpoint_->retire) RetireBreakpoint({"selected-stack-explicit-end", ERROR_CANCELLED});
        return Close();
    }
    NativeStackInstructionCoverageSnapshot ReadStackInstructionCoverage() const { return stackInstructions_.ReadCoverage(owner_, IsClean()); }
    bool AcknowledgeStackInstructionRecord(const OwnerIdentity& owner, const NativeStackInstructionRecordKey& key) {
        return owner == owner_ && stackInstructions_.Acknowledge(key);
    }
    NativeControlResult Release(const ReleaseRequest& request, bool recover, bool internal = false);
    NativeControlResult Close();
    // 外部Close尚在原队列等待时即可通知采样器；不触碰原控制账或目标寄存器。
    void CancelExceptionUnwind() noexcept { exceptionUnwindCancel_.store(true, std::memory_order_relaxed); }
    NativeControlResult Step(const NativeStepRequest& request);
    NativeControlResult QueryStep(std::string_view requestId) const;
    NativeControlResult CancelStep(std::string_view requestId);

private:
    struct PauseRecord {
        NativePauseRequest request;
        std::string groupId;
        std::string stopId;
        std::string processInstanceId;
        NativeControlStatus status = NativeControlStatus::Accepted;
        NativeError outcome{"attach-accepted", ERROR_SUCCESS};
        std::optional<std::string> lastReleaseRequestId = std::nullopt;
        std::vector<NativeFrozenThread> frozenThreads{};
        NativeStopTiming timing{};
        std::optional<NativeBreakpointHit> hit{};
        std::uint64_t hitEventSerial = 0;
        std::optional<NativeRetirementReceipt> retirement{};
        std::optional<NativeRecoveryFailure> firstRecoveryFailure{};
        std::optional<NativeObservationAttachReceipt> observationAttach;
        bool stepStop = false;
        std::shared_ptr<const NativeImageContentExecution> imageContentExecution;
        std::optional<NativePageAdvanceState> contentExecutionAdvance; // 与原完成停点冻结，不从后来runtime补回执。
        bool manualPause = false;
        bool breakpointException = false;
        std::optional<NativeArmedPauseReceipt> manualPauseReceipt; // 与本停止组冻结，后续拒绝票据不覆盖此授权来源。
        DWORD continuation = DBG_CONTINUE;
        std::optional<NativeStopRegisters> registers; // 只在真实事件形成时冻结，不随Query重采。
        std::optional<NativeThreadEnrollment> threadEnrollment; // 原事件线程在owner槽账中的登记来源。
        std::optional<NativeDebugThreadEntry> debugThreadEntry;
        bool debugThreadEntryArchived = false; // 只由原worker的本次归档成功ACK开启；Close恢复不依赖归档成功。
        std::shared_ptr<const NativeStopStack> stack; // 本事件仅采一次，所有条件共用有界快照。
        std::shared_ptr<const NativeImageEntryRead> imageEntryRead;
        std::shared_ptr<const NativeExecutionEntryRead> executionEntryRead;
        std::uint32_t executionEntryReadError = 0;
        std::shared_ptr<const NativeStackFactResult> stackInstructionFacts;
        std::optional<NativeImageWriteObservation> imageWrite; // 与此事件冻结，后续写事务不能改写旧停点。
        std::shared_ptr<const NativeImageLoadEvidence> imageLoads; // 历史停点保留原来源快照，不借后续LOAD。
        std::optional<std::uint64_t> unobservedImageWrite; // 范围外写AV只授权原事务继续，不投影为写观察。
        std::optional<NativeBreakpointBinding> stoppedBinding; // 被下一停点替代后，保留原停止组的实际绑定。
        std::optional<NativeExecutionFollowReceipt> executionFollow;
        std::optional<NativeImageExecutionReceipt> imageExecutionFollow;
        std::optional<NativeExecutionRangeReceipt> executionRange; // 操作回执归本组，不借后来停止组的最近操作。
        std::optional<NativeDeferredExecutionRejection> deferredExecutionRejection; // 绑定原拒绝事件，后续Query不重算门状态。
        bool independentSlotRestored = false; // 原独立入口在此已持有事件内实际归还DR0。
        bool hitMappingRevoked = false; // 原命中映射资格独立于Held内后来安装的不同入口。
    };

    struct IndependentImageEntry {
        NativeBreakpointBinding binding;
        NativeImageSite site;
        native_owner_detail::NativeDebugSlots slots; // 只保存该入口实际取得的原DR0/本端挂起债。
        bool mappingRevoked = false;
        NativeEventKey hitEvent;
        std::optional<NativeRegisterWriteDiagnostic> inFlightTrap; // 原覆盖事件内同次读取的纯B0；不授新命中或执行资格。
    };

    struct ObservationImageEntry {
        NativeObservationImageSiteRequest request;
        NativeBreakpointBinding binding;
        Handle file;
        BY_HANDLE_FILE_INFORMATION fileIdentity{};
        bool retired = false; // 只在原槽已实际归还，或从未取得槽的请求被明确取消后设置。
        bool retiring = false; // 原来源明确撤权已接纳；真实在途B0只恢复，不再授新EnterAttempt。
    };

    struct ActiveBreakpoint {
        NativeBreakpointRequest request;
        NativeBreakpointBinding binding;
        NativeAttachDiagnostic initialAttach; // 只记录本owner初次附加的原事件，成功后不继续增长。
        bool initialAttachComplete = false;
        std::optional<NativeDebugRelationshipBoundary> debugRelationshipPending; // 精确完成事件仍持有，尚无Continue成功资格。
        std::optional<NativeDebugRelationshipBoundary> debugRelationship; // 本owner实际完成初始事件前缀后的稳定回执。
        std::optional<NativeObservationAttachReceipt> observationAttachPending;
        NativeImageSite systemBreak;
        NativeImageSite systemBreakThread;
        NativeImageSite wow64SystemBreak; // WOW64系统映像的独立握手地址，不替代原生助手。
        NativeImageSite wow64SystemBreakThread; // 同一PE32 ntdll中的助手入口。
        NativeBreakpointImageIdentity imageIdentity; // 有固定散列约束时持有实际装载文件，不按路径替代身份。
        Handle waitingModuleFile; // 等待时持有原文件身份，路径替换不重绑，文件索引不因关闭而复用。
        BY_HANDLE_FILE_INFORMATION waitingModuleIdentity{}; // 冻结卷号和文件索引，用原LOAD_DLL文件识别。
        std::optional<NativePrivateExecutionSite> privateExecution;
        std::optional<NativeImageSite> imageExecution; // 普通映像执行的原VA属性，不借后续导出解析静默重绑。
        std::optional<NativeExplicitMemorySite> explicitSite; // 冻结原明确地址和映射属性，转换后仍复用此记录。
        std::optional<NativePrivateExecutionPage> executionPage; // 原页责任；映像写follow可同时保留选定线程DR0。
        std::map<std::pair<std::uint64_t, std::uint64_t>, NativeImageCodeSelection> processImageCode;
        bool pageAdvancing = false; // 本端临时恢复X，尚须在TF/中断/退出事件中重设NX。
        bool internalPageAdvance = false; // Continue内部TF不发布用户step或执行完成证据。
        bool unobservedPageAdvance = false; // 范围外线程只借原页事务放行，不发布写入或执行命中。
        std::optional<std::uint64_t> advancingImageWrite; // 只有已开放的本次写窗口可被TF确认为完成。
        ULONGLONG pageAdvanceDeadline = 0;
        bool pageTimeoutRequested = false; // 每次开放窗口只请求一次超时中断；失败保留原责任。
        std::optional<NativePrivateExecutionSite> writeExecutionCandidate; // 初次私有RWX写绑定时冻结的同址候选。
        native_owner_detail::NativeDebugSlots slots;
        std::map<std::string, IndependentImageEntry, std::less<>> imageEntries;
        std::map<std::string, ObservationImageEntry, std::less<>> observationImageEntries;
        std::map<std::pair<DWORD, std::uint64_t>, bool> threadTracking; // 强线程排除，后续CREATE_THREAD/覆盖不可重新武装。
        DWORD64 debugControl = kDr0Local; // 已核验的控制位，同时用于安装、识别本端事件和恢复。
        std::array<std::uint8_t, 8> dataBaseline{}; // 最后一次停住时确认的关注范围内容。
        DWORD interruptTid = 0;
        Handle interruptThread; // 原CREATE_THREAD中核验并复制的实际中断助手，防止TID复用。
        native_owner_detail::NativeDebugHelperThreads helperThreads; // INT3消费后仍保留助手身份，退出才移除。
        native_owner_detail::NativeDebugHelperThreads agentLoaderThreads; // 既有装载器原返回对象；真实EXIT退休。
        std::vector<FrozenThread> interruptBaseline; // 本次附加/中断前已存在的强线程，不能被认作新请求的助手。
        Handle initialLoaderThread; // 原创建事件的主线程对象，与可先退出的附加助手分别结清。
        bool awaitingLoaderBreak = false;
        bool initialEntryBootstrap = false; // 自建挂起启动在原入口INT3前只登记强对象，不把DR0带入loader新线程。
        std::optional<std::uint8_t> initialEntryByte; // 仅自有挂起启动的一次性INT3；原字节恢复后才发布入口Held。
        bool initialEntryPatched = false;
        bool initialEntryProtectionOwned = false;
        DWORD initialEntryProtection = 0;
        bool initialEntryFlushPending = false;
        bool initialEntryRewindPending = false;
        bool processVerified = false;
        bool installed = false;
        bool awaitingAttachBreak = false;
        bool interruptRequested = false;
        std::optional<NativeObservationImageSiteRequest> observationImageSite;
        bool automaticObservationOrigin = false;
        std::optional<NativeBreakpointBinding> observationImagePageBinding;
        Handle observationImagePageFile;
        BY_HANDLE_FILE_INFORMATION observationImagePageFileIdentity{};
        std::map<std::string, std::pair<std::uint64_t, std::uint64_t>> observationImageProtectionPending;
        std::optional<std::pair<NativeBreakpointRequest, NativeBreakpointBinding>> observationImageBackup;
        bool observationImageRetiring = false;
        std::string restoredObservationImageSite;
        bool retire = false;
        NativeError retirement;
        std::optional<DWORD> cleanupDisposition;
        bool retryEventContext = false;
    };

    void Run();
    void PublishControlIfDirty(bool workerExited = false) noexcept;
    void Pump();
    void WaitForEventOrCommand();
    void Receive(const DEBUG_EVENT& event);
    BOOL ContinueEvent(DWORD disposition);
    void ReceiveBreakpoint(const DEBUG_EVENT& event);
    NativeError ResolveBreakpointImages(std::uintptr_t eventImageBase = 0);
    NativeError InstallBreakpoint(std::uintptr_t eventImageBase = 0);
    NativeError InstallObservationImagePage(std::uintptr_t eventImageBase = 0);
    NativeError InstallIndependentObservationImageEntries(std::uintptr_t eventImageBase);
    NativeError InstallIndependentImageEntry(NativeBreakpointBinding& binding, NativeImageSite site,
        DWORD tid, std::uint64_t creation, bool threadEntry, std::uint64_t loadEvent = 0,
        HANDLE originalThread = nullptr);
    NativeError RestoreIndependentImageEntries(std::string_view requestId = {}, DWORD tid = 0, std::uint64_t creation = 0);
    NativeError VerifyIndependentImageEntry(const IndependentImageEntry& entry, NativeImageEntryRead* read = nullptr);
    bool ReceiveIndependentImageEntry(const DEBUG_EVENT& event);
    NativeError VerifyBoundSite(NativeImageEntryRead* entryRead = nullptr); // 可选借出本次实际RPM，不缓存到binding。
    DWORD VerifyExecutionPages(std::optional<NativePageMappingFailure>* failure = nullptr); // 原debug冻结内只清退已确认MEM_FREE的稳定NX页。
    NativeError EndImageContentExecution(const char* reason, bool exited = false);
    NativeError PrepareMappingLedger();
    NativeError AdmitMapping(NativeMappingSpan range, std::string_view requestId,
        std::optional<std::uint64_t> requestRevision = {}, bool exactImageWriteEntry = false,
        NativeBreakpointBinding* independent = nullptr);
    NativeError AdmitPageMappings(std::string_view requestId, std::optional<std::uint64_t> requestRevision = {});
    NativeError CollectProcessImageWriteRanges(std::optional<std::uint64_t> imageBase,
        std::vector<NativeMappingSpan>& ranges, std::vector<NativeImageWritePageSelection>& selection);
    NativeError AppendProcessImageWriteRanges(std::uint64_t imageBase);
    void CloseMappingAdmission() noexcept;
    void ObserveMappingUnload(std::uint64_t allocationBase);
    void ObserveReleasedMappings();
    void ArchiveMappingApi(DWORD actorPid, std::uint64_t actorCreation, std::uint64_t actorSession,
        const ks::winapi_monitor::ApiMonitorEventPacket& packet, const NativeMappingLifecycleReceipt& receipt) noexcept;
    void ArchiveMappingQuery(const NativeMappingLifecycleFact& fact, NativeMappingSpan queriedRegion,
        std::uint64_t returnedBytes, bool revoked, std::optional<std::uint64_t> begin, std::optional<std::uint64_t> end) noexcept;
    DWORD SyncMappingRanges() noexcept;
    bool RevokeHeldMapping(const NativeMappingLifecycleFact& fact) noexcept;
    NativeError EnrollThread(DWORD tid, HANDLE eventThread = nullptr);
    bool ThreadExcluded(DWORD tid, std::uint64_t creation) const;
    bool InternalPageControlHelper(HANDLE thread) const noexcept;
    NativeError CoverBreakpointThreads(const std::vector<FrozenThread>& frozen);
    NativeError RestoreBreakpoint();
    bool OnlyInFlightImageRestoration() const;
    NativeError RestoreSelectedStackThreads();
    std::shared_ptr<NativeSelectedStackEvidence> ReserveSelectedEvidence(std::string_view kind,
        const NativeSelectedStackRecord* anchor = nullptr);
    void RecordSelectedExitedThread(DWORD tid, const char* source) noexcept;
    NativeError ArmInitialEntry();
    NativeError ActivateInitialEntryThreads();
    NativeError RestoreInitialEntry();
    NativeError SetInitialEntryByte(std::uint8_t value);
    NativeError PreparePageResume();
    NativeError PreparePageAdvance(DWORD tid, std::uint64_t creation);
    NativeError EnsureExecutionPageArmed();
    NativeError ApplyImageProtectionRequest(const NativeImageProtectionRequest& protection);
    NativeError ApplyPendingImageProtection();
    NativeError RetainColdCreate(const DEBUG_EVENT& event);
    NativeError VerifyColdBoundary() const;
    bool IsColdCreateEntry(const DEBUG_EVENT& event, std::uint64_t threadCreation,
        std::uint64_t instructionPointer) const;
    NativeError ApplyColdRequests();
    bool ContinueColdBoundary(); // 调用前目录已BeginRelease/BeginCleanupRelease，不通过停止账。
    NativeError RequestInterrupt();
    bool IsRequestedInterrupt(const DEBUG_EVENT& event) const;
    NativeError PrepareDebugRelationshipBoundary(const DEBUG_EVENT& event, HANDLE thread, NativeDebugRelationshipCompletion completion);
    bool ReceivePageEvent(const DEBUG_EVENT& event); // 返回真表示本页已处理/持有该事件。
    NativeError CompleteImageWrite(const DEBUG_EVENT& event, std::optional<NativeImageWriteObservation>& completed);
    NativeFollowError FollowCompletedImageWrite(const NativeControlResult& current, NativeImageSite& site,
        const std::vector<std::uint8_t>& entryBytes);
    NativeError EnrollImageWriteFollowThread(DWORD tid, HANDLE eventThread);
    NativeError VerifyImageWriteFollowSite(NativeImageEntryRead* entryRead);
    bool RecordImageWriteContinuity(NativeImageWriteContinuityKind kind, const char* stage, DWORD error = 0,
        const NativeImageWriteObservation* write = nullptr, std::shared_ptr<const NativeImageEntryRead> entry = {}) noexcept;
    NativeError AdoptBreakpointHit(std::optional<NativeDataChange> dataChange = std::nullopt, bool stepStop = false,
        DWORD continuation = DBG_CONTINUE, std::optional<std::uint64_t> hitAddress = {}, bool manualPause = false,
        std::optional<NativeImageWriteObservation> imageWrite = {},
        std::optional<NativeDebugThreadEntry> threadCreate = std::nullopt, bool breakpointException = false,
        const NativeBreakpointBinding* independent = nullptr);
    bool ShouldHoldBreakpointException() const;
    NativeError ReadWatchedData(std::array<std::uint8_t, 8>& bytes, NativeSelectedStackRecord* receipt = nullptr);
    NativeError VerifySelectedStack(NativeSelectedStackRecord& record, bool installation);
    bool PublishSelectedStack(NativeSelectedStackRecord record) noexcept;
    void MarkSelectedStackLoss() noexcept;
    void RetireSelectedStack(const NativeError& reason) noexcept;
    void ExpireSelectedStack();
    NativeError PrepareBreakpointResume();
    void RetireBreakpoint(NativeError reason);
    void RequireRecovery(NativeError error, std::optional<NativePageMappingFailure> pageMapping = std::nullopt);
    void FinishBreakpointEvent(DWORD disposition);
    void RequestBreakpointClose();
    NativeError RestoreStep(bool exited = false, bool contentToWrite = false);
    void SaveStepReceipt();
    void SaveStackInstructionFacts() noexcept;
    void InvalidateStackInstructionFacts(NativeStackGap gap, bool publish = false) noexcept;
    void CertifyStackInstructionContinue() noexcept;
    void AdoptCreateEvent();
    bool ApplyContinue(DWORD disposition, std::shared_ptr<NativeDebugThreadContinue> createResult = {},
        const ReleaseAttempt* release = nullptr);
    void FreezeDispatchedException(); // 应用异常先冻结，显式Held后可选择handled；内部NX/TF不入此队列。
    void AwaitApplicationExceptionArchive(); // 仅原应用异常事件；不建立用户Held/Step授权。
    void Detach();
    void ContinueExitEvent(DWORD exitCode);
    void Complete(NativeControlStatus status, NativeError outcome);
    bool IsClean() const;
    NativeControlResult Snapshot(const PauseRecord* record) const;
    void ObserveImageLoadSource(const DEBUG_EVENT& event) noexcept;
    void CaptureProcessMitigations() noexcept; // 首次合法绑定后只读一次，失败不能打断原控制链。
    bool RefersToLatestStop(const ReleaseRequest& request) const noexcept;
    NativeControlResult Reject(NativeError error, LedgerResult ledgerResult, const PauseRecord* record = nullptr) const;

    const OwnerIdentity owner_;
    const HANDLE publicationEvent_; // 借用；集合在全部session/owner销毁后才关闭。
    std::uint64_t notifiedEventSerial_ = 0; // Query/Continue发布同事件不能制造自维持的空唤醒。
    bool notifiedWorkerExit_ = false;
    StopLedger ledger_;
    std::map<std::string, PauseRecord, std::less<>> pauses_;
    std::list<PauseRecord> breakpointStops_; // 淘汰原ledger已释放的组，不移动仍被回读保留的停点。
    std::uint64_t breakpointMembershipRevision_ = 0;
    PauseRecord* latest_ = nullptr;
    PauseRecord* firstBound_ = nullptr;
    Handle process_;
    std::shared_ptr<const NativeProcessMitigationSnapshot> processMitigations_; // 本owner唯一强进程的初始策略。
    std::uint32_t targetMachine_ = IMAGE_FILE_MACHINE_AMD64; // 原句柄准入冻结的目标能力，不能按后来的绑定升级。
    NativeStopStackSession stackSession_; // 一个owner一个本地符号会话，先于process_清退。
    ThreadIds threadIds_;
    std::vector<FrozenThread> members_;
    std::optional<DEBUG_EVENT> event_;
    NativePendingEvent eventDiagnostic_; // 只由Receive写入，Snapshot不得重新采集已被恢复的上下文。
    std::optional<NativePendingEvent> lastUnhandledException_;
    std::optional<NativeMappingLedgerIdentity> mappingIdentity_; // 原强目标首次建立，地址目录仍只有原Page/binding。
    std::optional<NativeImageProtectionRequest> pendingImageProtection_;
    std::optional<NativeImageProtectionReceipt> appliedImageProtection_;
    std::optional<NativeMappingAdmissionLedger> mappings_;
    std::optional<NativeImageLoadEvidence> imageLoads_; // 只归约原DEBUG_EVENT，不建立第二份映射授权账。
    std::uint64_t mappingQuerySequence_ = 0;
    bool mappingAdmissionClosed_ = false; // 资源失败后的资格门，与原恢复责任无关。
    bool singleMappingRevoked_ = false;
    struct ApiMappingObservation {
        DWORD sourcePid;
        std::uint64_t sourceCreation, sourceSessionIdentity;
        ks::winapi_monitor::ApiMonitorEventPacket packet; // 原包全文，不造归档或DEBUG_EVENT坐标。
    };
    std::deque<ApiMappingObservation> apiMappingHistory_; // 只保来源事实/幂等正文，不建立第二份地址账。
    NativeExceptionQueue exceptions_; // 未ACK事实独立于停点滚动窗口和控制clean生命周期。
    std::shared_ptr<const NativeExceptionRecord> applicationExceptionArchiveRecord_;
    NativeExceptionQueue::ContinuationReservation applicationExceptionContinuation_; // 精确ACK前预留原继续回执，避免ACK后分配失败仍放行。
    std::uint64_t applicationExceptionArchiveSerial_ = 0; // 即使Observation分配失败，仍保留原事件的继续禁令。
    bool applicationExceptionArchiveAcknowledged_ = false;
    Handle selectedStackThread_; // 原准入强线程，直到owner销毁，不按TID复开补身份。
    std::string selectedStackLease_;
    std::list<std::shared_ptr<const NativeSelectedStackRecord>> selectedStackRecords_;
    std::shared_ptr<NativeSelectedStackRecord> selectedStackEmergency_; // DR安装前预留；发布失败不再分配。
    bool selectedStackLossPending_ = false;
    std::shared_ptr<const NativeSelectedStackRecord> selectedStackCurrent_;
    std::optional<NativeSelectedStackRecord> selectedStackRegistration_;
    std::optional<NativeSelectedStackRecord> selectedStackFailedObservation_;
    std::uint64_t selectedStackSequence_ = 0, selectedStackAck_ = 0;
    std::shared_ptr<const NativeSelectedStackRecord> selectedStackAckRecord_;
    bool selectedStackIncomplete_ = false, selectedStackRetired_ = false;
    std::list<std::shared_ptr<const NativeSelectedStackEvidence>> selectedEvidencePending_;
    std::vector<std::shared_ptr<const NativeSelectedStackEvidence>> selectedEvidenceHistory_;
    std::uint64_t selectedEvidenceSequence_ = 0, selectedEvidenceAck_ = 0;
    bool selectedEvidenceIncomplete_ = false, selectedEvidenceComplete_ = false;
    CONTEXT exceptionContext_{}; // Receive在TF/DR恢复之前读到的原上下文，不从后来线程重采。
    Handle exceptionThread_; // Receive核验后复制的同一线程对象，Freeze禁止按TID重开。
    DWORD exceptionThreadError_ = 0; // 复制失败与原上下文读取失败分开保留。
    std::atomic_bool exceptionUnwindCancel_{false}; // 只取消附加采样，不释放原调试事件责任。
#if defined(_M_X64)
    WOW64_CONTEXT wow64ExceptionContext_{}; // 仅本事件已确认WOW64模式时用于I386展开。
#endif
    bool exceptionContextKnown_ = false; // CONTEXT读取失败时不能把零寄存器当真实现场。
    std::optional<std::uint64_t> exceptionObservedQpc_; // 原Receive时钟，不使用Continue前展开的时间。
    std::uint64_t frozenExceptionSerial_ = 0; // 同事件只准备一次事实，处置失败不重复观测计数。
    std::optional<ActiveBreakpoint> breakpoint_;
    NativeStepRuntime step_;
    NativeExceptionQueue::ImageExecutionEndReservation imageExecutionEndReservation_;
    NativeStackInstructionQueue stackInstructions_;
    std::optional<NativeStackInstructionRecord> stackInstructionOrigin_; // identity frozen before Configure/Prepare
    bool stackInstructionPending_ = false; // a terminal record is attempted once, including gap-only failures
    std::map<std::string, std::shared_ptr<const NativeStackFactResult>, std::less<>> stepFactsHistory_;
    std::map<std::string, NativeStepReceipt, std::less<>> stepHistory_;
    std::map<std::uint64_t, std::pair<NativeExecutionFollowRequest, NativeControlResult>> followHistory_; // 原owner全部请求重放账，不按次数淘汰。
    std::uint64_t followSequence_ = 0; // 已接受转换票据高水位；淘汰旧票据也不能重新执行。
    std::optional<NativeExecutionFollowReceipt> lastFollow_; // 转换结果不是执行观测，源写入事件保持原样。
    std::map<std::uint64_t, std::pair<NativeImageExecutionRequest, NativeControlResult>> imageFollowHistory_; // 映像转换独立重放账。
    std::uint64_t imageFollowSequence_ = 0; // 已接纳请求高水位，旧票据不能再次转换。
    std::optional<NativeImageExecutionReceipt> lastImageFollow_; // 本次转换不生成执行事实。
    native_owner_detail::NativeExecutionRangeHistory rangeHistory_;
    native_owner_detail::NativeArmedPauseHistory armedPauseHistory_;
    native_owner_detail::NativeDeferredExecution deferred_; // 原Invoke线程独占的强线程延后债目录。
    std::optional<native_owner_detail::NativeColdExecutionAdmission> cold_;
    Handle coldThread_; // 原CREATE的复制强句柄，只查询/比较身份，不Suspend/Resume。
    ULONGLONG coldAttachRemaining_ = 0;
    bool stepSubmitting_ = false;
    bool debugThreadEntryIncomplete_ = false;
    std::shared_ptr<const NativeDebugThreadContinue> debugThreadContinue_; // 原实际调用后发布；归档失败不抹除。
    std::optional<std::uint64_t> failedContinueSerial_;
    // Debug status register captured before the step runtime restored the
    // selected thread. Zero means no verified single-step evidence exists.
    std::uint64_t verifiedReasons_ = 0;
    std::uint64_t eventSerial_ = 0;
    ULONGLONG attachDeadline_ = 0;
    bool attached_ = false;
    bool closing_ = false;
    bool detachFailed_ = false;
    NativeError killOnExitError_;

    std::mutex caller_;
    std::mutex queueMutex_;
    std::condition_variable wake_;
    Handle commandReady_{CreateEventW(nullptr, TRUE, FALSE, nullptr)}; // 仅唤醒，不承载控制资格；先于worker创建。
    bool debugObjectWaitUnavailable_ = false; // 缺少原生入口或对象等待失败时保留原有有界回退。
    std::function<void()> queued_;
    bool threadFinished_ = false; // published under queueMutex_ once the worker runs no more owner code
    std::atomic<std::shared_ptr<const NativeControlResult>> publishedControl_;
    std::atomic<std::uint32_t> publicationError_{0};
    std::uint64_t publicationRevision_ = 0;
    bool snapshotDirty_ = false; // 原owner串行边界；空闲Wait不重建全量快照。
    mutable NativeOwnerTiming ownerTiming_{}; // 仅由原串行worker更新，随全值快照发布。
    std::optional<std::chrono::steady_clock::time_point> eventReceivedAt_; // 仅计本次实际取出到系统Continue成功；未释放不结算。
    std::thread thread_;
};

bool NativeDebugOwner::Impl::IsClean() const {
    return !attached_ && !event_ && (!cold_ || !cold_->HasObligations()) &&
        !step_.HasResources() && !step_.Running() && !deferred_.HasObligations() && ledger_.CanRetireLedger() &&
        (!breakpoint_ || (breakpoint_->slots.empty() && breakpoint_->imageEntries.empty() && !breakpoint_->awaitingAttachBreak &&
            !breakpoint_->interruptRequested && !breakpoint_->interruptTid && !breakpoint_->interruptThread &&
            !breakpoint_->initialEntryPatched && !breakpoint_->initialEntryProtectionOwned &&
            !breakpoint_->initialEntryFlushPending &&
            !breakpoint_->initialEntryRewindPending &&
            (!breakpoint_->executionPage || !breakpoint_->executionPage->OwnsProtection())));
}

bool NativeDebugOwner::Impl::RefersToLatestStop(const ReleaseRequest& request) const noexcept {
    return latest_ && request.owner == owner_ && request.groupId == latest_->groupId &&
        request.stopId == latest_->stopId && request.event.backendInstanceId == owner_.backendInstanceId &&
        request.event.serial == (latest_->hitEventSerial ? latest_->hitEventSerial : eventSerial_);
}

NativeControlResult NativeDebugOwner::Impl::Snapshot(const PauseRecord* record) const {
    NativeControlResult result;
    result.ownerTiming = ownerTiming_;
    result.attached = attached_;
    result.debugThreadEntryIncomplete = debugThreadEntryIncomplete_;
    result.debugThreadContinue = debugThreadContinue_;
    result.imageProtection = appliedImageProtection_;
    if (breakpoint_ && breakpoint_->executionPage)
        result.imageProtectionCalls = breakpoint_->executionPage->ImageProtectionCalls();
    result.clean = IsClean();
    if (breakpoint_) {
        result.observationImageSite = breakpoint_->observationImagePageBinding;
        for (const auto& [id, entry] : breakpoint_->observationImageEntries) { (void)id;
            if (!entry.retired) result.observationImageSites.push_back(entry.binding); }
        if (breakpoint_->executionPage) for (const auto& [id, page] : breakpoint_->observationImageProtectionPending)
            if (breakpoint_->executionPage->OwnsProtectionAt(page.first, page.second))
                result.observationImageProtectionPending.push_back(id);
    }
    result.exceptionCoverage = exceptions_.Coverage(); // 无分配回读实际资源及ACK水位。
    result.pendingExceptionRecords = exceptions_.Pending();
    result.stackInstructionCoverage = stackInstructions_.Coverage();
    result.pendingStackInstructionRecords = stackInstructions_.Pending();
    result.selectedStack = selectedStackCurrent_;
    result.selectedStackEvidence = selectedEvidenceHistory_;
    result.selectedStackEvidenceIncomplete = selectedEvidenceIncomplete_;
    result.pendingSelectedStackEvidence = selectedEvidencePending_.size();
    result.selectedStackIncomplete = selectedStackIncomplete_;
    result.pendingSelectedStackRecords = selectedStackRecords_.size() + (selectedStackLossPending_ ? 1 : 0);
    deferred_.Snapshot(result); // 挂起债独立于旧停止组是否仍在滚动历史中。
    if (cold_) {
        result.coldExecutionState = cold_->Snapshot();
        if (const auto* receipt = cold_->Last()) result.coldExecution = *receipt;
    }
    if (!record) {
        // 来源属于原owner，而非暂停组；尚无暂停组也须返回原CREATE日志。
        // 与普通快照一致，克隆分配失败保留未知，发布端仍负责显式报告失败。
        if (imageLoads_) {
            try { result.imageLoads = ReadImageLoadSource(); }
            catch (const std::bad_alloc&) { result.imageLoads.reset(); }
        }
        return result;
    }
    if (record == latest_) result.lastUnhandledException = lastUnhandledException_;
    result.status = record->status;
    result.stage = record->outcome.stage;
    result.win32Error = record->outcome.code;
    result.pauseRequestId = record->request.requestId;
    result.pid = record->request.pid;
    result.processCreationTime = record->request.processCreationTime;
    result.processInstanceId = record->processInstanceId;
    result.processMitigations = processMitigations_; // 复用初次绑定值，不将当前事件时间写入快照。
    result.retirement = record->retirement;
    result.firstRecoveryFailure = record->firstRecoveryFailure;
    result.observationAttach = record->observationAttach;
    result.executionFollow = record->executionFollow;
    result.imageExecutionFollow = record->imageExecutionFollow;
    result.executionRange = record->executionRange;
    result.deferredExecutionRejection = record->deferredExecutionRejection;
    if (record == latest_) result.armedPause = armedPauseHistory_.Last();
    if (record->manualPause && record->manualPauseReceipt) result.armedPause = record->manualPauseReceipt;
    result.debugThreadEntry = record->debugThreadEntry;
    result.stopReason = record->breakpointException ? NativeStopReason::BreakpointException : record->debugThreadEntry ? NativeStopReason::DebugThreadCreate : record->manualPause ? NativeStopReason::ManualPause :
        record->stepStop ? NativeStopReason::NativeStep : record->hit ? NativeStopReason::Breakpoint : NativeStopReason::None;
    result.group = ledger_.Query(record->groupId);
    result.frozenThreads = record->frozenThreads;
    result.timing = record->timing;
    if (record->stoppedBinding && (record != latest_ || record->stoppedBinding->independentImageEntry)) {
        result.breakpoint = record->stoppedBinding;
        result.breakpoint->imageWrite = record->imageWrite;
    } else if (breakpoint_) {
        result.breakpoint = breakpoint_->binding;
        result.breakpoint->imageWrite = record->imageWrite;
    }
    if (result.breakpoint && record->imageWrite && record->stoppedBinding &&
        record->stoppedBinding->imageWriteProcess) {
        // 多映像owner的初始锚点不是本次写入范围；保留原停点冻结的实际来源。
        const auto state = result.breakpoint->state;
        const auto stage = result.breakpoint->stage;
        const auto error = result.breakpoint->win32Error;
        result.breakpoint = record->stoppedBinding;
        result.breakpoint->imageWrite = record->imageWrite;
        result.breakpoint->state = state;
        result.breakpoint->stage = stage;
        result.breakpoint->win32Error = error;
    }
    result.breakpointHit = record->hit;
    result.registers = record->registers;
    result.threadEnrollment = record->threadEnrollment;
    result.stack = record->stack;
    result.imageEntryRead = record->imageEntryRead;
    result.executionEntryRead = record->executionEntryRead;
    result.executionEntryReadError = record->executionEntryReadError;
    result.imageContentExecution = record->imageContentExecution;
    result.stackInstructionFacts = record->stackInstructionFacts;
    result.imageLoads = record->imageLoads;
    if (record == latest_ && imageLoads_ && (!result.imageLoads ||
        result.imageLoads->ObservedThrough() != imageLoads_->ObservedThrough() ||
        result.imageLoads->Closed() != imageLoads_->Closed() ||
        result.imageLoads->Journal().size() != imageLoads_->Journal().size() ||
        result.imageLoads->MappingInvalidations().size() != imageLoads_->MappingInvalidations().size() ||
        result.imageLoads->JournalComplete() != imageLoads_->JournalComplete() ||
        (breakpoint_ && breakpoint_->executionPage && breakpoint_->executionPage->WatchesImageWrites()))) {
        try { result.imageLoads = ReadImageLoadSource(); }
        catch (const std::bad_alloc&) { result.imageLoads.reset(); }
    }
    if (record != latest_) {
        // 历史停止组只带实际产生本组的步进回执；下一次Prepare会替换runtime，不能串到旧事件。
        // 复用原有有界步进历史，QueryStep(requestId)仍可独立读回完整原请求。
        for (const auto& [requestId, receipt] : stepHistory_) {
            (void)requestId;
            if (receipt.stopGroupId && *receipt.stopGroupId == record->groupId && receipt.observedEvent &&
                receipt.observedEvent->backendInstanceId == owner_.backendInstanceId &&
                receipt.observedEvent->serial == record->hitEventSerial) {
                result.step = receipt;
                break;
            }
        }
    } else if (!step_.Receipt().request.release.requestId.empty()) { result.step = step_.Receipt(); }
    else if (breakpoint_ && breakpoint_->executionPage && step_.Receipt().request.tid) {
        // 内部推进始终与用户step分开，Close之后仍保留最后的原生原因，避免只剩owner-closed。
        result.pageAdvance = NativePageAdvanceState{step_.Receipt(), step_.ObservedDr6(), step_.Disposition(),
            step_.ObservedFlags(), step_.ObservedDr7()};
    }
    if (record->imageContentExecution) result.pageAdvance = record->contentExecutionAdvance;
    if (result.step) {
        result.stackInstructionFacts.reset(); // a new Running receipt cannot inherit the preceding stop's facts
        const auto facts = stepFactsHistory_.find(result.step->request.release.requestId);
        if (facts != stepFactsHistory_.end()) result.stackInstructionFacts = facts->second;
        else if (stackInstructionOrigin_ && !stackInstructionPending_ &&
            stackInstructionOrigin_->key.requestId == result.step->request.release.requestId)
            result.stackInstructionFacts = stackInstructionOrigin_->facts;
    }
    if (record->lastReleaseRequestId) {
        result.release = ledger_.QueryRelease(*record->lastReleaseRequestId, record->groupId);
        if (result.release) { result.releaseRequestId = record->lastReleaseRequestId; }
    }
    if (const auto responsibility = ledger_.UnresolvedNativeResponsibility();
        responsibility && responsibility->groupId == record->groupId) {
        result.responsibility = responsibility;
    }
    if (record == latest_ && event_) {
        const NativeEventKey key{owner_.backendInstanceId, eventSerial_};
        if (record->hitEventSerial != key.serial) {
            result.debugThreadEntry.reset(); // 原CREATE事实不能投影到下一异常或退出事件。
            result.breakpointHit.reset(); result.registers.reset(); result.stopReason = NativeStopReason::None;
            result.threadEnrollment.reset(); // 下一事件不能沿用上一停点的登记来源。
            result.stack.reset(); // 栈和寄存器必须属于同一原生事件。
            result.stackInstructionFacts.reset();
        }
        result.pending = eventDiagnostic_;
        result.pending->ledgerOwned = result.responsibility && result.responsibility->event == key;
        result.pending->continuationIndeterminate = failedContinueSerial_ == eventSerial_;
    }
    return result;
}

NativeControlResult NativeDebugOwner::Impl::Reject(NativeError error, LedgerResult ledgerResult, const PauseRecord* record) const {
    auto result = Snapshot(record ? record : latest_);
    result.status = NativeControlStatus::Rejected;
    result.stage = error.stage;
    result.win32Error = error.code;
    result.ledgerResult = ledgerResult;
    return result;
}

NativeControlResult NativeDebugOwner::Impl::Pause(const NativePauseRequest& request) {
    if (request.requestId.empty() || request.requestId.size() > 128 || request.requestId.starts_with(kClosePrefix) ||
        !request.pid || request.pid == GetCurrentProcessId() || !request.processCreationTime ||
        !request.explicitlyAuthorized || request.disposition != NativeTargetDisposition::ResumeAndDetach) {
        return Reject({"explicit-authorized-process-instance-and-disposition-required", ERROR_INVALID_PARAMETER},
            LedgerResult::InvalidEvidence);
    }
    if (const auto prior = pauses_.find(request.requestId); prior != pauses_.end()) {
        if (prior->second.request != request) { return Reject({"pause-request-conflict", ERROR_INVALID_PARAMETER}, LedgerResult::Conflict); }
        auto result = Snapshot(&prior->second);
        result.ledgerResult = LedgerResult::Duplicate;
        return result;
    }
    if (breakpoint_ || closing_ || attached_ || event_ || !ledger_.CanRetireLedger()) {
        return Reject({"native-owner-unavailable", ERROR_BUSY}, LedgerResult::InvalidTransition);
    }
    if (pauses_.size() == kStopHistoryGroups) { return Reject({"stop-group-history-capacity", ERROR_BUFFER_OVERFLOW}, LedgerResult::Capacity); }

    if (firstBound_ && (firstBound_->request.pid != request.pid ||
        firstBound_->request.processCreationTime != request.processCreationTime)) {
        return Reject({"owner-bound-to-another-process-instance", ERROR_INVALID_PARAMETER}, LedgerResult::IdentityMismatch);
    }
    Handle newProcess;
    if (!firstBound_) {
        newProcess.Reset(OpenProcess(PROCESS_QUERY_INFORMATION | SYNCHRONIZE, FALSE, request.pid));
        if (!newProcess) { return Reject(WinError("open-original-process"), LedgerResult::IdentityMismatch); }
    }
    const auto process = firstBound_ ? process_.Get() : newProcess.Get();
    if (const auto error = CheckAdmission(process, request); error) {
        return Reject(error, LedgerResult::IdentityMismatch);
    }

    PauseRecord record{request, NewId(), NewId(), firstBound_ ? firstBound_->processInstanceId : NewId()};
    if (record.groupId.empty() || record.stopId.empty() || record.processInstanceId.empty()) {
        return Reject({"allocate-stop-identities", ERROR_GEN_FAILURE}, LedgerResult::InvalidEvidence);
    }
    std::vector<FrozenThread> members;
    if (const auto error = CaptureThreads(request.pid, record.processInstanceId, threadIds_, members); error) {
        return Reject(error, error.code == ERROR_BUFFER_OVERFLOW ? LedgerResult::Capacity : LedgerResult::InvalidEvidence);
    }
    FrozenStopGroup group{record.groupId, static_cast<std::uint64_t>(pauses_.size() + 1), {}, {}};
    group.requested.reserve(members.size());
    record.frozenThreads.reserve(members.size());
    ThreadIds newThreadIds;
    for (const auto& thread : members) {
        const auto& member = thread.member;
        group.requested.push_back(member.identity);
        record.frozenThreads.push_back(member);
        if (!threadIds_.contains({member.tid, member.creationTime})) {
            newThreadIds.emplace(std::pair<DWORD, std::uint64_t>{member.tid, member.creationTime}, member.identity.threadId);
        }
    }
    group.membershipSha256 = MembershipHash(group.requested);
    if (group.membershipSha256.empty()) {
        return Reject({"hash-frozen-membership", ERROR_GEN_FAILURE}, LedgerResult::InvalidEvidence);
    }
    if (WaitForSingleObject(process, 0) != WAIT_TIMEOUT) {
        return Reject({"original-process-no-longer-live", ERROR_PROCESS_ABORTED}, LedgerResult::IdentityMismatch);
    }
    const auto inserted = pauses_.emplace(request.requestId, std::move(record)).first;
    const auto frozen = ledger_.Freeze(std::move(group));
    if (frozen != LedgerResult::Applied) {
        pauses_.erase(inserted);
        return Reject({"freeze-stop-group", ERROR_GEN_FAILURE}, frozen);
    }
    latest_ = &inserted->second;
    members_ = std::move(members);
    LARGE_INTEGER frequency{};
    if (QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0) {
        latest_->timing.qpcFrequency = static_cast<std::uint64_t>(frequency.QuadPart);
        latest_->timing.attachSubmittedQpc = ReadQpc();
    }
    if (!DebugActiveProcess(request.pid)) {
        const auto error = WinError("debug-active-process");
        Complete(NativeControlStatus::Rejected, error);
        return Snapshot(latest_);
    }
    if (!firstBound_) {
        firstBound_ = latest_;
        process_ = std::move(newProcess);
        CaptureProcessMitigations(); // 原句柄准入及绑定均完成，后续暂停不重复查询。
    }
    threadIds_.merge(newThreadIds);
    attached_ = true;
    killOnExitError_ = {};
    if (!DebugSetProcessKillOnExit(FALSE)) {
        killOnExitError_ = WinError("disable-kill-on-exit");
        RequireRecovery(killOnExitError_);
        Detach();
        return Snapshot(latest_);
    }
    attachDeadline_ = GetTickCount64() + kAttachDeadlineMs;
    return Snapshot(latest_);
}

NativeControlResult NativeDebugOwner::Impl::ArmBreakpoint(const NativeBreakpointRequest& request) {
    const auto& target = request.target;
    if (request.holdBreakpointExceptions && (request.monitoredTid || request.selectedStack))
        return Reject({"breakpoint-exception-process-session-required", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidEvidence);
    if (request.selectedStack) {
        const auto& declaration = *request.selectedStack;
        const auto width = request.writeWatchBytes;
        if (!request.privateAddress || !request.monitoredTid || !request.monitoredThreadCreation ||
            !width || request.privateAddress % width || declaration.expected.size() != width ||
            declaration.declarationId.empty() || declaration.declarationId.size() > 128 ||
            !std::all_of(declaration.declarationId.begin(), declaration.declarationId.end(),
                [](unsigned char ch) { return ch >= 0x21 && ch <= 0x7e; }) ||
            !declaration.leaseMs || declaration.leaseMs > 60000 ||
            !declaration.rspMinimum || declaration.rspMinimum > declaration.rspMaximum ||
            declaration.rspMaximum > request.privateAddress || request.observationOnly ||
            request.imageWritePages || request.privateRangeBytes || request.initialThreadId ||
            request.retainDebugThreadEntries ||
            (bool(declaration.objectBase) != bool(declaration.objectBytes)) ||
            (declaration.objectBytes && (declaration.objectBase > request.privateAddress ||
                request.privateAddress - declaration.objectBase >= declaration.objectBytes ||
                width > declaration.objectBytes - (request.privateAddress - declaration.objectBase) ||
                declaration.objectBytes > UINT64_MAX - declaration.objectBase)))
            return Reject({"selected-stack-invalid-explicit-declaration", ERROR_INVALID_PARAMETER}, LedgerResult::InvalidEvidence);
    }
    const auto control = DebugControl(request.writeWatchBytes); // 校验宽度并冻结硬件访问类型。
    const bool explicitAddress = request.privateAddress != 0; // 私有地址和明确映像执行附加分别豁免direct-child。
    const bool pageMode = request.privateRangeBytes != 0 || request.imageWriteProcess;
    const auto coldPolicy = request.coldExecutionArm.boundaryPolicy;
    if (request.archiveApplicationExceptionsBeforeContinue &&
        (!request.observationOnly || !request.explicitImageAttachment || request.monitoredTid ||
            request.selectedStack || request.holdBreakpointExceptions || coldPolicy != NativeColdBoundaryPolicy::Disabled))
        return Reject({"exception-archive-gate-requires-explicit-process-observation", ERROR_INVALID_PARAMETER}, LedgerResult::InvalidEvidence);
    if ((coldPolicy != NativeColdBoundaryPolicy::Disabled && coldPolicy != NativeColdBoundaryPolicy::RetainCreate) ||
        (coldPolicy == NativeColdBoundaryPolicy::RetainCreate && (!request.observationOnly || request.monitoredTid)))
        return Reject({"cold-execution-explicit-observation-policy-required", ERROR_INVALID_PARAMETER}, LedgerResult::InvalidEvidence);
    const bool validSite = request.imageWriteProcess
        ? request.imageWritePages && !explicitAddress && !request.privateRangeBytes && !request.writeWatchBytes &&
            !request.explicitImageAttachment && request.modulePath.empty() &&
            request.exportName.empty() && !request.rva && !request.waitForModule && !request.imageSha256 &&
            !request.expectedImageSite && !request.initialThreadId && !request.createdProcessHandle &&
            !request.writeWatchPointerExport && !request.executePointerExport && !request.monitoredTid &&
            !request.monitoredThreadCreation && !request.selectedStack &&
            coldPolicy == NativeColdBoundaryPolicy::Disabled
        : request.observationOnly
        ? !explicitAddress && !pageMode && !request.writeWatchBytes && request.modulePath.empty() &&
            request.exportName.empty() && !request.rva && !request.waitForModule && !request.imageSha256 &&
            !request.initialThreadId && !request.writeWatchPointerExport && !request.executePointerExport
        : explicitAddress
        ? request.modulePath.empty() && request.exportName.empty() && !request.rva &&
            !request.writeWatchPointerExport && !request.executePointerExport
        : AbsoluteModulePath(request.modulePath) && request.rva.has_value() != !request.exportName.empty() &&
            (!request.rva || *request.rva) && request.exportName.size() <= 255 &&
            request.exportName.find('\0') == std::string::npos;
    if (target.requestId.empty() || target.requestId.size() > 128 || target.requestId.starts_with(kClosePrefix) ||
        !target.pid || target.pid == GetCurrentProcessId() || !target.processCreationTime || !target.explicitlyAuthorized ||
        target.disposition != NativeTargetDisposition::ResumeAndDetach || !validSite ||
        (request.imageWritePages && (!pageMode || (!explicitAddress && !request.imageWriteProcess) ||
            (request.observationOnly && !request.imageWriteProcess))) ||
        (request.collectImageContentExecution && !request.imageWritePages) ||
        (bool(request.monitoredTid) != bool(request.monitoredThreadCreation)) ||
        (request.monitoredTid && (pageMode || (request.writeWatchBytes && !request.selectedStack) ||
            (request.initialThreadId && request.monitoredTid != request.initialThreadId))) ||
        (request.imageSha256 && (!request.explicitImageAttachment || !ValidNativeImageSha256(*request.imageSha256))) ||
        (request.expectedImageSite && (!request.explicitImageAttachment || request.waitForModule ||
            request.initialThreadId || !request.rva || request.expectedImageSite->rva != *request.rva)) ||
        (request.waitForModule && !request.explicitImageAttachment) ||
        (request.initialThreadId && (!request.explicitImageAttachment || request.waitForModule)) ||
        (request.explicitImageAttachment && (explicitAddress || pageMode || request.writeWatchBytes ||
            request.writeWatchPointerExport || request.executePointerExport)) ||
        !control || (pageMode && !request.imageWriteProcess && (!explicitAddress || request.writeWatchBytes ||
            request.privateRangeBytes % 4096 || request.privateAddress % 4096 ||
            request.privateAddress > UINT64_MAX - request.privateRangeBytes)) ||
        (request.writeWatchBytes && request.rva) ||
        (request.writeWatchPointerExport && !request.writeWatchBytes) ||
        (request.executePointerExport && (request.writeWatchBytes || request.writeWatchPointerExport || request.rva))) {
        return Reject({explicitAddress ? "explicit-process-and-private-address-required" :
            "explicit-child-and-exact-image-site-required", ERROR_INVALID_PARAMETER}, LedgerResult::InvalidEvidence);
    }
    if (breakpoint_ && breakpoint_->request.target.requestId == target.requestId) {
        if (breakpoint_->request != request) { return Reject({"breakpoint-request-conflict", ERROR_INVALID_PARAMETER}, LedgerResult::Conflict); }
        auto result = Snapshot(latest_);
        result.ledgerResult = LedgerResult::Duplicate;
        return result;
    }
    if (breakpoint_ || firstBound_ || !pauses_.empty() || closing_) {
        return Reject({"breakpoint-requires-unbound-owner", ERROR_BUSY}, LedgerResult::InvalidTransition);
    }
    // 观察owner后续可在原Held内登记执行页；同一原句柄必须具有改页保护权限，不在转换时重绑PID。
    Handle process(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE |
        (pageMode || request.initialThreadId || request.observationOnly ? PROCESS_VM_OPERATION : 0) |
        (request.initialThreadId ? PROCESS_VM_WRITE : 0), FALSE, target.pid));
    if (!process) { return Reject(WinError("open-breakpoint-process"), LedgerResult::IdentityMismatch); }
    std::uint32_t admittedMachine = 0; // 先核验原进程架构，再决定是否允许纯观察。
    if (const auto error = CheckAdmission(process.Get(), target, request.observationOnly, &admittedMachine); error)
        return Reject(error, LedgerResult::IdentityMismatch);
    if (admittedMachine == IMAGE_FILE_MACHINE_I386 &&
        (coldPolicy != NativeColdBoundaryPolicy::Disabled || request.monitoredTid || request.initialThreadId || request.imageWriteProcess))
        return Reject({"wow64-exception-observation-only", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    targetMachine_ = admittedMachine;
    if (request.monitoredTid)
    {
        Handle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, request.monitoredTid));
        FILETIME creation{}, exited{}, kernel{}, user{}; // 实际句柄身份，不能用进程ID或列表行补造。
        if (!thread || GetProcessIdOfThread(thread.Get()) != target.pid ||
            WaitForSingleObject(thread.Get(), 0) != WAIT_TIMEOUT ||
            !GetThreadTimes(thread.Get(), &creation, &exited, &kernel, &user) ||
            ((std::uint64_t(creation.dwHighDateTime) << 32) | creation.dwLowDateTime) != request.monitoredThreadCreation)
            return Reject({"explicit-thread-identity-mismatch", ERROR_INVALID_HANDLE}, LedgerResult::IdentityMismatch);
    }
    if (request.createdProcessHandle && (!request.initialThreadId ||
        !CompareObjectHandles(process.Get(), reinterpret_cast<HANDLE>(request.createdProcessHandle))))
        return Reject({"created-image-object-mismatch", ERROR_INVALID_HANDLE}, LedgerResult::IdentityMismatch);
    if ((request.initialThreadId && !request.createdProcessHandle) ||
        (!explicitAddress && !request.explicitImageAttachment && !request.observationOnly && !request.imageWriteProcess)) {
        // 挂起启动只接受本宿主直接创建的实例；普通既有映像入口继续原显式附加准入。
        if (const auto error = CheckOwnedChild(target); error) { return Reject(error, LedgerResult::IdentityMismatch); }
    }
    PauseRecord record{target, {}, {}, NewId()};
    if (record.processInstanceId.empty()) { return Reject({"allocate-process-instance", ERROR_GEN_FAILURE}, LedgerResult::InvalidEvidence); }
    latest_ = &pauses_.emplace(target.requestId, std::move(record)).first->second;
    firstBound_ = latest_;
    breakpoint_.emplace();
    breakpoint_->request = request;
    breakpoint_->automaticObservationOrigin = request.observationOnly && request.retainDebugThreadEntries &&
        !request.monitoredTid && !request.privateAddress && request.modulePath.empty() && !request.selectedStack;
    breakpoint_->binding.requestId = target.requestId;
    breakpoint_->binding.writeWatchBytes = request.writeWatchBytes;
    breakpoint_->binding.explicitPrivateAddress = explicitAddress && !request.imageWritePages;
    breakpoint_->binding.imageWritePages = request.imageWritePages;
    breakpoint_->binding.imageWriteProcess = request.imageWriteProcess;
    breakpoint_->binding.rangeBytes = request.privateRangeBytes;
    breakpoint_->binding.observationOnly = request.observationOnly;
    breakpoint_->binding.monitoredTid = request.monitoredTid;
    breakpoint_->binding.monitoredThreadCreation = request.monitoredThreadCreation;
    breakpoint_->debugControl = *control;
    if (request.selectedStack) {
        selectedStackLease_ = NewId(); // owner内唯一租约，后续不允许重绑/重复新一代。
        if (selectedStackLease_.empty()) {
            RetireBreakpoint({"selected-stack-lease-allocation-failed", ERROR_NOT_ENOUGH_MEMORY});
            Complete(NativeControlStatus::Rejected, {"selected-stack-lease-allocation-failed", ERROR_NOT_ENOUGH_MEMORY});
            return Snapshot(latest_);
        }
        selectedStackEmergency_ = std::make_shared<NativeSelectedStackRecord>();
        auto& emergency = *selectedStackEmergency_;
        emergency.owner = owner_; emergency.pid = target.pid; emergency.processCreation = target.processCreationTime;
        emergency.processInstanceId = latest_->processInstanceId; emergency.bindingRequestId = target.requestId;
        emergency.thread.tid = request.monitoredTid; emergency.thread.creationTime = request.monitoredThreadCreation;
        emergency.leaseId = selectedStackLease_; emergency.declaration = *request.selectedStack;
        emergency.address = request.privateAddress; emergency.width = request.writeWatchBytes;
        emergency.kind = "retire"; emergency.reason = "selected-stack-stream-resource-failure";
        emergency.error = ERROR_NOT_ENOUGH_MEMORY; emergency.streamLoss = true;
        emergency.event = NativeEventKey{owner_.backendInstanceId, 0};
        selectedStackThread_.Reset(OpenThread(THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT | SYNCHRONIZE,
            FALSE, request.monitoredTid));
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!selectedStackThread_ || GetProcessIdOfThread(selectedStackThread_.Get()) != target.pid ||
            !GetThreadTimes(selectedStackThread_.Get(), &created, &exited, &kernel, &user) ||
            FileTime(created) != request.monitoredThreadCreation ||
            WaitForSingleObject(selectedStackThread_.Get(), 0) != WAIT_TIMEOUT) {
            RetireBreakpoint({"selected-stack-original-thread-unavailable", ERROR_INVALID_HANDLE});
            Complete(NativeControlStatus::Rejected, {"selected-stack-original-thread-unavailable", ERROR_INVALID_HANDLE});
            return Snapshot(latest_);
        }
    }
    if (coldPolicy == NativeColdBoundaryPolicy::RetainCreate)
        cold_.emplace(owner_, target.pid, target.processCreationTime); // DebugActiveProcess前取得目录，不能事后补CREATE。
    process_ = std::move(process);
    CaptureProcessMitigations(); // 所有普通/观察绑定共用此唯一只读采样点。
    LARGE_INTEGER frequency{};
    if (QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0) {
        latest_->timing.qpcFrequency = static_cast<std::uint64_t>(frequency.QuadPart);
        latest_->timing.attachSubmittedQpc = ReadQpc();
    }
    if (const auto error = CaptureThreads(target.pid, latest_->processInstanceId, threadIds_,
        breakpoint_->interruptBaseline); error) {
        RetireBreakpoint(error);
        Complete(NativeControlStatus::Rejected, error);
        return Snapshot(latest_);
    }
    if (!DebugActiveProcess(target.pid)) {
        const auto error = WinError("debug-active-process");
        RetireBreakpoint(error);
        Complete(NativeControlStatus::Rejected, error);
        return Snapshot(latest_);
    }
    attached_ = true;
    if (!DebugSetProcessKillOnExit(FALSE)) {
        killOnExitError_ = WinError("disable-kill-on-exit");
        RetireBreakpoint(killOnExitError_);
        RequireRecovery(killOnExitError_);
        Detach();
        return Snapshot(latest_);
    }
    breakpoint_->awaitingAttachBreak = true;
    attachDeadline_ = GetTickCount64() + kAttachDeadlineMs;
    return Snapshot(latest_);
}

NativeError NativeDebugOwner::Impl::RetainColdCreate(const DEBUG_EVENT& event) {
    auto& bp = *breakpoint_;
    if (!cold_ || !event_ || event.dwDebugEventCode != CREATE_PROCESS_DEBUG_EVENT ||
        event.dwProcessId != bp.request.target.pid || !CompareObjectHandles(process_.Get(), event.u.CreateProcessInfo.hProcess))
        return {"cold-execution-original-create-required", ERROR_INVALID_DATA};
    if (const auto error = CheckProcessIdentity(event.u.CreateProcessInfo.hProcess, bp.request.target); error) return error;
    const auto thread = event.u.CreateProcessInfo.hThread;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!thread || GetThreadId(thread) != event.dwThreadId || GetProcessIdOfThread(thread) != event.dwProcessId ||
        !GetThreadTimes(thread, &created, &exited, &kernel, &user) || FileTime(created) < bp.request.target.processCreationTime)
        return {"cold-execution-create-thread-identity-invalid", ERROR_INVALID_HANDLE};
    SYSTEM_INFO system{}; GetSystemInfo(&system);
    if (system.dwPageSize != 4096) return {"cold-execution-page-size-unsupported", ERROR_NOT_SUPPORTED};
    auto identity = threadIds_.find({event.dwThreadId, FileTime(created)});
    if (identity == threadIds_.end()) {
        auto id = NewId();
        if (id.empty()) return {"cold-execution-create-thread-id-unavailable", ERROR_NOT_ENOUGH_MEMORY};
        identity = threadIds_.emplace(std::pair{event.dwThreadId, FileTime(created)}, std::move(id)).first;
    }
    NativeColdExecutionBoundaryToken token{owner_, {owner_.backendInstanceId, eventSerial_}, event.dwProcessId,
        bp.request.target.processCreationTime, {{identity->second, latest_->processInstanceId}, event.dwThreadId, FileTime(created)}, 0};
    HANDLE retained = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), thread, GetCurrentProcess(), &retained, 0, FALSE, DUPLICATE_SAME_ACCESS))
        return WinError("cold-execution-retain-create-thread");
    coldThread_.Reset(retained);
    if (!bp.initialLoaderThread) {
        HANDLE loader = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), thread, GetCurrentProcess(), &loader, 0, FALSE, DUPLICATE_SAME_ACCESS))
            return WinError("cold-execution-retain-loader-thread");
        bp.initialLoaderThread.Reset(loader);
    }
    // DebugActiveProcess早期CREATE的lpStartAddress可为空；原事件基址对应的实际PE入口才是设防站点。
    // 仍持同一CREATE且创建者尚未归还产品挂起，不等loader初始化或按路径重开映像。
    token.initialImageBase = reinterpret_cast<std::uintptr_t>(event.u.CreateProcessInfo.lpBaseOfImage);
    token.initialThreadStartAddress = reinterpret_cast<std::uintptr_t>(event.u.CreateProcessInfo.lpStartAddress);
    NativeImageSite entry;
    if (const auto error = ResolveNativeCreateImageEntry(process_.Get(), event.dwProcessId, token.initialImageBase, entry))
        return {"cold-execution-create-image-entry-invalid", error};
    token.initialImageEntry = entry.address;
    const auto retainedBoundary = cold_->RetainCreateBoundary(std::move(token));
    if (!retainedBoundary) return {retainedBoundary.stage, retainedBoundary.win32Error};
    const auto now = GetTickCount64();
    coldAttachRemaining_ = attachDeadline_ > now ? attachDeadline_ - now : 0;
    bp.processVerified = true;
    bp.awaitingLoaderBreak = true; // 原附加/loader责任不因有冷态范围而消失。
    latest_->outcome = {"cold-execution-original-create-retained", ERROR_SUCCESS};
    // 尽力解析已有ntdll，方便后续识别真实助手；未初始化时不阻止当前CREATE内安装NX。
    try { (void)ResolveBreakpointImages(); } // 后续真实ntdll LOAD仍沿原路径核验/解析。
    catch (const std::bad_alloc&) { /* 当前CREATE内安装NX不依赖解析成功。 */ }
    catch (const std::length_error&) { /* 后续真实LOAD仍可走原解析路径。 */ }
    return {};
}

NativeError NativeDebugOwner::Impl::VerifyColdBoundary() const {
    if (!cold_ || !cold_->HasObligations() || !cold_->Boundary() || !breakpoint_ || !attached_ || !event_ ||
        event_->dwDebugEventCode != CREATE_PROCESS_DEBUG_EVENT || failedContinueSerial_ == eventSerial_)
        return {"cold-execution-original-boundary-unavailable", ERROR_NOT_SUPPORTED};
    const auto& token = *cold_->Boundary();
    const auto thread = event_->u.CreateProcessInfo.hThread;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (token.owner != owner_ || token.originalEvent != NativeEventKey{owner_.backendInstanceId, eventSerial_} ||
        token.pid != event_->dwProcessId || token.eventThread.tid != event_->dwThreadId ||
        token.processCreationTime != breakpoint_->request.target.processCreationTime ||
        token.eventThread.identity.processInstanceId != latest_->processInstanceId ||
        !CompareObjectHandles(process_.Get(), event_->u.CreateProcessInfo.hProcess) || !coldThread_ ||
        !CompareObjectHandles(coldThread_.Get(), thread) || GetThreadId(coldThread_.Get()) != token.eventThread.tid ||
        GetProcessIdOfThread(coldThread_.Get()) != token.pid ||
        !GetThreadTimes(coldThread_.Get(), &created, &exited, &kernel, &user) || FileTime(created) != token.eventThread.creationTime)
        return {"cold-execution-original-boundary-identity-changed", ERROR_INVALID_DATA};
    return CheckProcessIdentity(process_.Get(), breakpoint_->request.target);
}

bool NativeDebugOwner::Impl::IsColdCreateEntry(const DEBUG_EVENT& event, std::uint64_t threadCreation,
    std::uint64_t instructionPointer) const {
    if (!cold_ || !breakpoint_ || !latest_ || !breakpoint_->automaticObservationOrigin ||
        !breakpoint_->request.observationOnly ||
        breakpoint_->request.coldExecutionArm.boundaryPolicy != NativeColdBoundaryPolicy::RetainCreate ||
        event.dwDebugEventCode != EXCEPTION_DEBUG_EVENT || !event.u.Exception.dwFirstChance ||
        event.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        event.u.Exception.ExceptionRecord.NumberParameters < 2 ||
        event.u.Exception.ExceptionRecord.ExceptionInformation[0] != 8 ||
        event.u.Exception.ExceptionRecord.ExceptionInformation[1] != instructionPointer ||
        reinterpret_cast<std::uintptr_t>(event.u.Exception.ExceptionRecord.ExceptionAddress) != instructionPointer ||
        !breakpoint_->executionPage || !breakpoint_->executionPage->IsExecuteFault(event, instructionPointer) ||
        !NativeExecutionAddressInBinding(breakpoint_->binding, instructionPointer, event.dwThreadId, threadCreation))
        return false;
    const auto state = cold_->Snapshot();
    if (state.boundaryState != NativeColdBoundaryState::Released || !state.boundary || state.initialEntryConsumedEvent) return false;
    const auto& token = *state.boundary;
    return token.owner == owner_ && token.originalEvent.backendInstanceId == owner_.backendInstanceId &&
        token.originalEvent.serial && token.pid == event.dwProcessId && token.pid == breakpoint_->request.target.pid &&
        token.processCreationTime == breakpoint_->request.target.processCreationTime &&
        token.eventThread.identity.processInstanceId == latest_->processInstanceId &&
        token.eventThread.tid == event.dwThreadId && token.eventThread.creationTime == threadCreation &&
        token.initialImageEntry && token.initialImageEntry == instructionPointer;
}

NativeError NativeDebugOwner::Impl::ApplyColdRequests() {
    if (const auto error = VerifyColdBoundary(); error) return error;
    if (closing_ || breakpoint_->retire || latest_->firstRecoveryFailure || step_.Running() || step_.HasResources() ||
        breakpoint_->pageAdvancing || armedPauseHistory_.Pending() || WaitForSingleObject(process_.Get(), 0) != WAIT_TIMEOUT)
        return {"cold-execution-owner-unavailable", ERROR_INVALID_STATE};
    auto& bp = *breakpoint_;
    if (bp.executionPage) {
        if (const auto error = bp.executionPage->Verify(process_.Get()))
            return {"cold-execution-existing-pages-changed", error};
    }
    const auto error = cold_->ApplyPending(process_.Get(), latest_->processInstanceId, threadIds_, bp.binding, bp.slots,
        bp.executionPage, breakpointMembershipRevision_);
    if (!error && bp.executionPage) {
        // 冷态页安装与普通Arm走同一映射准入；在原CREATE释放前发布页代次。
        // 否则初次命中和REPLY_LATER重投递都只剩generation=0，无法安全继续。
        if (const auto admitted = AdmitPageMappings(bp.request.target.requestId); admitted) {
            CloseMappingAdmission();
            return admitted;
        }
        bp.installed = true;
    }
    return error;
}

NativeControlResult NativeDebugOwner::Impl::QueryColdExecution(const OwnerIdentity& owner, std::string_view requestId) const {
    if (owner != owner_) return Reject({"cold-execution-foreign-owner", ERROR_INVALID_DATA}, LedgerResult::IdentityMismatch);
    if (!cold_) return Reject({"cold-execution-original-boundary-unavailable", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    const auto* receipt = cold_->Query(requestId);
    if (!receipt) return Reject({"cold-execution-request-not-found", ERROR_NOT_FOUND}, LedgerResult::MissingGroup);
    auto result = Query({}); result.coldExecution = *receipt;
    if (receipt->win32Error) { result.stage = receipt->stage; result.win32Error = receipt->win32Error; }
    return result;
}

NativeControlResult NativeDebugOwner::Impl::SubmitColdExecution(const NativeColdExecutionRequest& request) {
    if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
        return Reject({"wow64-exception-observation-only", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    if (request.owner != owner_) return Reject({"cold-execution-foreign-owner", ERROR_INVALID_DATA}, LedgerResult::IdentityMismatch);
    if (!cold_) return Reject({"cold-execution-original-boundary-unavailable", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    const auto accepted = cold_->Submit(request);
    if (!accepted) return Reject({accepted.stage, accepted.win32Error}, accepted.result);
    if (cold_->Retained()) {
        if (const auto error = ApplyColdRequests(); error) RequireRecovery(error); // 原页对象及CREATE保持，显式Close结债。
    }
    auto result = QueryColdExecution(owner_, request.requestId); result.ledgerResult = accepted.result;
    return result;
}

bool NativeDebugOwner::Impl::ContinueColdBoundary() {
    // 目录先进入ReleasePending；系统结果先落原目录，再做可能分配的诊断。
    CertifyStackInstructionContinue();
    const auto continued = ContinueEvent(DBG_CONTINUE) != FALSE;
    const auto error = continued ? ERROR_SUCCESS : WinError("cold-execution-continue-original-create").code;
    cold_->CompleteRelease(continued, DBG_CONTINUE, error);
    if (!continued) {
        InvalidateStackInstructionFacts(NativeStackGap::UncontrolledContinue, true); // 原系统Continue失败，不能延续已认证的CALL/帧账。
        failedContinueSerial_ = eventSerial_;
        RequireRecovery({"cold-execution-continue-original-create-failed", error});
        return false;
    }
    event_.reset(); coldThread_.Reset();
    breakpoint_->cleanupDisposition.reset();
    attachDeadline_ = GetTickCount64() + coldAttachRemaining_;
    if (!latest_->firstRecoveryFailure) {
        latest_->status = NativeControlStatus::Released;
        latest_->outcome = {"cold-execution-original-create-continued", ERROR_SUCCESS};
    }
    return true;
}

NativeControlResult NativeDebugOwner::Impl::ReleaseColdExecutionBoundary(const NativeColdExecutionBoundaryToken& token) {
    if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
        return Reject({"wow64-exception-observation-only", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    if (token.owner != owner_) return Reject({"cold-execution-foreign-owner", ERROR_INVALID_DATA}, LedgerResult::IdentityMismatch);
    if (const auto error = VerifyColdBoundary(); error) return Reject(error, LedgerResult::InvalidTransition);
    if (closing_ || breakpoint_->retire || latest_->firstRecoveryFailure || armedPauseHistory_.Pending() ||
        ledger_.UnresolvedNativeResponsibility() || step_.HasResources() || step_.Running() || breakpoint_->pageAdvancing)
        return Reject({"cold-execution-boundary-release-owner-busy", ERROR_INVALID_STATE}, LedgerResult::InvalidTransition);
    if (breakpoint_->executionPage) {
        // 冷态ACK的全部范围必须仍真实NX；不借普通运行路径退休已释放页来绕过请求集。
        if (const auto error = breakpoint_->executionPage->Verify(process_.Get())) {
            RequireRecovery({"cold-execution-release-pages-changed", error}); return Query({});
        }
    } else if (!breakpoint_->binding.observationOnly) {
        return Reject({"cold-execution-release-pages-missing", ERROR_INVALID_STATE}, LedgerResult::InvalidEvidence);
    }
    const auto release = cold_->BeginRelease(token);
    if (!release) return Reject({release.stage, release.win32Error}, release.result);
    (void)ContinueColdBoundary();
    return Query({});
}

// 输入独立follow票据，核对当前完整写停点，输出转换与回滚结果；全程不Continue、不重启目标。
NativeControlResult NativeDebugOwner::Impl::FollowPrivateExecution(const NativeExecutionFollowRequest& request)
{
    if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
        return Reject({"wow64-exception-observation-only", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    const auto sequence = NativeExecutionFollowSequence(request.stop.requestId); // 不占用continue/N流水。
    if (!sequence)
    {
        return Reject({"private-execution-follow-id-required", ERROR_INVALID_PARAMETER}, LedgerResult::InvalidEvidence);
    }
    if (const auto old = followHistory_.find(*sequence); old != followHistory_.end())
    {
        if (old->second.first != request)
        {
            return Reject({"private-execution-follow-request-conflict", ERROR_INVALID_PARAMETER}, LedgerResult::Conflict);
        }
        auto replay = old->second.second; // 返回首次结果快照，不拿当前状态冒充原转换结果。
        replay.ledgerResult = LedgerResult::Duplicate;
        return replay;
    }
    if (*sequence <= followSequence_)
    {
        return Reject({"private-execution-follow-replay-expired", ERROR_NOT_FOUND}, LedgerResult::ReplayExpired);
    }

    // 先分配重放记录，之后即使转换失败也不能重用同一票据产生新副作用。
    auto& cached = followHistory_.emplace(*sequence, std::make_pair(request, NativeControlResult{})).first->second.second;
    followSequence_ = *sequence;
    lastFollow_ = NativeExecutionFollowReceipt{request};
    const auto finish = [&](NativeFollowError error, LedgerResult reason) {
        lastFollow_->stage = error.stage;
        lastFollow_->win32Error = error.code;
        lastFollow_->rollbackComplete = error.rollbackComplete;
        if (RefersToLatestStop(request.stop)) latest_->executionFollow = lastFollow_;
        cached = error.code ? Reject({error.stage, error.code}, reason) : Snapshot(latest_);
        cached.executionFollow = lastFollow_; // 拒绝回执仍返回本次请求，但不污染其它事件的Query。
        if (!error.rollbackComplete)
        {
            cached.status = NativeControlStatus::RecoveryRequired;
        }
        // 原请求回执随owner保留；后续请求不能令早期幂等重放失效。
        return cached;
    };
    if (!breakpoint_ || !attached_ || closing_ || breakpoint_->retire || breakpoint_->executionPage || !event_ || !latest_ ||
        failedContinueSerial_ == eventSerial_ || step_.Running() || step_.HasResources())
    {
        return finish({"private-execution-follow-owner-unavailable", ERROR_INVALID_STATE}, LedgerResult::InvalidTransition);
    }
    auto& bp = *breakpoint_; // 所有修改均针对原绑定，不重新解析后另造owner。
    const auto current = Snapshot(latest_); // 授权、成员和原写入命中来自同一次真实停止。
    if (const auto verified = VerifyBoundSite(); verified)
        return finish({verified.stage, verified.code}, LedgerResult::InvalidEvidence);
    const auto* frozen = bp.explicitSite ? &bp.explicitSite->site :
        bp.writeExecutionCandidate ? &bp.writeExecutionCandidate->site : nullptr; // 两类候选都保持原地址身份。
    if (const auto error = ValidateNativeExecutionFollow(owner_, request, current, frozen); error.code)
    {
        return finish(error, LedgerResult::InvalidEvidence);
    }
    const auto verifyFollowSite = [&] {
        return bp.explicitSite ? VerifyNativeExplicitMemorySite(process_.Get(), *bp.explicitSite, 0) :
            VerifyNativePrivateExecutionSite(process_.Get(), *bp.writeExecutionCandidate);
    }; // 明确地址验证执行资格，RWX属性仍须与原写绑定完全相同。
    if (const auto error = verifyFollowSite())
    {
        RetireBreakpoint({"private-execution-follow-selector-or-region-changed", error});
        return finish({"private-execution-follow-selector-or-region-changed", error}, LedgerResult::IdentityMismatch);
    }
    std::vector<NativeFollowThread> threads; // 借用所有已登记槽，事务模块负责全部预读及回滚。
    threads.reserve(bp.slots.size());
    for (auto& [tid, slot] : bp.slots)
    {
        (void)tid;
        threads.push_back({slot.thread.Get(), &slot.followState});
    }
    auto selected = current;
    std::erase_if(selected.frozenThreads, [&](const auto& thread) {
        return ThreadExcluded(thread.tid, thread.creationTime) || (bp.request.monitoredTid &&
            (thread.tid != bp.request.monitoredTid || thread.creationTime != bp.request.monitoredThreadCreation));
    });
    if (const auto error = ValidateNativeFollowThreads(selected, threads); error.code)
    {
        return finish(error, LedgerResult::IdentityMismatch);
    }
    const auto switched = SwitchNativeWriteToExecution(threads, bp.binding.address, bp.debugControl,
        process_.Get(), bp.writeExecutionCandidate ? &*bp.writeExecutionCandidate : nullptr,
        bp.explicitSite ? &*bp.explicitSite : nullptr); // 无Continue副作用，Set前后均验证冻结映射。
    if (switched.code)
    {
        if (verifyFollowSite())
        {
            RetireBreakpoint({"private-execution-follow-selector-or-region-changed", ERROR_INVALID_ADDRESS});
        }
        if (!switched.rollbackComplete)
        {
            RetireBreakpoint({switched.stage, switched.code}); // 持有原事件，禁止再次转换或继续旧业务。
            RequireRecovery({switched.stage, switched.code}); // Close按每线程恢复预期继续清账。
        }
        return finish(switched, LedgerResult::InvalidTransition);
    }
    if (!bp.explicitSite) bp.privateExecution = bp.writeExecutionCandidate;
    bp.binding.writeWatchBytes = 0;
    bp.binding.executePointerExport = !bp.explicitSite; // 该字段只描述指针模式，明确地址不冒充selector。
    bp.binding.privateExecutionFollowAvailable = false;
    bp.debugControl = kDr0Local; // 新线程随后由原EnrollThread安装同址执行类型。
    bp.binding.stage = "private-execution-follow-converted";
    if (const auto error = AdmitPageMappings(request.stop.requestId, request.stop.expectedStateRevision); error) {
        CloseMappingAdmission();
        RetireBreakpoint(error);
        RequireRecovery(error);
        return finish({error.stage, error.code, false}, LedgerResult::InvalidTransition);
    }
    latest_->outcome = {bp.binding.stage, ERROR_SUCCESS};
    lastFollow_->converted = true; // 原hit.dataChange和origin仍然保留，不能生成执行证据。
    return finish({}, LedgerResult::Applied);
}

// 在原真实Held内提交精确映像DR0事务，原事件、原暂停和释放流水均保持独立。
NativeControlResult NativeDebugOwner::Impl::FollowImageExecution(const NativeImageExecutionRequest& request)
{
    constexpr std::string_view prefix = "image-"; // 复用严格正整数解析，但保持独立请求命名空间。
    const auto sequence = request.stop.requestId.starts_with(prefix)
        ? NativeExecutionFollowSequence(std::string_view(request.stop.requestId).substr(prefix.size())) : std::nullopt;
    if (!sequence)
    {
        return Reject({"image-execution-follow-id-required", ERROR_INVALID_PARAMETER}, LedgerResult::InvalidEvidence);
    }
    if (const auto old = imageFollowHistory_.find(*sequence); old != imageFollowHistory_.end())
    {
        if (old->second.first != request)
        {
            return Reject({"image-execution-follow-request-conflict", ERROR_INVALID_DATA}, LedgerResult::Conflict);
        }
        auto replay = old->second.second; // 首次结果保持不变，不用当前绑定替代历史转换。
        replay.ledgerResult = LedgerResult::Duplicate;
        return replay;
    }
    if (*sequence <= imageFollowSequence_)
    {
        return Reject({"image-execution-follow-replay-expired", ERROR_NOT_FOUND}, LedgerResult::ReplayExpired);
    }
    auto& cached = imageFollowHistory_.emplace(*sequence,
        std::make_pair(request, NativeControlResult{})).first->second.second; // 任何Set前先分配重放位置。
    imageFollowSequence_ = *sequence;
    lastImageFollow_ = NativeImageExecutionReceipt{request};
    const auto finish = [&](NativeFollowError error, LedgerResult reason) { // 首错及回滚完整性都进入原回执。
        lastImageFollow_->stage = error.stage;
        lastImageFollow_->win32Error = error.code;
        lastImageFollow_->rollbackComplete = error.rollbackComplete;
        if (RefersToLatestStop(request.stop)) latest_->imageExecutionFollow = lastImageFollow_;
        cached = error.code ? Reject({error.stage, error.code}, reason) : Snapshot(latest_);
        cached.imageExecutionFollow = lastImageFollow_;
        if (!error.rollbackComplete)
        {
            cached.status = NativeControlStatus::RecoveryRequired;
        }
        // 原转换回执随owner保留，不让后来转换改变早期请求的重放资格。
        return cached;
    };
    if (!breakpoint_ || !attached_ || closing_ || breakpoint_->retire || !latest_ || !event_ ||
        failedContinueSerial_ == eventSerial_ || step_.Running() || step_.HasResources())
    {
        return finish({"image-execution-follow-owner-unavailable", ERROR_INVALID_STATE}, LedgerResult::InvalidTransition);
    }
    auto& bp = *breakpoint_; // 唯一原绑定及其原生恢复账。
    if (bp.request.imageWriteProcess)
        return finish({"image-write-process-execution-follow-not-supported", ERROR_NOT_SUPPORTED},
            LedgerResult::InvalidTransition); // 多范围不能沿用单锚点watch转换后丢掉其它页责任。
    const auto current = Snapshot(latest_); // 只从原owner取得完整Held授权。
    if (bp.observationImagePageBinding && !bp.observationImagePageBinding->address && bp.executionPage &&
        bp.binding.observationOnly && bp.executionPage->Ranges().empty() && !bp.executionPage->OwnsProtection() &&
        NativeDebugThreadEntryHeld(current)) bp.executionPage.reset(); // 等待Hook的空壳不拦原出生首范围事务。
    const auto& stop = request.stop; // 转换不向释放账本提交此票据。
    if (current.breakpoint && current.breakpoint->imageWrite && latest_->imageWrite) {
        lastImageFollow_->sourceImageWriteSequence = current.breakpoint->imageWrite->sequence;
        lastImageFollow_->sourceImageWriteEvent = stop.event;
        lastImageFollow_->sourceImageWriteTid = current.breakpoint->imageWrite->tid;
        lastImageFollow_->sourceImageWriteThreadCreation = current.breakpoint->imageWrite->threadCreation;
    }
    const auto& held = current.responsibility; // 真实原生事件责任。
    if (stop.owner != owner_ || !current.group || current.group->historical ||
        current.group->sampleId != owner_.sampleId || current.group->sessionId != owner_.sessionId ||
        current.group->epoch != owner_.epoch || current.status != NativeControlStatus::Held ||
        current.group->state != GroupState::HeldComplete || !held || held->state != EventState::Held ||
        !current.pending || !current.pending->ledgerOwned || current.pending->continuationIndeterminate ||
        stop.groupId != current.group->groupId || stop.groupId != held->groupId ||
        stop.stopId != held->stopId || stop.event != held->event || stop.event != current.pending->event ||
        stop.event.backendInstanceId != owner_.backendInstanceId ||
        stop.expectedStateRevision != current.group->stateRevision || current.firstRecoveryFailure)
    {
        return finish({"image-execution-follow-stale-held-stop", ERROR_INVALID_DATA}, LedgerResult::StaleRevision);
    }
    lastImageFollow_->previousAddress = bp.binding.address;
    const bool rebindImage = !request.modulePath.empty();
    if ((rebindImage && (request.address || !AbsoluteModulePath(request.modulePath) ||
            request.rva.has_value() == !request.exactExport.empty())) ||
        (!rebindImage && (!request.address || request.rva || !request.exactExport.empty())) ||
        (rebindImage && request.retainExecutionPages))
    {
        return finish({"image-execution-bind-invalid-selector", ERROR_INVALID_PARAMETER}, LedgerResult::InvalidEvidence);
    }
    // CREATE来源独立于原owner先由观察模式还是私有执行页接管。已有私有NX页时
    // 也只给该原线程安装DR0；追加映像NX页会把Agent/CRT启动变成逐指令页推进。
    if (NativeDebugThreadEntryHeld(current) && !rebindImage && request.retainExecutionPages) {
        if (!current.debugThreadEntry || !event_ || event_->dwDebugEventCode != CREATE_THREAD_DEBUG_EVENT)
            return finish({"independent-image-entry-original-create-required", ERROR_INVALID_STATE}, LedgerResult::InvalidEvidence);
        NativeImageSite site;
        const auto resolved = FreezeNativeImageExecutionAddress(process_.Get(), request.address, site);
        if (resolved) return finish({"image-execution-follow-invalid-mapping", resolved}, LedgerResult::InvalidEvidence);
        NativeBreakpointBinding binding; binding.requestId = stop.requestId;
        const auto& source = *current.debugThreadEntry;
        const auto error = InstallIndependentImageEntry(binding, std::move(site), source.thread.tid,
            source.thread.creationTime, true, 0, event_->u.CreateThread.hThread);
        if (error) return finish({error.stage, error.code, !bp.imageEntries.contains(binding.requestId)}, LedgerResult::InvalidTransition);
        bp.binding.stage = "independent-thread-entry-dr0-armed";
        latest_->outcome = {bp.binding.stage, ERROR_SUCCESS}; lastImageFollow_->converted = true;
        return finish({bp.binding.stage, ERROR_SUCCESS}, LedgerResult::Applied);
    }
    if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
        return finish({"wow64-image-conversion-not-supported", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    const bool completedPageWrite = !rebindImage && bp.executionPage && bp.executionPage->WatchesImageWrites() &&
        current.breakpoint && current.breakpoint->imageWrite && current.breakpoint->imageWrite->completed &&
        bp.executionPage->WriteObservation() && bp.executionPage->WriteObservation()->completed &&
        current.breakpoint->imageWrite->sequence == bp.executionPage->WriteObservation()->sequence;
    if (bp.binding.retainedImageWriteWatch)
        return finish({"image-write-follow-already-retains-original-watch", ERROR_BUSY}, LedgerResult::InvalidTransition);
    // 写后页转换和普通映像重绑均在原Held内；未完成写、NX范围仍保留原责任。
    const bool replaceImageSite = rebindImage && bp.imageExecution && !bp.binding.writeWatchBytes;
    const bool appendImageEntry = !rebindImage && bp.executionPage && !bp.executionPage->WatchesImageWrites();
    if ((bp.executionPage && !completedPageWrite && !appendImageEntry) || bp.pageAdvancing || bp.internalPageAdvance || bp.binding.waitingForModule ||
        bp.initialEntryPatched || bp.initialEntryProtectionOwned || bp.initialEntryFlushPending || bp.initialEntryRewindPending ||
        (!bp.binding.observationOnly && !replaceImageSite && !completedPageWrite && !appendImageEntry && (!bp.binding.writeWatchBytes || !current.breakpointHit ||
            !current.breakpointHit->dataChange)) || bp.binding.imageBindingRevision == UINT64_MAX)
    {
        return finish({"image-execution-follow-single-site-conflict", ERROR_BUSY}, LedgerResult::InvalidTransition);
    }
    if (const auto error = CheckProcessIdentity(process_.Get(), bp.request.target); error)
    {
        return finish({error.stage, error.code}, LedgerResult::IdentityMismatch);
    }
    if (const auto error = VerifyBoundSite(); error)
    {
        return finish({error.stage, error.code}, LedgerResult::IdentityMismatch);
    }
    if (appendImageEntry)
    {
        // 原NX页和新映像入口共同留在本owner；不把私有范围转换成单site后丢失监控。
        // 一次性冷入口消费后，空页账仍保留而绑定已回到观察态。重新取得页保护前，
        // 必须补齐观察期间新生的强线程；这些scope-only句柄继续由原owner清退。
        if (bp.binding.observationOnly) {
            std::vector<FrozenThread> frozen;
            if (const auto error = CaptureThreads(current.pid, current.processInstanceId, threadIds_, frozen); error)
                return finish({error.stage, error.code}, LedgerResult::IdentityMismatch);
            if (frozen.size() != current.frozenThreads.size() || std::any_of(frozen.begin(), frozen.end(), [&](const auto& thread) {
                return std::none_of(current.frozenThreads.begin(), current.frozenThreads.end(), [&](const auto& original) {
                    return original.tid == thread.member.tid && original.creationTime == thread.member.creationTime &&
                        original.identity == thread.member.identity;
                });
            })) return finish({"image-entry-range-held-members-changed", ERROR_INVALID_DATA}, LedgerResult::IdentityMismatch);
            try {
                for (const auto& thread : frozen) {
                    const auto error = native_owner_detail::EnrollNativeBreakpointThread(bp.slots,
                        bp.request.target.pid, thread.member.tid, thread.handle.Get(), bp.binding.address,
                        0, breakpointMembershipRevision_, true);
                    bp.binding.enrolledThreads = bp.slots.size();
                    if (error) return finish({error.stage, error.code}, LedgerResult::InvalidTransition);
                }
            } catch (const std::bad_alloc&) {
                bp.binding.enrolledThreads = bp.slots.size();
                return finish({"image-entry-range-thread-allocation-failed", ERROR_NOT_ENOUGH_MEMORY}, LedgerResult::Capacity);
            }
            if (bp.slots.empty())
                return finish({"image-entry-range-no-live-threads", ERROR_NOT_FOUND}, LedgerResult::InvalidEvidence);
        }
        MEMORY_BASIC_INFORMATION region{};
        if (VirtualQueryEx(process_.Get(), reinterpret_cast<const void*>(request.address), &region, sizeof(region)) != sizeof(region) ||
            region.State != MEM_COMMIT || region.Type != MEM_IMAGE || (region.Protect & PAGE_GUARD))
            return finish({"image-entry-range-invalid-mapping", ERROR_INVALID_ADDRESS}, LedgerResult::InvalidEvidence);
        const auto base = reinterpret_cast<std::uint64_t>(region.BaseAddress);
        if (request.address < base || request.address - base >= region.RegionSize)
            return finish({"image-entry-range-invalid-address", ERROR_INVALID_ADDRESS}, LedgerResult::InvalidEvidence);
        try
        {
            auto ranges = bp.binding.executionRanges; // 分配完成后才取得新的保护责任。
            ranges.reserve(ranges.size() + 1);
            std::vector<std::uint8_t> bytes((std::min)(std::size_t{16}, region.RegionSize - (request.address - base)));
            SIZE_T read = 0;
            if (!ReadProcessMemory(process_.Get(), reinterpret_cast<const void*>(request.address), bytes.data(), bytes.size(), &read) ||
                read != bytes.size())
                return finish({"image-entry-range-read-failed", ERROR_PARTIAL_COPY}, LedgerResult::InvalidEvidence);
            ranges.push_back({request.address & ~std::uint64_t{4095}, 4096,
                reinterpret_cast<std::uint64_t>(region.AllocationBase), request.address, bp.binding.imageBindingRevision + 1, bytes,
                MEM_IMAGE});
            bool rollback = true;
            const auto error = bp.executionPage->AddImageEntry(process_.Get(), request.address,
                bp.binding.imageBindingRevision + 1, bytes, rollback, nullptr,
                bp.automaticObservationOrigin && NativeDebugThreadEntryHeld(current));
            if (error)
            {
                if (!rollback) { RetireBreakpoint({"image-entry-range-rollback-pending", error}); RequireRecovery({"image-entry-range-rollback-pending", error}); }
                return finish({"image-entry-range-add-failed", error, rollback}, LedgerResult::InvalidTransition);
            }
            bp.binding.executionRanges = std::move(ranges);
            bp.binding.observationOnly = false; // AddImageEntry已真实取得NX责任；发布态须与页账一致，不能再跳过同伴覆盖。
            bp.binding.enrolledThreads = bp.slots.size();
            ++bp.binding.imageBindingRevision;
            bp.binding.stage = "image-entry-range-added";
            if (const auto admitted = AdmitPageMappings(stop.requestId, stop.expectedStateRevision); admitted) {
                CloseMappingAdmission();
                RetireBreakpoint(admitted);
                RequireRecovery(admitted);
                return finish({admitted.stage, admitted.code, false}, LedgerResult::InvalidTransition);
            }
            latest_->outcome = {bp.binding.stage, ERROR_SUCCESS};
            lastImageFollow_->converted = true;
            return finish({bp.binding.stage, ERROR_SUCCESS}, LedgerResult::Applied);
        }
        catch (const std::bad_alloc&)
        {
            return finish({"image-entry-range-allocation-failed", ERROR_NOT_ENOUGH_MEMORY}, LedgerResult::Capacity);
        }
    }
    NativeImageSite site; // 精确地址自身的映像身份，不采用写入基址或PE头推测。
    const auto siteError = rebindImage
        ? ResolveNativeImageSite(process_.Get(), current.pid, request.modulePath, request.rva, request.exactExport, site)
        : FreezeNativeImageExecutionAddress(process_.Get(), request.address, site);
    if (siteError)
    {
        return finish({"image-execution-follow-invalid-mapping", siteError}, LedgerResult::InvalidEvidence);
    }
    auto binding = bp.binding; // 成功前只改草稿，原绑定和原hit均保留。
    const auto available = site.regionBytes - (site.address - site.regionBase); // 字节读取不跨出冻结区域。
    binding.imageEntryBytes.resize((std::min)(std::size_t{16}, available));
    SIZE_T read = 0; // 入口字节必须完整可读，否则保留旧site。
    if (!ReadProcessMemory(process_.Get(), reinterpret_cast<const void*>(site.address),
        binding.imageEntryBytes.data(), binding.imageEntryBytes.size(), &read))
    {
        const auto error = GetLastError(); // 未开始安装，保持原绑定及精确读取错误。
        return finish({"image-execution-follow-entry-read-failed", error ? error : ERROR_PARTIAL_COPY}, LedgerResult::InvalidEvidence);
    }
    if (read != binding.imageEntryBytes.size())
    {
        return finish({"image-execution-follow-entry-read-failed", ERROR_PARTIAL_COPY}, LedgerResult::InvalidEvidence);
    }
    NativeFollowError converted; // 首次原生安装失败及回滚完整性。
    std::shared_ptr<const NativeImageWriteFollowSource> completedWriteSource;
    // 转换副作用前准备原来源，成功后仅共享不可变对象；非写后重绑清除旧关联。
    binding.imageWriteFollow.reset();
    if (completedPageWrite) {
        try {
            binding.retainedImageWriteWatch = std::make_shared<const NativeImageWriteWatch>(NativeImageWriteWatch{
                bp.binding.address, bp.binding.rangeBytes, bp.binding.allocationBase,
                bp.binding.regionBase, bp.binding.regionBytes, bp.binding.regionProtection});
            auto source = std::make_shared<NativeImageWriteFollowSource>();
            source->receipt = *lastImageFollow_;
            source->receipt.converted = true;
            source->bindingRequestId = binding.requestId;
            source->bindingRevision = binding.imageBindingRevision + 1;
            source->entryAddress = site.address;
            source->pid = current.pid;
            source->processCreationTime = current.processCreationTime;
            source->processInstanceId = current.processInstanceId;
            completedWriteSource = std::move(source);
        } catch (const std::bad_alloc&) {
            return finish({"image-write-follow-source-allocation-failed", ERROR_NOT_ENOUGH_MEMORY}, LedgerResult::Capacity);
        }
    }
    if (completedPageWrite)
    {
        converted = FollowCompletedImageWrite(current, site, binding.imageEntryBytes);
    }
    else if (bp.binding.observationOnly)
    {
        const bool pageObserver = request.retainExecutionPages && !rebindImage;
        if (!bp.slots.empty())
        {
            return finish({"image-execution-follow-observer-slot-conflict", ERROR_BUSY}, LedgerResult::InvalidTransition);
        }
        std::vector<FrozenThread> frozen; // 当前真实Held内重取强句柄，并与原停止组逐项对账。
        if (const auto error = CaptureThreads(current.pid, current.processInstanceId, threadIds_, frozen); error)
        {
            return finish({error.stage, error.code}, LedgerResult::IdentityMismatch);
        }
        if (frozen.size() != current.frozenThreads.size() || std::any_of(frozen.begin(), frozen.end(), [&](const auto& thread) {
            return std::none_of(current.frozenThreads.begin(), current.frozenThreads.end(), [&](const auto& original) {
                return original.tid == thread.member.tid && original.creationTime == thread.member.creationTime &&
                    original.identity == thread.member.identity;
            });
        }))
        {
            return finish({"image-execution-follow-held-members-changed", ERROR_INVALID_DATA}, LedgerResult::IdentityMismatch);
        }
        try
        {
            for (const auto& member : frozen)
            {
                if (ThreadExcluded(member.member.tid, member.member.creationTime)) continue;
                if (bp.request.monitoredTid && (member.member.tid != bp.request.monitoredTid ||
                    member.member.creationTime != bp.request.monitoredThreadCreation))
                {
                    continue;
                }
                const auto error = native_owner_detail::EnrollNativeBreakpointThread(bp.slots,
                    bp.request.target.pid, member.member.tid, member.handle.Get(), site.address,
                    pageObserver ? 0 : kDr0Local, breakpointMembershipRevision_, pageObserver);
                if (error)
                {
                    converted = {error.stage, error.code};
                    break;
                }
            }
        }
        catch (const std::bad_alloc&)
        {
            converted = {"image-execution-follow-slot-allocation-failed", ERROR_NOT_ENOUGH_MEMORY}; // 部分安装也走同一回滚。
        }
        for (auto& [tid, slot] : bp.slots)
        {
            (void)tid;
            slot.followState.alternateAddress = site.address; // 提交前失败时Close仍可按新地址归还槽。
        }
        if (!converted.code && bp.slots.empty())
        {
            converted = {"image-execution-follow-no-selected-thread", ERROR_NOT_FOUND};
        }
        if (pageObserver)
        {
            if (!converted.code)
            {
                try
                {
                    const auto pageBase = std::uint64_t{site.address} & ~std::uint64_t{4095};
                    binding.executionRanges.push_back({pageBase, 4096, site.allocationBase, site.address,
                        binding.imageBindingRevision + 1, binding.imageEntryBytes, MEM_IMAGE});
                    binding.memoryType = MEM_IMAGE; // 首映像目录及初始绑定使用同一真实映像类型。
                    binding.moduleBase = site.base;
                    binding.address = site.address;
                    binding.rva = site.rva;
                    binding.allocationBase = site.allocationBase;
                    binding.allocationProtection = site.allocationProtection;
                    binding.regionBase = site.regionBase;
                    binding.regionBytes = site.regionBytes;
                    binding.regionProtection = site.regionProtection;
                    binding.rangeBytes = 4096;
                    binding.observationOnly = false;
                    binding.explicitImageAddress = true;
                    binding.enrolledThreads = bp.slots.size();
                    ++binding.imageBindingRevision;
                    binding.stage = "image-execution-pages-first-installed";
                    binding.win32Error = ERROR_SUCCESS;
                    bp.executionPage.emplace(); // 保护副作用之前把对象放进原owner，失败仍可Close恢复。
                    bool rollback = true;
                    const auto error = bp.executionPage->AddImageEntry(process_.Get(), site.address,
                        binding.imageBindingRevision, binding.imageEntryBytes, rollback, nullptr,
                        bp.automaticObservationOrigin && NativeDebugThreadEntryHeld(current));
                    if (error) converted = {"image-execution-pages-first-install-failed", error, rollback};
                }
                catch (const std::bad_alloc&)
                {
                    converted = {"image-execution-pages-first-allocation-failed", ERROR_NOT_ENOUGH_MEMORY};
                }
            }
            if (converted.code)
            {
                if (bp.executionPage && bp.executionPage->OwnsProtection()) {
                    const auto restored = bp.executionPage->Restore(process_.Get());
                    converted.rollbackComplete = !restored && !bp.executionPage->OwnsProtection();
                }
                if (converted.rollbackComplete) { bp.executionPage.reset(); bp.slots.clear(); }
                else {
                    RetireBreakpoint({converted.stage, converted.code});
                    RequireRecovery({converted.stage, converted.code});
                }
                return finish(converted, LedgerResult::InvalidTransition);
            }
            // 首映像入口与后续映像/私有范围复用同一个页目录，不占单个DR0站点。
            bp.binding = std::move(binding);
            bp.imageExecution.reset();
            bp.debugControl = 0;
            if (const auto admitted = AdmitPageMappings(stop.requestId, stop.expectedStateRevision); admitted) {
                CloseMappingAdmission();
                RetireBreakpoint(admitted);
                RequireRecovery(admitted);
                return finish({admitted.stage, admitted.code, false}, LedgerResult::InvalidTransition);
            }
            latest_->outcome = {bp.binding.stage, ERROR_SUCCESS};
            lastImageFollow_->converted = true;
            return finish({}, LedgerResult::Applied);
        }
        std::array<std::uint8_t, 16> observed{}; // 安装后再次核对映射和有限入口字节。
        if (!converted.code && (VerifyNativeImageExecutionSite(process_.Get(), site) ||
            !ReadProcessMemory(process_.Get(), reinterpret_cast<const void*>(site.address), observed.data(),
                binding.imageEntryBytes.size(), &read) || read != binding.imageEntryBytes.size() ||
            !std::equal(binding.imageEntryBytes.begin(), binding.imageEntryBytes.end(), observed.begin())))
        {
            converted = {"image-execution-follow-entry-changed", ERROR_INVALID_DATA};
        }
        if (converted.code)
        {
            const auto rollback = native_owner_detail::RestoreNativeBreakpointThreads(bp.slots, site.address); // 原槽恢复器逐项保留未确认责任。
            converted.rollbackComplete = !rollback && bp.slots.empty();
        }
    }
    else
    {
        std::vector<NativeFollowThread> threads; // 原写槽逐线程恢复预期随事务保留。
        threads.reserve(bp.slots.size());
        for (auto& [tid, slot] : bp.slots)
        {
            (void)tid;
            threads.push_back({slot.thread.Get(), &slot.followState});
        }
        auto selected = current; // 指定TID模式只核对原选定强线程，不扩大监控范围。
        std::erase_if(selected.frozenThreads, [&](const auto& thread) {
            return ThreadExcluded(thread.tid, thread.creationTime);
        });
        if (bp.request.monitoredTid)
        {
            std::erase_if(selected.frozenThreads, [&](const auto& thread) {
                return thread.tid != bp.request.monitoredTid || thread.creationTime != bp.request.monitoredThreadCreation;
            });
        }
        if (const auto error = ValidateNativeFollowThreads(selected, threads); error.code)
        {
            return finish(error, LedgerResult::IdentityMismatch);
        }
        converted = SwitchNativeWriteToImageExecution(threads, bp.binding.address, bp.debugControl,
            process_.Get(), site, binding.imageEntryBytes); // 失败回滚旧地址和类型，不消费停点。
    }
    if (converted.code)
    {
        if (!converted.rollbackComplete)
        {
            RetireBreakpoint({converted.stage, converted.code});
            RequireRecovery({converted.stage, converted.code});
        }
        return finish(converted, LedgerResult::InvalidTransition);
    }
    binding.address = site.address;
    binding.moduleBase = site.base;
    binding.rva = site.rva;
    binding.allocationBase = site.allocationBase;
    binding.regionBase = site.regionBase;
    binding.regionBytes = site.regionBytes;
    binding.regionProtection = site.regionProtection;
    binding.allocationProtection = site.allocationProtection;
    binding.memoryType = MEM_IMAGE; // 本分支仅由已核验精确映像转换进入。
    binding.writeWatchBytes = 0;
    binding.rangeBytes = 0;
    if (!completedPageWrite) binding.executionRanges.clear();
    binding.imageWritePages = completedPageWrite;
    binding.pointerExportAddress = 0;
    binding.executePointerExport = false;
    binding.explicitPrivateAddress = false;
    binding.privateExecutionFollowAvailable = false;
    binding.observationOnly = false;
    binding.explicitImageAddress = true;
    binding.imageSha256.reset(); // 原选择器文件的SHA不能认证新的执行映像。
    ++binding.imageBindingRevision;
    binding.enrolledThreads = bp.slots.size();
    binding.stage = rebindImage ? "image-execution-bind-converted" : "image-execution-follow-converted";
    bp.binding = std::move(binding); // 所有槽和字节核验完成后一次发布新绑定。
    bp.imageExecution = site;
    bp.privateExecution.reset();
    bp.explicitSite.reset();
    bp.writeExecutionCandidate.reset();
    // 原Arm请求保持冻结；后续登记按已提交binding选择模式，原请求重放仍可幂等核对。
    bp.debugControl = kDr0Local;
    bp.installed = true;
    for (auto& [tid, slot] : bp.slots)
    {
        (void)tid;
        slot.followState.alternateAddress.reset();
    }
    if (const auto admitted = AdmitPageMappings(stop.requestId, stop.expectedStateRevision); admitted) {
        CloseMappingAdmission();
        RetireBreakpoint(admitted);
        RequireRecovery(admitted);
        return finish({admitted.stage, admitted.code, false}, LedgerResult::InvalidTransition);
    }
    if (completedPageWrite) {
        const NativeMappingSpan exact{site.address, 1};
        const auto existing = mappings_->Current(*mappingIdentity_, exact);
        if (existing.executionAuthorized && bp.executionPage->HasMappingGeneration(exact, existing.generation)) {
            bp.binding.mappingGeneration = existing.generation;
            bp.binding.mappingRange = exact;
            for (const auto& admitted : mappings_->AdmissionHistory())
                if (admitted.generation == existing.generation) {
                    bp.binding.mappingAllocationExtent = admitted.fact.allocationExtent; break;
                }
        } else if (const auto admitted = AdmitMapping(exact, stop.requestId, stop.expectedStateRevision, true); admitted) {
            CloseMappingAdmission(); RetireBreakpoint(admitted); RequireRecovery(admitted);
            return finish({admitted.stage, admitted.code, false}, LedgerResult::InvalidTransition);
        }
    }
    latest_->outcome = {bp.binding.stage, ERROR_SUCCESS};
    lastImageFollow_->converted = true;
    bp.binding.imageWriteFollow = std::move(completedWriteSource); // 所有安装及准入成功才发布来源。
    if (completedPageWrite && !RecordImageWriteContinuity(NativeImageWriteContinuityKind::FollowInstalled,
        "image-write-follow-installed-original-watch-retained")) {
        RetireBreakpoint({"image-write-follow-record-lost", ERROR_NOT_ENOUGH_MEMORY});
        RequireRecovery({"image-write-follow-record-lost", ERROR_NOT_ENOUGH_MEMORY});
        return finish({"image-write-follow-record-lost", ERROR_NOT_ENOUGH_MEMORY, false}, LedgerResult::Capacity);
    }
    return finish({bp.binding.stage, ERROR_SUCCESS}, LedgerResult::Applied);
}

NativeFollowError NativeDebugOwner::Impl::FollowCompletedImageWrite(const NativeControlResult& current,
    NativeImageSite& site, const std::vector<std::uint8_t>& entryBytes) {
    auto& bp = *breakpoint_;
    if (!bp.executionPage || !bp.executionPage->WatchesImageWrites() || bp.binding.retainedImageWriteWatch)
        return {"image-page-follow-original-watch-required", ERROR_INVALID_STATE};
    auto selected = current;
    std::erase_if(selected.frozenThreads, [&](const auto& member) {
        return ThreadExcluded(member.tid, member.creationTime) || (bp.request.monitoredTid &&
            (member.tid != bp.request.monitoredTid || member.creationTime != bp.request.monitoredThreadCreation));
    });
    std::vector<NativeFollowThread> threads;
    threads.reserve(selected.frozenThreads.size());
    for (auto& [tid, slot] : bp.slots) {
        if (!slot.scopeOnly || slot.scopeSuspendOwned)
            return {"image-page-follow-thread-resources-pending", ERROR_INVALID_STATE};
        // 页窗口需要覆盖全进程同伴；精确DR转换只接纳原监控范围内的线程。
        if (std::none_of(selected.frozenThreads.begin(), selected.frozenThreads.end(),
            [&](const auto& member) { return member.tid == tid; })) continue;
        threads.push_back({slot.thread.Get(), &slot.followState});
    }
    if (const auto error = ValidateNativeFollowThreads(selected, threads); error.code) return error;
    native_owner_detail::NativeDebugSlots installed; // 独立暂存DR恢复账，成功前不改原页线程目录。
    const auto adopt = [&] {
        // Only replace selected nodes. Scope-only peers still belong to the original write window.
        while (!installed.empty()) {
            auto node = installed.extract(installed.begin());
            node.mapped().followState.alternateAddress = site.address;
            bp.slots.erase(node.key());
            bp.slots.insert(std::move(node));
        }
    };
    const auto rollback = [&](NativeFollowError failure) {
        const auto restored = native_owner_detail::RestoreNativeBreakpointThreads(installed, site.address);
        if (restored || !installed.empty()) {
            failure.rollbackComplete = false;
            adopt();
        }
        // Original protections remain owned; failed DR setup cannot lose their restoration debt.
        return failure;
    };
    try {
        for (const auto& member : selected.frozenThreads) {
            const auto original = bp.slots.find(member.tid);
            if (original == bp.slots.end())
                return rollback({"image-page-follow-thread-missing", ERROR_INVALID_HANDLE});
            if (const auto error = native_owner_detail::EnrollNativeBreakpointThread(installed, current.pid,
                member.tid, original->second.thread.Get(), site.address, kDr0Local,
                breakpointMembershipRevision_, false); error)
                return rollback({error.stage, error.code});
        }
    } catch (const std::bad_alloc&) {
        return rollback({"image-page-follow-slot-allocation-failed", ERROR_NOT_ENOUGH_MEMORY});
    } catch (const std::length_error&) {
        return rollback({"image-page-follow-slot-capacity-failed", ERROR_ARITHMETIC_OVERFLOW});
    }
    if (installed.empty()) return rollback({"image-page-follow-no-live-threads", ERROR_NOT_FOUND});
    if (const auto error = bp.executionPage->Verify(process_.Get()))
        return rollback({"image-page-follow-original-watch-changed", error});
    if (const auto error = VerifyNativeImageExecutionSite(process_.Get(), site))
        return rollback({"image-page-follow-entry-mapping-changed", error});
    std::array<std::uint8_t, 16> observed{};
    SIZE_T read = 0;
    if (entryBytes.empty() || entryBytes.size() > observed.size() ||
        !ReadProcessMemory(process_.Get(), reinterpret_cast<const void*>(site.address), observed.data(), entryBytes.size(), &read) ||
        read != entryBytes.size() || !std::equal(entryBytes.begin(), entryBytes.end(), observed.begin()))
        return rollback({"image-page-follow-entry-bytes-changed", ERROR_INVALID_DATA});
    adopt();
    return {};
}

NativeError NativeDebugOwner::Impl::EnrollImageWriteFollowThread(DWORD tid, HANDLE eventThread) {
    auto& bp = *breakpoint_;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!eventThread || GetThreadId(eventThread) != tid || GetProcessIdOfThread(eventThread) != bp.request.target.pid ||
        !GetThreadTimes(eventThread, &created, &exited, &kernel, &user))
        return {"image-follow-thread-object-required", ERROR_INVALID_HANDLE};
    const auto creation = FileTime(created);
    const bool selected = !bp.helperThreads.Contains(eventThread) && !ThreadExcluded(tid, creation) && (!bp.request.monitoredTid ||
        (tid == bp.request.monitoredTid && creation == bp.request.monitoredThreadCreation));
    auto found = bp.slots.find(tid);
    if (found != bp.slots.end() && !CompareObjectHandles(eventThread, found->second.thread.Get()))
        return {"image-follow-thread-object-conflict", ERROR_INVALID_DATA};
    if (!selected && found != bp.slots.end() && !found->second.scopeOnly) {
        if (!event_ || step_.Running() || step_.HasResources() || bp.pageAdvancing)
            return {"image-follow-thread-scope-resources-pending", ERROR_BUSY};
        if (const auto error = native_owner_detail::RestoreNativeBreakpointThreads(bp.slots, bp.binding.address, tid); error)
            return error;
        found = bp.slots.end();
    }
    if (selected && found != bp.slots.end() && found->second.scopeOnly) {
        if (found->second.scopeSuspendOwned)
            return {"image-follow-thread-scope-suspend-pending", ERROR_BUSY};
        native_owner_detail::NativeDebugSlots installed;
        const auto error = native_owner_detail::EnrollNativeBreakpointThread(installed, bp.request.target.pid, tid,
            eventThread, bp.binding.address, bp.debugControl, breakpointMembershipRevision_, false);
        // Failed Set/readback can still own a real DR restoration debt in the original owner.
        if (!installed.empty()) {
            auto node = installed.extract(installed.begin());
            bp.slots.erase(tid);
            bp.slots.insert(std::move(node));
        }
        bp.binding.enrolledThreads = bp.slots.size();
        return error;
    }
    const auto error = native_owner_detail::EnrollNativeBreakpointThread(bp.slots, bp.request.target.pid, tid,
        eventThread, bp.binding.address, bp.debugControl, breakpointMembershipRevision_, !selected);
    bp.binding.enrolledThreads = bp.slots.size();
    return error;
}

NativeError NativeDebugOwner::Impl::VerifyImageWriteFollowSite(NativeImageEntryRead* entryRead) {
    auto& bp = *breakpoint_;
    if (!bp.executionPage || !bp.executionPage->WatchesImageWrites() || !bp.imageExecution ||
        !bp.binding.retainedImageWriteWatch || singleMappingRevoked_)
        return {"image-follow-original-watch-unavailable", ERROR_INVALID_STATE};
    if (const auto error = VerifyExecutionPages()) {
        (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::MappingInvalidated,
            "image-follow-original-write-watch-verification-rejected", error);
        return {"image-follow-write-pages-changed", error};
    }
    if (mappings_ && bp.binding.mappingGeneration &&
        !mappings_->Check(*mappingIdentity_, bp.binding.mappingGeneration, bp.binding.mappingRange).executionAuthorized)
        return {"image-follow-entry-generation-retired", ERROR_INVALID_STATE};
    const auto& original = *bp.imageExecution;
    const auto queryBegin = ReadQpc();
    MEMORY_BASIC_INFORMATION current{};
    if (VirtualQueryEx(process_.Get(), reinterpret_cast<const void*>(original.address), &current, sizeof(current)) != sizeof(current))
        return WinError("image-follow-query-entry");
    const auto queryEnd = ReadQpc();
    const auto protection = current.Protect & 0xff;
    const bool executable = protection == PAGE_EXECUTE || protection == PAGE_EXECUTE_READ ||
        protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
    if (current.State != MEM_COMMIT || current.Type != MEM_IMAGE || !executable || (current.Protect & PAGE_GUARD) ||
        reinterpret_cast<std::uintptr_t>(current.AllocationBase) != original.allocationBase ||
        current.AllocationProtect != original.allocationProtection) {
        // An entry outside the original write pages loses its qualification independently.
        singleMappingRevoked_ = true;
        if (latest_ && latest_->hit && latest_->hit->mappingGeneration == bp.binding.mappingGeneration)
            latest_->hitMappingRevoked = true;
        (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::MappingInvalidated,
            "image-follow-entry-query-invalidated", ERROR_INVALID_ADDRESS);
        const auto base = reinterpret_cast<std::uint64_t>(current.BaseAddress);
        if (current.State == MEM_FREE && original.address >= base && current.RegionSize &&
            original.address - base < current.RegionSize && mappings_ && mappingIdentity_) {
            if (mappingQuerySequence_ == UINT64_MAX) {
                CloseMappingAdmission(); return {"mapping-query-sequence-overflow", ERROR_ARITHMETIC_OVERFLOW};
            }
            NativeMappingLifecycleFact fact;
            fact.identity = *mappingIdentity_;
            fact.kind = NativeMappingLifecycleKind::Decommit;
            fact.actualRange = bp.binding.mappingRange;
            NativeMappingOwnerLocalCoordinate coordinate;
            coordinate.event = {owner_.backendInstanceId, eventSerial_};
            coordinate.querySequence = ++mappingQuerySequence_;
            if (queryBegin && queryEnd && *queryBegin <= *queryEnd)
                coordinate.queryInterval = Ksword::BehaviorAnalysis::Detection::FactTime{owner_.backendInstanceId, *queryBegin, *queryEnd};
            fact.evidence = std::move(coordinate);
            fact.trust = NativeMappingOwnerLocalTrust::Verified;
            fact.outcome = Ksword::BehaviorAnalysis::Detection::Outcome::Succeeded;
            ArchiveMappingQuery(fact, {base, current.RegionSize}, sizeof(current), true, queryBegin, queryEnd);
            try { (void)mappings_->Observe(fact); }
            catch (const std::bad_alloc&) { CloseMappingAdmission(); }
            catch (const std::length_error&) { CloseMappingAdmission(); }
        }
        return {"image-follow-entry-mapping-changed", ERROR_INVALID_ADDRESS};
    }
    // Write-page protections stay in the original page ledger; no new page is acquired here.
    if (!bp.executionPage->Contains(original.address) && current.Protect != original.regionProtection) {
        singleMappingRevoked_ = true;
        (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::MappingInvalidated,
            "image-follow-entry-protection-verification-rejected", ERROR_INVALID_DATA);
        return {"image-follow-entry-protection-changed", ERROR_INVALID_DATA};
    }
    const auto base = reinterpret_cast<std::uint64_t>(current.BaseAddress);
    if (!current.RegionSize || original.address < base || original.address - base >= current.RegionSize)
        return {"image-follow-entry-region-invalid", ERROR_INVALID_DATA};
    if (entryRead) {
        const auto requested = bp.binding.imageEntryBytes.size();
        std::array<std::uint8_t, 16> bytes{};
        SIZE_T transferred = 0;
        // Current bytes, short reads and failures remain observations independent of the old baseline.
        ReadImageEntry(process_.Get(), original.address, bytes.data(), requested, transferred, entryRead);
    }
    return {};
}

bool NativeDebugOwner::Impl::RecordImageWriteContinuity(NativeImageWriteContinuityKind kind,
    const char* stage, DWORD error, const NativeImageWriteObservation* write,
    std::shared_ptr<const NativeImageEntryRead> entry) noexcept {
    if (!breakpoint_ || !breakpoint_->binding.imageWriteFollow || !breakpoint_->binding.retainedImageWriteWatch)
        return true;
    try {
        auto& bp = *breakpoint_;
        NativeImageWriteContinuity fact;
        fact.kind = kind;
        fact.source = bp.binding.imageWriteFollow;
        fact.watch = *bp.binding.retainedImageWriteWatch;
        fact.anchor = {owner_.backendInstanceId, eventSerial_};
        fact.eventTid = eventDiagnostic_.tid;
        fact.eventThreadCreation = eventDiagnostic_.exceptionThreadCreationTime;
        if (!fact.eventThreadCreation) {
            const auto slot = bp.slots.find(fact.eventTid);
            FILETIME created{}, exited{}, kernel{}, user{};
            if (slot != bp.slots.end() && GetThreadTimes(slot->second.thread.Get(), &created, &exited, &kernel, &user))
                fact.eventThreadCreation = FileTime(created);
        }
        fact.entry = std::move(entry);
        fact.error = error;
        fact.protectionOwned = bp.executionPage && bp.executionPage->OwnsProtection();
        fact.stepResourcesOwned = step_.HasResources();
        fact.debugSlotsOwned = std::any_of(bp.slots.begin(), bp.slots.end(), [](const auto& item) { return !item.second.scopeOnly; });
        const bool saved = exceptions_.ObserveImageWriteContinuity(eventDiagnostic_, std::move(fact), stage, write);
        if (!saved) CloseMappingAdmission();
        return saved;
    } catch (const std::bad_alloc&) {
        exceptions_.ImageWriteContinuityLost(eventSerial_, ERROR_NOT_ENOUGH_MEMORY);
    } catch (const std::length_error&) {
        exceptions_.ImageWriteContinuityLost(eventSerial_, ERROR_ARITHMETIC_OVERFLOW);
    } catch (...) {
        exceptions_.ImageWriteContinuityLost(eventSerial_, ERROR_INVALID_DATA);
    }
    CloseMappingAdmission();
    return false;
}

NativeControlResult NativeDebugOwner::Impl::AddPrivateExecutionRange(const NativeExecutionRangeRequest& request) {
    if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
        return Reject({"wow64-exception-observation-only", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    if (mappingAdmissionClosed_)
        return Reject({"mapping-admission-resource-closed", ERROR_INVALID_STATE}, LedgerResult::InvalidTransition);
    const bool available = breakpoint_ && attached_ && !closing_ && !breakpoint_->retire &&
        event_ && latest_ && !step_.Running() && !step_.HasResources() && !breakpoint_->pageAdvancing &&
        failedContinueSerial_ != eventSerial_;
    if (available && breakpoint_->observationImagePageBinding && !breakpoint_->observationImagePageBinding->address &&
        breakpoint_->binding.observationOnly && breakpoint_->executionPage && breakpoint_->executionPage->Ranges().empty() &&
        !breakpoint_->executionPage->OwnsProtection()) breakpoint_->executionPage.reset();
    const bool firstRange = available && breakpoint_->binding.observationOnly && !breakpoint_->executionPage &&
        breakpoint_->slots.empty(); // 已显式安装的DR站点绝不借首范围入口改型。
    if (firstRange) breakpoint_->executionPage.emplace(); // 空页对象没有保护副作用，准入仍由原range票据验证。
    auto* page = available && breakpoint_->executionPage ? &*breakpoint_->executionPage : nullptr;
    if (page)
    {
        // 原绑定与回执副本都须在改保护前取得实际下一项目录存储，不再预设64项。
        const auto noCapacity = [&]()
        {
            if (firstRange) breakpoint_->executionPage.reset(); // 尚无保护责任，拒绝仍保留观察绑定。
            auto rejected = Snapshot(latest_); // 保留完整原停点和恢复责任，只拒绝本次追加。
            rejected.status = NativeControlStatus::Rejected;
            rejected.stage = "private-execution-range-binding-allocation-failed";
            rejected.win32Error = ERROR_NOT_ENOUGH_MEMORY;
            rejected.ledgerResult = LedgerResult::Capacity;
            return rejected;
        };
        if (page->Ranges().size() >= breakpoint_->binding.executionRanges.max_size()) return noCapacity();
        try
        {
            breakpoint_->binding.executionRanges.reserve(page->Ranges().size() + 1);
        }
        catch (const std::bad_alloc&)
        {
            return noCapacity();
        }
    }
    auto result = rangeHistory_.Apply(owner_, request, Snapshot(latest_), page, process_.Get(),
        firstRange ? &breakpoint_->slots : nullptr, breakpointMembershipRevision_,
        firstRange ? &breakpoint_->binding : nullptr);
    if (firstRange)
    {
        if (breakpoint_->binding.observationOnly && !page->OwnsProtection())
        {
            breakpoint_->slots.clear(); // 首范围草稿只登记强句柄，没有DR/TF/暂停债。
            breakpoint_->executionPage.reset(); // 已回滚/未写保护时仍是原观察owner，下一新票据可重新请求。
            page = nullptr;
        }
    }
    if (RefersToLatestStop(request.stop) && result.executionRange)
        latest_->executionRange = result.executionRange;
    if (result.ledgerResult != LedgerResult::Duplicate && result.executionRange &&
        result.status == NativeControlStatus::RecoveryRequired) {
        RetireBreakpoint({result.executionRange->stage, result.executionRange->win32Error});
        RequireRecovery({result.executionRange->stage, result.executionRange->win32Error});
    }
    if (page && !firstRange) {
        if (const auto error = SyncMappingRanges()) { RequireRecovery({"mapping-range-publication-failed", error}); }
    }
    if (page && result.executionRange && result.executionRange->added && result.ledgerResult != LedgerResult::Duplicate) {
        if (const auto admitted = AdmitPageMappings(request.stop.requestId, request.stop.expectedStateRevision); admitted) {
            CloseMappingAdmission();
            RetireBreakpoint(admitted);
            RequireRecovery(admitted);
            result.status = NativeControlStatus::RecoveryRequired;
            result.stage = admitted.stage;
            result.win32Error = admitted.code;
            result.executionRange->added = false;
            result.executionRange->rollbackComplete = false; // NX已安装而准入未发布，仍有真实保护恢复责任。
            result.executionRange->stage = admitted.stage;
            result.executionRange->win32Error = admitted.code;
        } else result.breakpoint = breakpoint_->binding;
        if (RefersToLatestStop(request.stop)) latest_->executionRange = result.executionRange;
    }
    if (result.ledgerResult == LedgerResult::Duplicate && result.breakpoint && mappings_) {
        // 原range事务缓存形成于准入之前；只投影同一原请求的历史代，不查当前地址替换旧代。
        for (auto& selected : result.breakpoint->executionRanges) {
            if (selected.mappingGeneration) continue;
            for (const auto& admitted : mappings_->AdmissionHistory()) {
                const auto* original = std::get_if<NativeMappingOwnerLocalCoordinate>(&admitted.fact.evidence);
                if (original && original->requestId == request.stop.requestId && admitted.fact.range ==
                    NativeMappingSpan{selected.base, selected.bytes}) selected.mappingGeneration = admitted.generation;
            }
        }
        result.breakpoint->mappingScope = NativeMappingDecisionScope::OwnerLocal;
    }
    return result; // 原停止记录、账本及事件未修改；重放直接返回首次操作的快照。
}

// 在原调试线程核对同一停止令牌后重设NX；不调用Continue，也不生成第二个停止事件。
NativeControlResult NativeDebugOwner::Impl::RearmPrivateExecutionPages(const OwnerIdentity& owner,
    const NativeControlResult& displayedStop, const NativeImageProtectionRequest* protection) {
    if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
        return Reject({"wow64-exception-observation-only", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    auto current = Snapshot(latest_); // 当前原生事件和账本是唯一可写现场。
    const auto& selected = displayedStop.responsibility; // 调用时冻结的停止责任。
    const auto& live = current.responsibility; // 本线程仍持有的真实停止责任。
    if (owner != owner_ || !selected || !live || !displayedStop.group || !current.group ||
        displayedStop.pid != current.pid || displayedStop.processCreationTime != current.processCreationTime ||
        displayedStop.group->groupId != current.group->groupId ||
        displayedStop.group->stateRevision != current.group->stateRevision ||
        current.group->sampleId != owner_.sampleId || current.group->sessionId != owner_.sessionId ||
        current.group->epoch != owner_.epoch || selected->event != live->event ||
        selected->groupId != live->groupId || selected->stopId != live->stopId ||
        live->event.backendInstanceId != owner_.backendInstanceId) {
        return Reject({"private-execution-rearm-stale-stop", ERROR_INVALID_DATA}, LedgerResult::StaleRevision);
    }
    // 只有完整持有的原NX事件可修改保护；正在执行或清退的owner仍由原恢复流程负责。
    if (closing_ || !breakpoint_ || !breakpoint_->executionPage || breakpoint_->retire ||
        breakpoint_->pageAdvancing || step_.Running() || step_.HasResources() ||
        current.status != NativeControlStatus::Held || !current.attached || current.clean ||
        current.firstRecoveryFailure || current.group->historical || current.group->state != GroupState::HeldComplete ||
        !current.pending || !current.pending->ledgerOwned || current.pending->continuationIndeterminate ||
        current.pending->event != live->event || live->state != EventState::Held ||
        failedContinueSerial_ == eventSerial_) {
        return Reject({"private-execution-rearm-held-stop-required", ERROR_INVALID_STATE}, LedgerResult::InvalidTransition);
    }
    if (const auto error = CheckProcessIdentity(process_.Get(), breakpoint_->request.target); error) {
        return Reject(error, LedgerResult::IdentityMismatch);
    }
    if (protection && (!appliedImageProtection_ || appliedImageProtection_->request != *protection)) {
        if (const auto error = ApplyImageProtectionRequest(*protection); error) {
            RequireRecovery(error); return Snapshot(latest_);
        }
        appliedImageProtection_ = NativeImageProtectionReceipt{*protection,
            {owner_.backendInstanceId, eventSerial_}, {}, ReadQpc()};
    }
    if (const auto error = EnsureExecutionPageArmed(); error) {
        return Reject(error, LedgerResult::InvalidTransition);
    }
    current = Snapshot(latest_);
    current.stage = protection ? "image-protection-pages-rearmed-held" : "private-execution-pages-rearmed-held";
    current.win32Error = ERROR_SUCCESS;
    current.ledgerResult = LedgerResult::Applied;
    return current;
}

NativeError NativeDebugOwner::Impl::ApplyImageProtectionRequest(const NativeImageProtectionRequest& request) {
        const auto* protection = &request;
        auto& bp = *breakpoint_;
        if (!event_ || !attached_ || closing_ || bp.retire || bp.pageAdvancing || step_.Running() || step_.HasResources() ||
            !protection->operationId || !protection->sourcePid || !protection->sourceTid ||
            !protection->sourceCreation || !protection->sourceThreadCreation || !bp.request.imageWriteProcess || !bp.executionPage ||
            !bp.executionPage->WatchesImageWrites() || !imageLoads_ || !imageLoads_->JournalComplete())
            return {"image-protection-owner-unavailable", ERROR_NOT_SUPPORTED};
        const auto& span = protection->range;
        if (!span.base || span.base > UINTPTR_MAX || span.base % 4096 || !span.bytes || span.bytes % 4096 ||
            span.bytes > UINTPTR_MAX - span.base) return {"image-protection-range-invalid", ERROR_INVALID_PARAMETER};
        MEMORY_BASIC_INFORMATION memory{};
        if (VirtualQueryEx(process_.Get(), reinterpret_cast<const void*>(span.base), &memory, sizeof(memory)) != sizeof(memory))
            return WinError("image-protection-query");
        const auto image = reinterpret_cast<std::uint64_t>(memory.AllocationBase);
        const auto load = std::find_if(imageLoads_->Loads().begin(), imageLoads_->Loads().end(), [&](const auto& value) {
            return value.state == NativeImageLoadRecordState::EligibleInObservedStream && value.load.imageBase &&
                *value.load.imageBase == image && (!bp.request.observationOnly || value.load.kind == NativeImageLoadKind::ProcessCreate);
        });
        if (!image || memory.Type != MEM_IMAGE || load == imageLoads_->Loads().end())
            return {"image-protection-outside-selected-images", ERROR_NOT_SUPPORTED};
        if (request.beforeCallRequired && (!request.imageLoadSerial ||
            request.imageLoadSerial != load->load.source.event.serial))
            return {"image-protection-loader-generation-changed", ERROR_INVALID_STATE};
        for (auto cursor = span.base; cursor < span.base + span.bytes;) {
            MEMORY_BASIC_INFORMATION actual{};
            if (VirtualQueryEx(process_.Get(), reinterpret_cast<const void*>(cursor), &actual, sizeof(actual)) != sizeof(actual))
                return WinError("image-protection-range-query");
            const auto base = reinterpret_cast<std::uint64_t>(actual.BaseAddress);
            if (actual.Type != MEM_IMAGE || actual.State != MEM_COMMIT || actual.AllocationBase != memory.AllocationBase ||
                base > cursor || !actual.RegionSize || actual.RegionSize > UINT64_MAX - base ||
                base + actual.RegionSize <= cursor || (!protection->phase &&
                    !NativeImageProtectionRequestMatches(protection->protection, actual.Protect)))
                return {"image-protection-range-changed", ERROR_INVALID_DATA};
            cursor = (std::min)(span.base + span.bytes, base + actual.RegionSize);
        }
        if (protection->phase == 1) {
            if (const auto error = bp.executionPage->BeginImageProtectionCall(process_.Get(), request))
                return {"image-protection-before-call-rejected", error};
            return {};
        }
        if (protection->phase == 2) {
            if (const auto error = bp.executionPage->CancelImageProtectionCall(process_.Get(), request))
                return {"image-protection-failed-call-not-restored", error};
            return {};
        }
        if (protection->phase) return {"image-protection-phase-invalid", ERROR_INVALID_PARAMETER};
        if (const auto error = bp.executionPage->ValidateImageProtectionCall(process_.Get(), request))
            return {"image-protection-successful-call-unmatched", error};
        if (const auto error = bp.executionPage->ApplyImageProtection(process_.Get(), span, protection->protection,
            protection->operationId, eventSerial_)) {
            return {"image-protection-rearm-failed", error};
        }
        std::vector<NativeMappingSpan> incoming;
        try {
            std::vector<NativeMappingSpan> candidates;
            std::vector<NativeImageWritePageSelection> selection;
            if (const auto error = CollectProcessImageWriteRanges(image, candidates, selection)) return error;
            for (auto& item : selection) bp.binding.imageWriteSelection.push_back(std::move(item));
            if (NativeImageProtectionAllowsWrite(protection->protection)) {
                for (const auto& candidate : candidates) {
                    const auto begin = (std::max)(span.base, candidate.base);
                    const auto end = (std::min)(span.base + span.bytes, candidate.base + candidate.bytes);
                    if (begin < end) incoming.push_back({begin, end - begin});
                }
            }
        } catch (const std::bad_alloc&) {
            return {"image-protection-range-allocation", ERROR_NOT_ENOUGH_MEMORY};
        } catch (const std::length_error&) {
            return {"image-protection-range-capacity", ERROR_NOT_ENOUGH_MEMORY};
        }
        if (!incoming.empty()) {
            auto& pages = *bp.executionPage;
            const auto fail = [&](const char* stage, DWORD error) {
                pages.AbortImageWriteRanges(); return NativeError{stage, error};
            };
            if (const auto error = pages.StageImageWriteRanges(process_.Get(), bp.request.target.pid, incoming, protection->protection,
                protection->operationId, eventSerial_))
                return fail("image-protection-stage-new-pages", error);
            for (const auto& range : pages.StagedImageWriteRanges()) {
                if (const auto error = AdmitMapping({range.base, range.bytes}, bp.request.target.requestId))
                    return fail(error.stage, error.code);
            }
            bool restored = false;
            if (const auto error = pages.CommitImageWriteRanges(process_.Get(), restored))
                return fail(restored ? "image-protection-new-pages-not-armed" : "image-protection-new-pages-recovery-required", error);
        }
        if (const auto error = SyncMappingRanges()) {
            return {"image-protection-range-publication", error};
        }
        bp.executionPage->CompleteImageProtectionCall(request);
        return {};
}

NativeError NativeDebugOwner::Impl::ApplyPendingImageProtection() {
    if (!pendingImageProtection_) return {};
    if (!event_ || !breakpoint_ || !firstBound_)
        return {"image-protection-original-event-required", ERROR_INVALID_STATE};
    if (event_->dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) return {}; // 退出只结资源债，不补成功回执。
    std::vector<FrozenThread> threads;
    if (const auto error = CaptureThreads(breakpoint_->request.target.pid, firstBound_->processInstanceId,
        threadIds_, threads, true, &ownerTiming_); error) return error;
    if (const auto error = ApplyImageProtectionRequest(*pendingImageProtection_); error) return error;
    const auto pause = armedPauseHistory_.Last();
    appliedImageProtection_ = NativeImageProtectionReceipt{*pendingImageProtection_,
        {owner_.backendInstanceId, eventSerial_}, pause ? pause->request.requestId : std::string{}, ReadQpc()};
    pendingImageProtection_.reset();
    return CoverBreakpointThreads(threads); // 原事件中完整登记；后续Held/恢复仍保留自己的完整查询。
}

NativeControlResult NativeDebugOwner::Impl::PauseArmed(const OwnerIdentity& owner, const NativePauseRequest& request,
    const NativeImageProtectionRequest* protection) {
    // WOW64首批只观察应用异常；用户暂停尚无x86停点模型，Close内部清退仍走原助手责任链。
    if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
        return Reject({"wow64-exception-observation-only", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    const bool waiting = breakpoint_ && breakpoint_->binding.waitingForModule && !breakpoint_->binding.address;
    const bool available = breakpoint_ && attached_ && (breakpoint_->installed || waiting) && !closing_ && !breakpoint_->retire &&
        !event_ && !step_.Running() && !step_.HasResources() && !breakpoint_->pageAdvancing &&
        !breakpoint_->awaitingAttachBreak && !breakpoint_->interruptRequested && !breakpoint_->interruptTid && !breakpoint_->interruptThread &&
        (breakpoint_->binding.state == NativeBreakpointState::Armed || waiting) && !ledger_.UnresolvedNativeResponsibility();
    bool issue = false;
    auto result = armedPauseHistory_.Begin(owner_, owner, request, Snapshot(latest_), available, issue);
    if (!issue) return result;
    auto error = CheckProcessIdentity(process_.Get(), request);
    if (!error && protection) {
        if (!protection->operationId || !breakpoint_->request.imageWriteProcess || pendingImageProtection_)
            error = {"image-protection-pause-unavailable", ERROR_INVALID_STATE};
        else pendingImageProtection_ = *protection; // 登记在发助手中断之前，原事件核验前先更新受认证保护账。
    }
    if (!error) error = RequestInterrupt();
    if (error) {
        if (protection) pendingImageProtection_.reset();
        armedPauseHistory_.Complete(NativeArmedPauseState::Rejected, error.stage, error.code);
        result = Reject(error, LedgerResult::InvalidTransition);
    } else {
        result = Snapshot(latest_);
        result.status = NativeControlStatus::Accepted; result.stage = "armed-pause-requested"; result.win32Error = ERROR_SUCCESS;
    }
    result.armedPause = armedPauseHistory_.Last();
    return result;
}

NativeControlResult NativeDebugOwner::Impl::QueryArmedPause(std::string_view requestId) const {
    const auto receipt = armedPauseHistory_.Find(requestId);
    if (!receipt) return Reject({"armed-pause-request-not-found", ERROR_NOT_FOUND}, LedgerResult::ReplayExpired);
    auto result = receipt->groupId ? Query(*receipt->groupId) : Query({});
    result.armedPause = receipt;
    return result;
}

NativeControlResult NativeDebugOwner::Impl::Query(std::string_view groupId, std::string_view releaseRequestId) const {
    if (!groupId.empty()) {
        const auto report = [&](const PauseRecord& record) {
            auto result = Snapshot(&record);
            if (!releaseRequestId.empty()) {
                result.release = ledger_.QueryRelease(releaseRequestId, groupId);
                if (!result.release) {
                    result.status = NativeControlStatus::Rejected;
                    result.stage = "release-request-not-found";
                    result.win32Error = ERROR_NOT_FOUND;
                    result.ledgerResult = LedgerResult::InvalidEvidence;
                    result.releaseRequestId.reset();
                    return result;
                }
                result.releaseRequestId = releaseRequestId;
            }
            return result;
        };
        if (latest_ && latest_->groupId == groupId) { return report(*latest_); }
        for (const auto& record : breakpointStops_) {
            if (record.groupId == groupId) { return report(record); }
        }
        for (const auto& [id, record] : pauses_) {
            if (record.groupId == groupId) { return report(record); }
        }
        auto result = Snapshot(nullptr);
        result.status = NativeControlStatus::Rejected;
        result.stage = "stop-group-not-found";
        result.win32Error = ERROR_NOT_FOUND;
        result.ledgerResult = LedgerResult::MissingGroup;
        return result;
    }
    if (!releaseRequestId.empty()) {
        auto result = Reject({"release-query-requires-group", ERROR_INVALID_PARAMETER}, LedgerResult::InvalidEvidence);
        result.releaseRequestId.reset();
        result.release.reset();
        return result;
    }
    auto result = Snapshot(latest_);
    if (closing_ && result.clean) {
        result.status = NativeControlStatus::Closed;
        if (!result.win32Error) { result.stage = "owner-closed"; }
    } else if (closing_ && result.status != NativeControlStatus::RecoveryRequired) {
        result.status = NativeControlStatus::ClosePending;
    }
    return result;
}

void NativeDebugOwner::Impl::SaveStackInstructionFacts() noexcept {
    if (!stackInstructionPending_ || !stackInstructionOrigin_) return;
    const auto& receipt = step_.Receipt();
    if (receipt.request.release.requestId != stackInstructionOrigin_->key.requestId) return;
    auto facts = step_.StackFacts();
    const auto& event = receipt.observedEvent ? *receipt.observedEvent :
        event_ ? eventDiagnostic_.event : stackInstructionOrigin_->key.event;
    stackInstructionPending_ = false; // a failed allocation becomes coverage, never a poll retry
    stackInstructions_.Publish(*stackInstructionOrigin_, event, facts);
    stackInstructionOrigin_->facts = facts;
    if (latest_ && receipt.observedEvent && receipt.stopGroupId &&
        *receipt.stopGroupId == latest_->groupId && receipt.observedEvent->serial == latest_->hitEventSerial)
        latest_->stackInstructionFacts = std::move(facts);
}

void NativeDebugOwner::Impl::InvalidateStackInstructionFacts(NativeStackGap gap, bool publish) noexcept {
    step_.InvalidateStackFacts(gap);
    if (publish) SaveStackInstructionFacts();
}

void NativeDebugOwner::Impl::CertifyStackInstructionContinue() noexcept {
    if (!step_.CertifyStackFactsContinue(eventDiagnostic_.event, *event_)) {
        SaveStackInstructionFacts(); // runtime保留具体首缺口；这里只发布，不再次覆盖成笼统Continue失败。
    }
}

void NativeDebugOwner::Impl::SaveStepReceipt() {
    const auto& receipt = step_.Receipt();
    const auto& id = receipt.request.release.requestId;
    if (id.empty()) return;
    if (receipt.state != NativeStepState::Running &&
        ((receipt.observedEvent && receipt.stopGroupId) || receipt.state == NativeStepState::RecoveryRequired ||
            receipt.state == NativeStepState::Exited || receipt.state == NativeStepState::Cancelled))
        SaveStackInstructionFacts();
    // 单步回执及其原始栈事实共用请求身份，保留整个owner生命周期内的历史。
    stepHistory_.insert_or_assign(id, receipt);
    if (stackInstructionOrigin_ && stackInstructionOrigin_->key.requestId == id && !stackInstructionPending_)
        stepFactsHistory_.insert_or_assign(id, stackInstructionOrigin_->facts);
    if (latest_ && stackInstructionOrigin_ && stackInstructionOrigin_->key.requestId == id &&
        !stackInstructionPending_ && receipt.stopGroupId && receipt.observedEvent &&
        *receipt.stopGroupId == latest_->groupId && receipt.observedEvent->serial == latest_->hitEventSerial)
        latest_->stackInstructionFacts = stackInstructionOrigin_->facts;
}

NativeError NativeDebugOwner::Impl::RestoreStep(bool exited, bool contentToWrite) {
    const bool endContent = !contentToWrite && breakpoint_ && breakpoint_->executionPage &&
        breakpoint_->executionPage->ContentExecutionTracking() &&
        (exited || breakpoint_->executionPage->ContentExecutionEndPending() || breakpoint_->executionPage->ContentExecutionRequiresCleanup() ||
            breakpoint_->retire || closing_ ||
            step_.CancellationRequested() || (breakpoint_->executionPage->ContentExecutionAdvance() &&
                step_.EventKind() != NativeStepEventKind::StepCompleted));
    if (breakpoint_ && breakpoint_->binding.retainedImageWriteWatch && breakpoint_->advancingImageWrite &&
        breakpoint_->executionPage && breakpoint_->executionPage->WriteObservation() &&
        !breakpoint_->executionPage->WriteObservation()->completed)
        (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::WriteInterrupted,
            "image-follow-write-completion-unproven-before-step-restore", ERROR_OPERATION_ABORTED,
            &*breakpoint_->executionPage->WriteObservation());
    if (breakpoint_ && breakpoint_->executionPage && (step_.HasResources() || breakpoint_->advancingImageWrite)) {
        const auto& write = breakpoint_->executionPage->WriteObservation();
        // The successful TF/readback has already closed this store. Returning
        // step resources is not a content gap; interruption and cancellation are.
        if (!endContent && !contentToWrite && (breakpoint_->executionPage->ContentExecutionAdvance() || !write || !write->completed ||
            step_.EventKind() != NativeStepEventKind::StepCompleted))
            breakpoint_->executionPage->InvalidateWriteWindow();
        breakpoint_->executionPage->EndContentExecutionAdvance();
    } // 普通Continue开页前的无债清理不能撤掉Prepared计划。
    // NX保护回关先于HasResources短路：页保护责任独立于step资源，
    // 资源已结清但页仍开放时（如CREATE_THREAD事件不经过页回关路径）不能把开放页泄漏给目标。
    // 同伴放行与TF/DR/暂停债归还在其后，保证"先恢复保护，再归还TF/DR/暂停债"的顺序。
    if (breakpoint_ && breakpoint_->executionPage && breakpoint_->pageAdvancing && !exited &&
        !breakpoint_->executionPage->ContentExecutionRequiresCleanup()) {
        // 同伴放行之前必须先关回NX；失败继续保留TF、同伴债务与原debug事件。
        const auto error = breakpoint_->retire && !endContent ? breakpoint_->executionPage->Restore(process_.Get()) :
            breakpoint_->executionPage->SetExecutable(process_.Get(), false);
        if (error)
            return {"page-rearm-before-step-restore", error};
        breakpoint_->pageAdvancing = false;
    }
    if (endContent) {
        if (const auto error = EndImageContentExecution(exited ? "process-exited" : "execution-interrupted", exited); error) return error;
        if (exited || breakpoint_->executionPage->ContentExecutionRequiresCleanup()) breakpoint_->pageAdvancing = false;
    }
    if (exited && breakpoint_ && breakpoint_->executionPage) {
        breakpoint_->executionPage->ProcessExited(); // End receipt is already retained/published before retiring the address space.
        breakpoint_->pageAdvancing = false;
    }
    if (!step_.HasResources()) {
        if (breakpoint_) breakpoint_->advancingImageWrite.reset();
        return {};
    }
    const auto error = step_.Restore(exited, event_ ? &*event_ : nullptr);
    if (!error && breakpoint_) breakpoint_->advancingImageWrite.reset();
    SaveStepReceipt();
    return {error.stage, error.code};
}

NativeControlResult NativeDebugOwner::Impl::QueryStep(std::string_view requestId) const {
    const auto old = stepHistory_.find(requestId);
    if (old == stepHistory_.end()) return Reject({"step-request-not-found", ERROR_NOT_FOUND}, LedgerResult::ReplayExpired);
    auto result = old->second.stopGroupId ? Query(*old->second.stopGroupId) : Query({});
    result.step = old->second;
    const auto facts = stepFactsHistory_.find(requestId);
    result.stackInstructionFacts = facts == stepFactsHistory_.end() ? nullptr : facts->second;
    return result;
}

NativeControlResult NativeDebugOwner::Impl::Step(const NativeStepRequest& request) {
    if (breakpoint_ && breakpoint_->request.selectedStack)
        return Reject({"selected-stack-lease-uses-ordinary-continue", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
        return Reject({"wow64-exception-observation-only", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    const auto& release = request.release;
    if (const auto old = stepHistory_.find(release.requestId); old != stepHistory_.end()) {
        if (old->second.request != request) return Reject({"step-request-conflict", ERROR_INVALID_PARAMETER}, LedgerResult::Conflict);
        auto result = QueryStep(release.requestId);
        result.ledgerResult = LedgerResult::Duplicate;
        return result;
    }
    if (release.exceptionDisposition != ExceptionDisposition::Default)
        return Reject({"step-requires-default-exception-disposition", ERROR_INVALID_PARAMETER}, LedgerResult::InvalidEvidence);
    if (latest_ && latest_->breakpointException)
        return Reject({"step-breakpoint-exception-requires-explicit-continue", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    if (latest_ && latest_->debugThreadEntry)
        return Reject({"debug-thread-create-is-not-execution-stop", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    if (latest_ && latest_->manualPause)
        return Reject({"step-manual-pause-helper-not-user-stop", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    if (breakpoint_ && (breakpoint_->interruptRequested || breakpoint_->interruptTid || breakpoint_->interruptThread))
        return Reject({"step-requested-interrupt-not-drained", ERROR_BUSY}, LedgerResult::InvalidTransition);
    if (!breakpoint_ || breakpoint_->retire || closing_ || !event_ || !latest_ ||
        (!latest_->hit && !latest_->stepStop) || event_->dwDebugEventCode != EXCEPTION_DEBUG_EVENT ||
        step_.Running() || step_.HasResources()) {
        return Reject({"step-requires-live-breakpoint-owner-stop", ERROR_BUSY}, LedgerResult::InvalidTransition);
    }
    const auto group = ledger_.Query(release.groupId);
    const auto responsibility = ledger_.UnresolvedNativeResponsibility();
    if (!group || !responsibility || release.owner != owner_ || release.groupId != latest_->groupId ||
        release.stopId != responsibility->stopId || release.event != responsibility->event ||
        release.event.serial != eventSerial_ || release.expectedStateRevision != group->stateRevision ||
        (responsibility->state != EventState::Held && responsibility->state != EventState::Retryable) ||
        request.thread != responsibility->actualEventThread || request.tid != event_->dwThreadId ||
        !SequencedReleaseId(release.requestId) || ledger_.QueryRelease(release.requestId)) {
        return Reject({"step-stop-authorization-mismatch", ERROR_INVALID_PARAMETER}, LedgerResult::InvalidEvidence);
    }
    if (latest_->stepStop && latest_->continuation != DBG_CONTINUE)
        return Reject({"step-application-exception-requires-continue", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    const auto member = std::find_if(latest_->frozenThreads.begin(), latest_->frozenThreads.end(), [&](const auto& value) {
        return value.identity == request.thread && value.tid == request.tid && value.creationTime == request.threadCreationTime;
    });
    const auto selected = breakpoint_->slots.find(request.tid);
    if (member != latest_->frozenThreads.end() &&
        ThreadExcluded(request.tid, request.threadCreationTime))
        return Reject({"step-thread-tracking-excluded-restore-before-step", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    if (breakpoint_->request.monitoredTid && (request.tid != breakpoint_->request.monitoredTid ||
        request.threadCreationTime != breakpoint_->request.monitoredThreadCreation))
        return Reject({"step-thread-outside-monitored-scope", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    if (member == latest_->frozenThreads.end() || selected == breakpoint_->slots.end())
        return Reject({"step-thread-instance-not-frozen", ERROR_INVALID_DATA}, LedgerResult::IdentityMismatch);
    if (request.mode != NativeStepMode::Into && request.mode != NativeStepMode::OverCall && request.mode != NativeStepMode::Out)
        return Reject({"step-mode-unsupported", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidEvidence);
    const bool advanceImageWrite = breakpoint_->executionPage && breakpoint_->executionPage->WatchesImageWrites() &&
        ((latest_->imageWrite && !latest_->imageWrite->completed) || latest_->unobservedImageWrite);
    if (advanceImageWrite) {
        const auto& observed = breakpoint_->executionPage->WriteObservation();
        const auto sequence = latest_->unobservedImageWrite.value_or(latest_->imageWrite ? latest_->imageWrite->sequence : 0);
        if (!observed || observed->sequence != sequence)
            return Reject({"image-write-step-observation-changed", ERROR_INVALID_DATA}, LedgerResult::IdentityMismatch);
        const auto& write = *observed; // 当前真实事件的可见观察或内部事务身份，不能借旧写前历史。
        if (!write.advanceSupported)
            return Reject({"image-write-advance-unsupported", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
        if (request.mode == NativeStepMode::Out)
            return Reject({"image-write-requires-single-instruction-advance", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
        if (request.tid != write.tid || request.threadCreationTime != write.threadCreation)
            return Reject({"image-write-step-requires-writer-thread", ERROR_INVALID_PARAMETER}, LedgerResult::IdentityMismatch);
    }
    auto verification = VerifyBoundSite();
    if (verification && breakpoint_->executionPage && !breakpoint_->pageAdvancing &&
        !step_.Running() && !step_.HasResources()) {
        // 已有Held停点期间外部保护变化后，用户单步也先恢复原owner的NX，再打开单条指令窗口。
        if (const auto error = EnsureExecutionPageArmed(); error) verification = error;
        else verification = VerifyBoundSite();
    }
    if (verification) {
        RetireBreakpoint(verification);
        return Reject(verification, LedgerResult::IdentityMismatch);
    }
    std::vector<HANDLE> peers;
    if (breakpoint_->executionPage) {
        std::vector<FrozenThread> current;
        if (const auto error = CaptureThreads(breakpoint_->request.target.pid, latest_->processInstanceId,
            threadIds_, current); error) return Reject(error, LedgerResult::IdentityMismatch);
        if (const auto error = CoverBreakpointThreads(current); error) return Reject(error, LedgerResult::InvalidTransition);
        breakpoint_->unobservedPageAdvance = latest_->unobservedImageWrite.has_value();
    }
    for (const auto& [tid, slot] : breakpoint_->slots) if (tid != request.tid) peers.push_back(slot.thread.Get());
    std::optional<NativeStackInstructionRecord> preparedStackOrigin;
    if (request.mode == NativeStepMode::Into) {
        NativeStackInstructionRecord origin;
        origin.owner = owner_;
        origin.key.event = release.event;
        origin.key.requestId = release.requestId;
        origin.pid = latest_->request.pid;
        origin.processCreationTime = latest_->request.processCreationTime;
        origin.tid = request.tid;
        origin.threadCreationTime = request.threadCreationTime;
        origin.thread = request.thread;
        origin.processMitigations = processMitigations_; // 初始策略随原步骤归档，不授予本步保护结论。
        preparedStackOrigin = std::move(origin); // allocate identity before opening any page
    }
    if (breakpoint_->executionPage && (!breakpoint_->executionPage->WatchesImageWrites() || advanceImageWrite)) {
        if (const auto error = breakpoint_->executionPage->OpenInstruction(process_.Get(), selected->second.thread.Get(), breakpoint_->pageAdvancing)) {
            RequireRecovery({"page-open-before-user-step", error});
            return Reject({"page-open-before-user-step", error}, LedgerResult::InvalidTransition);
        }
        if (breakpoint_->pageAdvancing) {
            if (advanceImageWrite) breakpoint_->advancingImageWrite = breakpoint_->executionPage->WriteObservation()->sequence;
            breakpoint_->pageAdvanceDeadline = GetTickCount64() + kPageAdvanceDeadlineMs;
            breakpoint_->pageTimeoutRequested = false;
        }
    }
    if (request.mode == NativeStepMode::Into) {
        stackInstructionOrigin_ = std::move(preparedStackOrigin);
        stackInstructionPending_ = true;
        if (const auto error = step_.ConfigureStackFacts(owner_, latest_->request.pid,
            latest_->request.processCreationTime, request, release.event, *event_, kStackFactReadBudget); error)
            step_.InvalidateStackFacts(error.code == ERROR_NOT_ENOUGH_MEMORY ? NativeStackGap::ResourceFailure : NativeStackGap::InvalidIdentity);
    } else {
        InvalidateStackInstructionFacts(NativeStackGap::NotExplicitInto, true);
        stackInstructionOrigin_.reset();
    }
    if (const auto error = step_.Prepare(process_.Get(), selected->second.thread.Get(), request, peers,
        breakpoint_->executionPage && (!breakpoint_->binding.retainedImageWriteWatch || advanceImageWrite)
            ? &*breakpoint_->executionPage : nullptr); error) {
        step_.MarkFailure(error);
        if (breakpoint_->executionPage && breakpoint_->pageAdvancing) {
            if (const auto rearm = breakpoint_->executionPage->SetExecutable(process_.Get(), false)) {
                RequireRecovery({"page-rearm-after-step-rejection", rearm});
                return Reject({"page-rearm-after-step-rejection", rearm}, LedgerResult::InvalidTransition);
            }
            breakpoint_->pageAdvancing = false;
        }
        const auto restored = RestoreStep();
        SaveStepReceipt();
        if (restored) RequireRecovery(restored);
        return Reject({error.stage, error.code}, LedgerResult::InvalidEvidence);
    }
    SaveStepReceipt();
    // Release validates and records the very same authorization in StopLedger.
    // Suppress generic resume cleanup only around this serial owner operation.
    stepSubmitting_ = true;
    auto result = Release(release, false);
    stepSubmitting_ = false;
    if (!result.release || !result.release->receipt || result.release->receipt->result != ReleaseResult::Continued) {
        step_.RequestCancel();
        if (event_ && failedContinueSerial_ != eventSerial_) {
            if (const auto error = RestoreStep(); error) RequireRecovery(error);
        }
        step_.MarkFailure({"step-release-not-confirmed", result.win32Error ? result.win32Error : ERROR_INVALID_DATA});
        SaveStepReceipt();
    }
    result.step = step_.Receipt();
    if (stackInstructionOrigin_ && stackInstructionOrigin_->key.requestId == release.requestId && !stackInstructionPending_)
        result.stackInstructionFacts = stackInstructionOrigin_->facts;
    return result;
}

NativeControlResult NativeDebugOwner::Impl::CancelStep(std::string_view requestId) {
    const auto old = stepHistory_.find(requestId);
    if (old == stepHistory_.end()) return Reject({"step-request-not-found", ERROR_NOT_FOUND}, LedgerResult::ReplayExpired);
    if (!step_.Running() || step_.Receipt().request.release.requestId != requestId) return QueryStep(requestId);
    step_.RequestCancel();
    (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::Cancelled,
        "image-follow-step-cancellation-requested", ERROR_CANCELLED);
    if (!event_) {
        if (const auto error = RequestInterrupt(); error) RequireRecovery(error);
    }
    return QueryStep(requestId);
}

void NativeDebugOwner::Impl::PublishControlIfDirty(bool workerExited) noexcept {
    if (!snapshotDirty_) return;
    OwnerIntervalScope timing(ownerTiming_, NativeOwnerTimingStage::ControlPublication);
    if (publicationRevision_ == UINT64_MAX) {
        publicationError_.store(ERROR_ARITHMETIC_OVERFLOW, std::memory_order_release); return;
    }
    try {
        auto value = std::make_shared<NativeControlResult>(Query({}, {}));
        // 普通Snapshot可把loader克隆分配失败投影为未知null；发布消费者不得把它当真无来源终档。
        if (imageLoads_ && !value->imageLoads) value->imageLoads = ReadImageLoadSource();
        // emergency selected-stack记录仍可被原worker复用；发布值脱离这些可变存储。
        if (value->selectedStack) value->selectedStack = std::make_shared<const NativeSelectedStackRecord>(*value->selectedStack);
        for (auto& evidence : value->selectedStackEvidence)
            if (evidence) evidence = std::make_shared<const NativeSelectedStackEvidence>(*evidence);
        value->cachedSnapshot = true;
        value->snapshotPublicationRevision = publicationRevision_ + 1;
        value->snapshotPublishedQpc = ReadQpc();
        LARGE_INTEGER frequency{};
        if (QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0)
            value->snapshotQpcFrequency = static_cast<std::uint64_t>(frequency.QuadPart);
        value->snapshotWorkerExited = workerExited;
        std::shared_ptr<const NativeControlResult> frozen = std::move(value);
        publishedControl_.store(std::move(frozen), std::memory_order_release);
        ++publicationRevision_; snapshotDirty_ = false;
        publicationError_.store(0, std::memory_order_release);
        if (publicationEvent_ && (eventSerial_ != notifiedEventSerial_ || (workerExited && !notifiedWorkerExit_))) {
            notifiedEventSerial_ = eventSerial_;
            notifiedWorkerExit_ = workerExited;
            SetEvent(publicationEvent_); // 先发布值再通知真实新事件/终态，消费者仍须读取并核验原票据。
        }
    } catch (const std::bad_alloc&) { publicationError_.store(ERROR_NOT_ENOUGH_MEMORY, std::memory_order_release); }
    catch (const std::length_error&) { publicationError_.store(ERROR_NOT_ENOUGH_MEMORY, std::memory_order_release); }
    catch (...) { publicationError_.store(ERROR_GEN_FAILURE, std::memory_order_release); }
}

void NativeDebugOwner::Impl::Run() {
    for (;;) {
        const auto selectedRetired = selectedStackRetired_;
        const auto selectedIncomplete = selectedStackIncomplete_;
        ExpireSelectedStack(); // 原owner自唤醒，不依赖UI/CLI Query才让租约失效。
        if (selectedRetired != selectedStackRetired_ || selectedIncomplete != selectedStackIncomplete_) snapshotDirty_ = true;
        if ((selectedStackIncomplete_ || selectedStackRetired_) && breakpoint_ && !closing_) { (void)Close(); snapshotDirty_ = true; }
        PublishControlIfDirty();
        std::function<void()> work;
        {
            std::unique_lock lock(queueMutex_);
            if (!queued_ && closing_ && IsClean()) {
                stackSession_.Reset(); // 符号会话不能保留已关闭进程句柄或跨owner缓存。
                process_.Reset();
                threadFinished_ = true;
                snapshotDirty_ = true; PublishControlIfDirty(true);
                return;
            }
            if (!queued_ && (!attached_ || event_)) {
                std::optional<OwnerIntervalScope> heldWait;
                if (event_) heldWait.emplace(ownerTiming_, NativeOwnerTimingStage::HeldCommandWait);
                if (selectedStackRegistration_ && !selectedStackRetired_) {
                    const auto now = GetTickCount64();
                    const auto deadline = selectedStackRegistration_->deadlineTick;
                    wake_.wait_for(lock, std::chrono::milliseconds(deadline > now ? (std::min<std::uint64_t>)(deadline - now, 10) : 0),
                        [this] { return static_cast<bool>(queued_); });
                } else wake_.wait(lock, [this] { return static_cast<bool>(queued_); });
            }
            work = std::exchange(queued_, {});
            if (commandReady_) ResetEvent(commandReady_.Get()); // Invoke同锁置位，检查到等待之间不会丢命令。
        }
        if (work) { work(); }
        if (attached_ && !event_) {
            try { Pump(); }
            catch (const std::bad_alloc&) {
                if (!breakpoint_ || !breakpoint_->request.selectedStack) throw;
                MarkSelectedStackLoss(); (void)Close();
            }
            catch (const std::length_error&) {
                if (!breakpoint_ || !breakpoint_->request.selectedStack) throw;
                MarkSelectedStackLoss(); (void)Close();
            }
        }
        PublishControlIfDirty(); // 仅真实事件、动作或超时改变后；空闲等待不分配快照。
    }
}

void NativeDebugOwner::Impl::Pump() {
    DEBUG_EVENT event{};
    const auto received = [&] {
        OwnerIntervalScope timing(ownerTiming_, NativeOwnerTimingStage::EventWait);
        // 事件仍由原owner/Win32入口取得；随后同时等待对象和命令，不把同步命令
        // 留在不可中断的WaitForDebugEvent中，也不让刚到的TF/AV支付盲睡眠。
        return WaitForDebugEvent(&event, 0);
    }();
    if (received) {
        Receive(event);
        if (!attached_ || event_) { return; }
    } else {
        const auto error = WinError("wait-for-debug-event");
        if (error.code != ERROR_SEM_TIMEOUT) {
            if (imageLoads_) imageLoads_->Invalidate(NativeImageLoadGap::ObservationInterrupted);
            if (!detachFailed_) { RequireRecovery(error); }
            // Unsupported/transient wait errors should neither tight-loop nor block submitted commands.
            std::unique_lock lock(queueMutex_);
            OwnerIntervalScope idle(ownerTiming_, NativeOwnerTimingStage::EventIdleWait);
            wake_.wait_for(lock, std::chrono::milliseconds(kWaitMs), [this] { return static_cast<bool>(queued_); });
            return;
        }
    }
    if (breakpoint_) {
        auto& bp = *breakpoint_;
        const auto now = GetTickCount64();
        // 映像撤W不是周期内容扫描：空闲时只核既有页保护/映射账，异步替换后撤资格。
        // 不重设外改保护、不按同址重绑定；取得原debug冻结边界后由Close逐项恢复原债。
        if (bp.installed && !bp.retire && bp.executionPage && bp.executionPage->WatchesImageWrites() &&
            !pendingImageProtection_ && !bp.pageAdvancing && !step_.Running() && !step_.HasResources()) {
            if (const auto error = bp.executionPage->Verify(process_.Get())) {
                RetireBreakpoint({"image-write-coverage-invalidated", error});
                RequireRecovery({"image-write-coverage-invalidated", error});
                (void)Close();
                return;
            }
        }
        if (bp.pageAdvancing && step_.Running() && !bp.pageTimeoutRequested && now >= bp.pageAdvanceDeadline) {
            snapshotDirty_ = true;
            bp.pageTimeoutRequested = true;
            step_.RequestTimeout(); // 缺少BS不能按时间猜测完成，必须取得真实事件后再恢复同伴。
            if (const auto error = RequestInterrupt(); error) RequireRecovery(error);
        }
        if (bp.awaitingAttachBreak && now >= attachDeadline_) {
            const NativeError timeout{"breakpoint-attach-timeout", ERROR_TIMEOUT};
            RetireBreakpoint(timeout);
            RequireRecovery(timeout);
        } else if (bp.interruptRequested && now >= attachDeadline_) {
            armedPauseHistory_.Complete(NativeArmedPauseState::RecoveryRequired, "armed-pause-interrupt-timeout", ERROR_TIMEOUT);
            RequireRecovery({"breakpoint-cleanup-interrupt-timeout", ERROR_TIMEOUT});
        }
    } else if (latest_->status == NativeControlStatus::Accepted && GetTickCount64() >= attachDeadline_) {
        snapshotDirty_ = true;
        latest_->status = NativeControlStatus::Rejected;
        latest_->outcome = {"attach-create-event-timeout", ERROR_TIMEOUT};
        Detach();
    }
    if (!received && attached_ && !event_) WaitForEventOrCommand();
}

void NativeDebugOwner::Impl::WaitForEventOrCommand() {
    OwnerIntervalScope idle(ownerTiming_, NativeOwnerTimingStage::EventIdleWait);
    // 此入口只读取当前owner线程已有的debug object；不创建、替换或关闭TEB中的对象，
    // 不在其它线程调用WaitForDebugEvent，也不提前取出/Continue任何原事件。
    using GetThreadDebugObject = HANDLE(NTAPI*)();
    static const auto getDebugObject = reinterpret_cast<GetThreadDebugObject>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "DbgUiGetThreadDebugObject"));
    if (commandReady_ && getDebugObject && !debugObjectWaitUnavailable_) {
        const auto debugObject = getDebugObject(); // 原Win32附加拥有；仅在本次等待期间借用。
        if (debugObject) {
            {
                const std::lock_guard lock(queueMutex_);
                if (queued_) return;
                ResetEvent(commandReady_.Get()); // 与Invoke的发布互斥；解锁后的新命令保留信号。
            }
            const HANDLE ready[]{commandReady_.Get(), debugObject};
            const auto waited = WaitForMultipleObjects(2, ready, FALSE, kWaitMs);
            if (waited == WAIT_OBJECT_0 || waited == WAIT_OBJECT_0 + 1 || waited == WAIT_TIMEOUT) return;
            debugObjectWaitUnavailable_ = true; // 不支持/无效对象不空转，下一轮仍沿Win32读取真实错误。
        }
    }
    // 原生入口不可用时维持原10ms可被命令打断的回退，不能以通知当作事件或完成证明。
    std::unique_lock lock(queueMutex_);
    wake_.wait_for(lock, std::chrono::milliseconds(kWaitMs), [this] { return static_cast<bool>(queued_); });
}

void NativeDebugOwner::Impl::ObserveImageLoadSource(const DEBUG_EVENT& event) noexcept {
    if (!latest_ || !process_) return;
    try {
        if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            // 在原hFile仍存活的Receive内核验真实进程对象；不按PID重开替代对象。
            if (!CompareObjectHandles(process_.Get(), event.u.CreateProcessInfo.hProcess) ||
                CheckProcessIdentity(event.u.CreateProcessInfo.hProcess, latest_->request)) {
                if (imageLoads_) imageLoads_->Invalidate(NativeImageLoadGap::IdentityMismatch);
                return;
            }
            if (!imageLoads_ || imageLoads_->Closed()) imageLoads_.emplace(NativeMappingOwnerLocalIdentity{owner_,
                latest_->request.pid, latest_->request.processCreationTime});
        }
        if (!imageLoads_) return; // 未收到已核验CREATE，不用后来的模块枚举补原来源。
        const NativeImageLoadSource source{NativeMappingOwnerLocalIdentity{owner_, latest_->request.pid,
            latest_->request.processCreationTime}, NativeMappingOwnerLocalTrust::Verified,
            {owner_.backendInstanceId, eventSerial_}};
        auto captured = CaptureNativeImageLoadEvent(source, event);
        if (!captured.observation) imageLoads_->Invalidate(captured.gap);
        else {
            auto& observation = *captured.observation;
            if (observation.file == NativeImageLoadFile::PresentInOriginalEvent && observation.imageBase) {
                const auto file = observation.kind == NativeImageLoadKind::ProcessCreate
                    ? event.u.CreateProcessInfo.hFile : event.u.LoadDll.hFile;
                observation.fileDeclaredSizeOfImage = ReadFileDeclaredSizeOfImage(file, *observation.imageBase);
            }
            (void)imageLoads_->Observe(observation);
        }
    } catch (...) {
        if (imageLoads_) imageLoads_->Invalidate(NativeImageLoadGap::ResourceFailure);
    }
}

void NativeDebugOwner::Impl::Receive(const DEBUG_EVENT& event) {
    eventReceivedAt_ = std::chrono::steady_clock::now();
    OwnerIntervalScope timing(ownerTiming_, NativeOwnerTimingStage::EventReceive);
    snapshotDirty_ = true;
    if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT || event.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT) {
        stackSession_.Reset(); // 地址可在卸载后复用；原loader事件内清除旧模块和名称，不后台轮询。
    }
    event_ = event;
    ++eventSerial_;
    eventDiagnostic_ = {};
    eventDiagnostic_.event = {owner_.backendInstanceId, eventSerial_};
    if (event.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT)
        ObserveMappingUnload(reinterpret_cast<std::uint64_t>(event.u.UnloadDll.lpBaseOfDll));
    if (breakpoint_ && breakpoint_->executionPage && breakpoint_->executionPage->WatchesImageWrites()) {
        const auto writer = breakpoint_->slots.find(event.dwThreadId);
        // 每个原事件均交给本页事务；在任何页回关/TF或DR6恢复前冻结原强线程的完整post。
        breakpoint_->executionPage->ObserveWriteEvent(writer == breakpoint_->slots.end() ? nullptr :
            writer->second.thread.Get(), event, eventSerial_);
    }
    step_.ObserveStackFactsEvent(eventDiagnostic_.event, event); // before any context capture or restoration
    eventDiagnostic_.pid = event.dwProcessId;
    eventDiagnostic_.tid = event.dwThreadId;
    eventDiagnostic_.eventCode = event.dwDebugEventCode;
    exceptionContextKnown_ = false; // 新事件不能借用上一个异常的上下文。
    exceptionThread_.Reset(); // 上次事件的查询副本不能借给本次TID。
    exceptionThreadError_ = 0;
    exceptionObservedQpc_ = ReadQpc();
    if (event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT)
    {
        const auto& exception = event.u.Exception.ExceptionRecord;
        eventDiagnostic_.exceptionCode = exception.ExceptionCode;
        eventDiagnostic_.exceptionFlags = exception.ExceptionFlags;
        eventDiagnostic_.exceptionFirstChance = event.u.Exception.dwFirstChance != 0;
        eventDiagnostic_.exceptionAddress = reinterpret_cast<std::uintptr_t>(exception.ExceptionAddress);
        eventDiagnostic_.exceptionParameterCount = exception.NumberParameters;
        const auto count = (std::min)(static_cast<std::size_t>(exception.NumberParameters),
            eventDiagnostic_.exceptionInformation.size());
        for (std::size_t i = 0; i < count; ++i)
            eventDiagnostic_.exceptionInformation[i] = exception.ExceptionInformation[i];
        // 只读当前DEBUG_EVENT的线程；发生在页回关、步进Observe及任何上下文恢复之前。
        Handle opened;
        HANDLE thread = nullptr;
        if (breakpoint_)
        {
            const auto slot = breakpoint_->slots.find(event.dwThreadId);
            if (slot != breakpoint_->slots.end() && WaitForSingleObject(slot->second.thread.Get(), 0) == WAIT_TIMEOUT)
                thread = slot->second.thread.Get(); // 已退出的旧TID对象不能充当本事件线程。
        }
        if (!thread)
        {
            opened.Reset(OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE |
                (targetMachine_ == IMAGE_FILE_MACHINE_I386 ? THREAD_QUERY_INFORMATION : 0),
                FALSE, event.dwThreadId));
            thread = opened.Get();
        }
        if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
        {
            eventDiagnostic_.exceptionCapture.emplace(); // 每个原异常独立记录，不沿用上个事件。
            eventDiagnostic_.exceptionCapture->targetMachine = IMAGE_FILE_MACHINE_I386;
        }
        CONTEXT context{};
        context.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER; // 原异常展开需要非易失寄存器，不在Continue后补采。
        if (targetMachine_ != IMAGE_FILE_MACHINE_I386) context.ContextFlags |= CONTEXT_DEBUG_REGISTERS;
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!thread)
            eventDiagnostic_.exceptionContextError = WinError("exception-open-event-thread").code;
        else if (GetThreadId(thread) != event.dwThreadId || GetProcessIdOfThread(thread) != event.dwProcessId)
            eventDiagnostic_.exceptionContextError = ERROR_INVALID_HANDLE;
        else if (!GetThreadTimes(thread, &created, &exited, &kernel, &user))
            eventDiagnostic_.exceptionContextError = WinError("exception-identify-event-thread").code;
        else
        {
            eventDiagnostic_.exceptionThreadCreationTime = FileTime(created);
            HANDLE retained = nullptr; // 复制已核验原对象，访问权限不升级。
            if (!DuplicateHandle(GetCurrentProcess(), thread, GetCurrentProcess(), &retained,
                0, FALSE, DUPLICATE_SAME_ACCESS))
                exceptionThreadError_ = WinError("exception-retain-event-thread").code;
            else
                exceptionThread_.Reset(retained);
            if (GetThreadContext(thread, &context)) {
                exceptionContext_ = context;
                if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
                {
#if defined(_M_X64)
                    exceptionContextKnown_ = CaptureWow64Exception(process_.Get(), thread, context,
                        wow64ExceptionContext_, eventDiagnostic_);
#endif
                }
                else
                {
                    exceptionContextKnown_ = true;
                    eventDiagnostic_.exceptionDebugContext = NativeExceptionDebugContext{context.EFlags,
                        context.Dr0, context.Dr1, context.Dr2, context.Dr3, context.Dr6, context.Dr7};
                    eventDiagnostic_.exceptionThreadInstructionPointer = InstructionPointer(context);
#if defined(_M_X64)
                    eventDiagnostic_.exceptionThreadStackPointer = context.Rsp;
#endif
                    CaptureExceptionStackBounds(process_.Get(), thread, eventDiagnostic_);
                }
            }
            else eventDiagnostic_.exceptionContextError = WinError("exception-read-event-thread-context").code;
        }
        if (eventDiagnostic_.exceptionCapture && !exceptionContextKnown_)
            eventDiagnostic_.exceptionCapture->modeError = eventDiagnostic_.exceptionContextError;
    }
    if (breakpoint_ && breakpoint_->awaitingAttachBreak && !latest_->firstRecoveryFailure) {
        auto& trace = breakpoint_->initialAttach;
        if (trace.events.size() < 64) {
            NativeAttachEvent observed;
            observed.serial = eventSerial_;
            observed.observedQpc = ReadQpc();
            observed.eventCode = event.dwDebugEventCode;
            observed.tid = event.dwThreadId;
            HANDLE thread = nullptr; // 只读原创建事件交付的对象，不枚举或打开另一个同号线程。
            if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
                thread = event.u.CreateProcessInfo.hThread;
                observed.threadStartAddress = reinterpret_cast<std::uintptr_t>(event.u.CreateProcessInfo.lpStartAddress);
                observed.moduleBase = reinterpret_cast<std::uintptr_t>(event.u.CreateProcessInfo.lpBaseOfImage);
            } else if (event.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT) {
                thread = event.u.CreateThread.hThread;
                observed.threadStartAddress = reinterpret_cast<std::uintptr_t>(event.u.CreateThread.lpStartAddress);
            } else if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
                observed.moduleBase = reinterpret_cast<std::uintptr_t>(event.u.LoadDll.lpBaseOfDll);
            } else if (event.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT) {
                observed.threadExitCode = event.u.ExitThread.dwExitCode;
            } else if (event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                observed.threadCreationTime = eventDiagnostic_.exceptionThreadCreationTime;
                observed.exceptionCode = eventDiagnostic_.exceptionCode;
                observed.exceptionFirstChance = eventDiagnostic_.exceptionFirstChance;
                observed.exceptionAddress = eventDiagnostic_.exceptionAddress;
                observed.exceptionThreadInstructionPointer = eventDiagnostic_.exceptionThreadInstructionPointer;
                observed.exceptionContextError = eventDiagnostic_.exceptionContextError;
            }
            if (thread) {
                FILETIME created{}, exited{}, kernel{}, user{};
                if (GetThreadId(thread) != event.dwThreadId || GetProcessIdOfThread(thread) != event.dwProcessId)
                    observed.threadIdentityError = ERROR_INVALID_HANDLE;
                else if (!GetThreadTimes(thread, &created, &exited, &kernel, &user))
                    observed.threadIdentityError = GetLastError();
                else observed.threadCreationTime = FileTime(created);
            }
            trace.events.push_back(std::move(observed));
        } else trace.eventsTruncated = true;
    }
    // 调试文件句柄保持到本轮Receive结束；约束身份须在原句柄关闭前登记，OS仍拥有线程/进程句柄。
    Handle imageFile; // 同一作用域释放实际装载事件文件，不能在进入ReceiveBreakpoint之前提前关闭。
    if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
        imageFile.Reset(event.u.CreateProcessInfo.hFile);
    } else if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
        imageFile.Reset(event.u.LoadDll.hFile);
    }
    if (event.dwProcessId != latest_->request.pid) {
        if (imageLoads_) imageLoads_->Invalidate(NativeImageLoadGap::IdentityMismatch);
        RequireRecovery({"unexpected-native-event-process", ERROR_INVALID_DATA});
        return;
    }
    ObserveImageLoadSource(event); // 所有原事件推进游标；原imageFile在本Receive返回前仍持有。
    // LOAD的范围扩展和CREATE的线程登记也会先核验既有页。已认证的保护请求
    // 必须在这些路径之前应用；记录的是本次真实事件，而不是稍后助手的INT3。
    if (const auto error = ApplyPendingImageProtection(); error) { RequireRecovery(error); return; }
    if (breakpoint_ && breakpoint_->request.imageWriteProcess && breakpoint_->installed &&
        !breakpoint_->retire && !closing_) {
        if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            if (const auto error = AppendProcessImageWriteRanges(
                reinterpret_cast<std::uint64_t>(event.u.LoadDll.lpBaseOfDll))) {
                RequireRecovery(error);
                return; // 原LOAD仍持有；未完成设防的范围不能冒充已覆盖。
            }
        } else if (event.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT && breakpoint_->executionPage) {
            // ObserveMappingUnload已撤掉原代资格。只有实际整页MEM_FREE可结清旧债，
            // 不给同址替代映射恢复保护，也不拿初始锚点冒充仍有覆盖。
            if (const auto error = breakpoint_->executionPage->RetireRevokedImageWritePages(process_.Get())) {
                RequireRecovery({"image-write-process-unload-recovery-required", error});
                return;
            }
            if (const auto error = SyncMappingRanges()) {
                RequireRecovery({"image-write-process-unload-publication", error});
                return;
            }
            const auto unloaded = reinterpret_cast<std::uint64_t>(event.u.UnloadDll.lpBaseOfDll);
            breakpoint_->executionPage->ForgetProcessImageLayout(unloaded);
            std::erase_if(breakpoint_->processImageCode, [&](const auto& item) { return item.first.first == unloaded; });
        }
    }
    if (breakpoint_ && breakpoint_->request.selectedStack && !selectedStackRetired_) {
        if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
            RetireBreakpoint({"selected-stack-process-exit", ERROR_PROCESS_ABORTED});
        else if (event.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT && event.dwThreadId == breakpoint_->request.monitoredTid)
            RetireBreakpoint({"selected-stack-thread-exit", ERROR_THREAD_NOT_IN_PROCESS});
        else if (selectedStackRegistration_ && breakpoint_->installed &&
            !(event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && event.dwThreadId == breakpoint_->request.monitoredTid &&
                event.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_SINGLE_STEP)) {
            auto check = *selectedStackRegistration_;
            if (const auto failed = VerifySelectedStack(check, false); failed) {
                selectedStackFailedObservation_ = std::move(check); RetireBreakpoint(failed);
            }
        }
    }
    HANDLE lifecycleThread = nullptr; // EXIT_THREAD不提供hThread；只借用原slot，后续ReceiveBreakpoint才移除。
    if (event.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT && breakpoint_) {
        const auto slot = breakpoint_->slots.find(event.dwThreadId);
        if (slot != breakpoint_->slots.end()) lifecycleThread = slot->second.thread.Get();
    }
    if (const auto error = deferred_.Observe(event, eventDiagnostic_, owner_, process_.Get(), lifecycleThread); error) {
        RequireRecovery(error); // 原DEBUG_EVENT仍在，错误不能伪装成重投递Held或已清退。
        return;
    }
    if (breakpoint_) {
        if (!breakpoint_->retire && ((breakpoint_->request.imageSha256 && !breakpoint_->binding.imageSha256) ||
            breakpoint_->request.observationOnly || breakpoint_->automaticObservationOrigin || breakpoint_->observationImageBackup))
        {
            if (const auto error = breakpoint_->imageIdentity.Observe(event); error)
            {
                RetireBreakpoint(error); // 身份登记失败不武装站点，原附加清退仍由下面统一事件路径负责。
            }
        }
        ReceiveBreakpoint(event);
        return;
    }
    if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && latest_->status == NativeControlStatus::Accepted && !closing_) {
        AdoptCreateEvent();
        if (ledger_.UnresolvedNativeResponsibility()) { return; }
    }

    // A failed detach may deliver the system's attach breakpoint. It is unsafe to
    // guess its disposition from the exception code alone. Keep the raw obligation.
    if (event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
        event.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) {
        RequireRecovery({"ambiguous-breakpoint-during-attach-cleanup", ERROR_NOT_SUPPORTED});
        return;
    }
    if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
        ContinueExitEvent(event.u.ExitProcess.dwExitCode);
        return;
    }
    // Preserve exception dispatch for any non-owned exception. The manual stop only owns
    // the attach create-process event.
    if (!ApplyContinue(event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE)) { return; }
    if (closing_ || latest_->status != NativeControlStatus::Accepted) {
        Detach();
    }
}

NativeError NativeDebugOwner::Impl::ResolveBreakpointImages(std::uintptr_t eventImageBase) {
    auto& bp = *breakpoint_;
    const auto pid = bp.request.target.pid;
    wchar_t directory[MAX_PATH]{};
    const auto length = GetSystemDirectoryW(directory, MAX_PATH);
    if (!length || length >= MAX_PATH - 11) { return {"get-native-system-directory", ERROR_BAD_PATHNAME}; }
    std::wstring path(directory, length);
    path += L"\\ntdll.dll";
    const auto resolve = [&](std::string_view name, NativeImageSite& site) {
        return ResolveNativeImageSite(process_.Get(), pid, path, std::nullopt, name, site, 0, false, eventImageBase);
    };
    NativeImageSite systemBreak; // 两个入口须一并解析完成，不能让半份结果跳过后续加载事件。
    NativeImageSite systemBreakThread; // 同一目标ntdll的系统助手入口，仍逐项核验远程映像。
    if (const auto error = resolve("DbgBreakPoint", systemBreak)) { return {"resolve-system-breakpoint", error}; }
    if (const auto error = resolve("DbgUiRemoteBreakin", systemBreakThread)) { return {"resolve-system-break-thread", error}; }
    bp.systemBreak = systemBreak;
    bp.systemBreakThread = systemBreakThread;
    if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
    {
        wchar_t wow64Directory[MAX_PATH]{}; // 由系统API返回实际WOW64系统目录，不拼固定SysWOW64路径。
        const auto wow64Length = GetSystemWow64DirectoryW(wow64Directory, MAX_PATH);
        if (!wow64Length || wow64Length >= MAX_PATH - 11)
            return {"get-wow64-system-directory", ERROR_BAD_PATHNAME};
        std::wstring wow64Path(wow64Directory, wow64Length); // 目标PE32 ntdll的完整路径。
        wow64Path += L"\\ntdll.dll";
        NativeImageSite wow64Break, wow64Thread; // 两项一起成功后再发布，避免半份握手结果。
        const auto error = ResolveNativeImageSite(process_.Get(), pid, wow64Path, std::nullopt,
            "DbgBreakPoint", wow64Break, 0, false, 0, IMAGE_FILE_MACHINE_I386);
        if (error)
            return {"resolve-wow64-system-breakpoint", error == ERROR_MOD_NOT_FOUND ? ERROR_PARTIAL_COPY : error};
        if (const auto threadError = ResolveNativeImageSite(process_.Get(), pid, wow64Path, std::nullopt,
            "DbgUiRemoteBreakin", wow64Thread, 0, false, 0, IMAGE_FILE_MACHINE_I386))
            return {"resolve-wow64-system-break-thread", threadError == ERROR_MOD_NOT_FOUND ? ERROR_PARTIAL_COPY : threadError};
        bp.wow64SystemBreak = wow64Break;
        bp.wow64SystemBreakThread = wow64Thread;
    }
    return {};
}

bool NativeDebugOwner::Impl::ThreadExcluded(DWORD tid, std::uint64_t creation) const {
    if (!breakpoint_) return false;
    if (breakpoint_->agentLoaderThreads.Contains(tid, creation)) return true;
    if (breakpoint_->helperThreads.Contains(tid, creation)) return true;
    const auto found = breakpoint_->threadTracking.find({tid, creation});
    return found != breakpoint_->threadTracking.end() && !found->second;
}

bool NativeDebugOwner::Impl::InternalPageControlHelper(HANDLE thread) const noexcept {
    // 只认原owner已核验并保留的系统助手对象。普通用户排除/Agent装载器不能借此绕过隔离；
    // 写监控仍暂停所有同伴，用户Step不调用内部窗口的该例外。
    return breakpoint_ && breakpoint_->automaticObservationOrigin && breakpoint_->executionPage &&
        !breakpoint_->executionPage->WatchesImageWrites() && breakpoint_->helperThreads.Contains(thread);
}

DWORD NativeDebugOwner::Impl::RegisterAgentLoaderThread(const OwnerIdentity& owner, HANDLE process, HANDLE thread)
{
    if (owner != owner_ || !breakpoint_ || !attached_ || closing_ || breakpoint_->retire ||
        !process || !thread || !CompareObjectHandles(process_.Get(), process) ||
        GetProcessIdOfThread(thread) != breakpoint_->request.target.pid) return ERROR_INVALID_HANDLE;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetThreadTimes(thread, &created, &exited, &kernel, &user) || !FileTime(created) ||
        FileTime(created) < breakpoint_->request.target.processCreationTime) return ERROR_INVALID_HANDLE;
    const auto tid = GetThreadId(thread);
    if (!tid) return ERROR_INVALID_HANDLE;
    const auto slot = breakpoint_->slots.find(tid);
    if (slot != breakpoint_->slots.end() && (!CompareObjectHandles(slot->second.thread.Get(), thread) ||
        !slot->second.scopeOnly)) return ERROR_BUSY;
    return breakpoint_->agentLoaderThreads.Remember(tid, thread).code;
}

NativeControlResult NativeDebugOwner::Impl::BindObservationImageSite(const OwnerIdentity& owner,
    const NativeObservationImageSiteRequest& request)
{
    if (owner != owner_ || !breakpoint_ || !attached_ || closing_ || breakpoint_->retire)
        return Reject({"observation-image-owner-unavailable", ERROR_INVALID_STATE}, LedgerResult::IdentityMismatch);
    auto& bp = *breakpoint_;
    if (const auto old = bp.observationImageEntries.find(request.requestId); old != bp.observationImageEntries.end()) {
        if (old->second.request != request) return Reject({"observation-image-site-conflict", ERROR_INVALID_DATA}, LedgerResult::Conflict);
        if (old->second.retired) return Reject({"observation-image-original-source-retired", ERROR_OPERATION_ABORTED}, LedgerResult::InvalidTransition);
        auto result = Snapshot(latest_); result.win32Error = old->second.binding.win32Error; return result;
    }
    if (bp.observationImageSite) {
        if (*bp.observationImageSite != request || bp.observationImageRetiring)
            return Reject({"observation-image-site-conflict", ERROR_BUSY}, LedgerResult::Conflict);
        auto result = Snapshot(latest_); result.win32Error = 0; return result;
    }
    if (!bp.installed || bp.awaitingAttachBreak || bp.awaitingLoaderBreak)
        return Reject({"observation-image-awaiting-owner", ERROR_IO_PENDING}, LedgerResult::InvalidTransition);
    // 原CREATE/异常仍由既有绑定、来源ACK及Continue票据消费。临时站点必须排在其后，
    // 不能把Held改为Installing并收窄monitoredTid，令原停止账从消费者资格中消失。
    if (event_ || ledger_.UnresolvedNativeResponsibility())
        return Reject({"observation-image-awaiting-original-event", ERROR_IO_PENDING}, LedgerResult::InvalidTransition);
    const bool sharedPages = bp.automaticObservationOrigin && (!bp.executionPage || !bp.executionPage->WatchesImageWrites()) &&
        !bp.binding.retainedImageWriteWatch && !bp.request.selectedStack && !bp.request.monitoredTid && bp.request.observationOnly;
    if ((!sharedPages && (!bp.binding.observationOnly || !bp.slots.empty() || bp.executionPage)) ||
        bp.initialEntryBootstrap || (cold_ && cold_->HasObligations()))
        return Reject({"observation-image-existing-site-conflict", ERROR_BUSY}, LedgerResult::InvalidTransition);
    if (step_.Running() || step_.HasResources() || deferred_.HasObligations() || bp.pageAdvancing ||
        bp.interruptRequested || bp.interruptTid)
        return Reject({"observation-image-awaiting-native-transaction", ERROR_IO_PENDING}, LedgerResult::InvalidTransition);
    if (request.requestId.empty() || request.requestId.size() > 128 || !AbsoluteModulePath(request.modulePath) ||
        !request.rva || !request.tid || !request.threadCreation || !ValidNativeImageSha256(request.imageSha256))
        return Reject({"observation-image-invalid-site", ERROR_INVALID_PARAMETER}, LedgerResult::InvalidEvidence);
    Handle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, request.tid));
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!thread || GetProcessIdOfThread(thread.Get()) != bp.request.target.pid ||
        !GetThreadTimes(thread.Get(), &created, &exited, &kernel, &user) || FileTime(created) != request.threadCreation ||
        WaitForSingleObject(thread.Get(), 0) != WAIT_TIMEOUT)
        return Reject({"observation-image-thread-instance-mismatch", ERROR_INVALID_HANDLE}, LedgerResult::IdentityMismatch);
    Handle file(CreateFileW(request.modulePath.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    BY_HANDLE_FILE_INFORMATION fileIdentity{};
    if (!file || !GetFileInformationByHandle(file.Get(), &fileIdentity) ||
        (fileIdentity.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
        return Reject({"observation-image-file-unavailable", ERROR_FILE_INVALID}, LedgerResult::InvalidEvidence);
    if (sharedPages) {
        ObservationImageEntry entry;
        entry.request = request; entry.file = std::move(file); entry.fileIdentity = fileIdentity;
        entry.binding.requestId = request.requestId; entry.binding.state = NativeBreakpointState::Installing;
        entry.binding.monitoredTid = request.tid; entry.binding.monitoredThreadCreation = request.threadCreation;
        entry.binding.waitingForModule = true; entry.binding.independentImageEntry = true;
        entry.binding.stage = "observation-image-dr0-waiting";
        auto [saved, inserted] = bp.observationImageEntries.emplace(request.requestId, std::move(entry));
        if (!inserted) return Reject({"observation-image-site-conflict", ERROR_INVALID_DATA}, LedgerResult::Conflict);
        snapshotDirty_ = true;
        if (const auto error = RequestInterrupt(); error) {
            bp.observationImageEntries.erase(saved);
            return Reject(error, LedgerResult::InvalidTransition);
        }
        auto result = Snapshot(latest_); result.win32Error = 0; result.stage = "observation-image-site-accepted";
        return result;
    }
    auto nextRequest = bp.request;
    auto backup = std::make_pair(bp.request, bp.binding);
    auto site = request;
    NativeBreakpointBinding nextBinding;
    nextRequest.modulePath = request.modulePath; nextRequest.rva = request.rva; nextRequest.exportName.clear();
    nextRequest.imageSha256 = request.imageSha256; nextRequest.waitForModule = true; nextRequest.observationOnly = false;
    nextRequest.monitoredTid = request.tid; nextRequest.monitoredThreadCreation = request.threadCreation;
    nextBinding.requestId = request.requestId; nextBinding.state = NativeBreakpointState::Installing;
    nextBinding.monitoredTid = request.tid; nextBinding.monitoredThreadCreation = request.threadCreation;
    nextBinding.waitingForModule = true; nextBinding.stage = "observation-image-site-waiting";
    bp.observationImageBackup = std::move(backup); bp.observationImageSite = std::move(site);
    bp.restoredObservationImageSite.clear(); bp.request = std::move(nextRequest); bp.binding = std::move(nextBinding);
    bp.waitingModuleFile = std::move(file); bp.waitingModuleIdentity = fileIdentity; bp.installed = false;
    const auto error = RequestInterrupt();
    if (error) {
        const auto rollback = RestoreObservationImageSite();
        if (rollback) RequireRecovery(rollback);
        return Reject(error, LedgerResult::InvalidTransition);
    }
    auto result = Snapshot(latest_); result.win32Error = 0; result.stage = "observation-image-site-accepted";
    return result;
}

NativeError NativeDebugOwner::Impl::RestoreObservationImageSite()
{
    auto& bp = *breakpoint_;
    if (bp.observationImagePageBinding && bp.observationImageSite && bp.observationImagePageBinding->independentImageEntry) {
        const auto id = bp.observationImageSite->requestId;
        if (const auto error = RestoreIndependentImageEntries(id); error) return error;
        bp.restoredObservationImageSite = id;
        bp.observationImagePageBinding.reset(); bp.observationImageSite.reset(); bp.observationImagePageFile.Reset();
        bp.observationImageRetiring = false;
        return {};
    }
    if (bp.observationImagePageBinding && bp.observationImageSite) {
        if (!event_ || ledger_.UnresolvedNativeResponsibility() || step_.Running() || step_.HasResources() ||
            deferred_.HasObligations() || bp.pageAdvancing)
            return {"observation-image-restore-awaiting-original-event", ERROR_IO_PENDING};
        const auto& site = *bp.observationImagePageBinding;
        auto id = bp.observationImageSite->requestId;
        bool retained = false;
        if (site.address) {
            // 先取得保留责任槽；最后引用撤权后仍须排空原NX，不把OS队列未知伪装为已撤净。
            bp.observationImageProtectionPending.try_emplace(id, site.address & ~std::uint64_t{4095}, site.mappingGeneration);
            const bool present = std::any_of(bp.binding.executionRanges.begin(), bp.binding.executionRanges.end(),
                [&](const auto& range) { return range.siteRequestId == id; });
            const auto error = present ? bp.executionPage->RemoveImageEntry(process_.Get(), id, bp.binding.executionRanges, retained) : ERROR_SUCCESS;
            if (!present) retained = bp.executionPage->OwnsProtectionAt(site.address & ~std::uint64_t{4095}, site.mappingGeneration);
            if (error) { bp.observationImageProtectionPending.erase(id); return {"observation-image-remove-entry", error}; }
            if (!retained) bp.observationImageProtectionPending.erase(id);
        }
        bp.restoredObservationImageSite = std::move(id);
        bp.observationImagePageBinding.reset(); bp.observationImageSite.reset(); bp.observationImagePageFile.Reset();
        if (bp.binding.observationOnly && bp.executionPage && bp.executionPage->Ranges().empty() && !bp.executionPage->OwnsProtection()) bp.executionPage.reset();
        bp.observationImageRetiring = false;
        return {};
    }
    if (!bp.observationImageBackup || !bp.observationImageSite) return {};
    if ((!event_ && !bp.slots.empty()) || step_.Running() || step_.HasResources() ||
        (event_ && latest_->hitEventSerial == eventSerial_ && latest_->hit))
        return {"observation-image-restore-awaiting-event", ERROR_IO_PENDING};
    if (const auto error = RestoreBreakpoint(); error) return error;
    bp.restoredObservationImageSite = bp.observationImageSite->requestId;
    bp.request = std::move(bp.observationImageBackup->first);
    bp.binding = std::move(bp.observationImageBackup->second);
    bp.binding.state = event_ ? NativeBreakpointState::Held : NativeBreakpointState::Armed;
    bp.observationImageBackup.reset(); bp.observationImageSite.reset(); bp.observationImageRetiring = false;
    bp.waitingModuleFile.Reset(); bp.installed = true; bp.imageExecution.reset();
    return {};
}

NativeControlResult NativeDebugOwner::Impl::RetireObservationImageSite(const OwnerIdentity& owner, std::string_view requestId)
{
    if (owner != owner_ || !breakpoint_ || !attached_ || closing_ || breakpoint_->retire)
        return Reject({"observation-image-owner-unavailable", ERROR_INVALID_STATE}, LedgerResult::IdentityMismatch);
    auto& bp = *breakpoint_;
    if (const auto original = bp.observationImageEntries.find(requestId); original != bp.observationImageEntries.end()) {
        original->second.retiring = true;
        if (!original->second.retired) original->second.binding.state = NativeBreakpointState::Retiring;
        auto error = original->second.retired ? NativeError{} : RestoreIndependentImageEntries(requestId);
        if (!error) {
            original->second.retired = true; original->second.file.Reset();
            original->second.binding.state = NativeBreakpointState::Retired;
            original->second.binding.stage = "observation-image-site-restored";
            snapshotDirty_ = true;
        } else if (error.code == ERROR_IO_PENDING && !event_) {
            if (const auto interrupted = RequestInterrupt(); interrupted) error = interrupted;
        } else if (error.code != ERROR_IO_PENDING) RequireRecovery(error);
        auto result = Snapshot(latest_); result.win32Error = error.code;
        result.stage = error ? "observation-image-site-restore-pending" : "observation-image-site-restored";
        return result;
    }
    if (!bp.observationImageSite) {
        auto result = Snapshot(latest_);
        result.win32Error = bp.restoredObservationImageSite == requestId ? 0 : ERROR_INVALID_STATE;
        result.stage = result.win32Error ? "observation-image-site-unavailable" : "observation-image-site-restored";
        return result;
    }
    if (bp.observationImageSite->requestId != requestId)
        return Reject({"observation-image-retire-request-mismatch", ERROR_INVALID_DATA}, LedgerResult::Conflict);
    bp.observationImageRetiring = true;
    auto error = RestoreObservationImageSite();
    if (error.code == ERROR_IO_PENDING && !event_) {
        if (const auto interrupt = RequestInterrupt(); interrupt) { RequireRecovery(interrupt); error = interrupt; }
    } else if (error && error.code != ERROR_IO_PENDING) RequireRecovery(error);
    auto result = Snapshot(latest_); result.win32Error = error.code;
    result.stage = error ? "observation-image-site-restore-pending" : "observation-image-site-restored";
    return result;
}

NativeControlResult NativeDebugOwner::Impl::SetThreadTracking(const OwnerIdentity& owner, DWORD tid,
    std::uint64_t creation, bool tracking) {
    if (breakpoint_ && breakpoint_->request.selectedStack)
        return Reject({"selected-stack-thread-scope-frozen", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    if (owner != owner_ || !tid || !creation || closing_ || !attached_ || !breakpoint_ || breakpoint_->retire)
        return Reject({"thread-scope-owner-unavailable", ERROR_INVALID_STATE}, LedgerResult::IdentityMismatch);
    auto& bp = *breakpoint_;
    if (const auto error = native_owner_detail::CheckProcessIdentity(process_.Get(), bp.request.target); error)
        return Reject(error, LedgerResult::IdentityMismatch);
    if (WaitForSingleObject(process_.Get(), 0) != WAIT_TIMEOUT)
        return Reject({"thread-scope-process-ended", ERROR_PROCESS_ABORTED}, LedgerResult::IdentityMismatch);
    if (bp.request.monitoredTid && (tid != bp.request.monitoredTid || creation != bp.request.monitoredThreadCreation))
        return Reject({"thread-scope-outside-owner", ERROR_INVALID_HANDLE}, LedgerResult::IdentityMismatch);
    if (step_.Running() || step_.HasResources() || bp.pageAdvancing)
        return Reject({"thread-scope-awaiting-step", ERROR_IO_PENDING}, LedgerResult::InvalidTransition);
    Handle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, tid));
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!thread || GetProcessIdOfThread(thread.Get()) != bp.request.target.pid ||
        !GetThreadTimes(thread.Get(), &created, &exited, &kernel, &user) || FileTime(created) != creation ||
        WaitForSingleObject(thread.Get(), 0) != WAIT_TIMEOUT)
        return Reject({"thread-scope-instance-mismatch", ERROR_INVALID_HANDLE}, LedgerResult::IdentityMismatch);
    if (bp.helperThreads.Contains(thread.Get()))
        return Reject({"thread-scope-debug-helper-excluded", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    if (bp.initialEntryBootstrap)
        return Reject({"thread-scope-awaiting-image-entry", ERROR_IO_PENDING}, LedgerResult::InvalidTransition);
    if (!tracking) {
        bp.threadTracking.insert_or_assign({tid, creation}, false);
        if (const auto error = RestoreIndependentImageEntries({}, tid, creation); error) return Reject(error, LedgerResult::InvalidTransition);
    }
    if (bp.executionPage || bp.binding.rangeBytes) {
        if (bp.binding.retainedImageWriteWatch) {
            if (!event_) return Reject({"image-follow-thread-scope-held-event-required", ERROR_IO_PENDING}, LedgerResult::InvalidTransition);
            bp.threadTracking.insert_or_assign({tid, creation}, tracking);
            if (const auto error = EnrollImageWriteFollowThread(tid, thread.Get()); error) {
                RetireBreakpoint(error); RequireRecovery(error); return Reject(error, LedgerResult::InvalidTransition);
            }
            auto result = Snapshot(latest_);
            result.win32Error = 0; result.stage = "image-follow-thread-scope-applied-page-watch-retained";
            return result;
        }
        // 页保护仍作用于整个进程，不能宣称逐线程撤销成功；先应用强线程的观察范围。
        // 排除后的自有页异常由原内部推进事务放行，scopeOnly槽保留以冻结开放窗口的同伴。
        // 原Held及其停点身份不消费，恢复追踪也不自动Continue。
        bp.threadTracking.insert_or_assign({tid, creation}, tracking);
        return Reject({"thread-scope-process-page-protection-retained", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    }
    const auto applied = [&] {
        auto result = Snapshot(latest_);
        result.win32Error = ERROR_SUCCESS;
        result.stage = "thread-scope-applied";
        return result;
    };
    auto [selection, inserted] = bp.threadTracking.try_emplace({tid, creation}, false);
    (void)inserted;
    if (!tracking) selection->second = false; // 先封闭所有自动重登记路径；失败不重新开启。
    if (!bp.binding.observationOnly && bp.installed) {
        const auto error = native_owner_detail::SetNativeBreakpointThreadTracking(bp.slots, bp.request.target.pid,
            tid, creation, bp.binding.address, bp.debugControl, breakpointMembershipRevision_, tracking, event_.has_value());
        bp.binding.enrolledThreads = bp.slots.size();
        if (error) {
            if (bp.slots.contains(tid)) {
                RetireBreakpoint(error); // 未确认的DR/一次挂起责任留给同一owner原清退链。
                RequireRecovery(error);
            }
            return Reject(error, LedgerResult::InvalidTransition);
        }
    }
    selection->second = tracking;
    return applied(); // Held事件、原修订及用户暂停均不消费。
}

NativeError NativeDebugOwner::Impl::EnrollThread(DWORD tid, HANDLE eventThread) {
    auto& bp = *breakpoint_;
    if (bp.binding.observationOnly) return {};
    // 进程页保护的临时窗口必须暂停全部同伴；页槽只持有强句柄，不安装DR或授予观察资格。
    if (!bp.executionPage && !bp.request.selectedStack && bp.request.monitoredTid && tid != bp.request.monitoredTid) return {};
    if (!bp.executionPage && !bp.request.selectedStack && eventThread) {
        FILETIME creation{}, exited{}, kernel{}, user{};
        if (!GetThreadTimes(eventThread, &creation, &exited, &kernel, &user)) return WinError("identify-thread-scope-enrollment");
        if (ThreadExcluded(tid, FileTime(creation))) return {};
    }
    if (bp.request.monitoredTid && tid == bp.request.monitoredTid)
    {
        FILETIME creation{}, exited{}, kernel{}, user{}; // 安装前再次匹配真实线程创建代次，拒绝同号重用。
        if (!eventThread || !GetThreadTimes(eventThread, &creation, &exited, &kernel, &user) ||
            ((std::uint64_t(creation.dwHighDateTime) << 32) | creation.dwLowDateTime) != bp.request.monitoredThreadCreation ||
            (bp.request.selectedStack && !CompareObjectHandles(eventThread, selectedStackThread_.Get())))
            return {"enroll-selected-thread-identity-mismatch", ERROR_INVALID_HANDLE};
    }
    if (const auto error = VerifyBoundSite(); error) {
        if (!bp.executionPage || bp.pageAdvancing || step_.Running() || step_.HasResources()) return error;
        // DebugBreakProcess先产生助手CREATE_THREAD事件；此时已冻结目标，先归还NX再登记线程。
        // 不能在收到真正INT3前就因外部API重开X而退役原owner。
        if (const auto rearm = EnsureExecutionPageArmed(); rearm) return rearm;
        if (bp.binding.retainedImageWriteWatch)
            if (const auto verified = VerifyBoundSite(); verified) return verified;
    }
    if (bp.initialEntryBootstrap) {
        // 此阶段本owner从未写DR；即使地址恰好相同，也不能把新线程已有状态认作自有槽。
        const auto error = native_owner_detail::EnrollNativeBreakpointThread(bp.slots, bp.request.target.pid, tid,
            eventThread, bp.binding.address, bp.debugControl, breakpointMembershipRevision_, true);
        bp.binding.enrolledThreads = bp.slots.size();
        if (error) return error;
        const auto& slot = bp.slots.at(tid); // 登记器核验同一强对象后取得GET_CONTEXT句柄；枚举句柄只有查询权限。
        if (!slot.scopeOnly || slot.scopeSuspendOwned)
            return {"image-entry-bootstrap-thread-resources-pending", ERROR_INVALID_STATE};
        CONTEXT context{};
        context.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
        if (!GetThreadContext(slot.thread.Get(), &context)) return WinError("read-image-bootstrap-thread-context");
        if ((context.Dr7 & 0xff) || (context.EFlags & 0x100)) {
            FILETIME created{}, exited{}, kernel{}, user{};
            if (!GetThreadTimes(slot.thread.Get(), &created, &exited, &kernel, &user))
                return WinError("identify-image-bootstrap-thread-conflict");
            NativeThreadDebugConflict conflict;
            conflict.tid = tid;
            conflict.creationFileTime = FileTime(created);
            conflict.addresses = {context.Dr0, context.Dr1, context.Dr2, context.Dr3};
            conflict.dr6 = context.Dr6;
            conflict.dr7 = context.Dr7;
            conflict.flags = context.EFlags;
            return {"competing-thread-debug-state", ERROR_BUSY, conflict};
        }
        return {};
    }
    const auto error = bp.binding.retainedImageWriteWatch ? EnrollImageWriteFollowThread(tid, eventThread) :
        native_owner_detail::EnrollNativeBreakpointThread(bp.slots, bp.request.target.pid, tid,
            eventThread, bp.binding.address, bp.debugControl, breakpointMembershipRevision_,
            bp.executionPage.has_value() || (bp.request.selectedStack && tid != bp.request.monitoredTid));
    bp.binding.enrolledThreads = bp.slots.size();
    return error;
}

NativeError NativeDebugOwner::Impl::CoverBreakpointThreads(const std::vector<FrozenThread>& frozen) {
    OwnerIntervalScope timing(ownerTiming_, NativeOwnerTimingStage::ThreadCoverage);
    auto& bp = *breakpoint_;
    if (bp.binding.observationOnly) return {}; // 转换后的原观察owner按当前绑定安装DR0，原请求保持不变。
    // 等待模块时只有调试事件的进程级暂停责任，没有可安装的DR0地址。
    // 线程成员仍由调用方冻结；实际模块到来后再沿原安装路径登记，不提前占用空地址槽位。
    if (event_ && bp.binding.waitingForModule && !bp.binding.address && !bp.installed) return {};
    if (!event_ || !bp.installed) return {"breakpoint-thread-coverage-requires-event", ERROR_INVALID_STATE};
    if (const auto error = VerifyBoundSite(); error) {
        if (!bp.executionPage || bp.pageAdvancing || step_.Running() || step_.HasResources()) return error;
        // 线程集合覆盖同样先完成已登记页的恢复，避免新线程/暂停事件在原owner内被提前拒绝。
        if (const auto rearm = EnsureExecutionPageArmed(); rearm) return rearm;
        if (bp.binding.retainedImageWriteWatch)
            if (const auto verified = VerifyBoundSite(); verified) return verified;
    }
    for (const auto& thread : frozen) {
        const auto tid = thread.member.tid;
        // 选定线程只装一个DR0；所有同伴仍登记scope-only，沿原停止组与恢复账归还。
        if (bp.request.selectedStack) {
            const auto wait = WaitForSingleObject(thread.handle.Get(), 0);
            if (wait == WAIT_OBJECT_0) continue;
            if (wait != WAIT_TIMEOUT) return WinError("check-selected-stack-covered-thread");
            if (const auto error = EnrollThread(tid, thread.handle.Get()); error) return error;
            continue;
        }
        if (!bp.executionPage && bp.request.monitoredTid && (tid != bp.request.monitoredTid ||
            thread.member.creationTime != bp.request.monitoredThreadCreation)) continue;
        if (!bp.executionPage && ThreadExcluded(tid, thread.member.creationTime)) continue;
        const auto wait = WaitForSingleObject(thread.handle.Get(), 0);
        if (wait == WAIT_OBJECT_0) continue;
        if (wait != WAIT_TIMEOUT) return WinError("check-breakpoint-covered-thread");
        if (bp.initialEntryBootstrap) {
            if (const auto error = EnrollThread(tid, thread.handle.Get()); error) return error;
            continue; // 原INT3仍武装；普通停止组覆盖不能提前安装DR0。
        }
        // 枚举可能先看见尚未分发CREATE_THREAD的对象；在当前事件内完成登记后才允许放行。
        const auto error = bp.binding.retainedImageWriteWatch ? EnrollImageWriteFollowThread(tid, thread.handle.Get()) :
            native_owner_detail::EnrollNativeBreakpointThread(bp.slots, bp.request.target.pid,
                tid, thread.handle.Get(), bp.binding.address, bp.debugControl, breakpointMembershipRevision_, bp.executionPage.has_value());
        bp.binding.enrolledThreads = bp.slots.size(); // 部分安装失败也保留已取得的槽位恢复责任。
        if (error) return error;
        if (step_.Running()) {
            const auto slot = bp.slots.find(tid);
            if (bp.internalPageAdvance && InternalPageControlHelper(slot->second.thread.Get())) continue;
            if (const auto hold = step_.Enroll(slot->second.thread.Get()); hold) return {hold.stage, hold.code};
        }
    }
    return {};
}

// 独立入口只取得一个原强线程的DR0。主观察请求、CREATE目录和其它页责任保持原归属。
NativeError NativeDebugOwner::Impl::InstallIndependentImageEntry(NativeBreakpointBinding& output,
    NativeImageSite site, DWORD tid, std::uint64_t creation, bool threadEntry, std::uint64_t loadEvent,
    HANDLE originalThread)
{
    auto& bp = *breakpoint_;
    const bool originalThreadEntry = threadEntry && bp.request.retainDebugThreadEntries &&
        !bp.request.monitoredTid && event_ && event_->dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT &&
        event_->dwThreadId == tid && bp.executionPage && !bp.executionPage->WatchesImageWrites();
    if (!event_ || !tid || !creation || (!bp.automaticObservationOrigin && !originalThreadEntry) || closing_ || bp.retire ||
        step_.Running() || step_.HasResources() || bp.pageAdvancing || ThreadExcluded(tid, creation))
        return {"independent-image-entry-native-boundary-required", ERROR_INVALID_STATE};
    if (bp.binding.imageBindingRevision == UINT64_MAX)
        return {"independent-image-entry-revision-overflow", ERROR_ARITHMETIC_OVERFLOW};
    if (const auto error = CheckProcessIdentity(process_.Get(), bp.request.target); error) return error;
    if (const auto error = VerifyNativeImageExecutionSite(process_.Get(), site); error)
        return {"independent-image-entry-mapping-changed", error};
    for (const auto& [id, entry] : bp.imageEntries) {
        (void)id;
        if (entry.binding.monitoredTid == tid && entry.binding.monitoredThreadCreation == creation)
            return {"independent-image-entry-thread-slot-conflict", ERROR_BUSY}; // 多来源/多地址均不覆盖先前原责任。
    }
    Handle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, tid));
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!thread || GetProcessIdOfThread(thread.Get()) != bp.request.target.pid ||
        !GetThreadTimes(thread.Get(), &created, &exited, &kernel, &user) || FileTime(created) != creation ||
        WaitForSingleObject(thread.Get(), 0) != WAIT_TIMEOUT ||
        (originalThread && !CompareObjectHandles(thread.Get(), originalThread)))
        return {"independent-image-entry-thread-instance-mismatch", ERROR_INVALID_HANDLE};
    if (bp.helperThreads.Contains(thread.Get()) || bp.agentLoaderThreads.Contains(thread.Get()))
        return {"independent-image-entry-control-thread-excluded", ERROR_NOT_SUPPORTED};
    try {
        auto ready = output;
        ready.address = site.address; ready.moduleBase = site.base; ready.rva = site.rva;
        ready.allocationBase = site.allocationBase; ready.regionBase = site.regionBase; ready.regionBytes = site.regionBytes;
        ready.regionProtection = site.regionProtection; ready.allocationProtection = site.allocationProtection;
        ready.memoryType = MEM_IMAGE; ready.rangeBytes = 0; ready.writeWatchBytes = 0;
        ready.explicitImageAddress = true; ready.independentImageEntry = true; ready.observationOnly = false;
        ready.monitoredTid = tid; ready.monitoredThreadCreation = creation;
        ready.imageBindingRevision = bp.binding.imageBindingRevision + 1;
        ready.imageEntryBytes.resize((std::min)(std::size_t{16}, site.regionBytes - (site.address - site.regionBase)));
        SIZE_T read = 0;
        if (ready.imageEntryBytes.empty() || !ReadProcessMemory(process_.Get(), reinterpret_cast<const void*>(site.address),
            ready.imageEntryBytes.data(), ready.imageEntryBytes.size(), &read) || read != ready.imageEntryBytes.size())
            return {"independent-image-entry-read", ERROR_PARTIAL_COPY};
        const NativeMappingSpan span{site.address & ~std::uint64_t{4095}, 4096};
        if (const auto error = PrepareMappingLedger(); error) return error;
        // 同一原映射中的新来源引用仍可靠的原代；不得由再次Admit撤掉同页其它入口资格。
        const auto current = mappings_->Current(*mappingIdentity_, span);
        if (current.executionAuthorized && !mappingAdmissionClosed_) {
            ready.mappingGeneration = current.generation; ready.mappingRange = span;
            ready.mappingScope = NativeMappingDecisionScope::OwnerLocal;
        } else if (const auto error = AdmitMapping(span, ready.requestId, {}, false, &ready); error) return error;
        NativeExecutionRange range{span.base, span.bytes, site.allocationBase, site.address,
            ready.imageBindingRevision, ready.imageEntryBytes, MEM_IMAGE, ready.mappingGeneration};
        range.siteRequestId = ready.requestId; range.monitoredTid = tid; range.monitoredThreadCreation = creation;
        range.imageSha256 = ready.imageSha256.value_or(""); range.imageLoadEventSerial = loadEvent;
        range.automaticThreadEntry = threadEntry; range.threadEntryEventSerial = threadEntry ? eventSerial_ : 0;
        ready.executionRanges = {range};
        ready.waitingForModule = false; ready.state = NativeBreakpointState::Armed;
        ready.stage = "independent-image-entry-dr0-armed";
        auto ranges = bp.binding.executionRanges;
        ranges.push_back(range); // 所有发布分配先于SetThreadContext。
        auto [installed, inserted] = bp.imageEntries.try_emplace(ready.requestId);
        if (!inserted) return {"independent-image-entry-request-conflict", ERROR_ALREADY_EXISTS};
        auto& entry = installed->second;
        entry.binding = ready; entry.site = std::move(site);
        const auto error = native_owner_detail::EnrollNativeImageBreakpointThread(entry.slots, bp.request.target.pid,
            tid, thread.Get(), ready.address, breakpointMembershipRevision_, targetMachine_ == IMAGE_FILE_MACHINE_I386);
        if (error) {
            output.debugConflict = error.debugConflict;
            if (error.debugConflict && !bp.binding.debugConflict) bp.binding.debugConflict = error.debugConflict;
            const auto restored = native_owner_detail::RestoreNativeBreakpointThreads(entry.slots, ready.address);
            if (entry.slots.empty()) bp.imageEntries.erase(installed);
            else RequireRecovery(restored ? restored : error); // Set/回读失败仍保留真实原槽责任。
            return error;
        }
        entry.binding.enrolledThreads = entry.slots.size();
        ready.enrolledThreads = entry.slots.size();
        output = std::move(ready); bp.binding.executionRanges = std::move(ranges);
        ++bp.binding.imageBindingRevision;
        return {};
    } catch (const std::bad_alloc&) {
        const auto incomplete = bp.imageEntries.find(output.requestId);
        if (incomplete != bp.imageEntries.end() && incomplete->second.slots.empty()) bp.imageEntries.erase(incomplete);
        return {"independent-image-entry-allocation", ERROR_NOT_ENOUGH_MEMORY};
    }
}

NativeError NativeDebugOwner::Impl::VerifyIndependentImageEntry(const IndependentImageEntry& entry,
    NativeImageEntryRead* read)
{
    const auto& b = entry.binding;
    if (entry.mappingRevoked || !mappings_ || !mappingIdentity_ || mappingAdmissionClosed_ ||
        !mappings_->Check(*mappingIdentity_, b.mappingGeneration, b.mappingRange).executionAuthorized)
        return {"independent-image-entry-generation-retired", ERROR_INVALID_STATE};
    if (const auto error = VerifyNativeImageExecutionSite(process_.Get(), entry.site); error)
        return {"independent-image-entry-mapping-changed", error};
    std::array<std::uint8_t, 16> bytes{}; SIZE_T transferred = 0;
    if (b.imageEntryBytes.empty() || b.imageEntryBytes.size() > bytes.size() ||
        !ReadImageEntry(process_.Get(), b.address, bytes.data(), b.imageEntryBytes.size(), transferred, read) ||
        transferred != b.imageEntryBytes.size() || !std::equal(b.imageEntryBytes.begin(), b.imageEntryBytes.end(), bytes.begin()))
        return {"independent-image-entry-bytes-changed", ERROR_INVALID_DATA};
    return {};
}

NativeError NativeDebugOwner::Impl::RestoreIndependentImageEntries(std::string_view requestId, DWORD tid, std::uint64_t creation)
{
    auto& bp = *breakpoint_;
    snapshotDirty_ = true;
    const std::string selectedRequest(requestId); // 调用者可能借用将被实际恢复并erase的原key。
    NativeError first;
    for (auto it = bp.imageEntries.begin(); it != bp.imageEntries.end();) {
        auto& entry = it->second;
        if ((!selectedRequest.empty() && it->first != selectedRequest) || (tid && (entry.binding.monitoredTid != tid || (creation && entry.binding.monitoredThreadCreation != creation)))) { ++it; continue; }
        const bool held = event_ && event_->dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
            event_->dwThreadId == entry.binding.monitoredTid && entry.hitEvent == eventDiagnostic_.event;
        auto freeze = held ? NativeImageBreakpointFreeze::OwnedEntryDebugEvent : NativeImageBreakpointFreeze::None;
        if (!held && event_ && latest_ && event_->dwProcessId == bp.request.target.pid &&
            eventDiagnostic_.pid == bp.request.target.pid && eventDiagnostic_.event.backendInstanceId == owner_.backendInstanceId &&
            eventDiagnostic_.event.serial == eventSerial_ && failedContinueSerial_ != eventSerial_) {
            const auto responsibility = ledger_.UnresolvedNativeResponsibility();
            const auto group = responsibility ? ledger_.Query(responsibility->groupId) : std::nullopt;
            if (responsibility && responsibility->event == eventDiagnostic_.event && group && !group->historical &&
                (responsibility->state == EventState::Held || responsibility->state == EventState::Retryable) &&
                (group->nativeEventState == EventState::Held || group->nativeEventState == EventState::Retryable)) {
                const auto thread = std::find_if(latest_->frozenThreads.begin(), latest_->frozenThreads.end(), [&](const auto& value) {
                    return value.tid == entry.binding.monitoredTid && value.creationTime == entry.binding.monitoredThreadCreation &&
                        value.identity.processInstanceId == latest_->processInstanceId;
                });
                if (latest_->groupId == responsibility->groupId && thread != latest_->frozenThreads.end() &&
                    std::any_of(group->members.begin(), group->members.end(), [&](const auto& member) {
                        return member.threadId == thread->identity.threadId && member.evidence == MemberEvidence::CoveredByEvent;
                    })) freeze = NativeImageBreakpointFreeze::CoveredByOriginalDebugEvent;
            }
        }
        // 其它线程的原debug事件只提供暂停覆盖，不授予消费该槽尚未交付B0的资格。
        entry.inFlightTrap.reset();
        bool raised = false;
        const auto error = native_owner_detail::RestoreNativeImageBreakpointThread(entry.slots, bp.request.target.pid,
            entry.binding.monitoredTid, entry.binding.monitoredThreadCreation, entry.binding.address, freeze, raised,
            freeze == NativeImageBreakpointFreeze::None ? std::nullopt : std::optional(eventDiagnostic_.event));
        if (raised && error.code == ERROR_IO_PENDING && error.registerWrite &&
            freeze == NativeImageBreakpointFreeze::CoveredByOriginalDebugEvent)
            entry.inFlightTrap = error.registerWrite;
        if (error || !entry.slots.empty()) {
            const auto failure = error ? error : NativeError{"independent-image-entry-restore-incomplete", ERROR_INVALID_STATE};
            if (!first || (first.code == ERROR_IO_PENDING && failure.code != ERROR_IO_PENDING)) first = failure;
            ++it; continue;
        }
        if (held && latest_->hitEventSerial == eventSerial_ && latest_->stoppedBinding &&
            latest_->stoppedBinding->requestId == it->first) latest_->independentSlotRestored = true; // 已接住的原事件继续时不再写已归还的DR0。
        const auto id = it->first;
        if (const auto source = bp.observationImageEntries.find(id); source != bp.observationImageEntries.end()) {
            source->second.retired = true; source->second.file.Reset();
            source->second.binding.state = NativeBreakpointState::Retired;
            source->second.binding.stage = "observation-image-site-restored";
        }
        bp.binding.executionRanges.erase(std::remove_if(bp.binding.executionRanges.begin(), bp.binding.executionRanges.end(),
            [&](const auto& range) { return range.siteRequestId == id; }), bp.binding.executionRanges.end());
        if (bp.observationImageSite && bp.observationImageSite->requestId == id) {
            bp.restoredObservationImageSite = id;
            bp.observationImagePageBinding.reset(); bp.observationImageSite.reset(); bp.observationImagePageFile.Reset();
            bp.observationImageRetiring = false;
        }
        it = bp.imageEntries.erase(it);
    }
    return first;
}

bool NativeDebugOwner::Impl::AcknowledgeReleaseReadback(const OwnerIdentity& owner, std::string_view groupId)
{
    if (owner != owner_) return false;
    const auto state = Query(std::string(groupId)); // 原停止组自己的冻结绑定及真实释放，不借最新停止组。
    if (breakpoint_ && state.breakpoint && state.breakpoint->independentImageEntry) {
        const auto found = breakpoint_->imageEntries.find(state.breakpoint->requestId);
        if (found != breakpoint_->imageEntries.end()) {
            const auto& binding = found->second.binding;
            const auto proof = state.release ? (state.release->readback ? state.release->readback : state.release->receipt) : std::nullopt;
            if (binding.address != state.breakpoint->address || binding.mappingGeneration != state.breakpoint->mappingGeneration ||
                binding.monitoredTid != state.breakpoint->monitoredTid || binding.monitoredThreadCreation != state.breakpoint->monitoredThreadCreation ||
                !state.release || (!state.release->eventRetiredOnExit && (!proof || proof->result != ReleaseResult::Continued))) return false;
            const auto error = RestoreIndependentImageEntries(found->first);
            if (error) {
                if (error.code != ERROR_IO_PENDING) RequireRecovery(error);
                return false; // 原组仍被真实保留；已raised的B0由下一原debug事件接住后恢复。
            }
        }
    }
    return ledger_.AcknowledgeReleaseReadback(groupId);
}

bool NativeDebugOwner::Impl::ReceiveIndependentImageEntry(const DEBUG_EVENT& event)
{
    if (event.dwDebugEventCode != EXCEPTION_DEBUG_EVENT || !event.u.Exception.dwFirstChance ||
        (event.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_SINGLE_STEP &&
            !(targetMachine_ == IMAGE_FILE_MACHINE_I386 && event.u.Exception.ExceptionRecord.ExceptionCode == 0x4000001e))) return false;
    auto& bp = *breakpoint_;
    for (auto& [id, entry] : bp.imageEntries) {
        if (event.dwThreadId != entry.binding.monitoredTid) continue;
        const auto slot = entry.slots.find(event.dwThreadId);
        if (slot == entry.slots.end()) continue;
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!GetThreadTimes(slot->second.thread.Get(), &created, &exited, &kernel, &user) ||
            FileTime(created) != entry.binding.monitoredThreadCreation ||
            eventDiagnostic_.exceptionThreadCreationTime != entry.binding.monitoredThreadCreation ||
            !exceptionThread_ || !CompareObjectHandles(exceptionThread_.Get(), slot->second.thread.Get())) continue;
        native_owner_detail::NativeDebugRegisterContext context;
        if (const auto error = native_owner_detail::ReadNativeDebugRegisterContext(slot->second.thread.Get(),
            targetMachine_ == IMAGE_FILE_MACHINE_I386, context); error) { RequireRecovery(error); return true; }
        constexpr std::uint64_t reasons = 0xe00f;
        if ((context.dr6 & reasons) != 1 || context.addresses[0] != entry.binding.address ||
            (context.dr7 & 0xf0003) != kDr0Local || context.ip != entry.binding.address ||
            reinterpret_cast<std::uintptr_t>(event.u.Exception.ExceptionRecord.ExceptionAddress) != entry.binding.address)
            continue; // 混合BS/用户槽、普通AV和未证实来源一律留原应用异常分派。
        const auto& original = eventDiagnostic_.exceptionDebugContext;
        const bool originalMatches = original && !eventDiagnostic_.exceptionContextError &&
            original->dr0 == context.addresses[0] && original->dr1 == context.addresses[1] &&
            original->dr2 == context.addresses[2] && original->dr3 == context.addresses[3] &&
            original->dr6 == context.dr6 && original->dr7 == context.dr7 && original->flags == context.flags;
        entry.hitEvent = eventDiagnostic_.event; // 原强线程实际纯B0；不向后来事件转交frozen资格。
        if (!originalMatches) {
            // 同一仍Held事件的真实第二次读取只用于恢复已证明的原槽，不补旧诊断或发布EnterAttempt。
            const bool competingOriginal = original && ((original->dr6 & reasons) != 1 || original->dr0 != entry.binding.address ||
                (original->dr7 & 0xf0003) != kDr0Local);
            bp.cleanupDisposition = competingOriginal ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE;
            if (competingOriginal) FreezeDispatchedException();
            const auto restored = RestoreIndependentImageEntries(id);
            RequireRecovery(restored ? restored : NativeError{"independent-image-entry-original-context-unavailable",
                eventDiagnostic_.exceptionContextError ? eventDiagnostic_.exceptionContextError : ERROR_INVALID_DATA});
            return true;
        }
        bp.cleanupDisposition = DBG_CONTINUE; // 建组前错误仍能归还本端事件；成功后改由原ledger消费。
        const auto source = bp.observationImageEntries.find(id);
        const bool revoked = ThreadExcluded(entry.binding.monitoredTid, entry.binding.monitoredThreadCreation) ||
            (source != bp.observationImageEntries.end() && (source->second.retiring || source->second.retired));
        if (closing_ || bp.retire || revoked) {
            bp.cleanupDisposition = DBG_CONTINUE;
            if (const auto error = RestoreIndependentImageEntries(id); error) { RequireRecovery(error); return true; }
            FinishBreakpointEvent(DBG_CONTINUE); return true;
        }
        if (const auto error = VerifyIndependentImageEntry(entry); error) {
            bp.cleanupDisposition = DBG_CONTINUE; // 本端纯B0归属已证，失败只取消该槽；不是执行证据。
            const auto restored = RestoreIndependentImageEntries(id);
            RequireRecovery(restored ? restored : error); return true;
        }
        if (const auto error = AdoptBreakpointHit({}, false, DBG_CONTINUE, entry.binding.address, false, {}, {}, false,
            &entry.binding); error) { RequireRecovery(error); return true; }
        bp.cleanupDisposition.reset();
        return true;
    }
    return false;
}

NativeError NativeDebugOwner::Impl::InstallIndependentObservationImageEntries(std::uintptr_t eventImageBase)
{
    auto& bp = *breakpoint_;
    if (!event_ || ledger_.UnresolvedNativeResponsibility() || step_.Running() || step_.HasResources() ||
        deferred_.HasObligations() || bp.pageAdvancing || closing_ || bp.retire) return {};
    for (auto& [id, original] : bp.observationImageEntries) {
        (void)id;
        auto& bound = original.binding;
        if (original.retired || original.retiring || bound.address || bound.win32Error) continue;
        const auto fail = [&](NativeError error) {
            bound.state = NativeBreakpointState::Rejected; bound.stage = error.stage; bound.win32Error = error.code;
        };
        if (!imageLoads_ || !imageLoads_->JournalComplete()) { fail({"observation-image-load-source-unavailable", ERROR_INVALID_STATE}); continue; }
        auto base = eventImageBase;
        if (!base) for (const auto& load : imageLoads_->Loads()) {
            if (load.state != NativeImageLoadRecordState::EligibleInObservedStream ||
                load.load.kind != NativeImageLoadKind::ModuleLoad || !load.load.imageBase ||
                bp.imageIdentity.MatchFile(*load.load.imageBase, original.fileIdentity)) continue;
            if (base && base != *load.load.imageBase) { fail({"observation-image-ambiguous-original-load", ERROR_DUP_NAME}); break; }
            base = static_cast<std::uintptr_t>(*load.load.imageBase);
        }
        if (bound.win32Error || !base || bp.imageIdentity.MatchFile(base, original.fileIdentity)) continue;
        const auto load = imageLoads_->ObservedLoadAt(base);
        if (!load || load->state != NativeImageLoadRecordState::EligibleInObservedStream ||
            load->load.kind != NativeImageLoadKind::ModuleLoad || load->load.file != NativeImageLoadFile::PresentInOriginalEvent ||
            !load->load.source.event.serial) { fail({"observation-image-original-load-unqualified", ERROR_INVALID_DATA}); continue; }
        const auto& request = original.request;
        NativeImageSite site;
        const auto resolved = ResolveNativeImageSite(process_.Get(), bp.request.target.pid, request.modulePath,
            request.rva, {}, site, 0, false, base, targetMachine_);
        if (resolved) { fail({"observation-image-resolve-original-load", resolved}); continue; }
        std::string sha;
        if (const auto error = bp.imageIdentity.Verify(base, request.imageSha256, sha, true); error) { fail(error); continue; }
        bound.imageSha256 = std::move(sha);
        if (const auto error = InstallIndependentImageEntry(bound, std::move(site), request.tid,
            request.threadCreation, false, load->load.source.event.serial); error) fail(error);
    }
    return {};
}

NativeError NativeDebugOwner::Impl::InstallObservationImagePage(std::uintptr_t eventImageBase)
{
    auto& bp = *breakpoint_;
    if (const auto error = InstallIndependentObservationImageEntries(eventImageBase); error) return error;
    if (!bp.observationImagePageBinding || !bp.observationImageSite || bp.observationImageRetiring) return {};
    auto& bound = *bp.observationImagePageBinding;
    if (bound.address || bound.win32Error) return {};
    if (!event_ || ledger_.UnresolvedNativeResponsibility() || step_.Running() || step_.HasResources() ||
        deferred_.HasObligations() || bp.pageAdvancing) return {}; // 保原债，下一原事件/中断重试。
    const auto fail = [&](NativeError error) {
        bound.state = NativeBreakpointState::Rejected; bound.stage = error.stage; bound.win32Error = error.code;
        return error; // 仅该站点失败，不退休仍可靠的原观察者。
    };
    const auto& request = *bp.observationImageSite;
    if (!bp.executionPage && bp.automaticObservationOrigin && bp.binding.observationOnly) bp.executionPage.emplace();
    if (!bp.executionPage || bp.executionPage->WatchesImageWrites() || !imageLoads_ || !imageLoads_->JournalComplete())
        return fail({"observation-image-load-source-unavailable", ERROR_INVALID_STATE});
    auto base = eventImageBase;
    if (!base) {
        for (const auto& load : imageLoads_->Loads()) {
            if (load.state != NativeImageLoadRecordState::EligibleInObservedStream ||
                load.load.kind != NativeImageLoadKind::ModuleLoad || !load.load.imageBase ||
                bp.imageIdentity.MatchFile(*load.load.imageBase, bp.observationImagePageFileIdentity)) continue;
            if (base && base != *load.load.imageBase)
                return fail({"observation-image-ambiguous-original-load", ERROR_DUP_NAME});
            base = static_cast<std::uintptr_t>(*load.load.imageBase);
        }
    }
    if (!base) return {}; // waiting只说明原模块尚无合格LOAD，不授执行资格。
    if (bp.imageIdentity.MatchFile(base, bp.observationImagePageFileIdentity)) return {};
    const auto load = imageLoads_->ObservedLoadAt(base);
    if (!load || load->state != NativeImageLoadRecordState::EligibleInObservedStream ||
        load->load.kind != NativeImageLoadKind::ModuleLoad || load->load.file != NativeImageLoadFile::PresentInOriginalEvent ||
        !load->load.source.event.serial) return fail({"observation-image-original-load-unqualified", ERROR_INVALID_DATA});
    if (base > UINT64_MAX - request.rva) return fail({"observation-image-rva-overflow", ERROR_INVALID_ADDRESS});
    Handle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, request.tid));
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!thread || GetProcessIdOfThread(thread.Get()) != bp.request.target.pid ||
        !GetThreadTimes(thread.Get(), &created, &exited, &kernel, &user) || FileTime(created) != request.threadCreation ||
        WaitForSingleObject(thread.Get(), 0) != WAIT_TIMEOUT)
        return fail({"observation-image-thread-ended-before-install", ERROR_THREAD_NOT_IN_PROCESS});
    const bool firstPage = bp.binding.observationOnly && bp.executionPage->Ranges().empty() && !bp.executionPage->OwnsProtection();
    std::optional<NativeBreakpointBinding> bootstrapOriginal;
    if (firstPage) {
        try {
            bootstrapOriginal = bp.binding;
            std::vector<FrozenThread> threads;
            if (const auto error = CaptureThreads(bp.request.target.pid, latest_->processInstanceId, threadIds_, threads); error) return fail(error);
            bp.binding.observationOnly = false;
            for (const auto& member : threads) {
                if (const auto error = EnrollThread(member.member.tid, member.handle.Get()); error) {
                    bp.binding = std::move(*bootstrapOriginal); bp.slots.clear(); return fail(error);
                }
            }
        } catch (const std::bad_alloc&) {
            if (bootstrapOriginal) bp.binding = std::move(*bootstrapOriginal);
            bp.slots.clear(); return fail({"observation-image-first-page-threads-allocation", ERROR_NOT_ENOUGH_MEMORY});
        }
    }
    const auto abortFirst = [&](NativeError error) {
        if (bootstrapOriginal && !bp.executionPage->OwnsProtection()) {
            bp.binding = std::move(*bootstrapOriginal); bootstrapOriginal.reset(); bp.slots.clear();
        }
        return fail(error);
    };
    if (!bp.slots.contains(request.tid)) {
        if (const auto error = EnrollThread(request.tid); error) return abortFirst(error);
    }
    const auto selected = bp.slots.find(request.tid);
    if (selected == bp.slots.end() || !CompareObjectHandles(selected->second.thread.Get(), thread.Get()))
        return abortFirst({"observation-image-thread-not-enrolled", ERROR_INVALID_HANDLE});
    if (!firstPage) if (const auto error = VerifyExecutionPages()) return abortFirst({"observation-image-existing-pages-invalid", error});
    NativeImageSite site;
    const auto protection = bp.executionPage->OwnedImageOriginalProtection(base + request.rva);
    const auto resolved = ResolveNativeImageSite(process_.Get(), bp.request.target.pid, request.modulePath,
        request.rva, {}, site, 0, false, base, IMAGE_FILE_MACHINE_AMD64, protection);
    if (resolved) return abortFirst({"observation-image-resolve-original-load", resolved});
    std::string sha;
    if (const auto error = bp.imageIdentity.Verify(base, request.imageSha256, sha, true); error) return abortFirst(error);
    if (bp.binding.imageBindingRevision == UINT64_MAX) return abortFirst({"observation-image-revision-overflow", ERROR_ARITHMETIC_OVERFLOW});
    try {
        NativeExecutionRange entry;
        entry.siteRequestId = request.requestId; entry.monitoredTid = request.tid; entry.monitoredThreadCreation = request.threadCreation;
        entry.imageSha256 = sha; entry.imageLoadEventSerial = load->load.source.event.serial;
        const auto remaining = site.regionBytes - (site.address - site.regionBase);
        std::vector<std::uint8_t> bytes((std::min)(std::size_t{16}, remaining));
        SIZE_T read = 0;
        if (!ReadProcessMemory(process_.Get(), reinterpret_cast<const void*>(site.address), bytes.data(), bytes.size(), &read) || read != bytes.size())
            return abortFirst({"observation-image-entry-read", ERROR_PARTIAL_COPY});
        auto ready = bound;
        ready.address = site.address; ready.moduleBase = site.base; ready.rva = site.rva;
        ready.allocationBase = site.allocationBase; ready.regionBase = site.regionBase; ready.regionBytes = site.regionBytes;
        ready.regionProtection = site.regionProtection; ready.memoryType = MEM_IMAGE; ready.imageSha256 = sha;
        ready.imageBindingRevision = bp.binding.imageBindingRevision + 1; ready.imageEntryBytes = bytes;
        ready.enrolledThreads = bp.slots.size();
        ready.waitingForModule = false; ready.state = NativeBreakpointState::Armed; ready.stage = "observation-image-page-armed";
        bool rollback = true;
        const auto added = bp.executionPage->AddImageEntry(process_.Get(), site.address, ready.imageBindingRevision, bytes, rollback, &entry);
        if (added) {
            if (!rollback) RequireRecovery({"observation-image-entry-rollback-pending", added});
            return abortFirst({"observation-image-entry-add", added});
        }
        if (firstPage) {
            bp.binding.address = site.address; bp.binding.rangeBytes = 4096; bp.binding.moduleBase = site.base; bp.binding.rva = site.rva;
            bp.binding.memoryType = MEM_IMAGE; bp.binding.allocationBase = site.allocationBase;
            bp.binding.regionBase = site.regionBase; bp.binding.regionBytes = site.regionBytes; bp.binding.regionProtection = site.regionProtection;
            bp.binding.allocationProtection = site.allocationProtection;
            bp.binding.explicitImageAddress = true; bp.binding.imageSha256 = sha; bp.binding.imageEntryBytes = bytes;
            bp.binding.enrolledThreads = bp.slots.size(); bp.debugControl = 0;
        }
        ++bp.binding.imageBindingRevision;
        if (const auto admitted = AdmitPageMappings(request.requestId); admitted) {
            RequireRecovery(admitted); return fail(admitted); // 保护已取得，原owner保留恢复责任。
        }
        const auto found = std::find_if(bp.binding.executionRanges.begin(), bp.binding.executionRanges.end(), [&](const auto& range) {
            return range.siteRequestId == request.requestId;
        });
        if (found == bp.binding.executionRanges.end() || !found->mappingGeneration) {
            const NativeError error{"observation-image-entry-generation-missing", ERROR_INVALID_DATA};
            RequireRecovery(error); return fail(error);
        }
        ready.mappingGeneration = found->mappingGeneration; ready.mappingRange = {found->base, found->bytes};
        bound = std::move(ready);
        return {};
    } catch (const std::bad_alloc&) {
        const NativeError error{"observation-image-entry-allocation", ERROR_NOT_ENOUGH_MEMORY};
        if (bp.executionPage && bp.executionPage->Ranges().size() != bp.binding.executionRanges.size()) RequireRecovery(error);
        return abortFirst(error);
    }
}

NativeError NativeDebugOwner::Impl::CollectProcessImageWriteRanges(std::optional<std::uint64_t> selectedImage,
    std::vector<NativeMappingSpan>& spans, std::vector<NativeImageWritePageSelection>& selection)
{
    if (!breakpoint_ || !breakpoint_->request.imageWriteProcess || !event_ || !process_ ||
        !imageLoads_ || !imageLoads_->JournalComplete())
        return {"image-write-process-load-source-unavailable", ERROR_INVALID_STATE};
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    if (system.dwPageSize != 4096) return {"image-write-process-page-size", ERROR_NOT_SUPPORTED};
    const auto observe = [&](std::uint64_t image, std::uint64_t address, std::uint64_t bytes,
        DWORD protection, const char* stage, DWORD error, bool chosen) {
        if (!selection.empty()) {
            auto& last = selection.back();
            if (last.imageBase == image && last.eventSerial == eventSerial_ && last.protection == protection &&
                last.error == error && last.selected == chosen && std::string_view(last.stage) == stage &&
                last.bytes <= UINT64_MAX - last.address && last.address + last.bytes == address &&
                bytes <= UINT64_MAX - last.bytes) { last.bytes += bytes; return; }
        }
        selection.push_back({image, address, bytes, eventSerial_, protection, error, stage, chosen});
    };
    try {
        bool observedSelectedImage = false;
        for (const auto& load : imageLoads_->Loads()) {
            if (load.state != NativeImageLoadRecordState::EligibleInObservedStream || !load.load.imageBase ||
                (selectedImage && *selectedImage != *load.load.imageBase)) continue;
            if (breakpoint_->request.observationOnly && load.load.kind != NativeImageLoadKind::ProcessCreate) continue;
            observedSelectedImage = true;
            const auto image = *load.load.imageBase;
            auto& known = breakpoint_->processImageCode;
            const auto key = std::pair{image, load.load.source.event.serial};
            auto frozen = known.find(key);
            if (frozen == known.end()) {
                NativeImageCodeSelection code;
                if (const auto error = ReadNativeImageWriteLayout(process_.Get(), image, code.layout)) {
                    observe(image, image, 0, 0, "image-write-process-pe-unavailable", error, false);
                    return {"image-write-process-pe-unavailable", error};
                }
                code.layout.revision = 2;
                code.layout.allocationBase = image;
                code.layout.loadEventSerial = load.load.source.event.serial;
                code.layout.layoutEventSerial = eventSerial_;
                frozen = known.emplace(key, std::move(code)).first;
            }
            auto& code = frozen->second;
            const auto& layout = code.layout;
            if (breakpoint_->executionPage)
                if (const auto error = breakpoint_->executionPage->RetainProcessImageLayout(layout))
                    return {"image-write-process-retain-layout", error};
            const auto bytes = std::uint64_t{layout.header.sizeOfImage};
            if (!image || image > UINTPTR_MAX || image % 4096 || !bytes || bytes % 4096 || bytes > UINTPTR_MAX - image) {
                observe(image, image, bytes, 0, "image-write-process-pe-range-invalid", ERROR_INVALID_DATA, false);
                return {"image-write-process-pe-range-invalid", ERROR_INVALID_DATA};
            }
            for (auto cursor = image; cursor < image + bytes;) {
                MEMORY_BASIC_INFORMATION region{};
                if (VirtualQueryEx(process_.Get(), reinterpret_cast<const void*>(cursor), &region, sizeof(region)) != sizeof(region)) {
                    const auto reported = GetLastError();
                    const auto error = reported ? reported : ERROR_GEN_FAILURE;
                    observe(image, cursor, image + bytes - cursor, 0, "image-write-process-page-query-failed", error, false);
                    return {"image-write-process-page-query-failed", error};
                }
                const auto base = reinterpret_cast<std::uint64_t>(region.BaseAddress);
                if (base > cursor || !region.RegionSize || region.RegionSize > UINT64_MAX - base ||
                    cursor >= base + region.RegionSize) {
                    observe(image, cursor, image + bytes - cursor, region.Protect,
                        "image-write-process-page-query-invalid", ERROR_INVALID_DATA, false);
                    return {"image-write-process-page-query-invalid", ERROR_INVALID_DATA};
                }
                const auto end = (std::min)(image + bytes, base + region.RegionSize);
                if (region.State != MEM_COMMIT || region.Type != MEM_IMAGE ||
                    reinterpret_cast<std::uint64_t>(region.AllocationBase) != image) {
                    observe(image, cursor, end - cursor, region.Protect,
                        "image-write-process-mapping-not-admitted", ERROR_INVALID_ADDRESS, false);
                    cursor = end; continue;
                }
                DWORD readonly = 0;
                const bool writable = NativeImageWriteReadonlyProtection(region.Protect, readonly);
                if (cursor % 4096 || end % 4096) {
                    observe(image, cursor, end - cursor, region.Protect,
                        "image-write-process-region-not-page-aligned", ERROR_INVALID_DATA, false);
                    return {"image-write-process-region-not-page-aligned", ERROR_INVALID_DATA};
                }
                std::uint64_t run = 0;
                for (auto page = cursor; page < end; page += 4096) {
                    code.ObserveProtection(page, region.Protect);
                    const bool codePage = code.CodePage(page);
                    const bool sharedWritable = code.SharedWritablePage(page);
                    const bool existing = breakpoint_->executionPage && breakpoint_->executionPage->Contains(page);
                    const bool chosen = codePage && writable && !sharedWritable && !existing;
                    observe(image, page, 4096, region.Protect,
                        !codePage ? "image-write-process-ordinary-data-excluded" : sharedWritable ?
                        "image-write-process-shared-writable-section" : existing ? "image-write-process-page-already-admitted" :
                        !writable ? "image-write-process-code-waiting-writable-protection" : "image-write-process-code-page-selected",
                        sharedWritable ? ERROR_NOT_SUPPORTED : ERROR_SUCCESS, chosen);
                    if (chosen && !run) run = page;
                    if (run && (!chosen || page + 4096 == end)) {
                        spans.push_back({run, page - run + (chosen ? 4096 : 0)});
                        run = 0;
                    }
                }
                cursor = end;
            }
        }
        if (selectedImage && !observedSelectedImage)
            return {"image-write-process-load-not-in-observed-stream", ERROR_NOT_FOUND};
    } catch (const std::bad_alloc&) { return {"image-write-process-selection-allocation", ERROR_NOT_ENOUGH_MEMORY}; }
      catch (const std::length_error&) { return {"image-write-process-selection-capacity", ERROR_NOT_ENOUGH_MEMORY}; }
    return {};
}

NativeError NativeDebugOwner::Impl::AppendProcessImageWriteRanges(std::uint64_t imageBase)
{
    auto& bp = *breakpoint_;
    if (!bp.request.imageWriteProcess || bp.request.observationOnly || !bp.installed || bp.retire || closing_) return {};
    if (!event_ || !bp.executionPage || bp.pageAdvancing || step_.Running() || step_.HasResources() ||
        (bp.executionPage->WriteObservation() && !bp.executionPage->WriteObservation()->completed))
        return {"image-write-process-load-during-write-transaction", ERROR_INVALID_STATE};
    std::vector<NativeMappingSpan> spans;
    std::vector<NativeImageWritePageSelection> selection;
    const auto selectionError = CollectProcessImageWriteRanges(imageBase, spans, selection);
    if (selection.size() > bp.binding.imageWriteSelection.max_size() - bp.binding.imageWriteSelection.size())
        return {"image-write-process-selection-publication", ERROR_NOT_ENOUGH_MEMORY};
    try { bp.binding.imageWriteSelection.reserve(bp.binding.imageWriteSelection.size() + selection.size()); }
    catch (const std::bad_alloc&) { return {"image-write-process-selection-publication", ERROR_NOT_ENOUGH_MEMORY}; }
    catch (const std::length_error&) { return {"image-write-process-selection-publication", ERROR_NOT_ENOUGH_MEMORY}; }
    // 候选不等于已武装；失败诊断也须留下，但任何硬查询错误均阻止原LOAD放行。
    for (auto& item : selection) bp.binding.imageWriteSelection.push_back(std::move(item));
    if (selectionError) return selectionError;
    if (!spans.empty()) {
        auto& pages = *bp.executionPage;
        if (const auto error = pages.StageImageWriteRanges(process_.Get(), bp.request.target.pid, spans))
            return {"image-write-process-stage-loaded-pages", error};
        for (const auto& range : pages.StagedImageWriteRanges()) {
            if (const auto error = AdmitMapping({range.base, range.bytes}, bp.request.target.requestId)) {
                pages.AbortImageWriteRanges(); return error;
            }
        }
        bool restored = false;
        if (const auto error = pages.CommitImageWriteRanges(process_.Get(), restored)) {
            pages.AbortImageWriteRanges();
            return {restored ? "image-write-process-loaded-pages-not-armed" :
                "image-write-process-loaded-pages-recovery-required", error};
        }
        if (const auto error = SyncMappingRanges()) return {"image-write-process-loaded-range-publication", error};
    }
    return {};
}

NativeError NativeDebugOwner::Impl::InstallBreakpoint(std::uintptr_t eventImageBase) {
    auto& bp = *breakpoint_;
    if (bp.installed && bp.request.imageWriteProcess) return VerifyBoundSite(); // 附加助手/loader重复完成不重建已有页账。
    if (bp.binding.observationOnly && !bp.request.imageWriteProcess)
    {
        bp.installed = true; // 真实系统附加断点已经核验；无执行地址或线程硬件槽位。
        bp.binding.stage = "explicit-observation-owner-ready";
        return {};
    }
    NativeImageSite site;
    const auto pid = bp.request.target.pid;
    DWORD error = ERROR_SUCCESS;
    if (bp.request.imageWriteProcess) {
        std::vector<NativeMappingSpan> spans;
        std::vector<NativeImageWritePageSelection> selection;
        const auto selectionError = CollectProcessImageWriteRanges({}, spans, selection);
        bp.binding.imageWriteSelection = std::move(selection);
        if (selectionError) return selectionError;
        bp.executionPage.emplace();
        error = bp.executionPage->ResolveImageWriteRanges(process_.Get(), pid, spans, bp.request.collectImageContentExecution, true);
        if (!error) {
            for (const auto& [key, code] : bp.processImageCode) {
                (void)key;
                if (const auto retained = bp.executionPage->RetainProcessImageLayout(code.layout))
                    return {"image-write-process-retain-layout", retained};
            }
            site = bp.executionPage->Site().site;
            bp.binding.rangeBytes = spans.empty() ? 0 : bp.executionPage->Ranges().front().bytes;
            bp.binding.observationOnly = false; // 原请求仍为观察；当前页账需要登记scope-only同伴，不能跳过。
        }
    } else if (bp.request.privateRangeBytes) {
        bp.executionPage.emplace(); // Resolve无保护副作用，NX取得责任发生在全部线程登记后。
        error = bp.request.imageWritePages
            ? bp.executionPage->ResolveImageWrites(process_.Get(), pid, bp.request.privateAddress, bp.request.privateRangeBytes,
                bp.request.collectImageContentExecution)
            : bp.executionPage->Resolve(process_.Get(), pid, bp.request.privateAddress, bp.request.privateRangeBytes);
        if (!error) site = bp.executionPage->Site().site;
    } else if (bp.request.privateAddress) {
        NativeExplicitMemorySite explicitSite; // 在真实附加停止期间解析，后续不随地址重绑。
        error = ResolveNativeExplicitMemorySite(process_.Get(), pid, bp.request.privateAddress,
            bp.request.writeWatchBytes, explicitSite);
        if (!error) {
            site = explicitSite.site;
            bp.explicitSite = explicitSite;
        }
    } else if (bp.request.executePointerExport) {
        NativePrivateExecutionSite privateSite;
        error = ResolveNativePrivateExecutionSite(process_.Get(), pid, bp.request.modulePath,
            bp.request.exportName, privateSite, eventImageBase);
        if (!error) {
            site = privateSite.site;
            bp.privateExecution = privateSite;
        }
    } else error = bp.request.writeWatchPointerExport
        ? ResolveNativePointerDataSite(process_.Get(), pid, bp.request.modulePath, bp.request.exportName,
            bp.request.writeWatchBytes, site, eventImageBase)
        : ResolveNativeImageSite(process_.Get(), pid, bp.request.modulePath, bp.request.rva,
            bp.request.exportName, site, bp.request.writeWatchBytes, false, eventImageBase);
    if (error == ERROR_MOD_NOT_FOUND && bp.request.waitForModule)
    {
        if (!bp.waitingModuleFile)
        {
            Handle file(CreateFileW(bp.request.modulePath.c_str(), FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
            if (!file) return WinError("open-waiting-module-file");
            if (!GetFileInformationByHandle(file.Get(), &bp.waitingModuleIdentity))
                return WinError("identify-waiting-module-file");
            if (bp.waitingModuleIdentity.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                return {"waiting-module-is-not-file", ERROR_FILE_INVALID};
            bp.waitingModuleFile = std::move(file);
        }
        // 只有精确模块缺席可等待；坏PE、错误RVA/导出、哈希或访问失败仍走原清退。
        // 此时尚未设置地址、DR0或页保护，原进程可继续加载模块，不报告Armed。
        bp.binding.waitingForModule = true;
        bp.binding.stage = "execution-breakpoint-waiting-for-module";
        bp.binding.win32Error = ERROR_SUCCESS;
        latest_->outcome = {bp.binding.stage, ERROR_SUCCESS};
        return {};
    }
    if (error) { return {bp.request.privateAddress ? "resolve-explicit-private-address" : "resolve-requested-image-site", error}; }
    // 自动首准入只接受原强句柄/API地址冻结的当前站点；变址/变区不能按同路径重绑。
    // 仍经原附加助手/loader门及远程PE解析，在任何DR0或页保护写入之前拒绝。
    if (bp.request.expectedImageSite && site != *bp.request.expectedImageSite)
        return {"initial-image-admission-site-changed", ERROR_INVALID_ADDRESS};
    bp.binding.waitingForModule = false; // 精确模块已解析；后续任何安装失败均保留原恢复责任。
    if (bp.request.imageSha256)
    {
        std::string observed; // 在任何DR0写入之前核对实际装载文件，不将请求值当作测量结果。
        if (const auto failure = bp.imageIdentity.Verify(site.base, *bp.request.imageSha256, observed,
            bp.observationImageBackup.has_value()); failure)
        {
            return failure;
        }
        bp.binding.imageSha256 = std::move(observed);
    }
    bp.binding.moduleBase = site.base;
    bp.binding.address = site.address;
    bp.binding.rva = site.rva;
    bp.binding.pointerExportAddress = site.pointerExportAddress;
    bp.binding.allocationBase = site.allocationBase;
    bp.binding.regionBase = site.regionBase;
    bp.binding.regionBytes = site.regionBytes;
    bp.binding.regionProtection = site.regionProtection;
    bp.binding.memoryType = bp.executionPage ? bp.executionPage->Site().memoryType :
        bp.explicitSite ? bp.explicitSite->memoryType :
        bp.privateExecution ? bp.privateExecution->memoryType : MEM_IMAGE; // 保留真实非映像映射类型，旧入口名不改写事实。
    bp.binding.allocationProtection = bp.executionPage ? bp.executionPage->Site().allocationProtection : site.allocationProtection;
    bp.binding.executePointerExport = bp.request.executePointerExport;
    bp.binding.explicitPrivateAddress = bp.request.privateAddress != 0 && !bp.request.imageWritePages;
    if (!bp.request.imageWritePages && !bp.request.privateAddress && !bp.request.executePointerExport && !bp.request.writeWatchPointerExport &&
        !bp.request.writeWatchBytes)
    {
        bp.imageExecution = site; // 仅普通映像执行，私有页及映像数据写关注继续使用各自的原验证策略。
    }
    if (bp.explicitSite && bp.request.writeWatchBytes && !bp.request.selectedStack && site.regionProtection == PAGE_EXECUTE_READWRITE &&
        site.address == site.regionBase) {
        bp.binding.privateExecutionFollowAvailable = true; // 原RWX区间起点，不另造指针候选。
    }
    // 仅初始RWX私有区间起点可转换；后续保护变化不能重新生成候选偷偷复活。
    if (bp.request.writeWatchPointerExport && site.regionProtection == PAGE_EXECUTE_READWRITE &&
        site.address == site.regionBase)
    {
        NativePrivateExecutionSite candidate; // 冻结selector自身映射和原私有区域属性。
        if (!ResolveNativePrivateExecutionSite(process_.Get(), pid, bp.request.modulePath,
            bp.request.exportName, candidate, eventImageBase) &&
            candidate.site.address == site.address && candidate.site.regionBase == site.regionBase &&
            candidate.site.regionBytes == site.regionBytes && candidate.site.allocationBase == site.allocationBase &&
            candidate.site.regionProtection == site.regionProtection)
        {
            bp.writeExecutionCandidate = candidate;
            bp.binding.privateExecutionFollowAvailable = true;
        }
    }
    // 选定栈租约先核真实强线程NT_TIB/RSP与caller有限窗口；baseline与expected分开冻结。
    if (bp.request.selectedStack) {
        NativeSelectedStackRecord registration;
        registration.owner = owner_; registration.pid = pid;
        registration.processCreation = bp.request.target.processCreationTime;
        registration.processInstanceId = latest_->processInstanceId;
        registration.bindingRequestId = bp.request.target.requestId;
        registration.leaseId = selectedStackLease_; registration.declaration = *bp.request.selectedStack;
        registration.address = bp.binding.address; registration.width = bp.binding.writeWatchBytes;
        registration.thread.tid = bp.request.monitoredTid;
        registration.thread.creationTime = bp.request.monitoredThreadCreation;
        registration.kind = "register";
        registration.registeredTick = GetTickCount64();
        registration.deadlineTick = registration.registeredTick + registration.declaration.leaseMs;
        selectedStackRegistration_ = std::move(registration);
        if (const auto checked = VerifySelectedStack(*selectedStackRegistration_, true); checked) return checked;
    }
    // 先在附加事件持有期间取基线。没有完整样本就不武装任何线程的数据关注点。
    if (bp.request.writeWatchBytes) {
        if (const auto baseline = ReadWatchedData(bp.dataBaseline); baseline) return baseline;
        if (selectedStackRegistration_) {
            auto& registration = *selectedStackRegistration_;
            registration.baseline.assign(bp.dataBaseline.begin(), bp.dataBaseline.begin() + registration.width);
            if (registration.baseline != registration.declaration.expected)
                return {"selected-stack-baseline-does-not-match-expected", ERROR_INVALID_DATA};
            auto& emergency = *selectedStackEmergency_;
            emergency.thread = registration.thread; emergency.baseline = registration.baseline;
            emergency.stackBase = registration.stackBase; emergency.stackLimit = registration.stackLimit;
            emergency.stackAllocation = registration.stackAllocation; emergency.registeredTick = registration.registeredTick;
            emergency.deadlineTick = registration.deadlineTick;
        }
    }
    std::vector<FrozenThread> threads;
    bp.initialEntryBootstrap = bp.request.initialThreadId != 0;
    if (const auto capture = CaptureThreads(pid, latest_->processInstanceId, threadIds_, threads); capture) { return capture; }
    for (const auto& thread : threads) {
        if (const auto enroll = EnrollThread(thread.member.tid, thread.handle.Get()); enroll) { return enroll; }
    }
    if (bp.request.monitoredTid && !bp.slots.contains(bp.request.monitoredTid) &&
        !ThreadExcluded(bp.request.monitoredTid, bp.request.monitoredThreadCreation))
        return {"selected-thread-not-enrolled", ERROR_NOT_FOUND};
    if (bp.executionPage) {
        // 初始目录按真实范围数量预留；保护生效后发布不再触发分配。
        try
        {
            bp.binding.executionRanges.reserve(bp.executionPage->Ranges().size());
        }
        catch (const std::bad_alloc&)
        {
            return {"page-binding-allocation-failed", ERROR_NOT_ENOUGH_MEMORY};
        }
        if (const auto arm = bp.executionPage->SetExecutable(process_.Get(), false))
            return {bp.request.imageWritePages ? "image-page-arm-readonly" : "page-arm-non-executable", arm};
        bp.binding.executionRanges = bp.executionPage->Ranges();
    }
    if (const auto verification = VerifyBoundSite(); verification) return verification;
    if (const auto admitted = AdmitPageMappings(bp.request.target.requestId); admitted) {
        CloseMappingAdmission();
        return admitted;
    }
    if (bp.request.initialThreadId) {
        if (const auto entry = ArmInitialEntry(); entry) return entry;
    }
    bp.installed = true;
    if (selectedStackRegistration_) {
        auto& registration = *selectedStackRegistration_;
        registration.mappingGeneration = bp.binding.mappingGeneration;
        registration.enrolledAfterStop = bp.slots.at(bp.request.monitoredTid).enrolledAfterStop;
        selectedStackEmergency_->mappingGeneration = registration.mappingGeneration;
        selectedStackEmergency_->enrolledAfterStop = registration.enrolledAfterStop;
        if (const auto checked = VerifySelectedStack(registration, false); checked) return checked;
        registration.qualified = true; registration.reason = "selected-stack-registered";
        if (!PublishSelectedStack(registration)) {
            if (!selectedStackIncomplete_ && GetTickCount64() >= registration.deadlineTick)
                return {"selected-stack-lease-expired", ERROR_TIMEOUT};
            return {"selected-stack-register-resource-failure", ERROR_NOT_ENOUGH_MEMORY};
        }
    }
    bp.waitingModuleFile.Reset(); // 已完成实际绑定，后续卸载仍由原模块基址路径退役。
    return {};
}

// 原owner持有的强进程是唯一身份；本地账本不需要project或机器启动字符串。
NativeError NativeDebugOwner::Impl::PrepareMappingLedger() {
    if (mappingAdmissionClosed_) return {"mapping-admission-resource-closed", ERROR_INVALID_STATE};
    if (!breakpoint_ || !process_ || !event_) return {"mapping-admission-native-event-required", ERROR_INVALID_STATE};
    if (const auto error = CheckProcessIdentity(process_.Get(), breakpoint_->request.target); error) return error;
    try {
        if (!mappings_) {
            const auto& target = breakpoint_->request.target;
            mappingIdentity_.emplace(NativeMappingOwnerLocalIdentity{owner_, target.pid, target.processCreationTime});
            mappings_.emplace(*mappingIdentity_);
        }
        if (breakpoint_->executionPage)
            breakpoint_->executionPage->BindMappingLedger(&*mappings_, &*mappingIdentity_);
    } catch (const std::bad_alloc&) {
        CloseMappingAdmission();
        return {"mapping-admission-allocation-failed", ERROR_NOT_ENOUGH_MEMORY};
    }
    return {};
}

void NativeDebugOwner::Impl::CloseMappingAdmission() noexcept {
    mappingAdmissionClosed_ = true;
    if (breakpoint_ && breakpoint_->request.selectedStack && !selectedStackRetired_) {
        const NativeError reason{"selected-stack-mapping-admission-closed", ERROR_INVALID_STATE};
        RetireSelectedStack(reason); // 查询侧关闭映射资格也立即撤租约，不能等下一次Query或写事件。
        breakpoint_->retire = true;
        breakpoint_->retirement = reason;
    }
    if (breakpoint_ && breakpoint_->executionPage) breakpoint_->executionPage->CloseMappingAdmission();
}

DWORD NativeDebugOwner::Impl::SyncMappingRanges() noexcept {
    if (!breakpoint_ || !breakpoint_->executionPage) return ERROR_SUCCESS;
    auto& page = *breakpoint_->executionPage;
    if (const auto error = page.MappingAdmissionError()) { CloseMappingAdmission(); return error; }
    try {
        auto ranges = page.Ranges();
        for (const auto& [id, entry] : breakpoint_->imageEntries) { (void)id;
            ranges.insert(ranges.end(), entry.binding.executionRanges.begin(), entry.binding.executionRanges.end()); }
        breakpoint_->binding.executionRanges.swap(ranges); // 原目录与公开绑定一起反映存活分片及原代。
        if (breakpoint_->request.imageWriteProcess && !page.Ranges().empty()) {
            const auto& range = page.Ranges().front();
            const auto* origin = page.ImageWriteSite(range.base);
            if (!origin) return ERROR_INVALID_STATE;
            auto& binding = breakpoint_->binding;
            const auto& site = origin->site;
            binding.address = range.base; binding.rangeBytes = range.bytes;
            binding.moduleBase = site.base; binding.rva = site.rva;
            binding.allocationBase = site.allocationBase; binding.regionBase = site.regionBase;
            binding.regionBytes = site.regionBytes; binding.regionProtection = site.regionProtection;
            binding.allocationProtection = origin->allocationProtection; binding.memoryType = origin->memoryType;
        } else if (breakpoint_->request.imageWriteProcess) {
            auto& binding = breakpoint_->binding;
            binding.address = binding.rangeBytes = binding.moduleBase = binding.rva = 0;
            binding.allocationBase = binding.regionBase = binding.regionBytes = 0;
            binding.regionProtection = binding.allocationProtection = binding.memoryType = 0;
        }
        if (breakpoint_->request.imageWriteProcess)
            breakpoint_->binding.stage = page.Ranges().empty() ?
                "image-write-process-no-active-pages-waiting-supported-transition" : "image-write-process-code-pages-armed";
        return ERROR_SUCCESS;
    } catch (const std::bad_alloc&) { CloseMappingAdmission(); return ERROR_NOT_ENOUGH_MEMORY; }
    catch (const std::length_error&) { CloseMappingAdmission(); return ERROR_ARITHMETIC_OVERFLOW; }
}

bool NativeDebugOwner::Impl::RevokeHeldMapping(const NativeMappingLifecycleFact& fact) noexcept {
    if (!latest_ || !latest_->hit || !mappings_) return false;
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    for (const auto& original : mappings_->AdmissionHistory()) {
        if (original.generation != latest_->hit->mappingGeneration) continue;
        if (!NativePrivateExecutionPage::LifecycleTouches(fact, latest_->hit->mappingRange,
            original.fact.allocationBase, original.fact.allocationExtent, system.dwPageSize)) return false;
        latest_->hitMappingRevoked = true;
        return true;
    }
    return false;
}

// 最终真实查询围出FactTime；只在首次/显式新范围成功后调用，不把普通Verify当重新准入。
NativeError NativeDebugOwner::Impl::AdmitMapping(NativeMappingSpan range, std::string_view requestId,
    std::optional<std::uint64_t> revision, bool exactImageWriteEntry, NativeBreakpointBinding* independent) {
    if (const auto error = PrepareMappingLedger(); error) return error;
    if (requestId.empty() || !range.base || !range.bytes || range.bytes > UINT64_MAX - range.base)
        return {"mapping-admission-original-request-required", ERROR_INVALID_PARAMETER};
    auto& bp = *breakpoint_;
    try {
        if (mappingQuerySequence_ == UINT64_MAX) {
            CloseMappingAdmission();
            return {"mapping-query-sequence-overflow", ERROR_ARITHMETIC_OVERFLOW};
        }
        NativeMappingAdmissionFact fact;
        fact.identity = *mappingIdentity_;
        fact.range = range;
        fact.protectionRecoveryUnresolved = bp.executionPage && bp.executionPage->OwnsProtection();
        SYSTEM_INFO system{};
        GetSystemInfo(&system);
        fact.pageSize = system.dwPageSize;
        const auto begin = ReadQpc(); // 紧靠实际查询，绝不复用Receive/eventObservedQpc。
        MEMORY_BASIC_INFORMATION first{};
        if (VirtualQueryEx(process_.Get(), reinterpret_cast<const void*>(range.base), &first, sizeof(first)) != sizeof(first))
            return WinError("mapping-admission-query-failed");
        fact.allocationBase = reinterpret_cast<std::uint64_t>(first.AllocationBase);
        if (!fact.allocationBase || first.State != MEM_COMMIT ||
            (first.Type != MEM_PRIVATE && first.Type != MEM_MAPPED && first.Type != MEM_IMAGE))
            return {"mapping-admission-query-invalid", ERROR_INVALID_ADDRESS};
        fact.type = static_cast<NativeMappingType>(first.Type);
        std::uint64_t cursor = range.base;
        while (cursor < range.base + range.bytes) {
            MEMORY_BASIC_INFORMATION actual{};
            if (VirtualQueryEx(process_.Get(), reinterpret_cast<const void*>(cursor), &actual, sizeof(actual)) != sizeof(actual))
                return WinError("mapping-admission-range-query-failed");
            const auto base = reinterpret_cast<std::uint64_t>(actual.BaseAddress);
            if (actual.State != MEM_COMMIT || actual.Type != first.Type || actual.AllocationBase != first.AllocationBase ||
                !actual.RegionSize || base > cursor || actual.RegionSize > UINT64_MAX - base || cursor >= base + actual.RegionSize)
                return {"mapping-admission-range-changed", ERROR_INVALID_ADDRESS};
            cursor = (std::min)(range.base + range.bytes, base + actual.RegionSize);
        }
        // 冻结原allocation/view边界供未来view内任意地址Unmap定位；只保存真实查询覆盖。
        cursor = fact.allocationBase;
        for (;;) {
            MEMORY_BASIC_INFORMATION actual{};
            if (VirtualQueryEx(process_.Get(), reinterpret_cast<const void*>(cursor), &actual, sizeof(actual)) != sizeof(actual)) break;
            const auto base = reinterpret_cast<std::uint64_t>(actual.BaseAddress);
            if (actual.AllocationBase != first.AllocationBase || actual.State == MEM_FREE) {
                if (cursor > fact.allocationBase) fact.allocationExtent = NativeMappingSpan{fact.allocationBase, cursor - fact.allocationBase};
                break;
            }
            if (base != cursor || !actual.RegionSize || actual.RegionSize > UINT64_MAX - cursor) break;
            cursor += actual.RegionSize;
        }
        if (bp.executionPage && !exactImageWriteEntry && !independent) {
            if (const auto error = bp.executionPage->VerifyMappingRange(process_.Get(), range))
                return {"mapping-admission-page-readback-failed", error};
        }
        const auto end = ReadQpc();
        NativeMappingOwnerLocalCoordinate coordinate;
        coordinate.event = {owner_.backendInstanceId, eventSerial_};
        coordinate.requestId = requestId;
        coordinate.requestRevision = revision;
        coordinate.querySequence = ++mappingQuerySequence_;
        if (begin && end && *begin <= *end)
            coordinate.queryInterval = Ksword::BehaviorAnalysis::Detection::FactTime{owner_.backendInstanceId, *begin, *end};
        fact.evidence = std::move(coordinate);
        fact.trust = NativeMappingOwnerLocalTrust::Verified;
        const auto admitted = mappings_->Admit(fact);
        if (!admitted.decision.executionAuthorized) {
            CloseMappingAdmission();
            return {"mapping-admission-not-authorized", ERROR_INVALID_DATA};
        }
        if (bp.executionPage && !exactImageWriteEntry && !independent) bp.executionPage->SetMappingGeneration(range, admitted.decision.generation, fact.allocationExtent);
        else {
            auto& binding = independent ? *independent : bp.binding;
            binding.mappingGeneration = admitted.decision.generation;
            binding.mappingRange = range;
            binding.mappingAllocationExtent = fact.allocationExtent;
        }
        (independent ? *independent : bp.binding).mappingScope = NativeMappingDecisionScope::OwnerLocal;
        return {};
    } catch (const std::bad_alloc&) {
        CloseMappingAdmission();
        return {"mapping-admission-allocation-failed", ERROR_NOT_ENOUGH_MEMORY};
    } catch (const std::length_error&) {
        CloseMappingAdmission();
        return {"mapping-admission-capacity-failed", ERROR_ARITHMETIC_OVERFLOW};
    } catch (const std::overflow_error&) {
        CloseMappingAdmission();
        return {"mapping-admission-generation-overflow", ERROR_ARITHMETIC_OVERFLOW};
    }
}

NativeError NativeDebugOwner::Impl::AdmitPageMappings(std::string_view requestId,
    std::optional<std::uint64_t> revision) {
    auto& bp = *breakpoint_;
    if (!bp.executionPage) return AdmitMapping({bp.binding.regionBase, bp.binding.regionBytes}, requestId, revision);
    if (const auto error = PrepareMappingLedger(); error) return error;
    for (const auto& range : bp.executionPage->Ranges()) {
        if (range.mappingGeneration) continue;
        const NativeMappingSpan span{range.base, range.bytes};
        // 同一已登记页追加另一个精确入口只引用原代，不把条目修订冒充重新核验。
        const auto current = mappings_->Current(*mappingIdentity_, span);
        if (current.executionAuthorized && bp.executionPage->HasMappingGeneration(span, current.generation))
            bp.executionPage->SetMappingGeneration(span, current.generation, {});
        else if (const auto error = AdmitMapping(span, requestId, revision); error) return error;
    }
    if (const auto error = SyncMappingRanges()) return {"mapping-range-publication-failed", error};
    return {};
}

// 跨源AAIM1只在生产用途门撤资格；原包保留原来源，没有可比较本地时钟便不伪造ledger本地事实。
NativeMappingLifecycleReceipt NativeDebugOwner::Impl::ObserveMappingLifecycle(const OwnerIdentity& owner,
    DWORD sourcePid, std::uint64_t sourceCreation, std::uint64_t sessionIdentity,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) {
    namespace e = Ksword::Evidence;
    NativeMappingLifecycleReceipt receipt;
    const auto fields = e::ReadApiMemoryLifecycleFields(packet);
    if (owner != owner_ || !breakpoint_ || !fields || sourcePid != packet.pid || !sourceCreation ||
        !sessionIdentity || packet.sessionIdentity != sessionIdentity ||
        !(fields->flags & e::ApiMemoryActorIdentity) || fields->actorCreationFileTime != sourceCreation ||
        !(fields->flags & e::ApiMemoryTargetIdentity) || !(fields->flags & e::ApiMemoryTargetStable) ||
        fields->targetPid != breakpoint_->request.target.pid ||
        fields->targetCreationFileTime != breakpoint_->request.target.processCreationTime ||
        (!e::IsApiMemoryFree(*fields) && fields->operation != e::ApiMemoryOperation::Protect &&
            fields->operation != e::ApiMemoryOperation::ProtectWin32 &&
            !e::IsApiMemoryUnmap(*fields))) {
        receipt.win32Error = ERROR_INVALID_DATA;
        return receipt;
    }
    if (fields->operation == e::ApiMemoryOperation::Protect ||
        fields->operation == e::ApiMemoryOperation::ProtectWin32) {
        receipt.protectionChange = true;
        receipt.protectionSucceeded = e::ApiMemoryLifecycleSucceeded(*fields);
        receipt.protectionWin32Api = fields->operation == e::ApiMemoryOperation::ProtectWin32;
        if (receipt.protectionWin32Api) {
            const auto* apiEnd = std::find(std::begin(packet.apiName), std::end(packet.apiName), L'\0');
            receipt.protectionExtendedApi = apiEnd != std::end(packet.apiName) &&
                std::wstring_view(packet.apiName, static_cast<std::size_t>(apiEnd - std::begin(packet.apiName))) == L"VirtualProtectEx";
        }
        receipt.newProtection = static_cast<std::uint32_t>(fields->newProtection);
        receipt.protectionStatus = fields->status;
        receipt.protectionReturnValid = fields->returnValid;
        if (fields->flags & e::ApiMemoryOldProtection)
            receipt.oldProtection = static_cast<std::uint32_t>(fields->oldProtection);
    }
    const auto observeProtection = [&](const e::ApiMemoryLifecycleFieldsV1& value) {
        if (!e::ApiMemoryLifecycleSucceeded(value)) return;

        constexpr std::uint64_t required = e::ApiMemoryOutputBase | e::ApiMemoryOutputBytes;
        if ((value.flags & required) != required || !value.outputBase || !value.outputBytes ||
            value.outputBase > UINTPTR_MAX || value.outputBytes > UINTPTR_MAX ||
            value.outputBytes > UINT64_MAX - value.outputBase || value.outputBytes > UINTPTR_MAX - value.outputBase) {
            if (breakpoint_->executionPage && breakpoint_->executionPage->WatchesImageWrites()) {
                receipt.imageWriteCoverageLost = true;
                receipt.protectionVerificationError = ERROR_INVALID_DATA;
                receipt.win32Error = ERROR_INVALID_DATA;
            }
            return;
        }
        receipt.protectionBase = value.outputBase;
        receipt.protectionBytes = value.outputBytes;
        if (!breakpoint_->executionPage || !breakpoint_->executionPage->WatchesImageWrites()) return;
        const auto observed = breakpoint_->executionPage->ObserveProtectionChange(process_.Get(),
            {value.outputBase, value.outputBytes}, receipt.newProtection);
        receipt.protectionPagesOverlapped = observed.overlappingPages;
        receipt.protectionPagesVerified = observed.verifiedPages;
        receipt.protectionPagesUnverified = observed.unverifiedPages;
        receipt.firstUnverifiedProtectionPage = observed.firstUnverifiedAddress;
        receipt.firstUnverifiedExpectedProtection = observed.firstUnverifiedExpected;
        receipt.firstUnverifiedActualProtection = observed.firstUnverifiedActual;
        receipt.firstUnverifiedActualProtectionKnown = observed.firstUnverifiedActualKnown;
        receipt.imageWriteWatchOverlap = observed.overlappingPages != 0;
        receipt.requestedProtectionAllowsWrite = observed.requestedProtectionAllowsWrite;
        receipt.imageWriteCoverageLost = observed.coverageLost;
        receipt.protectionVerificationError = observed.verificationError;
        if (observed.verificationError) receipt.win32Error = observed.verificationError;
    };
    const auto factFor = [](const e::ApiMemoryLifecycleFieldsV1& value) {
        NativeMappingLifecycleFact fact; // 只作原登记相交计算，不提交本地坐标空间。
        fact.kind = e::IsApiMemoryUnmap(value) ? NativeMappingLifecycleKind::Unmap :
            (value.freeType & MEM_DECOMMIT) ? NativeMappingLifecycleKind::Decommit : NativeMappingLifecycleKind::Release;
        if (value.flags & e::ApiMemoryRequestedBase) fact.addressHint = value.requestedBase;
        if (value.flags & e::ApiMemoryRequestedBytes) fact.requestedBytes = value.requestedBytes;
        if (const auto actual = e::ApiMemoryFreeReturnedRange(value))
            fact.actualRange = NativeMappingSpan{actual->base, actual->bytes};
        return fact;
    };
    const auto revoke = [&](const e::ApiMemoryLifecycleFieldsV1& value, bool conflict = false) {
        if (!conflict && !e::ApiMemoryLifecycleSucceeded(value)) return false; // 原BOOL/NTSTATUS明确失败均无生命周期效果。
        if (e::IsApiMemoryUnmap(value) && !e::HasOrdinaryApiMemoryUnmapSemantics(value)) return false;
        // 非零Ex Flags只归档原观察，不冒普通Unmap整view效果；冲突的既有普通版本仍独立撤资格。
        const auto fact = factFor(value);
        auto& bp = *breakpoint_;
        bool affected = RevokeHeldMapping(fact);
        SYSTEM_INFO entrySystem{}; GetSystemInfo(&entrySystem);
        for (auto& [id, entry] : bp.imageEntries) { (void)id;
            const auto& binding = entry.binding;
            if (NativePrivateExecutionPage::LifecycleTouches(fact, binding.mappingRange, binding.allocationBase,
                binding.mappingAllocationExtent, entrySystem.dwPageSize)) { entry.mappingRevoked = true; affected = true; }
        }
        if (bp.executionPage) {
            affected = bp.executionPage->RevokeMapping(fact) || affected;
            if (!bp.binding.retainedImageWriteWatch) return affected;
        }
        const NativeMappingSpan selected = bp.binding.mappingRange.bytes ? bp.binding.mappingRange :
            NativeMappingSpan{bp.binding.address, bp.binding.writeWatchBytes ? bp.binding.writeWatchBytes : 1};
        SYSTEM_INFO system{};
        GetSystemInfo(&system);
        if (!bp.binding.address || !NativePrivateExecutionPage::LifecycleTouches(fact, selected,
            bp.binding.allocationBase, bp.binding.mappingAllocationExtent, system.dwPageSize)) return affected;
        singleMappingRevoked_ = true;
        return true;
    };
    // 只有真实非零operationId能证明Free/Unmap重放；Protect来源是只读回执，不留第二份高频包历史。
    const bool protectionOperation = fields->operation == e::ApiMemoryOperation::Protect ||
        fields->operation == e::ApiMemoryOperation::ProtectWin32;
    if (!protectionOperation && packet.operationId) for (const auto& prior : apiMappingHistory_) {
        if (prior.sourcePid != sourcePid || prior.sourceCreation != sourceCreation ||
            prior.sourceSessionIdentity != sessionIdentity) continue;
        if (packet.operationId && packet.operationId == prior.packet.operationId && packet.tid == prior.packet.tid &&
            std::memcmp(&prior.packet, &packet, sizeof(packet)) == 0) {
            receipt.accepted = receipt.duplicate = true;
            if (receipt.qualificationRevoked) receipt.win32Error = SyncMappingRanges();
            return receipt;
        }
        if (packet.operationId && packet.operationId == prior.packet.operationId && packet.tid == prior.packet.tid) {
            receipt.conflict = true;
            if (const auto original = e::ReadApiMemoryLifecycleFields(prior.packet))
                receipt.qualificationRevoked |= revoke(*original, true);
        }
    }
    if (protectionOperation) observeProtection(*fields);
    else receipt.qualificationRevoked |= revoke(*fields, receipt.conflict); // 先关相关用途门，再尝试分配原事实历史。
    if (receipt.qualificationRevoked)
        (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::MappingInvalidated, "image-follow-api-mapping-invalidated");
    if (receipt.qualificationRevoked) receipt.win32Error = SyncMappingRanges();
    receipt.accepted = true;
    if (protectionOperation) return receipt;
    try {
        apiMappingHistory_.push_back({sourcePid, sourceCreation, sessionIdentity, packet});
        ArchiveMappingApi(sourcePid, sourceCreation, sessionIdentity, packet, receipt);
    } catch (const std::bad_alloc&) {
        if (imageLoads_) imageLoads_->MappingInvalidationLost();
        receipt.win32Error = ERROR_NOT_ENOUGH_MEMORY;
        if (receipt.qualificationRevoked) CloseMappingAdmission(); // 事实未能持久留在owner，旧positive不能继续。
    } catch (const std::length_error&) {
        if (imageLoads_) imageLoads_->MappingInvalidationLost();
        receipt.win32Error = ERROR_ARITHMETIC_OVERFLOW;
        if (receipt.qualificationRevoked) CloseMappingAdmission();
    }
    return receipt;
}

void NativeDebugOwner::Impl::ArchiveMappingApi(DWORD actorPid, std::uint64_t actorCreation, std::uint64_t actorSession,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet, const NativeMappingLifecycleReceipt& receipt) noexcept {
    if (!imageLoads_ || !eventSerial_) return; // 尚未取得本owner原event来源，不能借PID制造anchor。
    try {
        const auto fields = Ksword::Evidence::ReadApiMemoryLifecycleFields(packet);
        if (!fields) return;
        NativeMappingInvalidationObservation value;
        value.source = Ksword::Evidence::IsApiMemoryUnmap(*fields) ?
            NativeMappingInvalidationSource::ApiUnmap : NativeMappingInvalidationSource::ApiFree;
        value.anchor = {owner_.backendInstanceId, eventSerial_}; // 仅本owner收包时最后已见event，不称调用发生于此event。
        value.actorPid = actorPid; value.actorCreation = actorCreation; value.actorSession = actorSession;
        value.packet = packet;
        value.qualificationRevoked = receipt.qualificationRevoked;
        value.conflict = receipt.conflict;
        if (!imageLoads_->ObserveMappingInvalidation(std::move(value))) imageLoads_->MappingInvalidationLost();
    } catch (...) { imageLoads_->MappingInvalidationLost(); } // 留档不改变原控制结果/恢复债。
}

void NativeDebugOwner::Impl::ArchiveMappingQuery(const NativeMappingLifecycleFact& fact, NativeMappingSpan queriedRegion,
    std::uint64_t returnedBytes, bool revoked, std::optional<std::uint64_t> begin, std::optional<std::uint64_t> end) noexcept {
    if (!imageLoads_ || !event_ || !eventSerial_) return;
    try {
        const auto* coordinate = std::get_if<NativeMappingOwnerLocalCoordinate>(&fact.evidence);
        const auto* identity = std::get_if<NativeMappingOwnerLocalIdentity>(&fact.identity);
        const auto* trust = std::get_if<NativeMappingOwnerLocalTrust>(&fact.trust);
        if (!coordinate || !fact.actualRange || !identity || *identity != imageLoads_->Identity() ||
            !trust || *trust != NativeMappingOwnerLocalTrust::Verified ||
            fact.outcome != Ksword::BehaviorAnalysis::Detection::Outcome::Succeeded) {
            imageLoads_->MappingInvalidationLost();
            return;
        }
        NativeMappingInvalidationObservation value;
        value.source = NativeMappingInvalidationSource::HeldMemFreeQuery;
        value.anchor = coordinate->event;
        value.queriedRegion = queriedRegion;
        value.registeredRange = fact.actualRange;
        value.querySequence = coordinate->querySequence.value_or(0);
        value.queryReturnedBytes = returnedBytes; value.memoryState = MEM_FREE;
        value.beginQpc = begin; value.endQpc = end; // 原查询实测值；缺失/逆序不被ledger归一化吞掉。
        value.qualificationRevoked = revoked;
        if (!imageLoads_->ObserveMappingInvalidation(std::move(value))) imageLoads_->MappingInvalidationLost();
    } catch (...) { imageLoads_->MappingInvalidationLost(); }
}

void NativeDebugOwner::Impl::ObserveMappingUnload(std::uint64_t allocationBase) {
    if (!mappings_ || !mappingIdentity_ || !breakpoint_) return;
    NativeMappingLifecycleFact fact;
    try {
        fact.identity = *mappingIdentity_;
        fact.kind = NativeMappingLifecycleKind::LoaderUnload;
        NativeMappingOwnerLocalCoordinate coordinate;
        coordinate.event = {owner_.backendInstanceId, eventSerial_}; // 原UNLOAD事件，无查询区间，不填Receive QPC。
        fact.evidence = std::move(coordinate);
        fact.trust = NativeMappingOwnerLocalTrust::Verified;
        fact.outcome = Ksword::BehaviorAnalysis::Detection::Outcome::Succeeded;
        fact.allocationBase = fact.addressHint = allocationBase;
        (void)RevokeHeldMapping(fact);
        if (breakpoint_->executionPage) (void)breakpoint_->executionPage->RevokeMapping(fact);
        if ((!breakpoint_->executionPage || breakpoint_->binding.retainedImageWriteWatch) &&
            breakpoint_->binding.allocationBase == allocationBase) singleMappingRevoked_ = true;
        if (singleMappingRevoked_ || (breakpoint_->binding.retainedImageWriteWatch &&
            breakpoint_->binding.retainedImageWriteWatch->allocationBase == allocationBase))
            (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::MappingInvalidated, "image-follow-loader-unload");
        (void)mappings_->Observe(fact);
        (void)SyncMappingRanges();
    } catch (const std::bad_alloc&) { CloseMappingAdmission(); }
    catch (const std::length_error&) { CloseMappingAdmission(); }
}

// 只读原登记范围，真实MEM_FREE查询生成本地事实；不把缺失的API实际输出长度补成系统释放范围。
void NativeDebugOwner::Impl::ObserveReleasedMappings() {
    if (!mappings_ || !mappingIdentity_ || !breakpoint_ || !breakpoint_->executionPage || !event_) return;
    auto& page = *breakpoint_->executionPage;
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    if (!system.dwPageSize) { CloseMappingAdmission(); return; }
    try {
        const auto pages = page.MappingPages(); // 包括已撤入口但仍持原NX/恢复债的页，不以公开执行范围代替私有恢复目录。
        for (const auto& original : pages) {
                const auto address = original.span.base;
                if (original.span.bytes != system.dwPageSize ||
                    !page.HasMappingGeneration(original.span, original.generation)) continue;
                const auto begin = ReadQpc();
                MEMORY_BASIC_INFORMATION actual{};
                const auto returnedBytes = VirtualQueryEx(process_.Get(), reinterpret_cast<const void*>(address), &actual, sizeof(actual));
                if (returnedBytes != sizeof(actual)) continue;
                const auto base = reinterpret_cast<std::uint64_t>(actual.BaseAddress);
                const auto end = ReadQpc();
                if (actual.State != MEM_FREE || address < base || actual.RegionSize < system.dwPageSize ||
                    address - base > actual.RegionSize - system.dwPageSize) continue;
                if (mappingQuerySequence_ == UINT64_MAX) { CloseMappingAdmission(); return; }
                NativeMappingLifecycleFact fact;
                fact.identity = *mappingIdentity_;
                fact.kind = NativeMappingLifecycleKind::Decommit;
                fact.actualRange = NativeMappingSpan{address, system.dwPageSize}; // 实查旧登记整页FREE，仅撤这段登记。
                NativeMappingOwnerLocalCoordinate coordinate;
                coordinate.event = {owner_.backendInstanceId, eventSerial_};
                coordinate.querySequence = ++mappingQuerySequence_;
                if (begin && end && *begin <= *end)
                    coordinate.queryInterval = Ksword::BehaviorAnalysis::Detection::FactTime{owner_.backendInstanceId, *begin, *end};
                fact.evidence = std::move(coordinate);
                fact.trust = NativeMappingOwnerLocalTrust::Verified;
                fact.outcome = Ksword::BehaviorAnalysis::Detection::Outcome::Succeeded;
                const bool hasExecutionEntry = std::any_of(page.Ranges().begin(), page.Ranges().end(), [&](const auto& range) {
                    return address >= range.base && address - range.base < range.bytes;
                });
                // 已撤入口的恢复页只结其原ledger代，随后RetireReleasedPages删FREE页债；
                // 不因这张无入口旧页重置另一页正在使用的instruction_/用户step计划。
                const bool qualificationRevoked = hasExecutionEntry && page.RevokeMapping(fact);
                ArchiveMappingQuery(fact, {base, actual.RegionSize}, returnedBytes, qualificationRevoked, begin, end);
                (void)mappings_->Observe(fact);
                if (SyncMappingRanges()) return;
        }
    } catch (const std::bad_alloc&) { CloseMappingAdmission(); }
    catch (const std::length_error&) { CloseMappingAdmission(); }
}

NativeMappingCheckResult NativeDebugOwner::Impl::CheckMapping(const OwnerIdentity& owner,
    const NativeControlResult& displayed, NativeMappingSpan range, std::uint64_t generation) const {
    NativeMappingCheckResult result;
    result.decision.generation = generation;
    result.decision.scope = NativeMappingDecisionScope::OwnerLocal;
    const auto reject = [&](NativeMappingReason reason, DWORD error) {
        result.decision.qualification = NativeMappingQualification::Unknown;
        result.decision.reason = reason;
        result.win32Error = error;
        return result;
    };
    const bool selectedIndependent = [&] {
        if (!breakpoint_ || !displayed.breakpoint || !displayed.breakpoint->independentImageEntry) return false;
        const auto original = breakpoint_->imageEntries.find(displayed.breakpoint->requestId);
        return original != breakpoint_->imageEntries.end() && original->second.binding.address == displayed.breakpoint->address &&
            original->second.binding.mappingGeneration == displayed.breakpoint->mappingGeneration &&
            original->second.binding.monitoredTid == displayed.breakpoint->monitoredTid &&
            original->second.binding.monitoredThreadCreation == displayed.breakpoint->monitoredThreadCreation;
    }();
    if (owner != owner_ || !breakpoint_ || !mappingIdentity_ || !mappings_ || !displayed.breakpoint ||
        displayed.pid != breakpoint_->request.target.pid ||
        displayed.processCreationTime != breakpoint_->request.target.processCreationTime ||
        !latest_ || displayed.processInstanceId != latest_->processInstanceId ||
        (displayed.group && (displayed.group->sampleId != owner_.sampleId ||
            displayed.group->sessionId != owner_.sessionId || displayed.group->epoch != owner_.epoch)) ||
        (displayed.pending && displayed.pending->event.backendInstanceId != owner_.backendInstanceId) ||
        (displayed.responsibility && displayed.responsibility->event.backendInstanceId != owner_.backendInstanceId) ||
        (displayed.breakpoint->requestId != breakpoint_->binding.requestId && !selectedIndependent) || !generation ||
        !range.base || !range.bytes || range.bytes > UINT64_MAX - range.base)
        return reject(NativeMappingReason::IdentityMismatch, ERROR_INVALID_DATA);
    const auto contains = [&](std::uint64_t base, std::uint64_t bytes) {
        return range.base >= base && range.bytes <= bytes && range.base - base <= bytes - range.bytes;
    };
    const auto& selected = *displayed.breakpoint;
    const bool exactEntry = selected.retainedImageWriteWatch && selected.mappingGeneration == generation &&
        contains(selected.mappingRange.base, selected.mappingRange.bytes);
    const bool originalDirectory = std::any_of(displayed.observationImageSites.begin(), displayed.observationImageSites.end(), [&](const auto& b) {
        const auto known = breakpoint_->imageEntries.find(b.requestId);
        return known != breakpoint_->imageEntries.end() && b.independentImageEntry &&
            b.mappingGeneration == generation && known->second.binding.mappingGeneration == generation &&
            b.address == known->second.binding.address && b.monitoredTid == known->second.binding.monitoredTid &&
            b.monitoredThreadCreation == known->second.binding.monitoredThreadCreation && contains(b.mappingRange.base, b.mappingRange.bytes);
    });
    const bool original = originalDirectory || exactEntry || (selected.executionRanges.empty() ? selected.mappingGeneration == generation &&
        contains(selected.mappingRange.base, selected.mappingRange.bytes) :
        std::any_of(selected.executionRanges.begin(), selected.executionRanges.end(), [&](const auto& item) {
            return item.mappingGeneration == generation && contains(item.base, item.bytes);
        }));
    if (!original) return reject(NativeMappingReason::GenerationNotFound, ERROR_NOT_FOUND);
    result.decision = mappings_->Check(*mappingIdentity_, generation, range);
    const auto& bp = *breakpoint_;
    const bool independentAvailable = std::any_of(bp.imageEntries.begin(), bp.imageEntries.end(), [&](const auto& item) {
        const auto& original = item.second.binding;
        return original.mappingGeneration == generation && contains(original.mappingRange.base, original.mappingRange.bytes) &&
            !item.second.mappingRevoked && !item.second.slots.empty();
    });
    const bool available = independentAvailable || (exactEntry ? !singleMappingRevoked_ && bp.binding.mappingGeneration == generation :
        bp.executionPage ? bp.executionPage->HasMappingGeneration(range, generation) :
        !singleMappingRevoked_ && bp.binding.mappingGeneration == generation);
    if (mappingAdmissionClosed_ || !attached_ || bp.retire || !available) {
        result.decision.executionAuthorized = result.decision.acknowledgementEligible = result.decision.contentCacheEligible = false;
        result.decision.qualification = NativeMappingQualification::Unknown;
        result.decision.reason = NativeMappingReason::UnorderedFact;
        result.win32Error = ERROR_INVALID_STATE;
    }
    if (result.decision.contentCacheEligible) result.contentKey = mappings_->ContentKey(*mappingIdentity_, generation, range);
    return result;
}

DWORD NativeDebugOwner::Impl::VerifyExecutionPages(std::optional<NativePageMappingFailure>* failure) {
    OwnerIntervalScope timing(ownerTiming_, NativeOwnerTimingStage::PageVerification);
    if (failure) failure->reset();
    auto& bp = *breakpoint_;
    auto& page = *bp.executionPage;
    if (bp.binding.observationOnly && page.Ranges().empty() && !page.OwnsProtection()) return ERROR_SUCCESS;
    auto error = page.Verify(process_.Get());
    if (failure && error) *failure = page.LastMappingFailure();
    const bool retireReleased = error == ERROR_INVALID_ADDRESS && event_ && !page.WatchesImageWrites();
    if (mappings_ && error && event_) {
        ObserveReleasedMappings();
        error = page.Verify(process_.Get());
        if (failure && error && page.LastMappingFailure()) *failure = page.LastMappingFailure();
    }
    if (!retireReleased) return error;
    // ledger撤权仍保留保护债；全私有页扫描包括已无公开入口的旧Hook页。
    // 只有原事件内再次确认整页FREE才删恢复项；替代映射/查询失败仍返回真实错误。
    if (const auto retired = page.RetireReleasedPages(process_.Get(), bp.binding.executionRanges)) return retired;
    if (const auto synced = SyncMappingRanges()) return synced;
    error = page.Verify(process_.Get()); // 当前取指页和其它存活页仍须逐页验证。
    if (failure && error) *failure = page.LastMappingFailure();
    return error;
}

NativeError NativeDebugOwner::Impl::VerifyBoundSite(NativeImageEntryRead* entryRead) {
    if (breakpoint_ && mappingAdmissionClosed_)
        return {"mapping-admission-resource-closed", ERROR_INVALID_STATE};
    if (breakpoint_ && breakpoint_->binding.retainedImageWriteWatch)
        return VerifyImageWriteFollowSite(entryRead);
    if (breakpoint_ && !breakpoint_->executionPage && (singleMappingRevoked_ ||
        (mappings_ && breakpoint_->binding.mappingGeneration && !mappings_->Check(*mappingIdentity_,
            breakpoint_->binding.mappingGeneration, breakpoint_->binding.mappingRange).executionAuthorized)))
        return {"mapping-generation-no-longer-authorized", ERROR_INVALID_STATE};
    if (breakpoint_ && breakpoint_->imageExecution) {
        const auto error = VerifyNativeImageExecutionSite(process_.Get(), *breakpoint_->imageExecution);
        if (error) return {"image-execution-mapping-changed", error};
        const auto& bytes = breakpoint_->binding.imageEntryBytes; // 普通映像停点没有此转换基线。
        if (!bytes.empty())
        {
            std::array<std::uint8_t, 16> observed{}; // 同一精确入口的有限内容，不扫描模块或重解析导出。
            SIZE_T read = 0; // 读取不完整与真实变化都拒绝沿旧绑定放行。
            if (bytes.size() > observed.size() ||
                !ReadImageEntry(process_.Get(), breakpoint_->imageExecution->address,
                    observed.data(), bytes.size(), read, entryRead) || read != bytes.size() ||
                !std::equal(bytes.begin(), bytes.end(), observed.begin()))
            {
                return {"image-execution-entry-bytes-changed", ERROR_INVALID_DATA};
            }
        }
        return {};
    }
    if (breakpoint_ && breakpoint_->executionPage) {
        const auto error = VerifyExecutionPages();
        return error ? NativeError{"private-execution-page-changed", error} : NativeError{};
    }
    if (breakpoint_ && breakpoint_->binding.explicitPrivateAddress) {
        if (!breakpoint_->explicitSite) return {"explicit-private-site-not-frozen", ERROR_INVALID_DATA};
        const auto error = VerifyNativeExplicitMemorySite(process_.Get(), *breakpoint_->explicitSite,
            breakpoint_->binding.writeWatchBytes); // 转换后零宽度走执行属性验证。
        return error ? NativeError{"explicit-private-region-changed", error} : NativeError{};
    }
    if (!breakpoint_ || !breakpoint_->binding.executePointerExport) return {};
    if (!breakpoint_->privateExecution) return {"private-execution-site-not-frozen", ERROR_INVALID_DATA};
    const auto error = VerifyNativePrivateExecutionSite(process_.Get(), *breakpoint_->privateExecution);
    return error ? NativeError{"private-execution-pointer-or-region-changed", error} : NativeError{};
}

NativeError NativeDebugOwner::Impl::EnsureExecutionPageArmed() {
    if (!breakpoint_ || !breakpoint_->executionPage) return {};
    auto& bp = *breakpoint_;
    if (!event_ || !attached_)
        return {"private-execution-page-rearm-requires-event", ERROR_INVALID_STATE};
    if (bp.pageAdvancing)
        return {"private-execution-page-rearm-owner-busy", ERROR_BUSY};
    if (!VerifyExecutionPages()) return {};
    if (const auto error = bp.executionPage->RearmExecutablePages(process_.Get()); error)
        return {"private-execution-page-rearm-external-protection", error};
    if (const auto error = bp.executionPage->Verify(process_.Get()); error)
        return {"private-execution-page-rearm-readback", error};
    return {};
}

// 只在原生停止期间读取绑定中的既有数据。成功时返回完整范围，失败时保留系统错误。
NativeError NativeDebugOwner::Impl::ReadWatchedData(std::array<std::uint8_t, 8>& bytes, NativeSelectedStackRecord* receipt) {
    const auto& binding = breakpoint_->binding; // 已解析且与当前映像实例绑定的可写数据。
    if (binding.explicitPrivateAddress) {
        if (const auto error = VerifyBoundSite(); error) return error;
    }
    if (binding.pointerExportAddress) {
        const NativeImageSite site{static_cast<std::uintptr_t>(binding.moduleBase), static_cast<std::uintptr_t>(binding.address),
            binding.rva, static_cast<std::uintptr_t>(binding.pointerExportAddress), static_cast<std::uintptr_t>(binding.allocationBase),
            static_cast<std::uintptr_t>(binding.regionBase), static_cast<std::size_t>(binding.regionBytes), binding.regionProtection};
        if (const auto error = VerifyNativePointerDataSite(process_.Get(), site, binding.writeWatchBytes)) {
            return {"write-watch-private-region-changed", error};
        }
    }
    const auto* address = reinterpret_cast<const void*>(static_cast<std::uintptr_t>(binding.address));
    SIZE_T count = 0; // 系统实际复制的大小。
    const auto succeeded = ReadProcessMemory(process_.Get(), address, bytes.data(), binding.writeWatchBytes, &count);
    const DWORD error = succeeded ? (count == binding.writeWatchBytes ? ERROR_SUCCESS : ERROR_PARTIAL_COPY) :
        (GetLastError() ? GetLastError() : ERROR_PARTIAL_COPY);
    if (receipt) {
        receipt->readAttempted = true; receipt->readSucceeded = succeeded && count == binding.writeWatchBytes;
        receipt->readError = error;
        receipt->after.assign(bytes.begin(), bytes.begin() + (std::min)(count, SIZE_T(binding.writeWatchBytes)));
    } else if (selectedStackRegistration_ && !breakpoint_->installed) {
        auto& registration = *selectedStackRegistration_;
        registration.readAttempted = true; registration.readSucceeded = succeeded && count == binding.writeWatchBytes;
        registration.readError = error;
        registration.baseline.assign(bytes.begin(), bytes.begin() + (std::min)(count, SIZE_T(binding.writeWatchBytes)));
    }
    return error ? NativeError{"read-write-watch-data", error} : NativeError{};
}

NativeError NativeDebugOwner::Impl::VerifySelectedStack(NativeSelectedStackRecord& r, bool installation) {
#if !defined(_M_X64)
    (void)r; (void)installation;
    return {"selected-stack-amd64-required", ERROR_NOT_SUPPORTED};
#else
    // 验证本次读取前先撤去复制自register的读取状态，失败不借旧现场补全。
    r.registersKnown = false;
    r.contextReadAttempted = false;
    r.contextReadError = 0;
    r.stackReadAttempted = false;
    r.stackReadSucceeded = false;
    r.stackReadError = 0;
    r.teb = r.observedStackBase = r.observedStackLimit = r.observedStackAllocation = 0;
    if (!event_ || !selectedStackThread_ || !process_ || !breakpoint_)
        return {"selected-stack-original-event-required", ERROR_INVALID_STATE};
    const auto& bp = *breakpoint_;
    if (const auto identity = CheckProcessIdentity(process_.Get(), bp.request.target); identity) return identity;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (GetThreadId(selectedStackThread_.Get()) != r.thread.tid || GetProcessIdOfThread(selectedStackThread_.Get()) != r.pid ||
        !GetThreadTimes(selectedStackThread_.Get(), &created, &exited, &kernel, &user) ||
        FileTime(created) != r.thread.creationTime || WaitForSingleObject(selectedStackThread_.Get(), 0) != WAIT_TIMEOUT)
        return {"selected-stack-thread-exited-or-identity-lost", ERROR_INVALID_HANDLE};
    NativePendingEvent physical;
    physical.pid = r.pid; physical.tid = r.thread.tid;
    r.stackReadAttempted = true; r.stackReadSucceeded = false;
    r.teb = r.observedStackBase = r.observedStackLimit = r.observedStackAllocation = 0;
    CaptureExceptionStackBounds(process_.Get(), selectedStackThread_.Get(), physical, &r.teb);
    r.stackReadError = physical.exceptionStackBoundsError;
    r.observedStackBase = physical.exceptionStackBase.value_or(0);
    r.observedStackLimit = physical.exceptionStackLimit.value_or(0);
    r.observedStackAllocation = physical.exceptionStackAllocationBase.value_or(0);
    if (physical.exceptionStackBoundsError || !physical.exceptionStackBase || !physical.exceptionStackLimit ||
        !physical.exceptionStackAllocationBase)
        return {"selected-stack-nt-tib-read-failed", physical.exceptionStackBoundsError ? physical.exceptionStackBoundsError : ERROR_INVALID_DATA};
    r.stackReadSucceeded = true;
    CONTEXT context{}; context.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
    r.contextReadAttempted = true; r.registersKnown = false; r.contextReadError = 0;
    if (!GetThreadContext(selectedStackThread_.Get(), &context)) {
        const auto failed = WinError("selected-stack-context-read-failed"); r.contextReadError = failed.code; return failed;
    }
    r.rsp = context.Rsp; r.rip = context.Rip; r.registersKnown = true;
    r.dr0 = context.Dr0; r.dr6 = context.Dr6; r.dr7 = context.Dr7;
    const auto base = *physical.exceptionStackBase, limit = *physical.exceptionStackLimit;
    const auto allocation = *physical.exceptionStackAllocationBase;
    if (installation) { r.stackBase = base; r.stackLimit = limit; r.stackAllocation = allocation; }
    if (installation) {
        const auto key = std::pair{r.thread.tid, r.thread.creationTime};
        auto found = threadIds_.find(key);
        if (found == threadIds_.end()) found = threadIds_.emplace(key, NewId()).first;
        if (found->second.empty()) return {"selected-stack-thread-id-allocation-failed", ERROR_NOT_ENOUGH_MEMORY};
        r.thread.identity = {found->second, r.processInstanceId};
    }
    if (r.stackBase != base || r.stackLimit != limit || r.stackAllocation != allocation)
        return {"selected-stack-physical-bounds-changed", ERROR_INVALID_ADDRESS};
    if (allocation != bp.binding.allocationBase)
        return {"selected-stack-address-not-in-physical-stack-allocation", ERROR_INVALID_ADDRESS};
    if (r.address < limit || r.address >= base || r.width > base - r.address ||
        r.declaration.rspMinimum < limit || r.rsp < r.declaration.rspMinimum || r.rsp > r.declaration.rspMaximum ||
        r.rsp > r.address || (r.declaration.objectBytes &&
            (r.declaration.objectBase < limit || r.declaration.objectBase >= base || r.declaration.objectBytes > base - r.declaration.objectBase)))
        return {"selected-stack-observed-rsp-outside-declared-window", ERROR_INVALID_ADDRESS};
    r.observedTick = GetTickCount64();
    if (r.observedTick >= r.deadlineTick) return {"selected-stack-lease-expired", ERROR_TIMEOUT};
    if (!installation && (singleMappingRevoked_ || mappingAdmissionClosed_ || !r.mappingGeneration ||
        r.mappingGeneration != bp.binding.mappingGeneration || context.Dr0 != r.address ||
        (context.Dr7 & kDr0Control) != bp.debugControl))
        return {"selected-stack-debug-or-mapping-qualification-lost", ERROR_INVALID_STATE};
    return {};
#endif
}

bool NativeDebugOwner::Impl::PublishSelectedStack(NativeSelectedStackRecord record) noexcept {
    try {
        if (selectedStackIncomplete_) return false;
        // register不能降级成一个strict拒绝的成功登记；期限竞争转交原安装失败退役路径。
        if (record.kind == "register" && GetTickCount64() >= record.deadlineTick) return false;
        if (selectedStackSequence_ == UINT64_MAX) { selectedStackIncomplete_ = true; return false; }
        record.sequence = selectedStackSequence_ + 1;
        if (!record.observedTick) record.observedTick = GetTickCount64();
        record.observedQpc = ReadQpc().value_or(0);
        if (record.qualified && record.observedTick >= record.deadlineTick) {
            record.qualified = false; record.reason = "selected-stack-lease-expired"; record.error = ERROR_TIMEOUT;
        }
        LARGE_INTEGER frequency{};
        record.qpcFrequency = 0;
        if (QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0) record.qpcFrequency = frequency.QuadPart;
        else record.observedQpc = 0; // 未取得频率时保留未知时钟，不发布无法核验的QPC对。
        record.event = event_ ? std::optional(NativeEventKey{owner_.backendInstanceId, eventSerial_}) : std::nullopt;
        record.eventPid = event_ ? event_->dwProcessId : 0; record.eventTid = event_ ? event_->dwThreadId : 0;
        record.eventCode = event_ ? event_->dwDebugEventCode : 0;
        record.exceptionCode = event_ && event_->dwDebugEventCode == EXCEPTION_DEBUG_EVENT ?
            event_->u.Exception.ExceptionRecord.ExceptionCode : 0;
        record.recoveryPending = !IsClean();
        auto immutable = std::make_shared<const NativeSelectedStackRecord>(std::move(record));
        selectedStackRecords_.push_back(immutable);
        selectedStackCurrent_ = std::move(immutable); ++selectedStackSequence_;
        return true;
    } catch (...) { MarkSelectedStackLoss(); return false; }
}

void NativeDebugOwner::Impl::MarkSelectedStackLoss() noexcept {
    if (!breakpoint_ || !breakpoint_->request.selectedStack || selectedStackIncomplete_) return;
    // 已冻结退役后，查询副本分配失败没有丢源事实；不能再追加第二条退役破坏生命周期。
    if (selectedStackRetired_ && selectedStackCurrent_ && selectedStackCurrent_->kind == "retire") return;
    selectedStackIncomplete_ = true; selectedStackRetired_ = true;
    breakpoint_->retire = true;
    breakpoint_->retirement = {"selected-stack-stream-resource-failure", ERROR_NOT_ENOUGH_MEMORY};
    if (!selectedStackEmergency_ || selectedStackSequence_ == UINT64_MAX) return;
    auto& loss = *selectedStackEmergency_;
    loss.sequence = ++selectedStackSequence_; loss.observedTick = GetTickCount64();
    if (event_) {
        loss.event->serial = eventSerial_; loss.eventPid = event_->dwProcessId;
        loss.eventTid = event_->dwThreadId; loss.eventCode = event_->dwDebugEventCode;
        loss.exceptionCode = event_->dwDebugEventCode == EXCEPTION_DEBUG_EVENT ?
            event_->u.Exception.ExceptionRecord.ExceptionCode : 0;
    } else loss.event.reset();
    loss.recoveryPending = !IsClean(); selectedStackLossPending_ = true;
    selectedStackCurrent_ = selectedStackEmergency_;
}

void NativeDebugOwner::Impl::RetireSelectedStack(const NativeError& reason) noexcept {
    if (!breakpoint_ || !breakpoint_->request.selectedStack || selectedStackRetired_) return;
    selectedStackRetired_ = true; // 先撤资格，分配失败也不能继续认证。
    try {
        NativeSelectedStackRecord record;
        if (selectedStackFailedObservation_) record = *selectedStackFailedObservation_;
        else if (selectedStackRegistration_) record = *selectedStackRegistration_;
        else {
            const auto& request = breakpoint_->request;
            record.owner = owner_; record.declaration = *request.selectedStack; record.leaseId = selectedStackLease_;
            record.pid = request.target.pid; record.processCreation = request.target.processCreationTime;
            record.processInstanceId = latest_ ? latest_->processInstanceId : std::string{};
            record.bindingRequestId = request.target.requestId; record.address = request.privateAddress;
            record.width = request.writeWatchBytes; record.thread.tid = request.monitoredTid;
            record.thread.creationTime = request.monitoredThreadCreation;
        }
        record.kind = "retire"; record.qualified = false;
        record.observedTick = 0;
        record.before.clear(); record.after.clear(); record.changedMask = 0;
        if (!selectedStackFailedObservation_) {
            record.registersKnown = false; record.contextReadAttempted = false; record.contextReadError = 0;
            record.stackReadAttempted = record.stackReadSucceeded = false; record.stackReadError = 0;
            record.teb = record.observedStackBase = record.observedStackLimit = record.observedStackAllocation = 0;
        }
        record.reason = reason.stage ? reason.stage : "selected-stack-retired"; record.error = reason.code;
        if (!PublishSelectedStack(std::move(record))) selectedStackIncomplete_ = true;
    } catch (...) { MarkSelectedStackLoss(); }
}

void NativeDebugOwner::Impl::ExpireSelectedStack() {
    if (!selectedStackRegistration_ || selectedStackRetired_ || !breakpoint_) return;
    if (GetTickCount64() < selectedStackRegistration_->deadlineTick) return;
    RetireBreakpoint({"selected-stack-lease-expired", ERROR_TIMEOUT});
    (void)Close(); // 原owner恢复DR/挂起/事件，失败保留首错与原恢复账。
}

// 同一原生事件内临时开放写权限；保护、字节和指令缓存各自保留恢复责任。
NativeError NativeDebugOwner::Impl::SetInitialEntryByte(std::uint8_t value) {
    auto& bp = *breakpoint_;
    if (singleMappingRevoked_)
        return {"image-entry-mapping-generation-unavailable", ERROR_INVALID_STATE};
    auto* address = reinterpret_cast<void*>(static_cast<std::uintptr_t>(bp.binding.address));
    if (!bp.initialEntryProtectionOwned) {
        DWORD original = 0;
        if (!VirtualProtectEx(process_.Get(), address, 1, PAGE_EXECUTE_READWRITE, &original))
            return WinError("open-image-entry-byte-protection");
        bp.initialEntryProtection = original;
        bp.initialEntryProtectionOwned = true;
    }
    SIZE_T written = 0;
    NativeError first;
    bp.initialEntryFlushPending = true; // Write失败也可能有副作用，缓存及原字节均不能提前结清。
    if (!WriteProcessMemory(process_.Get(), address, &value, 1, &written))
        first = WinError("write-image-entry-byte");
    else if (written != 1) first = {"write-image-entry-byte", ERROR_PARTIAL_COPY};
    std::uint8_t observed = 0;
    SIZE_T read = 0;
    if (!first && (!ReadProcessMemory(process_.Get(), address, &observed, 1, &read) || read != 1 || observed != value))
        first = {"verify-image-entry-byte", ERROR_INVALID_DATA};
    if (FlushInstructionCache(process_.Get(), address, 1)) bp.initialEntryFlushPending = false;
    else if (!first) first = WinError("flush-image-entry-byte");
    DWORD replaced = 0;
    if (VirtualProtectEx(process_.Get(), address, 1, bp.initialEntryProtection, &replaced))
        bp.initialEntryProtectionOwned = false;
    else if (!first) first = WinError("restore-image-entry-byte-protection");
    return first;
}

NativeError NativeDebugOwner::Impl::ArmInitialEntry() {
    auto& bp = *breakpoint_;
    if (!bp.request.createdProcessHandle || !bp.request.initialThreadId || !event_ ||
        event_->dwDebugEventCode != CREATE_PROCESS_DEBUG_EVENT ||
        event_->dwThreadId != bp.request.initialThreadId || !bp.imageExecution)
        return {"image-entry-patch-requires-created-image-event", ERROR_INVALID_STATE};
    std::uint8_t original = 0;
    SIZE_T read = 0;
    if (!ReadProcessMemory(process_.Get(), reinterpret_cast<const void*>(bp.binding.address), &original, 1, &read))
        return WinError("read-image-entry-original-byte");
    if (read != 1) return {"read-image-entry-original-byte", ERROR_PARTIAL_COPY};
    if (original == 0xcc) return {"image-entry-existing-int3", ERROR_BUSY};
    bp.initialEntryByte = original;
    bp.initialEntryPatched = true; // 在首次写前接管责任，失败也沿原RestoreBreakpoint归还。
    return SetInitialEntryByte(0xcc);
}

NativeError NativeDebugOwner::Impl::ActivateInitialEntryThreads() {
    auto& bp = *breakpoint_;
    const auto initial = bp.slots.find(bp.request.initialThreadId);
    if (!bp.initialEntryBootstrap || bp.initialEntryPatched || bp.initialEntryProtectionOwned ||
        bp.initialEntryFlushPending || bp.initialEntryRewindPending || !event_ ||
        event_->dwDebugEventCode != EXCEPTION_DEBUG_EVENT ||
        !event_->u.Exception.dwFirstChance ||
        event_->u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT ||
        reinterpret_cast<std::uintptr_t>(event_->u.Exception.ExceptionRecord.ExceptionAddress) != bp.binding.address ||
        event_->dwThreadId != bp.request.initialThreadId || !bp.initialLoaderThread ||
        initial == bp.slots.end() || !CompareObjectHandles(bp.initialLoaderThread.Get(), initial->second.thread.Get()))
        return {"image-entry-bootstrap-handoff-invalid", ERROR_INVALID_STATE};
    for (const auto& [tid, slot] : bp.slots) {
        (void)tid;
        if (!slot.scopeOnly || slot.scopeSuspendOwned)
            return {"image-entry-bootstrap-handoff-resources-pending", ERROR_INVALID_STATE};
    }
    // 只有无DR/挂起债的强对象登记可撤去；随后AdoptBreakpointHit在同一原事件内
    // 重新枚举并严格安装DR0。外部DR/TF仍由原competing检查拒绝，绝不按同地址认领。
    if (const auto error = native_owner_detail::RestoreNativeBreakpointThreads(bp.slots, bp.binding.address); error)
        return error;
    bp.binding.enrolledThreads = bp.slots.size();
    bp.initialEntryBootstrap = false;
    return {};
}

NativeError NativeDebugOwner::Impl::RestoreInitialEntry() {
    auto& bp = *breakpoint_;
    if (bp.initialEntryRewindPending) {
        CONTEXT context{};
        context.ContextFlags = CONTEXT_CONTROL;
        if (!bp.initialLoaderThread || !GetThreadContext(bp.initialLoaderThread.Get(), &context))
            return WinError("read-image-entry-int3-context");
        const auto ip = InstructionPointer(context);
        if (ip != bp.binding.address && ip != bp.binding.address + 1)
            return {"image-entry-int3-context-mismatch", ERROR_INVALID_DATA};
#if defined(_M_X64)
        context.Rip = bp.binding.address;
#else
        context.Eip = static_cast<DWORD>(bp.binding.address);
#endif
        if (!SetThreadContext(bp.initialLoaderThread.Get(), &context))
            return WinError("rewind-image-entry-int3-context");
        bp.initialEntryRewindPending = false;
    }
    if (!bp.initialEntryPatched && !bp.initialEntryProtectionOwned && !bp.initialEntryFlushPending) return {};
    if (!bp.initialEntryByte) return {"image-entry-original-byte-missing", ERROR_INVALID_DATA};
    std::uint8_t observed = 0;
    SIZE_T read = 0;
    if (!ReadProcessMemory(process_.Get(), reinterpret_cast<const void*>(bp.binding.address), &observed, 1, &read))
        return WinError("read-image-entry-restore-byte");
    if (read != 1) return {"read-image-entry-restore-byte", ERROR_PARTIAL_COPY};
    if (observed != 0xcc && observed != *bp.initialEntryByte)
        return {"image-entry-byte-restore-conflict", ERROR_INVALID_DATA};
    if (const auto error = SetInitialEntryByte(*bp.initialEntryByte); error) return error;
    bp.initialEntryPatched = false;
    return {};
}

NativeError NativeDebugOwner::Impl::RestoreBreakpoint() {
    auto& bp = *breakpoint_;
    if (const auto entry = RestoreInitialEntry(); entry) return entry;
    NativeError first = RestoreIndependentImageEntries();
    if (bp.executionPage) {
        if (const auto error = bp.executionPage->Restore(process_.Get())) {
            if (!first || first.code == ERROR_IO_PENDING) first = {"restore-private-execution-page", error};
        } else bp.pageAdvancing = false;
        // 普通页槽scopeOnly不写寄存器；转换回滚未确认的DR槽仍由同一恢复器逐项归还。
    }
    const auto error = bp.request.selectedStack ? RestoreSelectedStackThreads() :
        native_owner_detail::RestoreNativeBreakpointThreads(bp.slots, bp.binding.address);
    bp.binding.enrolledThreads = bp.slots.size();
    if (!first && !error && (!bp.executionPage || !bp.executionPage->OwnsProtection()) && !step_.HasResources())
        (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::Restored, "image-follow-original-responsibilities-restored");
    if (error && (!first || (first.code == ERROR_IO_PENDING && error.code != ERROR_IO_PENDING))) return error;
    return first;
}

bool NativeDebugOwner::Impl::OnlyInFlightImageRestoration() const {
    if (!breakpoint_ || !event_ || failedContinueSerial_ == eventSerial_ ||
        event_->dwProcessId != breakpoint_->request.target.pid ||
        eventDiagnostic_.event != NativeEventKey{owner_.backendInstanceId, eventSerial_}) return false;
    const auto& bp = *breakpoint_;
    if (bp.imageEntries.empty() || !bp.slots.empty() || step_.Running() || step_.HasResources() ||
        deferred_.HasObligations() || (cold_ && cold_->HasObligations()) || bp.pageAdvancing || bp.awaitingAttachBreak ||
        bp.initialEntryPatched || bp.initialEntryProtectionOwned || bp.initialEntryFlushPending ||
        bp.initialEntryRewindPending || (bp.executionPage && bp.executionPage->OwnsProtection())) return false;
    for (const auto& [id, entry] : bp.imageEntries) {
        if (!entry.inFlightTrap || !entry.inFlightTrap->threadRestore || !entry.inFlightTrap->before ||
            !entry.inFlightTrap->beforeRead || !entry.inFlightTrap->beforeRead->succeeded || entry.slots.size() != 1) return false;
        const auto& restore = *entry.inFlightTrap->threadRestore;
        const auto& context = *entry.inFlightTrap->before;
        const auto slot = entry.slots.find(entry.binding.monitoredTid);
        if (restore.freeze != NativeImageBreakpointFreeze::CoveredByOriginalDebugEvent ||
            restore.frozenBy != std::optional(eventDiagnostic_.event) ||
            restore.pid != bp.request.target.pid || restore.tid != entry.binding.monitoredTid ||
            restore.creationFileTime != entry.binding.monitoredThreadCreation || restore.address != entry.binding.address ||
            // lifetimeWait 是 optional<uint32_t>，WAIT_TIMEOUT 是 long 常量；先转成同类型，避免 optional 比较模板里的有无符号不匹配。
            restore.lifetimeWait != static_cast<std::uint32_t>(WAIT_TIMEOUT) || slot == entry.slots.end() || slot->second.scopeSuspendOwned ||
            slot->second.creationTime != restore.creationFileTime || slot->second.scopeOnly ||
            slot->second.followState.expectedControl != kDr0Local || slot->second.followState.alternateAddress ||
            slot->second.followState.alternateControl || context.ip != entry.binding.address ||
            context.addresses[0] != entry.binding.address || (context.dr6 & 0xe00f) != 1 ||
            (context.dr7 & 0xf0003) != kDr0Local || context.wow64 != slot->second.wow64) return false;
    }
    return true;
}

// 先预留不可变队列/历史槽位，再执行原恢复器；不增加任何原生探针或恢复调用。
std::shared_ptr<NativeSelectedStackEvidence> NativeDebugOwner::Impl::ReserveSelectedEvidence(
    std::string_view kind, const NativeSelectedStackRecord* anchor) {
    if (!anchor) anchor = selectedStackCurrent_.get();
    if (!anchor || anchor->owner != owner_ || selectedEvidenceSequence_ == UINT64_MAX) return {};
    auto record = std::make_shared<NativeSelectedStackEvidence>();
    record->anchor = *anchor; record->kind = kind;
    record->sequence = selectedEvidenceSequence_ + 1;
    record->operationId = owner_.backendInstanceId + "/selected-evidence/" + std::to_string(record->sequence);
    record->tick = GetTickCount64(); record->qpc = ReadQpc().value_or(0);
    LARGE_INTEGER frequency{};
    if (record->qpc && QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0) record->frequency = frequency.QuadPart;
    else record->qpc = 0;
    if (kind == "recovery") { record->recovery.emplace(); record->recovery->stage.reserve(96); }
    selectedEvidenceHistory_.push_back(record);
    try { selectedEvidencePending_.push_back(record); }
    catch (...) { selectedEvidenceHistory_.pop_back(); throw; }
    ++selectedEvidenceSequence_;
    return record;
}

NativeError NativeDebugOwner::Impl::RestoreSelectedStackThreads() {
    auto& bp = *breakpoint_;
    NativeError first;
    for (auto it = bp.slots.begin(); it != bp.slots.end();) {
        const auto tid = it->first;
        auto& slot = it->second;
        ++it; // 原恢复器可能删除此槽，下一项迭代器仍有效。
        std::shared_ptr<NativeSelectedStackEvidence> record;
        try {
            const auto key = std::pair{tid, slot.creationTime};
            auto identity = threadIds_.find(key);
            if (identity == threadIds_.end()) identity = threadIds_.emplace(key, NewId()).first;
            NativeFrozenThread thread{{identity->second, latest_->processInstanceId}, tid, slot.creationTime};
            record = ReserveSelectedEvidence("recovery");
            if (record) record->recovery->thread = std::move(thread);
            else selectedEvidenceIncomplete_ = true;
        } catch (...) { selectedEvidenceIncomplete_ = true; }
        const auto error = native_owner_detail::RestoreNativeBreakpointThreads(bp.slots, bp.binding.address, tid,
            record ? &*record->recovery : nullptr);
        if (error && !first) first = error;
    }
    return first;
}

void NativeDebugOwner::Impl::RecordSelectedExitedThread(DWORD tid, const char* source) noexcept {
    if (!breakpoint_ || !breakpoint_->request.selectedStack) return;
    const auto found = breakpoint_->slots.find(tid);
    if (found == breakpoint_->slots.end()) return;
    try {
        const auto& slot = found->second;
        auto identity = threadIds_.find({tid, slot.creationTime});
        if (identity == threadIds_.end()) identity = threadIds_.emplace(std::pair{tid, slot.creationTime}, NewId()).first;
        NativeFrozenThread thread{{identity->second, latest_->processInstanceId}, tid, slot.creationTime};
        std::string exitSource(source); // 字符串分配先于发布；已发布记录不留半个退出事实。
        auto record = ReserveSelectedEvidence("recovery");
        if (!record) { selectedEvidenceIncomplete_ = true; return; }
        auto& r = *record->recovery; r.thread = std::move(thread); r.backup = slot.originalRegisters;
        r.scopeOnly = slot.scopeOnly; r.threadExited = true; r.exitSource = std::move(exitSource);
        r.suspendOwnedBefore = slot.scopeSuspendOwned; r.suspendOwnedAfter = false; r.slotRemaining = false;
        r.suspendIncrements = slot.suspendIncrements; r.suspendReleases = slot.suspendReleases;
        r.suspendReturn = slot.suspendReturn; r.stage = "original-exit-event-responsibility-retired";
    } catch (...) { selectedEvidenceIncomplete_ = true; }
}

NativeSelectedStackAckResult NativeDebugOwner::Impl::AcknowledgeSelectedStackRecord(
    const NativeSelectedStackRecord& record, const NativeSelectedStackAckLocation& location) {
    if (record.owner != owner_ || record.leaseId != selectedStackLease_ || !location.ordinal ||
        location.sha256.size() != 64 || !location.byteOffset || !location.blockOrdinal || !location.lastSequence) return {};
    if (const auto replay = SelectedStackAckReplay(selectedEvidenceHistory_, record, location)) return *replay;
    const auto original = !selectedStackRecords_.empty() && selectedStackRecords_.front()->sequence == record.sequence ?
        selectedStackRecords_.front() : selectedStackLossPending_ && selectedStackEmergency_->sequence == record.sequence ?
            std::shared_ptr<const NativeSelectedStackRecord>(selectedStackEmergency_) : selectedStackAckRecord_;
    if (!original || *original != record) return {};
    try {
        // 在原ACK之前完成全部分配，避免消费队首后因缺内存丢失精确echo。
        NativeSelectedStackAck frozen{location, false};
        auto evidence = ReserveSelectedEvidence("ack", &record);
        if (!evidence) { selectedEvidenceIncomplete_ = true; return {}; }
        const bool accepted = AcknowledgeSelectedStackRecord(record.owner, record.leaseId, record.sequence);
        // owner串行；原调用返回前没有外部读者，此后只以const共享。
        for (const auto& prior : selectedEvidenceHistory_) {
            if (prior.get() != evidence.get() && prior->ack && prior->anchor == record &&
                prior->ack->accepted == accepted && prior->ack->location == location) {
                selectedEvidencePending_.pop_back(); selectedEvidenceHistory_.pop_back(); --selectedEvidenceSequence_;
                return {accepted, true};
            }
        }
        frozen.accepted = accepted;
        evidence->ack = std::move(frozen);
        return {accepted, true};
    } catch (...) { return {}; } // 原ACK尚未执行，原段/队首保留，可重试而不重复追加。
}

NativeError NativeDebugOwner::Impl::AdoptBreakpointHit(std::optional<NativeDataChange> dataChange, bool stepStop,
    DWORD continuation, std::optional<std::uint64_t> hitAddress, bool manualPause,
    std::optional<NativeImageWriteObservation> imageWrite, std::optional<NativeDebugThreadEntry> threadCreate,
    bool breakpointException, const NativeBreakpointBinding* independent) {
    OwnerIntervalScope timing(ownerTiming_, NativeOwnerTimingStage::StopCapture);
    if (breakpointException && !ShouldHoldBreakpointException())
        return {"breakpoint-exception-event-unverified", ERROR_INVALID_DATA};
    // 原调用方已完成自有DR0/BS/NX/助手归属判定；不在step_.Observe返回时提前猜测。
    // 应用异常即使保留Held或随后建组/站点复核失败，也先进入原观察队列；不调用Continue。
    if (event_ && event_->dwDebugEventCode == EXCEPTION_DEBUG_EVENT && continuation == DBG_EXCEPTION_NOT_HANDLED)
        FreezeDispatchedException();
    const auto eventObservedQpc = ReadQpc(); // Freeze before VerifyBoundSite can perform this event's RPM.
    NativeImageEntryRead entryRead; // 栈上仅属于当前Adopt调用，失败/重试不借上一事件缓存。
    std::shared_ptr<const NativeImageEntryRead> frozenEntryRead; // 建组失败时仍能转交同一次RPM，不重读。
    std::shared_ptr<NativeExecutionEntryRead> pendingEntryRead; // 成员封账后填写真实stateRevision再发布只读回执。
    const auto& hitBinding = independent ? *independent : breakpoint_->binding;
    const auto& hitSlots = independent ? breakpoint_->imageEntries.at(independent->requestId).slots : breakpoint_->slots;
    const bool captureEntry = !breakpointException && !threadCreate && !dataChange && !stepStop && !manualPause && !imageWrite &&
        breakpoint_ && (hitBinding.explicitImageAddress || breakpoint_->imageExecution.has_value());
    auto bindingError = independent ? VerifyIndependentImageEntry(breakpoint_->imageEntries.at(independent->requestId),
        captureEntry ? &entryRead : nullptr) : VerifyBoundSite(captureEntry ? &entryRead : nullptr);
    // 已经RPM的失败必须在退休前入原证据队列；不重新验证或创建伪enter。
    const auto preserveEntryFailure = [&](NativeError error) {
        if ((!entryRead.attempted && !frozenEntryRead) || !breakpoint_ || !event_ || !firstBound_) return;
        const auto& binding = hitBinding;
        entryRead.pid = firstBound_->request.pid;
        entryRead.processCreationTime = firstBound_->request.processCreationTime;
        try {
            if (frozenEntryRead) entryRead = *frozenEntryRead;
            entryRead.owner = owner_;
            entryRead.event = {owner_.backendInstanceId, eventSerial_};
            const auto slot = hitSlots.find(event_->dwThreadId);
            FILETIME created{}, exited{}, kernel{}, user{};
            if (slot != hitSlots.end() && slot->second.thread &&
                GetThreadId(slot->second.thread.Get()) == event_->dwThreadId &&
                GetProcessIdOfThread(slot->second.thread.Get()) == entryRead.pid &&
                GetThreadTimes(slot->second.thread.Get(), &created, &exited, &kernel, &user)) {
                const auto creation = FileTime(created);
                if (creation >= entryRead.processCreationTime && eventDiagnostic_.exceptionThreadCreationTime == creation) {
                    const auto key = std::pair<DWORD, std::uint64_t>{event_->dwThreadId, creation};
                    auto identity = threadIds_.find(key);
                    if (identity == threadIds_.end())
                        identity = threadIds_.emplace(key, NewId()).first; // 原强对象首次失败也登记，不依赖建组成功。
                    entryRead.thread = {{identity->second, firstBound_->processInstanceId}, event_->dwThreadId, creation};
                }
            }
        } catch (const std::bad_alloc&) {
            entryRead.thread = {}; // 缺强身份由原队列记明确loss，不让分配失败越过Retire。
        } catch (const std::length_error&) {
            entryRead.thread = {};
        }
        exceptions_.ObserveImageEntryFailure(owner_, firstBound_->processInstanceId,
            entryRead.processCreationTime, eventDiagnostic_, std::move(entryRead), binding.requestId,
            binding.imageBindingRevision, error.stage ? error.stage : "image-entry-verification-failed", error.code);
    };
    if (bindingError && entryRead.attempted) {
        preserveEntryFailure(bindingError);
        RetireBreakpoint(bindingError);
        return bindingError;
    }
    if (bindingError && breakpoint_ && breakpoint_->executionPage && !breakpoint_->pageAdvancing &&
        !step_.Running() && !step_.HasResources()) {
        // 调试事件持有期间目标线程整体停止；若外部保护API把已登记页改回X，先按最新保护重新撤X。
        // 页目录/分配身份不一致仍由原Verify拒绝，不能把任意映射变化当成可恢复。
        if (const auto error = EnsureExecutionPageArmed(); error) {
            RetireBreakpoint(error);
            return error;
        }
        entryRead = {};
        bindingError = VerifyBoundSite(captureEntry ? &entryRead : nullptr); // 只保留本次最终验证的真实读取。
    }
    if (bindingError) {
        preserveEntryFailure(bindingError);
        RetireBreakpoint(bindingError);
        return bindingError;
    }
    try {
    const auto& bp = *breakpoint_;
    if (breakpointMembershipRevision_ == std::numeric_limits<std::uint64_t>::max()) {
        const NativeError error{"breakpoint-stop-identity-exhausted", ERROR_ARITHMETIC_OVERFLOW};
        preserveEntryFailure(error);
        return error;
    }
    const auto revision = breakpointMembershipRevision_ + 1;
    PauseRecord record{bp.request.target, BreakpointId(owner_.backendInstanceId, revision, false),
        BreakpointId(owner_.backendInstanceId, revision, true), firstBound_->processInstanceId};
    record.firstRecoveryFailure = latest_->firstRecoveryFailure; // 新事件不能抹掉原owner尚须报告的首次恢复失败。
    record.observationAttach = firstBound_->observationAttach; // 附加回执属于owner，不因后续PauseRecord替换丢失。
    record.timing = firstBound_->timing;
    record.timing.eventObservedQpc = eventObservedQpc;
    record.debugThreadEntry = std::move(threadCreate);
    record.breakpointException = breakpointException;
    if (!breakpointException && !record.debugThreadEntry && !stepStop && !manualPause) record.hit = NativeBreakpointHit{bp.request.target.requestId, hitAddress.value_or(hitBinding.address), dataChange};
    if (record.hit) {
        auto address = record.hit->address; // 执行入口按精确IP与强线程选代；hit本身始终保留原指令IP。
        // Follow或独立入口登记保留数据写窗口，同时独立准入.text精确入口；本次已核验的入口命中
        // 使用入口自身的代次，不能当成缺少写AV故障地址的数据页命中而清零。
        const bool exactImageEntry = captureEntry && address == hitBinding.address &&
            (independent || hitBinding.retainedImageWriteWatch);
        if (bp.executionPage && bp.executionPage->WatchesImageWrites() && !exactImageEntry) {
            // 撤W拦截的是被写数据页，指令IP通常不在该目录；只用本次原写AV授予这一页的继续资格。
            // 缺少同事件故障地址时保留无代次失败，不能借binding初始页或旧写事务补成当前资格。
            address = 0;
            const auto& exception = event_->u.Exception;
            if (event_->dwDebugEventCode == EXCEPTION_DEBUG_EVENT && exception.dwFirstChance &&
                exception.ExceptionRecord.ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
                exception.ExceptionRecord.NumberParameters >= 2 && exception.ExceptionRecord.ExceptionInformation[0] == 1 &&
                bp.executionPage->Contains(exception.ExceptionRecord.ExceptionInformation[1]))
                address = exception.ExceptionRecord.ExceptionInformation[1];
        }
        record.hit->mappingRange = {address, 1};
        record.hit->mappingGeneration = hitBinding.mappingGeneration;
        if (bp.executionPage && !independent && !exactImageEntry) {
            const auto* range = NativeExecutionRangeFor(hitBinding, address, event_->dwThreadId,
                eventDiagnostic_.exceptionThreadCreationTime.value_or(0));
            record.hit->mappingGeneration = range && bp.executionPage->HasMappingGeneration({address, 1}, range->mappingGeneration)
                ? range->mappingGeneration : 0;
        }
    }
    record.stepStop = stepStop;
    record.manualPause = manualPause;
    record.imageWrite = std::move(imageWrite);
    if (imageLoads_) {
        try { record.imageLoads = ReadImageLoadSource(); }
        catch (const std::bad_alloc&) { record.imageLoads.reset(); }
    }
    record.continuation = continuation;
    record.hitEventSerial = eventSerial_;
    std::vector<FrozenThread> frozen;
    const auto captureError = [&] {
        OwnerIntervalScope timing(ownerTiming_, NativeOwnerTimingStage::ThreadSnapshot);
        if (record.imageWrite && bp.request.observationOnly && bp.request.imageWriteProcess) {
            // A write stop freezes the enrolled objects, not a claim of a complete
            // live-process census. Every handle is freshly checked. Discovery and
            // peer coverage remain mandatory in PrepareBreakpointResume, after
            // strict archive ACK and immediately before any Continue/write window.
            // In particular, a not-yet-dispatched CREATE_THREAD must still be found
            // there; no membership from this stop is reused to authorize resume.
            return native_owner_detail::FreezeEnrolledThreads(record.request.pid,
                record.processInstanceId, threadIds_, bp.slots, frozen, &ownerTiming_);
        }
        return CaptureThreads(record.request.pid, record.processInstanceId, threadIds_, frozen,
            bp.automaticObservationOrigin || (bp.request.observationOnly && bp.request.imageWriteProcess), &ownerTiming_);
    }();
    if (const auto error = captureError; error) {
        preserveEntryFailure(error);
        return error;
    }
    if (const auto error = CoverBreakpointThreads(frozen); error) {
        preserveEntryFailure(error);
        return error;
    }
    record.stoppedBinding = hitBinding;
    if (hitBinding.imageWriteProcess && record.imageWrite) {
        const auto& write = *record.imageWrite;
        const auto* range = NativeExecutionRangeFor(hitBinding, write.faultAddress, write.tid, write.threadCreation);
        const auto* site = range && bp.executionPage ? bp.executionPage->ImageWriteSite(range->base) : nullptr;
        if (!range || !range->mappingGeneration || !site || site->memoryType != MEM_IMAGE ||
            site->site.allocationBase != range->allocationBase || range->base < range->allocationBase ||
            range->base - range->allocationBase > MAXDWORD ||
            !bp.executionPage->HasMappingGeneration({range->base, range->bytes}, range->mappingGeneration))
            return {"image-write-process-stop-range-unavailable", ERROR_INVALID_ADDRESS};
        auto& actual = *record.stoppedBinding;
        actual.moduleBase = range->allocationBase;
        actual.address = range->base;
        actual.rangeBytes = range->bytes;
        actual.rva = static_cast<std::uint32_t>(range->base - range->allocationBase);
        actual.allocationBase = range->allocationBase;
        actual.regionBase = site->site.regionBase;
        actual.regionBytes = site->site.regionBytes;
        actual.regionProtection = site->site.regionProtection;
        actual.allocationProtection = site->allocationProtection;
        actual.memoryType = site->memoryType;
        actual.mappingRange = {range->base, range->bytes};
        actual.mappingGeneration = range->mappingGeneration;
    }
    FrozenStopGroup group{record.groupId, revision, {}, {}};
    ThreadIdentity origin;
    ThreadIds newIds;
    for (const auto& thread : frozen) {
        const auto& member = thread.member;
        group.requested.push_back(member.identity);
        record.frozenThreads.push_back(member);
        newIds.emplace(std::pair<DWORD, std::uint64_t>{member.tid, member.creationTime}, member.identity.threadId);
        const auto slot = hitSlots.find(member.tid);
        const auto originHandle = breakpointException ? exceptionThread_.Get() : record.debugThreadEntry ? event_->u.CreateThread.hThread : slot != hitSlots.end() ? slot->second.thread.Get() :
            manualPause ? bp.interruptThread.Get() : nullptr;
        if (member.tid == event_->dwThreadId && originHandle &&
            CompareObjectHandles(thread.handle.Get(), originHandle)) {
            origin = member.identity;
            if (!breakpointException && !record.debugThreadEntry && !manualPause && slot != hitSlots.end()) {
                // 复用本次事件已有的强对象核对；计数直接取原槽账，0保留为已知值。
                record.threadEnrollment = NativeThreadEnrollment{member, slot->second.enrolledAfterStop,
                    static_cast<std::uint64_t>(hitBinding.enrolledThreads)};
            }
#if defined(_M_X64)
            if (!breakpointException && !record.debugThreadEntry && !manualPause && targetMachine_ == IMAGE_FILE_MACHINE_I386) {
                WOW64_CONTEXT registers{};
                registers.ContextFlags = WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_INTEGER;
                if (Wow64GetThreadContext(slot->second.thread.Get(), &registers)) {
                    // I386寄存器不伪装为AMD64；原同次WOW64 IP/DR由pending.debugContext保存。
                    try { record.stack = CaptureWow64ExceptionStack(process_.Get(), slot->second.thread.Get(), registers,
                        member, {owner_.backendInstanceId, eventSerial_}, eventDiagnostic_, nullptr); }
                    catch (const std::bad_alloc&) { record.stack.reset(); }
                }
            }
            if (!breakpointException && !record.debugThreadEntry && !manualPause && targetMachine_ != IMAGE_FILE_MACHINE_I386) {
                CONTEXT registers{}; // 只读取这次真实event的精确线程，零值不是失败标志。
                registers.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                if (GetThreadContext(slot->second.thread.Get(), &registers)) {
                    record.registers = NativeStopRegisters{origin, registers.Rip, registers.Rax, registers.Rsp,
                        registers.Rbx, registers.Rcx, registers.Rdx, registers.Rbp, registers.Rsi, registers.Rdi,
                        registers.R8, registers.R9, registers.R10, registers.R11, registers.R12, registers.R13,
                        registers.R14, registers.R15, registers.EFlags};
                    // PID自动主映像写监控不接受停点条件，写档也不消费stack。
                    // 每条CRT数据写均展开/解析栈会阻塞写前和完成两次原事件；保留本次寄存器及强线程，
                    // 精确入口、异常和显式数据停点仍沿原路径取得栈，不能沿用其它事件的缓存栈。
                    if (!record.imageWrite || !bp.request.observationOnly || !bp.request.imageWriteProcess) {
                        try {
                            record.stack = stackSession_.Capture(process_.Get(), slot->second.thread.Get(), registers,
                                member, {owner_.backendInstanceId, eventSerial_}); // 用这次已有CONTEXT及强对象，不额外挂起。
                        } catch (const std::bad_alloc&) {
                            // 栈是可选证据；分配失败不丢失原停点、寄存器、恢复责任或控制资格。
                            record.stack.reset();
                        }
                    }
                }
            }
#endif
        }
    }
    group.membershipSha256 = MembershipHash(group.requested);
    if (record.debugThreadEntry && (origin != record.debugThreadEntry->thread.identity ||
        record.debugThreadEntry->event != NativeEventKey{owner_.backendInstanceId, eventSerial_} ||
        std::none_of(record.frozenThreads.begin(), record.frozenThreads.end(), [&](const auto& member) {
            return member.identity == origin && member.tid == record.debugThreadEntry->thread.tid &&
                member.creationTime == record.debugThreadEntry->thread.creationTime;
        }))) return {"debug-thread-create-frozen-object-mismatch", ERROR_INVALID_DATA};
    if (origin.threadId.empty() || group.membershipSha256.empty()) {
        const NativeError error{"verify-breakpoint-stop-members", ERROR_INVALID_DATA};
        preserveEntryFailure(error);
        return error;
    }
    if (captureEntry && record.hit && record.hit->address == hitBinding.address) {
        try {
            std::size_t requested = hitBinding.imageEntryBytes.size();
            if (!hitBinding.explicitImageAddress && bp.imageExecution) {
                // 普通初始image没有转换基线。原Verify已核对site；按其真实剩余区域冻结独立读取窗口。
                const auto& site = *bp.imageExecution;
                constexpr std::uint64_t userEnd = 0x0000800000000000ULL;
                if (site.regionBase && site.regionBase < userEnd && site.regionBytes <= userEnd - site.regionBase &&
                    site.address >= site.regionBase && site.address - site.regionBase < site.regionBytes) {
                    const auto available = site.regionBytes - (site.address - site.regionBase);
                    requested = static_cast<std::size_t>((std::min)(std::uint64_t{16}, available));
                    entryRead.initialImageWindow = NativeInitialImageReadWindow{site.regionBase, site.regionBytes};
                }
            }
            // 原转换验证已借出RPM时不再读取。普通初始image或页分支只补本次停止窗口内一次观察。
            // 观察失败不改变原控制验证，不把普通binding伪装成follow转换。
            if (!entryRead.attempted && requested) {
                std::vector<std::uint8_t> buffer(requested);
                SIZE_T transferred = 0;
                ReadImageEntry(process_.Get(), record.hit->address, buffer.data(), buffer.size(), transferred, &entryRead);
            }
            if (entryRead.attempted && entryRead.address == record.hit->address &&
                entryRead.bytes.size() == entryRead.transferredBytes) {
                const auto member = std::find_if(record.frozenThreads.begin(), record.frozenThreads.end(),
                    [&](const auto& item) { return item.identity == origin && item.tid == event_->dwThreadId; });
                if (member != record.frozenThreads.end()) {
                    entryRead.owner = owner_;
                    entryRead.event = {owner_.backendInstanceId, eventSerial_};
                    entryRead.thread = *member;
                    entryRead.pid = record.request.pid;
                    entryRead.processCreationTime = record.request.processCreationTime;
                    record.imageEntryRead = std::make_shared<const NativeImageEntryRead>(std::move(entryRead));
                    frozenEntryRead = record.imageEntryRead;
                }
            }
        } catch (const std::bad_alloc&) {
            record.imageEntryRead.reset();
            record.executionEntryReadError = ERROR_NOT_ENOUGH_MEMORY;
        }
        if (entryRead.attempted && !record.imageEntryRead && entryRead.bytes.size() != entryRead.transferredBytes)
            record.executionEntryReadError = ERROR_NOT_ENOUGH_MEMORY; // 不因存字节失败再做第二次RPM。
    }
    // 普通私有/映射范围和DR入口也保存真实读取；不为观察改变保护，不重读已有映像回执。
    if (!record.executionEntryReadError && !dataChange && !stepStop && !manualPause && !record.imageWrite && record.hit &&
        !hitBinding.writeWatchBytes && NativeExecutionAddressInBinding(hitBinding, record.hit->address, event_->dwThreadId,
            eventDiagnostic_.exceptionThreadCreationTime.value_or(0))) {
        try {
            NativeExecutionEntryRead read;
            read.groupId = record.groupId;
            read.stopId = record.stopId;
            read.stateRevision = 0; // membership序号不是ledger状态修订，必须待Seal后回读。
            read.bindingRequestId = hitBinding.requestId;
            if (record.imageEntryRead) {
                read.memory = *record.imageEntryRead;
                read.reusedImageRead = true;
            } else {
                auto& memory = read.memory;
                memory.owner = owner_;
                memory.event = {owner_.backendInstanceId, eventSerial_};
                const auto member = std::find_if(record.frozenThreads.begin(), record.frozenThreads.end(),
                    [&](const auto& item) { return item.identity == origin && item.tid == event_->dwThreadId; });
                if (member == record.frozenThreads.end()) return {"entry-read-thread", ERROR_INVALID_DATA};
                memory.thread = *member;
                memory.pid = record.request.pid;
                memory.processCreationTime = record.request.processCreationTime;
                memory.address = record.hit->address;
                memory.requestedBytes = 15; // x64单条指令最大编码窗口，不限制业务历史或迁移写范围。
                MEMORY_BASIC_INFORMATION region{};
                const auto queried = VirtualQueryEx(process_.Get(), reinterpret_cast<const void*>(memory.address),
                    &region, sizeof(region));
                const auto queryError = queried == sizeof(region) ? ERROR_SUCCESS : GetLastError();
                if (queried == sizeof(region)) {
                    read.regionBase = reinterpret_cast<std::uint64_t>(region.BaseAddress);
                    read.regionBytes = region.RegionSize;
                    read.allocationBase = reinterpret_cast<std::uint64_t>(region.AllocationBase);
                    read.memoryState = region.State;
                    read.memoryType = region.Type;
                    read.protection = region.Protect;
                    if (!read.regionBytes || read.regionBytes > UINT64_MAX - read.regionBase ||
                        memory.address < read.regionBase || memory.address - read.regionBase >= read.regionBytes)
                        return {"entry-read-region", ERROR_INVALID_DATA};
                    const auto requested = (std::min)(std::uint64_t{15},
                        read.regionBytes - (memory.address - read.regionBase));
                    std::array<std::uint8_t, 15> buffer{};
                    SIZE_T transferred = 0;
                    ReadImageEntry(process_.Get(), memory.address, buffer.data(), static_cast<SIZE_T>(requested),
                        transferred, &memory);
                    if (memory.bytes.size() != memory.transferredBytes) throw std::bad_alloc{};
                } else read.queryError = queryError ? queryError : ERROR_GEN_FAILURE;
            }
            pendingEntryRead = std::make_shared<NativeExecutionEntryRead>(std::move(read));
        } catch (const std::bad_alloc&) {
            record.executionEntryRead.reset();
            record.executionEntryReadError = ERROR_NOT_ENOUGH_MEMORY;
        }
    }
    // 初始附加记录没有命中快照；仅首次被替代时保存其绑定，后续停点保留各自的事件来源。
    if (latest_ && !latest_->stoppedBinding) latest_->stoppedBinding = hitBinding;
    breakpointStops_.push_back(std::move(record));
    if (ledger_.Freeze(std::move(group), HistoryRetention::Rolling) != LedgerResult::Applied) {
        breakpointStops_.pop_back();
        const NativeError error{"freeze-breakpoint-stop-group", ERROR_INVALID_DATA};
        preserveEntryFailure(error);
        return error;
    }
    breakpointMembershipRevision_ = revision;
    latest_ = &breakpointStops_.back();
    breakpointStops_.remove_if([&](const auto& prior) {
        return &prior != latest_ && !ledger_.Query(prior.groupId);
    });
    const NativeEventKey key{owner_.backendInstanceId, eventSerial_};
    const auto phase = breakpointException || latest_->debugThreadEntry || stepStop || manualPause || latest_->imageWrite ? std::optional<StopPhase>{} : std::optional(dataChange ?
        StopPhase::DataWriteObserved : StopPhase::ExecutionEnterAttempt);
    if (ledger_.AdoptNativeStop(latest_->groupId, {key, origin, latest_->stopId, phase, breakpointException}) != LedgerResult::Applied) {
        for (const auto& thread : frozen) {
            (void)ledger_.ObserveMember(latest_->groupId, thread.member.identity, MemberEvidence::NoOwnedHold);
        }
        (void)ledger_.SealMembership(latest_->groupId);
        (void)ledger_.ConfirmNoNativeEvent(latest_->groupId);
        const NativeError error{"adopt-breakpoint-debug-event", ERROR_INVALID_DATA};
        preserveEntryFailure(error);
        return error;
    }
    threadIds_ = std::move(newIds);
    for (const auto& thread : frozen) {
        const auto wait = WaitForSingleObject(thread.handle.Get(), 0);
        (void)ledger_.ObserveMember(latest_->groupId, thread.member.identity,
            wait == WAIT_TIMEOUT ? MemberEvidence::CoveredByEvent : wait == WAIT_OBJECT_0 ? MemberEvidence::Exited : MemberEvidence::Unknown,
            wait == WAIT_TIMEOUT ? std::optional(key) : std::nullopt);
    }
    (void)ledger_.SealMembership(latest_->groupId);
    if (pendingEntryRead) {
        const auto heldEntry = ledger_.Query(latest_->groupId); // 使用真实封账修订，不用线程数/成员序号推算。
        if (heldEntry && heldEntry->state == GroupState::HeldComplete) {
            pendingEntryRead->stateRevision = heldEntry->stateRevision;
            latest_->executionEntryRead = std::move(pendingEntryRead);
        }
    }
    if (captureEntry && latest_->imageEntryRead && !RecordImageWriteContinuity(NativeImageWriteContinuityKind::EntryRead,
        "image-follow-exact-entry-fresh-read", 0, nullptr, latest_->imageEntryRead)) {
        const NativeError error{"image-follow-entry-record-lost", ERROR_NOT_ENOUGH_MEMORY};
        RetireBreakpoint(error); return error;
    }
    if (breakpointException || manualPause || latest_->debugThreadEntry) {
        const auto held = ledger_.Query(latest_->groupId);
        if (!held || held->state != GroupState::HeldComplete)
            return {"armed-pause-complete-membership-unconfirmed", ERROR_INVALID_DATA};
    }
    latest_->status = NativeControlStatus::Held;
    latest_->outcome = {breakpointException ? "breakpoint-exception-held" : latest_->debugThreadEntry ? "debug-thread-create-held" : latest_->imageWrite ? (latest_->imageWrite->completed ? "image-write-completed-held" : "image-write-before-held") :
        manualPause ? "manual-pause-held" : stepStop ? "native-step-stop-held" : dataChange ? "data-write-breakpoint-held" :
        "execution-breakpoint-held", ERROR_SUCCESS};
    if (stepStop && bp.executionPage && step_.Receipt().win32Error == ERROR_TIMEOUT)
        latest_->outcome = {"page-advance-timeout-held", ERROR_TIMEOUT};
    breakpoint_->binding.state = NativeBreakpointState::Held;
    breakpoint_->binding.stage = latest_->outcome.stage;
    breakpoint_->binding.win32Error = latest_->outcome.code;
    latest_->stoppedBinding->state = NativeBreakpointState::Held;
    latest_->stoppedBinding->stage = latest_->outcome.stage;
    latest_->stoppedBinding->win32Error = latest_->outcome.code;
    const bool armedPause = manualPause && armedPauseHistory_.Pending();
    armedPauseHistory_.Complete(manualPause ? NativeArmedPauseState::Held : NativeArmedPauseState::Preempted,
        manualPause ? "armed-pause-held" : "armed-pause-preempted-by-native-stop", ERROR_SUCCESS,
        latest_->groupId, NativeEventKey{owner_.backendInstanceId, eventSerial_});
    if (armedPause) latest_->manualPauseReceipt = armedPauseHistory_.Last();
    return {};
    } catch (const std::bad_alloc&) {
        const NativeError error{"adopt-breakpoint-stop-resource", ERROR_NOT_ENOUGH_MEMORY};
        preserveEntryFailure(error);
        RetireBreakpoint(error);
        return error;
    } catch (const std::length_error&) {
        const NativeError error{"adopt-breakpoint-stop-capacity", ERROR_ARITHMETIC_OVERFLOW};
        preserveEntryFailure(error);
        RetireBreakpoint(error);
        return error;
    }
}

NativeError NativeDebugOwner::Impl::PrepareBreakpointResume() {
    OwnerIntervalScope timing(ownerTiming_, NativeOwnerTimingStage::ResumePreparation);
    auto& bp = *breakpoint_;
    if (bp.request.selectedStack && !bp.retire) {
        if (selectedStackIncomplete_ || selectedStackLossPending_ || !selectedStackRecords_.empty())
            return {"selected-stack-original-record-archive-ack-required", ERROR_IO_PENDING};
        auto observation = *selectedStackRegistration_;
        if (const auto checked = VerifySelectedStack(observation, false); checked) {
            selectedStackFailedObservation_ = std::move(observation);
            RetireBreakpoint(checked);
        }
    }
    if (!bp.retire && latest_->hitEventSerial == eventSerial_ && latest_->stoppedBinding &&
        latest_->stoppedBinding->independentImageEntry) {
        if (stepSubmitting_) return {"independent-image-entry-user-step-not-supported", ERROR_NOT_SUPPORTED};
        if (latest_->independentSlotRestored) return {};
        const auto found = bp.imageEntries.find(latest_->stoppedBinding->requestId);
        if (found == bp.imageEntries.end()) return {"independent-image-entry-resume-slot-missing", ERROR_INVALID_STATE};
        auto& entry = found->second;
        if (const auto error = VerifyIndependentImageEntry(entry); error) return error;
        const auto slot = entry.slots.find(event_->dwThreadId);
        if (slot == entry.slots.end() || slot->second.creationTime != entry.binding.monitoredThreadCreation)
            return {"independent-image-entry-resume-thread-mismatch", ERROR_INVALID_HANDLE};
        NativeRegisterWriteDiagnostic diagnostic;
        const auto snapshot = [](const native_owner_detail::NativeDebugRegisterContext& value) {
            return NativeRegisterContextSnapshot{value.ip, value.flags, value.addresses, value.dr6, value.dr7, value.wow64};
        };
        const auto failure = [&](NativeError error) {
            error.registerWrite = diagnostic;
            return error;
        };
        native_owner_detail::NativeDebugRegisterContext context;
        if (const auto error = native_owner_detail::ReadNativeDebugRegisterContext(slot->second.thread.Get(),
            targetMachine_ == IMAGE_FILE_MACHINE_I386, context, &diagnostic.beforeRead); error) return failure(error);
        diagnostic.before = snapshot(context);
        if (context.ip != entry.binding.address || context.addresses[0] != entry.binding.address ||
            (context.dr7 & 0xf0003) != kDr0Local || (context.dr6 & 0xe00f) != 1)
            return failure({"independent-image-entry-resume-context-changed", ERROR_INVALID_DATA});
        const auto originalFlags = context.flags;
        context.flags |= kResumeFlag; context.dr6 &= ~std::uint64_t{1};
        if (const auto error = native_owner_detail::WriteNativeDebugRegisterContext(slot->second.thread.Get(), context, true,
            &diagnostic); error) return error;
        native_owner_detail::NativeDebugRegisterContext readback;
        if (const auto error = native_owner_detail::ReadNativeDebugRegisterContext(slot->second.thread.Get(), context.wow64,
            readback, &diagnostic.readbackRead); error) return failure(error);
        diagnostic.readback = snapshot(readback);
        // 只验证本端DR0、B0、RF及原用户TF；其它槽/DR7保留位和其它EFLAGS不是本端所有权。
        if (readback.ip != context.ip || readback.addresses[0] != context.addresses[0] ||
            (readback.dr7 & 0xf0003) != kDr0Local || (readback.dr6 & 1) ||
            !(readback.flags & kResumeFlag) || ((readback.flags ^ originalFlags) & 0x100))
            return failure({"independent-image-entry-resume-readback", ERROR_INVALID_DATA});
        return {};
    }
    if (!bp.retire && latest_->hit && latest_->hitEventSerial == eventSerial_ &&
        !latest_->hit->dataChange && !(latest_->imageWrite && latest_->imageWrite->completed) && mappings_) {
        const auto& hit = *latest_->hit; // 原命中代次不能被同一Held中的新目录或同址重新准入替代。
        const bool current = !latest_->hitMappingRevoked && hit.mappingGeneration && mappings_->Check(*mappingIdentity_, hit.mappingGeneration,
            hit.mappingRange).executionAuthorized && !mappingAdmissionClosed_ &&
            (bp.binding.retainedImageWriteWatch && hit.mappingGeneration == bp.binding.mappingGeneration ? !singleMappingRevoked_ :
                bp.executionPage ? bp.executionPage->HasMappingGeneration(hit.mappingRange, hit.mappingGeneration) :
                !singleMappingRevoked_);
        if (!current) return {"execution-hit-mapping-generation-retired", ERROR_INVALID_STATE};
    }
    if (!bp.retire && !stepSubmitting_ && bp.executionPage && !bp.pageAdvancing &&
        !step_.Running() && !step_.HasResources()) {
        // 先于线程覆盖回读：已有Held停点期间外部API重开X时，覆盖校验本身也会拒绝该保护。
        if (const auto error = EnsureExecutionPageArmed(); error) return error;
    }
    if (!bp.retire && !bp.binding.observationOnly) {
        std::vector<FrozenThread> current;
        const auto captureError = [&] {
            OwnerIntervalScope timing(ownerTiming_, NativeOwnerTimingStage::ThreadSnapshot);
            return CaptureThreads(bp.request.target.pid, latest_->processInstanceId, threadIds_, current,
                bp.automaticObservationOrigin || (bp.request.observationOnly && bp.request.imageWriteProcess), &ownerTiming_);
        }();
        if (const auto error = captureError; error)
            return error;
        if (const auto error = CoverBreakpointThreads(current); error) return error;
        // 这里只补实际武装与同伴暂停，不改写原停止组、origin、寄存器或采样身份。
        // 映像页会把当前binding转为scope-only线程登记，原request仍是观察入口；
        // 写停点只冻结已登记对象；这里独立取得完整原生快照，补齐尚未交付CREATE的对象。
        // 不以停止组HeldComplete替代当前进程完整发现及逐对象身份核验。
    }
    if ((bp.binding.executePointerExport || bp.binding.explicitPrivateAddress) && !bp.retire) {
        if (const auto error = VerifyBoundSite(); error) RetireBreakpoint(error);
    }
    if (bp.binding.pointerExportAddress && !bp.binding.executePointerExport && !bp.retire) {
        // 放行前再次核对固定区间；外部编辑不能把当前停止令牌转授到别的指针目标。
        std::array<std::uint8_t, 8> observed{};
        if (const auto error = ReadWatchedData(observed); error) return error;
    }
    if (bp.retire && stepSubmitting_) step_.MarkFailure({bp.retirement.stage, bp.retirement.code});
    if (!stepSubmitting_ || bp.retire) {
        if (const auto error = RestoreStep(); error) return error;
    }
    if (bp.retire) { return RestoreBreakpoint(); }
    const bool currentStop = latest_->hitEventSerial == eventSerial_;
    if (currentStop && latest_->debugThreadEntry && !stepSubmitting_) {
        if (!latest_->debugThreadEntryArchived) return {"debug-thread-create-archive-ack-required", ERROR_IO_PENDING};
        // CREATE不是取指异常；不得设置RF、TF或为它开放NX。后续真实取指单独触发原owner。
        return {};
    }
    if (currentStop && latest_->manualPause && !stepSubmitting_)
        return {}; // 仅当前主动INT3事件直接放行；历史手动暂停不影响后续真实DR0事件。
    if (currentStop && latest_->breakpointException && !stepSubmitting_)
        return {}; // 普通断点异常只按明确处置继续，不设置RF/TF、不重写RIP或开放NX。
    if (bp.executionPage) {
        if (const auto error = PreparePageResume(); error) return error;
        if (!bp.binding.retainedImageWriteWatch || bp.pageAdvancing ||
            (currentStop && (latest_->imageWrite || latest_->unobservedImageWrite))) return {};
        const auto selected = bp.slots.find(event_->dwThreadId);
        if (selected != bp.slots.end() && selected->second.scopeOnly) return {};
    }
    const auto slot = bp.slots.find(event_->dwThreadId);
    if (slot == bp.slots.end()) {
        // 初次附加集合不包含后续线程；撤槽后的继续资格来自本次原事件冻结的强身份。
        const auto member = std::find_if(latest_->frozenThreads.begin(), latest_->frozenThreads.end(), [&](const auto& frozen) {
            return currentStop && frozen.tid == event_->dwThreadId &&
                ThreadExcluded(frozen.tid, frozen.creationTime);
        });
        if (member != latest_->frozenThreads.end()) return {}; // DR0已实际归还；显式Continue只消费原事件，不补装或改他人DR。
        return {"missing-breakpoint-resume-thread", ERROR_INVALID_DATA};
    }
    const auto thread = slot->second.thread.Get();
    CONTEXT context{};
    context.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(thread, &context)) { return WinError("read-breakpoint-resume-context"); }
    const bool writing = bp.binding.writeWatchBytes != 0; // 写入停点在指令执行后交付，不重试前一条指令。
    const bool sourceWrite = currentStop && ((latest_->hit && latest_->hit->dataChange) ||
        (latest_->imageWrite && latest_->imageWrite->completed)); // 仅本事件的写后转换可免除入口重试，历史写入不授权。
    // Held内显式重绑只改变布防地址；原执行事件仍必须从其冻结命中地址恢复，不能要求RIP已跳到新入口。
    const auto stoppedAddress = currentStop && latest_->hit && !latest_->hit->dataChange
        ? latest_->hit->address : bp.binding.address;
    if ((!writing && !sourceWrite && !(currentStop && latest_->stepStop) && InstructionPointer(context) != stoppedAddress) || context.Dr0 != bp.binding.address ||
        (context.Dr7 & kDr0Control) != bp.debugControl) { return {"breakpoint-resume-context-changed", ERROR_INVALID_DATA}; }
    // 仅当前仍布防的同地址取指设置RF；旧入口恢复只清DR0原因，不跳过新绑定的下一次命中。
    const bool resumeExecution = !writing && !sourceWrite && InstructionPointer(context) == bp.binding.address;
    if (!resumeExecution && !(context.Dr6 & kDr0Local)) return {}; // 取消助手/普通step无本端DR0原因，不写上下文。
    const CONTEXT beforeResume = context; // 保存原owner实际读改写前现场，供同一Into分派认证自有RF/B0差额。
    if (resumeExecution) context.EFlags |= kResumeFlag;
    // 普通step/取消停止只清DR0原因；只有真实入口重试才写RF，避免触及无关控制现场。
    context.ContextFlags = resumeExecution ? CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS : CONTEXT_DEBUG_REGISTERS;
    context.Dr6 = static_cast<decltype(context.Dr6)>(context.Dr6 & ~kDr0Local);
    if (!SetThreadContext(thread, &context)) { return WinError("prepare-breakpoint-resume"); }
    // 写入仍只改原有责任字段；既有回读同时取得控制现场，供B0清除和RF差额使用真实返回值。
    context.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(thread, &context)) { return WinError("read-breakpoint-resume-preparation"); }
    if ((context.Dr6 & kDr0Local) != 0 || (resumeExecution && !(context.EFlags & kResumeFlag))) {
        return {"verify-breakpoint-resume-flags", ERROR_INVALID_DATA};
    }
    if (stepSubmitting_) {
        step_.RecordStackFactBreakpointResume(eventDiagnostic_.event, thread, beforeResume, context);
    }
    return {};
}

NativeError NativeDebugOwner::Impl::PreparePageResume() {
    auto& bp = *breakpoint_;
    if (stepSubmitting_) {
        if (bp.executionPage && bp.executionPage->WatchesImageWrites()) {
            if (!bp.pageAdvancing) return {}; // Step已在同一Held事件内确认写事务后再预备普通单步。
            const auto error = step_.ArmPageTrap(); // 页开启只服务当前已冻结的MOV写指令。
            return {error.stage, error.code};
        }
        if (!bp.pageAdvancing) {
            if (const auto error = EnsureExecutionPageArmed(); error) return error;
            return {}; // 用户从范围外步进，不临时开放任何关注页。
        }
        const auto error = step_.ArmPageTrap(); // Into复用原TF；Over/Out增加可独立归还的内部TF。
        return {error.stage, error.code};
    }
    // 正常私有页事件已在PrepareBreakpointResume统一确认；这里只处理执行窗口及原事件分派。
    if (latest_->continuation != DBG_CONTINUE) return {}; // 真正应用异常保持原分派，不添加内部TF。
    if (!step_.HasResources() && !bp.pageAdvancing) {
        if (const auto* reason = bp.executionPage->ContentExecutionBudgetReason())
            if (const auto error = EndImageContentExecution(reason); error) return error;
    }
    if (bp.binding.observationOnly && bp.executionPage->Ranges().empty() && !bp.executionPage->OwnsProtection()) return {};
    const auto entryThread = std::find_if(latest_->frozenThreads.begin(), latest_->frozenThreads.end(), [&](const auto& value) {
        return value.tid == event_->dwThreadId;
    });
    if (!bp.pageAdvancing && !step_.HasResources() && latest_->hitEventSerial == eventSerial_ &&
        entryThread != latest_->frozenThreads.end() && IsColdCreateEntry(*event_, entryThread->creationTime,
            reinterpret_cast<std::uint64_t>(event_->u.Exception.ExceptionRecord.ExceptionAddress))) {
        bool restored = false;
        const auto address = cold_->Boundary()->initialImageEntry;
        if (const auto error = bp.executionPage->ConsumeColdImageEntry(process_.Get(), address,
            bp.binding.executionRanges, restored)) return {"cold-entry-consume-protection", error};
        cold_->RecordInitialEntryConsumed(eventSerial_, restored);
        if (bp.binding.executionRanges.empty()) bp.binding.observationOnly = true;
        if (restored) return {}; // 原页已归还X，不再为一次性入口开TF/暂停同伴。
    }
    if (bp.executionPage->WatchesImageWrites()) {
        if ((!latest_->imageWrite || latest_->imageWrite->completed) && !latest_->unobservedImageWrite) return {};
        const auto& observed = bp.executionPage->WriteObservation();
        const auto sequence = latest_->unobservedImageWrite.value_or(latest_->imageWrite ? latest_->imageWrite->sequence : 0);
        if (!observed || observed->sequence != sequence)
            return {"image-write-resume-observation-changed", ERROR_INVALID_DATA};
    }
    const auto slot = bp.slots.find(event_->dwThreadId);
    if (slot == bp.slots.end()) return {"page-resume-thread-not-enrolled", ERROR_INVALID_DATA};
    const auto member = std::find_if(latest_->frozenThreads.begin(), latest_->frozenThreads.end(), [&](const auto& value) {
        return value.tid == event_->dwThreadId;
    });
    if (member == latest_->frozenThreads.end()) return {"page-resume-thread-not-frozen", ERROR_INVALID_DATA};
    bp.unobservedPageAdvance = latest_->unobservedImageWrite.has_value() || ThreadExcluded(member->tid, member->creationTime) ||
        (bp.request.monitoredTid && (member->tid != bp.request.monitoredTid ||
            member->creationTime != bp.request.monitoredThreadCreation));
    return PreparePageAdvance(member->tid, member->creationTime);
}

NativeError NativeDebugOwner::Impl::PreparePageAdvance(DWORD tid, std::uint64_t creation) {
    auto& bp = *breakpoint_;
    const auto slot = bp.slots.find(tid);
    if (!event_ || event_->dwProcessId != bp.request.target.pid || event_->dwThreadId != tid || slot == bp.slots.end())
        return {"page-advance-thread-not-in-event", ERROR_INVALID_HANDLE};
    // 安装/显式Continue已冻结完整成员；后续CREATE_THREAD在新线程执行前登记，EXIT_THREAD移除原槽。
    // 非入口NX逐指令复用该强对象目录，不为每条指令重做全系统Toolhelp快照。
    // 缺槽的自有NX仍由ReceivePageEvent原有补齐路径处理，不按裸TID重开或扩大观察范围。
    const auto thread = slot->second.thread.Get();
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetThreadTimes(thread, &created, &exited, &kernel, &user))
        return WinError("page-identify-advance-thread");
    if (GetProcessIdOfThread(thread) != bp.request.target.pid || GetThreadId(thread) != tid ||
        !creation || FileTime(created) != creation)
        return {"page-advance-thread-instance-changed", ERROR_INVALID_HANDLE};
    const auto key = std::pair<DWORD, std::uint64_t>{tid, creation};
    auto identity = threadIds_.find(key);
    if (identity == threadIds_.end()) {
        auto id = NewId(); // 新线程内部推进也保持稳定身份，不创建停止组或授予采样资格。
        if (id.empty()) return {"create-thread-id", ERROR_GEN_FAILURE};
        identity = threadIds_.emplace(key, std::move(id)).first;
    }
    if (const auto error = bp.executionPage->OpenInstruction(process_.Get(), slot->second.thread.Get(), bp.pageAdvancing))
        return {"page-open-before-advance", error};
    if (!bp.pageAdvancing) return {}; // 当前指令未触及登记页，不取得临时保护或TF责任。
    if (bp.executionPage->WatchesImageWrites() && !bp.executionPage->ContentExecutionAdvance())
        bp.advancingImageWrite = bp.executionPage->WriteObservation()->sequence;
    bp.pageAdvanceDeadline = GetTickCount64() + kPageAdvanceDeadlineMs;
    bp.pageTimeoutRequested = false;
    NativeStepRequest advance;
    advance.thread = {identity->second, latest_->processInstanceId};
    advance.tid = tid;
    advance.threadCreationTime = creation;
    std::vector<HANDLE> peers;
    // 同伴线程编号单独命名，避免遮蔽当前推进线程的函数参数；筛选与句柄保持原义。
    for (const auto& [peerTid, peer] : bp.slots) {
        if (peerTid != advance.tid && !InternalPageControlHelper(peer.thread.Get())) peers.push_back(peer.thread.Get());
    }
    const auto prepared = step_.PreparePageAdvance(process_.Get(), slot->second.thread.Get(), advance, peers, &*bp.executionPage);
    if (!prepared) { bp.internalPageAdvance = true; return {}; }
    // 尚持有原事件，失败先恢复NX再归还部分取得的TF/同伴责任；禁止直接Continue到NX。
    if (const auto error = bp.executionPage->SetExecutable(process_.Get(), false))
        return {"page-rearm-after-advance-rejection", error};
    bp.pageAdvancing = false;
    step_.MarkFailure(prepared);
    if (const auto error = RestoreStep(); error) return error;
    return {prepared.stage, prepared.code};
}

// 调用方先证明本端TF完成并关闭写窗口；取消命令不抹掉已执行的写指令事实。
NativeError NativeDebugOwner::Impl::CompleteImageWrite(const DEBUG_EVENT& event,
    std::optional<NativeImageWriteObservation>& completed) {
    auto& bp = *breakpoint_;
    if (!bp.advancingImageWrite) return {}; // 已被异常/取消中断的旧写前事实不能借后续TF补成写后。
    if (!bp.executionPage || !bp.executionPage->WatchesImageWrites() ||
        !bp.executionPage->WriteObservation() || bp.executionPage->WriteObservation()->completed ||
        bp.executionPage->WriteObservation()->sequence != *bp.advancingImageWrite)
        return {"image-page-result-transaction-changed", ERROR_INVALID_DATA};
    const auto writer = bp.slots.find(event.dwThreadId);
    if (writer == bp.slots.end()) return {"image-page-result-thread-missing", ERROR_INVALID_HANDLE};
    // 三个调用点分别已由原Runtime确认纯BS；字符串另核唯一Continue/首事件/完整原post。
    // 不用此处已经恢复的DR6或晚读RIP补造完成证明。
    const bool originalTfPost = event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && event.u.Exception.dwFirstChance &&
        event.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_SINGLE_STEP &&
        step_.Receipt().request.tid == event.dwThreadId;
    if (const auto error = bp.executionPage->CompleteWrite(process_.Get(), writer->second.thread.Get(), originalTfPost))
        return {"image-page-read-write-result", error};
    if (bp.request.imageWriteProcess) {
        if (const auto error = bp.executionPage->RetainCompletedCodeWrite(process_.Get(), eventSerial_))
            return {"image-page-arm-changed-content-execution", error};
    }
    if (!bp.unobservedPageAdvance) {
        completed = bp.executionPage->WriteObservation();
        if (completed) completed->protection = bp.executionPage->WriteProtectionObservation();
        if (completed && !RecordImageWriteContinuity(NativeImageWriteContinuityKind::WriteCompleted,
            "image-follow-subsequent-write-completed", 0, &*completed))
            return {"image-follow-write-record-lost", ERROR_NOT_ENOUGH_MEMORY};
    }
    bp.advancingImageWrite.reset();
    return {};
}

NativeError NativeDebugOwner::Impl::EndImageContentExecution(const char* reason, bool exited) {
    if (!breakpoint_ || !breakpoint_->executionPage || !breakpoint_->executionPage->ContentExecutionTracking()) return {};
    if (!event_ || !latest_ || (exited && (event_->dwDebugEventCode != EXIT_PROCESS_DEBUG_EVENT ||
            event_->dwProcessId != breakpoint_->request.target.pid)) ||
        (breakpoint_->pageAdvancing && !exited && !breakpoint_->executionPage->ContentExecutionRequiresCleanup()))
        return {"image-content-end-owner-busy", ERROR_BUSY};
    if (!imageExecutionEndReservation_.record) {
        imageExecutionEndReservation_ = exceptions_.PrepareImageExecutionEnd(owner_, latest_->processInstanceId,
            breakpoint_->request.target.processCreationTime, eventDiagnostic_);
        if (!imageExecutionEndReservation_.record) return {"image-content-end-record-reservation", ERROR_NOT_ENOUGH_MEMORY};
    }
    std::shared_ptr<const NativeImageExecutionEnd> end;
    if (const auto error = breakpoint_->executionPage->EndContentExecutionTracking(process_.Get(), reason,
        imageExecutionEndReservation_.record->key.event.serial, end, exited))
        return {"image-content-end-protection", error};
    if (!end || !exceptions_.PublishImageExecutionEnd(imageExecutionEndReservation_, end))
        return {"image-content-end-record-lost", ERROR_NOT_ENOUGH_MEMORY};
    breakpoint_->executionPage->AcknowledgeContentExecutionEnd(end);
    return {};
}

bool NativeDebugOwner::Impl::ReceivePageEvent(const DEBUG_EVENT& event) {
    auto& bp = *breakpoint_;
    if (!bp.executionPage) return false;
    auto& page = *bp.executionPage;
    const auto rip = event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT ?
        reinterpret_cast<std::uint64_t>(event.u.Exception.ExceptionRecord.ExceptionAddress) : 0;
    const bool restoredEntryFault = page.IsRestoredEntryFault(event, rip);
    if (!restoredEntryFault && !page.OwnsProtection() && !bp.pageAdvancing &&
        !step_.PageTrapOwned() && !bp.internalPageAdvance) return false;
    auto slot = bp.slots.find(event.dwThreadId); // 缺少CREATE_THREAD投影时，先补真实对象覆盖，再判定NX异常归属。
    CONTEXT context{};
    context.ContextFlags = CONTEXT_CONTROL;
    const bool executeAv = event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && event.u.Exception.dwFirstChance &&
        event.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        event.u.Exception.ExceptionRecord.NumberParameters >= 2 &&
        (event.u.Exception.ExceptionRecord.ExceptionInformation[0] == 8 || (page.WatchesImageWrites() &&
            event.u.Exception.ExceptionRecord.ExceptionInformation[0] == 1)) &&
        (page.Contains(event.u.Exception.ExceptionRecord.ExceptionInformation[1]) || restoredEntryFault);
    if (executeAv && slot == bp.slots.end() && bp.installed && !bp.retire)
    {
        std::vector<FrozenThread> current; // 当前原生异常仍持有，补齐同进程真实线程，不按裸TID伪造来源。
        if (const auto error = CaptureThreads(bp.request.target.pid, latest_->processInstanceId, threadIds_, current,
            bp.automaticObservationOrigin || (bp.request.observationOnly && bp.request.imageWriteProcess), &ownerTiming_); error)
        {
            RequireRecovery(error);
            return true;
        }
        if (const auto error = CoverBreakpointThreads(current); error)
        {
            RequireRecovery(error);
            return true;
        }
        slot = bp.slots.find(event.dwThreadId);
        if (slot == bp.slots.end())
        {
            RequireRecovery({"page-fault-thread-not-in-live-members", ERROR_INVALID_DATA});
            return true; // 未证明本端NX前不消费异常，也不把潜在自有NX交回目标导致崩溃。
        }
    }
    if (executeAv && slot != bp.slots.end()) {
        if (!GetThreadContext(slot->second.thread.Get(), &context)) {
            if (restoredEntryFault) return false; // 无保护债的历史页不能认领未核验的应用异常。
            RequireRecovery(WinError("page-read-fault-thread-context")); return true;
        }
        if (restoredEntryFault) {
            if (page.VerifyRestoredEntryFault(process_.Get(), event, InstructionPointer(context))) return false;
            if (step_.Running() && event.dwThreadId != step_.Receipt().request.tid) {
                if (const auto error = step_.HoldPageFaultPeer(event, slot->second.thread.Get()); error) {
                    RequireRecovery({error.stage, error.code}); return true;
                }
            }
            // 只消费原恢复页排队的NX；不修改TF、不产生执行完成或再次撤X。
            bp.cleanupDisposition = DBG_CONTINUE;
            if (ApplyContinue(DBG_CONTINUE)) bp.cleanupDisposition.reset();
            return true;
        }
        if (page.IsExecuteFault(event, InstructionPointer(context))) {
            std::optional<NativePageMappingFailure> pageFailure;
            if (const auto error = VerifyExecutionPages(&pageFailure)) {
                RequireRecovery({"page-verify-execute-fault", error}, std::move(pageFailure)); return true;
            }
            if (!page.IsExecuteFault(event, InstructionPointer(context))) return false; // 原取指页本身已消失时保留应用AV分派。
            bp.cleanupDisposition = DBG_CONTINUE; // 已证明本端NX事件，失败也保留原事件/清退分派。
            if (bp.retire) { FinishBreakpointEvent(DBG_CONTINUE); return true; }
            if (const auto error = page.VerifyFaultSpan(process_.Get(), event, InstructionPointer(context))) {
                RequireRecovery({"page-execute-fault-instruction-unconfirmed", error}); return true;
            }
            FILETIME created{}, exited{}, kernel{}, user{};
            if (!GetThreadTimes(slot->second.thread.Get(), &created, &exited, &kernel, &user)) {
                RequireRecovery(WinError("page-identify-fault-thread")); return true;
            }
            const auto creation = FileTime(created);
            const auto instructionPointer = InstructionPointer(context);
            if (bp.awaitingLoaderBreak && IsColdCreateEntry(event, creation, instructionPointer)) {
                // 到达原CREATE所核验的PE入口证明初始loader阶段已结束，即使附加助手断点仍待处理。
                // 两份句柄都必须是原CREATE主线程；此后不再把其任意断点归成loader完成。
                if (!bp.initialLoaderThread || GetThreadId(bp.initialLoaderThread.Get()) != event.dwThreadId ||
                    GetProcessIdOfThread(bp.initialLoaderThread.Get()) != event.dwProcessId ||
                    !CompareObjectHandles(bp.initialLoaderThread.Get(), slot->second.thread.Get())) {
                    RequireRecovery({"cold-entry-loader-thread-object-mismatch", ERROR_INVALID_HANDLE}); return true;
                }
                bp.awaitingLoaderBreak = false;
                bp.initialLoaderThread.Reset();
            }
            const bool observed = !ThreadExcluded(event.dwThreadId, creation) && (!bp.request.monitoredTid ||
                (event.dwThreadId == bp.request.monitoredTid && creation == bp.request.monitoredThreadCreation)) &&
                (page.WatchesImageWrites() || NativeExecutionAddressInBinding(bp.binding, instructionPointer, event.dwThreadId, creation));
            // 原Pause或已接受Hook站点的安装/撤权仍等精确助手INT3；此时非入口NX也须沿
            // 原内部单指令事务推进，否则会把助手之前的普通取指误留为用户step停点。
            // descriptor只证明同owner已有待完成控制请求，不证明当前NX是TF或Hook执行。
            const bool observationImageInterrupt = bp.automaticObservationOrigin &&
                ((bp.observationImageSite && bp.observationImagePageBinding &&
                    bp.observationImageSite->requestId == bp.observationImagePageBinding->requestId) ||
                    std::any_of(bp.observationImageEntries.begin(), bp.observationImageEntries.end(), [](const auto& original) {
                        return !original.second.retired && !original.second.binding.address && !original.second.binding.win32Error;
                    }));
            const bool advanceForInterrupt = !page.WatchesImageWrites() && bp.interruptRequested &&
                (armedPauseHistory_.Pending() || observationImageInterrupt);
            if ((page.WatchesImageWrites() || !observed) && step_.Running() &&
                event.dwThreadId != step_.Receipt().request.tid && !step_.CancellationRequested() &&
                ((!bp.interruptRequested && !armedPauseHistory_.Pending()) ||
                    (bp.internalPageAdvance && advanceForInterrupt))) {
                // 同伴的自有NX/撤W异常可能已在开窗前排队。保留同一强对象的一次暂停债，
                // 只消费此AV，不替换原write_或伪造完成。原writer的TF先关页再归还暂停增量；
                // 同伴恢复后重新触发真实写前/取指异常。字符串事务若因此失去首事件证明仍拒完成。
                // 已核验系统助手也可能在初始化中真正触及该页；此处不能按身份跳过暂停再Continue到NX。
                if (const auto error = step_.HoldPageFaultPeer(event, slot->second.thread.Get()); error) {
                    RequireRecovery({error.stage, error.code}); return true;
                }
                if (ApplyContinue(DBG_CONTINUE)) bp.cleanupDisposition.reset();
                return true;
            }
            if (page.WatchesImageWrites() && event.u.Exception.ExceptionRecord.ExceptionInformation[0] == 8) {
                // Mixed page ownership: an execute AV never enters CaptureWriteFault.
                // The actual instruction runs through the original TF/peer transaction;
                // only a later verified completion can publish content execution.
                if (step_.Running()) {
                    (void)step_.Observe(event, false, false, page.ContentExecutionTracking());
                    if (const auto error = RestoreStep(); error) { RequireRecovery(error); return true; }
                    if (step_.Receipt().state == NativeStepState::RecoveryRequired) {
                        RequireRecovery({step_.Receipt().stage, step_.Receipt().win32Error}); return true;
                    }
                }
                if (const auto* reason = page.ContentExecutionBudgetReason()) {
                    if (const auto error = EndImageContentExecution(reason); error) { RequireRecovery(error); return true; }
                }
                if (!page.ContentExecutionTracking()) {
                    // Verified queued NX after ending optional observation. Actual
                    // page protection is now remove-W only; no new TF is needed.
                    if (ApplyContinue(DBG_CONTINUE)) bp.cleanupDisposition.reset();
                    return true;
                }
                if (const auto error = page.CaptureContentExecutionFault(process_.Get(), slot->second.thread.Get(), event, eventSerial_)) {
                    RequireRecovery({"image-page-capture-content-execution", error}); return true;
                }
                bp.internalPageAdvance = false;
                bp.unobservedPageAdvance = !observed;
                if (const auto error = PreparePageAdvance(event.dwThreadId, creation); error) { RequireRecovery(error); return true; }
                if (!bp.pageAdvancing) { RequireRecovery({"image-page-content-fetch-window-missing", ERROR_INVALID_DATA}); return true; }
                if (ApplyContinue(DBG_CONTINUE)) bp.cleanupDisposition.reset();
                return true;
            }
            if (!observed && !step_.Running() && !step_.HasResources() &&
                ((!bp.interruptRequested && !armedPauseHistory_.Pending()) || advanceForInterrupt)) {
                // 原页保护也会拦截未选择线程。仅推进它的这一条指令，不把共享保护命中冒充选定线程证据。
                if (page.WatchesImageWrites()) {
                    if (const auto error = EndImageContentExecution("execution-to-write"); error) { RequireRecovery(error); return true; }
                    if (const auto error = page.CaptureWriteFault(process_.Get(), slot->second.thread.Get(), event, eventSerial_)) {
                        RequireRecovery({"image-page-capture-unobserved-write", error}); return true;
                    }
                }
                bp.unobservedPageAdvance = true;
                if (const auto error = PreparePageAdvance(event.dwThreadId, creation); error) { RequireRecovery(error); return true; }
                if (!bp.pageAdvancing) { RequireRecovery({"page-unobserved-window-missing", ERROR_INVALID_DATA}); return true; }
                if (ApplyContinue(DBG_CONTINUE)) bp.cleanupDisposition.reset();
                return true;
            }
            if (page.WatchesImageWrites()) {
                // 写AV属于写前事件，任何解码失败仍作为真实停点保留；不伪造执行证据。
                // 若用户步进被写异常打断，先恢复原TF/peer责任，再建立新的写前停点。
                const bool interrupted = step_.Running();
                if (interrupted) {
                    const bool contentToWrite = page.ContentExecutionAdvance();
                    if (contentToWrite) {
                        if (const auto error = page.DeferContentExecutionToWrite(process_.Get(), slot->second.thread.Get(), event)) {
                            RequireRecovery({"image-page-content-to-write", error}); return true;
                        }
                    }
                    (void)step_.Observe(event, false, false, page.ContentExecutionTracking());
                    if (contentToWrite && bp.pageAdvancing) {
                        if (const auto error = page.SetExecutable(process_.Get(), false)) {
                            RequireRecovery({"image-content-to-write-rearm", error}); return true;
                        }
                        bp.pageAdvancing = false;
                    }
                    if (contentToWrite) {
                        if (const auto error = EndImageContentExecution("execution-to-write"); error) { RequireRecovery(error); return true; }
                    }
                    if (const auto error = RestoreStep(false, contentToWrite); error) { RequireRecovery(error); return true; }
                    if (step_.Receipt().state == NativeStepState::RecoveryRequired) {
                        RequireRecovery({step_.Receipt().stage, step_.Receipt().win32Error}); return true;
                    }
                }
                bp.internalPageAdvance = false;
                bp.unobservedPageAdvance = !observed;
                // 写前事实冻结前结束仍待观察的NX，不只处理正在推进的执行指令。
                // 否则Held期间预算到期会在Continue中把2改成32，而写凭据仍要求重设为2。
                // 原写事务从撤W保护开始；完成后由RetainCompletedCodeWrite重新设防剩余来源。
                if (const auto error = EndImageContentExecution("execution-to-write"); error) { RequireRecovery(error); return true; }
                if (const auto error = page.CaptureWriteFault(process_.Get(), slot->second.thread.Get(), event, eventSerial_)) {
                    RequireRecovery({"image-page-capture-write-fault", error}); return true;
                }
                // 范围外线程仍可打断在途步进，但该事件只作为Interrupted停点保留。
                // 用私有sequence接续实际写窗口，不把范围外写前/写后投影到采样证据。
                auto write = observed ? page.WriteObservation() : std::optional<NativeImageWriteObservation>{};
                if (write) write->protection = page.WriteProtectionObservation(); // 在原写前事件冻结，不在历史读取时晚查。
                if (write && !RecordImageWriteContinuity(NativeImageWriteContinuityKind::WriteBefore,
                    "image-follow-subsequent-write-before", 0, &*write)) {
                    RequireRecovery({"image-follow-write-before-record-lost", ERROR_NOT_ENOUGH_MEMORY}); return true;
                }
                if (const auto error = AdoptBreakpointHit({}, !observed, DBG_CONTINUE, InstructionPointer(context), false,
                    std::move(write)); error) {
                    RequireRecovery(error); return true;
                }
                if (!observed) latest_->unobservedImageWrite = page.WriteObservation()->sequence;
                if (interrupted) {
                    // 与私有执行页竞争命中共用原step回执：停止归属必须指向这次真实写前事件。
                    // 保留Interrupted/Cancelled，不用新页停点伪造原指令或目的地已完成。
                    step_.BindStop(latest_->groupId, {owner_.backendInstanceId, eventSerial_});
                    SaveStepReceipt();
                }
                bp.cleanupDisposition.reset();
                return true;
            }
            if (step_.Running() && !bp.internalPageAdvance && !bp.pageAdvancing &&
                step_.Receipt().request.tid == event.dwThreadId && !step_.CancellationRequested() &&
                !bp.interruptRequested && !armedPauseHistory_.Pending()) {
                // 用户Over/Out跨页返回时继续同一step；不在每个NX重新创建用户命令或账本。
                if (const auto error = page.OpenInstruction(process_.Get(), slot->second.thread.Get(), bp.pageAdvancing)) {
                    RequireRecovery({"page-open-during-user-step", error}); return true;
                }
                if (!bp.pageAdvancing) { RequireRecovery({"page-step-fetch-window-missing", ERROR_INVALID_DATA}); return true; }
                bp.pageAdvanceDeadline = GetTickCount64() + kPageAdvanceDeadlineMs;
                bp.pageTimeoutRequested = false;
                if (const auto error = step_.ArmPageTrap(); error) { RequireRecovery({error.stage, error.code}); return true; }
                if (ApplyContinue(DBG_CONTINUE)) bp.cleanupDisposition.reset();
                return true;
            }
            const bool resumeInternal = bp.internalPageAdvance && !step_.CancellationRequested() &&
                ((!bp.interruptRequested && !armedPauseHistory_.Pending()) || advanceForInterrupt);
            const bool interrupted = step_.Running();
            if (interrupted) {
                if (bp.pageAdvancing) {
                    if (const auto error = page.SetExecutable(process_.Get(), false)) {
                        RequireRecovery({"page-rearm-before-competing-fetch", error}); return true;
                    }
                    bp.pageAdvancing = false;
                }
                (void)step_.Observe(event, false, false, page.ContentExecutionTracking());
                if (const auto error = RestoreStep(); error) { RequireRecovery(error); return true; }
                if (step_.Receipt().state == NativeStepState::RecoveryRequired) {
                    RequireRecovery({step_.Receipt().stage, step_.Receipt().win32Error}); return true;
                }
            }
            bp.internalPageAdvance = false;
            bp.unobservedPageAdvance = !observed;
            if (!observed && resumeInternal) {
                // 原内部TF尚未完成就遇到已证明的自有NX取指（含所选线程跨页）。
                // 旧窗口/TF/同伴账已恢复；沿当前同一事件和真实线程重新开放一条指令，
                // 不把内部推进伪装成应用异常、执行入口或等待用户处理的step停点。
                if (const auto error = PreparePageAdvance(event.dwThreadId, creation); error) {
                    RequireRecovery(error); return true;
                }
                if (!bp.pageAdvancing) { RequireRecovery({"page-internal-fetch-window-missing", ERROR_INVALID_DATA}); return true; }
                if (ApplyContinue(DBG_CONTINUE)) bp.cleanupDisposition.reset();
                return true;
            }
            // 真正中断用户step或清退的范围外取指仍保留当前事件，不能发布为执行入口命中。
            // Pending Pause/同owner Hook控制的内部推进已在前面处理，不用无当前step的停止组替代原票据。
            if (const auto error = AdoptBreakpointHit({}, !observed, DBG_CONTINUE, InstructionPointer(context)); error) {
                RequireRecovery(error); return true;
            }
            if (interrupted) { step_.BindStop(latest_->groupId, {owner_.backendInstanceId, eventSerial_}); SaveStepReceipt(); }
            bp.cleanupDisposition.reset();
            return true;
        }
    }
    const bool processExit = event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT;
    const bool selectedExit = event.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT && event.dwThreadId == step_.Receipt().request.tid;
    if (!bp.pageAdvancing && !step_.PageTrapOwned() && !bp.internalPageAdvance && !processExit) return false;
    if (event.dwDebugEventCode != EXCEPTION_DEBUG_EVENT && !processExit && !selectedExit) return false;
    if (!processExit && bp.pageAdvancing) {
        const auto error = bp.retire && !page.ContentExecutionTracking() ? page.Restore(process_.Get()) :
            page.SetExecutable(process_.Get(), false);
        if (error) { RequireRecovery({"page-rearm-after-advance", error}); return true; }
        bp.pageAdvancing = false; // 必须先关NX，之后才允许Restore释放同伴。
    }
    if (step_.PageTrapOwned()) {
        bool onlyAdvance = false;
        if (const auto error = step_.FinishPageTrap(event, onlyAdvance); error) {
            if (onlyAdvance) bp.cleanupDisposition = DBG_CONTINUE;
            RequireRecovery({error.stage, error.code}); return true;
        }
        if (onlyAdvance) {
            bp.cleanupDisposition = DBG_CONTINUE; // 清掉BS后仍保留本端异常的分派责任。
            if (bp.retire) { FinishBreakpointEvent(DBG_CONTINUE); return true; }
            std::optional<NativeImageWriteObservation> completedWrite;
            if (const auto error = CompleteImageWrite(event, completedWrite); error) { RequireRecovery(error); return true; }
            if (step_.CancellationRequested()) {
                // BS先于取消助手到达：BS已被独立证明属于本端，保持Cancelled而非伪造DR1完成。
                (void)step_.Observe(event, true, false, page.ContentExecutionTracking());
                if (const auto error = RestoreStep(); error) { RequireRecovery(error); return true; }
                if (step_.Receipt().state == NativeStepState::RecoveryRequired) {
                    RequireRecovery({step_.Receipt().stage, step_.Receipt().win32Error}); return true;
                }
                if (const auto error = AdoptBreakpointHit({}, true, DBG_CONTINUE, {}, false, completedWrite); error) { RequireRecovery(error); return true; }
                step_.BindStop(latest_->groupId, {owner_.backendInstanceId, eventSerial_});
                SaveStepReceipt();
                bp.cleanupDisposition.reset();
                return true;
            }
            if (ApplyContinue(DBG_CONTINUE)) bp.cleanupDisposition.reset(); // 用户DR1仍运行，内部BS不构造完成证据。
            return true;
        }
    }
    if (!bp.internalPageAdvance) return false; // 原用户Into/Over/Out按现有Observe完成回执。
    const bool cancellationBreak = bp.interruptRequested && IsRequestedInterrupt(event);
    const bool stopped = step_.Observe(event, cancellationBreak, bool(bp.binding.retainedImageWriteWatch),
        page.ContentExecutionTracking());
    if (!stopped) return false;
    bp.cleanupDisposition = step_.Disposition();
    std::optional<NativeImageWriteObservation> completedWrite;
    std::shared_ptr<const NativeImageContentExecution> completedContent;
    if (!processExit && !selectedExit && step_.EventKind() == NativeStepEventKind::StepCompleted) {
        // Observe可能因同时收到取消请求返回Cancelled；TF证明的写后事实仍须在本事件内冻结。
        if (const auto error = CompleteImageWrite(event, completedWrite); error) { RequireRecovery(error); return true; }
        if (page.ContentExecutionAdvance()) {
            const auto executing = bp.slots.find(event.dwThreadId);
            if (executing == bp.slots.end()) { RequireRecovery({"image-content-completed-thread-missing", ERROR_INVALID_HANDLE}); return true; }
            if (const auto error = page.CompleteContentExecution(process_.Get(), executing->second.thread.Get(), eventSerial_, completedContent)) {
                RequireRecovery({"image-content-completed-readback", error}); return true;
            }
            if (bp.unobservedPageAdvance || step_.Receipt().state != NativeStepState::Completed) completedContent.reset();
        }
    }
    if (!processExit && !bp.retire) if (const auto* reason = page.ContentExecutionBudgetReason()) {
        if (const auto error = EndImageContentExecution(reason); error) { RequireRecovery(error); return true; }
    }
    if (const auto error = RestoreStep(processExit); error) { RequireRecovery(error); return true; }
    if (step_.Receipt().state == NativeStepState::RecoveryRequired) {
        RequireRecovery({step_.Receipt().stage, step_.Receipt().win32Error}); return true;
    }
    bp.internalPageAdvance = false;
    bp.unobservedPageAdvance = false;
    if (processExit || selectedExit) { bp.cleanupDisposition.reset(); return false; }
    if (bp.binding.retainedImageWriteWatch && step_.EventKind() == NativeStepEventKind::CompetingBreakpoint) {
        verifiedReasons_ = step_.ObservedDr6() & kDr6Reasons;
        bp.cleanupDisposition.reset(); return false;
    }
    if (bp.retire) {
        if (cancellationBreak) { bp.interruptRequested = false; bp.interruptTid = 0; bp.interruptThread.Reset(); }
        FinishBreakpointEvent(step_.Disposition()); return true;
    }
    if (step_.EventKind() == NativeStepEventKind::StepCompleted) {
        if (bp.observationImageRetiring) {
            if (const auto error = RestoreObservationImageSite(); error) { RequireRecovery(error); return true; }
        } else if (bp.observationImagePageBinding || !bp.observationImageEntries.empty()) {
            // 使用已归档的原LOAD/文件身份，在本端TF真实交付、页及寄存器恢复后安装。
            // 不重采模块列表，也不借后来同址LOAD替换来源。
            (void)InstallObservationImagePage();
        }
        if (completedWrite || completedContent) {
            // 完成后保留真实新停止组，先让三端归档/显示写后字节，再由用户继续。
            if (const auto error = AdoptBreakpointHit({}, true, DBG_CONTINUE, {}, false, completedWrite); error) { RequireRecovery(error); return true; }
            latest_->imageContentExecution = std::move(completedContent);
            step_.BindStop(latest_->groupId, {owner_.backendInstanceId, eventSerial_});
            if (latest_->imageContentExecution)
                latest_->contentExecutionAdvance = NativePageAdvanceState{step_.Receipt(), step_.ObservedDr6(),
                    step_.Disposition(), step_.ObservedFlags(), step_.ObservedDr7()};
            SaveStepReceipt();
            bp.cleanupDisposition.reset();
            return true;
        }
        if (step_.Receipt().state == NativeStepState::Completed) {
            if (ApplyContinue(DBG_CONTINUE)) bp.cleanupDisposition.reset();
            return true;
        }
    }
    // 取消助手是原请求的真实INT3暂停，不是被步进线程的指令完成或应用异常。
    // 冻结停止组前保留助手强句柄；真正的应用异常仍保留原分派。
    if (const auto error = AdoptBreakpointHit({}, true, step_.Disposition(), {}, cancellationBreak); error) { RequireRecovery(error); return true; }
    if (cancellationBreak) { bp.interruptRequested = false; bp.interruptTid = 0; bp.interruptThread.Reset(); }
    step_.BindStop(latest_->groupId, {owner_.backendInstanceId, eventSerial_});
    SaveStepReceipt(); // 页推进取消与普通step共用新停点票据，不能遗留已释放的旧停止组身份。
    bp.cleanupDisposition.reset();
    return true;
}

void NativeDebugOwner::Impl::RetireBreakpoint(NativeError reason) {
    RetireSelectedStack(reason); // 在原事件处冻结；后续条件Continue/Close不会删除原证据。
    if (breakpoint_ && !breakpoint_->retire)
        (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::Retiring,
            reason.stage ? reason.stage : "image-follow-retiring", reason.code);
    InvalidateStackInstructionFacts(NativeStackGap::IntervalBroken, true);
    auto& bp = *breakpoint_;
    if (reason.debugConflict && !bp.binding.debugConflict) bp.binding.debugConflict = reason.debugConflict;
    bp.binding.waitingForModule = false; // 用户关闭、模块卸载或失败后不再接纳后续装载。
    if (!bp.retire || (!bp.retirement && reason)) { bp.retirement = reason; }
    bp.retire = true;
    if (bp.binding.state == NativeBreakpointState::RecoveryRequired) { return; }
    bp.binding.state = NativeBreakpointState::Retiring;
    bp.binding.stage = bp.retirement.stage;
    bp.binding.win32Error = bp.retirement.code;
}

void NativeDebugOwner::Impl::RequireRecovery(NativeError error, std::optional<NativePageMappingFailure> pageMapping) {
    if (!latest_ || latest_->status != NativeControlStatus::RecoveryRequired || latest_->outcome.code != error.code ||
        std::string_view(latest_->outcome.stage ? latest_->outcome.stage : "") != (error.stage ? error.stage : "")) snapshotDirty_ = true;
    if (breakpoint_ && breakpoint_->request.selectedStack && !selectedStackRetired_) {
        RetireSelectedStack(error);
        breakpoint_->retire = true; breakpoint_->retirement = error;
    }
    (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::RecoveryRequired,
        error.stage ? error.stage : "image-follow-recovery-required", error.code ? error.code : ERROR_INVALID_STATE);
    if (breakpoint_ && breakpoint_->executionPage) breakpoint_->executionPage->InvalidateWriteWindow();
    InvalidateStackInstructionFacts(NativeStackGap::Interrupted, true);
    armedPauseHistory_.Complete(NativeArmedPauseState::RecoveryRequired, error.stage, error.code, {},
        event_ ? std::optional(NativeEventKey{owner_.backendInstanceId, eventSerial_}) : std::nullopt);
    if (!latest_->firstRecoveryFailure) {
        NativeRecoveryFailure failure{error.stage, error.code, owner_, std::nullopt, std::nullopt, {}, std::nullopt};
        failure.registerWrite = error.registerWrite;
        if (event_) {
            failure.pendingEvent = NativeEventKey{owner_.backendInstanceId, eventSerial_};
            if (const auto responsibility = ledger_.UnresolvedNativeResponsibility();
                responsibility && responsibility->event == *failure.pendingEvent) {
                failure.releaseRequestId = responsibility->lastRequestId;
            }
        }
        if (pageMapping && pageMapping->verificationError == error.code) {
            pageMapping->event = failure.pendingEvent;
            failure.pageMapping = std::move(pageMapping); // 只认原失败调用冻结值，不在Snapshot/Close后补查。
        }
        if (breakpoint_ && !breakpoint_->initialAttachComplete && !breakpoint_->initialAttach.events.empty()) {
            auto& bp = *breakpoint_;
            auto& trace = bp.initialAttach;
            trace.processVerified = bp.processVerified;
            trace.awaitingAttachBreak = bp.awaitingAttachBreak;
            trace.awaitingLoaderBreak = bp.awaitingLoaderBreak;
            trace.interruptRequested = bp.interruptRequested;
            trace.installed = bp.installed;
            trace.systemBreakAddress = bp.systemBreak.address;
            trace.systemBreakThreadAddress = bp.systemBreakThread.address;
            trace.interruptTid = bp.interruptTid;
            trace.loaderTid = bp.initialLoaderThread ? GetThreadId(bp.initialLoaderThread.Get()) : 0;
            trace.failureObservedQpc = ReadQpc();
            if (latest_->timing.qpcFrequency) trace.qpcFrequency = latest_->timing.qpcFrequency;
            failure.attach = std::make_shared<const NativeAttachDiagnostic>(std::move(trace));
        }
        latest_->firstRecoveryFailure = std::move(failure);
    }
    if (breakpoint_) {
        auto& binding = breakpoint_->binding;
        if (error.debugConflict && !binding.debugConflict) binding.debugConflict = error.debugConflict;
        binding.state = NativeBreakpointState::RecoveryRequired;
        binding.stage = error.stage;
        binding.win32Error = error.code;
    }
    latest_->status = NativeControlStatus::RecoveryRequired;
    latest_->outcome = error;
}

void NativeDebugOwner::Impl::FinishBreakpointEvent(DWORD disposition) {
    auto& bp = *breakpoint_;
    if (const auto error = deferred_.ReleaseAll(); error) { RequireRecovery(error); return; }
    bp.cleanupDisposition = disposition;
    if (bp.internalPageAdvance && step_.Running()) {
        bool raised = false;
        if (const auto error = step_.RaisedPageTrap(*event_, raised); error) { RequireRecovery({error.stage, error.code}); return; }
        if (raised) {
            // 只继续当前非所选事件；原arm/纯BS已在同次冻结现场核实，保持真实TF/DR租约，
            // 下一原#DB沿ReceivePageEvent恢复后再detach。没有新pending状态或新等待预算。
            const bool interrupt = IsRequestedInterrupt(*event_);
            if (ApplyContinue(disposition)) {
                bp.cleanupDisposition.reset();
                if (interrupt) { bp.interruptRequested = false; bp.interruptTid = 0; bp.interruptThread.Reset(); }
            }
            return;
        }
    }
    if (bp.retire && step_.Running()) {
        step_.MarkFailure({bp.retirement.stage, bp.retirement.code ? bp.retirement.code : ERROR_CANCELLED});
        SaveStepReceipt();
    }
    if (const auto error = RestoreStep(); error) {
        RequireRecovery(error);
        // Resume真实返回0的冲突已保首错，但当次已不存在本端增量。全部实际债已归还时
        // 继续恢复其余站点并消费原事件；不能让历史异常永久伪装成当前资源。
        if (step_.HasResources() || bp.pageAdvancing ||
            (bp.executionPage && bp.executionPage->ContentExecutionTracking())) return;
    }
    if (const auto error = RestoreBreakpoint(); error) {
        // 另一强线程的原纯B0已经在途时，当前原事件必须先沿自己的ACK/Continue链释放，
        // 下一真实#DB才能交付。只保留同次证明的槽责任，绝不把覆盖事件当作该B0消费。
        if (error.code != ERROR_IO_PENDING || std::string_view(error.stage) != "image-breakpoint-debug-event-in-flight" ||
            !OnlyInFlightImageRestoration()) { RequireRecovery(error); return; }
    }
    if (cold_ && cold_->HasObligations()) {
        if (const auto error = VerifyColdBoundary(); error) { RequireRecovery(error); return; }
        cold_->CancelPending(ERROR_OPERATION_ABORTED);
        const auto& token = *cold_->Boundary();
        const auto cleaned = cold_->CompleteCleanup(token, ERROR_SUCCESS);
        if (!cleaned) { RequireRecovery({cleaned.stage, cleaned.win32Error}); return; }
        const auto release = cold_->BeginCleanupRelease(token);
        if (!release) { RequireRecovery({release.stage, release.win32Error}); return; }
        if (ContinueColdBoundary()) Detach(); // 仍须沿原清退路径排空附加助手，不抹掉其责任。
        return;
    }
    if (!ApplyContinue(disposition)) { return; }
    bp.cleanupDisposition.reset();
    Detach();
}

bool NativeDebugOwner::Impl::ShouldHoldBreakpointException() const {
    if (!breakpoint_ || !event_ || !exceptionThread_) return false;
    const auto& bp = *breakpoint_;
    return bp.request.holdBreakpointExceptions && !bp.request.monitoredTid && !bp.request.selectedStack &&
        !closing_ && !bp.retire && bp.processVerified && bp.installed &&
        !bp.awaitingAttachBreak && !bp.awaitingLoaderBreak &&
        event_->dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
        event_->u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT &&
        event_->dwProcessId == bp.request.target.pid && eventDiagnostic_.exceptionThreadCreationTime &&
        !bp.helperThreads.Contains(exceptionThread_.Get()) &&
        !ThreadExcluded(event_->dwThreadId, *eventDiagnostic_.exceptionThreadCreationTime);
}

void NativeDebugOwner::Impl::ReceiveBreakpoint(const DEBUG_EVENT& event) {
    auto& bp = *breakpoint_;
    if ((closing_ || bp.retire) && deferred_.Replayed(eventDiagnostic_.event)) {
        // 原系统重投递且完整强身份/异常字段吻合；结束分析才恢复保护并消费，不产生业务授权。
        FinishBreakpointEvent(DBG_CONTINUE);
        return;
    }
    // DebugActiveProcess也会报告已存在的线程。前一owner的系统助手可能尚未退出，
    // 地址相同不能把它的退出记成这次附加/中断失败；零地址也不提供系统助手身份。
    const bool newInterruptThread = event.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT &&
        (bp.awaitingAttachBreak || bp.interruptRequested) && bp.systemBreakThread.address &&
        (reinterpret_cast<std::uintptr_t>(event.u.CreateThread.lpStartAddress) == bp.systemBreakThread.address ||
            (bp.wow64SystemBreakThread.address &&
                reinterpret_cast<std::uintptr_t>(event.u.CreateThread.lpStartAddress) == bp.wow64SystemBreakThread.address)) &&
        std::none_of(bp.interruptBaseline.begin(), bp.interruptBaseline.end(), [&](const auto& thread) {
            return thread.member.tid == event.dwThreadId &&
                CompareObjectHandles(thread.handle.Get(), event.u.CreateThread.hThread);
        });
    if (newInterruptThread) {
        // 先固定系统助手身份，再进入页/步进与通用线程覆盖；助手不取得用户DR0或追踪资格。
        // 保留原interruptThread供真实INT3和主动暂停origin核验，消费它不撤销helperThreads中的身份。
        if (const auto error = native_owner_detail::CaptureNativeInterruptThread(bp.interruptThread, event); error) {
            bp.retryEventContext = true;
            RequireRecovery(error); return;
        }
        if (const auto error = bp.helperThreads.Remember(event.dwThreadId, bp.interruptThread.Get()); error) {
            bp.retryEventContext = true;
            RequireRecovery(error); return;
        }
        if (bp.internalPageAdvance && step_.Running() && InternalPageControlHelper(bp.interruptThread.Get())) {
            // 枚举覆盖可能早于本CREATE把助手当普通peer暂停。现在原请求已核验其强对象，
            // 只归还该对象本端一次暂停；TF/保护和其它同伴债仍归原内部窗口。
            if (const auto error = step_.ReleasePageInterruptPeer(bp.interruptThread.Get()); error) {
                bp.retryEventContext = true;
                RequireRecovery({error.stage, error.code}); return;
            }
        }
        bp.interruptTid = event.dwThreadId;
        if (!bp.initialAttach.events.empty() && bp.initialAttach.events.back().serial == eventSerial_)
            bp.initialAttach.events.back().interruptHelperSelected = true;
        bp.retryEventContext = false;
    }
    // 页保护回关和叠加TF恢复均可能先于Observe；先保存异常原值，统一用于归属和诊断。
    if (const auto error = step_.CaptureEventContext(event); error) {
        RequireRecovery({error.stage, error.code});
        return;
    }
    if (event.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT && (step_.Running() || step_.HasResources())) {
        const auto exiting = bp.slots.find(event.dwThreadId); // 槽位尚未移除，保留原线程对象供退出责任逐项核验。
        const auto eventThread = exiting == bp.slots.end() ? nullptr : exiting->second.thread.Get();
        if (const auto error = step_.RetireExitedThread(event, eventThread); error) {
            RequireRecovery({error.stage, error.code}); return;
        }
    }
    if (ReceiveIndependentImageEntry(event)) return;
    verifiedReasons_ = 0;
    const bool independentControlBoundary = std::any_of(bp.observationImageEntries.begin(), bp.observationImageEntries.end(), [&](const auto& original) {
        return !original.second.retired && !original.second.binding.address && !original.second.binding.win32Error &&
            ((event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && !bp.imageIdentity.MatchFile(
                reinterpret_cast<std::uintptr_t>(event.u.LoadDll.lpBaseOfDll), original.second.fileIdentity)) ||
                (IsRequestedInterrupt(event) && !armedPauseHistory_.Pending()));
    });
    if ((independentControlBoundary || (bp.observationImagePageBinding &&
        (bp.observationImageRetiring || (!bp.observationImagePageBinding->address && !bp.observationImagePageBinding->win32Error)) &&
        ((event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT &&
            !bp.imageIdentity.MatchFile(reinterpret_cast<std::uintptr_t>(event.u.LoadDll.lpBaseOfDll), bp.observationImagePageFileIdentity)) ||
            (IsRequestedInterrupt(event) && !armedPauseHistory_.Pending())))) &&
        (step_.Running() || step_.HasResources() || bp.pageAdvancing)) {
        if (!bp.internalPageAdvance) {
            if (bp.observationImagePageBinding) {
                bp.observationImagePageBinding->state = NativeBreakpointState::Rejected;
                bp.observationImagePageBinding->win32Error = ERROR_BUSY;
                bp.observationImagePageBinding->stage = "observation-image-user-step-conflict";
            }
            for (auto& [id, original] : bp.observationImageEntries) { (void)id;
                if (!original.retired && !original.binding.address && !original.binding.win32Error) {
                    original.binding.state = NativeBreakpointState::Rejected; original.binding.win32Error = ERROR_BUSY;
                    original.binding.stage = "observation-image-user-step-conflict";
                }
            }
        } else if (event.dwDebugEventCode != LOAD_DLL_DEBUG_EVENT) {
            bool raised = false;
            if (const auto error = step_.RaisedPageTrap(event, raised); error) { RequireRecovery({error.stage, error.code}); return; }
            if (raised) {
                // 管理助手抢先交付，所选线程的原纯BS已产生。先消费精确助手事件，保留原arm，
                // 不能清掉DR6后把其尚未交付的#DB变成普通应用异常。
                if (ApplyContinue(DBG_CONTINUE)) {
                    bp.cleanupDisposition.reset(); bp.interruptRequested = false; bp.interruptTid = 0; bp.interruptThread.Reset();
                }
                return;
            }
            if (const auto error = step_.InterruptForObservationImage(event); error) { RequireRecovery({error.stage, error.code}); return; }
            if (const auto error = RestoreStep(); error) { RequireRecovery(error); return; }
            SaveStepReceipt(); bp.internalPageAdvance = false; bp.unobservedPageAdvance = false;
        }
    }
    // LOAD_DLL本身不结束内部单指令窗口；当前LOAD先沿原日志消费，TF/DR和同伴债仍在原arm。
    // 目标站点由实际BS完成后的同一原事件安装，不能为了安装而提前丢弃可能在途的#DB。
    if (ReceivePageEvent(event)) return;
    bool stepStopped = bp.binding.retainedImageWriteWatch && verifiedReasons_ &&
        step_.EventKind() == NativeStepEventKind::CompetingBreakpoint;
    if (step_.Running()) {
        if (event.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT && !newInterruptThread) {
            if (const auto error = step_.EnrollCreated(event); error) {
                if (bp.request.retainDebugThreadEntries && !bp.request.monitoredTid && bp.debugRelationship &&
                    !bp.awaitingAttachBreak && !bp.awaitingLoaderBreak) debugThreadEntryIncomplete_ = true;
                step_.MarkFailure(error);
                bp.cleanupDisposition = DBG_CONTINUE;
                RequireRecovery({error.stage, error.code});
                return; // leave the creation event pending; new thread has not run
            }
        }
        const bool cancelBreak = bp.interruptRequested && IsRequestedInterrupt(event);
        stepStopped = step_.Observe(event, cancelBreak, !bp.executionPage || bool(bp.binding.retainedImageWriteWatch),
            bp.executionPage && bp.executionPage->ContentExecutionTracking());
        if (stepStopped) {
            verifiedReasons_ = step_.ObservedDr6() & kDr6Reasons;
            bp.cleanupDisposition = step_.Disposition();
            std::optional<NativeImageWriteObservation> completedWrite;
            if (step_.EventKind() == NativeStepEventKind::StepCompleted) {
                if (const auto error = CompleteImageWrite(event, completedWrite); error) { RequireRecovery(error); return; }
            }
            if (const auto error = RestoreStep(event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT); error) {
                RequireRecovery(error);
                return;
            }
            if (step_.HasResources() || step_.Receipt().state == NativeStepState::RecoveryRequired) {
                RequireRecovery({step_.Receipt().stage, step_.Receipt().win32Error ?
                    step_.Receipt().win32Error : ERROR_INVALID_STATE});
                return; // 事件保持待处理，退出线程不能让仍存在的peer暂停债被静默带走。
            }
            SaveStepReceipt();
            if (event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                // Keep competing application exceptions dispatchable. Only our
                // verified TF/DR1 event or the exact requested break is consumed.
                DWORD disposition = step_.Disposition();
                const auto slot = bp.slots.find(event.dwThreadId);
                CONTEXT context{};
                context.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
                bool ownDr0 = false;
                if ((!bp.executionPage || bp.binding.retainedImageWriteWatch) && slot != bp.slots.end() && !slot->second.scopeOnly &&
                    GetThreadContext(slot->second.thread.Get(), &context)) {
                    // The step runtime read the debug status register before it
                    // restored the selected thread. A later read can no longer
                    // prove that this event was the user's own DR0 hit.
                    const auto reasons = step_.ObservedDr6() & kDr6Reasons;
                    ownDr0 = event.u.Exception.dwFirstChance &&
                        event.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_SINGLE_STEP &&
                        context.Dr0 == bp.binding.address && (context.Dr7 & kDr0Control) == bp.debugControl &&
                        (reasons & kDr0Local) && !(reasons & ~static_cast<DWORD64>(kDr0Local));
                }
                if ((!bp.executionPage || bp.binding.retainedImageWriteWatch) && !ownDr0 && step_.EventKind() == NativeStepEventKind::CompetingBreakpoint) {
                    // The user's own DR0 breakpoint fired before the step
                    // destination. That hit stays a breakpoint hit.
                    ownDr0 = true;
                }
                if (!ownDr0) {
                    const bool exceptionHeld = disposition == DBG_EXCEPTION_NOT_HANDLED && ShouldHoldBreakpointException();
                    if (const auto error = AdoptBreakpointHit(std::nullopt, !exceptionHeld, disposition, {}, cancelBreak,
                        completedWrite, {}, exceptionHeld); error) {
                        if (bp.retire) {
                            if (cancelBreak) { bp.interruptRequested = false; bp.interruptTid = 0; bp.interruptThread.Reset(); }
                            FinishBreakpointEvent(disposition); return;
                        }
                        RequireRecovery(error);
                        return;
                    }
                    // 助手不占用户DR槽；只有按原强线程身份冻结为可继续的暂停后才结清请求。
                    if (cancelBreak) { bp.interruptRequested = false; bp.interruptTid = 0; bp.interruptThread.Reset(); }
                    step_.BindStop(latest_->groupId, {owner_.backendInstanceId, eventSerial_});
                    SaveStepReceipt();
                    bp.cleanupDisposition.reset();
                    if (closing_ || bp.retire) (void)Close();
                    return;
                }
                // A user DR0 breakpoint wins over step completion; let the
                // existing path retain its hit/data-change semantics below.
            }
            bp.cleanupDisposition.reset();
        }
    }
    if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
        ContinueExitEvent(event.u.ExitProcess.dwExitCode);
        return;
    }
    if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT &&
        bp.processVerified && (!bp.systemBreak.address ||
            (targetMachine_ == IMAGE_FILE_MACHINE_I386 && !bp.wow64SystemBreak.address)) && !bp.retire && !closing_)
    {
        // 初始挂起及创建早期附加时loader表可能尚不可读；两者均从原加载文件核对系统ntdll。
        // 仅解析已核对文件的事件基址，不轮询模块表，也不借用宿主导出地址。
        wchar_t systemDirectory[MAX_PATH]{}; // 本机AMD64系统目录，与准入架构一致。
        const auto directoryLength = GetSystemDirectoryW(systemDirectory, MAX_PATH); // 有效目录字符数。
        wchar_t loadedPath[MAX_PATH + 4]{}; // 原加载文件的规范DOS路径，包含扩展路径前缀。
        const auto loadedLength = event.u.LoadDll.hFile ? GetFinalPathNameByHandleW(event.u.LoadDll.hFile,
            loadedPath, static_cast<DWORD>(std::size(loadedPath)), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) : 0;
        if (directoryLength && directoryLength < MAX_PATH && loadedLength && loadedLength < std::size(loadedPath))
        {
            const auto expectedPath = L"\\\\?\\" + std::wstring(systemDirectory, directoryLength) + L"\\ntdll.dll"; // 精确系统路径。
            const bool nativeLoad = CompareStringOrdinal(loadedPath, static_cast<int>(loadedLength), expectedPath.c_str(),
                static_cast<int>(expectedPath.size()), TRUE) == CSTR_EQUAL; // 原生及WOW64系统映像分别识别。
            bool wow64Load = false; // 未匹配真实加载文件时不扩大为任意ntdll同名模块。
            if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
            {
                wchar_t wow64Directory[MAX_PATH]{}; // 系统提供的实际32位系统目录。
                const auto wow64Length = GetSystemWow64DirectoryW(wow64Directory, MAX_PATH);
                if (wow64Length && wow64Length < MAX_PATH)
                {
                    const auto wow64Path = L"\\\\?\\" + std::wstring(wow64Directory, wow64Length) + L"\\ntdll.dll";
                    wow64Load = CompareStringOrdinal(loadedPath, static_cast<int>(loadedLength), wow64Path.c_str(),
                        static_cast<int>(wow64Path.size()), TRUE) == CSTR_EQUAL;
                }
            }
            if (nativeLoad || wow64Load)
            {
                if (const auto error = ResolveBreakpointImages(nativeLoad ?
                    reinterpret_cast<std::uintptr_t>(event.u.LoadDll.lpBaseOfDll) : 0); error && error.code != ERROR_PARTIAL_COPY)
                {
                    RetireBreakpoint(error);
                }
            }
        }
    }
    if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && bp.processVerified && !bp.awaitingAttachBreak &&
        bp.binding.waitingForModule && !bp.retire && !closing_)
    {
        // loader表在本事件内可能尚未发布。只接受冻结路径的同一文件对象，直接解析原事件基址。
        // 不同文件的加载不触发安装；缺hFile不能提供文件身份，继续等可核对的事件。
        const auto file = event.u.LoadDll.hFile;
        if (file && file != INVALID_HANDLE_VALUE)
        {
            BY_HANDLE_FILE_INFORMATION identity{};
            if (!GetFileInformationByHandle(file, &identity))
            {
                RetireBreakpoint(WinError("identify-loaded-module-file"));
            }
            else if (bp.waitingModuleFile && identity.dwVolumeSerialNumber == bp.waitingModuleIdentity.dwVolumeSerialNumber &&
                identity.nFileIndexHigh == bp.waitingModuleIdentity.nFileIndexHigh &&
                identity.nFileIndexLow == bp.waitingModuleIdentity.nFileIndexLow)
            {
                const auto base = reinterpret_cast<std::uintptr_t>(event.u.LoadDll.lpBaseOfDll);
                if (!base) RetireBreakpoint({"loaded-module-base-missing", ERROR_INVALID_ADDRESS});
                else if (const auto error = InstallBreakpoint(base); error) RetireBreakpoint(error);
            }
        }
    }
    if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && (bp.observationImagePageBinding || !bp.observationImageEntries.empty()) && !bp.retire && !closing_)
        (void)InstallObservationImagePage(reinterpret_cast<std::uintptr_t>(event.u.LoadDll.lpBaseOfDll));
    if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
        if (cold_ && !bp.retire && !closing_) {
            bp.cleanupDisposition = DBG_CONTINUE; // 保留准备失败时原CREATE也有明确Close处置。
            NativeError error;
            try { error = RetainColdCreate(event); }
            catch (const std::bad_alloc&) { error = {"cold-execution-retain-allocation-failed", ERROR_NOT_ENOUGH_MEMORY}; }
            catch (const std::length_error&) { error = {"cold-execution-retain-capacity-exhausted", ERROR_ARITHMETIC_OVERFLOW}; }
            if (error) {
                cold_->BoundaryUnavailable(error.code); // 已保留时不会撤销原事件责任。
                RequireRecovery(error);
                return;
            }
            if (const auto install = ApplyColdRequests(); install) RequireRecovery(install);
            return; // 不构造Held，不调用普通Continue，不等Ready或下一个事件。
        }
        if (!CompareObjectHandles(process_.Get(), event.u.CreateProcessInfo.hProcess)) {
            RetireBreakpoint({"event-process-object-mismatch", ERROR_INVALID_DATA});
        } else if (const auto error = CheckProcessIdentity(event.u.CreateProcessInfo.hProcess, bp.request.target); error) {
            RetireBreakpoint(error);
        } else if (const auto failure = bp.request.initialThreadId ? NativeError{} : ResolveBreakpointImages();
            failure && failure.code != ERROR_PARTIAL_COPY) {
            RetireBreakpoint(failure);
        } else {
            // 模块快照在loader初始化前可返回299；保留附加等待，后续精确ntdll加载事件再解析。
            // 此时不报告Armed，也不将未知INT3当系统断点；其它解析错误仍按原清退路径返回。
            bp.processVerified = true;
            if (failure.code == ERROR_PARTIAL_COPY && bp.request.observationOnly && !bp.retire && !closing_)
            {
                // 观察创建早期进程时，系统附加助手可无INT3正常退出；保留原主线程等待loader断点。
                // 原事件给出线程对象，不能以随后同号线程替换，也不借此授权业务线程。
                const auto initialThread = event.u.CreateProcessInfo.hThread;
                HANDLE retainedThread = nullptr; // 仅持有主线程查询身份，所有权归现有loader句柄账。
                if (!initialThread || GetThreadId(initialThread) != event.dwThreadId ||
                    GetProcessIdOfThread(initialThread) != bp.request.target.pid)
                    RetireBreakpoint({"observation-loader-thread-mismatch", ERROR_INVALID_DATA});
                else if (!DuplicateHandle(GetCurrentProcess(), initialThread, GetCurrentProcess(), &retainedThread,
                    0, FALSE, DUPLICATE_SAME_ACCESS))
                    RetireBreakpoint(WinError("retain-observation-loader-thread"));
                else
                {
                    bp.initialLoaderThread.Reset(retainedThread);
                    bp.awaitingLoaderBreak = true;
                }
            }
            if (bp.request.initialThreadId && !bp.retire && !closing_)
            {
                // 原始线程仍有创建者持有的一次挂起。事件线程对象必须匹配，武装失败保留原恢复账。
                const auto initialThread = event.u.CreateProcessInfo.hThread; // OS交付的原始线程对象，仅在事件内借用。
                if (event.dwThreadId != bp.request.initialThreadId || !initialThread ||
                    GetThreadId(initialThread) != bp.request.initialThreadId ||
                    GetProcessIdOfThread(initialThread) != bp.request.target.pid)
                {
                    RetireBreakpoint({"image-launch-initial-thread-mismatch", ERROR_INVALID_DATA});
                }
                else
                {
                    HANDLE loaderThread = nullptr;
                    if (!DuplicateHandle(GetCurrentProcess(), initialThread, GetCurrentProcess(), &loaderThread,
                        0, FALSE, DUPLICATE_SAME_ACCESS)) {
                        RetireBreakpoint(WinError("retain-image-loader-thread"));
                    } else {
                        bp.initialLoaderThread.Reset(loaderThread);
                        bp.awaitingLoaderBreak = true;
                        if (const auto installationError = InstallBreakpoint(
                            reinterpret_cast<std::uintptr_t>(event.u.CreateProcessInfo.lpBaseOfImage)); installationError)
                            RetireBreakpoint(installationError);
                    }
                }
                // 仍保留awaitingAttachBreak用于识别并吞掉随后OS附加助手的系统断点。
                // 当前事件继续后真实Armed可被创建者回读；主线程初始挂起由创建者单独归还。
            }
        }
        if (!bp.processVerified) { bp.awaitingAttachBreak = false; }
    }
    if (event.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT && bp.processVerified) {
        if (bp.request.retainDebugThreadEntries && !bp.request.monitoredTid && !bp.retire && !closing_ &&
            bp.installed && !bp.awaitingAttachBreak && !bp.awaitingLoaderBreak && !bp.debugRelationship && !newInterruptThread)
            debugThreadEntryIncomplete_ = true; // 前缀结束却缺精确成功回执时不认证出生边界，也不静默报告完整来源。
        if (bp.request.retainDebugThreadEntries && !bp.request.monitoredTid && !bp.retire && !closing_ && !latest_->firstRecoveryFailure &&
            bp.installed && bp.debugRelationship && !bp.awaitingAttachBreak && !bp.awaitingLoaderBreak && !newInterruptThread) {
            bp.cleanupDisposition = DBG_CONTINUE; // CREATE的失败清退也能沿原Close消费，不遗失未建组的原停点。
            const auto thread = event.u.CreateThread.hThread; // OS拥有原句柄，本事件消费前不关闭。
            FILETIME created{}, exited{}, kernel{}, user{};
            if (!thread || GetThreadId(thread) != event.dwThreadId ||
                GetProcessIdOfThread(thread) != bp.request.target.pid ||
                !GetThreadTimes(thread, &created, &exited, &kernel, &user) ||
                FileTime(created) < bp.request.target.processCreationTime || !FileTime(created)) {
                debugThreadEntryIncomplete_ = true;
                RequireRecovery({"debug-thread-create-strong-object-unavailable", ERROR_INVALID_DATA}); return;
            }
            // 显式排除继续有效；调试助手仅由原强对象目录排除，不按地址猜来源。
            if (!ThreadExcluded(event.dwThreadId, FileTime(created))) {
                // 同一创建事件可能打断原TF窗口；恢复其所有页/同伴责任，不声明原指令完成。
                const bool interrupted = step_.Running() || step_.HasResources() || bp.pageAdvancing;
                if (interrupted) {
                    InvalidateStackInstructionFacts(NativeStackGap::IntervalBroken, true);
                    if (const auto error = step_.InterruptForThreadCreate(event); error) {
                        debugThreadEntryIncomplete_ = true;
                        RequireRecovery({error.stage, error.code}); return;
                    }
                }
                if (const auto error = RestoreStep(); error) { debugThreadEntryIncomplete_ = true; RequireRecovery(error); return; }
                if (interrupted) SaveStepReceipt(); // 原失败回执，不产生TF完成或写后字节。
                bp.internalPageAdvance = false;
                bp.unobservedPageAdvance = false;
                bp.pageTimeoutRequested = false;
                if (bp.pageAdvancing || step_.HasResources()) {
                    debugThreadEntryIncomplete_ = true;
                    RequireRecovery({"debug-thread-create-step-recovery-pending", ERROR_INVALID_STATE}); return;
                }
                try {
                const auto key = std::pair<DWORD, std::uint64_t>{event.dwThreadId, FileTime(created)};
                auto identity = threadIds_.find(key);
                if (identity == threadIds_.end()) identity = threadIds_.emplace(key, NewId()).first;
                NativeDebugThreadEntry source{{owner_.backendInstanceId, eventSerial_},
                    {{identity->second, firstBound_->processInstanceId}, event.dwThreadId, FileTime(created)},
                    reinterpret_cast<std::uintptr_t>(event.u.CreateThread.lpStartAddress), bp.debugRelationship};
                if (const auto error = AdoptBreakpointHit({}, false, DBG_CONTINUE, {}, false, {}, source); error) {
                    debugThreadEntryIncomplete_ = true;
                    RequireRecovery(error); return;
                }
                } catch (const std::bad_alloc&) {
                    debugThreadEntryIncomplete_ = true;
                    RequireRecovery({"debug-thread-create-source-allocation", ERROR_NOT_ENOUGH_MEMORY}); return;
                }
                if (interrupted) {
                    step_.BindStop(latest_->groupId, {owner_.backendInstanceId, eventSerial_});
                    SaveStepReceipt(); // Cancelled只说明原意图被抢占，CREATE没有指令完成资格。
                }
                bp.cleanupDisposition.reset(); // 已建组以后归档失败仍由原ledger/Close消费，不走未建组清退支路。
                return; // 原ledger保持CREATE；只有归档回读ACK后才能消费，不走底部自动Continue。
            }
        }
        if (!bp.retire && (bp.binding.address || (bp.request.imageWriteProcess && bp.installed))) {
            if (const auto error = EnrollThread(event.dwThreadId, event.u.CreateThread.hThread); error) { RetireBreakpoint(error); }
        }
    } else if (event.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT) {
        (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::ThreadExited, "image-follow-original-thread-exited");
        for (auto it = bp.imageEntries.begin(); it != bp.imageEntries.end();) {
            if (it->second.binding.monitoredTid != event.dwThreadId) { ++it; continue; }
            const auto slot = it->second.slots.find(event.dwThreadId);
            const auto exited = slot == it->second.slots.end() ? WAIT_OBJECT_0 : WaitForSingleObject(slot->second.thread.Get(), 0);
            if (exited == WAIT_TIMEOUT) { ++it; continue; } // 同号的新强对象不能借旧EXIT_THREAD结清。
            if (exited != WAIT_OBJECT_0) { RequireRecovery(WinError("independent-image-entry-exit-object-query")); return; }
            const auto id = it->first; ++it;
            if (const auto error = RestoreIndependentImageEntries(id); error) { RequireRecovery(error); return; }
        }
        bp.helperThreads.Retire(event.dwThreadId); // 只在原调试退出事件解除该强实例的覆盖排除。
        bp.agentLoaderThreads.Retire(event.dwThreadId);
        if (bp.observationImagePageBinding && bp.observationImagePageBinding->monitoredTid == event.dwThreadId) {
            const auto selected = bp.slots.find(event.dwThreadId);
            FILETIME created{}, exited{}, kernel{}, user{};
            if (selected != bp.slots.end() && GetThreadTimes(selected->second.thread.Get(), &created, &exited, &kernel, &user) &&
                FileTime(created) == bp.observationImagePageBinding->monitoredThreadCreation) {
                bp.observationImagePageBinding->monitoredThreadExited = true; bp.observationImageRetiring = true;
                if (const auto error = RestoreObservationImageSite(); error) {
                    if (error.code != ERROR_IO_PENDING) RequireRecovery(error);
                }
            }
        }
        if (bp.request.monitoredTid == event.dwThreadId)
        {
            bp.binding.monitoredThreadExited = true; // 仅原调试事件终结线程范围，不转移给下一同号线程。
            if (bp.observationImageSite) {
                bp.slots.erase(event.dwThreadId); // 原真实EXIT结清该线程的槽位，不能向已退出对象写回上下文。
                bp.binding.enrolledThreads = bp.slots.size();
                if (const auto error = RestoreObservationImageSite(); error) { RequireRecovery(error); return; }
            } else RetireBreakpoint({"selected-thread-exited", ERROR_SUCCESS});
        }
        RecordSelectedExitedThread(event.dwThreadId, "debug-exit-thread-event");
        bp.slots.erase(event.dwThreadId);
        bp.binding.enrolledThreads = bp.slots.size();
        if (bp.interruptTid == event.dwThreadId) {
            const bool observationHelperCompleted = bp.awaitingAttachBreak && !bp.interruptRequested &&
                bp.request.observationOnly && bp.processVerified && ((!bp.retire && !closing_) || cold_.has_value()) &&
                event.u.ExitThread.dwExitCode == ERROR_SUCCESS &&
                ((bp.awaitingLoaderBreak && bp.initialLoaderThread) || bp.installed);
            if (observationHelperCompleted)
            {
                // 原观察附加助手的EXIT_THREAD结清附加责任，后续NX模式不能抹掉这份助手身份。
                // 未识别异常仍交还应用；本回执只确认精确系统助手完成，不授予任何业务线程范围。
                FILETIME created{}, exited{}, kernel{}, user{};
                if (!bp.interruptThread || GetThreadId(bp.interruptThread.Get()) != event.dwThreadId ||
                    GetProcessIdOfThread(bp.interruptThread.Get()) != bp.request.target.pid ||
                    !GetThreadTimes(bp.interruptThread.Get(), &created, &exited, &kernel, &user) || !FileTime(created)) {
                    bp.cleanupDisposition = DBG_CONTINUE;
                    RequireRecovery({"observation-helper-exit-identity-unavailable", ERROR_INVALID_DATA}); return;
                }
                const auto completionError = (bp.retire || closing_) ? NativeError{} :
                    bp.binding.observationOnly ? InstallBreakpoint() : VerifyBoundSite();
                if (const auto error = completionError; error) {
                    bp.cleanupDisposition = DBG_CONTINUE;
                    RequireRecovery(error); return;
                }
                if (const auto error = PrepareDebugRelationshipBoundary(event, bp.interruptThread.Get(),
                    NativeDebugRelationshipCompletion::HelperExit); error) {
                    bp.cleanupDisposition = DBG_CONTINUE;
                    RequireRecovery(error); return;
                }
                bp.observationAttachPending = NativeObservationAttachReceipt{
                    {owner_.backendInstanceId, eventSerial_}, event.dwThreadId, FileTime(created),
                    event.u.ExitThread.dwExitCode, DBG_CONTINUE};
                bp.awaitingAttachBreak = false;
                bp.awaitingLoaderBreak = false;
                bp.initialLoaderThread.Reset(); // 观察附加完成后不再认领主线程后来调用的系统断点。
                bp.interruptBaseline.clear();
            }
            if (bp.awaitingAttachBreak && !bp.interruptRequested && bp.request.initialThreadId &&
                bp.request.createdProcessHandle && bp.processVerified && bp.installed && !bp.retire &&
                event.u.ExitThread.dwExitCode == ERROR_SUCCESS) {
                // 自建挂起映像已在CREATE_PROCESS事件核验并武装入口。初始化尚未完成时，
                // 系统附加助手可正常退出而不发INT3；它不是DebugBreakProcess主动暂停的完成证据。
                // 此路径只结清附加等待，真实入口仍必须由原主线程的DR0命中提供。
                if (const auto error = PrepareDebugRelationshipBoundary(event, bp.interruptThread.Get(),
                    NativeDebugRelationshipCompletion::HelperExit); error) {
                    bp.cleanupDisposition = DBG_CONTINUE;
                    RequireRecovery(error); return;
                }
                bp.awaitingAttachBreak = false;
                bp.interruptBaseline.clear();
            }
            bp.interruptTid = 0; bp.interruptThread.Reset();
            if (std::exchange(bp.interruptRequested, false) || bp.awaitingAttachBreak) {
                bp.awaitingAttachBreak = false;
                bp.cleanupDisposition = DBG_CONTINUE; // 精确助手已退出，无后续中断可等；保留真实退出事件清退。
                RequireRecovery({"requested-interrupt-thread-exited-before-break", ERROR_PROCESS_ABORTED}); return;
            }
        }
    } else if (event.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT && bp.binding.address &&
        !bp.request.imageWriteProcess &&
        !(bp.executionPage && bp.automaticObservationOrigin) &&
        reinterpret_cast<std::uintptr_t>(event.u.UnloadDll.lpBaseOfDll) == bp.binding.moduleBase) {
        if (bp.observationImageSite) {
            if (const auto error = RestoreObservationImageSite(); error) { RequireRecovery(error); return; }
        } else RetireBreakpoint({"breakpoint-module-unloaded", ERROR_SUCCESS});
    }

    if (event.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT) {
        for (auto it = bp.imageEntries.begin(); it != bp.imageEntries.end();) {
            if (it->second.binding.moduleBase != reinterpret_cast<std::uintptr_t>(event.u.UnloadDll.lpBaseOfDll)) { ++it; continue; }
            const auto id = it->first; ++it;
            if (const auto error = RestoreIndependentImageEntries(id); error) { RequireRecovery(error); return; }
        }
    }
    if (event.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT && bp.observationImagePageBinding &&
        bp.observationImagePageBinding->moduleBase == reinterpret_cast<std::uintptr_t>(event.u.UnloadDll.lpBaseOfDll)) {
        bp.observationImageRetiring = true;
        if (const auto error = RestoreObservationImageSite(); error) {
            if (error.code != ERROR_IO_PENDING) { RequireRecovery(error); return; }
        }
    }
    if (event.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT && bp.automaticObservationOrigin && bp.executionPage &&
        !step_.Running() && !step_.HasResources() && !bp.pageAdvancing)
        { (void)bp.executionPage->RetireReleasedPages(process_.Get(), bp.binding.executionRanges); (void)SyncMappingRanges(); }
    DWORD disposition = event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE;
    if (event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && event.u.Exception.dwFirstChance) {
        const auto& exception = event.u.Exception.ExceptionRecord;
        const auto address = reinterpret_cast<std::uintptr_t>(exception.ExceptionAddress);
        if (exception.ExceptionCode == EXCEPTION_BREAKPOINT && bp.initialEntryPatched &&
            address == bp.binding.address && event.dwThreadId == bp.request.initialThreadId &&
            bp.request.createdProcessHandle && bp.initialLoaderThread &&
            GetThreadId(bp.initialLoaderThread.Get()) == event.dwThreadId) {
            // 仅认领自有原主线程的精确一次性INT3；先还原字节与RIP，再冻结原停止账。
            bp.initialEntryRewindPending = true; // 上下文写失败时，原清退入口仍会重试归还RIP。
            bp.cleanupDisposition = DBG_CONTINUE;
            if (const auto error = RestoreInitialEntry(); error) {
                RequireRecovery(error); return;
            }
            if (bp.retire || closing_) { FinishBreakpointEvent(DBG_CONTINUE); return; }
            // 初始INT3是本次唯一入口设防；字节/RIP已恢复后才交给普通严格DR准入。
            if (const auto error = ActivateInitialEntryThreads(); error) {
                bp.cleanupDisposition = DBG_CONTINUE;
                RequireRecovery(error); return;
            }
            bp.awaitingLoaderBreak = false;
            if (const auto error = AdoptBreakpointHit(); error) {
                bp.cleanupDisposition = DBG_CONTINUE;
                RequireRecovery(error); return;
            }
            bp.initialLoaderThread.Reset();
            bp.cleanupDisposition.reset();
            return;
        }
        const bool loaderThreadMatches = bp.request.createdProcessHandle
            ? bp.request.initialThreadId == event.dwThreadId
            : bp.request.observationOnly && bp.initialLoaderThread &&
                GetThreadId(bp.initialLoaderThread.Get()) == event.dwThreadId;
        const bool loaderBreak = bp.awaitingLoaderBreak && bp.systemBreak.address && loaderThreadMatches &&
            (native_owner_detail::IsNativeRequestedInterrupt(process_.Get(), bp.initialLoaderThread.Get(),
                event, bp.systemBreak.address) ||
            (bp.wow64SystemBreak.address && native_owner_detail::IsNativeRequestedInterrupt(process_.Get(),
                bp.initialLoaderThread.Get(), event, bp.wow64SystemBreak.address, true)));
        if (loaderBreak) {
            // loader完成不是用户暂停或清退中断；这些请求仍等待自己的精确助手事件。
            disposition = DBG_CONTINUE;
            if (bp.request.observationOnly && !bp.retire && !closing_)
            {
                // 原主线程的精确系统INT3是观察附加的真实停止边界，助手退出本身不提供执行证据。
                const auto error = bp.binding.observationOnly ? InstallBreakpoint() : VerifyBoundSite();
                if (error) RetireBreakpoint(error);
                if (!bp.interruptTid && !bp.interruptRequested && !bp.retire)
                {
                    // boundaryError：建立调试关系停止边界的错误；外层 error 是断点安装/核对结果。
                    if (const auto boundaryError = PrepareDebugRelationshipBoundary(event, bp.initialLoaderThread.Get(),
                        NativeDebugRelationshipCompletion::LoaderBreakpoint); boundaryError) {
                        bp.cleanupDisposition = DBG_CONTINUE;
                        RequireRecovery(boundaryError); return;
                    }
                    bp.awaitingAttachBreak = false;
                    bp.interruptBaseline.clear();
                }
            }
            if (!bp.retire && !closing_ && bp.installed && !bp.binding.observationOnly && !bp.executionPage &&
                !bp.initialEntryBootstrap) {
                // CREATE_PROCESS时已武装不保证loader恢复启动上下文后仍有效。
                // 在原主线程的精确系统INT3内交接同一DR0，失败仍由本owner恢复原槽位。
                const auto error = native_owner_detail::RearmNativeInitialThread(bp.slots,
                    bp.request.target.pid, event.dwThreadId, bp.initialLoaderThread.Get(),
                    bp.binding.address, bp.debugControl);
                if (error) RetireBreakpoint(error);
            }
            bp.awaitingLoaderBreak = false;
            if (!bp.initialEntryPatched) bp.initialLoaderThread.Reset();
        } else if (IsRequestedInterrupt(event)) {
            disposition = DBG_CONTINUE;
            const bool manualPause = armedPauseHistory_.Pending();
            if (bp.awaitingAttachBreak) {
                if (const auto error = PrepareDebugRelationshipBoundary(event, bp.interruptThread.Get(),
                    NativeDebugRelationshipCompletion::HelperBreakpoint); error) {
                    bp.cleanupDisposition = DBG_CONTINUE;
                    RequireRecovery(error); return;
                }
            }
            bp.awaitingAttachBreak = false;
            bp.interruptTid = 0;
            bp.interruptRequested = false;
            if (bp.observationImageRetiring) {
                if (const auto error = RestoreObservationImageSite(); error) { RequireRecovery(error); return; }
            }
            if ((bp.observationImagePageBinding && !bp.observationImageRetiring) || !bp.observationImageEntries.empty())
                (void)InstallObservationImagePage();
            if (!bp.retire && !bp.binding.address) {
                if (const auto error = InstallBreakpoint(); error) { RetireBreakpoint(error); }
            }
            if (manualPause && !bp.retire) {
                bp.cleanupDisposition = DBG_CONTINUE;
                if (const auto error = AdoptBreakpointHit({}, false, DBG_CONTINUE, {}, true); error) {
                    RequireRecovery(error); return;
                }
                bp.interruptThread.Reset(); // 等待模块暂停用该强句柄核验origin，冻结完成后才释放。
                bp.cleanupDisposition.reset();
                return;
            }
            bp.interruptThread.Reset();
        } else if ((!bp.executionPage || bp.binding.retainedImageWriteWatch) && exception.ExceptionCode == EXCEPTION_SINGLE_STEP && bp.binding.address &&
            (bp.binding.writeWatchBytes || address == bp.binding.address)) {
            const auto slot = bp.slots.find(event.dwThreadId);
            CONTEXT context{};
            context.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
            if (slot != bp.slots.end() && !GetThreadContext(slot->second.thread.Get(), &context)) {
                const auto error = WinError("read-breakpoint-hit-context"); // 先保存原系统错误，后续复制不能污染它。
                if (selectedStackRegistration_ && event.dwThreadId == bp.request.monitoredTid &&
                    CompareObjectHandles(slot->second.thread.Get(), selectedStackThread_.Get())) {
                    auto failed = *selectedStackRegistration_;
                    failed.registersKnown = false;
                    failed.contextReadAttempted = true;
                    failed.contextReadError = error.code;
                    failed.stackReadAttempted = failed.stackReadSucceeded = false;
                    failed.stackReadError = 0;
                    failed.teb = failed.observedStackBase = failed.observedStackLimit = failed.observedStackAllocation = 0;
                    selectedStackFailedObservation_ = std::move(failed);
                }
                bp.retryEventContext = true;
                RequireRecovery(error);
                return;
            }
            bp.retryEventContext = false;
            // A step already captured the debug status register before it
            // restored the thread. A later read can no longer prove the cause.
            const auto reasons = verifiedReasons_ ? verifiedReasons_ : (context.Dr6 & kDr6Reasons);
            if (slot != bp.slots.end() && !slot->second.scopeOnly &&
                InstructionPointer(context) == address && context.Dr0 == bp.binding.address &&
                (context.Dr7 & kDr0Control) == bp.debugControl && (reasons & kDr0Local)) {
                if ((reasons & ~static_cast<DWORD64>(kDr0Local)) != 0) {
                    // TF/DR1已由本轮step恢复后，仍必须使用恢复前捕获的原因分派，不能将自有单步交回目标。
                    const auto& receipt = step_.Receipt(); // 精确请求线程及本轮停止地址，旧step回执不能授权。
                    const auto extras = reasons & ~static_cast<DWORD64>(kDr0Local); // 除本端DR0以外的同时命中位。
                    const bool ownedStepReason = stepStopped && verifiedReasons_ &&
                        event.dwThreadId == receipt.request.tid &&
                        ((NativeStepUsesSingleInstructionTrap(receipt) && extras == 0x4000) ||
                            (receipt.destination && extras == 2 && address == *receipt.destination));
                    if (ownedStepReason)
                    {
                        disposition = DBG_CONTINUE; // 已确认同时来自本端TF/DR1及DR0，仅清退，不伪造单指令完成。
                    }
                    if (!(bp.binding.retainedImageWriteWatch && ownedStepReason))
                        RetireBreakpoint({"breakpoint-mixed-single-step-causes", ERROR_BUSY});
                    // 原TF/DR1与DR0双原因各自归还；不把非纯BS补成写后完成。
                } else {
                    disposition = DBG_CONTINUE;
                }
                if (!bp.retire && disposition == DBG_CONTINUE) {
                    // 硬件入口先于INT3命中时同样撤销一次性字节，后续Continue/Step不会撞上遗留陷阱。
                    if (bp.initialEntryPatched && event.dwThreadId == bp.request.initialThreadId &&
                        !bp.binding.writeWatchBytes) {
                        if (const auto error = RestoreInitialEntry(); error) {
                            bp.cleanupDisposition = DBG_CONTINUE;
                            RequireRecovery(error); return;
                        }
                    }
                    std::optional<NativeDataChange> change; // 写入前后的差异，仅在停止期间读取。
                    std::array<std::uint8_t, 8> observed{}; // 本次触发后读取的目标数据。
                    if (bp.binding.writeWatchBytes) {
                        std::optional<NativeSelectedStackRecord> selected;
                        NativeError selectedFailure{};
                        if (selectedStackRegistration_) {
                            selected = *selectedStackRegistration_;
                            selectedFailure = VerifySelectedStack(*selected, false);
                            if (!selectedFailure && (event.dwThreadId != selected->thread.tid ||
                                !CompareObjectHandles(slot->second.thread.Get(), selectedStackThread_.Get())))
                                selectedFailure = {"selected-stack-event-thread-mismatch", ERROR_INVALID_HANDLE};
                            selected->kind = "observed-write"; selected->reason = "selected-stack-dr0-write-notification";
                            selected->qualified = !selectedStackRetired_ && !selectedFailure;
                            selected->readAttempted = false; selected->readSucceeded = false; selected->readError = 0;
                            selected->before.assign(bp.dataBaseline.begin(), bp.dataBaseline.begin() + selected->width);
                            selected->enrolledAfterStop = slot->second.enrolledAfterStop;
#if defined(_M_X64)
                             selected->rsp = context.Rsp; selected->rip = context.Rip; selected->registersKnown = true;
#endif
                            selected->contextReadAttempted = true;
                            selected->contextReadError = 0; // 此处使用刚刚成功读取的原事件线程context。
                            selected->dr0 = context.Dr0; selected->dr6 = reasons; selected->dr7 = context.Dr7;
                        }
                        const auto error = ReadWatchedData(observed, selected ? &*selected : nullptr);
                        if (selected) {
                            selected->observedTick = GetTickCount64();
                            if (!selectedFailure && selected->observedTick >= selected->deadlineTick)
                                selectedFailure = {"selected-stack-lease-expired", ERROR_TIMEOUT};
                            if (selectedFailure) { selected->qualified = false; selected->reason = selectedFailure.stage; selected->error = selectedFailure.code; }
                            if (error) { selected->qualified = false; selected->error = error.code; selected->reason = error.stage; }
                            if (!error) for (std::uint32_t i = 0; i < selected->width; ++i)
                                if (observed[i] != bp.dataBaseline[i]) selected->changedMask |= 1u << i;
                            if (!PublishSelectedStack(std::move(*selected))) {
                                RetireBreakpoint({"selected-stack-observation-resource-failure", ERROR_NOT_ENOUGH_MEMORY});
                            }
                        }
                        if (error) {
                            RetireBreakpoint(error);
                        } else if (selectedFailure) {
                            RetireBreakpoint(selectedFailure);
                        } else {
                            std::uint32_t mask = 0; // 掩码标明相对起点的哪些字节发生变化。
                            for (std::uint32_t i = 0; i < bp.binding.writeWatchBytes; ++i) {
                                if (observed[i] != bp.dataBaseline[i]) mask |= 1u << i;
                            }
                            change = NativeDataChange{bp.binding.writeWatchBytes, mask, slot->second.enrolledAfterStop};
                        }
                    }
                    if (!bp.retire && change && !change->changedByteMask && !bp.request.selectedStack) {
                        // 写回相同值时消费本端事件，保留原数据基线和所有线程的关注点。
                        if (const auto error = PrepareBreakpointResume(); error) RetireBreakpoint(error);
                    } else if (!bp.retire) {
                        if (bp.awaitingLoaderBreak && event.dwThreadId == bp.request.initialThreadId &&
                            !bp.binding.writeWatchBytes) {
                            // 原主线程已到精确映像入口，loader阶段已结束；不延续系统INT3授权。
                            bp.awaitingLoaderBreak = false;
                            bp.initialLoaderThread.Reset();
                        }
                        if (const auto error = AdoptBreakpointHit(change); error) {
                            RetireBreakpoint(error);
                        } else {
                            if (change) bp.dataBaseline = observed;
                            if (stepStopped) {
                                step_.BindStop(latest_->groupId, {owner_.backendInstanceId, eventSerial_});
                                SaveStepReceipt();
                            }
                            return;
                        }
                    }
                }
            }
        }
    }

    // 未匹配自有B0的选中线程single-step仍核原DR/栈资格；外部改槽不能沿排除分支漏退役。
    if (!bp.retire && bp.request.selectedStack && selectedStackRegistration_ &&
        event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && event.dwThreadId == bp.request.monitoredTid &&
        event.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_SINGLE_STEP) {
        auto checked = *selectedStackRegistration_;
        if (const auto error = VerifySelectedStack(checked, false); error) {
            selectedStackFailedObservation_ = std::move(checked);
            RetireBreakpoint(error);
        }
    }
    // 原分支已排除自有入口/系统中断/NX/TF；观察独立于后续站点复核、恢复与系统Continue。
    // 此处尚不设置lastUnhandledException_，也不发布continued：两者仍只属于实际系统调用路径。
    if (event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && disposition == DBG_EXCEPTION_NOT_HANDLED)
    {
        (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::ApplicationException, "image-follow-application-exception");
        FreezeDispatchedException();
        AwaitApplicationExceptionArchive();
    }
    if (disposition == DBG_EXCEPTION_NOT_HANDLED && ShouldHoldBreakpointException()) {
        bp.cleanupDisposition = DBG_EXCEPTION_NOT_HANDLED;
        if (const auto error = AdoptBreakpointHit({}, false, DBG_EXCEPTION_NOT_HANDLED, {}, false, {}, {}, true); error) {
            if (bp.retire) FinishBreakpointEvent(DBG_EXCEPTION_NOT_HANDLED);
            else RequireRecovery(error);
            return;
        }
        bp.cleanupDisposition.reset();
        return;
    }
    // 初始附加和清退中断都先排空已核验的系统断点，再脱离。
    if (!bp.retire && bp.installed) {
        auto verification = VerifyBoundSite(); // 正常事件只做一次原目录核验。
        if (verification && bp.executionPage && !bp.pageAdvancing && !step_.Running() && !step_.HasResources()) {
            if (const auto error = EnsureExecutionPageArmed())
                RetireBreakpoint(error);
            else verification = VerifyBoundSite(); // 外部保护恢复后复核一次，未修复则仍沿原失败路径。
        }
        if (!bp.retire && verification) RetireBreakpoint(verification);
    }
    if (bp.retire) { FinishBreakpointEvent(disposition); return; }
    if (!ApplyContinue(disposition)) { return; }
    bp.cleanupDisposition.reset();
    if (bp.observationAttachPending && bp.observationAttachPending->event.serial == eventSerial_ &&
        bp.request.observationOnly && bp.installed && !bp.awaitingAttachBreak && !bp.retire) {
        latest_->observationAttach = std::move(bp.observationAttachPending);
        bp.observationAttachPending.reset();
    }
    if ((bp.binding.address || ((bp.binding.observationOnly || bp.request.imageWriteProcess) &&
        bp.installed && !bp.awaitingAttachBreak)) && !bp.retire) {
        if (!bp.awaitingAttachBreak) bp.initialAttachComplete = true;
        bp.binding.state = NativeBreakpointState::Armed;
        bp.binding.stage = bp.binding.observationOnly ? "explicit-observation-owner-ready" :
            bp.request.imageWriteProcess && bp.executionPage ? (bp.executionPage->Ranges().empty() ?
                "image-write-process-no-active-pages-waiting-supported-transition" : "image-write-process-code-pages-armed") :
            bp.binding.imageWritePages ? "image-write-pages-armed" :
            bp.binding.writeWatchBytes ? "data-write-breakpoint-armed" : "execution-breakpoint-armed";
        bp.binding.win32Error = ERROR_SUCCESS;
        latest_->status = NativeControlStatus::Released;
        latest_->outcome = {bp.binding.stage, ERROR_SUCCESS};
    }
}

void NativeDebugOwner::Impl::RequestBreakpointClose() {
    auto& bp = *breakpoint_;
    if (const auto error = deferred_.ReleaseAll(); error) { RequireRecovery(error); return; }
    if (!bp.retire) { RetireBreakpoint({"breakpoint-close-requested", ERROR_SUCCESS}); }
    if (event_) {
        if (applicationExceptionArchiveSerial_ == eventSerial_ && !applicationExceptionArchiveAcknowledged_) return;
        if (failedContinueSerial_ == eventSerial_) { return; }
        if (cold_ && cold_->HasObligations()) { FinishBreakpointEvent(DBG_CONTINUE); return; }
        if (bp.cleanupDisposition) { FinishBreakpointEvent(*bp.cleanupDisposition); }
        else if (bp.retryEventContext) { ReceiveBreakpoint(*event_); }
        else if (bp.executionPage) {
            // 未入ledger的原NX仍沿同事件重核；VerifyExecutionPages先退休已FREE的私有恢复页，
            // 当前取指页通过原身份/保护验证后才取得DBG_CONTINUE并由Finish恢复/放行。
            ReceiveBreakpoint(*event_);
        }
        return;
    }
    if (!attached_) { return; }
    if (deferred_.HasObligations()) { return; } // 原债已归还时只等真实重投递/退出，不用新助手替代原事件。
    if (bp.awaitingAttachBreak) { return; }
    if (bp.slots.empty() && bp.imageEntries.empty() && !bp.interruptRequested && !bp.interruptTid &&
        (!bp.executionPage || !bp.executionPage->OwnsProtection())) { Detach(); return; }
    if (bp.interruptRequested || bp.interruptTid) { return; }
    if (const auto error = RequestInterrupt(); error) RequireRecovery(error);
}

NativeError NativeDebugOwner::Impl::RequestInterrupt() {
    auto& bp = *breakpoint_;
    if (event_ || bp.interruptRequested || bp.interruptTid || bp.interruptThread) return {};
    Handle interrupt(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
        PROCESS_CREATE_THREAD, FALSE, bp.request.target.pid));
    if (!interrupt) return WinError("open-breakpoint-cleanup-process");
    if (!CompareObjectHandles(interrupt.Get(), process_.Get()))
        return {"breakpoint-cleanup-process-mismatch", ERROR_INVALID_DATA};
    std::vector<FrozenThread> baseline; // 请求前持有实际对象，旧助手退出及TID复用均不能跨本轮认领。
    const auto captureError = [&] {
        OwnerIntervalScope timing(ownerTiming_, NativeOwnerTimingStage::ThreadSnapshot);
        // 自动接续与映像观察的中断基线都使用已有完整原生查询；不能在每代启动
        // 及保护交接前反复遍历全系统Toolhelp。查询失败仍拒绝不完整成员，
        // 每个实际线程的强句柄、创建时间及存活核验不变，不复用旧成员集合。
        return CaptureThreads(bp.request.target.pid, latest_->processInstanceId, threadIds_, baseline,
            bp.automaticObservationOrigin || (bp.request.observationOnly && bp.request.imageWriteProcess), &ownerTiming_);
    }();
    if (const auto error = captureError; error)
        return error;
    if (!DebugBreakProcess(interrupt.Get())) return WinError("request-breakpoint-cleanup-event");
    bp.interruptBaseline = std::move(baseline);
    bp.interruptRequested = true;
    attachDeadline_ = GetTickCount64() + kAttachDeadlineMs;
    return {};
}

bool NativeDebugOwner::Impl::IsRequestedInterrupt(const DEBUG_EVENT& event) const {
    if (!breakpoint_ || !breakpoint_->systemBreak.address ||
        (!breakpoint_->awaitingAttachBreak && !breakpoint_->interruptRequested)) return false;
    const auto& bp = *breakpoint_;
    return event.dwThreadId == bp.interruptTid &&
        (native_owner_detail::IsNativeRequestedInterrupt(process_.Get(), bp.interruptThread.Get(),
            event, bp.systemBreak.address) ||
        (bp.wow64SystemBreak.address && native_owner_detail::IsNativeRequestedInterrupt(process_.Get(),
            bp.interruptThread.Get(), event, bp.wow64SystemBreak.address, true)));
}

NativeError NativeDebugOwner::Impl::PrepareDebugRelationshipBoundary(const DEBUG_EVENT& event, HANDLE thread,
    NativeDebugRelationshipCompletion completion) {
    auto& bp = *breakpoint_;
    if (!bp.request.retainDebugThreadEntries || bp.request.monitoredTid || bp.debugRelationship || bp.retire || closing_) return {};
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!bp.processVerified || !bp.awaitingAttachBreak || !event_ || event.dwProcessId != bp.request.target.pid ||
        !thread || GetThreadId(thread) != event.dwThreadId || GetProcessIdOfThread(thread) != event.dwProcessId ||
        !GetThreadTimes(thread, &created, &exited, &kernel, &user) || !FileTime(created) ||
        FileTime(created) < bp.request.target.processCreationTime)
        return {"debug-relationship-completion-object-unavailable", ERROR_INVALID_DATA};
    if ((completion == NativeDebugRelationshipCompletion::HelperBreakpoint && !IsRequestedInterrupt(event)) ||
        (completion == NativeDebugRelationshipCompletion::HelperExit &&
            (event.dwDebugEventCode != EXIT_THREAD_DEBUG_EVENT || event.dwThreadId != bp.interruptTid ||
                !CompareObjectHandles(thread, bp.interruptThread.Get()) || bp.interruptRequested || event.u.ExitThread.dwExitCode)) ||
        (completion == NativeDebugRelationshipCompletion::LoaderBreakpoint &&
            (event.dwDebugEventCode != EXCEPTION_DEBUG_EVENT || !event.u.Exception.dwFirstChance ||
                event.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT ||
                !bp.awaitingLoaderBreak || !CompareObjectHandles(thread, bp.initialLoaderThread.Get()))))
        return {"debug-relationship-completion-event-mismatch", ERROR_INVALID_DATA};
    // 调用处已以原助手/loader强句柄和真实事件完成归属判定；本处只冻结，不提前发布关系资格。
    try {
        auto identity = threadIds_.find({event.dwThreadId, FileTime(created)});
        if (identity == threadIds_.end()) identity = threadIds_.emplace(
            std::pair<DWORD, std::uint64_t>{event.dwThreadId, FileTime(created)}, NewId()).first;
        if (identity->second.empty()) return {"debug-relationship-completion-identity-unavailable", ERROR_NOT_ENOUGH_MEMORY};
        bp.debugRelationshipPending = NativeDebugRelationshipBoundary{{owner_.backendInstanceId, eventSerial_},
            {{identity->second, firstBound_->processInstanceId}, event.dwThreadId, FileTime(created)}, completion};
    } catch (const std::bad_alloc&) {
        return {"debug-relationship-completion-allocation", ERROR_NOT_ENOUGH_MEMORY};
    } catch (const std::length_error&) {
        return {"debug-relationship-completion-capacity", ERROR_ARITHMETIC_OVERFLOW};
    }
    return {};
}

void NativeDebugOwner::Impl::AdoptCreateEvent() {
    latest_->timing.eventObservedQpc = ReadQpc();
    const auto& create = event_->u.CreateProcessInfo;
    if (!CompareObjectHandles(process_.Get(), create.hProcess)) {
        latest_->status = NativeControlStatus::Rejected;
        latest_->outcome = {"event-process-object-mismatch", ERROR_INVALID_DATA};
        return;
    }
    if (const auto error = CheckProcessIdentity(create.hProcess, latest_->request); error) {
        latest_->status = NativeControlStatus::Rejected;
        latest_->outcome = error;
        return;
    }
    FILETIME created{}, exited{}, kernel{}, user{};
    if (GetThreadId(create.hThread) != event_->dwThreadId || GetProcessIdOfThread(create.hThread) != latest_->request.pid ||
        !GetThreadTimes(create.hThread, &created, &exited, &kernel, &user) || !FileTime(created)) {
        latest_->status = NativeControlStatus::Rejected;
        latest_->outcome = {"event-thread-identity-unavailable", ERROR_INVALID_DATA};
        return;
    }
    const auto origin = std::find_if(members_.begin(), members_.end(), [&](const auto& member) {
        return member.member.tid == event_->dwThreadId && member.member.creationTime == FileTime(created);
    });
    if (origin != members_.end() && !CompareObjectHandles(origin->handle.Get(), create.hThread)) {
        latest_->status = NativeControlStatus::Rejected;
        latest_->outcome = {"event-thread-object-mismatch", ERROR_INVALID_DATA};
        return;
    }
    const auto prior = threadIds_.find({event_->dwThreadId, FileTime(created)});
    const auto identity = origin == members_.end()
        ? ThreadIdentity{prior == threadIds_.end() ? NewId() : prior->second, latest_->processInstanceId}
        : origin->member.identity;
    const NativeEventKey key{owner_.backendInstanceId, eventSerial_};
    const auto adopted = ledger_.AdoptNativeStop(latest_->groupId, {key, identity, latest_->stopId, std::nullopt});
    if (adopted != LedgerResult::Applied) {
        latest_->status = NativeControlStatus::Rejected;
        latest_->outcome = {"adopt-create-event", ERROR_INVALID_DATA};
        return;
    }
    for (const auto& member : members_) {
        const auto wait = WaitForSingleObject(member.handle.Get(), 0);
        if (wait == WAIT_OBJECT_0) {
            (void)ledger_.ObserveMember(latest_->groupId, member.member.identity, MemberEvidence::Exited);
        } else if (wait == WAIT_TIMEOUT) {
            (void)ledger_.ObserveMember(latest_->groupId, member.member.identity, MemberEvidence::CoveredByEvent, key);
        } else {
            (void)ledger_.ObserveMember(latest_->groupId, member.member.identity, MemberEvidence::Unknown);
        }
    }
    (void)ledger_.SealMembership(latest_->groupId);
    latest_->status = NativeControlStatus::Held;
    latest_->outcome = {"create-process-debug-event-held", ERROR_SUCCESS};
}

// 保存原owner按既有归属判定选择交还应用的异常观察；观察不证明Continue已经调用或成功。
// 调用者只在原NOT_HANDLED分支进入，本端NX/TF/系统助手不重复入应用异常队列。
// 使用原owner已准入句柄和身份，发布只读策略快照；可选信息资源失败保留未采。
void NativeDebugOwner::Impl::CaptureProcessMitigations() noexcept
{
    try
    {
        processMitigations_ = std::make_shared<const NativeProcessMitigationSnapshot>(QueryNativeProcessMitigations(
            reinterpret_cast<std::uintptr_t>(process_.Get()), owner_, firstBound_->processInstanceId,
            firstBound_->request.pid, firstBound_->request.processCreationTime));
    }
    catch (const std::bad_alloc&)
    {
        processMitigations_.reset(); // 未采保持空，原控制/异常链继续工作。
    }
    catch (const std::length_error&)
    {
        processMitigations_.reset(); // 身份文本分配失败不转成保护失败。
    }
}

void NativeDebugOwner::Impl::AwaitApplicationExceptionArchive()
{
    if (!breakpoint_ || !event_ || !latest_) return;
    auto& bp = *breakpoint_;
    if (!bp.request.archiveApplicationExceptionsBeforeContinue || !bp.installed ||
        bp.awaitingAttachBreak || bp.awaitingLoaderBreak ||
        event_->dwDebugEventCode != EXCEPTION_DEBUG_EVENT ||
        applicationExceptionArchiveSerial_ == eventSerial_) return;

    // 先保留继续责任，再检查队列。分配失败不能借缺失记录自动放行目标。
    applicationExceptionArchiveSerial_ = eventSerial_;
    applicationExceptionArchiveAcknowledged_ = false;
    applicationExceptionArchiveRecord_ = exceptions_.ActiveObservation();
    if (!applicationExceptionArchiveRecord_ || !applicationExceptionArchiveRecord_->snapshot ||
        applicationExceptionArchiveRecord_->key.kind != NativeExceptionRecordKind::Observation ||
        applicationExceptionArchiveRecord_->key.event != eventDiagnostic_.event ||
        applicationExceptionArchiveRecord_->snapshot->owner != owner_)
    {
        applicationExceptionArchiveRecord_.reset();
        RequireRecovery({"application-exception-observation-unavailable", ERROR_INVALID_DATA});
        return;
    }
    if (!latest_->firstRecoveryFailure) {
        latest_->status = NativeControlStatus::Accepted;
        latest_->outcome = {"application-exception-archive-pending", ERROR_IO_PENDING};
    }
}

bool NativeDebugOwner::Impl::AcknowledgeExceptionRecord(const OwnerIdentity& owner, const NativeExceptionRecordKey& key)
{
    if (owner != owner_) return false;
    const bool releaseCurrent = applicationExceptionArchiveRecord_ &&
        applicationExceptionArchiveRecord_->key == key && !applicationExceptionArchiveAcknowledged_;
    if (releaseCurrent && (!event_ || applicationExceptionArchiveSerial_ != eventSerial_ ||
        key.event != eventDiagnostic_.event)) return false;
    NativeExceptionQueue::ContinuationReservation continuation;
    if (releaseCurrent) {
        continuation = exceptions_.PrepareContinuation(eventDiagnostic_.event);
        if (!continuation.record || continuation.node.empty()) return false; // 原Observation仍在队列，消费者可原项重试。
    }
    if (!exceptions_.Acknowledge(key)) return false; // 原队首精确ACK及重复ACK语义保持。
    if (!releaseCurrent) return true;

    applicationExceptionContinuation_ = std::move(continuation);
    applicationExceptionArchiveAcknowledged_ = true;
    // ACK仅证明消费者已接受该项。真实Continue结果仍由原Continuation/Query报告；失败不重发。
    if (closing_ || breakpoint_->retire) FinishBreakpointEvent(DBG_EXCEPTION_NOT_HANDLED);
    else if (ApplyContinue(DBG_EXCEPTION_NOT_HANDLED) && !latest_->firstRecoveryFailure) {
        breakpoint_->binding.state = NativeBreakpointState::Armed;
        breakpoint_->binding.stage = "explicit-observation-owner-ready";
        breakpoint_->binding.win32Error = ERROR_SUCCESS;
        latest_->status = NativeControlStatus::Released;
        latest_->outcome = {"application-exception-archive-acknowledged", ERROR_SUCCESS};
    }
    return true;
}

void NativeDebugOwner::Impl::FreezeDispatchedException()
{
    if (frozenExceptionSerial_ == eventSerial_)
    {
        return;
    }
    frozenExceptionSerial_ = eventSerial_;
    std::shared_ptr<const NativeStopStack> stack; // 原事件地址栈，没有当前活线程或其它停点的名称补值。
    std::uint32_t captureError = 0; // 栈对象未能分配时仍保留异常原值及明确诊断。
    try
    {
        if (exceptionContextKnown_ && eventDiagnostic_.exceptionThreadCreationTime && latest_)
        {
            const HANDLE thread = exceptionThread_.Get(); // 原Receive已持有的同一强线程，不重开PID/TID。
            FILETIME created{}, exited{}, kernel{}, user{}; // 实际句柄的生命周期身份，不按裸TID重绑。
            if (!exceptionThread_)
            {
                captureError = exceptionThreadError_ ? exceptionThreadError_ : ERROR_INVALID_HANDLE;
            }
            else if (GetThreadId(thread) != eventDiagnostic_.tid ||
                GetProcessIdOfThread(thread) != eventDiagnostic_.pid ||
                !GetThreadTimes(thread, &created, &exited, &kernel, &user) ||
                FileTime(created) != *eventDiagnostic_.exceptionThreadCreationTime)
            {
                captureError = ERROR_INVALID_HANDLE;
            }
            else
            {
                const auto key = std::pair<DWORD, std::uint64_t>{eventDiagnostic_.tid, FileTime(created)};
                auto identity = threadIds_.find(key); // 复用原强线程目录，未知线程本事件才登记身份。
                if (identity == threadIds_.end())
                {
                    identity = threadIds_.emplace(key, NewId()).first;
                }
                const NativeFrozenThread frozen{{identity->second, latest_->processInstanceId},
                    eventDiagnostic_.tid, FileTime(created)}; // 栈和异常使用相同的线程代次。
                if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
                {
#if defined(_M_X64)
                    stack = CaptureWow64ExceptionStack(process_.Get(), thread, wow64ExceptionContext_,
                        frozen, eventDiagnostic_.event, eventDiagnostic_, &exceptionUnwindCancel_);
#else
                    captureError = ERROR_NOT_SUPPORTED; // 不支持的宿主不静默留下成功空栈。
#endif
                }
                else
                    stack = CaptureNativeExceptionStack(process_.Get(), thread, exceptionContext_,
                        frozen, eventDiagnostic_.event, eventDiagnostic_, &exceptionUnwindCancel_);
            }
        }
        else
        {
            captureError = eventDiagnostic_.exceptionContextError
                ? eventDiagnostic_.exceptionContextError : ERROR_NOT_FOUND;
        }
    }
    catch (const std::bad_alloc&)
    {
        captureError = ERROR_NOT_ENOUGH_MEMORY;
    }
    catch (const std::length_error&)
    {
        captureError = ERROR_ARITHMETIC_OVERFLOW;
    }
    LARGE_INTEGER frequency{}; // 与Receive冻结QPC配套，频率读取失败保持0及未知时间。
    // 原事件的查询句柄保留到Continue/退出/脱离，供显式Held建组核对强对象；快照本身不持句柄。
    const auto qpcFrequency = QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0
        ? static_cast<std::uint64_t>(frequency.QuadPart) : 0;
    exceptions_.Observe(owner_, latest_ ? latest_->processInstanceId : std::string_view{},
        latest_ ? latest_->request.processCreationTime : 0, eventDiagnostic_, std::move(stack), captureError,
        qpcFrequency ? exceptionObservedQpc_ : std::nullopt, qpcFrequency, processMitigations_);
}

BOOL NativeDebugOwner::Impl::ContinueEvent(DWORD disposition) {
    const auto continued = [&] {
        OwnerIntervalScope timing(ownerTiming_, NativeOwnerTimingStage::ContinueCall);
        return ContinueDebugEvent(event_->dwProcessId, event_->dwThreadId, disposition);
    }();
    const auto error = GetLastError(); // 计时不改变系统调用原返回或原错误，失败事件保留原起点。
    if (continued && eventReceivedAt_) {
        const auto elapsed = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - *eventReceivedAt_).count());
        auto& held = ownerTiming_[static_cast<std::size_t>(NativeOwnerTimingStage::ContinuedEventHeld)];
        ++held.calls; held.totalNs += elapsed; held.maxNs = (std::max)(held.maxNs, elapsed);
        eventReceivedAt_.reset();
    }
    SetLastError(error);
    return continued;
}

bool NativeDebugOwner::Impl::ApplyContinue(DWORD disposition, std::shared_ptr<NativeDebugThreadContinue> createResult,
    const ReleaseAttempt* release) {
    if (failedContinueSerial_ == eventSerial_) { return false; }
    if (applicationExceptionArchiveSerial_ == eventSerial_ && !applicationExceptionArchiveAcknowledged_) return false;
    if (cold_ && cold_->HasObligations()) {
        RequireRecovery({"cold-execution-explicit-boundary-release-required", ERROR_INVALID_STATE});
        return false;
    }
    NativeExceptionQueue::ContinuationReservation continuation; // 系统调用前预留正文及队列节点。
    if (event_->dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
        (disposition == DBG_EXCEPTION_NOT_HANDLED || (disposition == DBG_CONTINUE && latest_ &&
            latest_->breakpointException && latest_->hitEventSerial == eventSerial_)))
    {
        FreezeDispatchedException();
        if (disposition == DBG_EXCEPTION_NOT_HANDLED) {
            AwaitApplicationExceptionArchive();
            if (applicationExceptionArchiveSerial_ == eventSerial_ && !applicationExceptionArchiveAcknowledged_) return false;
        }
        const auto responsibility = release ? ledger_.UnresolvedNativeResponsibility() : std::nullopt;
        if (applicationExceptionArchiveSerial_ == eventSerial_ && applicationExceptionArchiveAcknowledged_) {
            if (disposition != DBG_EXCEPTION_NOT_HANDLED || !applicationExceptionContinuation_.record ||
                applicationExceptionContinuation_.node.empty() ||
                applicationExceptionContinuation_.record->key.event != eventDiagnostic_.event) {
                RequireRecovery({"application-exception-continuation-unavailable", ERROR_INVALID_DATA});
                return false;
            }
            continuation = std::move(applicationExceptionContinuation_);
        } else continuation = exceptions_.PrepareContinuation(eventDiagnostic_.event, release,
            responsibility && responsibility->event == eventDiagnostic_.event ? &responsibility->actualEventThread : nullptr);
        if (disposition == DBG_EXCEPTION_NOT_HANDLED)
            (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::ApplicationException,
                "image-follow-application-exception-returned-to-application");
    }
    if (breakpoint_ && breakpoint_->executionPage && breakpoint_->advancingImageWrite && breakpoint_->pageAdvancing) {
        auto& bp = *breakpoint_;
        const auto writer = bp.slots.find(event_->dwThreadId);
        const bool ownerTf = step_.Running() && step_.HasResources() && step_.Receipt().request.tid == event_->dwThreadId &&
            (!step_.Receipt().destination || step_.PageTrapOwned());
        if (const auto error = bp.executionPage->BeginWriteContinue(process_.Get(),
            writer == bp.slots.end() ? nullptr : writer->second.thread.Get(), *event_, eventSerial_, disposition, ownerTf)) {
            RequireRecovery({bp.executionPage->WriteContinueStage(), error});
            return false;
        }
    }
    CertifyStackInstructionContinue();
    const BOOL continued = ContinueEvent(disposition);
    const DWORD continueError = continued ? ERROR_SUCCESS : GetLastError(); // 先冻结原错误，后续记录不得覆盖。
    if (createResult) {
        createResult->called = true;
        createResult->succeeded = continued != FALSE;
        createResult->nativeError = continueError; // 原GetLastError，失败恰为0也不补造；恢复账仍沿原fallback。
        createResult->returnedQpc = ReadQpc();
        debugThreadContinue_ = createResult; // 在任何后续日志/恢复处理前无分配保存这次真实返回。
    }
    if (!continued) {
        const NativeError error{"continue-debug-event", continueError ? continueError : ERROR_GEN_FAILURE};
        (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::ContinueFailed, error.stage, error.code);
        if (breakpoint_ && breakpoint_->executionPage) breakpoint_->executionPage->InvalidateWriteWindow();
        InvalidateStackInstructionFacts(NativeStackGap::UncontrolledContinue, true);
        exceptions_.PublishContinuation(continuation, disposition, false, continueError);
        failedContinueSerial_ = eventSerial_;
        RequireRecovery(error);
        return false;
    }
    exceptions_.PublishContinuation(continuation, disposition, true, ERROR_SUCCESS);
    if (applicationExceptionArchiveSerial_ == eventSerial_) {
        applicationExceptionArchiveRecord_.reset();
        applicationExceptionArchiveSerial_ = 0;
        applicationExceptionArchiveAcknowledged_ = false;
    }
    if (breakpoint_ && breakpoint_->debugRelationshipPending &&
        breakpoint_->debugRelationshipPending->event == NativeEventKey{owner_.backendInstanceId, eventSerial_}) {
        auto& bp = *breakpoint_;
        // 仅原精确附加完成事件的系统Continue成功才能结清前缀；普通Armed/补发CREATE不能开启。
        if (disposition == DBG_CONTINUE && bp.processVerified && bp.installed && !bp.awaitingAttachBreak &&
            !bp.retire && !closing_ && !latest_->firstRecoveryFailure)
            bp.debugRelationship = std::move(bp.debugRelationshipPending);
        bp.debugRelationshipPending.reset();
    }
    if (breakpoint_ && !breakpoint_->initialAttach.events.empty() &&
        breakpoint_->initialAttach.events.back().serial == eventSerial_)
        breakpoint_->initialAttach.events.back().continueDisposition = disposition;
    if (event_->dwDebugEventCode == EXCEPTION_DEBUG_EVENT && disposition == DBG_EXCEPTION_NOT_HANDLED)
    {
        // 记录的是调试器成功交还应用处理的异常，不意味着应用未处理或最终退出；本端已处理的NX/TF不会覆盖它。
        lastUnhandledException_ = eventDiagnostic_;
    }
    exceptionThread_.Reset(); // 自有内部异常没有Freeze，实际Continue成功后释放其查询副本。
    event_.reset();
    return true;
}

NativeControlResult NativeDebugOwner::Impl::DeferExecution(const OwnerIdentity& owner,
    const NativeControlResult& displayedStop) {
    if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
        return Reject({"wow64-exception-observation-only", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    const auto current = Query({}); // 分配快照发生在任何Suspend/Continue之前。
    if (owner != owner_ || closing_ || !breakpoint_ || !latest_ || !event_ ||
        !native_owner_detail::MatchesDeferredExecutionStop(owner_, displayedStop, current))
        return Reject({"defer-execution-stale-stop", ERROR_INVALID_DATA}, LedgerResult::StaleRevision);
    if (const auto error = native_owner_detail::CheckReplyLaterSupport(); error)
        return Reject(error, LedgerResult::InvalidTransition);
    auto& bp = *breakpoint_;
    const auto rip = current.registers ? current.registers->rip : 0;
    const bool coldInitialEntry = current.pending && current.responsibility && current.registers &&
        current.pending->exceptionThreadCreationTime &&
        std::any_of(current.frozenThreads.begin(), current.frozenThreads.end(), [&](const auto& member) {
            return member.tid == event_->dwThreadId && member.identity == current.responsibility->actualEventThread &&
                member.creationTime == *current.pending->exceptionThreadCreationTime;
        }) && IsColdCreateEntry(*event_, *current.pending->exceptionThreadCreationTime, rip);
    // DBG_REPLY_LATER holds this original entry thread while the exact initial attach/helper
    // boundary drains. Reaching the PE entry through the already armed cold image page is the
    // stronger boundary for this one startup path: the loader has transferred control to the
    // image, so an attach-time loader-break bookkeeping bit must not turn the first protected
    // entry into an unprotected run. This exception is deliberately limited to the exact cold
    // entry event; explicit pause, an actual interrupt, a step/page transaction, and every
    // non-entry event remain blocking obligations.
    // CREATE_THREAD may already have selected the original attach helper before
    // the protected entry fires. Keep that helper and its completion obligation;
    // only its retained object identity permits this initial-attach exception.
    const bool originalAttachHelper = bp.awaitingAttachBreak && !bp.initialAttachComplete &&
        bp.interruptTid && bp.interruptThread &&
        GetThreadId(bp.interruptThread.Get()) == bp.interruptTid &&
        GetProcessIdOfThread(bp.interruptThread.Get()) == bp.request.target.pid &&
        bp.helperThreads.Contains(bp.interruptThread.Get());
    const bool deferColdEntryAtProtectedEntry = coldInitialEntry && !bp.interruptRequested &&
        ((!bp.interruptTid && !bp.interruptThread) || originalAttachHelper);
    const bool anyScopeSuspendOwned = std::any_of(bp.slots.begin(), bp.slots.end(),
        [](const auto& slot) { return slot.second.scopeSuspendOwned; });
    const bool attachOrInterruptGateBlocked =
        (bp.awaitingAttachBreak || bp.interruptTid || bp.interruptThread) && !deferColdEntryAtProtectedEntry;
    const bool loaderBreakGateBlocked = bp.awaitingLoaderBreak && !deferColdEntryAtProtectedEntry;
    const bool nativeObligationInFlight = !bp.executionPage || bp.executionPage->WatchesImageWrites() || bp.retire || !bp.installed ||
        bp.pageAdvancing || bp.internalPageAdvance || bp.unobservedPageAdvance || bp.advancingImageWrite ||
        attachOrInterruptGateBlocked || loaderBreakGateBlocked || bp.interruptRequested ||
        bp.initialEntryPatched || bp.initialEntryProtectionOwned || bp.initialEntryFlushPending ||
        bp.initialEntryRewindPending || bp.retryEventContext || stepSubmitting_ || step_.Running() ||
        step_.HasResources() || step_.PageTrapOwned() || armedPauseHistory_.Pending() ||
        failedContinueSerial_ == eventSerial_ || anyScopeSuspendOwned;
    if (nativeObligationInFlight) {
        NativeDeferredExecutionRejection rejection;
        rejection.event = {owner_.backendInstanceId, eventSerial_};
        rejection.coldInitialEntry = coldInitialEntry;
        rejection.coldEntryExceptionApplied = deferColdEntryAtProtectedEntry;
        rejection.executionPageMissing = !bp.executionPage;
        rejection.watchesImageWrites = bp.executionPage && bp.executionPage->WatchesImageWrites();
        rejection.retiring = bp.retire;
        rejection.notInstalled = !bp.installed;
        rejection.pageAdvancing = bp.pageAdvancing;
        rejection.internalPageAdvance = bp.internalPageAdvance;
        rejection.unobservedPageAdvance = bp.unobservedPageAdvance;
        rejection.advancingImageWrite = bp.advancingImageWrite.has_value();
        rejection.awaitingAttachBreak = bp.awaitingAttachBreak;
        rejection.interruptTidPresent = bp.interruptTid != 0;
        rejection.interruptThreadPresent = static_cast<bool>(bp.interruptThread);
        rejection.attachOrInterruptGateBlocked = attachOrInterruptGateBlocked;
        rejection.awaitingLoaderBreak = bp.awaitingLoaderBreak;
        rejection.loaderBreakGateBlocked = loaderBreakGateBlocked;
        rejection.interruptRequested = bp.interruptRequested;
        rejection.initialEntryPatched = bp.initialEntryPatched;
        rejection.initialEntryProtectionOwned = bp.initialEntryProtectionOwned;
        rejection.initialEntryFlushPending = bp.initialEntryFlushPending;
        rejection.initialEntryRewindPending = bp.initialEntryRewindPending;
        rejection.retryEventContext = bp.retryEventContext;
        rejection.stepSubmitting = stepSubmitting_;
        rejection.stepRunning = step_.Running();
        rejection.stepHasResources = step_.HasResources();
        rejection.stepPageTrapOwned = step_.PageTrapOwned();
        rejection.armedPausePending = armedPauseHistory_.Pending();
        rejection.currentEventContinueFailed = failedContinueSerial_ == eventSerial_;
        rejection.anyScopeSuspendOwned = anyScopeSuspendOwned;
        if (latest_ && latest_->hitEventSerial == eventSerial_)
            latest_->deferredExecutionRejection = rejection;
        auto result = Reject({"defer-execution-native-obligation-in-flight", ERROR_BUSY}, LedgerResult::InvalidTransition);
        result.deferredExecutionRejection = rejection;
        return result;
    }
    const auto& stop = *current.responsibility;
    const auto selected = std::find_if(current.frozenThreads.begin(), current.frozenThreads.end(), [&](const auto& member) {
        return member.tid == event_->dwThreadId && member.identity == stop.actualEventThread &&
            member.creationTime && member.creationTime >= current.processCreationTime;
    });
    const auto slot = bp.slots.find(event_->dwThreadId);
    if (selected == current.frozenThreads.end() || slot == bp.slots.end() ||
        event_->dwProcessId != current.pid || eventSerial_ != stop.event.serial ||
        current.pending->exceptionThreadCreationTime != selected->creationTime ||
        deferred_.HasThread(current.pid, selected->tid, selected->creationTime))
        return Reject({"defer-execution-thread-unverified", ERROR_INVALID_DATA}, LedgerResult::IdentityMismatch);
    if (const auto error = CheckProcessIdentity(process_.Get(), bp.request.target); error)
        return Reject(error, LedgerResult::IdentityMismatch);
    FILETIME created{}, exited{}, kernel{}, user{};
    const auto thread = slot->second.thread.Get();
    if (GetThreadId(thread) != selected->tid || GetProcessIdOfThread(thread) != current.pid ||
        !GetThreadTimes(thread, &created, &exited, &kernel, &user) || FileTime(created) != selected->creationTime ||
        WaitForSingleObject(thread, 0) != WAIT_TIMEOUT)
        return Reject({"defer-execution-original-thread-mismatch", ERROR_INVALID_DATA}, LedgerResult::IdentityMismatch);
    CONTEXT context{};
    context.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(thread, &context)) return Reject(WinError("defer-execution-read-context"), LedgerResult::InvalidEvidence);
    const auto verifiedRip = InstructionPointer(context);
    if ((context.EFlags & 0x100) || verifiedRip != rip || verifiedRip != current.breakpointHit->address ||
        !NativeExecutionAddressInBinding(bp.binding, verifiedRip, selected->tid, selected->creationTime) || !bp.executionPage->IsExecuteFault(*event_, verifiedRip))
        return Reject({"defer-execution-not-owned-nx-enter-attempt", ERROR_INVALID_DATA}, LedgerResult::InvalidEvidence);
    if (const auto error = bp.executionPage->VerifyFaultSpan(process_.Get(), *event_, verifiedRip))
        return Reject({"defer-execution-verify-nx-pages", error}, LedgerResult::InvalidEvidence);
    MEMORY_BASIC_INFORMATION region{};
    const auto fault = event_->u.Exception.ExceptionRecord.ExceptionInformation[1];
    if (VirtualQueryEx(process_.Get(), reinterpret_cast<const void*>(fault), &region, sizeof(region)) != sizeof(region))
        return Reject(WinError("defer-execution-query-nx"), LedgerResult::InvalidEvidence);
    const auto protect = region.Protect & 0xff;
    if (region.State != MEM_COMMIT || (region.Protect & PAGE_GUARD) || protect == PAGE_EXECUTE ||
        protect == PAGE_EXECUTE_READ || protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY)
        return Reject({"defer-execution-page-is-not-nx", ERROR_INVALID_DATA}, LedgerResult::InvalidEvidence);

    NativeDeferredExecutionKey key{owner_, stop.event, *selected, current.pid, current.processCreationTime,
        stop.groupId, stop.stopId, bp.binding.requestId, bp.binding.imageBindingRevision,
        current.group->membershipRevision, verifiedRip};
    // 原ledger的Continued仅记录ContinueDebugEvent调用成功；独立回执明确实际处置为REPLY_LATER。
    // ownerCleanup绕开用户continue/N序列，仍完整核验原owner/event/stop/revision。
    ReleaseRequest release{owner_, stop.groupId, stop.stopId, stop.event,
        "defer/" + std::to_string(eventSerial_) + "/" + std::to_string(current.group->stateRevision), current.group->stateRevision};
    auto& entry = deferred_.Prepare(std::move(key), thread, *event_);
    if (!entry.thread) return Reject({entry.receipt.stage, entry.receipt.win32Error}, LedgerResult::InvalidEvidence);
    const auto decision = ledger_.BeginRelease(release, true); // 所有账节点先分配，再获取挂起债。
    if (!decision.effect) {
        deferred_.Failed(entry, {"defer-execution-ledger-rejected", ERROR_INVALID_DATA});
        return Reject({"defer-execution-ledger-rejected", ERROR_INVALID_DATA}, decision.result);
    }
    if (const auto error = deferred_.Suspend(entry); error) {
        const auto recorded = ledger_.RecordReleaseReceipt(*decision.effect, {ReleaseResult::StillPending, error.code});
        if (recorded != LedgerResult::Applied) RequireRecovery({"defer-execution-record-suspend-failure", ERROR_INVALID_DATA});
        return Reject(error, recorded);
    }
    // 此处直接执行同一原debug线程的Continue；先保存结果及回滚债，再进入可能分配诊断对象的恢复器。
    // 不经过PrepareBreakpointResume/ApplyContinue，不写X或TF，也不把它记为应用handled。
    CertifyStackInstructionContinue();
    const bool continued = ContinueEvent(DBG_REPLY_LATER) != FALSE;
    const auto continueFailure = continued ? NativeError{} : WinError("defer-execution-reply-later-failed");
    const auto continueError = continueFailure.code;
    NativeError rollbackError;
    if (continued) {
        deferred_.Deferred(entry);
        event_.reset();
    }
    else {
        InvalidateStackInstructionFacts(NativeStackGap::UncontrolledContinue, true); // REPLY_LATER失败同样使原事件链及v2帧账失效。
        failedContinueSerial_ = eventSerial_; // 系统无独立回读证明，禁止对同事件再次Continue。
        deferred_.Failed(entry, continueFailure);
        rollbackError = deferred_.Release(entry, true);
    }
    const auto recorded = ledger_.RecordReleaseReceipt(*decision.effect, continued ?
        ReleaseReceipt{ReleaseResult::Continued, std::nullopt} : ReleaseReceipt{ReleaseResult::Indeterminate, continueError});
    if (!continued) {
        RequireRecovery(continueFailure); // 首Continue失败不被后续Resume失败替换。
        if (rollbackError) RequireRecovery(rollbackError);
    }
    if (recorded != LedgerResult::Applied) RequireRecovery({"defer-execution-record-reply-later", ERROR_INVALID_DATA});
    else if (continued) {
        latest_->status = NativeControlStatus::Released; // 旧event已交还系统，绝不保留当前Held假象。
        latest_->outcome = {"execution-event-deferred", ERROR_SUCCESS};
        bp.binding.state = NativeBreakpointState::Armed;
        bp.binding.stage = "execution-pages-armed-event-deferred";
        bp.cleanupDisposition.reset();
    }
    return Query({});
}

NativeControlResult NativeDebugOwner::Impl::ResumeDeferredExecution(const NativeDeferredExecutionKey& key) {
    if (targetMachine_ == IMAGE_FILE_MACHINE_I386)
        return Reject({"wow64-exception-observation-only", ERROR_NOT_SUPPORTED}, LedgerResult::InvalidTransition);
    if (key.owner != owner_) return Reject({"resume-deferred-foreign-owner", ERROR_INVALID_DATA}, LedgerResult::IdentityMismatch);
    auto* entry = deferred_.Find(key);
    if (!entry) return Reject({"resume-deferred-key-not-found", ERROR_NOT_FOUND}, LedgerResult::ReplayExpired);
    if (const auto error = deferred_.Release(*entry); error) RequireRecovery(error);
    auto result = Query({});
    result.deferredExecution = entry->receipt; // 精确本项，不借另一线程最近回执。
    return result;
}

NativeControlResult NativeDebugOwner::Impl::Release(const ReleaseRequest& request, bool recover, bool internal) {
    const auto rejectRelease = [&](NativeError error, LedgerResult reason) {
        auto result = Reject(error, reason);
        result.releaseRequestId.reset();
        result.release.reset();
        return result;
    };
    if (!stepSubmitting_ && stepHistory_.contains(request.requestId)) {
        return rejectRelease({"release-id-belongs-to-step", ERROR_INVALID_PARAMETER}, LedgerResult::Conflict);
    }
    if (!internal && request.requestId.starts_with(kClosePrefix)) {
        return rejectRelease({"reserved-release-request-id", ERROR_INVALID_PARAMETER}, LedgerResult::InvalidEvidence);
    }
    const auto old = ledger_.QueryRelease(request.requestId, request.groupId);
    if (!internal && latest_ && latest_->debugThreadEntry && !latest_->debugThreadEntryArchived &&
        latest_->groupId == request.groupId && latest_->debugThreadEntry->event == request.event)
        return rejectRelease({"debug-thread-create-archive-ack-required", ERROR_IO_PENDING}, LedgerResult::InvalidTransition);
    if (recover && !old) {
        return rejectRelease({"recover-requires-original-release-request", ERROR_NOT_FOUND}, LedgerResult::InvalidEvidence);
    }
    const auto decision = ledger_.BeginRelease(request, internal);
    if (decision.result == LedgerResult::Duplicate) {
        auto result = Query(request.groupId);
        result.ledgerResult = decision.result;
        result.releaseRequestId = request.requestId;
        result.release = old;
        if (recover && detachFailed_ && attached_ && !event_ && latest_ && latest_->groupId == request.groupId &&
            latest_->lastReleaseRequestId == request.requestId && result.release && result.release->receipt &&
            result.release->receipt->result == ReleaseResult::Continued) {
            Detach();
            result = Query(request.groupId);
            result.ledgerResult = decision.result;
            result.releaseRequestId = request.requestId;
            result.release = old;
        }
        return result;
    }
    if (!decision.effect) {
        if (decision.result == LedgerResult::ReplayExpired) {
            return rejectRelease({"release-replay-expired", ERROR_NOT_FOUND}, decision.result);
        }
        if (decision.result == LedgerResult::ReadbackRequired) {
            auto result = Query(request.groupId);
            if (result.responsibility && result.responsibility->lastRequestId) {
                result = Query(request.groupId, *result.responsibility->lastRequestId);
            }
            result.ledgerResult = decision.result;
            return result;
        }
        if (decision.result == LedgerResult::Historical) {
            // A racing Close or Continue may have released this exact group. Read its winning receipt.
            auto result = Query(request.groupId);
            result.status = NativeControlStatus::Rejected;
            result.stage = "release-authorization-rejected";
            result.win32Error = ERROR_INVALID_PARAMETER;
            result.ledgerResult = decision.result;
            return result;
        }
        return rejectRelease({"release-authorization-rejected", ERROR_INVALID_PARAMETER}, decision.result);
    }
    const auto& attempt = *decision.effect;
    if (latest_) { latest_->lastReleaseRequestId = request.requestId; }
    const bool isBreakpoint = latest_ && (latest_->breakpointException || latest_->debugThreadEntry ||
        latest_->hit.has_value() || latest_->stepStop || latest_->manualPause);
    if (!internal && isBreakpoint && latest_->imageWrite && !latest_->imageWrite->completed &&
        !latest_->imageWrite->advanceSupported) {
        // 已确认指令无法安全解码时保留原事件；记录本次未调用Continue的可重试回执，不污染owner恢复状态。
        const auto recorded = ledger_.RecordReleaseReceipt(attempt, {ReleaseResult::StillPending, ERROR_NOT_SUPPORTED});
        if (recorded != LedgerResult::Applied) {
            RequireRecovery({"record-unsupported-image-write-release", ERROR_INVALID_DATA});
        } else {
            latest_->status = NativeControlStatus::Held;
            latest_->outcome = {"image-write-advance-unsupported", ERROR_NOT_SUPPORTED};
        }
        auto result = Query(request.groupId);
        result.ledgerResult = decision.result;
        return result;
    }
    const DWORD expectedEvent = latest_ && latest_->debugThreadEntry ? CREATE_THREAD_DEBUG_EVENT :
        isBreakpoint ? EXCEPTION_DEBUG_EVENT : CREATE_PROCESS_DEBUG_EVENT;
    if (!event_ || !latest_ || event_->dwDebugEventCode != expectedEvent || eventSerial_ != request.event.serial ||
        event_->dwProcessId != latest_->request.pid || failedContinueSerial_ == eventSerial_) {
        const NativeError error{"release-native-event-unverified", ERROR_INVALID_DATA};
        (void)ledger_.RecordReleaseReceipt(attempt, {ReleaseResult::Indeterminate, error.code});
        if (latest_) { RequireRecovery(error); }
    } else {
        if (isBreakpoint) {
            if (const auto error = PrepareBreakpointResume(); error) {
                // 尚未调用 ContinueDebugEvent；确切事件仍在本线程，允许用新修订重试。
                const auto recorded = ledger_.RecordReleaseReceipt(attempt, {ReleaseResult::StillPending, error.code});
                if (recorded == LedgerResult::Applied && breakpoint_->request.selectedStack && error.code == ERROR_IO_PENDING) {
                    latest_->status = NativeControlStatus::Held; latest_->outcome = error;
                } else RequireRecovery(recorded == LedgerResult::Applied ? error :
                    NativeError{"record-native-release-receipt", ERROR_INVALID_DATA});
                auto result = Query(request.groupId);
                result.ledgerResult = decision.result;
                return result;
            }
        }
        std::shared_ptr<NativeDebugThreadContinue> createResult;
        if (latest_->debugThreadEntry) {
            // 分配/复制先于原系统调用；前置拒绝不会发布called事实，也不执行第二次Continue。
            try {
                createResult = std::make_shared<NativeDebugThreadContinue>();
                createResult->release = attempt;
                createResult->source = *latest_->debugThreadEntry;
                createResult->processInstanceId = latest_->processInstanceId;
                createResult->pid = latest_->request.pid;
                createResult->processCreationTime = latest_->request.processCreationTime;
                createResult->disposition = latest_->continuation;
                createResult->sourceAcknowledged = latest_->debugThreadEntryArchived;
                createResult->qpcFrequency = latest_->timing.qpcFrequency;
            } catch (const std::bad_alloc&) {
                (void)ledger_.RecordReleaseReceipt(attempt, {ReleaseResult::StillPending, ERROR_OUTOFMEMORY});
                RequireRecovery({"debug-thread-continue-receipt-allocation", ERROR_OUTOFMEMORY});
                return Query(request.groupId); // 系统调用未发生，原事件/恢复债仍在。
            }
        }
        const DWORD disposition = request.exceptionDisposition == ExceptionDisposition::Handled ? DBG_CONTINUE :
            request.exceptionDisposition == ExceptionDisposition::Unhandled ? DBG_EXCEPTION_NOT_HANDLED : latest_->continuation;
        const auto continued = ApplyContinue(disposition, createResult, &attempt);
        if (continued || failedContinueSerial_ == request.event.serial)
        {
            latest_->timing.continueReturnedQpc = createResult && createResult->called ? createResult->returnedQpc : ReadQpc();
        }
        // 原系统调用失败才把同一事件标为不确定；ApplyContinue 的前置校验拒绝尚未调用系统。
        // 此时原事件仍在本 owner 线程，保留可重试责任，使 Close 能归还 TF、页保护和挂起债。
        const bool stillPending = !continued && event_ && failedContinueSerial_ != request.event.serial &&
            eventSerial_ == request.event.serial && event_->dwProcessId == latest_->request.pid;
        const ReleaseReceipt receipt = continued ? ReleaseReceipt{ReleaseResult::Continued, std::nullopt} :
            ReleaseReceipt{stillPending ? ReleaseResult::StillPending : ReleaseResult::Indeterminate,
                latest_->outcome.code};
        const auto recorded = ledger_.RecordReleaseReceipt(attempt, receipt);
        if (recorded != LedgerResult::Applied) {
            RequireRecovery({"record-native-release-receipt", ERROR_INVALID_DATA});
        } else if (continued) {
            latest_->status = NativeControlStatus::Released;
            latest_->outcome = {"continue-debug-event", ERROR_SUCCESS};
            if (!isBreakpoint || breakpoint_->retire) {
                Detach();
            } else {
                const bool waiting = breakpoint_->binding.waitingForModule && !breakpoint_->installed;
                breakpoint_->binding.state = waiting ? NativeBreakpointState::Installing : NativeBreakpointState::Armed;
                breakpoint_->binding.stage = waiting ? "execution-breakpoint-waiting-for-module" :
                    breakpoint_->binding.imageWritePages ? "image-write-pages-armed" :
                    breakpoint_->binding.writeWatchBytes ? "data-write-breakpoint-armed" : "execution-breakpoint-armed";
                breakpoint_->binding.win32Error = ERROR_SUCCESS;
            }
        }
    }
    auto result = Query(request.groupId);
    result.ledgerResult = decision.result;
    return result;
}

void NativeDebugOwner::Impl::Detach() {
    if (!attached_ || event_ || (cold_ && cold_->HasObligations()) || step_.Running() || step_.HasResources() || deferred_.HasObligations() || ledger_.UnresolvedNativeResponsibility()) { return; }
    if (breakpoint_ && (!breakpoint_->slots.empty() || !breakpoint_->imageEntries.empty() || breakpoint_->awaitingAttachBreak ||
        breakpoint_->interruptTid || breakpoint_->interruptRequested || breakpoint_->interruptThread ||
        (breakpoint_->executionPage && breakpoint_->executionPage->OwnsProtection()))) { return; }
    if (!DebugActiveProcessStop(latest_->request.pid)) {
        const auto error = WinError("debug-active-process-stop");
        detachFailed_ = true;
        RequireRecovery(error);
        return;
    }
    latest_->retirement = NativeRetirementReceipt{NativeRetirementKind::Detached, owner_, std::nullopt, std::nullopt};
    if (breakpoint_ && breakpoint_->retire) {
        Complete(!breakpoint_->installed && breakpoint_->retirement ? NativeControlStatus::Rejected : NativeControlStatus::Detached,
            breakpoint_->retirement);
    } else if (killOnExitError_) {
        Complete(NativeControlStatus::Rejected, killOnExitError_);
    } else if (latest_->status == NativeControlStatus::Rejected) {
        Complete(NativeControlStatus::Rejected, latest_->outcome);
    } else {
        Complete(NativeControlStatus::Detached, {"debug-active-process-stop", ERROR_SUCCESS});
    }
}

void NativeDebugOwner::Impl::ContinueExitEvent(DWORD exitCode) {
    RetireSelectedStack({"selected-stack-original-process-exit", ERROR_SUCCESS}); // 仅冻结事实，不新增恢复动作。
    (void)RecordImageWriteContinuity(NativeImageWriteContinuityKind::ProcessExited, "image-follow-original-process-exited");
    InvalidateStackInstructionFacts(NativeStackGap::ProcessExit, true);
    const NativeEventKey key{owner_.backendInstanceId, eventSerial_};
    if (const auto error = RestoreStep(true); error) { RequireRecovery(error); return; }
    if (!ApplyContinue(DBG_CONTINUE)) { return; }
    latest_->retirement = NativeRetirementReceipt{NativeRetirementKind::ExitEventContinued, owner_, key, exitCode};
    Complete(NativeControlStatus::Ended, {"exit-process-event-continued", ERROR_SUCCESS});
}

void NativeDebugOwner::Impl::Complete(NativeControlStatus status, NativeError outcome) {
    exceptionThread_.Reset(); // 实际脱离/退出后无同事件采样资格，不保留多余查询副本。
    InvalidateStackInstructionFacts(status == NativeControlStatus::Ended ? NativeStackGap::ProcessExit : NativeStackGap::IntervalBroken, true);
    stackSession_.Reset(); // 真正脱离/退出后立即释放全部符号资源，历史只保留有界值快照。
    armedPauseHistory_.Complete(status == NativeControlStatus::Ended ? NativeArmedPauseState::Ended : NativeArmedPauseState::Cancelled,
        status == NativeControlStatus::Ended ? "armed-pause-process-ended" : "armed-pause-owner-detached", outcome.code);
    // Successful detach or a continued EXIT_PROCESS event is authoritative for the
    // attachment. Neither a signaled handle nor thread exit on its own clears it.
    attached_ = false;
    if (cold_) {
        if (status == NativeControlStatus::Ended) cold_->RetireOnProcessExit();
        else if (!cold_->HasObligations()) cold_->BoundaryUnavailable(ERROR_NOT_SUPPORTED);
    }
    coldThread_.Reset();
    detachFailed_ = false;
    if (!ledger_.CanRetireLedger()) {
        for (const auto& member : members_) {
            const auto evidence = WaitForSingleObject(member.handle.Get(), 0) == WAIT_OBJECT_0
                ? MemberEvidence::Exited : MemberEvidence::NoOwnedHold;
            (void)ledger_.ObserveMember(latest_->groupId, member.member.identity, evidence);
        }
        (void)ledger_.SealMembership(latest_->groupId);
        (void)ledger_.ConfirmNoNativeEvent(latest_->groupId);
    }
    latest_->status = status;
    latest_->outcome = outcome;
    if (breakpoint_) {
        // Detach is gated on an empty slot and interrupt set. A continued process exit also retires them.
        if (breakpoint_->executionPage && status == NativeControlStatus::Ended) breakpoint_->executionPage->ProcessExited();
        if (status == NativeControlStatus::Ended) {
            breakpoint_->initialEntryPatched = false; // 真实进程退出结清地址空间中的字节/保护责任。
            breakpoint_->initialEntryProtectionOwned = false;
            breakpoint_->initialEntryFlushPending = false;
            breakpoint_->initialEntryRewindPending = false;
        }
        if (status == NativeControlStatus::Ended)
            for (const auto& [tid, slot] : breakpoint_->slots) { (void)slot; RecordSelectedExitedThread(tid, "debug-exit-process-event"); }
        breakpoint_->slots.clear();
        breakpoint_->imageEntries.clear();
        for (auto& [id, original] : breakpoint_->observationImageEntries) { (void)id;
            original.file.Reset(); original.retired = true; } // 实际退出/脱离已结清原责任。
        // 实际脱离已核无债；真实进程退出结清全部强线程槽。
        breakpoint_->imageIdentity.Reset(); // 真实绑定已清退，历史查询只保留实测散列，不锁住映像文件。
        breakpoint_->waitingModuleFile.Reset();
        breakpoint_->awaitingAttachBreak = false;
        breakpoint_->interruptTid = 0;
        breakpoint_->interruptThread.Reset();
        breakpoint_->interruptBaseline.clear();
        breakpoint_->initialLoaderThread.Reset();
        breakpoint_->awaitingLoaderBreak = false;
        breakpoint_->initialEntryBootstrap = false;
        breakpoint_->interruptRequested = false;
        breakpoint_->cleanupDisposition.reset();
        breakpoint_->retryEventContext = false;
        auto& binding = breakpoint_->binding;
        binding.state = status == NativeControlStatus::Rejected ? NativeBreakpointState::Rejected : NativeBreakpointState::Retired;
        binding.stage = outcome.stage;
        binding.win32Error = outcome.code;
        binding.enrolledThreads = 0;
        // A retired breakpoint binding cannot reattach. Its historical queries need no process handle.
        process_.Reset();
    }
    // Restore失败及重试仍在原executionPage；真实退出先ProcessExited再关闭来源。
    // 不reset该页账：ReadImageLoadSource在原owner串行快照中复制全部最终尝试，
    // 既有退休session先读取成功才销毁owner，分配失败仍可从同一账重读。
    if (imageLoads_) imageLoads_->Close();
    members_.clear();
    if (!ledger_.CanRetireLedger()) {
        RequireRecovery({"native-event-ledger-unresolved", ERROR_INVALID_DATA});
    }
    if (breakpoint_ && breakpoint_->request.selectedStack && !selectedEvidenceComplete_ && IsClean()) {
        try {
            auto record = ReserveSelectedEvidence("complete");
            if (record) { record->cleanupComplete = true; selectedEvidenceComplete_ = true; }
            else selectedEvidenceIncomplete_ = true;
        } catch (...) { selectedEvidenceIncomplete_ = true; }
    }
}

NativeControlResult NativeDebugOwner::Impl::Close() {
    if (latest_ && latest_->debugThreadEntry && !latest_->debugThreadEntryArchived && event_ &&
        latest_->debugThreadEntry->event.serial == eventSerial_) debugThreadEntryIncomplete_ = true;
    closing_ = true;
    if (cold_) cold_->CancelPending(ERROR_OPERATION_ABORTED);
    if (const auto error = deferred_.ReleaseAll(); error) {
        RequireRecovery(error); // 显式逐原句柄归还，失败留原债；不提前恢复页或脱离。
        return Query({});
    }
    armedPauseHistory_.Complete(NativeArmedPauseState::Cancelled, "armed-pause-owner-closing", ERROR_CANCELLED);
    if (step_.Running()) step_.RequestCancel();
    if (breakpoint_ && attached_ && !breakpoint_->retire) { RetireBreakpoint({"breakpoint-close-requested", ERROR_SUCCESS}); }
    if (const auto responsibility = ledger_.UnresolvedNativeResponsibility(); responsibility &&
        (responsibility->state == EventState::Held || responsibility->state == EventState::Retryable)) {
        const auto group = ledger_.Query(responsibility->groupId);
        if (!group) {
            RequireRecovery({"close-stop-group-unavailable", ERROR_INVALID_DATA});
            return Query({});
        }
        const auto released = Release({owner_, responsibility->groupId, responsibility->stopId, responsibility->event,
            std::string(kClosePrefix) + responsibility->groupId + "/" + std::to_string(group->stateRevision), group->stateRevision},
            false, true);
        if (released.status == NativeControlStatus::Rejected && !released.clean) {
            RequireRecovery({released.stage, released.win32Error});
        }
        auto result = Query({});
        result.ledgerResult = released.ledgerResult;
        return result;
    }
    if (breakpoint_ && attached_) { RequestBreakpointClose(); }
    else if (attached_ && !event_) { Detach(); }
    return Query({});
}

NativeDebugOwner::NativeDebugOwner(OwnerIdentity identity, HANDLE publicationEvent)
    : impl_(std::make_unique<Impl>(std::move(identity), publicationEvent)) {}
NativeDebugOwner::~NativeDebugOwner() = default;

NativeControlResult NativeDebugOwner::Pause(const NativePauseRequest& request) {
    return impl_->Invoke([&] { return impl_->Pause(request); });
}

NativeControlResult NativeDebugOwner::PauseArmed(const OwnerIdentity& owner, const NativePauseRequest& request,
    const NativeImageProtectionRequest* protection) {
    return impl_->Invoke([&] { return impl_->PauseArmed(owner, request, protection); });
}

NativeControlResult NativeDebugOwner::QueryArmedPause(std::string_view requestId) {
    return impl_->Invoke([&] { return impl_->QueryArmedPause(requestId); }, false);
}

NativeControlResult NativeDebugOwner::ArmBreakpoint(const NativeBreakpointRequest& request) {
    auto normalized = request; // Qt文件选择器和CLI都可提供正斜线；准入及幂等使用同一DOS路径表示。
    std::replace(normalized.modulePath.begin(), normalized.modulePath.end(), L'/', L'\\');
    return impl_->Invoke([&] { return impl_->ArmBreakpoint(normalized); });
}

NativeControlResult NativeDebugOwner::SetThreadTracking(const OwnerIdentity& owner, std::uint32_t tid,
    std::uint64_t creation, bool tracking) {
    return impl_->Invoke([&] { return impl_->SetThreadTracking(owner, tid, creation, tracking); });
}

std::uint32_t NativeDebugOwner::RegisterAgentLoaderThread(const OwnerIdentity& owner, std::uintptr_t process, std::uintptr_t thread)
{
    return impl_->Invoke([&] { return impl_->RegisterAgentLoaderThread(owner,
        reinterpret_cast<HANDLE>(process), reinterpret_cast<HANDLE>(thread)); });
}

NativeControlResult NativeDebugOwner::BindObservationImageSite(const OwnerIdentity& owner, const NativeObservationImageSiteRequest& request)
{
    return impl_->Invoke([&] { return impl_->BindObservationImageSite(owner, request); });
}
NativeControlResult NativeDebugOwner::RetireObservationImageSite(const OwnerIdentity& owner, std::string_view requestId)
{
    return impl_->Invoke([&] { return impl_->RetireObservationImageSite(owner, requestId); });
}

// 输入调用方冻结的follow请求，在原调试线程串行运行；返回原转换结果或精确恢复责任。
NativeControlResult NativeDebugOwner::FollowPrivateExecution(const NativeExecutionFollowRequest& request)
{
    return impl_->Invoke([&] { return impl_->FollowPrivateExecution(request); });
}

// 映像转换与原私有转换共享调试线程和停止账，调用本身不继续目标。
NativeControlResult NativeDebugOwner::FollowImageExecution(const NativeImageExecutionRequest& request)
{
    return impl_->Invoke([&] { return impl_->FollowImageExecution(request); });
}

NativeControlResult NativeDebugOwner::Query(std::string_view groupId, std::string_view releaseRequestId) {
    return impl_->Invoke([&] { return impl_->Query(groupId, releaseRequestId); }, false);
}

NativeControlPublication NativeDebugOwner::ReadPublishedControl() const noexcept {
    return impl_->ReadPublishedControl();
}

bool NativeDebugOwner::RetainReleaseReadback(const OwnerIdentity& owner, std::string_view groupId,
    const NativeEventKey& event) {
    return impl_->Invoke([&] { return impl_->RetainReleaseReadback(owner, groupId, event); });
}

bool NativeDebugOwner::AcknowledgeReleaseReadback(const OwnerIdentity& owner, std::string_view groupId) {
    return impl_->Invoke([&] { return impl_->AcknowledgeReleaseReadback(owner, groupId); });
}

// 非控制查询沿既有Invoke串行执行；原debug线程结束后仍可读取冻结事实。
NativeExceptionBatch NativeDebugOwner::ReadExceptionRecords()
{
    return impl_->Invoke([&] { return impl_->ReadExceptionRecords(); }, false);
}

NativeExceptionCoverageSnapshot NativeDebugOwner::ReadExceptionCoverage()
{
    return impl_->Invoke([&] { return impl_->ReadExceptionCoverage(); }, false);
}

std::shared_ptr<const NativeImageLoadEvidence> NativeDebugOwner::ReadImageLoadSource()
{
    return impl_->Invoke([&] { return impl_->ReadImageLoadSource(); }, false);
}

// 输入原owner及精确记录键；显式前置归档策略的原Observation ACK会在owner线程归还同一应用异常。
bool NativeDebugOwner::AcknowledgeExceptionRecord(const OwnerIdentity& owner, const NativeExceptionRecordKey& key)
{
    return impl_->Invoke([&] { return impl_->AcknowledgeExceptionRecord(owner, key); });
}

NativeStackInstructionBatch NativeDebugOwner::ReadStackInstructionRecords() {
    return impl_->Invoke([&] { return impl_->ReadStackInstructionRecords(); }, false);
}

NativeSelectedStackBatch NativeDebugOwner::ReadSelectedStackRecords() {
    return impl_->Invoke([&] { return impl_->ReadSelectedStackRecords(); });
}
NativeSelectedStackEvidenceBatch NativeDebugOwner::ReadSelectedStackEvidence() {
    return impl_->Invoke([&] { return impl_->ReadSelectedStackEvidence(); });
}
bool NativeDebugOwner::AcknowledgeSelectedStackEvidence(const OwnerIdentity& owner, std::uint64_t sequence) {
    return impl_->Invoke([&] { return impl_->AcknowledgeSelectedStackEvidence(owner, sequence); });
}
NativeSelectedStackAckResult NativeDebugOwner::AcknowledgeSelectedStackRecord(
    const NativeSelectedStackRecord& record, const NativeSelectedStackAckLocation& location) {
    return impl_->Invoke([&] { return impl_->AcknowledgeSelectedStackRecord(record, location); });
}
bool NativeDebugOwner::AcknowledgeSelectedStackRecord(const OwnerIdentity& owner, std::string_view lease, std::uint64_t sequence) {
    return impl_->Invoke([&] { return impl_->AcknowledgeSelectedStackRecord(owner, lease, sequence); });
}
NativeControlResult NativeDebugOwner::EndSelectedStackLease(const OwnerIdentity& owner, std::string_view lease) {
    return impl_->Invoke([&] { return impl_->EndSelectedStackLease(owner, lease); });
}

NativeStackInstructionCoverageSnapshot NativeDebugOwner::ReadStackInstructionCoverage() {
    return impl_->Invoke([&] { return impl_->ReadStackInstructionCoverage(); }, false);
}

bool NativeDebugOwner::AcknowledgeStackInstructionRecord(const OwnerIdentity& owner, const NativeStackInstructionRecordKey& key) {
    return impl_->Invoke([&] { return impl_->AcknowledgeStackInstructionRecord(owner, key); });
}

NativeControlResult NativeDebugOwner::AddPrivateExecutionRange(const NativeExecutionRangeRequest& request) {
    return impl_->Invoke([&] { return impl_->AddPrivateExecutionRange(request); });
}

bool NativeDebugOwner::Impl::AcknowledgeDebugThreadEntry(const OwnerIdentity& owner,
    const NativeControlResult& displayed) {
    const auto current = Snapshot(latest_);
    if (owner != owner_ || !NativeDebugThreadEntryHeld(current) || !NativeDebugThreadEntryHeld(displayed) ||
        current.debugThreadEntry != displayed.debugThreadEntry || current.group->groupId != displayed.group->groupId ||
        current.group->stateRevision != displayed.group->stateRevision ||
        current.group->membershipRevision != displayed.group->membershipRevision ||
        current.group->membershipSha256 != displayed.group->membershipSha256 || current.pending != displayed.pending ||
        current.responsibility->stopId != displayed.responsibility->stopId || !current.breakpoint || !displayed.breakpoint ||
        current.breakpoint->requestId != displayed.breakpoint->requestId ||
        current.breakpoint->executionRanges != displayed.breakpoint->executionRanges ||
        current.breakpoint->address != displayed.breakpoint->address || latest_->firstRecoveryFailure ||
        failedContinueSerial_ == eventSerial_) return false;
    latest_->debugThreadEntryArchived = true;
    return true;
}

bool NativeDebugOwner::AcknowledgeDebugThreadEntry(const OwnerIdentity& owner, const NativeControlResult& displayed) {
    return impl_->Invoke([&] { return impl_->AcknowledgeDebugThreadEntry(owner, displayed); });
}

NativeMappingCheckResult NativeDebugOwner::CheckMapping(const OwnerIdentity& owner,
    const NativeControlResult& displayed, NativeMappingSpan range, std::uint64_t generation) {
    return impl_->Invoke([&] { return impl_->CheckMapping(owner, displayed, range, generation); }, false);
}

NativeMappingLifecycleReceipt NativeDebugOwner::ObserveMappingLifecycle(const OwnerIdentity& owner,
    std::uint32_t sourcePid, std::uint64_t sourceCreation, std::uint64_t sessionIdentity,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) {
    return impl_->Invoke([&] { return impl_->ObserveMappingLifecycle(owner, sourcePid, sourceCreation, sessionIdentity, packet); });
}

// 将保护恢复提交到已有调试线程；调用方等待该次操作回执，不启动新的调试附加。
NativeControlResult NativeDebugOwner::RearmPrivateExecutionPages(const OwnerIdentity& owner,
    const NativeControlResult& displayedStop, const NativeImageProtectionRequest* protection) {
    return impl_->Invoke([&] { return impl_->RearmPrivateExecutionPages(owner, displayedStop, protection); });
}

NativeControlResult NativeDebugOwner::DeferExecution(const OwnerIdentity& owner, const NativeControlResult& displayedStop) {
    return impl_->Invoke([&] { return impl_->DeferExecution(owner, displayedStop); });
}

NativeControlResult NativeDebugOwner::ResumeDeferredExecution(const NativeDeferredExecutionKey& key) {
    return impl_->Invoke([&] { return impl_->ResumeDeferredExecution(key); });
}

NativeControlResult NativeDebugOwner::SubmitColdExecution(const NativeColdExecutionRequest& request) {
    return impl_->Invoke([&] { return impl_->SubmitColdExecution(request); });
}

NativeControlResult NativeDebugOwner::QueryColdExecution(const OwnerIdentity& owner, std::string_view requestId) {
    return impl_->Invoke([&] { return impl_->QueryColdExecution(owner, requestId); }, false);
}

NativeControlResult NativeDebugOwner::ReleaseColdExecutionBoundary(const NativeColdExecutionBoundaryToken& token) {
    return impl_->Invoke([&] { return impl_->ReleaseColdExecutionBoundary(token); });
}

NativeControlResult NativeDebugOwner::Continue(const ReleaseRequest& request) {
    return impl_->Invoke([&] { return impl_->Release(request, false); });
}

NativeControlResult NativeDebugOwner::Recover(const ReleaseRequest& request) {
    return impl_->Invoke([&] { return impl_->Release(request, true); });
}

NativeControlResult NativeDebugOwner::Step(const NativeStepRequest& request) {
    return impl_->Invoke([&] { return impl_->Step(request); });
}

NativeControlResult NativeDebugOwner::QueryStep(std::string_view requestId) {
    return impl_->Invoke([&] { return impl_->QueryStep(requestId); }, false);
}

NativeControlResult NativeDebugOwner::CancelStep(std::string_view requestId) {
    return impl_->Invoke([&] { return impl_->CancelStep(requestId); });
}

NativeControlResult NativeDebugOwner::Close() {
    impl_->CancelExceptionUnwind(); // 不等待owner队列才取消采样，原Close仍串行恢复/脱离。
    return impl_->Invoke([&] { return impl_->Close(); });
}

} // namespace ks::cli::behavior_analysis::control
