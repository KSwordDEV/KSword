#include "pch.h"
#include "ApiFiberObservation.h"
#include "ContextThunk.h"
#include "HookEngine.h"
#include "../core/MonitorCoverage.h"
#include <atomic>
#include <new>

namespace apimon {
namespace {
struct FiberRecord {
    ApiFiberFunctions functions{};
    FiberRecord* next = nullptr;
    LPVOID fiber = nullptr, parameter = nullptr;
    LPFIBER_START_ROUTINE start = nullptr;
    void* thunk = nullptr;
    std::uint64_t id = 0, operationId = 0, utc = 0;
    std::uint64_t session = 0;
    ApiCallbackTransferObservation creationSource{};
    ApiFiberOperation creationApi = ApiFiberOperation::Create;
    bool converted = false, firstEntry = false, deleteRequested = false, retired = false, ambiguous = false;
};
SRWLOCK fiberLock = SRWLOCK_INIT;
FiberRecord* fibers = nullptr;
std::atomic<std::uint64_t> nextFiberInstance{1};

std::uint64_t AllocateFiberInstance() noexcept
{
    auto value = nextFiberInstance.load(std::memory_order_relaxed);
    while (value && !nextFiberInstance.compare_exchange_weak(value, value + 1,
        std::memory_order_relaxed, std::memory_order_relaxed)) {}
    return value;
}
LPVOID CurrentFiber() noexcept
{
    return ::IsThreadAFiber() ? GetCurrentFiber() : nullptr; // SDK可能将GetCurrentFiber定义为宏。
}
struct FrozenCall {
    ApiCallbackTransferInput input{};
    ApiCallbackTransferObservation source{};
    std::uint64_t session = 0;
    LPVOID sourceFiber = nullptr;
};
static_assert(std::is_trivially_copyable_v<FrozenCall> && std::is_trivially_destructible_v<FrozenCall>);
FrozenCall FreezeCall(const ApiFiberFunctions& functions, DWORD error,
    LPFIBER_START_ROUTINE callback = nullptr) noexcept
{
    FrozenCall call{};
    call.input.entryLastError = error;
    call.input.callbackAddress = reinterpret_cast<std::uintptr_t>(callback);
    {
        const ScopedInlineHookInternalBypass bypass;
        call.session = CurrentMonitorSessionIdentity();
        FILETIME utc{};
        ::GetSystemTimePreciseAsFileTime(&utc);
        call.input.requestedUtc = (std::uint64_t(utc.dwHighDateTime) << 32) | utc.dwLowDateTime;
        LARGE_INTEGER qpc{};
        if (::QueryPerformanceCounter(&qpc) && qpc.QuadPart > 0) call.input.enterQpc = qpc.QuadPart;
        if (functions.nextOperationId) call.input.operationId = functions.nextOperationId();
        call.sourceFiber = CurrentFiber();
        call.source = ObserveApiCallbackTransfer(call.input);
    }
    ::SetLastError(error);
    return call;
}
struct Notification {
    const ApiFiberFunctions* functions = nullptr;
    ApiFiberEvent event{};
};
void NotifyWork(void* pointer) noexcept
{
    auto& notification = *static_cast<Notification*>(pointer);
    const auto& functions = *notification.functions;
    auto& event = notification.event;
    event.currentSession = CurrentMonitorSessionIdentity();
    event.sessionGap = !event.registrationSession || event.registrationSession != event.currentSession ||
        event.sourceSession != event.registrationSession;
    if (event.sessionGap) event.coverage = ApiFiberCoverage::RegistrationSessionGap;
    if (event.stage == ApiFiberStage::CallbackPreEntry) {
        if (functions.onFirstEntry) functions.onFirstEntry(event);
        // 原创建线程与实际entry线程独立；仅进程身份相同，不要求thread代次或创建时点相同。
        if (functions.onPreEntry && !event.sessionGap && event.registrationSource.currentPid &&
            event.registrationSource.currentPid == event.source.currentPid &&
            event.registrationSource.currentProcessCreation &&
            event.registrationSource.currentProcessCreation == event.source.currentProcessCreation &&
            event.registrationSource.currentTid && event.registrationSource.currentThreadCreation &&
            event.registrationSource.currentThreadCreation >= event.registrationSource.currentProcessCreation &&
            CurrentMonitorSessionIdentity() == event.registrationSession) {
            ApiCallbackPreEntryHandoffInput handoff{};
            if (TryBuildApiCallbackPreEntryHandoffInput(event.source, handoff) &&
                CurrentMonitorSessionIdentity() == event.registrationSession) functions.onPreEntry(handoff);
        }
    } else if (functions.onLifecycle) functions.onLifecycle(event);
}
void Notify(const ApiFiberFunctions& functions, const ApiFiberEvent& event) noexcept
{
    const DWORD error = ::GetLastError();
    Notification notification{&functions, event};
    if (functions.runObservation) functions.runObservation(&NotifyWork, &notification);
    ::SetLastError(error);
}
ApiFiberEvent MakeEvent(const FrozenCall& call, ApiFiberOperation operation) noexcept
{
    ApiFiberEvent event{};
    event.operation = operation;
    event.source = call.source;
    event.sourceSession = call.session;
    event.sourceFiber = call.sourceFiber;
    return event;
}
void SnapshotLocked(const FiberRecord& record, ApiFiberEvent& event) noexcept
{
    event.fiber = record.fiber;
    event.parameter = record.parameter;
    event.initialStart = record.start;
    event.firstEntryObserved = record.firstEntry;
    event.deleteRequested = record.deleteRequested;
    event.retired = record.retired;
    event.registrationSession = record.session;
    event.registrationSource = record.creationSource;
    event.instanceId = event.creationOperationId = event.creationUtc = 0;
    if (!record.ambiguous) {
        event.instanceId = record.id;
        event.creationOperationId = record.operationId;
        event.creationUtc = record.utc;
        event.coverage = record.converted ? ApiFiberCoverage::ConvertedThread
            : record.thunk ? ApiFiberCoverage::WrappedStartRoutine : ApiFiberCoverage::OriginalUnwrapped;
    } else event.coverage = ApiFiberCoverage::UnknownLifetime;
}
FiberRecord* FindLocked(LPVOID fiber) noexcept
{
    FiberRecord* found = nullptr;
    if (!fiber) return nullptr;
    for (auto* record = fibers; record; record = record->next) {
        if (record->fiber != fiber || record->retired) continue;
        if (record->ambiguous || found) return nullptr;
        found = record;
    }
    return found;
}
void BindLocked(FiberRecord& record, LPVOID fiber) noexcept
{
    if (!fiber) return;
    if (record.fiber && record.fiber != fiber) record.ambiguous = true;
    record.fiber = fiber;
    for (auto* other = fibers; other; other = other->next) {
        if (other != &record && !other->retired && other->fiber == fiber) {
            // 未观察到旧实例退役或正在删除/复用；不能静默将旧指针换成新身份。
            record.ambiguous = true;
            other->ambiguous = true;
        }
    }
}
void Publish(FiberRecord* record) noexcept
{
    ::AcquireSRWLockExclusive(&fiberLock);
    record->next = fibers;
    fibers = record;
    ::ReleaseSRWLockExclusive(&fiberLock);
}

bool SameStrongSource(const ApiCallbackTransferObservation& left,
    const ApiCallbackTransferObservation& right) noexcept
{
    return left.currentPid && left.currentTid && left.currentProcessCreation && left.currentThreadCreation &&
        left.currentPid == right.currentPid && left.currentTid == right.currentTid &&
        left.currentProcessCreation == right.currentProcessCreation &&
        left.currentThreadCreation == right.currentThreadCreation;
}
FiberRecord* FindForwardedStart(LPFIBER_START_ROUTINE start, const FrozenCall& call) noexcept
{
    if (!start) return nullptr;
    const ScopedInlineHookInternalBypass bypass;
    FiberRecord* found = nullptr;
    ::AcquireSRWLockShared(&fiberLock);
    for (auto* record = fibers; record; record = record->next) {
        if (!record->converted && !record->fiber && !record->retired && record->thunk &&
            record->thunk == reinterpret_cast<void*>(start) && SameStrongSource(record->creationSource, call.source)) {
            found = record; // 只复用本次尚未返回Create已传下去的真实thunk，不按用户start去重。
            break;
        }
    }
    ::ReleaseSRWLockShared(&fiberLock);
    return found;
}

VOID WINAPI FirstEntry(FiberRecord* record, LPVOID originalParameter)
{
    const DWORD error = ::GetLastError();
    const auto functions = record->functions;
    const auto call = FreezeCall(functions, error, record->start);
    auto event = MakeEvent(call, ApiFiberOperation::FirstEntry);
    {
        const ScopedInlineHookInternalBypass bypass;
        ::AcquireSRWLockExclusive(&fiberLock);
        BindLocked(*record, call.sourceFiber);
        record->firstEntry = true;
        SnapshotLocked(*record, event);
        ::ReleaseSRWLockExclusive(&fiberLock);
    }
    event.stage = ApiFiberStage::CallbackPreEntry;
    event.parameter = originalParameter;
    event.lastError = error;
    Notify(functions, event);
    ::SetLastError(error);
    // 不在原callback后做清理；其可以Switch、恢复CONTEXT、抛异常或直接退出线程。
    record->start(originalParameter);
}

FiberRecord* PrepareRecord(const ApiFiberFunctions& functions, const FrozenCall& call,
    LPFIBER_START_ROUTINE start, LPVOID parameter, bool converted, ApiFiberOperation creationApi) noexcept
{
    const ScopedInlineHookInternalBypass bypass;
    auto* record = new(std::nothrow) FiberRecord;
    if (!record) return nullptr;
    record->id = AllocateFiberInstance();
    if (!record->id) { delete record; return nullptr; }
    record->functions = functions;
    record->start = start;
    record->parameter = parameter;
    record->operationId = call.input.operationId;
    record->utc = call.input.requestedUtc;
    record->session = call.session;
    record->creationSource = call.source;
    record->creationApi = creationApi;
    record->converted = converted;
    if (!converted && start && functions.runObservation) {
        HMODULE pinned = nullptr;
        if (::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            reinterpret_cast<LPCWSTR>(&FirstEntry), &pinned) && pinned) {
            record->thunk = BuildContextThunk(record, reinterpret_cast<void*>(&FirstEntry), 1);
        }
    }
    Publish(record); // 即使创建失败也保留已发布thunk/context，绝不让在途entry悬空。
    return record;
}

LPVOID Convert(const ApiFiberFunctions& supplied, LPVOID parameter, DWORD flags, bool extended)
{
    const DWORD entryError = ::GetLastError();
    const auto functions = supplied;
    if ((extended && !functions.convertThreadEx) || (!extended && !functions.convertThread)) {
        ::SetLastError(ERROR_INVALID_FUNCTION); return nullptr;
    }
    if (IsInlineHookInternalBypassActive()) return extended
        ? functions.convertThreadEx(parameter, flags) : functions.convertThread(parameter);
    const auto call = FreezeCall(functions, entryError);
    ::SetLastError(entryError);
    const auto fiber = extended ? functions.convertThreadEx(parameter, flags) : functions.convertThread(parameter);
    const DWORD error = ::GetLastError();
    auto event = MakeEvent(call, extended ? ApiFiberOperation::ConvertThreadEx : ApiFiberOperation::ConvertThread);
    event.parameter = parameter;
    event.fiber = fiber;
    if (fiber) {
        FiberRecord* record = nullptr;
        {
            const ScopedInlineHookInternalBypass bypass;
            ::AcquireSRWLockShared(&fiberLock);
            auto* forwarded = FindLocked(fiber);
            // ConvertThreadToFiber原实现可调用Ex：真实成功返回同一对象，且内层请求在本次
            // 原调用窗口内、同参数/同强线程；复用该次转换，不将同址旧转换认领成新实例。
            if (!extended && forwarded && forwarded->converted &&
                forwarded->creationApi == ApiFiberOperation::ConvertThreadEx && forwarded->parameter == parameter &&
                call.input.requestedUtc && forwarded->utc >= call.input.requestedUtc &&
                call.input.enterQpc && forwarded->creationSource.enterQpc > call.input.enterQpc &&
                SameStrongSource(forwarded->creationSource, call.source)) record = forwarded;
            ::ReleaseSRWLockShared(&fiberLock);
        }
        if (!record) record = PrepareRecord(functions, call, nullptr, parameter, true,
            extended ? ApiFiberOperation::ConvertThreadEx : ApiFiberOperation::ConvertThread);
        if (record) {
            const ScopedInlineHookInternalBypass bypass;
            ::AcquireSRWLockExclusive(&fiberLock);
            BindLocked(*record, fiber);
            SnapshotLocked(*record, event);
            ::ReleaseSRWLockExclusive(&fiberLock);
        }
    }
    event.flags = flags;
    event.resultKnown = true;
    event.result = fiber != nullptr;
    event.lastError = error;
    Notify(functions, event);
    ::SetLastError(error);
    return fiber;
}

LPVOID Create(const ApiFiberFunctions& supplied, SIZE_T commit, SIZE_T reserve, DWORD flags,
    LPFIBER_START_ROUTINE start, LPVOID parameter, bool extended)
{
    const DWORD entryError = ::GetLastError();
    const auto functions = supplied;
    if ((extended && !functions.createEx) || (!extended && !functions.create)) {
        ::SetLastError(ERROR_INVALID_FUNCTION); return nullptr;
    }
    if (IsInlineHookInternalBypassActive()) return extended
        ? functions.createEx(commit, reserve, flags, start, parameter) : functions.create(commit, start, parameter);
    const auto call = FreezeCall(functions, entryError, start);
    auto* record = FindForwardedStart(start, call);
    if (!record) record = PrepareRecord(functions, call, start, parameter, false,
        extended ? ApiFiberOperation::CreateEx : ApiFiberOperation::Create);
    // 原parameter必须交给系统，不能换成record；否则GetFiberData()会改变业务语义。
    const auto replacement = record && record->thunk ? reinterpret_cast<LPFIBER_START_ROUTINE>(record->thunk) : start;
    ::SetLastError(entryError);
    const auto fiber = extended ? functions.createEx(commit, reserve, flags, replacement, parameter)
        : functions.create(commit, replacement, parameter);
    const DWORD error = ::GetLastError();
    auto event = MakeEvent(call, extended ? ApiFiberOperation::CreateEx : ApiFiberOperation::Create);
    event.fiber = fiber;
    event.initialStart = start;
    event.parameter = parameter;
    event.coverage = ApiFiberCoverage::OriginalUnwrapped;
    if (record) {
        const ScopedInlineHookInternalBypass bypass;
        ::AcquireSRWLockExclusive(&fiberLock);
        BindLocked(*record, fiber);
        if (!fiber) record->retired = true;
        SnapshotLocked(*record, event);
        ::ReleaseSRWLockExclusive(&fiberLock);
    }
    event.stackCommit = commit;
    event.stackReserve = reserve;
    event.flags = flags;
    event.resultKnown = true;
    event.result = fiber != nullptr;
    event.lastError = error;
    Notify(functions, event);
    ::SetLastError(error);
    return fiber;
}

void Transfer(const ApiFiberFunctions& supplied, LPVOID fiber, bool deleting)
{
    const DWORD entryError = ::GetLastError();
    const auto functions = supplied;
    const auto original = deleting ? functions.deleteFiber : functions.switchTo;
    if (!original) { ::SetLastError(ERROR_INVALID_FUNCTION); return; }
    if (IsInlineHookInternalBypassActive()) { original(fiber); return; }
    const auto call = FreezeCall(functions, entryError);
    auto event = MakeEvent(call, deleting ? ApiFiberOperation::Delete : ApiFiberOperation::Switch);
    event.fiber = fiber;
    FiberRecord* selected = nullptr;
    {
        const ScopedInlineHookInternalBypass bypass;
        ::AcquireSRWLockExclusive(&fiberLock);
        selected = FindLocked(fiber);
        if (selected) {
            if (deleting) selected->deleteRequested = true;
            SnapshotLocked(*selected, event);
        }
        ::ReleaseSRWLockExclusive(&fiberLock);
    }
    event.stage = ApiFiberStage::CallRequested;
    event.lastError = entryError;
    Notify(functions, event);
    ::SetLastError(entryError);
    original(fiber); // 可以永不返回/换线程恢复；仅平凡值跨越，不持锁或TLS层。
    const DWORD error = ::GetLastError();
    if (selected) {
        const ScopedInlineHookInternalBypass bypass;
        ::AcquireSRWLockExclusive(&fiberLock);
        if (deleting) selected->retired = true;
        SnapshotLocked(*selected, event);
        ::ReleaseSRWLockExclusive(&fiberLock);
    }
    event.stage = ApiFiberStage::CallReturned;
    // void返回只证明该调用返回，不合成删除/调度成功或最终恢复IP。
    event.lastError = error;
    Notify(functions, event);
    ::SetLastError(error);
}
} // namespace

LPVOID ObserveApiConvertThreadToFiber(const ApiFiberFunctions& functions, LPVOID parameter)
{ return Convert(functions, parameter, 0, false); }
LPVOID ObserveApiConvertThreadToFiberEx(const ApiFiberFunctions& functions, LPVOID parameter, DWORD flags)
{ return Convert(functions, parameter, flags, true); }
LPVOID ObserveApiCreateFiber(const ApiFiberFunctions& functions, SIZE_T size,
    LPFIBER_START_ROUTINE start, LPVOID parameter)
{ return Create(functions, size, 0, 0, start, parameter, false); }
LPVOID ObserveApiCreateFiberEx(const ApiFiberFunctions& functions, SIZE_T commit, SIZE_T reserve,
    DWORD flags, LPFIBER_START_ROUTINE start, LPVOID parameter)
{ return Create(functions, commit, reserve, flags, start, parameter, true); }
VOID ObserveApiSwitchToFiber(const ApiFiberFunctions& functions, LPVOID fiber)
{ Transfer(functions, fiber, false); }
VOID ObserveApiDeleteFiber(const ApiFiberFunctions& functions, LPVOID fiber)
{ Transfer(functions, fiber, true); }
BOOL ObserveApiConvertFiberToThread(const ApiFiberFunctions& supplied)
{
    const DWORD entryError = ::GetLastError();
    const auto functions = supplied;
    if (!functions.convertToThread) { ::SetLastError(ERROR_INVALID_FUNCTION); return FALSE; }
    if (IsInlineHookInternalBypassActive()) return functions.convertToThread();
    const auto call = FreezeCall(functions, entryError);
    auto event = MakeEvent(call, ApiFiberOperation::ConvertToThread);
    event.fiber = call.sourceFiber;
    FiberRecord* selected = nullptr;
    {
        const ScopedInlineHookInternalBypass bypass;
        ::AcquireSRWLockShared(&fiberLock);
        selected = FindLocked(call.sourceFiber);
        if (selected) SnapshotLocked(*selected, event);
        ::ReleaseSRWLockShared(&fiberLock);
    }
    ::SetLastError(entryError);
    const BOOL result = functions.convertToThread();
    const DWORD error = ::GetLastError();
    if (selected && result) {
        const ScopedInlineHookInternalBypass bypass;
        ::AcquireSRWLockExclusive(&fiberLock);
        selected->retired = true;
        SnapshotLocked(*selected, event);
        ::ReleaseSRWLockExclusive(&fiberLock);
    }
    event.resultKnown = true;
    event.result = result != FALSE;
    event.lastError = error;
    Notify(functions, event);
    ::SetLastError(error);
    return result;
}
} // namespace apimon
