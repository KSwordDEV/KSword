#include "pch.h"
#include "ApiVectoredHandlerObservation.h"
#include "ContextThunk.h"
#include "HookEngine.h"
#include "../core/MonitorCoverage.h"
#include <atomic>
#include <new>

namespace apimon {
namespace {
struct Registration {
    ApiVectoredHandlerFunctions functions{};
    ApiVectoredHandlerKind kind{};
    std::uint64_t id = 0, operationId = 0, utc = 0;
    std::uint64_t session = 0;
    ApiCallbackTransferObservation registrationSource{};
    PVECTORED_EXCEPTION_HANDLER handler = nullptr;
    void* thunk = nullptr;
    Registration* next = nullptr;
    PVOID handle = nullptr;
    ULONG first = 0;
    bool addReturned = false, removed = false;
};
SRWLOCK registrationLock = SRWLOCK_INIT;
Registration* registrations = nullptr; // 已发布对象故意保留至进程退出，非callback栈所有权。
std::atomic<std::uint64_t> nextInstance{1};
std::uint64_t mutationEpoch[2]{}, activeMutations[2]{}; // registrationLock保护。
struct Mutation { std::uint64_t epoch = 0; bool exclusive = false; };
unsigned KindIndex(ApiVectoredHandlerKind kind) noexcept
{ return kind == ApiVectoredHandlerKind::Exception ? 0u : 1u; }
Mutation BeginMutationLocked(ApiVectoredHandlerKind kind) noexcept
{
    const auto index = KindIndex(kind);
    return Mutation{++mutationEpoch[index], ++activeMutations[index] == 1};
}
bool FinishMutationLocked(ApiVectoredHandlerKind kind, Mutation mutation) noexcept
{
    const auto index = KindIndex(kind);
    const bool isolated = mutation.exclusive && mutation.epoch &&
        mutation.epoch == mutationEpoch[index] && activeMutations[index] == 1;
    --activeMutations[index];
    return isolated;
}

std::uint64_t AllocateInstance() noexcept
{
    auto value = nextInstance.load(std::memory_order_relaxed);
    while (value && !nextInstance.compare_exchange_weak(value, value + 1,
        std::memory_order_relaxed, std::memory_order_relaxed)) {}
    return value; // 溢出后保持0，不复用实例号。
}

struct FrozenCall {
    ApiCallbackTransferInput input{};
    ApiCallbackTransferObservation source{};
    std::uint64_t session = 0;
};
static_assert(std::is_trivially_copyable_v<FrozenCall> && std::is_trivially_destructible_v<FrozenCall>);
FrozenCall FreezeCall(const ApiVectoredHandlerFunctions& functions, DWORD error,
    PVECTORED_EXCEPTION_HANDLER callback = nullptr) noexcept
{
    FrozenCall call{};
    auto& input = call.input;
    input.entryLastError = error;
    input.callbackAddress = reinterpret_cast<std::uintptr_t>(callback);
    {
        const ScopedInlineHookInternalBypass bypass;
        call.session = CurrentMonitorSessionIdentity(); // 原Add/本次dispatch各自独立冻结。
        FILETIME utc{};
        ::GetSystemTimePreciseAsFileTime(&utc);
        input.requestedUtc = (std::uint64_t(utc.dwHighDateTime) << 32) | utc.dwLowDateTime;
        LARGE_INTEGER qpc{};
        if (::QueryPerformanceCounter(&qpc) && qpc.QuadPart > 0) input.enterQpc = qpc.QuadPart;
        if (functions.nextOperationId) input.operationId = functions.nextOperationId();
        call.source = ObserveApiCallbackTransfer(input);
    }
    ::SetLastError(error);
    return call;
}

struct Notification {
    const ApiVectoredHandlerFunctions* functions = nullptr;
    ApiVectoredHandlerEvent event{};
};
void NotifyWork(void* pointer) noexcept
{
    auto& notification = *static_cast<Notification*>(pointer);
    auto& event = notification.event;
    event.currentSession = CurrentMonitorSessionIdentity();
    event.sessionGap = !event.registrationSession || event.registrationSession != event.currentSession ||
        event.sourceSession != event.registrationSession;
    if (event.sessionGap) event.coverage = ApiVectoredHandlerCoverage::RegistrationSessionGap;
    const auto& functions = *notification.functions;
    switch (event.stage) {
    case ApiVectoredHandlerStage::AddReturned:
        if (functions.onRegistration) functions.onRegistration(event);
        break;
    case ApiVectoredHandlerStage::RemoveReturned:
        if (functions.onRemoval) functions.onRemoval(event);
        break;
    case ApiVectoredHandlerStage::DispatchPreEntry:
        if (functions.onDispatch) functions.onDispatch(event);
        // 注册者可以是别的线程/同TID旧代次；只核同一强进程，绝不以注册UTC核entry线程。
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
        break;
    }
}
void Notify(const ApiVectoredHandlerFunctions& functions, const FrozenCall& call,
    const ApiVectoredHandlerEvent& event) noexcept
{
    const DWORD error = ::GetLastError();
    Notification notification{&functions, event};
    notification.event.source = call.source;
    notification.event.sourceSession = call.session;
    if (functions.runObservation) functions.runObservation(&NotifyWork, &notification);
    ::SetLastError(error);
}

void SnapshotLocked(const Registration& record, ApiVectoredHandlerEvent& event) noexcept
{
    event.kind = record.kind;
    event.coverage = record.thunk ? ApiVectoredHandlerCoverage::WrappedRegistration
        : ApiVectoredHandlerCoverage::OriginalUnwrapped;
    event.instanceId = record.id;
    event.registrationOperationId = record.operationId;
    event.registrationUtc = record.utc;
    event.registrationSession = record.session;
    event.registrationSource = record.registrationSource;
    event.originalHandler = record.handler;
    event.registration = record.handle;
    event.first = record.first;
    event.addReturned = record.addReturned;
    event.removeObserved = record.removed;
}

LONG CALLBACK DispatchHandler(Registration* record, PEXCEPTION_POINTERS pointers)
{
    const DWORD error = ::GetLastError();
    const auto functions = record->functions; // 平凡副本；原用户调用不持锁/guard/拥有型对象。
    const auto call = FreezeCall(functions, error, record->handler);
    ApiVectoredHandlerEvent event{};
    {
        const ScopedInlineHookInternalBypass bypass;
        ::AcquireSRWLockShared(&registrationLock);
        SnapshotLocked(*record, event);
        ::ReleaseSRWLockShared(&registrationLock);
    }
    event.stage = ApiVectoredHandlerStage::DispatchPreEntry;
    event.exceptionPointers = pointers;
    event.lastError = error;
    Notify(functions, call, event);
    ::SetLastError(error);
    // 即使Remove已返回，系统已取出的本次调用仍原样执行；不自行重排/跳过/吞异常。
    return record->handler(pointers);
}

Registration* PrepareRegistration(const ApiVectoredHandlerFunctions& functions,
    ApiVectoredHandlerKind kind, ULONG first, PVECTORED_EXCEPTION_HANDLER handler,
    const FrozenCall& call) noexcept
{
    const ScopedInlineHookInternalBypass bypass;
    if (!handler || !functions.runObservation) return nullptr;
    auto* record = new(std::nothrow) Registration;
    if (!record) return nullptr;
    record->id = AllocateInstance();
    if (!record->id) { delete record; return nullptr; }
    record->functions = functions;
    record->kind = kind;
    record->first = first;
    record->handler = handler;
    record->operationId = call.input.operationId;
    record->utc = call.input.requestedUtc;
    record->session = call.session;
    record->registrationSource = call.source;
    HMODULE pinned = nullptr;
    // 与MonitorWorkerBody/线程池初始化相同的真实pin入口；必须先成功再创建/发布thunk。
    if (::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
        reinterpret_cast<LPCWSTR>(&DispatchHandler), &pinned) && pinned) {
        record->thunk = BuildContextThunk(record, reinterpret_cast<void*>(&DispatchHandler), 1);
    }
    // 动态代码不可用仍保留本次Add的实例/真实cookie关系；只有dispatch保持Unknown。
    ::AcquireSRWLockExclusive(&registrationLock);
    record->next = registrations;
    registrations = record;
    ::ReleaseSRWLockExclusive(&registrationLock);
    return record;
}

PVOID Add(const ApiVectoredHandlerFunctions& supplied, ApiVectoredHandlerKind kind,
    ULONG first, PVECTORED_EXCEPTION_HANDLER handler)
{
    const DWORD entryError = ::GetLastError();
    const auto functions = supplied;
    const auto original = kind == ApiVectoredHandlerKind::Exception ? functions.addException : functions.addContinue;
    if (!original) { ::SetLastError(ERROR_INVALID_FUNCTION); return nullptr; }
    if (IsInlineHookInternalBypassActive()) return original(first, handler);
    const auto call = FreezeCall(functions, entryError, handler);
    auto* record = PrepareRegistration(functions, kind, first, handler, call);
    Mutation mutation{};
    {
        const ScopedInlineHookInternalBypass bypass;
        ::AcquireSRWLockExclusive(&registrationLock);
        mutation = BeginMutationLocked(kind);
        ::ReleaseSRWLockExclusive(&registrationLock);
    }
    ::SetLastError(entryError);
    const auto handle = original(first, record && record->thunk
        ? reinterpret_cast<PVECTORED_EXCEPTION_HANDLER>(record->thunk) : handler);
    const DWORD error = ::GetLastError();
    ApiVectoredHandlerEvent event{};
    {
        const ScopedInlineHookInternalBypass bypass;
        ::AcquireSRWLockExclusive(&registrationLock);
        (void)FinishMutationLocked(kind, mutation);
        if (record) {
            record->handle = handle;
            record->addReturned = true;
            SnapshotLocked(*record, event);
        }
        ::ReleaseSRWLockExclusive(&registrationLock);
    }
    if (!record) {
        event.kind = kind;
        event.coverage = ApiVectoredHandlerCoverage::OriginalUnwrapped;
        event.originalHandler = handler;
        event.registration = handle;
        event.first = first;
        event.addReturned = true;
        event.registrationOperationId = call.input.operationId;
        event.registrationUtc = call.input.requestedUtc;
        event.registrationSession = call.session;
        event.registrationSource = call.source;
    }
    event.stage = ApiVectoredHandlerStage::AddReturned;
    event.lastError = error;
    Notify(functions, call, event);
    ::SetLastError(error);
    return handle;
}

ULONG Remove(const ApiVectoredHandlerFunctions& supplied, ApiVectoredHandlerKind kind, PVOID handle)
{
    const DWORD entryError = ::GetLastError();
    const auto functions = supplied;
    const auto original = kind == ApiVectoredHandlerKind::Exception ? functions.removeException : functions.removeContinue;
    if (!original) { ::SetLastError(ERROR_INVALID_FUNCTION); return 0; }
    if (IsInlineHookInternalBypassActive()) return original(handle);
    const auto call = FreezeCall(functions, entryError);
    Registration* selected = nullptr;
    Mutation mutation{};
    ApiVectoredHandlerEvent event{};
    event.kind = kind;
    event.registration = handle;
    {
        const ScopedInlineHookInternalBypass bypass;
        ::AcquireSRWLockExclusive(&registrationLock);
        mutation = BeginMutationLocked(kind);
        // 原句柄在请求时冻结；不能在Remove返回后按可能已复用的值认领新注册。
        for (auto* record = registrations; record; record = record->next) {
            if (handle && record->handle == handle && record->kind == kind && !record->removed) {
                if (selected) { selected = nullptr; break; } // 并发/未知外部移除造成歧义则不猜。
                selected = record;
            }
        }
        if (selected) SnapshotLocked(*selected, event);
        ::ReleaseSRWLockExclusive(&registrationLock);
    }
    ::SetLastError(entryError);
    const ULONG result = original(handle);
    const DWORD error = ::GetLastError();
    {
        const ScopedInlineHookInternalBypass bypass;
        ::AcquireSRWLockExclusive(&registrationLock);
        const bool isolated = FinishMutationLocked(kind, mutation);
        if (selected && isolated) {
            if (result) selected->removed = true;
            SnapshotLocked(*selected, event);
        } else {
            // 不把移除期间新注册/复用的系统cookie结果认领给请求前的旧实例。
            event = {};
            event.kind = kind;
            event.registration = handle;
        }
        ::ReleaseSRWLockExclusive(&registrationLock);
    }
    event.stage = ApiVectoredHandlerStage::RemoveReturned;
    event.removeResult = result;
    event.lastError = error;
    Notify(functions, call, event);
    ::SetLastError(error);
    return result;
}
} // namespace

PVOID ObserveApiAddVectoredExceptionHandler(const ApiVectoredHandlerFunctions& functions,
    ULONG first, PVECTORED_EXCEPTION_HANDLER handler)
{ return Add(functions, ApiVectoredHandlerKind::Exception, first, handler); }
PVOID ObserveApiAddVectoredContinueHandler(const ApiVectoredHandlerFunctions& functions,
    ULONG first, PVECTORED_EXCEPTION_HANDLER handler)
{ return Add(functions, ApiVectoredHandlerKind::Continue, first, handler); }
ULONG ObserveApiRemoveVectoredExceptionHandler(const ApiVectoredHandlerFunctions& functions, PVOID handle)
{ return Remove(functions, ApiVectoredHandlerKind::Exception, handle); }
ULONG ObserveApiRemoveVectoredContinueHandler(const ApiVectoredHandlerFunctions& functions, PVOID handle)
{ return Remove(functions, ApiVectoredHandlerKind::Continue, handle); }
} // namespace apimon
