#include "pch.h"
#include "ApiThreadpoolObservation.h"
#include "ContextThunk.h"
#include "HookEngine.h"
#include "../core/MonitorPipe.h"
#include "../core/MonitorCoverage.h"
#include <new>

namespace apimon {
namespace {
using Kind = ApiThreadpoolKind;
using Phase = ApiThreadpoolPhase;
using Event = ApiThreadpoolEvent;
struct Configuration;
struct Record {
    Configuration* configuration = nullptr;
    std::uintptr_t callback = 0; // 发布后只读，用户callback前复制到平凡局部。
    void* thunk = nullptr;
    Event value{}; // 除callback/creator等发布前字段外，由configuration->mutex保护。
    std::uint64_t retireBatch = 0;
    bool retiring = false; // Close请求后不再按裸对象地址认领；无返回时生命周期保持未知。
};
struct Configuration {
    ApiThreadpoolOriginals originals{};
    ApiThreadpoolObservers observers{};
    std::mutex mutex;
    std::unordered_map<std::uintptr_t, Record*> objects;
    std::unordered_map<std::uintptr_t, Record*> groups;
    std::unordered_map<std::uint64_t, Record*> simplePending; // 单次callback无公开handle，按原注册代次维护。
};
std::atomic<Configuration*> g_configuration{nullptr};

struct RestoreError {
    DWORD error;
    ~RestoreError() noexcept { ::SetLastError(error); }
};

std::uint64_t Utc() noexcept
{
    FILETIME time{};
    ::GetSystemTimePreciseAsFileTime(&time);
    return (std::uint64_t(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}
std::uint64_t Qpc() noexcept
{
    LARGE_INTEGER time{};
    return ::QueryPerformanceCounter(&time) && time.QuadPart > 0 ? std::uint64_t(time.QuadPart) : 0;
}
bool Enabled(Configuration* configuration, Phase phase) noexcept
{
    const RestoreError restore{::GetLastError()};
    return !IsInlineHookInternalBypassActive() && configuration->observers.Enabled(phase);
}
ApiCallbackTransferObservation Actor(Configuration* configuration, std::uintptr_t callback, DWORD error) noexcept
{
    return ObserveApiCallbackTransfer({callback, configuration->observers.NextOperationId(), Utc(), Qpc(), error});
}
bool Strong(const ApiCallbackTransferObservation& actor) noexcept
{
    return actor.currentPid && actor.currentTid && actor.currentProcessCreation && actor.currentThreadCreation &&
        actor.operationId && actor.requestedUtc >= actor.currentThreadCreation;
}

// observer与原Send队列都只在短内部屏蔽内调用；此函数返回后没有guard/锁跨原API或用户callback。
void Emit(Configuration* configuration, Event event, bool enabled) noexcept
{
    if (!enabled) return;
    const RestoreError restore{::GetLastError()};
    const ScopedInlineHookInternalBypass bypass;
    event.currentSessionIdentity = CurrentMonitorSessionIdentity();
    if (event.sessionIdentity && event.sessionIdentity != event.currentSessionIdentity) {
        event.phase = Phase::CoverageGap;
        event.gap = L"registration-session-no-longer-current";
    }
    auto observer = configuration->observers.OnLifecycle;
    switch (event.phase) {
    case Phase::RegisterRequest: case Phase::RegisterReturn: observer = configuration->observers.OnRegister; break;
    case Phase::ScheduleRequest: case Phase::ScheduleReturn: observer = configuration->observers.OnSchedule; break;
    case Phase::CallbackPreEntry: observer = configuration->observers.OnEntry; break;
    case Phase::CoverageGap: observer = configuration->observers.OnGap; break;
    default: break;
    }
    if (observer) {
        // 生产observer拥有原API名生命周期包或独立AACB1发送，不再追加第二份摘要包。
        // 仅借用值；OnEntry不能自己置scope或宣称执行，失败由observer报告原缺口。
        observer(event);
        return;
    }
    wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{};
    _snwprintf_s(detail, _TRUNCATE,
        L"phase=%u session=%llu currentSession=%llu objectIdentity=%llu object=0x%llX callback=0x%llX context=0x%llX "
        L"creator=%lu/%llu/%lu/%llu registrationOperation=%llu registrationUtc=%llu "
        L"current=%lu/%llu/%lu/%llu requestUtc=%llu enterQpc=%llu "
        L"schedule=%llu/%llu entries=%llu inFlight=%llu pendingWork=%llu pendingKnown=%u "
        L"cancel=%u enabled=%u lastError=%lu gap=%s",
        unsigned(event.phase), event.sessionIdentity, event.currentSessionIdentity,
        event.objectIdentity, static_cast<unsigned long long>(event.object),
        static_cast<unsigned long long>(event.callback), static_cast<unsigned long long>(event.context),
        event.creator.currentPid, event.creator.currentProcessCreation, event.creator.currentTid,
        event.creator.currentThreadCreation, event.creator.operationId, event.creator.requestedUtc,
        event.actor.currentPid, event.actor.currentProcessCreation, event.actor.currentTid,
        event.actor.currentThreadCreation, event.actor.requestedUtc, event.actor.enterQpc,
        event.scheduleRequests, event.scheduleReturns, event.entries, event.inFlightSchedules,
        event.pendingWork, event.pendingWorkKnown ? 1u : 0u, event.cancelPending ? 1u : 0u,
        event.enabledRequest ? 1u : 0u, event.lastError, event.gap ? event.gap : L"none");
    const bool entryOnly = event.phase == Phase::CallbackPreEntry || event.phase == Phase::RegisterRequest ||
        event.phase == Phase::ScheduleRequest || event.phase == Phase::WaitRequest ||
        event.phase == Phase::CancelRequest || event.phase == Phase::CloseRequest;
    // LastError是原槽值；void和Set*Ex的FALSE不冒充失败。观察阶段不伪造返回或duration。
    try {
        const bool sent = SendMonitorEventRawWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"BehaviorAnalysis",
            event.api ? event.api : L"ThreadpoolObservation", 0, detail, event.hasReturn, event.returnBits,
            false, 0, 0, entryOnly ? ks::winapi_monitor::EventResultKind::EntryOnly :
                ks::winapi_monitor::EventResultKind::StatusUnknown, event.actor.operationId);
        if (!sent && configuration->observers.OnGap) {
            auto gap = event;
            gap.phase = Phase::CoverageGap;
            gap.gap = L"original-send-queue-rejected"; // 包括原scope/停止/队列门禁，不猜拒绝原因。
            configuration->observers.OnGap(gap);
        }
    } catch (...) {
        if (configuration->observers.OnGap) {
            auto gap = event;
            gap.phase = Phase::CoverageGap;
            gap.gap = L"original-send-queue-unavailable";
            configuration->observers.OnGap(gap); // 不重发/递归建另一队列。
        }
    }
}
void Gap(Configuration* configuration, Event event, const wchar_t* reason, bool enabled) noexcept
{
    event.phase = Phase::CoverageGap;
    event.gap = reason;
    Emit(configuration, event, enabled);
}
void Increment(std::uint64_t& value, bool& known) noexcept
{
    if (value == UINT64_MAX) known = false;
    else ++value;
}

// 只读环境的公共前缀；原环境/原context原样交Windows，因此cleanup/finalization参数不受影响。
bool ReadCleanupGroup(PTP_CALLBACK_ENVIRON environment, PTP_CLEANUP_GROUP& group) noexcept
{
    group = nullptr;
    if (!environment) return true;
    const auto address = reinterpret_cast<std::uintptr_t>(environment);
    if (address > UINTPTR_MAX - offsetof(TP_CALLBACK_ENVIRON, CleanupGroup) - sizeof(group)) return false;
    DWORD version = 0;
    SIZE_T read = 0;
    if (!::ReadProcessMemory(::GetCurrentProcess(), environment, &version, sizeof(version), &read) ||
        read != sizeof(version) || (version != 1 && version != 3)) return false;
    return ::ReadProcessMemory(::GetCurrentProcess(), reinterpret_cast<const void*>(address +
        offsetof(TP_CALLBACK_ENVIRON, CleanupGroup)), &group, sizeof(group), &read) && read == sizeof(group);
}

struct Registration {
    Record* record = nullptr;
    Event request{};
    bool enabled = false;
};
static_assert(std::is_trivially_destructible_v<Registration>);

Registration PrepareRegistration(Configuration* configuration, Kind kind, const wchar_t* api,
    std::uintptr_t callback, PVOID context, PTP_CALLBACK_ENVIRON environment, void* dispatcher,
    unsigned arguments, DWORD error, std::uintptr_t resource = 0) noexcept
{
    Registration result{};
    result.enabled = Enabled(configuration, Phase::RegisterRequest);
    if (!result.enabled) return result;
    const RestoreError restore{error};
    const ScopedInlineHookInternalBypass bypass;
    result.request.kind = kind;
    result.request.sessionIdentity = CurrentMonitorSessionIdentity();
    result.request.phase = Phase::RegisterRequest;
    result.request.api = api;
    result.request.callback = callback;
    result.request.context = reinterpret_cast<std::uintptr_t>(context);
    result.request.environment = reinterpret_cast<std::uintptr_t>(environment);
    result.request.resource = resource;
    result.request.creator = result.request.actor = Actor(configuration, callback, error);
    result.request.objectIdentity = result.request.creator.operationId;
    result.request.pendingWorkKnown = kind == Kind::Work;
    result.request.lastError = error;
    if (!result.request.sessionIdentity || (!callback && kind != Kind::CleanupGroup) || !Strong(result.request.creator)) {
        Gap(configuration, result.request, L"callback-or-strong-creator-unavailable", true);
        return result;
    }
    PTP_CLEANUP_GROUP group = nullptr;
    if (!ReadCleanupGroup(environment, group)) {
        Gap(configuration, result.request, L"callback-environment-unreadable", true);
        return result;
    }
    try {
        if (group) {
            std::lock_guard lock(configuration->mutex);
            const auto found = configuration->groups.find(reinterpret_cast<std::uintptr_t>(group));
            if (found != configuration->groups.end() && !found->second->retiring) {
                result.request.cleanupGroup = reinterpret_cast<std::uintptr_t>(group);
                result.request.cleanupGroupIdentity = found->second->value.objectIdentity;
            }
        }
        if (group && !result.request.cleanupGroupIdentity) {
            Gap(configuration, result.request, L"cleanup-group-generation-unobserved", true);
            return result; // 不以跨代次group指针绑定注册；原API/callback完整透传。
        }
        auto* record = new(std::nothrow) Record;
        if (!record) {
            Gap(configuration, result.request, L"registration-allocation-failed", true);
            return result;
        }
        record->configuration = configuration;
        record->callback = callback;
        record->value = result.request;
        if (dispatcher) record->thunk = BuildContextThunk(record, dispatcher, arguments);
        if (dispatcher && !record->thunk) {
            delete record; // 未向Windows发布，无callback可能借用该记录。
            Gap(configuration, result.request, L"callback-thunk-unavailable", true);
            return result;
        }
        if (kind == Kind::Simple) {
            std::lock_guard lock(configuration->mutex);
            configuration->simplePending.emplace(record->value.objectIdentity, record);
        }
        result.record = record;
        // 发布后Record/thunk进程寿命。Close仅撤活索引；不靠callback返回归还引用或释放TLS。
        Emit(configuration, result.request, true);
    } catch (...) {
        Gap(configuration, result.request, L"registration-observation-unavailable", true);
    }
    return result;
}

void CompleteRegistration(Configuration* configuration, const Registration& registration,
    std::uintptr_t object, bool accepted, std::uint64_t returnBits, DWORD error) noexcept
{
    if (!registration.enabled) return;
    const RestoreError restore{error};
    const ScopedInlineHookInternalBypass bypass;
    auto event = registration.request;
    event.phase = Phase::RegisterReturn;
    event.object = object;
    event.hasReturn = true;
    event.returnBits = returnBits;
    event.lastError = error;
    if (auto* record = registration.record) {
        try {
            std::lock_guard lock(configuration->mutex);
            record->value.object = object;
            if (accepted && record->value.kind != Kind::Simple) {
                auto& index = record->value.kind == Kind::CleanupGroup ? configuration->groups : configuration->objects;
                // 同地址新注册替换活索引，但旧callback仍持旧Record/objectIdentity，不跨代次重认领。
                index.insert_or_assign(object, record);
            }
            if (!accepted && record->value.kind == Kind::Simple) {
                const auto found = configuration->simplePending.find(record->value.objectIdentity);
                if (found != configuration->simplePending.end() && found->second == record)
                    configuration->simplePending.erase(found);
            }
            const auto actor = event.actor;
            event = record->value; // TrySubmit的callback可先于原提交返回，保留真实已进入计数。
            event.actor = actor;
            event.phase = Phase::RegisterReturn;
            event.hasReturn = true;
            event.returnBits = returnBits;
            event.lastError = error;
        } catch (...) {
            Gap(configuration, event, L"live-object-index-unavailable", true);
        }
    } else {
        event.pendingWorkKnown = event.cancelledWorkKnown = event.countersKnown = false;
        Gap(configuration, event, L"registration-passthrough-untracked", true);
    }
    Emit(configuration, event, true);
}

struct Operation {
    Record* record = nullptr;
    Event request{};
    std::uint64_t scheduleFence = 0, inFlightFence = 0;
    bool enabled = false;
};
static_assert(std::is_trivially_copyable_v<Operation> && std::is_trivially_destructible_v<Operation>);

Operation BeginOperation(Configuration* configuration, Kind kind, const wchar_t* api, void* object,
    Phase phase, BOOL cancel, bool enabledRequest, std::uintptr_t argument, std::uint64_t auxiliary,
    DWORD error) noexcept
{
    Operation result{};
    result.enabled = Enabled(configuration, phase);
    const RestoreError restore{error};
    const ScopedInlineHookInternalBypass bypass;
    auto& event = result.request;
    event.kind = kind; event.phase = phase; event.api = api;
    event.object = reinterpret_cast<std::uintptr_t>(object);
    event.cancelPending = cancel != FALSE; event.enabledRequest = enabledRequest;
    event.argument = argument; event.auxiliary = auxiliary; event.lastError = error;
    if (result.enabled) event.actor = Actor(configuration, 0, error);
    try {
        {
            std::lock_guard lock(configuration->mutex);
            auto& index = kind == Kind::CleanupGroup ? configuration->groups : configuration->objects;
            const auto found = index.find(event.object);
            if (found != index.end() && !found->second->retiring && found->second->value.kind == kind) {
                result.record = found->second;
                auto& value = result.record->value;
                if (phase == Phase::ScheduleRequest) {
                    Increment(value.scheduleRequests, value.countersKnown);
                    Increment(value.inFlightSchedules, value.countersKnown);
                    if (kind == Kind::Work) {
                        Increment(value.pendingWork, value.countersKnown);
                        if (!value.countersKnown) value.pendingWorkKnown = false;
                    }
                }
                result.scheduleFence = value.scheduleRequests;
                result.inFlightFence = value.inFlightSchedules;
                const auto original = event;
                event = value;
                event.phase = phase; event.api = api; event.actor = original.actor;
                event.cancelPending = original.cancelPending; event.enabledRequest = enabledRequest;
                event.argument = argument; event.auxiliary = auxiliary; event.lastError = error;
                if (kind == Kind::CleanupGroup && phase == Phase::CloseRequest && argument) {
                    // CloseGroupMembers用operation编号冻结本批成员，不持vector/锁跨可回调原调用。
                    for (auto& [key, member] : configuration->objects)
                        if (member->value.cleanupGroupIdentity == value.objectIdentity) {
                            member->retireBatch = event.actor.operationId;
                            member->retiring = true;
                        }
                    for (auto& [key, member] : configuration->simplePending)
                        if (member->value.cleanupGroupIdentity == value.objectIdentity) {
                            member->retireBatch = event.actor.operationId;
                            member->retiring = true;
                        }
                } else if (phase == Phase::CloseRequest) {
                    result.record->retiring = true;
                }
            }
        }
        if (!result.record) Gap(configuration, event, L"object-generation-unobserved", result.enabled);
        Emit(configuration, event, result.enabled);
    } catch (...) {
        Gap(configuration, event, L"operation-observation-unavailable", result.enabled);
    }
    return result;
}

void EndOperation(Configuration* configuration, const Operation& operation, bool hasReturn,
    std::uint64_t returnBits, DWORD error) noexcept
{
    const RestoreError restore{error};
    const ScopedInlineHookInternalBypass bypass;
    auto event = operation.request;
    switch (event.phase) {
    case Phase::ScheduleRequest: event.phase = Phase::ScheduleReturn; break;
    case Phase::WaitRequest: event.phase = Phase::WaitReturn; break;
    case Phase::CancelRequest: event.phase = Phase::CancelReturn; break;
    default: event.phase = Phase::CloseReturn; break;
    }
    try {
        if (auto* record = operation.record) {
            std::lock_guard lock(configuration->mutex);
            auto& value = record->value;
            if (operation.request.phase == Phase::ScheduleRequest) {
                Increment(value.scheduleReturns, value.countersKnown);
                if (value.inFlightSchedules) --value.inFlightSchedules;
                else value.countersKnown = false;
                // 不在submit-return再扣pending：callback可能已经先进入。
            }
            if (operation.request.phase == Phase::WaitRequest && value.kind == Kind::Work) {
                const bool fenced = value.countersKnown && !operation.inFlightFence && !value.inFlightSchedules &&
                    operation.scheduleFence == value.scheduleRequests;
                if (fenced) {
                    if (event.cancelPending && value.pendingWorkKnown &&
                        value.pendingWork <= UINT64_MAX - value.cancelledWork) value.cancelledWork += value.pendingWork;
                    else if (event.cancelPending) value.cancelledWorkKnown = false;
                    // 只陈述无新提交窗口中Wait返回后的待进入队列；不声称用户callback已返回。
                    value.pendingWork = 0;
                    value.pendingWorkKnown = true;
                } else value.pendingWorkKnown = false; // 并发提交/溢出不能用Wait清零整个对象。
            }
            if (event.phase == Phase::CloseReturn) {
                if (value.kind == Kind::CleanupGroup && event.argument) {
                    for (auto iterator = configuration->objects.begin(); iterator != configuration->objects.end();) {
                        const auto* member = iterator->second;
                        if (member->retiring && member->value.cleanupGroupIdentity == value.objectIdentity &&
                            member->retireBatch == event.actor.operationId) iterator = configuration->objects.erase(iterator);
                        else ++iterator;
                    }
                    for (auto iterator = configuration->simplePending.begin(); iterator != configuration->simplePending.end();) {
                        const auto* member = iterator->second;
                        if (member->retiring && member->value.cleanupGroupIdentity == value.objectIdentity &&
                            member->retireBatch == event.actor.operationId) iterator = configuration->simplePending.erase(iterator);
                        else ++iterator;
                    }
                } else {
                    auto& index = value.kind == Kind::CleanupGroup ? configuration->groups : configuration->objects;
                    const auto found = index.find(event.object);
                    if (found != index.end() && found->second == record) index.erase(found);
                }
            }
            event.scheduleRequests = value.scheduleRequests; event.scheduleReturns = value.scheduleReturns;
            event.entries = value.entries; event.inFlightSchedules = value.inFlightSchedules;
            event.pendingWork = value.pendingWork; event.pendingWorkKnown = value.pendingWorkKnown;
            event.cancelledWork = value.cancelledWork; event.cancelledWorkKnown = value.cancelledWorkKnown;
            event.countersKnown = value.countersKnown;
        }
    } catch (...) {
        Gap(configuration, event, L"operation-return-observation-unavailable", operation.enabled);
    }
    event.hasReturn = hasReturn; event.returnBits = returnBits; event.lastError = error;
    Emit(configuration, event, operation.enabled);
}

// TrySubmit注册与单次调度共用一个原operation。这里只记API事实，不以返回TRUE认定执行。
void ObserveSimpleSchedule(Configuration* configuration, const Registration& registration,
    bool returned, BOOL result, DWORD error) noexcept
{
    if (!registration.record) return;
    const RestoreError restore{error};
    const ScopedInlineHookInternalBypass bypass;
    auto event = registration.request;
    try {
        {
            std::lock_guard lock(configuration->mutex);
            auto& value = registration.record->value;
            if (returned) { value.scheduleReturns = 1; value.inFlightSchedules = 0; }
            else { value.scheduleRequests = 1; value.inFlightSchedules = 1; }
            event = value;
        }
        event.phase = returned ? Phase::ScheduleReturn : Phase::ScheduleRequest;
        event.exactScheduleOperationId = event.creator.operationId;
        event.enabledRequest = true;
        event.hasReturn = returned; event.returnBits = returned ? std::uint64_t(result) : 0;
        event.lastError = error;
        Emit(configuration, event, registration.enabled);
    } catch (...) {
        Gap(configuration, event, L"simple-submit-observation-unavailable", registration.enabled);
    }
}

// 不持有资源的原API调用框架；Call只捕获平凡原参数。不返回时没有析构/TLS/引用计数责任。
template<class Call>
auto Invoke(Configuration* configuration, const Operation& operation, Call call) -> decltype(call())
{
    static_assert(std::is_trivially_copyable_v<Call> && std::is_trivially_destructible_v<Call>);
    ::SetLastError(operation.request.lastError);
    if constexpr (std::is_void_v<decltype(call())>) {
        call();
        const DWORD error = ::GetLastError();
        EndOperation(configuration, operation, false, 0, error);
        ::SetLastError(error);
    } else {
        const auto returned = call();
        const DWORD error = ::GetLastError();
        EndOperation(configuration, operation, true, static_cast<std::uint64_t>(returned), error);
        ::SetLastError(error);
        return returned;
    }
}

void ObserveEntry(Record* record, void* object, void* context, std::uintptr_t argument,
    std::uint64_t auxiliary, std::uint64_t transferred, DWORD error) noexcept
{
    auto* configuration = record->configuration;
    const bool enabled = Enabled(configuration, Phase::CallbackPreEntry);
    const RestoreError restore{error};
    const ScopedInlineHookInternalBypass bypass;
    Event event{};
    const auto actor = enabled ? Actor(configuration, record->callback, error) : ApiCallbackTransferObservation{};
    try {
        {
            std::lock_guard lock(configuration->mutex);
            auto& value = record->value;
            Increment(value.entries, value.countersKnown);
            if (value.kind == Kind::Work) {
                if (value.pendingWork) --value.pendingWork;
                else value.pendingWorkKnown = false;
            }
            if (value.kind == Kind::Simple) {
                const auto found = configuration->simplePending.find(value.objectIdentity);
                if (found != configuration->simplePending.end() && found->second == record)
                    configuration->simplePending.erase(found); // 在原用户callback之前退队，不依赖返回。
            }
            event = value;
        }
        event.phase = Phase::CallbackPreEntry;
        event.api = L"ThreadpoolCallbackEntry";
        event.actor = actor;
        event.object = reinterpret_cast<std::uintptr_t>(object);
        event.context = reinterpret_cast<std::uintptr_t>(context);
        event.argument = argument; event.auxiliary = auxiliary; event.transferred = transferred;
        event.lastError = error;
        if (event.kind == Kind::Simple) event.exactScheduleOperationId = event.creator.operationId;
        if (!Strong(actor)) {
            Gap(configuration, event, L"callback-current-strong-identity-unavailable", enabled);
            return; // 原用户callback仍由dispatcher调用；Unknown不送准入observer。
        }
        if (!configuration->observers.OnEntry) Gap(configuration, event, L"callback-admission-observer-unavailable", enabled);
        Emit(configuration, event, enabled);
    } catch (...) {
        Gap(configuration, event, L"callback-entry-observation-unavailable", enabled);
    }
}

// BuildContextThunk插入Record参数，Windows收到的context/environment保持原样。
// dispatcher的用户调用前，观察helper及其所有锁/guard已返回；之后不再访问Record。
void CALLBACK WorkEntry(Record* record, PTP_CALLBACK_INSTANCE instance, PVOID context, PTP_WORK work)
{
    const DWORD error = ::GetLastError();
    const auto callback = reinterpret_cast<PTP_WORK_CALLBACK>(record->callback);
    ObserveEntry(record, work, context, 0, 0, 0, error);
    ::SetLastError(error);
    callback(instance, context, work);
}
void CALLBACK SimpleEntry(Record* record, PTP_CALLBACK_INSTANCE instance, PVOID context)
{
    const DWORD error = ::GetLastError();
    const auto callback = reinterpret_cast<PTP_SIMPLE_CALLBACK>(record->callback);
    ObserveEntry(record, nullptr, context, 0, 0, 0, error);
    ::SetLastError(error);
    callback(instance, context);
}
void CALLBACK TimerEntry(Record* record, PTP_CALLBACK_INSTANCE instance, PVOID context, PTP_TIMER timer)
{
    const DWORD error = ::GetLastError();
    const auto callback = reinterpret_cast<PTP_TIMER_CALLBACK>(record->callback);
    ObserveEntry(record, timer, context, 0, 0, 0, error);
    ::SetLastError(error);
    callback(instance, context, timer);
}
void CALLBACK WaitEntry(Record* record, PTP_CALLBACK_INSTANCE instance, PVOID context, PTP_WAIT wait, TP_WAIT_RESULT result)
{
    const DWORD error = ::GetLastError();
    const auto callback = reinterpret_cast<PTP_WAIT_CALLBACK>(record->callback);
    ObserveEntry(record, wait, context, 0, result, 0, error);
    ::SetLastError(error);
    callback(instance, context, wait, result);
}
void CALLBACK IoEntry(Record* record, PTP_CALLBACK_INSTANCE instance, PVOID context, PVOID overlapped,
    ULONG result, ULONG_PTR bytes, PTP_IO io)
{
    const DWORD error = ::GetLastError();
    const auto callback = reinterpret_cast<PTP_WIN32_IO_CALLBACK>(record->callback);
    ObserveEntry(record, io, context, reinterpret_cast<std::uintptr_t>(overlapped), result, bytes, error);
    ::SetLastError(error);
    callback(instance, context, overlapped, result, bytes, io);
}
} // namespace

bool InitializeApiThreadpoolObservation(const ApiThreadpoolOriginals& originals,
    const ApiThreadpoolObservers& observers) noexcept
{
    const RestoreError restore{::GetLastError()};
    const ScopedInlineHookInternalBypass bypass;
    if (!observers.Enabled || !observers.NextOperationId || !originals.CreateWork || !originals.SubmitWork ||
        !originals.WaitWork || !originals.CloseWork || !originals.TrySubmit || !originals.CreateTimer ||
        !originals.SetTimer || !originals.WaitTimer || !originals.CloseTimer || !originals.CreateWait ||
        !originals.SetWait || !originals.WaitWait || !originals.CloseWait || !originals.CreateIo ||
        !originals.StartIo || !originals.CancelIo || !originals.WaitIo || !originals.CloseIo ||
        !originals.CreateGroup || !originals.CloseGroupMembers || !originals.CloseGroup || g_configuration.load()) return false;
    try {
        auto* configuration = new(std::nothrow) Configuration;
        if (!configuration) return false;
        configuration->originals = originals;
        configuration->observers = observers;
        HMODULE pinned = nullptr;
        if (!::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            reinterpret_cast<LPCWSTR>(&WorkEntry), &pinned)) { delete configuration; return false; }
        Configuration* expected = nullptr;
        if (!g_configuration.compare_exchange_strong(expected, configuration)) { delete configuration; return false; }
        return true; // pin/Record/thunk均为进程寿命，不卸载仍可能被Windows调用的dispatcher。
    } catch (...) { return false; }
}

PTP_WORK WINAPI ObservedCreateThreadpoolWork(PTP_WORK_CALLBACK callback, PVOID context, PTP_CALLBACK_ENVIRON environment)
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load();
    const auto registration = PrepareRegistration(configuration, Kind::Work, L"CreateThreadpoolWork",
        reinterpret_cast<std::uintptr_t>(callback), context, environment, reinterpret_cast<void*>(&WorkEntry), 3, error);
    const auto replacement = registration.record ? reinterpret_cast<PTP_WORK_CALLBACK>(registration.record->thunk) : callback;
    ::SetLastError(error);
    const auto result = configuration->originals.CreateWork(replacement, context, environment);
    const DWORD returnedError = ::GetLastError();
    CompleteRegistration(configuration, registration, reinterpret_cast<std::uintptr_t>(result), result != nullptr,
        reinterpret_cast<std::uintptr_t>(result), returnedError);
    ::SetLastError(returnedError); return result;
}
BOOL WINAPI ObservedTrySubmitThreadpoolCallback(PTP_SIMPLE_CALLBACK callback, PVOID context, PTP_CALLBACK_ENVIRON environment)
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load();
    const auto registration = PrepareRegistration(configuration, Kind::Simple, L"TrySubmitThreadpoolCallback",
        reinterpret_cast<std::uintptr_t>(callback), context, environment, reinterpret_cast<void*>(&SimpleEntry), 2, error);
    // 注册请求同时是唯一提交请求；callback可以早于TrySubmit返回，不能事后才发布原创建者身份。
    ObserveSimpleSchedule(configuration, registration, false, FALSE, error);
    ::SetLastError(error);
    const BOOL result = configuration->originals.TrySubmit(registration.record ?
        reinterpret_cast<PTP_SIMPLE_CALLBACK>(registration.record->thunk) : callback, context, environment);
    const DWORD returnedError = ::GetLastError();
    ObserveSimpleSchedule(configuration, registration, true, result, returnedError);
    CompleteRegistration(configuration, registration, 0, result != FALSE, result, returnedError);
    ::SetLastError(returnedError); return result;
}
PTP_TIMER WINAPI ObservedCreateThreadpoolTimer(PTP_TIMER_CALLBACK callback, PVOID context, PTP_CALLBACK_ENVIRON environment)
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load();
    const auto registration = PrepareRegistration(configuration, Kind::Timer, L"CreateThreadpoolTimer",
        reinterpret_cast<std::uintptr_t>(callback), context, environment, reinterpret_cast<void*>(&TimerEntry), 3, error);
    ::SetLastError(error);
    const auto result = configuration->originals.CreateTimer(registration.record ?
        reinterpret_cast<PTP_TIMER_CALLBACK>(registration.record->thunk) : callback, context, environment);
    const DWORD returnedError = ::GetLastError();
    CompleteRegistration(configuration, registration, reinterpret_cast<std::uintptr_t>(result), result != nullptr,
        reinterpret_cast<std::uintptr_t>(result), returnedError);
    ::SetLastError(returnedError); return result;
}
PTP_WAIT WINAPI ObservedCreateThreadpoolWait(PTP_WAIT_CALLBACK callback, PVOID context, PTP_CALLBACK_ENVIRON environment)
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load();
    const auto registration = PrepareRegistration(configuration, Kind::Wait, L"CreateThreadpoolWait",
        reinterpret_cast<std::uintptr_t>(callback), context, environment, reinterpret_cast<void*>(&WaitEntry), 4, error);
    ::SetLastError(error);
    const auto result = configuration->originals.CreateWait(registration.record ?
        reinterpret_cast<PTP_WAIT_CALLBACK>(registration.record->thunk) : callback, context, environment);
    const DWORD returnedError = ::GetLastError();
    CompleteRegistration(configuration, registration, reinterpret_cast<std::uintptr_t>(result), result != nullptr,
        reinterpret_cast<std::uintptr_t>(result), returnedError);
    ::SetLastError(returnedError); return result;
}
PTP_IO WINAPI ObservedCreateThreadpoolIo(HANDLE file, PTP_WIN32_IO_CALLBACK callback, PVOID context, PTP_CALLBACK_ENVIRON environment)
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load();
    const auto registration = PrepareRegistration(configuration, Kind::Io, L"CreateThreadpoolIo",
        reinterpret_cast<std::uintptr_t>(callback), context, environment, reinterpret_cast<void*>(&IoEntry), 6, error,
        reinterpret_cast<std::uintptr_t>(file));
    ::SetLastError(error);
    const auto result = configuration->originals.CreateIo(file, registration.record ?
        reinterpret_cast<PTP_WIN32_IO_CALLBACK>(registration.record->thunk) : callback, context, environment);
    const DWORD returnedError = ::GetLastError();
    CompleteRegistration(configuration, registration, reinterpret_cast<std::uintptr_t>(result), result != nullptr,
        reinterpret_cast<std::uintptr_t>(result), returnedError);
    ::SetLastError(returnedError); return result;
}
PTP_CLEANUP_GROUP WINAPI ObservedCreateThreadpoolCleanupGroup()
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load();
    const auto registration = PrepareRegistration(configuration, Kind::CleanupGroup, L"CreateThreadpoolCleanupGroup",
        0, nullptr, nullptr, nullptr, 0, error);
    ::SetLastError(error);
    const auto result = configuration->originals.CreateGroup();
    const DWORD returnedError = ::GetLastError();
    CompleteRegistration(configuration, registration, reinterpret_cast<std::uintptr_t>(result), result != nullptr,
        reinterpret_cast<std::uintptr_t>(result), returnedError);
    ::SetLastError(returnedError); return result;
}

// 原参数逐项转发；frame/lambda均平凡，无资源析构跨可能调用户代码的原API。
VOID WINAPI ObservedSubmitThreadpoolWork(PTP_WORK work)
{
    const DWORD error = ::GetLastError(); auto* c = g_configuration.load();
    const auto frame = BeginOperation(c, Kind::Work, L"SubmitThreadpoolWork", work, Phase::ScheduleRequest, FALSE, true, 0, 0, error);
    Invoke(c, frame, [=] { c->originals.SubmitWork(work); });
}
VOID WINAPI ObservedSetThreadpoolTimer(PTP_TIMER timer, PFILETIME due, DWORD period, DWORD window)
{
    const DWORD error = ::GetLastError(); auto* c = g_configuration.load();
    const auto frame = BeginOperation(c, Kind::Timer, L"SetThreadpoolTimer", timer, Phase::ScheduleRequest, FALSE,
        due != nullptr, reinterpret_cast<std::uintptr_t>(due), (std::uint64_t(period) << 32) | window, error);
    Invoke(c, frame, [=] { c->originals.SetTimer(timer, due, period, window); });
}
BOOL WINAPI ObservedSetThreadpoolTimerEx(PTP_TIMER timer, PFILETIME due, DWORD period, DWORD window)
{
    const DWORD error = ::GetLastError(); auto* c = g_configuration.load();
    const auto frame = BeginOperation(c, Kind::Timer, L"SetThreadpoolTimerEx", timer, Phase::ScheduleRequest, FALSE,
        due != nullptr, reinterpret_cast<std::uintptr_t>(due), (std::uint64_t(period) << 32) | window, error);
    return Invoke(c, frame, [=] { return c->originals.SetTimerEx(timer, due, period, window); });
}
VOID WINAPI ObservedSetThreadpoolWait(PTP_WAIT wait, HANDLE object, PFILETIME timeout)
{
    const DWORD error = ::GetLastError(); auto* c = g_configuration.load();
    const auto frame = BeginOperation(c, Kind::Wait, L"SetThreadpoolWait", wait, Phase::ScheduleRequest, FALSE,
        object != nullptr, reinterpret_cast<std::uintptr_t>(timeout), reinterpret_cast<std::uintptr_t>(object), error);
    Invoke(c, frame, [=] { c->originals.SetWait(wait, object, timeout); });
}
BOOL WINAPI ObservedSetThreadpoolWaitEx(PTP_WAIT wait, HANDLE object, PFILETIME timeout, PVOID reserved)
{
    const DWORD error = ::GetLastError(); auto* c = g_configuration.load();
    const auto frame = BeginOperation(c, Kind::Wait, L"SetThreadpoolWaitEx", wait, Phase::ScheduleRequest, FALSE,
        object != nullptr, reinterpret_cast<std::uintptr_t>(timeout), reinterpret_cast<std::uintptr_t>(object), error);
    return Invoke(c, frame, [=] { return c->originals.SetWaitEx(wait, object, timeout, reserved); });
}
VOID WINAPI ObservedStartThreadpoolIo(PTP_IO io)
{
    const DWORD error = ::GetLastError(); auto* c = g_configuration.load();
    const auto frame = BeginOperation(c, Kind::Io, L"StartThreadpoolIo", io, Phase::ScheduleRequest, FALSE, true, 0, 0, error);
    Invoke(c, frame, [=] { c->originals.StartIo(io); });
}
VOID WINAPI ObservedCancelThreadpoolIo(PTP_IO io)
{
    const DWORD error = ::GetLastError(); auto* c = g_configuration.load();
    const auto frame = BeginOperation(c, Kind::Io, L"CancelThreadpoolIo", io, Phase::CancelRequest, TRUE, false, 0, 0, error);
    Invoke(c, frame, [=] { c->originals.CancelIo(io); });
}

#define KS_TP_WAIT_AND_CLOSE(Suffix, Label, Type, KindValue, WaitMember, CloseMember) \
VOID WINAPI ObservedWaitForThreadpool##Suffix##Callbacks(Type object, BOOL cancel) \
{ \
    const DWORD error = ::GetLastError(); auto* c = g_configuration.load(); \
    const auto frame = BeginOperation(c, Kind::KindValue, L"WaitForThreadpool" Label L"Callbacks", \
        object, Phase::WaitRequest, cancel, false, 0, 0, error); \
    Invoke(c, frame, [=] { c->originals.WaitMember(object, cancel); }); \
} \
VOID WINAPI ObservedCloseThreadpool##Suffix(Type object) \
{ \
    const DWORD error = ::GetLastError(); auto* c = g_configuration.load(); \
    const auto frame = BeginOperation(c, Kind::KindValue, L"CloseThreadpool" Label, \
        object, Phase::CloseRequest, FALSE, false, 0, 0, error); \
    Invoke(c, frame, [=] { c->originals.CloseMember(object); }); \
}
KS_TP_WAIT_AND_CLOSE(Work, L"Work", PTP_WORK, Work, WaitWork, CloseWork)
KS_TP_WAIT_AND_CLOSE(Timer, L"Timer", PTP_TIMER, Timer, WaitTimer, CloseTimer)
KS_TP_WAIT_AND_CLOSE(Wait, L"Wait", PTP_WAIT, Wait, WaitWait, CloseWait)
KS_TP_WAIT_AND_CLOSE(Io, L"Io", PTP_IO, Io, WaitIo, CloseIo)
#undef KS_TP_WAIT_AND_CLOSE

VOID WINAPI ObservedCloseThreadpoolCleanupGroupMembers(PTP_CLEANUP_GROUP group, BOOL cancel, PVOID context)
{
    const DWORD error = ::GetLastError(); auto* c = g_configuration.load();
    // argument=1为本地生命周期动作标记；原cleanup context仍逐字转发。
    const auto frame = BeginOperation(c, Kind::CleanupGroup, L"CloseThreadpoolCleanupGroupMembers", group,
        Phase::CloseRequest, cancel, false, 1, reinterpret_cast<std::uintptr_t>(context), error);
    Invoke(c, frame, [=] { c->originals.CloseGroupMembers(group, cancel, context); });
}
VOID WINAPI ObservedCloseThreadpoolCleanupGroup(PTP_CLEANUP_GROUP group)
{
    const DWORD error = ::GetLastError(); auto* c = g_configuration.load();
    const auto frame = BeginOperation(c, Kind::CleanupGroup, L"CloseThreadpoolCleanupGroup", group,
        Phase::CloseRequest, FALSE, false, 0, 0, error);
    Invoke(c, frame, [=] { c->originals.CloseGroup(group); });
}
} // namespace apimon
