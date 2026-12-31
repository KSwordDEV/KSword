#include "pch.h"
#include "ApiLegacyThreadpoolObservation.h"
#include "ContextThunk.h"
#include "HookEngine.h"
#include "../core/MonitorCoverage.h"
#include "../core/MonitorPipe.h"
#include <atomic>
#include <mutex>
#include <new>
#include <unordered_map>

namespace apimon {
namespace {
using Kind = ApiLegacyThreadpoolKind;
using Phase = ApiLegacyThreadpoolPhase;
using Event = ApiLegacyThreadpoolEvent;
using Completion = ApiLegacyCompletionMode;
using Outcome = ApiLegacyCancelOutcome;

// 仅内部发布窗口栅栏，不作为operationId或对象身份输出。溢出后只保留Unknown。
struct LifecycleFence {
    std::uint64_t revision = 0, inFlight = 0;
    bool known = true;
};
struct Configuration;
struct Record {
    Configuration* configuration = nullptr;
    std::uintptr_t callback = 0; // 发布后只读，不从可变Event读取用户函数。
    void* thunk = nullptr;
    Event value{}; // 以下可变字段均由configuration->mutex保护。
    Record* queueRecord = nullptr;
    Record* members = nullptr;
    Record* nextMember = nullptr;
    LifecycleFence registrationWindow{};
    std::uint64_t boundRevision = 0, unboundRevision = 0;
    bool unbound = false;
};

struct TimerKey {
    std::uintptr_t queue = 0, timer = 0;
    bool operator==(const TimerKey& other) const noexcept { return queue == other.queue && timer == other.timer; }
};
struct TimerHash {
    std::size_t operator()(const TimerKey& key) const noexcept
    {
        const auto first = std::hash<std::uintptr_t>{}(key.queue);
        return first ^ (std::hash<std::uintptr_t>{}(key.timer) + std::size_t(0x9e3779b9) + (first << 6) + (first >> 2));
    }
};
struct Configuration {
    ApiLegacyThreadpoolOriginals originals{};
    ApiLegacyThreadpoolObservers observers{};
    std::mutex mutex;
    std::unordered_map<std::uintptr_t, Record*> waits, queues;
    std::unordered_map<TimerKey, Record*, TimerHash> timers;
    LifecycleFence waitFence{}, timerFence{};
    std::uint64_t publicationRevision = 0;
    bool publicationKnown = true;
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
void Increment(std::uint64_t& number, bool& known) noexcept
{
    if (number == UINT64_MAX) known = false;
    else ++number;
}

// observer和原Send只在此短内部屏蔽中执行，不能把guard带到原API/应用callback。
void Emit(Configuration* configuration, Event event, bool enabled) noexcept
{
    if (!enabled) return;
    const RestoreError restore{::GetLastError()};
    const ScopedInlineHookInternalBypass bypass;
    try {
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
            // observer已接原API生命周期发送或AACB1；保留单一发送所有者，避免重复摘要。
            observer(event);
            return;
        }
        // 原队列只有320字符摘要；完整强身份/原参数由上面的平凡observer值回交，不把摘要当新wire。
        wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{};
        _snwprintf_s(detail, _TRUNCATE,
            L"phase=%u kind=%u gap=%s id=%llu op=%llu obj=0x%llX cb=0x%llX qid=%llu "
            L"outcome=%u mode=%u drained=%u/%u gen=%u bound=%u error=%lu",
            unsigned(event.phase), unsigned(event.kind), event.gap ? event.gap : L"none",
            event.objectIdentity, event.actor.operationId, static_cast<unsigned long long>(event.object),
            static_cast<unsigned long long>(event.callback), event.queueIdentity,
            unsigned(event.cancelOutcome), unsigned(event.completionMode),
            event.callbacksDrainedKnown ? 1u : 0u, event.callbacksDrained ? 1u : 0u,
            event.objectGenerationKnown ? 1u : 0u, event.liveIndexBound ? 1u : 0u, event.lastError);
        const bool entryOnly = event.phase == Phase::RegisterRequest || event.phase == Phase::ScheduleRequest ||
            event.phase == Phase::CallbackPreEntry || event.phase == Phase::CancelRequest;
        if (!SendMonitorEventRawWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"BehaviorAnalysis",
            event.api ? event.api : L"LegacyThreadpoolObservation", 0, detail, event.hasReturn, event.returnBits,
            false, 0, 0, entryOnly ? ks::winapi_monitor::EventResultKind::EntryOnly :
                ks::winapi_monitor::EventResultKind::StatusUnknown, event.actor.operationId) && configuration->observers.OnGap) {
            event.phase = Phase::CoverageGap;
            event.gap = L"original-send-queue-rejected";
            configuration->observers.OnGap(event); // 不重发、不另建通道，不猜scope/停止/队列拒绝的原因。
        }
    } catch (...) {
        if (configuration->observers.OnGap) {
            event.phase = Phase::CoverageGap;
            event.gap = L"original-observation-or-send-unavailable";
            configuration->observers.OnGap(event);
        }
    }
}
void Gap(Configuration* configuration, Event event, const wchar_t* reason, bool enabled) noexcept
{
    event.phase = Phase::CoverageGap;
    event.gap = reason;
    Emit(configuration, event, enabled);
}

// 原输出指针原样传Windows；成功返回后仅用RPM读取，不替换输出槽，也不读失败调用的旧值。
bool ReadReturnedHandle(std::uintptr_t slot, std::uintptr_t& value) noexcept
{
    value = 0;
    if (!slot || slot > UINTPTR_MAX - sizeof(HANDLE)) return false;
    HANDLE handle = nullptr;
    SIZE_T read = 0;
    if (!::ReadProcessMemory(::GetCurrentProcess(), reinterpret_cast<const void*>(slot), &handle, sizeof(handle), &read) ||
        read != sizeof(handle) || !handle || handle == INVALID_HANDLE_VALUE) return false;
    value = reinterpret_cast<std::uintptr_t>(handle);
    return true;
}
LifecycleFence& Fence(Configuration* configuration, Kind kind) noexcept
{
    return kind == Kind::RegisteredWait ? configuration->waitFence : configuration->timerFence;
}
bool SameWindow(const LifecycleFence& before, const LifecycleFence& after) noexcept
{
    return before.known && after.known && !before.inFlight && !after.inFlight && before.revision == after.revision;
}

struct Registration {
    Record* record = nullptr;
    Event request{};
    LifecycleFence fence{};
    bool enabled = false;
};
struct Operation {
    Record* record = nullptr;
    Record* memberHead = nullptr; // 在删除请求冻结的不可变成员链；创建只会在队列头部前插。
    Event request{};
    LifecycleFence cancellationWindow{};
    std::uint64_t memberFence = 0;
    bool memberFenceKnown = false, enabled = false, fenceStarted = false, observed = false;
};
static_assert(std::is_trivially_copyable_v<Registration> && std::is_trivially_destructible_v<Registration>);
static_assert(std::is_trivially_copyable_v<Operation> && std::is_trivially_destructible_v<Operation>);

// 每个Record只绑定/退役一次，所以本次批次不需要可被另一并发删除覆盖的retireBatch标记。
bool MemberAtRequest(const Record* member, const Operation& operation) noexcept
{
    return member->boundRevision && member->boundRevision <= operation.memberFence &&
        (!member->unbound || (member->unboundRevision && member->unboundRevision > operation.memberFence));
}

void EmitQueueMembers(Configuration* configuration, const Operation& operation, bool returned, BOOL result, DWORD error) noexcept
{
    if (!operation.enabled || !operation.record || operation.request.kind != Kind::TimerQueue ||
        !operation.memberFenceKnown) return;
    const RestoreError restore{error};
    const ScopedInlineHookInternalBypass bypass;
    // 链节点/nextMember进程寿命且链接后只读；observer在锁外，不持vector/shared_ptr跨原API。
    for (auto* member = operation.memberHead; member; member = member->nextMember) {
        try {
            Event event{};
            bool included = false;
            {
                std::lock_guard lock(configuration->mutex);
                included = MemberAtRequest(member, operation);
                if (included) event = member->value;
            }
            if (!included) continue;
            event.phase = returned ? Phase::CancelReturn : Phase::CancelRequest;
            event.api = operation.request.api;
            event.actor = operation.request.actor;
            event.queueCancellationEvent = true;
            event.completionMode = operation.request.completionMode;
            event.completionEvent = operation.request.completionEvent;
            event.cancelOutcome = !returned ? Outcome::NotReported : (result ? Outcome::Accepted :
                (error == ERROR_IO_PENDING ? Outcome::AcceptedPending : Outcome::Rejected));
            event.hasReturn = returned; event.returnBits = returned ? std::uint64_t(result) : 0; event.lastError = error;
            Emit(configuration, event, true);
        } catch (...) { Gap(configuration, operation.request, L"queue-member-observation-unavailable", true); }
    }
}

DWORD WINAPI WorkEntry(Record*, PVOID);
void CALLBACK WaitOrTimerEntry(Record*, PVOID, BOOLEAN);

Registration PrepareRegistration(Configuration* configuration, Event request, DWORD error) noexcept
{
    Registration result{};
    request.phase = Phase::RegisterRequest;
    request.lastError = error;
    result.request = request;
    result.enabled = Enabled(configuration, Phase::RegisterRequest);
    if (!result.enabled) return result;
    const RestoreError restore{error};
    const ScopedInlineHookInternalBypass bypass;
    Record* unpublished = nullptr;
    try {
        request.sessionIdentity = CurrentMonitorSessionIdentity();
        request.creator = request.actor = Actor(configuration, request.callback, error);
        request.objectIdentity = request.creator.operationId;
        if (request.kind == Kind::WorkItem) request.exactScheduleOperationId = request.objectIdentity;
        result.request = request;
        if (!request.sessionIdentity || !Strong(request.creator) || (!request.callback && request.kind != Kind::TimerQueue)) {
            Gap(configuration, request, L"callback-session-or-strong-creator-unavailable", true);
            return result;
        }
        unpublished = new(std::nothrow) Record;
        if (!unpublished) {
            Gap(configuration, request, L"registration-allocation-failed", true);
            return result;
        }
        bool unknownQueue = false;
        {
            std::lock_guard lock(configuration->mutex);
            result.fence = Fence(configuration, request.kind);
            if (request.kind == Kind::Timer) {
                request.defaultQueue = request.queue == 0;
                if (!request.defaultQueue) {
                    const auto found = configuration->queues.find(request.queue);
                    if (found != configuration->queues.end() && !found->second->value.cancellationAccepted) {
                        unpublished->queueRecord = found->second;
                        request.queueIdentity = found->second->value.objectIdentity;
                        request.queueIdentityKnown = true;
                    } else unknownQueue = true;
                }
            }
            unpublished->configuration = configuration;
            unpublished->callback = request.callback;
            unpublished->registrationWindow = result.fence;
            unpublished->value = request;
            // Build放在最后一个可能失败的发布步骤。成功后只做平凡赋值/链表连接，不再分配容器节点。
            if (request.callback) unpublished->thunk = BuildContextThunk(unpublished,
                request.kind == Kind::WorkItem ? reinterpret_cast<void*>(&WorkEntry) :
                    reinterpret_cast<void*>(&WaitOrTimerEntry), request.kind == Kind::WorkItem ? 1 : 2);
            if (!request.callback || unpublished->thunk) {
                if (auto* queue = unpublished->queueRecord) {
                    unpublished->nextMember = queue->members;
                    queue->members = unpublished;
                }
                result.record = unpublished;
                unpublished = nullptr;
            }
            result.request = request;
        }
        delete unpublished; // 只有未成功生成thunk的Record仍在此；成功thunk连同Record进程寿命。
        unpublished = nullptr;
        if (!result.record) Gap(configuration, request, L"callback-thunk-unavailable", true);
        if (unknownQueue) Gap(configuration, request, L"timer-queue-generation-unobserved", true);
        Emit(configuration, request, true);
    } catch (...) {
        delete unpublished; // 获取锁等发生在Build之前；不释放已交Windows的代码/记录。
        Gap(configuration, result.request, L"registration-observation-unavailable", true);
    }
    return result;
}

// 只撤与本Record相等的活索引；旧取消返回不能删除同地址新注册。
void Unbind(Configuration* configuration, Record* record) noexcept
{
    auto& value = record->value;
    if (!record->unbound && value.liveIndexBound) {
        record->unbound = true;
        Increment(configuration->publicationRevision, configuration->publicationKnown);
        if (configuration->publicationKnown) record->unboundRevision = configuration->publicationRevision;
    }
    if (value.kind == Kind::Timer) {
        const auto found = configuration->timers.find({value.queue, value.object});
        if (found != configuration->timers.end() && found->second == record) configuration->timers.erase(found);
    } else if (value.kind == Kind::RegisteredWait || value.kind == Kind::TimerQueue) {
        auto& index = value.kind == Kind::RegisteredWait ? configuration->waits : configuration->queues;
        const auto found = index.find(value.object);
        if (found != index.end() && found->second == record) index.erase(found);
    }
    value.liveIndexBound = false;
}

// 调用方已在同一把锁内核过冲突和发布窗口；不覆盖任何已存在代次。
bool Bind(Configuration* configuration, Record* record)
{
    auto& value = record->value;
    if (value.kind == Kind::Timer) {
        const TimerKey key{value.queue, value.object};
        if (!configuration->timers.emplace(key, record).second) return false;
    } else {
        auto& index = value.kind == Kind::RegisteredWait ? configuration->waits : configuration->queues;
        if (!index.emplace(value.object, record).second) return false;
    }
    value.objectGenerationKnown = value.liveIndexBound = true;
    Increment(configuration->publicationRevision, configuration->publicationKnown);
    if (configuration->publicationKnown) record->boundRevision = configuration->publicationRevision;
    return true;
}

Record* IndexedHandle(Configuration* configuration, const Event& value) noexcept
{
    if (value.kind == Kind::Timer) {
        const auto found = configuration->timers.find({value.queue, value.object});
        return found == configuration->timers.end() ? nullptr : found->second;
    }
    auto& index = value.kind == Kind::RegisteredWait ? configuration->waits : configuration->queues;
    const auto found = index.find(value.object);
    return found == index.end() ? nullptr : found->second;
}

void CompleteRegistration(Configuration* configuration, const Registration& registration, BOOL accepted,
    std::uintptr_t directHandle, std::uint64_t returnBits, DWORD error) noexcept
{
    if (!registration.enabled) return;
    const RestoreError restore{error};
    const ScopedInlineHookInternalBypass bypass;
    auto event = registration.request;
    const wchar_t* gap = nullptr;
    std::uintptr_t handle = directHandle;
    bool handleKnown = false;
    if (accepted && event.kind != Kind::WorkItem) {
        handleKnown = event.kind == Kind::TimerQueue ? handle != 0 : ReadReturnedHandle(event.outputSlot, handle);
        if (!handleKnown) gap = L"successful-registration-output-handle-unreadable";
    }
    event.object = handleKnown ? handle : 0;
    event.objectHandleKnown = handleKnown;
    try {
        if (auto* record = registration.record) {
            std::lock_guard lock(configuration->mutex);
            auto& value = record->value;
            value.registrationReturned = true;
            value.registrationAccepted = accepted != FALSE;
            value.object = handleKnown ? handle : 0;
            value.objectHandleKnown = handleKnown;
            if (accepted && value.kind != Kind::WorkItem) {
                auto* conflict = handleKnown ? IndexedHandle(configuration, value) : nullptr;
                if (conflict && conflict != record) {
                    // 即使本次发布窗口有取消交错，也不能留下指向另一代次的裸handle可认领索引。
                    // 双方callback继续持各自原Record；这里只把当前handle关系退回Unknown。
                    conflict->value.objectGenerationKnown = false;
                    Unbind(configuration, conflict);
                    gap = L"returned-handle-generation-conflict";
                }
                const bool queueCurrent = value.kind != Kind::Timer || value.defaultQueue ||
                    (record->queueRecord && !record->queueRecord->value.cancellationAccepted &&
                        record->queueRecord->value.liveIndexBound);
                const bool stableWindow = SameWindow(registration.fence, Fence(configuration, value.kind));
                if (value.kind == Kind::Timer && (!stableWindow || !queueCurrent)) value.queueIdentityKnown = false;
                if (!conflict || conflict == record) {
                    if (!stableWindow) {
                        gap = L"registration-overlapped-cancellation-handle-generation-unknown";
                    } else if (!queueCurrent) {
                        gap = L"registration-timer-queue-generation-unknown";
                    }
                    else if (handleKnown && !Bind(configuration, record)) gap = L"returned-handle-generation-conflict";
                }
            }
            event = value; // callback可先进入，保留entries和原注册身份，不重设计数。
        } else {
            event.countersKnown = false;
            gap = L"registration-passthrough-untracked";
        }
    } catch (...) { event.countersKnown = false; gap = L"registration-return-index-unavailable"; }
    event.phase = Phase::RegisterReturn;
    event.actor = registration.request.actor;
    event.registrationReturned = true;
    event.registrationAccepted = accepted != FALSE;
    event.hasReturn = true; event.returnBits = returnBits; event.lastError = error;
    if (gap) Gap(configuration, event, gap, true);
    Emit(configuration, event, true);
    if (registration.record && event.kind == Kind::TimerQueue && !accepted) {
        // 队列没有thunk，失败时从未发布索引，也没有成员可能借用它。
        delete registration.record;
    }
}

void ObserveInitialSchedule(Configuration* configuration, const Registration& registration,
    bool returned, BOOL result, DWORD error) noexcept
{
    if (!registration.enabled || registration.request.kind == Kind::TimerQueue) return;
    const RestoreError restore{error};
    const ScopedInlineHookInternalBypass bypass;
    auto event = registration.request;
    try {
        if (registration.record) {
            std::lock_guard lock(configuration->mutex);
            auto& value = registration.record->value;
            if (returned) Increment(value.scheduleReturns, value.countersKnown);
            else Increment(value.scheduleRequests, value.countersKnown);
            event = value;
        } else event.countersKnown = false;
        event.phase = returned ? Phase::ScheduleReturn : Phase::ScheduleRequest;
        event.actor = registration.request.actor;
        event.hasReturn = returned; event.returnBits = returned ? std::uint64_t(result) : 0;
        event.lastError = error;
        Emit(configuration, event, true);
    } catch (...) { Gap(configuration, event, L"initial-schedule-observation-unavailable", true); }
}

Completion CompletionMode(HANDLE handle) noexcept
{
    if (handle == INVALID_HANDLE_VALUE) return Completion::WaitAllCallbacks;
    return handle ? Completion::CallerEvent : Completion::NonBlocking;
}

Operation BeginOperation(Configuration* configuration, Event request, DWORD error) noexcept
{
    Operation result{};
    if (IsInlineHookInternalBypassActive()) return result;
    result.observed = true;
    result.enabled = Enabled(configuration, request.phase);
    const RestoreError restore{error};
    const ScopedInlineHookInternalBypass bypass;
    request.lastError = error;
    request.countersKnown = false; // 裸handle未关联记录时，0不是已知计数。
    request.defaultQueue = request.kind == Kind::Timer && request.queue == 0;
    result.request = request;
    try {
        if (result.enabled) request.actor = Actor(configuration, 0, error);
        result.request = request;
        {
            std::lock_guard lock(configuration->mutex);
            if (request.phase == Phase::CancelRequest) {
                auto& fence = Fence(configuration, request.kind);
                Increment(fence.revision, fence.known);
                Increment(fence.inFlight, fence.known);
                result.fenceStarted = true;
                result.cancellationWindow = fence;
            }
            if (request.kind == Kind::Timer) {
                const auto found = configuration->timers.find({request.queue, request.object});
                if (found != configuration->timers.end()) result.record = found->second;
                // 同一裸queue地址必须仍是原代次；默认队列没有可复用的用户队列句柄。
                if (result.record && !result.record->value.defaultQueue) {
                    const auto queue = configuration->queues.find(request.queue);
                    if (queue == configuration->queues.end() || queue->second != result.record->queueRecord)
                        result.record = nullptr;
                }
            } else {
                auto& index = request.kind == Kind::RegisteredWait ? configuration->waits : configuration->queues;
                const auto found = index.find(request.object);
                if (found != index.end()) result.record = found->second;
            }
            if (auto* record = result.record) {
                auto& value = record->value;
                if (request.phase == Phase::ScheduleRequest) Increment(value.scheduleRequests, value.countersKnown);
                else {
                    Increment(value.cancelRequests, value.countersKnown);
                    Increment(value.inFlightCancels, value.countersKnown);
                    result.memberFence = configuration->publicationRevision;
                    result.memberFenceKnown = configuration->publicationKnown;
                    if (value.kind == Kind::TimerQueue) result.memberHead = record->members;
                }
                auto& event = result.request;
                event = value;
                event.phase = request.phase; event.api = request.api; event.actor = request.actor;
                event.completionMode = request.completionMode; event.completionEvent = request.completionEvent;
                event.cancelOutcome = Outcome::NotReported;
                if (request.phase == Phase::ScheduleRequest) { event.dueTime = request.dueTime; event.period = request.period; }
                event.lastError = error;
            }
        }
        if (result.enabled && !Strong(result.request.actor))
            Gap(configuration, result.request, L"operation-current-strong-identity-unavailable", true);
        if (!result.record) Gap(configuration, result.request, L"object-generation-unobserved", result.enabled);
        Emit(configuration, result.request, result.enabled);
        EmitQueueMembers(configuration, result, false, FALSE, error);
    } catch (...) { Gap(configuration, result.request, L"operation-observation-unavailable", result.enabled); }
    return result;
}

void AcceptCancellation(Configuration* configuration, Record* record, bool drained, bool throughQueue) noexcept
{
    auto& value = record->value;
    value.cancellationAccepted = true; // 单调累计，另一并发FALSE不能撤销已接受的取消。
    value.cancelledThroughQueue = value.cancelledThroughQueue || throughQueue;
    if (drained) { value.callbacksDrainedKnown = true; value.callbacksDrained = true; }
    Unbind(configuration, record);
}

void EndOperation(Configuration* configuration, const Operation& operation, BOOL result, DWORD error) noexcept
{
    if (!operation.observed) return;
    const RestoreError restore{error};
    const ScopedInlineHookInternalBypass bypass;
    auto event = operation.request;
    const bool cancel = event.phase == Phase::CancelRequest;
    const bool pending = cancel && !result && error == ERROR_IO_PENDING;
    const bool accepted = cancel && (result != FALSE || pending);
    // 原FALSE/ERROR_IO_PENDING即使使用INVALID_HANDLE_VALUE也不宣称已等待完成。
    const bool drained = cancel && result != FALSE && event.completionMode == Completion::WaitAllCallbacks;
    bool membersDrained = false;
    const wchar_t* gap = nullptr;
    try {
        {
            std::lock_guard lock(configuration->mutex);
            if (operation.fenceStarted) {
                auto& fence = Fence(configuration, event.kind);
                const auto& before = operation.cancellationWindow;
                // 其它取消可能先把timer从队列移走，原queue同步返回便不能证明那个timer的callback已排空。
                membersDrained = drained && operation.memberFenceKnown && configuration->publicationKnown && before.known && fence.known &&
                    before.inFlight == 1 && fence.inFlight == 1 && before.revision == fence.revision;
                if (fence.inFlight) --fence.inFlight;
                else fence.known = false;
            }
            if (auto* record = operation.record) {
                auto& value = record->value;
                if (cancel) {
                    Increment(value.cancelReturns, value.countersKnown);
                    if (value.inFlightCancels) --value.inFlightCancels;
                    else value.countersKnown = false;
                    if (accepted) {
                        AcceptCancellation(configuration, record, drained, false);
                        if (value.kind == Kind::TimerQueue) {
                            value.queueMembersDrainedKnown = value.queueMembersDrainedKnown || membersDrained;
                            if (!operation.memberFenceKnown || !configuration->publicationKnown)
                                gap = L"queue-member-publication-fence-unknown";
                            else if (drained && !membersDrained) gap = L"queue-member-drain-overlapped-cancellation";
                            if (operation.memberFenceKnown) for (auto* member = operation.memberHead; member; member = member->nextMember) {
                                // 只结算在本次删除请求之前已成功返回的原队列成员；不把重叠创建归入批次。
                                if (MemberAtRequest(member, operation))
                                    AcceptCancellation(configuration, member, membersDrained, true);
                            }
                        }
                    }
                } else Increment(value.scheduleReturns, value.countersKnown);
                const auto request = event;
                event = value;
                event.api = request.api; event.actor = request.actor;
                event.completionMode = request.completionMode; event.completionEvent = request.completionEvent;
                if (!cancel) { event.dueTime = request.dueTime; event.period = request.period; }
            }
        }
    } catch (...) { gap = L"operation-return-observation-unavailable"; }
    event.phase = cancel ? Phase::CancelReturn : Phase::ScheduleReturn;
    event.hasReturn = true; event.returnBits = std::uint64_t(result); event.lastError = error;
    event.cancelOutcome = cancel ? (pending ? Outcome::AcceptedPending :
        (result ? Outcome::Accepted : Outcome::Rejected)) : Outcome::NotReported;
    if (gap) Gap(configuration, event, gap, operation.enabled);
    Emit(configuration, event, operation.enabled);
    EmitQueueMembers(configuration, operation, true, result, error);
}

// frame/Call均为平凡值。原API不返回时，没有待析构guard/锁/引用或TLS恢复责任。
template<class Call>
BOOL Invoke(Configuration* configuration, const Operation& operation, DWORD error, Call call)
{
    static_assert(std::is_trivially_copyable_v<Call> && std::is_trivially_destructible_v<Call>);
    ::SetLastError(error);
    const BOOL result = call(); // 恰一次原trampoline，不重试取消/更改操作。
    const DWORD returnedError = ::GetLastError();
    EndOperation(configuration, operation, result, returnedError);
    ::SetLastError(returnedError);
    return result;
}

void ObserveEntry(Record* record, PVOID context, BOOLEAN originalBoolean, bool booleanKnown, DWORD error) noexcept
{
    auto* configuration = record->configuration;
    const bool enabled = Enabled(configuration, Phase::CallbackPreEntry);
    const RestoreError restore{error};
    const ScopedInlineHookInternalBypass bypass;
    Event event{};
    try {
        const auto actor = enabled ? Actor(configuration, record->callback, error) : ApiCallbackTransferObservation{};
        {
            std::lock_guard lock(configuration->mutex);
            Increment(record->value.entries, record->value.countersKnown);
            event = record->value;
            if (event.kind == Kind::Timer && !event.registrationReturned &&
                !SameWindow(record->registrationWindow, configuration->timerFence)) event.queueIdentityKnown = false;
        }
        event.phase = Phase::CallbackPreEntry;
        event.api = L"LegacyThreadpoolCallbackEntry";
        event.actor = actor;
        event.context = reinterpret_cast<std::uintptr_t>(context);
        event.timerOrWaitFired = originalBoolean; event.callbackBooleanKnown = booleanKnown;
        event.lastError = error;
        if (!Strong(actor)) {
            Gap(configuration, event, L"callback-current-strong-identity-unavailable", enabled);
            return; // 未知不送准入observer；dispatcher仍原样调用用户函数。
        }
        if (!configuration->observers.OnEntry) Gap(configuration, event, L"callback-admission-observer-unavailable", enabled);
        Emit(configuration, event, enabled);
    } catch (...) { Gap(configuration, event, L"callback-entry-observation-unavailable", enabled); }
}

DWORD WINAPI WorkEntry(Record* record, PVOID context)
{
    const DWORD error = ::GetLastError();
    const auto callback = reinterpret_cast<LPTHREAD_START_ROUTINE>(record->callback);
    ObserveEntry(record, context, FALSE, false, error);
    ::SetLastError(error);
    return callback(context); // 原DWORD返回逐位保留；之后不访问Record，也不运行观察析构。
}
void CALLBACK WaitOrTimerEntry(Record* record, PVOID context, BOOLEAN originalBoolean)
{
    const DWORD error = ::GetLastError();
    const auto callback = reinterpret_cast<WAITORTIMERCALLBACK>(record->callback);
    ObserveEntry(record, context, originalBoolean, true, error);
    ::SetLastError(error);
    callback(context, originalBoolean);
}
} // namespace

bool InitializeApiLegacyThreadpoolObservation(const ApiLegacyThreadpoolOriginals& originals,
    const ApiLegacyThreadpoolObservers& observers) noexcept
{
    const RestoreError restore{::GetLastError()};
    const ScopedInlineHookInternalBypass bypass;
    if (!observers.Enabled || !observers.NextOperationId || !originals.QueueWork || !originals.RegisterWait ||
        !originals.Unregister || !originals.UnregisterEx || !originals.CreateQueue || !originals.CreateTimer ||
        !originals.ChangeTimer || !originals.DeleteTimer || !originals.DeleteQueue || !originals.DeleteQueueEx ||
        g_configuration.load(std::memory_order_acquire)) return false;
    Configuration* unpublished = nullptr;
    try {
        unpublished = new(std::nothrow) Configuration;
        if (!unpublished) return false;
        unpublished->originals = originals;
        unpublished->observers = observers;
        HMODULE pinned = nullptr;
        if (!::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            reinterpret_cast<LPCWSTR>(&WorkEntry), &pinned)) { delete unpublished; return false; }
        Configuration* expected = nullptr;
        if (!g_configuration.compare_exchange_strong(expected, unpublished, std::memory_order_release,
            std::memory_order_relaxed)) { delete unpublished; return false; }
        return true; // Windows可能持有thunk；Agent/已发布代码/记录均保留到进程退出。
    } catch (...) { delete unpublished; return false; }
}

BOOL WINAPI ObservedQueueUserWorkItem(LPTHREAD_START_ROUTINE callback, PVOID context, ULONG flags)
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load(std::memory_order_acquire);
    Event request{};
    request.kind = Kind::WorkItem; request.api = L"QueueUserWorkItem";
    request.callback = reinterpret_cast<std::uintptr_t>(callback);
    request.context = reinterpret_cast<std::uintptr_t>(context); request.flags = flags;
    const auto registration = PrepareRegistration(configuration, request, error);
    ObserveInitialSchedule(configuration, registration, false, FALSE, error);
    ::SetLastError(error);
    const BOOL result = configuration->originals.QueueWork(registration.record ?
        reinterpret_cast<LPTHREAD_START_ROUTINE>(registration.record->thunk) : callback, context, flags);
    const DWORD returnedError = ::GetLastError();
    CompleteRegistration(configuration, registration, result, 0, std::uint64_t(result), returnedError);
    ObserveInitialSchedule(configuration, registration, true, result, returnedError);
    ::SetLastError(returnedError); return result;
}

BOOL WINAPI ObservedRegisterWaitForSingleObject(PHANDLE output, HANDLE object, WAITORTIMERCALLBACK callback,
    PVOID context, ULONG timeout, ULONG flags)
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load(std::memory_order_acquire);
    Event request{};
    request.kind = Kind::RegisteredWait; request.api = L"RegisterWaitForSingleObject";
    request.callback = reinterpret_cast<std::uintptr_t>(callback);
    request.context = reinterpret_cast<std::uintptr_t>(context); request.outputSlot = reinterpret_cast<std::uintptr_t>(output);
    request.resource = reinterpret_cast<std::uintptr_t>(object); request.timeout = timeout; request.flags = flags;
    const auto registration = PrepareRegistration(configuration, request, error);
    ObserveInitialSchedule(configuration, registration, false, FALSE, error);
    ::SetLastError(error);
    const BOOL result = configuration->originals.RegisterWait(output, object, registration.record ?
        reinterpret_cast<WAITORTIMERCALLBACK>(registration.record->thunk) : callback, context, timeout, flags);
    const DWORD returnedError = ::GetLastError();
    CompleteRegistration(configuration, registration, result, 0, std::uint64_t(result), returnedError);
    ObserveInitialSchedule(configuration, registration, true, result, returnedError);
    ::SetLastError(returnedError); return result;
}

HANDLE WINAPI ObservedCreateTimerQueue()
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load(std::memory_order_acquire);
    Event request{}; request.kind = Kind::TimerQueue; request.api = L"CreateTimerQueue";
    const auto registration = PrepareRegistration(configuration, request, error);
    ::SetLastError(error);
    const HANDLE result = configuration->originals.CreateQueue();
    const DWORD returnedError = ::GetLastError();
    CompleteRegistration(configuration, registration, result != nullptr, reinterpret_cast<std::uintptr_t>(result),
        reinterpret_cast<std::uintptr_t>(result), returnedError);
    ::SetLastError(returnedError); return result;
}

BOOL WINAPI ObservedCreateTimerQueueTimer(PHANDLE output, HANDLE queue, WAITORTIMERCALLBACK callback,
    PVOID context, DWORD due, DWORD period, ULONG flags)
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load(std::memory_order_acquire);
    Event request{};
    request.kind = Kind::Timer; request.api = L"CreateTimerQueueTimer";
    request.callback = reinterpret_cast<std::uintptr_t>(callback);
    request.context = reinterpret_cast<std::uintptr_t>(context); request.outputSlot = reinterpret_cast<std::uintptr_t>(output);
    request.queue = reinterpret_cast<std::uintptr_t>(queue); request.dueTime = due; request.period = period; request.flags = flags;
    const auto registration = PrepareRegistration(configuration, request, error);
    ObserveInitialSchedule(configuration, registration, false, FALSE, error);
    ::SetLastError(error);
    const BOOL result = configuration->originals.CreateTimer(output, queue, registration.record ?
        reinterpret_cast<WAITORTIMERCALLBACK>(registration.record->thunk) : callback, context, due, period, flags);
    const DWORD returnedError = ::GetLastError();
    CompleteRegistration(configuration, registration, result, 0, std::uint64_t(result), returnedError);
    ObserveInitialSchedule(configuration, registration, true, result, returnedError);
    ::SetLastError(returnedError); return result;
}

BOOL WINAPI ObservedChangeTimerQueueTimer(HANDLE queue, HANDLE timer, ULONG due, ULONG period)
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load(std::memory_order_acquire);
    Event request{};
    request.kind = Kind::Timer; request.phase = Phase::ScheduleRequest; request.api = L"ChangeTimerQueueTimer";
    request.queue = reinterpret_cast<std::uintptr_t>(queue); request.object = reinterpret_cast<std::uintptr_t>(timer);
    request.dueTime = due; request.period = period;
    const auto operation = BeginOperation(configuration, request, error);
    return Invoke(configuration, operation, error, [=] { return configuration->originals.ChangeTimer(queue, timer, due, period); });
}

BOOL WINAPI ObservedUnregisterWait(HANDLE wait)
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load(std::memory_order_acquire);
    Event request{};
    request.kind = Kind::RegisteredWait; request.phase = Phase::CancelRequest; request.api = L"UnregisterWait";
    request.object = reinterpret_cast<std::uintptr_t>(wait); request.completionMode = Completion::NonBlocking;
    const auto operation = BeginOperation(configuration, request, error);
    return Invoke(configuration, operation, error, [=] { return configuration->originals.Unregister(wait); });
}
BOOL WINAPI ObservedUnregisterWaitEx(HANDLE wait, HANDLE completion)
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load(std::memory_order_acquire);
    Event request{};
    request.kind = Kind::RegisteredWait; request.phase = Phase::CancelRequest; request.api = L"UnregisterWaitEx";
    request.object = reinterpret_cast<std::uintptr_t>(wait);
    request.completionEvent = reinterpret_cast<std::uintptr_t>(completion); request.completionMode = CompletionMode(completion);
    const auto operation = BeginOperation(configuration, request, error);
    return Invoke(configuration, operation, error, [=] { return configuration->originals.UnregisterEx(wait, completion); });
}
BOOL WINAPI ObservedDeleteTimerQueueTimer(HANDLE queue, HANDLE timer, HANDLE completion)
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load(std::memory_order_acquire);
    Event request{};
    request.kind = Kind::Timer; request.phase = Phase::CancelRequest; request.api = L"DeleteTimerQueueTimer";
    request.object = reinterpret_cast<std::uintptr_t>(timer); request.queue = reinterpret_cast<std::uintptr_t>(queue);
    request.completionEvent = reinterpret_cast<std::uintptr_t>(completion); request.completionMode = CompletionMode(completion);
    const auto operation = BeginOperation(configuration, request, error);
    return Invoke(configuration, operation, error, [=] { return configuration->originals.DeleteTimer(queue, timer, completion); });
}
BOOL WINAPI ObservedDeleteTimerQueue(HANDLE queue)
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load(std::memory_order_acquire);
    Event request{};
    request.kind = Kind::TimerQueue; request.phase = Phase::CancelRequest; request.api = L"DeleteTimerQueue";
    request.object = reinterpret_cast<std::uintptr_t>(queue); request.completionMode = Completion::NonBlocking;
    const auto operation = BeginOperation(configuration, request, error);
    return Invoke(configuration, operation, error, [=] { return configuration->originals.DeleteQueue(queue); });
}
BOOL WINAPI ObservedDeleteTimerQueueEx(HANDLE queue, HANDLE completion)
{
    const DWORD error = ::GetLastError(); auto* configuration = g_configuration.load(std::memory_order_acquire);
    Event request{};
    request.kind = Kind::TimerQueue; request.phase = Phase::CancelRequest; request.api = L"DeleteTimerQueueEx";
    request.object = reinterpret_cast<std::uintptr_t>(queue);
    request.completionEvent = reinterpret_cast<std::uintptr_t>(completion); request.completionMode = CompletionMode(completion);
    const auto operation = BeginOperation(configuration, request, error);
    return Invoke(configuration, operation, error, [=] { return configuration->originals.DeleteQueueEx(queue, completion); });
}
} // namespace apimon
