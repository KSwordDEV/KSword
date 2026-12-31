#pragma once
#include <Windows.h>
#include <cstdint>
#include <type_traits>
#include "ApiCallbackTransferObservation.h"

namespace apimon {
enum class ApiLegacyThreadpoolKind { WorkItem, RegisteredWait, Timer, TimerQueue };
enum class ApiLegacyThreadpoolPhase {
    RegisterRequest, RegisterReturn, ScheduleRequest, ScheduleReturn,
    CallbackPreEntry, CancelRequest, CancelReturn, CoverageGap
};
enum class ApiLegacyCompletionMode { NotApplicable, NonBlocking, CallerEvent, WaitAllCallbacks };
enum class ApiLegacyCancelOutcome { NotReported, Accepted, AcceptedPending, Rejected };

// 仅供进程内observer借用的平凡值，不新增wire/schema。creator是原注册请求的强当前身份；
// actor是本次API/真实callback的当前身份。objectIdentity是原注册operation，不是裸handle。
struct ApiLegacyThreadpoolEvent {
    ApiLegacyThreadpoolKind kind = ApiLegacyThreadpoolKind::WorkItem;
    ApiLegacyThreadpoolPhase phase = ApiLegacyThreadpoolPhase::CoverageGap;
    const wchar_t* api = nullptr;
    const wchar_t* gap = nullptr;
    std::uint64_t sessionIdentity = 0, currentSessionIdentity = 0;
    std::uint64_t objectIdentity = 0, queueIdentity = 0; // queueIdentity仅在queueIdentityKnown时可用于关联。
    std::uintptr_t object = 0, queue = 0, callback = 0, context = 0;
    std::uintptr_t outputSlot = 0, resource = 0, completionEvent = 0;
    ApiCallbackTransferObservation creator{}, actor{};
    ULONG flags = 0;
    DWORD dueTime = 0, period = 0, timeout = 0;
    BOOLEAN timerOrWaitFired = FALSE; // 原callback第二参数；wait的超时标记/timer的原布尔值，不猜调度原因。
    bool callbackBooleanKnown = false, defaultQueue = false, queueIdentityKnown = false;
    // objectHandleKnown仅指成功返回后读到了原输出槽值；发布窗口重叠时不把它认作强代次关系。
    bool objectHandleKnown = false, objectGenerationKnown = false, liveIndexBound = false;
    bool registrationReturned = false, registrationAccepted = false;
    bool hasReturn = false;
    std::uint64_t returnBits = 0;
    DWORD lastError = 0; // 原槽值；仅在FALSE时解释为本次API错误。
    std::uint64_t exactScheduleOperationId = 0; // 仅单次WorkItem使用；周期wait/timer保持0。
    // 请求/返回计数包含原失败；不能反推未进入数量、用户callback已返回或最近一次调度归属。
    std::uint64_t scheduleRequests = 0, scheduleReturns = 0, entries = 0;
    std::uint64_t cancelRequests = 0, cancelReturns = 0, inFlightCancels = 0;
    bool countersKnown = true, cancellationAccepted = false;
    bool callbacksDrainedKnown = false, callbacksDrained = false; // 已绑定代次的累计证明；不覆盖本次原返回。
    bool cancelledThroughQueue = false; // 累计状态；不计入该timer自己的cancelRequests/Returns。
    bool queueCancellationEvent = false; // 此事件来自queue API请求/原返回，而非逐timer调用了删除API。
    bool queueMembersDrainedKnown = false; // queue原同步成功不自动证明此前已单独删除的timer也排空。
    ApiLegacyCompletionMode completionMode = ApiLegacyCompletionMode::NotApplicable;
    ApiLegacyCancelOutcome cancelOutcome = ApiLegacyCancelOutcome::NotReported; // 本次原返回，与累计状态分开。
};
static_assert(std::is_trivially_copyable_v<ApiLegacyThreadpoolEvent> &&
    std::is_trivially_destructible_v<ApiLegacyThreadpoolEvent>);

struct ApiLegacyThreadpoolObservers {
    // 短谓词：停止/暂停/类别/原Hook重入；不能把首次callback尚无scope当作禁止准入请求。
    bool (*Enabled)(ApiLegacyThreadpoolPhase) noexcept = nullptr;
    std::uint64_t (*NextOperationId)() noexcept = nullptr; // 注入原handoff编号源，不能另建编号空间。
    void (*OnRegister)(const ApiLegacyThreadpoolEvent&) noexcept = nullptr;
    void (*OnSchedule)(const ApiLegacyThreadpoolEvent&) noexcept = nullptr;
    void (*OnEntry)(const ApiLegacyThreadpoolEvent&) noexcept = nullptr; // 仅请求准入，不置scope/宣称执行。
    void (*OnLifecycle)(const ApiLegacyThreadpoolEvent&) noexcept = nullptr;
    void (*OnGap)(const ApiLegacyThreadpoolEvent&) noexcept = nullptr;
    // observer须复制要保留的事件，不得持有引用、调用应用callback或非局部跳转。
};

struct ApiLegacyThreadpoolOriginals {
    decltype(&::QueueUserWorkItem) QueueWork = nullptr;
    decltype(&::RegisterWaitForSingleObject) RegisterWait = nullptr;
    decltype(&::UnregisterWait) Unregister = nullptr;
    decltype(&::UnregisterWaitEx) UnregisterEx = nullptr;
    decltype(&::CreateTimerQueue) CreateQueue = nullptr;
    decltype(&::CreateTimerQueueTimer) CreateTimer = nullptr;
    decltype(&::ChangeTimerQueueTimer) ChangeTimer = nullptr;
    decltype(&::DeleteTimerQueueTimer) DeleteTimer = nullptr;
    decltype(&::DeleteTimerQueue) DeleteQueue = nullptr;
    decltype(&::DeleteTimerQueueEx) DeleteQueueEx = nullptr;
};

// 真实trampoline准备好后、入口启用前调用一次；不解析导出、不安装hook、不热换函数表。
// 已交Windows的thunk/记录和Agent模块均保留到进程退出；仅活索引按真实取消结果移除。
// 完整必需函数表/谓词/编号源缺失则返回false，保留调用方LastError。
// wrapper仅在初始化成功后调用；外层不持有ScopedHookGuard跨原API，短重入门禁由模块处理。
// wait/timer原输出槽只在成功返回后读取；提前callback的handle保持Unknown。注册与取消窗口
// 重叠时不绑定裸handle（栅栏按wait和timer/queue两类保守划分），不从输出槽/时间猜取消代次。
// NULL timer queue保持defaultQueue=true、queueIdentityKnown=false，不伪造CreateTimerQueue编号。
// CallerEvent只记录借用值，不复制/等待/关闭该事件；未观察其signal，故不宣布callbacksDrained。
bool InitializeApiLegacyThreadpoolObservation(const ApiLegacyThreadpoolOriginals&,
    const ApiLegacyThreadpoolObservers&) noexcept;

BOOL WINAPI ObservedQueueUserWorkItem(LPTHREAD_START_ROUTINE, PVOID, ULONG);
BOOL WINAPI ObservedRegisterWaitForSingleObject(PHANDLE, HANDLE, WAITORTIMERCALLBACK, PVOID, ULONG, ULONG);
BOOL WINAPI ObservedUnregisterWait(HANDLE);
BOOL WINAPI ObservedUnregisterWaitEx(HANDLE, HANDLE);
HANDLE WINAPI ObservedCreateTimerQueue();
BOOL WINAPI ObservedCreateTimerQueueTimer(PHANDLE, HANDLE, WAITORTIMERCALLBACK, PVOID, DWORD, DWORD, ULONG);
BOOL WINAPI ObservedChangeTimerQueueTimer(HANDLE, HANDLE, ULONG, ULONG);
BOOL WINAPI ObservedDeleteTimerQueueTimer(HANDLE, HANDLE, HANDLE);
BOOL WINAPI ObservedDeleteTimerQueue(HANDLE);
BOOL WINAPI ObservedDeleteTimerQueueEx(HANDLE, HANDLE);
}
