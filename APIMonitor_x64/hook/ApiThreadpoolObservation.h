#pragma once
#include <Windows.h>
#include <cstdint>
#include <type_traits>
#include "ApiCallbackTransferObservation.h"

namespace apimon {
enum class ApiThreadpoolKind { Work, Simple, Timer, Wait, Io, CleanupGroup };
enum class ApiThreadpoolPhase {
    RegisterRequest, RegisterReturn, ScheduleRequest, ScheduleReturn,
    CallbackPreEntry, WaitRequest, WaitReturn, CancelRequest, CancelReturn,
    CloseRequest, CloseReturn, CoverageGap
};

// 仅进程内借用的平凡值，不是新wire/schema。operationId来自注入的原handoff编号源。
// creator保留原注册者强身份/注册operation/UTC；actor是本次API或callback的真实当前线程。
// 多次提交/周期timer/IO通知不能逐项归因：exactScheduleOperationId此时保持0。
struct ApiThreadpoolEvent {
    ApiThreadpoolKind kind = ApiThreadpoolKind::Work;
    ApiThreadpoolPhase phase = ApiThreadpoolPhase::CoverageGap;
    const wchar_t* api = nullptr;
    const wchar_t* gap = nullptr;
    std::uint64_t sessionIdentity = 0, currentSessionIdentity = 0; // 原注册会话/本次观察会话，跨会话只报gap。
    std::uint64_t objectIdentity = 0, cleanupGroupIdentity = 0;
    std::uintptr_t object = 0, callback = 0, context = 0, cleanupGroup = 0;
    std::uintptr_t environment = 0, resource = 0; // 原environment/TPIO文件句柄；仅读位模式。
    ApiCallbackTransferObservation creator{}, actor{};
    std::uint64_t exactScheduleOperationId = 0;
    std::uint64_t scheduleRequests = 0, scheduleReturns = 0, entries = 0;
    std::uint64_t inFlightSchedules = 0, pendingWork = 0, cancelledWork = 0;
    bool pendingWorkKnown = false, cancelledWorkKnown = true, countersKnown = true;
    bool cancelPending = false, enabledRequest = false, hasReturn = false;
    std::uint64_t returnBits = 0;
    DWORD lastError = 0; // 原LastError槽，不将void/Set*Ex的FALSE翻译为失败。
    std::uintptr_t argument = 0; // Set*的原指针/IO原overlapped；不解引用。
    std::uint64_t auxiliary = 0, transferred = 0; // Timer为period高32位/window低32位，其余为waitResult/ioResult。
};
static_assert(std::is_trivially_copyable_v<ApiThreadpoolEvent> &&
    std::is_trivially_destructible_v<ApiThreadpoolEvent>);

struct ApiThreadpoolObservers {
    // 回调仅借用事件；要异步保存须复制。observer自身不得调用用户callback或非局部跳转。
    // 检查停止/暂停/类别及HookTargets重入状态；必须短返回，不保留guard。
    // CallbackPreEntry不能以尚无scope拒绝准入请求。已有记录的生命周期维护不依赖此谓词。
    bool (*Enabled)(ApiThreadpoolPhase) noexcept = nullptr;
    std::uint64_t (*NextOperationId)() noexcept = nullptr;
    void (*OnRegister)(const ApiThreadpoolEvent&) noexcept = nullptr;
    void (*OnSchedule)(const ApiThreadpoolEvent&) noexcept = nullptr;
    // 仅请求准入，不能宣布执行成功或直接置scope；本函数返回后才调用原用户callback。
    void (*OnEntry)(const ApiThreadpoolEvent&) noexcept = nullptr;
    void (*OnLifecycle)(const ApiThreadpoolEvent&) noexcept = nullptr;
    void (*OnGap)(const ApiThreadpoolEvent&) noexcept = nullptr;
};

// HookTargets在下一批安装后传真实trampoline；本模块不解析导出或安装重复hook。
struct ApiThreadpoolOriginals {
    decltype(&::CreateThreadpoolWork) CreateWork = nullptr;
    decltype(&::SubmitThreadpoolWork) SubmitWork = nullptr;
    decltype(&::WaitForThreadpoolWorkCallbacks) WaitWork = nullptr;
    decltype(&::CloseThreadpoolWork) CloseWork = nullptr;
    decltype(&::TrySubmitThreadpoolCallback) TrySubmit = nullptr;
    decltype(&::CreateThreadpoolTimer) CreateTimer = nullptr;
    decltype(&::SetThreadpoolTimer) SetTimer = nullptr;
    decltype(&::WaitForThreadpoolTimerCallbacks) WaitTimer = nullptr;
    decltype(&::CloseThreadpoolTimer) CloseTimer = nullptr;
    decltype(&::SetThreadpoolTimerEx) SetTimerEx = nullptr; // 可选；仅非空时安装对应hook。
    decltype(&::CreateThreadpoolWait) CreateWait = nullptr;
    decltype(&::SetThreadpoolWait) SetWait = nullptr;
    decltype(&::WaitForThreadpoolWaitCallbacks) WaitWait = nullptr;
    decltype(&::CloseThreadpoolWait) CloseWait = nullptr;
    decltype(&::SetThreadpoolWaitEx) SetWaitEx = nullptr; // 同上。
    decltype(&::CreateThreadpoolIo) CreateIo = nullptr;
    decltype(&::StartThreadpoolIo) StartIo = nullptr;
    decltype(&::CancelThreadpoolIo) CancelIo = nullptr;
    decltype(&::WaitForThreadpoolIoCallbacks) WaitIo = nullptr;
    decltype(&::CloseThreadpoolIo) CloseIo = nullptr;
    decltype(&::CreateThreadpoolCleanupGroup) CreateGroup = nullptr;
    decltype(&::CloseThreadpoolCleanupGroupMembers) CloseGroupMembers = nullptr;
    decltype(&::CloseThreadpoolCleanupGroup) CloseGroup = nullptr;
};

// 一次初始化，不热换表；必须在入口启用前完成（可用既有InlineHookInstallBatch分批安装）。
// 所有已发布thunk/记录及所在Agent固定到进程退出，Close只撤活索引，不回收已发布代码。
// 返回false时不要安装本模块入口。保留LastError，完整必需表/编号源/谓词缺失则拒绝。
bool InitializeApiThreadpoolObservation(const ApiThreadpoolOriginals&, const ApiThreadpoolObservers&) noexcept;

PTP_WORK WINAPI ObservedCreateThreadpoolWork(PTP_WORK_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON);
VOID WINAPI ObservedSubmitThreadpoolWork(PTP_WORK);
VOID WINAPI ObservedWaitForThreadpoolWorkCallbacks(PTP_WORK, BOOL);
VOID WINAPI ObservedCloseThreadpoolWork(PTP_WORK);
BOOL WINAPI ObservedTrySubmitThreadpoolCallback(PTP_SIMPLE_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON);
PTP_TIMER WINAPI ObservedCreateThreadpoolTimer(PTP_TIMER_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON);
VOID WINAPI ObservedSetThreadpoolTimer(PTP_TIMER, PFILETIME, DWORD, DWORD);
BOOL WINAPI ObservedSetThreadpoolTimerEx(PTP_TIMER, PFILETIME, DWORD, DWORD);
VOID WINAPI ObservedWaitForThreadpoolTimerCallbacks(PTP_TIMER, BOOL);
VOID WINAPI ObservedCloseThreadpoolTimer(PTP_TIMER);
PTP_WAIT WINAPI ObservedCreateThreadpoolWait(PTP_WAIT_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON);
VOID WINAPI ObservedSetThreadpoolWait(PTP_WAIT, HANDLE, PFILETIME);
BOOL WINAPI ObservedSetThreadpoolWaitEx(PTP_WAIT, HANDLE, PFILETIME, PVOID);
VOID WINAPI ObservedWaitForThreadpoolWaitCallbacks(PTP_WAIT, BOOL);
VOID WINAPI ObservedCloseThreadpoolWait(PTP_WAIT);
PTP_IO WINAPI ObservedCreateThreadpoolIo(HANDLE, PTP_WIN32_IO_CALLBACK, PVOID, PTP_CALLBACK_ENVIRON);
VOID WINAPI ObservedStartThreadpoolIo(PTP_IO);
VOID WINAPI ObservedCancelThreadpoolIo(PTP_IO);
VOID WINAPI ObservedWaitForThreadpoolIoCallbacks(PTP_IO, BOOL);
VOID WINAPI ObservedCloseThreadpoolIo(PTP_IO);
PTP_CLEANUP_GROUP WINAPI ObservedCreateThreadpoolCleanupGroup();
VOID WINAPI ObservedCloseThreadpoolCleanupGroupMembers(PTP_CLEANUP_GROUP, BOOL, PVOID);
VOID WINAPI ObservedCloseThreadpoolCleanupGroup(PTP_CLEANUP_GROUP);
}
