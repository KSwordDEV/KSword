#pragma once
#include "ApiCallbackTransferObservation.h"

namespace apimon {
enum class ApiFiberOperation {
    ConvertThread, ConvertThreadEx, Create, CreateEx, Switch, Delete, FirstEntry, ConvertToThread,
};
enum class ApiFiberStage { CallRequested, CallReturned, CallbackPreEntry };
enum class ApiFiberCoverage {
    WrappedStartRoutine,
    ConvertedThread, // 无start routine；不能制造首次callback或恢复IP。
    OriginalUnwrapped,
    UnknownLifetime,
    RegistrationSessionGap,
};
struct ApiFiberEvent {
    ApiFiberOperation operation = ApiFiberOperation::Create;
    ApiFiberStage stage = ApiFiberStage::CallReturned;
    ApiFiberCoverage coverage = ApiFiberCoverage::UnknownLifetime;
    ApiCallbackTransferObservation source{}; // 请求时真实源线程，Switch返回后不静默换成恢复线程。
    ApiCallbackTransferObservation registrationSource{}; // 原创建/转换来源，与首次entry线程分离。
    std::uint64_t architecture = sizeof(void*) * 8u;
    std::uint64_t instanceId = 0, creationOperationId = 0, creationUtc = 0;
    std::uint64_t registrationSession = 0, currentSession = 0, sourceSession = 0;
    LPVOID fiber = nullptr, sourceFiber = nullptr, parameter = nullptr;
    LPFIBER_START_ROUTINE initialStart = nullptr; // 仅初始回调，绝不作为Switch的请求恢复IP。
    SIZE_T stackCommit = 0, stackReserve = 0;
    DWORD flags = 0, lastError = 0;
    bool resultKnown = false, result = false;
    bool firstEntryObserved = false, deleteRequested = false;
    bool retired = false; // 仅本地记录退役；不代替原API结果/底层内存释放证据。
    bool resumeIpKnown = false; // 本模块不读取私有fiber结构，始终false。
    bool sessionGap = true;
};
static_assert(std::is_trivially_copyable_v<ApiFiberEvent> &&
    std::is_trivially_destructible_v<ApiFiberEvent>);

using ApiFiberObservationWork = void (*)(void*) noexcept;
struct ApiFiberFunctions {
    LPVOID (WINAPI* convertThread)(LPVOID) = nullptr;
    LPVOID (WINAPI* convertThreadEx)(LPVOID, DWORD) = nullptr;
    LPVOID (WINAPI* create)(SIZE_T, LPFIBER_START_ROUTINE, LPVOID) = nullptr;
    LPVOID (WINAPI* createEx)(SIZE_T, SIZE_T, DWORD, LPFIBER_START_ROUTINE, LPVOID) = nullptr;
    VOID (WINAPI* switchTo)(LPVOID) = nullptr;
    VOID (WINAPI* deleteFiber)(LPVOID) = nullptr;
    BOOL (WINAPI* convertToThread)() = nullptr; // 补齐转换对象的实际退役；可按下批目标选择接线。
    std::uint64_t (*nextOperationId)() noexcept = nullptr;
    // 接线层在短ScopedHookGuard中同步执行work，旁路不执行；不抛异常，不切换fiber。
    void (*runObservation)(ApiFiberObservationWork work, void* data) noexcept = nullptr;
    void (*onLifecycle)(const ApiFiberEvent&) noexcept = nullptr;
    // 完整pre-entry协议取此事件；包含原注册与真实当前entry身份/时点，sessionGap只报gap。
    void (*onFirstEntry)(const ApiFiberEvent&) noexcept = nullptr;
    // 仅同非零registration/source/current session、原注册强进程匹配且当前线程复核时调用。
    void (*onPreEntry)(const ApiCallbackPreEntryHandoffInput&) noexcept = nullptr;
};
static_assert(std::is_trivially_copyable_v<ApiFiberFunctions> &&
    std::is_trivially_destructible_v<ApiFiberFunctions>);

// 下批真实Hook以原trampoline函数表调用这些入口；缺指针属接线错误，不能指回Hook。
// create仍把原parameter交给系统；GetFiberData()和原start(parameter)保持原值。
// 每个created实例有独立thunk/context；首次entry可能不返回，所有观察/锁/guard均先退出。
// 已发布记录和thunk进程寿命，Delete与在途entry竞态不释放其内存，不靠callback后析构。
// 同步Switch只报告请求/返回及可识别的对象；不猜后续恢复IP，不借初始start发布scope。
// converted对象没有start routine。注入前/原生未观察创建、删除、ConvertFiberToThread或
// 未接线的同义入口会使生命周期关系Unknown；同址歧义不按指针猜实例。
// 普通Create向Ex转发已传下去的本模块thunk时复用同一实例，不生成嵌套首次entry。
// 动态代码/资源不可用时调用原start进行原样Create，首次进入观察Unknown。
// thunk会出现在调用栈及系统fiber的start元数据；要求这些地址完全不变的观察不可无损。
// 发布thunk前复用GetModuleHandleExW(FROM_ADDRESS|PIN)固定dispatcher所在Agent；
// pin失败原样Create，首次进入Unknown。函数表中的注入代码也须常驻，Stop不释放动态代码。
LPVOID ObserveApiConvertThreadToFiber(const ApiFiberFunctions&, LPVOID parameter);
LPVOID ObserveApiConvertThreadToFiberEx(const ApiFiberFunctions&, LPVOID parameter, DWORD flags);
LPVOID ObserveApiCreateFiber(const ApiFiberFunctions&, SIZE_T stackSize,
    LPFIBER_START_ROUTINE start, LPVOID parameter);
LPVOID ObserveApiCreateFiberEx(const ApiFiberFunctions&, SIZE_T stackCommit, SIZE_T stackReserve,
    DWORD flags, LPFIBER_START_ROUTINE start, LPVOID parameter);
VOID ObserveApiSwitchToFiber(const ApiFiberFunctions&, LPVOID fiber);
VOID ObserveApiDeleteFiber(const ApiFiberFunctions&, LPVOID fiber);
BOOL ObserveApiConvertFiberToThread(const ApiFiberFunctions&);
} // namespace apimon
