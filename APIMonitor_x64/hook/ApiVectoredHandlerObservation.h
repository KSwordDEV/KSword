#pragma once
#include "ApiCallbackTransferObservation.h"

namespace apimon {
enum class ApiVectoredHandlerKind { Exception, Continue };
enum class ApiVectoredHandlerStage { AddReturned, DispatchPreEntry, RemoveReturned };
enum class ApiVectoredHandlerCoverage {
    WrappedRegistration,
    OriginalUnwrapped, // 原样注册；无实例级dispatch观察，不能用注册成功补造进入。
    UnknownRegistration,
    RegistrationSessionGap, // 保留旧关系作gap，不作为当前会话注册或pre-entry事实。
};

struct ApiVectoredHandlerEvent {
    ApiVectoredHandlerKind kind = ApiVectoredHandlerKind::Exception;
    ApiVectoredHandlerStage stage = ApiVectoredHandlerStage::AddReturned;
    ApiVectoredHandlerCoverage coverage = ApiVectoredHandlerCoverage::UnknownRegistration;
    ApiCallbackTransferObservation source{}; // 本次API/dispatch真实当前来源，entry使用本次UTC。
    ApiCallbackTransferObservation registrationSource{}; // 原Add前冻结；绝不替代callback线程。
    std::uint64_t architecture = sizeof(void*) * 8u; // 当前Agent ABI，供后续完整事件投影。
    std::uint64_t instanceId = 0, registrationOperationId = 0, registrationUtc = 0;
    std::uint64_t registrationSession = 0, currentSession = 0, sourceSession = 0;
    PVECTORED_EXCEPTION_HANDLER originalHandler = nullptr;
    PVOID registration = nullptr; // 系统真实返回值；Add尚未返回时允许未知。
    PEXCEPTION_POINTERS exceptionPointers = nullptr; // 只借用，不读取、不改写。
    ULONG first = 0, removeResult = 0;
    DWORD lastError = 0;
    bool addReturned = false, removeObserved = false;
    bool sessionGap = true; // 包括会话0、跨会话及本次来源采集后切换会话。
};
static_assert(std::is_trivially_copyable_v<ApiVectoredHandlerEvent> &&
    std::is_trivially_destructible_v<ApiVectoredHandlerEvent>);

using ApiVectoredObservationWork = void (*)(void*) noexcept;
struct ApiVectoredHandlerFunctions {
    PVOID (WINAPI* addException)(ULONG, PVECTORED_EXCEPTION_HANDLER) = nullptr;
    PVOID (WINAPI* addContinue)(ULONG, PVECTORED_EXCEPTION_HANDLER) = nullptr;
    ULONG (WINAPI* removeException)(PVOID) = nullptr;
    ULONG (WINAPI* removeContinue)(PVOID) = nullptr;
    std::uint64_t (*nextOperationId)() noexcept = nullptr; // 原handoff编号空间。
    // 接线层在自己的短ScopedHookGuard中同步调用work；旁路时不调用work。
    // 此executor及所有observer必须不抛异常、不修改异常上下文或异常分发次序。
    void (*runObservation)(ApiVectoredObservationWork work, void* data) noexcept = nullptr;
    void (*onRegistration)(const ApiVectoredHandlerEvent&) noexcept = nullptr;
    // 后续pre-entry协议从完整事件取注册/进入两套身份、原编号/UTC及session；gap不能当新关系。
    void (*onDispatch)(const ApiVectoredHandlerEvent&) noexcept = nullptr;
    void (*onRemoval)(const ApiVectoredHandlerEvent&) noexcept = nullptr;
    // 仅同一非零registration/source/current session、原注册强进程匹配且当前线程复核后调用。
    // 本精简input不含注册元数据；完整协议接线消费onDispatch，不扩大共享helper。
    void (*onPreEntry)(const ApiCallbackPreEntryHandoffInput&) noexcept = nullptr;
};
static_assert(std::is_trivially_copyable_v<ApiVectoredHandlerFunctions> &&
    std::is_trivially_destructible_v<ApiVectoredHandlerFunctions>);

// 下批四个真实Hook分别转发到以下入口；functions必须填原trampoline，禁止填Hook自身。
// functions按值冻结到注册实例；不能传短命闭包或需要callback后析构的状态。
// 相同handler的每次Add独立包装；系统保持First与异常/继续两张列表的顺序。
// 未包装注册、注入前注册、其它原生注册/移除路径的dispatch/移除关系保持Unknown。
// 同类Add/Remove相互重叠时，系统cookie可能已释放/复用，Remove返回只报原结果、身份Unknown。
// 已发布context/thunk进程寿命，Remove与已取出的dispatch竞态不释放代码或context。
// 不模拟系统分发、不在Remove成功后压掉已进入的原handler、不捕获原handler异常。
// 限制：thunk可见于系统handler列表/调用栈；要求原列表函数地址完全相等的观察不可无损。
// 动态代码/平台不支持或资源不足时原样Add，不改失败为成功，不声称dispatch可观察。
// 发布thunk前以既有GetModuleHandleExW(FROM_ADDRESS|PIN)固定dispatcher所在Agent；
// pin失败原样Add，dispatch为Unknown。安装者仍须保证注入的函数指针属于常驻代码。
PVOID ObserveApiAddVectoredExceptionHandler(const ApiVectoredHandlerFunctions&, ULONG first,
    PVECTORED_EXCEPTION_HANDLER handler);
PVOID ObserveApiAddVectoredContinueHandler(const ApiVectoredHandlerFunctions&, ULONG first,
    PVECTORED_EXCEPTION_HANDLER handler);
ULONG ObserveApiRemoveVectoredExceptionHandler(const ApiVectoredHandlerFunctions&, PVOID registration);
ULONG ObserveApiRemoveVectoredContinueHandler(const ApiVectoredHandlerFunctions&, PVOID registration);
} // namespace apimon
