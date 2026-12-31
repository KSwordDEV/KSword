#pragma once
#include <Windows.h>
#include <cstdint>
#include <type_traits>
#include <string_view>
#include "../../shared/evidence/ApiCallbackEntryFields.h"

namespace apimon {
// 仅在真实wrapper即将调用原用户callback前使用。地址必须来自原callback参数，
// 不能传注册API、调度API、Agent thunk或从异常/纤程对象猜出的地址。
struct ApiCallbackTransferInput {
    std::uint64_t callbackAddress = 0;
    std::uint64_t operationId = 0; // 原handoff编号空间为本次进入分配；不能借IoOperation::id。
    std::uint64_t requestedUtc = 0; // 原调用前冻结的UTC；缺失保持0，不借发送时刻补造。
    std::uint64_t enterQpc = 0; // 原调用前QPC；缺失保持0，不合成返回或耗时。
    DWORD entryLastError = 0; // caller在任何guard/额外查询前冻结。
};

// 这是调用前的函数指针与当前线程观察，不是用户callback已执行的证据或scope授权。
// 缺身份保留0；不缓存到线程池对象，也不把注册线程当成未来callback线程。
struct ApiCallbackTransferObservation {
    DWORD currentPid = 0, currentTid = 0;
    std::uint64_t currentProcessCreation = 0, currentThreadCreation = 0;
    std::uint64_t callbackAddress = 0, operationId = 0, requestedUtc = 0, enterQpc = 0;
};

// 对应PrepareTransferExecution(pid, creation, address, kind, ..., originalThread,
// requestOperationId, requestedUtc)的参数。kind由真实接线层决定，本helper不冒充APC/
// ContextRestore/ThreadResume。targetTid/targetThreadCreation须沿原强线程交接核验。
struct ApiCallbackPreEntryHandoffInput {
    std::uint64_t pid = 0, creation = 0, address = 0;
    HANDLE originalThread = nullptr; // 借用当前线程伪句柄，只能在本次当前线程同步使用。
    DWORD targetTid = 0;
    std::uint64_t targetThreadCreation = 0;
    std::uint64_t requestOperationId = 0, requestedUtc = 0, enterQpc = 0;
};
static_assert(std::is_trivially_copyable_v<ApiCallbackTransferObservation> &&
    std::is_trivially_destructible_v<ApiCallbackTransferObservation> &&
    std::is_trivially_copyable_v<ApiCallbackPreEntryHandoffInput> &&
    std::is_trivially_destructible_v<ApiCallbackPreEntryHandoffInput>);

// 仅读当前真实线程对象；不读目标代码，不发包、不分配编号、不扩scope。
ApiCallbackTransferObservation ObserveApiCallbackTransfer(const ApiCallbackTransferInput& input) noexcept;

// 在同一强当前线程同步取出输入。缺地址/编号/原UTC/身份或换线程时返回false并清空out。
// true仅表示输入完整：首次用户callback仍须原handoff设防、原生事件归档及强TID scope发布。
// 本helper不读取CurrentThreadTracked：其无scope配置时true不能代替上述授权，首次池线程也
// 可能尚未授权。接线层不能凭本函数true或注册成功放行监控范围。
bool TryBuildApiCallbackPreEntryHandoffInput(const ApiCallbackTransferObservation& observation,
    ApiCallbackPreEntryHandoffInput& out) noexcept;

// 注册时冻结的原关系；不能在pre-entry时用当前线程/当前会话补造注册身份。
struct ApiCallbackRegistrationIdentity {
    Ksword::Evidence::ApiCallbackEntryMechanism mechanism =
        Ksword::Evidence::ApiCallbackEntryMechanism::ThreadpoolWork;
    ApiCallbackTransferObservation source{};
    std::uint64_t instanceId = 0, sessionIdentity = 0;
};
struct ApiCallbackEntryPacketMetadata {
    std::uint64_t timestamp100ns = 0, sessionIdentity = 0; // 原发送路径当前值。
    // CallbackPreEntry是Agent内部观察事件，不是系统导出；apiId固定0，不借注册API编号。
    std::string_view definitionSha256; // 原生成目录SHA，严格64字符小写hex。
};

// 同步重核本次进入仍在原强线程上，构成独立AACB1 EntryOnly包；失败不修改out。
// 不发送、不设防、不置scope；调用者仍须沿原队列归档及原owner真实入口授权链。
bool TryBuildApiCallbackEntryPacket(const ApiCallbackRegistrationIdentity& registration,
    const ApiCallbackTransferObservation& entry, const ApiCallbackEntryPacketMetadata& metadata,
    ks::winapi_monitor::ApiMonitorEventPacket& out) noexcept;
}
