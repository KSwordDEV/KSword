#include "pch.h"
#include "ApiCallbackEntryDispatch.h"
#include "HookEngine.h"
#include "../MonitorAgent.h"
#include "../core/MonitorCoverage.h"
#include "../core/MonitorPipe.h"
#include "../../shared/ApiTransferHandoffProtocol.h"

namespace apimon {
namespace {
// 只保护这次短观察函数；原用户callback不在其作用域，不依赖callback返回清理TLS。
struct RestoreEntryLastError final {
    DWORD value = 0; // wrapper交给本函数前的原错误状态。
    ~RestoreEntryLastError() noexcept { ::SetLastError(value); }
};
}

bool DispatchApiCallbackEntry(const ApiCallbackRegistrationIdentity& registration,
    const ApiCallbackTransferObservation& entry) noexcept
{
    const RestoreEntryLastError restore{::GetLastError()};
    try {
        // 首次池线程尚未发布scope。这里只接受原关系构成的AACB1，不放宽普通业务发送门槛。
        const ScopedInlineHookInternalBypass bypass;
        const auto& config = ActiveConfig(); // 借用原会话配置，不建立第二端点或发送线程。
        const auto session = CurrentMonitorSessionIdentity();
        if (!config.enableThread || StopRequested() || EventsPaused() ||
            config.transferHandoff.pipeName.empty() || !session ||
            registration.sessionIdentity != session) {
            return false;
        }
        ApiCallbackPreEntryHandoffInput input{}; // 同步重核原当前线程，避免跨线程传递伪句柄。
        if (!TryBuildApiCallbackPreEntryHandoffInput(entry, input) ||
            !SendMonitorCallbackPreEntry(registration, entry)) {
            return false;
        }
        // 发包与同步请求之间会话可能被停止；旧注册不借下一会话的端点重新申请资格。
        if (StopRequested() || EventsPaused() || CurrentMonitorSessionIdentity() != session) return false;

        // 使用同一请求号、UTC及强当前线程，后台据原注册范围判资格；ACK本身不发布scope。
        namespace m = ks::winapi_monitor;
        m::TransferHandoffRequest request{};
        request.kind = static_cast<DWORD>(m::TransferHandoffKind::CallbackEntry);
        request.targetPid = static_cast<DWORD>(input.pid);
        request.targetCreation = input.creation;
        request.address = input.address;
        request.operationId = input.requestOperationId;
        request.requestedUtc = input.requestedUtc;
        request.targetTid = input.targetTid;
        request.targetThreadCreation = input.targetThreadCreation;
        m::TransferHandoffResponse response{}; // 只接受原owner返回且包含精确入口的真实范围。
        if (!m::requestTransferHandoff(config.transferHandoff, request, response)) return false;
        return response.rangeBytes && response.rangeBase <= input.address &&
            response.rangeBytes <= UINT64_MAX - response.rangeBase &&
            input.address - response.rangeBase < response.rangeBytes;
    } catch (...) {
        // 观察失败保持Unknown，不把异常越过原Win32 callback边界或改变原调用的LastError。
        return false;
    }
}
}
