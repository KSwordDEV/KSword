#pragma once

#include "../../shared/ApiSectionReferenceNative.h"
#include <memory>

namespace apimon {

enum class ApiSectionReferencePinStatus {
    Captured, Ready, Held, Cancelled, Pending, Unknown, Conflict, InvalidInput, ResourceFailure
};

struct ApiSectionReferencePinResult {
    ApiSectionReferencePinStatus status = ApiSectionReferencePinStatus::Unknown;
    std::uint64_t pinId = 0;
    DWORD error = ERROR_SUCCESS;
    BOOL duplicateReturned = FALSE;
    DWORD duplicateError = ERROR_SUCCESS; // 首次源端DuplicateHandle的原LastError，与后续类型错误分开。
    bool peerAuthenticated = false, writeAttempted = false, pinRetained = false;
    bool needsDelivery = false; // Ready或未确认Cancel；失败观察也可能仍负有远端撤资格责任。
    ks::winapi_monitor::SectionReferenceTypeResult type;
    ks::winapi_monitor::SectionReferenceResponse response;
};

// 一次真实Agent会话一个账本；wrapper只留ticket，原句柄从不转移所有权。
// 不创建线程/管道。既有section sender调用Exchange并保留该账本至清退完成。
class ApiSectionReferencePin final {
public:
    explicit ApiSectionReferencePin(std::uint64_t actualAgentSession);
    ~ApiSectionReferencePin();
    ApiSectionReferencePin(const ApiSectionReferencePin&) = delete;
    ApiSectionReferencePin& operator=(const ApiSectionReferencePin&) = delete;

    // 原NtMap trampoline前、原Hook重入抑制内调用；仅复制本进程借入句柄并动态查Section类型。
    ApiSectionReferencePinResult Capture(HANDLE originalSection, std::uint64_t mapOperationId) noexcept;
    // 只把已捕获引用交给原sender；允许早于原返回，绝不产生map成功/已归档资格。
    // 独立fixture用此路径验证交付，不需Map或伪造成功AASM2。
    ApiSectionReferencePinResult OfferReference(std::uint64_t pinId) noexcept;
    // 生产wrapper优先在原AASM2包最终冻结后调用；成功排队引用，失败/矛盾按已发状态取消。
    ApiSectionReferencePinResult Complete(std::uint64_t pinId,
        const ks::winapi_monitor::ApiMonitorEventPacket& finalReturnPacket) noexcept;
    // 未发送可本地取消；已尝试发送则排队认证Cancel，直至控制端终态确认。
    ApiSectionReferencePinResult Cancel(std::uint64_t pinId) noexcept;
    // 借原sender已连接的Handoff管道和原准入持有的宿主进程句柄；不OpenProcess/另开旁路。
    // 同ticket仅一个在途。原helper有界I/O超时后仍持pin，业务wrapper不等待本函数。
    // 默认沿Handoff原15秒收发预算；100ms不能跨原worker的owner查询/归档回合，不能用轮询间隔作ACK期限。
    ApiSectionReferencePinResult Exchange(std::uint64_t pinId, HANDLE connectedHandoffPipe,
        HANDLE admittedHostProcess, const ks::winapi_monitor::InjectionEndpoint& endpoint,
        DWORD timeoutMs = 15000, HANDLE stop = nullptr) noexcept;
    // 非零时不能正常卸载账本；原Handoff须先RetireSource/排空接收，再由原sender取消或销毁。
    std::size_t Outstanding() const noexcept;
    // 只在控制端已撤来源且接收/发送都已排空后清退；有Exchange在途时拒绝。
    bool ReleaseAfterReceiverRetired() noexcept;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace apimon
