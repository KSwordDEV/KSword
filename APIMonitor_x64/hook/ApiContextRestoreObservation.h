#pragma once
#include "../../shared/evidence/ApiContextRestoreFields.h"
#include <cstdint>
#include <string_view>

namespace apimon {
// 调用方必须在创建任何guard之前保存entryLastError，并冻结本次原请求时点/编号。
// 本类不调用NtContinue/RtlRestoreContext，也不以采集成功表示原请求已接受或实际执行。
// RtlRestoreContext的ExceptionRecord可能参与最终目标选择；这里只观察输入context的原IP/SP。
struct ApiContextRestoreRequestInput {
    Ksword::Evidence::ApiContextRestoreOperation operation =
        Ksword::Evidence::ApiContextRestoreOperation::NtContinue;
    const CONTEXT* context = nullptr; // 当前Agent原生ABI；Win32 Agent使用32位CONTEXT，包括WOW64进程。
    std::uint64_t operationId = 0;
    DWORD entryLastError = 0;
    std::uint64_t requestedUtc = 0; // 原请求FILETIME；未知为0，不从发送时刻补造。
    std::uint64_t enterQpc = 0; // 原调用前QPC；未知为0。两种时点至少一个有效才可构包。
};

// 仅说明观察侧读取状态；不是原恢复调用的NTSTATUS、异常处置或执行结果。
enum class ApiContextRestoreReadState {
    NullContext,
    FlagsUnreadable,
    AbiMismatch,
    ControlNotRequested,
    ControlUnreadable,
    FlagsChanged,
    ControlRead,
    UnsupportedAbi,
};

// 原发送路径提供本会话元数据；helper不读取配置/生成头、不分配API编号或创建会话。
struct ApiContextRestorePacketMetadata {
    std::uint64_t timestamp100ns = 0; // 本包原发送时刻，与原请求requestedUtc分开。
    std::uint64_t sessionIdentity = 0;
    std::uint32_t apiId = 0; // 当前定义目录中与operation对应的真实ID，由caller取得。
    std::string_view definitionSha256; // 当前定义原SHA256，64个小写hex；仅同步借用。
};

class ApiContextRestoreObservation final {
public:
    // 只查询当前进程/线程与原context内请求值；不取得句柄所有权，不设置页保护或启动采集。
    explicit ApiContextRestoreObservation(const ApiContextRestoreRequestInput& input) noexcept;

    const Ksword::Evidence::ApiContextRestoreFieldsV1& fields() const noexcept { return fields_; }
    bool hasStrongCurrentIdentity() const noexcept { return strongIdentity_; }
    ApiContextRestoreReadState contextReadState() const noexcept { return contextReadState_; }
    DWORD contextReadError() const noexcept { return contextReadError_; }

    // true仅表示完整AACR1请求包已构成。无CONTROL的不可读/非法原请求仍可保留为请求观察。
    // 失败不改out；每条返回路径均恢复input.entryLastError，不读取当前线程来伪造原身份。
    // 调用方在原短guard内沿既有发送路径交付；先退净自身资源，再且仅调用一次原trampoline。
    bool TryBuildPacket(const ApiContextRestorePacketMetadata& metadata,
        ks::winapi_monitor::ApiMonitorEventPacket& out) const noexcept;

private:
    Ksword::Evidence::ApiContextRestoreFieldsV1 fields_{};
    DWORD entryLastError_ = 0;
    bool strongIdentity_ = false;
    ApiContextRestoreReadState contextReadState_ = ApiContextRestoreReadState::FlagsUnreadable;
    DWORD contextReadError_ = 0; // 原读取错误或本地参数错误；绝不是原恢复API的返回错误。
};
} // namespace apimon
