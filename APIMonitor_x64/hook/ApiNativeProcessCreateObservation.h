#pragma once

// 原生子进程创建观察接口：冻结原输入、返回与可查询的强身份，构造 kind7 纯值请求。
// 不调用原创建函数，不拥有句柄、持久 guard 或采集通道。
#include "../../shared/evidence/ApiNativeProcessCreateFields.h"
#include "../../shared/ApiTransferHandoffProtocol.h"

namespace apimon {
// 输入：调用方在任何 wrapper guard／额外查询之前保存的入口错误状态，以及原参数。
// operationId／requestedUtc 使用原调用冻结值；本模块不生成替代编号或发送时刻。
struct ApiNativeProcessCreateInput {
    Ksword::Evidence::ApiNativeProcessCreateOperation operation =
        Ksword::Evidence::ApiNativeProcessCreateOperation::NtCreateUserProcess;
    const HANDLE* processOutput = nullptr; // 原进程输出地址，仅原成功返回后读取。
    const HANDLE* threadOutput = nullptr; // 原线程输出地址；NtCreateProcess／Ex 分支忽略。
    const void* attributeList = nullptr; // 原生 PS_ATTRIBUTE_LIST，仅 UserProcess 分支使用。
    HANDLE parentProcess = nullptr; // 原显式 parent 句柄，仅 Process／Ex 分支使用。
    std::uint32_t processFlags = 0; // 原 NT 进程标志域。
    BOOLEAN inheritObjectTable = FALSE; // 仅 legacy Process 的原 BOOLEAN，不规范化或映射 Flags。
    std::uint32_t threadFlags = 0; // 原 NT 线程标志域，不按 Win32 flags 解释。
    std::uint32_t processDesiredAccess = 0; // 原请求的进程访问权限。
    std::uint32_t threadDesiredAccess = 0; // 原请求的线程访问权限。
    std::uint64_t operationId = 0; // 原创建包与接续请求共用的编号。
    std::uint64_t requestedUtc = 0; // 原请求 FILETIME，零保持未知。
    DWORD entryLastError = 0; // 观察结束后恢复的入口 LastError。
    int entryWsaError = 0; // 观察结束后恢复的入口 WSA 错误。
    bool monitorSuspended = false; // wrapper实际增加NT初始挂起位；threadFlags保留调用者原值。
};

// 输入：原函数刚返回时冻结的 NTSTATUS、QPC 与两类错误状态；不含观察侧查询结果。
struct ApiNativeProcessCreateReturn {
    std::int32_t ntStatus = 0; // 原 NTSTATUS，包括成功零值，不转换为 Win32 BOOL。
    std::uint64_t returnQpc = 0; // 原返回 QPC，不包含后续身份查询耗时。
    bool returnQpcKnown = false; // 已知时允许 returnQpc 为零。
    DWORD lastError = 0; // 原返回 LastError。
    int wsaError = 0; // 原返回 WSA 错误，与 LastError 一起立即冻结。
};

class ApiNativeProcessCreateObservation final {
public:
    // 输入原参数快照，输出本次观察对象；内部 bypass 仅覆盖查询，构造返回前退出。
    // 调用方也必须在调用原创建函数前退出自身 ScopedHookGuard。
    explicit ApiNativeProcessCreateObservation(const ApiNativeProcessCreateInput& input) noexcept;
    // 输入构造查询／guard 退出后、原 trampoline 前的 QPC，写入调用前时点。
    // 仅处理纯值，不查询、不改错误状态；known=false 保持未知，known=true 允许零值。
    void MarkEntry(std::uint64_t qpc, bool known) noexcept;
    // 输入一次原返回，输出身份与输出读取状态；后续重复调用不覆盖首次结果。
    // 原失败不解引用输出；原成功时两个输出分别进行 SEH 复制。
    // 所有返回路径恢复传入的原 LastError／WSA 状态。
    void Complete(const ApiNativeProcessCreateReturn& returned) noexcept;
    // 输出本次冻结字段的只读引用，不转移资源所有权或声明目标执行。
    const Ksword::Evidence::ApiNativeProcessCreateFieldsV1& fields() const noexcept
    {
        return fields_;
    }

private:
    Ksword::Evidence::ApiNativeProcessCreateFieldsV1 fields_{}; // 同次调用独立保存的纯值字段。
};
static_assert(std::is_trivially_destructible_v<ApiNativeProcessCreateObservation>);

// 输入已冻结字段，成功输出 kind7 请求纯值；失败重置 out 为默认请求。
// 不查询当前 PID/TID，不取得句柄所有权，不访问端点／队列／管道／设备，亦不启动 Agent 或授权。
// token 保持为空，后续生产接入由既有认证传输填写；本函数不证明 ACK、Ready 或实际执行。
bool TryBuildApiNativeProcessCreateHandoff(const Ksword::Evidence::ApiNativeProcessCreateFieldsV1& fields,
    ks::winapi_monitor::TransferHandoffRequest& out) noexcept;
} // namespace apimon
