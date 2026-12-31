#pragma once

#include "../../shared/evidence/ApiSectionMapReturnFields.h"

namespace apimon {
static_assert(sizeof(void*) == 4 || sizeof(void*) == 8);
static_assert(sizeof(SIZE_T) == sizeof(void*));
static_assert(sizeof(LARGE_INTEGER) == sizeof(std::uint64_t)); // Win32下offset仍是完整64位。
static_assert(sizeof(ULONG) == 4);

// 只提取两种NT强类型调用共有的原参数；Ex必须按其独立九参数ABI接线，不能复用十参数trampoline。
// 该对象仅存于原Hook调用栈，原process/base/size/offset借用持续到Complete返回，不跨队列保存。
struct ApiSectionMapReturnInput {
    Ksword::Evidence::ApiSectionMapReturnOperation operation =
        Ksword::Evidence::ApiSectionMapReturnOperation::NtMapViewOfSection;
    HANDLE section = nullptr; // 只记原数值，不复制、不pin、不取section对象资格。
    HANDLE process = nullptr;
    PVOID const* base = nullptr;
    const LARGE_INTEGER* offset = nullptr; // 始终64位，不把它声明为SIZE_T*。
    const SIZE_T* size = nullptr;
    ULONG protection = 0;
    std::uint64_t operationId = 0; // 原编号生成器分配一次，后续包/原范围交接沿用该来源关联。
    DWORD entryLastError = 0; // wrapper创建guard前立即冻结。
    int entryWsaError = 0;
};

struct ApiSectionMapReturnResult {
    std::int32_t ntStatus = 0; // 原函数返回的低32位NTSTATUS。
    std::uint64_t returnQpc = 0; // 原返回立即冻结的原QPC，不含观察查询。
    bool returnQpcKnown = false; // known允许零值。
    DWORD lastError = 0; // 原返回快照，只恢复/保留，不用它解释NT成功或失败。
    int wsaError = 0;
};

// 原SEH码仅保存在本次同步观察诊断中，页属性预检拒绝不产生异常码。
// 16槽AASM2只编码独立Unreadable状态，不伪称已归档异常码。
struct ApiSectionMapReturnReadDiagnostics {
    std::uint32_t requestedBaseException = 0, requestedBytesException = 0, requestedOffsetException = 0;
    std::uint32_t mappedBaseException = 0, mappedBytesException = 0, actualOffsetException = 0;
};

class ApiSectionMapReturnObservation final {
public:
    explicit ApiSectionMapReturnObservation(const ApiSectionMapReturnInput& input) noexcept;
    // wrapper原trampoline前传入原QPC与查询有效位；纯值赋值，不查询、不改LastError。
    void MarkEntry(std::uint64_t qpc, bool known) noexcept;
    // 只冻结首次原返回。仅NT_SUCCESS时分别预检并SEH读原base/size/offset；失败不碰输出地址。
    // 返回时恢复输入result中的原LastError/WSA；不改原请求、页保护或控制权。
    void Complete(const ApiSectionMapReturnResult& result) noexcept;
    const Ksword::Evidence::ApiSectionMapReturnFieldsV2& fields() const noexcept { return fields_; }
    const ApiSectionMapReturnReadDiagnostics& readDiagnostics() const noexcept { return diagnostics_; }
    std::uint64_t operationId() const noexcept { return operationId_; }
    DWORD returnedLastError() const noexcept { return returnedLastError_; }
    int returnedWsaError() const noexcept { return returnedWsaError_; }
    // 原MonitorPipe提供会话、发送时间、真实apiId与定义摘要。核对冻结的源PID/TID/操作号后构包。
    // 无发送副作用；主协调解冻后应由MonitorPipe同包StoreHookCallStack→QueueMonitorPacket一次入队。
    bool TryBuildPacket(const Ksword::Evidence::ApiSectionMapReturnPacketMetadata& metadata,
        ks::winapi_monitor::ApiMonitorEventPacket& out) const noexcept;

private:
    Ksword::Evidence::ApiSectionMapReturnFieldsV2 fields_{};
    ApiSectionMapReturnReadDiagnostics diagnostics_{};
    HANDLE process_ = nullptr;
    PVOID const* base_ = nullptr;
    const LARGE_INTEGER* offset_ = nullptr;
    const SIZE_T* size_ = nullptr;
    std::uint64_t operationId_ = 0;
    std::uint32_t sourcePid_ = 0, sourceTid_ = 0;
    DWORD returnedLastError_ = 0;
    int returnedWsaError_ = 0;
    bool entryMarked_ = false;
};
static_assert(std::is_trivially_destructible_v<ApiSectionMapReturnObservation>);

} // namespace apimon
