#include "pch.h"
#include "ApiWriteMappingObservation.h"

namespace apimon {

// 原成功调用及AAIP1实际长度为输入，返回同句柄写后映射事实；所有分支恢复原LastError。
Ksword::Evidence::ApiWriteMappingFieldsV1 ObserveApiWriteMapping(HANDLE process,
    const Ksword::Evidence::ApiInjectionFieldsV1& fields, bool succeeded) noexcept
{
    using namespace Ksword::Evidence;
    const DWORD savedError = ::GetLastError(); // 观察查询不能改变调用方的原错误状态。
    ApiWriteMappingFieldsV1 result; // 默认为长度未知，不以请求长度补值。
    if (!succeeded) {
        result.status = ApiWriteMappingStatus::CallFailed;
    } else if (!(fields.flags & ApiInjectionCompletedLength)) {
        result.status = ApiWriteMappingStatus::LengthUnknown;
    } else if ((fields.flags & (ApiInjectionTargetIdentity | ApiInjectionTargetStable)) !=
        (ApiInjectionTargetIdentity | ApiInjectionTargetStable)) {
        result.status = ApiWriteMappingStatus::IdentityUnknown;
    } else if (!(fields.flags & ApiInjectionAddress) || fields.completedBytes > fields.requestedBytes ||
        fields.address > UINTPTR_MAX || fields.completedBytes > UINTPTR_MAX - fields.address) {
        result.status = ApiWriteMappingStatus::InvalidRange;
    } else {
        result.status = ApiWriteMappingStatus::Complete;
        auto cursor = static_cast<std::uintptr_t>(fields.address); // 未查询的实际完成前缀起点。
        const auto end = cursor + static_cast<std::uintptr_t>(fields.completedBytes); // 原成功字节的半开终点。
        // 只保留同映射身份的实际完成前缀；跨映射尾部明确为未观察，不把首区类型套到全范围。
        while (cursor < end) {
            MEMORY_BASIC_INFORMATION memory{}; // 当前前缀地址的一次系统映射查询结果。
            if (::VirtualQueryEx(process, reinterpret_cast<const void*>(cursor), &memory, sizeof(memory)) != sizeof(memory)) {
                result.queryError = ::GetLastError();
                result.status = result.observedBytes ? ApiWriteMappingStatus::PrefixQueryFailed : ApiWriteMappingStatus::QueryFailed;
                break;
            }
            const auto base = reinterpret_cast<std::uintptr_t>(memory.BaseAddress); // 查询区域的真实基址。
            if (memory.State != MEM_COMMIT || base > cursor || !memory.RegionSize ||
                memory.RegionSize > UINTPTR_MAX - base || base + memory.RegionSize <= cursor ||
                (memory.Type != MEM_IMAGE && memory.Type != MEM_MAPPED && memory.Type != MEM_PRIVATE)) {
                result.queryError = ERROR_INVALID_DATA;
                result.status = result.observedBytes ? ApiWriteMappingStatus::PrefixQueryFailed : ApiWriteMappingStatus::QueryFailed;
                break;
            }
            const auto allocationBase = reinterpret_cast<std::uintptr_t>(memory.AllocationBase); // 映射身份只取原查询值。
            if (result.observedBytes && (result.type != memory.Type || result.state != memory.State ||
                result.allocationBase != allocationBase)) {
                result.status = ApiWriteMappingStatus::Prefix;
                break;
            }
            result.type = memory.Type; // 写时复制后VirtualQueryEx仍报告MEM_IMAGE，照录，不推断共享/恶意/执行。
            result.state = memory.State;
            result.allocationBase = allocationBase;
            const auto next = (std::min)(end, base + static_cast<std::uintptr_t>(memory.RegionSize)); // 只推进到原完成范围内的区域终点。
            result.observedBytes += next - cursor;
            cursor = next;
        }
    }
    ::SetLastError(savedError);
    return result;
}

} // namespace apimon
