#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "NativeExplicitMemorySite.h"

#include <limits>

namespace ks::cli::behavior_analysis::control {
namespace {

// 读取实际区域；映射仅开放普通执行准入，不扩大私有硬件写关注或映像页策略。
DWORD ReadRegion(HANDLE process, std::uint64_t address, std::uint32_t writeBytes,
    MEMORY_BASIC_INFORMATION& region)
{
    if (!process || !address || address > (std::numeric_limits<std::uintptr_t>::max)() ||
        (writeBytes != 0 && writeBytes != 1 && writeBytes != 2 && writeBytes != 4 && writeBytes != 8))
        return ERROR_INVALID_PARAMETER;
    const auto bytes = writeBytes ? writeBytes : 1;
    if (writeBytes && address % writeBytes) return ERROR_DATATYPE_MISMATCH;
    if (VirtualQueryEx(process, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)),
        &region, sizeof(region)) != sizeof(region)) {
        const auto error = GetLastError();
        return error ? error : ERROR_INVALID_ADDRESS;
    }
    const auto base = reinterpret_cast<std::uintptr_t>(region.BaseAddress);
    if (region.State != MEM_COMMIT || (region.Type != MEM_PRIVATE && region.Type != MEM_MAPPED) || !region.AllocationBase ||
        (region.Protect & PAGE_GUARD) || address < base || bytes > region.RegionSize ||
        address - base > region.RegionSize - bytes) return ERROR_INVALID_ADDRESS;
    const auto protection = region.Protect & 0xff; // 当前真实页保护，不把COW转换成READWRITE。
    const auto allocationProtection = region.AllocationProtect & 0xff; // 映射视图最初权限，保留COW来源边界。
    if (region.Type == MEM_MAPPED && (writeBytes || allocationProtection == PAGE_WRITECOPY ||
        allocationProtection == PAGE_EXECUTE_WRITECOPY)) return ERROR_NOT_SUPPORTED;
    if (!writeBytes && (protection == PAGE_WRITECOPY || protection == PAGE_EXECUTE_WRITECOPY))
        return ERROR_NOT_SUPPORTED;
    if (writeBytes) {
        if (protection != PAGE_READWRITE && protection != PAGE_EXECUTE_READWRITE) return ERROR_NOACCESS;
    } else if (protection != PAGE_EXECUTE && protection != PAGE_EXECUTE_READ &&
        protection != PAGE_EXECUTE_READWRITE) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

} // namespace

// 冻结同一强进程句柄下的实际类型和区域属性，后续核验不由入口名称猜测MEM_PRIVATE。
DWORD ResolveNativeExplicitMemorySite(HANDLE process, DWORD pid, std::uint64_t address,
    std::uint32_t writeBytes, NativeExplicitMemorySite& result)
{
    result = {};
    if (!pid || GetProcessId(process) != pid) return ERROR_INVALID_PARAMETER;
    MEMORY_BASIC_INFORMATION region{}; // 同次查询的真实区域及分配保护。
    if (const auto error = ReadRegion(process, address, writeBytes, region)) return error;
    NativeExplicitMemorySite selected; // 全部属性完成后才发布的冻结站点。
    selected.site.address = static_cast<std::uintptr_t>(address);
    selected.site.allocationBase = reinterpret_cast<std::uintptr_t>(region.AllocationBase);
    selected.site.regionBase = reinterpret_cast<std::uintptr_t>(region.BaseAddress);
    selected.site.regionBytes = region.RegionSize;
    selected.site.regionProtection = region.Protect;
    selected.allocationProtection = region.AllocationProtect;
    selected.memoryType = region.Type;
    result = selected;
    return ERROR_SUCCESS;
}

// 复核完整原类型和区域属性；同址类型替换拒绝，VirtualQueryEx不提供分配代次证明。
DWORD VerifyNativeExplicitMemorySite(HANDLE process, const NativeExplicitMemorySite& frozen,
    std::uint32_t writeBytes)
{
    MEMORY_BASIC_INFORMATION region{}; // 当前原地址映射，只核对不随新分配重绑。
    if (const auto error = ReadRegion(process, frozen.site.address, writeBytes, region)) return error;
    return region.Type == frozen.memoryType &&
        reinterpret_cast<std::uintptr_t>(region.AllocationBase) == frozen.site.allocationBase &&
        reinterpret_cast<std::uintptr_t>(region.BaseAddress) == frozen.site.regionBase &&
        region.RegionSize == frozen.site.regionBytes && region.Protect == frozen.site.regionProtection &&
        region.AllocationProtect == frozen.allocationProtection ? ERROR_SUCCESS : ERROR_INVALID_ADDRESS;
}

} // namespace ks::cli::behavior_analysis::control
