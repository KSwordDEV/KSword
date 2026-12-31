#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "NativePrivateExecutionSite.h"

#include <limits>

namespace ks::cli::behavior_analysis::control {
namespace {

DWORD NativeError() noexcept {
    const auto error = GetLastError();
    return error ? error : ERROR_GEN_FAILURE;
}

bool Contains(const MEMORY_BASIC_INFORMATION& memory, std::uintptr_t address, std::size_t bytes) noexcept {
    const auto base = reinterpret_cast<std::uintptr_t>(memory.BaseAddress);
    return base <= address && bytes <= memory.RegionSize && address - base <= memory.RegionSize - bytes;
}

DWORD ReadSelector(HANDLE process, const NativeImageSite& site, MEMORY_BASIC_INFORMATION& memory,
    std::uintptr_t& destination) {
    const auto selector = site.pointerExportAddress;
    if (!site.base || !selector || selector % sizeof(std::uint64_t) ||
        !site.rva || selector < site.base || selector - site.base != site.rva) return ERROR_INVALID_ADDRESS;
    if (VirtualQueryEx(process, reinterpret_cast<const void*>(selector), &memory, sizeof(memory)) != sizeof(memory))
        return NativeError();
    const auto protection = memory.Protect & 0xff;
    if (memory.Type != MEM_IMAGE || memory.State != MEM_COMMIT ||
        reinterpret_cast<std::uintptr_t>(memory.AllocationBase) != site.base || (memory.Protect & PAGE_GUARD) ||
        (protection != PAGE_READONLY && protection != PAGE_READWRITE && protection != PAGE_WRITECOPY) ||
        !Contains(memory, selector, sizeof(std::uint64_t))) return ERROR_INVALID_ADDRESS;
    std::uint64_t pointer = 0;
    SIZE_T count = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<const void*>(selector), &pointer, sizeof(pointer), &count))
        return NativeError();
    if (count != sizeof(pointer)) return ERROR_PARTIAL_COPY;
    if (!pointer || pointer > std::numeric_limits<std::uintptr_t>::max()) return ERROR_INVALID_ADDRESS;
    destination = static_cast<std::uintptr_t>(pointer);
    return ERROR_SUCCESS;
}

// 只读取普通私有/映射执行目标；映像入口和COW不借指针选择器进入共享NX分支。
DWORD ReadExecutionRegion(HANDLE process, std::uintptr_t address, MEMORY_BASIC_INFORMATION& memory) {
    if (!address) return ERROR_INVALID_ADDRESS;
    if (VirtualQueryEx(process, reinterpret_cast<const void*>(address), &memory, sizeof(memory)) != sizeof(memory))
        return NativeError();
    const auto protection = memory.Protect & 0xff; // 原目标当前保护，不提升或改写任何权限。
    const auto allocationProtection = memory.AllocationProtect & 0xff; // 映射视图的原分配保护。
    if ((memory.Type != MEM_PRIVATE && memory.Type != MEM_MAPPED) || memory.State != MEM_COMMIT || !memory.AllocationBase ||
        (memory.Protect & PAGE_GUARD)) return ERROR_INVALID_ADDRESS;
    if (protection == PAGE_WRITECOPY || protection == PAGE_EXECUTE_WRITECOPY ||
        (memory.Type == MEM_MAPPED && (allocationProtection == PAGE_WRITECOPY ||
            allocationProtection == PAGE_EXECUTE_WRITECOPY))) return ERROR_NOT_SUPPORTED;
    if ((protection != PAGE_EXECUTE && protection != PAGE_EXECUTE_READ &&
        protection != PAGE_EXECUTE_READWRITE) || !Contains(memory, address, 1)) return ERROR_INVALID_ADDRESS;
    return ERROR_SUCCESS;
}

} // namespace

// 复用原映像导出核验链，只扩展执行目标类型，保留选择器和强进程身份约束。
DWORD ResolveNativePrivateExecutionSite(HANDLE process, DWORD pid, std::wstring_view modulePath,
    std::string_view exportName, NativePrivateExecutionSite& result, std::uintptr_t eventImageBase) {
    if (!process || GetProcessId(process) != pid || exportName.empty() || exportName.size() > 255 ||
        exportName.find('\0') != std::string_view::npos) return ERROR_INVALID_PARAMETER;
    NativePrivateExecutionSite candidate; // 原选择器和目标类型核验完成后才发布。
    // 复用已核验AMD64 PE/导出解析器，选择器允许只读映像数据，不扩大已有数据写入口。
    if (const auto error = ResolveNativeImageSite(process, pid, modulePath, std::nullopt, exportName,
        candidate.site, 8, true, eventImageBase)) return error;
    candidate.site.pointerExportAddress = candidate.site.address;
    MEMORY_BASIC_INFORMATION selector{}; // 原映像数据导出的实际区域属性。
    std::uintptr_t destination = 0; // 从原选择器读出的真实执行地址。
    if (const auto error = ReadSelector(process, candidate.site, selector, destination)) return error;
    MEMORY_BASIC_INFORMATION region{}; // 当前目标的实际类型、保护及分配属性。
    if (const auto error = ReadExecutionRegion(process, destination, region)) return error;
    candidate.site.address = destination;
    candidate.site.allocationBase = reinterpret_cast<std::uintptr_t>(region.AllocationBase);
    candidate.site.regionBase = reinterpret_cast<std::uintptr_t>(region.BaseAddress);
    candidate.site.regionBytes = region.RegionSize;
    candidate.site.regionProtection = region.Protect;
    candidate.allocationProtection = region.AllocationProtect;
    candidate.memoryType = region.Type;
    candidate.selectorRegionBase = reinterpret_cast<std::uintptr_t>(selector.BaseAddress);
    candidate.selectorRegionBytes = selector.RegionSize;
    candidate.selectorProtection = selector.Protect;
    if (const auto error = VerifyNativePrivateExecutionSite(process, candidate)) return error;
    result = candidate; // 只发布完整复核后的冻结绑定，不跟随以后发生的指针变化。
    return ERROR_SUCCESS;
}

// 仍在原调试事件中复核选择器和目标；同址从private换成mapped或反向替换均拒绝。
DWORD VerifyNativePrivateExecutionSite(HANDLE process, const NativePrivateExecutionSite& frozen) {
    const auto& site = frozen.site; // 原选择器和目标的冻结坐标。
    MEMORY_BASIC_INFORMATION selector{}; // 当前选择器所在映像区域。
    std::uintptr_t destination = 0; // 复读原选择器，不接受替代目标。
    if (const auto error = ReadSelector(process, site, selector, destination)) return error;
    if (destination != site.address || reinterpret_cast<std::uintptr_t>(selector.BaseAddress) != frozen.selectorRegionBase ||
        selector.RegionSize != frozen.selectorRegionBytes || selector.Protect != frozen.selectorProtection)
        return ERROR_INVALID_ADDRESS;
    MEMORY_BASIC_INFORMATION region{}; // 当前原目标区域，必须保持同一冻结类型。
    if (const auto error = ReadExecutionRegion(process, destination, region)) return error;
    return region.Type == frozen.memoryType && reinterpret_cast<std::uintptr_t>(region.AllocationBase) == site.allocationBase &&
        reinterpret_cast<std::uintptr_t>(region.BaseAddress) == site.regionBase && region.RegionSize == site.regionBytes &&
        region.Protect == site.regionProtection && region.AllocationProtect == frozen.allocationProtection ?
        ERROR_SUCCESS : ERROR_INVALID_ADDRESS;
}

} // namespace ks::cli::behavior_analysis::control
