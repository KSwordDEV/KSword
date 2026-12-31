#pragma once

#include "NativeBreakpointImage.h"

namespace ks::cli::behavior_analysis::control {

// AMD64映像数据导出及其普通私有/映射执行目标的冻结观察；不把区域属性当作分配代次。
struct NativePrivateExecutionSite {
    NativeImageSite site;
    std::uint32_t allocationProtection = 0;
    std::uintptr_t selectorRegionBase = 0;
    std::size_t selectorRegionBytes = 0;
    std::uint32_t selectorProtection = 0;
    DWORD memoryType = 0; // 执行目标实际MEM_PRIVATE或MEM_MAPPED，选择器自身仍须为MEM_IMAGE。
};

// 导出保存对齐64位指针；选择器接纳非执行可读映像数据，目标须为已提交MEM_PRIVATE/MEM_MAPPED的X/RX/RWX。
// 映射COW明确拒绝，不修改保护/内容、不跟随指针变化；非零eventImageBase仍须来自已核验文件身份的原事件。
[[nodiscard]] DWORD ResolveNativePrivateExecutionSite(HANDLE process, DWORD pid, std::wstring_view modulePath,
    std::string_view exportName, NativePrivateExecutionSite& result, std::uintptr_t eventImageBase = 0);

// 只在原owner持有真实调试事件时复核原选择器、目标类型和全部冻结属性；不证明同址代次或内容未变。
[[nodiscard]] DWORD VerifyNativePrivateExecutionSite(HANDLE process, const NativePrivateExecutionSite& frozen);

} // namespace ks::cli::behavior_analysis::control
