#pragma once

#include "NativeBreakpointImage.h"

namespace ks::cli::behavior_analysis::control {

// 用户直接选择的地址；执行接纳普通私有/映射页，写关注仍限私有页，不依赖映像导出。
struct NativeExplicitMemorySite {
    NativeImageSite site;
    DWORD allocationProtection = 0;
    DWORD memoryType = 0; // 原VirtualQueryEx返回的MEM_PRIVATE/MEM_MAPPED；映像页由独立页策略填MEM_IMAGE。
};

// writeBytes=0 表示执行，1/2/4/8 表示实际硬件写关注宽度。
// 执行只接纳普通X/RX/RWX；映射COW和映像执行页不从此入口接管，明确返回错误。
// 只查询当前区域，不修改保护、内容或线程状态。
[[nodiscard]] DWORD ResolveNativeExplicitMemorySite(HANDLE process, DWORD pid,
    std::uint64_t address, std::uint32_t writeBytes, NativeExplicitMemorySite& result);

// 原调试事件暂停期间回读冻结区域；同址重新分配代次仍未知，不自动重绑。
[[nodiscard]] DWORD VerifyNativeExplicitMemorySite(HANDLE process,
    const NativeExplicitMemorySite& frozen, std::uint32_t writeBytes);

} // namespace ks::cli::behavior_analysis::control
