#pragma once
#include "../../../shared/usermode/backend/Win32.h"
#include <atomic>
#include <cstdint>
#include <string>

namespace ks::cli::behavior_analysis {

// 原映射查询的拥有型回执；记录点查结果与当前参考路径，不认证历史LOAD或映射持续身份。
struct ImageMappedReference {
    std::wstring nativePath; // 原映射返回的NT文件名，查询失败时不借旧值。
    std::wstring localPath; // 当前固定磁盘别名转换的本地路径，供原文件采集器使用。
    MEMORY_BASIC_INFORMATION before{}, after{}; // 文件名查询前后的实际映射属性。
    bool queriedBefore = false, queriedAfter = false; // 各次VirtualQuery是否真正返回完整结构。
    bool mappingStableAtChecks = false; // 仅两个点查属性相同，不代表独立映射代次。
    DWORD beforeError = ERROR_SUCCESS; // 前查原错误，包括映射类型或分配不匹配。
    DWORD nameError = ERROR_SUCCESS; // 文件名查询原错误，不被后查错误覆盖。
    DWORD afterError = ERROR_SUCCESS; // 后查原错误，区别于属性变化。
    DWORD queryError = ERROR_SUCCESS; // 此次查询链最终错误，供原命令决定能否使用路径。
    DWORD localPathError = ERROR_SUCCESS; // 固定磁盘别名转换的原错误。
};

// 输入原进程句柄、真实分配基址和取消位；输出本次独立回执及Win32错误。
// 调用方负责原强进程准入；成功后仍由原文件归档器固定文件对象并核验完整内容。
DWORD ResolveImageMappedReference(HANDLE process, std::uint64_t allocationBase,
    ImageMappedReference& result, const std::atomic_bool& cancel);

} // namespace ks::cli::behavior_analysis
