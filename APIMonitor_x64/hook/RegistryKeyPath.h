#pragma once

// ============================================================
// RegistryKeyPath.h
// 作用：把注册表键句柄还原成可读的键路径（HKLM\…、HKCU\…、HKU\…）。
// 背景：RegSetValueEx、RegDeleteValue 等只拿到键句柄，记录里只有句柄值时，
//       读者看不出写的是不是自启动项；句柄只在目标进程内、调用当时有效，必须由 Agent 现场还原。
// 约束：只在 Hook 防重入保护之内调用；用栈缓冲，不分配堆内存；失败返回 0，不影响原调用。
// ============================================================

#include <Windows.h>

#include <cstddef>

namespace apimon
{
    // kRegistryKeyPathChars：还原结果的最大字符数（含结尾 NUL）；更长的键路径按还原失败处理，不输出半截路径。
    inline constexpr std::size_t kRegistryKeyPathChars = 201;

    // QueryRegistryKeyPath：
    // 传入 key：注册表键句柄或预定义根键；buffer：输出缓冲。
    // 传出：写入的字符数（不含 NUL）；句柄无效、没有查询权限或路径过长时返回 0，buffer 为空串。
    std::size_t QueryRegistryKeyPath(HKEY key, wchar_t (&buffer)[kRegistryKeyPathChars]) noexcept;
}
