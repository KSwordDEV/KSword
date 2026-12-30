#pragma once

// KswordAutostart.h
// 作用：KSword 写入系统自启位置时使用的固定名称。
// 这些名称会成为注册表值名、快捷方式文件名和计划任务名，必须保持稳定、不可翻译，
// 否则切换界面语言后就找不到已经写入的项，也无法撤销。本头文件不依赖 Qt。

namespace ks::autostart_names
{
    // 三个可自启程序的文件名（与主程序位于同一目录）。
    inline constexpr wchar_t kTaskbarExecutable[] = L"Taskbar.exe";
    inline constexpr wchar_t kMainExecutable[] = L"Ksword5.1.exe";
    inline constexpr wchar_t kHudExecutable[] = L"KswordHUD.exe";

    // 注册表 Run 值名与启动文件夹快捷方式名（不含 .lnk）。
    inline constexpr wchar_t kTaskbarEntryName[] = L"KSword Taskbar";
    inline constexpr wchar_t kMainEntryName[] = L"KSword";
    inline constexpr wchar_t kHudEntryName[] = L"KSword HUD";

    // 计划任务放在独立文件夹 \KSword 下，任务名按程序区分。
    inline constexpr wchar_t kTaskFolderPath[] = L"\\KSword";
    inline constexpr wchar_t kTaskbarTaskName[] = L"Taskbar";
    inline constexpr wchar_t kMainTaskName[] = L"Main";
    inline constexpr wchar_t kHudTaskName[] = L"HUD";

    // 当前用户 Run 键，以及“设置 > 启动应用”记录启用/禁用状态的两个键。
    inline constexpr wchar_t kRunKeyPath[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    inline constexpr wchar_t kApprovedRunKeyPath[] =
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";
    inline constexpr wchar_t kApprovedFolderKeyPath[] =
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder";

    // 快捷方式扩展名。
    inline constexpr wchar_t kShortcutSuffix[] = L".lnk";
}
