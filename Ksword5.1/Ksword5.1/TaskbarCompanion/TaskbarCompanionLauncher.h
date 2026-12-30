#pragma once

// TaskbarCompanionLauncher.h
// 作用：主程序这一侧与 Taskbar.exe 的交互入口——读取当前形态、判断是否在运行、按指定形态启动。
// 形态由 Taskbar 自己保存，主程序只读 Taskbar.ini；切换形态通过 `--layout` 参数交给 Taskbar 处理。

#include "../../../shared/usermode/KswordTaskbarLayout.h"

#include <QString>

namespace ks::taskbar_companion
{
    // LayoutMode：Taskbar 形态，与 Taskbar 工程共用同一枚举。
    using LayoutMode = ks::taskbar_layout::Mode;

    // taskbarExecutablePath：返回主程序同目录 Taskbar.exe 的完整路径（本地分隔符）。
    QString taskbarExecutablePath();

    // taskbarExecutableExists：Taskbar.exe 是否存在于主程序同目录。
    bool taskbarExecutableExists();

    // savedLayoutMode：读取 Taskbar.ini 中保存的形态；没有配置时返回常驻条。
    LayoutMode savedLayoutMode();

    // isTaskbarRunning：通过 Taskbar 的单实例互斥体判断它是否正在运行。
    // 互斥体存在但无权打开（Taskbar 以管理员运行）同样视为正在运行。
    bool isTaskbarRunning();

    // runningLayoutMode：读取运行中 Taskbar 窗口公布的实际形态（只认同一发行目录的 Taskbar.exe）。
    // 找到时写入 mode 并返回 true；Taskbar 未运行或是不公布形态的旧版本时返回 false。
    bool runningLayoutMode(LayoutMode* mode);

    // activeLayoutMode：当前生效的形态——Taskbar 在运行且公布了形态时取实际值，否则取保存的形态。
    // Taskbar.ini 写不进去时两者可能不同，判断“是否需要切换”必须用这个值。
    LayoutMode activeLayoutMode();

    // LaunchResult：launchTaskbar 的结果。
    enum class LaunchResult
    {
        Started = 0,             // 已交给系统启动。
        ProgramMissing = 1,      // 主程序同目录没有 Taskbar.exe。
        StartFailed = 2,         // 系统没能启动进程。
        NormalLaunchUnavailable = 3 // KSword 以管理员运行，且无法用桌面外壳进程的令牌以普通权限启动。
    };

    // launchTaskbar：以 `--layout <形态>` 启动 Taskbar.exe。
    // Taskbar 未运行时直接按该形态启动；已运行时新进程会通知旧实例按新形态重启后退出。
    // KSword 以管理员运行时，Taskbar 一律用桌面外壳进程（资源管理器）的令牌以普通权限启动，与在资源管理器里打开它相同：
    // 程序目录可能被普通权限进程改写，直接启动会把替换后的程序带到管理员权限。外壳不可用时返回
    // NormalLaunchUnavailable，不退回以管理员身份启动。
    LaunchResult launchTaskbar(LayoutMode mode);
}
