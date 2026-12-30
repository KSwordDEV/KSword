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

    // launchTaskbar：以 `--layout <形态>` 启动 Taskbar.exe。
    // Taskbar 未运行时直接按该形态启动；已运行时新进程会通知旧实例按新形态重启后退出。
    // 返回进程是否成功启动。
    bool launchTaskbar(LayoutMode mode);
}
