#pragma once

// KswordTaskbarLayout.h
// 作用：主程序与 Taskbar.exe 之间关于“Taskbar 形态”的唯一约定。
// - 形态保存在 Taskbar.exe 同目录的 Taskbar.ini（Taskbar 自己读写，主程序只读）；
// - 主程序切换形态时运行 `Taskbar.exe --layout <名称>`，由 Taskbar 写入配置；
// - Taskbar 已在运行时，新进程用登记的窗口消息通知旧实例，旧实例按新形态重启。
// 本头文件不依赖 Qt，只提供常量与纯函数，两个工程都可以直接包含。

#include <cstring>

namespace ks::taskbar_layout
{
    // Mode：Taskbar 的三种形态，数值同时用作窗口消息的 wParam。
    enum class Mode : int
    {
        Docked = 1,   // 常驻条：登记为顶部 AppBar，占住屏幕顶端，其它窗口不会盖住它。
        AutoHide = 2, // 自动隐藏条：平时隐藏、不占空间；鼠标停在屏幕顶端时出现。
        Floating = 3  // 浮窗：一个可拖动的紧凑条，记住上次放置的位置。
    };

    // kSettingsFileName：形态配置文件名，位于 Taskbar.exe 同目录。
    inline constexpr char kSettingsFileName[] = "Taskbar.ini";
    // kModeKey：配置文件中保存形态名称的键。
    inline constexpr char kModeKey[] = "Layout/Mode";
    // kFloatingXKey / kFloatingYKey：浮窗左上角的逻辑坐标。
    inline constexpr char kFloatingXKey[] = "Floating/X";
    inline constexpr char kFloatingYKey[] = "Floating/Y";
    // kLayoutArgument：命令行参数名，后跟形态名称，例如 --layout floating。
    inline constexpr char kLayoutArgument[] = "--layout";
    // 三种形态在配置文件和命令行里的名称。
    inline constexpr char kDockedName[] = "docked";
    inline constexpr char kAutoHideName[] = "autohide";
    inline constexpr char kFloatingName[] = "floating";

    // kInstanceMutexName：Taskbar 单实例互斥体名称，主程序据此判断 Taskbar 是否在运行。
    inline constexpr wchar_t kInstanceMutexName[] = L"Local\\KSword.Taskbar.Instance";
    // kApplyLayoutMessageName：通知运行中的 Taskbar 改用新形态的登记窗口消息名。
    inline constexpr wchar_t kApplyLayoutMessageName[] = L"KSword.Taskbar.ApplyLayout.v1";
    // kApplyLayoutMagic：随消息放在 lParam 里的固定值，用来过滤偶然撞上的同号消息。
    inline constexpr long long kApplyLayoutMagic = 0x4B535442LL;
    // kRunningLayoutProperty：Taskbar 窗口上的属性名，值为本进程实际运行的形态（Mode 数值）。
    // Taskbar.ini 写不进去时实际形态可能与配置不同，主程序应优先读这个属性判断当前形态。
    inline constexpr wchar_t kRunningLayoutProperty[] = L"KSword.Taskbar.RunningLayout.v1";

    // ModeName：输入形态枚举，返回配置文件/命令行使用的名称；未知值按常驻条处理。
    inline const char* ModeName(const Mode mode)
    {
        switch (mode)
        {
        case Mode::AutoHide:
            return kAutoHideName;
        case Mode::Floating:
            return kFloatingName;
        case Mode::Docked:
        default:
            return kDockedName;
        }
    }

    // ParseModeName：输入名称（区分大小写），成功时写入 mode 并返回 true，名称无效返回 false。
    inline bool ParseModeName(const char* name, Mode* mode)
    {
        if (name == nullptr || mode == nullptr)
        {
            return false;
        }
        if (std::strcmp(name, kDockedName) == 0)
        {
            *mode = Mode::Docked;
            return true;
        }
        if (std::strcmp(name, kAutoHideName) == 0)
        {
            *mode = Mode::AutoHide;
            return true;
        }
        if (std::strcmp(name, kFloatingName) == 0)
        {
            *mode = Mode::Floating;
            return true;
        }
        return false;
    }

    // ModeFromMessageValue：把窗口消息的 wParam 还原为形态；超出范围返回 false。
    inline bool ModeFromMessageValue(const unsigned long long value, Mode* mode)
    {
        if (mode == nullptr)
        {
            return false;
        }
        if (value == static_cast<unsigned long long>(Mode::Docked)
            || value == static_cast<unsigned long long>(Mode::AutoHide)
            || value == static_cast<unsigned long long>(Mode::Floating))
        {
            *mode = static_cast<Mode>(static_cast<int>(value));
            return true;
        }
        return false;
    }
}
