#include "Taskbar.h"
#include "../shared/usermode/KswordAutostartLaunchGuard.h"
#include "DisplayRestartMonitor.h"
#include "../shared/rescue/SosHotkeyLauncher.h"
#include "TaskbarEarthquakeClient.h"
#include "TaskbarNotificationService.h"
#include "TaskbarRestartCoordinator.h"
#include "TaskbarLayoutSettings.h"
#include "TaskbarSharedState.h"

#include <QtWidgets/QApplication>
#include <QCoreApplication>
#include <QGuiApplication>
#include <QList>
#include <QScreen>
#include <QVector>
#include <memory>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

namespace
{
    // initializeProcessDpiAwareness:
    // - Input: none.
    // - Processing: sets process DPI awareness before QApplication is created.
    // - Return: none; the process falls back to system DPI awareness on older Windows builds.
    void initializeProcessDpiAwareness()
    {
        HMODULE user32ModuleHandle = ::GetModuleHandleW(L"user32.dll");
        if (user32ModuleHandle != nullptr)
        {
            using SetDpiAwarenessContextFunction = BOOL(WINAPI*)(DPI_AWARENESS_CONTEXT);
            const SetDpiAwarenessContextFunction setContextFunction =
                reinterpret_cast<SetDpiAwarenessContextFunction>(
                    ::GetProcAddress(user32ModuleHandle, "SetProcessDpiAwarenessContext"));
            if (setContextFunction != nullptr)
            {
                if (setContextFunction(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2))
                {
                    return;
                }
                if (setContextFunction(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE))
                {
                    return;
                }
            }
        }

        // Older Windows fallback: keep at least system-DPI-aware coordinates.
        ::SetProcessDPIAware();
    }
}

int main(int argc, char* argv[])
{
    // 由“登录时以最高权限运行”的计划任务启动时，先清理用户可控的 Qt/PATH 等环境变量，
    // 必须早于任何 Qt 代码，避免管理员进程加载可写目录里的插件或库。
    ks::autostart_launch::SanitizeEnvironmentForAutostartTask();

    std::unique_ptr<void, decltype(&::CloseHandle)> instanceGuard(nullptr, &::CloseHandle);
    // 启用 OpenGLES，沿用原任务栏绘制路径，避免改动 Qt 渲染策略。
    QCoreApplication::setAttribute(Qt::AA_UseOpenGLES);

    // Set DPI awareness before QApplication so QScreen geometry and AppBar math agree.
    initializeProcessDpiAwareness();

    // QApplication 管理所有 Taskbar 窗口、屏幕事件和共享状态对象生命周期。
    QApplication app(argc, argv);

    // requestedLayoutMode：命令行 --layout 指定的形态；hasRequestedLayout 表示本次是否带了有效参数。
    TaskbarLayoutMode requestedLayoutMode = TaskbarLayoutMode::Docked;
    const bool hasRequestedLayout =
        TaskbarLayoutSettings::requestedModeFromArguments(QCoreApplication::arguments(), &requestedLayoutMode);

    // PID 感知重启的接替实例必须在创建窗口、AppBar 和后台采样线程前等待旧进程退出。
    if (!TaskbarRestartCoordinator::waitForPredecessorIfRequested())
    {
        return 2;
    }
    // PID handoff must finish before claiming the singleton, otherwise settings
    // and display-change restarts would be rejected by their predecessor.
    const HANDLE instanceHandle = ::CreateMutexExW(nullptr, ks::taskbar_layout::kInstanceMutexName, 0, SYNCHRONIZE);
    const DWORD instanceError = ::GetLastError();
    instanceGuard.reset(instanceHandle);
    // 以管理员运行的 Taskbar 创建的互斥体不允许普通权限进程打开（ERROR_ACCESS_DENIED），这同样说明已有实例在运行。
    // 主程序以管理员运行时会通过资源管理器以普通权限启动本程序，必须能把形态转交给这样的旧实例；
    // 旧实例的窗口已用 ChangeWindowMessageFilterEx 放行形态消息。
    if (!instanceHandle && instanceError == ERROR_ACCESS_DENIED)
    {
        if (hasRequestedLayout)
        {
            TaskbarLayoutSettings::forwardModeToRunningInstance(requestedLayoutMode);
        }
        return 0;
    }
    if (!instanceHandle) return 2;
    if (instanceError == ERROR_ALREADY_EXISTS)
    {
        // 先关闭本进程对互斥体的句柄，再转交形态：旧实例按新形态重启时，接替实例只等旧实例退出，
        // 本进程若仍在析构 QApplication 而握着句柄，接替实例会误判已有实例并直接退出。
        instanceGuard.reset();
        // Taskbar 已在运行：带 --layout 时把新形态转交给旧实例，由它保存并按新形态重启。
        if (hasRequestedLayout)
        {
            TaskbarLayoutSettings::forwardModeToRunningInstance(requestedLayoutMode);
        }
        return 0;
    }

    // layoutMode：本次运行使用的形态，进程生命周期内不变。
    // 命令行指定的形态优先：写入 Taskbar.ini 失败（目录不可写）时本次仍按它运行，只是下次启动不会记住。
    TaskbarLayoutMode layoutMode = TaskbarLayoutSettings::loadMode();
    if (hasRequestedLayout)
    {
        TaskbarLayoutSettings::saveMode(requestedLayoutMode);
        layoutMode = requestedLayoutMode;
    }
    // 记录实际形态：显示器变化、手动重启等 PID 接替会把它传给下一代，避免退回配置里的旧形态。
    TaskbarLayoutSettings::setRunningMode(layoutMode);

    // SOS 键盘钩子尽早启动：
    // - 独立高优先级线程安装 WH_KEYBOARD_LL；
    // - 只检测 S O S Enter 固定序列；
    // - 命中后交给 Ksword5.1.exe 的救援监护入口。
    SosHotkeyLauncher sosHotkeyLauncher(QCoreApplication::applicationDirPath());
    sosHotkeyLauncher.start();

    // 显示器变化监控器在屏幕数量或分辨率变化时自动拉起新进程并退出旧进程。
    DisplayRestartMonitor displayRestartMonitor(&app);

    // 共享状态只启动一次采样，多个显示器窗口只共享数据，不重复打开音频/CPU/网络采样器。
    TaskbarSharedState sharedState(&app);
    sharedState.start();

    // 地震客户端与系统通知服务均为进程唯一：所有桌面接收同一来源状态和同一通知队列。
    TaskbarEarthquakeClient earthquakeClient(&app);
    earthquakeClient.start();
    TaskbarNotificationService notificationService(&earthquakeClient, &app);

    // 常驻条与自动隐藏条：每个显示器一个窗口；浮窗：只在主屏建一个可拖动窗口。
    QVector<Taskbar*> windows;
    QList<QScreen*> screens = QGuiApplication::screens();
    if (layoutMode == TaskbarLayoutMode::Floating)
    {
        screens = { QGuiApplication::primaryScreen() };
    }
    windows.reserve(screens.size());

    for (QScreen* screen : screens) {
        Taskbar* window = new Taskbar(screen, &sharedState, &notificationService, layoutMode);
        windows.append(window);
        // 自动隐藏条首次不显示，鼠标停在屏幕顶端后才出现；其它形态立即显示。
        window->startPresentation();
    }

    return app.exec();
}
