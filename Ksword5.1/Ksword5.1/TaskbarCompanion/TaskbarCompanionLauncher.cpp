#include "TaskbarCompanionLauncher.h"

#include "../../../shared/usermode/KswordAutostart.h"
#include "../../../shared/usermode/KswordPageNavigation.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QProcess>
#include <QSettings>
#include <QStringList>

#include <Windows.h>

namespace ks::taskbar_companion
{
    namespace
    {
        namespace layout = ks::taskbar_layout;

        // taskbarFileName：Taskbar 程序文件名，与自启功能写入系统的名称共用同一份常量。
        QString taskbarFileName()
        {
            return QString::fromWCharArray(ks::autostart_names::kTaskbarExecutable);
        }

        // RunningLayoutSearch：枚举顶层窗口时的查找状态。
        struct RunningLayoutSearch
        {
            bool found = false; // 是否找到公布了形态的 Taskbar 窗口。
            INT_PTR value = 0;  // 窗口属性里的形态数值。
        };

        // findRunningLayoutWindow：EnumWindows 回调；找到带形态属性、且属于同一发行目录 Taskbar.exe 的窗口后停止枚举。
        BOOL CALLBACK findRunningLayoutWindow(HWND window, LPARAM context)
        {
            RunningLayoutSearch* search = reinterpret_cast<RunningLayoutSearch*>(context);
            HANDLE property = ::GetPropW(window, layout::kRunningLayoutProperty);
            if (search == nullptr || property == nullptr)
            {
                return TRUE;
            }
            // 只认本发行目录的 Taskbar.exe，防止其它进程挂同名属性冒充。
            if (!ks::page_navigation::IsCompanionWindow(window, ks::page_navigation::TaskbarFileName))
            {
                return TRUE;
            }
            search->value = reinterpret_cast<INT_PTR>(property);
            search->found = true;
            return FALSE;
        }
    }

    QString taskbarExecutablePath()
    {
        // Taskbar 随主程序发布在同一目录。
        return QDir::toNativeSeparators(QDir(QCoreApplication::applicationDirPath()).filePath(taskbarFileName()));
    }

    bool taskbarExecutableExists()
    {
        return QFileInfo(taskbarExecutablePath()).isFile();
    }

    LayoutMode savedLayoutMode()
    {
        // 只读 Taskbar.ini；文件或键不存在、名称无效时按常驻条处理，与 Taskbar 的默认一致。
        const QString settingsPath = QDir(QCoreApplication::applicationDirPath())
            .filePath(QString::fromLatin1(layout::kSettingsFileName));
        const QSettings settings(settingsPath, QSettings::IniFormat);
        const QByteArray modeName = settings.value(QString::fromLatin1(layout::kModeKey)).toString().trimmed().toLatin1();
        LayoutMode mode = LayoutMode::Docked;
        if (!layout::ParseModeName(modeName.constData(), &mode))
        {
            return LayoutMode::Docked;
        }
        return mode;
    }

    bool isTaskbarRunning()
    {
        // 能打开说明存在；以管理员运行的 Taskbar 创建的互斥体可能拒绝普通权限打开，同样说明存在。
        HANDLE mutexHandle = ::OpenMutexW(SYNCHRONIZE, FALSE, layout::kInstanceMutexName);
        if (mutexHandle != nullptr)
        {
            ::CloseHandle(mutexHandle);
            return true;
        }
        return ::GetLastError() == ERROR_ACCESS_DENIED;
    }

    bool runningLayoutMode(LayoutMode* mode)
    {
        // 枚举顶层窗口（包括自动隐藏时处于隐藏状态的 Taskbar 窗口），读取其公布的形态。
        if (mode == nullptr)
        {
            return false;
        }
        RunningLayoutSearch search;
        ::EnumWindows(findRunningLayoutWindow, reinterpret_cast<LPARAM>(&search));
        if (!search.found || search.value <= 0)
        {
            return false;
        }
        return layout::ModeFromMessageValue(static_cast<unsigned long long>(search.value), mode);
    }

    LayoutMode activeLayoutMode()
    {
        // 运行中且公布了形态时以实际值为准；否则退回 Taskbar.ini 中保存的形态。
        LayoutMode mode = LayoutMode::Docked;
        if (isTaskbarRunning() && runningLayoutMode(&mode))
        {
            return mode;
        }
        return savedLayoutMode();
    }

    bool launchTaskbar(const LayoutMode mode)
    {
        // 参数只有形态名称；配置写入与运行中实例的切换都由 Taskbar 自己完成。
        const QString programPath = taskbarExecutablePath();
        if (!QFileInfo(programPath).isFile())
        {
            return false;
        }
        const QStringList arguments{
            QString::fromLatin1(layout::kLayoutArgument),
            QString::fromLatin1(layout::ModeName(mode))
        };
        return QProcess::startDetached(programPath, arguments, QCoreApplication::applicationDirPath());
    }
}
