#include "TaskbarCompanionLauncher.h"

#include "../../../shared/usermode/KswordAutostart.h"
#include "../../../shared/usermode/KswordPageNavigation.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QProcess>
#include <QSettings>
#include <QStringList>

#include <string>

#include <Windows.h>
#include <userenv.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "userenv.lib")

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

        // currentProcessIsElevated：KSword 当前是否以管理员令牌运行。查询失败按已提权处理，走更保守的启动方式。
        bool currentProcessIsElevated()
        {
            HANDLE processToken = nullptr;
            if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &processToken) == FALSE)
            {
                return true;
            }
            TOKEN_ELEVATION elevation = {};
            DWORD returnedLength = 0;
            const BOOL queried = ::GetTokenInformation(processToken, TokenElevation, &elevation,
                static_cast<DWORD>(sizeof(elevation)), &returnedLength);
            ::CloseHandle(processToken);
            return queried == FALSE || elevation.TokenIsElevated != 0;
        }

        // ScopedHandle：持有一个内核对象句柄，离开作用域时关闭；value 为空表示没有句柄。
        struct ScopedHandle
        {
            HANDLE value = nullptr; // 持有的句柄。

            ScopedHandle() = default;
            ScopedHandle(const ScopedHandle&) = delete;
            ScopedHandle& operator=(const ScopedHandle&) = delete;
            ~ScopedHandle()
            {
                if (value != nullptr)
                {
                    ::CloseHandle(value);
                }
            }
        };

        // launchWithShellToken：用桌面外壳进程（通常是资源管理器）的令牌启动程序。
        // 新进程是当前登录用户的普通权限，与在资源管理器里打开它相同，而不是 KSword 的管理员令牌。
        // 不经过任何 COM 激活或注册表查找：取外壳窗口所属进程的令牌，复制为主令牌后交给 CreateProcessWithTokenW
        // （它需要的 SeImpersonatePrivilege 是管理员令牌默认拥有的）；环境按这个令牌对应的用户重新生成。
        // 输入程序完整路径、参数文本与工作目录；任一步失败（例如没有外壳窗口、二次登录服务被禁用）返回 false。
        bool launchWithShellToken(const QString& programPath, const QString& arguments, const QString& workingDirectory)
        {
            // shellWindow / shellProcessId：当前桌面的外壳窗口及其所属进程。
            const HWND shellWindow = ::GetShellWindow();
            if (shellWindow == nullptr)
            {
                return false;
            }
            DWORD shellProcessId = 0;
            ::GetWindowThreadProcessId(shellWindow, &shellProcessId);
            if (shellProcessId == 0)
            {
                return false;
            }

            // shellProcess / shellToken / primaryToken：外壳进程、它的令牌，以及复制出的可用于创建进程的主令牌。
            ScopedHandle shellProcess;
            shellProcess.value = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, shellProcessId);
            if (shellProcess.value == nullptr)
            {
                return false;
            }
            ScopedHandle shellToken;
            if (::OpenProcessToken(shellProcess.value, TOKEN_DUPLICATE, &shellToken.value) == FALSE)
            {
                return false;
            }
            ScopedHandle primaryToken;
            const DWORD primaryAccess = TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE
                | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID;
            if (::DuplicateTokenEx(shellToken.value, primaryAccess, nullptr, SecurityImpersonation,
                TokenPrimary, &primaryToken.value) == FALSE)
            {
                return false;
            }

            // environmentBlock：按外壳令牌的用户生成的环境；生成失败时传空，由系统决定。
            LPVOID environmentBlock = nullptr;
            if (::CreateEnvironmentBlock(&environmentBlock, primaryToken.value, FALSE) == FALSE)
            {
                environmentBlock = nullptr;
            }

            // commandLine：CreateProcessWithTokenW 可能改写缓冲区，必须是可写字符串；程序路径加引号。
            const std::wstring programText = programPath.toStdWString();
            std::wstring commandLine = L"\"" + programText + L"\" " + arguments.toStdWString();
            const std::wstring directoryText = workingDirectory.toStdWString();
            STARTUPINFOW startupInfo = {};
            startupInfo.cb = static_cast<DWORD>(sizeof(startupInfo));
            PROCESS_INFORMATION processInfo = {};
            const BOOL created = ::CreateProcessWithTokenW(primaryToken.value, 0, programText.c_str(), &commandLine[0],
                environmentBlock != nullptr ? CREATE_UNICODE_ENVIRONMENT : 0, environmentBlock,
                directoryText.c_str(), &startupInfo, &processInfo);
            if (environmentBlock != nullptr)
            {
                ::DestroyEnvironmentBlock(environmentBlock);
            }
            if (created == FALSE)
            {
                return false;
            }
            ::CloseHandle(processInfo.hThread);
            ::CloseHandle(processInfo.hProcess);
            return true;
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

    LaunchResult launchTaskbar(const LayoutMode mode)
    {
        // 参数只有形态名称；配置写入与运行中实例的切换都由 Taskbar 自己完成。
        const QString programPath = taskbarExecutablePath();
        if (!QFileInfo(programPath).isFile())
        {
            return LaunchResult::ProgramMissing;
        }
        const QString workingDirectory = QDir::toNativeSeparators(QCoreApplication::applicationDirPath());
        const QString layoutName = QString::fromLatin1(layout::ModeName(mode));

        // KSword 以管理员运行：用桌面外壳进程的普通权限令牌启动，失败也不退回管理员启动。
        if (currentProcessIsElevated())
        {
            const QString arguments = QString::fromLatin1(layout::kLayoutArgument) + QLatin1Char(' ') + layoutName;
            return launchWithShellToken(programPath, arguments, workingDirectory)
                ? LaunchResult::Started
                : LaunchResult::NormalLaunchUnavailable;
        }

        // KSword 本身是普通权限：直接启动，权限与 KSword 相同。
        const QStringList arguments{ QString::fromLatin1(layout::kLayoutArgument), layoutName };
        return QProcess::startDetached(programPath, arguments, workingDirectory)
            ? LaunchResult::Started
            : LaunchResult::StartFailed;
    }
}
