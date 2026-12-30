#include "TaskbarCompanionLauncher.h"

#include "AutostartComSupport.h"
#include "../../../shared/usermode/KswordAutostart.h"
#include "../../../shared/usermode/KswordPageNavigation.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QProcess>
#include <QSettings>
#include <QStringList>

#include <string>

// 包含顺序有要求：工程定义了 WIN32_LEAN_AND_MEAN，Windows.h 不会带进 shellapi.h；
// shellapi.h 里的 ShellExecute 宏必须先于 ShlDisp.h 生效，IShellDispatch2::ShellExecute 的声明与调用才会一致展开。
#include <Windows.h>
#include <shellapi.h>
#include <ShlObj.h>
#include <ExDisp.h>
#include <ShlDisp.h>
#include <ShlGuid.h>
#include <wrl/client.h>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")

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

        // shellExecuteFromDesktop：请桌面所在的资源管理器进程代为启动程序。
        // 新进程使用资源管理器的令牌（当前登录用户的普通权限）和它的环境，而不是 KSword 的管理员令牌。
        // 依次取得：桌面窗口 → 顶层浏览器 → 当前视图 → 视图的自动化对象 → Shell.Application → ShellExecute。
        // 任一步失败（例如资源管理器没有运行）返回 false。
        bool shellExecuteFromDesktop(const QString& programPath, const QString& arguments, const QString& workingDirectory)
        {
            using Microsoft::WRL::ComPtr;
            ks::autostart::com_support::ScopedComApartment apartment;

            ComPtr<IShellWindows> shellWindows;
            if (FAILED(::CoCreateInstance(__uuidof(ShellWindows), nullptr, CLSCTX_ALL, IID_PPV_ARGS(&shellWindows))))
            {
                return false;
            }
            VARIANT desktopLocation;
            ::VariantInit(&desktopLocation);
            desktopLocation.vt = VT_I4;
            desktopLocation.lVal = CSIDL_DESKTOP;
            VARIANT emptyRoot;
            ::VariantInit(&emptyRoot);
            long desktopWindow = 0;
            ComPtr<IDispatch> desktopDispatch;
            const HRESULT findResult = shellWindows->FindWindowSW(&desktopLocation, &emptyRoot, SWC_DESKTOP,
                &desktopWindow, SWFO_NEEDDISPATCH, &desktopDispatch);
            if (findResult != S_OK || !desktopDispatch)
            {
                return false;
            }

            ComPtr<IServiceProvider> serviceProvider;
            ComPtr<IShellBrowser> shellBrowser;
            ComPtr<IShellView> shellView;
            ComPtr<IDispatch> backgroundDispatch;
            ComPtr<IShellFolderViewDual> folderView;
            ComPtr<IDispatch> applicationDispatch;
            ComPtr<IShellDispatch2> shellDispatch;
            if (FAILED(desktopDispatch.As(&serviceProvider))
                || FAILED(serviceProvider->QueryService(SID_STopLevelBrowser, IID_PPV_ARGS(&shellBrowser)))
                || FAILED(shellBrowser->QueryActiveShellView(&shellView))
                || FAILED(shellView->GetItemObject(SVGIO_BACKGROUND, IID_PPV_ARGS(&backgroundDispatch)))
                || FAILED(backgroundDispatch.As(&folderView))
                || FAILED(folderView->get_Application(&applicationDispatch))
                || !applicationDispatch
                || FAILED(applicationDispatch.As(&shellDispatch)))
            {
                return false;
            }

            // 各字符串由 ScopedBstr 持有，VARIANT 只借用，不调用 VariantClear。
            const std::wstring programText = programPath.toStdWString();
            const std::wstring argumentText = arguments.toStdWString();
            const std::wstring directoryText = workingDirectory.toStdWString();
            const ks::autostart::com_support::ScopedBstr programBstr(programText.c_str());
            const ks::autostart::com_support::ScopedBstr argumentBstr(argumentText.c_str());
            const ks::autostart::com_support::ScopedBstr directoryBstr(directoryText.c_str());
            const ks::autostart::com_support::ScopedBstr operationBstr(L"open");
            if (programBstr.get() == nullptr || argumentBstr.get() == nullptr
                || directoryBstr.get() == nullptr || operationBstr.get() == nullptr)
            {
                return false;
            }
            VARIANT argumentVariant;
            ::VariantInit(&argumentVariant);
            argumentVariant.vt = VT_BSTR;
            argumentVariant.bstrVal = argumentBstr.get();
            VARIANT directoryVariant;
            ::VariantInit(&directoryVariant);
            directoryVariant.vt = VT_BSTR;
            directoryVariant.bstrVal = directoryBstr.get();
            VARIANT operationVariant;
            ::VariantInit(&operationVariant);
            operationVariant.vt = VT_BSTR;
            operationVariant.bstrVal = operationBstr.get();
            VARIANT showVariant;
            ::VariantInit(&showVariant);
            showVariant.vt = VT_I4;
            showVariant.lVal = SW_SHOWNORMAL;
            return SUCCEEDED(shellDispatch->ShellExecute(programBstr.get(), argumentVariant, directoryVariant,
                operationVariant, showVariant));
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

        // KSword 以管理员运行：交给桌面外壳以普通权限启动，失败也不退回管理员启动。
        if (currentProcessIsElevated())
        {
            const QString arguments = QString::fromLatin1(layout::kLayoutArgument) + QLatin1Char(' ') + layoutName;
            return shellExecuteFromDesktop(programPath, arguments, workingDirectory)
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
