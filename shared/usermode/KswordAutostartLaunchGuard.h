#pragma once

// KswordAutostartLaunchGuard.h
// 作用：清理以管理员身份启动、但环境变量来自交互用户的 KSword 进程的环境。
// HKCU\Environment 可被同一用户的普通权限进程随意修改。若不清理，QT_PLUGIN_PATH、
// QT_QPA_PLATFORM_PLUGIN_PATH、KSWORD_PLUGIN_ROOT、JDK_HOME、ProgramFiles(x86) 等变量能让管理员进程
// 加载或启动可写目录里的代码，PATH、ComSpec 等也能把后续加载或子进程引向可写位置。
// 以下任一成立就清理：
// - 当前进程令牌已提升（或无法判断）。这是真正的保证：提权进程的环境由 Windows 按注册表重新生成，
//   不论是 KSword 自己 runas 重启、计划任务、Launcher 自提权后拉起、安装程序“安装后启动”、
//   救援桌面的管理员监护进程，还是资源管理器“以管理员身份运行”，都不带下面的标记；
//   任何普通权限进程也能不带标记直接 runas 启动 KSword，UAC 窗口里显示的仍是 KSword。
// - 命令行带下列参数之一（未提升的实例也清理）：
//   kAutostartTaskArgument：“登录时以最高权限运行”的计划任务启动目标程序时附带；
//   kAutostartRegisterArgument：以管理员身份运行的 KSword 注册助手；
//   kPrivilegeRestartMarker：KSword 切换权限重启自身时追加，含未提升但带 UIAccess、能操作管理员窗口的实例；
//   kAutostartEntryArgument：Run 键与启动文件夹条目附带（条目普通权限可改，标记可能被删，不能单靠它）。
// 普通权限且不带标记的实例不清理：它与能改 HKCU\Environment 的进程权限相同，清理换不来安全收益。
// 清理方式是白名单：只保留不决定代码位置的变量，系统路径类变量从系统接口重新取值，其余全部删除。
// 目标程序在 main 第一行、任何 Qt 代码运行之前调用 SanitizeLaunchEnvironment()。
// 本头文件只依赖 Win32 与标准库，按 C++14 也能编译（不使用 inline 变量），Taskbar、HUD、主程序共用。

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <ShlObj.h>
#include <KnownFolders.h>

#include <cstdlib>
#include <cwchar>
#include <cwctype>
#include <string>
#include <vector>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")

namespace ks
{
    namespace autostart_launch
    {
        // kAutostartTaskArgument：计划任务启动目标程序时附带的标记参数。
        constexpr wchar_t kAutostartTaskArgument[] = L"--ksword-autostart-task";
        // kAutostartRegisterArgument：KSword 以管理员身份重新运行自身、只做“注册登录任务”时的参数。
        // 该进程同样已提权且环境来自交互用户，也要先清理。
        constexpr wchar_t kAutostartRegisterArgument[] = L"--ksword-autostart-register";
        // kAutostartEntryArgument：Run 键与启动文件夹条目启动程序时附带的标记参数。
        constexpr wchar_t kAutostartEntryArgument[] = L"--ksword-autostart-entry";
        // kPrivilegeRestartMarker：KSword 以 runas 重新运行自身时追加的内部参数（main.cpp、MainWindow.cpp、
        // PrivilegeElevationPrompt.h 三处提权重启都会追加），值必须与它们保持一致。
        constexpr wchar_t kPrivilegeRestartMarker[] = L"--ksword-privilege-restart";

        // LaunchedWithSanitizeMarker：当前进程命令行里是否带有上述任一参数（按子串匹配，误判只会多清理）。
        inline bool LaunchedWithSanitizeMarker()
        {
            const wchar_t* commandLine = ::GetCommandLineW();
            return commandLine != nullptr
                && (std::wcsstr(commandLine, kAutostartTaskArgument) != nullptr
                    || std::wcsstr(commandLine, kAutostartEntryArgument) != nullptr
                    || std::wcsstr(commandLine, kAutostartRegisterArgument) != nullptr
                    || std::wcsstr(commandLine, kPrivilegeRestartMarker) != nullptr);
        }

        // CurrentProcessElevatedOrUnknown：返回当前进程令牌是否已提升。
        // 打开或查询令牌失败时也返回 true：无法确认时按管理员进程处理，宁可多清理。
        inline bool CurrentProcessElevatedOrUnknown()
        {
            HANDLE token = nullptr; // token：当前进程令牌，只用于查询。
            if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE)
            {
                return true;
            }
            TOKEN_ELEVATION elevation = {}; // elevation：TokenElevation 查询结果。
            DWORD returnedBytes = 0;         // returnedBytes：GetTokenInformation 实际写入的字节数。
            const BOOL queried = ::GetTokenInformation(token, TokenElevation, &elevation,
                static_cast<DWORD>(sizeof(elevation)), &returnedBytes);
            ::CloseHandle(token);
            return queried == FALSE || elevation.TokenIsElevated != 0;
        }

        // ShouldSanitizeLaunchEnvironment：当前进程已提升（或无法判断），或命令行带上述任一参数时返回 true。
        inline bool ShouldSanitizeLaunchEnvironment()
        {
            return CurrentProcessElevatedOrUnknown() || LaunchedWithSanitizeMarker();
        }

        namespace detail
        {
            // kKeptVariables：原样保留的变量（不区分大小写），它们不决定从哪里加载或执行代码：
            // - 系统与硬件描述：OS、处理器信息、计算机名、用户名与域、登录服务器、会话名；
            // - 用户目录：USERPROFILE、APPDATA、LOCALAPPDATA、TEMP 等本来就指向用户自己可写的位置；
            // - 只影响显示或诊断开关的值：Qt 缩放系数、KSword 进程列表与 HUD 的调试开关（只认 "1" 之类的开关值）。
            // 未列出的变量一律删除，例如 QT_PLUGIN_PATH、KSWORD_PLUGIN_ROOT、KSWORD_PERF_TRACE（写文件路径）、
            // JAVA_HOME、JDK_HOME、PYTHONPATH、COR_PROFILER_PATH、PSModulePath、__COMPAT_LAYER。
            constexpr const wchar_t* kKeptVariables[] = {
                L"OS", L"PROCESSOR_ARCHITECTURE", L"PROCESSOR_ARCHITEW6432", L"PROCESSOR_IDENTIFIER",
                L"PROCESSOR_LEVEL", L"PROCESSOR_REVISION", L"NUMBER_OF_PROCESSORS",
                L"COMPUTERNAME", L"USERNAME", L"USERDOMAIN", L"USERDOMAIN_ROAMINGPROFILE",
                L"LOGONSERVER", L"SESSIONNAME", L"CLIENTNAME",
                L"USERPROFILE", L"HOMEDRIVE", L"HOMEPATH", L"HOMESHARE",
                L"APPDATA", L"LOCALAPPDATA", L"TEMP", L"TMP",
                L"QT_SCALE_FACTOR", L"QT_SCREEN_SCALE_FACTORS", L"QT_ENABLE_HIGHDPI_SCALING",
                L"QT_SCALE_FACTOR_ROUNDING_POLICY",
                L"KSWORD_PROCESS_LIST_GPU", L"KSWORD_PROCESS_LIST_PROFILE", L"KSWORDHUD_DEBUG"
            };

            // 系统路径类变量（SystemRoot、windir、SystemDrive、ComSpec、PATH、PATHEXT、ProgramFiles 系列、
            // ProgramData、ALLUSERSPROFILE、PUBLIC）不在保留名单里：第 1 步先删除，后续步骤再写入系统接口给出的值。

            // kDefaultPathExtensions：Windows 默认的 PATHEXT，防止用户把其它扩展名加进可执行查找。
            constexpr wchar_t kDefaultPathExtensions[] = L".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC";

            // UpperText：返回大写副本，用于不区分大小写的比较。
            inline std::wstring UpperText(const std::wstring& text)
            {
                std::wstring upper = text;
                for (wchar_t& character : upper)
                {
                    character = static_cast<wchar_t>(std::towupper(character));
                }
                return upper;
            }

            // IsListedVariable：输入大写变量名与名单；名单中有同名项（不区分大小写）时返回 true。
            template <std::size_t Count>
            inline bool IsListedVariable(const std::wstring& upperName, const wchar_t* const (&names)[Count])
            {
                for (const wchar_t* listedName : names)
                {
                    if (upperName == UpperText(listedName))
                    {
                        return true;
                    }
                }
                return false;
            }

            // NarrowText：按当前 ANSI 代码页把宽字符串转为窄字符串，供 CRT 窄字符环境接口使用。
            inline std::string NarrowText(const std::wstring& text)
            {
                if (text.empty())
                {
                    return std::string();
                }
                const int needed = ::WideCharToMultiByte(CP_ACP, 0, text.c_str(), static_cast<int>(text.size()),
                    nullptr, 0, nullptr, nullptr);
                if (needed <= 0)
                {
                    return std::string();
                }
                std::string narrow(static_cast<std::size_t>(needed), '\0');
                ::WideCharToMultiByte(CP_ACP, 0, text.c_str(), static_cast<int>(text.size()),
                    &narrow[0], needed, nullptr, nullptr);
                return narrow;
            }

            // UpdateEnvironmentVariable：输入变量名与新值（value 为空指针表示删除），同时更新三份环境：
            // MSVC CRT 在启动时复制的窄字符与宽字符副本（Qt 用 getenv_s/_wgetenv_s 读取它们），
            // 以及 Win32 进程环境块（GetEnvironmentVariableW 与子进程读取它）。
            // 先写窄字符、再写宽字符、最后写 Win32：后写的精确宽字符值覆盖代码页转换可能造成的损失。
            inline void UpdateEnvironmentVariable(const std::wstring& name, const std::wstring* value)
            {
                const std::string narrowName = NarrowText(name);
                if (!narrowName.empty())
                {
                    const std::string narrowValue = value != nullptr ? NarrowText(*value) : std::string();
                    // CRT 约定：值为空字符串表示删除该变量。
                    ::_putenv_s(narrowName.c_str(), narrowValue.c_str());
                }
                ::_wputenv_s(name.c_str(), value != nullptr ? value->c_str() : L"");
                ::SetEnvironmentVariableW(name.c_str(), value != nullptr ? value->c_str() : nullptr);
            }

            // TrustedWindowsDirectory：由系统接口取得 Windows 目录，不读取可被用户改写的 SystemRoot 变量。
            inline std::wstring TrustedWindowsDirectory()
            {
                wchar_t buffer[MAX_PATH] = {};
                const UINT length = ::GetSystemWindowsDirectoryW(buffer, MAX_PATH);
                if (length == 0 || length >= MAX_PATH)
                {
                    return std::wstring(L"C:\\Windows");
                }
                return std::wstring(buffer, length);
            }

            // SystemOnlyPath：只含 Windows 自带目录的固定 PATH，这些目录只有 SYSTEM、Administrators、TrustedInstaller 能写。
            // 不沿用机器级 PATH：安装程序常把普通用户可写的目录（例如装在盘根的工具目录）加进去，
            // 管理员进程按裸名启动 powershell.exe、cmd.exe 等时，就可能先命中这些目录里被放入的同名程序。
            // 代价是这些进程里，机器 PATH 中第三方工具按裸名找不到。
            inline std::wstring SystemOnlyPath(const std::wstring& windowsDirectory)
            {
                const std::wstring systemDirectory = windowsDirectory + L"\\System32";
                return systemDirectory + L";"
                    + windowsDirectory + L";"
                    + systemDirectory + L"\\Wbem;"
                    + systemDirectory + L"\\WindowsPowerShell\\v1.0;"
                    + systemDirectory + L"\\OpenSSH";
            }

            // SetKnownFolderVariable：把变量设为已知文件夹的实际位置；系统接口失败时删除该变量，不保留旧值。
            // 这些文件夹的位置记录在只有管理员能改的 HKLM 下。调用前必须已重置 SystemDrive 等变量，
            // 因为部分位置以 %SystemDrive% 形式保存，展开时会读取本进程的环境。
            inline void SetKnownFolderVariable(const wchar_t* name, REFKNOWNFOLDERID folderId)
            {
                // folderPath：系统分配的路径字符串，无论成功与否都要用 CoTaskMemFree 释放。
                PWSTR folderPath = nullptr;
                const HRESULT result = ::SHGetKnownFolderPath(folderId, KF_FLAG_DONT_VERIFY, nullptr, &folderPath);
                if (SUCCEEDED(result) && folderPath != nullptr)
                {
                    const std::wstring folderText(folderPath);
                    UpdateEnvironmentVariable(name, &folderText);
                }
                else
                {
                    UpdateEnvironmentVariable(name, nullptr);
                }
                ::CoTaskMemFree(folderPath);
            }
        }

        // SanitizeProcessEnvironment：无条件清理本进程环境（Win32 环境块与 CRT 的两份副本一起改）。
        // 调用方式：程序入口不直接调用，经 SanitizeLaunchEnvironment 判断后调用；单独公开是为了离线测试。
        inline void SanitizeProcessEnvironment()
        {
            // 1) 删除不在 kKeptVariables 里的全部变量（kResetVariables 也先删除，下面再写入可信值）。
            //    名字以 '=' 开头的是系统记录各驱动器当前目录的内部项，保持不动。
            std::vector<std::wstring> namesToRemove;
            wchar_t* environmentBlock = ::GetEnvironmentStringsW();
            if (environmentBlock != nullptr)
            {
                for (const wchar_t* entry = environmentBlock; *entry != L'\0'; entry += std::wcslen(entry) + 1)
                {
                    const std::wstring entryText(entry);
                    const std::size_t separator = entryText.find(L'=', 1);
                    if (entryText.empty() || entryText[0] == L'=' || separator == std::wstring::npos)
                    {
                        continue;
                    }
                    const std::wstring name = entryText.substr(0, separator);
                    if (!detail::IsListedVariable(detail::UpperText(name), detail::kKeptVariables))
                    {
                        namesToRemove.push_back(name);
                    }
                }
                ::FreeEnvironmentStringsW(environmentBlock);
            }
            // 删除时 CRT 副本与 Win32 环境块一起更新，Qt 的 qgetenv/qEnvironmentVariable 也就读不到这些值。
            for (const std::wstring& name : namesToRemove)
            {
                detail::UpdateEnvironmentVariable(name, nullptr);
            }

            // 2) 系统目录相关变量恢复为系统接口给出的真实值，子进程的命令解释器固定为 System32\cmd.exe。
            const std::wstring windowsDirectory = detail::TrustedWindowsDirectory();
            const std::wstring systemDrive = windowsDirectory.size() >= 2 ? windowsDirectory.substr(0, 2) : std::wstring(L"C:");
            detail::UpdateEnvironmentVariable(L"SystemRoot", &windowsDirectory);
            detail::UpdateEnvironmentVariable(L"windir", &windowsDirectory);
            detail::UpdateEnvironmentVariable(L"SystemDrive", &systemDrive);
            const std::wstring commandInterpreter = windowsDirectory + L"\\System32\\cmd.exe";
            detail::UpdateEnvironmentVariable(L"ComSpec", &commandInterpreter);

            // 3) PATH 换成只含 Windows 自带目录的固定值，PATHEXT 恢复默认。
            const std::wstring systemOnlyPath = detail::SystemOnlyPath(windowsDirectory);
            detail::UpdateEnvironmentVariable(L"PATH", &systemOnlyPath);
            const std::wstring pathExtensions(detail::kDefaultPathExtensions);
            detail::UpdateEnvironmentVariable(L"PATHEXT", &pathExtensions);

            // 4) Program Files、ProgramData、Public 等位置按系统记录重新写入（必须在第 2 步之后）。
            detail::SetKnownFolderVariable(L"ProgramFiles", FOLDERID_ProgramFiles);
            detail::SetKnownFolderVariable(L"ProgramFiles(x86)", FOLDERID_ProgramFilesX86);
            detail::SetKnownFolderVariable(L"ProgramW6432", FOLDERID_ProgramFilesX64);
            detail::SetKnownFolderVariable(L"CommonProgramFiles", FOLDERID_ProgramFilesCommon);
            detail::SetKnownFolderVariable(L"CommonProgramFiles(x86)", FOLDERID_ProgramFilesCommonX86);
            detail::SetKnownFolderVariable(L"CommonProgramW6432", FOLDERID_ProgramFilesCommonX64);
            detail::SetKnownFolderVariable(L"ProgramData", FOLDERID_ProgramData);
            detail::SetKnownFolderVariable(L"ALLUSERSPROFILE", FOLDERID_ProgramData);
            detail::SetKnownFolderVariable(L"PUBLIC", FOLDERID_Public);

            // 5) DLL 搜索顺序中去掉当前工作目录。
            ::SetDllDirectoryW(L"");
        }

        // SanitizeLaunchEnvironment：当前进程已提升（或无法判断），或命令行带上述任一参数时清理本进程环境；否则什么都不做。
        // 调用方式：放在 main 的第一行，早于 QApplication 和任何读取 Qt 环境变量的代码。
        inline void SanitizeLaunchEnvironment()
        {
            if (ShouldSanitizeLaunchEnvironment())
            {
                SanitizeProcessEnvironment();
            }
        }
    }
}
