#pragma once

// KswordAutostartLaunchGuard.h
// 作用：清理“登录时以最高权限运行”的计划任务启动的进程环境。
// 计划任务直接以管理员身份运行目标程序，但环境变量来自交互用户，其中 HKCU\Environment
// 可被同一用户的普通权限进程随意修改。若不清理，QT_PLUGIN_PATH、QT_QPA_PLATFORM_PLUGIN_PATH 等
// 变量能让 Qt 在管理员进程里加载可写目录中的 DLL，PATH、ComSpec 等也能把后续加载或子进程
// 引向可写位置。计划任务启动目标时附带 kAutostartTaskArgument，目标程序在 main 第一行、
// 任何 Qt 代码运行之前调用 SanitizeEnvironmentForAutostartTask()。
// Run 键与启动文件夹条目附带 kAutostartEntryArgument：它们本身以普通权限启动，但 KSword 默认会在启动时
// 以 runas 重新运行自身并原样转交命令行参数；提权后的进程按 HKCU\Environment 重新生成环境，
// 必须凭这个标记在提权后的进程里再清理一次。
// 本头文件只依赖 Win32 与标准库，按 C++14 也能编译（不使用 inline 变量），Taskbar、HUD、主程序共用。

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <cstdlib>
#include <cwchar>
#include <cwctype>
#include <string>
#include <vector>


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
        // KSword 启动时自动提权会把它连同其它参数转交给管理员实例，管理员实例据此清理环境。
        constexpr wchar_t kAutostartEntryArgument[] = L"--ksword-autostart-entry";

        // LaunchedByAutostartTask：当前进程命令行里是否带有计划任务标记、自启条目标记或注册助手参数。
        inline bool LaunchedByAutostartTask()
        {
            const wchar_t* commandLine = ::GetCommandLineW();
            return commandLine != nullptr
                && (std::wcsstr(commandLine, kAutostartTaskArgument) != nullptr
                    || std::wcsstr(commandLine, kAutostartEntryArgument) != nullptr
                    || std::wcsstr(commandLine, kAutostartRegisterArgument) != nullptr);
        }

        namespace detail
        {
            // kRemovedVariablePrefixes：提权启动时整组删除的变量名前缀（不区分大小写）。
            // - QT_ / QML：Qt 插件、平台、OpenGL 库等的加载位置；
            // - KSWORD：KSword 自己的开发覆盖项，如插件目录、插件 Python、Ghidra/Java 路径、驱动偏移数据；
            // - EXPLORER_SESSIONS_PROFILE：资源管理器会话记录的读取位置覆盖；
            // - 其余是 KSword 可能启动的子进程会读取的“启动时加载代码”变量：
            //   Python、.NET Framework 分析器（COR_）、.NET（CORECLR_/COMPLUS_/DOTNET_）、Java、Node、Perl、Ruby、PowerShell 模块路径。
            constexpr const wchar_t* kRemovedVariablePrefixes[] = {
                L"QT_", L"QML", L"KSWORD", L"EXPLORER_SESSIONS_PROFILE",
                L"PYTHON", L"COR_", L"CORECLR_", L"COMPLUS_", L"DOTNET_",
                L"JAVA_", L"_JAVA_", L"JDK_JAVA_OPTIONS", L"CLASSPATH",
                L"NODE_", L"PERL", L"RUBY", L"PSMODULEPATH"
            };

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
            // 代价是计划任务、自启条目和注册助手启动的进程里，机器 PATH 中第三方工具按裸名找不到。
            inline std::wstring SystemOnlyPath(const std::wstring& windowsDirectory)
            {
                const std::wstring systemDirectory = windowsDirectory + L"\\System32";
                return systemDirectory + L";"
                    + windowsDirectory + L";"
                    + systemDirectory + L"\\Wbem;"
                    + systemDirectory + L"\\WindowsPowerShell\\v1.0;"
                    + systemDirectory + L"\\OpenSSH";
            }
        }

        // SanitizeEnvironmentForAutostartTask：命令行带计划任务标记、自启条目标记或注册助手参数时清理本进程环境；否则什么都不做。
        // 调用方式：放在 main 的第一行，早于 QApplication 和任何读取 Qt 环境变量的代码。
        inline void SanitizeEnvironmentForAutostartTask()
        {
            if (!LaunchedByAutostartTask())
            {
                return;
            }

            // 1) 删除名字以 kRemovedVariablePrefixes 任一前缀开头的变量：它们能指定插件、库、解释器或
            //    要执行的程序的位置，留着就能让普通权限写入的内容在管理员进程或其子进程里运行。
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
                    const std::wstring upperName = detail::UpperText(name);
                    for (const wchar_t* prefix : detail::kRemovedVariablePrefixes)
                    {
                        const std::size_t prefixLength = std::wcslen(prefix);
                        if (upperName.compare(0, prefixLength, prefix) == 0)
                        {
                            namesToRemove.push_back(name);
                            break;
                        }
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
            detail::UpdateEnvironmentVariable(L"SystemRoot", &windowsDirectory);
            detail::UpdateEnvironmentVariable(L"windir", &windowsDirectory);
            const std::wstring commandInterpreter = windowsDirectory + L"\\System32\\cmd.exe";
            detail::UpdateEnvironmentVariable(L"ComSpec", &commandInterpreter);

            // 3) PATH 换成只含 Windows 自带目录的固定值，用户 PATH 与机器 PATH 里可能可写的目录都不再参与查找。
            const std::wstring systemOnlyPath = detail::SystemOnlyPath(windowsDirectory);
            detail::UpdateEnvironmentVariable(L"PATH", &systemOnlyPath);

            // 4) DLL 搜索顺序中去掉当前工作目录。
            ::SetDllDirectoryW(L"");
        }
    }
}
