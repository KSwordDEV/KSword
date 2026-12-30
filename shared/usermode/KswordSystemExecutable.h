#pragma once

// KswordSystemExecutable.h
// 作用：给出 Windows 自带程序的绝对路径，供 KSword 及其配套程序启动它们。
// KSword 通常以管理员运行。按裸名启动（例如 "powershell.exe"）会按 PATH 查找，
// PATH 里只要有一个普通用户可写的目录，放进去的同名程序就会以调用方的管理员权限运行。
// System32 目录由系统接口取得，不读取可被用户改写的 SystemRoot、windir 等环境变量。
// 本头文件只依赖 Win32 与标准库，按 C++14 也能编译，主程序与 HUD 共用。

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <string>

namespace ks
{
    namespace system_executable
    {
        // SystemDirectory：返回 System32 目录的完整路径（不带结尾反斜杠）。
        // 调用方式：无参数。GetSystemDirectoryW 失败时退回 Windows 目录下的 System32，两者都失败时返回 C:\Windows\System32。
        inline std::wstring SystemDirectory()
        {
            // buffer：接收系统接口返回的目录；length：写入的字符数，0 或不小于缓冲区长度表示失败。
            wchar_t buffer[MAX_PATH] = {};
            const UINT length = ::GetSystemDirectoryW(buffer, MAX_PATH);
            if (length > 0 && length < MAX_PATH)
            {
                return std::wstring(buffer, length);
            }

            // windowsLength：Windows 目录的字符数，同样按 0 或超长判定失败。
            const UINT windowsLength = ::GetSystemWindowsDirectoryW(buffer, MAX_PATH);
            if (windowsLength > 0 && windowsLength < MAX_PATH)
            {
                return std::wstring(buffer, windowsLength) + L"\\System32";
            }
            return std::wstring(L"C:\\Windows\\System32");
        }

        // kPowerShellTrustedModulePathStatement：放在每段交给 PowerShell 的脚本最前面的语句。
        // 作用：把本会话的模块搜索路径限定为 PowerShell 自身目录下的 Modules（Windows PowerShell 在 System32 下，
        // PowerShell 7 在 Program Files 下，都只有管理员能写）。
        // 原因：脚本里用到 Get-CimInstance 等命令时会自动加载模块，而默认模块路径的第一项是用户“文档”目录，
        // 普通权限进程放进去的同名模块会以管理员权限运行；只清理 PSModulePath 环境变量不够，PowerShell 启动时会把它加回去。
        // 这句只用语言本身（变量与字符串拼接），不调用 Join-Path 等命令，避免在路径限定前就触发一次模块加载。
        // 不能用于以 param(...) 或 using 开头的脚本；以 -File 运行的脚本应在自身 param 块之后写同样的语句。
        constexpr wchar_t kPowerShellTrustedModulePathStatement[] = L"$env:PSModulePath = $PSHOME + '\\Modules'; ";

        // WindowsPowerShellPath：返回 Windows 自带 PowerShell 5.1 的绝对路径。
        // 调用方式：无参数；返回值可直接交给 QProcess::setProgram 或 CreateProcessW 的应用程序名。
        inline std::wstring WindowsPowerShellPath()
        {
            return SystemDirectory() + L"\\WindowsPowerShell\\v1.0\\powershell.exe";
        }
    }
}
