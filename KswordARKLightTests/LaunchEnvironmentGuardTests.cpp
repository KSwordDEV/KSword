// shared/usermode/KswordAutostartLaunchGuard.h 的离线测试。
//
// 做法：在本测试进程里写入“HKCU\Environment 被普通权限进程篡改后”管理员实例会看到的变量，
// 调用生产实现清理，再分别从 Win32 环境块、CRT 宽字符副本、CRT 窄字符副本读回。
// Qt 的 qEnvironmentVariable 读 CRT 宽字符副本、qgetenv 读窄字符副本，只查 Win32 环境块
// 证明不了 Qt 读不到，所以三份都要查。
// 期望值不调用被测代码计算：Windows 目录、Program Files 位置、提权状态都由本文件独立读取。
// 结束时把本进程环境恢复成测试前的样子，不影响之后的套件。

#include "TestSupport.h"

#include "../shared/usermode/KswordAutostartLaunchGuard.h"

#include <cstdlib>
#include <string>
#include <utility>
#include <vector>

namespace {

// EnvironmentSnapshot：测试前的全部环境变量（名字、值），用于结束时恢复。
using EnvironmentSnapshot = std::vector<std::pair<std::wstring, std::wstring>>;

// SnapshotEnvironment：读取当前 Win32 环境块，跳过 "=C:" 这类驱动器当前目录记录。
EnvironmentSnapshot SnapshotEnvironment() {
    EnvironmentSnapshot snapshot;
    wchar_t* block = ::GetEnvironmentStringsW();
    if (block == nullptr) {
        return snapshot;
    }
    for (const wchar_t* entry = block; *entry != L'\0'; entry += std::wcslen(entry) + 1) {
        const std::wstring text(entry);
        const std::size_t separator = text.find(L'=', 1);
        if (text.empty() || text[0] == L'=' || separator == std::wstring::npos) {
            continue;
        }
        snapshot.emplace_back(text.substr(0, separator), text.substr(separator + 1));
    }
    ::FreeEnvironmentStringsW(block);
    return snapshot;
}

// AsciiName：把只含 ASCII 的变量名转成窄字符串，供 CRT 窄字符接口查询。
std::string AsciiName(const wchar_t* name) {
    std::string narrow;
    for (const wchar_t* cursor = name; *cursor != L'\0'; ++cursor) {
        narrow.push_back(static_cast<char>(*cursor));
    }
    return narrow;
}

// Win32Value：输入变量名，返回 Win32 环境块里是否有它；有则把值写到 valueOut。
bool Win32Value(const wchar_t* name, std::wstring* valueOut) {
    const DWORD needed = ::GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0) {
        return false;
    }
    std::wstring value(static_cast<std::size_t>(needed), L'\0');
    const DWORD copied = ::GetEnvironmentVariableW(name, &value[0], needed);
    value.resize(static_cast<std::size_t>(copied));
    if (valueOut != nullptr) {
        *valueOut = value;
    }
    return true;
}

// CrtWideValue：输入变量名，返回 CRT 宽字符副本里是否有它（qEnvironmentVariable 读这一份）。
bool CrtWideValue(const wchar_t* name, std::wstring* valueOut) {
    wchar_t* buffer = nullptr;   // buffer：_wdupenv_s 分配的值副本，用 free 释放。
    std::size_t length = 0;      // length：含结尾零的字符数。
    if (::_wdupenv_s(&buffer, &length, name) != 0 || buffer == nullptr) {
        return false;
    }
    if (valueOut != nullptr) {
        *valueOut = buffer;
    }
    std::free(buffer);
    return true;
}

// CrtNarrowPresent：输入变量名，返回 CRT 窄字符副本里是否有它（qgetenv 读这一份）。
bool CrtNarrowPresent(const wchar_t* name) {
    char* buffer = nullptr;      // buffer：_dupenv_s 分配的值副本，用 free 释放。
    std::size_t length = 0;      // length：含结尾零的字节数。
    const std::string narrowName = AsciiName(name);
    if (::_dupenv_s(&buffer, &length, narrowName.c_str()) != 0 || buffer == nullptr) {
        return false;
    }
    std::free(buffer);
    return true;
}

// PresentAnywhere：三份环境里任一份还有这个变量就返回 true。
bool PresentAnywhere(const wchar_t* name) {
    return Win32Value(name, nullptr) || CrtWideValue(name, nullptr) || CrtNarrowPresent(name);
}

// PresentEverywhere：三份环境里都有这个变量才返回 true。
bool PresentEverywhere(const wchar_t* name) {
    return Win32Value(name, nullptr) && CrtWideValue(name, nullptr) && CrtNarrowPresent(name);
}

// Poison：模拟进程启动时就带着的变量，三份环境都写入（与被测代码的写法相互独立）。
void Poison(const wchar_t* name, const wchar_t* value) {
    const std::string narrowName = AsciiName(name);
    const std::string narrowValue = AsciiName(value);
    ::_putenv_s(narrowName.c_str(), narrowValue.c_str());
    ::_wputenv_s(name, value);
    ::SetEnvironmentVariableW(name, value);
}

// RestoreEnvironment：删除测试前没有的变量，再把测试前的变量逐个写回三份环境，并恢复默认 DLL 搜索顺序。
void RestoreEnvironment(const EnvironmentSnapshot& original) {
    const EnvironmentSnapshot current = SnapshotEnvironment();
    for (const auto& entry : current) {
        bool existedBefore = false;
        for (const auto& before : original) {
            if (::_wcsicmp(before.first.c_str(), entry.first.c_str()) == 0) {
                existedBefore = true;
                break;
            }
        }
        if (!existedBefore) {
            ks::autostart_launch::detail::UpdateEnvironmentVariable(entry.first, nullptr);
        }
    }
    for (const auto& before : original) {
        ks::autostart_launch::detail::UpdateEnvironmentVariable(before.first, &before.second);
    }
    ::SetDllDirectoryW(nullptr);
}

// RegistryString：独立读取 HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion 下的 REG_SZ 值，读不到返回空串。
std::wstring RegistryString(const wchar_t* valueName) {
    wchar_t buffer[MAX_PATH] = {};
    DWORD bytes = static_cast<DWORD>(sizeof(buffer));
    if (::RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion", valueName,
            RRF_RT_REG_SZ | RRF_NOEXPAND, nullptr, buffer, &bytes) != ERROR_SUCCESS) {
        return std::wstring();
    }
    return std::wstring(buffer);
}

// WindowsDirectory：独立读取真实 Windows 目录。
std::wstring WindowsDirectory() {
    wchar_t buffer[MAX_PATH] = {};
    const UINT length = ::GetSystemWindowsDirectoryW(buffer, MAX_PATH);
    return std::wstring(buffer, length < MAX_PATH ? length : 0U);
}

// TokenElevated：独立查询本进程令牌是否已提升，用来推算主程序入口应不应该清理。
bool TokenElevated() {
    HANDLE token = nullptr;
    if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE) {
        return true;
    }
    TOKEN_ELEVATION elevation = {};
    DWORD returned = 0;
    const BOOL ok = ::GetTokenInformation(token, TokenElevation, &elevation,
        static_cast<DWORD>(sizeof(elevation)), &returned);
    ::CloseHandle(token);
    return ok == FALSE || elevation.TokenIsElevated != 0;
}

// kRemovedNames：清理后三份环境里都必须消失的变量（含小写写法，验证不区分大小写）。
constexpr const wchar_t* kRemovedNames[] = {
    L"QT_PLUGIN_PATH", L"QT_QPA_PLATFORM_PLUGIN_PATH", L"QML2_IMPORT_PATH",
    L"KSWORD_PLUGIN_ROOT", L"KSWORD_PLUGIN_PYTHON", L"KSWORD_PERF_TRACE",
    L"KSWORD_ARK_PROFILE_PACK", L"KSWORD_GHIDRA_JAVA", L"ksword_symbol_path",
    L"JDK_HOME", L"COR_ENABLE_PROFILING", L"COR_PROFILER_PATH",
    L"PYTHONPATH", L"JAVA_TOOL_OPTIONS", L"EXPLORER_SESSIONS_PROFILE",
    L"PSModulePath", L"__COMPAT_LAYER", L"GUARD_TEST_UNLISTED", L"QTX_GUARD_TEST"
};

// kKeptNames：清理后必须原样保留的变量：三个 "1" 型诊断开关（含小写写法）与 Qt 缩放系数。
constexpr const wchar_t* kKeptNames[] = {
    L"KSWORD_PROCESS_LIST_GPU", L"ksword_process_list_profile", L"KSWORDHUD_DEBUG",
    L"QT_SCALE_FACTOR"
};

// kRelocatedNames：清理后必须改成系统记录的位置、不再是写入值的变量（期望值依赖已知文件夹，只核对“已改写”）。
constexpr const wchar_t* kRelocatedNames[] = {
    L"ProgramData", L"ALLUSERSPROFILE", L"PUBLIC", L"CommonProgramFiles"
};

// kPlanted：模拟普通权限进程写入 HKCU\Environment 的可写位置。
constexpr wchar_t kPlanted[] = L"C:\\Users\\Public\\planted";

} // namespace

int RunLaunchEnvironmentGuardTests() {
    KswordTests::Suite suite(L"ENV launch guard");
    const EnvironmentSnapshot original = SnapshotEnvironment();
    namespace guard = ks::autostart_launch;

    // 1) 写入篡改后的环境：插件/解释器/分析器位置、系统目录、Program Files 与 PATH 全部指向可写目录。
    for (const wchar_t* name : kRemovedNames) {
        Poison(name, kPlanted);
    }
    for (const wchar_t* name : kKeptNames) {
        Poison(name, L"1");
    }
    for (const wchar_t* name : kRelocatedNames) {
        Poison(name, kPlanted);
    }
    Poison(L"SystemRoot", kPlanted);
    Poison(L"windir", kPlanted);
    Poison(L"SystemDrive", L"Z:");
    Poison(L"ComSpec", L"C:\\Users\\Public\\planted\\cmd.exe");
    Poison(L"ProgramFiles", kPlanted);
    Poison(L"ProgramFiles(x86)", kPlanted);
    Poison(L"PATH", L"C:\\Users\\Public\\planted;C:\\Windows\\System32");
    Poison(L"PATHEXT", L".EXE;.PLANTED");
    suite.expect(PresentEverywhere(L"QT_PLUGIN_PATH") && PresentEverywhere(L"KSWORD_PLUGIN_ROOT"),
        L"setup writes the planted variables into all three environment copies");

    // 2) 无条件清理。
    guard::SanitizeProcessEnvironment();

    // 3) 删除项：三份环境都读不到。
    for (const wchar_t* name : kRemovedNames) {
        suite.expect(!PresentAnywhere(name), name);
    }
    // 4) 保留项：三份环境都还在，值不变。
    for (const wchar_t* name : kKeptNames) {
        std::wstring value;
        suite.expect(PresentEverywhere(name) && Win32Value(name, &value) && value == L"1", name);
    }

    // 5) 系统目录类变量恢复为独立读取的真实值，Win32 与 CRT 宽字符副本一致。
    const std::wstring windows = WindowsDirectory();
    const std::wstring system32 = windows + L"\\System32";
    const std::wstring expectedPath = system32 + L";" + windows + L";" + system32 + L"\\Wbem;"
        + system32 + L"\\WindowsPowerShell\\v1.0;" + system32 + L"\\OpenSSH";
    const std::wstring expectedProgramFiles = RegistryString(L"ProgramFilesDir");
    const std::wstring expectedProgramFilesX86 = RegistryString(L"ProgramFilesDir (x86)");
    suite.expect(!windows.empty() && !expectedProgramFiles.empty() && !expectedProgramFilesX86.empty(),
        L"independent Windows and Program Files locations are readable");
    const std::pair<const wchar_t*, std::wstring> expectedValues[] = {
        { L"SystemRoot", windows },
        { L"windir", windows },
        { L"SystemDrive", windows.substr(0, 2) },
        { L"ComSpec", system32 + L"\\cmd.exe" },
        { L"ProgramFiles", expectedProgramFiles },
        { L"ProgramFiles(x86)", expectedProgramFilesX86 },
        { L"PATH", expectedPath },
        { L"PATHEXT", L".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC" }
    };
    for (const auto& expected : expectedValues) {
        std::wstring win32Value;
        std::wstring crtValue;
        suite.expect(Win32Value(expected.first, &win32Value) && _wcsicmp(win32Value.c_str(), expected.second.c_str()) == 0
                && CrtWideValue(expected.first, &crtValue) && _wcsicmp(crtValue.c_str(), expected.second.c_str()) == 0,
            expected.first);
    }
    // 6) 已知文件夹类变量：系统记录的位置不在 C:\Users\Public\planted，只核对已被改写、三份环境都在。
    for (const wchar_t* name : kRelocatedNames) {
        std::wstring value;
        suite.expect(PresentEverywhere(name) && Win32Value(name, &value) && _wcsicmp(value.c_str(), kPlanted) != 0, name);
    }

    // 7) 入口判定：本测试命令行不带任何标记，是否清理只取决于本进程是否已提升。
    suite.expect(!guard::LaunchedWithSanitizeMarker(), L"test command line carries no sanitize marker");
    const bool elevated = TokenElevated();
    // 打印本次覆盖的是哪条分支：普通权限机器验证“不清理”，已提升的 CI 机器验证“无标记也清理”。
    std::wcout << L"  [ENV launch guard] process elevated=" << (elevated ? 1 : 0) << L'\n';
    suite.expect(guard::CurrentProcessElevatedOrUnknown() == elevated, L"elevation query matches TokenElevation");
    suite.expect(guard::ShouldSanitizeLaunchEnvironment() == elevated, L"an unmarked process is cleaned exactly when elevated");
    Poison(L"QT_PLUGIN_PATH", kPlanted);
    guard::SanitizeLaunchEnvironment();
    suite.expect(PresentAnywhere(L"QT_PLUGIN_PATH") != elevated,
        elevated ? L"launch entry cleans an elevated process without markers"
                 : L"launch entry leaves an unmarked standard-user process unchanged");

    RestoreEnvironment(original);
    suite.report();
    return suite.failures();
}
