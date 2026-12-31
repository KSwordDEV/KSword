#pragma once
#include <Windows.h>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include <iterator>
#include <utility>
#include <algorithm>
#include <limits>
#include <map>
#include <stdexcept>
#include <system_error>

namespace ks::winapi_monitor
{
    // 输入配置键名，返回是否属于本次可变长Raw观察配置；其它身份/业务字段沿原边界处理。
    inline bool isRawObservationOption(std::wstring_view key)
    {
        return key == L"enable_raw_fallback" || key == L"raw_use_default_denylist" ||
            key == L"raw_modules" || key == L"raw_denylist";
    }

    // 输入明确INI路径，仅返回首个[monitor]分组的四项Raw键；缺键不入表，显式空值保留。
    // CLI可显式多读既有capture_call_stack布尔键；原调用者仍只取得四Raw键，不扩身份或行为配置。
    // 直接读取原文件，避开Profile API内部16位值长回绕；不导入身份、控制或其它业务键。
    inline std::map<std::wstring, std::wstring> readRawObservationIniOptions(const std::wstring& path,
        bool includeCallStack = false)
    {
        struct IniFile // 同次读取保留原句柄；不允许写入/替换，所选键来自同一文件版本。
        {
            HANDLE value; // 当前读取句柄，异常退出时也必须释放。
            ~IniFile()
            {
                if (value != INVALID_HANDLE_VALUE) ::CloseHandle(value);
            }
        } file{::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
        const auto fail = [](const char* operation, DWORD code) { // 平台失败保留实际错误，不用缺键默认掩盖。
            throw std::system_error(static_cast<int>(code ? code : ERROR_GEN_FAILURE), std::system_category(), operation);
        };
        if (file.value == INVALID_HANDLE_VALUE) fail("open Raw INI", ::GetLastError());
        LARGE_INTEGER size{}; // 先核真实文件长度；资源容量只由当前容器和平台字段决定。
        if (!::GetFileSizeEx(file.value, &size)) fail("size Raw INI", ::GetLastError());
        std::vector<BYTE> bytes; // 文件完整原字节，所选键都从这份冻结输入解析。
        if (size.QuadPart < 0 || static_cast<ULONGLONG>(size.QuadPart) > bytes.max_size())
        {
            throw std::length_error("Raw INI exceeds container capacity");
        }
        bytes.resize(static_cast<std::size_t>(size.QuadPart));
        std::size_t offset = 0; // 文件总长不收窄，每次ReadFile才使用DWORD长度。
        while (offset < bytes.size())
        {
            const auto count = static_cast<DWORD>((std::min)(bytes.size() - offset,
                static_cast<std::size_t>((std::numeric_limits<DWORD>::max)())));
            DWORD read = 0; // 此次实际读入量，短读继续、零进度失败。
            if (!::ReadFile(file.value, bytes.data() + offset, count, &read, nullptr))
                fail("read Raw INI", ::GetLastError());
            if (!read || read > count) fail("short read Raw INI", ERROR_READ_FAULT);
            offset += read;
        }
        if (!::CloseHandle(file.value)) fail("close Raw INI", ::GetLastError());
        file.value = INVALID_HANDLE_VALUE; // 原字节已冻结，解码/分词不再占用发布器的文件替换窗口。
        std::wstring text; // 原会话发布格式为带BOM的UTF16LE；未带BOM沿原Profile的系统ANSI语义。
        if ((bytes.size() >= 2 && bytes[0] == 0xfe && bytes[1] == 0xff) ||
            (bytes.size() >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf))
            fail("unsupported Raw INI encoding; use UTF16LE or system ANSI", ERROR_NO_UNICODE_TRANSLATION);
        if (bytes.size() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe)
        {
            if (bytes.size() % 2) fail("odd UTF16 Raw INI", ERROR_NO_UNICODE_TRANSLATION);
            text.resize(bytes.size() / 2 - 1);
            for (std::size_t i = 0; i < text.size(); ++i)
                text[i] = static_cast<wchar_t>(bytes[2 + i * 2] | (static_cast<unsigned>(bytes[3 + i * 2]) << 8));
        }
        else
        {
            CPINFO encoding{}; // 分块转换避免MultiByteToWideChar的int总长限制，并保留跨块多字节字符。
            if (!::GetCPInfo(CP_ACP, &encoding)) fail("Raw INI code page", ::GetLastError());
            offset = 0;
            while (offset < bytes.size())
            {
                const auto count = (std::min)(bytes.size() - offset, std::size_t{65536}); // 转换块大小，不是文件或值长上限。
                auto length = static_cast<int>(count); // 可回退尾部的本块字节数，不切断多字节字符。
                int converted = 0; // 本块所需UTF16单元数，0只表示转换失败。
                DWORD error = ERROR_SUCCESS; // 保存失败码，容量和编码失败不改成空值。
                for (UINT tail = 0; tail < encoding.MaxCharSize && length > 0; ++tail, --length)
                {
                    converted = ::MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS,
                        reinterpret_cast<const char*>(bytes.data() + offset), length, nullptr, 0);
                    if (converted) break;
                    error = ::GetLastError();
                    if (error != ERROR_NO_UNICODE_TRANSLATION || offset + count == bytes.size()) break;
                }
                if (!converted) fail("decode Raw INI", error);
                if (static_cast<std::size_t>(converted) > text.max_size() - text.size())
                    throw std::length_error("Raw INI text exceeds container capacity");
                const auto start = text.size(); // 此块追加位置，先扩容再让Win32写入。
                text.resize(start + static_cast<std::size_t>(converted));
                if (::MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS,
                    reinterpret_cast<const char*>(bytes.data() + offset), length, text.data() + start, converted) != converted)
                    fail("convert Raw INI", ::GetLastError());
                offset += static_cast<std::size_t>(length);
            }
        }
        if (text.find(L'\0') != std::wstring::npos) fail("NUL in Raw INI", ERROR_INVALID_DATA);
        const auto trim = [](std::wstring_view value) { // 与原INI一致：去值外空白，成对引号内空白保留。
            const auto first = value.find_first_not_of(L" \t\v\f");
            if (first == std::wstring_view::npos) return std::wstring_view{};
            return value.substr(first, value.find_last_not_of(L" \t\v\f") - first + 1);
        };
        const auto equal = [](std::wstring_view left, std::wstring_view right) { // 本模块键名均为固定ASCII，不收窄长用户值。
            if (left.size() != right.size()) return false;
            return ::CompareStringOrdinal(left.data(), static_cast<int>(left.size()),
                right.data(), static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
        };
        std::map<std::wstring, std::wstring> options; // 仅保存所选白名单的规范键名，不返回其它INI配置。
        bool monitor = false; // 当前是否处于首个monitor分组，进入下一分组即结束。
        std::size_t begin = 0; // 下一行起点，完整扫描不设行数或行长门槛。
        while (begin < text.size())
        {
            const auto end = text.find_first_of(L"\r\n", begin); // CR、LF和CRLF均作为原INI行边界。
            auto line = trim(std::wstring_view(text).substr(begin,
                end == std::wstring::npos ? text.size() - begin : end - begin));
            begin = end == std::wstring::npos ? text.size() : end + 1;
            if (line.empty() || line.front() == L';') continue;
            if (line.front() == L'[')
            {
                if (monitor) break; // 首个同名分组为准，不从后续重复分组补缺键。
                const auto close = line.find(L']');
                monitor = equal(trim(line.substr(1, close == std::wstring_view::npos ? line.size() - 1 : close - 1)), L"monitor");
                continue;
            }
            if (!monitor) continue;
            const auto separator = line.find(L'='); // 只在首个等号切分，用户值中的等号原样保留。
            if (separator == std::wstring_view::npos) continue;
            const auto key = trim(line.substr(0, separator)); // 原键名只读视图，用固定ASCII名忽略大小写匹配。
            for (const auto* rawKey : {L"enable_raw_fallback", L"raw_use_default_denylist", L"raw_modules", L"raw_denylist", L"capture_call_stack"})
            {
                if (!includeCallStack && std::wstring_view(rawKey) == L"capture_call_stack") continue;
                if (!equal(key, rawKey)) continue;
                auto value = trim(line.substr(separator + 1));
                if (value.size() >= 2 && (value.front() == L'\'' || value.front() == L'"') && value.front() == value.back())
                    value = value.substr(1, value.size() - 2);
                if (value.find_first_of(L"\r\n\0", 0, 3) != std::wstring_view::npos)
                    fail("invalid Raw INI value", ERROR_INVALID_DATA);
                options.try_emplace(rawKey, value); // 首个同名键为准；空串是值，不是缺键哨兵。
                break;
            }
        }
        return options;
    }

    inline USHORT currentMachine()
    {
#ifdef _WIN64
        return IMAGE_FILE_MACHINE_AMD64;
#else
        return IMAGE_FILE_MACHINE_I386;
#endif
    }
    inline bool platformFailure(std::wstring* error, const wchar_t* operation, DWORD code)
    {
        if (error) *error = std::wstring(operation) + L"; error=" + std::to_wstring(code);
        ::SetLastError(code); return false;
    }
    inline bool queryProcessMachine(HANDLE process, USHORT* machine, std::wstring* error)
    {
        if (!process || !machine) return platformFailure(error, L"invalid process architecture query", ERROR_INVALID_PARAMETER);
        using Query = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);
        const auto query = reinterpret_cast<Query>(::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2"));
        if (query) {
            USHORT processMachine = 0, nativeMachine = 0;
            if (!query(process, &processMachine, &nativeMachine)) return platformFailure(error, L"IsWow64Process2", ::GetLastError());
            *machine = processMachine == IMAGE_FILE_MACHINE_UNKNOWN ? nativeMachine : processMachine;
        } else {
            BOOL wow64 = FALSE;
            if (!::IsWow64Process(process, &wow64)) return platformFailure(error, L"IsWow64Process", ::GetLastError());
            SYSTEM_INFO native{}; ::GetNativeSystemInfo(&native);
            *machine = wow64 || native.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL ? IMAGE_FILE_MACHINE_I386
                : native.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_UNKNOWN;
        }
        if (*machine != IMAGE_FILE_MACHINE_I386 && *machine != IMAGE_FILE_MACHINE_AMD64)
            return platformFailure(error, L"unsupported target architecture", ERROR_NOT_SUPPORTED);
        return true;
    }
    inline bool queryProcessMachine(DWORD pid, USHORT* machine, std::wstring* error)
    {
        HANDLE process = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!process) return platformFailure(error, L"OpenProcess architecture query", ::GetLastError());
        const bool result = queryProcessMachine(process, machine, error);
        const DWORD saved = ::GetLastError(); ::CloseHandle(process); ::SetLastError(saved); return result;
    }
    inline bool queryImageMachine(const std::wstring& path, USHORT* machine, std::wstring* error, bool requireDll = true)
    {
        HANDLE file = ::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (file == INVALID_HANDLE_VALUE) return platformFailure(error, L"open Agent image", ::GetLastError());
        LARGE_INTEGER size{}; IMAGE_DOS_HEADER dos{}; DWORD read = 0;
        bool valid = ::GetFileSizeEx(file, &size) && ::ReadFile(file, &dos, sizeof(dos), &read, nullptr)
            && read == sizeof(dos) && dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew >= sizeof(dos)
            && static_cast<std::uint64_t>(dos.e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + sizeof(WORD)
                <= static_cast<std::uint64_t>(size.QuadPart);
        DWORD signature = 0; IMAGE_FILE_HEADER header{}; WORD magic = 0;
        if (valid) {
            LARGE_INTEGER offset{}; offset.QuadPart = dos.e_lfanew;
            valid = ::SetFilePointerEx(file, offset, nullptr, FILE_BEGIN)
                && ::ReadFile(file, &signature, sizeof(signature), &read, nullptr) && read == sizeof(signature)
                && signature == IMAGE_NT_SIGNATURE
                && ::ReadFile(file, &header, sizeof(header), &read, nullptr) && read == sizeof(header)
                && ::ReadFile(file, &magic, sizeof(magic), &read, nullptr) && read == sizeof(magic)
                && header.SizeOfOptionalHeader >= sizeof(WORD)
                && (!requireDll || (header.Characteristics & IMAGE_FILE_DLL))
                && ((header.Machine == IMAGE_FILE_MACHINE_I386 && magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
                    || (header.Machine == IMAGE_FILE_MACHINE_AMD64 && magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC));
        }
        ::CloseHandle(file);
        if (!valid) return platformFailure(error, L"invalid or unsupported Agent PE", ERROR_BAD_EXE_FORMAT);
        if (machine) *machine = header.Machine; return true;
    }
    inline std::wstring platformDirectory(const std::wstring& path)
    {
        const auto separator = path.find_last_of(L"\\/");
        return separator == std::wstring::npos ? L"." : path.substr(0, separator);
    }
    inline const wchar_t* agentFileName(USHORT machine)
    { return machine == IMAGE_FILE_MACHINE_I386 ? L"APIMonitor_x86.dll" : L"APIMonitor_x64.dll"; }
    inline bool resolveAgentPath(DWORD pid, const std::wstring& requested, std::wstring* resolved, std::wstring* error)
    {
        if (!resolved || requested.empty()) return platformFailure(error, L"empty Agent path", ERROR_INVALID_PARAMETER);
        USHORT target = 0;
        if (!queryProcessMachine(pid, &target, error)) return false;
        std::vector<wchar_t> absolute(32768);
        const DWORD count = ::GetFullPathNameW(requested.c_str(), static_cast<DWORD>(absolute.size()), absolute.data(), nullptr);
        if (!count || count >= absolute.size()) return platformFailure(error, L"invalid Agent path", ERROR_BAD_PATHNAME);
        std::wstring selected(absolute.data());
        const auto name = selected.substr(selected.find_last_of(L"\\/") + 1);
        if (_wcsicmp(name.c_str(), L"APIMonitor_x64.dll") == 0 || _wcsicmp(name.c_str(), L"APIMonitor_x86.dll") == 0)
            selected = platformDirectory(selected) + L"\\" + agentFileName(target);
        USHORT image = 0;
        if (!queryImageMachine(selected, &image, error)) return false;
        if (image != target) return platformFailure(error, L"Agent DLL architecture does not match target process", ERROR_BAD_EXE_FORMAT);
        *resolved = std::move(selected); return true;
    }
}
