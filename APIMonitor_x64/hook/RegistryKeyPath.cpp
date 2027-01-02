#include "pch.h"
#include "RegistryKeyPath.h"

#include <cwchar>

// ============================================================
// RegistryKeyPath.cpp
// 作用：用 NtQueryKey(KeyNameInformation) 取内核键名，再换成 HKLM / HKCU / HKU 写法。
// ============================================================

namespace apimon
{
    namespace
    {
        // QueryKey：ntdll 的 NtQueryKey。
        using QueryKey = LONG(NTAPI*)(HANDLE, int, PVOID, ULONG, PULONG);

        // KeyName：KeyNameInformation 的返回布局；name 不以 NUL 结尾，长度按字节计。
        struct KeyName
        {
            ULONG bytes;       // 名称字节数。
            wchar_t name[512]; // 名称内容；更长的键名查询会失败。
        };

        // kKeyNameInformation：NtQueryKey 的信息类编号。
        constexpr int kKeyNameInformation = 3;

        // KernelName：读取内核键名，返回字符数；失败返回 0。
        std::size_t KernelName(const HKEY key, KeyName& result) noexcept
        {
            static const auto query = reinterpret_cast<QueryKey>(
                reinterpret_cast<void*>(::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtQueryKey"))); // 只解析一次。
            ULONG needed = 0; // 实际所需字节数，不使用。
            if (!query || query(key, kKeyNameInformation, &result, sizeof(result), &needed) < 0)
            {
                return 0;
            }
            return result.bytes / sizeof(wchar_t);
        }

        // UserRoot：当前用户根键的内核名称，例如 \REGISTRY\USER\S-1-5-21-…；只查询一次。
        struct UserRoot
        {
            wchar_t name[160] = {}; // 名称，查询失败时为空串。
            std::size_t length = 0; // 字符数。

            UserRoot() noexcept
            {
                HKEY key = nullptr; // 当前用户根键的真实句柄（HKEY_CURRENT_USER 是伪句柄，不能直接查询）。
                if (::RegOpenCurrentUser(KEY_QUERY_VALUE, &key) != ERROR_SUCCESS)
                {
                    return;
                }
                KeyName kernel{}; // 内核键名。
                const auto count = KernelName(key, kernel);
                if (count != 0 && count < 160)
                {
                    ::wmemcpy(name, kernel.name, count);
                    length = count;
                }
                ::RegCloseKey(key);
            }
        };

        // StartsWith：text 是否以 prefix 开头（大小写无关，按键名的比较规则）。
        bool StartsWith(const wchar_t* const text, const std::size_t length, const wchar_t* const prefix, const std::size_t prefixLength) noexcept
        {
            return prefixLength != 0 && length >= prefixLength && ::_wcsnicmp(text, prefix, prefixLength) == 0;
        }

        // Join：root 与剩余路径拼成结果；放不下时返回 0。
        std::size_t Join(wchar_t (&buffer)[kRegistryKeyPathChars], const wchar_t* const root, const wchar_t* const rest, const std::size_t restLength) noexcept
        {
            const auto rootLength = ::wcslen(root); // 根键文字长度。
            if (rootLength + restLength >= kRegistryKeyPathChars)
            {
                return 0;
            }
            ::wmemcpy(buffer, root, rootLength);
            ::wmemcpy(buffer + rootLength, rest, restLength);
            buffer[rootLength + restLength] = L'\0';
            return rootLength + restLength;
        }
    }

    std::size_t QueryRegistryKeyPath(const HKEY key, wchar_t (&buffer)[kRegistryKeyPathChars]) noexcept
    {
        buffer[0] = L'\0';
        // 1) 预定义根键是伪句柄，直接给出名称。
        const struct { HKEY key; const wchar_t* name; } roots[] = {{HKEY_CLASSES_ROOT, L"HKCR"}, {HKEY_CURRENT_USER, L"HKCU"},
            {HKEY_LOCAL_MACHINE, L"HKLM"}, {HKEY_USERS, L"HKU"}, {HKEY_CURRENT_CONFIG, L"HKCC"}}; // 预定义根键表。
        for (const auto& root : roots)
        {
            if (key == root.key)
            {
                return Join(buffer, root.name, L"", 0);
            }
        }
        // 2) 普通句柄：内核键名换成常用写法；性能数据等其它伪句柄查询会失败。
        KeyName kernel{}; // 内核键名。
        const auto length = KernelName(key, kernel);
        static const UserRoot user; // 当前用户根键名称。
        constexpr wchar_t machine[] = L"\\REGISTRY\\MACHINE"; // 本机根键。
        constexpr wchar_t users[] = L"\\REGISTRY\\USER"; // 用户根键。
        constexpr wchar_t classes[] = L"_Classes"; // 用户类注册键的后缀。
        constexpr std::size_t machineLength = std::size(machine) - 1, usersLength = std::size(users) - 1, classesLength = std::size(classes) - 1;
        if (StartsWith(kernel.name, length, machine, machineLength))
        {
            return Join(buffer, L"HKLM", kernel.name + machineLength, length - machineLength);
        }
        if (StartsWith(kernel.name, length, user.name, user.length))
        {
            const auto* rest = kernel.name + user.length; // 用户根键之后的部分。
            const auto restLength = length - user.length; // 剩余长度。
            if (restLength == 0 || *rest == L'\\')
            {
                return Join(buffer, L"HKCU", rest, restLength);
            }
            if (StartsWith(rest, restLength, classes, classesLength))
            {
                return Join(buffer, L"HKCU\\Software\\Classes", rest + classesLength, restLength - classesLength);
            }
        }
        if (StartsWith(kernel.name, length, users, usersLength))
        {
            return Join(buffer, L"HKU", kernel.name + usersLength, length - usersLength);
        }
        return 0;
    }
}
