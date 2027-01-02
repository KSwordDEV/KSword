#include "CapturedProcessDetailsQuery.h"

#include <sddl.h>
#include <winternl.h>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <string>
#include <vector>

#pragma comment(lib, "Advapi32.lib")

// ============================================================
// CapturedProcessDetailsQuery.cpp
// 作用：实现 CapturedProcessDetailsQuery.h；每一项单独查询，失败只影响自己。
// ============================================================

namespace Ksword::BehaviorAnalysis
{
    namespace
    {
        // UniqueHandle：离开作用域时关闭的句柄。
        using UniqueHandle = std::unique_ptr<void, decltype(&::CloseHandle)>;
        // QueryInformation：ntdll 的 NtQueryInformationProcess。
        using QueryInformation = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

        // BasicInformation：ProcessBasicInformation 的返回布局；自行声明以免受不同 SDK 字段名影响。
        struct BasicInformation
        {
            NTSTATUS exitStatus;           // 退出码。
            void* peb;                     // PEB 地址。
            ULONG_PTR affinityMask;        // 处理器亲和性。
            LONG basePriority;             // 基本优先级。
            ULONG_PTR processId;           // 自身 PID。
            ULONG_PTR parentProcessId;     // 创建者 PID。
        };

        // kBasicInformation / kCommandLineInformation：NtQueryInformationProcess 的信息类编号。
        constexpr ULONG kBasicInformation = 0;
        constexpr ULONG kCommandLineInformation = 60;

        // Utf8：UTF-16 转 UTF-8；非法代理项替换为 U+FFFD，命令行里的坏字符不应让整条信息丢失。
        std::string Utf8(const std::wstring_view text)
        {
            if (text.empty())
            {
                return {};
            }
            const int count = static_cast<int>((std::min)(text.size(), std::size_t{65535})); // 转换的字符数。
            const int bytes = WideCharToMultiByte(CP_UTF8, 0, text.data(), count, nullptr, 0, nullptr, nullptr); // 目标字节数。
            std::string result(static_cast<std::size_t>((std::max)(bytes, 0)), '\0'); // UTF-8 结果。
            WideCharToMultiByte(CP_UTF8, 0, text.data(), count, result.data(), bytes, nullptr, nullptr);
            return result;
        }

        // CreationOf：进程创建时间，查询失败返回 0。
        std::uint64_t CreationOf(const HANDLE process)
        {
            FILETIME created{}, exited{}, kernel{}, user{}; // 接口要求的四个输出。
            return GetProcessTimes(process, &created, &exited, &kernel, &user)
                ? (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime : 0;
        }

        // ImageOf：进程映像路径，查询失败返回空串。
        std::string ImageOf(const HANDLE process)
        {
            std::wstring path(32768, L'\0'); // 路径缓冲。
            DWORD length = static_cast<DWORD>(path.size()); // 输入容量与实际长度。
            return QueryFullProcessImageNameW(process, 0, path.data(), &length) ? Utf8({path.data(), length}) : std::string();
        }

        // ReadCommandLine：读取完整命令行，超过上限时在字符边界截断。
        void ReadCommandLine(const HANDLE process, const QueryInformation query, Evidence::CapturedProcessDetails& details)
        {
            ULONG needed = 0; // 所需字节数。
            query(process, kCommandLineInformation, nullptr, 0, &needed);
            if (needed < sizeof(UNICODE_STRING) || needed > 256 * 1024)
            {
                return;
            }
            std::vector<std::byte> buffer(needed + sizeof(wchar_t)); // 结构与字符串放在同一块。
            if (query(process, kCommandLineInformation, buffer.data(), needed, &needed) < 0)
            {
                return;
            }
            const auto* text = reinterpret_cast<const UNICODE_STRING*>(buffer.data()); // 返回的字符串。
            auto value = text->Buffer ? Utf8({text->Buffer, text->Length / sizeof(wchar_t)}) : std::string(); // UTF-8 命令行。
            if (value.size() > Evidence::kCapturedCommandLineBytes)
            {
                std::size_t end = Evidence::kCapturedCommandLineBytes; // 截断位置，退到 UTF-8 首字节。
                while (end > 0 && (static_cast<unsigned char>(value[end]) & 0xC0u) == 0x80u)
                {
                    --end;
                }
                value.resize(end);
                details.commandLineTruncated = true;
            }
            details.commandLine = std::move(value);
        }

        // ReadParent：父进程 PID；父进程仍在且创建得更早时，再记下它的创建时间与映像。
        void ReadParent(const HANDLE process, const std::uint64_t creation, const QueryInformation query,
            Evidence::CapturedProcessDetails& details)
        {
            BasicInformation basic{}; // 基本信息。
            if (query(process, kBasicInformation, &basic, sizeof(basic), nullptr) < 0)
            {
                return;
            }
            details.parentPid = static_cast<std::uint32_t>(basic.parentProcessId);
            const UniqueHandle parent(details.parentPid != 0
                ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, details.parentPid) : nullptr, &::CloseHandle); // 当前占用该 PID 的进程。
            const auto parentCreation = parent ? CreationOf(parent.get()) : 0; // 它的创建时间。
            if (parentCreation != 0 && parentCreation <= creation)
            {
                details.parentCreation = parentCreation; // 比子进程晚创建的是复用 PID 的无关进程。
                details.parentImagePath = ImageOf(parent.get());
            }
        }

        // TokenData：读取一类令牌信息，失败返回空缓冲。
        std::vector<std::byte> TokenData(const HANDLE token, const TOKEN_INFORMATION_CLASS kind)
        {
            DWORD needed = 0; // 所需字节数。
            GetTokenInformation(token, kind, nullptr, 0, &needed);
            std::vector<std::byte> buffer(needed); // 信息缓冲。
            return needed != 0 && GetTokenInformation(token, kind, buffer.data(), needed, &needed) ? buffer : std::vector<std::byte>();
        }

        // ReadToken：账户、完整性级别与提权状态。
        void ReadToken(const HANDLE process, Evidence::CapturedProcessDetails& details)
        {
            HANDLE raw = nullptr; // 令牌句柄。
            if (!OpenProcessToken(process, TOKEN_QUERY, &raw))
            {
                return;
            }
            const UniqueHandle token(raw, &::CloseHandle);
            // 1) 账户 SID 与名称；域控制器不可达时名称查询会失败，仍保留 SID。
            if (const auto user = TokenData(token.get(), TokenUser); !user.empty())
            {
                const PSID sid = reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid; // 账户 SID。
                if (LPWSTR text = nullptr; ConvertSidToStringSidW(sid, &text))
                {
                    details.userSid = Utf8(text);
                    LocalFree(text);
                }
                wchar_t name[257] = {}, domain[257] = {}; // 账户名与域名。
                DWORD nameLength = static_cast<DWORD>(std::size(name)), domainLength = static_cast<DWORD>(std::size(domain)); // 缓冲长度。
                SID_NAME_USE use = SidTypeUnknown; // 账户类型，不使用。
                if (LookupAccountSidW(nullptr, sid, name, &nameLength, domain, &domainLength, &use))
                {
                    details.user = Utf8(std::wstring(domain) + L"\\" + name);
                }
            }
            // 2) 完整性级别：标签 SID 的最后一个子颁发机构。
            if (const auto label = TokenData(token.get(), TokenIntegrityLevel); !label.empty())
            {
                const PSID sid = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(label.data())->Label.Sid; // 完整性标签。
                const auto count = *GetSidSubAuthorityCount(sid); // 子颁发机构数量。
                if (count != 0)
                {
                    details.integrity = Evidence::IntegrityKey(*GetSidSubAuthority(sid, count - 1u));
                }
            }
            // 3) 是否提权。
            TOKEN_ELEVATION elevation{}; // 提权信息。
            DWORD size = sizeof(elevation); // 结构长度。
            if (GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof(elevation), &size))
            {
                details.elevated = elevation.TokenIsElevated != 0;
            }
        }

        // ArchitectureOf：进程位数键；接口不可用时返回空串。
        std::string ArchitectureOf(const HANDLE process)
        {
            USHORT machine = IMAGE_FILE_MACHINE_UNKNOWN, native = IMAGE_FILE_MACHINE_UNKNOWN; // 进程与系统的机器类型。
            if (!IsWow64Process2(process, &machine, &native))
            {
                return {};
            }
            switch (machine == IMAGE_FILE_MACHINE_UNKNOWN ? native : machine)
            {
            case IMAGE_FILE_MACHINE_I386: return "x86";
            case IMAGE_FILE_MACHINE_AMD64: return "x64";
            case IMAGE_FILE_MACHINE_ARM64: return "arm64";
            default: return {};
            }
        }
    }

    Evidence::CapturedProcessDetailsPtr QueryCapturedProcessDetails(const HANDLE process, const std::uint64_t creation)
    {
        if (!process || process == INVALID_HANDLE_VALUE)
        {
            return {};
        }
        auto details = std::make_shared<Evidence::CapturedProcessDetails>(); // 查询结果。
        const auto module = GetModuleHandleW(L"ntdll.dll"); // ntdll 始终已加载。
        const auto query = module ? reinterpret_cast<QueryInformation>(
            reinterpret_cast<void*>(GetProcAddress(module, "NtQueryInformationProcess"))) : nullptr; // 信息查询入口。
        if (query)
        {
            ReadCommandLine(process, query, *details);
            ReadParent(process, creation, query, *details);
        }
        ReadToken(process, *details);
        if (DWORD session = 0; ProcessIdToSessionId(GetProcessId(process), &session))
        {
            details->sessionId = session;
        }
        details->architecture = ArchitectureOf(process);
        return details;
    }
}
