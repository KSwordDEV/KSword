// ============================================================
// ksword/persist/persist_validators.cpp
// 命名空间：ks::persist
// 作用：
// - ApplyValidator：按 EntryDef::validator 对一行做附加判定，改写处理方式、原因、状态与子项；
// - 判定规则见 persist-interfaces.md 第 3 节（启动项备份 State、代理恢复 Pending、解锁器菜单与 IFEO 指向、
//   驱动服务状态、测试签名位、文件名或会话名里的 PID、dwm.exe 模块、Light 目录、空父级、空任务文件夹等）。
// 约束：
// - 全部只读：注册表只用 RegGetValueW / RegOpenKeyExW(KEY_QUERY_VALUE) / RegQueryInfoKeyW；
// - 技术名称（值名、会话名前缀）写进“相对子键;值名”或分号串，界面文字一律不在此产生。
// ============================================================

#include "persist_probe.h"

#include "../service/service.h"
#include "../../TaskbarCompanion/AutostartComSupport.h"
#include "../../../../shared/usermode/KswordArkServiceMode.h"

#include <wrl/client.h>

#include <cstddef>
#include <cstdint>
#include <cwctype>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// 链接库：注册表（Advapi32）、COM 与 BSTR（Ole32 / OleAut32）；taskschd.lib 由 AutostartComSupport.h 自带。
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Ole32.lib")
#pragma comment(lib, "OleAut32.lib")

namespace ks::persist
{
    namespace
    {
        using Microsoft::WRL::ComPtr;

        // kBackupStateRestored：启动项备份记录 State = 2 表示已恢复（可删除的孤儿记录）。
        constexpr DWORD kBackupStateRestored = 2;

        // kCodeIntegrityClass / kCodeIntegrityTestSign：NtQuerySystemInformation 代码完整性类号与测试签名位。
        constexpr ULONG kCodeIntegrityClass = 103UL;
        constexpr ULONG kCodeIntegrityTestSign = 0x00000002UL;

        // kProxyRecoveryKey：HTTPS 代理恢复记录键（Pending = 1 表示系统代理尚未还原）。
        constexpr wchar_t kProxyRecoveryKey[] = L"HKCU\\Software\\KSword\\NetworkDock\\HttpsProxyRecovery";

        // kFolderBackupRoot：启动文件夹备份记录的子键路径（不含根），停放目录名即备份 ID。
        constexpr wchar_t kFolderBackupRoot[] = L"Software\\KSword\\StartupManager\\StartupFolderBackups\\";

        // kListenerSessions：ETW 监听页的固定会话名（无 PID，本进程可能正在监听）。
        constexpr wchar_t kListenerSessions[] = L"KswordEtw;";

        // kLeadingPidPrefixes：会话名前缀之后紧跟 PID 的会话（模板没捕获 {PID} 时用于补取 PID）。
        constexpr wchar_t kLeadingPidPrefixes[] =
            L"KswordProcessTrace-;KswordDiskMonitorFileIo-;KswordDirectKernelCall-;Ksword.ProcessNet.;KSword.ProcessCpuCore.";

        // kTrailingPidPrefixes：PID 在名称最后一段的会话（安全桌面助手：前缀.组件.时间.PID）。
        constexpr wchar_t kTrailingPidPrefixes[] = L"KSwordSecureDesk.;";

        // kPluginTransientPrefix：插件宿主在插件根目录写下的下载包、暂存目录与安装锁的名称前缀；
        // 这些项归“异常退出留下的临时文件”，不算已安装插件。
        constexpr wchar_t kPluginTransientPrefix[] = L".ksword-plugin-";

        // NtQuerySystemInformationFunction：ntdll 导出函数原型，运行时按名取得。
        using NtQuerySystemInformationFunction = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);

        // CodeIntegrityInformation：NtQuerySystemInformation 类 103 的返回结构。
        struct CodeIntegrityInformation
        {
            ULONG length = sizeof(CodeIntegrityInformation); // length：结构大小，调用前必须填写。
            ULONG options = 0;                               // options：代码完整性选项位。
        };

        // DriverState 作用：KswordARK 服务状态的归类。
        enum class DriverState : std::uint8_t
        {
            Missing = 0,  // 服务不存在
            Stopped,      // 已停止
            Running,      // 其它任何状态（运行、启动中、停止中、暂停）
            Unknown       // 查询失败
        };

        // StartsWithNoCase 作用：判断 text 是否以 prefix 开头（不区分大小写）。
        bool StartsWithNoCase(std::wstring_view text, std::wstring_view prefix)
        {
            if (text.size() < prefix.size())
            {
                return false;
            }
            return SameLocation(text.substr(0, prefix.size()), prefix);
        }

        // ContainsNoCase 作用：判断 text 是否含 needle（不区分大小写）。
        bool ContainsNoCase(std::wstring_view text, std::wstring_view needle)
        {
            if (needle.empty())
            {
                return true;
            }
            if (text.size() < needle.size())
            {
                return false;
            }
            for (std::size_t index = 0; index + needle.size() <= text.size(); ++index)
            {
                if (SameLocation(text.substr(index, needle.size()), needle))
                {
                    return true;
                }
            }
            return false;
        }

        // IsStrictlyUnder 作用：判断 path 是否严格位于 directory 之下。
        bool IsStrictlyUnder(std::wstring_view path, std::wstring_view directory)
        {
            if (directory.empty() || path.size() <= directory.size() + 1 || path[directory.size()] != L'\\')
            {
                return false;
            }
            return StartsWithNoCase(path, directory);
        }

        // FileNameOf 作用：取完整位置的最后一段。
        std::wstring FileNameOf(const std::wstring& location)
        {
            const std::size_t lastSlash = location.find_last_of(L'\\');
            return lastSlash == std::wstring::npos ? location : location.substr(lastSlash + 1);
        }

        // ParseDigits 作用：把一段纯数字解析为 uint32；含非数字、为空或超出范围返回 0。
        std::uint32_t ParseDigits(std::wstring_view digits)
        {
            if (digits.empty() || digits.size() > 10)
            {
                return 0;
            }
            // value：累加结果，用 64 位防溢出。
            std::uint64_t value = 0;
            for (const wchar_t character : digits)
            {
                if (character < L'0' || character > L'9')
                {
                    return 0;
                }
                value = value * 10u + static_cast<std::uint64_t>(character - L'0');
            }
            return value > 0xFFFFFFFFull ? 0u : static_cast<std::uint32_t>(value);
        }

        // TrailingPid 作用：取文件名主干（去扩展名）末尾的连续数字作为 PID（sos-rescue-1234.log、config_1234.ini）。
        std::uint32_t TrailingPid(const std::wstring& fileName)
        {
            // stem：去掉最后一个点之后的扩展名。
            const std::size_t dot = fileName.find_last_of(L'.');
            const std::wstring stem = dot == std::wstring::npos ? fileName : fileName.substr(0, dot);
            std::size_t begin = stem.size();
            while (begin > 0 && stem[begin - 1] >= L'0' && stem[begin - 1] <= L'9')
            {
                --begin;
            }
            return ParseDigits(std::wstring_view(stem).substr(begin));
        }

        // LeadingDigits 作用：取文本开头的连续数字。
        std::wstring_view LeadingDigits(std::wstring_view text)
        {
            std::size_t length = 0;
            while (length < text.size() && text[length] >= L'0' && text[length] <= L'9')
            {
                ++length;
            }
            return text.substr(0, length);
        }

        // ExtractSessionPid 作用：按已知会话名格式补取 PID（模板没写 {PID} 时使用）。
        // 传入：name 为会话名。传出：PID；无法识别返回 0。
        std::uint32_t ExtractSessionPid(const std::wstring& name)
        {
            // 前缀之后紧跟 PID 的格式。
            for (const std::wstring& prefix : SplitList(kLeadingPidPrefixes))
            {
                if (StartsWithNoCase(name, prefix))
                {
                    return ParseDigits(LeadingDigits(std::wstring_view(name).substr(prefix.size())));
                }
            }
            // PID 在最后一个点之后的格式。
            for (const std::wstring& prefix : SplitList(kTrailingPidPrefixes))
            {
                if (StartsWithNoCase(name, prefix))
                {
                    const std::size_t lastDot = name.find_last_of(L'.');
                    return lastDot == std::wstring::npos ? 0u : ParseDigits(std::wstring_view(name).substr(lastDot + 1));
                }
            }
            return 0;
        }

        // FindImageNameByPid 作用：在快照里按 PID 找映像文件名；找不到返回空串。
        std::wstring FindImageNameByPid(const ProbeContext& context, std::uint32_t pid)
        {
            for (const ProcessInfo& process : context.processes)
            {
                if (process.pid == pid)
                {
                    return process.imageName;
                }
            }
            return std::wstring();
        }

        // SplitValueSpec 作用：把“相对子键;值名”拆开并与位置拼成完整子键。
        // 传入：location 为键位置；spec 为“相对子键;值名”（相对子键可空，值名空表示默认值）；rootKey、subKey、valueName 为输出。
        // 传出：位置格式正确返回 true。
        bool SplitValueSpec(const std::wstring& location, std::wstring_view spec,
            HKEY* rootKey, std::wstring* subKey, std::wstring* valueName)
        {
            if (!SplitRegistryLocation(location, rootKey, subKey))
            {
                return false;
            }
            const std::size_t separator = spec.find(L';');
            const std::wstring_view relative = separator == std::wstring_view::npos ? spec : spec.substr(0, separator);
            const std::wstring_view name = separator == std::wstring_view::npos ? std::wstring_view() : spec.substr(separator + 1);
            if (!relative.empty())
            {
                subKey->append(L"\\");
                subKey->append(relative);
            }
            valueName->assign(name);
            return true;
        }

        // ReadRegistryDword 作用：只读读取 REG_DWORD 值（64 位视图）。
        // 传入：location 为键；spec 为“相对子键;值名”；valueOut 为输出。传出：RegGetValueW 的状态码。
        LSTATUS ReadRegistryDword(const std::wstring& location, std::wstring_view spec, DWORD* valueOut)
        {
            // rootKey / subKey / valueName：拆出的读取目标。
            HKEY rootKey = nullptr;
            std::wstring subKey;
            std::wstring valueName;
            if (!SplitValueSpec(location, spec, &rootKey, &subKey, &valueName))
            {
                return ERROR_INVALID_NAME;
            }
            DWORD value = 0;
            DWORD bytes = sizeof(value);
            const LSTATUS status = ::RegGetValueW(rootKey, subKey.c_str(), valueName.empty() ? nullptr : valueName.c_str(),
                RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, nullptr, &value, &bytes);
            if (status == ERROR_SUCCESS)
            {
                *valueOut = value;
            }
            return status;
        }

        // ReadRegistryString 作用：只读读取 REG_SZ（REG_EXPAND_SZ 会被展开）值（64 位视图）。
        // 传入：location 为键；spec 为“相对子键;值名”；valueOut 为输出。传出：RegGetValueW 的状态码。
        LSTATUS ReadRegistryString(const std::wstring& location, std::wstring_view spec, std::wstring* valueOut)
        {
            HKEY rootKey = nullptr;
            std::wstring subKey;
            std::wstring valueName;
            if (!SplitValueSpec(location, spec, &rootKey, &subKey, &valueName))
            {
                return ERROR_INVALID_NAME;
            }
            const wchar_t* namePointer = valueName.empty() ? nullptr : valueName.c_str();
            // 先取长度再读；读取期间值变长时重试几次。
            LSTATUS status = ERROR_MORE_DATA;
            for (int attempt = 0; attempt < 4 && status == ERROR_MORE_DATA; ++attempt)
            {
                DWORD bytes = 0;
                status = ::RegGetValueW(rootKey, subKey.c_str(), namePointer, RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                    nullptr, nullptr, &bytes);
                if (status != ERROR_SUCCESS)
                {
                    return status;
                }
                std::vector<wchar_t> buffer(bytes / sizeof(wchar_t) + 2, L'\0');
                bytes = static_cast<DWORD>(buffer.size() * sizeof(wchar_t));
                status = ::RegGetValueW(rootKey, subKey.c_str(), namePointer, RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                    nullptr, buffer.data(), &bytes);
                if (status == ERROR_SUCCESS)
                {
                    valueOut->assign(buffer.data());
                }
            }
            return status;
        }

        // RegistryKeyExists 作用：只读判断键是否存在（KEY_QUERY_VALUE，64 位视图）。
        // 传出：存在返回 true；不存在返回 false；无法判断（例如被拒绝）时 unknownOut 置 true 并返回 true。
        bool RegistryKeyExists(const std::wstring& location, bool* unknownOut)
        {
            HKEY rootKey = nullptr;
            std::wstring subKey;
            if (!SplitRegistryLocation(location, &rootKey, &subKey))
            {
                return false;
            }
            HKEY key = nullptr;
            const LSTATUS status = ::RegOpenKeyExW(rootKey, subKey.c_str(), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key);
            if (status == ERROR_SUCCESS)
            {
                ::RegCloseKey(key);
                return true;
            }
            if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND)
            {
                return false;
            }
            *unknownOut = true;
            return true;
        }

        // PathExists 作用：判断文件系统位置是否存在。
        bool PathExists(const std::wstring& path)
        {
            return !path.empty() && ::GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
        }

        // PathConfirmedMissing 作用：确认文件系统位置不存在（权限等其它错误不算“不存在”）。
        bool PathConfirmedMissing(const std::wstring& path)
        {
            if (path.empty())
            {
                return false;
            }
            if (::GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES)
            {
                return false;
            }
            const DWORD error = ::GetLastError();
            return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
        }

        // ExtractCommandPath 作用：从命令行取程序路径（带引号取引号内；否则取到 .exe 为止；再否则取到第一个空白）。
        // 传入：command 为命令行文本。传出：展开环境变量后的程序路径；取不到时为空串。
        std::wstring ExtractCommandPath(const std::wstring& command)
        {
            // text：去掉首部空白后的命令行。
            std::size_t begin = 0;
            while (begin < command.size() && std::iswspace(static_cast<wint_t>(command[begin])) != 0)
            {
                ++begin;
            }
            const std::wstring text = command.substr(begin);
            std::wstring path;
            if (!text.empty() && text.front() == L'"')
            {
                const std::size_t closing = text.find(L'"', 1);
                path = closing == std::wstring::npos ? text.substr(1) : text.substr(1, closing - 1);
            }
            else
            {
                // 无引号：优先截到 .exe（路径里可能有空格），没有 .exe 时截到第一个空白。
                std::size_t exeEnd = std::wstring::npos;
                for (std::size_t index = 0; index + 4 <= text.size(); ++index)
                {
                    if (SameLocation(std::wstring_view(text).substr(index, 4), L".exe"))
                    {
                        exeEnd = index + 4;
                        break;
                    }
                }
                if (exeEnd != std::wstring::npos)
                {
                    path = text.substr(0, exeEnd);
                }
                else
                {
                    std::size_t end = 0;
                    while (end < text.size() && std::iswspace(static_cast<wint_t>(text[end])) == 0)
                    {
                        ++end;
                    }
                    path = text.substr(0, end);
                }
            }
            // 含环境变量时只读展开。
            if (path.find(L'%') != std::wstring::npos)
            {
                const DWORD required = ::ExpandEnvironmentStringsW(path.c_str(), nullptr, 0);
                if (required > 0)
                {
                    std::vector<wchar_t> expanded(static_cast<std::size_t>(required) + 1, L'\0');
                    if (::ExpandEnvironmentStringsW(path.c_str(), expanded.data(), static_cast<DWORD>(expanded.size())) > 0)
                    {
                        path.assign(expanded.data());
                    }
                }
            }
            return path;
        }

        // ProxyRecoveryPending 作用：读 HTTPS 代理恢复记录的 Pending 值，等于 1 返回 true。
        bool ProxyRecoveryPending()
        {
            DWORD pending = 0;
            return ReadRegistryDword(kProxyRecoveryKey, L";Pending", &pending) == ERROR_SUCCESS && pending == 1;
        }

        // QueryDriverState 作用：只读查询 KswordARK 服务状态。
        // 传入：errorOut 为查询失败时的错误码输出。传出：状态归类。
        DriverState QueryDriverState(std::uint32_t* errorOut)
        {
            ks::service::ServiceStatus status;
            std::uint32_t error = 0;
            if (!ks::service::QueryServiceStatus(L"KswordARK", &status, nullptr, &error))
            {
                if (error == static_cast<std::uint32_t>(ERROR_SERVICE_DOES_NOT_EXIST))
                {
                    return DriverState::Missing;
                }
                *errorOut = error != 0 ? error : static_cast<std::uint32_t>(ERROR_GEN_FAILURE);
                return DriverState::Unknown;
            }
            return status.currentState == static_cast<std::uint32_t>(SERVICE_STOPPED) ? DriverState::Stopped : DriverState::Running;
        }

        // QueryTestSigning 作用：用代码完整性选项判断测试签名是否开启。
        // 传入：enabledOut 为结果；statusOut 为失败时的 NTSTATUS 或 Win32 错误码。传出：查询成功返回 true。
        bool QueryTestSigning(bool* enabledOut, std::uint32_t* statusOut)
        {
            const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
            const NtQuerySystemInformationFunction query = ntdll != nullptr
                ? reinterpret_cast<NtQuerySystemInformationFunction>(::GetProcAddress(ntdll, "NtQuerySystemInformation"))
                : nullptr;
            if (query == nullptr)
            {
                *statusOut = static_cast<std::uint32_t>(ERROR_PROC_NOT_FOUND);
                return false;
            }
            // information / returned：查询结果与返回长度。
            CodeIntegrityInformation information;
            ULONG returned = 0;
            const LONG status = query(kCodeIntegrityClass, &information, static_cast<ULONG>(sizeof(information)), &returned);
            if (status < 0)
            {
                *statusOut = static_cast<std::uint32_t>(status);
                return false;
            }
            *enabledOut = (information.options & kCodeIntegrityTestSign) != 0;
            return true;
        }

        // SetOwnerPage 作用：改为“原页面处理”，指定导航键与原因。
        void SetOwnerPage(ScanRow* row, const char* ownerKey)
        {
            row->handling = Handling::OwnerPage;
            row->reason = HandlingReason::OwnerPage;
            row->ownerKey = ownerKey;
        }

        // SetHandling 作用：同时改写处理方式与原因。
        void SetHandling(ScanRow* row, Handling handling, HandlingReason reason)
        {
            row->handling = handling;
            row->reason = reason;
        }

        // SetProcessBlocking 作用：外部进程在用：被占用 + 先关闭程序 + 进程名与 PID。
        void SetProcessBlocking(ScanRow* row, const std::wstring& imageName, std::uint32_t pid)
        {
            row->state = RowState::InUse;
            row->handling = Handling::CloseAppFirst;
            row->reason = HandlingReason::ProcessRunning;
            row->blockingProcess = imageName;
            row->blockingPid = pid;
        }

        // ApplyPidOwnership 作用：按 PID 判断归属：本进程 → 只能退出时删除；其它存活进程 → 先关闭程序；否则不改。
        void ApplyPidOwnership(const ProbeContext& context, std::uint32_t pid, ScanRow* row)
        {
            if (pid == 0)
            {
                return;
            }
            if (pid == context.selfPid)
            {
                SetHandling(row, Handling::ExitOnly, HandlingReason::CurrentSession);
                return;
            }
            if (IsProcessAlive(pid))
            {
                SetProcessBlocking(row, FindImageNameByPid(context, pid), pid);
            }
        }

        // ValidateStartupBackupState 作用：启动项禁用备份：未恢复的记录交启动项页，已恢复或确认无可恢复内容的才可删除。
        // 说明：注册表备份记录本身保存原值（RawData），State 为 0/1 时源 Run 值不存在属正常的“已禁用”状态，
        //       这里不把它当孤儿，避免删掉唯一副本。
        bool ValidateStartupBackupState(ScanRow* row)
        {
            // ownerKey：启动项页的导航键；location：本行位置（判定期间不改写）。
            const char* ownerKey = "page:startup/startup.tab.overview";
            const std::wstring location = row->location;
            // 注册表备份记录行（RegistryBackups 或 StartupFolderBackups 下的子键）。
            if (SplitRegistryLocation(location, nullptr, nullptr))
            {
                DWORD state = 0;
                const LSTATUS stateStatus = ReadRegistryDword(location, L";State", &state);
                if (stateStatus == ERROR_SUCCESS && state == kBackupStateRestored)
                {
                    SetHandling(row, Handling::Deletable, HandlingReason::None);
                    return true;
                }
                // 启动文件夹备份：State 0/1 但原文件与停放文件都已不存在 → 没有可恢复的内容。
                if (stateStatus == ERROR_SUCCESS && ContainsNoCase(location, L"\\StartupFolderBackups\\"))
                {
                    std::wstring originalPath;
                    std::wstring parkedPath;
                    const bool readOriginal = ReadRegistryString(location, L";OriginalPath", &originalPath) == ERROR_SUCCESS;
                    const bool readParked = ReadRegistryString(location, L";ParkedPath", &parkedPath) == ERROR_SUCCESS;
                    if (readOriginal && readParked && PathConfirmedMissing(originalPath) && PathConfirmedMissing(parkedPath))
                    {
                        SetHandling(row, Handling::Deletable, HandlingReason::None);
                        return true;
                    }
                }
                // 读不到 State 或记录仍有效：保守地交启动项页。
                SetOwnerPage(row, ownerKey);
                return true;
            }

            // 停放目录行：目录名即备份 ID，两处记录任一仍有效（或无法确认）就交启动项页。
            const std::wstring backupId = FileNameOf(location);
            bool protectedRecord = false;
            const std::wstring hives[] = { L"HKCU\\", L"HKLM\\" };
            for (const std::wstring& hive : hives)
            {
                const std::wstring recordLocation = hive + kFolderBackupRoot + backupId;
                DWORD state = 0;
                const LSTATUS stateStatus = ReadRegistryDword(recordLocation, L";State", &state);
                if (stateStatus == ERROR_SUCCESS)
                {
                    protectedRecord = protectedRecord || state != kBackupStateRestored;
                    continue;
                }
                // 读不到 State：记录键存在（State 损坏）或无法判断时都按仍有效处理。
                bool unknown = stateStatus != ERROR_FILE_NOT_FOUND && stateStatus != ERROR_PATH_NOT_FOUND;
                if (RegistryKeyExists(recordLocation, &unknown) || unknown)
                {
                    protectedRecord = true;
                }
            }
            if (protectedRecord)
            {
                SetOwnerPage(row, ownerKey);
            }
            else
            {
                SetHandling(row, Handling::Deletable, HandlingReason::None);
            }
            return true;
        }

        // ValidateSystemProxyLeftover 作用：系统代理只在指向本机、开启且恢复记录未完成时列出（交 HTTPS 解析页）。
        bool ValidateSystemProxyLeftover(ScanRow* row)
        {
            DWORD proxyEnable = 0;
            std::wstring proxyServer;
            const bool enabled = ReadRegistryDword(row->location, L";ProxyEnable", &proxyEnable) == ERROR_SUCCESS
                && proxyEnable == 1;
            const bool pointsHere = ReadRegistryString(row->location, L";ProxyServer", &proxyServer) == ERROR_SUCCESS
                && proxyServer.find(L"127.0.0.1") != std::wstring::npos;
            if (!enabled || !pointsHere || !ProxyRecoveryPending())
            {
                return false;
            }
            SetOwnerPage(row, "page:network/https");
            return true;
        }

        // ValidateUnlockerMenuTarget 作用：解锁器右键菜单：全部 command 指向的程序都已不存在 → 可删除（残留）。
        bool ValidateUnlockerMenuTarget(ScanRow* row)
        {
            // anyTargetKnown / anyTargetExists：读到的指向与其中是否有存在的程序。
            bool anyTargetKnown = false;
            bool anyTargetExists = false;
            for (const std::wstring& keyLocation : row->items)
            {
                std::wstring command;
                if (ReadRegistryString(keyLocation, L"command;", &command) != ERROR_SUCCESS)
                {
                    continue;
                }
                const std::wstring target = ExtractCommandPath(command);
                if (target.empty())
                {
                    continue;
                }
                anyTargetKnown = true;
                anyTargetExists = anyTargetExists || PathExists(target);
            }
            // 读不到任何指向时保持清单默认（交设置页）。
            if (anyTargetKnown && !anyTargetExists)
            {
                SetHandling(row, Handling::Deletable, HandlingReason::None);
            }
            return true;
        }

        // ValidateIfeoDebuggerTarget 作用：taskmgr IFEO：Debugger 不指向 KSword 时不列出；指向的程序已不存在时只删该值。
        bool ValidateIfeoDebuggerTarget(ScanRow* row)
        {
            std::wstring debugger;
            const LSTATUS status = ReadRegistryString(row->location, L";Debugger", &debugger);
            if (status == ERROR_FILE_NOT_FOUND)
            {
                return false;
            }
            if (status != ERROR_SUCCESS)
            {
                // 读不到内容：无法确认指向，保持清单默认（交设置页）。
                return true;
            }
            if (!ContainsNoCase(debugger, L"ksword5.1.exe"))
            {
                return false;
            }
            const std::wstring target = ExtractCommandPath(debugger);
            if (!target.empty() && PathConfirmedMissing(target))
            {
                SetHandling(row, Handling::Deletable, HandlingReason::None);
                row->removal = Removal::DeleteValues;
            }
            return true;
        }

        // ValidateDriverServiceState 作用：驱动服务：存储控制器方式仅查看；已停止可删除；其它状态交 R0 按钮。
        bool ValidateDriverServiceState(ScanRow* row)
        {
            const ksword::ark::ServiceProfileResult profile = ksword::ark::queryServiceProfile();
            if (!profile.scmManagementAllowed())
            {
                if (profile.profile == ksword::ark::ServiceProfile::StorageControllerPnp)
                {
                    SetHandling(row, Handling::ViewOnly, HandlingReason::StorageControllerMode);
                }
                else
                {
                    // 读不到服务配置：不允许删除，给出错误码。
                    SetHandling(row, Handling::ViewOnly, HandlingReason::Unreadable);
                    row->errorCode = profile.error != ERROR_SUCCESS ? static_cast<std::uint32_t>(profile.error)
                                                                    : static_cast<std::uint32_t>(ERROR_INVALID_DATA);
                }
                return true;
            }
            // errorCode：服务状态查询失败时的错误码。
            std::uint32_t errorCode = 0;
            switch (QueryDriverState(&errorCode))
            {
            case DriverState::Running:
                SetOwnerPage(row, "r0");
                row->reason = HandlingReason::DriverRunning;
                row->state = RowState::InUse;
                break;
            case DriverState::Unknown:
                SetHandling(row, Handling::ViewOnly, HandlingReason::Unreadable);
                row->errorCode = errorCode;
                break;
            case DriverState::Missing:
            case DriverState::Stopped:
            default:
                break;
            }
            return true;
        }

        // ValidateDriverBreadcrumb 作用：驱动启动记录值：驱动运行中（下次加载会重写）交 R0 按钮。
        bool ValidateDriverBreadcrumb(ScanRow* row)
        {
            std::uint32_t errorCode = 0;
            if (QueryDriverState(&errorCode) == DriverState::Running)
            {
                SetOwnerPage(row, "r0");
                row->reason = HandlingReason::DriverRunning;
                row->state = RowState::InUse;
            }
            return true;
        }

        // ValidateMinifilterInstances 作用：微筛选实例键：服务仍存在（或无法确认）仅查看；服务已不存在可删除。
        bool ValidateMinifilterInstances(ScanRow* row)
        {
            std::uint32_t errorCode = 0;
            if (QueryDriverState(&errorCode) == DriverState::Missing)
            {
                SetHandling(row, Handling::Deletable, HandlingReason::None);
            }
            else
            {
                SetHandling(row, Handling::ViewOnly, HandlingReason::ServiceStillExists);
            }
            return true;
        }

        // ValidateTestSigningState 作用：测试签名开启才列出（交引导页）；查询失败标“无法读取”。
        bool ValidateTestSigningState(ScanRow* row)
        {
            bool enabled = false;
            std::uint32_t status = 0;
            if (!QueryTestSigning(&enabled, &status))
            {
                row->state = RowState::Unreadable;
                row->errorCode = status;
                return true;
            }
            if (!enabled)
            {
                return false;
            }
            row->state = RowState::Exists;
            SetOwnerPage(row, "page:misc/misc.boot");
            return true;
        }

        // ValidateEtwArchiveOwner 作用：ETW 归档目录 KswordEtw_日期_时间_毫秒_PID：按 PID 判归属，并取 “MM-dd HH:mm” 作名称后缀。
        bool ValidateEtwArchiveOwner(const ProbeContext& context, ScanRow* row)
        {
            // parts：目录名按下划线拆出的各段。
            const std::wstring name = FileNameOf(row->location);
            std::vector<std::wstring> parts;
            std::size_t start = 0;
            while (start <= name.size())
            {
                const std::size_t underscore = name.find(L'_', start);
                parts.push_back(name.substr(start, underscore == std::wstring::npos ? std::wstring::npos : underscore - start));
                if (underscore == std::wstring::npos)
                {
                    break;
                }
                start = underscore + 1;
            }
            // 第 2、3 段为 yyyyMMdd 与 HHmmss 时生成名称后缀。
            if (parts.size() >= 3 && parts[1].size() == 8 && parts[2].size() == 6
                && LeadingDigits(parts[1]).size() == 8 && LeadingDigits(parts[2]).size() == 6)
            {
                row->instanceLabel = parts[1].substr(4, 2) + L"-" + parts[1].substr(6, 2) + L" "
                    + parts[2].substr(0, 2) + L":" + parts[2].substr(2, 2);
            }
            // 最后一段为 PID。
            if (parts.size() >= 2)
            {
                ApplyPidOwnership(context, ParseDigits(parts.back()), row);
            }
            return true;
        }

        // ValidateLivePidItems 作用：文件名带 PID 的文件集：PID 仍存活的文件从本行排除，全部排除时为“先关闭程序”。
        bool ValidateLivePidItems(const EntryInstance& instance, ScanRow* row)
        {
            // keptItems / keptBytes / sizeUnknown / keptFiles / skipped：排除后剩下的子项与重算的大小。
            std::vector<std::wstring> keptItems;
            std::int64_t keptBytes = 0;
            bool sizeUnknown = false;
            std::uint64_t keptFiles = 0;
            std::uint32_t skipped = 0;
            for (const ProbeItem& item : instance.items)
            {
                if (item.errorCode != 0)
                {
                    continue;
                }
                const std::uint32_t pid = item.pidInName != 0 ? item.pidInName : TrailingPid(FileNameOf(item.location));
                if (pid != 0 && IsProcessAlive(pid))
                {
                    ++skipped;
                    continue;
                }
                keptItems.push_back(item.location);
                if (item.sizeBytes < 0)
                {
                    sizeUnknown = true;
                }
                else
                {
                    keptBytes += item.sizeBytes;
                }
                keptFiles += item.fileCount;
            }
            if (skipped == 0)
            {
                return true;
            }
            // 有子项被排除：按剩余子项重算。
            row->skippedItems += skipped;
            row->items = std::move(keptItems);
            row->fileCount = keptFiles;
            row->sizeBytes = (sizeUnknown || row->items.empty()) ? -1 : keptBytes;
            if (row->items.empty())
            {
                SetProcessBlocking(row, std::wstring(), 0);
            }
            return true;
        }

        // ValidateEtwSessionOwner 作用：遗留 ETW 会话：KswordEtw 与本进程会话只能退出时停止；其它存活进程的会话先关闭程序。
        bool ValidateEtwSessionOwner(const ProbeContext& context, const EntryInstance& instance, ScanRow* row)
        {
            for (const std::wstring& listener : SplitList(kListenerSessions))
            {
                if (SameLocation(row->location, listener))
                {
                    SetHandling(row, Handling::ExitOnly, HandlingReason::CurrentSession);
                    return true;
                }
            }
            // pid：模板捕获的 PID，没有时按已知格式补取。
            std::uint32_t pid = instance.items.empty() ? 0u : instance.items.front().pidInName;
            if (pid == 0)
            {
                pid = ExtractSessionPid(row->location);
            }
            // 取不到 PID：无法确认会话属于哪个进程、那个进程是否还在用，只显示不停止。
            if (pid == 0)
            {
                SetHandling(row, Handling::ViewOnly, HandlingReason::SharedOwnership);
                return true;
            }
            ApplyPidOwnership(context, pid, row);
            return true;
        }

        // ValidateProcessUnder 作用：有进程映像位于目录下时改为“先关闭程序”。
        // 传入：nameFilter 非空时还要求映像名以它开头（不区分大小写）。
        bool ValidateProcessUnder(const ProbeContext& context, const std::wstring& directory, std::wstring_view nameFilter, ScanRow* row)
        {
            if (directory.empty())
            {
                return true;
            }
            for (const ProcessInfo& process : context.processes)
            {
                if (process.pid == context.selfPid || process.imagePath.empty())
                {
                    continue;
                }
                if (!IsStrictlyUnder(process.imagePath, directory))
                {
                    continue;
                }
                if (!nameFilter.empty() && !StartsWithNoCase(process.imageName, nameFilter))
                {
                    continue;
                }
                SetProcessBlocking(row, process.imageName, process.pid);
                break;
            }
            return true;
        }

        // IsFileSystemTemplate 作用：判断模板是否为文件系统根。
        bool IsFileSystemTemplate(const LocationTemplate& tmpl)
        {
            return tmpl.root != Root::None
                && tmpl.root != Root::Hkcu
                && tmpl.root != Root::Hklm
                && tmpl.root != Root::TaskScheduler;
        }

        // FileTimeValue 作用：FILETIME 转 64 位整数，只用于比较先后。
        std::uint64_t FileTimeValue(const FILETIME& fileTime)
        {
            ULARGE_INTEGER value{};
            value.LowPart = fileTime.dwLowDateTime;
            value.HighPart = fileTime.dwHighDateTime;
            return value.QuadPart;
        }

        // ValidateNewestCopy 作用：给同一条目多份备份里最后写入时间最新的一份加“最新的一份”标记。
        bool ValidateNewestCopy(const ProbeContext& context, const EntryDef& entry, ScanRow* row)
        {
            // newestPath / newestTime：重新枚举全部模板得到的最新文件。
            std::wstring newestPath;
            std::uint64_t newestTime = 0;
            for (const LocationTemplate& tmpl : ResolveTemplates(context.locate, entry))
            {
                if (!IsFileSystemTemplate(tmpl) || !tmpl.wildcard)
                {
                    continue;
                }
                WIN32_FIND_DATAW findData{};
                const std::wstring searchPattern = tmpl.parent + L"\\*";
                const HANDLE findHandle = ::FindFirstFileExW(searchPattern.c_str(), FindExInfoBasic, &findData,
                    FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
                if (findHandle == INVALID_HANDLE_VALUE)
                {
                    continue;
                }
                do
                {
                    if ((findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
                        || !MatchLeaf(tmpl.leaf, findData.cFileName, nullptr))
                    {
                        continue;
                    }
                    const std::uint64_t writeTime = FileTimeValue(findData.ftLastWriteTime);
                    if (newestPath.empty() || writeTime > newestTime)
                    {
                        newestTime = writeTime;
                        newestPath = tmpl.parent + L"\\" + findData.cFileName;
                    }
                } while (::FindNextFileW(findHandle, &findData) != FALSE);
                ::FindClose(findHandle);
            }
            if (!newestPath.empty() && SameLocation(newestPath, row->location))
            {
                row->rowFlags |= row_flag::NewestCopy;
            }
            return true;
        }

        // ValidateEmptyContainer 作用：空父级：目录没有任何项、注册表键没有子键与值时才列出。
        bool ValidateEmptyContainer(ScanRow* row)
        {
            // 注册表键：RegQueryInfoKeyW 子键数与值数都为 0。
            HKEY rootKey = nullptr;
            std::wstring subKey;
            if (SplitRegistryLocation(row->location, &rootKey, &subKey))
            {
                HKEY key = nullptr;
                if (::RegOpenKeyExW(rootKey, subKey.c_str(), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS)
                {
                    return false;
                }
                DWORD subkeyCount = 0;
                DWORD valueCount = 0;
                const LSTATUS status = ::RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, &subkeyCount, nullptr, nullptr,
                    &valueCount, nullptr, nullptr, nullptr, nullptr);
                ::RegCloseKey(key);
                if (status != ERROR_SUCCESS || subkeyCount != 0 || valueCount != 0)
                {
                    return false;
                }
                row->sizeBytes = 0;
                row->subkeyCount = 0;
                row->valueCount = 0;
                return true;
            }
            // 目录：必须是目录，且除 “.” “..” 外没有任何项。
            const DWORD attributes = ::GetFileAttributesW(row->location.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
            {
                return false;
            }
            WIN32_FIND_DATAW findData{};
            const std::wstring searchPattern = row->location + L"\\*";
            const HANDLE findHandle = ::FindFirstFileExW(searchPattern.c_str(), FindExInfoBasic, &findData,
                FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
            if (findHandle == INVALID_HANDLE_VALUE)
            {
                // 没有任何项算空；其它错误无法确认为空。
                if (::GetLastError() != ERROR_FILE_NOT_FOUND)
                {
                    return false;
                }
            }
            else
            {
                bool hasEntry = false;
                do
                {
                    const wchar_t* name = findData.cFileName;
                    const bool dotEntry = name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'));
                    if (!dotEntry)
                    {
                        hasEntry = true;
                        break;
                    }
                } while (::FindNextFileW(findHandle, &findData) != FALSE);
                ::FindClose(findHandle);
                if (hasEntry)
                {
                    return false;
                }
            }
            row->sizeBytes = 0;
            row->fileCount = 0;
            return true;
        }

        // ValidateTaskFolderEmpty 作用：\KSword 任务文件夹存在且没有任务、没有子文件夹时才列出（仅查看）。
        bool ValidateTaskFolderEmpty(ScanRow* row)
        {
            // apartment：本线程 COM 套间。
            const ks::autostart::com_support::ScopedComApartment apartment;
            ComPtr<ITaskService> service;
            HRESULT result = ks::autostart::com_support::CreateSystemTaskService(service.ReleaseAndGetAddressOf());
            if (SUCCEEDED(result) && service)
            {
                VARIANT emptyValue;
                ::VariantInit(&emptyValue);
                result = service->Connect(emptyValue, emptyValue, emptyValue, emptyValue);
            }
            // markUnreadable：读取失败时标“无法读取”（由检查流程按权限改写处理方式）。
            const auto markUnreadable = [row](HRESULT failure) {
                row->state = RowState::Unreadable;
                row->errorCode = static_cast<std::uint32_t>(FAILED(failure) ? failure : E_POINTER);
                return true;
            };
            if (FAILED(result) || !service)
            {
                return markUnreadable(result);
            }
            // folder：要判断的任务文件夹；已不存在时不列出。
            const ks::autostart::com_support::ScopedBstr folderPath(row->location.c_str());
            ComPtr<ITaskFolder> folder;
            result = service->GetFolder(folderPath.get(), &folder);
            if (result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) || result == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND))
            {
                return false;
            }
            if (FAILED(result) || !folder)
            {
                return markUnreadable(result);
            }
            // taskCount / folderCount：任务（含隐藏）与子文件夹个数。
            ComPtr<IRegisteredTaskCollection> tasks;
            ComPtr<ITaskFolderCollection> folders;
            LONG taskCount = 0;
            LONG folderCount = 0;
            result = folder->GetTasks(TASK_ENUM_HIDDEN, &tasks);
            if (SUCCEEDED(result) && tasks)
            {
                result = tasks->get_Count(&taskCount);
            }
            if (SUCCEEDED(result))
            {
                result = folder->GetFolders(0, &folders);
            }
            if (SUCCEEDED(result) && folders)
            {
                result = folders->get_Count(&folderCount);
            }
            if (FAILED(result) || !tasks || !folders)
            {
                return markUnreadable(result);
            }
            if (taskCount != 0 || folderCount != 0)
            {
                return false;
            }
            SetHandling(row, Handling::ViewOnly, HandlingReason::TaskSchedulerFolder);
            return true;
        }
    }

    bool ApplyValidator(const ProbeContext& context, const EntryDef& entry, const EntryInstance& instance, ScanRow* row)
    {
        if (row == nullptr)
        {
            return false;
        }
        // 按编号分派；每个判定只改写它负责的字段。
        switch (entry.validator)
        {
        case ValidatorId::None:
            return true;
        case ValidatorId::StartupBackupState:
            return ValidateStartupBackupState(row);
        case ValidatorId::ProxyRecoveryPending:
            if (ProxyRecoveryPending())
            {
                SetOwnerPage(row, "page:network/https");
            }
            return true;
        case ValidatorId::ProxyActiveExitOnly:
            if (ProxyRecoveryPending())
            {
                SetHandling(row, Handling::ExitOnly, HandlingReason::CurrentSession);
            }
            return true;
        case ValidatorId::SystemProxyLeftover:
            return ValidateSystemProxyLeftover(row);
        case ValidatorId::UnlockerMenuTarget:
            return ValidateUnlockerMenuTarget(row);
        case ValidatorId::IfeoDebuggerTarget:
            return ValidateIfeoDebuggerTarget(row);
        case ValidatorId::DriverServiceState:
            return ValidateDriverServiceState(row);
        case ValidatorId::DriverBreadcrumb:
            return ValidateDriverBreadcrumb(row);
        case ValidatorId::MinifilterInstances:
            return ValidateMinifilterInstances(row);
        case ValidatorId::TestSigningState:
            return ValidateTestSigningState(row);
        case ValidatorId::EtwArchiveOwner:
            return ValidateEtwArchiveOwner(context, row);
        case ValidatorId::ApiMonitorArchiveInUse:
            if (IsFileOpenedByOthers(row->location + L"\\events.jsonl", nullptr))
            {
                SetHandling(row, Handling::ExitOnly, HandlingReason::CurrentSession);
            }
            return true;
        case ValidatorId::LivePidItems:
            return ValidateLivePidItems(instance, row);
        case ValidatorId::EtwSessionOwner:
            return ValidateEtwSessionOwner(context, instance, row);
        case ValidatorId::DwmAgentLoaded:
        {
            const TriState loaded = IsLoadedByDwm(context, row->location);
            if (loaded == TriState::Yes || loaded == TriState::Unknown)
            {
                SetHandling(row, Handling::AfterRestart, HandlingReason::SystemProcessLoaded);
            }
            return true;
        }
        case ValidatorId::DebuggerSessionInUse:
            return ValidateProcessUnder(context, row->location, std::wstring_view(), row);
        case ValidatorId::VolatilityInUse:
            return ValidateProcessUnder(context,
                context.locate.exeDir.empty() ? std::wstring() : context.locate.exeDir + L"\\plugin", L"vol", row);
        case ValidatorId::CeSessionsInUse:
            return ValidateProcessUnder(context,
                context.locate.localAppData.empty() ? std::wstring() : context.locate.localAppData + L"\\KSword\\sessions",
                std::wstring_view(), row);
        case ValidatorId::X96dbgInUse:
            return ValidateProcessUnder(context,
                context.locate.exeDir.empty() ? std::wstring() : context.locate.exeDir + L"\\plugin\\x96dbg",
                std::wstring_view(), row);
        case ValidatorId::NewestCopy:
            return ValidateNewestCopy(context, entry, row);
        case ValidatorId::LightExtractedDriver:
            if (context.locate.lightDir.empty())
            {
                return false;
            }
            row->handling = Handling::ViewOnly;
            if (row->reason == HandlingReason::None)
            {
                row->reason = HandlingReason::LightReenable;
            }
            return true;
        case ValidatorId::EmptyContainer:
            return ValidateEmptyContainer(row);
        case ValidatorId::TaskFolderEmpty:
            return ValidateTaskFolderEmpty(row);
        case ValidatorId::PluginDirectory:
            // 插件根目录里的临时项交给 temp_crash_residue，这里丢弃，避免同一项出现两行且被说成已安装插件。
            return !StartsWithNoCase(FileNameOf(row->location), kPluginTransientPrefix);
        case ValidatorId::Count:
        default:
            return true;
        }
    }
}
