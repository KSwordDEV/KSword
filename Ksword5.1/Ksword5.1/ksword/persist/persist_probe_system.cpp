// ============================================================
// ksword/persist/persist_probe_system.cpp
// 命名空间：ks::persist
// 作用：
// - 进程快照与存活判断、按清单找占用者、dwm.exe 模块检查；
// - 服务（复用 ks::service）、证书（只读打开 CurrentUser 存储，驱动测试证书另查 LocalMachine 存储）、ETW 会话（QueryAllTracesW）、
//   计划任务（任务计划程序 COM，只读）、防火墙规则（复用 EnumerateFirewallRules）、系统值的检查。
// 约束：
// - 全部只读：证书存储 CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG；任务计划程序只读 GetFolder/GetTask；
// - 计划任务对象从 System32 的 taskschd.dll 直接创建，不按注册表解析 COM 类；
// - 本文件的检查函数只返回“找到的”与“读取失败的”实例，不加“未发现”占位（由 ProbeEntry 统一添加）。
// ============================================================

#include "persist_probe.h"

#include "../service/service.h"
#include "../../TaskbarCompanion/AutostartComSupport.h"
#include "../../../../shared/usermode/backend/network/Firewall.h"

#include <TlHelp32.h>
#include <wincrypt.h>
#include <ncrypt.h>
#include <evntrace.h>
#include <wrl/client.h>

#include <cstddef>
#include <cstdint>
#include <cwchar>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// 链接库：ETW 查询（Advapi32）、证书存储（Crypt32）、COM 与 BSTR（Ole32 / OleAut32）；taskschd.lib 由 AutostartComSupport.h 自带。
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Crypt32.lib")
#pragma comment(lib, "Ole32.lib")
#pragma comment(lib, "OleAut32.lib")

namespace ks::persist
{
    namespace
    {
        using Microsoft::WRL::ComPtr;

        // kMaxEtwSessions：QueryAllTracesW 一次最多取回的会话数。
        constexpr ULONG kMaxEtwSessions = 64;

        // kEtwNameChars：每个会话属性块后面为会话名、日志文件名各留的宽字符数。
        constexpr std::size_t kEtwNameChars = 1024;

        // kSha1Bytes：SHA-1 指纹字节数。
        constexpr DWORD kSha1Bytes = 20;

        // StartsWithNoCase 作用：判断 text 是否以 prefix 开头（不区分大小写）。
        bool StartsWithNoCase(std::wstring_view text, std::wstring_view prefix)
        {
            if (text.size() < prefix.size())
            {
                return false;
            }
            return SameLocation(text.substr(0, prefix.size()), prefix);
        }

        // IsStrictlyUnder 作用：判断 path 是否严格位于 directory 之下（目录本身不算）。
        bool IsStrictlyUnder(std::wstring_view path, std::wstring_view directory)
        {
            if (directory.empty() || path.size() <= directory.size() + 1 || path[directory.size()] != L'\\')
            {
                return false;
            }
            return StartsWithNoCase(path, directory);
        }

        // ParentDirectory 作用：返回完整路径的上一级目录；没有反斜杠时返回空串。
        std::wstring ParentDirectory(const std::wstring& path)
        {
            const std::size_t lastSlash = path.find_last_of(L'\\');
            return lastSlash == std::wstring::npos ? std::wstring() : path.substr(0, lastSlash);
        }

        // JoinLocation 作用：父位置与最后一段拼成完整位置（父位置以反斜杠结尾时不重复）。
        std::wstring JoinLocation(const std::wstring& parent, const std::wstring& leaf)
        {
            if (parent.empty())
            {
                return leaf;
            }
            return parent.back() == L'\\' ? parent + leaf : parent + L"\\" + leaf;
        }

        // FinalizeInstanceState 作用：按子项计算实例状态（有可读子项 → 存在；只有失败子项 → 无法读取；无子项 → 未发现）。
        void FinalizeInstanceState(EntryInstance* instance)
        {
            // anyReadable / firstError：逐项汇总。
            bool anyReadable = false;
            std::uint32_t firstError = 0;
            for (const ProbeItem& item : instance->items)
            {
                if (item.errorCode == 0)
                {
                    anyReadable = true;
                }
                else if (firstError == 0)
                {
                    firstError = item.errorCode;
                }
            }
            if (anyReadable)
            {
                instance->state = RowState::Exists;
                instance->errorCode = 0;
            }
            else if (!instance->items.empty())
            {
                instance->state = RowState::Unreadable;
                instance->errorCode = firstError;
            }
            else
            {
                instance->state = RowState::NotFound;
                instance->errorCode = 0;
            }
        }

        // ContainsItem 作用：判断子项列表里是否已有同一位置。
        bool ContainsItem(const std::vector<ProbeItem>& items, const std::wstring& location)
        {
            for (const ProbeItem& item : items)
            {
                if (SameLocation(item.location, location))
                {
                    return true;
                }
            }
            return false;
        }

        // AddKeyedInstance 作用：为一个子项建单独实例（实例键 = 子项位置），已存在同键实例时忽略。
        void AddKeyedInstance(std::vector<EntryInstance>* instances, const ProbeItem& item,
            UnitKind unit, Root root, const std::wstring& label)
        {
            for (const EntryInstance& existing : *instances)
            {
                if (SameLocation(existing.instanceKey, item.location))
                {
                    return;
                }
            }
            // instance：单个子项组成的实例。
            EntryInstance instance;
            instance.instanceKey = item.location;
            instance.unit = unit;
            instance.root = root;
            instance.location = item.location;
            instance.instanceLabel = label;
            instance.items.push_back(item);
            FinalizeInstanceState(&instance);
            instances->push_back(std::move(instance));
        }

        // MakeAggregate 作用：用一组子项构造汇总实例（实例键为空）；子项为空时返回空列表。
        // 传入：items 为子项；unit、root 为实例属性；location 为显示位置（空时取第一个子项）。
        std::vector<EntryInstance> MakeAggregate(std::vector<ProbeItem>&& items, UnitKind unit, Root root,
            const std::wstring& location)
        {
            std::vector<EntryInstance> result;
            if (items.empty())
            {
                return result;
            }
            EntryInstance instance;
            instance.unit = unit;
            instance.root = root;
            instance.location = location.empty() ? items.front().location : location;
            instance.items = std::move(items);
            FinalizeInstanceState(&instance);
            result.push_back(std::move(instance));
            return result;
        }

        // NoneRootLeaves 作用：取条目里全部无根模板的最后一段（服务名、会话名模式、证书规格、分组、系统值名）。
        std::vector<std::wstring> NoneRootLeaves(const ProbeContext& context, const EntryDef& entry)
        {
            std::vector<std::wstring> leaves;
            for (const LocationTemplate& tmpl : ResolveTemplates(context.locate, entry))
            {
                if (tmpl.root == Root::None && !tmpl.leaf.empty())
                {
                    leaves.push_back(tmpl.leaf);
                }
            }
            return leaves;
        }

        // QueryImagePath 作用：以 PROCESS_QUERY_LIMITED_INFORMATION 打开进程并取完整映像路径。
        // 传入：pid 为进程 ID。传出：完整路径；无权限、进程已退出或系统进程返回空串。
        std::wstring QueryImagePath(std::uint32_t pid)
        {
            if (pid == 0 || pid == 4)
            {
                return std::wstring();
            }
            const HANDLE process = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (process == nullptr)
            {
                return std::wstring();
            }
            // buffer：映像路径缓冲，不够时加倍（最多 32768 字符）。
            std::vector<wchar_t> buffer(MAX_PATH * 2, L'\0');
            std::wstring imagePath;
            while (buffer.size() <= 32768)
            {
                DWORD length = static_cast<DWORD>(buffer.size());
                if (::QueryFullProcessImageNameW(process, 0, buffer.data(), &length) != FALSE)
                {
                    imagePath.assign(buffer.data(), length);
                    break;
                }
                if (::GetLastError() != ERROR_INSUFFICIENT_BUFFER)
                {
                    break;
                }
                buffer.resize(buffer.size() * 2, L'\0');
            }
            ::CloseHandle(process);
            return imagePath;
        }

        // ProcessMatchesOwner 作用：判断进程是否匹配一个占用者规则。
        // 规则："*\名称" 匹配任意目录；裸文件名只匹配映像位于主程序目录的进程（读不到路径时按匹配处理，偏保守）。
        bool ProcessMatchesOwner(const ProbeContext& context, const ProcessInfo& process, const std::wstring& rule)
        {
            // anyDirectory / fileName：规则是否不限目录，以及要比较的映像文件名。
            const bool anyDirectory = StartsWithNoCase(rule, L"*\\");
            const std::wstring fileName = anyDirectory ? rule.substr(2) : rule;
            if (fileName.empty() || !SameLocation(process.imageName, fileName))
            {
                return false;
            }
            if (anyDirectory || process.imagePath.empty())
            {
                return true;
            }
            return SameLocation(ParentDirectory(process.imagePath), context.locate.exeDir);
        }

        // CertificateSpec：证书模板 "CurrentUser\<存储>\<字段>=<值>" 或 "LocalMachine\<存储>\<字段>=<值>" 的解析结果。
        struct CertificateSpec
        {
            std::wstring storeName;     // storeName：存储名（My / Root / TrustedPublisher），原样取自清单。
            bool friendlyName = false;  // friendlyName：按友好名匹配为 true，按主题匹配为 false。
            std::wstring valuePattern;  // valuePattern：要匹配的值，可以 * 结尾。
            bool machine = false;       // machine：是否为本机（LocalMachine）存储；本机存储只用于构建脚本导入的驱动测试证书。
        };

        // ParseCertificateSpec 作用：解析证书模板。
        // 传入：text 为模板；spec 为输出。传出：格式正确返回 true。
        bool ParseCertificateSpec(const std::wstring& text, CertificateSpec* spec)
        {
            // 接受当前用户存储与本机存储两种前缀；其余一律拒绝。
            const std::wstring_view userPrefix = L"CurrentUser\\";
            const std::wstring_view machinePrefix = L"LocalMachine\\";
            // prefixLength：识别出的前缀长度，用于截出“存储\字段=值”部分。
            std::size_t prefixLength = 0;
            if (StartsWithNoCase(text, userPrefix))
            {
                prefixLength = userPrefix.size();
                spec->machine = false;
            }
            else if (StartsWithNoCase(text, machinePrefix))
            {
                prefixLength = machinePrefix.size();
                spec->machine = true;
            }
            else
            {
                return false;
            }
            const std::wstring rest = text.substr(prefixLength);
            const std::size_t slash = rest.find(L'\\');
            if (slash == std::wstring::npos || slash == 0)
            {
                return false;
            }
            // 第一个等号分隔字段与值，值里可以再含等号。
            const std::wstring fieldPart = rest.substr(slash + 1);
            const std::size_t equal = fieldPart.find(L'=');
            if (equal == std::wstring::npos || equal == 0 || equal + 1 >= fieldPart.size())
            {
                return false;
            }
            const std::wstring field = fieldPart.substr(0, equal);
            if (SameLocation(field, L"friendlyname"))
            {
                spec->friendlyName = true;
            }
            else if (SameLocation(field, L"subject"))
            {
                spec->friendlyName = false;
            }
            else
            {
                return false;
            }
            spec->storeName = rest.substr(0, slash);
            spec->valuePattern = fieldPart.substr(equal + 1);
            return true;
        }

        // CertificateKeyIsUserSoftware 作用：判断证书的私钥是否位于当前用户的微软软件密钥提供程序里。
        // 说明：KSword 用 New-SelfSignedCertificate / Import-PfxCertificate 生成或导入证书，私钥只会在当前用户的软件提供程序里；
        //       私钥在机器密钥集、智能卡或 TPM 提供程序上的同名证书不是 KSword 写入的，删除它会连带删掉别处的密钥。
        // 传入：certificate 为证书上下文。传出：没有私钥信息（例如受信任根存储里的副本）或私钥是当前用户软件私钥时返回 true。
        bool CertificateKeyIsUserSoftware(PCCERT_CONTEXT certificate)
        {
            // bytes：CRYPT_KEY_PROV_INFO 属性字节数；没有该属性说明证书不带私钥信息。
            DWORD bytes = 0;
            if (::CertGetCertificateContextProperty(certificate, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &bytes) == FALSE)
            {
                return ::GetLastError() == static_cast<DWORD>(CRYPT_E_NOT_FOUND);
            }
            if (bytes < sizeof(CRYPT_KEY_PROV_INFO))
            {
                return false;
            }
            std::vector<BYTE> buffer(bytes, 0);
            if (::CertGetCertificateContextProperty(certificate, CERT_KEY_PROV_INFO_PROP_ID, buffer.data(), &bytes) == FALSE)
            {
                return false;
            }
            const CRYPT_KEY_PROV_INFO* info = reinterpret_cast<const CRYPT_KEY_PROV_INFO*>(buffer.data());
            if ((info->dwFlags & static_cast<DWORD>(CRYPT_MACHINE_KEYSET)) != 0 || info->pwszProvName == nullptr)
            {
                return false;
            }
            // providers：当前用户软件私钥可能所在的微软提供程序。
            const wchar_t* const providers[] = {
                MS_KEY_STORAGE_PROVIDER,
                MS_ENHANCED_PROV_W,
                MS_STRONG_PROV_W,
                MS_DEF_PROV_W,
                MS_ENH_RSA_AES_PROV_W,
                MS_DEF_RSA_SCHANNEL_PROV_W,
            };
            for (const wchar_t* provider : providers)
            {
                if (::_wcsicmp(info->pwszProvName, provider) == 0)
                {
                    return true;
                }
            }
            return false;
        }

        // CertificateFriendlyName 作用：读证书友好名属性；没有时返回空串。
        std::wstring CertificateFriendlyName(PCCERT_CONTEXT certificate)
        {
            // bytes：属性字节数（含结尾空字符）。
            DWORD bytes = 0;
            if (::CertGetCertificateContextProperty(certificate, CERT_FRIENDLY_NAME_PROP_ID, nullptr, &bytes) == FALSE
                || bytes < sizeof(wchar_t))
            {
                return std::wstring();
            }
            std::vector<wchar_t> buffer(bytes / sizeof(wchar_t) + 1, L'\0');
            if (::CertGetCertificateContextProperty(certificate, CERT_FRIENDLY_NAME_PROP_ID, buffer.data(), &bytes) == FALSE)
            {
                return std::wstring();
            }
            return std::wstring(buffer.data());
        }

        // CertificateSubject 作用：把证书主题转成 X.500 文本（如 CN=Ksword HTTPS Root CA）。
        std::wstring CertificateSubject(PCCERT_CONTEXT certificate)
        {
            if (certificate->pCertInfo == nullptr)
            {
                return std::wstring();
            }
            // length：所需字符数（含结尾空字符）。
            const DWORD length = ::CertNameToStrW(X509_ASN_ENCODING, &certificate->pCertInfo->Subject,
                CERT_X500_NAME_STR, nullptr, 0);
            if (length <= 1)
            {
                return std::wstring();
            }
            std::vector<wchar_t> buffer(length, L'\0');
            ::CertNameToStrW(X509_ASN_ENCODING, &certificate->pCertInfo->Subject, CERT_X500_NAME_STR,
                buffer.data(), length);
            return std::wstring(buffer.data());
        }

        // CertificateThumbprint 作用：取证书 SHA-1 指纹的 40 位大写十六进制文本；失败返回空串。
        std::wstring CertificateThumbprint(PCCERT_CONTEXT certificate)
        {
            // hash / hashBytes：指纹字节与长度。
            BYTE hash[kSha1Bytes] = {};
            DWORD hashBytes = kSha1Bytes;
            if (::CertGetCertificateContextProperty(certificate, CERT_SHA1_HASH_PROP_ID, hash, &hashBytes) == FALSE
                || hashBytes != kSha1Bytes)
            {
                return std::wstring();
            }
            // hexDigits：十六进制字符表。
            constexpr wchar_t hexDigits[] = L"0123456789ABCDEF";
            std::wstring text;
            text.reserve(static_cast<std::size_t>(kSha1Bytes) * 2);
            for (DWORD index = 0; index < kSha1Bytes; ++index)
            {
                text.push_back(hexDigits[(hash[index] >> 4) & 0x0F]);
                text.push_back(hexDigits[hash[index] & 0x0F]);
            }
            return text;
        }

        // WildcardSuffix 作用：值模式以 * 结尾时，返回候选值去掉固定前缀后的部分（作名称后缀，例如叶证书主机名）。
        std::wstring WildcardSuffix(const std::wstring& pattern, const std::wstring& candidate)
        {
            if (pattern.empty() || pattern.back() != L'*')
            {
                return std::wstring();
            }
            // fixedLength：* 之前的固定前缀长度。
            const std::size_t fixedLength = pattern.size() - 1;
            if (candidate.size() <= fixedLength)
            {
                return std::wstring();
            }
            return candidate.substr(fixedLength);
        }

        // IsTaskNotFound 作用：判断任务计划程序返回值是否表示“文件夹或任务不存在”。
        bool IsTaskNotFound(HRESULT result)
        {
            return result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)
                || result == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND);
        }

        // ProbeTaskPath 作用：检查任务计划程序里的一个路径：先按任务查，不是任务再按文件夹查。
        // 传入：service 为已连接的服务；parent 为父文件夹；leaf 为任务名或文件夹名；item 为输出。
        // 传出：找到返回 true；不存在返回 false；读取失败返回 true 且 item->errorCode 非 0。
        bool ProbeTaskPath(ITaskService* service, const std::wstring& parent, const std::wstring& leaf, ProbeItem* item)
        {
            item->location = JoinLocation(parent, leaf);
            item->sizeBytes = -1;
            // folder：父文件夹。
            const ks::autostart::com_support::ScopedBstr folderPath(parent.c_str());
            ComPtr<ITaskFolder> folder;
            HRESULT result = service->GetFolder(folderPath.get(), &folder);
            if (IsTaskNotFound(result))
            {
                return false;
            }
            if (FAILED(result) || !folder)
            {
                item->errorCode = static_cast<std::uint32_t>(FAILED(result) ? result : E_POINTER);
                return true;
            }
            // 先按任务名查。
            const ks::autostart::com_support::ScopedBstr taskName(leaf.c_str());
            ComPtr<IRegisteredTask> task;
            result = folder->GetTask(taskName.get(), &task);
            if (SUCCEEDED(result) && task)
            {
                return true;
            }
            if (!IsTaskNotFound(result))
            {
                item->errorCode = static_cast<std::uint32_t>(FAILED(result) ? result : E_POINTER);
                return true;
            }
            // 不是任务：按文件夹查（例如 \KSword 本身）。
            const ks::autostart::com_support::ScopedBstr fullPath(item->location.c_str());
            ComPtr<ITaskFolder> subFolder;
            result = service->GetFolder(fullPath.get(), &subFolder);
            if (IsTaskNotFound(result))
            {
                return false;
            }
            if (FAILED(result) || !subFolder)
            {
                item->errorCode = static_cast<std::uint32_t>(FAILED(result) ? result : E_POINTER);
            }
            return true;
        }

        // EnumerateTaskMatches 作用：列出父文件夹里名称匹配模式的任务（含隐藏任务）。
        // 传入：service；tmpl 为带通配模板；matches 为输出；errorOut 为读取失败的错误码。
        // 传出：文件夹可读（含不存在）返回 true；失败返回 false。
        bool EnumerateTaskMatches(ITaskService* service, const LocationTemplate& tmpl,
            std::vector<ProbeItem>* matches, std::uint32_t* errorOut)
        {
            const ks::autostart::com_support::ScopedBstr folderPath(tmpl.parent.c_str());
            ComPtr<ITaskFolder> folder;
            HRESULT result = service->GetFolder(folderPath.get(), &folder);
            if (IsTaskNotFound(result))
            {
                return true;
            }
            if (FAILED(result) || !folder)
            {
                *errorOut = static_cast<std::uint32_t>(FAILED(result) ? result : E_POINTER);
                return false;
            }
            // tasks / count：文件夹里的任务集合与个数。
            ComPtr<IRegisteredTaskCollection> tasks;
            result = folder->GetTasks(TASK_ENUM_HIDDEN, &tasks);
            LONG count = 0;
            if (SUCCEEDED(result) && tasks)
            {
                result = tasks->get_Count(&count);
            }
            if (FAILED(result) || !tasks)
            {
                *errorOut = static_cast<std::uint32_t>(FAILED(result) ? result : E_POINTER);
                return false;
            }
            // 集合下标从 1 开始。
            for (LONG index = 1; index <= count; ++index)
            {
                VARIANT position;
                ::VariantInit(&position);
                position.vt = VT_I4;
                position.lVal = index;
                ComPtr<IRegisteredTask> task;
                if (FAILED(tasks->get_Item(position, &task)) || !task)
                {
                    continue;
                }
                // rawName：任务名 BSTR，用后释放。
                BSTR rawName = nullptr;
                if (FAILED(task->get_Name(&rawName)) || rawName == nullptr)
                {
                    continue;
                }
                const std::wstring name(rawName);
                ::SysFreeString(rawName);
                if (MatchLeaf(tmpl.leaf, name, nullptr))
                {
                    ProbeItem item;
                    item.location = JoinLocation(tmpl.parent, name);
                    item.sizeBytes = -1;
                    matches->push_back(std::move(item));
                }
            }
            return true;
        }
    }

    std::vector<ProcessInfo> SnapshotProcesses()
    {
        // processes：快照结果。
        std::vector<ProcessInfo> processes;
        const HANDLE snapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE)
        {
            return processes;
        }
        // entry：快照迭代项。
        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        if (::Process32FirstW(snapshot, &entry) != FALSE)
        {
            do
            {
                ProcessInfo info;
                info.pid = static_cast<std::uint32_t>(entry.th32ProcessID);
                info.imageName = entry.szExeFile;
                info.imagePath = QueryImagePath(info.pid);
                processes.push_back(std::move(info));
            } while (::Process32NextW(snapshot, &entry) != FALSE);
        }
        ::CloseHandle(snapshot);
        return processes;
    }

    bool IsProcessAlive(std::uint32_t pid)
    {
        if (pid == 0)
        {
            return false;
        }
        const HANDLE process = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (process == nullptr)
        {
            // ERROR_INVALID_PARAMETER 表示没有这个进程；其它错误（多半是权限）按存活处理。
            return ::GetLastError() != ERROR_INVALID_PARAMETER;
        }
        // exitCode：仍在运行时为 STILL_ACTIVE。
        DWORD exitCode = 0;
        const BOOL queried = ::GetExitCodeProcess(process, &exitCode);
        ::CloseHandle(process);
        return queried == FALSE || exitCode == STILL_ACTIVE;
    }

    bool FindOwnerProcess(const ProbeContext& context, const wchar_t* ownerProcesses, ProcessInfo* found)
    {
        // 逐条规则在快照里找（跳过本进程）。
        for (const std::wstring& rule : SplitList(ownerProcesses))
        {
            for (const ProcessInfo& process : context.processes)
            {
                if (process.pid == context.selfPid || !ProcessMatchesOwner(context, process, rule))
                {
                    continue;
                }
                if (found != nullptr)
                {
                    *found = process;
                }
                return true;
            }
        }
        return false;
    }

    bool FindProcessUnderDirectory(const ProbeContext& context, const std::wstring& directory, ProcessInfo* found)
    {
        if (directory.empty())
        {
            return false;
        }
        // 只有读到完整映像路径的进程才能判断目录。
        for (const ProcessInfo& process : context.processes)
        {
            if (process.pid == context.selfPid || process.imagePath.empty())
            {
                continue;
            }
            if (IsStrictlyUnder(process.imagePath, directory))
            {
                if (found != nullptr)
                {
                    *found = process;
                }
                return true;
            }
        }
        return false;
    }

    TriState IsLoadedByDwm(const ProbeContext& context, const std::wstring& directory)
    {
        if (directory.empty())
        {
            return TriState::No;
        }
        // unknown：有 dwm.exe 的模块列表取不到（多半无权限）。
        bool unknown = false;
        for (const ProcessInfo& process : context.processes)
        {
            if (!SameLocation(process.imageName, L"dwm.exe"))
            {
                continue;
            }
            // snapshot：模块快照；ERROR_BAD_LENGTH 时按文档重试。
            HANDLE snapshot = INVALID_HANDLE_VALUE;
            for (int attempt = 0; attempt < 3; ++attempt)
            {
                snapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, process.pid);
                if (snapshot != INVALID_HANDLE_VALUE || ::GetLastError() != ERROR_BAD_LENGTH)
                {
                    break;
                }
            }
            if (snapshot == INVALID_HANDLE_VALUE)
            {
                unknown = true;
                continue;
            }
            // loaded：是否有模块位于该目录下。
            bool loaded = false;
            MODULEENTRY32W module{};
            module.dwSize = sizeof(module);
            if (::Module32FirstW(snapshot, &module) != FALSE)
            {
                do
                {
                    if (IsStrictlyUnder(module.szExePath, directory))
                    {
                        loaded = true;
                        break;
                    }
                } while (::Module32NextW(snapshot, &module) != FALSE);
            }
            ::CloseHandle(snapshot);
            if (loaded)
            {
                return TriState::Yes;
            }
        }
        return unknown ? TriState::Unknown : TriState::No;
    }

    std::vector<EntryInstance> ProbeServiceEntry(const ProbeContext& context, const EntryDef& entry)
    {
        // items：存在或读取失败的服务（汇总一行）。
        std::vector<ProbeItem> items;
        for (const std::wstring& serviceName : NoneRootLeaves(context, entry))
        {
            ProbeItem item;
            item.location = serviceName;
            item.sizeBytes = -1;
            // status / errorCode：只读查询结果；服务不存在即未发现。
            ks::service::ServiceStatus status;
            std::uint32_t errorCode = 0;
            if (!ks::service::QueryServiceStatus(serviceName, &status, nullptr, &errorCode))
            {
                if (errorCode == static_cast<std::uint32_t>(ERROR_SERVICE_DOES_NOT_EXIST))
                {
                    continue;
                }
                item.errorCode = errorCode != 0 ? errorCode : static_cast<std::uint32_t>(ERROR_GEN_FAILURE);
            }
            if (!ContainsItem(items, item.location))
            {
                items.push_back(std::move(item));
            }
        }
        return MakeAggregate(std::move(items), UnitKind::Service, Root::None, std::wstring());
    }

    std::vector<EntryInstance> ProbeCertificateEntry(const ProbeContext& context, const EntryDef& entry)
    {
        // instances：每张证书一行；存储打不开时一行“无法读取”。
        std::vector<EntryInstance> instances;
        for (const std::wstring& specText : NoneRootLeaves(context, entry))
        {
            CertificateSpec spec;
            if (!ParseCertificateSpec(specText, &spec))
            {
                continue;
            }
            // storeLocation：规范位置的存储前缀 CurrentUser\<存储> 或 LocalMachine\<存储>。
            const std::wstring storeLocation = (spec.machine ? L"LocalMachine\\" : L"CurrentUser\\") + spec.storeName;
            // physicalName：物理存储 "<存储>\.Default"。当前用户的逻辑存储 Root 还会列出本机（LocalMachine）的
            // 受信任根证书，那些不是 KSword 以当前用户写入的，不能出现在当前用户的行里，更不能被按指纹删掉；
            // 本机存储由清单单独写成 LocalMachine 模板，检查的也只是本机自己的 .Default 物理存储。
            const std::wstring physicalName = spec.storeName + L"\\.Default";
            // storeLocationFlag：当前用户或本机系统存储位置标志。
            const DWORD storeLocationFlag = spec.machine
                ? static_cast<DWORD>(CERT_SYSTEM_STORE_LOCAL_MACHINE)
                : static_cast<DWORD>(CERT_SYSTEM_STORE_CURRENT_USER);
            // store：只读、只开已有的物理存储（本机存储只读打开不需要管理员）。
            const HCERTSTORE store = ::CertOpenStore(CERT_STORE_PROV_PHYSICAL_W, 0, 0,
                storeLocationFlag | static_cast<DWORD>(CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG),
                physicalName.c_str());
            if (store == nullptr)
            {
                const DWORD error = ::GetLastError();
                if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND)
                {
                    ProbeItem errorItem;
                    errorItem.location = storeLocation;
                    errorItem.errorCode = static_cast<std::uint32_t>(error);
                    AddKeyedInstance(&instances, errorItem, UnitKind::Certificate, Root::None, std::wstring());
                }
                continue;
            }
            // 逐张比对友好名或主题；CertEnumCertificatesInStore 会释放上一张，循环走完不需另外释放。
            PCCERT_CONTEXT certificate = nullptr;
            while ((certificate = ::CertEnumCertificatesInStore(store, certificate)) != nullptr)
            {
                const std::wstring candidate = spec.friendlyName
                    ? CertificateFriendlyName(certificate)
                    : CertificateSubject(certificate);
                if (candidate.empty() || !MatchLeaf(spec.valuePattern, candidate, nullptr))
                {
                    continue;
                }
                // 名称相同但私钥在机器密钥集或智能卡、TPM 等提供程序上的证书不是 KSword 生成的，不列出。
                if (!CertificateKeyIsUserSoftware(certificate))
                {
                    continue;
                }
                const std::wstring thumbprint = CertificateThumbprint(certificate);
                if (thumbprint.empty())
                {
                    continue;
                }
                ProbeItem item;
                item.location = storeLocation + L"\\" + thumbprint;
                item.sizeBytes = static_cast<std::int64_t>(certificate->cbCertEncoded);
                AddKeyedInstance(&instances, item, UnitKind::Certificate, Root::None,
                    WildcardSuffix(spec.valuePattern, candidate));
            }
            ::CertCloseStore(store, 0);
        }
        return instances;
    }

    std::vector<EntryInstance> ProbeEtwSessionEntry(const ProbeContext& context, const EntryDef& entry)
    {
        // instances：每个匹配的会话一行。
        std::vector<EntryInstance> instances;
        const std::vector<std::wstring> patterns = NoneRootLeaves(context, entry);
        if (patterns.empty())
        {
            return instances;
        }
        // propertyBytes：每个属性块的总字节数（结构 + 会话名 + 日志文件名）。
        const std::size_t propertyBytes = sizeof(EVENT_TRACE_PROPERTIES) + 2 * kEtwNameChars * sizeof(wchar_t);
        std::vector<std::vector<BYTE>> buffers(kMaxEtwSessions, std::vector<BYTE>(propertyBytes, 0));
        std::vector<PEVENT_TRACE_PROPERTIES> properties(kMaxEtwSessions, nullptr);
        for (std::size_t index = 0; index < buffers.size(); ++index)
        {
            PEVENT_TRACE_PROPERTIES block = reinterpret_cast<PEVENT_TRACE_PROPERTIES>(buffers[index].data());
            block->Wnode.BufferSize = static_cast<ULONG>(propertyBytes);
            block->LoggerNameOffset = static_cast<ULONG>(sizeof(EVENT_TRACE_PROPERTIES));
            block->LogFileNameOffset = static_cast<ULONG>(sizeof(EVENT_TRACE_PROPERTIES) + kEtwNameChars * sizeof(wchar_t));
            properties[index] = block;
        }
        // loggerCount / status：查询结果；ERROR_MORE_DATA 表示会话多于 64 个，只看前 64 个。
        ULONG loggerCount = 0;
        const ULONG status = ::QueryAllTracesW(properties.data(), kMaxEtwSessions, &loggerCount);
        if (status != ERROR_SUCCESS && status != ERROR_MORE_DATA)
        {
            // 被拒绝或其它失败：整条目一行“无法读取”。
            ProbeItem errorItem;
            errorItem.location = patterns.front();
            errorItem.errorCode = static_cast<std::uint32_t>(status);
            std::vector<ProbeItem> errorItems;
            errorItems.push_back(std::move(errorItem));
            return MakeAggregate(std::move(errorItems), UnitKind::EtwSession, Root::None, std::wstring());
        }
        const ULONG inspected = loggerCount < kMaxEtwSessions ? loggerCount : kMaxEtwSessions;
        for (ULONG index = 0; index < inspected; ++index)
        {
            const PEVENT_TRACE_PROPERTIES block = properties[index];
            const ULONG nameOffset = block->LoggerNameOffset;
            if (nameOffset < sizeof(EVENT_TRACE_PROPERTIES) || nameOffset >= propertyBytes)
            {
                continue;
            }
            // name：会话名，限定在缓冲内取长度。
            const wchar_t* rawName = reinterpret_cast<const wchar_t*>(buffers[index].data() + nameOffset);
            const std::size_t maxChars = (propertyBytes - nameOffset) / sizeof(wchar_t);
            const std::wstring name(rawName, ::wcsnlen(rawName, maxChars));
            if (name.empty())
            {
                continue;
            }
            // 第一个匹配的模式决定 {PID} 捕获。
            for (const std::wstring& pattern : patterns)
            {
                std::uint32_t pid = 0;
                if (!MatchLeaf(pattern, name, &pid))
                {
                    continue;
                }
                ProbeItem item;
                item.location = name;
                item.pidInName = pid;
                item.sizeBytes = -1;
                AddKeyedInstance(&instances, item, UnitKind::EtwSession, Root::None, std::wstring());
                break;
            }
        }
        return instances;
    }

    std::vector<EntryInstance> ProbeScheduledTaskEntry(const ProbeContext& context, const EntryDef& entry)
    {
        // templates：只取任务计划程序路径模板。
        std::vector<LocationTemplate> templates;
        for (const LocationTemplate& tmpl : ResolveTemplates(context.locate, entry))
        {
            if (tmpl.root == Root::TaskScheduler)
            {
                templates.push_back(tmpl);
            }
        }
        if (templates.empty())
        {
            return {};
        }
        // apartment：本线程 COM 套间（RPC_E_CHANGED_MODE 时沿用现有套间且不配对反初始化）。
        const ks::autostart::com_support::ScopedComApartment apartment;
        // service：从 System32 的 taskschd.dll 直接创建并连接本机服务。
        ComPtr<ITaskService> service;
        HRESULT result = ks::autostart::com_support::CreateSystemTaskService(service.ReleaseAndGetAddressOf());
        if (SUCCEEDED(result) && service)
        {
            VARIANT emptyValue;
            ::VariantInit(&emptyValue);
            result = service->Connect(emptyValue, emptyValue, emptyValue, emptyValue);
        }
        if (FAILED(result) || !service)
        {
            // 服务不可用：整条目一行“无法读取”。
            ProbeItem errorItem;
            errorItem.location = JoinLocation(templates.front().parent, templates.front().leaf);
            errorItem.errorCode = static_cast<std::uint32_t>(FAILED(result) ? result : E_POINTER);
            std::vector<ProbeItem> errorItems;
            errorItems.push_back(std::move(errorItem));
            return MakeAggregate(std::move(errorItems), UnitKind::ScheduledTask, Root::TaskScheduler, std::wstring());
        }

        // aggregateItems：不带通配模板的结果（汇总一行）；keyed：带通配模板每个任务一行。
        std::vector<ProbeItem> aggregateItems;
        std::vector<EntryInstance> keyed;
        for (const LocationTemplate& tmpl : templates)
        {
            if (!tmpl.wildcard)
            {
                ProbeItem item;
                if (ProbeTaskPath(service.Get(), tmpl.parent, tmpl.leaf, &item) && !ContainsItem(aggregateItems, item.location))
                {
                    aggregateItems.push_back(std::move(item));
                }
                continue;
            }
            std::vector<ProbeItem> matches;
            std::uint32_t enumerateError = 0;
            if (!EnumerateTaskMatches(service.Get(), tmpl, &matches, &enumerateError))
            {
                ProbeItem errorItem;
                errorItem.location = JoinLocation(tmpl.parent, tmpl.leaf);
                errorItem.errorCode = enumerateError;
                AddKeyedInstance(&keyed, errorItem, UnitKind::ScheduledTask, Root::TaskScheduler, std::wstring());
                continue;
            }
            for (const ProbeItem& match : matches)
            {
                AddKeyedInstance(&keyed, match, UnitKind::ScheduledTask, Root::TaskScheduler, std::wstring());
            }
        }
        // 汇总行在前，逐个实例在后。
        // instances：最终返回的实例列表（与上面的 HRESULT result 区分命名）。
        std::vector<EntryInstance> instances = MakeAggregate(std::move(aggregateItems), UnitKind::ScheduledTask,
            Root::TaskScheduler, std::wstring());
        for (EntryInstance& instance : keyed)
        {
            instances.push_back(std::move(instance));
        }
        return instances;
    }

    std::vector<EntryInstance> ProbeFirewallEntry(const ProbeContext& context, const EntryDef& entry)
    {
        // groups：要筛选的规则分组名。
        const std::vector<std::wstring> groups = NoneRootLeaves(context, entry);
        if (groups.empty())
        {
            return {};
        }
        // rules：枚举全部防火墙规则（函数自己初始化 COM）。
        const ks::r3::network::FirewallEnumerationResult rules = ks::r3::network::EnumerateFirewallRules();
        std::vector<ProbeItem> items;
        if (!rules.success)
        {
            ProbeItem errorItem;
            errorItem.location = groups.front();
            errorItem.errorCode = rules.hresult != 0 ? rules.hresult : static_cast<std::uint32_t>(E_FAIL);
            items.push_back(std::move(errorItem));
            return MakeAggregate(std::move(items), UnitKind::FirewallRule, Root::None, groups.front());
        }
        // 分组相同（不区分大小写）的规则汇总一行，子项为规则名。
        for (const ks::r3::network::FirewallRuleEntry& rule : rules.entries)
        {
            for (const std::wstring& group : groups)
            {
                if (rule.name.empty() || !SameLocation(rule.grouping, group))
                {
                    continue;
                }
                if (!ContainsItem(items, rule.name))
                {
                    ProbeItem item;
                    item.location = rule.name;
                    item.sizeBytes = -1;
                    items.push_back(std::move(item));
                }
                break;
            }
        }
        return MakeAggregate(std::move(items), UnitKind::FirewallRule, Root::None, groups.front());
    }

    std::vector<EntryInstance> ProbeSystemValueEntry(const ProbeContext& context, const EntryDef& entry)
    {
        // 系统值只给一个“存在”实例，是否列出由附加判定（测试签名位）决定。
        std::vector<ProbeItem> items;
        for (const std::wstring& valueName : NoneRootLeaves(context, entry))
        {
            if (ContainsItem(items, valueName))
            {
                continue;
            }
            ProbeItem item;
            item.location = valueName;
            item.sizeBytes = -1;
            items.push_back(std::move(item));
        }
        return MakeAggregate(std::move(items), UnitKind::SystemValue, Root::None, std::wstring());
    }
}
