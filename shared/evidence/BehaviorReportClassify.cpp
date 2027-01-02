#include "BehaviorReportClassify.h"

#include <array>
#include <cstddef>

// ============================================================
// BehaviorReportClassify.cpp
// 作用：BehaviorReportClassify.h 中操作类、关注程度与卷内路径的实现
//       （地址范围、主机名、进程关系、协议记录在 BehaviorReportClassifyNetwork.cpp）。
// 原则：
// - 操作类只按完整词或完整事件名查表，绝不做子串猜测（子串会把 ThreadStart 判成读取）；
// - 关注程度只决定报告里默认显示还是折叠，原始记录仍然全部保留在 JSON 里；
// - 所有比较只折叠 ASCII 大小写，不依赖区域设置。
// ============================================================

namespace ksword::evidence::report
{
namespace
{
    // KeyClass：完整键 → 操作类的查表项。
    struct KeyClass
    {
        std::string_view key;  // 完整键（小写比较）。
        OperationClass value;  // 对应操作类。
    };

    // LowerAscii：单个字符的 ASCII 小写形式；非 ASCII 字节原样返回。
    char LowerAscii(char character)
    {
        return (character >= 'A' && character <= 'Z') ? static_cast<char>(character - 'A' + 'a') : character;
    }

    // ToLowerAscii：整个字符串的 ASCII 小写副本。
    std::string ToLowerAscii(std::string_view text)
    {
        std::string result(text); // 结果副本。
        for (auto& character : result)
        {
            character = LowerAscii(character);
        }
        return result;
    }

    // EqualsNoCase：两个文本是否相等（忽略 ASCII 大小写）。
    bool EqualsNoCase(std::string_view left, std::string_view right)
    {
        if (left.size() != right.size())
        {
            return false;
        }
        for (std::size_t index = 0; index < left.size(); ++index)
        {
            if (LowerAscii(left[index]) != LowerAscii(right[index]))
            {
                return false;
            }
        }
        return true;
    }

    // StartsWithNoCase：text 是否以 prefix 开头（忽略 ASCII 大小写）。
    bool StartsWithNoCase(std::string_view text, std::string_view prefix)
    {
        return text.size() >= prefix.size() && EqualsNoCase(text.substr(0, prefix.size()), prefix);
    }

    // EndsWithNoCase：text 是否以 suffix 结尾（忽略 ASCII 大小写）。
    bool EndsWithNoCase(std::string_view text, std::string_view suffix)
    {
        return text.size() >= suffix.size() && EqualsNoCase(text.substr(text.size() - suffix.size()), suffix);
    }

    // ContainsNoCase：text 是否包含 needle（忽略 ASCII 大小写）；needle 为空时返回 false。
    bool ContainsNoCase(std::string_view text, std::string_view needle)
    {
        if (needle.empty() || text.size() < needle.size())
        {
            return false;
        }
        for (std::size_t start = 0; start + needle.size() <= text.size(); ++start)
        {
            if (EqualsNoCase(text.substr(start, needle.size()), needle))
            {
                return true;
            }
        }
        return false;
    }

    // Find：在查表项里按完整键（忽略大小写）查找；找到时写入 out 并返回 true。
    template<std::size_t N>
    bool Find(const std::array<KeyClass, N>& table, std::string_view key, OperationClass& out)
    {
        for (const auto& item : table)
        {
            if (EqualsNoCase(item.key, key))
            {
                out = item.value;
                return true;
            }
        }
        return false;
    }

    // Lookup：Find 的简写；找不到返回 fallback。
    template<std::size_t N>
    OperationClass Lookup(const std::array<KeyClass, N>& table, std::string_view key, OperationClass fallback)
    {
        OperationClass value = fallback; // 查表结果。
        Find(table, key, value);
        return value;
    }

    // kFileEvents：ETW 文件事件名（file.etw/后缀）。Create 是打开或新建，只有 CreateNewFile 确定是新建。
    constexpr std::array<KeyClass, 24> kFileEvents{{
        {"Create", OperationClass::Open},
        {"CreateNewFile", OperationClass::Create},
        {"Read", OperationClass::Read},
        {"Write", OperationClass::Write},
        {"Cleanup", OperationClass::Close},
        {"Close", OperationClass::Close},
        {"QueryInformation", OperationClass::Query},
        {"QueryEA", OperationClass::Query},
        {"QuerySecurity", OperationClass::Query},
        {"QueryVolumeInformation", OperationClass::Query},
        {"DirEnum", OperationClass::Enumerate},
        {"DirNotify", OperationClass::Query},
        {"SetInformation", OperationClass::Write},
        {"SetEA", OperationClass::Write},
        {"SetSecurity", OperationClass::Write},
        {"Flush", OperationClass::Write},
        {"FlushBuffers", OperationClass::Write},
        {"Rename", OperationClass::Rename},
        {"RenamePath", OperationClass::Rename},
        {"Delete", OperationClass::Delete},
        {"DeletePath", OperationClass::Delete},
        {"SetDelete", OperationClass::Delete},
        {"FSCTL", OperationClass::Control},
        {"OperationEnd", OperationClass::Other}}};

    // kRegistryEvents：ETW 注册表事件名（registry.etw/后缀）。CreateKey 是打开或新建键，按新建计。
    constexpr std::array<KeyClass, 17> kRegistryEvents{{
        {"CreateKey", OperationClass::Create},
        {"OpenKey", OperationClass::Open},
        {"QueryKey", OperationClass::Query},
        {"QueryValueKey", OperationClass::Query},
        {"QueryMultipleValueKey", OperationClass::Query},
        {"QuerySecurityKey", OperationClass::Query},
        {"EnumerateKey", OperationClass::Enumerate},
        {"EnumerateValueKey", OperationClass::Enumerate},
        {"SetValueKey", OperationClass::Write},
        {"SetInformationKey", OperationClass::Write},
        {"SetSecurityKey", OperationClass::Write},
        {"DeleteKey", OperationClass::Delete},
        {"DeleteValueKey", OperationClass::Delete},
        {"RenameKey", OperationClass::Rename},
        {"CloseKey", OperationClass::Close},
        {"FlushKey", OperationClass::Other},
        {"KcbDelete", OperationClass::Other}}};

    // kApiFamilies：API 监控分类键（与 ApiMonitorClue 的 family 一一对应）。
    constexpr std::array<KeyClass, 44> kApiFamilies{{
        {"file-open", OperationClass::Open},
        {"file-write", OperationClass::Write},
        {"file-copy", OperationClass::Copy},
        {"registry-query", OperationClass::Query},
        {"registry-write", OperationClass::Write},
        {"network-request", OperationClass::Request},
        {"network-name-query", OperationClass::Dns},
        {"network-session", OperationClass::Connect},
        {"process-start", OperationClass::Start},
        {"process-query", OperationClass::Query},
        {"process-enumeration", OperationClass::Enumerate},
        {"module-load", OperationClass::Load},
        {"module-query", OperationClass::Query},
        {"service-control", OperationClass::Control},
        {"memory-write", OperationClass::Write},
        {"memory-read", OperationClass::Read},
        {"memory-allocation", OperationClass::Allocate},
        {"memory-free-request", OperationClass::Free},
        {"memory-protection", OperationClass::Protect},
        {"memory-unmap-request", OperationClass::Unmap},
        {"section-map", OperationClass::Map},
        {"thread-create", OperationClass::Create},
        {"thread-context", OperationClass::Context},
        {"context-read", OperationClass::Context},
        {"context-restore-request", OperationClass::Context},
        {"thread-resume", OperationClass::SuspendResume},
        {"thread-suspend", OperationClass::SuspendResume},
        {"apc-queue", OperationClass::Apc},
        {"window-hook", OperationClass::Hook},
        {"window-hook-remove", OperationClass::Hook},
        {"system-query", OperationClass::Query},
        {"callback-entry", OperationClass::Other},
        {"file-delete", OperationClass::Delete},
        {"file-rename", OperationClass::Rename},
        {"registry-create", OperationClass::Create},
        {"registry-delete", OperationClass::Delete},
        {"network-connect", OperationClass::Connect},
        {"network-download", OperationClass::Request},
        {"process-shell-execute", OperationClass::Start},
        {"mutex-create", OperationClass::Create},
        {"credential-decrypt", OperationClass::Read},
        {"token-privilege", OperationClass::Control},
        {"com-create", OperationClass::Load},
        {"driver-load", OperationClass::Load}}};

    // kOtherKeys：报告内部使用的其它完整键（内核回调、进程映像等）。
    constexpr std::array<KeyClass, 9> kOtherKeys{{
        {"callback-process-create", OperationClass::Start},
        {"callback-thread-notify", OperationClass::Create},
        {"callback-object-handle", OperationClass::Open},
        {"process-start-image", OperationClass::Start},
        {"created", OperationClass::Start},
        {"process-image", OperationClass::Other},
        {"service-binary", OperationClass::Other},
        {"target-image-now", OperationClass::Other},
        {"file-artifact-sha256", OperationClass::Other}}};

    // ApiPrefixClass：按 API 导出名前缀细分；prefixes 里任一前缀匹配即返回 value。
    struct ApiPrefixClass
    {
        std::array<std::string_view, 5> prefixes; // 导出名前缀（空串表示未使用）。
        OperationClass value;                     // 对应操作类。
    };

    // MatchApiPrefix：按顺序找第一个前缀匹配的细分；找不到返回 Other。
    template<std::size_t N>
    OperationClass MatchApiPrefix(const std::array<ApiPrefixClass, N>& table, std::string_view api)
    {
        for (const auto& item : table)
        {
            for (const auto prefix : item.prefixes)
            {
                if (!prefix.empty() && StartsWithNoCase(api, prefix))
                {
                    return item.value;
                }
            }
        }
        return OperationClass::Other;
    }

    // kFileApis：文件 API 细分（删除、移动、复制先于写入判断）。
    constexpr std::array<ApiPrefixClass, 8> kFileApis{{
        {{"DeleteFile", "NtDeleteFile", "RemoveDirectory", "ZwDeleteFile", ""}, OperationClass::Delete},
        {{"MoveFile", "ReplaceFile", "", "", ""}, OperationClass::Rename},
        {{"CopyFile", "", "", "", ""}, OperationClass::Copy},
        {{"CreateDirectory", "", "", "", ""}, OperationClass::Create},
        {{"WriteFile", "NtWriteFile", "ZwWriteFile", "", ""}, OperationClass::Write},
        {{"ReadFile", "NtReadFile", "ZwReadFile", "", ""}, OperationClass::Read},
        {{"CreateFile", "NtCreateFile", "NtOpenFile", "ZwCreateFile", "OpenFile"}, OperationClass::Open},
        {{"GetFileAttributes", "FindFirstFile", "NtQueryAttributesFile", "", ""}, OperationClass::Query}}};

    // kRegistryApis：注册表 API 细分。
    constexpr std::array<ApiPrefixClass, 8> kRegistryApis{{
        {{"RegDelete", "NtDeleteKey", "NtDeleteValueKey", "SHDeleteKey", "SHDeleteValue"}, OperationClass::Delete},
        {{"RegCreateKey", "NtCreateKey", "ZwCreateKey", "", ""}, OperationClass::Create},
        {{"RegSetValue", "RegSetKeyValue", "NtSetValueKey", "ZwSetValueKey", "SHSetValue"}, OperationClass::Write},
        {{"RegRenameKey", "NtRenameKey", "", "", ""}, OperationClass::Rename},
        {{"RegOpenKey", "NtOpenKey", "ZwOpenKey", "", ""}, OperationClass::Open},
        {{"RegEnum", "NtEnumerate", "ZwEnumerate", "", ""}, OperationClass::Enumerate},
        {{"RegQuery", "RegGetValue", "NtQuery", "ZwQuery", "SHGetValue"}, OperationClass::Query},
        {{"RegCloseKey", "", "", "", ""}, OperationClass::Close}}};

    // kServiceApis：服务 API 细分。
    constexpr std::array<ApiPrefixClass, 7> kServiceApis{{
        {{"CreateService", "", "", "", ""}, OperationClass::Create},
        {{"DeleteService", "", "", "", ""}, OperationClass::Delete},
        {{"StartService", "", "", "", ""}, OperationClass::Start},
        {{"ControlService", "", "", "", ""}, OperationClass::Control},
        {{"ChangeServiceConfig", "", "", "", ""}, OperationClass::Write},
        {{"OpenService", "OpenSCManager", "", "", ""}, OperationClass::Open},
        {{"QueryService", "EnumServices", "EnumDependentServices", "", ""}, OperationClass::Query}}};

    // ClassifyNetworkEvent：ETW 网络事件名按开头的完整词归类（Send*/Recv*/Connect*…）。
    OperationClass ClassifyNetworkEvent(std::string_view event)
    {
        if (StartsWithNoCase(event, "send") || StartsWithNoCase(event, "retransmit"))
        {
            return OperationClass::Send;
        }
        if (StartsWithNoCase(event, "recv") || StartsWithNoCase(event, "receive"))
        {
            return OperationClass::Receive;
        }
        if (StartsWithNoCase(event, "connect") || StartsWithNoCase(event, "accept") || StartsWithNoCase(event, "reconnect"))
        {
            return OperationClass::Connect;
        }
        if (StartsWithNoCase(event, "disconnect"))
        {
            return OperationClass::Close;
        }
        return OperationClass::Other;
    }

    // ClassifyTypedEvent：ETW “类型/事件名” 的归类：先看类型，再看完整事件名。
    OperationClass ClassifyTypedEvent(std::string_view type, std::string_view event)
    {
        // 1) 类型本身已经说明操作的事件。
        if (EqualsNoCase(type, "image.load"))
        {
            return OperationClass::Load;
        }
        if (EqualsNoCase(type, "image.unload"))
        {
            return OperationClass::Unload;
        }
        if (EqualsNoCase(type, "thread.start"))
        {
            return OperationClass::Create;
        }
        if (EqualsNoCase(type, "thread.exit") || EqualsNoCase(type, "process.exit") || EqualsNoCase(type, "process.stop"))
        {
            return OperationClass::Exit;
        }
        if (EqualsNoCase(type, "process.start"))
        {
            return OperationClass::Start;
        }
        // 2) 按完整事件名查表。
        if (EqualsNoCase(type, "file.etw"))
        {
            return Lookup(kFileEvents, event, OperationClass::Other);
        }
        if (EqualsNoCase(type, "registry.etw"))
        {
            return Lookup(kRegistryEvents, event, OperationClass::Other);
        }
        if (EqualsNoCase(type, "network.etw"))
        {
            return ClassifyNetworkEvent(event);
        }
        return OperationClass::Other;
    }

    // ClassifyApiFamily：API 分类键归类；文件、注册表、服务三类再按导出名细分。
    OperationClass ClassifyApiFamily(std::string_view family, std::string_view api)
    {
        const auto byFamily = Lookup(kApiFamilies, family, OperationClass::Other); // 分类默认操作类。
        if (api.empty())
        {
            return byFamily;
        }
        OperationClass byApi = OperationClass::Other; // 导出名细分结果。
        if (StartsWithNoCase(family, "file-"))
        {
            byApi = MatchApiPrefix(kFileApis, api);
        }
        else if (StartsWithNoCase(family, "registry-"))
        {
            byApi = MatchApiPrefix(kRegistryApis, api);
        }
        else if (EqualsNoCase(family, "service-control"))
        {
            byApi = MatchApiPrefix(kServiceApis, api);
        }
        return byApi != OperationClass::Other ? byApi : byFamily;
    }

    // IsHexDigit：是否为十六进制数字。
    bool IsHexDigit(char character)
    {
        return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')
            || (character >= 'A' && character <= 'F');
    }

    // LastComponent：路径最后一段（按 \ 或 / 分隔）。
    std::string_view LastComponent(std::string_view path)
    {
        const auto position = path.find_last_of("\\/"); // 最后一个分隔符。
        return position == std::string_view::npos ? path : path.substr(position + 1);
    }

    // Extension：最后一段的扩展名（不含点，原大小写）；没有扩展名返回空。
    std::string_view Extension(std::string_view path)
    {
        const auto name = LastComponent(path); // 文件名。
        const auto dot = name.find_last_of('.'); // 最后一个点。
        return dot == std::string_view::npos || dot + 1 >= name.size() ? std::string_view() : name.substr(dot + 1);
    }

    // IsModuleLikeExtension：模块与系统资源类扩展名（读取它们通常是加载器或搜索路径探测）。
    bool IsModuleLikeExtension(std::string_view extension)
    {
        constexpr std::array<std::string_view, 9> kModuleExtensions{"dll", "drv", "ocx", "cpl", "nls", "mui", "mun",
            "winmd", "tlb"}; // 模块类扩展名。
        for (const auto item : kModuleExtensions)
        {
            if (EqualsNoCase(extension, item))
            {
                return true;
            }
        }
        return false;
    }

    // IsSystemDirectory：卷内路径（已小写）是否在 Windows 目录下；Windows\Temp 除外（样本常把文件放在那里）。
    bool IsSystemDirectory(const std::string& underVolume)
    {
        return underVolume.rfind("windows\\", 0) == 0 && underVolume.rfind("windows\\temp\\", 0) != 0;
    }

    // IsInstalledSoftware：卷内路径（已小写）是否在 Program Files 下。
    bool IsInstalledSoftware(const std::string& underVolume)
    {
        return underVolume.rfind("program files\\", 0) == 0 || underVolume.rfind("program files (x86)\\", 0) == 0;
    }

    // IsDevicePath：设备路径（\\.\xxx、\Device\xxx、\??\非盘符），磁盘卷路径除外。
    bool IsDevicePath(std::string_view path)
    {
        if (StartsWithNoCase(path, "\\\\.\\"))
        {
            return true;
        }
        if (StartsWithNoCase(path, "\\Device\\"))
        {
            return !StartsWithNoCase(path, "\\Device\\HarddiskVolume") && !StartsWithNoCase(path, "\\Device\\Mup\\");
        }
        return false;
    }
}

std::string_view OperationClassKey(OperationClass value)
{
    switch (value)
    {
    case OperationClass::Create: return "create";
    case OperationClass::Write: return "write";
    case OperationClass::Delete: return "delete";
    case OperationClass::Rename: return "rename";
    case OperationClass::Copy: return "copy";
    case OperationClass::Open: return "open";
    case OperationClass::Read: return "read";
    case OperationClass::Query: return "query";
    case OperationClass::Enumerate: return "enumerate";
    case OperationClass::Close: return "close";
    case OperationClass::Start: return "start";
    case OperationClass::Exit: return "exit";
    case OperationClass::Load: return "load";
    case OperationClass::Unload: return "unload";
    case OperationClass::Connect: return "connect";
    case OperationClass::Send: return "send";
    case OperationClass::Receive: return "receive";
    case OperationClass::Dns: return "dns";
    case OperationClass::Request: return "request";
    case OperationClass::Control: return "control";
    case OperationClass::Allocate: return "allocate";
    case OperationClass::Free: return "free";
    case OperationClass::Protect: return "protect";
    case OperationClass::Apc: return "apc";
    case OperationClass::Map: return "map";
    case OperationClass::Unmap: return "unmap";
    case OperationClass::Context: return "context";
    case OperationClass::SuspendResume: return "suspend-resume";
    case OperationClass::Hook: return "hook";
    case OperationClass::Other: break;
    }
    return "other";
}

// 分发顺序：带 “/” 的 ETW 键 → 网络流键 → 报告内部键 → “-source” 来源键 → API 分类键。
OperationClass ClassifyOperation(std::string_view operation, std::string_view api)
{
    if (operation.empty())
    {
        return OperationClass::Other;
    }
    // 1) ETW：类型在第一个 “/” 前，事件名在最后一个 “/” 后。
    const auto slash = operation.find('/'); // 第一个斜杠。
    if (slash != std::string_view::npos)
    {
        const auto type = operation.substr(0, slash); // ETW 规范类型。
        const auto event = operation.substr(operation.find_last_of('/') + 1); // 事件名。
        return ClassifyTypedEvent(type, event);
    }
    // 2) 网络流：tcp-/udp- 开头的方向键（可带 -loopback 后缀）。
    if (StartsWithNoCase(operation, "tcp-") || StartsWithNoCase(operation, "udp-"))
    {
        return OperationClass::Connect;
    }
    // 3) 内核回调、进程映像等报告内部键。
    OperationClass internal = OperationClass::Other; // 内部键结果。
    if (Find(kOtherKeys, operation, internal))
    {
        return internal;
    }
    // 4) 复制或移动的来源一侧：对来源文件是读取。
    if (EndsWithNoCase(operation, "-source"))
    {
        return OperationClass::Read;
    }
    // 5) 落地文件：file-artifact-<原操作> 去掉前缀后按 API 分类键再判断一次。
    if (StartsWithNoCase(operation, "file-artifact-"))
    {
        const auto rest = operation.substr(14); // 原操作。
        return ClassifyApiFamily(std::string("file-") + std::string(rest), api);
    }
    return ClassifyApiFamily(operation, api);
}

bool IsModifyingOperation(OperationClass value)
{
    return value == OperationClass::Create || value == OperationClass::Write || value == OperationClass::Delete
        || value == OperationClass::Rename || value == OperationClass::Copy;
}

std::string_view RelevanceKey(Relevance value)
{
    switch (value)
    {
    case Relevance::Routine: return "routine";
    case Relevance::Instrumentation: return "instrumentation";
    case Relevance::Notable: break;
    }
    return "notable";
}

// 监控自身：KswordApiMon 目录与管道、监控 DLL 本身。
bool IsInstrumentationPath(std::string_view path)
{
    if (ContainsNoCase(path, "\\KswordApiMon\\") || ContainsNoCase(path, "\\KswordApiMon_")
        || ContainsNoCase(path, "KswordApiMonCooperative"))
    {
        return true;
    }
    const auto name = LastComponent(path); // 文件名。
    return EqualsNoCase(name, "APIMonitor_x64.dll") || EqualsNoCase(name, "APIMonitor_x86.dll")
        || EqualsNoCase(name, "APIMonitor.dll");
}

// 文件：顺序决定优先级（监控自身 → 管道 → 设备 → 改动 → 目录 → 模块类文件 → 系统目录 → 已安装软件）。
RelevanceResult ClassifyFileActivity(std::string_view path, OperationClass operation)
{
    if (path.empty())
    {
        return {Relevance::Routine, "empty"};
    }
    if (IsInstrumentationPath(path))
    {
        return {Relevance::Instrumentation, "ksword-monitor"};
    }
    if (ContainsNoCase(path, "\\pipe\\") || ContainsNoCase(path, "\\NamedPipe\\"))
    {
        return {};
    }
    if (IsDevicePath(path))
    {
        return {Relevance::Routine, "device"};
    }
    if (IsModifyingOperation(operation))
    {
        return {};
    }
    if (path.back() == '\\' || path.back() == '/')
    {
        return {Relevance::Routine, "directory"};
    }
    if (IsModuleLikeExtension(Extension(path)))
    {
        return {Relevance::Routine, "module-probe"};
    }
    const auto underVolume = PathUnderVolume(path); // 卷内小写路径。
    if (IsSystemDirectory(underVolume))
    {
        return {Relevance::Routine, "system-file"};
    }
    if (IsInstalledSoftware(underVolume))
    {
        return {Relevance::Routine, "installed-software"};
    }
    return {};
}

// 模块：只有文件名的查询是 GetModuleHandle 之类的常见调用；系统与已安装软件目录下的模块折叠。
RelevanceResult ClassifyModuleActivity(std::string_view path, OperationClass operation)
{
    if (path.empty())
    {
        return {Relevance::Routine, "empty"};
    }
    if (IsInstrumentationPath(path))
    {
        return {Relevance::Instrumentation, "ksword-monitor"};
    }
    const bool nameOnly = path.find_first_of("\\/") == std::string_view::npos; // 只有文件名。
    if (nameOnly)
    {
        return operation == OperationClass::Query ? RelevanceResult{Relevance::Routine, "module-query"} : RelevanceResult{};
    }
    const auto underVolume = PathUnderVolume(path); // 卷内小写路径。
    if (IsSystemDirectory(underVolume))
    {
        return {Relevance::Routine, "system-module"};
    }
    if (IsInstalledSoftware(underVolume))
    {
        return {Relevance::Routine, "installed-software"};
    }
    return {};
}

// 注册表：未解析的句柄路径（0x2F4\子键）无法说明位置，按常见处理；只读访问折叠。
RelevanceResult ClassifyRegistryActivity(std::string_view key, OperationClass operation)
{
    if (key.empty() || key == "\\")
    {
        return {Relevance::Routine, "unresolved-key"};
    }
    if (key.size() > 2 && key[0] == '0' && (key[1] == 'x' || key[1] == 'X'))
    {
        std::size_t index = 2; // 句柄数字之后的位置。
        while (index < key.size() && IsHexDigit(key[index]))
        {
            ++index;
        }
        if (index > 2 && (index == key.size() || key[index] == '\\'))
        {
            return {Relevance::Routine, "unresolved-key"};
        }
    }
    if (IsModifyingOperation(operation))
    {
        return {};
    }
    return {Relevance::Routine, "registry-read"};
}

// 自启动与劫持位置：只做包含判断（键路径可能是 hklm\、HKEY_LOCAL_MACHINE\ 或 \REGISTRY\MACHINE\ 开头）。
bool IsPersistenceRegistryKey(std::string_view key)
{
    constexpr std::array<std::string_view, 24> kMarkers{
        "\\CurrentVersion\\Run",
        "\\Policies\\Explorer\\Run",
        "\\CurrentControlSet\\Services\\",
        "\\ControlSet001\\Services\\",
        "\\Winlogon",
        "\\Image File Execution Options",
        "\\AppInit_DLLs",
        "\\AppCertDlls",
        "\\KnownDLLs",
        "BootExecute",
        "PendingFileRenameOperations",
        "\\Schedule\\TaskCache",
        "\\Active Setup\\Installed Components",
        "\\shell\\open\\command",
        "\\InprocServer32",
        "\\LocalServer32",
        "\\Control\\Lsa\\",
        "\\Print\\Monitors",
        "\\Microsoft\\NetSh",
        "\\Explorer\\Shell Folders",
        "\\Explorer\\User Shell Folders",
        "UserInitMprLogonScript",
        "\\Browser Helper Objects",
        "\\ShellServiceObjectDelayLoad"}; // 常见自启动与劫持位置。
    for (const auto marker : kMarkers)
    {
        if (ContainsNoCase(key, marker))
        {
            return true;
        }
    }
    return false;
}

RelevanceResult ClassifyMutexActivity(std::string_view name)
{
    if (name.empty())
    {
        return {Relevance::Routine, "empty"};
    }
    // 系统组件（DirectShow、COM+、主题、输入法、网络区域缓存、.NET）给每个进程建的互斥体，没有识别价值。
    for (const std::string_view part : {std::string_view("SM0:"), std::string_view("ZonesCacheCounterMutex"), std::string_view("ZonesLockedCacheCounterMutex"),
             std::string_view("CTF."), std::string_view("MSCTF"), std::string_view("DBWinMutex"), std::string_view("CLR_"),
             std::string_view(".NET"), std::string_view("RstrMgr"), std::string_view("WininetStartupMutex"), std::string_view("c:!users!")})
    {
        if (ContainsNoCase(name, part))
        {
            return {Relevance::Routine, "system-mutex"};
        }
    }
    return {};
}

RelevanceResult ClassifyServiceActivity(OperationClass operation)
{
    if (operation == OperationClass::Create || operation == OperationClass::Delete || operation == OperationClass::Start
        || operation == OperationClass::Control || operation == OperationClass::Write)
    {
        return {};
    }
    return {Relevance::Routine, "service-query"};
}

// 卷前缀：\??\X:\、\\?\X:\、X:\、\Device\HarddiskVolumeN\、\SystemRoot\。
std::string PathUnderVolume(std::string_view path)
{
    if (StartsWithNoCase(path, "\\SystemRoot\\"))
    {
        return "windows\\" + ToLowerAscii(path.substr(12));
    }
    if (StartsWithNoCase(path, "\\??\\") || StartsWithNoCase(path, "\\\\?\\"))
    {
        path.remove_prefix(4);
    }
    const bool driveLetter = path.size() >= 3 && ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z'))
        && path[1] == ':' && (path[2] == '\\' || path[2] == '/'); // X:\ 形式。
    if (driveLetter)
    {
        return ToLowerAscii(path.substr(3));
    }
    if (StartsWithNoCase(path, "\\Device\\HarddiskVolume"))
    {
        const auto separator = path.find('\\', 22); // 卷号之后的分隔符。
        return separator == std::string_view::npos ? std::string() : ToLowerAscii(path.substr(separator + 1));
    }
    return {};
}
}
