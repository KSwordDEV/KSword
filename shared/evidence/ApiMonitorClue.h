#pragma once

#include "EvidenceJson.h"
#include "CapturedProcessImage.h"
#include "ApiStackNames.h"
#include "ApiCallerSnapshot.h"
#include "ApiWriteContentFields.h"
#include "ApiProcessCreateFields.h"
#include "ApiNativeProcessCreateFields.h"
#include "ApiCallbackEntryProjection.h"
#include "ApiWindowHookFields.h"
#include "ApiMemoryReadFields.h"
#include "ApiContextReadFields.h"
#include "ApiThreadSuspendFields.h"
#include "ApiMemoryLifecycleFields.h"
#include "../WinApiMonitorProtocol.h"

#include <algorithm>
#include <cstring>
#include <optional>
#include <span>
#include <string_view>

namespace Ksword::Evidence {

// Defined in ApiInjectionFields.h after this catalogue is available. Both public
// headers include each other only after declaring their shared inline interface.
inline bool ValidateApiWriteContentPacket(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept;

// 精确导出及分类表。命中只表示观察到相关 API，身份核对和执行确认由独立来源提供。
struct ApiMonitorClue {
    std::wstring_view api; // 事件包中的规范导出名。
    std::string_view family; // 归档、筛选和回放共用的线索类别。
    ks::winapi_monitor::EventCategory category; // 声明中的业务分类。
    bool native; // 模块来自 ntdll，或来自 KernelBase/kernel32 转发族。
    std::wstring_view module{}; // 非上述模块族时的精确模块名，不含扩展名。
};

// 输入已通过分类器核验的目录项，返回真实业务分类；新增非线程API不能再默认标作thread。
inline std::string_view ApiMonitorClueCategoryName(const ApiMonitorClue& clue) noexcept
{
    using C = ks::winapi_monitor::EventCategory;
    switch (clue.category)
    {
    case C::Memory: return "memory";
    case C::Thread: return "thread";
    case C::Registry: return "registry";
    case C::Process: return "process";
    case C::Loader: return "loader";
    case C::File: return "file";
    case C::Service: return "service";
    case C::Network: return "network";
    case C::Window: return "window";
    default: return "unknown"; // 不支持的未来类别保留未知，不推断线程行为。
    }
}

// 从定长包字段读取字符串。缺失终止符时返回空视图，避免越界解释原始归档。
template<std::size_t N>
std::wstring_view ApiMonitorPacketText(const wchar_t (&text)[N]) noexcept
{
    const auto* end = std::find(text, text + N, L'\0'); // 包内第一处终止符。
    if (end == text + N) {
        return {};
    }
    return {text, static_cast<std::size_t>(end - text)};
}

// 共享精确目录匹配；归档线索目录和业务展示目录复用同一包头／模块／导出校验。
inline const ApiMonitorClue* MatchApiMonitorClue(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::span<const ApiMonitorClue> catalog) noexcept
{
    using namespace ks::winapi_monitor;
    if (packet.size != sizeof(packet) || packet.version != kProtocolVersion ||
        packet.eventKind != static_cast<std::uint32_t>(EventKind::ApiCall)) {
        return nullptr;
    }

    // 比较限于已读到终止符的模块名和值，ASCII 模块名不受区域设置影响。
    const auto module = ApiMonitorPacketText(packet.moduleName); // 包报告的模块名。
    const auto api = ApiMonitorPacketText(packet.apiName); // 包报告的精确导出名。
    const auto equalModule = [](std::wstring_view value, std::wstring_view expected) {
        return std::ranges::equal(value, expected, [](wchar_t value, wchar_t lower) {
            return (value >= L'A' && value <= L'Z' ? value + (L'a' - L'A') : value) == lower;
        });
    };
    const auto matchesModule = [&](std::wstring_view expected) { return equalModule(module, expected); };
    const bool native = matchesModule(L"ntdll") || matchesModule(L"ntdll.dll"); // 原生模块族。
    const bool win32 = matchesModule(L"kernelbase") || matchesModule(L"kernelbase.dll") ||
        matchesModule(L"kernel32") || matchesModule(L"kernel32.dll"); // Win32 包装器模块族。
    for (const auto& item : catalog) { // 仅匹配表内同模块族、同分类的精确导出。
        const bool sameModule = item.module.empty() ? (item.native ? native : win32) :
            (matchesModule(item.module) || (module.size() == item.module.size() + 4 &&
             equalModule(module.substr(0, item.module.size()), item.module) &&
             equalModule(module.substr(item.module.size()), L".dll"))); // 不在 noexcept 分类热路径分配字符串。
        if (sameModule && api == item.api && packet.category == static_cast<std::uint32_t>(item.category)) {
            return &item;
        }
    }
    return nullptr;
}

// 验证包封装、模块、导出名和业务分类，返回静态类别或空指针。支持既有强类型和入口摘要。
inline const ApiMonitorClue* ClassifyApiMonitorClue(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    using namespace ks::winapi_monitor;
    using C = EventCategory;
    // 旧Suspend摘要不新增线索；只有原返回、来源及正文一致的AATS1进入独立family。
    if (ReadApiThreadSuspendFields(packet)) {
        static constexpr ApiMonitorClue suspendCalls[] = {
            {L"SuspendThread", "thread-suspend", C::Thread, false},
            {L"NtSuspendThread", "thread-suspend", C::Thread, true}};
        return MatchApiMonitorClue(packet, suspendCalls);
    }
    // AAIM4仅为严格新包新增线索；无声明的旧Win32分配/释放摘要保持旧归档计数。
    if (const auto memory = ReadApiMemoryLifecycleFields(packet); memory && memory->encodingVersion == 4) {
        static constexpr ApiMonitorClue allocation{L"VirtualAllocEx", "memory-allocation", C::Memory, false, L"kernelbase"};
        static constexpr ApiMonitorClue release{L"VirtualFreeEx", "memory-free-request", C::Memory, false, L"kernelbase"};
        if (memory->operation == ApiMemoryOperation::AllocateWin32) return &allocation;
        if (memory->operation == ApiMemoryOperation::FreeWin32) return &release;
    }
    // 仅新AACQ1增加读取线索；旧Get摘要保留原归档线索计数，不能由新增导出重算。
    if (ReadApiContextReadFields(packet)) {
        static constexpr ApiMonitorClue reads[] = {
            {L"GetThreadContext", "context-read", C::Thread, false},
            {L"NtGetContextThread", "context-read", C::Thread, true}};
        return MatchApiMonitorClue(packet, reads);
    }
    // 仅正式ANPC1进入新增创建线索；旧NT摘要不改变历史线索计数，也不从APC1强读。
    if (const auto created = ReadApiNativeProcessCreateFields(packet))
    {
        static constexpr ApiMonitorClue user{L"NtCreateUserProcess", "process-start", C::Process, true};
        static constexpr ApiMonitorClue process{L"NtCreateProcessEx", "process-start", C::Process, true};
        static constexpr ApiMonitorClue legacy{L"NtCreateProcess", "process-start", C::Process, true};
        return created->operation == ApiNativeProcessCreateOperation::NtCreateUserProcess ? &user :
            created->operation == ApiNativeProcessCreateOperation::NtCreateProcessEx ? &process : &legacy;
    }
    // 分类只需唯一AACB1字段解析器的严格成功判据；History也仅包装同一解析结果及包会话/时间。
    // 直接用头内纯解码，避免Agent的原返回校验经此分类器依赖历史JSON/展示实现；不改变准入语义。
    // 内部观察不加入系统导出表，也不接受BehaviorAnalysis.dll别名。
    if (ReadApiCallbackEntryFields(packet))
    {
        static constexpr ApiMonitorClue callback{L"CallbackPreEntry", "callback-entry", C::Thread, false, L"BehaviorAnalysis"};
        return &callback;
    }
    if (ReadApiWindowHookFields(packet)) {
        static constexpr ApiMonitorClue hooks[] = {
            {L"SetWindowsHookExW", "window-hook", C::Window, false, L"user32"},
            {L"SetWindowsHookExA", "window-hook", C::Window, false, L"user32"},
            {L"UnhookWindowsHookEx", "window-hook-remove", C::Window, false, L"user32"}};
        return MatchApiMonitorClue(packet, hooks);
    }
    static constexpr ApiMonitorClue catalog[] = {
        {L"WriteProcessMemory", "memory-write", C::Memory, false},
        {L"NtWriteVirtualMemory", "memory-write", C::Memory, true},
        {L"ReadProcessMemory", "memory-read", C::Memory, false},
        {L"NtReadVirtualMemory", "memory-read", C::Memory, true},
        {L"CreateThread", "thread-create", C::Thread, false},
        {L"CreateRemoteThread", "thread-create", C::Thread, false},
        {L"CreateRemoteThreadEx", "thread-create", C::Thread, false},
        {L"NtCreateThread", "thread-create", C::Thread, true}, // 旧八参原入口，不能借 Ex/RTL 的原包替代。
        {L"NtCreateThreadEx", "thread-create", C::Thread, true},
        {L"RtlCreateUserThread", "thread-create", C::Thread, true}, // RTL外层原返回，不能依赖内部NT Hook。
        {L"QueueUserAPC", "apc-queue", C::Thread, false},
        {L"QueueUserAPC2", "apc-queue", C::Thread, false},
        {L"NtQueueApcThread", "apc-queue", C::Thread, true},
        {L"NtQueueApcThreadEx", "apc-queue", C::Thread, true},
        {L"NtQueueApcThreadEx2", "apc-queue", C::Thread, true},
        {L"SetThreadContext", "thread-context", C::Thread, false},
        {L"Wow64SetThreadContext", "thread-context", C::Thread, false},
        {L"NtSetContextThread", "thread-context", C::Thread, true},
        // AACR1只记录当前线程的调用前恢复请求，与AACT1设置返回严格分开。
        {L"NtContinue", "context-restore-request", C::Thread, true},
        {L"RtlRestoreContext", "context-restore-request", C::Thread, true},
        // 恢复请求独立归类；返回旧挂起计数为零也成功，不把它当作BOOL或执行证明。
        {L"ResumeThread", "thread-resume", C::Thread, false},
        {L"NtResumeThread", "thread-resume", C::Thread, true},
        {L"NtMapViewOfSection", "section-map", C::Memory, true},
        {L"NtMapViewOfSectionEx", "section-map", C::Memory, true},
        {L"NtAllocateVirtualMemory", "memory-allocation", C::Memory, true},
        {L"NtProtectVirtualMemory", "memory-protection", C::Memory, true},
        {L"NtFreeVirtualMemory", "memory-free-request", C::Memory, true},
        {L"NtUnmapViewOfSection", "memory-unmap-request", C::Memory, true},
        {L"NtUnmapViewOfSectionEx", "memory-unmap-request", C::Memory, true},
        // 注册表仅登记已有专用处理器；普通 HKEY 不代表完整路径。
        {L"RegOpenKeyW", "registry-query", C::Registry, false, L"advapi32"},
        {L"RegOpenKeyA", "registry-query", C::Registry, false, L"advapi32"},
        {L"RegOpenKeyExW", "registry-query", C::Registry, false, L"advapi32"},
        {L"RegOpenKeyExA", "registry-query", C::Registry, false, L"advapi32"},
        {L"RegQueryValueExW", "registry-query", C::Registry, false, L"advapi32"},
        {L"RegQueryValueExA", "registry-query", C::Registry, false, L"advapi32"},
        {L"RegGetValueW", "registry-query", C::Registry, false, L"advapi32"},
        {L"RegGetValueA", "registry-query", C::Registry, false, L"advapi32"},
        {L"RegSetValueExW", "registry-write", C::Registry, false, L"advapi32"},
        {L"RegSetValueExA", "registry-write", C::Registry, false, L"advapi32"},
        {L"RegSetKeyValueW", "registry-write", C::Registry, false, L"advapi32"},
        {L"RegSetKeyValueA", "registry-write", C::Registry, false, L"advapi32"},
        // 清单查询和进程创建分开，成功查询不等于环境已被判定。
        {L"Process32FirstW", "process-enumeration", C::Process, false},
        {L"Process32First", "process-enumeration", C::Process, false},
        {L"Process32NextW", "process-enumeration", C::Process, false},
        {L"Process32Next", "process-enumeration", C::Process, false},
        {L"Module32FirstW", "module-query", C::Loader, false},
        {L"Module32First", "module-query", C::Loader, false},
        {L"Module32NextW", "module-query", C::Loader, false},
        {L"Module32Next", "module-query", C::Loader, false},
        {L"GetModuleHandleW", "module-query", C::Loader, false},
        {L"GetModuleHandleA", "module-query", C::Loader, false},
        {L"NtQuerySystemInformation", "system-query", C::Process, true},
        // 直接进程信息查询保留独立类别；调试相关信息类不代表已采到调试器状态。
        {L"NtQueryInformationProcess", "process-query", C::Process, true},
        {L"IsDebuggerPresent", "process-query", C::Process, false},
        {L"CheckRemoteDebuggerPresent", "process-query", C::Process, false},
        {L"CreateProcessW", "process-start", C::Process, false},
        {L"CreateProcessA", "process-start", C::Process, false},
        // 文件打开/复制/写入分别归属，句柄打开不宣称文件内容落盘。
        {L"CreateFileW", "file-open", C::File, false},
        {L"CreateFileA", "file-open", C::File, false},
        {L"CreateFile2", "file-open", C::File, false},
        {L"CopyFileW", "file-copy", C::File, false},
        {L"CopyFileA", "file-copy", C::File, false},
        {L"WriteFile", "file-write", C::File, false},
        // 服务控制使用正式强类型导出，未扩展到未采集的 COM 任务方法。
        {L"CreateServiceW", "service-control", C::Service, false, L"advapi32"},
        {L"CreateServiceA", "service-control", C::Service, false, L"advapi32"},
        {L"OpenServiceW", "service-control", C::Service, false, L"advapi32"},
        {L"OpenServiceA", "service-control", C::Service, false, L"advapi32"},
        {L"StartServiceW", "service-control", C::Service, false, L"advapi32"},
        {L"StartServiceA", "service-control", C::Service, false, L"advapi32"},
        {L"ChangeServiceConfigW", "service-control", C::Service, false, L"advapi32"},
        {L"ChangeServiceConfigA", "service-control", C::Service, false, L"advapi32"},
        {L"DeleteService", "service-control", C::Service, false, L"advapi32"},
        // 网络只保留当前调用的请求/返回，不建立跨句柄域名归因。
        {L"GetAddrInfoW", "network-name-query", C::Network, false, L"ws2_32"},
        {L"getaddrinfo", "network-name-query", C::Network, false, L"ws2_32"},
        {L"WinHttpConnect", "network-session", C::Network, false, L"winhttp"},
        {L"InternetConnectW", "network-session", C::Network, false, L"wininet"},
        {L"InternetConnectA", "network-session", C::Network, false, L"wininet"},
        {L"WinHttpOpenRequest", "network-request", C::Network, false, L"winhttp"},
        {L"HttpOpenRequestW", "network-request", C::Network, false, L"wininet"},
        {L"HttpOpenRequestA", "network-request", C::Network, false, L"wininet"},
        {L"WinHttpSendRequest", "network-request", C::Network, false, L"winhttp"},
        {L"HttpSendRequestW", "network-request", C::Network, false, L"wininet"},
        {L"HttpSendRequestA", "network-request", C::Network, false, L"wininet"},
    }; // 已有专用处理器或声明表中的导出。
    return MatchApiMonitorClue(packet, catalog);
}


// 业务读侧允许解释已有加载器原包，但不能改写旧归档／检查点的线索计数目录。
// 旧ClassifyApiMonitorClue仍决定clue数量；新增调用只进入展示、返回解释及规则投影。
inline const ApiMonitorClue* ClassifyApiMonitorCall(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    if (const auto* clue = ClassifyApiMonitorClue(packet)) return clue;
    using C = ks::winapi_monitor::EventCategory;
    static constexpr ApiMonitorClue calls[] = {
        // 本地专用内存Hook保留请求/返回事实；仅扩业务投影，不重算旧档线索目录。
        {L"VirtualAlloc", "memory-allocation", C::Memory, false},
        {L"VirtualProtect", "memory-protection", C::Memory, false},
        {L"LoadLibraryA", "module-load", C::Loader, false},
        {L"LoadLibraryW", "module-load", C::Loader, false},
        {L"LoadLibraryExA", "module-load", C::Loader, false},
        {L"LoadLibraryExW", "module-load", C::Loader, false},
        {L"LdrLoadDll", "module-load", C::Loader, true},
        // 文件删除与改名。
        {L"DeleteFileW", "file-delete", C::File, false},
        {L"DeleteFileA", "file-delete", C::File, false},
        {L"MoveFileExW", "file-rename", C::File, false},
        {L"MoveFileExA", "file-rename", C::File, false},
        {L"MoveFileWithProgressW", "file-rename", C::File, false},
        {L"DnsQuery_W", "network-name-query", C::Network, false, L"dnsapi"},
        {L"DnsQuery_A", "network-name-query", C::Network, false, L"dnsapi"},
        // 注册表新建键、删除键与删除值。
        {L"RegCreateKeyExW", "registry-create", C::Registry, false, L"advapi32"},
        {L"RegCreateKeyExA", "registry-create", C::Registry, false, L"advapi32"},
        {L"RegCreateKeyW", "registry-create", C::Registry, false, L"advapi32"},
        {L"RegCreateKeyA", "registry-create", C::Registry, false, L"advapi32"},
        {L"RegDeleteValueW", "registry-delete", C::Registry, false, L"advapi32"},
        {L"RegDeleteValueA", "registry-delete", C::Registry, false, L"advapi32"},
        {L"RegDeleteKeyW", "registry-delete", C::Registry, false, L"advapi32"},
        {L"RegDeleteKeyA", "registry-delete", C::Registry, false, L"advapi32"},
        {L"RegDeleteKeyExW", "registry-delete", C::Registry, false, L"advapi32"},
        {L"RegDeleteKeyExA", "registry-delete", C::Registry, false, L"advapi32"},
        {L"RegDeleteTreeW", "registry-delete", C::Registry, false, L"advapi32"},
        {L"RegDeleteTreeA", "registry-delete", C::Registry, false, L"advapi32"},
        // 套接字连接与按地址下载文件。
        {L"connect", "network-connect", C::Network, false, L"ws2_32"},
        {L"WSAConnect", "network-connect", C::Network, false, L"ws2_32"},
        {L"URLDownloadToFileW", "network-download", C::Network, false, L"urlmon"},
        {L"URLDownloadToFileA", "network-download", C::Network, false, L"urlmon"},
        // 由外壳启动程序或打开文件。
        {L"ShellExecuteExW", "process-shell-execute", C::Process, false, L"shell32"},
        {L"ShellExecuteExA", "process-shell-execute", C::Process, false, L"shell32"},
        {L"ShellExecuteW", "process-shell-execute", C::Process, false, L"shell32"},
        {L"ShellExecuteA", "process-shell-execute", C::Process, false, L"shell32"},
        {L"WinExec", "process-shell-execute", C::Process, false},
        // 互斥体、DPAPI 解密、令牌特权、COM 类与驱动加载。
        {L"CreateMutexW", "mutex-create", C::Thread, false},
        {L"CreateMutexA", "mutex-create", C::Thread, false},
        {L"CryptUnprotectData", "credential-decrypt", C::Crypto, false, L"crypt32"},
        {L"AdjustTokenPrivileges", "token-privilege", C::Security, false, L"advapi32"},
        {L"CoCreateInstance", "com-create", C::Com, false, L"ole32"},
        {L"NtLoadDriver", "driver-load", C::Registry, true}
    };
    return MatchApiMonitorClue(packet, calls);
}

struct ApiMonitorMemoryWriteReturn {
    bool returned; // WriteProcessMemory 的 BOOL 返回值。
    std::uint32_t statusCode; // 同一包中报告的 Win32 状态；失败时来自 GetLastError。
};

// 仅投影已校验来源的结构字段。不能用摘要文字、原始入口槽位或单独的状态码补造返回值。
inline std::optional<ApiMonitorMemoryWriteReturn> ReadApiMonitorMemoryWriteReturn(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    using namespace ks::winapi_monitor;
    if (packet.hookKind != static_cast<std::uint32_t>(HookKind::Strong) ||
        packet.resultKind != static_cast<std::uint32_t>(EventResultKind::StatusCode) ||
        packet.snapshotIndex != kApiCallReturnValueMarker || (packet.hookAddress >> 32) != 0) {
        return std::nullopt;
    }
    const auto* clue = ClassifyApiMonitorClue(packet);
    if (!clue || clue->api != L"WriteProcessMemory") {
        return std::nullopt;
    }
    return ApiMonitorMemoryWriteReturn{packet.hookAddress != 0, static_cast<std::uint32_t>(packet.resultCode)};
}

// 从 Stored raw 读取线索及源归档坐标。readerCreation 是文件声明，不能充当已认证的现场身份。
struct ArchivedApiMonitorClue {
    ks::winapi_monitor::ApiMonitorEventPacket packet; // 已核对大小及分类的原始协议包。
    const ApiMonitorClue* clue = nullptr; // 重新从包计算的静态类别。
    std::uint64_t sourceSequence = 0; // 源序号的语义由整段尾记说明。
    std::uint64_t readerCreation = 0; // 源归档声明的调用方创建时间，缺失为零。
    std::optional<CapturedProcessImage> processImage; // 同包元数据已采名称及路径，缺失不按当前PID补造。
    ApiStackNamesPtr stackNames; // 同记录EXE侧解析观察；缺失不在回放时解析地址。
    std::optional<CapturedProcessImage> targetProcessImage; // 同包创建目标的已采映像，只按原尾记强身份读取。
    JsonValue mappingLifecycleReceipt = JsonValue::makeNull(); // 仅合作检查点严格绑定到同一原包的owner回执。
};

// 输入原包及其元数据，输出创建目标的冻结映像；父进程资料不能填充子进程。
inline std::optional<CapturedProcessImage> ReadApiCreatedProcessImage(
    const JsonValue& metadata, const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    const auto fields = ReadApiProcessCreateFields(packet); // 同次创建返回的强身份。
    const auto* image = metadata.find("targetProcessImage"); // 可选新字段，旧档不受影响。
    if (const auto native = ReadApiNativeProcessCreateFields(packet); native && image &&
        (native->flags & NativeCreateTargetProcess))
    {
        return ReadCapturedProcessImage(*image, native->targetPid, native->targetCreationFileTime); // 独立NT尾记强身份。
    }
    if (!fields || !(fields->flags & ApiProcessCreateTargetIdentity) || !image)
    {
        return {};
    }
    return ReadCapturedProcessImage(*image, fields->targetPid, fields->targetCreationFileTime);
}

inline constexpr std::string_view kApiMonitorClueRecord = "api-monitor-clue-v1"; // RawRecord 内的来源类型。
inline constexpr std::string_view kApiMonitorClueEnd = "api-monitor-clue-import-end-v1"; // 导入尾部回执。

// 尾记声明输入方式，不代表已重新认证历史生产者。
enum class ApiMonitorArchiveSource { LegacyUnspecified, ClosedJsonl, CooperativePipe };

// 返回写端及三个读端共用的稳定来源标识。
constexpr std::string_view ApiMonitorArchiveSourceName(ApiMonitorArchiveSource source) noexcept
{
    switch (source) {
    case ApiMonitorArchiveSource::ClosedJsonl:
        return "closed-jsonl";
    case ApiMonitorArchiveSource::CooperativePipe:
        return "cooperative-pipe";
    case ApiMonitorArchiveSource::LegacyUnspecified:
        return "legacy-unspecified";
    }
    return "legacy-unspecified";
}

// 只读已解封的尾记；省略字段兼容旧档，显式无效值产生空返回。
inline std::optional<ApiMonitorArchiveSource> ReadApiMonitorArchiveSource(const JsonValue& terminal)
{
    const auto* field = terminal.find("archiveSource"); // 来源方式只由尾记声明。
    if (!field) {
        return ApiMonitorArchiveSource::LegacyUnspecified;
    }
    std::string name; // 字符串以外的 JSON 类型不兼容。
    if (field->tryGetString(name)) {
        if (name == ApiMonitorArchiveSourceName(ApiMonitorArchiveSource::ClosedJsonl)) {
            return ApiMonitorArchiveSource::ClosedJsonl;
        }
        if (name == ApiMonitorArchiveSourceName(ApiMonitorArchiveSource::CooperativePipe)) {
            return ApiMonitorArchiveSource::CooperativePipe;
        }
    }
    return std::nullopt;
}

// 用明确的版本类型识别导入段，即使首条线索的数据已损坏也进入严格校验。
inline bool IsApiMonitorClueImport(const JsonValue& metadata)
{
    const auto* kind = metadata.find("kind"); // 本记录声明的类型。
    std::string type; // 从有效 JSON 提取的名称。
    return kind && kind->tryGetString(type) && (type == kApiMonitorClueRecord || type == kApiMonitorClueEnd);
}

// 输入为解封后的 RawRecord 元数据与原包字节。返回可回放线索或不匹配的空值。
inline std::optional<ArchivedApiMonitorClue> ReadArchivedApiMonitorClue(const JsonValue& metadata,
    std::string_view bytes)
{
    const auto* kind = metadata.find("kind"); // 来源元数据中的版本化类型。
    const auto* sequence = metadata.find("sourceSequence"); // 借用原行号字段。
    const auto* creation = metadata.find("readerCreation100ns"); // 调用方身份声明可缺失。
    ArchivedApiMonitorClue result; // 回放持有的独立值。
    std::string type; // 解码后的类型名。
    if (!kind || !kind->tryGetString(type) || type != kApiMonitorClueRecord ||
        bytes.size() != sizeof(result.packet) || !sequence ||
        !sequence->tryGetU64(result.sourceSequence) || !result.sourceSequence ||
        (creation && (!creation->tryGetU64(result.readerCreation) || !result.readerCreation))) {
        return std::nullopt;
    }

    // 原包决定线索及身份提示。导入者不写回或覆盖任何原包字段。
    std::memcpy(&result.packet, bytes.data(), bytes.size());
    if (!ValidateApiWriteContentPacket(result.packet)) return {};
    if (DeclaresApiMemoryRead(result.packet) && !ReadApiMemoryReadFields(result.packet)) return {};
    if (DeclaresApiContextRead(result.packet) && !ReadApiContextReadFields(result.packet)) return {};
    if (DeclaresApiThreadSuspend(result.packet) && !ReadApiThreadSuspendFields(result.packet)) return {};
    ApiCallerSnapshotV1 caller;
    if (ReadApiCallerSnapshot(result.packet, caller, result.readerCreation) == ApiCallerSnapshotStatus::Invalid)
        return std::nullopt;
    result.clue = ClassifyApiMonitorClue(result.packet);
    if (!result.clue || !result.packet.pid || !result.packet.sessionIdentity) {
        return std::nullopt;
    }
    result.stackNames = ReadApiStackNames(metadata, result.packet, result.readerCreation);
    result.processImage = ReadRecordedProcessImage(metadata, result.packet.pid, result.readerCreation);
    result.targetProcessImage = ReadApiCreatedProcessImage(metadata, result.packet);
    return result;
}

// 对单个导入段验证原始行顺序和尾记。调用方仍需独立验证 Stored 封装及实际扫描边界。
struct ApiMonitorClueReadback {
    std::uint64_t sourceSequence = 0; // 最后见到的源序号。
    std::uint64_t sourceRows = 0; // 尾记声明的篇幅，包括未保留的源项。
    std::uint64_t clues = 0; // 已核对的线索数。
    bool ended = false; // 最后一条必须是计数匹配的导入尾记。
    ApiMonitorArchiveSource source = ApiMonitorArchiveSource::LegacyUnspecified; // 只有合法尾记才更新。
    bool mixedEtw = false; // 合作采样可声明配套 ETW 流，读取进度仍由 ETW 自身的检查点决定。

    // 从已解码的 RawRecord 读取一条记录。合法尾记返回 true 且 row 为空。
    bool Accept(const JsonValue& metadata, std::string_view bytes, std::optional<ArchivedApiMonitorClue>& row)
    {
        if (ended) {
            return false;
        }
        row = ReadArchivedApiMonitorClue(metadata, bytes);
        if (row) {
            if (row->sourceSequence <= sourceSequence) {
                return false;
            }
            sourceSequence = row->sourceSequence;
            ++clues;
            return true;
        }

        // 尾记验证导入的结构和计数。源端覆盖与运行效果仍保持未知。
        const auto* kind = metadata.find("kind"); // 版本化导入尾记类型。
        const auto* scanned = metadata.find("sourceRows"); // 原归档行数包含已略过的记录。
        const auto* retained = metadata.find("clueRows"); // 导入者计数声明。
        std::string type; // 解码后的尾记类型名。
        std::uint64_t count = 0; // 与本次核对的线索数比较。
        const auto declaredSource = ReadApiMonitorArchiveSource(metadata); // 可选的原始输入方式。
        const auto* mixed = metadata.find("mixedEtw"); // 字段缺失时兼容旧独立档。
        bool declaresMixed = false; // 仅合作输入可以声明配套流，允许此类采样真实零线索。
        const bool validMixed = !mixed || (declaredSource == ApiMonitorArchiveSource::CooperativePipe &&
            mixed->tryGetBool(declaresMixed) && declaresMixed);
        ended = validMixed && declaredSource && (clues > 0 || declaresMixed) && bytes.empty() &&
            kind && kind->tryGetString(type) && type == kApiMonitorClueEnd &&
            scanned && scanned->tryGetU64(sourceRows) && sourceRows >= sourceSequence && retained &&
            retained->tryGetU64(count) && count == clues;
        if (ended) {
            source = *declaredSource;
            mixedEtw = declaresMixed;
        }
        return ended;
    }
};

} // namespace Ksword::Evidence

// AAIP1 outcome validation uses the catalogue above; archive readers also need
// that exact validator so a declared bad AWC1 cannot become a legacy empty field.
#include "ApiInjectionFields.h"
