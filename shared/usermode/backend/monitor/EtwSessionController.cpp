#include "EtwSessionController.h"

#include <evntrace.h>
#include <tdh.h>
#include <objbase.h>

#include <chrono>
#include <cwchar>
#include <iterator>
#include <memory>
#include <utility>
#include <vector>
#include <algorithm>
#include <cwctype>
#include <limits>
#include <cstring>

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Tdh.lib")
#pragma comment(lib, "Ole32.lib")

namespace ks::r3::monitor {
namespace {

constexpr std::size_t kTracePropertiesBufferBytes =
    sizeof(EVENT_TRACE_PROPERTIES) + 1024U * sizeof(wchar_t);

std::wstring Win32ErrorText(const wchar_t* action, const ULONG errorCode) {
    wchar_t buffer[256] = {};
    std::swprintf(buffer, std::size(buffer), L"%s failed, error=%lu", action, errorCode);
    return buffer;
}

std::wstring BuildSessionName() {
    static std::atomic<unsigned long long> serial{0};
    wchar_t buffer[128] = {};
    std::swprintf(
        buffer,
        std::size(buffer),
        L"KswordARKLight-ETW-%lu-%llu-%llu",
        ::GetCurrentProcessId(),
        static_cast<unsigned long long>(::GetTickCount64()),++serial);
    return buffer;
}

std::vector<unsigned char> MakeTracePropertiesBuffer(const std::wstring& sessionName) {
    std::vector<unsigned char> buffer(kTracePropertiesBufferBytes, 0);
    auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buffer.data());
    properties->Wnode.BufferSize = static_cast<ULONG>(buffer.size());
    properties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    properties->Wnode.ClientContext = 2; // EventHeader timestamp is system FILETIME, not guessed QPC.
    properties->FlushTimer = 1;
    properties->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    // 与原Qt ETW标签页的默认缓冲预算一致，避免迁移后退回系统隐式的小缓冲配置。
    properties->BufferSize = 256; // 单个原生缓冲区256KiB。
    properties->MinimumBuffers = 16; // 原标签页默认保留的缓冲区数。
    properties->MaximumBuffers = 64; // 原标签页默认的弹性上限，不改变Provider和关键字范围。
    properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    properties->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + 512U * sizeof(wchar_t);

    wchar_t* nameBuffer = reinterpret_cast<wchar_t*>(buffer.data() + properties->LoggerNameOffset);
    ::wcsncpy_s(nameBuffer, 512U, sessionName.c_str(), _TRUNCATE);
    return buffer;
}

std::wstring BuildEventSummary(const EVENT_RECORD& record) {
    wchar_t buffer[256] = {};
    std::swprintf(
        buffer,
        std::size(buffer),
        L"ID=%u Version=%u Level=%u Opcode=%u Task=%u Keyword=0x%llX",
        static_cast<unsigned int>(record.EventHeader.EventDescriptor.Id),
        static_cast<unsigned int>(record.EventHeader.EventDescriptor.Version),
        static_cast<unsigned int>(record.EventHeader.EventDescriptor.Level),
        static_cast<unsigned int>(record.EventHeader.EventDescriptor.Opcode),
        static_cast<unsigned int>(record.EventHeader.EventDescriptor.Task),
        static_cast<unsigned long long>(record.EventHeader.EventDescriptor.Keyword));
    return buffer;
}

// 复用当前Provider启用参数下推报头PID；不支持范围描述符时退回原全量订阅，由来源继续精确过滤。
// 输入的PID字节只在同步EnableTraceEx2期间借用；返回真实启用码，另保留筛选请求原码。
ULONG EnableProviderWithHeaderPids(TRACEHANDLE session, const EtwProviderPreset& provider,
    std::span<const std::uint32_t> pids, EtwProviderEvidence& evidence)
{
    evidence.payloadTargetRouting = provider.payloadTargetRouting;
    if (provider.payloadTargetRouting) pids = {}; // 仅显式所选Provider不使用报告者PID过滤；本端仍须严格核载荷。
    ENABLE_TRACE_PARAMETERS parameters{}; // 原目录的Level/Keyword参数不变。
    parameters.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
    EVENT_FILTER_DESCRIPTOR descriptor{}; // PID描述符是DWORD数组，不是事件载荷或另一个采集源。
    if (!pids.empty())
    {
        descriptor.Ptr = reinterpret_cast<ULONGLONG>(pids.data());
        descriptor.Size = static_cast<ULONG>(pids.size_bytes());
        descriptor.Type = EVENT_FILTER_TYPE_PID;
        parameters.EnableFilterDesc = &descriptor;
        parameters.FilterDescCount = 1;
    }
    const auto enable = [&]
    {
        return ::EnableTraceEx2(session, &provider.providerGuid, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            provider.level, provider.matchAnyKeyword, 0, 0, &parameters);
    };
    auto status = enable(); // 每个Provider可独立不支持PID过滤，不能据一个成功推断其它Provider。
    evidence.headerPidFilterApplied = !pids.empty() && status == ERROR_SUCCESS;
    evidence.headerPidFilterStatus = status;
    if (!pids.empty() && (status == ERROR_NOT_SUPPORTED || status == ERROR_INVALID_PARAMETER))
    {
        parameters.EnableFilterDesc = nullptr;
        parameters.FilterDescCount = 0;
        status = enable(); // 仅能力不支持时沿旧参数回退，不对权限或其它失败盲目重试。
    }
    return status;
}

// 只读取 TDH 明确返回的偏移，拒绝越界/未终止的元数据字符串。
std::wstring MetadataText(const std::vector<unsigned char>& buffer, ULONG offset) {
    if (!offset || offset % sizeof(wchar_t) || offset >= buffer.size()) {
        return {};
    }
    const auto* text = reinterpret_cast<const wchar_t*>(buffer.data() + offset);
    const auto capacity = (buffer.size() - offset) / sizeof(wchar_t);
    std::size_t length = 0;
    while (length < capacity && text[length]) {
        ++length;
    }
    return length < capacity ? std::wstring(text, length) : std::wstring{};
}

// 以下名称映射逐项沿用 MonitorDock 的资源/动作表；不是新的事件规则格式。
// 输入为TDH已解析的Provider/事件/操作码名称，输出仍使用原中文语义值。
void PopulateSemanticFields(EtwEvent& row, const std::wstring& opcodeName) {
    auto& fields = row.filterFields;
    const auto lower = [](std::wstring value) {
        std::transform(value.begin(), value.end(), value.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
        return value;
    };
    const auto provider = lower(fields["provider_name"]);
    const auto isProvider = [&](std::initializer_list<const wchar_t*> names) {
        return std::any_of(names.begin(), names.end(), [&](const auto* name) { return provider == name; });
    };
    const auto normalize = [&](const std::wstring& text) {
        std::wstring result;
        for (const auto character : lower(text)) {
            if (std::iswalnum(character)) result += character;
        }
        return result;
    };
    const auto eventName = fields.find("event_name");
    const std::wstring originalEvent = eventName == fields.end() ? L"" : eventName->second;
    const auto event = normalize(originalEvent);
    const auto opcode = normalize(opcodeName);
    std::wstring resource = L"通用";
    if (isProvider({L"microsoft-windows-kernel-image", L"image"})) resource = L"映像";
    else if (isProvider({L"microsoft-windows-kernel-process", L"kernel-process", L"process"})) {
        resource = event.starts_with(L"imageload") || event.starts_with(L"imageunload") ? L"映像" : L"进程线程";
    } else if (isProvider({L"microsoft-windows-kernel-thread", L"thread", L"kernel-processcounters", L"kernel-job"})) resource = L"进程线程";
    else if (isProvider({L"microsoft-windows-kernel-registry", L"kernel-registry", L"registry"})) resource = L"注册表";
    else if (isProvider({L"microsoft-windows-kernel-file", L"kernel-fileio", L"kernel-fileioinit", L"fileio", L"microsoft-windows-ntfs"})) resource = L"文件";
    else if (isProvider({L"kernel-diskio", L"kernel-diskfileio", L"kernel-diskioinit", L"kernel-splitio", L"diskio", L"splitio"})) resource = L"磁盘";
    else if (isProvider({L"microsoft-windows-tcpip", L"kernel-tcpip", L"kernel-udpip", L"tcpip", L"udpip", L"microsoft-windows-dns-client",
        L"microsoft-windows-winsock-afd", L"microsoft-windows-kernel-network"})) resource = L"网络";
    else if (isProvider({L"kernel-alpc", L"alpc"})) resource = L"进程间通信";
    else if (isProvider({L"kernel-pagefault", L"kernel-hardfault", L"kernel-virtualalloc", L"kernel-vamap", L"memory"})) resource = L"内存";
    else if (isProvider({L"kernel-profile", L"kernel-dpc", L"kernel-interrupt", L"kernel-systemcall", L"kernel-cswitch", L"kernel-dispatcher", L"perfinfo"})) resource = L"性能分析";
    else if (isProvider({L"kernel-driver"})) resource = L"驱动";
    else if (isProvider({L"microsoft-windows-security-auditing", L"microsoft-windows-windows defender"})) resource = L"安全审计";
    else if (isProvider({L"kernel-debugevents", L"kernel-dbgprint", L"dbgprint"})) resource = L"调试";
    else if (isProvider({L"microsoft-windows-powershell", L"microsoft-windows-wmi-activity", L"microsoft-windows-taskscheduler"})) resource = L"脚本管理";
    fields["resource_type"] = resource;
    const auto contains = [&](std::initializer_list<const wchar_t*> names) {
        return std::any_of(names.begin(), names.end(), [&](const auto* name) { return provider.find(name) != std::wstring::npos; });
    };
    std::wstring category = L"自定义/其他";
    if (contains({L"kernel-process", L"kernel-thread", L"kernel-image"})) category = L"进程线程";
    else if (contains({L"kernel-file", L"kernel-registry", L"kernel-disk", L"kernel-splitio", L"kernel-driver"})) category = L"文件注册表";
    else if (contains({L"tcpip", L"dns-client", L"winsock-afd", L"kernel-udpip", L"kernel-alpc"})) category = L"网络通信";
    else if (contains({L"kernel-pagefault", L"kernel-hardfault", L"kernel-virtualalloc", L"kernel-vamap"})) category = L"内存";
    else if (contains({L"kernel-cswitch", L"kernel-dispatcher", L"kernel-job", L"kernel-dpc", L"kernel-interrupt", L"kernel-systemcall", L"kernel-profile"}) || provider == L"perfinfo") category = L"性能分析";
    else if (contains({L"security-auditing", L"defender", L"kernel-debugevents", L"kernel-dbgprint"})) category = L"安全审计";
    else if (contains({L"powershell", L"wmi-activity", L"taskscheduler"})) category = L"脚本管理";
    fields["provider_category"] = category;
    static const std::map<std::wstring, std::wstring> actions{
        {L"create", L"创建/启动"}, {L"start", L"创建/启动"}, {L"begin", L"开始"}, {L"end", L"结束"},
        {L"stop", L"结束"}, {L"terminate", L"结束"}, {L"open", L"打开"}, {L"close", L"关闭"}, {L"cleanup", L"关闭"},
        {L"read", L"读取/查询"}, {L"query", L"读取/查询"}, {L"queryinformation", L"读取/查询"}, {L"queryinfo", L"读取/查询"},
        {L"querykey", L"读取/查询"}, {L"queryvalue", L"读取/查询"}, {L"queryvaluekey", L"读取/查询"},
        {L"querymultiplevalue", L"读取/查询"}, {L"querymultiplevaluekey", L"读取/查询"}, {L"querysecurity", L"读取/查询"},
        {L"querysecuritykey", L"读取/查询"}, {L"queryea", L"读取/查询"}, {L"write", L"写入/设置"},
        {L"setvalue", L"写入/设置"}, {L"setvaluekey", L"写入/设置"}, {L"setinformation", L"写入/设置"},
        {L"setinfo", L"写入/设置"}, {L"setinformationkey", L"写入/设置"}, {L"setsecurity", L"写入/设置"},
        {L"setsecuritykey", L"写入/设置"}, {L"setea", L"写入/设置"}, {L"delete", L"删除"}, {L"remove", L"删除"},
        {L"deletekey", L"删除"}, {L"deletevalue", L"删除"}, {L"deletevaluekey", L"删除"}, {L"deletepath", L"删除"},
        {L"rename", L"重命名"}, {L"renamepath", L"重命名"}, {L"connect", L"连接"}, {L"disconnect", L"断开连接"},
        {L"send", L"发送"}, {L"recv", L"接收"}, {L"receive", L"接收"}, {L"load", L"加载"}, {L"unload", L"卸载"},
        {L"createkey", L"创建/启动"}, {L"openkey", L"打开"}, {L"closekey", L"关闭"}, {L"enum", L"枚举"},
        {L"direnum", L"枚举"}, {L"enumeratekey", L"枚举"}, {L"enumeratevaluekey", L"枚举"}, {L"rundown", L"枚举"},
        {L"flush", L"刷新"}, {L"flushkey", L"刷新"}, {L"flushbuffers", L"刷新"}, {L"operationend", L"完成"}, {L"reset", L"重置"}
    };
    const auto translate = [&](std::wstring operation) {
        if (operation.ends_with(L"ipv4") || operation.ends_with(L"ipv6")) operation.resize(operation.size() - 4);
        const auto found = actions.find(operation);
        return found == actions.end() ? std::wstring{} : found->second;
    };
    std::wstring action;
    if (resource == L"文件" && (event == L"namecreate" || opcode == L"filecreate")) action = L"记录文件名";
    else if (resource == L"文件" && (event == L"namedelete" || opcode == L"filedelete")) action = L"移除文件名记录";
    else if (resource == L"文件" && (event == L"setdelete" || opcode == L"setdelete")) action = L"设置删除标记";
    else if (resource == L"文件" && (event == L"create" || event == L"fileiocreate" || opcode == L"create")) action = L"创建/打开";
    else if (resource == L"文件" && event == L"createnewfile") action = L"创建/启动";
    else if (row.opcode == EVENT_TRACE_TYPE_DC_START || opcode == L"dcstart") action = L"枚举开始";
    else if (row.opcode == EVENT_TRACE_TYPE_DC_END || opcode == L"dcend" || opcode == L"dcstop") action = L"枚举结束";
    else if (resource == L"映像" && provider != L"microsoft-windows-kernel-process" && row.opcode == EVENT_TRACE_TYPE_LOAD) action = L"加载";
    else if (resource == L"映像" && provider != L"microsoft-windows-kernel-process" && row.opcode == EVENT_TRACE_TYPE_END) action = L"卸载";
    else if (row.opcode == EVENT_TRACE_TYPE_END) action = L"结束";
    else if (row.opcode == EVENT_TRACE_TYPE_START) action = event == L"processstart" || event == L"threadstart" || event == L"jobstart" || event == L"process" || event == L"thread" ? L"创建/启动" : L"开始";
    if (action.empty()) action = translate(opcode);
    if (action.empty()) action = translate(event);
    for (const auto* prefix : {L"fileio", L"registry", L"tcpip", L"udpip", L"process", L"thread", L"image"}) {
        if (action.empty() && event.starts_with(prefix)) action = translate(event.substr(std::wcslen(prefix)));
    }
    if (action.empty()) action = row.opcode >= 10 && !opcodeName.empty() ? opcodeName : !originalEvent.empty() ? originalEvent : opcodeName;
    if (action.empty()) {
        const auto operation = fields.find("action");
        action = operation == fields.end() ? L"未知动作" : operation->second;
    }
    fields["action"] = action;
    if (resource == L"文件" && !fields.contains("file_operation")) fields["file_operation"] = action;
    if (resource == L"注册表" && !fields.contains("registry_operation")) fields["registry_operation"] = action;
}

// 沿用 MonitorDock::etwFixedTypeSize，返回布局步进所需的固定字节数；0表示交给TDH处理。
ULONG FixedPropertyBytes(USHORT type, ULONG pointerBytes) {
    switch (type) {
    case TDH_INTYPE_INT8:
    case TDH_INTYPE_UINT8:
    case TDH_INTYPE_ANSICHAR:
        return 1;
    case TDH_INTYPE_INT16:
    case TDH_INTYPE_UINT16:
    case TDH_INTYPE_UNICODECHAR:
        return 2;
    case TDH_INTYPE_INT32:
    case TDH_INTYPE_UINT32:
    case TDH_INTYPE_HEXINT32:
    case TDH_INTYPE_FLOAT:
    case TDH_INTYPE_BOOLEAN:
        return 4;
    case TDH_INTYPE_INT64:
    case TDH_INTYPE_UINT64:
    case TDH_INTYPE_HEXINT64:
    case TDH_INTYPE_DOUBLE:
    case TDH_INTYPE_FILETIME:
        return 8;
    case TDH_INTYPE_GUID:
        return 16;
    case TDH_INTYPE_POINTER:
        return pointerBytes;
    default:
        return 0;
    }
}

// 将原Qt decodeEtwPropertiesBySchema的布局递归投影到共享详情，输入同一record/schema。
// 成功叶项追加原始字段路径和值；只有顶层标量参与原别名投影，失败后不猜后续偏移。
void PopulateDetailedProperties(EVENT_RECORD& record, std::vector<unsigned char>& metadata,
    EtwEvent& row, std::map<std::wstring, std::wstring>& properties) {
    auto* info = reinterpret_cast<TRACE_EVENT_INFO*>(metadata.data()); // 已校验范围的TDH布局。
    const auto* data = static_cast<const unsigned char*>(record.UserData); // 回调期间借用的载荷。
    const ULONG dataLength = record.UserDataLength; // TDH可消费的真实载荷长度。
    if (!data && dataLength != 0) {
        return;
    }
    const ULONG pointerBytes = (record.EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8;
    ULONG cursor = 0; // 最后可信的载荷偏移，单个字段失败后停止布局步进。
    ULONG remainingSteps = 65536; // 与原Qt解码一致的递归及数组展开预算。
    std::map<ULONG, std::uint64_t> numericValues; // 原始整数值，供后续长度/计数属性引用。
    std::vector<wchar_t> textBuffer(256); // 同事件复用的TDH文本缓冲。

    // walk输入属性索引、父路径与深度，返回是否完整解码该属性；仅追加可信字段。
    const auto walk = [&](auto&& self, ULONG index, const std::wstring& prefix, ULONG depth) -> bool {
        if (depth > 32 || remainingSteps == 0 || index >= info->PropertyCount) {
            return false;
        }
        --remainingSteps;
        const auto& property = info->EventPropertyInfoArray[index]; // 当前布局节点。
        auto name = MetadataText(metadata, property.NameOffset); // TDH原字段名，保留大小写。
        if (name.empty()) {
            name = L"Property_" + std::to_wstring(index);
        }
        const std::wstring path = prefix + name; // 与Qt一致的结构/数组完整路径。
        if (property.Flags & PropertyHasCustomSchema) {
            return false;
        }
        // resolve按原Qt策略读取前置整数，拒绝缺失、负数及超出TDH USHORT的长度/计数。
        const auto resolve = [&](bool dynamic, ULONG reference, ULONG fixed, ULONG& output) {
            if (!dynamic) {
                output = fixed;
                return true;
            }
            const auto found = numericValues.find(reference); // 同一事件已解码的来源属性。
            if (found == numericValues.end() || found->second > 65535) {
                return false;
            }
            output = static_cast<ULONG>(found->second);
            return true;
        };
        ULONG count = 0; // 当前属性的实际元素数量。
        ULONG length = 0; // 单元素声明长度；动态值不能当作固定长度索引使用。
        const bool dynamicLength = (property.Flags & PropertyParamLength) != 0;
        if (!resolve((property.Flags & PropertyParamCount) != 0, property.countPropertyIndex, property.count, count)
            || !resolve(dynamicLength, property.lengthPropertyIndex, property.length, length)
            || count > remainingSteps) {
            return false;
        }
        const bool isArray = count != 1 || (property.Flags & (PropertyParamCount | PropertyParamFixedCount)) != 0;
        numericValues.erase(index);
        // 结构体不直接格式化，按声明的成员区间和元素序号递归生成原字段路径。
        if (property.Flags & PropertyStruct) {
            const ULONG first = property.structType.StructStartIndex; // 首个成员索引。
            const ULONG members = property.structType.NumOfStructMembers; // 连续成员数。
            if (members == 0 || first >= info->PropertyCount || members > info->PropertyCount - first) {
                return false;
            }
            for (ULONG element = 0; element < count; ++element) {
                const std::wstring memberPrefix = path
                    + (isArray ? L"[" + std::to_wstring(element) + L"]" : L"") + L".";
                for (ULONG member = 0; member < members; ++member) {
                    if (!self(self, first + member, memberPrefix, depth + 1)) {
                        return false;
                    }
                }
            }
            return true;
        }
        const USHORT inType = property.nonStructType.InType; // TDH声明的原始输入类型。
        const USHORT outType = property.nonStructType.OutType; // PORT/IP等格式化输出语义。
        const ULONG fixedBytes = FixedPropertyBytes(inType, pointerBytes); // 固定类型的最低字节数。
        const bool explicitLength = dynamicLength || (property.Flags & PropertyParamFixedLength) != 0;
        if (length == 0 && !explicitLength) {
            length = inType == TDH_INTYPE_BINARY && outType == TDH_OUTTYPE_IPV6 ? 16 : fixedBytes;
        }
        const bool emptyString = length == 0 && explicitLength
            && (inType == TDH_INTYPE_UNICODESTRING || inType == TDH_INTYPE_ANSISTRING
                || inType == TDH_INTYPE_NONNULLTERMINATEDSTRING || inType == TDH_INTYPE_NONNULLTERMINATEDANSISTRING);
        std::wstring rendered = isArray ? L"[" : L""; // 沿原Qt数组格式聚合元素值。
        for (ULONG element = 0; element < count; ++element) {
            if (remainingSteps == 0) {
                return false;
            }
            --remainingSteps;
            if (element != 0) {
                rendered += L", ";
            }
            // 显式零长度字符串是真实空值，不交给TDH扫描到下一个字段。
            if (emptyString || (inType == TDH_INTYPE_NULL && length == 0)) {
                continue;
            }
            const ULONG available = dataLength - cursor; // 从可信偏移到载荷末尾的剩余范围。
            if (available == 0 || length > available || fixedBytes > available) {
                return false;
            }
            USHORT consumed = 0; // TDH返回的实际消费字节数。
            ULONG textBytes = static_cast<ULONG>(textBuffer.size() * sizeof(wchar_t)); // 可写文本容量。
            const auto format = [&]() {
                return ::TdhFormatProperty(info, nullptr, pointerBytes, inType, outType,
                    static_cast<USHORT>(length), static_cast<USHORT>(available),
                    const_cast<unsigned char*>(data + cursor), &textBytes, textBuffer.data(), &consumed);
            };
            ULONG status = format(); // 沿原Qt逻辑由TDH处理计数字符串、SID与事件位宽。
            if (status == ERROR_INSUFFICIENT_BUFFER && textBytes > 0 && textBytes <= 1048576) {
                textBuffer.resize((textBytes + sizeof(wchar_t) - 1) / sizeof(wchar_t));
                status = format();
            }
            if (status != ERROR_SUCCESS || consumed == 0 || consumed > available) {
                return false;
            }
            rendered += textBuffer.data();
            // 动态布局引用读取原始整数，不使用TDH输出的端口换序或本地化文本。
            if (!isArray) {
                ULONG integerBytes = 0; // 只有整数与指针可作为长度/数量来源。
                switch (inType) {
                case TDH_INTYPE_INT8: case TDH_INTYPE_UINT8:
                    integerBytes = 1;
                    break;
                case TDH_INTYPE_INT16: case TDH_INTYPE_UINT16:
                    integerBytes = 2;
                    break;
                case TDH_INTYPE_INT32: case TDH_INTYPE_UINT32: case TDH_INTYPE_HEXINT32: case TDH_INTYPE_BOOLEAN:
                    integerBytes = 4;
                    break;
                case TDH_INTYPE_INT64: case TDH_INTYPE_UINT64: case TDH_INTYPE_HEXINT64:
                    integerBytes = 8;
                    break;
                case TDH_INTYPE_POINTER:
                    integerBytes = pointerBytes;
                    break;
                default:
                    break;
                }
                if (integerBytes != 0 && consumed >= integerBytes) {
                    std::uint64_t value = 0; // 原值保持符号扩展，负长度不会被当作正数。
                    std::memcpy(&value, data + cursor, integerBytes);
                    const bool signedInteger = inType == TDH_INTYPE_INT8
                        || inType == TDH_INTYPE_INT16 || inType == TDH_INTYPE_INT32;
                    if (signedInteger && (value & (1ULL << (integerBytes * 8 - 1))) != 0) {
                        value |= std::numeric_limits<std::uint64_t>::max() << (integerBytes * 8);
                    }
                    numericValues[index] = value;
                }
            }
            cursor += consumed;
        }
        if (isArray) {
            rendered += L"]";
        }
        row.summary += L"\r\n" + path + L"=" + rendered;
        // 嵌套成员保留完整路径供detail_keyword筛选，不用其叶名污染顶层语义别名。
        if (prefix.empty() && !isArray) {
            std::transform(name.begin(), name.end(), name.begin(), [](wchar_t c) {
                return static_cast<wchar_t>(std::towlower(c));
            });
            properties.emplace(std::move(name), std::move(rendered));
        }
        return true;
    };
    for (ULONG index = 0; index < info->TopLevelPropertyCount; ++index) {
        if (!walk(walk, index, std::wstring{}, 0)) {
            break;
        }
    }
}

// 用原 MonitorDock 的属性别名投影到同一字段键；未知属性不猜偏移、不填零。
void PopulateFilterFields(EVENT_RECORD& record, EtwEvent& row, const EtwFilterState& state) {
    auto& fields = row.filterFields; // 本行拥有的已知字段快照。
    fields["provider_guid"] = row.providerText;
    fields["event_id"] = std::to_wstring(row.eventId);
    fields["header_pid"] = std::to_wstring(row.processId);
    fields["header_tid"] = std::to_wstring(row.threadId);
    fields["task"] = std::to_wstring(row.task);
    fields["opcode"] = std::to_wstring(row.opcode);
    fields["level"] = std::to_wstring(row.level);
    fields["keyword_mask"] = std::to_wstring(row.keyword);
    fields["timestamp"] = std::to_wstring(row.timestamp);
    fields["activity_id"] = GuidToString(record.EventHeader.ActivityId);
    fields["detail_visible"] = row.summary; // 详情可见列模式只匹配原表摘要/报头。
    fields["detail_summary"] = row.summary; // 原字段概要模式不纳入全部TDH属性。
    fields["detail_keyword"] = row.summary;
    static const wchar_t* levels[]{L"Level_0", L"Critical", L"Error", L"Warning", L"Information", L"Verbose"};
    fields["level_text"] = row.level <= 5 ? levels[row.level] : L"Level_" + std::to_wstring(row.level);
    fields["security_level"] = fields["level_text"];
    for (const auto& provider : state.providers) {
        if (::IsEqualGUID(provider.providerGuid, record.EventHeader.ProviderId)) {
            fields["provider_name"] = provider.name;
            break;
        }
    }
    PopulateSemanticFields(row, L""); // 缺TDH schema时仍保留可由已知Provider/标准操作码确定的语义。
    ULONG bytes = 0; // 由 TDH 返回的 schema 大小。
    if (::TdhGetEventInformation(&record, 0, nullptr, nullptr, &bytes) != ERROR_INSUFFICIENT_BUFFER ||
        bytes < offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray) || bytes > 1024 * 1024) {
        return;
    }
    std::vector<unsigned char> metadata(bytes);
    auto* info = reinterpret_cast<TRACE_EVENT_INFO*>(metadata.data());
    if (::TdhGetEventInformation(&record, 0, nullptr, info, &bytes) != ERROR_SUCCESS || bytes > metadata.size()) {
        return;
    }
    const auto maxProperties = (metadata.size() - offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray)) / sizeof(EVENT_PROPERTY_INFO);
    if (info->PropertyCount > maxProperties || info->TopLevelPropertyCount > info->PropertyCount) {
        return;
    }
    const auto providerName = MetadataText(metadata, info->ProviderNameOffset);
    if (!providerName.empty()) {
        fields["provider_name"] = providerName;
    }
    if (info->DecodingSource == DecodingSourceXMLFile || info->DecodingSource == DecodingSourceTlg) {
        const auto eventName = MetadataText(metadata, info->EventNameOffset);
        if (!eventName.empty()) {
            fields["event_name"] = eventName;
        }
    }
    const auto taskName = MetadataText(metadata, info->TaskNameOffset);
    const auto opcodeName = MetadataText(metadata, info->OpcodeNameOffset);
    if (!taskName.empty()) fields["task_text"] = taskName;
    if (!opcodeName.empty()) fields["opcode_text"] = opcodeName;
    std::map<std::wstring, std::wstring> properties; // TDH 原属性名的大小写无关投影。
    PopulateDetailedProperties(record, metadata, row, properties);
    // 以下别名顺序沿原 fillEtwCapturedRowDecodedFields，不以报头 PID 冒充目标 PID。
    const auto assign = [&](const char* key, std::initializer_list<const wchar_t*> aliases) {
        for (const auto* alias : aliases) {
            const auto found = properties.find(alias);
            if (found != properties.end() && !found->second.empty()) {
                fields[key] = found->second;
                break;
            }
        }
    };
    assign("target_pid", {L"targetprocessid", L"newprocessid", L"processid"});
    assign("parent_pid", {L"parentprocessid", L"ppid"});
    assign("target_tid", {L"targetthreadid", L"newthreadid", L"tthreadid", L"ttid", L"issuingthreadid", L"threadid"});
    assign("process_name", {L"processname", L"imagename", L"imagefilename"});
    assign("image_path", {L"imagename", L"imagefilename", L"path"});
    assign("command_line", {L"commandline", L"scriptblocktext"});
    assign("file_path", {L"openpath", L"filename", L"filepath", L"pathname", L"targetfilename", L"relativefilename", L"targetname"});
    assign("file_old_path", {L"oldfilename"});
    assign("file_new_path", {L"newfilename", L"targetfilename"});
    assign("file_operation", {L"operation", L"opcode"});
    assign("file_status_code", {L"status", L"ntstatus", L"result", L"hresult", L"errorcode", L"win32error"});
    assign("file_access_mask", {L"desiredaccess", L"accessmask", L"shareaccess"});
    assign("registry_key_path", {L"keypath", L"keyname", L"hive", L"objectname", L"path"});
    assign("registry_value_name", {L"valuename"});
    assign("registry_hive", {L"hive"});
    assign("registry_operation", {L"operation", L"opcode"});
    assign("registry_status", {L"status", L"ntstatus", L"result", L"hresult", L"errorcode", L"win32status"});
    assign("source_ip", {L"sourceaddress", L"saddr", L"srcaddr"});
    assign("destination_ip", {L"destaddress", L"daddr", L"dstaddr"});
    assign("source_port", {L"sourceport", L"sport", L"srcport"});
    assign("destination_port", {L"destport", L"dport", L"dstport"});
    assign("protocol", {L"ipprotocol", L"protocol"});
    assign("direction", {L"direction"});
    assign("domain", {L"domainname", L"queryname", L"fqdn", L"url"});
    assign("host", {L"hostname", L"host", L"server"});
    assign("status", {L"status", L"ntstatus", L"result", L"hresult", L"errorcode", L"error", L"win32error", L"win32status"});
    assign("action", {L"operation", L"action"});
    assign("target", {L"target", L"targetname", L"filename", L"keyname"});
    assign("audit_result", {L"auditresult", L"result", L"status", L"outcome", L"ntstatus"});
    assign("user", {L"username", L"accountname", L"user", L"userid", L"subjectusername"});
    assign("sid", {L"sid", L"usersid", L"subjectusersid"});
    assign("security_pid", {L"subjectprocessid", L"processid"});
    assign("security_tid", {L"subjectthreadid", L"threadid"});
    assign("script_host", {L"processname", L"imagename", L"imagefilename"});
    assign("script_keyword", {L"scriptblocktext", L"commandline", L"query", L"querytext"});
    assign("script_task", {L"taskname", L"scheduledtaskname", L"task"});
    assign("wmi_class", {L"classname", L"class", L"wmiclass"});
    assign("wmi_namespace", {L"namespace", L"wminamespace"});
    PopulateSemanticFields(row, opcodeName);
    fields["detail_keyword"] = row.summary;
    row.dataFields = std::move(properties); // 别名全部读取后移交原TDH标量，不新增查询或破坏原筛选字段。
    NormalizeEtwImageAliases(row); // Keep image path separate from the actor name.
}

} // namespace

ULONG FreezeEtwRecordSchema(const EVENT_RECORD& record, std::vector<std::uint8_t>& schema)
{
    schema.clear();
    ULONG bytes = 0;
    auto* native = const_cast<EVENT_RECORD*>(&record);
    auto status = ::TdhGetEventInformation(native, 0, nullptr, nullptr, &bytes);
    if (status != ERROR_INSUFFICIENT_BUFFER) return status == ERROR_SUCCESS ? ERROR_INVALID_DATA : status;
    // 类型表必须能装入原归档JSON/封段预算；不足不截取，保留Unknown及真实失败码。
    if (bytes < sizeof(TRACE_EVENT_INFO) || bytes > 64 * 1024) return ERROR_INSUFFICIENT_BUFFER;
    schema.resize(bytes);
    status = ::TdhGetEventInformation(native, 0, nullptr,
        reinterpret_cast<TRACE_EVENT_INFO*>(schema.data()), &bytes);
    if (status != ERROR_SUCCESS || bytes > schema.size() || bytes < sizeof(TRACE_EVENT_INFO))
    {
        schema.clear();
        return status == ERROR_SUCCESS ? ERROR_INVALID_DATA : status;
    }
    schema.resize(bytes);
    return ERROR_SUCCESS;
}

EtwEvent DecodeEtwRecordSnapshot(const EVENT_RECORD& record, const EtwFilterState& state) {
    const auto& header = record.EventHeader; // 原事件头，只读借用。
    EtwEvent row{}; // 脱离record生命周期的字段快照。
    row.timestamp = static_cast<std::uint64_t>(header.TimeStamp.QuadPart);
    row.timeText = FileTimeToLocalText(header.TimeStamp);
    row.providerText = GuidToString(header.ProviderId);
    row.eventId = header.EventDescriptor.Id;
    row.version = header.EventDescriptor.Version;
    row.level = header.EventDescriptor.Level;
    row.opcode = header.EventDescriptor.Opcode;
    row.task = header.EventDescriptor.Task;
    // 保留原报头身份和关键词；目标身份由同一个TDH投影独立提供。
    row.processId = header.ProcessId;
    row.threadId = header.ThreadId;
    row.keyword = header.EventDescriptor.Keyword;
    row.summary = BuildEventSummary(record);
    PopulateFilterFields(const_cast<EVENT_RECORD&>(record), row, state);
    return row;
}

EtwSessionController::EtwSessionController() = default;

EtwSessionController::~EtwSessionController() {
    stop();
    // Legacy callers still cannot destroy a live callback context. Checked
    // retirement keeps this object owned on failure, outside the GUI lifetime.
    if (workerThread_.joinable()) workerThread_.join();
}

void EtwSessionController::setEventCallback(EventCallback callback) {
    std::lock_guard<std::mutex> lock(mutex_);
    eventCallback_ = std::move(callback);
}

void EtwSessionController::setRawEventCallback(RawEventCallback callback) {
    std::lock_guard<std::mutex> lock(mutex_);
    rawEventCallback_ = std::move(callback);
}

void EtwSessionController::setNativeRecordCallback(NativeRecordCallback callback) {
    const std::lock_guard<std::mutex> lock(mutex_); // 回调槽位与消费线程共享。
    nativeRecordCallback_ = std::move(callback);
}

void EtwSessionController::setStatusCallback(StatusCallback callback) {
    std::lock_guard<std::mutex> lock(mutex_);
    statusCallback_ = std::move(callback);
}

bool EtwSessionController::start(const EtwFilterState& filterState, std::span<const std::uint32_t> headerPids,
    EtwTraceProfile profile) {
    if (running()) {
        publishLastError(L"ETW session is already running.");
        return false;
    }

    if ((workerThread_.joinable() || sessionHandle_.load() != 0 || consumerHandle_.load() != INVALID_PROCESSTRACE_HANDLE) && !stopChecked()) {
        return false;
    }

    std::wstring filterError; // 无效规则不能启动半配置会话。
    if (!ValidateEtwFilterConfig(filterState.config, filterError)) {
        publishLastError(filterError);
        return false;
    }
    if (profile != EtwTraceProfile::Providers && profile != EtwTraceProfile::KernelSyscallV1) return false;
    if (profile == EtwTraceProfile::KernelSyscallV1) {
        // 该模式只能是完整system目录，不能被普通provider/PID组合悄悄缩窄。
        const auto has = [&](const GUID& guid) {
            return std::count_if(filterState.providers.begin(), filterState.providers.end(), [&](const auto& item) {
                return item.enabled && IsEqualGUID(item.providerGuid, guid) && !item.payloadTargetRouting && !item.matchAnyKeyword;
            }) == 1;
        };
        if (!headerPids.empty() || filterState.processId || filterState.onlyCurrentProcess ||
            filterState.providers.size() != 3 || !has(kSystemPerfInfoGuid) || !has(kSystemThreadGuid) || !has(kSystemProcessGuid)) {
            publishLastError(L"kernel-syscall-v1 requires the complete system provider directory without a header PID filter.");
            return false;
        }
        if (FAILED(::CoCreateGuid(&sessionGuid_))) {
            publishLastError(L"failed to create the owned system logger identity");
            return false;
        }
    }
    traceProfile_ = profile;
    filterState_ = filterState;
    {
        const std::lock_guard operation(resourceMutex_);
        // Windows最多接收MAX_EVENT_FILTER_PID_COUNT个PID；大集合仍由原来源精确过滤。
        nativeHeaderPids_.clear();
        if (headerPids.size() <= MAX_EVENT_FILTER_PID_COUNT &&
            std::none_of(headerPids.begin(), headerPids.end(), [](auto pid) { return pid == 0; }))
        {
            nativeHeaderPids_.assign(headerPids.begin(), headerPids.end());
        }
    }
    filterConfig_.store(std::make_shared<const EtwFilterConfig>(filterState.config));
    sessionName_ = BuildSessionName();
    {std::lock_guard<std::mutex> lock(mutex_);evidence_ = {};evidence_.sessionName = sessionName_;evidence_.startAttempted = true;}
    std::vector<unsigned char> propertiesBuffer = MakeTracePropertiesBuffer(sessionName_);
    auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertiesBuffer.data());
    ApplyEtwTraceProfile(*properties, traceProfile_, sessionGuid_);
    {
        const std::lock_guard lock(mutex_);
        evidence_.profile = traceProfile_;
        evidence_.systemEnableFlags = properties->EnableFlags;
    }

    TRACEHANDLE newSessionHandle = 0;
    ULONG status = ::StartTraceW(&newSessionHandle, sessionName_.c_str(), properties);
    {std::lock_guard<std::mutex> lock(mutex_);evidence_.startStatus = status;evidence_.startSucceeded = status == ERROR_SUCCESS;}
    if (status != ERROR_SUCCESS) {
        publishLastError(Win32ErrorText(L"StartTraceW", status));
        return false;
    }

    sessionHandle_.store(newSessionHandle);
    cleanupPending_.store(true, std::memory_order_release);
    stopRequested_.store(false);
    running_.store(true);

    // 先启动原消费线程，再逐个启用Provider；默认多Provider时不能在订阅循环中积压整机事件。
    // 同一logger和ProcessTrace继续拥有全部事件，失败仍沿原stopChecked清退，不新增采集线程。
    consumerFinished_.store(false, std::memory_order_release);
    try {
        workerThread_ = std::thread([this]() {
            workerLoop();
        });
    }
    catch (...) {
        consumerFinished_.store(true, std::memory_order_release);
        running_.store(false);
        {std::lock_guard<std::mutex> lock(mutex_);evidence_.threadStartFailed = true;}
        stopOwnedSession();
        publishLastError(L"failed to create ETW consumer thread");
        return false;
    }

    {
        std::unique_lock lock(mutex_); // 等待原消费句柄，等待期间释放状态锁，不能挡住worker发布结果。
        consumerOpened_.wait(lock, [this]() {
            return evidence_.openAttempted || consumerFinished_.load(std::memory_order_acquire);
        });
        if (!evidence_.openAttempted || evidence_.openStatus != ERROR_SUCCESS ||
            !evidence_.processAttempted) {
            lock.unlock();
            stop();
            return false;
        }
    }
    if (!enableProviders() || !running_.load()) {
        stop();
        return false;
    }

    publishStatus(L"ETW session started.");
    return true;
}

void EtwSessionController::stop() {
    (void)stopChecked();
}

bool EtwSessionController::stopChecked() {
    {
        const std::lock_guard lock(mutex_);
        stopRequested_.store(true);
        running_.store(false);
        // STOP flushes pending buffers; zero callbacks before STOP does not
        // establish loss. Premature consumer retirement is recorded separately.
    }
    stopOwnedSession();
    // logger 已清退时让 ProcessTrace 自行排空。仍持有 logger 时才用 CloseTrace 唤醒消费者。
    if (sessionHandle_.load() != 0 && !closeConsumer() && !consumerFinished_.load(std::memory_order_acquire)) {
        return false;
    }
    if (workerThread_.joinable()) {
        workerThread_.join();
        const std::lock_guard lock(mutex_);
        evidence_.consumerJoined = true;
    }
    stopOwnedSession();
    const bool consumerClosed = closeConsumer();
    const bool complete = sessionHandle_.load() == 0 && consumerClosed &&
        consumerHandle_.load() == INVALID_PROCESSTRACE_HANDLE;
    if (complete) {
        cleanupPending_.store(false, std::memory_order_release);
        sessionName_.clear();
        publishStatus(L"ETW session stopped.");
    } else {
        const auto state = evidence();
        const ULONG error = !consumerClosed ? state.closeStatus :
            (state.stopStatuses.empty() ? ERROR_GEN_FAILURE : state.stopStatuses.back());
        publishLastError(Win32ErrorText(!consumerClosed ? L"CloseTrace" : L"ControlTraceW(STOP)", error));
    }
    return complete;
}

bool EtwSessionController::running() const {
    return running_.load();
}
EtwSessionEvidence EtwSessionController::evidence() const {
    std::lock_guard<std::mutex> lock(mutex_);return evidence_;
}
// 对当前自有 logger 请求 STOP，将资源是否清退和原生统计是否回读分别写入证据。
void EtwSessionController::stopOwnedSession() {
    const std::lock_guard operation(resourceMutex_); // 串行化 STOP、消费打开和关闭。
    const auto handle = sessionHandle_.load(); // 本次启动获得的 logger 句柄。
    if (!handle || sessionName_.empty()) {
        return;
    }

    auto buffer = MakeTracePropertiesBuffer(sessionName_); // 接收本次 STOP 的属性和统计。
    auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buffer.data()); // Windows 回写位置。
    ApplyEtwTraceProfile(*properties, traceProfile_, sessionGuid_); // STOP必须沿本方会话GUID和handle，不能触及保留logger。
    const auto status = ::ControlTraceW(handle, sessionName_.c_str(), properties, EVENT_TRACE_CONTROL_STOP); // 原始结果码。
    // ControlTraceW 约定 MORE_DATA 在 STOP 生效后返回。NOT_FOUND 则只证明 logger 已不存在。
    const bool retired = status == ERROR_SUCCESS || status == ERROR_MORE_DATA ||
        status == ERROR_WMI_INSTANCE_NOT_FOUND;
    {
        const std::lock_guard lock(mutex_); // 同一次调用的结果一并写入状态快照。
        evidence_.stopStatuses.push_back(status);
        if (status == ERROR_SUCCESS) {
            evidence_.statisticsKnown = true;
            evidence_.eventsLost = properties->EventsLost;
            evidence_.logBuffersLost = properties->LogBuffersLost;
            evidence_.realTimeBuffersLost = properties->RealTimeBuffersLost;
        }
        if (retired) {
            evidence_.sessionStopped = true;
        }
    }
    if (retired) {
        sessionHandle_.store(0);
    }
}

bool EtwSessionController::setFilterConfig(const EtwFilterConfig& config, std::wstring& error) {
    if (!ValidateEtwFilterConfig(config, error)) {
        return false;
    }
    filterConfig_.store(std::make_shared<const EtwFilterConfig>(config));
    return true;
}
bool EtwSessionController::closeConsumer() {
    const std::lock_guard operation(resourceMutex_);
    const auto handle = consumerHandle_.load();
    if (handle == INVALID_PROCESSTRACE_HANDLE) return true;
    const bool beforeStop = sessionHandle_.load() != 0;
    const auto status = ::CloseTrace(handle);
    const bool closed = status == ERROR_SUCCESS || status == ERROR_CTX_CLOSE_PENDING || status == ERROR_INVALID_HANDLE;
    {
        const std::lock_guard lock(mutex_);
        evidence_.closeAttempted = true;
        evidence_.closeStatus = status;
        if (closed && beforeStop && evidence_.processAttempted) evidence_.tailDeliveryUnconfirmed = true;
    }
    if (closed) consumerHandle_.store(INVALID_PROCESSTRACE_HANDLE);
    return closed;
}

std::wstring EtwSessionController::lastError() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return lastError_;
}

VOID WINAPI EtwSessionController::EventRecordCallback(EVENT_RECORD* record) {
    if (record == nullptr || record->UserContext == nullptr) {
        return;
    }
    auto* controller = static_cast<EtwSessionController*>(record->UserContext);
    try {controller->handleEventRecord(record);}catch (...) {std::lock_guard<std::mutex> lock(controller->mutex_);controller->evidence_.callbackFailed = true;}
}

void EtwSessionController::handleEventRecord(EVENT_RECORD* record) {
    if (record == nullptr) {
        return;
    }

    const EVENT_HEADER& header = record->EventHeader;
    const bool support = traceProfile_ == EtwTraceProfile::KernelSyscallV1 &&
        IsKernelSyscallEventCategory(header.ProviderId, header.EventDescriptor.Opcode);
    {std::lock_guard<std::mutex> lock(mutex_);++evidence_.receivedEvents;}
    if (!support && !EventMatchesFilter(header.ProcessId, header.EventDescriptor.Level, filterState_)) {
        std::lock_guard<std::mutex> lock(mutex_);++evidence_.filteredEvents;
        return;
    }

    // 原生订阅无需构造本地化时间、字符串和摘要。旧回调照常取得格式化行。
    EventCallback callback; // 旧行的消费入口。
    RawEventCallback rawCallback; // 同时消费原生记录及旧行的入口。
    NativeRecordCallback nativeCallback; // 只接收原生记录的入口。
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        callback = eventCallback_;
        rawCallback = rawEventCallback_;
        nativeCallback = nativeRecordCallback_;
    }
    const auto config = filterConfig_.load(); // 同一事件固定使用一个规则快照。
    const bool preConfigured = !support && config && (!config->preSimple.fields.empty() ||
        !config->preSimple.providers.empty() || !config->preSimple.actions.empty() || !config->preGroups.empty());
    // 纯原生订阅在无规则时仍走原轻量路径；有前置条件则先完成字段投影。
    EtwEvent eventRow{};
    if (callback || rawCallback || preConfigured) {
        eventRow = DecodeEtwRecordSnapshot(*record, filterState_);
        if (!support && config && !EventMatchesEtwConfig(eventRow, *config, false)) {
            const std::lock_guard<std::mutex> lock(mutex_);
            ++evidence_.filteredEvents;
            return;
        }
    }
    if (nativeCallback) {
        try {
            nativeCallback(*record);
        } catch (...) {
            const std::lock_guard<std::mutex> lock(mutex_);
            evidence_.callbackFailed = true;
        }
    }
    if (!callback && !rawCallback) {
        return;
    }

    if (callback) {
        try {callback(eventRow);}catch (...) {std::lock_guard<std::mutex> lock(mutex_);evidence_.callbackFailed = true;}
    }
    if (rawCallback) {
        try {rawCallback(eventRow, *record);}catch (...) {std::lock_guard<std::mutex> lock(mutex_);evidence_.callbackFailed = true;}
    }
}

void EtwSessionController::workerLoop() {
    struct Finished final {
        std::atomic_bool& value;
        std::condition_variable& opened; // 中止路径也唤醒启动者，不让启动等待一个已经退出的worker。
        std::mutex& stateMutex; // 与启动者检查条件使用同一互斥边界，防止错过唤醒。
        ~Finished() {
            {
                const std::lock_guard lock(stateMutex);
                value.store(true, std::memory_order_release);
            }
            opened.notify_all();
        }
    } finished{consumerFinished_, consumerOpened_, mutex_};
    const std::wstring sessionName = sessionName_;

    EVENT_TRACE_LOGFILEW logFile{};
    logFile.LoggerName = const_cast<LPWSTR>(sessionName.c_str());
    logFile.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_REAL_TIME;
    if (traceProfile_ == EtwTraceProfile::KernelSyscallV1) logFile.ProcessTraceMode |= PROCESS_TRACE_MODE_RAW_TIMESTAMP;
    logFile.EventRecordCallback = &EtwSessionController::EventRecordCallback;
    logFile.Context = this;

    TRACEHANDLE traceHandle = INVALID_PROCESSTRACE_HANDLE;
    ULONG openStatus = ERROR_SUCCESS;
    bool dispatchProcessTrace = false;
    {
        // Keep the logger alive through the submitted OpenTrace call and handle publication.
        const std::lock_guard operation(resourceMutex_);
        {
            const std::lock_guard lock(mutex_);
            if (stopRequested_.load()) {
                evidence_.startupAbort = EtwStartupAbort::BeforeOpenTrace;
                return;
            }
        }
        traceHandle = ::OpenTraceW(&logFile);
        if (traceHandle == INVALID_PROCESSTRACE_HANDLE) openStatus = ::GetLastError();

        const std::lock_guard lock(mutex_);
        evidence_.openAttempted = true;
        evidence_.openStatus = openStatus;
        if (traceHandle != INVALID_PROCESSTRACE_HANDLE) {
            consumerHandle_.store(traceHandle);
            dispatchProcessTrace = !stopRequested_.load();
            if (dispatchProcessTrace) evidence_.processAttempted = true;
            else evidence_.startupAbort = EtwStartupAbort::BeforeProcessTrace;
        }
    }
    consumerOpened_.notify_all(); // 原生OpenTrace结果已经在状态锁内发布；之后启用Provider不再抢在打开之前。
    if (traceHandle == INVALID_PROCESSTRACE_HANDLE) {
        stopOwnedSession();
        const bool stopped = stopRequested_.load();
        running_.store(false);
        if (!stopped) {
            publishLastError(Win32ErrorText(L"OpenTraceW", openStatus));
        }
        return;
    }

    if (!dispatchProcessTrace) {
        closeConsumer();
        stopOwnedSession();
        running_.store(false);
        return;
    }

    TRACEHANDLE handles[] = { traceHandle };
    // A stop can still race the native call after dispatch was committed.
    // Keep its actual return code without inferring the cause from stop intent.
    const ULONG status = ::ProcessTrace(handles, 1, nullptr, nullptr);
    {
        const std::lock_guard operation(resourceMutex_);
        const std::lock_guard lock(mutex_);
        evidence_.processCompleted = true;
        evidence_.processStatus = status;
        if (sessionHandle_.load() != 0) evidence_.tailDeliveryUnconfirmed = true;
    }
    closeConsumer();
    stopOwnedSession();

    const bool stopped = stopRequested_.load();
    running_.store(false);
    if (status != ERROR_SUCCESS && status != ERROR_CANCELLED && !stopped) {
        publishLastError(Win32ErrorText(L"ProcessTrace", status));
    }
    else if (!stopped) {
        publishStatus(L"ETW session stopped.");
    }
}

bool EtwSessionController::enableProviders() {
    bool enabledAny = false;
    for (const EtwProviderPreset& provider : filterState_.providers) {
        if (!provider.enabled) {
            continue;
        }
        EtwProviderEvidence providerEvidence{provider.name, GuidToString(provider.providerGuid)}; // 当前Provider独立原码。
        ULONG status = ERROR_INVALID_HANDLE; // 消费打开失败时原worker可能已清退logger，不能再向失效句柄订阅。
        {
            const std::lock_guard operation(resourceMutex_); // 与原worker的STOP串行，不跨回调/状态通知持锁。
            const auto handle = sessionHandle_.load(); // 仅本轮仍持有的logger可接受启用请求。
            if (handle && !stopRequested_.load()) {
                if (traceProfile_ == EtwTraceProfile::KernelSyscallV1) {
                    // 经典system事件已随本次StartTrace EnableFlags订阅，不能再以类别GUID调用EnableTraceEx2。
                    providerEvidence.systemEnableFlags = true;
                    status = ERROR_SUCCESS;
                } else {
                    status = EnableProviderWithHeaderPids(handle, provider, nativeHeaderPids_, providerEvidence);
                }
            }
        }
        providerEvidence.status = status;
        {std::lock_guard<std::mutex> lock(mutex_);evidence_.providers.push_back(std::move(providerEvidence));}
        if (status != ERROR_SUCCESS) {
            publishLastError(Win32ErrorText(L"EnableTraceEx2", status));
            continue;
        }
        enabledAny = true;
    }

    if (!enabledAny) {
        publishLastError(L"No ETW providers are enabled.");
    }
    return enabledAny;
}

// 动态接续前扩展原生报头范围，保留原logger和已启用目录；本端过滤仍是最终范围判据。
bool EtwSessionController::setHeaderPidFilter(std::span<const std::uint32_t> headerPids)
{
    std::vector<std::uint32_t> next; // 最多Windows规定的8个PID，不按全部目标数分配原生描述符。
    if (headerPids.size() <= MAX_EVENT_FILTER_PID_COUNT &&
        std::none_of(headerPids.begin(), headerPids.end(), [](auto pid) { return pid == 0; }))
    {
        next.assign(headerPids.begin(), headerPids.end());
    }
    const std::lock_guard operation(resourceMutex_); // 与STOP、OpenTrace和其它范围更新串行。
    const auto session = sessionHandle_.load();
    if (!session || stopRequested_.load())
    {
        return false;
    }
    if (traceProfile_ == EtwTraceProfile::KernelSyscallV1) return headerPids.empty(); // system支持记录不能动态按报头删依赖。
    if (next == nativeHeaderPids_)
    {
        return true;
    }
    const auto providers = evidence().providers; // 固定本轮实际成功启用的Provider，不重试原来的Enable失败项。
    bool complete = true;
    for (std::size_t index = 0; index < providers.size(); ++index)
    {
        if (providers[index].status != ERROR_SUCCESS)
        {
            continue;
        }
        const auto preset = std::find_if(filterState_.providers.begin(), filterState_.providers.end(), [&](const auto& item)
        {
            return item.enabled && GuidToString(item.providerGuid) == providers[index].guid;
        });
        if (preset == filterState_.providers.end())
        {
            complete = false;
            continue;
        }
        if (preset->payloadTargetRouting) continue; // 其订阅不依赖header PID集合；保留原独立Enable回执，不重复启用。
        auto updated = providers[index]; // 原启用状态不因更新失败伪称禁用，筛选状态保存单独原码。
        const auto status = EnableProviderWithHeaderPids(session, *preset, next, updated);
        if (status != ERROR_SUCCESS)
        {
            updated.headerPidFilterStatus = status;
            updated.headerPidFilterApplied = providers[index].headerPidFilterApplied; // 失败时旧原生范围仍可能有效。
            complete = false;
        }
        const std::lock_guard lock(mutex_);
        evidence_.providers[index] = std::move(updated);
    }
    if (complete)
    {
        nativeHeaderPids_ = std::move(next);
    }
    return complete;
}

void EtwSessionController::publishStatus(const std::wstring& text) {
    StatusCallback callback;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        lastError_ = text;
        callback = statusCallback_;
    }
    if (callback) {
        callback(text);
    }
}

void EtwSessionController::publishLastError(const std::wstring& text) {
    publishStatus(text);
}

} // namespace ks::r3::monitor
