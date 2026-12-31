#include <WinSock2.h>
#include <WS2tcpip.h>

#include "SandboxEventProjection.h"
#include "../Project/ProjectProcessStartCorrelation.h"
#include "../Project/ProjectStorage.h"
#include "../../../shared/evidence/BehaviorAnalysisEtwProvider.h"
#include "../../../shared/usermode/backend/monitor/EtwRecordReplay.h"

#include <Windows.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <evntcons.h>

#pragma comment(lib, "Ws2_32.lib")

namespace Ksword::BehaviorAnalysis::Rules {
namespace {

// 比较已采字段名，不受当前用户区域设置影响；返回ASCII大小写无关匹配结果。
bool SameKey(std::string_view first, std::string_view second)
{
    if (first.size() != second.size()) return false;
    for (std::size_t index = 0; index < first.size(); ++index)
    {
        const auto lower = [](unsigned char value)
        {
            return value >= 'A' && value <= 'Z' ? value + ('a' - 'A') : value;
        };
        if (lower(static_cast<unsigned char>(first[index])) != lower(static_cast<unsigned char>(second[index]))) return false;
    }
    return true;
}

// 为原规则提供来源级别名；原Data字段优先，不按ruleId进行特例转译。
void Alias(SandboxEventProjection& projection, std::string_view key, std::string_view alias)
{
    const auto existing = std::find_if(projection.data.begin(), projection.data.end(), [&](const auto& item)
    {
        return SameKey(item.first, alias);
    }); // 已有真实字段不能被报头/显示别名覆盖。
    if (existing != projection.data.end()) return;
    const auto found = std::find_if(projection.data.begin(), projection.data.end(), [&](const auto& item)
    {
        return SameKey(item.first, key);
    }); // 大小写差异不产生第二份来源事实。
    if (found != projection.data.end()) projection.data.emplace(std::string(alias), found->second);
}

// 从原Data字段按来源优先级选择顶部文本，缺值及失败质量原样传递。
void Top(const SandboxEventProjection& projection, std::initializer_list<std::string_view> keys,
    SandboxEventProjection::Text& target)
{
    for (const auto key : keys)
    {
        const auto found = std::find_if(projection.data.begin(), projection.data.end(), [&](const auto& item)
        {
            return SameKey(item.first, key);
        }); // 不读其它行，不以当前现场补值。
        if (found != projection.data.end())
        {
            target = found->second;
            return;
        }
    }
}

// 将原采集UTF-16转换为UTF-8；非法编码保持未采，不以替换字符制造可匹配数据。
SandboxEventProjection::Text Utf8(std::wstring_view text)
{
    SandboxEventProjection::Text result; // 转换后拥有数据，不引用原ETW map。
    if (text.empty())
    {
        result.quality = Quality::Known;
        return result;
    }
    const auto count = static_cast<int>(text.size()); // ETW字符串受原解码预算限制。
    const int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        text.data(), count, nullptr, 0, nullptr, nullptr);
    if (bytes <= 0)
    {
        return result;
    }
    result.value.resize(static_cast<std::size_t>(bytes));
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), count,
        result.value.data(), bytes, nullptr, nullptr) == bytes)
    {
        result.quality = Quality::Known;
    }
    return result;
}

// 取原同包字段，保持原quality；数值只做无损十进制显示，不换成成功或执行结论。
SandboxEventProjection::Text FromField(const FieldSample& field)
{
    SandboxEventProjection::Text result{{}, field.quality}; // 类型及完整性已由生产投影定义。
    if (const auto* textValue = std::get_if<std::string_view>(&field.value))
    {
        result.value = *textValue;
    }
    else if (const auto* integerValue = std::get_if<std::uint64_t>(&field.value))
    {
        result.value = std::to_string(*integerValue);
    }
    else if (const auto* booleanValue = std::get_if<bool>(&field.value))
    {
        result.value = *booleanValue ? "true" : "false";
    }
    else if (field.quality == Quality::Known)
    {
        result.quality = Quality::NotCollected; // 集合/地址快照不串成可伪匹配字符串。
    }
    // 无标量载荷时仍保留显式Null、拒绝访问及读取失败，不能一律降为“未采”。
    return result;
}

// 已校验网络字节序地址转换为标准IPv4或IPv6文本；不用当前端点表反查身份。
std::string Address(const ks::cli::behavior_analysis::archive::NetworkEndpointMetadata& endpoint,
    ks::cli::behavior_analysis::archive::NetworkFamily family)
{
    namespace archive = ks::cli::behavior_analysis::archive;
    std::array<char, INET6_ADDRSTRLEN> text{}; // 系统标准格式支持IPv6零压缩，不启动网络会话。
    const auto addressFamily = family == archive::NetworkFamily::IPv4 ? AF_INET : AF_INET6;
    return InetNtopA(addressFamily, endpoint.address.data(), text.data(), text.size())
        ? std::string(text.data()) : std::string{};
}

// 用原Provider GUID及正式事件号投影明确类型，不依赖可编辑目录名、中文动作或摘要子串。
std::string_view EtwType(const ks::r3::monitor::EtwEvent& event)
{
    auto provider = event.providerText; // GUID只进行ASCII大小写规范化，仍核对完整身份。
    std::transform(provider.begin(), provider.end(), provider.begin(), [](wchar_t character)
    {
        return character >= L'A' && character <= L'F'
            ? static_cast<wchar_t>(character + (L'a' - L'A')) : character;
    });
    if (provider == L"{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}")
    {
        constexpr std::array<std::string_view, 7> types{
            "process.event", "process.start", "process.exit", "thread.start",
            "thread.exit", "image.load", "image.unload"}; // Kernel-Process正式事件1–6。
        return event.eventId < types.size() ? types[event.eventId] : "process.event";
    }
    if (provider == L"{edd08927-9cc4-4e65-b970-c2560fb5c289}") return "file.etw";
    if (provider == L"{70eb4f03-c1de-4f73-a051-33d13d5413bd}") return "registry.etw";
    const auto resource = event.filterFields.find("resource_type"); // 复用既有Provider目录的明确资源分类。
    if (resource != event.filterFields.end() && resource->second == L"网络") return "network.etw";
    return "etw.event"; // 未明确支持的Provider保留原始身份，不猜业务事件种类。
}

// 仅接受可识别的本地完整文件路径。设备卷号保留原文，绝不据当前挂载状态补盘符。
bool CompleteFilePath(std::string_view path)
{
    constexpr std::string_view device = "\\Device\\HarddiskVolume";
    if (path.size() > 3 && path[1] == ':' && path[2] == '\\' &&
        ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')))
    {
        path.remove_prefix(3);
    }
    else if (SameKey(path.substr(0, device.size()), device))
    {
        const auto slash = path.find('\\', device.size());
        if (slash == path.npos || slash == device.size() ||
            path.find_first_not_of("0123456789", device.size()) != slash) return false;
        path.remove_prefix(slash + 1);
    }
    else return false;
    if (path.find_first_of("/:*?\"<>|") != path.npos ||
        std::any_of(path.begin(), path.end(), [](unsigned char c) { return c < 32; })) return false;
    while (!path.empty())
    {
        const auto slash = path.find('\\');
        const auto part = path.substr(0, slash);
        if (part.empty() || part.back() == '.' || part.back() == ' ') return false;
        if (slash == path.npos) return true;
        path.remove_prefix(slash + 1);
    }
    return false;
}

// 调用时尚未加入筛选别名。TDH 将属性名转为小写，冲突的同名原值不能择一。
SandboxEventProjection::Text RegistryProperty(const SandboxEventProjection& projection, std::string_view field)
{
    SandboxEventProjection::Text result;
    for (const auto& [name, text] : projection.data)
    {
        if (!SameKey(name, field)) continue;
        if (text.quality != Quality::Known || (result.quality == Quality::Known && result.value != text.value))
            return {{}, Quality::DecodeFailed};
        result = text;
    }
    return result;
}

// manifest 的 Status 是 UInt32 / HexInt32。只认零成功和 NTSTATUS 明确错误。
// 挂起、信息、警告、格式错误及缺失值均不足以确认设置的结果。
RegistrySetState RegistryResult(std::string_view text)
{
    const bool hex = text.starts_with("0x") || text.starts_with("0X");
    if (hex) text.remove_prefix(2);
    if (text.empty() || text.size() > (hex ? 8u : 10u)) return RegistrySetState::StatusUnknown;
    std::uint32_t status = 0;
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, status, hex ? 16 : 10);
    if (parsed.ec != std::errc{} || parsed.ptr != end) return RegistrySetState::StatusUnknown;
    if (status == 0) return RegistrySetState::Succeeded;
    return (status >> 30) == 3 ? RegistrySetState::Failed : RegistrySetState::StatusUnknown;
}

SandboxEventProjection::Text RegistryTarget(const SandboxEventProjection& projection)
{
    const auto key = RegistryProperty(projection, "KeyName");
    const auto value = RegistryProperty(projection, "ValueName");
    if (key.quality != Quality::Known) return key;
    if (value.quality != Quality::Known) return value;
    // 只转换显式机器根。无名默认值及名字本身含分隔符时没有唯一的 Sigma 路径。
    constexpr std::string_view machine = "\\REGISTRY\\MACHINE\\";
    std::string_view path = key.value;
    if (!SameKey(path.substr(0, machine.size()), machine) || value.value.empty() ||
        value.value.find('\\') != value.value.npos || value.value.find('\0') != value.value.npos ||
        path.find('\0') != path.npos) return {{}, Quality::Unsupported};
    path.remove_prefix(machine.size());
    if (path.empty() || path.front() == '\\' || path.back() == '\\' || path.find("\\\\") != path.npos)
        return {{}, Quality::Unsupported};
    // 归档没有记录当时 CurrentControlSet 指向哪个控制集。不能以拼写不同反证否定条件。
    constexpr std::string_view system = "SYSTEM\\";
    if (SameKey(path.substr(0, system.size()), system))
    {
        const auto rest = path.substr(system.size());
        const auto branch = rest.substr(0, rest.find('\\'));
        if (SameKey(branch, "CurrentControlSet") || SameKey(branch.substr(0, 10), "ControlSet"))
            return {{}, Quality::Unsupported};
    }
    return {"HKLM\\" + std::string(path) + "\\" + value.value, Quality::Known};
}

// Kernel-Registry SetValueKey v0. Read only the current value. Confirm its
// byte range and all relevant TDH properties against this same archived row.
SandboxEventProjection::Text RegistryDetails(const ks::r3::monitor::EtwRecordReplay& replay,
    const SandboxEventProjection& projection)
{
    constexpr GUID provider{0x70eb4f03, 0xc1de, 0x4f73, {0xa0, 0x51, 0x33, 0xd1, 0x3d, 0x54, 0x13, 0xbd}};
    const auto& raw = replay.raw;
    const auto& descriptor = raw.descriptor;
    if (!replay.headerMetadataComplete || !replay.payloadComplete || !replay.layoutKnown || !replay.decodeAttempted ||
        raw.malformedPayload || raw.payloadPrefix.size() != raw.originalPayloadBytes ||
        !IsEqualGUID(raw.provider, provider) || descriptor.id != 5 || descriptor.version != 0 ||
        descriptor.task != 0 || descriptor.opcode != 36 || !(descriptor.keyword & 0x100)) return {};
    const auto type = RegistryProperty(projection, "Type");
    const auto size = RegistryProperty(projection, "DataSize");
    const auto captured = RegistryProperty(projection, "CapturedDataSize");
    const auto data = RegistryProperty(projection, "CapturedData");
    for (const auto* field : {&type, &size, &captured, &data})
        if (field->quality != Quality::Known) return {{}, field->quality};

    const SandboxEventProjection::Text invalid{{}, Quality::DecodeFailed};
    const std::span<const std::uint8_t> bytes(raw.payloadPrefix);
    const auto u16 = [&](std::size_t at) -> unsigned {
        return unsigned(bytes[at]) | (unsigned(bytes[at + 1]) << 8);
    };
    const auto u32 = [&](std::size_t at) { return u16(at) | (u16(at + 2) << 16); };
    std::size_t at = (raw.headerFlags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8; // KeyObject
    if (bytes.size() < at + 12 || u32(at) != 0) return invalid;
    const auto kind = u32(at + 4), declared = u32(at + 8);
    if (type.value != std::to_string(kind) || size.value != std::to_string(declared)) return invalid;
    at += 12;
    for (const auto name : {"KeyName", "ValueName"}) {
        std::wstring original;
        while (bytes.size() - at >= 2 && u16(at)) {
            original.push_back(static_cast<wchar_t>(u16(at)));
            at += 2;
        }
        if (bytes.size() - at < 2) return invalid;
        at += 2;
        const auto decoded = Utf8(original);
        const auto property = RegistryProperty(projection, name);
        if (property.quality != Quality::Known) return {{}, property.quality};
        if (decoded.quality != Quality::Known || decoded.value != property.value) return invalid;
    }
    if (bytes.size() - at < 2) return invalid;
    const auto length = u16(at);
    at += 2;
    if (captured.value != std::to_string(length) || length > bytes.size() - at || length > declared)
        return invalid;
    // PreviousDataType, PreviousDataSize and PreviousDataCapturedSize follow
    // the new bytes. Verify the frame ends there without reading the old value.
    const auto tail = at + length;
    if (bytes.size() - tail < 10 || bytes.size() - tail - 10 != u16(tail + 8)) return invalid;
    if (length < declared) return {{}, Quality::Truncated};
    if (kind != REG_DWORD && kind != REG_SZ) return {{}, Quality::Unsupported};
    if ((kind == REG_DWORD && length != 4) || (kind == REG_SZ && (length < 4 || length % 2))) return invalid;

    // TDH exposes xs:hexBinary in byte order, not a numeric DWORD.
    std::string_view hex = data.value;
    if (hex.starts_with("0x") || hex.starts_with("0X")) hex.remove_prefix(2);
    if (hex.size() != 2 * length) return invalid;
    for (std::size_t i = 0; i < length; ++i) {
        unsigned byte = 0;
        const auto first = hex.data() + 2 * i;
        const auto parsed = std::from_chars(first, first + 2, byte, 16);
        if (parsed.ec != std::errc{} || parsed.ptr != first + 2 || byte != bytes[at + i]) return invalid;
    }
    if (kind == REG_DWORD) {
        constexpr char digits[] = "0123456789ABCDEF";
        std::string value = "DWORD (0x";
        for (auto i = tail; i > at; --i) {
            const auto byte = bytes[i - 1];
            value.push_back(digits[byte >> 4]);
            value.push_back(digits[byte & 15]);
        }
        value.push_back(')');
        return {std::move(value), Quality::Known};
    }
    if (u16(tail - 2)) return invalid;
    std::wstring value;
    for (; at < tail - 2; at += 2) {
        if (!u16(at)) return invalid; // Embedded NUL or a second terminator.
        value.push_back(static_cast<wchar_t>(u16(at)));
    }
    auto decoded = Utf8(value);
    if (decoded.quality != Quality::Known) return invalid;
    return decoded;
}

}

// 所有顶部文本和Data值由本对象拥有，索引只在求值期间借用。
SandboxRuleEvent SandboxEventProjection::View() const
{
    fields_.clear();
    fields_.reserve(data.size());
    for (const auto& [name, value] : data)
    {
        fields_.push_back({name, value.value, value.quality}); // 索引与拥有型map的稳定元素对应。
    }
    SandboxRuleEvent event; // 不将进程名集合缺失伪装成完整空集合。
    event.eventType = eventType.value;
    event.eventTypeQuality = eventType.quality;
    event.path = path.value;
    event.pathQuality = path.quality;
    event.commandLine = commandLine.value;
    event.commandLineQuality = commandLine.quality;
    event.processName = processName.value;
    event.processNameQuality = processName.quality;
    event.source = source.value;
    event.sourceQuality = source.quality;
    event.eligible = eligible;
    event.eligibleQuality = eligibleQuality;
    event.fields = fields_;
    event.sourceEvidence = sourceEvidence.isNull() ? nullptr : &sourceEvidence;
    event.imageLoaded = imageLoaded.value;
    event.imageLoadedQuality = imageLoaded.quality;
    event.fileCreated = fileCreated;
    event.fileCreationDescriptorMissing = fileCreationDescriptorMissing;
    event.targetFilename = targetFilename.value;
    event.targetFilenameQuality = targetFilename.quality;
    event.registrySet = registrySet;
    event.targetObject = targetObject.value;
    event.targetObjectQuality = targetObject.quality;
    event.registryDetails = registryDetails.value;
    event.registryDetailsQuality = registryDetails.quality;
    return event;
}

// API字段别名在来源层一次定义，所有原规则使用同一组键，禁止按单条ruleId特例转译。
SandboxEventProjection ProjectSandboxApiEvent(std::span<const FieldSample> fields)
{
    SandboxEventProjection result; // 当前行独立拥有规范文本，不引用下一行字段缓冲。
    result.eventType = {"api.call", Quality::Known};
    result.source = {"ksword-api-call-v1", Quality::Known};
    for (const auto& field : fields)
    {
        result.data.emplace(std::string(field.id), FromField(field)); // 真实canonical字段同时可被原data条件引用。
        if (field.id == "sandbox.eligible" && field.quality == Quality::Known)
        {
            if (const auto* value = std::get_if<bool>(&field.value))
            {
                result.eligible = *value;
                result.eligibleQuality = Quality::Known;
            }
        }
    }
    const auto alias = [&](std::string_view from, std::string_view to)
    {
        const auto found = result.data.find(from); // 只映射已经存在的同包值。
        if (found != result.data.end()) result.data.emplace(std::string(to), found->second);
    };
    for (const auto& [from, to] : {std::pair{"sandbox.api", "api"},
        {"sandbox.operation", "operation"}, {"sandbox.operationName", "operationName"},
        {"sandbox.details", "details"}, {"actor.pid", "processId"},
        {"sandbox.tid", "threadId"}, {"module.name", "moduleName"},
        {"registry.path", "keyPath"}, {"registry.valueName", "valueName"},
        {"file.path", "fileName"}, {"file.path", "filePath"},
        {"file.sourcePath", "sourcePath"}, {"service.name", "serviceName"},
        {"process.commandLine", "commandLine"},
        {"network.host", "host"}, {"network.port", "port"}})
    {
        alias(from, to); // 此表按来源字段定义，不依赖当前规则库内容。
    }
    const auto top = [&](std::initializer_list<std::string_view> names, SandboxEventProjection::Text& text)
    {
        for (const auto name : names)
        {
            if (const auto found = result.data.find(name); found != result.data.end())
            {
                text = found->second;
                return;
            }
        }
    };
    top({"file.path", "registry.path"}, result.path); // 只发布调用对象路径；导出模块名不冒充被操作路径。
    top({"process.commandLine"}, result.commandLine); // 创建请求命令行，不冒充调用方进程的命令行。
    return result;
}

// 原ETW属性与原筛选别名分别保留；原始provider/event编号始终存在，不依赖资源翻译文本。
static SandboxEventProjection ProjectEtwFields(const ks::r3::monitor::EtwEvent& event, bool headerMetadataComplete,
    const ks::r3::monitor::EtwRecordReplay* replay)
{
    SandboxEventProjection result;
    result.eventType = {std::string(EtwType(event)), Quality::Known};
    result.source = {"ksword-etw-v1", Quality::Known};
    const auto provider = Utf8(event.providerText); // 实际GUID来源，不依赖资源显示名。
    const auto ownProvider = "{" + std::string(ks::behavior_analysis::etw::kProviderId) + "}";
    result.eligible = !SameKey(provider.value, ownProvider); // Agent生命周期仍可查看，不作为样本业务。
    result.eligibleQuality = Quality::Known;
    for (const auto& [name, value] : event.dataFields)
    {
        auto key = Utf8(name); // TDH真实顶层标量，不解析summary。
        if (key.quality == Quality::Known) result.data.emplace(std::move(key.value), Utf8(value));
    }
    // Kernel-File #30 v0/v1 是专用 CreateNewFile，#12 Create 包含打开请求。
    // 原始归档回放只有载荷完整才解 TDH。此处在加入筛选别名前读取唯一原字段。
    const bool file30 = result.eventType.value == "file.etw" && event.eventId == 30;
    // 只看 reader 确认的整组缺失，不能从零值或缺少 FileName 反推旧档。
    result.fileCreationDescriptorMissing = file30 && !headerMetadataComplete;
    if (file30 && headerMetadataComplete && event.task == 30 && event.version <= 1 &&
        event.opcode == 0 && (event.keyword & 0x1000) != 0)
    {
        result.fileCreated = true;
        for (const auto& [name, text] : result.data)
        {
            if (!SameKey(name, "FileName")) continue; // 正式 TDH 解码统一小写。
            if (text.quality != Quality::Known || !CompleteFilePath(text.value) ||
                (result.targetFilename.quality == Quality::Known && result.targetFilename.value != text.value))
            {
                result.targetFilename = {{}, Quality::DecodeFailed};
                break;
            }
            result.targetFilename = text;
        }
    }
    if (result.eventType.value == "registry.etw" && event.eventId == 5)
    {
        // Kernel-Registry #5 v0 SetValueKey。#6 删除、#7 查询及其它来源永不进入此分支。
        if (!headerMetadataComplete || event.version != 0 || event.task != 0 || event.opcode != 36 ||
            (event.keyword & 0x100) == 0)
            result.registrySet = RegistrySetState::DescriptorUnknown;
        else
        {
            const auto status = RegistryProperty(result, "Status");
            result.registrySet = status.quality == Quality::Known ? RegistryResult(status.value) :
                RegistrySetState::StatusUnknown;
            if (result.registrySet == RegistrySetState::Succeeded) {
                result.targetObject = RegistryTarget(result);
                if (replay) result.registryDetails = RegistryDetails(*replay, result);
            }
        }
    }
    if (result.eventType.value == "image.load")
    {
        // EtwType 已核对 Kernel-Process GUID 和事件号 5。只取原属性，不能把
        // 合并后的 image_path、报头进程名或其它事件上的同名字段作为模块路径。
        for (const auto& [name, text] : result.data)
        {
            if (!SameKey(name, "FileName") && !SameKey(name, "ImageLoaded") &&
                !SameKey(name, "ImageName") && !SameKey(name, "ImageFileName")) continue;
            const auto& path = text.value;
            // 保留原 NT、UNC 或盘符路径。只有文件名不能据以否定目录条件。
            const bool rooted = path.starts_with('\\') || (path.size() > 3 &&
                ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) &&
                path[1] == ':' && path[2] == '\\');
            if (text.quality != Quality::Known || !rooted || path.back() == '\\' || path.find('\0') != std::string::npos ||
                (result.imageLoaded.quality == Quality::Known && result.imageLoaded.value != text.value))
            {
                result.imageLoaded = {{}, Quality::DecodeFailed};
                break;
            }
            result.imageLoaded = text;
        }
    }
    for (const auto& [name, value] : event.filterFields)
    {
        result.data.try_emplace(name, Utf8(value)); // 原属性优先，筛选语义别名不覆盖同名原值。
    }
    // 原字段名与原有筛选别名均保留；只有名称对应的真实字段才能提升为原规则顶部值。
    if (ks::r3::monitor::IsEtwImageEvent(event)) {
        if (const auto name = ks::r3::monitor::EtwImageProcessName(event)) result.processName = Utf8(*name);
        Top(result, {"filename", "imageloaded", "imagename", "imagefilename", "imagepath", "image_path"}, result.path);
    } else {
        Top(result, {"processname", "imagename", "imagefilename", "process_name"}, result.processName);
        Top(result, {"filename", "filepath", "openpath", "imagepath", "keyname", "keypath", "objectname",
            "file_path", "registry_key_path", "image_path"}, result.path);
    }
    Top(result, {"commandline"}, result.commandLine); // scriptblocktext的显示别名不是进程命令行。
    for (const auto& [from, to] : {std::pair{"provider_name", "provider"}, {"provider_guid", "provider"},
        {"provider_guid", "providerGuid"}, {"event_id", "eventId"},
        {"event_name", "eventName"}, {"header_pid", "headerPid"}, {"header_tid", "headerTid"},
        {"registry_value_name", "valueName"}, {"source_ip", "sourceAddress"},
        {"destination_ip", "destinationAddress"}, {"source_port", "sourcePort"},
        {"destination_port", "destinationPort"}})
    {
        Alias(result, from, to); // 来源级确定别名，不注入sampleCorrelation或外部采集器身份。
    }
    return result;
}

SandboxEventProjection ProjectSandboxEtwEvent(const ks::r3::monitor::EtwEvent& event, bool headerMetadataComplete)
{
    return ProjectEtwFields(event, headerMetadataComplete, nullptr);
}

SandboxEventProjection ProjectSandboxArchivedEtwEvent(const ks::r3::monitor::EtwRecordReplay& replay)
{
    return ProjectEtwFields(replay.event, replay.headerMetadataComplete, &replay);
}

// 同条ETW证明实际启动，独立原回调提供命令行；关联不授目标跟踪或任意现场读取资格。
SandboxEventProjection ProjectSandboxCorrelatedProcessStartEvent(const ks::r3::monitor::EtwEvent& event,
    const ProcessStartRuleMaterial& material)
{
    auto result = ProjectSandboxEtwEvent(event); // 原ETW路径、类型与其它属性仍由既有解码器产生。
    if (result.eventType.value != "process.start" || result.eventType.quality != Quality::Known ||
        !ProjectStorage::IsString(material.evidence, "kind", "etw-callback-process-start-evidence-v1"))
    {
        return result;
    }
    result.source = {kCorrelatedProcessStartSource, Quality::Known};
    result.sourceEvidence = material.evidence;
    result.commandLine = {}; // 部分正文不进入匹配，已知完整空值则由optional空串保留。
    for (auto iterator = result.data.begin(); iterator != result.data.end();)
    {
        if (SameKey(iterator->first, "commandline")) iterator = result.data.erase(iterator);
        else ++iterator;
    }
    if (material.commandLine)
    {
        result.commandLine = {*material.commandLine, Quality::Known};
        result.data.emplace("CommandLine", result.commandLine);
    }
    return result;
}

// 报文只投影实际流元字段；捕获长度与原长独立，零流量/零端口保持原值。
SandboxEventProjection ProjectSandboxNetworkEvent(
    const ks::cli::behavior_analysis::archive::NetworkFlowMetadata& flow,
    const ks::cli::behavior_analysis::archive::NetworkCaptureSummary& capture)
{
    namespace archive = ks::cli::behavior_analysis::archive;
    SandboxEventProjection result;
    result.eventType = {"network.packet", Quality::Known};
    result.source = {"ksword-network-v1", Quality::Known};
    result.eligible = true;
    result.eligibleQuality = Quality::Known;
    const auto add = [&](std::string name, std::string text)
    {
        result.data.emplace(std::move(name), SandboxEventProjection::Text{std::move(text), Quality::Known});
    };
    add("sourceAddress", Address(flow.sourceField, flow.family));
    add("destinationAddress", Address(flow.destinationField, flow.family));
    if (flow.sourceField.port) add("sourcePort", std::to_string(*flow.sourceField.port));
    if (flow.destinationField.port) add("destinationPort", std::to_string(*flow.destinationField.port));
    const bool outbound = flow.direction == archive::NetworkDirection::Outbound; // 归档已核验的流向决定本地/远端角色。
    const auto& local = outbound ? flow.sourceField : flow.destinationField; // 不依赖当前系统端点表。
    const auto& remote = outbound ? flow.destinationField : flow.sourceField; // 入站来源才是远端。
    add("localAddress", Address(local, flow.family));
    add("remoteAddress", Address(remote, flow.family));
    if (local.port) add("localPort", std::to_string(*local.port));
    if (remote.port) add("remotePort", std::to_string(*remote.port));
    add("protocol", flow.transport == archive::NetworkTransport::Tcp ? "tcp" : "udp");
    add("direction", flow.direction == archive::NetworkDirection::Inbound ? "inbound" : "outbound");
    add("capturedLength", std::to_string(capture.capturedLength));
    if (capture.originalLength) add("originalLength", std::to_string(*capture.originalLength));
    // 弱归属只保留PID及显式来源，不用当前PID查名称或给出原规则样本归属。
    if (flow.processId) add("processId", std::to_string(flow.processId));
    if (flow.processAttribution == archive::NetworkFlowMetadata::ProcessAttribution::VerifiedInstance)
    {
        if (flow.processCreatedUtc100ns) add("processCreationFileTime", std::to_string(flow.processCreatedUtc100ns));
    }
    return result;
}

}
