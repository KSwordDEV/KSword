#include "EtwRecordReplay.h"

#include "../../../evidence/ArchivedEtwObservation.h"

#include <objbase.h>
#include <tdh.h>

#include <array>
#include <bit>
#include <charconv>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>

#pragma comment(lib, "Ole32.lib")

namespace ks::r3::monitor {
namespace {

using JsonValue = Ksword::Evidence::JsonValue;
using JsonType = Ksword::Evidence::JsonType;

// 输入当前writer的窄整数节点及最大值，只接纳JSON UInt，不将字符串或有符号整数变成原生字段。
std::optional<std::uint64_t> ReadNarrow(const JsonValue* field, std::uint64_t maximum)
{
    std::uint64_t value = 0; // 经类型和范围检查后才可缩窄。
    if (!field || field->type() != JsonType::UInt || !field->tryGetU64(value) || value > maximum)
    {
        return {};
    }
    return value;
}

// 输入writer保存的十进制字符串，输出无损u64；拒绝其它类型、前导零、符号、空串和尾随字符。
std::optional<std::uint64_t> ReadDecimal(const JsonValue* field)
{
    std::string digits; // JsonValue的拥有型读取，后续from_chars不依赖输入临时对象。
    if (!field || !field->tryGetString(digits) || digits.empty() || digits.size() > 20 ||
        (digits.size() > 1 && digits.front() == '0'))
    {
        return {};
    }
    std::uint64_t value = 0;
    const char* end = digits.data() + digits.size(); // 要求整个原字段均为合法十进制数字。
    const auto [next, error] = std::from_chars(digits.data(), end, value);
    return error == std::errc{} && next == end ? std::optional{value} : std::nullopt;
}

// 输入归档的小写、无括号GUID文本，Windows原生解析实际GUID；零GUID仍是合法的已存原值。
bool ParseGuid(std::string_view text, GUID& output)
{
    if (text.size() != 36)
    {
        return false;
    }
    std::array<wchar_t, 39> wide{}; // 包含两侧大括号和终止零，避免原生API接受其它文本形式。
    wide[0] = L'{';
    wide[37] = L'}';
    for (std::size_t index = 0; index < text.size(); ++index)
    {
        const char value = text[index]; // 同基础reader采用相同规范文本，不引入第二种归档表示。
        const bool separator = index == 8 || index == 13 || index == 18 || index == 23;
        if (separator ? value != '-' : !((value >= '0' && value <= '9') || (value >= 'a' && value <= 'f')))
        {
            return false;
        }
        wide[index + 1] = static_cast<wchar_t>(value);
    }
    return CLSIDFromString(wide.data(), &output) == S_OK;
}

// 只从JSON字符串读取活动GUID；null的related项由调用方单独处理，不把null当作零GUID。
bool ReadGuid(const JsonValue* field, GUID& output)
{
    std::string text; // 原归档GUID字符串，最长36字节才会进入原生解析。
    return field && field->tryGetString(text) && ParseGuid(text, output);
}

// 已存头标志必须明确指定单一位宽；经典/trace-message还需要此Passive结构没有保存的头信息。
bool HasKnownLayout(const PassiveEtwRecord& record, bool headerMetadataComplete)
{
    const bool bits32 = (record.headerFlags & EVENT_HEADER_FLAG_32_BIT_HEADER) != 0;
    const bool bits64 = (record.headerFlags & EVENT_HEADER_FLAG_64_BIT_HEADER) != 0;
    constexpr auto unsupported = EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_TRACE_MESSAGE;
    return headerMetadataComplete && bits32 != bits64 && !(record.headerFlags & unsupported);
}

// 输入本条归档的UTF-8名称，严格转换为共享筛选文本；坏编码保持未知，不查询系统补全。
std::wstring CapturedNameText(const std::string& name)
{
    const auto length = static_cast<int>(name.size()); // writer/reader已将名称限制在1024字节内。
    const int required = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name.data(), length, nullptr, 0);
    if (required <= 0)
    {
        return {};
    }
    std::wstring result(required, L'\0'); // 自持有的UTF-16结果，不依赖归档缓冲。
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name.data(), length, result.data(), required) != required)
    {
        return {};
    }
    return result;
}

// 输入同条已采名称，保留header专属别名；共享解码完成后才允许作为缺失process_name的同PID回退。
void ApplyCapturedName(EtwEvent& event, const PassiveEtwRecord& record, bool processAlias)
{
    if (!record.headerProcessName)
    {
        return;
    }
    const auto name = CapturedNameText(record.headerProcessName->name); // 仅转换已采文本，无现场名称解析。
    if (name.empty())
    {
        return;
    }
    auto& fields = event.filterFields; // 名称来源与payload别名分别保留，不能覆盖原目标名称。
    fields.insert_or_assign("header_process_name", name);
    fields.insert_or_assign("header_process_creation", std::to_wstring(record.headerProcessName->creationFileTime));
    const auto target = fields.find("target_pid"); // payload明确指向其它进程时，报头名称不可冒充目标。
    if (processAlias && (target == fields.end() || target->second == std::to_wstring(record.headerPid)))
    {
        fields.emplace("process_name", name); // 同条payload已解码的process_name优先。
    }
}

// 对不能送TDH的记录只建立确定的报头投影；不猜Provider操作、属性、活动、task或其它缺失元字段。
EtwEvent HeaderOnly(const PassiveEtwRecord& record, bool headerMetadataComplete)
{
    EtwEvent event; // 未知的标量占位不进入filterFields，调用方仍须遵守headerMetadataComplete。
    event.timestamp = record.sourceFileTime100ns;
    if (record.captureContext) {
        event.timeText = L"QPC:" + std::to_wstring(record.captureContext->sourceTimestamp);
    } else {
        LARGE_INTEGER time{}; // 只有原FILETIME模式才转换显示日期，不把QPC补成UTC。
        time.QuadPart = std::bit_cast<LONGLONG>(record.sourceFileTime100ns);
        event.timeText = FileTimeToLocalText(time);
    }
    event.providerText = GuidToString(record.provider);
    event.eventId = record.descriptor.id;
    event.version = record.descriptor.version;
    event.opcode = record.descriptor.opcode;
    event.processId = record.headerPid;
    event.threadId = record.headerTid;

    auto& fields = event.filterFields; // 复用原解码器的报头键，值只来自同记录，不从raw字节推业务含义。
    fields.emplace("provider_guid", event.providerText);
    fields.emplace("event_id", std::to_wstring(event.eventId));
    fields.emplace("header_pid", std::to_wstring(event.processId));
    fields.emplace("header_tid", std::to_wstring(event.threadId));
    fields.emplace("opcode", std::to_wstring(event.opcode));
    if (!record.captureContext) fields.emplace("timestamp", std::to_wstring(event.timestamp));
    else {
        fields.emplace("source_qpc", std::to_wstring(record.captureContext->sourceTimestamp));
        fields.emplace("source_time_domain", L"qpc");
    }
    if (record.bufferContext) {
        fields.emplace(record.bufferContext->processorIndexLayout ? "processor_index" : "processor_number",
            std::to_wstring(record.bufferContext->processorIndexLayout ? record.bufferContext->processorData :
                record.bufferContext->processorData & 255u));
        fields.emplace("logger_id", std::to_wstring(record.bufferContext->loggerId));
    }
    if (headerMetadataComplete)
    {
        event.level = record.descriptor.level;
        event.task = record.descriptor.task;
        event.keyword = record.descriptor.keyword;
        fields.emplace("level", std::to_wstring(event.level));
        fields.emplace("task", std::to_wstring(event.task));
        fields.emplace("keyword_mask", std::to_wstring(event.keyword));
        fields.emplace("activity_id", GuidToString(record.activityId));
    }
    ApplyCapturedName(event, record, false); // Qt桥只接报头别名，目标关系由其同条decoder判断。
    return event;
}

// 输入已拥有的记录和元字段完整性，输出同源行与分开的完整性事实；不会把完整性升级为解码成功。
EtwRecordReplay MakeReplay(PassiveEtwRecord record, bool headerMetadataComplete)
{
    EtwRecordReplay result; // move接管工厂的新记录；实时入口在调用前只复制一次输入。
    result.raw = std::move(record);
    const auto& raw = result.raw;
    result.headerMetadataComplete = headerMetadataComplete;
    result.bufferContextComplete = raw.bufferContext.has_value();
    result.payloadComplete = !raw.malformedPayload && raw.payloadPrefix.size() == raw.originalPayloadBytes;
    result.extensionsComplete = headerMetadataComplete && !raw.extendedDataCount && !raw.relatedActivityId &&
        !(raw.headerFlags & EVENT_HEADER_FLAG_EXTENDED_INFO);
    result.layoutKnown = HasKnownLayout(raw, headerMetadataComplete);
    result.event = HeaderOnly(raw, headerMetadataComplete);
    return result; // 只构造拥有型报头，TDH由调用端通过唯一同步桥明确选择。
}

// 共享R3便捷入口使用同一同步桥；回放工厂和Qt消费者不必为组装记录再调用一次TDH。
void DecodeReplay(EtwRecordReplay& replay, const EtwFilterState& state)
{
    replay.decodeAttempted = WithEtwReplayRecord(replay, [&](const EVENT_RECORD& native) {
        replay.event = DecodeEtwRecordSnapshot(native, state); // 字符串/map自持有，不保留借用指针。
    });
    ApplyCapturedName(replay.event, replay.raw, true); // 无TDH布局仍可显示原已冻结的报头名称。
}

} // namespace

bool WithEtwReplayRecord(const EtwRecordReplay& replay, const EtwReplayRecordCallback& callback)
{
    const auto& raw = replay.raw; // 借用拥有型记录，同步回调结束前由调用方保证其生命周期。
    if (!callback || raw.captureContext || !HasKnownLayout(raw, replay.headerMetadataComplete) || raw.malformedPayload ||
        raw.payloadPrefix.size() != raw.originalPayloadBytes || (raw.relatedActivityId && !raw.extendedDataCount))
    {
        return false; // 不以截短长度冒充原UserDataLength，也不按当前宿主默认AMD64。
    }

    EVENT_RECORD native{}; // 仅供下面同步解码，原标志的未知位也逐位保留。
    auto& header = native.EventHeader;
    header.Size = static_cast<USHORT>(sizeof(EVENT_HEADER));
    header.Flags = raw.headerFlags;
    header.ProviderId = raw.provider;
    header.ProcessId = raw.headerPid;
    header.ThreadId = raw.headerTid;
    header.TimeStamp.QuadPart = std::bit_cast<LONGLONG>(raw.sourceFileTime100ns);
    header.ActivityId = raw.activityId;
    header.EventDescriptor = {raw.descriptor.id, raw.descriptor.version, raw.descriptor.channel,
        raw.descriptor.level, raw.descriptor.opcode, raw.descriptor.task, raw.descriptor.keyword};
    native.UserDataLength = raw.originalPayloadBytes;
    native.UserData = raw.payloadPrefix.empty() ? nullptr : const_cast<std::uint8_t*>(raw.payloadPrefix.data());
    if (raw.bufferContext) {
        std::memcpy(&native.BufferContext, &raw.bufferContext->processorData, sizeof(raw.bufferContext->processorData));
        native.BufferContext.LoggerId = raw.bufferContext->loggerId;
    }

    EVENT_HEADER_EXTENDED_DATA_ITEM related{}; // 只重建已保存的唯一related值，不虚构原扩展数组的其它项。
    if (raw.relatedActivityId && raw.extendedDataCount)
    {
        related.ExtType = EVENT_HEADER_EXT_TYPE_RELATED_ACTIVITYID;
        related.DataSize = static_cast<USHORT>(sizeof(GUID));
        related.DataPtr = reinterpret_cast<ULONGLONG>(&*raw.relatedActivityId);
        native.ExtendedData = &related;
        native.ExtendedDataCount = 1; // 原计数仍保留在raw；临时数组只声明实际重建的一项。
    }
    callback(native); // related和native的栈对象直至同步回调返回才销毁，不返回悬空EVENT_RECORD。
    return true;
}

EtwRecordReplay MakePassiveEtwReplayRecord(const PassiveEtwRecord& record)
{
    return MakeReplay(record, true); // 完整Passive结构已有元字段，位宽/载荷/扩展完整性仍分别判断。
}

EtwRecordReplay ReplayPassiveEtwRecord(const PassiveEtwRecord& record, const EtwFilterState& state)
{
    auto replay = MakePassiveEtwReplayRecord(record); // 不重开来源，不复制其它事件的名称或业务字段。
    DecodeReplay(replay, state);
    return replay;
}

std::optional<EtwRecordReplay> ReadArchivedEtwReplayRecord(const JsonValue& metadata,
    std::span<const std::uint8_t> inlinePayload)
{
    const auto observation = Ksword::Evidence::ReadArchivedEtwObservation(metadata, inlinePayload.size());
    if (!observation)
    {
        return {}; // 来源、基础描述符、长度及接收时钟校验先交给既有reader。
    }
    const auto* descriptor = metadata.find("descriptor"); // 已由基础reader确认对象及id/version/opcode。
    const std::array<const JsonValue*, 8> group{{descriptor->find("channel"), descriptor->find("level"),
        descriptor->find("task"), descriptor->find("keyword"), metadata.find("headerFlags"),
        metadata.find("activityId"), metadata.find("relatedActivityId"), metadata.find("extendedDataCount")}};
    std::size_t present = 0; // 指针存在包括显式null，不能把坏类型伪装成旧档缺组。
    for (const auto* field : group)
    {
        present += field != nullptr;
    }
    if (present && present != group.size())
    {
        return {};
    }

    PassiveEtwRecord record; // 只在全部校验通过后复制inlinePayload，不让坏元字段进入TDH。
    record.sourceEpoch = observation->sourceEpoch;
    if (!ParseGuid(observation->providerId, record.provider))
    {
        return {};
    }
    record.descriptor.id = observation->eventId;
    record.descriptor.version = observation->version;
    record.descriptor.opcode = observation->opcode;
    record.headerPid = observation->headerPid;
    record.headerTid = observation->headerTid;
    record.sourceFileTime100ns = observation->fileTime;
    record.receivedQpc = observation->receiveQpc;
    record.qpcFrequencyHz = observation->qpcFrequencyHz.value_or(0);
    record.originalPayloadBytes = observation->originalPayloadBytes;
    record.malformedPayload = observation->malformedPayload;
    record.headerProcessName = observation->headerProcessName; // 旧档缺失保持空，不按当前同号PID补资料。
    record.bufferContext = observation->bufferContext;
    record.captureContext = observation->captureContext;
    if (const auto* schema = metadata.find("tdhSchema"))
    {
        std::string format, hex;
        const auto* formatField = schema->find("format");
        const auto* bytesField = schema->find("bytesHex");
        const auto status = ReadNarrow(schema->find("win32Error"), UINT32_MAX);
        if (!formatField || !formatField->tryGetString(format) || format != "trace-event-info-v1" ||
            !status || !bytesField || !bytesField->tryGetString(hex) || hex.size() % 2 || hex.size() > 128 * 1024 ||
            (*status != ERROR_SUCCESS && !hex.empty()) || (*status == ERROR_SUCCESS && hex.empty())) return {};
        record.tdhSchemaStatus = static_cast<ULONG>(*status);
        const auto digit = [](char ch) -> int {
            if (ch >= '0' && ch <= '9') return ch - '0';
            if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
            return -1;
        };
        record.tdhSchema.reserve(hex.size() / 2);
        for (std::size_t index = 0; index < hex.size(); index += 2)
        {
            const auto high = digit(hex[index]), low = digit(hex[index + 1]);
            if (high < 0 || low < 0) return {};
            record.tdhSchema.push_back(static_cast<std::uint8_t>((high << 4) | low));
        }
    }

    const bool complete = present == group.size(); // 旧档保持false，缺失activity/位宽不转成已知零值。
    if ((record.bufferContext || record.captureContext) && !complete) return {}; // 新组不能搭配缺失的原报头组。
    if (complete)
    {
        const auto channel = ReadNarrow(group[0], UINT8_MAX);
        const auto level = ReadNarrow(group[1], UINT8_MAX);
        const auto task = ReadNarrow(group[2], UINT16_MAX);
        const auto keyword = ReadDecimal(group[3]);
        const auto flags = ReadNarrow(group[4], UINT16_MAX);
        const auto extendedCount = ReadNarrow(group[7], UINT16_MAX);
        if (!channel || !level || !task || !keyword || !flags || !extendedCount ||
            !ReadGuid(group[5], record.activityId))
        {
            return {};
        }
        if (!group[6]->isNull())
        {
            GUID related{}; // 显式存在且规范的关联GUID，零GUID也按原值保存。
            if (!*extendedCount || !ReadGuid(group[6], related))
            {
                return {};
            }
            record.relatedActivityId = related;
        }
        record.descriptor.channel = static_cast<std::uint8_t>(*channel);
        record.descriptor.level = static_cast<std::uint8_t>(*level);
        record.descriptor.task = static_cast<std::uint16_t>(*task);
        record.descriptor.keyword = *keyword;
        record.headerFlags = static_cast<std::uint16_t>(*flags);
        record.extendedDataCount = static_cast<std::uint16_t>(*extendedCount);
    }
    if (!inlinePayload.empty())
    {
        record.payloadPrefix.assign(inlinePayload.begin(), inlinePayload.end()); // 返回结果拥有原始字节，无文件/进程读取。
    }
    return MakeReplay(std::move(record), complete);
}

std::optional<EtwRecordReplay> ReplayArchivedEtwRecord(const JsonValue& metadata,
    std::span<const std::uint8_t> inlinePayload, const EtwFilterState& state)
{
    auto replay = ReadArchivedEtwReplayRecord(metadata, inlinePayload); // 校验失败不触碰TDH或其它消费者。
    if (replay)
    {
        DecodeReplay(*replay, state);
    }
    return replay;
}

// 输入同条完整归档及冻结TDH模板，输出精确进程代次；不识别的布局返回空，不查询当前宿主。
static std::optional<EtwProcessStartIdentity> DecodeProcessStartIdentity(
    const EtwRecordReplay& replay, std::optional<EtwReportedParent>* parent)
{
    const auto& raw = replay.raw; // 原始载荷、时间与来源身份。
    const auto& descriptor = raw.descriptor; // 同条事件描述，必须与冻结模板一致。
    const auto& schema = raw.tdhSchema; // 当时采集的TRACE_EVENT_INFO，不向本机TDH补取。
    constexpr auto tableOffset = offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray); // 属性表固定起点。
    if (!replay.headerMetadataComplete || !replay.payloadComplete || !replay.layoutKnown || raw.malformedPayload ||
        !IsEqualGUID(raw.provider, kKernelProcessProviderGuid) || descriptor.id != 1 || raw.sourceEpoch.empty() ||
        !raw.sourceFileTime100ns || raw.tdhSchemaStatus != static_cast<ULONG>(ERROR_SUCCESS) ||
        schema.size() < tableOffset + 2 * sizeof(EVENT_PROPERTY_INFO) || raw.payloadPrefix.size() < 12 ||
        raw.payloadPrefix.size() != raw.originalPayloadBytes)
    {
        return {}; // 缺少同条原模板时不向当前宿主补查，也不从TDH显示值猜100ns创建代次。
    }
    TRACE_EVENT_INFO info{}; // 按字节复制的模板头，避免归档缓冲对齐假设。
    std::memcpy(&info, schema.data(), sizeof(info));
    const auto& actual = info.EventDescriptor; // 模板所属的完整事件描述。
    if (!IsEqualGUID(info.ProviderGuid, raw.provider) || info.DecodingSource != DecodingSourceXMLFile ||
        info.TopLevelPropertyCount < 2 || info.TopLevelPropertyCount > info.PropertyCount ||
        info.PropertyCount > (schema.size() - tableOffset) / sizeof(EVENT_PROPERTY_INFO) ||
        actual.Id != descriptor.id || actual.Version != descriptor.version || actual.Channel != descriptor.channel ||
        actual.Level != descriptor.level || actual.Opcode != descriptor.opcode || actual.Task != descriptor.task ||
        actual.Keyword != descriptor.keyword)
    {
        return {};
    }
    const auto namesBegin = tableOffset + static_cast<std::size_t>(info.PropertyCount) * sizeof(EVENT_PROPERTY_INFO); // 名称不得落入属性表。
    // 输入已验证表范围内的属性索引，返回独立标量描述；调用方仍核验名称、类型及标志。
    const auto propertyAt = [&](std::size_t index) {
        EVENT_PROPERTY_INFO property{}; // 当前属性的值副本，不借用未对齐的结构体指针。
        std::memcpy(&property, schema.data() + tableOffset + index * sizeof(property), sizeof(property));
        return property;
    };
    // 输入模板名称偏移，返回有界且完整终止的名称；坏偏移/缺终止符保持未知。
    const auto nameAt = [&](ULONG offset) -> std::optional<std::wstring> {
        if (offset < namesBegin || offset % sizeof(wchar_t) || offset > schema.size())
        {
            return {};
        }
        std::wstring name; // 独立UTF-16名称，供前缀识别和同名歧义检查共用。
        for (std::size_t cursor = offset; schema.size() - cursor >= sizeof(wchar_t); cursor += sizeof(wchar_t))
        {
            wchar_t value = 0; // 每次只读取范围内的一个原名称码元。
            std::memcpy(&value, schema.data() + cursor, sizeof(value));
            if (value == L'\0')
            {
                return name;
            }
            name.push_back(value);
        }
        return {};
    };
    // 输入预期的单一标量属性，输出是否严格匹配；数组、结构、映射和可变宽度均不猜偏移。
    const auto scalar = [&](std::size_t index, std::wstring_view name, USHORT type, USHORT width) {
        const auto property = propertyAt(index); // 该字段的原类型、个数及长度。
        const auto actualName = nameAt(property.NameOffset); // 完整名称，不能按前缀误认同名字段。
        return property.Flags == 0 && property.count == 1 &&
            (property.length == 0 || property.length == width) && property.nonStructType.InType == type &&
            property.nonStructType.MapNameOffset == 0 && actualName && *actualName == name;
    };

    std::size_t creationIndex = 1; // 旧版已支持前缀中CreateTime所在属性。
    std::size_t creationOffset = 4; // 旧版ProcessID UINT32后的精确载荷偏移。
    if (descriptor.version == 3)
    {
        // 实际v3在两个身份字段之间插入UINT64序列号；它不是创建时间，也不单独构成身份。
        if (info.TopLevelPropertyCount < 3 || !scalar(1, L"ProcessSequenceNumber", TDH_INTYPE_UINT64, 8))
        {
            return {};
        }
        creationIndex = 2;
        creationOffset += 8;
    }
    if (!scalar(0, L"ProcessID", TDH_INTYPE_UINT32, 4) ||
        !scalar(creationIndex, L"CreateTime", TDH_INTYPE_FILETIME, 8) ||
        creationOffset > raw.payloadPrefix.size() || raw.payloadPrefix.size() - creationOffset < 8)
    {
        return {}; // 仅接受上述已知前缀；未知版本的插入字段或不完整载荷不能推测布局。
    }
    // 父字段独立准入。旧版本或父信息不足仍沿用原有启动身份判定。
    bool parentKnown = parent && descriptor.version == 3 && descriptor.opcode == 1 && descriptor.task == 1 &&
        info.TopLevelPropertyCount >= 4 && raw.payloadPrefix.size() >= 24 &&
        scalar(3, L"ParentProcessID", TDH_INTYPE_UINT32, 4);
    // 每个身份字段必须在同条模板中唯一，不能挑一个同名属性绕开另一份矛盾描述。
    for (std::size_t index = 0; index < info.PropertyCount; ++index)
    {
        const auto property = propertyAt(index); // 包含其余字段及嵌套属性的原名称描述。
        const auto name = nameAt(property.NameOffset); // 无法确认完整名称时也不能排除同名歧义。
        if (!name || (*name == L"ProcessID" && index != 0) ||
            (*name == L"CreateTime" && index != creationIndex) ||
            (descriptor.version == 3 && *name == L"ProcessSequenceNumber" && index != 1))
        {
            return {};
        }
        if (parentKnown && index != 3 && *name == L"ParentProcessID") parentKnown = false;
    }

    // 输入已确认范围的偏移/宽度，输出小端整数；不经显示日期转换损失100ns低位。
    const auto integer = [&](std::size_t offset, unsigned bytes) {
        std::uint64_t value = 0; // 当前字段的小端累积值。
        for (unsigned index = 0; index < bytes; ++index)
        {
            value |= static_cast<std::uint64_t>(raw.payloadPrefix[offset + index]) << (index * 8);
        }
        return value;
    };
    const auto processId = static_cast<std::uint32_t>(integer(0, 4)); // 原目标PID，不能使用创建者报头。
    const auto creation = integer(creationOffset, 8); // 同模板确认位置的原FILETIME，不能读取序列号。
    if (!processId || !creation)
    {
        return {};
    }
    if (parentKnown)
    {
        const auto sequence = integer(4, 8);
        const auto reported = static_cast<std::uint32_t>(integer(20, 4));
        if (sequence && reported) *parent = EtwReportedParent{reported, sequence};
    }
    return EtwProcessStartIdentity{processId, creation, raw.sourceFileTime100ns, raw.sourceEpoch};
}

std::optional<EtwProcessStartIdentity> ReadCapturedEtwProcessStartIdentity(const EtwRecordReplay& replay)
{
    return DecodeProcessStartIdentity(replay, nullptr);
}

std::optional<EtwProcessStartIdentity> ReadArchivedEtwProcessStart(
    const EtwRecordReplay& replay, std::optional<EtwReportedParent>& parent)
{
    parent.reset();
    return DecodeProcessStartIdentity(replay, &parent);
}

} // namespace ks::r3::monitor
