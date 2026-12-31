#include "ProtectionEventProjection.h"
#include "ProcessMitigationEvent.h"

#include <tdh.h>

#include <array>
#include <algorithm>
#include <cstring>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
using V = Evidence::JsonValue;
using Record = ks::r3::monitor::PassiveEtwRecord;

// Win10-17134公开manifest的task_05Args；长度由前置字段决定，不使用手算固定offset。
// https://raw.githubusercontent.com/repnz/etw-providers-docs/master/Manifests-Win10-17134/Microsoft-Windows-WER-Diag.xml
// Security-Mitigations的19..24属于ROP模板，不在此profile中，也不映射为CFG。
struct Property {
    const wchar_t* name;
    USHORT type;
    int lengthIndex = -1;
};

constexpr std::array<Property, 24> Properties{{
    {L"AppPath", TDH_INTYPE_UNICODESTRING},
    {L"ProcessId", TDH_INTYPE_UINT32},
    {L"ProcessStartTime", TDH_INTYPE_FILETIME},
    {L"Is64Bit", TDH_INTYPE_BOOLEAN},
    {L"CallReturnAddress", TDH_INTYPE_POINTER},
    {L"CallReturnModName", TDH_INTYPE_UNICODESTRING},
    {L"CallReturnModOffset", TDH_INTYPE_UINT32},
    {L"CallReturnInstructionBytesLength", TDH_INTYPE_UINT32},
    {L"CallReturnInstructionBytes", TDH_INTYPE_BINARY, 7},
    {L"CallReturnBaseAddress", TDH_INTYPE_POINTER},
    {L"CallReturnRegionSize", TDH_INTYPE_POINTER},
    {L"CallReturnState", TDH_INTYPE_UINT32},
    {L"CallReturnProtect", TDH_INTYPE_UINT32},
    {L"CallReturnType", TDH_INTYPE_UINT32},
    {L"TargetAddress", TDH_INTYPE_POINTER},
    {L"TargetModName", TDH_INTYPE_UNICODESTRING},
    {L"TargetModOffset", TDH_INTYPE_UINT32},
    {L"TargetInstructionBytesLength", TDH_INTYPE_UINT32},
    {L"TargetInstructionBytes", TDH_INTYPE_BINARY, 17},
    {L"TargetBaseAddress", TDH_INTYPE_POINTER},
    {L"TargetRegionSize", TDH_INTYPE_POINTER},
    {L"TargetState", TDH_INTYPE_UINT32},
    {L"TargetProtect", TDH_INTYPE_UINT32},
    {L"TargetType", TDH_INTYPE_UINT32},
}};

V Text(std::string_view text)
{
    return V::makeString(std::string(text));
}

V Number(std::uint64_t number)
{
    return V::makeU64Text(number, Evidence::U64Format::Decimal);
}

// 仅核对规范文本格式；raw是否确实来自本记录仍由调用方原读回入口负责。
bool IsUuid(std::string_view value)
{
    if (value.size() != 36) return false;
    for (std::size_t index = 0; index < value.size(); ++index)
    {
        const bool dash = index == 8 || index == 13 || index == 18 || index == 23;
        const auto ch = value[index];
        if (dash ? ch != '-' : !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
    }
    return true;
}

bool ValidReference(const ProtectionRawReference& raw, const Record& record)
{
    if (!IsUuid(raw.projectId) || !IsUuid(raw.sampleId) || !IsUuid(raw.sourceEpoch) ||
        raw.sourceEpoch != record.sourceEpoch || !raw.segmentOrdinal || !raw.recordSequence ||
        (raw.stream != "raw" && raw.stream != "raw-etw") || raw.segmentSha256.size() != 64)
    {
        return false;
    }
    for (const auto ch : raw.segmentSha256)
    {
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
    }
    return true;
}

// 原schema字符串只能位于属性表之后，按UTF-16完整逐字匹配，拒绝越界及无终止符。
bool SchemaName(std::span<const std::uint8_t> schema, ULONG offset, const wchar_t* expected)
{
    constexpr auto propertiesEnd = offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray) +
        Properties.size() * sizeof(EVENT_PROPERTY_INFO);
    if (offset < propertiesEnd || offset % sizeof(wchar_t) || offset > schema.size()) return false;
    for (std::size_t index = 0;; ++index)
    {
        if (schema.size() - offset < sizeof(wchar_t)) return false;
        wchar_t ch = 0;
        std::memcpy(&ch, schema.data() + offset, sizeof(ch));
        if (ch != expected[index]) return false;
        if (!ch) return true;
        offset += sizeof(wchar_t);
    }
}

// OutType只允许manifest缺省或该InType的标准展示，不借显示类型改写输入值。
bool OutputType(USHORT input, USHORT output, unsigned pointerBytes)
{
    if (output == TDH_OUTTYPE_NULL) return true;
    switch (input)
    {
    case TDH_INTYPE_UNICODESTRING: return output == TDH_OUTTYPE_STRING;
    case TDH_INTYPE_UINT32: return output == TDH_OUTTYPE_UNSIGNEDINT;
    case TDH_INTYPE_FILETIME: return output == TDH_OUTTYPE_DATETIME;
    case TDH_INTYPE_BOOLEAN: return output == TDH_OUTTYPE_BOOLEAN;
    case TDH_INTYPE_BINARY: return output == TDH_OUTTYPE_HEXBINARY;
    case TDH_INTYPE_POINTER:
        return output == (pointerBytes == 4 ? TDH_OUTTYPE_HEXINT32 : TDH_OUTTYPE_HEXINT64);
    default: return false;
    }
}

// 核对整张平面模板、字段顺序/类型/动态长度引用和原事件描述符；不猜未知schema。
bool ValidSchema(const Record& record, std::span<const std::uint8_t> schema, unsigned pointerBytes)
{
    constexpr auto required = offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray) +
        Properties.size() * sizeof(EVENT_PROPERTY_INFO);
    if (schema.size() < required) return false;
    TRACE_EVENT_INFO info{};
    std::memcpy(&info, schema.data(), sizeof(info));
    const auto& descriptor = record.descriptor;
    const auto& actual = info.EventDescriptor;
    if (!IsEqualGUID(info.ProviderGuid, record.provider) || info.DecodingSource != DecodingSourceXMLFile ||
        info.PropertyCount != Properties.size() || info.TopLevelPropertyCount != Properties.size() ||
        !SchemaName(schema, info.ProviderNameOffset, L"Microsoft-Windows-WER-Diag") ||
        actual.Id != descriptor.id || actual.Version != descriptor.version || actual.Channel != descriptor.channel ||
        actual.Level != descriptor.level || actual.Opcode != descriptor.opcode || actual.Task != descriptor.task ||
        actual.Keyword != descriptor.keyword)
    {
        return false;
    }
    for (std::size_t index = 0; index < Properties.size(); ++index)
    {
        EVENT_PROPERTY_INFO property{};
        std::memcpy(&property, schema.data() + offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray) +
            index * sizeof(property), sizeof(property));
        const auto& expected = Properties[index];
        const auto expectedFlags = expected.lengthIndex < 0 ? 0UL : static_cast<ULONG>(PropertyParamLength);
        if (static_cast<ULONG>(property.Flags) != expectedFlags || property.count != 1 ||
            property.nonStructType.InType != expected.type ||
            !OutputType(expected.type, property.nonStructType.OutType, pointerBytes) ||
            property.nonStructType.MapNameOffset != 0 || !SchemaName(schema, property.NameOffset, expected.name))
        {
            return false;
        }
        if (expected.lengthIndex >= 0)
        {
            if (property.lengthPropertyIndex != expected.lengthIndex) return false;
        }
        else
        {
            const unsigned fixed = expected.type == TDH_INTYPE_POINTER ? pointerBytes :
                expected.type == TDH_INTYPE_FILETIME ? 8 : expected.type == TDH_INTYPE_UNICODESTRING ? 0 : 4;
            if (property.length != 0 && property.length != fixed) return false;
        }
    }
    return true;
}

// 逐字节读取Windows小端载荷，不依赖本进程位宽或未对齐指针强转。
bool ReadNumber(std::span<const std::uint8_t> bytes, std::size_t& cursor, unsigned width, std::uint64_t& value)
{
    if (cursor > bytes.size() || width > bytes.size() - cursor) return false;
    value = 0;
    for (unsigned index = 0; index < width; ++index)
    {
        value |= static_cast<std::uint64_t>(bytes[cursor++]) << (index * 8);
    }
    return true;
}

// 原UTF-16严格转UTF-8；不以替换字符掩盖半个代理对或缺失NUL。
bool ReadText(std::span<const std::uint8_t> bytes, std::size_t& cursor, std::string& text)
{
    for (;;)
    {
        std::uint64_t first = 0;
        if (!ReadNumber(bytes, cursor, 2, first)) return false;
        if (!first) return true;
        std::uint32_t point = static_cast<std::uint32_t>(first);
        if (point >= 0xd800 && point <= 0xdbff)
        {
            std::uint64_t second = 0;
            if (!ReadNumber(bytes, cursor, 2, second) || second < 0xdc00 || second > 0xdfff) return false;
            point = 0x10000 + ((point - 0xd800) << 10) + static_cast<std::uint32_t>(second - 0xdc00);
        }
        else if (point >= 0xdc00 && point <= 0xdfff) return false;
        if (point < 0x80) text.push_back(static_cast<char>(point));
        else
        {
            const unsigned tails = point < 0x800 ? 1 : point < 0x10000 ? 2 : 3;
            text.push_back(static_cast<char>((tails == 1 ? 0xc0 : tails == 2 ? 0xe0 : 0xf0) | (point >> (tails * 6))));
            for (unsigned tail = tails; tail > 0; --tail)
            {
                text.push_back(static_cast<char>(0x80 | ((point >> ((tail - 1) * 6)) & 0x3f)));
            }
        }
    }
}

std::string PropertyName(const wchar_t* name)
{
    std::string text;
    while (*name) text.push_back(static_cast<char>(*name++));
    return text;
}

// 只有整条成功才交出字段和进程身份；不能拿解到一半的ProcessId绕过未知尾部布局。
bool ReadPayload(const Record& record, unsigned pointerBytes, Evidence::JsonObject& fields,
    std::uint32_t& pid, std::uint64_t& creation)
{
    const std::span bytes(record.payloadPrefix);
    std::size_t cursor = 0;
    std::array<std::uint64_t, Properties.size()> numbers{};
    for (std::size_t index = 0; index < Properties.size(); ++index)
    {
        const auto& property = Properties[index];
        V value;
        if (property.type == TDH_INTYPE_UNICODESTRING)
        {
            std::string text;
            if (!ReadText(bytes, cursor, text)) return false;
            value = V::makeString(std::move(text));
        }
        else if (property.type == TDH_INTYPE_BINARY)
        {
            const auto length = numbers[static_cast<std::size_t>(property.lengthIndex)];
            if (cursor > bytes.size() || length > bytes.size() - cursor) return false;
            constexpr char digits[] = "0123456789abcdef";
            std::string text;
            text.reserve(static_cast<std::size_t>(length) * 2);
            for (std::uint64_t count = 0; count < length; ++count)
            {
                const auto byte = bytes[cursor++];
                text.push_back(digits[byte >> 4]);
                text.push_back(digits[byte & 15]);
            }
            value = V::makeString(std::move(text));
        }
        else
        {
            const unsigned width = property.type == TDH_INTYPE_POINTER ? pointerBytes :
                property.type == TDH_INTYPE_FILETIME ? 8 : 4;
            if (!ReadNumber(bytes, cursor, width, numbers[index])) return false;
            if (property.type == TDH_INTYPE_BOOLEAN)
            {
                if (numbers[index] > 1) return false;
                value = V::makeBool(numbers[index] != 0);
            }
            else value = width == 4 && property.type != TDH_INTYPE_POINTER ?
                V::makeUInt(numbers[index]) : Number(numbers[index]);
        }
        fields.emplace_back(PropertyName(property.name), std::move(value));
    }
    if (cursor != bytes.size()) return false;
    pid = static_cast<std::uint32_t>(numbers[1]);
    creation = numbers[2];
    return true;
}

// provider回执使用共享格式化器的带括号大写文本；按GUID字符比较，不按Provider名称认证来源。
bool WerProviderText(std::wstring_view text)
{
    if (text.size() == 38 && text.front() == L'{' && text.back() == L'}') text = text.substr(1, 36);
    if (text.size() != WerDiagProtectionProviderId.size()) return false;
    for (std::size_t index = 0; index < text.size(); ++index)
    {
        const auto ch = text[index] >= L'A' && text[index] <= L'F' ? text[index] - L'A' + L'a' : text[index];
        if (ch != WerDiagProtectionProviderId[index]) return false;
    }
    return true;
}

// Enable属于单Provider，loss属于共享session；不把会话统计归因成WER独有丢失。
V SourceReceipt(const ks::r3::monitor::PassiveEtwStatus* status, const Record& record)
{
    if (!status || status->sourceEpoch != record.sourceEpoch) return V::makeNull();
    const auto& native = status->native;
    Evidence::JsonArray providers;
    for (const auto& provider : native.providers)
    {
        if (!WerProviderText(provider.guid)) continue;
        providers.push_back(V::makeObject({
            {"providerId", Text(WerDiagProtectionProviderId)},
            {"enableWin32Error", V::makeUInt(provider.status)},
            {"payloadTargetRouting", V::makeBool(provider.payloadTargetRouting)},
            {"headerPidFilterApplied", V::makeBool(provider.headerPidFilterApplied)},
            {"headerPidFilterWin32Error", V::makeUInt(provider.headerPidFilterStatus)}
        }));
    }
    const auto statistic = [&](ULONG value) {
        return native.statisticsKnown ? V::makeUInt(value) : V::makeNull();
    };
    return V::makeObject({
        {"sourceEpoch", Text(status->sourceEpoch)}, {"providers", V::makeArray(std::move(providers))},
        {"inputWin32Error", V::makeUInt(status->inputError)},
        {"startWin32Error", native.startAttempted ? V::makeUInt(native.startStatus) : V::makeNull()},
        {"openWin32Error", native.openAttempted ? V::makeUInt(native.openStatus) : V::makeNull()},
        {"threadStartFailed", V::makeBool(native.threadStartFailed)},
        {"statisticsKnown", V::makeBool(native.statisticsKnown)},
        {"lossScope", Text("session")}, {"eventsLost", statistic(native.eventsLost)},
        {"logBuffersLost", statistic(native.logBuffersLost)},
        {"realTimeBuffersLost", statistic(native.realTimeBuffersLost)},
        {"queueDropped", Number(status->queueDropped)}, {"preFiltered", Number(status->preFiltered)},
        {"headerFiltered", Number(status->headerFiltered)}, {"payloadTruncated", Number(status->payloadTruncated)},
        {"malformedPayload", Number(status->malformedPayload)},
        {"payloadLayoutUnknown", Number(status->payloadLayoutUnknown)},
        {"payloadUnrelatedFiltered", Number(status->payloadUnrelatedFiltered)},
        {"callbackFailed", V::makeBool(native.callbackFailed)},
        {"tailDeliveryUnconfirmed", V::makeBool(native.tailDeliveryUnconfirmed)},
        {"processWin32Error", native.processCompleted ? V::makeUInt(native.processStatus) : V::makeNull()}
    });
}

std::string_view StatusId(ProtectionProjectionStatus status)
{
    switch (status)
    {
    case ProtectionProjectionStatus::Unrelated: return "unrelated";
    case ProtectionProjectionStatus::Decoded: return "decoded";
    case ProtectionProjectionStatus::UnsupportedLayout: return "unsupported-layout";
    case ProtectionProjectionStatus::SchemaUnavailable: return "schema-unavailable";
    case ProtectionProjectionStatus::TruncatedPayload: return "truncated-payload";
    case ProtectionProjectionStatus::MalformedPayload: return "malformed-payload";
    case ProtectionProjectionStatus::InvalidReference: return "invalid-reference";
    case ProtectionProjectionStatus::ScopeUnknown: return "scope-unknown";
    case ProtectionProjectionStatus::OutOfScope: return "out-of-scope";
    case ProtectionProjectionStatus::Reported: return "reported";
    }
    return "unknown";
}
} // namespace

ks::r3::monitor::EtwProviderPreset WerDiagProtectionProvider()
{
    return {L"Microsoft-Windows-WER-Diag", WerDiagProtectionProviderGuid, true, TRACE_LEVEL_INFORMATION, 0, true};
}

void ConfigureProtectionEtw(ks::r3::monitor::PassiveEtwOptions& options)
{
    ConfigureSelectedProcessMitigation(options); // Only an already explicitly selected provider.
    if (options.providers.empty() && !IsEqualGUID(options.provider, GUID{}))
        options.providers.push_back({ks::r3::monitor::GuidToString(options.provider), options.provider, true,
            options.level, options.matchAnyKeyword});
    const auto found = std::find_if(options.providers.begin(), options.providers.end(), [](const auto& provider) {
        return IsEqualGUID(provider.providerGuid, WerDiagProtectionProviderGuid);
    });
    if (found == options.providers.end()) options.providers.push_back(WerDiagProtectionProvider());
    else *found = WerDiagProtectionProvider();
    options.acceptPayloadLayout = [](const auto& record) {
        using Layout = ks::r3::monitor::PassiveEtwPayloadLayout;
        if (IsEqualGUID(record.provider, ProcessMitigationProviderGuid))
            return DecodeProcessMitigation(record).decoded ? Layout::Complete : Layout::Unknown;
        if (!IsEqualGUID(record.provider, WerDiagProtectionProviderGuid) || record.descriptor.id != 5) return Layout::Unrelated;
        return record.tdhSchemaStatus == static_cast<ULONG>(ERROR_SUCCESS) &&
            DecodeProtectionEvent(record, record.tdhSchema).status == ProtectionProjectionStatus::Decoded ?
                Layout::Complete : Layout::Unknown;
    };
}

bool ReadProtectionRoutingPlan(const Evidence::JsonValue& plan, bool& enabled, bool* processMitigations,
    bool* processMitigationThreads)
{
    bool process = false;
    if (!ReadProcessMitigationPlan(plan, process, processMitigationThreads)) return false;
    if (processMitigations) *processMitigations = process;
    enabled = false;
    const auto* field = plan.find("protectionProfile");
    if (!field) return true;
    std::string profile;
    if (!field->tryGetString(profile) || profile != WerDiagCfgManifestProfile) return false;
    const auto* providers = plan.find("providerIds");
    if (!providers || !providers->asArray()) return false;
    bool selected = false;
    for (const auto& provider : *providers->asArray())
    {
        std::string id;
        if (!provider.tryGetString(id)) return false;
        if (id == WerDiagProtectionProviderId) selected = true;
    }
    enabled = selected;
    return selected;
}

CaptureScopeDecision EvaluateProtectionEventScope(const Record& record, const CaptureScopeSnapshot& scope,
    bool protectionRouting, bool processMitigations, bool processMitigationThreads)
{
    if (processMitigations && IsEqualGUID(record.provider, ProcessMitigationProviderGuid))
        return EvaluateProcessMitigationScope(record, scope, processMitigationThreads);
    if (!protectionRouting || !IsEqualGUID(record.provider, WerDiagProtectionProviderGuid))
        return scope.Evaluate(record.headerPid, 0, record.headerTid, record.sourceFileTime100ns);
    const auto decoded = DecodeProtectionEvent(record, record.tdhSchema);
    if (record.tdhSchemaStatus != static_cast<ULONG>(ERROR_SUCCESS) || decoded.status != ProtectionProjectionStatus::Decoded ||
        !decoded.processId.value_or(0) || !decoded.processCreationFileTime.value_or(0) ||
        *decoded.processCreationFileTime > record.sourceFileTime100ns)
        return CaptureScopeDecision::Unknown;
    return scope.Evaluate(*decoded.processId, *decoded.processCreationFileTime, 0, record.sourceFileTime100ns);
}

ProtectionEventDecode DecodeProtectionEvent(const Record& record, std::span<const std::uint8_t> tdhSchema)
{
    ProtectionEventDecode result;
    if (!IsEqualGUID(record.provider, WerDiagProtectionProviderGuid)) return result;
    const bool header32 = (record.headerFlags & EVENT_HEADER_FLAG_32_BIT_HEADER) != 0;
    const bool header64 = (record.headerFlags & EVENT_HEADER_FLAG_64_BIT_HEADER) != 0;
    result.reportPointerBytes = header32 == header64 ? 0 : header32 ? 4 : 8;
    const auto pointerBytes = result.reportPointerBytes;
    const auto& descriptor = record.descriptor;
    std::uint32_t pid = 0;
    std::uint64_t creation = 0;
    Evidence::JsonObject payload;
    const auto classify = [&]() -> ProtectionProjectionStatus {
        if (descriptor.id != 5 || descriptor.version != 0 || descriptor.task != 0 || descriptor.opcode != 0 ||
            descriptor.channel != 0 || descriptor.level != TRACE_LEVEL_INFORMATION || descriptor.keyword != 0 ||
            !pointerBytes || (record.headerFlags & (EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_STRING_ONLY |
                EVENT_HEADER_FLAG_TRACE_MESSAGE)) != 0)
        {
            result.diagnostic = "wer-diag-cfg-descriptor-or-pointer-layout-unsupported";
            return ProtectionProjectionStatus::UnsupportedLayout;
        }
        if (tdhSchema.empty())
        {
            result.diagnostic = "same-event-tdh-schema-not-collected";
            return ProtectionProjectionStatus::SchemaUnavailable;
        }
        if (!ValidSchema(record, tdhSchema, pointerBytes))
        {
            result.diagnostic = "wer-diag-cfg-manifest-profile-mismatch";
            return ProtectionProjectionStatus::UnsupportedLayout;
        }
        result.schemaChecked = true;
        if (record.malformedPayload || record.payloadPrefix.size() > record.originalPayloadBytes)
        {
            result.diagnostic = "wer-diag-cfg-payload-length-invalid";
            return ProtectionProjectionStatus::MalformedPayload;
        }
        if (record.payloadPrefix.size() != record.originalPayloadBytes)
        {
            result.diagnostic = "wer-diag-cfg-full-payload-not-collected";
            return ProtectionProjectionStatus::TruncatedPayload;
        }
        if (!ReadPayload(record, pointerBytes, payload, pid, creation))
        {
            result.diagnostic = "wer-diag-cfg-payload-does-not-match-profile";
            return ProtectionProjectionStatus::MalformedPayload;
        }
        result.processId = pid;
        result.processCreationFileTime = creation;
        result.payload = V::makeObject(std::move(payload));
        result.diagnostic = "schema-checked-cfg-block-payload";
        return ProtectionProjectionStatus::Decoded;
    };
    result.status = classify();
    return result;
}

ProtectionEventProjection ProjectProtectionEvent(const Record& record, std::span<const std::uint8_t> tdhSchema,
    const CaptureScopeSnapshot& scope, const ProtectionRawReference& raw,
    const ks::r3::monitor::PassiveEtwStatus* sourceStatus)
{
    const auto decoded = DecodeProtectionEvent(record, tdhSchema);
    ProtectionEventProjection result;
    if (decoded.status == ProtectionProjectionStatus::Unrelated) return result;
    const bool referenceValid = ValidReference(raw, record);
    const auto pointerBytes = decoded.reportPointerBytes;
    const auto& descriptor = record.descriptor;
    const auto pid = decoded.processId.value_or(0);
    const auto creation = decoded.processCreationFileTime.value_or(0);
    result.diagnostic = decoded.diagnostic;
    const auto classify = [&]() -> ProtectionProjectionStatus {
        if (!referenceValid)
        {
            result.diagnostic = "raw-reference-missing-or-mismatched";
            return ProtectionProjectionStatus::InvalidReference;
        }
        if (decoded.status != ProtectionProjectionStatus::Decoded) return decoded.status;
        if (!pid || !creation || creation > record.sourceFileTime100ns)
        {
            result.diagnostic = "wer-diag-cfg-target-instance-or-time-unavailable";
            return ProtectionProjectionStatus::ScopeUnknown;
        }
        // tid=0只认可原强进程窗口；线程授权或排除不由reporter headerTid代替。
        const auto decision = scope.Evaluate(pid, creation, 0, record.sourceFileTime100ns);
        if (decision != CaptureScopeDecision::Accepted)
        {
            result.diagnostic = decision == CaptureScopeDecision::Filtered ?
                "wer-diag-cfg-target-outside-process-authorization" : "wer-diag-cfg-process-authorization-unknown";
            return decision == CaptureScopeDecision::Filtered ?
                ProtectionProjectionStatus::OutOfScope : ProtectionProjectionStatus::ScopeUnknown;
        }
        result.diagnostic = "schema-checked-system-cfg-block-report";
        return ProtectionProjectionStatus::Reported;
    };
    result.status = classify();
    const bool reported = result.status == ProtectionProjectionStatus::Reported;
    const auto rawReference = referenceValid ? V::makeObject({
        {"projectId", Text(raw.projectId)}, {"sampleId", Text(raw.sampleId)}, {"stream", Text(raw.stream)},
        {"sourceEpoch", Text(raw.sourceEpoch)}, {"segmentOrdinal", Number(raw.segmentOrdinal)},
        {"recordSequence", Number(raw.recordSequence)}, {"segmentSha256", Text(raw.segmentSha256)}
    }) : V::makeNull();
    result.document = V::makeObject({
        {"kind", Text("protection-event-report-v1")}, {"status", Text(StatusId(result.status))},
        {"diagnostic", Text(result.diagnostic)}, {"raw", rawReference},
        {"providerId", Text(WerDiagProtectionProviderId)},
        {"descriptor", V::makeObject({{"id", V::makeUInt(descriptor.id)}, {"version", V::makeUInt(descriptor.version)},
            {"channel", V::makeUInt(descriptor.channel)}, {"level", V::makeUInt(descriptor.level)},
            {"opcode", V::makeUInt(descriptor.opcode)}, {"task", V::makeUInt(descriptor.task)},
            {"keyword", Number(descriptor.keyword)}})},
        {"manifestProfile", Text(WerDiagCfgManifestProfile)}, {"schemaChecked", V::makeBool(decoded.schemaChecked)},
        {"reportPointerBytes", pointerBytes ? V::makeUInt(pointerBytes) : V::makeNull()},
        {"headerFlags", V::makeUInt(record.headerFlags)},
        {"originalPayloadBytes", V::makeUInt(record.originalPayloadBytes)},
        {"storedPayloadBytes", Number(record.payloadPrefix.size())},
        {"sourceFileTime100ns", Number(record.sourceFileTime100ns)},
        {"reporterContext", V::makeObject({{"pid", V::makeUInt(record.headerPid)}, {"tid", V::makeUInt(record.headerTid)}})},
        {"target", reported ? V::makeObject({{"pid", V::makeUInt(pid)}, {"creationFileTime", Number(creation)},
            {"tid", V::makeNull()}, {"threadCreationFileTime", V::makeNull()}}) : V::makeNull()},
        {"scopeRevision", Number(scope.revision)}, {"scopeIdentityFailures", Number(scope.identityFailures)},
        {"reportedFact", reported ? Text("system-reported-cfg-block") : V::makeNull()},
        {"reportedOutcome", reported ? Text("blocked") : V::makeNull()},
        {"payload", reported ? decoded.payload : V::makeNull()},
        {"sourceAuthentication", Text("unknown")}, {"protectionFailureValidated", V::makeNull()},
        {"actualBranchExecuted", V::makeNull()}, {"targetInvalidityValidated", V::makeNull()},
        {"source", SourceReceipt(sourceStatus, record)}
    });
    return result;
}

} // namespace Ksword::BehaviorAnalysis::Detection
