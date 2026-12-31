#include "SegmentBodies.h"

#include "SegmentWire.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <deque>
#include <future>
#include <iterator>
#include <limits>
#include <utility>
#include <windows.h>

namespace ks::cli::behavior_analysis::archive {
namespace {

namespace evidence = Ksword::Evidence;
constexpr std::uint16_t kRawRecord = 3;
constexpr std::uint16_t kCanonicalEvent = 4;
constexpr auto kRawPrefixBytes = static_cast<std::uint32_t>(kRawRecordV1PrefixBytes);
constexpr std::uint32_t kEventCoreBytes = 128;
constexpr std::uint32_t kEventValidityMask = 2047;
constexpr char kEtwCoverageKind[] = "etw-coverage-v1";

bool IsDigit(char ch) noexcept
{
    return ch >= '0' && ch <= '9';
}

// EvidenceJson 解析重复键和转义。此处补 A0 的容器深度及整数词法和数值范围。
bool ValidJsonTokens(std::string_view json) noexcept
{
    std::size_t depth = 0;
    bool inString = false;
    for (std::size_t pos = 0; pos < json.size(); ++pos) {
        const char ch = json[pos];
        if (inString) {
            if (ch == '\\') {
                ++pos;
            } else if (ch == '"') {
                inString = false;
            }
        } else if (ch == '"') {
            inString = true;
        } else if (ch == '{' || ch == '[') {
            if (depth == (std::numeric_limits<std::size_t>::max)()) return false;
            ++depth;
        } else if (ch == '}' || ch == ']') {
            if (depth == 0) {
                return false;
            }
            --depth;
        } else if (ch == '-' || IsDigit(ch)) {
            const auto start = pos;
            const auto digits = pos + (ch == '-' ? 1u : 0u);
            auto end = digits;
            while (end < json.size() && IsDigit(json[end])) {
                ++end;
            }
            if (end == digits || (end - digits > 1 && json[digits] == '0') || end - start > 11) {
                return false;
            }
            std::int64_t value = 0;
            const auto converted = std::from_chars(json.data() + start, json.data() + end, value);
            if (converted.ec != std::errc{} || value < -2147483648LL || value > 4294967295LL) {
                return false;
            }
            pos = end - 1;
        }
    }
    return true;
}

BodyIssue CheckJson(std::string_view json, evidence::JsonValue* out = nullptr,
                    std::size_t maxBytes = 0)
{
    if (json.empty() || (maxBytes && json.size() > maxBytes) || json.substr(0, 3) == "\xef\xbb\xbf" ||
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, json.data(), static_cast<int>(json.size()), nullptr, 0) == 0 ||
        !ValidJsonTokens(json)) {
        return BodyIssue::Json;
    }
    evidence::JsonLimits limits;
    limits.maxTotalBytes = maxBytes;
    if (!out) {
        // Raw writes only need the verdict. Keep the wire-specific checks
        // above and the same parser for both validation and strict readback.
        const auto status = evidence::ValidateJsonObject(json, limits);
        if (status == evidence::JsonParseStatus::NodeLimit) return BodyIssue::JsonBudget;
        return status == evidence::JsonParseStatus::Ok ? BodyIssue::None : BodyIssue::Json;
    }
    auto parsed = evidence::ParseJson(json, limits);
    if (parsed.status == evidence::JsonParseStatus::NodeLimit) {
        return BodyIssue::JsonBudget;
    }
    if (!parsed.ok() || !parsed.value.asObject()) {
        return BodyIssue::Json;
    }
    *out = std::move(parsed.value);
    return BodyIssue::None;
}

// Exact subset emitted by ProjectMemorySnapshot::PageMetadata. All keys,
// punctuation and fixed values are matched literally, in order. The only
// variable bytes are canonical ASCII decimals and a lowercase hex digest.
// This checks UTF-8, object shape, unique keys and the Stored integer bounds
// in one pass. A miss (including older spellings) always goes to CheckJson.
bool TrySampledPage(std::string_view input, evidence::JsonValue* out,
                    std::uint64_t* checkedBase = nullptr, std::size_t inlineBytes = 0,
                    evidence::JsonValue* zeroIssue = nullptr)
{
    const auto take = [&](std::string_view token) {
        if (!input.starts_with(token)) return false;
        input.remove_prefix(token.size());
        return true;
    };
    if (!take(R"({"kind":"selected-memory-page-v1","pageBase":")")) return false;
    const auto decimal = [&](auto& value, std::string_view* spelling) {
        if (input.empty()) return false;
        const auto parsed = std::from_chars(input.data(), input.data() + input.size(), value);
        if (parsed.ec != std::errc{}) return false;
        const auto size = static_cast<std::size_t>(parsed.ptr - input.data());
        if (size > 1 && input.front() == '0') return false;
        if (spelling) *spelling = input.substr(0, size);
        input.remove_prefix(size);
        return true;
    };
    struct Number { std::string_view text; std::uint64_t value = 0; };
    const auto digits = [&](Number& number) { return decimal(number.value, &number.text); };
    const auto range = [&](Number& base, Number& bytes) {
        return take(R"({"base":")") && digits(base) && take(R"(","bytes":")") && digits(bytes) && take(R"("})");
    };
    Number pageBase, base, bytes, regionBase, regionBytes, allocationBase, begin, end, returned;
    std::uint32_t state = 0, type = 0, protection = 0, allocationProtection = 0, stage = 0, error = 0;
    if (!digits(pageBase) || !take(R"(","range":)") || !range(base, bytes) ||
        !take(R"(,"state":"sampled","mappingBefore":)")) return false;

    const auto before = input;
    if (!take(R"({"region":)") || !range(regionBase, regionBytes) ||
        !take(R"(,"allocationBase":")") || !digits(allocationBase) ||
        !take(R"(","state":)") || !decimal(state, nullptr) ||
        !take(R"(,"type":)") || !decimal(type, nullptr) ||
        !take(R"(,"protection":)") || !decimal(protection, nullptr) ||
        !take(R"(,"allocationProtection":)") || !decimal(allocationProtection, nullptr) || !take("}")) return false;
    // The second mapping must match every byte of the validated first one.
    const auto mapping = before.substr(0, before.size() - input.size());
    if (!take(R"(,"mappingAfter":)") || !take(mapping) ||
        !take(R"(,"issue":{"stage":)") || !decimal(stage, nullptr) ||
        !take(R"(,"win32Error":)") || !decimal(error, nullptr) ||
        !take(R"(,"ntStatus":null},"additionalIssue":null,"readBeginQpc":")") || !digits(begin) ||
        !take(R"(","readEndQpc":")") || !digits(end) ||
        !take(R"(","returnedBytes":")") || !digits(returned) ||
        !take(R"(","sha256":")") || input.size() != 66 || !input.ends_with(R"("})")) return false;
    const auto hash = input.substr(0, 64);
    for (const char c : hash) if (!IsDigit(c) && !(c >= 'a' && c <= 'f')) return false;
    if (!out) return true;

    // Build owning values only for strict consumers. Quoted decimals remain
    // strings. The two byte-identical mappings share one immutable JSON object.
    using V = evidence::JsonValue;
    const auto text = [](std::string_view s) { return V::makeString(std::string(s)); };
    const auto span = [&](const Number& address, const Number& length) {
        evidence::JsonObject rangeFields;
        rangeFields.reserve(2);
        rangeFields.emplace_back("base", text(address.text));
        rangeFields.emplace_back("bytes", text(length.text));
        return V::makeObject(std::move(rangeFields));
    };
    evidence::JsonObject fields;
    fields.reserve(6);
    fields.emplace_back("region", span(regionBase, regionBytes));
    fields.emplace_back("allocationBase", text(allocationBase.text));
    fields.emplace_back("state", V::makeUInt(state));
    fields.emplace_back("type", V::makeUInt(type));
    fields.emplace_back("protection", V::makeUInt(protection));
    fields.emplace_back("allocationProtection", V::makeUInt(allocationProtection));
    auto mapped = V::makeObject(std::move(fields));
    evidence::JsonObject page;
    page.reserve(12);
    page.emplace_back("kind", text("selected-memory-page-v1"));
    page.emplace_back("pageBase", text(pageBase.text));
    page.emplace_back("range", span(base, bytes));
    page.emplace_back("state", text("sampled"));
    page.emplace_back("mappingBefore", mapped);
    page.emplace_back("mappingAfter", std::move(mapped));
    const auto issue = [&] {
        return V::makeObject({{"stage", V::makeUInt(stage)},
            {"win32Error", V::makeUInt(error)}, {"ntStatus", V::makeNull()}});
    };
    if (zeroIssue && !stage && !error) {
        if (zeroIssue->isNull()) *zeroIssue = issue();
        page.emplace_back("issue", *zeroIssue);
    } else page.emplace_back("issue", issue());
    page.emplace_back("additionalIssue", V::makeNull());
    page.emplace_back("readBeginQpc", text(begin.text));
    page.emplace_back("readEndQpc", text(end.text));
    page.emplace_back("returnedBytes", text(returned.text));
    page.emplace_back("sha256", text(hash));
    *out = V::makeObject(std::move(page));
    // Range, Mapping, Issue and OptionalNumber use these same exact decimal
    // values. Only the ordinary zero-issue subset qualifies. Any miss leaves
    // the full semantic walk in place, including for otherwise valid pages.
    const auto valid = [](const Number& address, const Number& length) {
        return address.value && length.value && address.value <= UINT64_MAX - length.value;
    };
    if (checkedBase && !stage && !error && valid(base, bytes) && valid(regionBase, regionBytes) &&
        pageBase.value <= base.value && begin.value <= end.value &&
        returned.value == bytes.value && bytes.value == inlineBytes)
        *checkedBase = base.value;
    return true;
}

std::string_view JsonView(const std::uint8_t* data, std::size_t size) noexcept
{
    return {reinterpret_cast<const char*>(data), size};
}

// 从实际正文严格解析RawRecord；可选输出只接管本次解析结果，不接受外部预填树替代解析。
BodyIssue DecodeRaw(const RecordView& record, RecordBody& body, evidence::JsonValue* checkedMetadata,
                    std::uint64_t* checkedBase = nullptr, evidence::JsonValue* zeroIssue = nullptr)
{
    if (record.payloadBytes < kRawPrefixBytes) {
        return BodyIssue::Length;
    }
    const auto jsonBytes = wire::Get<std::uint32_t>(record.payload, 0);
    if (jsonBytes > record.payloadBytes - kRawPrefixBytes) {
        return BodyIssue::Length;
    }
    const auto json = JsonView(record.payload + kRawPrefixBytes, jsonBytes);
    const auto inlineOffset = kRawPrefixBytes + jsonBytes; // 正文内联原始字节的起点。
    const auto inlineBytes = record.payloadBytes - inlineOffset; // 已验证的实存字节数。
    if (!TrySampledPage(json, checkedMetadata, checkedBase, inlineBytes, zeroIssue)) {
        if (const auto issue = CheckJson(json, checkedMetadata); issue != BodyIssue::None) return issue;
    }
    // 交给读者的原始二进制视图与当前块缓冲区共用生命周期。
    const std::string_view inlineData(reinterpret_cast<const char*>(record.payload + inlineOffset), inlineBytes);
    body = RawRecordV1{json, inlineOffset, inlineBytes, inlineData};
    return BodyIssue::None;
}

struct OptionalEventField {
    std::size_t offset;
    bool requirePositive;
    std::optional<std::uint64_t> CanonicalEventV1::*member;
};

constexpr OptionalEventField kOptionalFields[] = {
    {8, false, &CanonicalEventV1::primaryRawRecordSequence},
    {32, false, &CanonicalEventV1::producerSequence},
    {40, false, &CanonicalEventV1::sourceTimestamp},
    {48, false, &CanonicalEventV1::receiveQpc},
    {56, true, &CanonicalEventV1::actorProcessObjectId},
    {64, true, &CanonicalEventV1::targetProcessObjectId},
    {72, true, &CanonicalEventV1::observedThreadObjectId},
    {80, true, &CanonicalEventV1::operationDictionaryId},
    {88, true, &CanonicalEventV1::captureRevisionDictionaryId},
    {96, true, &CanonicalEventV1::effectiveRevisionDictionaryId},
    {104, true, &CanonicalEventV1::coverageDictionaryId},
};

BodyIssue DecodeEvent(const RecordView& record, RecordBody& body)
{
    if (record.payloadBytes < kEventCoreBytes) {
        return BodyIssue::Length;
    }
    const auto* data = record.payload;
    CanonicalEventV1 event;
    event.validityBits = wire::Get<std::uint32_t>(data, 120);
    if ((event.validityBits & ~kEventValidityMask) != 0) {
        return BodyIssue::ValidityBits;
    }
    const auto jsonBytes = wire::Get<std::uint32_t>(data, 124);
    if (jsonBytes != record.payloadBytes - kEventCoreBytes) {
        return BodyIssue::Length;
    }
    event.eventOrdinal = wire::Get<std::uint64_t>(data, 0);
    event.sourceInstanceDictionaryId = wire::Get<std::uint64_t>(data, 16);
    event.sourceEpochDictionaryId = wire::Get<std::uint64_t>(data, 24);
    if (event.sourceInstanceDictionaryId == 0 || event.sourceEpochDictionaryId == 0) {
        return BodyIssue::RequiredRef;
    }
    for (std::size_t bit = 0; bit < std::size(kOptionalFields); ++bit) {
        const auto& field = kOptionalFields[bit];
        const auto value = wire::Get<std::uint64_t>(data, field.offset);
        const auto valid = (event.validityBits & (1u << bit)) != 0;
        if (valid ? (field.requirePositive && value == 0) : (value != 0)) {
            return BodyIssue::ValidityValue;
        }
        if (valid) {
            event.*field.member = value;
        }
    }
    event.eventKind = wire::Get<std::uint32_t>(data, 112);
    event.category = wire::Get<std::uint16_t>(data, 116);
    event.phase = data[118];
    event.clockDomain = data[119];
    event.fieldJson = JsonView(data + kEventCoreBytes, jsonBytes);
    if (const auto issue = CheckJson(event.fieldJson); issue != BodyIssue::None) {
        return issue;
    }
    body = event;
    return BodyIssue::None;
}

bool IsSourceUuid(std::string_view text) noexcept
{
    if (text.size() != 36 || text == "00000000-0000-0000-0000-000000000000") {
        return false;
    }
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char ch = text[i];
        const bool separator = i == 8 || i == 13 || i == 18 || i == 23;
        if (separator ? ch != '-' : (!IsDigit(ch) && (ch < 'a' || ch > 'f'))) {
            return false;
        }
    }
    return true;
}

bool ValidEtwCoverage(const EtwCoverageV1& coverage) noexcept
{
    return IsSourceUuid(coverage.providerId) && IsSourceUuid(coverage.sourceEpoch) &&
        coverage.rawSegmentOrdinal != 0 && coverage.planRawSequence != 0 &&
        coverage.endRawSequence > coverage.planRawSequence &&
        coverage.observationCount <= coverage.endRawSequence - coverage.planRawSequence - 1 &&
        coverage.eventsLost.has_value() == coverage.logBuffersLost.has_value() &&
        coverage.eventsLost.has_value() == coverage.realTimeBuffersLost.has_value();
}

bool ReadText(const evidence::JsonValue& object, const char* key, std::string& out)
{
    const auto* value = object.find(key);
    return value && value->tryGetString(out);
}

bool ReadDecimal(const evidence::JsonValue& object, const char* key, std::uint64_t& out)
{
    std::string digits;
    if (!ReadText(object, key, digits) || digits.empty() || digits.size() > 20 ||
        (digits.size() > 1 && digits.front() == '0') || !IsDigit(digits.front())) {
        return false;
    }
    const auto end = digits.data() + digits.size();
    const auto parsed = std::from_chars(digits.data(), end, out);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

bool ReadNativeCount(const evidence::JsonValue& object, const char* key, std::optional<std::uint32_t>& out)
{
    const auto* value = object.find(key);
    if (!value) {
        return false;
    }
    if (value->isNull()) {
        out.reset();
        return true;
    }
    std::uint64_t number = 0;
    if (value->type() == evidence::JsonType::String || !value->tryGetU64(number) || number > UINT32_MAX) {
        return false;
    }
    out = static_cast<std::uint32_t>(number);
    return true;
}

BodyIssue DecodeEtwCoverage(std::string_view json, std::size_t parseLimit, EtwCoverageV1& out)
{
    evidence::JsonValue object;
    if (const auto issue = CheckJson(json, &object, parseLimit); issue != BodyIssue::None) {
        return issue;
    }

    std::string kind;
    if (!ReadText(object, "kind", kind) || kind != kEtwCoverageKind) {
        return BodyIssue::UnsupportedKind;
    }

    // 已拒绝重复键。核对成员数量和全部必填字段即可排除附加字段。
    EtwCoverageV1 coverage;
    if (object.asObject()->size() != 13 ||
        !ReadText(object, "providerId", coverage.providerId) ||
        !ReadText(object, "sourceEpoch", coverage.sourceEpoch) ||
        !ReadDecimal(object, "rawSegmentOrdinal", coverage.rawSegmentOrdinal) ||
        !ReadDecimal(object, "planRawSequence", coverage.planRawSequence) ||
        !ReadDecimal(object, "endRawSequence", coverage.endRawSequence) ||
        !ReadDecimal(object, "observationCount", coverage.observationCount) ||
        !ReadNativeCount(object, "eventsLost", coverage.eventsLost) ||
        !ReadNativeCount(object, "logBuffersLost", coverage.logBuffersLost) ||
        !ReadNativeCount(object, "realTimeBuffersLost", coverage.realTimeBuffersLost) ||
        !ReadDecimal(object, "queueDropped", coverage.queueDropped) ||
        !ReadDecimal(object, "payloadTruncated", coverage.payloadTruncated) ||
        !ReadDecimal(object, "malformedPayload", coverage.malformedPayload) ||
        !ValidEtwCoverage(coverage)) {
        return BodyIssue::CoverageFields;
    }
    out = std::move(coverage);
    return BodyIssue::None;
}

// 分派原正文解码；checkedMetadata仅为当前RawRecord的严格解析输出，其它记录不使用。
BodyIssue Decode(const RecordView& record, StreamKind stream, RecordBody& body,
                 evidence::JsonValue* checkedMetadata)
{
    if (record.schemaVersion == 1) {
        if (record.type == kRawRecord) {
            return DecodeRaw(record, body, checkedMetadata);
        }
        if (record.type == kCanonicalEvent) {
            return DecodeEvent(record, body);
        }
        if (record.type == kCoverageRecordType && stream == StreamKind::Records) {
            EtwCoverageV1 coverage;
            // 用 A0 JSON 上限识别 kind。确认 ETW 后才应用其专用字节上限。
            const auto issue = DecodeEtwCoverage(JsonView(record.payload, record.payloadBytes), 0, coverage);
            if (issue == BodyIssue::UnsupportedKind) {
                return BodyIssue::None;
            }
            if (issue != BodyIssue::None) {
                return issue;
            }
            if ((record.flags & kRequiredRecord) == 0) {
                return BodyIssue::CoverageFlags;
            }
            body = std::move(coverage);
        }
    }
    return BodyIssue::None;
}

} // namespace

namespace detail {
struct RawBatchDecoder {
    evidence::JsonValue zeroIssue; // Only identical, already checked {0,0,null} values share storage.
    BodyIssue Decode(const RecordView& record, RecordBody& body, evidence::JsonValue& metadata)
    {
        std::uint64_t base = 0;
        const auto issue = DecodeRaw(record, body, &metadata, &base, &zeroIssue);
        if (issue == BodyIssue::None) {
            auto& raw = std::get<RawRecordV1>(body);
            raw.checkedMetadata = &metadata;
            raw.checkedPageRange.base_ = base;
        }
        return issue;
    }
};
}

BodyIssue DecodeStoredJsonObject(std::string_view json, evidence::JsonValue* out)
{
    return TrySampledPage(json, out) ? BodyIssue::None : CheckJson(json, out);
}

detail::RawBatchError detail::CheckRawBatch(std::size_t count, const std::function<BodyIssue(std::size_t)>& check)
{
    // Caller owns fixed, disjoint slots. No writer, visitor or file handle
    // is shared. The two ranges join before any decoded views can escape.
    const auto range = [&](std::size_t first, std::size_t last) -> RawBatchError {
        for (auto i = first; i < last; ++i) {
            const auto issue = check(i);
            if (issue != BodyIssue::None) return {issue, i};
        }
        return {};
    };
    const auto mid = count / 2;
    std::future<RawBatchError> tail;
    try {
        tail = std::async(std::launch::async, range, mid, count);
    } catch (const std::system_error&) {
        return range(0, count);
    } catch (const std::bad_alloc&) {
        return range(0, count);
    }
    const auto head = range(0, mid);
    if (head.issue != BodyIssue::None) {
        tail.wait();
        return head;
    }
    return tail.get();
}

namespace {
BodyIssue ValidateRawInput(std::string_view metadataJson, std::string_view inlineRawData)
{
    // 检查两段长度后才分配。封装和解码共享 JSON 校验规则。
    constexpr auto maxBody = kMaxDecodedBlockBytes - kRecordHeaderBytes - kRawPrefixBytes;
    if (metadataJson.size() > maxBody || inlineRawData.size() > maxBody - metadataJson.size()) {
        return BodyIssue::Length;
    }
    return DecodeStoredJsonObject(metadataJson);
}

void PutRawPayload(std::string_view metadataJson, std::string_view inlineRawData, std::uint8_t* payload)
{
    // 保留输入的 UTF-8 和原始二进制字节，包括原始证据中的 NUL。
    wire::Put(payload, 0, static_cast<std::uint32_t>(metadataJson.size()));
    auto* const metadata = payload + kRawPrefixBytes;
    std::memcpy(metadata, metadataJson.data(), metadataJson.size());
    if (!inlineRawData.empty()) {
        std::memcpy(metadata + metadataJson.size(), inlineRawData.data(), inlineRawData.size());
    }
}
} // namespace

BodyIssue detail::EncodeRawRecordInto(std::string_view metadataJson, std::string_view inlineRawData,
                                     std::span<std::uint8_t> slot)
{
    if (const auto issue = ValidateRawInput(metadataJson, inlineRawData); issue != BodyIssue::None) return issue;
    if (slot.size() != kRawPrefixBytes + metadataJson.size() + inlineRawData.size()) return BodyIssue::Length;
    PutRawPayload(metadataJson, inlineRawData, slot.data());
    return BodyIssue::None;
}

BodyIssue EncodeRawRecordV1(std::string_view metadataJson, std::string_view inlineRawData,
                          std::vector<std::uint8_t>& out)
{
    if (const auto issue = ValidateRawInput(metadataJson, inlineRawData); issue != BodyIssue::None) return issue;
    std::vector<std::uint8_t> payload(kRawPrefixBytes + metadataJson.size() + inlineRawData.size());
    PutRawPayload(metadataJson, inlineRawData, payload.data());
    out.swap(payload);
    return BodyIssue::None;
}

BodyIssue EncodeEtwCoverageV1(const EtwCoverageV1& coverage, std::vector<std::uint8_t>& out)
{
    if (!ValidEtwCoverage(coverage)) {
        return BodyIssue::CoverageFields;
    }

    using V = evidence::JsonValue;
    const auto decimal = [](std::uint64_t value) { return V::makeU64Text(value, evidence::U64Format::Decimal); };
    const auto nativeCount = [](std::optional<std::uint32_t> value) {
        return value ? V::makeUInt(*value) : V::makeNull();
    };
    const auto json = evidence::WriteJson(V::makeObject({
        {"kind", V::makeString(kEtwCoverageKind)},
        {"providerId", V::makeString(coverage.providerId)},
        {"sourceEpoch", V::makeString(coverage.sourceEpoch)},
        {"rawSegmentOrdinal", decimal(coverage.rawSegmentOrdinal)},
        {"planRawSequence", decimal(coverage.planRawSequence)},
        {"endRawSequence", decimal(coverage.endRawSequence)},
        {"observationCount", decimal(coverage.observationCount)},
        {"eventsLost", nativeCount(coverage.eventsLost)},
        {"logBuffersLost", nativeCount(coverage.logBuffersLost)},
        {"realTimeBuffersLost", nativeCount(coverage.realTimeBuffersLost)},
        {"queueDropped", decimal(coverage.queueDropped)},
        {"payloadTruncated", decimal(coverage.payloadTruncated)},
        {"malformedPayload", decimal(coverage.malformedPayload)},
    }));
    out.assign(json.begin(), json.end());
    return BodyIssue::None;
}

BodyIssue DecodeEtwCoverageV1(std::string_view json, EtwCoverageV1& out)
{
    return DecodeEtwCoverage(json, 0, out);
}

SegmentBodyScanResult ScanOpenSegmentBodies(void* fileHandle, const SegmentIdentity& expectedIdentity,
                                             std::optional<std::uint64_t> endOffset, const SegmentBodyVisitor& visitor,
                                             bool retainRawMetadata, const SegmentSnapshotVisitor* snapshot)
{
    SegmentBodyScanResult result;
    SegmentScanOptions options;
    options.expectedIdentity = expectedIdentity;
    options.endOffset = endOffset;
    options.snapshot = snapshot;
    std::vector<DecodedRecord> decoded;
    result.framing = ScanOpenSegment(fileHandle, options, [&](const BlockInfo& block, const std::vector<RecordView>& records) {
        if (result.bodyFailure.issue != BodyIssue::None) {
            return true;
        }
        decoded.clear();
        if (retainRawMetadata && visitor && detail::SmallRawBatch(records.size()) &&
            std::all_of(records.begin(), records.end(), [](const RecordView& record) {
                return record.type == kRawRecord && record.schemaVersion == 1 &&
                    record.payloadBytes <= detail::kSmallRawPayload;
            })) {
            std::vector<evidence::JsonValue> metadata(records.size());
            decoded.resize(records.size());
            // CheckRawBatch assigns its two contiguous halves to disjoint workers.
            detail::RawBatchDecoder head, tail;
            const auto error = detail::CheckRawBatch(records.size(), [&](std::size_t i) {
                const auto& record = records[i];
                auto& slot = decoded[i];
                slot = {record.sequence, record.offset, record.type, record.schemaVersion, record.flags, {}};
                return (i < records.size() / 2 ? head : tail).Decode(record, slot.body, metadata[i]);
            });
            if (error.issue != BodyIssue::None) {
                const auto& bad = records[error.index];
                result.bodyFailure = {error.issue, bad.type, bad.offset};
                return true;
            }
            result.bodyCheckedBytes = block.endOffset;
            ++result.bodyCheckedBlocks;
            return visitor(expectedIdentity, block, decoded);
        }
        // 仅本块保留解析树；deque追加不使既有借用指针失效，回调结束即全部释放。
        std::deque<evidence::JsonValue> checkedMetadata;
        std::uint64_t optional = 0;
        std::uint64_t required = 0;
        for (const auto& record : records) {
            const bool isRequired = (record.flags & kRequiredRecord) != 0;
            RecordBody body;
            evidence::JsonValue parsedMetadata; // 只接收当前记录的严格解析输出，不跨块缓存。
            if (const auto issue = Decode(record, expectedIdentity.stream, body,
                    retainRawMetadata && visitor ? &parsedMetadata : nullptr); issue != BodyIssue::None) {
                result.bodyFailure = {issue, record.type, record.offset};
                return true;
            }
            if (retainRawMetadata && visitor) {
                if (auto* raw = std::get_if<RawRecordV1>(&body)) {
                    checkedMetadata.push_back(std::move(parsedMetadata));
                    raw->checkedMetadata = &checkedMetadata.back(); // 只有本次严格解码成功才形成借用结果。
                }
            }
            if (std::holds_alternative<std::monostate>(body)) {
                if (isRequired) {
                    ++required;
                } else {
                    ++optional;
                }
            }
            if (visitor) {
                decoded.push_back({record.sequence, record.offset, record.type, record.schemaVersion, record.flags, body});
            }
        }
        result.bodyCheckedBytes = block.endOffset;
        ++result.bodyCheckedBlocks;
        result.opaqueOptionalRecords += optional;
        result.opaqueRequiredRecords += required;
        return !visitor || visitor(expectedIdentity, block, decoded);
    });
    if (result.bodyCheckedBlocks == 0 && result.framing.header) {
        result.bodyCheckedBytes = kSegmentHeaderBytes;
    }
    return result;
}

} // namespace ks::cli::behavior_analysis::archive
