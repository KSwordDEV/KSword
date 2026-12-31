#include "ProcessMitigationEvent.h"
#include <tdh.h>
#include <algorithm>
#include <cstring>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
using V = Evidence::JsonValue;
using Record = ks::r3::monitor::PassiveEtwRecord;
struct Property { const wchar_t* name; USHORT type; int lengthIndex = -1; };
constexpr Property rop[] = {
    {L"Subcode", TDH_INTYPE_UINT32}, {L"ProcessPath", TDH_INTYPE_UNICODESTRING},
    {L"ProcessId", TDH_INTYPE_UINT32}, {L"HookedAPI", TDH_INTYPE_UNICODESTRING},
    {L"ReturnAddress", TDH_INTYPE_POINTER}, {L"CalledAddress", TDH_INTYPE_POINTER},
    {L"TargetAddress", TDH_INTYPE_POINTER}, {L"StackAddress", TDH_INTYPE_POINTER},
    {L"FrameAddress", TDH_INTYPE_POINTER}, {L"ReturnAddressModuleFullPath", TDH_INTYPE_UNICODESTRING},
    {L"ProcessStartTime", TDH_INTYPE_FILETIME}, {L"ThreadId", TDH_INTYPE_UINT32}};
constexpr Property cetReturn[] = {
    {L"ProcessPathLength", TDH_INTYPE_UINT16}, {L"ProcessPath", TDH_INTYPE_UNICODESTRING, 0},
    {L"ProcessCommandLineLength", TDH_INTYPE_UINT16}, {L"ProcessCommandLine", TDH_INTYPE_UNICODESTRING, 2},
    {L"ProcessId", TDH_INTYPE_UINT32}, {L"ProcessCreateTime", TDH_INTYPE_FILETIME},
    {L"ProcessStartKey", TDH_INTYPE_UINT64}, {L"ProcessSignatureLevel", TDH_INTYPE_UINT8},
    {L"ProcessSectionSignatureLevel", TDH_INTYPE_UINT8}, {L"ProcessProtection", TDH_INTYPE_UINT8},
    {L"ControlPcImageNameLength", TDH_INTYPE_UINT16}, {L"ControlPcImageName", TDH_INTYPE_UNICODESTRING, 10},
    {L"RspContentsImageNameLength", TDH_INTYPE_UINT16}, {L"RspContentsImageName", TDH_INTYPE_UNICODESTRING, 12},
    {L"StrictMode", TDH_INTYPE_BOOLEAN}};
constexpr Property cetContext[] = {
    {L"ProcessPathLength", TDH_INTYPE_UINT16}, {L"ProcessPath", TDH_INTYPE_UNICODESTRING, 0},
    {L"ProcessCommandLineLength", TDH_INTYPE_UINT16}, {L"ProcessCommandLine", TDH_INTYPE_UNICODESTRING, 2},
    {L"ProcessId", TDH_INTYPE_UINT32}, {L"ProcessCreateTime", TDH_INTYPE_FILETIME},
    {L"ProcessStartKey", TDH_INTYPE_UINT64}, {L"ProcessSignatureLevel", TDH_INTYPE_UINT8},
    {L"ProcessSectionSignatureLevel", TDH_INTYPE_UINT8}, {L"ProcessProtection", TDH_INTYPE_UINT8},
    {L"TargetIpImageNameLength", TDH_INTYPE_UINT16}, {L"TargetIpImageName", TDH_INTYPE_UNICODESTRING, 10},
    {L"StrictMode", TDH_INTYPE_BOOLEAN}, {L"ContinueType", TDH_INTYPE_UINT32}};
V Text(std::string_view s) { return V::makeString(std::string(s)); }
V Number(std::uint64_t n) { return V::makeU64Text(n, Evidence::U64Format::Decimal); }
std::string Narrow(const wchar_t* s) { std::string out; while (*s) out.push_back(static_cast<char>(*s++)); return out; }
unsigned Width(USHORT type, unsigned pointer) {
    switch (type) {
    case TDH_INTYPE_UINT8: return 1;
    case TDH_INTYPE_UINT16: return 2;
    case TDH_INTYPE_UINT32: case TDH_INTYPE_BOOLEAN: return 4;
    case TDH_INTYPE_FILETIME: case TDH_INTYPE_UINT64: return 8;
    case TDH_INTYPE_POINTER: return pointer;
    default: return 0;
    }
}
bool SchemaString(std::span<const std::uint8_t> bytes, ULONG offset, std::size_t minimum, const wchar_t* name) {
    if (offset < minimum || offset % 2 || offset > bytes.size()) return false;
    for (std::size_t i = 0;; ++i, offset += 2) {
        if (bytes.size() - offset < 2) return false;
        wchar_t ch{}; std::memcpy(&ch, bytes.data() + offset, 2);
        if (ch != name[i]) return false;
        if (!ch) return true;
    }
}
bool OutType(USHORT in, USHORT out, bool payloadPid) {
    if (out == TDH_OUTTYPE_NULL) return true;
    switch (in) {
    case TDH_INTYPE_UNICODESTRING: return out == TDH_OUTTYPE_STRING;
    case TDH_INTYPE_UINT8: return out == TDH_OUTTYPE_UNSIGNEDBYTE;
    case TDH_INTYPE_UINT16: return out == TDH_OUTTYPE_UNSIGNEDSHORT;
    case TDH_INTYPE_UINT32: return out == (payloadPid ? TDH_OUTTYPE_PID : TDH_OUTTYPE_UNSIGNEDINT);
    case TDH_INTYPE_UINT64: return out == TDH_OUTTYPE_UNSIGNEDLONG;
    case TDH_INTYPE_FILETIME: return out == TDH_OUTTYPE_DATETIME;
    case TDH_INTYPE_BOOLEAN: return out == TDH_OUTTYPE_BOOLEAN;
    case TDH_INTYPE_POINTER: return out == TDH_OUTTYPE_HEXINT64 || out == TDH_OUTTYPE_HEXINT32;
    default: return false;
    }
}
bool Schema(const Record& r, std::span<const Property> properties, unsigned pointer, std::string& failedField) {
    const auto& bytes = r.tdhSchema;
    const auto minimum = offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray) + properties.size() * sizeof(EVENT_PROPERTY_INFO);
    if (bytes.size() < (std::max)(minimum, sizeof(TRACE_EVENT_INFO))) return false;
    TRACE_EVENT_INFO info{}; std::memcpy(&info, bytes.data(), sizeof(info));
    const auto& a = info.EventDescriptor; const auto& d = r.descriptor;
    if (!IsEqualGUID(info.ProviderGuid, r.provider) || info.DecodingSource != DecodingSourceXMLFile ||
        info.PropertyCount != properties.size() || info.TopLevelPropertyCount != properties.size() ||
        a.Id != d.id || a.Version != d.version || a.Channel != d.channel || a.Level != d.level ||
        a.Opcode != d.opcode || a.Task != d.task || a.Keyword != d.keyword ||
        !SchemaString(bytes, info.ProviderNameOffset, minimum, L"Microsoft-Windows-Security-Mitigations")) return false;
    for (std::size_t i = 0; i < properties.size(); ++i) {
        EVENT_PROPERTY_INFO p{};
        std::memcpy(&p, bytes.data() + offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray) + i * sizeof(p), sizeof(p));
        const auto& expected = properties[i];
        failedField = Narrow(expected.name);
        if (static_cast<ULONG>(p.Flags) != (expected.lengthIndex < 0 ? 0UL : static_cast<ULONG>(PropertyParamLength)) ||
            p.count != 1 || p.nonStructType.InType != expected.type ||
            !OutType(expected.type, p.nonStructType.OutType, r.descriptor.id >= 25 && i == 4) ||
            p.nonStructType.MapNameOffset || !SchemaString(bytes, p.NameOffset, minimum, expected.name)) return false;
        if (expected.lengthIndex >= 0) { if (p.lengthPropertyIndex != expected.lengthIndex) return false; }
        else if (p.length && p.length != Width(expected.type, pointer)) return false;
    }
    failedField.clear();
    return true;
}
bool Read(std::span<const std::uint8_t> bytes, std::size_t& cursor, unsigned width, std::uint64_t& n) {
    if (cursor > bytes.size() || width > bytes.size() - cursor) return false;
    n = 0; for (unsigned i = 0; i < width; ++i) n |= std::uint64_t{bytes[cursor++]} << (8 * i);
    return true;
}
bool Utf16(std::span<const std::uint8_t> bytes, std::size_t& cursor, std::optional<std::uint64_t> count, std::string& text) {
    if (cursor > bytes.size()) return false;
    if (count && (*count > (bytes.size() - cursor) / 2)) return false;
    const auto end = count ? cursor + static_cast<std::size_t>(*count) * 2 : bytes.size();
    while (cursor < end) {
        std::uint64_t first = 0; if (!Read(bytes, cursor, 2, first)) return false;
        if (!first) return count ? cursor == end : true; // Counted strings may include the final NUL only.
        std::uint32_t point = static_cast<std::uint32_t>(first);
        if (point >= 0xd800 && point <= 0xdbff) {
            std::uint64_t second = 0;
            if (end - cursor < 2 || !Read(bytes, cursor, 2, second) || second < 0xdc00 || second > 0xdfff) return false;
            point = 0x10000 + ((point - 0xd800) << 10) + static_cast<std::uint32_t>(second - 0xdc00);
        } else if (point >= 0xdc00 && point <= 0xdfff) return false;
        if (point < 0x80) text.push_back(static_cast<char>(point));
        else {
            const unsigned tails = point < 0x800 ? 1 : point < 0x10000 ? 2 : 3;
            text.push_back(static_cast<char>((tails == 1 ? 0xc0 : tails == 2 ? 0xe0 : 0xf0) | (point >> (tails * 6))));
            for (unsigned tail = tails; tail; --tail) text.push_back(static_cast<char>(0x80 | ((point >> ((tail - 1) * 6)) & 0x3f)));
        }
    }
    return count.has_value(); // Uncounted strings require a real NUL.
}
bool Reference(const ProtectionRawReference& ref, const Record& r) {
    const auto uuid = [](std::string_view s) {
        if (s.size() != 36) return false;
        for (std::size_t i = 0; i < s.size(); ++i) {
            const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
            if (dash ? s[i] != '-' : !((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return false;
        }
        return true;
    };
    return uuid(ref.projectId) && uuid(ref.sampleId) && uuid(ref.sourceEpoch) && ref.sourceEpoch == r.sourceEpoch &&
        ref.segmentOrdinal && ref.recordSequence && (ref.stream == "raw" || ref.stream == "raw-etw") &&
        ref.segmentSha256.size() == 64 && std::all_of(ref.segmentSha256.begin(), ref.segmentSha256.end(),
            [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
}

ProcessMitigationDecode DecodeProcessMitigation(const Record& r) {
    ProcessMitigationDecode out;
    if (!IsEqualGUID(r.provider, ProcessMitigationProviderGuid)) return out;
    out.status = "unsupported-descriptor";
    const auto& d = r.descriptor;
    std::span<const Property> properties;
    if (d.id >= 19 && d.id <= 24 && d.version == 0 && d.channel == 17 && d.opcode == 0 &&
        d.task == 10 + (d.id - 19) / 2 && d.level == (d.id % 2 ? 0 : 3) && d.keyword == 0x4000000000000000ULL) {
        properties = rop;
        out.category = d.task == 10 ? "rop-stack-pivot" : d.task == 11 ? "rop-caller-check" : "rop-simulated-execution";
        out.outcome = d.id % 2 ? "would-block-api" : "blocked-api";
    } else if (d.id >= 25 && d.id <= 28 && d.version <= 1 && d.channel == 16 && d.opcode == 0 &&
        d.task == (d.id <= 26 ? 13 : 14) && d.level == (d.id % 2 ? 3 : 2) && d.keyword == 0x8000000000000000ULL) {
        if (d.id <= 26) {
            properties = std::span(cetReturn).first(d.version ? 15 : 14);
            out.category = "shadow-stack-return-mismatch";
            out.outcome = d.id == 25 ? "allowed-continue" : "termination-intended";
            out.policyItem = "shadow-stack-strict-mode";
        } else {
            properties = std::span(cetContext).first(d.version ? 14 : 10);
            out.category = "set-context-ip-validation";
            out.outcome = d.id == 27 ? "would-block-context" : "blocked-context";
            out.policyItem = "set-context-validation-strict-mode";
        }
    } else return out;
    const bool x32 = (r.headerFlags & EVENT_HEADER_FLAG_32_BIT_HEADER) != 0;
    const bool x64 = (r.headerFlags & EVENT_HEADER_FLAG_64_BIT_HEADER) != 0;
    if (x32 == x64 || (r.headerFlags & (EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_STRING_ONLY |
        EVENT_HEADER_FLAG_TRACE_MESSAGE))) { out.status = "unsupported-header-layout"; return out; }
    if (r.tdhSchemaStatus != static_cast<ULONG>(ERROR_SUCCESS) || r.tdhSchema.empty()) {
        out.status = "same-event-schema-unavailable"; return out;
    }
    out.failedField = "TRACE_EVENT_INFO";
    if (!Schema(r, properties, x32 ? 4 : 8, out.failedField)) { out.status = "same-event-schema-mismatch"; return out; }
    out.schemaChecked = true;
    if (r.malformedPayload || r.payloadPrefix.size() > r.originalPayloadBytes) { out.status = "malformed-payload"; return out; }
    if (r.payloadPrefix.size() != r.originalPayloadBytes) { out.status = "truncated-payload"; return out; }
    std::vector<std::uint64_t> numbers(properties.size());
    Evidence::JsonObject fields;
    std::size_t cursor = 0;
    out.status = "payload-schema-mismatch";
    for (std::size_t i = 0; i < properties.size(); ++i) {
        const auto& p = properties[i];
        out.failedField = Narrow(p.name); out.payloadOffset = cursor;
        V value;
        if (p.type == TDH_INTYPE_UNICODESTRING) {
            std::string text;
            if (!Utf16(r.payloadPrefix, cursor, p.lengthIndex < 0 ? std::nullopt :
                std::optional(numbers[static_cast<std::size_t>(p.lengthIndex)]), text)) return out;
            value = V::makeString(std::move(text));
        } else {
            if (!Read(r.payloadPrefix, cursor, Width(p.type, x32 ? 4 : 8), numbers[i])) return out;
            if (p.type == TDH_INTYPE_BOOLEAN && numbers[i] > 1) return out;
            value = p.type == TDH_INTYPE_BOOLEAN ? V::makeBool(numbers[i] != 0) : Number(numbers[i]);
        }
        fields.emplace_back(Narrow(p.name), std::move(value));
    }
    if (cursor != r.payloadPrefix.size()) { out.failedField = "trailing-payload"; out.payloadOffset = cursor; return out; }
    const bool isRop = d.id <= 24;
    out.pid = static_cast<std::uint32_t>(numbers[isRop ? 2 : 4]);
    out.processCreation = numbers[isRop ? 10 : 5];
    if (isRop) out.reportedTid = static_cast<std::uint32_t>(numbers[11]);
    else if (d.version == 1) out.strictMode = numbers[d.id <= 26 ? 14 : 12] != 0;
    out.payload = V::makeObject(std::move(fields));
    out.failedField.clear(); out.payloadOffset.reset();
    out.decoded = true; out.status = "decoded";
    return out;
}

bool ConfigureSelectedProcessMitigation(ks::r3::monitor::PassiveEtwOptions& options) {
    if (options.traceProfile != ks::r3::monitor::EtwTraceProfile::Providers) return false;
    if (options.providers.empty() && IsEqualGUID(options.provider, ProcessMitigationProviderGuid))
        options.providers.push_back({L"Microsoft-Windows-Security-Mitigations", ProcessMitigationProviderGuid,
            true, options.level, options.matchAnyKeyword, true});
    bool selected = false;
    for (auto& provider : options.providers) {
        if (!provider.enabled || !IsEqualGUID(provider.providerGuid, ProcessMitigationProviderGuid)) continue;
        provider.payloadTargetRouting = true; selected = true; // Original level/keyword selection is preserved.
    }
    return selected;
}
bool HasProcessMitigationProvider(const V& plan) {
    const auto* providers = plan.find("providerIds");
    if (!providers || !providers->asArray()) return false;
    for (const auto& value : *providers->asArray()) {
        std::string id; if (value.tryGetString(id) && id == ProcessMitigationProviderId) return true;
    }
    return false;
}
bool ReadProcessMitigationPlan(const V& plan, bool& enabled, bool* threadRouting) {
    enabled = false;
    if (threadRouting) *threadRouting = false;
    const auto* field = plan.find("processMitigationProfile");
    if (!field) return true; // Old plans are not reinterpreted.
    std::string profile;
    if (!field->tryGetString(profile) || (profile != ProcessMitigationProfile && profile != LegacyProcessMitigationProfile) ||
        !HasProcessMitigationProvider(plan)) return false;
    if (threadRouting) *threadRouting = profile == ProcessMitigationProfile;
    enabled = true; return true;
}
CaptureScopeDecision EvaluateProcessMitigationScope(const Record& r, const CaptureScopeSnapshot& scope, bool threadRouting) {
    const auto decoded = DecodeProcessMitigation(r);
    // A complete but contradictory payload identity cannot borrow the reporter's grant.
    // Legacy plans retain their original fallback semantics.
    if (threadRouting && decoded.decoded && decoded.pid && decoded.processCreation &&
        r.sourceFileTime100ns < decoded.processCreation) return CaptureScopeDecision::Unknown;
    if (decoded.decoded && decoded.pid && decoded.processCreation && r.sourceFileTime100ns >= decoded.processCreation) {
        return scope.Evaluate(decoded.pid, decoded.processCreation, threadRouting ? decoded.reportedTid.value_or(0) : 0,
            r.sourceFileTime100ns);
    }
    // Preserve only the original admitted reporter range on unknown identity/schema.
    // It does not bind the reporter's identity to the affected process.
    return scope.Evaluate(r.headerPid, 0, r.headerTid, r.sourceFileTime100ns);
}
V ProjectProcessMitigation(const Record& r, const CaptureScopeSnapshot& scope,
    const ProtectionRawReference& raw, const V& archivedSource, bool threadRouting) {
    auto decoded = DecodeProcessMitigation(r);
    const bool reference = Reference(raw, r);
    const bool reported = decoded.decoded && reference;
    const bool instance = reported && decoded.pid && decoded.processCreation &&
        r.sourceFileTime100ns && r.sourceFileTime100ns >= decoded.processCreation;
    const bool processAuthorized = instance && scope.Evaluate(decoded.pid, decoded.processCreation, 0, r.sourceFileTime100ns) ==
        CaptureScopeDecision::Accepted;
    const bool authorized = instance && EvaluateProcessMitigationScope(r, scope, threadRouting) == CaptureScopeDecision::Accepted;
    const auto thread = instance && authorized && threadRouting && decoded.reportedTid.value_or(0) ?
        scope.AuthorizedThreadWindow(decoded.pid, decoded.processCreation, *decoded.reportedTid, r.sourceFileTime100ns) : std::nullopt;
    std::string sourceEpoch;
    const auto* epoch = archivedSource.find("sourceEpoch");
    const bool sourceMatches = epoch && epoch->tryGetString(sourceEpoch) && sourceEpoch == r.sourceEpoch;
    const auto& d = r.descriptor;
    auto report = V::makeObject({{"kind", Text(threadRouting ? ProcessMitigationDocumentKind : LegacyProcessMitigationDocumentKind)},
        {"profile", Text(threadRouting ? ProcessMitigationProfile : LegacyProcessMitigationProfile)},
        {"decodeStatus", Text(reference ? decoded.status : "invalid-raw-reference")},
        {"decodeFailure", V::makeObject({{"field", decoded.failedField.empty() ? V::makeNull() : Text(decoded.failedField)},
            {"payloadOffset", decoded.payloadOffset ? Number(*decoded.payloadOffset) : V::makeNull()}})},
        {"schemaChecked", V::makeBool(decoded.schemaChecked)}, {"reported", V::makeBool(reported)},
        {"headerFlags", V::makeUInt(r.headerFlags)},
        {"originalPayloadBytes", V::makeUInt(r.originalPayloadBytes)}, {"storedPayloadBytes", Number(r.payloadPrefix.size())},
        {"tdhSchemaWin32Error", r.tdhSchemaStatus ? V::makeUInt(*r.tdhSchemaStatus) : V::makeNull()},
        {"tdhSchemaBytes", Number(r.tdhSchema.size())},
        {"providerId", Text(ProcessMitigationProviderId)}, {"descriptor", V::makeObject({
            {"id", V::makeUInt(d.id)}, {"version", V::makeUInt(d.version)}, {"channel", V::makeUInt(d.channel)},
            {"level", V::makeUInt(d.level)}, {"opcode", V::makeUInt(d.opcode)}, {"task", V::makeUInt(d.task)}, {"keyword", Number(d.keyword)}})},
        {"category", reported ? Text(decoded.category) : V::makeNull()}, {"reportedOutcome", reported ? Text(decoded.outcome) : V::makeNull()},
        {"mode", !reported ? V::makeNull() : decoded.outcome.starts_with("would-block") ? Text("audit-report") :
            decoded.outcome == "allowed-continue" ? Text("unknown") : Text("enforced-report")},
        {"scope", Text(thread ? "thread" : instance ? "process" : "observed")},
        {"affected", V::makeObject({{"pid", reported && decoded.pid ? V::makeUInt(decoded.pid) : V::makeNull()},
            {"creationFileTime", instance ? Number(decoded.processCreation) : V::makeNull()},
            {"identityStatus", Text(thread ? "payload-thread-authorized-instance" : instance ? "payload-process-instance" : "unbound")},
            {"processScopeAuthorized", V::makeBool(processAuthorized)},
            {"reportedTid", reported && decoded.reportedTid ? V::makeUInt(*decoded.reportedTid) : V::makeNull()},
            {"threadCreationFileTime", thread ? Number(thread->threadCreation) : V::makeNull()}, {"strongThread", V::makeBool(thread.has_value())}})},
        {"reporter", V::makeObject({{"pid", V::makeUInt(r.headerPid)}, {"tid", V::makeUInt(r.headerTid)}})},
        {"policy", V::makeObject({{"item", reported && !decoded.policyItem.empty() ? Text(decoded.policyItem) : V::makeNull()},
            {"strictMode", reported && decoded.strictMode ? V::makeBool(*decoded.strictMode) : V::makeNull()},
            {"fullPolicyAtEvent", V::makeNull()}})},
        {"actualExitObserved", V::makeNull()}, {"actualTransferObserved", V::makeNull()}, {"writerAttributed", V::makeBool(false)},
        {"maliciousnessDetermined", V::makeBool(false)}, {"payload", reported ? decoded.payload : V::makeNull()},
        {"sourceEpoch", Text(r.sourceEpoch)}, {"sourceFileTime100ns", r.sourceFileTime100ns ? Number(r.sourceFileTime100ns) : V::makeNull()},
        {"receivedQpc", r.receivedQpc ? Number(*r.receivedQpc) : V::makeNull()}, {"qpcFrequencyHz", r.qpcFrequencyHz ? Number(r.qpcFrequencyHz) : V::makeNull()},
        {"raw", reference ? V::makeObject({{"projectId", Text(raw.projectId)}, {"sampleId", Text(raw.sampleId)},
            {"stream", Text(raw.stream)}, {"sourceEpoch", Text(raw.sourceEpoch)}, {"segmentOrdinal", Number(raw.segmentOrdinal)},
            {"recordSequence", Number(raw.recordSequence)}, {"segmentSha256", Text(raw.segmentSha256)}}) : V::makeNull()},
        {"source", sourceMatches ? archivedSource : V::makeNull()},
        {"sourceStatus", Text(sourceMatches ? "same-segment-session-receipt" : "not-collected")},
        {"sourceAuthentication", Text(reported ? "schema-checked-provider-report-not-cryptographic-attestation" : "not-established")}});
    if (threadRouting) {
        auto fields = *report.asObject();
        fields.emplace_back("scopeAuthorized", V::makeBool(authorized));
        fields.emplace_back("threadAssociation", thread ? V::makeObject({
            {"source", Text("capture-target-scope-unique-thread-window")}, {"snapshotRevision", Number(scope.revision)},
            {"sourceFileTime100ns", Number(r.sourceFileTime100ns)}, {"resolution100ns", V::makeUInt(1)},
            {"window", V::makeObject({{"pid", V::makeUInt(thread->pid)}, {"tid", V::makeUInt(thread->tid)},
                {"processCreation", Number(thread->processCreation)}, {"threadCreation", Number(thread->threadCreation)},
                {"fromUtc", Number(thread->fromUtc)}, {"throughUtc", Number(thread->throughUtc)},
                {"endUtc", Number(thread->endUtc)}, {"closed", V::makeBool(thread->closed)}, {"excluded", V::makeBool(false)}})}}) : V::makeNull());
        report = V::makeObject(std::move(fields));
    }
    return report;
}
}
