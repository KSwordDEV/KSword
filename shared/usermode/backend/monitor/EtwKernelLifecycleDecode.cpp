#include "EtwKernelLifecycleDecode.h"
#include "EtwRecordReplay.h"

#include <utility>

namespace ks::r3::monitor {
namespace {
using V = Ksword::Evidence::JsonValue;

// 精确版本依据：EtwTools Start/End/DCStart/DCEndEventV4(KernelProcess)及EventV3(KernelThread)：
// https://github.com/panopticoncentral/EtwTools/blob/aeb0b18fe329c8df9e808a81304f49c976085c09/src/EtwTools/Providers/KernelProcess.cs
// https://github.com/panopticoncentral/EtwTools/blob/aeb0b18fe329c8df9e808a81304f49c976085c09/src/EtwTools/Providers/KernelThread.cs
// 同版本MOF（字段顺序/类型，指针宽度还需上面AddressSize及原header标志，不照抄TSV的UInt32）：
// https://github.com/jdu2600/Windows10EtwEvents/blob/b3b1b3c745cd43796ebb4307f3b985bd18a4fcaf/mof/Windows_Kernel_Trace.tsv
// 微软官方旧版本文档仅供边界对照，不将其StartAddr名称冒作v3 Affinity：
// https://learn.microsoft.com/en-us/windows/win32/etw/process-v2-typegroup1
// https://learn.microsoft.com/en-us/windows/win32/etw/thread-v2-typegroup1
// v3可选名称尾依据微软维护ThreadTraceData.ThreadName（Version>=3，HostOffset(44,7)）：
// https://github.com/microsoft/perfview/blob/5bb755726ec5943687c46b3dee2b1d6977083034/src/TraceEvent/Parsers/KernelTraceEventParser.cs
// WBEM空DWORD/非空TOKEN_USER+SID参照同仓库TraceEventRawReaders.SkipSID(TraceEvent.cs)。
// 这里只读取原字节，不采用上述实现的header/payload fixup、ACP或损失性字符串替换。

std::uint64_t Integer(const std::vector<std::uint8_t>& b, std::size_t at, std::size_t width)
{
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < width; ++i) value |= static_cast<std::uint64_t>(b[at + i]) << (8 * i);
    return value;
}

EtwKernelLifecyclePhase Phase(std::uint8_t opcode)
{
    switch (opcode) {
    case 1: return EtwKernelLifecyclePhase::Start;
    case 2: return EtwKernelLifecyclePhase::End;
    case 3: return EtwKernelLifecyclePhase::DcStart;
    default: return EtwKernelLifecyclePhase::DcEnd;
    }
}
const char* PhaseText(EtwKernelLifecyclePhase phase)
{
    switch (phase) {
    case EtwKernelLifecyclePhase::Start: return "start";
    case EtwKernelLifecyclePhase::End: return "end";
    case EtwKernelLifecyclePhase::DcStart: return "dcstart";
    default: return "dcend";
    }
}

struct Reader {
    const std::vector<std::uint8_t>& bytes;
    std::size_t at = 0, errorOffset = 0;
    EtwKernelUnknownReason reason = EtwKernelUnknownReason::None;
    const char* field = "";

    bool fail(EtwKernelUnknownReason why, const char* name, std::size_t offset) {
        reason = why; field = name; errorOffset = offset; return false;
    }
    bool sid(std::size_t pointer, EtwKernelWbemSid& value) {
        const auto begin = at;
        if (bytes.size() - at < 4) return fail(EtwKernelUnknownReason::VariableTailTooShort, "userSid", at);
        if (Integer(bytes, at, 4) == 0) { at += 4; return true; }
        const auto tokenBytes = 2 * pointer;
        if (bytes.size() - at < tokenBytes + 8)
            return fail(EtwKernelUnknownReason::VariableTailTooShort, "userSid", at);
        const auto sidAt = at + tokenBytes;
        const auto count = bytes[sidAt + 1];
        if (bytes[sidAt] != SID_REVISION || count > SID_MAX_SUB_AUTHORITIES)
            return fail(EtwKernelUnknownReason::InvalidSidLayout, "userSid", sidAt);
        const auto length = std::size_t{8} + 4 * static_cast<std::size_t>(count);
        if (bytes.size() - sidAt < length)
            return fail(EtwKernelUnknownReason::VariableTailTooShort, "userSid", sidAt);
        value.nullSid = false;
        value.reportedSidPointer = Integer(bytes, begin, pointer);
        value.attributes = static_cast<std::uint32_t>(Integer(bytes, begin + pointer, 4));
        value.tokenUserBytes.assign(bytes.begin() + begin, bytes.begin() + sidAt);
        value.sidBytes.assign(bytes.begin() + sidAt, bytes.begin() + sidAt + length);
        value.revision = bytes[sidAt];
        for (std::size_t i = 0; i < 6; ++i) value.identifierAuthority = (value.identifierAuthority << 8) | bytes[sidAt + 2 + i];
        for (std::size_t i = 0; i < count; ++i)
            value.subAuthorities.push_back(static_cast<std::uint32_t>(Integer(bytes, sidAt + 8 + 4 * i, 4)));
        at = sidAt + length;
        return true;
    }
    bool ansi(const char* name, std::vector<std::uint8_t>& value) {
        const auto begin = at;
        while (at < bytes.size() && bytes[at] != 0) ++at;
        if (at == bytes.size()) return fail(EtwKernelUnknownReason::UnterminatedVariableTail, name, begin);
        value.assign(bytes.begin() + begin, bytes.begin() + at);
        ++at;
        return true;
    }
    bool wide(const char* name, std::u16string& value) {
        const auto begin = at;
        if (bytes.size() - at < 2) return fail(EtwKernelUnknownReason::VariableTailTooShort, name, begin);
        while (bytes.size() - at >= 2) {
            const auto unit = static_cast<char16_t>(Integer(bytes, at, 2));
            at += 2;
            if (!unit) return true;
            value.push_back(unit);
        }
        return fail(EtwKernelUnknownReason::UnterminatedVariableTail, name, begin);
    }
};

EtwKernelLifecycleDecodeResult Decode(const PassiveEtwRecord& raw, bool completeHeader)
{
    EtwKernelLifecycleDecodeResult out;
    out.raw = raw; out.headerMetadataComplete = completeHeader;
    if (raw.descriptor.opcode >= 1 && raw.descriptor.opcode <= 4) {
        if (IsEqualGUID(raw.provider, kSystemProcessGuid)) out.kind = EtwKernelEventKind::ProcessLifecycle;
        else if (IsEqualGUID(raw.provider, kSystemThreadGuid)) out.kind = EtwKernelEventKind::ThreadLifecycle;
    }
    const auto unknown = [&](EtwKernelUnknownReason reason, const char* field, std::size_t offset = 0) {
        out.unknownReason = reason; out.diagnosticField = field; out.diagnosticOffset = offset; return std::move(out);
    };
    if (!completeHeader) return unknown(EtwKernelUnknownReason::IncompleteHeaderMetadata, "header");
    if (out.kind == EtwKernelEventKind::Unrelated) return unknown(EtwKernelUnknownReason::UnrelatedEvent, "provider/opcode");
    if (!(raw.headerFlags & EVENT_HEADER_FLAG_CLASSIC_HEADER) ||
        (raw.headerFlags & (EVENT_HEADER_FLAG_TRACE_MESSAGE | EVENT_HEADER_FLAG_STRING_ONLY)))
        return unknown(EtwKernelUnknownReason::IncompatibleEncoding, "headerFlags");
    const bool bits32 = (raw.headerFlags & EVENT_HEADER_FLAG_32_BIT_HEADER) != 0;
    const bool bits64 = (raw.headerFlags & EVENT_HEADER_FLAG_64_BIT_HEADER) != 0;
    if (!bits32 && !bits64) return unknown(EtwKernelUnknownReason::MissingPointerWidth, "headerFlags");
    if (bits32 && bits64) return unknown(EtwKernelUnknownReason::ConflictingPointerWidths, "headerFlags");
    out.pointerBytes = static_cast<std::uint8_t>(bits32 ? 4 : 8);
    const auto& b = raw.payloadPrefix;
    if (raw.malformedPayload) return unknown(EtwKernelUnknownReason::MalformedPayload, "payload");
    if (b.size() > raw.originalPayloadBytes) return unknown(EtwKernelUnknownReason::StoredLengthExceedsOriginal, "payload");
    if (b.size() < raw.originalPayloadBytes) return unknown(EtwKernelUnknownReason::TruncatedPayload, "payload", b.size());
    const bool process = out.kind == EtwKernelEventKind::ProcessLifecycle;
    if (raw.descriptor.version != (process ? 4 : 3))
        return unknown(EtwKernelUnknownReason::UnsupportedVersion, "descriptor.version");
    const std::size_t p = *out.pointerBytes;
    const std::size_t fixed = process ? 2 * p + 20 : 7 * p + 16;
    if (b.size() < fixed) return unknown(EtwKernelUnknownReason::FixedPrefixTooShort, "fixedPrefix", b.size());
    Reader reader{b}; reader.at = fixed;
    if (process) {
        EtwKernelProcessLifecyclePayload value;
        auto& core = value.core;
        core.phase = Phase(raw.descriptor.opcode);
        core.uniqueProcessKey = Integer(b, 0, p);
        core.processId = static_cast<std::uint32_t>(Integer(b, p, 4));
        core.parentId = static_cast<std::uint32_t>(Integer(b, p + 4, 4));
        core.sessionId = static_cast<std::uint32_t>(Integer(b, p + 8, 4));
        core.exitStatus = static_cast<std::uint32_t>(Integer(b, p + 12, 4));
        core.directoryTableBase = Integer(b, p + 16, p);
        core.flags = static_cast<std::uint32_t>(Integer(b, 2 * p + 16, 4));
        if (!reader.sid(p, value.userSid) || !reader.ansi("imageFileName", value.imageFileNameBytes) ||
            !reader.wide("commandLine", value.commandLine) || !reader.wide("packageFullName", value.packageFullName) ||
            !reader.wide("applicationId", value.applicationId))
            return unknown(reader.reason, reader.field, reader.errorOffset);
        if (reader.at != b.size()) return unknown(EtwKernelUnknownReason::UnexpectedPayloadLength, "trailingBytes", reader.at);
        out.payload = std::move(value);
    } else {
        EtwKernelThreadLifecyclePayload value;
        value.phase = Phase(raw.descriptor.opcode);
        value.processId = static_cast<std::uint32_t>(Integer(b, 0, 4));
        value.threadId = static_cast<std::uint32_t>(Integer(b, 4, 4));
        value.stackBase = Integer(b, 8, p); value.stackLimit = Integer(b, 8 + p, p);
        value.userStackBase = Integer(b, 8 + 2 * p, p); value.userStackLimit = Integer(b, 8 + 3 * p, p);
        value.affinity = Integer(b, 8 + 4 * p, p);
        value.win32StartAddress = Integer(b, 8 + 5 * p, p); value.tebBase = Integer(b, 8 + 6 * p, p);
        value.subProcessTag = static_cast<std::uint32_t>(Integer(b, 8 + 7 * p, 4));
        value.basePriority = b[fixed - 4]; value.pagePriority = b[fixed - 3];
        value.ioPriority = b[fixed - 2]; value.threadFlags = b[fixed - 1];
        if (reader.at != b.size()) {
            std::u16string name;
            if (!reader.wide("threadName", name)) return unknown(reader.reason, reader.field, reader.errorOffset);
            if (reader.at != b.size()) return unknown(EtwKernelUnknownReason::UnexpectedPayloadLength, "trailingBytes", reader.at);
            value.threadName = std::move(name);
        }
        out.payload = std::move(value);
    }
    out.status = EtwKernelFactsStatus::Decoded; out.unknownReason = EtwKernelUnknownReason::None;
    out.decodedPayloadBytes = b.size();
    return out;
}

V Text(const std::string& text) { return V::makeString(text); }
V Decimal(std::uint64_t value) { return Text(std::to_string(value)); }
std::string Hex(const std::vector<std::uint8_t>& bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string text;
    for (const auto b : bytes) { text.push_back(digits[b >> 4]); text.push_back(digits[b & 15]); }
    return text;
}
V Wide(const std::u16string& units)
{
    std::vector<std::uint8_t> bytes;
    std::string utf8;
    bool valid = true;
    for (const auto unit : units) { bytes.push_back(static_cast<std::uint8_t>(unit)); bytes.push_back(static_cast<std::uint8_t>(unit >> 8)); }
    for (std::size_t i = 0; i < units.size(); ++i) {
        std::uint32_t cp = units[i];
        if (cp >= 0xd800 && cp <= 0xdbff) {
            if (i + 1 == units.size() || units[i + 1] < 0xdc00 || units[i + 1] > 0xdfff) { valid = false; break; }
            cp = 0x10000u + ((cp - 0xd800u) << 10) + (units[++i] - 0xdc00u);
        } else if (cp >= 0xdc00 && cp <= 0xdfff) { valid = false; break; }
        if (cp < 0x80) utf8.push_back(static_cast<char>(cp));
        else if (cp < 0x800) {
            utf8.push_back(static_cast<char>(0xc0u | (cp >> 6))); utf8.push_back(static_cast<char>(0x80u | (cp & 63)));
        } else if (cp < 0x10000) {
            utf8.push_back(static_cast<char>(0xe0u | (cp >> 12))); utf8.push_back(static_cast<char>(0x80u | ((cp >> 6) & 63)));
            utf8.push_back(static_cast<char>(0x80u | (cp & 63)));
        } else {
            utf8.push_back(static_cast<char>(0xf0u | (cp >> 18))); utf8.push_back(static_cast<char>(0x80u | ((cp >> 12) & 63)));
            utf8.push_back(static_cast<char>(0x80u | ((cp >> 6) & 63))); utf8.push_back(static_cast<char>(0x80u | (cp & 63)));
        }
    }
    return V::makeObject({{"utf16leHex", Text(Hex(bytes))}, {"validUtf16", V::makeBool(valid)}, {"text", valid ? Text(utf8) : V::makeNull()}});
}
V SidDocument(const EtwKernelWbemSid& sid)
{
    Ksword::Evidence::JsonArray sub;
    for (const auto v : sid.subAuthorities) sub.push_back(V::makeUInt(v));
    return V::makeObject({{"nullSid", V::makeBool(sid.nullSid)}, {"tokenUserHex", Text(Hex(sid.tokenUserBytes))},
        {"sidHex", Text(Hex(sid.sidBytes))}, {"reportedSidPointer", sid.reportedSidPointer ? Decimal(*sid.reportedSidPointer) : V::makeNull()},
        {"attributes", sid.attributes ? V::makeUInt(*sid.attributes) : V::makeNull()},
        {"revision", sid.nullSid ? V::makeNull() : V::makeUInt(sid.revision)},
        {"identifierAuthority", sid.nullSid ? V::makeNull() : Decimal(sid.identifierAuthority)}, {"subAuthorities", V::makeArray(std::move(sub))}});
}
V PayloadDocument(const EtwKernelLifecycleDecodeResult& result)
{
    if (result.status != EtwKernelFactsStatus::Decoded) return V::makeNull();
    if (const auto* value = std::get_if<EtwKernelProcessLifecyclePayload>(&result.payload)) {
        const auto& c = value->core;
        bool ascii = true; std::string image;
        for (const auto b : value->imageFileNameBytes) { if (b >= 128) ascii = false; image.push_back(static_cast<char>(b)); }
        return V::makeObject({{"phase", Text(PhaseText(c.phase))}, {"uniqueProcessKey", Decimal(c.uniqueProcessKey)},
            {"processId", V::makeUInt(c.processId)}, {"parentId", V::makeUInt(c.parentId)}, {"sessionId", V::makeUInt(c.sessionId)},
            {"exitStatus", V::makeUInt(c.exitStatus)}, {"directoryTableBase", c.directoryTableBase ? Decimal(*c.directoryTableBase) : V::makeNull()},
            {"flags", c.flags ? V::makeUInt(*c.flags) : V::makeNull()}, {"processCreationFileTime", V::makeNull()},
            {"userSid", SidDocument(value->userSid)}, {"imageFileName", V::makeObject({{"ansiBytesHex", Text(Hex(value->imageFileNameBytes))},
                {"asciiText", ascii ? Text(image) : V::makeNull()}})}, {"commandLine", Wide(value->commandLine)},
            {"packageFullName", Wide(value->packageFullName)}, {"applicationId", Wide(value->applicationId)}});
    }
    if (const auto* c = std::get_if<EtwKernelThreadLifecyclePayload>(&result.payload))
        return V::makeObject({{"phase", Text(PhaseText(c->phase))}, {"processId", V::makeUInt(c->processId)}, {"threadId", V::makeUInt(c->threadId)},
            {"stackBase", Decimal(c->stackBase)}, {"stackLimit", Decimal(c->stackLimit)}, {"userStackBase", Decimal(c->userStackBase)},
            {"userStackLimit", Decimal(c->userStackLimit)}, {"startAddress", V::makeNull()}, {"affinity", Decimal(c->affinity)}, {"win32StartAddress", Decimal(c->win32StartAddress)},
            {"tebBase", Decimal(c->tebBase)}, {"subProcessTag", V::makeUInt(c->subProcessTag)}, {"basePriority", V::makeUInt(c->basePriority)},
            {"pagePriority", V::makeUInt(c->pagePriority)}, {"ioPriority", V::makeUInt(c->ioPriority)}, {"threadFlags", V::makeUInt(c->threadFlags)},
            {"threadName", c->threadName ? Wide(*c->threadName) : V::makeNull()}, {"processCreationFileTime", V::makeNull()},
            {"threadCreationFileTime", V::makeNull()}});
    return V::makeNull();
}
} // namespace

EtwKernelLifecycleDecodeResult DecodeEtwKernelLifecyclePayload(const PassiveEtwRecord& raw) { return Decode(raw, true); }
EtwKernelLifecycleDecodeResult DecodeEtwKernelLifecyclePayload(const EtwRecordReplay& replay) { return Decode(replay.raw, replay.headerMetadataComplete); }

Ksword::Evidence::JsonValue EtwKernelLifecycleFieldsDocument(const EtwKernelLifecycleDecodeResult& result)
{
    return PayloadDocument(result);
}

Ksword::Evidence::JsonValue EtwKernelLifecyclePayloadDocument(const EtwKernelLifecycleDecodeResult& result)
{
    // 仅复用现facts的原raw及诊断枚举JSON投影；不调用其decoder，不形成递归或虚假的contextIssues=0声明。
    EtwKernelEventFacts envelope;
    envelope.raw = result.raw; envelope.headerMetadataComplete = result.headerMetadataComplete;
    envelope.kind = result.kind; envelope.status = result.status; envelope.unknownReason = result.unknownReason;
    const auto shared = EtwKernelEventFactsDocument(envelope);
    return V::makeObject({{"kind", Text("etw-kernel-lifecycle-payload-v1")}, {"eventKind", *shared.find("eventKind")},
        {"status", *shared.find("status")}, {"unknownReason", *shared.find("unknownReason")},
        {"headerMetadataComplete", V::makeBool(result.headerMetadataComplete)},
        {"pointerBytes", result.pointerBytes ? V::makeUInt(*result.pointerBytes) : V::makeNull()},
        {"decodedPayloadBytes", Decimal(result.decodedPayloadBytes)}, {"diagnosticField", result.diagnosticField.empty() ? V::makeNull() : Text(result.diagnosticField)},
        {"diagnosticOffset", Decimal(result.diagnosticOffset)}, {"payload", PayloadDocument(result)}, {"raw", *shared.find("raw")}});
}
} // namespace ks::r3::monitor
