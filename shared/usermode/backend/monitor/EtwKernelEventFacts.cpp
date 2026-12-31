#include "EtwKernelEventFacts.h"
#include "EtwRecordReplay.h"
#include "EtwKernelLifecycleDecode.h"

#include <bit>
#include <string>
#include <string_view>
#include <utility>

namespace ks::r3::monitor {
namespace {
using V = Ksword::Evidence::JsonValue;

// 布局依据（只据精确版本取字段，不照搬TraceEvent的报头/载荷fixup）：
// https://learn.microsoft.com/en-us/windows/win32/etw/perfinfo
// https://learn.microsoft.com/en-us/windows/win32/etw/syscallenter
// https://learn.microsoft.com/en-us/windows/win32/etw/syscallexit
// https://learn.microsoft.com/en-us/windows/win32/etw/cswitch
// https://learn.microsoft.com/en-us/windows/win32/etw/thread-v2-typegroup1
// https://learn.microsoft.com/en-us/windows/win32/etw/process-v2-typegroup1
// v3线程/v3-v4进程的已知固定前缀还核对微软维护的解析实现：
// https://github.com/microsoft/perfview/blob/main/src/TraceEvent/Parsers/KernelTraceEventParser.cs
// SID封装的边界核对同仓库TraceEvent.cs的TraceEventRawReaders.SkipSID。
// 尾部仅核SID边界/字符串终止符，不投影内容；明确DecodedPrefix，不假装完整schema语义已解释。
// CSwitch v4另核精确版本公开SDK解析实现与Windows MOF元数据：
// https://github.com/panopticoncentral/EtwTools/blob/aeb0b18fe329c8df9e808a81304f49c976085c09/src/EtwTools/Providers/KernelThread.cs
// https://github.com/jdu2600/Windows10EtwEvents/blob/b3b1b3c745cd43796ebb4307f3b985bd18a4fcaf/mof/Windows_Kernel_Trace.tsv
// CSwitchEventV4 / Thread_CSwitch_V4：0/4为UInt32 TID，8..15为八个单字节，16/20为UInt32。
// 32/64位都没有指针字段、总长24；偏移13是SInt8 ThreadFlags（不是v2 OldThreadWaitMode）。
// SpareByte及Reserved照MOF原值保留，不按未版本化内核私有结构改名或解位域，也不接TraceEvent fixup。

EtwKernelEventKind Category(const PassiveEtwRecord& record)
{
    const auto opcode = record.descriptor.opcode;
    if (IsEqualGUID(record.provider, kSystemPerfInfoGuid)) {
        if (opcode == 51) return EtwKernelEventKind::SyscallEnter;
        if (opcode == 52) return EtwKernelEventKind::SyscallExit;
    }
    if (IsEqualGUID(record.provider, kSystemThreadGuid)) {
        if (opcode == 36) return EtwKernelEventKind::ContextSwitch;
        if (opcode >= 1 && opcode <= 4) return EtwKernelEventKind::ThreadLifecycle;
    }
    if (IsEqualGUID(record.provider, kSystemProcessGuid) && opcode >= 1 && opcode <= 4)
        return EtwKernelEventKind::ProcessLifecycle;
    return EtwKernelEventKind::Unrelated;
}

bool CanonicalEpoch(std::string_view value)
{
    if (value.size() != 36) return false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        const bool separator = i == 8 || i == 13 || i == 18 || i == 23;
        if (separator ? value[i] != '-' : !((value[i] >= '0' && value[i] <= '9') || (value[i] >= 'a' && value[i] <= 'f')))
            return false;
    }
    return true;
}

std::uint32_t ContextIssues(const PassiveEtwRecord& raw)
{
    std::uint32_t issues = 0;
    const auto add = [&](EtwKernelContextIssue issue) { issues |= static_cast<std::uint32_t>(issue); };
    if (raw.sourceEpoch.empty()) add(EtwKernelContextIssue::MissingSourceEpoch);
    else if (!CanonicalEpoch(raw.sourceEpoch)) add(EtwKernelContextIssue::InvalidSourceEpoch);
    if (!raw.bufferContext) add(EtwKernelContextIssue::MissingBufferContext);
    else if (raw.bufferContext->processorIndexLayout != ((raw.headerFlags & EVENT_HEADER_FLAG_PROCESSOR_INDEX) != 0))
        add(EtwKernelContextIssue::CpuLayoutConflict);
    if (!raw.captureContext) add(EtwKernelContextIssue::MissingCaptureContext);
    else {
        const auto& capture = *raw.captureContext;
        if (!capture.sourceSequence) add(EtwKernelContextIssue::InvalidSourceSequence);
        if (!capture.sourceQpcFrequencyHz || !*capture.sourceQpcFrequencyHz)
            add(EtwKernelContextIssue::UnknownSourceQpcFrequency);
        if (raw.sourceFileTime100ns) add(EtwKernelContextIssue::SourceClockConflict);
        if (capture.queueDroppedBefore) add(EtwKernelContextIssue::LocalQueueLossReported);
    }
    if (raw.receivedQpc.has_value() != (raw.qpcFrequencyHz != 0)) add(EtwKernelContextIssue::ReceiveClockConflict);
    return issues;
}

// 调用前按精确固定布局核足范围；仅逐字节取小端整数，不解引用原地址，不使用宿主结构体对齐。
std::uint64_t Integer(const std::vector<std::uint8_t>& bytes, std::size_t offset, std::size_t width)
{
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < width; ++i) value |= static_cast<std::uint64_t>(bytes[offset + i]) << (i * 8);
    return value;
}

bool SkipTerminated(const std::vector<std::uint8_t>& bytes, std::size_t& offset, std::size_t characterBytes)
{
    while (offset <= bytes.size() && bytes.size() - offset >= characterBytes) {
        const bool terminator = Integer(bytes, offset, characterBytes) == 0;
        offset += characterBytes;
        if (terminator) return true;
    }
    return false;
}

EtwKernelUnknownReason CheckProcessTail(const std::vector<std::uint8_t>& bytes, std::size_t offset,
    std::size_t pointer, std::uint8_t version)
{
    // 经典Sid扩展：空值是DWORD 0；非空是来源位宽TOKEN_USER、SID头和SubAuthority数组。
    if (bytes.size() - offset < 4) return EtwKernelUnknownReason::VariableTailTooShort;
    if (Integer(bytes, offset, 4) == 0) offset += 4;
    else {
        const std::size_t sidHeader = offset + 2 * pointer;
        if (bytes.size() - offset < 2 * pointer + 8) return EtwKernelUnknownReason::VariableTailTooShort;
        if (bytes[sidHeader] != SID_REVISION || bytes[sidHeader + 1] > SID_MAX_SUB_AUTHORITIES)
            return EtwKernelUnknownReason::InvalidSidLayout;
        const std::size_t sidBytes = 2 * pointer + 8 + 4 * static_cast<std::size_t>(bytes[sidHeader + 1]);
        if (bytes.size() - offset < sidBytes) return EtwKernelUnknownReason::VariableTailTooShort;
        offset += sidBytes;
    }
    if (!SkipTerminated(bytes, offset, 1)) return EtwKernelUnknownReason::UnterminatedVariableTail;
    const unsigned wideStrings = version == 4 ? 3 : 1;
    for (unsigned i = 0; i < wideStrings; ++i)
        if (!SkipTerminated(bytes, offset, 2)) return EtwKernelUnknownReason::UnterminatedVariableTail;
    return offset == bytes.size() ? EtwKernelUnknownReason::None : EtwKernelUnknownReason::UnexpectedPayloadLength;
}

EtwKernelLifecyclePhase Phase(std::uint8_t opcode)
{
    switch (opcode) {
    case 1: return EtwKernelLifecyclePhase::Start;
    case 2: return EtwKernelLifecyclePhase::End;
    case 3: return EtwKernelLifecyclePhase::DcStart;
    default: return EtwKernelLifecyclePhase::DcEnd; // Category已把范围限定为1..4。
    }
}

EtwKernelEventFacts Decode(const PassiveEtwRecord& record, bool completeHeader)
{
    EtwKernelEventFacts out;
    out.raw = record;
    out.headerMetadataComplete = completeHeader;
    out.kind = Category(record);
    out.contextIssues = ContextIssues(record);
    const auto unknown = [&](EtwKernelUnknownReason reason) {
        out.unknownReason = reason;
        return std::move(out);
    };
    if (!completeHeader) return unknown(EtwKernelUnknownReason::IncompleteHeaderMetadata);
    if (out.kind == EtwKernelEventKind::Unrelated) return unknown(EtwKernelUnknownReason::UnrelatedEvent);
    if (!(record.headerFlags & EVENT_HEADER_FLAG_CLASSIC_HEADER) ||
        (record.headerFlags & (EVENT_HEADER_FLAG_TRACE_MESSAGE | EVENT_HEADER_FLAG_STRING_ONLY)))
        return unknown(EtwKernelUnknownReason::IncompatibleEncoding);
    const bool bits32 = (record.headerFlags & EVENT_HEADER_FLAG_32_BIT_HEADER) != 0;
    const bool bits64 = (record.headerFlags & EVENT_HEADER_FLAG_64_BIT_HEADER) != 0;
    if (!bits32 && !bits64) return unknown(EtwKernelUnknownReason::MissingPointerWidth);
    if (bits32 && bits64) return unknown(EtwKernelUnknownReason::ConflictingPointerWidths);
    out.pointerBytes = static_cast<std::uint8_t>(bits32 ? 4 : 8);
    const std::size_t pointer = *out.pointerBytes;
    const auto& bytes = record.payloadPrefix;
    if (record.malformedPayload) return unknown(EtwKernelUnknownReason::MalformedPayload);
    if (bytes.size() > record.originalPayloadBytes) return unknown(EtwKernelUnknownReason::StoredLengthExceedsOriginal);
    if (bytes.size() < record.originalPayloadBytes) return unknown(EtwKernelUnknownReason::TruncatedPayload);
    const auto version = record.descriptor.version;
    if (out.kind == EtwKernelEventKind::ProcessLifecycle ? (version < 2 || version > 4) :
        out.kind == EtwKernelEventKind::ThreadLifecycle ? (version != 2 && version != 3) :
        out.kind == EtwKernelEventKind::ContextSwitch ? (version != 2 && version != 4) : version != 2)
        return unknown(EtwKernelUnknownReason::UnsupportedVersion);

    if ((out.kind == EtwKernelEventKind::ProcessLifecycle && version == 4) ||
        (out.kind == EtwKernelEventKind::ThreadLifecycle && version == 3)) {
        auto lifecycle = DecodeEtwKernelLifecyclePayload(record);
        out.raw = std::move(lifecycle.raw); // 只保留一份原payload/schema/来源上下文。
        out.status = lifecycle.status;
        out.unknownReason = lifecycle.unknownReason;
        out.decodedPayloadBytes = lifecycle.decodedPayloadBytes;
        if (const auto* process = std::get_if<EtwKernelProcessLifecyclePayload>(&lifecycle.payload)) out.fact = process->core;
        if (const auto* thread = std::get_if<EtwKernelThreadLifecyclePayload>(&lifecycle.payload)) {
            EtwKernelThreadLifecycleFact fact;
            fact.phase = thread->phase; fact.processId = thread->processId; fact.threadId = thread->threadId;
            fact.stackBase = thread->stackBase; fact.stackLimit = thread->stackLimit;
            fact.userStackBase = thread->userStackBase; fact.userStackLimit = thread->userStackLimit;
            fact.affinity = thread->affinity; // v3没有StartAddress，不从该掩码制造执行地址。
            fact.win32StartAddress = thread->win32StartAddress; fact.tebBase = thread->tebBase;
            fact.subProcessTag = thread->subProcessTag; fact.basePriority = thread->basePriority;
            fact.pagePriority = thread->pagePriority; fact.ioPriority = thread->ioPriority; fact.threadFlags = thread->threadFlags;
            out.fact = fact;
        }
        out.lifecycle = std::make_shared<const EtwKernelLifecycleDecodeResult>(std::move(lifecycle));
        return out;
    }

    switch (out.kind) {
    case EtwKernelEventKind::SyscallEnter:
        if (bytes.size() != pointer) return unknown(EtwKernelUnknownReason::UnexpectedPayloadLength);
        out.fact = EtwKernelSyscallEnterFact{Integer(bytes, 0, pointer)};
        break;
    case EtwKernelEventKind::SyscallExit:
        if (bytes.size() != 4) return unknown(EtwKernelUnknownReason::UnexpectedPayloadLength);
        out.fact = EtwKernelSyscallExitFact{static_cast<std::uint32_t>(Integer(bytes, 0, 4))};
        break;
    case EtwKernelEventKind::ContextSwitch: {
        if (bytes.size() != 24) return unknown(EtwKernelUnknownReason::UnexpectedPayloadLength);
        const auto signedByte = [&](std::size_t offset) { return std::bit_cast<std::int8_t>(bytes[offset]); };
        EtwKernelContextSwitchFact fact;
        fact.newThreadId = static_cast<std::uint32_t>(Integer(bytes, 0, 4));
        fact.oldThreadId = static_cast<std::uint32_t>(Integer(bytes, 4, 4));
        fact.newThreadPriority = signedByte(8);
        fact.oldThreadPriority = signedByte(9);
        fact.previousCState = bytes[10];
        fact.spareByte = signedByte(11);
        fact.oldThreadWaitReason = signedByte(12);
        if (version == 2) fact.oldThreadWaitMode = signedByte(13);
        else fact.threadFlags = signedByte(13);
        fact.oldThreadState = signedByte(14);
        fact.oldThreadWaitIdealProcessor = signedByte(15);
        fact.newThreadWaitTime = static_cast<std::uint32_t>(Integer(bytes, 16, 4));
        fact.reserved = static_cast<std::uint32_t>(Integer(bytes, 20, 4));
        out.fact = fact;
        break;
    }
    case EtwKernelEventKind::ProcessLifecycle: {
        const std::size_t prefix = pointer + 16 + (version >= 3 ? pointer : 0) + (version == 4 ? 4 : 0);
        if (bytes.size() < prefix) return unknown(EtwKernelUnknownReason::FixedPrefixTooShort);
        const auto tail = CheckProcessTail(bytes, prefix, pointer, version);
        if (tail != EtwKernelUnknownReason::None) return unknown(tail);
        EtwKernelProcessLifecycleFact fact;
        fact.phase = Phase(record.descriptor.opcode);
        fact.uniqueProcessKey = Integer(bytes, 0, pointer);
        fact.processId = static_cast<std::uint32_t>(Integer(bytes, pointer, 4));
        fact.parentId = static_cast<std::uint32_t>(Integer(bytes, pointer + 4, 4));
        fact.sessionId = static_cast<std::uint32_t>(Integer(bytes, pointer + 8, 4));
        fact.exitStatus = static_cast<std::uint32_t>(Integer(bytes, pointer + 12, 4));
        if (version >= 3) fact.directoryTableBase = Integer(bytes, pointer + 16, pointer);
        if (version == 4) fact.flags = static_cast<std::uint32_t>(Integer(bytes, 2 * pointer + 16, 4));
        out.fact = fact;
        out.decodedPayloadBytes = prefix;
        out.status = EtwKernelFactsStatus::DecodedPrefix;
        out.unknownReason = EtwKernelUnknownReason::VariableTailNotDecoded;
        return out;
    }
    case EtwKernelEventKind::ThreadLifecycle: {
        const std::size_t prefix = 12 + 7 * pointer;
        if (version == 2 && bytes.size() != prefix) return unknown(EtwKernelUnknownReason::UnexpectedPayloadLength);
        if (version == 3 && bytes.size() < prefix) return unknown(EtwKernelUnknownReason::FixedPrefixTooShort);
        if (version == 3 && bytes.size() != prefix) {
            if (bytes.size() - prefix < 4) return unknown(EtwKernelUnknownReason::VariableTailTooShort);
            if (bytes.size() - prefix > 4) {
                std::size_t end = prefix + 4;
                if (!SkipTerminated(bytes, end, 2)) return unknown(EtwKernelUnknownReason::UnterminatedVariableTail);
                if (end != bytes.size()) return unknown(EtwKernelUnknownReason::UnexpectedPayloadLength);
            }
        }
        EtwKernelThreadLifecycleFact fact;
        fact.phase = Phase(record.descriptor.opcode);
        fact.processId = static_cast<std::uint32_t>(Integer(bytes, 0, 4));
        fact.threadId = static_cast<std::uint32_t>(Integer(bytes, 4, 4));
        fact.stackBase = Integer(bytes, 8, pointer);
        fact.stackLimit = Integer(bytes, 8 + pointer, pointer);
        fact.userStackBase = Integer(bytes, 8 + 2 * pointer, pointer);
        fact.userStackLimit = Integer(bytes, 8 + 3 * pointer, pointer);
        fact.startAddress = Integer(bytes, 8 + 4 * pointer, pointer);
        fact.win32StartAddress = Integer(bytes, 8 + 5 * pointer, pointer);
        fact.tebBase = Integer(bytes, 8 + 6 * pointer, pointer);
        fact.subProcessTag = static_cast<std::uint32_t>(Integer(bytes, 8 + 7 * pointer, 4));
        out.decodedPayloadBytes = prefix;
        if (version == 3 && bytes.size() - prefix >= 4) {
            fact.basePriority = bytes[prefix];
            fact.pagePriority = bytes[prefix + 1];
            fact.ioPriority = bytes[prefix + 2];
            fact.threadFlags = bytes[prefix + 3];
            out.decodedPayloadBytes += 4;
        }
        out.fact = fact;
        if (version == 3) {
            out.status = EtwKernelFactsStatus::DecodedPrefix;
            out.unknownReason = EtwKernelUnknownReason::VariableTailNotDecoded;
            return out;
        }
        break;
    }
    case EtwKernelEventKind::Unrelated: return unknown(EtwKernelUnknownReason::UnrelatedEvent);
    }
    out.status = EtwKernelFactsStatus::Decoded;
    out.unknownReason = EtwKernelUnknownReason::None;
    out.decodedPayloadBytes = bytes.size();
    return out;
}

V Text(std::string_view value) { return V::makeString(std::string(value)); }
V Decimal(std::uint64_t value) { return V::makeString(std::to_string(value)); }
template<class T> V OptionalDecimal(const std::optional<T>& value) { return value ? Decimal(*value) : V::makeNull(); }
template<class T> V OptionalUInt(const std::optional<T>& value) { return value ? V::makeUInt(*value) : V::makeNull(); }
template<class T> V OptionalInt(const std::optional<T>& value) { return value ? V::makeInt(*value) : V::makeNull(); }

const char* KindText(EtwKernelEventKind kind)
{
    switch (kind) {
    case EtwKernelEventKind::SyscallEnter: return "syscall-enter";
    case EtwKernelEventKind::SyscallExit: return "syscall-exit";
    case EtwKernelEventKind::ContextSwitch: return "cswitch";
    case EtwKernelEventKind::ProcessLifecycle: return "process-lifecycle";
    case EtwKernelEventKind::ThreadLifecycle: return "thread-lifecycle";
    default: return "unrelated";
    }
}
const char* PhaseText(EtwKernelLifecyclePhase phase)
{
    switch (phase) {
    case EtwKernelLifecyclePhase::Start: return "start";
    case EtwKernelLifecyclePhase::End: return "end";
    case EtwKernelLifecyclePhase::DcStart: return "dcstart";
    case EtwKernelLifecyclePhase::DcEnd: return "dcend";
    }
    return "unknown";
}
const char* ReasonText(EtwKernelUnknownReason reason)
{
    switch (reason) {
    case EtwKernelUnknownReason::None: return "none";
    case EtwKernelUnknownReason::UnrelatedEvent: return "unrelated-event";
    case EtwKernelUnknownReason::IncompleteHeaderMetadata: return "incomplete-header-metadata";
    case EtwKernelUnknownReason::IncompatibleEncoding: return "incompatible-encoding";
    case EtwKernelUnknownReason::MissingPointerWidth: return "missing-pointer-width";
    case EtwKernelUnknownReason::ConflictingPointerWidths: return "conflicting-pointer-widths";
    case EtwKernelUnknownReason::UnsupportedVersion: return "unsupported-version";
    case EtwKernelUnknownReason::MalformedPayload: return "malformed-payload";
    case EtwKernelUnknownReason::StoredLengthExceedsOriginal: return "stored-length-exceeds-original";
    case EtwKernelUnknownReason::TruncatedPayload: return "truncated-payload";
    case EtwKernelUnknownReason::UnexpectedPayloadLength: return "unexpected-payload-length";
    case EtwKernelUnknownReason::FixedPrefixTooShort: return "fixed-prefix-too-short";
    case EtwKernelUnknownReason::VariableTailTooShort: return "variable-tail-too-short";
    case EtwKernelUnknownReason::InvalidSidLayout: return "invalid-sid-layout";
    case EtwKernelUnknownReason::UnterminatedVariableTail: return "unterminated-variable-tail";
    case EtwKernelUnknownReason::VariableTailNotDecoded: return "variable-tail-not-decoded";
    }
    return "unknown-reason";
}

std::string Hex(const std::vector<std::uint8_t>& bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string text;
    text.reserve(bytes.size() * 2);
    for (const auto byte : bytes) { text.push_back(digits[byte >> 4]); text.push_back(digits[byte & 15]); }
    return text;
}
std::string Guid(const GUID& guid)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string text(36, '-');
    const auto put = [&](std::size_t at, std::uint64_t value, std::size_t count) {
        for (std::size_t i = 0; i < count; ++i) { text[at + count - 1 - i] = digits[value & 15]; value >>= 4; }
    };
    put(0, guid.Data1, 8); put(9, guid.Data2, 4); put(14, guid.Data3, 4);
    for (std::size_t i = 0; i < 8; ++i) put(i < 2 ? 19 + i * 2 : 24 + (i - 2) * 2, guid.Data4[i], 2);
    return text;
}

V FactDocument(const EtwKernelEventFacts& result)
{
    if (result.status == EtwKernelFactsStatus::Unknown) return V::makeNull();
    if (result.lifecycle) return EtwKernelLifecycleFieldsDocument(*result.lifecycle);
    if (const auto* fact = std::get_if<EtwKernelSyscallEnterFact>(&result.fact))
        return V::makeObject({{"kernelServiceAddress", Decimal(fact->kernelServiceAddress)}});
    if (const auto* fact = std::get_if<EtwKernelSyscallExitFact>(&result.fact))
        return V::makeObject({{"ntStatus", V::makeUInt(fact->ntStatus)}});
    if (const auto* fact = std::get_if<EtwKernelContextSwitchFact>(&result.fact))
        return V::makeObject({{"newThreadId", V::makeUInt(fact->newThreadId)}, {"oldThreadId", V::makeUInt(fact->oldThreadId)},
            {"newThreadPriority", V::makeInt(fact->newThreadPriority)}, {"oldThreadPriority", V::makeInt(fact->oldThreadPriority)},
            {"previousCState", V::makeUInt(fact->previousCState)}, {"spareByte", V::makeInt(fact->spareByte)},
            {"oldThreadWaitReason", V::makeInt(fact->oldThreadWaitReason)}, {"oldThreadWaitMode", OptionalInt(fact->oldThreadWaitMode)},
            {"oldThreadState", V::makeInt(fact->oldThreadState)}, {"oldThreadWaitIdealProcessor", V::makeInt(fact->oldThreadWaitIdealProcessor)},
            {"newThreadWaitTime", V::makeUInt(fact->newThreadWaitTime)}, {"reserved", V::makeUInt(fact->reserved)},
            {"threadFlags", OptionalInt(fact->threadFlags)}});
    if (const auto* fact = std::get_if<EtwKernelProcessLifecycleFact>(&result.fact))
        return V::makeObject({{"phase", Text(PhaseText(fact->phase))}, {"uniqueProcessKey", Decimal(fact->uniqueProcessKey)},
            {"processId", V::makeUInt(fact->processId)}, {"parentId", V::makeUInt(fact->parentId)},
            {"sessionId", V::makeUInt(fact->sessionId)}, {"exitStatus", V::makeUInt(fact->exitStatus)},
            {"directoryTableBase", OptionalDecimal(fact->directoryTableBase)}, {"flags", OptionalUInt(fact->flags)},
            {"processCreationFileTime", OptionalDecimal(fact->processCreationFileTime)}});
    if (const auto* fact = std::get_if<EtwKernelThreadLifecycleFact>(&result.fact))
        return V::makeObject({{"phase", Text(PhaseText(fact->phase))}, {"processId", V::makeUInt(fact->processId)},
            {"threadId", V::makeUInt(fact->threadId)}, {"stackBase", Decimal(fact->stackBase)}, {"stackLimit", Decimal(fact->stackLimit)},
            {"userStackBase", Decimal(fact->userStackBase)}, {"userStackLimit", Decimal(fact->userStackLimit)},
            {"startAddress", OptionalDecimal(fact->startAddress)}, {"affinity", OptionalDecimal(fact->affinity)}, {"win32StartAddress", Decimal(fact->win32StartAddress)},
            {"tebBase", Decimal(fact->tebBase)}, {"subProcessTag", V::makeUInt(fact->subProcessTag)},
            {"basePriority", OptionalUInt(fact->basePriority)}, {"pagePriority", OptionalUInt(fact->pagePriority)},
            {"ioPriority", OptionalUInt(fact->ioPriority)}, {"threadFlags", OptionalUInt(fact->threadFlags)},
            {"processCreationFileTime", OptionalDecimal(fact->processCreationFileTime)},
            {"threadCreationFileTime", OptionalDecimal(fact->threadCreationFileTime)}});
    return V::makeNull();
}
} // namespace

EtwKernelEventFacts DecodeEtwKernelEventFacts(const PassiveEtwRecord& record) { return Decode(record, true); }
EtwKernelEventFacts DecodeEtwKernelEventFacts(const EtwRecordReplay& replay) { return Decode(replay.raw, replay.headerMetadataComplete); }

Ksword::Evidence::JsonValue EtwKernelEventFactsDocument(const EtwKernelEventFacts& result)
{
    namespace E = Ksword::Evidence;
    const auto& raw = result.raw;
    const auto& d = raw.descriptor;
    E::JsonArray issues;
    const auto issue = [&](EtwKernelContextIssue flag, const char* label) { if (result.hasContextIssue(flag)) issues.push_back(Text(label)); };
    issue(EtwKernelContextIssue::MissingSourceEpoch, "missing-source-epoch");
    issue(EtwKernelContextIssue::InvalidSourceEpoch, "invalid-source-epoch");
    issue(EtwKernelContextIssue::MissingBufferContext, "missing-buffer-context");
    issue(EtwKernelContextIssue::CpuLayoutConflict, "cpu-layout-conflict");
    issue(EtwKernelContextIssue::MissingCaptureContext, "missing-capture-context");
    issue(EtwKernelContextIssue::InvalidSourceSequence, "invalid-source-sequence");
    issue(EtwKernelContextIssue::UnknownSourceQpcFrequency, "unknown-source-qpc-frequency");
    issue(EtwKernelContextIssue::SourceClockConflict, "source-clock-conflict");
    issue(EtwKernelContextIssue::ReceiveClockConflict, "receive-clock-conflict");
    issue(EtwKernelContextIssue::LocalQueueLossReported, "local-queue-loss-reported");
    const auto rawDocument = V::makeObject({{"sourceEpoch", raw.sourceEpoch.empty() ? V::makeNull() : Text(raw.sourceEpoch)},
        {"providerId", Text(Guid(raw.provider))}, {"descriptor", V::makeObject({{"id", V::makeUInt(d.id)},
            {"version", V::makeUInt(d.version)}, {"channel", V::makeUInt(d.channel)}, {"level", V::makeUInt(d.level)},
            {"opcode", V::makeUInt(d.opcode)}, {"task", V::makeUInt(d.task)}, {"keyword", Decimal(d.keyword)}})},
        {"headerFlags", V::makeUInt(raw.headerFlags)}, {"reportedHeaderPid", V::makeUInt(raw.headerPid)},
        {"reportedHeaderTid", V::makeUInt(raw.headerTid)},
        {"sourceFileTime100ns", raw.captureContext && !raw.sourceFileTime100ns ? V::makeNull() : Decimal(raw.sourceFileTime100ns)},
        {"receiveQpc", OptionalDecimal(raw.receivedQpc)},
        {"receiveQpcFrequencyHz", raw.qpcFrequencyHz ? Decimal(raw.qpcFrequencyHz) : V::makeNull()},
        {"bufferContext", raw.bufferContext ? E::EtwBufferContextDocument(*raw.bufferContext) : V::makeNull()},
        {"captureContext", raw.captureContext ? E::EtwCaptureContextDocument(*raw.captureContext) : V::makeNull()},
        {"activityId", Text(Guid(raw.activityId))}, {"relatedActivityId", raw.relatedActivityId ? Text(Guid(*raw.relatedActivityId)) : V::makeNull()},
        {"extendedDataCount", V::makeUInt(raw.extendedDataCount)},
        {"reportedHeaderProcessName", E::EtwCapturedProcessNameDocument(raw.headerProcessName)},
        {"originalPayloadBytes", V::makeUInt(raw.originalPayloadBytes)}, {"storedPayloadBytes", Decimal(raw.payloadPrefix.size())},
        {"malformedPayload", V::makeBool(raw.malformedPayload)}, {"payloadPrefixHex", Text(Hex(raw.payloadPrefix))},
        {"tdhSchemaWin32Error", OptionalUInt(raw.tdhSchemaStatus)}, {"tdhSchemaHex", Text(Hex(raw.tdhSchema))}});
    const char* status = result.status == EtwKernelFactsStatus::Decoded ? "decoded" :
        result.status == EtwKernelFactsStatus::DecodedPrefix ? "decoded-prefix" : "unknown";
    return V::makeObject({{"kind", Text("etw-kernel-event-facts-v1")}, {"eventKind", Text(KindText(result.kind))},
        {"status", Text(status)}, {"unknownReason", result.unknownReason == EtwKernelUnknownReason::None ? V::makeNull() : Text(ReasonText(result.unknownReason))},
        {"headerMetadataComplete", V::makeBool(result.headerMetadataComplete)}, {"pointerBytes", OptionalUInt(result.pointerBytes)},
        {"decodedPayloadBytes", Decimal(result.decodedPayloadBytes)}, {"contextIssues", V::makeArray(std::move(issues))},
        {"diagnosticField", result.lifecycle && !result.lifecycle->diagnosticField.empty() ? Text(result.lifecycle->diagnosticField) : V::makeNull()},
        {"diagnosticOffset", result.lifecycle ? Decimal(result.lifecycle->diagnosticOffset) : V::makeNull()},
        {"fact", FactDocument(result)}, {"raw", rawDocument}});
}

} // namespace ks::r3::monitor
