#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include "../Control/NativeDebugOwner.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include <charconv>

namespace Ksword::BehaviorAnalysis {
namespace exception_unwind_document {
using V = Evidence::JsonValue;
namespace n = ks::cli::behavior_analysis::control;
// 输入规范十进制文本，输出完整uint64；拒绝前导零、溢出及JSON浮点数。
inline bool Number(const V& object, std::string_view key, std::uint64_t& out)
{
    const auto* field = object.find(key); // 实际字段不由默认值补齐。
    std::string text; // tryGetString输出的完整原文。
    if (!field || !field->tryGetString(text) || text.empty() ||
        (text.size() > 1 && text.front() == '0') || text.find_first_not_of("0123456789") != text.npos)
        return false;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), out); // 原始64位解析结果。
    return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size();
}
// 可空地址/时钟保留缺失；显式零不是有效地址或有效时间。
inline bool Optional(const V& object, std::string_view key, std::optional<std::uint64_t>& out)
{
    const auto* field = object.find(key); // 缺键不等于null。
    if (!field) return false;
    if (field->isNull()) { out.reset(); return true; }
    std::uint64_t value = 0; // 只在完整解析成功后发布。
    if (!Number(object, key, value) || !value) return false;
    out = value;
    return true;
}
template<std::size_t N> inline V ProbeBytes(const std::array<std::uint8_t, N>& bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string text(N * 2, '0');
    for (std::size_t i = 0; i < N; ++i) {
        text[i * 2] = digits[bytes[i] >> 4];
        text[i * 2 + 1] = digits[bytes[i] & 15];
    }
    return V::makeString(std::move(text));
}
template<std::size_t N> inline bool ReadProbeBytes(const V& row, std::string_view key,
    std::array<std::uint8_t, N>& bytes)
{
    const auto* field = row.find(key);
    std::string text;
    if (!field || !field->tryGetString(text) || text.size() != N * 2 ||
        text.find_first_not_of("0123456789abcdef") != text.npos) return false;
    const auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (std::size_t i = 0; i < N; ++i)
        bytes[i] = static_cast<std::uint8_t>((digit(text[i * 2]) << 4) | digit(text[i * 2 + 1]));
    return true;
}
inline V ProbeMappingDocument(const n::NativeWow64ProbeMapping& m)
{
    const auto number = [](std::uint64_t v) { return V::makeU64Text(v, Evidence::U64Format::Decimal); };
    return V::makeObject({{"allocationBase", number(m.allocationBase)}, {"imageBytes", number(m.imageBytes)},
        {"regionBase", number(m.regionBase)}, {"regionBytes", number(m.regionBytes)},
        {"state", number(m.state)}, {"type", number(m.type)}, {"protect", number(m.protect)}});
}
inline bool ReadProbeMapping(const V& row, std::string_view key, n::NativeWow64ProbeMapping& m)
{
    const auto* value = row.find(key);
    const auto* fields = value ? value->asObject() : nullptr;
    std::uint64_t state = 0, type = 0, protect = 0;
    if (!fields || fields->size() != 7 || !Number(*value, "allocationBase", m.allocationBase) ||
        !Number(*value, "imageBytes", m.imageBytes) || !Number(*value, "regionBase", m.regionBase) ||
        !Number(*value, "regionBytes", m.regionBytes) || !Number(*value, "state", state) ||
        !Number(*value, "type", type) || !Number(*value, "protect", protect) ||
        state > UINT32_MAX || type > UINT32_MAX || protect > UINT32_MAX) return false;
    m.state = static_cast<std::uint32_t>(state);
    m.type = static_cast<std::uint32_t>(type);
    m.protect = static_cast<std::uint32_t>(protect);
    return true;
}
inline V ProbePrologDocument(const n::NativeWow64ProbeProlog& p)
{
    return V::makeObject({{"kind", V::makeString("x86-probe-caller-established-ebp-v1")},
        {"prefixCode", ProbeBytes(p.prefixCode)}, {"metadata", ProbeBytes(p.metadata)},
        {"frameBytes", ProbeBytes(p.frameBytes)}, {"codeMapping", ProbeMappingDocument(p.codeMapping)},
        {"stackMapping", ProbeMappingDocument(p.stackMapping)}, {"returnMapping", ProbeMappingDocument(p.returnMapping)}});
}
inline bool ReadProbeProlog(const V& value, n::NativeWow64ProbeProlog& p)
{
    const auto* fields = value.asObject();
    const auto* kind = value.find("kind");
    std::string id;
    return fields && fields->size() == 7 && kind && kind->tryGetString(id) &&
        id == "x86-probe-caller-established-ebp-v1" && ReadProbeBytes(value, "prefixCode", p.prefixCode) &&
        ReadProbeBytes(value, "metadata", p.metadata) && ReadProbeBytes(value, "frameBytes", p.frameBytes) &&
        ReadProbeMapping(value, "codeMapping", p.codeMapping) && ReadProbeMapping(value, "stackMapping", p.stackMapping) &&
        ReadProbeMapping(value, "returnMapping", p.returnMapping);
}
inline V ProbeDocument(const n::NativeWow64StackProbe& p)
{
    const auto number = [](std::uint64_t v) { return V::makeU64Text(v, Evidence::U64Format::Decimal); };
    Evidence::JsonObject fields{{"kind", V::makeString("x86-probe-test-return-slot-v1")},
        {"helperAddress", number(p.helperAddress)}, {"helperCode", ProbeBytes(p.helperCode)},
        {"helperMapping", ProbeMappingDocument(p.helperMapping)}, {"callAddress", number(p.callAddress)},
        {"callCode", ProbeBytes(p.callCode)}, {"callMapping", ProbeMappingDocument(p.callMapping)},
        {"returnMapping", ProbeMappingDocument(p.returnMapping)},
        {"stackAddress", number(p.stackAddress)}, {"stackBytes", ProbeBytes(p.stackBytes)},
        {"stackMapping", ProbeMappingDocument(p.stackMapping)}};
    if (p.callerProlog) fields.emplace_back("callerProlog", ProbePrologDocument(*p.callerProlog));
    return V::makeObject(std::move(fields));
}
inline bool ReadProbe(const V& value, n::NativeWow64StackProbe& p)
{
    const auto* fields = value.asObject();
    const auto* kind = value.find("kind");
    const auto* prolog = value.find("callerProlog");
    std::string id;
    p.callerProlog.reset();
    if (prolog) {
        n::NativeWow64ProbeProlog parsed;
        if (!ReadProbeProlog(*prolog, parsed)) return false;
        p.callerProlog = parsed;
    }
    return fields && fields->size() == 11 + (prolog ? 1u : 0u) && kind && kind->tryGetString(id) &&
        id == "x86-probe-test-return-slot-v1" && Number(value, "helperAddress", p.helperAddress) &&
        Number(value, "callAddress", p.callAddress) && Number(value, "stackAddress", p.stackAddress) &&
        ReadProbeBytes(value, "helperCode", p.helperCode) && ReadProbeBytes(value, "callCode", p.callCode) &&
        ReadProbeBytes(value, "stackBytes", p.stackBytes) && ReadProbeMapping(value, "helperMapping", p.helperMapping) &&
        ReadProbeMapping(value, "callMapping", p.callMapping) && ReadProbeMapping(value, "returnMapping", p.returnMapping) &&
        ReadProbeMapping(value, "stackMapping", p.stackMapping);
}
// 仅序列化已存在的采样诊断；不读进程，不把序列化时间冒采样时间。
inline V Document(const n::NativeExceptionUnwind& receipt)
{
    const auto number = [](std::uint64_t value) { return V::makeU64Text(value, Evidence::U64Format::Decimal); };
    const auto optional = [&](const std::optional<std::uint64_t>& value) { return value ? number(*value) : V::makeNull(); };
    Evidence::JsonObject fields{
        {"kind", V::makeString("native-exception-unwind-v1")},
        {"source", V::makeString("same-debug-event-context/pe-unwind")},
        {"machine", number(receipt.machine)}, {"pointerBytes", number(receipt.pointerBytes)},
        {"stopReason", V::makeString(std::string(n::NativeExceptionUnwindStopId(receipt.stop)))},
        {"trustedFrames", number(receipt.trustedFrames)},
        {"frameLimit", number(n::NativeExceptionUnwindFrames)}, {"readLimitBytes", number(n::NativeExceptionUnwindBytes)},
        {"timeLimitMs", number(n::NativeExceptionUnwindMs)}, {"requestedBytes", number(receipt.requestedBytes)},
        {"transferredBytes", number(receipt.transferredBytes)},
        {"stackLower", optional(receipt.stackLower)}, {"stackUpper", optional(receipt.stackUpper)},
        {"beginQpc", optional(receipt.beginQpc)}, {"endQpc", optional(receipt.endQpc)},
        {"qpcFrequency", number(receipt.qpcFrequency)},
        {"scanFallback", V::makeBool(false)}, {"returnIntegrityCertified", V::makeBool(false)}
    };
    if (receipt.step)
    {
        const auto& step = *receipt.step;
        Evidence::JsonObject detail{
            {"phase", V::makeString(std::string(n::NativeExceptionUnwindPhaseId(step.phase)))},
            {"inputPc", number(step.inputPc)}, {"inputSp", number(step.inputSp)},
            {"advanced", step.advanced ? V::makeBool(*step.advanced) : V::makeNull()},
            {"pc", number(step.pc)}, {"sp", number(step.sp)}, {"returnPc", number(step.returnPc)},
            {"flat", V::makeBool(step.flat)}, {"returnFlat", V::makeBool(step.returnFlat)}
        };
        if (step.wow64LookupStop)
            detail.emplace_back("wow64LookupStop", V::makeString(std::string(n::NativeWow64LookupStopId(*step.wow64LookupStop))));
        fields.emplace_back("step", V::makeObject(std::move(detail)));
    }
    if (receipt.wow64Frames)
    {
        Evidence::JsonArray proofs; // 保序的本事件元数据边，不从后来线程或历史档补齐。
        for (const auto& proof : *receipt.wow64Frames) {
            Evidence::JsonObject row{
                {"functionStart", number(proof.functionStart)}, {"functionBytes", number(proof.functionBytes)},
                {"prologBytes", number(proof.prologBytes)}, {"frameAddress", number(proof.frameAddress)},
                {"savedFrame", number(proof.savedFrame)}, {"returnAddress", number(proof.returnAddress)}
            };
            if (proof.pdb) row.emplace_back("pdb", V::makeObject({
                {"moduleBase", number(proof.pdb->moduleBase)}, {"moduleBytes", number(proof.pdb->moduleBytes)},
                {"signature", V::makeString(proof.pdb->signature)}, {"age", number(proof.pdb->age)}}));
            proofs.push_back(V::makeObject(std::move(row)));
        }
        fields.emplace_back("wow64Frames", V::makeArray(std::move(proofs)));
    }
    if (receipt.wow64StackProbe)
        fields.emplace_back("wow64StackProbe", ProbeDocument(*receipt.wow64StackProbe));
    return V::makeObject(std::move(fields)); // 无step旧档仍逐字段保持原正文。
}
inline bool ReadStep(const V& value, n::NativeExceptionUnwindStep& out)
{
    const auto* fields = value.asObject();
    const auto* reason = value.find("wow64LookupStop");
    if (!fields || fields->size() != (reason ? 10u : 9u)) return false;
    for (const auto key : {"phase", "inputPc", "inputSp", "advanced", "pc", "sp", "returnPc", "flat", "returnFlat"})
        if (!value.find(key)) return false;
    std::string phase;
    if (!value.find("phase")->tryGetString(phase)) return false;
    bool recognized = false;
    for (const auto candidate : {n::NativeExceptionUnwindPhase::Lookup, n::NativeExceptionUnwindPhase::WalkCall,
        n::NativeExceptionUnwindPhase::FrameMode, n::NativeExceptionUnwindPhase::FrameProgress,
        n::NativeExceptionUnwindPhase::ZeroPc, n::NativeExceptionUnwindPhase::ZeroReturn,
        n::NativeExceptionUnwindPhase::FrameLimit})
        if (phase == n::NativeExceptionUnwindPhaseId(candidate)) { out.phase = candidate; recognized = true; break; }
    if (!recognized || !Number(value, "inputPc", out.inputPc) || !Number(value, "inputSp", out.inputSp) ||
        !out.inputPc || !out.inputSp || !Number(value, "pc", out.pc) || !Number(value, "sp", out.sp) ||
        !Number(value, "returnPc", out.returnPc) || !value.find("flat")->tryGetBool(out.flat) ||
        !value.find("returnFlat")->tryGetBool(out.returnFlat)) return false;
    out.wow64LookupStop.reset();
    if (reason) {
        std::string id;
        if (out.phase != n::NativeExceptionUnwindPhase::Lookup || !reason->tryGetString(id)) return false;
        for (std::size_t i = 0; i < n::NativeWow64LookupStopNames.size(); ++i)
            if (id == n::NativeWow64LookupStopNames[i]) {
                out.wow64LookupStop = static_cast<n::NativeWow64LookupStop>(i);
                break;
            }
        if (!out.wow64LookupStop) return false;
    }
    out.advanced.reset();
    if (!value.find("advanced")->isNull())
    {
        bool advanced = false;
        if (!value.find("advanced")->tryGetBool(advanced)) return false;
        out.advanced = advanced;
    }
    const bool notCalled = out.phase == n::NativeExceptionUnwindPhase::Lookup ||
        out.phase == n::NativeExceptionUnwindPhase::FrameLimit;
    if (notCalled) return !out.advanced && !out.pc && !out.sp && !out.returnPc && !out.flat && !out.returnFlat;
    return out.advanced.has_value();
}
// 输入新回执，恢复纯历史值；字段集合、架构、计量和停止状态必须全部可解释。
inline bool ValidWow64LookupStop(const n::NativeExceptionUnwind& receipt)
{
    if (!receipt.step || !receipt.step->wow64LookupStop) return true;
    const auto& step = *receipt.step;
    return receipt.machine == IMAGE_FILE_MACHINE_I386 && receipt.pointerBytes == 4 &&
        receipt.stop == n::NativeExceptionUnwindStop::Unsupported && receipt.wow64Frames &&
        receipt.trustedFrames > (receipt.wow64StackProbe ? 1u : 0u) &&
        receipt.wow64Frames->size() + (receipt.wow64StackProbe ? 1u : 0u) == receipt.trustedFrames - 1 &&
        step.phase == n::NativeExceptionUnwindPhase::Lookup && !step.advanced &&
        step.inputPc && step.inputPc <= UINT32_MAX && step.inputSp && step.inputSp <= UINT32_MAX &&
        !step.pc && !step.sp && !step.returnPc && !step.flat && !step.returnFlat &&
        !n::NativeWow64LookupStopId(*step.wow64LookupStop).empty();
}
inline bool Read(const V& value, n::NativeExceptionUnwind& out)
{
    const auto* fields = value.asObject(); // 严格键集合防止悄悄忽略来源扩展。
    const auto* step = value.find("step");
    const auto* wow64 = value.find("wow64Frames"); // 旧I386首帧档不补数组，新元数据边独立解析。
    const auto* probe = value.find("wow64StackProbe");
    if (!fields || fields->size() != 18 + (step ? 1 : 0) + (wow64 ? 1 : 0) + (probe ? 1 : 0)) return false;
    out.wow64StackProbe.reset();
    if (probe) {
        n::NativeWow64StackProbe parsed;
        if (!ReadProbe(*probe, parsed)) return false;
        out.wow64StackProbe = parsed;
    }
    out.wow64Frames.reset();
    if (wow64)
    {
        const auto* rows = wow64->asArray(); // 长度受相同帧数预算限制，拒绝无界证明数组。
        if (!rows || rows->size() > n::NativeExceptionUnwindFrames) return false;
        auto& proofs = out.wow64Frames.emplace();
        for (const auto& row : *rows)
        {
            const auto* keys = row.asObject(); // 旧六项保持；本地PDB来源仅随真实新帧出现。
            const auto* pdb = row.find("pdb");
            n::NativeWow64UnwindFrame proof;
            if (!keys || keys->size() != 6 + (pdb ? 1 : 0) || !Number(row, "functionStart", proof.functionStart) ||
                !Number(row, "functionBytes", proof.functionBytes) || !Number(row, "prologBytes", proof.prologBytes) ||
                !Number(row, "frameAddress", proof.frameAddress) || !Number(row, "savedFrame", proof.savedFrame) ||
                !Number(row, "returnAddress", proof.returnAddress)) return false;
            if (pdb) {
                n::NativeWow64PdbSource source;
                const auto* pdbFields = pdb->asObject();
                std::uint64_t age = 0;
                const auto* signature = pdb->find("signature");
                if (!pdbFields || pdbFields->size() != 4 || !Number(*pdb, "moduleBase", source.moduleBase) ||
                    !Number(*pdb, "moduleBytes", source.moduleBytes) || !Number(*pdb, "age", age) || age > UINT32_MAX ||
                    !signature || !signature->tryGetString(source.signature) || source.signature.size() != 32 ||
                    source.signature.find_first_not_of("0123456789abcdef") != std::string::npos ||
                    source.signature.find_first_not_of('0') == std::string::npos) return false;
                source.age = static_cast<std::uint32_t>(age);
                proof.pdb = std::move(source);
            }
            proofs.push_back(std::move(proof));
        }
    }
    out.step.reset();
    if (step)
    {
        n::NativeExceptionUnwindStep parsed;
        if (!ReadStep(*step, parsed)) return false;
        out.step = parsed;
    }
    for (const auto key : {"kind", "source", "machine", "pointerBytes", "stopReason", "trustedFrames", "frameLimit",
        "readLimitBytes", "timeLimitMs", "requestedBytes", "transferredBytes", "stackLower", "stackUpper",
        "beginQpc", "endQpc", "qpcFrequency", "scanFallback", "returnIntegrityCertified"})
        if (!value.find(key)) return false;
    std::string kind, source, stop; // 三个来源声明保留明确值，不能从错误码补写。
    bool scan = true, certified = true; // 必须真实bool false，null或字符串均拒绝。
    if (!value.find("kind")->tryGetString(kind) || kind != "native-exception-unwind-v1" ||
        !value.find("source")->tryGetString(source) || source != "same-debug-event-context/pe-unwind" ||
        !value.find("stopReason")->tryGetString(stop) || !value.find("scanFallback")->tryGetBool(scan) || scan ||
        !value.find("returnIntegrityCertified")->tryGetBool(certified) || certified) return false;
    bool recognized = false; // 未知枚举不能按默认context-unavailable接受。
    for (const auto state : {n::NativeExceptionUnwindStop::Complete, n::NativeExceptionUnwindStop::FrameLimit,
        n::NativeExceptionUnwindStop::ReadBudget, n::NativeExceptionUnwindStop::TimeBudget,
        n::NativeExceptionUnwindStop::Cancelled, n::NativeExceptionUnwindStop::LockBusy,
        n::NativeExceptionUnwindStop::Unsupported, n::NativeExceptionUnwindStop::ReadFailure,
        n::NativeExceptionUnwindStop::InvalidData, n::NativeExceptionUnwindStop::ResourceFailure,
        n::NativeExceptionUnwindStop::ContextUnavailable, n::NativeExceptionUnwindStop::ClockUnavailable})
        if (stop == n::NativeExceptionUnwindStopId(state)) { out.stop = state; recognized = true; break; }
    std::uint64_t machine = 0, pointer = 0, frameLimit = 0, readLimit = 0, timeLimit = 0; // 先宽后窄。
    if (!recognized || !Number(value, "machine", machine) || !Number(value, "pointerBytes", pointer) ||
        !Number(value, "trustedFrames", out.trustedFrames) || !Number(value, "requestedBytes", out.requestedBytes) ||
        !Number(value, "transferredBytes", out.transferredBytes) || !Number(value, "frameLimit", frameLimit) ||
        !Number(value, "readLimitBytes", readLimit) || !Number(value, "timeLimitMs", timeLimit) ||
        !Number(value, "qpcFrequency", out.qpcFrequency) || !Optional(value, "beginQpc", out.beginQpc) ||
        !Optional(value, "endQpc", out.endQpc) || !Optional(value, "stackLower", out.stackLower) ||
        !Optional(value, "stackUpper", out.stackUpper)) return false;
    if (!((machine == IMAGE_FILE_MACHINE_AMD64 && pointer == 8) ||
        (machine == IMAGE_FILE_MACHINE_I386 && pointer == 4) || (!machine && !pointer)) ||
        frameLimit != n::NativeExceptionUnwindFrames || readLimit != n::NativeExceptionUnwindBytes ||
        timeLimit != n::NativeExceptionUnwindMs || out.trustedFrames > frameLimit ||
        out.requestedBytes > readLimit || out.transferredBytes > out.requestedBytes) return false;
    out.machine = static_cast<std::uint32_t>(machine);
    out.pointerBytes = static_cast<std::uint32_t>(pointer);
    if (out.wow64StackProbe && (out.machine != IMAGE_FILE_MACHINE_I386 || out.pointerBytes != 4 ||
        !out.wow64Frames || out.trustedFrames < 2 || out.transferredBytes < n::NativeWow64ProbeReadBytes ||
        (out.wow64StackProbe->callerProlog && (out.wow64Frames->empty() || out.trustedFrames < 3)))) return false;
    if (!ValidWow64LookupStop(out)) return false;
    const bool clock = out.beginQpc && out.endQpc && out.qpcFrequency && *out.endQpc >= *out.beginQpc;
    return clock ? out.stop != n::NativeExceptionUnwindStop::ClockUnavailable :
        out.stop == n::NativeExceptionUnwindStop::ClockUnavailable; // 缺钟不允许声称完整，也不能伪造缺钟原因。
}
// 输入已解出的栈/原异常，核对本事件架构、可信前缀、严格SP进展及停止语义；不认证返回地址完整性。
inline bool Valid(const n::NativeStopStack& stack, const n::NativePendingEvent& event)
{
    if (!stack.exceptionUnwind) return true; // 旧档严格检查由原ReadStack保留。
    const auto& receipt = *stack.exceptionUnwind; // 同一snapshot共用，不在Continue档重新采集。
    if (!ValidWow64LookupStop(receipt)) return false;
    if (!stack.attempted || receipt.trustedFrames != stack.frames.size() ||
        receipt.stackLower != event.exceptionStackLimit || receipt.stackUpper != event.exceptionStackBase ||
        stack.symbolWin32Error || stack.frames.size() > n::NativeExceptionUnwindFrames) return false;
    const auto machine = event.exceptionCapture ? event.exceptionCapture->contextMachine : IMAGE_FILE_MACHINE_AMD64;
    if (receipt.machine != machine && (receipt.machine || !stack.frames.empty() || !stack.failed || stack.complete)) return false;
    const bool complete = receipt.stop == n::NativeExceptionUnwindStop::Complete;
    const bool limited = receipt.stop == n::NativeExceptionUnwindStop::FrameLimit ||
        receipt.stop == n::NativeExceptionUnwindStop::ReadBudget || receipt.stop == n::NativeExceptionUnwindStop::TimeBudget;
    if (stack.complete != complete || (complete && (stack.failed || stack.truncated || stack.frames.empty())) ||
        (stack.truncated != limited && receipt.stop != n::NativeExceptionUnwindStop::ClockUnavailable) ||
        (!complete && !limited && !stack.failed) ||
        (receipt.stop == n::NativeExceptionUnwindStop::FrameLimit && (stack.failed ||
            stack.walkWin32Error || stack.frames.size() != n::NativeExceptionUnwindFrames)) ||
        ((receipt.stop == n::NativeExceptionUnwindStop::ReadBudget || receipt.stop == n::NativeExceptionUnwindStop::TimeBudget) && !stack.failed))
        return false;
    if (receipt.stop == n::NativeExceptionUnwindStop::Cancelled && stack.walkWin32Error != ERROR_CANCELLED) return false;
    if (receipt.stop == n::NativeExceptionUnwindStop::LockBusy && stack.walkWin32Error != ERROR_BUSY) return false;
    if (receipt.stop == n::NativeExceptionUnwindStop::Unsupported && stack.walkWin32Error != ERROR_NOT_SUPPORTED) return false;
    if (receipt.stop == n::NativeExceptionUnwindStop::ReadBudget && stack.walkWin32Error != ERROR_NOT_ENOUGH_QUOTA) return false;
    if (receipt.stop == n::NativeExceptionUnwindStop::TimeBudget && stack.walkWin32Error != ERROR_TIMEOUT) return false;
    if (receipt.machine == IMAGE_FILE_MACHINE_I386 && !receipt.wow64Frames &&
        (stack.frames.size() > 1 || stack.complete || receipt.requestedBytes || receipt.transferredBytes)) return false;
    const std::size_t initialProbeEdges = receipt.wow64StackProbe ? 1u : 0u;
    if (receipt.wow64StackProbe)
    {
        if (receipt.machine != IMAGE_FILE_MACHINE_I386 || receipt.pointerBytes != 4 ||
            !receipt.wow64Frames || !receipt.step || stack.frames.size() < 2 ||
            !receipt.stackLower || !receipt.stackUpper || !event.exceptionStackAllocationBase ||
            event.exceptionStackBoundsError || event.exceptionContextError || !event.exceptionCapture ||
            event.exceptionCode != EXCEPTION_STACK_OVERFLOW || event.eventCode != EXCEPTION_DEBUG_EVENT ||
            stack.event != event.event || stack.thread.tid != event.tid || !stack.thread.creationTime ||
            event.exceptionThreadCreationTime != stack.thread.creationTime) return false;
        const auto& captured = *event.exceptionCapture;
        const auto& probe = *receipt.wow64StackProbe;
        if (captured.contextMachine != IMAGE_FILE_MACHINE_I386 || captured.targetMachine != IMAGE_FILE_MACHINE_I386 ||
            captured.pointerBytes != 4 || (captured.modeProof != 1 && captured.modeProof != 2) ||
            event.exceptionAddress != captured.ip || event.exceptionThreadInstructionPointer != captured.ip ||
            event.exceptionThreadStackPointer != captured.gpr[4] ||
            stack.frames[0].address != captured.ip || stack.frames[0].stackAddress != captured.gpr[4] ||
            !n::NativeWow64StackProbeValid(probe, captured.ip, captured.gpr[4], captured.gpr[0], captured.gpr[1],
                *receipt.stackLower, *receipt.stackUpper, *event.exceptionStackAllocationBase) ||
            stack.frames[1].address != n::NativeWow64ProbeDword(probe.stackBytes.data() + 4) ||
            stack.frames[1].stackAddress != captured.gpr[4] + 8 ||
            receipt.transferredBytes < n::NativeWow64ProbeReadBytes) return false;
        if (probe.callerProlog && (receipt.wow64Frames->empty() || stack.frames.size() < 3)) return false;
    }
    std::uint64_t previous = 0; // 每帧须是实际展开向上的SP，不允许重复/反向或越界。
    for (std::size_t index = 0; index < stack.frames.size(); ++index)
    {
        const auto& frame = stack.frames[index]; // 首帧原CONTEXT可在故障边界之外，其余帧不允许。
        if (!frame.address || !frame.stackAddress || frame.symbol || frame.module || frame.displacement ||
            (receipt.pointerBytes == 4 && (frame.address > UINT32_MAX || frame.stackAddress > UINT32_MAX)) ||
            (index && receipt.pointerBytes == 8 &&
                (frame.address >= 0x0000800000000000ULL || frame.stackAddress >= 0x0000800000000000ULL))) return false;
        if (index && (!receipt.stackLower || !receipt.stackUpper || frame.stackAddress <= previous ||
            frame.stackAddress < *receipt.stackLower || frame.stackAddress >= *receipt.stackUpper)) return false;
        previous = frame.stackAddress;
    }
    if (receipt.step)
    {
        const auto& step = *receipt.step;
        if ((receipt.machine != IMAGE_FILE_MACHINE_AMD64 &&
            !(receipt.machine == IMAGE_FILE_MACHINE_I386 && receipt.wow64Frames)) || stack.frames.empty()) return false;
        const auto& last = stack.frames.back();
        const bool called = step.advanced.has_value();
        const bool succeeded = called && *step.advanced;
        const bool terminal = step.phase == n::NativeExceptionUnwindPhase::ZeroPc ||
            step.phase == n::NativeExceptionUnwindPhase::ZeroReturn;
        if (terminal)
        {
            if (!succeeded || !step.flat ||
                (stack.walkWin32Error && !(receipt.stop == n::NativeExceptionUnwindStop::ClockUnavailable &&
                    stack.walkWin32Error == ERROR_INVALID_TIME)) ||
                (!complete && receipt.stop != n::NativeExceptionUnwindStop::ClockUnavailable)) return false;
            if (step.phase == n::NativeExceptionUnwindPhase::ZeroPc)
            {
                if (step.pc || step.inputPc != last.address || step.inputSp != last.stackAddress ||
                    !receipt.stackUpper || step.sp < last.stackAddress || step.sp > *receipt.stackUpper ||
                    step.sp >= 0x0000800000000000ULL) return false;
            }
            else if (!step.returnFlat || step.returnPc || step.pc != last.address || step.sp != last.stackAddress)
                return false;
        }
        else if (complete) return false;
        bool inputKnown = false;
        for (const auto& frame : stack.frames)
            if (frame.address == step.inputPc && frame.stackAddress == step.inputSp) inputKnown = true;
        if (!inputKnown) return false;
        if (!terminal && (step.inputPc != last.address || step.inputSp != last.stackAddress)) return false;
        if (step.phase == n::NativeExceptionUnwindPhase::Lookup && !stack.failed) return false;
        if (step.phase == n::NativeExceptionUnwindPhase::FrameLimit &&
            receipt.stop != n::NativeExceptionUnwindStop::FrameLimit &&
            receipt.stop != n::NativeExceptionUnwindStop::ClockUnavailable) return false;
        if (receipt.pointerBytes == 4 && (step.inputPc > UINT32_MAX || step.inputSp > UINT32_MAX)) return false;
        // 失败输出仍保留真实DWORD64诊断；只有已接纳帧和逐边值必须满足32位宽度。
        if (step.phase == n::NativeExceptionUnwindPhase::FrameMode && (!succeeded || step.flat || !stack.failed)) return false;
        if (step.phase == n::NativeExceptionUnwindPhase::FrameProgress && (!succeeded || !step.flat || !stack.failed)) return false;
        if (step.phase == n::NativeExceptionUnwindPhase::WalkCall && !stack.failed) return false;
    }
    if (receipt.wow64Frames)
    {
        const auto& proofs = *receipt.wow64Frames; // 精确还原每条帧边，不能仅放开原I386帧数限制。
        const bool terminal = receipt.step && receipt.step->phase == n::NativeExceptionUnwindPhase::ZeroReturn;
        if (receipt.machine != IMAGE_FILE_MACHINE_I386 || stack.frames.empty() || !event.exceptionCapture ||
            event.exceptionCapture->targetMachine != IMAGE_FILE_MACHINE_I386 ||
            event.exceptionCapture->contextMachine != IMAGE_FILE_MACHINE_I386 || event.exceptionCapture->pointerBytes != 4 ||
            (event.exceptionCapture->modeProof != 1 && event.exceptionCapture->modeProof != 2) ||
            proofs.size() + initialProbeEdges != stack.frames.size() - 1 + (terminal ? 1 : 0)) return false;
        if (!proofs.empty() && (!receipt.step || !receipt.stackLower || !receipt.stackUpper ||
            *receipt.stackUpper > UINT32_MAX || receipt.transferredBytes < proofs.size() * 8 +
                (initialProbeEdges ? n::NativeWow64ProbeReadBytes : 0) +
                (receipt.wow64StackProbe && receipt.wow64StackProbe->callerProlog ? n::NativeWow64ProbePrologCodeBytes : 0)))
            return false;
        std::uint64_t expectedFrame = event.exceptionCapture->gpr[5]; // 原WOW64_CONTEXT.Ebp，不拿ESP猜帧头。
        for (std::size_t index = 0; index < proofs.size(); ++index)
        {
            const auto& proof = proofs[index]; // 专用首边之后，每项仍一一对应原FPO帧。
            const auto inputIndex = index + initialProbeEdges;
            const auto& input = stack.frames[inputIndex];
            const bool probeProlog = index == 0 && receipt.wow64StackProbe && receipt.wow64StackProbe->callerProlog;
            if (proof.pdb && (!proof.pdb->moduleBase || !proof.pdb->moduleBytes ||
                proof.pdb->moduleBase > UINT32_MAX || proof.pdb->moduleBytes > 0x100000000ULL - proof.pdb->moduleBase ||
                proof.functionStart < proof.pdb->moduleBase || proof.functionStart - proof.pdb->moduleBase >= proof.pdb->moduleBytes ||
                proof.functionBytes > proof.pdb->moduleBytes - (proof.functionStart - proof.pdb->moduleBase))) return false;
            if (proof.pdb) for (std::size_t priorIndex = 0; priorIndex < index; ++priorIndex) {
                const auto& source = proofs[priorIndex].pdb; // 同事件同模块只能绑定一次实际PDB身份。
                if (source && source->moduleBase == proof.pdb->moduleBase &&
                    (source->moduleBytes != proof.pdb->moduleBytes || source->signature != proof.pdb->signature ||
                        source->age != proof.pdb->age)) return false;
            }
            if (!proof.functionStart || !proof.functionBytes || proof.functionStart > UINT32_MAX ||
                proof.functionBytes > 0x100000000ULL - proof.functionStart || proof.prologBytes > proof.functionBytes ||
                input.address < proof.functionStart ||
                (input.address - proof.functionStart < proof.prologBytes && !probeProlog) ||
                input.address - proof.functionStart >= proof.functionBytes || proof.frameAddress != expectedFrame ||
                (proof.frameAddress & 3) || proof.frameAddress < input.stackAddress ||
                proof.frameAddress < *receipt.stackLower || proof.frameAddress > UINT32_MAX - 24 ||
                proof.frameAddress + 8 > *receipt.stackUpper || proof.savedFrame > UINT32_MAX ||
                proof.returnAddress > UINT32_MAX) return false;
            if (probeProlog && !n::NativeWow64ProbePrologValid(*receipt.wow64StackProbe,
                *receipt.wow64StackProbe->callerProlog, proof.functionStart, proof.functionBytes, proof.prologBytes,
                proof.frameAddress, proof.savedFrame, proof.returnAddress, event.exceptionCapture->gpr[1],
                *receipt.stackLower, *receipt.stackUpper, event.exceptionStackAllocationBase.value_or(0))) return false;
            if (probeProlog && proof.pdb &&
                (proof.pdb->moduleBase != receipt.wow64StackProbe->callerProlog->codeMapping.allocationBase ||
                    proof.pdb->moduleBytes != receipt.wow64StackProbe->callerProlog->codeMapping.imageBytes)) return false;
            if (inputIndex + 1 < stack.frames.size())
            {
                const auto& caller = stack.frames[inputIndex + 1]; // 非零返回只能对应下一真实caller。
                if (!proof.returnAddress || caller.address != proof.returnAddress ||
                    caller.stackAddress != proof.frameAddress + 8 || !proof.savedFrame ||
                    proof.savedFrame <= proof.frameAddress || (proof.savedFrame & 3) ||
                    proof.savedFrame >= *receipt.stackUpper) return false;
            }
            else if (!terminal || proof.returnAddress || receipt.step->pc != input.address ||
                receipt.step->sp != input.stackAddress) return false;
            expectedFrame = proof.savedFrame;
        }
        if (complete && !terminal) return false; // I386不借未证明的zero-PC或零EBP冒自然终止。
    }
    return true;
}
} // namespace exception_unwind_document
} // namespace Ksword::BehaviorAnalysis
