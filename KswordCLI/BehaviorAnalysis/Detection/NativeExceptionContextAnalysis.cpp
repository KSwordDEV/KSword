#include "NativeExceptionContextAnalysis.h"
#include "StackBehaviorAnalysis.h"
#include "../Project/ProjectStorage.h"
#include "../Project/NativeExceptionUnwindDocument.h"
#include "../../../shared/evidence/ExceptionCallPeriod.h"

#include <limits>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using namespace ProjectStorage;
using V = Evidence::JsonValue;
using Rules::Truth;

Truth Boolean(bool value) { return value ? Truth::True : Truth::False; }
V TruthDocument(Truth value)
{
    return Text(value == Truth::True ? "true" : value == Truth::False ? "false" : "unknown");
}
template<class T> V OptionalNumber(const std::optional<T>& value)
{
    return value ? Number(*value) : V::makeNull();
}
bool ReadBool(const V& value, std::string_view key, bool& out)
{
    const auto* field = value.find(key);
    return field && field->tryGetBool(out);
}
template<class T> bool ReadOptional(const V& value, std::string_view key, std::optional<T>& out)
{
    if (IsNull(value, key)) { out.reset(); return true; }
    std::uint64_t number = 0;
    if (!GetNumber(value, key, number) || number > (std::numeric_limits<T>::max)()) return false;
    out = static_cast<T>(number);
    return true;
}
V SourceDocument(const NativeExceptionContinuationSource& s)
{
    return Object({{"owner", Object({{"sampleId", Text(s.owner.sampleId)}, {"sessionId", Text(s.owner.sessionId)},
        {"epoch", Text(s.owner.epoch)}, {"backendInstanceId", Text(s.owner.backendInstanceId)}})},
        {"event", Object({{"backendInstanceId", Text(s.event.backendInstanceId)}, {"serial", Number(s.event.serial)}})},
        {"processInstanceId", Text(s.processInstanceId)}, {"pid", Number(s.pid)}, {"tid", Number(s.tid)},
        {"processCreationTime", Number(s.processCreationTime)}, {"threadCreationTime", Number(s.threadCreationTime)},
        {"recordSequence", Number(s.recordSequence)}, {"exceptionCode", OptionalNumber(s.exceptionCode)},
        {"exceptionAddress", OptionalNumber(s.exceptionAddress)},
        {"firstChance", s.firstChance ? V::makeBool(*s.firstChance) : V::makeNull()},
        {"disposition", Number(s.disposition)}, {"error", Number(s.error)}, {"continued", V::makeBool(s.continued)}});
}
bool StrongSource(const NativeExceptionContinuationSource& s)
{
    return !s.owner.sampleId.empty() && !s.owner.sessionId.empty() && !s.owner.epoch.empty() &&
        !s.owner.backendInstanceId.empty() && s.event.backendInstanceId == s.owner.backendInstanceId &&
        s.event.serial && !s.processInstanceId.empty() && s.pid && s.tid && s.processCreationTime &&
        s.threadCreationTime >= s.processCreationTime && s.recordSequence;
}
NativeExceptionContinuationSource Source(const n::NativeExceptionRecord& record)
{
    const auto& s = *record.snapshot;
    const auto& e = s.exception;
    return {s.owner, record.key.event, s.processInstanceId, e.pid, e.tid, s.processCreationTime,
        e.exceptionThreadCreationTime.value_or(0), record.key.sequence, e.exceptionCode,
        e.exceptionAddress, e.exceptionFirstChance, record.continueDisposition, record.continueError, record.continued};
}

bool ValidCallPeriodReceiptValues(const n::NativeExceptionUnwind& u)
{
    // 原Read对可空数值和嵌套来源的值约束；JSON类型/精确键集合仍由strict负责。
    if ((u.beginQpc && !*u.beginQpc) || (u.endQpc && !*u.endQpc) ||
        (u.stackLower && !*u.stackLower) || (u.stackUpper && !*u.stackUpper)) return false;
    if (u.step) {
        const auto& s = *u.step;
        if (!s.inputPc || !s.inputSp) return false;
        switch (s.phase) {
        case n::NativeExceptionUnwindPhase::Lookup: case n::NativeExceptionUnwindPhase::FrameLimit:
            if (s.advanced || s.pc || s.sp || s.returnPc || s.flat || s.returnFlat) return false;
            break;
        case n::NativeExceptionUnwindPhase::WalkCall: case n::NativeExceptionUnwindPhase::FrameMode:
        case n::NativeExceptionUnwindPhase::FrameProgress: case n::NativeExceptionUnwindPhase::ZeroPc:
        case n::NativeExceptionUnwindPhase::ZeroReturn:
            if (!s.advanced) return false;
            break;
        default: return false;
        }
    }
    if (u.wow64Frames) {
        if (u.wow64Frames->size() > n::NativeExceptionUnwindFrames) return false;
        for (const auto& f : *u.wow64Frames) if (f.pdb) {
            const auto& text = f.pdb->signature;
            if (text.size() != 32 || text.find_first_not_of("0123456789abcdef") != text.npos ||
                text.find_first_not_of('0') == text.npos) return false;
        }
    }
    // The specialized first edge and its optional established-EBP caller prefix
    // are validated against the original event below,
    // including its raw code, exact slot, registers and mapping evidence. It does
    // not become an FPO row or an independent executed-CALL observation.
    if (u.wow64StackProbe && (u.machine != IMAGE_FILE_MACHINE_I386 || u.pointerBytes != 4 ||
        !u.wow64Frames || u.trustedFrames < 2 || u.transferredBytes < n::NativeWow64ProbeReadBytes ||
        (u.wow64StackProbe->callerProlog && (u.wow64Frames->empty() || u.trustedFrames < 3)))) return false;
    return true;
}

NativeExceptionCallPeriodAnalysis AnalyzeCallPeriod(const StackBehaviorEvidence& e, bool strong)
{
    NativeExceptionCallPeriodAnalysis a;
    const auto reject = [&](std::string_view reason) {
        a.eligible = Truth::False;
        a.reason = reason;
        return a;
    };
    if (!e.exceptionContext || !e.exceptionContext->snapshot || !e.stack || !e.stack->exceptionUnwind) return a;
    const auto& c = *e.exceptionContext;
    const auto& source = *c.snapshot;
    const auto& event = source.exception;
    const auto& s = *e.stack;
    const auto& u = *s.exceptionUnwind;
    const auto& id = e.identity;
    if (!strong || !e.sourceEventObserved || !IsUuid(c.owner.sampleId) || !IsUuid(c.owner.sessionId) ||
        !IsUuid(c.owner.epoch) || !IsUuid(c.owner.backendInstanceId) || !IsUuid(id.processInstanceId) ||
        !IsUuid(s.thread.identity.threadId) || c.owner != source.owner || !c.recordSequence ||
        source.owner.backendInstanceId != id.backendInstanceId || source.processInstanceId != id.processInstanceId ||
        source.processCreationTime != id.processCreationFileTime ||
        id.threadCreationFileTime < id.processCreationFileTime)
        return reject("strong-event-thread-identity-unavailable");
    if (c.recordEvent != event.event || source.stack.get() != e.stack.get() ||
        event.event.backendInstanceId != id.backendInstanceId || event.event.serial != id.eventSerial ||
        event.eventCode != EXCEPTION_DEBUG_EVENT || event.pid != id.pid || event.tid != id.tid ||
        !e.exceptionCode.known() || event.exceptionCode != e.exceptionCode.value ||
        event.exceptionThreadCreationTime != id.threadCreationFileTime ||
        s.event != event.event || s.thread.tid != id.tid || s.thread.creationTime != id.threadCreationFileTime ||
        s.thread.identity.processInstanceId != id.processInstanceId || !c.contextReadSucceeded ||
        event.exceptionContextError || source.stackCaptureError)
        return reject("same-event-thread-or-context-unavailable");
    // 与正式历史Read相同的回执计量校验；Valid复用其PE/WOW64边和完成质量规则。
    // 这里直接检查原值，避免为分析构建一份JSON回执。
    const bool clock = u.beginQpc && *u.beginQpc && u.endQpc && *u.endQpc &&
        u.qpcFrequency && *u.endQpc >= *u.beginQpc;
    if (!((u.machine == IMAGE_FILE_MACHINE_AMD64 && u.pointerBytes == 8) ||
            (u.machine == IMAGE_FILE_MACHINE_I386 && u.pointerBytes == 4)) ||
        !s.attempted || s.frames.empty() || s.frames.size() > n::NativeExceptionUnwindFrames ||
        u.trustedFrames != s.frames.size() || u.requestedBytes > n::NativeExceptionUnwindBytes ||
        u.transferredBytes > u.requestedBytes ||
        (clock ? u.stop == n::NativeExceptionUnwindStop::ClockUnavailable :
            u.stop != n::NativeExceptionUnwindStop::ClockUnavailable))
        return reject("trusted-prefix-count-or-source-unavailable");
    // 未识别的原生枚举不能借默认字符串成为context-unavailable。
    switch (u.stop) {
    case n::NativeExceptionUnwindStop::Complete: case n::NativeExceptionUnwindStop::FrameLimit:
    case n::NativeExceptionUnwindStop::ReadBudget: case n::NativeExceptionUnwindStop::TimeBudget:
    case n::NativeExceptionUnwindStop::Cancelled: case n::NativeExceptionUnwindStop::LockBusy:
    case n::NativeExceptionUnwindStop::Unsupported: case n::NativeExceptionUnwindStop::ReadFailure:
    case n::NativeExceptionUnwindStop::InvalidData: case n::NativeExceptionUnwindStop::ResourceFailure:
    case n::NativeExceptionUnwindStop::ClockUnavailable: break;
    default: return reject("unwind-completion-unavailable");
    }
    if (!ValidCallPeriodReceiptValues(u) || !exception_unwind_document::Valid(s, event))
        return reject("unwind-receipt-inconsistent");
    if (!event.exceptionStackBoundsAttempted || !e.stackLimit.known() || !e.stackBase.known() ||
        !u.stackLower || !u.stackUpper || !*u.stackLower || *u.stackLower >= *u.stackUpper ||
        *u.stackLower != e.stackLimit.value || *u.stackUpper != e.stackBase.value)
        return reject("original-stack-bounds-unavailable");
    if (!e.instructionPointer.known() || !e.stackPointer.known() ||
        event.exceptionThreadInstructionPointer != e.instructionPointer.value ||
        event.exceptionThreadStackPointer != e.stackPointer.value ||
        s.frames.front().address != e.instructionPointer.value ||
        s.frames.front().stackAddress != e.stackPointer.value)
        return reject("exception-first-frame-mismatch");
    std::array<std::uint64_t, n::NativeExceptionUnwindFrames> pcs{}, sps{};
    for (std::size_t i = 0; i < s.frames.size(); ++i) {
        pcs[i] = s.frames[i].address;
        sps[i] = s.frames[i].stackAddress;
    }
    const auto period = Evidence::MeasureExceptionCallPeriod(
        std::span(pcs).first(s.frames.size()), std::span(sps).first(s.frames.size()),
        *u.stackLower, *u.stackUpper, u.pointerBytes);
    if (!period) return reject("invalid-pc-sp-or-prefix-boundary");
    a.eligible = Truth::True;
    a.trustedFrames = s.frames.size();
    a.prefixComplete = s.complete;
    a.observedAdjacentRepeat = period->matched != 0;
    a.matchedFrames = period->matched;
    a.completePeriods = period->matched ? period->matched / period->period : 0;
    if (period->matched) {
        a.truth = Truth::True;
        a.reason = "at-least-four-adjacent-complete-periods";
        a.firstFrameIndex = period->first;
        a.lastFrameIndex = period->first + period->matched - 1;
        a.periodFrames = period->period;
        a.firstFrameSp = sps[*a.firstFrameIndex];
        a.lastFrameSp = sps[*a.lastFrameIndex];
        a.observedSpSpanBytes = period->stackSpanBytes;
    } else a.reason = s.complete ? "no-four-period-sequence-in-complete-unwind" :
        "no-four-period-sequence-in-partial-prefix";
    return a;
}
} // namespace

NativeExceptionContextEvidence MakeNativeExceptionContextEvidence(const n::NativeExceptionRecord& record,
    const NativeExceptionContinuationSource* predecessor, const V* mitigations)
{
    NativeExceptionContextEvidence result;
    if (!record.snapshot || (record.key.kind != n::NativeExceptionRecordKind::Observation &&
        record.key.kind != n::NativeExceptionRecordKind::Continuation)) return result;
    const auto& s = *record.snapshot;
    result.snapshot = record.snapshot;
    result.recordEvent = record.key.event;
    result.owner = s.owner;
    result.recordSequence = record.key.sequence;
    result.contextReadSucceeded = s.exception.exceptionContextError == ERROR_SUCCESS;
    result.boundsReadSucceeded = s.exception.exceptionStackBoundsAttempted &&
        s.exception.exceptionStackBoundsError == ERROR_SUCCESS;
    if (predecessor) result.predecessor = *predecessor;
    if (record.key.kind == n::NativeExceptionRecordKind::Continuation) {
        result.disposition = record.continueDisposition;
        result.continueError = record.continueError;
        result.continued = record.continued;
    }
    // 调用者已执行原策略strict；这里仍核对绑定，不能用另一owner或进程的查询给规则known。
    const auto* owner = mitigations ? mitigations->find("owner") : nullptr;
    bool verified = false;
    std::uint64_t pid = 0, creation = 0;
    if (!owner || !ReadBool(*mitigations, "identityVerified", verified) || !verified ||
        !IsString(*mitigations, "samplePhase", "initial-binding") ||
        !IsString(*owner, "sampleId", s.owner.sampleId) || !IsString(*owner, "sessionId", s.owner.sessionId) ||
        !IsString(*owner, "epoch", s.owner.epoch) || !IsString(*owner, "backendInstanceId", s.owner.backendInstanceId) ||
        !IsString(*mitigations, "processInstanceId", s.processInstanceId) ||
        !mitigations->find("pid") || !mitigations->find("pid")->tryGetU64(pid) || pid != s.exception.pid ||
        !GetNumber(*mitigations, "creationFileTime", creation) || creation != s.processCreationTime) return result;
    const auto* policies = mitigations->find("policies");
    constexpr const char* names[] = {"dep", "aslr", "cfg", "userShadowStack"};
    for (std::size_t i = 0; policies && i < result.initialPolicyFlags.size(); ++i) {
        const auto* query = policies->find(names[i]);
        const auto* flags = query ? query->find("flags") : nullptr;
        std::uint64_t bits = 0;
        if (query && IsString(*query, "state", "succeeded") && flags &&
            flags->type() == Evidence::JsonType::UInt && flags->tryGetU64(bits) && bits <= UINT32_MAX)
            result.initialPolicyFlags[i] = static_cast<std::uint32_t>(bits);
    }
    return result;
}

NativeExceptionContextAnalysis AnalyzeNativeExceptionContext(const StackBehaviorEvidence& e, bool strong)
{
    NativeExceptionContextAnalysis a;
    if (!e.exceptionContext) return a;
    const auto& c = *e.exceptionContext;
    if (c.analysisRevision >= NativeExceptionContextCallPeriod)
        a.repeatedCallSequence = AnalyzeCallPeriod(e, strong);
    if (!strong || !e.sourceEventObserved) return a;
    if (c.owner.backendInstanceId != e.identity.backendInstanceId || !c.recordSequence) return a;
    if (c.contextReadSucceeded && e.instructionPointer.known() && e.exceptionAddress.known())
        a.ipMatchesExceptionAddress = Boolean(e.instructionPointer.value == e.exceptionAddress.value);
    // Windows访问异常的[0]/[1]才是访问类型/故障地址；overflow和fast-fail参数不套此解释。
    if (e.exceptionCode.known() && (e.exceptionCode.value == 0xc0000005u ||
        e.exceptionCode.value == 0x80000001u || e.exceptionCode.value == 0xc0000006u) &&
        e.parameterCount.known() && e.parameterCount.value >= 2 && e.parameterCount.value <= e.parameters.size()) {
        if (e.parameters[0] == 0 || e.parameters[0] == 1 || e.parameters[0] == 8) {
            a.accessKind = e.parameters[0] == 0 ? "read" : e.parameters[0] == 1 ? "write" : "execute";
            a.faultAddress = e.parameters[1]; // 已知零地址合法，不能被当成未采。
        }
    }
    // 修订3的base/limit已在适配器区分真实TIB读取与allocation失败；旧修订仍按原整体成功解释。
    const bool committedRangeRead = c.boundsReadSucceeded || c.analysisRevision >= NativeExceptionContextReadQuality;
    if (a.faultAddress && committedRangeRead && e.stackLimit.known() && e.stackBase.known() &&
        e.stackLimit.value < e.stackBase.value && !e.rangeSource.empty()) {
        a.faultWithinCommittedStack = Boolean(*a.faultAddress >= e.stackLimit.value && *a.faultAddress < e.stackBase.value);
        if (e.stackAllocationBase.known() && e.stackAllocationBase.value &&
            e.stackAllocationBase.value <= e.stackLimit.value) {
            const bool inside = *a.faultAddress >= e.stackAllocationBase.value && *a.faultAddress < e.stackBase.value;
            a.faultWithinAllocationEnvelope = Boolean(inside);
            if (e.exceptionCode.value == 0x80000001u) a.guardOutsideAllocationEnvelope = Boolean(!inside);
        }
    }
    // 修订1保持原正文及原规则字段集合。边界判断仅消费原冻结事件的成功读取，
    // 不能拿GetThreadContext失败后残留的值、另一事件或空AllocationBase补结论。
    if (c.analysisRevision >= NativeExceptionContextReadQuality && c.contextReadSucceeded &&
        e.stackPointer.known() && e.stackLimit.known() && e.stackBase.known() &&
        e.stackLimit.value < e.stackBase.value && !e.rangeSource.empty())
        a.spBelowStackLimit = Boolean(e.stackPointer.value < e.stackLimit.value);
    if (c.analysisRevision >= NativeExceptionContextReadQuality && e.exceptionCode.known() &&
        e.exceptionCode.value == 0x80000001u)
        a.guardWithinAllocationEnvelope = a.faultWithinAllocationEnvelope;
    if (c.analysisRevision >= NativeExceptionContextStackBoundary && c.contextReadSucceeded &&
        c.boundsReadSucceeded && e.stackPointer.known() && e.stackLimit.known() &&
        e.stackBase.known() && e.stackAllocationBase.known() && e.stackAllocationBase.value &&
        e.stackAllocationBase.value <= e.stackLimit.value && e.stackLimit.value < e.stackBase.value &&
        !e.rangeSource.empty()) {
        const auto sp = e.stackPointer.value;
        const bool inside = sp >= e.stackAllocationBase.value && sp < e.stackBase.value;
        const bool below = sp < e.stackLimit.value;
        a.spWithinAllocationEnvelope = Boolean(inside);
        a.spBelowStackLimit = Boolean(below);
        const bool guard = e.exceptionCode.known() && e.exceptionCode.value == 0x80000001u;
        if (guard && a.faultWithinAllocationEnvelope != Truth::Unknown)
            a.guardWithinAllocationEnvelope = a.faultWithinAllocationEnvelope;
        if (!inside)
            a.stackBoundaryAssessment = "sp-outside-observed-stack-envelope";
        else if (e.exceptionCode.known() && e.exceptionCode.value == 0xc00000fdu && below)
            a.stackBoundaryAssessment = "stack-exhaustion-below-commit-limit";
        else if (a.guardWithinAllocationEnvelope == Truth::True)
            a.stackBoundaryAssessment = "guard-within-observed-stack-envelope";
        else if (guard && a.guardWithinAllocationEnvelope == Truth::False)
            a.stackBoundaryAssessment = "guard-outside-observed-stack-envelope";
        else
            a.stackBoundaryAssessment = below ? "sp-within-envelope-below-commit-limit" :
                "sp-within-committed-stack-range";
    }
    if (c.continued && c.disposition && c.continueError && (*c.disposition == DBG_EXCEPTION_NOT_HANDLED ||
        (*c.disposition == DBG_CONTINUE && e.exceptionCode.known() && e.exceptionCode.value == EXCEPTION_BREAKPOINT)))
        a.continuationAccepted = *c.continued && !*c.continueError ? Truth::True :
            !*c.continued && *c.continueError ? Truth::False : Truth::Unknown;
    if (c.predecessor) {
        const auto& p = *c.predecessor;
        const auto& id = e.identity;
        const bool ordered = StrongSource(p) && p.owner == c.owner &&
            p.processInstanceId == id.processInstanceId && p.pid == id.pid && p.tid == id.tid &&
            p.processCreationTime == id.processCreationFileTime && p.threadCreationTime == id.threadCreationFileTime &&
            p.event.serial < id.eventSerial && p.recordSequence < c.recordSequence &&
            p.continued && !p.error && p.disposition == DBG_EXCEPTION_NOT_HANDLED;
        if (ordered) {
            a.sameThreadAfterAcceptedContinuation = Truth::True;
            if (p.exceptionCode && e.exceptionCode.known() && p.exceptionAddress && e.exceptionAddress.known() &&
                p.firstChance && e.firstChance.known())
                a.repeatedSecondChance = Boolean(*p.firstChance && !e.firstChance.value &&
                    *p.exceptionCode == e.exceptionCode.value && *p.exceptionAddress == e.exceptionAddress.value);
        }
    }
    const auto enabled = [&](std::size_t i) {
        return c.initialPolicyFlags[i] ? Boolean((*c.initialPolicyFlags[i] & 1u) != 0) : Truth::Unknown;
    };
    a.initialDepEnabled = enabled(0);
    a.initialCfgEnabled = enabled(2);
    a.initialShadowStackEnabled = enabled(3);
    return a;
}

V NativeExceptionContextDocument(const NativeExceptionContextEvidence& e, const NativeExceptionContextAnalysis& a)
{
    Evidence::JsonObject document{{"revision", Number(e.analysisRevision)},
        {"predecessor", e.predecessor ? SourceDocument(*e.predecessor) : V::makeNull()},
        {"faultAddress", OptionalNumber(a.faultAddress)}, {"accessKind", Text(a.accessKind)},
        {"ipMatchesExceptionAddress", TruthDocument(a.ipMatchesExceptionAddress)},
        {"faultWithinCommittedStack", TruthDocument(a.faultWithinCommittedStack)},
        {"faultWithinAllocationEnvelope", TruthDocument(a.faultWithinAllocationEnvelope)},
        {"guardOutsideAllocationEnvelope", TruthDocument(a.guardOutsideAllocationEnvelope)},
        {"continuationAccepted", TruthDocument(a.continuationAccepted)},
        {"sameThreadAfterAcceptedContinuation", TruthDocument(a.sameThreadAfterAcceptedContinuation)},
        {"repeatedSecondChance", TruthDocument(a.repeatedSecondChance)},
        {"initialDepEnabled", TruthDocument(a.initialDepEnabled)}, {"initialCfgEnabled", TruthDocument(a.initialCfgEnabled)},
        {"initialShadowStackEnabled", TruthDocument(a.initialShadowStackEnabled)},
        {"policyAtException", Text("unknown")}, {"applicationRecovered", Text("unknown")},
        {"protectionFailureAuthenticated", Text("unknown")}};
    if (e.analysisRevision >= NativeExceptionContextStackBoundary) {
        document.emplace_back("spWithinAllocationEnvelope", TruthDocument(a.spWithinAllocationEnvelope));
        document.emplace_back("spBelowStackLimit", TruthDocument(a.spBelowStackLimit));
        document.emplace_back("guardWithinAllocationEnvelope", TruthDocument(a.guardWithinAllocationEnvelope));
        document.emplace_back("stackBoundaryAssessment", Text(a.stackBoundaryAssessment));
    }
    if (e.analysisRevision >= NativeExceptionContextCallPeriod) {
        const auto& r = a.repeatedCallSequence;
        const auto optionalBool = [](const std::optional<bool>& v) { return v ? V::makeBool(*v) : V::makeNull(); };
        document.emplace_back("repeatedCallSequence", Object({
            {"kind", Text("native-exception-repeated-call-sequence-v1")},
            {"source", Text("native-stack-fact-analysis/same-event-trusted-unwind-prefix")},
            {"eligible", TruthDocument(r.eligible)}, {"truth", TruthDocument(r.truth)}, {"reason", Text(r.reason)},
            {"minimumCompletePeriods", Number(Evidence::MinimumExceptionCallPeriods)}, {"trustedFrames", OptionalNumber(r.trustedFrames)},
            {"prefixComplete", optionalBool(r.prefixComplete)}, {"observedAdjacentRepeat", optionalBool(r.observedAdjacentRepeat)},
            {"sequenceKind", r.periodFrames ? Text(*r.periodFrames == 1 ? "direct-repeat" : "multi-frame-cycle") : V::makeNull()},
            {"firstFrameIndex", OptionalNumber(r.firstFrameIndex)}, {"lastFrameIndex", OptionalNumber(r.lastFrameIndex)},
            {"periodFrames", OptionalNumber(r.periodFrames)}, {"completePeriods", OptionalNumber(r.completePeriods)},
            {"matchedFrames", OptionalNumber(r.matchedFrames)}, {"firstFrameSp", OptionalNumber(r.firstFrameSp)},
            {"lastFrameSp", OptionalNumber(r.lastFrameSp)}, {"observedSpSpanBytes", OptionalNumber(r.observedSpSpanBytes)}}));
    }
    return V::makeObject(std::move(document));
}

bool ReadNativeExceptionContextRevision(const V& value, unsigned& revision)
{
    if (IsString(value, "revision", "1")) { revision = NativeExceptionContextLegacy; return true; }
    if (IsString(value, "revision", "2")) { revision = NativeExceptionContextStackBoundary; return true; }
    if (IsString(value, "revision", "3")) { revision = NativeExceptionContextReadQuality; return true; }
    if (IsString(value, "revision", "4")) { revision = NativeExceptionContextCallPeriod; return true; }
    return false;
}

bool ReadNativeExceptionContextPredecessor(const V& value, std::optional<NativeExceptionContinuationSource>& out)
{
    out.reset();
    const auto* p = value.find("predecessor");
    if (!p) return false;
    if (p->isNull()) return true;
    NativeExceptionContinuationSource s;
    const auto* owner = p->find("owner");
    const auto* event = p->find("event");
    std::uint64_t pid = 0, tid = 0, disposition = 0, error = 0;
    if (!Fields(*p, {"owner", "event", "processInstanceId", "pid", "tid", "processCreationTime", "threadCreationTime",
        "recordSequence", "exceptionCode", "exceptionAddress", "firstChance", "disposition", "error", "continued"}) ||
        !owner || !Fields(*owner, {"sampleId", "sessionId", "epoch", "backendInstanceId"}) ||
        !GetUuid(*owner, "sampleId", s.owner.sampleId) || !GetUuid(*owner, "sessionId", s.owner.sessionId) ||
        !GetUuid(*owner, "epoch", s.owner.epoch) || !GetUuid(*owner, "backendInstanceId", s.owner.backendInstanceId) ||
        !event || !Fields(*event, {"backendInstanceId", "serial"}) ||
        !GetUuid(*event, "backendInstanceId", s.event.backendInstanceId) || !GetNumber(*event, "serial", s.event.serial) ||
        !GetUuid(*p, "processInstanceId", s.processInstanceId) || !GetNumber(*p, "pid", pid) || pid > UINT32_MAX ||
        !GetNumber(*p, "tid", tid) || tid > UINT32_MAX || !GetNumber(*p, "processCreationTime", s.processCreationTime) ||
        !GetNumber(*p, "threadCreationTime", s.threadCreationTime) || !GetNumber(*p, "recordSequence", s.recordSequence) ||
        !ReadOptional(*p, "exceptionCode", s.exceptionCode) || !ReadOptional(*p, "exceptionAddress", s.exceptionAddress) ||
        !GetNumber(*p, "disposition", disposition) || disposition != DBG_EXCEPTION_NOT_HANDLED ||
        !GetNumber(*p, "error", error) || error || !ReadBool(*p, "continued", s.continued) || !s.continued) return false;
    if (!IsNull(*p, "firstChance")) {
        bool first = false;
        if (!ReadBool(*p, "firstChance", first)) return false;
        s.firstChance = first;
    }
    s.pid = static_cast<std::uint32_t>(pid);
    s.tid = static_cast<std::uint32_t>(tid);
    s.disposition = static_cast<std::uint32_t>(disposition);
    if (!StrongSource(s)) return false;
    out = std::move(s);
    return true;
}

const NativeExceptionContinuationSource* NativeExceptionContextJournal::Prepare(const n::NativeExceptionRecord& record)
{
    slot_ = nullptr;
    pending_.reset();
    if (!record.snapshot || (record.key.kind != n::NativeExceptionRecordKind::Observation &&
        record.key.kind != n::NativeExceptionRecordKind::Continuation)) return nullptr;
    auto source = Source(record);
    if (!StrongSource(source) || record.key.event != record.snapshot->exception.event) return nullptr;
    const auto& o = source.owner;
    Key key{o.sampleId, o.sessionId, o.epoch, o.backendInstanceId, source.processInstanceId,
        source.pid, source.processCreationTime, source.tid, source.threadCreationTime};
    slot_ = &threads_.try_emplace(std::move(key)).first->second;
    if (record.key.kind == n::NativeExceptionRecordKind::Continuation && source.continued && !source.error &&
        source.disposition == DBG_EXCEPTION_NOT_HANDLED) pending_ = std::move(source);
    // 继续回执复用本事件分析，但不把更早事件重复挂到它；只在Observation消费前序。
    return record.key.kind == n::NativeExceptionRecordKind::Observation && *slot_ ? &**slot_ : nullptr;
}

void NativeExceptionContextJournal::Commit() noexcept
{
    if (slot_) *slot_ = std::move(pending_);
    slot_ = nullptr;
    pending_.reset();
}
} // namespace Ksword::BehaviorAnalysis::Detection
