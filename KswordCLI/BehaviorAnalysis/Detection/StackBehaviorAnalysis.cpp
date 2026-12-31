#include "StackBehaviorAnalysis.h"
#include "StackBehaviorRules.h"
#include "../Project/NativeExceptionUnwindDocument.h"
#include "../Control/NativeStackStringWrite.h"

#include <algorithm>
#include <limits>
#include <map>
#include <new>
#include <stdexcept>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
using namespace Rules;
using Phase = Rules::Phase; // 字段目录使用规则阶段，不能被外层Detection::Phase遮蔽。
using V = Evidence::JsonValue;
using native = ks::cli::behavior_analysis::control::NativePendingEvent;
constexpr std::uint64_t StackOverflow = 0xc00000fd, GuardPage = 0x80000001, FastFail = 0xc0000409;

bool Strong(const StackEventIdentity& id)
{
    return !id.backendInstanceId.empty() && id.eventSerial && !id.processInstanceId.empty() &&
        id.pid && id.tid && id.processCreationFileTime && id.threadCreationFileTime;
}
bool ValidRange(std::uint64_t base, std::uint64_t bytes)
{
    return bytes && base <= (std::numeric_limits<std::uint64_t>::max)() - bytes;
}
std::string_view TruthId(Truth truth)
{
    return truth == Truth::True ? "true" : truth == Truth::False ? "false" : "unknown";
}
std::string_view QualityId(Quality quality)
{
    switch (quality) {
    case Quality::Known: return "known";
    case Quality::Null: return "null";
    case Quality::Unsupported: return "unsupported";
    case Quality::AccessDenied: return "accessDenied";
    case Quality::ReadFailed: return "readFailed";
    case Quality::Truncated: return "truncated";
    case Quality::DecodeFailed: return "decodeFailed";
    case Quality::Redacted: return "redacted";
    default: return "notCollected";
    }
}
std::string_view ProtectionId(StackProtectionKind kind)
{
    switch (kind) {
    case StackProtectionKind::GsCookie: return "gs-cookie";
    case StackProtectionKind::Cfg: return "cfg";
    case StackProtectionKind::Xfg: return "xfg";
    case StackProtectionKind::ShadowStack: return "shadow-stack";
    case StackProtectionKind::EhContinuation: return "eh-continuation";
    default: return "unknown";
    }
}
// Names decode reported FAST_FAIL_* values only. They do not authenticate a protection check.
std::string_view FastFailId(std::uint64_t code)
{
    switch (code) {
    case 0: return "legacy-gs-violation";
    case 2: return "stack-cookie-check-failure";
    case 3: return "corrupt-list-entry";
    case 4: return "incorrect-stack";
    case 5: return "invalid-argument";
    case 7: return "fatal-app-exit";
    case 10: return "guard-icall-check-failure";
    case 37: return "guard-jumptable";
    case 38: return "invalid-longjmp-target";
    case 44: return "guard-ss-failure";
    case 45: return "loader-continuity-failure";
    case 46: return "guard-export-suppression-failure";
    case 47: return "invalid-control-stack";
    case 50: return "heap-metadata-corruption";
    case 57: return "control-invalid-return-address";
    case 64: return "guard-icall-check-failure-xfg";
    default: return "unrecognized-fast-fail";
    }
}
struct FindingNames { std::string_view kind, zh, en; };
FindingNames Names(StackFindingKind kind)
{
    switch (kind) {
    case StackFindingKind::Exhaustion: return {"stack-exhaustion-diagnostic", "栈耗尽", "Stack exhaustion"};
    case StackFindingKind::ExhaustionWithRepeatedCallSequence: return {"stack-exhaustion-with-repeated-call-sequence",
        "栈耗尽伴随连续重复调用", "Stack exhaustion with adjacent repeated calls"};
    case StackFindingKind::GuardPage: return {"guard-page-observed", "保护页访问", "Guard page access"};
    case StackFindingKind::StackRangeCandidate: return {"stack-range-anomaly-candidate", "栈边界异常", "Stack range anomaly"};
    case StackFindingKind::FastFailReported: return {"fast-fail-reported", "快速失败", "Fast fail"};
    case StackFindingKind::ProtectionFailure: return {"protection-failure-observed", "栈保护失败", "Protection failure"};
    case StackFindingKind::ReturnSlotWrite: return {"return-slot-write-observed", "返回槽位写入", "Return slot write"};
    case StackFindingKind::InvalidControlTransfer: return {"invalid-control-transfer-observed", "控制流异常", "Invalid control transfer"};
    case StackFindingKind::ReturnAddressMismatch: return {"return-address-mismatch-observed", "返回地址不一致", "Return address mismatch"};
    case StackFindingKind::SavedAddressContentChanged: return {"saved-address-content-changed", "保存地址内容变化", "Saved address content changed"};
    case StackFindingKind::ReturnSlotContentChanged: return {"return-slot-content-changed", "返回槽内容变化", "Return slot content changed"};
    case StackFindingKind::SelectedStackConstraintViolation: return {"selected-stack-declaration-violated", "选定栈地址声明约束违反", "Selected stack address declaration violated"};
    }
    return {};
}
V Text(std::string_view text) { return V::makeString(std::string(text)); }
V Number(std::uint64_t value) { return V::makeU64Text(value, Evidence::U64Format::Decimal); }
std::string HexBytes(const std::vector<std::uint8_t>& bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string text;
    for (const auto byte : bytes) { text.push_back(digits[byte >> 4]); text.push_back(digits[byte & 15]); }
    return text;
}
template<class T> V Value(const StackValue<T>& value)
{
    V data = V::makeNull();
    if (value.known()) {
        if constexpr (std::is_same_v<T, bool>) data = V::makeBool(value.value);
        else data = Number(value.value);
    }
    return V::makeObject({{"state", Text(QualityId(value.quality))}, {"value", std::move(data)}});
}
template<class T> StackValue<std::uint64_t> NumberValue(const std::optional<T>& value, std::uint32_t error = 0)
{
    if (value) return StackValue<std::uint64_t>::Known(static_cast<std::uint64_t>(*value));
    return {error ? Quality::ReadFailed : Quality::NotCollected, 0};
}
constexpr FieldBinding Catalog[] = {
    {"exception.code", FieldType::U64, Phase::Observation},
    {"exception.flags", FieldType::U64, Phase::Observation},
    {"exception.firstChance", FieldType::Bool, Phase::Observation},
    {"exception.fastFailSubcode", FieldType::U64, Phase::Observation},
    {"exception.fastFailKind", FieldType::Text, Phase::Observation},
    {"stack.observedSp", FieldType::U64, Phase::Observation},
    {"stack.observedIp", FieldType::U64, Phase::Observation},
    {"stack.base", FieldType::U64, Phase::Observation},
    {"stack.limit", FieldType::U64, Phase::Observation},
    {"stack.exhaustion", FieldType::Bool, Phase::Observation},
    {"stack.outsideDeclaredRange", FieldType::Bool, Phase::Observation},
    {"stack.guardPage", FieldType::Bool, Phase::Observation},
    {"stack.recursivePattern", FieldType::Bool, Phase::Observation},
    {"stack.protectionFailure", FieldType::Bool, Phase::Observation},
    {"stack.returnSlotWrite", FieldType::Bool, Phase::Observation},
    {"controlFlow.invalidTransfer", FieldType::Bool, Phase::Observation},
    {"stack.strongIdentity", FieldType::Bool, Phase::Observation},
    {"stack.rangeSource", FieldType::Text, Phase::Observation},
    {"mitigation.outcome", FieldType::Text, Phase::Observation}, // 只投影独立验证的保护失败结果。
    {"stack.slotWrite.actual", FieldType::Bool, Phase::Observation}, // 只投影有帧/槽位生命周期的真实写。
    {"controlFlow.actualOrCandidate", FieldType::Text, Phase::Observation}, // 实际转移独立于目标非法性。
    {"controlFlow.returnAddressMismatch", FieldType::Bool, Phase::Observation}, // 原CALL/RET同帧比较，缺生命周期不发布known。
    {"stack.vectorWrite.actual", FieldType::Bool, Phase::Observation},
    {"stack.vectorWrite.sourceVerified", FieldType::Bool, Phase::Observation},
    {"stack.vectorWrite.address", FieldType::U64, Phase::Observation},
    {"stack.vectorWrite.bytes", FieldType::U64, Phase::Observation},
    {"stack.vectorWrite.changedBytes", FieldType::U64, Phase::Observation},
    {"stack.vectorWrite.before", FieldType::Text, Phase::Observation},
    {"stack.vectorWrite.after", FieldType::Text, Phase::Observation},
    {"exception.faultAddress", FieldType::U64, Phase::Observation},
    {"exception.accessKind", FieldType::Text, Phase::Observation},
    {"exception.ipMatchesAddress", FieldType::Bool, Phase::Observation},
    {"exception.continuationAccepted", FieldType::Bool, Phase::Observation},
    {"exception.sameThreadAfterContinuation", FieldType::Bool, Phase::Observation},
    {"exception.repeatedSecondChance", FieldType::Bool, Phase::Observation},
    {"stack.faultWithinCommittedRange", FieldType::Bool, Phase::Observation},
    {"stack.faultWithinAllocationEnvelope", FieldType::Bool, Phase::Observation},
    {"stack.guardOutsideAllocationEnvelope", FieldType::Bool, Phase::Observation},
    {"stack.spWithinAllocationEnvelope", FieldType::Bool, Phase::Observation},
    {"stack.spBelowCommitLimit", FieldType::Bool, Phase::Observation},
    {"stack.guardWithinAllocationEnvelope", FieldType::Bool, Phase::Observation},
    {"stack.boundaryAssessment", FieldType::Text, Phase::Observation},
    {"mitigation.initialDepEnabled", FieldType::Bool, Phase::Observation},
    {"mitigation.initialCfgEnabled", FieldType::Bool, Phase::Observation},
    {"mitigation.initialShadowStackEnabled", FieldType::Bool, Phase::Observation},
    {"stack.savedAddressContentChanged", FieldType::Bool, Phase::Observation},
    {"stack.returnSlotContentChanged", FieldType::Bool, Phase::Observation},
    {"stack.slotContent.address", FieldType::U64, Phase::Observation},
    {"stack.slotContent.before", FieldType::Text, Phase::Observation},
    {"stack.slotContent.after", FieldType::Text, Phase::Observation},
    {"stack.slotContent.lifetimeCertified", FieldType::Bool, Phase::Observation},
    {"stack.selected.constraintViolated", FieldType::Bool, Phase::Observation},
    {"stack.selected.address", FieldType::U64, Phase::Observation},
    {"stack.selected.width", FieldType::U64, Phase::Observation},
    {"stack.selected.semanticObjectAlive", FieldType::Bool, Phase::Observation},
};
static_assert(Catalog[21].id == "controlFlow.returnAddressMismatch");
static_assert(Catalog[28].id == "stack.vectorWrite.after");
} // namespace

StackBehaviorAnalysis AnalyzeStackBehavior(const StackBehaviorEvidence& e)
{
    StackBehaviorAnalysis a;
    a.identity = e.identity;
    a.strongIdentity = Strong(e.identity);
    auto add = [&](StackFindingKind kind, std::string_view rule, std::string_view reason) {
        a.findings.push_back({kind, rule, reason, Truth::True});
    };
    if (!a.strongIdentity) a.gaps.emplace_back("strong-event-thread-identity-missing");
    const bool observed = e.sourceEventObserved && a.strongIdentity;
    if (observed && e.exceptionCode.known()) {
        a.exhaustion = e.exceptionCode.value == StackOverflow ? Truth::True : Truth::False;
        a.guardPage = e.exceptionCode.value == GuardPage ? Truth::True : Truth::False;
        if (a.exhaustion == Truth::True)
            add(StackFindingKind::Exhaustion, "ks.stack.exhaustion.v1", "status-stack-overflow");
        if (a.guardPage == Truth::True)
            add(StackFindingKind::GuardPage, "ks.stack.guard-page.v1", "guard-fault-may-be-normal-stack-growth");
        if (e.exceptionCode.value == FastFail) {
            add(StackFindingKind::FastFailReported, "ks.stack.fast-fail.v1", "reported-fast-fail-not-authenticated-protection");
            if (e.parameterCount.known() && e.parameterCount.value && e.parameterCount.value <= e.parameters.size()) {
                a.fastFailSubcode = StackValue<std::uint64_t>::Known(e.parameters[0]);
                a.fastFailKind = FastFailId(e.parameters[0]);
            } else a.gaps.emplace_back("fast-fail-subcode-unavailable");
        }
        if (e.parameterCount.known() && e.parameterCount.value > e.parameters.size())
            a.gaps.emplace_back("exception-parameters-truncated");
    } else a.gaps.emplace_back("validated-exception-observation-missing");

    if (observed && e.stackPointer.known() && e.stackBase.known() && e.stackLimit.known() &&
        e.stackLimit.value < e.stackBase.value && !e.rangeSource.empty()) {
        const bool outside = e.stackPointer.value < e.stackLimit.value || e.stackPointer.value >= e.stackBase.value;
        a.outsideDeclaredStack = outside ? Truth::True : Truth::False;
        if (outside && !e.knownAlternateStack)
            add(StackFindingKind::StackRangeCandidate, "ks.stack.range.v1", "sp-outside-declared-range");
        if (outside && e.knownAlternateStack) a.gaps.emplace_back("declared-range-explained-by-alternate-stack");
    } else a.gaps.emplace_back("same-event-stack-range-unavailable");

    if (e.stack) {
        const auto& s = *e.stack;
        a.matchingStack = a.strongIdentity && s.event.backendInstanceId == e.identity.backendInstanceId &&
            s.event.serial == e.identity.eventSerial && s.thread.tid == e.identity.tid &&
            s.thread.creationTime == e.identity.threadCreationFileTime &&
            s.thread.identity.processInstanceId == e.identity.processInstanceId;
        // 新回执至少有一个真实调用者才声明unwind；原CONTEXT单帧不是调用栈展开。
        const bool sameIdentity = a.matchingStack; // 身份不匹配与同身份未能展开分开诊断。
        if (s.exceptionUnwind)
            a.matchingStack = a.matchingStack && s.attempted && s.exceptionUnwind->trustedFrames == s.frames.size() &&
                s.exceptionUnwind->trustedFrames >= 2;
        if (!a.matchingStack) a.gaps.emplace_back(s.exceptionUnwind && sameIdentity ?
            "same-event-caller-unwind-unavailable" : "stack-snapshot-event-or-thread-mismatch");
        else if ((!s.exceptionUnwind && s.failed) || !s.attempted) a.gaps.emplace_back("stack-unwind-unavailable");
        else {
            // 新采样失败只影响后缀；可信前缀四次同PC仍可构成递归线索，不能反推未破坏。
            if (s.exceptionUnwind && (s.failed || s.truncated || !s.complete))
                a.gaps.emplace_back("same-event-unwind-prefix-only");
            bool repeat = false;
            bool counted = true; // 只有完整检查成功且原展开完整，才能给出未见重复的False。
            try
            {
                std::map<std::uint64_t, unsigned> occurrences; // 按地址累计次数，全帧O(n log n)，不再二次遍历全部帧。
                for (const auto& frame : s.frames)
                {
                    if (!frame.address)
                    {
                        continue;
                    }
                    if (++occurrences[frame.address] >= 4)
                    {
                        repeat = true; // 四次同地址只是递归线索，不证明溢出原因或恶意控制流。
                        break;
                    }
                }
            }
            catch (const std::bad_alloc&)
            {
                counted = false; // 动态计数失败保持Unknown，不把已检查前缀当完整栈。
            }
            catch (const std::length_error&)
            {
                counted = false;
            }
            if (repeat)
            {
                a.recursivePattern = Truth::True;
            }
            else if (counted && s.complete && !s.truncated)
            {
                a.recursivePattern = Truth::False;
            }
            if (!counted)
            {
                try
                {
                    a.gaps.emplace_back("stack-recursion-analysis-resource-failed");
                }
                catch (const std::bad_alloc&)
                {
                    // 连诊断空间也不足时保留默认Unknown，不因补写诊断再次抛出分配异常。
                }
                catch (const std::length_error&)
                {
                    // 诊断容器达到真实容量边界也不能把资源失败改成False。
                }
            }
            if (s.truncated || !s.complete) a.gaps.emplace_back("stack-unwind-partial");
        }
    } else a.gaps.emplace_back("exception-stack-not-collected");

    if (observed && e.protection && e.protection->validatedFailure &&
        e.protection->kind != StackProtectionKind::Unknown && !e.protection->provider.empty()) {
        a.protectionFailure = Truth::True;
        add(StackFindingKind::ProtectionFailure, "ks.stack.protection.v1", ProtectionId(e.protection->kind));
    } else a.gaps.emplace_back("protection-check-source-not-validated");

    if (observed && e.slotWrite) {
        const auto& w = *e.slotWrite;
        const bool identity = !w.stackInstanceId.empty() && !w.frameInstanceId.empty() && !w.regionVersion.empty();
        if (identity && w.frameAliveAtWrite && w.actualWriteObserved && ValidRange(w.slotAddress, w.slotBytes) &&
            ValidRange(w.writeAddress, w.writeBytes)) {
            const bool overlap = w.writeAddress < w.slotAddress + w.slotBytes && w.slotAddress < w.writeAddress + w.writeBytes;
            a.returnSlotWrite = overlap ? Truth::True : Truth::False;
            if (overlap) add(StackFindingKind::ReturnSlotWrite, "ks.stack.slot-write.v1", "observed-write-overlaps-live-return-slot");
        } else a.gaps.emplace_back("slot-write-lifetime-or-observation-unavailable");
    } else a.gaps.emplace_back("return-slot-write-not-collected");

    if (observed && e.transfer && e.transfer->actualTransferObserved && !e.transfer->mechanism.empty() &&
        e.transfer->fromIp.known() && e.transfer->toIp.known()) {
        a.actualTransfer = Truth::True;
        // 有序原事实已核验同一存活帧；只把实际RET偏离保存的返回值作为独立一致性事实。
        if (e.transfer->mechanism == "amd64-ret" && e.transfer->differsFromCallReturn.has_value()) {
            a.returnAddressMismatch = *e.transfer->differsFromCallReturn ? Truth::True : Truth::False;
            if (a.returnAddressMismatch == Truth::True)
                add(StackFindingKind::ReturnAddressMismatch, "ks.stack.return-mismatch.v1", "ret-differs-from-live-call-return");
        }
        if (e.transfer->targetInvalidityValidated && e.transfer->targetValidityValidated) {
            a.gaps.emplace_back("control-transfer-target-validation-conflict");
        } else if (e.transfer->targetInvalidityValidated) {
            a.invalidTransfer = Truth::True;
            add(StackFindingKind::InvalidControlTransfer, "ks.stack.invalid-transfer.v1", "observed-transfer-to-validated-invalid-target");
        } else if (e.transfer->targetValidityValidated) {
            a.invalidTransfer = Truth::False;
        } else a.gaps.emplace_back("control-transfer-target-validity-unknown");
    } else a.gaps.emplace_back("validated-control-transfer-not-collected");
    a.exceptionContext = AnalyzeNativeExceptionContext(e, a.strongIdentity);
    if (a.exhaustion == Truth::True && a.exceptionContext.repeatedCallSequence.truth == Truth::True)
        add(StackFindingKind::ExhaustionWithRepeatedCallSequence, "ks.stack.exhaustion-repeated-call.v1",
            "status-stack-overflow-with-at-least-four-adjacent-complete-periods");
    AnalyzeNativeStackSlotContent(e, a);
    if (observed && e.selectedStack) {
        const auto violated = ks::cli::behavior_analysis::control::SelectedStackConstraintViolated(*e.selectedStack);
        if (violated) a.selectedStackConstraintViolated = *violated ? Truth::True : Truth::False;
        if (a.selectedStackConstraintViolated == Truth::True)
            add(StackFindingKind::SelectedStackConstraintViolation, "ks.stack.selected-immutable-bytes.v1", "actual-after-differs-from-declared-expected");
    }
    return a;
}

// 同源事实分级与配置规则分别保留依据；规则库由外部入口冻结，本函数不读文件或接触目标。
Evidence::JsonValue StackBehaviorDocument(const StackBehaviorEvidence& e, const StackBehaviorAnalysis& a,
    const StackBehaviorRuleDatabase* database, std::size_t workLimit)
{
    Evidence::JsonArray findings, gaps, parameters;
    for (const auto& f : a.findings) {
        const auto names = Names(f.kind);
        findings.push_back(V::makeObject({{"kind", Text(names.kind)}, {"nameZhCN", Text(names.zh)},
            {"nameEnUS", Text(names.en)}, {"ruleId", Text(f.ruleId)}, {"ruleVersion", Text("1")},
            {"reason", Text(f.reason)}, {"truth", Text(TruthId(f.truth))}}));
    }
    for (const auto& gap : a.gaps) gaps.push_back(Text(gap));
    if (e.parameterCount.known())
        for (std::size_t i = 0; i < e.parameters.size() && i < e.parameterCount.value; ++i)
            parameters.push_back(Number(e.parameters[i]));
    const auto& id = e.identity;
    Evidence::JsonObject document{{"kind", Text(StackBehaviorAnalysisProfile)}, {"source", Text(e.source)},
        {"event", V::makeObject({{"backendInstanceId", Text(id.backendInstanceId)}, {"serial", Number(id.eventSerial)}})},
        {"target", V::makeObject({{"processInstanceId", Text(id.processInstanceId)}, {"pid", Number(id.pid)},
            {"creationFileTime", Number(id.processCreationFileTime)}, {"tid", Number(id.tid)},
            {"threadCreationFileTime", id.threadCreationFileTime ? Number(id.threadCreationFileTime) : V::makeNull()}})},
        {"strongIdentity", V::makeBool(a.strongIdentity)},
        {"exception", V::makeObject({{"code", Value(e.exceptionCode)}, {"flags", Value(e.exceptionFlags)},
            {"address", Value(e.exceptionAddress)}, {"firstChance", Value(e.firstChance)},
            {"parameterCount", Value(e.parameterCount)}, {"parameters", V::makeArray(std::move(parameters))},
            {"fastFailSubcode", Value(a.fastFailSubcode)}, {"fastFailKind", Text(a.fastFailKind)}})},
        {"stack", V::makeObject({{"sp", Value(e.stackPointer)}, {"ip", Value(e.instructionPointer)},
            {"base", Value(e.stackBase)}, {"limit", Value(e.stackLimit)}, {"allocationBase", Value(e.stackAllocationBase)},
            {"rangeSource", Text(e.rangeSource)}, {"sameEventUnwind", V::makeBool(a.matchingStack)},
            {"recursivePattern", Text(TruthId(a.recursivePattern))}, {"outsideDeclaredRange", Text(TruthId(a.outsideDeclaredStack))}})},
        {"exhaustion", Text(TruthId(a.exhaustion))}, {"guardPage", Text(TruthId(a.guardPage))},
        {"protectionFailure", Text(TruthId(a.protectionFailure))}, {"returnSlotWrite", Text(TruthId(a.returnSlotWrite))},
        {"invalidTransfer", Text(TruthId(a.invalidTransfer))}, {"exploitAttribution", Text(TruthId(a.exploitAttribution))},
        {"continuousWriteCoverage", Text("notCollected")}, {"findings", V::makeArray(std::move(findings))},
        {"findingsBasis", Text("native-stack-fact-analysis")}, // 上方是事实分级，下方才是配置条件真实求值。
        {"ruleEvaluation", EvaluateStackBehaviorRules(database, e, a, workLimit)},
        {"gaps", V::makeArray(std::move(gaps))}};
    if (e.stack && e.stack->exceptionUnwind)
        document.emplace_back("unwind", exception_unwind_document::Document(*e.stack->exceptionUnwind));
    // 仅在原适配器提供事实时扩展正文；既有异常档仍保留其原字段集合。
    if (e.slotContent) {
        document.emplace_back("savedAddressContentChanged", Text(TruthId(a.savedAddressContentChanged)));
        document.emplace_back("returnSlotContentChanged", Text(TruthId(a.returnSlotContentChanged)));
        document.emplace_back("slotContent", NativeStackSlotContentBehaviorDocument(*e.slotContent, a));
    }
    if (e.selectedStack) {
        document.emplace_back("selectedStackConstraintViolated", Text(TruthId(a.selectedStackConstraintViolated)));
        document.emplace_back("semanticObjectAlive", V::makeNull());
        document.emplace_back("actualWriteRange", V::makeNull());
        document.emplace_back("actualOverflow", V::makeNull());
    }
    if (e.slotWrite) {
        const auto& w = *e.slotWrite;
        document.emplace_back("slotWrite", V::makeObject({
            {"stackInstanceId", Text(w.stackInstanceId)}, {"frameInstanceId", Text(w.frameInstanceId)},
            {"regionVersion", Text(w.regionVersion)}, {"slotAddress", Number(w.slotAddress)},
            {"slotBytes", Number(w.slotBytes)}, {"writeAddress", Number(w.writeAddress)},
            {"writeBytes", Number(w.writeBytes)}, {"frameAliveAtWrite", V::makeBool(w.frameAliveAtWrite)},
            {"actualWriteObserved", V::makeBool(w.actualWriteObserved)}}));
    }
    if (e.transfer) {
        const auto& t = *e.transfer;
        document.emplace_back("controlFlow", V::makeObject({
            {"fromIp", Value(t.fromIp)}, {"toIp", Value(t.toIp)}, {"mechanism", Text(t.mechanism)},
            {"actualTransferObserved", V::makeBool(t.actualTransferObserved)},
            {"actualTransfer", Text(TruthId(a.actualTransfer))},
            {"returnAddressMismatch", Text(TruthId(a.returnAddressMismatch))},
            {"targetValidityValidated", V::makeBool(t.targetValidityValidated)},
            {"targetInvalidityValidated", V::makeBool(t.targetInvalidityValidated)},
            {"invalidTransfer", Text(TruthId(a.invalidTransfer))}}));
    }
    if (e.vectorWrite) {
        const auto& vector = e.vectorWrite->result;
        V store, source, slot;
        if (vector.store) {
            const auto& s = *vector.store;
            Evidence::JsonArray changes;
            for (const auto& c : s.changes) changes.push_back(V::makeObject({{"offset", Number(c.offset)},
                {"before", Number(c.before)}, {"after", Number(c.after)}}));
            store = V::makeObject({{"address", Number(s.address)}, {"before", Text(e.vectorBefore)}, {"after", Text(e.vectorAfter)},
                {"changes", V::makeArray(std::move(changes))}, {"actualStoreCompleted", V::makeBool(s.actualStoreCompleted)},
                {"sourceVerified", V::makeBool(s.sourceVerified)},
                {"expectedFromSource", s.expectedFromSource ? Text(HexBytes(*s.expectedFromSource)) : V::makeNull()}});
        }
        if (e.vectorWrite->input.source) {
            const auto& s = *e.vectorWrite->input.source;
            source = V::makeObject({{"event", V::makeObject({{"backendInstanceId", Text(s.event.backendInstanceId)},
                {"serial", Number(s.event.serial)}})}, {"registerIndex", Number(s.registerIndex)},
                {"bytes", Text(HexBytes(s.bytes))}, {"complete", V::makeBool(s.complete)}});
        }
        if (e.vectorSlot) {
            const auto& s = *e.vectorSlot;
            slot = V::makeObject({{"gap", Number(static_cast<unsigned>(s.gap))}, {"address", Number(s.address)},
                {"bytes", Number(s.bytes)}, {"before", Text(HexBytes(s.before))}, {"after", Text(HexBytes(s.after))},
                {"frameAliveAtWrite", V::makeBool(s.frameAliveAtWrite)}});
        }
        // Each behavior row retains its full operand and this slot only. The raw
        // facts own all frames/input once; do not duplicate an N-frame list N times.
        document.emplace_back("vectorWrite", V::makeObject({{"revision", Number(1)},
            {"gap", Number(static_cast<unsigned>(vector.gap))}, {"originalDecoderError", Number(vector.originalDecoderError)},
            {"writeAddress", Number(vector.plan.address)}, {"writeBytes", Number(vector.plan.bytes)},
            {"store", std::move(store)}, {"source", std::move(source)}, {"slot", std::move(slot)}}));
    }
    if (e.exceptionContext)
        document.emplace_back("exceptionContext", NativeExceptionContextDocument(*e.exceptionContext, a.exceptionContext));
    return V::makeObject(std::move(document));
}

Evidence::JsonValue NativeStackInstructionBehaviorDocument(
    const ks::cli::behavior_analysis::control::OwnerIdentity& owner,
    const ks::cli::behavior_analysis::control::NativeEventKey& event,
    const ks::cli::behavior_analysis::control::NativeStackFactResult& facts,
    const StackBehaviorRuleDatabase* database, std::size_t workLimit, unsigned analysisRevision)
{
    namespace n = ks::cli::behavior_analysis::control;
    if (analysisRevision != NativeStackBehaviorAnalysisLegacy && analysisRevision != NativeStackBehaviorAnalysisSse2 &&
        analysisRevision != NativeStackBehaviorAnalysisSlotContent)
        throw std::invalid_argument("unsupported native stack behavior analysis revision");
    StackBehaviorEvidence base;
    base.source = "native-owner-explicit-into";
    base.identity.backendInstanceId = event.backendInstanceId;
    base.identity.eventSerial = event.serial;
    if (facts.evidence) {
        const auto& raw = *facts.evidence;
        const auto& post = raw.post;
        const auto& frozen = post.frozen;
        // 身份只来自本次原事件；外层完整owner与队列事件必须同时一致。
        const bool sameSource = raw.pre.frozen.owner == owner && frozen.owner == owner &&
            frozen.event == event && event.backendInstanceId == owner.backendInstanceId &&
            post.completion.observedEvent == event && raw.pre.request.release.owner == owner &&
            post.completion.request == raw.pre.request;
        if (sameSource) {
            base.identity = {event.backendInstanceId, event.serial, frozen.thread.processInstanceId,
                frozen.pid, frozen.tid, frozen.processCreationTime, frozen.threadCreationTime};
            base.sourceEventObserved = (facts.instructionCompleted || facts.iterationObserved) && post.eventCode == 1 &&
                post.exceptionCode == 0x80000004u && post.ownSingleInstructionTrapVerified;
            // 此处的单步异常是原观察载体，不推导GS/CFG等保护失败。
            base.exceptionCode = StackValue<std::uint64_t>::Known(post.exceptionCode);
            base.firstChance = StackValue<bool>::Known(post.firstChance);
            if (frozen.registersComplete) {
                base.instructionPointer = StackValue<std::uint64_t>::Known(frozen.registers.ip);
                base.stackPointer = StackValue<std::uint64_t>::Known(frozen.registers.gpr[4]);
            }
            if (frozen.stack.stackLimit < frozen.stack.stackBase) {
                base.stackBase = StackValue<std::uint64_t>::Known(frozen.stack.stackBase);
                base.stackLimit = StackValue<std::uint64_t>::Known(frozen.stack.stackLimit);
                base.stackAllocationBase = StackValue<std::uint64_t>::Known(frozen.stack.allocationBase);
                base.rangeSource = "teb-at-native-single-step";
            }
        }
        if (sameSource && raw.vectorEffects) {
            base.vectorWrite = raw.vectorEffects;
            const auto& vector = raw.vectorEffects->result;
            if (vector.store) {
                base.vectorBefore = HexBytes(vector.store->before);
                base.vectorAfter = HexBytes(vector.store->after);
            }
        }
    }
    Evidence::JsonArray documents;
    const auto append = [&](const StackBehaviorEvidence& evidence) {
        auto analysis = AnalyzeStackBehavior(evidence);
        if (facts.gap != n::NativeStackGap::None)
            analysis.gaps.push_back("native-instruction-fact-gap/" + std::to_string(static_cast<unsigned>(facts.gap)));
        if (evidence.vectorWrite && evidence.vectorWrite->result.gap != n::NativeStackVectorWriteGap::None)
            analysis.gaps.push_back("native-vector-write-gap/" + std::to_string(static_cast<unsigned>(evidence.vectorWrite->result.gap)));
        documents.push_back(StackBehaviorDocument(evidence, analysis, database, workLimit));
    };
    for (const auto& write : facts.slotWrites) {
        auto evidence = base;
        const auto& frame = write.frame;
        // v2 由有序原帧账认证写时生命周期；本条完成后清退不抹去先前真实写。
        // v1 保留原解释，不能让旧档因新规则改变分析正文。
        const bool writeLifetime = facts.semanticVersion == 2 ?
            facts.instructionCompleted && write.frameAliveAtWrite && write.actualWriteObserved : facts.lifetimeContinuous;
        if (writeLifetime && write.event == event && frame.key.owner == owner &&
            facts.evidence && frame.key.thread == facts.evidence->post.frozen.thread) {
            StackSlotWriteEvidence slot;
            slot.stackInstanceId = frame.key.stackInstanceId;
            // 原CALL完成事件唯一标识本帧；同SP/同地址复用不会得到相同帧身份。
            slot.frameInstanceId = frame.key.callCompletedEvent.backendInstanceId + "/call/" +
                std::to_string(frame.key.callCompletedEvent.serial) + "/slot/" + std::to_string(frame.key.slotAddress);
            slot.regionVersion = frame.key.regionVersion;
            slot.slotAddress = frame.key.slotAddress;
            slot.slotBytes = frame.initialSlotBytes.size();
            slot.writeAddress = write.writeAddress;
            slot.writeBytes = write.writeBytes;
            slot.frameAliveAtWrite = write.frameAliveAtWrite;
            slot.actualWriteObserved = write.actualWriteObserved;
            evidence.slotWrite = std::move(slot);
        }
        append(evidence);
    }
    if (base.vectorWrite) {
        const auto& vector = base.vectorWrite->result;
        for (const auto& slot : vector.slots) {
            auto evidence = base;
            evidence.vectorSlot = slot;
            const auto& frame = slot.frame;
            if (facts.instructionCompleted && vector.store && vector.store->actualStoreCompleted &&
                vector.store->completedEvent == event && slot.gap == n::NativeStackVectorWriteGap::None &&
                slot.frameAliveAtWrite && frame.key.owner == owner &&
                frame.key.thread == facts.evidence->post.frozen.thread) {
                evidence.slotWrite = StackSlotWriteEvidence{frame.key.stackInstanceId,
                    frame.key.callCompletedEvent.backendInstanceId + "/call/" + std::to_string(frame.key.callCompletedEvent.serial) +
                        "/slot/" + std::to_string(frame.key.slotAddress), frame.key.regionVersion,
                    frame.key.slotAddress, frame.initialSlotBytes.size(), vector.store->address, vector.store->after.size(),
                    true, true};
            }
            append(evidence);
        }
    }
    if (analysisRevision >= NativeStackBehaviorAnalysisSse2) {
        for (const auto& write : facts.sse2SlotWrites) {
            auto evidence = base;
            const auto& frame = write.frame;
            // 完整16B原写及有序帧账提供交集；不将普通局部写或缺帧解释成返回槽破坏。
            if (facts.semanticVersion == 2 && facts.instructionCompleted && write.frameAliveAtWrite &&
                write.actualWriteObserved && write.overlapBytes && write.event == event &&
                frame.key.owner == owner && facts.evidence &&
                facts.evidence->pre.effectDecoderRevision == n::NativeStackEffectDecoderSse2Context &&
                frame.key.thread == facts.evidence->post.frozen.thread) {
                evidence.slotWrite = StackSlotWriteEvidence{frame.key.stackInstanceId,
                    frame.key.callCompletedEvent.backendInstanceId + "/call/" +
                        std::to_string(frame.key.callCompletedEvent.serial) + "/slot/" + std::to_string(frame.key.slotAddress),
                    frame.key.regionVersion, frame.key.slotAddress, frame.initialSlotBytes.size(),
                    write.writeAddress, write.after.size(), true, true};
            }
            append(evidence);
        }
    }
    if (facts.transfer) {
        auto evidence = base;
        const auto& actual = *facts.transfer;
        if (actual.completedEvent == event && facts.evidence && actual.fromEvent == facts.evidence->pre.frozen.event &&
            (actual.kind == n::NativeStackInstructionKind::Call || actual.kind == n::NativeStackInstructionKind::Ret)) {
            StackTransferEvidence transfer;
            transfer.fromIp = StackValue<std::uint64_t>::Known(actual.fromIp);
            transfer.toIp = StackValue<std::uint64_t>::Known(actual.toIp);
            transfer.mechanism = actual.kind == n::NativeStackInstructionKind::Call ? "amd64-call" : "amd64-ret";
            transfer.actualTransferObserved = actual.actualTransferObserved;
            transfer.differsFromCallReturn = actual.differsFromCallReturn; // 比较值来自原有序帧账，不能由当前内存补齐。
            const bool validation = actual.validation && actual.validation->event == event &&
                actual.validation->targetIp == actual.toIp && !actual.validation->source.empty() &&
                !actual.validation->recordId.empty() && actual.validation->validity == actual.targetValidity;
            transfer.targetValidityValidated = validation && actual.targetValidity == n::NativeStackTargetValidity::Valid;
            transfer.targetInvalidityValidated = validation && actual.targetValidity == n::NativeStackTargetValidity::Invalid;
            evidence.transfer = std::move(transfer);
        }
        append(evidence);
    }
    if (facts.evidence && facts.evidence->stringEffects &&
        (facts.instructionCompleted || facts.iterationObserved) && facts.lifetimeContinuous) {
        const auto& string = facts.evidence->stringEffects->result;
        if (string.gap == n::NativeStackStringGap::None &&
            (string.instructionCompleted || string.extent == n::NativeStackStringExtent::IterationObserved) && string.store &&
            facts.evidence->post.frozen.event == event && facts.evidence->post.frozen.owner == owner) {
            for (const auto& slot : string.intersections) {
                if (slot.gap != n::NativeStackStringGap::None || !slot.frameAliveAtWrite || slot.after.empty()) continue;
                auto evidence = base;
                const auto& frame = slot.frame;
                evidence.slotWrite = StackSlotWriteEvidence{frame.key.stackInstanceId,
                    frame.key.callCompletedEvent.backendInstanceId + "/call/" + std::to_string(frame.key.callCompletedEvent.serial) +
                    "/slot/" + std::to_string(frame.key.slotAddress), frame.key.regionVersion,
                    frame.key.slotAddress, 8, string.store->address, string.store->after.size(), true, true};
                append(evidence); // Existing ks.stack.slot-write.v1 consumes the original live frame intersection.
            }
        }
    }
    if (documents.empty()) append(base); // 无支持指令/无槽写仍保留本次来源和明确Unknown。
    if (analysisRevision >= NativeStackBehaviorAnalysisSlotContent)
        AppendNativeStackSlotContentBehaviors(owner, event, facts, database, workLimit, documents);
    return V::makeArray(std::move(documents));
}

StackBehaviorEvidence NativeStackBehaviorEvidence(
    const ks::cli::behavior_analysis::control::NativeControlResult& state, const native& event,
    unsigned contextRevision)
{
    StackBehaviorEvidence e;
    e.identity = {event.event.backendInstanceId, event.event.serial, state.processInstanceId,
        event.pid, event.tid, state.processCreationTime, event.exceptionThreadCreationTime.value_or(0)};
    e.sourceEventObserved = event.eventCode == 1 && event.exceptionCode.has_value() && event.pid == state.pid;
    e.exceptionCode = NumberValue(event.exceptionCode);
    e.exceptionFlags = NumberValue(event.exceptionFlags);
    e.exceptionAddress = NumberValue(event.exceptionAddress);
    if (event.exceptionFirstChance) e.firstChance = StackValue<bool>::Known(*event.exceptionFirstChance);
    e.parameterCount = NumberValue(event.exceptionParameterCount);
    e.parameters = event.exceptionInformation;
    const bool readQuality = contextRevision >= NativeExceptionContextReadQuality;
    // 地址原文与错误码均保留在外层原异常。失败/架构不匹配的寄存器不能参与派生判断或规则。
    const auto contextValue = [&](const auto& value) {
        return readQuality && event.exceptionContextError
            ? StackValue<std::uint64_t>{Quality::ReadFailed, 0}
            : NumberValue(value, event.exceptionContextError);
    };
    e.instructionPointer = contextValue(event.exceptionThreadInstructionPointer);
    e.stackPointer = contextValue(event.exceptionThreadStackPointer);
    // 两种采集器只在NT_TIB完整读回并校验后赋base/limit；随后allocation查询失败不否定原TIB值。
    if (!readQuality || event.exceptionStackBoundsAttempted) {
        e.stackBase = NumberValue(event.exceptionStackBase, event.exceptionStackBoundsError);
        e.stackLimit = NumberValue(event.exceptionStackLimit, event.exceptionStackBoundsError);
        e.stackAllocationBase = readQuality && event.exceptionStackBoundsError
            ? StackValue<std::uint64_t>{Quality::ReadFailed, 0}
            : NumberValue(event.exceptionStackAllocationBase);
    }
    if (e.stackBase.known() && e.stackLimit.known()) e.rangeSource = "teb-at-native-exception";
    // 同事件栈展开也依赖原架构上下文；失败上下文的历史原文不作为可用展开链。
    if (!readQuality || !event.exceptionContextError) e.stack = state.stack;
    return e;
}

// 从同一原owner快照取得事实，连同调用方冻结库交给三端共用正文；没有上下文时明确未知。
Evidence::JsonValue NativeStackBehaviorDocument(
    const ks::cli::behavior_analysis::control::NativeControlResult& state, const native& event,
    const StackBehaviorRuleDatabase* database, std::size_t workLimit)
{
    const auto evidence = NativeStackBehaviorEvidence(state, event); // 只借用该事件的原快照。
    return StackBehaviorDocument(evidence, AnalyzeStackBehavior(evidence), database, workLimit);
}

std::span<const FieldBinding> StackBehaviorFieldCatalog(unsigned fieldViewRevision) noexcept
{
    // Keep the two historical prefixes frozen when appending new catalog fields.
    const std::span<const FieldBinding> catalog(Catalog);
    if (fieldViewRevision == StackBehaviorFieldsLegacy) return catalog.first(22);
    if (fieldViewRevision == StackBehaviorFieldsVector) return catalog.first(29);
    return fieldViewRevision == StackBehaviorFieldsCurrent ? catalog : std::span<const FieldBinding>{};
}

// 输入同一事件的事实/分级，输出按ID排序的借用字段视图；调用方必须保持e/a存活且不变。
Evidence::JsonValue NativeSelectedStackBehaviorDocument(
    const ks::cli::behavior_analysis::control::NativeSelectedStackRecord& record,
    const StackBehaviorRuleDatabase* database, std::size_t workLimit)
{
    StackBehaviorEvidence evidence;
    evidence.source = "native-debug-owner-selected-stack";
    evidence.identity = {record.owner.backendInstanceId, record.event ? record.event->serial : 0,
        record.processInstanceId, record.pid, record.thread.tid, record.processCreation, record.thread.creationTime};
    evidence.sourceEventObserved = record.kind == "observed-write" && record.event && record.eventPid == record.pid &&
        record.eventTid == record.thread.tid && record.eventCode == 1 && record.exceptionCode == 0x80000004;
    evidence.selectedStack = std::make_shared<const ks::cli::behavior_analysis::control::NativeSelectedStackRecord>(record);
    if (record.registersKnown) {
        evidence.instructionPointer = StackValue<std::uint64_t>::Known(record.rip);
        evidence.stackPointer = StackValue<std::uint64_t>::Known(record.rsp);
    }
    // 物理栈界与语义对象存活独立；不用本行触发旧stack.snapshot边界候选。
    return StackBehaviorDocument(evidence, AnalyzeStackBehavior(evidence), database, workLimit);
}

std::vector<FieldSample> ProjectStackBehaviorFields(const StackBehaviorEvidence& e, const StackBehaviorAnalysis& a,
    unsigned fieldViewRevision)
{
    std::vector<FieldSample> fields; // 容量来自真实字段目录，不另设规则数或命中数门槛。
    fields.reserve(StackBehaviorFieldCatalog().size());
    const bool observed = e.sourceEventObserved && a.strongIdentity; // 弱身份和非原事件不发布known事实。
    const auto number = [&](std::string_view key, const StackValue<std::uint64_t>& value)
    {
        const auto quality = observed ? value.quality : Quality::NotCollected; // 保留读取失败等原质量。
        fields.push_back({key, quality, quality == Quality::Known
            ? decltype(FieldSample::value)(value.value) : decltype(FieldSample::value)(std::monostate{})});
    };
    const auto truth = [&](std::string_view key, Truth value)
    {
        const bool known = observed && value != Truth::Unknown; // 未采到不折叠为false。
        fields.push_back({key, known ? Quality::Known : Quality::NotCollected,
            known ? decltype(FieldSample::value)(value == Truth::True) : decltype(FieldSample::value)(std::monostate{})});
    };
    const auto text = [&](std::string_view key, std::string_view value, bool known)
    {
        fields.push_back({key, observed && known ? Quality::Known : Quality::NotCollected,
            observed && known ? decltype(FieldSample::value)(value) : decltype(FieldSample::value)(std::monostate{})});
    };

    // 异常数字和FAST_FAIL名称仅表示报告值，不提供保护失败、槽位写或实际转移证明。
    number("exception.code", e.exceptionCode);
    number("exception.flags", e.exceptionFlags);
    fields.push_back({"exception.firstChance", observed ? e.firstChance.quality : Quality::NotCollected,
        observed && e.firstChance.known() ? decltype(FieldSample::value)(e.firstChance.value)
            : decltype(FieldSample::value)(std::monostate{})});
    number("exception.fastFailSubcode", a.fastFailSubcode);
    text("exception.fastFailKind", a.fastFailKind, a.fastFailSubcode.known());
    const auto& context = a.exceptionContext;
    number("exception.faultAddress", context.faultAddress ? StackValue<std::uint64_t>::Known(*context.faultAddress) : StackValue<std::uint64_t>{});
    text("exception.accessKind", context.accessKind, context.faultAddress.has_value());
    truth("exception.ipMatchesAddress", context.ipMatchesExceptionAddress);
    truth("exception.continuationAccepted", context.continuationAccepted);
    truth("exception.sameThreadAfterContinuation", context.sameThreadAfterAcceptedContinuation);
    truth("exception.repeatedSecondChance", context.repeatedSecondChance);
    truth("stack.faultWithinCommittedRange", context.faultWithinCommittedStack);
    truth("stack.faultWithinAllocationEnvelope", context.faultWithinAllocationEnvelope);
    truth("stack.guardOutsideAllocationEnvelope", context.guardOutsideAllocationEnvelope);
    if (e.exceptionContext && e.exceptionContext->analysisRevision >= NativeExceptionContextStackBoundary) {
        truth("stack.spWithinAllocationEnvelope", context.spWithinAllocationEnvelope);
        truth("stack.spBelowCommitLimit", context.spBelowStackLimit);
        truth("stack.guardWithinAllocationEnvelope", context.guardWithinAllocationEnvelope);
        text("stack.boundaryAssessment", context.stackBoundaryAssessment,
            context.stackBoundaryAssessment != "unknown");
    }
    truth("mitigation.initialDepEnabled", context.initialDepEnabled);
    truth("mitigation.initialCfgEnabled", context.initialCfgEnabled);
    truth("mitigation.initialShadowStackEnabled", context.initialShadowStackEnabled);
    number("stack.observedSp", e.stackPointer);
    number("stack.observedIp", e.instructionPointer);
    number("stack.base", e.stackBase);
    number("stack.limit", e.stackLimit);

    // 只使用同事件事实分级，异常边界、展开递归线索与安全保护结论保持独立。
    truth("stack.exhaustion", a.exhaustion);
    truth("stack.outsideDeclaredRange", a.outsideDeclaredStack);
    truth("stack.guardPage", a.guardPage);
    truth("stack.recursivePattern", a.recursivePattern);
    truth("stack.protectionFailure", a.protectionFailure);
    truth("stack.returnSlotWrite", a.returnSlotWrite);
    truth("controlFlow.invalidTransfer", a.invalidTransfer);
    truth("controlFlow.returnAddressMismatch", a.returnAddressMismatch);
    fields.push_back({"stack.strongIdentity", Quality::Known, a.strongIdentity});
    text("stack.rangeSource", e.rangeSource, !e.rangeSource.empty());

    // 原生异常适配器当前不采这三类证明；仅独立验证的事实对象能令对应字段known。
    const bool protection = a.protectionFailure == Truth::True && e.protection.has_value(); // 已验证失败来源。
    text("mitigation.outcome", protection && e.protection->auditOnly ? "audit-violation" : "enforced", protection);
    truth("stack.slotWrite.actual", a.returnSlotWrite);
    text("controlFlow.actualOrCandidate", "actual", a.actualTransfer == Truth::True);
    const auto* vector = e.vectorWrite ? &e.vectorWrite->result : nullptr;
    const auto* store = vector && vector->store ? &*vector->store : nullptr;
    const bool vectorKnown = store && vector->gap == ks::cli::behavior_analysis::control::NativeStackVectorWriteGap::None &&
        store->actualStoreCompleted;
    truth("stack.vectorWrite.actual", vectorKnown ? Truth::True : Truth::Unknown);
    // Missing XSTATE/source is unknown; sourceVerified=false is retained in raw JSON,
    // but must not claim that the absent source was examined and disproven.
    truth("stack.vectorWrite.sourceVerified", vectorKnown && store->sourceVerified ? Truth::True : Truth::Unknown);
    number("stack.vectorWrite.address", vectorKnown ? StackValue<std::uint64_t>::Known(store->address) : StackValue<std::uint64_t>{});
    number("stack.vectorWrite.bytes", vectorKnown ? StackValue<std::uint64_t>::Known(store->after.size()) : StackValue<std::uint64_t>{});
    number("stack.vectorWrite.changedBytes", vectorKnown ? StackValue<std::uint64_t>::Known(store->changes.size()) : StackValue<std::uint64_t>{});
    text("stack.vectorWrite.before", e.vectorBefore, vectorKnown);
    text("stack.vectorWrite.after", e.vectorAfter, vectorKnown);
    // Only the new optional row extends field views. Legacy archived rule
    // evaluation sees its original field set and exact original JSON shape.
    if (e.slotContent) {
        const auto& c = *e.slotContent;
        const auto* slot = c.observation && c.index && *c.index < c.observation->slots.size() ?
            &c.observation->slots[*c.index] : nullptr;
        truth("stack.savedAddressContentChanged", a.savedAddressContentChanged);
        truth("stack.returnSlotContentChanged", a.returnSlotContentChanged);
        number("stack.slotContent.address", c.sourceBound && slot ?
            StackValue<std::uint64_t>::Known(slot->call.key.slotAddress) : StackValue<std::uint64_t>{});
        text("stack.slotContent.before", c.before, c.sourceBound && !c.before.empty());
        text("stack.slotContent.after", c.after, c.sourceBound && !c.after.empty());
        truth("stack.slotContent.lifetimeCertified", c.sourceBound && slot ?
            (slot->lifetimeCertified ? Truth::True : Truth::False) : Truth::Unknown);
    }
    if (e.selectedStack) {
        truth("stack.selected.constraintViolated", a.selectedStackConstraintViolated);
        number("stack.selected.address", StackValue<std::uint64_t>::Known(e.selectedStack->address));
        number("stack.selected.width", StackValue<std::uint64_t>::Known(e.selectedStack->width));
        truth("stack.selected.semanticObjectAlive", Truth::Unknown);
    }
    if (fieldViewRevision != StackBehaviorFieldsCurrent) {
        const auto catalog = StackBehaviorFieldCatalog(fieldViewRevision);
        if (catalog.empty()) throw std::invalid_argument("unsupported stack behavior field view revision");
        std::erase_if(fields, [&](const FieldSample& field) {
            return std::none_of(catalog.begin(), catalog.end(), [&](const FieldBinding& binding) {
                return binding.id == field.id;
            });
        });
    }
    std::sort(fields.begin(), fields.end(), [](const FieldSample& left, const FieldSample& right)
    {
        return left.id < right.id; // 共享PredicateInput要求ID严格递增，全部规则复用同一视图。
    });
    return fields;
}

} // namespace Ksword::BehaviorAnalysis::Detection
