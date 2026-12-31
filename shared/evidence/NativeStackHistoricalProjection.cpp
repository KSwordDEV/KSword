#include "NativeStackHistoricalProjection.h"
#include "../../KswordCLI/BehaviorAnalysis/Project/ProjectStorage.h"
#include "../../KswordCLI/BehaviorAnalysis/Project/ProjectNativeStackInstruction.h"
#include "../../KswordCLI/BehaviorAnalysis/Detection/StackBehaviorAnalysis.h"

#include <algorithm>

namespace Ksword::Evidence {
namespace {
namespace n = ks::cli::behavior_analysis::control;
namespace storage = BehaviorAnalysis::ProjectStorage;
using V = JsonValue;

// 借用单段已验证字段构建完整owner和事件，不从其它事件回填缺失身份。
bool Source(const V& document, n::OwnerIdentity& owner, n::NativeEventKey& event)
{
    const auto* key = document.find("event"); // 原记录事件，不是当前现场停点。
    const bool found = storage::GetString(document, "sampleId", owner.sampleId) &&
        storage::GetString(document, "sessionId", owner.sessionId) &&
        storage::GetString(document, "epoch", owner.epoch) && key &&
        storage::GetString(*key, "backendInstanceId", event.backendInstanceId) &&
        storage::GetNumber(*key, "serial", event.serial) && event.serial;
    owner.backendInstanceId = event.backendInstanceId;
    return found && !owner.backendInstanceId.empty();
}

// execution与stack属于同一次单步完成时，完整事件/强线程/IP/SP须一致。
// 此比较只识别重复投影，不生成新的CPU事实；其余边界仍交纯module清退。
std::optional<NativeStackHistoricalCompletion> ReadCompletion(const V& document)
{
    if (!BehaviorAnalysis::IsNativeExecutionDocument(document) ||
        !storage::IsString(document, "observation", "instruction-completed"))
    {
        return {};
    }
    const auto* thread = document.find("thread"); // execution中的强线程。
    const auto* event = document.find("event"); // execution中的原事件。
    const auto* target = document.find("target"); // execution中的强进程。
    const auto* registers = document.find("registers"); // 完成时实际采到的寄存器。
    const auto* values = registers ? registers->find("values") : nullptr;
    const auto* pid = target ? target->find("pid") : nullptr; // execution serializer保存UInt；不是stack frozen中的十进制字符串。
    const auto* tid = thread ? thread->find("tid") : nullptr; // 原执行线程编号只接受UInt形状及非零32位范围。
    NativeStackHistoricalCompletion key; // 只复制核对重复step所需的原始字段。
    if (!thread || !event || !target || !values ||
        !storage::GetString(*event, "backendInstanceId", key.event.backendInstanceId) ||
        !storage::GetNumber(*event, "serial", key.event.serial) ||
        !storage::GetString(*thread, "processInstanceId", key.thread.processInstanceId) ||
        !storage::GetString(*thread, "threadId", key.thread.threadId) ||
        !pid || pid->type() != JsonType::UInt || !pid->tryGetU64(key.pid) || !key.pid || key.pid > UINT32_MAX ||
        !tid || tid->type() != JsonType::UInt || !tid->tryGetU64(key.tid) || !key.tid || key.tid > UINT32_MAX ||
        !storage::GetNumber(*target, "creationFileTime", key.processCreationTime) ||
        !storage::GetNumber(*thread, "creationFileTime", key.threadCreationTime) ||
        !storage::GetNumber(document, "instructionAddress", key.startIp) ||
        !storage::GetNumber(document, "nextInstructionAddress", key.endIp) ||
        !storage::GetNumber(*values, "rsp", key.sp))
    {
        return {};
    }
    return key;
}

// 从已严格解码的原pre/post提取同一最小身份，不序列化或再次解析JSON。
std::optional<NativeStackHistoricalCompletion> ReadStackCompletion(const V* evidence)
{
    const auto* pre = evidence ? evidence->find("pre") : nullptr; // 原指令开始快照。
    const auto* post = evidence ? evidence->find("post") : nullptr; // 原指令完成快照。
    const auto* before = pre ? pre->find("frozen") : nullptr;
    const auto* after = post ? post->find("frozen") : nullptr;
    const auto* event = after ? after->find("event") : nullptr;
    const auto* thread = after ? after->find("thread") : nullptr;
    if (!before || !after || !event || !thread)
    {
        return {};
    }
    NativeStackHistoricalCompletion key; // 与execution身份逐值比较，不只按事件号放行。
    if (!storage::GetString(*event, "backendInstanceId", key.event.backendInstanceId) ||
        !storage::GetNumber(*event, "serial", key.event.serial) ||
        !storage::GetString(*thread, "processInstanceId", key.thread.processInstanceId) ||
        !storage::GetString(*thread, "threadId", key.thread.threadId) ||
        !storage::GetNumber(*after, "pid", key.pid) || !storage::GetNumber(*after, "tid", key.tid) ||
        !storage::GetNumber(*after, "processCreationTime", key.processCreationTime) ||
        !storage::GetNumber(*after, "threadCreationTime", key.threadCreationTime))
    {
        return {};
    }
    const auto* registers = before->find("registers"); // 开始IP必须是同一条指令。
    if (!registers || !storage::GetNumber(*registers, "ip", key.startIp)) return {};
    registers = after->find("registers"); // 完成IP使用nextInstructionAddress，不能借旧instructionAddress。
    if (!registers || !storage::GetNumber(*registers, "ip", key.endIp)) return {};
    const auto* gpr = registers->find("gpr"); // AMD64编码顺序第4项为RSP。
    const auto* array = gpr ? gpr->asArray() : nullptr;
    if (!array || array->size() != 16 || !(*array)[4].tryGetU64(key.sp)) return {};
    return key;
}

// readback与不可变native原文分开：Unknown从不发布可用行为分析或肯定槽写。
V Readback(std::string_view status, std::string_view reason, bool ordered,
    const V* analysis = nullptr)
{
    return V::makeObject({
        {"state", V::makeString(std::string(status))},
        {"reason", V::makeString(std::string(reason))},
        {"orderedReplayRequired", V::makeBool(ordered)},
        {"derivedFactsVerified", V::makeBool(status == "verified")},
        {"behaviorAnalysisAvailable", V::makeBool(status == "verified" && analysis != nullptr)}
    });
}
} // namespace

// 只标记单段来源和待回放状态；严格解码/规范对照属于原ReadNativeExecution。
JsonValue NativeStackSingleSegmentReadback(const V& document)
{
    if (!BehaviorAnalysis::IsNativeStackInstructionRecordDocument(document) && !BehaviorAnalysis::IsNativeSelectedStackDocument(document) &&
        !BehaviorAnalysis::IsNativeSelectedStackEvidenceDocument(document))
    {
        return {};
    }
    return Readback("unknown", "ordered-prefix-required", true);
}

// 外部源身份失效时清除全部帧和水位，不保留来自旧项目的任何回放资格。
void NativeStackHistoricalProjection::Reset() noexcept
{
    owners_.clear();
    ordinal_ = 0;
    completePrefix_ = true;
}

// 每个已验证段只消费一次；原始正文和原SHA保持不变，输出独立的验证投影。
bool NativeStackHistoricalProjection::Consume(const BehaviorAnalysis::ArchivedNativeExecution& record,
    std::uint64_t ordinal, V& readback,
    const BehaviorAnalysis::Detection::StackBehaviorRuleDatabase* currentRules)
{
    readback = {};
    const bool contiguous = ordinal_ != UINT64_MAX && ordinal == ordinal_ + 1;
    if (!contiguous)
    {
        completePrefix_ = false;
        for (auto& [key, state] : owners_)
        {
            state.replay.Invalidate(n::NativeStackGap::IntervalBroken);
            state.unknownPrefix = true;
        }
    }
    ordinal_ = ordinal;
    const auto& document = record.document; // 已通过单段读取器的规范原文。
    if (BehaviorAnalysis::IsNativeSelectedStackEvidenceDocument(document)) {
        n::NativeSelectedStackEvidence evidence;
        if (!BehaviorAnalysis::ReadNativeSelectedStackEvidenceDocument(document, evidence)) return false;
        const auto& a = evidence.anchor;
        auto& state = owners_[OwnerKey{a.owner.sampleId, a.owner.sessionId, a.owner.epoch, a.owner.backendInstanceId}];
        const auto reject = [&]() { readback = Readback("rejected", "selected-stack-evidence-conflict", true); return false; };
        if (!completePrefix_) { readback = Readback("unknown", "selected-stack-complete-prefix-required", true); return true; }
        const auto source = state.selectedSources.find(a.sequence);
        if (source == state.selectedSources.end() || evidence.sequence != state.selectedEvidenceSequence + 1 ||
            evidence.tick < state.selectedEvidenceTick || source->second.ordinal >= ordinal) return reject();
        std::string project;
        if (!storage::GetString(document, "projectId", project) ||
            WriteJson(BehaviorAnalysis::NativeSelectedStackDocument(project, source->second.record)) !=
                WriteJson(BehaviorAnalysis::NativeSelectedStackDocument(project, a))) return reject();
        if (evidence.recovery) {
            if (state.selectedCleanupComplete) return reject();
            const auto& r = *evidence.recovery;
            const auto key = std::pair{r.thread.tid, r.thread.creationTime};
            const auto prior = state.selectedRecovery.find(key);
            if (prior != state.selectedRecovery.end()) {
                if (!prior->second.slotRemaining || r.thread.identity != prior->second.thread.identity ||
                    r.backup != prior->second.backup || r.suspendIncrements < prior->second.suspendIncrements ||
                    r.suspendReleases < prior->second.suspendReleases ||
                    r.suspendOwnedBefore != prior->second.suspendOwnedAfter) return reject();
            }
            state.selectedRecovery[key] = r;
        } else if (evidence.ack) {
            const auto& location = evidence.ack->location;
            if (location.ordinal != source->second.ordinal || location.sha256 != source->second.sha256 ||
                location.byteOffset != source->second.end.byteOffset || location.blockOrdinal != source->second.end.blockOrdinal ||
                location.lastSequence != source->second.end.lastSequence ||
                !state.selectedAcks.emplace(std::pair{a.sequence, evidence.ack->accepted}, location).second) return reject();
            if (!evidence.ack->accepted && state.selectedAcks.contains({a.sequence, true})) return reject();
        } else {
            if (!state.selectedStackRetired || state.selectedCleanupComplete || evidence.cleanupComplete != true) return reject();
            for (const auto& [key, r] : state.selectedRecovery) {
                (void)key;
                if (r.slotRemaining || r.suspendOwnedAfter || r.error) return reject();
            }
            if (a.sequence > 1 && !state.selectedRecovery.contains({a.thread.tid, a.thread.creationTime})) return reject();
            state.selectedCleanupComplete = true;
        }
        state.selectedEvidenceSequence = evidence.sequence; state.selectedEvidenceTick = evidence.tick;
        readback = Readback("verified", "selected-stack-original-recovery-and-exact-ack", true);
        return true;
    }
    if (BehaviorAnalysis::IsNativeSelectedStackDocument(document)) {
        n::NativeSelectedStackRecord selected;
        if (!BehaviorAnalysis::ReadNativeSelectedStackDocument(document, selected)) return false;
        const auto& identity = selected.owner;
        auto& state = owners_[OwnerKey{identity.sampleId, identity.sessionId, identity.epoch, identity.backendInstanceId}];
        state.replay.Invalidate(n::NativeStackGap::IntervalBroken); // 物理watch不复活旧CALL认证。
        state.completed.reset(); state.pending.reset();
        const auto reject = [&]() { readback = Readback("rejected", "selected-stack-lifecycle-conflict", true); return false; };
        if (!completePrefix_) { readback = Readback("unknown", "selected-stack-complete-prefix-required", true); return true; }
        if (!state.selectedStack) {
            if (selected.sequence != 1 || selected.kind == "observed-write") return reject();
        } else {
            const auto& previous = *state.selectedStack;
            if (state.selectedStackRetired || previous.sequence == UINT64_MAX || selected.sequence != previous.sequence + 1 ||
                selected.kind == "register" || selected.owner != previous.owner || selected.leaseId != previous.leaseId ||
                selected.declaration != previous.declaration || selected.pid != previous.pid || selected.processCreation != previous.processCreation ||
                selected.thread.tid != previous.thread.tid || selected.thread.creationTime != previous.thread.creationTime ||
                selected.thread.identity != previous.thread.identity || selected.processInstanceId != previous.processInstanceId ||
                 selected.bindingRequestId != previous.bindingRequestId || selected.address != previous.address || selected.width != previous.width ||
                 selected.enrolledAfterStop != previous.enrolledAfterStop ||
                selected.mappingGeneration != previous.mappingGeneration || selected.baseline != previous.baseline ||
                selected.registeredTick != previous.registeredTick || selected.deadlineTick != previous.deadlineTick ||
                selected.stackBase != previous.stackBase || selected.stackLimit != previous.stackLimit ||
                selected.stackAllocation != previous.stackAllocation || selected.observedTick < previous.observedTick ||
                (selected.event && previous.event && selected.event->serial < previous.event->serial) ||
                (selected.kind == "observed-write" && previous.event && selected.event && selected.event->serial <= previous.event->serial) ||
                (selected.kind == "observed-write" && selected.before !=
                    (previous.kind == "observed-write" && previous.readSucceeded ? previous.after : previous.baseline))) return reject();
        }
        state.selectedStackRetired = selected.kind == "retire";
        state.selectedStack = std::move(selected);
        if (!state.selectedSources.emplace(state.selectedStack->sequence,
            OwnerState::SelectedSource{*state.selectedStack, ordinal, record.sha256, record.end}).second) return reject();
        const bool registered = state.selectedStack->kind == "register" || state.selectedStack->sequence > 1;
        const bool verified = registered && !state.selectedStack->streamLoss;
        readback = Readback(verified ? "verified" : "unknown",
            state.selectedStack->streamLoss ? "selected-stack-stream-loss" :
                registered ? "selected-stack-declaration-and-original-events" : "selected-stack-registration-not-completed",
            true, document.find("analysis"));
        if (verified) {
            auto fields = *readback.asObject();
            fields.emplace_back("selectedStackBehavior", BehaviorAnalysis::Detection::NativeSelectedStackBehaviorDocument(*state.selectedStack, currentRules));
            readback = V::makeObject(std::move(fields));
        }
        return true;
    }
    n::OwnerIdentity owner; // 当前记录所属完整owner。
    n::NativeEventKey event; // 原始事件，绝不按相同PID归并。
    if (!Source(document, owner, event))
    {
        // 不能定位owner的旧类型也不能替所有owner证明连续；保守清退现有状态。
        for (auto& [key, state] : owners_)
        {
            state.replay.Invalidate(n::NativeStackGap::IntervalBroken);
            state.completed.reset();
            state.pending.reset();
            state.pendingConflict = false;
        }
        return true;
    }
    const OwnerKey key{owner.sampleId, owner.sessionId, owner.epoch, owner.backendInstanceId};
    auto& state = owners_[key]; // 每个完整owner独享Replay和队列水位。
    if (!BehaviorAnalysis::IsNativeStackInstructionRecordDocument(document))
    {
        const auto completion = ReadCompletion(document); // 仅复制最小强身份，不持有原JSON。
        if (completion && state.completed == completion)
        {
            return true;
        }
        if (BehaviorAnalysis::IsNativeExecutionDocument(document) &&
            storage::IsString(document, "observation", "instruction-completed"))
        {
            // writer可能先写execution再写本次stack；等stack原post到达再判同一步。
            if (!completion || (state.pending && state.pending != completion))
            {
                state.pendingConflict = true;
            }
            state.pending = completion;
        }
        else
        {
            // 首次执行/异常/页写等边界没有跨越执行区间证明，沿纯模块清退。
            // 若它是下一条stack原pre事件，后续可从此边界开始证明新CALL。
            state.replay.Invalidate(n::NativeStackGap::IntervalBroken);
            state.completed.reset();
            state.pending.reset();
            state.pendingConflict = false;
        }
        return true;
    }
    const auto* facts = document.find("facts"); // 完整原始pre/post与派生结果。
    const auto* analysis = document.find("behaviorAnalysis"); // 单段规范对照通过的原数组。
    std::uint64_t sequence = 0; // stack队列原序号，不用raw段号代替。
    if (!facts || !analysis || !analysis->asArray() ||
        !storage::GetNumber(document, "recordSequence", sequence) || !sequence)
    {
        state.replay.Invalidate(n::NativeStackGap::IntervalBroken);
        readback = Readback("rejected", "native-stack-history-shape", true);
        return false;
    }
    if ((state.sequence && (state.sequence == UINT64_MAX || sequence != state.sequence + 1)) ||
        (!state.sequence && sequence != 1))
    {
        state.replay.Invalidate(n::NativeStackGap::IntervalBroken);
        state.unknownPrefix = true;
    }
    state.sequence = sequence;
    if (event.serial < state.eventSerial)
    {
        state.replay.Invalidate(n::NativeStackGap::IntervalBroken);
        readback = Readback("rejected", "native-stack-history-event-order", true);
        return false;
    }
    const auto* evidence = facts->find("evidence"); // 原始pre/post，仅用于消除同一步重复边界。
    if (evidence && !evidence->isNull())
    {
        const auto* pre = evidence->find("pre"); // 不借下一条记录的身份弥补当前缺失。
        const auto* frozen = pre ? pre->find("frozen") : nullptr;
        const auto* before = frozen ? frozen->find("event") : nullptr;
        std::uint64_t serial = 0; // 同owner已核验起始事件的高水位。
        if (!before || !storage::GetNumber(*before, "serial", serial) || serial < state.eventSerial)
        {
            state.replay.Invalidate(n::NativeStackGap::IntervalBroken);
            readback = Readback("rejected", "native-stack-history-event-order", true);
            return false;
        }
    }
    state.eventSerial = (std::max)(state.eventSerial, event.serial);
    const auto completion = ReadStackCompletion(evidence); // 前后两种writer顺序都使用相同身份核对。
    if (state.pendingConflict || (state.pending && state.pending != completion))
    {
        state.replay.Invalidate(n::NativeStackGap::IntervalBroken);
    }
    state.pending.reset();
    state.pendingConflict = false;
    if (!completePrefix_ || state.unknownPrefix)
    {
        readback = Readback("unknown", "native-stack-history-prefix-missing", true);
        return true;
    }
    n::NativeStackFactResult replayed; // 唯一可用于肯定派生的重新计算结果。
    const auto status = state.replay.Observe(*facts, replayed);
    if (status == NativeStackReplayStatus::Rejected)
    {
        readback = Readback("rejected", state.replay.LastError(), true);
        return false;
    }
    if (status == NativeStackReplayStatus::Unknown)
    {
        state.completed.reset();
        readback = Readback("unknown", state.replay.LastError(), false);
        return true;
    }
    state.completed = replayed.instructionCompleted ? completion : std::nullopt;
    readback = Readback("verified", "", false, analysis);
    if (currentRules)
    {
        // 只对本次从空帧有序重放核验的事实重新求值；原正文及采集时规则结果保持不变。
        auto fields = *readback.asObject();
        fields.emplace_back("currentBehaviorAnalysis", BehaviorAnalysis::Detection::NativeStackInstructionBehaviorDocument(
            owner, event, replayed, currentRules, BehaviorAnalysis::Rules::MaxPredicateWork,
            BehaviorAnalysis::Detection::NativeStackBehaviorAnalysisSlotContent));
        readback = V::makeObject(std::move(fields));
    }
    return true;
}

} // namespace Ksword::Evidence
