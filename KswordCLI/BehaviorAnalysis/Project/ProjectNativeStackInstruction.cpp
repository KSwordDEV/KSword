#include "ProjectNativeStackInstruction.h"
#include "NativeProcessMitigationDocument.h"
#include "ProjectStorage.h"
#include "../Detection/StackBehaviorAnalysis.h"
#include "../../../shared/evidence/NativeStackInstructionReplay.h"

#include <limits>
#include <stdexcept>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace native = ks::cli::behavior_analysis::control;
namespace archive = ks::cli::behavior_analysis::archive;
using namespace ProjectStorage;
using V = Evidence::JsonValue;

// 输入完整原owner，输出同一历史身份对象；不从PID或当前选择生成键值。
V Owner(const native::OwnerIdentity& owner)
{
    return Object({{"sampleId", Text(owner.sampleId)}, {"sessionId", Text(owner.sessionId)},
        {"epoch", Text(owner.epoch)}, {"backendInstanceId", Text(owner.backendInstanceId)}});
}
// 仅接纳真实JSON bool，不把整数或字符串当作声明成立。
bool Flag(const V& value, std::string_view key, bool expected)
{
    bool actual = false;
    const auto* field = value.find(key);
    return field && field->tryGetBool(actual) && actual == expected;
}
// 核对原无符号DWORD，宽中间值只在通过范围检查后窄化。
bool Dword(const V& object, std::string_view key, std::uint32_t& out)
{
    std::uint64_t number = 0;
    const auto* value = object.find(key);
    if (!value || value->type() != Evidence::JsonType::UInt || !value->tryGetU64(number) || number > MAXDWORD) return false;
    out = static_cast<std::uint32_t>(number);
    return true;
}
// gap未采强身份保留null；已有身份仍必须是规范UUID。
bool NullableUuid(const V& object, std::string_view key, std::string& out)
{
    return IsNull(object, key) || GetUuid(object, key, out);
}
bool Same(const V& a, const V& b) { return Evidence::WriteJson(a) == Evidence::WriteJson(b); }

// 从归档originalRule重建原条件及三值结果，不读取当前规则包。
// 来源SHA仍是原记录声明；这里不把重新序列化的包冒充原文件字节。
bool ReadRules(const V& evaluation, Detection::StackBehaviorRuleDatabase& database, std::size_t& workLimit,
    unsigned fieldViewRevision)
{
    database.fieldViewRevision = fieldViewRevision;
    if (!Fields(evaluation, {"kind", "source", "load", "evaluation", "limitations", "rules", "matches"}) ||
        !IsString(evaluation, "kind", "stack-behavior-rule-evaluation-v1")) return false;
    const auto& source = *evaluation.find("source");
    const auto& load = *evaluation.find("load");
    const auto& state = *evaluation.find("evaluation");
    std::uint64_t limit = 0;
    if (!Fields(source, {"id", "sha256", "version", "schemaVersion", "expressionProfile"}) ||
        !IsString(source, "id", "ksword-stack-behavior") ||
        !IsString(source, "expressionProfile", Rules::PredicateExpressionProfile) ||
        !Fields(load, {"state", "error"}) || !GetString(load, "error", database.error) ||
        !IsString(load, "state", database.error.empty() ? "ready" : "unknown") ||
        !Fields(state, {"state", "error", "unknownRules", "budgetRules", "workLimitPerRule"}) ||
        !GetNumber(state, "workLimitPerRule", limit) || limit > Rules::MaxPredicateWork ||
        !evaluation.find("rules")->asArray() || !evaluation.find("matches")->asArray()) return false;
    workLimit = static_cast<std::size_t>(limit);
    if ((!IsNull(source, "sha256") && !GetHash(source, "sha256", database.sourceSha256)) ||
        (!IsNull(source, "version") && !GetString(source, "version", database.profile))) return false;
    if (!IsNull(source, "schemaVersion")) {
        const auto* schema = source.find("schemaVersion");
        if (schema->type() != Evidence::JsonType::UInt || !schema->tryGetU64(database.schemaVersion) || !database.schemaVersion) return false;
    }
    Evidence::JsonArray originals;
    for (const auto& row : *evaluation.find("rules")->asArray()) {
        const auto* original = row.find("originalRule");
        if (!original || !original->asObject()) return false;
        originals.push_back(*original);
    }
    const auto& limitations = *evaluation.find("limitations");
    database.document = Object({{"limitations", limitations}});
    if (!originals.empty() || database.error.empty()) {
        const auto package = Object({{"schemaVersion", V::makeUInt(1)},
            {"profile", Text(Detection::StackBehaviorAnalysisProfile)}, {"rules", V::makeArray(std::move(originals))},
            {"limitations", limitations.isNull() ? V::makeArray({}) : limitations}});
        const auto rebuilt = Detection::PrepareStackBehaviorRuleDatabase(Evidence::WriteJson(package), fieldViewRevision);
        if (!rebuilt || rebuilt->rules.size() != evaluation.find("rules")->asArray()->size() ||
            (database.error.empty() && (!rebuilt->error.empty() || database.sourceSha256.empty() ||
                database.profile != Detection::StackBehaviorAnalysisProfile || database.schemaVersion != 1))) return false;
        database.rules = rebuilt->rules;
    }
    return true;
}

// 全量重建每个槽写、独立转移或gap分析，原数组顺序/内容必须完全对应。
bool ValidAnalysis(const V& value, const native::NativeStackInstructionRecord& record, unsigned revision,
    unsigned fieldViewRevision)
{
    const auto* rows = value.asArray();
    if (!rows || rows->empty()) return false;
    const auto* evaluation = rows->front().find("ruleEvaluation");
    if (!evaluation) return false;
    // Untagged archives predate field-view versioning. Rebuild only the actual
    // published layouts, including preparation, budgets and every workUsed;
    // never infer a layout from a number or strip diagnostics before comparison.
    for (const auto layout : {Detection::StackBehaviorFieldsCurrent, Detection::StackBehaviorFieldsVector,
        Detection::StackBehaviorFieldsLegacy}) {
        if (fieldViewRevision && fieldViewRevision != layout) continue;
        Detection::StackBehaviorRuleDatabase database;
        std::size_t workLimit = 0;
        if (ReadRules(*evaluation, database, workLimit, layout) &&
            Same(value, Detection::NativeStackInstructionBehaviorDocument(record.owner, record.key.event,
                *record.facts, &database, workLimit, revision))) return true;
    }
    return false;
}

// 核对队列身份与原pre/post；gap-only只消费队列冻结身份，不假补当前现场。
bool ValidBinding(const native::NativeStackInstructionRecord& record)
{
    if (!record.facts || !IsUuid(record.owner.sampleId) || !IsUuid(record.owner.sessionId) || !IsUuid(record.owner.epoch) ||
        !IsUuid(record.owner.backendInstanceId) || !record.key.sequence || !record.key.event.serial ||
        record.key.event.backendInstanceId != record.owner.backendInstanceId ||
        (!record.key.requestId.empty() && !IsText(record.key.requestId, record.key.requestId.size())) ||
        (!record.thread.threadId.empty() && !IsUuid(record.thread.threadId)) ||
        (!record.thread.processInstanceId.empty() && !IsUuid(record.thread.processInstanceId))) return false;
    // 原记录允许只采到部分强身份；缺进程创建时间不能抹掉真实线程时间。
    if (record.threadCreationTime && record.processCreationTime && record.threadCreationTime < record.processCreationTime) return false;
    if (!record.facts->evidence) {
        return record.facts->gap != native::NativeStackGap::None && !record.facts->instructionCompleted &&
            !record.facts->iterationObserved && !record.facts->lifetimeContinuous && !record.facts->createdFrame && !record.facts->retiredFrame &&
            record.facts->slotWrites.empty() && !record.facts->transfer;
    }
    const auto& pre = record.facts->evidence->pre;
    const auto& post = record.facts->evidence->post;
    const auto matches = [&](const native::NativeStackFrozenFacts& frozen) {
        return frozen.owner == record.owner && frozen.pid == record.pid && frozen.tid == record.tid &&
            frozen.processCreationTime == record.processCreationTime && frozen.threadCreationTime == record.threadCreationTime &&
            frozen.thread == record.thread;
    };
    // 语义否定仍保留原输入；外层绑定实际post事件，不替原回执修正不匹配资料。
    return matches(pre.frozen) && matches(post.frozen) && post.frozen.event == record.key.event &&
        pre.request.release.owner == record.owner && pre.request.release.requestId == record.key.requestId &&
        pre.request.tid == record.tid;
}
} // namespace

// 只组合原记录、完整事实正文及全部分析；原始字节和每个写槽事实均不裁剪。
Evidence::JsonValue NativeStackInstructionRecordDocument(std::string_view projectId,
    const native::NativeStackInstructionRecord& record, const Detection::StackBehaviorRuleDatabase* database,
    const std::optional<Evidence::CapturedProcessImage>& image)
{
    if (!record.facts) return V::makeNull();
    const auto kind = record.facts->semanticVersion == 2 ? "native-stack-instruction-record-v2" : "native-stack-instruction-record-v1";
    const bool sse2Analysis = record.facts->semanticVersion == 2 && record.facts->evidence &&
        record.facts->evidence->pre.effectDecoderRevision == native::NativeStackEffectDecoderSse2Context;
    const bool slotContentAnalysis = record.facts->semanticVersion == 2 && bool(record.facts->slotObservation);
    const auto revision = slotContentAnalysis ? Detection::NativeStackBehaviorAnalysisSlotContent :
        sse2Analysis ? Detection::NativeStackBehaviorAnalysisSse2 : Detection::NativeStackBehaviorAnalysisLegacy;
    auto document = Object({{"kind", Text(kind)}, {"projectId", Text(projectId)},
        {"sampleId", Text(record.owner.sampleId)}, {"sessionId", Text(record.owner.sessionId)}, {"epoch", Text(record.owner.epoch)},
        {"source", Text("native-debug-owner")}, {"historical", V::makeBool(true)}, {"owner", Owner(record.owner)},
        {"target", Object({{"processInstanceId", record.thread.processInstanceId.empty() ? V::makeNull() : Text(record.thread.processInstanceId)},
            {"pid", V::makeUInt(record.pid)}, {"creationFileTime", Number(record.processCreationTime)},
            {"processImage", Evidence::CapturedProcessImageDocument(image)}})},
        {"thread", Object({{"threadId", record.thread.threadId.empty() ? V::makeNull() : Text(record.thread.threadId)},
            {"processInstanceId", record.thread.processInstanceId.empty() ? V::makeNull() : Text(record.thread.processInstanceId)},
            {"tid", V::makeUInt(record.tid)}, {"creationFileTime", Number(record.threadCreationTime)}})},
        {"event", Object({{"backendInstanceId", Text(record.key.event.backendInstanceId)}, {"serial", Number(record.key.event.serial)}})},
        {"recordSequence", Number(record.key.sequence)}, {"requestId", Text(record.key.requestId)},
        {"orderedReplayRequired", V::makeBool(true)},
        {"behaviorFieldViewRevision", V::makeUInt(Detection::StackBehaviorFieldsCurrent)},
        {"facts", Evidence::NativeStackInstructionDocument(*record.facts)},
        {"behaviorAnalysis", Detection::NativeStackInstructionBehaviorDocument(record.owner, record.key.event, *record.facts,
            database, Rules::MaxPredicateWork, revision)}});
    if (sse2Analysis || slotContentAnalysis) {
        auto fields = *document.asObject();
        fields.emplace_back("behaviorAnalysisRevision", V::makeUInt(revision));
        document = V::makeObject(std::move(fields));
    }
    return WithNativeProcessMitigations(document, record.processMitigations); // 原指令记录带初次绑定配置，不改帧或保护来源资格。
}

// 新类型显式分流，不能经旧执行/异常类型的门槛放宽字段。
bool IsNativeStackInstructionRecordDocument(const V& document)
{
    return IsString(document, "kind", "native-stack-instruction-record-v1") ||
        IsString(document, "kind", "native-stack-instruction-record-v2");
}

// 输入单段历史，输出格式/同源/派生分析一致性，不授予控制权或无前序的帧资格。
bool ValidateNativeStackInstructionRecordDocument(const V& document, std::string_view projectId, std::string_view sampleId)
{
    // 原单段校验不解码可调用对象；可选快照需先核对完整强身份及实际状态。
    if (document.find("processMitigations"))
    {
        return ValidateNativeProcessMitigationExtension(document) &&
            ValidateNativeStackInstructionRecordDocument(WithoutNativeProcessMitigations(document), projectId, sampleId);
    }
    unsigned analysisRevision = Detection::NativeStackBehaviorAnalysisLegacy;
    unsigned fieldViewRevision = 0; // Untagged historical record, not a current writer default.
    V originalFields = document;
    if (const auto* fieldView = document.find("behaviorFieldViewRevision")) {
        std::uint64_t number = 0;
        if (fieldView->type() != Evidence::JsonType::UInt || !fieldView->tryGetU64(number) ||
            number != Detection::StackBehaviorFieldsCurrent || !document.asObject()) return false;
        fieldViewRevision = static_cast<unsigned>(number);
        Evidence::JsonObject fields;
        bool found = false;
        for (const auto& field : *document.asObject()) {
            if (field.first != "behaviorFieldViewRevision") fields.push_back(field);
            else if (found) return false;
            else found = true;
        }
        originalFields = V::makeObject(std::move(fields));
    }
    if (const auto* revision = document.find("behaviorAnalysisRevision")) {
        std::uint64_t number = 0;
        if (revision->type() != Evidence::JsonType::UInt || !revision->tryGetU64(number) ||
            (number != Detection::NativeStackBehaviorAnalysisSse2 &&
             number != Detection::NativeStackBehaviorAnalysisSlotContent) || !document.asObject()) return false;
        analysisRevision = static_cast<unsigned>(number);
        Evidence::JsonObject fields;
        bool foundRevision = false;
        for (const auto& field : *originalFields.asObject()) {
            if (field.first != "behaviorAnalysisRevision") fields.push_back(field);
            else if (foundRevision) return false;
            else foundRevision = true;
        }
        originalFields = V::makeObject(std::move(fields));
    }
    if (!NativeSamplingScopeFields(originalFields, {"kind", "projectId", "sampleId", "sessionId", "epoch", "source", "historical", "owner",
        "target", "thread", "event", "recordSequence", "requestId", "orderedReplayRequired", "facts", "behaviorAnalysis"}) ||
        !IsNativeStackInstructionRecordDocument(document) || !IsString(document, "projectId", projectId) ||
        !IsString(document, "sampleId", sampleId) || !IsString(document, "source", "native-debug-owner") ||
        !Flag(document, "historical", true) || !Flag(document, "orderedReplayRequired", true)) return false;
    native::NativeStackInstructionRecord record;
    record.owner.sampleId = std::string(sampleId);
    if (!GetUuid(document, "sessionId", record.owner.sessionId) || !GetUuid(document, "epoch", record.owner.epoch)) return false;
    const auto& event = *document.find("event");
    const auto& target = *document.find("target");
    const auto& thread = *document.find("thread");
    if (!Fields(event, {"backendInstanceId", "serial"}) || !GetUuid(event, "backendInstanceId", record.owner.backendInstanceId) ||
        !GetNumber(event, "serial", record.key.event.serial) || !Same(*document.find("owner"), Owner(record.owner)) ||
        !Fields(target, {"processInstanceId", "pid", "creationFileTime", "processImage"}) ||
        !Fields(thread, {"processInstanceId", "threadId", "tid", "creationFileTime"}) ||
        !Dword(target, "pid", record.pid) || !Dword(thread, "tid", record.tid) ||
        !GetNumber(target, "creationFileTime", record.processCreationTime) ||
        !GetNumber(thread, "creationFileTime", record.threadCreationTime) ||
        !NullableUuid(thread, "threadId", record.thread.threadId) ||
        !NullableUuid(thread, "processInstanceId", record.thread.processInstanceId) ||
        !Same(*thread.find("processInstanceId"), *target.find("processInstanceId")) ||
        !GetNumber(document, "recordSequence", record.key.sequence) || !GetString(document, "requestId", record.key.requestId)) return false;
    record.key.event.backendInstanceId = record.owner.backendInstanceId;
    if (!IsNull(target, "processImage") && (!record.pid || !record.processCreationTime ||
        !Evidence::ReadCapturedProcessImage(*target.find("processImage"), record.pid, record.processCreationTime))) return false;
    // Decoder重建原拥有型值并核对无状态指令plan；有状态帧交外层逐段回放。
    auto facts = std::make_shared<native::NativeStackFactResult>();
    const auto& raw = *document.find("facts");
    if (!Evidence::DecodeNativeStackInstructionDocument(raw, *facts) ||
        !Same(raw, Evidence::NativeStackInstructionDocument(*facts))) return false;
    // 外层与事实必须属于同一版本；不允许 v1 壳携带新 effects 解释。
    if (!IsString(document, "kind", facts->semanticVersion == 2 ?
        "native-stack-instruction-record-v2" : "native-stack-instruction-record-v1")) {
        return false;
    }
    if (analysisRevision == Detection::NativeStackBehaviorAnalysisSse2 &&
        (facts->semanticVersion != 2 || !facts->evidence ||
            facts->evidence->pre.effectDecoderRevision != native::NativeStackEffectDecoderSse2Context)) return false;
    record.facts = std::move(facts);
    if (analysisRevision == Detection::NativeStackBehaviorAnalysisSlotContent &&
        (record.facts->semanticVersion != 2 || !record.facts->slotObservation)) return false;
    return ValidBinding(record) && ValidAnalysis(*document.find("behaviorAnalysis"), record, analysisRevision, fieldViewRevision);
}

// coverage来自同一原owner水位；正常Unknown gap不等于漏采。
Evidence::JsonValue NativeStackInstructionCoverageDocument(const native::NativeStackInstructionCoverageSnapshot& snapshot)
{
    const auto& c = snapshot.coverage;
    return Object({{"owner", Owner(snapshot.owner)}, {"pendingRecords", Number(snapshot.pendingRecords)},
        {"retired", V::makeBool(snapshot.retired)}, {"observedRecords", Number(c.observedRecords)},
        {"queuedRecords", Number(c.queuedRecords)}, {"acknowledgedRecords", Number(c.acknowledgedRecords)},
        {"missingRecords", Number(c.missingRecords)}, {"firstMissingEvent", Number(c.firstMissingEvent)},
        {"firstError", Number(c.firstError)}, {"counterOverflow", V::makeBool(c.counterOverflow)}});
}

struct ProjectNativeStackInstructionAppend::State {
    const ProjectDocument* project = nullptr; // 原调用方唯一writer，跨writer移用必须拒绝。
    std::string projectId, sampleId, text; // 准备时冻结的项目/采样及完整正文。
    std::uint64_t ordinal = 0; // 同raw-native流水原段号，重试不另占一段。
    std::optional<std::uint64_t> previous; // 同lane原成功末序号。
    bool attempted = false; // 是否实际进入底层写入，已有文件本身不能提供刷盘证明。
    ProjectNativeExecutionReceipt receipt; // 本事务实际written/flushed/verified，失败后保留。
    std::shared_ptr<const Evidence::JsonValue> document;
};
ProjectNativeStackInstructionAppend::ProjectNativeStackInstructionAppend() = default;
ProjectNativeStackInstructionAppend::~ProjectNativeStackInstructionAppend() = default;
ProjectNativeStackInstructionAppend::ProjectNativeStackInstructionAppend(ProjectNativeStackInstructionAppend&&) noexcept = default;
ProjectNativeStackInstructionAppend& ProjectNativeStackInstructionAppend::operator=(ProjectNativeStackInstructionAppend&&) noexcept = default;
bool ProjectNativeStackInstructionAppend::Prepared() const noexcept { return state_ != nullptr; }
bool ProjectNativeStackInstructionAppend::Verified() const noexcept { return state_ && state_->receipt.verified; }
std::shared_ptr<const Evidence::JsonValue> ProjectNativeStackInstructionAppend::VerifiedDocument() const noexcept
{
    return Verified() ? state_->document : nullptr;
}

// 准备先完成所有身份、正文、规则和真实sample检查，再原子交付事务。
ProjectResult PrepareNativeStackInstructionAppend(const ProjectDocument& project, std::uint64_t ordinal,
    std::optional<std::uint64_t> previous, const native::NativeStackInstructionRecord& record,
    ProjectNativeStackInstructionAppend& transaction, const Detection::StackBehaviorRuleDatabase* database,
    const std::optional<Evidence::CapturedProcessImage>& image)
{
    if (transaction.Prepared()) return Failure(ProjectError::InvalidArgument, "nativeStackTransactionAlreadyPrepared");
    const auto* info = project.Info();
    if (!info) return Failure(ProjectError::NotOpen, "project");
    if (info->access != ProjectAccess::ReadWrite) return Failure(ProjectError::ReadOnly, "project");
    if (!ordinal || !previous || *previous == UINT64_MAX || (ordinal == 1 ? *previous != 0 : *previous == 0))
        return Failure(ProjectError::InvalidArgument, "nativeStackTransactionIdentity");
    try {
        if (!ValidBinding(record)) return Failure(ProjectError::InvalidArgument, "nativeStackRecordIdentity");
        auto staged = std::make_unique<ProjectNativeStackInstructionAppend::State>();
        staged->project = &project;
        staged->projectId = info->projectId;
        staged->sampleId = record.owner.sampleId;
        staged->ordinal = ordinal;
        staged->previous = previous;
        auto document = WithNativeSamplingScope(
            NativeStackInstructionRecordDocument(info->projectId, record, database, image), project.FrozenSamplingEnvironment());
        if (!ValidateNativeStackInstructionRecordDocument(document, info->projectId, staged->sampleId))
            return Failure(ProjectError::InvalidArgument, "nativeStackMetadata");
        SampleRecord sample;
        if (const auto status = project.ReadSample(staged->sampleId, sample); !status) return status;
        staged->text = Evidence::WriteJson(document);
        staged->document = std::make_shared<const Evidence::JsonValue>(std::move(document));
        staged->receipt.ordinal = ordinal;
        transaction.state_ = std::move(staged);
        return {};
    } catch (const std::bad_alloc&) { return Failure(ProjectError::LimitExceeded, "nativeStackPrepareAllocation", ERROR_NOT_ENOUGH_MEMORY); }
    catch (const std::length_error&) { return Failure(ProjectError::LimitExceeded, "nativeStackPrepareCapacity", ERROR_NOT_ENOUGH_MEMORY); }
    catch (const std::invalid_argument&) { return Failure(ProjectError::InvalidArgument, "nativeStackRawFacts"); }
}

// 反复提交同一事务，只有本事务刷盘证明与生产读回的原文/SHA/端点齐备才成功。
ProjectResult WriteNativeStackInstruction(ProjectDocument& project, ProjectNativeStackInstructionAppend& transaction,
    ProjectNativeExecutionReceipt& out)
{
    out = {};
    auto* state = transaction.state_.get();
    const auto* info = project.Info();
    if (!state || !info || state->project != &project || state->projectId != info->projectId)
        return Failure(ProjectError::InvalidArgument, "nativeStackTransactionProject");
    if (info->access != ProjectAccess::ReadWrite) return Failure(ProjectError::ReadOnly, "project");
    out = state->receipt;
    if (state->receipt.verified) return {};
    try {
        // 先查同段原文件；不存在才CREATE_NEW，坏尾或冲突绝不跳段覆盖。
        ArchivedNativeExecution checked;
        auto read = ReadNativeExecution(project, state->sampleId, state->ordinal, state->previous, checked);
        if (!read && read.error == ProjectError::NotFound) {
            if (state->receipt.raw.written || state->receipt.raw.flushed)
                return Failure(ProjectError::RecoveryRequired, "nativeStackWrittenSegmentMissing");
            std::optional<archive::RawEvidenceReceipt> rejected;
            const auto append = [&](archive::RawEvidenceArchive& writer) -> ProjectResult {
                const archive::RawEvidenceInput row{state->text, {}};
                const auto written = writer.Append(std::span(&row, 1));
                if (written.result.status == archive::SegmentWriteStatus::Ok) return {};
                rejected = written;
                return Failure(written.result.status == archive::SegmentWriteStatus::IoError ? ProjectError::IoError :
                    ProjectError::LimitExceeded, "nativeStackWrite", written.result.error.win32Error);
            };
            const ProjectRawEvidenceWrite request{state->projectId, state->sampleId, state->ordinal, state->previous,
                append, ProjectEvidenceLane::NativeExecution};
            state->attempted = true;
            const auto written = project.WriteRawEvidenceSegment(request, state->receipt.raw);
            if (rejected) {
                state->receipt.raw.inputIssue = rejected->inputIssue;
                state->receipt.raw.rejectedInput = rejected->rejectedInput;
                state->receipt.raw.result = rejected->result;
            }
            out = state->receipt;
            if (!written) return written;
            read = ReadNativeExecution(project, state->sampleId, state->ordinal, state->previous, checked);
        }
        if (!read) return read;
        if (Evidence::WriteJson(checked.document) != state->text)
            return Failure(ProjectError::RecoveryRequired, "nativeStackExistingConflict");
        if (!state->attempted || !state->receipt.raw.flushed || !state->receipt.raw.written)
            return Failure(ProjectError::RecoveryRequired, "nativeStackFlushUnconfirmed");
        // readback必须是全部真实写入且已经刷盘的同一末端，不能只认文件存在。
        const auto& flushed = *state->receipt.raw.flushed;
        const auto& written = *state->receipt.raw.written;
        if (checked.end.byteOffset != flushed.byteOffset || checked.end.blockOrdinal != flushed.blockOrdinal ||
            checked.end.lastSequence != flushed.lastSequence || written.byteOffset != flushed.byteOffset ||
            written.blockOrdinal != flushed.blockOrdinal || written.lastSequence != flushed.lastSequence || !IsHash(checked.sha256))
            return Failure(ProjectError::RecoveryRequired, "nativeStackWrittenBytes");
        state->receipt.sha256 = std::move(checked.sha256);
        state->receipt.verified = true;
        out = state->receipt;
        return {};
    } catch (const std::bad_alloc&) { return Failure(ProjectError::LimitExceeded, "nativeStackAppendAllocation", ERROR_NOT_ENOUGH_MEMORY); }
    catch (const std::length_error&) { return Failure(ProjectError::LimitExceeded, "nativeStackAppendCapacity", ERROR_NOT_ENOUGH_MEMORY); }
}
} // namespace Ksword::BehaviorAnalysis
