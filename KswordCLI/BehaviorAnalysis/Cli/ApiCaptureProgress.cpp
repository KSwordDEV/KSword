#include "ApiCaptureProgress.h"
#include "ApiCaptureProgressProjection.h"
#include "../Rules/ProcessMitigationRules.h"
#include "../Detection/ArchivedEvidenceGraph.h"
#include "../Project/ProjectNetworkEvidence.h"
#include "../Rules/SandboxEventProjection.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <utility>

namespace ks::cli::behavior_analysis {
namespace {
using Value = Ksword::Evidence::JsonValue;
using namespace Ksword::BehaviorAnalysis;

// 64位序号与计数使用十进制字符串，JSON消费者不会因双精度数值丢失低位。
Value Number(std::uint64_t value)
{
    return Value::makeString(std::to_string(value));
}

// 输入累计规则回执，输出最近命中的原坐标与原释义；本段无命中不把旧命中改挂到新段。
Value RuleMatch(std::uint64_t segment, const Rules::ApiPresetMatch& match)
{
    const auto behavior = match.behavior ? Value::makeObject({
        {"ruleId", Value::makeString(match.behavior->ruleId)},
        {"evidence", Value::makeString(match.behavior->evidence)},
        {"summary", Value::makeString(match.behavior->summary)},
        {"summaryZh", Value::makeString(match.behavior->summaryZh)}}) : Value::makeNull(); // 缺释义保持null。
    return Value::makeObject({{"segmentOrdinal", Number(segment)},
        {"rawSequence", Number(match.rawSequence)}, {"sourceSequence", Number(match.sourceSequence)},
        {"api", Value::makeString(match.api)}, {"ruleId", Value::makeString(match.ruleId)},
        {"behavior", behavior}, {"behaviors", Rules::ApiPresetBehaviorsDocument(match.behaviors)},
        {"ruleDiagnostics", match.diagnostics}}); // 活采、原生会话和桌面回执沿同原包保留Unknown/预算原因。
}

// 最近普通分类仍保持原兼容字段；行为窗口单独保留，不能从最新一次命中倒推出历史释义。
Value LatestRule(const CooperativeApiRuleReceipt& rules)
{
    return rules.latest ? RuleMatch(rules.latestSegment, *rules.latest) : Value::makeNull();
}

// 输入已提交原包引用，输出段号、原序号及独立来源序号；不采用UI行号或当前PID补值。
Value CandidateCoordinate(const Detection::EvidenceRef& reference)
{
    if (!reference.raw)
    {
        return Value::makeNull();
    }
    return Value::makeObject({{"segmentOrdinal", Number(reference.raw->segmentOrdinal)},
        {"rawSequence", Number(reference.raw->sequence)},
        {"sourceSequence", reference.sourceSequence ? Number(*reference.sourceSequence) : Value::makeNull()}});
}

// 输入任一候选及双方原包引用，输出共同身份和实际写入范围；返回文档不包含执行推断。
template<class Link>
Ksword::Evidence::JsonObject CandidateFields(const Link& link, const char* requestKey,
    const Detection::EvidenceRef& request)
{
    return {{"write", CandidateCoordinate(link.write)}, {requestKey, CandidateCoordinate(request)},
        {"actorPid", Value::makeUInt(link.actorPid)}, {"actorCreationFileTime", Number(link.actorCreationFileTime)},
        {"targetPid", Value::makeUInt(link.targetPid)}, {"targetCreationFileTime", Number(link.targetCreationFileTime)},
        {"writtenAddress", Number(link.writtenAddress)}, {"writtenBytes", Number(link.writtenBytes)}};
}
} // namespace

// 只投影原writer已匹配的规则；失败仍保留此前命中，不在CLI再次运行谓词或读规则文件。
Value ApiCaptureRulesJson(const CooperativeApiRuleReceipt& rules)
{
    Ksword::Evidence::JsonArray behaviors; // 原writer的有界行为窗口，不重跑规则或从UI文本反解析。
    for (const auto& behavior : rules.recentBehaviors)
    {
        behaviors.push_back(RuleMatch(behavior.segmentOrdinal, behavior.match));
    }
    return Value::makeObject({{"presetSet", Value::makeString(rules.presetSet)},
        {"sourceSha256", rules.sourceSha256.empty() ? Value::makeNull() : Value::makeString(rules.sourceSha256)},
        {"configError", rules.configError.empty() ? Value::makeNull() : Value::makeString(rules.configError)},
        {"failed", Value::makeBool(rules.failed)}, {"evaluationPending", Value::makeBool(rules.evaluationPending)},
        {"matchedRows", Number(rules.matchedRows)},
        {"latestSegment", Number(rules.latestSegment)}, {"latest", LatestRule(rules)},
        {"behaviorMatches", Number(rules.behaviorMatches)},
        {"behaviorWindowTruncated", Value::makeBool(rules.behaviorMatches > rules.recentBehaviors.size())},
        {"recentBehaviors", Value::makeArray(std::move(behaviors))}});
}

// 三类候选各自保留原窗口和累计数量；JSON消费者可在运行期间按坐标回读，而非只有一个计数。
Value ApiCaptureTransferCandidatesJson(const CooperativeApiTransferReceipt& transfers)
{
    Ksword::Evidence::JsonArray recent; // 写入到线程创建的原候选窗口。
    for (const auto& link : transfers.recent)
    {
        auto fields = CandidateFields(link, "threadCreate", link.threadCreate); // 本候选两端的真实归档引用。
        fields.emplace_back("requestedStartAddress", Number(link.requestedStartAddress));
        fields.emplace_back("execution", Value::makeNull());
        recent.push_back(Value::makeObject(std::move(fields)));
    }

    Ksword::Evidence::JsonArray recentApc; // APC接受不等于投递或执行；与线程创建窗口独立。
    for (const auto& link : transfers.recentApc)
    {
        auto fields = CandidateFields(link, "apcQueue", link.queue); // 原写入和排队返回包坐标。
        fields.emplace_back("targetTid", Value::makeUInt(link.targetTid));
        fields.emplace_back("targetThreadCreationFileTime", Number(link.targetThreadCreationFileTime));
        fields.emplace_back("requestedRoutineAddress", Number(link.requestedRoutineAddress));
        fields.emplace_back("queueOutcome", Value::makeString("accepted"));
        fields.emplace_back("delivery", Value::makeNull());
        fields.emplace_back("execution", Value::makeNull());
        recentApc.push_back(Value::makeObject(std::move(fields)));
    }

    Ksword::Evidence::JsonArray recentContext; // 上下文IP保留请求含义，不等同于目标线程采用该IP。
    for (const auto& link : transfers.recentContext)
    {
        auto fields = CandidateFields(link, "context", link.context); // 原写入和上下文请求坐标。
        fields.emplace_back("targetTid", Value::makeUInt(link.targetTid));
        fields.emplace_back("targetThreadCreationFileTime", Number(link.targetThreadCreationFileTime));
        fields.emplace_back("requestedIp", Number(link.requestedIp));
        fields.emplace_back("requestedSp", Number(link.requestedSp));
        fields.emplace_back("contextArchitecture", Number(link.contextArchitecture));
        fields.emplace_back("requestOutcome", Value::makeString("accepted"));
        fields.emplace_back("contextApplied", Value::makeNull());
        fields.emplace_back("execution", Value::makeNull());
        recentContext.push_back(Value::makeObject(std::move(fields)));
    }

    // 窗口淘汰与累计数分别呈现，三类记录不混用同一个截断标志。
    return Value::makeObject({{"candidateCount", Number(transfers.candidateCount)},
        {"apcCandidateCount", Number(transfers.apcCandidateCount)},
        {"contextCandidateCount", Number(transfers.contextCandidateCount)},
        {"evictedWrites", Number(transfers.evictedWrites)},
        {"windowTruncated", Value::makeBool(transfers.candidateCount > transfers.recent.size())},
        {"apcWindowTruncated", Value::makeBool(transfers.apcCandidateCount > transfers.recentApc.size())},
        {"contextWindowTruncated", Value::makeBool(transfers.contextCandidateCount > transfers.recentContext.size())},
        {"recent", Value::makeArray(std::move(recent))}, {"recentApc", Value::makeArray(std::move(recentApc))},
        {"recentContext", Value::makeArray(std::move(recentContext))}});
}

ApiCaptureProgress::ApiCaptureProgress(bool requested, std::string projectId, const ProjectDocument* document)
    : projectId_(std::move(projectId)), document_(document), requested_(requested)
{
    if (requested_)
    {
        started_ = !output_.StartOutputOnly(STD_ERROR_HANDLE);
    }
}

void ApiCaptureProgress::Publish(const Value& value)
{
    (void)TryPublish(value);
}

bool ApiCaptureProgress::TryPublish(const Value& value)
{
    if (!requested_)
    {
        return false;
    }
    auto frame = Ksword::Evidence::WriteJson(value); // 复制本次通知值，不把借用字段留给异步writer。
    frame.push_back('\n');
    if (started_ && output_.TrySend(std::move(frame)))
    {
        ++enqueued_;
        return true;
    }
    else
    {
        ++dropped_; // 进度交付不反向阻塞控制线程；最终摘要保留丢失事实。
    }
    return false;
}

bool ApiCaptureProgress::Emit(std::string_view kind, const SampleInfo& sample, Value payload)
{
    ++sequence_;
    return TryPublish(Value::makeObject({{"schemaVersion", Value::makeUInt(1)},
        {"type", Value::makeString("api-capture-progress")}, {"kind", Value::makeString(std::string(kind))},
        {"progressSequence", Number(sequence_)}, {"projectId", Value::makeString(projectId_)},
        {"sampleId", Value::makeString(sample.sampleId)}, {"revisionId", Value::makeString(sample.revisionId)},
        {"payload", std::move(payload)}}));
}

void ApiCaptureProgress::Committed(const SampleInfo& sample, const ProjectApiCheckpoint& checkpoint,
    const CooperativeApiRuleReceipt& rules)
{
    if (!requested_)
    {
        return;
    }
    // 原writer已发布并回读检查点才调用；所有字段沿本次快照，之后草稿变化不影响它。
    preparedSampleId_ = sample.sampleId;
    preparedDatabase_ = rules.preparedDatabase; // 原worker只准备一次；内部指针不进入任何JSON文档。
    committedSample_ = sample;
    const auto ruleKey = Ksword::Evidence::WriteJson(Value::makeObject({
        {"presetSet", Value::makeString(rules.presetSet)}, {"sourceSha256", Value::makeString(rules.sourceSha256)},
        {"configError", Value::makeString(rules.configError)}, {"failed", Value::makeBool(rules.failed)},
        {"evaluationPending", Value::makeBool(rules.evaluationPending)},
        {"matchedRows", Number(rules.matchedRows)}, {"latestSegment", Number(rules.latestSegment)},
        {"behaviorMatches", Number(rules.behaviorMatches)}})); // 原writer只追加命中，窗口/最新行随这些累计值变化。
    const bool unchanged = ruleSequence_ && ruleSampleId_ == sample.sampleId && ruleKey_ == ruleKey;
    auto payload = Ksword::Evidence::JsonObject{{"segmentOrdinal", Number(checkpoint.ordinal)},
        {"rawSequence", Number(checkpoint.rawEnd.lastSequence)}, {"sourceSequence", Number(checkpoint.lastSourceSequence)},
        {"sha256", Value::makeString(checkpoint.rawSha256)}, {"finalSegment", Value::makeBool(checkpoint.finalSegment)},
        {"ruleMatchedRows", Number(rules.matchedRows)}, {"ruleSourceSha256", Value::makeString(rules.sourceSha256)},
        {"rulesFailed", Value::makeBool(rules.failed)}, {"ruleConfigError", Value::makeString(rules.configError)},
        {"ruleEvaluationPending", Value::makeBool(rules.evaluationPending)},
        {"candidateCount", Number(candidateCount_)}, {"apcCandidateCount", Number(apcCandidateCount_)},
        {"contextCandidateCount", Number(contextCandidateCount_)},
        {"rulesProgress", Value::makeObject({{"state", Value::makeString(unchanged ? "unchanged" : "snapshot")},
            {"snapshotProgressSequence", Number(unchanged ? ruleSequence_ : sequence_ + 1)},
            {"details", Value::makeString("final.rules; strict replay of this checkpoint")}})}};
    if (!unchanged) {
        payload.emplace_back("latestRule", capture_progress::Rule(LatestRule(rules), "final.rules.latest"));
        payload.emplace_back("rules", capture_progress::Rules(ApiCaptureRulesJson(rules)));
    }
    if (Emit("api-checkpoint", sample, Value::makeObject(std::move(payload))) && !unchanged) {
        ruleSampleId_ = sample.sampleId;
        ruleKey_ = ruleKey;
        ruleSequence_ = sequence_;
    }
    if (pendingTransfers_)
    {
        // 首段前未能发出的候选现在取得真实sample；只补最近快照，不重放历史通知。
        const auto pending = std::move(*pendingTransfers_); // 独立拥有回执，避免Transfers覆盖同一optional。
        pendingTransfers_.reset();
        Transfers(pending);
    }
    // 首次规则回调前来源可能已发布；复用保存的定位补一次有界预览，不等下一段也不重载库。
    PublishSourceRules(sample, etwPreview_.source, networkPreview_.source);
}

void ApiCaptureProgress::Transfers(const CooperativeApiTransferReceipt& transfers)
{
    if (!requested_)
    {
        return;
    }
    // 首个候选回调早于首个检查点通知；先保存累计值，后者才能完整报告首批数据。
    candidateCount_ = transfers.candidateCount;
    apcCandidateCount_ = transfers.apcCandidateCount;
    contextCandidateCount_ = transfers.contextCandidateCount;
    const auto& sample = transfers.handoffSample ? transfers.handoffSample : committedSample_; // 优先取控制器自己绑定的身份。
    if (!sample)
    {
        pendingTransfers_ = transfers; // 保留原有界候选；不用命令参数虚构采样身份，也不丢掉首段唯一候选。
        return;
    }
    pendingTransfers_.reset(); // 新快照已有真实身份时取代尚未发送的旧窗口，不在下一检查点倒退展示。
    const char* kind = !transfers.handoff.isNull() ? "transfer-handoff" :
        !transfers.networkTraffic.isNull() || !transfers.agentEtw.isNull() ? "api-source-progress" :
        "api-transfer-candidates"; // 来源快照不冒充转移候选或执行准入。
    const auto handoffKey = Ksword::Evidence::WriteJson(transfers.handoff);
    const bool unchanged = !transfers.handoff.isNull() && handoffSequence_ &&
        handoffSampleId_ == sample->sampleId && handoffKey_ == handoffKey;
    auto payload = Ksword::Evidence::JsonObject{
        {"candidateCount", Number(transfers.candidateCount)}, {"apcCandidateCount", Number(transfers.apcCandidateCount)},
        {"contextCandidateCount", Number(transfers.contextCandidateCount)}, {"evictedWrites", Number(transfers.evictedWrites)},
        {"candidates", ApiCaptureTransferCandidatesJson(transfers)},
        {"networkTraffic", transfers.networkTraffic}, {"agentEtw", capture_progress::Etw(transfers.agentEtw)}};
    // 缺字段+明确引用表示未变化；不以null/空数组冒未请求、空结果或另一份控制快照。
    payload.emplace_back("transferHandoffProgress", Value::makeObject({
        {"state", Value::makeString(unchanged ? "unchanged" : "snapshot")},
        {"snapshotProgressSequence", Number(unchanged ? handoffSequence_ : sequence_ + 1)},
        {"details", Value::makeString("final.transferHandoff; archived raw-native/raw-api/raw-memory")}}));
    if (!unchanged) payload.emplace_back("transferHandoff", capture_progress::Handoff(transfers.handoff));
    const bool enqueued = Emit(kind, *sample, Value::makeObject(std::move(payload)));
    if (enqueued && !unchanged)
    {
        handoffSampleId_ = sample->sampleId;
        handoffKey_ = handoffKey;
        handoffSequence_ = sequence_;
    }
    else if (enqueued && unchanged) ++unchangedHandoffs_;
    PublishSourceRules(*sample, transfers.agentEtw, transfers.networkTraffic);
}

// 仅按原已发布定位读取一段，最多8条进入规则引擎；完整段验证仍交给既有读侧完成。
bool ApiCaptureProgress::PreviewSource(const SampleInfo& sample, const Value& source,
    bool network, SourcePreview& cache)
{
    constexpr std::size_t limit = 8; // 每lane每个发布定位的规则输入硬上限。
    if (cache.sampleId != sample.sampleId)
    {
        cache.sampleId = sample.sampleId;
        cache.attemptedOrdinal = 0; // 另一采样的段号不能成为本采样跳段范围的起点。
    }
    const char* lane = network ? "raw-network" : "raw-etw"; // 独立归档通道，不复用API raw。
    const auto* published = source.find("published"); // 仅消费writer已发布前缀，未发布裸段不读。
    const bool prepared = preparedSampleId_ == sample.sampleId && static_cast<bool>(preparedDatabase_);
    const auto key = sample.sampleId + ":" + (published ? Ksword::Evidence::WriteJson(*published) : "null") +
        (source.isNull() ? ":disabled" : ":requested") +
        (prepared ? ":prepared" : ":pending"); // 规则库首次到达允许对原定位求值一次。
    if (key == cache.key)
    {
        return false;
    }
    cache.key = key;
    cache.source = source;
    std::uint64_t ordinal = 0; // 来自此lane的已发布段号。
    std::string hash, stream; // 原发布SHA及流名，读取结果必须与之相符。
    const auto* position = published ? published->find("segmentOrdinal") : nullptr;
    const auto* digest = published ? published->find("sha256") : nullptr;
    const auto* name = published ? published->find("stream") : nullptr;
    const bool located = position && position->tryGetU64(ordinal) && ordinal &&
        digest && digest->tryGetString(hash) && name && name->tryGetString(stream) && stream == lane;
    const auto previous = cache.attemptedOrdinal; // 只记已尝试规则读侧的水位，待准备状态不吞掉范围。
    Ksword::Evidence::JsonArray rows; // 最多8条拥有型行为及诊断，不保留原负载。
    std::uint64_t total = 0; // 最新段内实际观察数，不等同全采样数量。
    std::string status = source.isNull() ? "not-requested" : !published || published->isNull() ?
        "not-published" : !located ? "invalid-published-location" : !prepared ? "rules-not-prepared" : "ready";
    Value diagnostic = status == "invalid-published-location" ? Value::makeString("published fields unavailable or invalid") :
        Value::makeNull(); // 读失败和缺字段与规则Unknown分开呈现。
    Value actualHash = Value::makeNull(); // 仅成功读回后记录核验SHA。
    if (located && prepared)
    {
        cache.attemptedOrdinal = ordinal;
        if (!preparedDatabase_->error.empty())
        {
            status = "rules-unavailable";
            diagnostic = Value::makeString(preparedDatabase_->error);
        }
        else if (!preparedDatabase_->sandboxOriginalRules || preparedDatabase_->sandboxOriginalRules->empty())
        {
            status = "original-rules-unavailable";
        }
        else
        {
            // 每条输入独立拥有文本；引擎同步借用View，缺失字段不向现场补采。
            const auto append = [&](std::uint64_t sequence, const Rules::SandboxEventProjection* input,
                Value decode = Value::makeNull())
            {
                auto analysis = input ? Rules::AnalyzeSandboxOriginalEvent(*preparedDatabase_, input->View()) :
                    Rules::SandboxOriginalAnalysis{}; // 缺少解码输入时不伪造一次Unknown求值。
                rows.push_back(Value::makeObject({{"lane", Value::makeString(lane)},
                    {"sampleId", Value::makeString(sample.sampleId)}, {"ordinal", Number(ordinal)},
                    {"rawSequence", Number(sequence)}, {"sourceSha256", Value::makeString(hash)},
                    {"rulesSha256", Value::makeString(preparedDatabase_->sourceSha256)},
                    {"status", Value::makeString(input ? "evaluated" : "input-unavailable")},
                    {"behaviors", Rules::ApiPresetBehaviorsDocument(analysis.behaviors)},
                    {"ruleDiagnostics", std::move(analysis.diagnostics)}, {"decode", std::move(decode)}}));
            };
            ProjectResult read; // 使用原只读接口的精确错误，不升级为capture故障。
            if (network)
            {
                std::vector<archive::NetworkArchivedFlow> inputs; // 仅复制8条流元字段，不复制通信正文。
                inputs.reserve(limit);
                ProjectNetworkCheckpoint checkpoint; // 本段读回核验后才允许发布临时输入。
                read = ReadNetworkEvidence(*document_, sample.sampleId, ordinal, checkpoint,
                    [&](const auto&, const auto& flows, auto)
                    {
                        total += flows.size();
                        for (const auto& flow : flows)
                        {
                            if (inputs.size() == limit)
                            {
                                break;
                            }
                            inputs.push_back(flow);
                        }
                    });
                if (read && checkpoint.sha256 == hash)
                {
                    actualHash = Value::makeString(checkpoint.sha256);
                    for (const auto& flow : inputs)
                    {
                        const auto input = Rules::ProjectSandboxNetworkEvent(flow.observation, flow.capture);
                        append(flow.recordSequence, &input);
                    }
                }
                else if (read)
                {
                    status = "published-sha-mismatch";
                }
            }
            else
            {
                Detection::ArchivedGraphPage page; // 原读侧只解码本页至多8条ETW观察。
                read = Detection::ReadArchivedEvidenceGraph(*document_,
                    {sample.sampleId, ordinal, 0, limit, hash, ProjectEvidenceLane::MixedEtw}, page);
                if (read)
                {
                    actualHash = Value::makeString(page.sha256);
                    total = page.observationCount;
                    for (const auto& row : page.records)
                    {
                        const auto input = Rules::IsProcessMitigationReport(row.etwProtectionReport)
                            ? std::optional{Rules::ProjectProcessMitigationRuleEvent(row.etwProtectionReport)} : row.etwEvent ?
                            std::optional{Rules::ProjectSandboxEtwEvent(*row.etwEvent)} : std::nullopt;
                        append(row.recordSequence, input ? &*input : nullptr, row.etwDecodeStatus);
                    }
                }
            }
            if (!read)
            {
                status = "read-failed";
                diagnostic = Value::makeObject({{"error", Value::makeString(ProjectErrorName(read.error))},
                    {"detail", Value::makeString(read.detail)}, {"nativeError", Value::makeUInt(read.nativeError)}});
            }
        }
    }
    // 跳过的是未尝试的完整段；本段8条以外另报，不用API水位推断跨流覆盖。
    const bool skipped = located && ordinal > previous && ordinal - previous > 1;
    cache.result = Value::makeObject({{"lane", Value::makeString(lane)},
        {"sampleId", Value::makeString(sample.sampleId)}, {"ordinal", ordinal ? Number(ordinal) : Value::makeNull()},
        {"status", Value::makeString(status)}, {"sourceSha256", hash.empty() ? Value::makeNull() : Value::makeString(hash)},
        {"verifiedSourceSha256", std::move(actualHash)},
        {"rulesSha256", prepared ? Value::makeString(preparedDatabase_->sourceSha256) : Value::makeNull()},
        {"windowRows", Number(rows.size())}, {"windowLimit", Value::makeUInt(limit)},
        {"windowSelection", Value::makeString("latest-published-segment-first-observations")},
        {"fullCoverage", Value::makeBool(false)},
        {"segmentObservations", status == "ready" ? Number(total) : Value::makeNull()},
        {"unpreviewedSegmentRows", status == "ready" ? Number(total - rows.size()) : Value::makeNull()},
        {"skippedSegments", skipped ? Value::makeObject({{"first", Number(previous + 1)},
            {"last", Number(ordinal - 1)}}) : Value::makeNull()},
        {"diagnostic", std::move(diagnostic)}, {"rows", Value::makeArray(std::move(rows))}});
    cache.result = capture_progress::SourceWindow(cache.result, std::string("strict replay ") + lane +
        "; sample=" + sample.sampleId + "; ordinal=" + std::to_string(ordinal) + "; SHA=" + hash);
    return true;
}

// 来源通知先照常发送，再旁路发布最近窗口；任何读侧或规则异常仅留在此对象内。
void ApiCaptureProgress::PublishSourceRules(const SampleInfo& sample, const Value& etw, const Value& network)
{
    if (!document_ || !requested_)
    {
        return;
    }
    try
    {
        const bool etwChanged = PreviewSource(sample, etw, false, etwPreview_);
        const bool networkChanged = PreviewSource(sample, network, true, networkPreview_);
        if (etwChanged || networkChanged)
        {
            Emit("source-rule-preview", sample, Value::makeObject({{"sourceRulePreview", Value::makeObject({
                {"windowLimit", Value::makeUInt(8)}, {"fullCoverage", Value::makeBool(false)},
                {"etw", etwPreview_.result}, {"network", networkPreview_.result}})}}));
        }
    }
    catch (...)
    {
        try
        {
            Emit("source-rule-preview", sample, Value::makeObject({{"sourceRulePreview", Value::makeObject({
                {"status", Value::makeString("preview-exception")}, {"fullCoverage", Value::makeBool(false)},
                {"windowLimit", Value::makeUInt(8)}})}})); // 不抛给writer，不把旁路异常变成采集失败。
        }
        catch (...)
        {
            // 连诊断都无法排入原输出队列时仅记旁路丢失，不关闭原writer通知。
            ++dropped_;
        }
    }
}

Value ApiCaptureProgress::Finish()
{
    if (!requested_)
    {
        return Value::makeNull();
    }
    const bool drained = started_ && output_.Finish(); // 此时原采集和恢复已结束，排空仍沿传输层五秒上限。
    return Value::makeObject({{"requested", Value::makeBool(true)}, {"started", Value::makeBool(started_)},
        {"lastProgressSequence", Number(sequence_)}, {"enqueuedFrames", Number(enqueued_)},
        {"droppedFrames", Number(dropped_)}, {"outputDrained", Value::makeBool(drained)},
        {"unchangedHandoffBodiesOmitted", Number(unchangedHandoffs_)}});
}

Value ApiCaptureProgress::AttachDelivery(Value result)
{
    if (!requested_ || !result.asObject())
    {
        return result;
    }
    auto fields = *result.asObject(); // 原响应保序复制，仅补本次输出通道事实，不重建控制回执。
    fields.emplace_back("captureProgress", Finish());
    return Value::makeObject(std::move(fields));
}

} // namespace ks::cli::behavior_analysis
