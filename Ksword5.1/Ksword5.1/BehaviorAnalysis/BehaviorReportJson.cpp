#include "BehaviorReportJson.h"
#include "../../../shared/evidence/AttackCatalog.h"

#include <string>
#include <string_view>
#include <utility>

// ============================================================
// BehaviorReportJson.cpp
// 作用：报告的 JSON 文档（schema ksword.behavior-report/v2）。
// JSON：键名全部为英文蛇形；FILETIME、创建时间、序号等 64 位值写成十进制字符串（无损），
//      计数写成数字；采集计划与回执原文能解析时嵌入对象，否则保留原文字符串。
// 与 HTML 共用同一套稳定键：操作类（operation_class）、来源（sources）、关注程度（relevance/reason）、
//      目标状态（target_state）、网络请求（network.requests）；HTML 只是把这些键翻译成文字。
// 两份文件的写入与提交在 BehaviorReportFileWrite.cpp。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    namespace json = Ksword::Evidence;
    using Object = json::JsonObject;
    using Array = json::JsonArray;

    // Str：QString 转 JSON 字符串（UTF-8）。
    json::JsonValue Str(const QString& text)
    {
        return json::JsonValue::makeString(text.toStdString());
    }

    // Num：计数转 JSON 数字。
    json::JsonValue Num(quint64 value)
    {
        return json::JsonValue::makeUInt(value);
    }

    // Big：64 位标识（FILETIME、创建时间、序号）转十进制字符串，避免读取方丢精度。
    json::JsonValue Big(quint64 value)
    {
        return json::JsonValue::makeU64Text(value, json::U64Format::Decimal);
    }

    // Flag：布尔值。
    json::JsonValue Flag(bool value)
    {
        return json::JsonValue::makeBool(value);
    }

    // Null：JSON null。
    json::JsonValue Null()
    {
        return json::JsonValue::makeNull();
    }

    // Utc：FILETIME 转 ISO 时间字符串，0 或无效时为 null。
    json::JsonValue Utc(quint64 filetime)
    {
        const auto text = ReportIsoUtc(filetime); // ISO 文本。
        return text.isEmpty() ? Null() : Str(text);
    }

    // List：字符串列表转 JSON 数组。
    json::JsonValue List(const QStringList& values)
    {
        Array items; // 数组。
        for (const auto& value : values)
        {
            items.push_back(Str(value));
        }
        return json::JsonValue::makeArray(std::move(items));
    }

    // Pids：PID 集合转数字数组。
    json::JsonValue Pids(const std::set<quint32>& pids)
    {
        Array items; // 数组。
        for (const auto pid : pids)
        {
            items.push_back(Num(pid));
        }
        return json::JsonValue::makeArray(std::move(items));
    }

    // OptionalText：空串写 null。
    json::JsonValue OptionalText(const QString& text)
    {
        return text.isEmpty() ? Null() : Str(text);
    }

    // Embedded：采集计划或回执原文；能解析成 JSON 时嵌入，空串为 null，解析失败保留原文。
    json::JsonValue Embedded(const QString& text)
    {
        if (text.isEmpty())
        {
            return Null();
        }
        const auto utf8 = text.toUtf8(); // 原文字节。
        auto parsed = json::ParseJson(std::string_view(utf8.constData(), static_cast<std::size_t>(utf8.size())),
            json::UntrustedJsonLimits()); // 解析结果。
        return parsed.ok() ? std::move(parsed.value) : Str(text);
    }

    // StateKey：规则回放状态转稳定键。
    QString StateKey(SegmentBehaviorState state)
    {
        switch (state)
        {
        case SegmentBehaviorState::Ready: return QStringLiteral("ready");
        case SegmentBehaviorState::Failed: return QStringLiteral("failed");
        case SegmentBehaviorState::NotRequested: break;
        }
        return QStringLiteral("not-requested");
    }

    // RelationKey：进程关系编号转稳定键；0 为 null。
    json::JsonValue RelationKey(int relation)
    {
        if (relation == 1)
        {
            return Str(QStringLiteral("same-process"));
        }
        if (relation == 2)
        {
            return Str(QStringLiteral("other-process"));
        }
        return Null();
    }

    // EventJson：一条事件摘要。
    json::JsonValue EventJson(const ReportEventRef& event)
    {
        const bool wall = event.clock.key == QLatin1String("filetime"); // 是否为墙上时间。
        return json::JsonValue::makeObject(Object{
            {"time_utc", wall ? Utc(event.clock.value) : Null()},
            {"clock_key", OptionalText(event.clock.key)},
            {"clock_value", event.clock.key.isEmpty() ? Null() : Big(event.clock.value)},
            {"lane", Str(ReportLaneKey(event.anchor.lane))},
            {"segment", Big(event.anchor.segment)},
            {"sequence", Big(event.anchor.sequence)},
            {"source_sequence", Big(event.sourceSequence)},
            {"category", Str(ReportCategoryKey(event.category))},
            {"source_kind", Str(event.sourceKind)},
            {"operation_class", Str(event.operationClass.isEmpty() ? QStringLiteral("other") : event.operationClass)},
            {"pid", Num(event.pid)},
            {"process_creation", Big(event.creation)},
            {"process_name", Str(event.processName)},
            {"event", Str(event.event)},
            {"target", Str(event.target)},
            {"target_pid", event.targetPid != 0 ? Num(event.targetPid) : Null()},
            {"target_tid", event.targetTid != 0 ? Num(event.targetTid) : Null()},
            {"target_process_creation", event.targetCreation != 0 ? Big(event.targetCreation) : Null()},
            {"target_name", OptionalText(event.targetName)},
            {"process_relation", RelationKey(event.processRelation)},
            {"method", OptionalText(event.method)},
            {"body_bytes", event.bodyBytes != 0 ? Num(event.bodyBytes) : Null()}});
    }

    // IdentityJson：报告身份。
    json::JsonValue IdentityJson(const ReportIdentity& identity)
    {
        return json::JsonValue::makeObject(Object{
            {"project_id", Str(identity.projectId)},
            {"project_title", Str(identity.projectTitle)},
            {"manifest_path", Str(identity.manifestPath)},
            {"sample_id", Str(identity.sampleId)},
            {"sample_title", Str(identity.sampleTitle)},
            {"sample_created_utc", Utc(identity.sampleCreatedUtc)},
            {"sample_description_hash", Str(identity.sampleDescriptionHash)},
            {"sample_revision_id", Str(identity.sampleRevisionId)},
            {"sample_snapshot_id", Str(identity.sampleSnapshotId)},
            {"sample_notes", Str(identity.sampleNotes)},
            {"machine_id", Str(identity.machineId)},
            {"boot_id", Str(identity.bootId)}});
    }

    // CoverageJson：数据来源与覆盖范围。
    json::JsonValue CoverageJson(const ReportCoverage& coverage)
    {
        // 1) 各通道行数与命中行数。
        Array lanes; // 通道。
        for (const auto& lane : coverage.lanes)
        {
            lanes.push_back(json::JsonValue::makeObject(Object{{"lane", Str(ReportLaneKey(lane.lane))},
                {"rows", Num(lane.rows)}, {"ioc_rows_visited", Num(lane.visited)}}));
        }
        Object eligible; // 各通道全采样命中行数。
        for (const auto& [lane, count] : coverage.eligibleRows)
        {
            eligible.emplace_back(ReportLaneKey(lane).toStdString(), Num(count));
        }
        // 2) 混合 ETW 与网络通道。
        json::JsonValue mixed = Null(); // 混合 ETW 通道。
        if (coverage.mixed)
        {
            mixed = json::JsonValue::makeObject(Object{{"api_end", Str(ReportEndKey(coverage.mixed->apiEnd))},
                {"etw_end", Str(ReportEndKey(coverage.mixed->etwEnd))},
                {"etw_last_segment", Big(coverage.mixed->etwLastOrdinal)},
                {"etw_verified_rows", Num(coverage.mixed->etwVerifiedRows)},
                {"etw_failed_segment", Big(coverage.mixed->etwFailedOrdinal)}});
        }
        json::JsonValue network = Null(); // 网络通道。
        if (coverage.network)
        {
            network = json::JsonValue::makeObject(Object{{"end", Str(ReportEndKey(coverage.network->end))},
                {"last_segment", Big(coverage.network->lastOrdinal)}, {"records", Num(coverage.network->records)},
                {"failed_segment", Big(coverage.network->failedOrdinal)}, {"diagnostic", Str(coverage.network->diagnostic)}});
        }
        // 3) 规则回放身份（按当前规则文件回放）。
        const auto rules = json::JsonValue::makeObject(Object{
            {"state", Str(StateKey(coverage.behaviorState))},
            {"error", Str(coverage.behaviorError)},
            {"history_error", Str(coverage.historyError)},
            {"replayed_with_current_rules", Flag(true)},
            {"replay_preset_set", Str(coverage.replayPresetSet)},
            {"replay_rule_sha256", Str(coverage.replaySourceSha256)},
            {"disabled_rules", List(coverage.replayDisabledRules)},
            {"disabled_sources", List(coverage.replayDisabledSources)},
            {"disabled_rule_count", Num(static_cast<quint64>(coverage.replayDisabledRuleCount))},
            {"recorded_preset_set", Str(coverage.recordedPresetSet)},
            {"recorded_rule_sha256", Str(coverage.recordedSourceSha256)},
            {"matched_rows_total", json::JsonValue::makeObject(std::move(eligible))},
            {"earlier_hit_pages_read", Num(coverage.earlierHitPagesRead)},
            {"earlier_hit_pages_failed", Flag(coverage.earlierHitPagesFailed)}});
        return json::JsonValue::makeObject(Object{
            {"read_end", Str(ReportEndKey(coverage.end))},
            {"os_error", Num(coverage.osError)},
            {"last_verified_segment", Big(coverage.lastVerifiedOrdinal)},
            {"failed_segment", Big(coverage.failedOrdinal)},
            {"mixed_etw", std::move(mixed)},
            {"network", std::move(network)},
            {"lanes", json::JsonValue::makeArray(std::move(lanes))},
            {"primary_lane_kind", Str(coverage.primaryLaneKind)},
            {"verified_rows", Num(coverage.verifiedRows)},
            {"verified_api_calls", Num(coverage.verifiedApiClueRows)},
            {"ioc_rows_visited", Num(coverage.rowsVisited)},
            {"ioc_rows_discarded", Num(coverage.rowsDiscarded)},
            {"etw_rows_undecoded", Num(coverage.etwRowsUndecoded)},
            {"ioc_from_recent_window_only", Flag(coverage.iocFromWindowOnly)},
            {"ioc_unavailable", Flag(coverage.iocUnavailable)},
            {"routine_rows", Num(coverage.routineRows)},
            {"instrumentation_rows_excluded", Num(coverage.instrumentationRows)},
            {"untimed_rows", Num(coverage.untimedRows)},
            {"rules", rules},
            {"qt_archive_dropped", coverage.qtArchiveDropped ? Num(*coverage.qtArchiveDropped) : Null()},
            {"capture_integrity", Embedded(coverage.captureIntegrityJson)},
            {"file_artifact_error", Str(coverage.fileArtifactError)},
            {"file_artifacts", Num(coverage.fileArtifacts)},
            {"callback_batch", Flag(coverage.hasCallbackBatch)},
            {"project_read_failed", Flag(coverage.projectReadFailed)}});
    }

    // DetailsJson：采集时保存的进程详情；旧采样没有时为 null。
    json::JsonValue DetailsJson(const ReportProcessDetails& details)
    {
        if (!details.known && !details.commandLineKnown)
        {
            return Null();
        }
        return json::JsonValue::makeObject(Object{
            {"command_line", details.commandLineKnown ? Str(details.commandLine) : Null()},
            {"command_line_truncated", Flag(details.commandLineTruncated)},
            {"parent_pid", details.parentPid != 0 ? Num(details.parentPid) : Null()},
            {"parent_creation", details.parentCreation != 0 ? Big(details.parentCreation) : Null()},
            {"parent_image_path", OptionalText(details.parentImagePath)},
            {"user", OptionalText(details.user)},
            {"integrity", OptionalText(details.integrity)},
            {"elevated", details.elevated ? Flag(*details.elevated) : Null()},
            {"session_id", details.sessionId ? Num(*details.sessionId) : Null()},
            {"architecture", OptionalText(details.architecture)}});
    }

    // TargetJson：监控目标与导出时现算的文件事实。
    json::JsonValue TargetJson(const ReportData& data)
    {
        const auto& target = data.target; // 目标。
        const auto& file = target.file; // 文件事实。
        const auto facts = json::JsonValue::makeObject(Object{
            {"computed_at_export", Flag(true)},
            {"attempted", Flag(file.attempted)},
            {"computed", Flag(file.computed)},
            {"sha256", file.computed ? Str(file.sha256) : Null()},
            {"size", file.size >= 0 ? Num(static_cast<quint64>(file.size)) : Null()},
            {"signature_evaluated", Flag(file.signatureEvaluated)},
            {"has_signature", Flag(file.hasSignature)},
            {"signature_trusted", Flag(file.trusted)},
            {"publisher", Str(file.publisher)},
            {"static", file.details ? Ksword::BehaviorAnalysis::StaticFileFactsDocument(*file.details) : Null()},
            {"skip_reason", OptionalText(file.skipReason)},
            {"win32_error", Num(file.error)},
            {"computed_utc", Utc(file.computedUtc)}});
        return json::JsonValue::makeObject(Object{
            {"pid", Num(target.pid)},
            {"process_creation", Big(target.creation)},
            {"process_creation_utc", Utc(target.creation)},
            {"image_path", Str(target.imagePath)},
            {"image_path_display", Str(ReportDisplayPath(data, target.imagePath))},
            {"name", Str(target.name)},
            {"command_line", OptionalText(target.commandLine)},
            {"source", Str(target.source)},
            {"details", DetailsJson(target.details)},
            {"file", facts}});
    }

    // DroppedJson：落地文件清单。
    json::JsonValue DroppedJson(const ReportData& data)
    {
        Array files; // 全部文件。
        for (const auto& file : data.droppedFiles)
        {
            files.push_back(json::JsonValue::makeObject(Object{
                {"path", OptionalText(file.path)},
                {"operation", Str(file.operation)},
                {"pid", Num(file.pid)},
                {"process_creation", file.creation != 0 ? Big(file.creation) : Null()},
                {"process_name", OptionalText(file.processName)},
                {"first_utc", Utc(file.firstUtc)},
                {"saved_versions", Num(file.versions)},
                {"size", Num(file.size)},
                {"sha256", OptionalText(file.sha256)},
                {"executed", Flag(file.executed)},
                {"skipped", OptionalText(file.skipped)},
                {"static", file.facts ? Ksword::BehaviorAnalysis::StaticFileFactsDocument(*file.facts) : Null()}}));
        }
        return json::JsonValue::makeArray(std::move(files));
    }

    // ScreenshotsJson：窗口截图的说明；图像在网页和项目文件里，这里只给序号与摘要。
    json::JsonValue ScreenshotsJson(const ReportData& data)
    {
        Array shots; // 全部截图。
        for (const auto& shot : data.screenshots)
        {
            shots.push_back(json::JsonValue::makeObject(Object{
                {"ordinal", Num(shot.ordinal)},
                {"time_utc", Utc(shot.time)},
                {"pid", Num(shot.pid)},
                {"process_creation", shot.creation != 0 ? Big(shot.creation) : Null()},
                {"process_name", OptionalText(shot.processName)},
                {"window_title", OptionalText(shot.title)},
                {"width", Num(shot.width)},
                {"height", Num(shot.height)},
                {"sha256", Str(shot.sha256)},
                {"embedded_in_html", Flag(!shot.png.isEmpty())}}));
        }
        return json::JsonValue::makeObject(Object{
            {"damaged", Flag(data.screenshotsDamaged)},
            {"items", json::JsonValue::makeArray(std::move(shots))}});
    }

    // CaptureJson：监控方式、时间、目标状态与原始计划/回执。
    json::JsonValue CaptureJson(const ReportCapture& capture)
    {
        return json::JsonValue::makeObject(Object{
            {"method", Str(capture.methodKey)},
            {"mixed_etw", Flag(capture.mixedEtw)},
            {"network", Flag(capture.network)},
            {"multi_process", Flag(capture.multiProcess)},
            {"requested_duration_ms", capture.requestedDurationMs ? Num(*capture.requestedDurationMs) : Null()},
            {"start_utc", Utc(capture.startUtc)},
            {"start_source", Str(capture.startSource)},
            {"first_event_utc", Utc(capture.firstEventUtc)},
            {"last_event_utc", Utc(capture.lastEventUtc)},
            {"target_state", Str(capture.targetState.isEmpty() ? QStringLiteral("unknown") : capture.targetState)},
            {"target_exited", capture.targetExited ? Flag(*capture.targetExited) : Null()},
            {"exit_code", capture.exitCode ? Num(*capture.exitCode) : Null()},
            {"api_plan", Embedded(capture.apiPlanJson)},
            {"etw_plan", Embedded(capture.etwPlanJson)},
            {"startup", Embedded(capture.startupJson)},
            {"process_exit", Embedded(capture.processExitJson)},
            {"termination", Embedded(capture.terminationJson)}});
    }

    // ProcessJson：进程树、跨进程请求与同进程操作。
    json::JsonValue ProcessJson(const ReportData& data)
    {
        Array nodes; // 进程节点。
        for (const auto& node : data.processes)
        {
            nodes.push_back(json::JsonValue::makeObject(Object{
                {"pid", Num(node.pid)},
                {"process_creation", Big(node.creation)},
                {"process_creation_utc", Utc(node.creation)},
                {"name", Str(node.name)},
                {"image_path", Str(node.imagePath)},
                {"image_path_display", Str(ReportDisplayPath(data, node.imagePath))},
                {"parent_pid", node.hasParent ? Num(node.parentPid) : Null()},
                {"parent_creation", node.hasParent ? Big(node.parentCreation) : Null()},
                {"create_api", Str(node.createApi)},
                {"is_target", Flag(node.isTarget)},
                {"details", DetailsJson(node.details)},
                {"events", Num(node.events)},
                {"rule_hits", Num(node.hits)}}));
        }
        Array requests; // 跨进程请求（合并后）。
        for (const auto& item : data.crossProcess)
        {
            requests.push_back(json::JsonValue::makeObject(Object{
                {"actor_pid", Num(item.actorPid)},
                {"actor_creation", Big(item.actorCreation)},
                {"actor_name", Str(item.actorName)},
                {"target_pid", Num(item.targetPid)},
                {"target_creation", Big(item.targetCreation)},
                {"target_tid", Num(item.targetTid)},
                {"target_name", Str(item.targetName)},
                {"api", Str(item.api)},
                {"kind", json::JsonValue::makeInt(item.kind)},
                {"count", Num(item.count)}}));
        }
        Array self; // 同进程操作（合并后）。
        for (const auto& item : data.selfOperations)
        {
            self.push_back(json::JsonValue::makeObject(Object{
                {"pid", Num(item.pid)},
                {"name", Str(item.name)},
                {"api", Str(item.api)},
                {"kind", json::JsonValue::makeInt(item.kind)},
                {"count", Num(item.count)}}));
        }
        return json::JsonValue::makeObject(Object{
            {"nodes", json::JsonValue::makeArray(std::move(nodes))},
            {"nodes_truncated", Flag(data.processesTruncated)},
            {"cross_process", json::JsonValue::makeArray(std::move(requests))},
            {"cross_process_total", Num(data.crossProcessTotal)},
            {"cross_process_limit", Num(kReportCrossProcessLimit)},
            {"self_operations", json::JsonValue::makeArray(std::move(self))},
            {"self_operation_total", Num(data.selfOperationTotal)}});
    }

    // TimelineJson：时间线。
    json::JsonValue TimelineJson(const ReportData& data)
    {
        Array items; // 条目。
        for (const auto& item : data.timeline)
        {
            items.push_back(json::JsonValue::makeObject(Object{
                {"event", EventJson(item.event)},
                {"repeats", Num(item.repeats)},
                {"rule_hit", Flag(item.ruleHit)},
                {"rule_ids", List(item.ruleIds)},
                {"severity", Str(ReportSeverityKey(item.severity))}}));
        }
        return json::JsonValue::makeObject(Object{
            {"items", json::JsonValue::makeArray(std::move(items))},
            {"limit", Num(data.timelineLimit)},
            {"candidates", Num(data.timelineCandidates)},
            {"truncated", Flag(data.timelineCandidates > static_cast<quint64>(data.timeline.size()))}});
    }

    // RulesJson：规则统计与命中明细（命中规则的完整说明与证据依据原样嵌入）。
    json::JsonValue RulesJson(const ReportData& data)
    {
        Array stats; // 统计。
        for (const auto& stat : data.ruleStats)
        {
            stats.push_back(json::JsonValue::makeObject(Object{
                {"rule_id", Str(stat.ruleId)},
                {"title", Str(stat.title)},
                {"title_zh", Str(stat.titleZh)},
                {"source_id", Str(stat.sourceId)},
                {"source_rule_id", Str(stat.sourceRuleId)},
                {"severity", Str(ReportSeverityKey(stat.severity))},
                {"attack", List(stat.attack)},
                {"hits", Num(stat.hits)},
                {"first_utc", Utc(stat.firstUtc)},
                {"last_utc", Utc(stat.lastUtc)},
                {"author", Str(stat.author)},
                {"license", Str(stat.license)},
                {"url", Str(stat.url)}}));
        }
        Array hits; // 明细。
        for (const auto& hit : data.hits)
        {
            hits.push_back(json::JsonValue::makeObject(Object{
                {"rule_id", Str(QString::fromStdString(hit.behavior.ruleId))},
                {"severity", Str(ReportSeverityKey(hit.severity))},
                {"severity_text", Str(hit.severityText)},
                {"attack", List(hit.attack)},
                {"event", EventJson(hit.event)},
                {"rule", Ksword::BehaviorAnalysis::Rules::ApiPresetBehaviorDocument(hit.behavior)}}));
        }
        return json::JsonValue::makeObject(Object{
            {"stats", json::JsonValue::makeArray(std::move(stats))},
            {"hits", json::JsonValue::makeArray(std::move(hits))},
            {"listed_rows", Num(data.hitRowsListed)},
            {"row_limit", Num(data.hitRowLimit)},
            {"truncated", Flag(data.hitsTruncated)}});
    }

    // SignaturesJson：行为签名（级别、得分、ATT&CK 原标签、涉及进程）；顺序即下标，attack 与它互相引用。
    json::JsonValue SignaturesJson(const ReportData& data)
    {
        Array items; // 签名。
        for (const auto& signature : data.signatures)
        {
            items.push_back(json::JsonValue::makeObject(Object{
                {"kind", Str(signature.kind)},
                {"key", Str(signature.key)},
                {"severity", Str(ReportSeverityKey(signature.severity))},
                {"count", Num(signature.count)},
                {"score_points", Num(static_cast<quint64>(signature.points))},
                {"attack", List(signature.attack)},
                {"pids", Pids(signature.pids)},
                {"first_utc", Utc(signature.firstUtc)},
                {"last_utc", Utc(signature.lastUtc)}}));
        }
        return json::JsonValue::makeArray(std::move(items));
    }

    // AttackJson：ATT&CK 技术（现行编号、名称、战术稳定键、级别、涉及的签名下标）。
    json::JsonValue AttackJson(const ReportData& data)
    {
        namespace attack = Ksword::Evidence::Attack;
        Array techniques; // 技术。
        for (const auto& item : data.attack)
        {
            Array tactics; // 战术键。
            for (int value = 0; value < static_cast<int>(attack::kTacticCount); ++value)
            {
                if ((item.tactics >> value) & 1u)
                {
                    tactics.push_back(json::JsonValue::makeString(std::string(attack::TacticKey(static_cast<attack::Tactic>(value)))));
                }
            }
            Array signatures; // 签名下标。
            for (const auto index : item.signatures)
            {
                signatures.push_back(Num(index));
            }
            techniques.push_back(json::JsonValue::makeObject(Object{
                {"id", Str(item.id)},
                {"name", Str(item.name)},
                {"parent_name", OptionalText(item.parentName)},
                {"tactics", json::JsonValue::makeArray(std::move(tactics))},
                {"severity", Str(ReportSeverityKey(item.severity))},
                {"count", Num(item.count)},
                {"signature_indexes", json::JsonValue::makeArray(std::move(signatures))}}));
        }
        return json::JsonValue::makeObject(Object{
            {"catalog_version", Str(data.attackVersion)},
            {"techniques", json::JsonValue::makeArray(std::move(techniques))}});
    }

    // SummaryJson：行为汇总。
    json::JsonValue SummaryJson(const ReportData& data)
    {
        Array rows; // 汇总行。
        for (const auto& row : data.summary)
        {
            Object operations; // 原操作键 → 次数。
            for (const auto& [operation, count] : row.operations)
            {
                operations.emplace_back(operation.toStdString(), Num(count));
            }
            rows.push_back(json::JsonValue::makeObject(Object{
                {"category", Str(row.category)},
                {"operation_class", Str(row.operationClass)},
                {"count", Num(row.count)},
                {"notable", Num(row.notable)},
                {"operations", json::JsonValue::makeObject(std::move(operations))}}));
        }
        return json::JsonValue::makeObject(Object{
            {"rows", json::JsonValue::makeArray(std::move(rows))},
            {"network_flows", Num(data.networkFlows)}});
    }

    // IocJson：各类 IOC 完整清单（含常见活动；监控自身只给计数）。
    json::JsonValue IocJson(const ReportData& data)
    {
        Object kinds; // 种类 → 清单。
        kinds.emplace_back("limit_per_kind", Num(data.iocLimit));
        kinds.emplace_back("routine_limit_per_kind", Num(kReportRoutinePerKind));
        for (std::size_t index = 0; index < kReportIocKindCount; ++index)
        {
            const auto& list = data.iocs[index]; // 一类 IOC。
            Array entries; // 条目。
            for (const auto& entry : list.entries)
            {
                entries.push_back(json::JsonValue::makeObject(Object{
                    {"value", Str(entry.value)},
                    {"value_truncated", Flag(entry.valueTruncated)},
                    {"aliases", List(entry.aliases)},
                    {"relevance", Str(entry.relevance)},
                    {"reason", OptionalText(entry.reason)},
                    {"count", Num(entry.count)},
                    {"first_seen_utc", Utc(entry.firstUtc)},
                    {"pids", Pids(entry.pids)},
                    {"inferred_pids", Pids(entry.weakPids)},
                    {"pids_truncated", Flag(entry.pidsTruncated)},
                    {"operation_classes", List(entry.operationClasses)},
                    {"operations", List(entry.operations)},
                    {"sources", List(entry.sources)},
                    {"details", List(entry.details)},
                    {"scope", OptionalText(entry.scope)},
                    {"persistence", Flag(entry.persistence)}}));
            }
            Object reasons; // 常见活动：原因 → 条目数。
            for (const auto& [reason, count] : list.routineByReason)
            {
                reasons.emplace_back(reason.toStdString(), Num(count));
            }
            kinds.emplace_back(ReportIocKindKey(static_cast<ReportIocKind>(index)).toStdString(),
                json::JsonValue::makeObject(Object{{"entries", json::JsonValue::makeArray(std::move(entries))},
                    {"dropped_occurrences", Num(list.dropped)},
                    {"routine_dropped_occurrences", Num(list.routineDropped)},
                    {"routine_entries_by_reason", json::JsonValue::makeObject(std::move(reasons))},
                    {"instrumentation_excluded_occurrences", Num(list.instrumentation)}}));
        }
        return json::JsonValue::makeObject(std::move(kinds));
    }

    // ConversationJson：一个网络会话，附 HTTP 与 TLS 内容和归档位置。
    json::JsonValue ConversationJson(const Ksword::Evidence::Net::Conversation& item)
    {
        namespace net = Ksword::Evidence::Net;
        const auto text = [](const std::string& value) { return OptionalText(QString::fromStdString(value)); }; // 空文本写 null。
        Array http; // HTTP 请求与响应。
        for (const auto& exchange : item.http)
        {
            const auto* response = exchange.response ? &*exchange.response : nullptr; // 响应头。
            http.push_back(json::JsonValue::makeObject(Object{
                {"time_utc", Utc(exchange.time)},
                {"method", text(exchange.request.method)},
                {"host", text(exchange.request.host)},
                {"target", text(exchange.request.target)},
                {"user_agent", text(exchange.request.userAgent)},
                {"request_bytes", exchange.request.contentLength ? Big(*exchange.request.contentLength) : Null()},
                {"status", response ? Num(response->status) : Null()},
                {"content_type", response ? text(response->contentType) : Null()},
                {"body_type", response ? text(response->bodyMagic) : Null()},
                {"location", response ? text(response->location) : Null()},
                {"segment", Num(exchange.source.segment)},
                {"record", Num(exchange.source.sequence)}}));
        }
        auto tls = Null(); // TLS 握手。
        if (item.tls)
        {
            QStringList alpn; // 应用协议。
            for (const auto& name : item.tls->alpn)
            {
                alpn.append(QString::fromStdString(name));
            }
            tls = json::JsonValue::makeObject(Object{
                {"server_name", text(item.tls->serverName)},
                {"version", text(std::string(net::TlsVersionText(item.tls->version)))},
                {"alpn", List(alpn)},
                {"ja3", text(item.tls->ja3)},
                {"ja4", text(item.tls->ja4)}});
        }
        return json::JsonValue::makeObject(Object{
            {"protocol", Str(item.protocol == 6 ? QStringLiteral("tcp") : QStringLiteral("udp"))},
            {"application", text(item.application)},
            {"state", Str(QString::fromStdString(std::string(net::ConnectStateKey(item.state))))},
            {"direction", Str(item.inbound ? QStringLiteral("inbound") : QStringLiteral("outbound"))},
            {"local", text(item.local)},
            {"local_port", Num(item.localPort)},
            {"remote", text(item.remote)},
            {"remote_port", Num(item.remotePort)},
            {"pid", item.pid != 0 ? Num(item.pid) : Null()},
            {"pid_inferred", Flag(item.weakPid)},
            {"first_utc", Utc(item.first)},
            {"last_utc", Utc(item.last)},
            {"packets_out", Num(item.packetsOut)},
            {"packets_in", Num(item.packetsIn)},
            {"bytes_out", Num(item.bytesOut)},
            {"bytes_in", Num(item.bytesIn)},
            {"segment", Num(item.source.segment)},
            {"record", Num(item.source.sequence)},
            {"http", json::JsonValue::makeArray(std::move(http))},
            {"tls", std::move(tls)}});
    }

    // PacketsJson：网络报文的解码结果；采样没有抓过报文时为 null。
    json::JsonValue PacketsJson(const ReportPackets& packets)
    {
        if (!packets.network)
        {
            return Null();
        }
        Array conversations; // 会话。
        for (const auto& item : packets.network->conversations)
        {
            conversations.push_back(ConversationJson(item));
        }
        return json::JsonValue::makeObject(Object{
            {"packets", Num(packets.network->packets)},
            {"undecoded", Num(packets.network->undecoded)},
            {"lost", Num(packets.lost)},
            {"loss_unknown", Flag(packets.lossUnknown)},
            {"incomplete", Flag(packets.incomplete)},
            {"error", OptionalText(packets.error)},
            {"truncated", Flag(packets.network->truncated)},
            {"capture_file", OptionalText(packets.captureFile)},
            {"conversations", json::JsonValue::makeArray(std::move(conversations))}});
    }

    // NetworkJson：网络请求、对端与域名解析。
    json::JsonValue NetworkJson(const ReportData& data)
    {
        Array requests; // 请求。
        for (const auto& request : data.network.requests)
        {
            requests.push_back(json::JsonValue::makeObject(Object{
                {"pid", Num(request.pid)},
                {"process_name", Str(request.processName)},
                {"api", Str(request.api)},
                {"method", OptionalText(request.method)},
                {"host", OptionalText(request.host)},
                {"port", request.port != 0 ? Num(request.port) : Null()},
                {"path", Str(request.path)},
                {"host_source", Str(request.hostSource)},
                {"count", Num(request.count)},
                {"sends", Num(request.sends)},
                {"body_bytes", Num(request.bodyBytes)},
                {"first_utc", Utc(request.firstUtc)},
                {"last_utc", Utc(request.lastUtc)}}));
        }
        Array endpoints; // 对端。
        for (const auto& endpoint : data.network.endpoints)
        {
            endpoints.push_back(json::JsonValue::makeObject(Object{
                {"address", Str(endpoint.address)},
                {"domain", OptionalText(endpoint.domain)},
                {"port", endpoint.port != 0 ? Num(endpoint.port) : Null()},
                {"scope", Str(endpoint.scope)},
                {"protocols", List(endpoint.protocols)},
                {"directions", List(endpoint.directions)},
                {"sources", List(endpoint.sources)},
                {"pids", Pids(endpoint.pids)},
                {"pid_inferred", Flag(endpoint.weakPid)},
                {"count", Num(endpoint.count)},
                {"first_utc", Utc(endpoint.firstUtc)}}));
        }
        Array dns; // 域名解析。
        for (const auto& query : data.network.dns)
        {
            dns.push_back(json::JsonValue::makeObject(Object{
                {"name", Str(query.name)},
                {"valid_host_name", Flag(query.validName)},
                {"answers", List(query.answers)},
                {"failed", Flag(query.failed)},
                {"count", Num(query.count)},
                {"first_utc", Utc(query.firstUtc)},
                {"pids", Pids(query.pids)}}));
        }
        return json::JsonValue::makeObject(Object{
            {"requests", json::JsonValue::makeArray(std::move(requests))},
            {"endpoints", json::JsonValue::makeArray(std::move(endpoints))},
            {"dns", json::JsonValue::makeArray(std::move(dns))},
            {"packets", PacketsJson(data.packets)},
            {"truncated", Flag(data.network.truncated)},
            {"limit", Num(kReportNetworkLimit)}});
    }

    // ActivityJson：活动图（每个桶各类别的事件数）。
    json::JsonValue ActivityJson(const ReportData& data)
    {
        const auto& activity = data.activity; // 活动图。
        Array categories; // 类别键（counts 每行的列顺序）。
        for (std::size_t index = 0; index < kReportActivityCategories; ++index)
        {
            categories.push_back(Str(ReportActivityCategoryKey(index)));
        }
        Array counts; // 每桶计数。
        for (const auto& bucket : activity.counts)
        {
            Array row; // 一个桶。
            for (const auto value : bucket)
            {
                row.push_back(Num(value));
            }
            counts.push_back(json::JsonValue::makeArray(std::move(row)));
        }
        Array notable; // 每桶值得关注的事件数。
        for (const auto value : activity.notable)
        {
            notable.push_back(Num(value));
        }
        Array hits; // 每桶规则命中数。
        for (const auto value : activity.hits)
        {
            hits.push_back(Num(value));
        }
        return json::JsonValue::makeObject(Object{
            {"start_utc", Utc(activity.startUtc)},
            {"bucket_ms", Num(activity.bucket100ns / 10000ULL)},
            {"categories", json::JsonValue::makeArray(std::move(categories))},
            {"counts", json::JsonValue::makeArray(std::move(counts))},
            {"notable", json::JsonValue::makeArray(std::move(notable))},
            {"rule_hits", json::JsonValue::makeArray(std::move(hits))}});
    }

    // HighlightsJson：行为要点。
    json::JsonValue HighlightsJson(const ReportData& data)
    {
        Array items; // 要点。
        for (const auto& highlight : data.highlights)
        {
            items.push_back(json::JsonValue::makeObject(Object{
                {"key", Str(highlight.key)},
                {"severity", highlight.severity >= 0 ? Str(ReportSeverityKey(highlight.severity)) : Null()},
                {"count", Num(highlight.count)},
                {"occurrences", Num(highlight.occurrences)},
                {"samples", List(highlight.samples)}}));
        }
        return json::JsonValue::makeArray(std::move(items));
    }

    // VolumeMapJson：从采样推出的卷映射。
    json::JsonValue VolumeMapJson(const ReportData& data)
    {
        Object map; // 设备卷名 → 盘符。
        for (const auto& [volume, drive] : data.volumeMap)
        {
            map.emplace_back(volume.toStdString(), Str(drive));
        }
        return json::JsonValue::makeObject(std::move(map));
    }

    // AddressJson：地址写成 "0x…" 十六进制字符串；未知时为 null。
    json::JsonValue AddressJson(bool known, quint64 value)
    {
        return known ? Str(QStringLiteral("0x") + QString::number(value, 16).toUpper()) : Null();
    }

    // MemoryKindKey：内存加载链输入种类的稳定键。
    QString MemoryKindKey(int kind)
    {
        switch (kind)
        {
        case 0: return QStringLiteral("allocate");
        case 1: return QStringLiteral("protect");
        case 2: return QStringLiteral("free");
        case 3: return QStringLiteral("unmap");
        case 4: return QStringLiteral("map-view");
        case 5: return QStringLiteral("thread-start");
        case 6: return QStringLiteral("context-restore");
        default: return QStringLiteral("other");
        }
    }

    // MemoryJson：内存加载链（分析范围、每条结论与依据调用）。
    json::JsonValue MemoryJson(const ReportData& data)
    {
        Array findings; // 结论。
        for (const auto& finding : data.memoryFindings)
        {
            Array calls; // 依据调用。
            for (const auto& call : finding.calls)
            {
                calls.push_back(json::JsonValue::makeObject(Object{
                    {"event", EventJson(call.event)},
                    {"kind", Str(MemoryKindKey(call.kind))},
                    {"base", AddressJson(call.baseKnown, call.base)},
                    {"bytes", call.bytesKnown ? Num(call.bytes) : Null()},
                    {"new_protection", AddressJson(call.newProtectionKnown, call.newProtection)},
                    {"old_protection", AddressJson(call.oldProtectionKnown, call.oldProtection)},
                    {"succeeded", Flag(call.succeeded)},
                    {"remote", Flag(call.remote)}}));
            }
            findings.push_back(json::JsonValue::makeObject(Object{
                {"pattern", Str(finding.key)},
                {"severity", Num(static_cast<quint64>(finding.severity))},
                {"pid", Num(finding.pid)},
                {"process_creation", Big(finding.creation)},
                {"process_name", Str(finding.processName)},
                {"remote", Flag(finding.remote)},
                {"region_base", AddressJson(true, finding.regionBase)},
                {"region_bytes", finding.regionBytes != 0 ? Num(finding.regionBytes) : Null()},
                {"target_address", AddressJson(finding.targetAddress != 0, finding.targetAddress)},
                {"count", Num(finding.count)},
                {"first_utc", Utc(finding.firstUtc)},
                {"last_utc", Utc(finding.lastUtc)},
                {"attack", Str(finding.attack)},
                {"calls_total", Num(finding.callsTotal)},
                {"calls", json::JsonValue::makeArray(std::move(calls))}}));
        }
        return json::JsonValue::makeObject(Object{
            {"analyzed_calls", Num(data.memoryEventTotal)},
            {"calls_in_chains", Num(data.memoryEventsInChains)},
            {"truncated", Flag(data.memoryEventsTruncated)},
            {"level", Num(static_cast<quint64>(data.memoryLevel))},
            {"findings", json::JsonValue::makeArray(std::move(findings))}});
    }

    // StoryJson：行为概览主线节点（下标指向同一文档里的 timeline、memory.findings、processes）。
    json::JsonValue StoryJson(const ReportData& data)
    {
        Array steps; // 节点。
        const auto index = [](int value) { return value >= 0 ? Num(static_cast<quint64>(value)) : Null(); };
        for (const auto& step : data.story)
        {
            steps.push_back(json::JsonValue::makeObject(Object{
                {"kind", Str(step.kind)},
                {"utc", Utc(step.utc)},
                {"pid", Num(step.pid)},
                {"process_creation", Big(step.creation)},
                {"process_name", Str(step.processName)},
                {"severity", Num(static_cast<quint64>(step.severity))},
                {"timeline_index", index(step.timelineIndex)},
                {"memory_index", index(step.memoryIndex)},
                {"process_index", index(step.processIndex)}}));
        }
        return json::JsonValue::makeObject(Object{
            {"candidates", Num(data.storyCandidates)},
            {"steps", json::JsonValue::makeArray(std::move(steps))}});
    }
}

// 组装完整文档：身份 → 判定 → 行为签名 → ATT&CK → 要点 → 覆盖范围 → 目标 → 监控方式 → 进程 → 网络 → 活动图 → 时间线 → 规则 → 汇总 → IOC。
json::JsonValue BuildBehaviorReportJson(const ReportData& data)
{
    return json::JsonValue::makeObject(Object{
        {"schema", json::JsonValue::makeString(kReportJsonSchema)},
        {"generated_utc", Utc(data.identity.generatedUtc)},
        {"product_version", Str(data.identity.productVersion)},
        {"identity", IdentityJson(data.identity)},
        {"verdict", json::JsonValue::makeObject(Object{
            {"level", Str(ReportVerdictKey(data.verdict))},
            {"rule_level", Str(ReportVerdictKey(data.ruleVerdict))},
            {"memory_level", Num(static_cast<quint64>(data.memoryLevel))},
            {"incomplete", Flag(data.incomplete)},
            {"score", data.ruleVerdict != ReportVerdict::RulesNotRun || !data.signatures.empty()
                ? Num(static_cast<quint64>(data.score)) : Null()},
            {"basis", json::JsonValue::makeString("highest-of-rule-severity-and-memory-chain")}})},
        {"signatures", SignaturesJson(data)},
        {"attack", AttackJson(data)},
        {"highlights", HighlightsJson(data)},
        {"coverage", CoverageJson(data.coverage)},
        {"volume_map", VolumeMapJson(data)},
        {"target", TargetJson(data)},
        {"capture", CaptureJson(data.capture)},
        {"processes", ProcessJson(data)},
        {"dropped_files", DroppedJson(data)},
        {"screenshots", ScreenshotsJson(data)},
        {"network", NetworkJson(data)},
        {"activity", ActivityJson(data)},
        {"story", StoryJson(data)},
        {"memory", MemoryJson(data)},
        {"timeline", TimelineJson(data)},
        {"rules", RulesJson(data)},
        {"behavior_summary", SummaryJson(data)},
        {"iocs", IocJson(data)}});
}
}
