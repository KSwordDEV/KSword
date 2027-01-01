#include "BehaviorReportJson.h"

#include <QFile>
#include <QSaveFile>

#include <string>
#include <string_view>
#include <utility>

#include <Windows.h>

// ============================================================
// BehaviorReportJson.cpp
// 作用：报告的 JSON 文档与两份文件的写入。
// JSON：键名全部为英文蛇形；FILETIME、创建时间、序号等 64 位值写成十进制字符串（无损），
//      计数写成数字；采集计划与回执原文能解析时嵌入对象，否则保留原文字符串。
// 写入：QSaveFile 先写临时文件，全部写完才提交；取消或失败时两份都不提交。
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

    // Utc：FILETIME 转 ISO 时间字符串，0 或无效时为 null。
    json::JsonValue Utc(quint64 filetime)
    {
        const auto text = ReportIsoUtc(filetime); // ISO 文本。
        return text.isEmpty() ? json::JsonValue::makeNull() : Str(text);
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

    // Embedded：采集计划或回执原文；能解析成 JSON 时嵌入，空串为 null，解析失败保留原文。
    json::JsonValue Embedded(const QString& text)
    {
        if (text.isEmpty())
        {
            return json::JsonValue::makeNull();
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

    // EventJson：一条事件摘要。
    json::JsonValue EventJson(const ReportEventRef& event)
    {
        const bool wall = event.clock.key == QLatin1String("filetime"); // 是否为墙上时间。
        return json::JsonValue::makeObject(Object{
            {"time_utc", wall ? Utc(event.clock.value) : json::JsonValue::makeNull()},
            {"clock_key", event.clock.key.isEmpty() ? json::JsonValue::makeNull() : Str(event.clock.key)},
            {"clock_value", event.clock.key.isEmpty() ? json::JsonValue::makeNull() : Big(event.clock.value)},
            {"lane", Str(ReportLaneKey(event.anchor.lane))},
            {"segment", Big(event.anchor.segment)},
            {"sequence", Big(event.anchor.sequence)},
            {"source_sequence", Big(event.sourceSequence)},
            {"category", Str(ReportCategoryKey(event.category))},
            {"source_kind", Str(event.sourceKind)},
            {"pid", Num(event.pid)},
            {"process_creation", Big(event.creation)},
            {"process_name", Str(event.processName)},
            {"event", Str(event.event)},
            {"target", Str(event.target)}});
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
        json::JsonValue mixed = json::JsonValue::makeNull(); // 混合 ETW 通道。
        if (coverage.mixed)
        {
            mixed = json::JsonValue::makeObject(Object{{"api_end", Str(ReportEndKey(coverage.mixed->apiEnd))},
                {"etw_end", Str(ReportEndKey(coverage.mixed->etwEnd))},
                {"etw_last_segment", Big(coverage.mixed->etwLastOrdinal)},
                {"etw_verified_rows", Num(coverage.mixed->etwVerifiedRows)},
                {"etw_failed_segment", Big(coverage.mixed->etwFailedOrdinal)}});
        }
        json::JsonValue network = json::JsonValue::makeNull(); // 网络通道。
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
            {"rules", rules},
            {"qt_archive_dropped", coverage.qtArchiveDropped ? Num(*coverage.qtArchiveDropped) : json::JsonValue::makeNull()},
            {"capture_integrity", Embedded(coverage.captureIntegrityJson)},
            {"file_artifact_error", Str(coverage.fileArtifactError)},
            {"file_artifacts", Num(coverage.fileArtifacts)},
            {"callback_batch", Flag(coverage.hasCallbackBatch)},
            {"project_read_failed", Flag(coverage.projectReadFailed)}});
    }

    // TargetJson：监控目标与导出时现算的文件事实。
    json::JsonValue TargetJson(const ReportTarget& target)
    {
        const auto& file = target.file; // 文件事实。
        const auto facts = json::JsonValue::makeObject(Object{
            {"computed_at_export", Flag(true)},
            {"attempted", Flag(file.attempted)},
            {"computed", Flag(file.computed)},
            {"sha256", file.computed ? Str(file.sha256) : json::JsonValue::makeNull()},
            {"size", file.size >= 0 ? Num(static_cast<quint64>(file.size)) : json::JsonValue::makeNull()},
            {"signature_evaluated", Flag(file.signatureEvaluated)},
            {"has_signature", Flag(file.hasSignature)},
            {"signature_trusted", Flag(file.trusted)},
            {"publisher", Str(file.publisher)},
            {"skip_reason", file.skipReason.isEmpty() ? json::JsonValue::makeNull() : Str(file.skipReason)},
            {"win32_error", Num(file.error)},
            {"computed_utc", Utc(file.computedUtc)}});
        return json::JsonValue::makeObject(Object{
            {"pid", Num(target.pid)},
            {"process_creation", Big(target.creation)},
            {"process_creation_utc", Utc(target.creation)},
            {"image_path", Str(target.imagePath)},
            {"name", Str(target.name)},
            {"command_line", target.commandLine.isEmpty() ? json::JsonValue::makeNull() : Str(target.commandLine)},
            {"source", Str(target.source)},
            {"file", facts}});
    }

    // CaptureJson：监控方式、时间与原始计划/回执。
    json::JsonValue CaptureJson(const ReportCapture& capture)
    {
        return json::JsonValue::makeObject(Object{
            {"method", Str(capture.methodKey)},
            {"mixed_etw", Flag(capture.mixedEtw)},
            {"network", Flag(capture.network)},
            {"multi_process", Flag(capture.multiProcess)},
            {"requested_duration_ms", capture.requestedDurationMs ? Num(*capture.requestedDurationMs) : json::JsonValue::makeNull()},
            {"start_utc", Utc(capture.startUtc)},
            {"start_source", Str(capture.startSource)},
            {"first_event_utc", Utc(capture.firstEventUtc)},
            {"last_event_utc", Utc(capture.lastEventUtc)},
            {"target_exited", capture.targetExited ? Flag(*capture.targetExited) : json::JsonValue::makeNull()},
            {"exit_code", capture.exitCode ? Num(*capture.exitCode) : json::JsonValue::makeNull()},
            {"api_plan", Embedded(capture.apiPlanJson)},
            {"etw_plan", Embedded(capture.etwPlanJson)},
            {"startup", Embedded(capture.startupJson)},
            {"process_exit", Embedded(capture.processExitJson)},
            {"termination", Embedded(capture.terminationJson)}});
    }

    // ProcessJson：进程树与跨进程请求。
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
                {"parent_pid", node.hasParent ? Num(node.parentPid) : json::JsonValue::makeNull()},
                {"parent_creation", node.hasParent ? Big(node.parentCreation) : json::JsonValue::makeNull()},
                {"create_api", Str(node.createApi)},
                {"is_target", Flag(node.isTarget)},
                {"events", Num(node.events)},
                {"rule_hits", Num(node.hits)}}));
        }
        Array requests; // 跨进程请求。
        for (const auto& item : data.crossProcess)
        {
            requests.push_back(json::JsonValue::makeObject(Object{
                {"actor_pid", Num(item.actorPid)},
                {"actor_name", Str(item.actorName)},
                {"target_pid", Num(item.targetPid)},
                {"target_tid", Num(item.targetTid)},
                {"target_name", Str(item.targetName)},
                {"api", Str(item.api)},
                {"kind", json::JsonValue::makeInt(item.kind)}}));
        }
        return json::JsonValue::makeObject(Object{
            {"nodes", json::JsonValue::makeArray(std::move(nodes))},
            {"nodes_truncated", Flag(data.processesTruncated)},
            {"cross_process", json::JsonValue::makeArray(std::move(requests))},
            {"cross_process_total", Num(data.crossProcessTotal)},
            {"cross_process_limit", Num(kReportCrossProcessLimit)}});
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
                {"operations", json::JsonValue::makeObject(std::move(operations))}}));
        }
        return json::JsonValue::makeObject(Object{
            {"rows", json::JsonValue::makeArray(std::move(rows))},
            {"network_flows", Num(data.networkFlows)}});
    }

    // IocJson：各类 IOC 完整清单。
    json::JsonValue IocJson(const ReportData& data)
    {
        Object kinds; // 种类 → 清单。
        kinds.emplace_back("limit_per_kind", Num(data.iocLimit));
        for (std::size_t index = 0; index < kReportIocKindCount; ++index)
        {
            const auto& list = data.iocs[index]; // 一类 IOC。
            Array entries; // 条目。
            for (const auto& entry : list.entries)
            {
                Array pids; // 强归属 PID。
                for (const auto pid : entry.pids)
                {
                    pids.push_back(Num(pid));
                }
                Array weakPids; // 推测归属 PID。
                for (const auto pid : entry.weakPids)
                {
                    weakPids.push_back(Num(pid));
                }
                entries.push_back(json::JsonValue::makeObject(Object{
                    {"value", Str(entry.value)},
                    {"value_truncated", Flag(entry.valueTruncated)},
                    {"count", Num(entry.count)},
                    {"first_seen_utc", Utc(entry.firstUtc)},
                    {"pids", json::JsonValue::makeArray(std::move(pids))},
                    {"inferred_pids", json::JsonValue::makeArray(std::move(weakPids))},
                    {"pids_truncated", Flag(entry.pidsTruncated)},
                    {"operations", List(entry.operations)},
                    {"details", List(entry.details)}}));
            }
            kinds.emplace_back(ReportIocKindKey(static_cast<ReportIocKind>(index)).toStdString(),
                json::JsonValue::makeObject(Object{{"entries", json::JsonValue::makeArray(std::move(entries))},
                    {"dropped_occurrences", Num(list.dropped)}}));
        }
        return json::JsonValue::makeObject(std::move(kinds));
    }

    // CaptureError：记下失败环节、原因文字与错误码（Win32 码在失败后立即读取）。
    void CaptureError(ReportWriteResult& result, const char* stage, const QFileDevice& file, DWORD win32)
    {
        result.error = QString::fromLatin1(stage);
        result.errorText = file.errorString();
        result.errorCode = static_cast<quint32>(win32);
        result.fileError = static_cast<int>(file.error());
    }

    // WriteAll：把字节全部写入文件（允许短写继续），失败返回 false。
    bool WriteAll(QSaveFile& file, const char* data, qint64 length)
    {
        qint64 written = 0; // 已写字节。
        while (written < length)
        {
            const qint64 count = file.write(data + written, length - written); // 本次写入。
            if (count <= 0)
            {
                return false;
            }
            written += count;
        }
        return true;
    }
}

// 组装完整文档：身份 → 判定 → 覆盖范围 → 目标 → 监控方式 → 进程 → 时间线 → 规则 → 汇总 → IOC。
json::JsonValue BuildBehaviorReportJson(const ReportData& data)
{
    return json::JsonValue::makeObject(Object{
        {"schema", json::JsonValue::makeString(kReportJsonSchema)},
        {"generated_utc", Utc(data.identity.generatedUtc)},
        {"product_version", Str(data.identity.productVersion)},
        {"identity", IdentityJson(data.identity)},
        {"verdict", json::JsonValue::makeObject(Object{
            {"level", Str(ReportVerdictKey(data.verdict))},
            {"incomplete", Flag(data.incomplete)},
            {"basis", json::JsonValue::makeString("highest-matched-rule-severity")}})},
        {"coverage", CoverageJson(data.coverage)},
        {"target", TargetJson(data.target)},
        {"capture", CaptureJson(data.capture)},
        {"processes", ProcessJson(data)},
        {"timeline", TimelineJson(data)},
        {"rules", RulesJson(data)},
        {"behavior_summary", SummaryJson(data)},
        {"iocs", IocJson(data)}});
}

// 两份文件：都写完临时文件 → 先提交 JSON → 再提交 HTML；HTML 提交失败时删掉刚提交的 JSON。
ReportWriteResult WriteBehaviorReportFiles(const QString& htmlPath, const QString& jsonPath,
    const QByteArray& html, const json::JsonValue& document, const CancelCheck& isCanceled)
{
    ReportWriteResult result; // 结果。
    result.htmlPath = htmlPath;
    result.jsonPath = jsonPath;
    const auto canceled = [&isCanceled]() { return isCanceled && isCanceled(); };
    // 1) 打开两个临时文件。
    QSaveFile htmlFile(htmlPath); // HTML 临时文件。
    QSaveFile jsonFile(jsonPath); // JSON 临时文件。
    if (!htmlFile.open(QIODevice::WriteOnly))
    {
        CaptureError(result, "html-open", htmlFile, ::GetLastError());
        return result;
    }
    if (!jsonFile.open(QIODevice::WriteOnly))
    {
        CaptureError(result, "json-open", jsonFile, ::GetLastError());
        htmlFile.cancelWriting();
        return result;
    }
    // 2) 写 HTML。
    if (!WriteAll(htmlFile, html.constData(), html.size()))
    {
        CaptureError(result, "html-write", htmlFile, ::GetLastError());
        htmlFile.cancelWriting();
        jsonFile.cancelWriting();
        return result;
    }
    // 3) 流式写 JSON，每块检查一次取消。
    bool sinkCanceled = false; // 写入途中被取消。
    DWORD sinkError = 0; // 写入失败时的 Win32 错误码。
    const bool streamed = json::WriteJsonToSink(document, [&](std::string_view chunk)
    {
        if (canceled())
        {
            sinkCanceled = true;
            return false;
        }
        if (!WriteAll(jsonFile, chunk.data(), static_cast<qint64>(chunk.size())))
        {
            sinkError = ::GetLastError();
            return false;
        }
        return true;
    }, 2);
    if (!streamed || canceled())
    {
        result.canceled = sinkCanceled || canceled();
        if (!result.canceled)
        {
            CaptureError(result, "json-write", jsonFile, sinkError);
        }
        htmlFile.cancelWriting();
        jsonFile.cancelWriting();
        return result;
    }
    // 4) 提交：JSON 在前；HTML 提交失败时删除 JSON，保证两份同在或同不在。
    if (!jsonFile.commit())
    {
        CaptureError(result, "json-commit", jsonFile, ::GetLastError());
        htmlFile.cancelWriting();
        return result;
    }
    if (!htmlFile.commit())
    {
        CaptureError(result, "html-commit", htmlFile, ::GetLastError());
        QFile::remove(jsonPath);
        return result;
    }
    result.saved = true;
    return result;
}
}
