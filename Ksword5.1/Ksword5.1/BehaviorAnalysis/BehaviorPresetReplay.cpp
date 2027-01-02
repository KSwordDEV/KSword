#include "BehaviorPresetReplay.h"
#include "BehaviorRuleText.h"
#include "../Internationalization/LanguageManager.h"

#include <QStringList>
#include <algorithm>
#include <unordered_map>
#include <utility>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;
    namespace rule = Ksword::BehaviorAnalysis::Rules;

    // 按 UTF-8 解释规则引擎回执中的名称或 ID，返回给只读文本视口。
    QString DisplayUtf8(std::string_view bytes)
    {
        return QString::fromUtf8(bytes.data(), static_cast<qsizetype>(bytes.size()));
    }

    // 用当前配置的真实定义组织计数；即使窗口无命中也保留零条计数与规则顺序。
    std::vector<PresetReplayCount> CountPresetMatches(const rule::ApiPresetDatabase& database,
        rule::ApiPresetProfile profile, const rule::ApiPresetReport& report)
    {
        std::unordered_map<std::string_view, quint64> matchesById; // 仅在本函数借用回执的 ID。
        for (const auto& hit : report.matches)
        {
            ++matchesById[hit.ruleId];
        }
        const auto definitions = rule::ApiClassificationPresets(database, profile); // 本轮已验证的规则定义。
        std::vector<PresetReplayCount> counts; // 返回拥有文本的界面快照。
        counts.reserve(definitions.size());
        for (const auto& definition : definitions)
        {
            const auto& text = definition.description; // 同一个规则的双语释义和 ID。
            counts.push_back({DisplayUtf8(text.summary.empty() ? text.ruleId : text.summary),
                DisplayUtf8(text.summaryZh), matchesById[text.ruleId], DisplayUtf8(text.ruleId)});
        }
        return counts;
    }

    // 把读侧终态映射到稳定回执码，保留独立导入段的既有诊断。
    QString ArchiveEndCode(SegmentEnd end)
    {
        switch (end)
        {
        case SegmentEnd::Complete: return {};
        case SegmentEnd::Unavailable: return QStringLiteral("archive-unavailable");
        case SegmentEnd::Truncated: return QStringLiteral("archive-truncated");
        case SegmentEnd::Invalid: return QStringLiteral("archive-invalid");
        case SegmentEnd::Unsupported: return QStringLiteral("archive-unsupported");
        case SegmentEnd::PreviewLimit: return QStringLiteral("archive-preview-limit");
        case SegmentEnd::Canceled: return QStringLiteral("archive-canceled");
        case SegmentEnd::WrongSample: return QStringLiteral("archive-wrong-sample");
        case SegmentEnd::InvalidCheckpoint: return QStringLiteral("archive-invalid-checkpoint");
        default: return QStringLiteral("archive-incomplete");
        }
    }
}

// 使用同一个读端核对冻结身份、导入尾记和发布检查点，再执行纯值预置。
PresetReplayResult ReadBehaviorPresets(const PresetReplayRequest& request, const CancelCheck& isCanceled)
{
    const auto* sample = request.sample ? &*request.sample : nullptr; // 仅项目模式绑定目录身份。
    const auto segment = sample
        ? ReadOfflineSegment(SampleRawSegmentPath(*sample), isCanceled, sample, 0,
            SegmentProjection::ApiClues, request.window)
        : ReadOfflineSegment(request.path, isCanceled, nullptr, 0, SegmentProjection::ApiClues, request.window); // 段目录读至真实终态，单窗仍有界。
    PresetReplayResult result; // 只保留已核验证据和读取边界。
    result.end = segment.end;
    result.window = segment.rowWindow;
    const bool verifiedFollow = sample && segment.checkpoint == SegmentCheckpoint::ApiRawVerified &&
        segment.lastVerifiedOrdinal != 0; // 已核验的跟随前缀可以是空线索。
    if (segment.end != SegmentEnd::Complete && !verifiedFollow)
    {
        result.error = segment.checkpoint == SegmentCheckpoint::ApiLegacyUnpublished
            ? QStringLiteral("archive-unpublished-api-follow") : ArchiveEndCode(segment.end);
        result.firstUnverifiedSegment = segment.failedOrdinal;
        return result;
    }

    // 非 API 段与有效的零线索采样区分。独立段仅接受原有首段导入格式。
    if ((!segment.hasArchivedApi && !verifiedFollow) || segment.ordinal != 1 ||
        segment.projectId.isEmpty() || segment.sampleId.isEmpty())
    {
        result.error = QStringLiteral("archive-not-api-monitor-import");
        return result;
    }
    result.projectId = segment.projectId;
    result.sampleId = segment.sampleId;
    result.archiveSource = segment.apiArchiveSource; // 零行窗口仍继承已核验尾记或检查点的来源。
    if (verifiedFollow)
    {
        // 检查点计划标识来源，线索窗口为空时也能确认输入类型。
        result.archiveSource = segment.apiArchiveSource;
        result.recordedRulePresetSet = segment.recordedRulePresetSet;
        result.recordedRuleSourceSha256 = segment.recordedRuleSourceSha256;
    }
    if (sample)
    {
        result.sampleCreatedUtc = sample->sample.createdUtc;
        result.verifiedSegments = verifiedFollow ? segment.lastVerifiedOrdinal : segment.ordinal;
        if (segment.end != SegmentEnd::Complete)
        {
            result.firstUnverifiedSegment = segment.failedOrdinal ? segment.failedOrdinal : result.verifiedSegments + 1;
        }
    }

    // 翻窗只使用分类输入原序号；完整核验总量与单窗实际保留量独立，不把4096当作总数。
    const auto count = segment.windowRowCounts.find(Ksword::BehaviorAnalysis::ProjectEvidenceLane::Primary); // 本来源上界内总量。
    if (segment.rowWindowAvailable && count != segment.windowRowCounts.end() &&
        count->second > static_cast<quint64>(segment.rows.size()) && !segment.rows.isEmpty())
    {
        result.earlierBefore = std::min_element(segment.rows.cbegin(), segment.rows.cend(),
            [](const SegmentRow& left, const SegmentRow& right) { return left.sequence < right.sequence; })->sequence;
    }

    // 转码后的字符串在同步规则解释器返回前保持稳定，归档段号不进入求值器。
    std::vector<std::pair<QByteArray, QByteArray>> text; // 每行拥有导出名与分类的 UTF-8 字节。
    std::vector<rule::ArchivedApiObservation> observations; // 只读借用上方稳定存储。
    const auto rowCount = static_cast<std::size_t>(segment.rows.size()); // 本次规则输入窗口的大小。
    text.reserve(rowCount);
    observations.reserve(rowCount);
    result.matchSegments.reserve(rowCount);
    for (const auto& row : segment.rows)
    {
        if (isCanceled() || !row.archivedApi)
        {
            result.error = isCanceled() ? QStringLiteral("archive-canceled") : QStringLiteral("archive-missing-api-row");
            return result;
        }
        // 原始两套序号可跨段跳号。随同一行保存段号，避免按窗口位置重建证据坐标。
        const auto& clue = *row.archivedApi; // 读侧已对照原包核验的分类线索。
        if (observations.empty() && !verifiedFollow)
        {
            result.archiveSource = clue.archiveSource; // 旧单段导入的来源由已核验的整段尾记声明。
        }
        const auto& [api, family] = text.emplace_back(clue.api.toUtf8(), clue.family.toUtf8()); // 解释器借用的字节。
        std::optional<rule::ArchivedApiMemoryWriteReturn> returned; // 缺显式返回证据时仅提交原有分类。
        if (clue.memoryWriteReturn)
        {
            returned = rule::ArchivedApiMemoryWriteReturn{
                clue.memoryWriteReturn->returned, clue.memoryWriteReturn->statusCode};
        }
        observations.push_back({row.sequence, clue.sourceSequence,
            {api.constData(), static_cast<std::size_t>(api.size())},
            {family.constData(), static_cast<std::size_t>(family.size())}, returned});
        // 只复用读侧已经从同一原包解码的字段，不访问摘要、目标内存或候选目录。
        auto& evidence = observations.back().evidence;
        evidence.actorPid = row.pid.value_or(0);
        evidence.injection = clue.apiTransfer; // 历史回放保留同包写入身份、原调用结果及AMW1映射前缀。
        evidence.injectionOutcome = clue.apiTransferOutcome;
        evidence.writeMapping = clue.apiWriteMapping;
        evidence.memory = clue.apiMemoryLifecycle;
        evidence.apc = clue.apiApc;
        evidence.apcOutcome = clue.apcOutcome;
        evidence.context = clue.apiContext;
        evidence.contextOutcome = clue.contextOutcome;
        evidence.map = clue.apiSectionMap;
        evidence.mapReturn = clue.apiSectionMapReturn; // 历史规则沿用原V2，不从当前现场补采。
        evidence.mapPacket = clue.apiSectionMapPacket;
        evidence.mapOutcome = clue.sectionMapOutcome;
        evidence.resume = clue.apiThreadResume; // 回放与实时行详情使用同一AATR1字段，不丢弃未匹配的恢复调用。
        evidence.resumeOutcome = clue.resumeOutcome;
        evidence.nativeProcessCreate = clue.apiNativeProcessCreate; // ANPC1原NT返回进入正式回放，不借BOOL或Win32 flags。
        evidence.behavior = clue.behaviorObservation; // 文本归独立观察所有，求值期间保持稳定。
        evidence.sandbox = clue.sandboxObservation; // 正式回放与CLI保留相同业务来源输入。
        evidence.stack = clue.stackObservation; // 只用同包快照，不按当前进程重新采栈。
        evidence.stackNames = clue.stackNames; // 正则逐帧名称只来自同条归档观察。
        result.matchSegments.push_back(row.segmentOrdinal);
    }
    if (isCanceled())
    {
        result.error = QStringLiteral("archive-canceled");
        return result;
    }

    const auto database = rule::LoadApiPresetDatabase(); // 本次回放的两个配置共用同一份外置规则。
    if (!database.error.empty())
    {
        result.error = QStringLiteral("archive-preset-invalid");
        result.configError = DisplayUtf8(database.error);
        return result;
    }
    // 两种来源都已由正式读侧验证连续性；解释器只处理当前有界窗口。
    const auto analyze = [&](rule::ApiPresetProfile profile)
    {
        // 独立导入的连续性已由整段与尾记核验；历史窗口不再强求尾页序号等于归档总量。
        return rule::AnalyzeVerifiedApiPresetPage(database, observations, segment.verifiedApiClueRows, profile);
    };
    const auto grouped = analyze(rule::ApiPresetProfile::Grouped); // 按真实汇总配置求值。
    result.report = analyze(rule::ApiPresetProfile::ByCategory);
    if (grouped.error != rule::ApiPresetError::None || result.report.error != rule::ApiPresetError::None)
    {
        result.error = grouped.error == rule::ApiPresetError::InvalidPreset || result.report.error == rule::ApiPresetError::InvalidPreset
            ? QStringLiteral("archive-preset-invalid") : QStringLiteral("archive-projection-invalid");
        return result;
    }
    if (grouped.matches.size() != rowCount || result.report.matches.size() != rowCount)
    {
        result.error = QStringLiteral("archive-preset-invalid");
        return result;
    }
    // 两种分类都按相同的原始序号关联，避免将汇总 ID 或证据误挂到另一原包。
    result.groupRuleIds.reserve(rowCount);
    for (std::size_t position = 0; position < rowCount; ++position)
    {
        const auto& group = grouped.matches[position]; // 本条观测的汇总命中。
        const auto& category = result.report.matches[position]; // 本条观测的细分命中。
        const auto& observation = observations[position]; // 此处对应 matchSegments 中的段号。
        if (group.rawSequence != observation.rawSequence || group.sourceSequence != observation.sourceSequence ||
            category.rawSequence != observation.rawSequence || category.sourceSequence != observation.sourceSequence)
        {
            result.error = QStringLiteral("archive-projection-invalid");
            return result;
        }
        result.groupRuleIds.push_back(DisplayUtf8(group.ruleId));
    }
    result.presetSet = DisplayUtf8(database.presetSet);
    result.ruleSourceSha256 = DisplayUtf8(database.sourceSha256); // 与本轮已准备的谓词来自同一份文件。
    // 规则选择器：停用列表随结果一起交给命中页说明。
    for (const auto& id : database.disabledRules)
    {
        result.disabledRules << DisplayUtf8(id);
    }
    for (const auto& id : database.disabledSources)
    {
        result.disabledSources << DisplayUtf8(id);
    }
    result.disabledRuleCount = static_cast<qsizetype>(database.disabledRuleCount);
    result.groupedCounts = CountPresetMatches(database, rule::ApiPresetProfile::Grouped, grouped);
    result.categoryCounts = CountPresetMatches(database, rule::ApiPresetProfile::ByCategory, result.report);
    return result;
}

// 只分析了已保存部分时的一句话：结论在前，原因短句在括号里。
QString FormatPresetVerifiedPrefix(const PresetReplayResult& result)
{
    const auto reason = PresetReplayEndText(ArchiveEndCode(result.end)); // 后续数据不可用的原因。
    return reason.isEmpty()
        ? sourceText(QStringLiteral("只分析了已完整保存的部分。"))
        : sourceText(QStringLiteral("只分析了已完整保存的部分（%1）。")).arg(reason);
}

// 技术信息：采样数据确认到第几段、从第几段起未确认，附原始终止码。
QString PresetReplaySegmentText(const PresetReplayResult& result)
{
    if (!result.firstUnverifiedSegment)
    {
        return sourceText(QStringLiteral("已确认到第 %1 段")).arg(result.verifiedSegments);
    }
    return sourceText(QStringLiteral("已确认到第 %1 段，第 %2 段起未确认（%3）"))
        .arg(result.verifiedSegments).arg(result.firstUnverifiedSegment).arg(ArchiveEndCode(result.end));
}
}
