#include "OfflineSegmentBehavior.h"
#include "OfflineSegmentReader.h"
#include "SegmentEtwFilterProjection.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/SandboxEventProjection.h"

#include <utility>
#include <set>
#include <tuple>
#include <algorithm>

namespace ks::behavior_analysis
{
namespace
{
    namespace rule = Ksword::BehaviorAnalysis::Rules;

    // CopySelection：把规则库里实际生效的停用列表与条数写进投影，报告据此说明哪些规则没有运行。
    void CopySelection(const rule::ApiPresetDatabase& database, SegmentBehaviorProjection& projection)
    {
        for (const auto& id : database.disabledRules)
        {
            projection.disabledRules << QString::fromStdString(id);
        }
        for (const auto& id : database.disabledSources)
        {
            projection.disabledSources << QString::fromStdString(id);
        }
        projection.disabledRuleCount = static_cast<qsizetype>(database.disabledRuleCount);
    }

    // 输入当前已解码 API 行和稳定的 UTF-8 文本，返回同一原包的规则输入值。
    rule::ArchivedApiObservation BehaviorInput(const SegmentRow& row, const QByteArray& api, const QByteArray& family)
    {
        const auto& clue = *row.archivedApi; // 读取器已从完整原包独立解码的字段。
        rule::ArchivedApiObservation observation{row.sequence, clue.sourceSequence,
            {api.constData(), static_cast<std::size_t>(api.size())},
            {family.constData(), static_cast<std::size_t>(family.size())}}; // 求值期间借用调用方文本。
        if (clue.memoryWriteReturn)
        {
            observation.memoryWriteReturn = rule::ArchivedApiMemoryWriteReturn{
                clue.memoryWriteReturn->returned, clue.memoryWriteReturn->statusCode};
        }

        // 与预置回放共用原包字段；不从分类摘要、当前目标或候选链推断行为。
        auto& evidence = observation.evidence; // 当前原包专属的可空证据。
        evidence.actorPid = row.pid.value_or(0);
        evidence.injection = clue.apiTransfer; // 自写映像规则与CLI共用原AAIP1身份和返回，不从行摘要补值。
        evidence.injectionOutcome = clue.apiTransferOutcome;
        evidence.writeMapping = clue.apiWriteMapping;
        evidence.memory = clue.apiMemoryLifecycle;
        evidence.apc = clue.apiApc;
        evidence.apcOutcome = clue.apcOutcome;
        evidence.context = clue.apiContext;
        evidence.contextOutcome = clue.contextOutcome;
        evidence.map = clue.apiSectionMap;
        evidence.mapReturn = clue.apiSectionMapReturn; // 与CLI保持实际offset缺失/有效的同一语义。
        evidence.mapPacket = clue.apiSectionMapPacket;
        evidence.mapOutcome = clue.sectionMapOutcome;
        evidence.resume = clue.apiThreadResume; // 规则只消费原行已解码的恢复字段，不从IP匹配反推。
        evidence.resumeOutcome = clue.resumeOutcome;
        evidence.nativeProcessCreate = clue.apiNativeProcessCreate; // 与CLI共用严格NT结果及分域参数。
        evidence.processCreate = clue.apiProcessCreate; // 与CLI一致：新进程的PID、创建时间与创建标志。
        evidence.actorImagePath = row.processImagePath.toStdString(); // 采集时保存的调用方映像，进程名排除条件需要它。
        if (clue.targetProcessImage)
        {
            evidence.targetImagePath = clue.targetProcessImage->imagePath; // 采集时保存的新进程映像。
        }
        evidence.behavior = clue.behaviorObservation;
        evidence.sandbox = clue.sandboxObservation; // 同次原包来源，不能从API名自行准入。
        evidence.stack = clue.stackObservation; // 规则详情与求值使用相同的保存帧和预算状态。
        evidence.stackNames = clue.stackNames;
        return observation;
    }

    // 非API只消费本条已解码ETW或网络元字段，返回拥有型投影，不重新读档/解析TDH。
    std::optional<rule::SandboxEventProjection> OriginalInput(const SegmentRow& row)
    {
        if (row.network)
        {
            return rule::ProjectSandboxNetworkEvent(row.network->flow.observation, row.network->flow.capture);
        }
        if (row.archivedEtw && row.archivedEtw->filterProjection)
        {
            if (row.archivedEtw->processStartMaterial)
            {
                return rule::ProjectSandboxCorrelatedProcessStartEvent(row.archivedEtw->filterProjection->ruleEvent(),
                    *row.archivedEtw->processStartMaterial); // 只消费正式读侧核验的同条材料，缺命令行仍Unknown。
            }
            return rule::ProjectSandboxEtwEvent(row.archivedEtw->filterProjection->ruleEvent());
        }
        return {};
    }

    // 将同一原行的非API输入交给共用原文引擎；offset只绑定当前窗口，不充当来源序号。
    void AppendOriginalBehavior(const SegmentRow& row, qsizetype offset,
        const rule::ApiPresetDatabase& database, SegmentBehaviorProjection& projection)
    {
        const auto input = OriginalInput(row); // 仅使用本条已保存的同次事件字段。
        if (!input)
        {
            return;
        }
        auto result = rule::AnalyzeSandboxOriginalEvent(database, input->View()); // 正式原文规则入口。
        ++projection.analyzedRows;
        const quint64 sourceSequence = row.network ? row.network->flow.observation.producerSequence.value_or(0)
            : row.liveSourceSequence.value_or(0); // 未采来源流水保持0，不冒充Stored坐标。
        for (auto& behavior : result.behaviors)
        {
            projection.matches.append({offset, row.segmentOrdinal, row.sequence, sourceSequence,
                std::move(behavior), row.evidenceLane});
        }
        if (!result.diagnostics.isNull())
        {
            projection.diagnostics.append({offset, row.evidenceLane, row.segmentOrdinal, row.sequence,
                std::move(result.diagnostics)});
        }
    }

    // 详情显示已提交给原引擎的文本及quality；保留Known空串，不由rawFallback构造可匹配字段。
    QString OriginalInputText(const rule::SandboxEventProjection& projection)
    {
        using V = Ksword::Evidence::JsonValue;
        const auto event = projection.View(); // 所有视图仅在本函数持有投影期间使用。
        Ksword::Evidence::JsonObject fields; // 规则实际输入的拥有型详情，字段值与quality共同呈现。
        const auto add = [&](std::string name, std::string_view value, rule::Quality quality)
        {
            fields.emplace_back(std::move(name), V::makeObject({{"value", V::makeString(std::string(value))},
                {"quality", V::makeUInt(static_cast<std::uint64_t>(quality))}}));
        };
        add("eventType", event.eventType, event.eventTypeQuality);
        add("path", event.path, event.pathQuality);
        add("commandLine", event.commandLine, event.commandLineQuality);
        add("processName", event.processName, event.processNameQuality);
        add("source", event.source, event.sourceQuality);
        for (const auto& field : event.fields)
        {
            add("data." + std::string(field.name), field.value, field.quality);
        }
        if (!projection.sourceEvidence.isNull())
        {
            fields.emplace_back("sourceEvidence", projection.sourceEvidence); // 既有JSON详情完整保留ETW和callback双侧EvidenceRef。
        }
        return QString::fromStdString(Ksword::Evidence::WriteJson(V::makeObject(std::move(fields)), 2));
    }
}

// 同一原始行调用生产字段投影器，供已选详情显示实际提交给规则的字段。
QString OfflineSegmentBehaviorInputs(const SegmentRow& row)
{
    if (!row.archivedApi)
    {
        const auto projection = OriginalInput(row); // 非API沿与求值一致的同包投影，不做二次解码。
        return projection ? OriginalInputText(*projection) : QString();
    }
    const auto& clue = *row.archivedApi; // 已验证读取器拥有的本行原包解码结果。
    if (clue.family.isEmpty())
    {
        return {}; // 普通调用没有分类规则输入；原始参数仍由详情的原包字段完整呈现。
    }
    const auto api = clue.api.toUtf8(); // 保活到投影与格式化结束的精确导出名。
    const auto family = clue.family.toUtf8(); // 保活到投影与格式化结束的稳定类别。
    const auto observation = BehaviorInput(row, api, family); // 复用规则求值使用的同一证据组装。
    const auto fields = rule::ProjectApiPresetFields(observation.api, observation.family,
        clue.memoryWriteReturn, observation.evidence); // 投影器接收证据层返回值，规则层副本仅用于求值。
    const auto text = rule::FormatApiPresetFields(fields); // 只显示生产投影中已知的字段值。
    return QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size()));
}

// 段内草稿消费单条原行，按独立摘要上界保留命中；不提前提交到采样快照。
void RetainSegmentBehavior(SegmentBehaviorHistory& history, const SegmentRow& row,
    const SegmentRowWindow& window, const rule::ApiPresetDatabase& database)
{
    history.sourceSha256 = QString::fromStdString(database.sourceSha256);
    if (!database.error.empty())
    {
        history.error = QString::fromStdString(database.error);
        return;
    }
    if (!window.containsSemantic(row.evidenceLane, row.sequence))
    {
        return;
    }
    bool matched = false; // 只保留正式规则引擎实际命中的同包依据。
    if (row.archivedApi && !row.archivedApi->family.isEmpty())
    {
        const auto api = row.archivedApi->api.toUtf8();
        const auto family = row.archivedApi->family.toUtf8();
        const std::vector<rule::ArchivedApiObservation> input{BehaviorInput(row, api, family)};
        const auto report = rule::AnalyzeVerifiedApiPresetPage(database, input, 1, rule::ApiPresetProfile::ByCategory);
        if (report.error != rule::ApiPresetError::None || report.matches.size() != 1)
        {
            // 规则配置本身的问题（例如同一分类被两条分类规则同时匹配）报“规则无效”，
            // 让用户去改规则文件；只有引擎返回的条数与输入对不上时才报“结果与记录对不上”。
            history.error = report.error == rule::ApiPresetError::InvalidPreset
                ? QStringLiteral("archive-preset-invalid") : QStringLiteral("archive-projection-invalid");
            return;
        }
        const auto& hit = report.matches.front();
        matched = !hit.behaviors.empty() || hit.behavior.has_value();
    }
    else if (!row.archivedApi)
    {
        const auto input = OriginalInput(row);
        matched = input && !rule::AnalyzeSandboxOriginalEvent(database, input->View()).behaviors.empty();
    }
    if (!matched)
    {
        return;
    }
    ++history.eligibleRows[row.evidenceLane];
    if (history.rows.size() == 1024)
    {
        const auto oldest = std::min_element(history.rows.begin(), history.rows.end(), [](const auto& a, const auto& b) {
            return a.sequence < b.sequence;
        });
        if (row.sequence < oldest->sequence)
        {
            return;
        }
        history.rows.erase(oldest);
    }
    history.rows.push_back(row);
}

// 整段核验后合并摘要草稿，逐来源保留1024条热依据，累计资格计数不裁剪。
void MergeSegmentBehaviorHistory(SegmentBehaviorHistory& target, const SegmentBehaviorHistory& page)
{
    if (page.sourceSha256.isEmpty())
    {
        return;
    }
    if (!target.sourceSha256.isEmpty() && target.sourceSha256 != page.sourceSha256)
    {
        target.error = QStringLiteral("archive-projection-invalid");
        return;
    }
    target.sourceSha256 = page.sourceSha256;
    if (!page.error.isEmpty())
    {
        target.error = page.error;
    }
    for (const auto& [lane, count] : page.eligibleRows)
    {
        target.eligibleRows[lane] += count;
    }
    target.rows.insert(target.rows.end(), page.rows.begin(), page.rows.end());
    std::stable_sort(target.rows.begin(), target.rows.end(), [](const auto& a, const auto& b) {
        return std::tie(a.evidenceLane, a.sequence) < std::tie(b.evidenceLane, b.sequence);
    });
    std::map<Ksword::BehaviorAnalysis::ProjectEvidenceLane, std::size_t> counts; // 每路独立热配额。
    std::deque<SegmentRow> retained; // 不复制全历史正文，只保留本次热依据。
    for (auto row = target.rows.rbegin(); row != target.rows.rend(); ++row)
    {
        if (counts[row->evidenceLane]++ < 1024)
        {
            retained.push_front(std::move(*row));
        }
    }
    target.rows.swap(retained);
}

// 发布前把窗口外摘要依据加入模型，显式标记semanticOnly；不改变原始窗口预算。
void PublishSegmentBehaviorHistory(SegmentSnapshot& snapshot)
{
    std::set<std::tuple<Ksword::BehaviorAnalysis::ProjectEvidenceLane, quint64, quint64>> present; // 完整原包坐标去重。
    for (const auto& row : snapshot.rows)
    {
        present.emplace(row.evidenceLane, row.segmentOrdinal, row.sequence);
    }
    for (auto row : snapshot.behaviorHistory.rows)
    {
        if (present.emplace(row.evidenceLane, row.segmentOrdinal, row.sequence).second)
        {
            row.semanticOnly = true;
            snapshot.rows.append(std::move(row));
        }
    }
    std::stable_sort(snapshot.rows.begin(), snapshot.rows.end(), [](const SegmentRow& a, const SegmentRow& b) {
        return std::tie(a.evidenceLane, a.sequence, a.segmentOrdinal) < std::tie(b.evidenceLane, b.sequence, b.segmentOrdinal);
    });
}

// 在后台将当前原始行与独立摘要依据投影到同一份模型快照。
void ProjectOfflineSegmentBehavior(SegmentSnapshot& snapshot, const CancelCheck& isCanceled, rule::ApiPresetLoadCache* cache)
{
    const bool verifiedFollow = ((snapshot.checkpoint == SegmentCheckpoint::ApiRawVerified ||
        snapshot.checkpoint == SegmentCheckpoint::Verified || snapshot.checkpoint == SegmentCheckpoint::QtRawVerified) &&
        snapshot.lastVerifiedOrdinal != 0) ||
        (snapshot.rowWindowAvailable && snapshot.networkReadback && snapshot.networkReadback->lastOrdinal != 0);
    if (snapshot.live || isCanceled() || (!verifiedFollow &&
        snapshot.end != SegmentEnd::Complete))
    {
        return;
    }

    SegmentBehaviorProjection projection; // 失败时不发布任何部分命中。
    projection.state = SegmentBehaviorState::Failed;
    if (!snapshot.behaviorHistory.error.isEmpty())
    {
        projection.error = snapshot.behaviorHistory.error;
        snapshot.behavior = std::move(projection);
        return;
    }
    std::vector<std::pair<QByteArray, QByteArray>> text; // 每行的精确导出名与分类 UTF-8 存储。
    std::vector<rule::ArchivedApiObservation> observations; // 求值器借用稳定文本，字段值归自身所有。
    QList<qsizetype> rowOffsets; // 将引擎返回顺序映射回同一快照的原始行。
    text.reserve(static_cast<std::size_t>(snapshot.rows.size()));
    observations.reserve(static_cast<std::size_t>(snapshot.rows.size()));
    for (qsizetype offset = 0; offset < snapshot.rows.size(); ++offset)
    {
        if (isCanceled())
        {
            return;
        }
        const auto& row = snapshot.rows.at(offset); // 混采中忽略非 API 原行，不改变其坐标。
        if (!row.archivedApi || row.archivedApi->family.isEmpty())
        {
            continue; // 未分类调用保留原包展示，不交给要求非空分类的规则页引擎。
        }
        const auto& clue = *row.archivedApi; // 同一已核验原包的规则输入。
        const auto& [api, family] = text.emplace_back(clue.api.toUtf8(), clue.family.toUtf8());
        observations.push_back(BehaviorInput(row, api, family));
        rowOffsets.append(offset);
    }

    // 仅规则文件在这里加载一次；归档沿用原读取结果，不调用 ReadBehaviorPresets 再读档。
    const auto prepared = cache ? rule::LoadApiPresetDatabase(*cache)
        : std::make_shared<const rule::ApiPresetDatabase>(rule::LoadApiPresetDatabase());
    const auto& database = *prepared; // 活动追读字节未变时不再准备整份规则；仍用真实当前文件。
    projection.presetSet = QString::fromStdString(database.presetSet);
    projection.sourceSha256 = QString::fromStdString(database.sourceSha256);
    CopySelection(database, projection);
    if (!database.error.empty())
    {
        projection.error = QString::fromStdString(database.error);
        snapshot.behavior = std::move(projection);
        return;
    }
    if (isCanceled())
    {
        return;
    }
    // 当前已验业务分类还包括加载调用；旧归档线索累计数不包含它们，不能据此拒绝整页。
    const auto report = rule::AnalyzeVerifiedApiPresetPage(database, observations,
        observations.size(), rule::ApiPresetProfile::ByCategory); // 保留原包及来源流水核验，不改旧档计数。
    if (report.error != rule::ApiPresetError::None || report.matches.size() != observations.size())
    {
        // 与逐行保留相同：规则配置问题报“规则无效”，其余报“结果与记录对不上”。
        projection.error = report.error == rule::ApiPresetError::InvalidPreset
            ? QStringLiteral("archive-preset-invalid") : QStringLiteral("archive-projection-invalid");
        snapshot.behavior = std::move(projection);
        return;
    }

    // 逐条核对引擎返回的双坐标；普通分类没有 behavior 时不会产生行为树叶项。
    projection.analyzedRows = static_cast<qsizetype>(report.analyzedRows);
    for (std::size_t position = 0; position < report.matches.size(); ++position)
    {
        if (isCanceled())
        {
            return;
        }
        const auto& hit = report.matches[position]; // 本次求值拥有的真实匹配结果。
        const auto& row = snapshot.rows.at(rowOffsets.at(static_cast<qsizetype>(position))); // 原段和原包坐标。
        if (hit.rawSequence != row.sequence || hit.sourceSequence != row.archivedApi->sourceSequence)
        {
            projection.matches.clear();
            projection.diagnostics.clear(); // 坐标校验失败时不发布前面行的部分规则诊断。
            projection.error = QStringLiteral("archive-projection-invalid");
            snapshot.behavior = std::move(projection);
            return;
        }
        if (!hit.behaviors.empty())
        {
            // 一条原包可以命中多条独立规则；行为树保留全部释义，事件表仍只有原来的一行。
            for (const auto& behavior : hit.behaviors) // 同次求值已冻结的规则及来源。
            {
                projection.matches.append({rowOffsets.at(static_cast<qsizetype>(position)), row.segmentOrdinal,
                    hit.rawSequence, hit.sourceSequence, behavior, row.evidenceLane});
            }
        }
        else if (hit.behavior)
        {
            projection.matches.append({rowOffsets.at(static_cast<qsizetype>(position)), row.segmentOrdinal,
                hit.rawSequence, hit.sourceSequence, *hit.behavior, row.evidenceLane});
        }
        if (!hit.diagnostics.isNull())
        {
            projection.diagnostics.append({rowOffsets.at(static_cast<qsizetype>(position)), row.evidenceLane,
                row.segmentOrdinal, row.sequence, hit.diagnostics});
        }
    }
    // 非API原行使用同一个已准备数据库，结果仍绑定本快照的通道、段和原序号。
    for (qsizetype offset = 0; offset < snapshot.rows.size(); ++offset)
    {
        if (isCanceled())
        {
            return;
        }
        const auto& row = snapshot.rows.at(offset);
        if (row.archivedApi)
        {
            continue; // API路径已经发布自有分类和全部原引擎命中，不重复求值。
        }
        AppendOriginalBehavior(row, offset, database, projection);
    }
    projection.state = SegmentBehaviorState::Ready;
    snapshot.behavior = std::move(projection);
}

// 只由活采worker创建；不在UI预览、ETW回调或每个事件中重新加载profile。
LiveSegmentBehaviorProjector::LiveSegmentBehaviorProjector()
    : m_database(rule::LoadApiPresetDatabase())
{
}

// 最终窗口一次组装行为投影，保留重叠原行的求值结果，滚出窗口的缓存同时淘汰。
void LiveSegmentBehaviorProjector::project(SegmentSnapshot& snapshot, const CancelCheck& isCanceled)
{
    if (!snapshot.live || isCanceled())
    {
        return;
    }
    SegmentBehaviorProjection projection; // 当前最终窗口的拥有型结果，不声称已归档。
    projection.presetSet = QString::fromStdString(m_database.presetSet);
    projection.sourceSha256 = QString::fromStdString(m_database.sourceSha256);
    CopySelection(m_database, projection);
    if (!m_database.error.empty())
    {
        projection.state = SegmentBehaviorState::Failed;
        projection.error = QString::fromStdString(m_database.error);
        snapshot.behavior = std::move(projection);
        return;
    }
    std::map<quint64, SegmentBehaviorProjection> retained; // 只转移当前窗口的ETW行，空命中也缓存。
    for (qsizetype offset = 0; offset < snapshot.rows.size(); ++offset)
    {
        if (isCanceled())
        {
            return; // 取消的局部结果不发布，原取消流程负责结束采集。
        }
        const auto& row = snapshot.rows.at(offset); // sequence在同一live采样内不复用。
        if (!row.archivedEtw || !row.archivedEtw->filterProjection)
        {
            continue; // 进程活动区间不是ETW原事件，不假装可用于原文规则。
        }
        auto cached = m_rows.extract(row.sequence); // 旧行直接复用，不重跑601条历史规则。
        if (cached.empty())
        {
            SegmentBehaviorProjection evaluated; // 新原行只调用与离线共用的求值函数一次。
            AppendOriginalBehavior(row, 0, m_database, evaluated);
            retained.emplace(row.sequence, std::move(evaluated));
        }
        else
        {
            retained.insert(std::move(cached));
        }
        const auto& result = retained.at(row.sequence); // 缓存保留原lane/segment/sequence，不重编号。
        projection.analyzedRows += result.analyzedRows;
        for (auto match : result.matches)
        {
            match.rowOffset = offset; // 仅重定位窗口下标，零段号仍表示未提交活行。
            projection.matches.append(std::move(match));
        }
        for (auto diagnostic : result.diagnostics)
        {
            diagnostic.rowOffset = offset;
            projection.diagnostics.append(std::move(diagnostic));
        }
    }
    m_rows.swap(retained); // 清除所有已滚出窗口的行，不积累全程历史。
    projection.state = SegmentBehaviorState::Ready;
    snapshot.behavior = std::move(projection);
}

}
