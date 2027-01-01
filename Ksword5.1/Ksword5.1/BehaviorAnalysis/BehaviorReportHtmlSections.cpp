#include "BehaviorReportHtmlParts.h"

#include <QStringList>

#include <algorithm>
#include <functional>
#include <map>
#include <utility>
#include <vector>

// ============================================================
// BehaviorReportHtmlSections.cpp
// 作用：HTML 报告的三块正文：
// - 进程树与时间线（进程树、跨进程操作、按时间排列的关键行为）；
// - 规则命中与证据（规则身份说明、规则统计、命中明细与依据）；
// - 行为汇总与 IOC（分类计数、各类 IOC 清单）。
// 每块开头写明数据来源与覆盖范围；样本内容只经 Writer::value / Writer::text 输出。
// ============================================================

namespace ks::behavior_analysis::report::html
{
namespace
{
    using Instance = std::pair<quint32, quint64>;

    // kTreeDepthLimit：进程树最大展开层数（防止异常数据形成过深嵌套）。
    constexpr int kTreeDepthLimit = 64;
    // kBasisItemsShown：每条命中最多显示的依据条数。
    constexpr std::size_t kBasisItemsShown = 32;

    // RuleTitle：按报告语言选规则标题；没有标题时用说明，再没有用规则 ID。
    QString RuleTitle(const Writer& writer, const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior)
    {
        const auto& title = writer.chinese() && !behavior.titleZh.empty() ? behavior.titleZh : behavior.title; // 标题原值。
        const auto& summary = writer.chinese() && !behavior.summaryZh.empty() ? behavior.summaryZh : behavior.summary; // 说明原值。
        if (!title.empty())
        {
            return QString::fromStdString(title);
        }
        return summary.empty() ? QString::fromStdString(behavior.ruleId) : QString::fromStdString(summary);
    }

    // StatTitle：规则统计的标题（按语言选中文或默认标题）。
    QString StatTitle(const Writer& writer, const ReportRuleStat& stat)
    {
        const auto& title = writer.chinese() && !stat.titleZh.isEmpty() ? stat.titleZh : stat.title; // 标题。
        return title.isEmpty() ? stat.ruleId : title;
    }

    // SourceLabel：规则来源（已转义）；未登记的来源显示原 ID。
    QString SourceLabel(const Writer& writer, const QString& sourceId)
    {
        const auto source = LookupSource(kRuleSourceTexts, sourceId); // 登记的源文。
        return source.isEmpty() ? writer.value(sourceId, 256) : writer.label(source);
    }

    // EvidenceLabel：证据级别（已转义）；未登记的代码原样显示。
    QString EvidenceLabel(const Writer& writer, const QString& code)
    {
        if (code.isEmpty())
        {
            return writer.label(QStringLiteral("未知"));
        }
        const auto source = LookupSource(kEvidenceTexts, code); // 登记的源文。
        return source.isEmpty() ? writer.value(code, 256) : writer.label(source);
    }

    // TableHead：输出表头（labels 为已转义的列名）并打开 tbody。
    void TableHead(Writer& writer, const QStringList& labels)
    {
        QString head = QStringLiteral("<table><thead><tr>"); // 表头。
        for (const auto& label : labels)
        {
            head += QStringLiteral("<th>") + label + QStringLiteral("</th>");
        }
        writer.raw(head + QStringLiteral("</tr></thead><tbody>\n"));
    }

    // Cell：普通单元格；MonoCell：等宽、可断行的值单元格；NumCell：右对齐数字。
    QString Cell(const QString& escaped)
    {
        return QStringLiteral("<td>") + escaped + QStringLiteral("</td>");
    }

    QString MonoCell(const QString& escaped)
    {
        return QStringLiteral("<td class=\"v\">") + escaped + QStringLiteral("</td>");
    }

    QString NumCell(quint64 value)
    {
        return QStringLiteral("<td class=\"num\">") + QString::number(value) + QStringLiteral("</td>");
    }

    // NodeLine：进程树一个节点的内容（名称、PID、创建时间、事件与命中数、创建方式、路径）。
    QString NodeLine(const Writer& writer, const ReportProcessNode& node)
    {
        QString line = QStringLiteral("<span class=\"pname\">")
            + (node.name.isEmpty() ? writer.label(QStringLiteral("未知")) : writer.value(node.name, 512))
            + QStringLiteral("</span>"); // 节点行。
        if (node.isTarget)
        {
            line += QStringLiteral("<span class=\"targetmark\">") + writer.label(QStringLiteral("（监控目标）"))
                + QStringLiteral("</span>");
        }
        QStringList meta; // 附加信息（已转义）。
        meta.append(writer.text(QStringLiteral("PID ") + QString::number(node.pid)));
        if (node.creation != 0)
        {
            meta.append(writer.text(writer.tr(QStringLiteral("创建于 %1")).arg(ReportFiletimeText(node.creation))));
        }
        meta.append(writer.text(writer.tr(QStringLiteral("事件 %1")).arg(node.events)));
        if (node.hits != 0)
        {
            meta.append(writer.text(writer.tr(QStringLiteral("命中 %1")).arg(node.hits)));
        }
        if (!node.createApi.isEmpty())
        {
            meta.append(writer.text(writer.tr(QStringLiteral("创建方式：%1")).arg(node.createApi)));
        }
        line += QStringLiteral("<br><span class=\"small\">") + meta.join(QStringLiteral(" · ")) + QStringLiteral("</span>");
        if (!node.imagePath.isEmpty())
        {
            line += QStringLiteral("<br><span class=\"small v\">") + writer.value(node.imagePath) + QStringLiteral("</span>");
        }
        return line;
    }

    // AppendProcessTree：按“创建者 → 子进程”嵌套输出；没有创建者记录的进程作为根。
    void AppendProcessTree(Writer& writer, const ReportData& data)
    {
        const auto& nodes = data.processes; // 节点（按创建时间排序）。
        if (nodes.empty())
        {
            writer.note(writer.label(QStringLiteral("采样里没有进程记录。")));
            return;
        }
        // 1) 建立实例索引与子进程表。
        std::map<Instance, std::size_t> index; // 实例 → 下标。
        for (std::size_t position = 0; position < nodes.size(); ++position)
        {
            index.emplace(Instance{nodes[position].pid, nodes[position].creation}, position);
        }
        std::map<Instance, std::vector<std::size_t>> children; // 创建者 → 子进程下标。
        std::vector<std::size_t> roots; // 根节点下标。
        for (std::size_t position = 0; position < nodes.size(); ++position)
        {
            const auto& node = nodes[position]; // 当前节点。
            const Instance parent{node.parentPid, node.parentCreation}; // 创建者实例。
            const Instance self{node.pid, node.creation}; // 自身实例。
            if (node.hasParent && parent != self && index.contains(parent))
            {
                children[parent].push_back(position);
            }
            else
            {
                roots.push_back(position);
            }
        }
        // 2) 深度优先输出，已输出的节点不再重复（防止异常数据成环）。
        std::vector<char> shown(nodes.size(), 0); // 是否已输出。
        std::function<void(std::size_t, int)> emitNode = [&](std::size_t position, int depth)
        {
            shown[position] = 1;
            const auto& node = nodes[position]; // 当前节点。
            writer.raw(QStringLiteral("<li>") + NodeLine(writer, node));
            const auto found = children.find(Instance{node.pid, node.creation}); // 子进程。
            if (found != children.end() && depth < kTreeDepthLimit)
            {
                writer.raw(QStringLiteral("<ul class=\"tree\">\n"));
                for (const auto child : found->second)
                {
                    if (!shown[child])
                    {
                        emitNode(child, depth + 1);
                    }
                }
                writer.raw(QStringLiteral("</ul>"));
            }
            writer.raw(QStringLiteral("</li>\n"));
        };
        writer.raw(QStringLiteral("<ul class=\"treeroot\">\n"));
        for (const auto root : roots)
        {
            if (!shown[root])
            {
                emitNode(root, 0);
            }
        }
        for (std::size_t position = 0; position < nodes.size(); ++position)
        {
            if (!shown[position])
            {
                emitNode(position, 0);
            }
        }
        writer.raw(QStringLiteral("</ul>\n"));
        if (data.processesTruncated)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("进程过多，只列出前 %1 个。")).arg(nodes.size())), true);
        }
    }

    // AppendCrossProcess：跨进程操作表。
    void AppendCrossProcess(Writer& writer, const ReportData& data)
    {
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("跨进程操作")) + QStringLiteral("</h3>\n"));
        writer.note(writer.text(writer.tr(QStringLiteral("最近窗口和保留的候选中，已确认跨进程的请求共 %1 条，列出 %2 条。"))
            .arg(data.crossProcessTotal).arg(data.crossProcess.size())));
        if (data.sameProcessTotal || data.unknownProcessTotal)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("另有本进程操作 %1 条，进程身份无法确认的操作 %2 条。"))
                .arg(data.sameProcessTotal).arg(data.unknownProcessTotal)));
        }
        if (data.crossProcess.empty())
        {
            writer.note(writer.label(QStringLiteral("未发现身份明确的跨进程操作。")));
            return;
        }
        TableHead(writer, {writer.label(QStringLiteral("发起进程")), writer.label(QStringLiteral("目标")), writer.text(QStringLiteral("API"))});
        for (const auto& item : data.crossProcess)
        {
            QString target = writer.processLabel(item.targetPid, item.targetName); // 目标进程。
            if (item.targetTid != 0)
            {
                target += QStringLiteral("<br><span class=\"small\">")
                    + writer.text(writer.tr(QStringLiteral("线程 %1")).arg(item.targetTid)) + QStringLiteral("</span>");
            }
            writer.raw(QStringLiteral("<tr>") + Cell(writer.processLabel(item.actorPid, item.actorName)) + Cell(target)
                + MonoCell(writer.value(item.api, 256)) + QStringLiteral("</tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
    }

    // 事件归属与原始报头分开显示，命中详情和时间线采用同一种写法。
    QString EventProcess(const Writer& writer, const ReportEventRef& event)
    {
        if (event.attribution == QLatin1String("monitor-path"))
        {
            return writer.label(QStringLiteral("监控文件访问")) + QStringLiteral(" · PID ") + QString::number(event.contextPid);
        }
        if (event.pid == 0 && event.contextPid)
        {
            const auto format = event.attribution == QLatin1String("network-inferred")
                ? QStringLiteral("推测 PID %1") : QStringLiteral("仅报头 PID %1"); // 仅是上下文线索。
            return writer.text(writer.tr(format).arg(event.contextPid));
        }
        return writer.processLabel(event.pid, event.processName);
    }

    // 只展示解码器明确给出的调用结果，不能从 API 返回推断服务器已接收请求。
    QString EventName(const Writer& writer, const ReportEventRef& event)
    {
        auto label = writer.eventLabel(event); // 事件名已完成转义。
        if (event.apiSucceeded)
        {
            label += QStringLiteral("<br>") + writer.label(*event.apiSucceeded
                ? QStringLiteral("API 返回成功") : QStringLiteral("API 返回失败"));
        }
        return label;
    }

    // AppendTimeline：关键行为时间线。
    void AppendTimeline(Writer& writer, const ReportData& data)
    {
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("时间线")) + QStringLiteral("</h3>\n"));
        writer.note(writer.text(writer.tr(QStringLiteral(
            "列出进程创建、文件写入、注册表修改、网络连接、跨进程操作与规则命中等关键行为，同一进程对同一对象的重复操作合并计数，最多 %1 条。"))
            .arg(data.timelineLimit)));
        AppendWindowOnlyNote(writer, data);
        const auto listed = static_cast<quint64>(data.timeline.size()); // 已列出条数。
        if (data.timelineCandidates > listed)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("关键行为共 %1 条，超出上限，未列出 %2 条（优先保留规则命中，其余取最早的）。"))
                .arg(data.timelineCandidates).arg(data.timelineCandidates - listed)), true);
        }
        if (data.timeline.empty())
        {
            writer.note(writer.label(QStringLiteral("没有关键行为。")));
            return;
        }
        // 规则 ID → 标题，时间线里显示规则名称。
        std::map<QString, QString> titles; // 规则标题表。
        for (const auto& stat : data.ruleStats)
        {
            titles.emplace(stat.ruleId, StatTitle(writer, stat));
        }
        TableHead(writer, {writer.label(QStringLiteral("时间")), writer.label(QStringLiteral("进程")),
            writer.label(QStringLiteral("类别")), writer.label(QStringLiteral("事件")), writer.label(QStringLiteral("对象")),
            writer.label(QStringLiteral("次数")), writer.label(QStringLiteral("规则"))});
        for (const auto& item : data.timeline)
        {
            const auto& event = item.event; // 事件摘要。
            QString rules; // 规则列（已转义）。
            if (item.ruleHit)
            {
                QStringList names; // 命中的规则名称。
                for (const auto& ruleId : item.ruleIds)
                {
                    const auto found = titles.find(ruleId); // 标题。
                    names.append(found == titles.end() ? ruleId : found->second);
                }
                rules = writer.severityBadge(item.severity) + QStringLiteral("<br>") + writer.value(names.join(QStringLiteral("；")), 1024);
            }
            writer.raw(QStringLiteral("<tr>") + Cell(writer.clock(event.clock))
                + Cell(EventProcess(writer, event))
                + Cell(writer.categoryLabel(ReportCategoryKey(event.category)))
                + MonoCell(EventName(writer, event))
                + MonoCell(writer.value(event.target, 1024))
                + NumCell(item.repeats)
                + Cell(rules) + QStringLiteral("</tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
    }

    // AppendRuleNotes：规则身份与覆盖范围说明（按当前规则文件回放）。
    void AppendRuleNotes(Writer& writer, const ReportData& data)
    {
        const auto& coverage = data.coverage; // 覆盖范围。
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("数据来源与覆盖范围")) + QStringLiteral("</h3>\n"));
        const auto unknown = writer.tr(QStringLiteral("未知")); // 缺失值的写法。
        const auto orUnknown = [&unknown](const QString& text) { return text.isEmpty() ? unknown : text; };
        if (coverage.behaviorState == SegmentBehaviorState::Ready)
        {
            writer.note(writer.label(QStringLiteral("规则按当前规则文件回放，结果可能与采集时不同。")));
        }
        writer.note(writer.text(writer.tr(QStringLiteral("回放规则集：%1（摘要 %2）"))
            .arg(orUnknown(coverage.replayPresetSet), orUnknown(coverage.replaySourceSha256))));
        if (coverage.recordedPresetSet.isEmpty() && coverage.recordedSourceSha256.isEmpty())
        {
            writer.note(writer.label(QStringLiteral("采集时没有记录规则集。")));
        }
        else
        {
            writer.note(writer.text(writer.tr(QStringLiteral("采集时规则集：%1（摘要 %2）"))
                .arg(orUnknown(coverage.recordedPresetSet), orUnknown(coverage.recordedSourceSha256))));
            if (!coverage.replaySourceSha256.isEmpty() && !coverage.recordedSourceSha256.isEmpty()
                && coverage.replaySourceSha256.compare(coverage.recordedSourceSha256, Qt::CaseInsensitive) != 0)
            {
                writer.note(writer.label(QStringLiteral("回放用的规则与采集时不同。")), true);
            }
        }
        if (coverage.behaviorState != SegmentBehaviorState::Ready)
        {
            return; // 未运行时仅列出配置来源和诊断。
        }
        // 命中记录的覆盖：全采样命中数、列出数、上限与补读失败。
        quint64 eligible = 0; // 全采样命中记录数。
        for (const auto& [lane, count] : coverage.eligibleRows)
        {
            Q_UNUSED(lane);
            eligible += count;
        }
        writer.note(writer.text(writer.tr(QStringLiteral("全采样有 %1 条记录命中规则，报告列出 %2 条。"))
            .arg(eligible).arg(data.hitRowsListed)), data.hitRowsListed < eligible);
        if (data.hitsTruncated)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("命中记录超过上限 %1 条，其余没有列出。")).arg(data.hitRowLimit)), true);
        }
        if (coverage.earlierHitPagesFailed || !coverage.historyError.isEmpty())
        {
            writer.note(writer.label(QStringLiteral("读取更早的命中时有一页没有读完，命中可能不全。")), true);
        }
    }

    // AppendHitDetail：一条命中的证据块。
    void AppendHitDetail(Writer& writer, const ReportRuleHit& hit)
    {
        const auto& behavior = hit.behavior; // 命中规则。
        writer.raw(QStringLiteral("<div class=\"hit\"><h4>") + writer.severityBadge(hit.severity) + QStringLiteral(" ")
            + writer.value(RuleTitle(writer, behavior), 512) + QStringLiteral("</h4>\n<table class=\"kv\"><tbody>\n"));
        // 1) 命中的事件。
        writer.row(writer.label(QStringLiteral("时间")), writer.clock(hit.event.clock));
        writer.row(writer.label(QStringLiteral("进程")), EventProcess(writer, hit.event));
        writer.row(writer.label(QStringLiteral("事件")), EventName(writer, hit.event), true);
        writer.row(writer.label(QStringLiteral("对象")), writer.value(hit.event.target), true);
        // 2) 规则身份与来源署名。
        const auto summary = QString::fromStdString(writer.chinese() && !behavior.summaryZh.empty()
            ? behavior.summaryZh : behavior.summary); // 说明。
        if (!summary.isEmpty() && summary != RuleTitle(writer, behavior))
        {
            writer.row(writer.label(QStringLiteral("说明")), writer.value(summary));
        }
        writer.row(writer.label(QStringLiteral("证据级别")), EvidenceLabel(writer, QString::fromStdString(behavior.evidence)));
        writer.row(writer.label(QStringLiteral("规则 ID")), writer.value(QString::fromStdString(behavior.ruleId), 512), true);
        writer.row(writer.label(QStringLiteral("来源")), SourceLabel(writer, QString::fromStdString(behavior.sourceId)));
        if (!behavior.sourceRuleId.empty())
        {
            writer.row(writer.label(QStringLiteral("来源规则 ID")), writer.value(QString::fromStdString(behavior.sourceRuleId), 512), true);
        }
        if (!hit.attack.isEmpty())
        {
            writer.row(writer.text(QStringLiteral("ATT&CK")), writer.value(hit.attack.join(QStringLiteral(", ")), 512));
        }
        const auto author = ReportMetadataText(behavior.sourceMetadata, "author"); // 作者。
        const auto license = ReportMetadataText(behavior.sourceMetadata, "license"); // 许可。
        const auto url = ReportSourceUrl(behavior); // 原规则链接（纯文本显示）。
        if (!author.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("作者")), writer.value(author, 512));
        }
        if (!license.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("许可")), writer.value(license, 512));
        }
        if (!url.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("原规则链接")), writer.value(url, 2048), true);
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
        // 3) 依据：规则实际读到的条件与值（原样 JSON，转义后显示）。
        const auto& basis = behavior.basis; // 条件依据。
        if (basis.isNull())
        {
            writer.raw(QStringLiteral("</div>\n"));
            return;
        }
        writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral("依据")) + QStringLiteral("</p><ol class=\"basis\">"));
        std::vector<const Ksword::Evidence::JsonValue*> items; // 依据条目。
        if (const auto* array = basis.asArray())
        {
            for (const auto& item : *array)
            {
                items.push_back(&item);
            }
        }
        else
        {
            items.push_back(&basis);
        }
        for (std::size_t position = 0; position < items.size() && position < kBasisItemsShown; ++position)
        {
            writer.raw(QStringLiteral("<li class=\"v\">") + writer.value(QString::fromStdString(Ksword::Evidence::WriteJson(*items[position])))
                + QStringLiteral("</li>"));
        }
        writer.raw(QStringLiteral("</ol>\n</div>\n"));
    }
}

// 进程树与时间线。
void AppendProcessSection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"process\"><h2>") + writer.label(QStringLiteral("进程树与时间线")) + QStringLiteral("</h2>\n"));
    writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("进程树")) + QStringLiteral("</h3>\n"));
    writer.note(writer.label(QStringLiteral(
        "数据来源：采样中带 PID 与创建时间的进程创建记录（全采样）。只有 ETW 的采样没有父子关系，进程平铺显示。")));
    // 两类记录仍进入全量统计和 IOC，未作为目标进程主动操作计数。
    if (data.coverage.contextRows || data.coverage.monitorFileRows)
    {
        writer.note(writer.text(writer.tr(QStringLiteral("仅有上下文的记录 %1 条，监控文件访问 %2 条。两类记录均未计入进程事件数。"))
            .arg(data.coverage.contextRows).arg(data.coverage.monitorFileRows)));
    }
    AppendProcessTree(writer, data);
    AppendCrossProcess(writer, data);
    AppendTimeline(writer, data);
    writer.raw(QStringLiteral("</section>\n"));
}

// 规则命中与证据。
void AppendRulesSection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"rules\"><h2>") + writer.label(QStringLiteral("规则命中与证据")) + QStringLiteral("</h2>\n"));
    AppendRuleNotes(writer, data);
    if (data.coverage.behaviorState != SegmentBehaviorState::Ready)
    {
        writer.note(data.coverage.behaviorState == SegmentBehaviorState::Failed
            ? writer.text(writer.tr(QStringLiteral("规则文件没有读取成功（%1）。")).arg(data.coverage.behaviorError))
            : writer.label(QStringLiteral("这次读取没有运行规则。")), true);
        writer.raw(QStringLiteral("</section>\n"));
        return;
    }
    if (data.hits.empty())
    {
        writer.note(writer.label(QStringLiteral("没有规则命中。")));
        writer.raw(QStringLiteral("</section>\n"));
        return;
    }
    // 1) 规则统计。
    writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("规则统计")) + QStringLiteral("</h3>\n"));
    writer.note(writer.label(QStringLiteral("统计只计入已列出的命中。")));
    TableHead(writer, {writer.label(QStringLiteral("规则")), writer.label(QStringLiteral("来源")), writer.label(QStringLiteral("级别")),
        writer.text(QStringLiteral("ATT&CK")), writer.label(QStringLiteral("次数")), writer.label(QStringLiteral("首次")),
        writer.label(QStringLiteral("最后"))});
    for (const auto& stat : data.ruleStats)
    {
        writer.raw(QStringLiteral("<tr>") + Cell(writer.value(StatTitle(writer, stat), 512))
            + Cell(SourceLabel(writer, stat.sourceId)) + Cell(writer.severityBadge(stat.severity))
            + MonoCell(writer.value(stat.attack.join(QStringLiteral(", ")), 512)) + NumCell(stat.hits)
            + Cell(writer.time(stat.firstUtc)) + Cell(writer.time(stat.lastUtc)) + QStringLiteral("</tr>\n"));
    }
    writer.raw(QStringLiteral("</tbody></table>\n"));
    // 2) 命中明细：网页显示有上限，完整清单在 JSON。
    writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("命中明细")) + QStringLiteral("</h3>\n"));
    if (data.hits.size() > kHitsShown)
    {
        writer.note(writer.text(writer.tr(QStringLiteral("网页里最多显示 %1 条命中明细，完整清单见同名 JSON 文件。")).arg(kHitsShown)), true);
    }
    for (std::size_t position = 0; position < data.hits.size() && position < kHitsShown; ++position)
    {
        AppendHitDetail(writer, data.hits[position]);
    }
    writer.raw(QStringLiteral("</section>\n"));
}

// 行为汇总与 IOC。
void AppendIocSection(Writer& writer, const ReportData& data)
{
    const auto& coverage = data.coverage; // 覆盖范围。
    writer.raw(QStringLiteral("<section id=\"iocs\"><h2>") + writer.label(QStringLiteral("行为汇总与 IOC")) + QStringLiteral("</h2>\n"));
    // 1) 数据来源。
    writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("数据来源与覆盖范围")) + QStringLiteral("</h3>\n"));
    if (!coverage.iocFromWindowOnly)
    {
        writer.note(writer.text(writer.tr(QStringLiteral("数据来源：全部 %1 条已核验记录。")).arg(coverage.rowsVisited)));
    }
    AppendWindowOnlyNote(writer, data);
    if (coverage.etwRowsUndecoded != 0)
    {
        writer.note(writer.text(writer.tr(QStringLiteral("有 %1 条 ETW 记录没能解码字段，IOC 里不含这些记录的内容。"))
            .arg(coverage.etwRowsUndecoded)), true);
    }
    if (!coverage.iocFromWindowOnly && coverage.rowsDiscarded != 0)
    {
        writer.note(writer.text(writer.tr(QStringLiteral("有 %1 条记录所在的段没有通过核验，未计入。")).arg(coverage.rowsDiscarded)), true);
    }
    // 2) 行为汇总。
    writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("行为汇总")) + QStringLiteral("</h3>\n"));
    if (data.summary.empty())
    {
        writer.note(writer.label(QStringLiteral("没有可汇总的行为。")));
    }
    else
    {
        TableHead(writer, {writer.label(QStringLiteral("类别")), writer.label(QStringLiteral("操作")),
            writer.label(QStringLiteral("次数")), writer.label(QStringLiteral("原操作"))});
        for (const auto& row : data.summary)
        {
            QStringList operations; // 原操作键 ×次数。
            for (const auto& [operation, count] : row.operations)
            {
                operations.append(operation + QStringLiteral(" ×") + QString::number(count));
            }
            writer.raw(QStringLiteral("<tr>") + Cell(writer.categoryLabel(row.category)) + Cell(writer.operationLabel(row.operationClass))
                + NumCell(row.count) + MonoCell(writer.value(operations.join(QStringLiteral(", ")), 2048)) + QStringLiteral("</tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
    }
    writer.note(writer.text(writer.tr(QStringLiteral("网络流记录 %1 条。")).arg(data.networkFlows)));
    // 3) IOC 清单。
    writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("IOC 清单")) + QStringLiteral("</h3>\n"));
    writer.note(writer.label(QStringLiteral("哈希包括采集时记录的落地文件哈希，以及导出时现算的目标映像哈希。")));
    if (coverage.selectedFileReferences)
    {
        writer.note(writer.label(QStringLiteral("选定文件的哈希也计入清单，选定文件引用单独统计。")));
    }
    writer.note(writer.label(QStringLiteral("IP 的进程归属来自端口表时标为推测。")));
    if (coverage.contextRows || coverage.monitorFileRows)
    {
        writer.note(writer.label(QStringLiteral("仅有 ETW 报头的 PID 标为推测。监控文件按路径和 PID 识别。")));
    }
    if (!data.iocs[static_cast<std::size_t>(ReportIocKind::RequestPath)].entries.empty())
    {
        writer.note(writer.label(QStringLiteral("请求路径单独列出。API 返回结果只说明本次调用的状态。")));
    }
    writer.note(writer.text(writer.tr(QStringLiteral("网页里每类最多显示 %1 项，完整清单见同名 JSON 文件。")).arg(kIocRowsShown)));
    bool any = false; // 是否有任何 IOC。
    for (std::size_t kind = 0; kind < kReportIocKindCount; ++kind)
    {
        const auto& list = data.iocs[kind]; // 一类 IOC。
        const auto key = ReportIocKindKey(static_cast<ReportIocKind>(kind)); // 种类键。
        const auto title = writer.tr(LookupSource(kIocKindTexts, key)); // 种类标题。
        writer.raw(QStringLiteral("<h4>") + writer.text(writer.tr(QStringLiteral("%1（共 %2 项）")).arg(title).arg(list.entries.size()))
            + QStringLiteral("</h4>\n"));
        if (list.entries.empty())
        {
            writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral("没有发现。")) + QStringLiteral("</p>\n"));
            continue;
        }
        any = true;
        TableHead(writer, {writer.label(QStringLiteral("值")), writer.label(QStringLiteral("次数")), writer.label(QStringLiteral("首次")),
            writer.text(QStringLiteral("PID")), writer.label(QStringLiteral("操作")), writer.label(QStringLiteral("附加信息"))});
        for (std::size_t position = 0; position < list.entries.size() && position < kIocRowsShown; ++position)
        {
            const auto& entry = list.entries[position]; // 一项 IOC。
            QStringList pids; // PID 文本。
            for (const auto pid : entry.pids)
            {
                pids.append(QString::number(pid));
            }
            for (const auto pid : entry.weakPids)
            {
                pids.append(QString::number(pid) + writer.tr(QStringLiteral("（推测）")));
            }
            QString pidText = pids.join(QStringLiteral(", ")); // PID 列。
            if (entry.pidsTruncated)
            {
                pidText += QStringLiteral(" …");
            }
            QString valueCell = writer.value(entry.value); // 值列。
            if (entry.valueTruncated)
            {
                valueCell += QStringLiteral("<span class=\"trunc\">") + writer.label(QStringLiteral("（已截断，完整值见 JSON）"))
                    + QStringLiteral("</span>");
            }
            writer.raw(QStringLiteral("<tr>") + MonoCell(valueCell) + NumCell(entry.count) + Cell(writer.time(entry.firstUtc))
                + MonoCell(writer.value(pidText, 1024)) + MonoCell(writer.value(entry.operations.join(QStringLiteral(", ")), 1024))
                + MonoCell(writer.value(entry.details.join(QStringLiteral(", ")), 2048)) + QStringLiteral("</tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
        if (list.dropped != 0)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("达到每类 %1 项的上限，之后出现的新值没有收录（%2 次）。"))
                .arg(data.iocLimit).arg(list.dropped)), true);
        }
    }
    if (!any)
    {
        writer.note(writer.label(QStringLiteral("没有发现 IOC。")));
    }
    writer.raw(QStringLiteral("</section>\n"));
}
}
