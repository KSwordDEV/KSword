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
// - 时间线（值得关注的关键行为，相对时间、动作、对象，网络请求显示方法与地址）；
// - 进程（进程树、真正的跨进程操作、进程对自身的内存与线程操作汇总）；
// - 规则命中与证据（规则身份说明、规则统计、命中明细与依据）。
// 样本内容只经 Writer::value / Writer::text 输出。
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

    // TargetProcessText：跨进程类操作的目标进程（已翻译，未转义）。
    QString TargetProcessText(const Writer& writer, const ReportEventRef& event)
    {
        const auto name = event.targetName.isEmpty() ? writer.tr(QStringLiteral("未知进程")) : event.targetName; // 目标名。
        // 一次替换全部占位符，进程名里即使含 “%2” 也不会被再次替换。
        return event.targetTid != 0
            ? writer.tr(QStringLiteral("%1（PID %2，线程 %3）")).arg(name, QString::number(event.targetPid), QString::number(event.targetTid))
            : writer.tr(QStringLiteral("%1（PID %2）")).arg(name, QString::number(event.targetPid));
    }

    // ActionCell：动作 = 类别圆点 + 类别 + 操作；跨进程操作另加标记。
    QString ActionCell(const Writer& writer, const ReportEventRef& event)
    {
        QString action = writer.categoryTag(ReportCategoryKey(event.category)) + QStringLiteral(" · ")
            + writer.operationLabel(event.operationClass.isEmpty() ? QStringLiteral("other") : event.operationClass); // 动作。
        if (event.processRelation == 2)
        {
            action += QStringLiteral(" <span class=\"chip chip-warn\">") + writer.label(QStringLiteral("跨进程")) + QStringLiteral("</span>");
        }
        return action;
    }

    // ObjectCell：对象 = 网络请求写“方法 地址（正文字节）”，跨进程写目标进程，其余写路径或键；下方小字是原 API 或事件名。
    QString ObjectCell(const Writer& writer, const ReportData& data, const ReportEventRef& event)
    {
        QString object; // 对象（已转义）。
        if (event.processRelation == 2)
        {
            object = writer.text(TargetProcessText(writer, event));
        }
        else if (!event.method.isEmpty())
        {
            object = writer.value(event.method + QLatin1Char(' ') + event.target, 1024);
        }
        else
        {
            object = writer.value(ReportDisplayPath(data, event.target), 1024);
        }
        if (event.bodyBytes != 0)
        {
            object += QStringLiteral(" <span class=\"small\">") + writer.text(writer.tr(QStringLiteral("正文 %1 字节"))
                .arg(Writer::number(event.bodyBytes))) + QStringLiteral("</span>");
        }
        return object + QStringLiteral("<span class=\"alias\">") + writer.eventLabel(event) + QStringLiteral("</span>");
    }

    // NodeLine：进程树一个节点的内容（名称、PID、创建时间、事件数细条、命中数、创建方式、路径）。
    QString NodeLine(const Writer& writer, const ReportData& data, const ReportProcessNode& node, quint64 maxEvents)
    {
        QString line = QStringLiteral("<span class=\"pname\">")
            + (node.name.isEmpty() ? writer.label(QStringLiteral("未知")) : writer.value(node.name, 512))
            + QStringLiteral("</span>"); // 节点行。
        if (node.isTarget)
        {
            line += QStringLiteral("<span class=\"targetmark\">") + writer.label(QStringLiteral("（监控目标）")) + QStringLiteral("</span>");
        }
        QStringList meta; // 附加信息（已转义）。
        meta.append(writer.text(QStringLiteral("PID ") + QString::number(node.pid)));
        if (node.creation != 0)
        {
            meta.append(writer.text(writer.tr(QStringLiteral("创建于 %1")).arg(ReportFiletimeText(node.creation))));
        }
        meta.append(writer.text(writer.tr(QStringLiteral("事件 %1")).arg(Writer::number(node.events))) + Writer::inlineBar(node.events, maxEvents));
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
            line += QStringLiteral("<br><span class=\"small v\">") + writer.value(ReportDisplayPath(data, node.imagePath)) + QStringLiteral("</span>");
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
        // 1) 建立实例索引与子进程表，求最大事件数（细条比例用）。
        std::map<Instance, std::size_t> index; // 实例 → 下标。
        quint64 maxEvents = 0; // 最大事件数。
        for (std::size_t position = 0; position < nodes.size(); ++position)
        {
            index.emplace(Instance{nodes[position].pid, nodes[position].creation}, position);
            maxEvents = (std::max)(maxEvents, nodes[position].events);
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
            writer.raw(QStringLiteral("<li>") + NodeLine(writer, data, node, maxEvents));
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

    // AppendCrossProcess：真正的跨进程操作（目标是另一个进程实例），按发起方、目标、API 合并。
    void AppendCrossProcess(Writer& writer, const ReportData& data)
    {
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("跨进程操作")) + QStringLiteral("</h3>\n"));
        if (data.crossProcess.empty())
        {
            writer.note(writer.label(QStringLiteral("没有对其他进程的线程、内存或上下文操作。")));
        }
        else
        {
            TableHead(writer, {writer.label(QStringLiteral("发起进程")), writer.label(QStringLiteral("目标")), writer.text(QStringLiteral("API")),
                writer.label(QStringLiteral("次数"))});
            for (const auto& item : data.crossProcess)
            {
                QString target = writer.processLabel(item.targetPid, item.targetName); // 目标进程。
                if (item.targetTid != 0)
                {
                    target += QStringLiteral("<br><span class=\"small\">") + writer.text(writer.tr(QStringLiteral("线程 %1")).arg(item.targetTid))
                        + QStringLiteral("</span>");
                }
                writer.raw(QStringLiteral("<tr>") + Cell(writer.processLabel(item.actorPid, item.actorName)) + Cell(target)
                    + MonoCell(writer.value(item.api, 256)) + NumCell(item.count) + QStringLiteral("</tr>\n"));
            }
            writer.raw(QStringLiteral("</tbody></table>\n"));
        }
        // 进程对自身的操作：默认折叠，只给 API 与次数。
        if (data.selfOperationTotal != 0)
        {
            writer.raw(QStringLiteral("<details><summary>") + writer.text(writer.tr(QStringLiteral("进程对自身的内存与线程操作 %1 次（按 API 计数；按区域串起的加载链见“内存与代码执行”）"))
                .arg(Writer::number(data.selfOperationTotal))) + QStringLiteral("</summary>\n"));
            TableHead(writer, {writer.label(QStringLiteral("进程")), writer.text(QStringLiteral("API")), writer.label(QStringLiteral("次数"))});
            for (const auto& item : data.selfOperations)
            {
                writer.raw(QStringLiteral("<tr>") + Cell(writer.processLabel(item.pid, item.name)) + MonoCell(writer.value(item.api, 256))
                    + NumCell(item.count) + QStringLiteral("</tr>\n"));
            }
            writer.raw(QStringLiteral("</tbody></table>\n</details>\n"));
        }
    }

    // AppendRuleNotes：规则身份与覆盖范围说明（按当前规则文件回放）。
    void AppendRuleNotes(Writer& writer, const ReportData& data)
    {
        const auto& coverage = data.coverage; // 覆盖范围。
        const auto unknown = writer.tr(QStringLiteral("未知")); // 缺失值的写法。
        const auto orUnknown = [&unknown](const QString& text) { return text.isEmpty() ? unknown : text; };
        writer.raw(QStringLiteral("<p class=\"small\">") + writer.text(writer.tr(QStringLiteral("规则按当前规则文件回放，结果可能与采集时不同。回放规则集：%1（摘要 %2）"))
            .arg(orUnknown(coverage.replayPresetSet), orUnknown(coverage.replaySourceSha256))) + QStringLiteral("</p>\n"));
        if (coverage.replayDisabledRuleCount > 0)
        {
            // 停用的规则不会命中：提醒读者“没有命中”可能是规则被停用了。
            writer.note(writer.text(writer.tr(QStringLiteral("规则文件停用了 %1 条规则，这些规则没有运行，也不会出现在命中里。停用项见技术信息。"))
                .arg(coverage.replayDisabledRuleCount)));
        }
        if (!coverage.replaySourceSha256.isEmpty() && !coverage.recordedSourceSha256.isEmpty()
            && coverage.replaySourceSha256.compare(coverage.recordedSourceSha256, Qt::CaseInsensitive) != 0)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("回放用的规则与采集时不同（采集时：%1，摘要 %2）。"))
                .arg(orUnknown(coverage.recordedPresetSet), orUnknown(coverage.recordedSourceSha256))), true);
        }
        // 命中记录的覆盖：全采样命中数、列出数、上限与补读失败。
        quint64 eligible = 0; // 全采样命中记录数。
        for (const auto& [lane, count] : coverage.eligibleRows)
        {
            Q_UNUSED(lane);
            eligible += count;
        }
        if (data.hitRowsListed < eligible)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("全采样有 %1 条记录命中规则，报告列出 %2 条。")).arg(eligible).arg(data.hitRowsListed)), true);
        }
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
    void AppendHitDetail(Writer& writer, const ReportData& data, const ReportRuleHit& hit)
    {
        const auto& behavior = hit.behavior; // 命中规则。
        writer.raw(QStringLiteral("<div class=\"hit\"><h4>") + writer.severityBadge(hit.severity) + QStringLiteral(" ")
            + writer.value(RuleTitle(writer, behavior), 512) + QStringLiteral("</h4>\n<table class=\"kv\"><tbody>\n"));
        // 1) 命中的事件。
        writer.row(writer.label(QStringLiteral("时间")), writer.relative(hit.event.clock));
        writer.row(writer.label(QStringLiteral("进程")), writer.processLabel(hit.event.pid, hit.event.processName));
        writer.row(writer.label(QStringLiteral("动作")), ActionCell(writer, hit.event));
        writer.row(writer.label(QStringLiteral("对象")), ObjectCell(writer, data, hit.event), true);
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

// 时间线：只列值得关注的关键行为与规则命中；相对时间悬停显示 UTC。
void AppendTimelineSection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"timeline\"><h2>") + writer.label(QStringLiteral("时间线")) + QStringLiteral("</h2>\n"));
    writer.raw(QStringLiteral("<p class=\"small\">") + writer.text(writer.tr(QStringLiteral(
        "列出进程启动、文件改动、注册表写入、网络请求、跨进程操作与规则命中。同一进程对同一对象的重复操作合并计数，最多 %1 条。"))
        .arg(data.timelineLimit)) + QStringLiteral("</p>\n"));
    AppendWindowOnlyNote(writer, data);
    const auto listed = static_cast<quint64>(data.timeline.size()); // 已列出条数。
    if (data.timelineCandidates > listed)
    {
        writer.note(writer.text(writer.tr(QStringLiteral("关键行为共 %1 条，超出上限，未列出 %2 条（优先保留规则命中，其余取最早的）。"))
            .arg(data.timelineCandidates).arg(data.timelineCandidates - listed)), true);
    }
    if (data.timeline.empty())
    {
        writer.note(writer.label(QStringLiteral("没有值得关注的关键行为。")));
        writer.raw(QStringLiteral("</section>\n"));
        return;
    }
    // 规则 ID → 标题，时间线里显示规则名称。
    std::map<QString, QString> titles; // 规则标题表。
    for (const auto& stat : data.ruleStats)
    {
        titles.emplace(stat.ruleId, StatTitle(writer, stat));
    }
    TableHead(writer, {writer.label(QStringLiteral("时间")), writer.label(QStringLiteral("进程")), writer.label(QStringLiteral("动作")),
        writer.label(QStringLiteral("对象")), writer.label(QStringLiteral("次数")), writer.label(QStringLiteral("规则"))});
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
        writer.raw((item.ruleHit ? QStringLiteral("<tr class=\"hit\">") : QStringLiteral("<tr>")) + Cell(writer.relative(event.clock))
            + Cell(writer.processLabel(event.pid, event.processName)) + Cell(ActionCell(writer, event))
            + MonoCell(ObjectCell(writer, data, event)) + NumCell(item.repeats) + Cell(rules) + QStringLiteral("</tr>\n"));
    }
    writer.raw(QStringLiteral("</tbody></table>\n</section>\n"));
}

// 进程：进程树 → 跨进程操作 → 同进程操作（折叠）。
void AppendProcessSection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"process\"><h2>") + writer.label(QStringLiteral("进程")) + QStringLiteral("</h2>\n"));
    writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("进程树")) + QStringLiteral("</h3>\n"));
    writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral(
        "来自采样中带 PID 与创建时间的进程创建记录。只有 ETW 的采样没有父子关系，进程平铺显示。")) + QStringLiteral("</p>\n"));
    AppendProcessTree(writer, data);
    AppendCrossProcess(writer, data);
    writer.raw(QStringLiteral("</section>\n"));
}

// 规则命中与证据。
void AppendRulesSection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"rules\"><h2>") + writer.label(QStringLiteral("规则命中")) + QStringLiteral("</h2>\n"));
    if (data.coverage.behaviorState != SegmentBehaviorState::Ready)
    {
        writer.note(writer.label(QStringLiteral("规则没有运行，原因见“概要”。")), true);
        writer.raw(QStringLiteral("</section>\n"));
        return;
    }
    AppendRuleNotes(writer, data);
    if (data.hits.empty())
    {
        writer.note(writer.label(QStringLiteral("没有规则命中。")));
        writer.raw(QStringLiteral("</section>\n"));
        return;
    }
    // 1) 规则统计：次数旁附比例细条。
    quint64 maxHits = 0; // 最多命中的规则次数。
    for (const auto& stat : data.ruleStats)
    {
        maxHits = (std::max)(maxHits, stat.hits);
    }
    TableHead(writer, {writer.label(QStringLiteral("规则")), writer.label(QStringLiteral("级别")), writer.text(QStringLiteral("ATT&CK")),
        writer.label(QStringLiteral("次数")), writer.label(QStringLiteral("首次")), writer.label(QStringLiteral("来源"))});
    for (const auto& stat : data.ruleStats)
    {
        writer.raw(QStringLiteral("<tr>") + Cell(writer.value(StatTitle(writer, stat), 512)) + Cell(writer.severityBadge(stat.severity))
            + MonoCell(writer.value(stat.attack.join(QStringLiteral(", ")), 512))
            + QStringLiteral("<td class=\"num\">") + Writer::number(stat.hits) + Writer::inlineBar(stat.hits, maxHits) + QStringLiteral("</td>")
            + Cell(writer.relative({QStringLiteral("filetime"), stat.firstUtc})) + Cell(SourceLabel(writer, stat.sourceId)) + QStringLiteral("</tr>\n"));
    }
    writer.raw(QStringLiteral("</tbody></table>\n"));
    // 2) 命中明细：折叠；网页显示有上限，完整清单在 JSON。
    writer.raw(QStringLiteral("<details") + (data.hits.size() <= 10 ? QStringLiteral(" open") : QString()) + QStringLiteral("><summary>")
        + writer.text(writer.tr(QStringLiteral("命中明细与依据（%1 条）")).arg(Writer::number(data.hits.size()))) + QStringLiteral("</summary>\n"));
    if (data.hits.size() > kHitsShown)
    {
        writer.note(writer.text(writer.tr(QStringLiteral("网页里最多显示 %1 条命中明细，完整清单见同名 JSON 文件。")).arg(kHitsShown)), true);
    }
    for (std::size_t position = 0; position < data.hits.size() && position < kHitsShown; ++position)
    {
        AppendHitDetail(writer, data, data.hits[position]);
    }
    writer.raw(QStringLiteral("</details>\n</section>\n"));
}
}
