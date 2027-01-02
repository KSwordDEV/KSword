#include "BehaviorReportHtmlParts.h"
#include "BehaviorReportStory.h"

#include <QStringList>

#include <algorithm>
#include <functional>
#include <map>
#include <utility>
#include <vector>

// ============================================================
// BehaviorReportHtmlSections.cpp
// 作用：HTML 报告的两块正文：
// - 时间线（值得关注的关键行为，相对时间、动作、对象，网络请求显示方法与地址）；
// - 进程（进程树、真正的跨进程操作、进程对自身的内存与线程操作汇总）。
// 另外提供各节共用的“动作”“对象”单元格。行为签名、ATT&CK 与命中明细在 BehaviorReportHtmlSignatures.cpp。
// 样本内容只经 Writer::value / Writer::text 输出。
// ============================================================

namespace ks::behavior_analysis::report::html
{
namespace
{
    using Instance = std::pair<quint32, quint64>;

    // kTreeDepthLimit：进程树最大展开层数（防止异常数据形成过深嵌套）。
    constexpr int kTreeDepthLimit = 64;

    // TargetProcessText：跨进程类操作的目标进程（已翻译，未转义）。
    QString TargetProcessText(const Writer& writer, const ReportEventRef& event)
    {
        const auto name = event.targetName.isEmpty() ? writer.tr(QStringLiteral("未知进程")) : event.targetName; // 目标名。
        // 一次替换全部占位符，进程名里即使含 “%2” 也不会被再次替换。
        return event.targetTid != 0
            ? writer.tr(QStringLiteral("%1（PID %2，线程 %3）")).arg(name, QString::number(event.targetPid), QString::number(event.targetTid))
            : writer.tr(QStringLiteral("%1（PID %2）")).arg(name, QString::number(event.targetPid));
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
        // 进程身份与命令行：采集时保存，旧采样没有这些信息时不占位。
        const auto identity = ProcessDetailParts(writer, node.details); // 用户、完整性级别等。
        if (!identity.isEmpty())
        {
            line += QStringLiteral("<br><span class=\"small\">") + identity.join(QStringLiteral(" · ")) + QStringLiteral("</span>");
        }
        const auto parent = ParentText(writer, data, node.details); // 启动者。
        if (!parent.isEmpty())
        {
            line += QStringLiteral("<br><span class=\"small\">") + writer.label(QStringLiteral("启动者：")) + parent + QStringLiteral("</span>");
        }
        if (!node.details.commandLine.isEmpty())
        {
            line += QStringLiteral("<br><code class=\"cmd\">") + writer.value(node.details.commandLine) + QStringLiteral("</code>")
                + (node.details.commandLineTruncated ? QStringLiteral(" <span class=\"trunc\">") + writer.label(QStringLiteral("（采集时已截断）"))
                    + QStringLiteral("</span>") : QString());
        }
        if (!node.imagePath.isEmpty())
        {
            line += QStringLiteral("<br><span class=\"small v\">") + writer.value(ReportDisplayPath(data, node.imagePath)) + QStringLiteral("</span>");
        }
        // 该进程触发的行为签名，点击跳到签名说明与依据。
        const auto chips = SignatureChips(writer, data, node.pid, node.creation); // 签名标签（已转义）。
        if (!chips.isEmpty())
        {
            line += QStringLiteral("<br>") + chips;
        }
        line += QStringLiteral("<br><a class=\"small\" href=\"#") + ReportStoryAnchor(QStringLiteral("process"), node.pid) + QStringLiteral("\">")
            + writer.label(QStringLiteral("查看这个进程的全部行为")) + QStringLiteral("</a>");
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

}

// 用户、完整性级别、管理员权限、会话、位数。
QStringList ProcessDetailParts(const Writer& writer, const ReportProcessDetails& details)
{
    QStringList parts; // 各项（已转义）。
    if (!details.user.isEmpty())
    {
        parts.append(writer.text(writer.tr(QStringLiteral("用户 %1")).arg(details.user)));
    }
    if (const auto source = LookupSource(kIntegrityTexts, details.integrity); !source.isEmpty())
    {
        parts.append(writer.label(QStringLiteral("完整性级别")) + QLatin1Char(' ') + writer.label(source));
    }
    if (details.elevated && *details.elevated)
    {
        parts.append(QStringLiteral("<span class=\"chip chip-warn\">") + writer.label(QStringLiteral("以管理员权限运行")) + QStringLiteral("</span>"));
    }
    if (details.sessionId)
    {
        parts.append(writer.text(writer.tr(QStringLiteral("会话 %1")).arg(*details.sessionId)));
    }
    if (!details.architecture.isEmpty())
    {
        parts.append(writer.text(details.architecture));
    }
    return parts;
}

// 启动者：身份确认过的显示文件名、PID 与路径；已退出的只有 PID。
QString ParentText(const Writer& writer, const ReportData& data, const ReportProcessDetails& details)
{
    if (details.parentPid == 0)
    {
        return {};
    }
    if (details.parentImagePath.isEmpty())
    {
        return writer.text(writer.tr(QStringLiteral("PID %1（采集时已退出）")).arg(details.parentPid));
    }
    const auto path = ReportDisplayPath(data, details.parentImagePath); // 盘符写法。
    return writer.processLabel(details.parentPid, path.mid(path.lastIndexOf(QLatin1Char('\\')) + 1))
        + QStringLiteral(" <span class=\"v\">") + writer.value(path, 400) + QStringLiteral("</span>");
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
}
