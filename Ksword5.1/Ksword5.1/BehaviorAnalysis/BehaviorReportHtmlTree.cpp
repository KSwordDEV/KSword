#include "../Framework.h"
#include "BehaviorReportHtmlParts.h"
#include "BehaviorReportStory.h"

#include <algorithm>
#include <map>
#include <set>
#include <tuple>

// ============================================================
// BehaviorReportHtmlTree.cpp
// 作用：报告的“完整行为树”。
// - 层级：进程（按创建关系嵌套）→ 类别（内存与代码执行、网络、跨进程、文件、注册表、模块、服务、规则命中、
//   对自身的内存与线程操作）→ 对象或结论 → 调用；
// - 显示方式：整棵树放在一个默认隐藏的浮层里，概览分支链接到树里的节点锚点，浏览器用 :target 显示浮层并滚到该节点；
//   打印时浮层展开为正文最后一节。整份报告仍不含脚本。
// ============================================================

namespace ks::behavior_analysis::report::html
{
namespace
{
    // kTreeEntryLimit：每个类别下最多列出的对象条数，其余写“另有 N 项”。
    constexpr std::size_t kTreeEntryLimit = 300;
    // kTreeDepthLimit：进程嵌套的最大深度（防御异常的父子环）。
    constexpr int kTreeDepthLimit = 32;

    // ProcessKey：进程身份（PID + 创建时间）。
    using ProcessKey = std::pair<quint32, quint64>;

    // TreeContext：生成行为树时共用的只读数据与去重状态。
    struct TreeContext
    {
        const ReportData& data;                             // 报告数据。
        std::map<ProcessKey, std::vector<std::size_t>> children; // 父进程 → 子进程下标。
        std::set<quint32> renderedPids;                     // 已输出过的 PID（锚点只输出一次）。
        std::set<std::size_t> renderedNodes;                // 已输出过的进程节点下标。
    };

    // LiOpen：树节点的开始标签；anchor 非空时带锚点 id，级别决定样式（sev3 红、sev2 橙）。
    // 每个字面量都以 “<” 开头写完整标签，避免被当作界面文字。
    QString LiOpen(const QString& anchor, const int severity)
    {
        const QString cls = severity >= 3 ? QStringLiteral("sev3") : severity == 2 ? QStringLiteral("sev2") : QString(); // 样式类。
        return anchor.isEmpty() ? QStringLiteral("<li class=\"%1\">").arg(cls)
            : QStringLiteral("<li id=\"%1\" class=\"%2\">").arg(anchor, cls);
    }

    // Chip：类别色块（与概览同一套颜色）。
    QString Chip(const Writer& writer, const QString& cls, const QString& source)
    {
        return QStringLiteral("<span class=\"st-c ") + cls + QStringLiteral("\">") + writer.label(source) + QStringLiteral("</span>");
    }

    // OpenCategory：类别节点的开头（锚点 + details + summary），open 决定默认展开。
    void OpenCategory(Writer& writer, const QString& anchor, const bool open, const QString& summaryHtml, const int severity = 0)
    {
        writer.raw(LiOpen(anchor, severity) + (open ? QStringLiteral("<details open><summary>") : QStringLiteral("<details><summary>"))
            + summaryHtml + QStringLiteral("</summary><ul>\n"));
    }

    // CloseCategory：类别节点的结尾。
    void CloseCategory(Writer& writer)
    {
        writer.raw(QStringLiteral("</ul></details></li>\n"));
    }

    // Leaf：一个叶子节点（已转义内容）。
    void Leaf(Writer& writer, const QString& html, const int severity = 0)
    {
        writer.raw(LiOpen(QString(), severity) + QStringLiteral("<span class=\"bt-leaf\">") + html + QStringLiteral("</span></li>\n"));
    }

    // MoreLeaf：超过上限时的“另有 N 项”叶子。
    void MoreLeaf(Writer& writer, const quint64 rest)
    {
        if (rest > 0)
        {
            Leaf(writer, QStringLiteral("<span class=\"small\">") + writer.text(writer.tr(QStringLiteral("另有 %1 项没有列出")).arg(Writer::number(rest)))
                + QStringLiteral("</span>"));
        }
    }

    // RuleText：规则标题（按报告语言取中文或英文原文）。
    QString RuleText(const Writer& writer, const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior)
    {
        const auto& zh = behavior.titleZh.empty() ? behavior.summaryZh : behavior.titleZh; // 中文标题。
        const auto& en = behavior.title.empty() ? behavior.summary : behavior.title; // 英文标题。
        const auto& chosen = writer.chinese() && !zh.empty() ? zh : (en.empty() ? behavior.ruleId : en); // 选用的标题。
        return writer.value(QString::fromStdString(chosen), 300);
    }

    // AppendMemoryCategory：本进程的内存加载链结论。
    void AppendMemoryCategory(Writer& writer, const ReportData& data, const quint32 pid)
    {
        std::vector<std::size_t> indexes; // 本进程结论下标。
        int severity = 0; // 最高级别。
        for (std::size_t index = 0; index < data.memoryFindings.size(); ++index)
        {
            if (data.memoryFindings[index].pid == pid)
            {
                indexes.push_back(index);
                severity = (std::max)(severity, data.memoryFindings[index].severity);
            }
        }
        if (indexes.empty())
        {
            return;
        }
        OpenCategory(writer, ReportStoryAnchor(QStringLiteral("memory"), pid), true,
            Chip(writer, QStringLiteral("c-mem"), QStringLiteral("内存")) + writer.text(writer.tr(QStringLiteral("内存与代码执行 · %1 条加载链"))
                .arg(Writer::number(indexes.size()))), severity);
        for (const std::size_t index : indexes)
        {
            const auto& finding = data.memoryFindings[index]; // 加载链结论。
            writer.raw(LiOpen(ReportStoryAnchor(QStringLiteral("finding"), pid, static_cast<int>(index)), finding.severity)
                + QStringLiteral("<details><summary>") + writer.severityBadge(finding.severity) + QLatin1Char(' ')
                + MemoryFindingTitle(writer, finding) + QStringLiteral(" · ") + MemoryRegionText(writer, finding.regionBase, finding.regionBytes)
                + QStringLiteral("</summary>\n<p>") + MemoryFindingConsequence(writer, finding) + QStringLiteral("</p>\n"));
            MemoryCallsTable(writer, finding);
            writer.raw(QStringLiteral("</details></li>\n"));
        }
        CloseCategory(writer);
    }

    // AppendNetworkCategory：本进程的网络请求、对端与域名解析。
    void AppendNetworkCategory(Writer& writer, const ReportData& data, const quint32 pid)
    {
        std::vector<const ReportNetworkRequest*> requests; // 本进程请求。
        std::vector<const ReportNetworkEndpoint*> endpoints; // 本进程对端。
        std::vector<const ReportDnsQuery*> dns; // 本进程域名解析。
        for (const auto& request : data.network.requests)
        {
            if (request.pid == pid)
            {
                requests.push_back(&request);
            }
        }
        for (const auto& endpoint : data.network.endpoints)
        {
            if (endpoint.pids.count(pid))
            {
                endpoints.push_back(&endpoint);
            }
        }
        for (const auto& query : data.network.dns)
        {
            if (query.pids.count(pid))
            {
                dns.push_back(&query);
            }
        }
        if (requests.empty() && endpoints.empty() && dns.empty())
        {
            return;
        }
        OpenCategory(writer, ReportStoryAnchor(QStringLiteral("network"), pid), true,
            Chip(writer, QStringLiteral("c-net"), QStringLiteral("网络")) + writer.text(writer.tr(QStringLiteral("网络 · 请求 %1 · 对端 %2 · 域名解析 %3"))
                .arg(Writer::number(requests.size()), Writer::number(endpoints.size()), Writer::number(dns.size()))));
        for (const auto* endpoint : endpoints)
        {
            const auto address = endpoint->port != 0
                ? endpoint->address + QLatin1Char(':') + QString::number(endpoint->port) : endpoint->address; // 对端。
            QString line = writer.label(QStringLiteral("连接")) + QLatin1Char(' ') + writer.value(address, 200) + QLatin1Char(' ')
                + writer.scopeChip(endpoint->scope)
                + (endpoint->domain.isEmpty() ? QString() : QStringLiteral(" ") + writer.value(endpoint->domain, 300));
            // 同一对端下挂实际抓到的通信内容，再挂发往它的请求调用。
            QStringList children = PacketLeaves(writer, data, pid, endpoint->address, endpoint->port); // 请求叶子。
            for (const auto* request : requests)
            {
                if (request->host.compare(endpoint->address, Qt::CaseInsensitive) == 0 && (request->port == 0 || request->port == endpoint->port))
                {
                    QString child = writer.value((request->method.isEmpty() ? QString() : request->method + QLatin1Char(' ')) + request->path, 400)
                        + QStringLiteral(" · ") + writer.text(writer.tr(QStringLiteral("%1 次")).arg(Writer::number(request->count)));
                    if (request->bodyBytes != 0)
                    {
                        child += QStringLiteral(" · ") + writer.text(writer.tr(QStringLiteral("发送正文 %1 字节")).arg(Writer::number(request->bodyBytes)));
                    }
                    child += QStringLiteral("<span class=\"alias\">") + writer.value(request->api, 80) + QStringLiteral("</span>");
                    children << child;
                }
            }
            if (children.isEmpty())
            {
                Leaf(writer, line);
                continue;
            }
            writer.raw(QStringLiteral("<li><details open><summary>") + line + QStringLiteral("</summary><ul>\n"));
            for (const auto& child : children)
            {
                Leaf(writer, child);
            }
            writer.raw(QStringLiteral("</ul></details></li>\n"));
        }
        // 没有关联到任何对端的请求单独列出。
        for (const auto* request : requests)
        {
            bool attached = false; // 是否已挂在某个对端下。
            for (const auto* endpoint : endpoints)
            {
                attached = attached || (request->host.compare(endpoint->address, Qt::CaseInsensitive) == 0
                    && (request->port == 0 || request->port == endpoint->port));
            }
            if (!attached)
            {
                Leaf(writer, writer.value((request->method.isEmpty() ? QString() : request->method + QLatin1Char(' ')) + request->host + request->path, 400)
                    + QStringLiteral(" · ") + writer.text(writer.tr(QStringLiteral("%1 次")).arg(Writer::number(request->count))));
            }
        }
        for (const auto* query : dns)
        {
            Leaf(writer, writer.label(QStringLiteral("域名解析")) + QLatin1Char(' ') + writer.value(query->name, 200)
                + (query->answers.isEmpty() ? QString() : QStringLiteral(" → ") + writer.value(query->answers.join(QStringLiteral(", ")), 400))
                + (query->validName ? QString() : QStringLiteral(" <span class=\"small\">") + writer.label(QStringLiteral("（不是有效的主机名）")) + QStringLiteral("</span>")));
        }
        CloseCategory(writer);
    }

    // AppendCrossCategory：本进程对其它进程的线程、内存、上下文操作。
    void AppendCrossCategory(Writer& writer, const ReportData& data, const quint32 pid)
    {
        std::vector<const ReportCrossProcess*> items; // 本进程发起的跨进程操作。
        for (const auto& cross : data.crossProcess)
        {
            if (cross.actorPid == pid)
            {
                items.push_back(&cross);
            }
        }
        if (items.empty())
        {
            return;
        }
        OpenCategory(writer, ReportStoryAnchor(QStringLiteral("cross"), pid), true,
            Chip(writer, QStringLiteral("c-thr"), QStringLiteral("跨进程")) + writer.text(writer.tr(QStringLiteral("跨进程操作 · %1 组")).arg(Writer::number(items.size()))), 2);
        for (const auto* cross : items)
        {
            const auto target = cross->targetName.isEmpty() ? writer.tr(QStringLiteral("未知进程")) : cross->targetName; // 目标名。
            Leaf(writer, writer.value(cross->api, 120) + QStringLiteral(" → ") + writer.value(target, 200)
                + writer.text(QStringLiteral(" · PID ") + QString::number(cross->targetPid)) + QStringLiteral(" · ")
                + writer.text(writer.tr(QStringLiteral("%1 次")).arg(Writer::number(cross->count))), 2);
        }
        CloseCategory(writer);
    }

    // AppendIocCategory：本进程涉及的某类对象（值得关注的逐条列出，常见活动按原因计数）。
    void AppendIocCategory(Writer& writer, const ReportData& data, const quint32 pid, const ReportIocKind kind,
        const QString& anchorKind, const QString& chipClass, const QString& title)
    {
        const auto& list = data.iocs[static_cast<std::size_t>(kind)]; // 该类对象。
        std::vector<const ReportIocEntry*> notable; // 值得关注的条目。
        std::map<QString, quint64> routine; // 常见活动：原因 → 条目数。
        for (const auto& entry : list.entries)
        {
            if (!entry.pids.count(pid))
            {
                continue;
            }
            if (entry.relevance == QLatin1String("notable"))
            {
                notable.push_back(&entry);
            }
            else
            {
                ++routine[entry.reason];
            }
        }
        quint64 routineTotal = 0; // 常见活动条目合计。
        for (const auto& [reason, count] : routine)
        {
            Q_UNUSED(reason);
            routineTotal += count;
        }
        if (notable.empty() && routineTotal == 0)
        {
            return;
        }
        OpenCategory(writer, ReportStoryAnchor(anchorKind, pid), !notable.empty(),
            Chip(writer, chipClass, title) + writer.text(writer.tr(QStringLiteral("值得关注 %1 · 常见 %2"))
                .arg(Writer::number(notable.size()), Writer::number(routineTotal))));
        for (std::size_t index = 0; index < notable.size() && index < kTreeEntryLimit; ++index)
        {
            const auto& entry = *notable[index]; // 条目。
            Leaf(writer, writer.value(entry.value, 600) + QStringLiteral(" · ") + writer.operationList(entry.operationClasses)
                + QStringLiteral(" · ") + writer.text(writer.tr(QStringLiteral("%1 次")).arg(Writer::number(entry.count))));
        }
        MoreLeaf(writer, notable.size() > kTreeEntryLimit ? notable.size() - kTreeEntryLimit : 0);
        if (routineTotal > 0)
        {
            writer.raw(QStringLiteral("<li><details><summary>") + writer.text(writer.tr(QStringLiteral("常见活动 %1 项（按原因）")).arg(Writer::number(routineTotal)))
                + QStringLiteral("</summary><ul>\n"));
            for (const auto& [reason, count] : routine)
            {
                Leaf(writer, writer.reasonLabel(reason) + QStringLiteral(" · ") + Writer::number(count));
            }
            writer.raw(QStringLiteral("</ul></details></li>\n"));
        }
        CloseCategory(writer);
    }

    // AppendRuleCategory：本进程的规则命中（按规则合并计数）。
    void AppendRuleCategory(Writer& writer, const ReportData& data, const quint32 pid)
    {
        std::map<std::string, std::tuple<const ReportRuleHit*, quint64>> rules; // 规则 ID → 首条命中与次数。
        int severity = 0; // 最高级别。
        for (const auto& hit : data.hits)
        {
            if (hit.event.pid != pid)
            {
                continue;
            }
            auto [it, inserted] = rules.try_emplace(hit.behavior.ruleId, &hit, 0);
            ++std::get<1>(it->second);
            severity = (std::max)(severity, hit.severity);
        }
        if (rules.empty())
        {
            return;
        }
        OpenCategory(writer, ReportStoryAnchor(QStringLiteral("rules"), pid), true,
            Chip(writer, QStringLiteral("c-rule"), QStringLiteral("规则")) + writer.text(writer.tr(QStringLiteral("规则命中 · %1 条规则")).arg(Writer::number(rules.size()))),
            severity);
        for (const auto& [ruleId, value] : rules)
        {
            const auto* hit = std::get<0>(value); // 首条命中。
            Leaf(writer, writer.severityBadge(hit->severity) + QLatin1Char(' ') + RuleText(writer, hit->behavior) + QStringLiteral(" · ")
                + writer.text(writer.tr(QStringLiteral("%1 次")).arg(Writer::number(std::get<1>(value))))
                + QStringLiteral("<span class=\"alias\">") + writer.value(QString::fromStdString(ruleId), 200) + QStringLiteral("</span>"), hit->severity);
        }
        CloseCategory(writer);
    }

    // AppendSelfCategory：本进程对自身的全部内存与线程操作（按 API 计数；构成加载链的已在上面单独列出）。
    void AppendSelfCategory(Writer& writer, const ReportData& data, const quint32 pid)
    {
        std::vector<const ReportSelfOperation*> items; // 本进程的自身操作。
        quint64 total = 0; // 次数合计。
        for (const auto& item : data.selfOperations)
        {
            if (item.pid == pid)
            {
                items.push_back(&item);
                total += item.count;
            }
        }
        if (items.empty())
        {
            return;
        }
        OpenCategory(writer, ReportStoryAnchor(QStringLiteral("self"), pid), false,
            Chip(writer, QStringLiteral("c-thr"), QStringLiteral("线程")) + writer.text(writer.tr(QStringLiteral("对自身的内存与线程操作 · %1 次（构成加载链的见上方“内存与代码执行”）"))
                .arg(Writer::number(total))));
        for (const auto* item : items)
        {
            Leaf(writer, writer.value(item->api, 120) + QStringLiteral(" · ") + writer.text(writer.tr(QStringLiteral("%1 次")).arg(Writer::number(item->count))));
        }
        CloseCategory(writer);
    }

    // ProcessSeverity：进程节点的最高级别（加载链与规则命中）。
    int ProcessSeverity(const ReportData& data, const quint32 pid)
    {
        int severity = 0; // 最高级别。
        for (const auto& finding : data.memoryFindings)
        {
            if (finding.pid == pid)
            {
                severity = (std::max)(severity, finding.severity);
            }
        }
        for (const auto& hit : data.hits)
        {
            if (hit.event.pid == pid)
            {
                severity = (std::max)(severity, hit.severity);
            }
        }
        return severity;
    }

    // AppendProcessBody：一个进程下的全部类别。
    void AppendProcessBody(Writer& writer, const ReportData& data, const quint32 pid)
    {
        AppendMemoryCategory(writer, data, pid);
        AppendNetworkCategory(writer, data, pid);
        AppendCrossCategory(writer, data, pid);
        AppendIocCategory(writer, data, pid, ReportIocKind::File, QStringLiteral("files"), QStringLiteral("c-file"), QStringLiteral("文件"));
        AppendIocCategory(writer, data, pid, ReportIocKind::Registry, QStringLiteral("registry"), QStringLiteral("c-reg"), QStringLiteral("注册表"));
        AppendIocCategory(writer, data, pid, ReportIocKind::Module, QStringLiteral("modules"), QStringLiteral("c-proc"), QStringLiteral("模块"));
        AppendIocCategory(writer, data, pid, ReportIocKind::Service, QStringLiteral("services"), QStringLiteral("c-svc"), QStringLiteral("服务"));
        AppendIocCategory(writer, data, pid, ReportIocKind::Mutex, QStringLiteral("mutexes"), QStringLiteral("c-proc"), QStringLiteral("互斥体"));
        AppendRuleCategory(writer, data, pid);
        AppendSelfCategory(writer, data, pid);
    }

    // AppendProcessNode：一个进程节点及其子进程（递归，深度有上限）。
    void AppendProcessNode(Writer& writer, TreeContext& context, const std::size_t index, const int depth)
    {
        if (depth > kTreeDepthLimit || !context.renderedNodes.insert(index).second)
        {
            return;
        }
        const auto& node = context.data.processes[index]; // 进程节点。
        // 同一 PID 的锚点只输出一次（PID 复用时第二个实例不带锚点）。
        const bool anchorFree = context.renderedPids.insert(node.pid).second; // 锚点是否可用。
        const int severity = ProcessSeverity(context.data, node.pid); // 进程级别。
        QString summary = QStringLiteral("<span class=\"pname\">") + writer.value(node.name.isEmpty() ? QString::number(node.pid) : node.name, 200)
            + QStringLiteral("</span> · ") + writer.text(QStringLiteral("PID ") + QString::number(node.pid)); // 节点摘要。
        if (node.isTarget)
        {
            summary += QStringLiteral(" <span class=\"targetmark\">") + writer.label(QStringLiteral("（监控目标）")) + QStringLiteral("</span>");
        }
        if (node.creation != 0)
        {
            summary += QStringLiteral(" · ") + writer.text(writer.relative(ReportClock{QStringLiteral("filetime"), node.creation}));
        }
        summary += QStringLiteral(" · ") + writer.text(writer.tr(QStringLiteral("事件 %1")).arg(Writer::number(node.events)));
        if (severity > 0)
        {
            summary += QLatin1Char(' ') + writer.severityBadge(severity);
        }
        writer.raw(LiOpen(anchorFree ? ReportStoryAnchor(QStringLiteral("process"), node.pid) : QString(), severity)
            + QStringLiteral("<details open><summary>") + summary + QStringLiteral("</summary><ul>\n"));
        if (anchorFree)
        {
            AppendProcessBody(writer, context.data, node.pid);
        }
        const auto children = context.children.find({node.pid, node.creation}); // 子进程。
        if (children != context.children.end())
        {
            for (const std::size_t child : children->second)
            {
                AppendProcessNode(writer, context, child, depth + 1);
            }
        }
        writer.raw(QStringLiteral("</ul></details></li>\n"));
    }
}

void AppendBehaviorTree(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"bt\" class=\"bt\"><div class=\"bt-panel\"><div class=\"bt-top\"><h2>") + writer.label(QStringLiteral("完整行为树"))
        + QStringLiteral("</h2><a class=\"bt-close\" href=\"#story\">") + writer.label(QStringLiteral("关闭")) + QStringLiteral("</a></div>\n"));
    writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral("进程 → 类别 → 对象 → 调用。红色与橙色节点来自内存加载链或命中规则。"))
        + QStringLiteral("</p>\n<ul class=\"bt-tree\">\n"));

    // 1) 父子关系：有已记录创建者且创建者也在进程树里的，挂到创建者下面；其余作为根。
    TreeContext context{data, {}, {}, {}}; // 生成状态。
    std::set<ProcessKey> known; // 进程树里全部进程身份。
    for (const auto& node : data.processes)
    {
        known.insert({node.pid, node.creation});
    }
    std::vector<std::size_t> roots; // 根节点下标。
    for (std::size_t index = 0; index < data.processes.size(); ++index)
    {
        const auto& node = data.processes[index]; // 进程节点。
        if (node.hasParent && known.count({node.parentPid, node.parentCreation}) && !(node.parentPid == node.pid && node.parentCreation == node.creation))
        {
            context.children[{node.parentPid, node.parentCreation}].push_back(index);
        }
        else
        {
            roots.push_back(index);
        }
    }
    for (const std::size_t index : roots)
    {
        AppendProcessNode(writer, context, index, 0);
    }
    // 环里的节点（父子互指）不会从根到达，单独输出。
    for (std::size_t index = 0; index < data.processes.size(); ++index)
    {
        AppendProcessNode(writer, context, index, 0);
    }

    // 2) 进程树里没有、但概览或结论里出现的 PID：补一个只有 PID 的节点，保证概览分支都有落点。
    std::set<quint32> extraPids; // 需要补的 PID。
    for (const auto& step : data.story)
    {
        if (!context.renderedPids.count(step.pid))
        {
            extraPids.insert(step.pid);
        }
    }
    for (const quint32 pid : extraPids)
    {
        context.renderedPids.insert(pid);
        writer.raw(LiOpen(ReportStoryAnchor(QStringLiteral("process"), pid), ProcessSeverity(data, pid))
            + QStringLiteral("<details open><summary><span class=\"pname\">")
            + (pid != 0 ? writer.text(QStringLiteral("PID ") + QString::number(pid)) : writer.label(QStringLiteral("未知进程")))
            + QStringLiteral("</span></summary><ul>\n"));
        AppendProcessBody(writer, data, pid);
        writer.raw(QStringLiteral("</ul></details></li>\n"));
    }
    writer.raw(QStringLiteral("</ul>\n</div></section>\n"));
}
}
