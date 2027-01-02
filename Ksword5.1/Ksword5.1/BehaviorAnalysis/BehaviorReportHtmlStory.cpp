#include "../Framework.h"
#include "BehaviorReportHtmlParts.h"
#include "BehaviorReportStory.h"
#include "../../../shared/evidence/BehaviorMemoryChain.h"

#include <algorithm>
#include <map>

// ============================================================
// BehaviorReportHtmlStory.cpp
// 作用：报告的“行为概览”和“内存与代码执行”两节。
// - 行为概览：左侧一条按时间排列的主线（相对采样开始的时间 + 圆点），每个节点向右分出一个后果分支：
//   分支标题是“类别 + 做了什么 + 对象”，下面是这一步的直接后果（请求、区域、依据调用等）。
//   分支标题是指向完整行为树对应节点的链接。
// - 内存与代码执行：每条加载链一张卡片，写明区域、后果与全部依据调用。
// 不用脚本：完整行为树靠锚点 :target 显示，打印时直接展开。
// ============================================================

namespace ks::behavior_analysis::report::html
{
namespace
{
    namespace MC = Ksword::Evidence::MemoryChain;

    // kStorySubLimit：单个节点分支下最多列出的后果条数，其余写“另有 N 项”并指向行为树。
    constexpr std::size_t kStorySubLimit = 6;

    // Hex：地址写成 0x 开头的大写十六进制。
    QString Hex(const quint64 value)
    {
        return QStringLiteral("0x") + QString::number(value, 16).toUpper();
    }

    // ProtectionText：保护属性短写（RWX、RX、RW…），来自共享分析层。
    QString ProtectionText(const quint32 protection)
    {
        return QString::fromStdString(MC::ProtectionShortName(protection));
    }

    // UtcClock：FILETIME 包成报告时钟，交给 Writer 算相对时间。
    ReportClock UtcClock(const quint64 utc)
    {
        ReportClock clock; // 时钟。
        clock.key = QStringLiteral("filetime");
        clock.value = utc;
        return clock;
    }

    // CategoryChip：分支标题前的类别色块（class 决定颜色，文字已翻译）。
    QString CategoryChip(const Writer& writer, const QString& cls, const QString& source)
    {
        return QStringLiteral("<span class=\"st-c ") + cls + QStringLiteral("\">") + writer.label(source) + QStringLiteral("</span>");
    }

    // SeverityClass：节点级别 → 行样式。
    QString SeverityClass(const int severity)
    {
        return severity >= 3 ? QStringLiteral("sev3") : severity == 2 ? QStringLiteral("sev2") : severity == 1 ? QStringLiteral("sev1") : QString();
    }

    // ApiCounts：加载链依据里各 API 的次数，按次数降序写成“API ×n、API ×n”（已转义）。
    QString ApiCounts(const Writer& writer, const ReportMemoryFinding& finding)
    {
        std::map<QString, quint32> counts; // API → 次数。
        for (const auto& call : finding.calls)
        {
            ++counts[call.event.event];
        }
        std::vector<std::pair<QString, quint32>> ordered(counts.begin(), counts.end()); // 按次数排序。
        std::stable_sort(ordered.begin(), ordered.end(), [](const auto& left, const auto& right) { return left.second > right.second; });
        QStringList parts; // 各 API 文字。
        for (const auto& [api, count] : ordered)
        {
            parts << writer.value(api, 80) + QStringLiteral(" ×") + Writer::number(count);
        }
        return parts.join(writer.label(QStringLiteral("、")));
    }

    // Head：分支标题（链接到行为树锚点）。
    QString Head(const QString& anchor, const QString& chip, const QString& escapedText)
    {
        return QStringLiteral("<a class=\"st-h\" href=\"#") + anchor + QStringLiteral("\">") + chip + escapedText + QStringLiteral("</a>");
    }

    // SubList：分支下的后果列表；超过上限时最后一行写“另有 N 项”，链接到行为树。
    QString SubList(const Writer& writer, const QStringList& items, const QString& anchor)
    {
        if (items.isEmpty())
        {
            return {};
        }
        QString html = QStringLiteral("<ul class=\"st-sub\">"); // 列表。
        for (qsizetype index = 0; index < items.size() && static_cast<std::size_t>(index) < kStorySubLimit; ++index)
        {
            html += QStringLiteral("<li>") + items.at(index) + QStringLiteral("</li>");
        }
        if (static_cast<std::size_t>(items.size()) > kStorySubLimit)
        {
            html += QStringLiteral("<li><a href=\"#") + anchor + QStringLiteral("\">")
                + writer.text(writer.tr(QStringLiteral("另有 %1 项，在完整行为树里查看"))
                    .arg(Writer::number(static_cast<quint64>(items.size()) - kStorySubLimit)))
                + QStringLiteral("</a></li>");
        }
        return html + QStringLiteral("</ul>");
    }

    // NetworkBranch：网络节点——标题是第一个外联对端，后果是请求、其它对端与域名解析。
    std::pair<QString, QStringList> NetworkBranch(const Writer& writer, const ReportData& data, const quint32 pid)
    {
        QStringList items; // 后果条目。
        QString title; // 标题里的对象（未转义原文）。
        for (const auto& endpoint : data.network.endpoints)
        {
            if (!endpoint.pids.count(pid))
            {
                continue;
            }
            const auto address = endpoint.port != 0
                ? endpoint.address + QLatin1Char(':') + QString::number(endpoint.port) : endpoint.address; // 对端。
            if (title.isEmpty())
            {
                title = address;
            }
            else
            {
                items << writer.text(writer.tr(QStringLiteral("连接 %1")).arg(address)) + QLatin1Char(' ') + writer.scopeChip(endpoint.scope);
            }
        }
        for (const auto& request : data.network.requests)
        {
            if (request.pid != pid)
            {
                continue;
            }
            const auto host = request.port != 0 && !request.host.isEmpty()
                ? request.host + QLatin1Char(':') + QString::number(request.port) : request.host; // 主机。
            QString line = writer.value((request.method.isEmpty() ? QString() : request.method + QLatin1Char(' ')) + host + request.path, 400);
            line += QStringLiteral(" · ") + writer.text(writer.tr(QStringLiteral("%1 次")).arg(Writer::number(request.count)));
            if (request.bodyBytes != 0)
            {
                line += QStringLiteral(" · ") + writer.text(writer.tr(QStringLiteral("发送正文 %1 字节")).arg(Writer::number(request.bodyBytes)));
            }
            items << line;
            if (title.isEmpty())
            {
                title = host;
            }
        }
        for (const auto& query : data.network.dns)
        {
            if (!query.pids.count(pid))
            {
                continue;
            }
            QString line = writer.text(writer.tr(QStringLiteral("域名解析 %1")).arg(query.name)); // 解析条目。
            if (!query.validName)
            {
                line += QStringLiteral(" <span class=\"small\">") + writer.label(QStringLiteral("（不是有效的主机名）")) + QStringLiteral("</span>");
            }
            items << line;
        }
        return {title, items};
    }

    // InlineProcess：同一行的“进程名 · PID n”（已转义）；名称未知时只写 PID。
    QString InlineProcess(const Writer& writer, const quint32 pid, const QString& name)
    {
        const QString pidText = pid != 0 ? QStringLiteral("PID ") + QString::number(pid) : QString(); // PID 文本。
        if (name.isEmpty())
        {
            return writer.text(pidText);
        }
        return writer.value(name, 200) + (pidText.isEmpty() ? QString() : QStringLiteral(" · ") + writer.text(pidText));
    }

    // TimelineObject：时间线条目的对象文字（已转义）：跨进程写目标进程，请求写方法与地址，其余写路径或键。
    QString TimelineObject(const Writer& writer, const ReportData& data, const ReportEventRef& event)
    {
        if (event.processRelation == 2)
        {
            const auto name = event.targetName.isEmpty() ? writer.tr(QStringLiteral("未知进程")) : event.targetName; // 目标名。
            return writer.text(writer.tr(QStringLiteral("%1（PID %2）")).arg(name, QString::number(event.targetPid)));
        }
        return writer.value(ReportDisplayPath(data, event.target), 300);
    }
}

QString MemoryFindingTitle(const Writer& writer, const ReportMemoryFinding& finding)
{
    const auto& key = finding.key; // 模式键。
    QString source; // 标题源文。
    if (key == QLatin1String("rwx-allocation"))
    {
        source = finding.remote ? QStringLiteral("在其它进程里申请可写可执行内存") : QStringLiteral("申请可写可执行内存");
    }
    else if (key == QLatin1String("write-then-execute"))
    {
        source = QStringLiteral("可写内存改为可执行");
    }
    else if (key == QLatin1String("execute-in-loaded-region"))
    {
        source = QStringLiteral("在新可执行的内存上执行代码");
    }
    else if (key == QLatin1String("protection-cycling"))
    {
        source = QStringLiteral("同一区域反复切换可执行权限");
    }
    else if (key == QLatin1String("sleep-obfuscation"))
    {
        source = QStringLiteral("睡眠混淆特征");
    }
    else
    {
        source = QStringLiteral("以可执行权限映射节视图");
    }
    return writer.label(source);
}

QString MemoryRegionText(const Writer& writer, const quint64 base, const quint64 bytes)
{
    QString text = Hex(base); // 基址。
    if (bytes != 0)
    {
        text += QLatin1Char(' ') + writer.tr(QStringLiteral("（%1 字节）")).arg(Writer::number(bytes));
    }
    return writer.text(text);
}

QString MemoryFindingConsequence(const Writer& writer, const ReportMemoryFinding& finding)
{
    const auto& key = finding.key; // 模式键。
    const auto region = Hex(finding.regionBase); // 区域基址。
    const auto count = Writer::number(finding.count); // 次数。
    if (key == QLatin1String("rwx-allocation"))
    {
        return writer.text(writer.tr(QStringLiteral("在 %1 申请了一块既能写又能执行的内存，写入的数据可以直接当代码运行。")).arg(region));
    }
    if (key == QLatin1String("write-then-execute"))
    {
        return writer.text(writer.tr(QStringLiteral("区域 %1 先按可写申请或修改，随后改为可执行（%2 次），这是把数据当作代码加载的典型步骤。"))
            .arg(region, count));
    }
    if (key == QLatin1String("execute-in-loaded-region"))
    {
        return writer.text(writer.tr(QStringLiteral("线程入口或恢复上下文的指令地址 %1 落在本次会话里新分配或改为可执行的区域 %2，共 %3 次。"))
            .arg(Hex(finding.targetAddress), region, count));
    }
    if (key == QLatin1String("protection-cycling"))
    {
        return writer.text(writer.tr(QStringLiteral("区域 %1 在可执行和不可执行之间来回切换了 %2 次。")).arg(region, count));
    }
    if (key == QLatin1String("sleep-obfuscation"))
    {
        return writer.text(writer.tr(QStringLiteral("区域 %1 在可执行和不可执行之间来回切换了 %2 次，同时多次用 NtContinue 恢复线程上下文。常见于休眠期间加密自身代码、躲避内存扫描。"))
            .arg(region, count));
    }
    return writer.text(writer.tr(QStringLiteral("在 %1 映射了一个可执行的节视图。")).arg(region));
}

void MemoryCallsTable(Writer& writer, const ReportMemoryFinding& finding)
{
    TableHead(writer, {writer.label(QStringLiteral("时间")), writer.label(QStringLiteral("调用")), writer.label(QStringLiteral("地址")),
        writer.label(QStringLiteral("长度")), writer.label(QStringLiteral("保护")), writer.label(QStringLiteral("结果"))});
    for (const auto& call : finding.calls)
    {
        // 保护：改保护写“旧 → 新”，分配与映射只写新保护，其余留空。
        QString protection; // 保护文字。
        if (call.oldProtectionKnown && call.newProtectionKnown)
        {
            protection = ProtectionText(call.oldProtection) + QStringLiteral(" → ") + ProtectionText(call.newProtection);
        }
        else if (call.newProtectionKnown)
        {
            protection = ProtectionText(call.newProtection);
        }
        QString callText = writer.value(call.event.event, 120); // 调用名。
        if (call.remote)
        {
            callText += QStringLiteral(" <span class=\"chip chip-warn\">") + writer.label(QStringLiteral("跨进程")) + QStringLiteral("</span>");
        }
        writer.raw(QStringLiteral("<tr>") + Cell(writer.text(writer.relative(call.event.clock))) + Cell(callText)
            + MonoCell(call.baseKnown ? Hex(call.base) : QString())
            + QStringLiteral("<td class=\"num\">") + (call.bytesKnown ? Writer::number(call.bytes) : QString()) + QStringLiteral("</td>")
            + MonoCell(writer.text(protection))
            + Cell(call.succeeded ? writer.label(QStringLiteral("成功")) : writer.label(QStringLiteral("失败"))) + QStringLiteral("</tr>\n"));
    }
    writer.raw(QStringLiteral("</tbody></table>\n"));
    if (finding.callsTotal > finding.calls.size())
    {
        writer.note(writer.text(writer.tr(QStringLiteral("共 %1 次调用，这里列出前 %2 次。"))
            .arg(Writer::number(finding.callsTotal), Writer::number(finding.calls.size()))));
    }
}

void AppendStorySection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"story\"><h2>") + writer.label(QStringLiteral("行为概览")) + QStringLiteral("</h2>\n"));
    writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral("左侧是按时间排列的主线，右侧是每一步的后果。点任一分支打开完整行为树。"))
        + QStringLiteral("</p>\n"));
    if (data.story.empty())
    {
        writer.note(writer.label(QStringLiteral("没有可排进主线的行为。")));
        writer.raw(QStringLiteral("</section>\n"));
        return;
    }

    writer.raw(QStringLiteral("<ol class=\"story\">\n"));
    for (const auto& step : data.story)
    {
        QString head; // 分支标题（含链接）。
        QStringList items; // 后果条目（已转义）。
        QString anchor = ReportStoryAnchor(QStringLiteral("process"), step.pid); // 行为树锚点。
        const auto& kind = step.kind; // 节点种类。

        if (kind == QLatin1String("process-start") || kind == QLatin1String("child-process"))
        {
            const auto* node = step.processIndex >= 0 ? &data.processes[static_cast<std::size_t>(step.processIndex)] : nullptr; // 进程节点。
            const auto verb = kind == QLatin1String("process-start")
                ? writer.label(QStringLiteral("启动")) : writer.label(QStringLiteral("创建子进程")); // 动作词。
            head = Head(anchor, CategoryChip(writer, QStringLiteral("c-proc"), QStringLiteral("进程")),
                verb + QLatin1Char(' ') + writer.value(step.processName.isEmpty() ? QString::number(step.pid) : step.processName, 200));
            if (node != nullptr && !node->imagePath.isEmpty())
            {
                items << writer.value(ReportDisplayPath(data, node->imagePath), 400);
            }
            if (node != nullptr && !node->createApi.isEmpty())
            {
                items << writer.text(writer.tr(QStringLiteral("由 %1 创建")).arg(node->createApi));
            }
        }
        else if (kind == QLatin1String("network"))
        {
            anchor = ReportStoryAnchor(QStringLiteral("network"), step.pid);
            const auto [title, lines] = NetworkBranch(writer, data, step.pid); // 标题与后果。
            head = Head(anchor, CategoryChip(writer, QStringLiteral("c-net"), QStringLiteral("网络")),
                title.isEmpty() ? writer.label(QStringLiteral("网络活动"))
                    : writer.label(QStringLiteral("外联")) + QLatin1Char(' ') + writer.value(title, 200));
            items = lines;
        }
        else if (kind == QLatin1String("memory") && step.memoryIndex >= 0)
        {
            const auto& finding = data.memoryFindings[static_cast<std::size_t>(step.memoryIndex)]; // 加载链结论。
            anchor = ReportStoryAnchor(QStringLiteral("finding"), step.pid, step.memoryIndex);
            head = Head(anchor, CategoryChip(writer, QStringLiteral("c-mem"), QStringLiteral("内存")), MemoryFindingTitle(writer, finding));
            items << MemoryFindingConsequence(writer, finding);
            items << writer.label(QStringLiteral("区域：")) + MemoryRegionText(writer, finding.regionBase, finding.regionBytes);
            items << writer.label(QStringLiteral("依据：")) + ApiCounts(writer, finding);
        }
        else if (step.timelineIndex >= 0)
        {
            const auto& item = data.timeline[static_cast<std::size_t>(step.timelineIndex)]; // 时间线条目。
            QString chipClass = QStringLiteral("c-file"); // 类别样式。
            QString chipSource = QStringLiteral("文件"); // 类别源文。
            QString verb; // 动作文字（已翻译、已转义，末尾带空格或箭头）。
            if (kind == QLatin1String("cross-process"))
            {
                chipClass = QStringLiteral("c-thr");
                chipSource = QStringLiteral("跨进程");
                verb = writer.value(item.event.event, 120) + QStringLiteral(" → ");
                anchor = ReportStoryAnchor(QStringLiteral("cross"), step.pid);
            }
            else if (kind == QLatin1String("file-read"))
            {
                verb = writer.label(QStringLiteral("读取")) + QLatin1Char(' ');
                anchor = ReportStoryAnchor(QStringLiteral("files"), step.pid);
            }
            else if (kind == QLatin1String("file-delete"))
            {
                verb = writer.label(QStringLiteral("删除")) + QLatin1Char(' ');
                anchor = ReportStoryAnchor(QStringLiteral("files"), step.pid);
            }
            else if (kind == QLatin1String("file-write"))
            {
                verb = writer.label(QStringLiteral("写入")) + QLatin1Char(' ');
                anchor = ReportStoryAnchor(QStringLiteral("files"), step.pid);
            }
            else if (kind == QLatin1String("registry-write"))
            {
                chipClass = QStringLiteral("c-reg");
                chipSource = QStringLiteral("注册表");
                verb = writer.label(QStringLiteral("写入")) + QLatin1Char(' ');
                anchor = ReportStoryAnchor(QStringLiteral("registry"), step.pid);
            }
            else if (kind == QLatin1String("service"))
            {
                chipClass = QStringLiteral("c-svc");
                chipSource = QStringLiteral("服务");
                anchor = ReportStoryAnchor(QStringLiteral("services"), step.pid);
            }
            else if (kind == QLatin1String("module"))
            {
                chipClass = QStringLiteral("c-proc");
                chipSource = QStringLiteral("模块");
                verb = writer.label(QStringLiteral("加载")) + QLatin1Char(' ');
                anchor = ReportStoryAnchor(QStringLiteral("modules"), step.pid);
            }
            else
            {
                chipClass = QStringLiteral("c-rule");
                chipSource = QStringLiteral("规则");
                anchor = ReportStoryAnchor(QStringLiteral("rules"), step.pid);
            }
            head = Head(anchor, CategoryChip(writer, chipClass, chipSource), verb + TimelineObject(writer, data, item.event));
            if (item.repeats > 1)
            {
                items << writer.text(writer.tr(QStringLiteral("同一对象共 %1 次")).arg(Writer::number(item.repeats)));
            }
            if (item.event.bodyBytes != 0)
            {
                items << writer.text(writer.tr(QStringLiteral("发送正文 %1 字节")).arg(Writer::number(item.event.bodyBytes)));
            }
            if (!item.ruleIds.isEmpty())
            {
                items << writer.label(QStringLiteral("命中规则：")) + writer.value(item.ruleIds.join(QStringLiteral(", ")), 400);
            }
            items << QStringLiteral("<span class=\"small\">") + writer.eventLabel(item.event) + QStringLiteral("</span>");
        }
        else
        {
            continue;
        }

        // 一个节点：时间 | 圆点 | 分支（标题 + 进程 + 后果）。
        const auto cls = SeverityClass(step.severity); // 级别样式。
        writer.raw(QStringLiteral("<li class=\"st") + (cls.isEmpty() ? QString() : QLatin1Char(' ') + cls) + QStringLiteral("\">")
            + QStringLiteral("<span class=\"st-t\">") + (step.utc != 0 ? writer.text(writer.relative(UtcClock(step.utc))) : QString()) + QStringLiteral("</span>")
            + QStringLiteral("<span class=\"st-dot\"></span><div class=\"st-b\">") + head
            + (step.severity > 0 ? QLatin1Char(' ') + writer.severityBadge(step.severity) : QString())
            + QStringLiteral("<span class=\"st-p\">") + InlineProcess(writer, step.pid, step.processName) + QStringLiteral("</span>")
            + SubList(writer, items, anchor) + QStringLiteral("</div></li>\n"));
    }
    writer.raw(QStringLiteral("</ol>\n"));
    if (data.storyCandidates > data.story.size())
    {
        writer.note(writer.text(writer.tr(QStringLiteral("主线上列出 %1 个节点（优先保留高危与可疑），另有 %2 个在完整行为树里。"))
            .arg(Writer::number(data.story.size()), Writer::number(data.storyCandidates - data.story.size()))));
    }
    writer.raw(QStringLiteral("<p><a class=\"bt-open\" href=\"#bt\">") + writer.label(QStringLiteral("打开完整行为树"))
        + QStringLiteral("</a></p>\n</section>\n"));
}

void AppendMemorySection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"memory\"><h2>") + writer.label(QStringLiteral("内存与代码执行")) + QStringLiteral("</h2>\n"));
    writer.raw(QStringLiteral("<p class=\"small\">") + writer.text(writer.tr(QStringLiteral("分析了 %1 次分配、改保护、释放、映射、建线程与恢复上下文调用，按内存区域串起来，其中 %2 次构成下面的加载链。"))
        .arg(Writer::number(data.memoryEventTotal), Writer::number(data.memoryEventsInChains))) + QStringLiteral("</p>\n"));
    if (data.memoryEventsTruncated)
    {
        writer.note(writer.text(writer.tr(QStringLiteral("调用超过 %1 次，之后的调用没有参与分析。")).arg(Writer::number(kReportMemoryEventLimit))), true);
    }
    if (data.memoryFindings.empty())
    {
        writer.note(writer.label(QStringLiteral("没有发现“分配 → 改为可执行 → 执行”或反复切换可执行权限的调用序列。")));
        writer.raw(QStringLiteral("</section>\n"));
        return;
    }
    for (std::size_t index = 0; index < data.memoryFindings.size(); ++index)
    {
        const auto& finding = data.memoryFindings[index]; // 加载链结论。
        writer.raw(QStringLiteral("<div class=\"hit\"><h4>") + writer.severityBadge(finding.severity) + QLatin1Char(' ')
            + MemoryFindingTitle(writer, finding)
            + (finding.attack.isEmpty() ? QString() : QStringLiteral(" <span class=\"chip\">") + writer.value(finding.attack, 32) + QStringLiteral("</span>"))
            + QStringLiteral("</h4>\n"));
        writer.raw(QStringLiteral("<p>") + MemoryFindingConsequence(writer, finding) + QStringLiteral("</p>\n"));
        writer.raw(QStringLiteral("<p class=\"small\">") + InlineProcess(writer, finding.pid, finding.processName) + QStringLiteral(" · ")
            + writer.label(QStringLiteral("区域：")) + MemoryRegionText(writer, finding.regionBase, finding.regionBytes)
            + (finding.firstUtc != 0 ? QStringLiteral(" · ") + writer.text(writer.relative(UtcClock(finding.firstUtc))) : QString())
            + QStringLiteral("</p>\n"));
        // 依据调用多于 8 条时折叠，少的直接展开。
        const bool fold = finding.calls.size() > 8; // 是否折叠。
        if (fold)
        {
            writer.raw(QStringLiteral("<details><summary>") + writer.text(writer.tr(QStringLiteral("依据调用 %1 次")).arg(Writer::number(finding.callsTotal)))
                + QStringLiteral("</summary>\n"));
        }
        MemoryCallsTable(writer, finding);
        if (fold)
        {
            writer.raw(QStringLiteral("</details>\n"));
        }
        writer.raw(QStringLiteral("</div>\n"));
    }
    writer.raw(QStringLiteral("</section>\n"));
}
}
