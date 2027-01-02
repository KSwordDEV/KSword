#include "BehaviorReportHtmlParts.h"

#include <QStringList>

#include <algorithm>
#include <functional>
#include <vector>

// ============================================================
// BehaviorReportHtmlActivity.cpp
// 作用：HTML 报告的三块清单：
// - 网络（网络请求、对端、域名解析）；请求的主机来源写明是同一次调用还是按连接句柄关联；
// - 文件与系统活动（文件、注册表、模块、服务）：值得关注的条目展开，常见系统活动按原因折叠，
//   KSword 监控自身的访问只写次数；
// - IOC 清单：只列适合分享或检索的指标（哈希、域名、IP、URL、进程映像、命令行、改动的文件、自启动位置、服务）。
// 样本内容只经 Writer::value / Writer::text 输出。
// ============================================================

namespace ks::behavior_analysis::report::html
{
namespace
{
    // kAliasShown：每个条目最多显示的其它写法个数。
    constexpr qsizetype kAliasShown = 3;

    // KindTitle：IOC 种类标题（已翻译，未转义）。
    QString KindTitle(const Writer& writer, ReportIocKind kind)
    {
        return writer.tr(LookupSource(kIocKindTexts, ReportIocKindKey(kind)));
    }

    // PidText：强归属与推测归属的 PID（已转义）。
    QString PidText(const Writer& writer, const ReportIocEntry& entry)
    {
        QStringList pids; // PID 文本。
        for (const auto pid : entry.pids)
        {
            pids.append(QString::number(pid));
        }
        for (const auto pid : entry.weakPids)
        {
            pids.append(QString::number(pid) + writer.tr(QStringLiteral("（推测）")));
        }
        QString text = pids.join(QStringLiteral(", ")); // PID 列。
        if (entry.pidsTruncated)
        {
            text += QStringLiteral(" …");
        }
        return writer.value(text, 512);
    }

    // ValueCell：显示值 + 其它写法（小字）+ 自启动标记。
    QString ValueCell(const Writer& writer, const ReportIocEntry& entry)
    {
        QString cell = writer.value(entry.value); // 显示值。
        if (entry.valueTruncated)
        {
            cell += QStringLiteral("<span class=\"trunc\">") + writer.label(QStringLiteral("（已截断，完整值见 JSON）")) + QStringLiteral("</span>");
        }
        if (entry.persistence)
        {
            cell += QStringLiteral(" <span class=\"chip chip-warn\">") + writer.label(QStringLiteral("自启动或服务位置")) + QStringLiteral("</span>");
        }
        for (qsizetype index = 0; index < entry.aliases.size() && index < kAliasShown; ++index)
        {
            cell += QStringLiteral("<span class=\"alias\">") + writer.value(entry.aliases.at(index), 1024) + QStringLiteral("</span>");
        }
        return cell;
    }

    // KeyList：网络协议与方向键的名称（已转义），协议键原样大写。
    QString KeyList(const Writer& writer, const QStringList& keys)
    {
        QStringList labels; // 名称。
        for (const auto& key : keys)
        {
            if (key == QLatin1String("outbound"))
            {
                labels.append(writer.label(QStringLiteral("出站")));
            }
            else if (key == QLatin1String("inbound"))
            {
                labels.append(writer.label(QStringLiteral("入站")));
            }
            else
            {
                labels.append(writer.text(key.toUpper()));
            }
        }
        return labels.isEmpty() ? QStringLiteral("—") : labels.join(QStringLiteral(" · "));
    }

    // PidSetText：PID 集合（已转义）。
    QString PidSetText(const std::set<quint32>& pids, bool inferred, const Writer& writer)
    {
        QStringList items; // PID 文本。
        for (const auto pid : pids)
        {
            items.append(QString::number(pid));
        }
        auto text = items.join(QStringLiteral(", ")); // 结果。
        if (inferred && !text.isEmpty())
        {
            text += writer.tr(QStringLiteral("（推测）"));
        }
        return writer.value(text, 512);
    }

    // AppendRequests：网络请求表。
    void AppendRequests(Writer& writer, const ReportData& data)
    {
        const auto& requests = data.network.requests; // 请求。
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("网络请求")) + QStringLiteral("</h3>\n"));
        if (requests.empty())
        {
            writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral("没有 HTTP 类网络请求。")) + QStringLiteral("</p>\n"));
            return;
        }
        TableHead(writer, {writer.label(QStringLiteral("方法")), writer.label(QStringLiteral("地址")), writer.label(QStringLiteral("次数")),
            writer.label(QStringLiteral("发送")), writer.label(QStringLiteral("正文字节")), writer.label(QStringLiteral("首次")),
            writer.label(QStringLiteral("进程"))});
        for (const auto& request : requests)
        {
            QString where = request.host; // 主机:端口/路径。
            if (!where.isEmpty() && request.port != 0)
            {
                where += QLatin1Char(':') + QString::number(request.port);
            }
            if (!where.isEmpty() && !request.path.startsWith(QLatin1Char('/')))
            {
                where += QLatin1Char('/');
            }
            where += request.path;
            const auto hostSource = LookupSource(kHostSourceTexts, request.hostSource); // 主机来源。
            const QString cell = writer.value(where, 2048) + (hostSource.isEmpty() ? QString()
                : QStringLiteral("<span class=\"alias\">") + writer.label(hostSource) + QStringLiteral("</span>")); // 地址列。
            writer.raw(QStringLiteral("<tr>") + MonoCell(writer.value(request.method, 32)) + MonoCell(cell) + NumCell(request.count)
                + NumCell(request.sends) + NumCell(request.bodyBytes) + Cell(writer.relative({QStringLiteral("filetime"), request.firstUtc}))
                + Cell(writer.processLabel(request.pid, request.processName)) + QStringLiteral("</tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
    }

    // AppendEndpoints：网络对端表。
    void AppendEndpoints(Writer& writer, const ReportData& data)
    {
        const auto& endpoints = data.network.endpoints; // 对端。
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("网络对端")) + QStringLiteral("</h3>\n"));
        if (endpoints.empty())
        {
            writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral("没有记录到网络对端。")) + QStringLiteral("</p>\n"));
            return;
        }
        TableHead(writer, {writer.label(QStringLiteral("地址")), writer.label(QStringLiteral("端口")), writer.label(QStringLiteral("范围")),
            writer.label(QStringLiteral("协议与方向")), writer.label(QStringLiteral("来源")), writer.label(QStringLiteral("次数")),
            writer.label(QStringLiteral("首次")), writer.label(QStringLiteral("进程"))});
        for (const auto& endpoint : endpoints)
        {
            QStringList keys = endpoint.protocols; // 协议与方向键。
            keys.append(endpoint.directions);
            const auto domain = endpoint.domain.isEmpty() ? QString()
                : QStringLiteral("<span class=\"alias\">") + writer.value(endpoint.domain, 300) + QStringLiteral("</span>"); // 对应的域名。
            writer.raw(QStringLiteral("<tr>") + MonoCell(writer.value(endpoint.address, 512) + domain)
                + QStringLiteral("<td class=\"num\">") + (endpoint.port != 0 ? QString::number(endpoint.port) : QStringLiteral("—")) + QStringLiteral("</td>")
                + Cell(writer.scopeChip(endpoint.scope)) + Cell(KeyList(writer, keys)) + Cell(writer.sourceList(endpoint.sources))
                + NumCell(endpoint.count) + Cell(writer.relative({QStringLiteral("filetime"), endpoint.firstUtc}))
                + Cell(PidSetText(endpoint.pids, endpoint.weakPid, writer)) + QStringLiteral("</tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
    }

    // AppendDns：域名解析表。
    void AppendDns(Writer& writer, const ReportData& data)
    {
        const auto& queries = data.network.dns; // 域名解析。
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("域名解析")) + QStringLiteral("</h3>\n"));
        if (queries.empty())
        {
            writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral("没有记录到域名解析。")) + QStringLiteral("</p>\n"));
            return;
        }
        TableHead(writer, {writer.label(QStringLiteral("名字")), writer.label(QStringLiteral("解析结果")), writer.label(QStringLiteral("次数")),
            writer.label(QStringLiteral("首次")), writer.label(QStringLiteral("进程"))});
        for (const auto& query : queries)
        {
            QString name = writer.value(query.name, 512); // 名字列。
            if (!query.validName)
            {
                name += QStringLiteral(" <span class=\"chip\">") + writer.label(QStringLiteral("不是有效的主机名")) + QStringLiteral("</span>");
            }
            const auto answers = !query.answers.isEmpty() ? writer.value(query.answers.join(QStringLiteral(", ")), 1024)
                : query.failed ? writer.label(QStringLiteral("解析失败")) : QStringLiteral("—"); // 解析结果列。
            writer.raw(QStringLiteral("<tr>") + MonoCell(name) + MonoCell(answers) + NumCell(query.count)
                + Cell(writer.relative({QStringLiteral("filetime"), query.firstUtc})) + Cell(PidSetText(query.pids, false, writer))
                + QStringLiteral("</tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
    }

    // ReasonSeparator：常见活动摘要里原因之间的分隔符（已转义）。
    QString ReasonSeparator(const Writer& writer)
    {
        return writer.label(QStringLiteral("、"));
    }

    // AppendObjectKind：一类对象的活动清单（值得关注的展开，常见活动按原因折叠）。
    void AppendObjectKind(Writer& writer, const ReportData& data, ReportIocKind kind)
    {
        const auto& list = data.iocs[static_cast<std::size_t>(kind)]; // 清单。
        std::vector<const ReportIocEntry*> notable; // 值得关注。
        std::vector<const ReportIocEntry*> routine; // 常见活动（已按原因、次数排序）。
        quint64 maxCount = 0; // 值得关注条目的最大次数。
        for (const auto& entry : list.entries)
        {
            if (entry.relevance == QLatin1String("notable"))
            {
                notable.push_back(&entry);
                maxCount = (std::max)(maxCount, entry.count);
            }
            else
            {
                routine.push_back(&entry);
            }
        }
        writer.raw(QStringLiteral("<h3>") + writer.text(writer.tr(QStringLiteral("%1：值得关注 %2 项，常见 %3 项"))
            .arg(KindTitle(writer, kind), Writer::number(notable.size()), Writer::number(routine.size()))) + QStringLiteral("</h3>\n"));
        // 1) 值得关注：完整列出（有上限）。
        if (notable.empty())
        {
            writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral("没有值得关注的条目。")) + QStringLiteral("</p>\n"));
        }
        else
        {
            TableHead(writer, {writer.label(QStringLiteral("对象")), writer.label(QStringLiteral("操作")), writer.label(QStringLiteral("次数")),
                writer.label(QStringLiteral("首次")), writer.text(QStringLiteral("PID")), writer.label(QStringLiteral("来源"))});
            for (std::size_t position = 0; position < notable.size() && position < kIocRowsShown; ++position)
            {
                const auto& entry = *notable[position]; // 条目。
                writer.raw(QStringLiteral("<tr>") + MonoCell(ValueCell(writer, entry)) + Cell(writer.operationList(entry.operationClasses))
                    + QStringLiteral("<td class=\"num\">") + Writer::number(entry.count) + Writer::inlineBar(entry.count, maxCount) + QStringLiteral("</td>")
                    + Cell(writer.relative({QStringLiteral("filetime"), entry.firstUtc})) + Cell(PidText(writer, entry))
                    + Cell(writer.sourceList(entry.sources)) + QStringLiteral("</tr>\n"));
            }
            writer.raw(QStringLiteral("</tbody></table>\n"));
            if (notable.size() > kIocRowsShown)
            {
                writer.note(writer.text(writer.tr(QStringLiteral("网页里最多显示 %1 项，完整清单见同名 JSON 文件。")).arg(kIocRowsShown)));
            }
        }
        // 2) 常见活动：摘要行写出各原因的条目数，展开后是表格。
        if (!routine.empty())
        {
            QStringList reasons; // 原因 ×条目数。
            for (const auto& [reason, count] : list.routineByReason)
            {
                reasons.append(writer.reasonLabel(reason) + QLatin1Char(' ') + Writer::number(count));
            }
            writer.raw(QStringLiteral("<details><summary>") + writer.text(writer.tr(QStringLiteral("常见系统活动 %1 项（已折叠）："))
                .arg(Writer::number(routine.size()))) + reasons.join(ReasonSeparator(writer)) + QStringLiteral("</summary>\n"));
            TableHead(writer, {writer.label(QStringLiteral("原因")), writer.label(QStringLiteral("对象")), writer.label(QStringLiteral("操作")),
                writer.label(QStringLiteral("次数"))});
            for (std::size_t position = 0; position < routine.size() && position < kIocRowsShown; ++position)
            {
                const auto& entry = *routine[position]; // 条目。
                writer.raw(QStringLiteral("<tr>") + Cell(writer.reasonLabel(entry.reason)) + MonoCell(ValueCell(writer, entry))
                    + Cell(writer.operationList(entry.operationClasses)) + NumCell(entry.count) + QStringLiteral("</tr>\n"));
            }
            writer.raw(QStringLiteral("</tbody></table>\n</details>\n"));
        }
        // 3) 上限与监控自身。
        if (list.dropped != 0)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("值得关注的条目达到 %1 项上限，之后出现的新值没有收录（%2 次）。"))
                .arg(data.iocLimit).arg(list.dropped)), true);
        }
        if (list.routineDropped != 0)
        {
            writer.raw(QStringLiteral("<p class=\"small\">") + writer.text(writer.tr(QStringLiteral("常见活动达到 %1 项上限，之后的新值只计数（%2 次）。"))
                .arg(kReportRoutinePerKind).arg(list.routineDropped)) + QStringLiteral("</p>\n"));
        }
        if (list.instrumentation != 0)
        {
            writer.raw(QStringLiteral("<p class=\"small\">") + writer.text(writer.tr(QStringLiteral("已排除 KSword 监控自身的 %1 次访问（监控配置文件、监控 DLL）。"))
                .arg(Writer::number(list.instrumentation))) + QStringLiteral("</p>\n"));
        }
    }

    // IocRow：IOC 清单的一行（类型、值、说明都已转义）。
    QString IocRow(const QString& type, const QString& value, const QString& note)
    {
        return QStringLiteral("<tr>") + Cell(type) + MonoCell(value) + Cell(note) + QStringLiteral("</tr>\n");
    }

    // AppendIocKind：把一类 IOC 里符合条件的条目追加为清单行，返回行数。
    std::size_t AppendIocKind(Writer& writer, const ReportData& data, ReportIocKind kind, const QString& typeLabel,
        const std::function<bool(const ReportIocEntry&)>& accept, const std::function<QString(const ReportIocEntry&)>& describe)
    {
        std::size_t rows = 0; // 行数。
        for (const auto& entry : data.iocs[static_cast<std::size_t>(kind)].entries)
        {
            if (entry.relevance != QLatin1String("notable") || !accept(entry))
            {
                continue;
            }
            if (rows >= kIocRowsShown)
            {
                break;
            }
            writer.raw(IocRow(typeLabel, writer.value(entry.value), describe(entry)));
            ++rows;
        }
        return rows;
    }

    // IsModified：条目是否有改动类操作。
    bool IsModified(const ReportIocEntry& entry)
    {
        return std::any_of(entry.operationClasses.cbegin(), entry.operationClasses.cend(), [](const QString& value)
        {
            return value == QLatin1String("create") || value == QLatin1String("write") || value == QLatin1String("delete")
                || value == QLatin1String("rename") || value == QLatin1String("copy");
        });
    }
}

// 网络：请求 → 对端 → 域名解析。
void AppendNetworkSection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"network\"><h2>") + writer.label(QStringLiteral("网络")) + QStringLiteral("</h2>\n"));
    AppendWindowOnlyNote(writer, data);
    const auto& network = data.network; // 网络活动。
    if (network.requests.empty() && network.endpoints.empty() && network.dns.empty() && !data.packets.network)
    {
        writer.note(writer.label(QStringLiteral("没有记录到网络活动。")));
        writer.raw(QStringLiteral("</section>\n"));
        return;
    }
    AppendPacketTables(writer, data); // 抓到报文时先给出实际通信内容，再列调用记录。
    AppendRequests(writer, data);
    AppendEndpoints(writer, data);
    AppendDns(writer, data);
    if (network.truncated)
    {
        writer.note(writer.text(writer.tr(QStringLiteral("网络清单超过 %1 项上限，只保留了一部分。")).arg(kReportNetworkLimit)), true);
    }
    writer.raw(QStringLiteral("</section>\n"));
}

// 文件与系统活动：文件 → 注册表 → 模块 → 服务 → 互斥体。
void AppendObjectsSection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"objects\"><h2>") + writer.label(QStringLiteral("文件与系统活动")) + QStringLiteral("</h2>\n"));
    writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral(
        "值得关注的条目直接列出；读取系统模块、查询注册表这类常见系统活动按原因折叠，展开即可查看。")) + QStringLiteral("</p>\n"));
    AppendWindowOnlyNote(writer, data);
    for (const auto kind : {ReportIocKind::File, ReportIocKind::Registry, ReportIocKind::Module, ReportIocKind::Service, ReportIocKind::Mutex})
    {
        AppendObjectKind(writer, data, kind);
    }
    writer.raw(QStringLiteral("</section>\n"));
}

// IOC 清单：只列适合分享或检索的指标。
void AppendIocSection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"iocs\"><h2>") + writer.label(QStringLiteral("IOC 清单")) + QStringLiteral("</h2>\n"));
    writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral(
        "只列适合分享或检索的指标，本机地址与常见系统活动不在这里。完整清单（含常见活动）见同名 JSON 文件。")) + QStringLiteral("</p>\n"));
    AppendIocDownloads(writer, data);
    TableHead(writer, {writer.label(QStringLiteral("类型")), writer.label(QStringLiteral("值")), writer.label(QStringLiteral("说明"))});
    const auto all = [](const ReportIocEntry&) { return true; }; // 全部值得关注的条目。
    const auto sources = [&writer](const ReportIocEntry& entry) { return writer.sourceList(entry.sources); }; // 说明：来源。
    std::size_t rows = 0; // 总行数。
    rows += AppendIocKind(writer, data, ReportIocKind::Hash, writer.label(QStringLiteral("哈希")), all, [&writer](const ReportIocEntry& entry)
    {
        return writer.value(entry.details.join(QStringLiteral(", ")), 1024) + QStringLiteral("<span class=\"alias\">")
            + writer.sourceList(entry.sources) + QStringLiteral("</span>");
    });
    rows += AppendIocKind(writer, data, ReportIocKind::Domain, writer.label(QStringLiteral("域名")), all, sources);
    rows += AppendIocKind(writer, data, ReportIocKind::Ip, writer.label(QStringLiteral("IP 地址")), all, [&writer](const ReportIocEntry& entry)
    {
        return writer.scopeChip(entry.scope) + (entry.details.isEmpty() ? QString()
            : QStringLiteral(" ") + writer.text(writer.tr(QStringLiteral("端口 %1")).arg(entry.details.join(QStringLiteral(", ")))));
    });
    rows += AppendIocKind(writer, data, ReportIocKind::Url, writer.label(QStringLiteral("网络请求地址")), all, sources);
    rows += AppendIocKind(writer, data, ReportIocKind::Process, writer.label(QStringLiteral("进程映像")), all, sources);
    rows += AppendIocKind(writer, data, ReportIocKind::CommandLine, writer.label(QStringLiteral("命令行")), all, sources);
    rows += AppendIocKind(writer, data, ReportIocKind::File, writer.label(QStringLiteral("改动的文件")), IsModified,
        [&writer](const ReportIocEntry& entry) { return writer.operationList(entry.operationClasses); });
    rows += AppendIocKind(writer, data, ReportIocKind::Registry, writer.label(QStringLiteral("自启动或服务位置")),
        [](const ReportIocEntry& entry) { return entry.persistence; },
        [&writer](const ReportIocEntry& entry) { return writer.operationList(entry.operationClasses); });
    rows += AppendIocKind(writer, data, ReportIocKind::Mutex, writer.label(QStringLiteral("互斥体")), all, sources);
    rows += AppendIocKind(writer, data, ReportIocKind::Service, writer.label(QStringLiteral("服务")), all,
        [&writer](const ReportIocEntry& entry) { return writer.operationList(entry.operationClasses); });
    writer.raw(QStringLiteral("</tbody></table>\n"));
    if (rows == 0)
    {
        writer.note(writer.label(QStringLiteral("没有可分享的 IOC。")));
    }
    writer.raw(QStringLiteral("</section>\n"));
}
}
