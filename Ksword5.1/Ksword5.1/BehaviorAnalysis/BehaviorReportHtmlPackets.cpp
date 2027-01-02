#include "BehaviorReportHtmlParts.h"

#include <QHash>
#include <QUrl>

#include <algorithm>
#include <map>
#include <vector>

// ============================================================
// BehaviorReportHtmlPackets.cpp
// 作用：网络报文解码结果的 HTML：会话清单、HTTP 请求与响应、TLS 连接，以及行为树里挂在对端下面的内容。
// 内容全部来自抓到的明文：HTTPS 只能看到服务器名与握手指纹，看不到网址和正文。
// ============================================================

namespace ks::behavior_analysis::report::html
{
namespace
{
    namespace net = Ksword::Evidence::Net;

    // kPacketRowsShown：每张表最多显示的行数，完整清单在 JSON 里。
    constexpr std::size_t kPacketRowsShown = 500;

    // kConnectStateTexts：连接结果。
    constexpr KeyText kConnectStateTexts[] = {
        {"established", u"已建立"},
        {"refused", u"被对端拒绝"},
        {"no-answer", u"没有回应"}};

    // Text：UTF-8 文本转 QString。
    QString Text(const std::string& value)
    {
        return QString::fromStdString(value);
    }

    // ProcessNames：PID → 进程名，取自进程树。
    std::map<quint32, QString> ProcessNames(const ReportData& data)
    {
        std::map<quint32, QString> names; // 结果。
        for (const auto& node : data.processes)
        {
            names.try_emplace(node.pid, node.name);
        }
        return names;
    }

    // ProcessCell：会话的所属进程；归属由端口表推测时注明。
    QString ProcessCell(const Writer& writer, const std::map<quint32, QString>& names, const net::Conversation& item)
    {
        if (item.pid == 0)
        {
            return QStringLiteral("—");
        }
        const auto found = names.find(item.pid); // 进程名。
        return writer.processLabel(item.pid, found == names.end() ? QString() : found->second)
            + (item.weakPid ? QStringLiteral(" <span class=\"small\">") + writer.label(QStringLiteral("（推测）")) + QStringLiteral("</span>") : QString());
    }

    // DomainOf：对端地址对应的域名，取自已经合并好的对端清单。
    QString DomainOf(const ReportData& data, const QString& address)
    {
        const auto found = std::find_if(data.network.endpoints.cbegin(), data.network.endpoints.cend(), [&address](const ReportNetworkEndpoint& item)
        {
            return !item.domain.isEmpty() && item.address.compare(address, Qt::CaseInsensitive) == 0;
        });
        return found == data.network.endpoints.cend() ? QString() : found->domain;
    }

    // RemoteCell：远端地址与端口，有域名时写在下面一行。
    QString RemoteCell(const Writer& writer, const ReportData& data, const net::Conversation& item)
    {
        const auto address = Text(item.remote); // 远端地址。
        const auto shown = address.contains(QLatin1Char(':')) ? QLatin1Char('[') + address + QLatin1Char(']') : address; // IPv6 加方括号。
        const auto domain = DomainOf(data, address);
        return writer.value(shown + QLatin1Char(':') + QString::number(item.remotePort), 200)
            + (domain.isEmpty() ? QString() : QStringLiteral("<span class=\"alias\">") + writer.value(domain, 300) + QStringLiteral("</span>"));
    }

    // MagicChip：正文开头的文件类型；可执行文件用警示色。
    QString MagicChip(const Writer& writer, const std::string& magic)
    {
        if (magic.empty())
        {
            return {};
        }
        return QStringLiteral(" <span class=\"chip%1\">").arg(magic == "MZ" ? QStringLiteral(" chip-warn") : QString())
            + (magic == "MZ" ? writer.label(QStringLiteral("Windows 可执行文件")) : writer.text(Text(magic))) + QStringLiteral("</span>");
    }

    // RequestText：请求的方法与完整地址（未转义）。
    QString RequestText(const net::Conversation& item, const net::HttpExchange& exchange)
    {
        const auto target = Text(exchange.request.target); // 请求路径。
        const auto host = exchange.request.host.empty() ? Text(item.remote) + QLatin1Char(':') + QString::number(item.remotePort)
            : Text(exchange.request.host); // 主机。
        return Text(exchange.request.method) + QLatin1Char(' ')
            + (target.startsWith(QLatin1Char('/')) ? QStringLiteral("http://") + host + target : target);
    }

    // ResponseText：响应状态、类型与跳转地址（已转义）；没有抓到响应时写明。
    QString ResponseText(const Writer& writer, const net::HttpExchange& exchange)
    {
        if (!exchange.response)
        {
            return writer.label(QStringLiteral("没有抓到响应"));
        }
        const auto& response = *exchange.response; // 响应头。
        QString text = QString::number(response.status); // 状态码。
        if (!response.contentType.empty())
        {
            text += QStringLiteral(" · ") + writer.value(Text(response.contentType), 120);
        }
        if (response.contentLength)
        {
            text += QStringLiteral(" · ") + writer.text(writer.tr(QStringLiteral("%1 字节")).arg(Writer::number(*response.contentLength)));
        }
        text += MagicChip(writer, response.bodyMagic);
        if (!response.location.empty())
        {
            text += QStringLiteral("<span class=\"alias\">→ ") + writer.value(Text(response.location), 1024) + QStringLiteral("</span>");
        }
        return text;
    }

    // TlsText：TLS 版本与应用协议（未转义）。
    QString TlsText(const net::TlsClientHello& tls)
    {
        const auto version = net::TlsVersionText(tls.version); // 版本文字。
        QStringList parts; // 版本与应用协议。
        if (!version.empty())
        {
            parts.append(QString::fromLatin1(version.data(), static_cast<qsizetype>(version.size())));
        }
        for (const auto& name : tls.alpn)
        {
            parts.append(Text(name));
        }
        return parts.join(QStringLiteral(" · "));
    }

    // LimitNote：清单没有全部显示时说明完整内容在哪里。
    void LimitNote(Writer& writer, std::size_t total)
    {
        if (total > kPacketRowsShown)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("网页里最多显示 %1 项，完整清单见同名 JSON 文件。")).arg(kPacketRowsShown)));
        }
    }

    // AppendHttpTable：HTTP 请求与响应。
    void AppendHttpTable(Writer& writer, const net::NetworkConversations& network, const std::map<quint32, QString>& names)
    {
        std::vector<std::pair<const net::Conversation*, const net::HttpExchange*>> rows; // 全部请求。
        for (const auto& item : network.conversations)
        {
            for (const auto& exchange : item.http)
            {
                rows.emplace_back(&item, &exchange);
            }
        }
        if (rows.empty())
        {
            return;
        }
        std::stable_sort(rows.begin(), rows.end(), [](const auto& left, const auto& right) { return left.second->time < right.second->time; });
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("抓到的 HTTP 请求")) + QStringLiteral("</h3>\n"));
        TableHead(writer, {writer.label(QStringLiteral("时间")), writer.label(QStringLiteral("进程")), writer.label(QStringLiteral("请求")),
            writer.label(QStringLiteral("响应")), writer.text(QStringLiteral("User-Agent"))});
        for (std::size_t index = 0; index < rows.size() && index < kPacketRowsShown; ++index)
        {
            const auto& [item, exchange] = rows[index]; // 会话与请求。
            writer.raw(QStringLiteral("<tr>") + Cell(writer.relative({QStringLiteral("filetime"), exchange->time})) + Cell(ProcessCell(writer, names, *item))
                + MonoCell(writer.value(RequestText(*item, *exchange), 2048)) + Cell(ResponseText(writer, *exchange))
                + Cell(writer.value(Text(exchange->request.userAgent), 300)) + QStringLiteral("</tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
        LimitNote(writer, rows.size());
    }

    // AppendTlsTable：TLS 连接。
    void AppendTlsTable(Writer& writer, const ReportData& data, const net::NetworkConversations& network, const std::map<quint32, QString>& names)
    {
        std::vector<const net::Conversation*> rows; // 带握手信息的会话。
        for (const auto& item : network.conversations)
        {
            if (item.tls)
            {
                rows.push_back(&item);
            }
        }
        if (rows.empty())
        {
            return;
        }
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("TLS 连接")) + QStringLiteral("</h3>\n<p class=\"small\">")
            + writer.label(QStringLiteral("JA3 与 JA4 是客户端握手的指纹，可以拿去和公开情报库比对；加密后的网址与正文看不到。")) + QStringLiteral("</p>\n"));
        TableHead(writer, {writer.label(QStringLiteral("时间")), writer.label(QStringLiteral("进程")), writer.label(QStringLiteral("服务器名")),
            writer.label(QStringLiteral("远端")), writer.label(QStringLiteral("版本与协议")), writer.label(QStringLiteral("指纹"))});
        for (std::size_t index = 0; index < rows.size() && index < kPacketRowsShown; ++index)
        {
            const auto& item = *rows[index]; // 会话。
            const auto& tls = *item.tls;     // 握手信息。
            const auto server = tls.serverName.empty() ? writer.label(QStringLiteral("没有提供")) : writer.value(Text(tls.serverName), 300); // 服务器名。
            const auto fingerprint = writer.value(QStringLiteral("JA3 ") + Text(tls.ja3), 64) + QStringLiteral("<span class=\"alias\">")
                + writer.value(QStringLiteral("JA4 ") + Text(tls.ja4), 64) + QStringLiteral("</span>"); // 两个指纹。
            writer.raw(QStringLiteral("<tr>") + Cell(writer.relative({QStringLiteral("filetime"), item.first})) + Cell(ProcessCell(writer, names, item))
                + MonoCell(server) + MonoCell(RemoteCell(writer, data, item)) + Cell(writer.value(TlsText(tls), 200))
                + MonoCell(tls.ja3.empty() ? QStringLiteral("—") : fingerprint) + QStringLiteral("</tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
        LimitNote(writer, rows.size());
    }

    // AppendConversationTable：全部会话，字节数带比例条，一眼看出哪个连接在大量收发。
    void AppendConversationTable(Writer& writer, const ReportData& data, const net::NetworkConversations& network, const std::map<quint32, QString>& names)
    {
        quint64 largest = 1; // 单向最大字节数，比例条的上限。
        for (const auto& item : network.conversations)
        {
            largest = (std::max<quint64>)(largest, (std::max)(item.bytesOut, item.bytesIn));
        }
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("网络会话")) + QStringLiteral("</h3>\n"));
        TableHead(writer, {writer.label(QStringLiteral("时间")), writer.label(QStringLiteral("进程")), writer.label(QStringLiteral("远端")),
            writer.label(QStringLiteral("协议")), writer.label(QStringLiteral("结果")), writer.label(QStringLiteral("发出")),
            writer.label(QStringLiteral("收到")), writer.label(QStringLiteral("持续"))});
        for (std::size_t index = 0; index < network.conversations.size() && index < kPacketRowsShown; ++index)
        {
            const auto& item = network.conversations[index]; // 会话。
            QString protocol = item.protocol == 6 ? QStringLiteral("TCP") : QStringLiteral("UDP"); // 传输协议与应用协议。
            if (!item.application.empty())
            {
                protocol += QStringLiteral(" · ") + Text(item.application).toUpper();
            }
            const auto key = net::ConnectStateKey(item.state); // 连接结果键。
            const auto state = LookupSource(kConnectStateTexts, QString::fromLatin1(key.data(), static_cast<qsizetype>(key.size()))); // 连接结果。
            const auto bytes = [&largest](quint64 value) // 字节单元格。
            {
                return QStringLiteral("<td class=\"num\">") + Writer::number(value) + Writer::inlineBar(value, largest) + QStringLiteral("</td>");
            };
            writer.raw(QStringLiteral("<tr>") + Cell(writer.relative({QStringLiteral("filetime"), item.first})) + Cell(ProcessCell(writer, names, item))
                + MonoCell(RemoteCell(writer, data, item)) + Cell(writer.text(protocol)
                    + (item.inbound ? QStringLiteral(" · ") + writer.label(QStringLiteral("入站")) : QString()))
                + Cell(state.isEmpty() ? QStringLiteral("—") : writer.label(state)) + bytes(item.bytesOut) + bytes(item.bytesIn)
                + Cell(writer.text(ReportDurationText((item.last - item.first) / 10000))) + QStringLiteral("</tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
        LimitNote(writer, network.conversations.size());
    }
}

// 顺序：抓包文件 → HTTP → TLS → 会话 → 缺口说明。
void AppendPacketTables(Writer& writer, const ReportData& data)
{
    if (!data.packets.network)
    {
        return;
    }
    const auto& network = *data.packets.network; // 解码结果。
    const auto names = ProcessNames(data);       // 进程名。
    if (!data.packets.captureFile.isEmpty())
    {
        // 与报告同一文件夹的相对链接；文件名按网址规则编码。
        const auto link = QString::fromLatin1(QUrl::toPercentEncoding(data.packets.captureFile)); // 链接地址。
        writer.raw(QStringLiteral("<p>") + writer.text(writer.tr(QStringLiteral("全部 %1 个报文已保存，可以用 Wireshark 打开："))
            .arg(Writer::number(network.packets))) + QStringLiteral(" <a href=\"") + link + QStringLiteral("\">")
            + writer.value(data.packets.captureFile, 300) + QStringLiteral("</a></p>\n"));
    }
    AppendHttpTable(writer, network, names);
    AppendTlsTable(writer, data, network, names);
    AppendConversationTable(writer, data, network, names);
    if (data.packets.incomplete)
    {
        writer.note(writer.label(QStringLiteral("有一部分网络数据无法核验，这里只列出前面已核验的报文。")), true);
    }
    if (data.packets.lost != 0 || data.packets.lossUnknown)
    {
        writer.note(data.packets.lost != 0
            ? writer.text(writer.tr(QStringLiteral("抓包时丢失了 %1 个报文，请求和响应可能不完整。")).arg(Writer::number(data.packets.lost)))
            : writer.label(QStringLiteral("抓包时丢失过报文，数量不明，请求和响应可能不完整。")), true);
    }
    if (network.truncated)
    {
        writer.note(writer.label(QStringLiteral("网络会话数量超过上限，只列出了一部分。")), true);
    }
}

// 每条为一个已转义的叶子：HTTP 请求与响应、TLS 服务器名与指纹；相同内容合并并注明次数。
QStringList PacketLeaves(const Writer& writer, const ReportData& data, quint32 pid, const QString& address, quint32 port)
{
    constexpr int kLeafLimit = 50; // 每个对端最多列出的条数。
    QStringList order;             // 内容，按出现顺序。
    QHash<QString, int> counts;    // 内容 → 次数。
    if (!data.packets.network)
    {
        return {};
    }
    const auto add = [&order, &counts](const QString& leaf)
    {
        if (++counts[leaf] == 1)
        {
            order.append(leaf);
        }
    };
    for (const auto& item : data.packets.network->conversations)
    {
        if (item.pid != pid || (port != 0 && item.remotePort != port) || Text(item.remote).compare(address, Qt::CaseInsensitive) != 0)
        {
            continue;
        }
        for (const auto& exchange : item.http)
        {
            add(writer.value(RequestText(item, exchange), 600) + QStringLiteral(" → ") + ResponseText(writer, exchange));
        }
        if (item.tls)
        {
            add(writer.text(QStringLiteral("TLS ")) + (item.tls->serverName.empty() ? writer.label(QStringLiteral("没有提供服务器名"))
                : writer.value(Text(item.tls->serverName), 300)) + QStringLiteral("<span class=\"alias\">JA4 ") + writer.value(Text(item.tls->ja4), 64)
                + QStringLiteral("</span>"));
        }
    }
    QStringList leaves; // 输出。
    for (const auto& leaf : order)
    {
        if (leaves.size() >= kLeafLimit)
        {
            leaves.append(writer.text(writer.tr(QStringLiteral("另有 %1 项，见“网络”一节。")).arg(order.size() - kLeafLimit)));
            break;
        }
        const int count = counts.value(leaf); // 次数。
        leaves.append(count > 1 ? leaf + QStringLiteral(" · ") + writer.text(writer.tr(QStringLiteral("%1 次")).arg(Writer::number(static_cast<quint64>(count)))) : leaf);
    }
    return leaves;
}
}
