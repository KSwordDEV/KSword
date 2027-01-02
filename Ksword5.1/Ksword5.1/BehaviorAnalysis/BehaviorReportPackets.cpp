#include "../Framework.h"
#include "BehaviorReportPackets.h"
#include "BehaviorReportRowFacts.h"

#include "../../../KswordCLI/BehaviorAnalysis/Project/NetworkTrafficSummary.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/SandboxNetworkEvents.h"

#include <algorithm>
#include <map>
#include <utility>

// ============================================================
// BehaviorReportPackets.cpp
// 作用：报告的网络报文部分。解码与规则事件都由共享模块完成，这里只做三件事：
//   读取项目 → 把结果转成报告字段 → 把命中、域名、网址并入已有的清单。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    namespace project = Ksword::BehaviorAnalysis;
    namespace rules = Ksword::BehaviorAnalysis::Rules;
    namespace net = Ksword::Evidence::Net;

    // kMaxRuleEvents：参与规则求值的报文事件上限。每条事件要对约六百条规则求值，超过的部分只列出不求值。
    constexpr std::size_t kMaxRuleEvents = 4000;

    // OpenProject：只读打开请求指向的项目。
    bool OpenProject(const ReportRequest& request, project::ProjectDocument& document)
    {
        return static_cast<bool>(document.Open(request.sample.manifestPath.toStdWString(), project::ProjectAccess::ReadOnly));
    }

    // Text：UTF-8 文本转 QString。
    QString Text(const std::string& value)
    {
        return QString::fromStdString(value);
    }

    // EventName：报文事件在报告里的事件名。
    QString EventName(const std::string& type)
    {
        return type == "pcap.http" ? QStringLiteral("HTTP") : type == "pcap.tls" ? QStringLiteral("TLS")
            : type == "pcap.dns" ? QStringLiteral("DNS") : QStringLiteral("TCP/UDP");
    }

    // OperationOf：报文事件对应的操作类键。
    QString OperationOf(const std::string& type)
    {
        return type == "pcap.http" ? QStringLiteral("request") : type == "pcap.dns" ? QStringLiteral("dns") : QStringLiteral("connect");
    }

    // EventRef：报文事件转成报告的事件摘要，坐标指向归档里的第一个报文。
    ReportEventRef EventRef(const rules::SandboxNetworkEvent& item, quint64 creation, const QString& imagePath)
    {
        ReportEventRef event; // 输出。
        event.clock = {QStringLiteral("filetime"), item.time};
        event.anchor = {project::ProjectEvidenceLane::NetworkTraffic, item.source.segment, item.source.sequence};
        event.category = 65005; // 网络类别。
        event.sourceKind = QStringLiteral("network");
        event.pid = item.pid;
        event.creation = creation;
        event.processName = imagePath.mid(imagePath.lastIndexOf(QLatin1Char('\\')) + 1);
        event.event = EventName(item.event.eventType.value);
        event.target = Text(item.target);
        event.operationClass = OperationOf(item.event.eventType.value);
        return event;
    }

    // HostName：Host 头里的主机，不含端口。IPv6 地址写在方括号里，先取出括号里的内容，不能按第一个冒号切。
    QString HostName(const std::string& header)
    {
        const auto host = Text(header).trimmed(); // Host 头，可能带端口。
        if (host.startsWith(QLatin1Char('[')))
        {
            return host.mid(1, host.indexOf(QLatin1Char(']')) - 1);
        }
        return host.section(QLatin1Char(':'), 0, 0);
    }

    // AddPacketIocs：HTTP 网址与主机、TLS 服务器名、解析过的域名加入 IOC。远端地址已由逐条记录收录。
    void AddPacketIocs(const net::NetworkConversations& network, ReportIocCollector& collector)
    {
        const auto add = [&collector](ReportIocKind kind, const QString& value, const char* operation, const QString& operationClass,
            quint32 pid, bool weakPid, quint64 time)
        {
            if (!value.isEmpty())
            {
                collector.addIoc(kind, value, QString::fromLatin1(operation), operationClass, QStringLiteral("network"), pid, weakPid, time);
            }
        };
        for (const auto& item : network.conversations)
        {
            if (item.inbound)
            {
                continue; // 对端访问本机时，主机名与网址指的是本机自己。
            }
            for (const auto& exchange : item.http)
            {
                const auto host = Text(exchange.request.host); // Host 头，可能带端口。
                const auto target = Text(exchange.request.target); // 请求路径。
                const auto name = HostName(exchange.request.host); // 去掉端口。
                add(ReportIocKind::Url, target.startsWith(QLatin1Char('/')) && !host.isEmpty() ? QStringLiteral("http://") + host + target : target,
                    "packet-http", QStringLiteral("request"), item.pid, item.weakPid, exchange.time);
                add(ReportLooksLikeIp(name) ? ReportIocKind::Ip : ReportIocKind::Domain, name, "packet-http", QStringLiteral("request"),
                    item.pid, item.weakPid, exchange.time);
            }
            if (item.tls)
            {
                add(ReportIocKind::Domain, Text(item.tls->serverName), "packet-tls", QStringLiteral("connect"), item.pid, item.weakPid, item.first);
            }
        }
        for (const auto& lookup : network.dns)
        {
            if (lookup.application == "dns")
            {
                add(ReportIocKind::Domain, Text(lookup.name), "packet-dns", QStringLiteral("dns"), lookup.pid, false, lookup.first);
            }
        }
    }

    // FindQuery：按名字找已有的域名解析条目，没有时新建。
    ReportDnsQuery& FindQuery(ReportNetwork& network, const QString& name)
    {
        const auto found = std::find_if(network.dns.begin(), network.dns.end(), [&name](const ReportDnsQuery& query)
        {
            return query.name.compare(name, Qt::CaseInsensitive) == 0;
        });
        if (found != network.dns.end())
        {
            return *found;
        }
        ReportDnsQuery query; // 只在报文里出现的域名。
        query.name = name;
        query.validName = true;
        network.dns.push_back(std::move(query));
        return network.dns.back();
    }
}

// 顺序：读取并解码 → IOC → 规则求值 → 命中追加到报告。
bool CollectReportPackets(const ReportRequest& request, const SegmentSnapshot& snapshot, const CancelCheck& isCanceled,
    ReportIocCollector& collector, ReportData& data)
{
    if (!data.capture.network)
    {
        return true;
    }
    project::ProjectDocument document; // 只读项目。
    if (!OpenProject(request, document))
    {
        return true; // 打不开项目的原因已经写在覆盖范围里。
    }
    auto summary = project::SummarizeNetworkTraffic(document, request.sample.sample.id.toStdString(), isCanceled); // 会话汇总。
    if (summary.canceled)
    {
        return false;
    }
    data.packets.incomplete = !summary.status;
    data.packets.error = summary.status ? QString() : QString::fromLatin1(summary.status.detail);
    data.packets.lost = summary.lostPackets;
    data.packets.lossUnknown = summary.lossUnknown;
    if (summary.conversations.packets == 0)
    {
        return true;
    }
    data.packets.network = std::make_shared<const net::NetworkConversations>(std::move(summary.conversations));
    const auto& network = *data.packets.network; // 解码结果。
    AddPacketIocs(network, collector);

    // 规则没有运行（规则文件不可用或没有请求）时只列内容，不求值。
    if (snapshot.behavior.state != SegmentBehaviorState::Ready)
    {
        return true;
    }
    const auto database = rules::LoadApiPresetDatabase(); // 与回放相同的规则文件。
    if (!database.error.empty())
    {
        return true;
    }
    const auto imagePath = [&snapshot](std::uint32_t pid, std::uint64_t creation) -> std::string // 采集时保存的映像路径。
    {
        const auto found = snapshot.processImages.find({pid, creation});
        return found != snapshot.processImages.end() && found->second.image ? found->second.image->imagePath : std::string();
    };
    std::size_t evaluated = 0; // 已求值的事件数。
    for (const auto& item : rules::DeriveSandboxNetworkEvents(network, imagePath))
    {
        if (++evaluated > kMaxRuleEvents)
        {
            data.hitsTruncated = true;
            break;
        }
        if ((evaluated & 63) == 0 && isCanceled && isCanceled())
        {
            return false;
        }
        const auto analysis = rules::AnalyzeSandboxOriginalEvent(database, item.event.View()); // 本条事件的命中。
        const quint64 creation = item.conversation ? network.conversations[*item.conversation].creation : 0; // 归属进程的创建时间。
        for (const auto& behavior : analysis.behaviors)
        {
            ReportRuleHit hit; // 新命中。
            hit.behavior = behavior;
            hit.severity = ReportSeverityOf(behavior, &hit.severityText);
            hit.attack = ReportAttackTags(behavior);
            hit.event = EventRef(item, creation, Text(imagePath(item.pid, creation)));
            data.hits.push_back(std::move(hit));
        }
        data.hitRowsListed += analysis.behaviors.empty() ? 0 : 1;
    }
    return true;
}

// 先并入解析结果，再按“解析结果 → TLS 服务器名 → HTTP 主机”的顺序给对端标出域名。
void MergePacketNames(ReportData& data)
{
    if (!data.packets.network)
    {
        return;
    }
    const auto& packets = *data.packets.network; // 解码结果。
    std::map<QString, QString> names; // 小写地址 → 域名，先写入的优先。
    for (const auto& lookup : packets.dns)
    {
        if (lookup.application != "dns" || data.network.dns.size() >= kReportNetworkLimit)
        {
            continue;
        }
        auto& query = FindQuery(data.network, Text(lookup.name)); // 对应条目。
        query.count += lookup.queries;
        query.failed = query.failed || (lookup.answered && lookup.code != 0);
        query.firstUtc = query.firstUtc == 0 ? lookup.first : (std::min)(query.firstUtc, static_cast<quint64>(lookup.first));
        if (lookup.pid != 0)
        {
            query.pids.insert(lookup.pid);
        }
        for (const auto& answer : lookup.answers)
        {
            const auto value = Text(answer.value); // 地址或别名。
            if (!value.isEmpty() && !query.answers.contains(value))
            {
                query.answers.append(value);
            }
            if (answer.type == "A" || answer.type == "AAAA")
            {
                names.try_emplace(value.toLower(), query.name);
            }
        }
    }
    for (const auto& item : packets.conversations)
    {
        if (item.inbound)
        {
            continue; // 对端是客户端，报文里的域名不是它的名字。
        }
        if (item.tls && !item.tls->serverName.empty())
        {
            names.try_emplace(Text(item.remote).toLower(), Text(item.tls->serverName));
        }
        else if (!item.http.empty())
        {
            const auto host = HostName(item.http.front().request.host); // 去掉端口。
            if (!host.isEmpty() && !ReportLooksLikeIp(host))
            {
                names.try_emplace(Text(item.remote).toLower(), host);
            }
        }
    }
    std::stable_sort(data.network.dns.begin(), data.network.dns.end(), [](const ReportDnsQuery& left, const ReportDnsQuery& right)
    {
        return std::make_pair(left.firstUtc == 0, left.firstUtc) < std::make_pair(right.firstUtc == 0, right.firstUtc); // 时间未知的放最后。
    });
    for (auto& endpoint : data.network.endpoints)
    {
        const auto found = names.find(endpoint.address.toLower()); // 报文里的域名。
        if (endpoint.domain.isEmpty() && found != names.end())
        {
            endpoint.domain = found->second;
        }
    }
}

ReportCaptureResult SaveReportCapture(const ReportRequest& request, QSaveFile& file, const CancelCheck& isCanceled)
{
    ReportCaptureResult result; // 输出。
    project::ProjectDocument document; // 只读项目。
    if (!OpenProject(request, document))
    {
        result.failed = true;
        return result;
    }
    const auto exported = project::WriteNetworkCapture(document, request.sample.sample.id.toStdString(), project::NetworkCaptureFormat::PcapNg,
        [&file](std::span<const std::uint8_t> bytes)
        {
            const auto size = static_cast<qint64>(bytes.size()); // 本次长度。
            return file.write(reinterpret_cast<const char*>(bytes.data()), size) == size;
        }, isCanceled); // 导出结果。
    result.packets = exported.packets;
    result.canceled = exported.canceled;
    // 归档后段损坏时前面的报文仍然有用，保留文件；写入失败时内容不完整，不保留。
    result.failed = exported.status.error == project::ProjectError::IoError || file.error() != QFileDevice::NoError;
    return result;
}
}
