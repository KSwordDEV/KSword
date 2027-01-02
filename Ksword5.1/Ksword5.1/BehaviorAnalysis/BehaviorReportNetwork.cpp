#include "BehaviorReportNetwork.h"
#include "../../../shared/evidence/BehaviorReportClassify.h"

#include <algorithm>

// ============================================================
// BehaviorReportNetwork.cpp
// 作用：网络活动汇总器的实现（句柄关联、请求合并、对端与域名解析汇总）。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    namespace classify = ksword::evidence::report;

    // AppendUnique：列表里没有时追加（空值忽略）。
    void AppendUnique(QStringList& list, const QString& value)
    {
        if (!value.isEmpty() && !list.contains(value))
        {
            list.append(value);
        }
    }

    // TouchTime：更新首次与最后时间（0 表示未知，不参与比较）。
    void TouchTime(quint64 wallUtc, quint64& first, quint64* last = nullptr)
    {
        if (wallUtc == 0)
        {
            return;
        }
        first = first == 0 ? wallUtc : (std::min)(first, wallUtc);
        if (last)
        {
            *last = (std::max)(*last, wallUtc);
        }
    }

    // ByFirstTime：按首次时间排序（时间未知的放最后）。
    template<typename T>
    bool ByFirstTime(const T& left, const T& right)
    {
        return std::make_pair(left.firstUtc == 0, left.firstUtc) < std::make_pair(right.firstUtc == 0, right.firstUtc);
    }

    // ScopeOf：对端范围键；IP 字面量按地址范围，其余记作主机名。
    QString ScopeOf(const QString& address)
    {
        const auto scope = classify::ClassifyIpAddress(address.toStdString()); // 地址范围。
        if (scope == classify::AddressScope::Invalid)
        {
            return QStringLiteral("host");
        }
        const auto key = classify::AddressScopeKey(scope); // 稳定键。
        return QString::fromLatin1(key.data(), static_cast<qsizetype>(key.size()));
    }
}

QString ReportNetworkCollector::RequestText(const ReportNetworkRequest& request)
{
    QString text; // 主机:端口。
    if (!request.host.isEmpty())
    {
        text = request.host;
        if (request.port != 0)
        {
            text += QLatin1Char(':') + QString::number(request.port);
        }
    }
    if (!request.path.isEmpty() && !request.path.startsWith(QLatin1Char('/')) && !text.isEmpty())
    {
        text += QLatin1Char('/');
    }
    return text + request.path;
}

void ReportNetworkCollector::addEndpoint(const QString& address, quint32 port, const QString& protocol,
    const QString& direction, const QString& source, quint32 pid, bool weakPid, quint64 wallUtc)
{
    if (address.trimmed().isEmpty())
    {
        return;
    }
    const auto key = std::make_pair(address.trimmed().toLower(), port); // 去重键。
    auto found = m_endpoints.find(key);
    if (found == m_endpoints.end())
    {
        if (m_endpoints.size() >= kReportNetworkLimit)
        {
            m_truncated = true;
            return;
        }
        ReportNetworkEndpoint endpoint; // 新对端。
        endpoint.address = address.trimmed();
        endpoint.port = port;
        found = m_endpoints.emplace(key, std::move(endpoint)).first;
    }
    auto& endpoint = found->second; // 当前对端。
    ++endpoint.count;
    AppendUnique(endpoint.protocols, protocol);
    AppendUnique(endpoint.directions, direction);
    AppendUnique(endpoint.sources, source);
    if (pid != 0 && endpoint.pids.size() < 32)
    {
        endpoint.pids.insert(pid);
    }
    endpoint.weakPid = endpoint.weakPid || weakPid;
    TouchTime(wallUtc, endpoint.firstUtc);
}

// 分发：连接登记句柄 → 打开请求按连接句柄取主机 → 发送按请求句柄累加；域名解析与对端直接汇总。
QString ReportNetworkCollector::observe(const ReportRowFacts& facts, quint64 wallUtc)
{
    const auto& fact = facts.network; // 网络事实。
    const quint32 pid = facts.event.pid; // 发起进程。
    switch (fact.kind)
    {
    case ReportNetworkFactKind::Connect:
    {
        if (fact.handle != 0)
        {
            m_connections[{pid, fact.handle}] = Connection{fact.host, fact.port};
        }
        addEndpoint(fact.host, fact.port, QStringLiteral("http"), QStringLiteral("outbound"), fact.source, pid, false, wallUtc);
        return {};
    }
    case ReportNetworkFactKind::OpenRequest:
    {
        // 1) 主机：同一进程里这个连接句柄最近一次的连接。
        ReportNetworkRequest probe; // 用来拼键与显示的请求。
        probe.pid = pid;
        probe.method = fact.method;
        probe.path = fact.path;
        probe.hostSource = QStringLiteral("none");
        if (fact.parent != 0)
        {
            const auto connection = m_connections.find({pid, fact.parent}); // 连接记录。
            if (connection != m_connections.end())
            {
                probe.host = connection->second.host;
                probe.port = connection->second.port;
                probe.hostSource = QStringLiteral("connect-handle");
            }
        }
        // 2) 合并到同一（进程、方法、主机、端口、路径）的请求。
        const auto key = std::make_tuple(pid, probe.method.toUpper(), probe.host.toLower(), probe.port, probe.path); // 合并键。
        auto found = m_requestIndex.find(key);
        if (found == m_requestIndex.end())
        {
            if (m_requests.size() >= kReportNetworkLimit)
            {
                m_truncated = true;
                return RequestText(probe);
            }
            probe.api = fact.api;
            probe.processName = facts.event.processName;
            found = m_requestIndex.emplace(key, m_requests.size()).first;
            m_requests.push_back(std::move(probe));
        }
        auto& request = m_requests[found->second]; // 合并后的请求。
        ++request.count;
        TouchTime(wallUtc, request.firstUtc, &request.lastUtc);
        if (fact.handle != 0)
        {
            m_requestHandles[{pid, fact.handle}] = found->second;
        }
        return RequestText(request);
    }
    case ReportNetworkFactKind::Send:
    {
        if (fact.parent == 0)
        {
            return {};
        }
        const auto handle = m_requestHandles.find({pid, fact.parent}); // 请求句柄。
        if (handle == m_requestHandles.end())
        {
            return {};
        }
        auto& request = m_requests[handle->second]; // 对应请求。
        ++request.sends;
        request.bodyBytes += fact.bodyBytes;
        TouchTime(wallUtc, request.firstUtc, &request.lastUtc);
        return RequestText(request);
    }
    case ReportNetworkFactKind::Dns:
    {
        const auto name = fact.host.trimmed(); // 请求解析的名字。
        if (name.isEmpty())
        {
            return {};
        }
        auto found = m_dns.find(name.toLower());
        if (found == m_dns.end())
        {
            if (m_dns.size() >= kReportNetworkLimit)
            {
                m_truncated = true;
                return {};
            }
            ReportDnsQuery query; // 新解析请求。
            query.name = name;
            query.validName = classify::LooksLikeHostName(name.toStdString());
            found = m_dns.emplace(name.toLower(), std::move(query)).first;
        }
        ++found->second.count;
        if (pid != 0 && found->second.pids.size() < 32)
        {
            found->second.pids.insert(pid);
        }
        for (const auto& address : fact.addresses)
        {
            AppendUnique(found->second.answers, address);
        }
        TouchTime(wallUtc, found->second.firstUtc);
        return {};
    }
    case ReportNetworkFactKind::Endpoint:
        addEndpoint(fact.host, fact.port, fact.protocol, fact.direction, fact.source, pid, fact.weakPid, wallUtc);
        return {};
    case ReportNetworkFactKind::None:
        break;
    }
    return {};
}

// 输出：补对端范围键，三份清单各自按首次时间排序。
void ReportNetworkCollector::finish(ReportNetwork& out)
{
    std::map<QString, QString> domains; // 地址 → 第一个解析到它的域名。
    for (const auto& [key, query] : m_dns)
    {
        Q_UNUSED(key);
        for (const auto& address : query.answers)
        {
            domains.try_emplace(address.toLower(), query.name);
        }
    }
    out.requests = std::move(m_requests);
    std::stable_sort(out.requests.begin(), out.requests.end(), ByFirstTime<ReportNetworkRequest>);
    out.endpoints.clear();
    for (auto& [key, endpoint] : m_endpoints)
    {
        endpoint.scope = ScopeOf(endpoint.address);
        if (const auto domain = domains.find(key.first); domain != domains.end())
        {
            endpoint.domain = domain->second;
        }
        out.endpoints.push_back(std::move(endpoint));
    }
    std::stable_sort(out.endpoints.begin(), out.endpoints.end(), ByFirstTime<ReportNetworkEndpoint>);
    out.dns.clear();
    for (auto& [key, query] : m_dns)
    {
        Q_UNUSED(key);
        out.dns.push_back(std::move(query));
    }
    std::stable_sort(out.dns.begin(), out.dns.end(), ByFirstTime<ReportDnsQuery>);
    out.truncated = m_truncated;
    m_connections.clear();
    m_requestHandles.clear();
    m_requestIndex.clear();
    m_endpoints.clear();
    m_dns.clear();
}
}
