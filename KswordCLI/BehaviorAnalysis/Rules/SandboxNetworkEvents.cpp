#include "SandboxNetworkEvents.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <map>
#include <tuple>
#include <utility>

namespace Ksword::BehaviorAnalysis::Rules {
namespace {
namespace Net = Evidence::Net;
using Text = SandboxEventProjection::Text;

// kNetworkEventSource：报文事件的来源标识。
constexpr char kNetworkEventSource[] = "ksword-packet-v1";

// Put：把同一个值写到规则库使用的多个同义字段；空值不写。
void Put(SandboxEventProjection& event, std::initializer_list<std::string_view> names, const std::string& value)
{
    for (const auto name : names)
    {
        if (!value.empty())
        {
            event.data.try_emplace(std::string(name), Text{value, Quality::Known});
        }
    }
}

// PutOrAbsent：与 Put 相同，但值为空时写成“确认不存在”。只用于已经完整读出的消息，没抓全的内容保持未采集。
void PutOrAbsent(SandboxEventProjection& event, std::initializer_list<std::string_view> names, const std::string& value)
{
    Put(event, names, value);
    for (const auto name : names)
    {
        event.data.try_emplace(std::string(name), Text{{}, Quality::Null});
    }
}

// FileName：路径最后一段。
std::string FileName(const std::string& path)
{
    return path.substr(path.find_last_of("\\/") + 1); // 没有分隔符时 npos + 1 等于 0。
}

// EndpointText：远端端点的显示文字，IPv6 地址加方括号。
std::string EndpointText(const std::string& address, std::uint16_t port)
{
    return (address.find(':') != address.npos ? '[' + address + ']' : address) + ':' + std::to_string(port);
}

// ImageLookup：按实例查询映像路径。
using ImageLookup = std::function<std::string(std::uint32_t, std::uint64_t)>;

// Begin：新建一条报文事件，写好类型、来源与归属进程。
SandboxNetworkEvent Begin(const char* type, std::uint32_t pid, std::uint64_t creation, std::uint64_t time,
    const Net::PacketRef& source, const ImageLookup& imagePath)
{
    SandboxNetworkEvent out; // 输出。
    out.pid = pid;
    out.time = time;
    out.source = source;
    out.event.eventType = {type, Quality::Known};
    out.event.source = {kNetworkEventSource, Quality::Known};
    out.event.eligible = true;
    out.event.eligibleQuality = Quality::Known;
    for (const auto name : kCollectorOnlyFields)
    {
        out.event.data.emplace(std::string(name), Text{{}, Quality::Null});
    }
    if (pid != 0)
    {
        Put(out.event, {"processId", "owningProcessId"}, std::to_string(pid));
        if (const auto path = imagePath ? imagePath(pid, creation) : std::string(); !path.empty())
        {
            Put(out.event, {"processPath"}, path);
            out.event.processName = {FileName(path), Quality::Known};
            out.event.processNamesComplete = true;
        }
    }
    return out;
}

// PutEndpoints：写两端地址与端口。
void PutEndpoints(SandboxEventProjection& event, const Net::Conversation& item)
{
    Put(event, {"sourceIp", "localAddress", "local"}, item.local);
    Put(event, {"sourcePort", "localPort"}, std::to_string(item.localPort));
    Put(event, {"destinationIp", "remoteIp", "remoteAddress", "destinationAddress", "remote"}, item.remote);
    Put(event, {"destinationPort", "remotePort", "port"}, std::to_string(item.remotePort));
    Put(event, {"direction"}, item.inbound ? "inbound" : "outbound");
}

// Entropy：文本的字符熵，单位为比特。
double Entropy(std::string_view text)
{
    std::array<std::size_t, 256> counts{}; // 每个字节出现的次数。
    for (const auto c : text)
    {
        ++counts[static_cast<unsigned char>(c)];
    }
    double bits = 0; // 累积值。
    for (const auto count : counts)
    {
        const double part = count == 0 ? 0 : static_cast<double>(count) / static_cast<double>(text.size()); // 出现频率。
        bits -= count == 0 ? 0 : part * std::log2(part);
    }
    return bits;
}

// Decimal：保留一位小数。
std::string Decimal(double value)
{
    const auto tenths = static_cast<std::uint64_t>(value * 10 + 0.5); // 十倍后取整。
    return std::to_string(tenths / 10) + '.' + std::to_string(tenths % 10);
}

// HostOnly：去掉 Host 头里的端口，IPv6 地址保留方括号。规则用整段匹配判断地址与顶级域名，带端口会全部落空。
std::string HostOnly(const std::string& host)
{
    const auto colon = host.rfind(':'); // 最后一个冒号。
    const bool port = colon != host.npos && host.find(']', colon) == host.npos &&
        std::all_of(host.begin() + static_cast<std::ptrdiff_t>(colon) + 1, host.end(), [](char c) { return c >= '0' && c <= '9'; }); // 后面是端口。
    return port ? host.substr(0, colon) : host;
}

// HttpEvent：一次 HTTP 请求。
SandboxNetworkEvent HttpEvent(const Net::Conversation& item, const Net::HttpExchange& exchange, const ImageLookup& imagePath)
{
    auto out = Begin("pcap.http", item.pid, item.creation, exchange.time, exchange.source, imagePath);
    auto& event = out.event; // 规则事件。
    const auto& request = exchange.request; // 请求头。
    const auto host = request.host.empty() ? EndpointText(item.remote, item.remotePort) : request.host; // 主机。
    PutEndpoints(event, item);
    Put(event, {"protocol"}, "http");
    Put(event, {"method", "httpMethod"}, request.method);
    Put(event, {"uri", "requestUri"}, request.target);
    // 头部收完整时，没有出现的头就是确实没有；规则据此判断“直接访问 IP 且没有 User-Agent”。
    const auto header = request.headBytes != 0 ? &PutOrAbsent : &Put; // 写头字段的方式。
    header(event, {"host"}, HostOnly(request.host));
    // 网址不带 “http://”：规则库用是否出现协议前缀判断“直接访问 IP”，写上会让每个请求都命中。
    Put(event, {"url"}, request.target.starts_with('/') ? host + request.target : request.target);
    header(event, {"userAgent"}, request.userAgent);
    header(event, {"requestContentType"}, request.contentType);
    if (request.contentLength)
    {
        Put(event, {"uploadBytes", "requestBytes", "bodyBytes", "requestBodyBytes"}, std::to_string(*request.contentLength));
    }
    if (exchange.response)
    {
        Put(event, {"statusCode"}, std::to_string(exchange.response->status));
        Put(event, {"contentType", "responseContentType"}, exchange.response->contentType);
        Put(event, {"payloadMagic", "responseBodyMagic"}, exchange.response->bodyMagic);
    }
    Put(event, {"contentType"}, request.contentType); // 没有响应时使用请求的类型。
    out.target = request.target.starts_with('/') ? "http://" + host + request.target : request.target;
    return out;
}

// TlsEvent：一次 TLS 握手。
SandboxNetworkEvent TlsEvent(const Net::Conversation& item, const ImageLookup& imagePath)
{
    auto out = Begin("pcap.tls", item.pid, item.creation, item.first, item.source, imagePath);
    auto& event = out.event; // 规则事件。
    std::string alpn;        // 应用协议，逗号分隔。
    for (const auto& name : item.tls->alpn)
    {
        alpn += (alpn.empty() ? "" : ",") + name;
    }
    PutEndpoints(event, item);
    Put(event, {"protocol"}, "tls");
    PutOrAbsent(event, {"sni", "serverName"}, item.tls->serverName); // ClientHello 只有完整收到才会解析。
    PutOrAbsent(event, {"alpn"}, alpn);
    Put(event, {"ja3"}, item.tls->ja3);
    Put(event, {"ja4"}, item.tls->ja4);
    Put(event, {"tlsVersion"}, std::string(Net::TlsVersionText(item.tls->version)));
    out.target = item.tls->serverName.empty() ? EndpointText(item.remote, item.remotePort)
        : item.tls->serverName + ':' + std::to_string(item.remotePort);
    return out;
}

// DnsEvent：一个域名的解析。标签长度与熵只在明显异常时写出。
SandboxNetworkEvent DnsEvent(const Net::DnsLookup& item, const ImageLookup& imagePath)
{
    auto out = Begin("pcap.dns", item.pid, item.creation, item.first, item.source, imagePath);
    auto& event = out.event; // 规则事件。
    Put(event, {"queryName", "qname", "domain", "rrname", "query"}, item.name);
    Put(event, {"recordType", "queryType", "qtype"}, item.type);
    Put(event, {"protocol"}, "dns");
    Put(event, {"destinationIp", "remoteAddress"}, item.server);
    if (item.answered)
    {
        constexpr std::array<const char*, 6> codes{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"}; // 应答码名称。
        Put(event, {"rcode"}, item.code < codes.size() ? codes[item.code] : std::to_string(item.code));
    }
    std::string answers; // 应答内容。
    for (const auto& answer : item.answers)
    {
        answers += (answers.empty() ? "" : ",") + answer.value;
    }
    Put(event, {"answers", "answerSummary"}, answers);
    // 最长标签：隧道与数据外传会把内容编码进很长的子域名。
    std::string_view longest; // 最长的一段。
    for (std::string_view rest = item.name; !rest.empty();)
    {
        const auto dot = rest.find('.'); // 本段结尾。
        const auto label = rest.substr(0, dot);
        longest = label.size() > longest.size() ? label : longest;
        rest = dot == rest.npos ? std::string_view() : rest.substr(dot + 1);
    }
    const auto entropy = longest.empty() ? 0 : Entropy(longest); // 最长一段的熵。
    if (longest.size() >= 40 || (longest.size() >= 24 && entropy >= 4.0))
    {
        Put(event, {"maxLabelLength", "longestLabelLength"}, std::to_string(longest.size()));
        Put(event, {"queryLength"}, std::to_string(item.name.size()));
        Put(event, {"queryEntropy", "labelEntropy", "entropy"}, Decimal(entropy));
    }
    out.target = item.name;
    return out;
}

} // namespace

std::optional<BeaconPattern> FindBeacon(std::vector<std::uint64_t> times)
{
    std::sort(times.begin(), times.end());
    std::vector<double> gaps; // 相邻两次的间隔，秒。
    for (std::size_t index = 1; index < times.size(); ++index)
    {
        const double gap = static_cast<double>(times[index] - times[index - 1]) / 1e7; // 本次间隔。
        if (gap >= 0.5)
        {
            gaps.push_back(gap); // 半秒以内的多个连接属于同一次访问。
        }
    }
    if (gaps.size() < 4)
    {
        return std::nullopt;
    }
    auto sorted = gaps; // 取中位数用的副本。
    std::sort(sorted.begin(), sorted.end());
    const auto median = sorted[sorted.size() / 2]; // 间隔中位数。
    double deviation = 0; // 平均偏离。
    for (const auto gap : gaps)
    {
        deviation += std::abs(gap - median) / median / static_cast<double>(gaps.size());
    }
    return median >= 2 && deviation <= 0.2 ? std::optional(BeaconPattern{median, deviation * 100}) : std::nullopt;
}

std::vector<SandboxNetworkEvent> DeriveSandboxNetworkEvents(const Net::NetworkConversations& network, const ImageLookup& imagePath)
{
    std::vector<SandboxNetworkEvent> out; // 输出。
    // 1) 逐会话：HTTP 请求、TLS 握手，同时按进程与远端端点分组。
    struct Group {
        std::size_t first = 0;            // 组内第一个会话。
        std::vector<std::uint64_t> times; // 每次访问的时间：HTTP 取请求时间，其它取会话开始时间。
        std::uint64_t bytesOut = 0;       // 发出的字节合计。
        std::uint64_t bytesIn = 0;        // 收到的字节合计。
    };
    // 按进程实例分组：PID 会被系统重新分配，只比较 PID 会把两个进程的访问并成一组，算出不存在的固定间隔。
    std::map<std::tuple<std::uint32_t, std::uint64_t, std::string, std::uint16_t, std::uint8_t, bool>, Group> groups; // 远端端点分组。
    for (std::size_t index = 0; index < network.conversations.size(); ++index)
    {
        const auto& item = network.conversations[index]; // 当前会话。
        if (item.application == "dns" || item.application == "mdns" || item.application == "llmnr")
        {
            continue; // 域名解析按域名给出事件。
        }
        // 对端连进来时，本机端口才有意义。
        auto& group = groups.try_emplace({item.pid, item.creation, item.remote, item.inbound ? item.localPort : item.remotePort, item.protocol, item.inbound},
            Group{index, {}, 0, 0}).first->second;
        group.bytesOut += item.bytesOut;
        group.bytesIn += item.bytesIn;
        for (const auto& exchange : item.http)
        {
            group.times.push_back(exchange.time);
            out.push_back(HttpEvent(item, exchange, imagePath));
            out.back().conversation = index;
        }
        if (item.http.empty())
        {
            group.times.push_back(item.first);
        }
        if (item.tls)
        {
            out.push_back(TlsEvent(item, imagePath));
            out.back().conversation = index;
        }
    }
    // 2) 每个远端端点一条会话事件，固定间隔访问时附间隔与偏离。
    for (const auto& [key, group] : groups)
    {
        const auto& item = network.conversations[group.first]; // 组内第一个会话。
        auto flow = Begin("pcap.flow", item.pid, item.creation, item.first, item.source, imagePath);
        PutEndpoints(flow.event, item);
        Put(flow.event, {"protocol"}, item.protocol == 6 ? "tcp" : "udp");
        Put(flow.event, {"state"}, std::string(Net::ConnectStateKey(item.state)));
        Put(flow.event, {"flowCount"}, std::to_string(group.times.size()));
        Put(flow.event, {"bytesOut"}, std::to_string(group.bytesOut));
        Put(flow.event, {"bytesIn"}, std::to_string(group.bytesIn));
        if (const auto beacon = item.inbound ? std::nullopt : FindBeacon(group.times))
        {
            Put(flow.event, {"beaconIntervalSeconds"}, Decimal(beacon->intervalSeconds));
            Put(flow.event, {"jitterPercent"}, Decimal(beacon->jitterPercent));
            Put(flow.event, {"classification", "behavior"}, "periodic-beacon");
        }
        flow.conversation = group.first;
        flow.target = EndpointText(item.remote, item.remotePort);
        out.push_back(std::move(flow));
    }
    // 3) 域名解析；局域网名称解析属于系统后台活动，不参与规则。
    for (std::size_t index = 0; index < network.dns.size(); ++index)
    {
        if (network.dns[index].application == "dns")
        {
            out.push_back(DnsEvent(network.dns[index], imagePath));
            out.back().dns = index;
        }
    }
    return out;
}

} // namespace Ksword::BehaviorAnalysis::Rules
