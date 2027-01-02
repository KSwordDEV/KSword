#include "NetworkConversations.h"

#include <algorithm>

namespace Ksword::Evidence::Net
{
namespace
{
    constexpr std::size_t kMaxConversations = 20000; // 会话上限。
    constexpr std::size_t kMaxNames = 5000;          // 域名上限。
    constexpr std::size_t kMaxExchanges = 500;       // 每个会话的 HTTP 请求上限。
    constexpr std::size_t kMaxPartial = 32768;       // 等待接续的头部字节上限，正常头部远小于它。

    // DnsApplication：按端口判断域名协议；不是域名端口时返回空串。
    std::string_view DnsApplication(const Conversation& conversation)
    {
        const auto uses = [&conversation](std::uint16_t port) { return conversation.remotePort == port || conversation.localPort == port; };
        return uses(53) ? "dns" : uses(5353) ? "mdns" : uses(5355) ? "llmnr" : "";
    }

    // SameAnswer：两条应答是否相同（不比较生存时间）。
    bool SameAnswer(const DnsAnswer& left, const DnsAnswer& right)
    {
        return left.type == right.type && left.value == right.value;
    }
}

std::string_view ConnectStateKey(ConnectState state)
{
    switch (state)
    {
    case ConnectState::NoAnswer: return "no-answer";
    case ConnectState::Refused: return "refused";
    case ConnectState::Established: return "established";
    default: return "unknown";
    }
}

void ConversationBuilder::Add(const PacketInput& input)
{
    ++m_out.packets;
    const auto packet = ReadIpPacket(input.bytes); // 头部信息。
    if (!packet)
    {
        ++m_out.undecoded;
        return;
    }
    // 1) 按方向换成本地与远端，找到或新建会话。
    const auto& local = input.outbound ? packet->source : packet->destination;   // 本地地址。
    const auto& remote = input.outbound ? packet->destination : packet->source;  // 远端地址。
    const auto localPort = input.outbound ? packet->sourcePort : packet->destinationPort;   // 本地端口。
    const auto remotePort = input.outbound ? packet->destinationPort : packet->sourcePort;  // 远端端口。
    const auto key = std::make_tuple(packet->protocol, local, localPort, remote, remotePort); // 五元组。
    auto found = m_index.find(key);
    // 同一五元组上又出现新的连接请求，且旧会话已经有数据往来，说明端口被重新使用，另起一个会话。
    const bool opening = packet->protocol == 6 && (packet->flags & (kTcpSyn | kTcpAck)) == kTcpSyn; // 连接请求。
    if (found != m_index.end() && opening)
    {
        const auto& previous = m_entries[found->second].conversation; // 旧会话。
        if (previous.bytesOut + previous.bytesIn != 0)
        {
            m_index.erase(found);
            found = m_index.end();
        }
    }
    if (found == m_index.end())
    {
        if (m_entries.size() >= kMaxConversations)
        {
            m_out.truncated = true;
            return;
        }
        Entry entry; // 新会话。
        entry.conversation.protocol = packet->protocol;
        entry.conversation.local = local;
        entry.conversation.remote = remote;
        entry.conversation.localPort = localPort;
        entry.conversation.remotePort = remotePort;
        entry.conversation.first = input.time;
        entry.conversation.source = input.source;
        entry.conversation.inbound = opening && !input.outbound;
        found = m_index.emplace(key, m_entries.size()).first;
        m_entries.push_back(std::move(entry));
    }
    // 2) 累计时间、字节与归属；首个已知的进程归属保持不变。
    auto& entry = m_entries[found->second];  // 当前会话。
    auto& conversation = entry.conversation; // 对外结果。
    conversation.first = (std::min)(conversation.first, input.time);
    conversation.last = (std::max)(conversation.last, input.time);
    ++(input.outbound ? conversation.packetsOut : conversation.packetsIn);
    if (conversation.pid == 0)
    {
        conversation.pid = input.pid;
        conversation.creation = input.creation;
        conversation.weakPid = input.weakPid;
    }
    else if (conversation.creation == 0 && conversation.pid == input.pid)
    {
        conversation.creation = input.creation;
    }
    // 3) 按协议处理正文。
    if (packet->protocol == 6)
    {
        AddTcp(entry, *packet, input);
        return;
    }
    (input.outbound ? conversation.bytesOut : conversation.bytesIn) += packet->payloadLength;
    const auto application = DnsApplication(conversation); // 域名协议。
    if (application.empty())
    {
        return;
    }
    if (const auto message = ReadDnsMessage(packet->payload))
    {
        conversation.application = application;
        AddDns(*message, conversation, application, input);
    }
}

void ConversationBuilder::AddTcp(Entry& entry, const IpPacket& packet, const PacketInput& input)
{
    auto& conversation = entry.conversation; // 对外结果。
    auto& stream = input.outbound ? entry.out : entry.in; // 本方向的接续状态。
    // 1) 连接结果：收到 SYN+ACK 为已建立；连接请求之后只收到 RST 为被拒绝。
    const bool syn = (packet.flags & kTcpSyn) != 0; // 带 SYN。
    const bool ack = (packet.flags & kTcpAck) != 0; // 带 ACK。
    if (syn)
    {
        if (ack)
        {
            conversation.state = ConnectState::Established;
        }
        else if (conversation.state == ConnectState::Unknown)
        {
            conversation.state = ConnectState::NoAnswer;
        }
        stream.started = true;
        stream.next = packet.sequence + 1;
        stream.partial.clear();
        return;
    }
    if ((packet.flags & kTcpReset) != 0 && conversation.state == ConnectState::NoAnswer)
    {
        conversation.state = ConnectState::Refused;
    }
    if (packet.payloadLength == 0)
    {
        return;
    }
    conversation.state = ConnectState::Established; // 有数据往来说明连接已经建立。
    // 2) 按序号接续：完全重复的报文只计一次，部分重复的去掉前面已有的部分。
    if (!stream.started)
    {
        stream.started = true;
        stream.next = packet.sequence;
    }
    const auto ahead = static_cast<std::int32_t>(packet.sequence - stream.next); // 与期望序号的差。
    auto payload = packet.payload;                  // 本次新增的正文。
    std::uint32_t declared = packet.payloadLength;  // 本次新增的声明长度。
    if (ahead < 0)
    {
        const auto repeated = static_cast<std::uint32_t>(-static_cast<std::int64_t>(ahead)); // 已经收过的字节数。
        if (repeated >= declared)
        {
            return;
        }
        payload = payload.subspan((std::min<std::size_t>)(repeated, payload.size()));
        declared -= repeated;
    }
    if (ahead > 0)
    {
        stream.partial.clear(); // 中间缺了一段，已等待的头部无法继续。
    }
    stream.next += static_cast<std::uint32_t>((std::max)(ahead, 0)) + declared;
    (input.outbound ? conversation.bytesOut : conversation.bytesIn) += declared;
    if (!payload.empty())
    {
        AddPayload(entry, stream, payload, input);
    }
    if (payload.size() < declared)
    {
        stream.partial.clear(); // 抓包截断了这一段，后面的内容接不上。
    }
}

void ConversationBuilder::AddPayload(Entry& entry, Stream& stream, Bytes payload, const PacketInput& input)
{
    auto& conversation = entry.conversation; // 对外结果。
    // 1) TCP 上的 DNS：每条报文前有两字节长度，只处理单个报文里完整的一条。
    if (conversation.remotePort == 53 || conversation.localPort == 53)
    {
        if (payload.size() > 2 && (static_cast<std::size_t>(payload[0]) << 8 | payload[1]) == payload.size() - 2)
        {
            if (const auto message = ReadDnsMessage(payload.subspan(2)))
            {
                conversation.application = "dns";
                AddDns(*message, conversation, "dns", input);
            }
        }
        return;
    }
    // 2) 正在等待的头部接上本段；否则从本段开头识别。
    const bool continuing = !stream.partial.empty(); // 是否在接续上一段。
    if (continuing)
    {
        stream.partial.insert(stream.partial.end(), payload.begin(), payload.end());
    }
    const Bytes data = continuing ? Bytes(stream.partial) : payload; // 待识别的连续字节。
    const auto wait = [&] // 头部还没收完整，保留到下一段；太长时放弃等待。
    {
        if (data.size() > kMaxPartial)
        {
            stream.partial.clear();
            return false;
        }
        if (!continuing)
        {
            stream.partial.assign(payload.begin(), payload.end());
        }
        return true;
    };
    // 3) TLS：只看第一条 ClientHello，由发起连接的一方发出。
    if (!conversation.tls && LooksLikeTlsClientHello(data))
    {
        if (auto hello = ReadTlsClientHello(data))
        {
            conversation.tls = std::move(*hello);
            conversation.application = "tls";
            stream.partial.clear();
            return;
        }
        wait();
        return;
    }
    // 4) HTTP：请求新增一项，响应配给最早一个还没有响应的请求。
    auto head = ReadHttpHead(data); // 头部。
    if (!head || (head->headBytes == 0 && wait()))
    {
        if (!head)
        {
            stream.partial.clear();
        }
        return;
    }
    stream.partial.clear();
    conversation.application = "http";
    if (head->response)
    {
        const auto waiting = std::find_if(conversation.http.begin(), conversation.http.end(),
            [](const HttpExchange& exchange) { return !exchange.response; }); // 还没有响应的请求。
        if (waiting != conversation.http.end())
        {
            waiting->response = std::move(*head);
        }
        return;
    }
    if (conversation.http.size() >= kMaxExchanges)
    {
        m_out.truncated = true;
        return;
    }
    conversation.http.push_back({input.time, input.source, std::move(*head), std::nullopt});
}

void ConversationBuilder::AddDns(const DnsMessage& message, const Conversation& conversation, std::string_view application,
    const PacketInput& input)
{
    const auto key = std::make_tuple(std::string(application), message.name, message.type); // 同一域名与类型合并。
    auto found = m_names.find(key);
    if (found == m_names.end())
    {
        if (m_out.dns.size() >= kMaxNames)
        {
            m_out.truncated = true;
            return;
        }
        DnsLookup lookup; // 新域名。
        lookup.name = message.name;
        lookup.type = message.type;
        lookup.server = conversation.remote;
        lookup.application = application;
        lookup.pid = input.pid;
        lookup.first = input.time;
        lookup.source = input.source;
        found = m_names.emplace(key, m_out.dns.size()).first;
        m_out.dns.push_back(std::move(lookup));
    }
    auto& lookup = m_out.dns[found->second]; // 当前域名。
    lookup.first = (std::min)(lookup.first, input.time);
    if (!message.response)
    {
        ++lookup.queries;
        return;
    }
    lookup.answered = true;
    lookup.code = message.code;
    for (const auto& answer : message.answers)
    {
        const bool known = std::any_of(lookup.answers.begin(), lookup.answers.end(),
            [&answer](const DnsAnswer& item) { return SameAnswer(item, answer); }); // 已经记录过。
        if (!known && lookup.answers.size() < 64)
        {
            lookup.answers.push_back(answer);
        }
    }
}

NetworkConversations ConversationBuilder::Finish()
{
    for (auto& entry : m_entries)
    {
        m_out.conversations.push_back(std::move(entry.conversation));
    }
    m_entries.clear();
    m_index.clear();
    std::stable_sort(m_out.conversations.begin(), m_out.conversations.end(),
        [](const Conversation& left, const Conversation& right) { return left.first < right.first; });
    std::stable_sort(m_out.dns.begin(), m_out.dns.end(),
        [](const DnsLookup& left, const DnsLookup& right) { return left.first < right.first; });
    return std::move(m_out);
}
}
