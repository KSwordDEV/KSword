#include "NetworkConversations.h"

#include <algorithm>
#include <charconv>

namespace Ksword::Evidence::Net
{
namespace
{
    constexpr std::size_t kMaxConversations = 20000; // 会话上限。
    constexpr std::size_t kMaxNames = 5000;          // 域名上限。
    constexpr std::size_t kMaxExchanges = 500;       // 每个会话的 HTTP 请求上限。
    constexpr std::size_t kMaxPartial = 32768;       // 等待接续的头部字节上限，正常头部远小于它。
    constexpr std::size_t kMaxWaiting = 64;          // 每个方向最多等待的后续报文数，超过后不再等缺的那段。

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

std::optional<std::size_t> ConversationBuilder::FindEntry(const std::vector<std::size_t>& sessions, const IpPacket& packet, const PacketInput& input) const
{
    // 1) TCP：只接最近的一个。又出现新的连接请求时端口被重新使用；序号相同的是同一请求的重传。
    if (packet.protocol == 6)
    {
        const auto& entry = m_entries[sessions.back()]; // 最近的会话。
        const bool opening = (packet.flags & (kTcpSyn | kTcpAck)) == kTcpSyn; // 连接请求。
        if (opening && (input.outbound ? entry.out : entry.in).syn != packet.sequence)
        {
            return std::nullopt;
        }
        return sessions.back();
    }
    // 2) 其它协议没有连接过程，按归属区分：端口可以先后属于两个进程，也可以由几个进程同时共用。
    std::optional<std::size_t> latest;  // 最近有报文的会话。
    std::optional<std::size_t> unowned; // 还不知道归属的会话。
    for (const auto index : sessions)
    {
        const auto& item = m_entries[index].conversation; // 候选会话。
        if (input.pid != 0 && item.pid == input.pid && (item.creation == input.creation || item.creation == 0 || input.creation == 0))
        {
            return index;
        }
        if (item.pid == 0)
        {
            unowned = index;
        }
        if (!latest || item.last >= m_entries[*latest].conversation.last)
        {
            latest = index;
        }
    }
    // 报文没有归属时接最近的会话；有归属时只能认领还没有归属的会话。
    return input.pid == 0 ? latest : unowned;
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
    const auto known = m_index.find(key); // 同一五元组上已有的会话。
    auto found = known == m_index.end() ? std::nullopt : FindEntry(known->second, *packet, input); // 所属会话。
    if (!found)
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
        entry.conversation.inbound = packet->protocol == 6 && (packet->flags & (kTcpSyn | kTcpAck)) == kTcpSyn && !input.outbound; // 对端发来连接请求。
        found = m_entries.size();
        m_index[key].push_back(*found);
        m_entries.push_back(std::move(entry));
    }
    // 2) 累计时间、字节与归属；首个已知的进程归属保持不变。
    auto& entry = m_entries[*found];         // 当前会话。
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
        if (stream.syn != packet.sequence)
        {
            stream = {};
            stream.started = true;
            stream.syn = packet.sequence;
            stream.next = packet.sequence + 1;
        }
    }
    // 对方已经确认到缺口后面：那段数据对方收到了，只是没有抓到，不用再等。
    if (ack)
    {
        auto& peer = input.outbound ? entry.in : entry.out; // 对方发送的方向。
        while (!peer.waiting.empty() && static_cast<std::int32_t>(packet.acknowledgment - peer.next) > 0)
        {
            ReleaseWaiting(entry, peer, true);
        }
    }
    if ((packet.flags & kTcpReset) != 0 && conversation.state == ConnectState::NoAnswer)
    {
        conversation.state = ConnectState::Refused;
    }
    if (packet.payloadLength == 0)
    {
        return;
    }
    if (!syn)
    {
        conversation.state = ConnectState::Established; // 有数据往来说明连接已经建立；随连接请求带的数据还不能说明。
    }
    const auto sequence = packet.sequence + (syn ? 1 : 0); // 正文第一个字节的序号，连接请求自己占一个。
    // 2) 按序号接续：完全重复的报文只计一次，部分重复的去掉前面已有的部分。
    if (!stream.started)
    {
        stream.started = true;
        stream.next = sequence;
    }
    if (static_cast<std::int32_t>(sequence - stream.next) > 0)
    {
        // 前面缺一段：可能只是到得晚，先留着。等得太多时按没有抓到处理。
        Segment segment{sequence, packet.payloadLength, {packet.payload.begin(), packet.payload.end()}, input};
        segment.input.bytes = {}; // 原报文的内存在 Add 返回后失效。
        stream.waiting.push_back(std::move(segment));
        if (stream.waiting.size() > kMaxWaiting)
        {
            ReleaseWaiting(entry, stream, true);
        }
        return;
    }
    AcceptSegment(entry, stream, sequence, packet.payloadLength, packet.payload, input);
    ReleaseWaiting(entry, stream, false);
}

void ConversationBuilder::ReleaseWaiting(Entry& entry, Stream& stream, bool giveUp)
{
    while (!stream.waiting.empty())
    {
        const auto distance = [&stream](const Segment& item) { return static_cast<std::int32_t>(item.sequence - stream.next); }; // 与期望序号的差。
        const auto nearest = std::min_element(stream.waiting.begin(), stream.waiting.end(),
            [&distance](const Segment& left, const Segment& right) { return distance(left) < distance(right); }); // 最靠前的一段。
        if (distance(*nearest) > 0 && !giveUp)
        {
            return;
        }
        const auto segment = std::move(*nearest); // 取出后再处理，处理过程可能改动本方向的状态。
        stream.waiting.erase(nearest);
        AcceptSegment(entry, stream, segment.sequence, segment.declared, segment.data, segment.input);
        giveUp = false; // 一次只放弃一个缺口，后面的缺口重新判断。
    }
}

void ConversationBuilder::AcceptSegment(Entry& entry, Stream& stream, std::uint32_t sequence, std::uint32_t declared, Bytes payload, const PacketInput& input)
{
    const auto ahead = static_cast<std::int32_t>(sequence - stream.next); // 与期望序号的差。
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
        SkipBytes(stream, static_cast<std::uint64_t>(ahead)); // 中间缺了一段。
    }
    stream.next += static_cast<std::uint32_t>((std::max)(ahead, 0)) + declared;
    (input.outbound ? entry.conversation.bytesOut : entry.conversation.bytesIn) += declared;
    if (!payload.empty())
    {
        AddPayload(entry, stream, payload, input);
    }
    if (payload.size() < declared)
    {
        SkipBytes(stream, declared - payload.size()); // 抓包截断了这一段。
    }
}

void ConversationBuilder::AddPayload(Entry& entry, Stream& stream, Bytes payload, const PacketInput& input)
{
    auto& conversation = entry.conversation; // 对外结果。
    // 1) TCP 上的 DNS：每条消息前有两字节长度，与报文边界无关，攒够一条处理一条。
    if (conversation.remotePort == 53 || conversation.localPort == 53)
    {
        constexpr std::size_t prefix = 2;          // 长度字段的字节数。
        auto& pending = stream.partial;            // 还没有处理的字节。
        pending.insert(pending.end(), payload.begin(), payload.end());
        std::size_t offset = 0;                    // 下一条消息的位置。
        while (pending.size() - offset >= prefix)
        {
            const auto length = static_cast<std::size_t>(pending[offset]) << 8 | pending[offset + 1]; // 消息长度。
            if (pending.size() - offset - prefix < length)
            {
                break; // 剩余部分在后面的报文里；长度字段最大 65535，等待的字节数有上限。
            }
            if (const auto message = ReadDnsMessage(Bytes(pending).subspan(offset + prefix, length)))
            {
                conversation.application = "dns";
                AddDns(*message, conversation, "dns", input);
            }
            offset += prefix + length;
        }
        pending.erase(pending.begin(), pending.begin() + static_cast<std::ptrdiff_t>(offset));
        return;
    }
    // 2) 正在等待的头部接上本段。
    std::vector<std::uint8_t> joined; // 接好的字节，rest 可能指向它。
    Bytes rest = payload;             // 还没有处理的字节。
    if (!stream.partial.empty())
    {
        joined = std::move(stream.partial);
        stream.partial.clear();
        joined.insert(joined.end(), payload.begin(), payload.end());
        rest = joined;
    }
    const auto wait = [&] // 内容还没收完整，保留到下一段；太长时放弃等待。
    {
        if (rest.size() <= kMaxPartial)
        {
            stream.partial.assign(rest.begin(), rest.end());
        }
    };
    // 3) 一个报文里可能有几条消息，逐条处理到读完为止。
    while (!rest.empty())
    {
        if (stream.body.kind != HttpBody::Kind::None)
        {
            // 缺了一段数据而不知道正文在哪里结束时，只能靠新的头部重新对齐。
            // 直到连接关闭的正文不这样处理：正文里完全可能出现像头部的内容。
            if (stream.body.kind == HttpBody::Kind::Lost && ReadHttpHead(rest))
            {
                stream.body = {};
            }
            rest = TakeBody(conversation, stream.body, rest);
            if (stream.body.kind != HttpBody::Kind::None || rest.empty())
            {
                return;
            }
        }
        // TLS：只看第一条 ClientHello，由发起连接的一方发出；之后都是密文。
        if (conversation.tls)
        {
            return;
        }
        if (LooksLikeTlsClientHello(rest))
        {
            if (auto hello = ReadTlsClientHello(rest))
            {
                conversation.tls = std::move(*hello);
                conversation.application = "tls";
                conversation.inbound = !input.outbound; // 发出握手的一方是客户端，没抓到连接请求时以此为准。
                return;
            }
            wait();
            return;
        }
        // HTTP：头部不完整时等下一段；长到超过上限时，保留已经读到的字段。
        auto head = ReadHttpHead(rest);
        if (!head ? MayStartMessage(rest) : head->headBytes == 0 && rest.size() <= kMaxPartial)
        {
            wait();
            return;
        }
        if (!head)
        {
            return;
        }
        const auto used = head->headBytes; // 头部字节数。
        AcceptHead(conversation, stream, std::move(*head), input);
        if (used == 0)
        {
            return;
        }
        rest = rest.subspan(used);
    }
}

void ConversationBuilder::AcceptHead(Conversation& conversation, Stream& stream, HttpHead head, const PacketInput& input)
{
    conversation.application = "http";
    stream.body = {};
    std::optional<std::size_t> exchange; // 这条头部属于第几个请求。
    bool bodiless = false;               // 按协议规定没有正文。
    if (head.response)
    {
        // 100 到 199 是临时响应，正式响应还在后面；101 是例外，它结束 HTTP 并切换协议。
        if (head.status < 200 && head.status != 101)
        {
            return;
        }
        const auto waiting = std::find_if(conversation.http.begin(), conversation.http.end(),
            [](const HttpExchange& item) { return !item.response; }); // 最早一个还没有响应的请求。
        if (waiting != conversation.http.end())
        {
            exchange = static_cast<std::size_t>(waiting - conversation.http.begin());
            bodiless = waiting->request.method == "HEAD" || (waiting->request.method == "CONNECT" && head.status < 300);
        }
        bodiless = bodiless || head.status == 101 || head.status == 204 || head.status == 304;
    }
    else
    {
        conversation.inbound = !input.outbound; // 发出请求的一方是客户端，没抓到连接请求时以此为准。
        if (conversation.http.size() >= kMaxExchanges)
        {
            m_out.truncated = true;
        }
        else
        {
            exchange = conversation.http.size();
        }
    }
    // 正文的结束方式：分块优先于长度；响应两者都没有时一直到连接关闭，请求则没有正文。
    auto& body = stream.body; // 接下来的正文。
    if (!bodiless)
    {
        body.left = head.chunked ? 0 : head.contentLength.value_or(0);
        body.kind = head.chunked ? HttpBody::Kind::Chunked : body.left != 0 ? HttpBody::Kind::Length
            : head.response && !head.contentLength ? HttpBody::Kind::UntilClose : HttpBody::Kind::None;
        body.exchange = exchange;
        body.response = head.response;
    }
    head.bodyMagic.clear(); // 由正文处理填写，那里才知道分块边界，也能跨报文。
    if (!exchange)
    {
        return;
    }
    if (head.response)
    {
        conversation.http[*exchange].response = std::move(head);
    }
    else
    {
        conversation.http.push_back({input.time, input.source, std::move(head), std::nullopt});
    }
}

Bytes ConversationBuilder::TakeBody(Conversation& conversation, HttpBody& body, Bytes data)
{
    // note：记下正文开头的几个字节，认出文件类型后写回头部。
    const auto note = [&](Bytes part)
    {
        constexpr std::size_t enough = 8; // 判断文件类型最多需要的字节数。
        if (!body.exchange || *body.exchange >= conversation.http.size())
        {
            return;
        }
        body.head.insert(body.head.end(), part.begin(), part.begin() + static_cast<std::ptrdiff_t>((std::min)(part.size(), enough - body.head.size())));
        const auto magic = FileMagic(body.head); // 文件类型，认不出时为空。
        auto& exchange = conversation.http[*body.exchange]; // 对应的请求。
        if (!magic.empty())
        {
            (body.response ? *exchange.response : exchange.request).bodyMagic = magic;
        }
        if (!magic.empty() || body.head.size() >= enough)
        {
            body.exchange.reset();
        }
    };
    while (!data.empty() && body.kind != HttpBody::Kind::None)
    {
        if (body.kind == HttpBody::Kind::UntilClose || body.kind == HttpBody::Kind::Lost)
        {
            note(data);
            return {};
        }
        if (body.left != 0)
        {
            const auto count = static_cast<std::size_t>((std::min<std::uint64_t>)(body.left, data.size())); // 本段里属于正文的字节数。
            note(data.first(count));
            data = data.subspan(count);
            body.left -= count;
            if (body.left == 0 && body.kind == HttpBody::Kind::Length)
            {
                body = {};
            }
            continue;
        }
        // 分块传输：逐字节收一行。长度行是十六进制长度加可选的扩展，结尾块之后还可以有几行附加头。
        const char character = static_cast<char>(data.front()); // 当前字符。
        data = data.subspan(1);
        if (character != '\n')
        {
            if (body.line.size() < 32)
            {
                body.line.push_back(character);
            }
            continue;
        }
        if (!body.line.empty() && body.line.back() == '\r')
        {
            body.line.pop_back();
        }
        if (body.lastChunk && body.line.empty())
        {
            body = {}; // 结尾块与附加头都读完了。
            continue;
        }
        if (!body.lastChunk && !body.line.empty())
        {
            const auto parsed = std::from_chars(body.line.data(), body.line.data() + body.line.size(), body.left, 16); // 分块长度。
            if (parsed.ec != std::errc{})
            {
                body = {};
                body.kind = HttpBody::Kind::Lost; // 不是合法的长度行，后面的边界无从得知。
                return {};
            }
            body.lastChunk = body.left == 0;
        }
        body.line.clear(); // 空行是上一块数据后面的换行。
    }
    return data;
}

void ConversationBuilder::SkipBytes(Stream& stream, std::uint64_t count)
{
    stream.partial.clear(); // 已等待的头部无法继续。
    auto& body = stream.body; // 正在经过的正文。
    body.exchange.reset(); // 正文开头可能就在缺失的部分里，不再判断类型。
    if (body.kind != HttpBody::Kind::Length && body.kind != HttpBody::Kind::Chunked)
    {
        return;
    }
    if (body.left > count)
    {
        body.left -= count;
        return;
    }
    const bool exact = body.left == count && body.kind == HttpBody::Kind::Length; // 正好缺到正文结尾。
    body = {};
    body.kind = exact ? HttpBody::Kind::None : HttpBody::Kind::Lost; // 缺口越过了边界，等下一条头部。
}

void ConversationBuilder::AddDns(const DnsMessage& message, const Conversation& conversation, std::string_view application,
    const PacketInput& input)
{
    // 同一进程向同一台服务器解析同一域名的报文合并成一项；组播解析的应答来自别的主机，不比较服务器。
    const auto server = application == "dns" ? conversation.remote : std::string(); // 服务器地址。
    const auto keyFor = [&](std::uint32_t pid, std::uint64_t creation)
    {
        return std::make_tuple(std::string(application), message.name, message.type, server, pid, creation);
    };
    const auto key = keyFor(conversation.pid, conversation.creation); // 本条的归并键。
    auto found = m_names.find(key);
    if (found == m_names.end() && conversation.pid != 0)
    {
        auto earlier = m_names.end(); // 当时信息不全的一项，沿用它并换成完整的键。
        if (conversation.creation == 0)
        {
            const auto same = m_names.lower_bound(key); // 只知道 PID 时，沿用同一 PID 已有的一项。
            found = same != m_names.end() && same->first <= keyFor(conversation.pid, UINT64_MAX) ? same : found;
        }
        else
        {
            earlier = m_names.find(keyFor(conversation.pid, 0)); // 查询时还不知道创建时间。
        }
        if (found == m_names.end() && earlier == m_names.end())
        {
            earlier = m_names.find(keyFor(0, 0)); // 查询时还不知道归属。
        }
        if (earlier != m_names.end())
        {
            const auto index = earlier->second; // 原来那一项。
            m_names.erase(earlier);
            found = m_names.emplace(key, index).first;
        }
        if (found != m_names.end())
        {
            auto& lookup = m_out.dns[found->second]; // 补上归属。
            lookup.pid = conversation.pid;
            lookup.creation = lookup.creation ? lookup.creation : conversation.creation;
        }
    }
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
        lookup.pid = conversation.pid;
        lookup.creation = conversation.creation;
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
        // 抓包已经结束，仍然缺的数据不会再来；先处理请求方向，响应才配得上。
        for (auto* stream : {&entry.out, &entry.in})
        {
            while (!stream->waiting.empty())
            {
                ReleaseWaiting(entry, *stream, true);
            }
        }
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
