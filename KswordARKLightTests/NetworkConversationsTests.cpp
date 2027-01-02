// 网络报文解码、会话归并与报文规则事件的离线测试。
//
// 报文来自被分析的程序，长度、偏移和指针都不可信；解码错误会让报告把别的内容当成网址，
// 归并错误会把重传算成两次请求。因此这里覆盖：
//   * IP、TCP、UDP、DNS、HTTP、TLS 的正常内容与损坏内容（指针循环、长度越界、截断）；
//   * JA3 与 JA4 的公开样例值，两者都由别的工具也能算出；
//   * 跨报文的头部、重传、连接被拒绝、端口重用；
//   * 固定间隔访问的判断，以及正式规则文件对报文事件的命中与不命中。

#include "TestSupport.h"
#include "NetworkPacketBuilders.h"
#include "OfficialRules.h"

#include "../KswordCLI/BehaviorAnalysis/Project/TlsFingerprint.h"
#include "../KswordCLI/BehaviorAnalysis/Rules/SandboxNetworkEvents.h"
#include "../shared/evidence/NetworkConversations.h"

#include <cstdint>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace
{
using namespace Ksword::Evidence::Net;
namespace rules = Ksword::BehaviorAnalysis::Rules;
using namespace KswordTests::Packets; // 报文拼装函数。

// Feed：把报文按一秒间隔送进归并器。
void Feed(ConversationBuilder& builder, const Data& packet, bool outbound, std::uint64_t time = kStart)
{
    builder.Add({time, outbound, 4321, 0, false, packet});
}

// TestPackets：IP 与传输层头。
void TestPackets(KswordTests::Suite& suite)
{
    auto packet = Tcp(true, 50000, 80, 9, kTcpAck, Text("abc")); // 三字节正文。
    Add(packet, {0, 0, 0}); // 网卡补齐的字节。
    const auto tcp = ReadIpPacket(packet);
    suite.expect(tcp && tcp->source == "10.0.0.2" && tcp->destination == "203.0.113.9" && tcp->destinationPort == 80 &&
        tcp->sequence == 9 && tcp->payload.size() == 3, L"TCP 头与正文，去掉补齐字节");
    const auto cut = ReadIpPacket(Bytes(packet).first(41)); // 抓包只保存了一字节正文。
    suite.expect(cut && cut->payloadLength == 3 && cut->payload.size() == 1, L"抓包截断时保留声明长度");
    packet[7] = 1; // 非首个分片没有传输层头。
    suite.expect(!ReadIpPacket(packet), L"后续分片不当作 TCP 头解析");
    suite.expect(!ReadIpPacket(Bytes(packet).first(19)) && !ReadIpPacket({}), L"头部不完整返回空");
    // IPv6：带一个逐跳扩展头的 UDP。
    Data six{0x60, 0, 0, 0, 0, 20, 0, 64}; // 负载 20 字节，下一个头是逐跳选项。
    Add(six, {0x20, 1, 0xD, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    Add(six, {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xAB, 0});
    Add(six, {17, 0, 0, 0, 0, 0, 0, 0});
    Add(six, {0, 53, 0xC0, 0, 0, 12, 0, 0, 1, 2, 3, 4});
    const auto udp = ReadIpPacket(six);
    suite.expect(udp && udp->source == "2001:db8::1" && udp->destination == "fe80::1:0:0:ab00" && udp->sourcePort == 53 && udp->payload.size() == 4,
        L"IPv6 扩展头与地址缩写");
}

// TestDns：查询、应答、压缩指针与损坏内容。
void TestDns(KswordTests::Suite& suite)
{
    Data answers{0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3, 'c', 'd', 'n', 0xC0, 16}; // CNAME 指向 cdn.test。
    Add(answers, {0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7});          // A 记录。
    const auto reply = ReadDnsMessage(Dns("WWW.test", 1, true, 0, 2, answers));
    suite.expect(reply && reply->name == "www.test" && reply->type == "A" && reply->response, L"应答里的域名转小写");
    suite.expect(reply && reply->answers.size() == 2 && reply->answers[0].value == "cdn.test" && reply->answers[1].value == "198.51.100.7",
        L"压缩指针与两种应答记录");
    auto loop = Dns("a.test", 1, true, 0, 1, {0xC0, 24}); // 应答名指向自己。
    const auto safe = ReadDnsMessage(loop);
    suite.expect(safe && safe->answers.empty(), L"指针循环不会卡死");
    const auto failed = ReadDnsMessage(Dns("no.test", 28, true, 3));
    suite.expect(failed && failed->code == 3 && failed->type == "AAAA", L"域名不存在的应答码");
    suite.expect(!ReadDnsMessage(Text("GET / HTTP/1.1\r\n\r\n")) && !ReadDnsMessage({}), L"不是 DNS 的内容返回空");
}

// TestHttp：请求、响应与截断。
void TestHttp(KswordTests::Suite& suite)
{
    const auto request = ReadHttpHead(Text("POST /gate.php?id=1 HTTP/1.1\r\nhost: a.test:8080\r\nUser-Agent: x\r\nContent-Length: 12\r\n\r\nbody"));
    suite.expect(request && request->method == "POST" && request->target == "/gate.php?id=1" && request->host == "a.test:8080" &&
        request->userAgent == "x" && request->contentLength == 12, L"请求行与头，头名不区分大小写");
    const auto response = ReadHttpHead(Text("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nMZ\x90"));
    suite.expect(response && response->response && response->status == 200 && response->bodyMagic == "MZ", L"响应状态码与正文类型");
    const auto cut = ReadHttpHead(Text("GET /a HTTP/1.1\r\nHost: a.te")); // 头部没收完。
    suite.expect(cut && cut->headBytes == 0 && cut->host.empty(), L"没收完整的头不取半个值");
    suite.expect(!ReadHttpHead(Text("GETX / HTTP/1.1\r\n\r\n")) && !ReadHttpHead(Text("HTTP/1.1 abc\r\n\r\n")), L"不是 HTTP 的内容返回空");
}

// TestTls：服务器名、应用协议与公开的指纹样例。
void TestTls(KswordTests::Suite& suite)
{
    auto hello = ReadTlsClientHello(BrowserHello());
    suite.expect(hello && hello->serverName == "login.example.com" && hello->alpn.size() == 2 && hello->version == 0x0304, L"服务器名、应用协议与版本");
    suite.expect(hello && Ksword::BehaviorAnalysis::FillTlsFingerprints(*hello) && hello->ja4 == "t13d1516h2_8daaf6152771_e5627efa2ab1" &&
        hello->ja3 == "cd08e31494f9531f560d64c695473da9", L"JA4 与公开样例一致，JA3 与 Wireshark 算出的一致");
    auto old = ReadTlsClientHello(Hello(0x0301, {47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4},
        {Extension(0, ServerName("a")), Extension(10, List16({23, 24, 25})), Extension(11, {1, 0})}));
    suite.expect(old && Ksword::BehaviorAnalysis::FillTlsFingerprints(*old) &&
        old->ja3Text == "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0" && old->ja3 == "ada70206e40642a3e4461f35503241d5",
        L"JA3 与公开样例一致");
    // 逐字节破坏长度与内容：只要求不越界、不卡死。
    const auto original = BrowserHello();
    std::size_t decoded = 0; // 仍能解码的次数，用来确认循环真的执行了解码。
    for (std::size_t index = 0; index < original.size(); ++index)
    {
        for (const int value : {0, 1, 0x7F, 0xFF})
        {
            auto damaged = original; // 改掉一个字节。
            damaged[index] = static_cast<std::uint8_t>(value);
            decoded += ReadTlsClientHello(damaged).has_value();
        }
        suite.clearIfBroken(std::wcerr);
    }
    suite.expect(decoded > 0 && !ReadTlsClientHello(Bytes(original).first(original.size() - 1)), L"损坏或不完整的握手不产生结果也不崩溃");
}

// TestConversations：连接结果、跨报文头部、重传与端口重用。
void TestConversations(KswordTests::Suite& suite)
{
    ConversationBuilder builder; // 归并器。
    // 1) 被拒绝与没有回应的连接。
    Feed(builder, Tcp(true, 50001, 4444, 1, kTcpSyn), true);
    Feed(builder, Tcp(false, 50001, 4444, 0, kTcpReset | kTcpAck), false);
    Feed(builder, Tcp(true, 50002, 4445, 1, kTcpSyn), true, kStart + 1);
    // 2) 请求头拆成两个报文，第一个报文重传一次；响应带 EXE。
    const std::string request = "GET /p.exe HTTP/1.1\r\nHost: dl.test\r\nUser-Agent: agent/1\r\n\r\n"; // 完整请求。
    const auto head = Text(std::string_view(request).substr(0, 30)), rest = Text(std::string_view(request).substr(30)); // 两段。
    Feed(builder, Tcp(true, 50003, 80, 100, kTcpSyn), true, kStart + 2);
    Feed(builder, Tcp(false, 50003, 80, 900, kTcpSyn | kTcpAck), false, kStart + 3);
    Feed(builder, Tcp(true, 50003, 80, 101, kTcpAck, head), true, kStart + 4);
    Feed(builder, Tcp(true, 50003, 80, 101, kTcpAck, head), true, kStart + 5);
    Feed(builder, Tcp(true, 50003, 80, 131, kTcpAck, rest), true, kStart + 6);
    Feed(builder, Tcp(false, 50003, 80, 901, kTcpAck, Text("HTTP/1.1 200 OK\r\nContent-Type: a/b\r\n\r\nMZ")), false, kStart + 7);
    // 3) ClientHello 拆成两个报文。
    const auto hello = BrowserHello();
    Feed(builder, Tcp(true, 50004, 443, 1, kTcpAck, Data(hello.begin(), hello.begin() + 100)), true, kStart + 8);
    Feed(builder, Tcp(true, 50004, 443, 101, kTcpAck, Data(hello.begin() + 100, hello.end())), true, kStart + 9);
    // 4) 同一端口对重新建立连接，以及域名解析。
    Feed(builder, Tcp(true, 50003, 80, 7000, kTcpSyn), true, kStart + 10);
    Feed(builder, Udp(true, 50005, 53, Dns("gate.test", 1, false)), true, kStart + 11);
    Feed(builder, Udp(false, 50005, 53, Dns("gate.test", 1, true, 3)), false, kStart + 12);
    const auto out = builder.Finish(); // 结果。
    suite.expect(out.conversations.size() == 6 && out.packets == 14 && out.undecoded == 0, L"按五元组归并，端口重用时另起会话");
    if (out.conversations.size() != 6)
    {
        return;
    }
    suite.expect(out.conversations[0].state == ConnectState::Refused && out.conversations[1].state == ConnectState::NoAnswer, L"被拒绝与没有回应分开");
    const auto& web = out.conversations[2]; // 下载会话。
    suite.expect(web.state == ConnectState::Established && web.bytesOut == request.size(), L"重传的字节只算一次");
    suite.expect(web.http.size() == 1 && web.http[0].request.host == "dl.test" && web.http[0].request.userAgent == "agent/1", L"跨报文的请求头接得上");
    suite.expect(web.http.size() == 1 && web.http[0].response && web.http[0].response->bodyMagic == "MZ", L"响应配到请求");
    const auto& tls = out.conversations[3]; // TLS 会话。
    suite.expect(tls.tls && tls.tls->serverName == "login.example.com" && tls.application == "tls", L"跨报文的 ClientHello 接得上");
    suite.expect(out.dns.size() == 1 && out.dns[0].queries == 1 && out.dns[0].answered && out.dns[0].code == 3 && out.dns[0].pid == 4321,
        L"查询与应答合并成一个域名");
    // 5) 丢了中间一段：不把缺口两边拼成一个头。
    ConversationBuilder gap; // 有缺口的会话。
    Feed(gap, Tcp(true, 50006, 80, 1, kTcpAck, Text("GET /a HTTP/1.1\r\nHost: a.te")), true);
    Feed(gap, Tcp(true, 50006, 80, 500, kTcpAck, Text("st\r\n\r\nGET")), true);
    suite.expect(gap.Finish().conversations.at(0).http.empty(), L"中间缺一段时不拼接头部");
}

// Exchanges：把 out 与 in 两个方向的报文正文依次送入一个会话，返回其中的 HTTP 请求。
std::vector<HttpExchange> Exchanges(const std::vector<std::pair<bool, Data>>& parts)
{
    ConversationBuilder builder; // 归并器。
    std::uint32_t next[2]{1, 1}; // 两个方向的下一个序号。
    std::uint64_t time = kStart; // 报文时间。
    for (const auto& [outbound, body] : parts)
    {
        auto& sequence = next[outbound ? 1 : 0]; // 本方向的序号。
        Feed(builder, Tcp(outbound, 50010, 80, sequence, kTcpAck, body), outbound, ++time);
        sequence += static_cast<std::uint32_t>(body.size());
    }
    return builder.Finish().conversations.at(0).http;
}

// TestHttpStream：一个连接上的多条消息、临时响应、跨报文的正文与分块传输。
void TestHttpStream(KswordTests::Suite& suite)
{
    const auto get = [](const std::string& path) { return Text("GET " + path + " HTTP/1.1\r\nHost: a.test\r\n\r\n"); }; // 一个请求。
    const auto interim = Exchanges({{true, get("/a")}, {false, Text("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nMZ12")}}); // 临时响应后面紧跟正式响应。
    suite.expect(interim.size() == 1 && interim[0].response && interim[0].response->status == 200 && interim[0].response->bodyMagic == "MZ", L"临时响应不占用请求");
    const auto split = Exchanges({{true, get("/a")}, {false, Text("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")}, {false, Text("M")}, {false, Text("Z12")}}); // 正文拆开。
    suite.expect(split.size() == 1 && split[0].response && split[0].response->bodyMagic == "MZ", L"正文类型可以跨报文判断");
    auto both = get("/a"); // 两个请求在同一个报文里。
    Add(both, get("/b"));
    const auto piped = Exchanges({{true, both}, {false, Text("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 404 X\r\nContent-Length: 0\r\n\r\n")}});
    suite.expect(piped.size() == 2 && piped[1].request.target == "/b" && piped[0].response && piped[1].response && piped[1].response->status == 404,
        L"同一报文里的两个请求与两个响应");
    const auto chunked = Exchanges({{true, both}, {false, Text("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nM\r\n")},
        {false, Text("3;x=1\r\nZ12\r\n0\r\n\r\nHTTP/1.1 204 X\r\n\r\n")}}); // 分块正文后面紧跟下一个响应。
    suite.expect(chunked.size() == 2 && chunked[0].response && chunked[0].response->bodyMagic == "MZ" && chunked[1].response && chunked[1].response->status == 204,
        L"分块传输的正文类型与结尾");
    const auto closing = Exchanges({{true, both}, {false, Text("HTTP/1.1 200 OK\r\n\r\nMZ")}, {false, Text("HTTP/1.1 500 X\r\n\r\n")}}); // 没有长度的正文里出现像头部的内容。
    suite.expect(closing.size() == 2 && closing[0].response && closing[0].response->bodyMagic == "MZ" && !closing[1].response, L"直到连接关闭的正文不会被当成下一条响应");
    const auto head = Exchanges({{true, Text("HEAD /a HTTP/1.1\r\n\r\n")}, {true, get("/b")}, {false, Text("HTTP/1.1 200 OK\r\nContent-Length: 900\r\n\r\n")},
        {false, Text("HTTP/1.1 201 OK\r\nContent-Length: 0\r\n\r\n")}}); // HEAD 的响应没有正文。
    suite.expect(head.size() == 2 && head[1].response && head[1].response->status == 201, L"HEAD 响应里的长度不是正文");
    const auto upload = Exchanges({{true, Text("POST /u HTTP/1.1\r\nContent-Length: 20\r\n\r\nGET /")}, {true, Text("x HTTP/1.1\r\n\r\nab")}}); // 正文看起来像请求。
    suite.expect(upload.size() == 1, L"正文里的内容不当作新请求");
    const auto tiny = Exchanges({{true, Text("G")}, {true, Text("ET /a HT")}, {true, Text("TP/1.1\r\n\r\n")}, {false, Text("HTTP")}, {false, Text("/1.1 200 OK\r\n\r\n")}}); // 首行拆得很碎。
    suite.expect(tiny.size() == 1 && tiny[0].request.target == "/a" && tiny[0].response && tiny[0].response->status == 200, L"首行拆成几段也能接上");

    ConversationBuilder tls; // 第一段只有 TLS 记录头。
    const auto hello = BrowserHello();
    Feed(tls, Tcp(true, 50011, 443, 1, kTcpAck, Data(hello.begin(), hello.begin() + 5)), true);
    Feed(tls, Tcp(true, 50011, 443, 6, kTcpAck, Data(hello.begin() + 5, hello.end())), true);
    const auto secure = tls.Finish(); // 结果。
    suite.expect(secure.conversations.at(0).tls && secure.conversations[0].tls->serverName == "login.example.com", L"只有记录头的第一段要保留");

    ConversationBuilder fast; // 连接请求自带数据，并且重传过一次。
    Feed(fast, Tcp(true, 50013, 80, 100, kTcpSyn, get("/fast")), true);
    Feed(fast, Tcp(true, 50013, 80, 100, kTcpSyn, get("/fast")), true, kStart + 1);
    Feed(fast, Tcp(false, 50013, 80, 900, kTcpSyn | kTcpAck), false, kStart + 2);
    Feed(fast, Tcp(true, 50013, 80, static_cast<std::uint32_t>(101 + get("/fast").size()), kTcpAck, get("/next")), true, kStart + 3);
    const auto opened = fast.Finish(); // 结果。
    suite.expect(opened.conversations.size() == 1 && opened.conversations[0].http.size() == 2 && opened.conversations[0].http[0].request.target == "/fast" &&
        opened.conversations[0].http[1].request.target == "/next", L"随连接请求发送的内容只算一次，后面的接得上");

    ConversationBuilder lost; // 正文中间丢了一段，后面还有下一条响应。
    Feed(lost, Tcp(true, 50012, 80, 1, kTcpAck, both), true);
    const auto first = Text("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"); // 第一条响应的头部，正文 100 字节全部丢失。
    Feed(lost, Tcp(false, 50012, 80, 1, kTcpAck, first), false, kStart + 1);
    Feed(lost, Tcp(false, 50012, 80, static_cast<std::uint32_t>(1 + first.size() + 100), kTcpAck, Text("HTTP/1.1 500 X\r\n\r\n")), false, kStart + 2);
    const auto gap = lost.Finish().conversations.at(0).http; // 结果。
    suite.expect(gap.size() == 2 && gap[1].response && gap[1].response->status == 500, L"正文缺失时按长度找到下一条响应");
}

// TestReordering：乱序到达、确认没有抓到的缺口，以及没有传过数据的端口重用。
void TestReordering(KswordTests::Suite& suite)
{
    const auto request = Text("GET /late HTTP/1.1\r\nHost: a.test\r\n\r\n"); // 完整请求。
    const Data first(request.begin(), request.begin() + 10), second(request.begin() + 10, request.begin() + 20), third(request.begin() + 20, request.end()); // 三段。
    ConversationBuilder builder; // 归并器。
    Feed(builder, Tcp(true, 50040, 80, 1, kTcpSyn), true);
    Feed(builder, Tcp(true, 50040, 80, 22, kTcpAck, third), true, kStart + 1);  // 第三段先到。
    Feed(builder, Tcp(true, 50040, 80, 12, kTcpAck, second), true, kStart + 2); // 然后是第二段。
    Feed(builder, Tcp(true, 50040, 80, 2, kTcpAck, first), true, kStart + 3);   // 第一段最后到。
    Feed(builder, Tcp(false, 50040, 80, 1, kTcpAck, Text("HTTP/1.1 204 X\r\n\r\n"), static_cast<std::uint32_t>(2 + request.size())), false, kStart + 4);
    const auto late = builder.Finish().conversations.at(0); // 结果。
    suite.expect(late.http.size() == 1 && late.http[0].request.target == "/late" && late.http[0].response && late.bytesOut == request.size(), L"乱序到达的请求能接上，字节数不少算");

    ConversationBuilder missing; // 请求中间一段确实没有抓到，对方已经确认收到全部。
    Feed(missing, Tcp(true, 50041, 80, 1, kTcpAck, first), true);
    Feed(missing, Tcp(true, 50041, 80, 21, kTcpAck, third), true, kStart + 1);
    Feed(missing, Tcp(true, 50041, 80, static_cast<std::uint32_t>(1 + request.size()), kTcpAck, request), true, kStart + 2); // 后面又有一个完整请求。
    Feed(missing, Tcp(false, 50041, 80, 1, kTcpAck, Text("HTTP/1.1 204 X\r\n\r\n"), static_cast<std::uint32_t>(1 + 2 * request.size())), false, kStart + 3);
    const auto confirmed = missing.Finish().conversations.at(0).http; // 结果。
    suite.expect(confirmed.size() == 1 && confirmed[0].response, L"对方确认过的缺口不再等待，后面的请求与响应照常配对");

    ConversationBuilder reused; // 第一次被拒绝，第二次同一端口没有回应。
    Feed(reused, Tcp(true, 50042, 81, 100, kTcpSyn), true);
    Feed(reused, Tcp(false, 50042, 81, 0, kTcpReset | kTcpAck), false, kStart + 1);
    Feed(reused, Tcp(true, 50042, 81, 900, kTcpSyn), true, kStart + 2);
    Feed(reused, Tcp(true, 50042, 81, 900, kTcpSyn), true, kStart + 3); // 重传，不另算。
    const auto attempts = reused.Finish().conversations; // 结果。
    suite.expect(attempts.size() == 2 && attempts[0].state == ConnectState::Refused && attempts[1].state == ConnectState::NoAnswer, L"没有传过数据的端口重用也分开");
}

// TestDnsOwners：不同进程、不同服务器的解析分开列。
void TestDnsOwners(KswordTests::Suite& suite)
{
    ConversationBuilder builder; // 归并器。
    builder.Add({kStart, true, 11, 0, false, Udp(true, 50020, 53, Dns("a.test", 1, false))});
    builder.Add({kStart + 1, true, 22, 0, false, Udp(true, 50021, 53, Dns("a.test", 1, false))});
    builder.Add({kStart + 2, false, 22, 0, false, Udp(false, 50021, 53, Dns("a.test", 1, true, 3))});
    builder.Add({kStart + 3, true, 0, 0, false, Udp(true, 50022, 53, Dns("b.test", 1, false))}); // 查询时不知道归属。
    builder.Add({kStart + 4, false, 33, 0, false, Udp(false, 50022, 53, Dns("b.test", 1, true, 3))});
    const auto out = builder.Finish().dns; // 结果。
    suite.expect(out.size() == 3 && out[0].pid == 11 && !out[0].answered && out[1].pid == 22 && out[1].answered, L"两个进程解析同一域名分开列");
    suite.expect(out.size() == 3 && out[2].pid == 33 && out[2].queries == 1 && out[2].answered, L"应答时才知道归属的查询合并成一项");
    // 同一个 PID 先后属于两个进程：分开列，后来才知道创建时间的并入原来那一项。
    ConversationBuilder instances; // 归并器。
    instances.Add({kStart, true, 44, 0, false, Udp(true, 50040, 53, Dns("f.test", 1, false))});
    instances.Add({kStart + 1, true, 44, 100, false, Udp(true, 50040, 53, Dns("f.test", 1, false))});
    instances.Add({kStart + 2, true, 44, 200, false, Udp(true, 50041, 53, Dns("f.test", 1, false))});
    const auto split = instances.Finish(); // 结果。
    suite.expect(split.dns.size() == 2 && split.dns[0].creation == 100 && split.dns[0].queries == 2 && split.dns[1].creation == 200, L"PID 相同的两个进程的域名查询分开列");
    const auto events = rules::DeriveSandboxNetworkEvents(split, [](std::uint32_t pid, std::uint64_t creation)
        { return pid == 44 && creation == 200 ? std::string("C:\\u\\b.exe") : std::string(); }); // 只认准确的进程实例。
    suite.expect(std::any_of(events.begin(), events.end(), [](const auto& item)
        { return item.event.eventType.value == "pcap.dns" && item.event.processName.value == "b.exe"; }), L"域名解析事件带上准确的进程名");
    ConversationBuilder served; // 没有抓到连接请求，只看到对端发来的请求。
    Feed(served, Tcp(false, 8080, 50050, 1, kTcpAck, Text("GET / HTTP/1.1\r\nHost: service.test\r\n\r\n")), false);
    const auto incoming = served.Finish().conversations; // 结果。
    suite.expect(incoming.size() == 1 && incoming[0].inbound && incoming[0].http.size() == 1, L"对端发来请求的会话算作对端连入");
    // 同一个 UDP 端口先后或同时属于两个进程：报文交替出现时各自归并，没有归属的应答接最近的会话。
    ConversationBuilder owners; // 归并器。
    owners.Add({kStart, true, 11, 100, false, Udp(true, 50030, 53, Dns("c.test", 1, false))});
    owners.Add({kStart + 1, true, 22, 200, false, Udp(true, 50030, 53, Dns("c.test", 1, false))});
    owners.Add({kStart + 2, true, 11, 100, false, Udp(true, 50030, 53, Dns("d.test", 1, false))});
    owners.Add({kStart + 3, true, 11, 300, false, Udp(true, 50030, 53, Dns("e.test", 1, false))}); // PID 被重新分配。
    owners.Add({kStart + 4, false, 0, 0, false, Udp(false, 50030, 53, Dns("e.test", 1, true, 3))});
    const auto shared = owners.Finish(); // 结果。
    suite.expect(shared.conversations.size() == 3 && shared.conversations[0].packetsOut == 2 && shared.conversations[1].pid == 22 &&
        shared.conversations[1].packetsOut == 1 && shared.conversations[2].creation == 300 && shared.conversations[2].packetsIn == 1, L"同一 UDP 端口按进程分开归并");
    suite.expect(shared.dns.size() == 4 && shared.dns[0].pid == 11 && shared.dns[1].pid == 22, L"后一个进程的查询不算给前一个进程");
    // TCP 上的 DNS：长度字段单独到达，两条消息又挤在一起。
    const auto framed = [](const Data& message) // 加上两字节长度。
    {
        Data bytes; // 输出。
        Number(bytes, static_cast<std::uint32_t>(message.size()), 2);
        Add(bytes, message);
        return bytes;
    };
    auto stream = framed(Dns("one.test", 1, false)); // 两条查询连在一起。
    Add(stream, framed(Dns("two.test", 1, false)));
    ConversationBuilder tcp; // 归并器。
    Feed(tcp, Tcp(true, 50025, 53, 1, kTcpAck, Data(stream.begin(), stream.begin() + 1)), true);
    Feed(tcp, Tcp(true, 50025, 53, 2, kTcpAck, Data(stream.begin() + 1, stream.end())), true, kStart + 1);
    const auto names = tcp.Finish().dns; // 结果。
    suite.expect(names.size() == 2 && names[0].name == "one.test" && names[1].name == "two.test", L"TCP 上的域名解析不受报文边界影响");
}

// Hits：对一组会话换算出的事件求值，返回命中的规则 ID。
std::set<std::string> Hits(const std::vector<rules::SandboxBehaviorRulePtr>& official, const NetworkConversations& network)
{
    std::set<std::string> ids; // 命中的规则。
    for (const auto& item : rules::DeriveSandboxNetworkEvents(network, [](std::uint32_t, std::uint64_t) { return std::string("C:\\u\\a.exe"); }))
    {
        rules::StreamSandboxBehaviorRules(official, item.event.View(), [&](rules::SandboxRuleMatch&& match)
        {
            if (match.truth == rules::Truth::True)
            {
                ids.insert(match.rule->identity().id);
            }
        });
    }
    return ids;
}

// Web：一次完整的 HTTP 访问。
NetworkConversations Web(const std::string& request, const std::string& response)
{
    ConversationBuilder builder; // 归并器。
    Feed(builder, Tcp(true, 50010, 80, 1, kTcpAck, Text(request)), true);
    Feed(builder, Tcp(false, 50010, 80, 1, kTcpAck, Text(response)), false);
    return builder.Finish();
}

// TestRules：固定间隔判断与正式规则的命中。
void TestRules(KswordTests::Suite& suite)
{
    std::vector<std::uint64_t> steady, random; // 固定间隔与随机间隔。
    const int jitter[] = {0, 2, -1, 3, 0, -2, 1}; // 每次的偏离，秒。
    for (int index = 0; index < 7; ++index)
    {
        steady.push_back(kStart + static_cast<std::uint64_t>(index * 60 + jitter[index]) * kSecond);
        random.push_back(kStart + static_cast<std::uint64_t>(index * index * 37) * kSecond);
    }
    const auto beacon = rules::FindBeacon(steady);
    suite.expect(beacon && beacon->intervalSeconds > 55 && beacon->intervalSeconds < 65 && beacon->jitterPercent < 20, L"固定间隔加少量抖动");
    suite.expect(!rules::FindBeacon(random) && !rules::FindBeacon({steady.begin(), steady.begin() + 4}), L"随机间隔与次数太少都不算");

    const auto official = KswordTests::ReadOfficialRules(); // 随程序发布的规则。
    const auto drop = Hits(official, Web("GET /p.exe HTTP/1.1\r\nHost: dl.test\r\nUser-Agent: a\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nMZ"));
    suite.expect(drop.contains("http-executable-download") && drop.contains("pcap-executable-payload"), L"下载 EXE 要命中");
    const auto plain = Hits(official, Web("GET /index.html HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: a\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<!doctype"));
    suite.expect(!plain.contains("http-executable-download") && !plain.contains("http-direct-ip-or-nonstandard-port") &&
        !plain.contains("network-c2-indicator-fields") && !plain.contains("quic-http3-network-activity"), L"普通网页访问不误报");
    const auto post = [](const char* length) // 一次指定长度的上传。
    {
        return Web(std::string("POST /u HTTP/1.1\r\nHost: up.test\r\nUser-Agent: a\r\nContent-Type: application/octet-stream\r\nContent-Length: ") + length + "\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n");
    };
    suite.expect(Hits(official, post("2097152")).contains("http-transfer-authenticated-upload-hints") &&
        !Hits(official, post("2048")).contains("http-transfer-authenticated-upload-hints"), L"大量上传要命中，少量上传不命中");
    ConversationBuilder periodic; // 每分钟连接一次同一端点。
    for (int index = 0; index < 7; ++index)
    {
        Feed(periodic, Tcp(true, static_cast<std::uint16_t>(51000 + index), 8443, 1, kTcpSyn), true, steady[static_cast<std::size_t>(index)]);
    }
    suite.expect(Hits(official, periodic.Finish()).contains("network-periodic-beacon-metadata"), L"固定间隔连接要命中");
    ConversationBuilder shared; // 同一个 PID 先后属于两个进程，各连接几次。
    for (int index = 0; index < 7; ++index)
    {
        const auto packet = Tcp(true, static_cast<std::uint16_t>(52000 + index), 443, 1, kTcpSyn); // 一次连接。
        shared.Add({kStart + static_cast<std::uint64_t>(index * 60) * kSecond, true, 4321, index < 4 ? 100u : 200u, false, packet});
    }
    suite.expect(!Hits(official, shared.Finish()).contains("network-periodic-beacon-metadata"), L"PID 相同的两个进程不合并计算间隔");
    ConversationBuilder names; // 两个域名。
    Feed(names, Udp(true, 50020, 53, Dns("abcdefgh.onion", 1, false)), true);
    suite.expect(Hits(official, names.Finish()).contains("tor-hidden-service-domain"), L"洋葱域名要命中");
    // 完整消息里没有出现的头与扩展要写成“确认不存在”，规则才能判断“缺少某个字段”。
    const auto only = [](const Data& payload, std::uint16_t port) // 一个报文换算出的第一个事件。
    {
        ConversationBuilder one; // 只有一个报文的会话。
        Feed(one, Tcp(true, 50030, port, 1, kTcpAck, payload), true);
        return rules::DeriveSandboxNetworkEvents(one.Finish(), {}).at(0).event;
    };
    const auto hostOf = [&only](const std::string& host) { return only(Text("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"), 8080).data.at("host").value; }; // 事件里的主机。
    suite.expect(hostOf("203.0.113.9:8080") == "203.0.113.9" && hostOf("[2001:db8::1]:8080") == "[2001:db8::1]" && hostOf("[2001:db8::1]") == "[2001:db8::1]" &&
        hostOf("a.test") == "a.test", L"规则比较的主机不带端口");
    suite.expect(Hits(official, Web("GET /a HTTP/1.1\r\nHost: 203.0.113.9:8080\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n")).contains("http-direct-ip-missing-user-agent"),
        L"带端口直接访问 IP 也命中");
    const auto bare = only(Text("GET / HTTP/1.1\r\nHost: 203.0.113.9\r\n\r\n"), 80); // 没有 User-Agent 的请求。
    suite.expect(bare.data.at("userAgent").quality == rules::Quality::Null && bare.data.at("host").quality == rules::Quality::Known, L"完整请求里没有的头确认不存在");
    const auto direct = [&official](const std::string& request) // 一个请求命中的规则。
    {
        ConversationBuilder one; // 只有一个报文的会话。
        Feed(one, Tcp(true, 50032, 80, 1, kTcpAck, Text(request)), true);
        return Hits(official, one.Finish());
    };
    suite.expect(direct("GET / HTTP/1.1\r\nHost: 203.0.113.9\r\n\r\n").contains("http-direct-ip-missing-user-agent"), L"直接访问 IP 且没有 User-Agent 要命中");
    suite.expect(!direct("GET / HTTP/1.1\r\nHost: 203.0.113.9\r\nUser-Agent: a/1\r\n\r\n").contains("http-direct-ip-missing-user-agent"), L"带 User-Agent 时不命中");
    ConversationBuilder unnamed; // 没有服务器名、带 h2 的握手。
    Feed(unnamed, Tcp(true, 50031, 443, 1, kTcpAck, Hello(0x0303, {0x1301, 0x1302}, {Extension(0x0010, Alpn({"h2"}))})), true);
    suite.expect(Hits(official, unnamed.Finish()).contains("pcap-tls-no-sni-rare-ja3"), L"握手没有服务器名时相应规则命中");
    ConversationBuilder normal; // 普通域名。
    Feed(normal, Udp(true, 50021, 53, Dns("www.microsoft.com", 1, false)), true);
    const auto quiet = Hits(official, normal.Finish());
    suite.expect(!quiet.contains("dns-long-label-or-base64-query") && !quiet.contains("dns-high-entropy-subdomain-metadata") &&
        !quiet.contains("dns-tunnel-or-dga-indicator"), L"普通域名不按隧道处理");
}
} // namespace

int RunNetworkConversationsTests()
{
    KswordTests::Suite suite(L"BA network decode"); // 套件名与 scripts/ksword-expected-suites.json 一致。
    TestPackets(suite);
    TestDns(suite);
    TestHttp(suite);
    TestTls(suite);
    TestConversations(suite);
    TestHttpStream(suite);
    TestReordering(suite);
    TestDnsOwners(suite);
    TestRules(suite);
    suite.report();
    return suite.failures();
}
