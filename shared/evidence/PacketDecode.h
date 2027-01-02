#pragma once

// ============================================================
// PacketDecode.h
// 作用：从已保存的 IP 报文里读出分析人员关心的内容：
// - IP、TCP、UDP 头（端点、序号、标志、正文位置）；
// - DNS 查询与应答、HTTP 请求与响应头、TLS ClientHello（服务器名、ALPN、JA3 与 JA4 原文）。
// 约束：
// - 只读传入的字节，不联网、不解密，也不依赖 Qt 与 Win32；
// - 报文来自被分析的程序，长度与偏移都不可信，每次读取先核对边界，DNS 压缩指针限制跳转次数；
// - 读不出完整结构时返回空，不返回猜测值。
// ============================================================

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Ksword::Evidence::Net
{
    using Bytes = std::span<const std::uint8_t>; // 借用的报文字节。

    // IpPacket：一个 IP 报文的头部信息；payload 借用传入的字节。
    struct IpPacket
    {
        std::string source;                 // 源地址文本。
        std::string destination;            // 目的地址文本。
        std::uint8_t protocol = 0;          // 传输协议：6 是 TCP，17 是 UDP。
        std::uint16_t sourcePort = 0;       // 源端口。
        std::uint16_t destinationPort = 0;  // 目的端口。
        std::uint32_t sequence = 0;         // TCP 序号；UDP 为 0。
        std::uint32_t acknowledgment = 0;   // TCP 确认号，只在带 ACK 标志时有意义；UDP 为 0。
        std::uint8_t flags = 0;             // TCP 标志字节；UDP 为 0。
        std::uint32_t payloadLength = 0;    // 按头部声明计算的正文长度，抓包截断时大于 payload 的字节数。
        Bytes payload;                      // 实际保存下来的正文。
    };

    // TCP 标志位。
    inline constexpr std::uint8_t kTcpFin = 0x01;
    inline constexpr std::uint8_t kTcpSyn = 0x02;
    inline constexpr std::uint8_t kTcpReset = 0x04;
    inline constexpr std::uint8_t kTcpAck = 0x10;

    // ReadIpPacket：读取 IPv4 或 IPv6 报文头与 TCP、UDP 头。
    // 传入 bytes：从 IP 头开始的报文。传出：头部信息；非首个分片、其它传输协议或头部不完整时返回空。
    std::optional<IpPacket> ReadIpPacket(Bytes bytes);

    // DnsAnswer：DNS 应答里的一条记录。
    struct DnsAnswer
    {
        std::string type;       // 记录类型：A、AAAA、CNAME、TXT、MX、NS、PTR，其它写成 TYPE 加编号。
        std::string value;      // 地址、域名或文本。
        std::uint32_t ttl = 0;  // 生存时间，秒。
    };

    // DnsMessage：一条 DNS 报文。
    struct DnsMessage
    {
        std::uint16_t id = 0;            // 事务编号，用来配对查询与应答。
        bool response = false;           // 是否为应答。
        std::uint8_t code = 0;           // 应答码：0 成功，3 域名不存在。
        std::string name;                // 查询的域名，小写，不带结尾的点。
        std::string type;                // 查询类型，写法同 DnsAnswer::type。
        std::vector<DnsAnswer> answers;  // 应答记录，最多 64 条。
    };

    // ReadDnsMessage：读取 DNS 报文。
    // 传入 payload：UDP 正文，或去掉两字节长度之后的 TCP 正文。传出：报文；结构不完整或没有查询名时返回空。
    std::optional<DnsMessage> ReadDnsMessage(Bytes payload);

    // HttpHead：一个 HTTP/1.x 请求或响应的头部。
    struct HttpHead
    {
        bool response = false;                     // 是否为响应。
        std::string method;                        // 请求方法。
        std::string target;                        // 请求路径（含查询串），代理请求时为完整网址。
        std::string host;                          // Host 头。
        std::string userAgent;                     // User-Agent 头。
        std::string contentType;                   // Content-Type 头。
        std::string location;                      // 响应的 Location 头。
        std::string server;                        // 响应的 Server 头。
        unsigned status = 0;                       // 响应状态码。
        std::optional<std::uint64_t> contentLength; // Content-Length 头。
        bool chunked = false;                      // 正文按分块传输。
        std::string bodyMagic;                     // 正文开头的文件类型：MZ、PK、PDF、ELF、RAR、7Z、GZIP；不认识或没有抓到时为空。
        std::size_t headBytes = 0;                 // 头部字节数（含空行）；头部没有收完整时为 0。
    };

    // ReadHttpHead：正文以 HTTP 请求行或状态行开头时读取头部。
    // 传入 payload：TCP 正文。传出：头部；不是 HTTP 时返回空。头部被截断时已经读到的字段仍然保留。
    std::optional<HttpHead> ReadHttpHead(Bytes payload);

    // MayStartMessage：内容太短，还判断不了是不是 HTTP 或 TLS，但目前为止都对得上。
    // 传入 stream：从消息开头起的字节。传出：true 表示应当等下一段再判断。
    bool MayStartMessage(Bytes stream);

    // TlsClientHello：TLS 握手的第一条消息。
    struct TlsClientHello
    {
        std::string serverName;          // SNI 服务器名，小写；没有时为空。
        std::vector<std::string> alpn;   // 应用协议，按出现顺序。
        std::uint16_t version = 0;       // 支持的最高版本，例如 0x0304 表示 TLS 1.3。
        std::string ja3Text;             // JA3 原文，取 MD5 后为 JA3 指纹。
        std::string ja4Prefix;           // JA4 第一段，例如 t13d1516h2。
        std::string ja4Ciphers;          // JA4 第二段的原文：排序后的加密套件；没有套件时为空。
        std::string ja4Extensions;       // JA4 第三段的原文：排序后的扩展与签名算法；没有扩展时为空。
        std::string ja3;                 // JA3 指纹；本模块不做哈希，由调用方用 ja3Text 计算后填写。
        std::string ja4;                 // JA4 指纹；同上，由前三段原文计算后填写。
    };

    // FileMagic：按开头几个字节识别文件类型，返回值同 HttpHead::bodyMagic。
    std::string_view FileMagic(Bytes body);

    // ReadTlsClientHello：读取 ClientHello。
    // 传入 stream：从 TLS 记录头开始的连续字节，可以跨多个 TCP 报文。传出：消息；不是 ClientHello 或没有收完整时返回空。
    std::optional<TlsClientHello> ReadTlsClientHello(Bytes stream);

    // LooksLikeTlsClientHello：前几个字节是否为 ClientHello 的记录头。收到的字节不够时用来判断要不要继续等。
    bool LooksLikeTlsClientHello(Bytes stream);

    // TlsVersionText：TLS 版本号转显示文字，例如 TLS 1.3；未知版本返回空串。
    std::string_view TlsVersionText(std::uint16_t version);
}
