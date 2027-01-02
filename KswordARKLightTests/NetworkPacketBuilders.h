#pragma once

// ============================================================
// NetworkPacketBuilders.h
// 作用：网络解码与网络归档两个测试套件共用的报文拼装函数。
// 报文固定为 10.0.0.2 与 203.0.113.9 之间的通信，校验和填 0，读侧不检查校验和。
// ============================================================

#include "../shared/evidence/PacketDecode.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace KswordTests::Packets
{
using Data = std::vector<std::uint8_t>;

inline constexpr std::uint64_t kSecond = 10000000; // FILETIME 的一秒。
inline constexpr std::uint64_t kStart = 133000000000000000ull; // 测试用的起始时间。

// Add、Number、Text：按网络字节序拼装报文。
inline void Add(Data& out, const Data& part) { out.insert(out.end(), part.begin(), part.end()); }
inline void Number(Data& out, std::uint32_t value, int bytes)
{
    for (int shift = (bytes - 1) * 8; shift >= 0; shift -= 8)
    {
        out.push_back(static_cast<std::uint8_t>(value >> shift));
    }
}
inline Data Text(std::string_view text) { return {text.begin(), text.end()}; }

// Ipv4：10.0.0.2 与 203.0.113.9 之间的报文。outbound 决定方向；body 从传输层头开始。
inline Data Ipv4(std::uint8_t protocol, bool outbound, const Data& body)
{
    const Data local{10, 0, 0, 2}, remote{203, 0, 113, 9}; // 两端地址。
    Data out{0x45, 0};
    Number(out, static_cast<std::uint32_t>(20 + body.size()), 2);
    Add(out, {0, 0, 0x40, 0, 64, protocol, 0, 0});
    Add(out, outbound ? local : remote);
    Add(out, outbound ? remote : local);
    Add(out, body);
    return out;
}

// Tcp：一个 TCP 报文；local、remote 为端口。
inline Data Tcp(bool outbound, std::uint16_t local, std::uint16_t remote, std::uint32_t sequence, std::uint8_t flags, const Data& payload = {},
    std::uint32_t acknowledgment = 0)
{
    Data body; // TCP 头与正文。
    Number(body, outbound ? local : remote, 2);
    Number(body, outbound ? remote : local, 2);
    Number(body, sequence, 4);
    Number(body, acknowledgment, 4);
    Add(body, {0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0});
    Add(body, payload);
    return Ipv4(6, outbound, body);
}

// Udp：一个 UDP 报文。
inline Data Udp(bool outbound, std::uint16_t local, std::uint16_t remote, const Data& payload)
{
    Data body; // UDP 头与正文。
    Number(body, outbound ? local : remote, 2);
    Number(body, outbound ? remote : local, 2);
    Number(body, static_cast<std::uint32_t>(8 + payload.size()), 2);
    Number(body, 0, 2);
    Add(body, payload);
    return Ipv4(17, outbound, body);
}

// DnsName：域名转报文写法。
inline Data DnsName(std::string_view name)
{
    Data out; // 输出。
    while (!name.empty())
    {
        const auto dot = name.find('.');
        const auto label = name.substr(0, dot); // 一段标签。
        out.push_back(static_cast<std::uint8_t>(label.size()));
        Add(out, Text(label));
        name = dot == name.npos ? std::string_view() : name.substr(dot + 1);
    }
    out.push_back(0);
    return out;
}

// Dns：DNS 报文；answers 为已经拼好的应答区。
inline Data Dns(std::string_view name, std::uint16_t type, bool response, std::uint8_t code = 0, std::uint16_t count = 0, const Data& answers = {})
{
    Data out; // 输出。
    Number(out, 0x1234, 2);
    Number(out, (response ? 0x8180u : 0x0100u) | code, 2);
    Number(out, 1, 2);
    Number(out, count, 2);
    Number(out, 0, 4);
    Add(out, DnsName(name));
    Number(out, type, 2);
    Number(out, 1, 2);
    Add(out, answers);
    return out;
}

// Extension：TLS 扩展。
inline Data Extension(std::uint16_t type, const Data& body)
{
    Data out; // 输出。
    Number(out, type, 2);
    Number(out, static_cast<std::uint32_t>(body.size()), 2);
    Add(out, body);
    return out;
}

// List16：带两字节总长度的 16 位整数清单。
inline Data List16(const std::vector<std::uint16_t>& values, int lengthBytes = 2)
{
    Data out; // 输出。
    Number(out, static_cast<std::uint32_t>(values.size() * 2), lengthBytes);
    for (const auto value : values)
    {
        Number(out, value, 2);
    }
    return out;
}

// ServerName、Alpn：服务器名与应用协议扩展的内容。
inline Data ServerName(std::string_view name)
{
    Data out; // 输出。
    Number(out, static_cast<std::uint32_t>(name.size() + 3), 2);
    Number(out, 0, 1);
    Number(out, static_cast<std::uint32_t>(name.size()), 2);
    Add(out, Text(name));
    return out;
}
inline Data Alpn(const std::vector<std::string>& names)
{
    Data list; // 协议清单。
    for (const auto& name : names)
    {
        list.push_back(static_cast<std::uint8_t>(name.size()));
        Add(list, Text(name));
    }
    Data out; // 输出。
    Number(out, static_cast<std::uint32_t>(list.size()), 2);
    Add(out, list);
    return out;
}

// Hello：完整的 ClientHello 记录。
inline Data Hello(std::uint16_t version, const std::vector<std::uint16_t>& ciphers, const std::vector<Data>& extensions)
{
    Data list; // 扩展区。
    for (const auto& extension : extensions)
    {
        Add(list, extension);
    }
    Data body; // 握手正文。
    Number(body, version, 2);
    Add(body, Data(32, 7));
    Number(body, 0, 1);
    Add(body, List16(ciphers));
    Add(body, {1, 0});
    Number(body, static_cast<std::uint32_t>(list.size()), 2);
    Add(body, list);
    Data out{0x16, 3, 1}; // 握手记录头。
    Number(out, static_cast<std::uint32_t>(body.size() + 4), 2);
    Number(out, 1, 1);
    Number(out, static_cast<std::uint32_t>(body.size()), 3);
    Add(out, body);
    return out;
}

// BrowserHello：JA4 公开说明里的示例握手，结果应为 t13d1516h2_8daaf6152771_e5627efa2ab1；GREASE 值不影响结果。
inline Data BrowserHello()
{
    std::vector<Data> extensions{Extension(0x0A0A, {}), Extension(0, ServerName("Login.Example.com")), Extension(0x0017, {}),
        Extension(0xFF01, {0}), Extension(0x000A, List16({0x2A2A, 0x001D, 0x0017, 0x0018})), Extension(0x000B, {1, 0}), Extension(0x0023, {}),
        Extension(0x0010, Alpn({"h2", "http/1.1"})), Extension(0x0005, {1, 0, 0, 0, 0}),
        Extension(0x000D, List16({0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601})), Extension(0x0012, {}),
        Extension(0x0033, {0, 0}), Extension(0x002D, {1, 1}), Extension(0x002B, List16({0x3A3A, 0x0304, 0x0303}, 1)),
        Extension(0x001B, {2, 0, 2}), Extension(0x4469, {0, 3, 2, 'h', '2'}), Extension(0x0015, Data(20, 0))}; // 扩展，含一个保留值。
    return Hello(0x0303, {0x1A1A, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014,
        0x009C, 0x009D, 0x002F, 0x0035}, extensions);
}
}
