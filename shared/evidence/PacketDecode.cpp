#include "PacketDecode.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <iterator>
#include <utility>

namespace Ksword::Evidence::Net
{
namespace
{
    // Reader：按网络字节序顺序读取；任何一次越界都会让 ok 变为 false，之后的读取都返回 0。
    class Reader
    {
    public:
        explicit Reader(Bytes bytes) : m_bytes(bytes) {}

        // u8、u16、u24、u32：读取定长整数。
        std::uint32_t u8() { return number(1); }
        std::uint16_t u16() { return static_cast<std::uint16_t>(number(2)); }
        std::uint32_t u24() { return number(3); }
        std::uint32_t u32() { return number(4); }

        // take：取 count 个字节并前移；不够时返回空并标记失败。
        Bytes take(std::size_t count)
        {
            if (!m_ok || count > m_bytes.size() - m_offset)
            {
                m_ok = false;
                return {};
            }
            const auto part = m_bytes.subspan(m_offset, count); // 本次取出的字节。
            m_offset += count;
            return part;
        }

        bool ok() const { return m_ok; }
        std::size_t offset() const { return m_offset; }
        std::size_t left() const { return m_ok ? m_bytes.size() - m_offset : 0; }

    private:
        // number：读取 count 字节的大端整数。
        std::uint32_t number(std::size_t count)
        {
            std::uint32_t value = 0; // 累积值。
            for (const auto byte : take(count))
            {
                value = (value << 8) | byte;
            }
            return value;
        }

        Bytes m_bytes;            // 借用的全部字节。
        std::size_t m_offset = 0; // 当前位置。
        bool m_ok = true;         // 是否一直在边界内。
    };

    // AppendHex：把整数按固定位数写成小写十六进制。
    void AppendHex(std::string& out, std::uint32_t value, int digits)
    {
        for (int shift = (digits - 1) * 4; shift >= 0; shift -= 4)
        {
            out.push_back("0123456789abcdef"[(value >> shift) & 15]);
        }
    }

    // Ipv4Text：4 字节地址转点分十进制。
    std::string Ipv4Text(Bytes address)
    {
        std::string text; // 输出。
        for (const auto byte : address)
        {
            text += (text.empty() ? "" : ".") + std::to_string(byte);
        }
        return text;
    }

    // Ipv6Text：16 字节地址转 RFC 5952 写法：最长的连续零段缩写成 “::”。
    std::string Ipv6Text(Bytes address)
    {
        std::array<unsigned, 8> groups{}; // 八个 16 位组。
        for (std::size_t index = 0; index < groups.size(); ++index)
        {
            groups[index] = static_cast<unsigned>(address[index * 2]) << 8 | address[index * 2 + 1];
        }
        // 1) 找最长的零段，至少两组才缩写，长度相同取靠前的。
        std::size_t best = groups.size(), bestLength = 1; // 零段起点与长度。
        for (std::size_t index = 0; index < groups.size();)
        {
            std::size_t end = index; // 零段终点。
            while (end < groups.size() && groups[end] == 0)
            {
                ++end;
            }
            if (end - index > bestLength)
            {
                best = index;
                bestLength = end - index;
            }
            index = end == index ? index + 1 : end;
        }
        // 2) 逐组输出，每组去掉前导零。
        std::string text; // 输出。
        for (std::size_t index = 0; index < groups.size(); ++index)
        {
            if (index == best)
            {
                text += "::";
                index += bestLength - 1;
                continue;
            }
            if (!text.empty() && text.back() != ':')
            {
                text += ':';
            }
            std::array<char, 8> digits{}; // 一组十六进制。
            const auto end = std::to_chars(digits.data(), digits.data() + digits.size(), groups[index], 16).ptr;
            text.append(digits.data(), end);
        }
        return text;
    }

    // ReadTransport：读取 TCP 或 UDP 头，填写端口与正文。
    // 传入 declared：IP 头声明的传输层总长度；body：实际保存的传输层字节。
    bool ReadTransport(IpPacket& out, Bytes body, std::size_t declared)
    {
        Reader reader(body);
        out.sourcePort = reader.u16();
        out.destinationPort = reader.u16();
        std::size_t header = 8; // 传输层头长度，UDP 固定 8 字节。
        if (out.protocol == 6)
        {
            out.sequence = reader.u32();
            out.acknowledgment = reader.u32();
            header = (reader.u8() >> 4) * 4u;
            out.flags = static_cast<std::uint8_t>(reader.u8());
            if (header < 20)
            {
                return false;
            }
        }
        else if (out.protocol == 17)
        {
            const std::size_t length = reader.u16(); // UDP 自己声明的长度，分段卸载时可能为 0。
            declared = length >= 8 && length <= declared ? length : declared;
        }
        else
        {
            return false;
        }
        if (!reader.ok() || declared < header)
        {
            return false;
        }
        out.payloadLength = static_cast<std::uint32_t>(declared - header);
        const auto available = (std::min)(body.size(), declared); // 去掉链路层补齐的字节。
        out.payload = available > header ? body.subspan(header, available - header) : Bytes{};
        return true;
    }

    // RecordTypeText：DNS 记录类型编号转文字。
    std::string RecordTypeText(unsigned type)
    {
        constexpr std::array<std::pair<unsigned, const char*>, 12> names{{{1, "A"}, {2, "NS"}, {5, "CNAME"}, {6, "SOA"},
            {12, "PTR"}, {15, "MX"}, {16, "TXT"}, {28, "AAAA"}, {33, "SRV"}, {64, "SVCB"}, {65, "HTTPS"}, {255, "ANY"}}}; // 常见类型。
        for (const auto& [code, name] : names)
        {
            if (code == type)
            {
                return name;
            }
        }
        return "TYPE" + std::to_string(type);
    }

    // ReadDnsName：从 offset 读取一个域名并前移 offset；支持压缩指针。
    // 传出：小写域名，根域名为空串；越界、跳转超过 16 次或总长超过 253 时返回空。
    std::optional<std::string> ReadDnsName(Bytes message, std::size_t& offset)
    {
        std::string name;              // 输出。
        std::size_t cursor = offset;   // 当前读取位置。
        bool jumped = false;           // 是否已经跳到别处；跳过之后不再移动调用方的位置。
        for (int jumps = 0; cursor < message.size();)
        {
            const unsigned length = message[cursor]; // 标签长度或压缩指针的高字节。
            if (length == 0)
            {
                offset = jumped ? offset : cursor + 1;
                return name;
            }
            if ((length & 0xC0) == 0xC0)
            {
                if (cursor + 1 >= message.size() || ++jumps > 16)
                {
                    return std::nullopt;
                }
                const std::size_t target = (length & 0x3Fu) << 8 | message[cursor + 1]; // 指针目标。
                offset = jumped ? offset : cursor + 2;
                jumped = true;
                cursor = target;
                continue;
            }
            if ((length & 0xC0) != 0 || cursor + 1 + length > message.size() || name.size() + length + 1 > 254)
            {
                return std::nullopt;
            }
            if (!name.empty())
            {
                name += '.';
            }
            for (const auto byte : message.subspan(cursor + 1, length))
            {
                // 标签可以含任意字节；不可显示的字节写成 \ddd，避免报告里出现控制字符。
                if (byte < 0x21 || byte > 0x7E)
                {
                    name += '\\';
                    name += static_cast<char>('0' + byte / 100);
                    name += static_cast<char>('0' + byte / 10 % 10);
                    name += static_cast<char>('0' + byte % 10);
                    continue;
                }
                name += byte >= 'A' && byte <= 'Z' ? static_cast<char>(byte + 32) : static_cast<char>(byte);
            }
            cursor += 1 + length;
        }
        return std::nullopt;
    }

    // ReadDnsAnswer：读取一条应答记录并前移 offset。
    std::optional<DnsAnswer> ReadDnsAnswer(Bytes message, std::size_t& offset)
    {
        if (!ReadDnsName(message, offset))
        {
            return std::nullopt;
        }
        Reader reader(message.subspan((std::min)(offset, message.size())));
        const unsigned type = reader.u16(); // 记录类型。
        reader.u16();                       // 记录类别。
        DnsAnswer answer;                   // 输出。
        answer.type = RecordTypeText(type);
        answer.ttl = reader.u32();
        const auto length = reader.u16(); // 数据长度。
        const auto data = reader.take(length); // 数据。
        if (!reader.ok())
        {
            return std::nullopt;
        }
        std::size_t position = offset + reader.offset() - length; // 数据在整条报文里的位置，域名类记录解压时要用。
        offset += reader.offset();
        if (type == 1 && length == 4)
        {
            answer.value = Ipv4Text(data);
        }
        else if (type == 28 && length == 16)
        {
            answer.value = Ipv6Text(data);
        }
        else if (type == 2 || type == 5 || type == 12 || type == 15)
        {
            position += type == 15 ? 2 : 0; // MX 前面有两字节优先级。
            answer.value = ReadDnsName(message, position).value_or("");
        }
        else if (type == 16)
        {
            Reader text(data); // TXT 由若干带长度的片段组成。
            while (text.left() != 0)
            {
                for (const auto byte : text.take(text.u8()))
                {
                    answer.value += byte >= 0x20 && byte < 0x7F ? static_cast<char>(byte) : '.';
                }
                if (!text.ok())
                {
                    break;
                }
            }
        }
        return answer;
    }

    // Trim：去掉两端空白。
    std::string_view Trim(std::string_view text)
    {
        const auto first = text.find_first_not_of(" \t"); // 第一个可见字符。
        return first == text.npos ? std::string_view() : text.substr(first, text.find_last_not_of(" \t") - first + 1);
    }

    // SameName：头名比较，不区分大小写。
    bool SameName(std::string_view left, std::string_view lower)
    {
        return left.size() == lower.size() && std::equal(left.begin(), left.end(), lower.begin(), [](char a, char b)
        {
            return (a >= 'A' && a <= 'Z' ? static_cast<char>(a + 32) : a) == b;
        });
    }

    // Printable：保留可显示的 ASCII 与 UTF-8 字节，控制字符换成点。
    std::string Printable(std::string_view text)
    {
        std::string out(text); // 输出。
        std::replace_if(out.begin(), out.end(), [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7F; }, '.');
        return out;
    }

    // IsGrease：RFC 8701 保留值（0x0A0A、0x1A1A …），指纹计算要跳过。
    bool IsGrease(std::uint16_t value)
    {
        return (value & 0x0F0F) == 0x0A0A && (value >> 8) == (value & 0xFF);
    }

    // JoinDecimal：非保留值按十进制用短横线连接（JA3 写法）。
    std::string JoinDecimal(const std::vector<std::uint16_t>& values)
    {
        std::string text; // 输出。
        for (const auto value : values)
        {
            if (!IsGrease(value))
            {
                text += (text.empty() ? "" : "-") + std::to_string(value);
            }
        }
        return text;
    }

    // JoinHex：按四位十六进制用逗号连接（JA4 写法）。
    std::string JoinHex(const std::vector<std::uint16_t>& values)
    {
        std::string text; // 输出。
        for (const auto value : values)
        {
            text += text.empty() ? "" : ",";
            AppendHex(text, value, 4);
        }
        return text;
    }

    // ReadU16List：把一段字节按 16 位整数拆开；奇数长度视为格式错误。
    std::optional<std::vector<std::uint16_t>> ReadU16List(Bytes bytes)
    {
        if (bytes.size() % 2 != 0)
        {
            return std::nullopt;
        }
        std::vector<std::uint16_t> values; // 输出。
        for (std::size_t index = 0; index < bytes.size(); index += 2)
        {
            values.push_back(static_cast<std::uint16_t>(bytes[index] << 8 | bytes[index + 1]));
        }
        return values;
    }

    // HelloParts：ClientHello 里参与指纹计算的清单。
    struct HelloParts
    {
        std::uint16_t legacyVersion = 0;         // 消息里的旧版本字段，JA3 使用它。
        std::vector<std::uint16_t> ciphers;      // 加密套件。
        std::vector<std::uint16_t> extensions;   // 扩展类型，按出现顺序。
        std::vector<std::uint16_t> groups;       // 支持的曲线。
        std::vector<std::uint16_t> pointFormats; // 点格式。
        std::vector<std::uint16_t> signatures;   // 签名算法。
        bool hasServerName = false;              // 是否带服务器名扩展。
    };

    // ReadExtension：读取一个扩展的内容。传出 false 表示格式错误。
    bool ReadExtension(std::uint16_t type, Bytes data, HelloParts& parts, TlsClientHello& out)
    {
        Reader reader(data);
        if (type == 0) // 服务器名。
        {
            parts.hasServerName = true;
            reader.u16(); // 列表长度。
            if (reader.u8() == 0)
            {
                for (const auto byte : reader.take(reader.u16()))
                {
                    const char c = static_cast<char>(byte); // 服务器名按 ASCII 处理。
                    out.serverName += c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : byte > 0x20 && byte < 0x7F ? c : '.';
                }
            }
        }
        else if (type == 10 || type == 13) // 支持的曲线、签名算法。
        {
            const auto values = ReadU16List(reader.take(reader.u16()));
            if (!reader.ok() || !values)
            {
                return false;
            }
            (type == 10 ? parts.groups : parts.signatures) = *values;
        }
        else if (type == 11) // 点格式。
        {
            const auto formats = reader.take(reader.u8());
            parts.pointFormats.assign(formats.begin(), formats.end());
        }
        else if (type == 16) // 应用协议。
        {
            Reader list(reader.take(reader.u16()));
            while (list.left() != 0)
            {
                const auto name = list.take(list.u8()); // 一个协议名。
                if (!list.ok())
                {
                    return false;
                }
                out.alpn.emplace_back(name.begin(), name.end());
            }
        }
        else if (type == 43) // 支持的版本，取最高的一个。
        {
            const auto versions = ReadU16List(reader.take(reader.u8()));
            if (!reader.ok() || !versions)
            {
                return false;
            }
            for (const auto version : *versions)
            {
                out.version = IsGrease(version) ? out.version : (std::max)(out.version, version);
            }
        }
        return reader.ok();
    }

    // Ja4Alpn：JA4 第一段末尾的两个字符：第一个应用协议的首尾字符，含非字母数字时改用十六进制的首尾字符。
    std::string Ja4Alpn(const std::vector<std::string>& alpn)
    {
        if (alpn.empty() || alpn.front().empty())
        {
            return "00";
        }
        const auto& first = alpn.front(); // 第一个协议。
        const auto plain = [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); };
        if (plain(first.front()) && plain(first.back()))
        {
            return {first.front(), first.back()};
        }
        std::string hex; // 全部字节的十六进制。
        for (const auto byte : first)
        {
            AppendHex(hex, static_cast<unsigned char>(byte), 2);
        }
        return {hex.front(), hex.back()};
    }

    // FillFingerprints：按 JA3 与 JA4 的公开定义生成指纹原文，哈希由调用方计算。
    void FillFingerprints(const HelloParts& parts, TlsClientHello& out)
    {
        // 1) JA3：旧版本字段、套件、扩展、曲线、点格式，逗号分隔。
        out.ja3Text = std::to_string(parts.legacyVersion) + ',' + JoinDecimal(parts.ciphers) + ',' +
            JoinDecimal(parts.extensions) + ',' + JoinDecimal(parts.groups) + ',' + JoinDecimal(parts.pointFormats);
        // 2) JA4 第一段：协议、版本、是否带服务器名、套件数、扩展数、应用协议。
        const auto kept = [](std::vector<std::uint16_t> values) // 去掉保留值。
        {
            std::erase_if(values, IsGrease);
            return values;
        };
        auto ciphers = kept(parts.ciphers);       // 加密套件。
        auto extensions = kept(parts.extensions); // 扩展类型。
        constexpr std::array<std::pair<unsigned, const char*>, 5> versions{{{0x0304, "13"}, {0x0303, "12"},
            {0x0302, "11"}, {0x0301, "10"}, {0x0300, "s3"}}}; // JA4 版本写法。
        const auto version = std::find_if(versions.begin(), versions.end(), [&out](const auto& item) { return item.first == out.version; });
        const auto count = [](std::size_t value) // 两位计数，最大 99。
        {
            value = (std::min)(value, std::size_t{99});
            return std::string{static_cast<char>('0' + value / 10), static_cast<char>('0' + value % 10)};
        };
        out.ja4Prefix = std::string("t") + (version == versions.end() ? "00" : version->second) +
            (parts.hasServerName ? "d" : "i") + count(ciphers.size()) + count(extensions.size()) + Ja4Alpn(out.alpn);
        // 3) JA4 后两段：排序后的清单；扩展段不含服务器名与应用协议，末尾附原顺序的签名算法。
        std::sort(ciphers.begin(), ciphers.end());
        out.ja4Ciphers = JoinHex(ciphers);
        std::erase_if(extensions, [](std::uint16_t type) { return type == 0 || type == 16; });
        std::sort(extensions.begin(), extensions.end());
        out.ja4Extensions = JoinHex(extensions);
        if (const auto signatures = JoinHex(kept(parts.signatures)); !signatures.empty() && !out.ja4Extensions.empty())
        {
            out.ja4Extensions += '_' + signatures;
        }
    }
}

std::optional<IpPacket> ReadIpPacket(Bytes bytes)
{
    if (bytes.empty())
    {
        return std::nullopt;
    }
    IpPacket out; // 输出。
    const unsigned version = bytes.front() >> 4; // IP 版本。
    if (version == 4)
    {
        const std::size_t header = (bytes.front() & 15u) * 4u; // IPv4 头长度。
        if (header < 20 || bytes.size() < header)
        {
            return std::nullopt;
        }
        std::size_t total = static_cast<std::size_t>(bytes[2]) << 8 | bytes[3]; // 报文总长度。
        total = total == 0 ? bytes.size() : total; // 分段卸载时网卡填 0，按实际长度处理。
        const unsigned fragment = (bytes[6] & 0x1Fu) << 8 | bytes[7]; // 分片偏移。
        if (fragment != 0 || total < header)
        {
            return std::nullopt;
        }
        out.protocol = bytes[9];
        out.source = Ipv4Text(bytes.subspan(12, 4));
        out.destination = Ipv4Text(bytes.subspan(16, 4));
        return ReadTransport(out, bytes.subspan(header), total - header) ? std::optional(std::move(out)) : std::nullopt;
    }
    if (version != 6 || bytes.size() < 40)
    {
        return std::nullopt;
    }
    std::size_t length = static_cast<std::size_t>(bytes[4]) << 8 | bytes[5]; // 固定头之后的长度。
    length = length == 0 ? bytes.size() - 40 : length;
    out.source = Ipv6Text(bytes.subspan(8, 16));
    out.destination = Ipv6Text(bytes.subspan(24, 16));
    // 跳过逐跳、路由、目的选项扩展头；分片扩展头只接受第一个分片。
    std::size_t offset = 40;          // 当前扩展头位置。
    unsigned next = bytes[6];         // 下一个头的类型。
    for (int depth = 0; depth < 8 && (next == 0 || next == 43 || next == 44 || next == 60); ++depth)
    {
        if (offset + 8 > bytes.size())
        {
            return std::nullopt;
        }
        if (next == 44 && ((static_cast<unsigned>(bytes[offset + 2]) << 8 | bytes[offset + 3]) & 0xFFF8u) != 0)
        {
            return std::nullopt;
        }
        const std::size_t size = next == 44 ? 8 : (bytes[offset + 1] + 1u) * 8u; // 扩展头长度。
        next = bytes[offset];
        offset += size;
    }
    if (offset > bytes.size() || offset - 40 > length)
    {
        return std::nullopt;
    }
    out.protocol = static_cast<std::uint8_t>(next);
    return ReadTransport(out, bytes.subspan(offset), length - (offset - 40)) ? std::optional(std::move(out)) : std::nullopt;
}

std::optional<DnsMessage> ReadDnsMessage(Bytes payload)
{
    Reader reader(payload);
    DnsMessage out; // 输出。
    out.id = reader.u16();
    const auto flags = reader.u16();     // 标志。
    const auto questions = reader.u16(); // 查询数。
    const auto answers = reader.u16();   // 应答记录数。
    reader.u32();                        // 授权与附加记录数，不读取。
    // 正常查询恰好带一个问题；操作码非 0 的更新、通知报文不属于域名解析。
    if (!reader.ok() || questions != 1 || (flags & 0x7800) != 0)
    {
        return std::nullopt;
    }
    out.response = (flags & 0x8000) != 0;
    out.code = static_cast<std::uint8_t>(flags & 15);
    std::size_t offset = reader.offset(); // 问题区位置。
    const auto name = ReadDnsName(payload, offset);
    if (!name || name->empty() || offset + 4 > payload.size())
    {
        return std::nullopt;
    }
    out.name = *name;
    out.type = RecordTypeText(static_cast<unsigned>(payload[offset]) << 8 | payload[offset + 1]);
    offset += 4;
    for (unsigned index = 0; index < answers && out.answers.size() < 64; ++index)
    {
        auto answer = ReadDnsAnswer(payload, offset); // 一条应答；读不完整时保留已经读到的。
        if (!answer)
        {
            break;
        }
        out.answers.push_back(std::move(*answer));
    }
    return out;
}

// kHttpMethods：认识的请求方法。
constexpr std::array<std::string_view, 9> kHttpMethods{"GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "PROPFIND"};

bool MayStartMessage(Bytes stream)
{
    // 1) TLS：记录类型、主版本与握手类型分别在第 1、2、6 字节。
    if (!stream.empty() && stream.size() < 6 && stream[0] == 0x16 && (stream.size() < 2 || stream[1] == 3))
    {
        return true;
    }
    // 2) HTTP 状态行至少要有 12 个字符，请求行至少要有方法和后面的空格。
    const std::string_view text(reinterpret_cast<const char*>(stream.data()), stream.size()); // 按字符查看。
    constexpr std::string_view version = "HTTP/1."; // 状态行开头。
    if (text.empty())
    {
        return false;
    }
    if (text.size() < 12 && (text.starts_with(version) || version.starts_with(text)))
    {
        return true;
    }
    return std::any_of(kHttpMethods.begin(), kHttpMethods.end(), [text](std::string_view method) { return method.starts_with(text); });
}

std::optional<HttpHead> ReadHttpHead(Bytes payload)
{
    const std::string_view text(reinterpret_cast<const char*>(payload.data()), payload.size()); // 按字符查看正文。
    HttpHead out; // 输出。
    const auto lineEnd = text.find("\r\n"); // 首行结尾。
    const auto line = text.substr(0, lineEnd); // 请求行或状态行。
    // 1) 首行：状态行，或者已知方法加路径。
    if (line.starts_with("HTTP/1.") && line.size() >= 12 && line[8] == ' ')
    {
        out.response = true;
        const auto parsed = std::from_chars(line.data() + 9, line.data() + 12, out.status); // 三位状态码。
        if (parsed.ec != std::errc{} || out.status < 100 || out.status > 999)
        {
            return std::nullopt;
        }
    }
    else
    {
        const auto space = line.find(' '); // 方法结尾。
        const auto method = line.substr(0, space);
        if (space == line.npos || std::find(kHttpMethods.begin(), kHttpMethods.end(), method) == kHttpMethods.end())
        {
            return std::nullopt;
        }
        const auto tail = line.rfind(" HTTP/1."); // 版本标记；首行被截断时没有。
        if (lineEnd != text.npos && (tail == line.npos || tail <= space))
        {
            return std::nullopt;
        }
        out.method = method;
        out.target = Printable(line.substr(space + 1, tail == line.npos ? line.npos : tail - space - 1));
    }
    // 2) 逐行读取关心的头。
    for (auto start = lineEnd; start != text.npos;)
    {
        start += 2;
        const auto end = text.find("\r\n", start); // 本行结尾。
        if (end == start)
        {
            out.headBytes = end + 2;
            out.bodyMagic = FileMagic(payload.subspan(out.headBytes));
            break;
        }
        const auto header = text.substr(start, end == text.npos ? end : end - start); // 一行头。
        const auto colon = header.find(':');
        if (colon != header.npos && end != text.npos)
        {
            const auto name = header.substr(0, colon);           // 头名。
            const auto value = Trim(header.substr(colon + 1));   // 头值。
            if (SameName(name, "host")) out.host = Printable(value);
            else if (SameName(name, "user-agent")) out.userAgent = Printable(value);
            else if (SameName(name, "content-type")) out.contentType = Printable(value);
            else if (SameName(name, "location")) out.location = Printable(value);
            else if (SameName(name, "server")) out.server = Printable(value);
            else if (SameName(name, "transfer-encoding")) out.chunked = value.size() >= 7 && SameName(value.substr(value.size() - 7), "chunked"); // 分块总是最后一种编码。
            else if (SameName(name, "content-length"))
            {
                std::uint64_t length = 0; // 正文长度。
                const auto parsed = std::from_chars(value.data(), value.data() + value.size(), length);
                if (parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size())
                {
                    out.contentLength = length;
                }
            }
        }
        start = end;
    }
    return out;
}

std::string_view FileMagic(Bytes body)
{
    constexpr std::array<std::pair<std::string_view, std::string_view>, 7> signatures{{{"MZ", "MZ"}, {"PK\x03\x04", "PK"},
        {"%PDF", "PDF"}, {"\x7F" "ELF", "ELF"}, {"Rar!", "RAR"}, {"7z\xBC\xAF", "7Z"}, {"\x1F\x8B", "GZIP"}}}; // 开头字节与类型。
    const std::string_view text(reinterpret_cast<const char*>(body.data()), body.size()); // 按字符比较。
    for (const auto& [prefix, name] : signatures)
    {
        if (text.starts_with(prefix))
        {
            return name;
        }
    }
    return {};
}

bool LooksLikeTlsClientHello(Bytes stream)
{
    // 握手记录（0x16）、主版本 3、握手类型 1（ClientHello）。
    return stream.size() >= 6 && stream[0] == 0x16 && stream[1] == 3 && stream[5] == 1;
}

std::optional<TlsClientHello> ReadTlsClientHello(Bytes stream)
{
    if (!LooksLikeTlsClientHello(stream))
    {
        return std::nullopt;
    }
    // 1) 一条握手消息可以拆在多个 TLS 记录里，先拼回连续的握手字节。
    std::vector<std::uint8_t> handshake; // 握手消息。
    Reader records(stream);
    std::size_t needed = 4; // 至少要读到握手头。
    while (handshake.size() < needed)
    {
        const auto type = records.u8(); // 记录类型。
        records.u16();                  // 记录版本。
        const auto body = records.take(records.u16());
        if (!records.ok() || type != 0x16 || body.empty())
        {
            return std::nullopt;
        }
        handshake.insert(handshake.end(), body.begin(), body.end());
        if (handshake.size() >= 4)
        {
            needed = 4 + (static_cast<std::size_t>(handshake[1]) << 16 | handshake[2] << 8 | handshake[3]);
        }
    }
    // 2) 固定字段、加密套件与压缩方法。
    Reader reader(Bytes(handshake).subspan(4, needed - 4));
    HelloParts parts;    // 指纹用的清单。
    TlsClientHello out;  // 输出。
    parts.legacyVersion = reader.u16();
    out.version = parts.legacyVersion;
    reader.take(32);          // 随机数。
    reader.take(reader.u8()); // 会话编号。
    const auto ciphers = ReadU16List(reader.take(reader.u16()));
    reader.take(reader.u8()); // 压缩方法。
    if (!reader.ok() || !ciphers)
    {
        return std::nullopt;
    }
    parts.ciphers = *ciphers;
    // 3) 扩展；很旧的客户端没有这一段。
    if (reader.left() != 0)
    {
        Reader list(reader.take(reader.u16()));
        while (list.left() != 0)
        {
            const auto type = list.u16();             // 扩展类型。
            const auto data = list.take(list.u16());  // 扩展内容。
            if (!list.ok())
            {
                return std::nullopt;
            }
            parts.extensions.push_back(type);
            if (!ReadExtension(type, data, parts, out) && !data.empty())
            {
                return std::nullopt;
            }
        }
        if (!reader.ok())
        {
            return std::nullopt;
        }
    }
    FillFingerprints(parts, out);
    return out;
}

std::string_view TlsVersionText(std::uint16_t version)
{
    switch (version)
    {
    case 0x0300: return "SSL 3.0";
    case 0x0301: return "TLS 1.0";
    case 0x0302: return "TLS 1.1";
    case 0x0303: return "TLS 1.2";
    case 0x0304: return "TLS 1.3";
    default: return {};
    }
}
}
