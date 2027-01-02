#include "BehaviorReportClassify.h"

#include <array>
#include <cstddef>

// ============================================================
// BehaviorReportClassifyNetwork.cpp
// 作用：BehaviorReportClassify.h 中地址、主机名、进程关系与协议记录判断的实现
//       （操作类与关注程度在 BehaviorReportClassify.cpp）。
// 原则：只解析字面量，不做名字解析、不访问网络；比较只折叠 ASCII 大小写。
// ============================================================

namespace ksword::evidence::report
{
namespace
{
    // IsHexDigit：是否为十六进制数字。
    bool IsHexDigit(char character)
    {
        return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')
            || (character >= 'A' && character <= 'F');
    }

    // HexValue：十六进制数字的值（调用方保证是十六进制数字）。
    int HexValue(char character)
    {
        if (character >= '0' && character <= '9')
        {
            return character - '0';
        }
        if (character >= 'a' && character <= 'f')
        {
            return character - 'a' + 10;
        }
        return character - 'A' + 10;
    }

    // ParseIpv4：解析 a.b.c.d（每段 0..255，不接受前导符号与空段）；成功写入 out 并返回 true。
    bool ParseIpv4(std::string_view text, std::array<std::uint8_t, 4>& out)
    {
        std::size_t part = 0;      // 当前段序号。
        std::size_t digits = 0;    // 当前段位数。
        unsigned value = 0;        // 当前段数值。
        for (const char character : text)
        {
            if (character == '.')
            {
                if (digits == 0 || part >= 3)
                {
                    return false;
                }
                out[part++] = static_cast<std::uint8_t>(value);
                digits = 0;
                value = 0;
                continue;
            }
            if (character < '0' || character > '9' || digits >= 3)
            {
                return false;
            }
            value = value * 10 + static_cast<unsigned>(character - '0');
            ++digits;
            if (value > 255)
            {
                return false;
            }
        }
        if (digits == 0 || part != 3)
        {
            return false;
        }
        out[3] = static_cast<std::uint8_t>(value);
        return true;
    }

    // ParseIpv6：解析 IPv6 字面量（支持 :: 压缩与末尾内嵌 IPv4，不接受区域标识 %）；成功写入 16 字节。
    bool ParseIpv6(std::string_view text, std::array<std::uint8_t, 16>& out)
    {
        std::array<std::uint16_t, 8> groups{}; // 解析出的分组。
        int count = 0;          // 已解析分组数。
        int compressAt = -1;    // :: 出现的位置（分组序号），-1 表示没有。
        std::size_t index = 0;  // 扫描位置。
        if (text.size() < 2)
        {
            return false;
        }
        if (text.substr(0, 2) == "::")
        {
            compressAt = 0;
            index = 2;
        }
        while (index < text.size())
        {
            // 1) 末尾内嵌 IPv4：剩余部分是最后一段（不再有冒号）且含点时按 IPv4 解析，占两个分组。
            const auto rest = text.substr(index); // 剩余文本。
            if (rest.find('.') != std::string_view::npos && rest.find(':') == std::string_view::npos)
            {
                std::array<std::uint8_t, 4> v4{}; // 内嵌 IPv4。
                if (count > 6 || !ParseIpv4(rest, v4))
                {
                    return false;
                }
                groups[static_cast<std::size_t>(count++)] = static_cast<std::uint16_t>((v4[0] << 8) | v4[1]);
                groups[static_cast<std::size_t>(count++)] = static_cast<std::uint16_t>((v4[2] << 8) | v4[3]);
                index = text.size();
                break;
            }
            // 2) 一个十六进制分组（1..4 位）。
            unsigned value = 0;        // 分组值。
            std::size_t digits = 0;    // 分组位数。
            while (index < text.size() && IsHexDigit(text[index]))
            {
                if (++digits > 4)
                {
                    return false;
                }
                value = value * 16 + static_cast<unsigned>(HexValue(text[index]));
                ++index;
            }
            if (digits == 0 || count >= 8)
            {
                return false;
            }
            groups[static_cast<std::size_t>(count++)] = static_cast<std::uint16_t>(value);
            if (index >= text.size())
            {
                break;
            }
            // 3) 分隔符：单个 : 继续；:: 记录压缩位置（只允许一次）。
            if (text[index] != ':')
            {
                return false;
            }
            ++index;
            if (index < text.size() && text[index] == ':')
            {
                if (compressAt >= 0)
                {
                    return false;
                }
                compressAt = count;
                ++index;
            }
            else if (index >= text.size())
            {
                return false;
            }
        }
        // 4) 展开 :: 并写出 16 字节。
        if (compressAt < 0 && count != 8)
        {
            return false;
        }
        if (compressAt >= 0 && count >= 8)
        {
            return false;
        }
        std::array<std::uint16_t, 8> expanded{}; // 展开后的 8 个分组。
        const int tail = compressAt < 0 ? 0 : count - compressAt; // 压缩位置之后的分组数。
        for (int position = 0; position < (compressAt < 0 ? count : compressAt); ++position)
        {
            expanded[static_cast<std::size_t>(position)] = groups[static_cast<std::size_t>(position)];
        }
        for (int position = 0; position < tail; ++position)
        {
            expanded[static_cast<std::size_t>(8 - tail + position)] = groups[static_cast<std::size_t>(compressAt + position)];
        }
        for (std::size_t position = 0; position < 8; ++position)
        {
            out[position * 2] = static_cast<std::uint8_t>(expanded[position] >> 8);
            out[position * 2 + 1] = static_cast<std::uint8_t>(expanded[position] & 0xFF);
        }
        return true;
    }

    // ScopeOfIpv4：IPv4 地址范围。
    AddressScope ScopeOfIpv4(const std::array<std::uint8_t, 4>& address)
    {
        if (address[0] == 0 && address[1] == 0 && address[2] == 0 && address[3] == 0)
        {
            return AddressScope::Unspecified;
        }
        if (address[0] == 127)
        {
            return AddressScope::Loopback;
        }
        if (address[0] == 10 || (address[0] == 172 && address[1] >= 16 && address[1] <= 31)
            || (address[0] == 192 && address[1] == 168) || (address[0] == 100 && address[1] >= 64 && address[1] <= 127))
        {
            return AddressScope::Private;
        }
        if (address[0] == 169 && address[1] == 254)
        {
            return AddressScope::LinkLocal;
        }
        if ((address[0] >= 224 && address[0] <= 239) || (address[0] == 255 && address[1] == 255 && address[2] == 255 && address[3] == 255))
        {
            return AddressScope::Multicast;
        }
        return AddressScope::Public;
    }
}

std::string_view AddressScopeKey(AddressScope value)
{
    switch (value)
    {
    case AddressScope::Unspecified: return "unspecified";
    case AddressScope::Loopback: return "loopback";
    case AddressScope::Private: return "private";
    case AddressScope::LinkLocal: return "link-local";
    case AddressScope::Multicast: return "multicast";
    case AddressScope::Public: return "public";
    case AddressScope::Invalid: break;
    }
    return "invalid";
}

// IPv4 先判；含冒号的按 IPv6 解析，::ffff:a.b.c.d 映射地址按内嵌 IPv4 判断。
AddressScope ClassifyIpAddress(std::string_view text)
{
    std::array<std::uint8_t, 4> v4{}; // IPv4 四字节。
    if (text.find(':') == std::string_view::npos)
    {
        return ParseIpv4(text, v4) ? ScopeOfIpv4(v4) : AddressScope::Invalid;
    }
    std::array<std::uint8_t, 16> v6{}; // IPv6 十六字节。
    if (!ParseIpv6(text, v6))
    {
        return AddressScope::Invalid;
    }
    // 1) IPv4 映射地址 ::ffff:a.b.c.d。
    bool mapped = v6[10] == 0xFF && v6[11] == 0xFF; // 前 80 位为零且随后 16 位为 1。
    for (std::size_t index = 0; index < 10 && mapped; ++index)
    {
        mapped = v6[index] == 0;
    }
    if (mapped)
    {
        return ScopeOfIpv4({v6[12], v6[13], v6[14], v6[15]});
    }
    // 2) 全零与 ::1。
    bool zeroPrefix = true; // 前 15 字节是否全零。
    for (std::size_t index = 0; index < 15 && zeroPrefix; ++index)
    {
        zeroPrefix = v6[index] == 0;
    }
    if (zeroPrefix && v6[15] == 0)
    {
        return AddressScope::Unspecified;
    }
    if (zeroPrefix && v6[15] == 1)
    {
        return AddressScope::Loopback;
    }
    // 3) 按前缀：ff00::/8 组播、fe80::/10 链路本地、fc00::/7 唯一本地。
    if (v6[0] == 0xFF)
    {
        return AddressScope::Multicast;
    }
    if (v6[0] == 0xFE && (v6[1] & 0xC0) == 0x80)
    {
        return AddressScope::LinkLocal;
    }
    if ((v6[0] & 0xFE) == 0xFC)
    {
        return AddressScope::Private;
    }
    return AddressScope::Public;
}

// 网址主机：协议之后到第一个分隔符为止是“账号@主机:端口”。
std::string UrlHost(std::string_view url)
{
    const auto scheme = url.find("://"); // 协议结束的位置。
    if (scheme == url.npos)
    {
        return {};
    }
    auto host = url.substr(scheme + 3); // 逐步缩小到主机。
    host = host.substr(0, host.find_first_of("/\\?#"));
    if (const auto account = host.rfind('@'); account != host.npos)
    {
        host.remove_prefix(account + 1);
    }
    if (host.starts_with('['))
    {
        const auto close = host.find(']'); // IPv6 地址结束的位置。
        return close == host.npos ? std::string() : std::string(host.substr(1, close - 1));
    }
    return std::string(host.substr(0, host.find(':')));
}

// 可分享的主机：地址看范围，域名看后缀。
bool IsShareableHost(std::string_view host)
{
    const auto scope = ClassifyIpAddress(host); // 地址范围；域名为 Invalid。
    if (scope != AddressScope::Invalid)
    {
        return scope == AddressScope::Public;
    }
    std::string name(host); // 小写，去掉末尾的点。
    for (auto& character : name)
    {
        character = character >= 'A' && character <= 'Z' ? static_cast<char>(character + ('a' - 'A')) : character;
    }
    if (!name.empty() && name.back() == '.')
    {
        name.pop_back();
    }
    if (!LooksLikeHostName(name) || name.find('.') == name.npos)
    {
        return false; // 没有点的是本网段里的计算机名，localhost 也在内。
    }
    constexpr std::array<std::string_view, 9> internal{".local", ".localhost", ".localdomain", ".lan", ".home", ".corp", ".internal", ".intranet", ".arpa"}; // 内网后缀与反查域名。
    for (const auto suffix : internal)
    {
        if (name.ends_with(suffix))
        {
            return false;
        }
    }
    return true;
}

// 主机名：逐个标签检查字符与连字符位置，至少含一个字母（排除 "26300" 这类端口或数字）。
bool LooksLikeHostName(std::string_view text)
{
    if (!text.empty() && text.back() == '.')
    {
        text.remove_suffix(1);
    }
    if (text.empty() || text.size() > 253 || ClassifyIpAddress(text) != AddressScope::Invalid)
    {
        return false;
    }
    bool hasLetter = false;      // 是否出现过字母。
    std::size_t labelLength = 0; // 当前标签长度。
    char previous = '.';         // 上一个字符（标签开头视为点）。
    for (const char character : text)
    {
        if (character == '.')
        {
            if (labelLength == 0 || previous == '-')
            {
                return false;
            }
            labelLength = 0;
            previous = character;
            continue;
        }
        const bool letter = (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z'); // 字母。
        const bool digit = character >= '0' && character <= '9'; // 数字。
        if (!letter && !digit && character != '-' && character != '_')
        {
            return false;
        }
        if (character == '-' && labelLength == 0)
        {
            return false;
        }
        if (++labelLength > 63)
        {
            return false;
        }
        hasLetter = hasLetter || letter;
        previous = character;
    }
    return hasLetter && labelLength > 0 && previous != '-';
}

ProcessRelation ClassifyProcessRelation(std::uint64_t actorPid, std::uint64_t actorCreation,
    std::uint64_t targetPid, std::uint64_t targetCreation)
{
    if (actorPid == 0 || targetPid == 0)
    {
        return ProcessRelation::Unknown;
    }
    if (actorPid != targetPid)
    {
        return ProcessRelation::OtherProcess;
    }
    if (actorCreation != 0 && targetCreation != 0 && actorCreation != targetCreation)
    {
        return ProcessRelation::OtherProcess;
    }
    return ProcessRelation::SameProcess;
}

// 协议记录：2..5 个大写字母 + 1..2 位数字 + “|”，如 AACR1|、AASM2|、APC1|。
bool IsEncodedProtocolText(std::string_view text)
{
    std::size_t index = 0; // 扫描位置。
    while (index < text.size() && text[index] >= 'A' && text[index] <= 'Z')
    {
        ++index;
    }
    if (index < 2 || index > 5)
    {
        return false;
    }
    const std::size_t lettersEnd = index; // 字母段结束位置。
    while (index < text.size() && text[index] >= '0' && text[index] <= '9')
    {
        ++index;
    }
    const std::size_t digits = index - lettersEnd; // 数字位数。
    return digits >= 1 && digits <= 2 && index < text.size() && text[index] == '|';
}
}
