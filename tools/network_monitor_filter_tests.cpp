// 网络流量筛选的回归测试。
// 前缀由 tools/test_network_monitor_filter.py 拼接：网络页的地址输入校验
// tryParseMonitorAddressText（界面逐条校验用）取自 Qt 源码，规则编译与匹配
// 直接调用共享实现 shared/usermode/backend/monitor/TrafficFilter.h（网络页、
// 行为分析与 Light 共用同一条路径）。不做任何网络 I/O。
#include <cstdlib>
#include <iostream>

namespace traffic = ks::r3::monitor;

// Check：断言失败时打印说明并以退出码 1 结束；与 assert 不同，Release 下也不会被裁掉。
// 调用方式：Check(条件, "说明")；无返回值。
static void Check(const bool condition, const char* what)
{
    if (!condition)
    {
        std::cerr << "NETWORK_MONITOR_FILTER=FAIL " << what << '\n';
        std::exit(1);
    }
}

// AppendRanges：把 source 里的某一类条件追加到 target 末尾。
// 调用方式：AppendRanges(group.remoteAddressRangeList, compiled.remoteAddressRangeList)。
template <typename T>
static void AppendRanges(std::vector<T>& target, const std::vector<T>& source)
{
    target.insert(target.end(), source.begin(), source.end());
}

// AddAddress：把一条地址文本同时交给界面校验和共享编译，再把编译结果并入 group。
// 传入：group 待追加的规则组；text 地址文本；local 为 true 表示本地地址，否则远端地址。
static void AddAddress(traffic::TrafficFilterGroup& group, const QString& text, const bool local)
{
    // 界面输入校验必须接受这条文本。
    std::pair<std::uint32_t, std::uint32_t> v4;   // v4：IPv4 闭区间输出。
    ks::r3::network::NetworkAddressPrefix v6;     // v6：IPv6 前缀输出。
    bool ipv6 = false;                            // ipv6：解析结果是否为 IPv6。
    QString normalized;                           // normalized：规范化后的显示文本。
    Check(tryParseMonitorAddressText(text, v4, v6, ipv6, normalized), "ui validator accepts a valid address");

    // 共享编译路径（网络页“应用规则”与配置导入都走这里）也必须接受。
    traffic::TrafficFilterDraft draft;            // draft：只含这一条地址的草稿组。
    draft.fields[local ? 0U : 1U].push_back(text.toStdString());
    traffic::TrafficFilterGroup compiled;         // compiled：编译结果。
    std::string error;                            // error：编译失败时的字段与原文。
    Check(traffic::CompileTrafficFilter(draft, compiled, error), "shared compiler accepts a valid address");

    // 按本地/远端把两族结果追加到目标组。
    if (local)
    {
        AppendRanges(group.localAddressRangeList, compiled.localAddressRangeList);
        AppendRanges(group.localIpv6PrefixList, compiled.localIpv6PrefixList);
    }
    else
    {
        AppendRanges(group.remoteAddressRangeList, compiled.remoteAddressRangeList);
        AppendRanges(group.remoteIpv6PrefixList, compiled.remoteIpv6PrefixList);
    }
}

int main()
{
    using Group = traffic::TrafficFilterGroup;

    // ---- 界面校验：IPv6 规范化显示 ----
    std::pair<std::uint32_t, std::uint32_t> v4;   // v4：IPv4 闭区间输出。
    ks::r3::network::NetworkAddressPrefix v6;     // v6：IPv6 前缀输出。
    bool ipv6 = false;                            // ipv6：解析结果是否为 IPv6。
    QString normalized;                           // normalized：规范化后的显示文本。
    Check(tryParseMonitorAddressText(QStringLiteral("2001:0db8:0000::1"), v4, v6, ipv6, normalized) &&
              ipv6 && normalized == QStringLiteral("2001:db8::1"),
          "an IPv6 host is shown in compressed form");
    Check(tryParseMonitorAddressText(QStringLiteral("2001:db8:abcd:ffff::1/48"), v4, v6, ipv6, normalized) &&
              normalized == QStringLiteral("2001:db8:abcd::/48"),
          "an IPv6 prefix is masked to its network address");

    // ---- 非法输入：界面校验与共享编译都必须拒绝 ----
    for (const char* invalid : {"example.com", "2001:db8::/129", "2001:db8::/-1", "2001:db8::/wat",
                                "2001:db8::/", "[2001:db8::1]:443", "2001:db8::1-2001:db8::2"})
    {
        Check(!tryParseMonitorAddressText(QString::fromLatin1(invalid), v4, v6, ipv6, normalized),
              "ui validator refuses an invalid address");
        traffic::TrafficFilterDraft draft;        // draft：只含这条非法远端地址的草稿。
        draft.fields[1].push_back(invalid);
        traffic::TrafficFilterGroup compiled;     // compiled：不应产生的编译结果。
        std::string error;                        // error：应当指出 remote_addresses 字段。
        Check(!traffic::CompileTrafficFilter(draft, compiled, error), "shared compiler refuses an invalid address");
        Check(error.rfind("remote_addresses: ", 0) == 0, "the compile error names the field");
    }

    // ---- 匹配：同字段 OR、不同字段 AND ----
    Group group;                                  // group：逐步追加条件的规则组。
    Check(!group.hasAnyCondition(), "an empty group has no condition");
    AddAddress(group, QStringLiteral("2001:db8::/32"), false);
    Check(group.hasAnyCondition(), "an address makes the group conditional");

    ks::network::PacketRecord packet;             // packet：被匹配的数据包。
    packet.processId = 42;
    packet.localAddress = "::1";
    packet.remoteAddress = "2001:db8:ffff::1";
    packet.remotePort = 443;
    packet.totalPacketSize = 100;
    const auto matches = [&] { return traffic::MatchesTrafficFilter(packet, group); };

    Check(matches(), "an IPv6 remote inside the prefix matches");
    packet.remoteAddress = "2001:db9::1";
    Check(!matches(), "an IPv6 remote outside the prefix does not match");

    AddAddress(group, QStringLiteral("192.0.2.1-192.0.2.10"), false);
    packet.remoteAddress = "192.0.2.1";
    Check(matches(), "the first address of an IPv4 range matches");
    packet.remoteAddress = "192.0.2.10";
    Check(matches(), "the last address of an IPv4 range matches");
    packet.remoteAddress = "192.0.2.11";
    Check(!matches(), "an address past the IPv4 range does not match");
    packet.remoteAddress = "2001:db8::2";
    Check(matches(), "IPv4 and IPv6 conditions in one field are ORed");

    AddAddress(group, QStringLiteral("::1"), true);
    Check(matches(), "a matching local address keeps the match");
    packet.localAddress = "::2";
    Check(!matches(), "a non-matching local address breaks the AND");
    packet.localAddress = "::1";

    group.processIdList = {42};
    group.remotePortRangeList = {{443, 443}};
    group.packetSizeRangeList = {{100, 200}};
    Check(matches(), "process, port and size conditions all hold");
    packet.processId = 43;
    Check(!matches(), "a different PID does not match");
    packet.processId = 42;
    packet.remotePort = 80;
    Check(!matches(), "a different remote port does not match");
    packet.remotePort = 443;
    packet.totalPacketSize = 99;
    Check(!matches(), "a packet below the size range does not match");
    packet.totalPacketSize = 100;

    // ---- 前缀边界 ----
    group = Group{};
    AddAddress(group, QStringLiteral("::/0"), false);
    packet.remoteAddress = "fe80::1234";
    Check(matches(), "::/0 matches any IPv6 remote");
    packet.remoteAddress = "192.0.2.1";
    Check(!matches(), "::/0 does not match an IPv4 remote");

    group = Group{};
    AddAddress(group, QStringLiteral("2001:db8:0:0:8000::/65"), false);
    packet.remoteAddress = "2001:db8:0:0:ffff::1";
    Check(matches(), "a /65 prefix matches inside its half");
    packet.remoteAddress = "2001:db8:0:0:7fff::1";
    Check(!matches(), "a /65 prefix does not match the other half");

    group = Group{};
    AddAddress(group, QStringLiteral("::ffff:192.0.2.0/120"), false);
    packet.remoteAddress = "::ffff:192.0.2.5";
    Check(matches(), "an IPv4-mapped prefix matches a mapped address");
    packet.remoteAddress = "192.0.2.5";
    Check(!matches(), "an IPv4-mapped prefix does not match a plain IPv4 address");

    group = Group{};
    AddAddress(group, QStringLiteral("0.0.0.0/0"), false);
    AddAddress(group, QStringLiteral("::/0"), false);
    packet.remoteAddress = "192.0.2.5";
    Check(matches(), "0.0.0.0/0 matches any IPv4 remote");
    packet.remoteAddress = "2001:db8::1";
    Check(matches(), "::/0 alongside 0.0.0.0/0 matches any IPv6 remote");
    packet.remoteAddress = "2001:db8::/32";
    Check(!matches(), "a packet address written as CIDR never matches");
    packet.remoteAddress = "example.com";
    Check(!matches(), "a host name never matches");

    // ---- 禁用组不匹配任何包 ----
    group.enabled = false;
    packet.remoteAddress = "192.0.2.5";
    Check(!matches(), "a disabled group matches nothing");

    std::cout << "NETWORK_MONITOR_FILTER=PASS ipv4_ipv6_cidr_ranges_or_within_and_across shared_compile no_network_io\n";
    return 0;
}
