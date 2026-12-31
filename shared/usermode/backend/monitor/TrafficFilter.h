#pragma once

// 流量页公共规则：从 Qt NetworkDock 抽出的组编译与匹配路径。
// 复用自有网络工具的地址/端口解析；不启动采集、不操作系统网络策略。
#include "../../../../Ksword5.1/Ksword5.1/ksword/network/network.h"
#include "../../../../Ksword5.1/Ksword5.1/ksword/network/network_format_tools.h"
#include "../network/NetworkPolicy.h"
#include "../../../evidence/EvidenceJson.h"
#include <array>
#include <charconv>

namespace ks::r3::monitor {

// 下标顺序与 wireshark.cfg v1 的五个文本数组一一对应。
inline constexpr std::array<const char*, 5> TrafficTextKeys{
    "local_addresses", "remote_addresses", "local_ports", "remote_ports", "packet_sizes"};

struct TrafficProcessTarget {
    std::uint32_t pid = 0; // 既有配置按 PID 筛选，不声称强实例归属。
    std::string name; // 原配置中的进程显示名称，导出时保留。
};

struct TrafficFilterDraft {
    bool enabled = true; // 禁用组保留草稿，不参与编译。
    std::vector<TrafficProcessTarget> processes; // 组内 PID 任一匹配。
    std::array<std::vector<std::string>, 5> fields; // 原格式文本条件，组内不同字段 AND。
};

struct TrafficFilterGroup {
    int groupId = 0; // Qt 原 UI 的稳定组身份。
    bool enabled = true; // 已编译组是否启用。
    std::vector<std::uint32_t> processIdList; // 任一 PID 可匹配。
    std::vector<std::pair<std::uint32_t, std::uint32_t>> localAddressRangeList; // IPv4 本地闭区间。
    std::vector<std::pair<std::uint32_t, std::uint32_t>> remoteAddressRangeList; // IPv4 远端闭区间。
    std::vector<network::NetworkAddressPrefix> localIpv6PrefixList; // IPv6 本地前缀。
    std::vector<network::NetworkAddressPrefix> remoteIpv6PrefixList; // IPv6 远端前缀。
    std::vector<std::pair<std::uint16_t, std::uint16_t>> localPortRangeList; // 本地端口闭区间。
    std::vector<std::pair<std::uint16_t, std::uint16_t>> remotePortRangeList; // 远端端口闭区间。
    std::vector<std::pair<std::uint32_t, std::uint32_t>> packetSizeRangeList; // IP 包长闭区间。

    // 空组不参与 OR；所有组均空或禁用时，原 Qt 行为为显示全部。
    bool hasAnyCondition() const
    {
        return !processIdList.empty() || !localAddressRangeList.empty() ||
            !remoteAddressRangeList.empty() || !localIpv6PrefixList.empty() ||
            !remoteIpv6PrefixList.empty() || !localPortRangeList.empty() ||
            !remotePortRangeList.empty() || !packetSizeRangeList.empty();
    }
};

// Qt 原包长解析：十进制 uint32 或闭区间，反向区间归一化。
inline bool ParseTrafficSize(const std::string& text, std::pair<std::uint32_t, std::uint32_t>& range)
{
    const auto number = [](std::string_view value, std::uint32_t& out) {
        const auto first = value.find_first_not_of(" \t\r\n"); // 去除输入两端空白。
        const auto last = value.find_last_not_of(" \t\r\n"); // 不允许中间额外字符。
        if (first == std::string_view::npos) return false;
        value = value.substr(first, last - first + 1);
        if (value.front() == '+') value.remove_prefix(1);
        const auto result = std::from_chars(value.data(), value.data() + value.size(), out);
        return !value.empty() && result.ec == std::errc{} && result.ptr == value.data() + value.size();
    };
    const auto dash = text.find('-'); // 首个分隔符，剩余部分仍须完整解析。
    std::uint32_t begin = 0, end = 0; // 解析后归一化的范围端点。
    if (dash == std::string::npos) {
        if (!number(text, begin)) return false;
        end = begin;
    } else if (!number(std::string_view(text).substr(0, dash), begin) ||
        !number(std::string_view(text).substr(dash + 1), end)) {
        return false;
    }
    range = {(std::min)(begin, end), (std::max)(begin, end)};
    return true;
}

// 编译一个草稿组；失败返回字段与原条目，不发布部分编译结果。
inline bool CompileTrafficFilter(const TrafficFilterDraft& draft, TrafficFilterGroup& output, std::string& error)
{
    TrafficFilterGroup group; // 成功后才转交调用方。
    group.enabled = draft.enabled;
    error.clear();
    if (!draft.enabled) {
        output = std::move(group);
        return true;
    }
    for (const auto& process : draft.processes) {
        if (process.pid) group.processIdList.push_back(process.pid);
    }
    for (std::size_t field = 0; field < draft.fields.size(); ++field) {
        for (const auto& text : draft.fields[field]) {
            bool valid = false; // 每个条件必须完整解析。
            if (field < 2) {
                std::pair<std::uint32_t, std::uint32_t> range; // 复用既有 IPv4 地址/CIDR/范围解析。
                std::string normalized; // 既有解析器返回值，本层不修改原配置文本。
                if (ks::network::TryParseIpv4RangeText(text, &range, &normalized)) {
                    (field == 0 ? group.localAddressRangeList : group.remoteAddressRangeList).push_back(range);
                    valid = true;
                } else {
                    network::NetworkAddressPrefix prefix; // IPv6 仍调用公共网络前缀解析。
                    const std::wstring wide(text.begin(), text.end()); // 数值地址均为 ASCII。
                    valid = network::ParseNetworkAddressPrefix(wide, prefix) && prefix.family == 6;
                    if (valid) (field == 0 ? group.localIpv6PrefixList : group.remoteIpv6PrefixList).push_back(prefix);
                }
            } else if (field < 4) {
                std::pair<std::uint16_t, std::uint16_t> range; // 端口语义复用旧网络工具。
                std::string normalized; // 不替换用户原输入。
                valid = ks::network::TryParsePortRangeText(text, &range, &normalized);
                if (valid) (field == 2 ? group.localPortRangeList : group.remotePortRangeList).push_back(range);
            } else {
                std::pair<std::uint32_t, std::uint32_t> range; // 原 Qt 包长范围。
                valid = ParseTrafficSize(text, range);
                if (valid) group.packetSizeRangeList.push_back(range);
            }
            if (!valid) {
                error = std::string(TrafficTextKeys[field]) + ": " + text;
                return false;
            }
        }
    }
    output = std::move(group);
    return true;
}

// 地址匹配沿用 Qt：IPv4 区间与 IPv6 前缀分族，空条件表示不限制。
inline bool TrafficAddressMatches(const std::string& text,
    const std::vector<std::pair<std::uint32_t, std::uint32_t>>& ranges,
    const std::vector<network::NetworkAddressPrefix>& prefixes)
{
    if (ranges.empty() && prefixes.empty()) return true;
    std::uint32_t ipv4 = 0; // 数值地址的主机序值。
    if (ks::network::TryParseIpv4Text(text, &ipv4)) {
        return std::any_of(ranges.begin(), ranges.end(), [ipv4](const auto& range) {
            return ipv4 >= range.first && ipv4 <= range.second;
        });
    }
    if (text.find('/') != std::string::npos) return false;
    network::NetworkAddressPrefix address; // 当前包地址，不接受 CIDR 作为事件地址。
    if (!network::ParseNetworkAddressPrefix(std::wstring(text.begin(), text.end()), address) || address.family != 6) return false;
    return std::any_of(prefixes.begin(), prefixes.end(), [&address](const auto& prefix) {
        return network::NetworkAddressMatchesPrefix(address, prefix);
    });
}

// 单组匹配直接供 Qt 与 Win32 使用；不同字段 AND、同字段任一条件 OR。
inline bool MatchesTrafficFilter(const ks::network::PacketRecord& packet, const TrafficFilterGroup& group)
{
    if (!group.enabled) return false;
    if (!group.processIdList.empty() && std::find(group.processIdList.begin(), group.processIdList.end(),
        packet.processId) == group.processIdList.end()) return false;
    if (!TrafficAddressMatches(packet.localAddress, group.localAddressRangeList, group.localIpv6PrefixList) ||
        !TrafficAddressMatches(packet.remoteAddress, group.remoteAddressRangeList, group.remoteIpv6PrefixList)) return false;
    const auto matches = [](auto value, const auto& ranges) {
        return ranges.empty() || std::any_of(ranges.begin(), ranges.end(), [value](const auto& range) {
            return value >= range.first && value <= range.second;
        });
    };
    return matches(packet.localPort, group.localPortRangeList) &&
        matches(packet.remotePort, group.remotePortRangeList) && matches(packet.totalPacketSize, group.packetSizeRangeList);
}

// 原 wireshark.cfg v1 双向编解码：字段名与 Qt 完全一致，不另立配置格式。
inline Ksword::Evidence::JsonValue TrafficFilterJson(const std::vector<TrafficFilterDraft>& drafts)
{
    using J = Ksword::Evidence::JsonValue;
    Ksword::Evidence::JsonArray groups; // 按原组顺序导出。
    for (const auto& draft : drafts) {
        Ksword::Evidence::JsonArray processes; // PID/name 都保留。
        for (const auto& process : draft.processes) {
            processes.push_back(J::makeObject({{"pid", J::makeUInt(process.pid)}, {"name", J::makeString(process.name)}}));
        }
        Ksword::Evidence::JsonObject object{{"enabled", J::makeBool(draft.enabled)}, {"processes", J::makeArray(std::move(processes))}};
        for (std::size_t field = 0; field < draft.fields.size(); ++field) {
            Ksword::Evidence::JsonArray values; // 原数组项目，不转换为自由表达式。
            for (const auto& text : draft.fields[field]) values.push_back(J::makeString(text));
            object.emplace_back(TrafficTextKeys[field], J::makeArray(std::move(values)));
        }
        groups.push_back(J::makeObject(std::move(object)));
    }
    return J::makeObject({{"version", J::makeUInt(1)}, {"groups", J::makeArray(std::move(groups))}});
}

// 导入先验证全部组，失败保留调用方旧草稿与活动规则。
inline bool ReadTrafficFilterJson(const Ksword::Evidence::JsonValue& root,
    std::vector<TrafficFilterDraft>& output, std::string& error)
{
    const auto* groupsValue = root.find("groups"); // 原顶层 groups 数组。
    const auto* groups = groupsValue ? groupsValue->asArray() : nullptr;
    if (!groups) {
        error = "groups";
        return false;
    }
    std::vector<TrafficFilterDraft> drafts; // 全部成功后发布。
    for (const auto& value : *groups) {
        if (!value.asObject()) continue;
        TrafficFilterDraft draft; // 缺 enabled 的默认值与 Qt 一致。
        if (const auto* enabled = value.find("enabled")) enabled->tryGetBool(draft.enabled);
        const auto* processValue = value.find("processes"); // 名称为元数据，匹配按 PID。
        if (const auto* processes = processValue ? processValue->asArray() : nullptr) {
            for (const auto& process : *processes) {
                const auto* pidValue = process.find("pid"); // 只接受有效 uint32 PID。
                std::uint64_t pid = 0;
                if (!pidValue || !pidValue->tryGetU64(pid) || !pid || pid > UINT32_MAX) continue;
                TrafficProcessTarget target; // 原 PID 与显示名称。
                target.pid = static_cast<std::uint32_t>(pid);
                if (const auto* name = process.find("name")) name->tryGetString(target.name);
                draft.processes.push_back(std::move(target));
            }
        }
        for (std::size_t field = 0; field < draft.fields.size(); ++field) {
            const auto* arrayValue = value.find(TrafficTextKeys[field]); // 原配置允许省略空字段。
            if (const auto* array = arrayValue ? arrayValue->asArray() : nullptr) {
                for (const auto& item : *array) {
                    std::string text; // 保留每条配置原文。
                    if (item.tryGetString(text) && !text.empty()) draft.fields[field].push_back(std::move(text));
                }
            }
        }
        TrafficFilterGroup compiled; // 导入不能用无效规则悄悄扩大显示范围。
        if (!CompileTrafficFilter(draft, compiled, error)) return false;
        drafts.push_back(std::move(draft));
    }
    output = std::move(drafts);
    return true;
}

} // namespace ks::r3::monitor
