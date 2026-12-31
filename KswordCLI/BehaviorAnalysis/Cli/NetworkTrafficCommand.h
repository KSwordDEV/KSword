#pragma once

#include <functional>
#include <string>
#include <filesystem>
#include <WinSock2.h>
#include "../../MonitorFilterFile.h"
#include "../../../shared/usermode/backend/monitor/TrafficFilter.h"

namespace ks::network { struct PacketRecord; }

namespace ks::cli::behavior_analysis {

// 由原网络命令登记入口调用；bootId 复用既有 Windows 启动身份读取器。
void RegisterNetworkTrafficCommands(std::function<std::string()> bootId);

namespace filter_detail {

// 三端共用原流量页编解码器；可选 original 返回同次读取的原配置字节，失败抛参数异常。
inline std::vector<ks::r3::monitor::TrafficFilterGroup> TrafficFilters(const std::filesystem::path& path,
    std::string* original = nullptr)
{
    auto data = readMonitorFilterFile(path); // 本次读取的原格式快照。
    if (original) *original = data;
    if (data.size() >= 3 && data.compare(0, 3, "\xef\xbb\xbf") == 0) data.erase(0, 3);
    const auto parsed = Ksword::Evidence::ParseJson(data); // 项目已有 JSON 解析器。
    std::uint64_t version = 0; // Qt 正式发布的 v1 原格式。
    const auto* versionValue = parsed.ok() ? parsed.value.find("version") : nullptr;
    if (!versionValue || !versionValue->tryGetU64(version) || version != 1)
        throw std::invalid_argument("unsupported wireshark.cfg version");
    std::vector<ks::r3::monitor::TrafficFilterDraft> drafts; // 原格式组草稿，不转换用户条件文本。
    std::string error; // 共享编译器返回的字段错误。
    if (!parsed.ok() || !ks::r3::monitor::ReadTrafficFilterJson(parsed.value, drafts, error))
        throw std::invalid_argument("invalid wireshark.cfg: " + error);
    std::vector<ks::r3::monitor::TrafficFilterGroup> groups; // 本轮拥有的已编译组。
    for (const auto& draft : drafts)
    {
        ks::r3::monitor::TrafficFilterGroup group; // 复用原地址、端口和长度解析。
        if (!ks::r3::monitor::CompileTrafficFilter(draft, group, error)) throw std::invalid_argument(error);
        groups.push_back(std::move(group));
    }
    return groups;
}

// 原 Qt 组间 OR，组内条件交由共享实现；全部为空或禁用时不限制当前普通包。
inline bool TrafficMatches(const ks::network::PacketRecord& packet,
    const std::vector<ks::r3::monitor::TrafficFilterGroup>& groups)
{
    bool active = false; // 空组不能成为 OR 的全量匹配项。
    for (const auto& group : groups)
    {
        if (!group.enabled || !group.hasAnyCondition()) continue;
        active = true;
        if (ks::r3::monitor::MatchesTrafficFilter(packet, group)) return true;
    }
    return !active;
}

} // namespace filter_detail

// 三端启动时读取并冻结原规则，返回自持有匹配回调；不创建 CLI 命令对象，不执行采集或热重载。
inline std::function<bool(const ks::network::PacketRecord&)> LoadTrafficPacketFilter(const std::filesystem::path& path)
{
    auto groups = filter_detail::TrafficFilters(path); // 文件只在请求开始读取一次。
    return [groups = std::move(groups)](const auto& packet) { return filter_detail::TrafficMatches(packet, groups); };
}

} // namespace ks::cli::behavior_analysis
