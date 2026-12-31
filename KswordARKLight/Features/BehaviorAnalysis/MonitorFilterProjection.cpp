#include "MonitorFilterProjection.h"
#include <algorithm>
#include <iterator>
#include <ws2tcpip.h>

namespace Ksword::Features::BehaviorAnalysis {
namespace {

// 只格式化已归档数值地址，不查询现场接口、DNS或当前进程。
std::string Address(ks::cli::behavior_analysis::archive::NetworkFamily family,
    const ks::cli::behavior_analysis::archive::NetworkEndpointMetadata& endpoint) {
    char text[INET6_ADDRSTRLEN]{}; // Winsock输出数值地址的固定缓冲区。
    const bool ipv6 = family == ks::cli::behavior_analysis::archive::NetworkFamily::IPv6;
    if (!::InetNtopA(ipv6 ? AF_INET6 : AF_INET, endpoint.address.data(), text, sizeof(text))) return {};
    return text;
}
}

bool MatchesMonitorPostFilters(const EvidenceRecord& record,
    const ks::winapi_monitor::CliEventFilter& api,
    const std::vector<ks::r3::monitor::TrafficFilterGroup>& traffic,
    const std::optional<Monitor::EtwAppliedFilterSnapshot>& etw) {
    if (record.etw && etw) {
        // 回放使用后台缓存的原解码行；旧实时行只匹配确有来源的头字段。
        const auto header = record.etwFilterEvent ? ks::r3::monitor::EtwEvent{} : EtwHeaderProjection(*record.etw);
        if (!etw->matchesPost(record.etwFilterEvent ? *record.etwFilterEvent : header)) {
            return false;
        }
    }
    if (!record.apiName.empty() && !record.apiModule.empty()) {
        ks::winapi_monitor::ApiMonitorEventPacket identity{}; // 仅匹配模块/导出，字段值仍取同一原包。
        if (record.apiModule.size() >= std::size(identity.moduleName) || record.apiName.size() >= std::size(identity.apiName)) return true;
        std::copy(record.apiModule.begin(), record.apiModule.end(), std::begin(identity.moduleName));
        std::copy(record.apiName.begin(), record.apiName.end(), std::begin(identity.apiName));
        if (api.excludes(identity)) return false;
    }
    if (!record.network || traffic.empty()) return true;
    using namespace ks::cli::behavior_analysis::archive;
    const auto& flow = record.network->flow.observation; // 本地/远端由原方向决定，不按地址文本推断。
    const bool outbound = flow.direction == NetworkDirection::Outbound;
    const auto& local = outbound ? flow.sourceField : flow.destinationField;
    const auto& remote = outbound ? flow.destinationField : flow.sourceField;
    ks::network::PacketRecord packet; // 只投影原筛选需要的字段，不复制字节或补造未知长度。
    packet.processId = flow.processId;
    packet.localAddress = Address(flow.family, local);
    packet.remoteAddress = Address(flow.family, remote);
    packet.localPort = local.port.value_or(0);
    packet.remotePort = remote.port.value_or(0);
    const auto& capture = record.network->flow.capture; // 原始长度的单位由归档捕获层决定。
    const bool packetSizeKnown = capture.layer == NetworkCaptureLayer::IpPacket &&
        capture.originalLength && *capture.originalLength <= UINT32_MAX;
    if (packetSizeKnown) {
        packet.totalPacketSize = static_cast<std::uint32_t>(*capture.originalLength);
    }
    return std::any_of(traffic.begin(), traffic.end(), [&](const auto& group) {
        // 缺失端口/包长不能当作已观察的零，亦不能用归档截断长度冒充原包长。
        if ((!group.localPortRangeList.empty() && !local.port) ||
            (!group.remotePortRangeList.empty() && !remote.port) ||
            (!group.packetSizeRangeList.empty() && !packetSizeKnown)) return false;
        return ks::r3::monitor::MatchesTrafficFilter(packet, group);
    });
}

} // namespace Ksword::Features::BehaviorAnalysis
