#include "TrafficMonitorSession.h"
#include "TrafficUiCommon.h"
#include "../../../Ksword5.1/Ksword5.1/ArkDriverClient/ArkDriverClient.h"
#include <cstring>

namespace Ksword::Features::Network {
namespace {

// 与 CLI NetworkTrafficCapture::WfpRecord 一样，只投影 DriverClient 已核验的原行。
// PID 缺失时复用原 IP Helper resolver；不解析第二套网络包或重新定义协议。
TrafficMonitorPacket WfpPacket(const KSWORD_ARK_NETWORK_TRAFFIC_PACKET_ROW& row,
    ks::network::detail::ConnectionPidResolver& resolver,
    ks::network::detail::ProcessNameResolver& names)
{
    TrafficMonitorPacket captured; // 原行的来源证据与原包统一交付。
    auto& packet = captured.packet; // Qt/CLI 共用原包模型。
    constexpr std::uint64_t epoch = 116444736000000000ULL; // FILETIME 与 Unix 纪元差。
    captured.nativePidHint = row.processId != 0;
    captured.sourceFileTime = row.timestamp100ns;
    packet.sequenceId = row.sequence;
    packet.captureTimestampMs = row.timestamp100ns >= epoch ? (row.timestamp100ns - epoch) / 10000 : 0;
    packet.protocol = static_cast<ks::network::PacketTransportProtocol>(row.protocol);
    packet.direction = row.direction == KSWORD_ARK_NETWORK_DIRECTION_OUTBOUND ?
        ks::network::PacketDirection::Outbound : ks::network::PacketDirection::Inbound;
    packet.processId = row.processId;
    packet.sourceText = "R0-WFP-PACKET";
    packet.sourceSequenceId = row.sequence;
    packet.sourceFlags = row.flags;
    const int family = row.addressFamily == KSWORD_ARK_NETWORK_ADDRESS_FAMILY_IPV6 ? AF_INET6 : AF_INET; // 原行地址族。
    char address[INET6_ADDRSTRLEN]{}; // 由系统进行数值地址格式化，不另写解析器。
    if (InetNtopA(family, row.localAddress, address, sizeof(address))) packet.localAddress = address;
    if (InetNtopA(family, row.remoteAddress, address, sizeof(address))) packet.remoteAddress = address;
    packet.localPort = row.localPort;
    packet.remotePort = row.remotePort;
    packet.totalPacketSize = row.totalPacketLength;
    packet.payloadSize = row.payloadLength;
    packet.payloadOffset = row.payloadOffset;
    packet.packetBytesTruncated = (row.flags & KSWORD_ARK_NETWORK_TRAFFIC_PACKET_FLAG_TRUNCATED) != 0;
    packet.packetBytes.assign(row.capturedBytes, row.capturedBytes + row.capturedLength);

    // 原生 PID 优先；缺失时只补端点表线索，创建时间仍未知。
    if (!packet.processId && family == AF_INET) {
        std::uint32_t local = 0, remote = 0; // 既有 resolver 使用的原 IPv4 地址值。
        std::memcpy(&local, row.localAddress, sizeof(local));
        std::memcpy(&remote, row.remoteAddress, sizeof(remote));
        packet.processId = resolver.ResolveProcessId(packet.protocol, ntohl(local), row.localPort,
            ntohl(remote), row.remotePort);
    } else if (!packet.processId) {
        ks::network::detail::Ipv6Bytes local{}, remote{}; // 原 IPv6 数值地址。
        std::memcpy(local.data(), row.localAddress, local.size());
        std::memcpy(remote.data(), row.remoteAddress, remote.size());
        packet.processId = resolver.ResolveProcessIdV6(packet.protocol, local, row.localPort, remote, row.remotePort);
    }
    packet.processName = names.ResolveProcessName(packet.processId);
    return captured;
}

// 来源不可用诊断保留传输与协议状态；不把驱动缺失、禁用或重置显示为成功空结果。
std::wstring WfpIssue(const ksword::ark::NetworkTrafficPacketResult& result)
{
    return L"existing-wfp 不可用或已结束；status=" + std::to_wstring(result.status) +
        L"；lastStatus=" + std::to_wstring(static_cast<std::uint32_t>(result.lastStatus)) +
        L"；Win32=" + std::to_wstring(result.io.win32Error) +
        L"；" + traffic_ui::Wide(result.io.message) + L"。保持所选来源，未自动切换。";
}

// 复用原 CLI existing-WFP reader：只读当前 ring，不启用/关闭全局 WFP。
// stop 冻结一个尾部水位，排空到该水位；来源重置或尾部缺口明确返回部分失败。
bool RunExistingWfp(const std::shared_ptr<TrafficMonitorSession>& session)
{
    const ksword::ark::DriverClient driver; // 唯一允许的用户态驱动访问入口。
    if (session->stop.load()) {
        session->cleaned = true;
        return true;
    }
    const auto initial = driver.queryNetworkTrafficPackets(0, 1); // 跳过本 reader 开始前旧包。
    if (!initial.io.ok || initial.unsupported || initial.status != KSWORD_ARK_NETWORK_STATUS_APPLIED) {
        std::lock_guard lock(session->mutex);
        session->diagnostic = WfpIssue(initial);
        session->cleaned = true; // 只读请求没有留下全局采集所有权。
        return false;
    }
    std::uint64_t cursor = initial.newestSequence; // 只由本后台 reader 递进的原游标。
    std::optional<std::uint64_t> drainThrough; // 停止后冻结一次，不追随后续新流量。
    unsigned drainQueries = 0; // 沿用原 CLI 有界清退预算。
    bool complete = true; // 来源/尾部失败保留 false，清退完成不覆盖它。
    ks::network::detail::ConnectionPidResolver resolver; // 复用原 PID 补全缓存。
    ks::network::detail::ProcessNameResolver names; // 进程名查询完全留在后台。
    session->ready.store(true);
    for (;;) {
        const auto previous = cursor; // 无前进的尾部查询不可无限等待。
        const auto queried = driver.queryNetworkTrafficPackets(cursor, KSWORD_ARK_NETWORK_TRAFFIC_DEFAULT_REQUESTED_ROWS);
        if (!queried.io.ok || queried.unsupported || queried.status != KSWORD_ARK_NETWORK_STATUS_APPLIED ||
            (queried.flags & KSWORD_ARK_NETWORK_TRAFFIC_RESPONSE_FLAG_CURSOR_RESET) != 0) {
            std::lock_guard lock(session->mutex);
            session->diagnostic = WfpIssue(queried);
            if ((queried.flags & KSWORD_ARK_NETWORK_TRAFFIC_RESPONSE_FLAG_CURSOR_RESET) != 0)
                session->diagnostic += L" WFP 游标已重置，未把新来源拼入原会话。";
            complete = false;
            break;
        }
        if (session->stop.load() && !drainThrough) drainThrough = queried.newestSequence;
        std::deque<TrafficMonitorPacket> batch; // 转换在锁外，UI 只搬移已投影原包。
        for (const auto& row : queried.entries) {
            if (drainThrough && row.sequence > *drainThrough) break;
            auto captured = WfpPacket(row, resolver, names); // 原行转换后附加本 reader 的会话身份。
            captured.generation = session->generation;
            batch.push_back(std::move(captured));
        }
        cursor = queried.nextSequence;
        {
            std::lock_guard lock(session->mutex); // 统一邮箱和损失计数，与 R3 交付路径相同。
            session->sourceGap += queried.cursorGapCount;
            session->sourceOverwritten = queried.droppedPacketCount;
            for (auto& packet : batch) {
                if (session->packets.size() < 4096) session->packets.push_back(std::move(packet));
                else ++session->dropped;
            }
            session->diagnostic = L"已读取现有自有 WFP 逐包来源；cursor=" + std::to_wstring(cursor) +
                L"。本页不启停全局 WFP；覆盖率未知。";
        }
        if (drainThrough) {
            if (cursor >= *drainThrough) break;
            if (queried.entries.empty() || cursor <= previous || ++drainQueries == 128) {
                std::lock_guard lock(session->mutex);
                session->diagnostic = L"WFP 尾部未完整排空；保留已收到原包，未关闭全局 WFP。";
                session->sourceGap += *drainThrough - cursor;
                complete = false;
                break;
            }
        } else if (queried.entries.size() < KSWORD_ARK_NETWORK_TRAFFIC_DEFAULT_REQUESTED_ROWS) {
            Sleep(50); // 原 worker 空批等待，不在每轮创建线程或 UI 任务。
        }
    }
    session->ready.store(false);
    session->cleaned = true; // 仅本 reader 结束；从未取得全局 WFP 启停责任。
    return complete;
}
} // namespace

// 自有服务完全在工作线程建立和销毁；回调只投递值，不跨线程调用窗口。
bool RunTrafficMonitorSession(const std::shared_ptr<TrafficMonitorSession>& session)
{
    static std::atomic_bool occupied{false}; // 同一 Light 进程只允许一个独立流量页持有来源。
    if (occupied.exchange(true)) {
        std::lock_guard lock(session->mutex);
        session->diagnostic = L"独立流量采集已由另一页面持有，请先停止原会话。";
        return false;
    }
    struct Reservation {
        std::atomic_bool& flag; // 异常和正常退出均归还同一来源占用。
        TrafficMonitorSession& session; // 异常退出也撤销已就绪状态，不留下成功假象。
        ~Reservation()
        {
            session.ready.store(false);
            flag.store(false);
        }
    } reservation{occupied, *session};
    if (session->backend == TrafficMonitorBackend::ExistingWfp) return RunExistingWfp(session);
    bool sourceWasReady = false; // 区分正常停止与来源从未初始化成功。
    ks::network::TrafficMonitorService service; // 复用 Qt 原 R3 抓包与 PID 解析服务。
    service.SetPacketCallback([session](const ks::network::PacketRecord& packet) {
        std::lock_guard lock(session->mutex); // 生产者不触碰 UI 列表。
        if (session->packets.size() >= 4096) {
            ++session->dropped;
            return;
        }
        session->packets.push_back({packet, session->generation, false, std::nullopt});
    });
    service.SetStatusCallback([session](const std::string& text) {
        std::lock_guard lock(session->mutex); // 原来源诊断保留 UTF-8 文本。
        session->diagnostic = traffic_ui::Wide(text);
    });
    if (!session->stop.load() && service.StartCapture()) {
        while (!session->stop.load() && service.IsRunning()) {
            const bool ready = service.IsCaptureReady(); // 原生 socket 的真实就绪位。
            sourceWasReady = sourceWasReady || ready;
            session->ready.store(ready);
            Sleep(50); // 只在工作线程等待取消，窗口消息循环保持可响应。
        }
    }
    session->ready.store(false);
    session->cleaned = service.StopCapture(); // 所有等待/join 均在后台。
    return session->cleaned && (sourceWasReady || session->stop.load());
}
} // namespace Ksword::Features::Network
