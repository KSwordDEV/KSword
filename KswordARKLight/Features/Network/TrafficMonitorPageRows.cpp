#include "TrafficMonitorPageState.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/network/network_format_tools.h"

namespace Ksword::Features::Network::traffic_monitor_page {
using namespace traffic_ui;
namespace {

// 同一字段条件 OR/不同字段 AND 的解释完全由共享后端实现。
bool Visible(const std::vector<ks::r3::monitor::TrafficFilterGroup>& groups, const ks::network::PacketRecord& packet)
{
    if (groups.empty()) return true;
    return std::any_of(groups.begin(), groups.end(), [&packet](const auto& group) {
        return ks::r3::monitor::MatchesTrafficFilter(packet, group);
    });
}
} // namespace

// 只投影值；虚拟表按需读取文本，itemData 始终指向原包目录下标。
void Rebuild(Page& page)
{
    const auto packets = page.packets; // 只复制不可变共享指针目录，原字节不复制。
    const auto groups = page.settings->active; // 本次显式应用版本冻结到值。
    page.projection->request([packets, groups]() {
        std::vector<Ui::VirtualListRow> rows; // 全模型转换在后台，UI 只发布完整快照。
        rows.reserve(packets.size());
        for (std::size_t index = 0; index < packets.size(); ++index) {
            const auto& packet = packets[index]->packet; // 原包与来源证据始终属于同一记录。
            if (!Visible(groups, packet)) continue;
            Ui::VirtualListRow row; // 稳定下标用于排序/筛选后的原对象回查。
            row.stableKey = std::to_wstring(index);
            row.itemData = static_cast<LPARAM>(index);
            row.cells = {std::to_wstring(packets[index]->generation) + L":" + std::to_wstring(packet.sequenceId),
                Wide(ks::network::FormatUnixTimestampMs(packet.captureTimestampMs, false)),
                std::to_wstring(packet.processId), Wide(packet.processName),
                Wide(ks::network::PacketProtocolToString(packet.protocol) + "/" + ks::network::PacketDirectionToString(packet.direction)),
                Wide(ks::network::FormatEndpointText(packet.localAddress, packet.localPort)),
                Wide(ks::network::FormatEndpointText(packet.remoteAddress, packet.remotePort)),
                std::to_wstring(packet.totalPacketSize), Wide(packet.sourceText)};
            rows.push_back(std::move(row));
        }
        return rows;
    }, [&page, packets](std::uint64_t, std::optional<std::vector<Ui::VirtualListRow>>&& rows, std::exception_ptr failure) {
        if (failure || !rows) {
            SetWindowTextW(page.status, L"列表投影失败，原包与上次列表已保留；可重新应用规则重试。");
            return;
        }
        page.displayedPackets = packets;
        page.list.setRows(std::move(*rows));
        UpdateActions(page);
    });
}

// 一个计时器排空单个来源邮箱；无新包/无规则变化时不重建模型。
void Drain(Page& page)
{
    bool changed = page.filterRevision != page.settings->revision; // 只有显式应用才触发重筛选。
    page.filterRevision = page.settings->revision;
    if (page.session) {
        std::deque<TrafficMonitorPacket> incoming; // swap 缩短生产者锁占用。
        std::wstring diagnostic; // 同一来源最后状态，不读取当前规则草稿。
        std::uint64_t dropped = 0; // 邮箱损失与显示容量分开。
        std::uint64_t sourceGap = 0, overwritten = 0; // 本 reader 游标缺口与全局 ring 覆盖分别显示。
        {
            std::lock_guard lock(page.session->mutex);
            incoming.swap(page.session->packets);
            diagnostic = page.session->diagnostic;
            dropped = page.session->dropped;
            sourceGap = page.session->sourceGap;
            overwritten = page.session->sourceOverwritten;
        }
        changed = changed || !incoming.empty();
        for (auto& packet : incoming) {
            if (page.packets.size() < 20000) page.packets.push_back(std::make_shared<const TrafficMonitorPacket>(std::move(packet)));
            else ++page.evicted; // 保留已有原包与详情，后续超容量记录明确计数。
        }
        const auto backend = page.session->backend == TrafficMonitorBackend::RawSocket ? L"raw-socket" : L"existing-wfp"; // 真正请求来源，不读当前下拉草稿。
        const auto source = L"来源：" + std::wstring(backend) + L"；就绪=" + std::wstring(page.session->ready.load() ? L"是" : L"否") +
            L"；保留=" + std::to_wstring(page.packets.size()) + L"；队列丢弃=" + std::to_wstring(dropped) +
            L"；超显示容量=" + std::to_wstring(page.evicted) + L"；覆盖率未知。 " +
            (page.session->backend == TrafficMonitorBackend::ExistingWfp ?
                L"本 reader 游标缺口=" + std::to_wstring(sourceGap) + L"；全局 ring 累计覆盖=" + std::to_wstring(overwritten) + L"。 " :
                std::wstring(L"PID 为端点表线索；不保证本机回环覆盖。 ")) + diagnostic;
        if (Text(page.source) != source) SetWindowTextW(page.source, source.c_str());
    }
    if (changed) Rebuild(page);
}

// 选中项按原 itemData 找回原包，数据不从表格字符串反向拼装。
void SelectDetail(Page& page)
{
    const int selected = ListView_GetNextItem(page.list.hwnd(), -1, LVNI_SELECTED); // 排序后的可见行。
    if (selected < 0 || static_cast<std::size_t>(selected) >= page.list.visibleIndexes().size()) return;
    const auto backing = page.list.visibleIndexes()[static_cast<std::size_t>(selected)]; // 虚拟列表 backing 索引。
    const auto original = static_cast<std::size_t>(page.list.rows()[backing].itemData); // 原报文目录。
    if (original >= page.displayedPackets.size()) return;
    const auto& captured = *page.displayedPackets[original]; // 复制/导出正文的原包与同源证据。
    const auto& packet = captured.packet; // 不用当前下拉来源重新解释历史记录。
    const auto attribution = !packet.processId ? L"unknown" :
        (captured.nativePidHint ? L"native-pid-hint" : L"endpoint-table-hint"); // 非强实例归属。
    page.shownDetail = Wide(ks::network::BuildPacketCopyHeaderLine(packet)) +
        L"\r\n采集会话：" + std::to_wstring(captured.generation) +
        L"\r\nPID 归属：" + std::wstring(attribution) + L"（不证明事件时强实例）\r\n来源：" + Wide(packet.sourceText) +
        L"\r\n来源序号：" + std::to_wstring(packet.sourceSequenceId) + L"\r\n捕获 Unix ms：" + std::to_wstring(packet.captureTimestampMs) +
        L"\r\n原始 FILETIME（100ns）：" + (captured.sourceFileTime ? std::to_wstring(*captured.sourceFileTime) : L"未知（来源仅提供毫秒）") +
        L"\r\n来源标志：" + std::to_wstring(packet.sourceFlags) +
        L"\r\n保留字节：" + std::to_wstring(packet.packetBytes.size()) + L"\r\n截断：" +
        (packet.packetBytesTruncated ? L"是" : L"否") + L"\r\n\r\n" + Wide(ks::network::BuildPacketHexAsciiDumpText(packet));
    SetWindowTextW(page.detail, page.shownDetail.c_str());
    UpdateActions(page);
}
} // namespace Ksword::Features::Network::traffic_monitor_page
