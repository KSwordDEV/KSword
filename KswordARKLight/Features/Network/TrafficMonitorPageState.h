#pragma once
#include "TrafficMonitorSession.h"
#include "TrafficFilterSettingsShared.h"
#include "TrafficUiCommon.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/VirtualListView.h"
#include <array>

namespace Ksword::Features::Network::traffic_monitor_page {

inline constexpr UINT kStopped = WM_APP + 1033, kExported = WM_APP + 1034, kProjected = WM_APP + 1035; // 本页异步回投。
enum : int { kStart = 59801, kStop, kClear, kRules, kCopy, kExport, kFind,
    kOverview, kAddress, kList, kBack, kCopyRows, kBackend };

struct Page {
    HWND hwnd = nullptr; // 独立流量页根。
    HWND start = nullptr, stop = nullptr, clear = nullptr, rules = nullptr; // 采集/列表/配置入口。
    HWND status = nullptr, source = nullptr, detail = nullptr; // 原来源状态与选中原包详情。
    HWND backendLabel = nullptr, backendChoice = nullptr; // 显式来源草稿，仅开始时冻结。
    HWND copy = nullptr, exportFile = nullptr, find = nullptr, copyRows = nullptr; // 单份正文/可见列表操作。
    HWND overview = nullptr, address = nullptr, back = nullptr, tooltip = nullptr; // 列组/返回/释义。
    HWND filterPage = nullptr; // 挂载同一筛选器页面，无第二实现。
    Ui::VirtualListView list; // 表格占主要空间，快照条模式 None。
    std::vector<std::shared_ptr<const TrafficMonitorPacket>> packets; // 原包不可变共享快照，后台投影无需复制字节。
    std::vector<std::shared_ptr<const TrafficMonitorPacket>> displayedPackets; // 与已发布列表同代的原包目录。
    std::shared_ptr<TrafficFilterSettings> settings = SharedTrafficFilterSettings(); // 独立页与AA弹窗同一设置。
    std::shared_ptr<TrafficMonitorSession> session; // 单个来源会话，销毁后仍由 worker 持有。
    std::unique_ptr<Ui::AsyncSnapshotTask<bool>> capture; // 采集生命周期在后台。
    std::unique_ptr<Ui::AsyncSnapshotTask<std::wstring>> exporter; // 文件写入在后台。
    std::unique_ptr<Ui::AsyncSnapshotTask<std::vector<Ui::VirtualListRow>>> projection; // 单个在途投影，新快照合并为最新请求。
    std::wstring shownDetail; // 复制/搜索/导出均读取同一完整正文。
    std::uint64_t filterRevision = 0; // 仅已应用规则改变时重筛选。
    std::uint64_t generation = 0; // 重启后列表身份前缀不同。
    std::uint64_t evicted = 0; // 显示保留容量损失，不能当作零丢失。
    bool retiring = false, configuring = false; // 宿主关闭与配置页面可见状态。
};

// 创建共享列表/文本壳与原生动作，不启动采集。
bool CreateControls(Page& page);
// 页根等边距，工具带可折行，列表/详情负责自身滚动。
void Layout(Page& page);
// 从原包投影行，不改变原包或规则草稿；字段较多采用互补 A/B 列组。
void Rebuild(Page& page);
// 周期只排空邮箱与观察就绪，不创建新的后台任务。
void Drain(Page& page);
// 依据真实来源任务状态更新所有动作。
void UpdateActions(Page& page);
// 显示选中报文全部保留字节与来源信息，复制不读取现编辑草稿。
void SelectDetail(Page& page);
// A/B 预设使用共享表头支持，手动改列后取消预设标识。
void Columns(Page& page, bool address);

} // namespace Ksword::Features::Network::traffic_monitor_page
