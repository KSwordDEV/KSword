#pragma once

#include "NetworkTrafficPage.h"
#include "LightNetworkTrafficWorker.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/ParameterWorkspace.h"
#include <atomic>
#include <memory>
#include <optional>
#include <string>

namespace Ksword::Features::BehaviorAnalysis {
struct BehaviorAnalysisWorkspace;
}

namespace Ksword::Features::BehaviorAnalysis::network_traffic_page {

inline constexpr UINT kCompleted = WM_APP + 986; // 本页单个后台事务回投消息。
inline constexpr UINT kExported = WM_APP + 987; // 文本导出后台完成消息。
inline constexpr UINT_PTR kCountdownTimer = 7; // 采集剩余时间刷新计时器。
inline constexpr UINT_PTR kCatalogTimer = 8; // 项目目录变化检查计时器。

// 控件编号：WM_COMMAND 低 16 位内唯一。
enum : int { kProject = 58801, kBrowse, kSample, kPid, kCreation, kSource, kDuration,
    kOrdinal, kSequence, kCapture, kRead, kCancel, kCopy, kExport, kFind,
    kRecords, // 网络记录表。
    kPrevious, // 上一段。
    kNext, // 下一段。
    kFullBytes, // 查看所选记录的完整字节。
    kOpenSample, // 在行为分析中打开此采样。
    kStatusLine, // 动作栏旁状态行。
    kOverlay, // 结果区遮罩（进行中 / 空 / 失败）。
    kHelp // 折叠说明。
};

// 一次后台事务的种类：采集、读取一段、读取单条完整字节。
enum class Operation { None, Capture, Read, ReadRecord };

struct Page {
    HWND hwnd = nullptr; // 本页根窗口。
    Ui::ParameterWorkspace parameters; // 唯一参数滚动正文，结果和动作固定。
    HWND help = nullptr; // 折叠说明（默认收起）。
    HWND locationTitle = nullptr; // “数据位置”分区标题。
    HWND projectLabel = nullptr; // “项目”标签。
    HWND project = nullptr; // 当前项目路径（只读显示）。
    HWND browse = nullptr; // 打开项目 / 更换项目。
    HWND sampleLabel = nullptr; // “采样”标签。
    HWND sample = nullptr; // 当前项目的采样下拉。
    HWND captureTitle = nullptr; // “采集”分区标题。
    HWND pidLabel = nullptr; // “目标进程”标签。
    HWND pid = nullptr; // 选进程控件。
    HWND sourceLabel = nullptr; // “抓包方式”标签。
    HWND source = nullptr; // 抓包方式下拉。
    HWND durationLabel = nullptr; // 时长标签。
    HWND duration = nullptr; // 采集时长（秒）。
    HWND viewTitle = nullptr; // “查看已保存流量”分区标题。
    HWND ordinalLabel = nullptr; // 段号标签。
    HWND ordinal = nullptr; // 段号（0 为最新）。
    HWND previous = nullptr; // 上一段。
    HWND next = nullptr; // 下一段。
    HWND capture = nullptr; // 开始采集。
    HWND cancel = nullptr; // 停止采集。
    HWND read = nullptr; // 读取已保存流量。
    HWND fullBytes = nullptr; // 查看所选记录完整字节。
    HWND openSample = nullptr; // 在行为分析中打开此采样。
    HWND statusLine = nullptr; // 动作栏旁状态行。
    HWND summary = nullptr; // 结果结论（一行或两行）。
    HWND records = nullptr; // 网络记录表。
    HWND receipt = nullptr; // 详情正文（所选记录或完整结果），附加共享搜索。
    HWND copy = nullptr; // 复制正文。
    HWND exportText = nullptr; // 导出正文。
    HWND find = nullptr; // 搜索正文。
    HWND overlay = nullptr; // 结果区遮罩。
    HWND tooltip = nullptr; // 本页所有动作的悬停释义。
    std::shared_ptr<BehaviorAnalysisWorkspace> workspace; // 当前项目来源；可为空。
    const void* shownCatalog = nullptr; // 已填入采样下拉的项目目录（按指针判断变化）。
    bool catalogShown = false; // 是否已按项目目录填过一次（首次必须填写）。
    std::unique_ptr<Ui::AsyncSnapshotTask<LightNetworkTrafficView>> worker; // 单个本端后台任务。
    std::unique_ptr<Ui::AsyncSnapshotTask<std::wstring>> exporter; // 文本写盘不阻塞 UI。
    std::shared_ptr<std::atomic_bool> cancelled; // 采集器独立取消位。
    std::optional<LightNetworkTrafficView> shown; // 最近一次完成的结果（含记录与完整文本）。
    Operation running = Operation::None; // 当前后台事务种类。
    ULONGLONG captureEndTick = 0; // 采集预计结束的系统时刻（毫秒）。
    std::wstring shownText; // 当前详情正文（复制、导出、搜索共用）。
    std::wstring lastMessage; // 最近一次结果说明，显示在状态行。
    Ui::ParameterStatusKind lastKind = Ui::ParameterStatusKind::Hint; // 最近一次结果的类别。
    bool retiring = false; // 宿主关闭期间拒绝新动作。
};

// 创建原生共享参数、动作和结果结构；失败返回 false，由宿主撤回页面。
bool CreateControls(Page& page);
// 根据客户区和自然表单高度布局，窄窗参数滚动，结果不嵌入第二滚动壳。
void Layout(Page& page);
// 更新真实后台资格与状态行；参数仍允许编辑，不重定向已冻结请求。
void UpdateActions(Page& page);
// 项目目录变化时重填项目路径与采样下拉。
void RefreshCatalog(Page& page);
// 用最近结果重填记录表、结论与正文。
void ShowResult(Page& page);
// 所选记录变化时更新详情正文。
void ShowSelectedRecord(Page& page);

} // namespace Ksword::Features::BehaviorAnalysis::network_traffic_page
