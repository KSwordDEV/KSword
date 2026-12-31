#pragma once
#include "TrafficFilterPage.h"
#include "TrafficUiCommon.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/AsyncTask.h"
#include <array>

namespace Ksword::Features::Network::traffic_filter_page {

inline constexpr UINT kIoCompleted = WM_APP + 1032; // 本页导入导出单个后台事务。
enum : int { kGroups = 59701, kAdd, kRemove, kEnabled, kProcesses, kFieldFirst,
    kApply = kFieldFirst + 5, kImport, kExport, kSave, kDetails };

struct IoResult {
    bool success = false; // 读写成功才发布结果。
    bool importing = false; // 导入返回草稿，导出不替换编辑内容。
    std::wstring error; // 精确失败说明。
    std::vector<ks::r3::monitor::TrafficFilterDraft> drafts; // 完整解析且验证的原配置。
};

struct Page {
    HWND hwnd = nullptr; // 独立参数页根。
    std::shared_ptr<TrafficFilterSettings> settings; // 宿主与弹窗共同拥有。
    Ui::ParameterWorkspace workspace; // 参数唯一滚动责任者。
    HWND details = nullptr, groups = nullptr, add = nullptr, remove = nullptr; // 顶部说明入口、组导航与编辑动作。
    HWND enabled = nullptr, processLabel = nullptr, processes = nullptr; // 当前组 PID/name 草稿。
    std::array<HWND, 5> labels{}, fields{}; // 原格式五类条件编辑区。
    HWND apply = nullptr, importFile = nullptr, exportFile = nullptr, save = nullptr; // 顶部固定动作。
    HWND status = nullptr, tooltip = nullptr; // 状态与悬停说明。
    std::unique_ptr<Ui::AsyncSnapshotTask<IoResult>> io; // 文件读写在后台，不阻塞 UI。
    int selected = 0; // 当前正文属于哪个组。
    bool retiring = false; // 关闭期禁止新的文件事务。
};

// 保存当前控件草稿到所属组；失败保留原草稿并显示错误。
bool Store(Page& page);
// 按当前组载入正文、重建组选择文本，不触发应用或采集。
void Load(Page& page);
// 顶部操作按共享布局换行；规则正文独立滚动并使用剩余高度。
void Layout(Page& page);
// 显式查看完整规则说明及当前状态；只读展示，不保存或应用草稿。
void ShowDetails(const Page& page);
// 创建所有文字按钮、字段与 tooltip，返回控件创建结果。
bool CreateControls(Page& page);
// 选择 cfg/json 文件并后台读写；默认路径沿用 config/wireshark.cfg。
void FileOperation(Page& page, bool importing, bool defaultPath = false);
// 导入原默认配置；不存在时保持调用方草稿，不启动来源。
void LoadDefault(Page& page);

} // namespace Ksword::Features::Network::traffic_filter_page
