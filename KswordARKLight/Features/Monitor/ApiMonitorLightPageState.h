#pragma once

#include "ApiMonitorLightSession.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/ParameterWorkspace.h"

namespace Ksword::Features::Monitor::api_light {

inline constexpr UINT kCompleted = WM_APP + 1110; // 原单任务槽完成通知。
inline constexpr UINT_PTR kDisplayTimer = 1; // 只读显示刷新，不执行现场查询。
enum ControlId { kPid = 59201, kDuration, kAgent, kR0, kStart, kStop, kClear,
    kImportOptions, kExportOptions, kExportEvents, kSearch, kView, kList, kDetail,
    kStatus, kA, kB, kCopyDetail, kFindDetail, kEditFakeRules, kOptionBase = 59300 };

// 原INI业务字段的原生表单；名称和数据保持原格式，不以UI行号表示业务身份。
struct OptionControl {
    std::wstring key; // 原monitor节中的稳定业务键。
    HWND label = nullptr; // 用户可读的中文用途。
    HWND input = nullptr; // 原布尔值或原业务文本草稿。
    bool boolean = false; // 布尔字段使用原生复选框，其余使用单行输入。
};

// 异步文件操作只交回值；后台不访问任何窗口或用户草稿。
struct FileResult {
    std::map<std::wstring, std::wstring> options; // 导入成功时完整业务字段。
    std::wstring message; // 实际写入或读取结果。
    bool imported = false; // 只有成功的导入可以替换UI草稿。
};

// 参数/执行页：共享滚动正文、固定动作、虚拟结果表和可搜索文本详情。
struct Page {
    HWND hwnd = nullptr; // 真实页面窗口。
    Ui::ParameterWorkspace parameters; // 原生共享参数独立滚动区。
    HWND pid = nullptr, duration = nullptr, agent = nullptr, r0 = nullptr; // 采集对象和显式方式草稿。
    HWND pidLabel = nullptr, durationLabel = nullptr, agentLabel = nullptr; // 参数标签。
    HWND search = nullptr, view = nullptr, detail = nullptr, status = nullptr; // 查询、结果类型、详情和状态。
    HWND tooltip = nullptr; // 文字按钮的悬停释义。
    HWND fakeRules = nullptr; // 原Fake Success七字段编辑入口。
    std::vector<HWND> actions; // 固定生命周期与文件动作。
    std::vector<HWND> detailActions; // 详情复制与搜索，保持原文档身份。
    std::vector<OptionControl> options; // 原选项草稿，不自动覆盖运行请求。
    Ui::VirtualListView list; // 结果表操作条Compact，由显式复制/导出入口承载。
    LightApiMonitorSession session; // 此页唯一采集控制器。
    std::shared_ptr<const LightApiMonitorProjection> shown; // 当前结果对应的不可变采集来源。
    std::unique_ptr<Ui::AsyncSnapshotTask<FileResult>> files; // 单个不可替换文件操作槽。
    std::uint64_t filterRevision = 0; // 筛选配置变更后更新显示投影。
    bool coverage = false, retiring = false; // 实际结果视角和关闭准入。
    bool applyingProjection = false; // 替换窗口期间不把旧选中位置解释为另一原包。
    int preset = 0; // 0/1为A/B，-1为自定义列。
};

// 以下函数均由原生页调用，输入为页面状态，结果直接更新其控件；无第二控制器。
bool CreateControls(Page& page);
void Layout(Page& page);
void Refresh(Page& page);
void Command(Page& page, int id, int code);
void ContextMenu(Page& page, POINT screenPoint);
void SetColumns(Page& page);
void SelectDetail(Page& page);
std::wstring Text(HWND control); // 返回完整输入草稿，不在后台读取HWND。
void Tip(Page& page, HWND control, const wchar_t* text); // 文本参数为静态字面量。
// 原Fake Success字段编辑：确认替换text为原INI串，取消返回false且保留输入。
bool EditFakeRules(HWND owner, std::wstring& text);

} // namespace Ksword::Features::Monitor::api_light
