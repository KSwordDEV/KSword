#pragma once

#include "LightProcessGroupSession.h"
#include "LightNativeControlToolbar.h"
#include "../../Ui/FieldListView.h"
#include "../../Ui/ParameterWorkspace.h"
#include <commctrl.h>
#include <string>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis::process_group_page {

// 仅本页面使用的控件编号；WM_COMMAND 低 16 位内唯一，不定义任何驱动协议。
enum : int {
    kPicker = 58500, // 选进程控件（PID + 启动时间）。
    kAdd, // 加入集合草稿。
    kRemove, // 移除所选草稿。
    kAuthorized, // 明确授权复选框。
    kConfigure, // 启动集合（核对身份，不暂停）。
    kMembers, // 多选成员表。
    kPauseAll, // 暂停全部成员。
    kPauseSelected, // 暂停所选成员。
    kContinueAll, // 继续全部成员。
    kContinueSelected, // 继续所选成员。
    kRefresh, // 刷新状态（只读）。
    kRecover, // 按所选操作记录恢复继续。
    kClose, // 结束集合。
    kHistory, // 操作记录下拉框。
    kDetails, // 字段视图。
    kSummary, // 集合状态摘要。
    kNewCollection, // 准备新集合。
    kProject, // 新项目文件夹草稿。
    kMemoryBase, // 读取起点草稿（十六进制）。
    kMemoryBytes, // 读取长度草稿（十进制）。
    kReadMemory, // 读取内存。
    kSaveMemory, // 保存内存快照。
    kCopyDetails, // 复制详情。
    kExportDetails, // 导出详情。
    kStatusLine, // 动作栏旁状态行。
    kMessageBar, // 页内消息条（会话启动失败等）。
    kRetrySession, // 消息条“重试”。
    kHelp, // 参数区折叠说明。
    kBrowseProject // 选择新项目文件夹。
};

// 右键菜单命令编号；ShowPopupMenuForCommand 直接返回，不经 WM_COMMAND。
enum : UINT {
    kMenuOpenProcess = 58600, // 打开进程详情。
    kMenuNetwork, // 查看网络连接。
    kMenuLocateImage, // 在文件页定位映像。
    kMenuOpenMemory, // 在内存页打开。
    kMenuCopyPid, // 复制 PID。
    kMenuCopyIdentity // 复制进程信息。
};

// 草稿加入时从选进程控件取得的名称与路径；成员表、确认框与详情共用。
struct ProcessLabel {
    group_native::ProcessGroupTarget target; // PID + 启动时间。
    std::wstring name; // 映像名；读不到时为空。
    std::wstring path; // 完整路径；读不到时为空。
};

// 本页草稿、控件及已发布值；不包含原生 owner、writer 或控制句柄。
struct Page {
    HWND hwnd = nullptr; // 页根，唯一 6px 外边距由布局模块负责。
    HWND messageBar = nullptr; // 页顶消息条：后台会话未启动时给出原因与“重试”。
    HWND help = nullptr; // 参数区折叠说明，默认收起。
    HWND pickerLabel = nullptr; // “目标进程”标签。
    HWND picker = nullptr; // 选进程控件，输出 PID + 启动时间。
    HWND authorized = nullptr; // 本轮明确授权复选框。
    HWND addButton = nullptr; // 加入集合草稿。
    HWND removeButton = nullptr; // 移除所选草稿。
    HWND projectLabel = nullptr; // 新项目文件夹标签。
    HWND projectDirectory = nullptr; // 启动前冻结的新项目文件夹。
    HWND browseProject = nullptr; // 选择文件夹。
    HWND memoryBaseLabel = nullptr; // 读取起点标签。
    HWND memoryBase = nullptr; // 读取起点草稿（十六进制）。
    HWND memoryBaseEcho = nullptr; // 读取起点回显。
    HWND memoryBytesLabel = nullptr; // 读取长度标签。
    HWND memoryBytes = nullptr; // 读取长度草稿（十进制）。
    HWND memoryBytesEcho = nullptr; // 读取长度回显。
    HWND configureButton = nullptr; // 会话组：启动集合。
    HWND refresh = nullptr; // 会话组：刷新状态。
    HWND newCollection = nullptr; // 会话组：准备新集合。
    HWND close = nullptr; // 会话组：结束集合。
    HWND pauseAll = nullptr; // 控制组：暂停全部。
    HWND pauseSelected = nullptr; // 控制组：暂停所选。
    HWND continueAll = nullptr; // 控制组：继续全部。
    HWND continueSelected = nullptr; // 控制组：继续所选。
    HWND recover = nullptr; // 控制组：恢复继续。
    HWND readMemory = nullptr; // 证据组：读取内存。
    HWND saveMemory = nullptr; // 证据组：保存快照。
    HWND statusLine = nullptr; // 动作栏旁状态行：不可用原因 / 最近结果。
    HWND summary = nullptr; // 结果区顶部集合状态摘要。
    HWND members = nullptr; // 成员表（多选），结果拥有独立滚动。
    HWND historyLabel = nullptr; // “操作记录”标签。
    HWND history = nullptr; // 操作记录下拉框。
    HWND details = nullptr; // 字段视图：所选成员、操作记录、内存读取与技术信息。
    HWND copyDetails = nullptr; // 复制详情。
    HWND exportDetails = nullptr; // 导出详情。
    HWND tooltip = nullptr; // 本页拥有的悬停提示窗。
    Ui::ParameterWorkspace parameters; // 参数正文唯一滚动责任，动作与结果不随之移动。

    LightProcessGroupSession session; // 本端唯一串行会话，页面只提交值请求。
    DWORD sessionError = ERROR_SUCCESS; // 后台会话启动失败的系统错误码；0 表示已启动。
    std::shared_ptr<LightNativeControlPort> controlPort; // 浮动控制条端口。
    std::shared_ptr<LightNativeControlSource> controlSource; // 页根持有，工具条仅通过弱引用访问原命令入口。
    LightProcessGroupSnapshot shown; // 实际发布的完整控制及归档结果。
    std::vector<group_native::ProcessGroupTarget> draft; // 启动集合前的成员草稿。
    std::vector<group_native::ProcessGroupTarget> rowTargets; // 当前每行绑定的真实实例。
    std::vector<ProcessLabel> labels; // 进程名与路径缓存（按 PID + 启动时间）。
    std::wstring inputError; // 最近一次本地输入或提交失败，显示在状态行。
    std::wstring summaryText; // 已显示的摘要，无变化不重写。
    std::wstring detailText; // 复制与导出共用的完整详情文本（来自字段视图）。
    std::uint64_t shownRevision = UINT64_MAX; // 同一快照不重建成员表和操作记录。
    bool rebuilding = false; // 屏蔽程序重建列表时的同步选择通知。
    bool configured = false; // 已提交启动集合；失败也须结束后再开草稿。
    bool configuring = false; // 已受理启动请求，等待后台结论。
    bool retiring = false; // 页面退出准入，与集合结束分开。
};

// ---- 布局模块（ProcessGroupPageLayout.cpp）----
// 按真实客户区布局参数滚动正文、固定动作和结果区，不执行业务查询。
void Layout(Page& page);
// 创建共享控件及提示；返回 false 时宿主撤回本页，不产生控制副作用。
bool CreateControls(Page& page);

// ---- 业务模块（ProcessGroupPage.cpp）----
// 复制会话快照并投影到控件，不执行原生查询。
void Refresh(Page& page);
// 按当前资格启用/禁用动作，并更新状态行。
void UpdateControls(Page& page);
// 子控件键盘导航：Tab 顺序与按钮回车。
LRESULT CALLBACK Navigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR data);
// 列出当前被选中的成员表行。
std::vector<int> SelectedRows(HWND listView);

// ---- 呈现模块（ProcessGroupPagePresentation.cpp）----
// 集合状态短词，例如“全部成员已停下”。
const wchar_t* GroupStateText(group_native::ProcessGroupState state);
// 成员状态短词，例如“已停下”。
const wchar_t* MemberStateText(group_native::NativeControlStatus status);
// 操作记录动作名：暂停 / 继续 / 恢复继续。
const wchar_t* ActionText(group_native::ProcessGroupAction action);
// 把 ASCII 诊断标识转成宽字符串。
std::wstring Widen(std::string_view text);
// 查找草稿时记下的进程名与路径；找不到返回 nullptr。
const ProcessLabel* FindLabel(const Page& page, const group_native::ProcessGroupTarget& target);
// “名称 (PID) · 启动于 …”；名称未知时写“未知进程”。
std::wstring MemberIdentityText(const Page& page, const group_native::ProcessGroupTarget& target);
// 重建成员表行（进程名 / PID / 状态 / 收尾确认 / 路径），并按身份恢复选中。
void RebuildMembers(Page& page);
// 重建操作记录下拉框，保留当前选择。
void RebuildHistory(Page& page);
// 结果区顶部摘要：先结论，再计数。
std::wstring BuildSummaryText(const Page& page);
// 字段视图分组：所选成员、操作记录、最近操作、内存读取、保存记录与技术信息。
std::vector<Ui::FieldGroup> BuildDetailGroups(const Page& page);
// 把“字段: 值”多行文本拆成字段列表，供内存读取与保存记录显示。
std::vector<Ui::FieldEntry> ParseFieldLines(const std::wstring& text);

// ---- 动作模块（ProcessGroupPageActions.cpp）----
// 启动集合前确认：列出全部草稿成员；用户确认返回 true。
bool ConfirmConfigure(Page& page);
// 暂停 / 继续 / 结束前确认：列出本次作用的全部成员；不需要确认的动作直接返回 true。
bool ConfirmControl(Page& page, LightNativeControlAction action,
    const std::vector<group_native::ProcessGroupTarget>& targets);
// 成员表右键菜单：打开详情、网络连接、定位映像、内存页、复制。
void ShowMemberMenu(Page& page, POINT screenPoint);
// 选择新项目文件夹（系统文件夹对话框），把路径填进输入框。
void BrowseProjectFolder(Page& page);

} // namespace Ksword::Features::BehaviorAnalysis::process_group_page
