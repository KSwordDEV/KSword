#pragma once

#include "LightExecutionGroupSession.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/ParameterWorkspace.h"
#include <array>
#include <commctrl.h>
#include <memory>
#include <string>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis {
struct BehaviorAnalysisWorkspace;
}

namespace Ksword::Features::BehaviorAnalysis::execution_group_page {

inline constexpr UINT kHashCompleted = WM_APP + 982; // 模块散列后台任务完成消息。
inline constexpr UINT kEvidenceDraft = WM_APP + 981; // 同 UI 线程同步传入证据草稿（纯值，不保留发送方指针）。

// 控件编号：保留既有编号的含义，末尾追加新控件；WM_COMMAND 低 16 位内唯一。
enum : int {
    kPid = 58700, // 选进程控件（站点所在进程）。
    kCreation, // 保留占位（原启动时间输入，已由选进程控件代替）。
    kModule, kRva, kExport, kAddress, kRange, kCondition,
    kIdentify, kAdd, kRemove, kDraft, kAuthorized, kStart, kQuery, kContinueAll,
    kContinueSelected, kStepInto, kStepOver, kStepOut, kCancelStep, kClose,
    kMembers, kPreset, kTextMode, kCopy, kExportText, kText, kStatus, kLoadDraft,
    kPauseAll, kPauseSelected, kAddRange, kImageSha256, kProjectDirectory, kOpenProject, kSaveExecution, kDefinitionId,
    kApiPid, kApiCreation, kApiDuration, kCaptureApi, kMemoryAddress, kMemoryBytes, kReadMemory, kSaveMemory, kAppendMembers, kHoldPeersOnHit,
    kAutoSaveExecution, kSiteMode,
    kModuleBrowse, // 选择模块文件。
    kModuleFromProcess, // 从进程模块列表选。
    kReadHash, // 读取所选模块散列。
    kApiPicker, // API 来源进程选择。
    kColumnA, // 列组 A。
    kColumnB, // 列组 B。
    kStatusLine, // 动作栏旁状态行。
    kHelp, // 参数区折叠说明。
    kUseProject, // 使用当前项目 / 打开项目。
    kDetails // 摘要字段视图。
};

// 右键菜单命令编号；ShowPopupMenuForCommand 直接返回。
enum : UINT {
    kMenuOpenProcess = 58900, // 打开进程详情。
    kMenuNetwork, // 查看网络连接。
    kMenuLocateModule, // 在文件页定位模块。
    kMenuOpenMemory, // 在内存页打开命中地址。
    kMenuCopyPid, // 复制 PID。
    kMenuCopyAddress, // 复制命中地址。
    kMenuUseHitAddress, // 把命中地址填进读取起点。
    kMenuRemoveDraft, // 移除草稿。
    kMenuLoadDraft // 载入草稿到表单。
};

// 站点参数输入：模块路径、RVA、导出名、私有地址、范围、条件、期望散列、断点定义。
enum Field : std::size_t { Module, Rva, Export, Address, Range, Condition, ImageSha256, DefinitionId, FieldCount };

// 进程名与路径缓存（按 PID + 启动时间）；成员表、确认框与详情共用。
struct ProcessLabel {
    std::uint32_t pid = 0; // 进程 ID。
    std::uint64_t creation = 0; // 启动时间（FILETIME）。
    std::wstring name; // 映像名；读不到时为空。
    std::wstring path; // 完整路径；读不到时为空。
};

// 列组：A 进程名/PID/站点/状态，B 进程名/PID/映像路径/最近操作；自定义时两个按钮都不着色。
enum class ColumnPreset { A, B, Custom };

// 页面只保存纯值快照；原生集合、调试 owner 与收尾责任属于会话 worker。
struct Page {
    HWND hwnd = nullptr;
    Ui::ParameterWorkspace parameters;
    std::array<HWND, FieldCount> labels{}, inputs{};
    HWND help = nullptr; // 折叠说明（默认收起）。
    HWND pickerLabel = nullptr, picker = nullptr; // 站点所在进程。
    HWND hint = nullptr, identity = nullptr, identify = nullptr; // hint：一句话说明；identity/identify 保留未显示。
    HWND rangeHint = nullptr, addRange = nullptr;
    HWND addressEcho = nullptr, rangeEcho = nullptr; // 地址与长度回显。
    HWND moduleBrowse = nullptr, moduleFromProcess = nullptr, readHash = nullptr; // 模块选择与散列读取。
    HWND siteModeLabel = nullptr, siteMode = nullptr; // 执行或映像页写。
    HWND projectLabel = nullptr, projectDirectory = nullptr, openProject = nullptr, useProject = nullptr; // 保存位置。
    HWND saveExecution = nullptr; // 保存所选成员的命中记录。
    HWND holdPeersOnHit = nullptr; // 命中后暂停其他成员（启动时锁定）。
    HWND autoSaveExecution = nullptr; // 自动保存（启动时锁定）。
    std::array<HWND, 3> apiLabels{}, apiInputs{}; // API 来源 PID / 启动时间（隐藏，由选进程填写）与时长。
    HWND apiPickerLabel = nullptr, apiPicker = nullptr; // API 来源进程选择。
    HWND captureApi = nullptr;
    std::array<HWND, 2> memoryLabels{}, memoryInputs{}; // 读取起点与长度。
    std::array<HWND, 2> memoryEchoes{}; // 读取起点与长度回显。
    HWND readMemory = nullptr, saveMemory = nullptr;
    HWND draft = nullptr, add = nullptr, remove = nullptr, loadDraft = nullptr, authorized = nullptr; // draft 保留未显示。
    HWND start = nullptr, query = nullptr, continueAll = nullptr, continueSelected = nullptr;
    HWND appendMembers = nullptr;
    HWND pauseAll = nullptr, pauseSelected = nullptr;
    HWND stepInto = nullptr, stepOver = nullptr, stepOut = nullptr, cancelStep = nullptr, close = nullptr;
    HWND members = nullptr, preset = nullptr, textMode = nullptr, copy = nullptr, exportText = nullptr;
    HWND columnA = nullptr, columnB = nullptr; // 紧贴的 A/B 列组按钮。
    HWND details = nullptr; // 摘要字段视图（与技术信息正文二选一显示）。
    HWND text = nullptr, status = nullptr;
    HWND statusLine = nullptr; // 动作栏旁状态行。
    HWND tooltip = nullptr;
    LightExecutionGroupSession session;
    LightExecutionGroupSnapshot shown;
    std::shared_ptr<BehaviorAnalysisWorkspace> workspace; // 当前项目与断点定义来源；可为空。
    std::unique_ptr<Ui::AsyncSnapshotTask<std::wstring>> hashTask; // 后台读取模块散列。
    std::vector<execution_native::ExecutionGroupSite> sites;
    std::vector<Ksword::Evidence::NativeExecutionSiteDraft> evidenceDrafts; // 当前目录的证据来源，不转成控制票据。
    std::vector<ProcessLabel> processLabels; // 进程名与路径缓存。
    std::vector<std::string> definitionIds; // 断点定义下拉每项对应的 UUID（第 0 项为“不使用”）。
    std::array<bool, 11> visibleColumns{true, true, true, true, false, false, false, false, false, false, false};
    ColumnPreset preset_ = ColumnPreset::A; // 当前列组。
    std::vector<int> columns;
    std::vector<std::vector<std::wstring>> displayedRows;
    std::wstring document, error;
    std::wstring summaryText; // 已写入字段视图的摘要文本，无变化不重写。
    HWND errorControl = nullptr; // 最近一次校验失败的输入框，刷新后聚焦。
    const void* shownCatalog = nullptr; // 已填入下拉的项目目录（按指针判断是否换了项目）。
    bool catalogShown = false; // 是否已按项目目录填过一次（首次必须填写）。
    std::uint64_t identityCreation = 0;
    std::uint64_t identityRevision = 0;
    std::uint32_t identityPid = 0;
    bool publishing = false;
    bool retiring = false;
};

bool CreateControls(Page& page);
bool CanContinue(const execution_native::ExecutionGroupMember& member); // 原集合资格加同停点映像写推进限制，不访问目标。
bool CanStep(const execution_native::ExecutionGroupMember& member, execution_native::NativeStepMode mode); // 按写前／写后限制步进模式。
void Layout(Page& page);
void Refresh(Page& page);
void RefreshText(Page& page);
void RefreshDraft(Page& page);
void RebuildColumns(Page& page);
void ApplyColumnPreset(Page& page, ColumnPreset preset);
void HeaderMenu(Page& page, POINT point);
void Command(Page& page, int id);
std::wstring InputText(HWND control);
std::wstring Widen(std::string_view text);
std::wstring SiteText(const execution_native::ExecutionGroupSite& site);
std::wstring GroupStateText(execution_native::ExecutionGroupState state);
std::vector<int> SelectedRows(const Page& page); // 只返回成员行（草稿行不算）。
std::vector<std::size_t> SelectedDraftRows(const Page& page); // 返回所选草稿在 page.sites 中的下标。
LRESULT CALLBACK Navigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data);

// ---- 动作模块（ExecutionGroupPageActions.cpp）----
// 进程名与路径：先查缓存，没有时只读查询一次并缓存（核对启动时间）。
const ProcessLabel& ResolveProcessLabel(Page& page, std::uint32_t pid, std::uint64_t creation);
// “名称 (PID) · 启动于 …”。
std::wstring ProcessIdentityText(Page& page, std::uint32_t pid, std::uint64_t creation);
// 高影响动作确认（启动、追加成员、暂停、继续全部、结束、追加执行范围）；不需要确认时返回 true。
bool ConfirmCommand(Page& page, int id, const LightExecutionGroupRequest& request);
// 成员/草稿行右键菜单。
void ShowRowMenu(Page& page, POINT screenPoint);
// 选择模块文件 / 从进程模块列表选 / 读取所选模块散列。
void BrowseModuleFile(Page& page);
void ChooseModuleFromProcess(Page& page);
void ReadModuleHash(Page& page);
// 用当前项目或打开项目；按工作区状态切换按钮文字。
void UseCurrentProject(Page& page);
void RefreshProjectChoices(Page& page);
// 读取当前断点定义下拉对应的 UUID；选“不使用”时返回空。
std::string SelectedDefinitionId(const Page& page);
// 摘要字段视图：所选成员/草稿的结论与关键字段。
void RefreshSummary(Page& page);
// 动作栏状态行：失败、进行中与下一步需要什么。
void UpdateStatusLine(Page& page);
} // namespace Ksword::Features::BehaviorAnalysis::execution_group_page
