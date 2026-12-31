#pragma once

// 行为分析“项目”页的共享状态与模块间函数声明。
// 只在项目页的三个源文件之间使用：
//   BehaviorAnalysisWorkspacePages.cpp（窗口过程、命令、表格与详情）
//   ProjectPageLayout.cpp（控件创建、布局、分区标题、消息条与空态）
//   ProjectPageNotes.cpp（采样备注的读取、编辑与保存）
// 不对外导出；对外接口仍是 BehaviorAnalysisPage.h 里的 CreateBehaviorAnalysisProjectPage 等函数。

#include "BehaviorAnalysisPage.h"
#include "ProjectReplay.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/DetailLayoutHost.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/VirtualListView.h"

#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis::project_page {

namespace Project = Ksword::BehaviorAnalysis;

// 控件 ID 与命令 ID。消息条动作、遮罩按钮和右键菜单都复用这些命令 ID，
// 统一走页面 WM_COMMAND(BN_CLICKED) 分支。
enum : int {
    kNew = 58801,      // 新建项目
    kOpen,             // 打开项目
    kReplay,           // 查看采样
    kCapture,          // 开始监控…
    kList,             // 采样表
    kDetails,          // 采样详情正文（DetailLayoutHost 托管的只读 EDIT）
    kSampleStatus,     // 采样动作旁的状态行
    kNoteLabel,        // 备注所属采样说明
    kNoteEditor,       // 备注编辑框
    kSaveNote,         // 保存备注
    kDiscardNote,      // 放弃备注修改
    kReadNotes,        // 重新读取备注
    kEditNote,         // 编辑备注
    kMemoryPayload,    // 内存载荷…
    kSampleDetails,    // 采样详情
    kMessageBar,       // 项目失败消息条
    kOverlay,          // 采样表遮罩（读取中 / 空态）
    kNoteStatus,       // 备注动作旁的状态行
    kProjectSummary,   // 项目分区的当前项目说明
    kRetryProject,     // 消息条动作：重试打开
    kReselectProject,  // 消息条动作：重新选择
    kCopySampleId      // 右键菜单：复制采样 ID
};

// 主页面通知项目页刷新（RefreshBehaviorAnalysisProjectPage 发送）。
inline constexpr UINT kProjectChanged = WM_APP + 1011;
// 备注后台读取/保存完成的回投消息。
inline constexpr UINT kNotesLoaded = WM_APP + 1013;

// NoteDraft 是一份未保存的备注草稿，首次编辑时冻结所属项目、采样与写入基准。
struct NoteDraft {
    std::shared_ptr<const ProjectReplayCatalog> catalog; // 首次编辑时的项目目录（项目路径与修订）。
    ProjectReplayRequest target;                         // 草稿所属采样的完整身份。
    std::string baseline;                                // 首次编辑时已保存的备注原文，用于并发写入检查。
    std::wstring text;                                   // 编辑框里的当前文字（CRLF）。
};

// ProjectNotes 是一次后台读取/保存备注的结果快照。
struct ProjectNotes {
    std::shared_ptr<const ProjectReplayCatalog> catalog; // 本次结果对应的项目目录。
    std::vector<Project::SampleInfo> samples;            // 采样目录（含创建时间 FILETIME）。
    std::vector<Project::SampleNote> notes;              // 每个采样的备注（读成功后缺项补空）。
    std::wstring problem;                                // 失败或部分失败的用户文案；空表示成功。
    bool saved = false;                                  // 本次是否已把草稿写入项目。
};

// SectionTitle 是页面自绘的分区标题（标题文字 + 可选细分隔线）。
struct SectionTitle {
    std::wstring text;    // 标题文字，如“项目”“采样”“备注”。
    RECT rect{};          // 标题行在页面客户区中的位置；空矩形表示不绘制。
    bool divider = true;  // 是否在标题右侧画细分隔线。
};

// OverlayState 记录采样表遮罩当前显示的内容，避免每次刷新都重设导致闪烁。
enum class OverlayState { Hidden, Loading, NoProject, NoSamples };

// ProjectPage 是项目页的全部界面状态；WM_NCCREATE 创建，WM_NCDESTROY 释放。
struct ProjectPage {
    HWND hwnd = nullptr;                // 页面窗口。
    // 项目分区：新建、打开与当前项目说明。
    HWND create = nullptr;              // 新建项目（主动作）。
    HWND open = nullptr;                // 打开项目。
    HWND projectSummary = nullptr;      // 当前项目路径与采样数，或“还没有打开项目”。
    // 采样分区：针对所选采样的动作、开始监控与不可用原因。
    HWND replay = nullptr;              // 查看采样。
    HWND sampleDetails = nullptr;       // 采样详情。
    HWND memoryPayload = nullptr;       // 内存载荷…
    HWND capture = nullptr;             // 开始监控…
    HWND sampleStatus = nullptr;        // 采样动作旁的状态行（灰显原因、最近失败）。
    // 失败消息条与表格遮罩。
    HWND messageBar = nullptr;          // 打开/新建项目失败时显示，带“重试”或“重新选择”。
    HWND overlay = nullptr;             // 采样表上的读取中/空态遮罩。
    OverlayState overlayState = OverlayState::Hidden; // 遮罩当前内容。
    // 采样表与详情。
    Ui::VirtualListView list;                         // 采样表：序号 / 名称 / 时间 / 备注。
    std::unique_ptr<Ui::DetailLayoutHost> detailHost; // 共享详情宿主，按全局方案放右侧/下方/浮动。
    HWND details = nullptr;                           // 采样详情只读正文。
    HWND tooltip = nullptr;                           // 本页悬停释义。
    // 备注分区。
    HWND noteLabel = nullptr;           // 备注属于哪个采样，或草稿所属采样。
    HWND noteEditor = nullptr;          // 备注编辑框。
    HWND editNote = nullptr;            // 编辑备注。
    HWND saveNote = nullptr;            // 保存备注（主动作）。
    HWND discardNote = nullptr;         // 放弃修改。
    HWND readNotes = nullptr;           // 重新读取备注。
    HWND noteStatusLine = nullptr;      // 备注动作旁的状态行。
    // 业务引用与快照。
    std::shared_ptr<BehaviorAnalysisWorkspace> workspace;            // 同一工作区的项目目录与失败信息。
    std::shared_ptr<const ProjectReplayCatalog> shownCatalog;        // 表格当前显示的项目目录。
    std::unique_ptr<Ui::AsyncSnapshotTask<ProjectNotes>> noteTask;   // 唯一的备注读写后台槽。
    std::optional<ProjectNotes> projectNotes;                        // 最近一次成功读到的备注。
    std::optional<NoteDraft> noteDraft;                              // 未保存的备注草稿。
    std::shared_ptr<const ProjectReplayCatalog> requestedNotes;      // 已提交过备注读取的目录，避免重复提交。
    bool settingNote = false;           // 程序写入备注框时为 true，忽略这次 EN_CHANGE。
    bool noteSaveFailed = false;        // 上次保存失败；“保存备注”按钮改为“重试保存”。
    bool noteReadByUser = false;        // 下一次读取由用户点“重新读取备注”发起，完成后报告结果。
    std::wstring noteStatus;            // 备注状态行文字。
    Ui::ParameterStatusKind noteStatusKind = Ui::ParameterStatusKind::Hint; // 备注状态行种类。
    std::wstring sampleMessage;         // 采样动作最近一次失败的文字（切换选择时清空）。
    std::wstring shownDetails;          // 详情正文当前内容，内容不变时不重写控件。
    std::wstring shownFailure;          // 消息条当前（或已被用户关闭的）失败文案。
    std::wstring summaryText;           // 项目说明完整文字（同时作为悬停提示）。
    std::array<SectionTitle, 3> sections; // 项目 / 采样 / 备注三个分区标题。
    bool retiring = false;              // 页面正在被宿主回收，禁止新动作。
};

// ---- BehaviorAnalysisWorkspacePages.cpp ----

// SelectedIndex 返回表格选中行对应的项目目录下标；没有选中返回空。
std::optional<std::size_t> SelectedIndex(const ProjectPage& page);
// PresentProjectRows 按当前目录与备注快照重建表格行。
void PresentProjectRows(ProjectPage& page);
// UpdateSelection 按选中采样刷新动作可用性、灰显原因与详情正文。
void UpdateSelection(ProjectPage& page);
// RefreshProject 发布工作区里的最新项目目录、失败信息与空态。
void RefreshProject(ProjectPage& page);

// ---- ProjectPageLayout.cpp ----

// CreateProjectControls 创建页面全部子控件与悬停释义；任一必需控件失败返回 false。
bool CreateProjectControls(ProjectPage& page);
// LayoutProjectPage 按客户区排布三个分区、表格与详情、备注区。
void LayoutProjectPage(ProjectPage& page);
// PlaceProjectOverlay 把遮罩移到采样表当前所在位置（详情宿主可能改变表格大小）。
void PlaceProjectOverlay(ProjectPage& page);
// PaintProjectSections 在页面 WM_PAINT 中绘制分区标题与细分隔线。
void PaintProjectSections(const ProjectPage& page, HDC dc);
// UpdateProjectSummary 更新项目分区的说明文字与悬停提示。
void UpdateProjectSummary(ProjectPage& page);
// UpdateProjectFailureBar 按工作区失败信息显示或隐藏失败消息条。
void UpdateProjectFailureBar(ProjectPage& page);
// UpdateProjectOverlay 按读取状态和目录内容显示读取中遮罩或空态。
void UpdateProjectOverlay(ProjectPage& page);
// SetControlTip 登记或替换某个控件的悬停提示（文字由提示控件复制保存）。
void SetControlTip(const ProjectPage& page, HWND control, const std::wstring& text);

// ---- ProjectPageNotes.cpp ----

// EditorText 读取编辑框完整文字。
std::wstring EditorText(HWND editor);
// NoteEditorText 把项目里的 LF 备注转换成编辑框使用的 CRLF。
std::wstring NoteEditorText(std::string_view notes);
// NoteRequest 返回目录第 index 行的采样身份；身份校验不通过返回空指针。
const ProjectReplayRequest* NoteRequest(const ProjectPage& page, std::size_t index);
// SelectedNote 返回选中采样已读到的备注；未读到或身份不符返回空指针。
const Project::SampleNote* SelectedNote(const ProjectPage& page);
// FindSampleInfo 在已读到的采样目录里按采样 ID 查找；未读到返回空指针。
const Project::SampleInfo* FindSampleInfo(const ProjectPage& page, const std::string& sampleId);
// UpdateNoteControls 刷新备注框、备注按钮与备注状态行。
void UpdateNoteControls(ProjectPage& page);
// CanEditNote 返回“编辑备注”当前是否可用；不可用时 reason 写原因。
bool CanEditNote(const ProjectPage& page, std::wstring* reason);
// EditNote 进入备注编辑（已有草稿时继续编辑草稿）。
void EditNote(ProjectPage& page, std::optional<std::size_t> index);
// RequestNotes 提交一次备注读取（save=false）或保存（save=true）。
void RequestNotes(ProjectPage& page, bool save);
// HandleNoteEditorChange 处理备注框 EN_CHANGE：建立或更新草稿。
void HandleNoteEditorChange(ProjectPage& page);
// DiscardNoteDraft 放弃未保存的备注草稿并恢复已保存内容。
void DiscardNoteDraft(ProjectPage& page);
// SetNoteStatus 更新备注状态行。
void SetNoteStatus(ProjectPage& page, Ui::ParameterStatusKind kind, const std::wstring& text);

} // namespace Ksword::Features::BehaviorAnalysis::project_page
