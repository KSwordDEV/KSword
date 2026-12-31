#pragma once

// 行为分析“监控与事件”页拆分后的共用骨架：控件编号、页面常量、页面状态结构 Page 及其附属结构，
// 以及跨文件调用的函数声明。各部分实现：
//   BehaviorAnalysisPage.cpp            主流程（读取与发布采样、实时监控、起点表单、节点菜单、窗口过程）
//   BehaviorAnalysisEventFilters.cpp    筛选区（类别、筛选框、来源开关、“监控筛选…”入口）
//   BehaviorAnalysisEventDetails.cpp    详情区（共享详情宿主、详情正文、网络记录导出、地址预填）
//   BehaviorAnalysisRelations.cpp       关系图入口（关系树数据、画布、命中规则分组、断点草稿动作）
//   BehaviorAnalysisViewSwitch.cpp      “监控设置 / 查看采样”两个固定文字的视图入口
//   BehaviorAnalysisActionReasons.cpp   灰显按钮的原因提示与开始按钮旁的状态行
// 全部写在具名命名空间 Ksword::Features::BehaviorAnalysis::AnalysisPage 中；只在单个文件内用的小函数
// 放在各文件自己的匿名命名空间里。

#include "../../Core/Win32Lean.h"
#include "BehaviorAnalysisPage.h"
#include "BehaviorAnalysisButtonTips.h"
#include "NativeLiveSession.h"
#include "ProjectReplay.h"
#include "StoredEvidence.h"
#include "EvidenceTimeline.h"
#include "ApiTransferCandidateTree.h"
#include "RelationshipCanvas.h"
#include "LightNativeControlToolbar.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/AsyncShellIconLoader.h"
#include "../../Ui/DetailLayoutHost.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/MessageBar.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/VirtualListView.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/SandboxEventProjection.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../../shared/usermode/backend/process/ProcessEnumerator.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis::AnalysisPage {

using Ui::Scale; // 本页所有尺寸都按 96 DPI 逻辑值换算成实际像素。
using ks::r3::process::Utf8ToWide; // 归档里的 UTF-8 文字转成控件使用的宽字符。
namespace Rules = Ksword::BehaviorAnalysis::Rules; // 行为规则求值与字段投影的命名空间别名。
using ApiRuleDetails = NativeLiveRuleDetails; // 回放与实时预览共用的行为规则结果。

// ---------------------------------------------------------------------------
// 页面常量
// ---------------------------------------------------------------------------
inline constexpr wchar_t kPageClass[] = L"KswordARKLight.BehaviorAnalysis"; // 页面窗口类名。
inline constexpr UINT kComplete = WM_APP + 936;            // 采样/项目读取的异步完成消息。
inline constexpr UINT kFilterEditComplete = WM_APP + 1115; // 配置写入、导出等单个后台槽的完成消息。
inline constexpr UINT kEventRowsComplete = WM_APP + 1130;  // 实时预览事件行准备完成的消息。
inline constexpr UINT kEventIconComplete = WM_APP + 1131;  // 事件表进程图标异步加载完成的消息。
inline constexpr UINT kDetailAreaChanged = WM_APP + 1132;  // 详情宿主改变了详情位置（展开/收起/换方案），页面需重新布局结果区。
inline constexpr UINT kRefreshReasonTips = WM_APP + 1133;  // 页面显示出来之后再登记灰显原因提示（显示前控件还不可见，提示不会生效）。
inline constexpr UINT_PTR kLiveDisplayTimer = 1;           // 实时监控期间刷新界面的计时器编号。
inline constexpr UINT kLiveDisplayIntervalMs = 400;        // 实时刷新间隔（毫秒）。

// 页面子控件编号；WM_COMMAND 的低 16 位携带这些编号，所以最大值不能超过 0xFFFF。
enum ControlId {
    kOpen = 58301, kRetry, kCategories, kFilter, kTimeline, kRecords, kDetails, kStatus, kEtwOnly,
    kSampleChoice, kReplaySample, kCancelChoice, kApiOnly, kNetworkOnly,
    kViewSettings, kLivePid, kLiveProvider, kReservedLiveArchive, kLiveStart, kLiveStop, kLiveFollow, kCreateProject,
    kLiveApi, kApiPid, kApiSession, kApiCreation, kApiBrowse, kApiPath, kApiSource,
    kTransferCandidates, kApiDuration, kPrepareExecutionAddress, kPrepareExecutionRange, kAutoTransfer,
    kApiExecutable, kApiExecutableBrowse, // 启动程序的路径草稿与选择动作。
    kApiArguments, kApiArgumentText, kApiAdministrator, kApiExplorerParent, kApiHoldAtStart,
    kApiPowerShellCommand,
    kStartPe, kStartProcess, kStartPowerShell, kStartShellcode, kStartThread,
    kProcessRefresh, kShellcode, kWholeProcess, kExistingTid,
    kApiNetworkTraffic,   // 同一采样里的网络流量选项。
    kApiCaptureAgentEtw,  // 同一采样里的 ETW 事件选项。
    kLivePauseAll, kLiveResumeTransfer, // 暂停全部 / 继续全部。
    kMonitorFilters,      // “监控筛选…”：打开三路共用的筛选设置。
    kRelationshipCanvas, kRelationshipFit, kRelationshipActualSize, // 关系图及其缩放按钮。
    kPreviousWindow, kNextWindow, kLatestWindow, // 更早 / 返回 / 最新。
    kMemoryPayload,       // 内存载荷窗口入口。
    kNetworkExportPcap, kNetworkExportJson, // 选中网络记录的导出。
    kMessageBar,          // 最近操作结果消息条。
    kMessageRetryOpen,    // 消息条动作：按同一路径重试打开项目/读取采样。
    kMessageReselect,     // 消息条动作：重新选择项目。
    kShowControlBar,      // “显示控制条”。
    kReadOverlay,         // 读取采样时覆盖事件表的遮罩。
    kCancelRead,          // 遮罩上的“取消读取”。
    kViewSamples,         // 视图入口“查看采样”（与 kViewSettings“监控设置”成对）。
    kDetailFrame,         // 详情宿主托管的“主区域”占位窗口（不可见），用来读出事件表与关系图可用的范围。
    kStartStatus          // 开始按钮旁的参数区状态行（显示灰显原因）。
};
static_assert(kStartStatus <= MAXWORD, "WM_COMMAND carries control IDs in its low word");

// ---------------------------------------------------------------------------
// 页面状态结构
// ---------------------------------------------------------------------------

// RawCoordinate 是一条归档记录的完整物理坐标（来源、段、序号、块、偏移），用于跨刷新找回同一条记录。
struct RawCoordinate {
    RawEvidenceLane lane;    // 记录来源（API / ETW / 网络）。
    std::uint64_t segment;   // 所在段号。
    std::uint64_t sequence;  // 段内记录序号。
    std::uint64_t block;     // 块号。
    std::uint64_t offset;    // 文件偏移。
    bool operator==(const RawCoordinate&) const = default;
};

// BehaviorTreeKey 是关系树里一条命中规则叶子的稳定身份（记录坐标 + 规则来源）。
struct BehaviorTreeKey {
    RawCoordinate coordinate; // 命中的记录坐标。
    std::string ruleId;       // 规则 ID。
    std::string sourceId;     // 规则来源 ID。
    std::string sourceRuleId; // 来源中的原规则 ID。
    bool operator==(const BehaviorTreeKey&) const = default;
};

// ReplayPrefixWatermarks 记录正在跟随的采样各路已尝试读取的上界，避免同一版本重复读取。
struct ReplayPrefixWatermarks {
    std::uint64_t api = 0;     // API 主流已确认段。
    std::uint64_t etw = 0;     // ETW 已发布序号。
    std::uint64_t network = 0; // 网络已发布序号。
    std::uint64_t files = 0;   // 文件已发布序号（独立推进）。
};

// Snapshot 是一次成功读取的采样（或独立段）的只读结果，发布后整体共享，不在界面线程修改。
struct Snapshot : NativeLiveRuleProjection {
    std::wstring path; // 已打开的段或项目清单路径。
    std::optional<ProjectReplayRequest> sample; // 项目回放选择；独立段保持为空。
    SegmentEvidence evidence; // raw 段或独立证据段的本地值快照。
    ReplayCheckpoint checkpoint; // 本次项目重读核对的段范围。
    std::wstring mixedStatus; // 混采来源分别保留状态；表格合并不改变归档坐标。
    std::wstring networkStatus; // 没有已发布网络段也保留真实未发布状态。
    std::uint64_t etwVerifiedOrdinal = 0, networkVerifiedOrdinal = 0; // 各自读侧核验上界，不推进主流检查点。
    bool canceled = false; // 被新请求替换或关闭的网络读取不发布窗口。
    ReplayWindow window; // 本次成功读取使用的每来源排他上界。
    ReplayWindowRows windowRows; // 原行计数，不随表格筛选减少。
    bool windowReadFailed = false; // 翻页时坏尾保留旧结果和成功请求栈。
    std::optional<CallbackReplayBatch> callback; // 非空代表完整核验的批次，可有零条观测。
    bool hasApi = false;
    bool hasNetwork = false; // 窗口中存在已核验的网络流。
    std::wstring classification; // 当前回放窗口的 API 分类与证据覆盖。
    std::shared_ptr<const std::vector<Ui::VirtualListRow>> presentation; // 后台生成的虚拟表行。
    std::shared_ptr<const std::vector<Ui::VirtualListRow>> presentationEnglish; // 兼容保留的另一份行，界面只显示中文行。
};

using LoadResult = std::variant<Snapshot, ProjectReplayCatalog>; // 同一异步任务处理采样读取与项目目录读取。

// LiveEventPresentation 是实时预览一次准备好的显示行。
struct LiveEventPresentation {
    NativeLiveProjection projection; // 原会话提供的证据和规则，默认保存中文显示行。
    std::shared_ptr<const std::vector<Ui::VirtualListRow>> english; // 兼容保留，不再显示。
};

// WindowVisit 是事件表翻页的一次成功请求及当时的选中记录。
struct WindowVisit {
    ReplayWindow window; // 实际成功请求，下一窗口不以序号加减猜测。
    std::optional<RawCoordinate> selection; // 返回该窗口时恢复真实原包坐标。
};

// RawLocateRequest 是“跳到某条窗口外记录所在页”的冻结请求。
struct RawLocateRequest {
    std::wstring path; // 定位发出时的已发布归档路径，不读取目录草稿。
    ProjectReplayRequest sample; // 重试始终使用原sample及描述散列。
    SegmentIdentity scope; // 主流归属；段ordinal不作为跨窗口的采样身份。
    RawCoordinate coordinate; // lane、段、序号、块、偏移必须全部重新找到。
};

// WindowNavigation 是一次翻页或定位请求（成功后才替换页面的翻页栈）。
struct WindowNavigation {
    std::vector<WindowVisit> visits; // 最近到较早的已成功路径，末项是本次待提交窗口。
    bool resumeFollow = false; // 只有显式最近窗口成功才恢复跟随。
    std::optional<RawLocateRequest> locate; // 显式原包定位，未找到时不发布窗口或导航栈。
};

// ObjectDumpDraft 是“导出现场内存范围”窗口的草稿与控件。
struct ObjectDumpDraft {
    HWND hwnd = nullptr, address = nullptr, length = nullptr, backend = nullptr;
    HWND summary = nullptr, status = nullptr, submit = nullptr, close = nullptr;
    std::array<HWND, 3> labels{};
    Ui::ParameterWorkspace parameters;
    Ksword::BehaviorAnalysis::ApiTargetIdentity target;
    Ksword::BehaviorAnalysis::ApiTransferControl::MemberState member;
    ProjectReplayRequest sample;
    std::uint64_t generation = 0;
    std::optional<std::uint64_t> initialAddress; // 打开时预填的起始地址（取自同一进程的选中事件）；没有时为空。
    std::wstring initialAddressLabel;            // 预填地址在事件里的用途，例如“写入起始地址”，写进窗口状态行。
};

// Page 是“监控与事件”页的全部状态；窗口过程在 WM_NCCREATE 中创建、WM_NCDESTROY 中释放。
struct Page {
    struct LaunchDraft {
        bool administrator = false; // 各起点独立保留权限草稿，默认关闭。
        bool explorerParent = false; // 各起点独立保留真实父进程选项。
        bool hold = false; // 各起点独立保留用户挂起选项。
    };
    LaunchDraft peDraft, powerShellDraft; // 切换起点不覆盖另一个模式的选项。
    bool showingPowerShell = false; // 选项控件当前承载哪一份草稿。
    std::array<HWND, 5> startModes{}; // 五种互斥起点，圆形单选；索引按用户设计排列。
    HWND processRefresh = nullptr, shellcode = nullptr, wholeProcess = nullptr, existingTid = nullptr;
    HWND shellcodeLabel = nullptr, tidLabel = nullptr; // 原生表单的可见输入标签。
    std::vector<ks::r3::process::ProcessSnapshotRow> processChoices; // 原进程枚举器后台生成的快照。
    struct ProcessDraft {
        std::wstring text; // 模式独立保留的筛选文字。
        std::optional<Ksword::BehaviorAnalysis::ApiTargetIdentity> identity; // 真正选中的快照实例，不被刷新换绑。
    };
    ProcessDraft attachProcessDraft, shellcodeProcessDraft;
    std::optional<Ksword::BehaviorAnalysis::ApiTargetIdentity> processIdentity; // 当前组合框选择对应的强实例。
    int displayedStartMode = 3; // 既有隐藏source索引；初始PE，切换时保存对应草稿。
    bool updatingProcessChoices = false; // 重建下拉筛选时不递归处理编辑通知。
    bool preparingTarget = false; // 单个原异步槽正在解析冻结目标，不能重复提交。
    HWND targetPopup = nullptr, targetSubmit = nullptr, targetClose = nullptr, targetStatus = nullptr;
    std::uint64_t targetGeneration = 0; // 弹窗仅向打开时的活动采样提交。
    std::string targetSample;
    std::shared_ptr<LightNativeControlSource> targetSource;
    std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ThreadTarget> selectedThreadControl; // 只在明确选择时冻结原owner与强线程。
    std::uint64_t selectedThreadGeneration = 0; // 与Light原采样代次一起失效，不在刷新中自动绑定新owner。
    std::unique_ptr<ObjectDumpDraft> dumpDraft; // 一份显式范围草稿，不创建第二采集/控制器。
    std::uint64_t nextTargetRequest = 0; // 页面内非零单调目标流水，初始TID也占用一次。
    std::shared_ptr<BehaviorAnalysisWorkspace> workspace;
    HWND hwnd = nullptr;
    HWND open = nullptr;
    HWND createProject = nullptr;
    HWND retry = nullptr;
    HWND previousWindow = nullptr, nextWindow = nullptr, latestWindow = nullptr; // 事件表固定文字翻页动作。
    HWND memoryPayload = nullptr;
    HWND networkExportPcap = nullptr; // 当前历史详情对应的单记录PCAP入口。
    HWND networkExportJson = nullptr; // 同条记录JSONL入口，保留全部已存字节与来源。
    HWND viewSettings = nullptr; // 视图入口“监控设置”（固定文字，当前视图以按下状态表示）。
    HWND viewSamples = nullptr;  // 视图入口“查看采样”（固定文字，当前视图以按下状态表示）。
    HWND livePid = nullptr;
    HWND liveProvider = nullptr;
    HWND liveStart = nullptr;
    HWND liveStop = nullptr;
    HWND livePauseAll = nullptr, liveResumeTransfer = nullptr; // 暂停不停止采集，恢复继续本轮自动追踪。
    HWND liveFollow = nullptr;
    HWND liveApi = nullptr, apiPid = nullptr, apiSession = nullptr, apiCreation = nullptr, apiBrowse = nullptr, apiPath = nullptr;
    HWND apiSource = nullptr;
    HWND apiExecutable = nullptr, apiExecutableBrowse = nullptr; // 启动采集独立路径及选择器。
    HWND apiExecutableLabel = nullptr; // 普通EXE可见标签，不要求手填实例身份。
    HWND apiArguments = nullptr, apiArgumentText = nullptr; // PE可选参数及原始命令行草稿。
    HWND apiAdministrator = nullptr, apiExplorerParent = nullptr, apiHoldAtStart = nullptr; // PE/PS独立可选启动语义。
    HWND apiPowerShellLabel = nullptr, apiPowerShellCommand = nullptr; // PowerShell脚本原文，交共享后端编码。
    HWND autoTransfer = nullptr; // 活API采样的调用前接管策略，开始时冻结。
    Ui::ParameterWorkspace apiParameters; // API 参数独立滚动，固定动作和原有结果视口不参与滚动。
    HWND apiSourceLabel = nullptr, apiPidLabel = nullptr, apiCreationLabel = nullptr; // 活采的可见身份标签。
    HWND apiSessionLabel = nullptr, apiPathLabel = nullptr; // 文件来源专用字段，不进入活采请求。
    HWND apiDurationLabel = nullptr; // 活采时限的可见单位与持续语义。
    HWND apiDuration = nullptr; // 用现有下拉输入选择时长，item data保存毫秒值。
    HWND apiNetworkTrafficLabel = nullptr; // 同采样网络来源的可见标签。
    HWND apiNetworkTraffic = nullptr; // 默认关闭；JSONL禁用但保留草稿，不创建网络独立会话。
    HWND apiCaptureAgentEtw = nullptr; // 普通checkbox；运行冻结，JSONL禁用但保留勾选草稿。
    bool apiConfirming = false; // 本轮确认框阻断重入开始，确认不保留到下一轮。
    HWND sampleChoice = nullptr; // 项目目录草稿的原生选择器。
    HWND replaySample = nullptr; // 显式提交所选采样。
    HWND cancelChoice = nullptr; // 只取消目录草稿。
    HWND tooltip = nullptr; // 本页按钮的悬停释义宿主（启用时的说明）。
    DisabledButtonTips buttonTips; // 灰显按钮的原因提示（登记在页面上，按按钮矩形显示）。
    HWND startStatus = nullptr; // 开始按钮旁的参数区状态行，灰显时写明原因。
    HWND categories = nullptr; // 类别筛选栏（时间线提供的图标多选）。
    HWND filter = nullptr; // 共享筛选框（Ui::CreateFilterBar），按文字筛选事件。
    HWND monitorFilters = nullptr; // 共享筛选器窗口的文字入口。
    std::uint64_t apiPostRevision = 0, trafficPostRevision = 0; // 显示规则只在原活动版本变化时重投影。
    std::uint64_t etwPostRevision = 0; // 原ETW配置和Provider/ID屏蔽的显示修订。
    HWND etwOnly = nullptr;
    HWND apiOnly = nullptr; // 来源展示筛选；三者全空时只显示语义命中及对应原始行。
    HWND networkOnly = nullptr; // 限定网络流，和其他已选来源取并集，不控制类别或采集。
    HWND actions = nullptr;
    HWND capability = nullptr;
    HWND projection = nullptr;
    HWND details = nullptr; // 事件详情正文（只读 EDIT，由共享详情宿主托管位置）。
    HWND detailFrame = nullptr; // 详情宿主的“主区域”占位窗口（不可见）；宿主移动它后页面按它的范围摆放结果。
    std::unique_ptr<Ui::DetailLayoutHost> detailHost; // 共享详情宿主：按全局方案把详情放在右侧、下方或独立窗口。
    bool layingOut = false; // 页面自己正在调用详情宿主布局；此时占位窗口移动不再触发重新布局。
    bool detailRelayoutQueued = false; // 已投递一次“详情位置变化”消息，合并连续通知。
    HWND status = nullptr;
    HWND messageBar = nullptr;     // 最近一次操作的结果（失败 > 进行中 > 完成），不再追加到详情末尾。
    HWND showControlBar = nullptr; // “显示控制条”按钮：控制条不再自动弹出，由用户手动打开。
    HWND readOverlay = nullptr;    // 读取采样时覆盖事件表的遮罩，带“取消读取”。
    EvidenceTimeline timeline;
    ApiTransferCandidateTree transferTree; // 关系图的数据模型（隐藏的原树），拥有节点身份与选择。
    RelationshipCanvas relationshipCanvas; // 关系图：原树节点的可拖动缩放投影，是关系的唯一入口。
    HWND relationshipFit = nullptr, relationshipActualSize = nullptr; // 画布右上角的适应窗口 / 100% 按钮。
    HTREEITEM behaviorGroup = nullptr; // 行为组复用同一关系树，不创建额外控件。
    std::vector<BehaviorTreeKey> behaviorCoordinates; // 原包坐标及命中来源共同恢复选择，不借用快照地址。
    LANGID behaviorLanguage = ::GetThreadUILanguage(); // Light 无应用语言管理器，沿用当前线程 UI 语言。
    HWND prepareExecutionAddress = nullptr, prepareExecutionRange = nullptr; // 当前树来源的两种显式草稿动作。
    std::optional<EvidenceRecord> selectedCandidate; // 原包已滚出列表时仍供共享详情读取。
    std::optional<Ksword::Evidence::ApiNativeExecutionCandidate<EvidenceRecord>> selectedExecution; // 只读原生来源，与 API 原行分别保存。
    std::optional<Ksword::Evidence::NativeExecutionHistoryEntry> selectedNativeHistory; // 独立历史选择，不依赖API候选。
    std::optional<Ksword::BehaviorAnalysis::FileArtifact> selectedFile; // 冻结文件证据元数据，详情不读取当前同名文件。
    std::optional<SegmentIdentity> candidateScope; // 独立于目录草稿保留当前候选的采样身份。
    std::optional<ProjectReplayRequest> candidateSample; // 同一路径切换采样时禁止复用旧候选选择。
    std::wstring candidatePath; // 独立段与项目入口的真实读取路径。
    Ui::VirtualListView list;
    std::vector<std::size_t> visibleRecords; // 去重后的可见原记录，时间线和状态计数不把语义行算成新事件。
    std::unique_ptr<Ui::AsyncSnapshotTask<LiveEventPresentation>> eventRowsTask; // 实时八列投影复用只读异步宿主。
    HIMAGELIST eventImages = nullptr; // 图标只绘于进程名单元格，随页面销毁释放。
    std::unique_ptr<Ui::AsyncShellIconLoader> eventIcons; // 路径来自已采资料，不查询现场PID。
    std::unique_ptr<Ui::AsyncSnapshotTask<LoadResult>> task;
    std::unique_ptr<Ui::AsyncSnapshotTask<std::wstring>> filterEdits; // 单个在途原配置写入。
    std::shared_ptr<std::atomic_bool> readCanceled; // 原异步任务的本轮取消值，不引入额外工作线程。
    std::shared_ptr<ProjectReplayReadSession> readSession; // 活动追读的native成功前缀；显式重读创建新会话。
    std::shared_ptr<const Snapshot> snapshot;
    std::shared_ptr<const Snapshot> samplePreview;
    std::optional<ProjectReplayRequest> previewRequest;
    NativeLiveSession live;
    NativeLiveSnapshot liveStatus;
    std::optional<NativeLiveProjection> liveProjection;
    std::shared_ptr<const std::vector<Ui::VirtualListRow>> livePresentationEnglish; // 与liveProjection同次发布的英文行。
    std::optional<std::uint64_t> failedEventRowsGeneration; // 只提示本轮直接实时显示失败，不覆盖采集状态。
    std::wstring requestPath;
    std::optional<ProjectReplayRequest> requestedSample; // 重读保留上次提交的完整请求。
    std::vector<WindowVisit> windowVisits; // 仅随成功发布推进；失败和取消不修改。
    std::optional<WindowNavigation> requestedWindows; // 重试保留失败的冻结窗口请求。
    bool replayWindowPaused = false; // 只暂停归档视图续读，不停止原采集owner。
    bool windowReadError = false; // 翻页失败在固定状态栏提供原位重试提示。
    std::wstring rawLocateStatus; // 显式定位无法提交时说明原因，不冒充读档失败。
    std::optional<ReplayPrefixWatermarks> replayPrefixAttempt; // 当前已打开采样各路已尝试的上界，失败不逐轮重试。
    std::optional<NativeLiveProject> project;
    std::vector<ProjectReplayChoice> choices; // 只在确认前保存目录草稿。
    std::wstring requestStatus = L"新建或打开项目后，可以查看已有采样或开始监控。";
    std::wstring snapshotStatus;
    std::wstring liveInputError;
    std::wstring displayedStatus;
    std::wstring diagnosticStatus; // 详细读档和开发诊断留在原详情，不占主状态栏。
    std::wstring networkExportStatus; // 最近一次网络导出结果，显示在消息条，不属于事件详情。
    std::wstring reportedInputError;   // 已报告到消息条的输入/启动错误，避免每次刷新状态重复弹出。
    std::wstring reportedExportStatus; // 已报告到消息条的网络导出结果。
    std::wstring reportedLocateStatus; // 已报告到消息条的定位失败原因。
    std::wstring failedCatalogPath;    // 最近一次打开/新建失败的路径（新建时为目标文件夹），供“重试”使用。
    bool failedCatalogCreate = false;  // 最近一次项目失败是否“新建项目”。
    bool lastFailureIsCatalog = false; // 最近一次失败是项目打开/新建（true）还是采样读取（false）。
    bool projectEmptyShown = false;    // 读取遮罩当前是否显示“还没有打开项目”空态。
    std::wstring displayedEmpty;
    std::wstring displayedDetails;
    std::optional<std::size_t> selected;
    std::optional<std::size_t> historySelection, previewSelection, liveSelection;
    std::wstring historyFilter, liveFilter; // 两个视图各自保留的筛选文字草稿。
    bool liveView = false;
    bool followLive = true;
    bool liveStopRequested = false;
    bool catalogRefreshPending = false;
    bool retiring = false;
    bool catalogBusy = false;
    bool showNewApiSample = false; // 显式开始后首次提交直接进入同一事件表，不重复创建采集。
    std::optional<std::uint64_t> currentApiView; // 显式返回绑定原controller代次；首段未发布不能显示上轮归档。
    std::uint64_t navigationRevision = 0; // 用户导航后，异步目标准备不能重新取得自动进入视图的意图。
    bool applyingProjection = false;
    int columnProfile = -1;
    RECT graph{}; // 关系图区域（页面客户区坐标），详情更新后只重绘这一块。
};

// ---------------------------------------------------------------------------
// 定义在 BehaviorAnalysisPage.cpp、供拆分文件调用的函数
// ---------------------------------------------------------------------------

// CoordinateOf 返回记录的完整物理坐标。调用：CoordinateOf(row)。
RawCoordinate CoordinateOf(const EvidenceRecord& row);
// RawLocation 返回“raw/段 #序号”形式的记录位置文字（技术信息与稳定键使用）。
std::wstring RawLocation(const EvidenceRecord& row);
// SameLiveReplaySample 判断回放请求是否就是正在进行（或最近一次）的监控采样。
bool SameLiveReplaySample(const ProjectReplayRequest& request, const NativeLiveSnapshot& live);

// ReportResult 在页内消息条显示最近一次操作的结果；失败消息正在显示时普通提示不覆盖它。
// 入参 level：结果级别；text：一行结果（空串忽略）；actionId/actionText：可选动作按钮（0 表示不显示）。
void ReportResult(Page& page, Ui::MessageLevel level, const std::wstring& text, int actionId = 0,
    const std::wstring& actionText = {});
// ResultLevelOf 按关键词把一行状态映射到消息条级别。
Ui::MessageLevel ResultLevelOf(const std::wstring& text);
// TargetIdentityText 返回“PID 1234 · 启动于 …”。
std::wstring TargetIdentityText(std::uint32_t pid, std::uint64_t creation);

// DisplayedArchive 返回当前事件表显示的采样（预览优先）；当前采样视图尚未发布时返回空。
const Snapshot* DisplayedArchive(const Page& page);
// HasCurrentApiSession 判断当前项目里是否有正在进行或最近一次的 API 监控采样。
bool HasCurrentApiSession(const Page& page);
// PayloadSample 返回内存载荷窗口应打开的采样（点击时冻结）；没有可用采样时为空。
std::optional<ProjectReplayRequest> PayloadSample(const Page& page);
// ApiMode 判断“API 采样”复选框是否勾选。
bool ApiMode(const Page& page);
// LiveApiMode 判断当前起点是否为实时 API 管道（附加、启动、合作）。
bool LiveApiMode(const Page& page);
// WindowText 读取控件的完整文字。
std::wstring WindowText(HWND control);
// DisplayedEvidence 返回当前事件表的证据（实时或采样）；没有时为空。
const SegmentEvidence* DisplayedEvidence(const Page& page);
// Checked 判断复选框是否勾选。
bool Checked(HWND button);
// SemanticEventsOnly 判断三个来源开关是否全部未勾选（此时只显示命中规则的事件）。
bool SemanticEventsOnly(const Page& page);
// EventRecordIndex 把事件表的显示行下标换成原记录下标。
std::optional<std::size_t> EventRecordIndex(const Page& page, std::size_t displayIndex);
// EventRecordVisible 判断原记录当前是否在筛选结果里。
bool EventRecordVisible(const Page& page, std::size_t record);
// ActiveApiArchive 判断当前显示的采样是否就是正在进行的 API 监控。
bool ActiveApiArchive(const Page& page);
// DisplayedApiSession 判断页面当前显示的内容能否操作正在进行的监控（实时视图或同一采样）。
bool DisplayedApiSession(const Page& page);
// WideAscii 把 ASCII 文字（ID、协议名）转成宽字符。
std::wstring WideAscii(std::string_view text);
// RecordName 返回事件的一行名称（API 名、ETW 事件、网络摘要等）。
std::wstring RecordName(const EvidenceRecord& row);
// ApiFamilyLabel 返回 API 类别的中文名称。
std::wstring ApiFamilyLabel(std::wstring_view family);
// NarrowApiText 把已核验的 ASCII API 名转成规则求值器使用的窄字符。
std::string NarrowApiText(std::wstring_view text);
// RuleEvidenceOf 把一条归档记录转换成规则引擎使用的证据投影。
Rules::ApiPresetEvidence RuleEvidenceOf(const EvidenceRecord& record);
// OriginalRuleInput 返回非 API 记录（ETW、网络）供规则使用的字段投影；没有时为空。
std::optional<Rules::SandboxEventProjection> OriginalRuleInput(const EvidenceRecord& row);
// OriginalRuleInputText 把规则输入字段格式化成 JSON 文字（技术信息使用）。
std::wstring OriginalRuleInputText(const Rules::SandboxEventProjection& projection);
// SelectedRecord 返回详情区当前对应的事件记录（含表外候选）；没有选择时为空。
const EvidenceRecord* SelectedRecord(const Page& page);
// MakeEdit 创建本页风格的 EDIT 子控件。
HWND MakeEdit(HWND owner, int id, DWORD style);
// AddButtonTip 给子控件登记启用时的悬停释义（挂在 page.tooltip 上）。
void AddButtonTip(HWND tooltip, HWND page, HWND button, const wchar_t* title);

// Layout 重新摆放整页控件。
void Layout(Page& page);
// UpdateStatus 刷新状态行、空态、消息条与翻页等按钮资格。
void UpdateStatus(Page& page);
// UpdateLiveControls 刷新监控相关按钮的可用性与文字。
void UpdateLiveControls(Page& page);
// SelectRecord 选中一条原记录并刷新详情与状态。
void SelectRecord(Page& page, std::size_t index);
// SetListSelection 在事件表里选中（并可滚动到）某条原记录对应的行。
void SetListSelection(Page& page, std::size_t record, bool reveal);
// LocateArchivedRecord 读取窗口外记录所在的那一页并定位它。
void LocateArchivedRecord(Page& page, const EvidenceRecord& row);
// ToggleView 在“监控设置”和“查看采样”两个视图之间切换。
// 入参 refreshStatus：切换后是否立即刷新监控状态；currentApi：是否绑定当前监控采样。
void ToggleView(Page& page, bool refreshStatus = true, bool currentApi = false);
// ReplayLiveApi 回到正在进行或最近一次监控的采样（“返回当前采样”）。
void ReplayLiveApi(Page& page);
// FileContextMenu 关系图节点的右键菜单（文件节点或进程/线程节点）。
// 入参 point：屏幕坐标（-1,-1 表示键盘触发）；selectedInCanvas：节点已由画布选中。
void FileContextMenu(Page& page, POINT point, bool selectedInCanvas = false);
// QuerySelectedThread 在用户明确选中关系图里的线程节点时，向正在进行的监控查询该线程的控制资格。
void QuerySelectedThread(Page& page);

// RuleDetailsForRecord 按记录坐标在快照的规则结果里找到同一行的命中；未匹配时返回空。
// 调用：RuleDetailsForRecord(*archive, record) 或 RuleDetailsForRecord(*page.liveProjection, record)。
template<typename RuleSnapshot>
const ApiRuleDetails* RuleDetailsForRecord(const RuleSnapshot& snapshot, const EvidenceRecord& record)
{
    if (!snapshot.apiRules)
    {
        return nullptr; // 规则加载或求值失败时不伪造空命中。
    }
    const auto& rows = snapshot.evidence.rows; // 规则结果与未经筛选的原始行保持同一索引。
    const auto& details = *snapshot.apiRules; // 当前回放拥有的规则结果快照。
    const auto limit = (std::min)(rows.size(), details.size()); // 防止旧档或失败快照发生越界。
    for (std::size_t index = 0; index < limit; ++index)
    {
        if (CoordinateOf(rows[index]) == CoordinateOf(record) && details[index].lane == record.lane &&
            details[index].segment == record.segmentOrdinal && details[index].sequence == record.sequence)
        {
            return &details[index]; // 坐标匹配后返回同一行的汇总、细分和行为结果。
        }
    }
    return nullptr; // 表外行不在当前规则结果范围时保持未知。
}

// Number 把可选数值格式化成十进制文字，没有值时显示“—”。
template<typename T>
std::wstring Number(std::optional<T> value)
{
    return value ? std::to_wstring(*value) : L"—";
}

} // namespace Ksword::Features::BehaviorAnalysis::AnalysisPage
