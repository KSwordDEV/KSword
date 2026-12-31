#include "BehaviorAnalysisPage.h"
#include "ExecutionGroupPage.h"
#include "DataWatchPage.h"
#include "../../Ui/WorkspaceHost.h"
#include "LightNativeControlToolbar.h"
#include "ApiTransferPresentation.h"
#include "ApiTransferCandidateTree.h"
#include "RelationshipCanvas.h"
#include "NativeExecutionPresentation.h"
#include "../Monitor/MonitorFilterWindow.h"
#include "../Monitor/MonitorFeature.h"
#include "../Monitor/ApiMonitorLightConfig.h"
#include "../Network/TrafficFilterSettingsShared.h"
#include "../Memory/DriverMemoryClient.h"
#include "../ProcessDetail/ProcessDetailPage.h"
#include "../../../shared/usermode/backend/process/ThreadActions.h"
#include "MonitorFilterProjection.h"
#include "MonitorEventMenu.h"

#include "EvidenceTimeline.h"
#include "NativeLiveSession.h"
#include "NetworkReplayPresentation.h"
#include "ProjectReplay.h"
#include "ProjectBreakpointPane.h"
#include "ArchivedMemoryPayloadWindow.h"
#include "StoredEvidence.h"
#include "RecordedProcessNames.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/AsyncShellIconLoader.h"
#include "../../Ui/Controls.h"
#include "../../Ui/ListViewUtil.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/TextFindSupport.h"
#include "../../Ui/Theme.h"
#include "../../Ui/VirtualListView.h"
#include "../../Ui/MenuUtil.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/EntityNavigation.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/SandboxEventProjection.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../../shared/usermode/backend/process/ProcessEnumerator.h"
#include "../../../shared/usermode/backend/process/ProcessNavigationIdentity.h"
#include <cwctype>

#include <commdlg.h>
#include <objbase.h>
#include <windowsx.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <filesystem>
#include <iterator>
#include <limits>
#include <map>
#include <string_view>
#include <utility>
#include <variant>

namespace Ksword::Features::BehaviorAnalysis {
namespace {

constexpr wchar_t kPageClass[] = L"KswordARKLight.BehaviorAnalysis";
constexpr UINT kComplete = WM_APP + 936;
constexpr UINT kFilterEditComplete = WM_APP + 1115; // 原规则文件事务独立于采样回读槽，不修改采集owner。
constexpr UINT kEventRowsComplete = WM_APP + 1130; // 直接实时预览的显示投影完成，不新增采集。
constexpr UINT kEventIconComplete = WM_APP + 1131; // 已采路径的异步外壳图标返回。
constexpr UINT_PTR kLiveDisplayTimer = 1;
constexpr UINT kLiveDisplayIntervalMs = 400;
constexpr LPARAM kBehaviorGroup = -10; // 原关系树的前九个负值由候选、历史和网络根拥有。
constexpr LPARAM kBehaviorLeaf = -1000000; // 独立编码空间，不能与文件-12和来源-13分类根重叠。
enum ControlId {
    kOpen = 58301, kRetry, kCategories, kFilter, kTimeline, kRecords, kDetails, kStatus, kEtwOnly,
    kSampleChoice, kReplaySample, kCancelChoice, kApiOnly, kNetworkOnly,
    kSwitchView, kLivePid, kLiveProvider, kReservedLiveArchive, kLiveStart, kLiveStop, kLiveFollow, kCreateProject,
    kEvidenceFamily, kLocateEvidence, kEvidenceRecord, kLiveApi, kApiPid, kApiSession, kApiCreation, kApiBrowse, kApiPath, kApiSource,
    kTransferCandidates, kApiDuration, kPrepareExecutionAddress, kPrepareExecutionRange, kAutoTransfer,
    kApiExecutable, kApiExecutableBrowse, // 独立EXE草稿和选择动作，不复用JSONL路径。
    kApiArguments, kApiArgumentText, kApiAdministrator, kApiExplorerParent, kApiHoldAtStart,
    kApiPowerShellCommand,
    kStartPe, kStartProcess, kStartPowerShell, kStartShellcode, kStartThread,
    kProcessRefresh, kShellcode, kWholeProcess, kExistingTid,
    kApiNetworkTraffic, // 同采样网络来源草稿，三种实时API来源共用。
    kApiCaptureAgentEtw, // 原参数页的配套ETW草稿，不创建独立页面。
    kLivePauseAll, kLiveResumeTransfer, // 活采原动作栏的控制意图，不直接操作原生owner。
    kMonitorFilters, // 复用三路原配置入口，不创建采集。
    kRelationshipCanvas, kRelationshipFit, kRelationshipActualSize, // 只读关系视口及文字视角入口。
    kPreviousWindow, kNextWindow, kLatestWindow, // 同采样按各来源原序号翻页，不创建采集。
    kMemoryPayload, // 原采样动作区的归档载荷工具，不持有采集owner。
    kNetworkExportPcap, kNetworkExportJson // 现有详情的精确网络原记录导出，不新增页面。
};
static_assert(kNetworkExportJson <= MAXWORD, "WM_COMMAND carries control IDs in its low word");
using Ui::Scale;

using ApiFamilyGroups = std::map<std::wstring, std::vector<std::size_t>>;
using ks::r3::process::Utf8ToWide;
namespace Rules = Ksword::BehaviorAnalysis::Rules;
// 规则分析已取消固定行数上限；显示窗口大小不再约束规则输入的完整范围。

using ApiRuleDetails = NativeLiveRuleDetails; // 回放与活预览共用已有行为结果语义，UI不执行规则。

struct EvidenceGroup {
    std::wstring key;
    std::wstring label;
    std::vector<std::size_t> rows; // 只在拥有这些分组的不可变快照中解释行索引。
};

struct RawCoordinate {
    RawEvidenceLane lane;
    std::uint64_t segment;
    std::uint64_t sequence;
    std::uint64_t block;
    std::uint64_t offset;
    bool operator==(const RawCoordinate&) const = default;
};

struct BehaviorTreeKey {
    RawCoordinate coordinate;
    std::string ruleId;
    std::string sourceId;
    std::string sourceRuleId;
    bool operator==(const BehaviorTreeKey&) const = default;
};

struct ReplayPrefixWatermarks {
    std::uint64_t api = 0;
    std::uint64_t etw = 0;
    std::uint64_t network = 0;
    std::uint64_t files = 0; // 文件lane独立推进，不等待下一包API或ETW。
};

// 三路均来自原活动快照；页面不为探测更新而读取目录或重新解析JSON全文。
ReplayPrefixWatermarks PublishedReplayPrefixes(const NativeLiveSnapshot& live)
{
    return {live.capture.verifiedSegments, live.api ? live.api->etwPublishedOrdinal : 0,
        live.api ? live.api->networkPublishedOrdinal : 0, live.api ? live.api->filePublishedOrdinal : 0};
}

bool SameLiveReplaySample(const ProjectReplayRequest& request, const NativeLiveSnapshot& live)
{
    return live.api && request.manifestPath == live.api->manifestPath &&
        request.projectId == live.capture.projectId && request.sampleId == live.capture.sampleId &&
        request.descriptionHash == live.api->sampleDescriptionHash;
}

RawCoordinate CoordinateOf(const EvidenceRecord& row) {
    return {row.lane, row.segmentOrdinal, row.sequence, row.blockOrdinal, row.offset};
}

std::wstring RawLocation(const EvidenceRecord& row) {
    const auto directory = row.lane == RawEvidenceLane::NetworkTraffic ? L"raw-network/" :
        row.lane == RawEvidenceLane::MixedEtw ? L"raw-etw/" : L"raw/";
    return directory + std::to_wstring(row.segmentOrdinal) + L" #" + std::to_wstring(row.sequence);
}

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
    std::vector<EvidenceGroup> evidenceGroups;
    bool hasApi = false;
    bool hasNetwork = false; // 窗口中存在已核验的网络流。
    std::wstring classification; // 当前回放窗口的 API 分类与证据覆盖。
    std::shared_ptr<const std::vector<Ui::VirtualListRow>> presentation; // 后台生成的虚拟表行。
    std::shared_ptr<const std::vector<Ui::VirtualListRow>> presentationEnglish; // 切换语言只换已准备视图，不重读或重新求值。
};

using LoadResult = std::variant<Snapshot, ProjectReplayCatalog>; // 同一异步任务处理三种打开请求。

struct LiveEventPresentation {
    NativeLiveProjection projection; // 仍由原会话提供的证据和规则，默认保存中文显示行。
    std::shared_ptr<const std::vector<Ui::VirtualListRow>> english; // 换语言仅换冻结投影，不再格式化原包。
};

struct WindowVisit {
    ReplayWindow window; // 实际成功请求，下一窗口不以序号加减猜测。
    std::optional<RawCoordinate> selection; // 返回该窗口时恢复真实原包坐标。
};

struct RawLocateRequest {
    std::wstring path; // 定位发出时的已发布归档路径，不读取目录草稿。
    ProjectReplayRequest sample; // 重试始终使用原sample及描述散列。
    SegmentIdentity scope; // 主流归属；段ordinal不作为跨窗口的采样身份。
    RawCoordinate coordinate; // lane、段、序号、块、偏移必须全部重新找到。
};

struct WindowNavigation {
    std::vector<WindowVisit> visits; // 最近到较早的已成功路径，末项是本次待提交窗口。
    bool resumeFollow = false; // 只有显式最近窗口成功才恢复跟随。
    std::optional<RawLocateRequest> locate; // 显式原包定位，未找到时不发布窗口或导航栈。
};

struct EvidenceDropdown {
    HWND control;
    LRESULT originalSelection;
    bool canceled = false;
};

struct ObjectDumpDraft {
    HWND hwnd = nullptr, address = nullptr, length = nullptr, backend = nullptr;
    HWND summary = nullptr, status = nullptr, submit = nullptr, close = nullptr;
    std::array<HWND, 3> labels{};
    Ui::ParameterWorkspace parameters;
    Ksword::BehaviorAnalysis::ApiTargetIdentity target;
    Ksword::BehaviorAnalysis::ApiTransferControl::MemberState member;
    ProjectReplayRequest sample;
    std::uint64_t generation = 0;
};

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
    HWND switchView = nullptr;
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
    HWND tooltip = nullptr; // 本页新增按钮的原生释义宿主。
    HWND categories = nullptr;
    HWND filterLabel = nullptr;
    HWND filter = nullptr;
    HWND monitorFilters = nullptr; // 共享筛选器窗口的文字入口。
    std::uint64_t apiPostRevision = 0, trafficPostRevision = 0; // 显示规则只在原活动版本变化时重投影。
    std::uint64_t etwPostRevision = 0; // 原ETW配置和Provider/ID屏蔽的显示修订。
    HWND etwOnly = nullptr;
    HWND apiOnly = nullptr; // 来源展示筛选；三者全空时只显示语义命中及对应原始行。
    HWND networkOnly = nullptr; // 限定网络流，和其他已选来源取并集，不控制类别或采集。
    HWND evidenceFamilyLabel = nullptr;
    HWND evidenceFamily = nullptr;
    HWND evidenceRecordLabel = nullptr;
    HWND evidenceRecord = nullptr;
    HWND locateEvidence = nullptr;
    HWND actions = nullptr;
    HWND capability = nullptr;
    HWND projection = nullptr;
    HWND details = nullptr;
    HWND status = nullptr;
    EvidenceTimeline timeline;
    ApiTransferCandidateTree transferTree; // 当前回放的写入与创建来源声明候选。
    RelationshipCanvas relationshipCanvas; // 原树节点的可拖动缩放投影，不拥有第二份对象身份。
    HWND relationshipFit = nullptr, relationshipActualSize = nullptr; // 复用原生文字按钮，不新增图标。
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
    std::optional<std::pair<WPARAM, LPARAM>> deferredRead; // 异步完成消息的任务身份及代次。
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
    std::wstring requestStatus = L"新建或打开工程后，可以查看已有采样或开始新一轮扫描。";
    std::wstring snapshotStatus;
    std::wstring liveInputError;
    std::wstring displayedStatus;
    std::wstring diagnosticStatus; // 详细读档和开发诊断留在原详情，不占主状态栏。
    std::wstring networkExportStatus; // 最近一次网络导出回执自带冻结来源，仅进入固定状态区，不属于证据正文。
    std::wstring displayedEmpty;
    std::wstring displayedDetails;
    std::optional<std::size_t> selected;
    std::optional<std::size_t> historySelection, previewSelection, liveSelection;
    std::optional<SegmentIdentity> evidenceFamilyScope;
    std::optional<ProjectReplayRequest> evidenceFamilySample;
    std::wstring evidenceFamilyPath;
    std::wstring evidenceFamilyChoice; // 分类草稿用稳定类别值保存，不用控件下标。
    std::optional<RawCoordinate> evidenceRecordChoice;
    std::optional<EvidenceDropdown> evidenceDropdown;
    std::wstring historyFilter, liveFilter;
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
    RECT graph{};
};

// 画布已经通过原树完成节点选择；菜单可直接使用该选择与真实鼠标位置。
void FileContextMenu(Page& page, POINT point, bool selectedInCanvas = false);
// 菜单与详情传入冻结的采样和原记录；选择目的地后交既有异步槽，失败保留旧详情。
void ExportNetworkRecord(Page& page, ProjectReplayRequest sample, EvidenceRecord record, bool pcap);

const Snapshot* DisplayedArchive(const Page& page) {
    const auto* archive = page.samplePreview ? page.samplePreview.get() : page.snapshot.get();
    if (page.currentApiView && (*page.currentApiView != page.live.Generation() || !archive || !archive->sample ||
        !SameLiveReplaySample(*archive->sample, page.liveStatus))) return nullptr;
    return archive;
}

// 返回当前/最近采样只取现有controller回执；活动但尚无sample身份时也允许进入等待视图。
bool HasCurrentApiSession(const Page& page) {
    const auto& status = page.liveStatus;
    return status.api && page.project && status.api->manifestPath == page.project->manifestPath &&
        (status.capture.projectId.empty() ? status.active : status.capture.projectId == page.project->projectId) &&
        (status.active || (!status.capture.sampleId.empty() && !status.api->sampleDescriptionHash.empty()));
}

// 点击时冻结实际显示采样；实时设置页只使用原controller已发布的完整身份。
std::optional<ProjectReplayRequest> PayloadSample(const Page& page) {
    if (!page.liveView) {
        const auto* archive = DisplayedArchive(page);
        return archive ? archive->sample : std::nullopt;
    }
    const auto& live = page.liveStatus;
    if (!HasCurrentApiSession(page) || live.capture.projectId.empty() || live.capture.sampleId.empty() ||
        !live.api || live.api->sampleDescriptionHash.empty()) return std::nullopt;
    return ProjectReplayRequest{live.api->manifestPath, live.capture.projectId, live.capture.sampleId, live.api->sampleDescriptionHash};
}

const Snapshot* BrowsableArchive(const Page& page) {
    const auto* archive = page.liveView ? nullptr : DisplayedArchive(page);
    return archive && !archive->evidenceGroups.empty() ? archive : nullptr;
}

constexpr wchar_t kRelationshipCoverage[] = L"证据关系 · 当前回放未核验进程／线程关系及执行链。";

bool ApiMode(const Page& page) { return ::SendMessageW(page.liveApi, BM_GETCHECK, 0, 0) == BST_CHECKED; }
bool CooperativeMode(const Page& page) { return ::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0) == 1; }

// 只解释当前草稿选择；已有结果始终读取本次 worker 回执上的来源标记。
bool AttachmentMode(const Page& page) {
    const auto source = ::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0);
    return source == 2 || source == 5 || source == 6;
}

// 两种活管道都不使用外部文件/session；准入确认仍由各自模式独立处理。
// 第四来源创建本次自有EXE；结果实例只由后台创建句柄发布。
bool LaunchApiMode(const Page& page) {
    const auto source = ::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0);
    return source == 3 || source == 4;
}

// 只有明确选择第五项PowerShell起点时才将命令作为脚本提交。
bool PowerShellLaunchMode(const Page& page) {
    return ::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0) == 4;
}

// 冻结原生编辑控件中的完整文本，不修剪用户的命令行空格。
std::wstring WindowText(HWND control) {
    const int length = ::GetWindowTextLengthW(control);
    if (length <= 0) return {};
    std::wstring value(static_cast<std::size_t>(length) + 1, L'\0');
    value.resize(static_cast<std::size_t>(::GetWindowTextW(control, value.data(), length + 1)));
    return value;
}

bool ReadApiDuration(HWND input, DWORD& milliseconds)
{
    const auto text = WindowText(input); // 可编辑整秒草稿；预设与自定义走同一无损解析。
    if (text == L"持续采集") { milliseconds = 0; return true; }
    if (text.empty() || text.size() > 7 || (text.size() > 1 && text.front() == L'0')) return false;
    std::uint64_t seconds = 0;
    for (const auto character : text) {
        if (character < L'0' || character > L'9') return false;
        seconds = seconds * 10 + static_cast<unsigned>(character - L'0');
    }
    if (seconds > MAXDWORD / 1000) return false;
    milliseconds = static_cast<DWORD>(seconds * 1000);
    return true;
}

bool LiveApiMode(const Page& page) {
    return CooperativeMode(page) || AttachmentMode(page) || LaunchApiMode(page);
}

const SegmentEvidence* DisplayedEvidence(const Page& page) {
    if (page.liveView) return !ApiMode(page) && page.liveProjection ? &page.liveProjection->evidence : nullptr;
    const auto* archive = DisplayedArchive(page);
    return archive ? &archive->evidence : nullptr;
}

bool Checked(HWND button) { return ::SendMessageW(button, BM_GETCHECK, 0, 0) == BST_CHECKED; }

// 从三枚来源复选框判定当前是否为仅语义视图；不读取采集设置或类别开关。
bool SemanticEventsOnly(const Page& page)
{
    return !Checked(page.apiOnly) && !Checked(page.etwOnly) && !Checked(page.networkOnly);
}

// 输入显示快照下标，返回itemData绑定的原行；语义行和普通行不会各自成为取证对象。
std::optional<std::size_t> EventRecordIndex(const Page& page, std::size_t displayIndex)
{
    const auto* evidence = DisplayedEvidence(page);
    if (!evidence || displayIndex >= page.list.rows().size())
    {
        return std::nullopt;
    }
    const auto index = page.list.rows()[displayIndex].itemData; // 发布时固定的原行下标。
    if (index < 0 || static_cast<std::size_t>(index) >= evidence->rows.size())
    {
        return std::nullopt;
    }
    return static_cast<std::size_t>(index);
}

// 可见性与计数始终使用去重原行，不能用显示行下标推断原包是否仍在窗口内。
bool EventRecordVisible(const Page& page, std::size_t record)
{
    return std::find(page.visibleRecords.begin(), page.visibleRecords.end(), record) != page.visibleRecords.end();
}

bool ActiveApiArchive(const Page& page) {
    const auto* archive = DisplayedArchive(page);
    return page.workspace && !page.liveView && page.liveStatus.active &&
        ((archive && archive->sample && SameLiveReplaySample(*archive->sample, page.liveStatus)) ||
            (page.currentApiView == page.live.Generation() && HasCurrentApiSession(page)));
}

// 显式实时页沿本轮owner操作；历史结果页只接受已有完整sample helper核验的同采样归档前缀。
bool DisplayedApiSession(const Page& page) {
    const auto* archive = DisplayedArchive(page); // 点击回读原worker当前状态，不依赖上轮计时器缓存。
    return !page.retiring && (page.liveView || (archive && archive->sample &&
        SameLiveReplaySample(*archive->sample, page.live.ReadStatus())));
}

std::wstring WideAscii(std::string_view text) { return { text.begin(), text.end() }; }

// 将已验证目录的 UTF-8 采样名转成供 Win32 控件使用的文本。
std::wstring WideTitle(const std::string& text) {
    const int length = static_cast<int>(text.size()); // 项目层已限制标题字节数。
    const int chars = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), length, nullptr, 0);
    if (chars <= 0) return {};
    std::wstring result(static_cast<std::size_t>(chars), L'\0'); // 原样保留 Unicode 名称。
    ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), length, result.data(), chars);
    return result;
}

template<typename T>
std::wstring Number(std::optional<T> value) { return value ? std::to_wstring(*value) : L"—"; }

std::wstring RecordName(const EvidenceRecord& row) {
    if (row.callback) return L"线程创建回调 · 源序号 " + std::to_wstring(row.callback->sourceSequence);
    if (row.network) {
        return NetworkReplaySummary(*row.network);
    }
    if (!row.apiName.empty()) return row.apiName + L"()"; // 普通调用与分类线索都保留原API身份。
    // ETW 源描述符独立于 CanonicalEvent 种类，沿用原记录序号定位。
    if (row.etw) {
        return L"ETW 事件 " + std::to_wstring(row.etw->eventId) + L" / v" + std::to_wstring(row.etw->version);
    }
    if (row.eventOrdinal) return L"事件 #" + std::to_wstring(*row.eventOrdinal) + L" · 种类 " +
        std::to_wstring(row.eventKind) + L" · 类别 " + std::to_wstring(row.category);
    if (row.type == 3 && row.schemaVersion == 1) return L"原始记录 #" + std::to_wstring(row.sequence);
    return L"不透明记录 #" + std::to_wstring(row.sequence) + L" · 类型 " + std::to_wstring(row.type);
}

std::wstring ApiFamilyLabel(std::wstring_view family) {
    if (family == L"callback-entry")
    {
        const bool chinese = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE; // 内部AACB1观察不冒充注册API导出。
        return chinese ? L"回调进入前观察（AACB1）" : L"Callback pre-entry observation (AACB1)";
    }
    if (family == L"memory-write") return L"内存写入";
    if (family == L"thread-create") return L"线程创建";
    if (family == L"apc-queue") return L"APC 入队";
    if (family == L"thread-context") return L"线程上下文";
    if (family == L"context-restore-request")
    {
        const bool chinese = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE; // 仅新增AACR1类别标签，不改旧标签。
        return chinese ? L"上下文恢复请求（AACR1）" : L"Context restore request (AACR1)";
    }
    // 恢复请求与实际执行分别呈现，零旧挂起计数不显示为失败。
    if (family == L"thread-resume")
    {
        return L"线程恢复请求";
    }
    if (family == L"section-map") return L"节映射";
    // 生命周期分类沿用现有详情分组，不由调用成功推断内容或执行。
    if (family == L"memory-allocation")
    {
        return L"内存分配";
    }
    if (family == L"memory-protection")
    {
        return L"内存保护变更";
    }
    if (family == L"memory-free-request")
    {
        return L"内存释放请求";
    }
    if (family == L"memory-unmap-request")
    {
        return L"解除映射请求"; // 独立分类，不使用Free或保护变更标签。
    }
    // 新类别沿用原分类展示入口，名称不宣称执行、连接或持久化已生效。
    const std::pair<std::wstring_view, std::wstring_view> labels[] = {
        {L"registry-query", L"注册表查询"},
        {L"registry-write", L"注册表值写入"},
        {L"process-enumeration", L"进程枚举"},
        {L"module-query", L"模块查询"},
        {L"system-query", L"系统信息查询"},
        {L"process-start", L"进程创建请求"},
        {L"file-open", L"文件句柄打开"},
        {L"file-copy", L"文件复制"},
        {L"file-write", L"文件写入"},
        {L"service-control", L"服务管理调用"},
        {L"network-name-query", L"名称解析调用"},
        {L"network-session", L"网络会话句柄"},
        {L"network-request", L"HTTP 请求调用"},
        {L"process-query", L"进程信息查询"},
    }; // 已核验分类键与用户可见名称的固定映射，不改变现有页面结构。
    for (const auto& [key, label] : labels)
    {
        if (family == key)
        {
            return std::wstring(label);
        }
    }
    return std::wstring(family);
}

std::wstring ClassificationSummary(const ApiFamilyGroups& families, std::uint64_t verifiedApiClues) {
    if (families.empty()) return L"敏感 API 分类：此预览窗口无已核验线索。";
    std::wstring summary = L"敏感 API 分类（当前预览窗口）：";
    std::size_t shown = 0;
    for (const auto& [family, rows] : families) {
        if (shown) summary += L" / ";
        summary += ApiFamilyLabel(family) + L" " + std::to_wstring(rows.size());
        shown += rows.size();
    }
    if (verifiedApiClues > shown) summary += L" · 已核验线索共 " + std::to_wstring(verifiedApiClues) + L" 条";
    return summary;
}

// API 名和分类来自已核验的 ASCII 目录，转换只用于共享求值器的输入。
std::string NarrowApiText(std::wstring_view text) {
    std::string ascii;
    ascii.reserve(text.size());
    for (const auto character : text) {
        ascii.push_back(static_cast<char>(character));
    }
    return ascii;
}

// 把一条已核验归档记录转换为规则引擎唯一认可的证据投影，不读取当前系统状态。
Rules::ApiPresetEvidence RuleEvidenceOf(const EvidenceRecord& record)
{
    Rules::ApiPresetEvidence evidence; // 当前归档行拥有的规则输入集合。
    evidence.actorPid = record.headerPid.value_or(0); // 仅保留原包报头 PID，零表示原包没有提供。
    evidence.injection = record.apiTransfer; // 写入事实经与CLI相同的规则入口，不从传播候选反推。
    evidence.injectionOutcome = record.apiTransferOutcome;
    evidence.writeMapping = record.apiWriteMapping;
    evidence.memory = record.apiMemoryLifecycle; // 复制 AAIM1 的有效位与请求/返回字段。
    evidence.apc = record.apiApc; // 复制 AAAP1 的线程、例程和目标身份字段。
    evidence.apcOutcome = record.apcOutcome; // 保留原始入队结果，不把请求当成执行结果。
    evidence.context = record.apiContext; // 复制 AACT1 的上下文请求字段。
    evidence.contextOutcome = record.contextOutcome; // 保留原始上下文调用结果。
    evidence.resume = record.apiThreadResume; // AATR1 原恢复前读取值；没有原生匹配也进入全部预置规则入口。
    evidence.resumeOutcome = record.threadResumeOutcome; // 原挂起计数与精确恢复结果，不借用 legacy 或 SetContext 字段。
    evidence.nativeProcessCreate = record.apiNativeProcessCreate; // 真实历史与规则详情沿正式ANPC1投影。
    evidence.map = record.apiSectionMap; // 复制原AASM1或AASM2公共投影；完整V2同时保留在下项。
    evidence.mapReturn = record.apiSectionMapReturn; // AASM2原值与Qt同路径进入共享规则投影。
    evidence.mapPacket = record.apiSectionMapPacket;
    evidence.mapOutcome = record.sectionMapOutcome; // 保留原始映射调用结果。
    evidence.behavior = record.behaviorObservation; // 复制普通强类型返回及严格解码参数。
    evidence.sandbox = record.sandboxObservation; // 保留原包业务准入与details完整性。
    evidence.stack = record.stackObservation; // 同次栈预算进入与CLI相同的条件字段投影。
    evidence.stackNames = record.stackNames;
    return evidence;
}

// 输入已核验原行，返回拥有型非API规则字段；详情与后台求值复用，不重新读取TDH或网络正文。
std::optional<Rules::SandboxEventProjection> OriginalRuleInput(const EvidenceRecord& row)
{
    if (row.network)
    {
        return Rules::ProjectSandboxNetworkEvent(row.network->flow.observation, row.network->flow.capture);
    }
    if (row.etwFilterEvent)
    {
        if (row.processStartMaterial)
        {
            return Rules::ProjectSandboxCorrelatedProcessStartEvent(*row.etwFilterEvent,
                *row.processStartMaterial); // 只用正式历史读侧的同条双引用材料，缺命令行不补造。
        }
        return Rules::ProjectSandboxEtwEvent(*row.etwFilterEvent);
    }
    return {};
}

// 输入同包投影并返回完整输入文档，保留字段quality；Unknown字段不伪装为Known空串。
std::wstring OriginalRuleInputText(const Rules::SandboxEventProjection& projection)
{
    using V = Ksword::Evidence::JsonValue;
    const auto event = projection.View(); // 借用值只在拥有型投影存活期间格式化。
    Ksword::Evidence::JsonObject fields; // 详情搜索、复制和导出共用的原字段文档。
    const auto add = [&](std::string name, std::string_view value, Rules::Quality quality)
    {
        fields.emplace_back(std::move(name), V::makeObject({{"value", V::makeString(std::string(value))},
            {"quality", V::makeUInt(static_cast<std::uint64_t>(quality))}}));
    };
    add("eventType", event.eventType, event.eventTypeQuality);
    add("path", event.path, event.pathQuality);
    add("commandLine", event.commandLine, event.commandLineQuality);
    add("processName", event.processName, event.processNameQuality);
    add("source", event.source, event.sourceQuality);
    // Data仅使用原投影已经提供的键；缺失键继续由引擎判定Unknown。
    for (const auto& field : event.fields)
    {
        add("data." + std::string(field.name), field.value, field.quality);
    }
    if (!projection.sourceEvidence.isNull())
    {
        fields.emplace_back("sourceEvidence", projection.sourceEvidence); // 既有JSON详情保留两侧真实坐标与独立代次。
    }
    return Utf8ToWide(Ksword::Evidence::WriteJson(V::makeObject(std::move(fields)), 2));
}

// 在项目或独立归档回放后台用同一份规则库处理已核验窗口，写入快照中的规则回执和加载诊断。
void EvaluateReplayApiRules(Snapshot& snapshot) {
    const auto database = Rules::LoadApiPresetDatabase(); // 两种配置均使用这次读取的版本。
    if (!database.error.empty()) {
        snapshot.ruleConfigError = Utf8ToWide(database.error);
        return;
    }
    snapshot.rulePresetSet = Utf8ToWide(database.presetSet);
    snapshot.ruleSourceSha256 = Utf8ToWide(database.sourceSha256);
    const auto& evidence = snapshot.evidence; // 归档仍归快照所有，规则失败不影响浏览。
    struct InputText {
        std::size_t rowIndex; // 线索在当前快照中的原始行索引。
        std::string api; // 精确导出名，供求值器同步借用。
        std::string family; // 已核验的 API 分类。
    };
    std::vector<InputText> input; // 为两个预置调用持有字符串和原始行关联。
    input.reserve(evidence.rows.size());
    std::vector<Rules::ArchivedApiObservation> observations; // 保留实际归档顺序与两种序号。
    observations.reserve(evidence.rows.size());
    for (std::size_t index = 0; index < evidence.rows.size(); ++index) {
        const auto& row = evidence.rows[index]; // 已提交检查点或已核验导入尾记中的一条记录。
        if (row.apiClue.empty()) {
            continue;
        }
        const auto& text = input.emplace_back(InputText{index, NarrowApiText(row.apiClue), NarrowApiText(row.apiFamily)});
        const auto& outcome = row.memoryWriteReturn; // 同一归档行的显式内存写入返回值。
        observations.push_back({row.sequence, row.apiSourceSequence, text.api, text.family,
            outcome ? std::optional{Rules::ArchivedApiMemoryWriteReturn{outcome->returned, outcome->statusCode}} : std::nullopt,
            RuleEvidenceOf(row)}); // 只传递已核验原包的拥有型值，不读取预览或活状态。
    }

    // 项目和独立段均已由原读取器核验；翻窗后的原序号不一定是全段最后一页。
    const auto analyze = [&](Rules::ApiPresetProfile profile) {
        return Rules::AnalyzeVerifiedApiPresetPage(database, observations, evidence.apiClues, profile);
    };
    auto grouped = analyze(Rules::ApiPresetProfile::Grouped); // 汇总规则与 Qt/CLI 使用同一份配置。
    auto byCategory = analyze(Rules::ApiPresetProfile::ByCategory); // 细分规则保留原始归档坐标。
    if (grouped.error != Rules::ApiPresetError::None || byCategory.error != Rules::ApiPresetError::None ||
        grouped.matches.size() != input.size() || byCategory.matches.size() != input.size()) {
        return;
    }

    // 两种配置都要与同一条原始坐标相符，再把拥有型文本移入快照。
    std::vector<ApiRuleDetails> details(evidence.rows.size()); // 索引与快照的未筛选原始行一致。
    for (std::size_t index = 0; index < input.size(); ++index) {
        const auto& observation = observations[index]; // 当前回放输入的两套序号。
        auto& group = grouped.matches[index]; // 实际汇总规则和原包坐标。
        auto& category = byCategory.matches[index]; // 实际细分规则和原包坐标。
        if (group.rawSequence != observation.rawSequence || group.sourceSequence != observation.sourceSequence ||
            category.rawSequence != observation.rawSequence || category.sourceSequence != observation.sourceSequence) {
            return;
        }
        // 新列表保留自有及沙箱全部命中；只有旧结果的列表为空时兼容首条behavior。
        if (category.behaviors.empty() && category.behavior)
        {
            category.behaviors.push_back(std::move(*category.behavior));
        }
        const auto& row = evidence.rows[input[index].rowIndex]; // 保存与规则输入相同的真实通道坐标。
        details[input[index].rowIndex] = {std::move(group.ruleId), std::move(category.ruleId), std::move(category.behaviors),
            std::move(category.diagnostics), row.lane, row.segmentOrdinal, row.sequence};
    }
    // 非API行只复用同包的拥有型ETW字段或网络元数据，不重跑TDH、不从preview解析业务语义。
    for (std::size_t index = 0; index < evidence.rows.size(); ++index)
    {
        const auto& row = evidence.rows[index];
        if (!row.apiName.empty())
        {
            continue;
        }
        const auto projection = OriginalRuleInput(row); // 与选中详情使用同一套同包字段。
        if (!projection)
        {
            continue;
        }
        auto result = Rules::AnalyzeSandboxOriginalEvent(database, projection->View());
        details[index] = {{}, {}, std::move(result.behaviors), std::move(result.diagnostics),
            row.lane, row.segmentOrdinal, row.sequence};
    }
    snapshot.apiRules = std::move(details);
}

// 根据冻结采样请求启用项目检查点核验。
Snapshot Load(const std::wstring& path, const std::optional<ProjectReplayRequest>& sample,
    ProjectReplayMode mode = ProjectReplayMode::Explicit, const std::function<bool()>& isCanceled = {},
    const ReplayWindow& window = {}, const std::shared_ptr<ProjectReplayReadSession>& readSession = {}) {
    Snapshot snapshot; // 只有完成后台工作后才由 UI 决定是否发布。
    snapshot.path = path;
    snapshot.sample = sample;
    snapshot.window = window;
    if (sample) {
        auto replay = ReadProjectReplay(*sample, mode, isCanceled, window, readSession);
        snapshot.windowRows = replay.windowRows;
        snapshot.windowReadFailed = replay.windowReadFailed;
        if ((isCanceled && isCanceled()) || (replay.network && replay.network->canceled))
        {
            snapshot.canceled = true;
            return snapshot;
        }
        snapshot.mixedStatus = DescribeMixedReplay(replay);
        if (replay.network)
        {
            snapshot.networkStatus = DescribeNetworkReplay(*replay.network);
            snapshot.networkVerifiedOrdinal = replay.network->checkpoint.ordinal;
        }
        snapshot.evidence = std::move(replay.raw);
        snapshot.checkpoint = std::move(replay.checkpoint);
        snapshot.callback = std::move(replay.callback);
        if (replay.mixedEtw) {
            snapshot.etwVerifiedOrdinal = replay.mixedEtw->checkpoint.lastVerifiedOrdinal;
            // 各流保留自己的有界窗口和归档顺序，不据此推断跨来源的时间顺序。
            auto& etw = replay.mixedEtw->raw;
            if (!snapshot.evidence.identity) snapshot.evidence.identity = std::move(etw.identity);
            auto& combined = snapshot.evidence.rows;
            combined.reserve(combined.size() + etw.rows.size());
            combined.insert(combined.end(), std::make_move_iterator(etw.rows.begin()), std::make_move_iterator(etw.rows.end()));
        }
        if (replay.network && replay.network->checkpoint.ordinal)
        {
            // 三路各保留自己的有界窗口，按来源拼接；不重新裁剪成一个互相挤占的时间窗口。
            if (!snapshot.evidence.identity)
            {
                snapshot.evidence.identity = SegmentIdentity{sample->projectId, sample->sampleId,
                    static_cast<std::uint32_t>(ks::cli::behavior_analysis::archive::StreamKind::Raw), 1};
            }
            auto& combined = snapshot.evidence.rows;
            combined.reserve(combined.size() + replay.network->records.size());
            for (auto& source : replay.network->records)
            {
                EvidenceRecord row;
                row.lane = RawEvidenceLane::NetworkTraffic;
                row.segmentOrdinal = source.segmentOrdinal;
                row.sequence = source.flow.recordSequence;
                row.offset = source.flow.recordOffset;
                row.type = 3;
                row.schemaVersion = 1;
                row.receiveQpc = source.flow.observation.receiveQpc;
                row.network = std::move(source); // 原内联字节偏移、来源绑定和预览均保留在同一拥有型值中。
                combined.push_back(std::move(row));
            }
        }
    } else {
        snapshot.evidence = OpenStoredEvidence(path, StoredReadMode::KeepLatest,
            window.Before(RawEvidenceLane::Primary), isCanceled); // 独立段复用整段核验及同一排他上界。
        snapshot.windowRows.eligible[0] = snapshot.evidence.eligibleRows;
        snapshot.windowReadFailed = !snapshot.evidence.diagnostic.empty(); // 坏段不能替换已发布窗口。
        snapshot.canceled = isCanceled && isCanceled();
        if (snapshot.canceled)
        {
            return snapshot;
        }
    }

    // 合并三路和原生历史后才共享名称，候选窗口外资料仍按同采样PID＋创建代次匹配。
    const RecordedProcessNames processNames(snapshot.evidence); // 后台值索引，不读取当前PID或目标文件。
    processNames.apply(snapshot.evidence);
    // 保持单段与项目回放的行结构一致，现有筛选、时间线及详情共享它。
    auto rows = std::make_shared<std::vector<Ui::VirtualListRow>>(); // 表格的后台值数据。
    rows->reserve(snapshot.evidence.rows.size());
    ApiFamilyGroups apiFamilies;
    EvidenceGroup etw{L"source.etw", L"来源上下文 · ETW", {}};
    EvidenceGroup network{L"source.network", L"来源上下文 · 网络", {}};
    EvidenceGroup callback{L"source.kswordark.callback", L"来源上下文 · KSword 回调", {}};
    using ks::cli::behavior_analysis::archive::StreamKind;
    const bool isRaw = snapshot.evidence.identity &&
        snapshot.evidence.identity->streamKind == static_cast<std::uint32_t>(StreamKind::Raw);
    for (const auto& record : snapshot.evidence.rows) {
        if (record.segmentOrdinal) {
            // API 归档可来自 Records 流；不能用 Raw 流判断挡住合作 API 的规则回放。
            if (!record.apiClue.empty() && !record.apiFamily.empty()) {
                apiFamilies[record.apiFamily].push_back(rows->size());
            } else if (isRaw && record.etw) {
                etw.rows.push_back(rows->size());
            } else if ((isRaw || record.lane == RawEvidenceLane::NetworkTraffic) && record.network) {
                network.rows.push_back(rows->size());
            } else if (isRaw && record.callback) {
                callback.rows.push_back(rows->size());
            }
        }
        snapshot.hasNetwork |= record.network.has_value();
        snapshot.hasApi |= !record.apiName.empty(); // 来源开关不由是否命中分类器决定。
        Ui::VirtualListRow row;
        row.stableKey = RawLocation(record); // 搜索、视口锚点与选择均包含真实目录，不以跨源序号碰撞。
        row.itemData = static_cast<LPARAM>(rows->size());
        const auto pid = record.callback ? std::to_wstring(record.callback->targetPid) :
            record.network ? std::to_wstring(record.network->flow.observation.processId) : Number(record.headerPid);
        const auto tid = record.callback ? std::to_wstring(record.callback->targetTid) : Number(record.headerTid);
        auto source = !record.apiFamily.empty() ? ApiFamilyLabel(record.apiFamily) + L" · " + record.apiFamily :
                !record.apiName.empty() ? record.apiModule :
                record.callback ? WideAscii(Ksword::BehaviorAnalysis::kProjectCallbackSourceId) :
                record.network ? L"网络 · " + WideAscii(record.network->source.sourceId) :
                record.etw ? WideAscii(record.etw->providerId) : snapshot.mixedStatus.empty() ? Number(record.sourceDictionaryId) :
                record.lane == RawEvidenceLane::MixedEtw ? std::wstring(L"ETW · 归档记录") : std::wstring(L"被动 API · 归档记录");
        const auto* image = MonitorRecordedImage(record); // 网络、ETW报头和API各自保留强身份边界。
        const auto processName = RecordedSourceName(record); // 同条弱payload可展示，但不能赋予创建代次。
        const auto processPath = image ? Utf8ToWide(image->imagePath) : std::wstring{}; // 路径参与既有全文筛选。
        row.cells = { EvidenceTimeText(record), pid, tid, processName.empty() ? L"—" : processName,
            RecordName(record), std::move(source), std::to_wstring(record.sequence),
            record.apiModule, record.apiDetailText, record.apiResultText, processPath };
        // 保留现有可见列；整行复制包含路径，详情正文提供同源名称/路径的复制导出。
        rows->push_back(std::move(row));
    }
    snapshot.classification = ClassificationSummary(apiFamilies, snapshot.evidence.apiClues);
    const bool hasOriginalInput = std::any_of(snapshot.evidence.rows.begin(), snapshot.evidence.rows.end(),
        [](const EvidenceRecord& row) { return row.network.has_value() || static_cast<bool>(row.etwFilterEvent); });
    if (snapshot.hasApi || hasOriginalInput || (snapshot.sample &&
        (snapshot.checkpoint.kind == ReplayCheckpointKind::PassiveApi && snapshot.checkpoint.lastVerifiedOrdinal))) {
        EvaluateReplayApiRules(snapshot);
    }
    // 后台准备两种语言的八列双行投影，原操作绝不被规则解释覆盖。
    snapshot.presentationEnglish = ProjectMonitorEventRows(snapshot.evidence, snapshot, *rows, false);
    snapshot.presentation = ProjectMonitorEventRows(snapshot.evidence, snapshot, *rows, true);
    for (auto& [family, members] : apiFamilies)
    {
        // 定位入口按模块与API去重，只保留当前窗口中该API最近一条；主表原始记录不裁剪。
        std::map<std::pair<std::wstring, std::wstring>, std::size_t> latest; // 每种实际API对应的原行下标。
        for (const auto index : members)
        {
            const auto& record = snapshot.evidence.rows[index]; // 与本次已发布窗口保持同一原包身份。
            latest.insert_or_assign({record.apiModule, record.apiName}, index);
        }
        members.clear();
        for (const auto& entry : latest)
        {
            members.push_back(entry.second); // 仅改变定位菜单，不改变规则、计数或完整记录访问。
        }
        std::sort(members.begin(), members.end()); // 沿原记录顺序供既有倒序定位和选择恢复使用。
        snapshot.evidenceGroups.push_back({family, L"按API定位 · " + ApiFamilyLabel(family), std::move(members)});
    }
    if (!etw.rows.empty()) snapshot.evidenceGroups.push_back(std::move(etw));
    if (!network.rows.empty()) snapshot.evidenceGroups.push_back(std::move(network));
    if (!callback.rows.empty()) snapshot.evidenceGroups.push_back(std::move(callback));
    return snapshot;
}

// 树标题优先使用已求值的原规则名称；旧规则无名称时保留双语释义，不重新读取规则库。
const std::string& BehaviorSummary(const Rules::ApiPresetBehavior& behavior, LANGID language)
{
    if (PRIMARYLANGID(language) == LANG_CHINESE && !behavior.titleZh.empty())
    {
        return behavior.titleZh;
    }
    if (!behavior.title.empty())
    {
        return behavior.title;
    }
    if (PRIMARYLANGID(language) == LANG_CHINESE && !behavior.summaryZh.empty())
    {
        return behavior.summaryZh;
    }
    return behavior.summary.empty() ? behavior.summaryZh : behavior.summary;
}

// 树中只存稳定坐标；发布新快照前仍可读取旧行为选择，不依赖当前表格行号。
std::optional<BehaviorTreeKey> SelectedBehaviorKey(const Page& page)
{
    TVITEMW item{};
    item.mask = TVIF_PARAM;
    item.hItem = TreeView_GetSelection(page.transferTree.hwnd());
    if (!item.hItem || !TreeView_GetItem(page.transferTree.hwnd(), &item) || item.lParam > kBehaviorLeaf)
    {
        return std::nullopt;
    }
    const auto index = static_cast<std::size_t>(kBehaviorLeaf - item.lParam);
    return index < page.behaviorCoordinates.size() ? std::optional(page.behaviorCoordinates[index]) : std::nullopt;
}

std::optional<RawCoordinate> SelectedBehaviorCoordinate(const Page& page)
{
    const auto selected = SelectedBehaviorKey(page);
    return selected ? std::optional{selected->coordinate} : std::nullopt;
}

struct BehaviorTreeState
{
    bool expanded = true;
    bool groupSelected = false;
    std::optional<BehaviorTreeKey> selected;
};

// 与原 API、网络树一样，范围不变时恢复展开和选择；换采样不沿用旧节点身份。
BehaviorTreeState CaptureBehaviorTreeState(const Page& page, bool sameScope)
{
    BehaviorTreeState state;
    if (sameScope && page.behaviorGroup)
    {
        const auto tree = page.transferTree.hwnd();
        state.expanded = (TreeView_GetItemState(tree, page.behaviorGroup, TVIS_EXPANDED) & TVIS_EXPANDED) != 0;
        state.groupSelected = TreeView_GetSelection(tree) == page.behaviorGroup;
        state.selected = SelectedBehaviorKey(page);
    }
    return state;
}

// 只追加当前不可变快照中真实带行为解释的原行，和原候选、网络根共用主题及滚动。
void ProjectBehaviorTree(Page& page, const Snapshot* archive, const BehaviorTreeState& state)
{
    page.behaviorGroup = nullptr;
    page.behaviorCoordinates.clear();
    page.behaviorLanguage = ::GetThreadUILanguage();
    const auto* evidence = page.liveView && page.liveProjection ? &page.liveProjection->evidence
        : archive ? &archive->evidence : nullptr; // 活行沿自身快照，不冒用历史归档身份。
    const NativeLiveRuleProjection* rules = page.liveView && page.liveProjection
        ? static_cast<const NativeLiveRuleProjection*>(&*page.liveProjection) : archive;
    if (!evidence || !rules || !rules->apiRules)
    {
        return;
    }
    const auto tree = page.transferTree.hwnd();
    const auto insert = [&](HTREEITEM parent, const std::wstring& text, LPARAM value)
    {
        TVINSERTSTRUCTW item{};
        item.hParent = parent;
        item.hInsertAfter = TVI_LAST;
        item.item.mask = TVIF_TEXT | TVIF_PARAM;
        item.item.pszText = const_cast<wchar_t*>(text.c_str());
        item.item.lParam = value;
        return TreeView_InsertItem(tree, &item);
    };
    for (std::size_t index = 0; index < evidence->rows.size() && index < rules->apiRules->size(); ++index)
    {
        const auto& row = evidence->rows[index];
        const auto& behaviors = (*rules->apiRules)[index].behaviors;
        const auto& detail = (*rules->apiRules)[index]; // 当前索引仅在同一结果坐标下可用。
        if (behaviors.empty() || detail.lane != row.lane || detail.segment != row.segmentOrdinal || detail.sequence != row.sequence)
        {
            continue;
        }
        if (!page.behaviorGroup)
        {
            page.behaviorGroup = insert(TVI_ROOT,
                PRIMARYLANGID(page.behaviorLanguage) == LANG_CHINESE ? L"行为规则" : L"Behavior Rules", kBehaviorGroup);
        }
        for (const auto& behavior : behaviors)
        {
            const auto& summary = BehaviorSummary(behavior, page.behaviorLanguage);
            auto title = Utf8ToWide(summary.empty() ? behavior.ruleId : summary) + L" · " + Utf8ToWide(behavior.ruleId);
            if (!behavior.sourceId.empty()) title += L" · " + Utf8ToWide(behavior.sourceId);
            title += L" · " + (page.liveView ? L"live/" + std::to_wstring(row.sequence) : RawLocation(row)) + L" · " + RecordName(row);
            const BehaviorTreeKey key{CoordinateOf(row), behavior.ruleId, behavior.sourceId, behavior.sourceRuleId};
            const auto leaf = insert(page.behaviorGroup, title,
                kBehaviorLeaf - static_cast<LPARAM>(page.behaviorCoordinates.size()));
            page.behaviorCoordinates.push_back(key);
            if (state.selected == key)
            {
                TreeView_SelectItem(tree, leaf);
            }
        }
    }
    if (page.behaviorGroup && state.expanded)
    {
        TreeView_Expand(tree, page.behaviorGroup, TVE_EXPAND);
    }
    if (page.behaviorGroup && state.groupSelected)
    {
        TreeView_SelectItem(tree, page.behaviorGroup);
    }
}

// 激活时再次核对当前快照的同一坐标及行为回执，交给原有证据行定位路径。
const EvidenceRecord* SelectedBehaviorRecord(const Page& page)
{
    const auto coordinate = SelectedBehaviorCoordinate(page);
    const auto* archive = page.liveView ? nullptr : DisplayedArchive(page);
    const auto* evidence = page.liveView && page.liveProjection ? &page.liveProjection->evidence
        : archive ? &archive->evidence : nullptr; // 使用当前活/历史快照自身行坐标。
    const NativeLiveRuleProjection* rules = page.liveView && page.liveProjection
        ? static_cast<const NativeLiveRuleProjection*>(&*page.liveProjection) : archive;
    if (!coordinate || !evidence || !rules || !rules->apiRules)
    {
        return nullptr;
    }
    for (std::size_t index = 0; index < evidence->rows.size() && index < rules->apiRules->size(); ++index)
    {
        const auto& row = evidence->rows[index];
        const auto& detail = (*rules->apiRules)[index]; // 树定位同时复核冻结结果坐标。
        if (CoordinateOf(row) == *coordinate && !detail.behaviors.empty() && detail.lane == row.lane &&
            detail.segment == row.segmentOrdinal && detail.sequence == row.sequence)
        {
            return &row;
        }
    }
    return nullptr;
}

HWND MakeEdit(HWND owner, int id, DWORD style) {
    return ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | style,
        0, 0, 0, 0, owner, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
}

// 页内自然高度工具栏先占位，列表、关系正文与详情只分配剩余空间。
void Layout(Page& page) {
    RECT area{};
    ::GetClientRect(page.hwnd, &area);
    const int inset = Scale(6), gap = Scale(8), height = Scale(28);
    const int right = (std::max)(inset, static_cast<int>(area.right) - inset);
    const int width = right - inset;
    const bool side = !page.workspace && !page.liveView && width >= Scale(900);
    const int timelineWidth = (std::min)(width / 3, width >= Scale(640) ? Scale(178) : Scale(123));
    const int commandsWidth = side ? Scale(176) : 0;
    const int commandX = side ? right - commandsWidth : inset;
    const int mainX = inset + timelineWidth + gap;
    const int mainRight = side ? commandX - gap : right;
    const int controlStep = height + gap;
    const int switchWidth = Scale(108);
    const bool api = page.liveView && ApiMode(page);
    const bool cooperative = api && LiveApiMode(page); // 活管道共享布局，来源模式不影响实例身份。
    const int modeWidth = Scale(94), modeX = inset + switchWidth + gap;
    const int identityX = modeX + modeWidth + gap;
    const int pidWidth = Scale(110), providerMin = Scale(152), actionWidth = Scale(110);
    const bool liveSingleRow = width >= switchWidth + modeWidth + pidWidth + providerMin + 3 * actionWidth + 6 * gap;
    const bool liveWrapInputs = width < switchWidth + modeWidth + pidWidth + providerMin + 3 * gap;
    const int apiBrowseWidth = Scale(138);
    const int liveToolbarRows = liveSingleRow ? 1 : liveWrapInputs ? 3 : 2; // ETW保留原有工具行换列。
    std::vector<HWND> apiActions{page.liveStart, page.liveStop, page.liveFollow}; // 复用共享动作换行度量。
    if (api && LiveApiMode(page))
    {
        apiActions.push_back(page.livePauseAll);
        apiActions.push_back(page.liveResumeTransfer);
    }
    if (api) apiActions.push_back(page.memoryPayload);
    const int apiActionHeight = Ui::LayoutParameterActions(apiActions, inset, inset, width, actionWidth, height, gap, false);
    std::vector<HWND> archiveActions{page.switchView, page.retry};
    if (page.workspace && HasCurrentApiSession(page)) archiveActions.push_back(page.liveFollow);
    if (ActiveApiArchive(page))
        archiveActions.insert(archiveActions.end(), {page.livePauseAll, page.liveResumeTransfer, page.liveStop});
    const auto* archive = page.liveView ? nullptr : DisplayedArchive(page);
    const bool showWindows = archive && archive->sample && !page.samplePreview;
    const std::array windowActions{page.previousWindow, page.nextWindow, page.latestWindow, page.memoryPayload};
    // 工作台的采样控制与窗口导航共用自然换行工具带，不为两组短动作各占一整行。
    const bool joinedArchiveActions = page.workspace && !page.liveView && showWindows;
    if (joinedArchiveActions) archiveActions.insert(archiveActions.end(), windowActions.begin(), windowActions.end());
    const int archiveActionHeight = Ui::LayoutParameterActions(archiveActions, inset, inset, width, Scale(120), height, gap, false);
    const int apiParameterHeight = std::clamp(static_cast<int>(area.bottom) / 3, Scale(80), Scale(210)); // 结果仍保留主体空间。
    const int archiveToolbarTop = inset + (api ? controlStep + (page.targetPopup ? 0 : apiParameterHeight + gap) + apiActionHeight + gap :
        page.liveView ? liveToolbarRows * controlStep :
        side ? 0 : page.workspace ? archiveActionHeight + gap : height + Scale(28));
    const int windowHeight = showWindows && !joinedArchiveActions ? Ui::LayoutParameterActions(windowActions, inset, archiveToolbarTop,
        mainRight - inset, Scale(120), height, gap) + gap : 0;
    for (const auto control : windowActions) ::ShowWindow(control, showWindows ? SW_SHOWNA : SW_HIDE);
    if (page.liveView && api) ::ShowWindow(page.memoryPayload, SW_SHOWNA);
    const int toolbarTop = archiveToolbarTop + windowHeight; // 翻页动作自然换行，结果保留其余高度。
    const int choiceButtonWidth = Scale(98);
    const int choiceButtonsWidth = 2 * choiceButtonWidth + gap;
    const bool stackedChoice = mainRight - mainX < Scale(300) + choiceButtonsWidth + gap;
    const int choiceHeight = page.workspace || page.liveView || page.choices.empty() ? 0 : (stackedChoice ? 2 : 1) * controlStep;
    const int top = toolbarTop + choiceHeight; // 样本草稿仅占用表格上方自然高度。
    const int sourceWidth = Scale(88); // 三个来源开关保持同宽，对齐为一组。
    const int sourcesWidth = sourceWidth * 4 + gap * 3;
    const bool wrapSources = mainRight - mainX < sourcesWidth + gap + Scale(125);
    const std::array sourceActions{page.apiOnly, page.etwOnly, page.networkOnly, page.monitorFilters};
    const int sourceActionsHeight = wrapSources ? Ui::LayoutParameterActions(sourceActions, inset, 0,
        mainRight - inset, sourceWidth, height, gap, false) : 0;
    const bool showEvidenceNavigation = BrowsableArchive(page) != nullptr;
    const int evidenceTop = top + 2 * controlStep + (wrapSources ? sourceActionsHeight + gap : 0);
    const int evidenceMinimum = Scale(610);
    const int evidenceX = mainRight - mainX >= evidenceMinimum ? mainX : inset;
    const bool wrapEvidence = mainRight - evidenceX < evidenceMinimum;
    const int resultTop = evidenceTop + (showEvidenceNavigation ? (wrapEvidence ? 2 : 1) * controlStep : 0);
    const int statusHeight = (std::min)(Scale(page.workspace ? 28 : api ? 94 : 62),
        (std::max)(0, static_cast<int>(area.bottom) - 2 * inset));
    const auto* candidateArchive = page.liveView ? nullptr : DisplayedArchive(page); // 与下方详情共用发布快照。
    const bool showRelations = candidateArchive != nullptr || (page.liveView && page.behaviorGroup != nullptr); // 原关系区域消费真实活行为，不另建布局。
    const bool showCandidates = candidateArchive && TreeView_GetCount(page.transferTree.hwnd()) != 0;
    const std::array relationActions{page.prepareExecutionAddress, page.prepareExecutionRange}; // 缩放动作由画布右上角持有。
    const std::span<const HWND> visibleRelationActions(relationActions.data(), showCandidates ? 2 : 0);
    // 事件表与时间瀑布始终同高；宽窗下方的关系和详情并排，避免三个正文纵向挤压。
    const bool detailBesideRelations = showRelations && width >= Scale(820);
    const int relationWidth = detailBesideRelations ? (width - gap) * 3 / 5 : width;
    const int relationActionsHeight = showRelations && showCandidates ? Ui::LayoutParameterActions(visibleRelationActions,
        inset, 0, relationWidth, Scale(128), height, gap, false) : 0;
    const int bottom = (std::max)(inset, static_cast<int>(area.bottom) - inset - statusHeight);
    const int bodyHeight = (std::max)(0, bottom - resultTop);
    const int bodyGap = (std::min)(gap, bodyHeight / (showRelations && !detailBesideRelations ? 4 : 3));
    const int graphChromeHeight = showRelations && showCandidates ? relationActionsHeight + bodyGap : 0;
    const int available = (std::max)(0, bodyHeight - graphChromeHeight -
        bodyGap * (showRelations && !detailBesideRelations ? 3 : 2));
    const int listHeight = detailBesideRelations ? available * 3 / 5 :
        showRelations ? available / 2 : available * 2 / 3;
    const int remaining = available - listHeight;
    const int canvasHeight = showRelations ? (detailBesideRelations ? remaining : remaining / 2) : 0;
    const int detailHeight = detailBesideRelations ? remaining + graphChromeHeight : remaining - canvasHeight;
    const int graphTop = resultTop + listHeight + bodyGap;
    const int graphHeight = showRelations ? graphChromeHeight + canvasHeight : 0;
    auto move = [](HWND hwnd, int x, int y, int w, int h) {
        ::MoveWindow(hwnd, x, y, (std::max)(1, w), (std::max)(1, h), TRUE);
    };
    ::ShowWindow(page.actions, side ? SW_SHOW : SW_HIDE);
    if (page.liveView || page.targetPopup) {
        if (page.liveView) {
            move(page.switchView, inset, inset, switchWidth, height);
            move(page.liveApi, modeX, inset, modeWidth, height);
        }
        if (api || page.targetPopup) {
            // 标签与输入自然排列，只有参数正文滚动；正文宽度扣除共享滚动条及16px内边距。
            const int edge = Scale(16); // 参数画布四边等宽。
            RECT popupArea{};
            if (page.targetPopup) ::GetClientRect(page.targetPopup, &popupArea);
            const int parameterWidth = page.targetPopup ? (std::max)(1, static_cast<int>(popupArea.right) - 2 * inset) : width;
            const int fieldWidth = (std::max)(1, parameterWidth - ::GetSystemMetrics(SM_CXVSCROLL) - 2 * edge);
            int y = edge; // 按可见参数累计自然高度，不把剩余空间平均分到输入行。
            const auto field = [&](HWND label, HWND input, bool combo = false) {
                move(label, edge, y, fieldWidth, Scale(22));
                y += Scale(22);
                move(input, edge, y, fieldWidth, combo ? height * 5 : height);
                y += height + gap;
            };
            move(page.apiSourceLabel, edge, y, fieldWidth, Scale(22));
            y += Scale(22);
            for (const auto mode : page.startModes)
            {
                move(mode, edge, y, fieldWidth, height);
                y += height + gap;
            }
            if (LaunchApiMode(page))
            {
                if (PowerShellLaunchMode(page))
                {
                    move(page.apiPowerShellLabel, edge, y, fieldWidth, Scale(22));
                    y += Scale(22);
                    move(page.apiPowerShellCommand, edge, y, fieldWidth, height * 3);
                    y += height * 3 + gap; // 多行脚本在参数正文内滚动，动作栏保持固定。
                }
                else
                {
                    field(page.apiExecutableLabel, page.apiExecutable);
                    move(page.apiExecutableBrowse, edge, y, (std::min)(apiBrowseWidth, fieldWidth), height);
                    y += height + gap;
                    move(page.apiArguments, edge, y, fieldWidth, height);
                    y += height;
                    move(page.apiArgumentText, edge, y, fieldWidth, height);
                    y += height + gap;
                }
                for (const auto option : {page.apiAdministrator, page.apiExplorerParent, page.apiHoldAtStart})
                {
                    move(option, edge, y, fieldWidth, height);
                    y += height + gap;
                }
            }
            else
            {
                const auto mode = ::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0);
                if (mode == 6)
                {
                    field(page.tidLabel, page.existingTid);
                }
                else
                {
                    field(page.apiPidLabel, page.apiPid, true);
                    move(page.processRefresh, edge, y, (std::min)(Scale(160), fieldWidth), height);
                    y += height + gap;
                    if (mode == 5)
                    {
                        move(page.shellcodeLabel, edge, y, fieldWidth, Scale(22));
                        y += Scale(22);
                        move(page.shellcode, edge, y, fieldWidth, height * 3);
                        y += height * 3 + gap;
                        move(page.wholeProcess, edge, y, fieldWidth, height);
                        y += height + gap;
                    }
                }
            }
            if (cooperative && !page.targetPopup) {
                field(page.apiDurationLabel, page.apiDuration, true);
            }
            if (!page.targetPopup) {
                field(page.apiNetworkTrafficLabel, page.apiNetworkTraffic, true);
                move(page.apiCaptureAgentEtw, edge, y, fieldWidth, height);
                y += height + gap;
            }
            if (cooperative && !page.targetPopup) {
                move(page.autoTransfer, edge, y, fieldWidth, height);
                y += height + gap; // 自然高度加入原参数滚动画布。
            }
            if (!cooperative && !page.targetPopup) {
                field(page.apiSessionLabel, page.apiSession);
                field(page.apiPathLabel, page.apiPath);
                move(page.apiBrowse, edge, y, (std::min)(apiBrowseWidth, fieldWidth), height);
                y += height + gap;
            }
            if (page.targetPopup) {
                const std::array actions{page.targetSubmit, page.targetClose};
                const int actionHeight = Ui::LayoutParameterActions(actions, 0, 0, parameterWidth, Scale(150), height, gap, false);
                const int footer = (std::max)(inset, static_cast<int>(popupArea.bottom) - Scale(68) - actionHeight - inset);
                page.apiParameters.Layout(inset, inset, parameterWidth, (std::max)(1, footer - gap - inset), y + edge);
                move(page.targetStatus, inset, footer, parameterWidth, Scale(64));
                Ui::LayoutParameterActions(actions, inset, footer + Scale(68), parameterWidth, Scale(150), height, gap);
                if (page.liveView) Ui::LayoutParameterActions(apiActions, inset, inset + controlStep, width, actionWidth, height, gap);
            } else {
                page.apiParameters.Layout(inset, inset + controlStep, width, apiParameterHeight, y + edge);
                Ui::LayoutParameterActions(apiActions, inset, inset + controlStep + apiParameterHeight + gap,
                    width, actionWidth, height, gap);
            }
        } else {
            const int pidX = identityX;
            move(page.livePid, pidX, inset, pidWidth, height);
            const int providerX = liveWrapInputs ? inset : pidX + pidWidth + gap;
            const int providerY = inset + (liveWrapInputs ? controlStep : 0);
            const int suffixWidth = 3 * actionWidth + 2 * gap;
            const int providerRight = liveSingleRow ? right - suffixWidth - gap : right;
            move(page.liveProvider, providerX, providerY, (std::min)(Scale(370), providerRight - providerX), height);
            const int actionY = inset + (liveToolbarRows - 1) * controlStep;
            const int actionX = liveSingleRow ? right - suffixWidth : inset;
            const int actionSpace = liveSingleRow ? suffixWidth : width;
            const int buttonWidth = (std::min)(actionWidth, (std::max)(1, (actionSpace - 2 * gap) / 3));
            move(page.liveStart, actionX, actionY, buttonWidth, height);
            move(page.liveStop, actionX + buttonWidth + gap, actionY, buttonWidth, height);
            move(page.liveFollow, actionX + 2 * (buttonWidth + gap), actionY, buttonWidth, height);
        }
    }
    if (!page.liveView && side) {
        move(page.actions, commandX, inset, commandsWidth, height);
        move(page.createProject, commandX, inset + controlStep, commandsWidth, height);
        move(page.open, commandX, inset + 2 * controlStep, commandsWidth, height);
        move(page.switchView, commandX, inset + 3 * controlStep, commandsWidth, height);
        move(page.retry, commandX, inset + 4 * controlStep, commandsWidth, height);
        move(page.capability, commandX, inset + 5 * controlStep, commandsWidth, Scale(105));
    } else if (!page.liveView && page.workspace) {
        Ui::LayoutParameterActions(archiveActions, inset, inset, width, Scale(120), height, gap);
    } else if (!page.liveView) {
        move(page.createProject, inset, inset, Scale(106), height);
        move(page.open, inset + Scale(106) + gap, inset, Scale(106), height);
        move(page.switchView, inset + 2 * Scale(106) + 2 * gap, inset, switchWidth, height);
        move(page.retry, inset + switchWidth + 2 * Scale(106) + 3 * gap, inset, Scale(116), height);
        move(page.capability, inset, inset + height + Scale(3), width, Scale(25));
    }
    // 草稿和确认动作独立于现有列表，横向空间不足时按钮换行。
    const int choiceLeft = stackedChoice ? inset : mainX;
    const int choiceButtonsX = mainRight - choiceButtonsWidth;
    const int choiceButtonsY = toolbarTop + (stackedChoice ? height + gap : 0);
    const int choiceRight = stackedChoice ? mainRight : choiceButtonsX - gap;
    move(page.sampleChoice, choiceLeft, toolbarTop, choiceRight - choiceLeft, height * 9);
    move(page.replaySample, choiceButtonsX, choiceButtonsY, choiceButtonWidth, height);
    move(page.cancelChoice, choiceButtonsX + choiceButtonWidth + gap, choiceButtonsY, choiceButtonWidth, height);
    move(page.categories, inset, top, mainRight - inset, height); // 类别图标同排多选，不再以弹出菜单占据瀑布列。
    const int sourceX = wrapSources ? inset : mainRight - sourcesWidth; // 换行时可用整页宽度。
    const int filterY = top + controlStep;
    const int sourceY = wrapSources ? filterY + controlStep : filterY;
    const int filterRight = wrapSources ? mainRight : sourceX - gap;
    const bool showFilterLabel = filterRight - inset >= Scale(180);
    const int filterLeft = inset + (showFilterLabel ? Scale(57) : 0);
    ::ShowWindow(page.filterLabel, showFilterLabel ? SW_SHOW : SW_HIDE);
    move(page.filterLabel, inset, filterY + Scale(4), Scale(56), height - Scale(4));
    move(page.filter, filterLeft, filterY, filterRight - filterLeft, height);
    Ui::LayoutParameterActions(sourceActions, sourceX, sourceY,
        wrapSources ? mainRight - inset : sourcesWidth, sourceWidth, height, gap);
    const int tableWidth = mainRight - mainX;
    if (showEvidenceNavigation) {
        const int labelWidth = Scale(74), locateWidth = Scale(125);
        const int groupX = evidenceX + labelWidth;
        const int locateX = mainRight - locateWidth;
        const int groupWidth = wrapEvidence ? mainRight - groupX : (locateX - groupX - labelWidth - 2 * gap) / 2;
        const int recordLabelX = wrapEvidence ? evidenceX : groupX + groupWidth + gap;
        const int recordX = recordLabelX + labelWidth;
        const int recordY = evidenceTop + (wrapEvidence ? controlStep : 0);
        move(page.evidenceFamilyLabel, evidenceX, evidenceTop + Scale(4), labelWidth, height - Scale(4));
        move(page.evidenceFamily, groupX, evidenceTop, groupWidth, height * 8);
        ::SendMessageW(page.evidenceFamily, CB_SETDROPPEDWIDTH, (std::max)(1, (std::min)(Scale(300), mainRight - groupX)), 0);
        move(page.evidenceRecordLabel, recordLabelX, recordY + Scale(4), labelWidth, height - Scale(4));
        move(page.evidenceRecord, recordX, recordY, locateX - recordX - gap, height * 10);
        ::SendMessageW(page.evidenceRecord, CB_SETDROPPEDWIDTH, (std::max)(1, (std::min)(Scale(440), mainRight - recordX)), 0);
        move(page.locateEvidence, locateX, recordY, locateWidth, height);
    }
    // 正文不足时缩到客户区边界，不用人为最小高度把详情和状态推到窗外。
    const auto moveBody = [&](HWND control, int x, int y, int w, int h) {
        const int visibleY = (std::min)(y, bottom);
        ::MoveWindow(control, x, visibleY, (std::max)(0, w),
            (std::max)(0, (std::min)(h, bottom - visibleY)), TRUE);
    };
    moveBody(page.timeline.hwnd(), inset, resultTop, timelineWidth, listHeight);
    moveBody(page.list.hwnd(), mainX, resultTop, mainRight - mainX, listHeight);
    const int profile = tableWidth >= Scale(630) ? 2 : tableWidth >= Scale(390) ? 1 : 0;
    if (page.columnProfile != profile && page.list.hwnd()) {
        page.columnProfile = profile;
        const auto widths = profile == 2 ? std::array{72, 152, 152, 100, 100, 200, 300, 170}
            : profile == 1 ? std::array{64, 141, 130, 100, 100, 170, 240, 150}
            : std::array{64, 120, 120, 100, 100, 156, 200, 140};
        const int columns = static_cast<int>(widths.size());
        for (int column = 0; column < columns; ++column) {
            const int width = Scale(widths[static_cast<std::size_t>(column)]);
            ListView_SetColumnWidth(page.list.hwnd(), column, column == 3 || column == 4 ?
                (std::max)(width, ListView_GetStringWidth(page.list.hwnd(), L"4294967295") + Scale(24)) : width);
            // PID/TID始终为完整uint32十进制预留实测文字宽度，窄窗保留表格水平滚动。
        }
    }
    moveBody(page.projection, mainX + Scale(8), resultTop + Scale(28),
        mainRight - mainX - Scale(16), (std::max)(0, listHeight - Scale(36)));
    page.graph = { inset, graphTop, inset + relationWidth, (std::min)(bottom, graphTop + graphHeight) };
    if (!showRelations && (::GetFocus() == page.relationshipCanvas.hwnd() ||
        ::IsChild(page.relationshipCanvas.hwnd(), ::GetFocus()))) {
        ::SetFocus(page.filter); // 切回实时或无候选范围时，键盘焦点回到可见筛选入口。
    }
    ::ShowWindow(page.transferTree.hwnd(), SW_HIDE); // 原树仅拥有身份与动作，真实关系显示由画布承担。
    ::ShowWindow(page.relationshipCanvas.hwnd(), showRelations ? SW_SHOW : SW_HIDE);
    ::ShowWindow(page.relationshipFit, showRelations ? SW_SHOW : SW_HIDE);
    ::ShowWindow(page.relationshipActualSize, showRelations ? SW_SHOW : SW_HIDE);
    ::ShowWindow(page.prepareExecutionAddress, showCandidates ? SW_SHOW : SW_HIDE);
    ::ShowWindow(page.prepareExecutionRange, showCandidates ? SW_SHOW : SW_HIDE);
    if (showRelations) {
        Ui::LayoutParameterActions(visibleRelationActions, inset, graphTop,
            relationWidth, Scale(128), height, gap, true);
        for (const HWND action : visibleRelationActions) {
            RECT bounds{}; // 仅裁切本次排好的固定动作，不改变共享换行结果或动作身份。
            ::GetWindowRect(action, &bounds);
            ::MapWindowPoints(nullptr, page.hwnd, reinterpret_cast<POINT*>(&bounds), 2);
            moveBody(action, bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top);
        }
        moveBody(page.relationshipCanvas.hwnd(), inset, graphTop + graphChromeHeight,
            relationWidth, canvasHeight);
    }
    const int detailX = detailBesideRelations ? inset + relationWidth + gap : inset;
    const int detailTop = detailBesideRelations || !showRelations ? graphTop : graphTop + graphHeight + bodyGap;
    const std::array networkActions{page.networkExportPcap, page.networkExportJson}; // 详情动作使用共享换行，保持自然高度。
    const int networkActionsHeight = page.liveView ? 0 : Ui::LayoutParameterActions(networkActions,
        detailX, detailTop, right - detailX, Scale(150), height, gap); // 返回本次动作占位，不挤入正文视口。
    for (const auto button : networkActions) // 动作与正文同属现有详情，不改变关系画布的布局责任。
    {
        ::ShowWindow(button, page.liveView ? SW_HIDE : SW_SHOWNA);
        if (!page.liveView)
        {
            RECT bounds{}; // 按原moveBody统一裁切，窄高窗口中不覆盖固定状态区。
            ::GetWindowRect(button, &bounds);
            ::MapWindowPoints(nullptr, page.hwnd, reinterpret_cast<POINT*>(&bounds), 2);
            moveBody(button, bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top);
        }
    }
    const int detailInset = networkActionsHeight ? networkActionsHeight + gap : 0; // 正文仍由原编辑器独立滚动。
    moveBody(page.details, detailX, detailTop + detailInset, right - detailX, detailHeight - detailInset);
    move(page.status, inset, bottom, width, statusHeight);
    if (page.workspace)
    {
        // 项目动作只属于顶层项目页；行为分析只保留采集、统一事件表及其详情。
        for (const auto control : {page.createProject, page.open, page.capability, page.actions,
            page.sampleChoice, page.replaySample, page.cancelChoice}) ::ShowWindow(control, SW_HIDE);
        if (!page.liveView)
        {
            ::ShowWindow(page.liveFollow, HasCurrentApiSession(page) ? SW_SHOWNA : SW_HIDE);
            for (const auto control : {page.livePauseAll, page.liveResumeTransfer, page.liveStop})
                ::ShowWindow(control, ActiveApiArchive(page) ? SW_SHOWNA : SW_HIDE);
        }
    }
    ::InvalidateRect(page.hwnd, nullptr, FALSE);
}

const EvidenceRecord* SelectedRecord(const Page& page) {
    if (!page.liveView && page.selectedCandidate) {
        return &*page.selectedCandidate; // 表外候选仍从同一已发布范围进入现有详情。
    }
    const auto* evidence = DisplayedEvidence(page);
    if (!evidence || !page.selected || *page.selected >= evidence->rows.size()) return nullptr;
    return &evidence->rows[*page.selected];
}

// 输入当前页面，返回已发布结果的原采样或空值；目录草稿和现场行不能提供归档导出身份。
std::optional<ProjectReplayRequest> NetworkExportSample(const Page& page)
{
    const auto* archive = page.liveView ? nullptr : DisplayedArchive(page); // 与详情共用发布快照。
    if (!archive || !archive->sample || !archive->evidence.identity ||
        archive->sample->projectId != archive->evidence.identity->projectId ||
        archive->sample->sampleId != archive->evidence.identity->sampleId)
    {
        return std::nullopt;
    }
    return archive->sample;
}

// 无I/O；按当前详情与单个在途事务更新按钮，零坐标不能降级成最新段或预览。
void UpdateNetworkExportActions(Page& page)
{
    const auto* record = !page.selectedFile && !page.selectedExecution && !page.selectedNativeHistory ?
        SelectedRecord(page) : nullptr; // 对象/原生历史详情不得沿用旧网络选择。
    const bool available = NetworkExportSample(page).has_value() && record && record->network &&
        record->lane == RawEvidenceLane::NetworkTraffic && record->segmentOrdinal && record->sequence &&
        !page.retiring && page.filterEdits && !page.filterEdits->running(); // 忙时保留可读的释义。
    ::EnableWindow(page.networkExportPcap, available);
    ::EnableWindow(page.networkExportJson, available);
}

// UpdateDetails 传入当前快照与详情行；按稳定坐标返回规则结果，未匹配时返回空。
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

// 菜单消息泵前冻结实际记录及规则全文；不借用随后可能替换的Page选择或草稿。
std::wstring FrozenMonitorEventDetails(const Page& page, const EvidenceRecord& record)
{
    std::wstring text; // 独立只读窗口、复制和导出共用的完整文档。
    const auto* evidence = DisplayedEvidence(page);
    if (evidence && evidence->identity)
    {
        text = L"项目：" + WideAscii(evidence->identity->projectId) + L"\r\n采样：" + WideAscii(evidence->identity->sampleId) + L"\r\n";
    }
    const auto* archive = page.liveView ? nullptr : DisplayedArchive(page);
    if (archive) text += L"归档：" + archive->path + L"\r\n";
    text += L"来源坐标：" + RawLocation(record) + L"\r\n" + RecordName(record) + L"\r\n" + EvidenceTimeDetails(record);
    const auto pid = record.callback ? std::to_wstring(record.callback->targetPid) :
        record.network ? std::to_wstring(record.network->flow.observation.processId) : Number(record.headerPid);
    const auto tid = record.callback ? std::to_wstring(record.callback->targetTid) : Number(record.headerTid);
    text += L"\r\nPID：" + pid + L"\r\nTID：" + tid +
        L"\r\n文件字节偏移：" + std::to_wstring(record.offset) + L"\r\n";
    if (record.lane != RawEvidenceLane::NetworkTraffic)
    {
        text += L"块号：" + std::to_wstring(record.blockOrdinal) + L"\r\n类型：" + std::to_wstring(record.type) +
            L"\r\n格式版本：" + std::to_wstring(record.schemaVersion) + L"\r\n标志：" + std::to_wstring(record.flags) +
            L"\r\n负载字节：" + std::to_wstring(record.payloadBytes) + L"\r\n";
    }
    if (!record.apiName.empty())
    {
        text += L"API 模块：" + record.apiModule + L"\r\n源流水号：" + std::to_wstring(record.apiSourceSequence) + L"\r\n";
        if (!record.apiFamily.empty()) text += L"API 分类：" + record.apiFamily + L"\r\n";
    }
    if (const auto* image = MonitorRecordedImage(record))
    {
        text += L"已采来源名称：" + Utf8ToWide(image->name) + L"\r\n创建代次：" + std::to_wstring(image->creationFileTime) + L"\r\n";
        if (!image->imagePath.empty())
        {
            text += L"已采映像：" + Utf8ToWide(image->imagePath) + L"\r\n"; // 只有ETW报头名称时不补造路径。
        }
    }
    else if (const auto name = RecordedSourceName(record); !name.empty())
    {
        text += L"本条来源名称：" + name + L"\r\n"; // 弱payload名称不附加创建代次。
    }
    const auto targetInstance = RecordedTargetInstance(record); // 同包目标身份，与上方来源独立。
    if (record.targetProcessImage && record.targetProcessImage->pid == targetInstance.first &&
        record.targetProcessImage->creationFileTime == targetInstance.second)
    {
        text += L"已采目标名称：" + Utf8ToWide(record.targetProcessImage->name) + L"\r\n已采目标映像：" +
            Utf8ToWide(record.targetProcessImage->imagePath) + L"\r\n";
    }
    text += ApiTransferDetails(record); // 共用现有同包结构化API参数、返回、调用栈及预算详情。
    text += L"\r\n" + record.apiDetailText + L"\r\n" + record.apiResultText;
    text += L"\r\n" + (record.network ? NetworkReplayDetails(*record.network) : record.preview);
    if (record.etwFilterEvent)
    {
        const auto& event = *record.etwFilterEvent; // 同条已解码事件，报头与正文保持原始来源。
        text += L"\r\n\r\nETW Provider：" + event.providerText + L"\r\nEvent ID：" + std::to_wstring(event.eventId) +
            L"\r\nVersion：" + std::to_wstring(event.version) + L"\r\nLevel：" + std::to_wstring(event.level) +
            L"\r\nOpcode：" + std::to_wstring(event.opcode) + L"\r\nTask：" + std::to_wstring(event.task) +
            L"\r\nKeyword：" + std::to_wstring(event.keyword) + L"\r\n" + event.summary + L"\r\nETW 已解码字段\r\n";
        for (const auto& [name, value] : record.etwFilterEvent->dataFields)
        {
            text += name + L"：" + value + L"\r\n"; // 只消费原TDH结果，不重开Provider或当前进程。
        }
        text += L"\r\nETW 筛选投影\r\n";
        for (const auto& [name, value] : event.filterFields)
        {
            text += WideAscii(name) + L"：" + value + L"\r\n"; // 原筛选别名也可核对，不以摘要替代原字段。
        }
    }
    const auto* rules = page.liveView && page.liveProjection ? RuleDetailsForRecord(*page.liveProjection, record) :
        archive ? RuleDetailsForRecord(*archive, record) : nullptr;
    const auto* projection = page.liveView && page.liveProjection ?
        static_cast<const NativeLiveRuleProjection*>(&*page.liveProjection) : static_cast<const NativeLiveRuleProjection*>(archive);
    if (projection)
    {
        text += L"\r\n规则集：" + projection->rulePresetSet + L"\r\nSHA-256：" + projection->ruleSourceSha256;
        if (!projection->ruleConfigError.empty()) text += L"\r\n" + projection->ruleConfigError;
    }
    if (rules)
    {
        if (!rules->grouped.empty())
        {
            text += L"\r\n规则 ID（汇总）：" + Utf8ToWide(rules->grouped) + L"\r\n规则 ID（细分）：" + Utf8ToWide(rules->byCategory);
        }
        text += L"\r\n" + ApiBehaviorDetails(rules->behaviors, PRIMARYLANGID(page.behaviorLanguage) == LANG_CHINESE);
        if (!rules->diagnostics.isNull()) text += L"\r\n" + Utf8ToWide(Ksword::Evidence::WriteJson(rules->diagnostics, 2));
    }
    if (const auto original = OriginalRuleInput(record)) text += L"\r\n" + OriginalRuleInputText(*original);
    return text;
}

// 从当前归档行生成底部证据标签，返回空串表示没有受支持的来源分类。
std::wstring ArchivedRelationText(const EvidenceRecord& record) {
    if (!record.segmentOrdinal) {
        return {};
    }
    const wchar_t* kind = nullptr; // 标签只表达回放器识别出的来源或候选。
    if (!record.apiFamily.empty()) {
        kind = L"未解析候选";
    } else if (record.callback) {
        kind = L"来源上下文 · KSword 回调";
    } else if (record.etw || record.network) {
        kind = L"来源上下文";
    }
    if (!kind) {
        return {};
    }
    // 使用当前选择实际所属的段号及记录序号，适用于跨段回放。
    return std::wstring(kind) + L" · " + RawLocation(record);
}

// 由选择、回放发布和语言刷新路径调用；读取 Page 当前快照与选择，更新详情控件，不返回值。
void UpdateDetails(Page& page) {
    UpdateNetworkExportActions(page); // 全部详情分支共用资格更新，失败的新读取不改写来源。
    if (!page.liveView && page.selectedFile)
    {
        const auto document = Ksword::Evidence::WriteJson(Ksword::BehaviorAnalysis::FileArtifactJson(*page.selectedFile));
        const auto text = Utf8ToWide(document); // 共享元数据文档保留路径、原身份、字节数、摘要及缺口状态。
        if (text != page.displayedDetails)
        {
            page.displayedDetails = text;
            ::SetWindowTextW(page.details, text.c_str());
        }
        return;
    }
    if (!page.liveView && (page.selectedExecution || page.selectedNativeHistory))
    {
        const auto& source = page.selectedNativeHistory ? page.selectedNativeHistory->sourceDocument
            : page.selectedExecution->sourceDocument; // 两端同一份规范源，独立历史不补API请求。
        auto text = NativeExecutionDetails(source);
        if (page.workspace && !page.diagnosticStatus.empty()) text += L"\r\n\r\n" + page.diagnosticStatus;
        if (text != page.displayedDetails)
        {
            page.displayedDetails = text;
            ::SetWindowTextW(page.details, text.c_str());
        }
        return;
    }
    const auto* record = SelectedRecord(page);
    std::wstring text;
    if (page.liveView) {
        if (const auto* evidence = DisplayedEvidence(page); evidence && evidence->identity) {
            const auto& identity = *evidence->identity;
            text = identity.projectId.empty() ? L"实时会话 " + WideAscii(identity.sampleId) :
                L"项目 " + WideAscii(identity.projectId) + L" · 采样 " + WideAscii(identity.sampleId);
            text += L"\r\n\r\n";
        }
        if (record) {
            text += L"实时序号 " + std::to_wstring(record->sequence) + L" · 接收 QPC " + Number(record->receiveQpc);
            if (record->rawSequence) {
                text += L"\r\n已提交 raw 段 " + std::to_wstring(record->segmentOrdinal) + L" · 归档序号 " + Number(record->rawSequence);
            }
            text += L"\r\n" + EvidenceTimeDetails(*record) + L"\r\n" + record->preview;
            if (page.liveProjection)
            {
                const auto& projection = *page.liveProjection; // 只消费worker已冻结的规则身份、命中及诊断。
                if (const auto* rules = RuleDetailsForRecord(projection, *record))
                {
                    text += L"\r\n" + ApiBehaviorDetails(rules->behaviors,
                        PRIMARYLANGID(page.behaviorLanguage) == LANG_CHINESE);
                    if (!rules->diagnostics.isNull())
                    {
                        text += L"\r\n" + Utf8ToWide(Ksword::Evidence::WriteJson(rules->diagnostics, 2));
                    }
                }
            }
        } else if (ApiMode(page)) {
            if (const auto& api = page.liveStatus.api; api) {
                text = L"本次工程 · " + api->manifestPath;
                // JSONL继续保留原文件身份，仅展示其已有latest；两类来源都复用原详情宿主全文。
                if (!api->explicitAttachment && !api->cooperative && !api->launched)
                {
                    text += L"\r\n来源文件 · " + api->sourcePath;
                }
                text += L"\r\n\r\n" + FormatLiveStatus(page.liveStatus);
            }
        } else {
            text += L"选择一条实时记录查看证据。";
        }
        if (page.liveProjection)
        {
            const auto& rules = *page.liveProjection; // 零记录及零命中也保留本次规则身份/加载失败。
            if (!rules.rulePresetSet.empty())
            {
                text += L"\r\n规则集：" + rules.rulePresetSet + L"\r\nSHA-256：" + rules.ruleSourceSha256;
            }
            if (!rules.ruleConfigError.empty())
            {
                text += L"\r\n规则库加载失败：" + rules.ruleConfigError;
            }
        }
        if (page.workspace && !page.diagnosticStatus.empty()) text += L"\r\n\r\n" + page.diagnosticStatus;
        if (text != page.displayedDetails) {
            page.displayedDetails = std::move(text);
            ::SetWindowTextW(page.details, page.displayedDetails.c_str());
        }
        return;
    }
    const auto* archive = DisplayedArchive(page); // 同时拥有当前选择的原始记录和规则回执。
    if (archive && archive->evidence.identity) {
        const auto& snapshot = *archive;
        const auto& evidence = snapshot.evidence;
        const auto& identity = *evidence.identity;
        text = (page.samplePreview ? L"选中采样预览 · 采样：" : L"当前归档 · 采样：") + WideAscii(identity.sampleId) + L"\r\n";
        if (snapshot.callback) text += CallbackReplayDetails(*snapshot.callback);
        else text += snapshot.classification + L"\r\n" + kRelationshipCoverage + L"\r\n";
        if (!snapshot.checkpoint.apiStartupJson.empty())
        {
            // 与当前采样一起复制/导出历史回执，既不读取活PID，也不授予控制入口。
            text += L"采集启动回执（历史）：\r\n" + Utf8ToWide(snapshot.checkpoint.apiStartupJson) + L"\r\n";
        }
        if (!snapshot.checkpoint.apiProcessExitJson.empty())
        {
            // 历史详情只消费本次核验通过的终段，不能重开旧PID补造退出原因。
            text += L"目标退出回执（历史）：\r\n" + Utf8ToWide(snapshot.checkpoint.apiProcessExitJson) + L"\r\n";
        }
        if (!snapshot.checkpoint.apiTerminationJson.empty())
        {
            // 与CLI/Qt消费同一已核验终段，不从旧PID或当前列表反查结束依据。
            text += L"API 终止回执（历史）：\r\n" + Utf8ToWide(snapshot.checkpoint.apiTerminationJson) + L"\r\n";
        }
        if (!snapshot.checkpoint.apiCaptureIntegrityJson.empty())
        {
            // 原详情正文承载同一规范回执，零候选与已命中均保留具体缺口而不改正向事实。
            text += L"采集完整性（历史）：\r\n" + Utf8ToWide(snapshot.checkpoint.apiCaptureIntegrityJson) + L"\r\n";
        }
        const bool hasRuleReplay = snapshot.apiRules.has_value() || !snapshot.rulePresetSet.empty() ||
            !snapshot.ruleConfigError.empty(); // 已加载、失败或配置诊断均需要在详情中留下状态。
        if (snapshot.sample && (evidence.apiClues || snapshot.checkpoint.kind == ReplayCheckpointKind::PassiveApi)) {
            text += L"采集覆盖：未知。规则使用已核验的归档 API 观测。\r\n";
        }
        if (hasRuleReplay) {
            const bool chinese = PRIMARYLANGID(page.behaviorLanguage) == LANG_CHINESE; // 详情语言与行为树使用同一快照。
            if (!snapshot.rulePresetSet.empty()) {
                text += L"规则集：" + snapshot.rulePresetSet + L"\r\n";
                text += L"SHA-256：" + snapshot.ruleSourceSha256 + L"\r\n";
            }
            const auto& recordedSha = snapshot.checkpoint.recordedRuleSourceSha256; // 采集计划实际记录的内容摘要。
            if (recordedSha.empty()) {
                text += chinese ? L"采集规则 SHA-256：未记录\r\n" : L"Recorded rule SHA-256: not recorded\r\n";
                text += chinese ? L"规则内容一致性：未知\r\n" : L"Rule content match: unknown\r\n";
            } else {
                text += chinese ? L"采集规则 SHA-256：" : L"Recorded rule SHA-256: ";
                text += Utf8ToWide(recordedSha) + L"\r\n";
                const bool currentShaKnown = !snapshot.ruleSourceSha256.empty(); // 加载失败或旧配置缺少摘要时不比较。
                const auto recordedWideSha = Utf8ToWide(recordedSha); // 用同一 UTF-8 转换器比较两个摘要文本。
                const bool sameRuleContent = currentShaKnown && recordedWideSha == snapshot.ruleSourceSha256; // 仅比较两份已存在的原始摘要。
                std::wstring comparison; // 当前和采集 SHA 的三态内容比较结果。
                if (!currentShaKnown) {
                    comparison = chinese ? L"未知" : L"unknown";
                } else if (sameRuleContent) {
                    comparison = chinese ? L"一致" : L"Match";
                } else {
                    comparison = chinese ? L"不一致" : L"Mismatch";
                }
                text += chinese ? L"规则内容一致性：" : L"Rule content match: ";
                text += comparison;
                text += L"\r\n";
            }
            if (!snapshot.ruleConfigError.empty()) {
                text += L"规则库加载失败：" + snapshot.ruleConfigError + L"\r\n";
            } else if (!snapshot.apiRules) {
                text += L"预置规则求值失败。已核验的原始记录仍可查看。\r\n";
            }
        }
        if (!snapshot.callback && snapshot.evidenceGroups.empty()) text += L"当前回放窗口无可浏览的关系记录。\r\n";
        text += L"\r\n" + std::wstring(snapshot.sample ? L"清单：" : L"归档：") + snapshot.path + L"\r\n项目：" + WideAscii(identity.projectId) +
            L"\r\n流编号：" + std::to_wstring(identity.streamKind);
        // 多段采样的文件标识属于最新段，不用它描述选中的历史行。
        if (!snapshot.mixedStatus.empty()) text += L"\r\n" + snapshot.mixedStatus;
        else if (snapshot.checkpoint.lastVerifiedOrdinal <= 1) {
            text += L"    段号：" + std::to_wstring(identity.ordinal);
            if (!snapshot.callback && snapshot.checkpoint.kind != ReplayCheckpointKind::PassiveApi) {
                text += L"    段创建 FILETIME：" + std::to_wstring(evidence.createdUtc100ns) +
                    L"\r\n文件身份（卷序列 / 文件索引 / 修改 FILETIME）：" +
                    (evidence.fileIdentity.empty() ? L"不可用" : evidence.fileIdentity);
            }
        }
        if (!snapshot.networkStatus.empty()) text += L"\r\n" + snapshot.networkStatus;
        text += L"\r\n\r\n";
    }
    if (record) {
        text += RecordName(*record) + L"\r\n";
        text += EvidenceTimeDetails(*record); // 历史详情与事件列/瀑布共用原始时间，不把接收刻度当墙钟。
        if (!record->apiName.empty() || record->etw)
        {
            const auto creation = RecordedSourceCreation(*record); // ETW报头和API来源分别读取已采强身份。
            text += L"已采源进程 PID：" + std::to_wstring(record->headerPid.value_or(0)) +
                L" · 创建代次：" + (creation ? std::to_wstring(creation) : L"未知") + L"\r\n";
            if (const auto* image = MonitorRecordedImage(*record))
            {
                text += L"已采来源名称：" + Utf8ToWide(image->name) + L"\r\n"; // 与主表共用报头/API强身份口径。
                if (!image->imagePath.empty())
                {
                    text += L"已采映像：" + Utf8ToWide(image->imagePath) + L"\r\n";
                }
            }
        }
        if (page.selectedCandidate) text += L"所选原包已移出表格窗口，仍显示同一已核验证据详情。\r\n";
        if (archive && !archive->mixedStatus.empty()) text += L"归档坐标：" + RawLocation(*record) + L"\r\n";
        text += L"归档记录序号：" + std::to_wstring(record->sequence) +
            L"    所属段号：" + std::to_wstring(record->segmentOrdinal);
        if (record->lane != RawEvidenceLane::NetworkTraffic)
        {
            text += L"    块号：" + std::to_wstring(record->blockOrdinal);
        }
        text += L"    文件字节偏移：" + std::to_wstring(record->offset) + L"\r\n";
        // 共享网络投影没有块号或Stored负载大小，不把默认零显示成原包观测。
        if (record->lane != RawEvidenceLane::NetworkTraffic)
        {
            text += L"类型：" + std::to_wstring(record->type) + L"    格式版本：" + std::to_wstring(record->schemaVersion) +
                L"    标志：" + std::to_wstring(record->flags) + L"    负载字节：" + std::to_wstring(record->payloadBytes) + L"\r\n";
        }
        if (!record->apiFamily.empty()) {
            text += L"API 分类：" + ApiFamilyLabel(record->apiFamily) + L"（" + record->apiFamily + L"）\r\n";
        }
        text += ApiTransferDetails(*record); // 同一已选原包的结构化参数进入原详情文档。
        // 窄窗隐藏图时仍可从已有可聚焦详情读取同一归档坐标。
        if (const auto relation = ArchivedRelationText(*record); !relation.empty()) {
            text += relation + L"\r\n";
        }
        if (archive) {
            if (record->apiName.empty())
            {
                const auto input = OriginalRuleInput(*record); // 不因零命中或Unknown丢掉真实输入。
                if (input)
                {
                    text += std::wstring(PRIMARYLANGID(page.behaviorLanguage) == LANG_CHINESE
                        ? L"规则求值输入字段：\r\n" : L"Rule evaluation input fields:\r\n") + OriginalRuleInputText(*input) + L"\r\n";
                }
            }
            const auto* rules = RuleDetailsForRecord(*archive, *record); // 表内和表外详情统一按原始坐标取结果。
            if (rules) {
                if (!rules->grouped.empty()) {
                    text += L"规则 ID（汇总）：" + Utf8ToWide(rules->grouped) + L"\r\n" +
                        L"规则 ID（细分）：" + Utf8ToWide(rules->byCategory) + L"\r\n";
                }
                if (!record->apiName.empty())
                {
                    text += L"源流水号：" + std::to_wstring(record->apiSourceSequence) + L"\r\n";
                }
                text += ApiBehaviorDetails(rules->behaviors,
                    PRIMARYLANGID(page.behaviorLanguage) == LANG_CHINESE) + L"\r\n";
                if (!rules->diagnostics.isNull())
                {
                    text += (PRIMARYLANGID(page.behaviorLanguage) == LANG_CHINESE ? L"原规则求值诊断：\r\n" : L"Original rule diagnostics:\r\n") +
                        Utf8ToWide(Ksword::Evidence::WriteJson(rules->diagnostics, 2)) + L"\r\n";
                }
            }
        }
        if (archive && !record->apiClue.empty())
        {
            const auto ruleEvidence = RuleEvidenceOf(*record); // 与后台规则回放使用同一证据投影。
            const auto api = NarrowApiText(record->apiClue); // 使用生产规则输入中的原始API名称。
            const auto family = NarrowApiText(record->apiFamily); // 使用生产分类器产生的稳定类别ID。
            const auto fields = Rules::ProjectApiPresetFields(api, family,
                record->memoryWriteReturn, ruleEvidence); // 原谓词匹配器使用的本行字段。
            const auto inputText = Rules::FormatApiPresetFields(fields); // 显示与谓词求值完全相同的已知字段。
            const bool chinese = PRIMARYLANGID(page.behaviorLanguage) == LANG_CHINESE; // 保持详情与行为树使用同一线程语言。
            text += chinese ? L"规则比对输入：\r\n" : L"Rule match inputs:\r\n";
            text += Utf8ToWide(inputText) + L"\r\n";
        }
        if (record->eventOrdinal) {
            text += L"来源实例字典 ID：" + Number(record->sourceDictionaryId) + L"    来源代次字典 ID：" +
                Number(record->epochDictionaryId) + L"\r\n报头 PID：" + Number(record->headerPid) +
                L"    报头 TID：" + Number(record->headerTid) + L"\r\n引用状态：归档字段已读取，字典、跨流记录与对象尚未解析。\r\n";
        }
        text += L"\r\n" + (record->network ? NetworkReplayDetails(*record->network) : record->preview);
    } else {
        if (archive && archive->callback && archive->evidence.rows.empty()) text += L"空批次已核验：此批次没有归档的线程创建观测。";
        else if (archive) text += L"选择一条记录查看归档字段。";
        else if (page.project) text += L"工程：" + page.project->manifestPath + L"\r\n选择采样查看证据，或开始新一轮扫描。";
        else text += L"新建或打开工程后，可查看采样的分类和证据。";
    }
    if (page.workspace && !page.diagnosticStatus.empty()) text += L"\r\n\r\n" + page.diagnosticStatus;
    if (text != page.displayedDetails) {
        page.displayedDetails = std::move(text);
        ::SetWindowTextW(page.details, page.displayedDetails.c_str());
    }
    if (!TreeView_GetCount(page.transferTree.hwnd()))
    {
        const auto* record = SelectedRecord(page);
        std::vector<std::wstring> references;
        if (record && record->eventOrdinal)
        {
            references.push_back(L"事件 #" + Number(record->eventOrdinal) + L" · 归档字段 / 未解析");
            if (record->sourceDictionaryId) references.push_back(L"来源字典 #" + Number(record->sourceDictionaryId));
            if (record->rawSequence) references.push_back(L"主原始记录 #" + Number(record->rawSequence));
            else if (record->epochDictionaryId) references.push_back(L"来源代次 #" + Number(record->epochDictionaryId));
        }
        else if (record)
        {
            const auto relation = ArchivedRelationText(*record);
            if (!relation.empty()) references.push_back(relation);
        }
        else if (archive)
        {
            references.push_back(kRelationshipCoverage);
        }
        page.relationshipCanvas.PublishReferences(references); // 原有引用回退也进入同一专业画布。
    }
    ::InvalidateRect(page.hwnd, &page.graph, FALSE);
}

void ApplyFilter(Page& page);
void UpdateLiveControls(Page& page);

void PresentArchiveRows(Page& page, const Snapshot& archive) {
    const bool chinese = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE;
    page.list.setSharedRows(!chinese && archive.presentationEnglish ? archive.presentationEnglish : archive.presentation);
}

// 语言变化只提交已准备的事件行和行为组文字，保留原始坐标、规则结果及选择。
void RefreshBehaviorLanguage(Page& page)
{
    if (page.behaviorLanguage == ::GetThreadUILanguage())
    {
        return;
    }
    if (!page.liveView) if (const auto* archive = DisplayedArchive(page))
    {
        const bool wasProjecting = page.applyingProjection;
        page.applyingProjection = true;
        PresentArchiveRows(page, *archive);
        page.applyingProjection = wasProjecting;
        ApplyFilter(page);
    }
    if (page.liveView && page.liveProjection)
    {
        const bool chinese = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE;
        const bool wasProjecting = page.applyingProjection;
        page.applyingProjection = true;
        page.list.setSharedRows(!chinese && page.livePresentationEnglish ? page.livePresentationEnglish : page.liveProjection->presentation);
        page.applyingProjection = wasProjecting;
        ApplyFilter(page); // 活预览与归档都只换已准备的文字，保留原包身份与筛选草稿。
    }
    if (!page.behaviorGroup)
    {
        page.behaviorLanguage = ::GetThreadUILanguage();
        UpdateDetails(page);
        return;
    }
    const auto state = CaptureBehaviorTreeState(page, true);
    const bool wasProjecting = page.applyingProjection;
    page.applyingProjection = true;
    const auto tree = page.transferTree.hwnd();
    {
        // 原树在画布背后保持隐藏，语言刷新不能通过重绘开关重新显示它。
        const Ui::ScopedWindowRedrawLock redraw(::IsWindowVisible(tree) ? tree : nullptr);
        TreeView_DeleteItem(tree, page.behaviorGroup);
        ProjectBehaviorTree(page, page.liveView ? nullptr : DisplayedArchive(page), state);
        page.relationshipCanvas.Publish(true); // 语言更新替换了原树句柄，画布同步同一发布代次。
    }
    page.applyingProjection = wasProjecting;
    UpdateDetails(page);
}

// 当前选择的成员状态只读原typed快照；实现与对象菜单共用已采身份解析。
std::wstring SelectedMemberStatus(const Page& page);
// 总览原工具条投影显式线程状态，选择查询与点击执行均在原页面处理。
void PublishSelectedThreadControls(const Page& page, LightNativeControlState& state);
void QuerySelectedThread(Page& page);
void SubmitSelectedThread(Page& page, bool paused);

// typed接纳状态只映射显示，不按阶段文字推导实时控制资格。
const wchar_t* TargetStageText(Ksword::BehaviorAnalysis::ApiTargetStage stage)
{
    using Stage = Ksword::BehaviorAnalysis::ApiTargetStage;
    switch (stage)
    {
    case Stage::Queued: return L"等待处理";
    case Stage::Resolving: return L"解析目标";
    case Stage::Attaching: return L"正在附加";
    case Stage::WaitingOwner: return L"准备监控";
    case Stage::WaitingAgent: return L"等待Agent就绪";
    case Stage::Ready: return L"就绪";
    case Stage::Failed: return L"失败";
    case Stage::Cancelled: return L"已取消";
    case Stage::CleanupPending: return L"等待清退";
    }
    return L"未知";
}

// 输入同一requestId的原目标状态和worker寿命，返回阶段/身份/错误；终态不再承诺等待或重试。
std::wstring TargetStatusText(const Ksword::BehaviorAnalysis::ApiTargetState& target, bool workerActive)
{
    using Stage = Ksword::BehaviorAnalysis::ApiTargetStage;
    const auto stage = !workerActive && target.stage != Stage::Failed && target.stage != Stage::Cancelled ?
        (target.cleanupComplete ? L"已停止" : L"目标清退未确认") :
        target.stage == Stage::Ready && target.active && (!target.ownerReady || !target.agentReady) ?
        L"等待就绪核验" : TargetStageText(target.stage);
    std::wstring text = L"目标 #" + std::to_wstring(target.requestId) + L" · ";
    if (workerActive && !target.active && target.stage == Stage::Ready) text += L"已停止 · ";
    text += stage;
    if (target.target.pid) text += L" · PID " + std::to_wstring(target.target.pid);
    if (target.target.tid) text += L" / TID " + std::to_wstring(target.target.tid);
    if (workerActive && CanContinueApiTarget(target)) text += L" · 已保留挂起，点击继续全部目标放行";
    if (!target.cleanupComplete && (target.stage == Stage::Failed || target.stage == Stage::Cancelled))
    {
        text += L" · 目标清退未确认"; // active尚未回落时也保留失败请求的独立清退事实。
    }
    else if (workerActive && !target.cleanupComplete && !target.active && target.stage != Stage::CleanupPending)
    {
        text += L" · 等待清退"; // 仅原worker仍在执行时沿用等待提示。
    }
    if (target.error) text += L" · Win32 " + std::to_wstring(target.error);
    if (!target.active && target.cleanupComplete && (target.stage == Stage::Failed || target.stage == Stage::Cancelled))
    {
        text += L" · 目标已清退"; // 首错与清退成功同时保留，不退回等待Agent。
    }
    return text;
}

void UpdateStatus(Page& page) {
    UpdateNetworkExportActions(page); // 异步保存结束后恢复当前详情资格，不改变选区或草稿。
    ::EnableWindow(page.memoryPayload, !page.retiring && PayloadSample(page).has_value());
    const auto* windowArchive = page.liveView || page.samplePreview ? nullptr : DisplayedArchive(page);
    const bool canNavigate = windowArchive && (windowArchive->sample ||
        (windowArchive->evidence.identity && !windowArchive->windowReadFailed)) && !page.retiring && !page.catalogBusy &&
        page.task && !page.task->running();
    ::EnableWindow(page.previousWindow, canNavigate && windowArchive->windowRows.HasEarlier(windowArchive->evidence.rows));
    ::EnableWindow(page.nextWindow, canNavigate && page.windowVisits.size() > 1);
    ::EnableWindow(page.latestWindow, canNavigate);
    std::wstring text = page.requestStatus;
    std::wstring empty;
    const auto targets = page.live.ReadApiTargets(); // 本轮原worker纯值，排队成功不能显示为已就绪。
    std::wstring targetStatus;
    for (const auto& target : targets)
    {
        if (!targetStatus.empty()) targetStatus += L"\r\n";
        targetStatus += TargetStatusText(target, page.liveStatus.active); // 后加目标不能覆盖前一请求的失败和未结清退结果。
    }
    if (page.liveView) {
        const bool api = ApiMode(page);
        text = api == page.liveStatus.api.has_value() ? FormatLiveStatus(page.liveStatus) : std::wstring{};
        if (!targetStatus.empty()) text += L"\r\n" + targetStatus;
        if (page.preparingTarget) text += L"\r\n正在准备目标，草稿已冻结…";
        if (!page.liveInputError.empty()) {
            if (!text.empty()) text += L"\r\n";
            text += page.liveInputError;
        }
        if (!api && page.failedEventRowsGeneration == page.live.Generation()) {
            text += L"\r\n事件显示投影失败，原结果保留。";
        }
        if (text.empty()) text = !api ? L"输入自有进程 PID 和 ETW 提供程序 GUID，再开始扫描。" :
            L"选择一种起点并填写参数；点击开始监控执行，切换起点保留草稿。";
        if (page.liveStopRequested && page.liveStatus.active &&
            (page.liveStatus.capture.state == LiveCaptureState::Idle || page.liveStatus.capture.state == LiveCaptureState::Running)) {
            text += L" · 已请求停止";
        }
        if (page.project && !page.liveStatus.active) {
            text += L"\r\n下次扫描写入工程 · " + page.project->manifestPath;
        }
        const auto* result = DisplayedEvidence(page);
        if (result && !result->rows.empty()) {
            text += L"\r\n当前窗口 · 显示 " + std::to_wstring(page.visibleRecords.size()) + L" / " +
                std::to_wstring(result->rows.size()) + L" 条";
            const auto& status = page.liveStatus.capture;
            if (result->identity && (status.sessionEpoch.empty() || result->identity->sampleId !=
                    (status.sampleId.empty() ? status.sessionEpoch : status.sampleId))) {
                text += L" · 上次采集的结果";
            }
            if (!page.followLive) text += page.liveStatus.active ? L" · 展示已暂停，采集仍在后台进行" : L" · 展示已暂停";
            if (page.selected && !EventRecordVisible(page, *page.selected)) {
                text += L" · 已选记录被筛掉";
            }
            empty = L"没有匹配的实时记录";
        } else if (api) {
            const bool live = page.liveStatus.api ? page.liveStatus.api->cooperative || page.liveStatus.api->explicitAttachment || page.liveStatus.api->launched : LiveApiMode(page);
            empty = live ? L"API 活采 · 工程采样" : L"被动 API 原包在停止后从工程采样回放。";
        } else if (page.liveStatus.capture.state == LiveCaptureState::Failed) {
            empty = L"采集失败，请查看状态后重试";
        } else if (page.liveStatus.active) {
            empty = L"等待首条实时记录";
        } else {
            empty = page.liveStatus.capture.pid ? L"本次采集没有可显示的记录" : L"尚未开始实时采集";
        }
    } else if (const auto* archive = DisplayedArchive(page)) {
        const auto& result = archive->evidence;
        if (!page.samplePreview && !page.snapshotStatus.empty()) {
            if (!text.empty()) text += L"\r\n";
            text += page.snapshotStatus;
        }
        const auto ordinal = archive->checkpoint.lastVerifiedOrdinal; // 字节范围对应的已验证段。
        text += page.samplePreview ? L"\r\n选中采样预览  ·  显示 " : L"\r\n当前归档  ·  显示 ";
        text += std::to_wstring(page.visibleRecords.size()) +
            L" / " + std::to_wstring(result.rows.size()) + L" 条预览";
        if (archive->mixedStatus.empty()) {
            if (ordinal > 1) {
                text += L"  ·  已核验 " + std::to_wstring(result.lastSequence.value_or(0)) + L" 条  ·  第 " +
                    std::to_wstring(ordinal) + L" 段";
            }
            text += L"  ·  帧记录 " + std::to_wstring(result.records) +
                L"  ·  帧前缀 " + std::to_wstring(result.framedBytes) + L" / " + std::to_wstring(result.fileBytes) +
                L" B  ·  解码前缀 " + std::to_wstring(result.decodedPrefixBytes) + L" B";
        }
        if (page.selected && !EventRecordVisible(page, *page.selected)) {
            text += L"  ·  已选记录被筛掉";
        }
        if (page.selectedCandidate) text += L"  ·  所选原包已移出表格窗口";
        if (result.opaqueOptionalRecords || result.opaqueRequiredRecords) {
            text += L"  ·  不透明：可选 " + std::to_wstring(result.opaqueOptionalRecords) + L" / 必需 " +
                std::to_wstring(result.opaqueRequiredRecords);
        }
        if (!archive->networkStatus.empty()) text += L"\r\n" + archive->networkStatus;
        if (!page.samplePreview && (archive->sample || !archive->windowReadFailed)) {
            text += L"\r\n来源序号窗口 · " + std::to_wstring((std::max)(std::size_t{1}, page.windowVisits.size()));
            if (page.replayWindowPaused) text += L" · 视图跟随已暂停，返回最近窗口可恢复";
            if (!archive->windowRows.HasEarlier(result.rows)) text += L" · 已核验范围内没有更早窗口";
        }
    }
    if (!page.liveView) {
        const auto* archive = DisplayedArchive(page);
        if (archive && archive->sample && SameLiveReplaySample(*archive->sample, page.liveStatus))
        {
            if (!page.liveStatus.active)
            {
                // 输入为当前归档与Page仍持有的最后确认快照；清单/项目/采样/hash全相等才输出终态全文。
                // 随本次诊断重建并交给原详情，快照被下一会话替换后不为历史补值，也不回写归档。
                text += L"\r\n\r\n" + FormatLiveStatus(page.liveStatus);
            }
            if (!targetStatus.empty()) text += L"\r\n" + targetStatus;
            if (!page.liveInputError.empty()) text += L"\r\n" + page.liveInputError;
            const auto memberStatus = SelectedMemberStatus(page); // 暂停/清退/错误更新不依赖新的归档行。
            if (!memberStatus.empty()) text += L"\r\n" + memberStatus;
        }
        if (page.project && text.find(page.project->manifestPath) == std::wstring::npos) {
            if (!text.empty()) text += L"\r\n";
            text += L"工程 · " + page.project->manifestPath;
        }
        empty = !archive ? (page.project ? L"选择采样或开始新一轮扫描" : L"尚未打开工程") : archive->evidence.rows.empty() ?
            (archive->callback ? L"空批次已核验 · 没有线程创建观测" :
                archive->evidence.diagnostic.empty() ? L"此归档段没有记录" : L"已读前缀没有可显示记录") : L"没有匹配的记录";
        if (!archive && page.currentApiView) {
            text += L"\r\n" + FormatLiveStatus(page.liveStatus);
            empty = page.showNewApiSample ? L"等待本次采样首段发布" : page.requestedSample ?
                L"正在读取本次采样；尚无可显示的已核验归档" : L"本次采集未发布可回放归档，请查看详情";
        }
        if (page.liveStatus.active) {
            text += page.liveStatus.cleanupPending ? L"\r\n实时采集等待清退重试 · 返回实时视图处理" : page.liveStatus.api ?
                (page.liveStatus.api->launched ? L"\r\nEXE 启动采集在后台运行" : page.liveStatus.api->explicitAttachment ? L"\r\n显式 API 附加在后台运行" :
                    page.liveStatus.api->cooperative ? L"\r\n合作 Agent 会话在后台运行" : L"\r\n被动 API 文件跟随在后台运行") :
                L"\r\n实时会话 · PID " + std::to_wstring(page.liveStatus.capture.pid) + L" · 在后台运行";
        }
    }
    const auto timeRange = page.timeline.rangeSummary(); // 已应用范围随原结果显示，不随选中行静默变化。
    if (!timeRange.empty()) text += L"\r\n" + timeRange;
    if (page.workspace)
    {
        const bool changed = page.diagnosticStatus != text;
        page.diagnosticStatus = std::move(text);
        // 工作台摘要保留真实准备、失败及清退阶段；完整原文仍由同一详情编辑器展示。
        if (page.preparingTarget)
        {
            text = L"正在准备目标";
        }
        else if (!page.liveInputError.empty())
        {
            text = page.liveInputError;
        }
        else if (page.liveStatus.cleanupPending)
        {
            text = L"等待清退重试";
        }
        else if (page.liveStatus.api && (!page.liveStatus.api->failure.empty() || page.liveStatus.api->cleanupInProgress ||
            (!page.liveStatus.active && page.liveStatus.api->cleanupUnconfirmed)))
        {
            // 摘要直接消费已发布首错与恢复事实，完整JSON继续由原详情编辑器承担。
            const auto& api = *page.liveStatus.api; // 本轮已冻结回执，不取用户正在编辑的下一轮草稿。
            // 首错原文已在diagnosticStatus中；摘要只说明实际故障，不把内部英文阶段/JSON铺回工作区。
            const bool chinese = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE; // 摘要沿当前界面语言显示。
            if (!api.failure.empty())
            {
                text = chinese ? L"API监控未完成，请查看详情" : L"API monitoring incomplete; see details";
            }
            else if (api.cleanupInProgress)
            {
                text = chinese ? L"正在停止" : L"Stopping";
            }
            else
            {
                text = chinese ? L"API监控未完成" : L"API monitoring incomplete";
            }
            // 清退范围仍由同一终态快照决定，原始首错及诊断全文只保留在详情。
            if (api.cleanupInProgress)
            {
                text += chinese ? L" · 正在清退本次监控" : L" · Cleaning up this monitoring session";
            }
            else if (!page.liveStatus.active)
            {
                if (api.cleanupUnconfirmed)
                {
                    text += chinese ? L" · 本次监控清退未确认，暂不能再次开始" :
                        L" · Session cleanup unconfirmed; cannot start again yet";
                }
                else if (api.cleanupComplete || api.launchCleanupComplete == true)
                {
                    text += chinese ? L" · 本次监控清退已确认" : L" · Session cleanup confirmed";
                }
            } // 未开始承担责任的参数/工程失败不冒充已经完成清退。
        }
        else if (page.liveStatus.capture.state == LiveCaptureState::Failed)
        {
            text = L"采集失败，请查看详情后重试";
        }
        else if (page.liveStatus.active)
        {
            // Ready只取原worker的核验事实，不能用已点击开始或进程存在替代。
            const auto& source = page.liveStatus.api; // 文件跟随没有Agent屏障，沿用其原运行状态。
            const bool awaitingAgent = source && (source->cooperative || source->explicitAttachment || source->launched) &&
                !source->agentReady;
            const auto failed = std::find_if(targets.begin(), targets.end(), [](const auto& target)
            {
                return target.error || target.stage == Ksword::BehaviorAnalysis::ApiTargetStage::Failed ||
                    target.stage == Ksword::BehaviorAnalysis::ApiTargetStage::CleanupPending;
            }); // 后加目标Ready不能隐藏先前请求失败，详情仍列出全部请求。
            text = failed != targets.end() ? TargetStatusText(*failed, page.liveStatus.active) : page.liveStopRequested ? L"正在停止" : !targets.empty() ? TargetStatusText(targets.back(), page.liveStatus.active) :
                awaitingAgent ? L"等待就绪核验" : L"正在运行";
        }
        else
        {
            text = page.liveStatus.capture.state == LiveCaptureState::Idle ? L"尚未开始" : L"已停止";
        }
        text += L" · 事件 " + std::to_wstring(page.visibleRecords.size());
        const auto* shown = page.liveView ? nullptr : DisplayedArchive(page);
        if (shown && (!shown->sample || !SameLiveReplaySample(*shown->sample, page.liveStatus)))
            text = L"历史归档 · " + text; // 当前采集状态和历史事件数分别标识，历史选择不变成活动sample。
        if (shown && shown->sample && !page.samplePreview) {
            if (page.windowReadError) text = L"窗口读取失败，保留原结果；可重读 · " + text;
            else if (page.requestedWindows && page.task->running()) text = L"正在读取窗口 · " + text;
            text += L" · 来源窗口 " + std::to_wstring((std::max)(std::size_t{1}, page.windowVisits.size()));
            if (page.replayWindowPaused) text += L" · 跟随已暂停";
        }
        if (page.selected && !EventRecordVisible(page, *page.selected)) {
            text += L" · 所选原包被当前筛选或时间范围隐藏，详情保留";
        } else if (page.selectedCandidate) {
            text += L" · 所选原包在窗口外，Enter／双击可定位";
        }
        if (page.liveStatus.api && page.liveStatus.api->heldMembers && *page.liveStatus.api->heldMembers)
            text += L" · 已暂停成员 " + std::to_wstring(*page.liveStatus.api->heldMembers);
        if (page.workspace->projectStatus != page.requestStatus || page.workspace->catalogBusy != page.catalogBusy)
        {
            page.workspace->projectStatus = page.requestStatus;
            page.workspace->catalogBusy = page.catalogBusy;
            RefreshBehaviorAnalysisProjectPage(page.workspace);
        }
        if (changed) UpdateDetails(page);
    }
    // 导出属于独立动作；在诊断正文投影之后发布，避免成功、失败或进度改变原记录详情。
    if (!page.networkExportStatus.empty())
    {
        text += L"\r\n" + page.networkExportStatus;
    }
    if (!page.rawLocateStatus.empty()) text += L" · " + page.rawLocateStatus;
    if (text != page.displayedStatus) {
        page.displayedStatus = std::move(text);
        ::SetWindowTextW(page.status, page.displayedStatus.c_str());
    }
    if (const auto* evidence = DisplayedEvidence(page); evidence && !evidence->rows.empty() &&
        page.visibleRecords.empty() && SemanticEventsOnly(page)) {
        empty = L"当前筛选没有语义命中。勾选 API、ETW 或流量可查看对应来源的普通事件。";
    }
    if (empty != page.displayedEmpty) {
        page.displayedEmpty = std::move(empty);
        ::SetWindowTextW(page.projection, page.displayedEmpty.c_str());
    }
    const bool showEmpty = page.visibleRecords.empty(); // 空态仅在没有可见原事件时出现。
    if (static_cast<bool>(::GetWindowLongPtrW(page.projection, GWL_STYLE) & WS_VISIBLE) != showEmpty) {
        ::ShowWindow(page.projection, showEmpty ? SW_SHOW : SW_HIDE);
    }
}

void SetListSelection(Page& page, std::size_t record, bool reveal) {
    const auto& visible = page.list.visibleIndexes();
    const auto it = std::find_if(visible.begin(), visible.end(), [&](std::size_t displayIndex) {
        return EventRecordIndex(page, displayIndex) == record;
    }); // 显示行和原包不是一对一；优先揭示该原包的普通行。
    if (it == visible.end()) return;
    const auto position = static_cast<int>(it - visible.begin());
    ListView_SetItemState(page.list.hwnd(), position, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    if (reveal) ListView_EnsureVisible(page.list.hwnd(), position, FALSE);
}

void SetLiveFollow(Page& page, bool enabled);

void SelectRecord(Page& page, std::size_t index) {
    const bool hadLocateStatus = !page.rawLocateStatus.empty();
    page.rawLocateStatus.clear();
    if (page.selected == index && !page.selectedCandidate && !page.selectedExecution && !page.selectedNativeHistory && !page.selectedFile) {
        if (hadLocateStatus) UpdateStatus(page);
        return;
    }
    page.selectedFile.reset(); // 列表选择恢复事件详情，不保留旧文件节点。
    page.selectedNativeHistory.reset(); // 用户列表选择回到原事件详情。
    page.selectedExecution.reset(); // 用户从列表选择时回到 API/事件详情。
    page.selectedCandidate.reset(); // 列表和时间线主动选择后回到原有记录身份。
    page.selected = index;
    if (page.liveView) page.liveSelection = index;
    else if (page.samplePreview) page.previewSelection = index;
    else page.historySelection = index;
    if (page.liveView && page.followLive && page.liveStatus.active) SetLiveFollow(page, false);
    page.timeline.select(index, true);
    UpdateDetails(page);
    UpdateStatus(page);
}

const EvidenceGroup* SelectedEvidenceGroup(const Page& page, const Snapshot& archive) {
    const auto index = ::SendMessageW(page.evidenceFamily, CB_GETCURSEL, 0, 0);
    if (index <= 0 || static_cast<std::size_t>(index) > archive.evidenceGroups.size()) return nullptr;
    return &archive.evidenceGroups[static_cast<std::size_t>(index - 1)];
}

std::optional<std::size_t> SelectedEvidenceRow(const Page& page, const Snapshot& archive) {
    const auto* group = SelectedEvidenceGroup(page, archive); // 组和原始行来自同一次发布。
    const auto item = ::SendMessageW(page.evidenceRecord, CB_GETCURSEL, 0, 0); // 第零项是选择提示。
    if (!group || item <= 0 || static_cast<std::size_t>(item) > group->rows.size()) return std::nullopt;
    return group->rows[group->rows.size() - static_cast<std::size_t>(item)];
}

void SetEvidenceRecordChoice(Page& page, const Snapshot& archive) {
    const auto index = SelectedEvidenceRow(page, archive);
    page.evidenceRecordChoice = index ? std::optional{CoordinateOf(archive.evidence.rows[*index])} : std::nullopt;
    if (!index && ::GetFocus() == page.locateEvidence) {
        ::SetFocus(::IsWindowEnabled(page.evidenceRecord) ? page.evidenceRecord : page.evidenceFamily);
    }
    ::EnableWindow(page.locateEvidence, index.has_value());
}

// 刷新选定组的倒序原始行。同源窗口重叠时仅更新前后变化的条目。
void RefreshEvidenceRows(Page& page, const Snapshot& archive, const EvidenceGroup* group, bool selectNewest,
    const Snapshot* previous = nullptr) {
    const auto restore = page.evidenceRecordChoice; // 原包坐标在滚动时独立于控件下标。
    const HWND combo = page.evidenceRecord; // 保留原生下拉框及键盘交互。
    std::size_t retained = 0; // 新组前部仍在窗口中的旧行数。
    bool incremental = false; // 控件与前一次发布均匹配时才复用旧行。
    if (previous && group && !group->rows.empty() && ::IsWindowEnabled(combo)) {
        const auto old = std::find_if(previous->evidenceGroups.begin(), previous->evidenceGroups.end(),
            [&](const auto& candidate) { return candidate.key == group->key; }); // 同一稳定关系组。
        if (old != previous->evidenceGroups.end() &&
            ::SendMessageW(combo, CB_GETCOUNT, 0, 0) == static_cast<LRESULT>(old->rows.size() + 1)) {
            const auto sameRecord = [&](std::size_t oldIndex, std::size_t newIndex) {
                const auto& before = previous->evidence.rows[oldIndex]; // 旧组实际原包。
                const auto& after = archive.evidence.rows[newIndex]; // 新组实际原包。
                if (CoordinateOf(before) != CoordinateOf(after)) return false;
                return before.apiClue.empty() ? RecordName(before) == RecordName(after) : before.apiClue == after.apiClue;
            };
            const auto first = std::find_if(old->rows.begin(), old->rows.end(),
                [&](std::size_t index) { return sameRecord(index, group->rows.front()); }); // 旧组第一个保留的坐标。
            retained = static_cast<std::size_t>(old->rows.end() - first);
            incremental = retained <= group->rows.size() && std::equal(first, old->rows.end(), group->rows.begin(), sameRecord);
            // 倒序投影中最旧原包在尾部，从尾端向前移除滚出窗口的行。
            if (incremental) {
                for (auto item = old->rows.size(); item > retained; --item) {
                    ::SendMessageW(combo, CB_DELETESTRING, item, 0);
                }
            }
        }
    }
    bool populated = true; // 插入失败时进入原有不可用状态。
    if (!incremental) {
        retained = 0;
        ::SendMessageW(combo, CB_RESETCONTENT, 0, 0);
        const bool apiGroup = group && !group->rows.empty() &&
            !archive.evidence.rows[group->rows.front()].apiName.empty(); // API目录每项只保留最近原包。
        const auto hint = !group ? L"先选择关系分组" : apiGroup ? L"选择API（定位最近一条）" : L"选择组内记录";
        populated = ::SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(hint)) == 0;
    }
    LRESULT selected = 0; // 恢复坐标仍在窗口中的旧选择。
    if (group && populated) {
        const auto size = group->rows.size(); // 已发布窗口内该组的新节点总数。
        if (!incremental) ::SendMessageW(combo, CB_INITSTORAGE, size, size * 112 * sizeof(wchar_t));
        // 首次打开按倒序追加，增量则按升序将新后缀插入组首，保留旧项。
        for (auto index = retained; index < size && populated; ++index) {
            const auto offset = incremental ? index : size - 1 - index; // 由插入方向选取真实记录。
            const auto& record = archive.evidence.rows[group->rows[offset]]; // 归档行和关系叶项一一对应。
            const auto label = record.apiName.empty() ? RawLocation(record) + L" · " + RecordName(record) :
                RecordName(record) + L" · " + RawLocation(record); // API名称优先，原坐标仍完整保留。
            populated = ::SendMessageW(combo, incremental ? CB_INSERTSTRING : CB_ADDSTRING,
                incremental ? 1 : 0, reinterpret_cast<LPARAM>(label.c_str())) > 0;
        }
        if (restore) {
            const auto found = std::find_if(group->rows.rbegin(), group->rows.rend(), [&](std::size_t index) {
                return *restore == CoordinateOf(archive.evidence.rows[index]);
            }); // 在最终倒序视图中恢复原坐标。
            if (found != group->rows.rend()) selected = found - group->rows.rbegin() + 1;
        }
        if (!selected && selectNewest && size) selected = 1;
    }
    if (!populated) {
        ::SendMessageW(combo, CB_RESETCONTENT, 0, 0);
        ::SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"无法列出组内记录"));
        selected = 0;
    }
    if (::SendMessageW(combo, CB_GETCURSEL, 0, 0) != selected) ::SendMessageW(combo, CB_SETCURSEL, selected, 0);
    if ((!group || !populated) && ::GetFocus() == combo) ::SetFocus(page.evidenceFamily);
    ::EnableWindow(combo, group && populated);
    SetEvidenceRecordChoice(page, archive);
}

void SetEvidenceFamilyChoice(Page& page) {
    const auto* archive = BrowsableArchive(page);
    if (!archive) return;
    const auto* group = SelectedEvidenceGroup(page, *archive);
    const auto key = group ? std::wstring_view(group->key) : std::wstring_view{};
    if (page.evidenceFamilyChoice == key) return;
    page.evidenceFamilyChoice = key;
    page.evidenceRecordChoice.reset();
    RefreshEvidenceRows(page, *archive, group, true);
}

void ResumeArchiveRead(Page& page) {
    if (!page.deferredRead) return;
    const auto [taskIdentity, generation] = *page.deferredRead;
    // 退出原生通知栈后再发布，让下拉框先提交或取消本次选择。
    if (::PostMessageW(page.hwnd, kComplete, taskIdentity, generation)) page.deferredRead.reset();
}

void RestoreEvidenceDropdownSelection(Page& page) {
    const auto dropdown = std::exchange(page.evidenceDropdown, std::nullopt);
    if (dropdown) ::SendMessageW(dropdown->control, CB_SETCURSEL, static_cast<WPARAM>(dropdown->originalSelection), 0);
}

void CancelEvidenceDropdown(Page& page) {
    if (!page.evidenceDropdown) return;
    page.evidenceDropdown->canceled = true;
    ::SendMessageW(page.evidenceDropdown->control, CB_SHOWDROPDOWN, FALSE, 0);
    // A programmatic close may leave no CBN_CLOSEUP to restore the selection.
    RestoreEvidenceDropdownSelection(page);
    ResumeArchiveRead(page);
}

void RefreshEvidenceNavigation(Page& page, const Snapshot* previous) {
    CancelEvidenceDropdown(page);
    const auto* archive = BrowsableArchive(page);
    const auto scope = archive ? archive->evidence.identity : std::nullopt;
    const auto sample = archive ? archive->sample : std::nullopt;
    const auto path = archive ? std::wstring_view(archive->path) : std::wstring_view{};
    if (!page.liveView && (page.evidenceFamilyScope != scope || page.evidenceFamilySample != sample || page.evidenceFamilyPath != path)) {
        page.evidenceFamilyScope = scope;
        page.evidenceFamilySample = sample;
        page.evidenceFamilyPath = path;
        page.evidenceFamilyChoice.clear();
        page.evidenceRecordChoice.reset();
    }
    const HWND focus = ::GetFocus();
    if (!archive && (focus == page.evidenceFamily || focus == page.evidenceRecord || focus == page.locateEvidence)) {
        ::SetFocus(page.filter);
    }
    const bool wasVisible = (::GetWindowLongPtrW(page.evidenceFamily, GWL_STYLE) & WS_VISIBLE) != 0;
    if (wasVisible != (archive != nullptr)) {
        Layout(page);
        for (HWND control : {page.evidenceFamilyLabel, page.evidenceFamily, page.evidenceRecordLabel, page.evidenceRecord, page.locateEvidence}) {
            ::ShowWindow(control, archive ? SW_SHOW : SW_HIDE);
        }
    }
    if (!archive) {
        if (!page.liveView) {
            ::SendMessageW(page.evidenceFamily, CB_RESETCONTENT, 0, 0);
            ::SendMessageW(page.evidenceRecord, CB_RESETCONTENT, 0, 0);
        }
        ::EnableWindow(page.locateEvidence, FALSE);
        return;
    }

    // 只对同一已核验 API 采样应用滚动增量。其它归档仍按原入口提交。
    const bool samePrefix = previous && previous->path == archive->path && previous->sample == sample &&
        previous->evidence.identity == scope && previous->checkpoint.kind == ReplayCheckpointKind::PassiveApi &&
        archive->checkpoint.kind == ReplayCheckpointKind::PassiveApi && previous->checkpoint.lastVerifiedOrdinal &&
        previous->checkpoint.lastVerifiedOrdinal <= archive->checkpoint.lastVerifiedOrdinal;
    if (samePrefix && ::IsWindowEnabled(page.evidenceFamily) && std::ranges::equal(previous->evidenceGroups,
        archive->evidenceGroups, [](const EvidenceGroup& before, const EvidenceGroup& after) {
            return before.key == after.key && before.rows.size() == after.rows.size();
        })) {
        if (const auto* group = SelectedEvidenceGroup(page, *archive)) RefreshEvidenceRows(page, *archive, group, false, previous);
        return;
    }

    ::SendMessageW(page.evidenceFamily, CB_RESETCONTENT, 0, 0);
    bool populated = ::SendMessageW(page.evidenceFamily, CB_ADDSTRING, 0,
        reinterpret_cast<LPARAM>(L"选择关系组")) == 0;
    LRESULT selected = 0;
    for (const auto& group : archive->evidenceGroups) {
        if (!populated) break;
        const auto label = group.label + L"（" + std::to_wstring(group.rows.size()) + L"）";
        const auto index = ::SendMessageW(page.evidenceFamily, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
        populated = index > 0;
        if (populated && page.evidenceFamilyChoice == group.key) selected = index;
    }
    if (!populated) {
        ::SendMessageW(page.evidenceFamily, CB_RESETCONTENT, 0, 0);
        if (focus == page.evidenceFamily || focus == page.evidenceRecord || focus == page.locateEvidence) ::SetFocus(page.filter);
        selected = 0;
    }
    if (!selected) page.evidenceFamilyChoice.clear();
    ::EnableWindow(page.evidenceFamily, populated);
    ::SendMessageW(page.evidenceFamily, CB_SETCURSEL, selected, 0);
    RefreshEvidenceRows(page, *archive, SelectedEvidenceGroup(page, *archive), false, samePrefix ? previous : nullptr);
}

void LocateEvidence(Page& page) {
    if (page.retiring) return;
    const auto* archive = BrowsableArchive(page);
    if (!archive) return;
    const auto index = SelectedEvidenceRow(page, *archive);
    if (!index || page.evidenceRecordChoice != CoordinateOf(archive->evidence.rows[*index])) return;
    // 组内原始行与分类取自同一只读快照。筛选隐藏该行时沿用现有的详情和状态提示。
    ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    SelectRecord(page, *index);
    SetListSelection(page, *index, true);
}

void LocateArchivedRecord(Page& page, const EvidenceRecord& row);

// 选择只预览原详情；只有Enter、双击或画布明确激活允许跨窗口读取。
void LocateTransferCandidate(Page& page, bool activate) {
    if (page.retiring || page.liveView) {
        return;
    }
    page.rawLocateStatus.clear();
    const auto* file = page.transferTree.File(); // 文件节点只提供原归档详情，不获取现场控制资格。
    page.selectedFile = file ? std::optional(*file) : std::nullopt;
    if (file)
    {
        page.selectedExecution.reset();
        page.selectedNativeHistory.reset();
        page.selectedCandidate.reset();
        page.selected.reset();
        page.timeline.select(std::nullopt, false);
        ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        UpdateDetails(page);
        UpdateStatus(page);
        return;
    }
    const auto* execution = page.transferTree.Execution(); // API一致性候选中的原生叶。
    const auto* history = page.transferTree.History(); // 无API依赖的独立历史叶。
    if (execution || history)
    {
        page.selectedExecution = execution ? std::optional(*execution) : std::nullopt;
        page.selectedNativeHistory = history ? std::optional(*history) : std::nullopt; // 均只读，不授实时控制权。
        page.selectedCandidate.reset();
        page.selected.reset();
        page.timeline.select(std::nullopt, false);
        ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED); // 避免旧 API 行仍显示为选中。
        if (page.samplePreview)
        {
            page.previewSelection.reset();
        }
        else
        {
            page.historySelection.reset();
        }
        UpdateDetails(page);
        UpdateStatus(page); // 原生选择清除了API选择，状态同步显示当前来源。
        return;
    }
    const auto* row = SelectedBehaviorRecord(page); // 行为叶复用原列表定位及 ApiRuleDetails 详情。
    if (row && page.liveView && page.liveProjection)
    {
        const auto& rows = page.liveProjection->evidence.rows; // 活行为定位只用同窗口live序号，不伪装归档选择。
        const auto found = std::find_if(rows.begin(), rows.end(), [&](const EvidenceRecord& record) {
            return CoordinateOf(record) == CoordinateOf(*row);
        });
        if (found != rows.end())
        {
            const auto index = static_cast<std::size_t>(found - rows.begin());
            SelectRecord(page, index);
            SetListSelection(page, index, true);
        }
        return;
    }
    if (!row)
    {
        row = page.transferTree.Activate(); // 当前候选双方中的真实 raw 原包。
    }
    const auto* archive = DisplayedArchive(page); // 当前已发布的同采样证据。
    if (!row || !archive) {
        return;
    }
    page.selectedExecution.reset(); // 同一树里的 API 叶仍走原定位路径。
    page.selectedNativeHistory.reset();
    const auto& rows = archive->evidence.rows; // 在有界近期表中按完整物理坐标查找。
    const auto found = std::find_if(rows.begin(), rows.end(), [&](const EvidenceRecord& record) {
        return CoordinateOf(record) == CoordinateOf(*row);
    });
    ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    if (found != rows.end()) {
        const auto index = static_cast<std::size_t>(found - rows.begin()); // 表和详情共享行下标。
        SelectRecord(page, index);
        SetListSelection(page, index, true);
    } else {
        page.selectedCandidate = *row; // 保存真实详情，不把候选原包追加进筛选后的事件表。
        page.selected.reset();
        if (page.samplePreview) {
            page.previewSelection.reset();
        } else {
            page.historySelection.reset(); // 后续同采样发布不恢复无关旧表行。
        }
        page.timeline.select(std::nullopt, false);
        UpdateDetails(page);
        UpdateStatus(page);
        if (activate) LocateArchivedRecord(page, *row);
    }
}

void ApplyFilter(Page& page) {
    wchar_t query[257]{};
    ::GetWindowTextW(page.filter, query, static_cast<int>(std::size(query)));
    const auto matches = Ui::VirtualListView::FilterRowIndexes(page.list.rows(), query);
    std::vector<std::size_t> visible; // 最终显示行按原事件时间排序，每组保持原始＋语义相邻。
    std::vector<std::size_t> visibleRecords; // 同一原记录只向时间线和状态提交一次。
    const auto apiFilters = Monitor::ApiMonitorLightFilters()->Read(); // 原子回读，无文件访问。
    const auto trafficFilters = Network::SharedTrafficFilterSettings(); // UI线程唯一共享活动状态。
    const auto etwFilters = Monitor::SharedMonitorEtwFilters(); // 本次Post投影冻结原owner已应用值。
    page.apiPostRevision = apiFilters->revision;
    page.trafficPostRevision = trafficFilters->revision;
    page.etwPostRevision = etwFilters ? etwFilters->revision : 0;
    if (const auto* evidence = DisplayedEvidence(page)) {
        const auto& records = evidence->rows;
        const bool etwOnly = Checked(page.etwOnly);
        const bool apiOnly = Checked(page.apiOnly);
        const bool networkOnly = Checked(page.networkOnly);
        const auto& rows = page.list.rows(); // 两行的搜索命中合并回同一原包，再展开为完整一组。
        std::vector<bool> textMatch(records.size(), false);
        // 每个原包最多一条紧随的语义行，用连续范围避免每次筛选逐包分配小数组。
        struct RowSpan {
            std::size_t first = 0; // 该包在未筛选投影中的普通行位置。
            std::size_t count = 0; // 普通行及其紧随释义合计；未投影原包保持零。
        };
        std::vector<RowSpan> byRecord(records.size());
        for (const auto displayIndex : matches)
        {
            if (const auto index = EventRecordIndex(page, displayIndex)) textMatch[*index] = true;
        }
        for (std::size_t displayIndex = 0; displayIndex < rows.size(); ++displayIndex)
        {
            if (const auto index = EventRecordIndex(page, displayIndex)) {
                auto& span = byRecord[*index]; // 投影保证同包两行相邻、普通行在前。
                if (!span.count) span.first = displayIndex;
                ++span.count;
            }
        }
        for (std::size_t index = 0; index < records.size(); ++index)
        {
            const auto& row = records[index]; // 来源开关不再承担类别；全不选表示语义视图。
            const bool hasSemantic = byRecord[index].count > 1;
            // 语义命中始终为基底；勾选来源只叠加对应普通事件，不放行无来源元数据。
            const bool sourceMatch = hasSemantic || (apiOnly && !row.apiName.empty()) ||
                (etwOnly && row.etw) || (networkOnly && row.network);
            if (textMatch[index] && sourceMatch && page.timeline.includes(index) && page.timeline.includesTime(index) &&
                MatchesMonitorPostFilters(row, apiFilters->rules.post, trafficFilters->active, etwFilters))
            {
                visibleRecords.push_back(index);
            }
        }
        page.timeline.orderVisible(visibleRecords); // 只比较原事件时钟，语义行没有独立采样时间。
        for (const auto index : visibleRecords)
        {
            const auto& span = byRecord[index]; // 先提交普通行，再提交同包语义行。
            for (std::size_t offset = 0; offset < span.count; ++offset) {
                visible.push_back(span.first + offset);
            }
        }
    }
    const bool reveal = !page.liveView && page.selected && !EventRecordVisible(page, *page.selected);
    const bool wasProjecting = page.applyingProjection; // 重入筛选不能撤销外层快照提交通知屏障。
    page.applyingProjection = true;
    ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    page.visibleRecords = std::move(visibleRecords);
    page.timeline.setVisible(page.visibleRecords);
    page.list.setVisibleIndexes(std::move(visible));
    if (page.selected) SetListSelection(page, *page.selected, reveal);
    page.applyingProjection = wasProjecting;
    UpdateStatus(page);
}

// 输入底色、强调色及0..255覆盖量，返回原生GDI所需实色；语义背景随当前主题实时合成。
COLORREF BlendEventColor(COLORREF base, COLORREF overlay, unsigned alpha)
{
    const auto channel = [alpha](unsigned a, unsigned b) { return (a * (255 - alpha) + b * alpha) / 255; };
    return RGB(channel(GetRValue(base), GetRValue(overlay)), channel(GetGValue(base), GetGValue(overlay)),
        channel(GetBValue(base), GetBValue(overlay)));
}

// 事件表原生适配：整行风险底色、第三列图标和跨末三列语义正文；只绘制当前可见行，不改业务选择。
bool DrawMonitorEventRow(Page& page, const NMHDR& notice, LRESULT& result)
{
    if (notice.hwndFrom != page.list.hwnd() || notice.code != NM_CUSTOMDRAW) return false;
    auto& draw = *reinterpret_cast<NMLVCUSTOMDRAW*>(const_cast<NMHDR*>(&notice));
    if (draw.nmcd.dwDrawStage == CDDS_PREPAINT)
    {
        result = CDRF_NOTIFYITEMDRAW;
        return true;
    }
    if (draw.nmcd.dwDrawStage != CDDS_ITEMPREPAINT) return false;
    const auto position = static_cast<std::size_t>(draw.nmcd.dwItemSpec); // 原生可视下标，不能当原包序号。
    if (position >= page.list.visibleIndexes().size()) return false;
    const auto displayIndex = page.list.visibleIndexes()[position];
    const auto index = EventRecordIndex(page, displayIndex);
    if (!index) return false;
    const auto& row = page.list.rows()[displayIndex];
    const bool semantic = IsMonitorSemanticRow(row);
    const auto& theme = Ui::AppTheme();
    COLORREF background = semantic ? BlendEventColor(theme.panelColor, row.backgroundColor, 48) : theme.panelColor;
    const bool selected = (ListView_GetItemState(page.list.hwnd(), static_cast<int>(position), LVIS_SELECTED) & LVIS_SELECTED) != 0;
    if (selected) background = BlendEventColor(background, theme.accentColor, semantic ? 28 : 48);
    else if (draw.nmcd.uItemState & CDIS_HOT) background = BlendEventColor(background, theme.accentColor, 14);
    // 填充包含尾部空白的整行，选中仍保留严重度色相，不落回系统蓝底覆盖风险提示。
    RECT bounds{};
    RECT client{};
    if (!ListView_GetItemRect(page.list.hwnd(), static_cast<int>(position), &bounds, LVIR_BOUNDS)) return false;
    ::GetClientRect(page.list.hwnd(), &client);
    bounds.left = client.left;
    bounds.right = client.right;
    const HDC dc = draw.nmcd.hdc;
    const int saved = ::SaveDC(dc);
    if (!saved) return false;
    ::IntersectClipRect(dc, bounds.left, bounds.top, bounds.right, bounds.bottom);
    const HBRUSH brush = ::CreateSolidBrush(background);
    ::FillRect(dc, &bounds, brush);
    ::DeleteObject(brush);
    const auto font = reinterpret_cast<HFONT>(::SendMessageW(page.list.hwnd(), WM_GETFONT, 0, 0));
    for (int column = 0; column < 8; ++column)
    {
        if (semantic && column > 5) break; // 语义只占一份完整正文，不伪装为原操作／结果。
        RECT cell{};
        if (!ListView_GetSubItemRect(page.list.hwnd(), static_cast<int>(position), column, LVIR_BOUNDS, &cell)) continue;
        if (column == 0) cell.right = cell.left + ListView_GetColumnWidth(page.list.hwnd(), 0);
        if (semantic && column == 5)
        {
            RECT last{};
            ListView_GetSubItemRect(page.list.hwnd(), static_cast<int>(position), 7, LVIR_BOUNDS, &last);
            cell.right = last.right;
        }
        if (cell.right <= bounds.left || cell.left >= bounds.right) continue;
        cell.left += Scale(6);
        cell.right -= Scale(6);
        if (column == 2 && page.eventIcons)
        {
            const auto& record = DisplayedEvidence(page)->rows[*index];
            const auto* image = MonitorRecordedImage(record); // 缺历史资料时仅通用图标，绝不按PID查当前进程。
            const auto path = image ? Utf8ToWide(image->imagePath) : std::wstring{};
            const auto key = path + L"|" + (image ? std::to_wstring(image->creationFileTime) : L"unknown");
            const int icon = path.empty() ? 0 : page.eventIcons->indexFor(key, [path, key] {
                return Ui::AsyncShellIconLoader::Source{path, key};
            });
            ImageList_Draw(page.eventImages, icon, dc, cell.left, cell.top + (cell.bottom - cell.top - Scale(16)) / 2, ILD_TRANSPARENT);
            cell.left += Scale(22);
        }
        const bool numeric = column == 0 || column == 3 || column == 4;
        Ui::DrawTextLine(dc, row.cells[static_cast<std::size_t>(column)], cell, theme.textColor, font,
            DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | (numeric ? DT_RIGHT : DT_LEFT | DT_END_ELLIPSIS));
    }
    if ((draw.nmcd.uItemState & CDIS_FOCUS) && ::GetFocus() == page.list.hwnd() &&
        !(::SendMessageW(page.list.hwnd(), WM_QUERYUISTATE, 0, 0) & UISF_HIDEFOCUS))
    {
        ::DrawFocusRect(dc, &bounds); // 保留原生键盘焦点，不因自绘取消可访问性。
    }
    ::RestoreDC(dc, saved);
    result = CDRF_SKIPDEFAULT;
    return true;
}

void PresentResults(Page& page, bool refreshLive = false, const Snapshot* previousArchive = nullptr) {
    static const std::vector<EvidenceRecord> empty;
    const auto* evidence = DisplayedEvidence(page);
    const auto* archive = page.liveView ? nullptr : DisplayedArchive(page);
    if (!refreshLive) {
        const bool sameCandidateScope = archive && page.candidateScope == archive->evidence.identity &&
            page.candidateSample == archive->sample && page.candidatePath == archive->path; // 完整范围身份。
        // 时间范围属于采样，而不是最新段；同采样增量发布保留边界，切换采样或独立文件才清除。
        const auto& identity = archive ? archive->evidence.identity : std::optional<SegmentIdentity>{};
        const bool sameTimeScope = identity && page.candidateScope && page.candidateSample == archive->sample &&
            page.candidatePath == archive->path && identity->projectId == page.candidateScope->projectId &&
            identity->sampleId == page.candidateScope->sampleId && identity->streamKind == page.candidateScope->streamKind;
        if (!sameTimeScope) page.timeline.clearTimeRange();
        if (!sameCandidateScope) {
            page.selectedFile.reset();
            page.selectedCandidate.reset();
            page.selectedExecution.reset();
            page.selectedNativeHistory.reset();
        }
        if (sameCandidateScope && page.selectedFile)
        {
            const auto& files = archive->evidence.fileArtifacts; // 只续持同一采样且本轮再次核验的文件证据。
            const auto found = std::find_if(files.begin(), files.end(), [&](const auto& file) {
                return file.ordinal == page.selectedFile->ordinal && file.archiveSha256 == page.selectedFile->archiveSha256;
            });
            page.selectedFile = found == files.end() ? std::nullopt : std::optional(*found);
        }
        if (sameCandidateScope && page.selectedNativeHistory)
        {
            const auto& entries = archive->evidence.nativeExecution.observations; // 新快照重核原物理来源。
            const auto found = std::find_if(entries.begin(), entries.end(), [&](const auto& entry) {
                return Ksword::Evidence::SameNativeExecutionHistory(entry, *page.selectedNativeHistory);
            });
            page.selectedNativeHistory = found != entries.end() ? std::optional(*found) : std::nullopt;
        }
        if (sameCandidateScope && page.selectedExecution)
        {
            const auto& candidates = archive->evidence.nativeExecution.candidates; // 新快照重新核对完整分支来源。
            const auto found = std::find_if(candidates.begin(), candidates.end(), [&](const auto& item) {
                return item.kind == page.selectedExecution->kind && item.nativeOrdinal == page.selectedExecution->nativeOrdinal &&
                    item.nativeSequence == page.selectedExecution->nativeSequence &&
                    item.nativeRecordOffset == page.selectedExecution->nativeRecordOffset &&
                    item.nativeSha256 == page.selectedExecution->nativeSha256 &&
                    CoordinateOf(item.request) == CoordinateOf(page.selectedExecution->request) &&
                    item.write.has_value() == page.selectedExecution->write.has_value() &&
                    (!item.write || CoordinateOf(*item.write) == CoordinateOf(*page.selectedExecution->write));
            });
            if (found == candidates.end())
            {
                page.selectedExecution.reset();
            }
            else
            {
                page.selectedExecution = *found;
            }
        }
        if (sameCandidateScope && page.selectedCandidate) {
            const auto coordinate = CoordinateOf(*page.selectedCandidate); // 只沿用新快照重新核验的原包。
            std::optional<EvidenceRecord> retained; // 候选窗口淘汰后不保留不再发布的旧详情。
            for (const auto& pair : archive->evidence.transferCandidates) {
                if (CoordinateOf(pair.write) == coordinate) {
                    retained = pair.write;
                } else if (CoordinateOf(pair.threadCreate) == coordinate) {
                    retained = pair.threadCreate;
                }
            }
            for (const auto& pair : archive->evidence.apcTransferCandidates) // APC 行续持仍需新快照重新核对。
            {
                if (CoordinateOf(pair.write) == coordinate)
                {
                    retained = pair.write;
                }
                else if (CoordinateOf(pair.queue) == coordinate)
                {
                    retained = pair.queue;
                }
            }
            // pair 为新快照中的上下文双方，只有仍被发布的原行才能续持表外详情。
            for (const auto& pair : archive->evidence.contextTransferCandidates)
            {
                if (CoordinateOf(pair.write) == coordinate)
                {
                    retained = pair.write;
                }
                else if (CoordinateOf(pair.context) == coordinate)
                {
                    retained = pair.context;
                }
            }
            for (const auto& candidate : archive->evidence.nativeExecution.candidates) // 执行树持有的窗口外 API 叶。
            {
                if (CoordinateOf(candidate.request) == coordinate)
                {
                    retained = candidate.request;
                }
                else if (candidate.write && CoordinateOf(*candidate.write) == coordinate)
                {
                    retained = *candidate.write;
                }
            }
            for (const auto& record : archive->evidence.rows)
            {
                if (CoordinateOf(record) == coordinate) retained = record;
            }
            page.selectedCandidate = std::move(retained);
        }
        const bool wasProjecting = page.applyingProjection; // 树重建的同步通知不得改变原选择身份。
        const auto behaviorState = CaptureBehaviorTreeState(page, sameCandidateScope);
        page.applyingProjection = true;
        page.transferTree.Publish(archive ? &archive->evidence : nullptr, sameCandidateScope);
        ProjectBehaviorTree(page, archive, behaviorState);
        page.relationshipCanvas.Publish(sameCandidateScope); // 所有分支完成后再投影，不借用旧树句柄。
        page.applyingProjection = wasProjecting;
        page.candidateScope = archive ? archive->evidence.identity : std::nullopt;
        page.candidateSample = archive ? archive->sample : std::nullopt;
        page.candidatePath = archive ? archive->path : std::wstring{};
        Layout(page); // 有界候选树只占底部视口，保留原详情和表格主要空间。
    }
    else if (page.liveView && page.liveProjection)
    {
        const bool hadBehavior = page.behaviorGroup != nullptr; // 仅行为入口首次出现或消失时更新原区域可见性。
        const auto behaviorState = CaptureBehaviorTreeState(page, true); // 原树仅消费新增冻结结果，不在UI求规则。
        const bool wasProjecting = page.applyingProjection;
        page.applyingProjection = true;
        page.transferTree.Publish(nullptr, false); // 原归档候选不进入直接活预览。
        ProjectBehaviorTree(page, nullptr, behaviorState);
        page.relationshipCanvas.Publish(true);
        page.applyingProjection = wasProjecting;
        if (hadBehavior != (page.behaviorGroup != nullptr))
        {
            Layout(page);
        }
    }
    page.timeline.replace(evidence ? evidence->rows : empty);
    page.timeline.select(page.selected, page.liveView);
    const bool categories = page.timeline.hasCategories();
    const auto enableSource = [&](HWND control, bool enabled) {
        if (!enabled && ::GetFocus() == control) ::SetFocus(page.filter);
        ::EnableWindow(control, enabled);
    };
    enableSource(page.categories, categories);
    // 来源勾选是显示偏好；空来源仍可预选，后续提交数据不会改变用户的选择或采集状态。
    for (const auto source : {page.apiOnly, page.etwOnly, page.networkOnly}) enableSource(source, !page.retiring);
    page.applyingProjection = true;
    if (!refreshLive) RefreshEvidenceNavigation(page, previousArchive);
    ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    if (page.liveView && evidence && page.liveProjection) {
        const bool chinese = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE;
        page.list.setSharedRows(!chinese && page.livePresentationEnglish ? page.livePresentationEnglish : page.liveProjection->presentation);
    } else if (archive) {
        PresentArchiveRows(page, *archive);
    } else {
        page.list.setSharedRows({});
    }
    page.applyingProjection = false;
    ApplyFilter(page);
    if (page.selected && EventRecordVisible(page, *page.selected)) {
        page.timeline.select(page.selected, true); // 新快照恢复真实选择后，瀑布同步定位同一原行。
    }
    if (page.liveView && page.followLive && !page.list.visibleIndexes().empty()) {
        ListView_EnsureVisible(page.list.hwnd(), static_cast<int>(page.list.visibleIndexes().size() - 1), FALSE);
    }
    UpdateDetails(page);
    UpdateLiveControls(page); // 历史或当前归档一经发布就同步动作资格，不等下一轮采集进度。
}

constexpr auto kLegacyApiFollowStatus = L"旧版被动 API 跟随归档未发布检查点，无可回放的记录。";

void ResetSamplePreview(Page& page) {
    if (page.readCanceled) page.readCanceled->store(true, std::memory_order_release);
    page.previewRequest.reset();
    page.previewSelection.reset();
    if (!page.samplePreview) return;
    auto previous = std::exchange(page.samplePreview, {});
    if (!page.liveView) {
        page.selected = page.historySelection;
        PresentResults(page);
    }
    Ui::RetireBackgroundValue(previous);
}

// 清空目录草稿，并在隐藏当前焦点控件前退回打开按钮。
void ClearChoices(Page& page) {
    ResetSamplePreview(page);
    if (page.choices.empty()) return;
    const HWND focus = ::GetFocus(); // 页内当前键盘焦点。
    if (focus == page.sampleChoice || focus == page.replaySample || focus == page.cancelChoice) {
        ::SetFocus(page.open);
    }
    for (HWND control : {page.sampleChoice, page.replaySample, page.cancelChoice}) {
        ::ShowWindow(control, SW_HIDE);
    }
    ::SendMessageW(page.sampleChoice, CB_RESETCONTENT, 0, 0);
    page.choices.clear();
    Layout(page);
}

// 显示读取失败及原请求，当前证据表和已选详情仍属于上次成功发布。
void ShowReadFailure(Page& page, const std::wstring& detail) {
    page.requestStatus = L"读取失败：" + detail + L" · " + page.requestPath;
    if (page.requestedSample) page.requestStatus += L" · " + WideAscii(page.requestedSample->sampleId);
    if (DisplayedArchive(page)) page.requestStatus += L"（保留当前归档）";
    UpdateStatus(page);
}

void UpdateProjectControls(Page& page) {
    ::EnableWindow(page.open, !page.catalogBusy);
    ::EnableWindow(page.createProject, !page.catalogBusy);
    ::EnableWindow(page.retry, !page.catalogBusy && !page.requestPath.empty());
    ::EnableWindow(page.sampleChoice, !page.catalogBusy);
    ::EnableWindow(page.cancelChoice, !page.catalogBusy);
    ::EnableWindow(page.switchView, !page.catalogBusy);
    ::EnableWindow(page.replaySample, !page.catalogBusy && ::SendMessageW(page.sampleChoice, CB_GETCURSEL, 0, 0) >= 0);
    if (page.workspace)
    {
        page.workspace->catalogBusy = page.catalogBusy;
        RefreshBehaviorAnalysisProjectPage(page.workspace);
    }
}

// 发布已提交的项目目录。不同项目的回放各自保有身份。
void PresentCatalog(Page& page, ProjectReplayCatalog catalog, bool created = false, bool preserveView = false) {
    page.catalogBusy = false;
    UpdateProjectControls(page);
    if (!catalog.diagnostic.empty()) {
        auto failure = WideAscii(catalog.diagnostic); // 共用只读目录的失败原因。
        if (catalog.systemError) failure += L" (Win32 " + std::to_wstring(catalog.systemError) + L")";
        ShowReadFailure(page, failure);
        return;
    }
    PublishProjectBreakpointCatalog(page.hwnd, catalog); // 仅向明确宿主发布此轮后台读取的定义，含成功空项目。
    if (page.workspace)
    {
        page.workspace->catalog = std::make_shared<const ProjectReplayCatalog>(catalog);
        SetProjectBreakpointCatalog(page.workspace->breakpoints, catalog);
        RefreshBehaviorAnalysisProjectPage(page.workspace);
    }
    const bool sameProject = page.project && page.project->projectId == catalog.projectId &&
        page.project->manifestPath == catalog.manifestPath;
    std::optional<ProjectReplayRequest> selection;
    const auto current = ::SendMessageW(page.sampleChoice, CB_GETCURSEL, 0, 0);
    if (sameProject && current >= 0 && static_cast<std::size_t>(current) < page.choices.size()) {
        selection = page.choices[static_cast<std::size_t>(current)].request;
    }
    if (sameProject) {
        ::SendMessageW(page.sampleChoice, CB_RESETCONTENT, 0, 0);
        page.choices.clear();
    } else {
        ClearChoices(page);
        page.catalogRefreshPending = false;
        page.historySelection.reset();
        auto previous = std::exchange(page.snapshot, {});
        if (previous) Ui::RetireBackgroundValue(previous);
        if (!page.liveView) page.selected.reset();
    }
    page.project = NativeLiveProject{std::move(catalog.manifestPath), std::move(catalog.projectId), std::move(catalog.revisionId)};
    if (!preserveView || !sameProject) {
        page.requestPath = page.project->manifestPath;
        page.requestedSample.reset();
    }
    page.requestStatus = (created ? L"已新建工程 · " : catalog.recoveredPrevious ? L"已读取上次有效工程目录 · " : L"已打开工程 · ") +
        page.project->manifestPath;
    if (catalog.choices.empty()) {
        if (!preserveView) ResetSamplePreview(page);
        for (HWND control : {page.sampleChoice, page.replaySample, page.cancelChoice}) ::ShowWindow(control, SW_HIDE);
        Layout(page);
        page.requestStatus += L"\r\n工程尚无采样，请开始新一轮扫描。";
        if (!page.liveView) PresentResults(page);
        else UpdateStatus(page);
        UpdateProjectControls(page);
        return;
    }

    // 标题可能重复或过长，列表先显示 UUID，再显示目录里的原始标题。
    page.choices = std::move(catalog.choices);
    for (const auto& choice : page.choices) {
        const auto label = WideAscii(choice.request.sampleId) + L" · " + WideTitle(choice.title);
        const auto index = ::SendMessageW(page.sampleChoice, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
        if (index == CB_ERR || index == CB_ERRSPACE) {
            ClearChoices(page);
            ShowReadFailure(page, L"无法显示采样目录");
            return;
        }
        if (selection == choice.request) ::SendMessageW(page.sampleChoice, CB_SETCURSEL, index, 0);
    }
    if (!preserveView && ::SendMessageW(page.sampleChoice, CB_GETCURSEL, 0, 0) < 0) ResetSamplePreview(page);
    Layout(page);
    for (HWND control : {page.sampleChoice, page.replaySample, page.cancelChoice}) {
        ::ShowWindow(control, page.liveView || page.workspace ? SW_HIDE : SW_SHOW);
    }
    page.requestStatus += L"\r\n选择采样即可预览，点击回放可继续读取。";
    if (!page.liveView) PresentResults(page);
    else UpdateStatus(page);
    UpdateProjectControls(page);
}

// 发布一份成功的加载结果。同一归档重读按记录序号保留原选择。
bool PublishSnapshot(Page& page, Snapshot loaded, const std::optional<WindowNavigation>& navigation = {}) {
    if (loaded.canceled) return false;
    if (navigation && !navigation->resumeFollow && !loaded.sample)
    {
        const auto* current = DisplayedArchive(page); // 独立段翻窗必须仍属于原文件和原段身份。
        if (!current || current->sample || current->path != loaded.path ||
            current->evidence.identity != loaded.evidence.identity ||
            (!current->evidence.fileIdentity.empty() && current->evidence.fileIdentity != loaded.evidence.fileIdentity))
        {
            ShowReadFailure(page, L"独立段文件身份已改变，保留当前窗口；请点击最近窗口重新读取。");
            return false;
        }
    }
    if (navigation && navigation->locate) {
        const auto& locate = *navigation->locate;
        const auto* current = DisplayedArchive(page);
        const auto sameScope = [&](const std::optional<SegmentIdentity>& identity) {
            return identity && identity->projectId == locate.scope.projectId &&
                identity->sampleId == locate.scope.sampleId && identity->streamKind == locate.scope.streamKind;
        };
        // 全部检查在替换快照、重建树及提交栈之前完成；旧详情仍由原快照/候选拥有。
        if (page.liveView || page.samplePreview || !current || current->path != locate.path ||
            current->sample != std::optional{locate.sample} || !sameScope(current->evidence.identity) ||
            loaded.path != locate.path || loaded.sample != std::optional{locate.sample} ||
            !sameScope(loaded.evidence.identity) || navigation->visits.empty() ||
            loaded.window != navigation->visits.back().window ||
            std::none_of(loaded.evidence.rows.begin(), loaded.evidence.rows.end(), [&](const auto& row) {
                return CoordinateOf(row) == locate.coordinate;
            })) {
            ShowReadFailure(page, L"未在原采样的已核验窗口找到目标原包；保留当前窗口和依据详情，可重读原定位请求。");
            return false;
        }
    }
    const bool mixed = !loaded.mixedStatus.empty();
    const bool passiveApi = !mixed && loaded.checkpoint.kind == ReplayCheckpointKind::PassiveApi;
    if (passiveApi && loaded.checkpoint.state == CheckpointState::NotPublished) {
        page.requestStatus = kLegacyApiFollowStatus;
        if (loaded.sample) page.requestStatus += L" · " + WideAscii(loaded.sample->sampleId);
        if (DisplayedArchive(page)) page.requestStatus += L"（保留当前归档）";
        if (!loaded.networkStatus.empty()) page.requestStatus += L"\r\n" + loaded.networkStatus;
        UpdateStatus(page);
        return false;
    }
    if (!mixed && !loaded.checkpoint.lastVerifiedOrdinal && loaded.checkpoint.state == CheckpointState::Pending) {
        page.requestStatus = passiveApi ? L"等待被动 API 第 1 段检查点发布，可重读。" :
            L"等待第 1 段检查点发布，可重读。";
        if (passiveApi && loaded.sample) page.requestStatus += L" · " + WideAscii(loaded.sample->sampleId);
        if (!loaded.networkStatus.empty()) page.requestStatus += L"\r\n" + loaded.networkStatus;
        UpdateStatus(page);
        return false;
    }
    const bool verifiedPending = loaded.checkpoint.state == CheckpointState::Pending &&
        loaded.checkpoint.lastVerifiedOrdinal != 0; // 已核验前缀在当前序号范围内可以没有行。
    if (!loaded.evidence.identity || (!mixed && !verifiedPending &&
        !loaded.evidence.diagnostic.empty() && loaded.evidence.rows.empty())) {
        auto diagnostic = mixed ? loaded.mixedStatus : ReplayDiagnosticText(loaded.evidence);
        if (!loaded.networkStatus.empty()) diagnostic += L"\r\n" + loaded.networkStatus;
        ShowReadFailure(page, diagnostic);
        return false;
    }
    const bool commitsPreview = page.samplePreview && page.samplePreview->sample == loaded.sample;
    const bool restorePreviewSelection = commitsPreview && page.previewSelection.has_value();
    const auto* previousSelectionSnapshot = restorePreviewSelection ? page.samplePreview.get() : page.snapshot.get();
    const auto index = restorePreviewSelection ? page.previewSelection : page.historySelection;
    std::optional<std::size_t> selection; // 同一证据中的新行索引。
    if (previousSelectionSnapshot && index && *index < previousSelectionSnapshot->evidence.rows.size() &&
        previousSelectionSnapshot->path == loaded.path && previousSelectionSnapshot->sample == loaded.sample &&
        previousSelectionSnapshot->evidence.identity == loaded.evidence.identity &&
        previousSelectionSnapshot->callback.has_value() == loaded.callback.has_value() &&
        (!loaded.callback || previousSelectionSnapshot->callback->prefixSha256 == loaded.callback->prefixSha256)) {
        // 项目、采样、流身份一致后，使用真正所属段与归档序号找回原始记录。
        const auto& selected = previousSelectionSnapshot->evidence.rows[*index];
        const auto& rows = loaded.evidence.rows; // 新完成的证据快照。
        const auto found = std::find_if(rows.begin(), rows.end(), [&selected](const auto& row) {
            if (CoordinateOf(row) != CoordinateOf(selected)) return false;
            return selected.apiFamily.empty() || (row.apiFamily == selected.apiFamily &&
                row.apiClue == selected.apiClue && row.preview == selected.preview);
        });
        if (found != rows.end()) selection = static_cast<std::size_t>(found - rows.begin());
    }

    if (navigation) {
        const auto coordinate = navigation->visits.back().selection;
        // 显式最近窗口仍可保留同采样且仍在窗口内的真实选中行。
        if (!navigation->resumeFollow || coordinate) selection.reset();
        if (coordinate) {
            const auto& rows = loaded.evidence.rows;
            const auto found = std::find_if(rows.begin(), rows.end(), [&](const auto& row) {
                return CoordinateOf(row) == *coordinate;
            });
            if (found != rows.end()) selection = static_cast<std::size_t>(found - rows.begin());
        }
    }
    const bool sameWindowSample = page.snapshot && page.snapshot->sample == loaded.sample && page.snapshot->path == loaded.path;
    if (navigation) {
        page.windowVisits = navigation->visits;
        page.replayWindowPaused = !navigation->resumeFollow;
    } else if (!sameWindowSample || page.windowVisits.empty() || page.windowVisits.back().window != loaded.window) {
        page.windowVisits = {{loaded.window, std::nullopt}};
        page.replayWindowPaused = false;
    }

    const auto* previousArchive = DisplayedArchive(page); // 旧快照由下面的共享引用保留到发布结束。
    auto previousPreview = commitsPreview ? std::exchange(page.samplePreview, {}) : std::shared_ptr<const Snapshot>{};
    if (previousPreview) page.previewSelection.reset();
    auto next = std::make_shared<const Snapshot>(std::move(loaded)); // 将发布的数据固化为共享值。
    auto previous = std::exchange(page.snapshot, std::move(next)); // 旧大快照交给后台释放。
    page.historySelection = selection;

    // 分别显示项目提交状态、诊断预览和独立段的扫描状态。
    const auto& result = page.snapshot->evidence;
    const auto& checkpoint = page.snapshot->checkpoint; // 最新段的检查点和后续归档状态。
    if (mixed) {
        page.snapshotStatus = L"混采回放 · " + WideAscii(result.identity->sampleId) + L"\r\n" + page.snapshot->mixedStatus;
    } else if (page.snapshot->callback) {
        page.snapshotStatus = L"KSword 回调批次已核验 · 采集覆盖未知";
    } else if (auto status = DescribeReplayCheckpoint(checkpoint, result); !status.empty()) {
        page.snapshotStatus = std::move(status);
    } else if (checkpoint.state == CheckpointState::NotPublished) {
        page.snapshotStatus = L"未发布终态检查点 · 仅查看 raw 段";
        if (!result.diagnostic.empty()) page.snapshotStatus += L" · " + ReplayDiagnosticText(result);
    } else if (!result.diagnostic.empty()) {
        page.snapshotStatus = (result.diagnostic == "view.scanLimit" ? L"预览范围受限：" : L"部分归档可读：") + ReplayDiagnosticText(result);
    } else {
        page.snapshotStatus = result.opaqueRequiredRecords ? L"只读归档 · 包含无法解释的必需记录" : L"只读归档 · 段内扫描完成";
    }
    if (!mixed) page.snapshotStatus += L" · #" + std::to_wstring(result.identity->ordinal) + L" · " + WideAscii(result.identity->sampleId);
    page.requestStatus.clear();
    if (!page.liveView) {
        if (navigation && navigation->locate) {
            page.selectedCandidate.reset(); // 成功重新核验后，详情改由目标窗口的真实原行提供。
            page.selectedExecution.reset();
            page.selectedNativeHistory.reset();
            page.selectedFile.reset();
        }
        page.selected = page.historySelection;
        PresentResults(page, false, previousArchive);
        if (selection) SetListSelection(page, *selection, true);
        else if (page.list.rowCount()) ListView_EnsureVisible(page.list.hwnd(), 0, FALSE);
    } else {
        UpdateStatus(page);
    }
    if (previous) Ui::RetireBackgroundValue(previous);
    if (previousPreview) Ui::RetireBackgroundValue(previousPreview);
    return true;
}

// 在原异步任务提交冻结的文件或样本请求。新请求代次取代在途旧回执。
void Open(Page& page, std::wstring path, std::optional<ProjectReplayRequest> sample = std::nullopt, bool followPrefix = false,
    std::optional<WindowNavigation> navigation = {}) {
    if (navigation && navigation->locate) {
        path = navigation->locate->path;
        sample = navigation->locate->sample; // 重试不借用后来变化的目录/采样草稿。
    }
    if (path.empty() || page.retiring || page.catalogBusy) return;
    page.rawLocateStatus.clear();
    if (!followPrefix)
    {
        ++page.navigationRevision;
        page.showNewApiSample = false;
        page.currentApiView.reset(); // 用户明确打开历史，即使与owner同采样也不保留旧的自动导航意图。
        // 用户从目录或重读入口打开同一活动采样时也跟随三路；其它采样不受活动通知影响。
        page.replayPrefixAttempt = sample && SameLiveReplaySample(*sample, page.liveStatus) ?
            std::optional{PublishedReplayPrefixes(page.liveStatus)} : std::nullopt;
    }
    // 同一采样的完整回放可接续当前预览及其原始行，失败仍可回看。
    if (!sample || !page.samplePreview || page.samplePreview->sample != sample) ResetSamplePreview(page);
    page.previewRequest = sample;
    const auto* currentArchive = DisplayedArchive(page);
    if (!navigation && page.replayWindowPaused && currentArchive && currentArchive->path == path &&
        currentArchive->sample == sample) {
        navigation = WindowNavigation{page.windowVisits, false}; // 历史窗口重读也只在整次成功后发布。
        if (navigation->visits.empty() || navigation->visits.back().window != currentArchive->window) {
            navigation->visits = {{currentArchive->window, std::nullopt}};
        }
        auto& selection = navigation->visits.back().selection;
        selection.reset();
        if (page.historySelection && *page.historySelection < currentArchive->evidence.rows.size()) {
            selection = CoordinateOf(currentArchive->evidence.rows[*page.historySelection]);
        }
    }
    ReplayWindow window; // 普通同采样重读沿当前窗口；新采样从最近窗口开始。
    if (navigation) window = navigation->visits.back().window;
    else if (currentArchive && currentArchive->path == path && currentArchive->sample == sample) window = currentArchive->window;
    page.requestedWindows = navigation;
    page.windowReadError = false;
    page.requestPath = std::move(path);
    page.requestedSample = std::move(sample);
    ::EnableWindow(page.retry, TRUE);
    page.requestStatus = L"正在读取：" + page.requestPath;
    if (page.requestedSample) page.requestStatus += L" · " + WideAscii(page.requestedSample->sampleId);
    if (page.readCanceled) page.readCanceled->store(true, std::memory_order_release);
    const auto canceled = page.readCanceled = std::make_shared<std::atomic_bool>(false);
    if (!navigation && (!followPrefix || !page.readSession))
    {
        page.readSession = CreateProjectReplayReadSession(); // 用户显式完整重读不复用旧成功前缀。
    }
    const auto readSession = navigation ? std::shared_ptr<ProjectReplayReadSession>{} : page.readSession;
    page.task->request([path = page.requestPath, request = page.requestedSample, canceled, window, readSession] {
            return Load(path, request, ProjectReplayMode::Explicit,
                [canceled] { return canceled->load(std::memory_order_acquire); }, window, readSession);
        },
        [&page, canceled, navigation](std::uint64_t, std::optional<LoadResult>&& loaded, std::exception_ptr error) {
            if (canceled->load(std::memory_order_acquire)) return;
            if (error || !loaded) {
                page.windowReadError = navigation.has_value();
                ShowReadFailure(page, L"后台读取失败");
            } else {
                auto snapshot = std::get<Snapshot>(std::move(*loaded));
                if (snapshot.canceled) return;
                if (navigation && snapshot.windowReadFailed) {
                    page.windowReadError = true;
                    ShowReadFailure(page, L"窗口前缀核验未完成，请重试；保留当前窗口。\r\n" +
                        (snapshot.evidence.diagnostic.empty() ? std::wstring{} : ReplayDiagnosticText(snapshot.evidence)) +
                        L"\r\n" + snapshot.mixedStatus + L"\r\n" + snapshot.networkStatus);
                } else if (PublishSnapshot(page, std::move(snapshot), navigation)) {
                    page.requestedWindows.reset();
                } else if (navigation) {
                    page.windowReadError = true;
                }
            }
            UpdateStatus(page);
        });
    UpdateStatus(page);
}

// 仅明确激活窗口外原包调用；在原单读槽按目标lane上界回放，不插行、不清筛选。
void LocateArchivedRecord(Page& page, const EvidenceRecord& row) {
    const auto* archive = DisplayedArchive(page);
    if (page.liveView || page.retiring || !archive) return;
    const auto refuse = [&](const wchar_t* reason) {
        page.rawLocateStatus = reason;
        UpdateStatus(page);
    };
    if (page.catalogBusy || !page.task || page.task->running()) {
        refuse(L"读取尚未结束，保留原包详情；完成后可再次明确定位");
        return;
    }
    const auto lane = static_cast<std::size_t>(row.lane);
    if (page.samplePreview || !archive->sample || !archive->evidence.identity ||
        archive->path.empty() || archive->sample->manifestPath.empty() || archive->sample->descriptionHash.empty() ||
        archive->sample->projectId.empty() || archive->sample->sampleId.empty() ||
        archive->sample->projectId != archive->evidence.identity->projectId ||
        archive->sample->sampleId != archive->evidence.identity->sampleId ||
        !archive->checkpoint.lastVerifiedOrdinal || archive->checkpoint.state == CheckpointState::NotPublished ||
        archive->checkpoint.state == CheckpointState::NotChecked || !row.segmentOrdinal || !row.sequence ||
        lane >= archive->window.beforeSequence.size()) {
        refuse(L"此来源未提供完整项目检查点及原包身份，仅保留只读详情，不能跨窗口定位");
        return;
    }
    WindowNavigation navigation{page.windowVisits, false};
    if (navigation.visits.empty() || navigation.visits.back().window != archive->window) {
        navigation.visits = {{archive->window, std::nullopt}};
    }
    auto& previousSelection = navigation.visits.back().selection;
    previousSelection.reset();
    if (page.selected && *page.selected < archive->evidence.rows.size()) {
        previousSelection = CoordinateOf(archive->evidence.rows[*page.selected]);
    }
    auto window = archive->window; // 其它lane仍使用各自当前上界，不能用目标序号跨来源比较。
    window.beforeSequence[lane] = row.sequence == (std::numeric_limits<std::uint64_t>::max)() ?
        std::nullopt : std::optional{row.sequence + 1}; // 最大序号没有后继，无上界即可包含它。
    const auto coordinate = CoordinateOf(row);
    navigation.visits.push_back({window, coordinate});
    navigation.locate = RawLocateRequest{archive->path, *archive->sample, *archive->evidence.identity, coordinate};
    page.replayWindowPaused = true; // 冻结请求后即暂停视图续读，失败/取消不让活动进度抢旧窗。
    const auto path = archive->path;
    const auto sample = *archive->sample;
    Open(page, path, sample, false, std::move(navigation));
}

// 导航入口：行为分析事件表 → 历史结果页 → 原动作换行布局。
// 使用未筛选原行构造来源上界，筛选草稿及时间选区仍由原页面按同sample续持。
void NavigateWindow(Page& page, int command) {
    const auto* archive = DisplayedArchive(page);
    if (page.liveView || page.retiring || page.catalogBusy || page.task->running() || !archive ||
        (!archive->sample && (!archive->evidence.identity || archive->windowReadFailed)) ||
        page.samplePreview) return;
    WindowNavigation navigation{page.windowVisits, command == kLatestWindow};
    if (navigation.visits.empty() || navigation.visits.back().window != archive->window) {
        navigation.visits = {{archive->window, std::nullopt}};
    }
    navigation.visits.back().selection.reset();
    if (page.selected && *page.selected < archive->evidence.rows.size()) {
        navigation.visits.back().selection = CoordinateOf(archive->evidence.rows[*page.selected]);
    }
    if (command == kPreviousWindow) {
        if (!archive->windowRows.HasEarlier(archive->evidence.rows)) return;
        navigation.visits.push_back({archive->windowRows.Earlier(archive->window, archive->evidence.rows), std::nullopt});
    } else if (command == kNextWindow) {
        if (navigation.visits.size() < 2) return;
        navigation.visits.pop_back();
    } else {
        navigation.visits = {{ReplayWindow{}, std::nullopt}};
    }
    page.replayWindowPaused = true; // 请求一经发出即停视图跟随；失败也不允许迟到进度抢走旧窗口。
    const auto path = archive->path; // 独立段保留真实文件路径，项目仍由冻结sample请求核验。
    const auto sample = archive->sample; // 可选项目身份；独立段不伪造项目checkpoint。
    Open(page, path, sample, false, std::move(navigation));
}

void OpenCatalog(Page& page, std::wstring path, bool create = false, std::optional<ProjectReplayRequest> replay = {},
    bool preserveView = false) {
    if (path.empty() || page.retiring || page.catalogBusy) return;
    if (!preserveView) {
        ++page.navigationRevision;
        page.showNewApiSample = false;
        page.currentApiView.reset();
        page.requestedWindows.reset();
        page.windowReadError = false;
    }
    const auto navigation = page.navigationRevision;
    if (page.readCanceled) page.readCanceled->store(true, std::memory_order_release);
    page.catalogBusy = true;
    if (!preserveView && !page.samplePreview) page.previewRequest.reset();
    if (!preserveView) {
        page.requestPath = create ? (std::filesystem::path(path) / L"project.ksaproj").wstring() : path;
        page.requestedSample.reset();
    }
    page.requestStatus = (create ? L"正在新建工程 · " : L"正在读取工程 · ") + page.requestPath;
    UpdateProjectControls(page);
    UpdateStatus(page);
    page.task->request([path = std::move(path), create]() -> LoadResult {
            return create ? CreateProjectReplayCatalog(path) : ReadProjectReplayCatalog(path);
        }, [&page, create, preserveView, navigation, replay = std::move(replay)](std::uint64_t, std::optional<LoadResult>&& loaded, std::exception_ptr error) {
            if (error || !loaded) {
                page.catalogBusy = false;
                UpdateProjectControls(page);
                ShowReadFailure(page, create ? L"后台创建工程失败" : L"后台读取工程失败");
                return;
            }
            PresentCatalog(page, std::get<ProjectReplayCatalog>(std::move(*loaded)), create, preserveView);
            if (!replay || page.retiring || navigation != page.navigationRevision) return;
            const auto found = std::find_if(page.choices.begin(), page.choices.end(), [&](const auto& choice) { return choice.request == *replay; });
            if (found != page.choices.end()) {
                ::SendMessageW(page.sampleChoice, CB_SETCURSEL, static_cast<WPARAM>(found - page.choices.begin()), 0);
                UpdateProjectControls(page);
            }
            Open(page, replay->manifestPath, *replay); // 回放层再次核对样本及散列。
        });
}

void RefreshProjectAfterScan(Page& page) {
    if (!page.catalogRefreshPending || page.liveView || page.catalogBusy || page.retiring || !page.project ||
        page.task->running()) return;
    page.catalogRefreshPending = false;
    OpenCatalog(page, page.project->manifestPath, false, {}, true); // 只刷新目录，不清除原回放请求及后续前缀资格。
}

// 默认筛选工程清单，独立段通过诊断筛选打开。
void Browse(Page& page) {
    std::vector<wchar_t> path(32768, L'\0');
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = ::GetAncestor(page.hwnd, GA_ROOT);
    dialog.lpstrFile = path.data();
    dialog.nMaxFile = static_cast<DWORD>(path.size());
    dialog.lpstrFilter = L"BehaviorAnalysis 工程\0project.ksaproj\0独立归档段（诊断）\0*.ksaseg\0";
    dialog.nFilterIndex = 1;
    dialog.lpstrTitle = L"打开 BehaviorAnalysis 工程";
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER | OFN_DONTADDTORECENT;
    if (::GetOpenFileNameW(&dialog)) {
        if (IsProjectReplayManifest(path.data())) OpenCatalog(page, path.data());
        else Open(page, path.data());
    }
    else if (const DWORD error = ::CommDlgExtendedError()) {
        page.requestStatus = L"文件选择失败（" + std::to_wstring(error) + L"）";
        UpdateStatus(page);
    }
}

void BrowseNewProject(Page& page) {
    std::vector<wchar_t> path(32768, L'\0');
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = ::GetAncestor(page.hwnd, GA_ROOT);
    dialog.lpstrFile = path.data();
    dialog.nMaxFile = static_cast<DWORD>(path.size());
    dialog.lpstrTitle = L"新建 BehaviorAnalysis 工程（输入新文件夹名称）";
    dialog.Flags = OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER | OFN_DONTADDTORECENT;
    if (::GetSaveFileNameW(&dialog)) OpenCatalog(page, path.data(), true);
    else if (const DWORD error = ::CommDlgExtendedError()) {
        page.requestStatus = L"工程位置选择失败（" + std::to_wstring(error) + L"）";
        UpdateStatus(page);
    }
}

void BrowseApi(Page& page) {
    const bool launched = LaunchApiMode(page); // 两个独立草稿只有对应来源可被选择器替换。
    std::vector<wchar_t> path(32768, L'\0');
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = page.targetPopup ? page.targetPopup : ::GetAncestor(page.hwnd, GA_ROOT);
    dialog.lpstrFile = path.data();
    dialog.nMaxFile = static_cast<DWORD>(path.size());
    dialog.lpstrFilter = launched ? L"程序 (*.exe)\0*.exe\0" : L"API JSONL\0*.jsonl\0";
    dialog.lpstrTitle = launched ? L"选择普通 AMD64 EXE" : L"选择已授权的本地 API JSONL";
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER | OFN_DONTADDTORECENT;
    if (::GetOpenFileNameW(&dialog)) {
        ::SetWindowTextW(launched ? page.apiExecutable : page.apiPath, path.data());
        page.liveInputError.clear();
    } else if (const DWORD error = ::CommDlgExtendedError()) {
        page.liveInputError = L"文件选择失败（" + std::to_wstring(error) + L"）";
    }
    UpdateStatus(page);
}

const ProjectReplayRequest* SelectedSample(const Page& page) {
    const auto selected = ::SendMessageW(page.sampleChoice, CB_GETCURSEL, 0, 0); // 草稿中的采样索引。
    if (selected < 0 || static_cast<std::size_t>(selected) >= page.choices.size()) return nullptr;
    return &page.choices[static_cast<std::size_t>(selected)].request;
}

void PreviewSelectedSample(Page& page) {
    if (page.liveView || page.retiring || page.catalogBusy || page.choices.empty()) return;
    const auto* selected = SelectedSample(page);
    ::EnableWindow(page.replaySample, selected != nullptr);
    if (selected && page.previewRequest == *selected) return;
    ++page.navigationRevision;
    page.showNewApiSample = false;
    page.currentApiView.reset();
    page.requestedWindows.reset();
    page.windowReadError = false;
    ResetSamplePreview(page);
    if (!selected) {
        page.requestStatus = L"选择采样即可预览。";
        UpdateStatus(page);
        return;
    }

    const auto request = *selected;
    page.previewRequest = request;
    page.requestStatus = L"正在预览采样 · " + WideAscii(request.sampleId);
    UpdateStatus(page);
    const auto canceled = page.readCanceled = std::make_shared<std::atomic_bool>(false);
    page.task->request([request, canceled] {
            return Load(request.manifestPath, request, ProjectReplayMode::SelectionPreview,
                [canceled] { return canceled->load(std::memory_order_acquire); });
        },
        [&page, request, canceled](std::uint64_t, std::optional<LoadResult>&& loaded, std::exception_ptr error) {
            if (canceled->load(std::memory_order_acquire) || page.retiring || page.previewRequest != request) return;
            auto* preview = !error && loaded ? std::get_if<Snapshot>(&*loaded) : nullptr;
            if (preview && preview->canceled) return;
            const auto sample = WideAscii(request.sampleId);
            const bool mixed = preview && !preview->mixedStatus.empty();
            const bool passiveApi = preview && !mixed && preview->checkpoint.kind == ReplayCheckpointKind::PassiveApi;
            if (preview && preview->evidence.diagnostic == "replaySelectionLimit") {
                page.requestStatus = L"采样 " + sample + L" 的 raw 段超过预览上限，请点击回放。";
            } else if (passiveApi && preview->checkpoint.state == CheckpointState::NotPublished) {
                page.requestStatus = std::wstring(kLegacyApiFollowStatus) + L" · " + sample;
            } else if (preview && !mixed && preview->checkpoint.state == CheckpointState::Pending) {
                page.requestStatus = L"采样 " + sample + (passiveApi ? L" 的被动 API 首段检查点尚未发布，可点击回放重试。" :
                    L" 的首段检查点尚未发布，可点击回放重试。");
            } else if (!preview || !preview->evidence.identity ||
                (!mixed && !preview->evidence.diagnostic.empty() && preview->evidence.rows.empty())) {
                page.requestStatus = L"无法预览采样 " + sample;
                if (!preview || preview->evidence.diagnostic != kUnsupportedRawSource) {
                    page.requestStatus += L"，请点击回放重试。";
                }
                if (preview) page.requestStatus += mixed ? L"\r\n" + preview->mixedStatus : L" · " + ReplayDiagnosticText(preview->evidence);
            } else {
                page.requestStatus = L"快速预览 · " + sample;
                if (mixed) {
                    page.requestStatus += L" · 混采\r\n" + preview->mixedStatus;
                } else if (preview->callback) {
                    page.requestStatus += L" · KSword 回调批次已核验 · 采集覆盖未知";
                } else {
                    page.requestStatus += DescribeReplayPreview(preview->checkpoint, preview->evidence);
                }
                page.samplePreview = std::make_shared<const Snapshot>(std::move(*preview));
                if (!page.liveView) {
                    page.selected = page.previewSelection;
                    PresentResults(page);
                    if (page.list.rowCount()) ListView_EnsureVisible(page.list.hwnd(), 0, FALSE);
                    return;
                }
            }
            if (preview && !preview->networkStatus.empty()) page.requestStatus += L"\r\n" + preview->networkStatus;
            UpdateStatus(page);
        });
}

void ReplaySelectedSample(Page& page) {
    if (const auto* selected = SelectedSample(page)) {
        const auto request = *selected;
        Open(page, request.manifestPath, request);
    }
}

bool CanReplayApi(const Page& page) {
    const auto& status = page.liveStatus;
    return status.api && (!status.active || status.capture.verifiedSegments || status.api->networkPublishedOrdinal ||
        status.api->etwPublishedOrdinal || status.api->filePublishedOrdinal) && page.project && !status.capture.sampleId.empty() &&
        !status.api->sampleDescriptionHash.empty() && status.api->manifestPath == page.project->manifestPath &&
        status.capture.projectId == page.project->projectId;
}

// 沿用现有活动显示节拍和单个后台读取槽；任一路独立提交都可触发同采样回放。
void RefreshCommittedApiPrefix(Page& page) {
    if (page.replayWindowPaused || !page.requestedSample || !CanReplayApi(page) || page.liveView || page.retiring ||
        page.catalogBusy || page.task->running() || !::IsWindowVisible(page.hwnd) ||
        page.previewRequest != page.requestedSample) return;
    const auto& request = *page.requestedSample; // 由用户明确打开的当前回放。
    const auto& live = page.liveStatus; // 现有显示节拍已从采集所有者取到的只读回执。
    if (!SameLiveReplaySample(request, live)) return;
    // 用户可能在首条活动回执提供sample身份之前已打开该采样，身份到达后才允许跟随。
    if (!page.replayPrefixAttempt) page.replayPrefixAttempt.emplace();
    auto& attempted = *page.replayPrefixAttempt;
    if (page.snapshot && page.snapshot->sample == page.requestedSample)
    {
        // 在途读取可能已经包含较新的提交，按实际核验水位跳过随后到达的同版本通知。
        attempted.api = (std::max)(attempted.api, page.snapshot->checkpoint.lastVerifiedOrdinal);
        attempted.etw = (std::max)(attempted.etw, page.snapshot->etwVerifiedOrdinal);
        attempted.network = (std::max)(attempted.network, page.snapshot->networkVerifiedOrdinal);
    }
    const auto published = PublishedReplayPrefixes(live);
    if (published.api <= attempted.api && published.etw <= attempted.etw && published.network <= attempted.network &&
        published.files <= attempted.files) return;
    // 先记录尝试，再排入原读取槽；坏段不会因后续无变化活动通知无限重读。
    attempted.api = (std::max)(attempted.api, published.api);
    attempted.etw = (std::max)(attempted.etw, published.etw);
    attempted.network = (std::max)(attempted.network, published.network);
    attempted.files = (std::max)(attempted.files, published.files);
    Open(page, request.manifestPath, request, true);
}

void UpdateLiveMode(Page& page) {
    const auto startMode = static_cast<int>(::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0));
    if (page.displayedStartMode != startMode)
    {
        if (page.displayedStartMode == 2) page.attachProcessDraft = {WindowText(page.apiPid), page.processIdentity};
        if (page.displayedStartMode == 5) page.shellcodeProcessDraft = {WindowText(page.apiPid), page.processIdentity};
        if (startMode == 2 || startMode == 5)
        {
            const auto& draft = startMode == 2 ? page.attachProcessDraft : page.shellcodeProcessDraft;
            page.updatingProcessChoices = true;
            ::SetWindowTextW(page.apiPid, draft.text.c_str());
            page.processIdentity = draft.identity;
            page.updatingProcessChoices = false;
        }
        page.displayedStartMode = startMode;
    }
    // 共用三个原生复选框，但PE与PowerShell草稿分别保存；只在模式改变时装载。
    const bool nextPowerShell = PowerShellLaunchMode(page);
    if (page.showingPowerShell != nextPowerShell)
    {
        auto& previous = page.showingPowerShell ? page.powerShellDraft : page.peDraft;
        previous = {Checked(page.apiAdministrator), Checked(page.apiExplorerParent), Checked(page.apiHoldAtStart)};
        const auto& next = nextPowerShell ? page.powerShellDraft : page.peDraft;
        ::SendMessageW(page.apiAdministrator, BM_SETCHECK, next.administrator ? BST_CHECKED : BST_UNCHECKED, 0);
        ::SendMessageW(page.apiExplorerParent, BM_SETCHECK, next.explorerParent ? BST_CHECKED : BST_UNCHECKED, 0);
        ::SendMessageW(page.apiHoldAtStart, BM_SETCHECK, next.hold ? BST_CHECKED : BST_UNCHECKED, 0);
        page.showingPowerShell = nextPowerShell;
    }
    const bool api = ApiMode(page);
    const bool file = api && !LiveApiMode(page);
    const bool targetForm = page.liveView || page.targetPopup;
    for (const auto control : {page.livePauseAll, page.liveResumeTransfer})
    {
        ::ShowWindow(control, page.liveView && api && !file ? SW_SHOW : SW_HIDE);
    }
    ::ShowWindow(::GetParent(page.apiParameters.Body()), targetForm && api ? SW_SHOW : SW_HIDE);
    for (const auto control : {page.livePid, page.liveProvider}) ::ShowWindow(control, page.liveView && !api ? SW_SHOW : SW_HIDE);
    ::ShowWindow(page.apiSource, page.liveView && api ? SW_SHOW : SW_HIDE);
    for (const auto control : {page.apiPid, page.apiCreation, page.apiPidLabel, page.apiCreationLabel})
    {
        ::ShowWindow(control, page.liveView && api && !LaunchApiMode(page) ? SW_SHOW : SW_HIDE);
    }
    const bool process = targetForm && api && (startMode == 2 || startMode == 5);
    for (const auto control : {page.apiPid, page.apiPidLabel, page.processRefresh})
    {
        ::ShowWindow(control, process ? SW_SHOW : SW_HIDE);
    }
    for (const auto control : {page.apiCreation, page.apiCreationLabel, page.apiSource}) ::ShowWindow(control, SW_HIDE);
    for (const auto control : page.startModes) ::ShowWindow(control, targetForm && api ? SW_SHOW : SW_HIDE);
    for (const auto control : {page.shellcodeLabel, page.shellcode, page.wholeProcess})
    {
        ::ShowWindow(control, process && startMode == 5 ? SW_SHOW : SW_HIDE);
    }
    for (const auto control : {page.tidLabel, page.existingTid})
    {
        ::ShowWindow(control, targetForm && api && startMode == 6 ? SW_SHOW : SW_HIDE);
    }
    for (const auto control : {page.apiExecutable, page.apiExecutableBrowse, page.apiExecutableLabel})
    {
        ::ShowWindow(control, targetForm && api && LaunchApiMode(page) && !PowerShellLaunchMode(page) ? SW_SHOW : SW_HIDE);
    }
    const bool launched = targetForm && api && LaunchApiMode(page);
    const bool powershell = launched && PowerShellLaunchMode(page);
    for (const auto control : {page.apiArguments, page.apiArgumentText})
    {
        ::ShowWindow(control, launched && !powershell ? SW_SHOW : SW_HIDE);
    }
    for (const auto control : {page.apiAdministrator, page.apiExplorerParent, page.apiHoldAtStart})
    {
        ::ShowWindow(control, launched ? SW_SHOW : SW_HIDE);
    }
    for (const auto control : {page.apiPowerShellLabel, page.apiPowerShellCommand})
    {
        ::ShowWindow(control, powershell ? SW_SHOW : SW_HIDE);
    }
    ::ShowWindow(page.autoTransfer, !page.targetPopup && page.liveView && api && LiveApiMode(page) ? SW_SHOW : SW_HIDE);
    for (const auto control : {page.apiSession, page.apiBrowse, page.apiPath}) ::ShowWindow(control, page.liveView && file ? SW_SHOW : SW_HIDE);
    ::ShowWindow(page.apiSourceLabel, targetForm && api ? SW_SHOW : SW_HIDE);
    for (const auto control : {page.apiNetworkTrafficLabel, page.apiNetworkTraffic, page.apiCaptureAgentEtw})
    {
        ::ShowWindow(control, !page.targetPopup && page.liveView && api ? SW_SHOW : SW_HIDE);
    }
    for (const auto control : {page.apiSessionLabel, page.apiPathLabel}) ::ShowWindow(control, page.liveView && file ? SW_SHOW : SW_HIDE);
    for (const auto control : {page.apiDurationLabel, page.apiDuration}) {
        ::ShowWindow(control, !page.targetPopup && page.liveView && api && !file ? SW_SHOW : SW_HIDE);
    }
    ::SendMessageW(page.apiPid, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(file ? L"归档源 PID" : L"目标 PID"));
    ::ShowWindow(page.liveApi, page.liveView ? SW_SHOW : SW_HIDE);
    for (const auto source : {page.apiOnly, page.etwOnly, page.networkOnly}) ::ShowWindow(source, SW_SHOWNA);
    ::EnableWindow(page.filter, TRUE);
    ::SetWindowTextW(page.liveStart, file ? L"开始跟随" : L"开始采集");
    ::SetWindowTextW(page.liveFollow, api || (!page.liveView && page.liveStatus.api) ?
        (page.liveStatus.active ? L"返回当前采样" : L"返回最近采样") : page.followLive ? L"暂停跟随" : L"恢复实时");
}

void UpdateLiveControls(Page& page) {
    const bool busy = page.liveStatus.active;
    const bool retry = page.liveStatus.cleanupPending;
    const bool apiControl = page.live.ApiControlAvailable(); // 原状态源同步核对Agent、目标准入及停止意图。
    const auto enable = [&](HWND control, bool enabled) {
        if (enabled != static_cast<bool>(::IsWindowEnabled(control))) {
            if (!enabled && ::GetFocus() == control) ::SetFocus(page.switchView);
            ::EnableWindow(control, enabled);
        }
    };
    const auto targets = page.live.ReadApiTargets(); // 同次按钮投影共用一份目标快照，迭代器不跨临时容器。
    const bool unresolvedTarget = std::any_of(targets.begin(), targets.end(), [](const auto& target)
    {
        return !target.cleanupComplete && (target.error || !target.active ||
            target.stage == Ksword::BehaviorAnalysis::ApiTargetStage::CleanupPending);
    }); // 失败目标仍由原worker清退；按钮与真正提交均等待其clean。
    enable(page.liveStart, !page.retiring && !page.apiConfirming && !page.preparingTarget && !unresolvedTarget &&
        !page.filterEdits->running() && page.project.has_value() && ((!busy && page.live.Ready()) ||
        (apiControl && DisplayedApiSession(page) && !page.liveStopRequested)));
    const bool displayedSession = DisplayedApiSession(page); // 历史另一sample不借当前活动会话控制。
    enable(page.liveStop, (busy || retry) && !page.retiring && (!page.liveStopRequested || retry)); // 停止当前worker请求，未登记sample或仅剩清退责任也保留入口。
    const auto& api = page.liveStatus.api;
    const bool canControl = apiControl && api && displayedSession && !page.liveStopRequested;
    enable(page.livePauseAll, canControl && !api->pauseRequested);
    const bool heldTarget = std::any_of(targets.begin(), targets.end(), [](const auto& target) {
        return CanContinueApiTarget(target);
    });
    enable(page.liveResumeTransfer, canControl && (api->pauseRequested || heldTarget));
    enable(page.liveFollow, ApiMode(page) || (!page.liveView && page.liveStatus.api) ?
        !page.retiring && !page.catalogBusy && HasCurrentApiSession(page) : busy || page.liveProjection.has_value());
    if (page.liveStatus.api && (ApiMode(page) || !page.liveView))
        ::SetWindowTextW(page.liveFollow, busy ? L"返回当前采样" : L"返回最近采样");
    for (const auto control : {page.liveApi, page.apiSource, page.apiPid, page.apiSession, page.apiCreation, page.apiBrowse, page.apiDuration}) enable(control, !busy && !page.retiring);
    enable(page.apiExecutableBrowse, !busy && !page.retiring); // 运行期间冻结EXE选择，已有草稿不被实际PID改写。
    for (const auto control : {page.apiArguments, page.apiAdministrator, page.apiExplorerParent,
        page.apiHoldAtStart, page.apiPowerShellCommand})
    {
        enable(control, !busy && !page.retiring);
    }
    enable(page.apiArgumentText, !busy && !page.retiring && Checked(page.apiArguments));
    const bool editTarget = !page.retiring && !page.preparingTarget && !page.apiConfirming;
    for (const auto control : {page.apiPid, page.processRefresh, page.apiExecutableBrowse, page.apiArguments,
        page.apiAdministrator, page.apiExplorerParent, page.apiHoldAtStart, page.apiPowerShellCommand,
        page.shellcode, page.wholeProcess, page.existingTid}) enable(control, editTarget);
    for (const auto mode : page.startModes) enable(mode, editTarget);
    enable(page.apiArgumentText, editTarget && Checked(page.apiArguments));
    ::SetWindowTextW(page.liveStart, ApiMode(page) ? (busy ? L"添加目标" : L"开始监控") : L"开始采集");
    enable(page.autoTransfer, !busy && !page.retiring);
    enable(page.apiNetworkTraffic, ApiMode(page) && LiveApiMode(page) && !busy && !page.retiring);
    enable(page.apiCaptureAgentEtw, ApiMode(page) && LiveApiMode(page) && !busy && !page.retiring); // 不清除禁用草稿。
    const wchar_t* stopText = retry ? L"重试清退" : L"停止采集";
    wchar_t current[32]{};
    ::GetWindowTextW(page.liveStop, current, static_cast<int>(std::size(current)));
    if (std::wstring_view(current) != stopText) ::SetWindowTextW(page.liveStop, stopText);
    const bool canAdd = canControl && !page.preparingTarget && !page.filterEdits->running() && page.project &&
        page.project->manifestPath == api->manifestPath && page.project->projectId == page.liveStatus.capture.projectId;
    if (page.targetSubmit) {
        enable(page.targetSubmit, canAdd && page.targetGeneration == page.live.Generation() &&
            page.targetSample == page.liveStatus.capture.sampleId);
        const std::wstring latest = targets.empty() ? L"来源和筛选沿用此采样；选择目标后显式添加。" : TargetStatusText(targets.back(), page.liveStatus.active);
        const auto text = L"采样 " + WideAscii(page.targetSample) + L"\r\n" +
            (page.preparingTarget ? std::wstring(L"正在准备冻结目标…") : !page.liveInputError.empty() ? page.liveInputError : latest);
        if (WindowText(page.targetStatus) != text) ::SetWindowTextW(page.targetStatus, text.c_str());
    }
    if (page.targetSource && page.workspace && page.workspace->controlPort) {
        LightNativeControlState state;
        const auto* archive = DisplayedArchive(page); // 选择切换通知原工具条重读资格，不新增刷新任务。
        state.sampleId = !page.liveView && archive && archive->sample ? archive->sample->sampleId : std::string{};
        state.enabled[static_cast<std::size_t>(LightNativeControlAction::AddTarget)] = canAdd;
        state.scope = canControl ? L"当前采样 " + WideAscii(page.liveStatus.capture.sampleId) : L"需要当前工程中可添加目标的活动采样。";
        if (!targets.empty()) state.scope += L"\r\n" + TargetStatusText(targets.back(), page.liveStatus.active);
        PublishSelectedThreadControls(page, state); // 只读所选线程事实，不在周期刷新中Query。
        page.workspace->controlPort->Publish(page.targetSource, std::move(state));
        page.workspace->controlPort->NotifyExecutionChanged(); // 复用原采集状态刷新；隐藏断点页也能更新完整entry及原请求终态。
    }
}

void SubmitStartDraft(Page& page);
LRESULT CALLBACK NavigateControls(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data);

// 借出并归还唯一参数视口；关闭仅保留草稿，不取消原worker已经受理的请求。
void CloseTargetPopup(Page& page) {
    const HWND popup = std::exchange(page.targetPopup, nullptr);
    if (!popup) return;
    ::SetParent(::GetParent(page.apiParameters.Body()), page.hwnd);
    page.targetSubmit = page.targetClose = page.targetStatus = nullptr;
    ::DestroyWindow(popup);
    UpdateLiveMode(page);
    Layout(page);
}

LRESULT CALLBACK TargetPopupProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* page = reinterpret_cast<Page*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        page = static_cast<Page*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
        page->targetPopup = hwnd;
    }
    if (!page) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE:
        page->targetSubmit = Ui::CreateButton(hwnd, IDOK, L"添加到此采样", 0, 0, 1, 1, Ui::ButtonRole::Primary);
        page->targetClose = Ui::CreateButton(hwnd, IDCANCEL, L"关闭并保留草稿", 0, 0, 1, 1);
        page->targetStatus = Ui::CreateText(hwnd, 0, L"", 0, 0, 1, 1);
        ::SetWindowSubclass(page->targetSubmit, NavigateControls, 1, reinterpret_cast<DWORD_PTR>(page));
        ::SetWindowSubclass(page->targetClose, NavigateControls, 1, reinterpret_cast<DWORD_PTR>(page));
        ::SetParent(::GetParent(page->apiParameters.Body()), hwnd);
        UpdateLiveMode(*page);
        UpdateLiveControls(*page);
        Layout(*page);
        return 0;
    case WM_SIZE: Layout(*page); return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK && HIWORD(wp) == BN_CLICKED) { SubmitStartDraft(*page); UpdateLiveControls(*page); return 0; }
        if (LOWORD(wp) == IDCANCEL) { CloseTargetPopup(*page); return 0; }
        return ::SendMessageW(page->hwnd, message, wp, lp);
    case WM_DRAWITEM: Ui::DrawThemedButton(*reinterpret_cast<DRAWITEMSTRUCT*>(lp)); return TRUE;
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORSTATIC: return ::SendMessageW(page->hwnd, message, wp, lp);
    case WM_CLOSE: CloseTargetPopup(*page); return 0;
    case WM_DESTROY:
        if (page->targetPopup == hwnd) {
            page->targetPopup = nullptr;
            ::SetParent(::GetParent(page->apiParameters.Body()), page->hwnd);
            page->targetSubmit = page->targetClose = page->targetStatus = nullptr;
            UpdateLiveMode(*page);
            Layout(*page);
        }
        return 0;
    case WM_GETMINMAXINFO:
        reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = {Scale(320), Scale(300)};
        return 0;
    case WM_ERASEBKGND: {
        RECT area{}; ::GetClientRect(hwnd, &area);
        ::FillRect(reinterpret_cast<HDC>(wp), &area, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_NCDESTROY: ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0); break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

void OpenTargetPopup(Page& page) {
    if (page.targetPopup) { ::ShowWindow(page.targetPopup, SW_SHOWNORMAL); ::SetForegroundWindow(page.targetPopup); return; }
    const auto live = page.live.ReadStatus();
    if (page.retiring || !page.live.ApiControlAvailable() || !DisplayedApiSession(page) || !page.project ||
        !live.api || live.api->manifestPath != page.project->manifestPath ||
        live.capture.projectId != page.project->projectId || page.liveStopRequested) return;
    WNDCLASSW wc{};
    wc.lpfnWndProc = TargetPopupProc; wc.hInstance = ::GetModuleHandleW(nullptr);
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW); wc.lpszClassName = L"KswordLight.BehaviorAnalysisAddTarget";
    if (!::RegisterClassW(&wc) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return;
    page.targetGeneration = page.live.Generation();
    page.targetSample = live.capture.sampleId;
    RECT work{}; ::SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    const int width = (std::min)(Scale(600), static_cast<int>(work.right - work.left));
    const int height = (std::min)(Scale(720), static_cast<int>(work.bottom - work.top));
    ::CreateWindowExW(WS_EX_CONTROLPARENT | WS_EX_TOOLWINDOW, wc.lpszClassName, L"添加目标到当前采样",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN, work.left + (work.right - work.left - width) / 2,
        work.top + (work.bottom - work.top - height) / 2, width, height,
        ::GetAncestor(page.hwnd, GA_ROOT), nullptr, wc.hInstance, &page);
}

void SetLiveFollow(Page& page, bool enabled) {
    page.followLive = enabled;
    if (!ApiMode(page)) ::SetWindowTextW(page.liveFollow, enabled ? L"暂停跟随" : L"恢复实时");
}

void ReplayLiveApi(Page& page);

void RefreshLive(Page& page) {
    const bool wasActive = page.liveStatus.active;
    const bool hadReturn = HasCurrentApiSession(page);
    const bool hadArchiveControls = ActiveApiArchive(page);
    page.liveStatus = page.live.ReadStatus();
    if (page.showNewApiSample && !page.liveStatus.active && !HasCurrentApiSession(page))
        page.showNewApiSample = false; // 启动失败且没有真实sample时保留本轮失败，不无限等待或回退旧采样。
    if (page.showNewApiSample && (page.liveView || page.currentApiView == page.live.Generation()) && !page.retiring && !page.catalogBusy &&
        ::IsWindowVisible(page.hwnd) && CanReplayApi(page))
    {
        page.showNewApiSample = false;
        ReplayLiveApi(page);
    }
    RefreshCommittedApiPrefix(page);
    if (page.liveView && !ApiMode(page) && page.followLive && ::IsWindowVisible(page.hwnd)) {
        if (auto next = page.live.TakeProjection()) {
            const auto generation = page.live.Generation(); // 只发布仍属于本轮控制器与视图的显示值。
            const auto navigation = page.navigationRevision;
            // 共享任务会拷贝工作闭包；传冻结值的所有权而不是在界面线程深拷贝完整记录。
            auto source = std::make_shared<NativeLiveProjection>(std::move(*next));
            page.eventRowsTask->request([source = std::move(source)] {
                auto projection = std::move(*source); // 单个在途任务只消费一次这份冻结值。
                const RecordedProcessNames processNames(projection.evidence); // 只整理原会话已交付的值，不改采集会话。
                processNames.apply(projection.evidence);
                LiveEventPresentation result; // 在单个只读任务里准备两种语言，UI不重建全量字符串。
                if (projection.presentation)
                {
                    result.english = ProjectMonitorEventRows(projection.evidence, projection, *projection.presentation, false);
                    projection.presentation = ProjectMonitorEventRows(projection.evidence, projection,
                        *projection.presentation, true);
                }
                result.projection = std::move(projection);
                return result; // 纯显示适配，不读现场或重新执行规则。
            }, [&page, generation, navigation](std::uint64_t, std::optional<LiveEventPresentation>&& projected, std::exception_ptr error) {
                if (page.retiring || !page.liveView || !page.followLive || ApiMode(page) ||
                    generation != page.live.Generation() || navigation != page.navigationRevision) return;
                if (error || !projected)
                {
                    page.failedEventRowsGeneration = generation;
                    UpdateStatus(page);
                    return;
                }
                page.failedEventRowsGeneration.reset();
                std::optional<RawCoordinate> selectedCoordinate; // 回调发布前取当前选择，不覆盖用户在途操作。
                if (const auto* selected = SelectedRecord(page); selected && page.liveProjection &&
                    page.liveProjection->evidence.identity == projected->projection.evidence.identity)
                {
                    selectedCoordinate = CoordinateOf(*selected);
                }
                page.livePresentationEnglish = std::move(projected->english);
                page.liveProjection = std::move(projected->projection);
                page.selected.reset();
                if (selectedCoordinate)
                {
                    const auto& rows = page.liveProjection->evidence.rows;
                    const auto found = std::find_if(rows.begin(), rows.end(), [&](const EvidenceRecord& row) {
                        return CoordinateOf(row) == *selectedCoordinate;
                    });
                    if (found != rows.end()) page.selected = static_cast<std::size_t>(found - rows.begin());
                }
                page.liveSelection = page.selected;
                PresentResults(page, true);
            });
        }
        // Ask after consuming so at most one full projection is prepared per display tick.
        if (!page.retiring && page.liveStatus.active) page.live.RequestProjection();
    }
    if (!page.liveStatus.active) {
        page.liveStopRequested = false;
        ::KillTimer(page.hwnd, kLiveDisplayTimer);
        const auto& capture = page.liveStatus.capture;
        if (wasActive && page.project && capture.projectId == page.project->projectId && !capture.sampleId.empty() &&
            (!page.liveStatus.api || page.liveStatus.api->manifestPath == page.project->manifestPath)) {
            page.catalogRefreshPending = true;
        }
        RefreshProjectAfterScan(page);
    }
    if (::IsWindowVisible(page.hwnd)) {
        if (wasActive != page.liveStatus.active || hadReturn != HasCurrentApiSession(page) ||
            hadArchiveControls != ActiveApiArchive(page)) Layout(page);
        UpdateLiveControls(page);
        UpdateStatus(page);
        if (page.liveView && ApiMode(page)) UpdateDetails(page);
    } else if (page.workspace && page.workspace->controlPort) {
        page.workspace->controlPort->NotifyExecutionChanged(); // 原采集页隐藏后仍沿既有状态刷新发布；不为编辑器另设timer。
    }
}

void ToggleView(Page& page, bool refreshStatus = true, bool currentApi = false) {
    if (!page.liveView && !page.project) {
        page.requestStatus = L"请先新建或打开工程，再开始新一轮扫描。";
        UpdateStatus(page);
        return;
    }
    wchar_t query[257]{};
    ::GetWindowTextW(page.filter, query, static_cast<int>(std::size(query)));
    (page.liveView ? page.liveFilter : page.historyFilter) = query;
    page.liveView = !page.liveView;
    ++page.navigationRevision;
    page.showNewApiSample = false; // 后续用户切换参数或历史，不被异步首段通知再次抢回。
    page.currentApiView = !page.liveView && currentApi ? std::optional{page.live.Generation()} : std::nullopt;
    page.selected = page.liveView ? (ApiMode(page) ? std::nullopt : page.liveSelection) :
        page.samplePreview ? page.previewSelection : page.historySelection;
    const int showLive = page.liveView ? SW_SHOW : SW_HIDE;
    const int showHistory = page.liveView ? SW_HIDE : SW_SHOW;
    ::SetWindowTextW(page.switchView, page.liveView ? L"查看归档" : L"采集设置");
    for (const auto control : {page.createProject, page.open, page.retry, page.capability}) {
        ::ShowWindow(control, showHistory);
    }
    for (const auto control : {page.liveStart, page.liveStop, page.liveFollow}) {
        ::ShowWindow(control, showLive);
    }
    UpdateLiveMode(page);
    for (const auto control : {page.sampleChoice, page.replaySample, page.cancelChoice}) {
        ::ShowWindow(control, !page.liveView && !page.choices.empty() ? SW_SHOW : SW_HIDE);
    }
    page.applyingProjection = true;
    ::SetWindowTextW(page.filter, (page.liveView ? page.liveFilter : page.historyFilter).c_str());
    page.applyingProjection = false;
    Layout(page);
    PresentResults(page);
    if (refreshStatus) RefreshLive(page);
}

void ReplayLiveApi(Page& page) {
    if (page.retiring || page.catalogBusy) return;
    page.liveStatus = page.live.ReadStatus(); // 显式返回使用当前owner，不用上次显示或历史归档回执。
    if (!HasCurrentApiSession(page)) return;
    const auto session = page.liveStatus;
    page.replayPrefixAttempt.reset();
    ::SetFocus(page.switchView);
    // 打开已冻结采样之后再继续查询状态，避免收尾刷新抢占后台读取槽。
    if (page.liveView) ToggleView(page, false, true);
    else ++page.navigationRevision;
    page.currentApiView = page.live.Generation();
    page.showNewApiSample = !CanReplayApi(page);
    if (page.showNewApiSample) {
        if (page.readCanceled) page.readCanceled->store(true, std::memory_order_release);
        page.previewRequest.reset();
        page.requestedSample.reset();
        page.requestStatus = L"等待本次采样首段发布";
        page.selected.reset();
        PresentResults(page); // 旧归档仍持有但不作为当前采样展示或授予控制。
        UpdateLiveControls(page);
        return;
    }
    page.showNewApiSample = false;
    const ProjectReplayRequest replay{session.api->manifestPath, session.capture.projectId,
        session.capture.sampleId, session.api->sampleDescriptionHash};
    page.replayPrefixAttempt = PublishedReplayPrefixes(session);
    Open(page, replay.manifestPath, replay, true, WindowNavigation{{{ReplayWindow{}, std::nullopt}}, true}); // 显式返回清空边界。
    PresentResults(page);
    UpdateLiveControls(page);
}

// Parse the full decimal value without accepting partial input or wraparound.
std::uint64_t ReadPositiveDecimal(HWND input, int maxDigits = 20) {
    wchar_t digits[22]{};
    const int length = ::GetWindowTextW(input, digits, static_cast<int>(std::size(digits)));
    if (length > maxDigits || length != ::GetWindowTextLengthW(input)) return 0;
    std::uint64_t value = 0;
    for (int i = 0; i < length; ++i) {
        if (digits[i] < L'0' || digits[i] > L'9') return 0;
        const auto digit = static_cast<std::uint64_t>(digits[i] - L'0');
        if (value > (UINT64_MAX - digit) / 10) return 0;
        value = value * 10 + digit;
    }
    return value;
}

bool ReadLiveProvider(HWND input, std::optional<GUID>& provider) {
    wchar_t value[40]{};
    const int length = ::GetWindowTextW(input, value, static_cast<int>(std::size(value)));
    if (!length) return true;
    const std::wstring_view text(value, static_cast<std::size_t>(length));
    const std::wstring braced = length == 36 ? L"{" + std::wstring(text) + L"}" : std::wstring(text);
    if (braced.size() != 38 || braced.front() != L'{' || braced.back() != L'}') return false;
    provider.emplace();
    return SUCCEEDED(::CLSIDFromString(braced.c_str(), &*provider)) && !::IsEqualGUID(*provider, GUID{});
}

// 输入已有后台枚举快照和编辑文本，输出下拉候选；筛选只改草稿，不查询或控制现场。
void FilterProcessChoices(Page& page)
{
    if (page.updatingProcessChoices) return;
    page.updatingProcessChoices = true;
    const auto text = WindowText(page.apiPid);
    auto query = text;
    std::transform(query.begin(), query.end(), query.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    ::SendMessageW(page.apiPid, CB_RESETCONTENT, 0, 0);
    for (std::size_t index = 0; index < page.processChoices.size(); ++index)
    {
        const auto& process = page.processChoices[index]; // 只有本次快照已采的PID/创建代次可成为选项。
        auto label = std::to_wstring(process.processId) + L" | " + process.imageName;
        auto searchable = label;
        std::transform(searchable.begin(), searchable.end(), searchable.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
        if (!query.empty() && searchable.find(query) == std::wstring::npos) continue;
        const auto item = ::SendMessageW(page.apiPid, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
        if (item != CB_ERR && item != CB_ERRSPACE) ::SendMessageW(page.apiPid, CB_SETITEMDATA, item, index);
    }
    ::SetWindowTextW(page.apiPid, text.c_str()); // 输入名称/PID时不自动选中首项，不执行任何动作。
    ::SendMessageW(page.apiPid, CB_SETEDITSEL, 0, MAKELPARAM(text.size(), text.size()));
    page.updatingProcessChoices = false;
}

// 刷新复用原后台文件/配置槽，成功空列表与失败分开；不新增常驻轮询或采集owner。
void RefreshProcessChoices(Page& page)
{
    if (page.retiring || page.filterEdits->running() || page.preparingTarget) return;
    auto result = std::make_shared<ks::r3::process::ProcessEnumerationResult>(); // 工作完成后才由UI消费。
    page.filterEdits->request([result] {
        *result = ks::r3::process::EnumerateProcessesByNtQuerySystemInformation();
        return result->success ? std::wstring{} : result->diagnosticText;
    }, [&page, result](std::uint64_t, std::optional<std::wstring>&& error, std::exception_ptr exception) {
        if (exception || !error || !error->empty() || !result->success)
        {
            page.liveInputError = error && !error->empty() ? *error : L"进程列表读取失败，请刷新重试。";
        }
        else
        {
            page.processChoices.clear();
            for (auto& row : result->rows)
            {
                if (row.processId > 4 && row.processId != ::GetCurrentProcessId() && row.creationTime100ns)
                    page.processChoices.push_back(std::move(row));
            }
            FilterProcessChoices(page);
            page.liveInputError.clear();
        }
        UpdateLiveControls(page);
        UpdateStatus(page);
    });
    UpdateLiveControls(page);
}

// 完成一次显式提交：运行中只追加到冻结代次；首次启动复用原LiveSession及唯一项目writer。
void StartPreparedApi(Page& page, NativeLiveRequest request, Ksword::BehaviorAnalysis::ApiTargetRequest target,
    bool adding, std::uint64_t generation, std::uint64_t navigation)
{
    if (page.retiring || !page.project || adding != page.live.ReadStatus().active ||
        generation != page.live.Generation() || !request.project ||
        request.project->manifestPath != page.project->manifestPath || request.project->projectId != page.project->projectId ||
        request.project->revisionId != page.project->revisionId)
    {
        page.liveInputError = L"目标准备期间分析会话或工程已改变，请重新提交。";
    }
    else if (adding && !DisplayedApiSession(page))
    {
        page.liveInputError = L"当前显示的是历史采样，请返回当前采样后重新添加目标。";
    }
    else if (adding)
    {
        if (!page.live.SubmitApiTarget(generation, std::move(target))) page.liveInputError = L"原采样已停止或不再接受添加目标。";
        else page.liveInputError.clear(); // 受理只表示Queued，Ready取原worker typed回执。
    }
    else
    {
        if (!request.api->launched)
            request.api->initialTarget = std::move(target); // Process/Thread/shellcode都纳入集合；PE/PS由共享启动器纳入同一根实例。
        if (!::SetTimer(page.hwnd, kLiveDisplayTimer, kLiveDisplayIntervalMs, nullptr))
        {
            page.liveInputError = L"无法创建实时显示计时器，请重试。";
        }
        else
        {
            const auto error = page.live.Start(std::move(request));
            if (error) page.liveInputError = L"无法开始监控 · Win32 " + std::to_wstring(error);
            else
            {
                page.liveInputError.clear();
                page.liveStopRequested = false;
                page.currentApiView.reset();
                page.liveStatus.active = true; // 首次回读已结束也需要处理本轮目录与终态。
                page.showNewApiSample = page.workspace && page.liveView && navigation == page.navigationRevision;
                SetLiveFollow(page, true);
            }
        }
    }
    RefreshLive(page);
    UpdateLiveControls(page);
    UpdateStatus(page);
}

// 五种起点的唯一提交入口：UI先冻结草稿，原异步槽只做身份/字节解析，再回原worker执行。
void SubmitStartDraft(Page& page)
{
    using Kind = Ksword::BehaviorAnalysis::ApiTargetKind;
    if (page.retiring || !page.project || page.preparingTarget || page.filterEdits->running() ||
        page.nextTargetRequest == UINT64_MAX || page.liveStopRequested) return;
    const auto mode = ::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0);
    const auto live = page.live.ReadStatus(); // 冻结原owner范围，不向当前查看的历史采样追加。
    if ((!live.active && !page.live.Ready()) || (live.api && live.api->cleanupInProgress)) return;
    const auto targets = page.live.ReadApiTargets(); // 明确追加与按钮共用原目标清退事实，不修改目标资格。
    if (std::any_of(targets.begin(), targets.end(), [](const auto& target)
        { return !target.cleanupComplete && (target.error || !target.active ||
            target.stage == Ksword::BehaviorAnalysis::ApiTargetStage::CleanupPending); })) return;
    const bool adding = live.active;
    if (page.targetPopup && (!adding || page.targetGeneration != page.live.Generation() ||
        page.targetSample != live.capture.sampleId)) {
        page.liveInputError = L"弹窗所属采样已停止或切换，请关闭后重新打开。";
        UpdateLiveControls(page);
        return;
    }
    if (mode < 2 || mode > 6) return;
    if (adding && (!page.live.ApiControlAvailable() || !DisplayedApiSession(page) || !live.api || live.api->manifestPath != page.project->manifestPath ||
        (!live.capture.projectId.empty() && live.capture.projectId != page.project->projectId)))
    {
        page.liveInputError = L"当前工程与活动采样不一致，请返回正在监控的工程。";
        UpdateStatus(page);
        return;
    }
    const auto generation = page.live.Generation();
    const auto navigation = page.navigationRevision;
    NativeLiveRequest request; // 从点击时开始持有项目/采样来源策略，后续不读取页面草稿。
    request.project = page.project;
    request.api.emplace();
    auto target = std::make_shared<Ksword::BehaviorAnalysis::ApiTargetRequest>(); // 后台解析完成后交回UI，无现场副作用。
    target->requestId = ++page.nextTargetRequest;
    target->kind = mode == 3 ? Kind::LaunchImage : mode == 4 ? Kind::PowerShell :
        mode == 5 ? Kind::Shellcode : mode == 6 ? Kind::Thread : Kind::Process;
    target->executable = target->kind == Kind::LaunchImage ? WindowText(page.apiExecutable) : std::wstring{};
    target->powerShellCommand = target->kind == Kind::PowerShell ? WindowText(page.apiPowerShellCommand) : std::wstring{};
    target->launchOptions.arguments = target->kind == Kind::LaunchImage && Checked(page.apiArguments) ? WindowText(page.apiArgumentText) : std::wstring{};
    const bool launching = target->kind == Kind::LaunchImage || target->kind == Kind::PowerShell;
    target->launchOptions.administrator = launching && Checked(page.apiAdministrator);
    target->launchOptions.explorerParent = launching && Checked(page.apiExplorerParent);
    target->launchOptions.explicitIdentity = true;
    target->hold = launching && Checked(page.apiHoldAtStart); // 隐藏的PE草稿不能挂起其它起点。
    target->wholeProcess = target->kind == Kind::Shellcode && Checked(page.wholeProcess);
    const auto shellcode = WindowText(page.shellcode); // 只解析用户明确给出的十六进制，不生成替代载荷。
    if (target->kind == Kind::Thread)
    {
        const auto tid = ReadPositiveDecimal(page.existingTid, 10);
        target->target.tid = tid <= MAXDWORD ? static_cast<DWORD>(tid) : 0;
    }
    if (target->kind == Kind::Process || target->kind == Kind::Shellcode)
    {
        if (page.processIdentity)
        {
            target->target = *page.processIdentity; // 刷新列表后仍核验原选中代次，不能按同名新PID替代。
        }
        else
        {
            const auto pid = ReadPositiveDecimal(page.apiPid, 10);
            target->target.pid = pid <= MAXDWORD ? static_cast<DWORD>(pid) : 0;
        }
    }
    auto& api = *request.api;
    api.launched = target->kind == Kind::LaunchImage || target->kind == Kind::PowerShell;
    api.executable = target->executable;
    api.powerShellCommand = target->powerShellCommand;
    api.launchArguments = target->launchOptions.arguments;
    api.launchAdministrator = api.launched && target->launchOptions.administrator;
    api.launchExplorerParent = api.launched && target->launchOptions.explorerParent;
    api.holdAtStart = api.launched && target->hold;
    api.explicitAttachment = !api.launched;
    api.attachmentConfirmed = !api.launched; // 本次点击即对冻结实例显式附加，worker仍核验强身份。
    api.autoTransfer = Checked(page.autoTransfer);
    api.captureAgentEtw = Checked(page.apiCaptureAgentEtw);
    DWORD duration = 0;
    const bool durationValid = ReadApiDuration(page.apiDuration, duration);
    const auto network = ::SendMessageW(page.apiNetworkTraffic, CB_GETCURSEL, 0, 0);
    page.liveInputError.clear();
    if (!durationValid || network < 0 || network > 2) page.liveInputError = L"请选择有效时限与采集来源。";
    api.durationMs = duration;
    if (network == 1) api.networkTraffic = Ksword::BehaviorAnalysis::NetworkTrafficBackend::RawSocket;
    if (network == 2) api.networkTraffic = Ksword::BehaviorAnalysis::NetworkTrafficBackend::ExistingWfp;
    if (!adding)
    { // 追加仅使用原采样冻结的来源与筛选，当前配置不替换正在采集的策略。
        const auto filters = Monitor::ApiMonitorLightFilters()->Read(); // 已载入的正式配置快照，无UI磁盘读取。
        if (filters->revision && !filters->valid) page.liveInputError = L"请在筛选器载入有效API配置。";
        if (filters->revision) api.preFilter = filters->rules.pre;
        if (api.captureAgentEtw)
        {
            const auto etwFilters = Monitor::SharedMonitorEtwFilters(); // 原Pre快照保留来源不变。
            if (!etwFilters) page.liveInputError = L"打开 ETW 筛选重试…";
            else api.etwAcceptRecord = etwFilters->preFilter();
        }
        if (api.networkTraffic)
        {
            const auto groups = Network::SharedTrafficFilterSettings()->active;
            api.networkAcceptPacket = [groups](const ks::network::PacketRecord& packet) {
                return groups.empty() || std::any_of(groups.begin(), groups.end(), [&packet](const auto& group) {
                    return ks::r3::monitor::MatchesTrafficFilter(packet, group);
                });
            };
        }
    }
    if (!page.liveInputError.empty()) { UpdateStatus(page); return; }
    page.preparingTarget = true;
    page.filterEdits->request([target, shellcode] {
        if (target->kind == Kind::LaunchImage) return target->executable.empty() ? std::wstring(L"请选择PE文件。") : std::wstring{};
        if (target->kind == Kind::PowerShell) return target->powerShellCommand.empty() ? std::wstring(L"请输入PowerShell指令。") : std::wstring{};
        if (target->kind == Kind::Thread)
        {
            std::uint32_t error = 0;
            if (!Ksword::BehaviorAnalysis::ResolveApiTargetThread(target->target.tid, target->target, error))
                return L"TID解析失败 · Win32 " + std::to_wstring(error);
        }
        else
        {
            if (target->target.pid <= 4 || target->target.pid == ::GetCurrentProcessId()) return std::wstring(L"请选择其它已运行进程。 ");
            ks::r3::process::ProcessIdentityEvidence identity;
            const auto creation = ks::r3::process::QueryProcessCreationTimeR3(target->target.pid, target->target.processCreation, &identity);
            if (!creation) return L"进程身份读取失败或已变化 · Win32 " + std::to_wstring(identity.openError ? identity.openError : identity.timeError);
            target->target.processCreation = creation;
        }
        if (target->kind == Kind::Shellcode)
        {
            int high = -1; // 用户十六进制高半字节，空白及0x前缀不生成字节。
            for (std::size_t index = 0; index < shellcode.size(); ++index)
            {
                const wchar_t c = shellcode[index];
                if (std::iswspace(c)) continue;
                if (high < 0 && c == L'0' && index + 1 < shellcode.size() && (shellcode[index + 1] == L'x' || shellcode[index + 1] == L'X'))
                {
                    ++index;
                    continue;
                }
                const int digit = c >= L'0' && c <= L'9' ? c - L'0' : c >= L'a' && c <= L'f' ? c - L'a' + 10 : c >= L'A' && c <= L'F' ? c - L'A' + 10 : -1;
                if (digit < 0) return std::wstring(L"shellcode包含非十六进制字符。 ");
                if (high < 0) high = digit;
                else
                {
                    target->shellcode.push_back(static_cast<std::uint8_t>((high << 4) | digit));
                    high = -1;
                }
            }
            if (high >= 0 || target->shellcode.empty()) return std::wstring(L"请输入完整shellcode字节，不能保留半字节。 ");
        }
        return std::wstring{};
    }, [&page, target, request = std::move(request), adding, generation, navigation](std::uint64_t, std::optional<std::wstring>&& result, std::exception_ptr error) mutable {
        page.preparingTarget = false;
        if (error || !result || !result->empty())
        {
            page.liveInputError = result && !result->empty() ? *result : L"目标准备失败，草稿已保留。";
            UpdateLiveControls(page);
            UpdateStatus(page);
            return;
        }
        request.pid = target->target.pid;
        request.api->creationFileTime = target->target.processCreation;
        StartPreparedApi(page, std::move(request), std::move(*target), adding, generation, navigation);
    });
    if (!page.filterEdits->running()) page.preparingTarget = false; // 关闭协调器拒收时允许保留草稿后重试。
    UpdateLiveControls(page);
}

void StartLive(Page& page) {
    if (page.liveView && ApiMode(page)) { SubmitStartDraft(page); return; }
    if (!page.liveView || page.retiring || page.liveStatus.active || page.apiConfirming || !page.project) return;
    constexpr GUID kSysmonProvider{0x5770385f, 0xc22a, 0x43e0, {0xbf, 0x4c, 0x06, 0xf5, 0x69, 0x8f, 0xfb, 0xd9}};
    NativeLiveRequest request;
    request.project = page.project; // 在确认框前冻结项目与修订，不能由嵌套消息循环换绑。
    const bool api = ApiMode(page);
    HWND pidBox = api ? page.apiPid : page.livePid;
    const auto pid = ReadPositiveDecimal(pidBox, 10);
    request.pid = api && LaunchApiMode(page) ? 0 : pid <= MAXDWORD ? static_cast<DWORD>(pid) : 0;
    page.liveInputError.clear();
    const auto source = ::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0); // 当前草稿只能选择一种来源。
    if (api && (source < 0 || source > 4)) {
        page.liveInputError = L"请选择一种 API 起点；各起点只能提交当前选中的一项。";
    } else if (api && LaunchApiMode(page)) {
        const bool powershell = PowerShellLaunchMode(page);
        const int length = ::GetWindowTextLengthW(page.apiExecutable); // 只冻结独立路径，不读取隐藏PID输入。
        const auto command = WindowText(page.apiPowerShellCommand);
        if (!powershell && !length)
        {
            page.liveInputError = L"请选择已授权的普通 AMD64 EXE。";
            ::SetFocus(page.apiExecutableBrowse);
        }
        else if (powershell && command.empty())
        {
            page.liveInputError = L"请输入 PowerShell 指令。";
            ::SetFocus(page.apiPowerShellCommand);
        }
        else
        {
            request.api.emplace();
            request.api->launched = true;
            request.api->powerShellCommand = powershell ? command : std::wstring{};
            if (!powershell)
            {
                request.api->executable.resize(static_cast<std::size_t>(length) + 1);
                request.api->executable.resize(static_cast<std::size_t>(::GetWindowTextW(page.apiExecutable,
                    request.api->executable.data(), length + 1)));
            }
            request.api->launchArguments = (!powershell && Checked(page.apiArguments)) ? WindowText(page.apiArgumentText) : std::wstring{};
            request.api->launchAdministrator = Checked(page.apiAdministrator);
            request.api->launchExplorerParent = Checked(page.apiExplorerParent);
            request.api->holdAtStart = Checked(page.apiHoldAtStart);
            request.api->autoTransfer = ::SendMessageW(page.autoTransfer, BM_GETCHECK, 0, 0) == BST_CHECKED;
            DWORD duration = 0;
            if (!ReadApiDuration(page.apiDuration, duration))
            {
                page.liveInputError = L"请选择采集时限；0 表示持续采集，有限区间从 Ready 起算。";
            }
            else
            {
                request.api->durationMs = static_cast<DWORD>(duration);
            }
        }
    } else if (!request.pid) {
        page.liveInputError = L"请输入有效的十进制 PID。";
        ::SetFocus(pidBox);
    } else if (api && LiveApiMode(page)) {
        const auto creation = ReadPositiveDecimal(page.apiCreation);
        if (!creation) {
            page.liveInputError = L"请填写目标实例的创建 FILETIME（十进制）。";
            ::SetFocus(page.apiCreation);
        } else {
            request.api = NativeLiveApiSource{{}, 0, creation, CooperativeMode(page)};
            request.api->explicitAttachment = AttachmentMode(page); // 不带文件/session，保持草稿但不提交隐藏字段。
            request.api->autoTransfer = ::SendMessageW(page.autoTransfer, BM_GETCHECK, 0, 0) == BST_CHECKED;
            DWORD duration = 0;
            if (!ReadApiDuration(page.apiDuration, duration)) {
                page.liveInputError = L"请选择采集时限；0 表示持续采集，有限区间从 Ready 起算。";
            } else {
                request.api->durationMs = static_cast<DWORD>(duration);
            }
            if (request.pid <= 4 || request.pid == ::GetCurrentProcessId()) {
                page.liveInputError = L"请选择其他已运行目标的有效 PID 与创建 FILETIME。";
            }
        }
    } else if (api) {
        const auto session = ReadPositiveDecimal(page.apiSession), creation = ReadPositiveDecimal(page.apiCreation);
        const int length = ::GetWindowTextLengthW(page.apiPath);
        if (!session || !creation || !length) {
            page.liveInputError = L"请选择授权 JSONL，并填写源会话 ID 和创建 FILETIME（十进制）。";
            ::SetFocus(!session ? page.apiSession : !creation ? page.apiCreation : page.apiBrowse);
        } else {
            std::wstring path(static_cast<std::size_t>(length) + 1, L'\0');
            path.resize(static_cast<std::size_t>(::GetWindowTextW(page.apiPath, path.data(), length + 1)));
            request.api = NativeLiveApiSource{std::move(path), session, creation};
        }
    } else if (!ReadLiveProvider(page.liveProvider, request.provider) || !request.provider) {
        page.liveInputError = L"请输入有效的 ETW 提供程序 GUID，以将本次扫描写入工程。";
        ::SetFocus(page.liveProvider);
    } else if (::IsEqualGUID(*request.provider, kSysmonProvider)) {
        page.liveInputError = L"BehaviorAnalysis 不支持 Sysmon ETW 提供程序。";
        ::SetFocus(page.liveProvider);
    }
    if (page.liveInputError.empty() && request.api && LiveApiMode(page))
    {
        // 在已有实例确认框前冻结来源；后端在原worker、同一sample中启动与关闭网络。
        request.api->captureAgentEtw = ::SendMessageW(page.apiCaptureAgentEtw, BM_GETCHECK, 0, 0) == BST_CHECKED; // 仅三种活API来源提交。
        const auto networkSource = ::SendMessageW(page.apiNetworkTraffic, CB_GETCURSEL, 0, 0); // 三值来源草稿。
        using Backend = Ksword::BehaviorAnalysis::NetworkTrafficBackend; // 使用共享定义，不重复声明后端枚举。
        if (networkSource == 1)
        {
            request.api->networkTraffic = Backend::RawSocket;
        }
        else if (networkSource == 2)
        {
            request.api->networkTraffic = Backend::ExistingWfp;
        }
        else if (networkSource != 0)
        {
            page.liveInputError = L"请选择网络采集来源：不采集、raw-socket 或 existing-wfp。";
            ::SetFocus(page.apiNetworkTraffic);
        }
    }
    if (!page.liveInputError.empty()) {
        UpdateStatus(page);
        return;
    }
    if (request.api) {
        const auto filters = Monitor::ApiMonitorLightFilters()->Read(); // 仅复制共享值，不在UI线程读取文件。
        if (filters->revision && !filters->valid) {
            page.liveInputError = L"API筛选配置读取失败，请在筛选器中导入有效配置。";
            UpdateStatus(page);
            return;
        }
        if (filters->revision) request.api->preFilter = filters->rules.pre;
        if (request.api->captureAgentEtw) {
            const auto etwFilters = Monitor::SharedMonitorEtwFilters(); // 开始请求冻结，后续编辑不影响本轮Pre。
            if (!etwFilters) {
                page.liveInputError = L"打开 ETW 筛选重试…";
                UpdateStatus(page);
                return;
            }
            request.api->etwAcceptRecord = etwFilters->preFilter();
        }
        if (request.api->networkTraffic) {
            const auto groups = Network::SharedTrafficFilterSettings()->active; // 明确应用的规则冻结到本轮，不随草稿变化。
            request.api->networkAcceptPacket = [groups](const ks::network::PacketRecord& packet) {
                return groups.empty() || std::any_of(groups.begin(), groups.end(), [&packet](const auto& group) {
                    return ks::r3::monitor::MatchesTrafficFilter(packet, group);
                });
            };
        }
    }
    if (request.api && request.api->explicitAttachment) {
        // 系统确认框复用本端现有交互；仅授予本次冻结实例，关闭页面后不访问原Page。
        const HWND owner = page.hwnd; // 模态期间可能关闭的原生页句柄。
        const auto* expected = &page; // HWND复用时也必须仍是同一页面对象。
        const auto prompt = L"向 PID " + std::to_wstring(request.pid) + L"、创建 FILETIME " +
            std::to_wstring(request.api->creationFileTime) + L" 的已运行实例装载匹配架构的产品 Agent 并采集 API？\r\n"
            L"停止时恢复 Hook 并排空管道；Agent 按现有策略驻留到目标退出。";
        page.apiConfirming = true;
        const int answer = ::MessageBoxW(owner, prompt.c_str(), L"确认显式 API 附加", MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION);
        if (!::IsWindow(owner) || ::GetWindowLongPtrW(owner, GWLP_USERDATA) != reinterpret_cast<LONG_PTR>(expected)) return;
        page.apiConfirming = false;
        if (answer != IDYES || page.retiring || page.liveStatus.active || !page.project ||
            page.project->manifestPath != request.project->manifestPath ||
            page.project->projectId != request.project->projectId ||
            page.project->revisionId != request.project->revisionId) return;
        request.api->attachmentConfirmed = true; // worker仍重新核验创建时间及存活状态。
    }
    if (!::SetTimer(page.hwnd, kLiveDisplayTimer, kLiveDisplayIntervalMs, nullptr)) {
        page.liveInputError = L"无法创建实时显示计时器，请重试。";
    } else {
        const DWORD error = page.live.Start(std::move(request));
        if (!error) {
            page.liveInputError.clear();
            page.liveStopRequested = false;
            page.liveStatus.active = true; // 即使首个回读已经终止，也处理本次结束。
            page.currentApiView.reset();
            page.showNewApiSample = page.workspace && page.liveView && page.live.ReadStatus().api.has_value();
            SetLiveFollow(page, true);
            // Keep the last successful result until this request publishes its own projection.
            RefreshLive(page);
            return;
        }
        ::KillTimer(page.hwnd, kLiveDisplayTimer);
        page.liveInputError = L"无法开始采集（Win32 " + std::to_wstring(error) + L"），请重试。";
    }
    UpdateStatus(page);
}

// 原生工具提示跟随页内动作，不改变键盘或鼠标的焦点顺序。
void AddButtonTip(HWND tooltip, HWND page, HWND button, const wchar_t* title) {
    if (!tooltip) return;
    TOOLINFOW item{}; // 控件句柄作为悬停提示的身份。
    item.cbSize = sizeof(item);
    item.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    item.hwnd = page;
    item.uId = reinterpret_cast<UINT_PTR>(button);
    item.lpszText = const_cast<LPWSTR>(title); // 文本字面量与页面生命周期无关。
    ::SendMessageW(tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&item));
}

LRESULT CALLBACK NavigateControls(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data) {
    auto& page = *reinterpret_cast<Page*>(data);
    if (msg == WM_KEYDOWN && wp == VK_TAB) {
        const std::array order{ page.createProject, page.open, page.switchView, page.retry,
            page.previousWindow, page.nextWindow, page.latestWindow, page.memoryPayload, page.sampleChoice, page.replaySample, page.cancelChoice,
            page.liveApi, page.livePid, page.liveProvider,
            page.startModes[0], page.startModes[1], page.startModes[2], page.startModes[3], page.startModes[4],
            page.apiSource, page.apiPid, page.processRefresh, page.shellcode, page.wholeProcess, page.existingTid,
            page.apiSession, page.apiCreation, page.apiDuration, page.apiBrowse, page.apiPath,
            page.apiArguments, page.apiArgumentText, page.apiAdministrator, page.apiExplorerParent, page.apiHoldAtStart, page.apiPowerShellCommand,
            page.apiExecutable, page.apiExecutableBrowse, page.apiNetworkTraffic, page.apiCaptureAgentEtw, page.autoTransfer, page.liveStart, page.liveStop, page.liveFollow,
            page.livePauseAll, page.liveResumeTransfer,
            page.categories, page.filter, page.apiOnly, page.etwOnly, page.networkOnly,
            page.evidenceFamily, page.evidenceRecord, page.locateEvidence,
            page.timeline.hwnd(), page.list.hwnd(), page.prepareExecutionAddress, page.prepareExecutionRange,
            page.relationshipCanvas.zoomOutButton(), page.relationshipActualSize, page.relationshipCanvas.zoomInButton(),
            page.relationshipFit, page.relationshipCanvas.hwnd(),
            page.details, page.status, page.targetSubmit, page.targetClose }; // 同份表单在弹窗时只遍历借出的控件。
        const auto found = std::find(order.begin(), order.end(), hwnd);
        const auto size = static_cast<int>(order.size());
        auto index = static_cast<int>(found - order.begin());
        const int direction = (::GetKeyState(VK_SHIFT) & 0x8000) ? -1 : 1;
        for (int i = 0; i < size; ++i) {
            if ((direction < 0 && index == 0) || (direction > 0 && index == size - 1)) {
                if (!page.targetPopup && ::SendMessageW(::GetParent(page.hwnd), kFocusLightNativeToolbar, direction < 0, 0)) return 0;
            }
            index = (index + direction + size) % size;
            const HWND next = order[static_cast<std::size_t>(index)];
            if (::IsWindowEnabled(next) && ::IsWindowVisible(next) &&
                (!page.targetPopup || !::IsChild(page.targetPopup, hwnd) || ::IsChild(page.targetPopup, next))) {
                page.apiParameters.Reveal(next); // 键盘遍历滚到参数，固定动作和结果不跟着移动。
                ::SetFocus(next);
                break;
            }
        }
        return 0;
    }
    if ((hwnd == page.locateEvidence || hwnd == page.memoryPayload) && wp == VK_RETURN) {
        // 页面不是对话框，为此原生按钮补齐 Enter。空格仍由按钮自身处理。
        if (msg == WM_KEYDOWN) {
            if (!(lp & (1LL << 30)) && ::IsWindowEnabled(hwnd)) {
                if (hwnd == page.locateEvidence) LocateEvidence(page);
                else ::SendMessageW(hwnd, BM_CLICK, 0, 0);
            }
            return 0;
        }
        if (msg == WM_CHAR) return 0;
    }
    if (page.targetPopup && ::IsChild(page.targetPopup, hwnd)) {
        if (msg == WM_KEYDOWN && wp == VK_ESCAPE) { CloseTargetPopup(page); return 0; }
        if (msg == WM_KEYDOWN && wp == VK_RETURN && (hwnd == page.targetSubmit || hwnd == page.targetClose)) {
            if (!(lp & (1LL << 30)) && ::IsWindowEnabled(hwnd)) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
            return 0;
        }
    }
    if (msg == WM_CHAR && wp == L'\t') return 0;
    return ::DefSubclassProc(hwnd, msg, wp, lp);
}

bool CreateControls(Page& page) {
    page.createProject = Ui::CreateButton(page.hwnd, kCreateProject, L"新建工程…", 0, 0, 0, 0, Ui::ButtonRole::Primary);
    page.open = Ui::CreateButton(page.hwnd, kOpen, L"打开工程…", 0, 0, 0, 0);
    page.retry = Ui::CreateButton(page.hwnd, kRetry, L"重读上次路径", 0, 0, 0, 0);
    page.memoryPayload = Ui::CreateButton(page.hwnd, kMemoryPayload,
        PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE ? L"内存载荷…" : L"Memory payload…", 0, 0, 0, 0);
    page.switchView = Ui::CreateButton(page.hwnd, kSwitchView, L"采集设置", 0, 0, 0, 0);
    page.livePid = MakeEdit(page.hwnd, kLivePid, ES_AUTOHSCROLL | ES_NUMBER);
    page.liveProvider = MakeEdit(page.hwnd, kLiveProvider, ES_AUTOHSCROLL);
    page.liveApi = ::CreateWindowExW(0, L"BUTTON", L"API 采样", WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX,
        0, 0, 0, 0, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kLiveApi)), ::GetModuleHandleW(nullptr), nullptr);
    ::SendMessageW(page.liveApi, BM_SETCHECK, BST_CHECKED, 0); // 行为分析默认进入五起点与同采样API/ETW/流量工作流。
    if (!page.apiParameters.Create(page.hwnd)) return false;
    const HWND apiBody = page.apiParameters.Body(); // API 参数的唯一正文宿主，复用共享滚动/主题。
    page.apiSource = ::CreateWindowExW(0, WC_COMBOBOXW, L"API 来源", WS_CHILD | WS_TABSTOP | CBS_DROPDOWNLIST | CBS_HASSTRINGS,
        0, 0, 0, 0, apiBody, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiSource)), ::GetModuleHandleW(nullptr), nullptr);
    if (!page.apiSource || ::SendMessageW(page.apiSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"JSONL 跟随")) != 0 ||
        ::SendMessageW(page.apiSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"合作已装载")) != 1 ||
        ::SendMessageW(page.apiSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"显式附加")) != 2 ||
        ::SendMessageW(page.apiSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"启动EXE并采集")) != 3 ||
        ::SendMessageW(page.apiSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"PowerShell指令")) != 4 ||
        ::SendMessageW(page.apiSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"shellcode")) != 5 ||
        ::SendMessageW(page.apiSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"已有TID")) != 6) return false;
    ::SendMessageW(page.apiSource, CB_SETCURSEL, 3, 0); // 正式启动页默认PE，其它模式互斥且保留独立草稿。
    const std::array<const wchar_t*, 5> modeNames{L"启动 PE 文件", L"附加已有进程", L"PowerShell 指令", L"shellcode 注入", L"追踪已有 TID"};
    for (std::size_t index = 0; index < page.startModes.size(); ++index)
    {
        page.startModes[index] = ::CreateWindowExW(0, L"BUTTON", modeNames[index],
            WS_CHILD | WS_TABSTOP | BS_AUTORADIOBUTTON | (index == 0 ? WS_GROUP : 0), 0, 0, 0, 0, apiBody,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(kStartPe + index)), ::GetModuleHandleW(nullptr), nullptr);
        if (!page.startModes[index]) return false;
    }
    ::SendMessageW(page.startModes[0], BM_SETCHECK, BST_CHECKED, 0);
    page.apiPid = ::CreateWindowExW(WS_EX_CLIENTEDGE, WC_COMBOBOXW, L"",
        WS_CHILD | WS_TABSTOP | CBS_DROPDOWN | CBS_HASSTRINGS | WS_VSCROLL, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiPid)), ::GetModuleHandleW(nullptr), nullptr);
    page.processRefresh = Ui::CreateButton(apiBody, kProcessRefresh, L"刷新进程列表", 0, 0, 0, 0);
    page.shellcode = MakeEdit(apiBody, kShellcode, ES_MULTILINE | WS_VSCROLL | ES_AUTOVSCROLL);
    page.wholeProcess = ::CreateWindowExW(0, L"BUTTON", L"监控整个程序（默认仅此shellcode线程）",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kWholeProcess)), ::GetModuleHandleW(nullptr), nullptr);
    page.existingTid = MakeEdit(apiBody, kExistingTid, ES_AUTOHSCROLL | ES_NUMBER);
    page.shellcodeLabel = Ui::CreateText(apiBody, 0, L"shellcode 十六进制字节", 0, 0, 0, 0);
    page.tidLabel = Ui::CreateText(apiBody, 0, L"已有线程 TID", 0, 0, 0, 0);
    if (!page.processRefresh || !page.shellcode || !page.wholeProcess || !page.existingTid || !page.shellcodeLabel || !page.tidLabel) return false;
    page.apiSession = MakeEdit(apiBody, kApiSession, ES_AUTOHSCROLL | ES_NUMBER);
    page.apiCreation = MakeEdit(apiBody, kApiCreation, ES_AUTOHSCROLL | ES_NUMBER);
    page.autoTransfer = ::CreateWindowExW(0, L"BUTTON", L"自动接管跨进程私有执行目标",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kAutoTransfer)), ::GetModuleHandleW(nullptr), nullptr);
    page.apiBrowse = Ui::CreateButton(apiBody, kApiBrowse, L"选择授权 JSONL…", 0, 0, 0, 0);
    page.apiPath = MakeEdit(apiBody, kApiPath, ES_AUTOHSCROLL | ES_READONLY);
    page.apiExecutable = MakeEdit(apiBody, kApiExecutable, ES_AUTOHSCROLL | ES_READONLY);
    page.apiExecutableBrowse = Ui::CreateButton(apiBody, kApiExecutableBrowse, L"选择 EXE…", 0, 0, 0, 0);
    page.apiExecutableLabel = Ui::CreateText(apiBody, 0, L"启动 EXE", 0, 0, 0, 0);
    page.apiArguments = ::CreateWindowExW(0, L"BUTTON", L"携带命令行参数",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiArguments)), ::GetModuleHandleW(nullptr), nullptr);
    page.apiArgumentText = MakeEdit(apiBody, kApiArgumentText, ES_AUTOHSCROLL);
    page.apiAdministrator = ::CreateWindowExW(0, L"BUTTON", L"以管理员权限启动",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiAdministrator)), ::GetModuleHandleW(nullptr), nullptr);
    page.apiExplorerParent = ::CreateWindowExW(0, L"BUTTON", L"使用 Explorer 作为父进程",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiExplorerParent)), ::GetModuleHandleW(nullptr), nullptr);
    page.apiHoldAtStart = ::CreateWindowExW(0, L"BUTTON", L"启动后保持挂起，不自动继续",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiHoldAtStart)), ::GetModuleHandleW(nullptr), nullptr);
    page.apiPowerShellLabel = Ui::CreateText(apiBody, 0, L"PowerShell 命令", 0, 0, 0, 0);
    page.apiPowerShellCommand = MakeEdit(apiBody, kApiPowerShellCommand, ES_MULTILINE | WS_VSCROLL | ES_AUTOVSCROLL);
    page.apiSourceLabel = Ui::CreateText(apiBody, 0, L"启动监控 / 添加目标", 0, 0, 0, 0);
    page.apiPidLabel = Ui::CreateText(apiBody, 0, L"进程（输入 PID 或名称筛选）", 0, 0, 0, 0);
    page.apiCreationLabel = Ui::CreateText(apiBody, 0, L"进程创建 FILETIME", 0, 0, 0, 0);
    page.apiSessionLabel = Ui::CreateText(apiBody, 0, L"来源会话 ID（仅 JSONL）", 0, 0, 0, 0);
    page.apiPathLabel = Ui::CreateText(apiBody, 0, L"本地 API JSONL", 0, 0, 0, 0);
    // 在原参数画布创建时限选择器；零持续，有限时长交给原会话从Ready后计算。
    page.apiDurationLabel = Ui::CreateText(apiBody, 0, L"采集时限（秒，0 为持续）", 0, 0, 0, 0);
    page.apiDuration = ::CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_TABSTOP | CBS_DROPDOWN | CBS_HASSTRINGS,
        0, 0, 0, 0, apiBody, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiDuration)), ::GetModuleHandleW(nullptr), nullptr);
    if (!page.apiDuration) return false;
    ::SendMessageW(page.apiDuration, CB_LIMITTEXT, 7, 0); // 任意整秒草稿，乘1000前核验DWORD界。
    for (const DWORD seconds : {0UL, 1UL, 5UL, 10UL, 30UL, 60UL, 120UL, 300UL, 600UL, 1800UL, 3600UL, 86400UL}) {
        const std::wstring label = seconds == 0 ? L"持续采集" : std::to_wstring(seconds); // 单位来自可见标签。
        const auto index = ::SendMessageW(page.apiDuration, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
        if (index == CB_ERR || index == CB_ERRSPACE ||
            ::SendMessageW(page.apiDuration, CB_SETITEMDATA, index, seconds * 1000) == CB_ERR) return false;
    }
    ::SendMessageW(page.apiDuration, CB_SETCURSEL, 0, 0);
    // 原参数正文中的网络选择器只保存草稿，默认不启用；两个采集来源不做隐式回退。
    page.apiNetworkTrafficLabel = Ui::CreateText(apiBody, 0, L"网络采集", 0, 0, 0, 0);
    page.apiNetworkTraffic = ::CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_TABSTOP | CBS_DROPDOWNLIST | CBS_HASSTRINGS,
        0, 0, 0, 0, apiBody, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiNetworkTraffic)), ::GetModuleHandleW(nullptr), nullptr);
    if (!page.apiNetworkTraffic || !page.apiNetworkTrafficLabel ||
        ::SendMessageW(page.apiNetworkTraffic, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"不采集")) != 0 ||
        ::SendMessageW(page.apiNetworkTraffic, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"raw-socket")) != 1 ||
        ::SendMessageW(page.apiNetworkTraffic, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"existing-wfp")) != 2)
    {
        return false;
    }
    ::SendMessageW(page.apiNetworkTraffic, CB_SETCURSEL, 0, 0);
    page.apiCaptureAgentEtw = ::CreateWindowExW(0, L"BUTTON", L"采集同采样 ETW（全部 Provider + Agent）",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiCaptureAgentEtw)), ::GetModuleHandleW(nullptr), nullptr); // 复用原生参数主题。
    if (page.apiCaptureAgentEtw)
    {
        ::SendMessageW(page.apiCaptureAgentEtw, BM_SETCHECK, BST_CHECKED, 0); // 默认订阅完整ETW Provider目录与Agent来源。
    }
    page.liveStart = Ui::CreateButton(page.hwnd, kLiveStart, L"开始采集", 0, 0, 0, 0, Ui::ButtonRole::Primary);
    page.liveStop = Ui::CreateButton(page.hwnd, kLiveStop, L"停止采集", 0, 0, 0, 0);
    page.liveFollow = Ui::CreateButton(page.hwnd, kLiveFollow, L"暂停跟随", 0, 0, 0, 0);
    page.previousWindow = Ui::CreateButton(page.hwnd, kPreviousWindow, L"上一窗口", 0, 0, 0, 0);
    page.nextWindow = Ui::CreateButton(page.hwnd, kNextWindow, L"下一窗口", 0, 0, 0, 0);
    page.latestWindow = Ui::CreateButton(page.hwnd, kLatestWindow, L"最近窗口", 0, 0, 0, 0);
    page.livePauseAll = Ui::CreateButton(page.hwnd, kLivePauseAll, L"暂停全部成员", 0, 0, 0, 0);
    page.liveResumeTransfer = Ui::CreateButton(page.hwnd, kLiveResumeTransfer, L"继续全部目标", 0, 0, 0, 0);
    page.actions = Ui::CreateText(page.hwnd, 0, L"工程", 0, 0, 0, 0);
    page.capability = Ui::CreateText(page.hwnd, 0, L"一个工程可保存多次行为采样。", 0, 0, 0, 0);
    page.categories = page.timeline.createCategoryBar(page.hwnd, kCategories);
    page.filterLabel = Ui::CreateText(page.hwnd, 0, L"筛选记录", 0, 0, 0, 0);
    page.filter = MakeEdit(page.hwnd, kFilter, ES_AUTOHSCROLL);
    page.monitorFilters = Ui::CreateButton(page.hwnd, kMonitorFilters, L"筛选器…", 0, 0, 0, 0);
    page.etwOnly = ::CreateWindowExW(0, L"BUTTON", L"ETW", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
        0, 0, 0, 0, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kEtwOnly)), ::GetModuleHandleW(nullptr), nullptr);
    page.apiOnly = ::CreateWindowExW(0, L"BUTTON", L"API", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
        0, 0, 0, 0, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiOnly)), ::GetModuleHandleW(nullptr), nullptr);
    page.networkOnly = ::CreateWindowExW(0, L"BUTTON", L"流量", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
        0, 0, 0, 0, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kNetworkOnly)), ::GetModuleHandleW(nullptr), nullptr);
    page.evidenceFamilyLabel = Ui::CreateText(page.hwnd, 0, L"关系分组", 0, 0, 0, 0);
    page.evidenceFamily = ::CreateWindowExW(0, WC_COMBOBOXW, L"",
        WS_CHILD | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST | CBS_HASSTRINGS,
        0, 0, 0, 0, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kEvidenceFamily)),
        ::GetModuleHandleW(nullptr), nullptr);
    page.evidenceRecordLabel = Ui::CreateText(page.hwnd, 0, L"组内记录", 0, 0, 0, 0);
    page.evidenceRecord = ::CreateWindowExW(0, WC_COMBOBOXW, L"",
        WS_CHILD | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST | CBS_HASSTRINGS,
        0, 0, 0, 0, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kEvidenceRecord)),
        ::GetModuleHandleW(nullptr), nullptr);
    page.locateEvidence = Ui::CreateButton(page.hwnd, kLocateEvidence, L"定位原始记录", 0, 0, 0, 0);
    if (!page.switchView || !page.livePid || !page.liveProvider || !page.liveStart || !page.liveStop || !page.liveFollow ||
        !page.previousWindow || !page.nextWindow || !page.latestWindow || !page.memoryPayload ||
        !page.livePauseAll || !page.liveResumeTransfer ||
        !page.apiExecutable || !page.apiExecutableBrowse || !page.apiExecutableLabel || !page.apiCaptureAgentEtw ||
        !page.apiArguments || !page.apiArgumentText || !page.apiAdministrator || !page.apiExplorerParent ||
        !page.apiHoldAtStart || !page.apiPowerShellLabel || !page.apiPowerShellCommand ||
        !page.liveApi || !page.apiPid || !page.apiSession || !page.apiCreation || !page.apiBrowse || !page.apiPath || !page.autoTransfer ||
        !page.apiSourceLabel || !page.apiPidLabel || !page.apiCreationLabel || !page.apiSessionLabel || !page.apiPathLabel || !page.apiDurationLabel ||
        !page.createProject || !page.open || !page.retry || !page.actions || !page.capability || !page.categories || !page.filterLabel ||
        !page.filter || !page.etwOnly || !page.apiOnly || !page.networkOnly || !page.evidenceFamilyLabel ||
        !page.evidenceFamily || !page.evidenceRecordLabel || !page.evidenceRecord || !page.locateEvidence) return false;
    ::ShowWindow(page.evidenceFamilyLabel, SW_HIDE);
    ::ShowWindow(page.evidenceRecordLabel, SW_HIDE);
    ::ShowWindow(page.locateEvidence, SW_HIDE);
    ::EnableWindow(page.evidenceRecord, FALSE);
    ::EnableWindow(page.locateEvidence, FALSE);
    for (const auto control : {page.liveStart, page.liveStop, page.liveFollow}) {
        ::ShowWindow(control, SW_HIDE);
    }
    ::SendMessageW(page.livePid, EM_SETLIMITTEXT, 11, 0);
    ::SendMessageW(page.liveProvider, EM_SETLIMITTEXT, 39, 0);
    ::SendMessageW(page.livePid, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"自有进程 PID"));
    ::SendMessageW(page.liveProvider, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"ETW 提供程序 GUID"));
    ::SendMessageW(page.apiPid, EM_SETLIMITTEXT, 11, 0);
    ::SendMessageW(page.apiSession, EM_SETLIMITTEXT, 21, 0);
    ::SendMessageW(page.apiCreation, EM_SETLIMITTEXT, 21, 0);
    ::SendMessageW(page.apiSession, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"源会话 ID"));
    ::SendMessageW(page.apiCreation, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"创建 FILETIME"));
    ::SendMessageW(page.apiPath, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"未选择 JSONL"));
    ::SendMessageW(page.apiExecutable, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"未选择 EXE"));
    ::SendMessageW(page.apiArgumentText, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"可选参数；关闭复选框时保留草稿但不提交"));
    ::SendMessageW(page.apiPowerShellCommand, EM_SETLIMITTEXT, 20000, 0);
    UpdateLiveMode(page);
    ::EnableWindow(page.retry, FALSE);
    ::EnableWindow(page.categories, FALSE);
    for (const auto source : {page.apiOnly, page.etwOnly, page.networkOnly}) ::SendMessageW(source, BM_SETCHECK, BST_UNCHECKED, 0);
    ::SendMessageW(page.filter, EM_SETLIMITTEXT, 256, 0);
    ::SendMessageW(page.filter, EM_SETCUEBANNER, FALSE, reinterpret_cast<LPARAM>(L"筛选记录"));
    if (!page.timeline.create(page.hwnd, kTimeline, [&page](std::size_t index) {
        SelectRecord(page, index); // 详情选择直接消费瀑布原行，不依赖 ListView 是否发送状态变化通知。
        SetListSelection(page, index, true);
    }, [&page] { ApplyFilter(page); })) return false;
    if (!page.list.create(page.hwnd, kRecords, 0, 0, 0, 0, WS_TABSTOP | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER)) return false;
    // 同一事件表固定八列；命中语义紧随原包，不另造第二张表或覆盖原始操作。
    std::vector<Ui::ListViewColumn> eventColumns{
        {0, 72, LVCFMT_RIGHT, L"编号"},
        {1, 152, LVCFMT_LEFT, L"时间（原始刻度 / 域）"},
        {2, 152, LVCFMT_LEFT, L"进程名"},
        {3, 100, LVCFMT_RIGHT, L"PID"},
        {4, 100, LVCFMT_RIGHT, L"TID"},
        {5, 200, LVCFMT_LEFT, L"操作"},
        {6, 300, LVCFMT_LEFT, L"对象 / 路径"},
        {7, 170, LVCFMT_LEFT, L"结果"}
    };
    if (!page.list.addColumns(eventColumns)) return false;
    page.eventImages = ImageList_Create(Scale(16), Scale(16), ILC_COLOR32 | ILC_MASK, 1, 16);
    if (page.eventImages) {
        page.eventIcons = std::make_unique<Ui::AsyncShellIconLoader>(page.eventImages, page.hwnd, kEventIconComplete);
    }
    page.projection = Ui::CreateText(page.hwnd, 0, L"", 0, 0, 0, 0);
    if (page.projection) {
        const auto style = ::GetWindowLongPtrW(page.projection, GWL_STYLE);
        ::SetWindowLongPtrW(page.projection, GWL_STYLE,
            (style & ~static_cast<LONG_PTR>(SS_TYPEMASK)) | SS_LEFT | SS_NOPREFIX);
    } // 空态在事件正文内折行，不把长诊断裁成单行或覆盖下方关系区。
    ::SetWindowPos(page.projection, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    page.details = MakeEdit(page.hwnd, kDetails, ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL);
    page.networkExportPcap = Ui::CreateButton(page.hwnd, kNetworkExportPcap, L"导出记录 PCAP…", 0, 0, 0, 0);
    page.networkExportJson = Ui::CreateButton(page.hwnd, kNetworkExportJson, L"导出记录 JSONL…", 0, 0, 0, 0);
    if (!page.networkExportPcap || !page.networkExportJson)
    {
        return false; // Light保留文字动作及现有主题外壳，不新建详情窗或替换原文本控件。
    }
    ::EnableWindow(page.networkExportPcap, FALSE);
    ::EnableWindow(page.networkExportJson, FALSE);
    page.status = MakeEdit(page.hwnd, kStatus, ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL);
    if (!page.projection || !page.details || !page.status) return false;
    Ui::AttachTextFindSupport(page.details);

    // 采样选择器只在收到已提交目录后显示，原工作台仍可查看当前证据。
    page.sampleChoice = ::CreateWindowExW(0, WC_COMBOBOXW, L"采样",
        WS_CHILD | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST | CBS_HASSTRINGS,
        0, 0, 0, 0, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kSampleChoice)),
        ::GetModuleHandleW(nullptr), nullptr);
    page.replaySample = Ui::CreateButton(page.hwnd, kReplaySample, L"回放采样", 0, 0, 0, 0, Ui::ButtonRole::Primary);
    page.cancelChoice = Ui::CreateButton(page.hwnd, kCancelChoice, L"取消选择", 0, 0, 0, 0);
    if (!page.sampleChoice || !page.replaySample || !page.cancelChoice) return false;
    ::ShowWindow(page.replaySample, SW_HIDE);
    ::ShowWindow(page.cancelChoice, SW_HIDE);

    // 保留原生按钮的文字，并提供清单、段与重读范围的悬停说明。
    page.tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, page.hwnd, nullptr,
        ::GetModuleHandleW(nullptr), nullptr);
    AddButtonTip(page.tooltip, page.hwnd, page.networkExportPcap, L"核验当前详情的原项目、采样、段号和记录序号后导出全部保留字节。PCAP需要原FILETIME与IP报文；不适用时可选择JSONL。请选择网络历史记录，已有导出完成后可重试；取消或失败保留原详情。");
    AddButtonTip(page.tooltip, page.hwnd, page.networkExportJson, L"选择网络历史记录，将精确原记录导出为JSONL，保留原始坐标、来源、捕获状态、损失及全部已存字节。已有导出完成后可重试；不导出截短预览。");
    page.transferTree.Create(page.hwnd, kTransferCandidates);
    if (!page.transferTree.hwnd()) return false;
    page.relationshipFit = Ui::CreateButton(page.hwnd, kRelationshipFit, L"适应当前关系", 0, 0, 0, 0);
    page.relationshipActualSize = Ui::CreateButton(page.hwnd, kRelationshipActualSize, L"100%", 0, 0, 0, 0);
    if (!page.relationshipFit || !page.relationshipActualSize) return false;
    if (!page.relationshipCanvas.Create(page.hwnd, kRelationshipCanvas, page.transferTree.hwnd(),
        [&page] { LocateTransferCandidate(page, true); },
        [&page](POINT point) { FileContextMenu(page, point, true); },
        [&page](int percent)
        {
            const auto label = std::to_wstring(percent) + L"%";
            ::SetWindowTextW(page.relationshipActualSize, label.c_str());
        })) return false;
    if (!page.relationshipCanvas.AttachViewControls(page.relationshipFit, page.relationshipActualSize)) return false;
    page.prepareExecutionAddress = Ui::CreateButton(page.hwnd, kPrepareExecutionAddress, L"准备地址草稿", 0, 0, 0, 0);
    page.prepareExecutionRange = Ui::CreateButton(page.hwnd, kPrepareExecutionRange, L"准备范围草稿", 0, 0, 0, 0);
    if (!page.prepareExecutionAddress || !page.prepareExecutionRange) return false;
    ::EnableWindow(page.prepareExecutionAddress, FALSE); // 无原生来源时不提供虚假可用入口。
    ::EnableWindow(page.prepareExecutionRange, FALSE);
    AddButtonTip(page.tooltip, page.hwnd, page.transferTree.hwnd(), L"选择叶项只查看依据详情。Enter或双击定位真实原包；窗口外原包沿同采样异步读取，成功后可返回原窗口，不清除筛选及时间范围。");
    AddButtonTip(page.tooltip, page.hwnd, page.prepareExecutionAddress, L"将当前私有执行观察的原进程实例与实际指令地址载入断点编辑草稿；显式开始前不附加目标。");
    AddButtonTip(page.tooltip, page.hwnd, page.prepareExecutionRange, L"将包含实际指令的原已纳入 NX 范围载入断点编辑草稿；不扩大范围，显式开始时重新核对现场资格。");
    AddButtonTip(page.tooltip, page.hwnd, page.relationshipFit, L"适应当前已发布关系窗口的实际范围，缩放下限1%；不补画窗口外样本，不重读归档或改变所选对象。");
    AddButtonTip(page.tooltip, page.hwnd, page.relationshipActualSize, L"显示当前比例；单击恢复100%，保持画布中心位置。空白左键或任意位置中键拖动平移；滚轮每格以鼠标为锚点缩放1.2倍，范围1%至400%。");
    AddButtonTip(page.tooltip, page.hwnd, page.createProject, L"在指定的新文件夹中建立一个行为分析工程");
    AddButtonTip(page.tooltip, page.hwnd, page.open, L"打开已有行为分析工程");
    AddButtonTip(page.tooltip, page.hwnd, page.retry, L"按上次请求的路径和采样身份重读；原包定位失败时沿冻结的原始坐标重试，不改用当前选择。");
    AddButtonTip(page.tooltip, page.hwnd, page.timeline.hwnd(), L"按原始时间域分组，同组内升序；未知时钟保持归档顺序。点击顶部或右键，以当前选中事件设置闭区间起止、仅看同组或清除范围。上下键定位同一原始记录，筛选不改变历史来源。");
    AddButtonTip(page.tooltip, page.hwnd, page.replaySample, L"从首段开始核验并回放当前采样的可读范围");
    AddButtonTip(page.tooltip, page.hwnd, page.cancelChoice, L"取消采样预览并回到当前工程");
    AddButtonTip(page.tooltip, page.hwnd, page.categories, L"按文件、注册表、内存、线程、进程、网络和服务等行为类别筛选；类别与API／ETW／流量来源彼此独立。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiOnly, L"保留全部语义命中及其原始行，叠加API来源的普通事件；可与其他来源同时勾选，只筛选当前查看，不启停采集。");
    AddButtonTip(page.tooltip, page.hwnd, page.etwOnly, L"保留全部语义命中及其原始行，叠加ETW来源的普通事件；可与其他来源同时勾选，只筛选当前查看，不启停采集。");
    AddButtonTip(page.tooltip, page.hwnd, page.networkOnly, L"保留全部语义命中及其原始行，叠加网络来源的普通事件；可与其他来源同时勾选，只筛选当前查看，不启停采集。");
    AddButtonTip(page.tooltip, page.hwnd, page.evidenceRecord, L"API分组按模块和API名称去重，每项定位当前窗口中最近一条原始调用；其它调用仍可从事件表和历史窗口查看。");
    AddButtonTip(page.tooltip, page.hwnd, page.locateEvidence, L"定位所选组内条目的真实原包。API条目指向该API当前窗口中最近一条调用，不代表行为命中或异常。");
    AddButtonTip(page.tooltip, page.hwnd, page.monitorFilters, L"打开API Monitor／ETW／流量规则窗口，复用各监控页配置及原格式导入导出。");
    AddButtonTip(page.tooltip, page.hwnd, page.evidenceFamily, L"浏览当前回放窗口的未解析候选和来源上下文。分组独立于表格筛选。");
    AddButtonTip(page.tooltip, page.hwnd, page.evidenceRecord, L"按实际归档顺序倒排，可选择该组的任意一条原始记录。");
    AddButtonTip(page.tooltip, page.hwnd, page.locateEvidence, L"查看所选原始记录。筛选隐藏该行时仍显示详情。");
    AddButtonTip(page.tooltip, page.hwnd, page.switchView, L"在当前工程中开始新一轮被动扫描，或返回工程目录");
    AddButtonTip(page.tooltip, page.hwnd, page.livePid, L"输入自有进程的十进制 PID");
    AddButtonTip(page.tooltip, page.hwnd, page.liveProvider, L"输入 ETW 提供程序 GUID 以观察指定进程并将记录归档");
    AddButtonTip(page.tooltip, page.hwnd, page.liveStop, L"停止观察并清退本次采集会话，可重试失败的清退");
    const bool chineseControlTips = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE; // 两个会话控制提示共用当前界面语言。
    AddButtonTip(page.tooltip, page.hwnd, page.livePauseAll, chineseControlTips ?
        L"请求暂停本采样自动接管的全部执行目标；仅在自动接管已开启且采样未停止时可用。实际是否暂停见目标状态，其他事件继续采集。" :
        L"Request a pause for all execution targets automatically managed by this sample. Requires automatic management and an active sample. Check target status for completion; other event collection continues.");
    AddButtonTip(page.tooltip, page.hwnd, page.liveResumeTransfer, chineseControlTips ?
        L"继续本采样全部目标，归还本轮为用户保留的挂起。实际恢复由采集线程处理，其他来源造成的暂停保持不变。" :
        L"Continue all targets in this sample and release suspensions retained for this run. The capture thread applies the request; suspensions from other sources remain.");
    AddButtonTip(page.tooltip, page.hwnd, page.liveApi, L"选中时使用 API 来源；未选中时使用 ETW");
    AddButtonTip(page.tooltip, page.hwnd, page.apiSource, L"选择一个起点；EXE和PowerShell由原worker启动并附加Agent，实际实例和启动缺口保留在回执。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiArguments, L"只在选中时提交PE参数，取消勾选仍保留原参数草稿。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiAdministrator, L"请求管理员身份启动；由共享启动器核验真实令牌，默认关闭。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiExplorerParent, L"通过原生创建属性选择Explorer父进程，默认关闭。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiHoldAtStart, L"Agent就绪后保留入口主线程，等待本轮显式继续，默认关闭。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiPowerShellCommand, L"保留多行脚本原文，仅在明确开始时冻结并交共享启动器编码。");
    AddButtonTip(page.tooltip, page.hwnd, page.processRefresh, L"后台调用原进程枚举器；下拉项保留PID与进程创建时间，开始前重新核验。");
    AddButtonTip(page.tooltip, page.hwnd, page.wholeProcess, L"未勾选时仅监控本次创建的shellcode线程；勾选后明确扩为所属进程。");
    AddButtonTip(page.tooltip, page.hwnd, page.shellcode, L"输入原始十六进制字节，可含空白与0x前缀；先完成监控准备，再由原worker放行。");
    AddButtonTip(page.tooltip, page.hwnd, page.existingTid, L"输入已有TID，点击开始时后台解析所属进程及进程/线程创建代次，失败保留草稿。");
    for (const auto mode : page.startModes) AddButtonTip(page.tooltip, page.hwnd, mode, L"切换起点只编辑草稿；点击开始监控或添加目标才执行。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiExecutableBrowse, L"选择普通 AMD64 EXE；开始后自动创建并采集，不需要手填PID或另行附加。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiExecutable, L"本次待启动EXE的独立路径；原JSONL和已有实例草稿保留，实际PID与创建时间见回执。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiSession, L"填写来源声明中的源会话 ID（十进制）");
    AddButtonTip(page.tooltip, page.hwnd, page.apiCreation, L"填写源进程或活采目标的创建 FILETIME（十进制）；与 PID 一起冻结实例。");
    AddButtonTip(page.tooltip, page.hwnd, page.autoTransfer, L"在已覆盖的线程创建、APC和上下文调用前自动解析私有范围并设防；执行命中保存后自动继续，失败单独报告。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiPid, L"填写明确授权目标或 JSONL 来源的十进制 PID，创建时间不匹配时拒绝采集。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiBrowse, L"选择明确授权的本地 API JSONL；切到活采时保留文件草稿但不提交它。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiDuration, L"从 Agent Ready 与覆盖核验通过后计时；0 表示持续采集，正数为有限秒数。可输入 0 至 4294967 秒。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiNetworkTraffic, L"与 API 使用同一采样和写入线程；自动接管时在调用放行前追加目标，根进程退出后继续采集。报文归属仍为 PID 线索，不解密 HTTPS。JSONL 跟随不启用。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiCaptureAgentEtw, L"与 API 使用同一采样，沿现有 ETW 配置订阅全部 Provider 和 Agent；启动时冻结前置规则，JSONL 跟随不启用。");
    AddButtonTip(page.tooltip, page.hwnd, page.liveStart, L"按当前项目和来源开始采集；显式附加先确认精确实例。活采时限从 Ready 起算，0 为持续。");
    AddButtonTip(page.tooltip, page.hwnd, page.liveFollow, L"返回原控制器的当前或最近 API 采样并续读已发布归档；首段未发布时等待，不打开上轮采样。ETW 模式暂停或恢复结果更新。");
    AddButtonTip(page.tooltip, page.hwnd, page.previousWindow, L"按当前未筛选原行的每来源最小 sequence 排他向前读取，各来源保留自己的最近配额；暂停视图跟随但继续采集。窗口不是全局时间区间。");
    AddButtonTip(page.tooltip, page.hwnd, page.nextWindow, L"返回上一次实际成功请求的窗口；各来源沿各自上界读取，失败或取消不推进窗口栈。");
    AddButtonTip(page.tooltip, page.hwnd, page.latestWindow, L"清空各来源序号上界并读取最近窗口；读取成功后恢复当前同采样归档的视图跟随，不重新启动采集。");
    AddButtonTip(page.tooltip, page.hwnd, page.memoryPayload, PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE ?
        L"冻结本次显示采样，异步读取指定raw-memory段或完整子范围，再导出原字节。未采集或缺页会显示诊断，不读取活PID。" :
        L"Freeze the displayed sample, read a raw-memory ordinal or complete subrange asynchronously, then export its original bytes. Missing archives or pages show diagnostics; no live PID is read.");
    for (HWND child : {page.createProject, page.open, page.switchView, page.retry, page.sampleChoice, page.replaySample, page.cancelChoice,
        page.previousWindow, page.nextWindow, page.latestWindow, page.memoryPayload,
        page.liveApi, page.livePid, page.liveProvider, page.apiSource, page.apiPid, page.apiSession, page.apiCreation, page.apiDuration, page.apiBrowse, page.apiPath,
        page.autoTransfer, page.apiExecutable, page.apiExecutableBrowse, page.apiNetworkTraffic, page.apiCaptureAgentEtw, page.liveStart, page.liveStop, page.liveFollow,
         page.livePauseAll, page.liveResumeTransfer,
         page.apiArguments, page.apiArgumentText, page.apiAdministrator, page.apiExplorerParent,
         page.apiHoldAtStart, page.apiPowerShellCommand,
         page.processRefresh, page.shellcode, page.wholeProcess, page.existingTid,
         page.startModes[0], page.startModes[1], page.startModes[2], page.startModes[3], page.startModes[4],
        page.categories, page.filter, page.apiOnly, page.etwOnly, page.networkOnly, page.monitorFilters,
        page.evidenceFamily, page.evidenceRecord, page.locateEvidence,
        page.timeline.hwnd(), page.list.hwnd(), page.prepareExecutionAddress, page.prepareExecutionRange,
        page.relationshipCanvas.zoomOutButton(), page.relationshipActualSize, page.relationshipCanvas.zoomInButton(),
        page.relationshipFit, page.relationshipCanvas.hwnd(),
        page.details, page.status}) { // 复用既有键盘遍历子类，不另加全局快捷键。
        if (!::SetWindowSubclass(child, NavigateControls, 1, reinterpret_cast<DWORD_PTR>(&page))) return false;
    }
    Ui::SetWindowFontRecursive(page.hwnd);
    UpdateLiveControls(page);
    UpdateStatus(page);
    UpdateDetails(page);
    Layout(page);
    return true;
}

// 输入当前树选择，返回已采强实例；API调用方与实际原生目标分别取各自原字段。
std::optional<Ksword::BehaviorAnalysis::ApiTargetIdentity> SelectedTreeObject(const Page& page)
{
    using Identity = Ksword::BehaviorAnalysis::ApiTargetIdentity;
    const auto* history = page.transferTree.History(); // 独立历史保留原生真实执行线程。
    const auto* execution = page.transferTree.Execution(); // 候选只在原生叶取目标，不从请求值推断。
    const auto* source = history ? &history->sourceDocument : execution ? &execution->sourceDocument : nullptr;
    if (source)
    {
        const auto* native = source->find("native"); // 已经由归档读端核验的原文档。
        const auto* target = native ? native->find("target") : nullptr;
        const auto* thread = native ? native->find("thread") : nullptr;
        const auto number = [](const Ksword::Evidence::JsonValue* object, std::string_view field)
        {
            std::uint64_t value = 0; // 缺值保持0，后续不授予对象动作资格。
            const auto* item = object ? object->find(field) : nullptr;
            return item && item->tryGetU64(value) ? value : 0;
        };
        const auto pid = number(target, "pid"); // 进程与线程编号都必须可由原平台类型表示。
        const auto tid = number(thread, "tid");
        Identity identity;
        if (!pid || pid > MAXDWORD) return {};
        identity.pid = static_cast<std::uint32_t>(pid);
        identity.processCreation = number(target, "creationFileTime");
        if (tid && tid <= MAXDWORD)
        {
            identity.tid = static_cast<std::uint32_t>(tid);
            identity.threadCreation = number(thread, "creationFileTime");
        }
        return identity;
    }
    const auto* row = page.transferTree.Activate(); // 普通来源和API叶都取原包调用方身份。
    if (!row) row = SelectedBehaviorRecord(page);
    if (!row)
    {
        if (const auto process = page.transferTree.FileSourceProcess())
        {
            return Identity{process->first, process->second}; // 文件源父节点只暴露原包核验过的强进程实例。
        }
    }
    if (!row || row->apiName.empty() || !row->headerPid.value_or(0)) return {};
    return Identity{*row->headerPid, row->apiReaderCreation100ns};
}

// 输入原控制器成员快照，输出用户状态；意图接纳与实际Held/清退始终分开。
std::wstring MemberStatusText(const Ksword::BehaviorAnalysis::ApiTransferControl::MemberState& member)
{
    std::wstring text = member.cleanupPending ? L"正在清退追踪" :
        member.awaitingRequest ? L"等待新的真实请求恢复追踪" : member.pausePending ? L"暂停正在应用" :
        member.heldComplete ? L"当前成员已完整挂起" : member.held ? L"当前成员部分挂起" :
        member.tracking ? L"当前成员正在追踪" : L"当前成员未追踪";
    if (member.requestRevision > member.appliedRevision) text += L" · 成员操作等待应用";
    if (member.error) text += L" · 请求错误 " + std::to_wstring(member.error);
    if (member.nativeError) text += L" · 原生错误 " + std::to_wstring(member.nativeError);
    if (!member.active) text = L"已停止 · " + text;
    return text;
}

// 输入原worker线程事实，输出追踪能力和已有恢复入口；unsupported不与暂停失败混为一谈。
std::wstring ThreadTrackingStatusText(const std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ThreadState>& state)
{
    using Control = Ksword::BehaviorAnalysis::ApiTransferControl;
    if (state && state->trackingControlSupported)
    {
        std::wstring text = state->tracking ? L"此线程正在追踪。" : state->trackingExcluded ?
            L"此线程已取消追踪。" : L"线程追踪范围尚未就绪。"; // 未Ready与实际排除分开显示。
        if (state->requestRevision != state->appliedRevision && !state->error && !state->trackingError)
        {
            text += L" · 线程操作等待原采集线程应用。";
        }
        text += L" · " + WideAscii(state->trackingStage) + L" · " + std::to_wstring(state->trackingError);
        if (state->sourceScopeIncomplete)
        {
            // 不完整标记仅说明保留边界，原应用修订与阶段仍决定前置过滤及原生撤槽的实际状态。
            text += L" · 线程范围仍有边界：进程级 NX／映像页保护不能逐线程撤销，与排除窗口重叠的无 TID 记录范围未知，采集仍为部分结果。Agent 与原生线程范围的实际应用状态见修订及阶段。";
        }
        return text; // 菜单仍用can字段，不从阶段文本猜测资格。
    }
    std::wstring text = L"线程级取消追踪／继续追踪尚未提供。"; // 取消线程追踪不能回退到整进程清退。
    text += L" · " + WideAscii(state ? state->trackingStage : Control::kThreadTrackingStage) +
        L" · ERROR_NOT_SUPPORTED (" + std::to_wstring(state ? state->trackingError : Control::kThreadTrackingError) + L")";
    const auto recovery = state ? state->recovery : Control::ThreadRecovery::ReselectCurrentOwner; // 仅消费原worker责任状态。
    if (recovery == Control::ThreadRecovery::AwaitCleanup)
    {
        text += L" · 线程暂停责任正在清退。";
    }
    else if (recovery == Control::ThreadRecovery::ResumeOwnedSuspend)
    {
        text += L" · 恢复此线程的本轮自有暂停"; // 菜单11始终按canResume核验，不能释放外部暂停。
    }
    else if (recovery == Control::ThreadRecovery::ReselectCurrentOwner)
    {
        text += L" · 原线程状态已变化，请重新选择操作。";
    }
    text += L" · 打开此线程实例详情"; // 菜单3独立保留已采强实例，退出或旧owner不冒充当前控制。
    return text;
}

// 输入原worker线程事实，返回实际票据与错误；不从stage字符串推导动作资格。
std::wstring ThreadStatusText(const std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ThreadState>& state)
{
    if (!state) return L"等待原采集线程核验所选线程。 · " + ThreadTrackingStatusText(state);
    std::wstring text = state->exited ? L"线程已退出，保留历史结果。" :
        state->cleanupPending ? L"线程暂停责任正在清退。" :
        !state->active ? L"原线程控制会话已结束或身份已变化。" :
        state->error ? L"线程控制未完成，请查看阶段与错误。" :
        state->requestRevision != state->appliedRevision ? L"线程操作等待原采集线程应用。" :
        state->suspendOwned ? L"线程已有本轮自有暂停；恢复只归还这一次暂停。" : L"线程当前没有本轮自有暂停。";
    text += L" · 线程控制阶段：" + WideAscii(state->stage) + L" · 错误 " + std::to_wstring(state->error) +
        L" · 首次错误 " + std::to_wstring(state->firstError); // 保留真实阶段及历史错误，不宣称请求已完成。
    text += L" · " + ThreadTrackingStatusText(state); // 树、画布、事件工作台和工具条显示同一能力缺口。
    return text;
}

// 输入当前页面，返回明确选择时冻结且仍匹配的完整线程；刷新不得补齐新owner字段。
std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ThreadTarget> SelectedThreadControl(const Page& page)
{
    const auto* archive = DisplayedArchive(page); // 用户正在看的实际结果归属，与启动草稿分开。
    const auto object = SelectedTreeObject(page); // 只接原节点已采强线程身份。
    if (page.liveView || page.retiring || !archive || !archive->sample || !object || !object->tid ||
        !page.selectedThreadControl || page.selectedThreadGeneration != page.live.Generation() ||
        !SameLiveReplaySample(*archive->sample, page.live.ReadStatus())) return {};
    const auto& target = *page.selectedThreadControl; // 不以新的活动成员回填原选择时的owner。
    if (target.sampleId != archive->sample->sampleId || target.pid != object->pid ||
        target.processCreation != object->processCreation || target.tid != object->tid ||
        target.threadCreation != object->threadCreation) return {};
    const auto member = page.live.ReadApiMember(target.pid, target.processCreation, target.sampleId);
    if (!member || member->sessionId != target.sessionId || member->epoch != target.epoch ||
        member->backendInstanceId != target.backendInstanceId) return {};
    return target;
}

// 只由鼠标/键盘明确选择或打开菜单调用；Query交原worker，采样刷新不会批量查询线程。
void QuerySelectedThread(Page& page)
{
    using Control = Ksword::BehaviorAnalysis::ApiTransferControl;
    page.selectedThreadControl.reset(); // 选择进程/文件/分组也撤销上一线程的动作资格。
    const auto object = SelectedTreeObject(page);
    const auto* archive = DisplayedArchive(page);
    if (page.liveView || page.retiring || !object || !object->tid || !object->threadCreation ||
        !archive || !archive->sample || !SameLiveReplaySample(*archive->sample, page.live.ReadStatus())) return;
    const auto member = page.live.ReadApiMember(object->pid, object->processCreation, archive->sample->sampleId);
    if (!member) return;
    const Control::ThreadTarget target{member->sampleId, member->sessionId, member->epoch, member->backendInstanceId,
        object->pid, object->processCreation, object->tid, object->threadCreation}; // 八字段在同次选择冻结。
    const auto state = page.live.ReadApiThread(target); // 明确重新选择可重试上次失败；定时刷新不调用本函数。
    const bool retry = state && state->requestQuery && !state->exited && !state->cleanupPending &&
        (state->error || (state->trackingError && state->trackingError != ERROR_IO_PENDING));
    const bool accepted = retry ? state->requestQuery() : page.live.SetApiThreadAction(target, Control::ThreadAction::Query);
    if (accepted)
    {
        page.selectedThreadControl = target;
        page.selectedThreadGeneration = page.live.Generation(); // 复用原Light轮次，不创建新会话标识。
    }
}

// 输入本次工具条状态，输出两项线程资格与完整目标提示；只读typed状态，无I/O。
void PublishSelectedThreadControls(const Page& page, LightNativeControlState& state)
{
    const auto target = SelectedThreadControl(page); // 明确选择之外的成员不能使按钮启用。
    state.threadScope = L"请在当前采样传播树明确选择活动强线程；历史、缺失创建代次或原owner变化时不可控制。";
    if (!target) return;
    const auto thread = page.live.ReadApiThread(*target); // 两项资格与状态使用同次原worker快照。
    state.enabled[static_cast<std::size_t>(LightNativeControlAction::PauseThread)] = thread && thread->canPause;
    state.enabled[static_cast<std::size_t>(LightNativeControlAction::ResumeThread)] = thread && thread->canResume;
    state.threadScope = L"PID " + std::to_wstring(target->pid) + L" / " + std::to_wstring(target->processCreation) +
        L" · TID " + std::to_wstring(target->tid) + L" / " + std::to_wstring(target->threadCreation) +
        L"\r\n采样 " + WideAscii(target->sampleId) + L" · owner " + WideAscii(target->sessionId) + L" / " +
        WideAscii(target->epoch) + L" / " + WideAscii(target->backendInstanceId) + L"\r\n" + ThreadStatusText(thread);
}

// 原工具条回调冻结当前已发布选择，原owner再校验完整身份及typed资格后只发布意图。
void SubmitSelectedThread(Page& page, bool paused)
{
    const auto target = SelectedThreadControl(page); // 点击不重建owner或将线程操作回退为进程动作。
    using Action = Ksword::BehaviorAnalysis::ApiTransferControl::ThreadAction;
    const bool accepted = target && page.live.SetApiThreadAction(*target, paused ? Action::Pause : Action::Resume);
    page.requestStatus = accepted ? L"线程操作已提交，等待原采集线程应用。" : L"原线程状态已变化，请重新选择操作。";
    UpdateLiveControls(page);
    UpdateStatus(page); // 受理与实际票据状态分别显示，不把请求成功当作线程已经运行。
}

// 页内原节拍调用，无I/O；只在同采样原owner仍承认该已采强实例时显示活状态。
std::wstring SelectedMemberStatus(const Page& page)
{
    const auto* archive = DisplayedArchive(page);
    const auto object = SelectedTreeObject(page);
    if (!archive || !archive->sample || !object || !object->processCreation) return {};
    const auto live = page.live.ReadStatus(); // 项目/采样/描述完整身份仍须匹配。
    if (!SameLiveReplaySample(*archive->sample, live)) return {};
    const auto member = page.live.ReadApiMember(object->pid, object->processCreation, archive->sample->sampleId);
    if (object->tid)
    {
        const auto target = SelectedThreadControl(page); // 线程显示自己的票据，不能沿用整进程Held状态。
        return L"TID " + std::to_wstring(object->tid) + L" · " + (target ? ThreadStatusText(page.live.ReadApiThread(*target)) :
            std::wstring(L"该线程未获当前原owner授权，保留历史结果。"));
    }
    return member ? L"PID " + std::to_wstring(object->pid) + L" · " + MemberStatusText(*member) : std::wstring{};
}

// 独立宿主只容纳原线程详情页，不另建线程采集或动作实现。
struct ThreadDetailHost {
    HWND child = nullptr;
    Ksword::BehaviorAnalysis::ApiTargetIdentity target;
    std::wstring archived;
};

LRESULT CALLBACK ThreadDetailHostProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* state = reinterpret_cast<ThreadDetailHost*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        state = new ThreadDetailHost(*static_cast<ThreadDetailHost*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams));
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
    }
    if (!state) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE: {
        RECT area{}; ::GetClientRect(hwnd, &area);
        state->child = ProcessDetail::ProcessDetailPage::Create(hwnd, state->target.pid, state->target.processCreation, area);
        if (!state->child) return -1;
        if (!ProcessDetail::ProcessDetailPage::NavigateThreadInstance(state->child, state->target.pid,
            state->target.processCreation, state->target.tid, state->target.threadCreation, state->archived)) return -1;
        return 0;
    }
    case WM_SIZE:
        ::MoveWindow(state->child, 0, 0, LOWORD(lp), HIWORD(lp), TRUE);
        return 0;
    case Ui::kBeginNativeRetirementMessage:
    case Ui::kPollNativeRetirementMessage:
    case Ui::kCancelNativeRetirementMessage:
        return state->child ? ::SendMessageW(state->child, message, wp, lp) : 0;
    case WM_NCDESTROY:
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete state;
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

bool OpenThreadInstance(HWND owner, const Ksword::BehaviorAnalysis::ApiTargetIdentity& target, std::wstring archived) {
    if (!target.pid || !target.processCreation || !target.tid || !target.threadCreation) return false;
    WNDCLASSW wc{};
    wc.lpfnWndProc = ThreadDetailHostProc; wc.hInstance = ::GetModuleHandleW(nullptr);
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW); wc.lpszClassName = L"KswordLight.BehaviorAnalysisThreadDetail";
    if (!::RegisterClassW(&wc) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
    RECT work{}; ::SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    ThreadDetailHost input{nullptr, target, std::move(archived)};
    const auto title = L"线程实例详情 · PID " + std::to_wstring(target.pid) + L" / TID " + std::to_wstring(target.tid);
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, wc.lpszClassName, title.c_str(), WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        work.left, work.top, (std::min)(Scale(1100), static_cast<int>(work.right - work.left)),
        (std::min)(Scale(760), static_cast<int>(work.bottom - work.top)), ::GetAncestor(owner, GA_ROOT),
        nullptr, wc.hInstance, &input) != nullptr;
}

void CloseObjectDump(Page& page) {
    auto draft = std::move(page.dumpDraft);
    if (draft && draft->hwnd) ::DestroyWindow(draft->hwnd);
}

void LayoutObjectDump(ObjectDumpDraft& draft) {
    RECT area{}; ::GetClientRect(draft.hwnd, &area);
    const int edge = Scale(6), padding = Scale(16), row = Scale(28), gap = Scale(8);
    const int width = (std::max)(1, static_cast<int>(area.right) - 2 * edge);
    const int fieldWidth = (std::max)(1, width - ::GetSystemMetrics(SM_CXVSCROLL) - 2 * padding);
    ::MoveWindow(draft.summary, padding, padding, fieldWidth, Scale(88), TRUE);
    int y = padding + Scale(96);
    const std::array fields{draft.address, draft.length, draft.backend};
    for (std::size_t index = 0; index < fields.size(); ++index) {
        ::MoveWindow(draft.labels[index], padding, y, fieldWidth, Scale(24), TRUE);
        ::MoveWindow(fields[index], padding, y + Scale(24), fieldWidth, index == 2 ? row * 4 : row, TRUE);
        y += Scale(24) + row + gap;
    }
    const std::array actions{draft.submit, draft.close};
    const int actionHeight = Ui::LayoutParameterActions(actions, 0, 0, width, Scale(140), row, gap, false);
    const int footer = (std::max)(edge, static_cast<int>(area.bottom) - Scale(60) - actionHeight - edge);
    draft.parameters.Layout(edge, edge, width, (std::max)(1, footer - gap - edge), y + padding);
    ::MoveWindow(draft.status, edge, footer, width, Scale(56), TRUE);
    Ui::LayoutParameterActions(actions, edge, footer + Scale(60), width, Scale(140), row, gap);
}

void ExportObjectDump(Page& page) {
    if (!page.dumpDraft || page.retiring || page.filterEdits->running()) return;
    auto& draft = *page.dumpDraft;
    const auto sample = draft.sample;
    const auto target = draft.target;
    const auto* archive = DisplayedArchive(page);
    const auto verify = page.live.ApiMemberReadVerifier(draft.member);
    if (!archive || archive->sample != sample || draft.generation != page.live.Generation() ||
        !SameLiveReplaySample(sample, page.live.ReadStatus()) || !verify || !verify()) {
        ::SetWindowTextW(draft.status, L"原采样或活动成员已变化，请关闭并重新选择对象。");
        return;
    }
    Memory::DriverMemoryReadRequest request;
    std::wstring error;
    if (!Memory::ParseReadRequest(std::to_wstring(target.pid), WindowText(draft.address),
        WindowText(draft.length), request, error)) {
        ::SetWindowTextW(draft.status, error.c_str());
        return;
    }
    const auto backend = ::SendMessageW(draft.backend, CB_GETCURSEL, 0, 0);
    if (backend != 0 && backend != 1) return;
    const HWND hwnd = page.hwnd, dialog = draft.hwnd;
    const auto expected = reinterpret_cast<LONG_PTR>(&page);
    Ui::TextExportDestination destination;
    const auto chosen = Ui::ChooseTextExportDestination(dialog, L"memory-range.bin", L"导出现场内存原字节",
        L"二进制文件 (*.bin)\0*.bin\0所有文件\0*.*\0", L"bin", destination, &error);
    if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected ||
        !page.dumpDraft || page.dumpDraft->hwnd != dialog) return;
    if (chosen != Ui::SaveTextFileResult::Saved) {
        if (chosen == Ui::SaveTextFileResult::Failed) ::SetWindowTextW(page.dumpDraft->status, error.c_str());
        return;
    }
    if (!verify() || page.retiring || page.filterEdits->running()) return;
    ::EnableWindow(page.dumpDraft->submit, FALSE);
    ::SetWindowTextW(page.dumpDraft->status, L"正在核验强实例并读取指定范围…");
    page.filterEdits->request([target, request, backend, verify, destination, sample] {
        using ks::r3::common::UniqueHandle;
        UniqueHandle process, threadProcess, thread;
        std::wstring failure;
        if (!verify()) return std::wstring(L"活动owner已变化，未导出。");
        if (!ks::r3::process_detail::OpenVerifiedProcessActionTarget(target.pid, target.processCreation,
            SYNCHRONIZE | (backend == 0 ? PROCESS_VM_READ : 0), process, failure)) return failure;
        if (target.tid && !ks::r3::process_detail::OpenVerifiedThreadActionTarget(target.pid, target.processCreation,
            target.tid, target.threadCreation, THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, threadProcess, thread, failure)) return failure;
        const auto alive = [&] {
            return ::WaitForSingleObject(process.get(), 0) == WAIT_TIMEOUT &&
                (!target.tid || ::WaitForSingleObject(thread.get(), 0) == WAIT_TIMEOUT) && verify();
        };
        if (!alive()) return std::wstring(L"现场强实例已退出或owner已变化，未导出。");
        std::vector<std::uint8_t> bytes;
        if (backend == 1) {
            Memory::DriverMemoryClient client; // 既有ArkDriverClient门面，不引入原始IOCTL或新驱动。
            auto result = client.ReadMemoryVerified(request, target.processCreation); // 内核读取同时核验菜单冻结的原强实例。
            if (!result.success || result.bytes.size() != request.length) return L"R0范围读取不完整，未导出：" + result.statusText;
            bytes = std::move(result.bytes);
        } else {
            bytes.resize(request.length);
            SIZE_T read = 0;
            if (!::ReadProcessMemory(process.get(), reinterpret_cast<const void*>(static_cast<std::uintptr_t>(request.address)),
                bytes.data(), bytes.size(), &read) || read != bytes.size())
                return L"R3范围读取不完整，未导出 · Win32 " + std::to_wstring(::GetLastError()) + L" · 已读 " + std::to_wstring(read);
        }
        if (!alive()) return std::wstring(L"读取期间现场强实例或owner已变化，未导出。");
        const auto description = L"sample=" + WideAscii(sample.sampleId) + L" PID=" + std::to_wstring(target.pid) +
            L" creation=" + std::to_wstring(target.processCreation) + L" TID=" + std::to_wstring(target.tid) +
            L" threadCreation=" + std::to_wstring(target.threadCreation) + L" address=" + std::to_wstring(request.address) +
            L" bytes=" + std::to_wstring(bytes.size()) + (backend == 0 ? L" R3" : L" R0");
        if (Ui::WriteBinaryToDestination(destination, bytes, L"行为分析现场内存范围", description, &failure) != Ui::SaveTextFileResult::Saved)
            return failure;
        return L"已导出原字节 · " + std::to_wstring(bytes.size()) + L" 字节 · " + destination.path.data();
    }, [&page, dialog](std::uint64_t, std::optional<std::wstring>&& result, std::exception_ptr exception) {
        page.requestStatus = exception || !result ? L"内存范围导出失败，请重新读取。" : *result;
        if (page.dumpDraft && page.dumpDraft->hwnd == dialog) {
            ::SetWindowTextW(page.dumpDraft->status, page.requestStatus.c_str());
            ::EnableWindow(page.dumpDraft->submit, !page.retiring);
        }
        UpdateStatus(page);
    });
    if (!page.filterEdits->running() && page.dumpDraft) {
        ::EnableWindow(page.dumpDraft->submit, !page.retiring);
        ::SetWindowTextW(page.dumpDraft->status, L"后台任务未接收，请稍后重新提交。");
    }
}

LRESULT CALLBACK ObjectDumpNavigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data) {
    auto* page = reinterpret_cast<Page*>(data);
    if (!page->dumpDraft) return ::DefSubclassProc(hwnd, message, wp, lp);
    auto& draft = *page->dumpDraft;
    if (message == WM_KEYDOWN && wp == VK_TAB) {
        const bool reverse = (::GetKeyState(VK_SHIFT) & 0x8000) != 0;
        const auto next = ::GetNextDlgTabItem(draft.hwnd, hwnd, reverse);
        if (next) { draft.parameters.Reveal(next); ::SetFocus(next); }
        return 0;
    }
    if (message == WM_KEYDOWN && wp == VK_ESCAPE) { CloseObjectDump(*page); return 0; }
    if (message == WM_KEYDOWN && wp == VK_RETURN && (hwnd == draft.submit || hwnd == draft.close)) {
        if (!(lp & (1LL << 30)) && ::IsWindowEnabled(hwnd)) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
        return 0;
    }
    if (message == WM_CHAR && (wp == L'\t' || wp == L'\r')) return 0;
    return ::DefSubclassProc(hwnd, message, wp, lp);
}

LRESULT CALLBACK ObjectDumpProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* page = reinterpret_cast<Page*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        page = static_cast<Page*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
        page->dumpDraft->hwnd = hwnd;
    }
    if (!page || !page->dumpDraft) return ::DefWindowProcW(hwnd, message, wp, lp);
    auto& draft = *page->dumpDraft;
    switch (message) {
    case WM_CREATE: {
        if (!draft.parameters.Create(hwnd)) return -1;
        const auto body = draft.parameters.Body();
        const auto summary = L"现场范围 · 采样 " + WideAscii(draft.sample.sampleId) + L"\r\nPID " + std::to_wstring(draft.target.pid) +
            L" · 创建 " + std::to_wstring(draft.target.processCreation) + (draft.target.tid ? L"\r\n线程 TID " +
            std::to_wstring(draft.target.tid) + L" · 创建 " + std::to_wstring(draft.target.threadCreation) : L"");
        draft.summary = Ui::CreateText(body, 0, summary, 0, 0, 1, 1);
        const std::array labels{L"起始地址（十六进制，可带0x）", L"字节长度（沿用内存范围单次上限）", L"读取方式"};
        for (std::size_t i = 0; i < labels.size(); ++i) draft.labels[i] = Ui::CreateText(body, 0, labels[i], 0, 0, 1, 1);
        draft.address = MakeEdit(body, 61001, ES_AUTOHSCROLL);
        draft.length = MakeEdit(body, 61002, ES_AUTOHSCROLL);
        ::SetWindowTextW(draft.length, L"4096");
        draft.backend = ::CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST,
            0, 0, 1, 1, body, reinterpret_cast<HMENU>(61003), ::GetModuleHandleW(nullptr), nullptr);
        ::SendMessageW(draft.backend, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"R3 · ReadProcessMemory"));
        ::SendMessageW(draft.backend, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"R0 · KSword驱动"));
        ::SendMessageW(draft.backend, CB_SETCURSEL, 0, 0);
        draft.status = Ui::CreateText(hwnd, 0, L"填写范围后显式导出。读取不完整时保留失败原因。", 0, 0, 1, 1);
        draft.submit = Ui::CreateButton(hwnd, IDOK, L"读取并导出原字节", 0, 0, 1, 1, Ui::ButtonRole::Primary);
        draft.close = Ui::CreateButton(hwnd, IDCANCEL, L"关闭", 0, 0, 1, 1);
        for (const auto control : {draft.address, draft.length, draft.backend, draft.submit, draft.close})
            ::SetWindowSubclass(control, ObjectDumpNavigate, 1, reinterpret_cast<DWORD_PTR>(page));
        Ui::SetWindowFontRecursive(hwnd);
        LayoutObjectDump(draft);
        return 0;
    }
    case WM_SIZE: LayoutObjectDump(draft); return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK && HIWORD(wp) == BN_CLICKED) { ExportObjectDump(*page); return 0; }
        if (LOWORD(wp) == IDCANCEL) { CloseObjectDump(*page); return 0; }
        break;
    case WM_CLOSE: CloseObjectDump(*page); return 0;
    case WM_DRAWITEM: Ui::DrawThemedButton(*reinterpret_cast<DRAWITEMSTRUCT*>(lp)); return TRUE;
    case WM_CTLCOLORSTATIC:
        return Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), reinterpret_cast<HWND>(lp),
            Ui::AppTheme().windowBrush(), Ui::AppTheme().textColor);
    case WM_GETMINMAXINFO: reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = {Scale(320), Scale(300)}; return 0;
    case WM_ERASEBKGND: {
        RECT area{}; ::GetClientRect(hwnd, &area);
        ::FillRect(reinterpret_cast<HDC>(wp), &area, Ui::AppTheme().windowBrush()); return 1;
    }
    case WM_NCDESTROY: ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0); break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

void OpenObjectDump(Page& page, const ProjectReplayRequest& sample,
    const Ksword::BehaviorAnalysis::ApiTargetIdentity& target,
    const Ksword::BehaviorAnalysis::ApiTransferControl::MemberState& member) {
    const auto verify = page.live.ApiMemberReadVerifier(member);
    if (!verify || !verify() || (target.tid && !target.threadCreation)) return;
    CloseObjectDump(page);
    page.dumpDraft = std::make_unique<ObjectDumpDraft>();
    page.dumpDraft->target = target; page.dumpDraft->member = member; page.dumpDraft->sample = sample;
    page.dumpDraft->generation = page.live.Generation();
    WNDCLASSW wc{};
    wc.lpfnWndProc = ObjectDumpProc; wc.hInstance = ::GetModuleHandleW(nullptr);
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW); wc.lpszClassName = L"KswordLight.BehaviorAnalysisObjectDump";
    if (!::RegisterClassW(&wc) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) { page.dumpDraft.reset(); return; }
    RECT work{}; ::SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    const auto window = ::CreateWindowExW(WS_EX_CONTROLPARENT | WS_EX_TOOLWINDOW, wc.lpszClassName, L"导出现场内存范围 · R3 / R0",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN, work.left, work.top,
        (std::min)(Scale(600), static_cast<int>(work.right - work.left)),
        (std::min)(Scale(560), static_cast<int>(work.bottom - work.top)), ::GetAncestor(page.hwnd, GA_ROOT), nullptr, wc.hInstance, &page);
    if (!window) page.dumpDraft.reset();
}

// 普通来源、API原包和原生历史共用对象菜单；菜单期间只保留值，不借用会刷新的节点。
void ObjectContextMenu(Page& page, POINT point)
{
    using Control = Ksword::BehaviorAnalysis::ApiTransferControl;
    const auto object = SelectedTreeObject(page); // 历史观察本身没有活控制权。
    const auto* archive = DisplayedArchive(page);
    if (!object || !archive || !archive->sample || page.liveView || page.retiring) return;
    const auto sample = *archive->sample; // 冻结项目、采样和描述散列，不能跨回放选择使用。
    const auto* selectedHistory = page.transferTree.History(); // 冻结完整原来源，菜单期间选择变化不能改写详情对象。
    const auto history = selectedHistory ? std::optional(*selectedHistory) : std::nullopt;
    const auto* selectedExecution = page.transferTree.Execution();
    const auto execution = selectedExecution ? std::optional(*selectedExecution) : std::nullopt;
    const auto* selectedRow = page.transferTree.Activate();
    if (!selectedRow) selectedRow = SelectedBehaviorRecord(page);
    const auto row = selectedRow ? std::optional(*selectedRow) : std::nullopt;
    const auto live = page.live.ReadStatus();
    const auto member = SameLiveReplaySample(sample, live) && object->processCreation ?
        page.live.ReadApiMember(object->pid, object->processCreation, sample.sampleId) : std::nullopt;
    const HWND hwnd = page.hwnd; // 嵌套菜单可能销毁页面，返回后先检查真实宿主。
    const auto expected = reinterpret_cast<LONG_PTR>(&page);
    const auto generation = page.live.Generation();
    const bool processActions = !object->tid; // 线程节点不能把线程暂停/恢复偷换为整进程动作。
    QuerySelectedThread(page); // 菜单由用户明确打开，冻结本次强线程及owner，不在定时刷新中查询。
    const auto threadTarget = SelectedThreadControl(page);
    const auto thread = threadTarget ? page.live.ReadApiThread(*threadTarget) : std::nullopt;
    const auto readVerifier = member ? page.live.ApiMemberReadVerifier(*member) : std::function<bool()>{};
    std::wstring state = !object->processCreation ? L"源进程创建代次未知，仅可查看归档" :
        !member ? L"该实例不是当前采样的可控成员" : object->tid ? ThreadStatusText(thread) : MemberStatusText(*member);
    if (object->tid)
    {
        // 原生菜单只显示短能力摘要，完整阶段与恢复说明从可达的菜单14回到工作台状态区。
        state = !object->processCreation ? L"源进程创建代次未知，仅可查看归档" :
            !member ? L"该实例不是当前采样的可控成员" : !thread ? L"等待原采集线程核验所选线程。" :
            thread->exited ? L"线程已退出，保留历史结果。" : thread->cleanupPending ? L"线程暂停责任正在清退。" :
            !thread->active ? L"原线程控制会话已结束或身份已变化。" : L"查看操作状态";
        state += thread && thread->trackingControlSupported ?
            (thread->tracking ? L" · 此线程正在追踪。" : L" · 此线程已取消追踪。") : L" · 线程级取消追踪／继续追踪尚未提供。";
    }
    const auto action = Ui::ShowPopupMenuForCommand(hwnd, point, {
        {1, L"查看原归档详情", false, row || history || execution},
        {2, L"打开此进程实例详情", false, object->processCreation != 0},
        {3, L"打开此线程实例详情", false, object->processCreation && object->tid && object->threadCreation},
        {4, object->tid ? L"导出此线程所在进程的内存范围（R3 / R0）" : L"导出此进程内存范围（R3 / R0）", false,
            readVerifier && readVerifier() && (!object->tid || object->threadCreation)},
        {0, L"", true},
        {10, object->tid ? L"暂停此线程" : L"暂停此进程成员", false,
            processActions ? member && member->canPause : thread && thread->canPause},
        {11, object->tid ? L"恢复此线程的本轮自有暂停" : L"恢复此进程成员", false,
            processActions ? member && member->canResume : thread && thread->canResume},
        {12, object->tid ? L"取消追踪此线程" : L"取消追踪此进程成员", false, processActions ? member && member->canStopTracking :
            thread && thread->canStopTracking},
        {13, object->tid ? L"继续追踪此线程" : L"继续追踪此进程成员", false, processActions ? member && member->canResumeTracking :
            thread && thread->canResumeTracking},
        {14, L"查看操作状态", false, object->tid != 0}, // 禁用项的原因也提供键盘可达入口，无需悬停。
        {0, state, false, false}});
    if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected || page.retiring) return;
    if (!action) return;
    const auto* current = DisplayedArchive(page); // 菜单泵消息后的当前来源必须仍是同份采样。
    if (!current || current->sample != sample)
    {
        page.requestStatus = L"采样已切换，请在当前节点重新选择操作。";
    }
    else if (action == 14)
    {
        // 保留菜单打开时的强线程及owner，回读最新typed事实；不对新owner补齐旧请求。
        const auto latest = generation == page.live.Generation() && threadTarget && SameLiveReplaySample(sample, page.live.ReadStatus())
            ? page.live.ReadApiThread(*threadTarget) : std::nullopt;
        page.requestStatus = latest ? ThreadStatusText(latest) : state + L" · " + ThreadTrackingStatusText(std::nullopt);
    }
    else if (action == 1)
    {
        page.selectedFile.reset(); // 使用原详情宿主呈现菜单打开时的证据，不跟随后来的树选择。
        page.selectedExecution = execution;
        page.selectedNativeHistory = history;
        page.selectedCandidate = row;
        page.selected.reset();
        page.timeline.select(std::nullopt, false);
        ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        UpdateDetails(page); // 原生文档含当时实际线程身份及寄存器，不能用当前TID补全。
    }
    else if (action == 2)
    {
        Ksword::Core::NavigationRequest request; // 原进程页面负责再次核验精确创建代次。
        request.target = Ksword::Core::NavigationTarget::ProcessDetails;
        request.entity.kind = Ksword::Core::EntityKind::Process;
        request.entity.id = object->pid;
        request.entity.creationTime100ns = object->processCreation;
        const bool routed = Ui::RequestEntityNavigation(hwnd, request);
        if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected) return;
        page.requestStatus = routed ? L"已请求打开原进程实例详情。" : L"原进程实例详情不可用，请查看已归档详情。";
    }
    else if (action == 3)
    {
        const auto* source = history ? &history->sourceDocument : execution ? &execution->sourceDocument : nullptr;
        const auto archived = L"[历史归档 · 采样 " + WideAscii(sample.sampleId) + L"]\r\n" +
            (source ? NativeExecutionDetails(*source) : std::wstring(L"无已采线程文档。"));
        const bool opened = OpenThreadInstance(hwnd, *object, archived);
        if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected) return;
        page.requestStatus = opened ? L"已打开原线程实例详情；历史字段与现场核验分别显示。" : L"原线程实例详情不可用。";
    }
    else if (action == 4 && member && generation == page.live.Generation() && SameLiveReplaySample(sample, page.live.ReadStatus()))
    {
        OpenObjectDump(page, sample, *object, *member);
    }
    else if ((action == 10 || action == 11) && !processActions && threadTarget)
    {
        const bool accepted = generation == page.live.Generation() && SameLiveReplaySample(sample, page.live.ReadStatus()) &&
            page.live.SetApiThreadAction(*threadTarget, action == 10 ? Control::ThreadAction::Pause : Control::ThreadAction::Resume);
        page.requestStatus = accepted ? L"线程操作已提交，等待原采集线程应用。" : L"原线程状态已变化，请重新选择操作。";
    }
    else if ((action == 12 || action == 13) && !processActions && threadTarget)
    {
        // 冻结同一代采样和owner；回调只发布原控制器线程意图，worker实际核验后才改变范围。
        const auto latest = page.live.ReadApiThread(*threadTarget);
        const bool accepted = generation == page.live.Generation() && SameLiveReplaySample(sample, page.live.ReadStatus()) &&
            latest && latest->requestTracking && latest->requestTracking(action == 13);
        page.requestStatus = accepted ? L"线程操作已提交，等待原采集线程应用。" : L"原线程状态已变化，请重新选择操作。";
    }
    else if (action >= 10 && action <= 13 && processActions && member)
    {
        const auto intent = action == 10 ? Control::MemberAction::Pause : action == 11 ? Control::MemberAction::Resume :
            action == 12 ? Control::MemberAction::StopTracking : Control::MemberAction::ResumeTracking;
        const bool accepted = generation == page.live.Generation() &&
            SameLiveReplaySample(sample, page.live.ReadStatus()) && page.live.SetApiMemberAction(*member, intent);
        page.requestStatus = accepted ? L"成员操作已提交，等待原采集线程应用。" : L"原成员状态已变化，请重新选择操作。";
    }
    UpdateLiveControls(page); // 菜单受理后立即撤销上一轮资格，等待原worker回投。
    UpdateStatus(page);
}

// 输入冻结采样、原记录及格式；UI只选择目的地，后台沿既有保存槽核验并写完整字节。
void ExportNetworkRecord(Page& page, ProjectReplayRequest sample, EvidenceRecord record, bool pcap)
{
    if (page.retiring || page.filterEdits->running() || !record.network ||
        record.lane != RawEvidenceLane::NetworkTraffic || !record.segmentOrdinal || !record.sequence)
    {
        return;
    }
    const HWND hwnd = page.hwnd; // 原生保存框运行嵌套循环，返回后核对页面寿命。
    const auto expected = reinterpret_cast<LONG_PTR>(&page); // 防止复用HWND被误认为原页面。
    const auto name = L"network-" + std::to_wstring(record.segmentOrdinal) + L"-" + std::to_wstring(record.sequence) +
        (pcap ? L".pcap" : L".jsonl"); // 文件名保留本次段号与序号。
    Ui::TextExportDestination destination; // 共享选择器返回纯路径，不交后台任何控件句柄。
    std::wstring error; // 取消不改旧状态，失败显示原原因。
    const auto chosen = Ui::ChooseTextExportDestination(hwnd, name.c_str(), // 区分用户取消、选择失败与有效目的地。
        pcap ? L"导出此网络记录为 PCAP" : L"导出此网络记录为 JSONL",
        pcap ? L"PCAP (*.pcap)\0*.pcap\0所有文件\0*.*\0" : L"JSONL (*.jsonl)\0*.jsonl\0所有文件\0*.*\0",
        pcap ? L"pcap" : L"jsonl", destination, &error); // 不隐式改格式。
    if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected)
    {
        return;
    }
    if (chosen != Ui::SaveTextFileResult::Saved)
    {
        if (chosen == Ui::SaveTextFileResult::Failed)
        {
            page.networkExportStatus = error;
            UpdateStatus(page);
        }
        return;
    }
    if (page.retiring || page.filterEdits->running())
    {
        return; // 保存框期间另一事务已受理，不能替换原在途写入。
    }
    // 后台仅携带原采样、非零坐标、格式和目的地；关闭页面只撤回回投，不借用详情内存。
    page.filterEdits->request([sample = std::move(sample), ordinal = record.segmentOrdinal,
        sequence = record.sequence, pcap, destination]
    {
        return ExportNetworkReplayRecord(sample, ordinal, sequence, pcap, destination); // 只读重开并导出原记录全部字节。
    }, [&page](std::uint64_t, std::optional<std::wstring>&& result, std::exception_ptr exception)
    {
        page.networkExportStatus = exception || !result ? L"network-record-export-worker-exception" : *result;
        UpdateStatus(page); // 回执只更新固定状态区，不进入诊断正文或改写详情、选区及草稿。
    });
    page.networkExportStatus = page.filterEdits->running() ? L"正在核验并导出网络原记录…" : L"后台任务未接收，请稍后重新提交。";
    UpdateStatus(page);
}

// 传播树菜单输入为当前命中点；冻结节点及完整项目范围后复用原配置/导出异步槽。
void FileContextMenu(Page& page, POINT point, bool selectedInCanvas)
{
    const HWND tree = page.transferTree.hwnd(); // 当前树对象，不跨菜单保留节点指针。
    const bool keyboard = point.x == -1 && point.y == -1;
    if (keyboard)
    {
        RECT bounds{};
        const auto selected = TreeView_GetSelection(tree);
        if (!selected || !TreeView_GetItemRect(tree, selected, &bounds, TRUE)) return;
        point = {bounds.left + Scale(8), bounds.top + Scale(8)};
        ::ClientToScreen(tree, &point);
    }
    else if (!selectedInCanvas)
    {
        TVHITTESTINFO hit{};
        hit.pt = point;
        ::ScreenToClient(tree, &hit.pt);
        if (!TreeView_HitTest(tree, &hit) || !(hit.flags & TVHT_ONITEM)) return;
        TreeView_SelectItem(tree, hit.hItem);
    }
    const auto* selected = page.transferTree.File();
    const auto* archive = DisplayedArchive(page);
    if (!selected)
    {
        ObjectContextMenu(page, point); // 非文件节点沿原worker成员控制与原对象详情导航。
        return;
    }
    if (!archive || !archive->sample || page.liveView) return;
    const auto file = *selected; // 菜单嵌套消息可能刷新树，此后只使用值副本。
    const auto sample = *archive->sample;
    const HWND hwnd = page.hwnd;
    const auto expected = reinterpret_cast<LONG_PTR>(&page);
    const bool available = file.complete && !page.retiring && !page.filterEdits->running();
    const auto action = Ui::ShowPopupMenuForCommand(hwnd, point, {
        {1, L"导出原始归档字节…", false, available},
        {2, L"循环 XOR 导出（ASCII ksword）…", false, available},
        {0, file.complete ? L"从本采样raw-file导出" : L"文件采样存在缺口，无法导出", false, false}});
    if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected) return;
    if (!action || !available || page.retiring || page.filterEdits->running()) return;
    Ui::TextExportDestination destination; // 仅借用共享保存路径选择器，不调用文本写入器。
    const auto name = L"file-artifact-" + std::to_wstring(file.ordinal) + (action == 2 ? L".xor" : L".bin");
    std::wstring error; // 取消与失败保留各自状态，不写入空文件。
    const auto choice = Ui::ChooseTextExportDestination(hwnd, name.c_str(), L"导出本采样文件归档",
        L"归档字节\0*.bin;*.xor\0所有文件\0*.*\0", action == 2 ? L"xor" : L"bin", destination, &error);
    if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected) return;
    if (choice != Ui::SaveTextFileResult::Saved)
    {
        if (choice == Ui::SaveTextFileResult::Failed) page.requestStatus = error;
        UpdateStatus(page);
        return;
    }
    if (page.retiring || page.filterEdits->running()) return;
    const std::wstring path(destination.path.data()); // 冻结保存目标，后台不持有任何控件句柄。
    page.requestStatus = L"正在从已归档文件证据导出…";
    UpdateStatus(page);
    page.filterEdits->request([sample, file, path, xorEncoded = action == 2] {
        return ExportArchivedFile(sample, file, path, xorEncoded);
    }, [&page](std::uint64_t, std::optional<std::wstring>&& result, std::exception_ptr exception) {
        page.requestStatus = exception || !result ? L"文件归档导出失败。" : *result;
        UpdateStatus(page);
    });
}

LRESULT CALLBACK PageProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* page = reinterpret_cast<Page*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        page = new Page{};
        page->hwnd = hwnd;
        const auto* workspace = static_cast<const std::shared_ptr<BehaviorAnalysisWorkspace>*>(
            reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        if (workspace) page->workspace = *workspace;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
    }
    if (!page) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE: {
        page->task = std::make_unique<Ui::AsyncSnapshotTask<LoadResult>>(hwnd, kComplete);
        page->filterEdits = std::make_unique<Ui::AsyncSnapshotTask<std::wstring>>(hwnd, kFilterEditComplete);
        page->eventRowsTask = std::make_unique<Ui::AsyncSnapshotTask<LiveEventPresentation>>(hwnd, kEventRowsComplete);
        if (!CreateControls(*page)) return -1;
        if (page->workspace && page->workspace->controlPort) {
            page->targetSource = std::make_shared<LightNativeControlSource>();
            page->targetSource->readExecution = [page] {
                auto snapshot = page->live.ReadApiExecution();
                if (!DisplayedApiSession(*page) || (!page->liveView && page->currentApiView != page->live.Generation()))
                {
                    snapshot.active = false;
                    snapshot.entries.clear(); // 非当前采样不授予活owner资格；原导航返回同采样后重新取得完整entry。
                }
                return snapshot;
            };
            page->targetSource->hasCaptureOwner = [page](DWORD pid, std::uint64_t creation) {
                const auto snapshot = page->live.ReadApiExecution(); // 原active/retained控制器；不借用可执行entry判断清退占用。
                const auto member = snapshot.resultSource ? snapshot.resultSource->ReadMemberState(pid, creation) : std::nullopt;
                if (member && (member->active || member->tracking || !member->clean || member->cleanupPending)) return true;
                if (snapshot.resultSource) {
                    const auto targets = snapshot.resultSource->ReadTargets(); // 原显式目标准入/清退账，尚未发布执行成员时也保留。
                    if (std::any_of(targets.begin(), targets.end(), [&](const auto& target) {
                        return target.target.pid == pid && target.target.processCreation == creation &&
                            (target.active || !target.cleanupComplete);
                    })) return true;
                }
                const auto current = page->live.ReadStatus(); // root入口责任独立于已发布成员/条目。
                return current.capture.pid == pid && current.capture.creationFileTime == creation && current.api &&
                    current.api->transferControlAvailable && (current.active || current.cleanupPending ||
                        current.api->cleanupUnconfirmed || current.api->cleanupInProgress || !current.api->cleanupComplete ||
                        current.api->launchCleanupComplete == false);
            };
            page->targetSource->returnToCapture = [page](const std::string& projectId, const std::string& sampleId) {
                if (page->retiring || page->catalogBusy || !page->workspace) return false;
                page->liveStatus = page->live.ReadStatus();
                if (!HasCurrentApiSession(*page) || page->liveStatus.capture.projectId != projectId ||
                    page->liveStatus.capture.sampleId != sampleId) return false; // 不把旧恢复动作改投下一轮采样。
                const HWND analysis = Ui::WorkspaceHostPage(page->workspace->host, 2, true);
                if (!analysis || !Ui::ActivateWorkspaceHostTab(analysis, 1) ||
                    !Ui::ActivateWorkspaceHostTab(page->workspace->host, 2)) return false;
                ReplayLiveApi(*page); // 与原“返回当前/最近采样”按钮共用导航和单个读取槽，断点页保持原对象与草稿。
                return true;
            };
            page->targetSource->submitExecution = [page](Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionRequest& request) {
                return DisplayedApiSession(*page) && (page->liveView || page->currentApiView == page->live.Generation()) &&
                    page->live.SubmitApiExecution(request);
            };
            page->targetSource->acceptsSession = [page](const LightNativeControlState& state) {
                if (page->retiring) return false;
                if (page->liveView) return true; // 明确的实时页仍交原调试页再次冻结停点。
                const auto* archive = DisplayedArchive(*page); // 当前正在显示的不可变归档归属。
                return archive && archive->sample && !state.sampleId.empty() && !state.projectDirectory.empty() &&
                    archive->sample->sampleId == state.sampleId && archive->sample->projectId == state.projectId &&
                    _wcsicmp(std::filesystem::path(archive->sample->manifestPath).parent_path().lexically_normal().c_str(),
                        std::filesystem::path(state.projectDirectory).lexically_normal().c_str()) == 0;
            };
            page->targetSource->submit = [page](LightNativeControlAction action) {
                if (action == LightNativeControlAction::AddTarget) OpenTargetPopup(*page);
                else if (action == LightNativeControlAction::PauseThread) SubmitSelectedThread(*page, true);
                else if (action == LightNativeControlAction::ResumeThread) SubmitSelectedThread(*page, false);
            };
            page->workspace->controlPort->BindTargets(page->targetSource);
            UpdateLiveControls(*page);
        }
        const auto store = Monitor::ApiMonitorLightFilters(); // 历史回放也读取原配置，不依赖先打开筛选页或开始采集。
        page->filterEdits->request([store] {
            store->Load(); // 配置磁盘访问复用已有单个后台槽。
            const auto snapshot = store->Read();
            return snapshot->valid ? std::wstring{} : snapshot->diagnostic;
        }, [page](std::uint64_t, std::optional<std::wstring>&& result, std::exception_ptr error) {
            if (error || !result || !result->empty()) {
                page->requestStatus = L"API筛选配置读取失败，请打开筛选器重新载入或导入有效配置。";
            }
            ApplyFilter(*page);
        });
        return 0;
    }
    case kEventRowsComplete:
        page->eventRowsTask->consume(hwnd, wp, lp);
        return 0;
    case kEventIconComplete:
        if (page->eventIcons && !page->eventIcons->consume(wp).empty())
        {
            ::InvalidateRect(page->list.hwnd(), nullptr, FALSE);
        }
        return 0;
    case kFilterEditComplete:
        page->filterEdits->consume(hwnd, wp, lp);
        UpdateLiveControls(*page); // 原槽空闲后恢复开始/追加和刷新入口。
        return 0;
    case Monitor::kMonitorFiltersChangedMessage:
        if (page->status && !page->applyingProjection &&
            (page->apiPostRevision != Monitor::ApiMonitorLightFilters()->Read()->revision ||
                page->trafficPostRevision != Network::SharedTrafficFilterSettings()->revision ||
                page->etwPostRevision != Monitor::SharedMonitorEtwFilterRevision())) ApplyFilter(*page);
        return 0;
    case WM_SIZE:
        Layout(*page);
        if (page->evidenceDropdown &&
            !::SendMessageW(page->evidenceDropdown->control, CB_GETDROPPEDSTATE, 0, 0)) CancelEvidenceDropdown(*page);
        return 0;
    case WM_SETFOCUS:
        if (page->status && !page->applyingProjection) ApplyFilter(*page); // 返回已保留页面时应用其它入口的新活动规则。
        break;
    case WM_PAINT: {
        PAINTSTRUCT ps{};
        const HDC dc = ::BeginPaint(hwnd, &ps);
        ::FillRect(dc, &ps.rcPaint, Ui::AppTheme().windowBrush());
        ::EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_PRINTCLIENT: {
        RECT client{};
        ::GetClientRect(hwnd, &client);
        // 与普通WM_PAINT使用同一不透明页底，不依赖调用者预填背景。
        ::FillRect(reinterpret_cast<HDC>(wp), &client, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_ERASEBKGND: return 1;
    case WM_DRAWITEM:
        if (wp == kCreateProject || wp == kReplaySample || wp == kLiveStart || wp == kMonitorFilters) {
            Ui::DrawThemedButton(*reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
            return TRUE;
        }
        break;
    case WM_CTLCOLOREDIT:
        if (const auto child = reinterpret_cast<HWND>(lp); child == page->livePid || child == page->liveProvider ||
            child == page->apiPid || child == page->apiSession || child == page->apiCreation) {
            auto& theme = Ui::AppTheme();
            const auto dc = reinterpret_cast<HDC>(wp);
            ::SetTextColor(dc, theme.textColor);
            ::SetBkColor(dc, theme.panelColor);
            return reinterpret_cast<LRESULT>(theme.panelBrush());
        }
        break;
    case WM_CTLCOLORSTATIC: {
        const auto child = reinterpret_cast<HWND>(lp);
        auto& theme = Ui::AppTheme();
        const auto dc = reinterpret_cast<HDC>(wp);
        if (child == page->details || child == page->status || child == page->apiPath || child == page->apiExecutable) {
            ::SetTextColor(dc, theme.textColor);
            ::SetBkColor(dc, theme.panelColor);
            return reinterpret_cast<LRESULT>(theme.panelBrush());
        }
        if (child == page->projection) return Ui::PaintLabelBackground(dc, child, theme.panelBrush(), theme.textColor);
        if (const LRESULT brush = Ui::PaintLabelBackground(dc, child, theme.windowBrush(), theme.textColor)) return brush;
        break;
    }
    case WM_CONTEXTMENU: {
        if (reinterpret_cast<HWND>(wp) == page->transferTree.hwnd())
        {
            FileContextMenu(*page, {GET_X_LPARAM(lp), GET_Y_LPARAM(lp)});
            return 0;
        }
        if (reinterpret_cast<HWND>(wp) != page->list.hwnd()) break;
        POINT point{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)}; // 鼠标按真实单元格，键盘按当前选择。
        const bool keyboard = point.x == -1 && point.y == -1;
        LVHITTESTINFO hit{}; // 命中后立即冻结原行和物理证据身份。
        if (keyboard) {
            hit.iItem = ListView_GetNextItem(page->list.hwnd(), -1, LVNI_SELECTED);
            RECT bounds{};
            if (hit.iItem < 0 || !ListView_GetItemRect(page->list.hwnd(), hit.iItem, &bounds, LVIR_BOUNDS)) return 0;
            point = {bounds.left + Scale(8), bounds.top + Scale(8)};
            ::ClientToScreen(page->list.hwnd(), &point);
        } else {
            hit.pt = point;
            ::ScreenToClient(page->list.hwnd(), &hit.pt);
            ListView_SubItemHitTest(page->list.hwnd(), &hit);
        }
        const auto* evidence = DisplayedEvidence(*page);
        if (!evidence || hit.iItem < 0 || static_cast<std::size_t>(hit.iItem) >= page->list.visibleIndexes().size()) return 0;
        const auto displayIndex = page->list.visibleIndexes()[static_cast<std::size_t>(hit.iItem)];
        const auto index = EventRecordIndex(*page, displayIndex);
        if (!index) return 0;
        const auto record = evidence->rows[*index]; // 菜单消息循环期间新回放仍可发布，不借用其内存。
        const auto row = page->list.rows()[displayIndex];
        auto details = FrozenMonitorEventDetails(*page, record); // 菜单打开前固定，不读取菜单返回后的同号行。
        if (IsMonitorSemanticRow(row) && hit.iSubItem >= 5) hit.iSubItem = 5; // 跨列语义的单元格复制使用完整正文。
        const auto networkSample = NetworkExportSample(*page); // 菜单循环前冻结结果归属，不借用之后目录选择。
        const auto expected = reinterpret_cast<LONG_PTR>(page);
        const auto action = ShowMonitorEventMenu(hwnd, point, record, row, hit.iSubItem,
            !page->retiring && !page->filterEdits->running(),
            networkSample.has_value() && !page->retiring && !page->filterEdits->running());
        if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected) return 0;
        if (action == MonitorEventAction::Details)
        {
            if (!ShowMonitorEventDetails(hwnd, L"事件详细信息 · " + RawLocation(record), std::move(details)))
            {
                page->requestStatus = L"创建事件详情失败，原结果保留；可重新打开菜单重试。";
                UpdateStatus(*page);
            }
            return 0;
        }
        if (action == MonitorEventAction::None || page->retiring || page->filterEdits->running()) return 0;
        if (action == MonitorEventAction::ExportNetworkPcap || action == MonitorEventAction::ExportNetworkJsonLines)
        {
            if (networkSample)
            {
                ExportNetworkRecord(*page, *networkSample, record, action == MonitorEventAction::ExportNetworkPcap);
            }
            return 0; // 导出动作不落入原API规则编辑分派。
        }
        if (record.etw && (action == MonitorEventAction::HideEtwProvider || action == MonitorEventAction::HideEtwEvent)) {
            const auto provider = L"{" + std::wstring(record.etw->providerId.begin(), record.etw->providerId.end()) + L"}";
            if (Monitor::ExcludeSharedMonitorEtwEvent(provider,
                action == MonitorEventAction::HideEtwProvider ? -1 : record.etw->eventId)) {
                ApplyFilter(*page); // 只重做Post显示，不改变本轮Pre和原始归档。
            }
            return 0;
        }
        const auto store = Monitor::ApiMonitorLightFilters(); // 与独立API页同一版本、同一原文件。
        page->filterEdits->request([store, record, action] {
            store->Load(); // 首次目录尚未打开时也读取原cfg，不在UI线程访问磁盘。
            const auto snapshot = store->Read();
            auto rules = snapshot->rules;
            const bool pre = action == MonitorEventAction::RejectFunction || action == MonitorEventAction::RejectModule;
            const bool module = action == MonitorEventAction::HideModule || action == MonitorEventAction::RejectModule;
            Monitor::EditLightApiFilterRule(rules, record.apiModule, module ? L"" : record.apiName, pre, true);
            return store->Save(std::move(rules), snapshot->revision);
        }, [page](std::uint64_t, std::optional<std::wstring>&& result, std::exception_ptr error) {
            page->requestStatus = error || !result ? L"筛选规则保存失败，原结果保留；可重新打开菜单重试。" :
                result->empty() ? L"规则已保存；后置仅隐藏显示，前置用于下一轮采集。" : *result;
            ApplyFilter(*page);
        });
        return 0;
    }
    case WM_COMMAND:
        if (HIWORD(wp) == BN_CLICKED && LOWORD(wp) == kRelationshipFit)
        {
            page->relationshipCanvas.Fit();
            return 0;
        }
        if (HIWORD(wp) == BN_CLICKED && LOWORD(wp) == kRelationshipActualSize)
        {
            page->relationshipCanvas.ActualSize();
            return 0;
        }
        if (LOWORD(wp) >= kStartPe && LOWORD(wp) <= kStartThread && HIWORD(wp) == BN_CLICKED && !page->preparingTarget)
        {
            constexpr std::array<int, 5> sources{3, 2, 4, 5, 6}; // 五个单选映射原来源，不复用隐藏JSONL/合作入口。
            const auto selected = static_cast<std::size_t>(LOWORD(wp) - kStartPe);
            for (std::size_t index = 0; index < page->startModes.size(); ++index)
                ::SendMessageW(page->startModes[index], BM_SETCHECK, index == selected ? BST_CHECKED : BST_UNCHECKED, 0);
            ::SendMessageW(page->apiSource, CB_SETCURSEL, sources[selected], 0);
            UpdateLiveMode(*page);
            UpdateLiveControls(*page);
            Layout(*page);
            if (sources[selected] == 2 || sources[selected] == 5)
            {
                FilterProcessChoices(*page);
                RefreshProcessChoices(*page);
            }
            return 0;
        }
        if (LOWORD(wp) == kApiPid && HIWORD(wp) == CBN_EDITCHANGE)
        {
            if (page->updatingProcessChoices) return 0;
            page->processIdentity.reset(); // 用户手改文本即撤销原选择；纯PID在明确提交后后台重新解析。
            FilterProcessChoices(*page);
            return 0;
        }
        if (LOWORD(wp) == kApiPid && HIWORD(wp) == CBN_SELCHANGE && !page->updatingProcessChoices)
        {
            const auto selected = ::SendMessageW(page->apiPid, CB_GETCURSEL, 0, 0);
            const auto item = selected == CB_ERR ? CB_ERR : ::SendMessageW(page->apiPid, CB_GETITEMDATA, selected, 0);
            page->processIdentity.reset();
            if (item != CB_ERR && static_cast<std::size_t>(item) < page->processChoices.size())
            {
                const auto& row = page->processChoices[static_cast<std::size_t>(item)];
                page->processIdentity = Ksword::BehaviorAnalysis::ApiTargetIdentity{row.processId, row.creationTime100ns};
            }
            return 0;
        }
        if ((LOWORD(wp) == kPrepareExecutionAddress || LOWORD(wp) == kPrepareExecutionRange) &&
            HIWORD(wp) == BN_CLICKED && !page->retiring && !page->liveView)
        {
            const auto* history = page->transferTree.History(); // 点击时冻结当前树来源，不使用残留旧详情。
            const auto* candidate = page->transferTree.Execution(); // 一致性候选和独立历史共用同一转换。
            const auto* source = history ? &history->sourceDocument : candidate ? &candidate->sourceDocument : nullptr;
            const auto draft = source ? Ksword::Evidence::PrepareNativeExecutionSiteDraft(*source,
                LOWORD(wp) == kPrepareExecutionRange) : std::nullopt;
            bool prepared = false;
            if (draft && page->workspace)
            {
                const HWND pane = Ui::WorkspaceHostPage(page->workspace->host, 3, true);
                prepared = PrepareDataWatchEvidenceDraft(ProjectBreakpointEditor(pane), *draft);
                if (prepared) Ui::ActivateWorkspaceHostTab(page->workspace->host, 3);
            }
            if (draft && !prepared)
            {
                page->requestStatus = L"断点编辑未接收草稿：请核对当前会话或取消的替换操作。";
                UpdateStatus(*page);
            }
            return 0;
        }
        if (HIWORD(wp) == BN_CLICKED && !page->retiring) {
            switch (LOWORD(wp)) {
            case kNetworkExportPcap:
            case kNetworkExportJson:
            {
                const auto sample = NetworkExportSample(*page); // 点击时冻结实际详情对应的原采样。
                const auto* record = !page->selectedFile && !page->selectedExecution && !page->selectedNativeHistory ?
                    SelectedRecord(*page) : nullptr; // 保留窗口外原行的精确坐标。
                if (sample && record)
                {
                    ExportNetworkRecord(*page, *sample, *record, LOWORD(wp) == kNetworkExportPcap);
                }
                return 0;
            }
            case kMemoryPayload:
                if (const auto sample = PayloadSample(*page)) {
                    if (!ShowArchivedMemoryPayloadWindow(hwnd, *sample)) {
                        page->requestStatus = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE ?
                            L"无法打开内存载荷工具；原采样结果保留。" : L"Could not open the memory payload tool; sample results retained.";
                        UpdateStatus(*page);
                    }
                }
                return 0;
            case kMonitorFilters:
                Monitor::ShowMonitorFilterWindow(hwnd);
                return 0;
            case kSwitchView:
                if (!page->catalogBusy) {
                    if (page->liveView && ApiMode(*page) && HasCurrentApiSession(*page)) ReplayLiveApi(*page);
                    else ToggleView(*page);
                }
                return 0;
            case kLiveApi:
                if (page->liveView && !page->liveStatus.active) {
                    page->liveInputError.clear();
                    page->selected = ApiMode(*page) ? std::nullopt : page->liveSelection;
                    UpdateLiveMode(*page);
                    Layout(*page);
                    PresentResults(*page);
                    RefreshLive(*page);
                }
                return 0;
            case kApiBrowse:
                if (page->liveView && ApiMode(*page) && !LiveApiMode(*page) && !page->liveStatus.active) BrowseApi(*page);
                return 0;
            case kApiExecutableBrowse:
                if ((page->liveView || page->targetPopup) && ApiMode(*page) && LaunchApiMode(*page) && !page->preparingTarget) BrowseApi(*page);
                return 0;
            case kProcessRefresh:
                RefreshProcessChoices(*page);
                return 0;
            case kApiArguments:
                UpdateLiveControls(*page);
                return 0;
            case kLiveStart: StartLive(*page); return 0;
            case kLivePauseAll:
            case kLiveResumeTransfer:
                if (DisplayedApiSession(*page) && page->liveStatus.api && !page->liveStopRequested)
                {
                    page->live.SetApiTransferPaused(LOWORD(wp) == kLivePauseAll);
                    RefreshLive(*page); // 即时展示已发布意图，生效及Held仍等待原worker回执。
                }
                return 0;
            case kLiveStop:
                if (page->retiring) return 0;
                {
                    const auto current = page->live.ReadStatus(); // 点击核对原请求生命周期，不以历史sample取得或阻止清退资格。
                    if ((!current.active && !current.cleanupPending) || (page->liveStopRequested && !current.cleanupPending)) return 0;
                }
                page->liveStopRequested = true;
                page->live.Stop();
                RefreshLive(*page);
                return 0;
            case kLiveFollow:
                if (ApiMode(*page) || (!page->liveView && page->liveStatus.api)) { ReplayLiveApi(*page); return 0; }
                SetLiveFollow(*page, !page->followLive);
                RefreshLive(*page);
                return 0;
            }
        }
        if (LOWORD(wp) == kApiSource && page->liveView && !page->retiring && !page->liveStatus.active &&
            (HIWORD(wp) == CBN_CLOSEUP || (HIWORD(wp) == CBN_SELCHANGE && !::SendMessageW(page->apiSource, CB_GETDROPPEDSTATE, 0, 0)))) {
            page->liveInputError.clear();
            UpdateLiveMode(*page);
            UpdateLiveControls(*page); // 来源切换即同步网络选择资格，JSONL禁用且不重置草稿。
            Layout(*page);
            UpdateStatus(*page);
        }
        if (LOWORD(wp) == kCreateProject && HIWORD(wp) == BN_CLICKED && !page->retiring && !page->catalogBusy) BrowseNewProject(*page);
        if (LOWORD(wp) == kOpen && HIWORD(wp) == BN_CLICKED && !page->retiring && !page->catalogBusy) Browse(*page);
        if (LOWORD(wp) == kRetry && HIWORD(wp) == BN_CLICKED) {
            if (!page->requestedSample && IsProjectReplayManifest(page->requestPath)) OpenCatalog(*page, page->requestPath);
            else Open(*page, page->requestPath, page->requestedSample, false, page->requestedWindows);
        }
        if ((LOWORD(wp) == kPreviousWindow || LOWORD(wp) == kNextWindow || LOWORD(wp) == kLatestWindow) &&
            HIWORD(wp) == BN_CLICKED) {
            NavigateWindow(*page, LOWORD(wp));
            return 0;
        }
        if (LOWORD(wp) == kSampleChoice && (HIWORD(wp) == CBN_SELCHANGE || HIWORD(wp) == CBN_CLOSEUP)) {
            PreviewSelectedSample(*page);
        }
        if (LOWORD(wp) == kEvidenceFamily || LOWORD(wp) == kEvidenceRecord) {
            const auto combo = reinterpret_cast<HWND>(lp);
            const auto notice = HIWORD(wp);
            const bool tracking = page->evidenceDropdown && page->evidenceDropdown->control == combo;
            if (notice == CBN_DROPDOWN && !page->applyingProjection && !page->retiring) {
                page->evidenceDropdown = EvidenceDropdown{combo, ::SendMessageW(combo, CB_GETCURSEL, 0, 0)};
            }
            if (notice == CBN_SELENDCANCEL && tracking) page->evidenceDropdown->canceled = true;
            const bool closing = notice == CBN_CLOSEUP && tracking;
            const bool canCommit = !page->applyingProjection && !page->retiring;
            if (closing && (page->evidenceDropdown->canceled || !canCommit)) {
                RestoreEvidenceDropdownSelection(*page);
            } else if (canCommit && (closing || (notice == CBN_SELCHANGE && !tracking &&
                !::SendMessageW(combo, CB_GETDROPPEDSTATE, 0, 0)))) {
                if (closing) page->evidenceDropdown.reset();
                if (LOWORD(wp) == kEvidenceFamily) SetEvidenceFamilyChoice(*page);
                else if (const auto* archive = BrowsableArchive(*page)) SetEvidenceRecordChoice(*page, *archive);
            }
            if (notice == CBN_CLOSEUP) ResumeArchiveRead(*page);
            return 0;
        }
        if (LOWORD(wp) == kLocateEvidence && HIWORD(wp) == BN_CLICKED) LocateEvidence(*page);
        if (LOWORD(wp) == kReplaySample && HIWORD(wp) == BN_CLICKED) ReplaySelectedSample(*page);
        if (LOWORD(wp) == kCancelChoice && HIWORD(wp) == BN_CLICKED && !page->catalogBusy) {
            ::SendMessageW(page->sampleChoice, CB_SETCURSEL, static_cast<WPARAM>(-1), 0);
            ResetSamplePreview(*page);
            UpdateProjectControls(*page);
            page->requestStatus = L"已取消选择采样。";
            UpdateStatus(*page);
        }
        if ((LOWORD(wp) == kEtwOnly || LOWORD(wp) == kApiOnly || LOWORD(wp) == kNetworkOnly) && HIWORD(wp) == BN_CLICKED) {
            ApplyFilter(*page);
        }
        if (LOWORD(wp) == kFilter && HIWORD(wp) == EN_CHANGE && page->status && !page->applyingProjection) ApplyFilter(*page);
        return 0;
    case WM_NOTIFY: {
        const auto& notice = *reinterpret_cast<const NMHDR*>(lp);
        if (notice.idFrom == kTransferCandidates) {
            if (notice.code == TVN_SELCHANGEDW)
            {
                page->relationshipCanvas.SelectionChanged(); // 选择由原树拥有，画布只更新同一节点强调。
                if (!page->applyingProjection)
                {
                    QuerySelectedThread(*page); // 仅明确选择请求核验，程序恢复原树选择不查询或重新绑定owner。
                    UpdateLiveControls(*page);
                }
                const auto* history = page->transferTree.History(); // 新旧树切换也立即清除原草稿动作资格。
                const auto* candidate = page->transferTree.Execution();
                const auto* source = history ? &history->sourceDocument : candidate ? &candidate->sourceDocument : nullptr;
                ::EnableWindow(page->prepareExecutionAddress, !page->retiring && source &&
                    Ksword::Evidence::PrepareNativeExecutionSiteDraft(*source, false).has_value());
                ::EnableWindow(page->prepareExecutionRange, !page->retiring && source &&
                    Ksword::Evidence::PrepareNativeExecutionSiteDraft(*source, true).has_value());
            }
            if (notice.code == TVN_SELCHANGEDW && !page->applyingProjection &&
                (SelectedBehaviorRecord(*page) || page->transferTree.Activate() || page->transferTree.File() ||
                    page->transferTree.Execution() || page->transferTree.History()))
            {
                LocateTransferCandidate(*page, false); // 行为和原生叶随选择更新只读详情，不发起 I/O。
            }
            if (notice.code == NM_DBLCLK || (notice.code == TVN_KEYDOWN &&
                reinterpret_cast<const NMTVKEYDOWN*>(lp)->wVKey == VK_RETURN)) {
                if (SelectedBehaviorRecord(*page) || page->transferTree.Activate() || page->transferTree.File() ||
                    page->transferTree.Execution() || page->transferTree.History()) {
                    LocateTransferCandidate(*page, true);
                } else if (notice.code == TVN_KEYDOWN) {
                    const auto node = TreeView_GetSelection(page->transferTree.hwnd()); // Enter 只切换分组展开。
                    TreeView_Expand(page->transferTree.hwnd(), node, TVE_TOGGLE);
                }
                return 0;
            }
        }
        LRESULT result = 0;
        if (DrawMonitorEventRow(*page, notice, result)) return result;
        if (page->list.handleNotify(notice, result)) return result;
        if (notice.idFrom == kRecords && (notice.code == NM_DBLCLK || (notice.code == LVN_KEYDOWN &&
            reinterpret_cast<const NMLVKEYDOWN*>(lp)->wVKey == VK_RETURN)))
        {
            const auto position = notice.code == NM_DBLCLK ? reinterpret_cast<const NMITEMACTIVATE*>(lp)->iItem :
                ListView_GetNextItem(page->list.hwnd(), -1, LVNI_SELECTED); // 双击空白不误开旧选择，Enter只处理当前选择。
            if (position >= 0 && static_cast<std::size_t>(position) < page->list.visibleIndexes().size())
            {
                const auto index = EventRecordIndex(*page, page->list.visibleIndexes()[static_cast<std::size_t>(position)]);
                if (index)
                {
                    const auto record = DisplayedEvidence(*page)->rows[*index];
                    ShowMonitorEventDetails(hwnd, L"事件详细信息 · " + RawLocation(record), FrozenMonitorEventDetails(*page, record));
                }
            }
            return 0;
        }
        if (notice.idFrom == kRecords && notice.code == LVN_ITEMCHANGED && !page->applyingProjection) {
            const auto& item = *reinterpret_cast<const NMLISTVIEW*>(lp);
            if ((item.uChanged & LVIF_STATE) && (item.uNewState & LVIS_SELECTED) && item.iItem >= 0 &&
                static_cast<std::size_t>(item.iItem) < page->list.visibleIndexes().size()) {
                const auto displayIndex = page->list.visibleIndexes()[static_cast<std::size_t>(item.iItem)];
                if (const auto index = EventRecordIndex(*page, displayIndex)) SelectRecord(*page, *index);
            }
        }
        break;
    }
    case WM_TIMER:
        if (wp == kLiveDisplayTimer) {
            if (page->apiPostRevision != Monitor::ApiMonitorLightFilters()->Read()->revision ||
                page->trafficPostRevision != Network::SharedTrafficFilterSettings()->revision ||
                page->etwPostRevision != Monitor::SharedMonitorEtwFilterRevision()) ApplyFilter(*page);
            RefreshLive(*page);
            return 0;
        }
        break;
    case WM_SHOWWINDOW:
        NotifyLightNativeToolbarPage(hwnd, wp != 0); // 只同步浮栏显隐，不改变采集与归档生命周期。
        if (!wp && page->evidenceDropdown) CancelEvidenceDropdown(*page);
        else ResumeArchiveRead(*page);
        if (wp && page->status)
        {
            ApplyFilter(*page);
            RefreshBehaviorLanguage(*page);
            RefreshLive(*page);
        }
        break;
    case WM_SETTINGCHANGE:
        if (page->status)
        {
            RefreshBehaviorLanguage(*page);
        }
        break;
    case Ui::kBeginNativeRetirementMessage:
        page->retiring = true;
        CloseTargetPopup(*page);
        CloseObjectDump(*page);
        if (page->readCanceled) page->readCanceled->store(true, std::memory_order_release);
        CancelEvidenceDropdown(*page);
        page->liveStopRequested = true;
        page->live.BeginRetirement();
        if (page->liveStatus.active) RefreshLive(*page);
        return Monitor::NotifyMonitorFilterWindow(hwnd, message) || !page->live.Ready() || page->filterEdits->running() ? 1 : 0;
    case Ui::kPollNativeRetirementMessage:
        return Monitor::NotifyMonitorFilterWindow(hwnd, message) || !page->live.Ready() || page->filterEdits->running() ? 1 : 0;
    case Ui::kCancelNativeRetirementMessage:
        page->retiring = false;
        Monitor::NotifyMonitorFilterWindow(hwnd, message);
        page->live.CancelRetirement();
        if (page->status) RefreshLive(*page);
        return 0;
    case kComplete:
        if (::IsWindowVisible(page->evidenceFamily) &&
            (::SendMessageW(page->evidenceFamily, CB_GETDROPPEDSTATE, 0, 0) ||
                ::SendMessageW(page->evidenceRecord, CB_GETDROPPEDSTATE, 0, 0))) {
            // 完成值仍由单个异步槽持有，旧归档与展开的关系行保持一致。
            if (!page->deferredRead || page->deferredRead->first <= wp) page->deferredRead.emplace(wp, lp);
            return 0;
        }
        page->task->consume(hwnd, wp, lp);
        UpdateStatus(*page); // 完成槽已释放后立即恢复翻页资格。
        RefreshCommittedApiPrefix(*page);
        RefreshProjectAfterScan(*page);
        return 0;
    case WM_DESTROY:
        CloseTargetPopup(*page);
        CloseObjectDump(*page);
        if (page->targetSource) {
            page->targetSource->submit = {};
            page->targetSource->readExecution = {};
            page->targetSource->hasCaptureOwner = {};
            page->targetSource->returnToCapture = {};
            page->targetSource->submitExecution = {};
            page->targetSource->acceptsSession = {}; // 销毁前撤回捕获page的选择核验回调。
        }
        if (page->workspace && page->workspace->controlPort) page->workspace->controlPort->UnbindTargets(page->targetSource);
        return 0;
    case WM_NCDESTROY:
        Monitor::DestroyMonitorFilterWindow(hwnd);
        ::KillTimer(hwnd, kLiveDisplayTimer);
        page->live.BeginRetirement();
        if (page->readCanceled) page->readCanceled->store(true, std::memory_order_release);
        page->task.reset();
        page->filterEdits.reset();
        page->eventRowsTask.reset();
        page->eventIcons.reset(); // 先撤销异步结果投递，再释放本页拥有的图像列表。
        if (page->eventImages) ImageList_Destroy(page->eventImages);
        if (page->snapshot) Ui::RetireBackgroundValue(page->snapshot);
        if (page->samplePreview) Ui::RetireBackgroundValue(page->samplePreview);
        if (page->workspace && page->workspace->analysis == hwnd) page->workspace->analysis = nullptr;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete page;
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

} // namespace

HWND CreateBehaviorAnalysisExecutionWorkspace(HWND parent, const RECT& bounds) {
    return CreateBehaviorAnalysisControlWorkspace(parent, bounds);
}

void ChooseBehaviorAnalysisProject(HWND analysis, bool create) {
    ::SendMessageW(analysis, WM_COMMAND, MAKEWPARAM(create ? kCreateProject : kOpen, BN_CLICKED), 0);
}

void ReplayBehaviorAnalysisProjectSample(HWND analysis, const ProjectReplayRequest& request) {
    auto* page = reinterpret_cast<Page*>(::GetWindowLongPtrW(analysis, GWLP_USERDATA));
    if (!page || page->retiring || page->catalogBusy) return;
    if (page->liveView) ToggleView(*page, false);
    Open(*page, request.manifestPath, request);
}

void PrepareBehaviorAnalysisCapture(HWND analysis) {
    auto* page = reinterpret_cast<Page*>(::GetWindowLongPtrW(analysis, GWLP_USERDATA));
    if (!page || page->retiring || page->catalogBusy) return;
    if (!page->liveView) ToggleView(*page);
    else {
        ++page->navigationRevision;
        page->showNewApiSample = false; // 用户再次明确进入设置，同样撤销尚未发布的自动导航。
        page->currentApiView.reset();
    }
}

HWND CreateBehaviorAnalysisPage(HWND parent, const RECT& bounds, std::shared_ptr<BehaviorAnalysisWorkspace> workspace) {
    const auto instance = reinterpret_cast<HINSTANCE>(::GetWindowLongPtrW(parent, GWLP_HINSTANCE));
    WNDCLASSW cls{};
    cls.hInstance = instance;
    cls.lpfnWndProc = PageProc;
    cls.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    cls.lpszClassName = kPageClass;
    if (!::RegisterClassW(&cls) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kPageClass, L"BehaviorAnalysis", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top, parent, nullptr, instance, &workspace);
}

} // namespace Ksword::Features::BehaviorAnalysis
