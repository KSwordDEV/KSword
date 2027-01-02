#pragma once

#include "ApiTransferControl.h" // 原准入接口先加载Winsock2，避免范围头的Windows.h引入旧版winsock.h。
#include "ProjectRawEvidence.h"
#include "ProjectDocument.h"
#include "NetworkTrafficCapture.h"
#include "../Rules/BehaviorPresets.h"
#include "../Detection/ApiTransferChain.h"
#include "../../../shared/ApiMonitorCapture.h"
#include "../../../shared/ApiMonitorPlatform.h"
#include "../../../shared/usermode/backend/monitor/PassiveEtwSource.h"
#include <memory>
#include <map>
#include <filesystem>
#include <stdexcept>

namespace Ksword::BehaviorAnalysis {

struct ProjectApiCheckpoint;
struct CooperativeApiRetainedSources; // 延长本次原来源寿命，不创建替代采集或调试owner。
enum class ApiCaptureMode { CooperativeResident, ExplicitAttachment };

// 仅四项Raw观察配置及既有capture_call_stack；在调用端冻结，不接受身份/行为改写键。
using ApiRawCaptureOptions = std::map<std::wstring, std::wstring>;
// 原配置边界内联，既有差额可直接验证，无需链接整套采集worker或新工程。
inline ApiRawCaptureOptions FreezeApiRawCaptureOptions(const ApiRawCaptureOptions& options)
{
    for (const auto& [key, value] : options)
    {
        const bool boolean = key == L"enable_raw_fallback" || key == L"raw_use_default_denylist" ||
            key == L"capture_call_stack";
        if ((!boolean && key != L"raw_modules" && key != L"raw_denylist") ||
            value.find_first_of(L"\r\n") != std::wstring::npos ||
            value.find(L'\0') != std::wstring::npos || (boolean && value != L"0" && value != L"1"))
        {
            throw std::invalid_argument("invalid Raw observation option");
        }
    }
    auto frozen = options; // 显式0和空列表均保留，try_emplace仅补缺键。
    // 行为分析默认使用具备参数/返回语义的专用Hook；全导出Raw由调用方显式开启。
    // 不改Agent或普通API Monitor默认，也不覆盖GUI/INI已经冻结的明确选择。
    frozen.try_emplace(L"enable_raw_fallback", L"0");
    frozen.try_emplace(L"raw_use_default_denylist", L"1");
    frozen.try_emplace(L"raw_modules", ks::winapi_monitor::kDefaultRawHookModules);
    frozen.try_emplace(L"raw_denylist", L"");
    frozen.try_emplace(L"capture_call_stack", L"0"); // 沿Agent原缺省false，不隐式启用调用栈。
    return frozen;
}
// 同一原INI版本读取五键，不查找PID会话文件；保原编码/首分组/首键/引号语义及明确读失败。
inline ApiRawCaptureOptions LoadApiRawCaptureOptions(const std::wstring& path)
{
    const auto absolute = std::filesystem::absolute(path).wstring();
    const auto attributes = GetFileAttributesW(absolute.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY))
        throw std::invalid_argument("Raw options file must be an existing INI file");
    return FreezeApiRawCaptureOptions(ks::winapi_monitor::readRawObservationIniOptions(absolute, true));
}

// 原采集worker确认的现场成员，只来自已核验根句柄和handoff真实准入。
struct CooperativeApiLiveTarget {
    std::uint32_t pid = 0; // 操作系统进程号，不取自候选或历史图。
    std::uint64_t creationFileTime = 0; // 同次准入核验的强实例创建时间。
};

// 活控制通知沿原onControlPoll低频发送；调用方不得把本值用于恢复旧轮次。
struct CooperativeApiControlProgress {
    SampleInfo sample; // 当前writer实际创建或绑定的采样身份。
    std::string epoch; // 本次采集独立代次，不借UI当前活动目录。
    std::vector<CooperativeApiLiveTarget> targets; // 累计真实成员，退出后仍保留原实例。
    bool closing = false; // 全链开始清退后不再接纳新的断开动作。
    bool originalSourceStopping = false; // 根API已进入卸钩/排空；启动挂起不能在此后由迟到Continue放行。
};
using CooperativeApiControlPoll = std::function<void(const CooperativeApiControlProgress&)>;

// 描述已授权的合作目标或显式附加实例；不接受 Agent 路径、注入策略或行为修改选项。
struct CooperativeApiRequest {
    DWORD pid = 0; // 与创建时间一起标识目标实例。
    std::uint64_t creationFileTime = 0; // 必须非零，后端不允许退回普通采集入口。
    DWORD durationMs = 3000; // 先等就绪再计时；0 持续到显式停止或目标退出。
    std::string_view title; // 调用期间借用的 UTF-8 采样标题。
    std::string_view revisionId; // 冻结的项目配置修订。
    bool captureAgentEtw = false; // 同采样订阅既有ETW目录及Agent生命周期；字段名兼容现有三端入口。
    ApiCaptureMode mode = ApiCaptureMode::CooperativeResident; // 默认保持合作准入；显式附加由调用端确认授权。
    std::string_view boundSampleId = {}; // 非空时借用原项目写租约与冻结采样；只允许首次写入空的 API 流。
    bool autoTransfer = false; // 采集时冻结调用前自动解析及接管私有执行目标的策略。
    std::optional<NetworkTrafficBackend> networkTraffic; // 有值时由同一writer采集根来源网络；空值不启动抓包。
    std::shared_ptr<ApiTransferControl> transferControl; // 末尾追加以兼容桌面已有聚合调用；空值保持原自动追踪。
    ks::winapi_monitor::CliEventFilter preFilter; // Qt 原配置的前置拒收，只影响普通原包入档，不过滤控制/覆盖包。
    std::function<bool(const ks::network::PacketRecord&)> networkAcceptPacket; // 同采样网络可复用原 wireshark.cfg 规则。
    std::function<bool(const EVENT_RECORD&)> etwAcceptRecord; // 原ETW页面/CLI配置启动冻结的前置规则，不热更新。
    std::optional<ApiTargetRequest> initialTarget; // 根Agent真实Ready后沿同sample原worker纳入明确起点。
    ApiRawCaptureOptions rawOptions; // 四项Raw及capture_call_stack，沿原完整map冻结/递归传递。
    bool holdBreakpointExceptions = false; // 明确auto-transfer策略；创建原owner前冻结，缺省关闭。
    bool captureKernelThreads = false; // 无驱动API发现为默认；显式开启才要求内核通知来源。
    bool captureScreenshots = false; // 保存目标窗口截图；只截目标自己的未遮挡窗口，默认关闭。
};

// 同采样 ETW 的启动、清退及封段回执，独立于 API 管道。
struct CooperativeEtwReceipt {
    ProjectResult setup; // 构造冻结计划及持有目标句柄的结果。
    bool started = false; // ETW 控制器确认启动。
    bool stopped = false; // ETW 控制器确认清退。
    ks::r3::monitor::PassiveEtwStatus source; // 原生状态及源端和队列计数。
    ProjectResult archiveStatus; // ETW 原始段写入及回读结果。
    ProjectResult checkpointStatus; // ETW 覆盖、散列及检查点发布结果。
    ks::cli::behavior_analysis::archive::RawEvidenceReceipt raw; // raw-etw 最近已发布段的刷盘边界。
    std::uint64_t segmentOrdinal = 0; // ETW独立段号，不套用API段号。
    std::uint64_t archivedObservations = 0; // 检查点成功发布的累计观察数。
    std::uint64_t scopeFiltered = 0; // 真实队列中确定越出授权实例/线程窗口的观察。
    std::uint64_t scopeUnknown = 0; // 时间或身份不足的观察，拒绝入档且不冒充来源丢失。
    std::uint64_t scopeIdentityFailures = 0; // 已准入句柄无法冻结身份/寿命时保留的独立缺口。
    Evidence::JsonValue targetScopeSnapshot; // 原worker冻结的授权历史，只供显示和离线核验。
    Evidence::JsonValue published; // 最近已发布ETW段的同源定位文档，不读盘、不借当前列表行号。
    bool finalSegment = false; // 来源停止并排空后才封ETW终段。

    // 当配套ETW仍有未完成责任、缺失观察或来源丢失时返回真；完整封段的零观察区间不单独判失败。
    bool Incomplete() const noexcept;
};

// 已提交原包上的行为命中，段号与匹配值一起保留，不借当前段或当前UI选择补坐标。
struct CooperativeApiBehaviorMatch {
    std::uint64_t segmentOrdinal = 0; // 命中所在的真实API段。
    Rules::ApiPresetMatch match; // 原求值结果及双语行为释义，独立拥有其字符串。
};

// 按段求值的累计回执。失败时保留已完成段的命中及坐标。
struct CooperativeApiRuleReceipt {
    std::shared_ptr<const Rules::ApiPresetDatabase> preparedDatabase; // 同次采样的唯一准备结果；内部读侧借用，不序列化或重新读配置。
    std::string presetSet; // 本次开始时加载的规则版本。
    std::string sourceSha256; // 与冻结规则谓词绑定的实际文件字节摘要，失败时为空。
    std::string configError; // 规则配置失败只影响派生规则结果。
    std::uint64_t matchedRows = 0; // 已求值并命中的分类线索数。
    std::uint64_t latestSegment = 0; // 最近命中所在的段号。
    std::optional<Rules::ApiPresetMatch> latest; // 最近命中的原始坐标及规则解释。
    std::uint64_t behaviorMatches = 0; // 实际具有行为释义的累计命中数，与普通分类命中数分开。
    std::vector<CooperativeApiBehaviorMatch> recentBehaviors; // 最近至多32条行为命中，普通分类不挤掉行为释义。
    bool failed = false; // 规则失败与存储失败独立报告。
    bool evaluationPending = false; // 活采期间只归档；原来源清退后按原段顺序实际求值。
};

// 候选只由已发布检查点内的原包产生；滚动窗口不改变累计计数和旧写入淘汰数。
struct CooperativeApiTransferReceipt {
    std::uint64_t candidateCount = 0; // 同一采样中写入到创建请求的候选累计数。
    std::uint64_t evictedWrites = 0; // 先前写入因链路容量被移出的数量。
    std::vector<Detection::ApiTransferLink> recent; // 最近至多 32 条，保留两端的真实归档坐标。
    std::uint64_t apcCandidateCount = 0; // 写入到APC例程请求的独立累计候选数。
    std::vector<Detection::ApiApcTransferLink> recentApc; // 最近至多32条APC候选，不挤占创建候选窗口。
    std::uint64_t contextCandidateCount = 0; // 写入到请求IP的累计上下文候选数。
    std::vector<Detection::ApiContextTransferLink> recentContext; // 最近32条上下文候选，与APC独立。
    Evidence::JsonValue handoff; // 同一writer发布的接管状态快照，和已归档API候选分开，不表示采集终态。
    std::optional<SampleInfo> handoffSample; // 接管或配套来源活动快照的真实采样身份，不借用UI草稿。
    Evidence::JsonValue networkTraffic; // 原网络会话已发布水位及来源状态；未请求为null，不等API终段才显示。
    Evidence::JsonValue agentEtw; // 原ETW游标已发布水位及独立丢失/清退状态；未请求为null。
    Evidence::JsonValue fileArtifacts; // 同sample raw-file已发布水位/预算/首次失败，图与CLI共用离线读接口。
};

struct CooperativeApiReceipt {
    bool agentPathAvailable = false; // 能否定位控制端同目录的产品 Agent 路径，不表示目标已加载。
    ProjectResult sampleStatus; // 创建采样的项目结果，失败时不启动管道控制器。
    SampleInfo sample; // 已创建采样的实际目录身份。
    ks::winapi_monitor::CaptureResult capture; // 管道、就绪、清退和丢失的独立回执。
    std::uint64_t ordinaryPackets = 0; // 通过管道核验的普通调用数。
    std::uint64_t preFilteredPackets = 0; // 被本轮原 API 前置规则拒收的普通包，独立于来源丢失。
    std::uint64_t archivedPackets = 0; // 通过回读并发布检查点的普通调用数。
    std::array<std::uint64_t, 2> resumeRootScopeRejected{}; // 真实根包在原Handoff范围判断被拒，非来源loss。
    std::array<std::uint64_t, 2> resumeRootPreFiltered{}; // 实际业务writer前置筛选；不混读侧隐藏。
    // 与capture.workerTiming分开：coverage归档、符号解析、业务归档、归档后派生。
    std::array<ks::winapi_monitor::CaptureIntervalTiming, 4> workerTiming{};
    std::array<ks::winapi_monitor::CaptureIntervalTiming, 4> derivedTiming{}; // 文件重读、候选、规则、通知独立区间，仍属于原writer。
    std::array<ks::winapi_monitor::CaptureIntervalTiming, 5> residentTiming{};
    std::uint64_t committedSegments = 0; // 最后连续提交的段号，含终段。
    std::uint64_t retainedClues = 0; // 已提交原包中可重新投影的线索数。
    std::uint64_t omittedClues = 0; // 收到但未提交的线索数。
    ProjectResult archiveStatus; // 封段故障不覆盖采集回执。
    ks::cli::behavior_analysis::archive::RawEvidenceReceipt archive; // 最后一次已发布的刷盘边界。
    ProjectResult coverageArchiveStatus; // 独立覆盖原包归档首错，不改写普通API归档结果。
    Evidence::JsonValue coverageArchive; // raw-api-coverage实际段水位，不代表快照或Hook完整。
    bool coverageArchiveSealed = false; // 仅原独立流终段发布后置真，三端统一保留缺档状态。
    CooperativeApiRuleReceipt rules; // 仅从已发布并回读的原包求值。
    CooperativeApiTransferReceipt transfers; // 同一已提交前缀中的跨段 API 转移候选。
    std::optional<CooperativeEtwReceipt> etw; // 请求配套 ETW 时提供独立回执。
    Evidence::JsonValue transferHandoff; // API终段时冻结的原生交接与归档回执；恢复后不覆盖，未请求时为null。
    bool imageIntegrityRequested = false; // 仅明确附加全进程范围，线程范围不升级。
    int imageIntegrityExitCode = 6; // 待采/部分/取消均非成功，历史候选与覆盖分开。
    Evidence::JsonValue imageIntegrity; // 与独立image-scan-live共用原报告及raw-memory/raw-file。
    Evidence::JsonValue imageFollow; // 兼容旧回执字段；活采不再默认周期性扫描，当前为空。
    bool imageFollowIncomplete = false;
    int imageFollowExitCode = 0;
    std::optional<NetworkTrafficCaptureReceipt> networkTraffic; // 原sample的网络源、字节及清退事实。
    Evidence::JsonValue screenshots; // 窗口截图的保存数、跳过数与错误；没有请求时为 null。失败不影响其它证据。
    CooperativeApiLiveTarget requestedTarget; // 请求强身份独立保存，未准入时不冒充已核验对象。
    const char* failureStage = nullptr; // 保留第一个CLI worker故障，与原capture和各来源清退结果分开。
    DWORD failureError = ERROR_SUCCESS;
    bool cancelledBeforeStart = false;
    bool workerException = false;
    std::shared_ptr<CooperativeApiRetainedSources> retainedSources; // 启动前登记；恢复只补同writer的raw-native异常事务，不重写API终段。

    // 既有停止/结束入口显式调用；各原来源独立恢复，首次失败与归档事实保持不变。
    bool RetryCleanup();
    // 不分配、不重查现场；所有原责任确认之后才能交还原writer。
    bool CleanupComplete() const noexcept;
    bool CleanupTerminal() const noexcept; // 失败终态也须归还全部活体责任；完整归档仍由CleanupComplete报告。
    // 当前恢复与首次lifecycle分开；含Handoff当前冻结缓存，不触发现场或磁盘读取。
    Evidence::JsonValue CleanupJson() const;

    // 三端在采集返回后读取：统一判定就绪、清退、已归档前缀及规则/ETW缺口；不查询现场、不执行回读。
    // 只供终态使用，用户主动停止本身不等于失败；各端的独立回读或启动交接错误仍须另外保留。
    bool Incomplete() const noexcept;
};

// 在调用端自己的工作线程运行。调用方须确认授权并提供项目写租约；
// 原document及cancel须保留到返回receipt.CleanupTerminal()，包括异常路径；不得重开或替换原writer。
// 可能抛出返回值复制异常的调用端须在启动前提供retainedReceipt，保留原来源供显式恢复。
// cancel 仅停止本采样。采集中分段提交原包，管道清退后尝试发布终段。
// onControl沿原worker低频回调真实成员，closing关闭新动作准入；失败恢复由调用方保留原owner。
// onReady 在同一线程报告已核验的会话与覆盖修订，不表示归档成功。
using CooperativeApiReady = std::function<void(std::uint64_t session, std::uint64_t coverageRevision)>;
// onCommitted 在采集线程发布冻结身份、已核验段及累计规则回执；参数只在本次通知内借用。
using CooperativeApiCommitted = std::function<void(const SampleInfo&, const ProjectApiCheckpoint&,
    const CooperativeApiRuleReceipt&)>;
// 与规则通知独立；候选来自已提交原包，接管/网络/ETW为原writer快照，参数仅在通知期间借用。
using CooperativeApiTransferCommitted = std::function<void(const CooperativeApiTransferReceipt&)>;
// 启动中同步通知原控制器里程碑；不等于原包已归档，参数仅在回调期间借用。
using CooperativeApiStartup = std::function<void(const ks::winapi_monitor::CaptureStartupProgress&)>;
// 输入可缺省的最后启动事实，输出统一JSON投影；空值返回null，不查询当前进程或补造阶段。
Evidence::JsonValue ApiCaptureStartupJson(const std::optional<ks::winapi_monitor::CaptureStartupProgress>& startup);
// 输入原reader保留的退出事实，输出三端及历史归档共用文档；未知退出码保持null，不查询现场。
Evidence::JsonValue ApiCaptureProcessExitJson(const ks::winapi_monitor::CaptureProcess& process);
// 输入原reader终态，输出三端及归档共用的结束依据；ACK、退出和管道结清分别保留。
Evidence::JsonValue ApiCaptureTerminationJson(const ks::winapi_monitor::CaptureProcess& process);
// 当前恢复与首次清退/归档分开；只投影原控制器缓存，不重开进程或扫描文件。
Evidence::JsonValue ApiCaptureCleanupJson(const ks::winapi_monitor::CaptureCleanupStatus& status);
// 失败、取消、目标退出和清退独立投影；不把请求身份当作现场已核验身份，不查询活进程。
Evidence::JsonValue ApiCaptureLifecycleJson(const CooperativeApiReceipt& receipt);
// 输入同采样网络终态，输出三端共用JSON；未启用时返回null，不重新查询现场。
Evidence::JsonValue ApiCaptureNetworkJson(const std::optional<NetworkTrafficCaptureReceipt>& network);
// 三端与API终段共用同一ETW结果文档；缺回执返回null，阶段失败不被API成功覆盖。
Evidence::JsonValue ApiCaptureEtwJson(const std::optional<CooperativeEtwReceipt>& receipt);
CooperativeApiReceipt CaptureCooperativeApi(ProjectDocument& document, const CooperativeApiRequest& target,
    const std::atomic_bool& cancel, const CooperativeApiReady& onReady = {},
    const CooperativeApiCommitted& onCommitted = {}, const CooperativeApiTransferCommitted& onTransfers = {},
    const CooperativeApiStartup& onStartup = {}, const CooperativeApiControlPoll& onControl = {},
    CooperativeApiReceipt* retainedReceipt = nullptr);

} // namespace Ksword::BehaviorAnalysis
