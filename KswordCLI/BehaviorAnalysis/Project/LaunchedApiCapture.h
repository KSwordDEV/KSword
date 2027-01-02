#pragma once

#include "CooperativeApiCapture.h"
#include "../Control/SuspendedImageLaunch.h"
#include <atomic>
#include <string>

namespace Ksword::BehaviorAnalysis {

// 调用端原worker冻结的普通EXE启动请求；不接受手填PID或自定义注入器。
struct LaunchedApiRequest {
    std::wstring exe; // 已选择的本地AMD64 EXE绝对路径。
    std::optional<std::uint32_t> optionalRva; // 空值使用PE AddressOfEntryPoint。
    DWORD durationMs = 0; // Ready后时长，零表示持续到停止或目标退出。
    std::string_view title; // 调用期间有效的采样标题。
    std::string_view revisionId; // 原项目写者冻结的配置修订。
    bool autoTransfer = false; // 同一采样的自动跨进程接管策略。
    std::optional<NetworkTrafficBackend> networkTraffic; // 入口Ready前启用原网络源，自动接管追加同采样目标。
    bool captureAgentEtw = false; // 入口Ready前启动自有ETW来源，后续目标沿同一来源追加。
    std::shared_ptr<ApiTransferControl> transferControl; // 启动及后续接管共用本轮控制意图。
    ks::winapi_monitor::CliEventFilter preFilter; // 启动前冻结的原 API 前置规则。
    std::function<bool(const ks::network::PacketRecord&)> networkAcceptPacket; // 同次启动网络来源的原筛选规则。
    std::function<bool(const EVENT_RECORD&)> etwAcceptRecord; // 同次启动冻结的原ETW前置规则。
    ks::cli::behavior_analysis::control::SuspendedImageLaunchOptions launchOptions; // PE和PowerShell共用真实权限/父进程/参数。
    bool holdAtStart = false; // 根请求1发布heldForUser；Ready后ReleaseTarget(1)由原bootstrap归还一次挂起。
    std::wstring powerShellCommand; // 非空时选择系统PowerShell并以UTF16LE编码传入用户命令。
    ApiRawCaptureOptions rawOptions; // PE和PowerShell同次启动冻结的四项Raw观察配置，默认仅补缺。
    bool holdBreakpointExceptions = false; // 仅后续原auto-transfer owner，不改变启动bootstrap的helper归属。
    bool captureKernelThreads = false; // 与合作/附加入口使用相同的无驱动默认值。
    bool captureScreenshots = false; // 保存目标窗口截图，默认关闭。
    std::function<DWORD(HANDLE)> onProcessCreated; // 原worker核验创建对象后同步借用；CLI只复制query/sync观察句柄。
    std::function<void()> onLaunchPoll; // 原入口等待期间排空CLI目标输出，避免TLS/loader输出堵住入口。
    std::function<void()> beforeCleanup; // 原采集已返回后，在创建句柄仍有效时结清CLI标准流。
};

// 原生入口到Agent的事实快照；不包含句柄、owner或ProjectDocument。
struct LaunchedApiProgress {
    std::optional<ks::cli::behavior_analysis::control::SuspendedImageLaunchReceipt> launch; // 实际创建及入口武装回执。
    bool entryHeld = false; // 原主线程已在精确入口断点保持。
    bool agentReadyBeforeMainResume = false; // 真实Ready且有效覆盖先于归还交接挂起。
    bool initialMainSuspendReleased = false; // 仅归还本次入口交接另取的一次挂起。
    bool mainHeldForUser = false; // 用户选择启动挂起，Ready后仍由本轮原worker持有一次主线程暂停。
    bool bootstrapClean = false; // 原debug owner已清退，不代表Agent管道清退。
    const char* stage = "launched-api-idle"; // 稳定阶段，失败保留实际原因。
    DWORD error = ERROR_SUCCESS; // 原生错误；零不替代各里程碑布尔值。
    bool identityVerified = false; // 从保留的创建对象核验PID+creation，不按PID重开。
    bool cleanupAttempted = false;
    bool cleanupComplete = false; // 原owner脱离且自有挂起已归还，或未放行原对象已确认退出。
    bool terminationRequested = false; // 只允许尚未放行的本次创建对象。
    bool terminationSucceeded = false; // TerminateProcess返回成功，退出确认另看processExited。
    bool processExited = false;
    std::optional<DWORD> exitCode; // 仅原对象signaled后查询，保留真实0及259。
    DWORD exitQueryError = ERROR_SUCCESS;
    DWORD cleanupError = ERROR_SUCCESS; // 首个清退故障独立于启动首错。
    Evidence::JsonValue entryState; // 入口owner最后一次有意义的原生状态；清退不覆盖启动失败依据。
};

// 最终回执复用原API完整结果，并保留启动和入口交接的独立事实。
struct LaunchedApiReceipt : LaunchedApiProgress {
    CooperativeApiReceipt api; // 真实管道、归档、规则与自动接管回执。
};

// 原worker同步发布每个完成事实；参数只在回调内借用，不允许向项目开启第二写者。
using LaunchedApiLaunchProgress = std::function<void(const LaunchedApiProgress&)>;
// 输入冻结事实，返回两端相同的规范JSON，供原字段/文本详情搜索复制导出。
Evidence::JsonValue LaunchedApiProgressJson(const LaunchedApiProgress& progress);
// 调用方持有唯一项目写租约并在原worker执行；非Ready、取消或故障只终止本次尚未放行的自有进程。
// onReady/onCommitted/onTransfers/onStartup沿原签名，新增onLaunchProgress发布实际实例和交接事实。
LaunchedApiReceipt CaptureLaunchedApi(ProjectDocument& document, const LaunchedApiRequest& request,
    const std::atomic_bool& cancel, const CooperativeApiReady& onReady = {},
    const CooperativeApiCommitted& onCommitted = {}, const CooperativeApiTransferCommitted& onTransfers = {},
    const CooperativeApiStartup& onStartup = {}, const LaunchedApiLaunchProgress& onLaunchProgress = {},
    const CooperativeApiControlPoll& onControl = {}, CooperativeApiReceipt* retainedReceipt = nullptr);

} // namespace Ksword::BehaviorAnalysis
