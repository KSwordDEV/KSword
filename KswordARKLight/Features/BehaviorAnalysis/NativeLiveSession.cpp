#include "NativeLiveSession.h"
#include "ProjectReplay.h"
#include "ApiTransferPresentation.h"
#include "NativeSessionApiFields.h" // LightCaptureErrorText：采集错误英文原文的中文说明。
#include "../Monitor/ApiMonitorLightConfig.h"

#include "../../Ui/BackgroundWork.h"
#include "../../Ui/TimeFormat.h"
#include "../../../KswordCLI/BehaviorAnalysis/Cli/PassiveApiCapture.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/CooperativeApiCapture.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/LaunchedApiCapture.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ApiTransferControl.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectApiCheckpoint.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectEtwEvidence.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../../shared/usermode/backend/process/ProcessNavigationIdentity.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/SandboxEventProjection.h"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <iterator>
#include <mutex>
#include <map>
#include <thread>
#include <stdexcept>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis {
namespace {

// 规则文件只在原worker首次读取；已打开筛选页时直接使用点击开始时冻结的版本。
ks::winapi_monitor::CliEventFilter ApiPreFilter(const NativeLiveApiSource& source) {
    if (source.preFilter) return *source.preFilter;
    const auto store = Monitor::ApiMonitorLightFilters();
    store->Load();
    const auto snapshot = store->Read();
    if (!snapshot->valid) throw std::runtime_error("API filter configuration unavailable");
    return snapshot->rules.pre;
}

constexpr std::size_t kProcessPreviewRows = 256; // 繁忙的 ETW 不挤掉全部进程区间。
constexpr std::size_t kEtwPreviewRows = kEvidenceRows - kProcessPreviewRows; // 与历史共用有界窗口。

// 将受控的协议标识和阶段名称映射为原生文字。
std::wstring WideAscii(std::string_view value) {
    return {value.begin(), value.end()};
}

// 输入共享控制器确认的实际阶段，返回原生详情使用的中文标签；不根据连接或装载事实推断 Ready。
// 调用：StartupStageText(startup->stage)；返回静态字符串，未知阶段返回“未知”。
// 文字与主程序 API 监控页的启动阶段保持一致（“监控组件”“监控会话”）。
const wchar_t* StartupStageText(ks::winapi_monitor::CaptureStartupStage stage)
{
    using Stage = ks::winapi_monitor::CaptureStartupStage; // 与Qt及项目采集共用唯一阶段定义。
    switch (stage)
    {
    case Stage::IdentityVerified:
        return L"已确认目标进程";
    case Stage::AgentResolved:
        return L"已找到监控组件";
    case Stage::ConfigPublished:
        return L"已准备监控配置";
    case Stage::AgentLoadStarted:
        return L"正在装入监控组件";
    case Stage::AgentModuleVerified:
        return L"监控组件已装入";
    // 连接阶段分别显示，安装完成不能代替含当前活动覆盖确认的就绪屏障。
    case Stage::PipeConnected:
        return L"已连接监控组件";
    case Stage::SessionReady:
        return L"监控会话已建立";
    case Stage::HooksInstalled:
        return L"API 拦截已安装";
    case Stage::Ready:
        return L"监控已就绪";
    }
    return L"未知";
}

// 把后端失败阶段名与 Win32 错误码拼成一句界面文字：结论在前，阶段名和错误码放末尾括号。
// 调用：StageFailureText(progress.stage, progress.error)；
// 入参 stage：后端稳定的 ASCII 阶段名（可为空串）；error：Win32 错误码。
// 返回：例如“监控过程中出错（launch-entry，错误 5）”。
std::wstring StageFailureText(std::string_view stage, DWORD error)
{
    std::wstring technical = WideAscii(stage); // 阶段名只作排查用，放进括号。
    if (!technical.empty())
    {
        technical += L"，";
    }
    technical += L"错误 " + std::to_wstring(error);
    return L"监控过程中出错（" + technical + L"）";
}

// 把项目写入失败拼成一句界面文字；内部错误类别、失败步骤和 Win32 错误码放末尾括号。
// 调用：ArchiveFailureText(capture.archive)；入参 archive：首个项目或提交失败；
// 返回：例如“保存到项目失败（ioError/lightApiWorker，错误 31）”。
std::wstring ArchiveFailureText(const Ksword::BehaviorAnalysis::ProjectResult& archive)
{
    std::wstring technical = WideAscii(Ksword::BehaviorAnalysis::ProjectErrorName(archive.error)); // 错误类别名。
    const std::string_view detail = archive.detail ? std::string_view(archive.detail) : std::string_view(); // 失败步骤，可为空。
    if (!detail.empty())
    {
        technical += L"/" + WideAscii(detail);
    }
    if (archive.nativeError != 0)
    {
        technical += L"，错误 " + std::to_wstring(archive.nativeError);
    }
    return L"保存到项目失败（" + technical + L"）";
}

// 把 JSONL 跟随来源的输入状态名换成短中文；未登记的状态名原样放进括号，保留排查价值。
// 调用：SourceInputText(ReportString(*diagnosis, "input"))；入参 input：后端 ASCII 状态名；
// 返回：中文短语，例如“已读到末尾，等待新内容”。
std::wstring SourceInputText(std::string_view input)
{
    // 正常读取过程中的状态。
    if (input == "unopened") return L"尚未打开";
    if (input == "awaiting-first-read") return L"等待首次读取";
    if (input == "reading") return L"正在读取";
    if (input == "idle-at-tail" || input == "at-tail") return L"已读到末尾，等待新内容";
    if (input == "waiting-for-line-end" || input == "partial-line") return L"等待当前行写完";
    if (input == "stopped-before-cutoff") return L"已停止";
    if (input == "cutoff" || input == "cutoff-partial-line") return L"已到截止位置";
    if (input == "sealed") return L"文件已结束";
    // 文件本身有问题的状态。
    if (input == "unconfirmed-end") return L"无法确认文件是否写完";
    if (input == "truncated-tail") return L"文件末尾被截断";
    if (input == "writer-failed") return L"写入方报告失败";
    if (input == "receipt-mismatch") return L"文件内容与记录不一致";
    if (input == "source-changed") return L"文件已被替换或改写";
    if (input == "identity-mismatch") return L"文件与所选进程或会话不符";
    if (input == "invalid-record") return L"文件里有无法识别的记录";
    // 读取失败的状态。
    if (input == "read-failed") return L"读取文件失败";
    if (input == "device-disconnected" || input == "source-device-disconnected") return L"文件所在设备已断开";
    if (input == "source-missing") return L"找不到文件";
    if (input == "source-access-denied") return L"没有权限读取文件";
    if (input == "source-unavailable") return L"文件不可用";
    return input.empty() ? std::wstring(L"未知") : L"未知（" + WideAscii(input) + L"）";
}

namespace Passive = ks::cli::behavior_analysis;
using Ksword::Evidence::JsonValue;
using ks::r3::process::Utf8ToWide;

std::string ReportString(const JsonValue& report, std::string_view name) {
    std::string value;
    if (const auto* field = report.find(name)) (void)field->tryGetString(value);
    return value;
}

std::wstring ReportCount(const JsonValue& report, std::string_view name) {
    std::uint64_t count = 0;
    const auto* field = report.find(name);
    return field && field->tryGetU64(count) ? std::to_wstring(count) : L"—";
}

// 从规范回执的published取独立水位；来源工作段号和刷盘状态不能替代已发布检查点。
std::uint64_t PublishedSourceOrdinal(const JsonValue& receipt, std::string_view stream)
{
    const auto* published = receipt.find("published");
    if (!published || ReportString(*published, "stream") != stream) return 0;
    const auto* field = published->find("segmentOrdinal");
    std::uint64_t ordinal = 0;
    return field && field->tryGetU64(ordinal) ? ordinal : 0;
}

// 应用修订和Held数只从原回执读取，不能把已发送的UI意图当成原生完成。
void ApplyTransferControlReceipt(NativeLiveApiReceipt& api, const JsonValue& handoff)
{
    const auto number = [&](const char* key) -> std::optional<std::uint64_t> {
        std::uint64_t value = 0;
        const auto* field = handoff.find(key);
        return field && field->tryGetU64(value) ? std::optional{value} : std::nullopt;
    };
    api.appliedControlRevision = number("appliedControlRevision");
    api.heldMembers = number("heldMembers");
}

// 输入text为原详情正文、match为JSONL后端命中值；追加采样数据位置和文件行号，不重建历史。
void AppendPassiveRuleMatch(std::wstring& text, const JsonValue& match)
{
    text += L"\r\n命中：" + Utf8ToWide(ReportString(match, "ruleId")) + L" · 采样数据第 " +
        ReportCount(match, "segmentOrdinal") + L" 段第 " + ReportCount(match, "rawSequence") +
        L" 条（文件第 " + ReportCount(match, "sourceSequence") + L" 行）";
    const auto api = ReportString(match, "api"); // 窗口元素提供的原API名称，旧latest缺少时不补造。
    if (!api.empty())
    {
        text += L" · " + Utf8ToWide(api);
    }

    text += ApiMatchBehaviorDetails(match); // 标准behaviors全列表；旧behavior只在列表为空时参与兼容。
}

// 投影后台的既有归档回执，向总览同时返回可用于触发读回的段水位。
std::wstring ApiReceiptText(const Passive::PassiveApiCapture& capture, std::uint64_t& committedSegment) {
    const auto source = capture.SourceReport();
    const auto archive = capture.ArchiveReport();
    if (const auto* segment = archive.find("segmentOrdinal")) {
        (void)segment->tryGetU64(committedSegment);
    }
    const auto entry = capture.ReadinessReport();
    const auto rules = capture.RulesReport();
    const auto* diagnosis = source.find("diagnosis");
    const auto input = diagnosis ? ReportString(*diagnosis, "input") : ReportString(source, "state");
    // 第一行：文件读取状态、已确认行数与已保存条数；内部状态名由 SourceInputText 换成中文。
    std::wstring text = L"文件：" + SourceInputText(input) + L" · 已确认 " +
        ReportCount(source, "validatedRows") + L" 行 · 已保存 " + ReportCount(archive, "recordedRows") +
        L" 条 · 采样数据第 " + ReportCount(archive, "segmentOrdinal") + L" 段";
    if (const auto error = ReportCount(source, "win32Error"); error != L"0" && error != L"—") text += L" · 读取文件出错（错误 " + error + L"）";
    if (ReportString(archive, "status") == "failed") {
        text += L" · 保存到项目失败（" + WideAscii(ReportString(archive, "error")) + L"，错误 " + ReportCount(archive, "win32Error") + L"）";
    }
    // 规则结果单独成行，措辞与 API 监控详情的规则部分一致。
    text += L"\r\n规则命中：" + ReportCount(rules, "matchedRows") + L" 条";
    const auto configError = ReportString(rules, "configError"); // 与采集和归档故障分开。
    if (!configError.empty()) {
        text += L" · 规则库加载失败（" + Utf8ToWide(configError) + L"）";
    } else if (ReportString(rules, "state") == "evaluation-failed") {
        text += L" · 规则检查中断，已有命中保留";
    }
    text += L"\r\n行为命中：" + ReportCount(rules, "behaviorMatches") + L" 条";
    bool truncated = false; // 只展示后端真实截断回执，缺字段时保持未知。
    const auto* truncation = rules.find("behaviorWindowTruncated"); // 同一规则文档的窗口状态。
    text += L"\r\n最近命中列表已截断：";
    text += truncation && truncation->tryGetBool(truncated) ? (truncated ? L"是" : L"否") : L"—";
    const auto* recent = rules.find("recentBehaviors"); // 本次RulesReport已拥有的真实有界窗口。
    const auto* behaviors = recent ? recent->asArray() : nullptr; // 只遍历已有值，不在Light累计或补历史。
    if (behaviors)
    {
        for (const auto& match : *behaviors) // 每项自身保存原段、原记录序号和JSONL来源行。
        {
            AppendPassiveRuleMatch(text, match);
        }
    }

    // 最近普通分类仍保留；同段、同原序号、同来源行且同规则的末条行为只显示一次。
    if (const auto* latest = rules.find("latest"); latest && !latest->isNull())
    {
        const auto* last = behaviors && !behaviors->empty() ? &behaviors->back() : nullptr; // 原窗口末条，不借当前段补值。
        const bool repeated = last && ReportCount(*last, "segmentOrdinal") == ReportCount(*latest, "segmentOrdinal") &&
            ReportCount(*last, "rawSequence") == ReportCount(*latest, "rawSequence") &&
            ReportCount(*last, "sourceSequence") == ReportCount(*latest, "sourceSequence") &&
            ReportString(*last, "ruleId") == ReportString(*latest, "ruleId"); // 两项的原始命中身份。
        if (!repeated)
        {
            AppendPassiveRuleMatch(text, *latest);
        }
    }
    // 保留命中计数和坐标的整行格式，规则集放在同一回执的独立行。
    if (const auto presetSet = ReportString(rules, "presetSet"); !presetSet.empty()) {
        text += L"\r\n规则集：" + Utf8ToWide(presetSet);
        text += L"\r\n规则文件 SHA-256：" + Utf8ToWide(ReportString(rules, "sourceSha256"));
    }
    // 第一条已保存的 API 记录位置；还没有时说明文件里只有拦截安装记录。
    if (const auto* raw = entry.find("firstRaw"); raw && !raw->isNull()) {
        text += L"\r\n第一条 API 记录：采样数据第 " + ReportCount(*raw, "segmentOrdinal") + L" 段第 " + ReportCount(*raw, "rawSequence") + L" 条";
    } else if (const auto notice = ReportCount(entry, "hooksInstalledSourceSequence"); notice != L"—") {
        text += L"\r\n文件里有 API 拦截安装记录（第 " + notice + L" 行），还没有保存 API 调用";
    }
    return text;
}

// 只投影被冻结进程的回执。EOF、停钩及清退是独立事实。
void ApplyCooperativeReceipt(NativeLiveSnapshot& next, const Ksword::BehaviorAnalysis::CooperativeApiReceipt& run,
    bool readback = true) { // 恢复停放期间只投影原事实；释放原writer后才执行独立读回。
    namespace Project = Ksword::BehaviorAnalysis;
    auto& last = next.capture;
    auto& api = *next.api;
    const auto& capture = run.capture;
    api.cleanupComplete = capture.cleanupComplete;
    // 配置未发布不代表装载及配套来源已结清；每项仍以原终态回执为准。
    api.cleanupUnconfirmed = (!capture.cleanupComplete &&
        (capture.configPublished || capture.agentLoadAttempted || capture.started || run.workerException)) ||
        (run.etw && run.etw->started && !run.etw->stopped) ||
        (run.networkTraffic && !run.networkTraffic->cleanupConfirmed) ||
        (api.launched && api.launchCleanupComplete != true);
    api.cleanupInProgress = false; // 同步调用已返回；不把未清退终态伪装为仍有工作线程重试。
    if (api.failure.empty() && run.failureStage)
    {
        api.failure = StageFailureText(run.failureStage, run.failureError);
    }
    if (api.failure.empty() && !capture.errors.empty())
    {
        // 提前失败也保留管道首错，不借归档错误代替；英文诊断按对照表换成中文，参数与认不出的原文放进末尾括号。
        api.failure = LightCaptureErrorText(capture.errors.front());
    }
    const auto target = std::find_if(capture.processes.begin(), capture.processes.end(), [&](const auto& process) {
        return process.pid == last.pid && process.creation == last.creationFileTime;
    });
    const bool connected = target != capture.processes.end() && target->connected;
    // observed：把一项连接后才能观察到的事实写成短词；没有连上监控组件时无法确认。
    const auto observed = [connected](bool value) { return !connected ? L"无法确认" : value ? L"已确认" : L"未确认"; };
    if (connected) api.sourceSessionId = target->session;
    api.readyCoverageRevision = capture.readyCoverageRevision;
    // 复制原控制器的独立回执，不由连接、归档或 DLL 存在代替启动屏障。
    api.attachmentIdentityVerified = capture.attachmentIdentityVerified;
    api.agentLoadAttempted = capture.agentLoadAttempted;
    api.agentModuleVerified = capture.agentModuleVerified;
    api.agentReady = capture.started;
    if (capture.startup)
    {
        // 保留控制器冻结的最后启动阶段，不按清退阶段晚到的握手或安装包重新推导。
        api.startup = capture.startup;
    }

    // 第一行：启动阶段的四项结果；第二行：结束阶段的三项结果。
    api.details = std::wstring(L"连接监控组件：") + (connected ? L"已确认" : L"未连接") +
        L" · 建立会话：" + observed(connected && target->sessionReady) +
        L" · 开始监控：" + (capture.started ? L"已确认" : L"未确认") +
        L" · 安装 API 拦截：" + observed(connected && target->installed);
    api.details += std::wstring(L"\r\n正常断开：") + observed(connected && target->cleanPipeEof) +
        L" · 移除 API 拦截：" + observed(connected && target->removed) + L" · 收尾：" +
        (capture.configPublished ? (capture.cleanupComplete ? L"已确认" : L"未确认") : L"未下发配置") +
        (capture.cancelled ? L" · 已响应停止请求" : L"");
    if (target != capture.processes.end())
    {
        // 显示与CLI相同的原对象退出文档；259和0是可用码值，不以数值推断异常责任。
        if (target->exited)
        {
            api.details += L" · 目标进程已退出";
        }
        // 退出与结束记录是完整原文，放在技术信息里供复制和排查。
        api.details += L"\r\n技术信息（目标退出记录）：" + ks::r3::process::Utf8ToWide(
            Ksword::Evidence::WriteJson(Project::ApiCaptureProcessExitJson(*target)));
        api.details += L"\r\n技术信息（API 监控结束记录）：" + ks::r3::process::Utf8ToWide(
            Ksword::Evidence::WriteJson(Project::ApiCaptureTerminationJson(*target)));
    }
    if (!run.agentPathAvailable && run.sampleStatus) api.details += L"\r\n找不到监控组件文件";

    last.archive = run.sampleStatus ? run.archiveStatus : run.sampleStatus;
    // 已登记采样的身份独立于首段是否发布；初始化失败后仍可沿原历史入口读取真实未发布状态。
    if (!run.sample.sampleId.empty())
    {
        api.sampleDescriptionHash = run.sample.descriptionHash;
    }
    bool prefixVerified = false; // 零线索或零普通包也可拥有已核验的终段。
    std::string readbackDiagnostic; // 读侧动态诊断有独立生存期，不放进项目错误码字段。
    const auto& flushed = run.archive.flushed; // 后段失败时仍指向最后发布的段。
    if (readback && flushed && run.committedSegments) {
        const auto replay = ReadProjectReplay({api.manifestPath, last.projectId, last.sampleId, api.sampleDescriptionHash});
        const auto& raw = replay.raw; // 字节端点、块号和序号都属于最后核验的实际段。
        const auto& checkpoint = replay.checkpoint; // 采样身份仍以 raw/1 为锚，段数取检查点。
        prefixVerified = raw.identity && checkpoint.kind == ReplayCheckpointKind::PassiveApi &&
            checkpoint.lastVerifiedOrdinal == run.committedSegments && raw.decodedPrefixBytes == flushed->byteOffset &&
            raw.lastBlockOrdinal == flushed->blockOrdinal && raw.lastSequence == flushed->lastSequence &&
            raw.apiClues == run.retainedClues && replay.apiSourcePackets == run.archivedPackets &&
            checkpoint.apiArchiveSource == Ksword::Evidence::ApiMonitorArchiveSource::CooperativePipe &&
            (!run.archiveStatus || checkpoint.state == CheckpointState::Verified);
        if (prefixVerified) {
            last.verifiedSegments = checkpoint.lastVerifiedOrdinal;
            last.finalCheckpoint = checkpoint.state == CheckpointState::Verified;
        } else {
            // 若二次读回只确认到更短前缀，使用实际读回水位并保留诊断。
            if (checkpoint.apiArchiveSource == Ksword::Evidence::ApiMonitorArchiveSource::CooperativePipe) {
                last.verifiedSegments = checkpoint.lastVerifiedOrdinal;
            }
            last.finalCheckpoint = false;
            if (last.archive) {
                last.archive = {Project::ProjectError::Corrupt, raw.systemError, "cooperativeApiReadbackBoundary"};
            }
            readbackDiagnostic = raw.diagnostic.empty() ? "cooperativeApiReadbackBoundary" : raw.diagnostic;
        }
    }
    const bool etwIncomplete = (api.captureAgentEtw && !run.etw) || (run.etw && run.etw->Incomplete()); // 独立ETW缺口不能显示成采样完成。
    // 初始化可在管道启动前返回，此时code仍为默认零；完成必须读取共享终态及本端独立读回结果。
    const bool incomplete = etwIncomplete || run.Incomplete() || !last.archive; // 后端失败或读回失败均不能显示完成。
    const bool partial = incomplete && (capture.started || prefixVerified); // 有真实启动或已核验前缀才称部分完成。
    last.state = incomplete && !partial ? LiveCaptureState::Failed : LiveCaptureState::Stopped;
    // 结论在前：采样是否完整保存。
    api.details = std::wstring(partial ? L"采样部分完成" : incomplete ? L"采样未完成" : L"采样完成") + L" · " + api.details;
    if (run.transferHandoff.type() != Ksword::Evidence::JsonType::Null)
    {
        ApplyTransferControlReceipt(api, run.transferHandoff);
        api.details += ApiHandoffDetails(run.transferHandoff); // 两端共用分组字段，失败与执行观察独立呈现。
        api.details += L"\r\n技术信息（自动跟踪记录）：" + Utf8ToWide(Ksword::Evidence::WriteJson(run.transferHandoff)); // 同一正文保留完整可复核原文。
    }
    // 调用计数与保存情况。
    api.details += L"\r\nAPI 调用 " + std::to_wstring(run.ordinaryPackets) + L" 条 · 已保存 " +
        std::to_wstring(run.archivedPackets) + L" 条 · 保留线索 " + std::to_wstring(run.retainedClues) +
        L" 条 · 未保存线索 " + std::to_wstring(run.omittedClues) + L" 条";
    api.details += ApiTransferProgress(run.transfers);
    if (prefixVerified) {
        api.details += L"\r\n已重新读取确认 " + std::to_wstring(run.retainedClues) + L" 条线索 · 采样数据共 " +
            std::to_wstring(last.verifiedSegments) + L" 段";
    } else if (flushed) {
        api.details += L"\r\n已写入磁盘，尚未重新读取确认";
    } else {
        api.details += L"\r\n未保存到项目";
    }
    // 终态替换正文时冻结原writer的完整窗口，失败仍保留此前已提交行为，不从归档重建。
    api.rules = std::make_shared<const Project::CooperativeApiRuleReceipt>(run.rules);
    api.details += ApiRuleProgress(*api.rules);
    // 监控组件自报的丢失与异常数据，最后附上首个错误的中文说明，英文原文作技术信息保留。
    if (connected) api.details += L"\r\n监控组件报告丢失 " + std::to_wstring(target->agentDropped) + L" 条" +
        (target->partialHooks ? L" · 只安装了部分 API 拦截" : L"");
    if (capture.invalidPackets) api.details += L" · 无效数据 " + std::to_wstring(capture.invalidPackets) + L" 条";
    if (!capture.errors.empty()) {
        api.details += L"\r\n首个错误：" + LightCaptureErrorText(capture.errors.front());
        api.details += L"\r\n技术信息（首个错误原文）：" + capture.errors.front();
    }
    if (!readbackDiagnostic.empty()) api.details += L"\r\n重新读取确认未通过（" + WideAscii(readbackDiagnostic) + L"）";
}

// 以实际的已知值呈现读取结果。
template <typename T>
std::wstring DisplayNumber(const std::optional<T>& value) {
    return value ? std::to_wstring(*value) : L"—";
}

// 将共享 GUID 文本转换为归档使用的形式。
std::string ProviderId(const GUID& provider) {
    auto text = ks::r3::monitor::GuidToString(provider); // 系统 GUID 文本，仍含括号。
    if (text.size() != 38) {
        return {};
    }
    std::string result(36, '\0');
    std::transform(text.begin() + 1, text.end() - 1, result.begin(), [](wchar_t ch) {
        return static_cast<char>(ch >= L'A' && ch <= L'F' ? ch + L'a' - L'A' : ch);
    });
    return result;
}

// 生成进程区间详情。PID 和创建时间来自同一冻结状态。
EvidenceRecord ProcessRow(const LiveProcessInterval& observation, const LiveCaptureStatus& capture) {
    EvidenceRecord row; // 区间是实时观察，没有归档记录类型。
    row.receiveQpc = observation.receiveQpc;
    const auto duration = observation.endTickMs - observation.beginTickMs; // 实际经过时间。
    // 进程用“PID + 本地启动时间”显示；时长和 CPU 时间换算成毫秒/秒。
    row.preview = L"进程活动 · PID " + std::to_wstring(capture.pid) + L" · " + Ui::FormatStartedAt(capture.creationFileTime) +
        L"\r\n时长 " + Ui::FormatDurationMilliseconds(static_cast<double>(duration)) + L" · CPU 时间 " +
        Ui::FormatDurationMilliseconds(static_cast<double>(observation.cpu100ns) / 10000.0) +
        L"\r\n读取 " + DisplayNumber(observation.readBytes) + L" 字节 · 写入 " + DisplayNumber(observation.writeBytes) + L" 字节";
    if (observation.ioError != ERROR_SUCCESS) {
        row.preview += L"（读取 I/O 计数失败，错误 " + std::to_wstring(observation.ioError) + L"）";
    }
    return row;
}

// 保存原生 ETW 上下文的现有结果字段，以及已提交的归档坐标。
EvidenceRecord EtwRow(const LiveEtwObservation& observation) {
    const auto& record = observation.record; // 采集线程已经拥有的原始观察。
    EvidenceRecord row; // 表、详情和时间线共用的来源行。
    row.type = 3;
    row.schemaVersion = 1;
    row.segmentOrdinal = observation.segmentOrdinal.value_or(0);
    row.rawSequence = observation.rawSequence;
    if (observation.replay)
    {
        row.etwFilterEvent = std::shared_ptr<const ks::r3::monitor::EtwEvent>(
            observation.replay, &observation.replay->event); // 与完整性桥同一拥有者，缺输入沿原decoder保持Unknown。
    }
    row.receiveQpc = record.receivedQpc;
    row.headerPid = record.headerPid;
    row.headerTid = record.headerTid;
    row.payloadBytes = static_cast<std::uint32_t>(record.payloadPrefix.size());
    row.etw = Ksword::Evidence::ArchivedEtwObservation{ProviderId(record.provider), record.sourceEpoch,
        record.sourceFileTime100ns, record.receivedQpc, record.receivedQpc ? std::optional{record.qpcFrequencyHz} : std::nullopt,
        record.headerPid, record.headerTid, record.descriptor.id, record.descriptor.version, record.descriptor.opcode,
        record.originalPayloadBytes, record.malformedPayload};

    // 详情显示有限前缀及实际长度，以对应归档可取得的字节；事件时间换成本地时间，原值放末尾技术信息。
    row.preview = L"提供程序 " + WideAscii(row.etw->providerId) +
        L"\r\n事件时间 " + Ui::FormatFileTimeLocalPrecise(record.sourceFileTime100ns) +
        L"\r\n记录的 PID " + std::to_wstring(record.headerPid) + L" · TID " + std::to_wstring(record.headerTid) +
        L"\r\n原始数据 " + std::to_wstring(record.originalPayloadBytes) + L" 字节 · 已记录 " + std::to_wstring(row.payloadBytes) + L" 字节";
    if (record.malformedPayload) {
        row.preview += L" · 数据格式异常";
    }
    constexpr wchar_t hex[] = L"0123456789abcdef"; // 有界字节预览的十六进制表。
    constexpr std::size_t previewBytes = 24; // 预览窗口不保留整条原始字节副本。
    if (!record.payloadPrefix.empty()) {
        row.preview += L"\r\n";
    }
    for (std::size_t i = 0; i < (std::min)(previewBytes, record.payloadPrefix.size()); ++i) {
        const auto byte = record.payloadPrefix[i]; // 精确本地前缀中的一个字节。
        row.preview += hex[byte >> 4];
        row.preview += hex[byte & 15];
        row.preview += L' ';
    }
    if (record.payloadPrefix.size() > previewBytes) {
        row.preview += L"…";
    }
    // 来源代次与时间原值只用于排查，单独放在最后一行。
    row.preview += L"\r\n技术信息：来源代次 " + WideAscii(record.sourceEpoch) +
        L" · FILETIME " + Ui::FormatFileTimeRaw(record.sourceFileTime100ns);
    return row;
}

// 准备与现有归档表相同的列和稳定的实时行键。
Ui::VirtualListRow BuildRow(const EvidenceRecord& record, DWORD pid, std::size_t index) {
    Ui::VirtualListRow row; // 已格式化成可直接提交的原生表行。
    row.itemData = static_cast<LPARAM>(index);
    const auto sequence = std::to_wstring(record.sequence);
    row.stableKey = L"live/" + sequence;
    const auto name = record.etw ? L"ETW 事件 " + std::to_wstring(record.etw->eventId) + L" / v" +
        std::to_wstring(record.etw->version) : L"进程活动"; // 表与选中详情共享同一观察。
    row.cells = {EvidenceTimeText(record), record.etw ? DisplayNumber(record.headerPid) : std::to_wstring(pid),
        DisplayNumber(record.headerTid), L"—", name, record.etw ? WideAscii(record.etw->providerId) : L"进程计数",
        sequence};
    return row;
}

// 在工作线程冻结实际进程与项目身份。调用方负责显示结构化失败。
bool Freeze(const NativeLiveRequest& request, LiveCaptureRequest& frozen, LiveCaptureStatus& failure) {
    namespace Process = ks::r3::process;
    Process::ProcessIdentityEvidence check; // 导航底层已有的最小权限身份回读。
    failure.pid = request.pid;
    const auto creation = Process::QueryProcessCreationTimeR3(request.pid, 0, &check);
    if (!creation) {
        failure.processStage = "resolve-target";
        failure.processError = check.openError ? check.openError : check.timeError ? check.timeError : ERROR_INVALID_PARAMETER;
        return false;
    }
    frozen.pid = request.pid;
    frozen.creationFileTime = creation;
    if (request.provider) {
        frozen.etw.emplace();
        frozen.etw->provider = *request.provider;
    }
    if (request.project) {
        namespace Project = Ksword::BehaviorAnalysis;
        Project::ProjectDocument document; // 短暂读取当前项目修订，写入前由采集层重核。
        failure.archiveRequested = true;
        failure.archive = document.Open(request.project->manifestPath);
        if (!failure.archive) {
            return false;
        }
        const auto& info = *document.Info(); // 已验证清单的 UUID 与修订。
        if (info.projectId != request.project->projectId) {
            failure.archive = {Project::ProjectError::StaleRevision, 0, "lightProjectIdentity"};
            return false;
        }
        frozen.project = LiveCaptureProject{request.project->manifestPath, info.projectId, info.revisionId};
    }
    return true;
}

// 采样和Agent发布之前不接受会话动作；已有目标失败后仍允许向此活动采样显式添加新目标。
bool ApiControlReady(const NativeLiveSnapshot& status,
    const std::shared_ptr<Ksword::BehaviorAnalysis::ApiTransferControl>& control) {
    return status.active && !status.cleanupPending && status.api && !status.api->cleanupInProgress && status.api->agentReady &&
        !status.capture.sampleId.empty() && control;
}

// 自动成员沿原能力；显式目标的owner须与本次发布准入一致，排队/清退结果不能借用成员旧能力。
bool MemberTargetReady(const Ksword::BehaviorAnalysis::ApiTransferControl& control,
    const Ksword::BehaviorAnalysis::ApiTransferControl::MemberState& member) {
    bool explicitTarget = false;
    for (const auto& target : control.ReadTargets()) {
        if (target.target.pid != member.pid || target.target.processCreation != member.creationFileTime) continue;
        explicitTarget = true;
        if (target.active && target.ownerReady && target.agentReady && !target.error &&
            (target.stage == Ksword::BehaviorAnalysis::ApiTargetStage::Ready || CanContinueApiTarget(target)) &&
            target.sampleId == member.sampleId && target.sessionId == member.sessionId &&
            target.epoch == member.epoch && target.backendInstanceId == member.backendInstanceId) return true;
    }
    return !explicitTarget;
}

} // namespace

struct NativeLiveSession::Shared final : std::enable_shared_from_this<Shared> {
    mutable std::mutex mutex; // 保护 GUI 可读的状态、请求和一个待交付快照。
    std::condition_variable wake; // 停止、投影和清退重试共用唤醒入口。
    NativeLiveSnapshot status; // 与实时请求绑定的最新状态。
    std::optional<NativeLiveProjection> projection; // 只保留最新的完整投影。
    std::deque<EvidenceRecord> processRows, etwRows; // 仅采集线程更新的结果窗口。
    std::uint64_t sequence = 0; // 全窗口的唯一实时行序号。
    std::uint64_t evicted = 0; // 从实时预览移除的累计记录。
    std::uint64_t retryRevision = 0, attemptedRetry = 0; // 真实原生重试请求和完成代次。
    bool wantProjection = true; // 已合并的后台快照请求。
    bool projected = false; // 至少一次成功准备了可提交的窗口。
    bool dirty = true; // 当前预览有新行等待投影。
    std::optional<Ksword::BehaviorAnalysis::Rules::ApiPresetDatabase> ruleDatabase; // 原worker首次投影加载一次，不在UI或每事件读取。
    std::map<std::uint64_t, NativeLiveRuleDetails> ruleRows; // 仅保留ETW最终窗口内已求值行，零命中也缓存。
    bool retirementRegistered = false; // 清退失败时只在现有目录登记一次。
    std::atomic_bool stop{false}; // 同一停止意图交给合作采集器。
    std::shared_ptr<Ksword::BehaviorAnalysis::ApiTransferControl> transferControl; // 每轮Start独立分配，旧轮绝不复用。

    // 返回当前已接受的停止意图。
    bool StopRequested() const {
        return stop.load();
    }

    // 请求后台推进并唤醒正在等待的线程。
    void RequestStop() {
        {
            std::lock_guard lock(mutex); // 关闭投递后准入不会恢复旧会话。
            stop = true;
            if (transferControl) transferControl->DeactivateMembers(); // 停止点击立即撤资格，原worker继续发布清退和首错。
        }
        wake.notify_all();
    }

    // 追加一条实时结果，分别执行两种来源的固定滑窗。
    void Push(std::deque<EvidenceRecord>& rows, std::size_t limit, EvidenceRecord row) {
        row.sequence = ++sequence;
        if (rows.size() == limit) {
            rows.pop_front();
            ++evicted;
        }
        rows.push_back(std::move(row));
        dirty = true;
    }

    // 在后台将来源滑窗合成同一个结果快照，按行身份保留原交付顺序。
    NativeLiveProjection BuildProjection(const LiveCaptureStatus& capture) {
        NativeLiveProjection next; // 一次交付同时提交证据与表格映射。
        auto& evidence = next.evidence;
        evidence.identity = SegmentIdentity{capture.projectId,
            capture.sampleId.empty() ? capture.sessionEpoch : capture.sampleId, 0, 0};
        evidence.rows.reserve(processRows.size() + etwRows.size());
        std::merge(processRows.begin(), processRows.end(), etwRows.begin(), etwRows.end(),
            std::back_inserter(evidence.rows), [](const auto& a, const auto& b) { return a.sequence < b.sequence; });
        ProjectRules(next, capture); // 最终窗口形成后一次组装结果，原worker只求新增原行。
        for (auto& row : evidence.rows)
        {
            row.etwFilterEvent.reset(); // 新增规则字段仅供worker；原live显示筛选仍使用既有报头投影，不改变筛选范围。
        }
        auto rows = std::make_shared<std::vector<Ui::VirtualListRow>>(); // 现有虚拟表的共享数据。
        rows->reserve(evidence.rows.size());
        for (const auto& row : evidence.rows) {
            rows->push_back(BuildRow(row, capture.pid, rows->size()));
        }
        next.presentation = std::move(rows);
        evidence.records = static_cast<std::size_t>(sequence);
        return next;
    }

    // 复用生产原文投影及求值器；缓存按本会话不复用的live序号绑定，滚出窗口即淘汰。
    void ProjectRules(NativeLiveProjection& next, const LiveCaptureStatus& capture)
    {
        namespace Rules = Ksword::BehaviorAnalysis::Rules;
        if (!capture.etw)
        {
            return; // 进程计数不是ETW事件，不假装可供原文规则匹配。
        }
        if (!ruleDatabase)
        {
            ruleDatabase.emplace(Rules::LoadApiPresetDatabase()); // 包括失败结果也固定，不逐tick重载profile。
        }
        const auto& database = *ruleDatabase; // 同次准备的601原规则，不改原规则文本。
        next.rulePresetSet = Utf8ToWide(database.presetSet);
        next.ruleSourceSha256 = Utf8ToWide(database.sourceSha256);
        next.ruleConfigError = Utf8ToWide(database.error);
        if (!database.error.empty())
        {
            return;
        }
        std::vector<NativeLiveRuleDetails> details(next.evidence.rows.size()); // 与最终窗口原行逐一对齐。
        std::map<std::uint64_t, NativeLiveRuleDetails> retained; // 有界缓存，禁止累积全程历史。
        for (std::size_t index = 0; index < next.evidence.rows.size(); ++index)
        {
            const auto& row = next.evidence.rows[index]; // 原lane/segment/rawSequence均保持原值。
            if (!row.etwFilterEvent)
            {
                continue;
            }
            auto cached = ruleRows.extract(row.sequence); // 重叠窗口只复用已求结果。
            if (cached.empty())
            {
                const auto input = row.processStartMaterial
                    ? Rules::ProjectSandboxCorrelatedProcessStartEvent(*row.etwFilterEvent, *row.processStartMaterial)
                    : Rules::ProjectSandboxEtwEvent(*row.etwFilterEvent); // 原记录有已核验材料时使用关联来源，不由当前PID补字段。
                auto result = Rules::AnalyzeSandboxOriginalEvent(database, input.View());
                retained.emplace(row.sequence, NativeLiveRuleDetails{{}, {}, std::move(result.behaviors),
                    std::move(result.diagnostics), row.lane, row.segmentOrdinal, row.sequence});
            }
            else
            {
                retained.insert(std::move(cached));
            }
            details[index] = retained.at(row.sequence); // 输出拥有行为、诊断和稳定坐标，不借用工作缓存。
        }
        ruleRows.swap(retained);
        next.apiRules = std::move(details); // 成功零命中与加载失败分别呈现。
    }

    // 发布一份工作线程的事实回执。投影构造位于短锁外。
    void Publish(LiveCaptureStatus capture, bool active = true) {
        bool build = false; // 用一次请求合并同一窗口的多次更新。
        {
            std::lock_guard lock(mutex);
            const bool requested = std::exchange(wantProjection, false);
            build = dirty && (requested || !active) &&
                !capture.sessionEpoch.empty() && capture.state != LiveCaptureState::Failed &&
                (projected || capture.state == LiveCaptureState::Running || sequence != 0);
        }
        std::optional<NativeLiveProjection> next; // 待提交的纯值对象。
        DWORD error = ERROR_SUCCESS; // 投影失败仍保留已取得的状态和采集职责。
        if (build) {
            try {
                next = BuildProjection(capture);
                projected = true;
                dirty = false;
            } catch (...) {
                error = ERROR_NOT_ENOUGH_MEMORY;
            }
        }
        std::optional<NativeLiveProjection> previous; // 旧数据在锁外释放。
        {
            std::lock_guard lock(mutex);
            if (next) {
                previous = std::exchange(projection, std::move(next));
            }
            status = {std::move(capture), evicted, active, false, build ? error : status.projectionError, {}};
            status.cleanupPending = status.capture.state == LiveCaptureState::CleanupPending;
        }
        wake.notify_all();
    }

    // 吸收一次有界采集回执并发布最新状态。
    void Ingest(LiveCaptureUpdate update) {
        if (update.process) {
            Push(processRows, kProcessPreviewRows, ProcessRow(*update.process, update.status));
        }
        for (const auto& row : update.etw) {
            Push(etwRows, kEtwPreviewRows, EtwRow(row));
        }
        Publish(std::move(update.status));
    }

    // 通过原生后台登记转发显式重试，由原采集线程执行实际 STOP 和 CloseTrace。
    void RegisterCleanup() {
        if (retirementRegistered) {
            return;
        }
        const auto owner = shared_from_this(); // 清退职责可以长于页面。
        Ui::RunBackgroundRetirement([owner, first = true]() mutable {
            if (std::exchange(first, false)) {
                return false; // 当前已有明确失败，等用户从既有入口重试。
            }
            std::unique_lock lock(owner->mutex);
            if (!owner->status.active) {
                return true;
            }
            const auto revision = ++owner->retryRevision; // 一次原生尝试的身份。
            owner->wake.notify_all();
            owner->wake.wait(lock, [&] {
                return !owner->status.active || (owner->status.cleanupPending && owner->attemptedRetry >= revision);
            });
            return !owner->status.active;
        });
        retirementRegistered = true;
    }

    // 清退失败时停放本工作线程。投影请求仍可使用现有预览。
    LiveCaptureUpdate RetryCleanup(LiveCapture& capture, const LiveCaptureStatus& last) {
        RegisterCleanup();
        std::unique_lock lock(mutex);
        while (retryRevision <= attemptedRetry) {
            wake.wait(lock, [&] { return wantProjection || retryRevision > attemptedRetry; });
            if (wantProjection && retryRevision <= attemptedRetry) {
                lock.unlock();
                Publish(last);
                lock.lock();
            }
        }
        const auto revision = retryRevision; // 等待实际原生回执后才确认该代次。
        status.cleanupPending = false;
        status.capture.state = LiveCaptureState::Stopping;
        lock.unlock();
        auto update = capture.Stop(); // 同一个对象重新尝试释放原生资源。
        lock.lock();
        attemptedRetry = revision;
        return update;
    }

    // 在原采集worker执行冻结请求；启动事实同步发布为值快照，由既有页面回读，不另建会话或计时器。
    void RunCooperativeApi(const NativeLiveRequest& request) {
        namespace Project = Ksword::BehaviorAnalysis;
        namespace Process = ks::r3::process;
        NativeLiveSnapshot next;
        {
            std::lock_guard lock(mutex);
            next = status;
        }
        auto& last = next.capture;
        auto& api = *next.api;
        const auto& frozen = *request.project;
        Project::ProjectDocument project; // 原writer跨全部receipt清退及raw-native异常事务重试保活。
        Project::CooperativeApiReceipt run; // 启动前稳定接收槽；异常返回不析构仍借用writer的Handoff。
        bool receiptStarted = false; // 只有真正进入采集调用后才投影其首次终态，前置身份/项目失败不被默认回执覆盖。
        bool workerFailed = false; // 终态读回不能覆盖原worker的异常退出事实。
        Process::ProcessIdentityEvidence identity;
        last.state = LiveCaptureState::Failed;
        api.details = L"尚未开始监控 · 未保存到项目";
        try {
            const auto preFilter = ApiPreFilter(*request.api); // 同采样capture/attach/launch共用一个原规则快照。
            if (StopRequested()) {
                last.state = LiveCaptureState::Stopped;
            } else if (!request.api->launched && !Process::QueryProcessCreationTimeR3(request.pid, last.creationFileTime, &identity)) {
                // 启动时间对不上说明原进程已退出或 PID 被复用；读不到说明无法确认目标进程。
                api.details = identity.timeKnown ? L"目标进程已退出或 PID 已被复用，请重新选择进程 · 未保存到项目" :
                    L"无法确认目标进程（读取启动时间失败），请重新选择进程 · 未保存到项目";
                last.processStage = "cooperativeTargetIdentity";
                last.processError = identity.openError ? identity.openError : identity.timeError ? identity.timeError : ERROR_NOT_FOUND;
            } else if ((last.archive = project.Open(frozen.manifestPath, Project::ProjectAccess::ReadWrite))) {
                const auto& info = *project.Info();
                if (info.projectId != frozen.projectId || info.revisionId != frozen.revisionId) {
                    last.archive = {Project::ProjectError::StaleRevision, 0, "lightProjectIdentityOrRevision"};
                } else if (StopRequested()) {
                    last.state = LiveCaptureState::Stopped;
                } else {
                    const auto mode = request.api->explicitAttachment ? Project::ApiCaptureMode::ExplicitAttachment :
                        Project::ApiCaptureMode::CooperativeResident; // 用户确认的模式，不依赖合作标记或探测回退。
                    // title：本采样冻结的短标题，写进项目存档。与主程序实时采样（LiveSampleArchive 的“PID n”）一致，
                    // 不储存界面语言，中英文界面打开同一项目看到的都一样；没有代码按标题判断采样类型。
                    // 启动程序时还没有 PID，不伪造，用与语言无关的“EXE”。
                    const auto title = request.api->launched ? std::string("EXE") :
                        std::string("PID ") + std::to_string(request.pid);
                    Project::CooperativeApiTransferReceipt latestTransfers; // 与最近成功发布的规则水位一同显示。
                    std::wstring committedApiDetails; // 已归档API摘要与活动接管状态分开，避免每次回调重复追加正文。
                    const Project::CooperativeApiReady ready = [this, &api](std::uint64_t session, std::uint64_t revision) {
                            // 回调在本工作线程同步执行，GUI 一次读到同一会话及其修订。
                            api.sourceSessionId = session;
                            api.readyCoverageRevision = revision;
                            api.agentReady = true; // 原Ready回调已核验同一管道及当前活动覆盖。
                            std::lock_guard lock(mutex);
                            status.api->sourceSessionId = session;
                            status.api->readyCoverageRevision = revision;
                            status.api->agentReady = true;
                            status.capture.state = LiveCaptureState::Running;
                        };
                    const Project::CooperativeApiCommitted committed = [&](const Project::SampleInfo& sample, const Project::ProjectApiCheckpoint& checkpoint,
                            const Project::CooperativeApiRuleReceipt& rules) {
                            // 同轮更新冻结身份和归档水位，保持活动与清退状态的原有所有权。
                            last.projectId = frozen.projectId;
                            last.sampleId = sample.sampleId;
                            last.verifiedSegments = checkpoint.ordinal;
                            last.finalCheckpoint = checkpoint.finalSegment;
                            api.sampleDescriptionHash = sample.descriptionHash;
                            api.details = L"已保存 " + std::to_wstring(checkpoint.lastSourceSequence) +
                                L" 条 · 采样数据第 " + std::to_wstring(checkpoint.ordinal) + L" 段";
                            if (checkpoint.finalSegment) api.details += L" · 最后一段已保存";
                            // 通知参数只在回调内借用；先复制完整有界回执再生成同版本详情。
                            api.rules = std::make_shared<const Project::CooperativeApiRuleReceipt>(rules);
                            api.details += ApiRuleProgress(*api.rules);
                            api.details += ApiTransferProgress(latestTransfers);
                            committedApiDetails = api.details;
                            api.details += ApiHandoffDetails(latestTransfers.handoff);
                            // 锁内一次发布，读取端不会把新水位和旧采样混用。
                            std::lock_guard lock(mutex);
                            status.capture.projectId = last.projectId;
                            status.capture.sampleId = last.sampleId;
                            status.capture.verifiedSegments = last.verifiedSegments;
                            status.capture.finalCheckpoint = last.finalCheckpoint;
                            status.api->sampleDescriptionHash = api.sampleDescriptionHash;
                            status.api->rules = api.rules; // 与水位、正文同锁发布，旧快照继续持有旧窗口。
                            status.api->details = api.details;
                        };
                    const Project::CooperativeApiTransferCommitted transferred = [&](const Project::CooperativeApiTransferReceipt& transfers) {
                            // 三路快照沿同一worker回调搬运；静默API期间也显示网络和ETW，不另开查询或写者。
                            latestTransfers = transfers;
                            api.networkTraffic = transfers.networkTraffic.isNull() ? std::wstring() :
                                Utf8ToWide(Ksword::Evidence::WriteJson(transfers.networkTraffic));
                            api.agentEtw = transfers.agentEtw.isNull() ? std::wstring() :
                                Utf8ToWide(Ksword::Evidence::WriteJson(transfers.agentEtw));
                            api.networkPublishedOrdinal = PublishedSourceOrdinal(transfers.networkTraffic, "raw-network");
                            api.etwPublishedOrdinal = PublishedSourceOrdinal(transfers.agentEtw, "raw-etw");
                            if (const auto* count = transfers.fileArtifacts.find("publishedCount"))
                            {
                                (void)count->tryGetU64(api.filePublishedOrdinal); // 只读原writer水位，不据路径扫描文件。
                            }
                            if (!transfers.handoff.isNull())
                            {
                                api.details = committedApiDetails + ApiHandoffDetails(transfers.handoff);
                            }
                            // 即使未启用自动接管，配套来源也以回调携带的真实sample绑定，不能借用页面当前选择。
                            if (transfers.handoffSample)
                            {
                                last.projectId = frozen.projectId;
                                last.sampleId = transfers.handoffSample->sampleId;
                                api.sampleDescriptionHash = transfers.handoffSample->descriptionHash;
                            }
                            std::lock_guard lock(mutex); // 身份、来源和控制回执一次发布，UI不观察半更新快照。
                            status.api->networkTraffic = api.networkTraffic;
                            status.api->agentEtw = api.agentEtw;
                            status.api->networkPublishedOrdinal = api.networkPublishedOrdinal;
                            status.api->etwPublishedOrdinal = api.etwPublishedOrdinal;
                            status.api->filePublishedOrdinal = api.filePublishedOrdinal;
                            if (!transfers.handoff.isNull())
                            {
                                status.api->details = api.details;
                                ApplyTransferControlReceipt(*status.api, transfers.handoff);
                            }
                            if (transfers.handoffSample)
                            {
                                status.capture.projectId = last.projectId;
                                status.capture.sampleId = last.sampleId;
                                status.api->sampleDescriptionHash = api.sampleDescriptionHash;
                            }
                        };
                    const Project::CooperativeApiStartup startupProgress = [&](const ks::winapi_monitor::CaptureStartupProgress& startup) {
                            // 只在阶段快照变化时搬运事实，Ready仍只由原onReady回调确认。
                            if (api.startup == startup)
                            {
                                return;
                            }
                            api.startup = startup;
                            api.attachmentIdentityVerified = startup.attachmentIdentityVerified;
                            api.agentLoadAttempted = startup.agentLoadAttempted;
                            api.agentModuleVerified = startup.agentModuleVerified;
                            // 同一把锁发布整组启动字段，旧归档及当前采样身份均不在此处改写。
                            std::lock_guard lock(mutex); // 与页面ReadStatus同步值快照。
                            status.api->startup = api.startup;
                            status.api->attachmentIdentityVerified = api.attachmentIdentityVerified;
                            status.api->agentLoadAttempted = api.agentLoadAttempted;
                            status.api->agentModuleVerified = api.agentModuleVerified;
                        };
                    api.cleanupUnconfirmed = true; // 调用异常后仍需清退确认，不能只看active=false。
                    {
                        std::lock_guard lock(mutex); // 与ReadStatus同步责任起点，不改变旧结果身份。
                        status.api->cleanupUnconfirmed = true;
                    }
                    const Project::CooperativeApiControlPoll controlProgress = [&](const Project::CooperativeApiControlProgress& progress)
                    {
                        api.cleanupInProgress = progress.closing; // 复用原回调，不增加查询或第二控制器。
                        std::lock_guard lock(mutex);
                        status.api->cleanupInProgress = api.cleanupInProgress;
                    };
                    receiptStarted = true; // 即使返回值复制异常，后面的原槽恢复仍必须执行。
                    if (request.api->launched)
                    {
                        Project::LaunchedApiRequest launchedRequest{request.api->executable, request.api->entryRva,
                            request.api->durationMs, title, frozen.revisionId, request.api->autoTransfer,
                            request.api->networkTraffic, request.api->captureAgentEtw, transferControl,
                            preFilter, request.api->networkAcceptPacket, request.api->etwAcceptRecord}; // 同次启动冻结原ETW Pre。
                        launchedRequest.launchOptions.arguments = request.api->launchArguments;
                        launchedRequest.launchOptions.administrator = request.api->launchAdministrator;
                        launchedRequest.launchOptions.explorerParent = request.api->launchExplorerParent;
                        launchedRequest.launchOptions.explicitIdentity = true;
                        launchedRequest.holdAtStart = request.api->holdAtStart;
                        launchedRequest.powerShellCommand = request.api->powerShellCommand;
                        const auto launched = Project::CaptureLaunchedApi(project, launchedRequest, stop,
                            ready, committed, transferred, startupProgress, [&](const Project::LaunchedApiProgress& progress) {
                                if (progress.launch)
                                {
                                    last.pid = progress.launch->pid;
                                    last.creationFileTime = progress.launch->creationFileTime;
                                }
                                api.launchProgress = Utf8ToWide(Ksword::Evidence::WriteJson(Project::LaunchedApiProgressJson(progress)));
                                api.launchCleanupComplete = progress.cleanupComplete;
                                api.launchCleanupError = progress.cleanupError;
                                // 正常入口owner退出是交接，不能把正在启动的API会话显示为停止。
                                api.cleanupInProgress = api.cleanupInProgress ||
                                    (progress.error && progress.cleanupAttempted && !progress.cleanupComplete);
                                if (progress.error && api.failure.empty())
                                {
                                    // stage后续会进入清退；首错只在第一次真实失败时冻结。
                                    last.processStage = progress.stage;
                                    last.processError = progress.error;
                                    api.failure = StageFailureText(progress.stage, progress.error);
                                }
                                std::lock_guard lock(mutex); // UI只读事实快照，不查询当前PID。
                                status.capture.pid = last.pid;
                                status.capture.creationFileTime = last.creationFileTime;
                                status.api->launchProgress = api.launchProgress;
                                status.api->failure = api.failure;
                                status.api->cleanupInProgress = api.cleanupInProgress;
                                status.api->launchCleanupComplete = api.launchCleanupComplete;
                                status.api->launchCleanupError = api.launchCleanupError;
                                status.capture.processStage = last.processStage;
                                status.capture.processError = last.processError;
                            }, controlProgress, &run);
                        if (!run.retainedSources)
                        {
                            run = launched.api; // 未进入cooperative核心的bootstrap拒绝；已登记来源始终留在原槽。
                        }
                        api.launchCleanupComplete = launched.cleanupComplete;
                        api.launchCleanupError = launched.cleanupError;
                        if (launched.error && api.failure.empty())
                        {
                            last.processStage = launched.stage;
                            last.processError = launched.error;
                            api.failure = StageFailureText(launched.stage, launched.error);
                        }
                    }
                    else
                    {
                        (void)Project::CaptureCooperativeApi(project,
                            {last.pid, last.creationFileTime, request.api->durationMs, title, frozen.revisionId, request.api->captureAgentEtw, mode,
                                {}, request.api->autoTransfer, request.api->networkTraffic, transferControl,
                                preFilter, request.api->networkAcceptPacket, request.api->etwAcceptRecord, request.api->initialTarget}, stop,
                            ready, committed, transferred, startupProgress, controlProgress, &run);
                    }
                    if (request.api->networkTraffic || run.networkTraffic)
                    {
                        // 原采集Close后搬运同采样网络回执；页面不重新查询现场或按API结果补造网络状态。
                        const auto receipt = Project::ApiCaptureNetworkJson(run.networkTraffic);
                        api.networkTraffic = Utf8ToWide(Ksword::Evidence::WriteJson(receipt));
                        api.networkPublishedOrdinal = PublishedSourceOrdinal(receipt, "raw-network");
                    }
                    last.projectId = frozen.projectId;
                    if (last.sampleId.empty()) last.sampleId = run.sample.sampleId;
                    // 原receipt所有来源及raw-native异常事务全清前保留writer，API终段保持首次冻结值。
                    if (request.api->captureAgentEtw || run.etw)
                    {
                        // 原采集已Close；全文保留setup/archive/checkpoint及Incomplete，页面沿原详情复制导出。
                        const auto receipt = Project::ApiCaptureEtwJson(run.etw);
                        api.agentEtw = Utf8ToWide(Ksword::Evidence::WriteJson(receipt));
                        api.etwPublishedOrdinal = PublishedSourceOrdinal(receipt, "raw-etw");
                    }
                    ApplyCooperativeReceipt(next, run, false); // 首次回执先投影；原writer尚未释放，不独立重开读回。
                    if (last.processError)
                    {
                        last.state = LiveCaptureState::Failed; // 默认空管道回执不能把启动故障投影为成功。
                    }
                }
            }
        } catch (...) {
            workerFailed = true;
            last.state = LiveCaptureState::Failed;
            last.archive = {Project::ProjectError::IoError, ERROR_GEN_FAILURE, "lightCooperativeApiWorker"};
            try
            {
                if (api.failure.empty())
                {
                    // 已知目标进程错误时写明阶段；否则是监控后台意外中止，内部名与错误码放末尾括号。
                    api.failure = last.processError ? L"目标进程操作失败（" + WideAscii(last.processStage) + L"，错误 " + std::to_wstring(last.processError) + L"）"
                        : L"API 监控意外中止（lightCooperativeApiWorker，错误 " + std::to_wstring(ERROR_GEN_FAILURE) + L"）";
                }
            }
            catch (...)
            {
                // 诊断分配失败也必须进入下方清退等待，不能先析构仍被Handoff借用的writer。
            }
        }
        while (!run.CleanupTerminal())
        {
            next.cleanupPending = true;
            api.cleanupUnconfirmed = true;
            api.cleanupInProgress = false;
            try
            {
                api.captureRecovery = Utf8ToWide(Ksword::Evidence::WriteJson(run.CleanupJson())); // 只复制当前恢复缓存，不读盘。
                {
                    std::lock_guard lock(mutex); // 同步原意图和恢复值；旧terminal及API终段保持不变。
                    api.controlRevision = status.api->controlRevision;
                    api.pauseRequested = status.api->pauseRequested;
                    status = next;
                }
            }
            catch (...)
            {
                // 诊断失败不阻止既有目录接收显式重试；最小状态更新不复制字符串或回执。
                std::lock_guard lock(mutex);
                status.cleanupPending = true;
                status.api->cleanupUnconfirmed = true;
                status.api->cleanupInProgress = false;
            }
            try
            {
                RegisterCleanup(); // API已清但异常归档未清，也由原后台目录提供显式再次清退。
                std::unique_lock lock(mutex);
                wake.wait(lock, [&] { return retryRevision > attemptedRetry; });
                const auto revision = retryRevision; // 本次实际请求；执行后再发布完成代次。
                status.cleanupPending = false;
                status.api->cleanupInProgress = true;
                lock.unlock();
                try
                {
                    run.RetryCleanup(); // 同一原receipt统一恢复API/ETW/网络/Handoff，异常事务借原writer补完。
                }
                catch (...)
                {
                    // 各来源保留自己的当前失败；这里只等待用户下一次明确重试，不自动重发磁盘写入或ACK。
                }
                lock.lock();
                attemptedRetry = revision; // 即使恢复抛出也消费本代次；下一轮仅等待新的显式请求。
                status.api->cleanupInProgress = false;
                status.api->cleanupUnconfirmed = !run.CleanupTerminal();
                status.cleanupPending = !run.CleanupTerminal();
                wake.notify_all(); // 原退休登记取得本代次真实结论，未清时保留worker及writer。
            }
            catch (...)
            {
                ::Sleep(100); // 登记失败仍停放原worker；此分支不发出归档写入或ACK。
            }
        }
        project.Close(); // 真实资源责任终态后归还writer；不可重试归档失败仍由run.Incomplete/原CleanupJson保留。
        next.cleanupPending = false;
        api.cleanupInProgress = false;
        api.cleanupUnconfirmed = !run.CleanupTerminal() || (api.launched && api.launchCleanupComplete != true);
        if (receiptStarted)
        {
            try
            {
                ApplyCooperativeReceipt(next, run); // writer归还后沿既有读回路径；首次采集结果仍用原run。
                api.cleanupUnconfirmed = !run.CleanupTerminal() || (api.launched && api.launchCleanupComplete != true);
                api.captureRecovery = Utf8ToWide(Ksword::Evidence::WriteJson(run.CleanupJson())); // 当前恢复与首次终态并列。
                api.details += L"\r\n技术信息（收尾记录）：" + api.captureRecovery;
            }
            catch (...)
            {
                last.state = LiveCaptureState::Failed; // 独立读回/显示失败不推翻已经确认的资源清退。
                last.archive = {Project::ProjectError::IoError, ERROR_GEN_FAILURE, "lightCooperativeApiReadback"};
            }
        }
        if (workerFailed)
        {
            last.state = LiveCaptureState::Failed;
            last.archive = {Project::ProjectError::IoError, ERROR_GEN_FAILURE, "lightCooperativeApiWorker"};
        }
        next.active = false;
        std::lock_guard lock(mutex);
        // 保留最后发布的UI意图用于解释终态；工作线程的旧局部快照不能覆盖它。
        api.controlRevision = status.api->controlRevision;
        api.pauseRequested = status.api->pauseRequested;
        status = std::move(next);
        wake.notify_all(); // 显式退休重试可观察最终退出，不等待已结束worker再次唤醒。
        if (transferControl) transferControl->DeactivateMembers(); // 保留本轮最终目标/成员结果，迟到发布不能恢复资格。
    }

    // 不打开源进程；只由这一工作线程持有文件游标和项目写租约。
    void RunApi(const NativeLiveRequest& request) {
        namespace Project = Ksword::BehaviorAnalysis;
        const auto& source = *request.api;
        const auto& frozen = *request.project;
        NativeLiveSnapshot next;
        auto& last = next.capture;
        next.api.emplace();
        next.api->manifestPath = frozen.manifestPath;
        next.api->sourcePath = source.path;
        next.api->sourceSessionId = source.sessionIdentity;
        last.pid = request.pid;
        last.creationFileTime = source.creationFileTime;
        last.archiveRequested = true;
        const auto publish = [&](bool active) {
            next.active = active;
            auto snapshot = next;
            std::lock_guard lock(mutex);
            status = std::move(snapshot);
        };

        Project::ProjectDocument project;
        std::optional<Passive::PassiveApiCapture> capture(std::in_place);
        bool begun = false;
        bool finished = false;
        const auto finish = [&](std::string_view reason) {
            finished = true; // Finish 可能推进持久边界，同一次调用异常后不重试写入。
            capture->Finish(project, last.sampleId, reason);
        };
        try {
            if (StopRequested()) {
                last.state = LiveCaptureState::Stopped;
            } else {
                const int size = static_cast<int>(source.path.size());
                const int bytes = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                    source.path.data(), size, nullptr, 0, nullptr, nullptr);
                std::string path(static_cast<std::size_t>(bytes), '\0');
                if (bytes <= 0 || !::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                        source.path.data(), size, path.data(), bytes, nullptr, nullptr)) {
                    last.archive = {Project::ProjectError::InvalidArgument, ::GetLastError(), "apiArchivePathEncoding"};
                } else {
                    last.archive = project.Open(frozen.manifestPath, Project::ProjectAccess::ReadWrite);
                }
                if (!last.archive) last.state = LiveCaptureState::Failed;
                else if (StopRequested()) last.state = LiveCaptureState::Stopped;
                else {
                    Project::SampleInfo sample;
                    Passive::PassiveApiStartStage stage{};
                    // title：跟随 JSONL 文件的采样短标题，写进项目存档；与主程序一致，只写“PID n”，不储存界面语言。
                    const auto title = std::string("PID ") + std::to_string(request.pid);
                    last.archive = capture->BeginProject(project, {path, frozen.projectId, frozen.revisionId, title,
                        {source.sessionIdentity, static_cast<std::uint32_t>(request.pid), source.creationFileTime}, 0, false, ApiPreFilter(source)},
                        sample, last.sessionEpoch, stage);
                    if (!last.archive) last.state = LiveCaptureState::Failed;
                    else {
                        last.sampleId = std::move(sample.sampleId);
                        begun = true;
                        last.projectId = frozen.projectId;
                        next.api->sampleDescriptionHash = std::move(sample.descriptionHash);
                        last.state = LiveCaptureState::Running;
                        std::string_view reason = "requested";
                        while (!StopRequested()) {
                            if (!capture->Tick(project, last.sampleId)) {
                                reason = capture->FailureReason();
                                break;
                            }
                            next.api->details = ApiReceiptText(*capture, last.verifiedSegments);
                            publish(true);
                            std::unique_lock lock(mutex);
                            wake.wait_for(lock, LiveCapture::kPollInterval, [&] { return StopRequested(); });
                        }
                        last.state = LiveCaptureState::Stopping;
                        publish(true);
                        finish(reason);
                        last.state = capture->Incomplete() ? LiveCaptureState::Failed : LiveCaptureState::Stopped;
                        next.api->details = ApiReceiptText(*capture, last.verifiedSegments);
                    }
                }
            }
        } catch (...) {
            if (begun && !finished) {
                try { finish("worker-error"); } catch (...) {}
            }
            last.state = LiveCaptureState::Failed;
            last.archive = {Project::ProjectError::IoError, ERROR_GEN_FAILURE, "lightApiWorker"};
        }
        capture.reset();
        project.Close();
        publish(false);
    }

    // 推进活动会话。原生句柄的所有方法始终由当前线程串行调用。
    void Run(const NativeLiveRequest& request) {
        LiveCapture capture; // 当前工作的唯一采集对象。
        LiveCaptureRequest frozen; // 工作线程核对后的真实查询目标。
        LiveCaptureStatus last; // 采集和失败回执。
        try {
            if (!Freeze(request, frozen, last)) {
                last.state = LiveCaptureState::Failed;
                Publish(std::move(last), false);
                return;
            }
            if (StopRequested()) {
                capture.RequestStop();
            }
            last = capture.Start(frozen);
            Publish(last);
            while (last.state != LiveCaptureState::Stopped && last.state != LiveCaptureState::Failed) {
                const bool stopping = StopRequested(); // 本轮是否已有停止请求。
                if (stopping) {
                    capture.RequestStop();
                }
                auto update = last.state == LiveCaptureState::CleanupPending ? RetryCleanup(capture, last) : capture.Poll();
                last = update.status;
                Ingest(std::move(update));
                if (last.state == LiveCaptureState::Running && !stopping) {
                    std::unique_lock lock(mutex); // 只有活动间隙需要等待下一轮。
                    wake.wait_for(lock, LiveCapture::kPollInterval, [&] { return StopRequested() || wantProjection; });
                }
            }
        } catch (...) {
            // 后台投影或请求失败后仍回读采集并清退同一对象。
            auto update = capture.Stop();
            while (update.status.state == LiveCaptureState::Stopping ||
                   update.status.state == LiveCaptureState::CleanupPending) {
                if (update.status.state == LiveCaptureState::CleanupPending) {
                    Publish(update.status);
                    update = RetryCleanup(capture, update.status);
                } else {
                    update = capture.Poll();
                }
            }
            last = std::move(update.status);
            last.state = LiveCaptureState::Failed;
            last.processStage = "live-worker";
            last.processError = ERROR_GEN_FAILURE;
        }
        Publish(std::move(last), false);
    }
};

NativeLiveSession::~NativeLiveSession() {
    BeginRetirement();
}

DWORD NativeLiveSession::Start(NativeLiveRequest request) {
    if (retiring_ || !Ready()) {
        return ERROR_BUSY;
    }
    // 所有输入均为页面冻结值。严格附加必须独立确认，不能落入文件或合作准入。
    bool invalidApi = false; // 合并同一请求的即时准入结果，不进行系统查询或装载。
    if (request.api) {
        const auto& source = *request.api; // 本次来源模式与强实例参数。
        const bool live = source.cooperative || source.explicitAttachment || source.launched; // 三种活采共用原worker。
        invalidApi = request.provider.has_value() || !request.project || (!source.launched && !source.creationFileTime) ||
            (source.launched && (source.cooperative || source.explicitAttachment || source.attachmentConfirmed ||
                (source.executable.empty() && source.powerShellCommand.empty()) ||
                (!source.executable.empty() && !source.powerShellCommand.empty()) || source.creationFileTime || request.pid)) ||
            (!source.launched && (!source.executable.empty() || source.entryRva.has_value() ||
                !source.powerShellCommand.empty() || !source.launchArguments.empty() || source.launchAdministrator ||
                source.launchExplorerParent || source.holdAtStart)) ||
            (source.explicitAttachment && (!source.attachmentConfirmed || source.cooperative)) ||
            (!source.explicitAttachment && source.attachmentConfirmed);
        if (live) {
            invalidApi = invalidApi || (!source.launched && (request.pid <= 4 || request.pid == ::GetCurrentProcessId())) ||
                !source.path.empty() || source.sessionIdentity != 0; // DWORD时长：0持续、正数有限。
        } else {
            invalidApi = invalidApi || source.path.empty() || !source.sessionIdentity || source.durationMs != 0 ||
                source.networkTraffic.has_value() || source.captureAgentEtw; // JSONL只跟随文件，不启用网络或配套ETW源。
        }
    }
    if ((!request.pid && !(request.api && request.api->launched)) || invalidApi || (!request.api && request.project && !request.provider)) {
        return ERROR_INVALID_PARAMETER;
    }
    try {
        const auto lease = Ui::TryAcceptBackgroundWork(); // 与现有关闭协调器共享准入和计数。
        if (!lease) {
            return ERROR_OPERATION_ABORTED;
        }
        auto next = std::make_shared<Shared>(); // 线程只捕获稳定的会话值和请求。
        next->status.active = true;
        next->status.capture.pid = request.pid;
        if (request.api) {
            next->status.capture.creationFileTime = request.api->creationFileTime;
            // 按字段冻结来源回执，新增恢复字段不会错移项目、会话或合作准入身份。
            next->status.api.emplace();
            next->status.api->manifestPath = request.project->manifestPath;
            next->status.api->sourcePath = request.api->path;
            next->status.api->sourceSessionId = request.api->sessionIdentity;
            next->status.api->cooperative = request.api->cooperative;
            next->status.api->explicitAttachment = request.api->explicitAttachment;
            next->status.api->durationMs = request.api->durationMs;
            next->status.api->launched = request.api->launched;
            next->status.api->executable = request.api->executable;
            next->status.api->launchArguments = request.api->launchArguments;
            next->status.api->powerShellCommand = request.api->powerShellCommand;
            next->status.api->launchAdministrator = request.api->launchAdministrator;
            next->status.api->launchExplorerParent = request.api->launchExplorerParent;
            next->status.api->holdAtStart = request.api->holdAtStart;
            next->status.api->captureAgentEtw = request.api->captureAgentEtw; // 启动失败仍保留本轮策略。
            if (request.api->cooperative || request.api->explicitAttachment || request.api->launched)
            {
                next->transferControl = std::make_shared<Ksword::BehaviorAnalysis::ApiTransferControl>();
                next->status.api->transferControlAvailable = true;
            }
        }
        std::thread([next, lease, request = std::move(request)] {
            try {
                if (request.api && (request.api->cooperative || request.api->explicitAttachment || request.api->launched))
                {
                    next->RunCooperativeApi(request); // 启动来源仍沿本端唯一worker串行写入项目。
                }
                else if (request.api)
                {
                    next->RunApi(request);
                }
                else
                {
                    next->Run(request);
                }
            } catch (...) {
                std::lock_guard lock(next->mutex);
                next->status.active = false;
                next->status.capture.state = LiveCaptureState::Failed;
                if (!next->status.capture.processError)
                {
                    next->status.capture.processStage = "live-worker";
                    next->status.capture.processError = ERROR_GEN_FAILURE;
                }
                if (next->status.api)
                {
                    next->status.api->cleanupInProgress = false; // worker已返回，不能显示自动清退仍在推进。
                    if (next->status.api->failure.empty())
                    {
                        next->status.api->failure = StageFailureText(next->status.capture.processStage,
                            next->status.capture.processError);
                    }
                }
                // 保留原控制对象及其未结清目标，不因工作线程异常丢弃恢复责任。
                next->wake.notify_all();
            }
        }).detach();
        session_ = std::move(next);
        ++generation_; // 只在新会话实际受理后换代。
    } catch (...) {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    return ERROR_SUCCESS;
}

void NativeLiveSession::Stop() {
    if (session_) {
        session_->RequestStop();
        if (ReadStatus().cleanupPending) {
            Ui::BackgroundWorkRegistry::global().retry(true);
        }
    }
}

bool NativeLiveSession::ApiControlAvailable() const
{
    if (!session_ || retiring_) return false;
    const std::lock_guard lock(session_->mutex);
    return !session_->stop.load() && ApiControlReady(session_->status, session_->transferControl);
}

LightCaptureExecutionSnapshot NativeLiveSession::ReadApiExecution() const
{
    LightCaptureExecutionSnapshot result;
    if (!session_) return result;
    const std::lock_guard lock(session_->mutex);
    result.projectId = session_->status.capture.projectId;
    result.sampleId = session_->status.capture.sampleId;
    if (!session_->transferControl) return result;
    result.resultSource = session_->transferControl; // 停止后仍可按原owner/revision读终态，不借用下一轮控制器。
    const auto& control = *session_->transferControl;
    result.states = control.ReadExecutionStates(); // 结果归属由请求冻结身份决定，不依赖活动entries。
    result.active = !retiring_ && !session_->stop.load() && session_->status.active &&
        ApiControlReady(session_->status, session_->transferControl);
    if (!result.active) return result;
    for (const auto& entry : control.ReadExecutionEntries())
    {
        const auto member = control.ReadMemberState(entry.control.pid, entry.control.processCreationTime);
        if (member && member->active && member->tracking && member->trackingRequested && !member->cleanupPending &&
            member->sampleId == result.sampleId && entry.owner.sampleId == result.sampleId &&
            member->sessionId == entry.owner.sessionId && member->epoch == entry.owner.epoch &&
            member->backendInstanceId == entry.owner.backendInstanceId && MemberTargetReady(control, *member))
        {
            result.entries.push_back(entry);
        }
    }
    return result;
}

bool NativeLiveSession::SubmitApiExecution(Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionRequest& request)
{
    using Control = Ksword::BehaviorAnalysis::ApiTransferControl;
    if (!session_ || retiring_) return false;
    const std::lock_guard lock(session_->mutex);
    if (session_->stop.load() || !session_->status.active || !session_->transferControl ||
        !ApiControlReady(session_->status, session_->transferControl) ||
        request.displayed.owner.sampleId != session_->status.capture.sampleId) return false;
    auto& control = *session_->transferControl;
    const auto& entry = request.displayed;
    const auto member = control.ReadMemberState(entry.control.pid, entry.control.processCreationTime);
    if (!member || !member->active || !member->tracking || !member->trackingRequested || member->cleanupPending ||
        member->sampleId != entry.owner.sampleId || member->sessionId != entry.owner.sessionId ||
        member->epoch != entry.owner.epoch || member->backendInstanceId != entry.owner.backendInstanceId ||
        !MemberTargetReady(control, *member)) return false;
    std::uint64_t revision = 0;
    for (const auto& state : control.ReadExecutionStates())
    {
        if (state.request.displayed.owner.backendInstanceId == entry.owner.backendInstanceId)
        {
            revision = (std::max)(revision, state.request.revision); // 含被取消的原步进修订；接纳/在途冲突统一由原控制器判断。
        }
    }
    if (revision == UINT64_MAX) return false;
    auto submitted = request;
    submitted.revision = revision + 1; // 只分配原控制器修订；停点核验及全部现场操作归原worker。
    if (!control.PublishExecution(std::move(submitted))) return false;
    request.revision = revision + 1; // 只回传真实接纳的修订，UI不得按成员或动作猜测最近回执。
    return true;
}

bool NativeLiveSession::SetApiTransferPaused(bool paused)
{
    if (!session_ || retiring_) {
        return false;
    }
    std::lock_guard lock(session_->mutex); // 与停止、终态和下一轮准入串行，发布后立即返回。
    auto& status = session_->status;
    if (session_->stop.load() || !ApiControlReady(status, session_->transferControl)) {
        return false;
    }
    const auto intent = session_->transferControl->Read();
    bool released = false; // Continue同时显式放行本轮用户选择保留的启动目标。
    if (!paused)
    {
        for (const auto& target : session_->transferControl->ReadTargets())
        {
            if (target.sampleId == status.capture.sampleId && CanContinueApiTarget(target))
            {
                released = session_->transferControl->ReleaseTarget(target.requestId) || released;
            }
        }
    }
    if (!paused && !intent.paused) return released; // 未持有用户Pause就不发布全局Continue，避免提前放行尚未就绪的根。
    if (intent.revision == UINT64_MAX || (intent.paused == paused && intent.revision)) {
        return released;
    }
    const auto revision = intent.revision + 1;
    if (!session_->transferControl->Publish(revision, paused)) {
        return false;
    }
    status.api->controlRevision = revision;
    status.api->pauseRequested = paused;
    return true;
}

// 运行中显式添加只发布拥有型意图，实际附加/注入/恢复由原worker串行处理。
bool NativeLiveSession::SubmitApiTarget(std::uint64_t generation, Ksword::BehaviorAnalysis::ApiTargetRequest request)
{
    if (!session_ || retiring_ || generation != generation_) return false;
    const std::lock_guard lock(session_->mutex);
    return !session_->stop.load() && ApiControlReady(session_->status, session_->transferControl) &&
        session_->transferControl->SubmitTarget(std::move(request));
}

// UI读取纯内存快照；Queued与Ready分开，不能按提交成功显示已控制目标。
std::vector<Ksword::BehaviorAnalysis::ApiTargetState> NativeLiveSession::ReadApiTargets() const
{
    if (!session_) return {};
    const std::lock_guard lock(session_->mutex);
    return session_->transferControl ? session_->transferControl->ReadTargets() : std::vector<Ksword::BehaviorAnalysis::ApiTargetState>{};
}

// 输入已观测进程及采样身份；仅返回原控制器当前仍活动的对应成员事实。
std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::MemberState> NativeLiveSession::ReadApiMember(
    std::uint32_t pid, std::uint64_t creation, const std::string& sampleId) const
{
    if (!session_ || retiring_) return {};
    const std::lock_guard lock(session_->mutex);
    if (!session_->transferControl ||
        session_->status.capture.sampleId != sampleId) return {};
    auto state = session_->transferControl->ReadMemberState(pid, creation);
    if (!state || state->sampleId != sampleId) return {};
    if (!session_->status.active || session_->stop.load() || !state->active) {
        state->active = state->canPause = state->canResume = state->canStopTracking = state->canResumeTracking = false;
    }
    else if (!MemberTargetReady(*session_->transferControl, *state)) {
        state->canPause = state->canResume = state->canStopTracking = state->canResumeTracking = false;
    }
    return state; // 结束只撤资格，错误和实际清退状态继续供当前采样显示。
}

// 菜单冻结的owner/sample/epoch/backend必须仍匹配当前typed快照，动作资格逐项回读。
bool NativeLiveSession::SetApiMemberAction(const Ksword::BehaviorAnalysis::ApiTransferControl::MemberState& displayed,
    Ksword::BehaviorAnalysis::ApiTransferControl::MemberAction action)
{
    using Control = Ksword::BehaviorAnalysis::ApiTransferControl;
    if (!session_ || retiring_) return false;
    const std::lock_guard lock(session_->mutex);
    if (!session_->status.active || session_->stop.load() || !session_->transferControl ||
        session_->status.capture.sampleId != displayed.sampleId) return false;
    const auto current = session_->transferControl->ReadMemberState(displayed.pid, displayed.creationFileTime);
    if (!current || !current->active || current->sampleId != displayed.sampleId || current->sessionId != displayed.sessionId ||
        current->epoch != displayed.epoch || current->backendInstanceId != displayed.backendInstanceId ||
        current->requestRevision == UINT64_MAX || !MemberTargetReady(*session_->transferControl, *current)) return false;
    const bool allowed = action == Control::MemberAction::Pause ? current->canPause :
        action == Control::MemberAction::Resume ? current->canResume :
        action == Control::MemberAction::StopTracking ? current->canStopTracking :
        action == Control::MemberAction::ResumeTracking && current->canResumeTracking;
    return allowed && session_->transferControl->PublishMember(current->requestRevision + 1,
        current->pid, current->creationFileTime, action);
}

// 输入菜单/工具条冻结的完整线程身份，输出原worker事实；不按PID/TID近似匹配。
std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ThreadState> NativeLiveSession::ReadApiThread(
    const Ksword::BehaviorAnalysis::ApiTransferControl::ThreadTarget& target) const
{
    using Control = Ksword::BehaviorAnalysis::ApiTransferControl;
    if (!session_ || retiring_) return {};
    const std::lock_guard lock(session_->mutex); // 与原Shared状态保持同一生命周期，不执行I/O。
    if (!session_->status.active || session_->stop.load() || !session_->transferControl ||
        session_->status.capture.sampleId != target.sampleId) return {};
    const auto member = session_->transferControl->ReadMemberState(target.pid, target.processCreation);
    if (!member || !member->active || !member->tracking || !member->trackingRequested || member->cleanupPending ||
        !MemberTargetReady(*session_->transferControl, *member) ||
        member->sampleId != target.sampleId || member->sessionId != target.sessionId ||
        member->epoch != target.epoch || member->backendInstanceId != target.backendInstanceId) return {};
    auto state = session_->transferControl->ReadThreadState(target); // 原控制器的完整八字段键。
    if (state)
    {
        bool pending = false; // 新修订尚未被worker看到才关动作；实际恢复失败仍保留typed恢复资格。
        for (const auto& intent : session_->transferControl->ReadThreadIntents())
        {
            if (Control::Key(intent.target) == Control::Key(target))
            {
                pending = intent.revision > state->requestRevision;
                state->requestRevision = (std::max)(state->requestRevision, intent.revision);
            }
        }
        // 点击已接纳但worker尚未应用时不复用旧能力；错误/票据状态仍保留供显示。
        if (pending || state->cleanupPending || !state->active || state->exited)
        {
            state->canPause = false;
            state->canResume = false;
        }
    }
    return state;
}

// 显式线程动作只交原控制器；原worker独占核验、挂起责任及恢复，不建立第二owner。
bool NativeLiveSession::SetApiThreadAction(const Ksword::BehaviorAnalysis::ApiTransferControl::ThreadTarget& target,
    Ksword::BehaviorAnalysis::ApiTransferControl::ThreadAction action)
{
    using Control = Ksword::BehaviorAnalysis::ApiTransferControl;
    const auto state = ReadApiThread(target); // 先按原Shared全部身份与typed资格校验，锁不嵌套。
    if (action != Control::ThreadAction::Query && (!state ||
        (action == Control::ThreadAction::Pause ? !state->canPause :
            action != Control::ThreadAction::Resume || !state->canResume))) return false;
    if (!session_ || retiring_) return false;
    const std::lock_guard lock(session_->mutex); // 发布前再次确认仍是活动采样。
    if (!session_->status.active || session_->stop.load() || !session_->transferControl ||
        session_->status.capture.sampleId != target.sampleId) return false;
    std::uint64_t revision = state ? state->requestRevision : 0; // 包含未被worker消费的最后修订。
    for (const auto& intent : session_->transferControl->ReadThreadIntents())
    {
        if (Control::Key(intent.target) == Control::Key(target))
        {
            if (action == Control::ThreadAction::Query) return true; // 同一选择不重复覆盖在途暂停/恢复。
            revision = (std::max)(revision, intent.revision);
        }
    }
    return revision != UINT64_MAX && session_->transferControl->PublishThread(revision + 1, target, action);
}

std::function<bool()> NativeLiveSession::ApiMemberReadVerifier(
    const Ksword::BehaviorAnalysis::ApiTransferControl::MemberState& displayed) const {
    if (!session_ || retiring_) return {};
    return [session = session_, displayed] {
        const std::lock_guard lock(session->mutex);
        if (!session->status.active || session->stop.load() || !session->transferControl ||
            session->status.capture.sampleId != displayed.sampleId) return false;
        const auto current = session->transferControl->ReadMemberState(displayed.pid, displayed.creationFileTime);
        return current && current->active && current->tracking && !current->clean && !current->cleanupPending &&
            MemberTargetReady(*session->transferControl, *current) &&
            current->trackingRequested && current->sampleId == displayed.sampleId &&
            current->sessionId == displayed.sessionId && current->epoch == displayed.epoch &&
            current->backendInstanceId == displayed.backendInstanceId && !current->sessionId.empty() &&
            !current->epoch.empty() && !current->backendInstanceId.empty();
    };
}

void NativeLiveSession::BeginRetirement() {
    retiring_ = true;
    if (session_) {
        session_->RequestStop();
    }
}

bool NativeLiveSession::Ready() const {
    if (!session_) {
        return true;
    }
    std::lock_guard lock(session_->mutex); // GUI 只回读工作线程的状态。
    if (session_->status.active || session_->status.cleanupPending ||
        (session_->status.api && session_->status.api->cleanupUnconfirmed))
    {
        return false;
    }
    const auto targets = session_->transferControl ? session_->transferControl->ReadTargets()
        : std::vector<Ksword::BehaviorAnalysis::ApiTargetState>{}; // 原集合的clean事实，不能由worker结束推断。
    return std::all_of(targets.begin(), targets.end(), [](const auto& target) { return target.cleanupComplete; });
}

void NativeLiveSession::CancelRetirement() {
    retiring_ = false;
}

void NativeLiveSession::RequestProjection() {
    if (!session_) {
        return;
    }
    {
        std::lock_guard lock(session_->mutex); // 一个布尔位合并同一窗口的多个刷新请求。
        session_->wantProjection = session_->status.active;
    }
    session_->wake.notify_all();
}

std::optional<NativeLiveProjection> NativeLiveSession::TakeProjection() {
    if (!session_) {
        return {};
    }
    std::lock_guard lock(session_->mutex); // 最新完整预览一次性交付给 GUI。
    return std::exchange(session_->projection, {});
}

NativeLiveSnapshot NativeLiveSession::ReadStatus() const {
    if (!session_) {
        return {};
    }
    std::lock_guard lock(session_->mutex); // 单次读取保留同一版本的状态和统计。
    auto snapshot = session_->status; // 显示层同样核对原目标集合；根回执clean不能掩盖追加目标未清。
    if (!snapshot.active && snapshot.api && session_->transferControl)
    {
        const auto targets = session_->transferControl->ReadTargets(); // 只读原控制器内存，不查询现场或重建owner。
        snapshot.api->cleanupUnconfirmed = snapshot.api->cleanupUnconfirmed ||
            std::any_of(targets.begin(), targets.end(), [](const auto& target) { return !target.cleanupComplete; });
    }
    return snapshot;
}

// 生成监控与事件页状态区、详情“技术信息”使用的监控状态全文。
// 调用：FormatLiveStatus(page.liveStatus)；入参 status：后台会话的只读快照；
// 返回：多行中文文本，第一行是结论（起点 + 状态），排查用的内部名、错误码和完整记录放在后面。
std::wstring FormatLiveStatus(const NativeLiveSnapshot& status) {
    const auto& capture = status.capture; // 本次已确认的目标和可用来源。
    if (status.api) {
        const NativeLiveApiReceipt& api = *status.api; // 本轮冻结的 API 监控回执，不读下一轮草稿。
        if (api.cooperative || api.explicitAttachment || api.launched) {
            // 第一行：监控起点 + 结论；失败优先，其次运行阶段，最后是结束后的结果。
            const bool failed = !api.failure.empty() || capture.processError != ERROR_SUCCESS; // 本轮是否已有失败原因。
            std::wstring text = api.launched ? (api.powerShellCommand.empty() ? L"启动程序" : L"PowerShell 命令") :
                api.explicitAttachment ? L"附加已有进程" : L"已装载监控组件的进程";
            std::wstring stateText; // 第一行的结论短语。
            if (failed)
            {
                stateText = L"监控未完成";
            }
            else if (status.active)
            {
                stateText = api.cleanupInProgress ? L"正在收尾" : api.agentReady ? L"正在监控" : L"正在等待监控组件就绪";
            }
            else
            {
                stateText = capture.state == LiveCaptureState::Failed ? L"监控未完成" : L"监控已结束";
            }
            text += L" · " + stateText;

            // 收尾情况：正在收尾 / 收尾未确认 / 已结束并恢复，三者只显示一种。
            if (api.cleanupInProgress)
            {
                text += L"\r\n正在结束监控并恢复目标进程";
            }
            else if (!status.active && api.cleanupUnconfirmed)
            {
                text += L"\r\n收尾未确认，暂时不能再次开始监控";
            }
            else if (!status.active && (api.cleanupComplete || api.launchCleanupComplete == true))
            {
                text += L"\r\n已结束并恢复目标进程";
            }

            // 失败原因：首个失败、保存失败、入口断点收尾错误；原始码已在各自末尾括号里。
            if (!api.failure.empty()) text += L"\r\n" + api.failure;
            if (!capture.archive) text += L"\r\n" + ArchiveFailureText(capture.archive);
            if (api.launchCleanupError)
            {
                text += L"\r\n入口断点收尾时出错（错误 " + std::to_wstring(api.launchCleanupError) + L"）";
            }

            // 目标进程：PID + 本地启动时间；启动程序模式在进程创建前显示等待。
            if (capture.pid && capture.creationFileTime)
            {
                text += L"\r\n目标进程：PID " + std::to_wstring(capture.pid) + L" · " + Ui::FormatStartedAt(capture.creationFileTime);
            }
            else
            {
                // 已经失败时保留未创建事实，不继续显示仍在等待目标。
                text += failed ? L"\r\n目标进程未创建" : L"\r\n正在等待目标进程启动";
            }
            if (const auto& startup = api.startup) // 当前运行或终态均沿用同一份最后已确认快照。
            {
                text += std::wstring(L"\r\n启动进度：") + StartupStageText(startup->stage) +
                    L"（用时 " + Ui::FormatDurationMilliseconds(static_cast<double>(startup->elapsedMs)) + L"）";
            }

            // 启动程序模式的本轮参数，选项名称与开始页的勾选框一致。
            if (api.launched)
            {
                if (api.powerShellCommand.empty())
                {
                    text += L"\r\n启动程序：" + api.executable;
                    if (!api.launchArguments.empty()) text += L"\r\n命令行参数：" + api.launchArguments;
                }
                else
                {
                    text += L"\r\nPowerShell 命令长度：" + std::to_wstring(api.powerShellCommand.size()) + L" 个字符";
                }
                text += L"\r\n以管理员权限启动：" + std::wstring(api.launchAdministrator ? L"是" : L"否") +
                    L" · 使用 Explorer 作为父进程：" + (api.launchExplorerParent ? L"是" : L"否") +
                    L" · 启动后先暂停主线程：" + (api.holdAtStart ? L"是" : L"否");
            }
            if (api.explicitAttachment || api.launched) {
                // 运行回调确认的真值立即显示；未完成字段等待终态，不借旧结果补齐。
                const auto fact = [&](bool value) {
                    return !value && status.active ? L"等待结果" : value ? L"是" : L"否";
                }; // 运行时默认false是尚未发布，不能显示成已确认的否。
                text += std::wstring(L"\r\n已确认目标进程：") + fact(api.attachmentIdentityVerified) +
                    L" · 已尝试装入监控组件：" + fact(api.agentLoadAttempted) +
                    L" · 已确认监控组件：" + fact(api.agentModuleVerified);
            }
            text += std::wstring(L"\r\n监控组件已就绪：") + (api.agentReady ? L"是" : L"否");
            text += L"\r\n监控时长：" + (api.durationMs ? Ui::FormatDurationMilliseconds(static_cast<double>(api.durationMs)) : std::wstring(L"持续到手动停止"));
            // 与开始页“同时记录 ETW 事件”勾选框同名，显示本轮冻结的选择而非当前草稿。
            text += std::wstring(L"\r\n同时记录 ETW 事件：") + (api.captureAgentEtw ? L"是" : L"否");

            // 自动跟踪：本端最后请求、是否已生效、已停下的目标数；序号只作排查，放括号里。
            if (api.transferControlAvailable)
            {
                text += L"\r\n自动跟踪：";
                text += api.pauseRequested ? L"已请求暂停全部" : api.controlRevision ? L"已请求继续全部" : L"未暂停";
                if (api.controlRevision && (!api.appliedControlRevision || *api.appliedControlRevision < api.controlRevision))
                {
                    text += L"，等待生效";
                }
                else if (api.controlRevision && api.appliedControlRevision == api.controlRevision)
                {
                    text += L"，已生效";
                }
                text += L" · 已停下 " + DisplayNumber(api.heldMembers) + L" 个目标";
                text += L"（请求序号 " + std::to_wstring(api.controlRevision) + L"，已生效序号 " +
                    DisplayNumber(api.appliedControlRevision) + L"）";
            }
            if (!api.details.empty()) text += L"\r\n" + api.details;

            // 技术信息：来源会话、就绪覆盖修订与采样 ID，只用于排查。
            std::wstring technical; // 一行内用“ · ”分隔的排查字段。
            if (api.sourceSessionId) technical += L"来源会话 " + std::to_wstring(api.sourceSessionId);
            if (api.readyCoverageRevision)
            {
                if (!technical.empty()) technical += L" · ";
                technical += L"就绪覆盖修订 " + std::to_wstring(*api.readyCoverageRevision);
            }
            if (!capture.sampleId.empty())
            {
                if (!technical.empty()) technical += L" · ";
                technical += L"采样 ID " + WideAscii(capture.sampleId);
            }
            if (!technical.empty()) text += L"\r\n技术信息：" + technical;
            if (api.launched && !api.launchProgress.empty())
            {
                text += L"\r\n技术信息（启动过程记录）：" + api.launchProgress; // 两端同一规范文档，复制导出保留完整字段。
            }
            if (!api.networkTraffic.empty())
            {
                // 原详情与搜索/复制共用规范全文，网络失败和空结果均按后端回执呈现。
                text += L"\r\n技术信息（网络流量记录）：\r\n" + api.networkTraffic;
            }
            if (!api.agentEtw.empty())
            {
                text += L"\r\n技术信息（ETW 记录）：\r\n" + api.agentEtw; // ETW独立结果沿现有全文详情展示。
            }
            // 目标进程操作的阶段名与错误码；与上面的首个失败通常相同，放最后作排查用。
            if (capture.processError) text += L"\r\n目标进程操作失败（" + WideAscii(capture.processStage) +
                L"，错误 " + std::to_wstring(capture.processError) + L"）";
            return text;
        }

        // 跟随 JSONL 文件：只根据文件内容判断，第一行写读取状态。
        const wchar_t* state = L"正在打开文件"; // 第一行的状态短语。
        switch (capture.state) {
        case LiveCaptureState::Running: state = L"正在跟随文件"; break;
        case LiveCaptureState::Stopping: state = L"正在停止并保存"; break;
        case LiveCaptureState::Stopped: state = L"已停止"; break;
        case LiveCaptureState::Failed: state = L"未完成"; break;
        default: break;
        }
        std::wstring text = std::wstring(L"跟随 JSONL 文件 · ") + state;
        text += L"\r\n只根据文件内容判断，无法确认监控组件的连接状态和覆盖范围";
        if (!capture.archive) text += L"\r\n" + ArchiveFailureText(capture.archive);
        if (capture.processError) text += L"\r\n" + StageFailureText(capture.processStage, capture.processError);
        text += L"\r\n目标进程：PID " + std::to_wstring(capture.pid) + L" · " + Ui::FormatStartedAt(capture.creationFileTime);
        if (!api.details.empty()) text += L"\r\n" + api.details;
        // 技术信息：来源会话、启动时间原值与采样 ID。
        text += L"\r\n技术信息：来源会话 " + std::to_wstring(api.sourceSessionId) +
            L" · FILETIME " + Ui::FormatFileTimeRaw(capture.creationFileTime);
        if (!capture.sampleId.empty()) text += L" · 采样 ID " + WideAscii(capture.sampleId);
        return text;
    }
    if (!capture.pid) {
        return {};
    }

    // ETW 监控：第一行是结论（监控状态），第二行是目标进程，第三行是计数与保存情况。
    const wchar_t* state = L"未知"; // 第一行的状态短语。
    switch (capture.state) {
    case LiveCaptureState::Idle: state = L"正在确认目标进程"; break;
    case LiveCaptureState::Running: state = L"正在监控"; break;
    case LiveCaptureState::Stopping: state = L"正在收尾"; break;
    case LiveCaptureState::CleanupPending: state = L"ETW 收尾失败，可再点“停止监控”重试"; break;
    case LiveCaptureState::Stopped: state = L"已停止"; break;
    case LiveCaptureState::Failed: state = L"监控失败"; break;
    }
    std::wstring text = state;
    if (capture.end == LiveCaptureEnd::TargetExited) {
        text += L" · 目标进程已退出";
    }
    if (capture.processError) {
        text += L" · " + StageFailureText(capture.processStage, capture.processError);
    }
    text += L"\r\n目标进程：PID " + std::to_wstring(capture.pid) + L" · " + Ui::FormatStartedAt(capture.creationFileTime);
    text += L"\r\n进程活动 " + std::to_wstring(capture.processIntervals) + L" 次 · ETW 事件 " + std::to_wstring(capture.etwObserved) +
        L" 条 · 已移出列表 " + std::to_wstring(status.previewEvicted) + L" 条";
    if (capture.etw) {
        namespace Etw = ks::r3::monitor;
        const auto& source = *capture.etw; // ETW 独立于进程采集报告覆盖。
        if (source.state == Etw::PassiveEtwState::Starting) {
            text += L" · ETW 正在启动";
        } else if (source.state == Etw::PassiveEtwState::CleanupPending) {
            // 停止会话与关闭跟踪的系统返回值，只在有值时放进括号。
            const auto& native = source.native;
            std::wstring codes; // “STOP 返回 N，CloseTrace 返回 N”。
            if (!native.stopStatuses.empty()) codes += L"STOP 返回 " + std::to_wstring(native.stopStatuses.back());
            if (native.closeAttempted)
            {
                if (!codes.empty()) codes += L"，";
                codes += L"CloseTrace 返回 " + std::to_wstring(native.closeStatus);
            }
            if (!codes.empty()) text += L" · ETW 收尾未完成（" + codes + L"）";
        } else if (source.state == Etw::PassiveEtwState::AccessDenied || source.state == Etw::PassiveEtwState::Failed ||
            source.state == Etw::PassiveEtwState::ProviderUnavailable) {
            const auto code = source.inputError ? source.inputError : !source.native.providers.empty() &&
                source.native.providers.front().status != ERROR_SUCCESS ? source.native.providers.front().status :
                source.native.startStatus ? source.native.startStatus : source.native.openStatus ? source.native.openStatus :
                source.native.processStatus; // 按实际失败阶段取原始回执。
            // 按失败类型写原因，原始错误码放末尾括号。
            const wchar_t* reason = source.state == Etw::PassiveEtwState::AccessDenied ? L"ETW 不可用：权限不足" :
                source.state == Etw::PassiveEtwState::ProviderUnavailable ? L"ETW 不可用：找不到该提供程序" : L"ETW 启动失败";
            text += std::wstring(L" · ") + reason + L"（错误 " + std::to_wstring(code) + L"）";
        }
        text += L" · 队列已满丢弃 " + std::to_wstring(source.queueDropped) + L" 条";
        if (source.native.statisticsKnown) {
            text += L" · ETW 丢失 " + std::to_wstring(source.native.eventsLost) + L" 条";
        } else {
            text += L" · ETW 丢失数量未知";
        }
    }
    // 保存情况：已保存段数、是否全部保存、保存失败原因。
    if (capture.archiveRequested) {
        text += L" · 已保存 " + std::to_wstring(capture.verifiedSegments) + L" 段采样数据";
        if (capture.finalCheckpoint) {
            text += L" · 已全部保存";
        } else if (!capture.archive) {
            text += L" · " + ArchiveFailureText(capture.archive);
        }
    }
    if (status.projectionError) {
        text += L" · 事件列表刷新失败";
    }
    return text;
}

} // namespace Ksword::Features::BehaviorAnalysis
