#include "NativeSessionApiFields.h"
#include "ApiTransferPresentation.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/ConfirmAction.h"
#include "../../Ui/ProcessPicker.h"
#include "../../Ui/TimeFormat.h"

#include <algorithm>
#include <limits>

namespace Ksword::Features::BehaviorAnalysis {
namespace project = Ksword::BehaviorAnalysis;
namespace {
// text为ASCII正十进制UTF-16文本，value输出无损数值；拒绝空、零、前导零及溢出。
bool Decimal(const std::wstring& text, std::uint64_t& value)
{
    if (text.empty() || text.front() == L'0')
    {
        return false;
    }
    value = 0;
    for (const auto ch : text) // 逐位检查避免wcstoull接受符号或部分合法前缀。
    {
        if (ch < L'0' || ch > L'9')
        {
            return false;
        }
        const auto digit = static_cast<unsigned>(ch - L'0'); // 当前十进制位。
        if (value > ((std::numeric_limits<std::uint64_t>::max)() - digit) / 10)
        {
            return false;
        }
        value = value * 10 + digit;
    }
    return value != 0;
}

// 输入原EDIT句柄，输出有界全文；无效句柄返回空，由Prepare明确拒绝。
std::wstring Input(HWND control)
{
    if (!::IsWindow(control))
    {
        return {};
    }
    wchar_t text[32]{}; // 身份最多20位，超长文本由后端拒绝，不能截断成合法PID。
    if (::GetWindowTextLengthW(control) >= 31)
    {
        return {};
    }
    const auto length = ::GetWindowTextW(control, text, 32); // 当次冻结的输入长度。
    return std::wstring(text, static_cast<std::size_t>(length));
}

// 输入UTF-8项目身份、规则诊断或版本，输出UTF-16；保留非ASCII错误文本。
std::wstring Wide(std::string_view text)
{
    if (text.empty())
    {
        return {};
    }
    const auto length = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), nullptr, 0); // 所需UTF-16长度，错误不截断成成功摘要。
    if (!length)
    {
        return L"（文字编码无效）";
    }
    std::wstring result(static_cast<std::size_t>(length), L'\0'); // 本次完整转换输出。
    if (!::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
        result.data(), length))
    {
        return L"（文字编码无效）";
    }
    return result;
}

// SourceText 返回 API 来源进程：“PID 1234 · 启动于 …”。
std::wstring SourceText(DWORD pid, std::uint64_t creation)
{
    return L"PID " + std::to_wstring(pid) + L" · " + Ui::FormatStartedAt(creation);
}

// DurationText 返回记录时长：0 为“一直记录，直到手动停止”，否则为“3 秒”等。
std::wstring DurationText(DWORD durationMs)
{
    return durationMs ? Ui::FormatDurationMilliseconds(static_cast<double>(durationMs)) : std::wstring(L"一直记录，直到手动停止");
}

// 输入原命中及所在段，返回同一详情中的原坐标与释义，不查询归档或重跑规则。
std::wstring RuleMatchText(std::uint64_t segment, const Ksword::BehaviorAnalysis::Rules::ApiPresetMatch& match)
{
    std::wstring text = L"\r\n最近命中：" + Wide(match.api) + L" · 规则 " + Wide(match.ruleId) +
        L"（第 " + std::to_wstring(segment) + L" 段第 " + std::to_wstring(match.rawSequence) +
        L" 条，源序号 " + std::to_wstring(match.sourceSequence) + L"）";
    text += ApiBehaviorDetails(ApiMatchBehaviors(match)); // 与活采总览共用全命中文档。
    return text;
}

// 运行与最终详情共用行为窗口，较早释义不因普通分类到达而消失，窗口外记录仍留在原归档。
std::wstring LatestRuleText(const project::CooperativeApiRuleReceipt& rules)
{
    std::wstring text = L"\r\n行为命中：" + std::to_wstring(rules.behaviorMatches) + L" 条";
    if (rules.behaviorMatches > rules.recentBehaviors.size())
    {
        text += L"（下面只列最近 " + std::to_wstring(rules.recentBehaviors.size()) + L" 条）";
    }
    for (const auto& behavior : rules.recentBehaviors)
    {
        text += RuleMatchText(behavior.segmentOrdinal, behavior.match);
    }
    if (!rules.latest)
    {
        return text;
    }
    if (!rules.recentBehaviors.empty())
    {
        const auto& last = rules.recentBehaviors.back(); // 仅同段同原记录才去掉最新项重复。
        if (last.segmentOrdinal == rules.latestSegment && last.match.rawSequence == rules.latest->rawSequence &&
            last.match.sourceSequence == rules.latest->sourceSequence && last.match.ruleId == rules.latest->ruleId)
        {
            return text;
        }
    }
    return text + RuleMatchText(rules.latestSegment, *rules.latest);
}

// StatusText 返回项目操作结果的技术描述“错误名 / 细节 / Win32 n”，只放在技术信息里。
std::wstring StatusText(const project::ProjectResult& value)
{
    return Wide(project::ProjectErrorName(value.error)) + L" / " + Wide(value.detail) + L" / Win32 " + std::to_wstring(value.nativeError);
}

// ConfirmApiCapture 显示“注入 Agent 并采集”确认框；返回 true 表示用户确认。
bool ConfirmApiCapture(HWND parent, const std::wstring& identity, const std::wstring& path, DWORD durationMs,
    const std::wstring& projectDirectory)
{
    Ui::ConfirmActionRequest confirm;
    confirm.title = L"注入 Agent 并采集";
    confirm.heading = L"向 " + identity + L" 注入 Agent？";
    confirm.targets = {{L"来源进程", identity}};
    if (!path.empty()) confirm.targets.push_back({L"路径", path});
    confirm.targets.push_back({L"记录时长", DurationText(durationMs)});
    confirm.targets.push_back({L"写入", projectDirectory.empty() ? std::wstring(L"当前采样") : projectDirectory});
    confirm.consequence = L"KSword Agent 会加载到该进程并记录它的 API 调用，记录写入当前采样。";
    confirm.reversibility = L"可以随时点“停止 API 采集”卸载 Agent；调试会话不受影响。";
    confirm.confirmText = L"注入 Agent 并采集";
    return Ui::ConfirmAction(parent, confirm) && ::IsWindow(parent);
}
} // namespace

// 将在途身份与最后阶段写入详情文本，保留完整来源，避免把旧回执归到新请求。
std::wstring FormatLightNativeSessionApiProgress(const project::NativeBoundApiProgress& progress)
{
    const auto& startup = progress.startup; // 采集器发布的真实值，不依据按钮或包数猜测是否就绪。
    std::wstring text = L"\r\n\r\nAPI 采集：正在启动";
    text += L"\r\n来源进程：" + SourceText(progress.request.sourcePid, progress.request.sourceCreationFileTime);
    text += L"\r\n记录时长：" + DurationText(progress.request.durationMs);
    text += L"\r\n已用时：" + Ui::FormatDurationMilliseconds(static_cast<double>(startup.elapsedMs));
    text += L"\r\n最后完成的启动步骤：" + Wide(ks::winapi_monitor::CaptureStartupStageName(startup.stage));
    text += L"\r\n调试目标：PID " + std::to_wstring(progress.nativeTarget.pid);
    text += L"\r\n项目编号 / 采样编号：" + Wide(progress.projectId) + L" / " + Wide(progress.sampleId);
    text += L"\r\n就绪覆盖修订：" + (startup.coverageRevision ? std::to_wstring(startup.coverageRevision) : std::wstring(L"—"));
    return text;
}

// 输入同次回调借用的checkpoint与规则快照，输出单目标和执行集合共用的文本。
std::wstring FormatLightNativeSessionApiCheckpoint(const project::ProjectApiCheckpoint& checkpoint,
    const project::CooperativeApiRuleReceipt& rules)
{
    std::wstring text = L"\r\n\r\nAPI 记录已保存到第 " + std::to_wstring(checkpoint.ordinal) + L" 段（到第 " +
        std::to_wstring(checkpoint.rawEnd.lastSequence) + L" 条）";
    if (checkpoint.finalSegment) text += L"，已是最后一段";
    text += L"\r\n规则命中：" + std::to_wstring(rules.matchedRows) + L" 条";
    if (rules.failed)
    {
        text += L"\r\n规则加载失败：" + Wide(rules.configError);
    }
    text += LatestRuleText(rules);
    text += L"\r\n技术信息：采样 " + Wide(checkpoint.sampleId) + L" · 原包序号 " + std::to_wstring(checkpoint.lastSourceSequence);
    text += L"\r\n段 SHA-256：" + Wide(checkpoint.rawSha256);
    text += L"\r\n规则内容 SHA-256：" + Wide(rules.sourceSha256);
    return text;
}

bool PrepareLightNativeSessionApi(const std::wstring& pid, const std::wstring& creation,
    const std::wstring& duration, const project::NativeBoundApiTarget& nativeTarget,
    project::NativeBoundApiRequest& out, std::wstring& reason)
{
    std::uint64_t sourcePid = 0; // 完整解析后检查DWORD边界。
    std::uint64_t sourceCreation = 0; // 真实创建FILETIME。
    std::uint64_t durationMs = 0; // 本次有限区间，不能截断或默认回填。
    if (!Decimal(pid, sourcePid) || sourcePid > MAXDWORD || !Decimal(creation, sourceCreation) ||
        (duration != L"0" && !Decimal(duration, durationMs)) || durationMs > MAXDWORD)
    {
        reason = L"请选择来源进程，并填写记录时长（0 表示一直记录）。";
        return false;
    }
    project::NativeBoundApiRequest draft; // 仅成功时赋给out，草稿不携带上次授权。
    draft.sourcePid = static_cast<DWORD>(sourcePid);
    draft.sourceCreationFileTime = sourceCreation;
    draft.durationMs = static_cast<DWORD>(durationMs);
    draft.confirmed = true; // 临时执行同一纯值校验，实际输出撤销确认。
    if (project::ValidateNativeBoundApiRequest(draft, nativeTarget) != project::NativeBoundApiRejection::None)
    {
        reason = L"需要先附加调试目标；API 来源必须是另一个进程。";
        return false;
    }
    draft.confirmed = false;
    out = draft;
    reason.clear();
    return true;
}

bool CollectLightNativeSessionApi(HWND parent, HWND pid, HWND creation, HWND duration,
    const project::NativeBoundApiTarget& nativeTarget, project::NativeBoundApiRequest& out, std::wstring& reason)
{
    project::NativeBoundApiRequest draft; // 确认期间冻结来源与区间，后续编辑不改变本次请求。
    if (!PrepareLightNativeSessionApi(Input(pid), Input(creation), Input(duration), nativeTarget, draft, reason))
    {
        return false;
    }
    if (!ConfirmApiCapture(parent, SourceText(draft.sourcePid, draft.sourceCreationFileTime), {}, draft.durationMs, {}))
    {
        reason.clear(); // 用户取消，不算错误。
        return false;
    }
    draft.confirmed = true;
    out = draft;
    return true;
}

bool CollectLightNativeSessionApiFromPicker(HWND parent, HWND processPicker, HWND durationSeconds,
    const project::NativeBoundApiTarget& nativeTarget, const std::wstring& projectDirectory,
    project::NativeBoundApiRequest& out, std::wstring& reason)
{
    Ui::ProcessPickerSelection source; // source 用途：所选来源进程（PID + 启动时间）。
    std::wstring error;
    if (!Ui::ResolveProcessPickerSelection(processPicker, source, &error))
    {
        reason = error.empty() ? std::wstring(L"请选择要记录 API 的进程。") : error;
        return false;
    }
    if (!source.creationTime100ns)
    {
        reason = L"读不到所选进程的启动时间，无法锁定进程；请换一个进程或刷新列表。";
        return false;
    }
    std::uint64_t seconds = 0; // seconds 用途：记录时长（秒），0 表示一直记录。
    Ui::CountParseOptions options;
    options.minimum = 0;
    options.maximum = MAXDWORD / 1000;
    options.fieldName = L"记录时长";
    options.allowHexPrefix = false;
    if (!Ui::ParseDecimalCount(Ui::ReadControlText(durationSeconds), seconds, &error, options))
    {
        reason = error;
        return false;
    }
    project::NativeBoundApiRequest draft; // 复用同一纯值校验，确认期间冻结来源与时长。
    if (!PrepareLightNativeSessionApi(std::to_wstring(source.processId), std::to_wstring(source.creationTime100ns),
        std::to_wstring(seconds * 1000), nativeTarget, draft, reason))
    {
        return false;
    }
    const auto identity = Ui::FormatProcessIdentity(source.imageName.empty() ? std::wstring(L"进程") : source.imageName,
        source.processId, source.creationTime100ns);
    if (!ConfirmApiCapture(parent, identity, source.imagePath, draft.durationMs, projectDirectory))
    {
        reason.clear(); // 用户取消，不算错误。
        return false;
    }
    draft.confirmed = true;
    out = draft;
    return true;
}

std::wstring FormatLightNativeSessionApi(const project::NativeBoundApiResult& result)
{
    const auto& run = result.receipt; // 只使用本请求的回执，不读取文件或当前草稿。
    const auto& capture = run.capture; // 附加、卸载结果与保存结果分开。
    // 结论在前：是否开始、是否卸载干净、记录了多少。
    std::wstring conclusion = !result.accepted ? L"没有开始" : !capture.started ? L"没有就绪" :
        capture.cleanupComplete ? L"已结束，Agent 已卸载" : L"进行中或尚未确认卸载";
    std::wstring text = L"\r\n\r\nAPI 采集结果：" + conclusion;
    text += L"\r\n来源进程：" + SourceText(result.request.sourcePid, result.request.sourceCreationFileTime);
    text += L"\r\n记录时长：" + DurationText(result.request.durationMs);
    text += L"\r\n调试目标：PID " + std::to_wstring(result.nativeTarget.pid);
    if (!result.accepted)
    {
        text += L"\r\n原因：" + StatusText(result.admission) + L"（拒绝码 " + std::to_wstring(static_cast<unsigned>(result.rejection)) + L"）";
        return text; // 没有调用采集器，不输出默认成功的空结果。
    }
    text += L"\r\n收到 " + std::to_wstring(capture.received) + L" 个包，保存 " + std::to_wstring(run.archivedPackets) +
        L" 个，提交 " + std::to_wstring(run.committedSegments) + L" 段；规则命中 " + std::to_wstring(run.rules.matchedRows) + L" 条";
    for (const auto& error : capture.errors) // 原始错误文字完整保留。
    {
        text += L"\r\n采集错误：" + error;
    }
    if (run.rules.failed) text += L"\r\n规则加载失败：" + Wide(run.rules.configError);
    text += LatestRuleText(run.rules); // 最终结果里行为释义及其坐标仍可搜索、复制和导出。
    text += L"\r\n线程创建候选 " + std::to_wstring(run.transfers.candidateCount) + L" · APC 候选 " +
        std::to_wstring(run.transfers.apcCandidateCount) + L" · 上下文候选 " + std::to_wstring(run.transfers.contextCandidateCount) +
        L" · 已淘汰写入 " + std::to_wstring(run.transfers.evictedWrites);
    text += L"\r\nAPI 来源和调试目标分别记录；这里的结果只说明采集与保存情况。";

    // 技术信息：逐项原值，保留零值与各阶段错误。
    text += L"\r\n\r\nAPI 采集技术信息";
    const auto number = [&](const wchar_t* name, std::uint64_t value)
    {
        text += L"\r\n" + std::wstring(name) + L"：" + std::to_wstring(value);
    };
    const auto boolean = [&](const wchar_t* name, bool value)
    {
        text += L"\r\n" + std::wstring(name) + (value ? L"：是" : L"：否");
    };
    text += L"\r\n项目 / 采样：" + Wide(result.projectId) + L" / " + Wide(result.sampleId);
    text += L"\r\n来源启动时间原值：" + Ui::FormatFileTimeRaw(result.request.sourceCreationFileTime);
    text += L"\r\n调试目标启动时间原值：" + Ui::FormatFileTimeRaw(result.nativeTarget.creationFileTime);
    text += L"\r\n准入：" + StatusText(result.admission);
    text += L"\r\n采样绑定：" + StatusText(run.sampleStatus);
    number(L"综合退出码", static_cast<unsigned>(result.ExitCode()));
    number(L"采集退出码", static_cast<unsigned>(result.CaptureExitCode()));
    boolean(L"Agent 文件可用", run.agentPathAvailable);
    boolean(L"已尝试加载 Agent", capture.agentLoadAttempted);
    boolean(L"Agent 模块已核对", capture.agentModuleVerified);
    boolean(L"来源进程已核对", capture.attachmentIdentityVerified);
    if (capture.startup)
    {
        // 只显示采集器最后完成的启动步骤，失败后不因晚到的数据补成就绪。
        text += L"\r\n最后完成的启动步骤：" + Wide(ks::winapi_monitor::CaptureStartupStageName(capture.startup->stage));
        number(L"启动耗时（毫秒）", capture.startup->elapsedMs);
    }
    if (capture.readyCoverageRevision)
    {
        number(L"就绪覆盖修订", *capture.readyCoverageRevision);
    }
    boolean(L"采集已就绪", capture.started);
    boolean(L"完整记录到设定时长", capture.completedInterval);
    boolean(L"已取消", capture.cancelled);
    number(L"无效包", capture.invalidPackets);
    number(L"缓冲区丢包", capture.bufferDropped);
    boolean(L"Agent 已卸载", capture.cleanupComplete);
    boolean(L"已写停止标记", capture.stopWritten);
    const auto process = std::find_if(capture.processes.begin(), capture.processes.end(), [&](const auto& value)
    {
        return value.pid == result.request.sourcePid && value.creation == result.request.sourceCreationFileTime;
    }); // 只匹配真实来源进程，不从调试目标或首行回填。
    if (process != capture.processes.end())
    {
        boolean(L"管道已连接", process->connected);
        boolean(L"Hook 已安装", process->installed);
        boolean(L"Hook 已移除", process->removed);
        boolean(L"管道正常结束", process->cleanPipeEof);
        boolean(L"来源进程已退出", process->exited);
        text += L"\r\n卸载记录：" + Wide(Ksword::Evidence::WriteJson(project::ApiCaptureTerminationJson(*process)));
        number(L"管道错误", process->pipeError);
        if (process->connected)
        {
            number(L"来源会话", process->session);
            number(L"Agent 报告丢包", process->agentDropped);
        }
    }
    text += L"\r\n保存：" + StatusText(run.archiveStatus);
    number(L"收到的普通包", run.ordinaryPackets);
    number(L"保存的普通包", run.archivedPackets);
    number(L"保留线索", run.retainedClues);
    number(L"遗漏线索", run.omittedClues);
    if (run.archive.written)
    {
        number(L"写入字节位置", run.archive.written->byteOffset);
    }
    if (run.archive.flushed)
    {
        number(L"刷盘字节位置", run.archive.flushed->byteOffset);
        number(L"最后一条记录序号", run.archive.flushed->lastSequence);
    }
    text += L"\r\n规则集：" + Wide(run.rules.presetSet) + L"\r\n规则来源 SHA-256：" + Wide(run.rules.sourceSha256);
    return text;
}
} // namespace Ksword::Features::BehaviorAnalysis
