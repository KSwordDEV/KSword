#include "NativeSessionApiFields.h"
#include "ApiTransferPresentation.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/ConfirmAction.h"
#include "../../Ui/ProcessPicker.h"
#include "../../Ui/TimeFormat.h"

#include <algorithm>
#include <limits>
#include <string_view>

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

// CaptureErrorMessage 是共享采集代码一条英文错误的固定开头与中文说明。
struct CaptureErrorMessage {
    const wchar_t* prefix; // 英文错误的固定部分（不区分大小写比较开头）；后面跟的是参数。
    const wchar_t* what;   // 发生了什么。
    const wchar_t* action; // 用户能做什么；没有建议时为空串。
};

// kCaptureErrorMessages 是英文错误对照表，措辞与主程序 PassiveApiCaptureErrorText 的对照表一致，
// 按钮与区域名称换成 Light 界面上的说法（“重试收尾”、详情区）。固定部分互不为前缀。
constexpr CaptureErrorMessage kCaptureErrorMessages[] = {
    // shared/ApiMonitorCapture.cpp：启动与附加。
    {L"startup progress callback failed", L"监控启动时出现内部错误。", L"重新开始监控；反复出现时导出详情反馈。"},
    {L"child reader capacity exceeded", L"同时记录的子进程达到上限，之后的子进程没有记录。", L""},
    {L"open capture target", L"无法打开目标进程。", L"目标可能已退出或权限不足；确认它仍在运行，或以管理员身份运行 KSword。"},
    {L"capture target identity changed", L"目标进程已退出，这个 PID 现在属于另一个进程。", L"重新选择目标后再试。"},
    {L"child session lease unavailable", L"子进程正被另一个监控会话记录，这里没有重复记录。", L""},
    {L"foreign child session rejected", L"有子进程属于另一个监控会话，已跳过。", L""},
    {L"session lease unavailable", L"目标进程正被另一个监控会话记录。", L"先结束那个会话，再重新开始监控。"},
    {L"attachment target exited before admission", L"目标进程在附加完成前已经退出。", L"确认目标仍在运行后重试。"},
    {L"resident capture target exited", L"目标进程已经退出。", L"确认目标仍在运行后重试。"},
    {L"resident product Agent not verified", L"目标进程里没有找到已加载的监控组件。",
        L"确认目标进程已自行加载监控组件，或改用“附加进程”。"},
    {L"KSWORD_APIMON_COOPERATIVE_SESSION_V1 must name a private session directory", L"目标进程设置的会话文件夹无效。",
        L"把目标进程的环境变量 KSWORD_APIMON_COOPERATIVE_SESSION_V1 设为只有当前用户能访问的文件夹。"},
    {L"cooperative session directory rejected", L"目标进程设置的会话文件夹不能使用。", L"确认该文件夹存在，且只有当前用户能访问。"},
    {L"cooperative session requires the same user as the resident target", L"KSword 与目标进程由不同的用户运行。",
        L"用运行目标进程的同一个用户启动 KSword。"},
    {L"create cancellation event failed", L"无法创建停止监控用的系统对象。", L"重新开始监控；反复出现时导出详情反馈。"},
    {L"read controller SID failed", L"无法读取当前用户的身份。", L"重新开始监控；仍失败时以管理员身份运行 KSword。"},
    {L"remove old stop marker failed", L"无法删除上次监控留下的停止标记文件。", L"确认会话文件夹没有被其它程序占用后重试。"},
    {L"attached product Agent module not verified on the frozen target", L"注入后没能在目标进程里找到监控组件。",
        L"目标可能已退出或拒绝注入；重试，或检查安全软件是否拦截。"},
    {L"resident Agent coverage has no active observational hook", L"目标进程里的监控组件没有在记录任何 API。",
        L"重新开始监控；仍出现时检查过滤配置。"},
    {L"startup cancelled", L"监控在启动过程中被取消。", L""},
    {L"timed out waiting for authenticated Agent thread-scope transport confirmation", L"等待监控组件确认线程记录通道超时。",
        L"目标可能已退出或拒绝注入；重试，或检查安全软件是否拦截。"},
    {L"timed out waiting for resident Agent installation and verified coverage", L"等待目标进程里的监控组件就绪超时。",
        L"确认目标进程已自行加载监控组件后重试。"},
    {L"timed out waiting for HooksInstalled", L"等待监控组件在目标进程里装好超时。",
        L"目标可能已退出或拒绝注入；重试，或检查安全软件是否拦截。"},
    {L"Agent thread-scope transport unsupported or rejected", L"监控组件不支持按线程记录，或拒绝了这个请求。",
        L"确认程序目录里的监控组件与 KSword 是同一版本。"},
    {L"invalid capture request", L"启动参数没有通过检查。", L"重新选择监控方式和目标后再试。"},
    {L"API Monitor capture requires an x64 host", L"API 监控只能在 64 位 Windows 上运行。", L""},
    // shared/ApiMonitorCapture.cpp：记录过程。
    {L"verified packet callback failed", L"处理收到的 API 记录时出错，记录可能不完整。", L""},
    {L"invalid Resume producer state packet", L"收到一条无法识别的线程状态记录，记录可能不完整。", L""},
    {L"Agent failure", L"目标进程里的监控组件报告了错误。", L""},
    {L"destination return delivery unconfirmed", L"有一部分返回数据没能确认送达，记录可能不完整。", L""},
    {L"Agent thread scope exceeds the session configuration limit or has a different process identity",
        L"要记录的线程超过会话上限，或不属于目标进程。", L"减少要记录的线程后重试。"},
    {L"Agent stopped before requested interval", L"监控组件在设定时长结束前就停止了。", L"目标可能已经退出；已保存的记录仍可查看。"},
    {L"capture controller exception", L"监控过程中出现内部错误。", L"停止后重试；反复出现时导出详情反馈。"},
    {L"unknown capture controller exception; original session retained until cleanup", L"监控过程中出现内部错误，会话保留到收尾完成。",
        L"点“重试收尾”再试一次；完整说明见详情。"},
    {L"capture result publication failed; original session retained for explicit cleanup", L"监控结果没能交回界面，会话保留到收尾完成。",
        L"点“重试收尾”再试一次；完整说明见详情。"},
    // shared/ApiMonitorCapture.cpp：收尾。
    {L"could not confirm the exact target stop marker", L"没能确认目标进程收到了停止信号。", L"点“重试收尾”再试一次；完整说明见详情。"},
    {L"cannot retry original child stop", L"无法再次停止子进程里的监控。", L"点“重试收尾”再试一次；完整说明见详情。"},
    {L"cannot stop child", L"无法停止子进程里的监控。", L"点“重试收尾”再试一次；完整说明见详情。"},
    {L"original broker participant reader unavailable; retained process remains pending", L"有子进程的监控没能结束，仍在等待收尾。",
        L"点“重试收尾”再试一次；完整说明见详情。"},
    {L"resident target stop and drain not confirmed", L"没能确认目标进程里的监控已经停止、记录已经交完。",
        L"点“重试收尾”再试一次；完整说明见详情。"},
    {L"stop not confirmed for every target; stop markers retained for Agent retry", L"没能确认每个目标进程里的监控都已停止，停止标记已保留。",
        L"点“重试收尾”再试一次；完整说明见详情。"},
    {L"capture cleanup exception; stop confirmation unavailable", L"收尾时出现内部错误，无法确认监控已经停止。",
        L"点“重试收尾”再试一次；完整说明见详情。"},
    {L"capture before-cleanup callback exception; API cleanup attempted", L"收尾前的处理出错，已继续结束 API 记录。", L""},
    // 注入辅助代码（经同一错误列表上报）。
    {L"OpenProcess Agent injection", L"无法打开目标进程进行注入。", L"以管理员身份运行 KSword，或换一个目标。"},
    {L"OpenProcess Agent target", L"无法打开目标进程进行注入。", L"以管理员身份运行 KSword，或换一个目标。"},
    {L"remote Agent load failed or timed out", L"监控组件没能装入目标进程，或装入超时。",
        L"目标可能是受保护进程或被安全软件拦截；换一个目标，或以管理员身份运行 KSword。"},
    {L"Agent loader identity notification failed", L"监控组件装入后没能确认目标进程的身份。",
        L"目标可能已退出或拒绝注入；重试，或检查安全软件是否拦截。"},
    {L"R0 Agent injection failed", L"通过驱动注入监控组件失败。", L"确认 KSword 驱动已加载后重试。"},
    {L"Agent DLL does not match target architecture", L"监控组件与目标进程的位数不一致。", L"32 位目标需要程序目录里有 APIMonitor_x86.dll。"},
    {L"Agent DLL architecture does not match target process", L"监控组件与目标进程的位数不一致。",
        L"32 位目标需要程序目录里有 APIMonitor_x86.dll。"},
    {L"R0 Agent DLL does not match target architecture", L"监控组件与目标进程的位数不一致。",
        L"32 位目标需要程序目录里有 APIMonitor_x86.dll。"},
    {L"unsupported target architecture", L"KSword 不支持目标进程的处理器架构。", L""},
    {L"target process identity changed", L"目标进程已退出，这个 PID 现在属于另一个进程。", L"重新选择目标后再试。"},
    {L"R0 target process identity changed", L"目标进程已退出，这个 PID 现在属于另一个进程。", L"重新选择目标后再试。"},
    {L"open Agent image", L"无法读取监控组件文件。",
        L"确认 APIMonitor_x64.dll（32 位目标为 APIMonitor_x86.dll）与 KSword 在同一目录，且没有被其它程序占用。"},
    {L"invalid or unsupported Agent PE", L"监控组件文件已损坏或版本不对。", L"用发行包里的同名文件替换它后重试。"},
    // KswordCLI/BehaviorAnalysis 写进 capture.errors 的英文串。
    {L"recursive Agent capture controller exception", L"记录子目标时出现内部错误。", L""},
    {L"recursive Agent packet queue failed; capture incomplete", L"子目标的记录队列出错，记录不完整。", L""},
    {L"recursive Agent capture thread creation failed", L"无法为子目标创建记录线程，子目标没有记录。", L""},
    {L"network capture incomplete; inspect networkTraffic receipt", L"网络记录没有完整保存。", L"可在详情里查看网络部分。"},
    {L"automatic transfer handoff incomplete; inspect transferHandoff receipt", L"自动接管没有全部完成。",
        L"可在详情里查看自动接管部分。"},
    {L"live control callback failed; original owner cleanup remains required", L"监控中的控制操作出错，还需要完成收尾。",
        L"点“重试收尾”再试一次；完整说明见详情。"},
};

// StartsWithNoCase 判断 text 是否以 prefix 开头（只对英文字母忽略大小写）。
// 调用：StartsWithNoCase(raw, L"open capture target")。返回：是开头时为 true。
bool StartsWithNoCase(const std::wstring& text, std::wstring_view prefix)
{
    if (text.size() < prefix.size())
    {
        return false;
    }
    for (std::size_t index = 0; index < prefix.size(); ++index)
    {
        wchar_t left = text[index];    // 原文中的字符。
        wchar_t right = prefix[index]; // 对照表里的字符。
        if (left >= L'A' && left <= L'Z') left = static_cast<wchar_t>(left - L'A' + L'a');
        if (right >= L'A' && right <= L'Z') right = static_cast<wchar_t>(right - L'A' + L'a');
        if (left != right)
        {
            return false;
        }
    }
    return true;
}

// TrimSpaces 去掉首尾的空格、制表符与换行。调用：TrimSpaces(L"  1234 ")。返回：去掉首尾空白后的文字。
std::wstring TrimSpaces(const std::wstring& text)
{
    const std::size_t first = text.find_first_not_of(L" \t\r\n"); // 第一个非空白字符。
    if (first == std::wstring::npos)
    {
        return {};
    }
    const std::size_t last = text.find_last_not_of(L" \t\r\n"); // 最后一个非空白字符。
    return text.substr(first, last - first + 1);
}

// CaptureErrorCodes 把英文错误固定部分后面的参数改写成末尾括号里的短项。
// 调用：CaptureErrorCodes(L" 1234; error=5")。入参：固定部分之后的原文。
// 返回：用“ · ”连接的短项——纯数字写成“PID N”，error=/win32= 写成“错误 N”，status= 写成“状态 N”，其余原样保留。
std::wstring CaptureErrorCodes(const std::wstring& rest)
{
    std::wstring codes; // 改写后的短项。
    std::size_t start = 0; // 当前参数的起始位置。
    while (true)
    {
        const std::size_t end = rest.find(L';', start); // 当前参数的结束位置（分号）。
        std::wstring item = TrimSpaces(rest.substr(start, end == std::wstring::npos ? std::wstring::npos : end - start));
        while (!item.empty() && item.front() == L':')
        {
            item = TrimSpaces(item.substr(1)); // 去掉“identity changed: 1234”这类冒号。
        }
        if (!item.empty())
        {
            std::wstring shown = item; // 这一项在括号里的写法。
            if (item.find_first_not_of(L"0123456789") == std::wstring::npos)
            {
                shown = L"PID " + item;
            }
            else if (StartsWithNoCase(item, L"error=") || StartsWithNoCase(item, L"win32="))
            {
                shown = L"错误 " + item.substr(6);
            }
            else if (StartsWithNoCase(item, L"status="))
            {
                shown = L"状态 " + item.substr(7);
            }
            if (!codes.empty())
            {
                codes += L" · ";
            }
            codes += shown;
        }
        if (end == std::wstring::npos)
        {
            break;
        }
        start = end + 1;
    }
    return codes;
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
    for (const auto& error : capture.errors) // 界面写中文说明；英文原文完整保留在下面的技术信息里。
    {
        text += L"\r\n采集错误：" + LightCaptureErrorText(error);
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
    for (const auto& error : capture.errors) // 采集错误英文原文，供反馈与搜索。
    {
        text += L"\r\n采集错误原文：" + error;
    }
    return text;
}

// 按对照表把英文错误换成“发生了什么。怎么办。（参数）”；认不出时原文放进末尾括号，不丢信息。
std::wstring LightCaptureErrorText(const std::wstring& raw)
{
    const std::wstring trimmed = TrimSpaces(raw); // 去掉首尾空白的原文。
    if (trimmed.empty())
    {
        return {};
    }
    for (const auto& entry : kCaptureErrorMessages)
    {
        const std::wstring_view prefix(entry.prefix); // 对照表里的英文固定部分。
        if (!StartsWithNoCase(trimmed, prefix))
        {
            continue;
        }
        std::wstring text = std::wstring(entry.what) + entry.action; // 中文说明与建议。
        const std::wstring codes = CaptureErrorCodes(trimmed.substr(prefix.size())); // 末尾括号里的参数。
        if (!codes.empty())
        {
            text += L"（" + codes + L"）";
        }
        return text;
    }
    return L"监控过程中出错（" + trimmed + L"）";
}
} // namespace Ksword::Features::BehaviorAnalysis
