#include "PassiveApiCaptureErrorText.h"

#include "../Internationalization/LanguageManager.h"

#include <QStringList>

// ============================================================
// PassiveApiCaptureErrorText.cpp
// 作用：采样回执错误串的中文说明。
// 回执错误串由 PassiveApiCaptureOwner 用“ · ”把几段连起来，例如：
//   launched-api-wait-entry · Win32 258 · timed out waiting for HooksInstalled
// 处理顺序：
//   1) 按“ · ”拆段；
//   2) 共享采集代码（shared/ApiMonitorCapture.cpp 的 error(L"...")、注入辅助代码，以及
//      KswordCLI/BehaviorAnalysis 写进 capture.errors 的英文串）按开头对照 kCaptureMessages 换成中文，
//      英文后面的参数（PID、error=N 等）改写后放进末尾括号；
//   3) “Win32 N”改写成“错误 N”放进末尾括号；
//   4) 其余段（阶段名、项目错误等）按原有规则 Classify 归类，原文放进末尾括号。
// 认不出的英文原文保留在末尾括号里，不丢信息。
// ============================================================

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;

    // ErrorText：一条错误的两个半句（中文源文，显示前翻译）。
    struct ErrorText
    {
        QString what;          // 发生了什么。
        QString action;        // 用户能做什么；可为空。
        bool matched = true;   // 是否认出了阶段；false 表示用的是默认说法。
    };

    // CaptureMessage：一条共享采集代码英文错误的开头与中文说明。
    struct CaptureMessage
    {
        const char* prefix;      // 英文错误的固定部分（不区分大小写比较开头）；后面跟的是参数。
        const char16_t* what;    // 中文源文：发生了什么。
        const char16_t* action;  // 中文源文：怎么办；没有建议时为 u""。
    };

    // kCaptureMessages：英文错误对照表。固定部分互不为前缀，按出现位置分组：
    // shared/ApiMonitorCapture.cpp → 注入辅助代码（shared/ApiMonitor*.h）→ KswordCLI/BehaviorAnalysis。
    constexpr CaptureMessage kCaptureMessages[] = {
        // ---- shared/ApiMonitorCapture.cpp：启动与附加 ----
        {"startup progress callback failed",
            u"监控启动时出现内部错误。", u"重新开始监控；反复出现时导出会话详情反馈。"},
        {"child reader capacity exceeded",
            u"同时记录的子进程达到上限，之后的子进程没有记录。", u""},
        {"open capture target",
            u"无法打开目标进程。", u"目标可能已退出或权限不足；确认它仍在运行，或以管理员身份运行 KSword。"},
        {"capture target identity changed",
            u"目标进程已退出，这个 PID 现在属于另一个进程。", u"重新选择目标后再试。"},
        {"child session lease unavailable",
            u"子进程正被另一个监控会话记录，这里没有重复记录。", u""},
        {"foreign child session rejected",
            u"有子进程属于另一个监控会话，已跳过。", u""},
        {"session lease unavailable",
            u"目标进程正被另一个监控会话记录。", u"先结束那个会话，再重新开始监控。"},
        {"attachment target exited before admission",
            u"目标进程在附加完成前已经退出。", u"确认目标仍在运行后重试。"},
        {"resident capture target exited",
            u"目标进程已经退出。", u"确认目标仍在运行后重试。"},
        {"resident product Agent not verified",
            u"目标进程里没有找到已加载的监控组件。", u"确认目标进程已自行加载监控组件，或改用“附加到进程”。"},
        {"KSWORD_APIMON_COOPERATIVE_SESSION_V1 must name a private session directory",
            u"目标进程设置的会话文件夹无效。",
            u"把目标进程的环境变量 KSWORD_APIMON_COOPERATIVE_SESSION_V1 设为只有当前用户能访问的文件夹。"},
        {"cooperative session directory rejected",
            u"目标进程设置的会话文件夹不能使用。", u"确认该文件夹存在，且只有当前用户能访问。"},
        {"cooperative session requires the same user as the resident target",
            u"KSword 与目标进程由不同的用户运行。", u"用运行目标进程的同一个用户启动 KSword。"},
        {"create cancellation event failed",
            u"无法创建停止监控用的系统对象。", u"重新开始监控；反复出现时导出会话详情反馈。"},
        {"read controller SID failed",
            u"无法读取当前用户的身份。", u"重新开始监控；仍失败时以管理员身份运行 KSword。"},
        {"remove old stop marker failed",
            u"无法删除上次监控留下的停止标记文件。", u"确认会话文件夹没有被其它程序占用后重试。"},
        {"attached product Agent module not verified on the frozen target",
            u"注入后没能在目标进程里找到监控组件。", u"目标可能已退出或拒绝注入；重试，或检查安全软件是否拦截。"},
        {"resident Agent coverage has no active observational hook",
            u"目标进程里的监控组件没有在记录任何 API。", u"重新开始监控；仍出现时检查过滤配置。"},
        {"startup cancelled",
            u"监控在启动过程中被取消。", u""},
        {"timed out waiting for authenticated Agent thread-scope transport confirmation",
            u"等待监控组件确认线程记录通道超时。", u"目标可能已退出或拒绝注入；重试，或检查安全软件是否拦截。"},
        {"timed out waiting for resident Agent installation and verified coverage",
            u"等待目标进程里的监控组件就绪超时。", u"确认目标进程已自行加载监控组件后重试。"},
        {"timed out waiting for HooksInstalled",
            u"等待监控组件在目标进程里装好超时。", u"目标可能已退出或拒绝注入；重试，或检查安全软件是否拦截。"},
        {"Agent thread-scope transport unsupported or rejected",
            u"监控组件不支持按线程记录，或拒绝了这个请求。", u"确认程序目录里的监控组件与 KSword 是同一版本。"},
        {"invalid capture request",
            u"启动参数没有通过检查。", u"重新选择监控方式和目标后再试。"},
        {"API Monitor capture requires an x64 host",
            u"API 监控只能在 64 位 Windows 上运行。", u""},
        // ---- shared/ApiMonitorCapture.cpp：记录过程 ----
        {"verified packet callback failed",
            u"处理收到的 API 记录时出错，记录可能不完整。", u""},
        {"invalid Resume producer state packet",
            u"收到一条无法识别的线程状态记录，记录可能不完整。", u""},
        {"Agent failure",
            u"目标进程里的监控组件报告了错误。", u""},
        {"destination return delivery unconfirmed",
            u"有一部分返回数据没能确认送达，记录可能不完整。", u""},
        {"Agent thread scope exceeds the session configuration limit or has a different process identity",
            u"要记录的线程超过会话上限，或不属于目标进程。", u"减少要记录的线程后重试。"},
        {"Agent stopped before requested interval",
            u"监控组件在设定时长结束前就停止了。", u"目标可能已经退出；已保存的记录仍可查看。"},
        {"capture controller exception",
            u"监控过程中出现内部错误。", u"停止后重试；反复出现时导出会话详情反馈。"},
        {"unknown capture controller exception; original session retained until cleanup",
            u"监控过程中出现内部错误，会话保留到收尾完成。", u"点“重试收尾”再试一次；完整说明见“会话详情”。"},
        {"capture result publication failed; original session retained for explicit cleanup",
            u"监控结果没能交回界面，会话保留到收尾完成。", u"点“重试收尾”再试一次；完整说明见“会话详情”。"},
        // ---- shared/ApiMonitorCapture.cpp：收尾 ----
        {"could not confirm the exact target stop marker",
            u"没能确认目标进程收到了停止信号。", u"点“重试收尾”再试一次；完整说明见“会话详情”。"},
        {"cannot retry original child stop",
            u"无法再次停止子进程里的监控。", u"点“重试收尾”再试一次；完整说明见“会话详情”。"},
        {"cannot stop child",
            u"无法停止子进程里的监控。", u"点“重试收尾”再试一次；完整说明见“会话详情”。"},
        {"original broker participant reader unavailable; retained process remains pending",
            u"有子进程的监控没能结束，仍在等待收尾。", u"点“重试收尾”再试一次；完整说明见“会话详情”。"},
        {"capture cleanup exception; stop confirmation unavailable",
            u"收尾时出现内部错误，无法确认监控已经停止。", u"点“重试收尾”再试一次；完整说明见“会话详情”。"},
        {"capture before-cleanup callback exception; API cleanup attempted",
            u"收尾前的处理出错，已继续结束 API 记录。", u""},
        // ---- 注入辅助代码（经 error(detail) 进入同一错误列表）----
        {"OpenProcess Agent injection",
            u"无法打开目标进程进行注入。", u"以管理员身份运行 KSword，或换一个目标。"},
        {"OpenProcess Agent target",
            u"无法打开目标进程进行注入。", u"以管理员身份运行 KSword，或换一个目标。"},
        {"remote Agent load failed or timed out",
            u"监控组件没能装入目标进程，或装入超时。",
            u"目标可能是受保护进程或被安全软件拦截；换一个目标，或以管理员身份运行 KSword。"},
        {"Agent loader identity notification failed",
            u"监控组件装入后没能确认目标进程的身份。", u"目标可能已退出或拒绝注入；重试，或检查安全软件是否拦截。"},
        {"R0 Agent injection failed",
            u"通过驱动注入监控组件失败。", u"确认 KSword 驱动已加载后重试。"},
        {"Agent DLL does not match target architecture",
            u"监控组件与目标进程的位数不一致。", u"32 位目标需要程序目录里有 APIMonitor_x86.dll。"},
        {"Agent DLL architecture does not match target process",
            u"监控组件与目标进程的位数不一致。", u"32 位目标需要程序目录里有 APIMonitor_x86.dll。"},
        {"R0 Agent DLL does not match target architecture",
            u"监控组件与目标进程的位数不一致。", u"32 位目标需要程序目录里有 APIMonitor_x86.dll。"},
        {"unsupported target architecture",
            u"KSword 不支持目标进程的处理器架构。", u""},
        {"target process identity changed",
            u"目标进程已退出，这个 PID 现在属于另一个进程。", u"重新选择目标后再试。"},
        {"R0 target process identity changed",
            u"目标进程已退出，这个 PID 现在属于另一个进程。", u"重新选择目标后再试。"},
        {"open Agent image",
            u"无法读取监控组件文件。",
            u"确认 APIMonitor_x64.dll（32 位目标为 APIMonitor_x86.dll）与 KSword 在同一目录，且没有被其它程序占用。"},
        {"invalid or unsupported Agent PE",
            u"监控组件文件已损坏或版本不对。", u"用发行包里的同名文件替换它后重试。"},
        // ---- KswordCLI/BehaviorAnalysis 写进 capture.errors 的英文串 ----
        {"recursive Agent capture controller exception",
            u"记录子目标时出现内部错误。", u""},
        {"recursive Agent packet queue failed; capture incomplete",
            u"子目标的记录队列出错，记录不完整。", u""},
        {"network capture incomplete; inspect networkTraffic receipt",
            u"网络记录没有完整保存。", u"可在会话详情里查看网络部分。"},
        {"automatic transfer handoff incomplete; inspect transferHandoff receipt",
            u"自动跟踪没有全部完成。", u"可在会话详情的“自动跟踪”页查看。"},
        {"live control callback failed; original owner cleanup remains required",
            u"监控中的控制操作出错，还需要完成收尾。", u"点“重试收尾”再试一次；完整说明见“会话详情”。"},
    };

    // PartSeparator：回执里各段诊断之间的分隔符（与 PassiveApiCaptureOwner 拼接时一致）。
    QString PartSeparator()
    {
        return QStringLiteral(" · ");
    }

    // FindCaptureMessage 作用：按开头查找一条英文错误。
    // 入参 part：一段诊断；返回：对照表条目，认不出时为 nullptr。
    const CaptureMessage* FindCaptureMessage(const QString& part)
    {
        for (const auto& entry : kCaptureMessages)
        {
            if (part.startsWith(QLatin1String(entry.prefix), Qt::CaseInsensitive))
            {
                return &entry;
            }
        }
        return nullptr;
    }

    // DetailCodes 作用：把英文错误固定部分后面的参数改写成便于反馈的短项。
    // 入参 rest：固定部分之后的原文（例如“ 1234; error=5”）；
    // 返回：短项列表——纯数字写成“PID N”，error=/win32= 写成“错误 N”，其余原样保留。
    QStringList DetailCodes(const QString& rest)
    {
        QStringList codes; // 改写后的短项。
        const QStringList pieces = rest.split(QLatin1Char(';'), Qt::SkipEmptyParts); // 按分号拆开的参数。
        for (const QString& piece : pieces)
        {
            QString item = piece.trimmed(); // 去掉空白的一项参数。
            while (item.startsWith(QLatin1Char(':')))
            {
                item = item.mid(1).trimmed();
            }
            if (item.isEmpty())
            {
                continue;
            }
            bool isNumber = false; // 这一项是否是纯数字（PID）。
            const qulonglong pid = item.toULongLong(&isNumber); // 纯数字时的 PID 值。
            if (isNumber)
            {
                codes.append(QStringLiteral("PID %1").arg(pid));
                continue;
            }
            const bool errorKey = item.startsWith(QLatin1String("error="), Qt::CaseInsensitive); // error=N。
            const bool win32Key = item.startsWith(QLatin1String("win32="), Qt::CaseInsensitive); // win32=N。
            if (errorKey || win32Key)
            {
                codes.append(sourceText(QStringLiteral("错误 %1")).arg(item.mid(6)));
                continue;
            }
            codes.append(item);
        }
        return codes;
    }

    // CaptureParts：拆段并对照后的结果。
    struct CaptureParts
    {
        QStringList reasons;     // 认出的英文错误对应的中文说明（已翻译，去重）。
        QString firstAction;     // 第一条带建议的已认出错误的建议（已翻译，可为空）。
        QStringList stageParts;  // 没认出的段（阶段名、项目错误、认不出的原文），交给 Classify 归类。
        QStringList codes;       // 放进末尾括号的短项：阶段名、错误码、参数、认不出的原文。
    };

    // SplitCaptureParts 作用：按“ · ”拆开原始诊断并逐段对照。
    // 入参 trimmed：去掉首尾空白的原始诊断；返回：拆段结果。
    CaptureParts SplitCaptureParts(const QString& trimmed)
    {
        CaptureParts parts; // 拆段结果。
        const QStringList pieces = trimmed.split(PartSeparator(), Qt::SkipEmptyParts); // 各段原文。
        for (const QString& piece : pieces)
        {
            const QString part = piece.trimmed(); // 一段诊断。
            if (part.isEmpty())
            {
                continue;
            }
            // 1) 共享采集代码的英文错误：换成中文，参数放进括号。
            if (const CaptureMessage* message = FindCaptureMessage(part))
            {
                const QString reason = sourceText(QString::fromUtf16(message->what)); // 中文说明。
                if (!parts.reasons.contains(reason))
                {
                    parts.reasons.append(reason);
                }
                const QString action = QString::fromUtf16(message->action); // 建议源文。
                if (parts.firstAction.isEmpty() && !action.isEmpty())
                {
                    parts.firstAction = sourceText(action);
                }
                parts.codes.append(DetailCodes(part.mid(QLatin1String(message->prefix).size())));
                continue;
            }
            // 2) “Win32 N”：改写成“错误 N”；0 表示没有错误码，不显示。
            if (part.startsWith(QLatin1String("win32 "), Qt::CaseInsensitive))
            {
                bool isCode = false; // 后面是否是数字。
                const qulonglong code = part.mid(6).trimmed().toULongLong(&isCode); // Win32 错误码。
                if (isCode)
                {
                    if (code != 0)
                    {
                        parts.codes.append(sourceText(QStringLiteral("错误 %1")).arg(code));
                    }
                    continue;
                }
            }
            // 3) 其余段：保留原文，交给阶段归类。
            parts.stageParts.append(part);
            parts.codes.append(part);
        }
        return parts;
    }

    // Classify 作用：按原始诊断里的阶段名或前缀归类；越具体的规则越靠前。
    // 入参 raw：没认出的诊断段（用“ · ”连起来）；返回：对应的说明文字源文，认不出时 matched 为 false。
    ErrorText Classify(const QString& raw)
    {
        const auto has = [&raw](const char* key) { return raw.contains(QLatin1String(key), Qt::CaseInsensitive); };
        if (has("attachedApiAdmission") || has("attached-api-admission") || has("admission-failed"))
        {
            return {QStringLiteral("启动参数没有通过检查。"), QStringLiteral("重新选择监控方式和目标后再试。")};
        }
        if (has(".cfg"))
        {
            return {QStringLiteral("读取过滤配置失败。"),
                QStringLiteral("检查程序目录 config 文件夹里的过滤配置，或删除后使用默认设置。")};
        }
        if (has("agent-path-unavailable") || has("cooperativeApiAgentPath"))
        {
            return {QStringLiteral("找不到监控组件 APIMonitor_x64.dll。"), QStringLiteral("确认它与 KSword 在同一目录后重试。")};
        }
        if (has("launched-api-creating"))
        {
            return {QStringLiteral("无法启动目标程序。"),
                QStringLiteral("确认程序存在且是 64 位程序，必要时以管理员身份运行 KSword。")};
        }
        if (has("launched-api-wait-entry") || has("launched-api-entry-held"))
        {
            return {QStringLiteral("目标程序没有停在入口。"), QStringLiteral("程序可能已提前退出；重试一次，或改用附加到进程。")};
        }
        if (has("agent-not-ready") || has("ready-failed"))
        {
            return {QStringLiteral("监控组件没有在目标中就绪。"),
                QStringLiteral("目标可能已退出或拒绝注入；重试，或检查安全软件是否拦截。")};
        }
        if (has("agent-load-failed"))
        {
            return {QStringLiteral("监控组件没能装入目标进程。"),
                QStringLiteral("目标可能是受保护进程或被安全软件拦截；换一个目标，或以管理员身份运行 KSword。")};
        }
        if (has("launched-api"))
        {
            return {QStringLiteral("启动目标程序时出错。"), QStringLiteral("重试一次；仍失败时打开会话详情查看原因。")};
        }
        if (has("cancelled") || has("canceled"))
        {
            return {QStringLiteral("监控已取消。"), QString()};
        }
        if (raw.startsWith(QLatin1String("project:")) || raw.startsWith(QLatin1String("sample:"))
            || raw.startsWith(QLatin1String("session:")) || has("cooperativeApiProject"))
        {
            return {QStringLiteral("无法写入项目。"),
                QStringLiteral("确认项目文件夹可写且没有被其它程序占用，或重新打开项目后再试。")};
        }
        if (raw.startsWith(QLatin1String("archive:")))
        {
            return {QStringLiteral("保存采样记录失败。"), QStringLiteral("检查磁盘空间和项目文件夹权限。")};
        }
        if (raw.startsWith(QLatin1String("source:")))
        {
            return {QStringLiteral("读取 API 日志失败。"), QStringLiteral("确认日志文件仍然存在且没有被占用。")};
        }
        if (has("readback-mismatch"))
        {
            return {QStringLiteral("保存后的采样与采集时的记录不一致。"), QStringLiteral("采样可能不完整，可以重新监控一次。")};
        }
        if (has("network"))
        {
            return {QStringLiteral("网络记录没有完整保存。"), QStringLiteral("可在会话详情里查看网络部分。")};
        }
        if (has("etw"))
        {
            return {QStringLiteral("ETW 事件没有完整保存。"), QStringLiteral("可在会话详情里查看 ETW 部分。")};
        }
        if (has("exception"))
        {
            return {QStringLiteral("监控过程中出现内部错误。"), QStringLiteral("停止后重试；反复出现时导出会话详情反馈。")};
        }
        return {QStringLiteral("监控没有正常完成。"), QStringLiteral("打开会话详情查看原因。"), false};
    }

    // CodesSuffix 作用：把末尾括号里的短项拼成“（a · b）”；没有短项时为空串。
    QString CodesSuffix(const QStringList& codes)
    {
        if (codes.isEmpty())
        {
            return {};
        }
        return sourceText(QStringLiteral("（%1）")).arg(codes.join(PartSeparator()));
    }
}

// 组合“发生了什么。怎么办。原因：……（阶段名 · 错误码 · 认不出的原文）”。
QString DescribeCaptureError(const QString& raw)
{
    const QString trimmed = raw.trimmed(); // 去掉首尾空白的原始诊断。
    if (trimmed.isEmpty())
    {
        return {};
    }
    const CaptureParts parts = SplitCaptureParts(trimmed); // 拆段与对照结果。
    ErrorText stage; // 阶段归类结果；没有可归类的段时视为没认出。
    stage.matched = false;
    if (!parts.stageParts.isEmpty())
    {
        stage = Classify(parts.stageParts.join(PartSeparator()));
    }
    QString result; // 说明正文。
    if (stage.matched)
    {
        // 认出了阶段：先写阶段说明与建议，认出的英文错误作为原因附在后面。
        result = sourceText(stage.what);
        if (!stage.action.isEmpty())
        {
            result += sourceText(stage.action);
        }
        if (!parts.reasons.isEmpty())
        {
            result += sourceText(QStringLiteral("原因：%1")).arg(parts.reasons.join(QString()));
        }
    }
    else if (!parts.reasons.isEmpty())
    {
        // 只认出了英文错误：直接用它的说明和第一条建议。
        result = parts.reasons.join(QString()) + parts.firstAction;
    }
    else
    {
        // 都没认出：沿用默认说法，原文全部放进括号。
        const ErrorText fallback = Classify(QString()); // 默认说法。
        result = sourceText(fallback.what) + sourceText(fallback.action);
    }
    return result + CodesSuffix(parts.codes);
}

// 只翻译英文错误：认出时“中文说明。建议。（参数）”，认不出时原样返回。
QString DescribeCaptureDiagnostic(const QString& raw)
{
    const QString trimmed = raw.trimmed(); // 去掉首尾空白的原文。
    if (trimmed.isEmpty())
    {
        return {};
    }
    const CaptureParts parts = SplitCaptureParts(trimmed); // 拆段与对照结果。
    if (parts.reasons.isEmpty())
    {
        return trimmed;
    }
    return parts.reasons.join(QString()) + parts.firstAction + CodesSuffix(parts.codes);
}
}
