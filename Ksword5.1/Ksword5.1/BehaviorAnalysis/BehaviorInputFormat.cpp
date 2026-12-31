#include "../Framework.h"
#include "BehaviorInputFormat.h"
#include "../../../shared/ApiMonitorCapture.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/NativeStep.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectDocument.h"
#include "../Internationalization/LanguageManager.h"

#include <QDateTime>
#include <QStringList>
#include <QTimeZone>
#include <limits>

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    // 默认十六进制解析：去掉可选 0x 前缀后逐字符校验，再由 Qt 做 64 位溢出检测。
    std::optional<std::uint64_t> ParseHexAddressText(const QString& text)
    {
        auto digits = text.trimmed(); // 只忽略首尾空白，内部空格视为非法输入。
        if (digits.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
        {
            digits.remove(0, 2);
        }
        if (digits.isEmpty() || digits.size() > 16)
        {
            return std::nullopt; // 超过 16 位十六进制必然溢出 64 位。
        }
        for (const auto character : digits)
        {
            const auto code = character.unicode(); // 只接受 ASCII 数字与 a-f，拒绝全角数字。
            const bool digit = code >= '0' && code <= '9';
            const bool letter = (code >= 'a' && code <= 'f') || (code >= 'A' && code <= 'F');
            if (!digit && !letter)
            {
                return std::nullopt;
            }
        }
        bool parsed = false; // Qt 返回是否完整转换。
        const auto value = digits.toULongLong(&parsed, 16);
        return parsed ? std::optional<std::uint64_t>(value) : std::nullopt;
    }

    // 回显只描述解析结果，不判断地址是否可用；可用性仍由启动时的后端核对。
    QString HexAddressEchoText(const QString& text)
    {
        if (text.trimmed().isEmpty())
        {
            return QString();
        }
        const auto value = ParseHexAddressText(text); // 与提交时同一套解析规则。
        if (!value)
        {
            return sourceText(QStringLiteral("无法识别的十六进制数"));
        }
        return QStringLiteral("= 0x%1").arg(QString::number(*value, 16).toUpper());
    }

    // FILETIME 以 1601 年为纪元，先换算为 Unix 毫秒，再转成本机时区文本。
    QString FormatProcessStartTime(std::uint64_t creationFileTime)
    {
        constexpr std::uint64_t epochDelta = 116444736000000000ULL; // 1601→1970 的 100ns 差值。
        if (creationFileTime <= epochDelta)
        {
            return sourceText(QStringLiteral("未知"));
        }
        const auto milliseconds = static_cast<qint64>((creationFileTime - epochDelta) / 10000ULL); // Unix 毫秒。
        const auto local = QDateTime::fromMSecsSinceEpoch(milliseconds, QTimeZone::utc()).toLocalTime();
        return local.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
    }

    // 名称可选：已知名称时写在最前，未知时只写 PID 和启动时间。
    QString FormatProcessInstance(std::uint32_t pid, std::uint64_t creationFileTime, const QString& name)
    {
        if (pid == 0)
        {
            return sourceText(QStringLiteral("未选择进程"));
        }
        const auto started = FormatProcessStartTime(creationFileTime); // 本地时间文本。
        if (name.trimmed().isEmpty())
        {
            return sourceText(QStringLiteral("PID %1 · 启动于 %2")).arg(pid).arg(started);
        }
        return sourceText(QStringLiteral("%1 (PID %2) · 启动于 %3")).arg(name.trimmed()).arg(pid).arg(started);
    }

    // 先核对创建时间再取名称，避免把复用同一 PID 的新进程名字安到旧结果上。
    QString SameInstanceProcessName(std::uint32_t pid, std::uint64_t creationFileTime)
    {
        if (pid == 0 || creationFileTime == 0)
        {
            return QString();
        }
        std::uint64_t current = 0; // 现场读取的创建时间。
        if (!ks::process::QueryProcessCreationTimeByPid(pid, &current) || current != creationFileTime)
        {
            return QString();
        }
        return QString::fromStdString(ks::process::GetProcessNameByPID(pid)).trimmed();
    }

    // 阶段码按关键字归类：先写发生了什么，再写怎么办，原始码放在最后的括号里。
    QString NativeFailureText(const char* stage, std::uint32_t win32Error)
    {
        const QString code = stage ? QString::fromLatin1(stage) : QString(); // 原始阶段码。
        const auto has = [&code](const char* keyword) {
            return code.contains(QLatin1String(keyword));
        };
        QString message; // 发生了什么 + 怎么办。
        if (code == QLatin1String("process-group-memory-project-failed"))
        {
            message = sourceText(QStringLiteral("无法创建或打开保存采样的项目。检查项目位置是否可写，或换一个项目后重试。"));
        }
        else if (has("background-operation-failed"))
        {
            message = sourceText(QStringLiteral("后台操作意外中断。点击“结束并恢复”收尾后再重新开始。"));
        }
        else if (has("access-denied") || code.startsWith(QLatin1String("debug-active-process")))
        {
            message = sourceText(QStringLiteral("无法附加到目标进程。请以管理员身份运行，并确认没有其它调试器附加该进程。"));
        }
        else if (has("amd64"))
        {
            message = sourceText(QStringLiteral("目标需要是 64 位程序。请选择 64 位程序或进程。"));
        }
        else if (has("requires-executable"))
        {
            message = sourceText(QStringLiteral("所选文件无法作为程序启动。请重新选择 EXE。"));
        }
        else if (has("path-too-long"))
        {
            message = sourceText(QStringLiteral("路径过长。把程序放到较短的路径后重试。"));
        }
        else if (has("create-process"))
        {
            message = sourceText(QStringLiteral("无法启动程序。确认文件存在并且可以运行。"));
        }
        else if (has("module-unloaded"))
        {
            message = sourceText(QStringLiteral("目标模块已卸载。等模块重新加载后再设置断点。"));
        }
        else if (has("process-ended") || has("exit-process") || code.endsWith(QLatin1String("-ended")))
        {
            message = sourceText(QStringLiteral("目标进程已退出。重新选择进程后再开始。"));
        }
        else if (has("timeout"))
        {
            message = sourceText(QStringLiteral("等待目标响应超时。可以重试；仍失败时结束监控后重新开始。"));
        }
        else if (has("stale"))
        {
            message = sourceText(QStringLiteral("目标状态已变化，这次操作没有执行。等最新状态显示后再操作。"));
        }
        else if (has("closing") || has("owner-unavailable") || has("session-unavailable"))
        {
            message = sourceText(QStringLiteral("监控会话正在收尾或已结束。等收尾完成后重新开始。"));
        }
        else if (has("exhausted") || has("capacity") || has("allocat"))
        {
            message = sourceText(QStringLiteral("资源不足，操作没有完成。结束监控后重新开始。"));
        }
        else if (has("condition"))
        {
            message = sourceText(QStringLiteral("断点条件处理失败。检查条件写法后重新开始。"));
        }
        else if (has("mismatch") || has("identity") || has("foreign"))
        {
            message = sourceText(QStringLiteral("目标进程或线程已变化。重新选择进程后再开始。"));
        }
        else if (has("export"))
        {
            message = sourceText(QStringLiteral("程序缺少所需的数据导出。此方式只适用于配合测试的程序。"));
        }
        else if (has("private") || has("not-ready"))
        {
            message = sourceText(QStringLiteral("目标地址当前不可用。确认地址属于进程的私有内存后重试。"));
        }
        else if (has("recovery"))
        {
            message = sourceText(QStringLiteral("目标需要恢复。点击“结束并恢复”。"));
        }
        else
        {
            message = sourceText(QStringLiteral("操作没有完成。可以重试；仍失败时结束监控后重新开始。"));
        }

        // 末尾括号保留原始阶段码与 Win32 码，便于对照日志；两者都缺时不加括号。
        QStringList codes; // 末尾括号里的原始码。
        if (!code.isEmpty())
        {
            codes.push_back(code);
        }
        if (win32Error != 0)
        {
            codes.push_back(QStringLiteral("Win32 %1").arg(win32Error));
        }
        return codes.isEmpty() ? message : message + QStringLiteral("（") + codes.join(QStringLiteral("，")) + QStringLiteral("）");
    }

    // 每个存储错误对应一句“发生了什么。怎么办”；未知值按读写失败处理。
    QString ProjectErrorText(Ksword::BehaviorAnalysis::ProjectError error)
    {
        using Error = Ksword::BehaviorAnalysis::ProjectError;
        switch (error)
        {
        case Error::None:
            return QStringLiteral("成功");
        case Error::InvalidArgument:
            return QStringLiteral("参数无效。检查填写的路径或数值后重试。");
        case Error::AlreadyOpen:
            return QStringLiteral("项目已在使用。关闭占用它的页面后重试。");
        case Error::NotOpen:
            return QStringLiteral("项目尚未打开。请先打开项目。");
        case Error::NotFound:
            return QStringLiteral("找不到项目或记录。确认路径正确后重试。");
        case Error::AlreadyExists:
            return QStringLiteral("目标文件夹已存在。请换一个新的项目名称。");
        case Error::ReadOnly:
            return QStringLiteral("项目是只读的，无法保存。确认文件夹有写入权限。");
        case Error::WriterBusy:
            return QStringLiteral("项目正被其它操作写入。稍后重试。");
        case Error::StaleRevision:
            return QStringLiteral("项目已被其它操作修改。重新读取项目后再试。");
        case Error::Unsupported:
            return QStringLiteral("项目版本或格式不受支持。请用较新的 KSword 打开。");
        case Error::RecoveryRequired:
            return QStringLiteral("项目需要修复。请在“项目”页重新打开该项目。");
        case Error::UnsafePath:
            return QStringLiteral("路径不能使用（例如链接或网络位置）。请换一个本机文件夹。");
        case Error::Corrupt:
            return QStringLiteral("项目文件已损坏或校验失败。请换一个项目或从备份恢复。");
        case Error::LimitExceeded:
            return QStringLiteral("超出项目的容量上限。请新建项目后继续。");
        case Error::IoError:
            return QStringLiteral("读写磁盘失败。确认磁盘空间和权限后重试。");
        }
        return QStringLiteral("读写磁盘失败。确认磁盘空间和权限后重试。");
    }

    // 翻译后的结论在前，阶段名与 Win32 码作为原始信息放在括号里。
    QString ProjectFailureText(const Ksword::BehaviorAnalysis::ProjectResult& result)
    {
        auto text = sourceText(ProjectErrorText(result.error)); // 已翻译的结论句。
        if (!result)
        {
            QStringList codes; // 末尾括号里的原始信息。
            if (result.detail && *result.detail)
            {
                codes.push_back(QString::fromLatin1(result.detail));
            }
            if (result.nativeError != 0)
            {
                codes.push_back(QStringLiteral("Win32 %1").arg(result.nativeError));
            }
            if (!codes.isEmpty())
            {
                text += QStringLiteral("（") + codes.join(QStringLiteral("，")) + QStringLiteral("）");
            }
        }
        return text;
    }

    // 九个启动阶段与采集线程里程碑一一对应，不由界面推断。
    QString CaptureStartupStageText(ks::winapi_monitor::CaptureStartupStage stage)
    {
        using Stage = ks::winapi_monitor::CaptureStartupStage;
        switch (stage)
        {
        case Stage::IdentityVerified:
            return QStringLiteral("已确认目标进程");
        case Stage::AgentResolved:
            return QStringLiteral("已找到采集组件");
        case Stage::ConfigPublished:
            return QStringLiteral("已写入采集配置");
        case Stage::AgentLoadStarted:
            return QStringLiteral("正在注入采集组件");
        case Stage::AgentModuleVerified:
            return QStringLiteral("采集组件已加载");
        case Stage::PipeConnected:
            return QStringLiteral("已连接采集通道");
        case Stage::SessionReady:
            return QStringLiteral("采集会话已建立");
        case Stage::HooksInstalled:
            return QStringLiteral("已安装 API 挂钩");
        case Stage::Ready:
            return QStringLiteral("正在采集");
        }
        return QStringLiteral("未知");
    }

    // 步进状态的数值含义沿用归档回执，这里只换成短词。
    QString NativeStepStateText(ks::cli::behavior_analysis::control::NativeStepState state)
    {
        using State = ks::cli::behavior_analysis::control::NativeStepState;
        switch (state)
        {
        case State::Running:
            return QStringLiteral("运行中");
        case State::Completed:
            return QStringLiteral("已完成");
        case State::Interrupted:
            return QStringLiteral("被其它停点打断");
        case State::Cancelled:
            return QStringLiteral("已取消");
        case State::Exited:
            return QStringLiteral("目标已退出");
        case State::RecoveryRequired:
            return QStringLiteral("需要恢复");
        case State::IterationObserved:
            return QStringLiteral("重复指令已推进一轮");
        }
        return QStringLiteral("未知");
    }
}
