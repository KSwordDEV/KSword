#include "PassiveApiCaptureErrorText.h"

#include "../Internationalization/LanguageManager.h"

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;

    // ErrorText：一条错误的两个半句（中文源文，显示前翻译）。
    struct ErrorText
    {
        QString what;   // 发生了什么。
        QString action; // 用户能做什么；可为空。
    };

    // Classify 作用：按原始诊断里的阶段名或前缀归类；越具体的规则越靠前。
    // 入参 raw：原始诊断；返回：对应的说明文字源文。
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
        return {QStringLiteral("监控没有正常完成。"), QStringLiteral("打开会话详情查看原因。")};
    }
}

// 组合“发生了什么。怎么办。（原始诊断）”；原始诊断保留，方便对照日志与反馈。
QString DescribeCaptureError(const QString& raw)
{
    const QString trimmed = raw.trimmed(); // 去掉首尾空白的原始诊断。
    if (trimmed.isEmpty())
    {
        return {};
    }
    const ErrorText text = Classify(trimmed); // 归类后的两个半句。
    QString result = sourceText(text.what); // 先写发生了什么。
    if (!text.action.isEmpty())
    {
        result += sourceText(text.action);
    }
    result += sourceText(QStringLiteral("（%1）")).arg(trimmed); // 原始诊断放在末尾。
    return result;
}
}
