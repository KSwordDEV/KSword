#include "StartupVerdict.h"

#include "../Internationalization/LanguageManager.h"

#include <string>

namespace ks::startup_ui
{
    namespace
    {
        // backendText 作用：把后端 UTF-8 文本转成界面文本；语言包里有同名源文案时按当前语言显示。
        QString backendText(const std::string& text)
        {
            return ks::i18n::displayText(QString::fromStdString(text).trimmed());
        }

        // withLocation 作用：在说明后面另起一行附上位置（注册表路径或文件路径），位置为空时原样返回。
        QString withLocation(const QString& text, const std::string& location)
        {
            const QString locationText = QString::fromStdString(location).trimmed();
            if (locationText.isEmpty())
            {
                return text;
            }
            return text + QStringLiteral("\n") + ks::i18n::sourceText(QStringLiteral("位置：%1")).arg(locationText);
        }

        // ClassifyHiddenEntry 作用：按后端 sourceTypeText 区分“隐藏”类启动项的具体手法并分级。
        // - 原生注册表可见而 Win32 枚举看不到、计划任务被删 SD：确认的隐藏手法；
        // - 孤立的计划任务缓存定义：残留，不会被执行；
        // - 扫描器不可用/被截断、键拒绝访问：扫描状态，不是启动项本身的问题；
        // - 其余（任务 API 不返回、COM/启动文件夹重定向、未登记服务、拒绝访问 ACE）：疑似隐藏。
        StartupVerdictKind ClassifyHiddenEntry(const ks::startup::StartupEntry& entry)
        {
            const std::string& sourceType = entry.sourceTypeText;
            if (sourceType == "Hidden-MaskedRegistryValue" || sourceType == "Hidden-MaskedRegistryKey")
            {
                return StartupVerdictKind::Hidden;
            }
            if (sourceType == "Hidden-GhostScheduledTask")
            {
                // 缺 SD 的任务，后端把位置指向 TaskCache\Tree 的叶子；这是公开的“隐藏计划任务”手法。
                const bool securityDescriptorRemoved = entry.locationText.find("\\Tree\\") != std::string::npos;
                return securityDescriptorRemoved ? StartupVerdictKind::Hidden : StartupVerdictKind::HiddenSuspect;
            }
            if (sourceType == "Hidden-OrphanTaskCacheEntry")
            {
                return StartupVerdictKind::Residue;
            }
            if (sourceType == "Hidden-ScannerUnavailable"
                || sourceType == "Hidden-ScannerTruncated"
                || sourceType == "Hidden-AclBlockedKey")
            {
                return StartupVerdictKind::ScanStatus;
            }
            return StartupVerdictKind::HiddenSuspect;
        }
    }

    StartupVerdictKind ClassifyStartupEntry(const ks::startup::StartupEntry& entry)
    {
        // 按严重度从高到低判断，命中即返回：隐藏类 > 映像劫持 > 签名结论。
        if (entry.category == ks::startup::StartupCategory::Hidden)
        {
            return ClassifyHiddenEntry(entry);
        }
        if (entry.category == ks::startup::StartupCategory::ImageHijack
            && entry.riskLevel == ks::startup::StartupRiskLevel::Critical)
        {
            return StartupVerdictKind::ImageHijack;
        }
        // 签名结论读后端结构化字段 signatureState；没有签名的文件只算“无签名”提示，
        // 有签名但校验失败（损坏、证书不受信任）才算“签名不可信”。
        switch (entry.signatureState)
        {
        case ks::startup::StartupSignatureState::Untrusted:
            return StartupVerdictKind::Untrusted;
        case ks::startup::StartupSignatureState::Trusted:
            return StartupVerdictKind::Trusted;
        case ks::startup::StartupSignatureState::Unsigned:
            return StartupVerdictKind::Unsigned;
        case ks::startup::StartupSignatureState::NotChecked:
        default:
            return StartupVerdictKind::Unknown;
        }
    }

    bool StartupVerdictIsHidden(const StartupVerdictKind kind)
    {
        return kind == StartupVerdictKind::Hidden || kind == StartupVerdictKind::HiddenSuspect;
    }

    ks::ui::VerdictLevel StartupVerdictLevel(const StartupVerdictKind kind)
    {
        switch (kind)
        {
        case StartupVerdictKind::Hidden:
            return ks::ui::VerdictLevel::Danger;
        case StartupVerdictKind::HiddenSuspect:
        case StartupVerdictKind::ImageHijack:
        case StartupVerdictKind::Untrusted:
            return ks::ui::VerdictLevel::Suspicious;
        case StartupVerdictKind::Residue:
        case StartupVerdictKind::Unsigned:
            return ks::ui::VerdictLevel::Notice;
        case StartupVerdictKind::Trusted:
            return ks::ui::VerdictLevel::Trusted;
        case StartupVerdictKind::ScanStatus:
        case StartupVerdictKind::Unknown:
        default:
            return ks::ui::VerdictLevel::Unverifiable;
        }
    }

    bool StartupVerdictNeedsAttention(const StartupVerdictKind kind)
    {
        // 只有可疑与高危计入“需关注”；残留、无签名是提示，扫描状态不是启动项问题。
        return kind == StartupVerdictKind::Untrusted
            || kind == StartupVerdictKind::ImageHijack
            || kind == StartupVerdictKind::Hidden
            || kind == StartupVerdictKind::HiddenSuspect;
    }

    QString StartupVerdictText(const StartupVerdictKind kind)
    {
        switch (kind)
        {
        case StartupVerdictKind::Hidden:
            return ks::i18n::sourceText(QStringLiteral("隐藏"));
        case StartupVerdictKind::HiddenSuspect:
            return ks::i18n::sourceText(QStringLiteral("疑似隐藏"));
        case StartupVerdictKind::Residue:
            return ks::i18n::sourceText(QStringLiteral("残留"));
        case StartupVerdictKind::ScanStatus:
            return ks::i18n::sourceText(QStringLiteral("无法检查"));
        case StartupVerdictKind::ImageHijack:
            return ks::i18n::sourceText(QStringLiteral("映像劫持"));
        case StartupVerdictKind::Untrusted:
            return ks::i18n::sourceText(QStringLiteral("签名不可信"));
        case StartupVerdictKind::Unsigned:
            return ks::i18n::sourceText(QStringLiteral("无签名"));
        case StartupVerdictKind::Trusted:
            return ks::i18n::sourceText(QStringLiteral("可信"));
        case StartupVerdictKind::Unknown:
        default:
            return ks::i18n::sourceText(QStringLiteral("未知"));
        }
    }

    QString StartupVerdictReason(const StartupVerdictKind kind)
    {
        switch (kind)
        {
        case StartupVerdictKind::Hidden:
            return ks::i18n::sourceText(QStringLiteral("常规系统接口看不到这一项，但它仍会生效"));
        case StartupVerdictKind::HiddenSuspect:
            return ks::i18n::sourceText(QStringLiteral("部分系统视图看不到或被重定向"));
        case StartupVerdictKind::Residue:
            return ks::i18n::sourceText(QStringLiteral("计划任务缓存中的孤立定义，不会被执行"));
        case StartupVerdictKind::ScanStatus:
            return ks::i18n::sourceText(QStringLiteral("这一类位置没有检查完"));
        case StartupVerdictKind::ImageHijack:
            return ks::i18n::sourceText(QStringLiteral("映像劫持类启动项"));
        case StartupVerdictKind::Untrusted:
            return ks::i18n::sourceText(QStringLiteral("有签名但校验失败"));
        case StartupVerdictKind::Unsigned:
            return ks::i18n::sourceText(QStringLiteral("映像没有签名"));
        case StartupVerdictKind::Trusted:
            return ks::i18n::sourceText(QStringLiteral("签名受信任"));
        case StartupVerdictKind::Unknown:
        default:
            return ks::i18n::sourceText(QStringLiteral("没有可检查的映像"));
        }
    }

    StartupVerdictGuidance BuildStartupVerdictGuidance(
        const StartupVerdictKind kind,
        const ks::startup::StartupEntry& entry)
    {
        // guidance：返回值；“为什么”优先引用后端证据原文，“建议”优先用后端给出的处置说明。
        StartupVerdictGuidance guidance;
        const QString evidence = backendText(entry.detailText);
        const QString backendAdvice = backendText(entry.riskReasonText);
        const QString imagePath = QString::fromStdString(entry.imagePathText).trimmed();
        switch (kind)
        {
        case StartupVerdictKind::Hidden:
            guidance.why = withLocation(
                evidence.isEmpty() ? StartupVerdictReason(kind) : evidence, entry.locationText);
            guidance.advice = backendAdvice.isEmpty()
                ? ks::i18n::sourceText(QStringLiteral("确认不是安全软件或系统组件后再处理；处理前先导出注册表备份。"))
                : backendAdvice;
            break;
        case StartupVerdictKind::HiddenSuspect:
            guidance.why = withLocation(
                evidence.isEmpty() ? StartupVerdictReason(kind) : evidence, entry.locationText);
            guidance.advice = backendAdvice.isEmpty()
                ? ks::i18n::sourceText(QStringLiteral("核对位置和指向的文件；不认识时上传沙箱或在注册表中查看。"))
                : backendAdvice;
            break;
        case StartupVerdictKind::Residue:
            guidance.why = withLocation(
                ks::i18n::sourceText(QStringLiteral("计划任务缓存里有这项定义，但没有任何任务指向它。")),
                entry.locationText);
            guidance.advice = ks::i18n::sourceText(
                QStringLiteral("多为系统升级或软件卸载后的遗留，不会被执行。确认不需要后可在注册表中删除。"));
            break;
        case StartupVerdictKind::ScanStatus:
            guidance.why = evidence.isEmpty() ? StartupVerdictReason(kind) : evidence;
            guidance.advice = ks::i18n::sourceText(
                QStringLiteral("以管理员身份重新扫描；仍无法检查时，这一类位置的结果不完整。"));
            break;
        case StartupVerdictKind::ImageHijack:
        {
            const QString command = QString::fromStdString(entry.commandText).trimmed();
            guidance.why = command.isEmpty()
                ? withLocation(StartupVerdictReason(kind), entry.locationText)
                : withLocation(ks::i18n::sourceText(QStringLiteral("启动该程序时会改为运行：%1")).arg(command),
                    entry.locationText);
            guidance.advice = ks::i18n::sourceText(
                QStringLiteral("除调试工具外很少需要这类设置。确认不是自己配置的调试器后可以禁用。"));
            break;
        }
        case StartupVerdictKind::Untrusted:
            guidance.why = ks::i18n::sourceText(QStringLiteral("文件有签名，但签名损坏、证书不受信任或已吊销：%1"))
                .arg(imagePath);
            guidance.advice = ks::i18n::sourceText(
                QStringLiteral("核对文件来源和发布者；不认识时先上传沙箱，再决定是否禁用。"));
            break;
        case StartupVerdictKind::Unsigned:
            guidance.why = ks::i18n::sourceText(QStringLiteral("映像没有签名，也不在系统签名目录中：%1"))
                .arg(imagePath);
            guidance.advice = ks::i18n::sourceText(
                QStringLiteral("很多小工具没有签名。认识这个程序就不用处理；不认识时上传沙箱，或在文件页定位后查看。"));
            break;
        case StartupVerdictKind::Trusted:
        case StartupVerdictKind::Unknown:
        default:
            break;
        }
        return guidance;
    }
}
