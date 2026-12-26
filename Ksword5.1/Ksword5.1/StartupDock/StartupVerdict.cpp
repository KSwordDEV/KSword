#include "StartupVerdict.h"

#include "../Internationalization/LanguageManager.h"

#include <string>

namespace ks::startup_ui
{
    StartupVerdictKind ClassifyStartupEntry(const ks::startup::StartupEntry& entry)
    {
        // 按严重度从高到低判断，命中即返回：隐藏 > 映像劫持 > 签名不可信 > 可信 > 无签名。
        if (entry.category == ks::startup::StartupCategory::Hidden)
        {
            return StartupVerdictKind::Hidden;
        }
        if (entry.category == ks::startup::StartupCategory::ImageHijack
            && entry.riskLevel == ks::startup::StartupRiskLevel::Critical)
        {
            return StartupVerdictKind::ImageHijack;
        }
        if (entry.publisherText.find("(Untrusted)") != std::string::npos)
        {
            return StartupVerdictKind::Untrusted;
        }
        if (entry.publisherText.find("(Trusted)") != std::string::npos)
        {
            return StartupVerdictKind::Trusted;
        }
        if (!entry.imagePathText.empty() && entry.imagePathExists)
        {
            return StartupVerdictKind::Unsigned;
        }
        return StartupVerdictKind::Unknown;
    }

    ks::ui::VerdictLevel StartupVerdictLevel(const StartupVerdictKind kind)
    {
        switch (kind)
        {
        case StartupVerdictKind::Hidden:
            return ks::ui::VerdictLevel::Danger;
        case StartupVerdictKind::ImageHijack:
        case StartupVerdictKind::Untrusted:
            return ks::ui::VerdictLevel::Suspicious;
        case StartupVerdictKind::Unsigned:
            return ks::ui::VerdictLevel::Notice;
        case StartupVerdictKind::Trusted:
            return ks::ui::VerdictLevel::Trusted;
        case StartupVerdictKind::Unknown:
        default:
            return ks::ui::VerdictLevel::Unverifiable;
        }
    }

    bool StartupVerdictNeedsAttention(const StartupVerdictKind kind)
    {
        return kind == StartupVerdictKind::Untrusted
            || kind == StartupVerdictKind::ImageHijack
            || kind == StartupVerdictKind::Hidden;
    }

    QString StartupVerdictText(const StartupVerdictKind kind)
    {
        switch (kind)
        {
        case StartupVerdictKind::Hidden:
            return ks::i18n::sourceText(QStringLiteral("隐藏"));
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
            return ks::i18n::sourceText(QStringLiteral("只在一种系统视图中可见"));
        case StartupVerdictKind::ImageHijack:
            return ks::i18n::sourceText(QStringLiteral("映像劫持类启动项"));
        case StartupVerdictKind::Untrusted:
            return ks::i18n::sourceText(QStringLiteral("签名不可信"));
        case StartupVerdictKind::Unsigned:
            return ks::i18n::sourceText(QStringLiteral("映像没有签名信息"));
        case StartupVerdictKind::Trusted:
            return ks::i18n::sourceText(QStringLiteral("签名受信任"));
        case StartupVerdictKind::Unknown:
        default:
            return ks::i18n::sourceText(QStringLiteral("没有可检查的映像"));
        }
    }
}
