#include "HomeHealthText.h"

#include "../Internationalization/LanguageManager.h"

#include <QStringList>

namespace ks::home
{
    namespace
    {
        // tr 作用：按当前语言翻译一条源文案（source_translations 词条）。
        QString tr(const QString& sourceText)
        {
            return ks::i18n::sourceText(sourceText);
        }

        // checkedRangeText 作用：生成“已检查 N/M 个…”的说明，并附加无法检查与超时说明。
        QString checkedRangeText(const HealthCategoryResult& result, const QString& rangeTemplate)
        {
            QStringList parts;
            parts << rangeTemplate.arg(result.checked).arg(result.total);
            if (result.unverifiable > 0)
            {
                parts << tr(QStringLiteral("%1 个无法检查")).arg(result.unverifiable);
            }
            if (result.timedOut)
            {
                parts << tr(QStringLiteral("超时未查完"));
            }
            return parts.join(QStringLiteral(" · "));
        }

        // errorSuffix 作用：失败说明末尾附原始错误码，没有错误码时返回空。
        QString errorSuffix(const HealthCategoryResult& result)
        {
            if (result.win32Error == 0)
            {
                return QString();
            }
            return tr(QStringLiteral("错误码 %1")).arg(result.win32Error);
        }

        // presentCommonState 作用：处理所有类别共用的状态（检查中、未检查、需要驱动、失败、取消）。
        // 返回 true 表示已填好 presentation，调用方无需再按类别生成。
        bool presentCommonState(const HealthCategoryResult& result, const bool running,
            CategoryPresentation& presentation)
        {
            if (running)
            {
                presentation.level = ks::ui::VerdictLevel::NotChecked;
                presentation.headline = tr(QStringLiteral("正在检查…"));
                return true;
            }
            switch (result.state)
            {
            case HealthState::NotChecked:
                presentation.level = ks::ui::VerdictLevel::NotChecked;
                presentation.headline = tr(QStringLiteral("未检查"));
                if (IsDeepHealthCategory(result.category))
                {
                    presentation.detail = tr(QStringLiteral("点“深度体检”开始检查"));
                }
                return true;
            case HealthState::NeedsDriver:
                presentation.level = ks::ui::VerdictLevel::Unverifiable;
                presentation.headline = tr(QStringLiteral("需要驱动"));
                presentation.detail = tr(QStringLiteral("加载 KswordARK 驱动后再做深度体检"));
                return true;
            case HealthState::Failed:
                presentation.level = ks::ui::VerdictLevel::Unverifiable;
                presentation.headline = tr(QStringLiteral("检查失败"));
                presentation.detail = errorSuffix(result);
                return true;
            case HealthState::Canceled:
                presentation.level = ks::ui::VerdictLevel::NotChecked;
                presentation.headline = tr(QStringLiteral("已取消"));
                return true;
            case HealthState::Unsupported:
                presentation.level = ks::ui::VerdictLevel::Unverifiable;
                presentation.headline = tr(QStringLiteral("驱动不支持"));
                presentation.detail = tr(QStringLiteral("当前驱动版本无法检查此项"));
                return true;
            case HealthState::Running:
                presentation.level = ks::ui::VerdictLevel::NotChecked;
                presentation.headline = tr(QStringLiteral("正在检查…"));
                return true;
            case HealthState::Done:
            case HealthState::Partial:
            default:
                return false;
            }
        }

        // presentSystemProtection 作用：系统防护卡片；只给提示级判定，不计入需要关注。
        CategoryPresentation presentSystemProtection(const HealthCategoryResult& result)
        {
            CategoryPresentation presentation;
            const std::uint32_t flags = result.flags;
            QStringList downgrades;
            if ((flags & SystemProtectionTestSigning) != 0) downgrades << tr(QStringLiteral("测试签名已开启"));
            if ((flags & SystemProtectionKernelDebugger) != 0) downgrades << tr(QStringLiteral("内核调试器已启用"));
            if ((flags & SystemProtectionCiDebugMode) != 0) downgrades << tr(QStringLiteral("代码完整性调试模式已开启"));
            if ((flags & SystemProtectionSecureBootOff) != 0) downgrades << tr(QStringLiteral("安全启动未开启"));
            if (downgrades.isEmpty())
            {
                presentation.level = ks::ui::VerdictLevel::Trusted;
                presentation.headline = tr(QStringLiteral("未发现降级项"));
            }
            else
            {
                // 中文界面用全角逗号，其它语言用半角逗号。
                const bool chinese = ks::i18n::LanguageManager::instance().currentLanguageId().startsWith(
                    QStringLiteral("zh"), Qt::CaseInsensitive);
                QString separator = QStringLiteral(", ");
                if (chinese)
                {
                    separator = QStringLiteral("，");
                }
                presentation.level = ks::ui::VerdictLevel::Notice;
                presentation.headline = downgrades.join(separator);
            }

            // 说明：HVCI 策略与安全启动状态，读不到时写“未知”而不是“关闭”。
            QStringList details;
            if ((flags & SystemProtectionCiQueryFailed) != 0)
            {
                details << tr(QStringLiteral("代码完整性状态读取失败"));
            }
            else if ((flags & SystemProtectionHvciPolicy) != 0)
            {
                details << tr(QStringLiteral("HVCI 策略已开启"));
            }
            else
            {
                details << tr(QStringLiteral("HVCI 策略未开启"));
            }
            if ((flags & SystemProtectionSecureBootUnknown) != 0)
            {
                details << tr(QStringLiteral("安全启动状态未知"));
            }
            presentation.detail = details.join(QStringLiteral(" · "));
            return presentation;
        }

        // presentDeepCategory 作用：深度类别卡片，按风险中心评分统计高风险条目。
        CategoryPresentation presentDeepCategory(const HealthCategoryResult& result,
            const ks::ui::VerdictLevel maxFindingLevel)
        {
            CategoryPresentation presentation;
            if (result.attention > 0)
            {
                presentation.level = maxFindingLevel;
                presentation.headline = tr(QStringLiteral("%1 项高风险")).arg(result.attention);
            }
            else if (result.state == HealthState::Partial)
            {
                // 没有高风险项但覆盖不完整：用次要色写“检查不完整”，不显示绿色的干净结论。
                presentation.level = ks::ui::VerdictLevel::Unverifiable;
                presentation.headline = tr(QStringLiteral("检查不完整"));
            }
            else
            {
                presentation.level = ks::ui::VerdictLevel::Trusted;
                presentation.headline = tr(QStringLiteral("未发现高风险项"));
            }
            QStringList details;
            details << tr(QStringLiteral("共 %1 条记录，低风险 %2 条")).arg(result.total).arg(result.counters[0]);
            if (result.state == HealthState::Partial)
            {
                details << tr(QStringLiteral("部分来源失败或结果不完整"));
            }
            presentation.detail = details.join(QStringLiteral(" · "));
            return presentation;
        }
    }

    QString HealthCategoryTitle(const HealthCategory category)
    {
        switch (category)
        {
        case HealthCategory::ProcessSignature:
            return tr(QStringLiteral("进程签名"));
        case HealthCategory::HiddenProcessFast:
            return tr(QStringLiteral("隐藏进程（快速）"));
        case HealthCategory::Startup:
            return tr(QStringLiteral("启动项"));
        case HealthCategory::DriverSignature:
            return tr(QStringLiteral("驱动签名"));
        case HealthCategory::SystemProtection:
            return tr(QStringLiteral("系统防护"));
        case HealthCategory::KernelCrossView:
            return tr(QStringLiteral("隐藏进程/线程"));
        case HealthCategory::KernelHooks:
            return tr(QStringLiteral("内核钩子"));
        case HealthCategory::KernelCallbacks:
            return tr(QStringLiteral("内核回调"));
        case HealthCategory::DriverIntegrity:
            return tr(QStringLiteral("驱动完整性"));
        case HealthCategory::KernelMemory:
            return tr(QStringLiteral("可疑内核内存"));
        case HealthCategory::Count:
        default:
            return QString();
        }
    }

    CategoryPresentation PresentHealthCategory(const HealthCategoryResult& result,
        const ks::ui::VerdictLevel maxFindingLevel, const bool running)
    {
        CategoryPresentation presentation;
        if (presentCommonState(result, running, presentation))
        {
            return presentation;
        }
        if (IsDeepHealthCategory(result.category))
        {
            return presentDeepCategory(result, maxFindingLevel);
        }

        switch (result.category)
        {
        case HealthCategory::ProcessSignature:
            // 签名校验失败（counters[1]）是可疑，排在前面；没有签名（counters[0]）只是提示。
            if (result.counters[1] > 0)
            {
                presentation.level = ks::ui::VerdictLevel::Suspicious;
                presentation.headline = tr(QStringLiteral("%1 个进程签名校验失败")).arg(result.counters[1]);
            }
            else if (result.counters[0] > 0)
            {
                presentation.level = ks::ui::VerdictLevel::Notice;
                presentation.headline = tr(QStringLiteral("%1 个进程无有效签名")).arg(result.counters[0]);
            }
            else
            {
                presentation.level = ks::ui::VerdictLevel::Trusted;
                presentation.headline = tr(QStringLiteral("未发现无签名进程"));
            }
            presentation.detail = checkedRangeText(result, tr(QStringLiteral("已检查 %1/%2 个进程")));
            if (result.counters[1] > 0 && result.counters[0] > 0)
            {
                presentation.detail += QStringLiteral(" · ") + tr(QStringLiteral("另有 %1 个没有签名")).arg(result.counters[0]);
            }
            break;
        case HealthCategory::HiddenProcessFast:
            if (result.attention > 0)
            {
                presentation.level = ks::ui::VerdictLevel::Suspicious;
                presentation.headline = tr(QStringLiteral("%1 个进程只在部分视图出现")).arg(result.attention);
            }
            else
            {
                presentation.level = ks::ui::VerdictLevel::Trusted;
                presentation.headline = tr(QStringLiteral("未发现视图差异"));
            }
            presentation.detail = tr(QStringLiteral("比对 %1 种进程视图，共 %2 个进程"))
                .arg(result.counters[0]).arg(result.total);
            break;
        case HealthCategory::Startup:
            if (result.attention > 0)
            {
                presentation.level = maxFindingLevel;
                presentation.headline = tr(QStringLiteral("%1 项可疑")).arg(result.attention);
                presentation.detail = tr(QStringLiteral("隐藏 %1，映像劫持 %2，签名不可信 %3 · 共 %4 项"))
                    .arg(result.counters[0]).arg(result.counters[1]).arg(result.counters[2]).arg(result.total);
            }
            else
            {
                presentation.level = ks::ui::VerdictLevel::Trusted;
                presentation.headline = tr(QStringLiteral("未发现可疑启动项"));
                presentation.detail = tr(QStringLiteral("共 %1 项")).arg(result.total);
            }
            // 计划任务残留只作提示，附在说明末尾。
            if (result.counters[3] > 0)
            {
                presentation.detail += QStringLiteral(" · ") + tr(QStringLiteral("计划任务残留 %1")).arg(result.counters[3]);
            }
            // 有扫描器无法进行或被截断的位置：结论不能显示成干净的完整结果，改为次要色并写明未检查的位置数。
            if (result.unverifiable > 0)
            {
                if (result.attention == 0)
                {
                    presentation.level = ks::ui::VerdictLevel::Unverifiable;
                    presentation.headline = tr(QStringLiteral("检查不完整"));
                }
                presentation.detail += QStringLiteral(" · ") + tr(QStringLiteral("%1 处位置无法检查")).arg(result.unverifiable);
            }
            break;
        case HealthCategory::DriverSignature:
            if (result.attention > 0)
            {
                presentation.level = ks::ui::VerdictLevel::Suspicious;
                presentation.headline = tr(QStringLiteral("%1 个驱动签名无效")).arg(result.attention);
            }
            else
            {
                presentation.level = ks::ui::VerdictLevel::Trusted;
                presentation.headline = tr(QStringLiteral("未发现签名无效的驱动"));
            }
            presentation.detail = checkedRangeText(result, tr(QStringLiteral("已检查 %1/%2 个驱动")));
            break;
        case HealthCategory::SystemProtection:
            presentation = presentSystemProtection(result);
            break;
        default:
            break;
        }
        return presentation;
    }

    QString HealthFindingVerdictText(const HealthFinding& finding)
    {
        switch (finding.reason)
        {
        case HealthReason::UnsignedProcessImage:
            return tr(QStringLiteral("无签名"));
        case HealthReason::ProcessUntrustedSignature:
            return tr(QStringLiteral("签名不可信"));
        case HealthReason::HiddenFromProcessViews:
            return tr(QStringLiteral("视图差异"));
        case HealthReason::StartupHidden:
            return tr(QStringLiteral("隐藏"));
        case HealthReason::StartupHiddenSuspect:
            return tr(QStringLiteral("疑似隐藏"));
        case HealthReason::StartupImageHijack:
            return tr(QStringLiteral("映像劫持"));
        case HealthReason::StartupUntrustedSignature:
            return tr(QStringLiteral("签名不可信"));
        case HealthReason::DriverInvalidSignature:
            return tr(QStringLiteral("签名无效"));
        case HealthReason::KernelRiskEntry:
        default:
            break;
        }
        if (finding.level == ks::ui::VerdictLevel::Danger)
        {
            return tr(QStringLiteral("高危"));
        }
        return tr(QStringLiteral("可疑"));
    }

    QString HealthFindingReasonText(const HealthFinding& finding)
    {
        switch (finding.reason)
        {
        case HealthReason::UnsignedProcessImage:
            return tr(QStringLiteral("映像没有有效签名"));
        case HealthReason::ProcessUntrustedSignature:
            return tr(QStringLiteral("有签名但校验失败"));
        case HealthReason::HiddenFromProcessViews:
            return tr(QStringLiteral("只在部分进程视图中出现"));
        case HealthReason::StartupHidden:
            return tr(QStringLiteral("常规系统接口看不到这一项，但它仍会生效"));
        case HealthReason::StartupHiddenSuspect:
            return tr(QStringLiteral("部分系统视图看不到或被重定向"));
        case HealthReason::StartupImageHijack:
            return tr(QStringLiteral("映像劫持类启动项"));
        case HealthReason::StartupUntrustedSignature:
            return tr(QStringLiteral("签名不可信"));
        case HealthReason::DriverInvalidSignature:
            return tr(QStringLiteral("已加载驱动的签名无效"));
        case HealthReason::KernelRiskEntry:
        default:
            // 深度发现直接显示风险中心的来源名，原文与风险中心一致便于对照。
            return finding.sourceText;
        }
    }
}
