#include "HomeHealthText.h"

#include "../Internationalization/LanguageManager.h"
#include "../ksword/startup/startup.h"

#include <QStringList>

#include <algorithm>

namespace ks::home
{
    namespace
    {
        // tr 作用：按当前语言翻译一条源文案（source_translations 词条）。
        QString tr(const QString& sourceText)
        {
            return ks::i18n::sourceText(sourceText);
        }

        // stageText 作用：按启动项页同一组语义键翻译枚举阶段文字（键与中文源文成对书写）。
        QString stageText(const char* const key, const QString& sourceText)
        {
            return ks::i18n::contextText(QString::fromLatin1(key), sourceText);
        }

        // startupStageText 作用：启动项枚举阶段（StartupEnumerationStage 的整数值）对应的进行中文字。
        // 入参 stageId：阶段标识；未知阶段返回空串。
        QString startupStageText(const int stageId)
        {
            using Stage = ks::startup::StartupEnumerationStage;
            switch (static_cast<Stage>(stageId))
            {
            case Stage::Logon:
                return stageText("startup.progress.enumerate_logon", QStringLiteral("正在枚举登录项"));
            case Stage::Services:
                return stageText("startup.progress.enumerate_services", QStringLiteral("正在枚举服务启动项"));
            case Stage::Drivers:
                return stageText("startup.progress.enumerate_drivers", QStringLiteral("正在枚举驱动启动项"));
            case Stage::Tasks:
                return stageText("startup.progress.enumerate_tasks", QStringLiteral("正在枚举计划任务"));
            case Stage::ImageHijack:
                return stageText("startup.progress.enumerate_image_hijacks", QStringLiteral("正在检查映像劫持项"));
            case Stage::AdvancedRegistry:
                return stageText("startup.progress.enumerate_registry", QStringLiteral("正在枚举高级注册表启动项"));
            case Stage::Winsock:
                return stageText("startup.progress.enumerate_winsock", QStringLiteral("正在枚举 Winsock 启动项"));
            case Stage::Wmi:
                return stageText("startup.progress.enumerate_wmi", QStringLiteral("正在枚举 WMI 持久化项"));
            case Stage::Hidden:
                return stageText("startup.progress.enumerate_hidden", QStringLiteral("正在交叉检查隐藏启动项"));
            default:
                return QString();
            }
        }

        // presentRunning 作用：检查中的卡片内容：结论写“检查中 n/m”或“第 k/n 步”，并带细进度条。
        // 入参 category：类别；progress：最新进度，可为空（还没收到任何进度时显示忙碌滑块）；
        // 入参 presentation：输出。
        void presentRunning(const HealthCategory category, const HealthCategoryProgress* progress,
            CategoryPresentation& presentation)
        {
            presentation.level = ks::ui::VerdictLevel::NotChecked;
            presentation.showProgress = true;
            presentation.headline = tr(QStringLiteral("正在检查…"));
            if (progress == nullptr)
            {
                return;
            }

            // 进度条数值直接取后台报告的计数与阶段。
            presentation.progressDone = progress->done;
            presentation.progressTotal = progress->total;
            presentation.progressStageIndex = progress->stageIndex;
            presentation.progressStageCount = progress->stageCount;

            // 启动项：总量未知，按“第几步/共几步”显示，说明里写当前阶段与已列出条目数。
            if (category == HealthCategory::Startup && progress->stageIndex >= 0 && progress->stageCount > 0)
            {
                const int currentStage = std::min(progress->stageIndex + 1, progress->stageCount);
                presentation.headline = tr(QStringLiteral("检查中，第 %1/%2 步")).arg(currentStage).arg(progress->stageCount);
                QStringList parts;
                const QString stage = startupStageText(progress->stageId);
                if (!stage.isEmpty())
                {
                    parts << stage;
                }
                if (progress->done > 0)
                {
                    parts << tr(QStringLiteral("已列出 %1 项")).arg(progress->done);
                }
                presentation.detail = parts.join(QStringLiteral(" · "));
                return;
            }

            // 其余类别：总量已知时写“检查中 n/m”；深度类别说明九路来源按顺序查询。
            if (progress->total > 0)
            {
                const qint64 done = std::clamp<qint64>(progress->done, 0, progress->total);
                presentation.headline = tr(QStringLiteral("检查中 %1/%2")).arg(done).arg(progress->total);
                if (IsDeepHealthCategory(category))
                {
                    presentation.detail = tr(QStringLiteral("按顺序查询 %1 个内核来源")).arg(progress->total);
                }
            }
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
        // 入参 progress：检查中的最新进度，可为空。
        // 返回 true 表示已填好 presentation，调用方无需再按类别生成。
        bool presentCommonState(const HealthCategoryResult& result, const bool running,
            const HealthCategoryProgress* progress, CategoryPresentation& presentation)
        {
            if (running)
            {
                presentRunning(result.category, progress, presentation);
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
                // 快速隐藏进程：进程快照不完整时没有比对基准，说明里写明原因（这种失败没有错误码）。
                if (result.category == HealthCategory::HiddenProcessFast
                    && (result.flags & HiddenProcessBaselineIncomplete) != 0)
                {
                    presentation.detail = tr(QStringLiteral("进程快照不完整，无法比对"));
                }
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
            if (downgrades.isEmpty() && result.state == HealthState::Partial)
            {
                // 代码完整性状态读不到：测试签名、调试模式无从判断，不显示绿色的“未发现降级项”。
                presentation.level = ks::ui::VerdictLevel::Unverifiable;
                presentation.headline = tr(QStringLiteral("检查不完整"));
            }
            else if (downgrades.isEmpty())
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

        // presentDeepCategory 作用：深度类别卡片，按风险中心判定（与风险中心同一个值）统计条目。
        // 规则：有可疑或高危 → 写“N 项高风险”并取最高等级；否则有提示 → 提示色；
        //      覆盖不完整（来源失败或有“无法检查”的记录）时结论写“检查不完整”，不显示干净结论；
        //      提示条数与无法检查条数附在说明里。
        // 入参 result：本类别结果；maxFindingLevel：本类别发现里的最高判定等级。返回：行内容。
        CategoryPresentation presentDeepCategory(const HealthCategoryResult& result,
            const ks::ui::VerdictLevel maxFindingLevel)
        {
            CategoryPresentation presentation;
            // partial：本类别覆盖是否不完整。来源状态不完整，或风险中心列出了“无法检查”的记录（例如回调来源在本机定位失败），
            // 深度检查都会把状态记为 Partial（与首页结论“有 N 类未查完”同一个判断），不能给出绿色的干净结论。
            const bool partial = result.state == HealthState::Partial;
            if (result.attention > 0)
            {
                presentation.level = maxFindingLevel;
                presentation.headline = tr(QStringLiteral("%1 项高风险")).arg(result.attention);
            }
            else
            {
                // 没有高风险项：覆盖不完整时写“检查不完整”，完整时写“未发现高风险项”。
                presentation.headline = partial
                    ? tr(QStringLiteral("检查不完整"))
                    : tr(QStringLiteral("未发现高风险项"));
                if (result.notice > 0)
                {
                    // 只有提示（私有可执行、类映像内存、PID 字段不一致等）：用提示色，不计入需要关注。
                    presentation.level = ks::ui::VerdictLevel::Notice;
                }
                else if (partial)
                {
                    // 没有提示但覆盖不完整：用次要色，不显示绿色的干净结论。
                    presentation.level = ks::ui::VerdictLevel::Unverifiable;
                }
                else
                {
                    presentation.level = ks::ui::VerdictLevel::Trusted;
                }
            }
            QStringList details;
            details << tr(QStringLiteral("共 %1 条记录，低风险 %2 条")).arg(result.total).arg(result.counters[0]);
            if (result.notice > 0)
            {
                details << tr(QStringLiteral("提示 %1")).arg(result.notice);
            }
            if (result.unverifiable > 0)
            {
                // 无法检查的记录单列出来，让“共 N 条”与各分项能对上。
                details << tr(QStringLiteral("%1 个无法检查")).arg(result.unverifiable);
            }
            if ((result.flags & DeepCategorySourceIncomplete) != 0U)
            {
                // 只在来源确实失败或覆盖不完整时写；只是有“无法检查”的行时由上面的计数说明。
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
        const ks::ui::VerdictLevel maxFindingLevel, const bool running, const HealthCategoryProgress* progress)
    {
        CategoryPresentation presentation;
        if (presentCommonState(result, running, progress, presentation))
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
            else if (result.state == HealthState::Partial)
            {
                // 没有发现但超时未查完或有进程无法核验：用次要色写“检查不完整”，不显示绿色的干净结论。
                presentation.level = ks::ui::VerdictLevel::Unverifiable;
                presentation.headline = tr(QStringLiteral("检查不完整"));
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
            else if (result.state == HealthState::Partial)
            {
                // 有视图没有完整读取：用次要色写“检查不完整”，不显示绿色的干净结论。
                presentation.level = ks::ui::VerdictLevel::Unverifiable;
                presentation.headline = tr(QStringLiteral("检查不完整"));
            }
            else
            {
                presentation.level = ks::ui::VerdictLevel::Trusted;
                presentation.headline = tr(QStringLiteral("未发现视图差异"));
            }
            presentation.detail = tr(QStringLiteral("比对 %1 种进程视图，共 %2 个进程"))
                .arg(result.counters[HiddenProcessCounterComparedViews]).arg(result.total);
            // 不完整的原因：几种视图没有完整读取（读取失败、不可用或只读到一部分）。
            if (result.counters[HiddenProcessCounterIncompleteViews] > 0)
            {
                presentation.detail += QStringLiteral(" · ")
                    + tr(QStringLiteral("%1 种视图读取不完整")).arg(result.counters[HiddenProcessCounterIncompleteViews]);
            }
            break;
        case HealthCategory::Startup:
            // 结论计数仍是需关注总数（隐藏 + 疑似隐藏 + 映像劫持 + 签名不可信）；
            // 说明里把隐藏与疑似隐藏分开写；无权读取的计划任务计入“无法检查”，注册表异常只作提示。
            if (result.attention > 0)
            {
                presentation.level = maxFindingLevel;
                presentation.headline = tr(QStringLiteral("%1 项可疑")).arg(result.attention);
                presentation.detail = tr(QStringLiteral("隐藏 %1 · 疑似隐藏 %2 · 映像劫持 %3 · 签名不可信 %4"))
                    .arg(result.counters[StartupCounterHidden])
                    .arg(result.counters[StartupCounterHiddenSuspect])
                    .arg(result.counters[StartupCounterImageHijack])
                    .arg(result.counters[StartupCounterUntrusted])
                    + QStringLiteral(" · ") + tr(QStringLiteral("共 %1 项")).arg(result.total);
            }
            else
            {
                presentation.level = ks::ui::VerdictLevel::Trusted;
                presentation.headline = tr(QStringLiteral("未发现可疑启动项"));
                presentation.detail = tr(QStringLiteral("共 %1 项")).arg(result.total);
            }
            // 无签名、计划任务残留与注册表异常只作提示（计入结论行“另有 N 项提示”），附在说明末尾。
            if (result.counters[StartupCounterUnsigned] > 0)
            {
                presentation.detail += QStringLiteral(" · ")
                    + tr(QStringLiteral("无签名 %1")).arg(result.counters[StartupCounterUnsigned]);
            }
            if (result.counters[StartupCounterResidue] > 0)
            {
                presentation.detail += QStringLiteral(" · ")
                    + tr(QStringLiteral("计划任务残留 %1")).arg(result.counters[StartupCounterResidue]);
            }
            if (result.counters[StartupCounterAnomaly] > 0)
            {
                presentation.detail += QStringLiteral(" · ")
                    + tr(QStringLiteral("注册表异常 %1")).arg(result.counters[StartupCounterAnomaly]);
            }
            // 无法检查：扫描器无法进行或被截断的位置，加上当前账户无权读取的计划任务。
            // 结论不能显示成干净的完整结果，改为次要色并写明无法检查的条数。
            if (result.unverifiable > 0)
            {
                if (result.attention == 0)
                {
                    presentation.level = ks::ui::VerdictLevel::Unverifiable;
                    presentation.headline = tr(QStringLiteral("检查不完整"));
                }
                presentation.detail += QStringLiteral(" · ") + tr(QStringLiteral("%1 项无法检查")).arg(result.unverifiable);
            }
            break;
        case HealthCategory::DriverSignature:
            if (result.attention > 0)
            {
                presentation.level = ks::ui::VerdictLevel::Suspicious;
                presentation.headline = tr(QStringLiteral("%1 个驱动签名无效")).arg(result.attention);
            }
            else if (result.state == HealthState::Partial)
            {
                // 没有发现但超时未查完、有驱动无法核验，或一个驱动都没有得到签名结论：用次要色写“检查不完整”，不显示绿色的干净结论。
                presentation.level = ks::ui::VerdictLevel::Unverifiable;
                presentation.headline = tr(QStringLiteral("检查不完整"));
            }
            else
            {
                presentation.level = ks::ui::VerdictLevel::Trusted;
                presentation.headline = tr(QStringLiteral("未发现签名无效的驱动"));
            }
            presentation.detail = checkedRangeText(result, tr(QStringLiteral("已检查 %1/%2 个驱动")));
            // 一个驱动都没有得到签名结论（例如没有取得已加载驱动的列表）：说明末尾写明原因。
            if ((result.flags & DriverSignatureNoneVerified) != 0)
            {
                presentation.detail += QStringLiteral(" · ") + tr(QStringLiteral("没有驱动完成签名校验"));
            }
            break;
        case HealthCategory::SystemProtection:
            presentation = presentSystemProtection(result);
            break;
        default:
            break;
        }
        // 未查完时保留已发现的异常或提示，不能把剩余的未知项显示为绿色通过。
        if (result.state == HealthState::Partial
            && (result.category == HealthCategory::ProcessSignature || result.category == HealthCategory::DriverSignature)
            && presentation.level == ks::ui::VerdictLevel::Trusted)
        {
            presentation.level = ks::ui::VerdictLevel::Unverifiable;
            presentation.headline = tr(QStringLiteral("检查不完整"));
        }
        return presentation;
    }

    QString HealthEnumerationSeparator()
    {
        // 中文界面用顿号，其它语言用半角逗号加空格。
        const bool chinese = ks::i18n::LanguageManager::instance().currentLanguageId().startsWith(
            QStringLiteral("zh"), Qt::CaseInsensitive);
        if (chinese)
        {
            return QStringLiteral("、");
        }
        return QStringLiteral(", ");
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
            // 徽章文字是名词：与启动项页判定列同一语境词条（英文 Hidden），不用按钮动词“隐藏”（Hide）。
            return ks::ui::HiddenVerdictText();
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
        // 内核风险条目：按风险中心判定映射来的等级写短文字（与风险中心判定列同一组文字）。
        if (finding.level == ks::ui::VerdictLevel::Danger)
        {
            return tr(QStringLiteral("高危"));
        }
        if (finding.level == ks::ui::VerdictLevel::Notice)
        {
            return tr(QStringLiteral("提示"));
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
