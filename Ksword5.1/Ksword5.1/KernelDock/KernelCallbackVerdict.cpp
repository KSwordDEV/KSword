#include "KernelCallbackVerdict.h"

// ============================================================
// KernelCallbackVerdict.cpp
// 作用：回调列表判定规则实现（规则与四处如实修正见头文件）。
// 共享计分输入与 ARK 风险中心 MonitorDock.ArkRiskCenter.cpp 的 callbackScoreInput 字段一一相同；
// 本文件不出现任何分数线。
// ============================================================

#include "KernelDock.h"
#include "../UI/VerdictAdapters.h"

#include "../../../shared/driver/KswordArkCallbackIoctl.h"
#include "../../../shared/evidence/ArkRiskScore.h"

#include <QTableWidgetItem>

#include <cstdint>

namespace
{
    namespace evidence = Ksword::Evidence;
    using ksword::kernel_dock_internal::FormatKernelVerdictAddress;
    using ksword::kernel_dock_internal::KernelVerdictGuidance;
    using ksword::kernel_dock_internal::kernelSourceText;

    // kCallbackNoticeFlag 作用：页面传给 ClassifyArkRiskVerdict 的提示位（不加分，只把低于可疑线的行标成“提示”）。
    constexpr std::uint32_t kCallbackNoticeFlag = 1U;

    // sharedCallbackLevel 作用：按风险中心同一组输入算出共享判定等级。
    // - 入参 entry：回调行；noticeFlags：页面提示位；返回：统一判定等级。
    ks::ui::VerdictLevel sharedCallbackLevel(const KernelCallbackEnumEntry& entry, const std::uint32_t noticeFlags)
    {
        // input：共享计分输入，字段与 CallbackEnumEntry 同名一一对应。
        evidence::ArkCallbackScoreInput input;
        input.status = entry.status;
        input.source = entry.source;
        input.moduleBase = entry.moduleBase;
        input.callbackAddress = entry.callbackAddress;
        input.fieldFlags = entry.fieldFlags;
        input.trustFlags = entry.trustFlags;
        const double riskScore = evidence::ArkCallbackRiskScore(input);
        return ks::ui::VerdictLevelFromArkRiskVerdict(
            evidence::ClassifyArkRiskVerdict(riskScore, false, noticeFlags));
    }

    // callbackSubjectText 作用：说明条“原因”开头的回调主体（类别，名称存在时附上名称）。
    // - 入参 entry：回调行；返回：如“进程 / ExampleCallback”。
    QString callbackSubjectText(const KernelCallbackEnumEntry& entry)
    {
        const QString classText = entry.classText.trimmed();
        const QString nameText = entry.nameText.trimmed();
        if (nameText.isEmpty() || nameText == classText)
        {
            return classText;
        }
        return classText.isEmpty() ? nameText : classText + QStringLiteral(" / ") + nameText;
    }

    // callbackTextOrPlaceholder 作用：字段为空时显示“<未解析>”（界面线程调用）。
    QString callbackTextOrPlaceholder(const QString& valueText)
    {
        return valueText.trimmed().isEmpty() ? ks::i18n::sourceText(QStringLiteral("<未解析>")) : valueText;
    }

    // callbacksAdviceText 作用：可疑 / 高危回调行的建议，与风险中心“内核回调”分组的建议同一句。
    QString callbacksAdviceText()
    {
        return ks::i18n::sourceText(QStringLiteral(
            "核对回调所属模块与签名；安全软件常注册这类回调，模块缺失或没有签名时值得进一步检查。"));
    }
}

namespace ksword::kernel_callback_verdict
{
    CallbackVerdict ClassifyCallbackEnum(const KernelCallbackEnumEntry& entry)
    {
        // verdict：返回值。
        CallbackVerdict verdict;
        switch (entry.status)
        {
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_OK:
            break;
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_SUSPICIOUS:
        {
            // 如实修正：R0 只在回调所属模块与注册驱动不符时给出 SUSPICIOUS，共享计分不读这个状态，
            // 可能只给很低的分；这里取共享等级与“可疑”中更严重的一个。
            verdict.kind = CallbackVerdictKind::OwnerMismatch;
            const ks::ui::VerdictLevel sharedLevel = sharedCallbackLevel(entry, 0U);
            verdict.level = ks::ui::VerdictSeverityRank(sharedLevel)
                    < ks::ui::VerdictSeverityRank(ks::ui::VerdictLevel::Suspicious)
                ? ks::ui::VerdictLevel::Suspicious
                : sharedLevel;
            return verdict;
        }
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_NOT_REGISTERED:
            // 查询成功、该来源为空（R0 确认注册链为空，或 KSword 自身回调当前未注册），没有可判定的回调。
            // 如实修正：风险中心把这类行按普通行计分（发出它的来源都不是私有遍历，空链行也没有回调地址，常见为低风险）；
            // 这里固定判“可信”一级并保留“未注册”文字，不计入“无法检查”，也不显示说明条。
            verdict.kind = CallbackVerdictKind::NotRegistered;
            verdict.level = ks::ui::VerdictLevel::Trusted;
            return verdict;
        default:
            // 如实修正：查询失败 / 当前不支持 / 截断 / 未知状态的行不参与共享计分
            // （共享计分会把查询失败行算到高危），一律判“无法检查”。
            verdict.kind = CallbackVerdictKind::Unverifiable;
            verdict.level = ks::ui::VerdictLevel::Unverifiable;
            return verdict;
        }

        // 如实修正：私有特征扫描的定位行只记录数组 / 全局变量地址，没有回调函数，
        // 共享计分会按“私有来源 + 缺模块字段 + 无可信来源”算成可疑；这里判“提示”。
        if (entry.source == KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_PATTERN_SCAN && entry.callbackAddress == 0U)
        {
            verdict.kind = CallbackVerdictKind::Locator;
            verdict.level = ks::ui::VerdictLevel::Notice;
            return verdict;
        }

        // moduleUnresolved：有回调地址却没有匹配到已加载模块；带提示位，可信来源的这类行至少显示为“提示”。
        const bool moduleUnresolved = entry.callbackAddress != 0U && entry.moduleBase == 0U;
        verdict.level = sharedCallbackLevel(entry, moduleUnresolved ? kCallbackNoticeFlag : 0U);
        if (moduleUnresolved)
        {
            verdict.kind = CallbackVerdictKind::ModuleUnresolved;
        }
        else if (ks::ui::IsAttentionVerdict(verdict.level))
        {
            verdict.kind = CallbackVerdictKind::UnverifiedSource;
        }
        else
        {
            verdict.kind = CallbackVerdictKind::Clean;
        }
        return verdict;
    }

    QString CallbackVerdictSourceText(const CallbackVerdictKind kind)
    {
        switch (kind)
        {
        case CallbackVerdictKind::OwnerMismatch:
            return QStringLiteral("归属不符");
        case CallbackVerdictKind::ModuleUnresolved:
            return QStringLiteral("模块未解析");
        case CallbackVerdictKind::Locator:
            return QStringLiteral("定位线索");
        case CallbackVerdictKind::UnverifiedSource:
            return QStringLiteral("来源未验证");
        case CallbackVerdictKind::NotRegistered:
            return QStringLiteral("未注册");
        case CallbackVerdictKind::Unverifiable:
            return QStringLiteral("无法检查");
        case CallbackVerdictKind::Clean:
        default:
            return QStringLiteral("可信");
        }
    }

    QString CallbackEnumVerdictText(const KernelCallbackEnumEntry& entry)
    {
        return kernelSourceText(CallbackVerdictSourceText(ClassifyCallbackEnum(entry).kind));
    }

    QTableWidgetItem* MakeCallbackEnumVerdictCell(const KernelCallbackEnumEntry& entry)
    {
        // verdict：本行判定；cell：只读判定单元格，附加判定类别角色供“模块未解析”筛选读取。
        const CallbackVerdict verdict = ClassifyCallbackEnum(entry);
        ks::ui::VerdictTableItem* cell = ks::ui::MakeVerdictTableItem(
            verdict.level,
            kernelSourceText(CallbackVerdictSourceText(verdict.kind)));
        cell->setData(kCallbackVerdictKindRole, static_cast<int>(verdict.kind));
        return cell;
    }

    QVector<ks::ui::VerdictCellFilter> CallbackEnumVerdictFilters()
    {
        // filters：全部 / 需关注 / 模块未解析 / 无法检查，再加计数专用筛选。
        QVector<ks::ui::VerdictCellFilter> filters;
        filters.append(ks::ui::MakeAllVerdictCellFilter());
        filters.append(ks::ui::MakeAttentionVerdictCellFilter());
        filters.append(ks::ui::VerdictCellFilter{
            QString::fromLatin1(kCallbackFilterUnresolved),
            [](const QTableWidgetItem* verdictCell) {
                return verdictCell != nullptr
                    && verdictCell->data(kCallbackVerdictKindRole).toInt()
                        == static_cast<int>(CallbackVerdictKind::ModuleUnresolved);
            } });
        // “无法检查”包括查询失败、当前不支持、截断与未知状态行（等级都是 Unverifiable）；未注册行不在其中。
        filters.append(ks::ui::MakeLevelVerdictCellFilter(
            QString::fromLatin1(ks::ui::kVerdictFilterUnverifiable),
            ks::ui::VerdictLevel::Unverifiable));
        ksword::kernel_dock_internal::AppendKernelVerdictTallyFilters(filters);
        return filters;
    }

    KernelVerdictGuidance BuildCallbackEnumGuidance(const KernelCallbackEnumEntry& entry)
    {
        // guidance：返回值；verdict：本行判定，与判定列同一函数算出。
        KernelVerdictGuidance guidance;
        const CallbackVerdict verdict = ClassifyCallbackEnum(entry);
        guidance.level = verdict.level;

        // subjectText：原因开头的回调主体；detailText：R0 详情（归属不符时含两个模块基址）。
        const QString subjectText = callbackSubjectText(entry);
        const QString detailText = entry.detailText.trimmed();
        switch (verdict.kind)
        {
        case CallbackVerdictKind::OwnerMismatch:
            guidance.why = (detailText.isEmpty() ? entry.statusText : detailText)
                + QStringLiteral("\n")
                + ks::i18n::sourceText(QStringLiteral("模块：%1")).arg(callbackTextOrPlaceholder(entry.modulePathText));
            guidance.advice = callbacksAdviceText();
            break;
        case CallbackVerdictKind::ModuleUnresolved:
            guidance.why = ks::i18n::sourceText(QStringLiteral("%1：回调地址 %2 没有匹配到已加载模块"))
                .arg(subjectText, FormatKernelVerdictAddress(entry.callbackAddress));
            guidance.advice = ks::i18n::sourceText(QStringLiteral(
                "右键“反汇编此处”查看回调代码；不属于任何模块的回调常见于 Rootkit，确认来源后再处置。"));
            break;
        case CallbackVerdictKind::Locator:
            guidance.why = ks::i18n::sourceText(QStringLiteral("%1：私有结构定位到的地址 %2，没有回调函数地址"))
                .arg(subjectText, FormatKernelVerdictAddress(entry.registrationAddress));
            guidance.advice = ks::i18n::sourceText(QStringLiteral(
                "单独出现时多为正常现象，可结合同一对象的其它记录判断；暂不计入需关注。"));
            break;
        case CallbackVerdictKind::UnverifiedSource:
            guidance.why = ks::i18n::sourceText(QStringLiteral("%1：来源 %2（%3）"))
                .arg(subjectText, entry.sourceText, entry.sourceTrustText);
            guidance.advice = callbacksAdviceText();
            break;
        case CallbackVerdictKind::Unverifiable:
        {
            // 原因引用行状态与 R0 详情；只有查询失败、截断或未知状态才建议提权重试，
            // 当前不支持的来源重试也不会变。
            guidance.why = entry.statusText.trimmed().isEmpty()
                ? ks::i18n::sourceText(CallbackVerdictSourceText(verdict.kind))
                : entry.statusText;
            if (!detailText.isEmpty() && detailText != entry.statusText.trimmed())
            {
                guidance.why += QStringLiteral("\n") + detailText;
            }
            const bool retryMayHelp = entry.status == KSWORD_ARK_CALLBACK_ENUM_STATUS_QUERY_FAILED
                || entry.status == KSWORD_ARK_CALLBACK_ENUM_STATUS_BUFFER_TRUNCATED
                || entry.status == KSWORD_ARK_CALLBACK_ENUM_STATUS_UNKNOWN;
            guidance.advice = retryMayHelp
                ? ks::i18n::sourceText(QStringLiteral("以管理员身份运行后点刷新重试。"))
                : QString();
            break;
        }
        case CallbackVerdictKind::NotRegistered:
            // 未注册是查询成功的空结果，与可信行一样不显示说明条。
            guidance.level = ks::ui::VerdictLevel::NotChecked;
            break;
        case CallbackVerdictKind::Clean:
        default:
            guidance.level = ks::ui::VerdictLevel::NotChecked;
            break;
        }
        return guidance;
    }
}
