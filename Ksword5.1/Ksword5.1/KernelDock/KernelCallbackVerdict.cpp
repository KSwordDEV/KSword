#include "KernelCallbackVerdict.h"

// ============================================================
// KernelCallbackVerdict.cpp
// 作用：回调列表判定实现：类别与等级交给 shared/evidence 的 ClassifyArkCallbackRow（规则见头文件），
// 本文件只负责把回调行转成共享输入、生成判定单元格、筛选与说明条文字；不出现任何分数线。
// 共享输入与 ARK 风险中心的回调输入字段一一相同。
// ============================================================

#include "KernelDock.h"
#include "../UI/VerdictAdapters.h"

#include "../../../shared/driver/KswordArkCallbackIoctl.h"
#include "../../../shared/evidence/ArkRiskScore.h"
#include "../../../shared/evidence/ArkRiskVerdictRules.h"

#include <QTableWidgetItem>

#include <cstdint>

// 判定表用到、风险中心没有核对过的回调状态镜像值：协议一改就编译失败。
static_assert(Ksword::Evidence::ArkRiskBits::kCallbackStatusOk == KSWORD_ARK_CALLBACK_ENUM_STATUS_OK,
    "ArkRiskBits callback OK drift");
static_assert(Ksword::Evidence::ArkRiskBits::kCallbackStatusNotRegistered == KSWORD_ARK_CALLBACK_ENUM_STATUS_NOT_REGISTERED,
    "ArkRiskBits callback not-registered drift");
static_assert(Ksword::Evidence::ArkRiskBits::kCallbackStatusSuspicious == KSWORD_ARK_CALLBACK_ENUM_STATUS_SUSPICIOUS,
    "ArkRiskBits callback suspicious drift");

namespace
{
    namespace evidence = Ksword::Evidence;
    using ksword::kernel_dock_internal::FormatKernelVerdictAddress;
    using ksword::kernel_dock_internal::KernelVerdictGuidance;
    using ksword::kernel_dock_internal::kernelSourceText;

    // callbackRowInput 作用：把回调行转成共享判定输入（字段与 KernelCallbackEnumEntry 同名一一对应）。
    // - 入参 entry：回调行；返回：共享计分 / 判定输入。纯函数，工作线程可调用。
    evidence::ArkCallbackScoreInput callbackRowInput(const KernelCallbackEnumEntry& entry)
    {
        // input：返回值。
        evidence::ArkCallbackScoreInput input;
        input.status = entry.status;
        input.source = entry.source;
        input.moduleBase = entry.moduleBase;
        input.callbackAddress = entry.callbackAddress;
        input.fieldFlags = entry.fieldFlags;
        input.trustFlags = entry.trustFlags;
        return input;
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
        // rowVerdict：共享判定（与风险中心同一份规则：定位行提示、SUSPICIOUS 至少可疑、
        // 状态行无法检查、未注册为低风险）；verdict：返回值，等级映射成界面判定等级。
        const evidence::ArkCallbackRowVerdict rowVerdict = evidence::ClassifyArkCallbackRow(callbackRowInput(entry));
        CallbackVerdict verdict;
        verdict.kind = rowVerdict.kind;
        // 映射：低风险 → 可信（未注册行同样是“可信”一级，文字仍写“未注册”），无法检查 → 无法检查。
        verdict.level = ks::ui::VerdictLevelFromArkRiskVerdict(rowVerdict.verdict);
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
