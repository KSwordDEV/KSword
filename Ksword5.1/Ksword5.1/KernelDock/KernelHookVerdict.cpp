#include "KernelHookVerdict.h"

// ============================================================
// KernelHookVerdict.cpp
// 作用：Inline Hook 与 IAT/EAT 两页的判定规则实现（规则说明见头文件）。
// 等级一律经 shared/evidence 的计分与判定函数得出，与 ARK 风险中心（MonitorDock.ArkRiskCenter.cpp
// appendInlineHooks / appendIatEatHooks）使用同一组输入；本文件不出现任何分数线。
// ============================================================

#include "KernelDock.h"
#include "../UI/VerdictAdapters.h"

#include "../../../shared/driver/KswordArkKernelIoctl.h"
#include "../../../shared/evidence/ArkRiskScore.h"

#include <QTableWidgetItem>

#include <cstdint>

namespace
{
    namespace evidence = Ksword::Evidence;
    using ksword::kernel_dock_internal::FormatKernelVerdictAddress;
    using ksword::kernel_dock_internal::KernelVerdictGuidance;
    using ksword::kernel_dock_internal::kernelSourceText;

    // kPageNoticeFlag 作用：页面传给 ClassifyArkRiskVerdict 的提示位。
    // 提示位不加分，只在分数低于可疑线时把“低风险”改成“提示”，因此不会改变需关注条数。
    constexpr std::uint32_t kPageNoticeFlag = 1U;

    // hookTextOrPlaceholder 作用：字段为空时显示“<未解析>”，说明条里不出现空白占位。
    // - 入参 valueText：字段文字；返回：原文或当前语言的“<未解析>”（界面线程调用）。
    QString hookTextOrPlaceholder(const QString& valueText)
    {
        return valueText.trimmed().isEmpty() ? ks::i18n::sourceText(QStringLiteral("<未解析>")) : valueText;
    }

    // hooksAdviceText 作用：高危 / 可疑钩子行的建议，与风险中心“内核钩子”分组的建议同一句。
    QString hooksAdviceText()
    {
        return ks::i18n::sourceText(QStringLiteral(
            "核对跳转目标所属模块是否为安全软件或虚拟化驱动；不认识的目标可右键反汇编查看，不要直接还原系统函数。"));
    }

    // noticeAdviceText 作用：“提示”行的建议，与风险中心提示行同一句。
    QString noticeAdviceText()
    {
        return ks::i18n::sourceText(QStringLiteral(
            "单独出现时多为正常现象，可结合同一对象的其它记录判断；暂不计入需关注。"));
    }

    // unverifiableAdviceText 作用：“无法检查”行的建议。
    QString unverifiableAdviceText()
    {
        return ks::i18n::sourceText(QStringLiteral("以管理员身份运行后点刷新重试。"));
    }
}

namespace ksword::kernel_hook_verdict
{
    InlineHookVerdict ClassifyInlineHook(const KernelInlineHookEntry& entry)
    {
        // verdict：返回值；磁盘差异只在已取得磁盘基线时成立，“不可比较”不算差异。
        InlineHookVerdict verdict;
        verdict.diskDiffers = entry.diskBaselineAvailable && entry.diskBaselineDiffers;

        // noticeFlags：本行的提示位，默认没有。
        std::uint32_t noticeFlags = 0U;
        switch (entry.status)
        {
        case KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS:
            // R0：跳转目标落在另一个已加载模块。
            verdict.kind = InlineHookVerdictKind::OutsideJump;
            break;
        case KSWORD_ARK_KERNEL_HOOK_STATUS_INTERNAL_BRANCH:
            // R0 把“跳到本模块”和“目标不在任何已加载模块”都报成 INTERNAL_BRANCH；
            // 只有目标落在已加载模块时 R0 才填目标模块基址，据此区分两者。两者都带提示位。
            verdict.kind = entry.targetModuleBase == 0U
                ? InlineHookVerdictKind::UnresolvedTarget
                : InlineHookVerdictKind::InternalJump;
            noticeFlags = kPageNoticeFlag;
            break;
        case KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN:
            // 干净行：开头字节与磁盘文件不同（但不像任何钩子形态）时标成“与磁盘不同”并带提示位。
            verdict.kind = verdict.diskDiffers ? InlineHookVerdictKind::DiskDiff : InlineHookVerdictKind::Clean;
            noticeFlags = verdict.diskDiffers ? kPageNoticeFlag : 0U;
            break;
        default:
            // 如实修正：R0 逐行只给 CLEAN / INTERNAL_BRANCH / SUSPICIOUS；其它行状态表示这一行没有读成，
            // 共享计分会把它算成低风险，页面改判“无法检查”。
            verdict.kind = InlineHookVerdictKind::Unverifiable;
            verdict.level = ks::ui::VerdictLevel::Unverifiable;
            return verdict;
        }

        // riskScore：与风险中心同一输入——行状态 + 是否检测到补丁形态。
        const double riskScore = evidence::ArkKernelHookRiskScore(
            entry.status,
            entry.hookType != KSWORD_ARK_INLINE_HOOK_TYPE_NONE);
        verdict.level = ks::ui::VerdictLevelFromArkRiskVerdict(
            evidence::ClassifyArkRiskVerdict(riskScore, false, noticeFlags));
        return verdict;
    }

    IatEatHookVerdict ClassifyIatEatHook(const KernelIatEatHookEntry& entry)
    {
        // verdict：返回值。
        IatEatHookVerdict verdict;
        switch (entry.status)
        {
        case KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS:
            // R0：IAT 项指向声明导入模块以外，或 EAT 项指向映像以外（且不是转发）。
            verdict.kind = entry.hookClass == KSWORD_ARK_IAT_EAT_HOOK_CLASS_EAT
                ? IatEatHookVerdictKind::ExportRedirect
                : IatEatHookVerdictKind::ImportRedirect;
            break;
        case KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN:
            verdict.kind = IatEatHookVerdictKind::Clean;
            break;
        default:
            // 如实修正：R0 逐行只给 CLEAN / SUSPICIOUS，其它行状态改判“无法检查”。
            verdict.kind = IatEatHookVerdictKind::Unverifiable;
            verdict.level = ks::ui::VerdictLevel::Unverifiable;
            return verdict;
        }

        // targetDiffers：与风险中心相同——当前目标与期望目标都非 0 且不相等才算指针差异。
        const bool targetDiffers = entry.currentTarget != 0U
            && entry.expectedTarget != 0U
            && entry.currentTarget != entry.expectedTarget;
        const double riskScore = evidence::ArkKernelHookRiskScore(entry.status, targetDiffers);
        verdict.level = ks::ui::VerdictLevelFromArkRiskVerdict(
            evidence::ClassifyArkRiskVerdict(riskScore, false, 0U));
        return verdict;
    }

    QString InlineHookVerdictSourceText(const InlineHookVerdictKind kind)
    {
        switch (kind)
        {
        case InlineHookVerdictKind::OutsideJump:
            // 文字不写等级：R0 只在检测到补丁形态时给 SUSPICIOUS，共享计分恒为高危，
            // 写“可疑”会与判定列的高危着色和摘要分项“高危 N”矛盾。
            return QStringLiteral("外跳");
        case InlineHookVerdictKind::InternalJump:
            return QStringLiteral("模块内跳转");
        case InlineHookVerdictKind::UnresolvedTarget:
            return QStringLiteral("目标未解析");
        case InlineHookVerdictKind::DiskDiff:
            return QStringLiteral("与磁盘不同");
        case InlineHookVerdictKind::Unverifiable:
            return QStringLiteral("无法检查");
        case InlineHookVerdictKind::Clean:
        default:
            return QStringLiteral("可信");
        }
    }

    QString IatEatHookVerdictSourceText(const IatEatHookVerdictKind kind)
    {
        switch (kind)
        {
        case IatEatHookVerdictKind::ImportRedirect:
            return QStringLiteral("导入被改向");
        case IatEatHookVerdictKind::ExportRedirect:
            return QStringLiteral("导出被改向");
        case IatEatHookVerdictKind::Unverifiable:
            return QStringLiteral("无法检查");
        case IatEatHookVerdictKind::Clean:
        default:
            return QStringLiteral("可信");
        }
    }

    QString InlineHookVerdictText(const KernelInlineHookEntry& entry)
    {
        return kernelSourceText(InlineHookVerdictSourceText(ClassifyInlineHook(entry).kind));
    }

    QString IatEatHookVerdictText(const KernelIatEatHookEntry& entry)
    {
        return kernelSourceText(IatEatHookVerdictSourceText(ClassifyIatEatHook(entry).kind));
    }

    QTableWidgetItem* MakeInlineHookVerdictCell(const KernelInlineHookEntry& entry)
    {
        // verdict：本行判定；cell：只读判定单元格，附加类别与磁盘差异两个角色供筛选谓词读取。
        const InlineHookVerdict verdict = ClassifyInlineHook(entry);
        ks::ui::VerdictTableItem* cell = ks::ui::MakeVerdictTableItem(
            verdict.level,
            kernelSourceText(InlineHookVerdictSourceText(verdict.kind)));
        cell->setData(kHookVerdictKindRole, static_cast<int>(verdict.kind));
        cell->setData(kHookDiskDiffRole, verdict.diskDiffers);
        return cell;
    }

    QTableWidgetItem* MakeIatEatHookVerdictCell(const KernelIatEatHookEntry& entry)
    {
        // verdict：本行判定；cell：只读判定单元格，附加判定类别角色。
        const IatEatHookVerdict verdict = ClassifyIatEatHook(entry);
        ks::ui::VerdictTableItem* cell = ks::ui::MakeVerdictTableItem(
            verdict.level,
            kernelSourceText(IatEatHookVerdictSourceText(verdict.kind)));
        cell->setData(kHookVerdictKindRole, static_cast<int>(verdict.kind));
        return cell;
    }

    QVector<ks::ui::VerdictCellFilter> InlineHookVerdictFilters()
    {
        // filters：全部 / 需关注 / 目标未解析 / 与磁盘不同，再加计数专用筛选。
        QVector<ks::ui::VerdictCellFilter> filters;
        filters.append(ks::ui::MakeAllVerdictCellFilter());
        filters.append(ks::ui::MakeAttentionVerdictCellFilter());
        filters.append(ks::ui::VerdictCellFilter{
            QString::fromLatin1(kInlineFilterUnresolved),
            [](const QTableWidgetItem* verdictCell) {
                return verdictCell != nullptr
                    && verdictCell->data(kHookVerdictKindRole).toInt()
                        == static_cast<int>(InlineHookVerdictKind::UnresolvedTarget);
            } });
        // “与磁盘不同”按磁盘差异角色匹配，与行状态无关，便于和外跳行交叉核对。
        filters.append(ks::ui::VerdictCellFilter{
            QString::fromLatin1(kInlineFilterDiskDiff),
            [](const QTableWidgetItem* verdictCell) {
                return verdictCell != nullptr && verdictCell->data(kHookDiskDiffRole).toBool();
            } });
        ksword::kernel_dock_internal::AppendKernelVerdictTallyFilters(filters);
        return filters;
    }

    QVector<ks::ui::VerdictCellFilter> IatEatHookVerdictFilters()
    {
        // filters：全部 / 需关注 / 导入被改向 / 导出被改向，再加计数专用筛选。
        QVector<ks::ui::VerdictCellFilter> filters;
        filters.append(ks::ui::MakeAllVerdictCellFilter());
        filters.append(ks::ui::MakeAttentionVerdictCellFilter());
        filters.append(ks::ui::VerdictCellFilter{
            QString::fromLatin1(kIatFilterImportRedirect),
            [](const QTableWidgetItem* verdictCell) {
                return verdictCell != nullptr
                    && verdictCell->data(kHookVerdictKindRole).toInt()
                        == static_cast<int>(IatEatHookVerdictKind::ImportRedirect);
            } });
        filters.append(ks::ui::VerdictCellFilter{
            QString::fromLatin1(kIatFilterExportRedirect),
            [](const QTableWidgetItem* verdictCell) {
                return verdictCell != nullptr
                    && verdictCell->data(kHookVerdictKindRole).toInt()
                        == static_cast<int>(IatEatHookVerdictKind::ExportRedirect);
            } });
        ksword::kernel_dock_internal::AppendKernelVerdictTallyFilters(filters);
        return filters;
    }

    KernelVerdictGuidance BuildInlineHookGuidance(const KernelInlineHookEntry& entry)
    {
        // guidance：返回值；verdict：本行判定，与判定列同一函数算出，保证说明与判定一致。
        KernelVerdictGuidance guidance;
        const InlineHookVerdict verdict = ClassifyInlineHook(entry);
        guidance.level = verdict.level;

        // moduleText / functionText / targetAddressText：原因里引用的已采集字段。
        const QString moduleText = hookTextOrPlaceholder(entry.moduleNameText);
        const QString functionText = hookTextOrPlaceholder(entry.functionNameText);
        const QString targetAddressText = FormatKernelVerdictAddress(entry.targetAddress);
        switch (verdict.kind)
        {
        case InlineHookVerdictKind::OutsideJump:
            guidance.why = ks::i18n::sourceText(QStringLiteral("%1!%2：%3，跳到 %4（%5）"))
                .arg(moduleText, functionText, entry.hookTypeText,
                    hookTextOrPlaceholder(entry.targetModuleNameText), targetAddressText);
            // 磁盘比对结论一并写出：外跳同样存在于磁盘文件时（如跳板桩），结论是“一致”。
            if (!entry.diskBaselineStatusText.trimmed().isEmpty())
            {
                guidance.why += QStringLiteral("\n")
                    + ks::i18n::sourceText(QStringLiteral("磁盘：%1")).arg(entry.diskBaselineStatusText);
            }
            guidance.advice = hooksAdviceText();
            break;
        case InlineHookVerdictKind::UnresolvedTarget:
            // 有跳转目标时写出目标地址；RET / INT3 等补丁没有跳转目标，单独说明。
            guidance.why = entry.targetAddress != 0U
                ? ks::i18n::sourceText(QStringLiteral("%1!%2：%3，目标 %4 没有匹配到已加载模块"))
                    .arg(moduleText, functionText, entry.hookTypeText, targetAddressText)
                : ks::i18n::sourceText(QStringLiteral("%1!%2：%3，入口被改写但没有跳转目标"))
                    .arg(moduleText, functionText, entry.hookTypeText);
            guidance.advice = ks::i18n::sourceText(QStringLiteral(
                "右键“反汇编此处”查看入口或目标代码；跳到非模块内存的入口值得进一步检查。"));
            break;
        case InlineHookVerdictKind::InternalJump:
            guidance.why = ks::i18n::sourceText(QStringLiteral("%1!%2：%3，跳到本模块 %4"))
                .arg(moduleText, functionText, entry.hookTypeText, targetAddressText);
            guidance.advice = noticeAdviceText();
            break;
        case InlineHookVerdictKind::DiskDiff:
            guidance.why = ks::i18n::sourceText(QStringLiteral("%1!%2：内存字节与磁盘文件不同"))
                .arg(moduleText, functionText)
                + QStringLiteral("\n")
                + ks::i18n::sourceText(QStringLiteral("内存 %1\n磁盘 %2"))
                    .arg(entry.currentBytesText, entry.diskBytesText);
            guidance.advice = ks::i18n::sourceText(QStringLiteral(
                "热补丁与厂商运行时改写也会造成差异；右键“反汇编此处”查看开头指令。"));
            break;
        case InlineHookVerdictKind::Unverifiable:
            // 原因直接引用行状态文字；状态文字为空时退回判定短文字。
            guidance.why = entry.statusText.trimmed().isEmpty()
                ? ks::i18n::sourceText(InlineHookVerdictSourceText(verdict.kind))
                : entry.statusText;
            guidance.advice = unverifiableAdviceText();
            break;
        case InlineHookVerdictKind::Clean:
        default:
            // 可信行不显示说明。
            guidance.level = ks::ui::VerdictLevel::NotChecked;
            break;
        }
        return guidance;
    }

    KernelVerdictGuidance BuildIatEatHookGuidance(const KernelIatEatHookEntry& entry)
    {
        // guidance：返回值；verdict：本行判定，与判定列同一函数算出。
        KernelVerdictGuidance guidance;
        const IatEatHookVerdict verdict = ClassifyIatEatHook(entry);
        guidance.level = verdict.level;

        // moduleText / itemText / targetAddressText：原因里引用的模块、函数（或序号）与当前目标。
        const QString moduleText = hookTextOrPlaceholder(entry.moduleNameText);
        const QString itemText = entry.functionNameText.trimmed().isEmpty()
            ? QStringLiteral("#%1").arg(entry.ordinal)
            : entry.functionNameText;
        const QString targetAddressText = FormatKernelVerdictAddress(entry.currentTarget);
        switch (verdict.kind)
        {
        case IatEatHookVerdictKind::ImportRedirect:
            guidance.why = ks::i18n::sourceText(QStringLiteral("%1 的导入项 %2（声明来自 %3）指向 %4（%5）"))
                .arg(moduleText, itemText, hookTextOrPlaceholder(entry.importModuleNameText),
                    hookTextOrPlaceholder(entry.targetModuleNameText), targetAddressText);
            // R0 只在目标落在已加载模块时填目标模块基址；为 0 表示指向非模块内存。
            if (entry.targetModuleBase == 0U)
            {
                guidance.why += QStringLiteral("\n")
                    + ks::i18n::sourceText(QStringLiteral("目标没有匹配到已加载模块"));
            }
            guidance.advice = hooksAdviceText();
            break;
        case IatEatHookVerdictKind::ExportRedirect:
            guidance.why = ks::i18n::sourceText(QStringLiteral("%1 的导出 %2 指向映像外地址 %3"))
                .arg(moduleText, itemText, targetAddressText);
            guidance.advice = hooksAdviceText();
            break;
        case IatEatHookVerdictKind::Unverifiable:
            guidance.why = entry.statusText.trimmed().isEmpty()
                ? ks::i18n::sourceText(IatEatHookVerdictSourceText(verdict.kind))
                : entry.statusText;
            guidance.advice = unverifiableAdviceText();
            break;
        case IatEatHookVerdictKind::Clean:
        default:
            guidance.level = ks::ui::VerdictLevel::NotChecked;
            break;
        }
        return guidance;
    }
}
