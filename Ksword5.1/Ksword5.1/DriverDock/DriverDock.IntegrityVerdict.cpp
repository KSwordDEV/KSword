#include "DriverDock.Internal.h"
#include "DriverDock.IntegrityVerdict.h"

// ============================================================
// DriverDock.IntegrityVerdict.cpp
// 作用：驱动›驱动完整性页接入统一列表骨架，并提供与 Module Cross-View 页共用的部分：
// - 判定列、带计数筛选标签、被标出证据的“原因 / 建议”说明条、浮在证据表底部的采集摘要覆盖层；
// - 两页共用的右键菜单（复制当前行、反汇编此处、在驱动页定位模块）与草稿提示标签；
// - 首页体检或目录带筛选跳转（DriverDock::applyNavigationFilter 转到这里）。
// 判定规则（只读已采集的证据，不新增查询）：
// - 等级取 ks::ui::integrity::verdictLevelOf(风险位, 置信度, 证据类)，即 shared/evidence ArkRiskVerdictRules 的
//   行判定：判定表按风险位（必要时按证据类）给出等级下限，再与风险中心同一套分数判定取更严重者；
//   例如派遣表上的“Owner不匹配”为提示，DriverObject / KLDR / 设备链根上的为可疑，跨驱动挂接只显示文字；
// - 只带“这一项检查做不了”位的证据记为无法检查，没有风险位（或只带跨驱动挂接）的证据记为正常；
// - 阈值与等级只在 shared/evidence，本页不写分数与位集合。
// 计数按当前页范围的全部证据统计，不受筛选与标题栏表格搜索影响；
// 摘要行（证据表底部覆盖层）是两页唯一的采集状态显示，工具栏标签只保留草稿与输入提示（为空时隐藏）。
// ============================================================

#include "../UI/CollectionSummaryLine.h"
#include "../UI/CollectionSummaryOverlay.h"
#include "../UI/IntegrityRiskPresentation.h"
#include "../UI/KernelAddressMenuActions.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/ResultFilterBar.h"
#include "../UI/TableContextMenu.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/VerdictGuidanceStrip.h"
#include "../UI/VerdictPresentation.h"
#include "../UI/VerdictTableSupport.h"

#include <QHash>
#include <QHeaderView>
#include <QMenu>
#include <QPointer>
#include <QStringList>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QVector>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>

// 列号、数据角色、证据文字工具与 driverText 都定义在 driver_dock_internal 命名空间（DriverDock.Internal.h）。
using namespace ksword::driver_dock_internal;

namespace
{
    // 两页共用的筛选 id：“全部”“需关注”“无法检查”与首页跳转使用同一组 id。
    const QString kFilterAll = QString::fromLatin1(ks::ui::kVerdictFilterAll);
    const QString kFilterAttention = QString::fromLatin1(ks::ui::kVerdictFilterAttention);
    const QString kFilterUnverifiable = QString::fromLatin1(ks::ui::kVerdictFilterUnverifiable);
    // 页面专有筛选 id：完整性页“风险项”、Cross-View 页“来源不一致”。
    const QString kFilterFlagged = QStringLiteral("flagged");
    const QString kFilterMismatch = QStringLiteral("mismatch");

    // kMismatchRiskMask：各来源记录对不上的风险位（归属、节、服务、模块记录），Cross-View 页“来源不一致”筛选使用。
    constexpr quint32 kMismatchRiskMask =
        KSWORD_ARK_DRIVER_INTEGRITY_RISK_OWNER_MISMATCH |
        KSWORD_ARK_DRIVER_INTEGRITY_RISK_SECTION_MISMATCH |
        KSWORD_ARK_DRIVER_INTEGRITY_RISK_SERVICE_MISSING |
        KSWORD_ARK_DRIVER_INTEGRITY_RISK_MODULE_UNRESOLVED;

    // kReadFailedRiskMask：证据读取失败的风险位；带这些位的证据计入摘要行的“读取失败”原因。
    constexpr quint32 kReadFailedRiskMask =
        KSWORD_ARK_DRIVER_INTEGRITY_RISK_QUERY_FAILED |
        KSWORD_ARK_DRIVER_INTEGRITY_RISK_UNAVAILABLE;

    // EvidenceTally：一页范围内的证据计数，筛选标签、摘要行共用，保证两处数字一致。
    struct EvidenceTally
    {
        int total = 0;        // total：本页范围内的证据总数（Cross-View 只计六类模块来源证据）。
        int attention = 0;    // attention：需关注的证据数（统一规则：高危或可疑）。
        int danger = 0;       // danger：判定为高危的证据数。
        int suspicious = 0;   // suspicious：判定为可疑的证据数。
        int notice = 0;       // notice：判定为提示的证据数。
        int flagged = 0;      // flagged：带任一风险位的证据数（完整性页“风险项”，与原“仅风险项”同一条件）。
        int unverifiable = 0; // unverifiable：带任一“检查没做成”位的证据数（“无法检查”筛选，含已标出的）。
        int mismatch = 0;     // mismatch：带来源不一致位的证据数（Cross-View 页“来源不一致”）。
        int readFailed = 0;   // readFailed：带查询失败 / 不可用位的证据数，摘要行写成不完整原因。
    };

    // EvidenceSummaryInputs：生成页底摘要所需的页面状态（由友元函数从 DriverDock 取出后传入）。
    struct EvidenceSummaryInputs
    {
        bool querying = false;          // querying：完整性查询是否进行中。
        bool hasResult = false;         // hasResult：是否已有一次查询返回。
        bool resultCpuOnly = false;     // resultCpuOnly：当前结果是否只查了 CPU 证据。
        QString targetText;             // targetText：当前结果对应的驱动名 / 基址；没有目标时为空。
        QDateTime sampledAt;            // sampledAt：当前结果的查询完成时间。
        qint64 elapsedMs = -1;          // elapsedMs：当前结果的查询用时（毫秒），未知时为 -1。
        int shownRows = -1;             // shownRows：筛选后表格里的行数。
        const ksword::ark::DriverIntegrityResult* result = nullptr; // result：最近一次查询的元信息（状态位、返回行数等）。
    };

    // pageVerdictLevel 作用：一条证据的统一判定等级（风险位 + 置信度 + 证据类，规则见文件头）。
    ks::ui::VerdictLevel pageVerdictLevel(const ksword::ark::DriverIntegrityEvidenceEntry& entry)
    {
        return ks::ui::integrity::verdictLevelOf(entry.riskFlags, entry.confidence, entry.evidenceClass);
    }

    // evidenceVerdictText 作用：判定列短文字（当前语言）；没有风险位的证据沿用风险列的“正常”。
    QString evidenceVerdictText(const ks::ui::VerdictLevel level)
    {
        if (level == ks::ui::VerdictLevel::Trusted)
        {
            return ks::i18n::sourceText(QStringLiteral("正常"));
        }
        return ks::i18n::sourceText(ks::ui::VerdictLevelSourceText(level));
    }

    // isCpuEvidenceClass 作用：判断证据是否来自 CPU 侧（控制寄存器、描述符表、MSR、IDT、GDT）。
    // 这些证据没有驱动对象，说明条按 G/CPU/V 描述位置，建议也不同。
    bool isCpuEvidenceClass(const std::uint32_t evidenceClass)
    {
        return evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_CPU_CONTROL
            || evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DESCRIPTOR_TABLE
            || evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_MSR_ENTRY
            || evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_IDT_HANDLER
            || evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_GDT_DESCRIPTOR;
    }

    // evidenceMatchesFilter 作用：一条证据是否属于某个筛选标签（纯函数，计数与建表共用同一套条件）。
    // 入参 page：哪一页；entry：证据；filterId：筛选 id，空或不认识时视为“全部”。
    bool evidenceMatchesFilter(
        const DriverIntegrityVerdictPage page,
        const ksword::ark::DriverIntegrityEvidenceEntry& entry,
        const QString& filterId)
    {
        if (filterId.isEmpty() || filterId == kFilterAll)
        {
            return true;
        }
        if (filterId == kFilterAttention)
        {
            return ks::ui::IsAttentionVerdict(pageVerdictLevel(entry));
        }
        // “无法检查”按风险位判断：只要有一项检查没做成就列出，已判为高危等的证据也会列出。
        if (filterId == kFilterUnverifiable)
        {
            return (entry.riskFlags & ks::ui::integrity::unverifiableRiskMask()) != 0U;
        }
        if (page == DriverIntegrityVerdictPage::Integrity && filterId == kFilterFlagged)
        {
            return entry.riskFlags != 0U;
        }
        if (page == DriverIntegrityVerdictPage::CrossView && filterId == kFilterMismatch)
        {
            return (entry.riskFlags & kMismatchRiskMask) != 0U;
        }
        return true;
    }

    // tallyEvidence 作用：按全部缓存统计一页的各项计数（不看当前筛选）。
    // 入参 cache：完整性证据缓存；page：Cross-View 页只统计投影到该页的六类证据。
    EvidenceTally tallyEvidence(
        const std::vector<ksword::ark::DriverIntegrityEvidenceEntry>& cache,
        const DriverIntegrityVerdictPage page)
    {
        EvidenceTally tally;
        // unverifiableMask：“检查没做成”的风险位集合，循环外取一次。
        const quint32 unverifiableMask = ks::ui::integrity::unverifiableRiskMask();
        for (const ksword::ark::DriverIntegrityEvidenceEntry& entry : cache)
        {
            if (page == DriverIntegrityVerdictPage::CrossView
                && !DriverIntegrityVerdictPages::isCrossViewClass(entry.evidenceClass))
            {
                continue;
            }
            ++tally.total;

            // level：该证据的判定等级，决定需关注与高危 / 可疑 / 提示三项分项。
            const ks::ui::VerdictLevel level = pageVerdictLevel(entry);
            if (ks::ui::IsAttentionVerdict(level))
            {
                ++tally.attention;
            }
            if (level == ks::ui::VerdictLevel::Danger)
            {
                ++tally.danger;
            }
            else if (level == ks::ui::VerdictLevel::Suspicious)
            {
                ++tally.suspicious;
            }
            else if (level == ks::ui::VerdictLevel::Notice)
            {
                ++tally.notice;
            }

            // 按风险位统计的三项筛选计数与读取失败数。
            if (entry.riskFlags != 0U)
            {
                ++tally.flagged;
            }
            if ((entry.riskFlags & unverifiableMask) != 0U)
            {
                ++tally.unverifiable;
            }
            if ((entry.riskFlags & kMismatchRiskMask) != 0U)
            {
                ++tally.mismatch;
            }
            if ((entry.riskFlags & kReadFailedRiskMask) != 0U)
            {
                ++tally.readFailed;
            }
        }
        return tally;
    }

    // queryDetailToolTip 作用：摘要行的悬停说明：返回行数、CPU 与模块数量，以及原始字段位 / 状态位。
    QString queryDetailToolTip(const ksword::ark::DriverIntegrityResult& result)
    {
        const QString countsText = ks::i18n::sourceText(QStringLiteral("返回 %1/%2 条，CPU %3 个，模块 %4 个"))
            .arg(static_cast<qulonglong>(result.entries.size()))
            .arg(result.totalCount)
            .arg(result.cpuCount)
            .arg(result.moduleCount);
        // flagsText：R0 原始位，按十六进制写出，供对照协议排查。
        const QString flagsText = QStringLiteral("FieldFlags") + QStringLiteral("=0x")
            + QStringLiteral("%1").arg(result.fieldFlags, 8, 16, QChar('0'))
            + QStringLiteral("  ") + QStringLiteral("StatusFlags") + QStringLiteral("=0x")
            + QStringLiteral("%1").arg(result.statusFlags, 8, 16, QChar('0'));
        return countsText + QChar('\n') + flagsText;
    }

    // applyEvidenceSummary 作用：按页面状态与计数写页底摘要行（采集中 / 空闲 / 失败 / 完成或不完整）。
    // 入参 summaryLine：目标摘要行；page：哪一页；inputs：页面状态；tally：本页计数。
    void applyEvidenceSummary(
        ks::ui::CollectionSummaryLine* summaryLine,
        const DriverIntegrityVerdictPage page,
        const EvidenceSummaryInputs& inputs,
        const EvidenceTally& tally)
    {
        if (summaryLine == nullptr)
        {
            return;
        }
        // 查询进行中：两页都只提示采集中，表格里暂时保留上一次的结果。
        if (inputs.querying)
        {
            summaryLine->setToolTip(QString());
            summaryLine->setCollecting();
            return;
        }
        if (!inputs.hasResult || inputs.result == nullptr)
        {
            summaryLine->setToolTip(QString());
            summaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新后显示风险判定。")));
            return;
        }

        // 查询失败：原因由驱动采集状态统一生成（含驱动不支持与原始错误码），表格已清空。
        const ksword::ark::DriverIntegrityResult& result = *inputs.result;
        if (!result.io.ok)
        {
            summaryLine->setToolTip(QString());
            summaryLine->setFailed(describeDriverCollection(result.io, result.unsupported));
            return;
        }
        summaryLine->setToolTip(queryDetailToolTip(result));

        // 只查 CPU 时没有模块来源证据：Cross-View 页写明原因，不显示“共 0 项”。
        if (page == DriverIntegrityVerdictPage::CrossView && inputs.resultCpuOnly)
        {
            summaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("只查了 CPU 证据，没有模块对比结果。")));
            return;
        }

        // summary：完成或不完整的摘要；分项第一项写明结果对应的范围，再写各判定等级的数量。
        ks::ui::CollectionSummary summary;
        summary.total = tally.total;
        summary.attention = tally.attention;
        if (inputs.resultCpuOnly)
        {
            summary.breakdown << ks::i18n::sourceText(QStringLiteral("只查 CPU 证据"));
        }
        else if (!inputs.targetText.isEmpty())
        {
            summary.breakdown << ks::i18n::sourceText(QStringLiteral("目标 %1")).arg(inputs.targetText);
        }
        else
        {
            summary.breakdown << ks::i18n::sourceText(QStringLiteral("未指定驱动"));
        }
        if (tally.danger > 0)
        {
            summary.breakdown << ks::i18n::sourceText(QStringLiteral("高危 %1")).arg(tally.danger);
        }
        if (tally.suspicious > 0)
        {
            summary.breakdown << ks::i18n::sourceText(QStringLiteral("可疑 %1")).arg(tally.suspicious);
        }
        if (tally.notice > 0)
        {
            summary.breakdown << ks::i18n::sourceText(QStringLiteral("提示 %1")).arg(tally.notice);
        }
        // 无法检查：与“无法检查”筛选标签同一条件，含已判为高危等的证据。
        if (tally.unverifiable > 0)
        {
            summary.breakdown << ks::i18n::sourceText(QStringLiteral("无法检查 %1")).arg(tally.unverifiable);
        }
        summary.shown = inputs.shownRows;
        summary.sampledAt = inputs.sampledAt;
        summary.elapsedMs = inputs.elapsedMs;

        // partialReasons：本次结果不完整的原因。
        // 合并状态位里的 PARTIAL 与 UNSUPPORTED 都不读：驱动给每条带风险位的证据打 PARTIAL，
        // 给每条“不可用”证据（含未指定驱动时的 DriverObject 行）打 UNSUPPORTED；
        // 这些证据已由“读取失败”计数或“缺少偏移数据”覆盖，再写“驱动不支持”会把人引向更新驱动。
        QStringList partialReasons;
        // returnedRows / reportedRows：实际返回行数与驱动报告的总行数（取两者较大者）。
        const std::size_t returnedRows = result.entries.size();
        const std::size_t reportedRows = std::max<std::size_t>(returnedRows, static_cast<std::size_t>(result.totalCount));
        if ((result.statusFlags & KSWORD_ARK_DRIVER_INTEGRITY_STATUS_FLAG_TRUNCATED) != 0U || reportedRows > returnedRows)
        {
            partialReasons << ks::i18n::sourceText(QStringLiteral("结果被截断，可调大行数"));
        }
        if ((result.statusFlags & KSWORD_ARK_DRIVER_INTEGRITY_STATUS_FLAG_PDB_REQUIRED) != 0U)
        {
            partialReasons << ks::i18n::sourceText(QStringLiteral("缺少偏移数据，部分检查没有做"));
        }
        if (tally.readFailed > 0)
        {
            partialReasons << ks::i18n::sourceText(QStringLiteral("%1 条证据读取失败")).arg(tally.readFailed);
        }
        summary.partial = !partialReasons.isEmpty();
        summary.partialReason = partialReasons.join(QStringLiteral(" · "));
        summaryLine->setSummary(summary);
    }

    // buildEvidenceGuidance 作用：按已采集的字段生成说明条的“原因 / 建议”；正常证据输出空串（说明条隐藏）。
    // 入参 entry：选中行的证据；level：该证据的判定等级。出参 why/advice：已翻译的原因与建议。
    void buildEvidenceGuidance(
        const ksword::ark::DriverIntegrityEvidenceEntry& entry,
        const ks::ui::VerdictLevel level,
        QString& why,
        QString& advice)
    {
        why.clear();
        advice.clear();
        if (level == ks::ui::VerdictLevel::Trusted || level == ks::ui::VerdictLevel::NotChecked)
        {
            return;
        }

        // whyLines：类别与风险位解释（带隐藏行为时含成因）、位置、置信度、R0 原始说明。
        QStringList whyLines;
        whyLines << ks::i18n::sourceText(QStringLiteral("%1：%2"))
            .arg(ks::ui::integrity::classText(entry.evidenceClass), ks::ui::integrity::tooltipText(entry.riskFlags));
        const bool cpuClass = isCpuEvidenceClass(entry.evidenceClass);
        if (cpuClass)
        {
            // CPU 侧证据按处理器组 / 处理器 / 向量描述位置，与表格 CPU/Vector 列写法相同。
            whyLines << QStringLiteral("G%1 CPU%2 V%3")
                .arg(entry.processorGroup)
                .arg(entry.processorNumber)
                .arg(entry.vector);
        }
        else
        {
            // ownerText：目标所属模块；驱动没有返回时写“-”。
            const QString ownerText = QString::fromStdWString(entry.ownerModule).trimmed();
            whyLines << ks::i18n::sourceText(QStringLiteral("对象 %1 → 目标 %2（%3）"))
                .arg(formatAddress(entry.objectAddress),
                    formatAddress(entry.targetAddress),
                    ownerText.isEmpty() ? QStringLiteral("-") : ownerText);
        }
        whyLines << ks::i18n::sourceText(QStringLiteral("置信度 %1")).arg(entry.confidence);
        // r0Detail：驱动返回的原始说明，截断到 160 字，完整内容在详情区。
        const QString r0Detail = QString::fromStdWString(entry.detail).trimmed();
        if (!r0Detail.isEmpty())
        {
            whyLines << r0Detail.left(160);
        }
        why = whyLines.join(QChar('\n'));

        // 建议只点名本页右键菜单里真实存在的“反汇编此处”“在驱动页定位模块”。
        if (level == ks::ui::VerdictLevel::Unverifiable)
        {
            advice = ks::i18n::sourceText(QStringLiteral(
                "这一项没有检查成功，结果未知。核对驱动名与基址后点刷新重试；缺少偏移数据时更新 KswordARK 后再试。"));
        }
        else if (level == ks::ui::VerdictLevel::Notice)
        {
            // 与风险中心“提示”行同一句建议。
            advice = ks::i18n::sourceText(QStringLiteral(
                "单独出现时多为正常现象，可结合同一对象的其它记录判断；暂不计入需关注。"));
        }
        else if (cpuClass)
        {
            // 目标在内核地址半区时“反汇编此处”可用，建议才点名它。
            advice = ks::ui::IsKernelAddress(entry.targetAddress)
                ? ks::i18n::sourceText(QStringLiteral(
                    "常见于调试器和虚拟化软件；没在用这类软件时，右键“反汇编此处”查看目标。"))
                : ks::i18n::sourceText(QStringLiteral(
                    "常见于调试器和虚拟化软件；没在用这类软件时值得进一步检查。"));
        }
        else if ((entry.riskFlags & kMismatchRiskMask) != 0U
            && DriverIntegrityVerdictPages::isCrossViewClass(entry.evidenceClass))
        {
            advice = ks::i18n::sourceText(QStringLiteral(
                "各来源的记录对不上，可能是驱动隐藏了自己。右键“在驱动页定位模块”核对签名与文件。"));
        }
        else
        {
            // 与风险中心“驱动完整性”分组同一句建议。
            advice = ks::i18n::sourceText(QStringLiteral(
                "右键在驱动页定位所属模块并核对签名；派遣函数或中断表被改写可能来自安全软件，也可能来自 Rootkit。"));
        }
    }

    // escapeTsvCell 作用：把单元格文字里的换行与 Tab 换成空格，复制后不破坏 TSV 列结构。
    QString escapeTsvCell(QString value)
    {
        value.replace(QLatin1Char('\t'), QLatin1Char(' '));
        value.replace(QLatin1Char('\r'), QLatin1Char(' '));
        value.replace(QLatin1Char('\n'), QLatin1Char(' '));
        return value.trimmed();
    }

    // copyEvidenceRow 作用：把证据表当前行按逻辑列顺序复制成一行 TSV（含判定列）；不执行任何修改。
    void copyEvidenceRow(QTableWidget* table)
    {
        if (table == nullptr || QGuiApplication::clipboard() == nullptr)
        {
            return;
        }
        const int currentRow = table->currentRow();
        if (currentRow < 0)
        {
            return;
        }
        // cells：当前行每一列的文字，空单元格写空串。
        QStringList cells;
        for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
        {
            const QTableWidgetItem* cellItem = table->item(currentRow, columnIndex);
            cells << escapeTsvCell(cellItem != nullptr ? cellItem->text() : QString());
        }
        QGuiApplication::clipboard()->setText(cells.join(QLatin1Char('\t')));
    }

    // setHintLabel 作用：写草稿 / 输入提示标签；文字为空时清除状态色并隐藏，非空时按语义状态着色并显示。
    void setHintLabel(QLabel* label, const QString& text, const ks::ui::StatusRole role)
    {
        if (label == nullptr)
        {
            return;
        }
        if (label->text() != text)
        {
            label->setText(text);
        }
        ks::ui::ApplyStatusRole(label, text.isEmpty() ? ks::ui::StatusRole::None : role);
        label->setVisible(!text.isEmpty());
    }
}

DriverIntegrityVerdictState& DriverIntegrityVerdictPages::state(DriverDock& dock)
{
    // 状态在第一次建页时创建；Cross-View 页先于完整性页初始化，谁先调用谁创建。
    if (!dock.m_integrityVerdictState)
    {
        dock.m_integrityVerdictState = std::make_shared<DriverIntegrityVerdictState>();
    }
    return *dock.m_integrityVerdictState;
}

bool DriverIntegrityVerdictPages::entryMatchesFilter(
    DriverDock& dock,
    const DriverIntegrityVerdictPage page,
    const ksword::ark::DriverIntegrityEvidenceEntry& entry)
{
    // filterBar：该页的筛选标签；尚未创建时按“全部”处理。
    const DriverIntegrityVerdictState& pageState = state(dock);
    const ks::ui::ResultFilterBar* filterBar = page == DriverIntegrityVerdictPage::Integrity
        ? pageState.integrityFilterBar
        : pageState.crossViewFilterBar;
    if (filterBar == nullptr)
    {
        return true;
    }
    return evidenceMatchesFilter(page, entry, filterBar->currentFilter());
}

void DriverIntegrityVerdictPages::applyEvidenceVerdict(
    QTableWidget* table,
    const int rowIndex,
    const int verdictColumn,
    const ksword::ark::DriverIntegrityEvidenceEntry& entry)
{
    if (table == nullptr || rowIndex < 0)
    {
        return;
    }
    // 判定单元格、整行淡底色与悬停说明一次写入；底色在主题切换时由 InstallVerdictRowTintRefresh 重设。
    const ks::ui::VerdictLevel level = pageVerdictLevel(entry);
    ks::ui::integrity::applyRiskVerdictRow(
        table,
        rowIndex,
        verdictColumn,
        entry.riskFlags,
        level,
        evidenceVerdictText(level));
}

qint64 DriverIntegrityVerdictPages::captureSelectedCacheIndex(
    DriverDock& dock,
    const DriverIntegrityVerdictPage page)
{
    QTableWidget* table = pageTable(dock, page);
    if (table == nullptr)
    {
        return -1;
    }
    // builtRevision：表格当前内容所用的缓存代次；新查询替换缓存后旧下标指向别的证据，不再选回。
    const DriverIntegrityVerdictState& pageState = state(dock);
    const std::uint64_t builtRevision = page == DriverIntegrityVerdictPage::Integrity
        ? pageState.integrityTableRevision
        : pageState.crossViewTableRevision;
    if (builtRevision != dock.m_driverIntegrityEvidenceRevision)
    {
        return -1;
    }
    const int currentRow = table->currentRow();
    const QTableWidgetItem* recordItem = currentRow >= 0 ? table->item(currentRow, 0) : nullptr;
    if (recordItem == nullptr)
    {
        return -1;
    }
    bool indexOk = false;
    const qulonglong cacheIndex = recordItem->data(IntegrityCacheIndexRole).toULongLong(&indexOk);
    return indexOk ? static_cast<qint64>(cacheIndex) : -1;
}

void DriverIntegrityVerdictPages::restoreSelectedCacheIndex(
    DriverDock& dock,
    const DriverIntegrityVerdictPage page,
    const qint64 cacheIndex,
    const bool selectFirstRow)
{
    QTableWidget* table = pageTable(dock, page);
    if (table == nullptr)
    {
        return;
    }
    // targetRow：要选中的行；先找缓存下标相同的行，找不到时按 selectFirstRow 退回第一行。
    int targetRow = -1;
    for (int rowIndex = 0; cacheIndex >= 0 && rowIndex < table->rowCount(); ++rowIndex)
    {
        const QTableWidgetItem* recordItem = table->item(rowIndex, 0);
        bool indexOk = false;
        const qulonglong rowCacheIndex = recordItem != nullptr
            ? recordItem->data(IntegrityCacheIndexRole).toULongLong(&indexOk)
            : 0ULL;
        if (indexOk && rowCacheIndex == static_cast<qulonglong>(cacheIndex))
        {
            targetRow = rowIndex;
            break;
        }
    }
    if (targetRow < 0 && selectFirstRow && table->rowCount() > 0)
    {
        targetRow = 0;
    }
    if (targetRow >= 0)
    {
        table->setCurrentCell(targetRow, 0);
    }

    // 记录本次重建所用的缓存代次，下次重建据此判断能否选回同一条证据。
    DriverIntegrityVerdictState& pageState = state(dock);
    if (page == DriverIntegrityVerdictPage::Integrity)
    {
        pageState.integrityTableRevision = dock.m_driverIntegrityEvidenceRevision;
    }
    else
    {
        pageState.crossViewTableRevision = dock.m_driverIntegrityEvidenceRevision;
    }
}

void DriverIntegrityVerdictPages::refreshPageViews(DriverDock& dock, const DriverIntegrityVerdictPage page)
{
    DriverIntegrityVerdictState& pageState = state(dock);
    const bool integrityPage = page == DriverIntegrityVerdictPage::Integrity;
    ks::ui::ResultFilterBar* filterBar = integrityPage ? pageState.integrityFilterBar : pageState.crossViewFilterBar;
    ks::ui::CollectionSummaryLine* summaryLine = integrityPage
        ? pageState.integritySummaryLine
        : pageState.crossViewSummaryLine;
    QTableWidget* table = pageTable(dock, page);

    // tally：按全部缓存统计（不受当前筛选影响），筛选标签与摘要行共用。
    const EvidenceTally tally = tallyEvidence(dock.m_driverIntegrityCache, page);
    if (filterBar != nullptr)
    {
        QHash<QString, int> counts;
        counts.insert(kFilterAll, tally.total);
        counts.insert(kFilterAttention, tally.attention);
        counts.insert(integrityPage ? kFilterFlagged : kFilterMismatch, integrityPage ? tally.flagged : tally.mismatch);
        counts.insert(kFilterUnverifiable, tally.unverifiable);
        filterBar->setCounts(counts);
    }

    // inputs：摘要行需要的页面状态，从 DriverDock 取出后交给纯格式化函数。
    EvidenceSummaryInputs inputs;
    inputs.querying = dock.m_integrityQuerying;
    inputs.hasResult = pageState.hasResult;
    inputs.resultCpuOnly = pageState.resultCpuOnly;
    inputs.targetText = dock.m_driverIntegrityResultTarget;
    inputs.sampledAt = pageState.sampledAt;
    inputs.elapsedMs = pageState.elapsedMs;
    inputs.shownRows = table != nullptr ? table->rowCount() : -1;
    inputs.result = &dock.m_lastDriverIntegrityResult;
    applyEvidenceSummary(summaryLine, page, inputs, tally);

    // 重建时表格信号被屏蔽，说明条在这里按当前选中行刷新一次。
    refreshPageGuidance(dock, page);
}

void DriverIntegrityVerdictPages::refreshPageGuidance(DriverDock& dock, const DriverIntegrityVerdictPage page)
{
    const DriverIntegrityVerdictState& pageState = state(dock);
    ks::ui::VerdictGuidanceStrip* guidanceStrip = page == DriverIntegrityVerdictPage::Integrity
        ? pageState.integrityGuidanceStrip
        : pageState.crossViewGuidanceStrip;
    QTableWidget* table = pageTable(dock, page);
    if (guidanceStrip == nullptr || table == nullptr)
    {
        return;
    }
    // guidanceLevel/why/advice：选中行的判定与说明；正常行或没有选中行时 why 为空，说明条隐藏。
    ks::ui::VerdictLevel guidanceLevel = ks::ui::VerdictLevel::NotChecked;
    QString why;
    QString advice;
    const int currentRow = table->currentRow();
    if (currentRow >= 0 && !table->selectedItems().isEmpty())
    {
        const ksword::ark::DriverIntegrityEvidenceEntry* entry = entryOfRow(dock, table, currentRow);
        if (entry != nullptr)
        {
            guidanceLevel = pageVerdictLevel(*entry);
            buildEvidenceGuidance(*entry, guidanceLevel, why, advice);
        }
    }
    // 传入表格：说明条出现或消失改变表格高度时，原本可见的当前行会被滚回可见区。
    guidanceStrip->setGuidance(guidanceLevel, why, advice, table);
}

void DriverIntegrityVerdictPages::onFilterChanged(DriverDock& dock, const DriverIntegrityVerdictPage page)
{
    // 筛选变化：按缓存重建该页表格；重建末尾刷新计数、摘要、详情与说明条。
    if (page == DriverIntegrityVerdictPage::Integrity)
    {
        dock.rebuildDriverIntegrityTable();
        return;
    }
    dock.rebuildModuleCrossViewTable();
}

void DriverIntegrityVerdictPages::installEvidenceMenu(DriverDock& dock, QTableWidget* table)
{
    if (table == nullptr)
    {
        return;
    }
    table->setContextMenuPolicy(Qt::CustomContextMenu);
    // dockGuard：菜单回调执行时确认驱动页仍在；连接以表格为上下文，随表格一起断开。
    const QPointer<DriverDock> dockGuard(&dock);
    QObject::connect(table, &QTableWidget::customContextMenuRequested, table,
        [dockGuard, table](const QPoint& localPosition) {
            if (dockGuard.isNull())
            {
                return;
            }
            DriverIntegrityVerdictPages::showEvidenceMenu(*dockGuard, table, localPosition);
        });
}

void DriverIntegrityVerdictPages::showEvidenceMenu(DriverDock& dock, QTableWidget* table, const QPoint& localPosition)
{
    if (table == nullptr)
    {
        return;
    }
    // 右键命中的行设为当前行，菜单动作与说明条都针对这一行。
    const QModelIndex clickedIndex = table->indexAt(localPosition);
    if (clickedIndex.isValid())
    {
        table->setCurrentCell(clickedIndex.row(), clickedIndex.column());
    }

    // jumpTarget：弹菜单前从当前行冻结的跳转目标（目标地址、来源说明、所属模块），点击时不再读表格。
    ks::ui::KernelAddressJumpTarget jumpTarget;
    const ksword::ark::DriverIntegrityEvidenceEntry* entry = entryOfRow(dock, table, table->currentRow());
    const bool hasEntry = entry != nullptr;
    if (hasEntry)
    {
        jumpTarget.address = entry->targetAddress;
        jumpTarget.description = QStringLiteral("%1 / %2")
            .arg(ks::ui::integrity::classText(entry->evidenceClass), formatAddress(entry->objectAddress));
        jumpTarget.moduleText = QString::fromStdWString(entry->ownerModule).trimmed();
    }

    // 菜单显式使用主题右键菜单样式（不透明背景与各状态文字色）。
    QMenu contextMenu(table);
    contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* copyRowAction = contextMenu.addAction(
        QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
        driverText("driver.menu.copy_row", QStringLiteral("复制当前行")));
    // 声明业务菜单已提供复制能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    copyRowAction->setEnabled(table->currentRow() >= 0);
    if (hasEntry)
    {
        // “反汇编此处”“在驱动页定位模块”：启用条件、悬停说明与跳转由共享入口处理。
        ks::ui::AppendKernelAddressActions(contextMenu, &dock, jumpTarget);
    }

    // tableGuard：菜单嵌套事件循环期间表格可能随页面销毁，返回后先确认它还在。
    const QPointer<QTableWidget> tableGuard(table);
    const QAction* chosenAction = contextMenu.exec(table->viewport()->mapToGlobal(localPosition));
    if (chosenAction == copyRowAction && !tableGuard.isNull())
    {
        copyEvidenceRow(tableGuard.data());
    }
}

void DriverIntegrityVerdictPages::noteQueryStarted(DriverDock& dock)
{
    // 记下开始时间，查询结束时算出用时写进摘要行。
    state(dock).queryStartedAt = QDateTime::currentDateTime();
    // 旧草稿提示（已填入某目标、输入有误）在查询开始后作废；采集状态改由两页页底摘要行显示。
    setHint(dock, DriverIntegrityVerdictPage::Integrity, QString(), ks::ui::StatusRole::None);
    setHint(dock, DriverIntegrityVerdictPage::CrossView, QString(), ks::ui::StatusRole::None);
    refreshPageViews(dock, DriverIntegrityVerdictPage::Integrity);
    refreshPageViews(dock, DriverIntegrityVerdictPage::CrossView);
}

void DriverIntegrityVerdictPages::noteQueryFinished(DriverDock& dock, const bool cpuOnly)
{
    // 记录本次结果的采集时间与范围；随后两页按新缓存重建时摘要行据此生成。
    DriverIntegrityVerdictState& pageState = state(dock);
    pageState.hasResult = true;
    pageState.resultCpuOnly = cpuOnly;
    pageState.sampledAt = QDateTime::currentDateTime();
    // 用时：有开始时间才计算，否则摘要行不显示用时。
    pageState.elapsedMs = pageState.queryStartedAt.isValid()
        ? pageState.queryStartedAt.msecsTo(pageState.sampledAt)
        : -1;
}

void DriverIntegrityVerdictPages::setHint(
    DriverDock& dock,
    const DriverIntegrityVerdictPage page,
    const QString& text,
    const ks::ui::StatusRole role)
{
    // hintLabel：该页工具栏里的提示标签（原状态标签，现在只放草稿与输入提示）。
    QLabel* hintLabel = page == DriverIntegrityVerdictPage::Integrity
        ? dock.m_integrityStatusLabel
        : dock.m_moduleCrossViewStatusLabel;
    setHintLabel(hintLabel, text, role);
}

bool DriverIntegrityVerdictPages::applyNavigationFilter(
    DriverDock& dock,
    const DriverIntegrityVerdictPage page,
    const QString& filterId)
{
    const DriverIntegrityVerdictState& pageState = state(dock);
    ks::ui::ResultFilterBar* filterBar = page == DriverIntegrityVerdictPage::Integrity
        ? pageState.integrityFilterBar
        : pageState.crossViewFilterBar;
    if (filterBar == nullptr)
    {
        return false;
    }
    // 不认识的 id 返回 false，页面保持原筛选；切换成功时筛选信号已按缓存重建表格。
    if (!filterBar->setCurrentFilter(filterId))
    {
        return false;
    }
    refreshPageViews(dock, page);
    return true;
}

void DriverIntegrityVerdictPages::initializeIntegrityPage(DriverDock& dock)
{
    if (dock.m_integrityTable == nullptr || dock.m_integrityPage == nullptr || dock.m_integrityLayout == nullptr)
    {
        return;
    }
    installPageSkeleton(
        dock,
        DriverIntegrityVerdictPage::Integrity,
        dock.m_integrityPage,
        dock.m_integrityLayout,
        dock.m_integrityTable,
        IntegrityVerdictColumn);
    // 还没有查询过：计数为 0，摘要行显示“刷新后显示风险判定。”。
    refreshPageViews(dock, DriverIntegrityVerdictPage::Integrity);
}

void DriverIntegrityVerdictPages::installPageSkeleton(
    DriverDock& dock,
    const DriverIntegrityVerdictPage page,
    QWidget* pageWidget,
    QVBoxLayout* pageLayout,
    QTableWidget* table,
    const int verdictColumn)
{
    if (pageWidget == nullptr || pageLayout == nullptr || table == nullptr)
    {
        return;
    }
    DriverIntegrityVerdictState& pageState = state(dock);
    const bool integrityPage = page == DriverIntegrityVerdictPage::Integrity;

    // 判定列：逻辑列在最后，显示时移到第一列右侧；主题切换后自动重设整行底色。
    // 两页的证据绝大多数判定为“正常”，判定列改成窄的小图标列：正常与待检查的行留空，
    // 只有需要留意的证据出现图标，判定文字与风险位说明放进悬停提示；排序、筛选仍按判定等级。
    QHeaderView* header = table->horizontalHeader();
    header->moveSection(header->visualIndex(verdictColumn), 1);
    ks::ui::UseVerdictMarkerColumn(table, verdictColumn);
    ks::ui::InstallVerdictRowTintRefresh(table, verdictColumn);
    installEvidenceMenu(dock, table);
    // 工具栏提示标签只放草稿与输入提示，初始为空并隐藏。
    setHint(dock, page, QString(), ks::ui::StatusRole::None);

    // ---- 筛选标签：全部 / 需关注 / 风险项或来源不一致 / 无法检查 ----
    QVector<ks::ui::ResultFilterDefinition> filters;
    filters.append(ks::ui::ResultFilterDefinition{
        kFilterAll, ks::i18n::sourceText(QStringLiteral("全部")), QString() });
    filters.append(ks::ui::ResultFilterDefinition{
        kFilterAttention,
        ks::i18n::sourceText(QStringLiteral("需关注")),
        ks::i18n::sourceText(QStringLiteral("高危与可疑的证据")) });
    if (integrityPage)
    {
        filters.append(ks::ui::ResultFilterDefinition{
            kFilterFlagged,
            ks::i18n::sourceText(QStringLiteral("风险项")),
            ks::i18n::sourceText(QStringLiteral("风险列不为“正常”的全部证据")) });
    }
    else
    {
        filters.append(ks::ui::ResultFilterDefinition{
            kFilterMismatch,
            ks::i18n::sourceText(QStringLiteral("来源不一致")),
            ks::i18n::sourceText(QStringLiteral("归属、节、服务或模块记录对不上的证据")) });
    }
    filters.append(ks::ui::ResultFilterDefinition{
        kFilterUnverifiable,
        ks::i18n::sourceText(QStringLiteral("无法检查")),
        ks::i18n::sourceText(QStringLiteral("检查没有完成的证据，如查询失败、缺少偏移数据，含已标出的")) });
    ks::ui::ResultFilterBar* filterBar = new ks::ui::ResultFilterBar(pageWidget);
    // 默认选中第一个“全部”，与原先默认显示全部证据一致。
    filterBar->setFilters(filters);

    // 筛选行放在工具栏下方（页根布局第 0 项是工具栏），与风险中心的第二行写法相同。
    QHBoxLayout* filterRow = new QHBoxLayout();
    filterRow->setContentsMargins(0, 0, 0, 0);
    filterRow->addWidget(filterBar);
    filterRow->addStretch(1);
    ks::ui::NormalizeToolbarRow(filterRow);
    pageLayout->insertLayout(std::min(1, pageLayout->count()), filterRow);

    // ---- 说明条放在结果区下方，默认隐藏 ----
    ks::ui::VerdictGuidanceStrip* guidanceStrip = new ks::ui::VerdictGuidanceStrip(pageWidget);
    pageLayout->addWidget(guidanceStrip, 0);

    // ---- 采集摘要行：浮在本页证据表视口底部（覆盖层，不进页面布局），指针靠近时淡出，
    //      摘要起点处出现 ⓘ 图标，悬停查看、单击复制完整摘要；先写空闲文字再接入 ----
    ks::ui::CollectionSummaryLine* summaryLine = new ks::ui::CollectionSummaryLine(table);
    summaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新后显示风险判定。")));
    ks::ui::AttachCollectionSummaryOverlay(summaryLine, table);

    // 记录控件指针，计数、摘要与说明条刷新时按页取用。
    if (integrityPage)
    {
        pageState.integrityFilterBar = filterBar;
        pageState.integrityGuidanceStrip = guidanceStrip;
        pageState.integritySummaryLine = summaryLine;
    }
    else
    {
        pageState.crossViewFilterBar = filterBar;
        pageState.crossViewGuidanceStrip = guidanceStrip;
        pageState.crossViewSummaryLine = summaryLine;
    }

    // 筛选变化按缓存重建表格；选中变化只刷新说明条（详情区仍由原 currentCellChanged 连接负责）。
    const QPointer<DriverDock> dockGuard(&dock);
    QObject::connect(filterBar, &ks::ui::ResultFilterBar::currentFilterChanged, &dock, [dockGuard, page]() {
        if (!dockGuard.isNull())
        {
            DriverIntegrityVerdictPages::onFilterChanged(*dockGuard, page);
        }
    });
    QObject::connect(table, &QTableWidget::itemSelectionChanged, &dock, [dockGuard, page]() {
        if (!dockGuard.isNull())
        {
            DriverIntegrityVerdictPages::refreshPageGuidance(*dockGuard, page);
        }
    });
}

QTableWidget* DriverIntegrityVerdictPages::pageTable(DriverDock& dock, const DriverIntegrityVerdictPage page)
{
    return page == DriverIntegrityVerdictPage::Integrity ? dock.m_integrityTable : dock.m_moduleCrossViewTable;
}

const ksword::ark::DriverIntegrityEvidenceEntry* DriverIntegrityVerdictPages::entryOfRow(
    DriverDock& dock,
    const QTableWidget* table,
    const int rowIndex)
{
    if (table == nullptr || rowIndex < 0)
    {
        return nullptr;
    }
    // 第 0 列单元格保存缓存下标；越界说明行与缓存已不对应（缓存刚被替换）。
    const QTableWidgetItem* recordItem = table->item(rowIndex, 0);
    bool indexOk = false;
    const qulonglong cacheIndex = recordItem != nullptr
        ? recordItem->data(IntegrityCacheIndexRole).toULongLong(&indexOk)
        : 0ULL;
    if (!indexOk || cacheIndex >= static_cast<qulonglong>(dock.m_driverIntegrityCache.size()))
    {
        return nullptr;
    }
    return &dock.m_driverIntegrityCache[static_cast<std::size_t>(cacheIndex)];
}
