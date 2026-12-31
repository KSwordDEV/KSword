#include "KernelPatchHookAuditTab.h"

// ============================================================
// KernelPatchHookAuditTab.Verdict.cpp
// 作用：内核›内核审计›统一审计接入统一列表骨架——判定列、带计数筛选标签（取代原风险下拉框）、
//      选中结果行时的“原因 / 建议”说明条、浮在结果表底部的采集摘要覆盖层，以及带筛选跳转时切换筛选标签。
// 判定规则（只读已采集的字段，不新增查询；后台线程在全部子扫描结束后计算）：
// - 风险列为 Critical 的行恒为高危，保证“需关注”包含原 Critical 全部行；
// - Inline Hook / IAT / EAT：按 R0 行状态映射（SUSPICIOUS、PATCHED → 高危；FORCE_REQUIRED、PATCH_FAILED → 可疑；
//   INTERNAL_BRANCH → 提示；READ_FAILED、PARSE_FAILED、UNKNOWN → 无法检查）；
// - SSDT / ShadowSSDT：服务归属意外模块 → 高危，归属无法确认 → 无法检查；
// - ObjectType：ks::ui::integrity::verdictLevelOf(风险位)，与 ObjectType 方法指针页同一规则；
// - 驱动完整性：子扫描按共享判定表（风险位 + 置信度 + 证据类）预先算好，与驱动›驱动完整性页、风险中心同一规则。
// 处置动作只走原右键菜单（反汇编此处 / 转到专项页），说明条不放按钮。
// 摘要行（结果表底部覆盖层）是本页唯一的采集状态显示（原状态标签与“Critical/Warning/Info”汇总标签已移除）。
// ============================================================

#include "KernelDock.h"
#include "../ArkDriverClient/ArkDriverTypes.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/CollectionSummaryLine.h"
#include "../UI/CollectionSummaryOverlay.h"
#include "../UI/IntegrityRiskPresentation.h"
#include "../UI/ResultFilterBar.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/VerdictGuidanceStrip.h"
#include "../UI/VerdictPresentation.h"
#include "../UI/VerdictTableSupport.h"

#include <QComboBox>
#include <QHash>
#include <QHeaderView>
#include <QLineEdit>
#include <QSet>
#include <QSignalBlocker>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>
#include <QVBoxLayout>

#include <cstddef>
#include <cstdint>

using ksword::kernel_dock_internal::kernelText;
namespace audit = ks::kernel::audit;

namespace
{
    // kVerdictVisualIndex：判定列的显示位置，紧跟“类别”列。
    constexpr int kVerdictVisualIndex = 1;

    // kAuditQueryCount：一轮审计发起的查询数（Inline Hook、IAT/EAT、SSDT、ShadowSSDT、ObjectType、驱动完整性）。
    constexpr int kAuditQueryCount = 6;

    // kFilterNotice：本页专有的筛选 id“提示”；其余三个 id 复用通用筛选 id。
    const QString kFilterNotice = QStringLiteral("notice");

    // kTransportFailureReason：CheckQuery 记录“查询本身失败”时使用的原因源文本（区别于“查询结果不完整”）。
    const QString kTransportFailureReason = QStringLiteral("查询失败");

    // kIntegrityIssueStage：驱动完整性查询在 QueryIssue 里的稳定来源名，显示时换成“驱动完整性”。
    const QString kIntegrityIssueStage = QStringLiteral("Driver integrity");

    // hookStatusVerdictLevel 作用：R0 钩子行状态 → 统一判定等级（全部取值都有去处）。
    // 调用方式：verdictLevelForEntry 对 Inline/IAT/EAT 行调用；纯函数，后台线程可调用。
    // 入参 hookStatus：KSWORD_ARK_KERNEL_HOOK_STATUS_*；返回：判定等级，未知取值按无法检查。
    ks::ui::VerdictLevel hookStatusVerdictLevel(const std::uint32_t hookStatus)
    {
        switch (hookStatus)
        {
        case KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS:
        case KSWORD_ARK_KERNEL_HOOK_STATUS_PATCHED:
            return ks::ui::VerdictLevel::Danger;
        case KSWORD_ARK_KERNEL_HOOK_STATUS_FORCE_REQUIRED:
        case KSWORD_ARK_KERNEL_HOOK_STATUS_PATCH_FAILED:
            return ks::ui::VerdictLevel::Suspicious;
        case KSWORD_ARK_KERNEL_HOOK_STATUS_INTERNAL_BRANCH:
            return ks::ui::VerdictLevel::Notice;
        case KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN:
            return ks::ui::VerdictLevel::Trusted;
        case KSWORD_ARK_KERNEL_HOOK_STATUS_READ_FAILED:
        case KSWORD_ARK_KERNEL_HOOK_STATUS_PARSE_FAILED:
        case KSWORD_ARK_KERNEL_HOOK_STATUS_UNKNOWN:
        default:
            return ks::ui::VerdictLevel::Unverifiable;
        }
    }

    // isIntegrityCategory 作用：判断类别是否带完整性风险位（ObjectType 与驱动完整性）。
    bool isIntegrityCategory(const audit::Category category)
    {
        return category == audit::Category::ObjectType || category == audit::Category::Integrity;
    }

    // labeledField 作用：把“字段名：值”拼成一段说明文字（冒号随界面语言）。
    // 入参 label：已翻译的字段名（复用表头文字）；value：字段值。返回：拼好的文字。
    QString labeledField(const QString& label, const QString& value)
    {
        return ks::i18n::sourceText(QStringLiteral("%1：%2")).arg(label, value);
    }

    // issueStageText 作用：把 QueryIssue 的稳定来源名换成界面显示名（只有驱动完整性需要翻译）。
    // 调用方式：界面线程拼摘要行不完整原因时调用。入参 stage：来源名；返回：显示名。
    QString issueStageText(const QString& stage)
    {
        if (stage == kIntegrityIssueStage)
        {
            return audit::CategoryText(audit::Category::Integrity);
        }
        return stage;
    }

    // flaggedAdviceSource 作用：高危 / 可疑行的处理建议源串，按类别区分。
    // 入参 category：结果类别；返回：未翻译的建议源串。
    QString flaggedAdviceSource(const audit::Category category)
    {
        switch (category)
        {
        case audit::Category::Inline:
        case audit::Category::Iat:
        case audit::Category::Eat:
            // 与风险中心“钩子”分组同一句建议，右键菜单同样提供“反汇编此处”。
            return QStringLiteral("核对跳转目标所属模块是否为安全软件或虚拟化驱动；不认识的目标可右键反汇编查看，不要直接还原系统函数。");
        case audit::Category::Ssdt:
        case audit::Category::ShadowSsdt:
            return QStringLiteral("核对该模块签名，可右键转到专项页查看整张服务表。");
        case audit::Category::ObjectType:
            return QStringLiteral("右键反汇编此处查看落点，再转到专项页核对。");
        case audit::Category::Integrity:
            break;
        }
        // 驱动完整性没有单一专项页（右键“转到专项页”为禁用），只建议反汇编查看。
        return QStringLiteral("可能来自安全软件或 Rootkit，右键反汇编此处查看。");
    }
}

ks::ui::VerdictLevel KernelPatchHookAuditTab::verdictLevelForEntry(const AuditEntry& entry)
{
    // 风险列为 Critical 的行恒为高危：需关注至少包含 Critical 全部行
    // （含 ObjectType 入口跳板这类不在完整性高危位里的 Critical 行；驱动完整性行的 Critical 本身就由共享判定的高危得出）。
    if (entry.riskLevel == QStringLiteral("Critical"))
    {
        return ks::ui::VerdictLevel::Danger;
    }

    switch (entry.category)
    {
    case audit::Category::Inline:
    case audit::Category::Iat:
    case audit::Category::Eat:
        return hookStatusVerdictLevel(entry.hookStatus);
    case audit::Category::Ssdt:
    case audit::Category::ShadowSsdt:
        // 归属意外模块为高危（已在 Critical 分支返回）；归属无法确认（原 Info“未验证”）为无法检查。
        if (entry.ownership == audit::Ownership::Unexpected)
        {
            return ks::ui::VerdictLevel::Danger;
        }
        if (entry.ownership == audit::Ownership::Expected)
        {
            return ks::ui::VerdictLevel::Trusted;
        }
        return ks::ui::VerdictLevel::Unverifiable;
    case audit::Category::ObjectType:
        // 与 ObjectType 方法指针页同一规则（共享判定表，只看风险位）：同一条方法指针在两页的判定一致。
        return ks::ui::integrity::verdictLevelOf(entry.riskFlags);
    case audit::Category::Integrity:
        // 驱动完整性行：子扫描已按共享判定表（风险位 + 置信度 + 证据类）算好，与完整性页同一结论；
        // 没有预先算好的行（不应出现）退回只看风险位的共享判定。
        if (entry.verdictLevel != ks::ui::VerdictLevel::NotChecked)
        {
            return entry.verdictLevel;
        }
        return ks::ui::integrity::verdictLevelOf(entry.riskFlags);
    }
    return ks::ui::VerdictLevel::Unverifiable;
}

QWidget* KernelPatchHookAuditTab::createVerdictFilterBar()
{
    // m_verdictFilters：与标签顺序一致的谓词；计数、行筛选与带筛选跳转的 id 校验共用这一份。
    m_verdictFilters.clear();
    m_verdictFilters.push_back(ks::ui::MakeAllVerdictCellFilter());
    m_verdictFilters.push_back(ks::ui::MakeAttentionVerdictCellFilter());
    m_verdictFilters.push_back(ks::ui::MakeLevelVerdictCellFilter(kFilterNotice, ks::ui::VerdictLevel::Notice));
    m_verdictFilters.push_back(ks::ui::MakeLevelVerdictCellFilter(
        QString::fromLatin1(ks::ui::kVerdictFilterUnverifiable),
        ks::ui::VerdictLevel::Unverifiable));

    // 标签：默认“全部”，与原风险下拉框默认“全部风险”一致。
    m_verdictFilterBar = new ks::ui::ResultFilterBar(this);
    m_verdictFilterBar->setFilters({
        {QString::fromLatin1(ks::ui::kVerdictFilterAll), ks::i18n::sourceText(QStringLiteral("全部")), QString()},
        {QString::fromLatin1(ks::ui::kVerdictFilterAttention), ks::i18n::sourceText(QStringLiteral("需关注")),
            ks::i18n::sourceText(QStringLiteral("高危与可疑结果，含全部 Critical 行"))},
        {kFilterNotice, ks::i18n::sourceText(QStringLiteral("提示")),
            ks::i18n::sourceText(QStringLiteral("值得留意、暂不计入需关注的结果"))},
        {QString::fromLatin1(ks::ui::kVerdictFilterUnverifiable), ks::i18n::sourceText(QStringLiteral("无法检查")),
            ks::i18n::sourceText(QStringLiteral("读取失败或归属无法确认的结果"))}
    });

    // 筛选变化走原有的过滤流程：类别、文字与判定标签在 applyFilter 中叠加，并刷新计数与摘要行。
    connect(m_verdictFilterBar, &ks::ui::ResultFilterBar::currentFilterChanged, this, [this](const QString&) {
        applyFilter();
    });
    return m_verdictFilterBar;
}

void KernelPatchHookAuditTab::installVerdictPanels(QVBoxLayout* rootLayout)
{
    if (m_resultTable == nullptr || rootLayout == nullptr)
    {
        return;
    }

    // 判定列：逻辑列在最后（保持既有列号不变），显示时移到“类别”右侧，统一着色文字绘制。
    m_resultTable->setItemDelegateForColumn(ColVerdict, new ks::ui::VerdictBadgeDelegate(m_resultTable));
    QHeaderView* header = m_resultTable->horizontalHeader();
    header->moveSection(header->visualIndex(ColVerdict), kVerdictVisualIndex);
    // 主题切换后按判定列重新给高危 / 可疑行着底色；颜色没变时共享实现直接返回。
    ks::ui::InstallVerdictRowTintRefresh(m_resultTable, ColVerdict);

    // 说明条放在表格下方；默认隐藏，只在选中被标出的结果行时出现。
    m_guidanceStrip = new ks::ui::VerdictGuidanceStrip(this);
    rootLayout->addWidget(m_guidanceStrip, 0);

    // 摘要行不进页面布局：浮在统一结果表视口底部（覆盖层），指针靠近时淡出，摘要起点处出现 ⓘ 图标，
    // 悬停查看、单击复制完整摘要（含 toolTip 里的问题明细）。先写空闲文字再接入，首次布局即按文字定宽。
    m_summaryLine = new ks::ui::CollectionSummaryLine(m_resultTable);
    // 本页不自动审计：初始提示沿用原状态标签的空闲文字。
    m_summaryLine->setIdleText(kernelText(
        "kernel.patch_hook_audit.status.idle",
        QStringLiteral("就绪：点击开始审计")));
    ks::ui::AttachCollectionSummaryOverlay(m_summaryLine, m_resultTable);

    // 选中变化：按新的当前行刷新说明条。
    connect(m_resultTable, &QTableWidget::itemSelectionChanged, this, [this]() {
        refreshVerdictGuidance();
    });
}

void KernelPatchHookAuditTab::applyEntryVerdict(const int tableRow, const AuditEntry& entry)
{
    if (m_resultTable == nullptr || tableRow < 0 || tableRow >= m_resultTable->rowCount())
    {
        return;
    }

    // verdictToolTip：带完整性风险位的行在判定单元格上给出风险说明（含“存在隐藏行为”的解释），其它行不挂。
    const QString verdictToolTip = isIntegrityCategory(entry.category) && entry.riskFlags != 0U
        ? ks::ui::integrity::tooltipText(entry.riskFlags)
        : QString();
    // 判定文字用通用短文字（高危 / 可疑 / 提示 / 无法检查）；点击表头排序时按严重度排列。
    ks::ui::ApplyVerdictCell(
        m_resultTable,
        tableRow,
        ColVerdict,
        entry.verdictLevel,
        ks::i18n::sourceText(ks::ui::VerdictLevelSourceText(entry.verdictLevel)),
        verdictToolTip);
    // 高危 / 可疑行加整行淡底色，其余行清除底色；主题切换后的重新着色由 InstallVerdictRowTintRefresh 负责。
    ks::ui::ApplyVerdictRowTint(m_resultTable, tableRow, entry.verdictLevel);
}

bool KernelPatchHookAuditTab::verdictFilterActive() const
{
    if (m_verdictFilterBar == nullptr)
    {
        return false;
    }
    // currentId：当前标签 id；空或“全部”表示判定标签没有筛掉任何行。
    const QString currentId = m_verdictFilterBar->currentFilter();
    return !currentId.isEmpty() && currentId != QString::fromLatin1(ks::ui::kVerdictFilterAll);
}

bool KernelPatchHookAuditTab::verdictRowVisible(const int tableRow) const
{
    if (m_verdictFilterBar == nullptr || m_resultTable == nullptr)
    {
        return true;
    }
    // 当前标签的谓词只读判定单元格；“全部”或未知 id 一律接受。
    return ks::ui::VerdictRowMatchesFilter(
        m_resultTable, tableRow, ColVerdict, m_verdictFilters, m_verdictFilterBar->currentFilter());
}

void KernelPatchHookAuditTab::refreshVerdictSummary()
{
    if (m_summaryLine == nullptr || m_verdictFilterBar == nullptr || m_resultTable == nullptr
        || m_categoryFilterCombo == nullptr)
    {
        return;
    }

    // 范围：类别下拉框选中的类别（“全部类别”为全部行）；计数不受文字搜索与判定标签影响。
    const int categoryFilter = m_categoryFilterCombo->currentData().toInt();
    // filterCounts：每个标签在范围内的行数；先把全部 id 置 0，计数为 0 的标签也显示数字。
    QHash<QString, int> filterCounts;
    for (const ks::ui::VerdictCellFilter& filter : m_verdictFilters)
    {
        filterCounts.insert(filter.id, 0);
    }
    int totalCount = 0;        // totalCount：范围内的结果行数。
    int attentionCount = 0;    // attentionCount：需关注行数（统一规则：可疑或高危）。
    int dangerCount = 0;       // dangerCount：高危行数。
    int suspiciousCount = 0;   // suspiciousCount：可疑行数。
    int noticeCount = 0;       // noticeCount：提示行数。
    int unverifiableCount = 0; // unverifiableCount：无法检查行数。
    int shownCount = 0;        // shownCount：类别、文字与判定筛选后仍显示的行数。
    for (int row = 0; row < m_resultTable->rowCount(); ++row)
    {
        // indexItem：保存条目下标的第 0 列；下标越界的行（表格重建延后期间）不计入。
        const QTableWidgetItem* indexItem = m_resultTable->item(row, ColCategory);
        const std::size_t sourceIndex = indexItem != nullptr
            ? static_cast<std::size_t>(indexItem->data(Qt::UserRole).toULongLong())
            : m_allEntries.size();
        if (sourceIndex >= m_allEntries.size())
        {
            continue;
        }
        if (categoryFilter >= 0 && static_cast<int>(m_allEntries[sourceIndex].category) != categoryFilter)
        {
            continue;
        }
        ++totalCount;

        // verdictCell：该行判定单元格；标签计数与行筛选用同一组谓词。
        const QTableWidgetItem* verdictCell = m_resultTable->item(row, ColVerdict);
        for (const ks::ui::VerdictCellFilter& filter : m_verdictFilters)
        {
            if (!filter.accepts || filter.accepts(verdictCell))
            {
                ++filterCounts[filter.id];
            }
        }
        // level：判定等级，决定分项计数与需关注。
        const ks::ui::VerdictLevel level = ks::ui::VerdictLevelOfCell(verdictCell);
        if (ks::ui::IsAttentionVerdict(level))
        {
            ++attentionCount;
        }
        if (level == ks::ui::VerdictLevel::Danger)
        {
            ++dangerCount;
        }
        else if (level == ks::ui::VerdictLevel::Suspicious)
        {
            ++suspiciousCount;
        }
        else if (level == ks::ui::VerdictLevel::Notice)
        {
            ++noticeCount;
        }
        else if (level == ks::ui::VerdictLevel::Unverifiable)
        {
            ++unverifiableCount;
        }
        if (!ks::ui::IsTableRowExcludedByFilter(m_resultTable, row))
        {
            ++shownCount;
        }
    }
    m_verdictFilterBar->setCounts(filterCounts);

    // 审计进行中：提示采集中，并附上已完成阶段的发现数量（阶段完成通知写入 m_stageSummaryText），
    // 扫描中搜索、切换类别或标签重新刷新摘要行时，这段阶段文字不会被清掉。
    if (m_scanning)
    {
        m_summaryLine->setCollecting(m_stageSummaryText);
        m_summaryLine->setToolTip(QString());
        return;
    }
    // 还没有审计过：本页不自动审计，沿用原空闲提示。
    if (!m_hasResult)
    {
        m_summaryLine->setIdleText(kernelText(
            "kernel.patch_hook_audit.status.idle",
            QStringLiteral("就绪：点击开始审计")));
        m_summaryLine->setToolTip(QString());
        return;
    }

    // failedStages：查询本身失败的来源；全部来源都失败且没有任何结果时，整轮审计按失败显示。
    QSet<QString> failedStages;
    for (const audit::QueryIssue& issue : m_lastIssues)
    {
        if (issue.reason == kTransportFailureReason)
        {
            failedStages.insert(issue.stage);
        }
    }
    if (!m_lastCancelled && m_allEntries.empty() && failedStages.size() >= kAuditQueryCount)
    {
        m_summaryLine->setFailed(ks::i18n::sourceText(QStringLiteral("%1 个来源查询失败")).arg(failedStages.size()));
        m_summaryLine->setToolTip(audit::IssueText(m_lastIssues));
        return;
    }

    // summary：完成或不完整的摘要；分项只列非零项，采集时间与耗时标明当前结果来自哪一轮。
    ks::ui::CollectionSummary summary;
    summary.total = totalCount;
    summary.attention = attentionCount;
    if (dangerCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("高危 %1")).arg(dangerCount);
    }
    if (suspiciousCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("可疑 %1")).arg(suspiciousCount);
    }
    if (noticeCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("提示 %1")).arg(noticeCount);
    }
    if (unverifiableCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("无法检查 %1")).arg(unverifiableCount);
    }
    summary.shown = shownCount;
    summary.sampledAt = m_sampledAt;
    summary.elapsedMs = m_lastElapsedMs;

    // partialReasons：取消在前，其后逐条写“来源：原因”（重复的同类原因只写一次）；完整诊断放进悬停说明。
    QStringList partialReasons;
    if (m_lastCancelled)
    {
        partialReasons << kernelText("kernel.patch_hook_audit.status.cancelled", QStringLiteral("已取消"));
    }
    for (const audit::QueryIssue& issue : m_lastIssues)
    {
        partialReasons << labeledField(issueStageText(issue.stage), ks::i18n::sourceText(issue.reason));
    }
    partialReasons.removeDuplicates();
    summary.partial = !partialReasons.isEmpty();
    summary.partialReason = partialReasons.join(QStringLiteral(" · "));
    m_summaryLine->setSummary(summary);
    m_summaryLine->setToolTip(audit::IssueText(m_lastIssues));
}

void KernelPatchHookAuditTab::refreshVerdictGuidance()
{
    if (m_guidanceStrip == nullptr || m_resultTable == nullptr)
    {
        return;
    }

    // guidanceLevel/why/advice：选中行的判定与页内说明；没有选中或判定为正常时说明条整条隐藏。
    ks::ui::VerdictLevel guidanceLevel = ks::ui::VerdictLevel::NotChecked;
    QString why;
    QString advice;
    // tableRow：当前行号；没有当前行时为 -1。
    const int tableRow = m_resultTable->currentRow();
    // entryRecord：与该行显示一致的条目；没有选中行或表格与数据不一致时为空。
    const AuditEntry* entryRecord = tableRow >= 0 && !m_resultTable->selectedItems().isEmpty()
        ? entryForRow(tableRow)
        : nullptr;
    // flagged：该行判定是否需要说明（高危 / 可疑 / 提示 / 无法检查）；正常行不显示说明条。
    const bool flagged = entryRecord != nullptr
        && (ks::ui::IsAttentionVerdict(entryRecord->verdictLevel)
            || entryRecord->verdictLevel == ks::ui::VerdictLevel::Notice
            || entryRecord->verdictLevel == ks::ui::VerdictLevel::Unverifiable);
    if (flagged)
    {
        // entry：选中行对应的条目（只读引用，本函数内有效）。
        const AuditEntry& entry = *entryRecord;
        guidanceLevel = entry.verdictLevel;

        // reasonLines：原因各行直接引用已采集的字段，字段名复用表头文字。
        QStringList reasonLines;
        // 第一行：类别 · 模块 · 目标（空段不拼入）。
        QStringList identityParts;
        identityParts << audit::CategoryText(entry.category);
        if (!entry.moduleName.isEmpty())
        {
            identityParts << entry.moduleName;
        }
        if (!entry.targetName.isEmpty())
        {
            identityParts << entry.targetName;
        }
        reasonLines << identityParts.join(QStringLiteral(" · "));
        // 完整性类别：风险位文字（带 HIDDEN_HOOK 时以“存在隐藏行为”开头）。
        if (isIntegrityCategory(entry.category) && entry.riskFlags != 0U)
        {
            reasonLines << labeledField(
                kernelText("kernel.patch_hook_audit.col.risk", QStringLiteral("风险")),
                ks::ui::integrity::riskText(entry.riskFlags));
        }
        // 地址：当前地址与期望地址（为 0 时不写）。
        QStringList addressParts;
        if (entry.address != 0U)
        {
            addressParts << labeledField(
                kernelText("kernel.patch_hook_audit.col.address", QStringLiteral("当前地址")),
                hex64(entry.address));
        }
        if (entry.expected != 0U)
        {
            addressParts << labeledField(
                kernelText("kernel.patch_hook_audit.col.expected", QStringLiteral("期望地址")),
                hex64(entry.expected));
        }
        if (!addressParts.isEmpty())
        {
            reasonLines << addressParts.join(QStringLiteral(" · "));
        }
        // 字节：Inline Hook 的当前字节与基线字节。
        QStringList byteParts;
        if (!entry.currentBytes.isEmpty())
        {
            byteParts << labeledField(
                kernelText("kernel.patch_hook_audit.col.current_bytes", QStringLiteral("当前字节")),
                entry.currentBytes);
        }
        if (!entry.baselineBytes.isEmpty())
        {
            byteParts << labeledField(
                kernelText("kernel.patch_hook_audit.col.baseline_bytes", QStringLiteral("基线字节")),
                entry.baselineBytes);
        }
        if (!byteParts.isEmpty())
        {
            reasonLines << byteParts.join(QStringLiteral(" · "));
        }
        // 详情：与表格“详情”列同一份文字。
        if (!entry.detail.isEmpty())
        {
            reasonLines << labeledField(
                kernelText("kernel.patch_hook_audit.col.detail", QStringLiteral("详情")),
                ks::i18n::sourceText(entry.detail));
        }
        why = reasonLines.join(QStringLiteral("\n"));

        // 建议：无法检查 → 重新审计；提示 → 与风险中心同一句；高危 / 可疑 → 按类别。
        if (entry.verdictLevel == ks::ui::VerdictLevel::Unverifiable)
        {
            advice = ks::i18n::sourceText(QStringLiteral("重新开始审计；仍无法检查时确认驱动已加载并以管理员身份运行。"));
        }
        else if (entry.verdictLevel == ks::ui::VerdictLevel::Notice)
        {
            advice = ks::i18n::sourceText(QStringLiteral("单独出现时多为正常现象，可结合同一对象的其它记录判断；暂不计入需关注。"));
        }
        else
        {
            advice = ks::i18n::sourceText(flaggedAdviceSource(entry.category));
        }
    }
    // 传入结果表：说明条出现或消失改变表格高度时，原本可见的当前行会被滚回可见区。
    m_guidanceStrip->setGuidance(guidanceLevel, why, advice, m_resultTable);
}

const KernelPatchHookAuditTab::AuditEntry* KernelPatchHookAuditTab::entryForRow(const int tableRow) const
{
    if (m_resultTable == nullptr || tableRow < 0 || tableRow >= m_resultTable->rowCount())
    {
        return nullptr;
    }
    // indexItem：保存数据下标的第 0 列；targetItem / addressItem：用于一致性核对。
    const QTableWidgetItem* indexItem = m_resultTable->item(tableRow, ColCategory);
    const QTableWidgetItem* targetItem = m_resultTable->item(tableRow, ColTarget);
    const QTableWidgetItem* addressItem = m_resultTable->item(tableRow, ColAddress);
    if (indexItem == nullptr || targetItem == nullptr || addressItem == nullptr)
    {
        return nullptr;
    }
    // sourceIndex：该行在 m_allEntries 中的下标（表头排序会打乱行号，下标不变）。
    const std::size_t sourceIndex = static_cast<std::size_t>(indexItem->data(Qt::UserRole).toULongLong());
    if (sourceIndex >= m_allEntries.size())
    {
        return nullptr;
    }
    const AuditEntry& entry = m_allEntries[sourceIndex];
    // expectedAddressText：按填表规则格式化的地址文字；地址为 0 时该列为空。两列都对得上才算同一条。
    const QString expectedAddressText = entry.address != 0 ? hex64(entry.address) : QString();
    if (targetItem->text() != entry.targetName || addressItem->text() != expectedAddressText)
    {
        return nullptr;
    }
    return &entry;
}

bool KernelPatchHookAuditTab::applyVerdictFilter(const QString& filterId)
{
    // 不认识的 id 直接返回 false，搜索词与类别保持不变。
    if (m_verdictFilterBar == nullptr || ks::ui::FindVerdictCellFilter(m_verdictFilters, filterId) == nullptr)
    {
        return false;
    }
    // 带筛选跳转：清空文字搜索并回到“全部类别”，旧条件不能把跳转来源计入的行藏起来。
    // 三处改动都屏蔽信号，最后只按新条件筛选一次；不启动审计。
    if (m_filterTimer != nullptr)
    {
        m_filterTimer->stop();
    }
    if (m_filterEdit != nullptr && !m_filterEdit->text().isEmpty())
    {
        const QSignalBlocker editBlocker(m_filterEdit);
        m_filterEdit->clear();
    }
    if (m_categoryFilterCombo != nullptr && m_categoryFilterCombo->currentIndex() != 0)
    {
        const QSignalBlocker comboBlocker(m_categoryFilterCombo);
        m_categoryFilterCombo->setCurrentIndex(0);
    }
    // switched：标签是否切换成功；同一标签再次选中也算成功。
    bool switched = false;
    {
        const QSignalBlocker barBlocker(m_verdictFilterBar);
        switched = m_verdictFilterBar->setCurrentFilter(filterId);
    }
    applyFilter();
    return switched;
}
