#include "StartupDock.Internal.h"
#include "StartupVerdict.h"

// ============================================================
// StartupDock.Verdict.cpp
// 作用：启动项页接入统一列表骨架——判定筛选标签（带计数）、被标出条目的“原因 / 建议”说明条、
//      页底采集摘要行，以及首页体检跳转时的筛选。
// 约定：判定口径来自 StartupVerdict（与首页体检一致）；计数按当前分类的全部条目统计，
//      不受文字搜索影响；处置动作只走原右键菜单，说明条不放按钮。
// ============================================================

#include "../UI/CollectionSummaryLine.h"
#include "../UI/ResultFilterBar.h"
#include "../UI/VerdictGuidanceStrip.h"

#include <QHash>
#include <QTableWidget>

namespace
{
    // 判定筛选 id：与首页体检卡片、“需要关注”行携带的筛选 id 一致。
    const QString kFilterAll = QStringLiteral("all");
    const QString kFilterAttention = QStringLiteral("attention");
    const QString kFilterUntrusted = QStringLiteral("untrusted");
    const QString kFilterHidden = QStringLiteral("hidden");
    const QString kFilterImageHijack = QStringLiteral("image_hijack");
}

void StartupDock::initializeVerdictUi()
{
    // 筛选标签放进工具行，紧跟搜索框；文字按当前语言设置。
    m_verdictFilterBar = new ks::ui::ResultFilterBar(m_toolbarWidget);
    m_verdictFilterBar->setFilters({
        {kFilterAll, ks::i18n::sourceText(QStringLiteral("全部")), QString()},
        {kFilterAttention, ks::i18n::sourceText(QStringLiteral("需关注")),
            ks::i18n::sourceText(QStringLiteral("签名不可信、映像劫持与隐藏项"))},
        {kFilterUntrusted, ks::i18n::sourceText(QStringLiteral("签名不可信")), QString()},
        {kFilterHidden, ks::i18n::sourceText(QStringLiteral("隐藏")),
            ks::i18n::sourceText(QStringLiteral("确认隐藏与疑似隐藏；无权读取的项不计入"))},
        {kFilterImageHijack, ks::i18n::sourceText(QStringLiteral("映像劫持")), QString()}
    });
    const int filterEditIndex = m_toolbarLayout->indexOf(m_filterEdit);
    m_toolbarLayout->insertWidget(filterEditIndex + 1, m_verdictFilterBar);

    // 说明条与摘要行放在分类表格下方；说明条默认隐藏，只在选中被标出的条目时出现。
    m_verdictGuidanceStrip = new ks::ui::VerdictGuidanceStrip(this);
    m_summaryLine = new ks::ui::CollectionSummaryLine(this);
    m_summaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("打开该页时加载启动项。")));
    m_rootLayout->addWidget(m_verdictGuidanceStrip, 0);
    m_rootLayout->addWidget(m_summaryLine, 0);

    // 筛选变化：沿用原有的延迟重投影；计数与摘要在投影完成时一起刷新。
    connect(m_verdictFilterBar, &ks::ui::ResultFilterBar::currentFilterChanged, this, [this]() {
        if (m_filterRefreshTimer != nullptr)
        {
            m_filterRefreshTimer->start();
        }
        refreshVerdictSummary();
    });
    connect(m_sideTabWidget, &QTabWidget::currentChanged, this, [this]() {
        refreshVerdictSummary();
        refreshActionFooter();
    });
    // 每张分类表格的选中变化都刷新说明条。
    for (QTableWidget* table : {m_allTable, m_logonTable, m_servicesTable, m_driversTable,
             m_tasksTable, m_imageHijackTable, m_wmiTable, m_hiddenTable})
    {
        if (table != nullptr)
        {
            connect(table, &QTableWidget::itemSelectionChanged, this, [this]() { refreshActionFooter(); });
        }
    }
}

bool StartupDock::entryMatchesVerdictFilter(const StartupEntry& entry) const
{
    // 未创建筛选栏或选中“全部”时不过滤。
    if (m_verdictFilterBar == nullptr)
    {
        return true;
    }
    const QString filterId = m_verdictFilterBar->currentFilter();
    if (filterId.isEmpty() || filterId == kFilterAll)
    {
        return true;
    }
    const ks::startup_ui::StartupVerdictKind kind = ks::startup_ui::ClassifyStartupEntry(entry.backendEntry);
    if (filterId == kFilterAttention)
    {
        return ks::startup_ui::StartupVerdictNeedsAttention(kind);
    }
    if (filterId == kFilterUntrusted)
    {
        return kind == ks::startup_ui::StartupVerdictKind::Untrusted;
    }
    if (filterId == kFilterHidden)
    {
        return ks::startup_ui::StartupVerdictIsHidden(kind);
    }
    if (filterId == kFilterImageHijack)
    {
        return kind == ks::startup_ui::StartupVerdictKind::ImageHijack;
    }
    return true;
}

void StartupDock::refreshVerdictSummary()
{
    if (m_verdictFilterBar == nullptr || m_summaryLine == nullptr)
    {
        return;
    }
    // 计数按当前分类的全部条目统计（不受文字搜索影响）；shown 用完整筛选条件统计。
    const StartupCategory category = currentCategory();
    int total = 0;
    int attention = 0;
    int untrusted = 0;
    int hidden = 0;            // hidden：“隐藏”筛选标签计数（确认隐藏 + 疑似隐藏，不含权限受限）。
    int hiddenConfirmed = 0;   // hiddenConfirmed：确认隐藏条数，页底摘要单独列出。
    int hiddenSuspect = 0;     // hiddenSuspect：疑似隐藏条数，页底摘要单独列出。
    int unverifiable = 0;      // unverifiable：权限受限与扫描状态行条数，页底摘要记为“无法检查”。
    int residue = 0;           // residue：计划任务缓存残留条数（提示），页底摘要与首页启动项行一致地单独列出。
    int anomaly = 0;           // anomaly：计划任务注册表异常条数（提示），不计入隐藏与需关注。
    int imageHijack = 0;
    int shown = 0;
    for (const StartupEntry& entry : m_entryList)
    {
        if (category != StartupCategory::All && entry.category != category)
        {
            continue;
        }
        ++total;
        const ks::startup_ui::StartupVerdictKind kind = ks::startup_ui::ClassifyStartupEntry(entry.backendEntry);
        if (ks::startup_ui::StartupVerdictNeedsAttention(kind)) ++attention;
        if (kind == ks::startup_ui::StartupVerdictKind::Untrusted) ++untrusted;
        if (ks::startup_ui::StartupVerdictIsHidden(kind)) ++hidden;
        if (kind == ks::startup_ui::StartupVerdictKind::Hidden) ++hiddenConfirmed;
        if (kind == ks::startup_ui::StartupVerdictKind::HiddenSuspect) ++hiddenSuspect;
        // 权限受限的条目照常列在隐藏项页，只是不计入“隐藏”。
        if (kind == ks::startup_ui::StartupVerdictKind::Restricted
            || kind == ks::startup_ui::StartupVerdictKind::ScanStatus)
        {
            ++unverifiable;
        }
        // 残留与注册表异常只作提示，单独计数。
        if (kind == ks::startup_ui::StartupVerdictKind::Residue)
        {
            ++residue;
        }
        if (kind == ks::startup_ui::StartupVerdictKind::Anomaly)
        {
            ++anomaly;
        }
        if (kind == ks::startup_ui::StartupVerdictKind::ImageHijack) ++imageHijack;
        if (entryMatchesCurrentFilter(entry)) ++shown;
    }
    m_verdictFilterBar->setCounts({
        {kFilterAll, total},
        {kFilterAttention, attention},
        {kFilterUntrusted, untrusted},
        {kFilterHidden, hidden},
        {kFilterImageHijack, imageHijack}
    });

    // 刷新进行中时只提示采集中，完成后给出完整摘要。
    if (m_refreshInProgress.load())
    {
        m_summaryLine->setCollecting();
        return;
    }
    if (m_entryList.isEmpty())
    {
        m_summaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("打开该页时加载启动项。")));
        return;
    }
    ks::ui::CollectionSummary summary;
    summary.total = total;
    summary.attention = attention;
    if (untrusted > 0) summary.breakdown << ks::i18n::sourceText(QStringLiteral("签名不可信 %1")).arg(untrusted);
    // 确认隐藏与疑似隐藏分开列出，避免把疑似项说成已确认；无法检查的条目单独计数。
    if (hiddenConfirmed > 0) summary.breakdown << ks::i18n::sourceText(QStringLiteral("隐藏 %1")).arg(hiddenConfirmed);
    if (hiddenSuspect > 0) summary.breakdown << ks::i18n::sourceText(QStringLiteral("疑似隐藏 %1")).arg(hiddenSuspect);
    if (imageHijack > 0) summary.breakdown << ks::i18n::sourceText(QStringLiteral("映像劫持 %1")).arg(imageHijack);
    if (unverifiable > 0) summary.breakdown << ks::i18n::sourceText(QStringLiteral("无法检查 %1")).arg(unverifiable);
    // 提示类放在最后，文字与首页启动项行相同。
    if (residue > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("计划任务残留 %1")).arg(residue);
    }
    if (anomaly > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("注册表异常 %1")).arg(anomaly);
    }
    summary.shown = shown;
    summary.sampledAt = m_lastRefreshFinishedAt;
    m_summaryLine->setSummary(summary);
}

void StartupDock::refreshActionFooter()
{
    // 函数名沿用旧“动作栏”的名字：投影完成、换分类与选中变化都调用它，现在只刷新说明条。
    if (m_verdictGuidanceStrip == nullptr)
    {
        return;
    }
    // 只有表格分类有说明对象；高级注册表树没有判定，说明条保持隐藏。
    QTableWidget* table = currentCategoryTable();
    // guidanceLevel/guidance：选中行的判定与页内说明；正常行说明为空，说明条整条隐藏。
    ks::ui::VerdictLevel guidanceLevel = ks::ui::VerdictLevel::NotChecked;
    ks::startup_ui::StartupVerdictGuidance guidance;
    if (table != nullptr && table->currentRow() >= 0 && !table->selectedItems().isEmpty())
    {
        const int entryIndex = findEntryIndexByTableRow(currentCategory(), table->currentRow());
        if (entryIndex >= 0 && entryIndex < static_cast<int>(m_entryList.size()))
        {
            // 说明直接引用后端已采集的证据（detailText、riskReasonText、路径、命令行）。
            const StartupEntry& entry = m_entryList.at(static_cast<std::size_t>(entryIndex));
            const ks::startup_ui::StartupVerdictKind kind = ks::startup_ui::ClassifyStartupEntry(entry.backendEntry);
            guidanceLevel = ks::startup_ui::StartupVerdictLevel(kind);
            guidance = ks::startup_ui::BuildStartupVerdictGuidance(kind, entry.backendEntry);
        }
    }
    // 传入当前分类表格：说明条出现或消失改变表格高度时，原本可见的当前行会被滚回可见区。
    m_verdictGuidanceStrip->setGuidance(guidanceLevel, guidance.why, guidance.advice, table);
}

bool StartupDock::applyNavigationFilter(const QString& pageId, const QString& filterId)
{
    // 首页体检携带的筛选 id 直接对应筛选标签；不认识的 id 不处理（只完成跳转）。
    Q_UNUSED(pageId);
    if (m_verdictFilterBar == nullptr)
    {
        return false;
    }
    return m_verdictFilterBar->setCurrentFilter(filterId);
}
