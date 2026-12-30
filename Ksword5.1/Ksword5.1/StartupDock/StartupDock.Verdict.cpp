#include "StartupDock.Internal.h"
#include "StartupVerdict.h"

// ============================================================
// StartupDock.Verdict.cpp
// 作用：启动项页接入统一列表骨架——判定筛选标签（带计数）、“下一步”动作栏、
//      页底采集摘要行，以及首页体检跳转时的筛选。
// 约定：判定口径来自 StartupVerdict（与首页体检一致）；计数按当前分类的全部条目统计，
//      不受文字搜索影响；动作栏按钮只调用页面原有实现，确认与校验照旧。
// ============================================================

#include "../UI/CollectionSummaryLine.h"
#include "../UI/DetailActionFooter.h"
#include "../UI/ResultFilterBar.h"

#include <QHash>
#include <QIcon>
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
        {kFilterHidden, ks::i18n::sourceText(QStringLiteral("隐藏")), QString()},
        {kFilterImageHijack, ks::i18n::sourceText(QStringLiteral("映像劫持")), QString()}
    });
    const int filterEditIndex = m_toolbarLayout->indexOf(m_filterEdit);
    m_toolbarLayout->insertWidget(filterEditIndex + 1, m_verdictFilterBar);

    // 动作栏与摘要行放在分类表格下方，与页面工具带同一套共享外观。
    m_actionFooter = new ks::ui::DetailActionFooter(this);
    m_summaryLine = new ks::ui::CollectionSummaryLine(this);
    m_summaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("打开该页时加载启动项。")));
    m_rootLayout->addWidget(m_actionFooter, 0);
    m_rootLayout->addWidget(m_summaryLine, 0);

    // “下一步”：详细信息 / 在文件页定位 / 打开注册表位置；“更多…”打开该行完整右键菜单。
    // 文件入口留在 KSword 文件页继续分析；Windows 资源管理器入口保留在右键菜单里。
    m_actionFooter->setActions({
        {ks::i18n::sourceText(QStringLiteral("详细信息")),
            ks::i18n::sourceText(QStringLiteral("查看该启动项的完整字段")),
            QIcon(QStringLiteral(":/Icon/process_details.svg")), false,
            [this]() { showSelectedEntryDetails(currentCategory(), currentCategoryTable()); }},
        {ks::i18n::sourceText(QStringLiteral("在文件页定位")),
            ks::i18n::sourceText(QStringLiteral("在 KSword 文件页打开所在目录并选中文件")),
            QIcon(QStringLiteral(":/Icon/window_picker_target.svg")), false,
            [this]() { locateSelectedFileInFileDock(currentCategory(), currentCategoryTable()); }},
        {ks::i18n::sourceText(QStringLiteral("打开注册表位置")),
            ks::i18n::sourceText(QStringLiteral("在注册表页定位该启动项的来源键")),
            QIcon(), false,
            [this]() { openSelectedRegistryLocation(currentCategory(), currentCategoryTable()); }}
    });
    m_actionFooter->setMoreHandler([this](const QPoint&) {
        // 菜单按当前行的位置弹出，沿用右键菜单的选中行判定。
        QTableWidget* table = currentCategoryTable();
        if (table == nullptr || table->currentRow() < 0)
        {
            return;
        }
        QTableWidgetItem* anchorItem = table->item(table->currentRow(), toStartupColumn(StartupColumn::Name));
        if (anchorItem == nullptr)
        {
            return;
        }
        showEntryContextMenu(currentCategory(), table, table->visualItemRect(anchorItem).center());
    });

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
    // 每张分类表格的选中变化都刷新动作栏。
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
    int hidden = 0;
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
    if (hidden > 0) summary.breakdown << ks::i18n::sourceText(QStringLiteral("隐藏 %1")).arg(hidden);
    if (imageHijack > 0) summary.breakdown << ks::i18n::sourceText(QStringLiteral("映像劫持 %1")).arg(imageHijack);
    summary.shown = shown;
    summary.sampledAt = m_lastRefreshFinishedAt;
    m_summaryLine->setSummary(summary);
}

void StartupDock::refreshActionFooter()
{
    if (m_actionFooter == nullptr)
    {
        return;
    }
    // 只有表格分类有动作栏目标；高级注册表树沿用其原有右键菜单。
    QTableWidget* table = currentCategoryTable();
    QString targetText;
    // guidanceLevel/guidance：选中行的判定与页内说明；正常行说明为空，说明区隐藏。
    ks::ui::VerdictLevel guidanceLevel = ks::ui::VerdictLevel::NotChecked;
    ks::startup_ui::StartupVerdictGuidance guidance;
    if (table != nullptr && table->currentRow() >= 0 && !table->selectedItems().isEmpty())
    {
        if (QTableWidgetItem* nameItem = table->item(table->currentRow(), toStartupColumn(StartupColumn::Name)))
        {
            targetText = nameItem->text();
        }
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
    m_actionFooter->setTargetText(targetText);
    m_actionFooter->setGuidance(guidanceLevel, guidance.why, guidance.advice);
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
