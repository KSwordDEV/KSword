#include "StartupDock.Internal.h"
#include "StartupVerdict.h"

// ============================================================
// StartupDock.Verdict.cpp
// 作用：启动项页接入统一列表骨架——判定筛选标签（带计数）、被标出条目的“原因 / 建议”说明条、
//      浮在当前分类结果底部的采集摘要覆盖层（本页唯一的刷新状态文字）、主题切换后的判定配色重设，
//      以及首页体检跳转时的筛选。
// 约定：判定类别来自 StartupVerdict（与首页体检一致）；“需关注”统一由 ks::ui::IsAttentionVerdict 判断；
//      计数按当前分类页实际列出的全部条目统计（高级注册表页与树的收录范围相同），不受文字搜索影响；
//      “隐藏微软项”藏起的需关注条目由摘要行写明条数；处置动作只走原右键菜单，说明条不放按钮。
//      首页跳转进来时清空文字搜索，不改用户的“隐藏微软项”选择。
//      有无法检查的条目时摘要标为不完整、并列出无签名条数，与首页启动项行的结论和分项一致。
// ============================================================

#include "../UI/CollectionSummaryLine.h"
#include "../UI/CollectionSummaryOverlay.h"
#include "../UI/ResultFilterBar.h"
#include "../UI/VerdictGuidanceStrip.h"
#include "../UI/VerdictPresentation.h"

#include <QAbstractItemView>
#include <QColor>
#include <QHash>
#include <QSignalBlocker>
#include <QTableWidget>
#include <QTreeWidget>
#include <QVariant>

namespace
{
    // 判定筛选 id：与首页体检卡片、“需要关注”行携带的筛选 id 一致。
    const QString kFilterAll = QStringLiteral("all");
    const QString kFilterAttention = QStringLiteral("attention");
    const QString kFilterUntrusted = QStringLiteral("untrusted");
    const QString kFilterHidden = QStringLiteral("hidden");
    const QString kFilterImageHijack = QStringLiteral("image_hijack");

    // isStartupAttention 作用：判断启动项判定是否计入“需关注”。
    // - 调用方式：筛选与计数共用；纯计算，只在界面线程调用；
    // - 传入：kind 为 ClassifyStartupEntry 的结果；
    // - 传出：判定等级为可疑或高危时为 true，规则与首页及其它列表页相同（ks::ui::IsAttentionVerdict）。
    bool isStartupAttention(const ks::startup_ui::StartupVerdictKind kind)
    {
        return ks::ui::IsAttentionVerdict(ks::startup_ui::StartupVerdictLevel(kind));
    }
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
        // “隐藏”在这里是筛选名（名词，英文 Hidden）：一并给出源串与语境词条键，切换语言时筛选条按词条重新翻译。
        {kFilterHidden, ks::ui::HiddenVerdictText(),
            ks::i18n::sourceText(QStringLiteral("确认隐藏与疑似隐藏；无权读取的项不计入")),
            ks::ui::HiddenVerdictSourceText(),
            ks::ui::HiddenVerdictContextKey()},
        {kFilterImageHijack, ks::i18n::sourceText(QStringLiteral("映像劫持")), QString()}
    });
    const int filterEditIndex = m_toolbarLayout->indexOf(m_filterEdit);
    m_toolbarLayout->insertWidget(filterEditIndex + 1, m_verdictFilterBar);

    // 说明条放在分类表格下方；默认隐藏，只在选中被标出的条目时出现。
    m_verdictGuidanceStrip = new ks::ui::VerdictGuidanceStrip(this);
    m_rootLayout->addWidget(m_verdictGuidanceStrip, 0);

    // summaryHost：摘要覆盖层的宿主——当前分类表格，高级注册表页取注册表树；都不存在时为空。
    const auto summaryHost = [this]() -> QAbstractItemView* {
        QAbstractItemView* host = currentCategoryTable(); // host：当前分类的结果视图。
        if (host == nullptr)
        {
            host = m_registryTree;
        }
        return host;
    };

    // 摘要行不进页面布局：浮在当前分类结果视图的视口底部（覆盖层），切换分类时随之移动；
    // 指针靠近时淡出，摘要起点处出现 ⓘ 图标，悬停查看、单击复制完整摘要。没有结果视图时退回页底一行。
    QAbstractItemView* const firstHost = summaryHost(); // firstHost：摘要行最初的宿主。
    m_summaryLine = new ks::ui::CollectionSummaryLine(
        firstHost != nullptr ? static_cast<QWidget*>(firstHost) : static_cast<QWidget*>(this));
    m_summaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("打开该页时加载启动项。")));
    if (firstHost != nullptr)
    {
        ks::ui::AttachCollectionSummaryOverlay(m_summaryLine, firstHost);
    }
    else
    {
        m_rootLayout->addWidget(m_summaryLine, 0);
    }

    // 筛选变化：沿用原有的延迟重投影；计数与摘要在投影完成时一起刷新。
    connect(m_verdictFilterBar, &ks::ui::ResultFilterBar::currentFilterChanged, this, [this]() {
        if (m_filterRefreshTimer != nullptr)
        {
            m_filterRefreshTimer->start();
        }
        refreshVerdictSummary();
    });
    // 切换分类：摘要覆盖层移到新分类的结果视图（宿主未变时不做事），再刷新摘要与说明条。
    connect(m_sideTabWidget, &QTabWidget::currentChanged, this, [this, summaryHost]() {
        ks::ui::SetCollectionSummaryOverlayHost(m_summaryLine, summaryHost());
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
    // 高级注册表树的选中变化同样刷新说明条；树是单选，只有条目叶子有说明。
    if (m_registryTree != nullptr)
    {
        connect(m_registryTree, &QTreeWidget::itemSelectionChanged, this, [this]() { refreshActionFooter(); });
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
        return isStartupAttention(kind);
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

bool StartupDock::entryBelongsToCategoryView(const StartupEntry& entry, const StartupCategory category) const
{
    // 总览列出全部条目。
    if (category == StartupCategory::All)
    {
        return true;
    }
    // 高级注册表树按注册表位置分组：收录有注册表位置的登录项与注册表项，不按条目自身分类。
    if (category == StartupCategory::Registry)
    {
        return isRegistryBackedStartupEntry(entry);
    }
    // 其余分类页只列出同一分类的条目。
    return entry.category == category;
}

bool StartupDock::entryHiddenByMicrosoftOption(const StartupEntry& entry) const
{
    // 选项未创建或未勾选：不隐藏任何条目。
    if (m_hideMicrosoftCheck == nullptr || !m_hideMicrosoftCheck->isChecked())
    {
        return false;
    }
    // publisherLowerText：小写发布者文字，按 Microsoft/Windows 关键字判断是否属于微软项。
    const QString publisherLowerText = entry.publisherText.toLower();
    return publisherLowerText.contains(QStringLiteral("microsoft"))
        || publisherLowerText.contains(QStringLiteral("windows"));
}

void StartupDock::refreshVerdictSummary()
{
    if (m_verdictFilterBar == nullptr || m_summaryLine == nullptr)
    {
        return;
    }
    // 计数按当前分类页实际列出的全部条目统计（不受文字搜索影响）；shown 用完整筛选条件统计。
    // 范围规则与落表扫描共用 entryBelongsToCategoryView：高级注册表页统计的就是树里列出的条目。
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
    int unsignedCount = 0;     // unsignedCount：有映像但没有签名的条数（提示），与首页启动项行的“无签名”同一判定。
    int imageHijack = 0;
    int shown = 0;
    int attentionHiddenByOption = 0; // attentionHiddenByOption：符合当前判定筛选、却因“隐藏微软项”未显示的需关注条数。
    for (const StartupEntry& entry : m_entryList)
    {
        if (!entryBelongsToCategoryView(entry, category))
        {
            continue;
        }
        ++total;
        const ks::startup_ui::StartupVerdictKind kind = ks::startup_ui::ClassifyStartupEntry(entry.backendEntry);
        if (isStartupAttention(kind)) ++attention;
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
        // 无签名只作提示，单独计数，页底摘要与首页启动项行一样写出条数。
        if (kind == ks::startup_ui::StartupVerdictKind::Unsigned)
        {
            ++unsignedCount;
        }
        if (kind == ks::startup_ui::StartupVerdictKind::ImageHijack) ++imageHijack;
        if (entryMatchesCurrentFilter(entry)) ++shown;
        // 需关注条目被“隐藏微软项”藏起：只统计当前判定筛选本应列出的，摘要行据此说明筛选计数与显示行数的差。
        if (isStartupAttention(kind)
            && entryHiddenByMicrosoftOption(entry)
            && entryMatchesVerdictFilter(entry))
        {
            ++attentionHiddenByOption;
        }
    }
    m_verdictFilterBar->setCounts({
        {kFilterAll, total},
        {kFilterAttention, attention},
        {kFilterUntrusted, untrusted},
        {kFilterHidden, hidden},
        {kFilterImageHijack, imageHijack}
    });

    // hiddenByOptionNote：勾选“隐藏微软项”藏起需关注条目时的说明（写明条数和原因），没有时为空；
    // 完成、已停止与失败三种摘要都附上它，筛选标签计数与表中行数对不上时用户能看到原因，不替用户改选项。
    QString hiddenByOptionNote;
    if (attentionHiddenByOption > 0)
    {
        // hideMicrosoftLabel：选项名，与工具行复选框用同一词条，任何语言下都与复选框文字一致。
        const QString hideMicrosoftLabel = startup_dock_detail::startupText(
            "startup.toolbar.hide_microsoft",
            QStringLiteral("隐藏微软项"));
        hiddenByOptionNote = ks::i18n::sourceText(QStringLiteral("%1 项需关注因勾选“%2”未显示"))
            .arg(QString::number(attentionHiddenByOption), hideMicrosoftLabel);
    }

    // 刷新进行中：摘要行显示“正在采集…”，阶段与已找到条数由工具行下方的刷新进度行显示。
    if (m_refreshInProgress.load())
    {
        // collectingNote：附在“正在采集…”后面的状态说明（正在停止、已记录新的刷新请求），没有时为空。
        QString collectingNote;
        if (m_refreshStopRequested)
        {
            collectingNote = ks::i18n::sourceText(QStringLiteral("正在停止，当前一类检查结束后停止"));
        }
        else if (m_refreshQueued.load())
        {
            collectingNote = ks::i18n::sourceText(QStringLiteral("已记录刷新请求，本轮结束后再刷新"));
        }
        m_summaryLine->setCollecting(collectingNote);
        return;
    }
    // 本轮枚举出错：显示失败与重试提示，不说“采集完成”；表格里的条目按来源分别说明。
    if (m_refreshTerminalState == RefreshTerminalState::Failed)
    {
        // failedReason：失败原因后半句；表中是本轮的部分结果、上一轮的结果或没有结果，三种写法不同。
        QString failedReason = ks::i18n::sourceText(QStringLiteral("请刷新重试"));
        if (total > 0 && m_refreshSnapshotStarted)
        {
            // 本轮已有结果落表：表中是本轮找到的部分结果。
            failedReason = ks::i18n::sourceText(QStringLiteral("已找到 %1 项，结果不完整，请刷新重试")).arg(total);
        }
        else if (total > 0 && m_lastRefreshFinishedAt.isValid())
        {
            // 本轮第一批结果到达前就失败：表中仍是上一轮的结果，写明那一轮的采集时间。
            // previousSampledText：上一轮采集完成时间，写法与摘要行的“采集于”一致（只显示时分秒）。
            const QString previousSampledText =
                m_lastRefreshFinishedAt.toLocalTime().toString(QStringLiteral("HH:mm:ss"));
            failedReason = ks::i18n::sourceText(QStringLiteral("表中仍是 %1 采集的结果，请刷新重试"))
                .arg(previousSampledText);
        }
        // 表中仍有被“隐藏微软项”藏起的需关注条目：失败说明后面同样写明，分隔符与摘要行其它分段一致。
        if (!hiddenByOptionNote.isEmpty())
        {
            failedReason += QStringLiteral(" · ") + hiddenByOptionNote;
        }
        m_summaryLine->setFailed(failedReason);
        return;
    }
    // 还没有完成过一轮采集、也没有被停止：保持“打开该页时加载”的提示。
    if (!m_lastRefreshFinishedAt.isValid() && m_refreshTerminalState == RefreshTerminalState::None)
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
    if (unsignedCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("无签名 %1")).arg(unsignedCount);
    }
    if (residue > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("计划任务残留 %1")).arg(residue);
    }
    if (anomaly > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("注册表异常 %1")).arg(anomaly);
    }
    // 勾选“隐藏微软项”藏起了需关注条目：写明条数和原因，不替用户改选项。
    if (!hiddenByOptionNote.isEmpty())
    {
        summary.breakdown << hiddenByOptionNote;
    }
    summary.shown = shown;
    summary.sampledAt = m_lastRefreshFinishedAt;
    // 有无法检查的条目（扫描受限、当前账户无权读取的计划任务）：结果不完整，与首页启动项行的“不完整”一致；
    // 原因已在分项“无法检查 N”中写出，这里不再追加说明。
    summary.partial = unverifiable > 0;
    // 用户停止了本轮枚举：摘要标为“采集不完整”并写明原因，不显示“采集完成”。
    if (m_refreshTerminalState == RefreshTerminalState::Stopped)
    {
        summary.partial = true;
        summary.partialReason = ks::i18n::sourceText(QStringLiteral("已停止"));
        // 第一批结果到达前就停止：表中仍是上一轮的结果（采集时间即上一轮的），如实写明。
        if (!m_refreshSnapshotStarted && m_lastRefreshFinishedAt.isValid())
        {
            summary.partialReason = ks::i18n::sourceText(QStringLiteral("已停止，表中仍是上次结果"));
        }
    }
    m_summaryLine->setSummary(summary);
}

int StartupDock::selectedGuidanceEntryIndex(QAbstractItemView** const viewOut) const
{
    // selectionView：选中规则所属的视图（当前分类表格或高级注册表树）；说明条高度变化时把当前行滚回可见区。
    QAbstractItemView* selectionView = nullptr;
    // entryIndex：选中条目在 m_entryList 中的下标；-1 表示没有可说明的条目。
    int entryIndex = -1;
    if (currentCategory() == StartupCategory::Registry)
    {
        // 高级注册表树：只有选中的条目叶子有说明；位置分组、占位节点和重建中的树都返回 -1。
        if (m_registryTree != nullptr)
        {
            selectionView = m_registryTree;
            const QTreeWidgetItem* currentTreeItem = m_registryTree->currentItem();
            if (currentTreeItem != nullptr && currentTreeItem->isSelected())
            {
                entryIndex = findEntryIndexByRegistryTreeItem(currentTreeItem);
            }
        }
    }
    else
    {
        // 分类表格：以当前行为准，没有选中任何单元格时不显示说明。
        QTableWidget* table = currentCategoryTable();
        selectionView = table;
        if (table != nullptr && table->currentRow() >= 0 && !table->selectedItems().isEmpty())
        {
            entryIndex = findEntryIndexByTableRow(currentCategory(), table->currentRow());
        }
    }
    // 调用方需要视图时写回；说明条用它在高度变化后保持当前行可见。
    if (viewOut != nullptr)
    {
        *viewOut = selectionView;
    }
    return entryIndex;
}

void StartupDock::refreshActionFooter()
{
    // 函数名沿用旧“动作栏”的名字：投影完成、换分类与选中变化都调用它，刷新说明条与页内详情。
    if (m_verdictGuidanceStrip == nullptr)
    {
        return;
    }
    // guidanceView：说明所属的视图（当前分类表格或高级注册表树）；说明条高度变化时把当前行滚回可见区。
    QAbstractItemView* guidanceView = nullptr;
    // entryIndex：选中条目在 m_entryList 中的下标；-1 表示没有可说明的条目（选中规则与页内详情共用）。
    const int entryIndex = selectedGuidanceEntryIndex(&guidanceView);

    // guidanceLevel/guidance：选中条目的判定与页内说明；正常条目说明为空，说明条整条隐藏。
    ks::ui::VerdictLevel guidanceLevel = ks::ui::VerdictLevel::NotChecked;
    ks::startup_ui::StartupVerdictGuidance guidance;
    if (entryIndex >= 0 && entryIndex < static_cast<int>(m_entryList.size()))
    {
        // 说明直接引用后端已采集的证据（detailText、riskReasonText、路径、命令行）。
        const StartupEntry& entry = m_entryList.at(entryIndex);
        const ks::startup_ui::StartupVerdictKind kind = ks::startup_ui::ClassifyStartupEntry(entry.backendEntry);
        guidanceLevel = ks::startup_ui::StartupVerdictLevel(kind);
        guidance = ks::startup_ui::BuildStartupVerdictGuidance(kind, entry.backendEntry);
    }
    // 传入说明所属的视图：说明条出现或消失改变视图高度时，原本可见的当前行会被滚回可见区。
    m_verdictGuidanceStrip->setGuidance(guidanceLevel, guidance.why, guidance.advice, guidanceView);
    // 页内详情跟随同一个选中条目：选中变化、换分类与投影完成都会走到这里。
    refreshEntryDetailPane();
}

void StartupDock::scheduleVerdictThemeRefresh()
{
    // 已经排队或页面正在销毁：不再重复排队。
    if (m_verdictThemeRefreshScheduled || m_destroying.load())
    {
        return;
    }
    m_verdictThemeRefreshScheduled = true;
    // 下一拍再执行：此时调色板传播已经结束，主题判定色已是新值。
    QTimer::singleShot(0, this, [this]() { refreshVerdictTheme(); });
}

void StartupDock::refreshVerdictTheme()
{
    m_verdictThemeRefreshScheduled = false;
    if (m_destroying.load())
    {
        return;
    }

    // themeColors：本次应套用的判定配色，顺序为高危底色、可疑底色、高危文字、可疑文字、其余等级文字。
    const std::array<QRgb, 5> themeColors{
        ks::ui::VerdictRowTint(ks::ui::VerdictLevel::Danger).rgba(),
        ks::ui::VerdictRowTint(ks::ui::VerdictLevel::Suspicious).rgba(),
        ks::ui::VerdictTextColor(ks::ui::VerdictLevel::Danger).rgba(),
        ks::ui::VerdictTextColor(ks::ui::VerdictLevel::Suspicious).rgba(),
        ks::ui::VerdictTextColor(ks::ui::VerdictLevel::Trusted).rgba()
    };
    // 调色板有变化但判定配色没变：不改任何单元格，避免无变化的重写与重绘。
    if (themeColors == m_appliedVerdictThemeColors)
    {
        return;
    }
    m_appliedVerdictThemeColors = themeColors;

    // verdictColumn/columnCount：判定列的逻辑列号与总列数，表格和注册表树共用同一套列定义。
    const int verdictColumn = toStartupColumn(StartupColumn::Verdict);
    const int columnCount = toStartupColumn(StartupColumn::Count);

    // 分类表格：判定文字由判定委托在绘制时取色，这里只重设高危/可疑行的整行淡底色。
    // 未显示的分类表格保留着上一次的结果，切回时不一定重建，所以八张表都要处理。
    const std::array<QTableWidget*, 8> tableList{
        m_allTable,
        m_logonTable,
        m_servicesTable,
        m_driversTable,
        m_tasksTable,
        m_imageHijackTable,
        m_wmiTable,
        m_hiddenTable
    };
    for (QTableWidget* table : tableList)
    {
        if (table == nullptr || table->model() == nullptr)
        {
            continue;
        }
        {
            // tableSignals 用途：只改颜色，屏蔽模型的数据变化信号，避免触发排序、筛选等监听；改完统一重绘。
            const QSignalBlocker tableSignals(table->model());
            for (int row = 0; row < table->rowCount(); ++row)
            {
                // verdictItem 用途：读取该行判定单元格保存的判定等级。
                const QTableWidgetItem* verdictItem = table->item(row, verdictColumn);
                if (verdictItem == nullptr)
                {
                    continue;
                }
                // rowTint：该行在当前主题下的淡底色；无效表示该等级不着底色（创建时也没设置），跳过。
                const QColor rowTint = ks::ui::VerdictRowTint(
                    ks::ui::VerdictLevelFromVariant(verdictItem->data(ks::ui::kVerdictLevelRole)));
                if (!rowTint.isValid())
                {
                    continue;
                }
                for (int column = 0; column < columnCount; ++column)
                {
                    // cellItem 用途：该行每一列的单元格，统一换成新的淡底色。
                    QTableWidgetItem* cellItem = table->item(row, column);
                    if (cellItem != nullptr)
                    {
                        cellItem->setBackground(rowTint);
                    }
                }
            }
        }
        table->viewport()->update();
    }

    // 高级注册表树：没有判定委托，判定文字色和高危/可疑行的淡底色都写在节点上，两者都要重设。
    if (m_registryTree == nullptr || m_registryTree->model() == nullptr)
    {
        return;
    }
    {
        // treeSignals 用途：同上，只改颜色，不让树模型发出数据变化信号。
        const QSignalBlocker treeSignals(m_registryTree->model());
        for (int groupIndex = 0; groupIndex < m_registryTree->topLevelItemCount(); ++groupIndex)
        {
            // groupItem 用途：一级注册表位置节点，条目叶子都挂在它下面。
            QTreeWidgetItem* groupItem = m_registryTree->topLevelItem(groupIndex);
            if (groupItem == nullptr)
            {
                continue;
            }
            for (int childIndex = 0; childIndex < groupItem->childCount(); ++childIndex)
            {
                // leafItem/levelData：子节点与它保存的判定等级；占位节点没有判定等级，跳过。
                QTreeWidgetItem* leafItem = groupItem->child(childIndex);
                const QVariant levelData = leafItem != nullptr
                    ? leafItem->data(verdictColumn, ks::ui::kVerdictLevelRole)
                    : QVariant();
                if (!levelData.isValid())
                {
                    continue;
                }
                const ks::ui::VerdictLevel level = ks::ui::VerdictLevelFromVariant(levelData);
                leafItem->setForeground(verdictColumn, ks::ui::VerdictTextColor(level));
                // treeRowTint：高危/可疑叶子的淡底色；其余等级不着底色。
                const QColor treeRowTint = ks::ui::VerdictRowTint(level);
                if (!treeRowTint.isValid())
                {
                    continue;
                }
                for (int column = 0; column < columnCount; ++column)
                {
                    leafItem->setBackground(column, treeRowTint);
                }
            }
        }
    }
    m_registryTree->viewport()->update();
}

bool StartupDock::applyNavigationFilter(const QString& pageId, const QString& filterId)
{
    // 首页体检携带的筛选 id 直接对应筛选标签；不认识的 id 不处理（只完成跳转，也不动搜索框）。
    Q_UNUSED(pageId);
    if (m_verdictFilterBar == nullptr)
    {
        return false;
    }
    // knownFilter：筛选 id 是否属于本页的判定筛选标签。
    const bool knownFilter = filterId == kFilterAll
        || filterId == kFilterAttention
        || filterId == kFilterUntrusted
        || filterId == kFilterHidden
        || filterId == kFilterImageHijack;
    if (!knownFilter)
    {
        return false;
    }

    // 首页的条数不受文字搜索影响：先清空残留的搜索词，避免它藏起首页计数的条目。
    // 清空会触发搜索框的延迟重投影；“隐藏微软项”保持用户的选择，藏起的需关注条数由摘要行写明。
    if (m_filterEdit != nullptr && !m_filterEdit->text().isEmpty())
    {
        m_filterEdit->clear();
    }
    const bool applied = m_verdictFilterBar->setCurrentFilter(filterId);
    // 筛选标签没变时不会发出变化信号，这里统一按新条件重算一次计数与摘要。
    refreshVerdictSummary();
    return applied;
}
