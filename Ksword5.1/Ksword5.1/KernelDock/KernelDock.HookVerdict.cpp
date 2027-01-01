#include "KernelDockVerdictUi.h"

// ============================================================
// KernelDock.HookVerdict.cpp
// 作用：内核审计 › Inline Hook、IAT/EAT 两页接入统一列表骨架，以及三页共用的骨架实现：
// - 判定列：逻辑列追加在列枚举最后，显示时移到名称列右侧；着色文字由 VerdictBadgeDelegate 绘制，
//   高危/可疑整行淡底色由 KernelResultTable 在绘制时按判定列给出（主题切换随重绘更新，页面不另写刷新）；
// - 带计数筛选标签：计数由 KernelResultTable 在后台按整张源表统计，不受文字搜索影响；
// - 被标出行的“原因 / 建议”说明条：只引用已采集的字段，不放按钮，处置走原右键菜单；
// - 采集摘要行（浮在结果表底部的覆盖层）：本页唯一的采集状态显示（采集中 / 完成 / 不完整 / 失败），
//   旧工具栏状态全文放在摘要行 toolTip 里，由覆盖层的 ⓘ 图标悬停显示、单击复制；
// - 首页带筛选跳转：清空搜索词后切换筛选标签。
// 回调遍历页的专有部分在 KernelDock.CallbackVerdict.cpp。
// ============================================================

#include "KernelDock.h"
#include "KernelHookVerdict.h"
#include "../UI/CollectionSummaryOverlay.h"
#include "../UI/DriverUnavailableNotice.h" // 驱动设备打不开时的统一说明与“加载驱动”入口。
#include "../UI/ThemeStatusRole.h"
#include "../UI/ToolbarMetrics.h"

#include "../../../shared/driver/KswordArkKernelIoctl.h"

#include <QEvent>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLayoutItem>
#include <QLineEdit>
#include <QSplitter>
#include <QTimer>
#include <QVBoxLayout>

namespace
{
    // verdictStateObjectName 作用：各页状态对象的 objectName，用来从页面控件下找回状态。
    // - 入参 page：目标页；返回：稳定的对象名（小写下划线，不显示在界面上，不进入翻译审计）。
    QString verdictStateObjectName(const KernelVerdictPage page)
    {
        switch (page)
        {
        case KernelVerdictPage::InlineHook:
            return QStringLiteral("ksword_kernel_inline_hook_verdict_state");
        case KernelVerdictPage::IatEatHook:
            return QStringLiteral("ksword_kernel_iat_eat_hook_verdict_state");
        case KernelVerdictPage::CallbackEnum:
        default:
            return QStringLiteral("ksword_kernel_callback_enum_verdict_state");
        }
    }

    // insertVerdictFilterRow 作用：把筛选标签单独放一行，位于工具栏（及其下方的扫描进度行）之后、结果分割器之前。
    // - 原因：Inline / IAT 工具栏已有两个长输入框和范围下拉框，再塞四个标签会在窄窗下挤压输入框；
    //   进度行保持紧贴工具栏，筛选行紧贴结果表；
    // - 入参 pageLayout：页面根布局；toolLayout：原工具栏行（找不到分割器时插在它后面）；filterBar：筛选标签。
    void insertVerdictFilterRow(QVBoxLayout* pageLayout, QHBoxLayout* toolLayout, ks::ui::ResultFilterBar* filterBar)
    {
        if (pageLayout == nullptr || filterBar == nullptr)
        {
            return;
        }
        // insertIndex：结果分割器在页面布局中的位置；toolRowIndex：工具栏行的位置，分割器找不到时使用。
        int insertIndex = -1;
        int toolRowIndex = -1;
        for (int itemIndex = 0; itemIndex < pageLayout->count(); ++itemIndex)
        {
            QLayoutItem* layoutItem = pageLayout->itemAt(itemIndex);
            if (layoutItem == nullptr)
            {
                continue;
            }
            if (toolLayout != nullptr && layoutItem->layout() == toolLayout)
            {
                toolRowIndex = itemIndex;
            }
            if (insertIndex < 0 && qobject_cast<QSplitter*>(layoutItem->widget()) != nullptr)
            {
                insertIndex = itemIndex;
            }
        }
        if (insertIndex < 0)
        {
            insertIndex = toolRowIndex + 1;
        }

        // filterRow：只放筛选标签，右侧留弹性空白。
        auto* filterRow = new QHBoxLayout();
        filterRow->setContentsMargins(0, 0, 0, 0);
        filterRow->addWidget(filterBar, 0);
        filterRow->addStretch(1);
        ks::ui::NormalizeToolbarRow(filterRow);
        pageLayout->insertLayout(insertIndex, filterRow);
    }

    // scanNotExecutedReason 作用：R0 没有列出内核模块、扫描没有进行时的失败原因（当前语言）。
    // - 调用方式：markCollected 与语言切换重写时调用（界面线程）；
    // - 入参 report：采集回执（引用其中的 LastStatus 文字）；返回：已翻译的单行原因。
    QString scanNotExecutedReason(const KernelVerdictCollectReport& report)
    {
        return ks::i18n::sourceText(QStringLiteral("无法列出内核模块，扫描没有进行（%1）")).arg(report.lastStatusText);
    }

    // fixedFailureReasonSource 作用：失败原因若是固定原因（后台任务异常），返回其中文源串，否则返回空。
    // - 调用方式：markFailed 记录原因时调用（界面线程），语言切换后据返回的源串重新翻译；
    //   驱动不可用说明带错误码，由 markScanFailed 另记错误码重写；驱动返回的错误全文在采集时已按当时语言生成，不在其中；
    // - 入参 reason：已按当前语言翻译的原因；返回：中文源串或空串。
    QString fixedFailureReasonSource(const QString& reason)
    {
        // backgroundFailedSource：各页后台异常分支使用的固定原因源串。
        const QString backgroundFailedSource = QStringLiteral("后台任务发生异常。");
        if (reason == ks::i18n::sourceText(backgroundFailedSource))
        {
            return backgroundFailedSource;
        }
        return QString();
    }
}

namespace ksword::kernel_dock_internal
{
    void AppendKernelVerdictTallyFilters(QVector<ks::ui::VerdictCellFilter>& filters)
    {
        // 四个计数专用筛选只按判定等级匹配，结果用于摘要行分项。
        filters.append(ks::ui::MakeLevelVerdictCellFilter(
            QString::fromLatin1(kKernelVerdictTallyDanger), ks::ui::VerdictLevel::Danger));
        filters.append(ks::ui::MakeLevelVerdictCellFilter(
            QString::fromLatin1(kKernelVerdictTallySuspicious), ks::ui::VerdictLevel::Suspicious));
        filters.append(ks::ui::MakeLevelVerdictCellFilter(
            QString::fromLatin1(kKernelVerdictTallyNotice), ks::ui::VerdictLevel::Notice));
        filters.append(ks::ui::MakeLevelVerdictCellFilter(
            QString::fromLatin1(kKernelVerdictTallyUnverifiable), ks::ui::VerdictLevel::Unverifiable));
    }

    QStringList KernelVerdictBreakdownTexts(const QHash<QString, int>& counts)
    {
        // dangerCount / suspiciousCount / noticeCount / unverifiableCount：四个等级的行数（分隔行不计）。
        const int dangerCount = counts.value(QString::fromLatin1(kKernelVerdictTallyDanger));
        const int suspiciousCount = counts.value(QString::fromLatin1(kKernelVerdictTallySuspicious));
        const int noticeCount = counts.value(QString::fromLatin1(kKernelVerdictTallyNotice));
        const int unverifiableCount = counts.value(QString::fromLatin1(kKernelVerdictTallyUnverifiable));

        // breakdown：按严重度从高到低，只写计数非 0 的分项。
        QStringList breakdown;
        if (dangerCount > 0)
        {
            breakdown << ks::i18n::sourceText(QStringLiteral("高危 %1")).arg(dangerCount);
        }
        if (suspiciousCount > 0)
        {
            breakdown << ks::i18n::sourceText(QStringLiteral("可疑 %1")).arg(suspiciousCount);
        }
        if (noticeCount > 0)
        {
            breakdown << ks::i18n::sourceText(QStringLiteral("提示 %1")).arg(noticeCount);
        }
        if (unverifiableCount > 0)
        {
            breakdown << ks::i18n::sourceText(QStringLiteral("无法检查 %1")).arg(unverifiableCount);
        }
        return breakdown;
    }

    QString FormatKernelVerdictAddress(const std::uint64_t address)
    {
        // 与 Inline Hook / 回调表格的地址列使用同一写法（16 位补零后整体转大写）。
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(address), 16, 16, QChar('0'))
            .toUpper();
    }

    void ShowKernelActionFeedback(QLabel* label, const QString& text, const ks::ui::StatusRole role)
    {
        if (label == nullptr)
        {
            return;
        }
        // 回执颜色按调用方给出的语义状态（失败 / 完成 / 中性）走全局语义状态色，标签自身不再持有颜色样式。
        label->setText(text);
        ks::ui::ApplyStatusRole(label, role);
        label->setVisible(!text.trimmed().isEmpty());
    }
}

KernelVerdictPageState::KernelVerdictPageState(QWidget* page, const QString& stateName)
    : QObject(page)
{
    setObjectName(stateName);
    // 监听页面自身的语言切换事件：摘要行与说明条的文字由页面生成，需要重新拼接。
    if (page != nullptr)
    {
        page->installEventFilter(this);
    }
}

bool KernelVerdictPageState::eventFilter(QObject* watched, QEvent* event)
{
    // 语言切换会对页面发多次事件，这里合并成下一轮事件循环里的一次刷新。
    if (event != nullptr && event->type() == QEvent::LanguageChange && watched == parent()
        && !m_languageRefreshQueued)
    {
        m_languageRefreshQueued = true;
        QTimer::singleShot(0, this, [this]() {
            m_languageRefreshQueued = false;
            if (languageRefresh)
            {
                languageRefresh();
            }
        });
    }
    return QObject::eventFilter(watched, event);
}

QWidget* KernelDockVerdictAccess::pageWidget(const KernelDock& dock, const KernelVerdictPage page)
{
    switch (page)
    {
    case KernelVerdictPage::InlineHook:
        return dock.m_inlineHookPage;
    case KernelVerdictPage::IatEatHook:
        return dock.m_iatEatHookPage;
    case KernelVerdictPage::CallbackEnum:
        return dock.m_callbackEnumPage;
    }
    return nullptr;
}

KernelResultTable* KernelDockVerdictAccess::pageTable(const KernelDock& dock, const KernelVerdictPage page)
{
    switch (page)
    {
    case KernelVerdictPage::InlineHook:
        return dock.m_inlineHookTable;
    case KernelVerdictPage::IatEatHook:
        return dock.m_iatEatHookTable;
    case KernelVerdictPage::CallbackEnum:
        return dock.m_callbackEnumTable;
    }
    return nullptr;
}

QLineEdit* KernelDockVerdictAccess::pageSearchEdit(const KernelDock& dock, const KernelVerdictPage page)
{
    switch (page)
    {
    case KernelVerdictPage::InlineHook:
        return dock.m_inlineHookFilterEdit;
    case KernelVerdictPage::IatEatHook:
        return dock.m_iatEatHookFilterEdit;
    case KernelVerdictPage::CallbackEnum:
        return dock.m_callbackEnumFilterEdit;
    }
    return nullptr;
}

KernelVerdictPageState* KernelDockVerdictAccess::pageState(const KernelDock& dock, const KernelVerdictPage page)
{
    // widget：页面控件；状态对象是它的直接子对象，页面尚未创建时没有状态。
    QWidget* widget = pageWidget(dock, page);
    if (widget == nullptr)
    {
        return nullptr;
    }
    return dynamic_cast<KernelVerdictPageState*>(
        widget->findChild<QObject*>(verdictStateObjectName(page), Qt::FindDirectChildrenOnly));
}

KernelVerdictPageState* KernelDockVerdictAccess::installPage(
    KernelDock& dock,
    const KernelVerdictPage page,
    const int verdictColumn,
    const int visualIndex,
    const QVector<ks::ui::ResultFilterDefinition>& definitions,
    const QVector<ks::ui::VerdictCellFilter>& filters)
{
    // widget / table：目标页与结果表；任何一个不存在或判定列越界都不接入，重复接入也直接返回。
    QWidget* widget = pageWidget(dock, page);
    KernelResultTable* table = pageTable(dock, page);
    if (widget == nullptr || table == nullptr || verdictColumn < 0 || verdictColumn >= table->columnCount()
        || pageState(dock, page) != nullptr)
    {
        return nullptr;
    }

    // 判定列：统一着色文字委托；逻辑列在最后，显示时移到名称列右侧（列顺序不持久化）。
    table->setItemDelegateForColumn(verdictColumn, new ks::ui::VerdictBadgeDelegate(table));
    QHeaderView* header = table->horizontalHeader();
    header->moveSection(header->visualIndex(verdictColumn), visualIndex);

    // 表格判定筛选：须在第一次 prepare 之前设好；默认“全部”，与旧版默认显示的行相同。
    table->setVerdictColumn(verdictColumn);
    table->setVerdictFilters(filters);
    table->setCurrentVerdictFilter(QString::fromLatin1(ks::ui::kVerdictFilterAll));

    // state：本页状态对象，挂在页面控件下；筛选标签与说明条也以页面为父对象，由调用方放进布局。
    auto* state = new KernelVerdictPageState(widget, verdictStateObjectName(page));
    state->filterBar = new ks::ui::ResultFilterBar(widget);
    state->filterBar->setFilters(definitions);
    for (const ks::ui::ResultFilterDefinition& definition : definitions)
    {
        state->filterIds << definition.id;
    }
    state->guidanceStrip = new ks::ui::VerdictGuidanceStrip(widget);

    // 摘要行不进页面布局：浮在结果表视口底部（覆盖层），指针靠近时淡出，摘要起点处出现 ⓘ 图标，
    // 悬停查看、单击复制完整摘要。先写空闲文字再接入，覆盖层首次布局即按文字定宽。
    state->summaryLine = new ks::ui::CollectionSummaryLine(table);
    state->summaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新后显示风险判定。")));
    ks::ui::AttachCollectionSummaryOverlay(state->summaryLine.data(), table);

    // dockPointer：回调里使用的 Dock 指针；页面与状态对象都是 Dock 的后代，回调不会晚于 Dock 存活。
    KernelDock* dockPointer = &dock;

    // 筛选变化：只重新投影已有源表（不重新跑行工厂）；计数与显示行数在投影发布后刷新。
    QObject::connect(state->filterBar.data(), &ks::ui::ResultFilterBar::currentFilterChanged, state,
        [dockPointer, page](const QString& filterId) {
            KernelResultTable* currentTable = pageTable(*dockPointer, page);
            if (currentTable != nullptr)
            {
                currentTable->setCurrentVerdictFilter(filterId);
            }
            refreshSummary(*dockPointer, page);
        });

    // 每次投影发布（采集、文字搜索、判定筛选、排序）后刷新计数、摘要行与说明条。
    table->projectionPublished = [dockPointer, page]() {
        refreshAfterProjection(*dockPointer, page);
    };

    // 当前行变化：刷新说明条（详情区由页面原有连接刷新）。
    QObject::connect(table->selectionModel(), &QItemSelectionModel::currentChanged, state,
        [dockPointer, page]() {
            refreshGuidance(*dockPointer, page);
        });

    // 语言切换：先按当前语言重写保存的悬停说明与失败原因，再重新拼接摘要行与说明条；筛选标签自行重新翻译。
    state->languageRefresh = [dockPointer, page]() {
        retranslateCollectState(*dockPointer, page);
        refreshSummary(*dockPointer, page);
        refreshGuidance(*dockPointer, page);
    };
    return state;
}

void KernelDockVerdictAccess::refreshAfterProjection(KernelDock& dock, const KernelVerdictPage page)
{
    KernelVerdictPageState* state = pageState(dock, page);
    KernelResultTable* table = pageTable(dock, page);
    if (state == nullptr || table == nullptr)
    {
        return;
    }
    // 筛选计数按整张源表统计；计数专用 id 不在筛选标签上，筛选条会忽略它们。
    if (state->filterBar != nullptr)
    {
        state->filterBar->setCounts(table->verdictFilterCounts());
    }
    refreshSummary(dock, page);
    refreshGuidance(dock, page);
}

void KernelDockVerdictAccess::refreshSummary(KernelDock& dock, const KernelVerdictPage page)
{
    KernelVerdictPageState* state = pageState(dock, page);
    KernelResultTable* table = pageTable(dock, page);
    if (state == nullptr || state->summaryLine == nullptr || table == nullptr)
    {
        return;
    }
    // summaryLine：本页摘要行；依次判断采集中、失败、尚未采集，最后才按表格计数写完成摘要。
    ks::ui::CollectionSummaryLine* summaryLine = state->summaryLine;
    if (state->collecting)
    {
        summaryLine->setToolTip(QString());
        summaryLine->setCollecting();
        return;
    }
    if (state->failed)
    {
        summaryLine->setToolTip(state->statusToolTip);
        summaryLine->setFailed(state->failedReason);
        return;
    }
    if (!state->collected)
    {
        summaryLine->setToolTip(QString());
        summaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新后显示风险判定。")));
        return;
    }

    // counts：最近一次发布的各筛选计数；total 与 shown 都不含回调页的分隔行。
    const QHash<QString, int> counts = table->verdictFilterCounts();
    ks::ui::CollectionSummary summary;
    summary.total = table->sourceRowCount();
    summary.attention = counts.value(QString::fromLatin1(ks::ui::kVerdictFilterAttention));
    summary.breakdown = ksword::kernel_dock_internal::KernelVerdictBreakdownTexts(counts);
    // Minifilter 回调树是另一种范围，显示行数只对回调列表有意义，树为当前页签时不写。
    const bool treeCurrent = page == KernelVerdictPage::CallbackEnum && callbackTreeCurrent(dock, *state);
    summary.shown = treeCurrent ? -1 : table->acceptedRowCount();
    summary.sampledAt = state->sampledAt;
    summary.elapsedMs = state->elapsedMs;

    // partialReasons：本次结果不完整的原因；Inline / IAT 只有“超过返回上限”一种。
    QStringList partialReasons;
    if (page == KernelVerdictPage::CallbackEnum)
    {
        partialReasons = callbackPartialReasons(dock, *state);
    }
    else if (state->report.totalCount > state->report.returnedCount)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("结果超过上限，只返回 %1 / %2 条"))
            .arg(static_cast<qulonglong>(state->report.returnedCount))
            .arg(static_cast<qulonglong>(state->report.totalCount));
    }
    summary.partial = !partialReasons.isEmpty();
    summary.partialReason = partialReasons.join(QStringLiteral(" · "));
    summaryLine->setToolTip(state->statusToolTip);
    summaryLine->setSummary(summary);
}

void KernelDockVerdictAccess::refreshGuidance(KernelDock& dock, const KernelVerdictPage page)
{
    KernelVerdictPageState* state = pageState(dock, page);
    if (state == nullptr || state->guidanceStrip == nullptr)
    {
        return;
    }
    // guidance：当前选中行的说明；没有选中行或行被筛掉时为空，说明条整条隐藏。
    ksword::kernel_dock_internal::KernelVerdictGuidance guidance;
    switch (page)
    {
    case KernelVerdictPage::InlineHook:
    {
        const KernelInlineHookEntry* inlineEntry = dock.currentInlineHookEntry();
        if (inlineEntry != nullptr)
        {
            guidance = ksword::kernel_hook_verdict::BuildInlineHookGuidance(*inlineEntry);
        }
        break;
    }
    case KernelVerdictPage::IatEatHook:
    {
        const KernelIatEatHookEntry* iatEatEntry = dock.currentIatEatHookEntry();
        if (iatEatEntry != nullptr)
        {
            guidance = ksword::kernel_hook_verdict::BuildIatEatHookGuidance(*iatEatEntry);
        }
        break;
    }
    case KernelVerdictPage::CallbackEnum:
        // 本轮 Minifilter 回调树不接判定：树为当前页签时说明条隐藏。
        if (!callbackTreeCurrent(dock, *state))
        {
            guidance = callbackGuidance(dock);
        }
        break;
    }
    // 传入结果表：说明条出现或消失改变表格高度时，原本可见的当前行会被滚回可见区。
    state->guidanceStrip->setGuidance(guidance.level, guidance.why, guidance.advice, pageTable(dock, page));
}

void KernelDockVerdictAccess::markCollecting(KernelDock& dock, const KernelVerdictPage page)
{
    KernelVerdictPageState* state = pageState(dock, page);
    if (state == nullptr)
    {
        return;
    }
    // 开始计时；阶段细节由页内进度行显示，摘要行只写“正在采集”。
    state->collecting = true;
    state->failed = false;
    state->failedReason.clear();
    state->failedReasonSource.clear();
    state->failedDriverOpen = false;
    state->failedDriverWin32Error = 0UL;
    state->collectTimer.start();
    refreshSummary(dock, page);
}

void KernelDockVerdictAccess::markFailed(KernelDock& dock, const KernelVerdictPage page, const QString& reason)
{
    KernelVerdictPageState* state = pageState(dock, page);
    if (state == nullptr)
    {
        return;
    }
    // 失败时表格保留上一次结果，摘要行写失败原因；旧状态全文不再适用，清掉悬停说明。
    // 固定原因记下中文源串，语言切换后重新翻译。
    state->collecting = false;
    state->failed = true;
    state->failedReason = reason;
    state->failedReasonSource = fixedFailureReasonSource(reason);
    // 驱动状态由 markScanFailed 在本函数之后另行记下；这里先清掉上一次的记录。
    state->failedDriverOpen = false;
    state->failedDriverWin32Error = 0UL;
    state->statusToolTip.clear();
    state->statusFromReport = false;
    state->collectTimer.invalidate();
    refreshSummary(dock, page);
}

void KernelDockVerdictAccess::markCollected(KernelDock& dock, const KernelVerdictPage page,
    const KernelVerdictCollectReport& report)
{
    KernelVerdictPageState* state = pageState(dock, page);
    if (state == nullptr)
    {
        return;
    }
    // 记录本次采集：完成时间、耗时、回执与旧状态全文。
    state->collecting = false;
    state->collected = true;
    state->report = report;
    state->sampledAt = QDateTime::currentDateTime();
    state->elapsedMs = state->collectTimer.isValid() ? state->collectTimer.elapsed() : -1;
    state->collectTimer.invalidate();
    state->statusToolTip = page == KernelVerdictPage::CallbackEnum
        ? callbackStatusToolTip(dock, report)
        : hookStatusToolTip(dock, page, report);
    state->statusFromReport = true;

    // R0 连内核模块都没列出来时返回 0 行且 IOCTL 成功：按失败显示，不能写成“共 0 项”。
    state->failed = report.scanNotExecuted;
    state->failedReason = report.scanNotExecuted ? scanNotExecutedReason(report) : QString();
    state->failedReasonSource.clear();
    state->failedDriverOpen = false;
    state->failedDriverWin32Error = 0UL;
    // 请求已到达驱动：驱动在运行，隐藏“加载驱动”入口。
    updateDriverStartButton(dock, page, false, 0UL);
    refreshSummary(dock, page);
    refreshGuidance(dock, page);
}

void KernelDockVerdictAccess::retranslateCollectState(KernelDock& dock, const KernelVerdictPage page)
{
    KernelVerdictPageState* state = pageState(dock, page);
    if (state == nullptr)
    {
        return;
    }
    // 最近一次结束于 markCollected：按保存的回执重写旧状态全文，扫描没有进行时一并重写失败原因。
    if (state->statusFromReport)
    {
        state->statusToolTip = page == KernelVerdictPage::CallbackEnum
            ? callbackStatusToolTip(dock, state->report)
            : hookStatusToolTip(dock, page, state->report);
        if (state->failed && state->report.scanNotExecuted)
        {
            state->failedReason = scanNotExecutedReason(state->report);
        }
        return;
    }
    // 最近一次结束于 markScanFailed 且打不开驱动设备：按记下的错误码重新生成统一说明。
    if (state->failed && state->failedDriverOpen)
    {
        state->failedReason = ks::ui::DriverAccessIssueText(true, state->failedDriverWin32Error);
        return;
    }
    // 最近一次结束于 markFailed：固定原因按源串重新翻译；驱动返回的错误全文保持采集时的语言，下次采集后更新。
    if (state->failed && !state->failedReasonSource.isEmpty())
    {
        state->failedReason = ks::i18n::sourceText(state->failedReasonSource);
    }
}

QString KernelDockVerdictAccess::hookStatusToolTip(const KernelDock& dock, const KernelVerdictPage page,
    const KernelVerdictCollectReport& report)
{
    // suspiciousCount / internalCount：按 R0 行状态统计的可疑外跳与模块内跳转行数（与原工具栏状态的计数方式相同）。
    qulonglong suspiciousCount = 0ULL;
    qulonglong internalCount = 0ULL;
    if (page == KernelVerdictPage::InlineHook)
    {
        for (const KernelInlineHookEntry& entry : dock.m_inlineHookRows)
        {
            if (entry.status == KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS)
            {
                ++suspiciousCount;
            }
            else if (entry.status == KSWORD_ARK_KERNEL_HOOK_STATUS_INTERNAL_BRANCH)
            {
                ++internalCount;
            }
        }
        return ksword::kernel_dock_internal::kernelText("kernel.hooks.inline.status.summary",
            QStringLiteral("状态：模块=%1，总命中=%2，返回=%3，可疑=%4，内部跳转=%5，Last=%6"))
            .arg(static_cast<qulonglong>(report.moduleCount))
            .arg(static_cast<qulonglong>(report.totalCount))
            .arg(static_cast<qulonglong>(report.returnedCount))
            .arg(suspiciousCount)
            .arg(internalCount)
            .arg(report.lastStatusText);
    }
    if (page == KernelVerdictPage::IatEatHook)
    {
        for (const KernelIatEatHookEntry& entry : dock.m_iatEatHookRows)
        {
            if (entry.status == KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS)
            {
                ++suspiciousCount;
            }
        }
        return ksword::kernel_dock_internal::kernelText("kernel.hooks.iat.status.summary",
            QStringLiteral("状态：模块=%1，总命中=%2，返回=%3，可疑=%4，Last=%5"))
            .arg(static_cast<qulonglong>(report.moduleCount))
            .arg(static_cast<qulonglong>(report.totalCount))
            .arg(static_cast<qulonglong>(report.returnedCount))
            .arg(suspiciousCount)
            .arg(report.lastStatusText);
    }
    return QString();
}

QString KernelDockVerdictAccess::scanFailureReason(const bool deviceOpenFailed, const unsigned long win32Error,
    const QString& errorText)
{
    // 驱动设备都打不开时给出共享说明（区分没有运行 / 没有权限，错误码在末尾）；
    // 其它失败取详情全文第一行（详情区仍显示全文）。
    const QString driverIssueText = ks::ui::DriverAccessIssueText(deviceOpenFailed, win32Error);
    if (!driverIssueText.isEmpty())
    {
        return driverIssueText;
    }
    return errorText.section(QLatin1Char('\n'), 0, 0).trimmed();
}

void KernelDockVerdictAccess::markScanFailed(KernelDock& dock, const KernelVerdictPage page,
    const bool deviceOpenFailed, const unsigned long win32Error, const QString& errorText)
{
    // 先按统一规则写失败原因（markFailed 会清掉上一次的驱动状态）。
    markFailed(dock, page, scanFailureReason(deviceOpenFailed, win32Error, errorText));

    // driverIssue：本次失败是否属于“打不开驱动设备”；属于时记下错误码，语言切换后据此重新生成原因。
    const bool driverIssue =
        ks::ui::ClassifyDriverAccessIssue(deviceOpenFailed, win32Error) != ks::ui::DriverAccessIssue::None;
    KernelVerdictPageState* state = pageState(dock, page);
    if (state != nullptr && driverIssue)
    {
        state->failedDriverOpen = true;
        state->failedDriverWin32Error = win32Error;
    }

    // “加载驱动”入口只在驱动没有运行时出现；其它失败隐藏。
    updateDriverStartButton(dock, page, deviceOpenFailed, win32Error);
}

void KernelDockVerdictAccess::addDriverStartButton(KernelDock& dock, const KernelVerdictPage page,
    QHBoxLayout* toolLayout)
{
    // widget：按钮的父控件（本页页面）；页面或工具栏不存在时不创建。
    QWidget* widget = pageWidget(dock, page);
    if (widget == nullptr || toolLayout == nullptr)
    {
        return;
    }

    // dockGuard：回调里使用的 Dock 守卫；按钮是本页子控件，Dock 销毁后回调直接返回。
    const QPointer<KernelDock> dockGuard(&dock);
    auto* driverStartButton = new ks::ui::DriverStartButton(widget, [dockGuard, page]() {
        if (dockGuard != nullptr)
        {
            refreshPage(*dockGuard, page);
        }
    });

    // 放在工具栏末尾：默认隐藏，驱动没有运行时出现在本行最右侧。
    toolLayout->addWidget(driverStartButton, 0);
}

void KernelDockVerdictAccess::refreshPage(KernelDock& dock, const KernelVerdictPage page)
{
    // 调用各页原有刷新函数；互斥、进度与摘要行状态都由刷新函数自己处理。
    switch (page)
    {
    case KernelVerdictPage::InlineHook:
        dock.refreshInlineHooksAsync();
        break;
    case KernelVerdictPage::IatEatHook:
        dock.refreshIatEatHooksAsync();
        break;
    case KernelVerdictPage::CallbackEnum:
        dock.refreshCallbackEnumAsync();
        break;
    }
}

void KernelDockVerdictAccess::updateDriverStartButton(KernelDock& dock, const KernelVerdictPage page,
    const bool deviceOpenFailed, const unsigned long win32Error)
{
    // driverStartButton：本页工具栏上的“加载驱动”按钮；页面没有放这个按钮时不做任何事。
    ks::ui::DriverStartButton* const driverStartButton = ks::ui::DriverStartButton::findIn(pageWidget(dock, page));
    if (driverStartButton != nullptr)
    {
        driverStartButton->showForState(deviceOpenFailed, win32Error);
    }
}

bool KernelDockVerdictAccess::applyNavigationFilter(KernelDock& dock, const KernelVerdictPage page,
    const QString& filterId)
{
    // 只接受筛选标签上的 id；未知 id 直接返回，不清空搜索词。
    KernelVerdictPageState* state = pageState(dock, page);
    if (state == nullptr || state->filterBar == nullptr || !state->filterIds.contains(filterId))
    {
        return false;
    }
    // 旧搜索词不能把首页计入的行藏起来：先清空（会排队一次文字重筛）。
    QLineEdit* searchEdit = pageSearchEdit(dock, page);
    if (searchEdit != nullptr && !searchEdit->text().isEmpty())
    {
        searchEdit->clear();
    }
    // 回调页筛选只作用于回调列表：当前显示 Minifilter 回调树（含从 audit.callbacks.tree 跳入）、
    // 又要按非“全部”筛选时切回回调列表，让筛出的行可见。
    const bool narrowingFilter = filterId != QString::fromLatin1(ks::ui::kVerdictFilterAll);
    if (page == KernelVerdictPage::CallbackEnum && narrowingFilter && callbackTreeCurrent(dock, *state)
        && state->resultTabs != nullptr && dock.m_callbackEnumTable != nullptr)
    {
        state->resultTabs->setCurrentWidget(dock.m_callbackEnumTable);
    }
    const bool applied = state->filterBar->setCurrentFilter(filterId);
    refreshSummary(dock, page);
    return applied;
}

void KernelDockVerdictAccess::initializeInlineHookPage(KernelDock& dock, const int verdictColumn)
{
    if (dock.m_inlineHookLayout == nullptr || dock.m_inlineHookToolLayout == nullptr)
    {
        return;
    }
    // definitions：筛选标签；“需关注”只含外跳行（跳到其他模块，判高危；其它类别最高只到“提示”）。
    const QVector<ks::ui::ResultFilterDefinition> definitions = {
        { QString::fromLatin1(ks::ui::kVerdictFilterAll), ks::i18n::sourceText(QStringLiteral("全部")), QString() },
        { QString::fromLatin1(ks::ui::kVerdictFilterAttention), ks::i18n::sourceText(QStringLiteral("需关注")),
            ks::i18n::sourceText(QStringLiteral("跳到其他模块的函数入口")) },
        { QString::fromLatin1(ksword::kernel_hook_verdict::kInlineFilterUnresolved),
            ks::i18n::sourceText(QStringLiteral("目标未解析")),
            ks::i18n::sourceText(QStringLiteral("跳转目标没有匹配到已加载模块")) },
        { QString::fromLatin1(ksword::kernel_hook_verdict::kInlineFilterDiskDiff),
            ks::i18n::sourceText(QStringLiteral("与磁盘不同")),
            ks::i18n::sourceText(QStringLiteral("内存字节与磁盘文件不同")) }
    };
    // 判定列显示在“模块”“函数”之后（显示位置 2）。
    KernelVerdictPageState* state = installPage(dock, KernelVerdictPage::InlineHook, verdictColumn, 2,
        definitions, ksword::kernel_hook_verdict::InlineHookVerdictFilters());
    if (state == nullptr)
    {
        return;
    }
    // 筛选标签单独一行；说明条放在结果与详情分割器下方（摘要行已浮在结果表底部，不进布局）。
    insertVerdictFilterRow(dock.m_inlineHookLayout, dock.m_inlineHookToolLayout, state->filterBar.data());
    dock.m_inlineHookLayout->addWidget(state->guidanceStrip.data(), 0);
    refreshSummary(dock, KernelVerdictPage::InlineHook);
}

void KernelDockVerdictAccess::initializeIatEatHookPage(KernelDock& dock, const int verdictColumn)
{
    if (dock.m_iatEatHookLayout == nullptr || dock.m_iatEatHookToolLayout == nullptr)
    {
        return;
    }
    // definitions：筛选标签；“需关注”即导入 / 导出被改向的行。
    const QVector<ks::ui::ResultFilterDefinition> definitions = {
        { QString::fromLatin1(ks::ui::kVerdictFilterAll), ks::i18n::sourceText(QStringLiteral("全部")), QString() },
        { QString::fromLatin1(ks::ui::kVerdictFilterAttention), ks::i18n::sourceText(QStringLiteral("需关注")),
            ks::i18n::sourceText(QStringLiteral("指向异常位置的导入或导出项")) },
        { QString::fromLatin1(ksword::kernel_hook_verdict::kIatFilterImportRedirect),
            ks::i18n::sourceText(QStringLiteral("导入被改向")),
            ks::i18n::sourceText(QStringLiteral("导入项指向声明模块以外的地址")) },
        { QString::fromLatin1(ksword::kernel_hook_verdict::kIatFilterExportRedirect),
            ks::i18n::sourceText(QStringLiteral("导出被改向")),
            ks::i18n::sourceText(QStringLiteral("导出地址落在模块映像之外")) }
    };
    // 判定列显示在“类别”“模块”之后（显示位置 2）。
    KernelVerdictPageState* state = installPage(dock, KernelVerdictPage::IatEatHook, verdictColumn, 2,
        definitions, ksword::kernel_hook_verdict::IatEatHookVerdictFilters());
    if (state == nullptr)
    {
        return;
    }
    insertVerdictFilterRow(dock.m_iatEatHookLayout, dock.m_iatEatHookToolLayout, state->filterBar.data());
    dock.m_iatEatHookLayout->addWidget(state->guidanceStrip.data(), 0);
    refreshSummary(dock, KernelVerdictPage::IatEatHook);
}
