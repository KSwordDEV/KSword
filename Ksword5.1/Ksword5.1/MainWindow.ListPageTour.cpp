#include "MainWindow.h"
#include "MainWindow.FeatureTourState.h"

// ============================================================
// MainWindow.ListPageTour.cpp
// 作用：列表页小引导（tourId "listPages"）的主窗口侧接线。
// - 触发：进程 / 启动项 / 驱动三个 Dock 的页签变为可见、筛选标签显示（含 Dock 内部切页）、
//   主窗口重新激活时，经单次定时器合并后检查一次；
// - 条件：小引导未看过（或首次引导重播走完后允许再看一次）、首次运行引导已走完（跳过的、
//   从未运行过首次引导的老用户都不自动弹出）、没有其他引导在显示、刚结束的引导已过冷却、此刻安全且用户不忙；
// - 步骤：筛选标签 → 判定列（只在有判定列的页面）→ 选中被标出的行后表格下方的原因与建议；
// - 自动检查只读取已创建的 Dock。仅菜单重播时允许显式打开进程列表。
// ============================================================

#include "Internationalization/LanguageManager.h"
#include "UI/VerdictPresentation.h"

#include <QAbstractItemModel>
#include <QAbstractItemView>
#include <QApplication>
#include <QHeaderView>
#include <QList>
#include <QMessageBox>
#include <QPoint>
#include <QRect>
#include <QSize>
#include <QTableView>
#include <QTimer>
#include <QTreeView>
#include <QVector>

#include <initializer_list>

namespace
{
    // tour：主窗口新手引导常量所在命名空间的简写，只在本文件使用。
    namespace tour = ks::main_window_tour;

    // kMinListViewWidth / kMinListViewHeight：视为“主列表”的视图最小尺寸，排除小型辅助列表。
    constexpr int kMinListViewWidth = 120;
    constexpr int kMinListViewHeight = 80;

    // ListPageTargets：一次列表页小引导要用到的控件（均为弱引用，控件销毁后自动置空）。
    struct ListPageTargets
    {
        QPointer<QWidget> filterBar;              // filterBar：页面的筛选标签。
        QPointer<QAbstractItemView> primaryView;  // primaryView：页面的主列表（优先带判定列的那张）。
        QPointer<QAbstractItemView> verdictView;  // verdictView：带判定列的列表；页面没有判定列时为空。
        int verdictColumn = -1;                   // verdictColumn：判定列的逻辑列号，-1 表示没有。
        QPointer<QWidget> guidanceStrip;          // guidanceStrip：表格下方的原因与建议说明条（选中被标出的行前隐藏）。
    };

    // isListViewCandidate：
    // - 作用：判断视图能否作为页面主列表（可见、不是表头、尺寸足够）；
    // - 传入 view：候选视图；
    // - 传出：可以作为主列表时返回 true。
    bool isListViewCandidate(const QAbstractItemView* view)
    {
        return view != nullptr
            && qobject_cast<const QHeaderView*>(view) == nullptr
            && view->isVisible()
            && view->width() >= kMinListViewWidth
            && view->height() >= kMinListViewHeight;
    }

    // verdictColumnOf：
    // - 作用：找视图里使用判定委托（VerdictBadgeDelegate）的列；
    // - 传入 view：列表视图；
    // - 传出：判定列逻辑列号；没有模型或没有判定列时返回 -1。
    int verdictColumnOf(const QAbstractItemView* view)
    {
        if (view == nullptr || view->model() == nullptr)
        {
            return -1;
        }
        const int columnCount = view->model()->columnCount(); // 模型顶层列数。
        for (int column = 0; column < columnCount; ++column)
        {
            if (dynamic_cast<ks::ui::VerdictBadgeDelegate*>(view->itemDelegateForColumn(column)) != nullptr)
            {
                return column;
            }
        }
        return -1;
    }

    // horizontalHeaderOf：
    // - 作用：取列表视图的水平表头（表格取 horizontalHeader，树取 header）；
    // - 传入 view：列表视图；
    // - 传出：表头；其他视图类型返回 nullptr。
    QHeaderView* horizontalHeaderOf(QAbstractItemView* view)
    {
        if (auto* const table = qobject_cast<QTableView*>(view))
        {
            return table->horizontalHeader();
        }
        if (auto* const tree = qobject_cast<QTreeView*>(view))
        {
            return tree->header();
        }
        return nullptr;
    }

    // columnRectInHost：
    // - 作用：求判定列（表头这一节 + 当前可见的行区域）在宿主坐标系中的矩形；
    // - 传入 host：引导宿主（主窗口）；view：带判定列的视图；column：判定列逻辑列号；
    // - 传出：矩形；列被隐藏、宽度为零或视图不在宿主内时返回空矩形（该步骤随之跳过）。
    QRect columnRectInHost(QWidget* host, QAbstractItemView* view, const int column)
    {
        if (host == nullptr || view == nullptr || column < 0 || !host->isAncestorOf(view))
        {
            return QRect();
        }
        QHeaderView* const header = horizontalHeaderOf(view);
        if (header == nullptr || header->isSectionHidden(column) || header->sectionSize(column) <= 0)
        {
            return QRect();
        }

        // 表头节的横向位置以表头视口为基准；表头隐藏时改用列表视口顶部作为上沿。
        const int sectionLeft = header->sectionViewportPosition(column); // 判定列在表头视口内的左边界。
        const int sectionWidth = header->sectionSize(column);            // 判定列宽度。
        QWidget* const viewport = view->viewport();
        const QPoint topLeft = header->isVisible()
            ? header->viewport()->mapTo(host, QPoint(sectionLeft, 0))
            : viewport->mapTo(host, QPoint(sectionLeft, 0));
        const QPoint viewportBottom = viewport->mapTo(host, QPoint(0, viewport->height()));
        const int height = viewportBottom.y() - topLeft.y(); // 从表头上沿到可见行底部的高度。
        if (height <= 0)
        {
            return QRect();
        }
        return QRect(topLeft, QSize(sectionWidth, height));
    }

    // collectListPageTargets：
    // - 作用：从筛选标签向上逐层寻找包含主列表的页面，收集小引导要用的控件；
    // - 传入 filterBar：可见的筛选标签；contentRoot：所属 Dock 的内容控件（查找不越过它，可为空）；
    // - 传出：目标集合；找不到主列表时只有 filterBar 有值。
    ListPageTargets collectListPageTargets(QWidget* filterBar, QWidget* contentRoot)
    {
        ListPageTargets targets;
        targets.filterBar = filterBar;
        if (filterBar == nullptr)
        {
            return targets;
        }

        // ---- 逐层向上：第一层出现可用列表的祖先就是页面范围 ----
        QWidget* pageScope = nullptr; // 找到主列表的那一层祖先。
        for (QWidget* scope = filterBar->parentWidget(); scope != nullptr; scope = scope->parentWidget())
        {
            QAbstractItemView* largestView = nullptr; // 本层面积最大的候选列表。
            int largestArea = 0;                      // 最大候选列表的面积。
            const QList<QAbstractItemView*> views = scope->findChildren<QAbstractItemView*>();
            for (QAbstractItemView* view : views)
            {
                if (!isListViewCandidate(view))
                {
                    continue;
                }
                // 带判定列的列表优先作为判定列步骤与主列表。
                const int column = verdictColumnOf(view);
                if (column >= 0 && targets.verdictView.isNull())
                {
                    targets.verdictView = view;
                    targets.verdictColumn = column;
                }
                const int area = view->width() * view->height();
                if (area > largestArea)
                {
                    largestView = view;
                    largestArea = area;
                }
            }
            if (largestView != nullptr)
            {
                targets.primaryView = !targets.verdictView.isNull() ? targets.verdictView.data() : largestView;
                pageScope = scope;
                break;
            }
            if (scope == contentRoot)
            {
                break;
            }
        }

        // ---- 说明条：先在页面范围内找，找不到再在整个 Dock 内容里找 ----
        if (pageScope != nullptr)
        {
            targets.guidanceStrip = pageScope->findChild<QWidget*>(QStringLiteral("ksVerdictGuidanceStrip"));
        }
        if (targets.guidanceStrip.isNull() && contentRoot != nullptr)
        {
            targets.guidanceStrip = contentRoot->findChild<QWidget*>(QStringLiteral("ksVerdictGuidanceStrip"));
        }
        return targets;
    }
}

void MainWindow::scheduleListPageTourCheck(const int delayMilliseconds, const bool contentRetry)
{
    // 输入：延迟毫秒数、是否为“等待页面创建”的重试；处理：合并到单次定时器；返回：无。
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state || state->listCheckTimer.isNull())
    {
        return;
    }
    // 小引导已记录且没有重播请求时直接返回，常态下切页不起定时器，也不再读设置。
    if (!state->listPageReplayArmed && !tour::ListPageAutoStartPending(*state))
    {
        return;
    }
    // 新的触发清零等待计数；重试沿用计数，避免无限等待。
    if (!contentRetry)
    {
        state->listPageContentRetries = 0;
    }
    state->listCheckTimer->start(delayMilliseconds);
}

void MainWindow::maybeStartListPageTour()
{
    // 输入：无；处理：逐项检查列表页小引导的条件，满足时开始；返回：无。
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state || m_shutdownWaiting || m_shutdownCleanupReady)
    {
        return;
    }

    // ---- 1) 是否该看：未看过，或首次引导重播走完后允许再看一次 ----
    const bool replayArmed = state->listPageReplayArmed;
    if (!replayArmed)
    {
        if (!tour::ListPageAutoStartPending(*state))
        {
            return;
        }
        // 首次运行引导还没轮到：先让它展示。
        if (tour::FirstRunAutoStartPending(*state))
        {
            return;
        }
        // 只在首次运行引导走完后弹出：跳过的用户、从未运行过首次引导的老用户（结束方式为空）都不弹出。
        // 本次运行内只有菜单重播走完才会改变结论，那条路径由 listPageReplayArmed 放行，因此记为已定论。
        const bool firstRunCompleted = state->firstRunCompletedThisSession
            || (!state->firstRunSkippedThisSession
                && ks::ui::GuideProgress::storedOutcome(tour::FirstRunTourId()) == QStringLiteral("completed"));
        if (!firstRunCompleted)
        {
            // 首次运行引导正在显示（如引导中途切回窗口触发了检查）：等它结束再判断，不记为已定论，
            // 否则新用户走完首次引导后本次运行内再也看不到列表页小引导。
            if (!isAnyFeatureTourRunning())
            {
                state->listPageAutoStartSettled = true;
            }
            return;
        }
    }

    // ---- 2) 此刻能不能看：不叠加、过冷却、安全且用户不忙 ----
    if (isAnyFeatureTourRunning())
    {
        return;
    }
    // 刚结束一次引导（例如首次引导切回原页签）时不接着弹出，等用户下一次真正打开列表页。
    if (state->lastTourFinishedMs >= 0
        && state->clock.elapsed() - state->lastTourFinishedMs < tour::kListPageCooldownMs)
    {
        return;
    }
    if (!ks::ui::IsGuideAutoStartSafe(this) || isFeatureTourAutoStartBlocked())
    {
        return;
    }

    // ---- 3) 找当前可见的列表页；页面仍在创建时有限次数重试 ----
    bool contentPending = false; // 是否有可见的列表页 Dock 内容尚未创建。
    QWidget* const filterBar = findVisibleListPageFilterBar(&contentPending);
    if (filterBar == nullptr)
    {
        if (contentPending && state->listPageContentRetries < tour::kMaxListPageContentRetries)
        {
            ++state->listPageContentRetries;
            scheduleListPageTourCheck(tour::kListPageContentRetryDelayMs, true);
        }
        return;
    }
    state->listPageContentRetries = 0;
    startListPageTour(filterBar);
}

QWidget* MainWindow::findVisibleListPageFilterBar(bool* const contentPendingOut)
{
    // 输入：contentPendingOut 可为空；处理：只在已创建的三个列表页里查找；返回：可见的筛选标签或 nullptr。
    if (contentPendingOut != nullptr)
    {
        *contentPendingOut = false;
    }
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state)
    {
        return nullptr;
    }

    for (ads::CDockWidget* const dock : {m_dockProcess, m_dockStartup, m_dockDriver})
    {
        // 只看停靠在主窗口内、当前可见的 Dock；浮动窗口引导覆盖不到。
        if (dock == nullptr || dock->isClosed() || !dock->isVisible() || dock->window() != window())
        {
            continue;
        }
        // 只读已创建的内容；仍是惰性占位时报告“页面在创建”，由调用方稍后重试。
        QWidget* const content = navigationContentForDock(dock);
        if (content == nullptr)
        {
            if (contentPendingOut != nullptr)
            {
                *contentPendingOut = true;
            }
            continue;
        }

        // 一个 Dock 里可能有多张带筛选标签的页面（如驱动 Dock 的内核模块与完整性页）：
        // 每次检查都列出该 Dock 已创建的全部筛选标签，给新出现的标签装上事件中继，
        // 这样任何一页的标签显示（含内部切页）都会触发检查；只返回此刻真正可见的那一条，隐藏页面的标签不会被选中。
        // filterBarCache 按标签控件地址登记已装中继的标签（值为弱引用）；同一地址上的新控件弱引用为空，会重新装上。
        QWidget* visibleBar = nullptr; // visibleBar：本 Dock 中此刻可见的筛选标签。
        const QList<QWidget*> candidateBars = content->findChildren<QWidget*>(QStringLiteral("ksResultFilterBar")); // candidateBars：本 Dock 已创建的全部筛选标签。
        for (QWidget* const candidateBar : candidateBars)
        {
            QPointer<QWidget>& relayedBar = state->filterBarCache[candidateBar]; // relayedBar：该标签的中继登记。
            if (relayedBar.isNull() && !state->eventRelay.isNull())
            {
                candidateBar->installEventFilter(state->eventRelay.data());
                relayedBar = candidateBar;
            }
            if (visibleBar == nullptr && candidateBar->isVisible() && !candidateBar->visibleRegion().isEmpty())
            {
                visibleBar = candidateBar;
            }
        }
        if (visibleBar != nullptr)
        {
            return visibleBar;
        }
    }
    return nullptr;
}

void MainWindow::replayListPageTour()
{
    if (!m_featureTourState || m_shutdownWaiting || m_shutdownCleanupReady || isAnyFeatureTourRunning()) return;
    if (QWidget* const bar = findVisibleListPageFilterBar(nullptr))
    {
        startListPageTour(bar, true);
        return;
    }

    // 与功能目录走同一条页面导航，不改当前筛选。等菜单关闭和页面布局完成后再定位。
    const QPointer<MainWindow> guard(this);
    navigateToPageTarget(QStringLiteral("process"), QStringLiteral("list"), QString());
    if (!guard) return;
    QTimer::singleShot(tour::kListPageCheckDelayMs, this, [this]() {
        if (!m_featureTourState || m_shutdownWaiting || m_shutdownCleanupReady || isAnyFeatureTourRunning()
            || !isActiveWindow() || QApplication::activeModalWidget() || QApplication::activePopupWidget()) return;
        if (QWidget* const bar = findVisibleListPageFilterBar(nullptr))
        {
            startListPageTour(bar, true);
            return;
        }
        QMessageBox::information(this, ks::i18n::sourceText(QStringLiteral("列表页引导")),
            ks::i18n::sourceText(QStringLiteral("请先在主窗口中打开进程列表、启动项或驱动列表，再重播引导。")));
    });
}

void MainWindow::startListPageTour(QWidget* const filterBar, const bool manualReplay)
{
    // 输入：可见的筛选标签；处理：首次使用时创建引导对象，按页面组装步骤后开始；返回：无。
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state || filterBar == nullptr || isAnyFeatureTourRunning())
    {
        return;
    }

    // ---- 首次使用：创建引导对象并接上结束信号（之后复用）；救援实例不写进度 ----
    if (state->listPageTour.isNull())
    {
        auto* const listPageTour = new ks::ui::SpotlightTour(this, tour::ListPageTourId());
        const std::weak_ptr<MainWindowFeatureTourState> weakState = state;
        connect(listPageTour, &ks::ui::SpotlightTour::finished, this,
            [weakState, listPageTour](const ks::ui::SpotlightOutcome outcome)
            {
                const std::shared_ptr<MainWindowFeatureTourState> lockedState = weakState.lock();
                if (!lockedState)
                {
                    return;
                }
                // 记录冷却起点；重播请求只用一次。
                lockedState->lastTourFinishedMs = lockedState->clock.elapsed();
                lockedState->listPageReplayArmed = false;
                if (!lockedState->listPageLogEvent)
                {
                    lockedState->listPageLogEvent = std::make_shared<kLogEvent>();
                }
                info << *lockedState->listPageLogEvent
                    << QStringLiteral("[MainWindow][Tour] finish tour=%1 outcome=%2")
                        .arg(tour::ListPageTourId(), tour::OutcomeLogText(outcome)).toStdString()
                    << eol;
                const QString saveError = listPageTour->lastSaveError(); // 进度保存失败的错误码文本。
                if (!saveError.isEmpty())
                {
                    warn << *lockedState->listPageLogEvent
                        << QStringLiteral("[MainWindow][Tour] save failed tour=%1 error=%2")
                            .arg(tour::ListPageTourId(), saveError).toStdString()
                        << eol;
                }
            });
        state->listPageTour = listPageTour;
    }

    // ---- 收起临时面板，按当前页面重建步骤，开始并写开始日志 ----
    dismissTransientPanelsForFeatureTour();
    configureListPageTourSteps(state->listPageTour.data(), filterBar);
    // 手动重播不覆盖用户原先的完成或跳过记录，下次自动展示时恢复正常版本。
    const bool rescueDesktop = qApp != nullptr && qApp->property("ksword_rescue_desktop").toBool();
    state->listPageTour->setGuideVersion(manualReplay || rescueDesktop ? 0 : tour::kListPageTourVersion);
    const bool replay = manualReplay || state->listPageReplayArmed;
    state->listPageLogEvent = std::make_shared<kLogEvent>();
    info << *state->listPageLogEvent
        << QStringLiteral("[MainWindow][Tour] start tour=%1 replay=%2")
            .arg(tour::ListPageTourId(), replay ? QStringLiteral("true") : QStringLiteral("false")).toStdString()
        << eol;
    if (!state->listPageTour->start() && !state->listPageTour->isRunning())
    {
        warn << *state->listPageLogEvent
            << QStringLiteral("[MainWindow][Tour] not started tour=%1 replay=%2")
                .arg(tour::ListPageTourId(), replay ? QStringLiteral("true") : QStringLiteral("false")).toStdString()
            << eol;
    }
}

void MainWindow::configureListPageTourSteps(ks::ui::SpotlightTour* const listPageTour, QWidget* const filterBar)
{
    // 输入：列表页小引导对象与可见的筛选标签；处理：按页面实际控件组装 2~3 个步骤；返回：无。
    if (listPageTour == nullptr || filterBar == nullptr)
    {
        return;
    }

    // ---- 内容根：筛选标签所属 Dock 的真实内容控件，查找范围不越过它 ----
    QWidget* contentRoot = nullptr; // 所属 Dock 的内容控件。
    for (ads::CDockWidget* const dock : {m_dockProcess, m_dockStartup, m_dockDriver})
    {
        QWidget* const content = navigationContentForDock(dock);
        if (content != nullptr && (content == filterBar || content->isAncestorOf(filterBar)))
        {
            contentRoot = content;
            break;
        }
    }
    const ListPageTargets targets = collectListPageTargets(filterBar, contentRoot);

    QVector<ks::ui::SpotlightStep> steps; // 按展示顺序排列的步骤。

    // ---- 1. 筛选标签 ----
    const QPointer<QWidget> barTarget = targets.filterBar; // 筛选标签的弱引用。
    ks::ui::SpotlightStep filterStep;
    filterStep.id = QStringLiteral("list_pages_filter");
    filterStep.target = [barTarget]() -> QWidget*
    {
        return barTarget.data();
    };
    filterStep.titleSource = QStringLiteral("筛选标签");
    filterStep.bodySource = QStringLiteral("标签带计数，点“需关注”只看值得检查的条目。");
    steps.append(filterStep);

    // ---- 2. 判定列：只在带判定列的页面出现；列被隐藏或滚出视口时自动跳过 ----
    if (!targets.verdictView.isNull() && targets.verdictColumn >= 0)
    {
        const QPointer<QAbstractItemView> verdictView = targets.verdictView; // 带判定列的视图。
        const int verdictColumn = targets.verdictColumn;                    // 判定列逻辑列号。
        ks::ui::SpotlightStep verdictStep;
        verdictStep.id = QStringLiteral("list_pages_verdict");
        verdictStep.target = [verdictView]() -> QWidget*
        {
            return verdictView.data();
        };
        verdictStep.rect = [verdictView, verdictColumn](QWidget* host) -> QRect
        {
            return columnRectInHost(host, verdictView.data(), verdictColumn);
        };
        verdictStep.padding = 2;
        verdictStep.titleSource = QStringLiteral("判定列");
        verdictStep.bodySource = QStringLiteral("判定列用颜色标出结论：红色高危，橙色可疑。");
        steps.append(verdictStep);
    }

    // ---- 3. 原因与建议：说明条可见时指向它，否则指向主列表；两者都没有时居中说明 ----
    const QPointer<QWidget> guidanceStrip = targets.guidanceStrip;        // 表格下方的说明条。
    const QPointer<QAbstractItemView> primaryView = targets.primaryView;  // 页面主列表。
    ks::ui::SpotlightStep guidanceStep;
    guidanceStep.id = QStringLiteral("list_pages_guidance");
    if (!guidanceStrip.isNull() || !primaryView.isNull())
    {
        guidanceStep.target = [guidanceStrip, primaryView]() -> QWidget*
        {
            if (!guidanceStrip.isNull() && guidanceStrip->isVisible())
            {
                return guidanceStrip.data();
            }
            return primaryView.data();
        };
    }
    guidanceStep.titleSource = QStringLiteral("原因与建议");
    guidanceStep.bodySource = QStringLiteral("选中被标出的行，表格下方会写明原因和处理建议。");
    steps.append(guidanceStep);

    listPageTour->setSteps(steps);
}
