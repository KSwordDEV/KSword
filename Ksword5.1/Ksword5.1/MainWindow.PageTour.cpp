#include "MainWindow.h"
#include "MainWindow.FeatureTourState.h"

// ============================================================
// MainWindow.PageTour.cpp
// 作用：逐页首次引导的主窗口侧接线（步骤表与组装见 UI/PageTour）。
// - 触发：Dock 区切换当前页签、Dock 变为可见、主窗口重新激活、Dock 内标签页或堆叠页切换，
//   经单次定时器合并后检查一次；
// - 当前页：用户正在看的 Dock（焦点所在、最近切到前面、或唯一可见的那个）里，
//   页面目录登记为“当前”的最深一层页面；Dock 内容仍是惰性占位时有限次数重试；
// - 条件：用户走完过首次运行引导（跳过的、老用户不自动弹出）、首次引导不再待弹出、没有其他引导在显示、
//   刚结束的引导已过冷却、此刻安全且用户不忙、该页有引导且尚未看过当前版本；
// - 重看：“选项 › 本页引导”（Shift+F1）调用 startCurrentPageTour(true)，任何用户都能用；
//   “选项 › 列表页引导”调用 replayListPageTour，当前页不是列表页时先打开进程列表再重看。
// 约束：自动检查只读已创建的 Dock 内容与页面目录值，不创建惰性 Dock、不切换页签；浮动 Dock 不在主窗口里，跳过。
//       只有菜单里的“列表页引导”会主动打开进程列表。
// ============================================================

#include "Internationalization/LanguageManager.h"
#include "UI/PageNavigationCatalog.h"
#include "UI/PageTour.h"
#include "UI/PageTourListSteps.h"

#include "include/ads/DockAreaWidget.h"
#include "include/ads/DockManager.h"
#include "include/ads/DockWidget.h"
#include "include/ads/FloatingDockContainer.h"

#include <QApplication>
#include <QList>
#include <QMessageBox>
#include <QPointer>
#include <QStackedWidget>
#include <QStringList>
#include <QTabWidget>
#include <QTimer>
#include <QVariant>

#include <memory>
#include <optional>

namespace
{
    // tour：主窗口新手引导常量所在命名空间的简写，只在本文件使用。
    namespace tour = ks::main_window_tour;

    // kNavigationHookProperty：已接上切页触发的标签页/堆叠页控件上的动态属性，避免重复连接。
    const char* const kNavigationHookProperty = "ks_page_tour_hooked";

    // kAreaHookProperty：已接上切换触发的 Dock 区上的动态属性。
    const char* const kAreaHookProperty = "ks_page_tour_area_connected";

    // isUsableTourDock：
    // - 作用：判断 Dock 能否承载逐页引导：存在、未关闭、可见、是所在区域的当前页签、停靠在主窗口内；
    // - 传入 dock：候选 Dock；host：主窗口；
    // - 传出：可以承载时返回 true。
    bool isUsableTourDock(const ads::CDockWidget* dock, const QWidget* host)
    {
        return dock != nullptr
            && !dock->isClosed()
            && dock->isVisible()
            && dock->isCurrentTab()
            && host != nullptr
            && dock->window() == host->window();
    }

    // dockOfWidget：
    // - 作用：向上找控件所属的 Dock；
    // - 传入 widget：起点控件（通常是焦点控件）；
    // - 传出：所属 Dock；不在任何 Dock 内时返回 nullptr。
    ads::CDockWidget* dockOfWidget(QWidget* widget)
    {
        for (QWidget* current = widget; current != nullptr; current = current->parentWidget())
        {
            if (auto* const dock = qobject_cast<ads::CDockWidget*>(current))
            {
                return dock;
            }
        }
        return nullptr;
    }
}

void MainWindow::initPageTours()
{
    // 输入：无；处理：创建检查定时器并接上全部触发；返回：无。重复调用直接返回。
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state || !state->pageCheckTimer.isNull())
    {
        return;
    }
    const std::weak_ptr<MainWindowFeatureTourState> weakState = state;

    // ---- 检查定时器：单次触发，多次请求合并为一次 ----
    auto* const pageCheckTimer = new QTimer(this);
    pageCheckTimer->setSingleShot(true);
    connect(pageCheckTimer, &QTimer::timeout, this, [this, weakState]()
        {
            if (!weakState.expired())
            {
                maybeStartPageTour();
            }
        });
    state->pageCheckTimer = pageCheckTimer;

    // ---- Dock 区切换当前页签：记下切到前面的 Dock 并检查一次 ----
    const auto connectArea = [this, weakState](ads::CDockAreaWidget* area)
    {
        if (area == nullptr || area->property(kAreaHookProperty).toBool())
        {
            return;
        }
        area->setProperty(kAreaHookProperty, true);
        const QPointer<ads::CDockAreaWidget> areaGuard(area); // Dock 区的弱引用。
        connect(area, &ads::CDockAreaWidget::currentChanged, this, [this, weakState, areaGuard](int)
            {
                const std::shared_ptr<MainWindowFeatureTourState> lockedState = weakState.lock();
                if (!lockedState || areaGuard.isNull())
                {
                    return;
                }
                lockedState->lastActivatedDock = areaGuard->currentDockWidget();
                schedulePageTourCheck(tour::kPageTourCheckDelayMs);
            });
    };
    if (m_pDockManager != nullptr)
    {
        // 已有的 Dock 区立即接上，之后新建的（浮动、拖动、恢复布局）由 dockAreaCreated 接上。
        for (ads::CDockAreaWidget* const area : m_pDockManager->findChildren<ads::CDockAreaWidget*>())
        {
            connectArea(area);
        }
        for (ads::CFloatingDockContainer* const floatingWidget : m_pDockManager->floatingWidgets())
        {
            if (floatingWidget == nullptr)
            {
                continue;
            }
            for (ads::CDockAreaWidget* const area : floatingWidget->findChildren<ads::CDockAreaWidget*>())
            {
                connectArea(area);
            }
        }
        connect(m_pDockManager, &ads::CDockManager::dockAreaCreated, this, connectArea);
    }

    // ---- Dock 变为可见（含惰性内容挂载前后）：记下它并检查一次 ----
    for (ads::CDockWidget* const dock : collectSearchableDockWidgets())
    {
        if (dock == nullptr || dock == m_dockLog || dock == m_dockMonitor || dock == m_dockCurrentOp)
        {
            continue;
        }
        const QPointer<ads::CDockWidget> dockGuard(dock); // Dock 的弱引用。
        connect(dock, &ads::CDockWidget::visibilityChanged, this, [this, weakState, dockGuard](const bool visible)
            {
                const std::shared_ptr<MainWindowFeatureTourState> lockedState = weakState.lock();
                if (!visible || !lockedState || dockGuard.isNull())
                {
                    return;
                }
                lockedState->lastActivatedDock = dockGuard.data();
                schedulePageTourCheck(tour::kPageTourCheckDelayMs);
            });
    }
}

void MainWindow::schedulePageTourCheck(const int delayMilliseconds, const bool contentRetry)
{
    // 输入：延迟毫秒数、是否为“等待页面创建”的重试；处理：合并到单次定时器；返回：无。
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state || state->pageCheckTimer.isNull() || m_shutdownWaiting || m_shutdownCleanupReady)
    {
        return;
    }
    // 没走完首次引导的用户（老用户、跳过的用户）不需要自动检查：不起定时器。
    if (!tour::PageTourEligibleByFirstRun(*state))
    {
        return;
    }
    // 新的触发清零等待计数；重试沿用计数，避免无限等待。
    if (!contentRetry)
    {
        state->pageContentRetries = 0;
    }
    state->pageCheckTimer->start(delayMilliseconds);
}

void MainWindow::maybeStartPageTour()
{
    // 输入：无；处理：逐项检查逐页引导的自动弹出条件，满足时开始；返回：无。
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state || m_shutdownWaiting || m_shutdownCleanupReady || ks::ui::IsRescueDesktopInstance())
    {
        return;
    }

    // ---- 1) 该不该看：走完过首次引导，且首次引导（含无鼠标教程一段）不再待弹出 ----
    if (!tour::PageTourEligibleByFirstRun(*state) || tour::FirstRunAutoStartPending(*state))
    {
        return;
    }

    // ---- 2) 此刻能不能看：不叠加、过冷却、安全且用户不忙 ----
    if (isAnyFeatureTourRunning())
    {
        return;
    }
    if (state->lastTourFinishedMs >= 0)
    {
        const qint64 sinceFinished = state->clock.elapsed() - state->lastTourFinishedMs; // 距上次引导结束的毫秒数。
        if (sinceFinished < tour::kPageTourCooldownMs)
        {
            // 冷却未过：冷却结束后再看一次，用户刚切到的新页面不必等下一次切页。
            schedulePageTourCheck(static_cast<int>(tour::kPageTourCooldownMs - sinceFinished) + 100, true);
            return;
        }
    }
    if (!ks::ui::IsGuideAutoStartSafe(this) || isFeatureTourAutoStartBlocked())
    {
        return;
    }

    // ---- 3) 找当前页；Dock 内容仍是惰性占位时有限次数重试 ----
    ads::CDockWidget* dock = nullptr; // 当前页所在 Dock。
    QString key;                      // Dock 布局键。
    QString pageId;                   // 当前页 id（Dock 根为空）。
    QWidget* content = nullptr;       // Dock 已创建的内容控件。
    bool contentPending = false;      // Dock 内容是否仍是惰性占位。
    if (!resolveCurrentTourPage(&dock, &key, &pageId, &content, &contentPending))
    {
        if (contentPending && state->pageContentRetries < tour::kMaxPageContentRetries)
        {
            ++state->pageContentRetries;
            schedulePageTourCheck(tour::kPageContentRetryDelayMs, true);
        }
        return;
    }
    state->pageContentRetries = 0;

    // 接上 Dock 内切页触发：之后用户在这个 Dock 里切页也会检查（每个控件只接一次）。
    hookPageTourNavigationSignals(content);

    // ---- 4) 这一页有没有引导、看过没有 ----
    const ks::ui::PageTourSpec* const spec = ks::ui::FindPageTour(key, pageId);
    if (spec == nullptr)
    {
        return;
    }
    const QString tourId = ks::ui::PageTourId(spec->hostKey, spec->pageId);
    if (!ks::ui::GuideProgress::shouldAutoStart(tourId, spec->version) || ks::ui::PageTourAttemptsExhausted(tourId))
    {
        return;
    }
    startCurrentPageTour(false);
}

bool MainWindow::startCurrentPageTour(const bool replay)
{
    // 输入：replay 表示是否来自“本页引导”菜单；处理：找当前页、组装引导并开始；返回：是否已开始。
    if (m_shutdownWaiting || m_shutdownCleanupReady)
    {
        return false;
    }
    if (!m_featureTourState)
    {
        initFeatureTours();
    }
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state)
    {
        return false;
    }

    // 首次运行引导正在显示：不打断它（重看时也一样，用户可以先跳过）。
    if (!state->firstRunTour.isNull() && state->firstRunTour->isRunning())
    {
        return false;
    }
    // 另一段逐页引导正在显示：自动弹出时让位，手动重看时先中止它（中止不写进度）。
    if (!state->pageTour.isNull() && state->pageTour->isRunning())
    {
        if (!replay)
        {
            return false;
        }
        state->pageTour->abort();
    }
    if (!replay && ks::ui::IsAnyPageTourRunning())
    {
        return false;
    }

    ads::CDockWidget* dock = nullptr; // 当前页所在 Dock。
    QString key;                      // Dock 布局键。
    QString pageId;                   // 当前页 id。
    QWidget* content = nullptr;       // Dock 已创建的内容控件。
    bool contentPending = false;      // Dock 内容是否仍是惰性占位。
    if (!resolveCurrentTourPage(&dock, &key, &pageId, &content, &contentPending))
    {
        return false;
    }
    const ks::ui::PageTourSpec* const spec = ks::ui::FindPageTour(key, pageId);
    if (spec == nullptr)
    {
        return false;
    }

    // 收起搜索结果、CMD 选项与功能目录浮层，避免它们压在光圈上或抢走焦点。
    dismissTransientPanelsForFeatureTour();
    ks::ui::SpotlightTour* const pageTour = ks::ui::CreatePageTour(this, content, *spec, replay);
    if (pageTour == nullptr)
    {
        return false;
    }
    state->pageTour = pageTour;

    // 结束时记下冷却起点（结束日志与释放由 UI/PageTour 负责）。
    const std::weak_ptr<MainWindowFeatureTourState> weakState = state;
    connect(pageTour, &ks::ui::SpotlightTour::finished, this, [weakState](const ks::ui::SpotlightOutcome)
        {
            const std::shared_ptr<MainWindowFeatureTourState> lockedState = weakState.lock();
            if (lockedState)
            {
                lockedState->lastTourFinishedMs = lockedState->clock.elapsed();
            }
        });
    const bool started = pageTour->start();
    if (!started && !pageTour->isRunning())
    {
        // 宿主不可见等前置条件不满足时不会发出 finished：这里直接释放（重复 deleteLater 是安全的）。
        pageTour->deleteLater();
    }
    return started;
}

bool MainWindow::resolveCurrentTourPage(ads::CDockWidget** const dockOut, QString* const keyOut, QString* const pageIdOut,
    QWidget** const contentOut, bool* const contentPendingOut)
{
    // 输入：各传出参数（均可为空）；处理：选出用户正在看的 Dock，再读页面目录找最深的当前页；返回：是否找到。
    if (contentPendingOut != nullptr)
    {
        *contentPendingOut = false;
    }
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;

    // ---- 1) 选 Dock：焦点所在优先，其次最近切到前面的，最后取主窗口里第一个可见的当前页签 ----
    const auto isAuxiliaryDock = [this](const ads::CDockWidget* dock) -> bool
    {
        return dock == m_dockLog || dock == m_dockMonitor || dock == m_dockCurrentOp;
    };
    ads::CDockWidget* dock = dockOfWidget(QApplication::focusWidget());
    if (!isUsableTourDock(dock, this) || isAuxiliaryDock(dock))
    {
        dock = state ? state->lastActivatedDock.data() : nullptr;
    }
    if (!isUsableTourDock(dock, this) || isAuxiliaryDock(dock))
    {
        dock = nullptr;
        for (ads::CDockWidget* const candidate : collectSearchableDockWidgets())
        {
            if (isUsableTourDock(candidate, this) && !isAuxiliaryDock(candidate))
            {
                dock = candidate;
                break;
            }
        }
    }
    if (dock == nullptr)
    {
        return false;
    }
    const QString key = dock->property("ks_dock_layout_key").toString();
    if (key.isEmpty())
    {
        return false;
    }

    // ---- 2) 内容：只取已创建的内容；惰性占位时报告“页面在创建” ----
    QWidget* const content = navigationContentForDock(dock);
    if (content == nullptr)
    {
        if (contentPendingOut != nullptr)
        {
            *contentPendingOut = true;
        }
        return false;
    }

    // ---- 3) 当前页：与侧栏同样读目录值（内存与杂项不取冷正文），取登记为当前的最深一层 ----
    std::optional<ks::ui::PageNavigationCatalog> catalog;
    if (key == QStringLiteral("memory"))
    {
        catalog = MemoryDock::navigationCatalog(dynamic_cast<MemoryDock*>(content), false);
    }
    else if (key == QStringLiteral("misc"))
    {
        catalog = MiscDock::navigationCatalog(dynamic_cast<MiscDock*>(content), false);
    }
    else
    {
        catalog = ks::ui::RegisteredPageNavigationCatalog(key, content);
    }
    QString pageId; // 当前页 id；目录为空或没有当前页时为空（Dock 根）。
    if (catalog)
    {
        const auto resolved = ks::ui::ResolvePageNavigationCatalog(*catalog, dock->windowTitle());
        if (resolved)
        {
            int deepest = -1;           // 已找到的当前页深度。
            QStringList deepestIds;     // 处在最深一层的全部当前页（并列的子标签栏各有一个当前页）。
            for (const ks::ui::ResolvedPageNavigationDescriptor& page : *resolved)
            {
                if (!page.page.current || !page.page.visible)
                {
                    continue;
                }
                if (page.depth > deepest)
                {
                    deepest = page.depth;
                    deepestIds.clear();
                }
                if (page.depth == deepest)
                {
                    deepestIds.append(page.page.id);
                }
            }
            if (!deepestIds.isEmpty())
            {
                pageId = deepestIds.first();
            }
            // 同一层有多个“当前页”（如并列的两组子标签）：取引导目标此刻可见的那一页。
            if (deepestIds.size() > 1)
            {
                for (const QString& candidateId : deepestIds)
                {
                    const ks::ui::PageTourSpec* const candidate = ks::ui::FindPageTour(key, candidateId);
                    if (candidate != nullptr && ks::ui::PageTourHasVisibleTarget(content, *candidate))
                    {
                        pageId = candidateId;
                        break;
                    }
                }
            }
        }
    }

    if (dockOut != nullptr)
    {
        *dockOut = dock;
    }
    if (keyOut != nullptr)
    {
        *keyOut = key;
    }
    if (pageIdOut != nullptr)
    {
        *pageIdOut = pageId;
    }
    if (contentOut != nullptr)
    {
        *contentOut = content;
    }
    return true;
}

void MainWindow::hookPageTourNavigationSignals(QWidget* const content)
{
    // 输入：Dock 已创建的内容控件；处理：给其中的标签页与独立堆叠页接上切页触发；返回：无。
    // 只在检查逐页引导时调用（不逐帧扫描）；之后才创建的子标签页会在下一次检查时接上。
    if (content == nullptr)
    {
        return;
    }
    const std::weak_ptr<MainWindowFeatureTourState> weakState = m_featureTourState;
    const auto onPageChanged = [this, weakState](int)
    {
        if (!weakState.expired())
        {
            schedulePageTourCheck(tour::kPageTourCheckDelayMs);
        }
    };

    // 标签页：每个只接一次。
    for (QTabWidget* const tabs : content->findChildren<QTabWidget*>())
    {
        if (tabs == nullptr || tabs->property(kNavigationHookProperty).toBool())
        {
            continue;
        }
        tabs->setProperty(kNavigationHookProperty, true);
        connect(tabs, &QTabWidget::currentChanged, this, onPageChanged);
    }

    // 堆叠页：跳过标签页内部自带的那一个（标签页已接上），其余用于自建导航或惰性页替换占位。
    for (QStackedWidget* const stack : content->findChildren<QStackedWidget*>())
    {
        if (stack == nullptr || stack->property(kNavigationHookProperty).toBool()
            || qobject_cast<QTabWidget*>(stack->parentWidget()) != nullptr)
        {
            continue;
        }
        stack->setProperty(kNavigationHookProperty, true);
        connect(stack, &QStackedWidget::currentChanged, this, onPageChanged);
    }
}

bool MainWindow::currentPageHasTour()
{
    // 输入：无；返回：当前页有逐页引导时为 true（“本页引导”菜单项据此启用）。
    QString key;              // Dock 布局键。
    QString pageId;           // 当前页 id。
    QWidget* content = nullptr; // Dock 已创建的内容控件。
    if (!resolveCurrentTourPage(nullptr, &key, &pageId, &content, nullptr))
    {
        return false;
    }
    return ks::ui::FindPageTour(key, pageId) != nullptr;
}

void MainWindow::replayListPageTour()
{
    // 输入：无；处理：当前页带可见的列表筛选标签时直接重看本页引导（CreatePageTour 会追加列表步骤）；
    // 否则经页面导航打开进程列表，等菜单关闭和布局完成后再重看；仍找不到列表时提示用户；返回：无。
    if (!m_featureTourState || m_shutdownWaiting || m_shutdownCleanupReady || isAnyFeatureTourRunning())
    {
        return;
    }

    // currentListPageVisible：用户正在看的页面里是否有可见的列表筛选标签（只读已创建的内容）。
    const auto currentListPageVisible = [this]() -> bool
    {
        QString key;                // key：当前 Dock 的布局键（此处只为满足传出参数）。
        QString pageId;             // pageId：当前页 id（此处只为满足传出参数）。
        QWidget* content = nullptr; // content：当前 Dock 已创建的内容控件。
        if (!resolveCurrentTourPage(nullptr, &key, &pageId, &content, nullptr))
        {
            return false;
        }
        return ks::ui::FindVisibleListFilterBar(content) != nullptr;
    };
    if (currentListPageVisible() && startCurrentPageTour(true))
    {
        return;
    }

    // 与功能目录走同一条页面导航，不改当前筛选；导航后把进程 Dock 记为最近切到前面的 Dock，
    // 焦点仍留在别的 Dock 时由它决定“当前页”，因此稍后把焦点移到进程页内容上。
    const QPointer<MainWindow> guard(this); // guard：导航过程中主窗口被销毁时停止后续操作。
    navigateToPageTarget(QStringLiteral("process"), QStringLiteral("list"), QString());
    if (guard.isNull())
    {
        return;
    }
    if (m_featureTourState)
    {
        m_featureTourState->lastActivatedDock = m_dockProcess;
    }
    QTimer::singleShot(tour::kPageTourCheckDelayMs, this, [this, currentListPageVisible]()
        {
            if (!m_featureTourState || m_shutdownWaiting || m_shutdownCleanupReady || isAnyFeatureTourRunning()
                || !isActiveWindow() || QApplication::activeModalWidget() != nullptr
                || QApplication::activePopupWidget() != nullptr)
            {
                return;
            }
            // 焦点还停在其他 Dock 里时，把它移到进程页内容上，让“当前页”落在刚打开的进程列表。
            if (m_processWidget != nullptr && dockOfWidget(QApplication::focusWidget()) != m_dockProcess)
            {
                m_processWidget->setFocus(Qt::OtherFocusReason);
            }
            if (currentListPageVisible() && startCurrentPageTour(true))
            {
                return;
            }
            QMessageBox::information(this, ks::i18n::sourceText(QStringLiteral("列表页引导")),
                ks::i18n::sourceText(QStringLiteral("请先在主窗口中打开进程列表、启动项或驱动列表，再重播引导。")));
        });
}
