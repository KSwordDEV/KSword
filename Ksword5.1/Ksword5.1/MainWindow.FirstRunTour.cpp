#include "MainWindow.h"
#include "MainWindow.FeatureTourState.h"

// ============================================================
// MainWindow.FirstRunTour.cpp
// 作用：首次运行引导（tourId "firstRun"）的主窗口侧接线。
// - initFeatureTours：创建引导状态、首次运行引导对象；非救援实例另装事件中继、
//   自动弹出定时器与列表页检测钩子（列表页小引导的实现见 MainWindow.ListPageTour.cpp）；
// - 自动弹出：只给真正首次使用的新用户（启动时无布局文件且无侧栏设置，与侧栏默认展开同一判定），
//   并且“尚未看过 + 此刻安全 + 用户不忙”时开始；资格登记进设置，首次使用期间重启后仍有效，
//   走完或跳过后清除；老用户升级后不自动弹出。不安全就等下一次窗口激活，
//   用户正在输入、拖动或功能目录首次展开的浮层开着则延后重试，浮层收起后再检查一次；
// - 重播：“选项 › 新手引导”调用 startFirstRunTour(true)，忽略已记录版本与资格，老用户只从这里看；
// - 首页步骤需要欢迎页在前：准备动作切到欢迎页，结束或跳过后切回原页签；
// - 跳过与完成都由 SpotlightTour 写入 GuideProgress，不会每次启动重复弹出。
// 链式顺序（只对真正首次使用的用户）：先自动打开无鼠标教程（tourId "mouseless"，版本 1），
//   教程走完或点“稍后再学”后约 0.8 秒开始整体引导（"firstRun"），列表页小引导照旧在整体引导走完后按页面触发；
// - 无鼠标一段的结束：走完与“稍后再学”都写 Guides/mouseless（清除资格）并接着放整体引导；
//   退出等待期间窗口仍可操作，这时点的“稍后再学”照样记录，只是不再接着放整体引导；
//   “选项 › 新手引导”让位时按中止处理，不写进度、资格保留；本次运行之后手动打开的教程走完或跳过时补写；
// - 两段共用同一个调度入口与安全/忙碌检查，任一引导显示时另一段不打开，也不叠加；
//   占着位置的引导结束后（首次运行引导走完或跳过、列表页小引导结束、手动打开的教程关闭）都重排一次检查。
// 约束：目标定位只读控件状态，不创建任何惰性 Dock；救援实例不自动弹出，也不写入进度。
// ============================================================

#include "UI/CommandExecutionPopup.h"
#include "UI/FeatureNavigator.h"
#include "Internationalization/LanguageManager.h"
#include "UI/GlobalUiSearch.h"
#include "UI/MouselessNavigation.h"
#include "Framework/CustomTitleBar.h"
#include "include/ads/DockAreaTabBar.h"
#include "include/ads/DockAreaTitleBar.h"
#include "include/ads/DockAreaWidget.h"

#include <QAction>
#include <QApplication>
#include <QMenu>
#include <QEvent>
#include <QLineEdit>
#include <QList>
#include <QPoint>
#include <QRect>
#include <QTimer>
#include <QToolButton>
#include <QVector>

#include <functional>
#include <initializer_list>
#include <utility>

namespace
{
    // tour：主窗口新手引导常量所在命名空间的简写，只在本文件使用。
    namespace tour = ks::main_window_tour;

    // kNavigatorPanelMinWidth：功能目录列宽度不小于该值时视为“展开的面板”，否则视为图标栏。
    constexpr int kNavigatorPanelMinWidth = 120;

    // FeatureTourEventRelay：只观察、不拦截的事件中继。
    // - 安装在主窗口与列表页筛选标签上，把 Show / WindowActivate 转给主窗口回调；
    // - 不声明 Q_OBJECT：只重写虚函数 eventFilter，不需要信号槽与元对象；
    // - 调用：new FeatureTourEventRelay(mainWindow, callback)，再对被观察对象 installEventFilter。
    class FeatureTourEventRelay final : public QObject
    {
    public:
        // Callback：事件回调，入参为被观察对象与事件类型。
        using Callback = std::function<void(QObject*, QEvent::Type)>;

        // 构造函数：
        // - 传入 parent：生命周期宿主（主窗口），随宿主销毁；
        // - 传入 callback：事件回调，回调内部自行判断主窗口状态是否仍然有效。
        FeatureTourEventRelay(QObject* parent, Callback callback)
            : QObject(parent)
            , m_callback(std::move(callback))
        {
        }

    protected:
        // eventFilter：
        // - 作用：只转发显示与激活两类事件；
        // - 传出：始终返回基类结果（false），事件照常传给被观察对象。
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (event != nullptr && m_callback)
            {
                const QEvent::Type type = event->type(); // 当前事件类型。
                if (type == QEvent::Show || type == QEvent::WindowActivate)
                {
                    m_callback(watched, type);
                }
            }
            return QObject::eventFilter(watched, event);
        }

    private:
        Callback m_callback; // m_callback：事件回调（捕获 weak_ptr，主窗口析构后自动失效）。
    };

    // mouselessStepPending：
    // - 作用：判断链式引导的第一段（无鼠标教程）是否仍需自动打开；
    // - 处理：已定论时直接返回，不再读设置；否则读一次“是否走完过旧版教程”后交给 MouselessAutoStartPending；
    // - 传入 state：引导运行状态；navigation：无鼠标导航控制器，为空时这一步无法安排；
    // - 传出：仍需自动打开返回 true。
    bool mouselessStepPending(MainWindowFeatureTourState& state, const ks::ui::MouselessNavigation* navigation)
    {
        if (state.mouselessAutoStartSettled)
        {
            return false;
        }
        // tutorialDone：控制器不存在，或用户已走完旧版教程，都视为这一步不用做。
        const bool tutorialDone = navigation == nullptr || navigation->hasCompletedTutorial();
        return tour::MouselessAutoStartPending(state, tutorialDone);
    }

    // featureNavigatorOverlay：
    // - 作用：取功能目录的浮层控件（工作区行的直接子控件）；
    // - 传入 workspaceRow：主窗口工作区行；
    // - 传出：浮层控件，不存在时返回 nullptr。
    QWidget* featureNavigatorOverlay(const QWidget* workspaceRow)
    {
        if (workspaceRow == nullptr)
        {
            return nullptr;
        }
        return workspaceRow->findChild<QWidget*>(
            QStringLiteral("ksFeatureNavigatorOverlay"),
            Qt::FindDirectChildrenOnly);
    }

    // lowestCommonAncestor：
    // - 作用：求两个控件最近的共同祖先（含控件自身），用作合并光圈的目标；
    // - 传入 first / second：两个控件，均不为空；
    // - 传出：共同祖先；不在同一窗口时返回 nullptr。
    QWidget* lowestCommonAncestor(QWidget* first, QWidget* second)
    {
        for (QWidget* candidate = first; candidate != nullptr; candidate = candidate->parentWidget())
        {
            if (candidate == second || candidate->isAncestorOf(second))
            {
                return candidate;
            }
        }
        return nullptr;
    }

    // widgetRectInHost：
    // - 作用：求控件在宿主坐标系中的矩形；
    // - 传入 host：引导宿主（主窗口）；widget：目标控件；
    // - 传出：矩形；控件为空、不可见、尺寸为零或不在宿主内时返回空矩形。
    QRect widgetRectInHost(QWidget* host, QWidget* widget)
    {
        if (host == nullptr || widget == nullptr || !widget->isVisible()
            || widget->width() <= 0 || widget->height() <= 0)
        {
            return QRect();
        }
        if (widget != host && !host->isAncestorOf(widget))
        {
            return QRect();
        }
        return QRect(widget->mapTo(host, QPoint(0, 0)), widget->size());
    }
}

void MainWindow::initFeatureTours()
{
    // 已创建则直接返回：菜单重播可能先于构造末尾调用。
    if (m_featureTourState)
    {
        return;
    }
    m_featureTourState = std::make_shared<MainWindowFeatureTourState>();
    const std::weak_ptr<MainWindowFeatureTourState> weakState = m_featureTourState;
    MainWindowFeatureTourState& state = *m_featureTourState;
    state.clock.start();

    // 只在引导初始化时登记一次。紧跟“新手引导”，重播列表时不改首次引导设置。
    if (m_optionsMenu != nullptr)
    {
        const auto actions = m_optionsMenu->actions();
        QAction* const firstRunAction = m_optionsMenu->findChild<QAction*>(QStringLiteral("ksMenuFeatureTourAction"));
        const qsizetype index = actions.indexOf(firstRunAction);
        QAction* const before = index >= 0 && index + 1 < actions.size() ? actions.at(index + 1) : nullptr;
        auto* const listTourAction = new QAction(m_optionsMenu);
        listTourAction->setObjectName(QStringLiteral("ksMenuListPageTourAction"));
        ks::i18n::LanguageManager::instance().bindText(listTourAction,
            QStringLiteral("menu.list_page_tour"), QStringLiteral("列表页引导"));
        m_optionsMenu->insertAction(before, listTourAction);
        connect(listTourAction, &QAction::triggered, this, [this]() {
            QTimer::singleShot(0, this, &MainWindow::replayListPageTour);
        });
    }

    // ---- 首次运行引导对象：主窗口为宿主，组件自动避开自绘标题栏；救援实例不写进度 ----
    const bool rescueDesktop = qApp != nullptr && qApp->property("ksword_rescue_desktop").toBool();
    auto* const firstRunTour = new ks::ui::SpotlightTour(this, tour::FirstRunTourId());
    firstRunTour->setGuideVersion(rescueDesktop ? 0 : tour::kFirstRunTourVersion);
    configureFirstRunTourSteps(firstRunTour);
    state.firstRunTour = firstRunTour;

    // ---- 结束处理：记录冷却与跳过标记，切回原页签，写结束日志 ----
    connect(firstRunTour, &ks::ui::SpotlightTour::finished, this,
        [this, weakState, firstRunTour](const ks::ui::SpotlightOutcome outcome)
        {
            const std::shared_ptr<MainWindowFeatureTourState> lockedState = weakState.lock();
            if (!lockedState)
            {
                return;
            }
            lockedState->firstRunFinishedSignalled = true;
            lockedState->lastTourFinishedMs = lockedState->clock.elapsed();
            if (outcome == ks::ui::SpotlightOutcome::Skipped)
            {
                // 跳过：本次运行内不再自动弹出列表页小引导。
                lockedState->firstRunSkippedThisSession = true;
                lockedState->firstRunCompletedThisSession = false;
            }
            else if (outcome == ks::ui::SpotlightOutcome::Completed)
            {
                // 走完：清除跳过标记并记下“已走完”（列表页小引导只在走完后自动弹出）；
                // 若是菜单重播，允许下次打开列表页时再看一次小引导。
                lockedState->firstRunSkippedThisSession = false;
                lockedState->firstRunCompletedThisSession = true;
                if (lockedState->firstRunReplay)
                {
                    lockedState->listPageReplayArmed = true;
                }
            }
            restoreDockAfterFeatureTour();

            // 结束日志与开始日志共用同一事件，便于按事件追踪一次引导。
            if (!lockedState->firstRunLogEvent)
            {
                lockedState->firstRunLogEvent = std::make_shared<kLogEvent>();
            }
            info << *lockedState->firstRunLogEvent
                << QStringLiteral("[MainWindow][Tour] finish tour=%1 outcome=%2")
                    .arg(tour::FirstRunTourId(), tour::OutcomeLogText(outcome)).toStdString()
                << eol;
            const QString saveError = firstRunTour->lastSaveError(); // 进度保存失败的错误码文本。
            if (!saveError.isEmpty())
            {
                warn << *lockedState->firstRunLogEvent
                    << QStringLiteral("[MainWindow][Tour] save failed tour=%1 error=%2")
                        .arg(tour::FirstRunTourId(), saveError).toStdString()
                    << eol;
            }

            // 引导显示期间到期的自动检查直接返回、不会自己重排（如菜单重看时仍待打开的无鼠标教程）：
            // 走完或跳过后重排一次并清零忙碌重试，不必等下一次窗口激活；两段都不用做时立即返回。
            // 中止不重排：退出流程中止时不该再排，没有可展示步骤的中止不登记“本次已展示”，重排会反复开始又中止。
            if (outcome != ks::ui::SpotlightOutcome::Aborted && !m_shutdownWaiting && !m_shutdownCleanupReady)
            {
                lockedState->busyRetries = 0;
                scheduleFirstRunTourAutoStart(tour::kActivateAutoStartDelayMs);
            }
        });

    // ---- 两种引导不叠加：任一聚光灯引导显示时不打开无鼠标教程（F1、模式内首次提示、欢迎页按钮都拦住） ----
    // 救援实例同样需要：这一步只防叠加，不写任何设置。
    if (m_mouselessNavigation != nullptr)
    {
        m_mouselessNavigation->setTutorialStartBlocker([this, weakState]() -> bool
            {
                return !weakState.expired() && isAnyFeatureTourRunning();
            });
    }

    // ---- 自动弹出与列表页检测只在普通实例安装；救援实例只保留菜单重播 ----
    if (rescueDesktop)
    {
        return;
    }

    // ---- 自动弹出资格：只给真正首次使用的新用户，老用户只从“选项 › 新手引导”重看 ----
    // 首次使用期间重启（如以管理员身份重启）后布局文件与侧栏设置已经写入，判定不再成立，
    // 因此把资格登记进设置；引导走完或跳过时由 GuideProgress::record 清除，中途关闭则下次启动继续提示。
    if (m_featureFirstRunSession
        && ks::ui::GuideProgress::shouldAutoStart(tour::FirstRunTourId(), tour::kFirstRunTourVersion))
    {
        const bool eligibleSaved = ks::ui::GuideProgress::markAutoStartEligible(
            tour::FirstRunTourId(), tour::kFirstRunTourVersion); // 资格是否已写入设置。
        if (!eligibleSaved)
        {
            // 登记失败（注册表不可写）：本次运行仍按内存判定自动弹出，只是重启后不再保留。
            kLogEvent eligibleEvent;
            warn << eligibleEvent
                << QStringLiteral("[MainWindow][Tour] eligibility not saved tour=%1")
                    .arg(tour::FirstRunTourId()).toStdString()
                << eol;
        }
    }
    state.firstRunAutoStartEligible = m_featureFirstRunSession
        || ks::ui::GuideProgress::isAutoStartEligible(tour::FirstRunTourId());

    // ---- 链式第一段（无鼠标教程）的资格：与整体引导同一判定，走完过旧版教程的用户直接跳到整体引导 ----
    // mouselessTutorialDone：控制器不存在或已走完旧版教程，这一步都不用安排。
    const bool mouselessTutorialDone = m_mouselessNavigation == nullptr
        || m_mouselessNavigation->hasCompletedTutorial();
    if (m_featureFirstRunSession
        && !mouselessTutorialDone
        && ks::ui::GuideProgress::shouldAutoStart(tour::MouselessTourId(), tour::kMouselessTourVersion))
    {
        const bool mouselessEligibleSaved = ks::ui::GuideProgress::markAutoStartEligible(
            tour::MouselessTourId(), tour::kMouselessTourVersion); // 资格是否已写入设置。
        if (!mouselessEligibleSaved)
        {
            // 登记失败：本次运行仍按内存判定自动打开，只是重启后不再保留。
            kLogEvent mouselessEligibleEvent;
            warn << mouselessEligibleEvent
                << QStringLiteral("[MainWindow][Tour] eligibility not saved tour=%1")
                    .arg(tour::MouselessTourId()).toStdString()
                << eol;
        }
    }
    state.mouselessAutoStartEligible = m_featureFirstRunSession
        || ks::ui::GuideProgress::isAutoStartEligible(tour::MouselessTourId());
    // 启动时先定论一次：走完过旧版教程或没有资格的用户在这里记为已定论，之后不再读设置。
    // 此后完成标记只会由本次运行内的教程写入，那条路径由下面的结束回调处理。
    tour::MouselessAutoStartPending(state, mouselessTutorialDone);

    // ---- 无鼠标教程关闭：属于链式第一段时记录进度，走完或跳过后接着放整体引导 ----
    // 回调只在普通实例注册；控制器析构时先清空回调，主窗口析构期间不会触发调度。
    if (m_mouselessNavigation != nullptr)
    {
        m_mouselessNavigation->setTutorialFinishedHandler(
            [this, weakState](const ks::ui::SpotlightOutcome outcome, const ks::ui::MouselessTutorialOrigin origin)
            {
                const std::shared_ptr<MainWindowFeatureTourState> lockedState = weakState.lock();
                if (!lockedState)
                {
                    return;
                }
                // 任一教程关闭都记下时刻：列表页小引导据此冷却，不会紧接着弹出。
                lockedState->lastTourFinishedMs = lockedState->clock.elapsed();
                // shuttingDown：协调退出等待期间窗口仍可操作，教程照样能点“稍后再学”；
                // 这时照常记录用户的选择（以管理员重启的新实例和下次启动都不再弹出），只是不再排下一段引导。
                const bool shuttingDown = m_shutdownWaiting || m_shutdownCleanupReady;

                // 链式第一段：首次自动打开；这一步仍待完成期间手动打开（F1、欢迎页按钮）；
                // 或这一步被中止、进度还没写入时手动打开（用户之后的选择照样记录）。
                // 完成标记可能刚由本次教程写入，这里不再拿它判定；走完过旧版教程的用户已在启动时定论。
                const bool chainStep = origin == ks::ui::MouselessTutorialOrigin::FirstRunAuto
                    || tour::MouselessAutoStartPending(*lockedState, false)
                    || lockedState->mouselessRecordPending;
                if (chainStep)
                {
                    // 结束日志与开始日志共用同一事件，便于按事件追踪这一段。
                    if (!lockedState->mouselessLogEvent)
                    {
                        lockedState->mouselessLogEvent = std::make_shared<kLogEvent>();
                    }
                    info << *lockedState->mouselessLogEvent
                        << QStringLiteral("[MainWindow][Tour] finish tour=%1 outcome=%2")
                            .arg(tour::MouselessTourId(), tour::OutcomeLogText(outcome)).toStdString()
                        << eol;

                    // 中止（“选项 › 新手引导”让位）：不写进度，资格保留；本次运行不再自动打开，
                    // 之后手动打开的教程走完或“稍后再学”时补写进度。
                    if (outcome == ks::ui::SpotlightOutcome::Aborted)
                    {
                        lockedState->mouselessAutoStartSettled = true;
                        lockedState->mouselessRecordPending = true;
                        return;
                    }

                    // 走完或“稍后再学”：写入 Guides/mouseless 并清除资格；写入失败时会话标记已登记，本次不会再弹。
                    QString saveError; // saveError：进度保存失败的错误码文本。
                    if (!ks::ui::GuideProgress::record(
                            tour::MouselessTourId(), tour::kMouselessTourVersion, outcome, &saveError))
                    {
                        warn << *lockedState->mouselessLogEvent
                            << QStringLiteral("[MainWindow][Tour] save failed tour=%1 error=%2")
                                .arg(tour::MouselessTourId(), saveError).toStdString()
                            << eol;
                    }
                    lockedState->mouselessAutoStartSettled = true;
                    lockedState->mouselessRecordPending = false;
                }
                else if (outcome == ks::ui::SpotlightOutcome::Aborted)
                {
                    // 这一步定论之后手动打开的教程被中止（菜单重看整体引导）：不写进度，整体引导结束后会自行重排检查。
                    return;
                }

                // 接着放整体引导：清零忙碌重试，下一次检查跳过“输入框有字”（教程第 2、3 步会练习打字），
                // 并丢弃教程期间排队的较晚重试，约 0.8 秒后检查。
                // 定论之后手动打开的教程关闭时同样重排：教程开着期间的忙碌重试可能已经用完。退出流程中不排。
                if (shuttingDown || !tour::FirstRunAutoStartPending(*lockedState))
                {
                    return;
                }
                lockedState->busyRetries = 0;
                lockedState->chainHandoffIgnoreTyping = true;
                if (!lockedState->autoStartTimer.isNull())
                {
                    lockedState->autoStartTimer->stop();
                }
                scheduleFirstRunTourAutoStart(tour::kTourChainHandoffDelayMs);
            });
    }

    // 自动弹出检查定时器：单次触发，多次请求合并为一次。
    auto* const autoStartTimer = new QTimer(this);
    autoStartTimer->setSingleShot(true);
    connect(autoStartTimer, &QTimer::timeout, this, [this, weakState]()
        {
            if (!weakState.expired())
            {
                maybeAutoStartFirstRunTour();
            }
        });
    state.autoStartTimer = autoStartTimer;

    // 列表页检查定时器：同样单次触发，每次新请求重新计时。
    auto* const listCheckTimer = new QTimer(this);
    listCheckTimer->setSingleShot(true);
    connect(listCheckTimer, &QTimer::timeout, this, [this, weakState]()
        {
            if (!weakState.expired())
            {
                maybeStartListPageTour();
            }
        });
    state.listCheckTimer = listCheckTimer;

    // ---- 事件中继：主窗口首次显示/每次激活触发自动弹出检查，筛选标签显示触发列表页检查 ----
    auto* const relay = new FeatureTourEventRelay(this, [this, weakState](QObject* watched, const QEvent::Type type)
        {
            const std::shared_ptr<MainWindowFeatureTourState> lockedState = weakState.lock();
            if (!lockedState)
            {
                return;
            }
            if (watched == this)
            {
                // 主窗口首次显示：多等一会儿，让启动期的提示框先出现。
                if (type == QEvent::Show && !lockedState->firstShowSeen)
                {
                    lockedState->firstShowSeen = true;
                    scheduleFirstRunTourAutoStart(tour::kFirstShowAutoStartDelayMs);
                    return;
                }
                // 每次激活（含关闭模态框后回到主窗口）都重试两种引导。
                if (type == QEvent::WindowActivate)
                {
                    scheduleFirstRunTourAutoStart(tour::kActivateAutoStartDelayMs);
                    scheduleListPageTourCheck(tour::kListPageCheckDelayMs);
                }
                return;
            }
            // 其他被观察对象只有列表页筛选标签：它显示说明用户打开了列表页（含 Dock 内部切页）。
            if (type == QEvent::Show)
            {
                scheduleListPageTourCheck(tour::kListPageCheckDelayMs);
            }
        });
    state.eventRelay = relay;
    installEventFilter(relay);

    // ---- 三个列表页 Dock：页签变为可见时检查一次（Dock 对象已创建，内容可能仍是惰性占位） ----
    for (ads::CDockWidget* const dock : {m_dockProcess, m_dockStartup, m_dockDriver})
    {
        if (dock == nullptr)
        {
            continue;
        }
        connect(dock, &ads::CDockWidget::visibilityChanged, this, [this, weakState](const bool visible)
            {
                if (visible && !weakState.expired())
                {
                    scheduleListPageTourCheck(tour::kListPageCheckDelayMs);
                }
            });
    }

    // ---- 功能目录收起时再检查一次：新用户首次展开的浮层开着时引导让位，用户收起浮层后接着开始 ----
    // 不需要自动弹出时 scheduleFirstRunTourAutoStart 立即返回，不起定时器。
    if (m_featureNavigator != nullptr)
    {
        connect(m_featureNavigator, &ks::ui::FeatureNavigator::expandedChanged, this,
            [this, weakState](const bool expanded)
            {
                if (!expanded && !weakState.expired())
                {
                    scheduleFirstRunTourAutoStart(tour::kActivateAutoStartDelayMs);
                }
            });
    }
}

void MainWindow::configureFirstRunTourSteps(ks::ui::SpotlightTour* const firstRunTour)
{
    // 输入：首次运行引导对象；处理：组装 9 类步骤；返回：无。
    // 所有目标定位函数只读控件状态（findChild 结果带缓存），不会创建惰性 Dock。
    if (firstRunTour == nullptr)
    {
        return;
    }
    const std::weak_ptr<MainWindowFeatureTourState> weakState = m_featureTourState;

    // findHomeWidget：按 objectName 在欢迎页内查找首页控件；结果缓存为 QPointer，控件销毁后重新查找。
    const auto findHomeWidget = [this, weakState](const QString& objectName) -> QWidget*
    {
        const std::shared_ptr<MainWindowFeatureTourState> lockedState = weakState.lock();
        if (!lockedState || m_welcomeWidget == nullptr)
        {
            return nullptr;
        }
        QPointer<QWidget>& cached = lockedState->widgetCache[objectName];
        if (cached.isNull())
        {
            cached = m_welcomeWidget->findChild<QWidget*>(objectName);
        }
        return cached.data();
    };

    // prepareHome：首页步骤的准备动作——欢迎页不在前时切过去（引导结束后切回）。
    const auto prepareHome = [this, weakState]()
    {
        if (!weakState.expired())
        {
            prepareWelcomeDockForFeatureTour();
        }
    };

    QVector<ks::ui::SpotlightStep> steps; // 按展示顺序排列的步骤。

    // ---- 1. 欢迎：居中气泡，开头就说明随时可以跳过 ----
    ks::ui::SpotlightStep welcomeStep;
    welcomeStep.id = QStringLiteral("first_run_welcome");
    welcomeStep.titleSource = QStringLiteral("欢迎使用 KSword");
    welcomeStep.bodySource = QStringLiteral("用一分钟认识主要入口，可随时按 Esc 或点“跳过”。");
    steps.append(welcomeStep);

    // ---- 2. 功能目录侧栏：展开的面板与图标栏各写一条说明，运行时只会命中其中一条 ----
    ks::ui::SpotlightStep navigatorPanelStep;
    navigatorPanelStep.id = QStringLiteral("first_run_navigator_panel");
    navigatorPanelStep.target = [this]() -> QWidget*
    {
        if (m_featureNavigator == nullptr || m_featureNavigator->width() < kNavigatorPanelMinWidth)
        {
            return nullptr;
        }
        return m_featureNavigator;
    };
    navigatorPanelStep.titleSource = QStringLiteral("功能目录");
    navigatorPanelStep.bodySource = QStringLiteral("按用途分组列出全部功能，悬停条目可看说明。");
    steps.append(navigatorPanelStep);

    ks::ui::SpotlightStep navigatorRailStep;
    navigatorRailStep.id = QStringLiteral("first_run_navigator_rail");
    navigatorRailStep.target = [this]() -> QWidget*
    {
        if (m_featureNavigator == nullptr || m_featureNavigator->width() >= kNavigatorPanelMinWidth)
        {
            return nullptr;
        }
        return m_featureNavigator;
    };
    navigatorRailStep.titleSource = QStringLiteral("功能目录");
    navigatorRailStep.bodySource = QStringLiteral("左侧图标按用途分组，点任一图标展开功能目录。");
    steps.append(navigatorRailStep);

    // ---- 3. 标题栏“功能目录”入口与快捷键 ----
    ks::ui::SpotlightStep catalogButtonStep;
    catalogButtonStep.id = QStringLiteral("first_run_catalog_button");
    catalogButtonStep.target = [this]() -> QWidget*
    {
        return m_featureCatalogButton;
    };
    catalogButtonStep.titleSource = QStringLiteral("展开目录");
    // 快捷键可在快捷键管理里改绑，这里写明是默认绑定；按钮悬停提示显示当前绑定。
    catalogButtonStep.bodySource = QStringLiteral("点这里展开或收起功能目录，默认快捷键 Ctrl+K。");
    steps.append(catalogButtonStep);

    // ---- 4. 全局搜索框（含左侧模式按钮） ----
    ks::ui::SpotlightStep searchStep;
    searchStep.id = QStringLiteral("first_run_global_search");
    searchStep.target = [this]() -> QWidget*
    {
        return m_customTitleBar != nullptr ? m_customTitleBar->titleInputAnchorWidget() : nullptr;
    };
    searchStep.titleSource = QStringLiteral("全局搜索");
    searchStep.bodySource = QStringLiteral("搜索页面、按钮和表格内容；左侧按钮可切到 CMD 模式。");
    steps.append(searchStep);

    // ---- 5. 首页体检：“重新检查”与“深度体检”两个按钮合成一个光圈 ----
    ks::ui::SpotlightStep homeCheckStep;
    homeCheckStep.id = QStringLiteral("first_run_home_check");
    homeCheckStep.prepare = prepareHome;
    homeCheckStep.target = [findHomeWidget]() -> QWidget*
    {
        QWidget* const rerunButton = findHomeWidget(QStringLiteral("ksHomeHealthRerunButton"));
        QWidget* const deepButton = findHomeWidget(QStringLiteral("ksHomeHealthDeepButton"));
        const bool rerunVisible = rerunButton != nullptr && rerunButton->isVisible();
        const bool deepVisible = deepButton != nullptr && deepButton->isVisible();
        // 两个都可见：取共同祖先作为目标，光圈由 rect 收紧到两个按钮的并集。
        if (rerunVisible && deepVisible)
        {
            QWidget* const ancestor = lowestCommonAncestor(rerunButton, deepButton);
            return ancestor != nullptr ? ancestor : rerunButton;
        }
        if (rerunVisible)
        {
            return rerunButton;
        }
        return deepVisible ? deepButton : nullptr;
    };
    homeCheckStep.rect = [findHomeWidget](QWidget* host) -> QRect
    {
        // 只合并可见按钮的矩形；QRect 与空矩形求并集时返回另一方。
        QRect area;
        for (const QString& objectName : {
                 QStringLiteral("ksHomeHealthRerunButton"),
                 QStringLiteral("ksHomeHealthDeepButton")})
        {
            area = area.united(widgetRectInHost(host, findHomeWidget(objectName)));
        }
        return area;
    };
    homeCheckStep.titleSource = QStringLiteral("首页体检");
    homeCheckStep.bodySource = QStringLiteral("首页打开时自动检查一次；可重新检查，或用驱动做深度体检。");
    steps.append(homeCheckStep);

    // ---- 6. 首页检查行（第一行：进程签名） ----
    ks::ui::SpotlightStep checkRowStep;
    checkRowStep.id = QStringLiteral("first_run_home_row");
    checkRowStep.prepare = prepareHome;
    checkRowStep.target = [findHomeWidget]() -> QWidget*
    {
        return findHomeWidget(QStringLiteral("ksHomeCheckRowProcess"));
    };
    checkRowStep.titleSource = QStringLiteral("检查结果");
    // 点开后落在哪个筛选取决于这一行的结果（签名不可信、无签名、需关注或全部），
    // 文案只说“按这一行的结果筛选”，不承诺条数相等（“全部”含首页不统计的进程，内核行的目标页没有筛选）。
    checkRowStep.bodySource = QStringLiteral("每行一类结论，点开进入对应列表，并按这一行的结果筛选。");
    steps.append(checkRowStep);

    // ---- 7. 权限与驱动状态（欢迎页所在 Dock 区标题栏右侧；被设置隐藏或浮动时自动跳过） ----
    ks::ui::SpotlightStep privilegeStep;
    privilegeStep.id = QStringLiteral("first_run_privilege_row");
    privilegeStep.target = [this]() -> QWidget*
    {
        return m_privilegeButtonContainer;
    };
    privilegeStep.titleSource = QStringLiteral("权限与驱动");
    privilegeStep.bodySource = QStringLiteral("这里显示当前权限；点 Admin 以管理员重启，点 R0 启停驱动。");
    steps.append(privilegeStep);

    // ---- 8. 顶部功能页签（欢迎页所在 Dock 区的标签栏） ----
    ks::ui::SpotlightStep dockTabStep;
    dockTabStep.id = QStringLiteral("first_run_dock_tabs");
    dockTabStep.target = [this]() -> QWidget*
    {
        if (m_dockWelcome == nullptr)
        {
            return nullptr;
        }
        ads::CDockAreaWidget* const area = m_dockWelcome->dockAreaWidget();
        if (area == nullptr || area->titleBar() == nullptr)
        {
            return nullptr;
        }
        return area->titleBar()->tabBar();
    };
    dockTabStep.padding = 2;
    dockTabStep.titleSource = QStringLiteral("功能页签");
    dockTabStep.bodySource = QStringLiteral("顶部标签切换主功能，可拖动排列或拖出为独立窗口。");
    steps.append(dockTabStep);

    // ---- 9. 结束：指向“选项”菜单，告诉用户在哪里重看 ----
    ks::ui::SpotlightStep replayStep;
    replayStep.id = QStringLiteral("first_run_replay");
    replayStep.target = [this]() -> QWidget*
    {
        return m_optionsMenuButton;
    };
    replayStep.titleSource = QStringLiteral("随时重看");
    replayStep.bodySource = QStringLiteral("以后可在“选项 › 新手引导”重新查看。");
    steps.append(replayStep);

    firstRunTour->setSteps(steps);
}

void MainWindow::scheduleFirstRunTourAutoStart(const int delayMilliseconds)
{
    // 输入：延迟毫秒数；处理：两段都不用自动开始则不排队，否则按“较晚的时刻”合并到单次定时器；返回：无。
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state || state->autoStartTimer.isNull())
    {
        return;
    }
    // 无鼠标一段与整体引导都已看过（或本次运行已展示）时直接返回，常态下每次激活都不起定时器，也不再读设置。
    if (!mouselessStepPending(*state, m_mouselessNavigation) && !tour::FirstRunAutoStartPending(*state))
    {
        return;
    }
    QTimer* const timer = state->autoStartTimer.data();
    const int remaining = timer->isActive() ? qMax(0, timer->remainingTime()) : 0; // 已排队请求的剩余时间。
    timer->start(qMax(remaining, delayMilliseconds));
}

void MainWindow::maybeAutoStartFirstRunTour()
{
    // 输入：无；处理：先看无鼠标一段还要不要做，再看整体引导，逐项检查自动弹出条件，全部满足才开始；返回：无。
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state || state->firstRunTour.isNull() || m_shutdownWaiting || m_shutdownCleanupReady)
    {
        return;
    }
    // ignoreTypingOnce：本次是否为教程交接后的第一次检查。标记只用这一次，先取出并清回，
    // 下面任一步提前返回（未激活、已有引导在显示等）也不会把它留给很久以后的检查。
    const bool ignoreTypingOnce = state->chainHandoffIgnoreTyping;
    state->chainHandoffIgnoreTyping = false;
    // 1) 两段都已看过、步骤版本未变或本次已展示：不再弹出。
    const bool mouselessPending = mouselessStepPending(*state, m_mouselessNavigation); // 链式第一段是否还要做。
    if (!mouselessPending && !tour::FirstRunAutoStartPending(*state))
    {
        return;
    }
    // 2) 已有引导在显示：不叠加。首次运行引导走完或跳过时会自己重排检查；列表页小引导的结束处理不会，
    //    这里挂一次性连接，它结束后再排一次检查，仍待打开的一段不必等下一次窗口激活（重复挂上的检查会合并）。
    if (isAnyFeatureTourRunning())
    {
        if (!state->listPageTour.isNull() && state->listPageTour->isRunning())
        {
            // weakState：一次性连接只捕获弱引用，主窗口析构进入成员销毁阶段后回调自动变成空操作。
            const std::weak_ptr<MainWindowFeatureTourState> weakState = state;
            connect(state->listPageTour.data(), &ks::ui::SpotlightTour::finished, this,
                [this, weakState](const ks::ui::SpotlightOutcome)
                {
                    const std::shared_ptr<MainWindowFeatureTourState> lockedState = weakState.lock();
                    if (!lockedState || m_shutdownWaiting || m_shutdownCleanupReady)
                    {
                        return;
                    }
                    lockedState->busyRetries = 0;
                    scheduleFirstRunTourAutoStart(tour::kActivateAutoStartDelayMs);
                },
                Qt::SingleShotConnection);
        }
        return;
    }
    // 3) 此刻不安全（未激活、最小化、有模态框或弹出菜单、救援桌面）：等下一次窗口激活。
    if (!ks::ui::IsGuideAutoStartSafe(this))
    {
        return;
    }
    // 4) 键盘引导面板开着，或用户正在输入/拖动：有限次数延后重试，下一次激活也会再试。
    //    从教程交接过来的第一次检查跳过“输入框有字”：只在这次忙碌判断期间放回标记，判断后立即清回。
    state->chainHandoffIgnoreTyping = ignoreTypingOnce;
    const bool blocked = isFeatureTourAutoStartBlocked(); // 用户此刻是否正忙。
    state->chainHandoffIgnoreTyping = false;
    if (blocked)
    {
        if (state->busyRetries < tour::kMaxBusyRetries)
        {
            ++state->busyRetries;
            scheduleFirstRunTourAutoStart(tour::kBusyRetryDelayMs);
        }
        return;
    }
    state->busyRetries = 0;

    // 5) 链式第一段：收起临时面板后以“首次自动”打开无鼠标教程；打开失败（如刚弹出模态框）就等下一次触发。
    if (mouselessPending)
    {
        dismissTransientPanelsForFeatureTour();
        // followUpPending：收起教程后是否还会接着放整体引导（例如整体引导已从菜单重看并走完时为假），
        // 教程状态行据此决定是否写“接着介绍主要入口”。
        const bool followUpPending = tour::FirstRunAutoStartPending(*state);
        if (m_mouselessNavigation != nullptr
            && m_mouselessNavigation->showTutorial(ks::ui::MouselessTutorialOrigin::FirstRunAuto, followUpPending))
        {
            // 登记本次已展示：这一段本次运行内不再自动打开，结束回调按“首次自动”来源记录进度。
            ks::ui::GuideProgress::markShownThisSession(tour::MouselessTourId());
            state->mouselessLogEvent = std::make_shared<kLogEvent>();
            info << *state->mouselessLogEvent
                << QStringLiteral("[MainWindow][Tour] start tour=%1 replay=%2")
                    .arg(tour::MouselessTourId(), QStringLiteral("false")).toStdString()
                << eol;
        }
        return;
    }
    startFirstRunTour(false);
}

void MainWindow::startFirstRunTour(const bool replay)
{
    // 输入：replay 表示是否来自菜单重播；处理：收起临时面板、记下页签状态后开始引导；返回：无。
    if (m_shutdownWaiting || m_shutdownCleanupReady)
    {
        return;
    }
    if (!m_featureTourState)
    {
        initFeatureTours();
    }
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state || state->firstRunTour.isNull() || state->firstRunTour->isRunning())
    {
        return;
    }

    // 列表页小引导正在显示：自动弹出时让位，菜单重播时中止它（中止不写进度）。
    if (!state->listPageTour.isNull() && state->listPageTour->isRunning())
    {
        if (!replay)
        {
            return;
        }
        state->listPageTour->abort();
    }

    // 菜单重播时无鼠标教程开着：先按中止关掉它（不写完成标记，本次不再自动打开），两者不叠加，也不会点了没反应。
    // 自动路径不用处理：调度器已经保证教程不在显示。
    if (replay && m_mouselessNavigation != nullptr && m_mouselessNavigation->isTutorialOpen())
    {
        m_mouselessNavigation->abortTutorial();
    }

    // 收起搜索结果、CMD 选项与功能目录浮层，避免它们压在光圈上或抢走焦点。
    dismissTransientPanelsForFeatureTour();

    // 重置本次运行的页签记录与结束标记，开始日志事件贯穿到结束；交接标记只对自动检查有效，这里一并清回。
    state->chainHandoffIgnoreTyping = false;
    state->returnDock.clear();
    state->welcomeSwitchedForTour = false;
    state->firstRunReplay = replay;
    state->firstRunFinishedSignalled = false;
    state->firstRunLogEvent = std::make_shared<kLogEvent>();
    info << *state->firstRunLogEvent
        << QStringLiteral("[MainWindow][Tour] start tour=%1 replay=%2")
            .arg(tour::FirstRunTourId(), replay ? QStringLiteral("true") : QStringLiteral("false")).toStdString()
        << eol;

    // start 返回 false 有两种情况：前置条件不满足（不发 finished），或没有可展示步骤（已发 Aborted）。
    const bool started = state->firstRunTour->start();
    if (!started && !state->firstRunFinishedSignalled)
    {
        restoreDockAfterFeatureTour();
        warn << *state->firstRunLogEvent
            << QStringLiteral("[MainWindow][Tour] not started tour=%1 replay=%2")
                .arg(tour::FirstRunTourId(), replay ? QStringLiteral("true") : QStringLiteral("false")).toStdString()
            << eol;
    }
}

void MainWindow::prepareWelcomeDockForFeatureTour()
{
    // 输入：无；处理：欢迎页不在前且停靠在主窗口内时切过去，首次切换时记下原页签；返回：无。
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state || m_dockWelcome == nullptr || m_dockWelcome->isClosed())
    {
        return;
    }
    // 欢迎页已在前，或位于浮动窗口（引导覆盖不到，相关步骤会被自动跳过）：不切换。
    if (m_dockWelcome->isCurrentTab() || m_dockWelcome->window() != window())
    {
        return;
    }
    // 只在本次引导第一次切换时记下原页签，后续首页步骤重复调用不覆盖。
    if (!state->welcomeSwitchedForTour)
    {
        ads::CDockAreaWidget* const area = m_dockWelcome->dockAreaWidget();
        state->returnDock = area != nullptr ? area->currentDockWidget() : nullptr;
        state->welcomeSwitchedForTour = true;
    }
    // 只在同一 Dock 区内切换当前页签：欢迎页内容在构造期已创建，不经过惰性挂载流程，
    // 也不改变任何 Dock 的位置或浮动状态。
    m_dockWelcome->setAsCurrentTab();
}

void MainWindow::restoreDockAfterFeatureTour()
{
    // 输入：无；处理：只在本次引导确实切换过页签时切回原页签；返回：无。
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state)
    {
        return;
    }
    const QPointer<ads::CDockWidget> returnDock = state->returnDock; // 开始前的当前页签。
    const bool switched = state->welcomeSwitchedForTour;              // 本次是否切换过。
    state->returnDock.clear();
    state->welcomeSwitchedForTour = false;
    if (!switched || returnDock.isNull() || returnDock == m_dockWelcome || returnDock->isClosed())
    {
        return;
    }
    // 只切回同一 Dock 区里原来的当前页签：它在引导前就是当前页，页签可见后的内容挂载沿用原有流程，
    // 这里不额外创建任何惰性内容。
    returnDock->setAsCurrentTab();
}

void MainWindow::dismissTransientPanelsForFeatureTour()
{
    // 输入：无；处理：收起标题栏搜索结果、CMD 选项弹层与功能目录浮层；返回：无。
    // 侧栏正在过渡时先直接跳到终态：关闭动画期间浮层仍可见，按可见性收起会把它反向重新打开。
    if (m_featureNavigator != nullptr)
    {
        m_featureNavigator->finishTransitionNow();
    }
    if (m_globalUiSearchController != nullptr)
    {
        m_globalUiSearchController->dismissPopup();
    }
    if (m_commandExecutionPopup != nullptr)
    {
        m_commandExecutionPopup->dismissPopup();
    }
    // 浮层打开时 toggleExpanded 只收起浮层并归还焦点，不改变固定偏好。
    const QWidget* const overlay = featureNavigatorOverlay(m_mainWorkspaceRow);
    if (m_featureNavigator != nullptr && overlay != nullptr && overlay->isVisible())
    {
        m_featureNavigator->toggleExpanded();
    }
    // 尚未执行的首次展开一并取消，避免引导开始后浮层再盖上来（如从菜单开始引导）。
    if (m_featureNavigator != nullptr)
    {
        m_featureNavigator->cancelFirstRunReveal();
    }
}

bool MainWindow::isFeatureTourAutoStartBlocked() const
{
    // 输入：无；处理：检查键盘引导、首次展开、侧栏过渡、鼠标按住、正在输入与浮层六种“用户正忙”的迹象；返回：忙时 true。
    if (m_mouselessNavigation != nullptr && m_mouselessNavigation->isTutorialOpen())
    {
        return true;
    }
    // 功能目录的首次展开还没执行：先让新用户看到目录，引导随后再开始。
    if (m_featureNavigator != nullptr && m_featureNavigator->isFirstRunRevealPending())
    {
        return true;
    }
    // 侧栏正在展开或收起：此时取到的宽度与浮层可见性都不是终态，等过渡结束再开始。
    if (m_featureNavigator != nullptr && m_featureNavigator->isTransitionRunning())
    {
        return true;
    }
    // 按住鼠标：可能正在拖动 Dock、调宽侧栏或框选表格。
    if (QApplication::mouseButtons() != Qt::NoButton)
    {
        return true;
    }
    // 焦点在有内容的输入框里：可能正在搜索或筛选。
    // 刚从无鼠标教程交接过来的那一次检查跳过这一项：教程第 2、3 步会让用户在输入框里练习打字。
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState; // 引导运行状态（可能为空）。
    const bool ignoreTyping = state && state->chainHandoffIgnoreTyping;          // 本次是否跳过“正在输入”。
    const QLineEdit* const focusedEdit = qobject_cast<const QLineEdit*>(QApplication::focusWidget());
    if (!ignoreTyping && focusedEdit != nullptr && !focusedEdit->text().isEmpty())
    {
        return true;
    }
    // CMD 选项弹层或功能目录浮层开着：用户正在操作它们。
    if (m_commandExecutionPopup != nullptr && m_commandExecutionPopup->isPopupVisible())
    {
        return true;
    }
    const QWidget* const overlay = featureNavigatorOverlay(m_mainWorkspaceRow);
    return overlay != nullptr && overlay->isVisible();
}

bool MainWindow::isAnyFeatureTourRunning() const
{
    // 输入：无；返回：首次运行引导或列表页小引导任一正在显示时为 true。
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state)
    {
        return false;
    }
    const bool firstRunRunning = !state->firstRunTour.isNull() && state->firstRunTour->isRunning();
    const bool listPageRunning = !state->listPageTour.isNull() && state->listPageTour->isRunning();
    return firstRunRunning || listPageRunning;
}

void MainWindow::abortFeatureToursForShutdown()
{
    // 输入：无；处理：停止两个检查定时器并中止正在显示的引导；返回：无。
    // 中止会同步发出 finished(Aborted)，首次运行引导随之切回开始前的页签，
    // 之后保存的停靠布局才不会把欢迎页记成当前页签。中止不写入进度，下次启动仍会提示。
    const std::shared_ptr<MainWindowFeatureTourState> state = m_featureTourState;
    if (!state)
    {
        return;
    }
    if (!state->autoStartTimer.isNull())
    {
        state->autoStartTimer->stop();
    }
    if (!state->listCheckTimer.isNull())
    {
        state->listCheckTimer->stop();
    }
    if (!state->firstRunTour.isNull() && state->firstRunTour->isRunning())
    {
        state->firstRunTour->abort();
    }
    if (!state->listPageTour.isNull() && state->listPageTour->isRunning())
    {
        state->listPageTour->abort();
    }
}
