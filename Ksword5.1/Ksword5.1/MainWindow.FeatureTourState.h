#pragma once

// ============================================================
// MainWindow.FeatureTourState.h
// 作用：新手引导（聚光灯导览）在主窗口侧的运行状态与常量。
// - 首次使用的链式顺序：无鼠标教程（tourId "mouseless"）→ 整体引导（"firstRun"）→ 列表页小引导（"listPages"）；
// - 只由 MainWindow.FirstRunTour.cpp 与 MainWindow.ListPageTour.cpp 包含，不对其他模块公开；
// - MainWindow.h 只前置声明 MainWindowFeatureTourState 并以 std::shared_ptr 持有，
//   主窗口头文件因此不必引入引导组件；
// - 所有异步回调（定时器、事件中继、Dock 信号、引导结束信号）都捕获 std::weak_ptr，
//   主窗口析构进入成员销毁阶段后 weak_ptr 失效，回调自动变成空操作。
// ============================================================

#include "Framework.h"
#include "UI/SpotlightTour.h"
#include "include/ads/DockWidget.h"

#include <QElapsedTimer>
#include <QHash>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QTimer>
#include <QWidget>

#include <memory>

namespace ks::main_window_tour
{
    // kFirstRunTourVersion：首次运行引导的步骤版本，步骤内容变化时递增。
    // 自动弹出只面向真正首次使用的新用户（且尚未走完或跳过）；递增版本不会给老用户自动弹出，
    // 老用户从“选项 › 新手引导”重看。
    inline constexpr int kFirstRunTourVersion = 1;

    // kListPageTourVersion：列表页小引导的步骤版本，与首次运行引导分开记录。
    inline constexpr int kListPageTourVersion = 1;

    // kMouselessTourVersion：首次使用链式引导第一段（无鼠标教程）的版本，用 GuideProgress 记录。
    // 只给真正首次使用的新用户自动打开；老用户与救援实例不写这一组键。
    inline constexpr int kMouselessTourVersion = 1;

    // kTourChainHandoffDelayMs：无鼠标教程走完或跳过后，等待多久再检查整体引导。
    inline constexpr int kTourChainHandoffDelayMs = 800;

    // kFirstShowAutoStartDelayMs：主窗口首次显示后等待多久再检查自动弹出（让启动期提示先出现）。
    inline constexpr int kFirstShowAutoStartDelayMs = 2500;

    // kActivateAutoStartDelayMs：窗口重新激活（如关闭模态框）后等待多久再检查自动弹出。
    inline constexpr int kActivateAutoStartDelayMs = 800;

    // kBusyRetryDelayMs / kMaxBusyRetries：用户正在输入或拖动时的重试间隔与次数上限。
    inline constexpr int kBusyRetryDelayMs = 4000;
    inline constexpr int kMaxBusyRetries = 10;

    // kListPageCheckDelayMs：列表页显示后等待多久再检查（等待惰性页面与表格完成首次布局）。
    inline constexpr int kListPageCheckDelayMs = 900;

    // kListPageContentRetryDelayMs / kMaxListPageContentRetries：页面内容仍在创建时的重试间隔与次数上限。
    inline constexpr int kListPageContentRetryDelayMs = 700;
    inline constexpr int kMaxListPageContentRetries = 8;

    // kListPageCooldownMs：任一引导结束后这段时间内不自动开始列表页小引导，
    // 避免首次引导切回原页签时立刻接着弹出第二段引导。
    inline constexpr qint64 kListPageCooldownMs = 3000;

    // FirstRunTourId：首次运行引导的标识（GuideProgress 持久化键的一部分，不能改名）。
    inline QString FirstRunTourId()
    {
        return QStringLiteral("firstRun");
    }

    // ListPageTourId：列表页小引导的标识（GuideProgress 持久化键的一部分，不能改名）。
    inline QString ListPageTourId()
    {
        return QStringLiteral("listPages");
    }

    // MouselessTourId：无鼠标教程一段的标识（GuideProgress 持久化键 Guides/mouseless 的一部分，不能改名）。
    inline QString MouselessTourId()
    {
        return QStringLiteral("mouseless");
    }

    // OutcomeLogText：
    // - 作用：把引导结束方式转成日志用的英文短词；
    // - 调用：写引导结束日志时调用；
    // - 传入 outcome：SpotlightTour::finished 带出的结束方式；
    // - 传出：completed / skipped / aborted。
    inline QString OutcomeLogText(const ks::ui::SpotlightOutcome outcome)
    {
        switch (outcome)
        {
        case ks::ui::SpotlightOutcome::Completed:
            return QStringLiteral("completed");
        case ks::ui::SpotlightOutcome::Skipped:
            return QStringLiteral("skipped");
        case ks::ui::SpotlightOutcome::Aborted:
        default:
            return QStringLiteral("aborted");
        }
    }
}

// MainWindowFeatureTourState：新手引导的全部运行状态（GUI 线程独占访问）。
struct MainWindowFeatureTourState
{
    QPointer<ks::ui::SpotlightTour> firstRunTour;      // firstRunTour：首次运行引导（主窗口子控件，可重复播放）。
    QPointer<ks::ui::SpotlightTour> listPageTour;      // listPageTour：列表页小引导（每次开始前按当前页面重建步骤）。
    QPointer<QObject> eventRelay;                      // eventRelay：观察主窗口显示/激活与筛选标签显示的事件中继。
    QPointer<QTimer> autoStartTimer;                   // autoStartTimer：首次运行引导自动弹出检查的单次定时器。
    QPointer<QTimer> listCheckTimer;                   // listCheckTimer：列表页小引导检查的单次定时器（合并重复请求）。
    QPointer<ads::CDockWidget> returnDock;             // returnDock：首页步骤切到欢迎页前，欢迎页所在区域的当前页签。
    QHash<QString, QPointer<QWidget>> widgetCache;     // widgetCache：按 objectName 缓存的首页目标控件，避免每次布局都全树查找。
    QHash<const void*, QPointer<QWidget>> filterBarCache; // filterBarCache：按筛选标签控件地址登记已装事件中继的标签（值为弱引用，空表示需重新安装）。
    QElapsedTimer clock;                               // clock：状态创建后的单调计时，用于冷却判断。
    std::shared_ptr<kLogEvent> firstRunLogEvent;       // firstRunLogEvent：一次首次运行引导从开始到结束共用的日志事件。
    std::shared_ptr<kLogEvent> listPageLogEvent;       // listPageLogEvent：一次列表页小引导从开始到结束共用的日志事件。
    std::shared_ptr<kLogEvent> mouselessLogEvent;      // mouselessLogEvent：无鼠标教程一段从自动打开到关闭共用的日志事件。
    qint64 lastTourFinishedMs = -1;                    // lastTourFinishedMs：最近一次引导结束时的 clock 读数，-1 表示本次运行尚未结束过。
    int busyRetries = 0;                               // busyRetries：因用户忙碌而推迟自动弹出的已重试次数。
    int listPageContentRetries = 0;                    // listPageContentRetries：等待列表页内容创建的已重试次数。
    bool firstShowSeen = false;                        // firstShowSeen：是否已处理过主窗口首次显示。
    bool welcomeSwitchedForTour = false;               // welcomeSwitchedForTour：本次首次运行引导是否为首页步骤切换过页签。
    bool firstRunReplay = false;                       // firstRunReplay：本次首次运行引导是否来自菜单重播。
    bool firstRunFinishedSignalled = false;            // firstRunFinishedSignalled：本次 start 期间是否已收到 finished 信号。
    bool firstRunSkippedThisSession = false;           // firstRunSkippedThisSession：本次运行内用户是否跳过了首次运行引导。
    bool firstRunCompletedThisSession = false;         // firstRunCompletedThisSession：本次运行内用户是否走完了首次运行引导（进度写入失败时也成立）。
    bool listPageReplayArmed = false;                  // listPageReplayArmed：重播首次引导并走完后，允许下次打开列表页时再看一次小引导。
    // firstRunAutoStartEligible：首次运行引导是否有自动弹出资格；只在 initFeatureTours 里按
    // “真正首次使用（启动时无布局文件且无侧栏设置）或设置里已登记资格”算一次，本次运行内不变。
    bool firstRunAutoStartEligible = false;
    // 自动弹出“已定论”标记：GuideProgress::shouldAutoStart 一旦返回 false，本次运行内不会再变回 true
    // （已记录版本只增不减、本次已展示的标记不会清除），资格同样不变，记下后每次激活或切页都不必再读设置。
    bool firstRunAutoStartSettled = false;             // firstRunAutoStartSettled：首次运行引导本次运行内已无需自动弹出。
    // listPageAutoStartSettled 另在“首次运行引导没有走完且不在显示”时记下：本次运行内只有菜单重播走完才会改变结论，
    // 那条路径由 listPageReplayArmed 单独放行。
    bool listPageAutoStartSettled = false;             // listPageAutoStartSettled：列表页小引导本次运行内已无需自动弹出（重播请求另计）。
    // mouselessAutoStartEligible：无鼠标教程一段是否有自动打开资格；与整体引导同一判定（真正首次使用或设置里已登记），
    // 只在 initFeatureTours 里算一次。
    bool mouselessAutoStartEligible = false;
    // mouselessAutoStartSettled：无鼠标教程一段本次运行内已无需自动打开（已展示、已记录、中止或不符合条件）。
    bool mouselessAutoStartSettled = false;
    // mouselessRecordPending：无鼠标教程一段被中止（“选项 › 新手引导”让位）、进度还没写入；
    // 本次运行内之后手动打开的教程走完或点“稍后再学”时照链式第一段补写进度并清除资格，写入后清回。
    bool mouselessRecordPending = false;
    // chainHandoffIgnoreTyping：刚从无鼠标教程交接过来，下一次自动弹出检查的忙碌判断跳过“输入框有字”这一项；
    // 只用一次，那次检查无论在哪一步返回都会清回。
    bool chainHandoffIgnoreTyping = false;
};

namespace ks::main_window_tour
{
    // FirstRunAutoStartPending：
    // - 作用：判断首次运行引导是否仍需自动弹出，结论为否时记入 state 以免重复读设置；
    // - 调用：自动弹出排队、检查，以及列表页小引导判断“首次引导是否已轮过”时调用；
    // - 传入 state：引导运行状态；
    // - 传出：有自动弹出资格（新用户）且尚未看过当前版本时返回 true；老用户恒为 false。
    inline bool FirstRunAutoStartPending(MainWindowFeatureTourState& state)
    {
        if (state.firstRunAutoStartSettled)
        {
            return false;
        }
        if (!state.firstRunAutoStartEligible
            || !ks::ui::GuideProgress::shouldAutoStart(FirstRunTourId(), kFirstRunTourVersion))
        {
            state.firstRunAutoStartSettled = true;
            return false;
        }
        return true;
    }

    // MouselessAutoStartPending：
    // - 作用：判断首次使用链式引导的第一段（无鼠标教程）是否仍需自动打开，结论为否时记入 state 以免重复读设置；
    // - 调用：自动弹出排队、检查与教程结束回调里调用；参数传 bool，本头文件因此不必包含 MouselessNavigation.h；
    // - 传入 state：引导运行状态；tutorialCompleted：用户是否已走完旧版教程（KeyboardNavigation/tutorialVersion）；
    // - 传出：有资格、本次未展示过且已记版本较低、没走完过旧版教程时返回 true；救援实例与老用户恒为 false（资格为假）。
    inline bool MouselessAutoStartPending(MainWindowFeatureTourState& state, const bool tutorialCompleted)
    {
        if (state.mouselessAutoStartSettled)
        {
            return false;
        }
        // 任一条件不满足即定论：资格与已记版本本次运行内不会变回可弹出。
        if (!state.mouselessAutoStartEligible
            || tutorialCompleted
            || !ks::ui::GuideProgress::shouldAutoStart(MouselessTourId(), kMouselessTourVersion))
        {
            state.mouselessAutoStartSettled = true;
            return false;
        }
        return true;
    }

    // ListPageAutoStartPending：
    // - 作用：判断列表页小引导是否仍需自动弹出（不含重播请求），结论为否时记入 state；
    // - 传入 state：引导运行状态；
    // - 传出：仍需自动弹出返回 true。
    inline bool ListPageAutoStartPending(MainWindowFeatureTourState& state)
    {
        if (state.listPageAutoStartSettled)
        {
            return false;
        }
        if (!ks::ui::GuideProgress::shouldAutoStart(ListPageTourId(), kListPageTourVersion))
        {
            state.listPageAutoStartSettled = true;
            return false;
        }
        return true;
    }
}
