#pragma once

// ============================================================
// FeatureNavigator.h
// 作用：主窗口左侧常驻的“功能目录”侧栏，让第一次使用的人按任务找到页面，不必先读懂众多子页签。
//      它是 Dock 管理器左边的一列普通控件（对象名 ksFeatureNavigator），不属于 ADS 布局，
//      因此不改变任何 Dock/页签位置，也不进入 ADS 布局文件。
// 外观：整列是页面外框的“左侧色带”，与顶部页面导航带一起把页面井包成方框；色带与外框角片同源取色
//      （FeatureNavigatorBandColor），无缝隙、无圆角，左上/左下角片因此成为两道凹圆过渡。
// 三种呈现（窄栏与面板是同一个本体 FeatureNavigatorContent，图标 x 永远不变）：
// - 固定展开：列宽 = 面板宽 + 6（可拖动最右 6px 手柄调宽），与页面并排；
// - 窄栏：列宽 46，只露出图标列；
// - 浮层：未固定、窗口放不下固定面板（主窗口窄于约 1100，且放下面板后页面不足约 760）或整列隐藏时，
//         浮层从 x=0 盖住窄栏原地加宽，选中条目、点击外部或按 Esc 后收起并归还焦点。
// 动画：FeatureNavigatorMotion 驱动；固定展开/收起走“浮动阶段 + 一次提交”（ADS 每次只重排一次），
//      透明/背景图模式提交时机相反；浮层只改浮层宽度，整列隐藏时为抽屉滑入/滑出。系统或应用关闭动画时瞬时切换。
// 首次使用：默认固定展开；窗口过窄放不下时，首帧画出后以浮层展开一次，固定偏好保留，窗口变宽后自动固定。
// 持久化：默认 QSettings 的 Navigator/state、pinned、width、collapsedSections 四键；救援实例不写入。
// 刷新：语言切换、Dock 切换、跳转后合并刷新一次，不轮询，不创建惰性页面。
// 实现文件（A 组）：
// - FeatureNavigator.cpp：构造、窄窗判定、入口函数、焦点、事件过滤；
// - FeatureNavigatorPersistence.cpp：restoreSavedState / saveState 与设置键；
// - FeatureNavigatorPresentation.cpp：applyDisplay、moveContentTo、浮层开合、四类固定过渡、提交、帧/结束回调、中断判定，
//   以及过渡类型选择（pinnedTransitionKind / overlayTransitionKind）、起点记录（recordTransitionStart）
//   与本体呈现同步（syncContentPresentation，过渡开始即按终点状态更新提示）；
// - FeatureNavigatorFirstRun.cpp：首次展开（不改）。
// ============================================================

#include "FeatureCatalog.h"
#include "FeatureNavigatorMetrics.h"

#include <QPointer>
#include <QVector>
#include <QWidget>
#include <QtGlobal>

#include <functional>

class QEvent;
class QResizeEvent;
class QShowEvent;

namespace ks::ui
{
    class FeatureNavigatorContent;
    class FeatureNavigatorMotion;
    class FeatureNavigatorSurface;

    class FeatureNavigator final : public QWidget
    {
        Q_OBJECT

    public:
        // PageProvider：读取已登记页面快照的回调（主窗口提供，只读目录值，不创建页面）。
        using PageProvider = std::function<QVector<FeatureCatalogPageRecord>()>;

        // 构造函数作用：创建停靠色带（铺满整列，无缝隙）、浮层宿主、统一本体、调宽手柄与动画引擎；
        //      动画宿主在第一次固定过渡时才创建（ensureMotionHost）。
        // 入参 workspaceRow：主窗口工作区行（本控件与 Dock 管理器的共同父控件），浮层与动画宿主也挂在这一行上。
        explicit FeatureNavigator(QWidget* workspaceRow);
        ~FeatureNavigator() override;

        // setPageProvider 作用：注入页面快照回调。
        void setPageProvider(PageProvider provider);

        // setPersistenceEnabled 作用：救援实例传 false，任何状态都不写入设置。
        void setPersistenceEnabled(bool enabled);

        // restoreSavedState 作用：读取已保存的侧栏状态；没有保存时按首次使用与否决定默认呈现。
        // 入参 firstRun：主窗口判定的首次使用（无布局文件）。首次使用固定展开，老用户为窄栏。
        // 传出：没有已保存的侧栏状态且 firstRun 为 true 时返回 true，即“真正的首次使用”。
        // 调用方式：构造期在恢复 ADS 布局、写入任何设置之前调用一次；从不播放动画。
        bool restoreSavedState(bool firstRun);

        // isFirstRunRevealPending 作用：新用户的首次展开是否仍在等待执行（窗口过窄时改以浮层展开）。
        bool isFirstRunRevealPending() const;

        // cancelFirstRunReveal 作用：取消尚未执行的首次展开（如用户从菜单开始引导）；无入参、无返回值。
        void cancelFirstRunReveal();

        // saveState 作用：立即写入当前逻辑状态（救援实例不写）。主窗口退出时也会调用一次。
        void saveState() const;

        // isContentExpanded 作用：面板逻辑上是否展开（固定面板可见或浮层打开）；动画开始时即已更新。
        bool isContentExpanded() const;

        // isNavigatorShown / setNavigatorShown 作用：读写“窗口”菜单里的整列显示开关（切换前先结束过渡）。
        bool isNavigatorShown() const;
        void setNavigatorShown(bool shown);

        // toggleExpanded 作用：标题栏入口与开合按钮的点击行为——展开或收起面板（基于逻辑状态，动画中途调用结果正确）。
        void toggleExpanded();

        // activateFromShortcut 作用：Ctrl+K 与窄栏搜索按钮——展开（收起状态下以浮层打开）并聚焦筛选框。
        void activateFromShortcut();

        // requestRefresh 作用：合并请求一次状态刷新（页面可用/当前页/语言），不可见时延到显示。
        void requestRefresh();

        // setAnchorWidget 作用：登记标题栏入口按钮；点击它不算“点击浮层外部”。
        void setAnchorWidget(QWidget* anchor);

        // isTransitionRunning 作用：侧栏展开/收起（含浮层开合、抽屉滑动）动画是否正在播放；新手引导据此让位。
        bool isTransitionRunning() const;

        // finishTransitionNow 作用：把正在播放的动画直接跳到终态（引导开始前、外部需要稳定几何时调用）；
        //      没有动画时什么都不做。返回时列宽、宿主与本体归属都已是静止态。
        void finishTransitionNow();

        // searchEntryWidget 作用：返回窄栏搜索按钮，供主窗口登记快捷键提示；未创建时返回 nullptr。
        QWidget* searchEntryWidget() const;

    signals:
        // pageRequested 作用：用户选中页面条目，请求主窗口跳转。
        void pageRequested(const QString& dockKey, const QString& pageId);
        // menuActionRequested 作用：用户选中菜单项条目，请求主窗口展开菜单并高亮。
        void menuActionRequested(const QString& actionObjectName);
        // expandedChanged 作用：面板展开状态变化（标题栏入口据此同步选中态）；在动画开始时发出。
        void expandedChanged(bool expanded);
        // shownChanged 作用：整列显示开关变化（“窗口”菜单据此同步勾选）。
        void shownChanged(bool shown);

    protected:
        // eventFilter 作用：工作区 Resize（先结束过渡）、停靠色带首帧后构建、调宽拖动、浮层外部点击/Esc。
        bool eventFilter(QObject* watched, QEvent* event) override;
        // changeEvent 作用：LanguageChange 先结束过渡，再 requestRefresh（窄栏提示由本体刷新）。
        void changeEvent(QEvent* event) override;
        // showEvent 作用：重新可见时补做期间积压的刷新。
        void showEvent(QShowEvent* event) override;
        // resizeEvent 作用：调宽手柄跟随列最右 6px。
        void resizeEvent(QResizeEvent* event) override;

    private:
        // TransitionKind：正在播放的色带过渡类型。
        enum class TransitionKind
        {
            None,              // None：没有色带过渡（可能仍有分组动画）。
            PinnedOpaque,      // PinnedOpaque：不透明模式固定展开/收起（P1/P2），动画宿主 OpaqueBand 盖住页面。
            PinnedTranslucent, // PinnedTranslucent：透明/背景图模式固定展开/收起（P3/P4），动画宿主 ContentOnly。
            Overlay,           // Overlay：列可见时浮层打开/关闭（O1/O2），浮层宽 W(p)。
            OverlaySlide       // OverlaySlide：整列隐藏时浮层抽屉滑入/滑出（O3/O4），色带通道值为抽屉进度 q。
        };

        // ======== FeatureNavigator.cpp ========

        // markKeyboardRegion 作用：让 F6 分区跳转把宿主识别为“功能目录”操作区（顺序 30）。
        // 入参 widget：停靠色带、浮层或动画宿主。调用方式：各宿主创建后调用一次。
        static void markKeyboardRegion(QWidget* widget);
        // isNarrow 作用：窗口是否放不下固定面板（主窗口窄于 1100，且放下面板后页面不足 760）。
        bool isNarrow() const;
        // maximumPinnedPanelWidth 作用：调宽拖动的上限；窄窗时保证拖动过程中面板不会被收起为窄栏。
        int maximumPinnedPanelWidth() const;
        // isPinnedPanelShown 作用：固定面板在逻辑上是否显示（!隐藏 && 固定 && !收起 && !窄窗）。
        bool isPinnedPanelShown() const;
        // performRefresh 作用：读取页面快照交给本体 applyPageRecords（当前分组计算已移入本体）；
        //      force 为 true 时不看可见性。
        void performRefresh(bool force);
        // revealFromRail 作用：窄栏分组点击——固定且够宽走 P1/P3，否则走 O1，都带 revealSectionKey；不能动画时瞬时展开再定位。
        void revealFromRail(int sectionKey);
        // handlePinToggled 作用：浮层中点“固定”→ 立即切到固定面板（不播动画）；固定面板中点“取消固定”→ 走 P2/P4。
        void handlePinToggled(bool pinned);
        // handleEscape 作用：浮层：O2 收起并归还焦点（筛选文字保留）；固定面板：先清筛选，再归还焦点；窄栏：直接归还焦点。
        void handleEscape();
        // rememberReturnFocus / restoreReturnFocus 作用：记录与归还打开目录前的焦点控件。
        void rememberReturnFocus();
        void restoreReturnFocus();
        // isInsideNavigator 作用：控件是否属于本侧栏（占位列、浮层或动画宿主）。
        bool isInsideNavigator(const QWidget* widget) const;
        // notifyExpandedIfChanged 作用：逻辑展开状态变化时发出 expandedChanged。
        void notifyExpandedIfChanged();
        // setAppFilterInstalled 作用：浮层逻辑打开期间安装应用级事件过滤，关闭后移除。
        void setAppFilterInstalled(bool installed);

        // ======== FeatureNavigatorFirstRun.cpp（不改） ========

        // queueFirstRunReveal / performFirstRunReveal 作用：合并排队并执行新用户的首次展开检查；
        // queueFirstRunReveal 入参 delayMilliseconds 为延迟毫秒数。
        void queueFirstRunReveal(int delayMilliseconds);
        void performFirstRunReveal();

        // ======== FeatureNavigatorPresentation.cpp ========

        // applyDisplay 作用：瞬时路径。有过渡在跑时 finishTransitionNow() 后返回（结束回调最后会回到这里）；
        //      否则按 isPinnedPanelShown 设列宽与显隐、浮层可见 ⇔ m_overlayOpen、内容归属（浮层打开 → 浮层，否则 → 停靠宿主）、
        //      本体 setPresentation 与 endBandTransition、m_motion->setBand(0/1)、手柄显隐、repositionOverlay、通知。
        void applyDisplay();
        // openOverlay 作用：打开浮层：canAnimate 时走 O1（列可见）或 O3（整列隐藏），否则直接显示。
        // 入参 focusFilter：是否聚焦筛选框；revealSectionKey：要定位的分区，-1 表示不定位。
        // 固定面板已在布局里时不另开浮层，只按需聚焦筛选框。
        void openOverlay(bool focusFilter, int revealSectionKey = -1);
        // closeOverlay 作用：关闭浮层：逻辑状态立即落定（撤过滤、焦点归还或停到工作区行、通知），
        //      canAnimate 时走 O2/O4，否则直接隐藏。入参 restoreFocus：是否归还打开前的焦点。
        void closeOverlay(bool restoreFocus);
        // repositionOverlay 作用：浮层左缘 x=0，宽 overlayTargetWidth()，高 = 工作区行高；抽屉动画期间 x 由帧回调控制。
        void repositionOverlay();
        // moveContentTo 作用：把统一本体移到指定宿主（换父级、setManagedContent、show），保留其内部焦点。
        // 入参 host：目标宿主；contentWidth：托管宽度，-1 跟随宿主宽度。已在该宿主时只更新托管宽度。
        void moveContentTo(FeatureNavigatorSurface* host, int contentWidth);
        // beginPinnedTransition 作用：开始固定展开/收起（P1–P4，按 UsesTransparentMainSurface 选不透明或透明流程）。
        // 入参 expanding：true 展开、false 收起；revealSectionKey：要定位的分区，-1 表示不定位。
        // 调用前逻辑状态（m_collapsed）已改好并已保存、通知；同类型过渡在跑时改为反向。
        void beginPinnedTransition(bool expanding, int revealSectionKey);
        // beginOverlayTransition 作用：开始浮层打开/关闭（O1/O2；整列隐藏时 O3/O4 抽屉）。
        // 入参 opening：true 打开、false 关闭；revealSectionKey：要定位的分区，-1 表示不定位。
        // 同类型过渡在跑时改为反向；打开且带分区定位时先落定为打开再瞬时定位（与固定面板路径一致）。
        void beginOverlayTransition(bool opening, int revealSectionKey);
        // retargetRunningTransition 作用：同类型过渡在跑时只改方向：animateBand 改终点、重设宿主鼠标穿透。
        // 入参 kind：新请求的过渡类型；expanding：新方向。返回：已作为反向处理时为 true；类型不同返回 false。
        bool retargetRunningTransition(TransitionKind kind, bool expanding);
        // applyTransitionFrame 作用：引擎帧回调。按过渡类型设宿主宽 W(p)（Wc 取本次过渡宽度）、浮层外观进度、
        //      抽屉 x = −Wo·(1 − q)；然后总是调用 m_content->applyMotionFrame()（分组动画也经这里）。
        void applyTransitionFrame();
        // finishBandTransition 作用：引擎色带结束回调。按过渡类型完成提交（终态列宽不同则 commitColumnWidth）、
        //      本体移回停靠宿主或留在浮层、隐藏动画宿主/浮层并恢复鼠标属性、m_transitionKind = None、applyDisplay()；
        //      同一轮事件内完成，只出一帧。重入保护见 m_finishingTransition。
        void finishBandTransition();
        // commitColumnWidth 作用：setFixedWidth(width) 后立刻 m_workspaceRow->layout()->activate()，让几何同步生效；
        //      宽度未变时什么都不做。入参 width：46 或面板宽 + 6。
        void commitColumnWidth(int width);
        // ensureMotionHost 作用：首次需要时创建动画宿主（Motion 角色，对象名 ksFeatureNavigatorMotionHost，
        //      工作区行直接子控件，F6 分区标记，初始隐藏）。返回：宿主指针。
        FeatureNavigatorSurface* ensureMotionHost();
        // transitionHost 作用：当前过渡使用的宿主（固定过渡 → 动画宿主，浮层过渡 → 浮层），无过渡时为 nullptr。
        FeatureNavigatorSurface* transitionHost() const;
        // setTransitionHostMouseTransparent 作用：设置当前过渡宿主的 WA_TransparentForMouseEvents（收起/关闭方向为 true）。
        void setTransitionHostMouseTransparent(bool transparent);
        // canAnimate 作用：ShouldAnimateUiTransitions() && 侧栏（或浮层）对窗口可见 && 窗口可见且未最小化。
        bool canAnimate() const;
        // shouldAbortTransition 作用：引擎中断判定：ThemeSeedGeneration 或 UsesTransparentMainSurface 与开始时不同、
        //      窗口隐藏或最小化、侧栏与浮层都不可见。
        bool shouldAbortTransition() const;
        // overlayTargetWidth 作用：Wo = max(kMinimumPanelWidth + 6, min(m_panelWidth + 6, 行宽 − kOverlayRightReserve))。
        int overlayTargetWidth() const;
        // pinnedContentWidth 作用：固定面板内容宽 Wc = m_panelWidth + 6。
        int pinnedContentWidth() const;
        // restingColumnWidth 作用：静止态列宽：固定面板显示时为 pinnedContentWidth()，否则为 46。
        int restingColumnWidth() const;
        // pinnedTransitionKind 作用：按当前背景模式返回固定过渡类型（透明/背景图 → PinnedTranslucent，否则 PinnedOpaque）。
        TransitionKind pinnedTransitionKind() const;
        // overlayTransitionKind 作用：整列隐藏时为 OverlaySlide（抽屉），否则为 Overlay。
        TransitionKind overlayTransitionKind() const;
        // finishOtherTransition 作用：正在播放的过渡类型与 kind 不同时先跳到终态。
        // 调用方式：入口函数在改写逻辑状态之前调用，保证新过渡从静止态出发；入参 kind：即将开始的过渡类型。
        void finishOtherTransition(TransitionKind kind);
        // recordTransitionStart 作用：记录本次过渡的方向、内容宽度、主题代次与透明模式（中断判定与提交使用）。
        // 入参 expanding：终点是否为展开/打开；contentWidth：本次过渡的 Wc 或 Wo。
        void recordTransitionStart(bool expanding, int contentWidth);
        // syncContentPresentation 作用：按逻辑状态（浮层打开 → Overlay，固定面板显示 → Pinned，否则 Rail）
        //      设置本体呈现与固定偏好，开合按钮提示、分组行提示与固定按钮随之同步。
        // 调用方式：applyDisplay 落定时、过渡开始与中途反向时各调用一次（提示与点击路由同为终点状态）；无入参、无返回值。
        void syncContentPresentation();

        // ---- 宿主与本体 ----
        QPointer<QWidget> m_workspaceRow;                    // m_workspaceRow：工作区行（父控件、浮层与动画宿主的父控件）。
        FeatureNavigatorSurface* m_dockedSurface = nullptr;  // m_dockedSurface：停靠色带（铺满整列的布局子控件）。
        QPointer<FeatureNavigatorSurface> m_overlaySurface;  // m_overlaySurface：浮层宿主（工作区行直接子控件）。
        QPointer<FeatureNavigatorSurface> m_motionHost;      // m_motionHost：固定过渡动画宿主（工作区行直接子控件，懒创建）。
        QPointer<FeatureNavigatorContent> m_content;         // m_content：统一本体。
        QWidget* m_resizeGrip = nullptr;                     // m_resizeGrip：列最右 6px 的透明调宽手柄（只在固定展开静止时可见）。
        FeatureNavigatorMotion* m_motion = nullptr;          // m_motion：动画引擎（QObject 子对象）。

        // ---- 数据与焦点 ----
        QVector<FeatureCatalogPageRecord> m_records;  // m_records：最近一次页面快照。
        PageProvider m_pageProvider;                  // m_pageProvider：页面快照回调。
        QPointer<QWidget> m_returnFocus;              // m_returnFocus：打开目录前的焦点控件。
        QPointer<QWidget> m_anchor;                   // m_anchor：标题栏入口按钮。

        // ---- 尺寸与拖动 ----
        int m_panelWidth = navmetrics::kDefaultPanelWidth; // m_panelWidth：固定面板/浮层宽度（不含 6px，逻辑像素）。
        int m_dragStartX = 0;                         // m_dragStartX：调宽拖动起点的全局横坐标。
        int m_dragStartWidth = 0;                     // m_dragStartWidth：调宽拖动开始时的面板宽度。
        int m_firstRunRevealRetries = 0;              // m_firstRunRevealRetries：首次展开因模态框/弹出菜单推迟的次数。
        bool m_dragging = false;                      // m_dragging：是否正在拖动调宽。

        // ---- 逻辑状态 ----
        bool m_hidden = false;                        // m_hidden：“窗口”菜单里是否整列隐藏。
        bool m_pinned = false;                        // m_pinned：是否固定（展开时占据布局宽度）。
        bool m_collapsed = true;                      // m_collapsed：固定时是否收起为窄栏。
        bool m_overlayOpen = false;                   // m_overlayOpen：浮层是否逻辑打开（关闭动画期间已为 false）。
        bool m_appFilterInstalled = false;            // m_appFilterInstalled：应用级事件过滤是否已安装。
        bool m_persistenceEnabled = true;             // m_persistenceEnabled：是否允许写入设置。
        bool m_refreshPending = true;                 // m_refreshPending：是否有待执行的刷新。
        bool m_refreshQueued = false;                 // m_refreshQueued：是否已排队一次刷新。
        bool m_buildQueued = false;                   // m_buildQueued：是否已排队首帧后的目录构建。
        bool m_lastExpanded = false;                  // m_lastExpanded：上次通知的展开状态。
        bool m_firstRunRevealPending = false;         // m_firstRunRevealPending：新用户首帧后是否还需检查首次展开。
        bool m_firstRunRevealQueued = false;          // m_firstRunRevealQueued：首次展开检查是否已排队。
        bool m_contentSettled = false;                // m_contentSettled：本体是否已按某个静止态落定过（之后同态不重复落定）。

        // ---- 过渡状态 ----
        TransitionKind m_transitionKind = TransitionKind::None; // m_transitionKind：正在播放的色带过渡类型。
        bool m_transitionExpanding = false;           // m_transitionExpanding：当前过渡终点是否为展开/打开。
        int m_transitionContentWidth = 0;             // m_transitionContentWidth：本次过渡的 Wc（固定）或 Wo（浮层）。
        quint64 m_transitionThemeGeneration = 0;      // m_transitionThemeGeneration：过渡开始时的 KswordTheme::ThemeSeedGeneration。
        bool m_transitionTranslucent = false;         // m_transitionTranslucent：过渡开始时 UsesTransparentMainSurface(this)。
        bool m_finishingTransition = false;           // m_finishingTransition：finishBandTransition 执行中（重入保护）。
    };
}
