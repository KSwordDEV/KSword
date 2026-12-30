#include "FeatureNavigator.h"

// ============================================================
// FeatureNavigatorPresentation.cpp
// 作用：功能目录侧栏的显示落定与全部过渡流程（从 FeatureNavigator.cpp 拆出）。
// - applyDisplay：瞬时路径，按逻辑状态落定列宽、宿主归属、本体呈现、色带通道与手柄；
// - 固定展开/收起：不透明模式 P1/P2（OpaqueBand 动画宿主盖住页面），透明/背景图模式 P3/P4（ContentOnly，
//   色带由停靠宿主铺满）。每次过渡 ADS 只重排一次：不透明收起、透明展开在开始时提交终态列宽，
//   不透明展开、透明收起在结束时提交；中途反向只改色带终点，提交跟着到达的那一端走；
// - 浮层：列可见时 O1/O2 只改浮层宽度与外观进度；整列隐藏时 O3/O4 抽屉滑入/滑出，列宽不变；
// - 系统或应用关闭动画、窗口不可见时一律走瞬时路径（canAnimate）。
// 性能：逐帧推进与提交分别用 PerfScope 记录（perf_feature_nav_frame / perf_feature_nav_commit）；
//      不扫描控件树、不截图，定时器只在有活动通道时运行（见 FeatureNavigatorMotion）。
// ============================================================

#include "FeatureNavigatorContent.h"
#include "FeatureNavigatorMotion.h"
#include "FeatureNavigatorSurface.h"
#include "MainSurfaceStyle.h"
#include "PerfTrace.h"
#include "ThemeBinding.h"
#include "UiAnimationGate.h"
#include "../theme.h"

#include <QApplication>
#include <QLayout>
#include <QPointer>
#include <QString>

#include <algorithm>
#include <array>
#include <cmath>

namespace ks::ui
{
    namespace
    {
        // perfTargetLabel 作用：性能记录的目标标签（稳定记号，不含用户数据）；无入参。
        QString perfTargetLabel()
        {
            return QStringLiteral("feature_navigator");
        }
    }

    void FeatureNavigator::applyDisplay()
    {
        // ---- 有过渡在跑：直接跳到终态（结束回调最后会回到这里，按当时的逻辑状态落定） ----
        if (m_transitionKind != TransitionKind::None)
        {
            finishTransitionNow();
            return;
        }
        FeatureNavigatorContent* const content = m_content.data(); // content：统一本体（可能为空）。
        const bool pinnedPanel = isPinnedPanelShown();              // pinnedPanel：固定面板是否在布局里显示。

        // ---- 固定面板可用时浮层让位：撤掉应用级过滤（浮层在本体移走后隐藏） ----
        if (pinnedPanel && m_overlayOpen)
        {
            m_overlayOpen = false;
            setAppFilterInstalled(false);
        }

        // ---- 本列：整列隐藏 / 固定面板（Wc）/ 窄栏（46） ----
        if (m_hidden)
        {
            hide();
        }
        else
        {
            const int columnWidth = restingColumnWidth(); // columnWidth：静止态列宽。
            if (minimumWidth() != columnWidth || maximumWidth() != columnWidth)
            {
                setFixedWidth(columnWidth);
            }
            show();
        }

        // ---- 本体归属：浮层逻辑打开 → 浮层（宽 Wo）；否则 → 停靠色带（固定面板跟随列宽，窄栏为 Wc 并被裁剪） ----
        // 先显示目标宿主、移入本体，再隐藏其它宿主，焦点随本体一起保留。
        const bool overlayShown = m_overlayOpen && m_overlaySurface; // overlayShown：本次落定后浮层是否可见。
        if (overlayShown)
        {
            FeatureNavigatorSurface* const overlay = m_overlaySurface.data(); // overlay：浮层宿主。
            const bool overlayWasHidden = overlay->isHidden(); // overlayWasHidden：浮层是否刚从隐藏变为显示。
            overlay->setAttribute(Qt::WA_TransparentForMouseEvents, false);
            overlay->setOverlayProgress(1.0);
            repositionOverlay();
            overlay->show();
            overlay->raise();
            moveContentTo(overlay, overlayTargetWidth());
            if (overlayWasHidden)
            {
                PrepareWidgetThemeBindingsForShow(overlay);
            }
        }
        else
        {
            moveContentTo(m_dockedSurface, pinnedPanel ? -1 : pinnedContentWidth());
            if (m_overlaySurface)
            {
                m_overlaySurface->hide();
                m_overlaySurface->setAttribute(Qt::WA_TransparentForMouseEvents, false);
            }
        }
        if (m_motionHost)
        {
            m_motionHost->hide();
            m_motionHost->setAttribute(Qt::WA_TransparentForMouseEvents, false);
        }

        // ---- 色带通道与本体呈现：展开态 p=1，窄栏 p=0；同一静止态不重复落定（避免缩放窗口时重置窄栏滚动） ----
        const bool expanded = overlayShown || pinnedPanel; // expanded：本体终态是否为展开布局。
        if (m_motion != nullptr)
        {
            m_motion->setBand(expanded ? 1.0 : 0.0);
        }
        syncContentPresentation();
        if (content != nullptr)
        {
            if (!m_contentSettled || content->isBandTransitionActive() || content->isExpandedLayout() != expanded)
            {
                content->endBandTransition(expanded);
                m_contentSettled = true;
            }
        }

        // ---- 调宽手柄只在固定展开静止时出现；浮层几何与展开通知 ----
        m_resizeGrip->setVisible(pinnedPanel);
        if (pinnedPanel)
        {
            m_resizeGrip->raise();
        }
        repositionOverlay();
        notifyExpandedIfChanged();
    }

    void FeatureNavigator::openOverlay(const bool focusFilter, const int revealSectionKey)
    {
        FeatureNavigatorContent* const content = m_content.data(); // content：统一本体（可能为空）。

        // ---- 固定面板已在布局里：不另开浮层，只按需定位与聚焦 ----
        if (isPinnedPanelShown())
        {
            if (content != nullptr)
            {
                if (revealSectionKey >= 0 && !isTransitionRunning())
                {
                    content->revealSection(revealSectionKey);
                }
                if (focusFilter)
                {
                    content->focusFilter();
                }
            }
            return;
        }
        if (!m_overlaySurface || content == nullptr || m_workspaceRow.isNull())
        {
            return;
        }

        // ---- 先结束类型不同的过渡（如固定收起中按 Ctrl+K），新过渡从静止态出发 ----
        finishOtherTransition(overlayTransitionKind());

        // ---- 逻辑状态立即落定（调用方已 rememberReturnFocus），再播放 O1/O3 或瞬时显示 ----
        if (!m_overlayOpen)
        {
            m_overlayOpen = true;
            setAppFilterInstalled(true);
            notifyExpandedIfChanged();
            if (canAnimate())
            {
                beginOverlayTransition(true, revealSectionKey);
            }
            else
            {
                performRefresh(true);
                content->ensureBuilt();
                applyDisplay();
                if (revealSectionKey >= 0)
                {
                    content->revealSection(revealSectionKey);
                }
            }
        }
        else if (revealSectionKey >= 0 && !isTransitionRunning())
        {
            content->revealSection(revealSectionKey);
        }

        // ---- 需要聚焦筛选框时立即聚焦（打开动画期间也可直接输入） ----
        if (focusFilter)
        {
            content->focusFilter();
        }
    }

    void FeatureNavigator::closeOverlay(const bool restoreFocus)
    {
        if (!m_overlayOpen)
        {
            return;
        }
        finishOtherTransition(overlayTransitionKind());

        // ---- 逻辑状态立即落定：撤过滤；Esc/开合按钮归还焦点，选中跳转或点击外部则不抢回焦点 ----
        m_overlayOpen = false;
        setAppFilterInstalled(false);
        const QWidget* focus = QApplication::focusWidget(); // focus：当前焦点控件。
        // focusInside：焦点是否在浮层里；canRestore：是否要求且能够归还打开前的焦点。
        const bool focusInside = focus != nullptr && m_overlaySurface && m_overlaySurface->isAncestorOf(focus);
        const bool canRestore = restoreFocus && m_returnFocus && m_returnFocus->isVisible() && m_returnFocus->isEnabled();
        if (focusInside && !canRestore && !m_workspaceRow.isNull())
        {
            // 焦点原在浮层里且无处可还：先停在工作区行上，避免浮层隐藏后被 Qt 转到无关控件。
            m_workspaceRow->setFocus(Qt::OtherFocusReason);
        }
        if (canRestore)
        {
            restoreReturnFocus();
        }
        else
        {
            m_returnFocus.clear();
        }
        notifyExpandedIfChanged();

        // ---- 浮层可见且能动画时播放关闭（O2/O4），否则直接落定 ----
        if (m_overlaySurface && m_overlaySurface->isVisible() && canAnimate())
        {
            beginOverlayTransition(false, -1);
            return;
        }
        applyDisplay();
    }

    void FeatureNavigator::repositionOverlay()
    {
        FeatureNavigatorSurface* const overlay = m_overlaySurface.data(); // overlay：浮层宿主。
        if (overlay == nullptr || m_workspaceRow.isNull())
        {
            return;
        }
        // 浮层过渡期间几何由帧回调控制（宽度 W(p) 或抽屉 x）。
        if (m_transitionKind == TransitionKind::Overlay || m_transitionKind == TransitionKind::OverlaySlide)
        {
            return;
        }

        // 左缘 x=0 盖住窄栏（图标完全重合），宽 Wo，高度与工作区行一致。
        const int overlayWidth = overlayTargetWidth();                     // overlayWidth：浮层宽 Wo。
        const QRect target(0, 0, overlayWidth, m_workspaceRow->height()); // target：浮层静止几何。
        if (overlay->geometry() != target)
        {
            overlay->setGeometry(target);
        }
        if (m_overlayOpen)
        {
            if (overlay->managedContent() != nullptr)
            {
                overlay->setManagedContentWidth(overlayWidth);
            }
            overlay->raise();
        }
    }

    void FeatureNavigator::moveContentTo(FeatureNavigatorSurface* host, const int contentWidth)
    {
        FeatureNavigatorContent* const content = m_content.data(); // content：要移动的统一本体。
        if (content == nullptr || host == nullptr)
        {
            return;
        }

        // ---- 已在该宿主：只更新托管宽度 ----
        if (content->parentWidget() == host)
        {
            if (host->managedContent() == content)
            {
                host->setManagedContentWidth(contentWidth);
            }
            else
            {
                host->setManagedContent(content, contentWidth);
            }
            if (content->isHidden())
            {
                content->show();
            }
            return;
        }

        // ---- 换宿主：记下焦点；其它宿主忘记托管；换父级（会隐藏控件）后登记、显示并找回焦点 ----
        QWidget* const focus = QApplication::focusWidget(); // focus：换宿主前的焦点控件。
        const bool hadFocus = focus != nullptr && (focus == content || content->isAncestorOf(focus)); // hadFocus：焦点是否在本体内。
        const QPointer<QWidget> focusGuard(focus); // focusGuard：换父级前的焦点控件（换父级期间可能被销毁）。
        // hosts：三个可能托管本体的宿主（停靠色带、浮层、动画宿主）。
        const std::array<FeatureNavigatorSurface*, 3> hosts{
            m_dockedSurface, m_overlaySurface.data(), m_motionHost.data()};
        for (FeatureNavigatorSurface* const candidate : hosts)
        {
            if (candidate != nullptr && candidate != host)
            {
                candidate->releaseManagedContent();
            }
        }
        content->setParent(host);
        host->setManagedContent(content, contentWidth);
        content->show();
        if (hadFocus && focusGuard && focusGuard->isVisible())
        {
            focusGuard->setFocus(Qt::OtherFocusReason);
        }
    }

    void FeatureNavigator::beginPinnedTransition(const bool expanding, const int revealSectionKey)
    {
        FeatureNavigatorContent* const content = m_content.data(); // content：统一本体（可能为空）。
        const TransitionKind kind = pinnedTransitionKind(); // kind：按当前背景模式选择的固定过渡类型。

        // revealNow 作用：瞬时定位分区（确保快照与目录已构建后交给本体）。
        const auto revealNow = [this, content, revealSectionKey]()
        {
            if (content == nullptr || revealSectionKey < 0)
            {
                return;
            }
            if (!content->isBuilt())
            {
                performRefresh(true);
            }
            content->revealSection(revealSectionKey);
        };

        // ---- 同类型过渡在跑：要定位分区时落定后瞬时定位；否则只改方向 ----
        if (m_transitionKind == kind)
        {
            if (revealSectionKey >= 0)
            {
                finishTransitionNow();
                revealNow();
                return;
            }
            if (retargetRunningTransition(kind, expanding))
            {
                return;
            }
        }

        // ---- 其它过渡仍在跑（入口已先落定，这里只做保险）或不能动画：瞬时落定 ----
        if (m_transitionKind != TransitionKind::None || content == nullptr || m_motion == nullptr || !canAnimate())
        {
            applyDisplay();
            if (expanding)
            {
                revealNow();
            }
            return;
        }

        // ---- 记录起点；展开前确保快照与目录已构建，收起前把焦点交给窄栏里仍可见的开合按钮 ----
        const int contentWidth = pinnedContentWidth();                     // contentWidth：本次过渡的 Wc。
        const bool translucent = kind == TransitionKind::PinnedTranslucent; // translucent：透明/背景图模式流程。
        recordTransitionStart(expanding, contentWidth);
        if (expanding)
        {
            performRefresh(true);
            content->ensureBuilt();
        }
        else
        {
            content->releaseFocusForRail();
        }

        // ---- 动画宿主：盖在本列位置；不透明模式铺不透明色带，透明模式只承载本体；收起方向鼠标穿透 ----
        FeatureNavigatorSurface* const host = ensureMotionHost(); // host：固定过渡动画宿主。
        host->setMotionLook(translucent
            ? FeatureNavigatorSurface::MotionLook::ContentOnly
            : FeatureNavigatorSurface::MotionLook::OpaqueBand);
        host->setAttribute(Qt::WA_TransparentForMouseEvents, !expanding);
        const QRect column = geometry(); // column：本列在工作区行里的几何。
        const int startWidth = expanding ? navmetrics::kRailBandWidth : contentWidth; // startWidth：宿主起始宽度。
        host->setGeometry(column.x(), column.y(), startWidth, column.height());
        host->show();
        host->raise();
        m_resizeGrip->hide();

        // ---- 本体移入宿主后开始过渡：宽度固定为 Wc，按色带当前值（展开 0、收起 1）应用首帧 ----
        moveContentTo(host, contentWidth);
        content->beginBandTransition(expanding, contentWidth, revealSectionKey);
        PrepareWidgetThemeBindingsForShow(host);
        m_transitionKind = kind;
        // 提示与点击路由同按终点状态：动画期间开合按钮提示已是新呈现的说法。
        syncContentPresentation();

        // ---- 提交规则：不透明收起、透明展开在开始时提交终态列宽（ADS 唯一一次重排） ----
        if (translucent == expanding)
        {
            commitColumnWidth(expanding ? contentWidth : navmetrics::kRailBandWidth);
        }

        // ---- 提交之后再启动色带通道，重排耗时不计入动画时长 ----
        m_motion->animateBand(expanding ? 1.0 : 0.0, expanding ? navmetrics::kExpandMs : navmetrics::kCollapseMs);
    }

    void FeatureNavigator::beginOverlayTransition(const bool opening, const int revealSectionKey)
    {
        FeatureNavigatorContent* const content = m_content.data();       // content：统一本体（可能为空）。
        FeatureNavigatorSurface* const overlay = m_overlaySurface.data(); // overlay：浮层宿主（可能为空）。
        const TransitionKind kind = overlayTransitionKind(); // kind：列可见为 Overlay，整列隐藏为 OverlaySlide。

        // ---- 同类型过渡在跑：要定位分区时（关闭途中点窄栏分组图标）落定后瞬时定位，与固定面板路径一致；
        //      否则只改方向（浮层开/关互相打断）。反向不会清筛选、展开分区或重算滚动终点，所以定位不能走反向 ----
        if (m_transitionKind == kind)
        {
            if (opening && revealSectionKey >= 0 && content != nullptr)
            {
                // 调用方已把 m_overlayOpen 置真：收尾回调最后的 applyDisplay 按逻辑状态把浮层瞬时落定为打开，再定位。
                finishTransitionNow();
                content->revealSection(revealSectionKey);
                return;
            }
            if (retargetRunningTransition(kind, opening))
            {
                return;
            }
        }

        // ---- 其它过渡仍在跑或不能动画：瞬时落定 ----
        if (m_transitionKind != TransitionKind::None || content == nullptr || overlay == nullptr
            || m_motion == nullptr || m_workspaceRow.isNull() || !canAnimate())
        {
            applyDisplay();
            if (opening && revealSectionKey >= 0 && content != nullptr)
            {
                content->revealSection(revealSectionKey);
            }
            return;
        }

        // ---- 记录起点：内容宽度为 Wo，列宽始终不变（ADS 不动） ----
        const int overlayWidth = overlayTargetWidth();            // overlayWidth：本次过渡的 Wo。
        const int rowHeight = m_workspaceRow->height();           // rowHeight：工作区行高度。
        const bool slide = kind == TransitionKind::OverlaySlide;  // slide：整列隐藏时的抽屉流程。
        recordTransitionStart(opening, overlayWidth);

        // ---- 关闭：浮层鼠标穿透；列可见时本体开始收起，抽屉保持终态布局只平移 ----
        if (!opening)
        {
            overlay->setAttribute(Qt::WA_TransparentForMouseEvents, true);
            if (!slide)
            {
                content->beginBandTransition(false, overlayWidth, -1);
            }
            m_transitionKind = kind;
            syncContentPresentation();
            m_motion->animateBand(0.0, navmetrics::kCollapseMs);
            return;
        }

        // ---- 打开：确保快照与目录已构建；O1 从窄栏宽度、外观进度 0 起步，O3 在左侧外以完整宽度起步 ----
        performRefresh(true);
        content->ensureBuilt();
        overlay->setAttribute(Qt::WA_TransparentForMouseEvents, false);
        overlay->setOverlayProgress(slide ? 1.0 : 0.0);
        if (slide)
        {
            overlay->setGeometry(-overlayWidth, 0, overlayWidth, rowHeight);
        }
        else
        {
            overlay->setGeometry(0, 0, navmetrics::kRailBandWidth, rowHeight);
        }
        overlay->show();
        overlay->raise();

        // ---- 本体移入浮层后开始过渡；抽屉的本体立即落定终态，之后只读抽屉进度 ----
        moveContentTo(overlay, overlayWidth);
        content->beginBandTransition(true, overlayWidth, revealSectionKey);
        if (slide)
        {
            content->endBandTransition(true);
            m_motion->setBand(0.0);
        }
        PrepareWidgetThemeBindingsForShow(overlay);
        m_transitionKind = kind;
        syncContentPresentation();
        m_motion->animateBand(1.0, navmetrics::kExpandMs);
    }

    bool FeatureNavigator::retargetRunningTransition(const TransitionKind kind, const bool expanding)
    {
        // 类型不同不处理，由调用方先结束再开始新过渡。
        if (m_transitionKind == TransitionKind::None || m_transitionKind != kind || m_motion == nullptr)
        {
            return false;
        }
        // 方向未变：已在驶向同一终点，什么都不做。
        if (m_transitionExpanding == expanding)
        {
            return true;
        }

        // ---- 反向：改色带终点（时长按剩余距离），宿主鼠标穿透按新方向，本体只更新终点方向 ----
        m_transitionExpanding = expanding;
        m_motion->animateBand(expanding ? 1.0 : 0.0, expanding ? navmetrics::kExpandMs : navmetrics::kCollapseMs);
        setTransitionHostMouseTransparent(!expanding);
        if (kind != TransitionKind::OverlaySlide && m_content)
        {
            m_content->retargetBandTransition(expanding);
        }
        // 逻辑状态已翻转：提示随新终点同步。
        syncContentPresentation();
        // 固定收起方向：焦点若在窄栏里看不见的控件上，交给开合按钮（浮层关闭时焦点已由 closeOverlay 处理）。
        if (!expanding && m_content
            && (kind == TransitionKind::PinnedOpaque || kind == TransitionKind::PinnedTranslucent))
        {
            m_content->releaseFocusForRail();
        }
        return true;
    }

    void FeatureNavigator::applyTransitionFrame()
    {
        // 逐帧推进的耗时读数（含宿主几何与本体一帧）。
        ks::ui::PerfScope framePerf("perf_feature_nav_frame", perfTargetLabel());
        const qreal band = m_motion != nullptr ? m_motion->band() : 0.0; // band：色带通道当前值 p（抽屉为 q）。

        // ---- 按过渡类型设宿主几何；位置或宽度未变时不调用 setGeometry ----
        switch (m_transitionKind)
        {
        case TransitionKind::PinnedOpaque:
        case TransitionKind::PinnedTranslucent:
            if (m_motionHost)
            {
                const int revealWidth = navmetrics::RevealWidth(band, m_transitionContentWidth); // revealWidth：W(p)。
                if (m_motionHost->width() != revealWidth)
                {
                    m_motionHost->resize(revealWidth, m_motionHost->height());
                }
            }
            break;
        case TransitionKind::Overlay:
            if (m_overlaySurface)
            {
                const int revealWidth = navmetrics::RevealWidth(band, m_transitionContentWidth); // revealWidth：W(p)，Wc 取 Wo。
                if (m_overlaySurface->width() != revealWidth)
                {
                    m_overlaySurface->resize(revealWidth, m_overlaySurface->height());
                }
                m_overlaySurface->setOverlayProgress(band);
            }
            break;
        case TransitionKind::OverlaySlide:
            if (m_overlaySurface)
            {
                // 抽屉：x = −Wo·(1 − q)，只平移不改宽。
                const qreal offset = static_cast<qreal>(m_transitionContentWidth) * (1.0 - band); // offset：左移距离。
                const int left = -static_cast<int>(std::lround(offset));                          // left：浮层左缘 x。
                if (m_overlaySurface->x() != left)
                {
                    m_overlaySurface->move(left, m_overlaySurface->y());
                }
            }
            break;
        case TransitionKind::None:
        default:
            break;
        }

        // ---- 总是推本体一帧（仅有分组动画的帧也经这里） ----
        if (m_content)
        {
            m_content->applyMotionFrame();
        }
    }

    void FeatureNavigator::finishBandTransition()
    {
        // 重入保护；没有过渡时什么都不做。
        if (m_finishingTransition || m_transitionKind == TransitionKind::None)
        {
            return;
        }
        m_finishingTransition = true;
        const TransitionKind kind = m_transitionKind;          // kind：正在结束的过渡类型。
        const bool expanded = m_transitionExpanding;           // expanded：色带到达的一端是否为展开。
        const int contentWidth = m_transitionContentWidth;     // contentWidth：本次过渡的 Wc 或 Wo。

        // ---- 同一轮事件内完成提交、换宿主与隐藏，只出一帧 ----
        switch (kind)
        {
        case TransitionKind::PinnedOpaque:
        case TransitionKind::PinnedTranslucent:
            // 提交跟着到达的那一端走：终态列宽与当前不同才提交（不透明展开、透明收起通常在这里提交）。
            commitColumnWidth(expanded ? contentWidth : navmetrics::kRailBandWidth);
            moveContentTo(m_dockedSurface, expanded ? -1 : contentWidth);
            if (m_motionHost)
            {
                m_motionHost->hide();
                m_motionHost->setAttribute(Qt::WA_TransparentForMouseEvents, false);
            }
            break;
        case TransitionKind::Overlay:
        case TransitionKind::OverlaySlide:
            // 打开到达：浮层保持打开，几何由 applyDisplay 落定；关闭到达：本体移回停靠宿主后隐藏浮层。
            if (!expanded)
            {
                moveContentTo(m_dockedSurface, pinnedContentWidth());
                if (m_overlaySurface)
                {
                    m_overlaySurface->hide();
                    m_overlaySurface->setAttribute(Qt::WA_TransparentForMouseEvents, false);
                }
            }
            break;
        case TransitionKind::None:
        default:
            break;
        }

        // ---- 先清过渡类型，再按逻辑状态瞬时落定（applyDisplay 看到 None 才会真正落定） ----
        m_transitionKind = TransitionKind::None;
        applyDisplay();
        m_finishingTransition = false;
    }

    void FeatureNavigator::commitColumnWidth(const int columnWidth)
    {
        // 宽度未变时什么都不做；变化时立刻激活工作区行布局，Dock 管理器同步重排一次。
        if (minimumWidth() == columnWidth && maximumWidth() == columnWidth)
        {
            return;
        }
        ks::ui::PerfScope commitPerf("perf_feature_nav_commit", perfTargetLabel());
        setFixedWidth(columnWidth);
        if (!m_workspaceRow.isNull() && m_workspaceRow->layout() != nullptr)
        {
            m_workspaceRow->layout()->activate();
        }
    }

    FeatureNavigatorSurface* FeatureNavigator::ensureMotionHost()
    {
        // 已创建时直接返回；首次固定过渡时才创建，静止时始终隐藏。
        if (m_motionHost)
        {
            return m_motionHost.data();
        }
        // parent：工作区行（宿主须与 Dock 管理器同级才能盖住页面）；没有工作区行时退回本列。
        QWidget* const parent = m_workspaceRow.isNull() ? static_cast<QWidget*>(this) : m_workspaceRow.data();
        // host：新建的动画宿主。
        FeatureNavigatorSurface* const host =
            new FeatureNavigatorSurface(parent, FeatureNavigatorSurface::SurfaceRole::Motion);
        host->setObjectName(QStringLiteral("ksFeatureNavigatorMotionHost"));
        markKeyboardRegion(host);
        host->hide();
        m_motionHost = host;
        return host;
    }

    FeatureNavigatorSurface* FeatureNavigator::transitionHost() const
    {
        // 固定过渡 → 动画宿主；浮层过渡 → 浮层；无过渡 → nullptr。
        switch (m_transitionKind)
        {
        case TransitionKind::PinnedOpaque:
        case TransitionKind::PinnedTranslucent:
            return m_motionHost.data();
        case TransitionKind::Overlay:
        case TransitionKind::OverlaySlide:
            return m_overlaySurface.data();
        case TransitionKind::None:
        default:
            return nullptr;
        }
    }

    void FeatureNavigator::setTransitionHostMouseTransparent(const bool transparent)
    {
        // 收起/关闭方向鼠标穿透，点击直接落到下方页面；展开/打开方向可操作。
        FeatureNavigatorSurface* const host = transitionHost(); // host：当前过渡宿主。
        if (host != nullptr)
        {
            host->setAttribute(Qt::WA_TransparentForMouseEvents, transparent);
        }
    }

    bool FeatureNavigator::canAnimate() const
    {
        // 依赖齐全、窗口可见且未最小化、工作区行可见，最后再查系统与应用的动画开关。
        if (m_workspaceRow.isNull() || m_motion == nullptr || !m_content)
        {
            return false;
        }
        const QWidget* top = window(); // top：主窗口。
        if (top == nullptr || !top->isVisible() || top->isMinimized())
        {
            return false;
        }
        if (!m_workspaceRow->isVisible())
        {
            return false;
        }
        return ShouldAnimateUiTransitions();
    }

    bool FeatureNavigator::shouldAbortTransition() const
    {
        // ---- 窗口隐藏或最小化：任何动画都直接落定 ----
        const QWidget* top = window(); // top：主窗口。
        if (top == nullptr || !top->isVisible() || top->isMinimized())
        {
            return true;
        }
        // ---- 只有分组动画：本体不可见时落定 ----
        if (m_transitionKind == TransitionKind::None)
        {
            return !m_content || !m_content->isVisible();
        }
        // ---- 色带过渡：主题代次（含控件透明度）或透明模式变化、侧栏与过渡宿主都不可见 ----
        if (KswordTheme::ThemeSeedGeneration != m_transitionThemeGeneration)
        {
            return true;
        }
        if (UsesTransparentMainSurface(this) != m_transitionTranslucent)
        {
            return true;
        }
        const FeatureNavigatorSurface* host = transitionHost();        // host：当前过渡宿主。
        const bool hostVisible = host != nullptr && host->isVisible(); // hostVisible：过渡宿主是否可见。
        return !isVisible() && !hostVisible;
    }

    int FeatureNavigator::overlayTargetWidth() const
    {
        // Wo = max(最小面板宽 + 6, min(面板宽 + 6, 行宽 − 右侧保留))。
        const QWidget* top = window(); // top：主窗口。
        int rowWidth = top != nullptr ? top->width() : 0; // rowWidth：工作区行宽度（无行时取窗口宽度）。
        if (!m_workspaceRow.isNull())
        {
            rowWidth = m_workspaceRow->width();
        }
        const int smallestWidth = navmetrics::PinnedContentWidth(navmetrics::kMinimumPanelWidth); // smallestWidth：浮层最小宽度。
        const int preferredWidth = std::min(pinnedContentWidth(), rowWidth - navmetrics::kOverlayRightReserve); // preferredWidth：期望宽度。
        return std::max(smallestWidth, preferredWidth);
    }

    int FeatureNavigator::pinnedContentWidth() const
    {
        return navmetrics::PinnedContentWidth(m_panelWidth);
    }

    int FeatureNavigator::restingColumnWidth() const
    {
        return isPinnedPanelShown() ? pinnedContentWidth() : navmetrics::kRailBandWidth;
    }

    FeatureNavigator::TransitionKind FeatureNavigator::pinnedTransitionKind() const
    {
        return UsesTransparentMainSurface(this) ? TransitionKind::PinnedTranslucent : TransitionKind::PinnedOpaque;
    }

    FeatureNavigator::TransitionKind FeatureNavigator::overlayTransitionKind() const
    {
        return m_hidden ? TransitionKind::OverlaySlide : TransitionKind::Overlay;
    }

    void FeatureNavigator::finishOtherTransition(const TransitionKind kind)
    {
        // 类型不同才落定；同类型留给 begin* 改方向。
        if (m_transitionKind != TransitionKind::None && m_transitionKind != kind)
        {
            finishTransitionNow();
        }
    }

    void FeatureNavigator::recordTransitionStart(const bool expanding, const int contentWidth)
    {
        // 中断判定按开始时的主题代次与透明模式比较；结束回调按方向与宽度提交。
        m_transitionExpanding = expanding;
        m_transitionContentWidth = contentWidth;
        m_transitionThemeGeneration = KswordTheme::ThemeSeedGeneration;
        m_transitionTranslucent = UsesTransparentMainSurface(this);
    }

    void FeatureNavigator::syncContentPresentation()
    {
        FeatureNavigatorContent* const content = m_content.data(); // content：统一本体（可能为空）。
        if (content == nullptr)
        {
            return;
        }
        // 逻辑状态决定呈现：浮层打开 > 固定面板显示 > 窄栏；本体内部只在呈现或偏好变化时重设提示。
        FeatureNavigatorContent::Presentation presentation = FeatureNavigatorContent::Presentation::Rail; // presentation：目标呈现。
        if (m_overlayOpen && m_overlaySurface)
        {
            presentation = FeatureNavigatorContent::Presentation::Overlay;
        }
        else if (isPinnedPanelShown())
        {
            presentation = FeatureNavigatorContent::Presentation::Pinned;
        }
        content->setPresentation(presentation, m_pinned);
    }

    bool FeatureNavigator::isTransitionRunning() const
    {
        // 只看色带过渡（含浮层开合与抽屉），分组动画不算。
        return m_transitionKind != TransitionKind::None;
    }

    void FeatureNavigator::finishTransitionNow()
    {
        // 没有过渡或正在收尾时什么都不做。
        if (m_transitionKind == TransitionKind::None || m_finishingTransition)
        {
            return;
        }
        // 色带仍在跑：引擎落定后由结束回调完成收尾；异常态（色带已停而类型未清）直接收尾。
        if (m_motion != nullptr && m_motion->isBandRunning())
        {
            m_motion->finishNow();
        }
        if (m_transitionKind != TransitionKind::None)
        {
            finishBandTransition();
        }
    }
}
