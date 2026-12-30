#include "FeatureNavigator.h"

// ============================================================
// FeatureNavigator.cpp
// 作用：功能目录侧栏占位列的构造、窄窗判定、入口函数（开合/Ctrl+K/窄栏分组/固定/Esc）、焦点与事件过滤。
// - 显示落定与全部过渡流程见 FeatureNavigatorPresentation.cpp；
// - 设置读写见 FeatureNavigatorPersistence.cpp；首次展开见 FeatureNavigatorFirstRun.cpp。
// 入口函数的统一写法：先结束类型不同的过渡（finishOtherTransition），再改逻辑状态、保存、通知，
//      最后 canAnimate() 时开始过渡，否则走瞬时路径 applyDisplay()。逻辑状态在动画开始时即已落定。
// ============================================================

#include "FeatureNavigatorContent.h"
#include "FeatureNavigatorMotion.h"
#include "FeatureNavigatorSurface.h"
#include "../Internationalization/LanguageManager.h"

#include <QAbstractButton>
#include <QApplication>
#include <QEvent>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QResizeEvent>
#include <QShowEvent>
#include <QTimer>

#include <algorithm>

namespace ks::ui
{
    namespace
    {
        // buttonInContentAt 作用：找出统一本体内某点下方的按钮（开合、搜索、分组行等）。
        // 入参 content：统一本体；localPos：本体坐标。返回：该点下最近的可见按钮，没有时为 nullptr。
        // 调用方式：收起/关闭过渡中宿主鼠标穿透时，由 eventFilter 把图标列的点击转交给它找到的按钮。
        QAbstractButton* buttonInContentAt(QWidget* content, const QPoint& localPos)
        {
            if (content == nullptr || !content->rect().contains(localPos))
            {
                return nullptr;
            }
            // childAt 递归返回该点最深的可见子控件；逐级向上找到第一个按钮为止，不越过本体。
            QWidget* hit = content->childAt(localPos); // hit：命中的子控件（逐级向上）。
            while (hit != nullptr && hit != content)
            {
                if (auto* const button = qobject_cast<QAbstractButton*>(hit))
                {
                    return button;
                }
                hit = hit->parentWidget();
            }
            return nullptr;
        }
    }

    FeatureNavigator::FeatureNavigator(QWidget* workspaceRow)
        : QWidget(workspaceRow)
        , m_workspaceRow(workspaceRow)
    {
        // 本列自身不画底：整列由停靠色带铺满（无缝隙），整列隐藏时 Dock 区贴回窗口左缘。
        setObjectName(QStringLiteral("ksFeatureNavigator"));
        setAttribute(Qt::WA_StyledBackground, false);
        setAutoFillBackground(false);
        ks::i18n::LanguageManager::instance().setRuntimeTranslationManaged(this, true);
        m_panelWidth = navmetrics::kDefaultPanelWidth;

        // ---- 停靠色带：铺满整列，右侧不再留缝隙（最右 6px 是色带的一部分，也是调宽手柄命中带） ----
        QHBoxLayout* const rootLayout = new QHBoxLayout(this); // rootLayout：本列布局，只容纳停靠色带。
        rootLayout->setContentsMargins(0, 0, 0, 0);
        rootLayout->setSpacing(0);
        // 本体不进布局，最小高度不会反推到主窗口：纵向忽略最小尺寸，矮窗时由裁剪处理。
        rootLayout->setSizeConstraint(QLayout::SetNoConstraint);
        setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Ignored);
        m_dockedSurface = new FeatureNavigatorSurface(this, FeatureNavigatorSurface::SurfaceRole::Docked);
        markKeyboardRegion(m_dockedSurface);
        m_dockedSurface->installEventFilter(this);
        rootLayout->addWidget(m_dockedSurface);

        // ---- 浮层：工作区行的直接子控件（引导按对象名直查），从 x=0 起盖住窄栏 ----
        // overlaySurface：浮层宿主（初始隐藏）。
        FeatureNavigatorSurface* const overlaySurface =
            new FeatureNavigatorSurface(workspaceRow, FeatureNavigatorSurface::SurfaceRole::Overlay);
        overlaySurface->setObjectName(QStringLiteral("ksFeatureNavigatorOverlay"));
        markKeyboardRegion(overlaySurface);
        overlaySurface->hide();
        m_overlaySurface = overlaySurface;

        // ---- 统一本体：初始托管在停靠色带里，打开浮层或播放固定动画时移到对应宿主 ----
        FeatureNavigatorContent* const content = new FeatureNavigatorContent(m_dockedSurface); // content：统一本体。
        m_content = content;
        m_dockedSurface->setManagedContent(content, pinnedContentWidth());

        // ---- 调宽手柄：列最右 6px 的透明命中条，只在固定展开静止时出现 ----
        m_resizeGrip = new QWidget(this);
        m_resizeGrip->setAttribute(Qt::WA_StyledBackground, false);
        m_resizeGrip->setAutoFillBackground(false);
        m_resizeGrip->setCursor(Qt::SplitHCursor);
        m_resizeGrip->installEventFilter(this);
        m_resizeGrip->hide();

        // ---- 动画引擎：帧回调设宿主几何并推本体一帧，结束回调完成提交与换宿主，中断判定每帧检查 ----
        m_motion = new FeatureNavigatorMotion(this);
        m_motion->setFrameCallback([this]()
        {
            applyTransitionFrame();
        });
        m_motion->setBandFinishedCallback([this]()
        {
            finishBandTransition();
        });
        m_motion->setAbortPredicate([this]()
        {
            return shouldAbortTransition();
        });
        content->attachMotion(m_motion);

        // ---- 本体信号：选中即跳转（浮层随之收起）；开合、搜索、窄栏分组、固定、Esc、折叠交给本类 ----
        connect(content, &FeatureNavigatorContent::pageRequested, this,
            [this](const QString& dockKey, const QString& pageId)
            {
                closeOverlay(false);
                emit pageRequested(dockKey, pageId);
                requestRefresh();
            });
        connect(content, &FeatureNavigatorContent::menuActionRequested, this,
            [this](const QString& actionObjectName)
            {
                closeOverlay(false);
                emit menuActionRequested(actionObjectName);
            });
        connect(content, &FeatureNavigatorContent::pinToggled, this,
            [this](const bool pinned)
            {
                handlePinToggled(pinned);
            });
        connect(content, &FeatureNavigatorContent::toggleRequested, this,
            [this]()
            {
                toggleExpanded();
            });
        connect(content, &FeatureNavigatorContent::searchRequested, this,
            [this]()
            {
                activateFromShortcut();
            });
        connect(content, &FeatureNavigatorContent::railSectionRequested, this,
            [this](const int sectionKey)
            {
                revealFromRail(sectionKey);
            });
        connect(content, &FeatureNavigatorContent::escapeRequested, this,
            [this]()
            {
                handleEscape();
            });
        connect(content, &FeatureNavigatorContent::sectionCollapseChanged, this,
            [this]()
            {
                saveState();
            });

        // ---- 工作区尺寸变化决定窄窗切换与浮层位置；构造期窗口不可见，落定不播动画 ----
        if (workspaceRow != nullptr)
        {
            workspaceRow->installEventFilter(this);
        }
        applyDisplay();
    }

    FeatureNavigator::~FeatureNavigator()
    {
        // 先撤掉应用级过滤，再停掉动画回调（析构期间不能再回到本类成员）。
        setAppFilterInstalled(false);
        if (m_motion != nullptr)
        {
            m_motion->setFrameCallback(nullptr);
            m_motion->setBandFinishedCallback(nullptr);
            m_motion->setAbortPredicate(nullptr);
        }

        // 浮层与动画宿主都是工作区行的子控件，本体可能在其中任一个里，随宿主一并释放。
        if (m_overlaySurface)
        {
            delete m_overlaySurface.data();
        }
        if (m_motionHost)
        {
            delete m_motionHost.data();
        }
    }

    void FeatureNavigator::markKeyboardRegion(QWidget* widget)
    {
        // 让 F6 分区跳转把宿主识别为“功能目录”操作区（名称、顺序与旧版一致）。
        if (widget == nullptr)
        {
            return;
        }
        widget->setProperty("ksword_keyboard_region", true);
        widget->setProperty("ksword_keyboard_region_name", QStringLiteral("功能目录"));
        widget->setProperty("ksword_keyboard_region_order", 30);
    }

    void FeatureNavigator::setPageProvider(PageProvider provider)
    {
        m_pageProvider = std::move(provider);
        requestRefresh();
    }

    void FeatureNavigator::setPersistenceEnabled(const bool enabled)
    {
        m_persistenceEnabled = enabled;
    }

    QWidget* FeatureNavigator::searchEntryWidget() const
    {
        // 窄栏搜索按钮属于统一本体，主窗口据此登记 Ctrl+K 的快捷键提示。
        return m_content ? m_content->searchButton() : nullptr;
    }

    bool FeatureNavigator::isNarrow() const
    {
        // 主窗口不窄于 kNarrowWindowWidth：沿用旧规则，总能固定展开。
        const QWidget* top = window(); // top：主窗口。
        if (top == nullptr || top->width() >= navmetrics::kNarrowWindowWidth)
        {
            return false;
        }
        // 更窄的窗口：按工作区行实际宽度计算，放下面板（含 6px 手柄带）后页面仍不少于 kMinimumWorkspaceWidth 才固定展开。
        const int rowWidth = m_workspaceRow.isNull() ? top->width() : m_workspaceRow->width(); // rowWidth：工作区行宽度。
        return rowWidth - pinnedContentWidth() < navmetrics::kMinimumWorkspaceWidth;
    }

    int FeatureNavigator::maximumPinnedPanelWidth() const
    {
        // 上限：不超过最大宽度与主窗口一半；窄于 kNarrowWindowWidth 时还要给页面留出 kMinimumWorkspaceWidth，
        // 否则拖到一半面板会被自动收起为图标栏。
        const QWidget* top = window(); // top：主窗口。
        if (top == nullptr)
        {
            return navmetrics::kMaximumPanelWidth;
        }
        int upper = std::min(navmetrics::kMaximumPanelWidth, top->width() / 2); // upper：本次拖动允许的最大面板宽度。
        if (top->width() < navmetrics::kNarrowWindowWidth)
        {
            const int rowWidth = m_workspaceRow.isNull() ? top->width() : m_workspaceRow->width(); // rowWidth：工作区行宽度。
            upper = std::min(upper, rowWidth - navmetrics::kColumnGap - navmetrics::kMinimumWorkspaceWidth);
        }
        return std::max(navmetrics::kMinimumPanelWidth, upper);
    }

    bool FeatureNavigator::isPinnedPanelShown() const
    {
        return !m_hidden && m_pinned && !m_collapsed && !isNarrow();
    }

    bool FeatureNavigator::isContentExpanded() const
    {
        return isPinnedPanelShown() || m_overlayOpen;
    }

    bool FeatureNavigator::isNavigatorShown() const
    {
        return !m_hidden;
    }

    void FeatureNavigator::setNavigatorShown(const bool shown)
    {
        // “窗口”菜单开关：先把过渡落定，再切换整列；隐藏整列时同时收起浮层。用户已自行决定呈现，不再自动首次展开。
        if (shown == !m_hidden)
        {
            return;
        }
        finishTransitionNow();
        m_firstRunRevealPending = false;
        m_hidden = !shown;
        if (m_hidden)
        {
            closeOverlay(false);
        }
        applyDisplay();
        saveState();
        emit shownChanged(shown);
    }

    void FeatureNavigator::setAnchorWidget(QWidget* anchor)
    {
        m_anchor = anchor;
    }

    void FeatureNavigator::requestRefresh()
    {
        // 合并同一轮的多个触发；不可见时只记下，等显示或打开浮层时再读快照。
        m_refreshPending = true;
        if (m_refreshQueued || (!isVisible() && !m_overlayOpen))
        {
            return;
        }
        m_refreshQueued = true;
        QTimer::singleShot(0, this, [this]()
        {
            m_refreshQueued = false;
            if (m_refreshPending)
            {
                performRefresh(false);
            }
        });
    }

    void FeatureNavigator::performRefresh(const bool force)
    {
        if (!m_pageProvider)
        {
            return;
        }
        if (!force && !isVisible() && !m_overlayOpen)
        {
            m_refreshPending = true;
            return;
        }
        m_refreshPending = false;

        // 读取快照（只读目录值，不创建页面）交给本体；“当前分组”高亮由本体在未构建时也照常计算。
        m_records = m_pageProvider();
        if (m_content)
        {
            m_content->applyPageRecords(m_records);
        }
    }

    void FeatureNavigator::toggleExpanded()
    {
        // 用户已手动展开或收起：不再自动首次展开。
        m_firstRunRevealPending = false;

        // ---- 浮层开着：收起并归还焦点 ----
        if (m_overlayOpen)
        {
            closeOverlay(true);
            return;
        }

        // ---- 固定面板开着：收起为窄栏（仍保持固定偏好，下次点开回到布局里） ----
        if (isPinnedPanelShown())
        {
            finishOtherTransition(pinnedTransitionKind());
            m_collapsed = true;
            saveState();
            notifyExpandedIfChanged();
            if (canAnimate())
            {
                beginPinnedTransition(false, -1);
                return;
            }
            if (m_content)
            {
                m_content->releaseFocusForRail();
            }
            applyDisplay();
            return;
        }

        // ---- 已固定且窗口够宽：在布局中展开 ----
        if (m_pinned && !m_hidden && !isNarrow())
        {
            finishOtherTransition(pinnedTransitionKind());
            m_collapsed = false;
            saveState();
            notifyExpandedIfChanged();
            if (canAnimate())
            {
                beginPinnedTransition(true, -1);
                return;
            }
            applyDisplay();
            return;
        }

        // ---- 其余情况（未固定、窄窗、整列隐藏）：以浮层展开 ----
        rememberReturnFocus();
        openOverlay(true);
    }

    void FeatureNavigator::activateFromShortcut()
    {
        // Ctrl+K 不改变保存的偏好：可见的固定面板直接聚焦，否则以浮层打开（首次展开随之完成）。
        m_firstRunRevealPending = false;
        rememberReturnFocus();
        if (isPinnedPanelShown())
        {
            if (m_content && !m_content->isBuilt())
            {
                performRefresh(true);
                m_content->ensureBuilt();
            }
            if (m_content)
            {
                m_content->focusFilter();
            }
            return;
        }
        openOverlay(true);
    }

    void FeatureNavigator::revealFromRail(const int sectionKey)
    {
        if (!m_content)
        {
            return;
        }
        // 用户已从窄栏展开：首次展开随之完成。
        m_firstRunRevealPending = false;

        // ---- 已固定且窗口够宽：在布局里展开（P1/P3，带分区定位）；不能动画时瞬时展开再定位 ----
        if (m_pinned && !m_hidden && !isNarrow())
        {
            finishOtherTransition(pinnedTransitionKind());
            const bool wasShown = isPinnedPanelShown() && !isTransitionRunning(); // wasShown：固定面板此前已静止显示。
            m_collapsed = false;
            saveState();
            notifyExpandedIfChanged();
            if (!wasShown && canAnimate())
            {
                beginPinnedTransition(true, sectionKey);
                return;
            }
            applyDisplay();
            if (!m_content->isBuilt())
            {
                performRefresh(true);
            }
            m_content->revealSection(sectionKey);
            return;
        }

        // ---- 否则以浮层展开（O1/O3），同样带分区定位 ----
        if (!m_overlayOpen)
        {
            rememberReturnFocus();
        }
        openOverlay(false, sectionKey);
    }

    void FeatureNavigator::handlePinToggled(const bool pinned)
    {
        // 用户已自行决定呈现，不再自动首次展开。
        m_firstRunRevealPending = false;

        // ---- 固定：立即切到固定面板（不播动画）；窄窗时仍以浮层显示 ----
        if (pinned)
        {
            finishTransitionNow();
            m_pinned = true;
            m_collapsed = false;
            applyDisplay();
            saveState();
            return;
        }

        // ---- 取消固定：固定面板静止或展开中 → 播放收起（P2/P4）；浮层中 → 只更新偏好，浮层保持打开 ----
        const bool collapsingPanel = isPinnedPanelShown(); // collapsingPanel：取消固定前固定面板是否在逻辑上显示。
        if (collapsingPanel)
        {
            finishOtherTransition(pinnedTransitionKind());
        }
        m_pinned = false;
        m_collapsed = true;
        saveState();
        notifyExpandedIfChanged();
        if (collapsingPanel && canAnimate())
        {
            beginPinnedTransition(false, -1);
            return;
        }
        if (collapsingPanel && m_content)
        {
            m_content->releaseFocusForRail();
        }
        applyDisplay();
    }

    void FeatureNavigator::handleEscape()
    {
        // 浮层：收起并归还焦点（筛选文字保留到下次打开）；固定面板：先清筛选，再归还焦点；
        // 窄栏：筛选文字不可见也不生效，直接归还焦点。
        if (m_overlayOpen)
        {
            closeOverlay(true);
            return;
        }
        if (m_content && m_content->isExpandedLayout() && !m_content->filterText().isEmpty())
        {
            m_content->clearFilter();
            return;
        }
        restoreReturnFocus();
    }

    bool FeatureNavigator::isInsideNavigator(const QWidget* widget) const
    {
        // 占位列、浮层、动画宿主（含其中的本体）都算侧栏内部。
        if (widget == nullptr)
        {
            return false;
        }
        if (widget == this || isAncestorOf(widget))
        {
            return true;
        }
        if (m_overlaySurface && (widget == m_overlaySurface.data() || m_overlaySurface->isAncestorOf(widget)))
        {
            return true;
        }
        return m_motionHost && (widget == m_motionHost.data() || m_motionHost->isAncestorOf(widget));
    }

    void FeatureNavigator::rememberReturnFocus()
    {
        // 只记录侧栏以外的焦点；已在侧栏内时保留更早的记录。
        QWidget* focus = QApplication::focusWidget(); // focus：当前焦点控件。
        if (focus != nullptr && !isInsideNavigator(focus))
        {
            m_returnFocus = focus;
        }
    }

    void FeatureNavigator::restoreReturnFocus()
    {
        QWidget* target = m_returnFocus.data(); // target：要归还焦点的控件（取出后清空记录）。
        m_returnFocus.clear();
        if (target != nullptr && target->isVisible() && target->isEnabled())
        {
            target->setFocus(Qt::ShortcutFocusReason);
        }
    }

    void FeatureNavigator::notifyExpandedIfChanged()
    {
        // 逻辑展开状态变化时通知标题栏入口；动画开始时即调用。
        const bool expanded = isContentExpanded(); // expanded：当前逻辑展开状态。
        if (expanded != m_lastExpanded)
        {
            m_lastExpanded = expanded;
            emit expandedChanged(expanded);
        }
    }

    void FeatureNavigator::setAppFilterInstalled(const bool installed)
    {
        // 只在浮层逻辑打开期间监听全局点击与 Esc，平时零开销。
        if (installed == m_appFilterInstalled || qApp == nullptr)
        {
            return;
        }
        if (installed)
        {
            qApp->installEventFilter(this);
        }
        else
        {
            qApp->removeEventFilter(this);
        }
        m_appFilterInstalled = installed;
    }

    void FeatureNavigator::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event != nullptr && event->type() == QEvent::LanguageChange)
        {
            // 文字宽度会变：先把过渡落定；窄栏提示由本体刷新，页面路径随新语言重新读取。
            finishTransitionNow();
            requestRefresh();
        }
    }

    void FeatureNavigator::showEvent(QShowEvent* event)
    {
        QWidget::showEvent(event);
        if (m_refreshPending)
        {
            requestRefresh();
        }
    }

    void FeatureNavigator::resizeEvent(QResizeEvent* event)
    {
        QWidget::resizeEvent(event);
        // 调宽手柄跟随列最右 6px（色带内）。
        m_resizeGrip->setGeometry(width() - navmetrics::kColumnGap, 0, navmetrics::kColumnGap, height());
    }

    bool FeatureNavigator::eventFilter(QObject* watched, QEvent* event)
    {
        if (event == nullptr)
        {
            return QWidget::eventFilter(watched, event);
        }
        const QEvent::Type type = event->type(); // type：本次事件类型。

        // ---- 工作区尺寸变化：先把过渡落定，再处理窄窗切换与浮层跟随（缩放本身不播动画） ----
        if (watched == m_workspaceRow.data() && type == QEvent::Resize)
        {
            finishTransitionNow();
            applyDisplay();
            repositionOverlay();
            return false;
        }

        // ---- 收起/关闭过渡中：本体所在宿主鼠标穿透（色带右侧的点击要落到页面），图标列的点击
        //      因此落在空的停靠色带上。把它转交给本体里该位置的按钮：再点开合或分组图标即可反向或重新展开 ----
        // 收起由第一次点击触发、动画只有 180ms，同位置再点一次会被 Qt 判成双击：第二次按下只以 MouseButtonDblClick
        // 投递（不再有 MouseButtonPress），所以双击事件也按“按下”转交；之后的释放仍由隐式抓取送给停靠色带，不会二次触发。
        const bool pressLike = type == QEvent::MouseButtonPress || type == QEvent::MouseButtonDblClick; // pressLike：按下或双击的第二次按下。
        if (watched == m_dockedSurface && pressLike && isTransitionRunning()
            && !m_transitionExpanding && m_content && m_content->parentWidget() == transitionHost())
        {
            const auto* mouseEvent = static_cast<QMouseEvent*>(event); // mouseEvent：停靠色带上的按下/双击事件。
            // localPos：按下位置换算到本体坐标（本体在过渡宿主里，宿主与本列左缘对齐）。
            const QPoint localPos = m_content->mapFromGlobal(mouseEvent->globalPosition().toPoint());
            // iconColumnRight：图标方块右缘（7 + 32 = 39）。只转交开合、搜索与分组图标所在的这一列；
            // 子项底面从 x = 40 起，收起途中子项可能已近乎透明，不能被点开跳转（与静止窄栏点这里无反应一致）。
            const int iconColumnRight = navmetrics::kIconCellLeft + navmetrics::kIconCellSize;
            if (mouseEvent->button() == Qt::LeftButton && localPos.x() < iconColumnRight)
            {
                QAbstractButton* const button = buttonInContentAt(m_content.data(), localPos); // button：图标列里被点中的按钮。
                if (button != nullptr && button->isEnabled())
                {
                    button->click();
                    return true;
                }
            }
        }

        // ---- 固定面板首帧画出后再构建目录项，避免拖慢启动 ----
        if (watched == m_dockedSurface && type == QEvent::Paint)
        {
            // 新用户：首帧画出时几何已定，再检查窗口能否放下固定面板（不需要时立即返回）。
            queueFirstRunReveal(0);
            if (m_content && !m_content->isBuilt() && !m_buildQueued && isPinnedPanelShown()
                && width() == pinnedContentWidth() && !isTransitionRunning())
            {
                m_buildQueued = true;
                QTimer::singleShot(0, this, [this]()
                {
                    m_buildQueued = false;
                    if (m_content && !m_content->isBuilt() && isPinnedPanelShown())
                    {
                        performRefresh(true);
                        m_content->ensureBuilt();
                    }
                });
            }
            return false;
        }

        // ---- 调宽手柄：拖动改宽度，双击恢复默认（窄窗时不超过上限），松开后保存 ----
        if (watched == m_resizeGrip)
        {
            const auto* mouseEvent = static_cast<QMouseEvent*>(event); // mouseEvent：手柄上的鼠标事件（只读按键与全局坐标）。
            if (type == QEvent::MouseButtonDblClick && mouseEvent->button() == Qt::LeftButton)
            {
                finishTransitionNow();
                m_dragging = false;
                m_panelWidth = std::min(navmetrics::kDefaultPanelWidth, maximumPinnedPanelWidth());
                applyDisplay();
                saveState();
                return true;
            }
            if (type == QEvent::MouseButtonPress && mouseEvent->button() == Qt::LeftButton)
            {
                // 拖动开始前若有过渡先落定（过渡期间手柄本就隐藏，这里只做保险）。
                finishTransitionNow();
                m_dragging = true;
                m_dragStartX = qRound(mouseEvent->globalPosition().x());
                m_dragStartWidth = m_panelWidth;
                return true;
            }
            if (type == QEvent::MouseMove && m_dragging)
            {
                const int upper = maximumPinnedPanelWidth();                                // upper：本次拖动上限。
                const int delta = qRound(mouseEvent->globalPosition().x()) - m_dragStartX;  // delta：相对拖动起点的位移。
                const int nextWidth = std::clamp(m_dragStartWidth + delta, navmetrics::kMinimumPanelWidth, upper); // nextWidth：新面板宽度。
                if (nextWidth != m_panelWidth)
                {
                    m_panelWidth = nextWidth;
                    applyDisplay();
                }
                return true;
            }
            if (type == QEvent::MouseButtonRelease && m_dragging)
            {
                m_dragging = false;
                saveState();
                return true;
            }
        }

        // ---- 浮层逻辑打开期间：点击外部收起，浮层内 Esc 收起并归还焦点 ----
        if (m_overlayOpen && m_appFilterInstalled)
        {
            if (type == QEvent::MouseButtonPress)
            {
                const auto* target = qobject_cast<QWidget*>(watched); // target：被点击的控件。
                // onAnchor：点击落在标题栏入口上（由入口自己的点击处理开合）。
                const bool onAnchor = target != nullptr && m_anchor
                    && (target == m_anchor.data() || m_anchor->isAncestorOf(target));
                // onPopup：点击落在弹出菜单（如筛选框右键菜单）上，不算点击浮层外部，
                // 否则选菜单项的那一下会先把浮层收起，菜单动作作用到已隐藏的控件上。
                const QWidget* targetWindow = target != nullptr ? target->window() : nullptr; // targetWindow：被点击控件所在窗口。
                const bool onPopup = targetWindow != nullptr && targetWindow->windowType() == Qt::Popup;
                if (target != nullptr && !isInsideNavigator(target) && !onAnchor && !onPopup)
                {
                    closeOverlay(false);
                }
            }
            else if (type == QEvent::KeyPress && static_cast<QKeyEvent*>(event)->key() == Qt::Key_Escape)
            {
                const auto* target = qobject_cast<QWidget*>(watched); // target：收到 Esc 的控件。
                if (target != nullptr && m_overlaySurface
                    && (target == m_overlaySurface.data() || m_overlaySurface->isAncestorOf(target)))
                {
                    closeOverlay(true);
                    return true;
                }
            }
        }
        return QWidget::eventFilter(watched, event);
    }
}
