#include "./SpotlightTour.h"

#include "./NavigationHighlight.h"
#include "./NavigationReveal.h"
#include "./SpotlightBubble.h"
#include "./SpotlightGeometry.h"
#include "./ThemeBinding.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QApplication>
#include <QContextMenuEvent>
#include <QCoreApplication>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QRegion>
#include <QTimer>
#include <QWheelEvent>

namespace
{
    // 布局与外观常量（几何细节见 SpotlightGeometry）。
    constexpr int kPreferredBubbleWidth = 360;  // 气泡首选宽度（逻辑像素），窄窗时收缩。
    constexpr int kRingInset = 3;               // 点击穿透时，光圈开口内缩的像素数（保证环完整绘制）。
    constexpr int kRingPaintMargin = 4;         // 双色环向光圈外的绘制范围，局部重绘时使用。
    constexpr int kFlashDelayMs = 120;          // 进入步骤后等待布局稳定再点亮目标的延时。
    constexpr int kFailureCloseDelayMs = 4000;  // 保存失败提示自动关闭的延时。
    constexpr int kDimAlphaLight = 110;         // 浅色主题遮罩透明度（0-255）。
    constexpr int kDimAlphaDark = 150;          // 深色主题遮罩透明度（深色界面需要更重的压暗）。
}

namespace ks::ui
{
    SpotlightTour::SpotlightTour(QWidget* host, const QString& tourId)
        : QWidget(host)
        , m_host(host)
        , m_tourId(tourId)
        , m_relayoutTimer(new QTimer(this))
    {
        // 遮罩层：普通子控件，自绘半透明，不填充背景、不获取焦点，默认隐藏。
        setObjectName(QStringLiteral("ksSpotlightTour"));
        setAttribute(Qt::WA_NoSystemBackground);
        setAutoFillBackground(false);
        setFocusPolicy(Qt::NoFocus);
        hide();

        // 说明气泡作为遮罩子控件：随遮罩一起置顶、一起销毁。
        m_bubble = new SpotlightBubble(this);
        connect(m_bubble, &SpotlightBubble::skipRequested, this, &SpotlightTour::skip);
        connect(m_bubble, &SpotlightBubble::backRequested, this, &SpotlightTour::back);
        connect(m_bubble, &SpotlightBubble::nextRequested, this, &SpotlightTour::next);

        // 0ms 单次定时器：同一轮事件里的多次尺寸/位置变化只重新布局一次。
        m_relayoutTimer->setSingleShot(true);
        m_relayoutTimer->setInterval(0);
        connect(m_relayoutTimer, &QTimer::timeout, this, &SpotlightTour::layoutNow);

        // 主题绑定：遮罩与光圈在绘制时求值主题色，换肤后只需重绘。
        const QPointer<SpotlightTour> guard(this);
        BindWidgetTheme(this, [guard]()
        {
            if (guard)
            {
                guard->update();
            }
        });
    }

    SpotlightTour::~SpotlightTour()
    {
        // 析构通常源于宿主销毁：此时不再发信号、不访问宿主，事件过滤器与连接由 Qt 自动解除。
        m_running = false;
    }

    QString SpotlightTour::tourId() const
    {
        return m_tourId;
    }

    void SpotlightTour::setGuideVersion(const int version)
    {
        m_guideVersion = qMax(0, version);
    }

    int SpotlightTour::guideVersion() const
    {
        return m_guideVersion;
    }

    void SpotlightTour::setSteps(const QVector<SpotlightStep>& steps)
    {
        // 运行中替换步骤会让历史栈与当前索引失效，因此直接忽略。
        if (m_running)
        {
            return;
        }
        m_steps = steps;
    }

    void SpotlightTour::setReservedAreaProvider(std::function<QRect(QWidget* host)> provider)
    {
        m_reservedAreaProvider = std::move(provider);
        scheduleRelayout();
    }

    bool SpotlightTour::start(const int from)
    {
        // 前置条件：未在运行、宿主可见、至少有一个步骤。
        if (m_running || m_host.isNull() || m_steps.isEmpty() || !m_host->isVisible())
        {
            return false;
        }

        // 重置运行状态，并记录开始前的焦点以便结束时归还。
        m_running = true;
        m_closing = false;
        m_history.clear();
        m_skipped.clear();
        m_current = -1;
        m_target.clear();
        m_hole = QRect();
        m_lastSaveError.clear();
        m_returnFocus = QApplication::focusWidget();
        m_titleBar = m_host->window()->findChild<QWidget*>(QStringLiteral("ksCustomTitleBar"));

        // 监听宿主变化与全局焦点变化（焦点被移到遮罩下方时拉回气泡）。
        m_host->installEventFilter(this);
        m_focusConnection = connect(qApp, &QApplication::focusChanged, this, &SpotlightTour::handleFocusChanged);

        // 覆盖宿主全区域；首帧前完成气泡与按钮的主题准备，避免先闪旧样式。
        setGeometry(m_host->rect());
        PrepareWidgetThemeBindingsForShow(this);
        show();
        raise();

        // 找到第一个可展示的步骤；一个都没有时以 Aborted 结束且不写入进度。
        if (!activateForward(qMax(0, from)))
        {
            if (m_running)
            {
                teardown(SpotlightOutcome::Aborted);
            }
            return false;
        }
        GuideProgress::markShownThisSession(m_tourId);
        return true;
    }

    void SpotlightTour::next()
    {
        if (!m_running)
        {
            return;
        }
        // 保存失败提示状态下任何前进操作都视为关闭。
        if (m_closing)
        {
            teardown(m_pendingOutcome);
            return;
        }
        // 后面再没有可展示的步骤时视为走完。
        if (!activateForward(m_current + 1) && m_running)
        {
            finish(SpotlightOutcome::Completed);
        }
    }

    void SpotlightTour::back()
    {
        if (!m_running || m_closing || m_history.size() < 2)
        {
            return;
        }

        // 从倒数第二个历史步骤起向前寻找仍可展示的步骤，并截断历史栈。
        for (int position = static_cast<int>(m_history.size()) - 2; position >= 0; --position)
        {
            const int index = m_history.at(position); // 候选的历史步骤索引。
            if (tryActivate(index))
            {
                m_history.resize(position + 1);
                presentCurrent();
                return;
            }
            if (!m_running)
            {
                return;
            }
            m_skipped.insert(index);
        }

        // 之前的步骤都已不可展示：保留当前步骤，只把它当作新的起点（隐藏“上一步”）。
        if (m_current >= 0)
        {
            m_history = {m_current};
            renderBubble();
            scheduleRelayout();
        }
    }

    void SpotlightTour::skip()
    {
        finish(SpotlightOutcome::Skipped);
    }

    void SpotlightTour::abort()
    {
        if (m_running)
        {
            teardown(SpotlightOutcome::Aborted);
        }
    }

    bool SpotlightTour::isRunning() const
    {
        return m_running;
    }

    int SpotlightTour::currentStepIndex() const
    {
        return m_running ? m_current : -1;
    }

    QString SpotlightTour::lastSaveError() const
    {
        return m_lastSaveError;
    }

    bool SpotlightTour::activateForward(const int index)
    {
        // 依次尝试 index 及其后的步骤；不可展示的登记为已跳过。
        for (int candidate = qMax(0, index); candidate < m_steps.size(); ++candidate)
        {
            if (!m_running)
            {
                return false;
            }
            if (tryActivate(candidate))
            {
                m_history.append(candidate);
                presentCurrent();
                return true;
            }
            m_skipped.insert(candidate);
        }
        return false;
    }

    bool SpotlightTour::tryActivate(const int index)
    {
        if (index < 0 || index >= m_steps.size() || m_host.isNull())
        {
            return false;
        }

        // 拷贝步骤：准备动作期间调用方可能触发其他逻辑，不持有容器内引用。
        const SpotlightStep step = m_steps.at(index);
        if (step.prepare)
        {
            step.prepare();
            // 准备动作可能切换页面：先同步处理挂起的布局请求，避免用旧几何判定可见性。
            QCoreApplication::sendPostedEvents(nullptr, QEvent::LayoutRequest);
            if (!m_running || m_host.isNull())
            {
                return false;
            }
        }

        // 绑定控件的步骤：目标必须存在、可见、与宿主同窗口，再滚动到可见位置。
        QWidget* target = nullptr; // 本步骤解析出的目标控件。
        if (step.target)
        {
            target = step.target();
            if (!isTargetCandidate(target))
            {
                return false;
            }
            ScrollAncestorsToWidget(target);
        }

        // 非居中步骤必须能算出非空光圈（可见区域为空即跳过）。
        const bool centred = !step.target && !step.rect;
        if (!centred && computeHole(step, target).isEmpty())
        {
            return false;
        }

        // 激活成功：记录当前步骤与目标，撤销该步骤可能残留的“已跳过”标记。
        m_current = index;
        m_target = target;
        m_skipped.remove(index);
        return true;
    }

    void SpotlightTour::presentCurrent()
    {
        if (!m_running || m_current < 0 || m_current >= m_steps.size())
        {
            return;
        }

        // 渲染文字后立即同步布局，确保首帧光圈与气泡位置正确。
        renderBubble();
        m_relayoutTimer->stop();
        layoutNow();
        m_bubble->focusPrimaryButton();

        // 进入步骤时短暂点亮目标（遵守界面动画与系统动画开关）；矩形步骤只靠光圈标示。
        const quint64 serial = ++m_stepSerial; // 本次步骤序号，切换后作废延时任务。
        if (!m_target.isNull() && !m_steps.at(m_current).rect)
        {
            QTimer::singleShot(kFlashDelayMs, this, [this, serial]()
            {
                if (m_running && !m_closing && serial == m_stepSerial && m_target && m_target->isVisible())
                {
                    FlashNavigationTarget(m_target, NavigationHighlightKind::Region);
                }
            });
        }
        emit stepChanged(m_current, m_steps.at(m_current).id);
    }

    void SpotlightTour::renderBubble()
    {
        if (m_current < 0 || m_current >= m_steps.size())
        {
            return;
        }

        // 文本在渲染时按当前语言翻译；计数按“已展示 + 预计剩余”计算，被跳过的步骤不计入。
        const SpotlightStep& step = m_steps.at(m_current);
        const int remaining = laterCandidateCount(m_current + 1); // 预计后续可展示步骤数。
        SpotlightBubbleState state;
        state.title = step.titleSource.isEmpty() ? QString() : ks::i18n::sourceText(step.titleSource);
        state.body = step.bodySource.isEmpty() ? QString() : ks::i18n::sourceText(step.bodySource);
        state.position = static_cast<int>(m_history.size());
        state.total = state.position + remaining;
        state.canGoBack = m_history.size() > 1;
        state.isLast = remaining == 0;
        state.persistent = m_guideVersion > 0;
        m_bubble->present(state);
    }

    int SpotlightTour::laterCandidateCount(const int fromIndex) const
    {
        // 统计 fromIndex 之后可能展示的步骤数，用于计数与判断是否显示“完成”。
        int count = 0; // 可能展示的后续步骤数量。
        for (int index = qMax(0, fromIndex); index < m_steps.size(); ++index)
        {
            if (isPotentiallyPresentable(index))
            {
                ++count;
            }
        }
        return count;
    }

    bool SpotlightTour::isPotentiallyPresentable(const int index) const
    {
        const SpotlightStep& step = m_steps.at(index);
        // 有准备动作的步骤无法在不执行它的情况下预判，按可展示计。
        if (step.prepare)
        {
            return true;
        }
        // 只给矩形的步骤：矩形与宿主相交即可展示；居中步骤总是可展示。
        if (!step.target)
        {
            return !step.rect || (m_host && !step.rect(m_host).intersected(m_host->rect()).isEmpty());
        }
        // 绑定控件的步骤：只检查存在、可见、同窗口（滚动区内的目标进入步骤时会被滚出来）。
        return isTargetCandidate(step.target());
    }

    void SpotlightTour::scheduleRelayout()
    {
        if (m_running && !m_relayoutTimer->isActive())
        {
            m_relayoutTimer->start();
        }
    }

    void SpotlightTour::layoutNow()
    {
        if (!m_running || m_host.isNull())
        {
            return;
        }

        // 遮罩始终覆盖宿主全区域。
        if (geometry() != m_host->rect())
        {
            setGeometry(m_host->rect());
        }

        // 重新计算当前步骤的光圈；目标消失时退化为居中气泡，文字保持不变。
        const QRect previousHole = m_hole; // 上一次的光圈，用于只重绘发生变化的区域。
        m_hole = QRect();
        bool passClicks = false; // 本次布局是否让光圈内点击穿透到目标。
        if (!m_closing && m_current >= 0 && m_current < m_steps.size())
        {
            const SpotlightStep& step = m_steps.at(m_current);
            const bool centred = !step.target && !step.rect;
            if (!centred)
            {
                // 目标被销毁（例如页面重建）时重新定位一次。
                if (step.target && m_target.isNull())
                {
                    m_target = step.target();
                }
                if (!step.target || isTargetCandidate(m_target))
                {
                    m_hole = computeHole(step, m_target);
                }
                passClicks = step.passClicksToTarget && m_hole.isValid();
            }
        }

        // 更新监听链、放置气泡、更新点击区域，最后置顶（盖过宿主的缩放边框等覆盖层）。
        rebuildWatchers();
        placeBubble();
        updateHitMask(passClicks);
        raise();

        // 只重绘新旧光圈及其双色环所在区域；遮罩其余部分没有变化，不整窗重绘。
        if (previousHole != m_hole)
        {
            if (previousHole.isValid())
            {
                update(previousHole.adjusted(-kRingPaintMargin, -kRingPaintMargin, kRingPaintMargin, kRingPaintMargin));
            }
            if (m_hole.isValid())
            {
                update(m_hole.adjusted(-kRingPaintMargin, -kRingPaintMargin, kRingPaintMargin, kRingPaintMargin));
            }
        }
    }

    void SpotlightTour::placeBubble()
    {
        // 可用区域：宿主内缩留白，贴顶的自绘标题栏整体排除（标题栏空隙是窗口拖动区）。
        const QRect reserved = reservedArea(); // 气泡禁入区域（通常是自绘标题栏）。
        const QRect area = spotlight::BubbleArea(rect(), reserved);

        // 气泡尺寸：首选宽度受可用宽度限制，高度按换行后的内容计算。
        const int bubbleWidth = qMax(1, qMin(kPreferredBubbleWidth, area.width()));
        const int bubbleHeight = m_bubble->heightForBubbleWidth(bubbleWidth);
        const QSize bubbleSize(bubbleWidth, bubbleHeight);

        // 位置：光圈下方 → 右侧 → 左侧 → 上方，放不下时取遮挡最少的角落；无光圈时居中。
        const QRect chosen = spotlight::PlaceBubble(area, m_hole, reserved, bubbleSize);

        // 应用几何并保持气泡在遮罩内最上层。
        if (m_bubble->geometry() != chosen)
        {
            m_bubble->setGeometry(chosen);
        }
        if (!m_bubble->isVisible())
        {
            m_bubble->show();
        }
        m_bubble->raise();
    }

    void SpotlightTour::updateHitMask(const bool passClicks)
    {
        // 默认整块遮罩吞掉点击；只有步骤要求时才在光圈处开口。
        if (!passClicks || !m_hole.isValid())
        {
            if (!mask().isEmpty())
            {
                clearMask();
            }
            return;
        }

        // 开口比光圈内缩几个像素，保证双色环完整绘制；气泡区域必须保留在遮罩内。
        const QRegion hitRegion = spotlight::HitMaskRegion(rect(), m_hole, kRingInset, m_bubble->geometry());
        if (mask() != hitRegion)
        {
            setMask(hitRegion);
        }
    }

    QRect SpotlightTour::computeHole(const SpotlightStep& step, QWidget* target) const
    {
        if (m_host.isNull())
        {
            return QRect();
        }

        // 目标的可见部分（已扣除滚动区、父容器裁剪）；Qt 判定无可见区域时直接放弃。
        QRect area; // 宿主坐标系下的高亮区域。
        if (target != nullptr)
        {
            if (target->visibleRegion().isEmpty())
            {
                return QRect();
            }
            area = spotlight::VisibleRectInHost(target, m_host);
            if (area.isEmpty())
            {
                return QRect();
            }
        }

        // 调用方提供的矩形（如表头某一节）；同时有目标时只取两者交集。
        if (step.rect)
        {
            const QRect provided = step.rect(m_host);
            area = target != nullptr ? provided.intersected(area) : provided;
        }

        // 限制在宿主内并外扩留白；外扩后再次裁剪，避免光圈越出遮罩。
        area = area.intersected(m_host->rect());
        if (area.isEmpty())
        {
            return QRect();
        }
        const int padding = qMax(0, step.padding);
        return area.adjusted(-padding, -padding, padding, padding).intersected(m_host->rect());
    }

    QRect SpotlightTour::reservedArea() const
    {
        if (m_host.isNull())
        {
            return QRect();
        }

        // 调用方指定的禁入区域优先。
        if (m_reservedAreaProvider)
        {
            return m_reservedAreaProvider(m_host).intersected(m_host->rect());
        }

        // 默认：同窗口内可见的自绘标题栏，换算到宿主坐标。
        if (m_titleBar.isNull() || !m_titleBar->isVisible())
        {
            return QRect();
        }
        return spotlight::WidgetRectInHost(m_titleBar, m_host).intersected(m_host->rect());
    }

    bool SpotlightTour::isTargetCandidate(const QWidget* target) const
    {
        // 目标必须存在、可见、尺寸非零、与宿主同窗口，且不能是引导自身的一部分。
        return target != nullptr
            && !m_host.isNull()
            && target->isVisible()
            && target->width() > 0
            && target->height() > 0
            && target->window() == m_host->window()
            && target != this
            && !isAncestorOf(target);
    }

    void SpotlightTour::rebuildWatchers()
    {
        // 期望的监听链：目标及其祖先，直到顶层窗口（不含）。
        QVector<QWidget*> desired;
        QWidget* target = m_target.data(); // 当前目标；为空时不监听任何祖先。
        if (target != nullptr && !m_closing)
        {
            for (QWidget* current = target; current != nullptr && !current->isWindow(); current = current->parentWidget())
            {
                desired.append(current);
            }
        }

        // 与现有监听链一致时不做任何改动，避免每次布局都重装过滤器。
        bool unchanged = desired.size() == m_watchedWidgets.size();
        for (int index = 0; unchanged && index < desired.size(); ++index)
        {
            unchanged = m_watchedWidgets.at(index).data() == desired.at(index);
        }
        if (unchanged)
        {
            return;
        }

        // 重装监听链，并在目标被销毁时安排一次重新布局（退化为居中或重新定位）。
        clearWatchers();
        for (QWidget* widget : desired)
        {
            if (widget != m_host.data())
            {
                widget->installEventFilter(this);
            }
            m_watchedWidgets.append(QPointer<QWidget>(widget));
        }
        if (target != nullptr)
        {
            m_targetDestroyedConnection = connect(target, &QObject::destroyed, this, &SpotlightTour::scheduleRelayout);
        }
    }

    void SpotlightTour::clearWatchers()
    {
        // 卸下全部祖先链过滤器（宿主自身的过滤器由 start/teardown 管理）。
        for (const QPointer<QWidget>& widget : std::as_const(m_watchedWidgets))
        {
            if (!widget.isNull() && widget.data() != m_host.data())
            {
                widget->removeEventFilter(this);
            }
        }
        m_watchedWidgets.clear();
        if (m_targetDestroyedConnection)
        {
            disconnect(m_targetDestroyedConnection);
            m_targetDestroyedConnection = QMetaObject::Connection();
        }
    }

    void SpotlightTour::handleFocusChanged(QWidget* oldWidget, QWidget* newWidget)
    {
        Q_UNUSED(oldWidget);
        if (!m_running || newWidget == nullptr || m_host.isNull())
        {
            return;
        }

        // 焦点仍在气泡内、在其他窗口（对话框/弹出菜单）、或不在遮罩覆盖范围内时不干预。
        if (newWidget == m_bubble || m_bubble->isAncestorOf(newWidget) || newWidget->window() != window())
        {
            return;
        }
        if (newWidget != m_host.data() && !m_host->isAncestorOf(newWidget))
        {
            return;
        }

        // 叠在遮罩上方的面板（如用户主动打开的功能目录）保留焦点。
        if (isStackedAboveTour(newWidget))
        {
            return;
        }

        // 允许点击穿透的步骤：目标内部获得焦点属于预期操作。
        const bool passClicks = m_current >= 0 && m_current < m_steps.size() && m_steps.at(m_current).passClicksToTarget;
        if (passClicks && !m_target.isNull() && (newWidget == m_target.data() || m_target->isAncestorOf(newWidget)))
        {
            return;
        }

        // 焦点落到被遮住的页面：排队拉回气泡主按钮（不在焦点切换过程中重入）。
        QTimer::singleShot(0, this, [this]()
        {
            if (m_running && m_bubble->isVisible())
            {
                m_bubble->focusPrimaryButton();
            }
        });
    }

    bool SpotlightTour::isStackedAboveTour(QWidget* widget) const
    {
        // 找到 widget 在宿主下的直接分支，比较它与遮罩在兄弟列表中的先后（越靠后越在上层）。
        QWidget* host = parentWidget(); // 遮罩的父控件即宿主。
        QWidget* branch = widget;       // widget 所在的宿主直接子分支。
        while (branch != nullptr && branch->parentWidget() != host)
        {
            branch = branch->parentWidget();
        }
        if (host == nullptr || branch == nullptr || branch == this)
        {
            return false;
        }
        const QObjectList& siblings = host->children();
        return siblings.indexOf(branch) > siblings.indexOf(const_cast<SpotlightTour*>(this));
    }

    void SpotlightTour::finish(const SpotlightOutcome outcome)
    {
        if (!m_running)
        {
            return;
        }
        // 保存失败提示状态下再次结束：直接关闭并发出原先的结果。
        if (m_closing)
        {
            teardown(m_pendingOutcome);
            return;
        }

        // 完成与跳过都写入进度；写入失败时先在气泡内提示一行，再自动关闭。
        if ((outcome == SpotlightOutcome::Completed || outcome == SpotlightOutcome::Skipped) && m_guideVersion > 0)
        {
            QString errorText; // GuideProgress 返回的技术性错误码文本。
            if (!GuideProgress::record(m_tourId, m_guideVersion, outcome, &errorText))
            {
                m_lastSaveError = errorText;
                enterSaveFailure(outcome);
                return;
            }
        }
        teardown(outcome);
    }

    void SpotlightTour::enterSaveFailure(const SpotlightOutcome outcome)
    {
        // 进入提示状态：撤掉光圈与监听，气泡居中显示一行状态和“关闭”。
        m_closing = true;
        m_pendingOutcome = outcome;
        const quint64 serial = ++m_stepSerial; // 作废之前步骤的延时点亮任务。
        clearWatchers();
        m_bubble->showSaveFailure(ks::i18n::sourceText(QStringLiteral("无法保存引导进度，下次启动可能再次显示。")));
        m_relayoutTimer->stop();
        layoutNow();
        m_bubble->focusPrimaryButton();

        // 用户不操作时自动关闭；会话标记已登记，本次运行不会再自动弹出。
        QTimer::singleShot(kFailureCloseDelayMs, this, [this, serial]()
        {
            if (m_running && m_closing && serial == m_stepSerial)
            {
                teardown(m_pendingOutcome);
            }
        });
    }

    void SpotlightTour::teardown(const SpotlightOutcome outcome)
    {
        if (!m_running)
        {
            return;
        }

        // 先标记结束并作废所有延时任务，再解除监听。
        m_running = false;
        m_closing = false;
        ++m_stepSerial;
        m_relayoutTimer->stop();
        if (m_focusConnection)
        {
            disconnect(m_focusConnection);
            m_focusConnection = QMetaObject::Connection();
        }
        clearWatchers();
        if (!m_host.isNull())
        {
            m_host->removeEventFilter(this);
        }

        // 隐藏前记录焦点是否在气泡内，只有这种情况才把焦点还给开始前的控件。
        QWidget* focus = QApplication::focusWidget(); // 当前焦点控件。
        const bool focusInside = focus != nullptr && (focus == m_bubble || m_bubble->isAncestorOf(focus));
        m_bubble->hide();
        if (!mask().isEmpty())
        {
            clearMask();
        }
        hide();

        // 清空运行状态，保留步骤表与版本号以便重播。
        m_hole = QRect();
        m_target.clear();
        m_current = -1;
        m_history.clear();
        m_skipped.clear();
        const QPointer<QWidget> returnFocus = m_returnFocus; // 开始前的焦点控件（可能已销毁）。
        m_returnFocus.clear();
        if (focusInside && !returnFocus.isNull() && returnFocus->isVisible() && returnFocus->isEnabled()
            && returnFocus->window() == window())
        {
            returnFocus->setFocus(Qt::OtherFocusReason);
        }
        emit finished(outcome);
    }

    bool SpotlightTour::handleTourKey(QKeyEvent* event)
    {
        // 只处理不带 Ctrl/Alt/Meta 的导航键；其余按键交给默认流程。
        const Qt::KeyboardModifiers modifiers = event->modifiers() & ~Qt::KeypadModifier;
        if (!m_running || modifiers != Qt::NoModifier)
        {
            return false;
        }
        const int key = event->key(); // 本次按下的键。
        const bool navigationKey = key == Qt::Key_Escape || key == Qt::Key_Right || key == Qt::Key_Left
            || key == Qt::Key_Return || key == Qt::Key_Enter;
        if (!navigationKey)
        {
            return false;
        }

        // 导航键的自动重复直接吞掉，避免按住方向键一口气跳过多步。
        if (event->isAutoRepeat())
        {
            return true;
        }
        if (key == Qt::Key_Escape)
        {
            skip();
        }
        else if (key == Qt::Key_Left)
        {
            back();
        }
        else
        {
            next();
        }
        return true;
    }

    void SpotlightTour::paintEvent(QPaintEvent* event)
    {
        Q_UNUSED(event);
        if (!m_running)
        {
            return;
        }

        // 遮罩：整块矩形减去圆角光圈（奇偶填充），颜色按深浅主题调整透明度。
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        const int radius = spotlight::HoleRadius(m_hole); // 光圈圆角（小目标自动收小）。
        QPainterPath shade;
        shade.setFillRule(Qt::OddEvenFill);
        shade.addRect(QRectF(rect()));
        if (m_hole.isValid())
        {
            shade.addRoundedRect(QRectF(m_hole), radius, radius);
        }
        const int dimAlpha = KswordTheme::IsDarkModeEnabled() ? kDimAlphaDark : kDimAlphaLight;
        painter.fillPath(shade, QColor(0, 0, 0, dimAlpha));

        // 光圈双色环：外层表面色宽环 + 内层强调色细环，在表格、图片和透明背景上都可辨。
        if (m_hole.isValid())
        {
            QColor surface = KswordTheme::SurfaceColor(); // 外环颜色，强制不透明。
            surface.setAlpha(255);
            const QColor accent = KswordTheme::EnsureTextContrast(KswordTheme::PrimaryAccentColor(), surface, 3.0);
            painter.setBrush(Qt::NoBrush);
            painter.setPen(QPen(surface, 4));
            painter.drawRoundedRect(QRectF(m_hole), radius, radius);
            painter.setPen(QPen(accent, 2));
            painter.drawRoundedRect(QRectF(m_hole), radius, radius);
        }
    }

    bool SpotlightTour::eventFilter(QObject* watched, QEvent* event)
    {
        if (!m_running)
        {
            return QWidget::eventFilter(watched, event);
        }
        const QEvent::Type type = event->type();

        // 宿主：尺寸、显示、窗口状态、缩放比例变化都需要重新布局；被程序隐藏则中止引导。
        if (watched == m_host.data())
        {
            switch (type)
            {
            case QEvent::Resize:
            case QEvent::Show:
            case QEvent::WindowStateChange:
            case QEvent::DevicePixelRatioChange:
            case QEvent::LayoutDirectionChange:
                scheduleRelayout();
                break;
            case QEvent::Hide:
                // 最小化产生的是系统自发隐藏，窗口仍算可见；只有真正被隐藏才中止。
                if (!event->spontaneous())
                {
                    QTimer::singleShot(0, this, [this]()
                    {
                        if (m_running && (m_host.isNull() || !m_host->isVisible()))
                        {
                            teardown(SpotlightOutcome::Aborted);
                        }
                    });
                }
                break;
            default:
                break;
            }
            return QWidget::eventFilter(watched, event);
        }

        // 目标及其祖先：位置、尺寸、显隐或父级变化都会改变光圈位置。
        switch (type)
        {
        case QEvent::Move:
        case QEvent::Resize:
        case QEvent::Show:
        case QEvent::Hide:
        case QEvent::ParentChange:
            scheduleRelayout();
            break;
        default:
            break;
        }
        return QWidget::eventFilter(watched, event);
    }

    void SpotlightTour::keyPressEvent(QKeyEvent* event)
    {
        // 气泡按钮未消费的导航键在这里处理；其余按键继续向上传递。
        if (handleTourKey(event))
        {
            event->accept();
            return;
        }
        QWidget::keyPressEvent(event);
    }

    void SpotlightTour::changeEvent(QEvent* event)
    {
        // 语言切换：重新翻译气泡（或保存失败提示）并按新文字长度重新布局。
        if (event->type() == QEvent::LanguageChange && m_running)
        {
            if (m_closing)
            {
                m_bubble->showSaveFailure(ks::i18n::sourceText(QStringLiteral("无法保存引导进度，下次启动可能再次显示。")));
            }
            else
            {
                renderBubble();
            }
            scheduleRelayout();
        }
        QWidget::changeEvent(event);
    }

    void SpotlightTour::mousePressEvent(QMouseEvent* event)
    {
        // 遮罩吞掉点击；保存失败提示状态下点击任意处即关闭。
        event->accept();
        if (m_running && m_closing)
        {
            teardown(m_pendingOutcome);
        }
    }

    void SpotlightTour::mouseReleaseEvent(QMouseEvent* event)
    {
        event->accept();
    }

    void SpotlightTour::mouseDoubleClickEvent(QMouseEvent* event)
    {
        event->accept();
    }

    void SpotlightTour::wheelEvent(QWheelEvent* event)
    {
        // 遮罩下方的页面不随滚轮滚动，避免光圈与目标错位。
        event->accept();
    }

    void SpotlightTour::contextMenuEvent(QContextMenuEvent* event)
    {
        // 不把右键菜单请求传给宿主，避免在遮罩下弹出页面菜单。
        event->accept();
    }
}
