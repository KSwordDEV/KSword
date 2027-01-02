#include "./FloatingScrollbars.h"
#include "./UiAnimationGate.h"

#include "../theme.h"

#include <QAbstractScrollArea>
#include <QApplication>
#include <QEvent>
#include <QDynamicPropertyChangeEvent>
#include <QHash>
#include <QHoverEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QPointer>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QTimer>
#include <QVariant>
#include <QVariantAnimation>
#include <QVector>
#include <QWheelEvent>

#include <algorithm>
#include <cmath>

namespace
{
    // 属性与对象名用于幂等安装、页面例外和独立回归定位，不属于用户可见文本。
    constexpr char kControllerName[] = "ksword_floating_scrollbar_controller";
    constexpr char kInstalledProperty[] = "KSWORD_FLOATING_SCROLLBARS_INSTALLED";
    constexpr char kPreserveNativeProperty[] = "ksword_preserve_native_scrollbars";
    constexpr char kFrozenPaneProperty[] = "KSWORD_TABLE_INTERACTION_FROZEN_PANE_AUXILIARY";
    constexpr char kComparisonSourceProperty[] = "KSWORD_TABLE_INTERACTION_COMPARISON_SOURCE_ACTIVE";
    constexpr char kStyleBegin[] = "/* KSWORD_FLOATING_SCROLLBAR_BEGIN */";
    constexpr char kStyleEnd[] = "/* KSWORD_FLOATING_SCROLLBAR_END */";
    constexpr int kIdleDelayMs = 1100; // 停止交互后短暂保留位置线，随后让出内容边缘。
    constexpr int kFadeDurationMs = 180; // 淡出时间不依赖表格刷新频率。

    // 移除本组件拥有的片段，保留页面后来追加或重设的全部其他样式。
    QString withoutOwnedStyle(QString style)
    {
        const QString begin = QString::fromLatin1(kStyleBegin);
        const QString end = QString::fromLatin1(kStyleEnd);
        qsizetype start = style.indexOf(begin);
        while (start >= 0)
        {
            const qsizetype finish = style.indexOf(end, start + begin.size());
            if (finish < 0)
            {
                break;
            }
            style.remove(start, finish + end.size() - start);
            start = style.indexOf(begin);
        }
        return style;
    }

    // 仅将原生条的布局厚度归零；不强改 AlwaysOff，不替换条或解绑业务连接。
    QString collapsedStyle(const QString& original, Qt::Orientation orientation)
    {
        const QString dimensions = orientation == Qt::Vertical
            ? QStringLiteral("width:0px;min-width:0px;max-width:0px;")
            : QStringLiteral("height:0px;min-height:0px;max-height:0px;");
        return withoutOwnedStyle(original) + QString::fromLatin1(kStyleBegin)
            + QStringLiteral("QScrollBar {") + dimensions
            + QStringLiteral("border:0px;padding:0px;margin:0px;}")
            + QString::fromLatin1(kStyleEnd);
    }

    // 冻结辅助窗格从主表同步偏移，显式原生例外由页面拥有，均不接管外观。
    bool preservesNative(const QAbstractScrollArea* area)
    {
        return area == nullptr || area->property(kPreserveNativeProperty).toBool()
            || area->property(kFrozenPaneProperty).toBool();
    }

    // 仅显式策略属性影响浮条；探针、业务状态与其它主题拥有者的属性由各自处理。
    bool affectsFloatingScrollbars(const QEvent* event)
    {
        const QByteArray name = static_cast<const QDynamicPropertyChangeEvent*>(event)->propertyName();
        return name == kPreserveNativeProperty || name == kFrozenPaneProperty
            || name == kComparisonSourceProperty;
    }

    // 视觉条保留 QAbstractSlider 的信号协议，仅替换鼠标映射和绘制。
    class FloatingScrollbar final : public QScrollBar
    {
    public:
        explicit FloatingScrollbar(Qt::Orientation orientation, QWidget* parent)
            : QScrollBar(orientation, parent)
        {
            setObjectName(orientation == Qt::Vertical
                ? QStringLiteral("ksword_floating_vertical_scrollbar")
                : QStringLiteral("ksword_floating_horizontal_scrollbar"));
            setFocusPolicy(Qt::NoFocus);
            setMouseTracking(true);
            setAutoFillBackground(false);
            // 透明条仍需Qt恢复下面的视口像素，否则滚动拷贝/淡出会留下旧滑块残影。
            setAttribute(Qt::WA_NoSystemBackground, false);
            setAttribute(Qt::WA_OpaquePaintEvent, false);
            setStyleSheet(QStringLiteral("QScrollBar{background:transparent;border:0;}"));
            setAttribute(Qt::WA_TransparentForMouseEvents, true);
            m_idleTimer.setSingleShot(true);
            m_idleTimer.setInterval(kIdleDelayMs);
            m_fade.setDuration(kFadeDurationMs);
            connect(&m_idleTimer, &QTimer::timeout, this, [this]()
            {
                if (m_available && !interactionHeld())
                {
                    m_fade.setStartValue(m_opacity);
                    m_fade.setEndValue(0.0);
                    if (ks::ui::AreUiAnimationsEnabled())
                    {
                        m_fade.start();
                    }
                    else
                    {
                        // 关闭界面动画时直接淡出到位，不做逐帧过渡。
                        m_opacity = 0.0;
                        refreshBackdrop();
                        update();
                    }
                }
            });
            connect(&m_fade, &QVariantAnimation::valueChanged, this, [this](const QVariant& value)
            {
                m_opacity = value.toReal();
                refreshBackdrop(); // 透明度变小前恢复同一窄带，不能在旧亮线之上累积混色。
                update();
            });
            connect(&m_fade, &QVariantAnimation::finished, this, [this]()
            {
                if (!interactionHeld())
                {
                    // 完全隐藏后整个命中带一并退出，不拦截下面单元格或复制按钮。
                    setAttribute(Qt::WA_TransparentForMouseEvents, true);
                    refreshBackdrop();
                    hide();
                }
            });
            hide();
        }

        // 保存原生事件目标；滚轮仍交原条上的全局平滑滚动或 Qt 自身处理。
        void setSource(QScrollBar* source)
        {
            m_source = source;
        }

        // 倍率只控制画出的线和命中带，不改原生 value/pageStep 的单位。
        void setScale(qreal scale)
        {
            if (!qFuzzyCompare(m_scale, scale))
            {
                m_scale = scale;
                refreshBackdrop(); // 线宽随缩放变化时清理旧覆盖像素。
                update();
            }
        }

        int hitThickness() const
        {
            return std::max(4, qRound(10.0 * m_scale));
        }

        // 布局刷新只改变可用状态；内容重绘不会重启空闲计时，避免常驻亮线。
        void setAvailable(bool available)
        {
            if (m_available == available)
            {
                return;
            }
            m_available = available;
            if (available)
            {
                reveal();
                return;
            }
            m_idleTimer.stop();
            m_fade.stop();
            m_opacity = 0.0;
            m_hovered = false;
            m_nearEdge = false;
            setAttribute(Qt::WA_TransparentForMouseEvents, true);
            refreshBackdrop();
            hide();
        }

        // 滚动或接近内容边缘时立即恢复；只控制视觉，不更改原条状态。
        void reveal()
        {
            if (!m_available)
            {
                return;
            }
            m_fade.stop();
            m_opacity = 1.0;
            setAttribute(Qt::WA_TransparentForMouseEvents, false);
            show();
            raise();
            refreshBackdrop();
            update();
            armIdleTimer();
        }

        // 视口悬停事件让隐藏条可发现，无需保留一块不可见的鼠标窗口。
        void setNearEdge(bool nearby)
        {
            if (m_nearEdge == nearby)
            {
                return;
            }
            m_nearEdge = nearby;
            if (nearby)
            {
                reveal();
            }
            else
            {
                armIdleTimer();
            }
        }

        // 表格的scroll位图拷贝可能包含悬浮条；只失效覆盖窄带，保留其余内容的滚动快路。
        // 无同步repaint/processEvents，多个变化仍由Qt在下一帧合并；Paint本身不再排刷新。
        void refreshBackdrop()
        {
            auto* area = qobject_cast<QAbstractScrollArea*>(parentWidget()); // 覆盖层的原始滚动宿主。
            QWidget* viewport = area != nullptr ? area->viewport() : nullptr; // 允许业务替换实际视口。
            if (viewport == nullptr || !viewport->isVisible())
            {
                return;
            }
            const QPoint origin = viewport->mapTo(area, QPoint()); // 将兄弟覆盖层坐标转换到视口。
            const QRect dirty = geometry().translated(-origin).intersected(viewport->rect());
            if (!dirty.isEmpty())
            {
                viewport->update(dirty); // 同时擦掉被滚动复制的旧位置及当前滑块下方的像素。
            }
        }

    protected:
        void paintEvent(QPaintEvent*) override
        {
            if (maximum() <= minimum())
            {
                return;
            }
            const QRectF thumb = thumbRect();
            const qreal width = std::max(1.0, (m_hovered || isSliderDown() ? 5.0 : 3.0) * m_scale);
            QRectF line = thumb;
            if (orientation() == Qt::Vertical)
            {
                line.setLeft((this->width() - width) / 2.0);
                line.setWidth(width);
            }
            else
            {
                line.setTop((height() - width) / 2.0);
                line.setHeight(width);
            }
            // 使用当前宿主 palette 校准主题强调色，独立深浅浮窗也保持可见。
            const QPalette::ColorGroup group = isEnabled() ? QPalette::Active : QPalette::Disabled;
            const QColor color = KswordTheme::EnsureTextContrast(
                palette().color(group, QPalette::Highlight), palette().color(group, QPalette::Base), 3.0);
            QPainter painter(this);
            painter.setRenderHint(QPainter::Antialiasing);
            painter.setOpacity(m_opacity);
            painter.setPen(Qt::NoPen);
            painter.setBrush(color);
            painter.drawRoundedRect(line, width / 2.0, width / 2.0);
        }

        void enterEvent(QEnterEvent* event) override
        {
            m_hovered = true;
            reveal();
            QScrollBar::enterEvent(event);
        }

        void leaveEvent(QEvent* event) override
        {
            m_hovered = false;
            m_nearEdge = false;
            armIdleTimer();
            refreshBackdrop(); // 悬停结束后线宽缩小，旧宽度覆盖的像素也需要恢复。
            update();
            QScrollBar::leaveEvent(event);
        }

        void mousePressEvent(QMouseEvent* event) override
        {
            if (event->button() != Qt::LeftButton || maximum() <= minimum())
            {
                event->ignore();
                return;
            }
            const QRectF thumb = thumbRect();
            reveal();
            const qreal point = axisPoint(event->position());
            m_dragOffset = thumb.contains(event->position())
                ? point - axisStart(thumb) : axisLength(thumb) / 2.0;
            const QPointer<FloatingScrollbar> alive(this);
            setSliderDown(true);
            if (alive.isNull())
            {
                return;
            }
            // 滑块按下会同步原条 sliderPressed，现有动画先停止再接收拖动。
            dragTo(point);
            event->accept();
        }

        void mouseMoveEvent(QMouseEvent* event) override
        {
            if (!isSliderDown())
            {
                event->ignore();
                return;
            }
            dragTo(axisPoint(event->position()));
            event->accept();
        }

        void mouseReleaseEvent(QMouseEvent* event) override
        {
            if (event->button() == Qt::LeftButton && isSliderDown())
            {
                const QPointer<FloatingScrollbar> alive(this);
                dragTo(axisPoint(event->position()));
                if (alive.isNull())
                {
                    return;
                }
                setSliderDown(false);
                if (alive.isNull())
                {
                    return;
                }
                update();
                armIdleTimer();
                event->accept();
                return;
            }
            event->ignore();
        }

        void hideEvent(QHideEvent* event) override
        {
            m_hovered = false;
            // 比较态、页面关闭或策略改变中断拖动时，也必须释放原条 sliderDown。
            if (isSliderDown())
            {
                setSliderDown(false);
            }
            QScrollBar::hideEvent(event);
        }

        void wheelEvent(QWheelEvent* event) override
        {
            reveal();
            const QPointer<QScrollBar> source = m_source;
            if (source.isNull())
            {
                event->ignore();
                return;
            }
            // 原样转发保留轴向、修饰键、触控板增量与嵌套边界传播，不造第二套动画。
            QCoreApplication::sendEvent(source.data(), event);
        }

    private:
        // 鼠标在边缘、滑块上或正在拖动时始终可见，停止后才安排一次淡出。
        bool interactionHeld() const
        {
            return m_hovered || m_nearEdge || isSliderDown();
        }

        void armIdleTimer()
        {
            m_idleTimer.stop();
            if (m_available && !interactionHeld() && isVisible())
            {
                m_idleTimer.start();
            }
        }

        // 以下坐标辅助统一横纵轴；RTL 横轴沿用原生条的方向语义。
        qreal axisPoint(const QPointF& point) const
        {
            return orientation() == Qt::Vertical ? point.y() : point.x();
        }

        qreal axisStart(const QRectF& rect) const
        {
            return orientation() == Qt::Vertical ? rect.top() : rect.left();
        }

        qreal axisLength(const QRectF& rect) const
        {
            return orientation() == Qt::Vertical ? rect.height() : rect.width();
        }

        bool reversed() const
        {
            return invertedAppearance()
                != (orientation() == Qt::Horizontal && layoutDirection() == Qt::RightToLeft);
        }

        QRectF thumbRect() const
        {
            const qreal extent = orientation() == Qt::Vertical ? height() : width();
            const double range = static_cast<double>(static_cast<qint64>(maximum()) - minimum());
            const double page = std::max(0, pageStep());
            const qreal length = std::min(extent, std::max(24.0 * m_scale,
                range + page > 0.0 ? extent * page / (range + page) : extent));
            double ratio = range > 0.0
                ? (static_cast<double>(sliderPosition()) - minimum()) / range : 0.0;
            if (reversed())
            {
                ratio = 1.0 - ratio;
            }
            const qreal start = std::clamp(ratio, 0.0, 1.0) * std::max(0.0, extent - length);
            return orientation() == Qt::Vertical
                ? QRectF(0.0, start, width(), length) : QRectF(start, 0.0, length, height());
        }

        void dragTo(qreal point)
        {
            const QRectF thumb = thumbRect();
            const qreal extent = orientation() == Qt::Vertical ? height() : width();
            const qreal travel = extent - axisLength(thumb);
            if (travel <= 0.0)
            {
                return;
            }
            double ratio = std::clamp((point - m_dragOffset) / travel, 0.0, 1.0);
            if (reversed())
            {
                ratio = 1.0 - ratio;
            }
            // 先以 64 位计算量程，比例映射不会在 INT_MAX 或负量程端点溢出。
            const qint64 range = static_cast<qint64>(maximum()) - minimum();
            const qint64 position = static_cast<qint64>(minimum())
                + std::llround(ratio * static_cast<double>(range));
            setSliderPosition(static_cast<int>(std::clamp(position,
                static_cast<qint64>(minimum()), static_cast<qint64>(maximum()))));
        }

        QPointer<QScrollBar> m_source; // 唯一业务滚动条，销毁或替换后自动失效。
        qreal m_scale = 1.0;          // 当前浮窗倍率。
        qreal m_dragOffset = 0.0;     // 鼠标在滑块内部的按下位置。
        qreal m_opacity = 0.0;       // 仅滑块绘制淡出，父视口不参与透明动画。
        QTimer m_idleTimer;          // 无交互时只触发一次，不轮询全部滚动区域。
        QVariantAnimation m_fade;    // 只在短暂淡出期间运行。
        bool m_hovered = false;      // 悬停时仅加粗视觉线，不改命中带。
        bool m_nearEdge = false;     // 隐藏后仍由视口悬停事件提供边缘发现。
        bool m_available = false;    // 页面策略与滚动范围是否允许显示此轴。
    };

    // 一个区域只拥有一个控制器，两个视觉条不占其 viewport 布局尺寸。
    class FloatingScrollbarController final : public QObject
    {
    public:
        explicit FloatingScrollbarController(QAbstractScrollArea* area)
            : QObject(area), m_area(area)
        {
            setObjectName(QString::fromLatin1(kControllerName));
            area->installEventFilter(this);
        }

    private:
        // updateGeometry 在可见视口确实溢出时调用；axis 为原生条下标，无返回值。
        void createOverlay(int axis)
        {
            auto* overlay = new FloatingScrollbar(axis == 0 ? Qt::Vertical : Qt::Horizontal, m_area.data()); // 新建的视觉条由滚动区持有。
            m_overlays[axis] = overlay;
            overlay->setSource(m_sources[axis].data());

            // 把拖动状态和位置交给同轴原生滚动条，保留原对象的业务信号。
            connect(overlay, &QScrollBar::sliderPressed, this, [this, axis]()
            {
                if (!m_sources[axis].isNull())
                {
                    m_sources[axis]->setSliderDown(true);
                }
            });
            connect(overlay, &QScrollBar::sliderReleased, this, [this, axis]()
            {
                if (!m_sources[axis].isNull())
                {
                    m_sources[axis]->setSliderDown(false);
                }
            });
            // position 是拖动位置，value 是已提交值；原生条仍决定追踪规则。
            connect(overlay, &QScrollBar::sliderMoved, this, [this, axis](int position)
            {
                if (!m_sources[axis].isNull())
                {
                    m_sources[axis]->setSliderPosition(position);
                }
            });
            connect(overlay, &QScrollBar::valueChanged, this, [this, axis](int value)
            {
                if (!m_sources[axis].isNull())
                {
                    m_sources[axis]->setValue(value);
                }
            });
            // 首次定位前带入完整的量程、样式和缩放。
            mirrorSource(axis);
        }

    public:
        void setScale(qreal scale)
        {
            m_scale = std::clamp(std::isfinite(scale) ? scale : 1.0, 0.25, 3.0);
            refresh();
        }

        void setInsets(const QMargins& insets)
        {
            m_insets = QMargins(std::max(0, insets.left()), std::max(0, insets.top()),
                std::max(0, insets.right()), std::max(0, insets.bottom()));
            refresh();
        }

        // 原条与视口均可能被业务重建，每次刷新先核验身份，再同步数值和几何。
        void refresh()
        {
            if (m_area.isNull() || m_updating)
            {
                return;
            }
            m_updating = true;
            if (m_viewport != m_area->viewport())
            {
                if (!m_viewport.isNull())
                {
                    m_viewport->removeEventFilter(this);
                    if (!m_viewportHadHover)
                    {
                        m_viewport->setAttribute(Qt::WA_Hover, false);
                    }
                }
                m_viewport = m_area->viewport();
                m_stackingDirty = true;
                if (!m_viewport.isNull())
                {
                    // 悬停事件可沿内容子控件传播；不修改页面自身的 mouseTracking。
                    m_viewportHadHover = m_viewport->testAttribute(Qt::WA_Hover);
                    m_viewport->setAttribute(Qt::WA_Hover, true);
                    m_viewport->installEventFilter(this);
                }
            }
            bindSource(0, m_area->verticalScrollBar());
            bindSource(1, m_area->horizontalScrollBar());
            const bool enabled = !preservesNative(m_area.data());
            if (m_area->property(kInstalledProperty).toBool() != enabled)
            {
                m_area->setProperty(kInstalledProperty, enabled);
            }
            for (int axis = 0; axis < 2; ++axis)
            {
                QScrollBar* source = m_sources[axis].data();
                if (source != nullptr)
                {
                    const QString style = enabled
                        ? collapsedStyle(source->styleSheet(), source->orientation())
                        : withoutOwnedStyle(source->styleSheet());
                    if (style != source->styleSheet())
                    {
                        source->setStyleSheet(style);
                    }
                    mirrorSource(axis);
                }
            }
            updateGeometry(enabled);
            m_updating = false;
        }

    protected:
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            switch (event->type())
            {
            case QEvent::MouseMove:
                if (watched == m_viewport.data() && !m_area.isNull())
                {
                    const auto* mouse = static_cast<QMouseEvent*>(event);
                    updateEdgeProximity(m_viewport->mapTo(m_area.data(), mouse->position().toPoint()));
                }
                break;
            case QEvent::HoverEnter:
            case QEvent::HoverMove:
                if (watched == m_viewport.data() && !m_area.isNull())
                {
                    const auto* hover = static_cast<QHoverEvent*>(event);
                    updateEdgeProximity(m_viewport->mapTo(m_area.data(), hover->position().toPoint()));
                }
                break;
            case QEvent::HoverLeave:
            case QEvent::Leave:
                if (watched == m_viewport.data())
                {
                    for (const QPointer<FloatingScrollbar>& overlay : m_overlays)
                    {
                        if (overlay)
                        {
                            overlay->setNearEdge(false);
                        }
                    }
                }
                break;
            case QEvent::Wheel:
                // 到达边界时数值可能不变；仍短暂显示位置反馈，不消费滚轮事件。
                if (watched == m_viewport.data())
                {
                    for (const QPointer<FloatingScrollbar>& overlay : m_overlays)
                    {
                        if (overlay)
                        {
                            overlay->reveal();
                        }
                    }
                }
                break;
            case QEvent::Resize:
            case QEvent::LayoutRequest:
            case QEvent::Show:
            case QEvent::Hide:
            case QEvent::StyleChange:
            case QEvent::PaletteChange:
            case QEvent::FontChange:
            case QEvent::LayoutDirectionChange:
            case QEvent::EnabledChange:
                scheduleRefresh();
                break;
            case QEvent::ChildAdded:
            case QEvent::ChildRemoved:
                m_stackingDirty = true;
                scheduleRefresh();
                break;
            case QEvent::DynamicPropertyChange:
                if (affectsFloatingScrollbars(event)) scheduleRefresh();
                break;
            case QEvent::Paint:
                // 原生条的步长/追踪开关没有变化信号；只在实际状态落后时补同步。
                // 不对每一帧无条件刷新，避免视觉条 update() 自己形成绘制循环。
                for (int axis = 0; axis < 2; ++axis)
                {
                    const QScrollBar* source = m_sources[axis].data();
                    const QScrollBar* overlay = m_overlays[axis].data();
                    if (source != nullptr && overlay != nullptr
                        && (source->pageStep() != overlay->pageStep()
                            || source->singleStep() != overlay->singleStep()
                            || source->hasTracking() != overlay->hasTracking()
                            || source->invertedAppearance() != overlay->invertedAppearance()
                            || source->invertedControls() != overlay->invertedControls()))
                    {
                        scheduleRefresh();
                        break;
                    }
                }
                break;
            default:
                break;
            }
            return false;
        }

    private:
        // 在原视口内探测实际浮条旁的窄区域，隐藏时不会添加透明鼠标捕获窗口。
        void updateEdgeProximity(const QPoint& point)
        {
            const int margin = std::max(2, qRound(4.0 * m_scale));
            for (const QPointer<FloatingScrollbar>& overlay : m_overlays)
            {
                if (!overlay)
                {
                    continue;
                }
                const QRect nearby = overlay->geometry().adjusted(-margin, -margin, margin, margin);
                overlay->setNearEdge(nearby.contains(point));
            }
        }

        // 原条替换后仅恢复旧条自己的样式片段，不干涉任何业务连接。
        void bindSource(int axis, QScrollBar* source)
        {
            if (m_sources[axis] == source)
            {
                return;
            }
            for (const QMetaObject::Connection& connection : m_connections[axis])
            {
                disconnect(connection);
            }
            m_connections[axis].clear();
            if (!m_sources[axis].isNull())
            {
                QScrollBar* oldSource = m_sources[axis].data();
                oldSource->removeEventFilter(this);
                oldSource->setStyleSheet(withoutOwnedStyle(oldSource->styleSheet()));
            }
            m_sources[axis] = source;
            if (m_overlays[axis])
            {
                m_overlays[axis]->setSource(source);
            }
            if (source == nullptr)
            {
                return;
            }
            source->installEventFilter(this);
            const auto changed = [this]() { scheduleRefresh(); };
            const auto scrolled = [this, axis]()
            {
                if (m_overlays[axis])
                {
                    m_overlays[axis]->reveal();
                }
                // 横向滚动也会复制纵向条，纵向滚动也会复制横向条；两轴窄带一起失效。
                for (const QPointer<FloatingScrollbar>& overlay : m_overlays)
                {
                    if (overlay != nullptr && overlay->isVisible()) overlay->refreshBackdrop();
                }
                scheduleRefresh();
            };
            m_connections[axis].append(connect(source, &QScrollBar::rangeChanged, this, changed));
            m_connections[axis].append(connect(source, &QScrollBar::valueChanged, this, scrolled));
            m_connections[axis].append(connect(source, &QScrollBar::sliderMoved, this, scrolled));
            m_connections[axis].append(connect(source, &QObject::destroyed, this, changed));
        }

        // 屏蔽视觉镜像的回写信号，原条业务观察者仍完整收到源对象自己的变化。
        void mirrorSource(int axis)
        {
            QScrollBar* source = m_sources[axis].data();
            FloatingScrollbar* overlay = m_overlays[axis].data();
            if (source == nullptr || overlay == nullptr)
            {
                return;
            }
            // 行数/步长更新未必触发valueChanged，也可能改变滑块长度或位置。
            const bool thumbChanged = overlay->minimum() != source->minimum()
                || overlay->maximum() != source->maximum()
                || overlay->pageStep() != source->pageStep()
                || overlay->value() != source->value()
                || overlay->invertedAppearance() != source->invertedAppearance();
            const QSignalBlocker blocker(overlay);
            overlay->setRange(source->minimum(), source->maximum());
            overlay->setPageStep(source->pageStep());
            overlay->setSingleStep(source->singleStep());
            overlay->setTracking(source->hasTracking());
            overlay->setInvertedAppearance(source->invertedAppearance());
            overlay->setInvertedControls(source->invertedControls());
            overlay->setValue(source->value());
            overlay->setSliderPosition(source->sliderPosition());
            overlay->setLayoutDirection(m_area->layoutDirection());
            overlay->setEnabled(m_area->isEnabled() && source->isEnabled());
            if (overlay->palette() != m_area->palette())
            {
                overlay->setPalette(m_area->palette());
            }
            overlay->setScale(m_scale);
            if (thumbChanged) overlay->refreshBackdrop();
        }

        void updateGeometry(bool enabled)
        {
            const bool sourceSuspended = m_area->property(kComparisonSourceProperty).toBool();
            const bool visible = enabled && !sourceSuspended && m_area->isVisible()
                && !m_viewport.isNull() && m_viewport->isVisible();
            bool show[2] = { false, false };
            if (visible)
            {
                show[0] = m_area->verticalScrollBarPolicy() != Qt::ScrollBarAlwaysOff
                    && !m_sources[0].isNull() && m_sources[0]->maximum() > m_sources[0]->minimum();
                show[1] = m_area->horizontalScrollBarPolicy() != Qt::ScrollBarAlwaysOff
                    && !m_sources[1].isNull() && m_sources[1]->maximum() > m_sources[1]->minimum();
            }
            QRect content;
            if (!m_viewport.isNull())
            {
                content = QRect(m_viewport->mapTo(m_area.data(), QPoint(0, 0)), m_viewport->size());
                content.adjust(m_insets.left(), m_insets.top(), -m_insets.right(), -m_insets.bottom());
            }
            if (content.isEmpty())
            {
                show[0] = show[1] = false;
            }
            // 只有符合原可见条件的轴才创建浮条；现有轴仍沿用原显隐和拾取逻辑。
            for (int axis = 0; axis < 2; ++axis)
            {
                if (show[axis] && !m_overlays[axis])
                {
                    createOverlay(axis);
                }
            }
            const int verticalWidth = show[0] ? std::min(content.width(), m_overlays[0]->hitThickness()) : 0;
            const int horizontalHeight = show[1] ? std::min(content.height(), m_overlays[1]->hitThickness()) : 0;
            const bool rightToLeft = m_area->layoutDirection() == Qt::RightToLeft;
            for (int axis = 0; axis < 2; ++axis)
            {
                FloatingScrollbar* overlay = m_overlays[axis].data();
                if (!show[axis])
                {
                    if (overlay != nullptr)
                    {
                        overlay->setAvailable(false);
                    }
                    continue;
                }
                // 两轴相交处留空，不覆盖表头、动作条或冻结区，也不改视口留白。
                const QRect geometry = axis == 0
                    ? QRect(rightToLeft ? content.left() : content.right() - verticalWidth + 1,
                        content.top(), verticalWidth,
                        std::max(0, content.height() - horizontalHeight))
                    : QRect(content.left() + (rightToLeft ? verticalWidth : 0),
                        content.bottom() - horizontalHeight + 1,
                        std::max(0, content.width() - verticalWidth), horizontalHeight);
                const bool geometryChanged = overlay->geometry() != geometry;
                overlay->setGeometry(geometry);
                overlay->setAvailable(!geometry.isEmpty());
                if (overlay->isVisible() && (geometryChanged || m_stackingDirty))
                {
                    overlay->raise();
                }
                // 数值、palette、倍率、显隐与几何的 setter 自己失效；无变化不重绘透明覆盖层。
            }
            m_stackingDirty = false;
        }

        void scheduleRefresh()
        {
            if (m_pending || m_updating)
            {
                return;
            }
            m_pending = true;
            // 在当前原生事件栈返回后刷新，避免 setStyleSheet 的同步布局重入。
            QTimer::singleShot(0, this, [this]()
            {
                m_pending = false;
                refresh();
            });
        }

        QPointer<QAbstractScrollArea> m_area;       // 控制器唯一宿主。
        QPointer<QWidget> m_viewport;              // 可被 GPU 回退等业务替换的实际视口。
        QPointer<QScrollBar> m_sources[2];         // 两轴的原生业务条。
        QPointer<FloatingScrollbar> m_overlays[2]; // 两轴按需创建的视觉条。
        QVector<QMetaObject::Connection> m_connections[2]; // 原条更换时解除自己的连接。
        QMargins m_insets;                        // 页面右缘动作等显式避让距离。
        qreal m_scale = 1.0;                       // 当前浮窗内容倍率。
        bool m_stackingDirty = true;              // 仅子控件/视口身份或几何变化才恢复覆盖次序。
        bool m_pending = false;                   // 合并同一轮事件循环的布局刷新。
        bool m_updating = false;                  // 屏蔽样式应用产生的同步事件。
        bool m_viewportHadHover = false;          // 视口替换时恢复原先的悬停事件开关。
    };

    // 无 Q_OBJECT 的控制器用对象名定位后做 C++ 类型核验，不依赖新增 moc。
    FloatingScrollbarController* controllerFor(const QAbstractScrollArea* area)
    {
        if (area == nullptr)
        {
            return nullptr;
        }
        return dynamic_cast<FloatingScrollbarController*>(area->findChild<QObject*>(
            QString::fromLatin1(kControllerName), Qt::FindDirectChildrenOnly));
    }

    // 全局仅负责发现真正的 QAbstractScrollArea；自有 QChartView(QFrame)不进入此路径。
    class GlobalFloatingScrollbarFilter final : public QObject
    {
    public:
        explicit GlobalFloatingScrollbarFilter(QApplication* application)
            : QObject(application)
        {
            application->installEventFilter(this);
            for (QWidget* widget : QApplication::allWidgets())
            {
                if (auto* area = qobject_cast<QAbstractScrollArea*>(widget))
                {
                    queueInstall(area);
                }
            }
        }

    protected:
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (event->type() == QEvent::DynamicPropertyChange && !affectsFloatingScrollbars(event))
            {
                return false;
            }
            switch (event->type())
            {
            case QEvent::Polish:
            case QEvent::Show:
            case QEvent::LayoutRequest:
            case QEvent::ChildAdded:
            case QEvent::ChildRemoved:
            case QEvent::StyleChange:
            case QEvent::PaletteChange:
            case QEvent::DynamicPropertyChange:
                for (QWidget* widget = qobject_cast<QWidget*>(watched); widget != nullptr;
                    widget = widget->parentWidget())
                {
                    if (auto* area = qobject_cast<QAbstractScrollArea*>(widget))
                    {
                        queueInstall(area);
                        break;
                    }
                    if (widget->isWindow())
                    {
                        break;
                    }
                }
                break;
            default:
                break;
            }
            return false;
        }

    private:
        void queueInstall(QAbstractScrollArea* area)
        {
            // 已安装区域由自己的控制器合并刷新；全局发现器不再成为第二个刷新拥有者。
            if (controllerFor(area) != nullptr || m_pending.contains(area))
            {
                return;
            }
            const QPointer<QAbstractScrollArea> guarded(area);
            m_pending.insert(area, guarded);
            // QObject 构造期间的 ChildAdded 不立即判断子类；下一轮才安装，防止半构造接管。
            QTimer::singleShot(0, this, [this, guarded, area]()
            {
                m_pending.remove(area);
                if (!guarded.isNull())
                {
                    ks::ui::InstallFloatingScrollbars(guarded.data());
                }
            });
        }

        QHash<QAbstractScrollArea*, QPointer<QAbstractScrollArea>> m_pending; // 延迟发现去重。
    };

    QPointer<GlobalFloatingScrollbarFilter> g_filter; // 应用销毁时失效的唯一发现器。
}

namespace ks::ui
{
    void InstallGlobalFloatingScrollbars(QApplication* application)
    {
        if (application != nullptr && g_filter.isNull())
        {
            g_filter = new GlobalFloatingScrollbarFilter(application);
        }
    }

    void InstallFloatingScrollbars(QAbstractScrollArea* area)
    {
        if (area == nullptr)
        {
            return;
        }
        FloatingScrollbarController* controller = controllerFor(area);
        if (controller == nullptr)
        {
            if (preservesNative(area)
                || (area->verticalScrollBarPolicy() == Qt::ScrollBarAlwaysOff
                    && area->horizontalScrollBarPolicy() == Qt::ScrollBarAlwaysOff))
            {
                return;
            }
            controller = new FloatingScrollbarController(area);
        }
        controller->refresh();
    }

    void RefreshFloatingScrollbars(QAbstractScrollArea* area)
    {
        InstallFloatingScrollbars(area);
    }

    void SetFloatingScrollbarScale(QAbstractScrollArea* area, qreal scale)
    {
        InstallFloatingScrollbars(area);
        if (FloatingScrollbarController* controller = controllerFor(area))
        {
            controller->setScale(scale);
        }
    }

    void SetFloatingScrollbarInsets(QAbstractScrollArea* area, const QMargins& insets)
    {
        InstallFloatingScrollbars(area);
        if (FloatingScrollbarController* controller = controllerFor(area))
        {
            controller->setInsets(insets);
        }
    }

    bool HasFloatingScrollbars(const QAbstractScrollArea* area)
    {
        return controllerFor(area) != nullptr && !preservesNative(area)
            && area->property(kInstalledProperty).toBool();
    }
}
