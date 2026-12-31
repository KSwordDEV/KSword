#include "../Framework.h"
#include "PanZoomGraphicsView.h"

#include <QEvent>
#include <QGraphicsItem>
#include <QMouseEvent>
#include <QPainter>
#include <QResizeEvent>
#include <QScrollBar>
#include <QWheelEvent>
#include <algorithm>
#include <cmath>

namespace ks::ui
{
    namespace
    {
        constexpr qreal kMinimumZoom = 0.01; // 大量关系可缩至1%总览，不静默裁剪图元。
        constexpr qreal kMaximumZoom = 4.0; // 放大上限避免坐标与滚动范围无意义增长。
    }

    PanZoomGraphicsView::PanZoomGraphicsView(QWidget* parent) : QGraphicsView(parent)
    {
        // 专业画布自管滚轮缩放，沿用全局滚动器的既有例外入口，防止普通滚轮先被转成纵向滚动。
        setProperty("ksword_disable_smooth_scroll", true);
        setFrameShape(QFrame::NoFrame);
        setAlignment(Qt::AlignCenter);
        setTransformationAnchor(NoAnchor);
        setResizeAnchor(NoAnchor);
        setFocusPolicy(Qt::StrongFocus);
        setRenderHint(QPainter::Antialiasing);
    }

    void PanZoomGraphicsView::setContentBounds(const QRectF& bounds, bool resetView)
    {
        const auto previousCenter = mapToScene(viewport()->rect().center()); // 重建图元前后的视口中心。
        m_contentBounds = bounds.normalized();
        if (resetView)
        {
            endPan();
            resetTransform();
        }
        updateNavigationBounds();
        if (resetView)
        {
            // 新内容先按100%显示左上，避免默认跳到纵向大图中段；总览由显式按钮控制。
            const QPointF halfViewport(viewport()->width() / 2.0, viewport()->height() / 2.0);
            centerOn(m_contentBounds.topLeft() + halfViewport);
        }
        else
        {
            centerOn(previousCenter);
        }
        if (zoomChanged)
        {
            zoomChanged(zoomFactor());
        }
    }

    qreal PanZoomGraphicsView::zoomFactor() const
    {
        return transform().m11();
    }

    void PanZoomGraphicsView::zoomBy(qreal factor)
    {
        if (std::isfinite(factor) && factor > 0)
        {
            zoomAt(zoomFactor() * factor, viewport()->rect().center());
        }
    }

    void PanZoomGraphicsView::fitContent()
    {
        if (m_contentBounds.isEmpty() || viewport()->width() <= 0 || viewport()->height() <= 0)
        {
            return;
        }
        const qreal availableWidth = std::max(1, viewport()->width() - 32); // 四边预留16逻辑像素。
        const qreal availableHeight = std::max(1, viewport()->height() - 32);
        const qreal desired = std::min(availableWidth / m_contentBounds.width(),
            availableHeight / m_contentBounds.height()); // 保持横纵同倍率，不拉伸文字。
        zoomAt(desired, viewport()->rect().center());
        centerOn(m_contentBounds.center());
    }

    void PanZoomGraphicsView::resetZoom()
    {
        zoomAt(1.0, viewport()->rect().center());
    }

    void PanZoomGraphicsView::zoomAt(qreal scale, const QPoint& anchor)
    {
        if (!std::isfinite(scale) || scale <= 0)
        {
            return;
        }
        const qreal next = std::clamp(scale, kMinimumZoom, kMaximumZoom); // 所有入口共享范围。
        if (qFuzzyCompare(next, zoomFactor()))
        {
            return;
        }
        const QPointF sceneAnchor = mapToScene(anchor); // 换变换前冻结鼠标下的场景点。
        const QPointF centerOffset = QPointF(viewport()->rect().center() - anchor) / next;
        QTransform nextTransform; // 不累乘旧矩阵，避免反复放缩积累比例误差。
        nextTransform.scale(next, next);
        setTransform(nextTransform);
        updateNavigationBounds();
        centerOn(sceneAnchor + centerOffset);
        if (zoomChanged)
        {
            zoomChanged(next);
        }
    }

    void PanZoomGraphicsView::updateNavigationBounds()
    {
        const qreal scale = zoomFactor(); // 一个视口的留白使小图和边缘节点也能以鼠标为锚点缩放。
        const qreal horizontal = viewport()->width() / scale;
        const qreal vertical = viewport()->height() / scale;
        setSceneRect(m_contentBounds.adjusted(-horizontal, -vertical, horizontal, vertical));
    }

    void PanZoomGraphicsView::mousePressEvent(QMouseEvent* event)
    {
        auto* hit = itemAt(event->position().toPoint()); // 只有原可选择节点占用左键，线和空白可拖动。
        const bool blank = !hit || !hit->flags().testFlag(QGraphicsItem::ItemIsSelectable);
        if (event->button() == Qt::MiddleButton || (event->button() == Qt::LeftButton && blank))
        {
            m_panButton = event->button();
            m_previousPointer = event->position().toPoint();
            setFocus(Qt::MouseFocusReason);
            viewport()->setCursor(Qt::ClosedHandCursor);
            event->accept();
            return;
        }
        QGraphicsView::mousePressEvent(event);
    }

    void PanZoomGraphicsView::mouseMoveEvent(QMouseEvent* event)
    {
        if (m_panButton != Qt::NoButton)
        {
            if (!event->buttons().testFlag(m_panButton))
            {
                endPan();
            }
            else
            {
                const QPoint position = event->position().toPoint(); // 只改滚动值，节点模型和选择保持不动。
                const QPoint delta = position - m_previousPointer;
                m_previousPointer = position;
                horizontalScrollBar()->setValue(horizontalScrollBar()->value() - delta.x());
                verticalScrollBar()->setValue(verticalScrollBar()->value() - delta.y());
                event->accept();
                return;
            }
        }
        QGraphicsView::mouseMoveEvent(event);
    }

    void PanZoomGraphicsView::mouseReleaseEvent(QMouseEvent* event)
    {
        if (event->button() == m_panButton)
        {
            endPan();
            event->accept();
            return;
        }
        QGraphicsView::mouseReleaseEvent(event);
    }

    void PanZoomGraphicsView::endPan()
    {
        m_panButton = Qt::NoButton;
        viewport()->unsetCursor();
    }

    void PanZoomGraphicsView::wheelEvent(QWheelEvent* event)
    {
        // 普通滚轮即缩放；触控板像素滚动保留二维平移，不把横向手势误认为缩小。
        const QPoint pixels = event->pixelDelta(); // 高精度设备提供独立的二维增量。
        if (!pixels.isNull() && !event->modifiers().testFlag(Qt::ControlModifier))
        {
            horizontalScrollBar()->setValue(horizontalScrollBar()->value() - pixels.x());
            verticalScrollBar()->setValue(verticalScrollBar()->value() - pixels.y());
        }
        else if (event->angleDelta().y() != 0)
        {
            const qreal steps = event->angleDelta().y() / 120.0; // 保留小于一格的高精度角度，不按符号跳变。
            zoomAt(zoomFactor() * std::pow(1.2, std::clamp(steps, -8.0, 8.0)),
                event->position().toPoint());
        }
        else
        {
            QGraphicsView::wheelEvent(event);
            return;
        }
        event->accept();
    }

    void PanZoomGraphicsView::resizeEvent(QResizeEvent* event)
    {
        const QSize previousSize = event->oldSize(); // 事件到达时viewport已变大，旧尺寸才对应原可见中心。
        const QPoint previousCenter = previousSize.isValid()
            ? QPoint(previousSize.width() / 2, previousSize.height() / 2) : viewport()->rect().center();
        const QPointF center = mapToScene(previousCenter); // 布局变化不重置用户手动比例和原中心。
        QGraphicsView::resizeEvent(event);
        updateNavigationBounds();
        centerOn(center);
    }

    bool PanZoomGraphicsView::viewportEvent(QEvent* event)
    {
        if (event->type() == QEvent::UngrabMouse || event->type() == QEvent::Hide)
        {
            endPan();
        }
        return QGraphicsView::viewportEvent(event);
    }
}
