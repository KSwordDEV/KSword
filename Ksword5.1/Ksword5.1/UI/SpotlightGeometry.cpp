#include "./SpotlightGeometry.h"

#include <QPainterPath>
#include <QPoint>
#include <QPolygon>
#include <QWidget>

#include <algorithm>
#include <array>
#include <limits>

namespace
{
    // 布局常量。
    constexpr int kAreaMargin = 12;     // 气泡与宿主边缘、标题栏之间的最小留白。
    constexpr int kBubbleGap = 12;      // 气泡与光圈之间的间距。
    constexpr int kHoleMaxRadius = 8;   // 光圈圆角上限，与共享内容面一致。

    // clampInt：
    // - 作用：把 value 限制在 [low, high]；high 小于 low 时返回 low（区域比对象还小时贴左/上）；
    // - 传入 value/low/high：待限制值与上下界；传出：限制后的值。
    int clampInt(const int value, const int low, const int high)
    {
        if (high < low)
        {
            return low;
        }
        return std::clamp(value, low, high);
    }

    // clampInto：
    // - 作用：平移矩形使其尽量完整落在 area 内（尺寸不变）；
    // - 传入 rectangle：待平移矩形；area：允许区域；传出：平移后的矩形。
    QRect clampInto(QRect rectangle, const QRect& area)
    {
        rectangle.moveLeft(clampInt(rectangle.left(), area.left(), area.right() - rectangle.width() + 1));
        rectangle.moveTop(clampInt(rectangle.top(), area.top(), area.bottom() - rectangle.height() + 1));
        return rectangle;
    }

    // overlapArea：
    // - 作用：计算两个矩形的重叠面积，用于在放不下时挑选遮挡光圈最少的位置；
    // - 传入 first/second：两个矩形；传出：重叠像素面积（无重叠为 0）。
    qint64 overlapArea(const QRect& first, const QRect& second)
    {
        const QRect overlap = first.intersected(second);
        return overlap.isEmpty() ? 0 : static_cast<qint64>(overlap.width()) * overlap.height();
    }

    // reservedTouchesTop：
    // - 作用：判断禁入区域是否贴着宿主顶边（自绘标题栏的典型形态）；
    // - 传入 hostRect：宿主矩形；reserved：禁入区域；传出：贴顶时返回 true。
    bool reservedTouchesTop(const QRect& hostRect, const QRect& reserved)
    {
        return reserved.isValid() && reserved.top() <= hostRect.top() + kAreaMargin;
    }
}

namespace ks::ui::spotlight
{
    QRect VisibleRectInHost(QWidget* target, QWidget* host)
    {
        if (target == nullptr || host == nullptr || target->window() != host->window())
        {
            return QRect();
        }

        // 沿父链逐级平移并与父控件矩形求交，得到目标在窗口坐标系中的可见矩形。
        QWidget* window = target->window(); // 目标与宿主共同的顶层窗口。
        QRect clip(QPoint(0, 0), target->size());
        for (QWidget* current = target; current != window; current = current->parentWidget())
        {
            QWidget* parent = current->parentWidget(); // 当前层的父控件。
            if (parent == nullptr)
            {
                return QRect();
            }
            clip.translate(current->pos());
            clip = clip.intersected(parent->rect());
            if (clip.isEmpty())
            {
                return QRect();
            }
        }

        // 从窗口坐标换算到宿主坐标。
        return QRect(host->mapFrom(window, clip.topLeft()), clip.size());
    }

    QRect WidgetRectInHost(QWidget* widget, QWidget* host)
    {
        if (widget == nullptr || host == nullptr || widget->window() != host->window())
        {
            return QRect();
        }

        // 先映射到共同的顶层窗口，再从窗口映射到宿主。
        QWidget* window = host->window(); // 宿主与控件共同的顶层窗口。
        const QPoint topLeftInWindow = widget->mapTo(window, QPoint(0, 0));
        return QRect(host->mapFrom(window, topLeftInWindow), widget->size());
    }

    int HoleRadius(const QRect& hole)
    {
        if (!hole.isValid())
        {
            return 0;
        }
        return qMax(0, qMin(kHoleMaxRadius, qMin(hole.width(), hole.height()) / 2));
    }

    QRect BubbleArea(const QRect& hostRect, const QRect& reserved)
    {
        // 宿主内缩留白；禁入区域贴顶时把可用区域整体下移到它下方。
        QRect area = hostRect.adjusted(kAreaMargin, kAreaMargin, -kAreaMargin, -kAreaMargin);
        const bool atTop = reservedTouchesTop(hostRect, reserved);
        if (atTop)
        {
            area.setTop(qMax(area.top(), reserved.bottom() + 1 + kAreaMargin / 2));
        }

        // 窗口太小时放宽留白，但仍不进入贴顶的禁入区域。
        if (area.width() < 120 || area.height() < 80)
        {
            area = hostRect;
            if (atTop)
            {
                area.setTop(qMin(area.bottom(), reserved.bottom() + 1));
            }
        }
        return area;
    }

    QRect PlaceBubble(const QRect& area, const QRect& hole, const QRect& reserved, const QSize& bubbleSize)
    {
        const int bubbleWidth = bubbleSize.width();   // 气泡宽度。
        const int bubbleHeight = bubbleSize.height(); // 气泡高度。

        // 居中步骤：放在可用区域正中。
        if (!hole.isValid())
        {
            const QPoint topLeft(area.center().x() - bubbleWidth / 2, area.center().y() - bubbleHeight / 2);
            return clampInto(QRect(topLeft, bubbleSize), area);
        }

        // 依次尝试光圈下方、右侧、左侧、上方；沿自由方向对齐到光圈中心并限制在区域内。
        const QPoint holeCenter = hole.center();
        const std::array<QRect, 4> candidates = {
            QRect(QPoint(holeCenter.x() - bubbleWidth / 2, hole.bottom() + 1 + kBubbleGap), bubbleSize),
            QRect(QPoint(hole.right() + 1 + kBubbleGap, holeCenter.y() - bubbleHeight / 2), bubbleSize),
            QRect(QPoint(hole.left() - kBubbleGap - bubbleWidth, holeCenter.y() - bubbleHeight / 2), bubbleSize),
            QRect(QPoint(holeCenter.x() - bubbleWidth / 2, hole.top() - kBubbleGap - bubbleHeight), bubbleSize)};
        for (std::size_t order = 0; order < candidates.size(); ++order)
        {
            QRect candidate = candidates.at(order);
            const bool vertical = order == 0 || order == 3; // 上下方向只调整横坐标，左右方向只调整纵坐标。
            if (vertical)
            {
                candidate.moveLeft(clampInt(candidate.left(), area.left(), area.right() - bubbleWidth + 1));
            }
            else
            {
                candidate.moveTop(clampInt(candidate.top(), area.top(), area.bottom() - bubbleHeight + 1));
            }
            const bool fits = area.contains(candidate) && !candidate.intersects(hole)
                && (!reserved.isValid() || !candidate.intersects(reserved));
            if (fits)
            {
                return candidate;
            }
        }

        // 四个方向都放不下（光圈很大或窗口很小）：在四角与中心中挑遮挡光圈最少的位置。
        const std::array<QRect, 5> fallbacks = {
            clampInto(QRect(QPoint(area.right() - bubbleWidth + 1, area.bottom() - bubbleHeight + 1), bubbleSize), area),
            clampInto(QRect(QPoint(area.left(), area.bottom() - bubbleHeight + 1), bubbleSize), area),
            clampInto(QRect(QPoint(area.right() - bubbleWidth + 1, area.top()), bubbleSize), area),
            clampInto(QRect(area.topLeft(), bubbleSize), area),
            clampInto(QRect(QPoint(area.center().x() - bubbleWidth / 2, area.center().y() - bubbleHeight / 2), bubbleSize), area)};
        QRect chosen = fallbacks.front();                          // 当前选中的位置。
        qint64 bestOverlap = std::numeric_limits<qint64>::max(); // 目前最小的遮挡面积。
        for (const QRect& fallback : fallbacks)
        {
            const qint64 overlap = overlapArea(fallback, hole);
            if (overlap < bestOverlap)
            {
                bestOverlap = overlap;
                chosen = fallback;
            }
        }
        return chosen;
    }

    QRegion HitMaskRegion(const QRect& hostRect, const QRect& hole, const int inset, const QRect& bubbleRect)
    {
        // 没有光圈时整块遮罩都吞掉点击。
        QRegion hitRegion(hostRect);
        if (!hole.isValid())
        {
            return hitRegion;
        }

        // 开口比光圈内缩，保证双色环完整绘制；圆角开口用多边形近似。
        const int radius = HoleRadius(hole);
        QPainterPath holePath;
        holePath.addRoundedRect(QRectF(hole).adjusted(inset, inset, -inset, -inset), radius, radius);
        hitRegion -= QRegion(holePath.toFillPolygon().toPolygon());

        // 气泡必须保留在遮罩点击区域内，否则会被父控件遮罩裁掉。
        hitRegion += bubbleRect;
        return hitRegion;
    }
}
