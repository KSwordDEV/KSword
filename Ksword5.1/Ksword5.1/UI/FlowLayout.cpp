#include "FlowLayout.h"

#include <QLayoutItem>
#include <QStyle>
#include <QWidget>
#include <algorithm>

namespace ks::ui
{
    FlowLayout::FlowLayout(
        QWidget* const parent,
        const int margin,
        const int horizontalSpacing,
        const int verticalSpacing)
        : QLayout(parent)
        , m_horizontalSpacing(horizontalSpacing)
        , m_verticalSpacing(verticalSpacing)
    {
        if (margin >= 0)
        {
            setContentsMargins(margin, margin, margin, margin);
        }
    }

    FlowLayout::~FlowLayout()
    {
        // QLayout 不会替派生类回收 item：takeAt 是唯一的移交口径，
        // 析构时必须自己排空，否则每次重建界面都漏一批 QWidgetItem。
        while (QLayoutItem* const item = takeAt(0))
        {
            delete item;
        }
    }

    void FlowLayout::addItem(QLayoutItem* const item)
    {
        if (item == nullptr)
        {
            return;
        }
        m_items.append(item);
    }

    void FlowLayout::addExpandingWidget(QWidget* const widget, const int minimumWidth)
    {
        if (widget == nullptr) return;
        addWidget(widget);
        m_expandingMinimumWidths.insert(widget, std::max(1, minimumWidth));
    }

    void FlowLayout::insertWidget(const int index, QWidget* const widget)
    {
        if (widget == nullptr)
        {
            return;
        }
        // addChildWidget 会把控件从旧布局移出，并挂到本布局所在的父控件上。
        addChildWidget(widget);
        // position：夹到有效范围内的插入位置。
        const int position = std::min(std::max(index, 0), count());
        m_items.insert(position, new QWidgetItem(widget));
        invalidate();
    }

    int FlowLayout::horizontalSpacing() const
    {
        if (m_horizontalSpacing >= 0)
        {
            return m_horizontalSpacing;
        }
        return smartSpacing(QStyle::PM_LayoutHorizontalSpacing);
    }

    int FlowLayout::verticalSpacing() const
    {
        if (m_verticalSpacing >= 0)
        {
            return m_verticalSpacing;
        }
        return smartSpacing(QStyle::PM_LayoutVerticalSpacing);
    }

    Qt::Orientations FlowLayout::expandingDirections() const
    {
        // 不声明任何扩展方向：这排按钮应当贴着顶部，多出来的竖向空间要留给
        // 下面的表格。声明了 Vertical 会让按钮行跟着窗口一起长高。
        return Qt::Orientations();
    }

    bool FlowLayout::hasHeightForWidth() const
    {
        return true;
    }

    int FlowLayout::heightForWidth(const int width) const
    {
        return doLayout(QRect(0, 0, width, 0), true);
    }

    int FlowLayout::count() const
    {
        return static_cast<int>(m_items.size());
    }

    QLayoutItem* FlowLayout::itemAt(const int index) const
    {
        return m_items.value(index);
    }

    QLayoutItem* FlowLayout::takeAt(const int index)
    {
        if (index < 0 || index >= static_cast<int>(m_items.size()))
        {
            return nullptr;
        }
        QLayoutItem* const item = m_items.takeAt(index);
        if (item->widget()) m_expandingMinimumWidths.remove(item->widget());
        return item;
    }

    QSize FlowLayout::minimumSize() const
    {
        QSize size;
        for (const QLayoutItem* const item : m_items)
        {
            size = size.expandedTo(item->minimumSize());
        }
        const QMargins margins = contentsMargins();
        // 最小宽度只按**最宽的单个控件**算，而不是所有控件之和：这正是换行
        // 布局存在的意义——窗口窄到只能放下一个按钮时也要能完整显示它。
        size += QSize(margins.left() + margins.right(), margins.top() + margins.bottom());
        return size;
    }

    void FlowLayout::setGeometry(const QRect& rect)
    {
        QLayout::setGeometry(rect);
        doLayout(rect, false);
    }

    QSize FlowLayout::sizeHint() const
    {
        return minimumSize();
    }

    int FlowLayout::doLayout(const QRect& rect, const bool testOnly) const
    {
        int left = 0;
        int top = 0;
        int right = 0;
        int bottom = 0;
        getContentsMargins(&left, &top, &right, &bottom);
        const QRect effective = rect.adjusted(left, top, -right, -bottom);

        int x = effective.x();
        int y = effective.y();
        int lineHeight = 0;

        for (QLayoutItem* const item : m_items)
        {
            const QWidget* const widget = item->widget();
            int spaceX = horizontalSpacing();
            int spaceY = verticalSpacing();
            if (widget != nullptr)
            {
                // 间距未显式指定时向控件样式要：不同主题下的按钮间距不一样，
                // 写死会在其中一个主题里显得过挤或过散。
                if (spaceX < 0)
                {
                    spaceX = widget->style()->layoutSpacing(
                        QSizePolicy::PushButton,
                        QSizePolicy::PushButton,
                        Qt::Horizontal);
                }
                if (spaceY < 0)
                {
                    spaceY = widget->style()->layoutSpacing(
                        QSizePolicy::PushButton,
                        QSizePolicy::PushButton,
                        Qt::Vertical);
                }
            }
            if (spaceX < 0)
            {
                spaceX = 0;
            }
            if (spaceY < 0)
            {
                spaceY = 0;
            }

            QSize itemHint = item->sizeHint();
            const bool expanding = widget && m_expandingMinimumWidths.contains(widget);
            if (expanding && item->isEmpty()) continue;
            // ParameterWorkspace deliberately ignores a choice's horizontal
            // hint in ordinary forms so its label can wrap. QWidgetItem then
            // reports width zero; a flow must still choose a natural cell width.
            if (widget && !expanding && !item->isEmpty()
                && widget->sizePolicy().horizontalPolicy() == QSizePolicy::Ignored)
                itemHint.setWidth(qBound(0, widget->sizeHint().width(), qMax(1, effective.width())));
            const int minimumWidth = expanding
                ? std::max(m_expandingMinimumWidths.value(widget), item->minimumSize().width())
                : itemHint.width();
            int next = x + minimumWidth + spaceX;
            if (next - spaceX > effective.right() + 1 && lineHeight > 0)
            {
                // 这一行放不下了：换行。lineHeight > 0 的条件保证一个比整行
                // 还宽的控件不会被无限往下推——它独占一行，宽度照给。
                x = effective.x();
                y = y + lineHeight + spaceY;
                next = x + minimumWidth + spaceX;
                lineHeight = 0;
            }

            const int width = expanding ? std::max(1, effective.right() + 1 - x) : itemHint.width();
            const int height = expanding && item->hasHeightForWidth()
                ? std::max(item->minimumSize().height(), item->heightForWidth(width)) : itemHint.height();

            if (!testOnly)
            {
                item->setGeometry(QRect(x, y, width, height));
            }

            x = expanding ? x + width + spaceX : next;
            lineHeight = qMax(lineHeight, height);
        }
        return y + lineHeight - rect.y() + bottom;
    }

    int FlowLayout::smartSpacing(const int pixelMetric) const
    {
        QObject* const parentObject = parent();
        if (parentObject == nullptr)
        {
            return -1;
        }
        if (parentObject->isWidgetType())
        {
            auto* const parentWidget = static_cast<QWidget*>(parentObject);
            return parentWidget->style()->pixelMetric(
                static_cast<QStyle::PixelMetric>(pixelMetric),
                nullptr,
                parentWidget);
        }
        return static_cast<QLayout*>(parentObject)->spacing();
    }
}
