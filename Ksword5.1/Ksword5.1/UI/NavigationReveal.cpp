#include "./NavigationReveal.h"

#include "../include/ads/DockWidget.h"

#include <QScrollArea>
#include <QStackedWidget>
#include <QTabWidget>
#include <QWidget>

namespace ks::ui
{
    void ScrollAncestorsToWidget(QWidget* targetWidget)
    {
        // 从目标向上遍历到所属 Dock 为止，逐个让滚动区确保目标可见。
        for (QWidget* cursorWidget = targetWidget;
             cursorWidget != nullptr;
             cursorWidget = cursorWidget->parentWidget())
        {
            // 到达 Dock 边界即停止，不触碰 Dock 外的主窗口布局。
            if (qobject_cast<ads::CDockWidget*>(cursorWidget) != nullptr)
            {
                break;
            }
            // 目标自身即使是滚动区也不需要滚动自己。
            if (cursorWidget == targetWidget)
            {
                continue;
            }
            if (QScrollArea* scrollAreaWidget = qobject_cast<QScrollArea*>(cursorWidget))
            {
                scrollAreaWidget->ensureWidgetVisible(targetWidget, 48, 48);
            }
        }
    }

    void RevealWidgetWithinPage(QWidget* targetWidget)
    {
        // 向上遍历：每遇到 QStackedWidget 的直接子页，就把它切成当前页。
        for (QWidget* cursorWidget = targetWidget;
             cursorWidget != nullptr;
             cursorWidget = cursorWidget->parentWidget())
        {
            if (qobject_cast<ads::CDockWidget*>(cursorWidget) != nullptr)
            {
                break;
            }
            QWidget* parentWidget = cursorWidget->parentWidget(); // 当前层的父控件。
            if (parentWidget == nullptr)
            {
                break;
            }

            // QTabWidget 内部页栈：通过页签切换，保持标签栏与页面同步。
            if (QStackedWidget* stackedWidget = qobject_cast<QStackedWidget*>(parentWidget))
            {
                if (QTabWidget* tabWidget = qobject_cast<QTabWidget*>(stackedWidget->parentWidget()))
                {
                    const int tabIndex = tabWidget->indexOf(cursorWidget); // 目标页在页签中的索引。
                    if (tabIndex >= 0 && tabWidget->currentIndex() != tabIndex)
                    {
                        tabWidget->setCurrentIndex(tabIndex);
                    }
                }
                else
                {
                    // 普通页栈：直接切换当前页。
                    const int stackIndex = stackedWidget->indexOf(cursorWidget); // 目标页在页栈中的索引。
                    if (stackIndex >= 0 && stackedWidget->currentIndex() != stackIndex)
                    {
                        stackedWidget->setCurrentIndex(stackIndex);
                    }
                }
            }
        }

        // 页面切换完成后再滚动，确保目标出现在滚动区可见范围内。
        ScrollAncestorsToWidget(targetWidget);
    }
}
