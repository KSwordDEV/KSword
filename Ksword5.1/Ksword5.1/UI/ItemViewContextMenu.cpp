#include "ItemViewContextMenu.h"

// ============================================================
// ItemViewContextMenu.cpp
// 作用：OpenItemViewContextMenuAtCurrent 的实现（原 MouselessNavigation::contextMenu 的视图分支）。
// - 当前格的可见矩形为空（列被隐藏）时，按表头的显示顺序找同一行第一个可见列；
// - scrollTo 可能触发同步布局回调并删除视图，之后先确认视图仍存活再取视口。
// ============================================================

#include <QAbstractItemModel>
#include <QAbstractItemView>
#include <QApplication>
#include <QContextMenuEvent>
#include <QHeaderView>
#include <QModelIndex>
#include <QPoint>
#include <QPointer>
#include <QRect>
#include <QTableView>
#include <QTreeView>
#include <QWidget>

namespace
{
    // VisibleAnchorIndex 作用：求菜单应落在的格子：当前格有可见矩形时就是它，否则退到同一行第一个可见列。
    // 入参 view：目标视图（非空）；current：视图当前格（有效）。
    // 返回：可见的同行格子；整行都不可见（例如行被隐藏）时原样返回 current。
    QModelIndex VisibleAnchorIndex(QAbstractItemView* view, const QModelIndex& current)
    {
        if (view->visualRect(current).isValid())
        {
            return current;
        }

        // ---- 表头决定列的显示顺序：表格取水平表头，树取列表头；其它视图按模型列序 ----
        QHeaderView* header = nullptr; // header：列表头（没有时为空）。
        if (auto* const table = qobject_cast<QTableView*>(view))
        {
            header = table->horizontalHeader();
        }
        else if (auto* const tree = qobject_cast<QTreeView*>(view))
        {
            header = tree->header();
        }
        const QAbstractItemModel* const model = current.model(); // model：当前格所属模型。
        const int columnCount = model != nullptr ? model->columnCount(current.parent()) : 0; // columnCount：同一父节点下的列数。

        // ---- 按显示顺序找第一个有可见矩形的同行格子 ----
        // visualColumn：显示位置（表头不存在时等于逻辑列号）。
        for (int visualColumn = 0; visualColumn < columnCount; ++visualColumn)
        {
            const int logicalColumn = header != nullptr ? header->logicalIndex(visualColumn) : visualColumn; // logicalColumn：模型列号。
            if (logicalColumn < 0)
            {
                continue;
            }
            const QModelIndex sibling = current.siblingAtColumn(logicalColumn); // sibling：同一行的候选格子。
            if (sibling.isValid() && view->visualRect(sibling).isValid())
            {
                return sibling;
            }
        }
        return current;
    }
}

namespace ks::ui
{
    bool OpenItemViewContextMenuAtCurrent(QAbstractItemView* view)
    {
        if (view == nullptr)
        {
            return false;
        }

        // ---- 默认：没有当前行时在 (-1, -1) 发送，页面按空白处处理 ----
        const QPointer<QAbstractItemView> alive(view); // alive：视图弱指针，scrollTo 的同步回调可能删除视图。
        QWidget* target = view->viewport();             // target：接收菜单事件的视口。
        QPoint position(-1, -1);                        // position：菜单事件在视口里的坐标。
        const QModelIndex current = view->currentIndex(); // current：视图当前格。
        if (current.isValid())
        {
            // ---- 有当前行：滚到要落点的格子，再取它在视口里的中心 ----
            const QModelIndex anchorIndex = VisibleAnchorIndex(view, current); // anchorIndex：菜单落点格子。
            view->scrollTo(anchorIndex);
            if (alive.isNull())
            {
                return true;
            }
            target = view->viewport();
            const QRect cellRect = view->visualRect(anchorIndex); // cellRect：滚动后落点格子的可见矩形。
            if (cellRect.isValid())
            {
                position = cellRect.center();
            }
        }
        if (target == nullptr)
        {
            return true;
        }

        // ---- 键盘原因的菜单事件：应用级表格过滤器据此补复制项、开启刷新屏障，并把当前格当作右键单元格 ----
        QContextMenuEvent menuEvent(QContextMenuEvent::Keyboard, position, target->mapToGlobal(position));
        QApplication::sendEvent(target, &menuEvent);
        return true;
    }

    bool ItemViewOffersContextMenu(const QAbstractItemView* view)
    {
        if (view == nullptr)
        {
            return false;
        }

        // ---- 按视图当前的菜单策略判断；策略在事件发生时才生效，所以每次都现查，不缓存 ----
        switch (view->contextMenuPolicy())
        {
        case Qt::CustomContextMenu:
            // 页面接了 customContextMenuRequested。
            return true;
        case Qt::ActionsContextMenu:
            // 挂了动作才会弹出菜单。
            return !view->actions().isEmpty();
        case Qt::DefaultContextMenu:
            // 表格由应用级表格过滤器弹出通用菜单；树等其它视图默认什么都不弹。
            return qobject_cast<const QTableView*>(view) != nullptr;
        default:
            // NoContextMenu / PreventContextMenu。
            return false;
        }
    }
}
