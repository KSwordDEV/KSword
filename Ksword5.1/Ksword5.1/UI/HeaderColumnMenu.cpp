#include "HeaderColumnMenu.h"

#include "../theme.h"

#include <QAbstractItemModel>
#include <QAction>
#include <QHeaderView>
#include <QMenu>
#include <QPointer>
#include <QTableView>

// ============================================================
// HeaderColumnMenu.cpp
// 作用：表头右键逐列显隐菜单的实现。菜单只改列显隐，不保存设置。
// ============================================================

namespace ks::ui
{
namespace
{
    // kInstalledProperty：表头上的标记属性，防止重复安装。
    const char kInstalledProperty[] = "ksword_header_column_menu";

    // VisibleColumnCount：
    // - 作用：统计 table 当前可见的列数；
    // - 传出：可见列数。
    int VisibleColumnCount(const QTableView* table, const QHeaderView* header)
    {
        int visibleCount = 0; // 可见列计数。
        for (int column = 0; column < header->count(); ++column)
        {
            if (!table->isColumnHidden(column))
            {
                ++visibleCount;
            }
        }
        return visibleCount;
    }

    // ShowHeaderColumnMenu：
    // - 作用：在表头 position 处弹出逐列显隐菜单；
    // - 传入 table：目标表格；header：它的水平表头；position：表头坐标里的右键位置。
    void ShowHeaderColumnMenu(QTableView* table, QHeaderView* header, const QPoint& position)
    {
        if (table == nullptr || header == nullptr || table->model() == nullptr)
        {
            return;
        }

        QMenu menu(header); // 只在本次右键期间存在的列菜单。
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        const QPointer<QTableView> guardedTable(table); // 菜单事件循环期间表格可能被销毁。
        const bool lastVisible = VisibleColumnCount(table, header) <= 1; // 只剩一列可见时不允许再隐藏。

        // 按当前显示顺序列出列，和用户在表头上看到的顺序一致。
        for (int visual = 0; visual < header->count(); ++visual)
        {
            const int column = header->logicalIndex(visual); // 对应的逻辑列。
            if (column < 0)
            {
                continue;
            }
            QString title = table->model()->headerData(column, Qt::Horizontal, Qt::DisplayRole).toString().trimmed(); // 列名。
            if (title.isEmpty())
            {
                title = QString::number(column + 1);
            }
            QAction* const action = menu.addAction(title); // 控制这一列显隐的菜单项。
            action->setCheckable(true);
            action->setChecked(!table->isColumnHidden(column));
            action->setEnabled(!(lastVisible && action->isChecked()));
            QObject::connect(action, &QAction::toggled, &menu, [guardedTable, column](const bool visible)
            {
                if (guardedTable != nullptr)
                {
                    guardedTable->setColumnHidden(column, !visible);
                }
            });
        }
        menu.exec(header->mapToGlobal(position));
    }
}

void InstallHeaderColumnMenu(QTableView* const table)
{
    if (table == nullptr)
    {
        return;
    }
    QHeaderView* const header = table->horizontalHeader(); // 水平表头。
    if (header == nullptr || header->property(kInstalledProperty).toBool())
    {
        return;
    }
    // 页面已经有自己的表头菜单时保留原菜单，不叠加第二套。
    if (header->contextMenuPolicy() == Qt::CustomContextMenu)
    {
        return;
    }
    header->setProperty(kInstalledProperty, true);
    header->setContextMenuPolicy(Qt::CustomContextMenu);
    const QPointer<QTableView> guardedTable(table); // 表格先于表头信号销毁时跳过。
    QObject::connect(header, &QHeaderView::customContextMenuRequested, header,
        [guardedTable, header](const QPoint& position)
        {
            if (guardedTable != nullptr)
            {
                ShowHeaderColumnMenu(guardedTable.data(), header, position);
            }
        });
}
}
