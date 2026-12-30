#include "DiskEditorTableMenu.h"

// ============================================================
// DiskEditorTableMenu.cpp
// 作用：实现磁盘编辑器结果表共用的“复制当前行”右键菜单（行为与拆分前完全相同）。
// ============================================================

#include "../../theme.h"
#include "../../UI/TableContextMenu.h"

#include <QAbstractItemModel>
#include <QAction>
#include <QClipboard>
#include <QGuiApplication>
#include <QIcon>
#include <QMenu>
#include <QModelIndex>
#include <QStringList>
#include <QTableView>

namespace ks::misc::diskeditor_detail
{
    void installDiskEditorTableCopyMenu(QTableView* table)
    {
        if (table == nullptr)
        {
            return;
        }

        // 右键时先把点击行设为当前行，再弹出只含“复制当前行”的菜单。
        table->setContextMenuPolicy(Qt::CustomContextMenu);
        QObject::connect(table, &QTableView::customContextMenuRequested, table, [table](const QPoint& localPosition)
        {
            const QModelIndex clickedIndex = table->indexAt(localPosition);
            if (clickedIndex.isValid())
            {
                table->setCurrentIndex(clickedIndex);
            }

            // 菜单显式设置不透明主题样式，避免继承透明背景。
            QMenu contextMenu(table);
            contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
            QAction* copyRowAction = contextMenu.addAction(
                QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
                QStringLiteral("复制当前行"));
            // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
            ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
            copyRowAction->setEnabled(table->currentIndex().isValid());
            if (contextMenu.exec(table->viewport()->mapToGlobal(localPosition)) != copyRowAction)
            {
                return;
            }

            // 把当前行所有列的显示文字按 TAB 拼接后写入剪贴板。
            QClipboard* clipboardObject = QGuiApplication::clipboard();
            const int rowIndex = table->currentIndex().row();
            if (clipboardObject == nullptr || rowIndex < 0 || rowIndex >= table->model()->rowCount())
            {
                return;
            }

            QStringList rowFields;
            rowFields.reserve(table->model()->columnCount());
            for (int columnIndex = 0; columnIndex < table->model()->columnCount(); ++columnIndex)
            {
                rowFields.push_back(table->model()->index(rowIndex, columnIndex).data().toString());
            }
            clipboardObject->setText(rowFields.join(QLatin1Char('\t')));
        });
    }
}
