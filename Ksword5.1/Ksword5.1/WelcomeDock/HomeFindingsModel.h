#pragma once

// ============================================================
// HomeFindingsModel.h
// 作用：首页“需要关注”表格的只读模型。
// 列：判定（徽章）/ 类别 / 对象 / 原因 / 位置。
// 说明：数据是一次体检结果的快照，刷新时整体替换；文字在界面线程按当前语言生成，
//      语言切换后调用 retranslate() 只发 dataChanged，不改行序与选区。
// ============================================================

#include "HomeHealthTypes.h"

#include <QAbstractTableModel>
#include <QVector>

namespace ks::home
{
    class HomeFindingsModel final : public QAbstractTableModel
    {
    public:
        // Column 作用：列编号，顺序即显示顺序。
        enum Column : int
        {
            ColumnVerdict = 0,
            ColumnCategory,
            ColumnObject,
            ColumnReason,
            ColumnLocation,
            ColumnCount
        };

        explicit HomeFindingsModel(QObject* parent = nullptr);

        // setFindings 作用：整体替换发现列表（已排序），触发模型重置。
        void setFindings(QVector<HealthFinding> findings);

        // findingAt 作用：按行号取发现；越界返回 nullptr。
        const HealthFinding* findingAt(int row) const;

        // retranslate 作用：语言切换后通知视图重新取文字。
        void retranslate();

        int rowCount(const QModelIndex& parent = QModelIndex()) const override;
        int columnCount(const QModelIndex& parent = QModelIndex()) const override;
        QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
        QVariant headerData(int section, Qt::Orientation orientation, int role = Qt::DisplayRole) const override;

    private:
        QVector<HealthFinding> m_findings; // m_findings：当前显示的发现快照。
    };
}
