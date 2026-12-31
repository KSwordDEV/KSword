#include "PageTourTables.h"

// ============================================================
// PageTourTable.Misc.cpp
// 作用：逐页首次引导步骤表——杂项 Dock（磁盘编辑与实验页除外）。
// 格式与规则见 PageTourTables.h：每行一个步骤，同一页的行连续排列。
// ============================================================

namespace ks::ui::page_tours
{
    const QVector<PageTourRow>& MiscRows()
    {
        // rows：本分组全部步骤；每行依次为 宿主键 / 页 id / 版本 / 目标 objectName / 标题 / 正文。
        static const QVector<PageTourRow> rows{
        };
        return rows;
    }
}