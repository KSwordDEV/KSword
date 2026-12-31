#include "PageTourTables.h"

// ============================================================
// PageTourTable.NetworkServicePrivilege.cpp
// 作用：逐页首次引导步骤表——网络、服务、权限 Dock 及其对话框。
// 格式与规则见 PageTourTables.h：每行一个步骤，同一页的行连续排列。
// ============================================================

namespace ks::ui::page_tours
{
    const QVector<PageTourRow>& NetworkServicePrivilegeRows()
    {
        // rows：本分组全部步骤；每行依次为 宿主键 / 页 id / 版本 / 目标 objectName / 标题 / 正文。
        static const QVector<PageTourRow> rows{
        };
        return rows;
    }
}