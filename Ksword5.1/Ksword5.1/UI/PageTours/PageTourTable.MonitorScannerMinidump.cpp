#include "PageTourTables.h"

// ============================================================
// PageTourTable.MonitorScannerMinidump.cpp
// 作用：逐页首次引导步骤表——监控、扫描器、转储分析。
// 格式与规则见 PageTourTables.h：每行一个步骤，同一页的行连续排列。
// ============================================================

namespace ks::ui::page_tours
{
    const QVector<PageTourRow>& MonitorScannerMinidumpRows()
    {
        // rows：本分组全部步骤；每行依次为 宿主键 / 页 id / 版本 / 目标 objectName / 标题 / 正文。
        static const QVector<PageTourRow> rows{
        };
        return rows;
    }
}