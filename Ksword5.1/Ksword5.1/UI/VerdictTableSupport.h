#pragma once

// ============================================================
// VerdictTableSupport.h
// 作用：
// 1) 给使用 QTableWidget 的列表页提供判定单元格、整行淡底色、主题切换重新着色、
//    筛选计数与行匹配的共用实现，页面不再各抄一份 applyVerdictRowTint；
// 2) 给自定义模型（data() 里按需取值）提供判定行的角色数据；
// 3) 只负责呈现与计数：判定等级由页面按自己的数据算出。
// 线程：除特别说明外，全部函数只能在界面线程调用（会读当前主题颜色或操作控件）。
// ============================================================

#include "VerdictPresentation.h"

#include <QHash>
#include <QRgb>
#include <QString>
#include <QVariant>
#include <QVector>

class QTableWidget;

namespace ks::ui
{
    // ApplyVerdictCell 作用：写入或更新某行的判定单元格。
    // - 已有 VerdictTableItem 时原位更新（只改变化的值），否则用 MakeVerdictTableItem 新建并 setItem；
    // - 入参 table/row/column：目标表格与单元格位置；level：判定等级；text：已翻译的判定短文字；
    //   toolTip：可选悬停说明（为空时清除旧说明）；
    // - 返回：该判定单元格，页面可继续写自己的附加角色（如判定类别）；table 为空或位置非法时返回 nullptr；
    // - 约定：调用前请暂停表格排序（setSortingEnabled(false)），否则改动排序列会让行号失效。
    VerdictTableItem* ApplyVerdictCell(QTableWidget* table, int row, int column, VerdictLevel level,
        const QString& text, const QString& toolTip = QString());

    // ApplyVerdictRowTint 作用：按判定等级给一整行设置淡底色（只改 Qt::BackgroundRole）。
    // - 高危/可疑：每个已有单元格设为 VerdictRowTint(level)；底色已相同的单元格跳过；
    // - 其它等级：clearWhenNone 为 true 时把底色清回 QBrush()；为 false 时不动底色
    //   （供服务页这类“正常行另有运行状态底色”的页面使用，由页面自己写非标出行的底色）；
    // - 不改前景色与悬停说明。
    void ApplyVerdictRowTint(QTableWidget* table, int row, VerdictLevel level, bool clearWhenNone = true);

    // VerdictTintColors 作用：判定底色的颜色快照，用于判断主题切换后颜色是否真的变了。
    struct VerdictTintColors
    {
        QRgb danger = 0;     // danger：高危行底色（ARGB）。
        QRgb suspicious = 0; // suspicious：可疑行底色（ARGB）。

        bool operator==(const VerdictTintColors& other) const = default;
    };

    // CurrentVerdictTintColors 作用：读取当前主题下的两种判定底色。
    VerdictTintColors CurrentVerdictTintColors();

    // RefreshVerdictRowTints 作用：主题切换后按判定列重新给高危/可疑行着色。
    // - 屏蔽模型信号（不触发重新排序与 itemChanged），逐行读 verdictColumn 上的判定等级，
    //   只重写有判定底色的行（其它行的底色保持不变，页面自管的底色不会被清掉），最后刷新视口；
    // - 返回：底色有变化的行数。
    int RefreshVerdictRowTints(QTableWidget* table, int verdictColumn);

    // InstallVerdictRowTintRefresh 作用：给表格挂一个主题切换监听，颜色变化时自动调用 RefreshVerdictRowTints。
    // - 只监听该表格自身的 PaletteChange/StyleChange，合并到下一轮事件循环执行一次；
    //   判定底色与上次相同时直接返回（主题事件风暴时代价为 O(1)）；
    // - 可重复调用：同一表格只挂一个监听（objectName 为 ksVerdictTintRefresher 的子对象），
    //   再次调用只更新判定列号；
    // - 页面安装后不需要在 changeEvent 里另写判定底色刷新；页面自己的前景色刷新照旧保留。
    void InstallVerdictRowTintRefresh(QTableWidget* table, int verdictColumn);

    // CountVerdictCellFilters 作用：按全部行统计每个筛选的计数（不受文字搜索与行隐藏影响），
    // 结果直接交给 ResultFilterBar::setCounts。
    // 入参 table/verdictColumn：表格与判定列；filters：页面的筛选定义。返回：筛选 id → 行数。
    QHash<QString, int> CountVerdictCellFilters(const QTableWidget* table, int verdictColumn,
        const QVector<VerdictCellFilter>& filters);

    // VerdictRowMatchesFilter 作用：判断某行是否属于当前筛选；filterId 为空、为 "all" 或找不到时返回 true。
    // 调用方式：在页面原有的“文字筛选提交”步骤里与文字匹配结果叠加。
    bool VerdictRowMatchesFilter(const QTableWidget* table, int row, int verdictColumn,
        const QVector<VerdictCellFilter>& filters, const QString& filterId);

    // VerdictRowRoleData 作用：给自定义模型的 data() 提供判定行的角色数据（界面线程、绘制时调用）。
    // - Qt::BackgroundRole：高危/可疑返回 QBrush(VerdictRowTint(level))，其它等级返回无效 QVariant；
    // - kVerdictLevelRole：返回 int(level)；kVerdictSortRole：返回 VerdictSeverityRank(level)；
    // - 其它角色返回无效 QVariant，调用方继续按原逻辑取值。
    QVariant VerdictRowRoleData(VerdictLevel level, int role);
}
