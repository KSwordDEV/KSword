#pragma once

// ============================================================
// CollectionSummaryOverlay.h
// 作用：
// - 把列表页的采集摘要行（CollectionSummaryLine）改成浮在表格视口底部的覆盖层，
//   不再单独占一行布局高度；
// - 指针靠近摘要文字时摘要淡出，下面的行照常可点、可悬停；指针离开后恢复；
// - ⓘ 图标固定在摘要起点（底行左侧）：文字正常显示时不出现，指针靠近、文字淡出时才淡入，
//   摘要放不下时常显；悬停显示完整摘要与页面写在摘要行 toolTip 里的诊断细节，
//   单击把这两部分复制到剪贴板（文字被隐藏时也能复制）。
// 约束：
// - 覆盖层控件挂在表格视图（QAbstractScrollArea）上，不挂在视口上：
//   视口可能被替换（进程表 GPU 切换），视口子控件还会随滚动移动；
// - 控制器是摘要行的子 QObject，页面头文件无需新增成员；
// - CollectionSummaryLine 本身不改，供大量独立测试照常单独编译。
// ============================================================

class QAbstractItemView;

namespace ks::ui
{
    class CollectionSummaryLine;

    // AttachCollectionSummaryOverlay 作用：把 line 改为 view 底部的覆盖层，并准备摘要起点处的 ⓘ 图标。
    // 调用方式：页面创建摘要行后调用一次，不要再把摘要行加入任何布局；
    //          重复调用等同于 SetCollectionSummaryOverlayHost。
    // 传入：line 为摘要行；view 为它描述的主表格（或树）。
    void AttachCollectionSummaryOverlay(CollectionSummaryLine* line, QAbstractItemView* view);

    // SetCollectionSummaryOverlayHost 作用：多表页面切换当前表格时，把覆盖层移到新表格上。
    // 调用方式：页面在当前表格改变的回调里调用；view 与当前宿主相同时不做任何事。
    void SetCollectionSummaryOverlayHost(CollectionSummaryLine* line, QAbstractItemView* view);
}
