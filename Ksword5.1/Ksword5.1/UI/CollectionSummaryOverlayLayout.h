#pragma once

// ============================================================
// CollectionSummaryOverlayLayout.h
// 作用：采集摘要覆盖层（CollectionSummaryOverlay.cpp）的无状态辅助函数：
// - 按视口矩形计算摘要行与 ⓘ 图标的几何，避开悬浮滚动条与圆角补片；
// - 求当前行在表格坐标下的整行矩形，用于判断它是否压在摘要下方；
// - 绘制时现场取色铺圆角底色、按主题重画 ⓘ 图形、拼接 ⓘ 的悬停提示；
// - 淡变使用的缓动曲线与按屏幕刷新率求得的帧间隔。
// 约束：不持有任何状态，只供覆盖层控制器调用；页面不直接使用本头文件。
// ============================================================

#include <QRect>
#include <QString>
#include <QtGlobal>

class QAbstractItemView;
class QLabel;
class QModelIndex;
class QWidget;

namespace ks::ui::summary_overlay
{
    // kIconBoxPx：ⓘ 图标控件边长（逻辑像素），略大于 16px 图形以便悬停命中。
    inline constexpr int kIconBoxPx = 20;

    // kHoverSlackPx：判断指针是否碰到摘要时向外扩展的距离，避免贴边时反复闪动。
    inline constexpr int kHoverSlackPx = 4;

    // kFadeDurationMs：完整淡入/淡出时长，部分距离按比例缩短。
    inline constexpr int kFadeDurationMs = 120;

    // OverlayPlan：一次重排算出的摘要行与图标几何（表格视图坐标）。
    struct OverlayPlan
    {
        QRect lineRect;           // lineRect：摘要行几何；文字为空或放不下时为零尺寸矩形。
        QRect iconRect;           // iconRect：图标几何，iconVisible 为假时无意义。
        bool iconVisible = false; // iconVisible：本次是否显示 ⓘ 图标。
    };

    // ComputeOverlayPlan 作用：按视口矩形算出摘要行与图标几何。
    // 调用方式：覆盖层重排时调用。
    // 传入：view 为宿主表格；viewport 为它当前的视口；line 为摘要行。
    // 返回：摘要行宽度 = min(自然宽度, 可用宽度 − 间隔 − 图标)，高度按该宽度折行；
    //       折行后超过视口一半高度或宽度不足时摘要行为零尺寸，图标单独留在左下角。
    OverlayPlan ComputeOverlayPlan(const QAbstractItemView* view, const QWidget* viewport, const QLabel* line);

    // CurrentRowBand 作用：当前行在表格坐标下横跨视口的整行矩形。
    // 传入：view 为宿主；viewport 为当前视口；current 为当前索引。
    // 返回：行不可见或无法定位时为空矩形。表格按行定位，当前列被隐藏时也有效。
    QRect CurrentRowBand(const QAbstractItemView* view, const QWidget* viewport, const QModelIndex& current);

    // PaintOverlayBackdrop 作用：在控件自身绘制之前铺一层圆角底色。
    // 调用方式：摘要行/图标的 Paint 事件过滤器里调用，随后控件照常绘制文字或图形。
    // 传入：widget 为摘要行或图标；颜色在本次绘制时按所在窗口的数据面层级求值。
    void PaintOverlayBackdrop(QWidget* widget);

    // RefreshOverlayInfoIcon 作用：按当前主题与控件设备像素比重新生成 ⓘ 图形。
    // 调用方式：主题绑定回调与设备像素比变化时调用。传入：icon 为图标控件，可为空。
    void RefreshOverlayInfoIcon(QLabel* icon);

    // ComposeOverlayToolTip 作用：拼出 ⓘ 的悬停提示：完整摘要，空一行后接页面写在摘要行上的诊断细节。
    // 传入：line 为摘要行，可为空。
    // 返回：已转义的段落文本（尖括号不会被当成富文本，长句可自动换行）；两部分都为空时返回空串。
    QString ComposeOverlayToolTip(const QLabel* line);

    // EaseOutCubic 作用：OutCubic 缓动。传入：progress 为 0..1 的时间进度。返回：0..1 的缓动值。
    qreal EaseOutCubic(qreal progress);

    // OverlayFrameIntervalMs 作用：按控件所在屏幕刷新率求淡变帧间隔（低于 30Hz 按 30Hz），夹在 4..33ms。
    // 传入：widget 为摘要行，可为空（按 60Hz 处理）。
    int OverlayFrameIntervalMs(const QWidget* widget);
}
