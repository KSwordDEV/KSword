#pragma once

// SpotlightGeometry：聚光灯引导的纯几何计算（无状态、无 Q_OBJECT）。
// - 由 SpotlightTour 调用，把“目标可见矩形、气泡可用区域、气泡位置、点击开口”
//   这些与界面状态无关的计算集中在一处，便于单独阅读与复用；
// - 所有矩形都使用宿主（遮罩）坐标系，单位为逻辑像素。

#include <QRect>
#include <QRegion>
#include <QSize>

class QWidget;

namespace ks::ui::spotlight
{
    // VisibleRectInHost：
    // - 作用：计算目标控件未被祖先裁剪的可见矩形（扣除滚动区视口、父容器边界），并换算到宿主坐标；
    // - 调用：VisibleRectInHost(target, host)；调用前需确认 target->window() == host->window()；
    // - 传入 target：目标控件；host：宿主控件（其顶层窗口必须是 target 的顶层窗口）；
    // - 传出：宿主坐标系下的可见矩形；完全不可见或参数无效时返回空矩形。
    QRect VisibleRectInHost(QWidget* target, QWidget* host);

    // WidgetRectInHost：
    // - 作用：把同窗口内任意控件的完整矩形换算到宿主坐标（不做裁剪），用于标题栏等禁入区域；
    // - 传入 widget：要换算的控件；host：宿主控件；
    // - 传出：宿主坐标系下的矩形；不在同一窗口或参数无效时返回空矩形。
    QRect WidgetRectInHost(QWidget* widget, QWidget* host);

    // HoleRadius：
    // - 作用：计算光圈圆角，最大 8px，且不超过短边一半（小图标按钮不会变形）；
    // - 传入 hole：光圈矩形；传出：圆角半径（像素）。
    int HoleRadius(const QRect& hole);

    // BubbleArea：
    // - 作用：计算气泡允许出现的区域：宿主内缩留白，贴顶的禁入区域（自绘标题栏）整体排除；
    // - 传入 hostRect：宿主矩形；reserved：禁入区域（可为空矩形）；
    // - 传出：可用区域；窗口很小时放宽留白，但仍不进入贴顶的禁入区域。
    QRect BubbleArea(const QRect& hostRect, const QRect& reserved);

    // PlaceBubble：
    // - 作用：为气泡挑选位置：光圈下方 → 右侧 → 左侧 → 上方，都放不下时取遮挡光圈最少的角落；
    //   没有光圈时居中；
    // - 传入 area：BubbleArea 的结果；hole：光圈（无效表示居中步骤）；reserved：禁入区域；
    //   bubbleSize：气泡尺寸；
    // - 传出：气泡在宿主坐标中的矩形。
    QRect PlaceBubble(const QRect& area, const QRect& hole, const QRect& reserved, const QSize& bubbleSize);

    // HitMaskRegion：
    // - 作用：生成“光圈处开口”的遮罩点击区域：整块矩形减去内缩后的圆角光圈，再并入气泡；
    // - 传入 hostRect：遮罩矩形；hole：光圈；inset：开口相对光圈的内缩像素（保证环完整绘制）；
    //   bubbleRect：气泡矩形（必须保留在遮罩内）；
    // - 传出：可直接用于 QWidget::setMask 的区域。
    QRegion HitMaskRegion(const QRect& hostRect, const QRect& hole, int inset, const QRect& bubbleRect);
}
