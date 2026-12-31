#pragma once

// ============================================================
// CollectionSummaryOverlayLayout.h
// 作用：采集摘要覆盖层（CollectionSummaryOverlay.cpp / CollectionSummaryOverlayIcon.cpp）的无状态辅助函数：
// - 按视口矩形计算摘要行几何与 ⓘ 图标的固定锚点，避开悬浮滚动条与圆角补片；
// - 求当前行在表格坐标下的整行矩形，用于判断它是否压在摘要下方；
// - 绘制时现场取色铺圆角底色、画按底色校准对比度的 ⓘ 图形、拼接 ⓘ 的悬停提示与复制内容；
// - 淡变使用的缓动曲线与按屏幕刷新率求得的帧间隔。
// 约束：不持有任何状态，只供覆盖层控制器与图标调用；页面不直接使用本头文件。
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

    // OverlayPlan：一次重排算出的摘要行几何与图标锚点（表格视图坐标）。
    // 图标显隐不在这里决定：控制器按“是否有文字、文字是否放得下、指针是否靠近”切换。
    struct OverlayPlan
    {
        QRect lineRect;         // lineRect：摘要行几何；文字为空或放不下时为零尺寸矩形。
        QRect iconRect;         // iconRect：图标固定锚点（摘要起点、底行左侧）；没有文字或空间不足时为空矩形。
        bool hasText = false;   // hasText：摘要文字去掉空白后非空，且视口有可用区域。
        bool textFits = false;  // textFits：摘要行放得下（lineRect 非零尺寸）；为假且有文字时图标是唯一入口。
    };

    // ComputeOverlayPlan 作用：按视口矩形算出摘要行几何与图标锚点。
    // 调用方式：覆盖层重排时调用。
    // 传入：view 为宿主表格；viewport 为它当前的视口；line 为摘要行。
    // 返回：摘要行宽度 = min(自然宽度, 可用宽度)，高度按该宽度折行；折行后超过视口一半高度或宽度不足时
    //       摘要行为零尺寸。图标锚点固定在摘要起点（与文字左边同一 x），纵向在底部单行带内居中：
    //       与文字长度、刷新内容、折行行数都无关；从右到左界面整体镜像。
    OverlayPlan ComputeOverlayPlan(const QAbstractItemView* view, const QWidget* viewport, const QLabel* line);

    // CurrentRowBand 作用：当前行在表格坐标下横跨视口的整行矩形。
    // 传入：view 为宿主；viewport 为当前视口；current 为当前索引。
    // 返回：行不可见或无法定位时为空矩形。表格按行定位，当前列被隐藏时也有效。
    QRect CurrentRowBand(const QAbstractItemView* view, const QWidget* viewport, const QModelIndex& current);

    // PaintOverlayBackdrop 作用：在控件自身绘制之前铺一层圆角底色。
    // 调用方式：摘要行的 Paint 事件过滤器里调用，随后 QLabel 照常绘制文字。
    // 传入：widget 为摘要行；颜色在本次绘制时按所在窗口的数据面层级求值。
    void PaintOverlayBackdrop(QWidget* widget);

    // PaintOverlayIconFace 作用：画 ⓘ 图标的全部内容：圆角底色（常态同摘要行，悬停/按下用强调色表面），
    //       再画按实际底色校准到至少 3:1 对比度的 ⓘ 图形。
    // 调用方式：图标的 paintEvent 里调用。传入：icon 为图标控件；hovered/pressed 为指针悬停与左键按下状态。
    void PaintOverlayIconFace(QWidget* icon, bool hovered, bool pressed);

    // ComposeOverlayPlainText 作用：拼出要复制的纯文本：完整摘要，空一行后接页面写在摘要行上的诊断细节。
    // 传入：line 为摘要行，可为空。返回：两部分都为空时返回空串。
    QString ComposeOverlayPlainText(const QLabel* line);

    // ComposeOverlayToolTip 作用：拼出 ⓘ 的悬停提示：与复制内容相同，末尾空一行写“单击复制摘要”。
    // 传入：line 为摘要行，可为空。
    // 返回：已转义的段落文本（尖括号不会被当成富文本，长句可自动换行）；没有摘要与诊断时返回空串。
    QString ComposeOverlayToolTip(const QLabel* line);

    // EaseOutCubic 作用：OutCubic 缓动。传入：progress 为 0..1 的时间进度。返回：0..1 的缓动值。
    qreal EaseOutCubic(qreal progress);

    // FadeChannel：一个控件（摘要行或图标）的淡变状态；控制器的两条通道共用同一个帧定时器。
    struct FadeChannel
    {
        qreal value = 1.0;                  // value：当前透明度。
        qreal from = 1.0;                   // from：本次淡变起点透明度。
        qreal target = 1.0;                 // target：本次淡变目标透明度。
        qint64 startMs = 0;                 // startMs：本次淡变起点时刻。
        int durationMs = kFadeDurationMs;   // durationMs：本次淡变时长。
        bool running = false;               // running：是否正在淡变。
    };

    // StartFadeChannel 作用：让 channel 从当前值出发向 target 淡变，并置为运行中。
    // 调用方式：控制器确定需要播放动画后调用。传入：channel 为通道；target 为 0..1；nowMs 为当前时刻。
    //          时长按剩余距离缩放（完整距离为 kFadeDurationMs），反向时从当前值出发。
    void StartFadeChannel(FadeChannel& channel, qreal target, qint64 nowMs);

    // StepFadeChannel 作用：按经过时间求 channel 本帧应写入控件的透明度；到达终点时清除运行状态。
    // 调用方式：帧定时器每帧对运行中的通道调用。传入：channel 为通道；nowMs 为本帧时刻。返回：本帧透明度。
    qreal StepFadeChannel(FadeChannel& channel, qint64 nowMs);

    // OverlayFrameIntervalMs 作用：按控件所在屏幕刷新率求淡变帧间隔（低于 30Hz 按 30Hz），夹在 4..33ms。
    // 传入：widget 为摘要行，可为空（按 60Hz 处理）。
    int OverlayFrameIntervalMs(const QWidget* widget);
}
