#pragma once

// ============================================================
// FeatureNavigatorMetrics.h
// 作用：功能目录侧栏的几何、时长与显现曲线常量，以及由字体度量求行高、由动画进度求派生量的内联函数。
// 坐标：逻辑像素。侧栏左缘 x=0，工作区行顶边 y=0；“行内”坐标以行控件自身左缘为 0。
//      Wc 为本次内容目标宽度：固定面板 = 面板宽 + kColumnGap（默认 254，范围 206–446），浮层 = 浮层宽。
// 约束：只放常量与无状态的内联计算，不含控件逻辑；侧栏全部文件共用这一份数值，不得在 .cpp 里另写副本。
// 调用方式：#include "FeatureNavigatorMetrics.h" 后用 ks::ui::navmetrics::kXxx 或 navmetrics::Xxx(...)。
// ============================================================

#include <QFontMetrics>
#include <QtGlobal>

#include <algorithm>
#include <cmath>

namespace ks::ui::navmetrics
{
    // ======== 列宽与面板宽度 ========

    // kRailInnerWidth：原窄栏宽度（图标列 40），保留其语义。
    inline constexpr int kRailInnerWidth = 40;
    // kColumnGap：原缝隙宽度；现在是色带的一部分，也是固定面板右缘调宽手柄的命中带宽度。
    inline constexpr int kColumnGap = 6;
    // kRailBandWidth：窄栏色带宽度 = 40 + 6 = 46，也是窄栏态整列宽度。
    inline constexpr int kRailBandWidth = kRailInnerWidth + kColumnGap;
    // kDefaultPanelWidth：固定面板默认宽度（不含 kColumnGap），双击手柄恢复到它。
    inline constexpr int kDefaultPanelWidth = 248;
    // kMinimumPanelWidth：固定面板/浮层的最小宽度（不含 kColumnGap）。
    inline constexpr int kMinimumPanelWidth = 200;
    // kMaximumPanelWidth：固定面板的最大宽度（不含 kColumnGap）。
    inline constexpr int kMaximumPanelWidth = 440;
    // kNarrowWindowWidth：主窗口不窄于此宽度时总能固定展开（窄窗判定旧规则，数值不变）。
    inline constexpr int kNarrowWindowWidth = 1100;
    // kMinimumWorkspaceWidth：更窄的窗口里，工作区行放下固定面板（含 kColumnGap）后至少留给页面的宽度。
    inline constexpr int kMinimumWorkspaceWidth = 760;
    // kOverlayRightReserve：浮层右侧至少留出的页面宽度。
    inline constexpr int kOverlayRightReserve = 48;

    // ======== 图标列（窄栏与面板共用，x 永远不变） ========

    // kIconCellLeft：图标方块（开合按钮、搜索按钮、分组行窄栏态）左缘。
    inline constexpr int kIconCellLeft = 7;
    // kIconCellSize：图标方块边长，等于 KswordTheme::StandardIconButtonSize()。
    inline constexpr int kIconCellSize = 32;
    // kIconCenterX：图标方块中心横坐标，也是分组引导线的 x。
    inline constexpr int kIconCenterX = kIconCellLeft + kIconCellSize / 2;
    // kRowIconSize：分组行图标边长。
    inline constexpr int kRowIconSize = 18;
    // kRowIconInset：分组行图标在行内的左缘（绝对 x = 7 + 7 = 14，到 32 结束）。
    inline constexpr int kRowIconInset = 7;

    // ======== 表头两行 ========

    // kHeaderTop：第 1 行（开合按钮、标题、固定按钮）顶边。
    inline constexpr int kHeaderTop = 6;
    // kHeaderRowHeight：第 1 行高度（标题标签高 32）。
    inline constexpr int kHeaderRowHeight = 32;
    // kSearchRowTop：第 2 行（搜索按钮、筛选框）顶边；两种状态下位置相同。
    inline constexpr int kSearchRowTop = 42;
    // kScrollTopGap：第 2 行底到滚动区顶的留白；scrollTop = 42 + max(32, 筛选框高) + 8。
    inline constexpr int kScrollTopGap = 8;
    // kTitleX：面板标题、分组名文字起点（绝对坐标）。
    inline constexpr int kTitleX = 48;
    // kContentRightMargin：内容右侧留白 = 6（手柄）+ 4。
    inline constexpr int kContentRightMargin = 10;
    // kPinButtonSize：固定按钮边长（ApplyCompactIconButtonMetrics 的尺寸）。
    inline constexpr int kPinButtonSize = 28;
    // kPinButtonRightInset：固定按钮左缘到内容右缘的距离（x = Wc − 38）。
    inline constexpr int kPinButtonRightInset = 38;
    // kPinButtonTop：固定按钮顶边。
    inline constexpr int kPinButtonTop = 8;
    // kTitleRightReserve：标题右侧预留 = 10 + 28 + 4，标题宽 = Wc − 48 − 42。
    inline constexpr int kTitleRightReserve = kContentRightMargin + kPinButtonSize + 4;
    // kFilterLeft：筛选框左缘（绝对坐标），宽 = Wc − 44 − 10。
    inline constexpr int kFilterLeft = 44;

    // ======== 分组行（一级） ========

    // kRowGap：分组行之间的间距。
    inline constexpr int kRowGap = 4;
    // kGroupRowRightInset：分组行完整宽度 = Wc − 17（从 x=7 到 Wc−10）。
    inline constexpr int kGroupRowRightInset = 17;
    // kGroupTitleInset：分组行名称在行内的起点 = 48 − 7 = 41。
    inline constexpr int kGroupTitleInset = kTitleX - kIconCellLeft;
    // kCountRightInset：计数文字右缘到行右缘的距离（绝对 x = Wc − 38）。
    inline constexpr int kCountRightInset = 28;
    // kChevronCenterInset：折角中心到行右缘的距离（绝对 x = Wc − 24）。
    inline constexpr int kChevronCenterInset = 14;
    // kLabelSlideDistance：分组名显现时的横向滑入距离，x 偏移 = −6·(1 − a)。
    inline constexpr int kLabelSlideDistance = 6;
    // kRowRadius：行底面圆角（共享 Navigation QSS 的 border-radius）。
    inline constexpr int kRowRadius = 5;
    // kMinimumGroupRowHeight / kGroupRowTextPadding：分组行高 = max(32, 字高 + 12)。
    inline constexpr int kMinimumGroupRowHeight = 32;
    inline constexpr int kGroupRowTextPadding = 12;

    // ======== 子项行（二级：条目、术语、Dock 节点） ========

    // kChildBackgroundLeft：子项底面左缘（绝对坐标）。
    inline constexpr int kChildBackgroundLeft = 40;
    // kChildTextX：子项文字起点（绝对坐标，比分组名多缩进 8）。
    inline constexpr int kChildTextX = 56;
    // kChildTextInset：子项文字在行内的起点 = 56 − 40 = 16（Dock 节点名称同此）。
    inline constexpr int kChildTextInset = kChildTextX - kChildBackgroundLeft;
    // kChildRowRightInset：子项行右缘到内容右缘的距离（行宽 = Wc − 50）。
    inline constexpr int kChildRowRightInset = 10;
    // kTagRightInset：条目与页面行文字区右缘到行右缘的距离（绝对 x = Wc − 20）。
    inline constexpr int kTagRightInset = 10;
    // kTermTextRightInset：术语释义换行右缘到行右缘的距离（换行宽 = Wc − 56 − 18）。
    inline constexpr int kTermTextRightInset = 8;
    // kMinimumChildRowHeight / kChildRowTextPadding：子项行高 = max(28, 字高 + 10)。
    inline constexpr int kMinimumChildRowHeight = 28;
    inline constexpr int kChildRowTextPadding = 10;
    // kSummaryLineGap：筛选时条目名称下方说明行与名称之间的行距。
    inline constexpr int kSummaryLineGap = 2;

    // ======== 嵌套页面行（全部页面 → Dock 节点 → 页面） ========

    // kNestedBackgroundLeft：页面行底面左缘（绝对坐标），行宽 = Wc − 62。
    inline constexpr int kNestedBackgroundLeft = 52;
    // kNestedTextX：深度 1 页面的文字起点（绝对坐标）。
    inline constexpr int kNestedTextX = 64;
    // kNestedTextInset：深度 1 页面文字在行内的起点 = 64 − 52 = 12。
    inline constexpr int kNestedTextInset = kNestedTextX - kNestedBackgroundLeft;
    // kNestedIndentStep：每加深一层的文字缩进。
    inline constexpr int kNestedIndentStep = 12;
    // kNestedGuideX：页面行引导线的 x。
    inline constexpr int kNestedGuideX = 46;

    // ======== 纵向节奏 ========

    // kGapAfterHeader：分组行底到第一条子项的间距。
    inline constexpr int kGapAfterHeader = 2;
    // kGapAfterLastChild：最后一条子项之后的留白。
    inline constexpr int kGapAfterLastChild = 6;
    // kReferenceGap：第 7 组之后到参考区分隔线的留白（区间留白大于区内行距）。
    inline constexpr int kReferenceGap = 12;
    // kSeparatorThickness：参考区分隔线厚度。
    inline constexpr int kSeparatorThickness = 1;
    // kReferenceGapBelowSeparator：分隔线之后到“术语”行的留白（12 + 1 + 11）。
    inline constexpr int kReferenceGapBelowSeparator = 11;
    // kBottomMargin：滚动区底部留白；窄栏贴底的“全部页面”行 y = Hv − 6 − H_G。
    inline constexpr int kBottomMargin = 6;
    // kRevealScrollMargin：从窄栏点分组时滚动目标 = 该组 rowTop − 4。
    inline constexpr int kRevealScrollMargin = 4;
    // kCurrentEntryViewportDivisor：当前条目在终态视口外时滚动目标 = 条目 top − Hv / 3。
    inline constexpr int kCurrentEntryViewportDivisor = 3;

    // ======== 引导线与强调段 ========

    // kGuideTopGap：引导线从分组行底再往下 2 开始。
    inline constexpr int kGuideTopGap = 2;
    // kGuideThickness：引导线宽度。
    inline constexpr int kGuideThickness = 1;
    // kCurrentMarkerThickness：当前页强调段宽度（x 22..24）。
    inline constexpr int kCurrentMarkerThickness = 2;
    // kCurrentMarkerInset：强调段相对行底面上下各内缩的距离。
    inline constexpr int kCurrentMarkerInset = 4;
    // kGuideBlendWeight：引导线/分隔线颜色 = Blend(不透明色带色, surfaces.border, 160)。
    inline constexpr int kGuideBlendWeight = 160;

    // ======== 浮层外观 ========

    // kOverlayCornerRadius：浮层右上、右下圆角半径（静止打开时）。
    inline constexpr qreal kOverlayCornerRadius = 8.0;
    // kOverlayBorderWidth：浮层右缘与两段弧的描边宽度。
    inline constexpr qreal kOverlayBorderWidth = 1.0;

    // ======== 动画时长（毫秒） ========

    // kExpandMs：色带展开（含浮层打开、抽屉滑入）满程时长。
    inline constexpr int kExpandMs = 220;
    // kCollapseMs：色带收起（含浮层关闭、抽屉滑出）满程时长。
    inline constexpr int kCollapseMs = 180;
    // kGroupMs：分组/Dock 节点展开或收起满程时长。
    inline constexpr int kGroupMs = 160;
    // kMinRetargetMs：中途反向或零距离启动时的最短时长。
    inline constexpr int kMinRetargetMs = 90;
    // kMinFrameIntervalMs / kMaxFrameIntervalMs / kMinRefreshRate：帧间隔夹取范围与刷新率下限（同 PageTabMotion）。
    inline constexpr int kMinFrameIntervalMs = 4;
    inline constexpr int kMaxFrameIntervalMs = 33;
    inline constexpr qreal kMinRefreshRate = 30.0;

    // ======== 显现曲线阈值 ========

    // kLabelRevealStart / kLabelRevealEnd：文字显现 a(p) = smoothstep(0.15, 0.60, p)。
    inline constexpr qreal kLabelRevealStart = 0.15;
    inline constexpr qreal kLabelRevealEnd = 0.60;
    // kChildRevealStart / kChildRevealEnd：子项展开 u(p) = smoothstep(0.35, 1.00, p)。
    inline constexpr qreal kChildRevealStart = 0.35;
    inline constexpr qreal kChildRevealEnd = 1.00;
    // kOverlayRailFadeEnd：透明模式浮层 [0,46) 段底色 alpha = 255·smoothstep(0, 0.4, p)。
    inline constexpr qreal kOverlayRailFadeEnd = 0.4;
    // kGroupCheckedThreshold：分组行显示选中态的条件 e_g < 0.5（且含当前页）。
    inline constexpr qreal kGroupCheckedThreshold = 0.5;

    // ======== 分组通道键 ========

    // kDockNodeChannelBase：“全部页面”Dock 节点的动画通道键 = 1000 + Dock 序号；
    // 0..7 为分组，100 为术语，101 为全部页面（见 FeatureNavigatorContent）。
    inline constexpr int kDockNodeChannelBase = 1000;

    // ======== 内联计算 ========

    // GroupRowHeight 作用：分组行高（窄栏与面板相同）。
    // 入参 metrics：行所用字体的度量；返回：max(32, 字高 + 12)。
    inline int GroupRowHeight(const QFontMetrics& metrics)
    {
        return std::max(kMinimumGroupRowHeight, metrics.height() + kGroupRowTextPadding);
    }

    // ChildRowHeight 作用：单行子项行高（条目、页面、Dock 节点）。
    // 入参 metrics：行所用字体的度量；返回：max(28, 字高 + 10)。
    inline int ChildRowHeight(const QFontMetrics& metrics)
    {
        return std::max(kMinimumChildRowHeight, metrics.height() + kChildRowTextPadding);
    }

    // ChildRowHeightWithSummary 作用：筛选时带一行说明的条目行高。
    // 入参 metrics：行所用字体的度量；返回：单行高 + 字高 + 2。
    inline int ChildRowHeightWithSummary(const QFontMetrics& metrics)
    {
        return ChildRowHeight(metrics) + metrics.height() + kSummaryLineGap;
    }

    // PinnedContentWidth 作用：固定面板的内容目标宽度 Wc。
    // 入参 panelWidth：面板宽（不含 kColumnGap）；返回：panelWidth + 6。
    inline int PinnedContentWidth(const int panelWidth)
    {
        return panelWidth + kColumnGap;
    }

    // GroupRowFullWidth 作用：面板态分组行完整宽度。
    // 入参 contentWidth：Wc；返回：Wc − 17，不小于图标方块边长。
    inline int GroupRowFullWidth(const int contentWidth)
    {
        return std::max(kIconCellSize, contentWidth - kGroupRowRightInset);
    }

    // ChildRowWidth 作用：子项行（条目、术语、Dock 节点、筛选时的扁平页面行）宽度。
    // 入参 contentWidth：Wc；返回：Wc − 50，不小于 0。
    inline int ChildRowWidth(const int contentWidth)
    {
        return std::max(0, contentWidth - kChildBackgroundLeft - kChildRowRightInset);
    }

    // NestedRowWidth 作用：树状页面行宽度。
    // 入参 contentWidth：Wc；返回：Wc − 62，不小于 0。
    inline int NestedRowWidth(const int contentWidth)
    {
        return std::max(0, contentWidth - kNestedBackgroundLeft - kChildRowRightInset);
    }

    // NestedTextInset 作用：树状页面行文字在行内的起点。
    // 入参 depth：页面深度（顶层页为 1）；返回：12 + 12·(depth − 1)，深度小于 1 按 1 处理。
    inline int NestedTextInset(const int depth)
    {
        return kNestedTextInset + kNestedIndentStep * std::max(0, depth - 1);
    }

    // Lerp 作用：线性插值。入参 from/to：两端值，t：0..1；返回：from + (to − from)·t。
    inline qreal Lerp(const qreal from, const qreal to, const qreal t)
    {
        return from + (to - from) * t;
    }

    // Smoothstep 作用：平滑阶跃 t²(3 − 2t)，t = clamp((x − e0)/(e1 − e0), 0, 1)。
    // 入参 edge0/edge1：起止阈值（edge1 ≤ edge0 时按 x ≥ edge1 返回 1）；x：输入；返回：0..1。
    inline qreal Smoothstep(const qreal edge0, const qreal edge1, const qreal x)
    {
        if (edge1 <= edge0)
        {
            return x >= edge1 ? 1.0 : 0.0;
        }
        const qreal t = std::clamp((x - edge0) / (edge1 - edge0), 0.0, 1.0);
        return t * t * (3.0 - 2.0 * t);
    }

    // EaseOutCubic 作用：OutCubic 缓动（与页签动画一致）。入参 t：0..1；返回：1 − (1 − t)³。
    inline qreal EaseOutCubic(const qreal t)
    {
        const qreal clamped = std::clamp(t, 0.0, 1.0);
        const qreal inverse = 1.0 - clamped;
        return 1.0 - inverse * inverse * inverse;
    }

    // LabelReveal 作用：文字显现 a(p)，控制分组名、计数、折角、分隔线透明度。入参 band：色带进度 p。
    inline qreal LabelReveal(const qreal band)
    {
        return Smoothstep(kLabelRevealStart, kLabelRevealEnd, band);
    }

    // ChildReveal 作用：子项展开 u(p)，e_g = o_g·u(p)，也驱动滚动与参考区位置插值。入参 band：色带进度 p。
    inline qreal ChildReveal(const qreal band)
    {
        return Smoothstep(kChildRevealStart, kChildRevealEnd, band);
    }

    // ChildOpacity 作用：子项透明度 = smoothstep(0, 1, e_g)。入参 expansion：e_g。
    inline qreal ChildOpacity(const qreal expansion)
    {
        return Smoothstep(0.0, 1.0, expansion);
    }

    // OverlayRailAlphaFactor 作用：透明模式下浮层 [0,46) 段底色的 alpha 系数。入参 band：p；返回：0..1。
    inline qreal OverlayRailAlphaFactor(const qreal band)
    {
        return Smoothstep(0.0, kOverlayRailFadeEnd, band);
    }

    // RevealWidth 作用：宿主揭开宽度 W(p) = round(46 + (Wc − 46)·p)。
    // 入参 band：p；contentWidth：Wc；返回：宿主宽度（逻辑像素）。
    inline int RevealWidth(const qreal band, const int contentWidth)
    {
        const qreal width = Lerp(static_cast<qreal>(kRailBandWidth), static_cast<qreal>(contentWidth), band);
        return static_cast<int>(std::lround(width));
    }

    // GroupRowWidth 作用：分组行在色带进度 p 下的宽度 = lerp(32, Wc − 17, a(p))。
    // 入参 band：p；contentWidth：Wc；返回：行宽（逻辑像素）。
    inline int GroupRowWidth(const qreal band, const int contentWidth)
    {
        const qreal width = Lerp(static_cast<qreal>(kIconCellSize),
            static_cast<qreal>(GroupRowFullWidth(contentWidth)), LabelReveal(band));
        return static_cast<int>(std::lround(width));
    }

    // LabelOffset 作用：分组名显现时的横向偏移 −6·(1 − a)。入参 labelReveal：a(p)；返回：像素偏移（≤ 0）。
    inline int LabelOffset(const qreal labelReveal)
    {
        return -static_cast<int>(std::lround(static_cast<qreal>(kLabelSlideDistance) * (1.0 - labelReveal)));
    }

    // RetargetDuration 作用：从当前值出发的实际时长 = max(90, full × |剩余距离|)。
    // 入参 fullDurationMs：满程时长；distance：剩余距离（取绝对值）；返回：毫秒。
    inline int RetargetDuration(const int fullDurationMs, const qreal distance)
    {
        const qreal scaled = static_cast<qreal>(fullDurationMs) * std::abs(distance);
        return std::max(kMinRetargetMs, static_cast<int>(std::lround(scaled)));
    }
}
