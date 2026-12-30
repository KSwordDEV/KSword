#pragma once

// ============================================================
// FeatureNavigatorSurface.h
// 作用：功能目录侧栏的三种宿主底板，以及侧栏全部文件共用的取色函数。
// - Docked：工作区行左列里的方形色带，铺满整列（窄栏 46 或固定面板 m_panelWidth + 6），
//   颜色与页面外框角片同源（普通 = content，透明/背景图 = SurfaceAlt×α），不画圆角、不描边、不抗锯齿；
// - Overlay：浮层宿主，从 x=0 起盖住窄栏；静止打开时不透明、左侧方角、右上/右下 8px 圆角，
//   只沿右缘与两段弧描 1px 边；外观随 setOverlayProgress 从“窄栏”过渡到“完整浮层”；
// - Motion：固定展开/收起动画期间的临时宿主（对象名 ksFeatureNavigatorMotionHost），静止时隐藏；
//   OpaqueBand 外观铺不透明色带并声明 WA_OpaquePaintEvent，ContentOnly 外观不画底。
// 托管内容：setManagedContent 登记统一本体，resizeEvent 中把它放到 (0, 0, 宽, 高)；
//   宽度可固定为 Wc（本体宽于宿主时被裁剪），或传 -1 跟随宿主宽度。
// 约束：只画自己的底板；不给 Dock 区补角片、不新增全高描边；颜色在绘制时求值，不缓存 QColor。
//   不需要 Q_OBJECT。实现文件：UI/FeatureNavigatorSurface.cpp（A 组）。
// ============================================================

#include <QColor>
#include <QPointer>
#include <QStyle>
#include <QWidget>

#include "FlatButtonTheme.h"

class QAbstractButton;
class QPainter;
class QPainterPath;
class QPaintEvent;
class QPalette;
class QResizeEvent;

namespace ks::ui
{
    // ======== 取色函数（侧栏所有文件只经这里取色） ========

    // FeatureNavigatorBandColor 作用：色带颜色，与页面外框角片同源。
    // 入参 widget：所在控件（判断主窗口背景模式）；返回：PageFrameRailColor(widget)，
    //      普通模式 = content（α=255），透明/背景图模式 = SurfaceAlt×MainDataSurfaceAlpha。
    // 调用方式：停靠色带 paintEvent 每次绘制时求值。
    QColor FeatureNavigatorBandColor(const QWidget* widget);

    // FeatureNavigatorOpaqueBandColor 作用：与色带同色、alpha=255 的版本。
    // 入参 widget：所在控件；返回：不透明色带色。供浮层、固定动画宿主（OpaqueBand）、行按钮取色板、
    //      引导线与强调段校准使用。
    QColor FeatureNavigatorOpaqueBandColor(const QWidget* widget);

    // FeatureNavigatorReadableText 作用：preferred 在 background 上的可读文字色（4.5:1）。
    // 入参 preferred：期望文字色（TextPrimaryColor / TextSecondaryColor）；background：行实际底色；
    //      widget：所在控件。透明模式同时对 {background, background 叠黑, background 叠白} 三个底校准，
    //      同一控件在半透明停靠宿主与不透明浮层之间移动时无需重算。返回：校准后的颜色。
    QColor FeatureNavigatorReadableText(const QColor& preferred, const QColor& background, const QWidget* widget);

    // FeatureNavigatorButtonPalette 作用：侧栏行按钮交给共享状态配方的取色板（替代旧 entryPalette）。
    // 入参 button：行按钮（分组行、Dock 节点行、条目/术语/页面行）；
    // 返回：父控件 palette（无父控件时用应用 palette），Base = 不透明色带色，AlternateBase = surfaces.header。
    // 调用方式：FlatButtonColorsForState(FeatureNavigatorButtonPalette(this), Neutral, Navigation, state)。
    QPalette FeatureNavigatorButtonPalette(const QWidget* button);

    // FeatureNavigatorRowState 作用：把样式选项状态位换算成共享按钮状态（分组行与条目行共用同一判定）。
    // 入参 button：行按钮（用于 HasFlatButtonKeyboardFocus）；state：QStyleOptionToolButton::state。
    // 返回：Disabled（未启用）> Checked（State_On）> Pressed（State_Sunken）> Hover（悬停或键盘焦点）> Normal。
    FlatButtonState FeatureNavigatorRowState(const QAbstractButton* button, QStyle::State state);

    // FeatureNavigatorGuideColor 作用：引导线与参考区分隔线颜色。
    // 入参 widget：所在控件；返回：Blend(不透明色带色, surfaces.border, 160)，透明模式 alpha 乘 MainDataSurfaceAlpha。
    // 调用方注意：返回值尚未乘行/分隔线自身的显现透明度，绘制时再用 QPainter::setOpacity。
    QColor FeatureNavigatorGuideColor(const QWidget* widget);

    // FeatureNavigatorCurrentMarkerColor 作用：当前页强调段颜色。
    // 入参 widget：所在控件；返回：EnsureTextContrast(ControlAccentColor, 不透明色带色, 3.0)（与页签标记同式）。
    QColor FeatureNavigatorCurrentMarkerColor(const QWidget* widget);

    // ======== 宿主底板 ========

    class FeatureNavigatorSurface final : public QWidget
    {
    public:
        // SurfaceRole：底板用途，决定绘制方式。
        enum class SurfaceRole
        {
            Docked,  // Docked：工作区行左列的方形色带（FeatureNavigator 的布局子控件）。
            Overlay, // Overlay：浮层宿主（工作区行的直接子控件，对象名 ksFeatureNavigatorOverlay）。
            Motion   // Motion：固定展开/收起动画宿主（工作区行的直接子控件，对象名 ksFeatureNavigatorMotionHost）。
        };

        // MotionLook：Motion 角色的外观。
        enum class MotionLook
        {
            OpaqueBand, // OpaqueBand：铺不透明色带并设 WA_OpaquePaintEvent（不透明模式 P1/P2，盖住页面）。
            ContentOnly // ContentOnly：不画底、清除 WA_OpaquePaintEvent（透明模式 P3/P4，色带已由停靠宿主铺满）。
        };

        // 构造函数作用：创建底板（不自动铺底、不声明不透明），登记主题刷新（BindWidgetTheme → update()）。
        // 入参 parent：父控件；role：底板用途。对象名与 F6 分区标记由 FeatureNavigator 设置。
        FeatureNavigatorSurface(QWidget* parent, SurfaceRole role);

        // role 作用：返回底板用途。
        SurfaceRole role() const;

        // setManagedContent 作用：登记托管的统一本体并立即按当前尺寸摆放。
        // 入参 content：统一本体（调用前调用方已 content->setParent(this)；父控件不是本宿主时不登记）；
        //      contentWidth：本体宽度，-1 表示跟随宿主宽度。
        // 调用方式：FeatureNavigator::moveContentTo 在换父级之后调用；本函数不改父级、不改焦点、不 show。
        void setManagedContent(QWidget* content, int contentWidth);

        // releaseManagedContent 作用：忘记托管的本体（内容即将移到其它宿主时调用，可重复调用）。
        void releaseManagedContent();

        // managedContent 作用：返回当前托管的本体；本体已被移到其它父控件时返回 nullptr。
        QWidget* managedContent() const;

        // setManagedContentWidth / managedContentWidth 作用：改写/读取托管宽度（-1 跟随宿主），改写后立即重新摆放。
        void setManagedContentWidth(int contentWidth);
        int managedContentWidth() const;

        // setMotionLook / motionLook 作用：设置/读取动画宿主外观（仅 Motion 角色生效，其它角色忽略）。
        // OpaqueBand 同时设置 WA_OpaquePaintEvent，ContentOnly 清除它；变化时 update()。
        void setMotionLook(MotionLook look);
        MotionLook motionLook() const;

        // setOverlayProgress / overlayProgress 作用：设置/读取浮层外观进度（仅 Overlay 角色生效）。
        // 入参 progress：0..1（超出范围夹取）。0 与窄栏外观相同；1 为完整浮层外观。派生规则：
        //      右侧圆角 = 8·a(p)，右缘描边 alpha 乘 a(p)；透明模式下 [0,46) 段底色 alpha = 255·smoothstep(0, 0.4, p)，
        //      其余部分始终不透明。默认值为 1（静止打开外观）。
        void setOverlayProgress(qreal progress);
        qreal overlayProgress() const;

    protected:
        // paintEvent 作用：按角色绘制。Docked → fillRect(rect(), BandColor)；Motion/OpaqueBand → fillRect(OpaqueBandColor)；
        //      Motion/ContentOnly → 不画；Overlay → paintOverlay。
        void paintEvent(QPaintEvent* event) override;

        // resizeEvent 作用：宿主尺寸变化后重新摆放托管本体（layoutManagedContent）。
        void resizeEvent(QResizeEvent* event) override;

    private:
        // layoutManagedContent 作用：本体仍是本宿主的子控件时，setGeometry(0, 0, 宽, height())；
        //      宽 = m_contentWidth（-1 时取 width()）。几何未变时不调用 setGeometry。
        void layoutManagedContent();

        // paintDocked 作用：停靠色带的方形填充（无抗锯齿）。入参 painter：已在本控件上开始的画家。
        void paintDocked(QPainter& painter) const;

        // paintMotion 作用：动画宿主按外观填充或跳过。入参 painter：已开始的画家。
        void paintMotion(QPainter& painter) const;

        // paintOverlay 作用：浮层按外观进度绘制：[0,46) 窄栏段（透明模式按进度 alpha）、其余不透明底、
        //      右侧圆角与右缘描边。入参 painter：已开始的画家（函数内自行开关抗锯齿）。
        void paintOverlay(QPainter& painter) const;

        // overlayOutline 作用：浮层外轮廓路径：左侧方角，右上/右下圆角 radius；inset 为描边半像素内缩。
        // 入参 radius：圆角半径（0 时为矩形）；inset：四边内缩量。返回：路径。
        QPainterPath overlayOutline(qreal radius, qreal inset) const;

        // overlayEdgePath 作用：只含右缘竖线与两段弧的开放路径（描边用，不沿左、上、下边）。
        // 入参 radius：圆角半径；inset：内缩量。返回：路径。
        QPainterPath overlayEdgePath(qreal radius, qreal inset) const;

        SurfaceRole m_role = SurfaceRole::Docked;          // m_role：底板用途。
        MotionLook m_look = MotionLook::OpaqueBand;        // m_look：Motion 角色外观。
        qreal m_overlayProgress = 1.0;                     // m_overlayProgress：浮层外观进度 p（0..1）。
        QPointer<QWidget> m_content;                       // m_content：托管的统一本体（不拥有）。
        int m_contentWidth = -1;                           // m_contentWidth：托管宽度，-1 跟随宿主。
    };
}
