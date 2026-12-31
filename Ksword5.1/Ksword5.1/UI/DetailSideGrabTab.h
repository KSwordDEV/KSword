#pragma once

// ============================================================
// DetailSideGrabTab.h
// 作用：
// - 右侧外伸详情面板收起后的细把手窗口（DetailSideGrabTab）：贴在主窗口右缘外侧、垂直居中，
//   左键点击后由宿主重新展开面板；
// - 面板与把手共用的“只圆右侧两角”外形（DetailSideRightRoundedPath / DetailSideRightRoundedRegion）。
// 约束：
// - 把手不接受焦点、显示时不激活；父对象是主窗口（与面板相同），由 DetailSidePanel 创建、放置与删除；
// - 不使用 Q_OBJECT；颜色在绘制时读取当前主题，不缓存。
// 调用方式：只由 DetailSidePanel.cpp 使用（从 DetailSidePanel.cpp 拆出，便于面板继续扩展而不超过 1000 行）。
// ============================================================

#include <QWidget>

#include <functional>

class QEnterEvent;
class QEvent;
class QMouseEvent;
class QPaintEvent;
class QPainterPath;
class QRect;
class QRectF;
class QRegion;
class QSize;

namespace ks::ui
{
    // DetailSideRightRoundedPath 作用：生成只有右侧两个圆角、左缘方角的外形路径。
    // 入参 rect：外形矩形；radius：期望圆角半径（按矩形尺寸自动缩小）；
    //      closed：true 返回闭合填充路径，false 返回不含左边的上、右、下三边描边路径。
    // 返回：QPainterPath（调用方需包含 <QPainterPath>）。调用方式：面板与把手的绘制、窗口外形计算。
    QPainterPath DetailSideRightRoundedPath(const QRectF& rect, qreal radius, bool closed);

    // DetailSideRightRoundedRegion 作用：把右圆角外形转换成窗口区域（顶层窗口 setMask 使用）。
    // 入参 size：窗口逻辑尺寸；radius：圆角半径。返回：区域；尺寸为空时返回空区域。
    QRegion DetailSideRightRoundedRegion(const QSize& size, int radius);

    // DetailSideGrabTab：面板收起后的细把手窗口。
    // - 不接受焦点、显示时不激活，左键在把手内按下并松开视为一次点击，调用 activate；
    // - 底色与面板相同，悬停时改用工具带色，中间画一个向左的折角。
    class DetailSideGrabTab final : public QWidget
    {
    public:
        // 构造函数作用：创建隐藏的把手窗口并设置外形、光标与提示。
        // 入参 mainWindow：父窗口（主窗口）；activate：点击后的回调（宿主展开面板）。
        // 调用方式：DetailSidePanel 构造时 new DetailSideGrabTab(mainWindow, 回调)，面板析构时删除。
        DetailSideGrabTab(QWidget* mainWindow, std::function<void()> activate);

        // placeAt 作用：把把手放到主窗口右缘外侧、垂直居中；位置未变化时不移动。
        // 入参 hostGeometry：主窗口几何（逻辑坐标）。
        void placeAt(const QRect& hostGeometry);

    protected:
        // paintEvent 作用：绘制底色、上右下三边框与向左折角（颜色在绘制时读取当前主题）。
        void paintEvent(QPaintEvent* event) override;

        // enterEvent / leaveEvent 作用：记录悬停状态并重绘；离开时同时放弃未完成的按下。
        void enterEvent(QEnterEvent* event) override;
        void leaveEvent(QEvent* event) override;

        // mousePressEvent / mouseReleaseEvent 作用：左键在把手内按下并松开视为一次点击。
        void mousePressEvent(QMouseEvent* event) override;
        void mouseReleaseEvent(QMouseEvent* event) override;

        // changeEvent 作用：语言切换刷新提示，主题变化重绘。
        void changeEvent(QEvent* event) override;

    private:
        // retranslate 作用：写入提示与可访问名称（复用“展开当前行详情”词条）。
        void retranslate();

        std::function<void()> m_activate; // m_activate：点击回调。
        bool m_hovered = false;           // m_hovered：鼠标是否悬停在把手上。
        bool m_pressed = false;           // m_pressed：左键是否在把手内按下。
    };
}
