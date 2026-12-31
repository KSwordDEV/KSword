#pragma once

#include <QGraphicsView>
#include <functional>

namespace ks::ui
{
    // 专业关系画布的共用导航：只移动视口，不移动节点、不产生业务选择或修改数据。
    // 宿主保留自己的场景与命中逻辑，更新图元后调用setContentBounds同步实际内容范围。
    class PanZoomGraphicsView : public QGraphicsView
    {
    public:
        // parent拥有视图；默认100%，左键空白/中键任意处平移，滚轮围绕鼠标缩放。
        explicit PanZoomGraphicsView(QWidget* parent = nullptr);

        // bounds为实际图元范围；resetView只用于换采样/明确换页，普通刷新保留中心和比例。
        void setContentBounds(const QRectF& bounds, bool resetView = false);
        // 返回当前比例；按钮和百分比读此值，不从节点字号或DPI推算。
        qreal zoomFactor() const;
        // 围绕视口中心缩放；factor须大于零，按钮可用1.2及其倒数。
        void zoomBy(qreal factor);
        // 适应全部内容或恢复100%；二者只改变相机，不清除选择。
        void fitContent();
        void resetZoom();

        std::function<void(qreal)> zoomChanged; // 可选：宿主更新比例展示，回调不负责重新构图。

    protected:
        // 输入均为视口逻辑坐标；节点左键与右键继续交给原QGraphicsView分发。
        void mousePressEvent(QMouseEvent* event) override;
        void mouseMoveEvent(QMouseEvent* event) override;
        void mouseReleaseEvent(QMouseEvent* event) override;
        void wheelEvent(QWheelEvent* event) override;
        void resizeEvent(QResizeEvent* event) override;
        bool viewportEvent(QEvent* event) override;

    private:
        // 把给定场景点固定在视口anchor下方，避免多次缩放让鼠标指向的节点漂移。
        void zoomAt(qreal scale, const QPoint& anchor);
        // 根据内容与视口留出平移边界；不把导航留白计入“适应全部”。
        void updateNavigationBounds();
        // 松键、丢失捕获或隐藏时清退拖动状态，恢复原生指针。
        void endPan();

        QRectF m_contentBounds; // 当前实际内容边界，与扩大的可导航sceneRect分开。
        QPoint m_previousPointer; // 上一平移位置，使用视口逻辑像素。
        Qt::MouseButton m_panButton = Qt::NoButton; // 本次持有的拖动按键，不消费其它按钮的释放。
    };
}
