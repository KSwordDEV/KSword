#pragma once

#include "BehaviorAnalysisPropagationGraph.h"
#include "../UI/PanZoomGraphicsView.h"

#include <QGraphicsItem>
#include <QGraphicsPathItem>
#include <QPainterPath>
#include <QRectF>
#include <QString>
#include <functional>
#include <optional>
#include <vector>

class QContextMenuEvent;
class QGraphicsSceneMouseEvent;
class QKeyEvent;
class QPainter;
class QStyleOptionGraphicsItem;

namespace ks::behavior_analysis
{
    // 关系图的节点或线上标签：只绘制缓存文字；单击选中，双击或 Enter 定位到事件。
    // 调用：由关系图按当前页创建并加入场景，场景清空时一起销毁；不是 QObject，不需要 moc。
    class PropagationEvidenceItem final : public QGraphicsItem
    {
    public:
        std::optional<PropagationObjectContext> objectContext; // 仅对象节点具有菜单身份，线上标签不借用PID。
        std::optional<quint64> fileOrdinal; // 文件落地只按本采样raw-file证据ID定位，不获得进程控制资格。
        std::function<void(const PropagationObjectContext&, bool)> objectSelected; // 冻结对象及其增减选状态，不执行系统控制。
        std::function<void()> selectionOnly; // 选中只改图内选区，并撤下旧的事件定位。
        QString selectionKey; // 同采样重画使用真实实例或来源坐标恢复选区，不使用图元地址。

        // rect 为局部尺寸；text/tooltip 来自本次快照；open 只在双击或 Enter 时定位冻结来源；label 为线上标签。
        PropagationEvidenceItem(QRectF rect, QString text, QString tooltip, std::function<void()> open, bool label = false);

        // 返回固定局部包围盒；主题刷新不修改几何或重建业务投影。
        QRectF boundingRect() const override;
        // 使用动态主题 token 绘制底色、边框和逐行省略的文字。
        void paint(QPainter* painter, const QStyleOptionGraphicsItem* option, QWidget* widget) override;

        // activate：单击与方向键共用，只改变图内选区和工具条目标；toggle 为 true 时按 Ctrl 增减选。
        void activate(bool toggle = false);
        // open：双击与 Enter 共用，先确保选中，再执行定位回调；回调后不再访问成员。
        void open();
        // setSourceAction：事件表反向定位后，把定位入口换成这一次精确原包。
        void setSourceAction(std::function<void()> callback);

    protected:
        // 左键单击只选中；左键双击定位；其它按键交给 Qt 默认处理。
        void mousePressEvent(QGraphicsSceneMouseEvent* event) override;
        void mouseReleaseEvent(QGraphicsSceneMouseEvent* event) override;
        void mouseDoubleClickEvent(QGraphicsSceneMouseEvent* event) override;

    private:
        QRectF m_rect; // 局部节点或线上标签尺寸。
        QString m_text; // 只在快照/语言改变时生成的标签。
        std::function<void()> m_open; // 原包或原生历史的冻结定位入口。
        bool m_label = false; // 线上标签不作为独立节点绘制。
    };

    // 带悬停提示的连线：命中区只覆盖线条附近，曲线围出的空白不弹提示，也不挡住画布拖动。
    class PropagationEdgePathItem final : public QGraphicsPathItem
    {
    public:
        using QGraphicsPathItem::QGraphicsPathItem;

        // 返回加宽后的线条轮廓作为命中与提示区域。
        QPainterPath shape() const override;
    };

    // 关系图画布：共用画布负责平移缩放，本类只处理节点菜单与键盘选择。
    // 调用：由关系图创建一次；navigation/objectMenu/fileMenu/selectionOnly 由关系图设置。
    class PropagationGraphView final : public ks::ui::PanZoomGraphicsView
    {
    public:
        // parent 为关系图控件；构造时登记“全选当前页节点”快捷键。
        explicit PropagationGraphView(QWidget* parent);

        std::vector<PropagationEvidenceItem*> navigation; // 本页可选节点，随场景重建统一清除。
        std::function<void(PropagationObjectContext)> objectMenu; // 对象右键与键盘菜单的唯一接线。
        std::function<void(quint64, const QPoint&)> fileMenu; // 已归档文件节点的导出菜单。
        std::function<void()> selectionOnly; // 全选与手动选择只更新选区并取消旧原包重定位。

    protected:
        // 右键或菜单键：未选中的节点先单独选中，再弹出对应菜单。
        void contextMenuEvent(QContextMenuEvent* event) override;
        // 方向键与空格只选择；Enter 定位到事件并回到主窗口。
        void keyPressEvent(QKeyEvent* event) override;
    };
}
