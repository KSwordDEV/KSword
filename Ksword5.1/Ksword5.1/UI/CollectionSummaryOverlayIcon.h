#pragma once

// ============================================================
// CollectionSummaryOverlayIcon.h
// 作用：采集摘要覆盖层的 ⓘ 图标控件（自绘标签）：
// - 只在指针靠近摘要（摘要文字随之淡出）或摘要放不下时由覆盖层控制器显示；
// - 悬停显示“完整摘要 + 诊断细节 + 单击复制摘要”提示；
// - 左键单击把“完整摘要 + 诊断细节”复制到剪贴板，并在图标旁提示“已复制”；
// - 双击、右键、右键菜单都在图标上吞掉，不会传给表格及其祖先；
// - 滚轮转给表格当前视口，与滚在摘要行（鼠标穿透）下方一样可以滚动表格。
// 约束：
// - 不取焦点（Qt::NoFocus），点击不会把焦点从表格抢走；
// - 底色与图形在绘制时按主题现场取色，不依赖祖先 QSS（透明模式下 QLabel 底色会被清成透明）；
// - 图标从不调用 setToolTip，提示文字每次悬停现场拼接，避开语言管理器对 toolTip 的托管；
// - 不需要 Q_OBJECT：交互全部通过重写事件函数实现，状态变化用回调告诉控制器。
// ============================================================

#include <QElapsedTimer>
#include <QLabel>
#include <QPoint>
#include <QString>

#include <functional>

class QContextMenuEvent;
class QEnterEvent;
class QEvent;
class QHideEvent;
class QMouseEvent;
class QPaintEvent;
class QWheelEvent;
class QWidget;

namespace ks::ui::summary_overlay
{
    // SummaryInfoIconCallbacks：图标交给覆盖层控制器的回调；任一项为空时对应功能不做事。
    struct SummaryInfoIconCallbacks
    {
        std::function<void()> pointerChanged; // pointerChanged：指针进入或离开图标、图标被隐藏时调用，控制器据此排队复核“指针是否靠近摘要”。
        std::function<QString()> plainText;   // plainText：返回要复制的纯文本（完整摘要 + 诊断细节），空串表示没有可复制内容。
        std::function<QString()> toolTipText; // toolTipText：返回悬停提示的富文本（已转义，含单击释义），空串表示不显示提示。
    };

    // ============================================================
    // SummaryInfoIcon
    // 作用：覆盖层的 ⓘ 图标；由覆盖层控制器创建为表格视图的直接子控件。
    // 调用方式：new SummaryInfoIcon(表格视图)，再 setCallbacks 接上文字来源；
    //          显隐、几何与透明度全部由控制器决定，图标自身只处理交互与绘制。
    // ============================================================
    class SummaryInfoIcon final : public QLabel
    {
    public:
        // 构造：设置手形光标、不取焦点，初始隐藏。传入：parent 为表格视图（QAbstractScrollArea）。
        explicit SummaryInfoIcon(QWidget* parent);

        // setCallbacks 作用：替换全部回调；控制器析构前传入空结构解除绑定。
        // 传入：callbacks 为新的回调集合（按值传入后移入成员）。
        void setCallbacks(SummaryInfoIconCallbacks callbacks);

    protected:
        // event 作用：悬停提示事件现场拼接提示（复制后短时间内仍显示“已复制”），其余交给 QLabel。
        // 传入：event 为待处理事件。返回：是否已处理。
        bool event(QEvent* event) override;

        // paintEvent 作用：按常态/悬停/按下画圆角底色，再画按底色校准对比度的 ⓘ 图形。
        void paintEvent(QPaintEvent* event) override;

        // enterEvent / leaveEvent 作用：重画悬停底色，并通知控制器复核指针位置。
        void enterEvent(QEnterEvent* event) override;
        void leaveEvent(QEvent* event) override;

        // hideEvent 作用：被隐藏时清除按下状态并通知控制器（隐藏不一定伴随 Leave）。
        void hideEvent(QHideEvent* event) override;

        // mousePressEvent / mouseReleaseEvent 作用：左键在图标内按下并释放时复制摘要；其它按键只吞掉。
        void mousePressEvent(QMouseEvent* event) override;
        void mouseReleaseEvent(QMouseEvent* event) override;

        // mouseDoubleClickEvent 作用：吞掉双击，第二次按下不重复复制，也不冒泡到表格的双击逻辑。
        void mouseDoubleClickEvent(QMouseEvent* event) override;

        // contextMenuEvent 作用：吞掉右键菜单请求，图标上不弹出表格或页面的菜单。
        void contextMenuEvent(QContextMenuEvent* event) override;

        // wheelEvent 作用：把滚轮转给表格当前视口；视口未接受时让事件继续向祖先传播。
        void wheelEvent(QWheelEvent* event) override;

    private:
        // copySummary 作用：把回调给出的纯文本写入剪贴板，并在 globalPos 附近提示“已复制”。
        // 传入：globalPos 为左键释放时的屏幕坐标。
        void copySummary(const QPoint& globalPos);

        // notifyPointerChanged 作用：回调存在时通知控制器复核指针位置。
        void notifyPointerChanged();

        SummaryInfoIconCallbacks m_callbacks; // m_callbacks：控制器提供的回调。
        QElapsedTimer m_copiedClock;          // m_copiedClock：最近一次复制的计时；未复制过时无效。
        bool m_pressed = false;               // m_pressed：左键是否在图标上按下且尚未释放（决定按下底色与是否复制）。
    };
}
