#pragma once

// ============================================================
// DetailQuickActionStrip.h
// 作用：
// - 右侧详情面板（DetailSidePanel）标题行与正文之间的一排快捷操作按钮；
// - 按钮来自宿主登记的 DetailQuickAction（DetailLayoutHost::setQuickActions），末尾固定一个纯图标“更多操作”；
// - 具名动作带图标与文字（ToolButtonTextBesideIcon），放进共享换行布局 FlowLayout，360px 宽的面板放不下时换行；
// - Danger 语义色的动作排在最后；刷新只改文字、可用、显隐与提示，动作 ID / 图标 / 语义色变化时才重建按钮；
// - 所有具名动作都隐藏时整排收起（例如分组标题行、检测行、未选中）。
// 约束：
// - 不使用 QToolButton::setDefaultAction（QAction 一变化会用原图重设图标，盖掉主题着色）；
// - 按钮回调先复制再调用：处理函数可能弹出确认框，期间面板或宿主都可能被销毁，调用后不再访问本对象；
// - 焦点顺序：标题行按钮 → 本排按钮 → 正文（由 setFocusPredecessor 指定前驱，重建后重新串接）。
// 调用方式：DetailSidePanel 在标题行之后创建并登记焦点前驱；DetailLayoutHost.Actions.cpp 调用 setActions / refresh。
// ============================================================

#include "DetailLayoutHost.h"

#include <QList>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <QWidget>

#include <functional>

class QEvent;
class QPoint;
class QToolButton;
class QVBoxLayout;

namespace ks::ui
{
    class FlowLayout;

    // DetailQuickActionStrip：右侧详情面板里的快捷操作按钮行。
    class DetailQuickActionStrip final : public QWidget
    {
    public:
        // 构造函数作用：创建空的按钮行容器并隐藏（没有登记动作时不占位置）。
        // 入参 parent：面板内容层。调用方式：DetailSidePanel::buildContent 在标题行之后创建。
        explicit DetailQuickActionStrip(QWidget* parent);

        // setFocusPredecessor 作用：指定 Tab 键顺序里排在本排按钮之前的控件（面板标题行最后一个按钮）。
        // 入参 predecessor：前驱控件，须与本控件在同一窗口；按钮已建好时立即重新串接。
        void setFocusPredecessor(QWidget* predecessor);

        // setActions 作用：替换动作与“更多操作”的回调；动作 ID / 图标 / 语义色序列变化时重建按钮，然后刷新一次。
        // 入参 actions：页面登记的动作；moreState：“更多操作”的显隐 / 可用 / 提示（为空时不显示）；
        //      moreTrigger：“更多操作”的处理函数，入参为按钮左下角的全局坐标（为空时不显示）。
        void setActions(QList<DetailQuickAction> actions,
            std::function<DetailQuickActionState()> moreState,
            std::function<void(const QPoint& anchorGlobal)> moreTrigger);

        // refresh 作用：重新求每个按钮的文字、显隐、可用与提示，只在值变化时改控件；按显隐决定整排是否显示。
        // 调用方式：宿主的 refreshQuickActions、语言切换时调用；回调只做查询，不应修改动作列表。
        void refresh();

    protected:
        // changeEvent 作用：语言切换时刷新按钮文字与提示（文字回调每次按当前语言求值）。
        void changeEvent(QEvent* event) override;

    private:
        // ButtonSlot：一个具名动作按钮（按显示顺序保存）。
        struct ButtonSlot
        {
            QString id;                   // id：对应的动作 ID。
            QPointer<QToolButton> button; // button：按钮（随按钮行释放）。
        };

        // rebuildButtons 作用：丢弃旧按钮行，按当前动作建新按钮行（非 Danger 在前、Danger 在后，末尾“更多操作”）。
        void rebuildButtons();
        // createActionButton 作用：建一个带图标与文字的具名动作按钮。入参 action：动作；row：按钮行。返回：新按钮。
        QToolButton* createActionButton(const DetailQuickAction& action, QWidget* row);
        // createMoreButton 作用：建末尾纯图标“更多操作”按钮。入参 row：按钮行。返回：新按钮。
        QToolButton* createMoreButton(QWidget* row);
        // syncRowMembership 作用：让换行布局里只留下要显示的按钮（隐藏按钮不留间距），成员变化时统一行高。
        // 入参 wanted：要显示的按钮（显示顺序）。
        void syncRowMembership(const QList<QWidget*>& wanted);
        // applyTabOrder 作用：把按钮依次串在焦点前驱之后（前驱为空或不在同一窗口时不处理）。
        void applyTabOrder();
        // actionById 作用：按 ID 找动作。返回：动作指针（指向 m_actions，列表替换后失效）；没有时为空。
        const DetailQuickAction* actionById(const QString& id) const;
        // triggerAction / triggerMore 作用：按钮点击；先按最新状态复核，再复制回调并调用，调用后不再访问本对象。
        void triggerAction(const QString& id);
        void triggerMore();

        QVBoxLayout* m_layout = nullptr;                                // m_layout：容器布局（只放当前按钮行）。
        QPointer<QWidget> m_row;                                        // m_row：当前按钮行（重建时排队删除旧行）。
        FlowLayout* m_flow = nullptr;                                   // m_flow：当前按钮行的换行布局（随按钮行释放）。
        QList<DetailQuickAction> m_actions;                             // m_actions：页面登记的动作副本。
        QStringList m_signature;                                        // m_signature：已建按钮对应的“ID / 图标 / 语义色”序列。
        bool m_built = false;                                           // m_built：是否已经建过按钮行。
        QList<ButtonSlot> m_buttonSlots;                                // m_buttonSlots：具名动作按钮（显示顺序）。
        QPointer<QToolButton> m_moreButton;                             // m_moreButton：末尾“更多操作”按钮。
        std::function<DetailQuickActionState()> m_moreState;            // m_moreState：“更多操作”的状态回调。
        std::function<void(const QPoint& anchorGlobal)> m_moreTrigger;  // m_moreTrigger：“更多操作”的处理函数。
        QPointer<QWidget> m_focusPredecessor;                           // m_focusPredecessor：焦点顺序里的前驱控件。
    };
}
