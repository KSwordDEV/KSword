#include "DetailLayoutHost.h"

// ============================================================
// DetailLayoutHost.Actions.cpp
// 作用：右侧详情面板的快捷操作登记（DetailLayoutHost::setQuickActions / refreshQuickActions）。
// - 登记内容保存在宿主的子对象里（m_quickActions），面板创建时取用（attachQuickActionsToPanel，Adaptive.cpp 调用）；
// - 按钮行是面板里的 DetailQuickActionStrip；页面在“当前行刷新”入口末尾调用 refreshQuickActions；
// - 末尾“更多操作”：页面给了处理函数就交给页面（例如先冻结当前对象再弹原菜单），否则在表格当前行打开该页原有的
//   右键菜单（OpenItemViewContextMenuAtCurrent，与无鼠标模式的菜单键同一实现），点击时才读取当前表格。
// 约束：本文件不被首帧夹具编译，Binding.cpp 不调用这里的函数。
// ============================================================

#include "DetailQuickActionStrip.h"
#include "DetailSidePanel.h"
#include "ItemViewContextMenu.h"
#include "../Internationalization/LanguageManager.h"

#include <QAbstractItemView>
#include <QModelIndex>
#include <QPoint>
#include <QPointer>

#include <utility>

namespace
{
    // DetailQuickActionStore：宿主的子对象（不使用 Q_OBJECT），保存页面登记的快捷操作与“更多操作”处理函数。
    class DetailQuickActionStore final : public QObject
    {
    public:
        // 构造函数作用：挂到宿主下，随宿主释放。入参 host：宿主（QObject 父对象）。
        explicit DetailQuickActionStore(QObject* host)
            : QObject(host)
        {
            setObjectName(QStringLiteral("ks_detail_quick_action_store"));
        }

        QList<ks::ui::DetailQuickAction> actions;                   // actions：页面登记的快捷操作。
        std::function<void(const QPoint& anchorGlobal)> moreHandler; // moreHandler：页面的“更多操作”处理函数（可为空）。
    };

    // StoreOf 作用：取宿主的登记对象；类型不符或已销毁时返回空。
    DetailQuickActionStore* StoreOf(const QPointer<QObject>& pointer)
    {
        return dynamic_cast<DetailQuickActionStore*>(pointer.data());
    }
}

namespace ks::ui
{
    void DetailLayoutHost::setQuickActions(QList<DetailQuickAction> actions,
        std::function<void(const QPoint& anchorGlobal)> moreHandler)
    {
        // ---- 保存到子对象（首次调用时创建）；面板已经存在时立即交给面板的按钮行 ----
        DetailQuickActionStore* store = StoreOf(m_quickActions); // store：登记对象。
        if (store == nullptr)
        {
            store = new DetailQuickActionStore(this);
            m_quickActions = store;
        }
        store->actions = std::move(actions);
        store->moreHandler = std::move(moreHandler);
        if (DetailSidePanel* const panel = adaptiveSidePanel())
        {
            attachQuickActionsToPanel(panel);
        }
    }

    void DetailLayoutHost::refreshQuickActions()
    {
        // 面板尚未创建时不处理：面板创建时 attachQuickActionsToPanel 会按当时的对象求一次。
        DetailSidePanel* const panel = adaptiveSidePanel(); // panel：本宿主的右侧面板（可能为空）。
        DetailQuickActionStrip* const strip = panel != nullptr ? panel->quickActionStrip() : nullptr; // strip：按钮行。
        if (strip != nullptr)
        {
            strip->refresh();
        }
    }

    void DetailLayoutHost::attachQuickActionsToPanel(DetailSidePanel* panel)
    {
        DetailQuickActionStrip* const strip = panel != nullptr ? panel->quickActionStrip() : nullptr; // strip：面板的按钮行。
        if (strip == nullptr)
        {
            return;
        }
        // store：页面登记（可为空）。页面没有登记时按钮行只有“更多操作”：表格有原有右键菜单且选中了一行时显示。
        DetailQuickActionStore* const store = StoreOf(m_quickActions);
        const QPointer<DetailLayoutHost> guard(this); // guard：回调里的宿主弱指针（面板可能比宿主晚释放）。

        // ---- “更多操作”的状态：页面给了处理函数时有表格就显示；否则表格确实有右键菜单才显示；有当前行时可用 ----
        std::function<DetailQuickActionState()> moreState = [guard]()
        {
            DetailQuickActionState state; // state：返回的状态。
            QAbstractItemView* const view = guard.isNull() ? nullptr : guard->m_tableView.data(); // view：宿主当前表格。
            const DetailQuickActionStore* const current = guard.isNull() ? nullptr : StoreOf(guard->m_quickActions); // current：最新登记。
            const bool pageHandles = current != nullptr && static_cast<bool>(current->moreHandler); // pageHandles：页面自己处理“更多操作”。
            state.visible = view != nullptr && (pageHandles || ItemViewOffersContextMenu(view));
            state.enabled = state.visible && view->currentIndex().isValid();
            if (state.visible && !state.enabled)
            {
                // 禁用时写明原因；可用时按钮行显示默认提示“更多操作”。
                state.toolTip = ks::i18n::sourceText(QStringLiteral("请先选中一行。"));
            }
            return state;
        };

        // ---- “更多操作”的处理：页面处理函数优先；否则在表格当前行打开原有右键菜单（点击时才读取当前表格） ----
        std::function<void(const QPoint&)> moreTrigger = [guard](const QPoint& anchorGlobal)
        {
            if (guard.isNull())
            {
                return;
            }
            DetailQuickActionStore* const current = StoreOf(guard->m_quickActions); // current：最新登记。
            if (current != nullptr && current->moreHandler)
            {
                // 复制处理函数再调用：菜单期间页面可能重新登记快捷操作。
                const std::function<void(const QPoint&)> handler = current->moreHandler; // handler：处理函数副本。
                handler(anchorGlobal);
                return;
            }
            OpenItemViewContextMenuAtCurrent(guard->m_tableView.data());
        };
        // actions：页面登记的具名动作；没有登记时为空列表（按钮行只剩“更多操作”）。
        const QList<DetailQuickAction> actions = store != nullptr ? store->actions : QList<DetailQuickAction>();
        strip->setActions(actions, std::move(moreState), std::move(moreTrigger));
    }
}
