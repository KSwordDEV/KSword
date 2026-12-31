#include "DetailQuickActionStrip.h"

// ============================================================
// DetailQuickActionStrip.cpp
// 作用：右侧详情面板快捷操作按钮行的实现。
// - 外观：具名动作用共享平铺按钮主题的实底（Neutral / Danger），单色主题图标，工具行统一行高与 8px 间距；
//   “更多操作”是同一行高的方形纯图标按钮；
// - 换行：FlowLayout 按实际宽度换行；隐藏的按钮移出布局，不留空隙；
// - 刷新：只在文字、提示、可用、显隐真正变化时写控件，周期刷新不重写样式、不重建图标。
// ============================================================

#include "FlatButtonTheme.h"
#include "FlowLayout.h"
#include "ThemeAccentIcon.h"
#include "ThemeBinding.h"
#include "ToolbarMetrics.h"
#include "../Internationalization/LanguageManager.h"

#include <QEvent>
#include <QIcon>
#include <QLayoutItem>
#include <QPoint>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <utility>

namespace
{
    constexpr int kActionSpacing = 8;        // kActionSpacing：按钮之间的横向 / 纵向间距（普通动作间距）。
    constexpr int kMinimumRowHeight = 28;    // kMinimumRowHeight：工具行基础行高（与共享工具行度量一致）。
    constexpr int kRowTextPadding = 12;      // kRowTextPadding：行高 = 字体高度 + 该留白（与共享工具行度量一致）。
    const char* const kActionIdProperty = "ks_detail_quick_action_id"; // kActionIdProperty：按钮上记录动作 ID 的属性名。

    // SignatureOf 作用：把动作列表压成“ID / 图标 / 语义色”序列，序列不变时只刷新、不重建按钮。
    // 入参 actions：动作列表。返回：每个动作一项。
    QStringList SignatureOf(const QList<ks::ui::DetailQuickAction>& actions)
    {
        QStringList signature; // signature：输出序列。
        signature.reserve(actions.size());
        for (const ks::ui::DetailQuickAction& action : actions)
        {
            // entry：一个动作的“ID / 图标 / 语义色”，用换行分隔（ID 与路径里不会出现换行）。
            const QString entry = action.id + QLatin1Char('\n') + action.iconPath + QLatin1Char('\n')
                + QString::number(static_cast<int>(action.tone));
            signature.append(entry);
        }
        return signature;
    }

    // ApplyButtonState 作用：只在值变化时写按钮的文字、提示、可访问名称、可用与显隐。
    // 入参 button：目标按钮；text：按钮文字（writeText 为 false 时不写，纯图标按钮用）；toolTip：悬停提示；
    //      accessibleName：可访问名称；enabled / visible：可用与显隐。
    void ApplyButtonState(QToolButton* button, const QString& text, const bool writeText, const QString& toolTip,
        const QString& accessibleName, const bool enabled, const bool visible)
    {
        if (writeText && button->text() != text)
        {
            button->setText(text);
        }
        if (button->toolTip() != toolTip)
        {
            button->setToolTip(toolTip);
        }
        if (button->accessibleName() != accessibleName)
        {
            button->setAccessibleName(accessibleName);
        }
        if (button->isEnabled() != enabled)
        {
            button->setEnabled(enabled);
        }
        if (button->isHidden() == visible)
        {
            button->setHidden(!visible);
        }
    }
}

namespace ks::ui
{
    DetailQuickActionStrip::DetailQuickActionStrip(QWidget* parent)
        : QWidget(parent)
    {
        // ---- 容器：只放当前按钮行；没有登记动作前隐藏，不占面板高度 ----
        setObjectName(QStringLiteral("ks_detail_quick_action_strip"));
        m_layout = new QVBoxLayout(this);
        m_layout->setContentsMargins(0, 0, 0, 0);
        m_layout->setSpacing(0);
        hide();
    }

    void DetailQuickActionStrip::setFocusPredecessor(QWidget* predecessor)
    {
        m_focusPredecessor = predecessor;
        applyTabOrder();
    }

    void DetailQuickActionStrip::setActions(QList<DetailQuickAction> actions,
        std::function<DetailQuickActionState()> moreState,
        std::function<void(const QPoint& anchorGlobal)> moreTrigger)
    {
        // ---- 保存回调；“ID / 图标 / 语义色”序列变化（或第一次）时重建按钮 ----
        m_actions = std::move(actions);
        m_moreState = std::move(moreState);
        m_moreTrigger = std::move(moreTrigger);
        const QStringList signature = SignatureOf(m_actions); // signature：本次动作序列。
        if (!m_built || signature != m_signature)
        {
            m_signature = signature;
            rebuildButtons();
        }
        refresh();
    }

    void DetailQuickActionStrip::rebuildButtons()
    {
        // ---- 旧按钮行：移出布局、隐藏并排队删除（可能正处在旧按钮的点击回调里，不能同步删除） ----
        if (!m_row.isNull())
        {
            m_layout->removeWidget(m_row.data());
            m_row->hide();
            m_row->deleteLater();
        }
        m_row.clear();
        m_flow = nullptr;
        m_buttonSlots.clear();
        m_moreButton.clear();
        m_built = true;

        // ---- 新按钮行：换行布局，按钮之间 8px；左右不再内缩，按钮边缘与下方卡片对齐 ----
        auto* const row = new QWidget(this); // row：新按钮行。
        row->setObjectName(QStringLiteral("ks_detail_quick_action_row"));
        auto* const flow = new FlowLayout(row, 0, kActionSpacing, kActionSpacing); // flow：按钮行的换行布局。

        // ---- 显示顺序：非 Danger 动作按登记顺序在前，Danger 动作按登记顺序在后 ----
        // pass：0 = 非 Danger 动作，1 = Danger 动作。
        for (int pass = 0; pass < 2; ++pass)
        {
            const bool dangerPass = pass == 1; // dangerPass：本轮是否只放 Danger 动作。
            for (const DetailQuickAction& action : std::as_const(m_actions))
            {
                if ((action.tone == FlatButtonTone::Danger) != dangerPass || action.id.isEmpty())
                {
                    continue;
                }
                QToolButton* const button = createActionButton(action, row); // button：具名动作按钮。
                flow->addWidget(button);
                m_buttonSlots.append(ButtonSlot{ action.id, button });
            }
        }
        QToolButton* const more = createMoreButton(row); // more：末尾“更多操作”按钮。
        flow->addWidget(more);
        m_moreButton = more;

        // ---- 统一行高（字号变化时由共享工具行度量重新对齐），首帧前消费按钮的主题绑定 ----
        NormalizeToolbarLayout(flow);
        PrepareWidgetThemeBindingsForShow(row);
        m_layout->addWidget(row);
        row->show();
        m_row = row;
        m_flow = flow;
        applyTabOrder();
    }

    QToolButton* DetailQuickActionStrip::createActionButton(const DetailQuickAction& action, QWidget* row)
    {
        // ---- 图标在左、文字在右；先写入文字，工具行度量据此按文字按钮处理（不锁成方形） ----
        auto* const button = new QToolButton(row); // button：新按钮（按钮行负责释放）。
        button->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        button->setText(action.text ? action.text() : QString());
        button->setProperty(kActionIdProperty, action.id);
        // 普通动作用中性实底，危险动作用危险语义色；焦点提示由共享平铺按钮主题负责（只在键盘焦点时显示）。
        ApplyFlatButtonTheme(button, action.tone, FlatButtonAppearance::Solid);
        SetThemeButtonIcon(button, QIcon(action.iconPath));

        // ---- 点击：按 ID 找最新的动作再调用（同 ID 替换回调时不必重建按钮） ----
        const QString actionId = action.id; // actionId：本按钮对应的动作 ID。
        connect(button, &QToolButton::clicked, this, [this, actionId]()
        {
            triggerAction(actionId);
        });
        return button;
    }

    QToolButton* DetailQuickActionStrip::createMoreButton(QWidget* row)
    {
        // ---- 纯图标、与具名动作同一行高的方形按钮；提示与可访问名称在 refresh 里写 ----
        auto* const button = new QToolButton(row); // button：“更多操作”按钮（按钮行负责释放）。
        button->setToolButtonStyle(Qt::ToolButtonIconOnly);
        ApplyFlatButtonTheme(button, FlatButtonTone::Neutral, FlatButtonAppearance::Solid);
        SetThemeButtonIcon(button, QIcon(QStringLiteral(":/Icon/detail_quick_more.svg")));
        connect(button, &QToolButton::clicked, this, [this]()
        {
            triggerMore();
        });
        return button;
    }

    void DetailQuickActionStrip::refresh()
    {
        // ---- 还没有登记动作：整排隐藏 ----
        if (!m_built || m_flow == nullptr)
        {
            if (!isHidden())
            {
                hide();
            }
            return;
        }

        // ---- 具名动作：逐个求状态（先复制回调再调用），只在值变化时改控件 ----
        const QList<ButtonSlot> buttonSlots = m_buttonSlots; // buttonSlots：按钮快照，回调期间不受列表替换影响。
        QList<QWidget*> wanted;                               // wanted：本次留在换行布局里的按钮（显示顺序）。
        int visibleNamedCount = 0;                            // visibleNamedCount：显示的具名动作数。
        for (const ButtonSlot& buttonSlot : buttonSlots)
        {
            QToolButton* const button = buttonSlot.button.data();     // button：具名动作按钮。
            const DetailQuickAction* const action = actionById(buttonSlot.id); // action：最新登记的同 ID 动作。
            if (button == nullptr || action == nullptr)
            {
                continue;
            }
            const std::function<QString()> textCallback = action->text;                    // textCallback：文字回调副本。
            const std::function<DetailQuickActionState()> stateCallback = action->state;   // stateCallback：状态回调副本。
            const QString buttonText = textCallback ? textCallback() : QString();          // buttonText：按当前语言求得的文字。
            const DetailQuickActionState actionState = stateCallback ? stateCallback() : DetailQuickActionState{}; // actionState：当前状态。
            const QString tip = actionState.toolTip.isEmpty() ? buttonText : actionState.toolTip; // tip：悬停提示。
            ApplyButtonState(button, buttonText, true, tip, buttonText, actionState.enabled, actionState.visible);
            if (actionState.visible)
            {
                wanted.append(button);
                ++visibleNamedCount;
            }
        }

        // ---- “更多操作”：状态回调为空或没有处理函数时不显示；提示默认写“更多操作” ----
        DetailQuickActionState moreState; // moreState：“更多操作”的状态。
        moreState.visible = false;
        if (m_moreState && m_moreTrigger)
        {
            const std::function<DetailQuickActionState()> moreStateCallback = m_moreState; // moreStateCallback：状态回调副本。
            moreState = moreStateCallback();
        }
        // stripWanted：有具名动作显示时显示整排；页面只登记了“更多操作”时，它可用才显示。
        const bool stripWanted = visibleNamedCount > 0
            || (m_actions.isEmpty() && moreState.visible && moreState.enabled);
        if (!m_moreButton.isNull())
        {
            const QString moreText = ks::i18n::sourceText(QStringLiteral("更多操作")); // moreText：按钮名称。
            const QString moreTip = moreState.toolTip.isEmpty() ? moreText : moreState.toolTip; // moreTip：悬停提示。
            ApplyButtonState(m_moreButton.data(), QString(), false, moreTip, moreText, moreState.enabled, moreState.visible);
            if (moreState.visible)
            {
                wanted.append(m_moreButton.data());
            }
        }
        syncRowMembership(wanted);

        // ---- 整排显隐：从隐藏变为显示时先消费本排的主题绑定，首帧就是当前主题 ----
        if (stripWanted && isHidden())
        {
            PrepareWidgetThemeBindingsForShow(this);
            show();
        }
        else if (!stripWanted && !isHidden())
        {
            hide();
        }
    }

    void DetailQuickActionStrip::syncRowMembership(const QList<QWidget*>& wanted)
    {
        if (m_flow == nullptr)
        {
            return;
        }
        // ---- 当前布局成员与目标一致：什么都不做 ----
        QList<QWidget*> current; // current：换行布局里现有的按钮（显示顺序）。
        for (int index = 0; index < m_flow->count(); ++index)
        {
            QLayoutItem* const item = m_flow->itemAt(index); // item：布局项。
            current.append(item != nullptr ? item->widget() : nullptr);
        }
        if (current == wanted)
        {
            return;
        }

        // ---- 重排成员：隐藏的按钮移出布局（换行布局按项累加间距，留在里面会多出空隙） ----
        while (QLayoutItem* const item = m_flow->takeAt(0))
        {
            delete item;
        }
        int rowHeight = kMinimumRowHeight; // rowHeight：整排共同行高，与共享工具行度量同一公式。
        for (QWidget* const widget : wanted)
        {
            rowHeight = std::max(rowHeight, widget->fontMetrics().height() + kRowTextPadding);
        }
        for (QWidget* const widget : wanted)
        {
            m_flow->addWidget(widget);
            // 移出期间字号可能变过：重新加入的按钮按整排行高对齐（值相同时不改控件与样式）。
            NormalizeToolbarControl(widget, rowHeight);
        }
        m_flow->invalidate();
        if (!m_row.isNull())
        {
            m_row->updateGeometry();
        }
    }

    void DetailQuickActionStrip::applyTabOrder()
    {
        // ---- 前驱 → 具名动作（显示顺序）→ “更多操作”；隐藏的按钮由焦点导航自动跳过 ----
        QWidget* previous = m_focusPredecessor.data(); // previous：串接时的上一个控件。
        if (previous == nullptr || previous->window() != window())
        {
            return;
        }
        for (const ButtonSlot& buttonSlot : std::as_const(m_buttonSlots))
        {
            if (!buttonSlot.button.isNull())
            {
                QWidget::setTabOrder(previous, buttonSlot.button.data());
                previous = buttonSlot.button.data();
            }
        }
        if (!m_moreButton.isNull())
        {
            QWidget::setTabOrder(previous, m_moreButton.data());
        }
    }

    const DetailQuickAction* DetailQuickActionStrip::actionById(const QString& id) const
    {
        for (const DetailQuickAction& action : m_actions)
        {
            if (action.id == id)
            {
                return &action;
            }
        }
        return nullptr;
    }

    void DetailQuickActionStrip::triggerAction(const QString& id)
    {
        // ---- 复制回调：处理函数可能弹出确认框，期间面板或宿主都可能被销毁 ----
        const DetailQuickAction* const action = actionById(id); // action：被点击的动作。
        if (action == nullptr || !action->trigger)
        {
            return;
        }
        const std::function<DetailQuickActionState()> stateCallback = action->state; // stateCallback：状态回调副本。
        const std::function<void()> triggerCallback = action->trigger;               // triggerCallback：处理函数副本。

        // ---- 点击时按最新状态复核：按钮状态落后于当前对象时只刷新，不执行 ----
        const DetailQuickActionState actionState = stateCallback ? stateCallback() : DetailQuickActionState{}; // actionState：最新状态。
        if (!actionState.visible || !actionState.enabled)
        {
            refresh();
            return;
        }
        // 调用后不再访问本对象。
        triggerCallback();
    }

    void DetailQuickActionStrip::triggerMore()
    {
        QToolButton* const button = m_moreButton.data(); // button：“更多操作”按钮。
        if (button == nullptr || !m_moreTrigger)
        {
            return;
        }
        const std::function<DetailQuickActionState()> stateCallback = m_moreState;  // stateCallback：状态回调副本。
        const std::function<void(const QPoint&)> triggerCallback = m_moreTrigger;   // triggerCallback：处理函数副本。

        // ---- 点击时按最新状态复核（例如表格当前行已经清空） ----
        const DetailQuickActionState moreState = stateCallback ? stateCallback() : DetailQuickActionState{}; // moreState：最新状态。
        if (!moreState.visible || !moreState.enabled)
        {
            refresh();
            return;
        }
        // 菜单锚点：按钮左下角（菜单出现在按钮正下方）；调用后不再访问本对象。
        const QPoint anchorGlobal = button->mapToGlobal(QPoint(0, button->height())); // anchorGlobal：全局坐标锚点。
        triggerCallback(anchorGlobal);
    }

    void DetailQuickActionStrip::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event != nullptr && event->type() == QEvent::LanguageChange)
        {
            refresh();
        }
    }
}
