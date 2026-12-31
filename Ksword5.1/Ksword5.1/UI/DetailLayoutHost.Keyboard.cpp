#include "DetailLayoutHost.h"

// ============================================================
// DetailLayoutHost.Keyboard.cpp
// 作用：列表页详情的两个键盘动作（每个启用自适应详情的列表页都登记这两个快捷键，作用域“列表页”）。
// - toggleDetailsFromShortcut：快捷键 detail.toggle（默认 Ctrl+I）。右侧面板在展开与收起为把手之间切换；
//   下方折叠时展开或收起下方详情。面板当时属于别的列表页时，这次按键只把面板交接给本页（收起时顺带展开）。
// - switchDetailFocusFromShortcut：快捷键 detail.focus（默认 Ctrl+Shift+I）。在列表与详情之间移动键盘焦点，并认领面板。
//   右侧面板是独立顶层窗口，Tab 链与无鼠标模式的分区都进不去；除了鼠标点进面板，只有这个动作会激活面板窗口，
//   并把焦点放进正文；普通的选中刷新仍以不激活方式显示面板。焦点在面板里时再按一次回到主窗口表格；下方折叠时在表格与下方详情之间移动。
// 约束：
// - 两个快捷键都在 DetailLayoutHost.Adaptive.cpp 创建（表格所在分隔器与面板窗口各挂一个），这里只实现动作；
// - 本文件不被首帧夹具编译，Binding.cpp 不调用这里的函数。
// ============================================================

#include "DetailSidePanel.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QPointer>
#include <QTimer>
#include <QWidget>

namespace
{
    constexpr int kFocusChainLimit = 4096; // kFocusChainLimit：沿焦点链查找的步数上限，焦点链异常时也能结束。

    // FirstTabFocusTarget 作用：按 Tab 键顺序找 root 子孙里第一个可聚焦控件。
    // 焦点链是整个顶层窗口的环：从 root 出发走一圈，只取 root 的子孙，且对所在窗口可见、可用、接受 Tab 键焦点。
    // 入参 root：查找范围（面板正文、面板窗口或下方详情槽），可为空。返回：找到的控件；没有时返回空。
    // 调用方式：焦点要进入详情时调用，结果交给 setFocus。
    QWidget* FirstTabFocusTarget(QWidget* root)
    {
        if (root == nullptr)
        {
            return nullptr;
        }
        QWidget* const window = root->window(); // window：root 所在顶层窗口，可见性按它判断。
        QWidget* candidate = root;              // candidate：沿焦点链前进的当前控件。
        // step：已沿焦点链前进的步数。
        for (int step = 0; step < kFocusChainLimit; ++step)
        {
            candidate = candidate->nextInFocusChain();
            if (candidate == nullptr || candidate == root)
            {
                break;
            }
            // tabFocus：控件是否接受 Tab 键焦点（StrongFocus、WheelFocus 都含 TabFocus 位）。
            const bool tabFocus = (static_cast<int>(candidate->focusPolicy()) & static_cast<int>(Qt::TabFocus)) != 0;
            if (tabFocus && root->isAncestorOf(candidate) && candidate->isEnabled() && candidate->isVisibleTo(window))
            {
                return candidate;
            }
        }
        return nullptr;
    }

    // PanelIsActiveWindow 作用：右侧面板此刻是否是系统活动窗口（键盘输入进入面板）。
    // 不用 QWidget::isActiveWindow：样式开启“共享激活”时，Qt::Tool 窗口在父窗口活动时也报告为活动，
    // 焦点明明还在主窗口表格里也会被当成“已在面板里”。入参 panel：右侧面板（可为空）。
    bool PanelIsActiveWindow(const ks::ui::DetailSidePanel* panel)
    {
        return panel != nullptr && QApplication::activeWindow() == panel;
    }

    // ReturnFocusToTable 作用：把活动窗口与键盘焦点交回页面表格（焦点在右侧面板或下方详情里时使用）。
    // 入参 table：页面原始表格或树（可为空，不可见时不处理）。
    // 调用方式：焦点切换动作从详情回到列表、在面板里按下“收起”快捷键之前调用。
    void ReturnFocusToTable(QWidget* table)
    {
        if (table == nullptr || !table->isVisible())
        {
            return;
        }
        QWidget* const window = table->window(); // window：表格所在的主窗口。
        if (window != nullptr && QApplication::activeWindow() != window)
        {
            window->activateWindow();
        }
        // 窗口尚未完成激活时 Qt 先记下焦点控件，激活后交给它。
        table->setFocus(Qt::ShortcutFocusReason);
    }

    // FocusSidePanelContent 作用：激活右侧面板窗口并把键盘焦点放进正文（镜像里第一个可用 Tab 键到达的控件），
    // 正文没有可聚焦控件时放到面板里第一个可聚焦控件（标题行的“收起”按钮）。面板隐藏时不处理。
    // 入参 panel：右侧面板（可为空）。调用方式：焦点切换动作排队到按键处理结束后调用。
    void FocusSidePanelContent(ks::ui::DetailSidePanel* panel)
    {
        if (panel == nullptr || panel->isHidden())
        {
            return;
        }
        QWidget* target = FirstTabFocusTarget(panel->contentFocusRoot()); // target：焦点目标，优先取正文。
        if (target == nullptr)
        {
            target = FirstTabFocusTarget(panel);
        }
        // 面板平时以不激活方式显示；这里是用户明确要求进入面板，才激活面板窗口。
        panel->activateWindow();
        if (target != nullptr)
        {
            target->setFocus(Qt::ShortcutFocusReason);
        }
    }
}

namespace ks::ui
{
    void DetailLayoutHost::toggleDetailsFromShortcut()
    {
        // 只在下方折叠方案、详情开启且布局完成时响应；其它方案的详情一直可见，无需切换。
        if (!isBound() || !m_detailsEnabled || m_scheme != ks::settings::DetailDisplayScheme::BottomCollapsed)
        {
            return;
        }
        if (m_sideActive)
        {
            // 面板当时属于别的列表页：这次按键只把面板交接给本页（不切换收起状态；收起为把手时直接展开，用户要看的是本页详情）。
            if (claimSidePanel())
            {
                if (m_sidePanelCollapsed)
                {
                    setSidePanelCollapsed(false);
                }
                else
                {
                    syncSidePanelWindow(false);
                }
                return;
            }

            // 右侧面板承载详情：展开 ↔ 收起为把手（写回设置并播放滑动动画）。从主窗口展开时面板不激活，焦点留在表格。
            // 焦点在面板里时按下“收起”：先把活动窗口与焦点交回主窗口表格，面板随后滑回隐藏，焦点不会悬空。
            DetailSidePanel* const panel = adaptiveSidePanel(); // panel：当前右侧面板（可能尚未创建）。
            if (!m_sidePanelCollapsed && PanelIsActiveWindow(panel))
            {
                ReturnFocusToTable(m_tableView.data());
            }
            setSidePanelCollapsed(!m_sidePanelCollapsed);
            return;
        }

        // ---- 下方折叠（窗口最大化、右侧放不下或面板已关闭）：与中间箭头相同，展开或收起下方详情 ----
        // 焦点在下方详情里时先交回表格：详情槽隐藏后 Qt 会把焦点顺延到分隔器外的控件，再按一次快捷键就不再生效。
        QWidget* const focused = QApplication::focusWidget(); // focused：当前键盘焦点控件。
        const bool focusInDetail = m_bottomExpanded && focused != nullptr && !m_detailPane.isNull()
            && m_detailPane->isAncestorOf(focused); // focusInDetail：即将收起的详情槽是否持有焦点。
        if (focusInDetail && !m_tableView.isNull() && m_tableView->isVisible())
        {
            m_tableView->setFocus(Qt::ShortcutFocusReason);
        }
        updateBottomExpanded(!m_bottomExpanded, true);
    }

    void DetailLayoutHost::switchDetailFocusFromShortcut()
    {
        // 与展开/收起动作相同的生效条件：下方折叠方案、详情开启且布局完成。
        if (!isBound() || !m_detailsEnabled || m_scheme != ks::settings::DetailDisplayScheme::BottomCollapsed)
        {
            return;
        }
        if (m_sideActive)
        {
            // ---- 先认领面板：面板当时属于别的列表页时立即交接给本页（不滑动），之后的焦点移动作用于本页面板 ----
            if (claimSidePanel())
            {
                const QPointer<DetailLayoutHost> self(this); // self：同步面板过程中复核宿主仍然存在。
                syncSidePanelWindow(false);
                if (self.isNull())
                {
                    return;
                }
            }
            DetailSidePanel* panel = adaptiveSidePanel(); // panel：当前右侧面板（可能尚未创建或已收起为把手）。

            // ---- 焦点在面板里：交回主窗口表格，面板保持展开 ----
            if (PanelIsActiveWindow(panel))
            {
                ReturnFocusToTable(m_tableView.data());
                return;
            }

            // ---- 焦点在主窗口：面板收起为把手时先展开（与点击把手相同，写回设置），再激活面板并聚焦正文 ----
            if (m_sidePanelCollapsed)
            {
                const QPointer<DetailLayoutHost> self(this); // self：展开过程中复核宿主仍然存在。
                setSidePanelCollapsed(false);
                if (self.isNull())
                {
                    return;
                }
                panel = adaptiveSidePanel();
            }
            if (panel == nullptr || panel->isHidden())
            {
                // 页面隐藏或主窗口不在普通状态时面板不会出现，焦点留在原处。
                return;
            }
            // 排队到本次按键处理结束后再激活面板，避免在主窗口的快捷键分发途中切换活动窗口。
            const QPointer<DetailSidePanel> panelGuard(panel); // panelGuard：排队期间面板可能被关闭删除。
            QTimer::singleShot(0, panel, [panelGuard]()
            {
                if (!panelGuard.isNull())
                {
                    FocusSidePanelContent(panelGuard.data());
                }
            });
            return;
        }

        // ---- 下方折叠：焦点在下方详情里时回到表格，否则展开下方详情（已展开时保持）并把焦点放进去 ----
        if (m_detailPane.isNull())
        {
            return;
        }
        QWidget* const focused = QApplication::focusWidget(); // focused：当前键盘焦点控件。
        if (focused != nullptr && m_detailPane->isAncestorOf(focused))
        {
            ReturnFocusToTable(m_tableView.data());
            return;
        }
        if (!m_bottomExpanded)
        {
            // 展开时详情槽立即变为可见（动画只改高度），下面可以直接聚焦其中的控件。
            const QPointer<DetailLayoutHost> self(this); // self：布局步骤的同步回调里宿主可能被重绑或销毁。
            updateBottomExpanded(true, true);
            if (self.isNull() || m_detailPane.isNull())
            {
                return;
            }
        }
        QWidget* const target = FirstTabFocusTarget(m_detailPane.data()); // target：下方详情里第一个可聚焦控件。
        if (target != nullptr)
        {
            target->setFocus(Qt::ShortcutFocusReason);
        }
    }
}
