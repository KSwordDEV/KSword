#include "FeatureNavigatorContent.h"

// ============================================================
// FeatureNavigatorContentInput.cpp
// 作用：功能目录统一本体的键盘规则与分组行点击路由。
// 规则（§4）：
// - 筛选框：Enter 打开第一条可见子项，↓ 进入第一条子项；
// - 子项/页面行：Enter 打开，↑↓ 只在子项之间移动（最上方回到筛选框），← 到所属分组行或 Dock 节点行；
// - 面板态分组行/Dock 节点行：←/→ 收起/展开（已展开时 → 进入第一条子项，已收起时 ← 回到上一级），
//   Enter 切换，↑↓ 在分组行与子项之间按显示顺序移动；
// - 窄栏态：↑↓ 在开合按钮、搜索按钮与分组图标之间移动，Enter 等同点击；
// - 任意位置 Esc：交给外层（浮层收起 / 固定面板先清筛选再归还焦点）。
// 另含：新行安装（installRow）、全部页面树回调、筛选框读写、瞬时分区定位与折叠状态读写。
// ============================================================

#include "FeatureNavigatorEntryButton.h"
#include "FeatureNavigatorGroupRow.h"
#include "FeatureNavigatorMetrics.h"
#include "FeatureNavigatorMotion.h"
#include "FeatureNavigatorPageTree.h"
#include "FeatureNavigatorTrack.h"
#include "ThemeBinding.h"

#include <QAbstractButton>
#include <QApplication>
#include <QEvent>
#include <QKeyEvent>
#include <QLineEdit>
#include <QPointer>
#include <QScrollArea>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QTimer>
#include <QToolButton>

namespace ks::ui
{
    namespace
    {
        // isEnterKey 作用：主键盘回车与小键盘回车都算 Enter。入参 key：Qt::Key 值。
        bool isEnterKey(const int key)
        {
            return key == Qt::Key_Return || key == Qt::Key_Enter;
        }

        // isVerticalKey 作用：是否为 ↑ 或 ↓。入参 key：Qt::Key 值。
        bool isVerticalKey(const int key)
        {
            return key == Qt::Key_Up || key == Qt::Key_Down;
        }

        // indexOfRow 作用：行在顺序表中的下标（int），找不到返回 -1。
        // 入参 order：方向键顺序；row：目标行。
        int indexOfRow(const QVector<QAbstractButton*>& order, const QAbstractButton* row)
        {
            for (int index = 0; index < order.size(); ++index)
            {
                if (order[index] == row)
                {
                    return index;
                }
            }
            return -1;
        }
    }

    bool FeatureNavigatorContent::eventFilter(QObject* watched, QEvent* event)
    {
        if (event == nullptr)
        {
            return QWidget::eventFilter(watched, event);
        }

        // ---- 滚动区视口宽度变化（原生滚动条显隐）：静止时按新宽度重排 ----
        if (event->type() == QEvent::Resize && m_scrollArea != nullptr && watched == m_scrollArea->viewport())
        {
            if (!m_transitionActive && m_heightsWidth != trackLayoutWidth())
            {
                if (m_applyingFrame)
                {
                    // 正在重排（轨道改尺寸引起视口变化）：留到下一轮事件再按新宽度重排，避免嵌套。
                    QTimer::singleShot(0, this, [this]()
                    {
                        if (!m_transitionActive && m_heightsWidth != trackLayoutWidth())
                        {
                            refreshChildHeights();
                            syncTrackSections();
                            relayoutTrack();
                        }
                    });
                }
                else
                {
                    refreshChildHeights();
                    syncTrackSections();
                    relayoutTrack();
                }
            }
            return QWidget::eventFilter(watched, event);
        }
        if (event->type() != QEvent::KeyPress)
        {
            return QWidget::eventFilter(watched, event);
        }

        // ---- Esc：任意位置交给外层 ----
        const auto* keyEvent = static_cast<const QKeyEvent*>(event);
        const int key = keyEvent->key();   // key：按下的键。
        if (key == Qt::Key_Escape)
        {
            emit escapeRequested();
            return true;
        }

        // ---- 筛选框 ----
        if (watched == m_filterEdit)
        {
            return handleFilterKey(key);
        }

        // ---- 分组行 / Dock 节点行：窄栏态与面板态规则不同 ----
        if (auto* groupRow = dynamic_cast<FeatureNavigatorGroupRow*>(watched))
        {
            if (!isExpandedLayout() && groupRow->kind() == FeatureNavigatorGroupRow::Kind::Section)
            {
                return handleRailKey(groupRow, key);
            }
            return handleGroupRowKey(groupRow, key);
        }

        // ---- 表头图标按钮：只有窄栏态参与方向键移动 ----
        if (watched == m_toggleButton || watched == m_searchButton)
        {
            QAbstractButton* button = watched == m_toggleButton ? m_toggleButton : m_searchButton;   // button：被按键的表头按钮。
            return !isExpandedLayout() && handleRailKey(button, key);
        }

        // ---- 条目、术语、页面行 ----
        if (auto* entry = dynamic_cast<FeatureNavigatorEntryButton*>(watched))
        {
            return handleChildRowKey(entry, key);
        }
        return QWidget::eventFilter(watched, event);
    }

    bool FeatureNavigatorContent::releaseFocusForRail()
    {
        // ---- 焦点不在本体内，或在窄栏中仍可见的控件上（开合、搜索、分组图标）时不动 ----
        QWidget* focus = QApplication::focusWidget();   // focus：当前焦点控件。
        if (focus == nullptr || !isAncestorOf(focus))
        {
            return false;
        }
        if (focus == m_toggleButton || focus == m_searchButton)
        {
            return false;
        }
        const auto* groupRow = dynamic_cast<const FeatureNavigatorGroupRow*>(focus);
        if (groupRow != nullptr && groupRow->kind() == FeatureNavigatorGroupRow::Kind::Section)
        {
            return false;
        }

        // ---- 标题、固定按钮、筛选框、条目、页面行在窄栏里不可见：交给开合按钮 ----
        if (m_toggleButton == nullptr)
        {
            return false;
        }
        m_toggleButton->setFocus(Qt::OtherFocusReason);
        return true;
    }

    void FeatureNavigatorContent::handleGroupRowClicked(const int sectionKey)
    {
        // 窄栏态（过渡中以终点判断）：请求外层展开并定位；面板态：切换该分区折叠。
        if (!isExpandedLayout())
        {
            emit railSectionRequested(sectionKey);
            return;
        }
        const int index = sectionIndexForKey(sectionKey);
        if (index < 0)
        {
            return;
        }
        setSectionCollapsed(index, !m_sections[index].collapsed, true);
    }

    bool FeatureNavigatorContent::handleFilterKey(const int key)
    {
        // Enter 打开第一条可见子项；↓ 进入第一条子项；其余交给输入框自己处理。
        const QVector<QAbstractButton*> order = m_track->keyboardOrder(false);
        if (order.isEmpty())
        {
            return false;
        }
        if (isEnterKey(key))
        {
            order.first()->click();
            return true;
        }
        if (key == Qt::Key_Down)
        {
            focusRow(order.first());
            return true;
        }
        return false;
    }

    bool FeatureNavigatorContent::handleChildRowKey(QAbstractButton* row, const int key)
    {
        // ---- Enter：打开 ----
        if (isEnterKey(key))
        {
            row->click();
            return true;
        }

        // ---- ↑↓：只在可见子项之间移动，最上方回到筛选框 ----
        if (isVerticalKey(key))
        {
            const QVector<QAbstractButton*> order = m_track->keyboardOrder(false);
            const int position = indexOfRow(order, row);
            if (position < 0)
            {
                return false;
            }
            const int next = position + (key == Qt::Key_Down ? 1 : -1);   // next：目标下标。
            if (next < 0)
            {
                if (m_filterEdit->isVisible())
                {
                    m_filterEdit->setFocus(Qt::TabFocusReason);
                }
            }
            else if (next < order.size())
            {
                focusRow(order[next]);
            }
            return true;
        }

        // ---- ←：回到所属分组行（页面行回到 Dock 节点行）----
        if (key == Qt::Key_Left)
        {
            QAbstractButton* parentRow = m_track->parentRowOf(row);
            if (parentRow != nullptr)
            {
                focusRow(parentRow);
                return true;
            }
        }
        return false;
    }

    bool FeatureNavigatorContent::handleGroupRowKey(FeatureNavigatorGroupRow* row, const int key)
    {
        // ---- Enter：切换（分组行经 handleGroupRowClicked，Dock 节点行经 PageTree）----
        if (isEnterKey(key))
        {
            row->click();
            return true;
        }

        // ---- ↑↓：在分组行与子项之间按显示顺序移动，最上方回到筛选框 ----
        const QVector<QAbstractButton*> order = m_track->displayOrder();
        const int position = indexOfRow(order, row);
        if (isVerticalKey(key))
        {
            if (position < 0)
            {
                return false;
            }
            const int next = position + (key == Qt::Key_Down ? 1 : -1);   // next：目标下标。
            if (next < 0)
            {
                if (m_filterEdit->isVisible())
                {
                    m_filterEdit->setFocus(Qt::TabFocusReason);
                }
            }
            else if (next < order.size())
            {
                focusRow(order[next]);
            }
            return true;
        }
        if (key != Qt::Key_Left && key != Qt::Key_Right)
        {
            return false;
        }

        // focusFirstChild 作用：已展开时 → 进入紧随其后的第一条子项（它的上一级就是本行）。
        const bool expandKey = key == Qt::Key_Right;   // expandKey：→ 为展开，← 为收起。
        const auto focusFirstChild = [this, &order, position, row]()
        {
            const int next = position + 1;
            if (position >= 0 && next < order.size() && m_track->parentRowOf(order[next]) == row)
            {
                focusRow(order[next]);
            }
        };

        // ---- Dock 节点行：静默改树的展开状态，再按动画条件同步通道与轨道 ----
        if (row->kind() == FeatureNavigatorGroupRow::Kind::DockNode)
        {
            const int dockIndex = m_pageTree ? m_pageTree->dockIndexForRow(row) : -1;
            if (dockIndex < 0)
            {
                return false;
            }
            const bool expanded = m_pageTree->isDockExpanded(dockIndex);   // expanded：Dock 当前是否展开。
            if (expandKey != expanded)
            {
                m_pageTree->setDockExpanded(dockIndex, expandKey);
                handleDockToggled(dockIndex, expandKey);
            }
            else if (expandKey)
            {
                focusFirstChild();
            }
            else if (QAbstractButton* parentRow = m_track->parentRowOf(row))
            {
                focusRow(parentRow);
            }
            return true;
        }

        // ---- 分组行：→ 展开 / 已展开则进入第一条子项；← 收起 ----
        const int index = sectionIndexForRow(row);
        if (index < 0)
        {
            return false;
        }
        const bool expanded = !m_sections[index].collapsed;   // expanded：分区逻辑上是否展开。
        if (expandKey != expanded)
        {
            setSectionCollapsed(index, !expandKey, true);
        }
        else if (expandKey)
        {
            focusFirstChild();
        }
        return true;
    }

    bool FeatureNavigatorContent::handleRailKey(QAbstractButton* row, const int key)
    {
        // ---- Enter：等同点击（分组图标请求展开并定位）----
        if (isEnterKey(key))
        {
            row->click();
            return true;
        }
        if (!isVerticalKey(key))
        {
            return false;
        }

        // ---- ↑↓：开合按钮 → 搜索按钮 → 各分组图标（含参考分区）----
        QVector<QAbstractButton*> order;   // order：窄栏可见图标的顺序。
        order.append(m_toggleButton);
        order.append(m_searchButton);
        order += m_track->keyboardOrder(true);
        const int position = indexOfRow(order, row);
        if (position < 0)
        {
            return false;
        }
        const int next = position + (key == Qt::Key_Down ? 1 : -1);   // next：目标下标。
        if (next >= 0 && next < order.size())
        {
            focusRow(order[next]);
        }
        return true;
    }

    void FeatureNavigatorContent::focusRow(QAbstractButton* row)
    {
        if (row == nullptr)
        {
            return;
        }
        // 键盘移动：Tab 原因让共享按钮显示键盘焦点；轨道内的行滚动到可见（上下留 8）。
        row->setFocus(Qt::TabFocusReason);
        if (m_scrollArea != nullptr && m_track != nullptr && m_track->isAncestorOf(row))
        {
            m_scrollArea->ensureWidgetVisible(row, 0, 8);
        }
    }

    void FeatureNavigatorContent::installRow(QAbstractButton* row)
    {
        if (row == nullptr)
        {
            return;
        }
        // 键盘由本体统一处理；显隐只由轨道决定（新行先显式隐藏，避免在 (0,0) 闪一帧）。
        row->installEventFilter(this);
        row->hide();
        if (isVisible())
        {
            PrepareWidgetThemeBindingsForShow(row);
        }
    }

    void FeatureNavigatorContent::handlePageTreePage(const QString& dockKey, const QString& pageId)
    {
        // 参数再拷贝一次，接收方刷新快照、重建树也不影响信号参数。
        const QString targetDock = dockKey;   // targetDock：跳转目标 Dock 键。
        const QString targetPage = pageId;    // targetPage：跳转目标页 id。
        emit pageRequested(targetDock, targetPage);
    }

    void FeatureNavigatorContent::handleDockToggled(const int dockIndex, const bool expanded)
    {
        // ---- Dock 节点通道：面板态可见时播放，否则直接设定 ----
        const int channelKey = FeatureNavigatorPageTree::channelKeyForDock(dockIndex);   // channelKey：1000 + 序号。
        if (m_motion)
        {
            if (canAnimateGroups())
            {
                m_motion->animateGroup(channelKey, expanded ? 1.0 : 0.0, navmetrics::kGroupMs);
            }
            else
            {
                m_motion->setGroup(channelKey, expanded ? 1.0 : 0.0);
            }
        }
        // ---- 首次展开会新建页面行：同步轨道数据并重排 ----
        syncTrackSections();
        relayoutTrack();
    }

    void FeatureNavigatorContent::focusFilter()
    {
        // 快捷键进入：键盘焦点可见，已有文字全选便于直接改写。
        m_filterEdit->setFocus(Qt::ShortcutFocusReason);
        m_filterEdit->selectAll();
    }

    void FeatureNavigatorContent::clearFilter()
    {
        // 用户可见的清除（Esc）：经 textChanged 结束动画并立即重排。
        if (!m_filterEdit->text().isEmpty())
        {
            m_filterEdit->clear();
        }
    }

    QString FeatureNavigatorContent::filterText() const
    {
        return m_filterEdit->text();
    }

    void FeatureNavigatorContent::revealSection(const int sectionKey)
    {
        // ---- 瞬时路径：确保已构建、静默清除筛选、展开分区（直接落定，不播分组动画）----
        ensureBuilt();
        if (!m_filterEdit->text().isEmpty())
        {
            const QSignalBlocker blocker(m_filterEdit);
            m_filterEdit->clear();
        }
        const int index = sectionIndexForKey(sectionKey);
        if (index < 0)
        {
            applyFilter();
            return;
        }
        if (m_sections[index].collapsed)
        {
            setSectionCollapsed(index, false, true);
        }
        else
        {
            applyFilter();
        }
        if (m_motion)
        {
            m_motion->setGroup(sectionKey, 1.0);
        }
        relayoutTrack();

        // ---- 滚到该分区顶部（终态布局求得）；滚动范围尚未更新时下一轮事件再设一次 ----
        const int target = computeScrollTarget(true, sectionKey);   // target：目标滚动值。
        QScrollBar* bar = m_scrollArea->verticalScrollBar();
        bar->setValue(target);
        if (bar->value() != target)
        {
            const QPointer<FeatureNavigatorContent> guard(this);   // guard：延迟回调里判断本体是否仍存在。
            QTimer::singleShot(0, this, [guard, target]()
            {
                if (guard && guard->m_scrollArea != nullptr)
                {
                    guard->m_scrollArea->verticalScrollBar()->setValue(target);
                }
            });
        }
    }

    QStringList FeatureNavigatorContent::collapsedSectionKeys() const
    {
        // 构建前原样返回已记录的键（含未知键，设置值兼容）；构建后按分区状态生成。
        if (!m_built)
        {
            return m_pendingCollapsedKeys;
        }
        QStringList keys;
        for (const Section& section : m_sections)
        {
            if (section.collapsed)
            {
                keys << sectionKeyText(section.key);
            }
        }
        return keys;
    }

    void FeatureNavigatorContent::setCollapsedSectionKeys(const QStringList& keys)
    {
        // ---- 记录；分区与通道立即按新状态落定（不发保存信号、不播动画）----
        m_pendingCollapsedKeys = keys;
        for (Section& section : m_sections)
        {
            section.collapsed = keys.contains(sectionKeyText(section.key));
            if (m_motion)
            {
                m_motion->setGroup(section.key, section.collapsed ? 0.0 : 1.0);
            }
        }
        applyFilter();
    }
}
