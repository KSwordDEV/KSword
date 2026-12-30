#include "FeatureNavigatorTrack.h"

// ============================================================
// FeatureNavigatorTrackOrder.cpp
// 作用：功能目录轨道的“顺序”部分：方向键顺序、显示顺序、上一级行与所属分区查找、
//      当前页行查找、z 序重排与 Tab 焦点链重串。
// 约束：只遍历轨道自身的分区向量，不用 findChildren；不移动任何行的几何。
//      布局计算与自绘在 FeatureNavigatorTrack.cpp。
// ============================================================

#include "FeatureNavigatorGroupRow.h"

#include <QAbstractButton>
#include <QWidget>

namespace ks::ui
{
    QVector<QAbstractButton*> FeatureNavigatorTrack::keyboardOrder(const bool railPresentation) const
    {
        QVector<QAbstractButton*> order;   // order：按显示顺序的可聚焦行。
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            // ---- 窄栏：只在可见分组行（含参考分区）之间移动 ----
            if (railPresentation)
            {
                FeatureNavigatorGroupRow* header = section.header.data();
                if (header != nullptr && !header->isHidden() && header->isEnabled())
                {
                    order.append(header);
                }
                continue;
            }

            // ---- 面板：只收实际可见且可用的子项与页面行，不含分组行 ----
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                QAbstractButton* row = child.row.data();
                if (row != nullptr && !row->isHidden() && row->isEnabled())
                {
                    order.append(row);
                }
                for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                {
                    QAbstractButton* leafRow = leaf.row.data();
                    if (leafRow != nullptr && !leafRow->isHidden() && leafRow->isEnabled())
                    {
                        order.append(leafRow);
                    }
                }
            }
        }
        return order;
    }

    QVector<QAbstractButton*> FeatureNavigatorTrack::displayOrder() const
    {
        QVector<QAbstractButton*> order;   // order：分组行 + 子项 + 页面行，按显示顺序。
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            // 分组行在前，随后是它的子项与嵌套页面行。
            FeatureNavigatorGroupRow* header = section.header.data();
            if (header != nullptr && !header->isHidden() && header->isEnabled())
            {
                order.append(header);
            }
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                QAbstractButton* row = child.row.data();
                if (row != nullptr && !row->isHidden() && row->isEnabled())
                {
                    order.append(row);
                }
                for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                {
                    QAbstractButton* leafRow = leaf.row.data();
                    if (leafRow != nullptr && !leafRow->isHidden() && leafRow->isEnabled())
                    {
                        order.append(leafRow);
                    }
                }
            }
        }
        return order;
    }

    QAbstractButton* FeatureNavigatorTrack::parentRowOf(const QWidget* row) const
    {
        if (row == nullptr)
        {
            return nullptr;
        }
        // 子项 → 分组行；页面行 → Dock 节点行；分组行本身没有上一级。
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                if (child.row.data() == row)
                {
                    return section.header.data();
                }
                for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                {
                    if (leaf.row.data() == row)
                    {
                        return child.row.data();
                    }
                }
            }
        }
        return nullptr;
    }

    int FeatureNavigatorTrack::sectionKeyOf(const QWidget* row) const
    {
        if (row == nullptr)
        {
            return -1;
        }
        // 分组行、子项、页面行都归属所在分区。
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            if (section.header.data() == row)
            {
                return section.key;
            }
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                if (child.row.data() == row)
                {
                    return section.key;
                }
                for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                {
                    if (leaf.row.data() == row)
                    {
                        return section.key;
                    }
                }
            }
        }
        return -1;
    }

    const QWidget* FeatureNavigatorTrack::currentRow() const
    {
        // 按显示顺序找第一条逻辑可见的当前页行；Dock 节点只代表“含当前页”，取它下面的页面行。
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            if (!section.visible)
            {
                continue;
            }
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                if (!child.visible || child.row.isNull())
                {
                    continue;
                }
                if (child.nestedKey < 0 && child.current)
                {
                    return child.row.data();
                }
                for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                {
                    if (leaf.visible && leaf.current && !leaf.row.isNull())
                    {
                        return leaf.row.data();
                    }
                }
            }
        }
        return nullptr;
    }

    void FeatureNavigatorTrack::restackRows()
    {
        // 页面行最先 raise，其次子项（含 Dock 节点），分组行最后：下一级总是从上一级下面滑出来。
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                {
                    if (QAbstractButton* leafRow = leaf.row.data())
                    {
                        leafRow->raise();
                    }
                }
            }
        }
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                if (QAbstractButton* row = child.row.data())
                {
                    row->raise();
                }
            }
        }
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            if (FeatureNavigatorGroupRow* header = section.header.data())
            {
                header->raise();
            }
        }
    }

    void FeatureNavigatorTrack::rebuildFocusChain()
    {
        // 起点未登记时保持 Qt 默认焦点链（后建的行排在窗口焦点链末尾）。
        QWidget* previous = m_focusChainHead.data();   // previous：焦点链上一个已就位的控件。
        if (previous == nullptr)
        {
            return;
        }

        // chainAfter 作用：把 row 接在 previous 之后并前移游标；setTabOrder 对 NoFocus 控件不生效，直接跳过。
        // 入参 row：要接入的行（可为空）。
        const auto chainAfter = [&previous](QWidget* row)
        {
            if (row == nullptr || row->focusPolicy() == Qt::NoFocus)
            {
                return;
            }
            QWidget::setTabOrder(previous, row);
            previous = row;
        };

        // ---- 显示顺序：分组行 → 子项 → 嵌套页面行；隐藏的行同样接入，显示后无需再调整 ----
        for (const FeatureNavigatorTrackSection& section : m_sections)
        {
            chainAfter(section.header.data());
            for (const FeatureNavigatorTrackChild& child : section.children)
            {
                chainAfter(child.row.data());
                for (const FeatureNavigatorTrackLeaf& leaf : child.nested)
                {
                    chainAfter(leaf.row.data());
                }
            }
        }
    }
}
