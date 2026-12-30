#include "ResultFilterBar.h"

#include "SegmentedControl.h"
#include "ToolbarMetrics.h"

#include <QButtonGroup>
#include <QHBoxLayout>
#include <QPushButton>
#include <QSignalBlocker>

namespace ks::ui
{
    ResultFilterBar::ResultFilterBar(QWidget* parent)
        : QWidget(parent)
    {
        // 稳定名称：新手引导的列表页小引导按名称定位筛选标签。
        setObjectName(QStringLiteral("ksResultFilterBar"));

        // 分段控件要求按钮直接位于同一个水平布局，组内按钮紧贴（间距 0）。
        m_layout = new QHBoxLayout(this);
        m_layout->setContentsMargins(0, 0, 0, 0);
        m_layout->setSpacing(0);
        m_group = new QButtonGroup(this);
        m_group->setExclusive(true);
        setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Fixed);
    }

    void ResultFilterBar::setFilters(const QVector<ResultFilterDefinition>& filters)
    {
        // 只在第一次设置时创建按钮并安装分段外观；之后同数量同 id 只更新文字，避免重建分段宿主。
        bool sameShape = filters.size() == m_filters.size() && !m_buttons.isEmpty();
        for (int index = 0; sameShape && index < filters.size(); ++index)
        {
            sameShape = filters.at(index).id == m_filters.at(index).id;
        }
        m_filters = filters;
        if (!sameShape)
        {
            // 安装分段外观后按钮的父级会变化，这里只支持首次创建；形状变化时整体重建按钮。
            for (QPushButton* button : m_buttons)
            {
                m_group->removeButton(button);
                button->deleteLater();
            }
            m_buttons.clear();
            QList<QAbstractButton*> segmentButtons;
            for (int index = 0; index < m_filters.size(); ++index)
            {
                auto* button = new QPushButton(this);
                button->setCheckable(true);
                m_layout->addWidget(button);
                m_group->addButton(button, index);
                m_buttons.push_back(button);
                segmentButtons.append(button);
                const QString id = m_filters.at(index).id;
                connect(button, &QPushButton::clicked, this, [this, id]() {
                    // 点击统一走 setCurrentFilter：分段控件绘制时优先读 ksword_segmented_selected 属性，
                    // 只改 m_currentId 会让高亮停在旧标签上；setCurrentFilter 同步全部按钮的选中属性后再发信号。
                    setCurrentFilter(id);
                });
            }
            if (segmentButtons.size() >= 2)
            {
                InstallSegmentedButtons(m_layout, segmentButtons);
            }
            NormalizeToolbarRow(m_layout, 0);
        }

        // 当前选择仍存在则保留，否则回到第一个标签（通常是“全部”）。
        bool currentExists = false;
        for (const ResultFilterDefinition& filter : m_filters)
        {
            currentExists = currentExists || filter.id == m_currentId;
        }
        if (!currentExists)
        {
            m_currentId = m_filters.isEmpty() ? QString() : m_filters.first().id;
        }
        for (int index = 0; index < m_buttons.size(); ++index)
        {
            const QSignalBlocker blocker(m_buttons.at(index));
            m_buttons.at(index)->setChecked(m_filters.at(index).id == m_currentId);
            SetSegmentedButtonSelected(m_buttons.at(index), m_filters.at(index).id == m_currentId);
            m_buttons.at(index)->setToolTip(m_filters.at(index).toolTip);
        }
        refreshTexts();
    }

    void ResultFilterBar::setCounts(const QHash<QString, int>& counts)
    {
        if (counts == m_counts)
        {
            return;
        }
        m_counts = counts;
        refreshTexts();
    }

    QString ResultFilterBar::currentFilter() const
    {
        return m_currentId;
    }

    bool ResultFilterBar::setCurrentFilter(const QString& id)
    {
        for (int index = 0; index < m_filters.size(); ++index)
        {
            if (m_filters.at(index).id != id)
            {
                continue;
            }
            const bool changed = m_currentId != id;
            m_currentId = id;
            for (int other = 0; other < m_buttons.size(); ++other)
            {
                const QSignalBlocker blocker(m_buttons.at(other));
                m_buttons.at(other)->setChecked(other == index);
                SetSegmentedButtonSelected(m_buttons.at(other), other == index);
            }
            if (changed)
            {
                emit currentFilterChanged(id);
            }
            return true;
        }
        return false;
    }

    void ResultFilterBar::refreshTexts()
    {
        // 标签文字 = 标题 + 空格 + 计数；没有计数时只显示标题。
        for (int index = 0; index < m_buttons.size() && index < m_filters.size(); ++index)
        {
            const ResultFilterDefinition& filter = m_filters.at(index);
            QString text = filter.title;
            const auto found = m_counts.constFind(filter.id);
            if (found != m_counts.cend())
            {
                text += QStringLiteral(" ") + QString::number(found.value());
            }
            if (m_buttons.at(index)->text() != text)
            {
                m_buttons.at(index)->setText(text);
            }
        }
        updateGeometry();
    }
}
