#include "ResultFilterBar.h"

#include "../Internationalization/LanguageManager.h"
#include "SegmentedControl.h"
#include "ToolbarMetrics.h"

#include <QButtonGroup>
#include <QCoreApplication>
#include <QEvent>
#include <QHBoxLayout>
#include <QPushButton>
#include <QSignalBlocker>

namespace ks::ui
{
    namespace
    {
        // translateSourceText 作用：按当前语言翻译源串；空串保持为空，不查语言包。
        // 入参 sourceValue：中文源串（或反查失败时保存的原文）；返回当前语言文字。
        QString translateSourceText(const QString& sourceValue)
        {
            return sourceValue.isEmpty() ? sourceValue : ks::i18n::sourceText(sourceValue);
        }

        // translateTitleSource 作用：按当前语言翻译标题源串；有语境词条键时按该词条翻译。
        // 入参 contextKey：语境词条键，可为空；sourceValue：中文源串（或反查失败时保存的原文）。
        // 返回：当前语言文字；中文界面下语境词条直接返回源串。
        QString translateTitleSource(const QString& contextKey, const QString& sourceValue)
        {
            // 没有语境词条键（或源串为空）：沿用源串词条翻译。
            if (contextKey.isEmpty() || sourceValue.isEmpty())
            {
                return translateSourceText(sourceValue);
            }
            return ks::i18n::contextText(contextKey, sourceValue);
        }

        // recoverSourceText 作用：由调用方传入的已翻译文字找回中文源串，供切换语言时重新翻译。
        // 入参 renderedText：setFilters 时的当前语言文字；中文文字本身就是源串。
        // 返回：中文源串；都找不到时原样返回传入文字（该标签之后不随语言变化）。
        QString recoverSourceText(const QString& renderedText)
        {
            if (renderedText.isEmpty())
            {
                return renderedText;
            }

            // 先按译文反查唯一源串；含汉字的文字反查会返回空串。
            const QString recoveredSource = ks::i18n::LanguageManager::instance().sourceForRenderedText(renderedText);
            if (!recoveredSource.isEmpty())
            {
                return recoveredSource;
            }

            // 多个源串共用同一译文时反查会失败（如英文 “All” 同时对应“全部”“所有”）。
            // sharedSourceTexts：各列表页共用的标签源串；译文与传入文字完全相同才采用。
            const QString sharedSourceTexts[] = {
                QStringLiteral("全部"),
                QStringLiteral("需关注")
            };
            for (const QString& candidate : sharedSourceTexts)
            {
                if (translateSourceText(candidate) == renderedText)
                {
                    return candidate;
                }
            }

            // 中文文字本身就是源串；其余反查不到的文字原样保留。
            return renderedText;
        }
    }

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

        // 记录每个标签的中文源串：调用方传的是当前语言文字，切换语言后据此重新翻译。
        // 调用方给出标题源串时直接采用（连同语境词条键）；否则由已翻译标题反查源串，
        // 反查无法区分同一中文的不同译法（如英文 Hidden 会反查到“隐藏项”）。
        m_textSources.clear();
        m_textSources.reserve(m_filters.size());
        for (const ResultFilterDefinition& filter : m_filters)
        {
            // hasTitleSource：调用方是否给出了标题源串。
            const bool hasTitleSource = !filter.titleSource.isEmpty();
            m_textSources.push_back(FilterTextSource{
                hasTitleSource ? filter.titleSource : recoverSourceText(filter.title),
                hasTitleSource ? filter.titleContextKey : QString(),
                recoverSourceText(filter.toolTip)});
        }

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
        }
        applyToolTips();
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
        QPushButton* firstChangedButton = nullptr; // firstChangedButton：本轮第一个文字变化的按钮，用于通知分段宿主。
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
                if (firstChangedButton == nullptr)
                {
                    firstChangedButton = m_buttons.at(index);
                }
            }
        }

        // 分段宿主给每个按钮锁定了按旧文字量出的宽度，只改文字不会触发重新量宽，
        // 变长的标签（计数增加、切到英文）会被省略号截断。
        // 宿主监听按钮的布局请求事件，发一次即可让全部分段按新文字重新量宽（多次请求会被合并）。
        if (firstChangedButton != nullptr)
        {
            QEvent layoutRequest(QEvent::LayoutRequest);
            QCoreApplication::sendEvent(firstChangedButton, &layoutRequest);
        }
        updateGeometry();
    }

    void ResultFilterBar::applyToolTips()
    {
        // 提示与按钮一一对应；内容相同时跳过，避免重复写入。
        for (int index = 0; index < m_buttons.size() && index < m_filters.size(); ++index)
        {
            const QString& toolTip = m_filters.at(index).toolTip;
            if (m_buttons.at(index)->toolTip() != toolTip)
            {
                m_buttons.at(index)->setToolTip(toolTip);
            }
        }
    }

    void ResultFilterBar::retranslateFilters()
    {
        // 按中文源串重新翻译标题与提示；只改文字，不重建按钮与分段宿主，选中项和计数保持不变。
        // 标题带语境词条键时按该词条翻译，其余按源串词条翻译。
        for (int index = 0; index < m_filters.size() && index < m_textSources.size(); ++index)
        {
            const FilterTextSource& source = m_textSources.at(index);
            m_filters[index].title = translateTitleSource(source.titleContextKey, source.title);
            m_filters[index].toolTip = translateSourceText(source.toolTip);
        }
        applyToolTips();
        refreshTexts();
    }

    void ResultFilterBar::changeEvent(QEvent* event)
    {
        // 先交给基类处理通用状态变化，再处理语言切换。
        QWidget::changeEvent(event);
        if (event != nullptr && event->type() == QEvent::LanguageChange)
        {
            // 语言切换会对每个控件各发一次事件，重新翻译只改变化的文字，重复调用不会产生额外刷新。
            retranslateFilters();
        }
    }
}
