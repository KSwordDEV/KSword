#include "DetailActionFooter.h"

#include "FlatButtonTheme.h"
#include "PrimaryPageStyle.h"
#include "ThemeStatusRole.h"
#include "ToolbarMetrics.h"
#include "../Internationalization/LanguageManager.h"

#include <QFontMetrics>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>

#include <algorithm>

namespace ks::ui
{
    DetailActionFooter::DetailActionFooter(QWidget* parent)
        : QWidget(parent)
    {
        // 动作栏是一条工具带：左侧“下一步：对象名”，右侧动作按钮与“更多…”。
        setObjectName(QStringLiteral("ksDetailActionFooter"));
        StylePrimaryToolbar(this);
        m_layout = new QHBoxLayout(this);
        m_layout->setContentsMargins(8, 4, 8, 4);
        m_layout->setSpacing(8);
        m_titleLabel = new QLabel(this);
        ApplyStatusRole(m_titleLabel, StatusRole::Idle);
        m_targetLabel = new QLabel(this);
        m_targetLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        m_targetLabel->setMinimumWidth(80);
        m_moreButton = new QPushButton(this);
        ApplyFlatButtonTheme(m_moreButton, FlatButtonTone::Neutral, FlatButtonAppearance::Solid);
        m_layout->addWidget(m_titleLabel);
        m_layout->addWidget(m_targetLabel, 1);
        m_layout->addWidget(m_moreButton);
        NormalizeToolbarRow(m_layout);
        connect(m_moreButton, &QPushButton::clicked, this, [this]() {
            if (m_moreHandler)
            {
                m_moreHandler(m_moreButton->mapToGlobal(QPoint(0, m_moreButton->height())));
            }
        });
        retranslate();
        setTargetText(QString());
    }

    void DetailActionFooter::setActions(const QVector<DetailFooterAction>& actions)
    {
        // 旧按钮整体替换；动作数量很少，重建成本可以忽略。
        for (QPushButton* button : m_actionButtons)
        {
            m_layout->removeWidget(button);
            button->deleteLater();
        }
        m_actionButtons.clear();
        const int insertIndex = m_layout->indexOf(m_moreButton);
        int offset = 0;
        for (const DetailFooterAction& action : actions)
        {
            auto* button = new QPushButton(action.icon, action.text, this);
            button->setToolTip(action.toolTip);
            ApplyFlatButtonTheme(button, action.danger ? FlatButtonTone::Danger : FlatButtonTone::Neutral,
                FlatButtonAppearance::Solid);
            button->setEnabled(m_hasTarget);
            m_layout->insertWidget(insertIndex + offset, button);
            ++offset;
            const std::function<void()> trigger = action.trigger;
            connect(button, &QPushButton::clicked, this, [trigger]() {
                if (trigger)
                {
                    trigger();
                }
            });
            m_actionButtons.push_back(button);
        }
        NormalizeToolbarRow(m_layout);
    }

    void DetailActionFooter::setMoreHandler(std::function<void(const QPoint& globalPos)> handler)
    {
        m_moreHandler = std::move(handler);
    }

    void DetailActionFooter::setTargetText(const QString& text)
    {
        // 没有选中对象：整栏禁用并提示先选中一行；有对象时显示对象名（过长省略）。
        m_hasTarget = !text.isEmpty();
        const QString shown = m_hasTarget
            ? text
            : ks::i18n::sourceText(QStringLiteral("选中一行后显示可用操作"));
        const QFontMetrics metrics(m_targetLabel->font());
        m_targetLabel->setText(metrics.elidedText(shown, Qt::ElideMiddle, std::max(80, m_targetLabel->width())));
        m_targetLabel->setToolTip(text);
        ApplyStatusRole(m_targetLabel, m_hasTarget ? StatusRole::None : StatusRole::Idle);
        for (QPushButton* button : m_actionButtons)
        {
            button->setEnabled(m_hasTarget);
        }
        m_moreButton->setEnabled(m_hasTarget);
    }

    void DetailActionFooter::retranslate()
    {
        m_titleLabel->setText(ks::i18n::sourceText(QStringLiteral("下一步：")));
        m_moreButton->setText(ks::i18n::sourceText(QStringLiteral("更多…")));
        m_moreButton->setToolTip(ks::i18n::sourceText(QStringLiteral("打开该对象的完整操作菜单")));
    }
}
