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
#include <QVBoxLayout>

#include <algorithm>

namespace ks::ui
{
    DetailActionFooter::DetailActionFooter(QWidget* parent)
        : QWidget(parent)
    {
        // 一条工具带分两部分：上方说明区（原因 / 建议，可选），下方“下一步：对象名 + 动作按钮 + 更多…”。
        setObjectName(QStringLiteral("ksDetailActionFooter"));
        StylePrimaryToolbar(this);
        auto* rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(8, 6, 8, 4);
        rootLayout->setSpacing(4);

        // 说明区：两行可换行、可选中复制的文字；没有说明时整体隐藏，不占高度。
        m_guidance = new QWidget(this);
        auto* guidanceLayout = new QVBoxLayout(m_guidance);
        guidanceLayout->setContentsMargins(0, 0, 0, 0);
        guidanceLayout->setSpacing(2);
        m_whyLabel = new QLabel(m_guidance);
        m_whyLabel->setWordWrap(true);
        m_whyLabel->setTextFormat(Qt::PlainText);
        m_whyLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        m_adviceLabel = new QLabel(m_guidance);
        m_adviceLabel->setWordWrap(true);
        m_adviceLabel->setTextFormat(Qt::PlainText);
        m_adviceLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        guidanceLayout->addWidget(m_whyLabel);
        guidanceLayout->addWidget(m_adviceLabel);
        m_guidance->setVisible(false);
        rootLayout->addWidget(m_guidance);

        m_layout = new QHBoxLayout();
        m_layout->setContentsMargins(0, 0, 0, 0);
        m_layout->setSpacing(8);
        rootLayout->addLayout(m_layout);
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

    void DetailActionFooter::setGuidance(const VerdictLevel level, const QString& why, const QString& advice)
    {
        // 保存原文，前缀“原因：/建议：”在 retranslate 里按当前语言拼接。
        m_guidanceLevel = level;
        m_whyText = why.trimmed();
        m_adviceText = advice.trimmed();
        const bool hasGuidance = !m_whyText.isEmpty();
        m_guidance->setVisible(hasGuidance);
        if (!hasGuidance)
        {
            return;
        }
        // 原因行按判定着色：高危红、可疑橙；提示与其它等级用正文色，避免整条说明花哨。
        StatusRole whyRole = StatusRole::None;
        if (level == VerdictLevel::Danger)
        {
            whyRole = StatusRole::Error;
        }
        else if (level == VerdictLevel::Suspicious)
        {
            whyRole = StatusRole::Warning;
        }
        ApplyStatusRole(m_whyLabel, whyRole);
        m_whyLabel->setText(ks::i18n::sourceText(QStringLiteral("原因：%1")).arg(m_whyText));
        m_adviceLabel->setVisible(!m_adviceText.isEmpty());
        m_adviceLabel->setText(ks::i18n::sourceText(QStringLiteral("建议：%1")).arg(m_adviceText));
    }

    void DetailActionFooter::retranslate()
    {
        m_titleLabel->setText(ks::i18n::sourceText(QStringLiteral("下一步：")));
        m_moreButton->setText(ks::i18n::sourceText(QStringLiteral("更多…")));
        m_moreButton->setToolTip(ks::i18n::sourceText(QStringLiteral("打开该对象的完整操作菜单")));
    }
}
