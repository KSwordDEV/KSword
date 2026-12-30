#include "VerdictGuidanceStrip.h"

// ============================================================
// VerdictGuidanceStrip.cpp
// 作用：实现列表页表格下方的“原因 / 建议”说明条（只在选中被标出的行时出现）。
// 要点：
// - 内容没变时不碰控件，周期刷新不会引发重新布局或滚动；
// - 显隐或换行改变高度时，按变化前“当前行是否可见”决定是否在布局完成后把它滚回可见区；
// - 颜色全部走共享工具带绑定与状态色角色，主题切换由共享入口刷新。
// ============================================================

#include "PrimaryPageStyle.h"
#include "ThemeBinding.h"
#include "ThemeStatusRole.h"
#include "../Internationalization/LanguageManager.h"

#include <QAbstractItemModel>
#include <QAbstractItemView>
#include <QEvent>
#include <QLabel>
#include <QPersistentModelIndex>
#include <QPointer>
#include <QRect>
#include <QScrollBar>
#include <QTimer>
#include <QVBoxLayout>

namespace
{
    // currentRowAnchor 作用：取表格当前行上一个未隐藏列的索引，作为纵向滚动锚点。
    // - 调用方式：setGuidance 在改动说明条之前调用，此时表格仍是旧高度；
    // - 入参 view：表格视图，可为空；
    // - 返回：当前列可见时返回当前索引；当前列被隐藏（如用户在列选择里隐藏了它）时
    //   返回同一行第一个可见列；没有当前行或整行没有可见列时返回无效索引。
    QModelIndex currentRowAnchor(const QAbstractItemView* view)
    {
        if (view == nullptr || view->model() == nullptr)
        {
            return QModelIndex();
        }
        const QModelIndex current = view->currentIndex();
        if (!current.isValid())
        {
            return QModelIndex();
        }

        // visualRect 对隐藏列返回空矩形，宽度大于 0 即说明该列在表格里实际存在。
        if (view->visualRect(current).width() > 0)
        {
            return current;
        }

        // 当前列被隐藏：在同一行里找第一个可见列代替，scrollTo 对隐藏列不会滚动。
        const int columnCount = view->model()->columnCount(current.parent());
        for (int column = 0; column < columnCount; ++column)
        {
            const QModelIndex sibling = current.siblingAtColumn(column);
            if (view->visualRect(sibling).width() > 0)
            {
                return sibling;
            }
        }
        return QModelIndex();
    }

    // isRowVerticallyVisible 作用：判断锚点所在行是否至少有一部分落在视口纵向范围内。
    // - 调用方式：setGuidance 在改动说明条之前调用；
    // - 入参 view：表格视图；入参 anchor：currentRowAnchor 求得的锚点；
    // - 返回：行与视口纵向有交集时为 true；只看纵向，横向滚出视口的列不影响结果。
    bool isRowVerticallyVisible(const QAbstractItemView* view, const QModelIndex& anchor)
    {
        if (view == nullptr || view->viewport() == nullptr || !anchor.isValid())
        {
            return false;
        }
        const QRect cellRect = view->visualRect(anchor);
        if (cellRect.height() <= 0)
        {
            return false;
        }
        return cellRect.bottom() >= 0 && cellRect.top() < view->viewport()->height();
    }
}

namespace ks::ui
{
    VerdictGuidanceStrip::VerdictGuidanceStrip(QWidget* parent)
        : QWidget(parent)
    {
        // 共享工具带底面：与页面工具行同一套圆角底色，主题变化由 StylePrimaryToolbar 的绑定刷新。
        setObjectName(QStringLiteral("ksVerdictGuidanceStrip"));
        StylePrimaryToolbar(this);
        auto* rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(8, 6, 8, 6);
        rootLayout->setSpacing(2);

        // 原因行：纯文本、自动换行、可用鼠标选中复制（路径等证据常需要复制出去核对）。
        m_whyLabel = new QLabel(this);
        m_whyLabel->setWordWrap(true);
        m_whyLabel->setTextFormat(Qt::PlainText);
        m_whyLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);

        // 建议行：与原因行同样的文字属性，建议为空时单独隐藏。
        m_adviceLabel = new QLabel(this);
        m_adviceLabel->setWordWrap(true);
        m_adviceLabel->setTextFormat(Qt::PlainText);
        m_adviceLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        rootLayout->addWidget(m_whyLabel);
        rootLayout->addWidget(m_adviceLabel);

        // 默认显式隐藏：父页面显示时不会把它带出来，表格下方不留空白带。
        setVisible(false);
    }

    void VerdictGuidanceStrip::setGuidance(
        const VerdictLevel level,
        const QString& why,
        const QString& advice,
        QAbstractItemView* view)
    {
        // whyText/adviceText：去掉首尾空白后的新内容；没有原因时建议一并丢弃。
        const QString whyText = why.trimmed();
        const QString adviceText = whyText.isEmpty() ? QString() : advice.trimmed();
        // hasGuidance：新内容是否需要显示；wasShown：说明条当前是否处于显示状态。
        const bool hasGuidance = !whyText.isEmpty();
        const bool wasShown = !isHidden();
        const VerdictLevel newLevel = hasGuidance ? level : VerdictLevel::NotChecked;

        // 内容与等级都没变（周期刷新的常见情况）：不碰控件，不重新布局，也不滚动表格。
        const bool textChanged = whyText != m_whyText || adviceText != m_adviceText;
        const bool visibilityChanged = wasShown != hasGuidance;
        if (!textChanged && !visibilityChanged && newLevel == m_level)
        {
            return;
        }

        // 说明条高度可能变化（出现、消失、或显示中换了文字）：趁表格还是旧高度，
        // 记下当前行此刻是否可见；原本就不在可见区的行不去拉回，避免打断用户滚动。
        const bool heightMayChange = visibilityChanged || (hasGuidance && textChanged);
        const QModelIndex anchor = heightMayChange ? currentRowAnchor(view) : QModelIndex();
        const bool keepRowVisible = anchor.isValid() && isRowVerticallyVisible(view, anchor);

        // 保存原文并重写两行文字，再切换整条显隐。
        m_level = newLevel;
        m_whyText = whyText;
        m_adviceText = adviceText;
        renderTexts();
        if (visibilityChanged)
        {
            setVisible(hasGuidance);
            // 出现时先消费本条主题绑定，首帧直接使用当前主题底色；页面不可见时留给首次显示处理。
            if (hasGuidance && isVisible())
            {
                PrepareWidgetThemeBindingsForShow(this);
            }
        }

        // 布局完成后把原本可见的当前行滚回可见区。
        if (keepRowVisible)
        {
            scheduleKeepRowVisible(view, anchor);
        }
    }

    void VerdictGuidanceStrip::changeEvent(QEvent* event)
    {
        // 语言切换：只按新语言重拼前缀；原因/建议正文由调用方下次刷新时按新语言给出。
        if (event != nullptr && event->type() == QEvent::LanguageChange)
        {
            renderTexts();
        }
        QWidget::changeEvent(event);
    }

    void VerdictGuidanceStrip::renderTexts()
    {
        // 没有说明时整条已隐藏，标签保持原样即可。
        if (m_whyText.isEmpty())
        {
            return;
        }

        // 原因行按判定着色：高危红、可疑橙；提示与其它等级用正文色，避免整条说明花哨。
        StatusRole whyRole = StatusRole::None;
        if (m_level == VerdictLevel::Danger)
        {
            whyRole = StatusRole::Error;
        }
        else if (m_level == VerdictLevel::Suspicious)
        {
            whyRole = StatusRole::Warning;
        }
        ApplyStatusRole(m_whyLabel, whyRole);
        m_whyLabel->setText(ks::i18n::sourceText(QStringLiteral("原因：%1")).arg(m_whyText));

        // 建议行：有建议才显示；为空时隐藏，整条只剩原因一行。
        const bool hasAdvice = !m_adviceText.isEmpty();
        m_adviceLabel->setText(hasAdvice
            ? ks::i18n::sourceText(QStringLiteral("建议：%1")).arg(m_adviceText)
            : QString());
        m_adviceLabel->setVisible(hasAdvice);
    }

    void VerdictGuidanceStrip::scheduleKeepRowVisible(QAbstractItemView* view, const QModelIndex& anchor)
    {
        if (view == nullptr || !anchor.isValid())
        {
            return;
        }

        // viewGuard/anchorGuard：回调执行时确认视图仍存活、锚点未因模型重置或删行失效。
        const QPointer<QAbstractItemView> viewGuard(view);
        const QPersistentModelIndex anchorGuard(anchor);

        // 显隐与换行都会投递布局请求；零延时回调排在它之后执行，此时表格已是新高度。
        QTimer::singleShot(0, this, [viewGuard, anchorGuard]() {
            if (viewGuard == nullptr || !anchorGuard.isValid() || anchorGuard.model() != viewGuard->model())
            {
                return;
            }

            // 期间用户换了当前行：新行会再走一次 setGuidance，这里不再滚动。
            const QModelIndex current = viewGuard->currentIndex();
            if (!current.isValid()
                || current.row() != anchorGuard.row()
                || current.parent() != anchorGuard.parent())
            {
                return;
            }

            // 只纵向滚回：记下横向位置，scrollTo 之后恢复，避免表格横向跳到锚点列。
            QScrollBar* horizontalBar = viewGuard->horizontalScrollBar();
            const int horizontalValue = horizontalBar != nullptr ? horizontalBar->value() : 0;
            viewGuard->scrollTo(anchorGuard, QAbstractItemView::EnsureVisible);
            if (horizontalBar != nullptr && horizontalBar->value() != horizontalValue)
            {
                horizontalBar->setValue(horizontalValue);
            }
        });
    }
}
