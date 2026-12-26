#include "VerdictSummaryCard.h"

#include "PrimaryPageStyle.h"
#include "ThemeStatusRole.h"
#include "../theme.h"

#include <QEnterEvent>
#include <QFocusEvent>
#include <QFontMetrics>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QVBoxLayout>

#include <algorithm>

namespace ks::ui
{
    namespace
    {
        // 卡片内边距与圆角：内边距沿用参数/详情卡片的 16px 规范，圆角与独立内容面一致为 8px。
        constexpr int kCardPadding = 16;
        constexpr qreal kCardRadius = 8.0;
        // 卡片建议宽度按字符数估算，字号放大时一起变宽。
        constexpr int kCardWidthInCharacters = 20;
    }

    VerdictSummaryCard::VerdictSummaryCard(QWidget* parent)
        : QFrame(parent)
    {
        // 面板底色由共享主页面样式提供（无描边内容面），卡片自身不写颜色。
        StylePrimaryContentPanel(this, false);
        setFocusPolicy(Qt::StrongFocus);
        setCursor(Qt::PointingHandCursor);
        setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);

        // 标题行：标题在左，“›”在右。
        m_titleLabel = new QLabel(this);
        QFont titleFont = m_titleLabel->font();
        titleFont.setWeight(QFont::DemiBold);
        m_titleLabel->setFont(titleFont);
        m_titleLabel->setWordWrap(true);
        m_chevronLabel = new QLabel(QStringLiteral("›"), this);
        ApplyStatusRole(m_chevronLabel, StatusRole::Idle);
        QHBoxLayout* titleLayout = new QHBoxLayout();
        titleLayout->setContentsMargins(0, 0, 0, 0);
        titleLayout->setSpacing(8);
        titleLayout->addWidget(m_titleLabel, 1);
        titleLayout->addWidget(m_chevronLabel, 0, Qt::AlignTop);

        // 结论行：语义色由 ApplyStatusRole 决定，字重由全局状态色规则统一加粗。
        m_headlineLabel = new QLabel(this);
        m_headlineLabel->setWordWrap(true);

        // 说明行：次级文字色，承载总数、覆盖范围或失败原因。
        m_detailLabel = new QLabel(this);
        m_detailLabel->setWordWrap(true);
        ApplyStatusRole(m_detailLabel, StatusRole::Idle);

        QVBoxLayout* rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(kCardPadding, kCardPadding - 4, kCardPadding, kCardPadding - 4);
        rootLayout->setSpacing(4);
        rootLayout->addLayout(titleLayout);
        rootLayout->addWidget(m_headlineLabel);
        rootLayout->addWidget(m_detailLabel);
        rootLayout->addStretch(1);
    }

    void VerdictSummaryCard::setTitle(const QString& title)
    {
        m_titleLabel->setText(title);
        updateGeometry();
    }

    void VerdictSummaryCard::setContent(const VerdictLevel level, const QString& headline, const QString& detail)
    {
        // 只在内容真正变化时写入，避免重复刷新触发不必要的重排。
        m_level = level;
        if (m_headlineLabel->text() != headline)
        {
            m_headlineLabel->setText(headline);
        }
        ApplyStatusRole(m_headlineLabel, VerdictStatusRole(level));
        if (m_detailLabel->text() != detail)
        {
            m_detailLabel->setText(detail);
        }
        m_detailLabel->setVisible(!detail.isEmpty());
        updateGeometry();
        update();
    }

    void VerdictSummaryCard::setActionable(const bool actionable)
    {
        // 不可点击时去掉手型光标与“›”，键盘仍可聚焦以便读屏。
        m_actionable = actionable;
        setCursor(actionable ? Qt::PointingHandCursor : Qt::ArrowCursor);
        m_chevronLabel->setVisible(actionable);
    }

    VerdictLevel VerdictSummaryCard::level() const
    {
        return m_level;
    }

    QSize VerdictSummaryCard::sizeHint() const
    {
        // 宽度按字符数估算；高度按该宽度下布局的 heightForWidth 计算，保证换行后不裁切。
        const QFontMetrics metrics(font());
        const int width = std::max(180, metrics.averageCharWidth() * kCardWidthInCharacters + kCardPadding * 2);
        const int height = layout() != nullptr && layout()->hasHeightForWidth()
            ? layout()->totalHeightForWidth(width)
            : QFrame::sizeHint().height();
        return QSize(width, std::max(height, metrics.height() * 4));
    }

    QSize VerdictSummaryCard::minimumSizeHint() const
    {
        // 最小宽度保证标题与结论至少能放下几个字。
        const QFontMetrics metrics(font());
        return QSize(std::max(140, metrics.averageCharWidth() * 12 + kCardPadding * 2), metrics.height() * 3);
    }

    void VerdictSummaryCard::mouseReleaseEvent(QMouseEvent* event)
    {
        // 左键在卡片范围内松开才算点击，拖出卡片外松开不触发。
        if (m_actionable && event != nullptr && event->button() == Qt::LeftButton
            && rect().contains(event->position().toPoint()))
        {
            emit activated();
            event->accept();
            return;
        }
        QFrame::mouseReleaseEvent(event);
    }

    void VerdictSummaryCard::keyPressEvent(QKeyEvent* event)
    {
        // Enter / 空格等同点击；其余按键交给默认处理（Tab 遍历等）。
        if (m_actionable && event != nullptr
            && (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter || event->key() == Qt::Key_Space))
        {
            emit activated();
            event->accept();
            return;
        }
        QFrame::keyPressEvent(event);
    }

    void VerdictSummaryCard::focusInEvent(QFocusEvent* event)
    {
        // 只有键盘导航带来的焦点才画焦点框，鼠标点击不显示。
        if (event != nullptr)
        {
            const Qt::FocusReason reason = event->reason();
            m_keyboardFocus = reason == Qt::TabFocusReason || reason == Qt::BacktabFocusReason
                || reason == Qt::ShortcutFocusReason;
        }
        QFrame::focusInEvent(event);
        update();
    }

    void VerdictSummaryCard::focusOutEvent(QFocusEvent* event)
    {
        m_keyboardFocus = false;
        QFrame::focusOutEvent(event);
        update();
    }

    void VerdictSummaryCard::enterEvent(QEnterEvent* event)
    {
        m_hovered = true;
        QFrame::enterEvent(event);
        update();
    }

    void VerdictSummaryCard::leaveEvent(QEvent* event)
    {
        m_hovered = false;
        QFrame::leaveEvent(event);
        update();
    }

    void VerdictSummaryCard::paintEvent(QPaintEvent* event)
    {
        // 先让共享样式画面板底色，再叠加悬停细边或键盘焦点框。
        QFrame::paintEvent(event);
        if (!(m_hovered && m_actionable) && !(m_keyboardFocus && hasFocus()))
        {
            return;
        }
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        QPainterPath path;
        path.addRoundedRect(QRectF(rect()).adjusted(1.0, 1.0, -1.0, -1.0), kCardRadius, kCardRadius);
        if (m_keyboardFocus && hasFocus())
        {
            // 键盘焦点：2px 主题强调色。
            painter.setPen(QPen(KswordTheme::PrimaryBlueColor, 2.0));
        }
        else
        {
            // 鼠标悬停：1px 较深的中性边框，只提示可点击。
            painter.setPen(QPen(KswordTheme::BorderStrongColor(), 1.0));
        }
        painter.setBrush(Qt::NoBrush);
        painter.drawPath(path);
    }
}
