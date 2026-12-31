#include "LayoutModeTile.h"

#include "TaskbarIllustrationView.h"

#include "../theme.h"

#include <QEnterEvent>
#include <QFont>
#include <QLabel>
#include <QMouseEvent>
#include <QPainter>
#include <QPen>
#include <QRadioButton>
#include <QVBoxLayout>

namespace ks::taskbar_companion
{
    namespace
    {
        // 示意图四周留给选中框的空间，以及选中框、悬停框的线宽（逻辑像素）。
        constexpr int kFrameMargin = 6;
        constexpr double kSelectedFrameWidth = 2.0;
        constexpr double kHoverFrameWidth = 1.0;
        constexpr double kFrameRadius = 8.0;
        // 说明文字左侧缩进，与单选按钮的文字起点对齐（指示器 14 + 间距 6）。
        constexpr int kCaptionIndent = 20;
    }

    LayoutModeTile::LayoutModeTile(const QString& resourcePath, const QString& title, const QString& caption,
        const int tileWidth, QWidget* parent)
        : QWidget(parent)
    {
        // 自上而下：示意图、形态名称（单选按钮）、一句说明。
        setFixedWidth(tileWidth);
        setCursor(Qt::PointingHandCursor);
        QVBoxLayout* tileLayout = new QVBoxLayout(this);
        tileLayout->setContentsMargins(kFrameMargin, kFrameMargin, kFrameMargin, kFrameMargin);
        tileLayout->setSpacing(8);

        m_illustration = new TaskbarIllustrationView(resourcePath, tileWidth - 2 * kFrameMargin, this);
        m_illustration->setAccessibleName(caption);
        tileLayout->addWidget(m_illustration);

        m_radioButton = new QRadioButton(title, this);
        m_radioButton->setAccessibleDescription(caption);
        QFont titleFont = m_radioButton->font();
        titleFont.setWeight(QFont::DemiBold);
        m_radioButton->setFont(titleFont);
        tileLayout->addWidget(m_radioButton);

        QLabel* captionLabel = new QLabel(caption, this);
        captionLabel->setWordWrap(true);
        captionLabel->setContentsMargins(kCaptionIndent, 0, 0, 0);
        tileLayout->addWidget(captionLabel);

        // 选中状态变化时重画外框。
        connect(m_radioButton, &QRadioButton::toggled, this, [this](bool) { update(); });
    }

    QRadioButton* LayoutModeTile::radioButton() const
    {
        return m_radioButton;
    }

    QSize LayoutModeTile::sizeHint() const
    {
        // 高度由内部布局按实际宽度换行后计算；少算时各行会被压缩，选中框会压到名称上。
        const int tileWidth = maximumWidth();
        return QSize(tileWidth, layout()->totalHeightForWidth(tileWidth));
    }

    QSize LayoutModeTile::minimumSizeHint() const
    {
        return sizeHint();
    }

    void LayoutModeTile::enterEvent(QEnterEvent* event)
    {
        QWidget::enterEvent(event);
        m_hovered = true;
        update();
    }

    void LayoutModeTile::leaveEvent(QEvent* event)
    {
        QWidget::leaveEvent(event);
        m_hovered = false;
        update();
    }

    void LayoutModeTile::mousePressEvent(QMouseEvent* event)
    {
        // 图片和说明不处理鼠标，事件会传到这里；单选按钮自己处理点在它文字上的情况。
        if (event->button() != Qt::LeftButton)
        {
            QWidget::mousePressEvent(event);
            return;
        }
        m_pressed = true;
        event->accept();
    }

    void LayoutModeTile::mouseReleaseEvent(QMouseEvent* event)
    {
        // 按下后拖出本块再松开视为放弃，与普通按钮一致。
        if (event->button() != Qt::LeftButton || !m_pressed)
        {
            QWidget::mouseReleaseEvent(event);
            return;
        }
        m_pressed = false;
        event->accept();
        if (rect().contains(event->position().toPoint()))
        {
            m_radioButton->click();
        }
    }

    void LayoutModeTile::paintEvent(QPaintEvent* event)
    {
        // 只框住示意图：三块说明的行数不同，框住整块会高低不齐。
        Q_UNUSED(event);
        const bool selected = m_radioButton->isChecked();
        if (!selected && !m_hovered)
        {
            return;
        }
        const double frameWidth = selected ? kSelectedFrameWidth : kHoverFrameWidth;
        const QColor frameColor = selected
            ? KswordTheme::AccentColor(KswordTheme::AccentRole::Blue)
            : KswordTheme::BorderStrongColor();
        // 线条落在示意图与控件边缘之间的空隙中，不压住图。
        const double outset = kFrameMargin - frameWidth / 2.0;
        const QRectF frame = QRectF(m_illustration->geometry()).adjusted(-outset, -outset, outset, outset);
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.setPen(QPen(frameColor, frameWidth));
        painter.setBrush(Qt::NoBrush);
        painter.drawRoundedRect(frame, kFrameRadius, kFrameRadius);
    }
}
