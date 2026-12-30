#include "HomeCheckRow.h"

#include "../UI/ThemeStatusRole.h"
#include "../theme.h"

#include <QEnterEvent>
#include <QFocusEvent>
#include <QFontMetrics>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QMouseEvent>
#include <QPainter>
#include <QPen>
#include <QProgressBar>

#include <algorithm>

namespace ks::home
{
    namespace
    {
        // 行内边距：左右 8px 与列表外框对齐，上下 7px 让单行高度接近普通表格行的 1.5 倍。
        constexpr int kRowHorizontalPadding = 8;
        constexpr int kRowVerticalPadding = 7;
        // 类别名列宽按字符数估算，字号放大时一起变宽，保证各行结论左边对齐。
        constexpr int kTitleWidthInCharacters = 9;
        // 悬停底色透明度：只提示可点击，不影响文字对比度。
        constexpr int kHoverTintAlpha = 22;
        // 细进度条宽度按字符数估算，字号放大时一起变宽；轨道高度由标准主题绘制。
        constexpr int kProgressWidthInCharacters = 12;
        // 确定进度换算到 QProgressBar 整数范围的刻度，总量超过 int 也能正确显示比例。
        constexpr int kProgressScale = 1000;

        // headlineRole 作用：结论颜色。高危红、可疑橙、正常绿；提示用正文色；未检查/无法检查用次要色。
        ks::ui::StatusRole headlineRole(const ks::ui::VerdictLevel level)
        {
            switch (level)
            {
            case ks::ui::VerdictLevel::Danger:
                return ks::ui::StatusRole::Error;
            case ks::ui::VerdictLevel::Suspicious:
                return ks::ui::StatusRole::Warning;
            case ks::ui::VerdictLevel::Trusted:
                return ks::ui::StatusRole::Success;
            case ks::ui::VerdictLevel::Notice:
                return ks::ui::StatusRole::None;
            case ks::ui::VerdictLevel::Unverifiable:
            case ks::ui::VerdictLevel::NotChecked:
            default:
                return ks::ui::StatusRole::Idle;
            }
        }
    }

    HomeCheckRow::HomeCheckRow(QWidget* parent)
        : QFrame(parent)
    {
        // 行本身不持有颜色样式：底色继承所在内容面，悬停与分隔线在 paintEvent 里按当前主题绘制。
        setFocusPolicy(Qt::StrongFocus);
        setCursor(Qt::PointingHandCursor);
        setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);

        m_titleLabel = new QLabel(this);
        const QFontMetrics metrics(m_titleLabel->font());
        m_titleLabel->setMinimumWidth(metrics.averageCharWidth() * kTitleWidthInCharacters * 2);
        m_headlineLabel = new QLabel(this);
        // 细进度条：不显示内置文字，固定宽度、默认隐藏；隐藏时布局不为它留间距。
        m_progressBar = new QProgressBar(this);
        m_progressBar->setTextVisible(false);
        m_progressBar->setRange(0, 0);
        m_progressBar->setFixedWidth(metrics.averageCharWidth() * kProgressWidthInCharacters);
        // 高度与一行文字相同：显示或隐藏进度条都不会改变行高，列表不跳动。
        m_progressBar->setFixedHeight(metrics.height());
        m_progressBar->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
        m_progressBar->hide();
        m_detailLabel = new QLabel(this);
        // 说明可能较长：允许被压缩，超出部分由悬停提示给出全文。
        m_detailLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        m_detailLabel->setMinimumWidth(60);
        ks::ui::ApplyStatusRole(m_detailLabel, ks::ui::StatusRole::Idle);
        m_chevronLabel = new QLabel(QStringLiteral("›"), this);
        ks::ui::ApplyStatusRole(m_chevronLabel, ks::ui::StatusRole::Idle);

        m_layout = new QHBoxLayout(this);
        m_layout->setContentsMargins(kRowHorizontalPadding, kRowVerticalPadding, kRowHorizontalPadding, kRowVerticalPadding);
        m_layout->setSpacing(16);
        m_layout->addWidget(m_titleLabel);
        m_layout->addWidget(m_headlineLabel);
        m_layout->addWidget(m_progressBar, 0, Qt::AlignVCenter);
        m_layout->addWidget(m_detailLabel, 1);
        m_layout->addWidget(m_chevronLabel);
    }

    void HomeCheckRow::setTitle(const QString& title)
    {
        m_titleLabel->setText(title);
    }

    void HomeCheckRow::setContent(const ks::ui::VerdictLevel level, const QString& headline, const QString& detail)
    {
        // 只在内容真正变化时写入，避免重复刷新引起重排。
        if (m_headlineLabel->text() != headline)
        {
            m_headlineLabel->setText(headline);
        }
        ks::ui::ApplyStatusRole(m_headlineLabel, headlineRole(level));
        if (m_detailLabel->text() != detail)
        {
            m_detailLabel->setText(detail);
            m_detailLabel->setToolTip(detail);
        }
    }

    void HomeCheckRow::setActionable(const bool actionable)
    {
        // 不可点击时去掉手型光标与“›”，键盘仍可聚焦以便读屏。
        m_actionable = actionable;
        setCursor(actionable ? Qt::PointingHandCursor : Qt::ArrowCursor);
        m_chevronLabel->setVisible(actionable);
    }

    void HomeCheckRow::addTrailingWidget(QWidget* widget)
    {
        // 挂在“›”前面；控件自己的点击事件不会冒泡成整行点击（按钮会接受鼠标事件）。
        if (widget == nullptr)
        {
            return;
        }
        widget->setParent(this);
        m_layout->insertWidget(m_layout->indexOf(m_chevronLabel), widget);
    }

    void HomeCheckRow::setSeparatorVisible(const bool visible)
    {
        m_separatorVisible = visible;
        update();
    }

    void HomeCheckRow::setProgress(const qint64 done, const qint64 total, const int stageIndex, const int stageCount)
    {
        // fraction：确定进度比例；小于 0 表示总量与阶段都未知，使用忙碌滑块。
        double fraction = -1.0;
        if (total > 0)
        {
            const qint64 boundedDone = std::clamp<qint64>(done, 0, total);
            fraction = static_cast<double>(boundedDone) / static_cast<double>(total);
        }
        else if (stageIndex >= 0 && stageCount > 0)
        {
            // 只有阶段信息时，按已完成的阶段数换算比例（正在执行的阶段不算完成）。
            const int finishedStages = std::min(stageIndex, stageCount);
            fraction = static_cast<double>(finishedStages) / static_cast<double>(stageCount);
        }

        // 写入范围与数值：只在变化时写，标准主题对确定进度只随数值变化重绘。
        if (fraction < 0.0)
        {
            if (m_progressBar->minimum() != 0 || m_progressBar->maximum() != 0)
            {
                m_progressBar->setRange(0, 0);
            }
        }
        else
        {
            if (m_progressBar->minimum() != 0 || m_progressBar->maximum() != kProgressScale)
            {
                m_progressBar->setRange(0, kProgressScale);
            }
            const int value = static_cast<int>(std::clamp(fraction, 0.0, 1.0) * kProgressScale + 0.5);
            if (m_progressBar->value() != value)
            {
                m_progressBar->setValue(value);
            }
        }

        // 读屏名称跟随结论文字；首次显示时才改可见性，避免重复触发布局。
        m_progressBar->setAccessibleName(m_headlineLabel->text());
        if (m_progressBar->isHidden())
        {
            m_progressBar->show();
        }
    }

    void HomeCheckRow::clearProgress()
    {
        // 隐藏后布局收回进度条占位；范围与数值保留，下次显示前由 setProgress 重新写入。
        if (!m_progressBar->isHidden())
        {
            m_progressBar->hide();
        }
    }

    void HomeCheckRow::mouseReleaseEvent(QMouseEvent* event)
    {
        // 左键在行内松开才算点击，拖出行外松开不触发。
        if (m_actionable && event != nullptr && event->button() == Qt::LeftButton
            && rect().contains(event->position().toPoint()))
        {
            emit activated();
            event->accept();
            return;
        }
        QFrame::mouseReleaseEvent(event);
    }

    void HomeCheckRow::keyPressEvent(QKeyEvent* event)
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

    void HomeCheckRow::focusInEvent(QFocusEvent* event)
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

    void HomeCheckRow::focusOutEvent(QFocusEvent* event)
    {
        m_keyboardFocus = false;
        QFrame::focusOutEvent(event);
        update();
    }

    void HomeCheckRow::enterEvent(QEnterEvent* event)
    {
        m_hovered = true;
        QFrame::enterEvent(event);
        update();
    }

    void HomeCheckRow::leaveEvent(QEvent* event)
    {
        m_hovered = false;
        QFrame::leaveEvent(event);
        update();
    }

    void HomeCheckRow::paintEvent(QPaintEvent* event)
    {
        // 依次画：悬停淡底色、底部分隔线、键盘焦点框；颜色在绘制时按当前主题取值。
        QFrame::paintEvent(event);
        QPainter painter(this);
        if (m_hovered && m_actionable)
        {
            QColor hoverTint = KswordTheme::PrimaryBlueColor;
            hoverTint.setAlpha(kHoverTintAlpha);
            painter.fillRect(rect(), hoverTint);
        }
        if (m_separatorVisible)
        {
            painter.setPen(QPen(KswordTheme::BorderColor(), 1.0));
            painter.drawLine(QPointF(0.0, height() - 0.5), QPointF(width(), height() - 0.5));
        }
        if (m_keyboardFocus && hasFocus())
        {
            painter.setRenderHint(QPainter::Antialiasing, true);
            painter.setPen(QPen(KswordTheme::PrimaryBlueColor, 2.0));
            painter.setBrush(Qt::NoBrush);
            painter.drawRoundedRect(QRectF(rect()).adjusted(1.0, 1.0, -1.0, -1.0), 5.0, 5.0);
        }
    }
}
