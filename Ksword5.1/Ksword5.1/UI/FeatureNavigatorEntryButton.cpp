#include "FeatureNavigatorEntryButton.h"

#include "DetailNavigationGroups.h"
#include "FlatButtonTheme.h"
#include "MainSurfaceStyle.h"
#include "../theme.h"

#include <QApplication>
#include <QEvent>
#include <QFontMetrics>
#include <QPaintEvent>
#include <QStyleOptionToolButton>
#include <QStylePainter>

#include <algorithm>

namespace ks::ui
{
    namespace
    {
        // 目录项内边距与行距：与详情导航按钮的视觉节奏一致，留白大于行距。
        constexpr int kHorizontalPadding = 10;
        constexpr int kVerticalPadding = 7;
        constexpr int kLineGap = 2;
        // kReferenceWidth 作用：sizeHint 估算高度时使用的常用侧栏文字宽度。
        constexpr int kReferenceWidth = 220;

        // entryPalette 作用：复刻共享按钮在主窗口里的取色输入（内容层 + 表头层）。
        // 入参 button：目录项；返回：交给共享状态配方的调色板。
        QPalette entryPalette(const QWidget* button)
        {
            QPalette colors = (button != nullptr && button->parentWidget() != nullptr)
                ? button->parentWidget()->palette()
                : QApplication::palette();
            const MainSurfaceColors surfaces = MainWindowSurfaceColors();
            colors.setColor(QPalette::Base, surfaces.content);
            colors.setColor(QPalette::AlternateBase, surfaces.header);
            return colors;
        }

        // tagBaseColor 作用：标签语义对应的主题语义色（绘制时求值，跟随主题）。
        QColor tagBaseColor(const FeatureNavigatorEntryButton::TagKind kind)
        {
            switch (kind)
            {
            case FeatureNavigatorEntryButton::TagKind::HighRisk:
                return KswordTheme::ErrorColor();
            case FeatureNavigatorEntryButton::TagKind::Experimental:
                return KswordTheme::WarningColor();
            case FeatureNavigatorEntryButton::TagKind::NeedsDriver:
            default:
                return KswordTheme::InfoColor();
            }
        }

        // wrapFlags 作用：说明文字的换行与对齐方式，测量与绘制共用。
        int wrapFlags()
        {
            return static_cast<int>(Qt::AlignLeft | Qt::AlignTop | Qt::TextWordWrap);
        }
    }

    FeatureNavigatorEntryButton::FeatureNavigatorEntryButton(QWidget* parent)
        : QToolButton(parent)
    {
        // 底面与交互态完全交给共享详情导航主题；文字由本控件自绘。
        ApplyDetailNavigationButtonTheme(this);
        setToolButtonStyle(Qt::ToolButtonTextOnly);
        setCursor(Qt::PointingHandCursor);
        setFocusPolicy(Qt::StrongFocus);
        // 可选中只用于标出“当前页”；点击本身不切换（见 nextCheckState）。
        setCheckable(true);

        // 宽度服从侧栏，纵向按 heightForWidth 取高；Preferred 让说明换行后能长高。
        QSizePolicy policy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        policy.setHeightForWidth(true);
        setSizePolicy(policy);
    }

    void FeatureNavigatorEntryButton::setEntryText(const QString& title, const QVector<Tag>& tags, const QString& summary)
    {
        // 内容没变时不触发重新布局，避免语言刷新时整栏抖动。
        bool tagsSame = tags.size() == m_tags.size();
        for (int index = 0; tagsSame && index < tags.size(); ++index)
        {
            tagsSame = tags[index].text == m_tags[index].text && tags[index].kind == m_tags[index].kind;
        }
        if (title == m_title && summary == m_summary && tagsSame)
        {
            return;
        }

        // 记录新内容；按钮文字用于无障碍名称，说明作为无障碍描述。
        m_title = title;
        m_tags = tags;
        m_summary = summary;
        setText(title);
        setAccessibleName(title);
        setAccessibleDescription(summary);
        invalidateHeightCache();
        update();
    }

    QString FeatureNavigatorEntryButton::title() const
    {
        return m_title;
    }

    QString FeatureNavigatorEntryButton::summary() const
    {
        return m_summary;
    }

    QSize FeatureNavigatorEntryButton::sizeHint() const
    {
        // 宽度只作参考（策略为 Ignored），高度按常用侧栏宽度估算。
        const QFontMetrics metrics(font());
        const int width = std::max(120, metrics.horizontalAdvance(m_title) + kHorizontalPadding * 2);
        return QSize(width, heightForWidth(kReferenceWidth + kHorizontalPadding * 2));
    }

    QSize FeatureNavigatorEntryButton::minimumSizeHint() const
    {
        // 最低保留一行短名的高度，宽度可以压到 0（由侧栏宽度决定）。
        const QFontMetrics metrics(font());
        return QSize(0, metrics.height() + kVerticalPadding * 2);
    }

    bool FeatureNavigatorEntryButton::hasHeightForWidth() const
    {
        return true;
    }

    int FeatureNavigatorEntryButton::heightForWidth(const int width) const
    {
        // 同一宽度反复询问时直接用缓存，布局计算不会重复测量文字。
        if (width == m_cachedWidth)
        {
            return m_cachedHeight;
        }

        // 高度 = 上下留白 + 短名一行 + （说明换行后的高度 + 行距）。
        const QFontMetrics metrics(font());
        int height = metrics.height() + kVerticalPadding * 2;
        if (!m_summary.isEmpty())
        {
            const int textWidth = std::max(1, width - kHorizontalPadding * 2);
            height += kLineGap + summaryTextHeight(textWidth);
        }
        m_cachedWidth = width;
        m_cachedHeight = height;
        return height;
    }

    int FeatureNavigatorEntryButton::summaryTextHeight(const int textWidth) const
    {
        // 与绘制同一组换行标志，测量结果与实际绘制高度一致。
        const QFontMetrics metrics(font());
        const QRect bounds = metrics.boundingRect(QRect(0, 0, textWidth, 100000), wrapFlags(), m_summary);
        return std::max(metrics.height(), bounds.height());
    }

    void FeatureNavigatorEntryButton::invalidateHeightCache()
    {
        m_cachedWidth = -1;
        m_cachedHeight = 0;
        updateGeometry();
    }

    void FeatureNavigatorEntryButton::changeEvent(QEvent* event)
    {
        // 字体（含语言、缩放）变化会改变行高与换行结果。
        QToolButton::changeEvent(event);
        if (event != nullptr && event->type() == QEvent::FontChange)
        {
            invalidateHeightCache();
        }
    }

    void FeatureNavigatorEntryButton::nextCheckState()
    {
        // 故意留空：选中态代表“当前页”，由侧栏按页面快照设置，点击只发出跳转。
    }

    void FeatureNavigatorEntryButton::paintEvent(QPaintEvent* event)
    {
        Q_UNUSED(event);

        // ---- 第一步：让共享主题按当前状态画底面（不画文字和图标）----
        QStylePainter painter(this);
        QStyleOptionToolButton option;
        initStyleOption(&option);
        option.text.clear();
        option.icon = QIcon();
        option.toolButtonStyle = Qt::ToolButtonTextOnly;
        painter.drawComplexControl(QStyle::CC_ToolButton, option);

        // ---- 第二步：按同一状态配方求出前景色 ----
        FlatButtonState state = FlatButtonState::Normal;
        if (!option.state.testFlag(QStyle::State_Enabled))
        {
            state = FlatButtonState::Disabled;
        }
        else if (option.state.testFlag(QStyle::State_On))
        {
            state = FlatButtonState::Checked;
        }
        else if (option.state.testFlag(QStyle::State_Sunken))
        {
            state = FlatButtonState::Pressed;
        }
        else if (option.state.testFlag(QStyle::State_MouseOver) || HasFlatButtonKeyboardFocus(this))
        {
            state = FlatButtonState::Hover;
        }
        const FlatButtonStateColors colors = FlatButtonColorsForState(
            entryPalette(this), FlatButtonTone::Neutral, FlatButtonAppearance::Navigation, state);
        const bool disabled = state == FlatButtonState::Disabled;
        const QColor secondary = disabled ? colors.foreground
            : KswordTheme::EnsureTextContrast(KswordTheme::TextSecondaryColor(), colors.background, 4.5);

        // ---- 第三步：短名一行；当前页加粗，不另画胶囊或色块 ----
        const QRect content = rect().adjusted(kHorizontalPadding, kVerticalPadding,
            -kHorizontalPadding, -kVerticalPadding);
        QFont titleFont = font();
        if (state == FlatButtonState::Checked)
        {
            titleFont.setWeight(QFont::DemiBold);
        }
        const QFontMetrics titleMetrics(titleFont);
        const QFontMetrics bodyMetrics(font());
        const QString separator = QStringLiteral(" · ");
        const int gap = bodyMetrics.horizontalAdvance(QStringLiteral("  "));
        int tagsWidth = 0;
        for (int index = 0; index < m_tags.size(); ++index)
        {
            tagsWidth += bodyMetrics.horizontalAdvance(m_tags[index].text);
            if (index > 0)
            {
                tagsWidth += bodyMetrics.horizontalAdvance(separator);
            }
        }
        // 短名至少保留一半宽度；标签放不下时由裁剪截断，短名始终可读。
        const int reserved = tagsWidth > 0 ? tagsWidth + gap : 0;
        const int titleAvailable = std::max(content.width() / 2, content.width() - reserved);
        const QString elidedTitle = titleMetrics.elidedText(m_title, Qt::ElideRight, std::max(0, titleAvailable));
        const QRect titleRect(content.left(), content.top(), std::max(0, titleAvailable), titleMetrics.height());
        painter.setFont(titleFont);
        painter.setPen(colors.foreground);
        painter.drawText(titleRect, Qt::AlignLeft | Qt::AlignVCenter, elidedTitle);

        // ---- 第四步：彩色文字标签，紧跟短名 ----
        if (!m_tags.isEmpty())
        {
            painter.save();
            painter.setFont(font());
            painter.setClipRect(QRect(content.left(), content.top(), content.width(), titleMetrics.height()));
            int x = content.left() + std::min(titleMetrics.horizontalAdvance(elidedTitle), titleAvailable) + gap;
            for (int index = 0; index < m_tags.size(); ++index)
            {
                if (index > 0)
                {
                    // 分隔点用次级文字色，标签本身用语义色。
                    painter.setPen(secondary);
                    const int separatorWidth = bodyMetrics.horizontalAdvance(separator);
                    painter.drawText(QRect(x, content.top(), separatorWidth, titleMetrics.height()),
                        Qt::AlignLeft | Qt::AlignVCenter, separator);
                    x += separatorWidth;
                }
                const QColor tagColor = disabled ? colors.foreground
                    : KswordTheme::EnsureTextContrast(tagBaseColor(m_tags[index].kind), colors.background, 4.5);
                const int tagWidth = bodyMetrics.horizontalAdvance(m_tags[index].text);
                painter.setPen(tagColor);
                painter.drawText(QRect(x, content.top(), tagWidth, titleMetrics.height()),
                    Qt::AlignLeft | Qt::AlignVCenter, m_tags[index].text);
                x += tagWidth;
            }
            painter.restore();
        }

        // ---- 第五步：用途说明，次级文字色，按宽度换行 ----
        if (!m_summary.isEmpty())
        {
            const int summaryTop = content.top() + titleMetrics.height() + kLineGap;
            const QRect summaryRect(content.left(), summaryTop, content.width(),
                std::max(0, content.bottom() - summaryTop + 1));
            painter.setFont(font());
            painter.setPen(secondary);
            painter.drawText(summaryRect, wrapFlags(), m_summary);
        }
    }
}
