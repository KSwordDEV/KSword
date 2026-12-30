#include "FeatureNavigatorEntryButton.h"

// ============================================================
// FeatureNavigatorEntryButton.cpp
// 作用：功能目录二级行（精选条目、全部页面的页面行、术语行）的实现。
// 绘制顺序：整行乘 paintOpacity → 共享详情导航主题画底面 → 名称（当前页 DemiBold）→ 右对齐标签
//          （只画高危与允许的实验）→ 条目说明行或术语释义。颜色在绘制时按真实状态求值。
// ============================================================

#include "DetailNavigationGroups.h"
#include "FeatureNavigatorMetrics.h"
#include "FeatureNavigatorSurface.h"
#include "FlatButtonTheme.h"
#include "../theme.h"

#include <QEvent>
#include <QFont>
#include <QFontMetrics>
#include <QIcon>
#include <QPaintEvent>
#include <QStyleOptionToolButton>
#include <QStylePainter>

#include <algorithm>
#include <cmath>

namespace ks::ui
{
    namespace
    {
        // kReferenceWidth：sizeHint 估算高度时使用的常用子项行宽。
        constexpr int kReferenceWidth = 200;
        // kTermVerticalPadding：术语行上下留白（术语一行 + 释义多行）。
        constexpr int kTermVerticalPadding = 5;
        // kOpacityStep：透明度变化小于 1/255 时肉眼不可见，不重绘。
        constexpr qreal kOpacityStep = 1.0 / 255.0;

        // tagBaseColor 作用：标签语义对应的主题语义色（绘制时求值，跟随主题）。
        // 入参 kind：标签语义；返回：高危为错误色，实验为警告色，其余为信息色（实际不绘制）。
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

        // wrapFlags 作用：术语释义的换行与对齐方式，测量与绘制共用。
        int wrapFlags()
        {
            return static_cast<int>(Qt::AlignLeft | Qt::AlignTop | Qt::TextWordWrap);
        }

        // opacityChanged 作用：判断透明度变化是否需要重绘。
        // 入参 from/to：旧值与新值；返回：到达端点或变化不小于 1/255 时为 true。
        bool opacityChanged(const qreal from, const qreal to)
        {
            if (from == to)
            {
                return false;
            }
            if (to <= 0.0 || to >= 1.0)
            {
                return true;
            }
            return std::abs(to - from) >= kOpacityStep;
        }
    }

    FeatureNavigatorEntryButton::FeatureNavigatorEntryButton(QWidget* parent, const Kind kind)
        : QToolButton(parent)
        , m_kind(kind)
    {
        // ---- 底面与交互态交给共享详情导航主题；追加上下 1px 外边距，相邻两条高亮之间留 2px ----
        ApplyDetailNavigationButtonTheme(this);
        setStyleSheet(styleSheet() + QStringLiteral("QToolButton{margin:1px 0px;}"));

        // ---- 文字由本控件自绘；可选中只用于标出当前页，点击本身不切换 ----
        setToolButtonStyle(Qt::ToolButtonTextOnly);
        setCursor(Qt::PointingHandCursor);
        setFocusPolicy(Qt::StrongFocus);
        setCheckable(true);
        m_textX = navmetrics::kChildTextInset;

        // ---- 宽度服从轨道；术语行按宽度换行取高 ----
        QSizePolicy policy(QSizePolicy::Ignored, QSizePolicy::Fixed);
        policy.setHeightForWidth(kind == Kind::Term);
        setSizePolicy(policy);
    }

    FeatureNavigatorEntryButton::Kind FeatureNavigatorEntryButton::kind() const
    {
        return m_kind;
    }

    void FeatureNavigatorEntryButton::setEntryText(const QString& title, const QVector<Tag>& tags, const QString& summary)
    {
        // ---- 内容没变时直接返回，避免语言刷新时整栏重绘 ----
        bool tagsSame = tags.size() == m_tags.size();   // tagsSame：标签是否逐条相同。
        for (int index = 0; tagsSame && index < tags.size(); ++index)
        {
            tagsSame = tags[index].text == m_tags[index].text && tags[index].kind == m_tags[index].kind;
        }
        if (title == m_title && summary == m_summary && tagsSame)
        {
            return;
        }

        // ---- 记录新内容；名称作为无障碍名，说明作为无障碍描述 ----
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

    void FeatureNavigatorEntryButton::setTextX(const int x)
    {
        // 文字起点影响术语换行宽度，变化时作废高度缓存。
        const int clamped = std::max(0, x);
        if (clamped == m_textX)
        {
            return;
        }
        m_textX = clamped;
        invalidateHeightCache();
        update();
    }

    int FeatureNavigatorEntryButton::textX() const
    {
        return m_textX;
    }

    void FeatureNavigatorEntryButton::setSummaryLineVisible(const bool visible)
    {
        // 只对 Entry 生效：筛选时在名称下显示一行说明，行高随之变化。
        if (visible == m_summaryLineVisible)
        {
            return;
        }
        m_summaryLineVisible = visible;
        if (m_kind == Kind::Entry)
        {
            invalidateHeightCache();
            update();
        }
    }

    bool FeatureNavigatorEntryButton::isSummaryLineVisible() const
    {
        return m_summaryLineVisible;
    }

    void FeatureNavigatorEntryButton::setExperimentalTagDrawn(const bool drawn)
    {
        // “实验室”分组内的条目不画“实验”，分组名本身已说明实验性质。
        if (drawn == m_experimentalTagDrawn)
        {
            return;
        }
        m_experimentalTagDrawn = drawn;
        update();
    }

    bool FeatureNavigatorEntryButton::isExperimentalTagDrawn() const
    {
        return m_experimentalTagDrawn;
    }

    int FeatureNavigatorEntryButton::rowHeight(const int width) const
    {
        // ---- 同一宽度反复询问时直接用缓存 ----
        if (width == m_cachedWidth)
        {
            return m_cachedHeight;
        }

        // ---- 单行：max(28, 字高 + 10)；筛选时的条目多一行说明 ----
        const QFontMetrics metrics(font());
        int height = navmetrics::ChildRowHeight(metrics);   // height：本行高度。
        if (m_kind == Kind::Entry && m_summaryLineVisible && !m_summary.isEmpty())
        {
            height = navmetrics::ChildRowHeightWithSummary(metrics);
        }
        else if (m_kind == Kind::Term && !m_summary.isEmpty())
        {
            // 术语：上下留白 + 术语一行 + 行距 + 释义按 (width − textX − 8) 换行。
            const int textWidth = std::max(1, width - m_textX - textRightInset());
            const int termHeight = kTermVerticalPadding * 2 + metrics.height()
                + navmetrics::kSummaryLineGap + summaryTextHeight(textWidth);
            height = std::max(height, termHeight);
        }
        m_cachedWidth = width;
        m_cachedHeight = height;
        return height;
    }

    void FeatureNavigatorEntryButton::setPaintOpacity(const qreal opacity)
    {
        // 子项从分组行下方滑出时 smoothstep(0, 1, e_g)；微小变化跳过重绘。
        const qreal clamped = std::clamp(opacity, 0.0, 1.0);
        if (!opacityChanged(m_paintOpacity, clamped))
        {
            return;
        }
        m_paintOpacity = clamped;
        update();
    }

    qreal FeatureNavigatorEntryButton::paintOpacity() const
    {
        return m_paintOpacity;
    }

    QSize FeatureNavigatorEntryButton::sizeHint() const
    {
        // 行不进布局，仅供查询：按常用子项行宽估算。
        return QSize(kReferenceWidth, rowHeight(kReferenceWidth));
    }

    QSize FeatureNavigatorEntryButton::minimumSizeHint() const
    {
        // 最低保留一行名称的高度，宽度可以压到 0。
        return QSize(0, navmetrics::ChildRowHeight(QFontMetrics(font())));
    }

    bool FeatureNavigatorEntryButton::hasHeightForWidth() const
    {
        return m_kind == Kind::Term;
    }

    int FeatureNavigatorEntryButton::heightForWidth(const int width) const
    {
        return rowHeight(width);
    }

    void FeatureNavigatorEntryButton::paintEvent(QPaintEvent* event)
    {
        Q_UNUSED(event);
        // 尚未淡入（e_g = 0）时轨道会隐藏本行；这里再兜一层，透明度为 0 不画。
        if (m_paintOpacity <= 0.0)
        {
            return;
        }

        // ---- 第一步：共享主题按当前状态画底面（不画文字和图标）----
        QStylePainter painter(this);
        painter.setOpacity(m_paintOpacity);
        QStyleOptionToolButton option;
        initStyleOption(&option);
        option.text.clear();
        option.icon = QIcon();
        option.toolButtonStyle = Qt::ToolButtonTextOnly;
        painter.drawComplexControl(QStyle::CC_ToolButton, option);

        // ---- 第二步：按同一状态配方求前景色 ----
        const FlatButtonState state = FeatureNavigatorRowState(this, option.state);   // state：共享按钮状态。
        const FlatButtonStateColors colors = FlatButtonColorsForState(FeatureNavigatorButtonPalette(this),
            FlatButtonTone::Neutral, FlatButtonAppearance::Navigation, state);          // colors：实际底色与前景色。
        const bool disabled = state == FlatButtonState::Disabled;                      // disabled：是否禁用态。
        const QColor titleColor = disabled
            ? colors.foreground
            : FeatureNavigatorReadableText(colors.foreground, colors.background, this);   // titleColor：名称颜色。
        const QColor secondaryColor = disabled
            ? colors.foreground
            : FeatureNavigatorReadableText(KswordTheme::TextSecondaryColor(), colors.background, this); // 说明颜色。

        // ---- 第三步：名称字体与文字区（当前页 DemiBold，不另画胶囊或色块）----
        QFont titleFont = font();
        if (state == FlatButtonState::Checked)
        {
            titleFont.setWeight(QFont::DemiBold);
        }
        const QFontMetrics titleMetrics(titleFont);
        const QFontMetrics bodyMetrics(font());
        const int textLeft = std::min(m_textX, width());                          // textLeft：文字起点。
        const int textWidth = std::max(0, width() - textRightInset() - textLeft); // textWidth：文字区宽度。

        // ---- 术语：术语一行 + 下方换行释义 ----
        if (m_kind == Kind::Term)
        {
            const int top = kTermVerticalPadding;   // top：术语行顶。
            painter.setFont(titleFont);
            painter.setPen(titleColor);
            painter.drawText(QRect(textLeft, top, textWidth, titleMetrics.height()), Qt::AlignLeft | Qt::AlignVCenter,
                titleMetrics.elidedText(m_title, Qt::ElideRight, textWidth));
            if (!m_summary.isEmpty())
            {
                const int summaryTop = top + titleMetrics.height() + navmetrics::kSummaryLineGap;
                const QRect summaryRect(textLeft, summaryTop, textWidth,
                    std::max(0, height() - summaryTop - kTermVerticalPadding));
                painter.setFont(font());
                painter.setPen(secondaryColor);
                painter.drawText(summaryRect, wrapFlags(), m_summary);
            }
            return;
        }

        // ---- 条目/页面：名称与可选说明行作为一个整体纵向居中 ----
        const bool summaryLine = m_kind == Kind::Entry && m_summaryLineVisible && !m_summary.isEmpty();
        const int blockHeight = summaryLine
            ? titleMetrics.height() + navmetrics::kSummaryLineGap + bodyMetrics.height()
            : titleMetrics.height();                          // blockHeight：文字块总高。
        const int top = (height() - blockHeight) / 2;         // top：名称行顶。

        // ---- 标签宽度：只算需要绘制的标签（高危、允许的实验），用“ · ”连接 ----
        const QVector<Tag> tags = drawnTags();
        const QString separator = QStringLiteral(" · ");                        // separator：标签分隔符。
        const int gap = bodyMetrics.horizontalAdvance(QStringLiteral("  "));     // gap：名称与标签之间的间隔。
        int tagsWidth = 0;                                                      // tagsWidth：标签总宽。
        for (int index = 0; index < tags.size(); ++index)
        {
            tagsWidth += bodyMetrics.horizontalAdvance(tags[index].text);
            if (index > 0)
            {
                tagsWidth += bodyMetrics.horizontalAdvance(separator);
            }
        }

        // ---- 名称：至少保留一半宽度，其余让给右侧标签 ----
        const int reserved = tagsWidth > 0 ? tagsWidth + gap : 0;
        const int titleAvailable = std::max(0, std::max(textWidth / 2, textWidth - reserved));
        const QString elidedTitle = titleMetrics.elidedText(m_title, Qt::ElideRight, titleAvailable);
        painter.setFont(titleFont);
        painter.setPen(titleColor);
        painter.drawText(QRect(textLeft, top, titleAvailable, titleMetrics.height()),
            Qt::AlignLeft | Qt::AlignVCenter, elidedTitle);

        // ---- 标签：右缘距行右缘 10，放不下时紧跟名称并被裁剪 ----
        if (!tags.isEmpty())
        {
            const int titleEnd = textLeft + std::min(titleMetrics.horizontalAdvance(elidedTitle), titleAvailable) + gap;
            int x = std::max(titleEnd, width() - navmetrics::kTagRightInset - tagsWidth);   // x：下一枚标签的起点。
            painter.save();
            painter.setFont(font());
            painter.setClipRect(QRect(textLeft, top, std::max(0, width() - navmetrics::kTagRightInset - textLeft),
                titleMetrics.height()));
            for (int index = 0; index < tags.size(); ++index)
            {
                if (index > 0)
                {
                    // 分隔点用次级文字色，标签本身用语义色。
                    const int separatorWidth = bodyMetrics.horizontalAdvance(separator);
                    painter.setPen(secondaryColor);
                    painter.drawText(QRect(x, top, separatorWidth, titleMetrics.height()),
                        Qt::AlignLeft | Qt::AlignVCenter, separator);
                    x += separatorWidth;
                }
                const QColor tagColor = disabled
                    ? colors.foreground
                    : KswordTheme::EnsureTextContrast(tagBaseColor(tags[index].kind), colors.background, 4.5);
                const int tagWidth = bodyMetrics.horizontalAdvance(tags[index].text);
                painter.setPen(tagColor);
                painter.drawText(QRect(x, top, tagWidth, titleMetrics.height()),
                    Qt::AlignLeft | Qt::AlignVCenter, tags[index].text);
                x += tagWidth;
            }
            painter.restore();
        }

        // ---- 筛选时的说明行：一行省略，次级色，说明为什么命中 ----
        if (summaryLine)
        {
            const int summaryTop = top + titleMetrics.height() + navmetrics::kSummaryLineGap;
            painter.setFont(font());
            painter.setPen(secondaryColor);
            painter.drawText(QRect(textLeft, summaryTop, textWidth, bodyMetrics.height()),
                Qt::AlignLeft | Qt::AlignVCenter, bodyMetrics.elidedText(m_summary, Qt::ElideRight, textWidth));
        }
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
        // 故意留空：选中态代表“当前页”，由页面快照设置，点击只发出跳转。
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
        // 作废缓存并通知几何变化（行不在布局里，通知只是让查询方重新取值）。
        m_cachedWidth = -1;
        m_cachedHeight = 0;
        updateGeometry();
    }

    int FeatureNavigatorEntryButton::textRightInset() const
    {
        // 术语释义换行右缘距行右缘 8；条目与页面行文字区右缘距行右缘 10（与标签右缘一致）。
        return m_kind == Kind::Term ? navmetrics::kTermTextRightInset : navmetrics::kTagRightInset;
    }

    QVector<FeatureNavigatorEntryButton::Tag> FeatureNavigatorEntryButton::drawnTags() const
    {
        // 只画高危与允许的实验；“需驱动”只进悬停提示与筛选文本，逐行显示是噪音。
        QVector<Tag> drawn;
        if (m_kind != Kind::Entry)
        {
            return drawn;
        }
        for (const Tag& tag : m_tags)
        {
            if (tag.kind == TagKind::HighRisk || (tag.kind == TagKind::Experimental && m_experimentalTagDrawn))
            {
                drawn.append(tag);
            }
        }
        return drawn;
    }
}
