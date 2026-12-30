#include "FeatureNavigatorGroupRow.h"

// ============================================================
// FeatureNavigatorGroupRow.cpp
// 作用：功能目录一级行（分组行）与“全部页面”Dock 节点行的实现。
// 绘制顺序：共享 Navigation 主题画底面 → 图标（Section）→ 名称（DemiBold，按 a(p) 透明并横向滑入）
//          → 计数（次级色）→ 折角（与参数页折角同风格，旋转 90°·o）。颜色全部在绘制时求值。
// ============================================================

#include "FeatureNavigatorMetrics.h"
#include "FeatureNavigatorSurface.h"
#include "FlatButtonTheme.h"
#include "ThemeAccentIcon.h"
#include "../theme.h"

#include <QEvent>
#include <QFont>
#include <QFontMetrics>
#include <QIcon>
#include <QPaintEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QStyleOptionToolButton>
#include <QStylePainter>

#include <algorithm>
#include <cmath>

namespace ks::ui
{
    namespace
    {
        // kOpacityStep：透明度变化小于 1/255 时肉眼不可见，不重绘。
        constexpr qreal kOpacityStep = 1.0 / 255.0;
        // kOpennessStep：折角旋转变化小于此值（约 0.2°）时不重绘。
        constexpr qreal kOpennessStep = 0.002;
        // kTrailingGap：名称与右侧计数/折角之间的最小间隔。
        constexpr int kTrailingGap = 8;
        // kChevronHalfExtent：折角旋转后距中心的最大横向半宽（路径半宽 1.5，旋转后不超过 3）。
        constexpr int kChevronHalfExtent = 3;

        // fractionChanged 作用：判断一个 0..1 值的变化是否需要重绘。
        // 入参 from/to：旧值与新值；step：最小可见变化。返回：到达端点（0 或 1）或变化不小于 step 时为 true。
        bool fractionChanged(const qreal from, const qreal to, const qreal step)
        {
            if (from == to)
            {
                return false;
            }
            if (to <= 0.0 || to >= 1.0)
            {
                return true;
            }
            return std::abs(to - from) >= step;
        }
    }

    FeatureNavigatorGroupRow::FeatureNavigatorGroupRow(QWidget* parent, const Kind kind, const int key)
        : QToolButton(parent)
        , m_kind(kind)
        , m_key(key)
    {
        // ---- 底面与交互态交给共享 Navigation 主题；本行只追加 5px 圆角与零内边距（几何，不含颜色）----
        setStyleSheet(BuildFlatButtonStyle(FlatButtonTone::Neutral, FlatButtonAppearance::Navigation)
            + QStringLiteral("QToolButton{border-radius:5px;padding:0px;}"));
        ApplyFlatButtonTheme(this, FlatButtonTone::Neutral, FlatButtonAppearance::Navigation);

        // ---- 文字与图标都由 paintEvent 自绘；选中态只由轨道按当前页设置 ----
        setToolButtonStyle(Qt::ToolButtonTextOnly);
        setCheckable(true);
        setFocusPolicy(Qt::StrongFocus);
        setCursor(Qt::PointingHandCursor);
        setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
        setIconSize(QSize(navmetrics::kRowIconSize, navmetrics::kRowIconSize));

        // 自绘按钮也按真实输入来源区分键盘焦点：鼠标点击不显示焦点提示，Tab/方向键才显示。
        TrackFlatButtonKeyboardFocus(this);
        refreshToolTip();
    }

    int FeatureNavigatorGroupRow::key() const
    {
        return m_key;
    }

    FeatureNavigatorGroupRow::Kind FeatureNavigatorGroupRow::kind() const
    {
        return m_kind;
    }

    void FeatureNavigatorGroupRow::setTitle(const QString& title)
    {
        // 内容不变时不重绘；名称同时作为无障碍名。
        if (title == m_title)
        {
            return;
        }
        m_title = title;
        setAccessibleName(title);
        refreshToolTip();
        update();
    }

    QString FeatureNavigatorGroupRow::title() const
    {
        return m_title;
    }

    void FeatureNavigatorGroupRow::setIconPath(const QString& path)
    {
        // 只有 Section 画图标；主题图标引擎按按钮真实状态校准颜色。
        if (path == m_iconPath)
        {
            return;
        }
        m_iconPath = path;
        if (m_kind == Kind::Section && !path.isEmpty())
        {
            SetThemeButtonIcon(this, QIcon(path));
        }
        update();
    }

    QString FeatureNavigatorGroupRow::iconPath() const
    {
        return m_iconPath;
    }

    void FeatureNavigatorGroupRow::setCount(const int count, const bool visible)
    {
        // 计数与显隐都没变时不重绘。
        if (count == m_count && visible == m_countVisible)
        {
            return;
        }
        m_count = count;
        m_countVisible = visible;
        update();
    }

    int FeatureNavigatorGroupRow::count() const
    {
        return m_count;
    }

    bool FeatureNavigatorGroupRow::isCountVisible() const
    {
        return m_countVisible;
    }

    void FeatureNavigatorGroupRow::setOpenness(const qreal openness)
    {
        // 折角旋转 90°·o；微小变化跳过重绘，端点总是落定。
        const qreal clamped = std::clamp(openness, 0.0, 1.0);
        if (!fractionChanged(m_openness, clamped, kOpennessStep))
        {
            return;
        }
        m_openness = clamped;
        update();
    }

    qreal FeatureNavigatorGroupRow::openness() const
    {
        return m_openness;
    }

    void FeatureNavigatorGroupRow::setLabelOpacity(const qreal opacity)
    {
        // 名称、计数、折角的显现透明度 a(p)；图标与底面不受影响。
        const qreal clamped = std::clamp(opacity, 0.0, 1.0);
        if (!fractionChanged(m_labelOpacity, clamped, kOpacityStep))
        {
            return;
        }
        m_labelOpacity = clamped;
        update();
    }

    qreal FeatureNavigatorGroupRow::labelOpacity() const
    {
        return m_labelOpacity;
    }

    void FeatureNavigatorGroupRow::setPaintOpacity(const qreal opacity)
    {
        // 整行透明度：Dock 节点作为子项淡入时使用。
        const qreal clamped = std::clamp(opacity, 0.0, 1.0);
        if (!fractionChanged(m_paintOpacity, clamped, kOpacityStep))
        {
            return;
        }
        m_paintOpacity = clamped;
        update();
    }

    qreal FeatureNavigatorGroupRow::paintOpacity() const
    {
        return m_paintOpacity;
    }

    void FeatureNavigatorGroupRow::setRailPresentation(const bool rail)
    {
        // 只切换提示文字，绘制不变。
        if (rail == m_rail)
        {
            return;
        }
        m_rail = rail;
        refreshToolTip();
    }

    bool FeatureNavigatorGroupRow::isRailPresentation() const
    {
        return m_rail;
    }

    void FeatureNavigatorGroupRow::setPanelToolTip(const QString& toolTip)
    {
        if (toolTip == m_panelToolTip)
        {
            return;
        }
        m_panelToolTip = toolTip;
        refreshToolTip();
    }

    int FeatureNavigatorGroupRow::rowHeight() const
    {
        // Section 与窄栏图标方块同高；Dock 节点与子项同节奏。
        const QFontMetrics metrics(font());
        return m_kind == Kind::Section
            ? navmetrics::GroupRowHeight(metrics)
            : navmetrics::ChildRowHeight(metrics);
    }

    QSize FeatureNavigatorGroupRow::sizeHint() const
    {
        // 行不进布局，仅供查询：宽度取图标方块边长。
        return QSize(navmetrics::kIconCellSize, rowHeight());
    }

    QSize FeatureNavigatorGroupRow::minimumSizeHint() const
    {
        return sizeHint();
    }

    void FeatureNavigatorGroupRow::paintEvent(QPaintEvent* event)
    {
        Q_UNUSED(event);
        // 整行完全透明（Dock 节点尚未淡入）时不画任何东西。
        if (m_paintOpacity <= 0.0)
        {
            return;
        }

        // ---- 第一步：共享主题按真实状态画底面（清掉文字和图标，避免样式再画一遍）----
        QStylePainter painter(this);
        painter.setOpacity(m_paintOpacity);
        QStyleOptionToolButton option;
        initStyleOption(&option);
        option.text.clear();
        option.icon = QIcon();
        option.toolButtonStyle = Qt::ToolButtonTextOnly;
        painter.drawComplexControl(QStyle::CC_ToolButton, option);

        // ---- 第二步：按同一状态配方求底色与前景色 ----
        const FlatButtonState state = FeatureNavigatorRowState(this, option.state);   // state：共享按钮状态。
        const FlatButtonStateColors colors = FlatButtonColorsForState(FeatureNavigatorButtonPalette(this),
            FlatButtonTone::Neutral, FlatButtonAppearance::Navigation, state);          // colors：实际底色与前景色。
        const bool disabled = state == FlatButtonState::Disabled;                      // disabled：是否禁用态。

        // ---- 第三步：分组图标（行内 x=7，18px）；交给主题图标引擎按真实状态校准 ----
        if (m_kind == Kind::Section && !icon().isNull())
        {
            const bool hovered = option.state.testFlag(QStyle::State_MouseOver) || HasFlatButtonKeyboardFocus(this);
            const QIcon::Mode mode = disabled ? QIcon::Disabled : (hovered ? QIcon::Active : QIcon::Normal);
            const QIcon::State iconState = isChecked() ? QIcon::On : QIcon::Off;
            icon().paint(&painter, iconRect(), Qt::AlignCenter, mode, iconState);
        }

        // ---- 第四步：名称、计数与折角按 a(p) 显现；窄栏态（a=0）只露出图标方块 ----
        if (m_labelOpacity <= 0.0)
        {
            return;
        }
        painter.setOpacity(m_paintOpacity * m_labelOpacity);
        const QColor titleColor = disabled
            ? colors.foreground
            : FeatureNavigatorReadableText(colors.foreground, colors.background, this);   // titleColor：名称颜色。

        // 名称：DemiBold；起点有 −6·(1 − a) 的滑入偏移，右侧为计数与折角让位后省略。
        QFont titleFont = font();
        titleFont.setWeight(QFont::DemiBold);
        const QFontMetrics titleMetrics(titleFont);
        const int titleLeft = titleInset() + navmetrics::LabelOffset(m_labelOpacity);   // titleLeft：名称起点。
        const int titleWidth = std::max(0, width() - trailingWidth() - titleLeft);     // titleWidth：名称可用宽度。
        if (titleWidth > 0 && !m_title.isEmpty())
        {
            painter.setFont(titleFont);
            painter.setPen(titleColor);
            painter.drawText(QRect(titleLeft, 0, titleWidth, height()), Qt::AlignLeft | Qt::AlignVCenter,
                titleMetrics.elidedText(m_title, Qt::ElideRight, titleWidth));
        }

        // 计数：次级文字色，右缘距行右缘 28（绝对 x = Wc − 38）。
        if (m_countVisible)
        {
            const QString countText = QString::number(m_count);   // countText：计数文字。
            const QFontMetrics countMetrics(font());
            const int countWidth = countMetrics.horizontalAdvance(countText);
            const int countRight = width() - navmetrics::kCountRightInset;
            const QColor countColor = disabled
                ? colors.foreground
                : FeatureNavigatorReadableText(KswordTheme::TextSecondaryColor(), colors.background, this);
            painter.setFont(font());
            painter.setPen(countColor);
            painter.drawText(QRect(countRight - countWidth, 0, countWidth, height()),
                Qt::AlignRight | Qt::AlignVCenter, countText);
        }

        // 折角：沿用参数页折角取色 EnsureTextContrast(Blend(底, 文字, 150), 底, 3.0)。
        const QColor chevronColor = KswordTheme::EnsureTextContrast(
            KswordTheme::BlendColors(colors.background, titleColor, 150), colors.background, 3.0);
        paintChevron(painter, chevronColor);
    }

    void FeatureNavigatorGroupRow::changeEvent(QEvent* event)
    {
        // 字体变化会改变行高：通知几何并重绘。
        QToolButton::changeEvent(event);
        if (event != nullptr && event->type() == QEvent::FontChange)
        {
            updateGeometry();
            update();
        }
    }

    void FeatureNavigatorGroupRow::nextCheckState()
    {
        // 故意留空：选中态代表“当前页在此组内且子项看不见”，由轨道设置，点击只发出 clicked。
    }

    void FeatureNavigatorGroupRow::refreshToolTip()
    {
        // 窄栏：分组名（悬停即可学会图标含义）；面板：面板提示，没有时回退为名称。
        const QString text = m_rail || m_panelToolTip.isEmpty() ? m_title : m_panelToolTip;
        if (toolTip() != text)
        {
            setToolTip(text);
        }
    }

    int FeatureNavigatorGroupRow::titleInset() const
    {
        // Section 名称在行内 x=41（绝对 48）；Dock 节点名称在行内 x=16（绝对 56）。
        return m_kind == Kind::Section ? navmetrics::kGroupTitleInset : navmetrics::kChildTextInset;
    }

    QRect FeatureNavigatorGroupRow::iconRect() const
    {
        // 图标 18×18，行内 x=7，纵向居中；Dock 节点没有图标。
        if (m_kind != Kind::Section)
        {
            return QRect();
        }
        const int top = (height() - navmetrics::kRowIconSize) / 2;
        return QRect(navmetrics::kRowIconInset, top, navmetrics::kRowIconSize, navmetrics::kRowIconSize);
    }

    int FeatureNavigatorGroupRow::trailingWidth() const
    {
        // 有计数：28 + 计数宽 + 间隔；只有折角：14 + 3 + 间隔。
        if (m_countVisible)
        {
            const QFontMetrics countMetrics(font());
            return navmetrics::kCountRightInset + countMetrics.horizontalAdvance(QString::number(m_count)) + kTrailingGap;
        }
        return navmetrics::kChevronCenterInset + kChevronHalfExtent + kTrailingGap;
    }

    QPointF FeatureNavigatorGroupRow::chevronCenter() const
    {
        // 折角中心距行右缘 14（绝对 x = Wc − 24），纵向居中。
        return QPointF(static_cast<qreal>(width() - navmetrics::kChevronCenterInset), height() / 2.0);
    }

    void FeatureNavigatorGroupRow::paintChevron(QPainter& painter, const QColor& color) const
    {
        // 折角约 3×6 逻辑像素，低于名称的视觉权重；o=0 向右，o=1 向下。
        painter.save();
        painter.setRenderHint(QPainter::Antialiasing, true);
        const QPointF center = chevronCenter();
        painter.translate(center);
        painter.rotate(90.0 * m_openness);
        QPainterPath arrow;
        arrow.moveTo(-1.5, -3.0);
        arrow.lineTo(1.5, 0.0);
        arrow.lineTo(-1.5, 3.0);
        painter.setBrush(Qt::NoBrush);
        painter.setPen(QPen(color, 1.3, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        painter.drawPath(arrow);
        painter.restore();
    }
}
