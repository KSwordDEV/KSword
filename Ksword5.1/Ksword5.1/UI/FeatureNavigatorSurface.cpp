#include "FeatureNavigatorSurface.h"

// ============================================================
// FeatureNavigatorSurface.cpp
// 作用：功能目录侧栏三种宿主底板（停靠色带 / 浮层 / 动画宿主）与侧栏共用取色函数的实现。
// - 停靠色带：方形满铺 PageFrameRailColor，与页面外框角片同源，不画圆角、不描边、不抗锯齿；
// - 浮层：从 x=0 起，左侧方角，右上/右下圆角与右缘描边随外观进度出现；
// - 动画宿主：OpaqueBand 铺不透明色带并声明不透明绘制，ContentOnly 不画底。
// 约束：颜色全部在绘制时求值；只画自己的底板，不给 Dock 区补角片、不新增全高描边。
// ============================================================

#include "FeatureNavigatorMetrics.h"
#include "MainSurfaceStyle.h"
#include "PageControlStyle.h"
#include "ThemeBinding.h"
#include "../theme.h"

#include <QAbstractButton>
#include <QApplication>
#include <QPainter>
#include <QPainterPath>
#include <QPaintEvent>
#include <QPalette>
#include <QPen>
#include <QResizeEvent>

#include <algorithm>
#include <array>
#include <cmath>

namespace ks::ui
{
    namespace
    {
        // ReadableTextCacheEntry：可读文字色的一条缓存。可读色校准要在 HSL 亮度上逐档搜索，
        // 行控件每帧都会求值，按主题代次失效的小缓存让动画帧不重复搜索。
        struct ReadableTextCacheEntry
        {
            QRgb preferred = 0;        // preferred：期望文字色（含 alpha）。
            QRgb background = 0;       // background：行实际底色（含 alpha）。
            quint64 generation = 0;    // generation：求值时的 KswordTheme::ThemeSeedGeneration。
            int surfaceAlpha = -1;     // surfaceAlpha：求值时的 MainDataSurfaceAlpha（透明模式才有意义）。
            bool translucent = false;  // translucent：求值时是否透明/背景图模式。
            bool valid = false;        // valid：本条是否已填充。
            QColor result;             // result：校准后的文字色。
        };

        // kReadableTextCacheSize：缓存条数；侧栏同时出现的“文字色 × 行底色”组合不超过十几种。
        constexpr int kReadableTextCacheSize = 24;

        // alphaFromFactor 作用：把 0..1 的透明系数换算成 0..255 的 alpha。入参 factor：系数；返回：alpha。
        int alphaFromFactor(const qreal factor)
        {
            const qreal clamped = std::clamp(factor, 0.0, 1.0); // clamped：夹在 0..1 的系数。
            return static_cast<int>(std::lround(255.0 * clamped));
        }

        // computeReadableText 作用：不经缓存直接求可读文字色。
        // 入参 preferred：期望文字色；opaqueBackground：不透明行底色；translucent：是否透明模式；
        //      surfaceAlpha：透明模式下数据面 alpha。返回：校准后的文字色。
        QColor computeReadableText(const QColor& preferred, const QColor& opaqueBackground,
            const bool translucent, const int surfaceAlpha)
        {
            if (!translucent)
            {
                return KswordTheme::EnsureTextContrast(preferred, opaqueBackground, 4.5);
            }
            // 透明模式：行底以 surfaceAlpha 叠在任意背景上，最暗与最亮的合成结果分别是叠黑与叠白。
            const std::array<QColor, 3> backgrounds{
                opaqueBackground,
                KswordTheme::BlendColors(opaqueBackground, QColor(Qt::black), 255 - surfaceAlpha),
                KswordTheme::BlendColors(opaqueBackground, QColor(Qt::white), 255 - surfaceAlpha)};
            return KswordTheme::EnsureTextContrastForBackgrounds(
                preferred, backgrounds.data(), static_cast<int>(backgrounds.size()), 4.5);
        }
    }

    QColor FeatureNavigatorBandColor(const QWidget* widget)
    {
        // 单一取色入口：与页面外框角片 PageContentCorner 使用同一组参数。
        return PageFrameRailColor(widget);
    }

    QColor FeatureNavigatorOpaqueBandColor(const QWidget* widget)
    {
        // 同色不透明版本：浮层、OpaqueBand 动画宿主、行按钮取色板与线条校准共用。
        QColor color = PageFrameRailColor(widget);
        color.setAlpha(255);
        return color;
    }

    QColor FeatureNavigatorReadableText(const QColor& preferred, const QColor& background, const QWidget* widget)
    {
        // ---- 本次求值的输入：不透明行底色、背景模式与数据面 alpha ----
        QColor opaqueBackground = background;                                 // opaqueBackground：去掉 alpha 的行底色。
        opaqueBackground.setAlpha(255);
        const bool translucent = UsesTransparentMainSurface(widget);           // translucent：是否透明/背景图模式。
        const int surfaceAlpha = translucent ? MainDataSurfaceAlpha() : 255;   // surfaceAlpha：数据面 alpha。
        const quint64 generation = KswordTheme::ThemeSeedGeneration;           // generation：当前主题代次。

        // ---- 命中缓存直接返回（键含主题代次，换主题或调透明度后自动失效） ----
        static thread_local std::array<ReadableTextCacheEntry, kReadableTextCacheSize> cache; // cache：GUI 线程的小缓存。
        static thread_local int nextSlot = 0;                // nextSlot：下一次写入的轮换位置。
        const QRgb preferredKey = preferred.rgba();          // preferredKey：缓存键之一（期望文字色）。
        const QRgb backgroundKey = opaqueBackground.rgba();  // backgroundKey：缓存键之一（不透明行底色）。
        for (const ReadableTextCacheEntry& entry : cache)
        {
            if (entry.valid && entry.generation == generation && entry.translucent == translucent
                && entry.surfaceAlpha == surfaceAlpha && entry.preferred == preferredKey
                && entry.background == backgroundKey)
            {
                return entry.result;
            }
        }

        // ---- 未命中：求值后按轮换位置写入缓存 ----
        const QColor result = computeReadableText(preferred, opaqueBackground, translucent, surfaceAlpha); // result：校准结果。
        ReadableTextCacheEntry& slot = cache[static_cast<std::size_t>(nextSlot)]; // slot：本次写入的缓存条目。
        slot.preferred = preferredKey;
        slot.background = backgroundKey;
        slot.generation = generation;
        slot.surfaceAlpha = surfaceAlpha;
        slot.translucent = translucent;
        slot.valid = true;
        slot.result = result;
        nextSlot = (nextSlot + 1) % kReadableTextCacheSize;
        return result;
    }

    QPalette FeatureNavigatorButtonPalette(const QWidget* button)
    {
        // 复刻共享按钮的取色输入：Base 为不透明色带色（行实际所在的底），AlternateBase 为表头层。
        // colors：父控件（无父控件时用应用）的调色板副本；surfaces：主工作区结构色。
        QPalette colors = (button != nullptr && button->parentWidget() != nullptr)
            ? button->parentWidget()->palette()
            : QApplication::palette();
        const MainSurfaceColors surfaces = MainWindowSurfaceColors();
        colors.setColor(QPalette::Base, FeatureNavigatorOpaqueBandColor(button));
        colors.setColor(QPalette::AlternateBase, surfaces.header);
        return colors;
    }

    FlatButtonState FeatureNavigatorRowState(const QAbstractButton* button, const QStyle::State state)
    {
        // 优先级：禁用 > 选中 > 按下 > 悬停或键盘焦点 > 常态（分组行与条目行共用同一判定）。
        if (!state.testFlag(QStyle::State_Enabled))
        {
            return FlatButtonState::Disabled;
        }
        if (state.testFlag(QStyle::State_On))
        {
            return FlatButtonState::Checked;
        }
        if (state.testFlag(QStyle::State_Sunken))
        {
            return FlatButtonState::Pressed;
        }
        if (state.testFlag(QStyle::State_MouseOver) || (button != nullptr && HasFlatButtonKeyboardFocus(button)))
        {
            return FlatButtonState::Hover;
        }
        return FlatButtonState::Normal;
    }

    QColor FeatureNavigatorGuideColor(const QWidget* widget)
    {
        // 引导线与分隔线：不透明色带色向结构边界色混合；透明模式与数据面同 alpha。
        const MainSurfaceColors surfaces = MainWindowSurfaceColors(); // surfaces：主工作区结构色（取边界色）。
        // guide：引导线颜色。
        QColor guide = KswordTheme::BlendColors(
            FeatureNavigatorOpaqueBandColor(widget), surfaces.border, navmetrics::kGuideBlendWeight);
        guide.setAlpha(UsesTransparentMainSurface(widget) ? MainDataSurfaceAlpha() : 255);
        return guide;
    }

    QColor FeatureNavigatorCurrentMarkerColor(const QWidget* widget)
    {
        // 当前页强调段：与页签选中标记同式，对不透明色带色保证 3:1。
        return KswordTheme::EnsureTextContrast(
            KswordTheme::ControlAccentColor(), FeatureNavigatorOpaqueBandColor(widget), 3.0);
    }

    FeatureNavigatorSurface::FeatureNavigatorSurface(QWidget* parent, const SurfaceRole role)
        : QWidget(parent)
        , m_role(role)
    {
        // 不自动铺底、不声明不透明：浮层圆角外与透明模式都要露出下面的真实像素。
        setAttribute(Qt::WA_StyledBackground, false);
        setAutoFillBackground(false);

        // 主题或背景模式变化时只需重绘；颜色在 paintEvent 中按当前主题求值。
        const QPointer<FeatureNavigatorSurface> guard(this);
        BindWidgetTheme(this, [guard]()
        {
            if (guard)
            {
                guard->update();
            }
        });
    }

    FeatureNavigatorSurface::SurfaceRole FeatureNavigatorSurface::role() const
    {
        return m_role;
    }

    void FeatureNavigatorSurface::setManagedContent(QWidget* content, const int contentWidth)
    {
        // 只登记已经换到本宿主名下的本体；父级、焦点与显隐由调用方负责。
        if (content == nullptr || content->parentWidget() != this)
        {
            return;
        }
        m_content = content;
        m_contentWidth = contentWidth;
        layoutManagedContent();
    }

    void FeatureNavigatorSurface::releaseManagedContent()
    {
        // 忘记托管关系；宽度一并回到“跟随宿主”，下次登记时重新给出。
        m_content.clear();
        m_contentWidth = -1;
    }

    QWidget* FeatureNavigatorSurface::managedContent() const
    {
        // 本体已被移到其它父控件时视为未托管。
        if (m_content && m_content->parentWidget() == this)
        {
            return m_content.data();
        }
        return nullptr;
    }

    void FeatureNavigatorSurface::setManagedContentWidth(const int contentWidth)
    {
        // 宽度未变时仍重新摆放一次（几何未变时 layoutManagedContent 自行跳过）。
        m_contentWidth = contentWidth;
        layoutManagedContent();
    }

    int FeatureNavigatorSurface::managedContentWidth() const
    {
        return m_contentWidth;
    }

    void FeatureNavigatorSurface::setMotionLook(const MotionLook look)
    {
        // 只有动画宿主有外观之分；不透明属性每次都按外观重设（构造时并未声明不透明）。
        if (m_role != SurfaceRole::Motion)
        {
            return;
        }
        const bool changed = m_look != look; // changed：外观是否变化（决定是否重绘）。
        m_look = look;
        setAttribute(Qt::WA_OpaquePaintEvent, look == MotionLook::OpaqueBand);
        if (changed)
        {
            update();
        }
    }

    FeatureNavigatorSurface::MotionLook FeatureNavigatorSurface::motionLook() const
    {
        return m_look;
    }

    void FeatureNavigatorSurface::setOverlayProgress(const qreal progress)
    {
        // 只有浮层有外观进度；值未变时不重绘。
        if (m_role != SurfaceRole::Overlay)
        {
            return;
        }
        const qreal clamped = std::clamp(progress, 0.0, 1.0); // clamped：夹在 0..1 的进度。
        if (qFuzzyCompare(1.0 + clamped, 1.0 + m_overlayProgress))
        {
            return;
        }
        m_overlayProgress = clamped;
        update();
    }

    qreal FeatureNavigatorSurface::overlayProgress() const
    {
        return m_overlayProgress;
    }

    void FeatureNavigatorSurface::paintEvent(QPaintEvent* event)
    {
        Q_UNUSED(event);

        // 按角色分派；三种画法都只画本控件自己的底板。
        QPainter painter(this);
        switch (m_role)
        {
        case SurfaceRole::Docked:
            paintDocked(painter);
            break;
        case SurfaceRole::Motion:
            paintMotion(painter);
            break;
        case SurfaceRole::Overlay:
            paintOverlay(painter);
            break;
        default:
            break;
        }
    }

    void FeatureNavigatorSurface::resizeEvent(QResizeEvent* event)
    {
        QWidget::resizeEvent(event);
        // 宿主尺寸变化后重新摆放托管本体（宽度跟随或固定，高度总是跟随）。
        layoutManagedContent();
    }

    void FeatureNavigatorSurface::layoutManagedContent()
    {
        // 本体不在本宿主名下时不摆放（已被移到其它宿主）。
        QWidget* const content = managedContent(); // content：仍在本宿主名下的本体。
        if (content == nullptr)
        {
            return;
        }
        const int contentWidth = m_contentWidth >= 0 ? m_contentWidth : width(); // contentWidth：本体宽度。
        const QRect target(0, 0, std::max(0, contentWidth), height());            // target：本体目标几何。
        if (content->geometry() != target)
        {
            content->setGeometry(target);
        }
    }

    void FeatureNavigatorSurface::paintDocked(QPainter& painter) const
    {
        // 方形满铺：与角片同色同 alpha，不抗锯齿、不描边，左上/左下角片因此成为凹圆过渡。
        painter.setRenderHint(QPainter::Antialiasing, false);
        painter.fillRect(rect(), FeatureNavigatorBandColor(this));
    }

    void FeatureNavigatorSurface::paintMotion(QPainter& painter) const
    {
        // OpaqueBand：不透明色带盖住下方页面（已声明 WA_OpaquePaintEvent，必须画满）；ContentOnly：不画底。
        if (m_look != MotionLook::OpaqueBand)
        {
            return;
        }
        painter.setRenderHint(QPainter::Antialiasing, false);
        painter.fillRect(rect(), FeatureNavigatorOpaqueBandColor(this));
    }

    void FeatureNavigatorSurface::paintOverlay(QPainter& painter) const
    {
        // ---- 外观派生量：文字显现 a(p) 控制右侧圆角与描边，透明模式窄栏段按 p 渐显 ----
        const qreal progress = m_overlayProgress;                    // progress：外观进度 p。
        const qreal reveal = navmetrics::LabelReveal(progress);      // reveal：a(p)。
        const qreal maximumRadius = std::min(width(), height()) / 2.0; // maximumRadius：圆角上限。
        const qreal radius = std::min(navmetrics::kOverlayCornerRadius * reveal, maximumRadius); // radius：本帧右侧圆角。
        const QColor opaque = FeatureNavigatorOpaqueBandColor(this); // opaque：不透明色带色。
        const bool translucent = UsesTransparentMainSurface(this);   // translucent：是否透明/背景图模式。
        const QPainterPath outline = overlayOutline(radius, 0.0);    // outline：左方右圆的填充轮廓。
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.setPen(Qt::NoPen);

        // ---- [0,46) 窄栏段：普通模式一开始就不透明；透明模式 alpha = 255·smoothstep(0, 0.4, p) ----
        const int railWidth = std::min(width(), navmetrics::kRailBandWidth); // railWidth：窄栏段宽度。
        QColor railColor = opaque;                                           // railColor：窄栏段底色。
        if (translucent)
        {
            railColor.setAlpha(alphaFromFactor(navmetrics::OverlayRailAlphaFactor(progress)));
        }
        if (railWidth > 0 && railColor.alpha() > 0)
        {
            painter.save();
            painter.setClipRect(QRect(0, 0, railWidth, height()));
            painter.fillPath(outline, railColor);
            painter.restore();
        }

        // ---- 其余部分始终不透明（含右侧圆角） ----
        if (width() > railWidth)
        {
            painter.save();
            painter.setClipRect(QRect(railWidth, 0, width() - railWidth, height()));
            painter.fillPath(outline, opaque);
            painter.restore();
        }

        // ---- 右缘与两段弧描 1px 边，alpha 乘 a(p)；左、上、下不描边 ----
        if (reveal > 0.0)
        {
            QColor border = MainWindowSurfaceColors().border; // border：结构边界色，alpha 乘 a(p)。
            border.setAlpha(alphaFromFactor(reveal));
            QPen pen(border, navmetrics::kOverlayBorderWidth); // pen：1px 平头描边笔。
            pen.setCapStyle(Qt::FlatCap);
            painter.setPen(pen);
            painter.setBrush(Qt::NoBrush);
            painter.drawPath(overlayEdgePath(radius, navmetrics::kOverlayBorderWidth / 2.0));
        }
    }

    QPainterPath FeatureNavigatorSurface::overlayOutline(const qreal radius, const qreal inset) const
    {
        // 左侧方角，右上/右下圆角 radius；QRectF::right() 为 x + 宽，路径落在像素边界上。
        // bounds：内缩后的外框；safeRadius：不超过半宽/半高的圆角；path：输出路径。
        const QRectF bounds = QRectF(rect()).adjusted(inset, inset, -inset, -inset);
        const qreal safeRadius = std::max(0.0, std::min(radius, std::min(bounds.width(), bounds.height()) / 2.0));
        QPainterPath path;
        path.moveTo(bounds.left(), bounds.top());
        path.lineTo(bounds.right() - safeRadius, bounds.top());
        if (safeRadius > 0.0)
        {
            path.arcTo(QRectF(bounds.right() - 2.0 * safeRadius, bounds.top(), 2.0 * safeRadius, 2.0 * safeRadius),
                90.0, -90.0);
        }
        path.lineTo(bounds.right(), bounds.bottom() - safeRadius);
        if (safeRadius > 0.0)
        {
            path.arcTo(QRectF(bounds.right() - 2.0 * safeRadius, bounds.bottom() - 2.0 * safeRadius,
                2.0 * safeRadius, 2.0 * safeRadius), 0.0, -90.0);
        }
        path.lineTo(bounds.left(), bounds.bottom());
        path.closeSubpath();
        return path;
    }

    QPainterPath FeatureNavigatorSurface::overlayEdgePath(const qreal radius, const qreal inset) const
    {
        // 开放路径：上缘弧起点 → 右上弧 → 右缘竖线 → 右下弧终点；不沿左、上、下边。
        // bounds：按描边半宽内缩后的外框；safeRadius：不超过半宽/半高的圆角；path：输出路径。
        const QRectF bounds = QRectF(rect()).adjusted(inset, inset, -inset, -inset);
        const qreal safeRadius = std::max(0.0, std::min(radius, std::min(bounds.width(), bounds.height()) / 2.0));
        QPainterPath path;
        path.moveTo(bounds.right() - safeRadius, bounds.top());
        if (safeRadius > 0.0)
        {
            path.arcTo(QRectF(bounds.right() - 2.0 * safeRadius, bounds.top(), 2.0 * safeRadius, 2.0 * safeRadius),
                90.0, -90.0);
        }
        path.lineTo(bounds.right(), bounds.bottom() - safeRadius);
        if (safeRadius > 0.0)
        {
            path.arcTo(QRectF(bounds.right() - 2.0 * safeRadius, bounds.bottom() - 2.0 * safeRadius,
                2.0 * safeRadius, 2.0 * safeRadius), 0.0, -90.0);
        }
        return path;
    }
}
