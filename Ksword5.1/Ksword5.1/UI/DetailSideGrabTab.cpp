#include "DetailSideGrabTab.h"

// ============================================================
// DetailSideGrabTab.cpp
// 作用：右侧外伸详情面板收起后的细把手窗口，以及面板与把手共用的右圆角外形。
// - 把手：14×56 的独立细窗口，不接受焦点、显示时不激活；点击后调用宿主登记的展开回调；
// - 外形：只圆右侧两角，左缘方角贴住主窗口直边；底色、边框、折角颜色在绘制时读取当前主题。
// 调用方式：DetailSidePanel.cpp 创建、放置、显示与删除把手；面板的窗口外形与描边也复用这里的两个外形函数。
// ============================================================

#include "DetailSidePanel.h"
#include "MainSurfaceStyle.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QColor>
#include <QEnterEvent>
#include <QEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPaintEvent>
#include <QPen>
#include <QPolygon>
#include <QRegion>

#include <algorithm>
#include <utility>

namespace
{
    constexpr int kTabCornerRadius = 6;       // kTabCornerRadius：把手右侧圆角半径。
    constexpr qreal kChevronHalfHeight = 4.0; // kChevronHalfHeight：把手上折角的半高。
    constexpr qreal kChevronHalfWidth = 2.0;  // kChevronHalfWidth：把手上折角的半宽。
}

namespace ks::ui
{
    QPainterPath DetailSideRightRoundedPath(const QRectF& rect, const qreal radius, const bool closed)
    {
        QPainterPath path; // path：输出路径。
        // corner：实际圆角半径，不超过宽高的一半，避免窄宽度时弧线越界。
        const qreal corner = std::max(0.0, std::min({radius, rect.width() / 2.0, rect.height() / 2.0}));
        path.moveTo(rect.left(), rect.top());
        if (corner <= 0.0)
        {
            // 尺寸太小时退化为直角矩形。
            path.lineTo(rect.right(), rect.top());
            path.lineTo(rect.right(), rect.bottom());
            path.lineTo(rect.left(), rect.bottom());
        }
        else
        {
            // 上边 → 右上角弧（从 90° 顺时针到 0°）→ 右边 → 右下角弧（从 0° 顺时针到 −90°）→ 下边。
            path.lineTo(rect.right() - corner, rect.top());
            path.arcTo(QRectF(rect.right() - 2.0 * corner, rect.top(), 2.0 * corner, 2.0 * corner), 90.0, -90.0);
            path.lineTo(rect.right(), rect.bottom() - corner);
            path.arcTo(QRectF(rect.right() - 2.0 * corner, rect.bottom() - 2.0 * corner, 2.0 * corner, 2.0 * corner), 0.0, -90.0);
            path.lineTo(rect.left(), rect.bottom());
        }
        if (closed)
        {
            path.closeSubpath();
        }
        return path;
    }

    QRegion DetailSideRightRoundedRegion(const QSize& size, const int radius)
    {
        if (size.isEmpty())
        {
            return QRegion();
        }
        // outline：闭合外形，转成整数多边形后作为窗口区域。
        const QPainterPath outline = DetailSideRightRoundedPath(QRectF(QPointF(0.0, 0.0), QSizeF(size)), radius, true);
        return QRegion(outline.toFillPolygon().toPolygon());
    }

    DetailSideGrabTab::DetailSideGrabTab(QWidget* mainWindow, std::function<void()> activate)
        : QWidget(mainWindow, Qt::Tool | Qt::FramelessWindowHint | Qt::NoDropShadowWindowHint | Qt::WindowDoesNotAcceptFocus)
        , m_activate(std::move(activate))
    {
        // ---- 窗口属性：不激活、不透明绘制、悬停跟踪、使用主工作区配色 ----
        setObjectName(QStringLiteral("ks_detail_side_tab"));
        setAttribute(Qt::WA_ShowWithoutActivating, true);
        setAttribute(Qt::WA_OpaquePaintEvent, true);
        setAttribute(Qt::WA_Hover, true);
        setProperty("ksword_main_surface_hierarchy", true);
        setFocusPolicy(Qt::NoFocus);
        setCursor(Qt::PointingHandCursor);

        // ---- 固定尺寸与右圆角外形（尺寸不变，外形只需设置一次） ----
        setFixedSize(DetailSidePanel::kTabWidth, DetailSidePanel::kTabHeight);
        setMask(DetailSideRightRoundedRegion(size(), kTabCornerRadius));
        retranslate();
    }

    void DetailSideGrabTab::placeAt(const QRect& hostGeometry)
    {
        const QPoint topLeft(hostGeometry.right() + 1, hostGeometry.center().y() - height() / 2); // topLeft：目标左上角。
        if (pos() != topLeft)
        {
            move(topLeft);
        }
    }

    void DetailSideGrabTab::paintEvent(QPaintEvent*)
    {
        QPainter painter(this); // painter：把手画笔。
        const MainSurfaceColors surfaces = MainWindowSurfaceColors(); // surfaces：当前主题结构色。

        // ---- 底色：常态与面板同色，悬停改用工具带色提示可点击 ----
        QColor background = m_hovered ? surfaces.toolbar : surfaces.content; // background：当前底色。
        background.setAlpha(255);
        painter.fillRect(rect(), background);

        // ---- 边框：左缘贴住主窗口，不画 ----
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.setBrush(Qt::NoBrush);
        painter.setPen(QPen(surfaces.border, 1.0));
        painter.drawPath(DetailSideRightRoundedPath(QRectF(rect()).adjusted(0.0, 0.5, -0.5, -0.5), kTabCornerRadius, false));

        // ---- 折角：悬停用强调色，常态用次级文字色 ----
        const QColor glyph = m_hovered ? KswordTheme::ControlAccentColor() : KswordTheme::TextSecondaryColor(); // glyph：折角颜色。
        QPen chevronPen(glyph, 1.6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin); // chevronPen：折角画笔。
        painter.setPen(chevronPen);
        const QPointF center = QRectF(rect()).center(); // center：把手中心。
        QPainterPath chevron; // chevron：向左折角“<”。
        chevron.moveTo(center.x() + kChevronHalfWidth, center.y() - kChevronHalfHeight);
        chevron.lineTo(center.x() - kChevronHalfWidth, center.y());
        chevron.lineTo(center.x() + kChevronHalfWidth, center.y() + kChevronHalfHeight);
        painter.drawPath(chevron);
    }

    void DetailSideGrabTab::enterEvent(QEnterEvent* event)
    {
        m_hovered = true;
        update();
        QWidget::enterEvent(event);
    }

    void DetailSideGrabTab::leaveEvent(QEvent* event)
    {
        m_hovered = false;
        m_pressed = false;
        update();
        QWidget::leaveEvent(event);
    }

    void DetailSideGrabTab::mousePressEvent(QMouseEvent* event)
    {
        if (event != nullptr && event->button() == Qt::LeftButton)
        {
            m_pressed = true;
            event->accept();
            return;
        }
        QWidget::mousePressEvent(event);
    }

    void DetailSideGrabTab::mouseReleaseEvent(QMouseEvent* event)
    {
        // clicked：按下与松开都在把手内的左键。
        const bool clicked = event != nullptr && m_pressed && event->button() == Qt::LeftButton
            && rect().contains(event->position().toPoint());
        m_pressed = false;
        if (clicked && m_activate)
        {
            // 回调可能隐藏本窗口：先复制回调，调用后不再访问成员。
            event->accept();
            const std::function<void()> activateCallback = m_activate; // activateCallback：回调副本。
            activateCallback();
            return;
        }
        QWidget::mouseReleaseEvent(event);
    }

    void DetailSideGrabTab::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event == nullptr)
        {
            return;
        }
        switch (event->type())
        {
        case QEvent::LanguageChange:
            retranslate();
            break;
        case QEvent::PaletteChange:
        case QEvent::ApplicationPaletteChange:
        case QEvent::StyleChange:
            update();
            break;
        default:
            break;
        }
    }

    void DetailSideGrabTab::retranslate()
    {
        const QString tip = ks::i18n::text(
            QStringLiteral("detail.layout.expand.tooltip"),
            QStringLiteral("展开当前行详情")); // tip：把手提示文本。
        setToolTip(tip);
        setAccessibleName(tip);
    }
}
