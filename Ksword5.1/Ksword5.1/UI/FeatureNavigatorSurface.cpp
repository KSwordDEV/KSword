#include "FeatureNavigatorSurface.h"

#include "MainSurfaceStyle.h"
#include "ThemeBinding.h"
#include "../theme.h"

#include <QPainter>
#include <QPainterPath>
#include <QPaintEvent>
#include <QPointer>

namespace ks::ui
{
    namespace
    {
        // kSurfaceRadius 作用：独立面板统一 8px 圆角。
        constexpr qreal kSurfaceRadius = 8.0;
    }

    FeatureNavigatorSurface::FeatureNavigatorSurface(QWidget* parent, const SurfaceRole role)
        : QWidget(parent)
        , m_role(role)
    {
        // 不自动铺底、不声明不透明：圆角外与透明模式都要露出下面的真实像素。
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

    void FeatureNavigatorSurface::paintEvent(QPaintEvent* event)
    {
        Q_UNUSED(event);

        // 取主工作区固定层级的内容层颜色，与表格、文本数据面同一层。
        const MainSurfaceColors surfaces = MainWindowSurfaceColors();
        QColor fill = surfaces.content;
        const bool overlay = m_role == SurfaceRole::Overlay;
        if (!overlay && UsesTransparentMainSurface(this))
        {
            // 背景图/透明窗口：与数据面相同的可调透明度，底图继续透出。
            fill.setAlpha(MainDataSurfaceAlpha());
        }
        else
        {
            fill.setAlpha(255);
        }

        // 浮层描 1px 细边，压在页面内容上也能看清边界；固定列不描边。
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        const QRectF bounds = overlay ? QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5) : QRectF(rect());
        QPainterPath path;
        path.addRoundedRect(bounds, kSurfaceRadius, kSurfaceRadius);
        painter.fillPath(path, fill);
        if (overlay)
        {
            QColor border = surfaces.border;
            border.setAlpha(255);
            painter.setPen(QPen(border, 1.0));
            painter.drawPath(path);
        }
    }
}
