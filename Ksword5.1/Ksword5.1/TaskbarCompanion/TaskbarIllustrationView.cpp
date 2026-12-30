#include "TaskbarIllustrationView.h"

#include <QPainter>
#include <QSizePolicy>
#include <QSvgRenderer>

namespace ks::taskbar_companion
{
    namespace
    {
        // 窄窗时示意图允许缩小到的最小宽度。
        constexpr int kMinimumIllustrationWidth = 160;
    }

    TaskbarIllustrationView::TaskbarIllustrationView(const QString& resourcePath, const int maximumWidth, QWidget* parent)
        : QWidget(parent)
        , m_renderer(new QSvgRenderer(resourcePath, this))
        , m_maximumWidth(qMax(kMinimumIllustrationWidth, maximumWidth))
    {
        // 横向可伸缩、纵向随宽度计算；整图只用于展示，不接收焦点。
        QSizePolicy policy(QSizePolicy::Preferred, QSizePolicy::Preferred);
        policy.setHeightForWidth(true);
        setSizePolicy(policy);
        setFocusPolicy(Qt::NoFocus);
        setAttribute(Qt::WA_TransparentForMouseEvents, false);
    }

    void TaskbarIllustrationView::setResourcePath(const QString& resourcePath)
    {
        // 换图后宽高比可能变化，通知布局重新计算高度。
        m_renderer->load(resourcePath);
        updateGeometry();
        update();
    }

    double TaskbarIllustrationView::aspectRatio() const
    {
        // 优先使用 viewBox，其次使用默认尺寸。
        const QRectF viewBox = m_renderer->viewBoxF();
        if (viewBox.width() > 0.0 && viewBox.height() > 0.0)
        {
            return viewBox.height() / viewBox.width();
        }
        const QSize defaultSize = m_renderer->defaultSize();
        if (defaultSize.width() > 0 && defaultSize.height() > 0)
        {
            return static_cast<double>(defaultSize.height()) / static_cast<double>(defaultSize.width());
        }
        return 0.5;
    }

    bool TaskbarIllustrationView::hasHeightForWidth() const
    {
        return true;
    }

    int TaskbarIllustrationView::heightForWidth(const int width) const
    {
        // 绘制宽度不超过最大宽度，高度按比例换算。
        const int drawWidth = qMin(width, m_maximumWidth);
        return qMax(1, qRound(static_cast<double>(drawWidth) * aspectRatio()));
    }

    QSize TaskbarIllustrationView::sizeHint() const
    {
        return QSize(m_maximumWidth, heightForWidth(m_maximumWidth));
    }

    QSize TaskbarIllustrationView::minimumSizeHint() const
    {
        const int minimumWidth = qMin(kMinimumIllustrationWidth, m_maximumWidth);
        return QSize(minimumWidth, heightForWidth(minimumWidth));
    }

    void TaskbarIllustrationView::paintEvent(QPaintEvent* event)
    {
        // 目标矩形：宽度取控件宽与最大宽度的较小者，水平居中，顶部对齐。
        Q_UNUSED(event);
        if (!m_renderer->isValid())
        {
            return;
        }
        // 控件比期望矮时按高度收窄，始终保持原始宽高比。
        const double ratio = aspectRatio();
        double drawWidth = static_cast<double>(qMin(width(), m_maximumWidth));
        if (drawWidth * ratio > static_cast<double>(height()))
        {
            drawWidth = static_cast<double>(height()) / ratio;
        }
        const double drawHeight = drawWidth * ratio;
        const QRectF target((static_cast<double>(width()) - drawWidth) / 2.0, 0.0, drawWidth, drawHeight);
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.setRenderHint(QPainter::SmoothPixmapTransform, true);
        m_renderer->render(&painter, target);
    }
}
