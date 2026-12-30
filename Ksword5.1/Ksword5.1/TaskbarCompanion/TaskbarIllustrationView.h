#pragma once

// TaskbarIllustrationView.h
// 作用：按原始宽高比绘制 qrc 中的 SVG 示意图，宽度随布局变化、不超过给定最大宽度，
// 高度由 heightForWidth 计算，窄窗时整图等比缩小而不是被裁切。

#include <QWidget>

class QSvgRenderer;

namespace ks::taskbar_companion
{
    class TaskbarIllustrationView final : public QWidget
    {
    public:
        // 构造函数：resourcePath 为 qrc 路径；maximumWidth 为最大绘制宽度（逻辑像素）。
        TaskbarIllustrationView(const QString& resourcePath, int maximumWidth, QWidget* parent = nullptr);

        // setResourcePath：切换显示的 SVG，保持当前最大宽度。
        void setResourcePath(const QString& resourcePath);

        // 布局查询：按 SVG 宽高比给出高度。
        bool hasHeightForWidth() const override;
        int heightForWidth(int width) const override;
        QSize sizeHint() const override;
        QSize minimumSizeHint() const override;

    protected:
        // paintEvent：在水平居中的等比矩形内绘制 SVG。
        void paintEvent(QPaintEvent* event) override;

    private:
        // aspectRatio：SVG 高宽比，读取失败时返回 0.5。
        double aspectRatio() const;

        QSvgRenderer* m_renderer = nullptr; // SVG 渲染器，随控件销毁。
        int m_maximumWidth = 0;             // 最大绘制宽度。
    };
}
