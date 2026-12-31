#pragma once

// LayoutModeTile.h
// 作用：介绍窗里的一个形态选项——示意图、单选按钮和一句说明合成一块，点哪里都算选中。
// 三种形态同时摆出来，不需要逐个切换才能看到样子；单选按钮保留方向键与读屏支持。

#include <QWidget>

class QEnterEvent;
class QEvent;
class QMouseEvent;
class QPaintEvent;
class QRadioButton;

namespace ks::taskbar_companion
{
    class TaskbarIllustrationView;

    class LayoutModeTile final : public QWidget
    {
    public:
        // 构造函数：resourcePath 为 qrc 示意图；title 为形态名称；caption 为一句说明；tileWidth 为固定宽度。
        LayoutModeTile(const QString& resourcePath, const QString& title, const QString& caption,
            int tileWidth, QWidget* parent = nullptr);

        // radioButton：返回内部单选按钮，由调用方加入互斥按钮组并监听选择。
        QRadioButton* radioButton() const;

        // 按固定宽度计算高度：默认估算按说明文字自己的首选宽度换行，字号调大后会少算一到两行。
        QSize sizeHint() const override;
        QSize minimumSizeHint() const override;

    protected:
        // 鼠标移入、移出时更新示意图外框。
        void enterEvent(QEnterEvent* event) override;
        void leaveEvent(QEvent* event) override;
        // 在图片或说明上按下并松开左键，等同于点单选按钮。
        void mousePressEvent(QMouseEvent* event) override;
        void mouseReleaseEvent(QMouseEvent* event) override;
        // 在示意图外侧绘制选中框或悬停框。
        void paintEvent(QPaintEvent* event) override;

    private:
        TaskbarIllustrationView* m_illustration = nullptr; // 形态示意图。
        QRadioButton* m_radioButton = nullptr;             // 形态名称与选中状态。
        bool m_hovered = false;                            // 鼠标是否在本块内。
        bool m_pressed = false;                            // 左键是否在本块内按下、尚未松开。
    };
}
