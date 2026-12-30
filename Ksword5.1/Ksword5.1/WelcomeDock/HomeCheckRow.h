#pragma once

// ============================================================
// HomeCheckRow.h
// 作用：首页体检精简列表的一行：“类别 | 结论 | 说明 | ›”。
// - 整行可点击（鼠标、Enter/空格），点击后由首页决定跳到哪个列表页；
// - 结论按判定着色（高危红、可疑橙、正常绿，其余正文色/次要色），不画徽章和卡片；
// - 行尾可挂一个页面自己的按钮（例如“加载驱动”），按钮点击不触发整行跳转；
// - 行与行之间画一条细分隔线，悬停时铺很淡的底色，键盘焦点画主题色细框；
// - 检查进行中可在结论后显示一条细进度条（原生 QProgressBar，由标准主题画成细轨道），
//   总量已知时按比例显示，只有阶段信息时按已完成阶段显示，都不知道时显示忙碌滑块。
// 调用方式：new HomeCheckRow(parent)，setTitle/setContent 填内容，连接 activated 信号；
//          检查中调用 setProgress，结束后调用 clearProgress。
// ============================================================

#include "../UI/VerdictPresentation.h"

#include <QFrame>
#include <QString>
#include <QtGlobal>

class QHBoxLayout;
class QLabel;
class QProgressBar;

namespace ks::home
{
    class HomeCheckRow final : public QFrame
    {
        Q_OBJECT

    public:
        explicit HomeCheckRow(QWidget* parent = nullptr);

        // setTitle 作用：设置左侧类别名（已翻译），如“进程签名”“启动项”。
        void setTitle(const QString& title);

        // setContent 作用：设置判定等级、结论与说明（均已翻译）。
        // 入参 level：决定结论颜色；headline：结论；detail：说明（范围、计数、原因），可为空。
        void setContent(ks::ui::VerdictLevel level, const QString& headline, const QString& detail);

        // setActionable 作用：是否可点击跳转；不可点击时不显示“›”、不发 activated。
        void setActionable(bool actionable);

        // addTrailingWidget 作用：在“›”前面挂一个页面自己的控件（通常是按钮），所有权交给本行。
        void addTrailingWidget(QWidget* widget);

        // setSeparatorVisible 作用：是否在本行底部画分隔线（列表最后一行通常不画）。
        void setSeparatorVisible(bool visible);

        // setProgress 作用：显示并更新结论后的细进度条。
        // 调用方式：检查进行中每次收到进度时调用；重复写入相同值不会触发重绘。
        // 入参 done/total：已完成量与总量（total <= 0 表示总量未知）；
        //      stageIndex/stageCount：正在执行的阶段（从 0 开始）与阶段总数，总量未知时按已完成阶段显示，-1 表示无。
        void setProgress(qint64 done, qint64 total, int stageIndex = -1, int stageCount = -1);

        // clearProgress 作用：隐藏细进度条（检查结束、取消或失败时调用）。
        void clearProgress();

    signals:
        // activated 作用：用户点击本行或在本行按 Enter/空格时发出。
        void activated();

    protected:
        void mouseReleaseEvent(QMouseEvent* event) override;
        void keyPressEvent(QKeyEvent* event) override;
        void focusInEvent(QFocusEvent* event) override;
        void focusOutEvent(QFocusEvent* event) override;
        void enterEvent(QEnterEvent* event) override;
        void leaveEvent(QEvent* event) override;
        void paintEvent(QPaintEvent* event) override;

    private:
        QHBoxLayout* m_layout = nullptr;    // m_layout：整行布局。
        QLabel* m_titleLabel = nullptr;     // m_titleLabel：类别名（固定最小宽度，各行对齐）。
        QLabel* m_headlineLabel = nullptr;  // m_headlineLabel：着色的结论。
        QProgressBar* m_progressBar = nullptr; // m_progressBar：检查中显示的细进度条，默认隐藏不占位。
        QLabel* m_detailLabel = nullptr;    // m_detailLabel：次要色说明。
        QLabel* m_chevronLabel = nullptr;   // m_chevronLabel：行尾“›”，提示可以点进去。
        bool m_actionable = true;           // m_actionable：是否可点击。
        bool m_hovered = false;             // m_hovered：鼠标悬停，铺淡底色。
        bool m_keyboardFocus = false;       // m_keyboardFocus：键盘导航获得焦点时才画焦点框。
        bool m_separatorVisible = true;     // m_separatorVisible：是否画底部分隔线。
    };
}
