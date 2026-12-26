#pragma once

// ============================================================
// VerdictSummaryCard.h
// 作用：
// 1) 首页体检的分类卡片：标题、带判定色的一句结论、一行补充说明；
// 2) 整张卡片可点击（鼠标或 Enter/空格），点击后由页面决定跳转去向；
// 3) 面板底色走共享 StylePrimaryContentPanel，结论颜色走全局语义状态色，
//    卡片本身不持有颜色样式，深浅主题自动跟随。
// ============================================================

#include "VerdictPresentation.h"

#include <QFrame>
#include <QString>

class QLabel;

namespace ks::ui
{
    class VerdictSummaryCard final : public QFrame
    {
        Q_OBJECT

    public:
        explicit VerdictSummaryCard(QWidget* parent = nullptr);

        // setTitle 作用：设置卡片标题（已翻译），如“进程”“启动项”。
        void setTitle(const QString& title);

        // setContent 作用：设置判定等级、结论句与补充说明（均已翻译）。
        // 入参 level：决定结论文字的语义色；headline：结论句；detail：补充说明，可为空。
        void setContent(VerdictLevel level, const QString& headline, const QString& detail);

        // setActionable 作用：设置卡片是否可点击；不可点击时不显示手型光标、不发 activated。
        void setActionable(bool actionable);

        // level 作用：返回当前判定等级，供页面汇总与测试读取。
        VerdictLevel level() const;

        QSize sizeHint() const override;
        QSize minimumSizeHint() const override;

    signals:
        // activated 作用：用户点击卡片或在卡片上按 Enter/空格时发出。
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
        QLabel* m_titleLabel = nullptr;     // m_titleLabel：卡片标题。
        QLabel* m_chevronLabel = nullptr;   // m_chevronLabel：右上角“›”，提示可以点进去。
        QLabel* m_headlineLabel = nullptr;  // m_headlineLabel：带判定色的结论句。
        QLabel* m_detailLabel = nullptr;    // m_detailLabel：补充说明（总数、覆盖范围、原因）。
        VerdictLevel m_level = VerdictLevel::NotChecked; // m_level：当前判定等级。
        bool m_actionable = true;           // m_actionable：是否可点击。
        bool m_hovered = false;             // m_hovered：鼠标悬停，绘制细边提示。
        bool m_keyboardFocus = false;       // m_keyboardFocus：键盘导航获得焦点时才画焦点框。
    };
}
