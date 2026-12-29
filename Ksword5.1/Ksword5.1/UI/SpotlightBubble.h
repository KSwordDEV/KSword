#pragma once

// SpotlightBubble：聚光灯引导的说明气泡。
// - 由 SpotlightTour 创建并定位，是遮罩层的子控件（无独立 HWND）；
// - 自绘不透明主题表面（圆角 8、内边距 16），透明/背景图/毛玻璃模式下文字依然可读；
// - 包含标题、正文（不小于 14px）、“n / N”计数、跳过 / 上一步 / 下一步（末步为“完成”）；
// - 键盘：Esc 跳过，Enter 激活当前按钮（默认焦点在“下一步”），→ 下一步，← 上一步，
//   Tab / Shift+Tab 只在气泡按钮之间循环；
// - 气泡登记为无鼠标模式的键盘分区（顺序 35），F6/Alt 编号可以直接到达。

#include <QFrame>
#include <QPointer>
#include <QString>

class QEvent;
class QLabel;
class QPaintEvent;
class QPushButton;

namespace ks::ui
{
    // SpotlightBubbleState：一次渲染气泡所需的全部状态（文本均为已翻译的显示文本）。
    struct SpotlightBubbleState
    {
        QString title;            // 步骤标题，可为空（为空时隐藏标题行文字）。
        QString body;             // 步骤正文，纯文本，自动换行。
        int position = 1;         // 当前是第几步（从 1 开始）。
        int total = 1;            // 预计总步数（被跳过的步骤不计入）。
        bool canGoBack = false;   // 是否显示“上一步”。
        bool isLast = false;      // 是否为最后一步（“下一步”改为“完成”）。
        bool persistent = false;  // 结束后是否会记住进度（决定悬停提示是否说明“不再自动显示”）。
    };

    class SpotlightBubble final : public QFrame
    {
        Q_OBJECT

    public:
        // SpotlightBubble：
        // - 作用：构造气泡及其全部子控件，登记主题绑定与键盘分区；
        // - 调用：new SpotlightBubble(tourOverlay)；构造后保持隐藏，由引导决定何时显示；
        // - 传入 parent：父控件（SpotlightTour 遮罩层）。
        explicit SpotlightBubble(QWidget* parent);

        // present：
        // - 作用：按状态刷新标题、正文、计数和按钮文字/可见性；语言切换后再次调用即可重新翻译；
        // - 传入 state：渲染状态；无返回值。会退出“保存失败”提示状态。
        void present(const SpotlightBubbleState& state);

        // showSaveFailure：
        // - 作用：进入“进度保存失败”提示状态：显示一行状态，只保留“关闭”按钮；
        // - 传入 statusText：已翻译的状态文本；无返回值。
        void showSaveFailure(const QString& statusText);

        // heightForBubbleWidth：
        // - 作用：计算在给定宽度下完整显示内容所需的高度（含内边距）；
        // - 传入 width：气泡宽度（逻辑像素）；
        // - 传出：所需高度（逻辑像素）。
        int heightForBubbleWidth(int width) const;

        // focusPrimaryButton：
        // - 作用：把键盘焦点放到当前主按钮（“下一步/完成”，提示状态下为“关闭”）；
        // - 无参数、无返回值；按钮不可见时退回“跳过”。
        void focusPrimaryButton();

    signals:
        // skipRequested：用户点“跳过/关闭”或按 Esc。
        void skipRequested();
        // backRequested：用户点“上一步”或按 ←（仅在允许返回时发出）。
        void backRequested();
        // nextRequested：用户点“下一步/完成”、按 → 或在无按钮焦点时按 Enter。
        void nextRequested();

    protected:
        // paintEvent：按当前主题自绘不透明圆角表面和细边框。
        void paintEvent(QPaintEvent* event) override;
        // eventFilter：拦截按钮上的 Esc/←/→/Enter，保证快捷键不被全局快捷方式抢走。
        bool eventFilter(QObject* watched, QEvent* event) override;
        // focusNextPrevChild：Tab / Shift+Tab 只在气泡内可见按钮之间循环。
        bool focusNextPrevChild(bool next) override;

    private:
        // applyTheme：主题绑定回调，刷新局部 palette 与标签颜色。
        void applyTheme();
        // handleNavigationKey：统一处理导航按键；返回 true 表示已消费。
        bool handleNavigationKey(QObject* watched, int key, bool autoRepeat);

        QLabel* m_titleLabel = nullptr;        // 步骤标题（加粗）。
        QLabel* m_counterLabel = nullptr;      // “n / N” 计数（次级文字色）。
        QLabel* m_bodyLabel = nullptr;         // 步骤正文（自动换行，>=14px）。
        QLabel* m_statusLabel = nullptr;       // 保存失败等一行状态，平时隐藏。
        QPushButton* m_skipButton = nullptr;   // 跳过（提示状态下改为关闭），始终可见。
        QPushButton* m_backButton = nullptr;   // 上一步，首个可见步骤隐藏。
        QPushButton* m_nextButton = nullptr;   // 下一步 / 完成，强调色主动作。
        bool m_failureMode = false;            // 是否处于“保存失败”提示状态。
    };
}
