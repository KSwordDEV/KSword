#pragma once

// ============================================================
// InlineProgressStrip.h
// 作用：
// 1) 页面内共用的“细进度行”：阶段文字 + 细轨道进度条 + 右侧计数/用时 + 可选取消图标；
// 2) 进度条只保留原生 QProgressBar 对象，textVisible=false，由 StandardWidgetTheme 的
//    细轨道绘制接管；总量未知时 range(0,0) 显示忙碌滑块，不会停在 0%；
// 3) start() 后延迟约 400ms 才显示，短操作不闪烁；用时计时器只在可见时运行；
// 4) 控件自身不写样式表：阶段文字使用全局语义状态色（次级文字），按钮使用共享按钮主题。
//
// 调用方式：
//   auto* strip = new ks::ui::InlineProgressStrip(page);
//   layout->addWidget(strip);                         // 默认隐藏，不占位
//   strip->setCancelHandler([this]() { m_operation->cancel(); });
//   m_operation->setProgressCallback([strip](const ks::ui::AsyncProgress& p) { strip->setProgress(p); });
//   strip->start(已翻译阶段文字, 总量);                  // 提交后台任务时
//   strip->finish();                                   // apply / failure 回调里
// ============================================================

#include "AsyncOperation.h"

#include <QElapsedTimer>
#include <QString>
#include <QWidget>

#include <functional>

class QEvent;
class QHideEvent;
class QLabel;
class QProgressBar;
class QShowEvent;
class QTimer;
class QToolButton;

namespace ks::ui
{
    class InlineProgressStrip final : public QWidget
    {
        Q_OBJECT

    public:
        // ValueFormat 作用：总量已知时右侧数值的写法。
        enum class ValueFormat
        {
            Count,   // Count：写成“123/521”。
            Percent  // Percent：写成“45%”。
        };

        // 构造函数作用：创建阶段文字、进度条、数值与取消按钮，并默认隐藏整行。
        // 传入：parent 为所属页面。
        explicit InlineProgressStrip(QWidget* parent = nullptr);
        ~InlineProgressStrip() override;

        // start 作用：开始一次新操作并重置计数与用时。
        // 调用方式：提交后台任务时调用；已在运行时再次调用视为重新开始，已显示的行保持显示。
        // 传入：stageText 为已翻译或中文源文的阶段文字；total 为总量，<= 0 表示总量未知（忙碌滑块）。
        void start(const QString& stageText, qint64 total = 0);

        // setStage 作用：更新阶段文字；未处于运行状态时忽略，避免迟到更新重新打开进度行。
        // 传入：stageText 为已翻译或中文源文的阶段文字。
        void setStage(const QString& stageText);

        // setProgress 作用：更新已完成量与总量；未处于运行状态时忽略。
        // 传入：done 为已完成量；total 为总量，<= 0 切换为忙碌滑块。
        void setProgress(qint64 done, qint64 total);

        // setProgress（AsyncProgress 版本）作用：直接消费 AsyncOperation 投递的进度。
        // 调用方式：放在 setProgressCallback 的回调里；stageSource 在 UI 线程经 displayText 翻译。
        // 传入：progress 为控制器合并后的最新进度；总量未知但带阶段信息时按已完成阶段比例显示。
        void setProgress(const AsyncProgress& progress);

        // setCancelHandler 作用：设置取消动作；非空时显示取消图标按钮，空函数隐藏按钮。
        // 传入：handler 在用户点击取消时于 UI 线程调用一次，同一次操作内按钮随即禁用。
        void setCancelHandler(std::function<void()> handler);

        // setCancelToolTip 作用：替换取消按钮的悬停说明。
        // 传入：已翻译的一句话说明；空字符串恢复默认说明。
        void setCancelToolTip(const QString& toolTip);

        // setValueFormat 作用：选择总量已知时右侧数值写成计数还是百分比。
        void setValueFormat(ValueFormat format);

        // setUnknownTotalCountText 作用：总量未知时，用给定写法显示已完成量（例如“已读 %1 条”）。
        // 调用方式：页面构造时调用一次；默认空，总量未知时不显示计数，已有页面行为不变。
        // 传入：sourcePattern 为中文源文字面量，必须含一个 %1，显示时经 sourceText 翻译并填入本地化数字；
        //      已完成量为 0 时不显示，空字符串关闭。
        void setUnknownTotalCountText(const QString& sourcePattern);

        // setShowDelay 作用：调整 start() 到实际显示之间的延迟毫秒数，0 表示立即显示。
        void setShowDelay(int milliseconds);

        // finish 作用：结束本次操作，立即隐藏整行并停止全部计时器。
        // 调用方式：结果应用、失败或取消处理完成时调用；可以重复调用。
        void finish();

        // isActive 作用：返回是否处于 start() 与 finish() 之间（与是否已显示无关）。
        bool isActive() const;

        // elapsedMilliseconds 作用：返回本次操作从 start() 起经过的毫秒数；未运行（未开始或已 finish）时返回 0。
        qint64 elapsedMilliseconds() const;

    signals:
        // cancelRequested 作用：用户点击取消按钮时发出，与取消回调同时生效。
        void cancelRequested();

    protected:
        // showEvent 作用：可见后刷新用时文字并启动按秒刷新的计时器。
        void showEvent(QShowEvent* event) override;
        // hideEvent 作用：不可见时停止用时计时器，避免后台页面空转。
        void hideEvent(QHideEvent* event) override;
        // changeEvent 作用：语言切换时重新翻译阶段文字、用时单位与按钮说明。
        void changeEvent(QEvent* event) override;

    private:
        // revealAfterDelay 作用：延迟显示计时器到期后，仍在运行才真正显示整行。
        void revealAfterDelay();
        // scheduleElapsedTick 作用：按下一个整秒边界安排用时刷新，只在运行且可见时生效。
        void scheduleElapsedTick();
        // applyBarRange 作用：按总量或阶段信息切换确定进度与忙碌滑块。
        void applyBarRange();
        // refreshStageText 作用：重新翻译阶段文字并拼接阶段序号。
        void refreshStageText();
        // refreshValueText 作用：重新生成右侧计数与用时文字，宽度只增不减避免抖动。
        void refreshValueText();
        // refreshCancelButton 作用：同步取消按钮的显隐、可用状态与悬停说明。
        void refreshCancelButton();
        // handleCancelClicked 作用：处理取消按钮点击，禁用按钮后发信号并调用取消回调。
        void handleCancelClicked();

        QLabel* m_stageLabel = nullptr;         // m_stageLabel：阶段文字，自动换行，次级文字色。
        QProgressBar* m_bar = nullptr;          // m_bar：细轨道进度条，不显示内置文字。
        QLabel* m_valueLabel = nullptr;         // m_valueLabel：右对齐的计数/百分比与用时。
        QToolButton* m_cancelButton = nullptr;  // m_cancelButton：可选的取消图标按钮。
        QTimer* m_showTimer = nullptr;          // m_showTimer：start() 后的延迟显示计时器（单次）。
        QTimer* m_elapsedTimer = nullptr;       // m_elapsedTimer：按秒刷新用时的计时器（单次，逐次重排）。
        QElapsedTimer m_clock;                  // m_clock：本次操作从 start() 起的单调计时。
        std::function<void()> m_cancelHandler;  // m_cancelHandler：页面提供的取消动作。
        QString m_stageText;                    // m_stageText：调用方给出的阶段文字（已翻译或中文源文），显示前统一 displayText。
        QString m_cancelToolTip;                // m_cancelToolTip：自定义取消说明（已翻译）；空表示使用默认说明。
        QString m_unknownTotalCountText;        // m_unknownTotalCountText：总量未知时的计数写法源文（含 %1）；空表示不显示计数。
        qint64 m_done = 0;                      // m_done：已完成量。
        qint64 m_total = 0;                     // m_total：总量；0 表示未知。
        int m_stageIndex = -1;                  // m_stageIndex：当前阶段序号（从 0 开始），-1 表示没有阶段信息。
        int m_stageCount = -1;                  // m_stageCount：阶段总数，-1 表示没有阶段信息。
        int m_showDelayMs = 400;                // m_showDelayMs：延迟显示毫秒数。
        int m_valueMinimumWidth = 0;            // m_valueMinimumWidth：本次操作中数值标签出现过的最大宽度。
        ValueFormat m_valueFormat = ValueFormat::Count; // m_valueFormat：总量已知时的数值写法。
        bool m_active = false;                  // m_active：是否处于 start() 与 finish() 之间。
        bool m_cancelRequested = false;         // m_cancelRequested：本次操作是否已经点过取消。
    };
}
