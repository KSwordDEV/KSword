#pragma once

// ============================================================
// ApplicationControlProgress.h
// 作用：
// 1) 应用控制页的进度显示辅助：刷新阶段、文件诊断阶段的中文源文与阶段数；
// 2) RefreshRunFlag：一次后台刷新的取消标记，由 UI 线程置位、后台线程在阶段之间读取；
// 3) ToolbarProgressPresenter：决定页面顶部进度行当前显示“配置写入”“策略编辑读写”还是“刷新阶段”，
//    同时进行时按 写入 > 策略编辑读写 > 刷新 的优先级显示，结束后无闪烁地切回下一项；
// 4) 本模块不访问业务数据，也不调用 PowerShell，只驱动共享 InlineProgressStrip。
//
// 调用方式：
//   m_toolbarProgress = std::make_unique<ToolbarProgressPresenter>(strip);
//   m_toolbarProgress->beginRefresh([this]() { requestRefreshCancel(); });
//   m_toolbarProgress->setRefreshStage(2);   // 后台投递的阶段序号
//   m_toolbarProgress->endRefresh();          // 刷新完成 / 取消 / 失败
// ============================================================

#include <QPointer>
#include <QString>

#include <atomic>
#include <functional>

namespace ks::ui { class InlineProgressStrip; }

namespace ks::misc::application_control
{
    // kRefreshStageCount：一次完整刷新的阶段数（策略文件、AppLocker、Defender、平台安全、事件日志）。
    constexpr int kRefreshStageCount = 5;

    // kFileDiagnosisStageCount：一次文件诊断的阶段数（签名、路径规则、哈希、AppLocker 测试）。
    constexpr int kFileDiagnosisStageCount = 4;

    // refreshStageSource：
    // - 作用：返回刷新阶段的中文源文（固定字面量，显示时由进度行翻译）；
    // - 传入：stageIndex 为 0..kRefreshStageCount-1，越界时返回第 0 阶段文字；
    // - 传出：阶段源文。
    QString refreshStageSource(int stageIndex);

    // fileDiagnosisStageSource：
    // - 作用：返回文件诊断阶段的中文源文；
    // - 传入：stageIndex 为 0..kFileDiagnosisStageCount-1，越界时返回第 0 阶段文字；
    // - 传出：阶段源文。
    QString fileDiagnosisStageSource(int stageIndex);

    // RefreshRunFlag：一次后台刷新共享的取消标记。
    // - UI 线程在用户点击取消或页面析构时置位；
    // - 后台线程只在两个阶段之间读取，正在运行的 PowerShell 不会被强行终止。
    struct RefreshRunFlag
    {
        std::atomic_bool cancelRequested{ false }; // cancelRequested：true 表示剩余阶段不再执行。
    };

    // ToolbarProgressPresenter：页面顶部进度行的显示决策。
    // - 只在 UI 线程调用；持有进度行的弱引用，进度行销毁后所有调用变为空操作；
    // - 配置写入不可取消，不显示取消按钮；刷新显示阶段序号并可取消。
    class ToolbarProgressPresenter final
    {
    public:
        // 构造函数：strip 为页面顶部的共享进度行（可为空，为空时本类不做任何显示）。
        explicit ToolbarProgressPresenter(ks::ui::InlineProgressStrip* strip);

        // beginRefresh：开始（或重新开始）一次刷新，阶段归零。
        // 传入：cancelHandler 为用户点击取消时调用的函数（UI 线程，最多一次）。
        void beginRefresh(std::function<void()> cancelHandler);
        // setRefreshStage：更新正在执行的刷新阶段；未处于刷新中时忽略。
        void setRefreshStage(int stageIndex);
        // markRefreshCanceling：用户已请求取消，阶段文字改为“正在取消”，取消按钮不再出现。
        void markRefreshCanceling();
        // endRefresh：刷新结束（完成、取消或丢弃），没有写入进行时隐藏进度行。
        void endRefresh();

        // beginMutation：开始一次配置写入；operationName 为操作名中文源文（如“新增 ASR 规则”）。
        void beginMutation(const QString& operationName);
        // endMutation：一次配置写入结束；若刷新仍在进行，进度行切回刷新阶段且不隐藏。
        void endMutation();

        // beginPolicyTask：开始一次策略编辑流程中的后台读写（读取本地策略、读取或保存策略文件）。
        // - 传入 stageSource：直接显示的阶段文字中文源文（如“正在读取 WDAC 策略文件”）；
        //   cancelHandler：可选的取消动作，非空时显示取消按钮（UI 线程，最多一次）；
        // - 同一时刻只有一个策略编辑流程，重复调用视为重新开始。
        void beginPolicyTask(const QString& stageSource, std::function<void()> cancelHandler = {});
        // endPolicyTask：策略编辑的后台读写结束（完成、取消或失败）；没有写入与刷新时隐藏进度行。
        void endPolicyTask();

        // setRefreshCancelToolTip：设置刷新取消按钮的说明（已翻译文字）；
        // 进入刷新显示时套用，策略读写阶段改用默认说明；语言切换时由页面重新传入。
        void setRefreshCancelToolTip(const QString& toolTip);

    private:
        // Mode：进度行当前展示的内容。
        enum class Mode
        {
            None,      // None：进度行隐藏。
            Refresh,   // Refresh：显示刷新阶段（可取消）。
            Task,      // Task：显示策略编辑的后台读写（按需可取消）。
            Mutation   // Mutation：显示配置写入（不可取消）。
        };

        // sync：按当前状态决定显示内容；模式变化时重新开始进度行，否则只更新文字与阶段。
        void sync();
        // refreshStageText：返回当前刷新阶段应显示的源文（取消中时为“正在取消”）。
        QString refreshStageText() const;

        QPointer<ks::ui::InlineProgressStrip> m_strip; // m_strip：页面顶部共享进度行（弱引用）。
        std::function<void()> m_refreshCancelHandler;  // m_refreshCancelHandler：刷新的取消动作。
        QString m_mutationName;                        // m_mutationName：最近一次写入的操作名中文源文。
        Mode m_mode = Mode::None;                      // m_mode：进度行当前展示的内容。
        int m_refreshStage = 0;                        // m_refreshStage：正在执行的刷新阶段序号。
        int m_mutationCount = 0;                       // m_mutationCount：仍在进行的配置写入数量。
        bool m_refreshActive = false;                  // m_refreshActive：是否有刷新正在进行。
        bool m_refreshCanceling = false;               // m_refreshCanceling：本次刷新是否已请求取消。
        QString m_refreshCancelToolTip;                // m_refreshCancelToolTip：刷新取消按钮的说明（已翻译），空表示默认说明。
        std::function<void()> m_taskCancelHandler;     // m_taskCancelHandler：策略读写的取消动作，空表示不可取消。
        QString m_taskStage;                           // m_taskStage：策略读写阶段文字的中文源文。
        bool m_taskActive = false;                     // m_taskActive：是否有策略编辑的后台读写正在进行。
    };
}
