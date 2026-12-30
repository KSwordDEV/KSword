#pragma once

// ============================================================
// TaskmgrHijackFeedback.h
// 作用：
// 1) 为设置页“用 Ksword 替代任务管理器 / 恢复系统任务管理器”两个按钮提供运行反馈：
//    脚本运行期间在按钮右侧显示进度行（忙碌滑块 + 用时），结束后显示成功或失败结果；
// 2) 进度行与结果标签在首次点击时插入按钮所在的工具行，跨多次操作复用；
// 3) 只负责界面反馈，脚本参数、提权检查与日志仍由 SettingsDock 原流程负责。
//
// 调用方式：
//   auto widgets = taskmgr_hijack_feedback::ensureWidgets(最后一个按钮);
//   taskmgr_hijack_feedback::beginRun(widgets, install);          // 启动脚本前
//   taskmgr_hijack_feedback::finishRun(widgets, install, ok, 退出码, 错误输出); // 进程结束后
//   taskmgr_hijack_feedback::abortRun(widgets);                   // 进程未能启动时
// ============================================================

#include <QString>

class QLabel;
class QPushButton;

namespace ks::ui
{
    class InlineProgressStrip;
}

namespace taskmgr_hijack_feedback
{
    // FeedbackWidgets 作用：一组反馈控件；任一指针为空时对应反馈自动跳过。
    struct FeedbackWidgets
    {
        ks::ui::InlineProgressStrip* strip = nullptr; // strip：脚本运行期间的进度行。
        QLabel* resultLabel = nullptr;                // resultLabel：脚本结束后的结果文字。
    };

    // ensureWidgets 作用：查找或创建紧跟在 anchorButton 之后的进度行与结果标签。
    // 调用方式：每次启动脚本前调用；首次调用时插入布局，之后直接返回已有控件。
    // 传入：anchorButton 为工具行中最后一个按钮，反馈控件插在它的右侧。
    // 传出：反馈控件；找不到按钮所在布局时返回空指针组合。
    FeedbackWidgets ensureWidgets(QPushButton* anchorButton);

    // beginRun 作用：隐藏上一次结果并开始显示本次运行进度。
    // 传入：widgets 为反馈控件；install 为 true 表示替代任务管理器，false 表示恢复系统任务管理器。
    void beginRun(const FeedbackWidgets& widgets, bool install);

    // finishRun 作用：结束进度并显示结果文字。
    // 传入：install 为动作种类；success 为脚本正常退出且退出码为 0；
    //      exitCode 为脚本退出码；errorOutput 为脚本错误输出（作为结果标签的悬停说明，可为空）。
    void finishRun(const FeedbackWidgets& widgets, bool install, bool success,
        int exitCode, const QString& errorOutput);

    // abortRun 作用：脚本未能启动时只收起进度行（失败原因由原有提示框说明）。
    void abortRun(const FeedbackWidgets& widgets);
}
