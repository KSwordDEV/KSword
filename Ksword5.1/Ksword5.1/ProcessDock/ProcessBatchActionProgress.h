#pragma once

// ============================================================
// ProcessBatchActionProgress.h
// 作用：
// 1) 进程列表页“批量进程动作”（多选后结束、挂起、恢复、设置优先级等）的页内进度：
//    一条共享 InlineProgressStrip，跨次运行复用，空闲时隐藏不占位；
// 2) 进度为“已完成目标数 / 目标总数”，每个目标完成或超时提示时各计一次；
// 3) 新一轮批量动作开始后，上一轮迟到的完成通知按轮次号丢弃，不会改写新一轮进度；
// 4) 全部目标结束后收起进度行，并写一条带成功/失败/超时计数的汇总日志。
//
// 调用方式（全部在 UI 线程）：
//   m_progress = new ProcessBatchActionProgress(page);           // page 销毁时一并销毁
//   layout->addWidget(m_progress->stripWidget());
//   const auto runId = m_progress->begin(actionTitle, targetCount);
//   // 后台线程回到 UI 线程后：
//   m_progress->reportTargetFinished(runId, actionOk, timedOut);
// ============================================================

#include <QObject>
#include <QString>

#include <cstddef>
#include <cstdint>

class QWidget;

namespace ks::ui
{
    class InlineProgressStrip;
}

class ProcessBatchActionProgress final : public QObject
{
public:
    // 构造函数作用：创建隐藏的进度行，父对象为承载页面。
    // 传入：host 为进度行所在页面（进程列表页）。
    explicit ProcessBatchActionProgress(QWidget* host);

    // stripWidget 作用：返回进度行控件，供页面加入布局。
    QWidget* stripWidget() const;

    // begin 作用：开始新一轮批量动作并显示进度（约 400ms 后出现，快速完成时不闪烁）。
    // 传入：actionTitle 为动作标题（中文源文或已翻译文字）；targetCount 为目标数量。
    // 传出：本轮轮次号，完成通知需原样带回；targetCount 为 0 时不显示进度并返回 0。
    std::uint64_t begin(const QString& actionTitle, std::size_t targetCount);

    // reportTargetFinished 作用：登记一个目标已结束（完成或已提示超时）。
    // 传入：runId 为 begin 返回的轮次号（旧轮次直接忽略）；actionOk 为是否成功；
    //      timedOut 为是否因超时提示而计入。
    void reportTargetFinished(std::uint64_t runId, bool actionOk, bool timedOut);

private:
    // finishRun 作用：本轮全部目标结束后收起进度行并写汇总日志。
    void finishRun();

    ks::ui::InlineProgressStrip* m_strip = nullptr; // m_strip：页内进度行（归 host 所有）。
    QString m_actionTitle;          // m_actionTitle：本轮动作标题，用于汇总日志。
    std::uint64_t m_runId = 0;      // m_runId：当前轮次号，0 表示没有进行中的批量动作。
    std::uint64_t m_nextRunId = 1;  // m_nextRunId：下一轮使用的轮次号。
    std::size_t m_total = 0;        // m_total：本轮目标总数。
    std::size_t m_done = 0;         // m_done：本轮已结束的目标数。
    std::size_t m_succeeded = 0;    // m_succeeded：本轮成功的目标数。
    std::size_t m_failed = 0;       // m_failed：本轮失败的目标数（不含超时）。
    std::size_t m_timedOut = 0;     // m_timedOut：本轮超时提示的目标数。
};
