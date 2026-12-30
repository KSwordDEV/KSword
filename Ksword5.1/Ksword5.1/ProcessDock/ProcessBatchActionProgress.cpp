#include "ProcessBatchActionProgress.h"

#include "../Framework.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/InlineProgressStrip.h"

#include <QWidget>

// ============================================================
// ProcessBatchActionProgress.cpp
// 作用：批量进程动作的页内进度行与汇总日志，详见头文件说明。
// ============================================================

ProcessBatchActionProgress::ProcessBatchActionProgress(QWidget* const host)
    : QObject(host)
{
    // 进度行默认隐藏，不占布局空间；批量动作的工作线程不检查取消标记，因此不提供取消按钮。
    m_strip = new ks::ui::InlineProgressStrip(host);
}

QWidget* ProcessBatchActionProgress::stripWidget() const
{
    return m_strip;
}

std::uint64_t ProcessBatchActionProgress::begin(const QString& actionTitle, const std::size_t targetCount)
{
    // 1) 新一轮取代旧一轮：旧轮次的迟到通知会因轮次号不符被忽略。
    if (targetCount == 0U || m_strip == nullptr)
    {
        return 0U;
    }
    m_runId = m_nextRunId;
    ++m_nextRunId;
    m_actionTitle = actionTitle;
    m_total = targetCount;
    m_done = 0U;
    m_succeeded = 0U;
    m_failed = 0U;
    m_timedOut = 0U;

    // 2) 阶段文字写出动作名称；总数已知，显示“已完成/总数”。
    const QString stageText = ks::i18n::sourceText(QStringLiteral("正在执行：%1"))
        .arg(ks::i18n::displayText(actionTitle));
    m_strip->start(stageText, static_cast<qint64>(targetCount));
    return m_runId;
}

void ProcessBatchActionProgress::reportTargetFinished(
    const std::uint64_t runId,
    const bool actionOk,
    const bool timedOut)
{
    // 1) 只接受当前轮次的通知；已结束或被新一轮取代的轮次直接忽略。
    if (runId == 0U || runId != m_runId || m_done >= m_total)
    {
        return;
    }

    // 2) 计数并刷新进度行。
    ++m_done;
    if (timedOut)
    {
        ++m_timedOut;
    }
    else if (actionOk)
    {
        ++m_succeeded;
    }
    else
    {
        ++m_failed;
    }
    if (m_strip != nullptr)
    {
        m_strip->setProgress(static_cast<qint64>(m_done), static_cast<qint64>(m_total));
    }

    // 3) 全部目标结束后收尾。
    if (m_done >= m_total)
    {
        finishRun();
    }
}

void ProcessBatchActionProgress::finishRun()
{
    // 收起进度行，并写一条汇总日志，便于在日志页核对整批结果。
    if (m_strip != nullptr)
    {
        m_strip->finish();
    }
    kLogEvent summaryEvent;
    info << summaryEvent
        << "[ProcessDock] 批量动作全部结束, title=" << m_actionTitle.toStdString()
        << ", total=" << m_total
        << ", succeeded=" << m_succeeded
        << ", failed=" << m_failed
        << ", timedOut=" << m_timedOut
        << eol;
    m_runId = 0U;
}
