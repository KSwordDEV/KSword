#include "EtwCaptureArchiveProgress.h"

// ============================================================
// EtwCaptureArchiveProgress.cpp
// 作用：实现 ETW 归档后台任务的页面内进度转发与节流。
// 线程约定：
// - beginRun / applyProgress / finishRun / isCurrentRun 只在 UI 线程调用；
// - postProgress / postFinish 可在任意线程调用，内部以 qApp 为上下文排队，
//   到达 UI 线程后再检查 QPointer，与 MonitorDock 既有后台回投方式一致。
// ============================================================

#include "../UI/InlineProgressStrip.h"

#include <QCoreApplication>
#include <QMetaObject>

#include <utility>

namespace
{
    // kProgressReportIntervalMs：工作线程两次进度投递之间的最短间隔（毫秒）。
    constexpr qint64 kProgressReportIntervalMs = 100;
}

namespace ks::monitor
{
    EtwCaptureArchiveProgress::EtwCaptureArchiveProgress(ks::ui::InlineProgressStrip* const strip)
        : QObject(strip)
        , m_strip(strip)
    {
    }

    ks::ui::InlineProgressStrip* EtwCaptureArchiveProgress::strip() const
    {
        return m_strip.data();
    }

    std::uint64_t EtwCaptureArchiveProgress::beginRun(
        const QString& stageSource,
        std::function<void()> cancelHandler)
    {
        // 1) 分配新的运行编号，之前任务的迟到更新从此全部作废。
        ++m_nextRun;
        const std::uint64_t runId = m_nextRun;
        m_currentRun = runId;
        if (m_strip == nullptr)
        {
            return runId;
        }

        // 2) 取消按钮：点击后先执行页面的取消动作，再收起本次进度行。
        if (cancelHandler)
        {
            const QPointer<EtwCaptureArchiveProgress> guard(this);
            m_strip->setCancelHandler([guard, runId, handler = std::move(cancelHandler)]()
            {
                handler();
                if (guard != nullptr)
                {
                    guard->finishRun(runId);
                }
            });
        }
        else
        {
            m_strip->setCancelHandler({});
        }

        // 3) 总量在工作线程封存分段后才知道，先以忙碌滑块开始；短任务因延迟显示不会闪烁。
        m_strip->start(stageSource, 0);
        return runId;
    }

    void EtwCaptureArchiveProgress::applyProgress(const std::uint64_t runId, const qint64 done, const qint64 total)
    {
        // 只接受当前任务的进度；已收起或已被取代的任务直接丢弃。
        if (!isCurrentRun(runId))
        {
            return;
        }
        m_strip->setProgress(done, total);
    }

    void EtwCaptureArchiveProgress::finishRun(const std::uint64_t runId)
    {
        // 只收起当前任务；旧任务的结束通知不能把新任务的进度行收掉。
        if (runId == 0 || runId != m_currentRun)
        {
            return;
        }
        m_currentRun = 0;
        if (m_strip != nullptr)
        {
            m_strip->finish();
        }
    }

    bool EtwCaptureArchiveProgress::isCurrentRun(const std::uint64_t runId) const
    {
        return runId != 0 && runId == m_currentRun && m_strip != nullptr && m_strip->isActive();
    }

    void EtwCaptureArchiveProgress::postProgress(
        const QPointer<EtwCaptureArchiveProgress>& target,
        const std::uint64_t runId,
        const qint64 done,
        const qint64 total)
    {
        // 工作线程不解引用 target，只把副本带到 UI 线程再检查。
        if (runId == 0 || QCoreApplication::instance() == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(QCoreApplication::instance(), [target, runId, done, total]()
        {
            if (target != nullptr)
            {
                target->applyProgress(runId, done, total);
            }
        }, Qt::QueuedConnection);
    }

    void EtwCaptureArchiveProgress::postFinish(
        const QPointer<EtwCaptureArchiveProgress>& target,
        const std::uint64_t runId)
    {
        // 与 postProgress 同一队列，保证结束通知排在本任务全部进度之后。
        if (runId == 0 || QCoreApplication::instance() == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(QCoreApplication::instance(), [target, runId]()
        {
            if (target != nullptr)
            {
                target->finishRun(runId);
            }
        }, Qt::QueuedConnection);
    }

    EtwProgressThrottle::EtwProgressThrottle()
    {
        m_timer.start();
    }

    bool EtwProgressThrottle::shouldReport()
    {
        // 按单调时钟判断间隔，满足后记下本次时刻。
        const qint64 nowMs = m_timer.elapsed();
        if (nowMs - m_lastReportMs < kProgressReportIntervalMs)
        {
            return false;
        }
        m_lastReportMs = nowMs;
        return true;
    }
}
