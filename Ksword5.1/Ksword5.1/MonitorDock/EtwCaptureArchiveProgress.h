#pragma once

// ============================================================
// EtwCaptureArchiveProgress.h
// 作用：
// 1) 为 ETW 全量归档的两个后台任务（后置筛选重建、TSV 导出）提供页面内细进度行；
// 2) 每次任务分配一个运行编号，迟到的进度或结束通知若不属于当前任务则直接丢弃；
// 3) 工作线程只调用 postProgress / postFinish，更新排队到 UI 线程执行，工作线程从不触碰控件；
// 4) EtwProgressThrottle 在工作线程侧把进度投递限制在约 100ms 一次。
//
// 调用方式（UI 线程）：
//   auto* strip = new ks::ui::InlineProgressStrip(page);
//   layout->addWidget(strip);
//   auto* progress = new ks::monitor::EtwCaptureArchiveProgress(strip);
//   const std::uint64_t runId = progress->beginRun(QStringLiteral("正在导出 ETW 事件"), cancelHandler);
// 工作线程：
//   ks::monitor::EtwProgressThrottle throttle;
//   if (throttle.shouldReport()) EtwCaptureArchiveProgress::postProgress(target, runId, done, total);
//   ……任何退出路径……
//   EtwCaptureArchiveProgress::postFinish(target, runId);
// ============================================================

#include <QElapsedTimer>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QtGlobal>

#include <cstdint>
#include <functional>

namespace ks::ui
{
    class InlineProgressStrip;
}

namespace ks::monitor
{
    // EtwCaptureArchiveProgress：一条进度行 + 当前运行编号；对象挂在进度行下，随进度行一起销毁。
    class EtwCaptureArchiveProgress final : public QObject
    {
    public:
        // 构造函数：strip 为页面已布局的细进度行，同时作为本对象的父对象。
        explicit EtwCaptureArchiveProgress(ks::ui::InlineProgressStrip* strip);

        // strip：返回所属进度行（进度行已销毁时为空）。
        ks::ui::InlineProgressStrip* strip() const;

        // beginRun：UI 线程调用，开始一次新任务并接管进度行。
        // 输入：stageSource 阶段文字中文源文（进度行按当前语言显示）；
        //       cancelHandler 用户点击取消时在 UI 线程调用一次，为空表示不显示取消按钮。
        // 输出：本次任务的运行编号；之前任务的迟到更新都会被丢弃。
        std::uint64_t beginRun(const QString& stageSource, std::function<void()> cancelHandler);

        // applyProgress：UI 线程调用；runId 仍是当前任务时更新已完成量与总量（total <= 0 显示忙碌滑块）。
        void applyProgress(std::uint64_t runId, qint64 done, qint64 total);

        // finishRun：UI 线程调用；runId 仍是当前任务时收起进度行，可重复调用。
        void finishRun(std::uint64_t runId);

        // isCurrentRun：runId 是否仍是当前任务且进度行仍在运行。
        bool isCurrentRun(std::uint64_t runId) const;

        // postProgress：任意线程调用，把进度排队到 UI 线程；目标已销毁或任务已被取代时丢弃。
        static void postProgress(
            const QPointer<EtwCaptureArchiveProgress>& target,
            std::uint64_t runId,
            qint64 done,
            qint64 total);

        // postFinish：任意线程调用，把结束通知排队到 UI 线程；用于成功、失败、取消等全部退出路径。
        static void postFinish(const QPointer<EtwCaptureArchiveProgress>& target, std::uint64_t runId);

    private:
        QPointer<ks::ui::InlineProgressStrip> m_strip; // m_strip：所属细进度行。
        std::uint64_t m_currentRun = 0;                 // m_currentRun：当前任务运行编号，0 表示没有任务。
        std::uint64_t m_nextRun = 0;                    // m_nextRun：已分配过的最大运行编号。
    };

    // EtwProgressThrottle：工作线程侧的进度节流器，只在创建它的工作线程内使用。
    class EtwProgressThrottle
    {
    public:
        // 构造函数：开始计时；第一次 shouldReport 在约 100ms 后才返回 true。
        EtwProgressThrottle();

        // shouldReport：距上次返回 true 已满约 100ms 时返回 true 并重新计时，否则返回 false。
        bool shouldReport();

    private:
        QElapsedTimer m_timer;        // m_timer：单调计时器。
        qint64 m_lastReportMs = 0;    // m_lastReportMs：上次允许投递的时刻（毫秒）。
    };
}
