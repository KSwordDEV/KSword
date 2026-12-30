#pragma once

// ============================================================
// HomeHealthProgress.h
// 作用：首页体检后台线程与界面线程之间的进度中转（HealthProgressRelay）。
// - 后台：多个检查线程并发调用 sink.progress / sink.categoryFinished；
//   进度按类别只保留最新值，同一时刻最多排队一个界面通知，不会塞满事件队列；
//   类别结束时按值复制结果与发现，立即排队交给界面。
// - 界面：收到“有新进度”通知后自行决定何时调用 takeProgress() 取走最新值
//   （首页面板用 100ms 定时器合并刷新）。
// 约束：中转对象只持有值与共享投递门禁（AsyncUiDispatcher），不持有任何界面对象；
//      界面回调由创建者提供，只在界面线程、投递门禁未关闭时执行。
// 调用方式：
//   auto relay = std::make_shared<HealthProgressRelay>(dispatcher, onProgressReady, onCategoryFinished);
//   HealthCheckSink sink = HealthProgressRelay::makeSink(relay);   // 交给后台 worker
//   ...界面线程：auto batch = relay->takeProgress();
// ============================================================

#include "HomeHealthChecks.h"

#include <array>
#include <functional>
#include <memory>
#include <mutex>
#include <vector>

namespace ks::ui
{
    class AsyncUiDispatcher;
}

namespace ks::home
{
    class HealthProgressRelay final : public std::enable_shared_from_this<HealthProgressRelay>
    {
    public:
        // FinishedHandler：类别结束时在界面线程调用，参数为该类别结果与发现。
        using FinishedHandler = std::function<void(const HealthCategoryResult&, const QVector<HealthFinding>&)>;

        // 构造函数作用：保存投递门禁与两个界面回调。
        // 入参 dispatcher：面板拥有的投递门禁（面板析构第一步 close）；
        //      progressReady：有新进度可取时在界面线程调用；finished：类别结束时在界面线程调用。
        HealthProgressRelay(std::shared_ptr<ks::ui::AsyncUiDispatcher> dispatcher,
            std::function<void()> progressReady, FinishedHandler finished);

        // makeSink 作用：生成交给后台 worker 的回调集合；回调只持有中转对象的共享指针（纯值）。
        // 入参 relay：中转对象；返回：可跨线程复制的 HealthCheckSink。
        static HealthCheckSink makeSink(const std::shared_ptr<HealthProgressRelay>& relay);

        // takeProgress 作用：界面线程取走自上次以来有变化的类别进度（每类只给最新值），
        //                  并允许后台再次排队“有新进度”通知。
        // 返回：有变化的类别进度列表，按类别顺序排列。
        std::vector<HealthCategoryProgress> takeProgress();

    private:
        // publishProgress 作用：后台线程写入一个类别的最新进度；没有排队中的通知时排队一个。
        void publishProgress(const HealthCategoryProgress& progress);

        // publishFinished 作用：后台线程交出一个类别的结果，按值复制后立即排队给界面。
        void publishFinished(const HealthCategoryResult& result, const QVector<HealthFinding>& findings);

        // resetNotifyPending 作用：排队的通知被丢弃（门禁关闭或 Qt 丢队列）时清除排队标记。
        void resetNotifyPending();

        std::shared_ptr<ks::ui::AsyncUiDispatcher> m_dispatcher; // m_dispatcher：界面投递门禁，面板析构时关闭。
        std::function<void()> m_progressReady;                   // m_progressReady：界面线程“有新进度”回调。
        FinishedHandler m_finished;                              // m_finished：界面线程“类别结束”回调。
        std::mutex m_mutex;                                      // m_mutex：保护下面三个成员。
        std::array<HealthCategoryProgress, kHealthCategoryCount> m_latest{}; // m_latest：每个类别的最新进度。
        std::array<bool, kHealthCategoryCount> m_dirty{};        // m_dirty：该类别自上次取走后是否有新进度。
        bool m_notifyPending = false;                            // m_notifyPending：是否已有排队中的“有新进度”通知。
    };
}
