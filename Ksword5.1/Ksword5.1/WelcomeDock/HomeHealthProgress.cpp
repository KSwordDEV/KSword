#include "HomeHealthProgress.h"

#include "../UI/AsyncUiDispatcher.h"

#include <utility>

namespace ks::home
{
    HealthProgressRelay::HealthProgressRelay(std::shared_ptr<ks::ui::AsyncUiDispatcher> dispatcher,
        std::function<void()> progressReady, FinishedHandler finished)
        : m_dispatcher(std::move(dispatcher))
        , m_progressReady(std::move(progressReady))
        , m_finished(std::move(finished))
    {
        // 每个类别的进度槽预先写好类别值，takeProgress 返回时无需再补。
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            m_latest[static_cast<std::size_t>(index)].category = static_cast<HealthCategory>(index);
        }
    }

    HealthCheckSink HealthProgressRelay::makeSink(const std::shared_ptr<HealthProgressRelay>& relay)
    {
        // 两个回调都只捕获中转对象的共享指针；中转对象为空时返回空回调集合。
        HealthCheckSink sink;
        if (!relay)
        {
            return sink;
        }
        sink.progress = [relay](const HealthCategoryProgress& progress)
        {
            relay->publishProgress(progress);
        };
        sink.categoryFinished = [relay](const HealthCategoryResult& result, const QVector<HealthFinding>& findings)
        {
            relay->publishFinished(result, findings);
        };
        return sink;
    }

    std::vector<HealthCategoryProgress> HealthProgressRelay::takeProgress()
    {
        // 取走全部有变化的类别并清除排队标记，后台下一次报告会重新排队通知。
        std::vector<HealthCategoryProgress> batch;
        std::lock_guard<std::mutex> lock(m_mutex);
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            if (!m_dirty[static_cast<std::size_t>(index)])
            {
                continue;
            }
            batch.push_back(m_latest[static_cast<std::size_t>(index)]);
            m_dirty[static_cast<std::size_t>(index)] = false;
        }
        m_notifyPending = false;
        return batch;
    }

    void HealthProgressRelay::publishProgress(const HealthCategoryProgress& progress)
    {
        // 类别越界的进度直接丢弃，避免写坏数组。
        const int index = CategoryIndex(progress.category);
        if (index < 0 || index >= kHealthCategoryCount || !m_dispatcher)
        {
            return;
        }

        // 写入最新值；已有排队中的通知时不再排队，界面取值时自然拿到最新进度（合并节流）。
        bool needNotify = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_latest[static_cast<std::size_t>(index)] = progress;
            m_dirty[static_cast<std::size_t>(index)] = true;
            if (!m_notifyPending)
            {
                m_notifyPending = true;
                needNotify = true;
            }
        }
        if (!needNotify)
        {
            return;
        }

        // 排队一个界面通知；门禁关闭或 Qt 丢弃时由取消回调清除排队标记。
        const std::shared_ptr<HealthProgressRelay> self = shared_from_this();
        m_dispatcher->post(
            [self]()
            {
                if (self->m_progressReady)
                {
                    self->m_progressReady();
                }
            },
            [self]()
            {
                self->resetNotifyPending();
            });
    }

    void HealthProgressRelay::publishFinished(const HealthCategoryResult& result, const QVector<HealthFinding>& findings)
    {
        // 结果与发现按值复制进投递函数；界面回调负责按运行票据决定是否采用。
        if (!m_dispatcher)
        {
            return;
        }
        const std::shared_ptr<HealthProgressRelay> self = shared_from_this();
        m_dispatcher->post([self, result, findings]()
        {
            if (self->m_finished)
            {
                self->m_finished(result, findings);
            }
        });
    }

    void HealthProgressRelay::resetNotifyPending()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_notifyPending = false;
    }
}
