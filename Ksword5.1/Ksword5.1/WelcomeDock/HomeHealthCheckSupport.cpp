#include "HomeHealthCheckSupport.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>
#include <atomic>
#include <exception>
#include <thread>
#include <vector>

namespace ks::home::detail
{
    void ReportCategoryProgress(const HealthCheckSink& sink, const HealthCategoryProgress& progress)
    {
        // 进度回调为空表示调用方不关心进度；回调异常不能打断检查本身。
        if (!sink.progress)
        {
            return;
        }
        try
        {
            sink.progress(progress);
        }
        catch (...)
        {
        }
    }

    void ReportSimpleProgress(const HealthCheckSink& sink, const HealthCategory category,
        const qint64 done, const qint64 total)
    {
        // 只带计数的进度：阶段字段保持“无”。
        HealthCategoryProgress progress;
        progress.category = category;
        progress.done = done;
        progress.total = total;
        ReportCategoryProgress(sink, progress);
    }

    void NotifyCategoryFinished(const HealthCheckSink& sink, const CategoryOutcome& outcome)
    {
        // 结束回调把结果按值复制给界面投递器；回调异常吞掉，最终报告仍由调用方合并。
        if (!sink.categoryFinished)
        {
            return;
        }
        try
        {
            sink.categoryFinished(outcome.result, outcome.findings);
        }
        catch (...)
        {
        }
    }

    void CountFindingLevel(HealthCategoryResult& result, const ks::ui::VerdictLevel level)
    {
        // 可疑与高危计入需要关注：与各列表页“需关注”标签用同一条规则。
        if (ks::ui::IsAttentionVerdict(level))
        {
            ++result.attention;
            return;
        }

        // 提示单独计数（如无签名进程、计划任务残留），不计入需要关注；其余等级不计数。
        if (level == ks::ui::VerdictLevel::Notice)
        {
            ++result.notice;
        }
    }

    int SignatureVerifierCount(const std::size_t workItems)
    {
        // 逻辑处理器数的一半，限制在 2~4：CryptSvc 会串行处理目录查找，线程再多也难再提速，
        // 反而会拖慢机械硬盘与前台响应。
        const unsigned int hardwareThreads = std::max(1u, std::thread::hardware_concurrency());
        const int byHardware = std::clamp(static_cast<int>(hardwareThreads / 2u), 2, 4);

        // 待校验数量更少时不多开线程；没有待校验项也至少返回 1，调用线程自己跑空循环即可。
        const std::size_t cappedItems = std::min<std::size_t>(workItems, static_cast<std::size_t>(byHardware));
        return std::max(1, static_cast<int>(cappedItems));
    }

    void RunBoundedParallel(const std::size_t count, const int workerCount,
        const std::function<bool()>& shouldStop, const std::function<void(std::size_t)>& body)
    {
        // nextIndex：下一个待领取的下标；所有线程共用一个原子计数，保证每个下标只处理一次。
        std::atomic<std::size_t> nextIndex{ 0 };

        // drain 作用：一个线程的领取循环；停止或领完即返回，单项异常不影响其它项。
        const auto drain = [&nextIndex, count, &shouldStop, &body]()
        {
            while (true)
            {
                if (shouldStop && shouldStop())
                {
                    return;
                }
                const std::size_t index = nextIndex.fetch_add(1);
                if (index >= count)
                {
                    return;
                }
                try
                {
                    body(index);
                }
                catch (...)
                {
                }
            }
        };

        // 额外线程数 = 上限 - 1（调用线程也参与领取）；线程创建失败时少开几个即可，不影响正确性。
        std::vector<std::thread> helpers;
        const int extraThreads = std::max(0, std::min(workerCount, static_cast<int>(count)) - 1);
        helpers.reserve(static_cast<std::size_t>(extraThreads));
        for (int index = 0; index < extraThreads; ++index)
        {
            try
            {
                helpers.emplace_back([&drain]()
                {
                    // 每个线程体都包一层 try/catch：异常逃出 std::thread 会直接结束整个进程。
                    try
                    {
                        const ScopedBelowNormalPriority priority;
                        drain();
                    }
                    catch (...)
                    {
                    }
                });
            }
            catch (...)
            {
                break;
            }
        }

        // 调用线程自己也领取；结束后逐个等待辅助线程退出，保证返回前所有 body 都已结束。
        drain();
        for (std::thread& helper : helpers)
        {
            if (helper.joinable())
            {
                helper.join();
            }
        }
    }

    ScopedBelowNormalPriority::ScopedBelowNormalPriority()
    {
        // 记录进入前的优先级；读取失败时只降级不恢复，避免写入无效值。
        const HANDLE thread = ::GetCurrentThread();
        m_previousPriority = ::GetThreadPriority(thread);
        m_restore = m_previousPriority != THREAD_PRIORITY_ERROR_RETURN;
        ::SetThreadPriority(thread, THREAD_PRIORITY_BELOW_NORMAL);
    }

    ScopedBelowNormalPriority::~ScopedBelowNormalPriority()
    {
        // 离开作用域恢复原优先级（线程池线程会被复用，不能把降级留给下一个任务）。
        if (m_restore)
        {
            ::SetThreadPriority(::GetCurrentThread(), m_previousPriority);
        }
    }

    QString ProcessObjectText(const QString& name, const std::uint32_t pid)
    {
        return QStringLiteral("%1 (PID %2)").arg(name).arg(pid);
    }
}
