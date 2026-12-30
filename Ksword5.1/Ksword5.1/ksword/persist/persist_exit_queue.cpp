#include "persist_exit_queue.h"

// ============================================================
// ksword/persist/persist_exit_queue.cpp
// 命名空间：ks::persist
// 作用：
// - ExitQueue：进程内“退出时删除”队列，只在内存里保存，崩溃或强制结束时自然丢弃；
// - ExitDeletionGuard：main() 栈上的 RAII 守卫，析构时（window、app 都已析构）执行队列；
// - 守卫只用 OutputDebugStringW 写一行汇总，不写日志文件、不写注册表，不新增任何痕迹。
// ============================================================

#include "persist_locate.h"
#include "persist_remove.h"
#include "../../TaskbarCompanion/AutostartComSupport.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace
{
    // kExitDeletionBudgetMs 用途：退出阶段删除的总时长上限（毫秒）；远低于重启接力的等待时间。
    constexpr std::uint64_t kExitDeletionBudgetMs = 10000;

    // ExitSummary：退出守卫一次执行的汇总计数，只用于调试输出。
    struct ExitSummary
    {
        std::uint32_t removed = 0;  // removed：全部子项已删除的目标数。
        std::uint32_t partly = 0;   // partly：部分删除的目标数。
        std::uint32_t skipped = 0;  // skipped：复核不通过或当前不能处理的目标数。
        std::uint32_t failed = 0;   // failed：尝试删除但全部失败的目标数。
        std::uint32_t recycled = 0; // recycled：移到回收站的子项总数。
    };

    // SummarizeOutcomes 作用：把删除回执归并成四类计数。
    // 调用方式：ExitSummary summary = SummarizeOutcomes(outcomes);
    // 传入：outcomes 为 Remove 的回执。传出：汇总计数。
    ExitSummary SummarizeOutcomes(const std::vector<ks::persist::RemoveOutcome>& outcomes)
    {
        // summary：逐条累计的结果。
        ExitSummary summary;
        for (const ks::persist::RemoveOutcome& outcome : outcomes)
        {
            // 按删除结论分类计数，回收站子项数单独累加。
            switch (outcome.status)
            {
            case ks::persist::RemoveStatus::Removed:
                ++summary.removed;
                break;
            case ks::persist::RemoveStatus::PartlyRemoved:
                ++summary.partly;
                break;
            case ks::persist::RemoveStatus::Skipped:
                ++summary.skipped;
                break;
            case ks::persist::RemoveStatus::Failed:
                ++summary.failed;
                break;
            default:
                ++summary.failed;
                break;
            }
            summary.recycled += outcome.recycledItems;
        }
        return summary;
    }

    // WriteExitDebugLine 作用：把汇总写成一行调试输出（调试器可见，不落盘）。
    // 调用方式：WriteExitDebugLine(summary, targetCount);
    // 传入：summary 为汇总计数；targetCount 为本次取出的目标数。传出：无。
    void WriteExitDebugLine(const ExitSummary& summary, std::size_t targetCount)
    {
        // line：调试输出文本；每段都带分号，文案抽取不会把它当作界面文字。
        std::wstring line = L"[ksword-persist] exit deletion; targets=";
        line += std::to_wstring(targetCount);
        line += L"; removed=";
        line += std::to_wstring(summary.removed);
        line += L"; partly=";
        line += std::to_wstring(summary.partly);
        line += L"; skipped=";
        line += std::to_wstring(summary.skipped);
        line += L"; failed=";
        line += std::to_wstring(summary.failed);
        line += L"; recycled=";
        line += std::to_wstring(summary.recycled);
        line += L"\n";
        ::OutputDebugStringW(line.c_str());
    }
}

namespace ks::persist
{
    // instance 作用：返回进程内唯一队列（函数内静态对象，首次调用时构造，线程安全）。
    // 调用方式：ExitQueue::instance().add(target); 传出：单例引用。
    ExitQueue& ExitQueue::instance()
    {
        // queue：进程内唯一实例，进程结束时随静态对象一起析构。
        static ExitQueue queue;
        return queue;
    }

    // add 作用：登记一个目标；同一行身份已存在时原位替换（保持登记顺序）。
    // 调用方式：界面在 UI 线程确认后调用。传入：target 为删除目标。传出：新登记返回 true，替换返回 false。
    bool ExitQueue::add(const RemoveTarget& target)
    {
        // key：新目标的行身份，用于查重。
        const std::wstring key = MakeRowKey(target.entryId, target.instanceKey);
        std::lock_guard<std::mutex> lock(m_mutex);

        // 已登记同一行时用新目标替换（子项可能随重新检查而变化）。
        for (RemoveTarget& existing : m_targets)
        {
            if (MakeRowKey(existing.entryId, existing.instanceKey) == key)
            {
                existing = target;
                return false;
            }
        }
        m_targets.push_back(target);
        return true;
    }

    // remove 作用：取消一个行身份的登记。
    // 调用方式：界面“取消退出时删除”或删除成功后调用。传入：rowKey 为 MakeRowKey 结果。传出：确有登记并移除返回 true。
    bool ExitQueue::remove(const std::wstring& rowKey)
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // position：第一个行身份相同的目标；同一身份最多登记一次。
        const auto position = std::find_if(m_targets.begin(), m_targets.end(),
            [&rowKey](const RemoveTarget& existing)
            {
                return MakeRowKey(existing.entryId, existing.instanceKey) == rowKey;
            });
        if (position == m_targets.end())
        {
            return false;
        }
        m_targets.erase(position);
        return true;
    }

    // contains 作用：判断行身份是否已登记。
    // 调用方式：界面刷新按钮文字时调用。传入：rowKey 为行身份。传出：已登记返回 true。
    bool ExitQueue::contains(const std::wstring& rowKey) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const RemoveTarget& existing : m_targets)
        {
            if (MakeRowKey(existing.entryId, existing.instanceKey) == rowKey)
            {
                return true;
            }
        }
        return false;
    }

    // snapshot 作用：返回当前全部目标的副本（登记顺序）。
    // 调用方式：任意线程可调用。传出：目标副本，调用方修改不影响队列。
    std::vector<RemoveTarget> ExitQueue::snapshot() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_targets;
    }

    // keys 作用：返回当前全部行身份（登记顺序）。
    // 调用方式：界面在 UI 线程取值后按值放进 ScanRequest::exitQueueKeys。传出：行身份列表。
    std::vector<std::wstring> ExitQueue::keys() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // result：按登记顺序生成的行身份。
        std::vector<std::wstring> result;
        result.reserve(m_targets.size());
        for (const RemoveTarget& existing : m_targets)
        {
            result.push_back(MakeRowKey(existing.entryId, existing.instanceKey));
        }
        return result;
    }

    // takeAll 作用：取出并清空全部目标。
    // 调用方式：只由退出守卫调用。传出：取出的目标（登记顺序）。
    std::vector<RemoveTarget> ExitQueue::takeAll()
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // taken：交换出来的目标；队列随之变空。
        std::vector<RemoveTarget> taken;
        taken.swap(m_targets);
        return taken;
    }

    // size 作用：返回已登记数量。
    // 调用方式：摘要行“退出时删除 %1 项”与退出守卫调用。传出：目标数。
    std::size_t ExitQueue::size() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_targets.size();
    }

    // 构造函数作用：只记录是否启用；救援实例传 false，析构时不执行任何删除。
    // 调用方式：main.cpp 在 KswordApplication 构造前一行构造。传入：enabled 为是否执行队列。
    ExitDeletionGuard::ExitDeletionGuard(bool enabled)
        : m_enabled(enabled)
    {
    }

    // 析构函数作用：执行退出时删除。
    // 流程：未启用或队列为空直接返回 → 取出全部目标 → 准备删除环境（10 秒上限、退出阶段）
    //       → 自备 COM STA → Remove → 一行调试输出。整个过程吞掉异常，析构从不抛出。
    ExitDeletionGuard::~ExitDeletionGuard()
    {
        // 救援实例借用主实例的布局与驱动，不执行退出时删除。
        if (!m_enabled)
        {
            return;
        }

        try
        {
            // 队列为空时什么都不做（绝大多数退出走这里）。
            ExitQueue& queue = ExitQueue::instance();
            if (queue.size() == 0)
            {
                return;
            }

            // targets：本次要处理的全部目标；取出后队列为空。
            const std::vector<RemoveTarget> targets = queue.takeAll();
            if (targets.empty())
            {
                return;
            }

            // options：退出阶段的删除环境；没有窗口可做 Shell 警告框的父窗口。
            RemoveOptions options;
            options.owner = nullptr;
            options.exeDir = ModuleDirectory();
            options.elevated = IsProcessElevatedNative();
            options.exitPhase = true;
            options.selfPid = static_cast<std::uint32_t>(::GetCurrentProcessId());
            options.deadlineTick = ::GetTickCount64() + kExitDeletionBudgetMs;

            // apartment：本线程的 COM 单线程套间；线程已有其它套间时沿用且不反初始化。
            const ks::autostart::com_support::ScopedComApartment apartment;

            // outcomes：逐个目标的回执，只用于汇总输出。
            const std::vector<RemoveOutcome> outcomes = Remove(targets, options);
            WriteExitDebugLine(SummarizeOutcomes(outcomes), targets.size());
        }
        catch (...)
        {
            // 析构不能抛出：出错时放弃剩余项，只留一行调试输出。
            ::OutputDebugStringW(L"[ksword-persist] exit deletion; aborted by exception\n");
        }
    }
}
