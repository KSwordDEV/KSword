#pragma once

// ============================================================
// ksword/persist/persist_exit_queue.h
// 命名空间：ks::persist
// 作用：
// - ExitQueue：进程内“退出时删除”队列，只在内存里，从不落盘；
// - ExitDeletionGuard：main() 里早于 KswordApplication 构造的 RAII 守卫，
//   在 window、app 都析构之后执行队列，晚于 KSword 的最后一次写入。
// 实现：persist_exit_queue.cpp。
// ============================================================

#include "persist_types.h"

#include <cstddef>
#include <mutex>
#include <string>
#include <vector>

namespace ks::persist
{
    // ExitQueue：退出时删除队列（进程内单例，线程安全）。
    // 调用方式：界面在 UI 线程调用 ExitQueue::instance().add(target) / remove(key)；
    //           检查前取 keys() 放进 ScanRequest::exitQueueKeys；退出守卫调用 takeAll()。
    class ExitQueue final
    {
    public:
        // instance 作用：返回进程内唯一队列。传出：单例引用。
        static ExitQueue& instance();

        // add 作用：登记一个目标；同一行身份（MakeRowKey）已存在时用新目标替换。
        // 传入：target 为删除目标。传出：新登记返回 true，替换已有项返回 false。
        bool add(const RemoveTarget& target);

        // remove 作用：取消一个行身份的登记。
        // 传入：rowKey 为 MakeRowKey 结果。传出：确有登记并已移除返回 true。
        bool remove(const std::wstring& rowKey);

        // contains 作用：判断行身份是否已登记。
        bool contains(const std::wstring& rowKey) const;

        // snapshot 作用：返回当前全部目标的副本（登记顺序）。
        std::vector<RemoveTarget> snapshot() const;

        // keys 作用：返回当前全部行身份（登记顺序），供 ScanRequest::exitQueueKeys 使用。
        std::vector<std::wstring> keys() const;

        // takeAll 作用：取出并清空全部目标；只由退出守卫调用。
        std::vector<RemoveTarget> takeAll();

        // size 作用：返回已登记数量（摘要行“退出时删除 %1 项”）。
        std::size_t size() const;

        // 禁止复制与移动：单例。
        ExitQueue(const ExitQueue&) = delete;
        ExitQueue& operator=(const ExitQueue&) = delete;
        ExitQueue(ExitQueue&&) = delete;
        ExitQueue& operator=(ExitQueue&&) = delete;

    private:
        // 构造与析构只在 instance() 内部发生。
        ExitQueue() = default;
        ~ExitQueue() = default;

        mutable std::mutex m_mutex;           // m_mutex：保护 m_targets；const 查询也要加锁。
        std::vector<RemoveTarget> m_targets;  // m_targets：已登记目标，按登记顺序保存。
    };

    // ExitDeletionGuard：执行退出时删除的 RAII 守卫。
    // 调用方式：main.cpp 在 "KswordApplication app(argc, argv);" 之前一行构造：
    //   ks::persist::ExitDeletionGuard exitDeletionGuard(!rescueSession.active());
    // 析构流程：未启用或队列为空直接返回；还有别的主程序实例时跳过 Program::Main 条目；
    //           自备 COM STA；调用 Remove(exitPhase=true, owner=nullptr, 10 秒上限)；不写日志文件，只 OutputDebugStringW 一行汇总。
    class ExitDeletionGuard final
    {
    public:
        // 构造函数作用：记录是否启用；救援实例传 false。传入：enabled 为是否在析构时执行队列。
        explicit ExitDeletionGuard(bool enabled);

        // 析构函数作用：执行上面的析构流程；从不抛异常。
        ~ExitDeletionGuard();

        // 禁止复制与移动：守卫只在 main 栈上存在一份。
        ExitDeletionGuard(const ExitDeletionGuard&) = delete;
        ExitDeletionGuard& operator=(const ExitDeletionGuard&) = delete;
        ExitDeletionGuard(ExitDeletionGuard&&) = delete;
        ExitDeletionGuard& operator=(ExitDeletionGuard&&) = delete;

    private:
        bool m_enabled = false;  // m_enabled：析构时是否执行队列。
    };
}
