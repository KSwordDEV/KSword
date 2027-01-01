#pragma once

#include "OfflineSegmentReader.h"

namespace ks::behavior_analysis
{
    // OfflineRowVisitorScope：读侧内部使用，把可空的 OfflineRowVisitor 包成“段内暂存 → 整段提交或丢弃”的小状态机。
    // 调用方式：每个读取函数在栈上建一个实例，传入 ReadOfflineSegment 收到的 visitor（可为空）；
    //   - 暂存点（行已投影、已进入本段活动草稿之后）调用 stage(row)；
    //   - 整段核验通过、本段草稿并入快照之后调用 commit()；
    //   - 段核验失败、读取取消或提前退出之前调用 discard()。
    // 保证：
    //   - visitor 为空时，每个方法只做一次指针判断，不复制行、不分配内存，读取行为与不传完全一致；
    //   - discard 只在本段确有暂存时才转给观察者，同一段不会重复丢弃，也不会把空段当成失败段通知；
    //   - 析构时若仍有未提交的暂存（漏写的退出路径或异常展开），补一次 discard，避免下一来源的行混进本段。
    // 只在单个读取工作线程内使用，没有加锁；读侧不保存观察者指针，实例随读取函数返回而销毁。
    class OfflineRowVisitorScope final
    {
    public:
        // 构造：visitor 为 ReadOfflineSegment 的同名参数，可为空；实例只借用，不拥有。
        explicit OfflineRowVisitorScope(const OfflineRowVisitor* visitor) noexcept
            : m_visitor(visitor)
        {
        }

        // 析构：兜住漏掉的退出路径。观察者的 discard 若抛异常，这里吞掉，不让析构函数终止进程。
        ~OfflineRowVisitorScope()
        {
            try
            {
                discard();
            }
            catch (...)
            {
            }
        }

        OfflineRowVisitorScope(const OfflineRowVisitorScope&) = delete;
        OfflineRowVisitorScope& operator=(const OfflineRowVisitorScope&) = delete;

        // active：是否挂了观察者。暂存前需要额外判断的地方先查它，没有观察者时连判断都省掉。
        bool active() const noexcept
        {
            return m_visitor != nullptr;
        }

        // stage：把一条本段尚未核验的行交给观察者暂存。
        // 入参 row：读侧本段草稿行，只在本次调用期间有效。
        // 先记下“本段有暂存”再回调，回调中途抛异常时析构仍会补 discard。
        void stage(const SegmentRow& row)
        {
            if (m_visitor && m_visitor->stage)
            {
                m_pending = true;
                m_visitor->stage(row);
            }
        }

        // commit：本段整段核验通过，通知观察者提交本段暂存；之后开始新的一段。
        void commit()
        {
            if (m_visitor && m_visitor->commit)
            {
                m_visitor->commit();
            }
            m_pending = false;
        }

        // discard：本段失败、取消或提前退出，通知观察者丢弃本段暂存；本段没有暂存时不打扰观察者。
        void discard()
        {
            if (m_pending && m_visitor && m_visitor->discard)
            {
                m_visitor->discard();
            }
            m_pending = false;
        }

    private:
        const OfflineRowVisitor* m_visitor = nullptr; // ReadOfflineSegment 传入的观察者，可为空，只借用。
        bool m_pending = false; // 自上次 commit / discard 以来是否暂存过行，决定 discard 是否需要通知观察者。
    };
}
