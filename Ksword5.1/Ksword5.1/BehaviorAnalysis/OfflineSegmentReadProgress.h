#pragma once

#include <QtGlobal>

#include <functional>
#include <utility>

namespace ks::behavior_analysis
{
    // OfflineReadProgress：离线读取的进度回调。
    // - 参数 rowsRead：本次读取已经核验过的记录条数（各来源累计，含最近窗口以外的记录）；
    // - 调用线程：读取所在的工作线程，回调里不得访问 QObject，由调用方自行转交界面；
    // - 回调只用于显示，不能借它取消读取；取消仍只看读取函数的 CancelCheck。
    using OfflineReadProgress = std::function<void(quint64 rowsRead)>;

    // OfflineReadProgressCounter：把逐块累加的已读条数按步长节流后交给 OfflineReadProgress。
    // 调用方式：ReadOfflineSegment 在栈上创建一个实例，把指针传给各读取路径；
    //          各路径在每个已核验块的回调开头调用 add(本块条数)，读取结束前调用 flush()。
    // 只在单个工作线程内使用，没有加锁。
    class OfflineReadProgressCounter final
    {
    public:
        // 构造：callback 可为空，空时 add/flush 只计数不回调。
        explicit OfflineReadProgressCounter(OfflineReadProgress callback)
            : m_callback(std::move(callback))
        {
        }

        // add：累加本次新读的记录数；距上次回调超过步长时回调一次。
        // 入参 rows：本块记录条数，0 时不做任何事。
        void add(quint64 rows)
        {
            if (rows == 0)
            {
                return;
            }
            m_rows += rows;
            if (m_callback && m_rows - m_reported >= kReportStep)
            {
                m_reported = m_rows;
                m_callback(m_rows);
            }
        }

        // flush：把尚未回调的最终条数补报一次；条数没变时不回调。
        void flush()
        {
            if (m_callback && m_rows != m_reported)
            {
                m_reported = m_rows;
                m_callback(m_rows);
            }
        }

        // rows：返回目前累计的已读条数。
        quint64 rows() const noexcept
        {
            return m_rows;
        }

    private:
        static constexpr quint64 kReportStep = 512; // 每读 512 条回调一次，界面侧另有约 100ms 合并。
        OfflineReadProgress m_callback; // 调用方提供的进度回调，可为空。
        quint64 m_rows = 0; // 已累计的记录条数。
        quint64 m_reported = 0; // 最近一次回调时的条数。
    };
}
