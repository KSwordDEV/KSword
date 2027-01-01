#pragma once

// ============================================================
// BehaviorReportIoc.h
// 作用：报告的逐行聚合器（IOC、行为汇总、时间线候选、每个进程的事件数、命令行）。
// 用法：
//   ReportIocCollector collector(maxIocPerKind, maxTimelineItems);
//   const OfflineRowVisitor visitor = collector.visitor();        // 交给 ReadOfflineSegment
//   ... 读取结束后按需补充命中、落地文件、进程映像等 ...
//   collector.finish(data);                                        // 输出到 ReportData
// 约定：遵守读侧“段内暂存 → 整段核验通过才提交、失败丢弃”；只在读取工作线程内使用，不加锁。
// ============================================================

#include "BehaviorReportRowFacts.h"

#include <QString>
#include <QStringList>

#include <map>
#include <memory>

namespace ks::behavior_analysis::report
{
    class ReportIocCollector final
    {
    public:
        // 构造：maxPerKind 为每类 IOC 去重后的上限；maxTimeline 为时间线最终条数上限（0 按 1 处理）。
        ReportIocCollector(quint32 maxPerKind, quint32 maxTimeline);
        ~ReportIocCollector();
        ReportIocCollector(const ReportIocCollector&) = delete;
        ReportIocCollector& operator=(const ReportIocCollector&) = delete;

        // visitor：返回绑定到本对象的读取旁路观察者；本对象必须活到读取结束。
        OfflineRowVisitor visitor();
        // stage：暂存一条所属段尚未核验的记录。
        void stage(const SegmentRow& row);
        // commit：所属段核验通过，把暂存并入结果。
        void commit();
        // discard：所属段失败或取消，丢弃暂存。
        void discard();
        // resetCommitted：丢弃已经提交的全部内容（读取最终没有完整结束时使用），保留上限设置。
        void resetCommitted();
        // addCommittedRow：直接并入一条记录（旁路观察者没生效时，用快照里的行补）。
        void addCommittedRow(const SegmentRow& row);

        // addIoc：直接追加一项 IOC（落地文件、进程映像、哈希等读完后才知道的来源）。
        // 入参 filetime：首次时间（FILETIME），0 表示未知；detail 为附加信息，可空。
        void addIoc(ReportIocKind kind, const QString& value, const QString& operation, quint32 pid,
            bool weakPid, quint64 filetime, const QString& detail = {});
        // markTimelineHit：把一条命中记录加入时间线（已有同一坐标的条目时只补规则标记）。
        void markTimelineHit(const ReportEventRef& event, const QString& ruleId, int severity);

        // committedRows：已提交的记录数合计。
        quint64 committedRows() const;
        // committedLaneRows：各通道已提交的记录数。
        const std::map<Ksword::BehaviorAnalysis::ProjectEvidenceLane, quint64>& committedLaneRows() const;
        // discardedRows：被丢弃的暂存记录数。
        quint64 discardedRows() const;
        // undecodedEtwRows：无法解码字段的 ETW 记录数（已提交部分）。
        quint64 undecodedEtwRows() const;
        // networkFlows：已提交的网络流记录数。
        quint64 networkFlows() const;
        // firstEventUtc / lastEventUtc：已提交记录里 FILETIME 时钟的最早与最晚时间，0 表示没有。
        quint64 firstEventUtc() const;
        quint64 lastEventUtc() const;
        // commandLineFor：新进程的命令行；进程实例优先，只有 PID 唯一时才采用未记录创建时间的命令行。
        QString commandLineFor(quint32 pid, quint64 creation, bool uniquePid) const;
        // eventsFor：进程实例的事件数；creation 精确匹配，另加同 PID 未知创建时间的记录（allowUnknown 为真时）。
        quint64 eventsFor(quint32 pid, quint64 creation, bool allowUnknown) const;

        // finish：排序、截断并输出 IOC、行为汇总与时间线到 data；调用后本对象不再使用。
        void finish(ReportData& data);

    private:
        struct Impl;
        std::unique_ptr<Impl> m_impl; // 暂存与聚合状态。
    };
}
