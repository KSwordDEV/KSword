#pragma once

// ============================================================
// BehaviorReportActivity.h
// 作用：活动图的分桶计数器（只统计有墙上时间的记录）。
// - 读取时不知道采样的起止时间，先按 100 毫秒细桶计数；细桶超过 4096 个时桶宽翻倍并合并，内存有上限；
// - finish 时把细桶合并成约 96 个显示桶，写入 ReportActivity。
// 线程：读取工作线程内使用，不加锁。
// ============================================================

#include "BehaviorReportModel.h"

#include <array>
#include <map>

namespace ks::behavior_analysis::report
{
    class ReportActivityCollector final
    {
    public:
        // add：计入一条记录。入参 wallUtc：FILETIME（0 时忽略）；category：活动图类别下标；notable：是否值得关注。
        void add(quint64 wallUtc, std::size_t category, bool notable);
        // addHit：计入一条规则命中（FILETIME 为 0 时忽略）。
        void addHit(quint64 wallUtc);
        // finish：合并为约 targetBuckets 个显示桶输出；没有数据时 out 保持空。
        void finish(ReportActivity& out, std::size_t targetBuckets = 96) const;

    private:
        // Bucket：一个细桶。
        struct Bucket
        {
            std::array<quint64, kReportActivityCategories> counts{}; // 各类别事件数。
            quint64 notable = 0; // 值得关注的事件数。
            quint64 hits = 0;    // 规则命中数。
        };

        // bucketFor：取 wallUtc 所在的细桶（必要时先把桶宽翻倍）。
        Bucket& bucketFor(quint64 wallUtc);
        // coarsen：桶宽翻倍并合并相邻细桶。
        void coarsen();

        quint64 m_width = 1000000;            // 细桶宽（100 纳秒单位），起始 100 毫秒。
        std::map<quint64, Bucket> m_buckets;  // 桶序号（wallUtc / m_width）→ 细桶。
    };
}
