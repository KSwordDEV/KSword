#include "BehaviorReportActivity.h"

#include <algorithm>

// ============================================================
// BehaviorReportActivity.cpp
// 作用：活动图分桶计数器的实现。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    // kMaxFineBuckets：细桶个数上限，超过时桶宽翻倍。
    constexpr std::size_t kMaxFineBuckets = 4096;
}

ReportActivityCollector::Bucket& ReportActivityCollector::bucketFor(quint64 wallUtc)
{
    if (m_buckets.size() >= kMaxFineBuckets && !m_buckets.contains(wallUtc / m_width))
    {
        coarsen();
    }
    return m_buckets[wallUtc / m_width];
}

// 合并：新序号 = 旧序号 / 2，计数逐项相加。
void ReportActivityCollector::coarsen()
{
    std::map<quint64, Bucket> merged; // 合并后的细桶。
    for (const auto& [index, bucket] : m_buckets)
    {
        auto& target = merged[index / 2]; // 合并目标。
        for (std::size_t category = 0; category < kReportActivityCategories; ++category)
        {
            target.counts[category] += bucket.counts[category];
        }
        target.notable += bucket.notable;
        target.hits += bucket.hits;
    }
    m_buckets = std::move(merged);
    m_width *= 2;
}

void ReportActivityCollector::add(quint64 wallUtc, std::size_t category, bool notable)
{
    if (wallUtc == 0)
    {
        return;
    }
    auto& bucket = bucketFor(wallUtc); // 所在细桶。
    ++bucket.counts[(std::min)(category, kReportActivityCategories - 1)];
    if (notable)
    {
        ++bucket.notable;
    }
}

void ReportActivityCollector::addHit(quint64 wallUtc)
{
    if (wallUtc != 0)
    {
        ++bucketFor(wallUtc).hits;
    }
}

// 显示桶宽 = 细桶宽 × ceil(细桶跨度 / 目标桶数)；起点为最早细桶的起点。
void ReportActivityCollector::finish(ReportActivity& out, std::size_t targetBuckets) const
{
    out = ReportActivity();
    if (m_buckets.empty() || targetBuckets == 0)
    {
        return;
    }
    const quint64 first = m_buckets.begin()->first; // 最早细桶序号。
    const quint64 last = m_buckets.rbegin()->first; // 最晚细桶序号。
    const quint64 span = last - first + 1; // 细桶跨度。
    const quint64 factor = (span + targetBuckets - 1) / targetBuckets; // 每个显示桶合并的细桶数。
    const quint64 count = (span + factor - 1) / factor; // 显示桶个数。
    out.startUtc = first * m_width;
    out.bucket100ns = m_width * factor;
    out.counts.assign(static_cast<std::size_t>(count), {});
    out.notable.assign(static_cast<std::size_t>(count), 0);
    out.hits.assign(static_cast<std::size_t>(count), 0);
    for (const auto& [index, bucket] : m_buckets)
    {
        const auto slot = static_cast<std::size_t>((index - first) / factor); // 显示桶下标。
        for (std::size_t category = 0; category < kReportActivityCategories; ++category)
        {
            out.counts[slot][category] += bucket.counts[category];
        }
        out.notable[slot] += bucket.notable;
        out.hits[slot] += bucket.hits;
    }
}
}
