#include "../Framework.h"
#include "SegmentActivitySummary.h"
#include "OfflineSegmentReader.h"
#include <algorithm>

namespace ks::behavior_analysis
{
namespace
{
    constexpr std::size_t kActivityPoints = 2048; // 每个完整时钟域有界；时间长时合并桶，不截断历史。

    // 将同域全部桶升一级，保留每种类别曾出现的事实；零返回值，原最小/最大值不变。
    void Coarsen(SegmentActivityDomain& domain)
    {
        std::set<std::pair<quint64, int>> points; // 本轮合并后的去重时间桶。
        for (const auto& [bucket, category] : domain.points)
        {
            points.emplace(bucket >> 1, category);
        }
        domain.points.swap(points);
        decltype(domain.anchors) anchors;
        for (const auto& [key, anchor] : domain.anchors)
            anchors.try_emplace(std::make_pair(key.first >> 1, key.second), anchor);
        domain.anchors.swap(anchors);
        ++domain.shift;
    }
}

    void AddSegmentActivity(SegmentActivitySummary& summary, const SegmentRow& row)
    {
        const auto clock = SegmentEventClock(row); // 仅使用原事件声明的时钟。
        const auto key = clock ? SegmentEventClockKey(*clock) : QString{}; // 缺QPC身份不制造共同轴。
        if (key.isEmpty())
        {
            return;
        }
        auto& domain = summary[key]; // 各时钟域独立压缩。
        if (domain.points.empty())
        {
            domain.clock = *clock;
            domain.minimum = domain.maximum = clock->value;
        }
        domain.minimum = (std::min)(domain.minimum, clock->value);
        domain.maximum = (std::max)(domain.maximum, clock->value);
        domain.points.emplace(clock->value >> domain.shift, SegmentEventCategory(row));
        if (row.sequence)
            domain.anchors.try_emplace(std::make_pair(clock->value >> domain.shift, SegmentEventCategory(row)), RowAnchor(row));
        while (domain.points.size() > kActivityPoints && domain.shift < 63)
        {
            Coarsen(domain);
        }
    }

    void MergeSegmentActivity(SegmentActivitySummary& summary, const SegmentActivitySummary& page)
    {
        for (auto source = page.cbegin(); source != page.cend(); ++source)
        {
            auto& target = summary[source.key()]; // 相同完整时钟键才允许合并。
            if (target.points.empty())
            {
                target = source.value();
                continue;
            }
            while (target.shift < source->shift)
            {
                Coarsen(target);
            }
            target.minimum = (std::min)(target.minimum, source->minimum);
            target.maximum = (std::max)(target.maximum, source->maximum);
            for (const auto& [bucket, category] : source->points)
            {
                target.points.emplace(bucket >> (target.shift - source->shift), category);
            }
            for (const auto& [key, anchor] : source->anchors)
                target.anchors.try_emplace(std::make_pair(key.first >> (target.shift - source->shift), key.second), anchor);
            while (target.points.size() > kActivityPoints && target.shift < 63)
            {
                Coarsen(target);
            }
        }
    }
}
