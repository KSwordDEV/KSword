#pragma once

#include "SegmentEventPresentation.h"
#include "SegmentRowWindow.h"
#include <QMap>
#include <map>
#include <set>

namespace ks::behavior_analysis
{
    // 累计活动保留时间桶、类别和代表原包坐标；正文由归档按需回读。
    struct SegmentActivityDomain
    {
        std::map<std::pair<quint64, int>, SegmentRowAnchor> anchors;
        SegmentEventClockPoint clock{}; // 完整原时钟身份，各来源代次独立。
        quint64 minimum = 0; // 已核验活动的真实最小刻度。
        quint64 maximum = 0; // 已核验活动的真实最大刻度。
        unsigned shift = 0; // 2^shift刻度一桶，随跨度扩大合并，保留全程活动。
        std::set<std::pair<quint64, int>> points; // 桶号和类别，每桶代表原包保存在anchors。
    };
    using SegmentActivitySummary = QMap<QString, SegmentActivityDomain>;

    // 对已核验行生成轻量活动桶；读段期间可用于草稿，整段成功后再合并发布。
    void AddSegmentActivity(SegmentActivitySummary& summary, const SegmentRow& row);
    // 合并成功段或独立来源的摘要；只向更粗时间桶合并，不丢弃早期时间范围。
    void MergeSegmentActivity(SegmentActivitySummary& summary, const SegmentActivitySummary& page);
}
