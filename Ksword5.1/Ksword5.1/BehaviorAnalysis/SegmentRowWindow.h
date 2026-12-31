#pragma once

#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectDocument.h"

#include <QtGlobal>
#include <map>
#include <optional>

namespace ks::behavior_analysis
{
    struct SegmentRowAnchor
    {
        Ksword::BehaviorAnalysis::ProjectEvidenceLane lane;
        quint64 segment;
        quint64 sequence;
        bool operator==(const SegmentRowAnchor&) const = default;
    };
    // 三路原始序号分别限定事件窗口；不比较跨通道时间，也不改变完整检查点核验范围。
    struct SegmentRowWindow
    {
        std::map<Ksword::BehaviorAnalysis::ProjectEvidenceLane, quint64> before; // 原始行排他上界。
        // 命中摘要与原始行分别翻页，热缓存裁剪不能推进摘要历史。
        std::map<Ksword::BehaviorAnalysis::ProjectEvidenceLane, quint64> semanticBefore;
        bool latest() const { return before.empty() && semanticBefore.empty(); }
        bool containsSemantic(Ksword::BehaviorAnalysis::ProjectEvidenceLane lane, quint64 sequence) const
        {
            const auto found = semanticBefore.find(lane);
            return found == semanticBefore.end() || sequence < found->second;
        }

        // 输入原通道，返回其冻结上界；空值表示最近窗口。
        std::optional<quint64> boundary(Ksword::BehaviorAnalysis::ProjectEvidenceLane lane) const
        {
            const auto found = before.find(lane); // 查询原目录身份，不使用表格排序位置。
            return found == before.end() ? std::nullopt : std::optional<quint64>(found->second);
        }

        // 输入原通道及Stored序号，返回是否属于待保留范围；不执行I/O。
        bool contains(Ksword::BehaviorAnalysis::ProjectEvidenceLane lane, quint64 sequence) const
        {
            const auto upper = boundary(lane); // 同一来源内部的排他水位。
            return !upper || sequence < *upper;
        }

        bool operator==(const SegmentRowWindow&) const = default; // 请求与已发布窗口按值比较。
    };
}
