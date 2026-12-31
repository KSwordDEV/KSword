#pragma once

#include "StoredEvidence.h"

#include <array>

namespace Ksword::Features::BehaviorAnalysis {

// 每个物理来源独立的排他序号上界；空值表示最近窗口，零表示该来源已经耗尽。
// 这些值不是时间游标，也不能跨来源比较段号或序号。
struct ReplayWindow {
    std::array<std::optional<std::uint64_t>, 3> beforeSequence{};

    std::optional<std::uint64_t> Before(RawEvidenceLane lane) const {
        return beforeSequence[static_cast<std::size_t>(lane)];
    }

    bool operator==(const ReplayWindow&) const = default;
};

struct ReplayWindowRows {
    std::array<std::uint64_t, 3> eligible{}; // 已核验前缀中符合各自上界的原行数，独立于显示筛选。

    bool HasEarlier(const std::vector<EvidenceRecord>& rows) const {
        std::array<std::uint64_t, 3> retained{};
        for (const auto& row : rows) {
            ++retained[static_cast<std::size_t>(row.lane)];
        }
        for (std::size_t lane = 0; lane < eligible.size(); ++lane) {
            if (eligible[lane] > retained[lane]) return true;
        }
        return false;
    }

    ReplayWindow Earlier(const ReplayWindow& current, const std::vector<EvidenceRecord>& rows) const {
        ReplayWindow next = current;
        std::array<bool, 3> appeared{};
        for (const auto& row : rows) {
            const auto lane = static_cast<std::size_t>(row.lane);
            auto& upper = next.beforeSequence[lane];
            if (!appeared[lane] || row.sequence < *upper) upper = row.sequence;
            appeared[lane] = true;
        }
        for (std::size_t lane = 0; lane < appeared.size(); ++lane) {
            // 没有出现的来源不从其它来源借用边界；已核验为零时明确耗尽。
            if (!appeared[lane] && !eligible[lane]) next.beforeSequence[lane] = 0;
        }
        return next;
    }
};

} // namespace Ksword::Features::BehaviorAnalysis
