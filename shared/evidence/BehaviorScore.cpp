#include "BehaviorScore.h"

#include <algorithm>
#include <array>
#include <numeric>

// ============================================================
// BehaviorScore.cpp
// 作用：实现 BehaviorScore.h 的计分规则。
// ============================================================

namespace Ksword::Evidence::Score
{
    namespace
    {
        // Band：一个级别的分数区间与后续签名的加分。
        struct Band
        {
            int floor;  // 出现第一条该级别签名时的起始分。
            int cap;    // 最高级别为该级别时的总分上限。
            int extra;  // 已有更高或同级签名时，每多一条该级别签名的加分。
        };

        // kBands：下标为级别 0..3。
        constexpr std::array<Band, 4> kBands{{{5, 14, 1}, {15, 39, 2}, {40, 69, 4}, {70, 100, 6}}};
    }

    ScoreResult ScoreBehavior(const std::span<const int> severities)
    {
        ScoreResult result; // 计分结果。
        result.contributions.assign(severities.size(), 0);
        if (severities.empty())
        {
            return result;
        }
        // 1) 按级别从高到低处理，同级保持输入顺序，保证结果不受输入顺序影响到总分。
        std::vector<std::size_t> order(severities.size()); // 处理顺序（输入下标）。
        std::iota(order.begin(), order.end(), std::size_t{0});
        const auto level = [&](const std::size_t index) { return std::clamp(severities[index], 0, 3); }; // 有效级别。
        std::stable_sort(order.begin(), order.end(), [&](const std::size_t left, const std::size_t right)
        {
            return level(left) > level(right);
        });
        // 2) 第一条给起始分，其余按级别加分，不超过最高级别的区间上限。
        const int cap = kBands[static_cast<std::size_t>(level(order.front()))].cap; // 总分上限。
        for (const auto index : order)
        {
            const auto& band = kBands[static_cast<std::size_t>(level(index))]; // 该签名的级别区间。
            const int points = (std::min)(result.score == 0 ? band.floor : band.extra, cap - result.score); // 本条贡献。
            result.contributions[index] = points;
            result.score += points;
        }
        return result;
    }
}
