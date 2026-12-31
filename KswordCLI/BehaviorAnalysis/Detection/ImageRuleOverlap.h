#pragma once

#include "../Memory/PassiveDirtyMemory.h"
#include <algorithm>
#include <optional>
#include <span>
#include <string_view>

namespace Ksword::BehaviorAnalysis::Detection {

using ImageRuleRange = ks::cli::behavior_analysis::memory::Range;

// Only offsets inside the exact contiguous input handed to the matcher are valid.
inline std::optional<ImageRuleRange> ImageRuleHitRange(ImageRuleRange selection,
    std::uint64_t offset, std::uint64_t bytes)
{
    if (!selection.base || selection.length > UINT64_MAX - selection.base || !bytes ||
        offset >= selection.length || bytes > selection.length - offset) return std::nullopt;
    return ImageRuleRange{selection.base + offset, bytes};
}

struct ImageRuleOverlap {
    std::uint64_t comparedBytes = 0;
    std::uint64_t differentBytes = 0;
    std::string_view status = "unknown";
};

// Both sorted, disjoint lists come from one stable comparison. Differences
// are a subset of coverage. Skip directly to the first possible intersection.
inline ImageRuleOverlap IntersectImageRuleRange(ImageRuleRange hit,
    std::span<const ImageRuleRange> compared, std::span<const ImageRuleRange> differences)
{
    if (!ImageRuleHitRange(hit, 0, hit.length)) return {};
    const auto end = hit.base + hit.length;
    const auto count = [&](std::span<const ImageRuleRange> ranges, std::uint64_t& total) {
        auto it = std::upper_bound(ranges.begin(), ranges.end(), hit.base,
            [](std::uint64_t address, ImageRuleRange range) { return address < range.base; });
        if (it != ranges.begin()) --it;
        for (; it != ranges.end() && it->base < end; ++it) {
            if (!ImageRuleHitRange(*it, 0, it->length)) return false;
            const auto first = (std::max)(hit.base, it->base);
            const auto last = (std::min)(end, it->base + it->length);
            if (last <= first) continue;
            if (last - first > hit.length - total) return false;
            total += last - first;
        }
        return true;
    };
    ImageRuleOverlap result;
    if (!count(compared, result.comparedBytes) || !count(differences, result.differentBytes) ||
        result.differentBytes > result.comparedBytes) return {};
    if (result.differentBytes) result.status = "overlaps-difference";
    else if (result.comparedBytes == hit.length) result.status = "no-difference-in-range";
    return result;
}

} // namespace Ksword::BehaviorAnalysis::Detection
