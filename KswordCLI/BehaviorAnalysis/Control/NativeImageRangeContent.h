#pragma once

#include "NativeMappingAdmissionLedger.h"
#include "../Memory/PassiveDirtyMemory.h"

#include <algorithm>
#include <iterator>
#include <map>
#include <tuple>

namespace ks::cli::behavior_analysis::control {

// Actual bytes of one exact operand in this owner, not a whole-image version or
// an OS mapping-instance identity. The first observed before is the baseline.
struct NativeImageRangeContent {
    NativeMappingSpan range;
    std::uint64_t allocationBase = 0, mappingGeneration = 0;
    std::uint64_t baselineSequence = 0, previousSequence = 0, previousVersion = 0;
    std::vector<std::uint8_t> baseline, previousAfter;
};

inline bool NativeImageRangePreviousMatches(const NativeImageRangeContent& content,
    const std::vector<std::uint8_t>& before) noexcept
{
    return content.previousSequence && content.previousAfter == before;
}

inline std::uint64_t NativeImageRangeBeforeVersion(const NativeImageRangeContent& content,
    const std::vector<std::uint8_t>& before) noexcept
{
    return NativeImageRangePreviousMatches(content, before) ? content.previousVersion : 1;
}

// Kept only by the existing serial debug owner. Every retained current value was
// actually read after a completed store; no bytes are patched from an inferred
// write. A differently sized overlapping operand starts a fresh baseline.
class NativeImageRangeContentHistory final {
public:
    NativeImageRangeContent Begin(NativeMappingSpan range, std::uint64_t allocationBase,
        std::uint64_t generation, std::uint64_t sequence, const std::vector<std::uint8_t>& before)
    {
        if (!range.base || !range.bytes || range.bytes > 64 || range.bytes > UINT64_MAX - range.base ||
            before.size() != range.bytes || !allocationBase || !generation || !sequence)
            throw std::invalid_argument("Complete owned image operand required");
        const Key key{range.base, range.bytes, allocationBase, generation};
        // Entries never overlap. Visit only this operand and its immediate
        // predecessor, avoiding a whole-history scan on each image write.
        auto overlap = entries_.lower_bound(Key{range.base, 0, 0, 0});
        if (overlap != entries_.begin()) {
            const auto previous = std::prev(overlap);
            if (std::get<0>(previous->first) + std::get<1>(previous->first) > range.base) overlap = previous;
        }
        while (overlap != entries_.end() && std::get<0>(overlap->first) < range.base + range.bytes) {
            if (overlap->first == key) ++overlap;
            else overlap = entries_.erase(overlap);
        }
        NativeImageRangeContent content{range, allocationBase, generation, sequence, 0, 0, before, {}};
        const auto found = entries_.find(key);
        if (found != entries_.end()) {
            const auto& previous = found->second;
            if (previous.sequence >= sequence) throw std::invalid_argument("Ordered image store required");
            content.previousSequence = previous.sequence;
            content.previousVersion = previous.version;
            content.previousAfter = previous.after;
            if (previous.after == before) {
                content.baselineSequence = previous.baselineSequence;
                content.baseline = previous.baseline;
            }
        }
        return content;
    }

    void Complete(const NativeImageRangeContent& content, std::uint64_t sequence,
        const std::vector<std::uint8_t>& before, const std::vector<std::uint8_t>& after)
    {
        const auto change = memory::CompareContentBytes(before, after, {content.range.base, content.range.bytes});
        auto version = NativeImageRangeBeforeVersion(content, before);
        if (change.changedBytes) {
            if (version == UINT64_MAX) throw std::overflow_error("Image range content version exhausted");
            ++version;
        }
        entries_.insert_or_assign(Key{content.range.base, content.range.bytes, content.allocationBase, content.mappingGeneration},
            Entry{sequence, version, content.baselineSequence, content.baseline, after});
    }

    void Invalidate(NativeMappingSpan range) noexcept
    {
        if (!range.bytes || range.bytes > UINT64_MAX - range.base) { Clear(); return; }
        auto found = entries_.lower_bound(Key{range.base, 0, 0, 0});
        if (found != entries_.begin()) {
            const auto previous = std::prev(found);
            if (std::get<0>(previous->first) + std::get<1>(previous->first) > range.base) found = previous;
        }
        while (found != entries_.end() && std::get<0>(found->first) < range.base + range.bytes)
            found = entries_.erase(found);
    }
    void Clear() noexcept { entries_.clear(); }

private:
    using Key = std::tuple<std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t>;
    struct Entry {
        std::uint64_t sequence, version, baselineSequence;
        std::vector<std::uint8_t> baseline, after;
    };
    std::map<Key, Entry> entries_;
};

} // namespace ks::cli::behavior_analysis::control
