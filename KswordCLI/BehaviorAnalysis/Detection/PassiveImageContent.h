#pragma once

#include "../Project/MemorySnapshotReader.h"
#include "../Project/ProjectNativeExecution.h"

namespace Ksword::BehaviorAnalysis::Detection {

struct PassiveImageContentRequest {
    std::uint64_t baselineNativeOrdinal = 0, baselineMemoryOrdinal = 0;
    std::uint64_t changedNativeOrdinal = 0, changedMemoryOrdinal = 0;
    std::uint64_t entryNativeOrdinal = 0;
};

// Actual archived byte differences. Ranges are absolute, complete and untruncated;
// this is an observation difference, never a write, mapping or content generation.
struct PassiveImageByteDifference {
    std::uint64_t changedBytes = 0;
    std::vector<ks::cli::behavior_analysis::memory::Range> ranges;
};
// Summary and detail consumers share the same input checks and byte walk.
// A count-only caller never obtains an incomplete PassiveImageByteDifference.
template<class Emit>
inline ProjectResult CountPassiveImageByteDifferences(std::uint64_t address, std::string_view before,
    std::string_view after, std::uint64_t& changedBytes, Emit emitRun)
{
    changedBytes = 0;
    if (!address || before.empty() || before.size() != after.size() || before.size() > UINT64_MAX - address)
        return {ProjectError::InvalidArgument, 0, "passiveImageDifferenceRange"};
    if (before == after) return {}; // 常见的整页相等仍比较全部原字节，差异页保留原逐段范围。
    for (std::size_t i = 0; i < before.size();) {
        if (before[i] == after[i]) { ++i; continue; }
        const auto begin = i;
        do { ++i; ++changedBytes; } while (i < before.size() && before[i] != after[i]);
        emitRun(address + begin, i - begin);
    }
    return {};
}
inline ProjectResult ComparePassiveImageBytes(std::uint64_t address, std::string_view before,
    std::string_view after, PassiveImageByteDifference& out)
{
    out = {};
    PassiveImageByteDifference result;
    const auto status = CountPassiveImageByteDifferences(address, before, after, result.changedBytes,
        [&](std::uint64_t base, std::size_t length) { result.ranges.push_back({base, length}); });
    if (!status) return status;
    out = std::move(result);
    return {};
}

// Pure historical consumer. Inputs must be the original successful strict-reader
// outputs, not live owner tokens. Missing evidence produces an explicit unknown
// report; malformed inputs/read failures do not publish a partial report.
ProjectResult AnalyzePassiveImageContent(std::string_view projectId, std::string_view sampleId,
    const PassiveImageContentRequest& request,
    const ArchivedNativeExecution& baseline, const ArchivedMemorySnapshot& baselineMemory,
    const ArchivedNativeExecution& changed, const ArchivedMemorySnapshot& changedMemory,
    const ArchivedNativeExecution& entry, Evidence::JsonValue& out);

// Existing raw-native ordered strict loop + existing raw-memory strict chain.
// Reuses their bytes, clocks, hashes and loader replay; no collector or archive kind.
ProjectResult ReadPassiveImageContent(const ProjectDocument& project, std::string_view sampleId,
    const PassiveImageContentRequest& request, Evidence::JsonValue& out);

} // namespace Ksword::BehaviorAnalysis::Detection
