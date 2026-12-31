#pragma once

#include "../Project/MemorySnapshotReader.h"
#include "../Project/FileArtifact.h"
#include <atomic>
#include <functional>

namespace Ksword::BehaviorAnalysis::Rules { struct SourceRuleDatabase; }

namespace Ksword::BehaviorAnalysis::Detection {

// Optional history output. Only the listed absolute ranges have comparable
// file bytes at image[address - allocationBase]. Never serialized as raw data.
struct ImageReferenceBytes {
    std::vector<ks::cli::behavior_analysis::memory::Range> ranges;
    std::vector<std::uint8_t> image;
};

// Install in BehaviorAnalysis/Detection. These are original strict-reader outputs,
// not JSON assertions of producer trust. The reference is explicitly selected;
// a matching path/hash/PE does not certify its historical module binding.
struct ImageMemoryReference {
    std::uint64_t allocationBase = 0;
    const FileArtifact* file = nullptr;
    ImageReferenceBytes* historyBytes = nullptr;
};

struct ImageMemoryIntegrityRequest {
    std::uint64_t memoryOrdinal = 0;
    struct Reference {
        std::uint64_t allocationBase = 0;
        std::uint64_t fileOrdinal = 0;
    };
    std::vector<Reference> references;
    // Explicit offline read only. Borrow the same frozen rules for this snapshot.
    const Rules::SourceRuleDatabase* sourceRules = nullptr;
    std::size_t occurrencesPerString = 1; // Existing output reports only the matcher's first occurrence.
    bool usePairIndex = false; // Explicit offline scan only, one index per complete selection.
    bool referenceRules = false; // Evaluate each selected raw-file ordinal independently of memory.
    bool useFilePairIndex = false; // Each complete file has its own short-lived index.
};

// Only the follow publisher consumes the archive index. Full reports and
// replay still render every detail from the strictly verified sources.
enum class ImageIntegrityOutput { Full, ArchiveIndex };

#ifdef DELTA_FULL_FREEZE
// Per comparison caller, excluding the page inventory worker.
struct ImageIntegrityDiagnostics {
    std::uint64_t summaryHeaders = 0, fullHeaders = 0, avoidedImageBytes = 0;
    std::uint64_t summaryComparedBytes = 0, summaryChangedBytes = 0, summaryAreaLookups = 0, detailRanges = 0;
};
void ResetImageIntegrityDiagnostics() noexcept;
ImageIntegrityDiagnostics GetImageIntegrityDiagnostics() noexcept;
#endif

// Scans EVERY archived page in the selected range, including failures and
// non-image executable memory. Does not require a write/follow/entry event.
// Differences, coverage and attribution are separate. No live access or writes.
ProjectResult AnalyzeImageMemoryIntegrity(const ArchivedMemorySnapshot& memory,
    std::uint64_t memoryOrdinal, const std::vector<ImageMemoryReference>& references,
    Evidence::JsonValue& out, const std::atomic_bool* cancel = nullptr,
    ImageIntegrityOutput output = ImageIntegrityOutput::Full);

// Only immutable archived pages are processed off-thread. The caller's
// capture callback populates references synchronously, once, on its own
// thread. Comparison cannot start until both operations are complete.
struct ImageAnalysisOverlap {
    bool parallel = false;
    std::uint64_t prepareUs = 0, captureUs = 0, overlapUs = 0;
};
ProjectResult AnalyzeImageMemoryIntegrityDuring(const ArchivedMemorySnapshot& memory,
    std::uint64_t memoryOrdinal, const std::vector<ImageMemoryReference>& references,
    Evidence::JsonValue& out, const std::atomic_bool* cancel,
    const std::function<void()>& capture, ImageAnalysisOverlap& timing,
    ImageIntegrityOutput output = ImageIntegrityOutput::Full);

// Verifies raw-memory from segment 1 once, retains the selected snapshot, then
// reads explicitly requested checkpoint-verified raw-file references. Never
// rereads source files, starts a collector, or opens a target process.
ProjectResult ReadImageMemoryIntegrity(const ProjectDocument& project,
    std::string_view sampleId, const ImageMemoryIntegrityRequest& request,
    Evidence::JsonValue& out, const std::atomic_bool* cancel = nullptr);

} // namespace Ksword::BehaviorAnalysis::Detection
