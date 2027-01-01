#pragma once

#include "ProjectRawEvidence.h"
#include "../Memory/PassiveDirtyMemory.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <optional>
#include <span>

namespace Ksword::BehaviorAnalysis {

struct ArchivedMemoryReadObservation {
    Evidence::JsonValue metadata;
    std::string bytes; // 同次失败/不稳定读取的原前缀，绝不作为稳定page.bytes或完整导出来源。
    std::uint64_t sequence = 0, offset = 0; // offset is a decoded record coordinate, not a compressed file position.
};

struct ArchivedMemoryPage {
    Evidence::JsonValue metadata;
    ks::cli::behavior_analysis::memory::Range range;
    std::string bytes; // Only verified successful bytes; unavailable pages remain empty.
    std::uint64_t sequence = 0;
    std::uint64_t offset = 0; // Record position in the logical decoded segment.
    std::optional<ArchivedMemoryReadObservation> readObservation;
};

struct ArchivedMemorySnapshot {
    Evidence::JsonValue plan, end;
    std::vector<ArchivedMemoryPage> pages;
    ks::cli::behavior_analysis::memory::Range range;
    ks::cli::behavior_analysis::archive::RawEvidenceBoundary boundary; // Stored physical endpoint covered by sha256.
    std::string sha256;
    std::uint64_t capturedBytes = 0;
    std::uint64_t unavailablePages = 0;
    bool completeRange = false;
    std::optional<std::string> readBackend; // 原计划声明的r3/r0-verified；旧档缺失时保持未知，不据当前环境推断。
    std::uint64_t observedReadBytes = 0;
    // Explicit index-only raw-memory record, never readable/exportable target bytes.
    Evidence::JsonValue imageFollowIndex;
    std::uint64_t firstSequence = 0; // Actual first decoded record; internal chain check, never serialized.
    // 段头里写入方创建这个段文件时记录的 UTC FILETIME（ProjectStorage::UtcNow），段头 CRC 已覆盖；
    // 0 表示段头缺这个值。只描述“保存时间”，计划和页记录里的 QPC 仍是采集时钟，两者不互相换算。
    std::uint64_t segmentCreatedUtc100ns = 0;
};

// FindLatestMemorySnapshotOrdinal：
// - 作用：找出采样里已保存的最新内存快照段号，供界面默认选中最新段；
// - 做法：只读每个候选段的 96 字节段头（经项目登记的固定路径与段头身份核对），按倍增加二分查找第一个不存在的段号；
//   写入方只在前一段完整存在时才建下一段，段号连续，所以“存在”的段号构成 1..latest 的前缀；
// - 入参 limit：最大探测段号，超过时返回 limit；sampleId 须是已登记采样；
// - 出参 latest：最新段号，0 表示没有任何内存快照段；
// - 返回：打开失败、权限不足等非“不存在”的错误原样返回，此时 latest 为 0。
// 段头存在不代表段内容可读，读取仍须走 ReadMemorySnapshot 的完整核验。
ProjectResult FindLatestMemorySnapshotOrdinal(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t& latest, std::uint64_t limit = 4096);

// 比较原归档映射，保留原紧凑 JSON 字段顺序和数字表示语义。调用者仍须独立核验映射格式。
bool SameArchivedMemoryMapping(const Evidence::JsonValue& left, const Evidence::JsonValue& right);

// Uses the project's pinned, safe raw-memory path and one verified read handle.
// Publishes no bytes on a bad segment, missing end record or semantic/hash mismatch.
// CRC/SHA validate stored content and read consistency, not the historical producer.
// The archived plan is descriptive evidence only; it never grants live process/stop control.
// Optional readContext remains part of plan, with live/held tokens validated independently
// from completeRange. A changed historical held stop is never reclassified as live.
ProjectResult ReadMemorySnapshot(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence, ArchivedMemorySnapshot& out,
    ProjectRawContinuation* continuation = nullptr);

// Only successful strict decodes publish counts. A submitted helper need
// not have overlapped the caller for a full microsecond.
struct PageVerificationStats {
    std::uint64_t parallelBlocks = 0, parallelPages = 0, overlapUs = 0, serialPages = 0;
    void Add(const PageVerificationStats& other) noexcept {
        parallelBlocks += other.parallelBlocks;
        parallelPages += other.parallelPages;
        overlapUs += other.overlapUs;
        serialPages += other.serialPages;
    }
};

#ifdef KSWORD_OFFLINE_PAGE_ABLATION
// OfflineDeltaFull only. Every combination uses the same original bytes,
// JSON parser, page SHA checks and segment boundary checks. The two selectors
// survive a failed call, while counts describe only a successful strict read.
struct PageVerificationAblation {
    bool reuseDigest = true, useCheckedRange = true;
    std::uint64_t eligiblePages = 0, checkedPages = 0, fullPages = 0;
    std::uint64_t reusableDigests = 0, oneShotDigests = 0, digestFallbacks = 0;

    void Add(const PageVerificationAblation& lane) noexcept {
        eligiblePages += lane.eligiblePages;
        checkedPages += lane.checkedPages;
        fullPages += lane.fullPages;
        reusableDigests += lane.reusableDigests;
        oneShotDigests += lane.oneShotDigests;
        digestFallbacks += lane.digestFallbacks;
    }
};
#endif

// Same strict read for one publication or offline history pool. Keep the independent
// owner charged for the entire lease if only the segment file is charged to the new pin.
// A non-null stats output enables the same single-block helper as writer readback.
ProjectResult ReadMemorySnapshotForPublish(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence, ArchivedMemorySnapshot& out,
    ProjectRawContinuation& continuation, const ProjectRawContinuation* directoryOwner = nullptr,
    PageVerificationStats* stats = nullptr
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
    , PageVerificationAblation* ablation = nullptr
#endif
    );

// Writer readback only: borrow the frozen original records until this call ends.
// One project read handle performs exact record comparison, the same strict
// Decoder, original boundary verification and whole-segment SHA. No disk format
// or producer assertions are substituted for decoded evidence. Failure/cancel
// clears out; this entry does not grant or advance any writer cursor.
struct MemorySnapshotExpectedRecord {
    std::string_view metadataJson;
    std::string_view bytes;
};
ProjectResult ReadMemorySnapshotMatchingRecords(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence,
    std::span<const MemorySnapshotExpectedRecord> expected,
    const ks::cli::behavior_analysis::archive::RawEvidenceBoundary& expectedBoundary,
    ArchivedMemorySnapshot& out, const std::atomic_bool* cancel = nullptr,
    ProjectRawContinuation* continuation = nullptr, bool parallelPageVerification = false,
    PageVerificationStats* stats = nullptr
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
    , PageVerificationAblation* ablation = nullptr
#endif
    );

// Concatenates only a fully covered subrange of one verified snapshot, never fills gaps.
ProjectResult SelectMemorySnapshotBytes(const ArchivedMemorySnapshot& snapshot,
    ks::cli::behavior_analysis::memory::Range range, std::string& out);

} // namespace Ksword::BehaviorAnalysis
