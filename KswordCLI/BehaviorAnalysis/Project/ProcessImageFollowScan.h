#pragma once
#include "ProcessImageIntegrityScan.h"
#include "MemorySnapshotReader.h"
#include "FileArtifact.h"
#include "ProjectApiCheckpoint.h"
#include "CaptureTargetScope.h"
#include "../Detection/InjectionDiscovery.h"
#include "../../../shared/evidence/ApiInjectionFields.h"
#include <algorithm>
#include <array>
#include <string>
#include <vector>

namespace Ksword::BehaviorAnalysis {

// Only the supported typed successful returns and an actually observed
// post-return MEM_IMAGE prefix. No summary parsing, new query or target access.
inline std::optional<Evidence::ApiInjectionFieldsV1> ReadProcessImageWriteReturn(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::uint64_t actorCreation,
    std::uint32_t targetPid, std::uint64_t targetCreation)
{
    const auto fields = Evidence::ReadApiInjectionFields(packet);
    constexpr auto required = Evidence::ApiInjectionActorIdentity | Evidence::ApiInjectionTargetIdentity |
        Evidence::ApiInjectionTargetStable | Evidence::ApiInjectionCompletedLength | Evidence::ApiInjectionAddress;
    if (!fields || fields->operation != Evidence::ApiInjectionOperation::MemoryWrite ||
        (fields->flags & required) != required || !packet.pid || !packet.tid || !packet.sessionIdentity ||
        !actorCreation || fields->actorCreationFileTime != actorCreation || !targetPid || !targetCreation ||
        fields->targetPid != targetPid || fields->targetCreationFileTime != targetCreation ||
        (packet.pid == targetPid && actorCreation != targetCreation) ||
        !fields->address || !fields->completedBytes || fields->completedBytes > UINT64_MAX - fields->address)
        return {};
    const auto outcome = Evidence::ApiInjectionCallOutcome(packet, *fields);
    if (outcome != Evidence::ApiInjectionOutcome::Succeeded && outcome != Evidence::ApiInjectionOutcome::Partial) return {};
    const auto mapping = Evidence::ReadApiWriteMappingFields(packet);
    if (!mapping || mapping->type != MEM_IMAGE || mapping->state != MEM_COMMIT ||
        !mapping->allocationBase || !mapping->observedBytes) return {};
    return fields;
}

// One existing worker, one project lease. No thread/timer/target ownership.
// A round index is an ordinary raw-memory segment after its snapshot segments.
struct ProcessImageFollowRecord {
    Evidence::JsonValue scan;
    Evidence::JsonValue comparison; // Actual live comparison result; null for legacy archives.
    std::uint64_t round = 0, previousRoundOrdinal = 0;
    int exitCode = 6;
    ks::cli::behavior_analysis::archive::RawEvidenceBoundary boundary;
    std::string sha256;
};
// Unsupported means the first record is an ordinary selected-memory plan;
// the caller must use ReadMemorySnapshot for that segment, never skip it.
ProjectResult ReadProcessImageFollowRound(const ProjectDocument& project, std::string_view sample,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence, ProcessImageFollowRecord& out,
    ProjectRawContinuation* continuation = nullptr);

#ifdef DELTA_FULL_FREEZE
// Offline fixture only. Reset and inspect on the comparison caller's thread.
struct ImageFollowComparisonDiagnostics {
    std::uint64_t summaryCalls = 0, detailCalls = 0, comparedBytes = 0, changedBytes = 0, materializedRanges = 0;
};
void ResetImageFollowComparisonDiagnostics() noexcept;
ImageFollowComparisonDiagnostics GetImageFollowComparisonDiagnostics() noexcept;
#endif

// Strict archived inputs only. Shares the byte walk with ComparePassiveImageBytes.
// Mapping continuity is unknown even when path/layout checks match.
ProjectResult CompareProcessImageFollowRounds(const ProjectDocument& project, std::string_view sample,
    const Evidence::JsonValue& before, const Evidence::JsonValue& after,
    Evidence::JsonValue& out, const std::atomic_bool* cancel = nullptr,
    const ProcessImageScanYield& yield = {});
ProjectResult ReadProcessImageFollowHistory(const ProjectDocument& project, std::string_view sample,
    std::uint64_t selectedRound, std::uint64_t memorySegmentCount, Evidence::JsonValue& out,
    const std::atomic_bool* cancel = nullptr, bool contentReturns = false, bool contentTransitions = false,
    bool samplingGaps = false, bool referenceTransitions = false, std::uint64_t pageGapAddress = 0,
    bool pageWriteReturns = false);

// Concatenating parts gives exactly WriteJson(history). No part is handed
// to the caller until the entire request has passed strict replay.
struct ProcessImageFollowHistoryJson {
    std::vector<std::string> parts;
    bool incomplete = false;
};
ProjectResult ReadProcessImageFollowHistoryJson(const ProjectDocument& project, std::string_view sample,
    std::uint64_t selectedRound, std::uint64_t memorySegmentCount, ProcessImageFollowHistoryJson& out,
    const std::atomic_bool* cancel = nullptr, bool contentReturns = false, bool contentTransitions = false,
    bool samplingGaps = false, bool referenceTransitions = false, std::uint64_t pageGapAddress = 0,
    bool pageWriteReturns = false);

// Fixed-size live diagnostics only; never part of an archived round or identity.
struct ProcessImagePublishLiveTotals {
    struct Stage { std::uint64_t calls = 0, completedCalls = 0, elapsedUs = 0; };
    struct Reads {
        std::uint64_t requests = 0, successes = 0, reusedSuccesses = 0, captureReusedSuccesses = 0, pinFallbackReads = 0;
        Stage strictReads;
    };
    struct Bucket {
        std::uint64_t committedRounds = 0, publishCompletedRounds = 0, elapsedUs = 0;
        Reads reads;
        std::array<Stage, 4> stages{}; // source validation, comparison, index write, strict readback.
    };
    std::array<Bucket, 4> states{}; // Actual strict footer: initial, complete, interrupted, unavailable.
    std::uint64_t committedRounds = 0, publishCompletedRounds = 0, comparisonCompletedRounds = 0;
    std::uint64_t nonInitialComparisonIncompleteRounds = 0, lastCommittedRound = 0, lastCommittedOrdinal = 0;
    bool exact = true;
};

// 独立限时观察入口的同一时钟。到期不再准入清单扫描或下一分配，
// 已写入的原始证据仍由本次 Publish 完成比较。取消和源停止对两条路径均有效。
struct ProcessImageObservationWindow {
    static constexpr unsigned NormalPassDelayMs = 1000;
    static constexpr unsigned DeferredPassDelayMs = 100;
    static constexpr bool ValidPassDelay(unsigned ms) noexcept {
        return ms >= DeferredPassDelayMs && ms <= NormalPassDelayMs;
    }
    const std::uint64_t started, duration;
    bool expired = false;
    std::optional<std::uint64_t> lastAllowedSampleCheckMs;
    std::optional<std::uint64_t> firstArchiveCheckAfterDeadlineMs;
    std::uint64_t archiveChecksAfterDeadline = 0;
    bool drainDeferred = false;
    bool referenceTimings = false; // Explicit per-run diagnostic, independent of content reuse.
    bool parallelPageVerification = false;
    PageVerificationStats pageVerification; // Writer readbacks, terminal CLI diagnostics only.
    std::optional<unsigned> passDelayMs; // Only the finite CLI window can request a shorter normal wait.
    bool compressMemoryBlocks = false; // Snapshot segments only. Round index and file artifacts stay unchanged.
    std::optional<unsigned> passPeriodMs; // Start-to-start, mutually exclusive with passDelayMs.
    PageVerificationStats publishPageVerification; // Independent strict source reads, never archived.

    bool InTime(std::uint64_t now) noexcept {
        if (now - started >= duration) expired = true;
        return !expired;
    }
    bool AllowSample(std::uint64_t now, const ProcessImageScanYield& source) {
        if (!InTime(now) || (source && !source())) return false;
        lastAllowedSampleCheckMs = now - started;
        return true;
    }
    bool AllowComparison(std::uint64_t now, const ProcessImageScanYield& source) {
        const bool inTime = InTime(now);
        if (source && !source()) return false;
        if (!inTime) {
            if (!firstArchiveCheckAfterDeadlineMs) firstArchiveCheckAfterDeadlineMs = now - started;
            ++archiveChecksAfterDeadline;
        }
        return true;
    }
};

// All times are elapsed milliseconds on the finite observation clock.
// A completed pass releases the next admission. A missed period never
// queues a catch-up pass or moves the observation deadline.
struct ProcessImagePassPeriod {
    static constexpr unsigned MinimumRestMs = 25;
    explicit ProcessImagePassPeriod(unsigned value);
    const unsigned periodMs;
    std::optional<std::uint64_t> latestPassStartedMs, latestPassPublishedMs;
    std::optional<std::uint64_t> latestDelayAfterPassMs, latestPassPeriodMs, latestPassOverrunMs;

    // Both gates run during progress reporting. Only the unelapsed part
    // belongs in the next sleep. An unpublished pass has no known due time.
    std::uint64_t PollDelayMs(std::uint64_t now, bool deferred, std::uint64_t ceiling = UINT64_MAX) const noexcept {
        if (!latestPassStartedMs) return 0;
        if (!latestPassPublishedMs || now < *latestPassPublishedMs) return ceiling;
        const auto remaining = [now](std::uint64_t since, unsigned interval) {
            const auto elapsed = now - since;
            return elapsed < interval ? interval - elapsed : std::uint64_t{0};
        };
        const auto rest = deferred ? ProcessImageObservationWindow::DeferredPassDelayMs : MinimumRestMs;
        return (std::min)(ceiling, (std::max)(remaining(*latestPassPublishedMs, rest),
                                             remaining(*latestPassStartedMs, periodMs)));
    }
    bool Due(std::uint64_t now, bool deferred) const noexcept {
        return PollDelayMs(now, deferred) == 0;
    }
    bool Admit(std::uint64_t now, bool deferred) noexcept {
        if (!Due(now, deferred)) return false;
        if (latestPassStartedMs) {
            latestDelayAfterPassMs = now - *latestPassPublishedMs;
            latestPassPeriodMs = now - *latestPassStartedMs;
            latestPassOverrunMs = *latestPassPeriodMs - periodMs;
        }
        latestPassStartedMs = now;
        latestPassPublishedMs.reset();
        return true;
    }
    void Published(std::uint64_t now) noexcept {
        if (latestPassStartedMs && !latestPassPublishedMs && now >= *latestPassStartedMs)
            latestPassPublishedMs = now;
    }
};

struct ProcessImageGapHistory;
class ProcessImageFollowScan final {
public:
    ProcessImageFollowScan(ProjectDocument& project, std::string sample,
        const ProcessImageObservationWindow* window = nullptr);
    // Records the already captured initial pass; does not recapture/reanalyze it.
    void Initial(const Evidence::JsonValue& scan, int exitCode, ProcessImageIntegrityCursor& cursor);
    void Capture(HANDLE process, const ks::cli::behavior_analysis::memory::ProcessInstance& identity,
        ProcessImageIntegrityCursor& cursor, FileArtifactWriter& files, const std::atomic_bool& cancel,
        const ProcessImageScanYield& yield = {}, ProcessImageObservationWindow* window = nullptr,
        HANDLE controlWakeEvent = nullptr);
    bool Due() const noexcept;
    // Absolute observation clock, same as ProcessImageObservationWindow::InTime.
    std::uint64_t PollDelayMs(std::uint64_t now, std::uint64_t ceiling) const noexcept;
    // Called only after CommitApiCheckpoint confirmed these exact packet bytes
    // and EvidenceRef. The scope is the original worker's historical snapshot.
    void ObserveCommittedWrite(const ks::winapi_monitor::ApiMonitorEventPacket& packet,
        std::uint64_t actorCreation, const Detection::EvidenceRef& evidence,
        const ProjectApiCheckpoint& checkpoint, const CaptureScopeSnapshot& scope);
    void Stop(const char* reason) noexcept;
    void Fail(ProjectResult issue) noexcept;
    Evidence::JsonValue Describe() const;
    bool Incomplete() const noexcept;
    int ExitCode() const noexcept;
private:
    friend struct ProcessImageFollowArchiveFixture; // Pure archive fixture exercises the actual multi-round Publish path.
    class CaptureRound final {
    public:
        CaptureRound(const ProjectDocument&, std::string_view, std::uint64_t afterOrdinal) noexcept;
        ~CaptureRound();
        void Retain(ProcessImageCaptureResult&&) noexcept;
    private:
        friend class ProcessImageFollowScan;
        struct State;
        std::unique_ptr<State> state_;
        ProcessImageCaptureSink Sink() noexcept;
    };
    void Publish(const Evidence::JsonValue& scan, int exitCode, ProcessImageIntegrityCursor& cursor,
        const std::atomic_bool* cancel = nullptr, const ProcessImageScanYield& yield = {}, CaptureRound* captured = nullptr,
        PageVerificationStats* publishPageVerification = nullptr);
    ProjectDocument& project_;
    std::string sample_;
    Evidence::JsonValue previous_, latestChange_;
    Evidence::JsonValue latestComparison_;
    Evidence::JsonValue latestBudget_, latestSampled_;
    Evidence::JsonValue latestPublishWork_; // Live-only measurements; never written into the round index.
    ProcessImagePublishLiveTotals publishWorkTotals_;
    ProcessImageScanSchedule schedule_;
    std::optional<ks::cli::behavior_analysis::memory::ProcessInstance> boundTarget_;
    std::map<std::uint64_t, Evidence::JsonValue> pendingWrites_;
    std::uint64_t observedWriteRevision_ = 0;
    std::uint64_t rounds_ = 0, lastOrdinal_ = 0, lastPublishTick_ = 0, stopped100ns_ = 0;
    std::optional<unsigned> passDelayMs_;
    std::optional<std::uint64_t> latestDelayAfterPassMs_;
    std::optional<ProcessImagePassPeriod> passPeriod_;
    std::uint64_t windowStarted_ = 0;
    std::uint64_t deferredPassesStarted_ = 0;
    bool drainDeferred_ = false, nextPassDeferred_ = false;
    std::string lastSha_;
    ProjectResult status_;
    int lastCode_ = 6;
    bool partial_ = false, stopped_ = false;
    bool failedPageDifferenceObserved_ = false, middleStableDifferenceObserved_ = false;
    bool repeatedFailureDifferenceObserved_ = false;
    std::optional<bool> suffixDifferenceObserved_, repeatedSuffixDifferenceObserved_; // Empty until a committed comparison actually covered a suffix.
    std::optional<bool> prefixOnlyDifferenceObserved_;
    std::shared_ptr<const ProcessImageGapHistory> gapHistory_;
    std::optional<bool> sustainedGapDifferenceObserved_;
    std::optional<bool> partialBaselineDifferenceObserved_;
    const char* reason_ = "not-started";
};
} // namespace Ksword::BehaviorAnalysis
