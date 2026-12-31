#include "ProcessImageFollowScan.h"
#include "FileArtifactInternal.h"
#include "ProjectStorage.h"
#include "../Detection/PassiveImageContent.h"
#include "../Detection/ImageMemoryIntegrity.h"
#include <algorithm>
#include <iterator>
#include <map>
#include <memory>
#include <new>
#include <set>
#include <stdexcept>
#include <array>
#include <chrono>

namespace Ksword::BehaviorAnalysis {
#ifdef DELTA_FULL_FREEZE
static thread_local ImageFollowComparisonDiagnostics comparisonDiagnostics;
void ResetImageFollowComparisonDiagnostics() noexcept { comparisonDiagnostics = {}; }
ImageFollowComparisonDiagnostics GetImageFollowComparisonDiagnostics() noexcept { return comparisonDiagnostics; }
#endif

// Each byte belongs to at most one source: its last verified stable sample.
// Keep coordinates and disjoint intervals, never snapshot buffers or handles.
struct ProcessImageGapHistory {
    struct Interval {
        std::uint64_t begin, end, allocationProtection;
    };
    struct Baseline {
        Evidence::JsonValue source;
        bool complete = false;
        std::uint64_t partial = 0, deferred = 0;
        std::vector<Interval> intervals;
    };
    struct Entry {
        std::string target;
        std::uint64_t bytes = 0, frequency = 0, lastEnd = 0, lastOrdinal = 0;
        std::vector<Baseline> baselines; // Source ordinal order, oldest first.
    };
    std::map<std::uint64_t, Entry> entries;
    const Entry* Find(std::uint64_t base) const {
        const auto found = entries.find(base);
        return found == entries.end() ? nullptr : &found->second;
    }
};
namespace {
constexpr auto NormalPassDelayMs = ProcessImageObservationWindow::NormalPassDelayMs;
constexpr auto DeferredPassDelayMs = ProcessImageObservationWindow::DeferredPassDelayMs;
namespace s = ProjectStorage;
namespace a = ks::cli::behavior_analysis::archive;
using V = Evidence::JsonValue;
using s::Number;
using s::Text;
using s::Object;
constexpr char beginKind[] = "process-image-follow-round-v1";
constexpr char rowKind[] = "process-image-follow-allocation-v1";
constexpr char writeKind[] = "process-image-follow-write-v1";
constexpr char endKind[] = "process-image-follow-end-v1";

bool RepeatedMode(const V& scan) { return s::IsString(scan, "contentComparisonSource", "sampled-baseline-with-repeated-failures-v4"); }
bool PartialMode(const V& scan) { return RepeatedMode(scan) || s::IsString(scan, "contentComparisonSource", "sampled-baseline-with-partial-supplement-v3"); }
bool Cancelled(const std::atomic_bool* cancel) { return cancel && cancel->load(); }
ProjectResult Canceled() { return s::Failure(ProjectError::IoError, "imageFollowCancelled", ERROR_CANCELLED); }
std::uint64_t N(const V& value, const char* key) {
    std::uint64_t result = 0;
    const auto* field = value.find(key);
    if (!field || !((field->type() == Evidence::JsonType::UInt && field->tryGetU64(result)) || s::GetNumber(value, key, result)))
        throw std::invalid_argument("imageFollowNumber");
    return result;
}
bool B(const V& value, const char* key) {
    bool result = false;
    const auto* field = value.find(key);
    return field && field->tryGetBool(result) && result;
}
V Field(const V& value, const char* key) { const auto* field = value.find(key); return field ? *field : V{}; }
const Evidence::JsonArray& Rows(const V& scan) {
    static const Evidence::JsonArray empty;
    const auto* value = scan.find("allocations");
    return value && value->asArray() ? *value->asArray() : empty;
}
V Coordinate(const V& row) {
    return Object({{"allocationBase", Field(row, "allocationBase")}, {"bytes", Field(row, "bytes")},
        {"memoryOrdinal", Field(row, "memoryOrdinal")}, {"memorySha256", Field(row, "memorySha256")},
        {"fileOrdinal", Field(row, "fileOrdinal")}, {"fileSha256", Field(row, "fileSha256")}});
}
V Attribution() {
    return Object({{"mappingContinuity", V{}}, {"contentContinuity", V{}}, {"writer", V{}},
        {"execution", V{}}, {"cpuFetch", V{}}, {"malicious", V{}},
        {"transientChangesCovered", V::makeBool(false)}, {"preWriteBarrier", V::makeBool(false)}});
}
// Index rows carry coordinates and the original diagnostics, not duplicate page deltas.
V Index(const V& report) {
    auto index = ProcessImageIntegrityArchiveIndex(report);
    if (!index.asObject()) return index;
    auto fields = *index.asObject();
    if (!index.find("allocations")) fields.emplace_back("allocations", V::makeArray({}));
    for (auto& [key, value] : fields) {
        if (key != "allocations" || !value.asArray()) continue;
        Evidence::JsonArray rows;
        for (const auto& source : *value.asArray()) {
            if (!source.asObject()) { rows.push_back(source); continue; }
            auto row = *source.asObject();
            // fileReference contains duplicate path/diagnostic data. The file coordinate
            // below is the authoritative replay source, already strictly archived.
            std::erase_if(row, [](const auto& pair) { return pair.first == "fileReference"; });
            rows.push_back(V::makeObject(std::move(row)));
        }
        value = V::makeArray(std::move(rows));
    }
    V allocations, writes;
    const bool hasWrites = index.find("observedWritePriority") != nullptr;
    for (auto& [key, value] : fields) {
        if (key == "allocations") allocations = std::move(value);
        else if (key == "observedWritePriority") writes = std::move(value);
    }
    std::erase_if(fields, [](const auto& pair) { return pair.first == "allocations" || pair.first == "observedWritePriority"; });
    fields.emplace_back("indexRecorded100ns", Number(s::UtcNow()));
    if (hasWrites) {
        fields.emplace_back("observedWritePriorityFormat", Text("per-observation-record-v1"));
        fields.emplace_back("observedWritePriority", std::move(writes));
    }
    fields.emplace_back("allocations", std::move(allocations)); // Same stable order after strict decoding.
    return V::makeObject(std::move(fields));
}
using WorkClock = std::chrono::steady_clock;
std::uint64_t WorkUs(WorkClock::time_point begin) {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(WorkClock::now() - begin).count());
}
struct TimedWork {
    std::uint64_t calls = 0, completedCalls = 0, elapsedUs = 0;
    V Json() const { return Object({{"calls", Number(calls)}, {"completedCalls", Number(completedCalls)}, {"elapsedUs", Number(elapsedUs)}}); }
};
struct WorkTimer {
    explicit WorkTimer(TimedWork* value) : work(value), begin(value ? WorkClock::now() : WorkClock::time_point{}) { if (work) ++work->calls; }
    ~WorkTimer() { if (work) work->elapsedUs += WorkUs(begin); }
    void Complete() { if (work) ++work->completedCalls; }
    TimedWork* work;
    WorkClock::time_point begin;
};
struct SnapshotReadWork {
    std::uint64_t requests = 0, successes = 0, reusedSuccesses = 0, captureReusedSuccesses = 0, pinFallbackReads = 0;
    TimedWork strictReads;
    PageVerificationStats* windowVerification = nullptr;
    PageVerificationStats pageVerification;
    V Json() const {
        return Object({{"snapshotRequests", Number(requests)}, {"snapshotSuccesses", Number(successes)},
            {"strictReadCalls", Number(strictReads.calls)}, {"strictDecodeSuccesses", Number(strictReads.completedCalls)},
            {"reusedSnapshotSuccesses", Number(reusedSuccesses)}, {"captureReusedSnapshotSuccesses", Number(captureReusedSuccesses)},
            {"pinFallbackReads", Number(pinFallbackReads)},
            {"strictReadElapsedUs", Number(strictReads.elapsedUs)}});
    }
};
bool AddWork(std::uint64_t& total, std::uint64_t value) noexcept {
    if (value > UINT64_MAX - total) return false;
    total += value; return true;
}
bool AddStage(ProcessImagePublishLiveTotals::Stage& total, const TimedWork& value) noexcept {
    return AddWork(total.calls, value.calls) && AddWork(total.completedCalls, value.completedCalls) && AddWork(total.elapsedUs, value.elapsedUs);
}
V TotalsStage(const ProcessImagePublishLiveTotals::Stage& value) {
    return Object({{"calls", Number(value.calls)}, {"completedCalls", Number(value.completedCalls)}, {"elapsedUs", Number(value.elapsedUs)}});
}
V TotalsBucket(const ProcessImagePublishLiveTotals::Bucket& value) {
    const auto& reads = value.reads;
    return Object({{"committedRounds", Number(value.committedRounds)}, {"publishCompletedRounds", Number(value.publishCompletedRounds)},
        {"elapsedUs", Number(value.elapsedUs)}, {"sourceReads", Object({{"snapshotRequests", Number(reads.requests)},
            {"snapshotSuccesses", Number(reads.successes)}, {"strictReadCalls", Number(reads.strictReads.calls)},
            {"strictDecodeSuccesses", Number(reads.strictReads.completedCalls)}, {"reusedSnapshotSuccesses", Number(reads.reusedSuccesses)},
            {"captureReusedSnapshotSuccesses", Number(reads.captureReusedSuccesses)},
            {"pinFallbackReads", Number(reads.pinFallbackReads)}, {"strictReadElapsedUs", Number(reads.strictReads.elapsedUs)}})},
        {"sourceValidation", TotalsStage(value.stages[0])}, {"comparison", TotalsStage(value.stages[1])},
        {"indexWriteFlush", TotalsStage(value.stages[2])}, {"indexStrictReadback", TotalsStage(value.stages[3])}});
}
V PublishTotals(const ProcessImagePublishLiveTotals& value) noexcept try {
    return Object({{"kind", Text("image-follow-publish-totals-v1")},
        {"scope", Text("strictly-committed-publish-only;not-capture-or-disk-io")}, {"unit", Text("microseconds")},
        {"exact", V::makeBool(value.exact)}, {"unavailableReason", value.exact ? V{} : Text("counter-overflow")},
        {"lastCommittedRound", Number(value.lastCommittedRound)}, {"lastCommittedOrdinal", Number(value.lastCommittedOrdinal)},
        {"counts", value.exact ? Object({{"committedRounds", Number(value.committedRounds)},
            {"publishCompletedRounds", Number(value.publishCompletedRounds)}, {"comparisonCompletedRounds", Number(value.comparisonCompletedRounds)},
            {"nonInitialComparisonIncompleteRounds", Number(value.nonInitialComparisonIncompleteRounds)}}) : V{}},
        {"byComparisonState", value.exact ? Object({{"initial", TotalsBucket(value.states[0])}, {"complete", TotalsBucket(value.states[1])},
            {"interrupted", TotalsBucket(value.states[2])}, {"unavailable", TotalsBucket(value.states[3])}}) : V{}}});
} catch (...) { return {}; } // Allocation failure means unavailable JSON, never fabricated totals.
// Only the scalar measurements survive Publish. No snapshot, pin or pool is a
// member of the live scanner, and optional diagnostic allocation cannot fail it.
struct PublishWorkReport {
    PublishWorkReport(V& output, ProcessImagePublishLiveTotals& totals, std::uint64_t attemptRound)
        : destination(output), cumulative(totals), round(attemptRound), begin(WorkClock::now()) { destination = {}; }
    ~PublishWorkReport() noexcept {
        const auto elapsed = WorkUs(begin);
        Accumulate(elapsed); // Allocation-free, before optional latest JSON construction.
        if (reads.windowVerification) reads.windowVerification->Add(reads.pageVerification);
        try {
            Evidence::JsonObject fields{{"kind", Text("image-follow-publish-work-v1")},
                {"scope", Text("latest-publish-only;not-capture-or-disk-io")}, {"unit", Text("microseconds")},
                {"attemptRound", Number(round)}, {"indexCommitted", V::makeBool(indexCommitted)},
                {"completed", V::makeBool(completed)}, {"comparisonCompleted", V::makeBool(comparisonCompleted)},
                {"elapsedUs", Number(elapsed)}, {"sourceReads", reads.Json()},
                {"sourceValidation", validation.Json()}, {"comparison", comparison.Json()},
                {"indexWriteFlush", write.Json()}, {"indexStrictReadback", readback.Json()},
                {"retainedSnapshotsAtIndexWrite", Number(retainedSnapshots)},
                {"retainedPinHandlesAtIndexWrite", Number(retainedHandles)}};
            if (reads.windowVerification) {
                const auto& stats = reads.pageVerification;
                fields.emplace_back("pageVerification", Object({
                    {"parallelBlocks", Number(stats.parallelBlocks)}, {"parallelPages", Number(stats.parallelPages)},
                    {"overlapUs", Number(stats.overlapUs)}, {"serialPages", Number(stats.serialPages)}}));
            }
            destination = Object(std::move(fields));
        } catch (...) { destination = {}; }
    }
    void Accumulate(std::uint64_t elapsed) noexcept {
        if (!indexCommitted) return;
        cumulative.lastCommittedRound = round;
        cumulative.lastCommittedOrdinal = committedOrdinal;
        if (!cumulative.exact) return;
        auto next = cumulative; // Fixed-size value copy: overflow never exposes a partially updated sum.
        auto& bucket = next.states[committedState];
        const bool okay = AddWork(next.committedRounds, 1) && AddWork(next.publishCompletedRounds, completed ? 1 : 0) &&
            AddWork(next.comparisonCompletedRounds, committedState == 1 ? 1 : 0) &&
            AddWork(next.nonInitialComparisonIncompleteRounds, committedState > 1 ? 1 : 0) &&
            AddWork(bucket.committedRounds, 1) && AddWork(bucket.publishCompletedRounds, completed ? 1 : 0) &&
            AddWork(bucket.elapsedUs, elapsed) && AddWork(bucket.reads.requests, reads.requests) &&
            AddWork(bucket.reads.successes, reads.successes) && AddWork(bucket.reads.reusedSuccesses, reads.reusedSuccesses) &&
            AddWork(bucket.reads.captureReusedSuccesses, reads.captureReusedSuccesses) &&
            AddWork(bucket.reads.pinFallbackReads, reads.pinFallbackReads) && AddStage(bucket.reads.strictReads, reads.strictReads) &&
            AddStage(bucket.stages[0], validation) && AddStage(bucket.stages[1], comparison) &&
            AddStage(bucket.stages[2], write) && AddStage(bucket.stages[3], readback);
        if (okay) cumulative = next;
        else cumulative.exact = false;
    }
    V& destination;
    ProcessImagePublishLiveTotals& cumulative;
    std::uint64_t round;
    WorkClock::time_point begin;
    SnapshotReadWork reads;
    TimedWork validation, comparison, write, readback;
    std::uint64_t retainedSnapshots = 0, retainedHandles = 0;
    std::uint64_t committedOrdinal = 0;
    std::size_t committedState = 3;
    bool indexCommitted = false, completed = false, comparisonCompleted = false;
};
struct HistoryReadBudget {
    static constexpr std::size_t maxBytes = 64U * 1024U * 1024U, maxEntries = 16, maxHandles = 128;
    std::size_t bytes = 0, entries = 0, handles = 0;
};
struct PinnedHistorySnapshot {
    ArchivedMemorySnapshot value;
    // Keep the owner's slot ineligible for eviction and fully charged, even
    // when a dependent snapshot is leased across a yield or the pool clears.
    std::shared_ptr<const PinnedHistorySnapshot> directoryOwner;
    ProjectRawContinuation pin;
    std::shared_ptr<HistoryReadBudget> budget;
    std::size_t bytes = 0, handles = 0;
    bool captureOrigin = false;
    ~PinnedHistorySnapshot() {
        if (budget) { budget->bytes -= bytes; --budget->entries; budget->handles -= handles; }
    }
};
struct SnapshotAccess {
    ArchivedMemorySnapshot local;
    std::shared_ptr<const PinnedHistorySnapshot> held;
    bool reused = false;
    bool captureOrigin = false;
    const ArchivedMemorySnapshot* operator->() const { return held ? &held->value : &local; }
    const ArchivedMemorySnapshot& operator*() const { return *operator->(); }
};
// One history request or Publish transaction owns this bounded pool. A lease
// owns its exact pin and immutable bytes, including across the original yields.
class HistorySnapshotReads {
public:
    enum class Scope { Publish, History };
    HistorySnapshotReads(const ProjectDocument& project, std::string_view sample, Scope scope = Scope::Publish) noexcept
        : project_(project), sample_(sample), scope_(scope) {
        try { budget_ = std::make_shared<HistoryReadBudget>(); } catch (const std::bad_alloc&) {}
    }
    bool Matches(const ProjectDocument& project, std::string_view sample) const { return &project == &project_ && sample == sample_; }
    void BindWork(SnapshotReadWork* work) { work_ = work; }
    void Request() { if (work_) ++work_->requests; }
    void Validated(const SnapshotAccess& value) {
        if (work_) {
            ++work_->successes;
            if (value.reused) { ++work_->reusedSuccesses; if (value.captureOrigin) ++work_->captureReusedSuccesses; }
        }
    }
    void Release() { Clear(); }
    std::size_t RetainedSnapshots() const { return budget_ ? budget_->entries : 0; }
    std::size_t RetainedHandles() const { return budget_ ? budget_->handles : 0; }
    // A completed return comparison needs A and C again next round. Refresh
    // existing slots only. A hit still has to pass Read and Snapshot in full.
    void PreferReturnSource(std::uint64_t ordinal) noexcept {
        for (auto& slot : slots_) if (slot.value && slot.ordinal == ordinal) {
            slot.used = ++clock_;
            break;
        }
    }
    // Only CaptureRound's opaque writer-produced token reaches this internal
    // admission. It shares the same budget and slots as subsequent strict reads.
    void RetainCapture(std::uint64_t ordinal, std::optional<std::uint64_t> previous,
        ArchivedMemorySnapshot&& snapshot, const ProjectRawContinuation& pin) noexcept try {
        if (!budget_ || !ordinal || !previous || *previous == UINT64_MAX || snapshot.firstSequence != *previous + 1 ||
            !snapshot.imageFollowIndex.isNull() || !pin.RetainedHandleCount()) return;
        bool matches = false;
        if (!project_.CheckRawContinuation(pin, sample_, ordinal, ProjectEvidenceLane::MemorySnapshots,
            snapshot.boundary.lastSequence, matches) || !matches) return;
        for (const auto& slot : slots_) if (slot.value && slot.ordinal == ordinal) return;
        std::size_t bytes = sizeof(PinnedHistorySnapshot);
        const auto handles = pin.RetainedHandleCount();
        if (!Cost(snapshot, pin, bytes) || handles > HistoryReadBudget::maxHandles || !MakeRoom(bytes, handles)) return;
        auto value = std::make_shared<PinnedHistorySnapshot>();
        value->value = std::move(snapshot); value->pin = pin; value->captureOrigin = true;
        value->bytes = bytes; value->handles = handles; value->budget = budget_;
        budget_->bytes += bytes; ++budget_->entries; budget_->handles += handles;
        for (auto& slot : slots_) if (!slot.value) { slot = {ordinal, ++clock_, std::move(value)}; break; }
    } catch (...) {} // Optional retention cannot change the producer or hide a later strict read error.
    ProjectResult Read(std::uint64_t ordinal, std::optional<std::uint64_t> previous, SnapshotAccess& out) {
        out.held.reset(); out.local = {}; out.reused = false; out.captureOrigin = false;
        if (!budget_) return ReadStrict(ordinal, previous, out.local);
        for (auto& slot : slots_) if (slot.value && slot.ordinal == ordinal) {
            bool matches = false;
            if (const auto status = project_.CheckRawContinuation(slot.value->pin, sample_, ordinal,
                ProjectEvidenceLane::MemorySnapshots, slot.value->value.boundary.lastSequence, matches); !status) return status;
            if (matches && (!previous || (*previous != UINT64_MAX && slot.value->value.firstSequence == *previous + 1))) {
                slot.used = ++clock_; out.held = slot.value; out.reused = true; out.captureOrigin = slot.value->captureOrigin; return {};
            }
            // Stale context or a different requested chain must use the original
            // read, which preserves its exact boundary/error interpretation.
            slot.value.reset();
            break;
        }
        // Same-lane segments have the same path depth. Only pay for directory
        // identity checks if an ordinary independent pin would force eviction.
        // A capture always holds its own chain. Offline, a previously decoded
        // independent segment can also own the chain for this request only.
        std::shared_ptr<const PinnedHistorySnapshot> owner;
        for (const auto& slot : slots_) {
            if (!slot.value || slot.value->directoryOwner ||
                (scope_ == Scope::Publish && !slot.value->captureOrigin) ||
                slot.value->handles <= HistoryReadBudget::maxHandles - budget_->handles) continue;
            if (!owner || slot.value->bytes < owner->bytes) owner = slot.value;
        }
        ProjectRawContinuation pin;
        ProjectResult status;
        try { status = ReadStrict(ordinal, previous, out.local, &pin, owner ? &owner->pin : nullptr); }
        catch (const std::bad_alloc&) {
            owner.reset(); Clear(); out.local = {};
            if (work_) ++work_->pinFallbackReads;
            return ReadStrict(ordinal, previous, out.local);
        }
        if (!status && std::string_view(status.detail) == "archiveContinuationPin") {
            pin.reset(); out.local = {};
            if (work_) ++work_->pinFallbackReads;
            return ReadStrict(ordinal, previous, out.local);
        }
        if (!status) return status;
        if (!out.local.imageFollowIndex.isNull() || !pin.RetainedHandleCount()) return {};
        if (owner && !pin.SharesDirectoriesWith(owner->pin)) owner.reset(); // Original independent-pin LRU fallback.
        std::size_t bytes = sizeof(PinnedHistorySnapshot), handles = pin.RetainedHandleCount();
        if (!Cost(out.local, pin, bytes, scope_ == Scope::History) || handles > HistoryReadBudget::maxHandles ||
            (scope_ == Scope::History && owner && owner->bytes > HistoryReadBudget::maxBytes - bytes) ||
            !MakeRoom(bytes, handles)) return {};
        std::shared_ptr<PinnedHistorySnapshot> value;
        try { value = std::make_shared<PinnedHistorySnapshot>(); }
        catch (const std::bad_alloc&) { return {}; } // Cache allocation never grants or removes a strict result.
        value->value = std::move(out.local); value->pin = std::move(pin);
        value->directoryOwner = std::move(owner);
        value->bytes = bytes; value->handles = handles; value->budget = budget_;
        budget_->bytes += bytes; ++budget_->entries; budget_->handles += handles;
        for (auto& slot : slots_) if (!slot.value) { slot = {ordinal, ++clock_, value}; out.held = std::move(value); break; }
        return {};
    }
private:
    ProjectResult ReadStrict(std::uint64_t ordinal, std::optional<std::uint64_t> previous,
        ArchivedMemorySnapshot& out, ProjectRawContinuation* pin = nullptr, const ProjectRawContinuation* owner = nullptr) {
        WorkTimer timer(work_ ? &work_->strictReads : nullptr);
        PageVerificationStats measured;
        const bool parallel = work_ && work_->windowVerification;
        const auto status = pin && (owner || parallel)
            ? ReadMemorySnapshotForPublish(project_, sample_, ordinal, previous, out, *pin, owner, parallel ? &measured : nullptr)
            : ReadMemorySnapshot(project_, sample_, ordinal, previous, out, pin);
        if (status) {
            timer.Complete();
            if (parallel) {
                // Pin/resource fallback keeps the original no-pin serial reader.
                if (!pin) measured.serialPages = out.pages.size();
                work_->pageVerification.Add(measured);
            }
        }
        return status;
    }
    struct Slot { std::uint64_t ordinal = 0, used = 0; std::shared_ptr<const PinnedHistorySnapshot> value; };
    static bool Add(std::size_t& used, std::size_t amount) {
        if (amount > HistoryReadBudget::maxBytes - used) return false;
        used += amount; return true;
    }
    static bool JsonCost(const V& value, std::size_t& used, const V* sharedField = nullptr) {
        const auto text = value.textView();
        if (text.size() > HistoryReadBudget::maxBytes / 2 || !Add(used, sizeof(V) + 16 + text.size() * 2)) return false;
        if (const auto* array = value.asArray()) {
            if (array->capacity() > HistoryReadBudget::maxBytes / sizeof(V) || !Add(used, array->capacity() * sizeof(V))) return false;
            for (const auto& item : *array) if (!JsonCost(item, used)) return false;
        }
        if (const auto* object = value.asObject()) {
            if (object->capacity() > HistoryReadBudget::maxBytes / sizeof(Evidence::JsonObject::value_type) ||
                !Add(used, object->capacity() * sizeof(Evidence::JsonObject::value_type))) return false;
            for (const auto& [key, item] : *object) {
                if (!Add(used, key.capacity() + 1)) return false;
                // Count both keys and both value slots. Only the backing
                // object already charged under mappingBefore is shared.
                if (&item == sharedField) {
                    if (!Add(used, sizeof(V) + 16)) return false;
                } else if (!JsonCost(item, used)) return false;
            }
        }
        return true;
    }
    static bool Cost(const ArchivedMemorySnapshot& value, const ProjectRawContinuation& pin, std::size_t& used,
        bool sharePageObjects = false) {
        if (value.pages.capacity() > HistoryReadBudget::maxBytes / sizeof(ArchivedMemoryPage) ||
            !Add(used, value.pages.capacity() * sizeof(ArchivedMemoryPage)) || !Add(used, pin.RetainedBytes()) ||
            !Add(used, value.sha256.capacity() + 1) || !JsonCost(value.plan, used) || !JsonCost(value.end, used)) return false;
        if (value.readBackend && !Add(used, value.readBackend->capacity() + 1)) return false;
        for (const auto& page : value.pages) {
            const V* shared = nullptr;
            if (sharePageObjects) {
                // The strict fixed-format reader stores byte-identical mappings
                // in one immutable object. Equal text in distinct objects does
                // not qualify, and nothing is deduplicated across snapshots.
                const auto* before = page.metadata.find("mappingBefore");
                const auto* after = page.metadata.find("mappingAfter");
                if (before && after && before->asObject() && before->asObject() == after->asObject()) shared = after;
            }
            if (!Add(used, page.bytes.capacity() + 1) || !JsonCost(page.metadata, used, shared)) return false;
            if (page.readObservation && (!Add(used, page.readObservation->bytes.capacity() + 1) || !JsonCost(page.readObservation->metadata, used))) return false;
        }
        return true;
    }
    bool MakeRoom(std::size_t bytes, std::size_t handles) {
        while (budget_->entries >= HistoryReadBudget::maxEntries || budget_->bytes > HistoryReadBudget::maxBytes - bytes ||
            budget_->handles > HistoryReadBudget::maxHandles - handles) {
            Slot* oldest = nullptr;
            for (auto& slot : slots_) if (slot.value && slot.value.use_count() == 1 && (!oldest || slot.used < oldest->used)) oldest = &slot;
            if (!oldest) return false;
            oldest->value.reset();
        }
        return true;
    }
    void Clear() { for (auto& slot : slots_) slot.value.reset(); }
    const ProjectDocument& project_; std::string_view sample_;
    Scope scope_;
    SnapshotReadWork* work_ = nullptr;
    std::shared_ptr<HistoryReadBudget> budget_;
    std::array<Slot, HistoryReadBudget::maxEntries> slots_{};
    std::uint64_t clock_ = 0;
};
struct PublishReadBinding {
    explicit PublishReadBinding(HistorySnapshotReads& value, SnapshotReadWork& work) : reads(value) { reads.BindWork(&work); }
    ~PublishReadBinding() { reads.Release(); reads.BindWork(nullptr); }
    HistorySnapshotReads& reads;
};
ProjectResult Snapshot(const ProjectDocument& project, std::string_view sample, const V& scan,
    const V& row, SnapshotAccess& out, HistorySnapshotReads* reads = nullptr) {
    const bool pooled = reads && reads->Matches(project, sample);
    if (pooled) reads->Request();
    std::uint64_t ordinal = 0;
    if (!s::GetNumber(row, "memoryOrdinal", ordinal) || !ordinal)
        return s::Failure(ProjectError::RecoveryRequired, "imageFollowMissingSnapshot");
    ProjectResult read;
    if (pooled) read = reads->Read(ordinal, std::nullopt, out);
    else { out.held.reset(); out.reused = false; out.captureOrigin = false; read = ReadMemorySnapshot(project, sample, ordinal, std::nullopt, out.local); }
    if (!read) return read;
    const auto* target = out->plan.find("target");
    std::string hash;
    if (!s::GetString(row, "memorySha256", hash) || hash != out->sha256 || !target ||
        N(*target, "pid") != N(scan, "pid") ||
        N(*target, "creationFileTime") != N(scan, "processCreationFileTime") ||
        out->range.base != N(row, "allocationBase") || out->range.length != N(row, "bytes"))
        return s::Failure(ProjectError::Corrupt, "imageFollowSnapshotCoordinate");
    if (pooled) reads->Validated(out);
    return {};
}
bool SameObject(const V& before, const V& after) {
    for (const auto key : {"projectId", "sampleId", "pid", "processCreationFileTime"})
        if (Evidence::WriteJson(Field(before, key)) != Evidence::WriteJson(Field(after, key))) return false;
    return true;
}
using GapHistory = ProcessImageGapHistory;
ProjectResult AdvanceGap(const V& row, const ArchivedMemorySnapshot* snapshot,
    const GapHistory* previous, GapHistory& next, const std::atomic_bool* cancel);

// V2 scheduling may retain a sample across an attempted, empty capture. Check
// the committed sources before a summary can seed/retain the next baseline.
// This is also applied to unselected history rounds, which affect that state.
ProjectResult CheckUnsampledSources(const ProjectDocument& project, std::string_view sample, const V& scan,
    HistorySnapshotReads* reads, const GapHistory* previous, GapHistory& next, const std::atomic_bool* cancel) {
    if (!s::IsString(scan, "contentComparisonSource", "sampled-baseline-after-unsampled-v2") &&
        !PartialMode(scan)) return {};
    for (const auto& row : Rows(scan)) {
        SnapshotAccess snapshot, baseline;
        const bool sampled = row.find("memoryOrdinal") != nullptr;
        // Deferred rows carry the already checked schedule reference, not a new
        // sample/summary. Do not reread every retained allocation on each pass.
        if (!sampled) {
            if (RepeatedMode(scan) && previous && B(row, "captureDeferred") && !B(row, "captureAttempted")) {
                if (const auto status = AdvanceGap(row, nullptr, previous, next, cancel); !status) return status;
            }
            continue;
        }
        if (sampled) {
            if (const auto read = Snapshot(project, sample, scan, row, snapshot, reads); !read) return read;
            const auto* summary = row.find("analysisSummary");
            if (!summary) summary = row.find("analysis");
            if (summary && N(*summary, "sampledBytes") != snapshot->capturedBytes)
                return s::Failure(ProjectError::Corrupt, "imageFollowSampledSummarySource");
            if (RepeatedMode(scan)) {
                if (const auto status = AdvanceGap(row, &*snapshot, previous, next, cancel); !status) return status;
            }
        }
        if (const auto* prior = row.find("revisitOf"); prior && prior->asObject()) {
            if (const auto read = Snapshot(project, sample, scan, *prior, baseline, reads); !read) return read;
            if (!baseline->capturedBytes || (sampled && (N(*prior, "memoryOrdinal") >= N(row, "memoryOrdinal") ||
                Evidence::WriteJson(Field(baseline->plan, "target")) != Evidence::WriteJson(Field(snapshot->plan, "target")))))
                return s::Failure(ProjectError::Corrupt, "imageFollowRevisitSource");
        }
        if (const auto* prior = row.find("supplementalRevisitOf"); prior && prior->asObject() && baseline->capturedBytes && baseline->unavailablePages &&
            PartialMode(scan)) {
            if (const auto read = Snapshot(project, sample, scan, *prior, baseline, reads); !read) return read;
            if (!baseline->capturedBytes || N(*prior, "memoryOrdinal") >= N(row, "memoryOrdinal") ||
                Evidence::WriteJson(Field(baseline->plan, "target")) != Evidence::WriteJson(Field(snapshot->plan, "target")))
                return s::Failure(ProjectError::Corrupt, "imageFollowSupplementSource");
        }
    }
    return {};
}
bool NoObservedBytes(const ArchivedMemorySnapshot& snapshot) {
    if (snapshot.pages.empty() || snapshot.capturedBytes || snapshot.observedReadBytes || snapshot.completeRange) return false;
    for (const auto& page : snapshot.pages) {
        std::uint64_t returned = 0;
        const auto* count = page.metadata.find("returnedBytes");
        if (!page.bytes.empty() || page.readObservation || s::IsString(page.metadata, "state", "sampled") ||
            (count && (count->tryGetU64(returned) || s::GetNumber(page.metadata, "returnedBytes", returned)) && returned)) return false;
    }
    return true;
}
bool ZeroByteFailure(const ArchivedMemoryPage& page) {
    std::uint64_t returned = 0;
    const auto* count = page.metadata.find("returnedBytes");
    return page.bytes.empty() && !page.readObservation && !s::IsString(page.metadata, "state", "sampled") &&
        !(count && (count->tryGetU64(returned) || s::GetNumber(page.metadata, "returnedBytes", returned)) && returned);
}
V ByteRange(std::uint64_t base, std::uint64_t bytes) { return Object({{"base", Number(base)}, {"bytes", Number(bytes)}}); }
// Only the round publisher consumes counts alone. History and independent
// comparisons still emit every run, preserving boundaries and original order.
enum class ComparisonOutput { Summary, Details };
struct FollowComparison {
    bool details;
    ProjectResult Compare(std::uint64_t base, std::string_view before, std::string_view after,
        std::uint64_t& changed, Evidence::JsonArray& ranges) const {
        const auto status = Detection::CountPassiveImageByteDifferences(base, before, after, changed,
            [&](std::uint64_t address, std::size_t length) {
                if (!details) return;
                ranges.push_back(ByteRange(address, length));
#ifdef DELTA_FULL_FREEZE
                ++comparisonDiagnostics.materializedRanges;
#endif
            });
#ifdef DELTA_FULL_FREEZE
        if (status) {
            comparisonDiagnostics.comparedBytes += before.size();
            comparisonDiagnostics.changedBytes += changed;
        }
#endif
        return status;
    }
};
Evidence::JsonObject ByteCounts(std::uint64_t compared, std::uint64_t changed) {
    return {{"comparedBytes", Number(compared)}, {"changedBytes", compared ? Number(changed) : V{}}};
}
struct ComparisonScope {
    FollowComparison output;
    std::size_t count = 0;
    Evidence::JsonArray ranges;
    void Include(std::uint64_t begin, std::uint64_t bytes) {
        ++count;
        if (output.details) ranges.push_back(ByteRange(begin, bytes));
    }
};
bool MappingCovers(const V& mapping, std::uint64_t begin, std::uint64_t end) {
    const auto* region = mapping.find("region");
    return region && N(*region, "base") <= begin && N(*region, "bytes") >= end - N(*region, "base");
}
bool SupplementLayout(const ArchivedMemoryPage& a, const ArchivedMemoryPage& b, const ArchivedMemoryPage& c,
    std::uint64_t begin, std::uint64_t end) {
    for (const auto name : {"mappingBefore", "mappingAfter"}) {
        const auto* x = a.metadata.find(name); const auto* y = b.metadata.find(name); const auto* z = c.metadata.find(name);
        if (y && y->isNull() && std::string_view(name) == "mappingAfter" &&
            s::IsString(b.metadata, "state", "not-readable") && s::IsNull(b.metadata, "returnedBytes") &&
            s::IsNull(b.metadata, "readBeginQpc") && s::IsNull(b.metadata, "readEndQpc") && !b.readObservation)
            y = b.metadata.find("mappingBefore"); // Actual pre-read rejection: constrain only its observed before, never fabricate after.
        if (!x || !y || !z || !x->asObject() || !y->asObject() || !z->asObject() ||
            !SameArchivedMemoryMapping(*x, *z) || !MappingCovers(*x, begin, end) || !MappingCovers(*y, begin, end)) return false;
        // B's protection and query-region partition can differ (e.g. NOACCESS).
        // Retain those original observations; they never certify continuity.
        for (const auto key : {"allocationBase", "state", "type", "allocationProtection"})
            if (Evidence::WriteJson(Field(*x, key)) != Evidence::WriteJson(Field(*y, key))) return false;
    }
    return true;
}
// A neighbouring page can split or merge the queried region. Require the
// entire compared interval and all five attributes on both sides of each read.
bool SamePageLayout(const ArchivedMemoryPage& x, const ArchivedMemoryPage& y,
    std::uint64_t begin, std::uint64_t end) {
    for (const auto name : {"mappingBefore", "mappingAfter"}) {
        const auto* a = x.metadata.find(name); const auto* z = y.metadata.find(name);
        if (!a || !z || !a->asObject() || !z->asObject() ||
            !MappingCovers(*a, begin, end) || !MappingCovers(*z, begin, end)) return false;
        for (const auto key : {"allocationBase", "state", "type", "protection", "allocationProtection"}) {
            const auto* left = a->find(key);
            const auto* right = z->find(key);
            if (!left || !right || !SameArchivedMemoryMapping(*left, *right)) return false;
        }
    }
    return true;
}
ProjectResult MiddleStableBytes(const V& bCoordinate, const V& cCoordinate, const ArchivedMemorySnapshot& b,
    const ArchivedMemorySnapshot& c, V& out, const std::atomic_bool* cancel, FollowComparison output) {
    std::uint64_t be = 0, cb = 0, fb = 0, fc = 0, compared = 0, changed = 0;
    const bool ordered = b.range == c.range && s::GetNumber(b.end, "endQpc", be) && be && s::GetNumber(c.end, "beginQpc", cb) && cb > be &&
        s::GetNumber(b.plan, "qpcFrequency", fb) && fb && s::GetNumber(c.plan, "qpcFrequency", fc) && fb == fc;
    Evidence::JsonArray ranges, deltas, uncovered;
    std::size_t i = 0, j = 0;
    if (ordered) while (i < b.pages.size() && j < c.pages.size()) {
        if (Cancelled(cancel)) return Canceled();
        const auto& x = b.pages[i]; const auto& y = c.pages[j];
        const auto begin = (std::max)(x.range.base, y.range.base);
        const auto end = (std::min)(x.range.base + x.range.length, y.range.base + y.range.length);
        if (begin < end && x.bytes.size() == x.range.length && y.bytes.size() == y.range.length &&
            SamePageLayout(x, y, begin, end)) {
            std::uint64_t difference = 0;
            const auto status = output.Compare(begin,
                std::string_view(x.bytes).substr(static_cast<std::size_t>(begin - x.range.base), static_cast<std::size_t>(end - begin)),
                std::string_view(y.bytes).substr(static_cast<std::size_t>(begin - y.range.base), static_cast<std::size_t>(end - begin)), difference, deltas);
            if (!status) return status;
            compared += end - begin; changed += difference;
            if (output.details) ranges.push_back(ByteRange(begin, end - begin));
        }
        if (x.range.base + x.range.length <= y.range.base + y.range.length) ++i; else ++j;
    }
    if (!output.details) { out = Object(ByteCounts(compared, changed)); return {}; }
    std::size_t at = 0;
    for (const auto& page : b.pages) if (page.bytes.size() == page.range.length) {
        auto position = page.range.base; const auto end = position + page.range.length;
        while (at < ranges.size() && N(ranges[at], "base") + N(ranges[at], "bytes") <= position) ++at;
        for (auto k = at; k < ranges.size() && N(ranges[k], "base") < end; ++k) {
            if (N(ranges[k], "base") > position) uncovered.push_back(ByteRange(position, N(ranges[k], "base") - position));
            position = N(ranges[k], "base") + N(ranges[k], "bytes");
        }
        if (position < end) uncovered.push_back(ByteRange(position, end - position));
    }
    out = Object({{"before", Coordinate(bCoordinate)}, {"after", Coordinate(cCoordinate)}, {"stableSourceBytes", Number(b.capturedBytes)},
        {"comparedBytes", Number(compared)}, {"changedBytes", compared ? Number(changed) : V{}},
        {"comparedRanges", V::makeArray(std::move(ranges))}, {"changedRanges", V::makeArray(std::move(deltas))},
        {"uncoveredStableRanges", V::makeArray(std::move(uncovered))}, {"queryRegionGeometryMayDiffer", V::makeBool(true)},
        {"attribution", Attribution()}});
    return {};
}
ProjectResult UncoveredIntervals(const ComparisonScope& failed, const Evidence::JsonArray& comparedRanges,
    Evidence::JsonArray& uncovered, const std::atomic_bool* cancel) {
    std::size_t at = 0;
    for (std::size_t index = 0; index < failed.count; ++index) {
        if (Cancelled(cancel)) return Canceled();
        if (!failed.output.details) continue; // Same cancellation boundary, no range documents to subtract.
        const auto& range = failed.ranges[index];
        auto position = N(range, "base"); const auto end = position + N(range, "bytes");
        while (at < comparedRanges.size() && N(comparedRanges[at], "base") + N(comparedRanges[at], "bytes") <= position) ++at;
        for (auto i = at; i < comparedRanges.size() && N(comparedRanges[i], "base") < end; ++i) {
            const auto begin = N(comparedRanges[i], "base");
            if (begin > position) uncovered.push_back(ByteRange(position, begin - position));
            position = begin + N(comparedRanges[i], "bytes");
        }
        if (position < end) uncovered.push_back(ByteRange(position, end - position));
    }
    return {};
}

// The decoder has checked the raw prefix against its page, byte count and digest.
// It supplies only an exclusion boundary. Its contents never enter a byte comparison.
std::uint64_t ShortReadPrefix(const ArchivedMemoryPage& page) {
    if (!page.readObservation || !s::IsString(page.metadata, "state", "read-failed")) return 0;
    const auto length = page.readObservation->bytes.size();
    return length && length < page.range.length && N(page.metadata, "returnedBytes") == length ? length : 0;
}
bool ShortReadLayout(const ArchivedMemoryPage& page) {
    const auto* before = page.metadata.find("mappingBefore");
    const auto* after = page.metadata.find("mappingAfter");
    return before && after && before->asObject() && after->asObject() &&
        SameArchivedMemoryMapping(*before, *after) &&
        MappingCovers(*before, page.range.base, page.range.base + page.range.length);
}
bool ReadWithinRound(const ArchivedMemoryPage& page, const ArchivedMemorySnapshot& snapshot) {
    if (s::IsNull(page.metadata, "readBeginQpc") || s::IsNull(page.metadata, "readEndQpc") ||
        s::IsNull(snapshot.end, "beginQpc") || s::IsNull(snapshot.end, "endQpc")) return false;
    const auto begin = N(page.metadata, "readBeginQpc"), end = N(page.metadata, "readEndQpc");
    return begin && begin >= N(snapshot.end, "beginQpc") && end >= begin && end <= N(snapshot.end, "endQpc");
}
// Suffix comparisons use only stable endpoint bytes. The failed reads identify
// excluded prefixes; they do not supply bytes or increase the original coverage.
struct SuffixComparison {
    ComparisonScope scope;
    Evidence::JsonArray comparedRanges, changes;
    std::uint64_t excluded = 0, bytes = 0, compared = 0, changed = 0;

    void Include(std::uint64_t base, std::uint64_t begin, std::uint64_t end) {
        if (begin >= end) return;
        excluded += begin - base;
        bytes += end - begin;
        scope.Include(begin, end - begin);
    }

    void Record(std::uint64_t begin, std::uint64_t end, std::uint64_t delta) {
        compared += end - begin;
        changed += delta;
        if (scope.output.details) comparedRanges.push_back(ByteRange(begin, end - begin));
    }

    ProjectResult Append(Evidence::JsonObject& fields, const std::atomic_bool* cancel, bool repeated) {
        if (!bytes) return {};
        Evidence::JsonArray missing;
        if (const auto status = UncoveredIntervals(scope, comparedRanges, missing, cancel); !status) return status;
        if (!scope.output.details) {
            fields.emplace_back("unreturnedSuffixComparison", Object(ByteCounts(compared, changed)));
            return {};
        }
        fields.emplace_back("unreturnedSuffixComparison", Object({
            {"kind", Text(repeated ? "repeated-short-read-suffix-comparison-v1" : "short-read-suffix-comparison-v1")},
            {"state", Text(!compared ? "unavailable" : compared == bytes ? "compared" : "partial")},
            {repeated ? "excludedOverlapBytes" : "prefixBytes", Number(excluded)}, {"suffixBytes", Number(bytes)},
            {"comparedBytes", Number(compared)}, {"changedBytes", compared ? Number(changed) : V{}},
            {"suffixRanges", V::makeArray(std::move(scope.ranges))},
            {"comparedRanges", V::makeArray(std::move(comparedRanges))},
            {"changedRanges", V::makeArray(std::move(changes))}, {"uncoveredRanges", V::makeArray(std::move(missing))},
            {"attribution", Attribution()}}));
        return {};
    }
};

// Only a pre-read rejection or a timed zero-byte read may accompany a short
// read. In particular a positive count without its verified prefix is a gap.
bool NoReturnedContent(const ArchivedMemoryPage& page) {
    if (!ZeroByteFailure(page)) return false;
    if (s::IsString(page.metadata, "state", "not-readable"))
        return s::IsNull(page.metadata, "returnedBytes") && s::IsNull(page.metadata, "mappingAfter") &&
            s::IsNull(page.metadata, "readBeginQpc") && s::IsNull(page.metadata, "readEndQpc");
    return s::IsString(page.metadata, "state", "read-failed") && !s::IsNull(page.metadata, "returnedBytes") &&
        N(page.metadata, "returnedBytes") == 0 && !s::IsNull(page.metadata, "readBeginQpc") && !s::IsNull(page.metadata, "readEndQpc");
}
std::optional<std::uint64_t> CommonSuffixBegin(const ArchivedMemoryPage& first, const ArchivedMemoryPage& second) {
    const auto x = ShortReadPrefix(first), y = ShortReadPrefix(second);
    if ((!x && !y) || (!x && !NoReturnedContent(first)) || (!y && !NoReturnedContent(second))) return std::nullopt;
    return (std::max)(first.range.base + x, second.range.base + y);
}
bool MiddleReadVerified(const ArchivedMemoryPage& page, const ArchivedMemorySnapshot& snapshot) {
    // A read rejected before the call has no read clock or after-mapping.
    // SupplementLayout still requires its original before-mapping.
    return s::IsString(page.metadata, "state", "not-readable") ||
        (ReadWithinRound(page, snapshot) && ShortReadLayout(page));
}

bool CompleteEndpoint(const ArchivedMemorySnapshot& snapshot) {
    return snapshot.completeRange && snapshot.capturedBytes == snapshot.range.length && snapshot.capturedBytes;
}
bool OrderedCapture(const GapHistory::Entry& prior, const V& row, const ArchivedMemorySnapshot& snapshot) {
    std::uint64_t begin = 0, end = 0, frequency = 0;
    return N(row, "memoryOrdinal") > prior.lastOrdinal && N(row, "bytes") == prior.bytes &&
        s::GetNumber(snapshot.end, "beginQpc", begin) && begin > prior.lastEnd &&
        s::GetNumber(snapshot.end, "endQpc", end) && end >= begin &&
        s::GetNumber(snapshot.plan, "qpcFrequency", frequency) && frequency == prior.frequency &&
        Evidence::WriteJson(Field(snapshot.plan, "target")) == prior.target;
}
// A pre-read rejection has only the before mapping. A failed read must also
// have an actual, matching after mapping and a clock inside the capture.
std::optional<std::uint64_t> ImageProtection(const ArchivedMemoryPage& page, std::uint64_t base) {
    const auto* mapping = page.metadata.find("mappingBefore");
    if (!mapping || !mapping->asObject() || N(*mapping, "allocationBase") != base ||
        N(*mapping, "state") != MEM_COMMIT || N(*mapping, "type") != MEM_IMAGE ||
        !MappingCovers(*mapping, page.range.base, page.range.base + page.range.length)) return std::nullopt;
    return N(*mapping, "allocationProtection");
}
ProjectResult AdvanceGap(const V& row, const ArchivedMemorySnapshot* snapshot,
    const GapHistory* previous, GapHistory& next, const std::atomic_bool* cancel) {
    if (Cancelled(cancel)) return Canceled();
    const auto base = N(row, "allocationBase");
    const auto* prior = previous ? previous->Find(base) : nullptr;
    if (!snapshot) {
        if (prior && N(row, "bytes") == prior->bytes) {
            auto& entry = next.entries[base];
            entry = *prior;
            for (auto& baseline : entry.baselines) ++baseline.deferred;
        }
        return {};
    }
    GapHistory::Entry entry;
    std::uint64_t start = 0;
    if (!s::GetNumber(snapshot->end, "beginQpc", start) || !start ||
        !s::GetNumber(snapshot->end, "endQpc", entry.lastEnd) || entry.lastEnd < start ||
        !s::GetNumber(snapshot->plan, "qpcFrequency", entry.frequency) || !entry.frequency) return {};
    entry.bytes = snapshot->range.length;
    entry.target = Evidence::WriteJson(Field(snapshot->plan, "target"));
    entry.lastOrdinal = N(row, "memoryOrdinal");
    if (CompleteEndpoint(*snapshot)) {
        // A full source implicitly covers the allocation until the first gap.
        entry.baselines.push_back({Coordinate(row), true, 0, 0, {}});
        next.entries.emplace(base, std::move(entry));
        return {};
    }
    std::vector<GapHistory::Interval> stable, missing;
    const auto include = [](auto& ranges, std::uint64_t begin, std::uint64_t end, std::uint64_t protection) {
        if (!ranges.empty() && ranges.back().end == begin && ranges.back().allocationProtection == protection)
            ranges.back().end = end;
        else ranges.push_back({begin, end, protection});
    };
    for (const auto& page : snapshot->pages) {
        if (Cancelled(cancel)) return Canceled();
        const auto end = page.range.base + page.range.length;
        if (!page.bytes.empty()) {
            const auto protection = ImageProtection(page, base);
            if (protection && page.bytes.size() == page.range.length &&
                ReadWithinRound(page, *snapshot) && ShortReadLayout(page))
                include(stable, page.range.base, end, *protection);
            continue;
        }
        const auto prefix = ShortReadPrefix(page);
        if ((!prefix && !NoReturnedContent(page)) || !MiddleReadVerified(page, *snapshot)) continue;
        const auto protection = ImageProtection(page, base);
        if (protection) include(missing, page.range.base + prefix, end, *protection);
    }
    if (prior && !missing.empty() && OrderedCapture(*prior, row, *snapshot)) {
        for (const auto& old : prior->baselines) {
            if (Cancelled(cancel)) return Canceled();
            std::vector<GapHistory::Interval> common;
            if (old.complete && !old.partial) common = std::move(missing); // Only source after a complete capture.
            else {
                auto first = missing.begin();
                for (const auto& interval : old.intervals) {
                    if (Cancelled(cancel)) return Canceled();
                    first = std::lower_bound(first, missing.end(), interval.begin, [](const auto& item, auto address) {
                        return item.end <= address;
                    });
                    for (auto it = first; it != missing.end() && it->begin < interval.end; ++it) {
                        if (it->allocationProtection == interval.allocationProtection)
                            include(common, (std::max)(interval.begin, it->begin),
                                (std::min)(interval.end, it->end), it->allocationProtection);
                    }
                }
            }
            if (!common.empty())
                entry.baselines.push_back({old.source, old.complete, old.partial + 1, old.deferred, std::move(common)});
        }
    }
    // Newly readable bytes are a source for future rounds only. Prefixes of
    // failed reads never become stable observations or inherit an older source.
    if (!stable.empty()) entry.baselines.push_back({Coordinate(row), false, 0, 0, std::move(stable)});
    if (!entry.baselines.empty()) next.entries.emplace(base, std::move(entry));
    return {};
}

ProjectResult CompareGapSource(const ProjectDocument& project, std::string_view sample,
    const V& scan, const V& row, const ArchivedMemorySnapshot& current, const GapHistory::Baseline& prior,
    const std::string& target, V& output, const std::atomic_bool* cancel, HistorySnapshotReads* reads, FollowComparison projection) {
    const bool partialRecovery = !CompleteEndpoint(current);
    if (partialRecovery) {
        // Do not reopen a potentially large baseline for every partial pass
        // while all missing pages are still unreadable. Failed prefixes do
        // not supply stable endpoint bytes.
        auto page = current.pages.begin();
        bool returned = false;
        for (const auto& gap : prior.intervals) {
            if (Cancelled(cancel)) return Canceled();
            page = std::lower_bound(page, current.pages.end(), gap.begin, [](const auto& item, auto address) {
                return item.range.base + item.range.length <= address;
            });
            while (page != current.pages.end() && page->range.base < gap.end) {
                if (Cancelled(cancel)) return Canceled();
                if (page->bytes.size() == page->range.length) { returned = true; break; }
                ++page;
            }
            if (returned) break;
        }
        if (!returned) return {};
    }
    SnapshotAccess original;
    if (const auto read = Snapshot(project, sample, scan, prior.source, original, reads); !read) return read;
    if (CompleteEndpoint(*original) != prior.complete || !original->capturedBytes || original->range != current.range ||
        Evidence::WriteJson(Field(original->plan, "target")) != target)
        return s::Failure(ProjectError::Corrupt, "imageFollowSustainedSource");
    ComparisonScope scope{projection};
    Evidence::JsonArray ranges, changes, uncovered;
    std::uint64_t compared = 0, changed = 0;
    std::size_t i = 0, j = 0;
    const auto skipEarlier = [](const auto& pages, std::size_t offset, std::uint64_t begin) {
        return static_cast<std::size_t>(std::lower_bound(pages.begin() + offset, pages.end(), begin,
            [](const auto& page, auto address) { return page.range.base + page.range.length <= address; }) - pages.begin());
    };
    for (const auto& gap : prior.intervals) {
        if (Cancelled(cancel)) return Canceled();
        scope.Include(gap.begin, gap.end - gap.begin);
        i = skipEarlier(original->pages, i, gap.begin);
        j = skipEarlier(current.pages, j, gap.begin);
        while (i < original->pages.size() && j < current.pages.size()) {
            if (Cancelled(cancel)) return Canceled();
            const auto& a = original->pages[i];
            const auto& c = current.pages[j];
            if (a.range.base >= gap.end || c.range.base >= gap.end) break;
            const auto aEnd = a.range.base + a.range.length, cEnd = c.range.base + c.range.length;
            const auto begin = (std::max)({gap.begin, a.range.base, c.range.base});
            const auto end = (std::min)({gap.end, aEnd, cEnd});
            if (begin < end && a.bytes.size() == a.range.length && c.bytes.size() == c.range.length &&
                ReadWithinRound(a, *original) && ReadWithinRound(c, current) &&
                ImageProtection(a, current.range.base) == gap.allocationProtection &&
                ImageProtection(c, current.range.base) == gap.allocationProtection &&
                ShortReadLayout(a) && ShortReadLayout(c) &&
                (partialRecovery || !prior.complete ? SamePageLayout(a, c, begin, end) :
                    SameArchivedMemoryMapping(*a.metadata.find("mappingBefore"), *c.metadata.find("mappingBefore")))) {
                std::uint64_t delta = 0;
                if (const auto status = projection.Compare(begin,
                    std::string_view(a.bytes).substr(static_cast<std::size_t>(begin - a.range.base), static_cast<std::size_t>(end - begin)),
                    std::string_view(c.bytes).substr(static_cast<std::size_t>(begin - c.range.base), static_cast<std::size_t>(end - begin)), delta, changes); !status)
                    return status;
                compared += end - begin; changed += delta;
                if (projection.details) ranges.push_back(ByteRange(begin, end - begin));
            }
            if (aEnd >= gap.end && cEnd >= gap.end) break;
            if (aEnd <= cEnd) ++i;
            if (cEnd <= aEnd) ++j;
        }
    }
    if (!compared) return {};
    if (const auto status = UncoveredIntervals(scope, ranges, uncovered, cancel); !status) return status;
    if (!projection.details) { output = Object(ByteCounts(compared, changed)); return {}; }
    Evidence::JsonObject result{
        {"kind", Text(prior.complete ? "sustained-unreturned-image-bytes-v1" : "partial-baseline-image-bytes-v1")},
        {"before", prior.source}, {"after", Coordinate(row)},
        {"intermediateCaptures", Number(prior.partial)}, {"deferredRounds", Number(prior.deferred)},
        {"beforeReadClock", original->end}, {"afterReadClock", current.end},
        {"unreturnedRanges", V::makeArray(std::move(scope.ranges))}, {"uncoveredRanges", V::makeArray(std::move(uncovered))},
        {"comparedBytes", Number(compared)}, {"changedBytes", Number(changed)},
        {"comparedRanges", V::makeArray(std::move(ranges))}, {"changedRanges", V::makeArray(std::move(changes))},
        {"attribution", Attribution()}};
    if (partialRecovery) result.emplace_back("partialRecovery", V::makeBool(true));
    if (partialRecovery || !prior.complete)
        result.emplace_back("queryRegionGeometryMayDiffer", V::makeBool(true));
    output = Object(std::move(result));
    return {};
}

ProjectResult CompareSustainedGap(const ProjectDocument& project, std::string_view sample,
    const V& scan, const V& row, const ArchivedMemorySnapshot& current, const GapHistory::Entry& entry,
    Evidence::JsonObject& fields, const std::atomic_bool* cancel, HistorySnapshotReads* reads, FollowComparison projection) {
    if (!current.capturedBytes || entry.baselines.empty() || entry.baselines.front().partial < 3 ||
        !OrderedCapture(entry, row, current)) return {};
    Evidence::JsonArray partial;
    for (const auto& source : entry.baselines) {
        if (source.partial < 3) break;
        if (Cancelled(cancel)) return Canceled();
        V result;
        if (const auto status = CompareGapSource(project, sample, scan, row, current, source, entry.target,
            result, cancel, reads, projection); !status) return status;
        if (result.isNull()) continue;
        if (source.complete) fields.emplace_back("sustainedGapComparison", std::move(result));
        else partial.push_back(std::move(result));
    }
    if (!partial.empty()) fields.emplace_back("partialBaselineComparisons", V::makeArray(std::move(partial)));
    return {};
}

ProjectResult PartialSupplement(const ProjectDocument& project, std::string_view sample, const V& scan,
    const V& aCoordinate, const V& bCoordinate, const V& cCoordinate,
    const ArchivedMemorySnapshot& b, const ArchivedMemorySnapshot& c, V& out, const std::atomic_bool* cancel,
    HistorySnapshotReads* reads, FollowComparison projection) {
    ComparisonScope failed{projection};
    Evidence::JsonArray diagnostics, comparedRanges, differences, uncovered;
    std::uint64_t failedBytes = 0, eligibleBytes = 0, compared = 0, changed = 0;
    SuffixComparison suffix{{projection}};
    for (const auto& page : b.pages) if (page.bytes.size() != page.range.length) {
        if (Cancelled(cancel)) return Canceled();
        failed.Include(page.range.base, page.range.length); failedBytes += page.range.length;
        if (ZeroByteFailure(page)) eligibleBytes += page.range.length;
        if (const auto prefix = ShortReadPrefix(page))
            suffix.Include(page.range.base, page.range.base + prefix, page.range.base + page.range.length);
        if (projection.details) diagnostics.push_back(Object({{"page", page.metadata}, {"hasReadObservation", V::makeBool(page.readObservation.has_value())},
            {"zeroByteFailureEligible", V::makeBool(ZeroByteFailure(page))}}));
    }
    std::string gap;
    SnapshotAccess a;
    if (Evidence::WriteJson(Field(b.plan, "target")) != Evidence::WriteJson(Field(c.plan, "target")))
        return s::Failure(ProjectError::Corrupt, "imageFollowSupplementIdentity");
    if (!aCoordinate.asObject()) gap = "previous-sampled-coordinate-unavailable";
    else {
        if (const auto read = Snapshot(project, sample, scan, aCoordinate, a, reads); !read) return read;
        if (!a->capturedBytes || N(aCoordinate, "allocationBase") != N(bCoordinate, "allocationBase") ||
            N(aCoordinate, "memoryOrdinal") >= N(bCoordinate, "memoryOrdinal") ||
            N(bCoordinate, "memoryOrdinal") >= N(cCoordinate, "memoryOrdinal"))
            return s::Failure(ProjectError::Corrupt, "imageFollowSupplementCoordinate");
        if (Evidence::WriteJson(Field(a->plan, "target")) != Evidence::WriteJson(Field(b.plan, "target")) ||
            Evidence::WriteJson(Field(b.plan, "target")) != Evidence::WriteJson(Field(c.plan, "target")))
            return s::Failure(ProjectError::Corrupt, "imageFollowSupplementIdentity");
        if (a->range != b.range || b.range != c.range) gap = "sampling-ranges-differ";
        else {
            std::uint64_t ae = 0, bb = 0, be = 0, cb = 0, fa = 0, fb = 0, fc = 0;
            const bool ordered = s::GetNumber(a->end, "endQpc", ae) && ae && s::GetNumber(b.end, "beginQpc", bb) && bb > ae &&
                s::GetNumber(b.end, "endQpc", be) && be >= bb && s::GetNumber(c.end, "beginQpc", cb) && cb > be &&
                s::GetNumber(a->plan, "qpcFrequency", fa) && fa && s::GetNumber(b.plan, "qpcFrequency", fb) && fa == fb &&
                s::GetNumber(c.plan, "qpcFrequency", fc) && fb == fc;
            if (!ordered) gap = "three-read-windows-unordered-or-unavailable";
        }
    }
    if (gap.empty()) {
        std::size_t i = 0, j = 0, k = 0;
        while (i < a->pages.size() && j < b.pages.size() && k < c.pages.size()) {
            if (Cancelled(cancel)) return Canceled();
            const auto& x = a->pages[i]; const auto& y = b.pages[j]; const auto& z = c.pages[k];
            const auto prefix = ShortReadPrefix(y);
            const auto begin = (std::max)({x.range.base, y.range.base + prefix, z.range.base});
            const auto end = (std::min)({x.range.base + x.range.length, y.range.base + y.range.length, z.range.base + z.range.length});
            const bool eligible = prefix ?
                ReadWithinRound(x, *a) && ReadWithinRound(y, b) && ReadWithinRound(z, c) &&
                ShortReadLayout(y) :
                ZeroByteFailure(y);
            if (begin < end && eligible && x.bytes.size() == x.range.length && z.bytes.size() == z.range.length &&
                SupplementLayout(x, y, z, begin, end)) {
                std::uint64_t delta = 0;
                if (const auto status = projection.Compare(begin,
                    std::string_view(x.bytes).substr(static_cast<std::size_t>(begin - x.range.base), static_cast<std::size_t>(end - begin)),
                    std::string_view(z.bytes).substr(static_cast<std::size_t>(begin - z.range.base), static_cast<std::size_t>(end - begin)),
                    delta, prefix ? suffix.changes : differences); !status) return status;
                if (prefix) suffix.Record(begin, end, delta);
                else {
                    compared += end - begin; changed += delta;
                    if (projection.details) comparedRanges.push_back(ByteRange(begin, end - begin));
                }
            }
            const auto next = (std::min)({x.range.base + x.range.length, y.range.base + y.range.length, z.range.base + z.range.length});
            if (x.range.base + x.range.length == next) ++i;
            if (y.range.base + y.range.length == next) ++j;
            if (z.range.base + z.range.length == next) ++k;
        }
    }
    if (const auto status = UncoveredIntervals(failed, comparedRanges, uncovered, cancel); !status) return status;
    V stable;
    if (const auto status = MiddleStableBytes(bCoordinate, cCoordinate, b, c, stable, cancel, projection); !status) return status;
    auto fields = !projection.details ? ByteCounts(compared, changed) : Evidence::JsonObject{
        {"kind", Text("partial-failure-byte-supplement-v1")}, {"before", aCoordinate}, {"middle", Coordinate(bCoordinate)},
        {"after", Coordinate(cCoordinate)}, {"state", Text(compared ? "compared" : "unavailable")}, {"gap", gap.empty() ? V{} : Text(gap)},
        {"failedBytes", Number(failedBytes)}, {"eligibleZeroByteFailureBytes", Number(eligibleBytes)},
        {"comparedBytes", Number(compared)}, {"changedBytes", compared ? Number(changed) : V{}},
        {"failedRanges", V::makeArray(std::move(failed.ranges))}, {"comparedRanges", V::makeArray(std::move(comparedRanges))},
        {"changedRanges", V::makeArray(std::move(differences))}, {"uncoveredRanges", V::makeArray(std::move(uncovered))},
        {"middleFailedPages", V::makeArray(std::move(diagnostics))}, {"interveningContentObserved", V::makeBool(false)},
        {"primaryComparisonUnchanged", V::makeBool(true)}, {"beforeReadClock", a->end}, {"middleReadClock", b.end},
        {"afterReadClock", c.end}, {"attribution", Attribution()}};
    fields.emplace_back("middleStableComparison", std::move(stable));
    if (const auto status = suffix.Append(fields, cancel, false); !status) return status;
    out = Object(std::move(fields));
    if (Cancelled(cancel)) return Canceled();
    return {};
}
V SupplementSummary(const V& changes, std::optional<bool>* suffixDifference = nullptr) {
    if (!changes.asArray()) return V{};
    std::uint64_t considered = 0, positive = 0, compared = 0, changed = 0, stableCompared = 0, stableChanged = 0;
    for (const auto& row : *changes.asArray()) if (const auto* supplement = row.find("failedPageSupplement"); supplement && supplement->asObject()) {
        if (const auto* suffix = supplement->find("unreturnedSuffixComparison"); suffixDifference && suffix && N(*suffix, "comparedBytes"))
            *suffixDifference = suffixDifference->value_or(false) || N(*suffix, "changedBytes") != 0;
        ++considered; compared += N(*supplement, "comparedBytes");
        std::uint64_t bytes = 0; if (s::GetNumber(*supplement, "changedBytes", bytes)) { changed += bytes; positive += bytes != 0; }
        if (const auto* stable = supplement->find("middleStableComparison"); stable && stable->asObject()) {
            stableCompared += N(*stable, "comparedBytes"); if (s::GetNumber(*stable, "changedBytes", bytes)) stableChanged += bytes;
        }
    }
    return Object({{"allocationsConsidered", Number(considered)}, {"allocationsWithDifferences", Number(positive)},
        {"comparedBytes", Number(compared)}, {"changedBytes", Number(changed)},
        {"middleStableComparedBytes", Number(stableCompared)}, {"middleStableChangedBytes", Number(stableChanged)}});
}
ProjectResult RepeatedSupplement(const ProjectDocument& project, std::string_view sample, const V& scan,
    const V& window, const V& current, const V& primaryMiddle, const ArchivedMemorySnapshot& b,
    const ArchivedMemorySnapshot& c, V& out, const std::atomic_bool* cancel, HistorySnapshotReads* reads,
    FollowComparison projection) {
    const auto& coordinates = *window.find("captures")->asArray();
    std::array<SnapshotAccess, 3> originals;
    ComparisonScope failed{projection};
    Evidence::JsonArray middle, comparedRanges, deltas, uncovered;
    SuffixComparison suffix{{projection}};
    std::uint64_t compared = 0, changed = 0;
    std::string gap = coordinates.size() == 3 ? "" : "capture-window-too-short";
    if (coordinates.size() != 3)
        for (const auto& page : b.pages) if (page.bytes.size() != page.range.length) failed.Include(page.range.base, page.range.length);
    if (coordinates.size() == 3) {
        for (std::size_t i = 0; i < 3; ++i) {
            if (Cancelled(cancel)) return Canceled();
            if (const auto read = Snapshot(project, sample, scan, coordinates[i], originals[i], reads); !read) return read;
            if (N(coordinates[i], "allocationBase") != N(current, "allocationBase") ||
                (i && N(coordinates[i - 1], "memoryOrdinal") >= N(coordinates[i], "memoryOrdinal")) ||
                N(coordinates[i], "memoryOrdinal") >= N(current, "memoryOrdinal") ||
                Evidence::WriteJson(Field(originals[i]->plan, "target")) != Evidence::WriteJson(Field(c.plan, "target")))
                return s::Failure(ProjectError::Corrupt, "imageFollowRepeatedSource");
            if (originals[i]->range != c.range) gap = "sampling-ranges-differ";
            if (i && projection.details) {
                Evidence::JsonArray pages;
                for (const auto& page : originals[i]->pages) if (page.bytes.size() != page.range.length) pages.push_back(page.metadata);
                middle.push_back(Object({{"source", coordinates[i]}, {"readClock", originals[i]->end},
                    {"capturedBytes", Number(originals[i]->capturedBytes)}, {"observedReadBytes", Number(originals[i]->observedReadBytes)},
                    {"failedPages", V::makeArray(std::move(pages))}}));
            }
        }
        const std::array<const ArchivedMemorySnapshot*, 4> sources{&*originals[0], &*originals[1], &*originals[2], &c};
        for (std::size_t i = 0; i < 3; ++i) {
            std::uint64_t end = 0, begin = 0, priorFrequency = 0, nextFrequency = 0;
            if (!s::GetNumber(sources[i]->end, "endQpc", end) || !end || !s::GetNumber(sources[i + 1]->end, "beginQpc", begin) || begin <= end ||
                !s::GetNumber(sources[i]->plan, "qpcFrequency", priorFrequency) || !priorFrequency || !s::GetNumber(sources[i + 1]->plan, "qpcFrequency", nextFrequency) || priorFrequency != nextFrequency)
                gap = "capture-chain-clocks-unordered-or-unavailable";
        }
        for (const auto& page : originals[2]->pages) if (page.bytes.size() != page.range.length) failed.Include(page.range.base, page.range.length);
        // Establish the scope from B1 and B2 alone, so an absent endpoint tail
        // remains explicitly uncovered. The two pages need not share boundaries.
        if (originals[1]->observedReadBytes || originals[2]->observedReadBytes) {
            std::size_t i = 0, j = 0;
            while (i < originals[1]->pages.size() && j < originals[2]->pages.size()) {
                if (Cancelled(cancel)) return Canceled();
                const auto& x = originals[1]->pages[i]; const auto& y = originals[2]->pages[j];
                const auto xEnd = x.range.base + x.range.length, yEnd = y.range.base + y.range.length;
                if (const auto begin = CommonSuffixBegin(x, y))
                    suffix.Include((std::max)(x.range.base, y.range.base), *begin, (std::min)(xEnd, yEnd));
                if (xEnd <= yEnd) ++i;
                if (yEnd <= xEnd) ++j;
            }
        }
        if (gap.empty()) {
            std::array<std::size_t, 4> at{};
            for (;;) {
                if (Cancelled(cancel)) return Canceled();
                bool ended = false;
                for (std::size_t i = 0; i < 4; ++i) ended = ended || at[i] == sources[i]->pages.size();
                if (ended) break;
                const auto& a = sources[0]->pages[at[0]]; const auto& z = c.pages[at[3]];
                auto begin = a.range.base, end = a.range.base + a.range.length;
                for (std::size_t i = 1; i < 4; ++i) {
                    const auto& page = sources[i]->pages[at[i]];
                    begin = (std::max)(begin, page.range.base); end = (std::min)(end, page.range.base + page.range.length);
                }
                const auto suffixBegin = suffix.bytes ? CommonSuffixBegin(sources[1]->pages[at[1]], sources[2]->pages[at[2]]) : std::nullopt;
                if (suffixBegin) begin = (std::max)(begin, *suffixBegin);
                bool eligible = begin < end && a.bytes.size() == a.range.length && z.bytes.size() == z.range.length;
                if (eligible && suffixBegin) eligible = ReadWithinRound(a, *sources[0]) && ReadWithinRound(z, c);
                for (std::size_t i = 1; eligible && i < 3; ++i) {
                    const auto& page = sources[i]->pages[at[i]];
                    eligible = (suffixBegin ? MiddleReadVerified(page, *sources[i]) : ZeroByteFailure(page)) &&
                        SupplementLayout(a, page, z, begin, end);
                }
                if (eligible) {
                    std::uint64_t difference = 0;
                    if (const auto status = projection.Compare(begin,
                        std::string_view(a.bytes).substr(static_cast<std::size_t>(begin - a.range.base), static_cast<std::size_t>(end - begin)),
                        std::string_view(z.bytes).substr(static_cast<std::size_t>(begin - z.range.base), static_cast<std::size_t>(end - begin)),
                        difference, suffixBegin ? suffix.changes : deltas); !status) return status;
                    if (suffixBegin) suffix.Record(begin, end, difference);
                    else {
                        compared += end - begin; changed += difference;
                        if (projection.details) comparedRanges.push_back(ByteRange(begin, end - begin));
                    }
                }
                for (std::size_t i = 0; i < 4; ++i)
                    if (sources[i]->pages[at[i]].range.base + sources[i]->pages[at[i]].range.length == end) ++at[i];
            }
        }
        if (gap.empty() && !compared) gap = "no-unbroken-zero-byte-failure-intersection";
    }
    if (const auto status = UncoveredIntervals(failed, comparedRanges, uncovered, cancel); !status) return status;
    const auto& scopeSnapshot = coordinates.size() == 3 ? *originals[2] : b;
    const auto visitedEnd = scopeSnapshot.pages.empty() ? scopeSnapshot.range.base :
        scopeSnapshot.pages.back().range.base + scopeSnapshot.pages.back().range.length;
    if (projection.details && visitedEnd < scopeSnapshot.range.base + scopeSnapshot.range.length)
        uncovered.push_back(ByteRange(visitedEnd, scopeSnapshot.range.base + scopeSnapshot.range.length - visitedEnd));
    auto fields = !projection.details ? ByteCounts(compared, changed) : Evidence::JsonObject{
        {"kind", Text("repeated-failure-byte-supplement-v1")}, {"before", coordinates.size() == 3 ? coordinates.front() : V{}},
        {"after", Coordinate(current)}, {"retainedSources", Field(window, "captures")}, {"middleCaptures", V::makeArray(std::move(middle))},
        {"failedScopeSource", coordinates.size() == 3 ? coordinates.back() : Coordinate(primaryMiddle)},
        {"maximumIntermediateCaptures", Number(2)}, {"retainedCaptureCount", Number(coordinates.size())}, {"windowTruncated", Field(window, "truncated")},
        {"state", Text(compared ? "compared" : "unavailable")}, {"gap", gap.empty() ? V{} : Text(gap)},
        {"comparedBytes", Number(compared)}, {"changedBytes", compared ? Number(changed) : V{}},
        {"failedRanges", V::makeArray(std::move(failed.ranges))}, {"comparedRanges", V::makeArray(std::move(comparedRanges))},
        {"changedRanges", V::makeArray(std::move(deltas))}, {"uncoveredRanges", V::makeArray(std::move(uncovered))},
        {"interveningContentObserved", V::makeBool(false)}, {"primaryComparisonUnchanged", V::makeBool(true)}, {"attribution", Attribution()}};
    if (const auto status = suffix.Append(fields, cancel, true); !status) return status;
    out = Object(std::move(fields));
    return {};
}
// A snapshot can have verified short reads but no complete page. It never
// advances the sampled baseline. Use the actual adjacent v4 coordinates,
// including across deferred inventory, without changing the old footer counts.
ProjectResult PrefixOnlyRecovery(const ProjectDocument& project, std::string_view sample, const V& scan,
    const V& current, const V& retained, const ArchivedMemorySnapshot& left, const ArchivedMemorySnapshot& right,
    bool deferred, Evidence::JsonObject& fields, const std::atomic_bool* cancel, HistorySnapshotReads* reads,
    FollowComparison projection) {
    const auto& window = Field(current, "recentCaptureWindow");
    const auto& coordinates = *window.find("captures")->asArray();
    if (coordinates.size() < 2 || !right.capturedBytes) return {};
    const auto& last = coordinates.back();
    const auto& previous = coordinates[coordinates.size() - 2];
    const bool adjacent = Evidence::WriteJson(previous) == Evidence::WriteJson(retained);
    if (!adjacent && (coordinates.size() != 3 || Evidence::WriteJson(coordinates.front()) != Evidence::WriteJson(retained)))
        return {}; // The last stable sample is outside this window or a barrier intervened.
    SnapshotAccess actual;
    if (deferred) {
        if (const auto read = Snapshot(project, sample, scan, last, actual, reads); !read) return read;
    }
    const auto& middle = deferred ? *actual : left;
    if (middle.capturedBytes || !middle.observedReadBytes ||
        std::none_of(middle.pages.begin(), middle.pages.end(), [](const auto& page) { return ShortReadPrefix(page) != 0; }))
        return {};
    Evidence::JsonObject results;
    if (adjacent) {
        V single;
        if (const auto status = PartialSupplement(project, sample, scan, previous, last, current, middle, right,
            single, cancel, reads, projection); !status) return status;
        results.emplace_back("single", std::move(single));
    }
    // A partially stable earlier capture may itself have failed on the same
    // page. Reuse the original repeated result when the retained path emits it.
    if (coordinates.size() == 3 && deferred && left.unavailablePages) {
        // The retained partial baseline already emitted the exact comparison.
        // Keep its live signal identical to the path with no deferred inventory.
        results.emplace_back("usesRepeatedFailureSupplement", V::makeBool(true));
    } else if (coordinates.size() == 3) {
        V repeated;
        if (const auto status = RepeatedSupplement(project, sample, scan, window, current, last, middle, right,
            repeated, cancel, reads, projection); !status) return status;
        results.emplace_back("repeated", std::move(repeated));
    }
    if (!results.empty()) fields.emplace_back("prefixOnlyRecovery", Object(std::move(results)));
    return {};
}

std::optional<bool> PrefixOnlyDifference(const V& changes) {
    std::optional<bool> result;
    if (const auto* rows = changes.asArray()) for (const auto& row : *rows) {
        const auto* recovery = row.find("prefixOnlyRecovery");
        if (!recovery) continue;
        const auto* repeated = B(*recovery, "usesRepeatedFailureSupplement") ?
            row.find("repeatedFailureSupplement") : recovery->find("repeated");
        for (const auto* comparison : {recovery->find("single"), repeated}) {
            if (!comparison) continue;
            for (const auto* part : {comparison, comparison->find("unreturnedSuffixComparison")})
                if (part && N(*part, "comparedBytes")) result = result.value_or(false) || N(*part, "changedBytes") != 0;
        }
    }
    return result;
}

V RepeatedSummary(const V& changes, std::optional<bool>* suffixDifference = nullptr) {
    if (!changes.asArray()) return V{};
    std::uint64_t considered = 0, positive = 0, compared = 0, changed = 0;
    for (const auto& row : *changes.asArray()) if (const auto* extra = row.find("repeatedFailureSupplement"); extra && extra->asObject()) {
        if (const auto* suffix = extra->find("unreturnedSuffixComparison"); suffixDifference && suffix && N(*suffix, "comparedBytes"))
            *suffixDifference = suffixDifference->value_or(false) || N(*suffix, "changedBytes") != 0;
        ++considered; compared += N(*extra, "comparedBytes");
        std::uint64_t bytes = 0; if (s::GetNumber(*extra, "changedBytes", bytes)) { changed += bytes; positive += bytes != 0; }
    }
    return Object({{"allocationsConsidered", Number(considered)}, {"allocationsWithDifferences", Number(positive)},
        {"comparedBytes", Number(compared)}, {"changedBytes", Number(changed)}});
}
V ChangeSummary(const V& changes) {
    if (!changes.asArray()) return changes;
    std::map<std::string, std::uint64_t> counts;
    for (const auto& change : *changes.asArray()) {
        std::string classification;
        if (s::GetString(change, "classification", classification)) ++counts[classification];
    }
    Evidence::JsonObject summary;
    for (const auto& [key, count] : counts) summary.emplace_back(key, Number(count));
    return V::makeObject(std::move(summary)); // Bounded categories; all details are replayed from round coordinates.
}

V WriteEvidence(const Detection::EvidenceRef& ref) {
    return Object({{"projectId", Text(ref.projectId)}, {"sampleId", Text(ref.sampleId)},
        {"sourceId", Text(ref.sourceId)}, {"sourceEpoch", Text(ref.sourceEpoch)}, {"sourceGroup", Text(ref.sourceGroup)},
        {"eventOrdinal", ref.eventOrdinal ? Number(*ref.eventOrdinal) : V{}},
        {"raw", ref.raw ? Object({{"segmentOrdinal", Number(ref.raw->segmentOrdinal)}, {"sequence", Number(ref.raw->sequence)}}) : V{}},
        {"sourceSequence", ref.sourceSequence ? Number(*ref.sourceSequence) : V{}}});
}

V WriteObservation(const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::uint64_t creation,
    const Detection::EvidenceRef& evidence, const ProjectApiCheckpoint& checkpoint, const CaptureScopeSnapshot& scope,
    std::uint32_t targetPid, std::uint64_t targetCreation) {
    const auto fields = ReadProcessImageWriteReturn(packet, creation, targetPid, targetCreation);
    if (!fields || !evidence.raw || !evidence.sourceSequence || evidence.eventOrdinal ||
        evidence.sampleId != checkpoint.sampleId || evidence.raw->segmentOrdinal != checkpoint.ordinal ||
        evidence.raw->sequence <= checkpoint.planRawSequence || evidence.raw->sequence > checkpoint.rawEnd.lastSequence ||
        *evidence.sourceSequence <= checkpoint.previousSourceSequence || *evidence.sourceSequence > checkpoint.lastSourceSequence ||
        evidence.sourceId != "api-monitor-follow:" + std::to_string(packet.sessionIdentity) || evidence.sourceGroup != "api-monitor") return {};
    const auto& plan = checkpoint.planDocument;
    if (!plan.asObject() || !s::IsString(plan, "projectId", evidence.projectId) ||
        !s::IsString(plan, "sourceEpoch", evidence.sourceEpoch) ||
        checkpoint.source != Evidence::ApiMonitorArchiveSource::CooperativePipe ||
        !checkpoint.samplingEnvironment || checkpoint.samplingEnvironment->machineId.empty() ||
        checkpoint.samplingEnvironment->bootId.empty()) return {};
    // The original header timestamp is used only in its original authorization
    // windows, never as the write's exact QPC or a present-day authorization.
    if (scope.Evaluate(packet.pid, creation, packet.tid, packet.timestamp100ns) != CaptureScopeDecision::Accepted ||
        scope.Evaluate(targetPid, targetCreation, 0, packet.timestamp100ns) != CaptureScopeDecision::Accepted) return {};
    const auto& mapping = *fields->writeMapping;
    return Object({{"kind", Text("api-image-write-priority-v1")}, {"evidence", WriteEvidence(evidence)},
        {"apiCheckpointSha256", Text(checkpoint.rawSha256)},
        {"samplingEnvironment", checkpoint.samplingEnvironment ? s::SamplingEnvironmentDocument(*checkpoint.samplingEnvironment) : V{}},
        {"scope", scope.Json()}, {"actorPid", Number(packet.pid)}, {"actorCreationFileTime", Number(creation)},
        {"targetPid", Number(targetPid)}, {"targetCreationFileTime", Number(targetCreation)},
        {"sessionIdentity", Number(packet.sessionIdentity)}, {"timestamp100ns", Number(packet.timestamp100ns)},
        {"enterQpc", Number(fields->enterQpc)}, {"returnQpc", Number(fields->returnQpc)},
        {"writeAddress", Number(fields->address)}, {"requestedBytes", Number(fields->requestedBytes)},
        {"completedBytes", Number(fields->completedBytes)}, {"allocationBase", Number(mapping.allocationBase)},
        {"mappingObservedBytes", Number(mapping.observedBytes)},
        {"mappingStatus", Number(static_cast<std::uint64_t>(mapping.status))}, {"mappingQueryError", Number(mapping.queryError)},
        {"mappingAtWriteVerified", V{}}});
}

// Reuses the original checkpoint chain and packet codec. No current target or
// source-file lookup can validate an archived write-to-snapshot association.
class WriteArchiveVerifier {
public:
    WriteArchiveVerifier(const ProjectDocument& project, std::string_view sample, HistorySnapshotReads* reads = nullptr)
        : reads_(reads), project_(project), sample_(sample) {}
    ProjectResult Check(const V& scan) {
        const auto* entries = scan.find("observedWritePriority");
        if (!entries) return {}; // Legacy rounds retain their original meaning.
        const auto* observationsByAllocation = entries->asArray();
        if (!observationsByAllocation)
            return s::Failure(ProjectError::Corrupt, "imageFollowWritePriorityShape");
        if (observationsByAllocation->empty()) return {};
        const auto* allocationRows = scan.find("allocations");
        if (!allocationRows || !allocationRows->asArray())
            return s::Failure(ProjectError::Corrupt, "imageFollowAllocationIndexShape");
        std::map<std::uint64_t, const V*> rows;
        for (const auto& row : *allocationRows->asArray()) {
            std::uint64_t base = 0;
            if (!row.asObject() || !s::GetNumber(row, "allocationBase", base) || !base ||
                !rows.emplace(base, &row).second)
                return s::Failure(ProjectError::Corrupt, "imageFollowAllocationIndex");
        }
        for (const auto& entry : *observationsByAllocation) {
            if (!entry.asObject())
                return s::Failure(ProjectError::Corrupt, "imageFollowWritePriorityEntry");
            std::uint64_t allocationBase = 0;
            const auto* observationsField = entry.find("observations");
            const auto* observations = observationsField ? observationsField->asArray() : nullptr;
            if (!s::GetNumber(entry, "allocationBase", allocationBase) || !allocationBase || !observations)
                return s::Failure(ProjectError::Corrupt, "imageFollowWritePriorityEntry");
            SnapshotAccess snapshot;
            bool sampled = false;
            const auto row = rows.find(allocationBase);
            std::uint64_t memory = 0;
            if (row != rows.end() && s::GetNumber(*row->second, "memoryOrdinal", memory)) {
                if (const auto status = Snapshot(project_, sample_, scan, *row->second, snapshot, reads_); !status) return status;
                sampled = true;
            }
            for (const auto& observation : *observations) {
            if (!observation.asObject())
                return s::Failure(ProjectError::Corrupt, "imageFollowWriteEvidenceShape");
            const auto* ref = observation.find("evidence");
            const auto* raw = ref ? ref->find("raw") : nullptr;
            const auto* scopeDocument = observation.find("scope");
            if (!ref || !ref->asObject() || !raw || !raw->asObject() || !scopeDocument || !scopeDocument->asObject())
                return s::Failure(ProjectError::Corrupt, "imageFollowWriteEvidenceShape");
            std::uint64_t segment = 0, sequence = 0;
            if (!s::GetNumber(*raw, "segmentOrdinal", segment) || !segment ||
                !s::GetNumber(*raw, "sequence", sequence) || !sequence)
                return s::Failure(ProjectError::Corrupt, "imageFollowWriteEvidenceCoordinate");
            if (const auto status = Through(segment); !status) return status;
            const auto found = packets_.find({segment, sequence});
            if (found == packets_.end()) return s::Failure(ProjectError::Corrupt, "imageFollowWriteSourceMissing");
            const auto scope = CaptureScopeSnapshot::Read(*scopeDocument);
            if (!scope) return s::Failure(ProjectError::Corrupt, "imageFollowWriteScope");
            const auto& input = found->second;
            const auto& checkpoint = checkpoints_.at(segment);
            const auto& plan = checkpoint.planDocument;
            std::string epoch;
            if (!plan.asObject() || !s::GetUuid(plan, "sourceEpoch", epoch))
                return s::Failure(ProjectError::Corrupt, "imageFollowWriteEpoch");
            Detection::EvidenceRef evidence{project_.Info()->projectId, sample_,
                "api-monitor-follow:" + std::to_string(input.packet.sessionIdentity), epoch, std::nullopt,
                Detection::RawLocator{segment, sequence}, input.sourceSequence, "api-monitor"};
            const auto expected = WriteObservation(input.packet, input.readerCreation, evidence, checkpoint, *scope,
                static_cast<std::uint32_t>(N(scan, "pid")), N(scan, "processCreationFileTime"));
            if (expected.isNull() || Evidence::WriteJson(expected) != Evidence::WriteJson(observation))
                return s::Failure(ProjectError::Corrupt, "imageFollowWriteSourceMismatch");
            if (sampled) { // Deferred/failed capture has no post-write byte claim.
                const auto* target = snapshot->plan.find("target");
                std::uint64_t begin = 0;
                if (!target || !checkpoint.samplingEnvironment ||
                    !s::IsString(*target, "machineId", checkpoint.samplingEnvironment->machineId) ||
                    !s::IsString(*target, "bootId", checkpoint.samplingEnvironment->bootId) ||
                    !s::GetNumber(snapshot->end, "beginQpc", begin) || !begin || begin < N(observation, "returnQpc"))
                    return s::Failure(ProjectError::Corrupt, "imageFollowWriteSamplingClock");
            }
            }
        }
        return {};
    }
private:
    ProjectResult Through(std::uint64_t ordinal) {
        while (last_.ordinal < ordinal) {
            if (last_.finalSegment) return s::Failure(ProjectError::Corrupt, "imageFollowWriteAfterApiEnd");
            const auto next = last_.ordinal + 1;
            std::map<std::pair<std::uint64_t, std::uint64_t>, Evidence::ArchivedApiMonitorClue> staged;
            const auto visitor = [&](const auto&, const auto&, const auto& records) {
                for (const auto& record : records) {
                    const auto* raw = std::get_if<a::RawRecordV1>(&record.body);
                    if (raw) if (auto clue = ReadCommittedApiPacket(*raw)) {
                        if (const auto fields = Evidence::ReadApiInjectionFields(clue->packet);
                            fields && fields->operation == Evidence::ApiInjectionOperation::MemoryWrite)
                            staged.emplace(std::make_pair(next, record.recordSequence), std::move(*clue));
                    }
                }
                return true;
            };
            ProjectApiCheckpoint checked;
            if (const auto status = ReadApiCheckpoint(project_, sample_, next, last_.ordinal ? &last_ : nullptr, checked, visitor); !status) return status;
            packets_.merge(staged);
            checkpoints_.emplace(next, checked);
            last_ = std::move(checked);
        }
        return {};
    }
    HistorySnapshotReads* reads_ = nullptr;
    const ProjectDocument& project_;
    std::string sample_;
    ProjectApiCheckpoint last_;
    std::map<std::uint64_t, ProjectApiCheckpoint> checkpoints_;
    std::map<std::pair<std::uint64_t, std::uint64_t>, Evidence::ArchivedApiMonitorClue> packets_;
};
} // namespace

struct ProcessImageFollowScan::CaptureRound::State {
    State(const ProjectDocument& project, std::string_view sample, std::uint64_t after)
        : reads(project, sample), afterOrdinal(after) {}
    HistorySnapshotReads reads;
    std::uint64_t afterOrdinal;
};
ProcessImageFollowScan::CaptureRound::CaptureRound(const ProjectDocument& project, std::string_view sample,
    std::uint64_t afterOrdinal) noexcept {
    try { state_ = std::make_unique<State>(project, sample, afterOrdinal); } catch (...) {}
}
ProcessImageFollowScan::CaptureRound::~CaptureRound() = default;
void ProcessImageFollowScan::CaptureRound::Retain(ProcessImageCaptureResult&& value) noexcept {
    if (state_ && value.ordinal_ > state_->afterOrdinal)
        state_->reads.RetainCapture(value.ordinal_, value.previousSequence_, std::move(value.archived_), value.pin_);
    value = {}; // Rejecting or retaining both release the producer's optional token ownership.
}
ProcessImageCaptureSink ProcessImageFollowScan::CaptureRound::Sink() noexcept {
    return {this, [](void* context, ProcessImageCaptureResult&& value) noexcept {
        static_cast<CaptureRound*>(context)->Retain(std::move(value));
    }, true}; // Publish consumes only ProcessImageIntegrityArchiveIndex.
}

ProjectResult ReadProcessImageFollowRound(const ProjectDocument& project, std::string_view sample,
    std::uint64_t ordinal, std::optional<std::uint64_t> previous, ProcessImageFollowRecord& out,
    ProjectRawContinuation* continuation)
try {
    if (continuation) { continuation->reset(); out = {}; }
    ProjectRawContinuation candidate;
    if (!project.Info() || !s::IsUuid(sample) || !ordinal)
        return s::Failure(ProjectError::InvalidArgument, "imageFollowRound");
    ArchivedMemorySnapshot snapshot;
    if (const auto status = ReadMemorySnapshot(project, sample, ordinal, previous, snapshot, continuation ? &candidate : nullptr); !status) return status;
    if (snapshot.imageFollowIndex.isNull()) return s::Failure(ProjectError::Unsupported, "imageFollowOrdinaryMemorySnapshot");
    ProcessImageFollowRecord draft;
    draft.round = N(snapshot.plan, "round");
    draft.previousRoundOrdinal = N(snapshot.plan, "previousRoundOrdinal");
    draft.exitCode = static_cast<int>(N(snapshot.end, "exitCode"));
    draft.scan = std::move(snapshot.imageFollowIndex);
    WriteArchiveVerifier writes(project, sample);
    if (const auto valid = writes.Check(draft.scan); !valid) return valid;
    draft.comparison = Field(snapshot.end, "comparison");
    draft.boundary = snapshot.boundary;
    draft.sha256 = std::move(snapshot.sha256);
    out = std::move(draft);
    if (continuation) *continuation = std::move(candidate);
    return {};
} catch (const std::bad_alloc&) { return s::Failure(ProjectError::LimitExceeded, "imageFollowRoundResources", ERROR_NOT_ENOUGH_MEMORY); }
  catch (...) { return s::Failure(ProjectError::Corrupt, "imageFollowRoundInvalid"); }

static ProjectResult CompareProcessImageFollowRoundsImpl(const ProjectDocument& project, std::string_view sample,
    const V& before, const V& after, V& out, const std::atomic_bool* cancel,
    const ProcessImageScanYield& yield, HistorySnapshotReads* reads, const GapHistory* gaps, ComparisonOutput output)
try {
    const FollowComparison projection{output == ComparisonOutput::Details};
#ifdef DELTA_FULL_FREEZE
    if (projection.details) ++comparisonDiagnostics.detailCalls;
    else ++comparisonDiagnostics.summaryCalls;
#endif
    if (!SameObject(before, after)) return s::Failure(ProjectError::Corrupt, "imageFollowDifferentProcess");
    std::map<std::uint64_t, const V*> oldRows, newRows;
    for (const auto& row : Rows(before)) {
        std::uint64_t base = 0;
        if (s::GetNumber(row, "allocationBase", base) && !oldRows.emplace(base, &row).second)
            return s::Failure(ProjectError::Corrupt, "imageFollowDuplicateBase");
    }
    for (const auto& row : Rows(after)) {
        std::uint64_t base = 0;
        if (s::GetNumber(row, "allocationBase", base) && !newRows.emplace(base, &row).second)
            return s::Failure(ProjectError::Corrupt, "imageFollowDuplicateBase");
    }
    Evidence::JsonArray changes;
    for (const auto& [base, row] : newRows) {
        if (yield && !yield()) return Canceled(); // No partial comparison is published as complete.
        if (Cancelled(cancel)) return Canceled();
        const auto old = oldRows.find(base);
        Evidence::JsonObject fields;
        if (projection.details) fields = {{"allocationBase", Number(base)}, {"after", Coordinate(*row)},
            {"before", old == oldRows.end() ? V{} : Coordinate(*old->second)}, {"attribution", Attribution()}};
        if (old == oldRows.end()) {
            fields.emplace_back("classification", Text(B(before, before.find("allocationSchedule") ? "inventoryComplete" : "allSelectedAllocationsVisited") ? "newly-observed-allocation" : "prior-inventory-unknown"));
            if (projection.details) fields.emplace_back("loadEventVerified", V{});
        } else {
            const auto& prior = *old->second;
            const bool partialMode = PartialMode(after);
            if (RepeatedMode(after)) {
                Evidence::JsonArray expected; bool truncated = false;
                if (RepeatedMode(before)) {
                    const auto* stored = prior.find("recentCaptureWindow");
                    if (!stored || !s::Fields(*stored, {"captures", "truncated"}) || !stored->find("captures") || !stored->find("captures")->asArray() ||
                        stored->find("captures")->asArray()->size() > 3 || !stored->find("truncated")->tryGetBool(truncated))
                        return s::Failure(ProjectError::Corrupt, "imageFollowRepeatedWindowSource");
                    expected = *stored->find("captures")->asArray();
                    if (B(prior, "captureAttempted")) {
                        std::uint64_t ordinal = 0; std::string sha;
                        if (s::GetNumber(prior, "memoryOrdinal", ordinal) && ordinal && s::GetHash(prior, "memorySha256", sha)) {
                            expected.push_back(Object({{"allocationBase", Number(base)}, {"bytes", Number(N(prior, "bytes"))},
                                {"memoryOrdinal", Number(ordinal)}, {"memorySha256", Text(sha)}}));
                            if (expected.size() > 3) { expected.erase(expected.begin()); truncated = true; }
                        } else { expected.clear(); truncated = false; }
                    }
                }
                const auto declared = Object({{"captures", V::makeArray(std::move(expected))}, {"truncated", V::makeBool(truncated)}});
                if (Evidence::WriteJson(declared) != Evidence::WriteJson(Field(*row, "recentCaptureWindow")))
                    return s::Failure(ProjectError::Corrupt, "imageFollowRepeatedWindowSource");
            }
            const bool unsampledMode = partialMode || s::IsString(after, "contentComparisonSource", "sampled-baseline-after-unsampled-v2");
            const bool retainedMode = unsampledMode || s::IsString(after, "contentComparisonSource", "sampled-baseline-after-deferred-v1");
            const auto* retained = row->find("revisitOf");
            std::uint64_t priorMemory = 0, currentMemory = 0;
            // A complete inventory row can have no bytes in an intervening pass.
            // Use only this round's strictly retained sampled coordinate, never
            // substitute another address or regard the deferred row as a sample.
            const bool deferredRetained = retainedMode && retained && retained->asObject() &&
                B(prior, "captureDeferred") && !s::GetNumber(prior, "memoryOrdinal", priorMemory) &&
                s::GetNumber(*row, "memoryOrdinal", currentMemory) && currentMemory;
            SnapshotAccess preceding;
            bool failedRetained = false;
            if (unsampledMode && retained && retained->asObject() && B(prior, "captureAttempted") &&
                !B(prior, "captureDeferred") && s::GetNumber(prior, "memoryOrdinal", priorMemory) && priorMemory &&
                s::GetNumber(*row, "memoryOrdinal", currentMemory) && currentMemory) {
                // Read the actual failed capture even when JSON says sampledBytes=0.
                // A bad committed source is an error, never a reason to fall back.
                if (const auto read = Snapshot(project, sample, before, prior, preceding, reads); !read) return read;
                failedRetained = NoObservedBytes(*preceding);
            }
            const bool useRetained = deferredRetained || failedRetained;
            const auto& comparisonPrior = useRetained ? *retained : prior;
            if (useRetained) {
                if (unsampledMode && N(comparisonPrior, "allocationBase") != base)
                    return s::Failure(ProjectError::Corrupt, "imageFollowRetainedComparisonCoordinate");
                const auto* priorRetained = prior.find("revisitOf");
                if (!priorRetained || Evidence::WriteJson(*priorRetained) != Evidence::WriteJson(*retained))
                    return s::Failure(ProjectError::Corrupt, "imageFollowRetainedComparisonSource");
                if (projection.details) {
                    for (auto& [key, value] : fields) if (key == "before") value = Coordinate(comparisonPrior);
                    fields.emplace_back("precedingInventory", Coordinate(prior));
                    fields.emplace_back("baselineSource", Text("retained-sampled-revisit"));
                    fields.emplace_back("interveningContentObserved", V::makeBool(false));
                }
                if (projection.details && failedRetained) {
                    fields.emplace_back("precedingInventoryRow", prior);
                    fields.emplace_back("precedingSnapshotEnd", preceding->end);
                    Evidence::JsonArray pages;
                    for (const auto& page : preceding->pages) pages.push_back(page.metadata);
                    fields.emplace_back("precedingSnapshotPages", V::makeArray(std::move(pages)));
                }
            } else if (projection.details && retainedMode) fields.emplace_back("baselineSource", Text("preceding-round"));
            // A changed name/layout is a remapping clue, never a same-generation proof.
            bool layoutChanged = N(comparisonPrior, "bytes") != N(*row, "bytes") ||
                (!useRetained && (B(prior, "inventoryImage") != B(*row, "inventoryImage") ||
                Evidence::WriteJson(Field(prior, "mappedNativePath")) != Evidence::WriteJson(Field(*row, "mappedNativePath"))));
            SnapshotAccess left, right;
            const auto l = Snapshot(project, sample, before, comparisonPrior, left, reads);
            const auto r = Snapshot(project, sample, after, *row, right, reads);
            bool retainedClockAvailable = true;
            if (useRetained && l && r) {
                if (!left->capturedBytes || N(comparisonPrior, "memoryOrdinal") >= N(*row, "memoryOrdinal"))
                    return s::Failure(ProjectError::Corrupt, "imageFollowRetainedComparisonCoordinate");
                if (failedRetained && (N(comparisonPrior, "memoryOrdinal") >= priorMemory || priorMemory >= currentMemory ||
                    Evidence::WriteJson(Field(preceding->plan, "target")) != Evidence::WriteJson(Field(right->plan, "target"))))
                    return s::Failure(ProjectError::Corrupt, "imageFollowRetainedFailedSource");
                if (Evidence::WriteJson(Field(left->plan, "target")) != Evidence::WriteJson(Field(right->plan, "target")))
                    return s::Failure(ProjectError::Corrupt, "imageFollowSamplingIdentityChanged");
                std::uint64_t endQpc = 0, beginQpc = 0, frequencyA = 0, frequencyB = 0;
                retainedClockAvailable = s::GetNumber(left->end, "endQpc", endQpc) && endQpc &&
                    s::GetNumber(right->end, "beginQpc", beginQpc) && beginQpc > endQpc &&
                    s::GetNumber(left->plan, "qpcFrequency", frequencyA) && frequencyA &&
                    s::GetNumber(right->plan, "qpcFrequency", frequencyB) && frequencyA == frequencyB;
                // Compare the actual archived query observations rather than
                // filling a historical module path from today's inventory.
                std::size_t i = 0, j = 0;
                while (i < left->pages.size() && j < right->pages.size()) {
                    if (Cancelled(cancel)) return Canceled();
                    const auto& x = left->pages[i]; const auto& y = right->pages[j];
                    if (x.range.base < y.range.base + y.range.length && y.range.base < x.range.base + x.range.length) {
                        for (const auto name : {"mappingBefore", "mappingAfter"}) {
                            const auto* a = x.metadata.find(name); const auto* b = y.metadata.find(name);
                            if (!a || !b || !SameArchivedMemoryMapping(*a, *b)) layoutChanged = true;
                        }
                    }
                    if (x.range.base + x.range.length <= y.range.base + y.range.length) ++i; else ++j;
                }
            }
            if (!l || !r || !retainedClockAvailable) {
                // Missing attempted capture is partial; corrupted committed evidence is an error.
                if (!l && l.error != ProjectError::RecoveryRequired) return l;
                if (!r && r.error != ProjectError::RecoveryRequired) return r;
                fields.emplace_back("classification", Text("snapshot-unavailable"));
                if (projection.details) {
                    fields.emplace_back("comparisonComplete", V::makeBool(false));
                    fields.emplace_back("changedBytes", V{});
                    if (!retainedClockAvailable)
                        fields.emplace_back("comparisonGap", Text("retained-read-windows-unordered-or-unavailable"));
                }
            } else if (layoutChanged) {
                fields.emplace_back("classification", Text("same-address-mapping-change-clue"));
                if (projection.details) {
                    fields.emplace_back("comparisonComplete", V::makeBool(false));
                    fields.emplace_back("changedBytes", V{});
                }
            } else {
                if (Evidence::WriteJson(Field(left->plan, "target")) != Evidence::WriteJson(Field(right->plan, "target")))
                    return s::Failure(ProjectError::Corrupt, "imageFollowSamplingIdentityChanged");
                std::uint64_t compared = 0, changed = 0;
                Evidence::JsonArray ranges;
                std::size_t i = 0, j = 0;
                while (i < left->pages.size() && j < right->pages.size()) {
                    if (Cancelled(cancel)) return Canceled();
                    const auto& x = left->pages[i]; const auto& y = right->pages[j];
                    const auto start = (std::max)(x.range.base, y.range.base);
                    const auto end = (std::min)(x.range.base + x.range.length, y.range.base + y.range.length);
                    if (start < end && x.bytes.size() == x.range.length && y.bytes.size() == y.range.length) {
                        std::uint64_t difference = 0;
                        const auto status = projection.Compare(start,
                            std::string_view(x.bytes).substr(static_cast<std::size_t>(start - x.range.base), static_cast<std::size_t>(end - start)),
                            std::string_view(y.bytes).substr(static_cast<std::size_t>(start - y.range.base), static_cast<std::size_t>(end - start)), difference, ranges);
                        if (!status) return status;
                        compared += end - start; changed += difference;
                    }
                    if (x.range.base + x.range.length <= y.range.base + y.range.length) ++i; else ++j;
                }
                const bool complete = left->completeRange && right->completeRange && compared == left->range.length;
                if (projection.details) fields.emplace_back("byteDifferenceSemantics", Text("raw-observed-bytes;not-normalized-or-malicious"));
                fields.emplace_back("classification", Text(changed ? "observed-content-difference-mapping-continuity-unknown" :
                    complete ? "no-observed-content-difference" : "partial-byte-comparison"));
                if (projection.details) {
                    fields.emplace_back("comparisonComplete", V::makeBool(complete));
                    fields.emplace_back("comparedBytes", Number(compared));
                    fields.emplace_back("changedBytes", Number(changed));
                    fields.emplace_back("changedRanges", V::makeArray(std::move(ranges)));
                    fields.emplace_back("beforeReadClock", left->end);
                    fields.emplace_back("afterReadClock", right->end);
                }
            }
            if (partialMode && !failedRetained && l && r && left->capturedBytes && left->unavailablePages) {
                auto source = Field(*row, "supplementalRevisitOf");
                const auto* saved = prior.find(useRetained ? "supplementalRevisitOf" : "revisitOf");
                if (!saved) source = V{}; // No original predecessor source, no inferred association.
                else if (Evidence::WriteJson(*saved) != Evidence::WriteJson(source))
                    return s::Failure(ProjectError::Corrupt, "imageFollowPartialBaselineSource");
                if (RepeatedMode(after) && source.asObject()) {
                    const auto& retainedCaptures = *row->find("recentCaptureWindow")->find("captures")->asArray();
                    if (std::none_of(retainedCaptures.begin(), retainedCaptures.end(), [&](const V& coordinate) {
                        return Evidence::WriteJson(coordinate) == Evidence::WriteJson(source);
                    })) source = V{}; // V4 missing-capture/reset barrier also gates the single predecessor supplement.
                }
                V supplement;
                if (const auto status = PartialSupplement(project, sample, after, source, comparisonPrior, *row,
                    *left, *right, supplement, cancel, reads, projection); !status) return status;
                fields.emplace_back("failedPageSupplement", std::move(supplement));
            }
            if (RepeatedMode(after) && l && r && left->capturedBytes && left->unavailablePages) {
                V supplement;
                if (const auto status = RepeatedSupplement(project, sample, after, Field(*row, "recentCaptureWindow"), *row,
                    comparisonPrior, *left, *right, supplement, cancel, reads, projection); !status) return status;
                fields.emplace_back("repeatedFailureSupplement", std::move(supplement));
            }
            if (RepeatedMode(after) && l && r && !failedRetained && retained && retained->asObject() &&
                (deferredRetained || (!left->capturedBytes && left->observedReadBytes))) {
                if (const auto status = PrefixOnlyRecovery(project, sample, after, *row, *retained, *left, *right,
                    deferredRetained, fields, cancel, reads, projection); !status) return status;
            }
            if (gaps && r && RepeatedMode(after)) {
                if (const auto* entry = gaps->Find(base)) {
                    if (const auto status = CompareSustainedGap(project, sample, after, *row, *right, *entry,
                        fields, cancel, reads, projection); !status) return status;
                }
            }
        }
        changes.push_back(V::makeObject(std::move(fields)));
    }
    for (const auto& [base, row] : oldRows) if (!newRows.contains(base)) {
        if (yield && !yield()) return Canceled();
        const auto classification = Text(B(after, after.find("allocationSchedule") ? "inventoryComplete" : "allSelectedAllocationsVisited")
            ? "no-longer-in-selected-inventory" : "current-inventory-unknown");
        if (projection.details)
            changes.push_back(Object({{"allocationBase", Number(base)}, {"before", Coordinate(*row)}, {"after", V{}},
                {"classification", classification}, {"unloadEventVerified", V{}}, {"attribution", Attribution()}}));
        else changes.push_back(Object({{"classification", classification}}));
    }
    out = V::makeArray(std::move(changes));
    return {};
} catch (const std::bad_alloc&) { return s::Failure(ProjectError::LimitExceeded, "imageFollowComparisonResources", ERROR_NOT_ENOUGH_MEMORY); }
  catch (...) { return s::Failure(ProjectError::Corrupt, "imageFollowComparison"); }

ProjectResult CompareProcessImageFollowRounds(const ProjectDocument& project, std::string_view sample,
    const V& before, const V& after, V& out, const std::atomic_bool* cancel, const ProcessImageScanYield& yield)
{
    return CompareProcessImageFollowRoundsImpl(project, sample, before, after, out, cancel, yield, nullptr, nullptr,
        ComparisonOutput::Details);
}

ProcessImagePassPeriod::ProcessImagePassPeriod(unsigned value) : periodMs(value) {
    if (!ProcessImageObservationWindow::ValidPassDelay(value))
        throw std::invalid_argument("imageFollowPassPeriod");
}

ProcessImageFollowScan::ProcessImageFollowScan(ProjectDocument& project, std::string sample,
    const ProcessImageObservationWindow* window)
    : project_(project), sample_(std::move(sample)) {
    if (window && window->passPeriodMs) {
        if (!window->duration || window->passDelayMs)
            throw std::invalid_argument("imageFollowPassPeriod");
        passPeriod_.emplace(*window->passPeriodMs);
        windowStarted_ = window->started;
        drainDeferred_ = window->drainDeferred;
    } else if (window && window->passDelayMs) {
        if (!window->duration || !ProcessImageObservationWindow::ValidPassDelay(*window->passDelayMs))
            throw std::invalid_argument("imageFollowPassDelay");
        passDelayMs_ = window->passDelayMs;
        drainDeferred_ = window->drainDeferred;
    }
}
bool ProcessImageFollowScan::Due() const noexcept {
    // A deferred priority hint cannot bypass the delay repeatedly and busy-spin
    // the same live worker. It remains queued for the next bounded pass.
    if (passPeriod_)
        return !stopped_ && status_ && passPeriod_->Due(GetTickCount64() - windowStarted_, nextPassDeferred_);
    const auto delay = nextPassDeferred_ ? DeferredPassDelayMs : passDelayMs_.value_or(NormalPassDelayMs);
    return !stopped_ && status_ && (!rounds_ || GetTickCount64() - lastPublishTick_ >= delay);
}
std::uint64_t ProcessImageFollowScan::PollDelayMs(std::uint64_t now, std::uint64_t ceiling) const noexcept {
    if (!passPeriod_ || stopped_ || !status_ || now < windowStarted_) return ceiling;
    return passPeriod_->PollDelayMs(now - windowStarted_, nextPassDeferred_, ceiling);
}
void ProcessImageFollowScan::ObserveCommittedWrite(const ks::winapi_monitor::ApiMonitorEventPacket& packet,
    std::uint64_t actorCreation, const Detection::EvidenceRef& evidence,
    const ProjectApiCheckpoint& checkpoint, const CaptureScopeSnapshot& scope)
try {
    if (!rounds_ || stopped_ || !status_ || !s::IsString(previous_, "kind", "live-image-memory-integrity-v1")) return;
    const auto observation = WriteObservation(packet, actorCreation, evidence, checkpoint, scope,
        static_cast<std::uint32_t>(N(previous_, "pid")), N(previous_, "processCreationFileTime"));
    if (observation.isNull()) return;
    if (observedWriteRevision_ == UINT64_MAX) throw std::length_error("imageFollowWriteRevision");
    const auto base = N(observation, "allocationBase");
    Evidence::JsonArray observations;
    if (const auto found = pendingWrites_.find(base); found != pendingWrites_.end()) observations = *found->second.asArray();
    // Every source coordinate survives coalescing by allocation; no event-count
    // summary or latest-only replacement can stand in for the original returns.
    observations.push_back(observation);
    pendingWrites_[base] = V::makeArray(std::move(observations));
    ++observedWriteRevision_;
} catch (...) { Fail(s::Failure(ProjectError::LimitExceeded, "imageFollowWriteQueueResources", ERROR_NOT_ENOUGH_MEMORY)); }
void ProcessImageFollowScan::Fail(ProjectResult issue) noexcept {
    if (status_) status_ = issue;
    partial_ = true; stopped_ = true; reason_ = "archive-or-analysis-failed"; stopped100ns_ = s::UtcNow();
}
void ProcessImageFollowScan::Stop(const char* reason) noexcept {
    if (stopped_ && std::string_view(reason_) != "source-stopping") return;
    stopped_ = true; reason_ = reason;
    if (std::string_view(reason).starts_with("cancel")) partial_ = true;
    if (!stopped100ns_) stopped100ns_ = s::UtcNow();
}
bool ProcessImageFollowScan::Incomplete() const noexcept { return !status_ || partial_ || rounds_ < 2 || !schedule_.pending.empty() || !pendingWrites_.empty(); }
int ProcessImageFollowScan::ExitCode() const noexcept { return !status_ || lastCode_ == 3 ? 3 : Incomplete() ? 6 : 0; }
void ProcessImageFollowScan::Initial(const V& scan, int code, ProcessImageIntegrityCursor& cursor) {
    if (rounds_ || stopped_) return;
    Publish(scan, code, cursor);
    if (code == 3) Stop("snapshot-failed");
}
void ProcessImageFollowScan::Capture(HANDLE process,
    const ks::cli::behavior_analysis::memory::ProcessInstance& identity, ProcessImageIntegrityCursor& cursor,
    FileArtifactWriter& files, const std::atomic_bool& cancel, const ProcessImageScanYield& yield,
    ProcessImageObservationWindow* window, HANDLE controlWakeEvent) {
    if (!Due() || cancel.load() || (window && !window->AllowSample(GetTickCount64(), yield))) return;
    const auto* environment = project_.FrozenSamplingEnvironment();
    if (!environment || environment->machineId != identity.machineId || environment->bootId != identity.bootId ||
        identity.machineId.empty() || identity.bootId.empty() ||
        (boundTarget_ && *boundTarget_ != identity) ||
        (rounds_ && (N(previous_, "pid") != identity.pid ||
            N(previous_, "processCreationFileTime") != identity.creationFileTime100ns))) {
        Fail(s::Failure(ProjectError::InvalidArgument, "imageFollowOriginalSourceChanged", ERROR_INVALID_STATE));
        return;
    }
    if (passPeriod_) {
        // The service callback and identity checks may have taken us past
        // the deadline. Only an actual admission establishes the next period.
        const auto now = GetTickCount64();
        if (!window || !window->InTime(now) || cancel.load() ||
            !passPeriod_->Admit(now - windowStarted_, nextPassDeferred_)) return;
    }
    if (!boundTarget_) boundTarget_ = identity; // One live source; never carry a baseline to another source.
    drainDeferred_ = window && window->drainDeferred;
    // Includes the previous progress receipt and polling latency. This is
    // admission after publication, not the interval between two page reads.
    if (passDelayMs_ && rounds_) latestDelayAfterPassMs_ = GetTickCount64() - lastPublishTick_;
    if (nextPassDeferred_) ++deferredPassesStarted_;
    auto activeSchedule = schedule_;
    activeSchedule.initialAddressOrder = !rounds_;
    activeSchedule.observedWrites = pendingWrites_; // Boundary refresh can admit newly committed writes into this pass.
    activeSchedule.refreshObservedWrites = [this, seen = std::uint64_t{}, first = true]() mutable
        -> const std::map<std::uint64_t, V>* {
        if (!first && seen == observedWriteRevision_) return nullptr;
        first = false;
        seen = observedWriteRevision_;
        return &pendingWrites_;
    };
    bool sourceStopped = false;
    const ProcessImageScanYield service = yield ? ProcessImageScanYield([&] {
        if (sourceStopped || !yield()) { sourceStopped = true; return false; }
        return true;
    }) : ProcessImageScanYield{};
    CaptureRound captured(project_, sample_, cursor.ordinal);
    auto captureSink = captured.Sink();
    captureSink.referenceTimings = window && window->referenceTimings;
    captureSink.compressMemoryBlocks = window && window->compressMemoryBlocks;
    captureSink.controlWakeEvent = controlWakeEvent;
    if (window && window->parallelPageVerification) captureSink.pageVerification = &window->pageVerification;
    // 原控制回调在采集和归档阶段均有效。仅限时入口对新的现场读取额外核验观察期限。
    const ProcessImageScanYield sampleGate = window ? ProcessImageScanYield([&] {
        return window->AllowSample(GetTickCount64(), service);
    }) : ProcessImageScanYield{};
    const ProcessImageScanYield archiveGate = window ? ProcessImageScanYield([&] {
        return window->AllowComparison(GetTickCount64(), service);
    }) : ProcessImageScanYield{};
    const auto scan = CaptureProcessImageIntegrity(project_, sample_, process, identity, cursor, cancel,
        true, 0, &files, window ? sampleGate : service, &activeSchedule, &captureSink);
    Publish(scan.report, scan.exitCode, cursor, &cancel, window ? archiveGate : service, &captured,
        window && window->parallelPageVerification ? &window->publishPageVerification : nullptr);
    const auto sourceWait = WaitForSingleObject(process, 0);
    if (cancel.load()) Stop("cancelled-during-snapshot");
    else if (sourceWait == WAIT_FAILED) Fail(s::Failure(ProjectError::IoError, "imageFollowSourceWait", GetLastError()));
    else if (sourceWait != WAIT_TIMEOUT) Stop("target-exited");
    else if (scan.exitCode == 3) Stop("snapshot-failed");
    else if (sourceStopped) Stop("source-stopping");
    else if (B(files.Status(), "laneBlocked")) Stop("file-lane-blocked");
}
void ProcessImageFollowScan::Publish(const V& scan, int code, ProcessImageIntegrityCursor& cursor,
    const std::atomic_bool* cancel, const ProcessImageScanYield& yield, CaptureRound* captured,
    PageVerificationStats* publishPageVerification)
try {
    PublishWorkReport work(latestPublishWork_, publishWorkTotals_, rounds_ == UINT64_MAX ? rounds_ : rounds_ + 1);
    work.reads.windowVerification = publishPageVerification;
    std::optional<HistorySnapshotReads> localReads;
    auto* selectedReads = captured && captured->state_ ? &captured->state_->reads : nullptr;
    if (selectedReads && !selectedReads->Matches(project_, sample_)) { selectedReads->Release(); selectedReads = nullptr; }
    if (!selectedReads) { localReads.emplace(project_, sample_); selectedReads = &*localReads; }
    auto& reads = *selectedReads;
    PublishReadBinding readBinding(reads, work.reads);
    if (cursor.blocked || cursor.ordinal == UINT64_MAX || rounds_ == UINT64_MAX) {
        Fail(s::Failure(ProjectError::RecoveryRequired, "imageFollowMemoryLaneBlocked")); return;
    }
    auto index = Index(scan);
    auto nextSchedule = schedule_;
    auto nextGaps = std::make_shared<GapHistory>();
    const auto* priorGaps = gapHistory_.get();
    {
        WorkTimer timer(&work.validation);
        // A stop can interrupt the comparison below, but must not lose the
        // original snapshot's round index while validating committed bytes.
        if (const auto valid = CheckUnsampledSources(project_, sample_, index, &reads, priorGaps, *nextGaps, nullptr); !valid) { Fail(valid); return; }
        if (const auto valid = ValidateProcessImageScanSchedule(index, &nextSchedule); !valid) { Fail(valid); return; }
        timer.Complete();
    }
    V changes;
    const char* comparisonState = rounds_ ? "unavailable" : "initial";
    std::uint32_t comparisonError = 0;
    if (rounds_ && s::IsString(previous_, "kind", "live-image-memory-integrity-v1") &&
        s::IsString(index, "kind", "live-image-memory-integrity-v1")) {
        auto compared = Canceled();
        if (!Cancelled(cancel)) {
            WorkTimer timer(&work.comparison);
            // Keep the exact original immutable pins across service yields;
            // each reuse still resolves registration and checks source identity.
            compared = CompareProcessImageFollowRoundsImpl(project_, sample_, previous_, index, changes, cancel, yield,
                &reads, priorGaps, ComparisonOutput::Summary);
            if (compared) timer.Complete();
        }
        work.comparisonCompleted = static_cast<bool>(compared);
        if (!compared && compared.nativeError != ERROR_CANCELLED) { Fail(compared); return; }
        comparisonState = compared ? "complete" : "interrupted";
        comparisonError = compared ? 0 : ERROR_CANCELLED;
        // The comparator publishes no partial array. Deadline, source stop and
        // user cancellation all preserve snapshots but cannot certify live comparison.
        if (!compared) changes = V{};
    }
    const auto summary = ChangeSummary(changes);
    Evidence::JsonObject comparisonFields{{"state", Text(comparisonState)},
        {"classificationCounts", summary}, {"win32Error", V::makeUInt(comparisonError)}};
    std::optional<bool> suffixDifference, repeatedSuffixDifference;
    if (PartialMode(index))
        comparisonFields.emplace_back("supplemental", SupplementSummary(changes, &suffixDifference));
    if (RepeatedMode(index)) comparisonFields.emplace_back("repeatedSupplemental", RepeatedSummary(changes, &repeatedSuffixDifference));
    const auto comparison = Object(std::move(comparisonFields));
    const auto prefixOnlyDifference = RepeatedMode(index) ? PrefixOnlyDifference(changes) : std::nullopt;
    std::optional<bool> sustainedDifference, partialBaselineDifference;
    if (const auto* rows = changes.asArray()) for (const auto& row : *rows) {
        if (const auto* gap = row.find("sustainedGapComparison"))
            sustainedDifference = sustainedDifference.value_or(false) || N(*gap, "changedBytes") != 0;
        if (const auto* sources = row.find("partialBaselineComparisons"))
            for (const auto& part : *sources->asArray())
                partialBaselineDifference = partialBaselineDifference.value_or(false) || N(part, "changedBytes") != 0;
    }
    changes = {}; // Only the compact comparison summary is committed or retained live.
    reads.Release(); // All source leases ended with validation/comparison, before the index transaction.
    work.retainedSnapshots = reads.RetainedSnapshots();
    work.retainedHandles = reads.RetainedHandles();
    // A yield can advance Handoff's memory lane. Validate the refreshed cursor
    // before opening this index transaction; the old cursor must never be reused.
    if (cursor.blocked || cursor.ordinal == UINT64_MAX) {
        Fail(s::Failure(ProjectError::RecoveryRequired, "imageFollowMemoryLaneBlocked")); return;
    }
    Evidence::JsonObject scanFields;
    scanFields.reserve(index.asObject()->size());
    for (const auto& field : *index.asObject())
        if (field.first != "allocations" && field.first != "observedWritePriority") scanFields.push_back(field);
    const auto header = Evidence::WriteJson(Object({{"kind", Text(beginKind)}, {"projectId", Text(project_.Info()->projectId)},
        {"sampleId", Text(sample_)}, {"round", Number(rounds_ + 1)}, {"previousRoundOrdinal", Number(lastOrdinal_)},
        {"scan", V::makeObject(std::move(scanFields))}}));
    Evidence::JsonObject footerFields{{"kind", Text(endKind)}, {"allocations", Number(Rows(index).size())},
        {"exitCode", V::makeUInt(code)}, {"comparison", comparison}};
    if (const auto* writes = index.find("observedWritePriority")) {
        std::uint64_t count = 0;
        for (const auto& entry : *writes->asArray()) {
            const auto size = entry.find("observations")->asArray()->size();
            if (size > UINT64_MAX - count) throw std::length_error("imageFollowWriteCount");
            count += size;
        }
        footerFields.emplace_back("observedWrites", Number(count));
    }
    const auto footer = Evidence::WriteJson(V::makeObject(std::move(footerFields)));
    const auto ordinal = cursor.ordinal + 1;
    a::RawEvidenceReceipt receipt;
    const auto previousSequence = cursor.previousSequence;
    cursor.blocked = true;
    const ProjectRawEvidenceWrite write{project_.Info()->projectId, sample_, ordinal, previousSequence,
        [&](a::RawEvidenceArchive& archive) -> ProjectResult {
            const auto append = [&](std::string_view text) -> ProjectResult {
                const a::RawEvidenceInput input{text, {}};
                const auto added = archive.Append(std::span(&input, 1));
                return added.result.status == a::SegmentWriteStatus::Ok ? ProjectResult{} :
                    s::Failure(ProjectError::IoError, "imageFollowIndexAppend", added.result.error.win32Error);
            };
            if (const auto status = append(header); !status) return status;
            if (const auto* writes = index.find("observedWritePriority")) {
                std::uint64_t at = 0;
                for (const auto& entry : *writes->asArray()) for (const auto& observation : *entry.find("observations")->asArray()) {
                    const auto text = Evidence::WriteJson(Object({{"kind", Text(writeKind)}, {"index", Number(at++)},
                        {"allocationBase", Field(entry, "allocationBase")},
                        {"currentInventoryImage", Field(entry, "currentInventoryImage")},
                        {"admittedAfterOrder", Field(entry, "admittedAfterOrder")}, {"observation", observation}}));
                    if (const auto status = append(text); !status) return status;
                }
            }
            std::uint64_t at = 0;
            for (const auto& row : Rows(index)) {
                const auto text = Evidence::WriteJson(Object({{"kind", Text(rowKind)}, {"index", Number(at++)}, {"allocation", row}}));
                if (const auto status = append(text); !status) return status;
            }
            return append(footer);
        }, ProjectEvidenceLane::MemorySnapshots, &cursor.previousVerified};
    {
        WorkTimer timer(&work.write);
        if (const auto status = project_.WriteRawEvidenceSegment(write, receipt); !status) { cursor.previousVerified.reset(); Fail(status); return; }
        if (receipt.flushed) timer.Complete();
    }
    ProcessImageFollowRecord checked;
    ProjectRawContinuation checkedPin;
    {
        WorkTimer timer(&work.readback);
        if (const auto read = ReadProcessImageFollowRound(project_, sample_, ordinal, previousSequence, checked, &checkedPin); !read) {
            cursor.previousVerified.reset(); Fail(read); return;
        }
        if (!receipt.flushed || checked.boundary.lastSequence != receipt.flushed->lastSequence ||
            checked.round != rounds_ + 1 || checked.previousRoundOrdinal != lastOrdinal_ || checked.exitCode != code ||
            Evidence::WriteJson(checked.comparison) != Evidence::WriteJson(comparison) ||
            Evidence::WriteJson(checked.scan) != Evidence::WriteJson(index)) {
            cursor.previousVerified.reset(); Fail(s::Failure(ProjectError::Corrupt, "imageFollowIndexReadback")); return;
        }
        timer.Complete();
    }
    cursor.ordinal = ordinal; cursor.previousSequence = checked.boundary.lastSequence; cursor.blocked = false;
    cursor.previousVerified = std::move(checkedPin);
    work.committedOrdinal = ordinal;
    work.committedState = s::IsString(checked.comparison, "state", "initial") ? 0 :
        s::IsString(checked.comparison, "state", "complete") ? 1 : s::IsString(checked.comparison, "state", "interrupted") ? 2 : 3;
    work.indexCommitted = true;
    gapHistory_ = std::move(nextGaps);
    if (sustainedDifference) sustainedGapDifferenceObserved_ = sustainedGapDifferenceObserved_.value_or(false) || *sustainedDifference;
    if (partialBaselineDifference)
        partialBaselineDifferenceObserved_ = partialBaselineDifferenceObserved_.value_or(false) || *partialBaselineDifference;
    if (prefixOnlyDifference) prefixOnlyDifferenceObserved_ = prefixOnlyDifferenceObserved_.value_or(false) || *prefixOnlyDifference;
    previous_ = std::move(index); latestChange_ = summary; latestComparison_ = comparison;
    if (repeatedSuffixDifference) repeatedSuffixDifferenceObserved_ = repeatedSuffixDifferenceObserved_.value_or(false) || *repeatedSuffixDifference;
    if (suffixDifference) suffixDifferenceObserved_ = suffixDifferenceObserved_.value_or(false) || *suffixDifference;
    if (const auto* extra = comparison.find("supplemental"); extra && extra->asObject()) {
        failedPageDifferenceObserved_ = failedPageDifferenceObserved_ || N(*extra, "allocationsWithDifferences") != 0;
        middleStableDifferenceObserved_ = middleStableDifferenceObserved_ || N(*extra, "middleStableChangedBytes") != 0;
    }
    if (const auto* extra = comparison.find("repeatedSupplemental"); extra && extra->asObject())
        repeatedFailureDifferenceObserved_ = repeatedFailureDifferenceObserved_ || N(*extra, "allocationsWithDifferences") != 0;
    schedule_ = std::move(nextSchedule); // Only advance after the actual round index commits and reads back.
    latestBudget_ = Field(previous_, "roundBudget");
    Evidence::JsonArray sampled;
    for (const auto& row : Rows(previous_)) if (row.find("memoryOrdinal")) sampled.push_back(Coordinate(row));
    latestSampled_ = V::makeArray(std::move(sampled));
    if (const auto* priorities = previous_.find("observedWritePriority")) {
        for (const auto& entry : *priorities->asArray()) {
            const auto base = N(entry, "allocationBase");
            bool consumed = !B(entry, "currentInventoryImage");
            if (consumed) partial_ = true; // The originally queried image was not sampled as a current image.
            for (const auto& row : Rows(previous_)) if (N(row, "allocationBase") == base)
                consumed = consumed || B(row, "captureAttempted");
            if (!consumed) continue; // Preserve deferred observations for the next pass.
            const auto queued = pendingWrites_.find(base);
            const auto& consumedRows = *entry.find("observations")->asArray();
            if (queued == pendingWrites_.end() || queued->second.asArray()->size() < consumedRows.size())
                throw std::invalid_argument("imageFollowWriteQueuePrefix");
            auto remaining = *queued->second.asArray();
            for (std::size_t i = 0; i < consumedRows.size(); ++i)
                if (Evidence::WriteJson(remaining[i]) != Evidence::WriteJson(consumedRows[i]))
                    throw std::invalid_argument("imageFollowWriteQueueChanged");
            remaining.erase(remaining.begin(), remaining.begin() + consumedRows.size());
            if (remaining.empty()) pendingWrites_.erase(queued);
            else queued->second = V::makeArray(std::move(remaining));
        }
    }
    ++rounds_; lastOrdinal_ = ordinal; lastSha_ = std::move(checked.sha256); lastCode_ = code;
    partial_ = partial_ || code != 0;
    partial_ = partial_ || Cancelled(cancel);
    partial_ = partial_ || (rounds_ > 1 && std::string_view(comparisonState) != "complete");
    reason_ = "sampling";
    // Only a committed resumable suffix gets the deferred delay. The next
    // pass always returns to the normal delay, even if both are 100 ms.
    nextPassDeferred_ = drainDeferred_ && !nextPassDeferred_ && !schedule_.pending.empty() &&
        B(latestBudget_, "resumable") && !Cancelled(cancel);
    lastPublishTick_ = GetTickCount64();
    if (passPeriod_) passPeriod_->Published(lastPublishTick_ - windowStarted_);
    // A pass that did not produce an inventory cannot be used as an empty baseline.
    if (!s::IsString(previous_, "kind", "live-image-memory-integrity-v1")) Stop("snapshot-unavailable");
    work.completed = true;
} catch (...) {
    cursor.previousVerified.reset();
    Fail(s::Failure(ProjectError::IoError, "imageFollowPublishException", ERROR_GEN_FAILURE));
}
V ProcessImageFollowScan::Describe() const {
    Evidence::JsonArray pending;
    for (const auto base : schedule_.pending) pending.push_back(Number(base));
    V observed;
    if (PartialMode(previous_)) {
        Evidence::JsonObject flags{{"failedPageDifferenceObserved", V::makeBool(failedPageDifferenceObserved_)},
            {"middleStableDifferenceObserved", V::makeBool(middleStableDifferenceObserved_)}};
        if (RepeatedMode(previous_)) flags.emplace_back("repeatedFailureDifferenceObserved", V::makeBool(repeatedFailureDifferenceObserved_));
        if (suffixDifferenceObserved_) flags.emplace_back("unreturnedSuffixDifferenceObserved", V::makeBool(*suffixDifferenceObserved_));
        if (RepeatedMode(previous_) && repeatedSuffixDifferenceObserved_)
            flags.emplace_back("repeatedUnreturnedSuffixDifferenceObserved", V::makeBool(*repeatedSuffixDifferenceObserved_));
        if (RepeatedMode(previous_) && prefixOnlyDifferenceObserved_)
            flags.emplace_back("prefixOnlyDifferenceObserved", V::makeBool(*prefixOnlyDifferenceObserved_));
        if (RepeatedMode(previous_) && sustainedGapDifferenceObserved_)
            flags.emplace_back("sustainedGapDifferenceObserved", V::makeBool(*sustainedGapDifferenceObserved_));
        if (RepeatedMode(previous_) && partialBaselineDifferenceObserved_)
            flags.emplace_back("partialBaselineDifferenceObserved", V::makeBool(*partialBaselineDifferenceObserved_));
        observed = Object(std::move(flags));
    }
    const auto normalDelay = passDelayMs_.value_or(NormalPassDelayMs);
    const auto minimumDelay = passPeriod_ ? ProcessImagePassPeriod::MinimumRestMs :
        (drainDeferred_ ? DeferredPassDelayMs : normalDelay);
    Evidence::JsonObject fields{{"kind", Text("process-image-follow-v1")}, {"sampleId", Text(sample_)},
        {"rounds", Number(rounds_)}, {"lastRoundOrdinal", Number(lastOrdinal_)}, {"lastRoundSha256", Text(lastSha_)},
        {"lastExitCode", V::makeUInt(lastCode_)}, {"incomplete", V::makeBool(Incomplete())},
        {"exitCode", V::makeUInt(ExitCode())},
        {"stopped", V::makeBool(stopped_)}, {"reason", Text(reason_)}, {"stopped100ns", Number(stopped100ns_)},
        {"minimumDelayAfterPassMs", V::makeUInt(minimumDelay)}, {"latestChanges", latestChange_},
        {"latestComparison", latestComparison_},
        {"latestPublishWork", latestPublishWork_},
        {"publishWorkTotals", PublishTotals(publishWorkTotals_)},
        {"supplementalDifferencesObserved", std::move(observed)},
        {"latestRoundBudget", latestBudget_}, {"latestSampledAllocations", latestSampled_},
        {"pendingAllocations", V::makeArray(std::move(pending))},
        {"pendingObservedWriteAllocations", Number(pendingWrites_.size())},
        {"observedWriteMayBypassDelay", V::makeBool(false)},
        {"error", Text(ProjectErrorName(status_.error))}, {"detail", Text(status_.detail)},
        {"win32Error", V::makeUInt(status_.nativeError)}, {"attribution", Attribution()}};
    if (passPeriod_) {
        const auto elapsed = [](const auto& ms) { return ms ? Number(*ms) : V{}; };
        fields.emplace_back("passPeriodMs", V::makeUInt(passPeriod_->periodMs));
        fields.emplace_back("latestPassStartedMs", elapsed(passPeriod_->latestPassStartedMs));
        fields.emplace_back("latestPassPublishedMs", elapsed(passPeriod_->latestPassPublishedMs));
        fields.emplace_back("latestDelayAfterPassMs", elapsed(passPeriod_->latestDelayAfterPassMs));
        fields.emplace_back("latestPassPeriodMs", elapsed(passPeriod_->latestPassPeriodMs));
        fields.emplace_back("latestPassOverrunMs", elapsed(passPeriod_->latestPassOverrunMs));
    } else if (drainDeferred_ || passDelayMs_)
        fields.emplace_back("normalDelayAfterPassMs", V::makeUInt(normalDelay));
    if (passDelayMs_)
        fields.emplace_back("latestDelayAfterPassMs", latestDelayAfterPassMs_ ? Number(*latestDelayAfterPassMs_) : V{});
    if (drainDeferred_)
        fields.emplace_back("deferredPassesStarted", Number(deferredPassesStarted_));
    return Object(std::move(fields));
}

namespace {
// Only keep the archive coordinates. The bounded snapshot reader owns the data.
struct ReturnTrack {
    struct Span { std::uint64_t end; std::size_t source; };
    // Address-ordered, disjoint intervals. One coordinate per contributing
    // sample, even when the sample filled many non-adjacent holes.
    std::map<std::uint64_t, Span> spans;
    std::vector<V> sources;
    V previous;
    std::uint64_t bytes = 0, covered = 0;
    bool inventoryImage = false;
    std::string path;

    ProjectResult Include(const ArchivedMemorySnapshot& snapshot, const V& coordinate,
        const std::atomic_bool* cancel);
};
using ReturnTracks = std::map<std::uint64_t, ReturnTrack>;

struct ReturnCounts {
    std::uint64_t compared = 0, changed = 0, returned = 0;
    std::uint64_t departed = 0, changedAgain = 0;

    ReturnCounts Since(const ReturnCounts& prior) const {
        return {compared - prior.compared, changed - prior.changed, returned - prior.returned,
            departed - prior.departed, changedAgain - prior.changedAgain};
    }

    // A is the first stable byte at this address, B and C are consecutive captures.
    // The five disjoint classes cover exactly the eligible three-way intersection.
    Evidence::JsonObject Transitions() const {
        return {{"unchangedBaselineBytes", Number(compared - changed - departed)},
            {"departedBytes", Number(departed)}, {"returnedBytes", Number(returned)},
            {"heldDifferentBytes", Number(changed - returned - changedAgain)},
            {"changedAgainBytes", Number(changedAgain)}};
    }
};

struct ByteRuns {
    // Count all runs even when fragmented differences exceed the display limit.
    static constexpr std::size_t maxRanges = 1024;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> ranges;
    std::uint64_t rangeCount = 0, last = 0;

    void Add(std::uint64_t address) {
        if (!rangeCount || address - last != 1) {
            ++rangeCount;
            if (rangeCount <= maxRanges) ranges.emplace_back(address, 1);
        } else if (rangeCount <= maxRanges) ++ranges.back().second;
        last = address;
    }

    V Document() const {
        Evidence::JsonArray values;
        for (const auto& [address, length] : ranges) values.push_back(ByteRange(address, length));
        return V::makeArray(std::move(values));
    }
};

struct ReturnRanges : ReturnCounts {
    ByteRuns restored, repeated;
};

bool OrderedReturnReads(const ArchivedMemorySnapshot& a, const ArchivedMemorySnapshot& b) {
    std::uint64_t af = 0, bf = 0, ab = 0, ae = 0, bb = 0, be = 0;
    return a.range == b.range &&
        s::GetNumber(a.plan, "qpcFrequency", af) && af && s::GetNumber(b.plan, "qpcFrequency", bf) && af == bf &&
        s::GetNumber(a.end, "beginQpc", ab) && ab && s::GetNumber(a.end, "endQpc", ae) && ae >= ab &&
        s::GetNumber(b.end, "beginQpc", bb) && bb > ae && s::GetNumber(b.end, "endQpc", be) && be >= bb &&
        Evidence::WriteJson(Field(a.plan, "target")) == Evidence::WriteJson(Field(b.plan, "target"));
}

// Only complete stable page reads are eligible. Short-read prefixes cannot
// provide either an intermediate change or evidence of its subsequent return.
bool ReturnPage(const ArchivedMemoryPage& page, const ArchivedMemorySnapshot& snapshot) {
    return !page.bytes.empty() && page.bytes.size() == page.range.length &&
        ReadWithinRound(page, snapshot) && ShortReadLayout(page) &&
        ImageProtection(page, snapshot.range.base).has_value();
}

ProjectResult ReturnTrack::Include(const ArchivedMemorySnapshot& snapshot, const V& coordinate,
    const std::atomic_bool* cancel) {
    std::uint64_t frequency = 0;
    if (covered == bytes || !snapshot.capturedBytes ||
        !s::GetNumber(snapshot.plan, "qpcFrequency", frequency) || !frequency) return {};
    const auto source = sources.size();
    for (const auto& page : snapshot.pages) {
        if (Cancelled(cancel)) return Canceled();
        if (!ReturnPage(page, snapshot)) continue;
        auto cursor = page.range.base;
        const auto end = cursor + page.range.length;
        auto it = spans.upper_bound(cursor);
        if (it != spans.begin()) cursor = (std::max)(cursor, std::prev(it)->second.end);
        while (cursor < end) {
            if (Cancelled(cancel)) return Canceled();
            if (it != spans.end() && it->first <= cursor) {
                cursor = (std::max)(cursor, it->second.end);
                ++it;
                continue;
            }
            // Only previously unobserved bytes can acquire a later baseline.
            const auto stop = it == spans.end() ? end : (std::min)(end, it->first);
            if (source == sources.size()) sources.push_back(coordinate);
            if (it != spans.begin() && std::prev(it)->second.end == cursor && std::prev(it)->second.source == source)
                std::prev(it)->second.end = stop;
            else spans.emplace_hint(it, cursor, Span{stop, source});
            covered += stop - cursor;
            cursor = stop;
        }
    }
    return {};
}

ProjectResult CompareReturnBytes(const ArchivedMemorySnapshot& a, const ArchivedMemorySnapshot& b,
    const ArchivedMemorySnapshot& c, std::uint64_t low, std::uint64_t high,
    ReturnRanges& result, bool transitions, const std::atomic_bool* cancel) {
    if (!OrderedReturnReads(a, b) || !OrderedReturnReads(b, c)) return {};
    const auto firstPage = [low](const auto& pages) -> std::size_t {
        return std::lower_bound(pages.begin(), pages.end(), low, [](const auto& page, auto address) {
            return page.range.base + page.range.length <= address;
        }) - pages.begin();
    };
    auto i = firstPage(a.pages), j = firstPage(b.pages), k = firstPage(c.pages);
    while (i < a.pages.size() && j < b.pages.size() && k < c.pages.size()) {
        if (Cancelled(cancel)) return Canceled();
        const auto& x = a.pages[i]; const auto& y = b.pages[j]; const auto& z = c.pages[k];
        const auto endA = x.range.base + x.range.length, endB = y.range.base + y.range.length,
            endC = z.range.base + z.range.length;
        const auto begin = (std::max)({low, x.range.base, y.range.base, z.range.base});
        const auto end = (std::min)({high, endA, endB, endC});
        if (begin < end && ReturnPage(x, a) && ReturnPage(y, b) && ReturnPage(z, c) &&
            SamePageLayout(x, y, begin, end) && SamePageLayout(y, z, begin, end)) {
            result.compared += end - begin;
            const auto length = static_cast<std::size_t>(end - begin);
            const auto first = std::string_view(x.bytes).substr(begin - x.range.base, length);
            const auto middle = std::string_view(y.bytes).substr(begin - y.range.base, length);
            const auto current = std::string_view(z.bytes).substr(begin - z.range.base, length);
            if (first != middle || (transitions && middle != current)) for (std::size_t n = 0; n < length; ++n) {
                if (first[n] == middle[n]) {
                    if (transitions && current[n] != middle[n]) ++result.departed;
                    continue;
                }
                ++result.changed;
                if (first[n] == current[n]) {
                    ++result.returned;
                    result.restored.Add(begin + n);
                } else if (transitions && middle[n] != current[n]) {
                    ++result.changedAgain;
                    result.repeated.Add(begin + n);
                }
            }
        }
        if (end == high) break;
        if (endA == end) ++i;
        if (endB == end) ++j;
        if (endC == end) ++k;
    }
    return {};
}

struct ReturnPass {
    bool transitions = false;
    ReturnTracks next;
    ReturnCounts totals;
    Evidence::JsonArray allocations;

    ProjectResult Observe(const ProjectDocument& project, std::string_view sample,
        const ProcessImageFollowRecord& round, std::uint64_t ordinal, HistorySnapshotReads& reads,
        ReturnTracks& tracks, const V& row, const ArchivedMemorySnapshot* snapshot, bool emit,
        const std::atomic_bool* cancel) {
        const auto base = N(row, "allocationBase"), bytes = N(row, "bytes");
        const auto path = Evidence::WriteJson(Field(row, "mappedNativePath"));
        const auto image = B(row, "inventoryImage");
        const auto prior = tracks.find(base);
        // A deferred inventory row may have no path because the mapping was not read.
        // Keep the last sampled path and require it again on the next actual read.
        const bool deferred = !snapshot && B(row, "captureDeferred") && !B(row, "captureAttempted");
        const bool checkPath = !deferred || row.find("mappedNativePath") != nullptr;
        const bool reset = prior != tracks.end() && (prior->second.bytes != bytes ||
            (checkPath && prior->second.path != path) || prior->second.inventoryImage != image);
        if (next.contains(base)) return s::Failure(ProjectError::Corrupt, "imageReturnDuplicateBase");
        if (!snapshot) {
            if (prior != tracks.end() && !reset && deferred)
                next.emplace(base, std::move(prior->second));
            return {};
        }
        auto& track = next[base];
        if (!reset && prior != tracks.end()) track = std::move(prior->second);
        else { track.bytes = bytes; track.path = path; track.inventoryImage = image; }
        if (!track.previous.isNull() && N(track.previous, "memoryOrdinal") >= N(row, "memoryOrdinal"))
            return s::Failure(ProjectError::Corrupt, "imageReturnMemoryOrder");
        auto fields = *Coordinate(row).asObject();
        fields.emplace_back("round", Number(round.round));
        fields.emplace_back("roundOrdinal", Number(ordinal));
        fields.emplace_back("roundSha256", Text(round.sha256));
        auto current = Object(std::move(fields));
        const bool first = track.sources.empty();
        if (const auto r = track.Include(*snapshot, current, cancel); !r) return r;
        if (emit) {
            const V empty;
            const auto& baseline = track.sources.empty() ? empty : track.sources.front();
            ReturnRanges counts;
            Evidence::JsonArray additional;
            const char* state = "unavailable";
            if (!reset && !baseline.isNull()) {
                if (first) state = "baseline";
                else if (N(baseline, "memoryOrdinal") == N(track.previous, "memoryOrdinal"))
                    state = "awaiting-third";
                SnapshotAccess primary, b;
                const auto previousOrdinal = track.previous.isNull() ? 0 : N(track.previous, "memoryOrdinal");
                if (N(baseline, "memoryOrdinal") < previousOrdinal) {
                    if (const auto r = Snapshot(project, sample, round.scan, baseline, primary, &reads); !r) return r;
                    if (const auto r = Snapshot(project, sample, round.scan, track.previous, b, &reads); !r) return r;
                }
                // Traverse by address so adjacent returns merge even when A
                // came from different rounds. Keep at most one extra read.
                std::optional<SnapshotAccess> extra;
                std::size_t extraIndex = 0;
                for (const auto& [begin, span] : track.spans) {
                    if (Cancelled(cancel)) return Canceled();
                    const auto& coordinate = track.sources[span.source];
                    const ReturnCounts before = counts;
                    if (N(coordinate, "memoryOrdinal") < previousOrdinal) {
                        if (span.source && span.source != extraIndex) {
                            if (const auto r = Snapshot(project, sample, round.scan, coordinate, extra.emplace(), &reads); !r)
                                return r;
                            extraIndex = span.source;
                        }
                        const auto& a = span.source ? **extra : *primary;
                        if (const auto r = CompareReturnBytes(a, *b, *snapshot, begin, span.end, counts, transitions, cancel); !r) return r;
                    }
                    if (span.source) {
                        const auto delta = counts.Since(before);
                        Evidence::JsonObject interval{{"base", Number(begin)}, {"bytes", Number(span.end - begin)},
                            {"baseline", coordinate}, {"comparedBytes", Number(delta.compared)},
                            {"changedFromBaselineBytes", Number(delta.changed)}, {"returnedBytes", Number(delta.returned)}};
                        if (transitions) interval.emplace_back("transitions", Object(delta.Transitions()));
                        additional.push_back(Object(std::move(interval)));
                    }
                }
                if (counts.compared) state = counts.compared == bytes ? "compared" : "partial";
            }
            totals.compared += counts.compared;
            totals.changed += counts.changed;
            totals.returned += counts.returned;
            totals.departed += counts.departed;
            totals.changedAgain += counts.changedAgain;
            const auto& restored = counts.restored;
            Evidence::JsonObject allocation{{"allocationBase", Number(base)}, {"state", Text(state)},
                {"baselineRound", Field(baseline, "round")}, {"previousRound", Field(track.previous, "round")},
                {"currentRound", Number(round.round)}, {"baseline", baseline}, {"previous", track.previous},
                {"current", current}, {"comparedBytes", Number(counts.compared)},
                {"changedFromBaselineBytes", Number(counts.changed)}, {"returnedBytes", Number(counts.returned)},
                {"rangeCount", Number(restored.rangeCount)}, {"rangesTruncated", V::makeBool(restored.rangeCount > restored.ranges.size())},
                {"ranges", restored.Document()}};
            if (transitions) {
                auto detail = counts.Transitions();
                const auto& repeated = counts.repeated;
                detail.emplace_back("changedAgainRangeCount", Number(repeated.rangeCount));
                detail.emplace_back("changedAgainRangesTruncated", V::makeBool(repeated.rangeCount > repeated.ranges.size()));
                detail.emplace_back("changedAgainRanges", repeated.Document());
                allocation.emplace_back("transitions", Object(std::move(detail)));
            }
            if (!additional.empty()) allocation.emplace_back("additionalBaselines", V::makeArray(std::move(additional)));
            allocations.push_back(Object(std::move(allocation)));
        }
        track.previous = std::move(current);
        return {};
    }

    V Document() {
        Evidence::JsonObject result{{"kind", Text("sampled-image-content-returns-v1")},
            {"comparedBytes", Number(totals.compared)}, {"changedFromBaselineBytes", Number(totals.changed)},
            {"returnedBytes", Number(totals.returned)}, {"allocations", V::makeArray(std::move(allocations))},
            {"attribution", Attribution()}};
        if (transitions) result.emplace_back("transitions", Object(totals.Transitions()));
        return Object(std::move(result));
    }
};

struct ReferenceRuns {
    ByteRuns runs;
    std::uint64_t bytes = 0;
    void Add(std::uint64_t address) {
        ++bytes;
        runs.Add(address);
    }
    V Document() const {
        return Object({{"bytes", Number(bytes)}, {"rangeCount", Number(runs.rangeCount)},
            {"rangesTruncated", V::makeBool(runs.rangeCount > runs.ranges.size())}, {"ranges", runs.Document()}});
    }
};

struct ReferenceCounts {
    std::uint64_t observed = 0, compared = 0;
    ReferenceRuns different, unpairedDifferent, nowDifferent, nowMatching, sameValue, changedValue;

    V Comparison() const {
        if (!compared) return {};
        return Object({{"comparedBytes", Number(compared)},
            {"unpairedCurrentBytes", Number(observed - compared)},
            {"unpairedCurrentDifferences", unpairedDifferent.Document()},
            {"matchedBothBytes", Number(compared - nowDifferent.bytes - nowMatching.bytes - sameValue.bytes - changedValue.bytes)},
            {"nowDifferent", nowDifferent.Document()}, {"nowMatching", nowMatching.Document()},
            {"differentBothSameValue", sameValue.Document()}, {"differentBothChangedValue", changedValue.Document()}});
    }
};

// The two verified file identities, hashes and bases must agree before
// sharing the current reference map. No previous page can fill a current gap.
ProjectResult CompareReferenceEndpoints(const ArchivedMemorySnapshot& current,
    const ArchivedMemorySnapshot* previous, const Detection::ImageReferenceBytes& reference,
    ReferenceCounts& counts, const std::atomic_bool* cancel) {
    std::size_t rangeIndex = 0, priorIndex = 0;
    for (const auto& page : current.pages) {
        if (Cancelled(cancel)) return Canceled();
        if (!ReturnPage(page, current)) continue;
        const auto pageEnd = page.range.base + page.range.length;
        while (rangeIndex < reference.ranges.size()) {
            const auto& range = reference.ranges[rangeIndex];
            if (range.base >= pageEnd) break;
            const auto rangeEnd = range.base + range.length;
            auto begin = (std::max)(page.range.base, range.base);
            const auto end = (std::min)(pageEnd, rangeEnd);
            if (rangeEnd <= pageEnd) ++rangeIndex;
            while (begin < end) {
                auto stop = end;
                const ArchivedMemoryPage* prior = nullptr;
                if (previous) {
                    while (priorIndex < previous->pages.size() &&
                        previous->pages[priorIndex].range.base + previous->pages[priorIndex].range.length <= begin)
                        ++priorIndex;
                    if (priorIndex < previous->pages.size()) {
                        const auto& candidate = previous->pages[priorIndex];
                        if (candidate.range.base > begin) stop = (std::min)(end, candidate.range.base);
                        else {
                            stop = (std::min)(end, candidate.range.base + candidate.range.length);
                            if (ReturnPage(candidate, *previous) && SamePageLayout(candidate, page, begin, stop))
                                prior = &candidate;
                        }
                    }
                }
                const auto length = static_cast<std::size_t>(stop - begin);
                const std::string_view expected(reinterpret_cast<const char*>(reference.image.data()) +
                    (begin - current.range.base), length);
                const auto after = std::string_view(page.bytes).substr(begin - page.range.base, length);
                const auto before = prior ? std::string_view(prior->bytes).substr(begin - prior->range.base, length) :
                    std::string_view{};
                counts.observed += length;
                if (prior) counts.compared += length;
                if (after != expected || (prior && before != expected)) {
                    for (std::size_t i = 0; i < length; ++i) {
                        const auto address = begin + i;
                        const bool differs = after[i] != expected[i];
                        if (differs) counts.different.Add(address);
                        if (!prior) {
                            if (differs && previous) counts.unpairedDifferent.Add(address);
                            continue;
                        }
                        if (before[i] == expected[i]) {
                            if (differs) counts.nowDifferent.Add(address);
                        } else if (!differs) counts.nowMatching.Add(address);
                        else if (before[i] == after[i]) counts.sameValue.Add(address);
                        else counts.changedValue.Add(address);
                    }
                }
                begin = stop;
            }
            if (rangeEnd > pageEnd) break;
        }
    }
    return {};
}

struct ReferenceEndpoint {
    V coordinate;
    std::optional<FileArtifactIdentity> identity;
    std::string path;
    bool image = false;
    std::uint64_t deferred = 0;
};
using ReferenceEndpoints = std::map<std::uint64_t, ReferenceEndpoint>;

struct ReferencePass {
    ReferenceEndpoints next;
    Evidence::JsonArray allocations;

    ProjectResult Observe(const ProjectDocument& project, std::string_view sample,
        const ProcessImageFollowRecord& round, std::uint64_t ordinal, HistorySnapshotReads& reads,
        const ReferenceEndpoints& endpoints, const V& row, const ArchivedMemorySnapshot* snapshot,
        const FileArtifact& file, const Detection::ImageReferenceBytes* reference, const std::atomic_bool* cancel) {
        const auto base = N(row, "allocationBase"), bytes = N(row, "bytes");
        const auto found = endpoints.find(base);
        const auto* last = found == endpoints.end() ? nullptr : &found->second;
        const auto path = Evidence::WriteJson(Field(row, "mappedNativePath"));
        const bool image = B(row, "inventoryImage");
        const bool changed = last && (N(last->coordinate, "bytes") != bytes || last->image != image ||
            ((snapshot || row.find("mappedNativePath")) && last->path != path));
        auto deferred = last ? last->deferred : 0;
        const char* state = "capture-unavailable";
        V current, gap;
        ReferenceCounts counts;
        if (!snapshot) {
            if (B(row, "captureDeferred") && !B(row, "captureAttempted")) {
                state = changed ? "allocation-changed" : "deferred";
                if (last && !changed) next.emplace(base, *last).first->second.deferred = ++deferred;
            }
        } else {
            auto fields = *Coordinate(row).asObject();
            fields.emplace_back("round", Number(round.round));
            fields.emplace_back("roundOrdinal", Number(ordinal));
            fields.emplace_back("roundSha256", Text(round.sha256));
            fields.emplace_back("beginQpc", Field(snapshot->end, "beginQpc"));
            fields.emplace_back("endQpc", Field(snapshot->end, "endQpc"));
            fields.emplace_back("qpcFrequency", Field(snapshot->plan, "qpcFrequency"));
            const bool verified = file.complete && file.observation.selectedReference && file.identity &&
                !file.identity->objectOnly && file.identity->volumeSerial &&
                file.identity->fileId.find_first_not_of('0') != std::string::npos;
            fields.emplace_back("fileIdentity", verified ? Field(FileArtifactDetail::Metadata(file), "identity") : V{});
            current = Object(std::move(fields));
            next.emplace(base, ReferenceEndpoint{current, verified ? file.identity : std::nullopt, path, image, 0});
            if (!reference) return {}; // Preceding --round inputs only keep verified coordinates.
            SnapshotAccess source;
            const ArchivedMemorySnapshot* prior = nullptr;
            if (!verified) state = "reference-unavailable";
            else if (!last) state = "first-observation";
            else if (!last->identity) state = "previous-reference-unavailable";
            else if (last->identity != file.identity || !s::IsString(last->coordinate, "fileSha256", file.contentSha256))
                state = "reference-changed";
            else if (changed) state = "allocation-changed";
            else if (N(last->coordinate, "memoryOrdinal") >= N(current, "memoryOrdinal")) state = "memory-order-unavailable";
            else {
                if (const auto r = Snapshot(project, sample, round.scan, last->coordinate, source, &reads); !r) return r;
                if (Evidence::WriteJson(Field(source->plan, "target")) != Evidence::WriteJson(Field(snapshot->plan, "target")))
                    state = "target-changed";
                else if (!OrderedReturnReads(*source, *snapshot)) state = "clock-discontinuity";
                else {
                    prior = &*source;
                    gap = Number(N(snapshot->end, "beginQpc") - N(source->end, "endQpc"));
                }
            }
            if (verified) {
                if (const auto r = CompareReferenceEndpoints(*snapshot, prior, *reference, counts, cancel); !r) return r;
                if (prior) state = counts.compared ? "compared" : "no-common-coverage";
                else if (!last && !counts.observed) state = "no-reference-coverage";
            }
        }
        if (reference) allocations.push_back(Object({{"allocationBase", Number(base)}, {"bytes", Number(bytes)},
            {"state", Text(state)}, {"previous", last ? last->coordinate : V{}}, {"current", std::move(current)},
            {"deferredRounds", Number(deferred)}, {"gapQpc", std::move(gap)},
            {"observedBytes", Number(counts.observed)}, {"unobservedOrExcludedBytes", Number(bytes - counts.observed)},
            {"different", counts.observed ? counts.different.Document() : V{}}, {"comparison", counts.Comparison()}}));
        return {};
    }

    V Document() {
        return Object({{"kind", Text("image-reference-endpoints-v1")},
            {"scope", Text("stable-file-backed-image-bytes-excluding-relocations-and-iat")},
            {"continuousMonitoring", V::makeBool(false)}, {"historicalModuleFileBindingVerified", V{}},
            {"attribution", Attribution()}, {"allocations", V::makeArray(std::move(allocations))}});
    }
};

// Keep only the last complete read for a range still present in the inventory.
// An interval between reads says nothing about the contents during that time.
struct SamplingEndpoint {
    V coordinate;
    std::string target, path;
    std::uint64_t bytes, end, frequency, deferred;
    bool image;
};
using SamplingEndpoints = std::map<std::uint64_t, SamplingEndpoint>;

struct SamplingPass {
    SamplingEndpoints next;
    Evidence::JsonArray allocations;
    std::uint64_t measured = 0;

    void Observe(const ProcessImageFollowRecord& round, std::uint64_t ordinal, const V& row,
        const ArchivedMemorySnapshot* snapshot, const SamplingEndpoints& prior, bool emit) {
        const auto base = N(row, "allocationBase"), bytes = N(row, "bytes");
        const auto found = prior.find(base);
        const auto* last = found == prior.end() ? nullptr : &found->second;
        const auto path = Evidence::WriteJson(Field(row, "mappedNativePath"));
        const bool image = B(row, "inventoryImage");
        const bool changed = last && (bytes != last->bytes || image != last->image ||
            ((snapshot || row.find("mappedNativePath")) && path != last->path));
        const char* state = "unavailable";
        V current, gap;
        auto deferred = last ? last->deferred : 0;
        if (!snapshot) {
            if (B(row, "captureDeferred") && !B(row, "captureAttempted")) {
                state = changed ? "identity-changed" : "deferred";
                if (last && !changed) {
                    ++deferred;
                    next.emplace(base, *last).first->second.deferred = deferred;
                }
            }
        } else {
            current = Object({{"round", Number(round.round)}, {"roundOrdinal", Number(ordinal)},
                {"roundSha256", Text(round.sha256)}, {"memoryOrdinal", Field(row, "memoryOrdinal")},
                {"memorySha256", Field(row, "memorySha256")}, {"beginQpc", Field(snapshot->end, "beginQpc")},
                {"endQpc", Field(snapshot->end, "endQpc")}, {"qpcFrequency", Field(snapshot->plan, "qpcFrequency")}});
            std::uint64_t begin = 0, end = 0, frequency = 0;
            if (!snapshot->completeRange || !bytes || snapshot->capturedBytes != bytes) {
                state = "partial";
            } else if (s::GetNumber(snapshot->end, "beginQpc", begin) && begin &&
                s::GetNumber(snapshot->end, "endQpc", end) && end >= begin &&
                s::GetNumber(snapshot->plan, "qpcFrequency", frequency) && frequency) {
                const auto target = Evidence::WriteJson(Field(snapshot->plan, "target"));
                if (!last) state = "first";
                else if (changed || target != last->target) state = "identity-changed";
                else if (frequency != last->frequency || begin <= last->end) state = "clock-discontinuity";
                else {
                    state = "measured";
                    gap = Number(begin - last->end);
                    ++measured;
                }
                next.emplace(base, SamplingEndpoint{current, target, path, bytes, end, frequency, 0, image});
            }
        }
        if (emit) allocations.push_back(Object({{"allocationBase", Number(base)}, {"bytes", Number(bytes)},
            {"state", Text(state)}, {"previous", last ? last->coordinate : V{}}, {"current", std::move(current)},
            {"deferredRounds", Number(deferred)}, {"gapQpc", std::move(gap)}}));
    }

    V Document() {
        return Object({{"kind", Text("allocation-read-gaps-v1")}, {"continuousMonitoring", V::makeBool(false)},
            {"measuredIntervals", Number(measured)}, {"allocations", V::makeArray(std::move(allocations))}});
    }
};

// Adjacent pages can fail independently. Retain one verified coordinate
// and its layout across rounds, never page bytes or a host page-size guess.
struct PageGapHistory {
    struct Endpoint {
        V coordinate, mapping;
        std::string target, path;
        std::uint64_t snapshotEnd;
        bool image;
    };
    std::optional<Endpoint> last;
    std::uint64_t unobserved = 0;
};

struct PageGapPass {
    const char* state = "not-in-inventory";
    bool found = false, retain = false;
    std::optional<PageGapHistory::Endpoint> current;
    V gap;

    static bool Contains(const V& row, std::uint64_t address) {
        const auto base = N(row, "allocationBase");
        return address >= base && address - base < N(row, "bytes");
    }

    void Observe(std::uint64_t address, const ProcessImageFollowRecord& round, std::uint64_t ordinal,
        const V& row, const ArchivedMemorySnapshot* snapshot, const PageGapHistory& history) {
        if (!Contains(row, address)) return;
        if (found) {
            state = "ambiguous";
            retain = false;
            current.reset();
            gap = {};
            return;
        }
        found = true;
        const auto& last = history.last;
        const auto path = Evidence::WriteJson(Field(row, "mappedNativePath"));
        const bool image = B(row, "inventoryImage");
        const bool changed = last && (N(row, "allocationBase") != N(last->coordinate, "allocationBase") ||
            N(row, "bytes") != N(last->coordinate, "bytes") || image != last->image ||
            ((snapshot || row.find("mappedNativePath")) && path != last->path));
        if (!snapshot) {
            if (B(row, "captureDeferred") && !B(row, "captureAttempted")) {
                retain = !changed;
                state = changed ? "identity-changed" : "deferred";
            } else state = "unavailable";
            return;
        }
        // The strict decoder already checked nonempty consecutive ranges.
        const auto page = std::lower_bound(snapshot->pages.begin(), snapshot->pages.end(), address,
            [](const ArchivedMemoryPage& item, std::uint64_t at) {
                return item.range.base + item.range.length <= at;
            });
        if (page == snapshot->pages.end() || address < page->range.base) {
            state = "page-missing";
            return;
        }
        if (!s::IsString(page->metadata, "state", "sampled") || page->bytes.size() != page->range.length ||
            page->readObservation) {
            state = "page-unavailable";
            return;
        }
        if (N(page->metadata, "pageBase") != page->range.base || !ShortReadLayout(*page) ||
            !ImageProtection(*page, snapshot->range.base)) {
            state = "layout-unverified";
            return;
        }
        const auto frequency = N(snapshot->plan, "qpcFrequency");
        if (!frequency || !ReadWithinRound(*page, *snapshot) || !N(snapshot->end, "beginQpc")) {
            state = "clock-unavailable";
            return;
        }
        const auto begin = N(page->metadata, "readBeginQpc");
        auto fields = *Coordinate(row).asObject();
        fields.emplace_back("round", Number(round.round));
        fields.emplace_back("roundOrdinal", Number(ordinal));
        fields.emplace_back("roundSha256", Text(round.sha256));
        fields.emplace_back("pageBase", Number(page->range.base));
        fields.emplace_back("pageBytes", Number(page->range.length));
        fields.emplace_back("pageSha256", Field(page->metadata, "sha256"));
        fields.emplace_back("recordSequence", Number(page->sequence));
        fields.emplace_back("recordOffset", Number(page->offset));
        fields.emplace_back("readBeginQpc", Number(begin));
        fields.emplace_back("readEndQpc", Number(N(page->metadata, "readEndQpc")));
        fields.emplace_back("qpcFrequency", Number(frequency));
        current = PageGapHistory::Endpoint{Object(std::move(fields)), Field(page->metadata, "mappingBefore"),
            Evidence::WriteJson(Field(snapshot->plan, "target")), path, N(snapshot->end, "endQpc"), image};
        if (!last) state = "first";
        else if (changed || current->target != last->target) state = "identity-changed";
        else if (page->range.base != N(last->coordinate, "pageBase") ||
            page->range.length != N(last->coordinate, "pageBytes") ||
            !SameArchivedMemoryMapping(current->mapping, last->mapping)) state = "layout-changed";
        else if (frequency != N(last->coordinate, "qpcFrequency") ||
            N(snapshot->end, "beginQpc") <= last->snapshotEnd || begin <= N(last->coordinate, "readEndQpc"))
            state = "clock-discontinuity";
        else {
            state = "measured";
            gap = Number(begin - N(last->coordinate, "readEndQpc"));
        }
    }

    // Called only after WriteArchiveVerifier has replayed this round's raw
    // packets, scopes and checkpoints against the sampled target and boot.
    // A measured gap also proves the two page reads share that target and clock.
    ProjectResult WriteReturns(const V& scan, const PageGapHistory& history,
        V& result, const std::atomic_bool* cancel) const {
        Evidence::JsonArray observations;
        V hashesEqual;
        const auto& last = history.last;
        if (!gap.isNull() && last && current) {
            const auto& left = last->coordinate;
            const auto& right = current->coordinate;
            std::string before, after;
            if (s::GetString(left, "pageSha256", before) && s::GetString(right, "pageSha256", after))
                hashesEqual = V::makeBool(before == after);

            const auto base = N(right, "pageBase"), bytes = N(right, "pageBytes");
            const auto allocation = N(right, "allocationBase");
            const auto from = N(left, "readEndQpc"), to = N(right, "readBeginQpc");
            const auto* entries = scan.find("observedWritePriority");
            if (last->image && current->image && entries && bytes && bytes <= UINT64_MAX - base) {
                std::set<std::pair<std::uint64_t, std::uint64_t>> seen;
                for (const auto& entry : *entries->asArray()) {
                    if (Cancelled(cancel)) return Canceled();
                    if (N(entry, "allocationBase") != allocation || !B(entry, "currentInventoryImage")) continue;
                    for (const auto& event : *entry.find("observations")->asArray()) {
                        if (Cancelled(cancel)) return Canceled();
                        const auto enter = N(event, "enterQpc"), returned = N(event, "returnQpc");
                        if (enter <= from || returned < enter || returned >= to) continue;
                        // Only the verified post-return prefix can be intersected.
                        // Neither the requested nor the completed tail has that mapping evidence.
                        const auto address = N(event, "writeAddress"), prefix = N(event, "mappingObservedBytes");
                        if (!prefix || prefix > N(event, "completedBytes") || prefix > UINT64_MAX - address) continue;
                        const auto begin = (std::max)(base, address);
                        const auto end = (std::min)(base + bytes, address + prefix);
                        if (begin >= end) continue;
                        const auto& raw = *event.find("evidence")->find("raw");
                        if (!seen.emplace(N(raw, "segmentOrdinal"), N(raw, "sequence")).second) continue;
                        Evidence::JsonObject fields;
                        for (const auto* key : {"evidence", "apiCheckpointSha256", "actorPid", "actorCreationFileTime",
                                "targetPid", "targetCreationFileTime", "enterQpc", "returnQpc", "writeAddress",
                                "completedBytes", "mappingObservedBytes"})
                            fields.emplace_back(key, Field(event, key));
                        fields.emplace_back("overlapBase", Number(begin));
                        fields.emplace_back("overlapBytes", Number(end - begin));
                        observations.push_back(Object(std::move(fields)));
                    }
                    break; // Strict schedule validation allows one entry per allocation.
                }
            }
        }
        const auto count = observations.size();
        result = Object({{"scope", Text("verified-current-round-priority-observations")},
            {"status", Text(count ? "observed-in-gap" : "unknown")}, {"observedCount", Number(count)},
            {"observations", V::makeArray(std::move(observations))}, {"endpointPageHashesEqual", std::move(hashesEqual)},
            {"actualWriteQpc", V{}}, {"contentChanged", V{}}, {"contentRestored", V{}},
            {"mappingAtWriteVerified", V{}}, {"completeCoverage", V::makeBool(false)}});
        return {};
    }

    V Finish(std::uint64_t address, PageGapHistory& history, bool emit, V writeReturns = {}) {
        if (!current) ++history.unobserved;
        V result;
        if (emit) {
            Evidence::JsonObject fields{{"kind", Text("archived-page-read-gap-v1")}, {"address", Number(address)},
                {"state", Text(state)}, {"previous", history.last ? history.last->coordinate : V{}},
                {"current", current ? current->coordinate : V{}}, {"unobservedRounds", Number(history.unobserved)},
                {"gapQpc", std::move(gap)}, {"continuousMonitoring", V::makeBool(false)}, {"attribution", Attribution()}};
            if (!writeReturns.isNull()) fields.emplace_back("writeReturns", std::move(writeReturns));
            result = Object(std::move(fields));
        }
        if (current) history.unobserved = 0;
        if (!retain) history.last = std::move(current);
        return result;
    }
};
} // namespace

static ProjectResult ReadProcessImageFollowHistoryImpl(const ProjectDocument& project, std::string_view sample,
    std::uint64_t selectedRound, std::uint64_t memorySegmentCount, V* out, ProcessImageFollowHistoryJson* encoded,
    const std::atomic_bool* cancel, bool contentReturns,
    bool contentTransitions, bool samplingGaps, bool referenceTransitions, std::uint64_t pageGapAddress, bool pageWriteReturns)
try {
    contentReturns = contentReturns || contentTransitions;
    if (pageWriteReturns && !pageGapAddress) return s::Failure(ProjectError::InvalidArgument, "imageFollowPageWriteReturns");
    if (!project.Info() || !s::IsUuid(sample)) return s::Failure(ProjectError::InvalidArgument, "imageFollowHistory");
    std::uint64_t lastSequence = 0, roundCount = 0, previousOrdinal = 0;
    bool partial = false;
    V previous;
    ProcessImageScanSchedule scheduleHistory;
    GapHistory gaps;
    HistorySnapshotReads reads(project, sample, HistorySnapshotReads::Scope::History);
    FileArtifactDetail::HistoryReader referenceHistory(project, sample);
    const auto readReference = [&](const V& row, FileArtifact& file) -> ProjectResult {
        std::uint64_t fileOrdinal = 0;
        if (!s::GetNumber(row, "fileOrdinal", fileOrdinal)) return {};
        if (const auto status = referenceHistory.Read(fileOrdinal, file, cancel); !status)
            return status.nativeError == ERROR_CANCELLED ? Canceled() : status;
        std::string sha;
        if (!s::GetString(row, "fileSha256", sha) || sha != file.contentSha256 || !file.complete)
            return s::Failure(ProjectError::Corrupt, "imageFollowReferenceCoordinate");
        return {};
    };
    WriteArchiveVerifier writes(project, sample, &reads);
    ReturnTracks returnTracks;
    SamplingEndpoints endpoints;
    PageGapHistory pageHistory;
    ReferenceEndpoints referenceEndpoints;
    Evidence::JsonArray history;
    std::vector<std::string> parts;
    if (encoded) parts.emplace_back(); // recordedRounds is known only after replay.
    // CLI froze this continuous directory through its existing InspectNativeJournalLane.
    for (std::uint64_t ordinal = 1; ordinal && ordinal <= memorySegmentCount; ++ordinal) {
        if (Cancelled(cancel)) return Canceled();
        SnapshotAccess entry;
        const auto read = reads.Read(ordinal, lastSequence, entry);
        if (!read) return read;
        if (entry->imageFollowIndex.isNull()) {
            lastSequence = entry->boundary.lastSequence;
            continue;
        }
        ProcessImageFollowRecord round;
        round.scan = std::move(entry.local.imageFollowIndex);
        round.comparison = Field(entry->end, "comparison");
        round.round = N(entry->plan, "round");
        round.previousRoundOrdinal = N(entry->plan, "previousRoundOrdinal");
        round.exitCode = static_cast<int>(N(entry->end, "exitCode"));
        round.boundary = entry->boundary;
        round.sha256 = std::move(entry.local.sha256);
        if (round.round != roundCount + 1 || round.previousRoundOrdinal != previousOrdinal)
            return s::Failure(ProjectError::Corrupt, "imageFollowRoundChain");
        ++roundCount; previousOrdinal = ordinal; lastSequence = round.boundary.lastSequence;
        partial = partial || round.exitCode != 0;
        GapHistory nextGaps;
        const auto* priorGaps = roundCount > 1 && SameObject(previous, round.scan) ? &gaps : nullptr;
        if (const auto valid = CheckUnsampledSources(project, sample, round.scan, &reads, priorGaps, nextGaps, cancel); !valid) return valid;
        if (const auto valid = ValidateProcessImageScanSchedule(round.scan, &scheduleHistory); !valid) return valid;
        if (const auto valid = writes.Check(round.scan); !valid) return valid;
        // Old records do not acquire a live completion claim on replay.
        if (!round.comparison.isNull() && round.round > 1 &&
            !s::IsString(round.comparison, "state", "complete")) partial = true;
        const bool emit = !selectedRound || selectedRound == round.round;
        ReturnPass returns;
        SamplingPass sampling;
        PageGapPass pagePass;
        ReferencePass referencePass;
        if (referenceTransitions && !priorGaps) referenceEndpoints.clear();
        if (samplingGaps && !priorGaps) endpoints.clear();
        if (pageGapAddress && !priorGaps) pageHistory = {};
        returns.transitions = contentTransitions;
        if (contentReturns && !priorGaps) returnTracks.clear();
        // An isolated --round request needs the same baseline as a full replay.
        // Keep no earlier analysis output or snapshot buffers.
        const bool otherHistory = contentReturns || samplingGaps || referenceTransitions;
        if ((otherHistory || pageGapAddress) && round.round < selectedRound) {
            for (const auto& row : Rows(round.scan)) {
                if (Cancelled(cancel)) return Canceled();
                if (!otherHistory && !PageGapPass::Contains(row, pageGapAddress)) continue;
                std::uint64_t memory = 0;
                SnapshotAccess snapshot;
                if (s::GetNumber(row, "memoryOrdinal", memory)) {
                    if (const auto r = Snapshot(project, sample, round.scan, row, snapshot, &reads); !r) return r;
                }
                if (samplingGaps) sampling.Observe(round, ordinal, row, memory ? &*snapshot : nullptr, endpoints, false);
                if (pageGapAddress) pagePass.Observe(pageGapAddress, round, ordinal, row, memory ? &*snapshot : nullptr, pageHistory);
                if (referenceTransitions) {
                    FileArtifact file;
                    if (memory) {
                        if (const auto r = readReference(row, file); !r) return r;
                    }
                    if (const auto r = referencePass.Observe(project, sample, round, ordinal, reads, referenceEndpoints,
                            row, memory ? &*snapshot : nullptr, file, nullptr, cancel); !r) return r;
                }
                if (contentReturns) {
                    if (const auto r = returns.Observe(project, sample, round, ordinal, reads, returnTracks,
                            row, memory ? &*snapshot : nullptr, false, cancel); !r) return r;
                }
            }
            if (pageGapAddress) pagePass.Finish(pageGapAddress, pageHistory, false);
        }
        if (emit) {
            V changes;
            if (!previous.isNull() && s::IsString(previous, "kind", "live-image-memory-integrity-v1") &&
                s::IsString(round.scan, "kind", "live-image-memory-integrity-v1")) {
                if (const auto compared = CompareProcessImageFollowRoundsImpl(project, sample, previous, round.scan,
                    changes, cancel, {}, &reads, priorGaps, ComparisonOutput::Details); !compared) return compared;
            }
            Evidence::JsonArray analyses;
            const auto replayState = changes.asArray() ? "complete" : round.round == 1 ? "initial" : "unavailable";
            const auto replayCounts = ChangeSummary(changes);
            if (s::IsString(round.comparison, "state", "complete") &&
                (!changes.asArray() || Evidence::WriteJson(Field(round.comparison, "classificationCounts")) !=
                    Evidence::WriteJson(replayCounts)))
                return s::Failure(ProjectError::Corrupt, "imageFollowLiveComparisonMismatch");
            const bool partialMode = PartialMode(round.scan);
            const auto supplemental = SupplementSummary(changes);
            if (partialMode && s::IsString(round.comparison, "state", "complete") &&
                Evidence::WriteJson(Field(round.comparison, "supplemental")) != Evidence::WriteJson(supplemental))
                return s::Failure(ProjectError::Corrupt, "imageFollowLiveSupplementMismatch");
            const auto repeated = RepeatedSummary(changes);
            if (RepeatedMode(round.scan) && s::IsString(round.comparison, "state", "complete") &&
                Evidence::WriteJson(Field(round.comparison, "repeatedSupplemental")) != Evidence::WriteJson(repeated))
                return s::Failure(ProjectError::Corrupt, "imageFollowLiveRepeatedMismatch");
            for (const auto& row : Rows(round.scan)) {
                if (Cancelled(cancel)) return Canceled();
                std::uint64_t memory = 0;
                Detection::ImageReferenceBytes referenceBytes;
                if (!s::GetNumber(row, "memoryOrdinal", memory)) {
                    if (round.exitCode == 0) return s::Failure(ProjectError::Corrupt, "imageFollowSuccessfulRowWithoutSnapshot");
                    if (samplingGaps) sampling.Observe(round, ordinal, row, nullptr, endpoints, true);
                    if (pageGapAddress) pagePass.Observe(pageGapAddress, round, ordinal, row, nullptr, pageHistory);
                    if (referenceTransitions) {
                        if (const auto r = referencePass.Observe(project, sample, round, ordinal, reads, referenceEndpoints,
                                row, nullptr, {}, &referenceBytes, cancel); !r) return r;
                    }
                    if (contentReturns) {
                        if (const auto r = returns.Observe(project, sample, round, ordinal, reads, returnTracks,
                                row, nullptr, true, cancel); !r) return r;
                    }
                    continue;
                }
                SnapshotAccess snapshot;
                if (const auto status = Snapshot(project, sample, round.scan, row, snapshot, &reads); !status) return status;
                if (samplingGaps) sampling.Observe(round, ordinal, row, &*snapshot, endpoints, true);
                if (pageGapAddress) pagePass.Observe(pageGapAddress, round, ordinal, row, &*snapshot, pageHistory);
                if (contentReturns) {
                    if (const auto r = returns.Observe(project, sample, round, ordinal, reads, returnTracks,
                            row, &*snapshot, true, cancel); !r) return r;
                }
                if (const auto* prior = row.find("revisitOf"); prior && prior->asObject()) {
                    // Resolve only real earlier sampled memory, not a loaded-image identity.
                    SnapshotAccess baseline;
                    if (N(*prior, "memoryOrdinal") >= memory ||
                        !Snapshot(project, sample, round.scan, *prior, baseline, &reads) || !baseline->capturedBytes)
                        return s::Failure(ProjectError::Corrupt, "imageFollowRevisitSource");
                }
                FileArtifact file;
                std::vector<Detection::ImageMemoryReference> references;
                if (const auto r = readReference(row, file); !r) return r;
                if (file.complete)
                    references.push_back({N(row, "allocationBase"), &file, referenceTransitions ? &referenceBytes : nullptr});
                V analysis;
                if (const auto status = Detection::AnalyzeImageMemoryIntegrity(*snapshot, memory, references, analysis, cancel); !status) return status;
                if (const auto* summary = row.find("analysisSummary")) {
                    const auto projection = ProcessImageIntegrityArchiveIndex(Object({{"allocations",
                        V::makeArray({Object({{"analysis", analysis}})})}}));
                    const auto* derived = Rows(projection).front().find("analysisSummary");
                    if (!derived || Evidence::WriteJson(*summary) != Evidence::WriteJson(*derived))
                        return s::Failure(ProjectError::Corrupt, "imageFollowAnalysisSummaryMismatch");
                } else if (round.exitCode == 0) return s::Failure(ProjectError::Corrupt, "imageFollowSuccessfulRowWithoutAnalysis");
                if (referenceTransitions) {
                    if (const auto r = referencePass.Observe(project, sample, round, ordinal, reads, referenceEndpoints,
                            row, &*snapshot, file, &referenceBytes, cancel); !r) return r;
                }
                analyses.push_back(Object({{"source", Coordinate(row)}, {"analysis", std::move(analysis)}}));
            }
            Evidence::JsonObject replayFields{{"state", Text(replayState)}, {"classificationCounts", replayCounts}};
            if (partialMode) replayFields.emplace_back("supplemental", supplemental);
            if (RepeatedMode(round.scan)) replayFields.emplace_back("repeatedSupplemental", repeated);
            // Preserve the original key order without copying an already built row.
            Evidence::JsonObject fields;
            fields.reserve(9);
            fields.emplace_back("round", Number(round.round));
            fields.emplace_back("roundOrdinal", Number(ordinal));
            fields.emplace_back("roundSha256", Text(round.sha256));
            fields.emplace_back("exitCode", V::makeUInt(round.exitCode));
            fields.emplace_back("scan", round.scan);
            fields.emplace_back("changes", std::move(changes));
            fields.emplace_back("analyses", V::makeArray(std::move(analyses)));
            fields.emplace_back("captureComparison", std::move(round.comparison));
            fields.emplace_back("replayComparison", Object(std::move(replayFields)));
            if (contentReturns) fields.emplace_back("contentReturns", returns.Document());
            if (samplingGaps) fields.emplace_back("samplingGaps", sampling.Document());
            if (pageGapAddress) {
                V writeReturns;
                if (pageWriteReturns) {
                    if (const auto r = pagePass.WriteReturns(round.scan, pageHistory, writeReturns, cancel); !r) return r;
                }
                fields.emplace_back("pageGap", pagePass.Finish(pageGapAddress, pageHistory, true, std::move(writeReturns)));
            }
            if (referenceTransitions) fields.emplace_back("referenceTransitions", referencePass.Document());
            auto item = Object(std::move(fields));
            if (encoded) {
                // Only the original replay state survives the loop. Keep one
                // complete UTF-8 value per round even if sink buffers split a character.
                auto& part = parts.emplace_back();
                if (parts.size() > 2) part.push_back(',');
                if (!Evidence::WriteJsonToSink(item, [&](std::string_view bytes) {
                        if (Cancelled(cancel)) return false;
                        part.append(bytes);
                        return true;
                    })) return Canceled();
                part.shrink_to_fit();
            } else history.push_back(std::move(item));
        }
        if (contentReturns) {
            returnTracks = std::move(returns.next);
            // For a full A/B/C replay, the first baseline and the latest
            // sample remain relevant when the next round's segments arrive.
            if (!selectedRound && ordinal < memorySegmentCount) {
                for (const auto& trackItem : returnTracks) {
                    if (Cancelled(cancel)) return Canceled();
                    const auto& track = trackItem.second;
                    if (!track.sources.empty()) reads.PreferReturnSource(N(track.sources.front(), "memoryOrdinal"));
                    if (!track.previous.isNull()) reads.PreferReturnSource(N(track.previous, "memoryOrdinal"));
                }
            }
        }
        if (samplingGaps) endpoints = std::move(sampling.next);
        if (referenceTransitions) referenceEndpoints = std::move(referencePass.next);
        gaps = std::move(nextGaps);
        previous = std::move(round.scan);
    }
    if (!roundCount || (selectedRound && selectedRound > roundCount)) return s::Failure(ProjectError::NotFound, "imageFollowRoundMissing");
    const bool incomplete = partial || roundCount < 2 || previousOrdinal != memorySegmentCount;
    Evidence::JsonObject head{{"kind", Text("process-image-follow-history-v1")}, {"projectId", Text(project.Info()->projectId)},
        {"sampleId", Text(sample)}, {"recordedRounds", Number(roundCount)}};
    Evidence::JsonObject tail{{"readThroughMemoryOrdinal", Number(memorySegmentCount)},
        {"unindexedMemoryTail", V::makeBool(previousOrdinal != memorySegmentCount)},
        {"incomplete", V::makeBool(incomplete)}, {"attribution", Attribution()}};
    if (encoded) {
        // Both object fragments are nonempty. Replace just their joining
        // braces with the array delimiters, never search inside JSON values.
        parts.front() = Evidence::WriteJson(Object(std::move(head)));
        parts.front().pop_back();
        parts.front() += ",\"history\":[";
        parts.push_back(Evidence::WriteJson(Object(std::move(tail))));
        parts.back().replace(0, 1, "],");
        if (Cancelled(cancel)) return Canceled();
        *encoded = {std::move(parts), incomplete};
    } else {
        head.emplace_back("history", V::makeArray(std::move(history)));
        head.insert(head.end(), std::make_move_iterator(tail.begin()), std::make_move_iterator(tail.end()));
        *out = Object(std::move(head));
    }
    return {};
} catch (const std::bad_alloc&) { return s::Failure(ProjectError::LimitExceeded, "imageFollowHistoryResources", ERROR_NOT_ENOUGH_MEMORY); }
  catch (...) { return s::Failure(ProjectError::Corrupt, "imageFollowHistoryInvalid"); }

ProjectResult ReadProcessImageFollowHistory(const ProjectDocument& project, std::string_view sample,
    std::uint64_t selectedRound, std::uint64_t memorySegmentCount, V& out, const std::atomic_bool* cancel,
    bool contentReturns, bool contentTransitions, bool samplingGaps, bool referenceTransitions, std::uint64_t pageGapAddress,
    bool pageWriteReturns)
{
    return ReadProcessImageFollowHistoryImpl(project, sample, selectedRound, memorySegmentCount, &out, nullptr,
        cancel, contentReturns, contentTransitions, samplingGaps, referenceTransitions, pageGapAddress, pageWriteReturns);
}

ProjectResult ReadProcessImageFollowHistoryJson(const ProjectDocument& project, std::string_view sample,
    std::uint64_t selectedRound, std::uint64_t memorySegmentCount, ProcessImageFollowHistoryJson& out,
    const std::atomic_bool* cancel, bool contentReturns, bool contentTransitions, bool samplingGaps, bool referenceTransitions,
    std::uint64_t pageGapAddress, bool pageWriteReturns)
{
    return ReadProcessImageFollowHistoryImpl(project, sample, selectedRound, memorySegmentCount, nullptr, &out,
        cancel, contentReturns, contentTransitions, samplingGaps, referenceTransitions, pageGapAddress, pageWriteReturns);
}
} // namespace Ksword::BehaviorAnalysis
