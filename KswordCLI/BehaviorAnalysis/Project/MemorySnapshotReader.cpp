#include "MemorySnapshotReader.h"
#include "ProcessImageIntegrityScan.h"
#include "ProjectStorage.h"

#include "MemorySnapshotDigest.h"
#include <algorithm>
#include <charconv>
#include <chrono>
#include <future>
#include <iterator>
#include <new>
#include <set>

namespace Ksword::BehaviorAnalysis {
namespace {
using namespace ProjectStorage;
namespace archive = ks::cli::behavior_analysis::archive;
namespace memory = ks::cli::behavior_analysis::memory;
using V = Evidence::JsonValue;

// 读取原归档的十进制字符串或JSON UInt；使用独立名称，避免外层调用与ProjectStorage同名函数歧义。
bool GetSnapshotNumber(const V& value, std::string_view key, std::uint64_t& out)
{
    const auto* field = value.find(key);
    if (!field) return false;
    if (field->type() == Evidence::JsonType::UInt) return field->tryGetU64(out);
    if (field->type() != Evidence::JsonType::String) return false;
    // Same canonical decimal contract as ProjectStorage::GetNumber. Unsigned
    // from_chars rejects signs and spaces; consuming the full view rejects suffixes.
    const auto digits = field->textView();
    if (digits.empty() || (digits.front() == '0' && digits.size() != 1)) return false;
    const auto* end = digits.data() + digits.size();
    std::uint64_t number = 0;
    const auto parsed = std::from_chars(digits.data(), end, number);
    if (parsed.ec != std::errc{} || parsed.ptr != end) return false;
    out = number;
    return true;
}

// The writer emits a stable key order. Check every name once in that case,
// retaining the unordered field-set check for differently ordered archives.
bool SnapshotFields(const V& value, std::initializer_list<std::string_view> names)
{
    const auto* object = value.asObject();
    if (!object || object->size() != names.size()) return false;
    return std::equal(object->begin(), object->end(), names.begin(),
        [](const auto& field, std::string_view name) { return field.first == name; }) || Fields(value, names);
}

bool Bool(const V& value, std::string_view key, bool& out)
{
    const auto* field = value.find(key);
    return field && field->tryGetBool(out);
}

bool Range(const V& value, memory::Range& out)
{
    return SnapshotFields(value, {"base", "bytes"}) && GetSnapshotNumber(value, "base", out.base) &&
        GetSnapshotNumber(value, "bytes", out.length) && out.base && out.length && out.base <= UINT64_MAX - out.length;
}

// 只给原格式的两层映射对象、数字和文本提供等值捷径。类型或字段顺序变化仍走原序列化比较。
bool SameMappingFields(const V& left, const V& right, unsigned depth)
{
    if (left.type() != right.type()) return false;
    if (left.isNull()) return true;
    if (left.type() == Evidence::JsonType::String) return left.textView() == right.textView();
    if (left.type() == Evidence::JsonType::UInt) {
        std::uint64_t a = 0, b = 0;
        return left.tryGetU64(a) && right.tryGetU64(b) && a == b;
    }
    const auto* a = left.asObject();
    const auto* b = right.asObject();
    if (!depth || !a || !b || a->size() != b->size()) return false;
    for (std::size_t i = 0; i < a->size(); ++i) {
        if ((*a)[i].first != (*b)[i].first ||
            !SameMappingFields((*a)[i].second, (*b)[i].second, depth - 1)) return false;
    }
    return true;
}

bool Issue(const V* value)
{
    std::uint64_t stage = 0, error = 0;
    std::int64_t native = 0;
    return value && SnapshotFields(*value, {"stage", "win32Error", "ntStatus"}) &&
        GetSnapshotNumber(*value, "stage", stage) && stage <= static_cast<unsigned>(memory::Stage::HashContent) &&
        GetSnapshotNumber(*value, "win32Error", error) && error <= UINT32_MAX && value->find("ntStatus") &&
        (IsNull(*value, "ntStatus") || (value->find("ntStatus")->tryGetI64(native) && native >= INT32_MIN && native <= INT32_MAX));
}

bool Mapping(const V* value)
{
    if (!value) return false;
    if (value->isNull()) return true;
    memory::Range region;
    std::uint64_t number = 0;
    if (!SnapshotFields(*value, {"region", "allocationBase", "state", "type", "protection", "allocationProtection"}) ||
        !value->find("region") || !Range(*value->find("region"), region) || !GetSnapshotNumber(*value, "allocationBase", number)) return false;
    for (const auto key : {"state", "type", "protection", "allocationProtection"})
        if (!GetSnapshotNumber(*value, key, number) || number > UINT32_MAX) return false;
    return true;
}

bool OptionalNumber(const V& value, std::string_view key, std::optional<std::uint64_t>& out)
{
    if (IsNull(value, key)) { out.reset(); return true; }
    std::uint64_t number = 0;
    if (!GetSnapshotNumber(value, key, number)) return false;
    out = number;
    return true;
}

struct HistoricalStop {
    std::uint64_t pid = 0, creation = 0, serial = 0, revision = 0;
    std::string group, stop, backend;
    bool operator==(const HistoricalStop&) const = default;
};

bool StopContext(const V* value, std::uint64_t targetPid, std::uint64_t targetCreation,
    std::optional<HistoricalStop>& out)
{
    if (!value) return false;
    if (value->isNull()) { out.reset(); return true; }
    HistoricalStop token;
    const auto* pid = value->find("pid");
    if (!Fields(*value, {"pid", "creationFileTime", "groupId", "stopId", "backendInstanceId", "eventSerial", "stateRevision"}) ||
        !pid || pid->type() != Evidence::JsonType::UInt || !pid->tryGetU64(token.pid) || token.pid != targetPid ||
        !ProjectStorage::GetNumber(*value, "creationFileTime", token.creation) || token.creation != targetCreation ||
        !GetUuid(*value, "groupId", token.group) || !GetUuid(*value, "stopId", token.stop) ||
        !GetUuid(*value, "backendInstanceId", token.backend) ||
        !ProjectStorage::GetNumber(*value, "eventSerial", token.serial) || !token.serial ||
        !ProjectStorage::GetNumber(*value, "stateRevision", token.revision) || !token.revision) return false;
    out = std::move(token);
    return true;
}

// Historical context is checked and preserved, never converted into live owner tokens.
bool ReadContext(const V* value, std::uint64_t pid, std::uint64_t creation)
{
    if (!value) return true; // Original live writer has no readContext field.
    std::string source, stage;
    bool held = false;
    std::uint64_t error = 0;
    std::optional<HistoricalStop> before, after;
    const auto* nativeError = value->find("win32Error");
    if (!Fields(*value, {"source", "stage", "win32Error", "before", "after", "heldAtBothChecks"}) ||
        !GetString(*value, "source", source) || !GetString(*value, "stage", stage) || !IsText(stage, 256) ||
        !nativeError || nativeError->type() != Evidence::JsonType::UInt || !nativeError->tryGetU64(error) || error > UINT32_MAX ||
        !Bool(*value, "heldAtBothChecks", held) || !StopContext(value->find("before"), pid, creation, before) ||
        !StopContext(value->find("after"), pid, creation, after)) return false;
    if (source == "live-read") return !before && !after && !held;
    return source == "held-event" && before && (!held || (after && *before == *after));
}

// 输入历史计划，兼容原十字段及可选读取上下文/后端；仍拒绝未知键和不完整计划。
bool PlanFields(const V& value)
{
    const auto* fields = value.asObject(); // 只在原计划对象内核对键数，不改写归档JSON。
    const std::size_t expected = 10U + (value.find("readContext") ? 1U : 0U) +
        (value.find("readBackend") ? 1U : 0U) + (value.find("readObservationFormat") ? 1U : 0U);
    if (!fields || fields->size() != expected)
    {
        return false;
    }
    for (const auto key : {"kind", "projectId", "sampleId", "trackingEpoch", "target", "range", "source",
        "atomicProcessSnapshot", "allocationGenerationVerified", "qpcFrequency"})
    {
        if (!value.find(key))
        {
            return false;
        }
    }
    if (value.find("readObservationFormat") &&
        !IsString(value, "readObservationFormat", "separate-unqualified-prefix-v1")) return false;
    return true;
}

// 输入可选原计划字段，输出实际声明；旧档不补r3，坏类型或未知后端不能冒充受支持读取。
bool ReadBackend(const V& value, std::optional<std::string>& out)
{
    out.reset();
    if (!value.find("readBackend"))
    {
        return true;
    }
    std::string backend; // 只接受本产品writer已经写出的两种读取来源。
    if (!GetString(value, "readBackend", backend) || (backend != "r3" && backend != "r0-verified"))
    {
        return false;
    }
    out = std::move(backend);
    return true;
}

class Decoder {
public:
    Decoder(std::string_view project, std::string_view sample) : project_(project), sample_(sample) {}
    ArchivedMemorySnapshot snapshot;
    bool ended = false;
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
    // Per decoder, never a shared per-page counter. The two halves merge
    // only after all callbacks, joins and strict segment checks succeeded.
    PageVerificationAblation pageExperiment;
#endif

    bool Match(const archive::DecodedRecord& record, const MemorySnapshotExpectedRecord& expected)
    {
        const auto* raw = std::get_if<archive::RawRecordV1>(&record.body);
        return raw && raw->metadataJson == expected.metadataJson && raw->inlineRawData == expected.bytes &&
            Record(record);
    }

    // The raw scanner has already joined its JSON parsing worker. Reuse its
    // immutable checked records. Only semantic decoding, each page's independent
    // SHA and (for the writer) exact record matching run here, with no file access.
    // nullopt means no work was dispatched, so the caller can proceed serially.
    std::optional<bool> VerifyPages(std::span<const archive::DecodedRecord> records,
        std::optional<std::span<const MemorySnapshotExpectedRecord>> expected, Decoder& tail, PageVerificationStats* stats)
    {
        if (!planned_ || followIndex_ || ended || !archive::detail::SmallRawBatch(records.size()) ||
            (expected && records.size() > expected->size())) return std::nullopt;
        const auto mid = records.size() / 2;
        auto split = next_;
        for (std::size_t i = 0; i < records.size(); ++i) {
            const auto* raw = std::get_if<archive::RawRecordV1>(&records[i].body);
            if (!raw || !raw->checkedMetadata || raw->inlineRawData.empty() ||
                raw->metadataJson.size() + raw->inlineRawData.size() + archive::kRawRecordV1PrefixBytes >
                    archive::detail::kSmallRawPayload) return std::nullopt;
            if (!CheckedBase(*raw)) {
                const auto* kind = raw->checkedMetadata->find("kind");
                const auto* state = raw->checkedMetadata->find("state");
                if (!kind || kind->textView() != "selected-memory-page-v1" ||
                    !state || state->textView() != "sampled") return std::nullopt;
            }
            // This is only a proposed boundary. Both halves validate every
            // range against the original plan, then the head must reach it.
            if (i < mid) {
                if (raw->inlineRawData.size() > UINT64_MAX - split) return std::nullopt;
                split += raw->inlineRawData.size();
            }
        }
        tail.planned_ = true;
        tail.next_ = split;
        tail.snapshot.range = snapshot.range;
        tail.snapshot.firstSequence = 0;
        tail.snapshot.capturedBytes = 0;
        tail.snapshot.pages.clear();
        using Clock = std::chrono::steady_clock;
        Clock::time_point tailBegin{}, tailEnd{};
        const auto verify = [&](Decoder& decoder, std::size_t first, std::size_t end) {
            for (auto i = first; i < end; ++i) {
                if (expected ? !decoder.Match(records[i], (*expected)[i]) : !decoder.Record(records[i])) return false;
            }
            return true;
        };
        std::future<bool> pending;
        try {
            pending = std::async(std::launch::async, [&] {
                if (stats) tailBegin = Clock::now();
                const bool ok = verify(tail, mid, records.size());
                if (stats) tailEnd = Clock::now();
                return ok;
            });
        } catch (const std::system_error&) {
            return std::nullopt;
        } catch (const std::bad_alloc&) {
            return std::nullopt;
        }
        const auto headBegin = stats ? Clock::now() : Clock::time_point{};
        if (!verify(*this, 0, mid) || next_ != split) {
            pending.wait(); // An earlier failure takes precedence over any later exception.
            return false;
        }
        const auto headEnd = stats ? Clock::now() : Clock::time_point{};
        if (!pending.get()) return false;
        snapshot.pages.insert(snapshot.pages.end(), std::make_move_iterator(tail.snapshot.pages.begin()),
            std::make_move_iterator(tail.snapshot.pages.end()));
        snapshot.capturedBytes += tail.snapshot.capturedBytes;
        next_ = tail.next_;
        if (stats) {
            ++stats->parallelBlocks;
            stats->parallelPages += records.size();
            const auto start = (std::max)(headBegin, tailBegin);
            const auto finish = (std::min)(headEnd, tailEnd);
            if (finish > start) stats->overlapUs += static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(finish - start).count());
        }
        return true;
    }

    bool Record(const archive::DecodedRecord& record)
    {
        const auto* raw = std::get_if<archive::RawRecordV1>(&record.body);
        if (!raw || ended) return false;
        if (!snapshot.firstSequence) snapshot.firstSequence = record.recordSequence;
        // DecodeRaw has already strictly parsed these exact bytes. Borrow only
        // during the block callback. Snapshot members take owning JSON values.
        if (!raw->checkedMetadata) return false;
        const auto& value = *raw->checkedMetadata;
        if (!planned_ && IsString(value, "kind", "process-image-follow-round-v1")) {
            std::uint64_t round = 0, previousRound = 0;
            const auto* scan = value.find("scan");
            if (!raw->inlineRawData.empty() ||
                !Fields(value, {"kind", "projectId", "sampleId", "round", "previousRoundOrdinal", "scan"}) ||
                !IsString(value, "projectId", project_) || !IsString(value, "sampleId", sample_) ||
                !GetSnapshotNumber(value, "round", round) || !round || !GetSnapshotNumber(value, "previousRoundOrdinal", previousRound) ||
                !scan || !scan->asObject() || scan->find("allocations")) return false;
            if (IsString(*scan, "kind", "live-image-memory-integrity-v1") &&
                (!IsString(*scan, "projectId", project_) || !IsString(*scan, "sampleId", sample_))) return false;
            if (scan->find("observedWritePriorityFormat")) {
                if (!IsString(*scan, "observedWritePriorityFormat", "per-observation-record-v1") ||
                    scan->find("observedWritePriority")) return false;
                followWriteFormat_ = true;
            }
            snapshot.plan = value;
            snapshot.imageFollowIndex = *scan;
            planned_ = true; followIndex_ = true;
            return true;
        }
        if (followIndex_) {
            if (!raw->inlineRawData.empty()) return false;
            if (IsString(value, "kind", "process-image-follow-write-v1")) {
                std::uint64_t index = 0, base = 0, admitted = 0;
                bool image = false;
                const auto* observation = value.find("observation");
                if (!followWriteFormat_ || !followRows_.empty() || followWriteCount_ == UINT64_MAX ||
                    !Fields(value, {"kind", "index", "allocationBase", "currentInventoryImage", "admittedAfterOrder", "observation"}) ||
                    !GetSnapshotNumber(value, "index", index) || index != followWriteCount_ ||
                    !GetSnapshotNumber(value, "allocationBase", base) || !base ||
                    !GetSnapshotNumber(value, "admittedAfterOrder", admitted) || !Bool(value, "currentInventoryImage", image) ||
                    !observation || !observation->asObject() || (!followWrites_.empty() && base < followWrites_.back().base)) return false;
                if (followWrites_.empty() || base != followWrites_.back().base)
                    followWrites_.push_back({base, admitted, image, {}});
                auto& group = followWrites_.back();
                if (admitted != group.admitted || image != group.image) return false;
                group.observations.push_back(*observation); ++followWriteCount_;
                return true;
            }
            if (IsString(value, "kind", "process-image-follow-allocation-v1")) {
                std::uint64_t index = 0;
                const auto* allocation = value.find("allocation");
                if (!Fields(value, {"kind", "index", "allocation"}) || !GetSnapshotNumber(value, "index", index) ||
                    index != followRows_.size() || !allocation || !allocation->asObject()) return false;
                followRows_.push_back(*allocation);
                return true;
            }
            std::uint64_t count = 0, code = 0;
            const bool hasComparison = value.find("comparison") != nullptr;
            const bool repeatedMode = IsString(snapshot.imageFollowIndex, "contentComparisonSource", "sampled-baseline-with-repeated-failures-v4");
            const bool partialMode = repeatedMode || IsString(snapshot.imageFollowIndex, "contentComparisonSource", "sampled-baseline-with-partial-supplement-v3");
            if (partialMode && !hasComparison) return false;
            if (!IsString(value, "kind", "process-image-follow-end-v1") ||
                !(followWriteFormat_ ? Fields(value, {"kind", "allocations", "exitCode", "comparison", "observedWrites"}) :
                  hasComparison ? Fields(value, {"kind", "allocations", "exitCode", "comparison"}) :
                    Fields(value, {"kind", "allocations", "exitCode"})) || !GetSnapshotNumber(value, "allocations", count) ||
                count != followRows_.size() || !GetSnapshotNumber(value, "exitCode", code) || (code != 0 && code != 3 && code != 6)) return false;
            if (followWriteFormat_) {
                std::uint64_t writes = 0;
                if (!GetSnapshotNumber(value, "observedWrites", writes) || writes != followWriteCount_) return false;
            }
            if (hasComparison) {
                const auto& comparison = *value.find("comparison");
                std::string state;
                std::uint64_t error = 0, round = 0;
                if (!(repeatedMode ? Fields(comparison, {"state", "classificationCounts", "win32Error", "supplemental", "repeatedSupplemental"}) :
                    partialMode ? Fields(comparison, {"state", "classificationCounts", "win32Error", "supplemental"}) :
                    Fields(comparison, {"state", "classificationCounts", "win32Error"})) ||
                    !GetString(comparison, "state", state) || !GetSnapshotNumber(comparison, "win32Error", error) ||
                    !GetSnapshotNumber(snapshot.plan, "round", round)) return false;
                const bool initial = state == "initial", complete = state == "complete", interrupted = state == "interrupted";
                if ((!initial && !complete && !interrupted && state != "unavailable") ||
                    (initial != (round == 1)) || error != (interrupted ? ERROR_CANCELLED : 0)) return false;
                const auto* counts = comparison.find("classificationCounts");
                if (!counts || (complete ? !counts->asObject() : !counts->isNull())) return false;
                if (complete) for (const auto& [key, ignored] : *counts->asObject()) {
                    std::uint64_t amount = 0;
                    constexpr std::string_view categories[]{"newly-observed-allocation", "prior-inventory-unknown",
                        "snapshot-unavailable", "same-address-mapping-change-clue",
                        "observed-content-difference-mapping-continuity-unknown", "no-observed-content-difference",
                        "partial-byte-comparison", "no-longer-in-selected-inventory", "current-inventory-unknown"};
                    if (std::find(std::begin(categories), std::end(categories), std::string_view(key)) == std::end(categories) ||
                        !GetSnapshotNumber(*counts, key, amount) || !amount) return false;
                }
                if (partialMode) {
                    const auto* supplement = comparison.find("supplemental");
                    std::uint64_t considered = 0, positive = 0, compared = 0, changed = 0, stableCompared = 0, stableChanged = 0;
                    if (!supplement || (complete ?
                        (!Fields(*supplement, {"allocationsConsidered", "allocationsWithDifferences", "comparedBytes", "changedBytes", "middleStableComparedBytes", "middleStableChangedBytes"}) ||
                         !GetSnapshotNumber(*supplement, "allocationsConsidered", considered) || considered > count ||
                         !GetSnapshotNumber(*supplement, "allocationsWithDifferences", positive) || positive > considered ||
                         !GetSnapshotNumber(*supplement, "comparedBytes", compared) ||
                         !GetSnapshotNumber(*supplement, "changedBytes", changed) || changed > compared || (positive && !changed) ||
                         !GetSnapshotNumber(*supplement, "middleStableComparedBytes", stableCompared) ||
                         !GetSnapshotNumber(*supplement, "middleStableChangedBytes", stableChanged) || stableChanged > stableCompared) :
                        !supplement->isNull())) return false;
                }
                if (repeatedMode) {
                    const auto* repeated = comparison.find("repeatedSupplemental");
                    std::uint64_t considered = 0, positive = 0, compared = 0, changed = 0;
                    if (!repeated || (complete ?
                        (!Fields(*repeated, {"allocationsConsidered", "allocationsWithDifferences", "comparedBytes", "changedBytes"}) ||
                         !GetSnapshotNumber(*repeated, "allocationsConsidered", considered) || considered > count ||
                         !GetSnapshotNumber(*repeated, "allocationsWithDifferences", positive) || positive > considered ||
                         !GetSnapshotNumber(*repeated, "comparedBytes", compared) ||
                         !GetSnapshotNumber(*repeated, "changedBytes", changed) || changed > compared || (positive && !changed)) : !repeated->isNull())) return false;
                }
            }
            auto fields = *snapshot.imageFollowIndex.asObject();
            if (code == 0) {
                bool complete = false, visited = false;
                std::uint64_t selected = 0;
                const auto* completeField = snapshot.imageFollowIndex.find("completeCapturedCoverage");
                const auto* visitedField = snapshot.imageFollowIndex.find("allSelectedAllocationsVisited");
                if (!IsString(snapshot.imageFollowIndex, "kind", "live-image-memory-integrity-v1") ||
                    !completeField || !completeField->tryGetBool(complete) || !complete ||
                    !visitedField || !visitedField->tryGetBool(visited) || !visited ||
                    !GetSnapshotNumber(snapshot.imageFollowIndex, "selectedAllocations", selected) || selected != count) return false;
            }
            if (followWriteFormat_) {
                Evidence::JsonArray writes;
                for (auto& group : followWrites_)
                    writes.push_back(Object({{"allocationBase", Number(group.base)},
                        {"observations", V::makeArray(std::move(group.observations))},
                        {"currentInventoryImage", V::makeBool(group.image)}, {"admittedAfterOrder", Number(group.admitted)}}));
                fields.emplace_back("observedWritePriority", V::makeArray(std::move(writes)));
            }
            fields.emplace_back("allocations", V::makeArray(std::move(followRows_)));
            snapshot.imageFollowIndex = V::makeObject(std::move(fields));
            if (!ValidateProcessImageScanSchedule(snapshot.imageFollowIndex)) return false;
            if (const auto* schedule = snapshot.imageFollowIndex.find("allocationSchedule")) {
                std::uint64_t round = 0;
                if (!GetSnapshotNumber(snapshot.plan, "round", round) ||
                    !IsString(*schedule, "mode", round == 1 ? "initial-address-order" : "cross-round")) return false;
            }
            snapshot.end = value;
            ended = true;
            return true;
        }
        if (!planned_) {
            const auto* range = value.find("range");
            const auto* target = value.find("target");
            bool atomic = true, generation = true;
            std::string epoch, machine, boot, instance;
            std::uint64_t pid = 0, created = 0, frequency = 0;
            if (!raw->inlineRawData.empty() || !PlanFields(value) || !ReadBackend(value, snapshot.readBackend) ||
                !IsString(value, "kind", "selected-memory-plan-v1") || !IsString(value, "projectId", project_) ||
                !IsString(value, "sampleId", sample_) || !GetUuid(value, "trackingEpoch", epoch) || !range || !Range(*range, snapshot.range) ||
                !IsString(value, "source", "read-only-memory-sample") ||
                !Bool(value, "atomicProcessSnapshot", atomic) || atomic || !Bool(value, "allocationGenerationVerified", generation) || generation ||
                !GetSnapshotNumber(value, "qpcFrequency", frequency) || !target ||
                !Fields(*target, {"machineId", "bootId", "processInstanceId", "pid", "creationFileTime"}) ||
                !GetString(*target, "machineId", machine) || machine.empty() || !GetString(*target, "bootId", boot) || boot.empty() ||
                !GetString(*target, "processInstanceId", instance) || instance.empty() || !GetSnapshotNumber(*target, "pid", pid) || !pid || pid >= UINT32_MAX ||
                !GetSnapshotNumber(*target, "creationFileTime", created) || !created || !ReadContext(value.find("readContext"), pid, created)) return false;
            snapshot.plan = value;
            readObservationsDeclared_ = value.find("readObservationFormat") != nullptr;
            next_ = snapshot.range.base;
            planned_ = true;
            return true;
        }
        // Only a current-block scanner slot can carry this result. The parser
        // checked the complete sampled shape, both identical non-null mappings,
        // issue, QPC order, non-overflowing ranges and both lengths against the
        // actual payload. Still check this plan's cursor and hash every byte.
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
        if (raw->checkedPageRange.Base()) ++pageExperiment.eligiblePages;
#endif
        if (const auto base = CheckedBase(*raw)) {
            const memory::Range range{base, raw->inlineRawData.size()};
            const auto* sha = value.find("sha256");
            if (range.base != next_ || range.base + range.length > snapshot.range.base + snapshot.range.length ||
                !sha || !Hash(raw->inlineRawData, sha->textView())) return false;
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
            ++pageExperiment.checkedPages;
#endif
            snapshot.capturedBytes += range.length;
            snapshot.pages.push_back({value, range, std::string(raw->inlineRawData), record.recordSequence, record.recordOffset});
            next_ += range.length;
            return true;
        }
        const auto* kind = value.find("kind");
        if (!kind || kind->type() != Evidence::JsonType::String) return false;
        if (kind->textView() == "selected-memory-read-observation-v1") {
            if (!readObservationsDeclared_ || snapshot.pages.empty()) return false;
            auto& page = snapshot.pages.back();
            std::uint64_t returned = 0;
            std::string sha;
            const auto* source = value.find("page");
            const bool attemptedRead = IsString(page.metadata, "state", "read-failed") ||
                IsString(page.metadata, "state", "mapping-unstable") || IsString(page.metadata, "state", "hash-failed");
            if (!attemptedRead || page.readObservation || !page.bytes.empty() ||
                !Fields(value, {"kind", "qualification", "page", "sha256"}) ||
                !IsString(value, "qualification", "unqualified-read-prefix") || !source ||
                Evidence::WriteJson(*source) != Evidence::WriteJson(page.metadata) ||
                !GetSnapshotNumber(page.metadata, "returnedBytes", returned) || !returned || returned > page.range.length ||
                raw->inlineRawData.size() != returned || !GetHash(value, "sha256", sha) ||
                !Hash(raw->inlineRawData, sha)) return false;
            page.readObservation = ArchivedMemoryReadObservation{value, std::string(raw->inlineRawData),
                record.recordSequence, record.recordOffset};
            snapshot.observedReadBytes += returned;
            return true;
        }
        if (kind->textView() == "selected-memory-page-v1") {
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
            ++pageExperiment.fullPages;
#endif
            memory::Range range;
            std::string state;
            std::uint64_t pageBase = 0;
            std::optional<std::uint64_t> begin, end, returned;
            const auto* before = value.find("mappingBefore");
            const auto* after = value.find("mappingAfter");
            // The fixed-format decoder shares an immutable object only after
            // checking every byte of the second mapping against the first.
            // Reuse the semantic verdict only within that same object.
            const bool sharedMapping = before && after && before->asObject() && before->asObject() == after->asObject();
            if (!SnapshotFields(value, {"kind", "pageBase", "range", "state", "mappingBefore", "mappingAfter", "issue", "additionalIssue",
                    "readBeginQpc", "readEndQpc", "returnedBytes", "sha256"}) || !value.find("range") || !Range(*value.find("range"), range) ||
                range.base != next_ || range.base + range.length > snapshot.range.base + snapshot.range.length ||
                !GetSnapshotNumber(value, "pageBase", pageBase) || pageBase > range.base || !GetString(value, "state", state) ||
                !Mapping(before) || (!sharedMapping && !Mapping(after)) || !Issue(value.find("issue")) ||
                (!IsNull(value, "additionalIssue") && !Issue(value.find("additionalIssue"))) ||
                !OptionalNumber(value, "readBeginQpc", begin) || !OptionalNumber(value, "readEndQpc", end) ||
                begin.has_value() != end.has_value() || (begin && *begin > *end) || !OptionalNumber(value, "returnedBytes", returned)) return false;
            if (state == "sampled") {
                const auto* sha = value.find("sha256");
                if (raw->inlineRawData.size() != range.length || !returned || *returned != range.length || !begin ||
                    !sha || sha->type() != Evidence::JsonType::String || !IsHash(sha->textView()) ||
                    !Hash(raw->inlineRawData, sha->textView()) ||
                    before->isNull() || after->isNull() ||
                    (!sharedMapping && !SameArchivedMemoryMapping(*before, *after))) return false;
                snapshot.capturedBytes += range.length;
            } else {
                constexpr std::string_view failures[]{"not-committed", "guarded", "unsafe-read-attributes", "not-readable", "query-failed",
                    "read-failed", "mapping-unstable", "hash-failed"};
                if (std::find(std::begin(failures), std::end(failures), state) == std::end(failures) ||
                    !raw->inlineRawData.empty() || !IsNull(value, "sha256")) return false;
                ++snapshot.unavailablePages;
            }
            snapshot.pages.push_back({value, range, std::string(raw->inlineRawData), record.recordSequence, record.recordOffset});
            next_ += range.length;
            return true;
        }
        bool complete = false, allVisited = false;
        std::uint64_t captured = 0, unavailable = 0, visited = 0, state = 0;
        std::optional<std::uint64_t> begin, end;
        std::uint64_t observed = 0;
        const bool endFields = readObservationsDeclared_ ?
            Fields(value, {"kind", "completeRange", "capturedBytes", "unavailablePages", "visitedPages", "allPagesVisited",
                "state", "issue", "beginQpc", "endQpc", "observedReadBytes"}) &&
                GetSnapshotNumber(value, "observedReadBytes", observed) && observed == snapshot.observedReadBytes && observed :
            Fields(value, {"kind", "completeRange", "capturedBytes", "unavailablePages", "visitedPages", "allPagesVisited",
                "state", "issue", "beginQpc", "endQpc"});
        if (!raw->inlineRawData.empty() || !endFields || !IsString(value, "kind", "selected-memory-end-v1") ||
            !Bool(value, "completeRange", complete) || !Bool(value, "allPagesVisited", allVisited) ||
            !GetSnapshotNumber(value, "capturedBytes", captured) || captured != snapshot.capturedBytes ||
            !GetSnapshotNumber(value, "unavailablePages", unavailable) || unavailable != snapshot.unavailablePages ||
            !GetSnapshotNumber(value, "visitedPages", visited) || visited != snapshot.pages.size() ||
            !GetSnapshotNumber(value, "state", state) || state > static_cast<unsigned>(memory::State::Failed) ||
            !Issue(value.find("issue")) || !OptionalNumber(value, "beginQpc", begin) || !OptionalNumber(value, "endQpc", end) ||
            (end && (!begin || *end < *begin)) || (allVisited && next_ != snapshot.range.base + snapshot.range.length)) return false;
        const bool actual = allVisited && end && next_ == snapshot.range.base + snapshot.range.length && !unavailable &&
            captured == snapshot.range.length && state == static_cast<unsigned>(memory::State::Stopped);
        if (actual != complete) return false;
        snapshot.completeRange = complete;
        snapshot.end = value;
        ended = true;
        return true;
    }
private:
    std::uint64_t CheckedBase(const archive::RawRecordV1& raw) const noexcept
    {
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
        if (!pageExperiment.useCheckedRange) return 0;
#endif
        return raw.checkedPageRange.Base();
    }
    bool Hash(std::string_view bytes, std::string_view expected)
    {
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
        if (!digest_) digest_.emplace(pageExperiment.reuseDigest);
        if (digest_->UsesReusableHash()) ++pageExperiment.reusableDigests;
        else {
            ++pageExperiment.oneShotDigests;
            if (pageExperiment.reuseDigest) ++pageExperiment.digestFallbacks;
        }
#else
        if (!digest_) digest_.emplace();
#endif
        return digest_->MatchesHex(bytes, expected);
    }
    std::optional<PageDigestVerifier> digest_; // 纯索引段及无原始字节的失败记录不打开提供程序。
    std::string_view project_, sample_;
    bool planned_ = false;
    bool followIndex_ = false;
    Evidence::JsonArray followRows_;
    struct FollowWriteGroup {
        std::uint64_t base = 0, admitted = 0;
        bool image = false;
        Evidence::JsonArray observations;
    };
    bool followWriteFormat_ = false;
    std::uint64_t followWriteCount_ = 0;
    std::vector<FollowWriteGroup> followWrites_;
    bool readObservationsDeclared_ = false;
    std::uint64_t next_ = 0;
};
} // namespace

bool SameArchivedMemoryMapping(const Evidence::JsonValue& left, const Evidence::JsonValue& right)
{
    return SameMappingFields(left, right, 2) || Evidence::WriteJson(left) == Evidence::WriteJson(right);
}

std::vector<std::uint64_t> ProcessImageScanOrder(const std::vector<std::uint64_t>& inventory,
    const ProcessImageScanSchedule* schedule)
{
    if (!schedule) return inventory; // Inventory's stable address order for the initial pass.
    std::vector<std::uint64_t> revisit, discovery, order;
    for (const auto base : inventory)
        (schedule->baseline.contains(base) ? revisit : discovery).push_back(base);
    const auto rotate = [](auto& lane, std::uint64_t after) {
        std::rotate(lane.begin(), std::upper_bound(lane.begin(), lane.end(), after), lane.end());
    };
    rotate(revisit, schedule->revisitAfter);
    rotate(discovery, schedule->discoveryAfter);
    order.reserve(inventory.size());
    std::size_t r = 0, d = 0;
    bool chooseDiscovery = schedule->discoveryFirst;
    while (r < revisit.size() || d < discovery.size()) {
        if ((chooseDiscovery && d < discovery.size()) || r == revisit.size()) order.push_back(discovery[d++]);
        else order.push_back(revisit[r++]);
        chooseDiscovery = !chooseDiscovery;
    }
    // One observed allocation, one ordinary allocation. Priority work must not
    // advance the ordinary lane cursors and skip its previously deferred work.
    std::map<std::uint64_t, std::vector<std::size_t>> admissions;
    std::set<std::size_t> priority, ordinary;
    std::map<std::uint64_t, std::size_t> ranks;
    for (std::size_t i = 0; i < order.size(); ++i) {
        ranks.emplace(order[i], i);
        ordinary.insert(i);
        if (schedule->observedWrites.contains(order[i])) {
            const auto at = schedule->observedWriteAfter.find(order[i]);
            admissions[at == schedule->observedWriteAfter.end() ? 0 : at->second].push_back(i);
        }
    }
    std::vector<std::size_t> pending;
    for (const auto base : schedule->pending) if (const auto found = ranks.find(base); found != ranks.end())
        pending.push_back(found->second);
    std::vector<std::uint64_t> combined;
    std::size_t pendingAt = 0;
    bool priorityNext = true;
    for (std::size_t at = 0; at < order.size(); ++at) {
        if (const auto arrivals = admissions.find(at); arrivals != admissions.end()) {
            for (const auto rank : arrivals->second) if (ordinary.erase(rank)) priority.insert(rank);
        }
        // Admissions use the actual full-round position, including this old
        // suffix. A late hint must never reorder an already sampled prefix.
        if (pendingAt < pending.size()) {
            const auto rank = pending[pendingAt++];
            ordinary.erase(rank); priority.erase(rank);
            combined.push_back(order[rank]);
            continue;
        }
        const bool choosePriority = !priority.empty() && (priorityNext || ordinary.empty());
        auto& lane = choosePriority ? priority : ordinary;
        const auto rank = *lane.begin();
        combined.push_back(order[rank]); lane.erase(lane.begin());
        priorityNext = !choosePriority;
    }
    return combined;
}

ProjectResult ValidateProcessImageScanSchedule(const V& scan, ProcessImageScanSchedule* historyState)
try {
    namespace s = ProjectStorage;
    using s::Number;
    using s::Text;
    if (!s::IsString(scan, "kind", "live-image-memory-integrity-v1")) {
        if (historyState) historyState->recentCaptureWindows.clear();
        if (s::IsString(scan, "contentComparisonSource", "sampled-baseline-with-repeated-failures-v4"))
            return s::Failure(ProjectError::Corrupt, "imageFollowRepeatedScanKind");
        return {};
    }
    const auto bad = [] { return s::Failure(ProjectError::Corrupt, "imageFollowAllocationSchedule"); };
    if (scan.find("contentComparisonSource") &&
        (!scan.find("allocationSchedule") ||
         (!s::IsString(scan, "contentComparisonSource", "sampled-baseline-after-deferred-v1") &&
          !s::IsString(scan, "contentComparisonSource", "sampled-baseline-after-unsampled-v2") &&
          !s::IsString(scan, "contentComparisonSource", "sampled-baseline-with-partial-supplement-v3") &&
          !s::IsString(scan, "contentComparisonSource", "sampled-baseline-with-repeated-failures-v4")))) return bad();
    const bool repeatedMode = s::IsString(scan, "contentComparisonSource", "sampled-baseline-with-repeated-failures-v4");
    const bool partialSupplement = repeatedMode || s::IsString(scan, "contentComparisonSource", "sampled-baseline-with-partial-supplement-v3");
    const auto number = [](const V& value, const char* key, std::uint64_t& out) {
        const auto* field = value.find(key);
        return field && (field->tryGetU64(out) || s::GetNumber(value, key, out));
    };
    const auto boolean = [](const V& value, const char* key, bool& out) {
        const auto* field = value.find(key); return field && field->tryGetBool(out);
    };
    const auto* rows = scan.find("allocations");
    if (!rows || !rows->asArray()) return bad();
    std::map<std::uint64_t, const V*> inventory;
    for (const auto& row : *rows->asArray()) {
        std::uint64_t base = 0, bytes = 0;
        // Legacy failed diagnostic rows carry no allocationBase; never seed them.
        if (!row.find("allocationBase") && !scan.find("allocationSchedule")) continue;
        if (!number(row, "allocationBase", base) || !base || !number(row, "bytes", bytes) ||
            !bytes || bytes > UINT64_MAX - base || !inventory.emplace(base, &row).second) return bad();
    }
    if (const auto* timing = scan.find("phaseTimings")) {
        const auto* stages = timing->find("stages");
        const auto* preparation = timing->find("pagePreparation");
        const auto* referenceArchive = timing->find("referenceArchive");
        // All five required fields are checked below. The two optional
        // diagnostics were introduced separately and may occur independently.
        if (!timing->asObject() || timing->asObject()->size() !=
                5u + (preparation ? 1u : 0u) + (referenceArchive ? 1u : 0u) ||
            !s::IsString(*timing, "kind", "image-scan-stage-timings-v1") ||
            !s::IsString(*timing, "clock", "steady-clock") || !s::IsString(*timing, "unit", "microseconds") ||
            !s::IsString(*timing, "scope", "scan-only;excludes-follow-comparison-and-publish;memory-substages-overlap-archive-verify") ||
            !stages || !s::Fields(*stages, {"inventory", "capture", "memoryArchiveVerify", "memoryPrepare", "memoryWriteFlush",
                "memoryStrictReadback", "referenceResolve", "referenceCapture", "integrityAnalysis"})) return bad();
        for (const auto& [name, cost] : *stages->asObject()) {
            std::uint64_t count = 0, elapsed = 0;
            if (!s::Fields(cost, {"calls", "elapsedUs"}) || !number(cost, "calls", count) || !number(cost, "elapsedUs", elapsed) ||
                (!count && elapsed) || (name == "inventory" ? count > 1 : count > inventory.size())) return bad();
        }
        if (referenceArchive) {
            const auto* reference = stages->find("referenceCapture");
            std::uint64_t remainingCalls = 0, remainingUs = 0;
            if (!reference || !number(*reference, "calls", remainingCalls) || !number(*reference, "elapsedUs", remainingUs) ||
                !s::Fields(*referenceArchive, {"direct", "linked"})) return bad();
            // Only successful commits are classified. Subtract instead of
            // summing untrusted counts or durations, including at UINT64_MAX.
            for (const auto* mode : {"direct", "linked"}) {
                const auto* group = referenceArchive->find(mode);
                std::uint64_t calls = 0, elapsed = 0;
                if (!group || !s::Fields(*group, {"calls", "elapsedUs", "sourceReadUs", "sourceHashUs", "compareUs",
                        "writeFlushUs", "strictReadbackUs", "publishUs", "cacheUs"}) ||
                    !s::GetNumber(*group, "calls", calls) || !s::GetNumber(*group, "elapsedUs", elapsed) ||
                    (!calls && elapsed) || calls > remainingCalls || elapsed > remainingUs) return bad();
                remainingCalls -= calls;
                remainingUs -= elapsed;
                for (const auto* key : {"sourceReadUs", "sourceHashUs", "compareUs", "writeFlushUs",
                                        "strictReadbackUs", "publishUs", "cacheUs"}) {
                    std::uint64_t cost = 0;
                    if (!s::GetNumber(*group, key, cost) || cost > elapsed) return bad();
                    elapsed -= cost;
                }
            }
        }
        if (preparation) {
            const auto* reference = stages->find("referenceCapture");
            const auto* analysis = stages->find("integrityAnalysis");
            std::uint64_t calls = 0, elapsed = 0, overlap = 0, captureCount = 0, captureUs = 0, analysisUs = 0;
            if (!reference || !analysis || !s::Fields(*preparation, {"calls", "elapsedUs", "overlapUs"}) ||
                !s::GetNumber(*preparation, "calls", calls) || !s::GetNumber(*preparation, "elapsedUs", elapsed) ||
                !s::GetNumber(*preparation, "overlapUs", overlap) || !number(*reference, "calls", captureCount) ||
                !number(*reference, "elapsedUs", captureUs) || !number(*analysis, "elapsedUs", analysisUs) ||
                calls > captureCount || (!calls && elapsed) || overlap > elapsed || overlap > captureUs ||
                overlap > analysisUs) return bad();
        }
    }
    const auto* meta = scan.find("allocationSchedule");
    ProcessImageScanSchedule declared;
    bool observedImageUnavailable = false;
    const auto* writePriority = scan.find("observedWritePriority");
    if (writePriority) {
        if (!meta || !writePriority->asArray()) return bad();
        std::uint64_t lastBase = 0;
        for (const auto& entry : *writePriority->asArray()) {
            std::uint64_t base = 0, admittedAfter = 0;
            bool image = false;
            const auto* observations = entry.find("observations");
            if (!s::Fields(entry, {"allocationBase", "observations", "currentInventoryImage", "admittedAfterOrder"}) ||
                !number(entry, "allocationBase", base) || !base || base <= lastBase ||
                !number(entry, "admittedAfterOrder", admittedAfter) || admittedAfter > inventory.size() ||
                !boolean(entry, "currentInventoryImage", image) || !observations ||
                !observations->asArray() || observations->asArray()->empty()) return bad();
            lastBase = base;
            bool inventoryImage = false;
            if (const auto found = inventory.find(base); found != inventory.end() &&
                !boolean(*found->second, "inventoryImage", inventoryImage)) return bad();
            if (image != inventoryImage) return bad();
            observedImageUnavailable = observedImageUnavailable || !image;
            for (const auto& observation : *observations->asArray()) {
                const auto* ref = observation.find("evidence");
                const auto* raw = ref ? ref->find("raw") : nullptr;
                const auto* scope = observation.find("scope");
                std::uint64_t allocation = 0, address = 0, bytes = 0, observed = 0, ordinal = 0, sequence = 0;
                std::uint64_t target = 0, creation = 0, value = 0;
                std::string sha, text;
                if (!observation.asObject() || !s::IsString(observation, "kind", "api-image-write-priority-v1") ||
                    !number(observation, "allocationBase", allocation) || allocation != base ||
                    !number(observation, "writeAddress", address) || !address ||
                    !number(observation, "completedBytes", bytes) || !bytes || bytes > UINT64_MAX - address ||
                    !number(observation, "mappingObservedBytes", observed) || !observed || observed > bytes || base > address ||
                    !number(observation, "targetPid", target) || !target || target > UINT32_MAX ||
                    !number(scan, "pid", value) || target != value ||
                    !number(observation, "targetCreationFileTime", creation) ||
                    !creation || !number(scan, "processCreationFileTime", value) || creation != value ||
                    !number(observation, "actorPid", value) || !value || value > UINT32_MAX ||
                    !number(observation, "actorCreationFileTime", value) || !value ||
                    !number(observation, "sessionIdentity", value) || !value ||
                    !ref || !raw || !scope || !scope->asObject() ||
                    !number(*raw, "segmentOrdinal", ordinal) || !ordinal || !number(*raw, "sequence", sequence) || !sequence ||
                    !number(*ref, "sourceSequence", value) || !value ||
                    !s::GetString(scan, "projectId", text) || !s::IsString(*ref, "projectId", text) ||
                    !s::GetString(scan, "sampleId", text) || !s::IsString(*ref, "sampleId", text) ||
                    !s::GetString(observation, "apiCheckpointSha256", sha) || !IsHash(sha) ||
                    !s::IsNull(observation, "mappingAtWriteVerified")) return bad();
            }
            if (image) {
                declared.observedWrites.emplace(base, *observations);
                declared.observedWriteAfter.emplace(base, admittedAfter);
            }
        }
    }
    bool crossRound = false;
    std::uint64_t nextRevisit = 0, nextDiscovery = 0;
    if (meta) {
        std::string mode;
        bool identity = true, inventoryComplete = false;
        std::uint64_t selected = 0, baselineSelected = 0, discoverySelected = 0;
        std::uint64_t baselineAttempted = 0, discoveryAttempted = 0, deferred = 0;
        const auto* pending = meta->find("pendingAllocations");
        if (pending) {
            if (!scan.find("roundBudget") || !pending->asArray()) return bad();
            std::set<std::uint64_t> unique;
            for (const auto& entry : *pending->asArray()) {
                std::uint64_t base = 0;
                if (!number(V::makeObject({{"base", entry}}), "base", base)) return bad();
                if (!base || !unique.insert(base).second) return bad();
                declared.pending.push_back(base);
            }
            if (historyState && declared.pending != historyState->pending) return bad();
        }
        if (!meta->asObject() || meta->asObject()->size() != 13 + (pending ? 1U : 0U) ||
            !s::IsString(*meta, "kind", "baseline-revisit-interleave-v1") ||
            !s::GetString(*meta, "mode", mode) || (mode != "cross-round" && mode != "initial-address-order") ||
            !boolean(*meta, "baselineIdentityVerified", identity) || identity ||
            !boolean(*meta, "discoveryFirst", declared.discoveryFirst) ||
            !boolean(scan, "inventoryComplete", inventoryComplete) || !inventoryComplete ||
            !number(scan, "selectedAllocations", selected) || selected != inventory.size() ||
            !number(*meta, "revisitAfter", declared.revisitAfter) ||
            !number(*meta, "discoveryAfter", declared.discoveryAfter) ||
            !number(*meta, "nextRevisitAfter", nextRevisit) || !number(*meta, "nextDiscoveryAfter", nextDiscovery) ||
            !number(*meta, "baselineSelected", baselineSelected) ||
            !number(*meta, "discoverySelected", discoverySelected) ||
            !number(*meta, "baselineAttempted", baselineAttempted) ||
            !number(*meta, "discoveryAttempted", discoveryAttempted) ||
            !number(*meta, "deferredAllocations", deferred)) return bad();
        crossRound = mode == "cross-round";
        if (!crossRound && (declared.discoveryFirst || declared.revisitAfter || declared.discoveryAfter ||
            nextRevisit || nextDiscovery || baselineSelected || !declared.pending.empty() ||
            (writePriority && !writePriority->asArray()->empty()))) return bad();
        if (historyState && !crossRound && (!historyState->baseline.empty() || !historyState->baselinePredecessor.empty() || !historyState->recentCaptureWindows.empty() || !historyState->pending.empty() ||
            historyState->revisitAfter || historyState->discoveryAfter || historyState->discoveryFirst)) return bad();
        if (historyState && crossRound && (declared.discoveryFirst != historyState->discoveryFirst ||
            declared.revisitAfter != historyState->revisitAfter || declared.discoveryAfter != historyState->discoveryAfter)) return bad();
        std::uint64_t seenBaseline = 0, triedBaseline = 0, triedDiscovery = 0, seenDeferred = 0;
        auto actualRevisit = declared.revisitAfter, actualDiscovery = declared.discoveryAfter;
        std::vector<std::uint64_t> recorded, sorted;
        for (const auto& [base, row] : inventory) sorted.push_back(base);
        for (const auto& row : *rows->asArray()) {
            std::uint64_t base = 0, at = 0;
            bool attempted = false, isDeferred = false;
            std::string lane;
            if (!number(row, "allocationBase", base) || !number(row, "scheduleOrder", at) || at != recorded.size() ||
                !s::GetString(row, "scheduleClass", lane) ||
                !boolean(row, "captureAttempted", attempted) || !boolean(row, "captureDeferred", isDeferred) ||
                attempted == isDeferred || (seenDeferred && attempted)) return bad();
            const auto* prior = row.find("revisitOf");
            const auto* reason = row.find("deferredReason");
            if (!prior || !reason || (isDeferred ?
                !(s::IsString(row, "deferredReason", "scan-stopped-before-allocation") ||
                  (scan.find("roundBudget") && s::IsString(row, "deferredReason", "round-allocation-budget"))) : !reason->isNull())) return bad();
            if (isDeferred && (row.find("memoryOrdinal") || row.find("memorySha256") ||
                row.find("fileOrdinal") || row.find("fileSha256") || row.find("analysisSummary") || row.find("analysis"))) return bad();
            const bool revisit = lane == "baseline-revisit";
            bool priority = false;
            if (writePriority && (!boolean(row, "observedWritePriority", priority) ||
                priority != declared.observedWrites.contains(base) ||
                (priority && declared.observedWriteAfter.at(base) > at))) return bad();
            if (!revisit && lane != "discovery") return bad();
            if (repeatedMode) {
                const auto* window = row.find("recentCaptureWindow");
                const auto* captures = window ? window->find("captures") : nullptr;
                bool truncated = false;
                if (!window || !s::Fields(*window, {"captures", "truncated"}) || !captures || !captures->asArray() || captures->asArray()->size() > 3 ||
                    !boolean(*window, "truncated", truncated) || (truncated && captures->asArray()->size() != 3)) return bad();
                std::uint64_t last = 0;
                for (const auto& coordinate : *captures->asArray()) {
                    std::uint64_t allocation = 0, bytes = 0, ordinal = 0; std::string sha;
                    if (!s::Fields(coordinate, {"allocationBase", "bytes", "memoryOrdinal", "memorySha256"}) ||
                        !number(coordinate, "allocationBase", allocation) || allocation != base ||
                        !number(coordinate, "bytes", bytes) || !bytes || bytes > UINT64_MAX - base ||
                        !number(coordinate, "memoryOrdinal", ordinal) || ordinal <= last || !s::GetHash(coordinate, "memorySha256", sha)) return bad();
                    last = ordinal;
                }
                if (historyState) {
                    const auto found = historyState->recentCaptureWindows.find(base);
                    const auto expected = found == historyState->recentCaptureWindows.end() ? V::makeObject({{"captures", V::makeArray({})}, {"truncated", V::makeBool(false)}}) : found->second;
                    if (Evidence::WriteJson(expected) != Evidence::WriteJson(*window)) return bad();
                }
            }
            if (partialSupplement) {
                const auto* supplemental = row.find("supplementalRevisitOf");
                if (!supplemental || (!supplemental->isNull() && !supplemental->asObject())) return bad();
                if (supplemental->asObject()) {
                    std::uint64_t aBase = 0, bytes = 0, ordinal = 0, middle = 0;
                    std::string sha;
                    if (!revisit || !s::Fields(*supplemental, {"allocationBase", "bytes", "memoryOrdinal", "memorySha256"}) ||
                        !number(*supplemental, "allocationBase", aBase) || aBase != base ||
                        !number(*supplemental, "bytes", bytes) || !bytes || bytes > UINT64_MAX - base ||
                        !number(*supplemental, "memoryOrdinal", ordinal) || !ordinal ||
                        !number(*prior, "memoryOrdinal", middle) || ordinal >= middle ||
                        !s::GetHash(*supplemental, "memorySha256", sha)) return bad();
                }
                if (historyState) {
                    const auto found = historyState->baselinePredecessor.find(base);
                    const V expected = found == historyState->baselinePredecessor.end() ? V{} : found->second;
                    if (Evidence::WriteJson(expected) != Evidence::WriteJson(*supplemental)) return bad();
                }
            }
            if (revisit) {
                std::uint64_t priorBase = 0, bytes = 0, ordinal = 0;
                std::string sha;
                if (!crossRound || !prior->asObject() || prior->asObject()->size() != 4 ||
                    !number(*prior, "allocationBase", priorBase) || priorBase != base ||
                    !number(*prior, "bytes", bytes) || !bytes || bytes > UINT64_MAX - base ||
                    !number(*prior, "memoryOrdinal", ordinal) || !ordinal ||
                    !s::GetString(*prior, "memorySha256", sha) || sha.size() != 64 ||
                    !std::all_of(sha.begin(), sha.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); })) return bad();
                declared.baseline.emplace(base, *prior); ++seenBaseline;
                if (attempted) { ++triedBaseline; if (!priority) actualRevisit = base; }
            } else {
                if (!prior->isNull()) return bad();
                if (attempted) { ++triedDiscovery; if (crossRound && !priority) actualDiscovery = base; }
            }
            if (historyState && crossRound) {
                const auto known = historyState->baseline.find(base);
                if ((known != historyState->baseline.end()) != revisit || (revisit &&
                    Evidence::WriteJson(known->second) != Evidence::WriteJson(*prior))) return bad();
            }
            recorded.push_back(base); seenDeferred += isDeferred;
        }
        bool visited = false, coverage = false;
        if (!boolean(scan, "allSelectedAllocationsVisited", visited) ||
            !boolean(scan, "completeCapturedCoverage", coverage) ||
            (observedImageUnavailable && coverage) ||
            seenBaseline != baselineSelected || inventory.size() - seenBaseline != discoverySelected ||
            triedBaseline != baselineAttempted || triedDiscovery != discoveryAttempted || seenDeferred != deferred ||
            (seenDeferred && (visited || coverage)) || actualRevisit != nextRevisit || actualDiscovery != nextDiscovery ||
            recorded != ProcessImageScanOrder(sorted, crossRound ? &declared : nullptr)) return bad();
    }
    if (const auto* budget = scan.find("roundBudget")) {
        std::uint64_t maximum = 0, attempted = 0, workLimit = 0, elapsed = 0;
        bool exhausted = false, resumable = false, canceled = false;
        std::uint64_t targetError = 0;
        // A bounded initial pass is still initial-address-order. The decoder
        // separately requires that mode only at round one; all initial state,
        // sorted rows and empty incoming pending/history were checked above.
        if (!meta || !meta->find("pendingAllocations") ||
            !s::Fields(*budget, {"kind", "maximumAllocations", "maximumWorkMs", "observedWorkMs", "attemptedAllocations", "exhausted", "resumable"}) ||
            !s::IsString(*budget, "kind", "complete-allocation-transactions-v1") ||
            !number(*budget, "maximumAllocations", maximum) || maximum != ProcessImageScanSchedule::allocationsPerRound ||
            !number(*budget, "maximumWorkMs", workLimit) || workLimit != ProcessImageScanSchedule::workMsPerRound ||
            !number(*budget, "observedWorkMs", elapsed) ||
            !number(*budget, "attemptedAllocations", attempted) || attempted > maximum ||
            !boolean(*budget, "exhausted", exhausted) || !boolean(*budget, "resumable", resumable) ||
            !boolean(scan, "canceled", canceled) || !number(scan, "finalTargetError", targetError) ||
            (resumable && (!exhausted || canceled || targetError))) return bad();
        std::uint64_t actual = 0, deferred = 0;
        for (const auto& row : *rows->asArray()) {
            bool tried = false;
            if (!boolean(row, "captureAttempted", tried)) return bad();
            actual += tried;
            if (!tried) {
                ++deferred;
                if (exhausted != s::IsString(row, "deferredReason", "round-allocation-budget")) return bad();
            }
        }
        if (actual != attempted || (exhausted && (!attempted || !deferred || (attempted != maximum && elapsed < workLimit)))) return bad();
    }
    if (historyState) {
        if (!repeatedMode) historyState->recentCaptureWindows.clear();
        // A deferred row must not erase an older sampled baseline. A complete
        // current inventory may remove absent addresses, without certifying unload.
        bool completeInventory = false;
        if (boolean(scan, "inventoryComplete", completeInventory) && completeInventory)
            std::erase_if(historyState->baseline, [&](const auto& item) { return !inventory.contains(item.first); });
        if (completeInventory)
            std::erase_if(historyState->baselinePredecessor, [&](const auto& item) { return !inventory.contains(item.first); });
        if (completeInventory)
            std::erase_if(historyState->recentCaptureWindows, [&](const auto& item) { return !inventory.contains(item.first); });
        for (const auto& [base, row] : inventory) {
            if (repeatedMode) {
                bool attempted = false;
                if (boolean(*row, "captureAttempted", attempted) && attempted) {
                    std::uint64_t ordinal = 0, bytes = 0; std::string sha;
                    if (!number(*row, "memoryOrdinal", ordinal) || !ordinal || !number(*row, "bytes", bytes) || !s::GetHash(*row, "memorySha256", sha))
                        historyState->recentCaptureWindows.erase(base); // An attempted capture without an original snapshot is a barrier.
                    else {
                        Evidence::JsonArray captures; bool truncated = false;
                        if (const auto found = historyState->recentCaptureWindows.find(base); found != historyState->recentCaptureWindows.end()) {
                            captures = *found->second.find("captures")->asArray(); (void)boolean(found->second, "truncated", truncated);
                        }
                        captures.push_back(V::makeObject({{"allocationBase", Number(base)}, {"bytes", Number(bytes)}, {"memoryOrdinal", Number(ordinal)}, {"memorySha256", Text(sha)}}));
                        if (captures.size() > 3) { captures.erase(captures.begin()); truncated = true; }
                        historyState->recentCaptureWindows[base] = V::makeObject({{"captures", V::makeArray(std::move(captures))}, {"truncated", V::makeBool(truncated)}});
                    }
                }
            }
            const auto* summary = row->find("analysisSummary");
            if (!summary) summary = row->find("analysis");
            std::uint64_t sampled = 0, ordinal = 0, bytes = 0;
            std::string sha;
            if (!summary || !number(*summary, "sampledBytes", sampled) || !sampled ||
                !number(*row, "memoryOrdinal", ordinal) || !ordinal || !number(*row, "bytes", bytes) ||
                !s::GetString(*row, "memorySha256", sha)) continue;
            if (const auto prior = historyState->baseline.find(base); prior != historyState->baseline.end())
                historyState->baselinePredecessor[base] = prior->second;
            else historyState->baselinePredecessor.erase(base);
            historyState->baseline[base] = V::makeObject({{"allocationBase", Number(base)}, {"bytes", Number(bytes)},
                {"memoryOrdinal", Number(ordinal)}, {"memorySha256", Text(sha)}});
        }
        if (meta) {
            historyState->revisitAfter = nextRevisit; historyState->discoveryAfter = nextDiscovery;
            historyState->discoveryFirst = crossRound ? !declared.discoveryFirst : false;
        }
        historyState->pending.clear();
        if (scan.find("roundBudget")) for (const auto& row : *rows->asArray()) {
            bool deferred = false;
            std::uint64_t base = 0;
            if (boolean(row, "captureDeferred", deferred) && deferred && number(row, "allocationBase", base))
                historyState->pending.push_back(base);
        }
    }
    return {};
} catch (const std::bad_alloc&) { return ProjectStorage::Failure(ProjectError::LimitExceeded, "imageFollowScheduleResources", ERROR_NOT_ENOUGH_MEMORY); }
  catch (...) { return ProjectStorage::Failure(ProjectError::Corrupt, "imageFollowAllocationSchedule"); }

struct MemoryHistoryAccess {
    static ProjectResult Scan(const ProjectDocument& project, const ProjectRawEvidenceRead& read,
        archive::RawEvidenceScanResult& out, std::string& hash, ProjectRawContinuation& pin,
        const ProjectRawContinuation& directoryOwner) {
        return project.ReadRawEvidenceSegmentImpl(read, out, &hash, &pin, nullptr, &directoryOwner);
    }
};

static ProjectResult ReadMemorySnapshotImpl(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence, ArchivedMemorySnapshot& out,
    const std::span<const MemorySnapshotExpectedRecord>* expected,
    const archive::RawEvidenceBoundary* expectedBoundary, const std::atomic_bool* cancel,
    ProjectRawContinuation* continuation, bool parallelPageVerification = false, PageVerificationStats* stats = nullptr,
    const ProjectRawContinuation* directoryOwner = nullptr
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
    , PageVerificationAblation* ablation = nullptr
#endif
    )
{
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
    if (ablation) *ablation = {ablation->reuseDigest, ablation->useCheckedRange};
#endif
    if (stats) *stats = {};
    out = {};
    if (continuation) continuation->reset();
    ProjectRawContinuation candidate;
    const auto canceled = [&] { return cancel && cancel->load(); };
    if (canceled()) return Failure(ProjectError::IoError, "memorySnapshotReadbackCancelled", ERROR_CANCELLED);
    if (!project.Info()) return Failure(ProjectError::NotOpen, "project");
    Decoder decoder(project.Info()->projectId, sampleId);
    // A caller with a per-record cancellation token retains its original
    // serial checks. The image writer cancels between complete transactions.
    std::optional<Decoder> tail;
    if (parallelPageVerification && !cancel) tail.emplace(project.Info()->projectId, sampleId);
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
    if (ablation) {
        decoder.pageExperiment = *ablation;
        if (tail) tail->pageExperiment = *ablation;
    }
#endif
    PageVerificationStats measured;
    bool valid = true;
    bool interrupted = false;
    std::size_t matched = 0;
    const auto consume = [&](const archive::DecodedRecord& record) {
        if (canceled()) { interrupted = true; return false; }
        valid = expected ? matched < expected->size() && decoder.Match(record, (*expected)[matched]) :
            decoder.Record(record);
        if (valid && expected) ++matched;
        return valid;
    };
    const auto visitor = [&](const auto&, const auto&, const auto& records) {
        std::span<const archive::DecodedRecord> remaining(records);
        if (tail && !remaining.empty()) {
            // Keep plan and terminal processing on the reader, including
            // their exact byte comparisons and cross-record accounting.
            if (!decoder.snapshot.firstSequence) {
                if (!consume(remaining.front())) return false;
                remaining = remaining.subspan(1);
            }
            auto pages = remaining;
            if (!pages.empty()) {
                const auto* last = std::get_if<archive::RawRecordV1>(&pages.back().body);
                const auto* kind = last && last->checkedMetadata ? last->checkedMetadata->find("kind") : nullptr;
                if (kind && kind->textView() == "selected-memory-end-v1")
                    pages = pages.first(pages.size() - 1);
            }
            const auto originals = expected ? std::optional{expected->subspan(matched)} : std::nullopt;
            if (const auto verified = decoder.VerifyPages(pages, originals, *tail,
                    stats ? &measured : nullptr)) {
                if (!*verified) { valid = false; return false; }
                if (expected) matched += pages.size();
                remaining = remaining.subspan(pages.size());
            }
        }
        for (const auto& record : remaining) if (!consume(record)) return false;
        return true;
    };
    archive::RawEvidenceScanResult checked;
    const ProjectRawEvidenceRead read{project.Info()->projectId, sampleId, ordinal, std::nullopt, previousSequence,
        visitor, std::nullopt, ProjectEvidenceLane::MemorySnapshots, true}; // 仅本次回调借用同一记录的严格解析结果。
    // Raw framing/SHA may finish before Decoder's final semantic/end checks.
    // Keep its pin private until ALL strict/matching/cancel checks have passed.
    const auto status = directoryOwner && continuation
        ? MemoryHistoryAccess::Scan(project, read, checked, decoder.snapshot.sha256, candidate, *directoryOwner)
        : project.ReadRawEvidenceSegment(read, checked, &decoder.snapshot.sha256, continuation ? &candidate : nullptr);
    if (interrupted) return Failure(ProjectError::IoError, "memorySnapshotReadbackCancelled", ERROR_CANCELLED);
    if (!status) return status;
    if (!valid || !decoder.ended || !checked.checked || !checked.VerifiedBoundary(*checked.checked) || !IsHash(decoder.snapshot.sha256) ||
        (expected && matched != expected->size()) || (expectedBoundary && !checked.VerifiedBoundary(*expectedBoundary)))
        return Failure(ProjectError::Corrupt, "memorySnapshotSemanticOrBoundary");
    decoder.snapshot.boundary = *checked.checked;
    // 段头已过 CRC 与身份核对；保存时间直接取写入方在段头里记录的 UTC FILETIME，缺失时保持 0。
    decoder.snapshot.segmentCreatedUtc100ns = checked.segment.framing.header
        ? checked.segment.framing.header->createdUtc100ns : 0;
    if (!decoder.snapshot.imageFollowIndex.isNull()) {
        std::uint64_t previousRound = 0;
        if (!GetSnapshotNumber(decoder.snapshot.plan, "previousRoundOrdinal", previousRound) || previousRound >= ordinal)
            return Failure(ProjectError::Corrupt, "imageFollowPreviousRound");
        const auto* rows = decoder.snapshot.imageFollowIndex.find("allocations");
        for (const auto& row : *rows->asArray()) {
            std::uint64_t memory = 0;
            if (GetSnapshotNumber(row, "memoryOrdinal", memory) && (!memory || memory <= previousRound || memory >= ordinal))
                return Failure(ProjectError::Corrupt, "imageFollowForwardMemoryReference");
            if (const auto* prior = row.find("revisitOf"); prior && prior->asObject()) {
                std::uint64_t baselineOrdinal = 0;
                if (!GetSnapshotNumber(*prior, "memoryOrdinal", baselineOrdinal) || !baselineOrdinal ||
                    baselineOrdinal >= previousRound)
                    return Failure(ProjectError::Corrupt, "imageFollowForwardRevisitReference");
            }
            if (const auto* prior = row.find("supplementalRevisitOf"); prior && prior->asObject() &&
                (IsString(decoder.snapshot.imageFollowIndex, "contentComparisonSource", "sampled-baseline-with-partial-supplement-v3") ||
                 IsString(decoder.snapshot.imageFollowIndex, "contentComparisonSource", "sampled-baseline-with-repeated-failures-v4"))) {
                std::uint64_t baselineOrdinal = 0;
                if (!GetSnapshotNumber(*prior, "memoryOrdinal", baselineOrdinal) || !baselineOrdinal || baselineOrdinal >= previousRound)
                    return Failure(ProjectError::Corrupt, "imageFollowForwardSupplementReference");
            }
            if (IsString(decoder.snapshot.imageFollowIndex, "contentComparisonSource", "sampled-baseline-with-repeated-failures-v4")) {
                const auto* window = row.find("recentCaptureWindow");
                const auto* captures = window ? window->find("captures") : nullptr;
                if (!captures || !captures->asArray()) return Failure(ProjectError::Corrupt, "imageFollowWindowReference");
                for (const auto& coordinate : *captures->asArray()) {
                    std::uint64_t source = 0;
                    if (!GetSnapshotNumber(coordinate, "memoryOrdinal", source) || !source || source >= previousRound)
                        return Failure(ProjectError::Corrupt, "imageFollowForwardWindowReference");
                }
            }
        }
    }
    if (canceled()) return Failure(ProjectError::IoError, "memorySnapshotReadbackCancelled", ERROR_CANCELLED);
    out = std::move(decoder.snapshot);
    if (continuation) *continuation = std::move(candidate);
    if (stats && parallelPageVerification) {
        measured.serialPages = out.pages.size() - measured.parallelPages;
        *stats = measured;
    }
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
    if (ablation) {
        ablation->Add(decoder.pageExperiment);
        if (tail) ablation->Add(tail->pageExperiment);
    }
#endif
    return {};
}

ProjectResult ReadMemorySnapshot(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence, ArchivedMemorySnapshot& out,
    ProjectRawContinuation* continuation)
{
    return ReadMemorySnapshotImpl(project, sampleId, ordinal, previousSequence, out, nullptr, nullptr, nullptr, continuation);
}

ProjectResult ReadMemorySnapshotForPublish(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence, ArchivedMemorySnapshot& out,
    ProjectRawContinuation& continuation, const ProjectRawContinuation* directoryOwner, PageVerificationStats* stats
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
    , PageVerificationAblation* ablation
#endif
    )
{
    return ReadMemorySnapshotImpl(project, sampleId, ordinal, previousSequence, out, nullptr, nullptr, nullptr,
        &continuation, stats != nullptr, stats, directoryOwner
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
        , ablation
#endif
        );
}

ProjectResult ReadMemorySnapshotMatchingRecords(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence,
    std::span<const MemorySnapshotExpectedRecord> expected, const archive::RawEvidenceBoundary& expectedBoundary,
    ArchivedMemorySnapshot& out, const std::atomic_bool* cancel, ProjectRawContinuation* continuation,
    bool parallelPageVerification, PageVerificationStats* stats
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
    , PageVerificationAblation* ablation
#endif
    )
{
    return ReadMemorySnapshotImpl(project, sampleId, ordinal, previousSequence, out, &expected, &expectedBoundary,
        cancel, continuation, parallelPageVerification, stats
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
        , nullptr, ablation
#endif
        );
}

ProjectResult SelectMemorySnapshotBytes(const ArchivedMemorySnapshot& snapshot, memory::Range range, std::string& out)
{
    out.clear();
    if (!range.length || range.base < snapshot.range.base || range.base > UINT64_MAX - range.length ||
        range.base + range.length > snapshot.range.base + snapshot.range.length)
        return Failure(ProjectError::InvalidArgument, "memoryExportRange");
    std::string bytes;
    auto next = range.base;
    const auto end = range.base + range.length;
    for (const auto& page : snapshot.pages) {
        const auto pageEnd = page.range.base + page.range.length;
        if (pageEnd <= next || page.range.base >= end) continue;
        if (page.range.base > next || page.bytes.size() != page.range.length)
            return Failure(ProjectError::RecoveryRequired, "memoryExportGap");
        const auto count = (std::min)(pageEnd, end) - next;
        bytes.append(page.bytes, static_cast<std::size_t>(next - page.range.base), static_cast<std::size_t>(count));
        next += count;
        if (next == end) { out = std::move(bytes); return {}; }
    }
    return Failure(ProjectError::RecoveryRequired, "memoryExportUnvisitedRange");
}

// 只读段头探测最新段号：先倍增找到第一个不存在的段号上界，再在 (已存在, 不存在) 区间二分。
ProjectResult FindLatestMemorySnapshotOrdinal(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t& latest, std::uint64_t limit)
{
    latest = 0;
    const auto* info = project.Info(); // 已打开项目的身份，读请求用它核对登记采样。
    if (!info) {
        return Failure(ProjectError::NotOpen, "project");
    }
    if (limit == 0) {
        return {};
    }

    // probe：判断某个段号的段文件是否存在。
    // - 入参 ordinal：要探测的段号；出参 exists：段头扫描能打开文件时为 true；
    // - 返回：只有“不存在”以外的错误才返回失败，例如权限不足或项目目录被改动。
    const auto probe = [&](std::uint64_t ordinal, bool& exists) -> ProjectResult {
        exists = false;
        archive::RawEvidenceScanResult scanned; // 只承载段头扫描回执，不读取正文。
        ProjectRawEvidenceRead read; // 段头范围的只读请求，走项目登记的固定路径。
        read.projectId = info->projectId;
        read.sampleId = sampleId;
        read.ordinal = ordinal;
        read.endOffset = archive::kSegmentHeaderBytes; // 只扫描 96 字节段头。
        read.lane = ProjectEvidenceLane::MemorySnapshots;
        const auto status = project.ReadRawEvidenceSegment(read, scanned);
        if (!status) {
            return status.error == ProjectError::NotFound ? ProjectResult{} : status;
        }
        exists = true;
        return {};
    };

    // 第一步：倍增探测 1、2、4……，found 记录最后一个存在的段号，missing 记录第一个不存在的段号。
    std::uint64_t found = 0; // 已确认存在的最大段号。
    std::uint64_t missing = 0; // 已确认不存在的最小段号；0 表示还没遇到。
    for (std::uint64_t ordinal = 1; ; ordinal = ordinal > limit / 2 ? limit : ordinal * 2) {
        bool exists = false; // 本次探测结果。
        if (const auto status = probe(ordinal, exists); !status) {
            return status;
        }
        if (!exists) {
            missing = ordinal;
            break;
        }
        found = ordinal;
        if (ordinal == limit) {
            latest = limit; // 达到探测上限，按上限返回。
            return {};
        }
    }

    // 第二步：在 (found, missing) 之间二分，找到最后一个存在的段号。
    while (missing - found > 1) {
        const auto middle = found + (missing - found) / 2; // 区间中点，避免加法溢出。
        bool exists = false; // 中点段号是否存在。
        if (const auto status = probe(middle, exists); !status) {
            return status;
        }
        if (exists) {
            found = middle;
        } else {
            missing = middle;
        }
    }
    latest = found;
    return {};
}
} // namespace Ksword::BehaviorAnalysis
