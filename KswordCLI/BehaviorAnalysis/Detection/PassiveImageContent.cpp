#include "PassiveImageContent.h"

#include "NativeExecutionEntryRead.h"
#include "../Project/NativeImageLoadDocument.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"

#include <algorithm>
#include <array>
#include <limits>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
using namespace ProjectStorage;
using V = Evidence::JsonValue;
namespace n = ks::cli::behavior_analysis::control;
namespace m = ks::cli::behavior_analysis::memory;

bool Numeric(const V& value, std::string_view key, std::uint64_t& out)
{
    const auto* field = value.find(key);
    return field && field->tryGetU64(out);
}
bool Flag(const V& value, std::string_view key)
{
    const auto* field = value.find(key);
    bool out = false;
    return field && field->tryGetBool(out) && out;
}
V Field(const V& value, std::string_view key)
{
    const auto* field = value.find(key);
    return field ? *field : V{};
}
bool Same(const V& a, const V& b)
{
    return Evidence::WriteJson(a) == Evidence::WriteJson(b);
}
bool SameField(const V& a, const V& b, std::string_view key)
{
    const auto* left = a.find(key);
    const auto* right = b.find(key);
    return left && right && Same(*left, *right);
}
V Range(m::Range range)
{
    return Object({{"address", Number(range.base)}, {"bytes", Number(range.length)}});
}
V NativeSource(const ArchivedNativeExecution& source, std::uint64_t ordinal)
{
    return Object({{"stream", Text("raw-native")}, {"ordinal", Number(ordinal)},
        {"sha256", Text(source.sha256)}, {"sequence", Number(source.end.lastSequence)},
        {"recordOffset", Number(source.recordOffset)}, {"blockOrdinal", Number(source.blockOrdinal)},
        {"endOffset", Number(source.end.byteOffset)}, {"document", source.document}});
}
V MemorySource(const ArchivedMemorySnapshot& source, std::uint64_t ordinal)
{
    Evidence::JsonArray pages;
    for (const auto& page : source.pages)
        pages.push_back(Object({{"sequence", Number(page.sequence)}, {"recordOffset", Number(page.offset)},
            {"metadata", page.metadata}}));
    return Object({{"stream", Text("raw-memory")}, {"ordinal", Number(ordinal)},
        {"sha256", Text(source.sha256)}, {"lastSequence", Number(source.boundary.lastSequence)},
        {"endOffset", Number(source.boundary.byteOffset)}, {"blockOrdinal", Number(source.boundary.blockOrdinal)},
        {"plan", source.plan}, {"end", source.end}, {"pages", V::makeArray(std::move(pages))}});
}

// Same owner and strong process; image names, addresses and hashes are not identity.
bool SameOwner(const V& a, const V& b)
{
    for (const auto key : {"projectId", "sampleId", "sessionId", "epoch"})
        if (!SameField(a, b, key)) return false;
    const auto* at = a.find("target");
    const auto* bt = b.find("target");
    const auto* ae = a.find("event");
    const auto* be = b.find("event");
    if (!at || !bt || !ae || !be || !SameField(*ae, *be, "backendInstanceId")) return false;
    for (const auto key : {"pid", "creationFileTime", "processInstanceId"})
        if (!SameField(*at, *bt, key)) return false;
    return true;
}

bool HeldSample(const V& anchor, const ArchivedMemorySnapshot& memory)
{
    const auto* target = anchor.find("target");
    const auto* sampled = memory.plan.find("target");
    const auto* context = memory.plan.find("readContext");
    const auto* event = anchor.find("event");
    if (!target || !sampled || !context || !event || !IsString(*context, "source", "held-event") ||
        !Flag(*context, "heldAtBothChecks")) return false;
    for (const auto key : {"pid", "creationFileTime", "processInstanceId"})
        if (!SameField(*target, *sampled, key)) return false;
    for (const auto key : {"projectId", "sampleId"})
        if (!SameField(anchor, memory.plan, key)) return false;
    for (const auto key : {"before", "after"}) {
        const auto* stop = context->find(key);
        if (!stop) return false;
        for (const auto name : {"groupId", "stopId", "stateRevision"})
            if (!SameField(anchor, *stop, name)) return false;
        if (!SameField(*target, *stop, "pid") || !SameField(*target, *stop, "creationFileTime") ||
            !SameField(*event, *stop, "backendInstanceId")) return false;
        std::uint64_t serial = 0, saved = 0;
        if (!Numeric(*event, "serial", serial) || !Numeric(*stop, "eventSerial", saved) || serial != saved) return false;
    }
    return true;
}

struct SampleWindow {
    std::uint64_t begin = 0, end = 0, frequency = 0, allocation = 0;
    std::string bytes;
};

bool ImageSample(const ArchivedMemorySnapshot& memory, SampleWindow& out)
{
    if (!memory.completeRange || !memory.range.base || !memory.range.length ||
        memory.range.length > UINT64_MAX - memory.range.base ||
        !Numeric(memory.plan, "qpcFrequency", out.frequency) || !out.frequency || memory.pages.empty()) return false;
    std::uint64_t previousEnd = 0;
    for (const auto& page : memory.pages) {
        const auto* before = page.metadata.find("mappingBefore");
        const auto* after = page.metadata.find("mappingAfter");
        std::uint64_t type = 0, state = 0, allocation = 0, begin = 0, end = 0;
        if (!before || !after || !Same(*before, *after) || !IsString(page.metadata, "state", "sampled") ||
            !Numeric(*before, "type", type) || type != MEM_IMAGE || !Numeric(*before, "state", state) || state != MEM_COMMIT ||
            !Numeric(*before, "allocationBase", allocation) || !allocation || allocation > memory.range.base ||
            !Numeric(page.metadata, "readBeginQpc", begin) || !Numeric(page.metadata, "readEndQpc", end) ||
            !begin || end < begin || (previousEnd && begin < previousEnd) ||
            (out.allocation && out.allocation != allocation)) return false;
        if (!out.begin) out.begin = begin;
        out.end = previousEnd = end;
        out.allocation = allocation;
    }
    return static_cast<bool>(SelectMemorySnapshotBytes(memory, memory.range, out.bytes));
}

// Other-event runs may extend only at the prefix tail. An invalidate/close,
// changed load, duplicate conflict or missing prefix never becomes a new lineage.
bool LoaderPrefix(const n::NativeImageLoadEvidence& before, const n::NativeImageLoadEvidence& after)
{
    if (before.Identity() != after.Identity()) return false;
    const auto& a = before.Journal();
    const auto& b = after.Journal();
    if (a.size() > b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const auto& left = a[i];
        const auto& right = b[i];
        if (left.kind != right.kind || left.firstSerial != right.firstSerial || left.gap != right.gap ||
            left.at != right.at || left.observation.has_value() != right.observation.has_value()) return false;
        if (!left.observation) continue;
        if (*left.observation == *right.observation) continue;
        auto extended = *left.observation;
        if (i + 1 != a.size() || extended.kind != n::NativeImageLoadKind::Other ||
            extended.source.event.serial > right.observation->source.event.serial) return false;
        extended.source.event.serial = right.observation->source.event.serial;
        if (extended != *right.observation) return false;
    }
    const auto& ai = before.MappingInvalidations();
    const auto& bi = after.MappingInvalidations();
    if (ai.size() > bi.size()) return false;
    for (std::size_t i = 0; i < ai.size(); ++i)
        if (!Same(NativeMappingInvalidationDocument(ai[i]), NativeMappingInvalidationDocument(bi[i]))) return false;
    return true;
}

bool Overlap(std::uint64_t base, std::uint64_t bytes, m::Range range)
{
    return base && bytes && bytes <= UINT64_MAX - base && base < range.base + range.length &&
        range.base < base + bytes;
}
std::optional<n::NativeImageLoadRecord> LastLoad(const n::NativeImageLoadEvidence& source, std::uint64_t allocation)
{
    // Retired sources are not returned by ObservedLoadAt. Keep their original
    // historical LOAD as evidence while checking state separately below.
    for (auto it = source.Loads().rbegin(); it != source.Loads().rend(); ++it)
        if (it->load.imageBase == allocation) return *it;
    return std::nullopt;
}
const char* LoaderGap(const n::NativeImageLoadEvidence& source, std::uint64_t allocation, m::Range range)
{
    if (!source.JournalComplete()) return "loader-journal-incomplete";
    const auto load = LastLoad(source, allocation);
    if (!load) return "original-loader-event-missing";
    if (load->state != n::NativeImageLoadRecordState::EligibleInObservedStream || source.Closed())
        return "loader-observation-ended";
    for (const auto& fact : source.MappingInvalidations()) {
        if (!fact.qualificationRevoked && !fact.conflict) continue;
        if (fact.source == n::NativeMappingInvalidationSource::HeldMemFreeQuery) {
            if (fact.registeredRange && Overlap(fact.registeredRange->base, fact.registeredRange->bytes, range))
                return "observed-registered-range-free";
        } else {
            // Adopt the existing mapping consumer's unknown-actual-effect-range
            // / api-occurrence-order-unknown boundary. A requested base/size is
            // not an independent view extent or an ordered mapping effect.
            return "api-invalidation-effect-scope-or-time-unknown";
        }
    }
    return nullptr;
}
V Window(const SampleWindow& value)
{
    return Object({{"beginQpc", Number(value.begin)}, {"endQpc", Number(value.end)},
        {"qpcFrequency", Number(value.frequency)}});
}
bool Environment(const V& anchor, const ArchivedMemorySnapshot& memory)
{
    std::optional<SamplingEnvironment> scope;
    const auto* target = memory.plan.find("target");
    return target && ReadNativeSamplingScope(anchor, scope) && scope && !scope->machineId.empty() && !scope->bootId.empty() &&
        IsString(*target, "machineId", scope->machineId) && IsString(*target, "bootId", scope->bootId);
}
bool ValidRequest(const PassiveImageContentRequest& request)
{
    return request.baselineNativeOrdinal && request.changedNativeOrdinal && request.entryNativeOrdinal &&
        request.baselineMemoryOrdinal && request.changedMemoryOrdinal &&
        request.baselineMemoryOrdinal < request.changedMemoryOrdinal &&
        request.baselineNativeOrdinal <= request.changedNativeOrdinal &&
        request.changedNativeOrdinal <= request.entryNativeOrdinal;
}
} // namespace

ProjectResult AnalyzePassiveImageContent(std::string_view projectId, std::string_view sampleId,
    const PassiveImageContentRequest& request,
    const ArchivedNativeExecution& baseline, const ArchivedMemorySnapshot& baselineMemory,
    const ArchivedNativeExecution& changed, const ArchivedMemorySnapshot& changedMemory,
    const ArchivedNativeExecution& entry, V& out)
{
    out = {};
    if (!IsUuid(projectId) || !IsUuid(sampleId) || !ValidRequest(request))
        return Failure(ProjectError::InvalidArgument, "passiveImageContentRequest");
    for (const auto* source : {&baseline, &changed, &entry})
        if (!IsHash(source->sha256) || !source->end.lastSequence ||
            !IsString(source->document, "projectId", projectId) || !IsString(source->document, "sampleId", sampleId))
            return Failure(ProjectError::InvalidArgument, "passiveImageNativeStrictInput");
    for (const auto* source : {&baselineMemory, &changedMemory})
        if (!IsHash(source->sha256) || !source->boundary.lastSequence ||
            !IsString(source->plan, "projectId", projectId) || !IsString(source->plan, "sampleId", sampleId))
            return Failure(ProjectError::InvalidArgument, "passiveImageMemoryStrictInput");

    Evidence::JsonObject fields{{"kind", Text("passive-image-content-analysis-v1")}, {"revision", V::makeUInt(1)},
        {"projectId", Text(projectId)}, {"sampleId", Text(sampleId)}, {"historical", V::makeBool(true)},
        {"baselineNative", NativeSource(baseline, request.baselineNativeOrdinal)},
        {"baselineMemory", MemorySource(baselineMemory, request.baselineMemoryOrdinal)},
        {"changedNative", NativeSource(changed, request.changedNativeOrdinal)},
        {"changedMemory", MemorySource(changedMemory, request.changedMemoryOrdinal)},
        {"entryNative", NativeSource(entry, request.entryNativeOrdinal)},
        {"entryReached", V::makeBool(IsString(entry.document, "observation", "execution-enter-attempt"))},
        {"instructionCompleted", V::makeBool(IsString(entry.document, "observation", "instruction-completed"))},
        {"entryRead", Field(entry.document, "executionEntryRead")},
        {"writeObserved", V{}}, {"writerIdentity", V{}}, {"contentVersion", V{}}, {"imageInstanceId", V{}},
        {"mappingContinuityVerified", V::makeBool(false)}, {"contentContinuityVerified", V::makeBool(false)},
        {"cpuFetchBytesVerified", V::makeBool(false)}, {"sourceAuthenticated", V::makeBool(false)},
        {"continuousPreWriteCapture", V::makeBool(false)}, {"malicious", V{}}, {"liveControlEligible", V::makeBool(false)}};
    const auto finish = [&](const char* status, const char* gap) -> ProjectResult {
        fields.emplace_back("status", Text(status));
        fields.emplace_back("gap", gap ? Text(gap) : V{});
        fields.emplace_back("observationRelationQualifiedAtEntry", V::makeBool(gap == nullptr));
        out = Object(std::move(fields));
        return {};
    };
    for (const auto* source : {&baseline, &changed, &entry})
        if (!IsNativeExecutionDocument(source->document)) return finish("unknown", "native-execution-anchor-missing");
    if (!SameOwner(baseline.document, changed.document) || !SameOwner(changed.document, entry.document))
        return finish("unknown", "owner-or-strong-process-mismatch");
    if (!HeldSample(baseline.document, baselineMemory) || !HeldSample(changed.document, changedMemory))
        return finish("unknown", "original-held-read-context-missing");
    if (baselineMemory.range != changedMemory.range) return finish("unknown", "sampled-ranges-differ");
    SampleWindow first, second;
    if (!ImageSample(baselineMemory, first) || !ImageSample(changedMemory, second))
        return finish("unknown", "incomplete-or-non-image-read");
    fields.emplace_back("range", Range(baselineMemory.range));
    fields.emplace_back("baselineWindow", Window(first));
    fields.emplace_back("changedWindow", Window(second));
    fields.emplace_back("allocationBaseObservation", Number(first.allocation));
    if (first.allocation != second.allocation) return finish("unknown", "allocation-observation-changed");
    if (!Environment(baseline.document, baselineMemory) || !Environment(changed.document, changedMemory) ||
        !Environment(entry.document, changedMemory)) return finish("unknown", "common-frozen-environment-missing");
    const auto* firstTarget = baselineMemory.plan.find("target");
    const auto* secondTarget = changedMemory.plan.find("target");
    if (!firstTarget || !secondTarget || !SameField(*firstTarget, *secondTarget, "machineId") ||
        !SameField(*firstTarget, *secondTarget, "bootId")) return finish("unknown", "sampling-environment-mismatch");
    std::uint64_t firstFrequency = 0, secondFrequency = 0, entryFrequency = 0, serialA = 0, serialB = 0, serialE = 0;
    std::uint64_t observedA = 0, observedB = 0, observedE = 0;
    if (!Numeric(baseline.document, "qpcFrequency", firstFrequency) || !Numeric(changed.document, "qpcFrequency", secondFrequency) ||
        !Numeric(entry.document, "qpcFrequency", entryFrequency) || firstFrequency != first.frequency ||
        secondFrequency != first.frequency || entryFrequency != first.frequency || second.frequency != first.frequency ||
        first.end >= second.begin || !Numeric(*baseline.document.find("event"), "serial", serialA) ||
        !Numeric(*changed.document.find("event"), "serial", serialB) || !Numeric(*entry.document.find("event"), "serial", serialE) ||
        serialA > serialB || serialB >= serialE ||
        !Numeric(baseline.document, "observedQpc", observedA) || !observedA || observedA > first.begin ||
        !Numeric(changed.document, "observedQpc", observedB) || !observedB || observedB > second.begin ||
        !Numeric(entry.document, "observedQpc", observedE) || !observedE || second.end >= observedE)
        return finish("unknown", "unordered-read-windows-or-events");

    PassiveImageByteDifference difference;
    if (const auto status = ComparePassiveImageBytes(baselineMemory.range.base, first.bytes, second.bytes, difference); !status) return status;
    Evidence::JsonArray ranges;
    for (const auto range : difference.ranges) ranges.push_back(Range(range));
    fields.emplace_back("observedChangedBytes", Number(difference.changedBytes));
    fields.emplace_back("observedChangedRanges", V::makeArray(std::move(ranges)));
    fields.emplace_back("contentChangeObserved", V::makeBool(difference.changedBytes != 0));
    // Preserve the actual two-window difference even if later loader evidence
    // withdraws relation eligibility. Never replace it with a new baseline.
    std::shared_ptr<const n::NativeImageLoadEvidence> loadsA, loadsB, loadsE;
    if (!ValidateNativeImageLoadExtension(baseline.document, false, &loadsA) ||
        !ValidateNativeImageLoadExtension(changed.document, false, &loadsB) ||
        !ValidateNativeImageLoadExtension(entry.document, false, &loadsE))
        return Failure(ProjectError::Corrupt, "passiveImageLoaderStrict");
    if (!loadsA || !loadsB || !loadsE) return finish("unknown", "original-loader-source-missing");
    if (!LoaderPrefix(*loadsA, *loadsB) || !LoaderPrefix(*loadsB, *loadsE))
        return finish("unknown", "loader-prefix-conflict");
    const auto loadA = LastLoad(*loadsA, first.allocation);
    const auto loadB = LastLoad(*loadsB, first.allocation);
    const auto loadE = LastLoad(*loadsE, first.allocation);
    if (!loadA || !loadB || !loadE) return finish("unknown", "original-loader-event-missing");
    fields.emplace_back("originalLoadEvent", Object({{"backendInstanceId", Text(loadA->load.source.event.backendInstanceId)},
        {"serial", Number(loadA->load.source.event.serial)}}));
    if (loadA->load != loadB->load || loadB->load != loadE->load)
        return finish("unknown", "loader-unload-or-remap-observed");
    for (const auto* source : {loadsA.get(), loadsB.get(), loadsE.get()})
        if (const auto gap = LoaderGap(*source, first.allocation, baselineMemory.range)) return finish("unknown", gap);
    fields.emplace_back("sameOriginalLoaderObservation", V::makeBool(true));

    if (!IsString(entry.document, "observation", "execution-enter-attempt"))
        return finish("unknown", "entry-observation-missing");
    const auto* stored = entry.document.find("executionEntryRead");
    if (!stored) return finish("unknown", "original-entry-read-missing");
    if (!ValidateNativeExecutionEntryReadExtension(entry.document)) return Failure(ProjectError::Corrupt, "passiveImageEntryStrict");
    if (IsString(*stored, "status", "resource-failure")) return finish("unknown", "entry-read-resource-failure");
    n::NativeExecutionEntryRead read;
    if (!ReadNativeExecutionEntryReadDocument(*stored, read)) return Failure(ProjectError::Corrupt, "passiveImageEntryDecode");
    const auto& bytes = read.memory;
    if (!bytes.attempted || !bytes.transferredBytes || read.queryError)
        return finish("unknown", "entry-read-failed-or-empty");
    if (bytes.clock != n::NativeImageEntryReadClock::Observed || !bytes.beginQpc || !bytes.endQpc ||
        !bytes.qpcFrequency || *bytes.qpcFrequency != first.frequency || observedE > *bytes.beginQpc)
        return finish("unknown", "entry-read-clock-missing-or-unordered");
    const auto begin = (std::max)(baselineMemory.range.base, bytes.address);
    const auto end = (std::min)(baselineMemory.range.base + baselineMemory.range.length, bytes.address + bytes.transferredBytes);
    if (begin >= end) return finish("unknown", "entry-read-outside-sampled-range");
    std::uint64_t matched = 0, changedCovered = 0, changedMatched = 0;
    for (auto address = begin; address < end; ++address) {
        const auto index = static_cast<std::size_t>(address - baselineMemory.range.base);
        const auto equal = static_cast<std::uint8_t>(second.bytes[index]) == bytes.bytes[static_cast<std::size_t>(address - bytes.address)];
        if (equal) ++matched;
        if (first.bytes[index] != second.bytes[index]) { ++changedCovered; if (equal) ++changedMatched; }
    }
    fields.emplace_back("entryByteComparison", Object({{"range", Range({begin, end - begin})},
        {"comparedBytes", Number(end - begin)}, {"matchedBytes", Number(matched)}, {"mismatchedBytes", Number(end - begin - matched)},
        {"changedBytesCovered", Number(changedCovered)}, {"changedBytesMatched", Number(changedMatched)},
        {"changedBytesMismatched", Number(changedCovered - changedMatched)},
        {"entryReadComplete", V::makeBool(bytes.transferredBytes == bytes.requestedBytes)},
        {"allObservedChangesCovered", V::makeBool(changedCovered == difference.changedBytes)}}));
    // A failed RPM may still have returned an archived nonempty prefix. Keep
    // its actual intersection counts, but do not qualify the failed read or
    // promote a prefix match into a successful entry observation relation.
    if (!bytes.succeeded || bytes.nativeError)
        return finish("unknown", "entry-read-failed-or-empty");
    // The old binding locates the site; it is not this RPM's mapping query.
    // Keep actual byte counts even if either bracketing query withdraws the
    // image-entry observation relation. Legacy reads acquire no current facts.
    if (const auto gap = NativeImageEntryMappingGap(bytes, first.allocation)) return finish("unknown", gap);
    return finish(!difference.changedBytes ? "no-change-observed" : !changedCovered ? "no-changed-byte-overlap" :
        matched != end - begin ? "observed-entry-byte-mismatch" : "observed-change-and-entry-byte-match", nullptr);
}

ProjectResult ReadPassiveImageContent(const ProjectDocument& project, std::string_view sampleId,
    const PassiveImageContentRequest& request, V& out)
{
    out = {};
    if (!project.Info()) return Failure(ProjectError::NotOpen, "project");
    if (!IsUuid(sampleId) || !ValidRequest(request)) return Failure(ProjectError::InvalidArgument, "passiveImageContentRequest");
    // Complete existing ordered replay; no parallel native decoder or reduced
    // stack/loader validation. The requested records are retained by value only.
    std::array<ArchivedNativeExecution, 3> anchors;
    std::array<bool, 3> found{};
    std::shared_ptr<const n::NativeImageLoadEvidence> firstLoads, entryLoads, latestLoads, previousLoads;
    ArchivedNativeExecution latestLoaderSource;
    std::uint64_t latestLoaderOrdinal = 0;
    bool conflictingHistory = false, brokenLoaderPrefix = false, conflictAtEntry = false;
    const std::array ordinals{request.baselineNativeOrdinal, request.changedNativeOrdinal, request.entryNativeOrdinal};
    const auto history = Evidence::VisitNativeExecutionHistory(project, sampleId, [&](const auto& source, std::uint64_t ordinal) {
        const auto prefixFailure = [&]() {
            brokenLoaderPrefix = true;
            if (ordinal <= request.entryNativeOrdinal) conflictAtEntry = true;
        };
        for (std::size_t i = 0; i < ordinals.size(); ++i)
            if (ordinal == ordinals[i]) { anchors[i] = source; found[i] = true; }
        if (ordinal < request.baselineNativeOrdinal) return;
        for (std::size_t i = 0; i < anchors.size(); ++i) {
            if (!found[i] || !SameOwner(anchors[i].document, source.document) ||
                !SameField(anchors[i].document, source.document, "event")) continue;
            if (!Same(anchors[i].document, source.document)) {
                conflictingHistory = true;
                if (ordinal <= request.entryNativeOrdinal) conflictAtEntry = true;
            }
        }
        std::shared_ptr<const n::NativeImageLoadEvidence> loader;
        if (IsNativeImageLoadJournalDocument(source.document)) {
            auto loaderDocument = source.document;
            if (loaderDocument.find("samplingScope")) {
                std::optional<SamplingEnvironment> environment;
                if (!ReadNativeSamplingScope(loaderDocument, environment)) { prefixFailure(); return; }
                auto fields = *loaderDocument.asObject();
                std::erase_if(fields, [](const auto& field) { return field.first == "samplingScope"; });
                loaderDocument = Object(std::move(fields));
            }
            if (!ValidateNativeImageLoadJournalDocument(loaderDocument, project.Info()->projectId, sampleId, &loader)) {
                prefixFailure(); return;
            }
        } else if (IsNativeExecutionDocument(source.document) || IsNativeImageWriteDocument(source.document)) {
            if (!ValidateNativeImageLoadExtension(source.document, IsNativeImageWriteDocument(source.document), &loader)) {
                prefixFailure(); return;
            }
        }
        if (ordinal == request.baselineNativeOrdinal) firstLoads = loader;
        if (ordinal == request.entryNativeOrdinal) entryLoads = loader;
        if (!firstLoads || !loader || firstLoads->Identity() != loader->Identity()) return;
        if (previousLoads && !LoaderPrefix(*previousLoads, *loader)) {
            brokenLoaderPrefix = true;
            if (ordinal <= request.entryNativeOrdinal) conflictAtEntry = true;
        }
        previousLoads = loader;
        if (ordinal < request.entryNativeOrdinal || !entryLoads || entryLoads->Identity() != loader->Identity()) return;
        latestLoads = std::move(loader);
        latestLoaderSource = source;
        latestLoaderOrdinal = ordinal;
    });
    if (history.state != Evidence::NativeHistoryState::Complete) return history.problem;
    if (std::find(found.begin(), found.end(), false) != found.end()) return Failure(ProjectError::NotFound, "passiveImageNativeOrdinal");
    ArchivedMemorySnapshot baseline, changed;
    std::optional<std::uint64_t> previous = 0;
    for (std::uint64_t ordinal = 1;; ++ordinal) {
        ArchivedMemorySnapshot source;
        if (const auto status = ReadMemorySnapshot(project, sampleId, ordinal, previous, source); !status) return status;
        previous = source.boundary.lastSequence;
        if (ordinal == request.baselineMemoryOrdinal) baseline = std::move(source);
        if (ordinal == request.changedMemoryOrdinal) { changed = std::move(source); break; }
    }
    V report;
    if (const auto status = AnalyzePassiveImageContent(project.Info()->projectId, sampleId, request,
        anchors[0], baseline, anchors[1], changed, anchors[2], report); !status) return status;
    auto fields = *report.asObject();
    if (conflictAtEntry) {
        // Bytes and source history remain visible; an inconsistent intervening
        // source prefix cannot publish an eligible original-entry relation.
        for (auto& field : fields) {
            if (field.first == "status") field.second = Text("unknown");
            else if (field.first == "gap") field.second = Text("intervening-loader-or-event-prefix-conflict");
            else if (field.first == "observationRelationQualifiedAtEntry") field.second = V::makeBool(false);
        }
    }
    const char* gap = nullptr;
    const char* qualification = "unknown";
    std::uint64_t allocation = 0;
    if (conflictingHistory || brokenLoaderPrefix) gap = "later-loader-or-event-prefix-conflict";
    else if (Flag(report, "observationRelationQualifiedAtEntry") && latestLoads &&
        Numeric(report, "allocationBaseObservation", allocation)) {
        gap = LoaderGap(*latestLoads, allocation, baseline.range);
        const auto original = LastLoad(*entryLoads, allocation);
        const auto latest = LastLoad(*latestLoads, allocation);
        if (original && latest && original->load != latest->load) gap = "loader-unload-or-remap-observed";
        qualification = gap ? "revoked" : "observed-loader-only";
    }
    if (conflictingHistory || brokenLoaderPrefix) qualification = "revoked";
    fields.emplace_back("futureObservationQualification", Object({{"status", Text(qualification)},
        {"gap", gap ? Text(gap) : V{}}, {"source", latestLoaderOrdinal ? NativeSource(latestLoaderSource, latestLoaderOrdinal) : V{}},
        {"historicalEntryComparisonRetained", V::makeBool(true)}, {"liveControlEligible", V::makeBool(false)}}));
    out = Object(std::move(fields));
    return {};
}

} // namespace Ksword::BehaviorAnalysis::Detection
