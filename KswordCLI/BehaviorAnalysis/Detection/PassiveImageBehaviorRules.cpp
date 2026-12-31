#include "PassiveImageBehaviorRules.h"

#include "NativeExecutionEntryRead.h"
#include "PassiveImageContent.h"

#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <iterator>
#include <limits>
#include <set>
#include <stdexcept>

#pragma comment(lib, "bcrypt.lib")

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
using namespace ProjectStorage;
using V = Evidence::JsonValue;
namespace r = Rules;
namespace n = ks::cli::behavior_analysis::control;

struct FieldDefinition { r::FieldBinding binding; const char* path; };
constexpr auto Phase = r::Phase::Observation;
constexpr FieldDefinition Definitions[] = {
    {{"image.binding.sameOwner", r::FieldType::Bool, Phase}, "/"},
    {{"image.changed", r::FieldType::Bool, Phase}, "/contentChangeObserved"},
    {{"image.changedBytes", r::FieldType::U64, Phase}, "/observedChangedBytes"},
    {{"image.changedRanges", r::FieldType::U64, Phase}, "/observedChangedRanges"},
    {{"image.entry.allChangesCovered", r::FieldType::Bool, Phase}, "/entryByteComparison/allObservedChangesCovered"},
    {{"image.entry.attempted", r::FieldType::Bool, Phase}, "/entryRead/memory/attempted"},
    {{"image.entry.changedCovered", r::FieldType::U64, Phase}, "/entryByteComparison/changedBytesCovered"},
    {{"image.entry.changedMatched", r::FieldType::U64, Phase}, "/entryByteComparison/changedBytesMatched"},
    {{"image.entry.changedMismatched", r::FieldType::U64, Phase}, "/entryByteComparison/changedBytesMismatched"},
    {{"image.entry.comparedBytes", r::FieldType::U64, Phase}, "/entryByteComparison/comparedBytes"},
    {{"image.entry.matchedBytes", r::FieldType::U64, Phase}, "/entryByteComparison/matchedBytes"},
    {{"image.entry.mismatchedBytes", r::FieldType::U64, Phase}, "/entryByteComparison/mismatchedBytes"},
    {{"image.entry.nativeError", r::FieldType::U64, Phase}, "/entryRead/memory/nativeError"},
    {{"image.entry.qualified", r::FieldType::Bool, Phase}, "/observationRelationQualifiedAtEntry"},
    {{"image.entry.queryError", r::FieldType::U64, Phase}, "/entryRead/queryError"},
    {{"image.entry.readComplete", r::FieldType::Bool, Phase}, "/entryByteComparison/entryReadComplete"},
    {{"image.entry.readSucceeded", r::FieldType::Bool, Phase}, "/entryRead/memory/succeeded"},
    {{"image.entry.transferredBytes", r::FieldType::U64, Phase}, "/entryRead/memory/transferredBytes"},
    {{"image.future.revoked", r::FieldType::Bool, Phase}, "/futureObservationQualification/status"},
    {{"image.loader.sameOriginalObservation", r::FieldType::Bool, Phase}, "/sameOriginalLoaderObservation"}
};

// This is the real own-rule configuration. Conditions, stable IDs and finding
// scope are emitted in full, hashed together and evaluated by existing FilterAst.
constexpr PassiveImageBehaviorRuleSpec CurrentRules[] = {
    {"ks.image.content-change.v1", "image.changedBytes > 0u64", "observed-image-content-change"},
    {"ks.image.entry-intersection.v1", "image.entry.changedCovered > 0u64", "observed-entry-read-change-intersection"},
    {"ks.image.entry-match.v1", "image.entry.qualified == true && image.entry.readSucceeded == true && image.entry.changedCovered > 0u64 && image.entry.mismatchedBytes == 0u64", "observed-qualified-entry-intersection-match"},
    {"ks.image.entry-complete-match.v1", "image.entry.qualified == true && image.entry.readSucceeded == true && image.entry.readComplete == true && image.entry.allChangesCovered == true && image.entry.changedCovered > 0u64 && image.entry.mismatchedBytes == 0u64", "observed-complete-read-covering-all-sampled-changes"},
    {"ks.image.entry-change-mismatch.v1", "image.entry.changedMismatched > 0u64", "observed-entry-read-changed-byte-mismatch"},
    {"ks.image.entry-failed-prefix.v1", "image.entry.readSucceeded == false && image.entry.comparedBytes > 0u64", "observed-failed-entry-read-prefix"},
    {"ks.image.future-revoked.v1", "image.future.revoked == true", "future-loader-observation-qualification-revoked"}
};

bool U64(const V& v, std::string_view key, std::uint64_t& out)
{
    const auto* field = v.find(key);
    return field && field->tryGetU64(out);
}
bool Bool(const V& v, std::string_view key, bool& out)
{
    const auto* field = v.find(key);
    return field && field->tryGetBool(out);
}
V Field(const V& v, std::string_view key)
{
    const auto* field = v.find(key);
    return field ? *field : V{};
}
V OriginalReport(const V& report)
{
    const auto* object = report.asObject();
    if (!object) return report;
    auto fields = *object;
    std::erase_if(fields, [](const auto& field) { return field.first == "currentImageBehaviorAnalysis"; });
    return Object(std::move(fields));
}
bool Same(const V& a, const V& b, std::string_view key)
{
    const auto* x = a.find(key); const auto* y = b.find(key);
    return x && y && Evidence::WriteJson(*x) == Evidence::WriteJson(*y);
}
const char* Truth(r::Truth truth)
{
    return truth == r::Truth::True ? "true" : truth == r::Truth::False ? "false" : "unknown";
}

std::string Hash(std::string_view bytes)
{
    struct Handles {
        BCRYPT_ALG_HANDLE algorithm = nullptr;
        BCRYPT_HASH_HANDLE hash = nullptr;
        ~Handles() { if (hash) BCryptDestroyHash(hash); if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0); }
    } handles;
    if (BCryptOpenAlgorithmProvider(&handles.algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0 ||
        BCryptCreateHash(handles.algorithm, &handles.hash, nullptr, 0, nullptr, 0, 0) < 0)
        throw std::runtime_error("image-rules-sha256-open");
    for (std::size_t offset = 0; offset < bytes.size();) {
        const auto count = (std::min)(bytes.size() - offset, static_cast<std::size_t>((std::numeric_limits<ULONG>::max)()));
        if (BCryptHashData(handles.hash, reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data() + offset)),
            static_cast<ULONG>(count), 0) < 0) throw std::runtime_error("image-rules-sha256-update");
        offset += count;
    }
    std::array<UCHAR, 32> digest{};
    if (BCryptFinishHash(handles.hash, digest.data(), static_cast<ULONG>(digest.size()), 0) < 0)
        throw std::runtime_error("image-rules-sha256-finish");
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (const auto byte : digest) { out += digits[byte >> 4]; out += digits[byte & 15]; }
    return out;
}

bool Reference(const V& source, std::string_view stream)
{
    std::string hash;
    std::uint64_t ordinal = 0;
    return IsString(source, "stream", stream) && GetHash(source, "sha256", hash) &&
        U64(source, "ordinal", ordinal) && ordinal;
}

// Check that the report still carries original strong source bindings. The
// authoritative validation remains ReadPassiveImageContent, not this adapter.
// In particular, a hash is a stored-content identity, not producer authentication.
bool StrongSources(const V& report)
{
    std::string project, sample;
    if (!GetUuid(report, "projectId", project) || !GetUuid(report, "sampleId", sample)) return false;
    const V* baseline = nullptr;
    std::optional<SamplingEnvironment> common;
    for (const auto key : {"baselineNative", "changedNative", "entryNative"}) {
        const auto* source = report.find(key);
        const auto* doc = source ? source->find("document") : nullptr;
        const auto* target = doc ? doc->find("target") : nullptr;
        const auto* event = doc ? doc->find("event") : nullptr;
        std::string instance, session, epoch, backend;
        std::uint64_t pid = 0, created = 0;
        std::optional<SamplingEnvironment> environment;
        if (!source || !Reference(*source, "raw-native") || !doc || !IsNativeExecutionDocument(*doc) ||
            !IsString(*doc, "projectId", project) || !IsString(*doc, "sampleId", sample) || !target || !event ||
            !GetUuid(*doc, "sessionId", session) || !GetUuid(*doc, "epoch", epoch) ||
            !GetUuid(*event, "backendInstanceId", backend) || !U64(*target, "pid", pid) || !pid || pid > MAXDWORD ||
            !U64(*target, "creationFileTime", created) || !created || !GetString(*target, "processInstanceId", instance) ||
            instance.empty() || !ReadNativeSamplingScope(*doc, environment) || !environment ||
            environment->machineId.empty() || environment->bootId.empty()) return false;
        if (baseline) {
            for (const auto name : {"sessionId", "epoch"}) if (!Same(*baseline, *doc, name)) return false;
            for (const auto name : {"pid", "creationFileTime", "processInstanceId"})
                if (!Same(*baseline->find("target"), *target, name)) return false;
            if (!Same(*baseline->find("event"), *event, "backendInstanceId") || *common != *environment) return false;
        } else { baseline = doc; common = environment; }
    }
    for (const auto key : {"baselineMemory", "changedMemory"}) {
        const auto* source = report.find(key);
        const auto* plan = source ? source->find("plan") : nullptr;
        const auto* target = plan ? plan->find("target") : nullptr;
        if (!source || !Reference(*source, "raw-memory") || !plan || !target ||
            !IsString(*plan, "projectId", project) || !IsString(*plan, "sampleId", sample) ||
            !IsString(*target, "machineId", common->machineId) || !IsString(*target, "bootId", common->bootId)) return false;
        for (const auto name : {"pid", "creationFileTime", "processInstanceId"})
            if (!Same(*baseline->find("target"), *target, name)) return false;
    }
    return true;
}

bool FutureSourceBound(const V& report, const V& source)
{
    const auto* original = report.find("entryNative");
    const auto* entry = original ? original->find("document") : nullptr;
    const auto* later = source.find("document");
    if (!Reference(source, "raw-native") || !entry || !later) return false;
    for (const auto key : {"projectId", "sampleId", "sessionId", "epoch"})
        if (!Same(*entry, *later, key)) return false;
    const auto* firstTarget = entry->find("target");
    const auto* nextTarget = later->find("target");
    const auto* firstEvent = entry->find("event");
    const auto* nextEvent = later->find("event");
    if (!firstTarget || !nextTarget || !firstEvent || !nextEvent ||
        !Same(*firstEvent, *nextEvent, "backendInstanceId")) return false;
    for (const auto key : {"pid", "creationFileTime"}) if (!Same(*firstTarget, *nextTarget, key)) return false;
    // Retired loader journals carry their original owner/PID/creation but no
    // processInstanceId. The successful ordered reader already tied that loader
    // identity to this strong entry. This exposes its qualification decision,
    // not a new independently continuous process or mapping identity.
    return !nextTarget->find("processInstanceId") || Same(*firstTarget, *nextTarget, "processInstanceId");
}

struct Projection {
    std::vector<r::FieldSample> fields;
    std::vector<std::string> reasons;
    std::string error;
    Projection()
    {
        for (const auto& field : Definitions) {
            fields.push_back({field.binding.id, r::Quality::NotCollected, std::monostate{}});
            reasons.emplace_back("original-report-field-unavailable");
        }
    }
    template<class T> void Set(std::string_view id, T value)
    {
        for (std::size_t i = 0; i < fields.size(); ++i) if (fields[i].id == id) {
            fields[i].quality = r::Quality::Known; fields[i].value = value; reasons[i].clear(); return;
        }
    }
    void Unavailable(std::string_view prefix, r::Quality quality, std::string_view reason)
    {
        for (std::size_t i = 0; i < fields.size(); ++i) if (fields[i].id.starts_with(prefix)) {
            fields[i].quality = quality; fields[i].value = std::monostate{}; reasons[i] = reason;
        }
    }
};

bool Range(const V& value, std::uint64_t& address, std::uint64_t& bytes)
{
    return U64(value, "address", address) && address && U64(value, "bytes", bytes) && bytes && bytes <= UINT64_MAX - address;
}

Projection Project(const V& report)
{
    Projection out;
    std::uint64_t revision = 0;
    if (!IsString(report, "kind", "passive-image-content-analysis-v1") ||
        !U64(report, "revision", revision) || revision != 1) {
        out.error = "unsupported-passive-image-report"; return out;
    }
    if (!StrongSources(report)) {
        out.Unavailable("image.", r::Quality::NotCollected, "original-strong-sampling-sources-unavailable");
        // This reports the production analyzer's explicit mismatch. Absence of
        // strong source data alone is Unknown, never a fabricated false value.
        if (IsString(report, "gap", "owner-or-strong-process-mismatch")) out.Set("image.binding.sameOwner", false);
        return out;
    }
    out.Set("image.binding.sameOwner", true);
    const auto* rangesValue = report.find("observedChangedRanges");
    const auto* ranges = rangesValue ? rangesValue->asArray() : nullptr;
    const auto* range = report.find("range");
    std::uint64_t changed = 0, address = 0, bytes = 0, total = 0, previous = 0;
    bool hasChange = false;
    if (ranges && range && U64(report, "observedChangedBytes", changed) && Bool(report, "contentChangeObserved", hasChange)) {
        bool valid = Range(*range, address, bytes) && changed <= bytes && hasChange == (changed != 0);
        for (const auto& part : *ranges) {
            std::uint64_t base = 0, length = 0;
            if (!valid || !Range(part, base, length) || base < address || base + length > address + bytes ||
                (previous && base <= previous) || length > UINT64_MAX - total) { valid = false; break; }
            total += length; previous = base + length;
        }
        if (!valid || total != changed) {
            out.Unavailable("image.changed", r::Quality::DecodeFailed, "passive-image-difference-inconsistent");
            return out;
        }
        out.Set("image.changed", hasChange);
        out.Set("image.changedBytes", changed);
        out.Set("image.changedRanges", static_cast<std::uint64_t>(ranges->size()));
    }
    bool flag = false;
    if (Bool(report, "sameOriginalLoaderObservation", flag)) out.Set("image.loader.sameOriginalObservation", flag);

    const auto* entryRead = report.find("entryRead");
    const auto* source = report.find("entryNative");
    const auto* doc = source ? source->find("document") : nullptr;
    n::NativeExecutionEntryRead read;
    const bool readValid = entryRead && doc && doc->find("executionEntryRead") &&
        Evidence::WriteJson(*entryRead) == Evidence::WriteJson(*doc->find("executionEntryRead")) &&
        ValidateNativeExecutionEntryReadExtension(*doc) && ReadNativeExecutionEntryReadDocument(*entryRead, read);
    if (Bool(report, "observationRelationQualifiedAtEntry", flag)) {
        std::uint64_t allocation = 0;
        if (!flag) out.Set("image.entry.qualified", false);
        else if (readValid && U64(report, "allocationBaseObservation", allocation) && allocation &&
            !NativeImageEntryMappingGap(read.memory, allocation)) out.Set("image.entry.qualified", true);
        else out.Unavailable("image.entry.qualified", r::Quality::NotCollected, "original-entry-image-mapping-queries-unavailable");
    }
    if (readValid) {
        out.Set("image.entry.attempted", read.memory.attempted);
        out.Set("image.entry.queryError", static_cast<std::uint64_t>(read.queryError));
        if (read.memory.attempted) {
            out.Set("image.entry.readSucceeded", read.memory.succeeded);
            out.Set("image.entry.nativeError", static_cast<std::uint64_t>(read.memory.nativeError));
            out.Set("image.entry.transferredBytes", read.memory.transferredBytes);
        }
    }
    const auto* comparison = report.find("entryByteComparison");
    if (comparison) {
        std::uint64_t compared = 0, matched = 0, mismatched = 0, covered = 0, cm = 0, cx = 0, base = 0, length = 0;
        const auto* intersection = comparison->find("range");
        bool complete = false, all = false;
        const bool diffKnown = ranges && range && report.find("observedChangedBytes") && bytes;
        bool valid = readValid && diffKnown && intersection && Range(*intersection, base, length) &&
            U64(*comparison, "comparedBytes", compared) && compared == length &&
            U64(*comparison, "matchedBytes", matched) && U64(*comparison, "mismatchedBytes", mismatched) &&
            matched <= compared && mismatched == compared - matched &&
            U64(*comparison, "changedBytesCovered", covered) && covered <= changed && covered <= compared &&
            U64(*comparison, "changedBytesMatched", cm) && cm <= covered && cm <= matched &&
            U64(*comparison, "changedBytesMismatched", cx) && cx == covered - cm && cx <= mismatched &&
            Bool(*comparison, "entryReadComplete", complete) && Bool(*comparison, "allObservedChangesCovered", all) &&
            all == (covered == changed) && complete == (read.memory.transferredBytes == read.memory.requestedBytes);
        if (valid) {
            const auto begin = (std::max)(address, read.memory.address);
            const auto end = (std::min)(address + bytes, read.memory.address + read.memory.transferredBytes);
            valid = begin < end && base == begin && length == end - begin;
        }
        // Recompute changed coverage from the original full difference ranges,
        // not from a test expectation or a stitched set of changed bytes.
        if (valid) {
            std::uint64_t actualCovered = 0;
            for (const auto& part : *ranges) {
                std::uint64_t partBase = 0, partBytes = 0;
                if (!Range(part, partBase, partBytes)) { valid = false; break; }
                const auto first = (std::max)(base, partBase);
                const auto last = (std::min)(base + length, partBase + partBytes);
                if (first < last) actualCovered += last - first;
            }
            valid = valid && actualCovered == covered;
        }
        if (!valid) {
            for (const auto id : {"image.entry.comparedBytes", "image.entry.matchedBytes", "image.entry.mismatchedBytes",
                "image.entry.changedCovered", "image.entry.changedMatched", "image.entry.changedMismatched",
                "image.entry.readComplete", "image.entry.allChangesCovered", "image.entry.qualified"})
                out.Unavailable(id, r::Quality::DecodeFailed, "passive-image-entry-comparison-inconsistent");
        } else {
            out.Set("image.entry.comparedBytes", compared); out.Set("image.entry.matchedBytes", matched);
            out.Set("image.entry.mismatchedBytes", mismatched); out.Set("image.entry.changedCovered", covered);
            out.Set("image.entry.changedMatched", cm); out.Set("image.entry.changedMismatched", cx);
            out.Set("image.entry.readComplete", complete); out.Set("image.entry.allChangesCovered", all);
        }
    }
    // This is a separate later observation. Never clear the historical comparison
    // or rebaseline the image when the final loader observation revokes eligibility.
    const auto* future = report.find("futureObservationQualification");
    const auto* futureSource = future ? future->find("source") : nullptr;
    if (future && futureSource && FutureSourceBound(report, *futureSource)) {
        if (IsString(*future, "status", "revoked")) out.Set("image.future.revoked", true);
        else if (IsString(*future, "status", "observed-loader-only")) out.Set("image.future.revoked", false);
    }
    return out;
}

V Basis(const Projection& projection)
{
    Evidence::JsonArray fields;
    for (std::size_t i = 0; i < projection.fields.size(); ++i) {
        const auto& field = projection.fields[i];
        V value;
        if (const auto* boolean = std::get_if<bool>(&field.value)) value = V::makeBool(*boolean);
        else if (const auto* number = std::get_if<std::uint64_t>(&field.value)) value = Number(*number);
        fields.push_back(Object({{"field", Text(field.id)},
            {"quality", Text(field.quality == r::Quality::Known ? "known" : field.quality == r::Quality::DecodeFailed ? "decode-failed" : "not-collected")},
            {"value", value}, {"reportPath", Text(Definitions[i].path)},
            {"derivation", Text(field.id == "image.changedRanges" ? "array-length" :
                field.id == "image.binding.sameOwner" ? "original-strong-source-bindings" :
                field.id == "image.future.revoked" ? "status-equals-revoked" : "typed-original-report-value")},
            {"reason", Text(projection.reasons[i])}}));
    }
    return V::makeArray(std::move(fields));
}
} // namespace

std::span<const Rules::FieldBinding> PassiveImageBehaviorFields()
{
    static const auto fields = [] {
        std::array<Rules::FieldBinding, std::size(Definitions)> out{};
        for (std::size_t i = 0; i < out.size(); ++i) out[i] = Definitions[i].binding;
        return out;
    }();
    return fields;
}

PassiveImageBehaviorDatabase PreparePassiveImageBehaviorRules(std::string_view version,
    std::span<const PassiveImageBehaviorRuleSpec> declarations)
{
    PassiveImageBehaviorDatabase out;
    out.version = version;
    Evidence::JsonArray configuration;
    std::set<std::string> ids;
    for (const auto& spec : declarations) {
        PassiveImageBehaviorRule rule{std::string(spec.id), std::string(spec.condition), std::string(spec.finding), {}};
        configuration.push_back(Object({{"id", Text(spec.id)}, {"when", Text(spec.condition)}, {"finding", Text(spec.finding)}}));
        if (rule.id.empty() || rule.finding.empty() || !ids.insert(rule.id).second) out.error = "invalid-or-duplicate-image-rule";
        rule.preparation = Rules::PreparePredicateExpression(rule.condition, Rules::Phase::Observation, PassiveImageBehaviorFields(), Rules::PredicateExpressionProfile);
        if (rule.preparation.error != Rules::ExpressionError::None || !rule.preparation.predicate.valid()) out.error = "image-rule-preparation-failed";
        out.rules.push_back(std::move(rule));
    }
    if (version.empty() || declarations.empty()) out.error = "empty-image-rule-configuration";
    Evidence::JsonArray catalog;
    for (const auto& field : Definitions) catalog.push_back(Object({{"field", Text(field.binding.id)},
        {"type", Text(field.binding.type == Rules::FieldType::Bool ? "bool" : "u64")},
        {"phase", Text("observation")}, {"reportPath", Text(field.path)}}));
    out.configuration = Object({{"kind", Text("filter-ast-compiled-own-rules-v1")}, {"revision", V::makeUInt(1)},
        {"version", Text(version)}, {"expressionProfile", Text(Rules::PredicateExpressionProfile)},
        {"inputKind", Text("passive-image-content-analysis-v1")}, {"inputRevision", V::makeUInt(1)},
        {"projectionVersion", Text("passive-image-observation-fields-v1")}, {"fields", V::makeArray(std::move(catalog))},
        {"rules", V::makeArray(std::move(configuration))}});
    out.sha256 = Hash(Evidence::WriteJson(out.configuration));
    return out;
}

PassiveImageBehaviorDatabase LoadCurrentPassiveImageBehaviorRules()
{
    return PreparePassiveImageBehaviorRules(PassiveImageBehaviorVersion, CurrentRules);
}

Evidence::JsonValue EvaluatePassiveImageBehaviorRules(const V& report,
    const PassiveImageBehaviorDatabase& database, std::size_t workLimit)
{
    const auto projection = Project(report);
    const auto basis = Basis(projection);
    const Rules::PredicateInput input(projection.fields);
    Evidence::JsonArray results, matches;
    std::uint64_t unknown = 0, budget = 0;
    const auto limit = (std::min)(workLimit, Rules::MaxPredicateWork);
    for (const auto& rule : database.rules) {
        Rules::Evaluation evaluation;
        std::string reason = !database.error.empty() ? database.error : projection.error;
        const char* stage = !database.error.empty() ? "prepare" : !projection.error.empty() ? "input" : "evaluate";
        if (reason.empty()) {
            evaluation = Rules::EvaluatePredicate(rule.preparation.predicate, Rules::Phase::Observation, input, limit);
            reason = Rules::EvaluationFaultId(evaluation.fault);
            if (evaluation.truth == Rules::Truth::Unknown && reason.empty()) reason = "required-observation-not-collected";
        }
        if (evaluation.fault == Rules::EvaluationFault::Budget) { ++budget; stage = "budget"; }
        if (evaluation.truth == Rules::Truth::Unknown) ++unknown;
        auto row = Object({{"ruleId", Text(rule.id)}, {"condition", Text(rule.condition)}, {"finding", Text(rule.finding)},
            {"truth", Text(Truth(evaluation.truth))}, {"stage", Text(stage)}, {"reason", Text(reason)},
            {"workUsed", Number(evaluation.workUsed)}, {"basisPath", Text("/fields")},
            {"preparationError", Text(Rules::ExpressionErrorId(rule.preparation.error))},
            {"preparationBindingError", V::makeUInt(static_cast<unsigned>(rule.preparation.preparationError))},
            {"conditionByteOffset", Number(rule.preparation.location.offset)}});
        if (evaluation.truth == Rules::Truth::True) matches.push_back(row);
        results.push_back(std::move(row));
    }
    return Object({{"kind", Text("passive-image-behavior-evaluation-v1")}, {"revision", V::makeUInt(1)},
        {"scope", Text("current-rules-on-original-passive-observations")},
        {"source", Object({{"version", Text(database.version)}, {"sha256", Text(database.sha256)}, {"configuration", database.configuration}})},
        {"input", Object({{"reportKind", Field(report, "kind")}, {"reportRevision", Field(report, "revision")},
            {"canonicalReportSha256", Text(Hash(Evidence::WriteJson(OriginalReport(report))))},
            {"canonicalization", Text("Evidence::WriteJson(indent=0), excluding currentImageBehaviorAnalysis")},
            {"projectId", Field(report, "projectId")}, {"sampleId", Field(report, "sampleId")},
            {"reportStatus", Field(report, "status")}, {"reportGap", Field(report, "gap")},
            {"authority", Text("successful-production-passive-report-not-producer-authentication")},
            {"sourcePaths", V::makeArray({Text("/baselineNative"), Text("/baselineMemory"), Text("/changedNative"),
                Text("/changedMemory"), Text("/entryNative"), Text("/futureObservationQualification/source")})}})},
        {"preparation", Object({{"state", Text(database.error.empty() ? "ready" : "unknown")}, {"error", Text(database.error)}})},
        {"evaluation", Object({{"state", Text(!database.error.empty() || !projection.error.empty() ? "unknown" : unknown ? "partial" : "complete")},
            {"error", Text(projection.error)}, {"unknownRules", Number(unknown)}, {"budgetRules", Number(budget)}, {"workLimitPerRule", Number(limit)}})},
        {"fields", basis}, {"rules", V::makeArray(std::move(results))}, {"matches", V::makeArray(std::move(matches))}});
}

Evidence::JsonValue WithCurrentPassiveImageBehaviorRules(const V& report,
    const PassiveImageBehaviorDatabase& database, std::size_t workLimit)
{
    const auto* object = report.asObject();
    if (!object) throw std::invalid_argument("passive-image-report-object-required");
    const auto original = OriginalReport(report);
    auto fields = *original.asObject();
    fields.emplace_back("currentImageBehaviorAnalysis", EvaluatePassiveImageBehaviorRules(original, database, workLimit));
    return Object(std::move(fields));
}

} // namespace Ksword::BehaviorAnalysis::Detection
