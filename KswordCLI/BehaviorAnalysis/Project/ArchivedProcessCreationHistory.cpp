#include "ArchivedProcessCreationHistory.h"

#include "ProjectApiCheckpoint.h"
#include "ProjectStorage.h"
#include "../../../shared/evidence/ApiNativeProcessCreateProjection.h"

#include <map>
#include <new>
#include <stdexcept>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {
using V = Evidence::JsonValue;
namespace A = ks::cli::behavior_analysis::archive;
using Clue = Evidence::ArchivedApiMonitorClue;

V U64(std::uint64_t n) { return V::makeU64Text(n, Evidence::U64Format::Decimal); }
V Text(std::string_view s) { return V::makeString(std::string(s)); }
V Known(std::uint64_t n) { return n ? U64(n) : V::makeNull(); }

// Packet names are copied as UTF-8, never interpreted as paths or queried live.
std::string Utf8(std::wstring_view s)
{
    if (s.empty()) return {};
    const auto size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s.data(),
        static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    if (!size) throw std::runtime_error("processCreationHistoryPacketText");
    std::string result(static_cast<std::size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()),
        result.data(), size, nullptr, nullptr) != size)
        throw std::runtime_error("processCreationHistoryPacketText");
    return result;
}

struct Position {
    std::uint64_t ordinal = 0, sequence = 0, offset = 0, sourceSequence = 0;
    std::uint64_t session = 0, creation = 0, timestamp = 0;
    std::uint32_t pid = 0, tid = 0, recordFlags = 0;
    std::string sha256, api;
};

Position Locate(const A::DecodedRecord& record, std::uint64_t ordinal, const Clue& clue)
{
    Position p;
    p.ordinal = ordinal; p.sequence = record.recordSequence; p.offset = record.recordOffset;
    p.sourceSequence = clue.sourceSequence; p.session = clue.packet.sessionIdentity;
    p.creation = clue.readerCreation; p.timestamp = clue.packet.timestamp100ns;
    p.pid = clue.packet.pid; p.tid = clue.packet.tid; p.recordFlags = record.flags;
    p.api = Utf8(Evidence::ApiMonitorPacketText(clue.packet.apiName));
    return p;
}

V EvidenceDocument(const Position& p)
{
    return V::makeObject({{"ordinal", U64(p.ordinal)}, {"recordSequence", U64(p.sequence)},
        {"recordOffset", U64(p.offset)}, {"sourceSequence", U64(p.sourceSequence)},
        {"rawSha256", Text(p.sha256)}, {"sessionIdentity", U64(p.session)},
        {"recordFlags", V::makeUInt(p.recordFlags)}});
}

V SourceDocument(const Position& p)
{
    return V::makeObject({{"pid", V::makeUInt(p.pid)}, {"creationFileTime", Known(p.creation)},
        {"tid", V::makeUInt(p.tid)}, {"sessionIdentity", U64(p.session)},
        {"timestamp100ns", Known(p.timestamp)}});
}

V ObservationDocument(const Position& p)
{
    return V::makeObject({{"api", Text(p.api)}, {"source", SourceDocument(p)},
        {"evidence", EvidenceDocument(p)}});
}

struct Creation {
    Position position;
    V fields;
    V packet;
    std::uint64_t creatorCreation = 0, targetCreation = 0, initialThreadCreation = 0;
    std::uint64_t creatorThreadCreation = 0, operationId = 0, requestedUtc = 0;
    std::uint32_t targetPid = 0, initialTid = 0;
    bool succeeded = false;
    std::uint64_t count = 0, reuse = 0, before = 0, unknownTime = 0;
    std::uint64_t beforeObjectCreation = 0, afterObjectBeforeReport = 0, recordOrderNotAfter = 0;
    std::uint64_t initialTidOnly = 0, sameInitialThread = 0, differentInitialThread = 0;
    std::optional<Position> first, last;
    std::uint64_t downstreamCount = 0;
    std::vector<Position> downstream;
};

// No name-only or summary-text fallback: both layouts use their existing strict
// same-packet decoders, including failed returns and missing identity flags.
std::optional<Creation> ReadCreation(const Clue& clue)
{
    const auto& p = clue.packet;
    Creation c;
    if (const auto nativeFields = Evidence::ReadApiNativeProcessCreateFields(p)) {
        c.fields = Evidence::ApiNativeProcessCreateSourceDocument(*nativeFields);
        c.creatorCreation = nativeFields->creatorCreationFileTime;
        c.creatorThreadCreation = nativeFields->creatorThreadCreationFileTime;
        c.operationId = nativeFields->operationId;
        c.requestedUtc = nativeFields->requestedUtc;
        c.targetPid = nativeFields->targetPid; c.targetCreation = nativeFields->targetCreationFileTime;
        c.initialTid = nativeFields->targetTid; c.initialThreadCreation = nativeFields->targetThreadCreationFileTime;
        c.succeeded = Evidence::ApiNativeProcessCreateCallOutcome(*nativeFields) ==
            Evidence::ApiNativeProcessCreateOutcome::Succeeded;
    } else if (const auto f = Evidence::ReadApiProcessCreateFields(p)) {
        c.creatorCreation = f->actorCreationFileTime;
        c.targetPid = f->targetPid; c.targetCreation = f->targetCreationFileTime;
        c.initialTid = f->targetTid; c.initialThreadCreation = f->targetThreadCreationFileTime;
        c.succeeded = p.hookAddress != 0;
        c.fields = V::makeObject({{"format", Text("APC1")}, {"flags", V::makeUInt(f->flags)},
            {"creationFlags", V::makeUInt(f->creationFlags)}, {"succeeded", V::makeBool(c.succeeded)},
            {"monitorStartupSuspendRequested", V::makeBool((f->flags & Evidence::ApiProcessCreateMonitorSuspended) != 0)},
            {"monitorStartupSuspend", V::makeBool((f->flags & Evidence::ApiProcessCreateMonitorSuspended) != 0)},
            {"creator", V::makeObject({{"pid", V::makeUInt(p.pid)},
                {"creationFileTime", Known(f->actorCreationFileTime)}, {"tid", V::makeUInt(p.tid)},
                {"threadCreationFileTime", V::makeNull()}})},
            {"requestedParent", V::makeNull()}, {"inheritedParent", V::makeNull()},
            {"target", V::makeObject({{"pid", f->targetPid ? V::makeUInt(f->targetPid) : V::makeNull()},
                {"creationFileTime", Known(f->targetCreationFileTime)},
                {"initialTid", f->targetTid ? V::makeUInt(f->targetTid) : V::makeNull()},
                {"initialThreadCreationFileTime", Known(f->targetThreadCreationFileTime)}})},
            {"inputProcessHandle", U64(f->inputProcessHandle)},
            {"inputThreadHandle", U64(f->inputThreadHandle)}});
    } else return {};
    c.packet = V::makeObject({{"hookKind", V::makeUInt(p.hookKind)},
        {"snapshotIndex", V::makeUInt(p.snapshotIndex)}, {"resultKind", V::makeUInt(p.resultKind)},
        {"resultCode", V::makeInt(p.resultCode)}, {"returnValueBits", U64(p.hookAddress)},
        {"operationId", U64(p.operationId)}, {"apiId", V::makeUInt(p.apiId)},
        {"module", Text(Utf8(Evidence::ApiMonitorPacketText(p.moduleName)))}});
    return c;
}

const char* Ineligible(const Creation& c)
{
    if (!c.succeeded) return "creation-not-succeeded";
    if (!c.creatorCreation) return "creator-identity-missing";
    if (c.creatorCreation != c.position.creation) return "creator-identity-mismatch";
    if (!c.targetPid || !c.targetCreation) return "target-identity-missing";
    if (!c.position.timestamp || c.targetCreation < c.creatorCreation || c.position.timestamp < c.targetCreation ||
        c.position.timestamp < c.creatorCreation) return "creation-time-unverifiable";
    return nullptr;
}

// Key the actual reported target, never a requested/inherited parent or a
// reader session. Each creator may have used a different cooperative pipe.
struct LineageIndex {
    using Instance = std::pair<std::uint32_t, std::uint64_t>;
    struct Report {
        Position source;
        bool eligible = false;
        bool repeated = false;
    };
    using Reports = std::map<Instance, Report>;
    Reports reports;
    std::vector<std::string> segmentHashes;
    bool exceeded = false;
    static constexpr std::size_t maxEntries = 65536;
    static constexpr std::size_t maxDepth = 128;

    void Add(const Creation& c)
    {
        if (exceeded || !c.targetPid || !c.targetCreation) return;
        const Instance target{c.targetPid, c.targetCreation};
        // Even a second report with a bad clock or missing creator prevents
        // selecting one apparently valid report for this target.
        if (auto found = reports.find(target); found != reports.end()) {
            found->second.repeated = true;
            return;
        }
        if (reports.size() == maxEntries) { exceeded = true; return; }
        const bool eligible = !Ineligible(c) && c.position.pid != c.targetPid &&
            c.position.pid != UINT32_MAX && c.targetPid > 4 && c.targetPid != UINT32_MAX;
        reports.emplace(target, Report{c.position, eligible, false});
    }

    void SealSegment(const ProjectApiCheckpoint& cp)
    {
        if (segmentHashes.size() == maxEntries) exceeded = true;
        if (!exceeded) segmentHashes.push_back(cp.rawSha256);
    }

    V Document(const Creation& c, bool complete) const
    {
        const auto result = [](std::string_view status, Evidence::JsonArray edges = {}) {
            const auto count = edges.size();
            return V::makeObject({{"status", Text(status)}, {"observedCreationCount", Known(count)},
                {"edges", V::makeArray(std::move(edges))}, {"userSelectedRoot", V::makeNull()},
                {"automaticContinuation", V::makeNull()}});
        };
        if (!complete) return result("incomplete-archive");
        if (exceeded) return result("index-limit");
        auto candidate = reports.find({c.targetPid, c.targetCreation});
        if (candidate == reports.end()) return result("ineligible");
        std::vector<Reports::const_iterator> chain;
        while (candidate != reports.end()) {
            if (chain.size() == maxDepth) return result("depth-limit");
            const auto& report = candidate->second;
            if (report.repeated) return result("ambiguous-target");
            if (!report.eligible) return result(chain.empty() ? "ineligible" : "ineligible-predecessor");
            const auto& p = report.source;
            if (!chain.empty()) {
                // Requiring strictly earlier raw and source records also
                // rejects cycles, including ones with equal FILETIMEs.
                const auto& child = chain.back()->second.source;
                if (p.sequence >= child.sequence || p.sourceSequence >= child.sourceSequence ||
                    p.timestamp > child.timestamp) return result("order-unverifiable");
            }
            chain.push_back(candidate);
            candidate = reports.find({p.pid, p.creation});
        }
        Evidence::JsonArray edges;
        edges.reserve(chain.size());
        for (auto it = chain.rbegin(); it != chain.rend(); ++it) {
            const auto& [target, report] = **it;
            auto p = report.source;
            p.sha256 = segmentHashes[p.ordinal - 1];
            edges.push_back(V::makeObject({{"api", Text(p.api)}, {"source", SourceDocument(p)},
                {"evidence", EvidenceDocument(p)}, {"target", V::makeObject({
                    {"pid", V::makeUInt(target.first)}, {"creationFileTime", U64(target.second)}})}}));
        }
        return result(chain.size() == 1 ? "creator-not-observed" : "linked", std::move(edges));
    }
};

// Thread identity comes only from a strict source-thread observation. Bare TID
// equality in an ordinary packet is preserved as identity-unverified.
std::uint64_t SourceThreadCreation(const Clue& clue)
{
    if (const auto f = Evidence::ReadApiNativeProcessCreateFields(clue.packet);
        f && f->creatorCreationFileTime == clue.readerCreation &&
        f->creatorThreadCreationFileTime <= clue.packet.timestamp100ns)
        return f->creatorThreadCreationFileTime;
    Evidence::ApiCallerSnapshotV1 caller;
    if (Evidence::ReadApiCallerSnapshot(clue.packet, caller, clue.readerCreation) ==
        Evidence::ApiCallerSnapshotStatus::Valid && (caller.flags & Evidence::CallerThreadIdentity))
        return caller.threadCreation;
    return 0;
}

void Observe(Creation& c, const Clue& clue, const A::DecodedRecord& record,
    std::uint64_t ordinal, const Creation* next)
{
    // The page index selects all eligible creations with this PID. Keep
    // different instances in the bucket to preserve the reuse diagnostics.
    if (clue.readerCreation != c.targetCreation) { ++c.reuse; return; }
    // Archive order and producer FILETIME values are separate observations.
    // A child can already exist before its parent's creation report is built.
    const bool orderNotAfter = record.recordSequence <= c.position.sequence ||
        clue.sourceSequence <= c.position.sourceSequence;
    if (orderNotAfter) ++c.recordOrderNotAfter;
    if (!clue.packet.timestamp100ns) { ++c.unknownTime; return; }
    if (clue.packet.timestamp100ns < c.targetCreation) ++c.beforeObjectCreation;
    else if (clue.packet.timestamp100ns < c.position.timestamp) ++c.afterObjectBeforeReport;
    // Keep the legacy combined rejection count and strict followup eligibility.
    // Its name must not imply that every rejected call predates object creation.
    if (orderNotAfter ||
        clue.packet.timestamp100ns < c.position.timestamp || clue.packet.timestamp100ns < c.targetCreation) {
        ++c.before; return;
    }
    auto p = Locate(record, ordinal, clue);
    ++c.count;
    if (!c.first) c.first = p;
    c.last = p;
    if (c.initialTid && clue.packet.tid == c.initialTid) {
        const auto threadCreation = SourceThreadCreation(clue);
        if (!threadCreation || !c.initialThreadCreation || c.initialThreadCreation < c.targetCreation ||
            c.initialThreadCreation > c.position.timestamp) ++c.initialTidOnly;
        else if (threadCreation == c.initialThreadCreation) ++c.sameInitialThread;
        else ++c.differentInitialThread;
    }
    // These are links to actual subsequent creation records, not inferred hops.
    // A nested wrapper creating the same strong target cannot add a child hop.
    if (next && next->succeeded && next->creatorCreation == c.targetCreation &&
        next->targetPid && next->targetCreation &&
        (next->targetPid != c.targetPid || next->targetCreation != c.targetCreation) &&
        next->targetCreation >= c.targetCreation && next->targetCreation <= clue.packet.timestamp100ns) {
        ++c.downstreamCount;
        if (c.downstream.size() < 128) c.downstream.push_back(std::move(p));
    }
}

void BindSha(Position& p, const ProjectApiCheckpoint& cp)
{
    if (p.ordinal == cp.ordinal) p.sha256 = cp.rawSha256;
}

void BindObservedSha(Creation& c, const ProjectApiCheckpoint& cp)
{
    if (c.first) BindSha(*c.first, cp);
    if (c.last) BindSha(*c.last, cp);
    for (auto& p : c.downstream) BindSha(p, cp);
}

bool StringIs(const V& row, std::string_view key, std::string_view expected)
{
    const auto* value = row.find(key);
    return value && value->type() == Evidence::JsonType::String && value->textView() == expected;
}

bool DecimalIs(const V& row, std::string_view key, std::uint64_t expected)
{
    return StringIs(row, key, std::to_string(expected));
}

bool ReadDword(const V& row, std::string_view key, std::uint64_t& result)
{
    const auto* value = row.find(key);
    return value && value->type() == Evidence::JsonType::UInt && value->tryGetU64(result) && result <= UINT32_MAX;
}

bool FlagIs(const V& row, std::string_view key, bool expected)
{
    bool result = false;
    const auto* value = row.find(key);
    return value && value->tryGetBool(result) && result == expected;
}

// Both the admission and its archive reference carry the two process and
// thread instances. A reused PID/TID or an operation number alone is insufficient.
bool SameParticipants(const V& row, const Creation& c)
{
    std::uint64_t id = 0;
    return ReadDword(row, "sourcePid", id) && id == c.position.pid &&
        ReadDword(row, "sourceTid", id) && id == c.position.tid &&
        DecimalIs(row, "sourceCreationFileTime", c.creatorCreation) &&
        DecimalIs(row, "sourceThreadCreationFileTime", c.creatorThreadCreation) &&
        ReadDword(row, "targetPid", id) && id == c.targetPid &&
        ReadDword(row, "targetTid", id) && id == c.initialTid &&
        DecimalIs(row, "targetCreationFileTime", c.targetCreation) &&
        DecimalIs(row, "targetThreadCreationFileTime", c.initialThreadCreation);
}

bool SameRequest(const V& admission, const V& ref, const Creation& c, const V& plan)
{
    const auto* sample = plan.find("session");
    const auto* original = admission.find("originalNativeProcessCreateEvidence");
    const auto* document = original ? original->find("sourceDocument") : nullptr;
    const auto* projectId = plan.find("projectId");
    const auto* epoch = plan.find("sourceEpoch");
    const auto* sampleId = sample ? sample->find("id") : nullptr;
    if (!projectId || !sampleId || !epoch || !document || !document->asObject()) return false;
    const bool bound = StringIs(ref, "projectId", projectId->textView()) && StringIs(ref, "sampleId", sampleId->textView()) &&
        StringIs(ref, "sourceEpoch", epoch->textView()) && StringIs(ref, "sourceGroup", "api-monitor") &&
        StringIs(ref, "sourceId", "api-monitor-follow:" + std::to_string(c.position.session)) &&
        DecimalIs(ref, "sourceSession", c.position.session) && DecimalIs(ref, "sourceSequence", c.position.sourceSequence) &&
        DecimalIs(ref, "segmentOrdinal", c.position.ordinal) && DecimalIs(ref, "sequence", c.position.sequence) &&
        DecimalIs(ref, "operationId", c.operationId) && DecimalIs(admission, "requestOperationId", c.operationId) &&
        DecimalIs(admission, "requestUtc", c.requestedUtc) && SameParticipants(ref, c) && SameParticipants(admission, c) &&
        StringIs(admission, "bindingKind", "process-observation") && StringIs(admission, "handoffPhase", "after-process-create") &&
        FlagIs(admission, "processObservationAuthorized", true) && FlagIs(admission, "processCreateArchiveConflict", false) &&
        FlagIs(admission, "originalNativeProcessCreateEvidenceConflict", false) && FlagIs(ref, "requestMatches", true) &&
        FlagIs(*original, "requestMatches", true) && FlagIs(*original, "conflictingOriginalPackets", false) &&
        DecimalIs(*original, "sourceSession", c.position.session);
    if (!bound) return false;
    const auto digest = ApiArchiveDocumentSha256(c.fields);
    return digest.size() == 64 && ApiArchiveDocumentSha256(*document) == digest;
}

// Both endpoints come from the same capture. Convert the difference, never
// the absolute counters. Missing, reversed or unrepresentable values stay null.
V QpcInterval100ns(std::uint64_t begin, std::uint64_t end, std::uint64_t frequency)
{
    if (!begin || end < begin || !frequency) return {};
    constexpr std::uint64_t units = 10000000;
    const auto ticks = end - begin;
    const auto seconds = ticks / frequency;
    const auto remainder = ticks % frequency;
    if (seconds > UINT64_MAX / units || remainder > UINT64_MAX / units) return {};
    const auto whole = seconds * units;
    const auto part = remainder * units / frequency;
    return part <= UINT64_MAX - whole ? U64(whole + part) : V{};
}

V ControllerTiming(const Creation& c, const V& admission)
{
    const auto* original = admission.find("originalNativeProcessCreateEvidence");
    const auto* timing = original ? original->find("controllerTiming") : nullptr;
    if (!timing || !ProjectStorage::Fields(*timing, {"clock", "frequency", "observerEnteredQpc",
        "observerEnteredUtc100ns", "observationProcessingQpc", "receiptDeterminedQpc"}) ||
        !StringIs(*timing, "clock", "qpc")) return {};
    const auto read = [&](std::string_view key, std::uint64_t& value, std::uint64_t maximum = INT64_MAX) {
        if (timing->find(key)->isNull()) return true;
        return ProjectStorage::GetNumber(*timing, key, value) && value && value <= maximum;
    };
    std::uint64_t frequency = 0, entered = 0, utc = 0, processing = 0, determined = 0;
    if (!read("frequency", frequency) || !read("observerEnteredQpc", entered) ||
        !read("observerEnteredUtc100ns", utc, UINT64_MAX) || !read("observationProcessingQpc", processing) ||
        !read("receiptDeterminedQpc", determined) || (!entered && !utc && !processing && !determined)) return {};

    // SameRequest has already verified the original ANPC1 document, including
    // its return counter. UTC packet generation is a separate clock domain.
    std::uint64_t returned = 0;
    if (!ProjectStorage::GetNumber(c.fields, "returnQpc", returned) || returned > INT64_MAX) returned = 0;
    auto fields = *timing->asObject();
    fields.emplace_back("reportToObserver100ns", c.position.timestamp && utc >= c.position.timestamp
        ? U64(utc - c.position.timestamp) : V{});
    fields.emplace_back("returnToObserver100ns", QpcInterval100ns(returned, entered, frequency));
    fields.emplace_back("observerToProcessing100ns", QpcInterval100ns(entered, processing, frequency));
    fields.emplace_back("processingToReceipt100ns", determined >= entered
        ? QpcInterval100ns(processing, determined, frequency) : V{});
    return V::makeObject(std::move(fields));
}

// This is a controller receipt stored in the verified end segment. It does
// not substitute for independent child API observations or execution evidence.
V AdmissionReceipt(const Creation& c, const ProjectApiCheckpoint& terminal, bool controllerTiming)
{
    const V* match = nullptr;
    const V* exitCode = nullptr;
    std::size_t index = 0;
    bool exited = false;
    const auto result = [&](std::string_view status) {
        const auto field = [&](std::string_view key) { return match ? *match->find(key) : V::makeNull(); };
        Evidence::JsonObject fields{{"status", Text(status)}, {"index", match ? U64(index) : V::makeNull()},
            {"ordinal", match ? U64(terminal.ordinal) : V::makeNull()},
            {"rawSha256", match ? Text(terminal.rawSha256) : V::makeNull()},
            {"processFollowState", field("processFollowState")}, {"targetAgentReady", field("targetAgentReady")},
            {"failedAdmissionStage", field("failedAdmissionStage")}, {"failedAdmissionDetail", field("failedAdmissionDetail")},
            {"error", field("error")}, {"targetExitedBeforeAdmission", exited ? V::makeBool(true) : V::makeNull()},
            {"targetExitCode", exitCode ? *exitCode : V::makeNull()}};
        if (controllerTiming) fields.emplace_back("controllerTiming", match ? ControllerTiming(c, *match) : V{});
        return V::makeObject(std::move(fields));
    };
    if (!terminal.finalSegment) return result("no-terminal");
    const auto& p = c.position;
    const auto* creator = c.fields.find("creator");
    const auto* target = c.fields.find("target");
    if (Ineligible(c) || !c.operationId || !p.session || !p.tid || !c.initialTid ||
        !StringIs(c.fields, "operation", "NtCreateUserProcess") ||
        !c.creatorThreadCreation || c.creatorThreadCreation < c.creatorCreation ||
        c.requestedUtc < c.creatorThreadCreation || c.requestedUtc > p.timestamp ||
        c.initialThreadCreation < c.targetCreation || c.initialThreadCreation > p.timestamp ||
        !DecimalIs(c.fields, "requestedUtc", c.requestedUtc) ||
        !creator || !DecimalIs(*creator, "threadCreationFileTime", c.creatorThreadCreation) ||
        !target || !DecimalIs(*target, "initialThreadCreationFileTime", c.initialThreadCreation))
        return result("not-applicable");
    const auto* handoff = terminal.captureIntegrity.find("transferHandoff");
    if (!handoff || handoff->isNull()) return result("not-recorded");
    const auto* entries = handoff->find("admissions");
    const auto* rows = entries ? entries->asArray() : nullptr;
    if (!StringIs(*handoff, "kind", "api-transfer-handoff-v1") || !rows) return result("inconsistent");
    if (rows->empty() && FlagIs(*handoff, "enabled", false)) return result("not-recorded");
    if (!FlagIs(*handoff, "enabled", true)) return result("inconsistent");
    const V* ref = nullptr;
    for (std::size_t i = 0; i < rows->size(); ++i) {
        const auto* candidate = (*rows)[i].find("originalProcessCreateArchive");
        if (!candidate) continue;
        const auto* ordinal = candidate->find("segmentOrdinal");
        const auto* sequence = candidate->find("sequence");
        std::uint64_t value = 0;
        if (!ordinal || !ordinal->tryGetU64(value) || value != p.ordinal ||
            !sequence || !sequence->tryGetU64(value) || value != p.sequence) continue;
        if (ref) return result("ambiguous");
        ref = candidate;
        index = i;
    }
    if (!ref) return result("not-found");
    const auto& row = (*rows)[index];
    if (!SameRequest(row, *ref, c, terminal.planDocument)) return result("inconsistent");
    std::uint64_t error = 0;
    bool completed = false, ready = false;
    const auto* stage = row.find("failedAdmissionStage");
    const auto* detail = row.find("failedAdmissionDetail");
    const auto* life = row.find("targetLifetimeFailure");
    const auto* done = row.find("completed");
    const auto* agent = row.find("targetAgentReady");
    if (!done || !done->tryGetBool(completed) || !agent || !agent->tryGetBool(ready) ||
        !stage || !detail || !life || !ReadDword(row, "error", error) ||
        (!stage->isNull() && stage->type() != Evidence::JsonType::String) ||
        (!detail->isNull() && detail->type() != Evidence::JsonType::String) ||
        !StringIs(row, "processFollowState", !completed ? "queued" : error ? "failed" : "agent-ready") ||
        (!completed && (error || ready)) || (!error && (!stage->isNull() || !detail->isNull() || !life->isNull())) ||
        (error && stage->textView().empty()) ||
        (completed && !error && !ready)) return result("inconsistent");
    if (StringIs(row, "failedAdmissionDetail", "target-exited-before-admission")) {
        std::uint64_t wait = 0, waitError = 0, code = 0, codeError = 0;
        const auto* value = life->find("exitCode");
        // The original admission flow may reach owner-armed before exiting.
        // Neither stage alone proves owner protection, completed admission, or Ready.
        const bool beforeAdmission = StringIs(row, "failedAdmissionStage", "initial") ||
            StringIs(row, "failedAdmissionStage", "owner-armed");
        if (ready || error != ERROR_PROCESS_ABORTED || !beforeAdmission ||
            !DecimalIs(*life, "creationFileTime", c.targetCreation) ||
            !ReadDword(*life, "wait", wait) || wait != WAIT_OBJECT_0 ||
            !ReadDword(*life, "waitError", waitError) || waitError ||
            !ReadDword(*life, "exitCodeError", codeError) || !value ||
            (codeError ? !value->isNull() : !ReadDword(*life, "exitCode", code))) return result("inconsistent");
        exited = true;
        exitCode = value;
    } else if (!life->isNull() && !StringIs(row, "failedAdmissionDetail", "target-instance-unavailable")) {
        return result("inconsistent");
    }
    match = &row;
    return result("matched");
}

V RowDocument(const Creation& c, const ProjectApiCheckpoint& terminal, const LineageIndex* lineage, bool controllerTiming)
{
    const auto* status = Ineligible(c);
    const bool orderingAvailable = status == nullptr;
    if (!status) status = c.count ? "same-instance-api-observed" : c.reuse ? "pid-reuse-observed" :
        c.before ? "before-creation-observed" : c.unknownTime ? "time-unverifiable" : "not-observed-in-verified-archive";
    Evidence::JsonArray downstream;
    for (const auto& p : c.downstream) downstream.push_back(ObservationDocument(p));
    Evidence::JsonObject row{{"api", Text(c.position.api)}, {"evidence", EvidenceDocument(c.position)},
        {"source", SourceDocument(c.position)}, {"packet", c.packet}, {"creation", c.fields},
        {"followup", V::makeObject({{"status", Text(status)}, {"count", U64(c.count)},
            {"creationToReport100ns", orderingAvailable ? U64(c.position.timestamp - c.targetCreation) : V::makeNull()},
            {"reportToFirstObservedApi100ns", c.first ? U64(c.first->timestamp - c.position.timestamp) : V::makeNull()},
            {"pidReuseCount", U64(c.reuse)}, {"beforeCreationCount", U64(c.before)},
            {"orderingDiagnosticsAvailable", V::makeBool(orderingAvailable)},
            {"beforeObjectCreationCount", orderingAvailable ? U64(c.beforeObjectCreation) : V::makeNull()},
            {"afterObjectCreationBeforeReportCount", orderingAvailable ? U64(c.afterObjectBeforeReport) : V::makeNull()},
            {"recordOrderNotAfterReportCount", orderingAvailable ? U64(c.recordOrderNotAfter) : V::makeNull()},
            {"timeUnverifiableCount", U64(c.unknownTime)},
            {"initialTidWithoutCreationCount", U64(c.initialTidOnly)},
            {"sameInitialThreadIdentityApiCount", U64(c.sameInitialThread)},
            {"initialThreadIdentityMismatchCount", U64(c.differentInitialThread)},
            {"first", c.first ? ObservationDocument(*c.first) : V::makeNull()},
            {"last", c.last ? ObservationDocument(*c.last) : V::makeNull()},
            {"downstreamCreationCount", U64(c.downstreamCount)},
            {"downstreamCreations", V::makeArray(std::move(downstream))},
            {"downstreamTruncated", V::makeBool(c.downstreamCount > c.downstream.size())},
            {"admissionReceipt", AdmissionReceipt(c, terminal, controllerTiming)},
            {"ready", V::makeNull()}, {"automaticContinuation", V::makeNull()},
            {"threadExecution", V::makeNull()}, {"completeCoverage", V::makeNull()},
            {"causalityConfirmed", V::makeBool(false)}})}};
    if (lineage) row.emplace_back("lineage", lineage->Document(c, terminal.finalSegment));
    return V::makeObject(std::move(row));
}

V TimeAndOrderSemantics()
{
    return V::makeObject({
        {"objectCreationTimeField", Text("creation.target.creationFileTime")},
        {"objectCreationTimeSource", Text("original-process-object-creation-FILETIME")},
        {"creationReportTimeField", Text("row.source.timestamp100ns")},
        {"creationReportTimeSource", Text("producer-packet-generation-FILETIME")},
        {"observedApiTimeSource", Text("observed-packet-timestamp100ns; producer-packet-generation-FILETIME")},
        {"recordOrderSource", Text("verified-raw-recordSequence-and-sourceSequence")},
        {"firstLastSelection", Text("accepted-records-in-archive-order; not-timestamp-extrema")},
        {"intervalBasis", Text("FILETIME differences only; no admission or controller latency inferred")},
        {"legacyBeforeCreationCount", Text("nonzero-api-time-and-any-record-order-not-after-or-time-before-report-or-time-before-object")},
        {"legacyBeforeCreationStatus", Text("before-creation-observed-is-combined-order-or-time-rejection")},
        {"diagnosticCountsMayOverlap", V::makeBool(true)},
        {"unavailableDiagnostics", Text("null-when-orderingDiagnosticsAvailable-is-false; missing-api-time-excluded-from-time-counts")},
        {"equalTime", Text("object-time-equality-is-not-before; report-time-equality-requires-strictly-later-record-order")},
        {"clockOrderImpliesCausality", V::makeBool(false)}});
}

ProjectResult Cancelled()
{
    return {ProjectError::IoError, ERROR_CANCELLED, "processCreationHistoryCancelled"};
}
} // namespace

ProjectResult ReadArchivedProcessCreationHistory(const ProjectDocument& project,
    std::string_view sample, std::uint64_t after, std::uint64_t limit, V& out,
    const std::atomic_bool* cancel, bool lineage, bool controllerTiming)
{
    if (!limit || limit > 128) return {ProjectError::InvalidArgument, 0, "processCreationHistoryLimit"};
    if (!project.Info()) return {ProjectError::NotOpen, 0, "project"};
    const auto cancelled = [&] { return cancel && cancel->load(std::memory_order_relaxed); };
    if (cancelled()) return Cancelled();
    try {
        SampleRecord sampleRecord;
        if (const auto r = project.ReadSample(sample, sampleRecord); !r) return r;
        std::vector<Creation> rows;
        rows.reserve(static_cast<std::size_t>(limit));
        std::uint64_t creationCount = 0, eligibleAfter = 0, unparsedCreatePackets = 0;
        ProjectApiCheckpoint previous;
        bool missingNext = false;
        LineageIndex index;
        // Keep full rows only for the page. Optional lineage must see all
        // reports, even duplicates after the last row of the current page.
        for (std::uint64_t ordinal = 1;; ++ordinal) {
            if (cancelled()) return Cancelled();
            ProjectApiCheckpoint checked;
            const auto visitor = [&](const auto&, const auto&, const std::vector<A::DecodedRecord>& records) {
                for (const auto& record : records) {
                    if (cancelled()) return false;
                    const auto* raw = std::get_if<A::RawRecordV1>(&record.body);
                    const auto clue = raw ? ReadCommittedApiPacket(*raw) : std::nullopt;
                    if (!clue) continue;
                    auto c = ReadCreation(*clue);
                    if (!c) {
                        if (clue->clue && clue->clue->family == "process-start") ++unparsedCreatePackets;
                        continue;
                    }
                    ++creationCount;
                    const bool selected = record.recordSequence > after && rows.size() < limit;
                    if (selected || lineage) c->position = Locate(record, ordinal, *clue);
                    if (lineage) index.Add(*c);
                    if (record.recordSequence > after) {
                        ++eligibleAfter;
                        if (selected) rows.push_back(std::move(*c));
                    }
                }
                return !cancelled();
            };
            const auto r = ReadApiCheckpoint(project, sample, ordinal,
                previous.ordinal ? &previous : nullptr, checked, visitor);
            if (cancelled()) return Cancelled();
            if (!r) {
                if (r.error == ProjectError::NotFound && previous.ordinal) { missingNext = true; break; }
                return r;
            }
            if (checked.source != Evidence::ApiMonitorArchiveSource::CooperativePipe)
                return {ProjectError::Unsupported, 0, "processCreationHistoryCooperativeRequired"};
            if (lineage) index.SealSegment(checked);
            for (auto& c : rows) BindSha(c.position, checked);
            previous = std::move(checked);
            if (previous.finalSegment) break;
            if (ordinal == UINT64_MAX) return {ProjectError::LimitExceeded, 0, "processCreationHistoryOrdinal"};
        }
        const auto finalOrdinal = previous.ordinal;
        const auto finalSha = previous.rawSha256;
        const auto finalSequence = previous.rawEnd.lastSequence;
        const auto finalSourceSequence = previous.lastSourceSequence;
        const auto finalSegment = previous.finalSegment;
        if (!rows.empty()) previous = {};
        // The page is frozen. No row can move while these references are used.
        // A repeated creation report may legitimately share a target PID.
        std::map<std::uint32_t, std::vector<Creation*>> byPid;
        for (auto& c : rows) {
            if (!Ineligible(c)) byPid[c.targetPid].push_back(&c);
        }
        // Second pass includes unclassified calls and checks earlier records too,
        // so time/order/reused PID diagnostics do not depend on display paging.
        if (!rows.empty()) for (std::uint64_t ordinal = 1;; ++ordinal) {
            if (cancelled()) return Cancelled();
            ProjectApiCheckpoint checked;
            const auto visitor = [&](const auto&, const auto&, const std::vector<A::DecodedRecord>& records) {
                for (const auto& record : records) {
                    if (cancelled()) return false;
                    const auto* raw = std::get_if<A::RawRecordV1>(&record.body);
                    const auto clue = raw ? ReadCommittedApiPacket(*raw) : std::nullopt;
                    if (!clue) continue;
                    const auto bucket = byPid.find(clue->packet.pid);
                    if (bucket == byPid.end()) continue;
                    const auto next = ReadCreation(*clue);
                    for (auto* c : bucket->second) Observe(*c, *clue, record, ordinal, next ? &*next : nullptr);
                }
                return !cancelled();
            };
            const auto r = ReadApiCheckpoint(project, sample, ordinal,
                previous.ordinal ? &previous : nullptr, checked, visitor);
            if (cancelled()) return Cancelled();
            if (!r) return r.error == ProjectError::NotFound ?
                ProjectResult{ProjectError::Corrupt, 0, "processCreationHistoryPrefixChanged"} : r;
            // Off-page segments also establish the absence of a competing
            // creator. Verify all of them before publishing any lineage.
            if (lineage && !index.exceeded && index.segmentHashes[ordinal - 1] != checked.rawSha256)
                return {ProjectError::Corrupt, 0, "processCreationHistoryPrefixChanged"};
            // A later marker's previousRawSha256 is not part of that later raw
            // file's digest. Bind every retained creation to its own first-pass
            // segment bytes before combining it with second-pass observations.
            for (const auto& c : rows) {
                if (c.position.ordinal == ordinal && c.position.sha256 != checked.rawSha256)
                    return {ProjectError::Corrupt, 0, "processCreationHistoryPrefixChanged"};
            }
            for (auto& c : rows) BindObservedSha(c, checked);
            previous = std::move(checked);
            if (ordinal == finalOrdinal) {
                if (previous.rawSha256 != finalSha || previous.rawEnd.lastSequence != finalSequence ||
                    previous.lastSourceSequence != finalSourceSequence || previous.finalSegment != finalSegment)
                    return {ProjectError::Corrupt, 0, "processCreationHistoryPrefixChanged"};
                break;
            }
            if (previous.finalSegment) return {ProjectError::Corrupt, 0, "processCreationHistoryPrefixChanged"};
        }
        Evidence::JsonArray documents;
        for (const auto& c : rows) {
            if (cancelled()) return Cancelled();
            documents.push_back(RowDocument(c, previous, lineage ? &index : nullptr, controllerTiming));
        }
        auto result = V::makeObject({{"kind", Text("archived-process-creation-history-v1")},
            {"projectId", Text(project.Info()->projectId)}, {"sampleId", Text(sampleRecord.info.sampleId)},
            {"after", U64(after)}, {"limit", U64(limit)},
            {"nextAfter", U64(rows.empty() ? after : rows.back().position.sequence)},
            {"creationCount", U64(creationCount)}, {"returnedCount", U64(rows.size())},
            {"hasMore", V::makeBool(eligibleAfter > rows.size())},
            {"unparsedCreationPacketCount", U64(unparsedCreatePackets)},
            {"archiveState", Text(finalSegment ? "final-checkpoint-verified" : "verified-prefix")},
            {"archiveComplete", V::makeBool(finalSegment)}, {"nextCheckpointMissing", V::makeBool(missingNext)},
            {"verifiedThroughOrdinal", U64(finalOrdinal)}, {"verifiedThroughRecordSequence", U64(finalSequence)},
            {"verifiedThroughSourceSequence", U64(finalSourceSequence)}, {"verifiedThroughRawSha256", Text(finalSha)},
            {"captureIntegrity", std::move(previous.captureIntegrity)}, {"completeCoverage", V::makeNull()},
            {"timeAndOrderSemantics", TimeAndOrderSemantics()},
            {"identityBasis", Text("archive-consistency-only")}, {"rows", V::makeArray(std::move(documents))}});
        if (cancelled()) return Cancelled();
        out = std::move(result);
        return {};
    } catch (const std::bad_alloc&) {
        return {ProjectError::IoError, ERROR_NOT_ENOUGH_MEMORY, "processCreationHistoryResource"};
    } catch (const std::length_error&) {
        return {ProjectError::LimitExceeded, ERROR_NOT_ENOUGH_MEMORY, "processCreationHistoryResource"};
    } catch (const std::runtime_error&) {
        return {ProjectError::Corrupt, 0, "processCreationHistoryPacketText"};
    }
}
} // namespace Ksword::BehaviorAnalysis
