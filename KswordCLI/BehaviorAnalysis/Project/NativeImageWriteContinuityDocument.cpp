#include "NativeImageWriteContinuityDocument.h"
#include "ProjectStorage.h"
#include "NativeImageWriteProtectionDocument.h"
#include "NativeImageStoreDocument.h"
#include "../Detection/NativeImageWriteExecutionAssociation.h"
#include "../Detection/NativeImageEntryByteComparison.h"
#include "../Control/NativeImageContentExecution.h"

namespace Ksword::BehaviorAnalysis {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using namespace ProjectStorage;
using V = Evidence::JsonValue;
bool Flag(const V& v, std::string_view key, bool& out) {
    const auto* f = v.find(key); return f && f->tryGetBool(out);
}
bool Small(const V& v, std::string_view key, std::uint32_t& out) {
    const auto* f = v.find(key); std::uint64_t raw = 0;
    if (!f || f->type() != Evidence::JsonType::UInt || !f->tryGetU64(raw) || raw > MAXDWORD) return false;
    out = static_cast<std::uint32_t>(raw); return true;
}
V Bytes(const std::vector<std::uint8_t>& bytes) {
    Evidence::JsonArray out;
    for (const auto b : bytes) out.push_back(V::makeUInt(b));
    return V::makeArray(std::move(out));
}
bool Bytes(const V& v, std::vector<std::uint8_t>& bytes) {
    const auto* array = v.asArray();
    if (!array || array->size() > 64) return false; // 原普通映像store编码宽度；不截实际观察。
    for (const auto& b : *array) {
        std::uint64_t raw = 0;
        if (b.type() != Evidence::JsonType::UInt || !b.tryGetU64(raw) || raw > 255) return false;
        bytes.push_back(static_cast<std::uint8_t>(raw));
    }
    return true;
}
V Write(const std::optional<n::NativeImageWriteObservation>& write) {
    if (!write) return V{};
    const auto& w = *write;
    auto document = Object({{"sequence", Number(w.sequence)}, {"instructionAddress", Number(w.instructionAddress)},
        {"faultAddress", Number(w.faultAddress)}, {"writeAddress", Number(w.writeAddress)},
        {"tid", V::makeUInt(w.tid)}, {"threadCreationFileTime", Number(w.threadCreation)},
        {"before", Bytes(w.before)}, {"after", Bytes(w.after)}, {"advanceSupported", V::makeBool(w.advanceSupported)},
        {"completed", V::makeBool(w.completed)}, {"decodeError", V::makeUInt(w.decodeError)},
        {"protection", NativeImageWriteProtectionDocument(w.protection)}});
    if (w.decodeEvidence) {
        auto fields = *document.asObject();
        fields.emplace_back("decodeEvidence", NativeImageWriteDecodeEvidenceDocument(*w.decodeEvidence));
        document = Object(std::move(fields));
    }
    if (w.rangeContent) {
        auto fields = *document.asObject();
        fields.emplace_back("rangeContent", NativeImageRangeContentDocument(w));
        document = Object(std::move(fields));
    }
    return document;
}
bool Write(const V& v, std::optional<n::NativeImageWriteObservation>& out) {
    if (v.isNull()) return true;
    n::NativeImageWriteObservation w;
    auto fields = v.asObject() ? *v.asObject() : Evidence::JsonObject{};
    std::erase_if(fields, [](const auto& field) { return field.first == "decodeEvidence" || field.first == "rangeContent"; });
    if (!Fields(Object(std::move(fields)), {"sequence", "instructionAddress", "faultAddress", "writeAddress", "tid", "threadCreationFileTime",
        "before", "after", "advanceSupported", "completed", "decodeError", "protection"}) ||
        !GetNumber(v, "sequence", w.sequence) || !GetNumber(v, "instructionAddress", w.instructionAddress) ||
        !GetNumber(v, "faultAddress", w.faultAddress) || !GetNumber(v, "writeAddress", w.writeAddress) ||
        !Small(v, "tid", w.tid) || !GetNumber(v, "threadCreationFileTime", w.threadCreation) ||
        !Bytes(*v.find("before"), w.before) || !Bytes(*v.find("after"), w.after) ||
        !Flag(v, "advanceSupported", w.advanceSupported) || !Flag(v, "completed", w.completed) ||
        !Small(v, "decodeError", w.decodeError) || !ReadNativeImageWriteProtectionDocument(v.find("protection"),
             w.sequence, w.tid, w.threadCreation, w.writeAddress, static_cast<std::uint32_t>(w.before.size()), w.protection) ||
        !ReadNativeImageWriteDecodeEvidenceDocument(v.find("decodeEvidence"), w) ||
        !ReadNativeImageRangeContentDocument(v.find("rangeContent"), w)) return false;
    out = std::move(w); return true;
}
}

V NativeImageWriteWatchDocument(const std::shared_ptr<const n::NativeImageWriteWatch>& watch) {
    if (!watch) return V{};
    return Object({{"address", Number(watch->address)}, {"bytes", Number(watch->bytes)}, {"allocationBase", Number(watch->allocationBase)},
        {"regionBase", Number(watch->regionBase)}, {"regionBytes", Number(watch->regionBytes)},
        {"regionProtection", V::makeUInt(watch->regionProtection)}});
}
bool ReadNativeImageWriteWatchDocument(const V& value, std::shared_ptr<const n::NativeImageWriteWatch>& output) {
    if (value.isNull()) { output.reset(); return true; }
    n::NativeImageWriteWatch w;
    constexpr std::uint64_t end = 0x0000800000000000ULL;
    if (!Fields(value, {"address", "bytes", "allocationBase", "regionBase", "regionBytes", "regionProtection"}) ||
        !GetNumber(value, "address", w.address) || !GetNumber(value, "bytes", w.bytes) ||
        !GetNumber(value, "allocationBase", w.allocationBase) || !GetNumber(value, "regionBase", w.regionBase) ||
        !GetNumber(value, "regionBytes", w.regionBytes) || !Small(value, "regionProtection", w.regionProtection) ||
        !w.address || w.address >= end || !w.bytes || w.bytes > end - w.address || w.address % 4096 || w.bytes % 4096 ||
        !w.allocationBase || w.allocationBase > w.address || !w.regionBase || w.regionBase > w.address ||
        !w.regionBytes || w.regionBytes > end - w.regionBase || w.address - w.regionBase >= w.regionBytes) return false;
    output = std::make_shared<const n::NativeImageWriteWatch>(w); return true;
}

V NativeImageWriteContinuityDocument(std::string_view projectId, const n::NativeExceptionRecord& record) {
    if (record.key.kind != n::NativeExceptionRecordKind::ImageWriteContinuity || !record.snapshot ||
        !record.imageWriteContinuity || record.imageEntryFailure || record.continueDisposition || record.continueError || record.continued)
        return V{};
    const auto& f = *record.imageWriteContinuity;
    if (!n::ValidNativeImageWriteContinuity(f) || record.key.event != f.anchor || !record.key.sequence ||
        record.snapshot->owner != f.source->receipt.request.stop.owner || record.snapshot->exception.event != f.anchor ||
        record.snapshot->exception.pid != f.source->pid || record.snapshot->exception.tid != f.eventTid ||
        record.snapshot->exception.exceptionThreadCreationTime != f.eventThreadCreation ||
        record.snapshot->processCreationTime != f.source->processCreationTime ||
        record.snapshot->processInstanceId != f.source->processInstanceId) return V{};
    const auto& owner = record.snapshot->owner;
    const auto& watch = f.watch;
    return Object({{"kind", Text("native-image-write-continuity-v1")}, {"projectId", Text(projectId)},
        {"sampleId", Text(owner.sampleId)}, {"sessionId", Text(owner.sessionId)}, {"epoch", Text(owner.epoch)},
        {"source", Text("native-debug-owner")}, {"historical", V::makeBool(true)},
        {"observation", Text(n::NativeImageWriteContinuityKindName(f.kind))}, {"recordSequence", Number(record.key.sequence)},
        {"event", Object({{"backendInstanceId", Text(f.anchor.backendInstanceId)}, {"serial", Number(f.anchor.serial)},
            {"tid", V::makeUInt(f.eventTid)},
            {"threadCreationFileTime", f.eventThreadCreation ? Number(*f.eventThreadCreation) : V{}}})},
        {"target", Object({{"pid", V::makeUInt(f.source->pid)}, {"creationFileTime", Number(f.source->processCreationTime)},
            {"processInstanceId", Text(f.source->processInstanceId)}})},
        {"imageWriteFollow", Detection::NativeImageWriteFollowDocument(*f.source)},
        {"watch", Object({{"address", Number(watch.address)}, {"bytes", Number(watch.bytes)}, {"allocationBase", Number(watch.allocationBase)},
            {"regionBase", Number(watch.regionBase)}, {"regionBytes", Number(watch.regionBytes)},
            {"regionProtection", V::makeUInt(watch.regionProtection)}})},
        {"write", Write(f.write)}, {"entryRead", f.entry ? Detection::NativeImageEntryReadDocument(*f.entry) : V{}},
        {"status", Object({{"stage", Text(f.stage)}, {"error", V::makeUInt(f.error)},
            {"protectionOwned", V::makeBool(f.protectionOwned)}, {"stepResourcesOwned", V::makeBool(f.stepResourcesOwned)},
            {"debugSlotsOwned", V::makeBool(f.debugSlotsOwned)}})},
        {"claims", Object({{"osMappingInstanceContinuous", V{}}, {"cpuFetchBytes", V{}}, {"malicious", V{}}})}});
}

bool ReadNativeImageWriteContinuityDocument(const V& doc, std::string_view projectId, std::string_view sampleId,
    n::NativeImageWriteContinuity& output) {
    if (!IsUuid(projectId) || !IsUuid(sampleId) || !NativeSamplingScopeFields(doc,
        {"kind", "projectId", "sampleId", "sessionId", "epoch", "source", "historical", "observation", "recordSequence",
        "event", "target", "imageWriteFollow", "watch", "write", "entryRead", "status", "claims"}) ||
        !IsString(doc, "kind", "native-image-write-continuity-v1") || !IsString(doc, "projectId", projectId) ||
        !IsString(doc, "sampleId", sampleId) || !IsString(doc, "source", "native-debug-owner")) return false;
    n::NativeImageWriteContinuity f;
    auto source = std::make_shared<n::NativeImageWriteFollowSource>();
    bool historical = false;
    std::string name, session, epoch, process;
    std::uint64_t sequence = 0, creation = 0;
    std::uint32_t pid = 0;
    const auto& event = *doc.find("event");
    const auto& target = *doc.find("target");
    const auto& watch = *doc.find("watch");
    const auto& status = *doc.find("status");
    const auto& claims = *doc.find("claims");
    if (!Flag(doc, "historical", historical) || !historical || !GetUuid(doc, "sessionId", session) || !GetUuid(doc, "epoch", epoch) ||
        !GetNumber(doc, "recordSequence", sequence) || !sequence || !GetString(doc, "observation", name) ||
        !n::NativeImageWriteContinuityKindFromName(name, f.kind) ||
        !Fields(event, {"backendInstanceId", "serial", "tid", "threadCreationFileTime"}) || !Small(event, "tid", f.eventTid) ||
        !GetUuid(event, "backendInstanceId", f.anchor.backendInstanceId) || !GetNumber(event, "serial", f.anchor.serial) ||
        !Fields(target, {"pid", "creationFileTime", "processInstanceId"}) || !Small(target, "pid", pid) ||
        !GetNumber(target, "creationFileTime", creation) || !GetString(target, "processInstanceId", process) || process.empty() ||
        !Detection::ReadNativeImageWriteFollowDocument(*doc.find("imageWriteFollow"), *source) ||
        source->receipt.request.stop.owner != n::OwnerIdentity{std::string(sampleId), session, epoch, f.anchor.backendInstanceId} ||
        source->pid != pid || source->processCreationTime != creation || source->processInstanceId != process ||
        !Fields(watch, {"address", "bytes", "allocationBase", "regionBase", "regionBytes", "regionProtection"}) ||
        !GetNumber(watch, "address", f.watch.address) || !GetNumber(watch, "bytes", f.watch.bytes) ||
        !GetNumber(watch, "allocationBase", f.watch.allocationBase) || !GetNumber(watch, "regionBase", f.watch.regionBase) ||
        !GetNumber(watch, "regionBytes", f.watch.regionBytes) || !Small(watch, "regionProtection", f.watch.regionProtection) ||
        !Write(*doc.find("write"), f.write) || !Fields(status, {"stage", "error", "protectionOwned", "stepResourcesOwned", "debugSlotsOwned"}) ||
        !GetString(status, "stage", f.stage) || !Small(status, "error", f.error) ||
        !Flag(status, "protectionOwned", f.protectionOwned) || !Flag(status, "stepResourcesOwned", f.stepResourcesOwned) ||
        !Flag(status, "debugSlotsOwned", f.debugSlotsOwned) || !Fields(claims, {"osMappingInstanceContinuous", "cpuFetchBytes", "malicious"}) ||
        !IsNull(claims, "osMappingInstanceContinuous") || !IsNull(claims, "cpuFetchBytes") || !IsNull(claims, "malicious")) return false;
    f.source = std::move(source);
    if (!event.find("threadCreationFileTime")->isNull()) {
        std::uint64_t time = 0;
        if (!GetNumber(event, "threadCreationFileTime", time)) return false;
        f.eventThreadCreation = time;
    }
    std::shared_ptr<const n::NativeImageWriteWatch> decodedWatch;
    if (!ReadNativeImageWriteWatchDocument(watch, decodedWatch) || !decodedWatch) return false;
    if (!doc.find("entryRead")->isNull()) {
        auto read = std::make_shared<n::NativeImageEntryRead>();
        if (!Detection::ReadNativeImageEntryReadDocument(*doc.find("entryRead"), *read)) return false;
        f.entry = std::move(read);
    }
    if (!n::ValidNativeImageWriteContinuity(f)) return false;
    output = std::move(f); return true;
}
bool ValidateNativeImageWriteContinuityDocument(const V& document, std::string_view projectId, std::string_view sampleId) {
    n::NativeImageWriteContinuity out;
    return ReadNativeImageWriteContinuityDocument(document, projectId, sampleId, out);
}

V NativeImageExecutionEndDocument(std::string_view projectId, const n::NativeExceptionRecord& record) {
    if (!record.snapshot || !record.imageExecutionEnd || record.imageEntryFailure || record.imageWriteContinuity ||
        record.key.kind != n::NativeExceptionRecordKind::ImageExecutionEnd || !record.key.sequence ||
        !n::ValidNativeImageExecutionEnd(*record.imageExecutionEnd) ||
        (record.imageExecutionEnd->endedByProcessExit && record.snapshot->exception.eventCode != EXIT_PROCESS_DEBUG_EVENT) ||
        record.key.event != record.snapshot->exception.event || record.key.event.serial != record.imageExecutionEnd->eventSerial)
        return V{};
    const auto& snapshot = *record.snapshot;
    const auto& end = *record.imageExecutionEnd;
    const auto& owner = snapshot.owner;
    Evidence::JsonArray sources, pages;
    for (const auto& source : end.sources)
        sources.push_back(Object({{"writeSequence", Number(source.sequence)}, {"completedEvent", Number(source.completedEvent)},
            {"address", Number(source.range.base)}, {"bytes", Number(source.range.bytes)},
            {"allocationBase", Number(source.allocationBase)}, {"mappingGeneration", Number(source.mappingGeneration)},
            {"contentVersion", Number(source.contentVersion)}}));
    for (const auto& page : end.pages)
        pages.push_back(Object({{"address", Number(page.address)}, {"allocationBase", Number(page.allocationBase)},
            {"mappingGeneration", Number(page.mappingGeneration)}, {"beforeProtection", V::makeUInt(page.beforeProtection)},
            {"removeWriteProtection", V::makeUInt(page.removeWriteProtection)}}));
    return Object({{"kind", Text("native-image-execution-end-v1")}, {"projectId", Text(projectId)},
        {"sampleId", Text(owner.sampleId)}, {"sessionId", Text(owner.sessionId)}, {"epoch", Text(owner.epoch)},
        {"source", Text("native-debug-owner")}, {"historical", V::makeBool(true)}, {"recordSequence", Number(record.key.sequence)},
        {"event", Object({{"backendInstanceId", Text(record.key.event.backendInstanceId)}, {"serial", Number(record.key.event.serial)},
            {"code", V::makeUInt(snapshot.exception.eventCode)}, {"tid", V::makeUInt(snapshot.exception.tid)},
            {"threadCreationFileTime", snapshot.exception.exceptionThreadCreationTime ? Number(*snapshot.exception.exceptionThreadCreationTime) : V{}}})},
        {"target", Object({{"pid", V::makeUInt(snapshot.exception.pid)}, {"creationFileTime", Number(snapshot.processCreationTime)},
            {"processInstanceId", Text(snapshot.processInstanceId)}})},
        {"reason", Text(end.reason)}, {"budget", Object({{"advanceLimit", V::makeUInt(64)}, {"elapsedLimitMs", V::makeUInt(50)},
            {"advances", V::makeUInt(end.advances)}, {"startedTick", Number(end.startedTick)}, {"endedTick", Number(end.endedTick)},
            {"clock", Text("GetTickCount64")}, {"checkedAtHeldEvent", V::makeBool(true)}})},
        {"sources", V::makeArray(std::move(sources))}, {"pages", V::makeArray(std::move(pages))},
        {"writeProtectionRestored", V::makeBool(end.writeProtectionRestored)},
        {"endedByCleanup", V::makeBool(end.endedByCleanup)},
        {"endedByProcessExit", V::makeBool(end.endedByProcessExit)},
        {"claims", Object({{"executionCompleted", V{}}, {"osMappingInstanceContinuous", V{}}, {"wholeImageVersion", V{}}})}});
}

bool ReadNativeImageExecutionEndDocument(const V& doc, std::string_view projectId, std::string_view sampleId,
    n::NativeImageExecutionEnd& output) {
    if (!IsUuid(projectId) || !IsUuid(sampleId) || !NativeSamplingScopeFields(doc,
        {"kind", "projectId", "sampleId", "sessionId", "epoch", "source", "historical", "recordSequence", "event", "target",
         "reason", "budget", "sources", "pages", "writeProtectionRestored", "endedByCleanup", "endedByProcessExit", "claims"}) ||
        !IsString(doc, "kind", "native-image-execution-end-v1") || !IsString(doc, "projectId", projectId) ||
        !IsString(doc, "sampleId", sampleId) || !IsString(doc, "source", "native-debug-owner")) return false;
    n::NativeImageExecutionEnd end;
    std::string session, epoch, backend, process;
    std::uint64_t sequence = 0, creation = 0, threadCreation = 0;
    std::uint32_t pid = 0, tid = 0, code = 0, advanceLimit = 0, elapsedLimit = 0;
    bool historical = false, held = false;
    const auto& event = *doc.find("event");
    const auto& target = *doc.find("target");
    const auto& budget = *doc.find("budget");
    const auto& claims = *doc.find("claims");
    if (!Flag(doc, "historical", historical) || !historical || !GetUuid(doc, "sessionId", session) || !GetUuid(doc, "epoch", epoch) ||
        !GetNumber(doc, "recordSequence", sequence) || !sequence ||
        !Fields(event, {"backendInstanceId", "serial", "code", "tid", "threadCreationFileTime"}) ||
        !GetUuid(event, "backendInstanceId", backend) || !GetNumber(event, "serial", end.eventSerial) ||
        !Small(event, "tid", tid) || !tid || !Small(event, "code", code) || code < 1 || code > 9 ||
        !Fields(target, {"pid", "creationFileTime", "processInstanceId"}) || !Small(target, "pid", pid) || !pid ||
        !GetNumber(target, "creationFileTime", creation) || !creation || !GetString(target, "processInstanceId", process) || process.empty() ||
        !GetString(doc, "reason", end.reason) || !Flag(doc, "writeProtectionRestored", end.writeProtectionRestored) ||
        !Flag(doc, "endedByCleanup", end.endedByCleanup) ||
        !Flag(doc, "endedByProcessExit", end.endedByProcessExit) ||
        !Fields(budget, {"advanceLimit", "elapsedLimitMs", "advances", "startedTick", "endedTick", "clock", "checkedAtHeldEvent"}) ||
        !Small(budget, "advanceLimit", advanceLimit) || advanceLimit != 64 || !Small(budget, "elapsedLimitMs", elapsedLimit) || elapsedLimit != 50 ||
        !Small(budget, "advances", end.advances) || !GetNumber(budget, "startedTick", end.startedTick) ||
        !GetNumber(budget, "endedTick", end.endedTick) || !IsString(budget, "clock", "GetTickCount64") ||
        !Flag(budget, "checkedAtHeldEvent", held) || !held ||
        !Fields(claims, {"executionCompleted", "osMappingInstanceContinuous", "wholeImageVersion"}) ||
        !IsNull(claims, "executionCompleted") || !IsNull(claims, "osMappingInstanceContinuous") || !IsNull(claims, "wholeImageVersion")) return false;
    if (!event.find("threadCreationFileTime")->isNull() &&
        (!GetNumber(event, "threadCreationFileTime", threadCreation) || threadCreation < creation)) return false;
    const auto* sources = doc.find("sources")->asArray();
    const auto* pages = doc.find("pages")->asArray();
    if (!sources || !pages) return false;
    for (const auto& value : *sources) {
        n::NativeImageExecutionEnd::Source source;
        if (!Fields(value, {"writeSequence", "completedEvent", "address", "bytes", "allocationBase", "mappingGeneration", "contentVersion"}) ||
            !GetNumber(value, "writeSequence", source.sequence) || !GetNumber(value, "completedEvent", source.completedEvent) ||
            !GetNumber(value, "address", source.range.base) || !GetNumber(value, "bytes", source.range.bytes) ||
            !GetNumber(value, "allocationBase", source.allocationBase) || !GetNumber(value, "mappingGeneration", source.mappingGeneration) ||
            !GetNumber(value, "contentVersion", source.contentVersion)) return false;
        end.sources.push_back(source);
    }
    for (const auto& value : *pages) {
        n::NativeImageExecutionEnd::Page page;
        if (!Fields(value, {"address", "allocationBase", "mappingGeneration", "beforeProtection", "removeWriteProtection"}) ||
            !GetNumber(value, "address", page.address) || !GetNumber(value, "allocationBase", page.allocationBase) ||
            !GetNumber(value, "mappingGeneration", page.mappingGeneration) || !Small(value, "beforeProtection", page.beforeProtection) ||
            !Small(value, "removeWriteProtection", page.removeWriteProtection)) return false;
        end.pages.push_back(page);
    }
    if (!n::ValidNativeImageExecutionEnd(end) || (end.endedByProcessExit && code != EXIT_PROCESS_DEBUG_EVENT)) return false;
    output = std::move(end); return true;
}
} // namespace Ksword::BehaviorAnalysis
