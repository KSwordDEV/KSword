#include "NativeImageLoadDocument.h"
#include "../Control/NativeExecutionEvidence.h"
#include "NativeImageWriteProtectionDocument.h"
#include "NativeImageStoreDocument.h"

#include <initializer_list>
#include <limits>
#include <algorithm>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using V = Evidence::JsonValue;
bool Shape(const V& value, std::initializer_list<std::string_view> fields)
{
    const auto* object = value.asObject();
    if (!object || object->size() != fields.size()) return false;
    for (const auto key : fields) if (!value.find(key)) return false;
    return true;
}
bool Number(const V* value, std::uint64_t& result) { return value && value->tryGetU64(result); }
template<class T> bool Small(const V* value, T& result)
{
    std::uint64_t raw = 0;
    if (!value || value->type() != Evidence::JsonType::UInt || !value->tryGetU64(raw) || raw > (std::numeric_limits<T>::max)()) return false;
    result = static_cast<T>(raw); return true;
}
bool Text(const V* value, std::string& result) { return value && value->tryGetString(result) && !result.empty(); }
V U64(std::uint64_t value) { return V::makeU64Text(value, Evidence::U64Format::Decimal); }
template<class T> V Optional(const std::optional<T>& value)
{
    if (!value) return V::makeNull();
    if constexpr (sizeof(T) > 4) return U64(*value);
    else return V::makeUInt(*value);
}
V Key(const std::optional<n::NativeEventKey>& value)
{
    return value ? V::makeObject({{"backendInstanceId", V::makeString(value->backendInstanceId)}, {"serial", U64(value->serial)}}) : V::makeNull();
}
bool ReadKey(const V* value, std::optional<n::NativeEventKey>& key)
{
    if (!value) return false;
    if (value->isNull()) return true;
    n::NativeEventKey draft;
    if (!Shape(*value, {"backendInstanceId", "serial"}) || !Text(value->find("backendInstanceId"), draft.backendInstanceId) ||
        !Number(value->find("serial"), draft.serial) || !draft.serial) return false;
    key = std::move(draft); return true;
}
V Observation(const n::NativeImageLoadObservation& value)
{
    Evidence::JsonObject fields{{"event", Key(value.source.event)}, {"kind", V::makeUInt(static_cast<unsigned>(value.kind))},
        {"debugEventCode", V::makeUInt(value.debugEventCode)}, {"tid", V::makeUInt(value.tid)}, {"imageBase", Optional(value.imageBase)},
        {"filePresence", V::makeUInt(static_cast<unsigned>(value.file))}, {"debugInfoFileOffset", Optional(value.debugInfoFileOffset)},
        {"debugInfoBytes", Optional(value.debugInfoBytes)}, {"exitCode", Optional(value.exitCode)}};
    if (value.fileDeclaredSizeOfImage)
        fields.emplace_back("fileDeclaredSizeOfImage", V::makeUInt(*value.fileDeclaredSizeOfImage));
    return V::makeObject(std::move(fields));
}
V Relation(const n::NativeImageLoadWriteRelation& relation)
{
    const auto& record = relation.loadObservationAtAllocation;
    return V::makeObject({{"loadSourceObserved", V::makeBool(relation.loadSource == n::NativeImageLoadKnowledge::Observed)},
        {"loadEvent", record ? Key(record->load.source.event) : V::makeNull()},
        {"observedLoadBase", record ? Optional(record->load.imageBase) : V::makeNull()},
        {"writeEvent", Key(relation.writeEvent)},
        {"completedWriteAddress", relation.completedWriteRange ? U64(relation.completedWriteRange->base) : V::makeNull()},
        {"completedWriteBytes", relation.completedWriteRange ? U64(relation.completedWriteRange->bytes) : V::makeNull()},
        {"gap", V::makeUInt(static_cast<unsigned>(relation.gap))}, {"currentMappingBinding", V::makeString("unknown")},
        {"fullLifetimeContinuity", V::makeString("unknown")}, {"contentVersion", V::makeNull()}});
}
bool Same(const V& a, const V& b)
{
    if (a.type() != b.type()) return false;
    if (const auto* object = a.asObject()) {
        if (!b.asObject() || b.asObject()->size() != object->size()) return false;
        for (const auto& [key, value] : *object) {
            const auto* other = b.find(key);
            if (!other || !Same(value, *other)) return false;
        }
        return true;
    }
    if (const auto* array = a.asArray()) {
        const auto* other = b.asArray();
        if (!other || array->size() != other->size()) return false;
        for (std::size_t i = 0; i < array->size(); ++i) if (!Same((*array)[i], (*other)[i])) return false;
        return true;
    }
    // 类型已核对；按原标量值比较，避免为每个日志/页字段各生成两份JSON。
    // 字符串不经整数转换，保留"01"/"1"、null/0及原文本的区别。
    switch (a.type()) {
    case Evidence::JsonType::Null: return true;
    case Evidence::JsonType::Bool: {
        bool left = false, right = false;
        return a.tryGetBool(left) && b.tryGetBool(right) && left == right;
    }
    case Evidence::JsonType::UInt: {
        std::uint64_t left = 0, right = 0;
        return a.tryGetU64(left) && b.tryGetU64(right) && left == right;
    }
    case Evidence::JsonType::Int: {
        std::int64_t left = 0, right = 0;
        return a.tryGetI64(left) && b.tryGetI64(right) && left == right;
    }
    case Evidence::JsonType::String:
    case Evidence::JsonType::Decimal: return a.textView() == b.textView();
    default: return false;
    }
}
template<class T> bool ReadOptional(const V* value, std::optional<T>& result)
{
    if (!value) return false;
    if (value->isNull()) return true;
    T raw = 0;
    if constexpr (sizeof(T) > 4) { if (!Number(value, raw)) return false; }
    else { if (!Small(value, raw)) return false; }
    result = raw; return true;
}
bool ReadObservation(const V& document, const n::NativeMappingOwnerLocalIdentity& identity, n::NativeImageLoadObservation& out)
{
    unsigned kind = 0, file = 0;
    std::optional<n::NativeEventKey> key;
    const auto* size = document.find("fileDeclaredSizeOfImage");
    if (!document.asObject() || document.asObject()->size() != (size ? 10u : 9u) ||
        !ReadKey(document.find("event"), key) || !key ||
        !Small(document.find("kind"), kind) || kind > static_cast<unsigned>(n::NativeImageLoadKind::ProcessExit) ||
        !Small(document.find("filePresence"), file) || file > static_cast<unsigned>(n::NativeImageLoadFile::PresentInOriginalEvent) ||
        !Small(document.find("debugEventCode"), out.debugEventCode) || !Small(document.find("tid"), out.tid) ||
        !ReadOptional(document.find("imageBase"), out.imageBase) ||
        !ReadOptional(document.find("debugInfoFileOffset"), out.debugInfoFileOffset) ||
        !ReadOptional(document.find("debugInfoBytes"), out.debugInfoBytes) || !ReadOptional(document.find("exitCode"), out.exitCode)) return false;
    if (size) {
        std::uint32_t bytes = 0;
        if (!Small(size, bytes)) return false;
        out.fileDeclaredSizeOfImage = bytes;
    }
    out.kind = static_cast<n::NativeImageLoadKind>(kind); out.file = static_cast<n::NativeImageLoadFile>(file);
    out.source = {identity, n::NativeMappingOwnerLocalTrust::Verified, *key}; // 仅基础严格source核验后的内部重放。
    return true;
}
V Span(const std::optional<n::NativeMappingSpan>& value)
{
    return value ? V::makeObject({{"base", U64(value->base)}, {"bytes", U64(value->bytes)}}) : V::makeNull();
}
bool ReadSpan(const V* document, std::optional<n::NativeMappingSpan>& value)
{
    if (!document) return false;
    if (document->isNull()) return true;
    n::NativeMappingSpan span;
    if (!Shape(*document, {"base", "bytes"}) || !Number(document->find("base"), span.base) ||
        !Number(document->find("bytes"), span.bytes)) return false;
    value = span;
    return true;
}
bool ReadMappingInvalidation(const V& document, n::NativeMappingInvalidationObservation& value)
{
    unsigned source = 0;
    std::optional<n::NativeEventKey> anchor;
    if (!Shape(document, {"sequence", "source", "anchor", "queriedRegion", "registeredRange", "querySequence",
        "queryReturnedBytes", "memoryState", "beginQpc", "endQpc", "actorPid", "actorCreation", "actorSession", "packet",
        "qualificationRevoked", "conflict"}) || !Number(document.find("sequence"), value.sequence) ||
        !Small(document.find("source"), source) || source > static_cast<unsigned>(n::NativeMappingInvalidationSource::HeldMemFreeQuery) ||
        !ReadKey(document.find("anchor"), anchor) || !anchor || !ReadSpan(document.find("queriedRegion"), value.queriedRegion) ||
        !ReadSpan(document.find("registeredRange"), value.registeredRange) ||
        !Number(document.find("querySequence"), value.querySequence) || !Number(document.find("queryReturnedBytes"), value.queryReturnedBytes) ||
        !Small(document.find("memoryState"), value.memoryState) || !ReadOptional(document.find("beginQpc"), value.beginQpc) ||
        !ReadOptional(document.find("endQpc"), value.endQpc) || !Small(document.find("actorPid"), value.actorPid) ||
        !Number(document.find("actorCreation"), value.actorCreation) || !Number(document.find("actorSession"), value.actorSession) ||
        !document.find("qualificationRevoked")->tryGetBool(value.qualificationRevoked) ||
        !document.find("conflict")->tryGetBool(value.conflict)) return false;
    value.source = static_cast<n::NativeMappingInvalidationSource>(source);
    value.anchor = *anchor;
    const auto* packet = document.find("packet");
    if (!packet->isNull()) {
        const auto* bytes = packet->asArray();
        if (!bytes || bytes->size() != sizeof(ks::winapi_monitor::ApiMonitorEventPacket)) return false;
        value.packet.emplace();
        auto* raw = reinterpret_cast<std::uint8_t*>(&*value.packet);
        for (std::size_t index = 0; index < bytes->size(); ++index) if (!Small(&(*bytes)[index], raw[index])) return false;
    }
    return true; // 原typed校验及owner/event归属由原ledger.ObserveMappingInvalidation统一执行。
}
bool Replay(const V& document, const n::NativeMappingOwnerLocalIdentity& identity,
    std::shared_ptr<const n::NativeImageLoadEvidence>& result)
{
    if (document.isNull()) return true;
    const auto* object = document.asObject();
    if (!object) return false;
    auto legacyFields = *object;
    const auto* mapping = document.find("mappingInvalidations");
    if (mapping && std::erase_if(legacyFields, [](const auto& field) { return field.first == "mappingInvalidations"; }) != 1) return false;
    const auto* restoration = document.find("imageWriteRestoration");
    if (restoration && std::erase_if(legacyFields, [](const auto& field) { return field.first == "imageWriteRestoration"; }) != 1) return false;
    if (!Shape(V::makeObject(std::move(legacyFields)), {"revision", "sampleId", "sessionId", "epoch", "backendInstanceId", "pid", "creationFileTime",
        "observedThrough", "closed", "journal", "loads", "currentMappingBinding", "fullLifetimeContinuity", "contentVersion"})) return false;
    unsigned revision = 0;
    if (!Small(document.find("revision"), revision) || revision != 1) return false;
    auto ledger = std::make_shared<n::NativeImageLoadEvidence>(identity);
    const auto* entries = document.find("journal")->asArray();
    if (!entries) return false;
    for (const auto& entry : *entries) {
        unsigned kind = 0, gap = 0;
        std::uint64_t first = 0;
        std::optional<n::NativeEventKey> at;
        if (!Shape(entry, {"kind", "firstSerial", "observation", "gap", "at"}) || !Small(entry.find("kind"), kind) ||
            kind > static_cast<unsigned>(n::NativeImageLoadJournalKind::Close) || !Number(entry.find("firstSerial"), first) ||
            !Small(entry.find("gap"), gap) || gap > static_cast<unsigned>(n::NativeImageLoadGap::ObservationInterrupted) ||
            !ReadKey(entry.find("at"), at) || (at && (at->backendInstanceId != identity.owner.backendInstanceId))) return false;
        if (kind == static_cast<unsigned>(n::NativeImageLoadJournalKind::Events)) {
            n::NativeImageLoadObservation value;
            if (gap || at || !ReadObservation(*entry.find("observation"), identity, value) || !first || first > value.source.event.serial)
                return false;
            n::NativeImageLoadApply applied;
            if (first == value.source.event.serial) applied = ledger->Observe(value);
            else applied = ledger->ObserveOtherRun(value, first);
            if (applied.gap == n::NativeImageLoadGap::ResourceFailure || applied.gap == n::NativeImageLoadGap::InvalidEvent ||
                applied.gap == n::NativeImageLoadGap::InvalidBase || applied.gap == n::NativeImageLoadGap::UnverifiedSource ||
                applied.gap == n::NativeImageLoadGap::IdentityMismatch || applied.gap == n::NativeImageLoadGap::ObserverClosed) return false;
        } else {
            if (first || !entry.find("observation")->isNull()) return false;
            if (kind == static_cast<unsigned>(n::NativeImageLoadJournalKind::Invalidate)) {
                if (!gap) return false;
                ledger->Invalidate(static_cast<n::NativeImageLoadGap>(gap), at);
            } else {
                if (gap || at || ledger->Closed()) return false;
                ledger->Close();
            }
        }
    }
    if (mapping) {
        const auto* facts = mapping->asArray();
        if (!facts || facts->empty()) return false;
        for (const auto& fact : *facts) {
            n::NativeMappingInvalidationObservation value;
            if (!ReadMappingInvalidation(fact, value) || !ledger->ObserveMappingInvalidation(std::move(value))) return false;
        }
    }
    if (restoration) {
        std::optional<n::NativeImageWriteRestoration> value;
        if (!ReadNativeImageWriteRestorationDocument(restoration, value)) return false;
        ledger->SetImageWriteRestoration(std::move(value));
    }
    auto comparable = document;
    if (restoration && restoration->isNull()) {
        auto fields = *document.asObject();
        std::erase_if(fields, [](const auto& field) { return field.first == "imageWriteRestoration"; });
        comparable = V::makeObject(std::move(fields)); // 显式null与旧缺失都保持未知，不补造恢复事实。
    }
    if (!Same(comparable, NativeImageLoadDocument(ledger))) return false;
    result = std::move(ledger); return true;
}
bool ReadBytes(const V* value, std::vector<std::uint8_t>& bytes)
{
    const auto* array = value ? value->asArray() : nullptr;
    if (!array) return false;
    for (const auto& item : *array) {
        std::uint8_t byte = 0; if (!Small(&item, byte)) return false; bytes.push_back(byte);
    }
    return true;
}
} // namespace

V NativeMappingInvalidationDocument(const n::NativeMappingInvalidationObservation& value)
{
    V packet;
    if (value.packet) {
        Evidence::JsonArray bytes;
        const auto* raw = reinterpret_cast<const std::uint8_t*>(&*value.packet);
        for (std::size_t index = 0; index < sizeof(*value.packet); ++index) bytes.push_back(V::makeUInt(raw[index]));
        packet = V::makeArray(std::move(bytes));
    }
    return V::makeObject({{"sequence", U64(value.sequence)}, {"source", V::makeUInt(static_cast<unsigned>(value.source))},
        {"anchor", Key(value.anchor)}, {"queriedRegion", Span(value.queriedRegion)}, {"registeredRange", Span(value.registeredRange)},
        {"querySequence", U64(value.querySequence)}, {"queryReturnedBytes", U64(value.queryReturnedBytes)},
        {"memoryState", V::makeUInt(value.memoryState)}, {"beginQpc", Optional(value.beginQpc)}, {"endQpc", Optional(value.endQpc)},
        {"actorPid", V::makeUInt(value.actorPid)}, {"actorCreation", U64(value.actorCreation)}, {"actorSession", U64(value.actorSession)},
        {"packet", std::move(packet)}, {"qualificationRevoked", V::makeBool(value.qualificationRevoked)}, {"conflict", V::makeBool(value.conflict)}});
}

V NativeImageLoadDocument(const std::shared_ptr<const n::NativeImageLoadEvidence>& source)
{
    if (!source || !source->JournalComplete()) return V::makeNull(); // 来源丢保存不能发布重放不完整的positive。
    const auto& identity = source->Identity();
    Evidence::JsonArray journal, loads;
    for (const auto& entry : source->Journal())
        journal.push_back(V::makeObject({{"kind", V::makeUInt(static_cast<unsigned>(entry.kind))}, {"firstSerial", U64(entry.firstSerial)},
            {"observation", entry.observation ? Observation(*entry.observation) : V::makeNull()},
            {"gap", V::makeUInt(static_cast<unsigned>(entry.gap))}, {"at", Key(entry.at)}}));
    for (const auto& record : source->Loads())
        loads.push_back(V::makeObject({{"load", Observation(record.load)}, {"state", V::makeUInt(static_cast<unsigned>(record.state))},
            {"endedBy", Key(record.endedBy)}, {"endGap", V::makeUInt(static_cast<unsigned>(record.endGap))}}));
    Evidence::JsonObject fields{{"revision", V::makeUInt(1)}, {"sampleId", V::makeString(identity.owner.sampleId)},
        {"sessionId", V::makeString(identity.owner.sessionId)}, {"epoch", V::makeString(identity.owner.epoch)},
        {"backendInstanceId", V::makeString(identity.owner.backendInstanceId)}, {"pid", V::makeUInt(identity.pid)},
        {"creationFileTime", U64(identity.creationFileTime)}, {"observedThrough", Key(source->ObservedThrough())},
        {"closed", V::makeBool(source->Closed())}, {"journal", V::makeArray(std::move(journal))}, {"loads", V::makeArray(std::move(loads))},
        {"currentMappingBinding", V::makeString("unknown")}, {"fullLifetimeContinuity", V::makeString("unknown")}, {"contentVersion", V::makeNull()}};
    if (!source->MappingInvalidations().empty()) {
        Evidence::JsonArray facts;
        for (const auto& value : source->MappingInvalidations()) facts.push_back(NativeMappingInvalidationDocument(value));
        fields.emplace_back("mappingInvalidations", V::makeArray(std::move(facts)));
    }
    if (source->ImageWriteRestoration())
        fields.emplace_back("imageWriteRestoration", NativeImageWriteRestorationDocument(source->ImageWriteRestoration()));
    return V::makeObject(std::move(fields));
}

V NativeImageLoadWriteRelationDocument(const n::OwnerIdentity& owner, const n::NativeImageWriteEvidence& write)
{
    if (!write.imageLoads || !write.imageLoads->JournalComplete()) return V::makeNull();
    return Relation(n::RelateNativeImageLoadToWrite(*write.imageLoads, owner, write));
}

V NativeImageLoadJournalDocument(std::string_view projectId,
    const std::shared_ptr<const n::NativeImageLoadEvidence>& source)
{
    if (!source || !source->Closed()) return V::makeNull();
    const auto& id = source->Identity();
    auto document = V::makeObject({{"kind", V::makeString("native-image-load-journal-v1")},
        {"projectId", V::makeString(std::string(projectId))}, {"sampleId", V::makeString(id.owner.sampleId)},
        {"sessionId", V::makeString(id.owner.sessionId)}, {"epoch", V::makeString(id.owner.epoch)},
        {"source", V::makeString("native-debug-owner")}, {"historical", V::makeBool(true)},
        {"observation", V::makeString("image-load-observer-retired")},
        {"target", V::makeObject({{"pid", V::makeUInt(id.pid)}, {"creationFileTime", U64(id.creationFileTime)}})},
        {"backendInstanceId", V::makeString(id.owner.backendInstanceId)}, {"event", Key(source->ObservedThrough())},
        {"observerClosed", V::makeBool(true)}, {"journalComplete", V::makeBool(source->JournalComplete())},
        {"imageLoads", NativeImageLoadDocument(source)}});
    if (source->ImageWriteRestoration()) {
        auto fields = *document.asObject();
        fields.emplace_back("imageWriteRestoration", NativeImageWriteRestorationDocument(source->ImageWriteRestoration()));
        return V::makeObject(std::move(fields)); // JournalComplete=false时也保原恢复回执。
    }
    return document;
}

bool ValidateNativeImageLoadJournalDocument(const V& document, std::string_view projectId, std::string_view sampleId,
    std::shared_ptr<const n::NativeImageLoadEvidence>* output)
{
    if (output) output->reset();
    if (!document.asObject()) return false;
    auto legacy = *document.asObject();
    const auto* restoration = document.find("imageWriteRestoration");
    std::optional<n::NativeImageWriteRestoration> restored;
    if (restoration) {
        if (!ReadNativeImageWriteRestorationDocument(restoration, restored)) return false;
        if (std::erase_if(legacy, [](const auto& field) { return field.first == "imageWriteRestoration"; }) != 1) return false;
    }
    if (!Shape(V::makeObject(std::move(legacy)), {"kind", "projectId", "sampleId", "sessionId", "epoch", "source", "historical", "observation",
        "target", "backendInstanceId", "event", "observerClosed", "journalComplete", "imageLoads"})) return false;
    const auto equal = [&](std::string_view key, std::string_view expected) {
        std::string value; return Text(document.find(key), value) && value == expected;
    };
    bool historical = false, closed = false, complete = false;
    if (!equal("kind", "native-image-load-journal-v1") || !equal("projectId", projectId) || !equal("sampleId", sampleId) ||
        !equal("source", "native-debug-owner") || !equal("observation", "image-load-observer-retired") ||
        !document.find("historical")->tryGetBool(historical) || !historical ||
        !document.find("observerClosed")->tryGetBool(closed) || !closed ||
        !document.find("journalComplete")->tryGetBool(complete)) return false;
    n::NativeMappingOwnerLocalIdentity identity;
    const auto& target = *document.find("target");
    std::optional<n::NativeEventKey> through;
    if (!Text(document.find("sampleId"), identity.owner.sampleId) ||
        !Text(document.find("sessionId"), identity.owner.sessionId) || !Text(document.find("epoch"), identity.owner.epoch) ||
        !Text(document.find("backendInstanceId"), identity.owner.backendInstanceId) ||
        !Shape(target, {"pid", "creationFileTime"}) || !Small(target.find("pid"), identity.pid) || !identity.pid ||
        !Number(target.find("creationFileTime"), identity.creationFileTime) || !identity.creationFileTime ||
        !ReadKey(document.find("event"), through) ||
        (through && through->backendInstanceId != identity.owner.backendInstanceId)) return false;
    const auto& loads = *document.find("imageLoads");
    // 顶层恢复回执已独立严格读取；原日志缺失时不构造可重放loader，正文仍保留恢复事实。
    if (!complete) return loads.isNull();
    if (loads.isNull()) return false;
    std::shared_ptr<const n::NativeImageLoadEvidence> replayed;
    if (!Replay(loads, identity, replayed) || !replayed || !replayed->Closed() || replayed->ObservedThrough() != through) return false;
    if (restored ? !Same(*restoration, NativeImageWriteRestorationDocument(replayed->ImageWriteRestoration())) :
        replayed->ImageWriteRestoration().has_value()) return false;
    if (output) *output = std::move(replayed);
    return true;
}

bool ValidateNativeImageLoadExtension(const V& document, bool imageWrite,
    std::shared_ptr<const n::NativeImageLoadEvidence>* output)
{
    if (output) output->reset();
    if (imageWrite) {
        // 写扩展在此统一核一次；缺失/不完整loader不能跳过原存储证据校验。
        // 调用方仍核对完整文档、原保护回执和写跨度；本端不授控制资格。
        const auto* write = document.find("imageWrite");
        const auto* binding = document.find("binding");
        const auto* target = document.find("target");
        const auto* event = document.find("event");
        std::uint64_t allocation = 0, serial = 0;
        std::uint32_t pid = 0;
        if (!write || !binding || !target || !event ||
            !Number(binding->find("allocationBase"), allocation) || !Small(target->find("pid"), pid) ||
            !Number(event->find("serial"), serial) ||
            !ValidateNativeImageStoreExtension(*write, allocation, serial, pid)) return false;
    }
    const auto* source = document.find("imageLoads");
    const auto* relation = document.find("imageLoadRelation");
    if (!source) return !relation; // 旧档无本字段不补写。
    if (imageWrite != (relation != nullptr)) return false;
    const auto* target = document.find("target");
    const auto* event = document.find("event");
    if (!target || !event) return false;
    n::NativeMappingOwnerLocalIdentity identity;
    if (!Text(document.find("sampleId"), identity.owner.sampleId) || !Text(document.find("sessionId"), identity.owner.sessionId) ||
        !Text(document.find("epoch"), identity.owner.epoch) || !Text(event->find("backendInstanceId"), identity.owner.backendInstanceId) ||
        !Small(target->find("pid"), identity.pid) || !Number(target->find("creationFileTime"), identity.creationFileTime)) return false;
    std::uint64_t serial = 0;
    if (!Number(event->find("serial"), serial) || !serial) return false;
    std::shared_ptr<const n::NativeImageLoadEvidence> replayed;
    if (!Replay(*source, identity, replayed)) return false;
    if (replayed && replayed->ObservedThrough() != n::NativeEventKey{identity.owner.backendInstanceId, serial}) return false;
    if (!imageWrite) {
        if (output) *output = std::move(replayed);
        return true;
    }
    if (!replayed) return relation->isNull();
    const auto* write = document.find("imageWrite");
    const auto* binding = document.find("binding");
    const auto* thread = document.find("thread");
    if (!write || !binding || !thread) return false;
    n::NativeImageWriteEvidence observed;
    observed.pid = identity.pid; observed.processCreationFileTime = identity.creationFileTime;
    observed.event = {identity.owner.backendInstanceId, serial}; observed.imageLoads = replayed;
    observed.binding.imageWritePages = true; observed.binding.memoryType = MEM_IMAGE;
    if (!Text(thread->find("processInstanceId"), observed.thread.identity.processInstanceId) ||
        !Small(thread->find("tid"), observed.thread.tid) || !Number(thread->find("creationFileTime"), observed.thread.creationTime) ||
        !Number(binding->find("allocationBase"), observed.binding.allocationBase) || !Number(binding->find("address"), observed.binding.address) ||
        !Number(binding->find("rangeBytes"), observed.binding.rangeBytes) || !Number(write->find("sequence"), observed.write.sequence) ||
        !Number(write->find("instructionAddress"), observed.write.instructionAddress) || !Number(write->find("faultAddress"), observed.write.faultAddress) ||
        !Small(write->find("tid"), observed.write.tid) || !Number(write->find("threadCreationFileTime"), observed.write.threadCreation) ||
        !Small(write->find("decodeError"), observed.write.decodeError) ||
        !write->find("completed") || !write->find("completed")->tryGetBool(observed.write.completed) ||
        !write->find("advanceSupported") || !write->find("advanceSupported")->tryGetBool(observed.write.advanceSupported)) return false;
    if (observed.write.advanceSupported && (!Number(write->find("writeAddress"), observed.write.writeAddress) ||
        !ReadBytes(write->find("before"), observed.write.before) ||
        (observed.write.completed && !ReadBytes(write->find("after"), observed.write.after)))) return false;
    if (!observed.write.advanceSupported) {
        for (const auto key : {"writeAddress", "writeBytes", "before", "after"}) {
            const auto* value = write->find(key);
            if (!value || !value->isNull()) return false;
        }
        const auto* protection = write->find("protection");
        const auto* layout = write->find("layout");
        if (observed.write.completed || !observed.write.decodeError || (protection && !protection->isNull()) ||
            (layout && !layout->isNull())) return false;
    }
    if (!Same(*relation, NativeImageLoadWriteRelationDocument(identity.owner, observed))) return false;
    if (output) *output = std::move(replayed);
    return true;
}
} // namespace Ksword::BehaviorAnalysis
