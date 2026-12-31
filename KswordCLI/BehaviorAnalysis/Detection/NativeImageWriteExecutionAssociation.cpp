#include "NativeImageWriteExecutionAssociation.h"
#include "NativeImageEntryByteComparison.h"
#include "../Project/ProjectNativeExecution.h"
#include "../Project/NativeImageLoadDocument.h"
#include "../Project/ProjectStorage.h"
#include "../../../shared/evidence/ApiMemoryLifecycleFields.h"

#include <algorithm>
#include <exception>
#include <limits>
#include <map>
#include <stdexcept>
#include <tuple>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using V = Evidence::JsonValue;
using Gap = NativeImageAssociationGap;

V Text(const std::string& value) { return V::makeString(value); }
V Number(std::uint64_t value) { return V::makeU64Text(value, Evidence::U64Format::Decimal); }
bool String(const V& value, std::string_view key, std::string& out) {
    const auto* field = value.find(key);
    return field && field->tryGetString(out) && !out.empty();
}
bool Number(const V& value, std::string_view key, std::uint64_t& out) {
    const auto* field = value.find(key);
    return field && field->tryGetU64(out);
}
bool Positive(const V& value, std::string_view key, std::uint64_t& out) {
    return Number(value, key, out) && out;
}
bool True(const V& value, std::string_view key) {
    bool out = false;
    const auto* field = value.find(key);
    return field && field->tryGetBool(out) && out;
}
bool Shape(const V& value, std::initializer_list<std::string_view> keys) {
    const auto* fields = value.asObject();
    if (!fields || fields->size() != keys.size()) return false;
    for (const auto key : keys) if (!value.find(key)) return false;
    return true;
}
bool Address(std::uint64_t address) { return address && address < 0x0000800000000000ULL; }
bool Range(std::uint64_t address, std::size_t bytes) {
    return Address(address) && bytes && bytes <= 0x0000800000000000ULL - address;
}
V Event(const n::NativeEventKey& event) {
    return V::makeObject({{"backendInstanceId", Text(event.backendInstanceId)}, {"serial", Number(event.serial)}});
}
bool Event(const V* value, n::NativeEventKey& event) {
    return value && Shape(*value, {"backendInstanceId", "serial"}) &&
        String(*value, "backendInstanceId", event.backendInstanceId) && Positive(*value, "serial", event.serial);
}
V Owner(const n::OwnerIdentity& owner) {
    return V::makeObject({{"sampleId", Text(owner.sampleId)}, {"sessionId", Text(owner.sessionId)},
        {"epoch", Text(owner.epoch)}, {"backendInstanceId", Text(owner.backendInstanceId)}});
}
bool Owner(const V* value, n::OwnerIdentity& owner) {
    return value && Shape(*value, {"sampleId", "sessionId", "epoch", "backendInstanceId"}) &&
        String(*value, "sampleId", owner.sampleId) && String(*value, "sessionId", owner.sessionId) &&
        String(*value, "epoch", owner.epoch) && String(*value, "backendInstanceId", owner.backendInstanceId);
}
bool Small(const V& value, std::string_view key, std::uint32_t& out) {
    std::uint64_t raw = 0;
    const auto* field = value.find(key);
    if (!field || field->type() != Evidence::JsonType::UInt || !field->tryGetU64(raw) ||
        !raw || raw > (std::numeric_limits<std::uint32_t>::max)()) return false;
    out = static_cast<std::uint32_t>(raw);
    return true;
}
V Stop(const n::ReleaseRequest& stop) {
    return V::makeObject({{"owner", Owner(stop.owner)}, {"event", Event(stop.event)},
        {"groupId", Text(stop.groupId)}, {"stopId", Text(stop.stopId)}, {"requestId", Text(stop.requestId)},
        {"expectedStateRevision", Number(stop.expectedStateRevision)}});
}
bool Stop(const V* value, n::ReleaseRequest& stop) {
    return value && Shape(*value, {"owner", "event", "groupId", "stopId", "requestId", "expectedStateRevision"}) &&
        Owner(value->find("owner"), stop.owner) && Event(value->find("event"), stop.event) &&
        String(*value, "groupId", stop.groupId) && String(*value, "stopId", stop.stopId) &&
        String(*value, "requestId", stop.requestId) && Positive(*value, "expectedStateRevision", stop.expectedStateRevision) &&
        stop.event.backendInstanceId == stop.owner.backendInstanceId;
}
bool Bytes(const V* value, std::vector<std::uint8_t>& out) {
    const auto* list = value ? value->asArray() : nullptr;
    if (!list) return false;
    for (const auto& item : *list) {
        std::uint64_t byte = 0;
        if (item.type() != Evidence::JsonType::UInt || !item.tryGetU64(byte) || byte > 255) return false;
        out.push_back(static_cast<std::uint8_t>(byte));
    }
    return true;
}
V Bytes(const std::vector<std::uint8_t>& bytes) {
    Evidence::JsonArray result;
    for (const auto byte : bytes) result.push_back(V::makeUInt(byte));
    return V::makeArray(std::move(result));
}
struct Identity {
    n::OwnerIdentity owner;
    n::NativeEventKey event;
    std::uint32_t pid = 0, tid = 0;
    std::uint64_t creation = 0, threadCreation = 0, revision = 0;
    std::string process, thread, group, stop;
};
bool IdentityOf(const V& doc, Identity& id) {
    const auto* target = doc.find("target");
    const auto* thread = doc.find("thread");
    std::string threadProcess;
    if (!String(doc, "sampleId", id.owner.sampleId) || !String(doc, "sessionId", id.owner.sessionId) ||
        !String(doc, "epoch", id.owner.epoch) || !Event(doc.find("event"), id.event) || !target || !thread ||
        !Small(*target, "pid", id.pid) || !Positive(*target, "creationFileTime", id.creation) ||
        !String(*target, "processInstanceId", id.process) || !Small(*thread, "tid", id.tid) ||
        !Positive(*thread, "creationFileTime", id.threadCreation) || !String(*thread, "threadId", id.thread) ||
        !String(*thread, "processInstanceId", threadProcess) || threadProcess != id.process ||
        id.threadCreation < id.creation || !String(doc, "groupId", id.group) || !String(doc, "stopId", id.stop) ||
        !Positive(doc, "stateRevision", id.revision)) return false;
    id.owner.backendInstanceId = id.event.backendInstanceId;
    return true;
}
NativeImageAssociationArchive Archive(const ArchivedNativeExecution& value, std::uint64_t ordinal) {
    return {ordinal, value.end.lastSequence, value.recordOffset, value.blockOrdinal,
        value.end.byteOffset, value.end.blockOrdinal, value.sha256};
}
bool ValidArchive(const NativeImageAssociationArchive& value) {
    return value.ordinal && value.sequence && value.recordOffset < value.endByteOffset &&
        value.blockOrdinal && value.blockOrdinal <= value.endBlockOrdinal && value.sha256.size() == 64 &&
        std::all_of(value.sha256.begin(), value.sha256.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        });
}
V Archive(const NativeImageAssociationArchive& value) {
    return V::makeObject({{"ordinal", Number(value.ordinal)}, {"sequence", Number(value.sequence)},
        {"recordOffset", Number(value.recordOffset)}, {"blockOrdinal", Number(value.blockOrdinal)},
        {"endByteOffset", Number(value.endByteOffset)}, {"endBlockOrdinal", Number(value.endBlockOrdinal)},
        {"sha256", Text(value.sha256)}});
}
void GapOnce(NativeImageWriteExecutionAssociation& result, Gap gap) {
    if (std::find(result.gaps.begin(), result.gaps.end(), gap) == result.gaps.end()) result.gaps.push_back(gap);
}
void SetIdentity(NativeImageWriteExecutionAssociation& result, const Identity& id) {
    result.owner = id.owner;
    result.pid = id.pid;
    result.processCreation = id.creation;
    result.processInstanceId = id.process;
}
using WriteKey = std::tuple<std::string, std::string, std::string, std::string, std::uint64_t, std::uint64_t>;
WriteKey Key(const n::OwnerIdentity& owner, std::uint64_t sequence, const n::NativeEventKey& event) {
    return {owner.sampleId, owner.sessionId, owner.epoch, owner.backendInstanceId, sequence, event.serial};
}
struct SavedWrite {
    Identity identity;
    NativeImageWriteExecutionAssociation value;
    std::string bindingRequestId;
    bool conflicting = false;
};
struct ScopedInvalidation {
    n::NativeMappingOwnerLocalIdentity identity;
    NativeImageSourceInvalidation value;
};
bool SameInvalidation(const ScopedInvalidation& left, const ScopedInvalidation& right) {
    return left.identity == right.identity && left.value.event == right.value.event &&
        left.value.kind == right.value.kind && left.value.imageBase == right.value.imageBase &&
        left.value.mapping.has_value() == right.value.mapping.has_value() &&
        (!left.value.mapping || left.value.mapping->sequence == right.value.mapping->sequence);
}
bool MappingTouches(const NativeImageWriteExecutionAssociation& result, const n::NativeMappingInvalidationObservation& fact) {
    if (!fact.registeredRange) return false;
    const auto& range = *fact.registeredRange;
    const bool write = result.writeAddress < range.base + range.bytes && range.base < result.writeAddress + result.after.size();
    const bool entry = result.entryAddress && *result.entryAddress >= range.base && *result.entryAddress - range.base < range.bytes;
    return write || entry; // 不把某页FREE扩大到整个allocation或其它页面。
}
void ApplyInvalidation(NativeImageWriteExecutionAssociation& result, const ScopedInvalidation& fact) {
    if (!result.writeCompleted || !result.writeEvent || fact.identity.owner != result.owner ||
        fact.identity.pid != result.pid || fact.identity.creationFileTime != result.processCreation ||
        fact.value.event.backendInstanceId != result.writeEvent->backendInstanceId ||
        (fact.value.kind != n::NativeImageLoadKind::ProcessExit && fact.value.event.serial <= result.writeEvent->serial) ||
        (fact.value.mapping ? !MappingTouches(result, *fact.value.mapping) : fact.value.kind != n::NativeImageLoadKind::ProcessExit &&
            (!result.sourceModuleBase || fact.value.imageBase != result.sourceModuleBase))) return;
    const auto duplicate = std::find_if(result.sourceInvalidations.begin(), result.sourceInvalidations.end(), [&](const auto& value) {
        return value.event == fact.value.event && value.kind == fact.value.kind && value.imageBase == fact.value.imageBase &&
            value.mapping.has_value() == fact.value.mapping.has_value() &&
            (!value.mapping || value.mapping->sequence == fact.value.mapping->sequence);
    });
    if (duplicate == result.sourceInvalidations.end()) result.sourceInvalidations.push_back(fact.value);
    GapOnce(result, Gap::SourceExplicitlyInvalidated);
    // 归档到达次序不等于事件次序。晚到journal只能按同owner原serial划界。
    // 事件之后的旧write/follow不得复活；事件之前已成立的关联仍保留。
    if (result.entryEvent && (fact.value.mapping ? fact.value.event.serial < result.entryEvent->serial :
        fact.value.event.serial <= result.entryEvent->serial)) result.associated = false;
}
struct ScopedMappingEvidence {
    n::NativeMappingOwnerLocalIdentity identity;
    NativeImageMappingEvidence value;
};
// 纯终档保同次strict借出的不可变typed来源和实际承载ref，不复制JSON或建立关联行。
struct TerminalMappingSource {
    NativeImageAssociationArchive archive; // 本终档的原段SHA/raw坐标，不沿用首次看到fact的旧档。
    std::shared_ptr<const n::NativeImageLoadEvidence> loader; // 原Consume完整校验后的同一typed loader。
};

// 输入原typed事实及其归档/排序诊断，输出既有关联和纯终档共用的唯一来源字段格式。
V MappingEvidenceDocument(const NativeImageMappingEvidence& fact)
{
    const auto& observed = fact.observation; // 原包或实际查询值，不从字段名推操作成功。
    const bool query = observed.source == n::NativeMappingInvalidationSource::HeldMemFreeQuery;
    const auto fields = observed.packet ? Evidence::ReadApiMemoryLifecycleFields(*observed.packet) : std::nullopt;
    return V::makeObject({{"archive", Archive(fact.archive)}, {"observation", NativeMappingInvalidationDocument(observed)},
        {"sourceType", Text(query ? "held-mem-free-query" : observed.source == n::NativeMappingInvalidationSource::ApiFree ? "original-api-free" : "original-api-unmap")},
        {"scope", Text(query ? "actual-registered-free-range" : "unknown-actual-effect-range")},
        {"ordering", Text(query ? fact.ordered ? "query-during-held-owner-event" : "owner-event-order-unknown" : "api-occurrence-order-unknown")},
        {"operationOutcome", Text(query ? "mem-free-observed" : observed.conflict ? "conflicting" :
            fields && fields->returnValid ? Evidence::ApiMemoryLifecycleSucceeded(*fields) ?
                "reported-success" : "reported-failure" : "unknown")},
        {"mappingEffectTime", Text("unknown")}});
}

// 输入当前canonical来源及原承载ref；核全部已有raw物理坐标/SHA，避免按裸ordinal借其它档。
bool MatchesMappingArchive(const V& source, const NativeImageAssociationArchive& archive, std::uint64_t ordinal)
{
    std::uint64_t number = 0; // 每次核对一个原canonical无损计数，不猜缺失坐标。
    std::string sha; // 同次已核验段摘要；不重新计算文件散列。
    return ordinal == archive.ordinal && Number(source, "nativeSegmentOrdinal", number) && number == ordinal &&
        Number(source, "nativeRecordSequence", number) && number == archive.sequence &&
        Number(source, "nativeRecordOffset", number) && number == archive.recordOffset &&
        Number(source, "nativeBlockOrdinal", number) && number == archive.blockOrdinal &&
        Number(source, "nativeEndOffset", number) && number == archive.endByteOffset &&
        String(source, "nativeSha256", sha) && sha == archive.sha256;
}
bool ReliableMappingAnchor(const n::NativeImageLoadEvidence& loader, std::uint64_t serial) {
    bool found = false;
    std::uint64_t through = 0;
    for (const auto& entry : loader.Journal()) {
        if (!entry.observation) continue;
        const auto last = entry.observation->source.event.serial;
        if (entry.firstSerial <= serial && serial <= last) {
            if (found || serial <= through) return false;
            found = true;
        }
        through = (std::max)(through, last);
    }
    return found;
}
void ApplyMappingEvidence(NativeImageWriteExecutionAssociation& result, const ScopedMappingEvidence& fact) {
    if (!result.writeCompleted || result.owner != fact.identity.owner || result.pid != fact.identity.pid ||
        result.processCreation != fact.identity.creationFileTime) return;
    const auto& observed = fact.value.observation;
    if (observed.source == n::NativeMappingInvalidationSource::HeldMemFreeQuery && !MappingTouches(result, observed)) return;
    const auto prior = std::find_if(result.mappingInvalidationEvidence.begin(), result.mappingInvalidationEvidence.end(), [&](const auto& old) {
        return old.observation.sequence == observed.sequence;
    });
    if (prior == result.mappingInvalidationEvidence.end()) result.mappingInvalidationEvidence.push_back(fact.value);
    else prior->ordered = prior->ordered && fact.value.ordered;
    if (observed.source == n::NativeMappingInvalidationSource::HeldMemFreeQuery && !fact.value.ordered) {
        // 后到journal若明确显示anchor冲突/乱序，撤本查询的边界；保留原控制关系及其它明确失效。
        std::erase_if(result.sourceInvalidations, [&](const auto& old) { return old.mapping && old.mapping->sequence == observed.sequence; });
        if (result.sourceInvalidations.empty()) std::erase(result.gaps, Gap::SourceExplicitlyInvalidated);
        result.associated = result.controlSourceLinked && std::none_of(result.sourceInvalidations.begin(), result.sourceInvalidations.end(), [&](const auto& old) {
            return result.entryEvent && (old.mapping ? old.event.serial < result.entryEvent->serial : old.event.serial <= result.entryEvent->serial);
        });
    }
    if (observed.source == n::NativeMappingInvalidationSource::HeldMemFreeQuery && observed.qualificationRevoked && fact.value.ordered) {
        NativeImageSourceInvalidation invalidation;
        invalidation.archive = fact.value.archive;
        invalidation.event = observed.anchor;
        invalidation.mapping = observed;
        ApplyInvalidation(result, {fact.identity, std::move(invalidation)});
    }
}
const char* InvalidationName(n::NativeImageLoadKind kind) {
    switch (kind) {
    case n::NativeImageLoadKind::ModuleUnload: return "module-unloaded";
    case n::NativeImageLoadKind::ProcessExit: return "process-exited";
    case n::NativeImageLoadKind::ModuleLoad: return "same-base-load-observed";
    default: return "unknown";
    }
}
} // namespace

V NativeImageWriteFollowDocument(const n::NativeImageWriteFollowSource& source) {
    const auto& receipt = source.receipt;
    return V::makeObject({{"revision", V::makeUInt(1)}, {"stop", Stop(receipt.request.stop)},
        {"requestAddress", Number(receipt.request.address)},
        {"entryAddress", Number(source.entryAddress)}, {"bindingRequestId", Text(source.bindingRequestId)},
        {"bindingRevision", Number(source.bindingRevision)}, {"pid", V::makeUInt(source.pid)},
        {"processCreationFileTime", Number(source.processCreationTime)}, {"processInstanceId", Text(source.processInstanceId)},
        {"converted", V::makeBool(receipt.converted)}, {"rollbackComplete", V::makeBool(receipt.rollbackComplete)},
        {"sourceWriteSequence", receipt.sourceImageWriteSequence ? Number(*receipt.sourceImageWriteSequence) : V{}},
        {"sourceWriteEvent", receipt.sourceImageWriteEvent ? Event(*receipt.sourceImageWriteEvent) : V{}},
        {"sourceWriteTid", receipt.sourceImageWriteTid ? V::makeUInt(*receipt.sourceImageWriteTid) : V{}},
        {"sourceWriteThreadCreationFileTime", receipt.sourceImageWriteThreadCreation ? Number(*receipt.sourceImageWriteThreadCreation) : V{}}});
}

bool ReadNativeImageWriteFollowDocument(const V& value, n::NativeImageWriteFollowSource& output) {
    n::NativeImageWriteFollowSource source;
    std::uint64_t revision = 0, sequence = 0, creation = 0;
    std::uint32_t tid = 0;
    n::NativeEventKey event;
    if (!Shape(value, {"revision", "stop", "requestAddress", "entryAddress", "bindingRequestId", "bindingRevision", "pid",
        "processCreationFileTime", "processInstanceId", "converted", "rollbackComplete", "sourceWriteSequence",
        "sourceWriteEvent", "sourceWriteTid", "sourceWriteThreadCreationFileTime"}) ||
        !Number(value, "revision", revision) || revision != 1 || !Stop(value.find("stop"), source.receipt.request.stop) ||
        !Positive(value, "entryAddress", source.entryAddress) || !Address(source.entryAddress) ||
        !Positive(value, "requestAddress", source.receipt.request.address) || source.receipt.request.address != source.entryAddress ||
        !String(value, "bindingRequestId", source.bindingRequestId) || !Positive(value, "bindingRevision", source.bindingRevision) ||
        !Small(value, "pid", source.pid) || !Positive(value, "processCreationFileTime", source.processCreationTime) ||
        !String(value, "processInstanceId", source.processInstanceId) || !True(value, "converted") || !True(value, "rollbackComplete") ||
        !Positive(value, "sourceWriteSequence", sequence) || !Event(value.find("sourceWriteEvent"), event) ||
        !Small(value, "sourceWriteTid", tid) || !Positive(value, "sourceWriteThreadCreationFileTime", creation) ||
        creation < source.processCreationTime || event != source.receipt.request.stop.event) return false;
    source.receipt.converted = true;
    source.receipt.sourceImageWriteSequence = sequence;
    source.receipt.sourceImageWriteEvent = event;
    source.receipt.sourceImageWriteTid = tid;
    source.receipt.sourceImageWriteThreadCreation = creation;
    output = std::move(source);
    return true;
}

bool ValidateNativeImageWriteFollowExtension(const V& execution) {
    const auto* field = execution.find("imageWriteFollow");
    if (!field) return true;
    std::string kind;
    n::NativeImageWriteFollowSource source;
    Identity id;
    if (!String(execution, "kind", kind) || kind != "native-execution-v5" ||
        !ReadNativeImageWriteFollowDocument(*field, source) || !IdentityOf(execution, id)) return false;
    const auto* binding = execution.find("binding");
    const auto* image = binding ? binding->find("imageExecution") : nullptr;
    std::uint64_t revision = 0, address = 0;
    std::string request;
    return source.receipt.request.stop.owner == id.owner && source.pid == id.pid &&
        source.processCreationTime == id.creation && source.processInstanceId == id.process &&
        id.event.serial > source.receipt.request.stop.event.serial && binding && image &&
        String(*binding, "requestId", request) && request == source.bindingRequestId &&
        Positive(*binding, "address", address) && address == source.entryAddress &&
        Positive(*image, "bindingRevision", revision) && revision == source.bindingRevision;
}

struct NativeImageWriteAssociationHistory::State {
    struct ContinuityRecord {
        NativeImageAssociationArchive archive;
        n::NativeImageWriteFollowSource source;
        V document;
    };
    std::map<WriteKey, std::vector<ContinuityRecord>> continuity;
    std::map<std::uint64_t, NativeImageAssociationArchive> continuityArchives;
    std::string project, sample;
    std::uint64_t consumed = 0;
    std::map<WriteKey, SavedWrite> writes;
    std::map<std::uint64_t, NativeImageWriteExecutionAssociation> results;
    std::vector<ScopedInvalidation> invalidations; // 原typed journal失效事件，永不由缺事件推positive。
    std::vector<ScopedMappingEvidence> mappingEvidence;
    std::map<std::uint64_t, TerminalMappingSource> terminalMappingSources; // 仅非空typed终档；与成功快照同事务。
};

std::uint64_t NativeImageWriteAssociationHistory::ConsumedRecords() const noexcept {
    return state_ ? state_->consumed : 0;
}
const NativeImageWriteExecutionAssociation* NativeImageWriteAssociationHistory::Find(std::uint64_t ordinal) const noexcept {
    if (!state_) return nullptr;
    const auto found = state_->results.find(ordinal);
    return found == state_->results.end() ? nullptr : &found->second;
}

const NativeImageWriteExecutionAssociation* NativeImageWriteAssociationHistory::FindSource(
    const V& sourceDocument, std::uint64_t ordinal) const {
    const auto* result = Find(ordinal);
    if (!result || !MatchesMappingArchive(sourceDocument, result->current, ordinal)) return nullptr;
    const auto* native = sourceDocument.find("native");
    Identity id;
    std::string project;
    if (!native || !String(*native, "projectId", project) || project != state_->project || !IdentityOf(*native, id) ||
        id.owner != result->owner || id.pid != result->pid || id.creation != result->processCreation ||
        id.process != result->processInstanceId) return nullptr;
    // 写行和执行行使用各自的真实线程与event，不能借同PID/ordinal附到另一个停点。
    if (result->entryEvent) {
        if (id.event != *result->entryEvent || id.tid != result->executorTid ||
            id.threadCreation != result->executorCreation || id.thread != result->executorThreadId) return nullptr;
    } else if (!result->writeEvent || id.event != *result->writeEvent || id.tid != result->writerTid ||
        id.threadCreation != result->writerCreation || id.thread != result->writerThreadId) return nullptr;
    return result;
}

// 输入原canonical sourceDocument，输出本终档观察来源；只借成功State，不另建Builder/JSON缓存。
V NativeImageWriteAssociationHistory::MappingSources(const V& sourceDocument, std::uint64_t ordinal) const
{
    if (!state_) return V{};
    const auto found = state_->terminalMappingSources.find(ordinal); // 精确选择本次承载段，不按PID找来源。
    if (found == state_->terminalMappingSources.end()) return V{};
    const auto& saved = found->second; // 原Consume冻结的ref和typed loader。
    if (!MatchesMappingArchive(sourceDocument, saved.archive, ordinal)) return V{};
    const auto* native = sourceDocument.find("native"); // 原正文只核强身份，不重放或替换原JSON。
    const auto* target = native ? native->find("target") : nullptr;
    const auto& identity = saved.loader->Identity(); // 原loader完整owner及强进程，不补processInstanceId。
    n::NativeEventKey event; // 本终档原观察高水位，仅属于该owner事件域。
    std::uint32_t pid = 0; // 原终档目标PID，必须同时匹配创建时间和完整owner。
    std::uint64_t creation = 0;
    std::string text; // 逐字段核原终档种类、project及owner，不信任外来同ordinal正文。
    if (!native || !String(*native, "kind", text) || text != "native-image-load-journal-v1" ||
        !String(*native, "projectId", text) || text != state_->project ||
        !String(*native, "sampleId", text) || text != identity.owner.sampleId ||
        !String(*native, "sessionId", text) || text != identity.owner.sessionId ||
        !String(*native, "epoch", text) || text != identity.owner.epoch ||
        !String(*native, "backendInstanceId", text) || text != identity.owner.backendInstanceId ||
        !target || !Small(*target, "pid", pid) || pid != identity.pid ||
        !Positive(*target, "creationFileTime", creation) || creation != identity.creationFileTime ||
        !Event(native->find("event"), event) || !saved.loader->ObservedThrough() ||
        event != *saved.loader->ObservedThrough()) return V{};

    Evidence::JsonArray facts; // 唯一规范投影，直接消费原typed值，保本终档的实际承载坐标。
    for (const auto& observed : saved.loader->MappingInvalidations()) {
        facts.push_back(MappingEvidenceDocument({saved.archive, observed,
            ReliableMappingAnchor(*saved.loader, observed.anchor.serial)}));
    }
    // 这是来源文档，非缺字段的关联结果；同event/缺write/entry均不授linked或invalidated。
    return V::makeObject({{"revision", V::makeUInt(1)}, {"kind", Text("native-mapping-invalidation-sources")},
        {"projectId", Text(state_->project)}, {"stream", Text("raw-native")},
        {"archive", Archive(saved.archive)}, {"owner", Owner(identity.owner)},
        {"pid", V::makeUInt(identity.pid)}, {"processCreationFileTime", Number(identity.creationFileTime)},
        {"mappingInvalidationEvidence", V::makeArray(std::move(facts))}, {"association", Text("unknown")},
        {"controlSourceLinked", V{}}, {"sourceUsability", Text("unknown")}, {"entryBoundary", Text("unknown-no-write-or-entry")},
        {"mappingContinuity", Text("unknown")}, {"contentVersion", V{}}});
}
V NativeImageWriteAssociationHistory::ContinuitySources(const V& sourceDocument, std::uint64_t ordinal) const {
    if (!state_) return V{};
    const auto* native = sourceDocument.find("native");
    const auto* follow = native ? native->find("imageWriteFollow") : nullptr;
    std::string project, sample;
    n::NativeImageWriteFollowSource source;
    if (!native || !follow || !String(*native, "projectId", project) || project != state_->project ||
        !String(*native, "sampleId", sample) || sample != state_->sample ||
        !ReadNativeImageWriteFollowDocument(*follow, source) ||
        !source.receipt.sourceImageWriteSequence || !source.receipt.sourceImageWriteEvent) return V{};
    const auto own = state_->continuityArchives.find(ordinal);
    const auto* execution = FindSource(sourceDocument, ordinal);
    if (own != state_->continuityArchives.end() ? !MatchesMappingArchive(sourceDocument, own->second, ordinal) : !execution)
        return V{};
    if (execution && (!execution->followStop || !execution->followBindingRevision || !execution->followEntryAddress ||
        *execution->followBindingRevision != source.bindingRevision || *execution->followEntryAddress != source.entryAddress ||
        execution->followBindingRequestId != source.bindingRequestId ||
        Evidence::WriteJson(Stop(*execution->followStop)) != Evidence::WriteJson(*follow->find("stop")))) return V{};
    const auto& receipt = source.receipt;
    const auto& stop = receipt.request.stop;
    const auto key = Key(stop.owner, *receipt.sourceImageWriteSequence, *receipt.sourceImageWriteEvent);
    const auto chain = state_->continuity.find(key);
    if (chain == state_->continuity.end()) return V{};
    if (own != state_->continuityArchives.end() && std::none_of(chain->second.begin(), chain->second.end(), [&](const auto& fact) {
        return fact.archive.ordinal == ordinal && Evidence::WriteJson(fact.document) == Evidence::WriteJson(*native);
    })) return V{};
    const auto saved = state_->writes.find(key);
    bool linked = false;
    if (saved != state_->writes.end()) {
        const auto& writer = saved->second.identity;
        linked = saved->second.value.current.ordinal < ordinal && !saved->second.conflicting &&
            saved->second.value.writeCompleted && writer.owner == stop.owner &&
            writer.pid == source.pid && writer.creation == source.processCreationTime && writer.process == source.processInstanceId &&
            receipt.sourceImageWriteTid && writer.tid == *receipt.sourceImageWriteTid && receipt.sourceImageWriteThreadCreation &&
            writer.threadCreation == *receipt.sourceImageWriteThreadCreation && writer.group == stop.groupId &&
            writer.stop == stop.stopId && writer.revision == stop.expectedStateRevision &&
            saved->second.bindingRequestId == source.bindingRequestId;
    }
    Evidence::JsonArray observations;
    for (const auto& fact : chain->second) {
        if (Evidence::WriteJson(NativeImageWriteFollowDocument(fact.source)) != Evidence::WriteJson(*follow)) continue;
        observations.push_back(V::makeObject({{"archive", Archive(fact.archive)}, {"document", fact.document},
            {"archiveBoundary", Text(fact.archive.ordinal <= ordinal ? "at-or-before-current-record" : "after-current-record")}}));
    }
    return V::makeObject({{"revision", V::makeUInt(1)}, {"sourceWriteLinked", V::makeBool(linked)},
        {"writeSource", linked ? Archive(saved->second.value.current) : V{}}, {"imageWriteFollow", *follow},
        {"observations", V::makeArray(std::move(observations))}, {"osMappingInstanceContinuous", V{}},
        {"cpuFetchBytes", V{}}, {"malicious", V{}}});
}

NativeImageWriteAssociationBuilder NativeImageWriteAssociationBuilder::Begin(std::string projectId,
    std::string sampleId, NativeImageWriteAssociationSnapshot previous) {
    if (projectId.empty() || sampleId.empty() || (previous && previous->state_ &&
        (previous->state_->project != projectId || previous->state_->sample != sampleId)))
        throw std::invalid_argument("image-association-history-scope");
    NativeImageWriteAssociationBuilder builder;
    builder.projectId_ = std::move(projectId);
    builder.sampleId_ = std::move(sampleId);
    builder.previous_ = std::move(previous);
    return builder;
}

void NativeImageWriteAssociationBuilder::Consume(const ArchivedNativeExecution& execution, std::uint64_t ordinal) {
    // 即使上层捕获异常后误调Finalize(complete=true)，也不能发布部分写入的journal/索引。
    struct TransactionFailure {
        bool& failed;
        int exceptions = std::uncaught_exceptions();
        ~TransactionFailure() { if (std::uncaught_exceptions() > exceptions) failed = true; }
    } failure{failed_};
    const auto consumed = staged_ ? staged_->consumed : previous_ ? previous_->ConsumedRecords() : 0;
    if (finalized_ || failed_ || consumed == UINT64_MAX || ordinal != consumed + 1)
        throw std::invalid_argument("image-association-history-order");
    const auto& doc = execution.document;
    std::string project, sample, kind, observation;
    const auto archive = Archive(execution, ordinal);
    if (!String(doc, "projectId", project) || project != projectId_ || !String(doc, "sampleId", sample) ||
        sample != sampleId_ || !String(doc, "kind", kind) || !ValidArchive(archive))
        throw std::invalid_argument("image-association-history-source");
    if (!staged_) {
        staged_ = previous_ && previous_->state_ ? std::make_shared<NativeImageWriteAssociationHistory::State>(*previous_->state_)
            : std::make_shared<NativeImageWriteAssociationHistory::State>();
        staged_->project = projectId_;
        staged_->sample = sampleId_;
    }
    staged_->consumed = ordinal;
    if (kind == "native-image-write-continuity-v1") {
        n::NativeImageWriteFollowSource source;
        const auto* follow = doc.find("imageWriteFollow");
        if (!follow || !ReadNativeImageWriteFollowDocument(*follow, source) ||
            source.receipt.request.stop.owner.sampleId != sampleId_ ||
            !source.receipt.sourceImageWriteSequence || !source.receipt.sourceImageWriteEvent)
            throw std::invalid_argument("image-continuity-history-source");
        // The original strict reader validated this document before the existing Consume call.
        const auto key = Key(source.receipt.request.stop.owner, *source.receipt.sourceImageWriteSequence,
            *source.receipt.sourceImageWriteEvent);
        staged_->continuity[key].push_back({archive, std::move(source), doc});
        staged_->continuityArchives.emplace(ordinal, archive);
        return;
    }
    // 复用原strict纯值重放，借出同一个typed loader；无第二读循环/来源认证/现场查询。
    std::shared_ptr<const n::NativeImageLoadEvidence> loader;
    const bool terminal = kind == "native-image-load-journal-v1";
    auto loaderDocument = doc;
    if (terminal && doc.find("samplingScope")) {
        // 与正式ReadNativeExecution的终档契约一致：先核原scope完整owner/强进程，
        // 再仅向精确字段的loader validator转交不含scope的正文；原档/坐标不改。
        std::optional<SamplingEnvironment> environment;
        if (!ProjectStorage::ReadNativeSamplingScope(doc, environment))
            throw std::invalid_argument("image-association-loader-source");
        auto fields = *doc.asObject();
        std::erase_if(fields, [](const auto& field) { return field.first == "samplingScope"; });
        loaderDocument = V::makeObject(std::move(fields));
    }
    if (terminal ? !ValidateNativeImageLoadJournalDocument(loaderDocument, projectId_, sampleId_, &loader) :
        ((kind == "native-image-write-v1" || kind == "native-execution-v5") &&
            !ValidateNativeImageLoadExtension(doc, kind == "native-image-write-v1", &loader)))
        throw std::invalid_argument("image-association-loader-source");
    if (loader) {
        // 相同fact可早已随execution出现；仍冻结本终档自己的承载ref，不借首次fact归档冒本档。
        if (terminal && !loader->MappingInvalidations().empty()) {
            staged_->terminalMappingSources.emplace(ordinal, TerminalMappingSource{archive, loader});
        }
        for (const auto& observed : loader->MappingInvalidations()) {
            const auto prior = std::find_if(staged_->mappingEvidence.begin(), staged_->mappingEvidence.end(), [&](const auto& value) {
                return value.identity == loader->Identity() && value.value.observation.sequence == observed.sequence;
            });
            if (prior != staged_->mappingEvidence.end()) {
                if (Evidence::WriteJson(NativeMappingInvalidationDocument(prior->value.observation)) !=
                    Evidence::WriteJson(NativeMappingInvalidationDocument(observed)))
                    throw std::invalid_argument("image-association-mapping-fact-conflict");
                if (prior->value.ordered && !ReliableMappingAnchor(*loader, observed.anchor.serial)) {
                    prior->value.ordered = false;
                    for (auto& [key, saved] : staged_->writes) { (void)key; ApplyMappingEvidence(saved.value, *prior); }
                    for (auto& [index, saved] : staged_->results) { (void)index; ApplyMappingEvidence(saved, *prior); }
                }
                continue;
            }
            ScopedMappingEvidence fact{loader->Identity(), {archive, observed, ReliableMappingAnchor(*loader, observed.anchor.serial)}};
            staged_->mappingEvidence.push_back(fact);
            for (auto& [key, saved] : staged_->writes) { (void)key; ApplyMappingEvidence(saved.value, fact); }
            for (auto& [index, saved] : staged_->results) { (void)index; ApplyMappingEvidence(saved, fact); }
        }
        std::map<std::uint64_t, std::pair<const n::NativeImageLoadObservation*, bool>> eventVersions;
        for (const auto& item : loader->Journal()) {
            if (!item.observation) continue;
            const auto& observed = *item.observation;
            const auto [found, inserted] = eventVersions.emplace(observed.source.event.serial, std::make_pair(&observed, false));
            if (!inserted && *found->second.first != observed) found->second.second = true;
        }
        std::uint64_t priorSerial = 0;
        for (const auto& item : loader->Journal()) {
            if (!item.observation) continue;
            const auto& observed = *item.observation;
            // 原重放保留乱序/冲突诊断，但它们不能作为可靠事件边界。
            if (observed.source.event.serial <= priorSerial) continue;
            priorSerial = observed.source.event.serial;
            const bool conflict = eventVersions.at(observed.source.event.serial).second;
            if (conflict || (observed.kind != n::NativeImageLoadKind::ModuleUnload &&
                observed.kind != n::NativeImageLoadKind::ProcessExit && observed.kind != n::NativeImageLoadKind::ModuleLoad)) continue;
            ScopedInvalidation fact{loader->Identity(), {archive, observed.source.event, observed.kind, observed.imageBase}};
            if (std::any_of(staged_->invalidations.begin(), staged_->invalidations.end(), [&](const auto& old) {
                return SameInvalidation(old, fact);
            })) continue;
            staged_->invalidations.push_back(fact);
            for (auto& [key, saved] : staged_->writes) { (void)key; ApplyInvalidation(saved.value, fact); }
            for (auto& [index, saved] : staged_->results) { (void)index; ApplyInvalidation(saved, fact); }
        }
    }
    // 其它原lane记录仍推进游标，不当成写入、follow或执行。
    if (kind != "native-image-write-v1" && kind != "native-execution-v5" && kind != "native-execution-v4" &&
        kind != "native-execution-v3" && kind != "native-execution-v2" && kind != "native-execution-v1") return;
    NativeImageWriteExecutionAssociation result;
    result.current = archive;
    Identity id;
    if (!IdentityOf(doc, id)) {
        GapOnce(result, Gap::IdentityMismatch);
        staged_->results.emplace(ordinal, std::move(result));
        return;
    }
    SetIdentity(result, id);
    String(doc, "observation", observation);
    if (kind == "native-image-write-v1") {
        result.writerTid = id.tid;
        result.writerCreation = id.threadCreation;
        result.writerThreadId = id.thread;
        result.writeEvent = id.event;
        const auto* write = doc.find("imageWrite");
        const auto* analysis = write ? write->find("storeAnalysis") : nullptr;
        const auto* binding = doc.find("binding");
        std::uint64_t sequence = 0, width = 0;
        SavedWrite saved;
        saved.identity = id;
        if (write) Positive(*write, "sequence", sequence); // 未完成/资源失败记录也须核同一来源键的冲突。
        // 原strict已重算storeAnalysis，这里只消费原完整结果，不复制decoder/完成算法。
        result.writeCompleted = write && analysis && observation == "image-page-write-completed" &&
            True(*analysis, "completedStoreObserved") && sequence &&
            Positive(*analysis, "writeAddress", result.writeAddress) && Positive(*analysis, "writeBytes", width) &&
            Bytes(analysis->find("before"), result.before) && Bytes(analysis->find("after"), result.after) &&
            result.before.size() == width && result.after.size() == width && Range(result.writeAddress, result.before.size());
        if (sequence) result.writeSequence = sequence;
        if (binding) Number(*binding, "allocationBase", result.sourceModuleBase);
        for (const auto& fact : staged_->invalidations) ApplyInvalidation(result, fact);
        for (const auto& fact : staged_->mappingEvidence) ApplyMappingEvidence(result, fact);
        const auto key = Key(id.owner, sequence, id.event);
        const auto found = sequence ? staged_->writes.find(key) : staged_->writes.end();
        if (found != staged_->writes.end()) {
            found->second.conflicting = true;
            GapOnce(result, Gap::ConflictingWrite);
            // 同一原写身份晚到冲突时，撤去本次新快照内已派生的关系；旧已发布快照仍不可变。
            GapOnce(found->second.value, Gap::ConflictingWrite);
            for (auto& [index, prior] : staged_->results) {
                (void)index;
                if (prior.owner == id.owner && prior.writeSequence == sequence && prior.writeEvent == id.event) {
                    prior.associated = prior.controlSourceLinked = false;
                    GapOnce(prior, Gap::ConflictingWrite);
                }
            }
        }
        if (!result.writeCompleted) GapOnce(result, Gap::WriteIncomplete);
        else if (found == staged_->writes.end() && binding && String(*binding, "requestId", saved.bindingRequestId)) {
            saved.value = result;
            staged_->writes.emplace(key, std::move(saved));
        }
        staged_->results.emplace(ordinal, std::move(result));
        return;
    }
    result.executorTid = id.tid;
    result.executorCreation = id.threadCreation;
    result.executorThreadId = id.thread;
    result.entryEvent = id.event;
    std::uint64_t entry = 0;
    result.entryObserved = observation == "execution-enter-attempt" && Positive(doc, "instructionAddress", entry) && Address(entry);
    if (entry) result.entryAddress = entry;
    if (const auto* read = doc.find("imageEntryRead")) {
        auto observed = std::make_shared<n::NativeImageEntryRead>();
        if (!ValidateNativeImageEntryReadExtension(doc) || !ReadNativeImageEntryReadDocument(*read, *observed))
            throw std::invalid_argument("image-association-entry-read");
        result.entryRead = std::move(observed);
    }
    const auto* follow = doc.find("imageWriteFollow");
    n::NativeImageWriteFollowSource source;
    if (!follow) GapOnce(result, Gap::FollowUnavailable);
    else if (!ValidateNativeImageWriteFollowExtension(doc) || !ReadNativeImageWriteFollowDocument(*follow, source))
        GapOnce(result, Gap::FollowInvalid);
    else {
        const auto& receipt = source.receipt;
        result.followConverted = true;
        result.followStop = receipt.request.stop;
        result.followBindingRevision = source.bindingRevision;
        result.followEntryAddress = source.entryAddress;
        result.followBindingRequestId = source.bindingRequestId;
        result.writeSequence = receipt.sourceImageWriteSequence;
        result.writeEvent = receipt.sourceImageWriteEvent;
        const auto found = staged_->writes.find(Key(id.owner, *result.writeSequence, *result.writeEvent));
        if (found == staged_->writes.end()) GapOnce(result, Gap::WriteNotSaved);
        else {
            const auto& saved = found->second;
            const auto& writer = saved.identity;
            result.writeSource = saved.value.current;
            result.writeCompleted = saved.value.writeCompleted;
            result.writerTid = writer.tid;
            result.writerCreation = writer.threadCreation;
            result.writerThreadId = writer.thread;
            result.writeAddress = saved.value.writeAddress;
            result.before = saved.value.before;
            result.after = saved.value.after;
            result.sourceModuleBase = saved.value.sourceModuleBase;
            const auto& stop = receipt.request.stop;
            if (saved.conflicting) GapOnce(result, Gap::ConflictingWrite);
            else if (writer.owner != id.owner || writer.pid != id.pid || writer.creation != id.creation || writer.process != id.process ||
                writer.tid != *receipt.sourceImageWriteTid || writer.threadCreation != *receipt.sourceImageWriteThreadCreation ||
                writer.group != stop.groupId || writer.stop != stop.stopId || writer.revision != stop.expectedStateRevision ||
                saved.bindingRequestId != source.bindingRequestId) GapOnce(result, Gap::FollowSourceMismatch);
            else if (writer.event.serial >= id.event.serial || saved.value.current.ordinal >= ordinal ||
                saved.value.current.sequence >= archive.sequence) GapOnce(result, Gap::ReorderedEvent);
            else if (!result.entryObserved || entry != source.entryAddress) GapOnce(result, Gap::ExactEntryMismatch);
            else {
                result.associated = true;
                result.controlSourceLinked = true;
                const bool inside = entry >= result.writeAddress && entry - result.writeAddress < result.after.size();
                result.entryInWrittenRange = inside;
                result.entryInChangedBytes = inside && result.before[static_cast<std::size_t>(entry - result.writeAddress)] !=
                    result.after[static_cast<std::size_t>(entry - result.writeAddress)];
            }
        }
    }
    // 显式控制来源链成立也不认证同一映射生命周期/同一写入内容版本。
    GapOnce(result, Gap::MappingContinuityUnknown);
    GapOnce(result, Gap::ContentVersionUnknown);
    for (const auto& fact : staged_->invalidations) ApplyInvalidation(result, fact);
    for (const auto& fact : staged_->mappingEvidence) ApplyMappingEvidence(result, fact);
    staged_->results.emplace(ordinal, std::move(result));
}

NativeImageWriteAssociationSnapshot NativeImageWriteAssociationBuilder::Finalize(std::uint64_t verifiedThrough,
    bool complete, bool canceled) {
    if (finalized_) throw std::logic_error("image-association-history-finalized");
    finalized_ = true;
    const auto consumed = staged_ ? staged_->consumed : previous_ ? previous_->ConsumedRecords() : 0;
    if (!complete || canceled || failed_ || consumed != verifiedThrough) return {};
    if (!staged_ && previous_) return previous_;
    if (!staged_) {
        staged_ = std::make_shared<NativeImageWriteAssociationHistory::State>();
        staged_->project = projectId_;
        staged_->sample = sampleId_;
    }
    auto result = std::make_shared<NativeImageWriteAssociationHistory>();
    result->state_ = std::move(staged_);
    return result;
}

const char* NativeImageAssociationGapName(Gap gap) noexcept {
    switch (gap) {
    case Gap::SourceUnavailable: return "source-unavailable";
    case Gap::IdentityMismatch: return "identity-mismatch";
    case Gap::WriteNotSaved: return "write-not-saved";
    case Gap::WriteIncomplete: return "write-incomplete";
    case Gap::FollowUnavailable: return "follow-unavailable";
    case Gap::FollowInvalid: return "follow-invalid";
    case Gap::FollowSourceMismatch: return "follow-source-mismatch";
    case Gap::ExactEntryMismatch: return "exact-entry-mismatch";
    case Gap::ReorderedEvent: return "reordered-event";
    case Gap::ConflictingWrite: return "conflicting-write";
    case Gap::MappingContinuityUnknown: return "mapping-continuity-unknown";
    case Gap::ContentVersionUnknown: return "content-version-unknown";
    case Gap::SourceExplicitlyInvalidated: return "source-explicitly-invalidated";
    }
    return "source-unavailable";
}
V DescribeNativeImageWriteExecutionAssociation(const NativeImageWriteExecutionAssociation& value) {
    Evidence::JsonArray gaps;
    Evidence::JsonArray invalidations;
    Evidence::JsonArray mappingEvidence;
    for (const auto& fact : value.mappingInvalidationEvidence) {
        mappingEvidence.push_back(MappingEvidenceDocument(fact));
    }
    for (const auto& fact : value.sourceInvalidations) {
        const char* boundary = !value.entryEvent ? "source-only" : fact.mapping && fact.event.serial == value.entryEvent->serial ?
            "same-event-order-unknown" : fact.event.serial <= value.entryEvent->serial ?
            "at-or-before-entry" : "after-historical-entry";
        invalidations.push_back(V::makeObject({{"archive", Archive(fact.archive)}, {"event", Event(fact.event)},
            {"reason", Text(fact.mapping ? "held-mem-free-query" : InvalidationName(fact.kind))}, {"imageBase", fact.imageBase ? Number(*fact.imageBase) : V{}},
            {"mappingObservation", fact.mapping ? NativeMappingInvalidationDocument(*fact.mapping) : V{}},
            {"entryBoundary", Text(boundary)}}));
    }
    for (const auto gap : value.gaps) gaps.push_back(Text(NativeImageAssociationGapName(gap)));
    return V::makeObject({{"revision", V::makeUInt(1)}, {"current", Archive(value.current)},
        {"writeSource", value.writeSource ? Archive(*value.writeSource) : V{}}, {"owner", Owner(value.owner)},
        {"pid", V::makeUInt(value.pid)}, {"processCreationFileTime", Number(value.processCreation)},
        {"processInstanceId", Text(value.processInstanceId)}, {"writerTid", V::makeUInt(value.writerTid)},
        {"writerCreationFileTime", Number(value.writerCreation)}, {"writerThreadId", Text(value.writerThreadId)},
        {"executorTid", V::makeUInt(value.executorTid)}, {"executorCreationFileTime", Number(value.executorCreation)},
        {"executorThreadId", Text(value.executorThreadId)}, {"writeCompleted", V::makeBool(value.writeCompleted)},
        {"followConverted", V::makeBool(value.followConverted)}, {"entryObserved", V::makeBool(value.entryObserved)},
        {"association", Text(value.associated ? "observed" : "unknown")},
        {"controlSourceLinked", V::makeBool(value.controlSourceLinked)},
        {"sourceModuleBase", value.sourceModuleBase ? Number(value.sourceModuleBase) : V{}},
        {"sourceUsability", Text(value.sourceInvalidations.empty() ? "unknown" : "explicitly-invalidated")},
        {"sourceInvalidations", V::makeArray(std::move(invalidations))},
        {"mappingInvalidationEvidence", V::makeArray(std::move(mappingEvidence))},
        {"writeSequence", value.writeSequence ? Number(*value.writeSequence) : V{}},
        {"writeEvent", value.writeEvent ? Event(*value.writeEvent) : V{}},
        {"followStop", value.followStop ? Stop(*value.followStop) : V{}},
        {"followBindingRevision", value.followBindingRevision ? Number(*value.followBindingRevision) : V{}},
        {"followEntryAddress", value.followEntryAddress ? Number(*value.followEntryAddress) : V{}},
        {"followBindingRequestId", Text(value.followBindingRequestId)},
        {"entryEvent", value.entryEvent ? Event(*value.entryEvent) : V{}},
        {"entryAddress", value.entryAddress ? Number(*value.entryAddress) : V{}},
        {"writeAddress", value.writeCompleted ? Number(value.writeAddress) : V{}},
        {"writeBytes", value.writeCompleted ? Number(value.after.size()) : V{}},
        {"before", Bytes(value.before)}, {"after", Bytes(value.after)},
        {"entryInWrittenRange", value.entryInWrittenRange ? V::makeBool(*value.entryInWrittenRange) : V{}},
        {"entryInChangedBytes", value.entryInChangedBytes ? V::makeBool(*value.entryInChangedBytes) : V{}},
        {"mappingContinuity", Text("unknown")}, {"executedWrittenContentVersion", Text("unknown")},
        {"malicious", V{}}, {"gaps", V::makeArray(std::move(gaps))},
        {"entryByteComparison", DescribeNativeImageEntryByteComparison(value)}});
}
V WithNativeImageWriteExecutionAssociation(const V& sourceDocument,
    const NativeImageWriteAssociationSnapshot& history, std::uint64_t ordinal) {
    const auto* fields = sourceDocument.asObject();
    if (!fields || !history) return sourceDocument;
    const auto continuity = history->ContinuitySources(sourceDocument, ordinal);
    const auto* result = history->FindSource(sourceDocument, ordinal);
    const auto mappingSources = history->MappingSources(sourceDocument, ordinal); // 原快照的精确终档来源，不改关联查找。
    if (!result && mappingSources.isNull() && continuity.isNull()) return sourceDocument;
    auto extended = *fields;
    if (result) {
        std::erase_if(extended, [](const auto& field) { return field.first == "imageWriteExecutionAssociation"; });
        extended.emplace_back("imageWriteExecutionAssociation", DescribeNativeImageWriteExecutionAssociation(*result));
    }
    if (!mappingSources.isNull()) {
        std::erase_if(extended, [](const auto& field) { return field.first == "nativeMappingInvalidationSources"; });
        extended.emplace_back("nativeMappingInvalidationSources", mappingSources);
    }
    if (!continuity.isNull()) {
        std::erase_if(extended, [](const auto& field) { return field.first == "imageWriteContinuity"; });
        extended.emplace_back("imageWriteContinuity", continuity);
    }
    return V::makeObject(std::move(extended));
}
} // namespace Ksword::BehaviorAnalysis::Detection
