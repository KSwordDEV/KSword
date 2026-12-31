#pragma once

#include "ApiSectionReferenceReceiver.h"
#include "../../../shared/evidence/EvidenceJson.h"

namespace Ksword::BehaviorAnalysis {
namespace section_reference_presentation {

using V = Evidence::JsonValue;

inline V Text(const char* value) { return V::makeString(value); }
inline V Number(std::uint64_t value) { return V::makeU64Text(value, Evidence::U64Format::Decimal); }

inline const char* StateName(ApiSectionReferenceState value) noexcept
{
    switch (value) {
    case ApiSectionReferenceState::WaitingReference: return "waiting-reference";
    case ApiSectionReferenceState::Held: return "held";
    case ApiSectionReferenceState::Associated: return "associated";
    case ApiSectionReferenceState::Unknown: return "unknown";
    case ApiSectionReferenceState::Conflict: return "conflict";
    case ApiSectionReferenceState::Cancelled: return "cancelled";
    case ApiSectionReferenceState::NotFound: return "not-found";
    }
    return "unknown";
}

inline const char* TruthName(ApiSectionAliasObjectTruth value) noexcept
{
    switch (value) {
    case ApiSectionAliasObjectTruth::Yes: return "yes";
    case ApiSectionAliasObjectTruth::No: return "no";
    case ApiSectionAliasObjectTruth::Unknown: return "unknown";
    }
    return "unknown";
}

inline const char* StatusName(ApiSectionAliasObjectStatus value) noexcept
{
    switch (value) {
    case ApiSectionAliasObjectStatus::Accepted: return "accepted";
    case ApiSectionAliasObjectStatus::Duplicate: return "duplicate";
    case ApiSectionAliasObjectStatus::Conflict: return "conflict";
    case ApiSectionAliasObjectStatus::NotInitialized: return "not-initialized";
    case ApiSectionAliasObjectStatus::AlreadyInitialized: return "already-initialized";
    case ApiSectionAliasObjectStatus::InvalidInput: return "invalid-input";
    case ApiSectionAliasObjectStatus::NotFound: return "not-found";
    case ApiSectionAliasObjectStatus::DuplicateFailed: return "duplicate-failed";
    case ApiSectionAliasObjectStatus::TypeUnknown: return "type-unknown";
    case ApiSectionAliasObjectStatus::NotSection: return "not-section";
    case ApiSectionAliasObjectStatus::CompareUnknown: return "compare-unknown";
    case ApiSectionAliasObjectStatus::CounterOverflow: return "counter-overflow";
    case ApiSectionAliasObjectStatus::CapacityExceeded: return "capacity-exceeded";
    case ApiSectionAliasObjectStatus::ResourceFailure: return "resource-failure";
    }
    return "unknown";
}

inline V KeyDocument(const ApiSectionAliasMapKey& key)
{
    return V::makeObject({{"sourcePid", V::makeUInt(key.sourcePid)},
        {"sourceCreationFileTime", Number(key.sourceCreationFileTime)},
        {"sourceSessionIdentity", Number(key.sourceSession)},
        {"operationId", Number(key.mapOperationId)}});
}

inline V EvidenceDocument(const Detection::EvidenceRef& ref)
{
    return V::makeObject({{"projectId", V::makeString(ref.projectId)},
        {"sampleId", V::makeString(ref.sampleId)}, {"sourceId", V::makeString(ref.sourceId)},
        {"sourceEpoch", V::makeString(ref.sourceEpoch)}, {"sourceGroup", V::makeString(ref.sourceGroup)},
        {"eventOrdinal", ref.eventOrdinal ? Number(*ref.eventOrdinal) : V::makeNull()},
        {"raw", ref.raw ? V::makeObject({{"segmentOrdinal", Number(ref.raw->segmentOrdinal)},
            {"sequence", Number(ref.raw->sequence)}}) : V::makeNull()},
        {"sourceSequence", ref.sourceSequence ? Number(*ref.sourceSequence) : V::makeNull()}});
}

inline V MapDocument(const ApiSectionAliasMapReference& map)
{
    return V::makeObject({{"key", KeyDocument(map.key)}, {"evidence", EvidenceDocument(map.evidence)}});
}

// 仅投影原值；opaque ID不能据此取得对象、比较对象或重新授予控制资格。
inline V ValueDocument(const ApiSectionAliasObjectValue& value)
{
    return V::makeObject({{"map", MapDocument(value.map)},
        {"referenceDomain", V::makeString(value.referenceDomain)}, {"referenceId", Number(value.referenceId)},
        {"sectionObjectId", Number(value.sectionObjectId)},
        {"viewBindingQuality", Text(TruthName(value.viewBindingQuality))},
        {"viewContinuityQuality", Text(TruthName(value.viewContinuityQuality))},
        {"conflict", V::makeBool(value.conflict)},
        {"conflictDetailsIncomplete", V::makeBool(value.conflictDetailsIncomplete)}});
}

inline V ComparisonDocument(const ApiSectionAliasObjectComparison& comparison)
{
    return V::makeObject({{"sameObjectVerified", Text(TruthName(comparison.sameObjectVerified))},
        {"apiAvailable", V::makeBool(comparison.apiAvailable)},
        {"resolveError", V::makeUInt(comparison.resolveError)}, {"attempted", V::makeBool(comparison.attempted)},
        {"returned", comparison.attempted ? V::makeBool(comparison.returned != FALSE) : V::makeNull()},
        {"lastError", comparison.attempted ? V::makeUInt(comparison.lastError) : V::makeNull()},
        {"comparedReferenceId", comparison.comparedReferenceId ? Number(comparison.comparedReferenceId) : V::makeNull()}});
}

inline V RegistrationDocument(const ApiSectionAliasObjectResult& registration)
{
    const auto& type = registration.typeCheck;
    return V::makeObject({{"status", Text(StatusName(registration.status))},
        {"stage", registration.stage ? Text(registration.stage) : V::makeNull()},
        // 退休/矛盾后仍可保留首次登记的原诊断，明确不是当前可消费的顶层value。
        {"recordedValue", registration.value ? ValueDocument(*registration.value) : V::makeNull()},
        {"typeCheck", V::makeObject({{"status", Text(StatusName(type.status))},
            {"section", Text(TruthName(type.section))}, {"apiAvailable", V::makeBool(type.apiAvailable)},
            {"resolveError", V::makeUInt(type.resolveError)}, {"attempted", V::makeBool(type.attempted)},
            {"ntStatus", type.attempted ? V::makeU64Text(static_cast<std::uint32_t>(type.ntStatus),
                Evidence::U64Format::HexAddress) : V::makeNull()},
            {"returnedBytes", type.attempted ? V::makeUInt(type.returnedBytes) : V::makeNull()},
            {"bufferBytes", type.attempted ? V::makeUInt(type.bufferBytes) : V::makeNull()},
            {"malformed", V::makeBool(type.malformed)}})},
        {"comparison", ComparisonDocument(registration.comparison)},
        {"duplicateAttempted", V::makeBool(registration.duplicateAttempted)},
        {"duplicateReturned", registration.duplicateAttempted ?
            V::makeBool(registration.duplicateReturned != FALSE) : V::makeNull()},
        {"duplicateLastError", registration.duplicateAttempted ?
            V::makeUInt(registration.duplicateLastError) : V::makeNull()},
        {"conflictLatched", V::makeBool(registration.conflictLatched)},
        {"conflictDetailsIncomplete", V::makeBool(registration.conflictDetailsIncomplete)}});
}

} // namespace section_reference_presentation

// 用于原worker的实时详情与最终全量历史。只接受receiver原生回执，不反序列化成活控制对象。
// 不能从registration.recordedValue绕过state取得当前资格；没有独立证据时视图/传播/执行仍未知。
inline Evidence::JsonValue ApiSectionReferenceAssociationDocument(const ApiSectionAliasMapKey& key,
    const ApiSectionReferenceAssociation& association)
{
    namespace p = section_reference_presentation;
    using V = Evidence::JsonValue;
    const bool associated = association.state == ApiSectionReferenceState::Associated;
    return V::makeObject({{"kind", p::Text("api-section-reference-association-v1")}, {"key", p::KeyDocument(key)},
        {"state", p::Text(p::StateName(association.state))}, {"error", V::makeUInt(association.error)},
        {"value", associated && association.value ? p::ValueDocument(*association.value) : V::makeNull()},
        {"registration", association.registration ? p::RegistrationDocument(*association.registration) : V::makeNull()},
        {"firstMap", association.firstMap ? p::MapDocument(*association.firstMap) : V::makeNull()},
        {"conflictingMap", association.conflictingMap ? p::MapDocument(*association.conflictingMap) : V::makeNull()},
        {"conflictingPacketRetained", V::makeBool(association.conflictingPacket.has_value())},
        {"conflictingReferenceRetained", V::makeBool(association.conflictingReference.has_value())},
        {"conflictingPinId", association.conflictingPinId ? p::Number(association.conflictingPinId) : V::makeNull()},
        {"conflictDetailsIncomplete", V::makeBool(association.conflictDetailsIncomplete)},
        {"viewBinding", V::makeNull()}, {"viewContinuity", V::makeNull()},
        {"contentPropagation", V::makeNull()}, {"execution", V::makeNull()}, {"controlAuthority", p::Text("none")}});
}

} // namespace Ksword::BehaviorAnalysis
