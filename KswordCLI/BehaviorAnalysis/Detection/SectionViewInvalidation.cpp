#include "SectionViewInvalidation.h"

#include <algorithm>
#include <cstring>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
namespace c = SectionViewControl;
using Reason = SectionViewInvalidationReason;

bool Raw(const SampleScope& scope, const EvidenceRef& ref) noexcept
{
    return HasEvidenceLocation(scope, ref) && ref.raw && ref.raw->segmentOrdinal && ref.raw->sequence &&
        !ref.sourceId.empty() && !ref.sourceEpoch.empty() && !ref.sourceGroup.empty();
}

bool SameSlot(const EvidenceRef& a, const EvidenceRef& b) noexcept
{
    return a.projectId == b.projectId && a.sampleId == b.sampleId && a.sourceId == b.sourceId &&
        a.sourceEpoch == b.sourceEpoch && ((a.raw && a.raw == b.raw) ||
            (a.eventOrdinal && a.eventOrdinal == b.eventOrdinal));
}

bool ApiConflict(const SectionViewInvalidationApi& value,
    std::span<const SectionViewInvalidationApi> history) noexcept
{
    return std::any_of(history.begin(), history.end(), [&](const auto& other) {
        const bool sameOperation = value.packet.operationId &&
            value.packet.pid == other.packet.pid && value.packet.sessionIdentity == other.packet.sessionIdentity &&
            value.packet.operationId == other.packet.operationId &&
            value.evidence.sourceId == other.evidence.sourceId && value.evidence.sourceEpoch == other.evidence.sourceEpoch;
        const bool differentPacket = std::memcmp(&value.packet, &other.packet, sizeof(value.packet)) != 0;
        return (SameSlot(value.evidence, other.evidence) && (value.evidence != other.evidence || differentPacket)) ||
            (sameOperation && differentPacket);
    });
}

bool Moment(const SampleScope& scope, const SectionViewMoment& time) noexcept
{
    return time.trust == InputTrust::Validated && Raw(scope, time.proof) &&
        !time.interval.clockDomain.empty() && time.interval.earliest <= time.interval.latest;
}

bool ExitConflict(const SectionViewInvalidationExit& value,
    std::span<const SectionViewInvalidationExit> history) noexcept
{
    return std::any_of(history.begin(), history.end(), [&](const auto& other) {
        if (!SameSlot(value.evidence, other.evidence)) return false;
        if (value.evidence != other.evidence || value.observation != other.observation ||
            value.at.has_value() != other.at.has_value()) return true;
        return value.at && (value.at->proof != other.at->proof ||
            value.at->interval.clockDomain != other.at->interval.clockDomain ||
            value.at->interval.earliest != other.at->interval.earliest ||
            value.at->interval.latest != other.at->interval.latest);
    });
}

SectionViewInvalidationImpact ApiImpact(const SampleScope& scope, const SectionViewProjection& map,
    const SectionViewInvalidationApi& row, std::span<const SectionViewInvalidationApi> history)
{
    SectionViewInvalidationImpact impact;
    impact.evidence = row.evidence;
    if (ApiConflict(row, history)) { impact.reason = Reason::ConflictingEvidence; return impact; }
    if (row.trust != InputTrust::Validated) { impact.reason = Reason::UnverifiedSource; return impact; }
    const auto decoded = Evidence::ReadApiMemoryLifecycleFields(row.packet);
    if (!Raw(scope, row.evidence) || !decoded || !row.packet.operationId) return impact;
    const auto& fact = *decoded;
    impact.operationId = row.packet.operationId;
    if (!Evidence::IsApiMemoryUnmap(fact) && !Evidence::IsApiMemoryFree(fact)) {
        impact.reason = Reason::NotAnEndOperation; return impact;
    }
    const auto& original = map.mapHistory.front().map.evidence;
    if (SameSlot(original, row.evidence)) { impact.reason = Reason::ConflictingEvidence; return impact; }
    if (row.packet.pid != map.key.sourcePid || fact.actorCreationFileTime != map.key.sourceCreationFileTime ||
        !(fact.flags & Evidence::ApiMemoryActorIdentity) || row.packet.sessionIdentity != map.key.sourceSession ||
        row.evidence.sourceId != original.sourceId || row.evidence.sourceEpoch != original.sourceEpoch ||
        row.evidence.sourceGroup != original.sourceGroup || row.packet.operationId == map.key.mapOperationId) {
        impact.reason = Reason::DifferentSourceSession; return impact;
    }
    constexpr auto targetFlags = Evidence::ApiMemoryTargetIdentity | Evidence::ApiMemoryTargetStable;
    if ((fact.flags & targetFlags) != targetFlags) return impact;
    if (fact.targetPid != map.target->pid || fact.targetCreationFileTime != map.target->creationFileTime) {
        impact.reason = Reason::DifferentTarget; return impact;
    }
    if (!Evidence::ApiMemoryLifecycleSucceeded(fact)) { impact.reason = Reason::FailedOperation; return impact; }
    if (Evidence::IsApiMemoryFree(fact)) {
        // 实际Free范围可用于私有页生命周期，不能代替共享节view的成功Unmap。
        impact.reason = Evidence::ApiMemoryFreeReturnedRange(fact) ?
            Reason::FreeDoesNotUnmapView : Reason::FreeActualRangeUnavailable;
        return impact;
    }
    if (!Evidence::HasOrdinaryApiMemoryUnmapSemantics(fact)) {
        impact.reason = Reason::UnmapFlagsUnsupported; return impact; // 原Flags保留，不能冒整view普通解除。
    }
    const auto& returned = *map.returned;
    constexpr auto clocks = Evidence::ApiSectionMapReturnEnterQpc | Evidence::ApiSectionMapReturnReturnQpc;
    if ((returned.flags & clocks) != clocks || !returned.enterQpc || !returned.returnQpc ||
        returned.returnQpc < returned.enterQpc || !fact.enterQpc || !fact.returnQpc || fact.returnQpc < fact.enterQpc) {
        impact.reason = Reason::OrderUnknown; return impact;
    }
    if (returned.returnQpc >= fact.enterQpc) { impact.reason = Reason::BeforeOrOverlappingMap; return impact; }
    if (!(fact.flags & Evidence::ApiMemoryRequestedBase)) return impact;
    const auto range = *map.returnedView;
    if (fact.requestedBase < range.base || fact.requestedBase - range.base >= range.bytes) {
        impact.reason = Reason::OutsideReturnedView; return impact;
    }
    impact.reason = Reason::UnmapReturned;
    impact.effectiveAfterReturnQpc = fact.returnQpc;
    impact.withdrawnReturnedRange = range;
    return impact;
}

SectionViewInvalidationImpact ExitImpact(const SampleScope& scope, const SectionViewProjection& map,
    const SectionViewInvalidationExit& row, std::span<const SectionViewInvalidationExit> history)
{
    SectionViewInvalidationImpact impact;
    impact.evidence = row.evidence;
    if (ExitConflict(row, history)) { impact.reason = Reason::ConflictingEvidence; return impact; }
    if (row.trust != InputTrust::Validated) { impact.reason = Reason::UnverifiedSource; return impact; }
    const auto& fact = row.observation;
    const auto& source = fact.source;
    const auto& identity = source.identity;
    const auto& owner = identity.owner;
    if (!Raw(scope, row.evidence) || source.trust != c::NativeMappingOwnerLocalTrust::Verified ||
        owner.sampleId != scope.sampleId || owner.sessionId.empty() || owner.epoch.empty() || owner.backendInstanceId.empty() ||
        source.event.backendInstanceId != owner.backendInstanceId || !source.event.serial ||
        fact.kind != c::NativeImageLoadKind::ProcessExit || fact.debugEventCode != EXIT_PROCESS_DEBUG_EVENT || !fact.exitCode)
        return impact;
    if (SameSlot(map.mapHistory.front().map.evidence, row.evidence)) {
        impact.reason = Reason::ConflictingEvidence; return impact;
    }
    if (identity.pid != map.target->pid || identity.creationFileTime != map.target->creationFileTime) {
        impact.reason = Reason::DifferentTarget; return impact;
    }
    if (!row.at || !map.returnedAt || !Moment(scope, *row.at) || !Moment(scope, *map.returnedAt) ||
        row.at->interval.clockDomain != map.returnedAt->interval.clockDomain) {
        impact.reason = Reason::OrderUnknown; return impact;
    }
    if (map.returnedAt->interval.latest >= row.at->interval.earliest) {
        impact.reason = Reason::BeforeOrOverlappingMap; return impact;
    }
    impact.reason = Reason::ProcessExited;
    impact.effectiveAfter = row.at;
    impact.withdrawnReturnedRange = map.returnedView;
    return impact;
}
} // namespace

SectionViewInvalidationResult ProjectSectionViewInvalidation(const SampleScope& scope,
    const ApiSectionAliasMapKey& key, std::span<const SectionViewMapObservation> mappings,
    std::span<const SectionViewInvalidationApi> lifecycle, std::span<const SectionViewInvalidationExit> exits) noexcept
{
    try {
        SectionViewInvalidationResult result;
        result.mapping = ProjectSectionView(scope, key, mappings, {}); // 复用唯一原map解码与冲突准入。
        const auto& map = result.mapping;
        if (map.gaps & (SectionViewMapConflict | SectionViewReferenceConflict)) {
            result.status = SectionViewInvalidationStatus::ConflictingEvidence;
            return result; // 原map或ASR身份矛盾不贡献明确失效；发生历史仍留在mapping。
        }
        if (map.status != SectionViewStatus::Projected || map.apiSucceeded != SectionViewTruth::Yes ||
            !map.returned || !map.target || !map.returnedView || map.mapHistory.empty() ||
            !Raw(scope, map.mapHistory.front().map.evidence)) return result;
        result.status = SectionViewInvalidationStatus::Projected;
        for (const auto& row : lifecycle) result.impacts.push_back(ApiImpact(scope, map, row, lifecycle));
        for (const auto& row : exits) result.impacts.push_back(ExitImpact(scope, map, row, exits));
        for (const auto& impact : result.impacts) {
            // 某一矛盾源不能贡献负向结论；其余独立无冲突明确来源仍可撤本旧范围的后续复用资格。
            if (impact.withdrawnReturnedRange) result.laterUseDisqualified = true;
            if (impact.reason == Reason::ConflictingEvidence) result.status = SectionViewInvalidationStatus::ConflictingEvidence;
        }
        return result;
    } catch (...) {
        SectionViewInvalidationResult failed;
        failed.status = SectionViewInvalidationStatus::ResourceFailure;
        return failed; // 原调用者关闭本次投影，不能沿用旧资格；不交半笔失效输出。
    }
}
} // namespace Ksword::BehaviorAnalysis::Detection
