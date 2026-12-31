#include "SectionViewContinuity.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <map>
#include <tuple>
#include <utility>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
namespace c = SectionViewControl;
using Truth = SectionViewTruth;
constexpr std::uint64_t kUnproven = SectionViewAtomicBindingUnknown | SectionViewSystemGenerationUnknown |
    SectionViewHookContinuityUnknown | SectionViewContentUnknown | SectionViewExecutionUnknown;

bool ValidScope(const SampleScope& scope) noexcept
{
    return !scope.projectId.empty() && !scope.sampleId.empty() && !scope.machineId.empty() && !scope.bootId.empty();
}

bool ValidKey(const ApiSectionAliasMapKey& key) noexcept
{
    return key.sourcePid && key.sourcePid != UINT32_MAX && key.sourceCreationFileTime &&
        key.sourceSession && key.mapOperationId;
}

bool ValidRange(SectionViewRange range) noexcept
{
    return range.bytes && range.bytes <= (std::numeric_limits<std::uint64_t>::max)() - range.base;
}

std::optional<SectionViewRange> Intersection(SectionViewRange a, SectionViewRange b) noexcept
{
    if (!ValidRange(a) || !ValidRange(b)) return {};
    const auto begin = (std::max)(a.base, b.base);
    const auto end = (std::min)(a.base + a.bytes, b.base + b.bytes);
    return begin < end ? std::optional{SectionViewRange{begin, end - begin}} : std::nullopt;
}

bool ValidProcess(const SampleScope& scope, const SectionViewProcess& process) noexcept
{
    return process.machineId == scope.machineId && process.bootId == scope.bootId &&
        process.pid && process.pid != UINT32_MAX && process.creationFileTime;
}

bool SameTime(const FactTime& a, const FactTime& b) noexcept
{
    return a.clockDomain == b.clockDomain && a.earliest == b.earliest && a.latest == b.latest;
}

bool ValidMoment(const SampleScope& scope, const SectionViewMoment& moment) noexcept
{
    return moment.trust == InputTrust::Validated && HasEvidenceLocation(scope, moment.proof) &&
        !moment.interval.clockDomain.empty() && moment.interval.earliest <= moment.interval.latest;
}

// 有raw时按原raw槽定位；有同event槽也视作同一声明，元数据矛盾不能绕过冲突检查。
bool SameSlot(const EvidenceRef& a, const EvidenceRef& b) noexcept
{
    if (a.projectId != b.projectId || a.sampleId != b.sampleId ||
        a.sourceId != b.sourceId || a.sourceEpoch != b.sourceEpoch) return false;
    return (a.raw && b.raw && a.raw == b.raw) ||
        (a.eventOrdinal && b.eventOrdinal && a.eventOrdinal == b.eventOrdinal);
}

bool SameReference(const ApiSectionAliasObjectValue& a, const ApiSectionAliasObjectValue& b) noexcept
{
    return a.map == b.map && a.referenceDomain == b.referenceDomain && a.referenceId == b.referenceId &&
        a.sectionObjectId == b.sectionObjectId && a.conflict == b.conflict &&
        a.conflictDetailsIncomplete == b.conflictDetailsIncomplete &&
        a.viewBindingQuality == b.viewBindingQuality && a.viewContinuityQuality == b.viewContinuityQuality;
}

struct DecodedMap {
    std::optional<Evidence::ApiSectionMapReturnFieldsV2> returned;
    std::optional<Evidence::ApiSectionMapFieldsV1> common; // 内部公共身份/范围；V2原实际offset仍只从returned消费。
    std::optional<SectionViewProcess> target;
    std::optional<SectionViewRange> view, section;
    Truth succeeded = Truth::Unknown;
    std::uint64_t gaps = SectionViewNoGap;
    bool valid = false;
};

DecodedMap Decode(const SampleScope& scope, const SectionViewMapObservation& observation)
{
    DecodedMap decoded;
    const auto& packet = observation.packet;
    const auto& key = observation.map.key;
    if (!ValidKey(key) || !HasEvidenceLocation(scope, observation.map.evidence) ||
        packet.pid != key.sourcePid || packet.sessionIdentity != key.sourceSession ||
        packet.operationId != key.mapOperationId) {
        decoded.gaps |= SectionViewMapUnavailable;
        return decoded;
    }
    // 新格式任一声明即锁定严格V2分支；坏V2不落入AASM1补救。
    decoded.returned = Evidence::ReadApiSectionMapReturnFields(packet);
    if (decoded.returned) {
        decoded.common = Evidence::ProjectApiSectionMapReturnCommon(*decoded.returned);
    } else if (!Evidence::DeclaresApiSectionMapReturn(packet)) {
        decoded.common = Evidence::ReadApiSectionMapFields(packet);
        if (Evidence::ApiSectionMapCallOutcome(packet) == Evidence::ApiSectionMapOutcome::Unknown)
            decoded.common.reset();
        decoded.gaps |= SectionViewLegacyOffsetUnknown;
    }
    if (!decoded.common || !(decoded.common->flags & Evidence::ApiSectionMapActorIdentity) ||
        decoded.common->actorCreationFileTime != key.sourceCreationFileTime) {
        decoded.gaps |= SectionViewMapUnavailable;
        return decoded;
    }
    decoded.valid = true;
    if (observation.trust != InputTrust::Validated) {
        decoded.gaps |= SectionViewUnverifiedSource;
        return decoded;
    }
    decoded.succeeded = packet.resultCode >= 0 ? Truth::Yes : Truth::No;
    const auto& fields = *decoded.common;
    if ((fields.flags & (Evidence::ApiSectionMapTargetIdentity | Evidence::ApiSectionMapTargetStable)) ==
        (Evidence::ApiSectionMapTargetIdentity | Evidence::ApiSectionMapTargetStable)) {
        SectionViewProcess process{scope.machineId, scope.bootId,
            static_cast<std::uint32_t>(fields.targetPid), fields.targetCreationFileTime};
        if (fields.targetPid <= UINT32_MAX && ValidProcess(scope, process)) decoded.target = std::move(process);
    }
    if (!decoded.target) decoded.gaps |= SectionViewTargetUnknown;
    const auto rangeFlags = Evidence::ApiSectionMapMappedBase | Evidence::ApiSectionMapMappedBytes;
    const SectionViewRange range{fields.mappedBase, fields.mappedBytes};
    bool validRange = range.base && ValidRange(range);
    if (decoded.returned && Evidence::ApiSectionMapReturnPointerBits(*decoded.returned) == 32)
        validRange = validRange && range.base + range.bytes <= (std::uint64_t{1} << 32);
    if (decoded.succeeded == Truth::Yes && (fields.flags & rangeFlags) == rangeFlags && validRange)
        decoded.view = range;
    else decoded.gaps |= SectionViewReturnRangeUnknown;
    if (decoded.view && decoded.returned &&
        Evidence::ApiSectionMapReturnOffsetState(*decoded.returned) == Evidence::ApiSectionMapReturnOutputState::Read) {
        const SectionViewRange section{decoded.returned->actualSectionOffset, decoded.view->bytes};
        // LARGE_INTEGER保留原位模式；负offset、范围回绕不参与节内正向坐标计算。
        if (section.base <= static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)()) && ValidRange(section))
            decoded.section = section;
        else decoded.gaps |= SectionViewInvalidRange;
    }
    if (!decoded.section) decoded.gaps |= SectionViewActualOffsetUnknown;
    return decoded;
}

SectionViewOrder Order(const std::optional<SectionViewMoment>& mapping,
    const std::optional<SectionViewCheckpoint>& checkpoint, const FactTime& other) noexcept
{
    if (!mapping || other.clockDomain.empty() || other.earliest > other.latest ||
        mapping->interval.clockDomain != other.clockDomain) return SectionViewOrder::Unknown;
    const auto& start = mapping->interval;
    if (other.latest < start.earliest) return SectionViewOrder::BeforeMap;
    if (other.earliest <= start.latest) return SectionViewOrder::OverlapsMap;
    if (!checkpoint || checkpoint->at.interval.clockDomain != other.clockDomain) return SectionViewOrder::AfterMap;
    const auto& end = checkpoint->at.interval;
    if (end.latest < other.earliest) return SectionViewOrder::AfterCheckpoint;
    if (other.latest < end.earliest) return SectionViewOrder::BetweenMapAndCheckpoint;
    return SectionViewOrder::OverlapsCheckpoint;
}

bool SameLifecycle(const SectionViewLifecycle& a, const SectionViewLifecycle& b) noexcept
{
    const auto* ai = std::get_if<c::NativeMappingArchivedIdentity>(&a.identity);
    const auto* bi = std::get_if<c::NativeMappingArchivedIdentity>(&b.identity);
    const auto* ae = std::get_if<EvidenceRef>(&a.evidence);
    const auto* be = std::get_if<EvidenceRef>(&b.evidence);
    // 不触碰owner-local坐标的外部比较实现；本模块不把该分支变成归档依据。
    return ai && bi && ae && be && *ai == *bi && *ae == *be && a.kind == b.kind && a.trust == b.trust &&
        SameTime(a.time, b.time) && a.outcome == b.outcome && a.actualRange == b.actualRange &&
        a.allocationBase == b.allocationBase && a.addressHint == b.addressHint && a.requestedBytes == b.requestedBytes;
}

using LifecycleSlot = std::tuple<std::string, std::string, std::string, std::string, bool,
    std::uint64_t, std::uint64_t>;

template<class Visit>
void VisitSlots(const EvidenceRef& evidence, Visit visit)
{
    if (evidence.raw) visit(LifecycleSlot{evidence.projectId, evidence.sampleId, evidence.sourceId,
        evidence.sourceEpoch, true, evidence.raw->segmentOrdinal, evidence.raw->sequence});
    if (evidence.eventOrdinal) visit(LifecycleSlot{evidence.projectId, evidence.sampleId, evidence.sourceId,
        evidence.sourceEpoch, false, 0, *evidence.eventOrdinal});
}

void AnalyzeLifecycle(const SampleScope& scope, SectionViewProjection& result,
    std::span<const SectionViewLifecycle> history)
{
    struct Slot {
        const SectionViewLifecycle* first = nullptr; // 仅本次不可变span内部使用，不向调用方外借。
        bool conflicted = false;
    };
    std::map<LifecycleSlot, Slot> slots;
    for (const auto& fact : history) {
        if (const auto* evidence = std::get_if<EvidenceRef>(&fact.evidence)) {
            VisitSlots(*evidence, [&](const auto& key) {
                auto& slot = slots[key];
                if (!slot.first) slot.first = &fact;
                else if (!SameLifecycle(*slot.first, fact)) slot.conflicted = true;
            });
        }
    }
    for (const auto& fact : history) {
        SectionViewLifecycleImpact impact;
        impact.fact = fact;
        const auto* identity = std::get_if<c::NativeMappingArchivedIdentity>(&fact.identity);
        const auto* evidence = std::get_if<EvidenceRef>(&fact.evidence);
        const auto* trust = std::get_if<InputTrust>(&fact.trust);
        if (!identity || !evidence) {
            impact.disposition = SectionViewLifecycleDisposition::OwnerLocalOnly;
        } else if (!ValidProcess(scope, identity->process) || identity->projectId != scope.projectId ||
            identity->owner.sampleId != scope.sampleId || identity->owner.sessionId.empty() ||
            identity->owner.epoch.empty() || identity->owner.backendInstanceId.empty() || !HasEvidenceLocation(scope, *evidence) ||
            (fact.kind != c::NativeMappingLifecycleKind::Release && fact.kind != c::NativeMappingLifecycleKind::Unmap &&
                fact.kind != c::NativeMappingLifecycleKind::Decommit && fact.kind != c::NativeMappingLifecycleKind::LoaderUnload)) {
            impact.disposition = SectionViewLifecycleDisposition::InvalidEvidence;
        } else if (!trust || *trust != InputTrust::Validated) {
            impact.disposition = SectionViewLifecycleDisposition::Unverified;
        } else if (result.target && identity->process != *result.target) {
            impact.disposition = SectionViewLifecycleDisposition::DifferentTarget;
        } else if (!result.target) {
            impact.disposition = SectionViewLifecycleDisposition::InvalidEvidence;
        } else {
            impact.order = Order(result.returnedAt, result.checkpoint, fact.time);
            if (impact.order == SectionViewOrder::Unknown) result.gaps |= SectionViewClockUnknown;
            bool possible = true;
            if (fact.actualRange) {
                const SectionViewRange actual{fact.actualRange->base, fact.actualRange->bytes};
                if (ValidRange(actual) && result.returnedView) {
                    impact.returnedRangeIntersection = Intersection(*result.returnedView, actual);
                    possible = impact.returnedRangeIntersection.has_value();
                } else result.gaps |= SectionViewInvalidRange;
            } else if (result.returnedView && fact.addressHint) {
                const auto view = *result.returnedView;
                possible = *fact.addressHint >= view.base && *fact.addressHint < view.base + view.bytes;
                // Free的请求长度不是输出长度，不能用它拼造actualRange。
                if (fact.kind != c::NativeMappingLifecycleKind::Unmap) possible = true;
            }
            if (fact.allocationBase && result.returnedView && *fact.allocationBase == result.returnedView->base) possible = true;
            impact.disposition = fact.outcome == Outcome::Failed ? SectionViewLifecycleDisposition::FailedOperation :
                possible ? SectionViewLifecycleDisposition::PotentialInvalidation : SectionViewLifecycleDisposition::OutsideReturnedRange;
        }
        // 同归档槽任何正文/身份/时间矛盾均保全；迟到成功不能被先到失败遮蔽。
        if (evidence) {
            VisitSlots(*evidence, [&](const auto& key) {
                if (slots.at(key).conflicted) {
                    impact.disposition = SectionViewLifecycleDisposition::Conflict;
                    result.gaps |= SectionViewLifecycleConflict;
                }
            });
        }
        if (impact.disposition == SectionViewLifecycleDisposition::PotentialInvalidation)
            result.gaps |= SectionViewLifecyclePossible;
        result.lifecycles.push_back(std::move(impact));
    }
}

SectionViewProjection Project(const SampleScope& scope, const ApiSectionAliasMapKey& key,
    std::span<const SectionViewMapObservation> mappings, std::span<const SectionViewLifecycle> lifecycles,
    std::span<const SectionViewGapObservation> gaps, const std::optional<SectionViewCheckpoint>& checkpoint)
{
    SectionViewProjection result;
    result.key = key;
    result.gaps = kUnproven;
    if (!ValidScope(scope) || !ValidKey(key)) { result.status = SectionViewStatus::InvalidInput; return result; }
    const auto first = std::find_if(mappings.begin(), mappings.end(), [&](const auto& item) { return item.map.key == key; });
    if (first == mappings.end()) { result.gaps |= SectionViewMapUnavailable; return result; }
    bool trusted = false, conflict = false, referenceConflict = false, referenceWithdrawn = false, timeConflict = false;
    std::optional<ApiSectionAliasObjectValue> reference;
    for (const auto& item : mappings) {
        if (item.map.key != key && !SameSlot(item.map.evidence, first->map.evidence)) continue;
        result.mapHistory.push_back(item);
        if (item.map != first->map || std::memcmp(&item.packet, &first->packet, sizeof(item.packet)) != 0) conflict = true;
        if (item.trust != InputTrust::Validated) continue;
        trusted = true;
        if (item.returnedAt) {
            if (!ValidMoment(scope, *item.returnedAt)) timeConflict = true;
            else if (result.returnedAt && !SameTime(result.returnedAt->interval, item.returnedAt->interval)) timeConflict = true;
            else result.returnedAt = item.returnedAt;
        }
        if (!item.reference) continue;
        const auto& reply = *item.reference;
        if (reply.state == ApiSectionReferenceState::Conflict || reply.conflictDetailsIncomplete || reply.conflictingMap ||
            reply.conflictingPacket || reply.conflictingReference || reply.conflictingPinId ||
            (reply.registration && reply.registration->conflictLatched)) referenceConflict = true;
        if (reply.state == ApiSectionReferenceState::Cancelled || reply.state == ApiSectionReferenceState::Unknown ||
            reply.state == ApiSectionReferenceState::NotFound)
            referenceWithdrawn = true;
        if (reply.state != ApiSectionReferenceState::Associated || !reply.value) continue;
        const auto& value = *reply.value;
        if (value.map != item.map || value.referenceDomain.empty() || !value.referenceId || !value.sectionObjectId ||
            value.conflict || value.conflictDetailsIncomplete || (reference && !SameReference(*reference, value)))
            referenceConflict = true;
        else reference = value;
    }
    if (conflict) {
        result.status = SectionViewStatus::Conflict;
        result.gaps |= SectionViewMapConflict;
        return result;
    }
    auto selected = *first; // 只合并同一完整原包的已验证资格，不用收到顺序选一个矛盾版本。
    selected.trust = trusted ? InputTrust::Validated : InputTrust::RawOnly;
    auto decoded = Decode(scope, selected);
    result.gaps |= decoded.gaps;
    result.returned = std::move(decoded.returned);
    if (!result.returned) result.legacy = std::move(decoded.common);
    result.target = std::move(decoded.target);
    result.returnedView = decoded.view;
    result.sectionSpan = decoded.section;
    result.apiSucceeded = decoded.succeeded;
    result.status = decoded.valid ? SectionViewStatus::Projected : SectionViewStatus::InvalidInput;
    if (!trusted || timeConflict) result.returnedAt.reset();
    if (!result.returnedAt) result.gaps |= SectionViewClockUnknown;
    if (checkpoint && result.target && checkpoint->process == *result.target && ValidMoment(scope, checkpoint->at) &&
        result.returnedAt && checkpoint->at.interval.clockDomain == result.returnedAt->interval.clockDomain &&
        result.returnedAt->interval.latest < checkpoint->at.interval.earliest) result.checkpoint = checkpoint;
    else result.gaps |= SectionViewCheckpointUnknown;
    if (trusted && decoded.valid && result.returned && result.apiSucceeded == Truth::Yes &&
        reference && !referenceConflict && !referenceWithdrawn) {
        result.reference = std::move(reference);
        result.referenceAssociated = Truth::Yes;
    } else result.gaps |= SectionViewReferenceUnavailable;
    if (referenceConflict) result.gaps |= SectionViewReferenceConflict;
    AnalyzeLifecycle(scope, result, lifecycles);
    for (const auto& other : mappings) {
        if (other.map.key == key) continue;
        const auto remap = Decode(scope, other);
        if (!result.target || !result.returnedView || !remap.target || !remap.view || *result.target != *remap.target) continue;
        const auto overlap = Intersection(*result.returnedView, *remap.view);
        if (!overlap) continue;
        SectionViewRemapImpact impact{other, *overlap, SectionViewOrder::Unknown};
        if (other.returnedAt && ValidMoment(scope, *other.returnedAt))
            impact.order = Order(result.returnedAt, result.checkpoint, other.returnedAt->interval);
        if (impact.order == SectionViewOrder::Unknown) result.gaps |= SectionViewClockUnknown;
        result.overlappingMaps.push_back(std::move(impact));
        result.gaps |= SectionViewOverlappingMap;
    }
    for (const auto& gap : gaps) {
        if (gap.process && result.target && ValidProcess(scope, *gap.process) && *gap.process != *result.target) continue;
        result.observationGaps.push_back(gap);
        result.gaps |= SectionViewObservedGap;
        if (gap.trust != InputTrust::Validated || !HasEvidenceLocation(scope, gap.evidence)) result.gaps |= SectionViewUnverifiedSource;
    }
    return result;
}

bool ComparisonMatches(const ApiSectionReferencePair& pair,
    const ApiSectionAliasObjectValue& first, const ApiSectionAliasObjectValue& second) noexcept
{
    if (!pair.eligible || pair.objects.status != ApiSectionAliasObjectStatus::Accepted ||
        !pair.objects.first || !pair.objects.second || first.map.key == second.map.key ||
        first.referenceDomain != second.referenceDomain || first.referenceId == second.referenceId) return false;
    return (SameReference(*pair.objects.first, first) && SameReference(*pair.objects.second, second)) ||
        (SameReference(*pair.objects.first, second) && SameReference(*pair.objects.second, first));
}
} // namespace

void ProjectSectionViewPairIntersections(SectionViewPairProjection& pair) noexcept
{
    // 每次先清旧数值；不让失败/矛盾输入沿用之前的正向范围。
    pair.offsetsOverlap = Truth::Unknown;
    pair.sectionIntersection.reset();
    pair.firstVirtualIntersection.reset();
    pair.secondVirtualIntersection.reset();
    if (pair.status != SectionViewStatus::Projected || !pair.first.sectionSpan || !pair.second.sectionSpan)
    {
        return;
    }
    const auto overlap = Intersection(*pair.first.sectionSpan, *pair.second.sectionSpan); // 原实际offset半开区间。
    pair.offsetsOverlap = overlap ? Truth::Yes : Truth::No;
    if (!overlap || pair.sameObject != Truth::Yes || !pair.first.target || !pair.second.target ||
        !pair.first.returnedView || !pair.second.returnedView ||
        !ValidRange(*pair.first.returnedView) || !ValidRange(*pair.second.returnedView) ||
        pair.first.returnedView->bytes != pair.first.sectionSpan->bytes ||
        pair.second.returnedView->bytes != pair.second.sectionSpan->bytes)
    {
        return;
    }
    // 两端已核验完整返回范围与等长节区间，平移不会超过各自原半开范围。
    pair.sectionIntersection = overlap;
    pair.firstVirtualIntersection = SectionViewRange{pair.first.returnedView->base +
        (overlap->base - pair.first.sectionSpan->base), overlap->bytes};
    pair.secondVirtualIntersection = SectionViewRange{pair.second.returnedView->base +
        (overlap->base - pair.second.sectionSpan->base), overlap->bytes};
}

SectionViewProjection ProjectSectionView(const SampleScope& scope, const ApiSectionAliasMapKey& key,
    std::span<const SectionViewMapObservation> mappings, std::span<const SectionViewLifecycle> lifecycles,
    std::span<const SectionViewGapObservation> gaps, const std::optional<SectionViewCheckpoint>& checkpoint) noexcept
{
    try { return Project(scope, key, mappings, lifecycles, gaps, checkpoint); }
    catch (...) {
        SectionViewProjection failed;
        failed.key = key;
        failed.status = SectionViewStatus::ResourceFailure;
        failed.gaps = kUnproven | SectionViewHistoryResourceFailure;
        return failed;
    }
}

SectionViewPairProjection ProjectSectionViewPair(const SampleScope& scope,
    const ApiSectionAliasMapKey& first, const ApiSectionAliasMapKey& second,
    std::span<const SectionViewMapObservation> mappings, std::span<const SectionViewLifecycle> lifecycles,
    std::span<const SectionViewGapObservation> gaps, const std::optional<ApiSectionReferencePair>& comparison) noexcept
{
    try {
        SectionViewPairProjection result;
        result.first = Project(scope, first, mappings, lifecycles, gaps, {});
        result.second = Project(scope, second, mappings, lifecycles, gaps, {});
        result.gaps = result.first.gaps | result.second.gaps | SectionViewComparisonUnavailable;
        result.comparison = comparison;
        if (result.first.status != SectionViewStatus::Projected || result.second.status != SectionViewStatus::Projected) {
            result.status = result.first.status == SectionViewStatus::Conflict || result.second.status == SectionViewStatus::Conflict
                ? SectionViewStatus::Conflict : SectionViewStatus::InvalidInput;
            return result;
        }
        result.status = SectionViewStatus::Projected;
        if (comparison && result.first.reference && result.second.reference &&
            ComparisonMatches(*comparison, *result.first.reference, *result.second.reference)) {
            const auto& compared = comparison->objects.comparison;
            if (compared.apiAvailable && compared.attempted) {
                if (compared.sameObjectVerified == ApiSectionAliasObjectTruth::Yes && compared.returned != FALSE)
                    result.sameObject = Truth::Yes;
                else if (compared.sameObjectVerified == ApiSectionAliasObjectTruth::No && compared.returned == FALSE &&
                    compared.lastError == ERROR_NOT_SAME_OBJECT) result.sameObject = Truth::No;
            }
        }
        if (result.sameObject != Truth::Unknown) result.gaps &= ~SectionViewComparisonUnavailable;
        ProjectSectionViewPairIntersections(result);
        return result;
    } catch (...) {
        SectionViewPairProjection failed;
        failed.status = SectionViewStatus::ResourceFailure;
        failed.gaps = kUnproven | SectionViewHistoryResourceFailure;
        return failed;
    }
}

} // namespace Ksword::BehaviorAnalysis::Detection
