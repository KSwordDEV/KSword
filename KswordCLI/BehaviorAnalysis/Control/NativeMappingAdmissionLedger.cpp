#include "NativeMappingAdmissionLedger.h"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

namespace ks::cli::behavior_analysis::control {
namespace {
namespace d = Ksword::BehaviorAnalysis::Detection;

// 输入实际容器，标准库容量不足时明确抛出；没有独立历史数量上限。
template<class Container>
void RequireRoom(const Container& values)
{
    if (values.size() == values.max_size())
    {
        throw std::length_error("native-mapping-admission-capacity");
    }
}

// 输入半开范围，拒绝空值和无法表示的末端，不进行隐含页对齐。
bool ValidSpan(NativeMappingSpan range)
{
    return range.base && range.bytes && range.bytes <= UINT64_MAX - range.base;
}

// 输入原owner四元组；两个身份分支都不能降为backend字符串或PID单键。
bool ValidOwner(const OwnerIdentity& owner)
{
    return !owner.sampleId.empty() && !owner.sessionId.empty() && !owner.epoch.empty() &&
        !owner.backendInstanceId.empty();
}

// 归档保持完整机器/启动/project范围；本地只声明真实owner及其持有的强进程实例。
bool ValidIdentity(const NativeMappingLedgerIdentity& identity)
{
    if (const auto* archived = std::get_if<NativeMappingArchivedIdentity>(&identity))
    {
        return !archived->projectId.empty() && ValidOwner(archived->owner) &&
            !archived->process.machineId.empty() && !archived->process.bootId.empty() &&
            archived->process.pid && archived->process.creationFileTime;
    }
    const auto* local = std::get_if<NativeMappingOwnerLocalIdentity>(&identity);
    return local && ValidOwner(local->owner) && local->pid && local->creationFileTime;
}

// 信任类型也不互认；本地Verified绝不升级成归档Validated。
bool TrustedFact(const NativeMappingLedgerIdentity& identity, const NativeMappingFactTrust& trust)
{
    if (std::holds_alternative<NativeMappingArchivedIdentity>(identity))
    {
        const auto* archived = std::get_if<d::InputTrust>(&trust);
        return archived && *archived == d::InputTrust::Validated;
    }
    const auto* local = std::get_if<NativeMappingOwnerLocalTrust>(&trust);
    return local && *local == NativeMappingOwnerLocalTrust::Verified;
}

// 该范围属于哪种资格必须显式带出，不能仅凭三个positive布尔值宣称外部强证。
NativeMappingDecisionScope DecisionScope(const NativeMappingLedgerIdentity& identity)
{
    return std::holds_alternative<NativeMappingOwnerLocalIdentity>(identity) ?
        NativeMappingDecisionScope::OwnerLocal : NativeMappingDecisionScope::ArchivedEvidence;
}

// 输入实际Type，只接受既有三种内存类别，不将未知值降为private。
bool ValidType(NativeMappingType type)
{
    return type == NativeMappingType::Private || type == NativeMappingType::Mapped ||
        type == NativeMappingType::Image;
}

// 输入外范围与内范围，仅在完整包含且无溢出时成立。
bool Contains(NativeMappingSpan outer, NativeMappingSpan inner)
{
    return ValidSpan(outer) && ValidSpan(inner) && inner.base >= outer.base &&
        inner.base - outer.base <= outer.bytes && inner.bytes <= outer.bytes - (inner.base - outer.base);
}

// 输入两个已核验范围，返回真实交集；不把相邻边界或空洞视为相交。
std::optional<NativeMappingSpan> Intersection(NativeMappingSpan left, NativeMappingSpan right)
{
    if (!ValidSpan(left) || !ValidSpan(right))
    {
        return std::nullopt;
    }
    const auto start = (std::max)(left.base, right.base); // 两个半开范围的共同起点。
    const auto end = (std::min)(left.base + left.bytes, right.base + right.bytes); // 共同终点。
    return end > start ? std::optional<NativeMappingSpan>{{start, end - start}} : std::nullopt;
}

// 输入原事实时钟，只有相同非空域内的严格先后才可用于资格判断；零tick本身合法。
bool ValidTime(const d::FactTime* time)
{
    return time && !time->clockDomain.empty() && time->earliest <= time->latest;
}

// 只比较原事实闭区间；查询流水、接收序号以及事件serial都不能代替共同clockDomain。
bool Before(const d::FactTime* first, const d::FactTime* second)
{
    return ValidTime(first) && ValidTime(second) && first->clockDomain == second->clockDomain &&
        first->latest < second->earliest;
}

// 输入两个原时间正文，比较所有字段；不把相同tick但不同域当作同一事实。
bool SameTime(const d::FactTime& left, const d::FactTime& right)
{
    return left.clockDomain == right.clockDomain && left.earliest == right.earliest && left.latest == right.latest;
}

// 本地分支仅用实际查询区间；即使外层time填了到达QPC，也不能给缺查询时间的事实补序。
template<class Fact>
const d::FactTime* FactClock(const Fact& fact)
{
    if (const auto* local = std::get_if<NativeMappingOwnerLocalCoordinate>(&fact.evidence))
    {
        return local->querySequence && local->queryInterval ? &*local->queryInterval : nullptr;
    }
    return &fact.time;
}

// 只接纳原owner真正执行的查询流水；重复事实已在调用此函数前返回，不能靠到达序发新代。
bool AdvanceOwnerQuery(std::uint64_t& latest, const NativeMappingFactCoordinate& coordinate)
{
    const auto* local = std::get_if<NativeMappingOwnerLocalCoordinate>(&coordinate);
    if (!local || !local->querySequence)
    {
        return true;
    }
    if (*local->querySequence <= latest)
    {
        return false;
    }
    latest = *local->querySequence;
    return true;
}

// 输入完整准入正文，窄坐标命中后仍比较全部身份、范围、证据和责任字段。
bool SameAdmission(const NativeMappingAdmissionFact& left, const NativeMappingAdmissionFact& right)
{
    return left.identity == right.identity && left.range == right.range && left.type == right.type &&
        left.allocationBase == right.allocationBase && left.allocationExtent == right.allocationExtent &&
        left.pageSize == right.pageSize && left.evidence == right.evidence && SameTime(left.time, right.time) &&
        left.trust == right.trust && left.protectionRecoveryUnresolved == right.protectionRecoveryUnresolved;
}

// 输入完整生命周期正文，失败、缺失长度及显式0均属于不能被改写的原事实。
bool SameLifecycle(const NativeMappingLifecycleFact& left, const NativeMappingLifecycleFact& right)
{
    return left.identity == right.identity && left.kind == right.kind && left.evidence == right.evidence &&
        SameTime(left.time, right.time) && left.trust == right.trust && left.outcome == right.outcome &&
        left.actualRange == right.actualRange && left.allocationBase == right.allocationBase &&
        left.addressHint == right.addressHint && left.requestedBytes == right.requestedBytes;
}

// 输入旧代和可证交集，仅扣除已有分片；原准入正文以及未相交字节保持不变。
void Subtract(NativeMappingAdmissionRecord& record, NativeMappingSpan removed, NativeMappingReason reason)
{
    std::vector<NativeMappingSpan> retained; // 本次事务完成后才替换活动分片。
    for (const auto& span : record.currentRanges)
    {
        const auto overlap = Intersection(span, removed); // 不能用原请求长度跨越未知空洞。
        if (!overlap)
        {
            RequireRoom(retained);
            retained.push_back(span);
            continue;
        }
        if (overlap->base > span.base)
        {
            RequireRoom(retained);
            retained.push_back({span.base, overlap->base - span.base});
        }
        const auto after = overlap->base + overlap->bytes; // 已验证交集末端无溢出。
        if (after < span.base + span.bytes)
        {
            RequireRoom(retained);
            retained.push_back({after, span.base + span.bytes - after});
        }
        record.reason = reason;
    }
    record.currentRanges.swap(retained);
}

struct ScopeMatch {
    bool relevant = false; // 可能影响此登记代，不能因范围缺证而当作无关。
    bool exact = false; // 只表示可证定位旧登记交集，不表示已知完整系统释放长度。
    NativeMappingSpan intersection; // 始终限制在原登记范围内。
};

// 输入原登记与有证据的allocation起点；新起点落在旧范围内时只能说明旧身份不再可靠。
ScopeMatch NamedAllocation(const NativeMappingAdmissionRecord& record, std::uint64_t base)
{
    if (base == record.fact.allocationBase)
    {
        return {true, true, record.fact.range};
    }
    if (base && (Contains(record.fact.range, {base, 1}) ||
        (record.fact.allocationExtent && Contains(*record.fact.allocationExtent, {base, 1}))))
    {
        return {true, false, record.fact.range}; // AllocationBase变化不是继续沿用旧代的理由。
    }
    return {};
}

// 输入旧登记及可信原生命周期值，只解释本模块四种生命周期，不另写AAIM1 decoder。
ScopeMatch Affected(const NativeMappingAdmissionRecord& record, const NativeMappingLifecycleFact& fact)
{
    const auto& admitted = record.fact; // 原allocation/view及可信页大小均来自准入事实。
    if (fact.kind != NativeMappingLifecycleKind::Release && fact.kind != NativeMappingLifecycleKind::Unmap &&
        fact.kind != NativeMappingLifecycleKind::Decommit && fact.kind != NativeMappingLifecycleKind::LoaderUnload)
    {
        return {true, false, admitted.range}; // 未支持的kind不降级解释成decommit。
    }
    if (fact.actualRange)
    {
        if (!ValidSpan(*fact.actualRange))
        {
            return {true, false, admitted.range};
        }
        const auto overlap = Intersection(admitted.range, *fact.actualRange); // 实际范围只与旧登记求交。
        if (!overlap)
        {
            return {};
        }
        const bool sameAllocation = !fact.allocationBase || *fact.allocationBase == admitted.allocationBase;
        return {true, sameAllocation, *overlap};
    }
    const bool differentAllocation = fact.allocationBase && *fact.allocationBase != admitted.allocationBase;
    if (differentAllocation && fact.kind != NativeMappingLifecycleKind::Decommit)
    {
        if (fact.addressHint && (Contains(admitted.range, {*fact.addressHint, 1}) ||
            (admitted.allocationExtent && Contains(*admitted.allocationExtent, {*fact.addressHint, 1}))))
        {
            return {true, false, admitted.range}; // 已知不同allocation却与旧范围相交，旧代不得继续授权。
        }
        const auto named = NamedAllocation(record, *fact.allocationBase); // 也检查新base本身是否落入旧登记。
        if (named.relevant)
        {
            return {true, false, admitted.range};
        }
        return {};
    }
    if (fact.kind == NativeMappingLifecycleKind::LoaderUnload)
    {
        const auto base = fact.allocationBase ? fact.allocationBase : fact.addressHint; // 原loader事件基址。
        return base ? NamedAllocation(record, *base) :
            ScopeMatch{true, false, admitted.range};
    }
    if (fact.kind == NativeMappingLifecycleKind::Unmap)
    {
        if (fact.allocationBase)
        {
            return {true, true, admitted.range}; // 调用方已用原视图事实证明所属allocation，非事后同址查询。
        }
        if (!fact.addressHint || !*fact.addressHint)
        {
            return {true, false, admitted.range};
        }
        const NativeMappingSpan point{*fact.addressHint, 1}; // Unmap可输入view内任意地址。
        if (admitted.allocationExtent)
        {
            return {Contains(*admitted.allocationExtent, point), true, admitted.range};
        }
        if (*fact.addressHint == admitted.allocationBase || Contains(admitted.range, point))
        {
            return {true, true, admitted.range};
        }
        return {true, false, admitted.range}; // 未冻结完整view时，不能以不在某张登记页为由排除同view。
    }
    if (fact.kind == NativeMappingLifecycleKind::Release)
    {
        if (fact.addressHint && *fact.addressHint && fact.requestedBytes && *fact.requestedBytes == 0)
        {
            // MEM_RELEASE的原base及size0可定位整旧allocation；不同allocation不受此事实影响。
            return NamedAllocation(record, *fact.addressHint);
        }
        if (fact.addressHint && admitted.allocationExtent &&
            !Contains(*admitted.allocationExtent, {*fact.addressHint, 1}))
        {
            return {};
        }
        return {true, false, admitted.range};
    }
    if (!fact.addressHint || !*fact.addressHint || !fact.requestedBytes)
    {
        return {true, false, admitted.range};
    }
    if (*fact.requestedBytes == 0)
    {
        // size0且原allocation base：整区decommit，不需要虚构长度，也不触及其它allocation。
        const auto named = NamedAllocation(record, *fact.addressHint);
        return named.relevant && differentAllocation ? ScopeMatch{true, false, admitted.range} : named;
    }
    const NativeMappingSpan requested{*fact.addressHint, *fact.requestedBytes}; // 保留原字节请求，不伪称实际输出。
    if (!ValidSpan(requested))
    {
        return {true, false, admitted.range};
    }
    if (!admitted.pageSize)
    {
        if (admitted.allocationExtent && !Intersection(requested, *admitted.allocationExtent))
        {
            return {};
        }
        return {true, false, admitted.range}; // 无可信页大小时不能按4096或精确请求字节保留邻接页资格。
    }
    const auto start = requested.base - requested.base % admitted.pageSize; // 原页大小下的首个相交页。
    const auto end = requested.base + requested.bytes; // ValidSpan已检查原字节末端。
    const auto remainder = end % admitted.pageSize; // 非零时末端所在页也受影响。
    const auto padding = remainder ? admitted.pageSize - remainder : 0; // 只用于可表示的向上取整。
    if (padding > UINT64_MAX - end)
    {
        return {true, false, admitted.range};
    }
    const auto clippedStart = (std::max)(admitted.range.base, start); // 允许计算页0边界，但不扩张原非零登记。
    const auto clippedEnd = (std::min)(admitted.range.base + admitted.range.bytes, end + padding);
    return clippedEnd > clippedStart ? ScopeMatch{true, !differentAllocation,
        {clippedStart, clippedEnd - clippedStart}} : ScopeMatch{};
}
} // namespace

// 窄查询键命中后比较完整原事件/请求/修订/查询时间，缺失字段与真实0分别保留。
bool NativeMappingOwnerLocalCoordinate::operator==(const NativeMappingOwnerLocalCoordinate& other) const
{
    return event == other.event && requestId == other.requestId && requestRevision == other.requestRevision &&
        querySequence == other.querySequence && queryInterval.has_value() == other.queryInterval.has_value() &&
        (!queryInterval || SameTime(*queryInterval, *other.queryInterval));
}

NativeMappingAdmissionLedger::NativeMappingAdmissionLedger(NativeMappingLedgerIdentity identity)
    : identity_(std::move(identity))
{
    if (!ValidIdentity(identity_))
    {
        throw std::invalid_argument("native-mapping-admission-strong-identity-required");
    }
}

// 只交换标准拥有型容器；所有可能分配的工作均已在草稿内完成。
void NativeMappingAdmissionLedger::State::Swap(State& other) noexcept
{
    std::swap(generation, other.generation);
    std::swap(latestOwnerQuery, other.latestOwnerQuery);
    admissions.swap(other.admissions);
    lifecycles.swap(other.lifecycles);
    facts.swap(other.facts);
    generations.swap(other.generations);
}

// 坐标类型先隔离；归档按原raw/event定位，本地按实际查询或原事件定位，命中后仍核完整正文。
std::optional<NativeMappingAdmissionLedger::FactKey> NativeMappingAdmissionLedger::Key(
    const NativeMappingFactCoordinate& coordinate) const
{
    if (const auto* local = std::get_if<NativeMappingOwnerLocalCoordinate>(&coordinate))
    {
        const auto* owner = std::get_if<NativeMappingOwnerLocalIdentity>(&identity_);
        if (!owner || local->event.backendInstanceId != owner->owner.backendInstanceId || !local->event.serial ||
            (local->requestRevision && local->requestId.empty()) ||
            (local->querySequence && !*local->querySequence))
        {
            return std::nullopt;
        }
        if (local->querySequence)
        {
            return FactKey{CoordinateKind::OwnerLocalQuery, local->event.backendInstanceId, std::string{},
                *local->querySequence, 0}; // 查询流水定位原事实，事件/请求异文不能另开一个键。
        }
        return FactKey{CoordinateKind::OwnerLocalEvent, local->event.backendInstanceId, std::string{},
            local->event.serial, 0}; // 无查询的原生命周期事件只能撤资格，不能用于Admit。
    }
    const auto* archived = std::get_if<NativeMappingArchivedIdentity>(&identity_);
    const auto* evidence = std::get_if<d::EvidenceRef>(&coordinate);
    if (!archived || !evidence || evidence->projectId != archived->projectId ||
        evidence->sampleId != archived->owner.sampleId || evidence->sourceId.empty() ||
        evidence->sourceEpoch.empty() || (evidence->eventOrdinal && !*evidence->eventOrdinal))
    {
        return std::nullopt;
    }
    if (evidence->raw)
    {
        if (!evidence->raw->segmentOrdinal || !evidence->raw->sequence)
        {
            return std::nullopt;
        }
        return FactKey{CoordinateKind::ArchivedRaw, evidence->sourceId, evidence->sourceEpoch,
            evidence->raw->segmentOrdinal, evidence->raw->sequence};
    }
    if (evidence->eventOrdinal)
    {
        return FactKey{CoordinateKind::ArchivedEvent, evidence->sourceId, evidence->sourceEpoch,
            *evidence->eventOrdinal, 0};
    }
    return std::nullopt;
}

NativeMappingDecision NativeMappingAdmissionLedger::Decide(const NativeMappingAdmissionRecord& record,
    NativeMappingSpan range)
{
    NativeMappingDecision result; // 三种资格缺省全部关闭，保护责任由原事实独立带出。
    result.generation = record.generation;
    result.protectionRecoveryUnresolved = record.generation && record.fact.protectionRecoveryUnresolved;
    result.scope = record.generation ? DecisionScope(record.fact.identity) : NativeMappingDecisionScope::None;
    result.reason = record.reason;
    if (!record.generation)
    {
        result.qualification = NativeMappingQualification::Rejected;
    }
    else if (record.conflicted)
    {
        result.qualification = NativeMappingQualification::Conflict;
        result.reason = NativeMappingReason::FactConflict;
    }
    else if (record.uncertain)
    {
        result.qualification = NativeMappingQualification::Unknown;
    }
    else if (!ValidSpan(range) || !std::any_of(record.currentRanges.begin(), record.currentRanges.end(),
        [&](const auto& current) { return Contains(current, range); }))
    {
        result.qualification = NativeMappingQualification::Invalidated;
        if (result.reason == NativeMappingReason::None)
        {
            result.reason = NativeMappingReason::OutsideCurrentRange;
        }
    }
    else
    {
        result.qualification = NativeMappingQualification::Authorized;
        result.reason = NativeMappingReason::None;
        result.executionAuthorized = result.acknowledgementEligible = result.contentCacheEligible = true;
    }
    return result;
}

// 同键异文污染原版本及所有可能受两份正文影响的旧代；原正文和恢复责任均不删除。
void NativeMappingAdmissionLedger::Poison(State& state, const FactSlot& original,
    const NativeMappingAdmissionFact* admission, NativeMappingLifecycleRecord* lifecycle)
{
    if (original.admission)
    {
        state.admissions.at(original.index).conflicted = true;
    }
    else
    {
        auto& prior = state.lifecycles.at(original.index); // 原冲突生命周期正文也永久留下标记。
        prior.qualification = NativeMappingQualification::Conflict;
        prior.reason = NativeMappingReason::FactConflict;
    }
    for (auto& record : state.admissions)
    {
        if (!record.generation)
        {
            continue;
        }
        const bool oldAffected = original.admission
            ? Intersection(record.fact.range, state.admissions.at(original.index).fact.range).has_value()
            : Affected(record, state.lifecycles.at(original.index).fact).relevant;
        const bool newAffected = admission ? Intersection(record.fact.range, admission->range).has_value() :
            lifecycle && Affected(record, lifecycle->fact).relevant;
        if (!oldAffected && !newAffected)
        {
            continue;
        }
        record.conflicted = true;
        record.reason = NativeMappingReason::FactConflict;
        if (lifecycle)
        {
            RequireRoom(lifecycle->invalidations);
            lifecycle->invalidations.push_back({record.fact.range, Decide(record, record.fact.range)});
        }
    }
    if (lifecycle)
    {
        lifecycle->qualification = NativeMappingQualification::Conflict;
        lifecycle->reason = NativeMappingReason::FactConflict;
    }
}

NativeMappingAdmissionResult NativeMappingAdmissionLedger::Admit(const NativeMappingAdmissionFact& fact)
{
    State staged = state_; // 任何容器分配失败均只破坏本次草稿，原账与高水位保持不变。
    NativeMappingAdmissionRecord record; // 原始正文按值保存，即使本次接纳被拒绝。
    record.fact = fact;
    const auto key = Key(fact.evidence); // 不用sourceSequence代替可回读坐标。
    const auto* local = std::get_if<NativeMappingOwnerLocalCoordinate>(&fact.evidence); // 本地准入额外要求真实查询及原请求。
    if (fact.identity != identity_)
    {
        record.reason = NativeMappingReason::IdentityMismatch;
    }
    else if (!TrustedFact(fact.identity, fact.trust))
    {
        record.reason = NativeMappingReason::UnverifiedFact;
    }
    else if (!key || (local && (!local->querySequence || local->requestId.empty())))
    {
        record.reason = NativeMappingReason::InvalidCoordinate;
    }
    else if (!ValidSpan(fact.range) || !ValidType(fact.type) || !fact.allocationBase ||
        fact.allocationBase > fact.range.base || (fact.allocationExtent &&
            (fact.allocationExtent->base != fact.allocationBase || !Contains(*fact.allocationExtent, fact.range))))
    {
        record.reason = NativeMappingReason::InvalidRange;
    }
    if (record.reason != NativeMappingReason::None)
    {
        if (record.reason == NativeMappingReason::InvalidRange && key)
        {
            const auto original = staged.facts.find(*key); // 可信同坐标异文不能因第二份范围非法就放过原资格。
            if (original != staged.facts.end())
            {
                const auto slot = original->second;
                original->second.conflicted = true;
                Poison(staged, slot, &fact, nullptr);
                record.conflicted = true;
                record.reason = NativeMappingReason::FactConflict;
            }
        }
        const auto decision = Decide(record, fact.range); // 被拒事实不取得代次或恢复资格。
        RequireRoom(staged.admissions);
        staged.admissions.push_back(std::move(record));
        state_.Swap(staged);
        return {decision, false};
    }
    const auto found = staged.facts.find(*key); // 命中窄坐标后仍比较完整正文。
    if (found != staged.facts.end() && found->second.admission &&
        SameAdmission(staged.admissions.at(found->second.index).fact, fact))
    {
        return {Decide(staged.admissions.at(found->second.index), fact.range), true};
    }
    if (staged.generation == UINT64_MAX)
    {
        throw std::overflow_error("native-mapping-admission-generation-overflow");
    }
    record.generation = ++staged.generation;
    if (!ValidTime(FactClock(fact)))
    {
        record.uncertain = true;
        record.reason = NativeMappingReason::UnorderedFact;
    }
    if (found == staged.facts.end() && !AdvanceOwnerQuery(staged.latestOwnerQuery, fact.evidence))
    {
        record.uncertain = true;
        record.reason = NativeMappingReason::UnorderedFact; // 查询流水回退不能因原时间表面在后而取得新资格。
    }
    RequireRoom(record.currentRanges);
    record.currentRanges.push_back(fact.range);
    const auto index = staged.admissions.size(); // 新代对应本对象历史下标，不持有外部引用。
    if (found == staged.facts.end())
    {
        for (auto& prior : staged.admissions)
        {
            if (!prior.generation || !Intersection(prior.fact.range, fact.range))
            {
                continue;
            }
            if (prior.conflicted || (prior.uncertain && prior.reason == NativeMappingReason::FactConflict))
            {
                record.uncertain = true; // 换新事实坐标不能洗掉相交范围已有的永久冲突。
                record.reason = NativeMappingReason::FactConflict;
            }
            if (Before(FactClock(prior.fact), FactClock(fact)))
            {
                Subtract(prior, fact.range, NativeMappingReason::Superseded);
            }
            else
            {
                prior.uncertain = record.uncertain = true; // 迟到准入或跨域不能按本次到达先后认新映射。
                prior.reason = NativeMappingReason::UnorderedFact;
                if (record.reason != NativeMappingReason::FactConflict)
                {
                    record.reason = NativeMappingReason::UnorderedFact;
                }
            }
        }
        for (const auto& prior : staged.lifecycles)
        {
            if (prior.qualification == NativeMappingQualification::Rejected || !Affected(record, prior.fact).relevant)
            {
                continue;
            }
            if (prior.qualification == NativeMappingQualification::Conflict ||
                !Before(FactClock(prior.fact), FactClock(fact)))
            {
                record.uncertain = true;
                if (prior.qualification == NativeMappingQualification::Conflict)
                {
                    record.reason = NativeMappingReason::FactConflict;
                }
                else if (record.reason != NativeMappingReason::FactConflict)
                {
                    record.reason = NativeMappingReason::UnorderedFact;
                }
            }
        }
    }
    RequireRoom(staged.admissions);
    staged.admissions.push_back(std::move(record));
    RequireRoom(staged.generations);
    staged.generations.emplace(staged.generation, index);
    if (found != staged.facts.end())
    {
        const auto original = found->second; // 冲突分支保留首次正文及所有后来冲突版本。
        found->second.conflicted = true;
        Poison(staged, original, &fact, nullptr);
    }
    else
    {
        RequireRoom(staged.facts);
        staged.facts.emplace(*key, FactSlot{true, index, false});
    }
    const auto decision = Decide(staged.admissions.at(index), fact.range); // 在提交前构造最终值型回执。
    state_.Swap(staged);
    return {decision, false};
}

NativeMappingLifecycleResult NativeMappingAdmissionLedger::Observe(const NativeMappingLifecycleFact& fact)
{
    State staged = state_; // 失效及其决定也是同一纯值事务，异常时不发布部分撤资格。
    NativeMappingLifecycleRecord record; // 原始失败/未知/冲突正文全部保留。
    record.fact = fact;
    const auto key = Key(fact.evidence); // 与准入共用来源坐标空间，跨种类同键也必须冲突。
    if (fact.identity != identity_)
    {
        record.qualification = NativeMappingQualification::Rejected;
        record.reason = NativeMappingReason::IdentityMismatch;
    }
    else if (!TrustedFact(fact.identity, fact.trust))
    {
        record.qualification = NativeMappingQualification::Rejected;
        record.reason = NativeMappingReason::UnverifiedFact;
    }
    else if (!key)
    {
        record.qualification = NativeMappingQualification::Rejected;
        record.reason = NativeMappingReason::InvalidCoordinate;
    }
    const auto index = staged.lifecycles.size(); // 拒绝与有效事实都具有历史正文下标。
    if (record.qualification == NativeMappingQualification::Rejected)
    {
        RequireRoom(staged.lifecycles);
        staged.lifecycles.push_back(std::move(record));
        state_.Swap(staged);
        return {index, false};
    }
    const auto found = staged.facts.find(*key); // 一次事实原文重复不会产生第二次失效副作用。
    if (found != staged.facts.end() && !found->second.admission &&
        SameLifecycle(staged.lifecycles.at(found->second.index).fact, fact))
    {
        return {found->second.index, true};
    }
    const bool queryOrdered = found != staged.facts.end() ||
        AdvanceOwnerQuery(staged.latestOwnerQuery, fact.evidence); // 高水位也随同一事务提交。
    if (found != staged.facts.end())
    {
        const auto original = found->second; // 失败结果与成功结果同键互换也属于冲突。
        found->second.conflicted = true;
        Poison(staged, original, nullptr, &record);
    }
    else if (fact.outcome == d::Outcome::Failed)
    {
        record.qualification = NativeMappingQualification::Rejected;
        record.reason = NativeMappingReason::OperationFailed;
    }
    else
    {
        record.qualification = NativeMappingQualification::Invalidated;
        if (fact.outcome != d::Outcome::Succeeded || !ValidTime(FactClock(fact)) || !queryOrdered)
        {
            record.qualification = NativeMappingQualification::Unknown;
            record.reason = fact.outcome != d::Outcome::Succeeded ? NativeMappingReason::OutcomeUnknown :
                NativeMappingReason::UnorderedFact;
        }
        for (auto& admitted : staged.admissions)
        {
            if (!admitted.generation || admitted.currentRanges.empty())
            {
                continue;
            }
            const auto scope = Affected(admitted, fact); // 原登记之外不制造新的物理释放范围。
            if (!scope.relevant)
            {
                continue;
            }
            if (fact.outcome == d::Outcome::Succeeded && scope.exact && queryOrdered &&
                Before(FactClock(admitted.fact), FactClock(fact)))
            {
                Subtract(admitted, scope.intersection, NativeMappingReason::LifecycleEnded);
            }
            else
            {
                admitted.uncertain = true;
                admitted.reason = fact.outcome != d::Outcome::Succeeded ? NativeMappingReason::OutcomeUnknown :
                    scope.exact ? NativeMappingReason::UnorderedFact : NativeMappingReason::ScopeUnknown;
                record.qualification = NativeMappingQualification::Unknown;
                record.reason = admitted.reason;
            }
            RequireRoom(record.invalidations);
            record.invalidations.push_back({scope.intersection, Decide(admitted, scope.intersection)});
        }
    }
    RequireRoom(staged.lifecycles);
    staged.lifecycles.push_back(std::move(record));
    if (found == staged.facts.end())
    {
        RequireRoom(staged.facts);
        staged.facts.emplace(*key, FactSlot{false, index, false});
    }
    state_.Swap(staged);
    return {index, false};
}

NativeMappingDecision NativeMappingAdmissionLedger::Check(const NativeMappingLedgerIdentity& identity,
    std::uint64_t generation, NativeMappingSpan range) const
{
    if (identity != identity_)
    {
        return {generation, NativeMappingQualification::Rejected, NativeMappingReason::IdentityMismatch};
    }
    const auto found = state_.generations.find(generation); // 查历史代，不以相同地址重选其它代。
    return found == state_.generations.end() ? NativeMappingDecision{generation,
        NativeMappingQualification::NotFound, NativeMappingReason::GenerationNotFound} :
        Decide(state_.admissions.at(found->second), range);
}

NativeMappingDecision NativeMappingAdmissionLedger::Current(const NativeMappingLedgerIdentity& identity,
    NativeMappingSpan range) const
{
    if (identity != identity_)
    {
        return {0, NativeMappingQualification::Rejected, NativeMappingReason::IdentityMismatch};
    }
    if (!ValidSpan(range))
    {
        return {0, NativeMappingQualification::Rejected, NativeMappingReason::InvalidRange};
    }
    NativeMappingDecision result; // 无覆盖时不按最近generation或相邻范围猜测。
    bool hasCandidate = false;
    bool ambiguous = false;
    bool recoveryUnresolved = false; // 即使第三条记录才有债，也必须完整汇总。
    for (const auto& record : state_.admissions)
    {
        if (!record.generation || !Intersection(record.fact.range, range))
        {
            continue;
        }
        recoveryUnresolved = recoveryUnresolved || record.fact.protectionRecoveryUnresolved;
        if (!std::any_of(record.currentRanges.begin(), record.currentRanges.end(),
            [&](const auto& span) { return Intersection(span, range).has_value(); }))
        {
            continue;
        }
        const auto candidate = Decide(record, range); // 部分覆盖也不能拼成一次跨代完整准入。
        if (hasCandidate)
        {
            ambiguous = true;
        }
        else
        {
            result = candidate;
            hasCandidate = true;
        }
    }
    if (ambiguous)
    {
        return {0, NativeMappingQualification::Unknown, NativeMappingReason::UnorderedFact,
            false, false, false, recoveryUnresolved, DecisionScope(identity_)};
    }
    result.protectionRecoveryUnresolved = recoveryUnresolved;
    result.scope = DecisionScope(identity_);
    return result;
}

std::optional<NativeMappingAdmissionRecord> NativeMappingAdmissionLedger::HistoryGeneration(std::uint64_t generation) const
{
    const auto found = state_.generations.find(generation); // 返回拥有型快照，副本不指向原账本容器。
    return found == state_.generations.end() ? std::nullopt :
        std::optional<NativeMappingAdmissionRecord>{state_.admissions.at(found->second)};
}

std::optional<NativeMappingContentKey> NativeMappingAdmissionLedger::ContentKey(const NativeMappingLedgerIdentity& identity,
    std::uint64_t generation, NativeMappingSpan range) const
{
    if (!Check(identity, generation, range).contentCacheEligible)
    {
        return std::nullopt;
    }
    return NativeMappingContentKey{identity_, generation, range};
}

const std::deque<NativeMappingAdmissionRecord>& NativeMappingAdmissionLedger::AdmissionHistory() const noexcept
{
    return state_.admissions;
}

const std::deque<NativeMappingLifecycleRecord>& NativeMappingAdmissionLedger::LifecycleHistory() const noexcept
{
    return state_.lifecycles;
}

std::uint64_t NativeMappingAdmissionLedger::LastGeneration() const noexcept
{
    return state_.generation;
}

} // namespace ks::cli::behavior_analysis::control
