#include "NativeSectionAliasAssociation.h"

#include <algorithm>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {

using Truth = NativeSectionAliasTruth;
using Status = NativeSectionAliasStatus;
using Time = NativeSectionAliasTime;
using View = NativeSectionAliasViewFact;
using Key = NativeSectionAliasViewKey;

bool ValidTruth(Truth value) noexcept
{
    return value == Truth::Unknown || value == Truth::Yes || value == Truth::No;
}

bool ValidKey(const Key& key) noexcept
{
    return key.process.pid && key.process.creationFileTime && !key.instanceId.empty() && key.generation;
}

// 纯值接口不替代归档认证；至少保留一个可回查位置，sourceSequence不能独自充当原坐标。
bool ValidRef(const SampleScope& scope, const EvidenceRef& ref) noexcept
{
    return !scope.projectId.empty() && !scope.sampleId.empty() && !scope.machineId.empty() &&
        !scope.bootId.empty() && ref.projectId == scope.projectId && ref.sampleId == scope.sampleId &&
        !ref.sourceId.empty() && !ref.sourceEpoch.empty() && (ref.raw || ref.eventOrdinal) &&
        (!ref.raw || (ref.raw->segmentOrdinal && ref.raw->sequence)) &&
        (!ref.eventOrdinal || *ref.eventOrdinal != 0);
}

bool ValidRef(const SampleScope& scope, const std::optional<EvidenceRef>& ref) noexcept
{
    return !ref || ValidRef(scope, *ref);
}

bool ValidTime(const SampleScope& scope, const Time& time) noexcept
{
    return time.earliest <= time.latest && ValidRef(scope, time.proof);
}

bool SameSource(const EvidenceRef& a, const EvidenceRef& b) noexcept
{
    return a.projectId == b.projectId && a.sampleId == b.sampleId &&
        a.sourceId == b.sourceId && a.sourceEpoch == b.sourceEpoch;
}

// 同一raw或事件位置的附属元数据不同属于冲突，不能通过改sourceSequence等字段逃过幂等检查。
bool SameLocation(const EvidenceRef& a, const EvidenceRef& b) noexcept
{
    return SameSource(a, b) && ((a.raw && b.raw && a.raw == b.raw) ||
        (a.eventOrdinal && b.eventOrdinal && a.eventOrdinal == b.eventOrdinal));
}

bool Add(std::uint64_t base, std::uint64_t bytes, std::uint64_t& end) noexcept
{
    if (bytes > (std::numeric_limits<std::uint64_t>::max)() - base) return false;
    end = base + bytes;
    return true;
}

Status ValidRange(std::uint64_t base, std::uint64_t bytes) noexcept
{
    std::uint64_t end = 0;
    if (!bytes) return Status::InvalidInput;
    return Add(base, bytes, end) ? Status::Accepted : Status::ArithmeticOverflow;
}

bool Intersect(std::uint64_t a, std::uint64_t aEnd, std::uint64_t b, std::uint64_t bEnd,
    std::uint64_t& start, std::uint64_t& end) noexcept
{
    start = (std::max)(a, b);
    end = (std::min)(aEnd, bEnd);
    return start < end;
}

bool Comparable(const Time& a, const Time& b) noexcept
{
    return a.verified && b.verified && a.proof && b.proof &&
        !a.domain.empty() && a.domain == b.domain;
}

// 时间区间相接/重叠只能给Unknown；缺证明时即便数值明显先后也不排序。
Truth Before(const Time& a, const Time& b) noexcept
{
    if (!Comparable(a, b)) return Truth::Unknown;
    if (a.latest < b.earliest) return Truth::Yes;
    if (a.earliest > b.latest) return Truth::No;
    return Truth::Unknown;
}

Truth All(Truth a, Truth b) noexcept
{
    if (a == Truth::No || b == Truth::No) return Truth::No;
    return a == Truth::Yes && b == Truth::Yes ? Truth::Yes : Truth::Unknown;
}

Truth Proven(Truth value, const std::optional<EvidenceRef>& proof, bool validated) noexcept
{
    return proof && validated ? value : Truth::Unknown;
}

bool SamePair(const NativeSectionAliasObjectFact& a, const NativeSectionAliasObjectFact& b) noexcept
{
    return (a.first == b.first && a.second == b.second) || (a.first == b.second && a.second == b.first);
}

bool IsPair(const NativeSectionAliasObjectFact& object, const Key& a, const Key& b) noexcept
{
    return (object.first == a && object.second == b) || (object.first == b && object.second == a);
}

Truth ObjectResult(const NativeSectionAliasObjectFact& fact) noexcept
{
    return fact.sourceValidated && fact.heldReferencesCompared && !fact.referenceDomain.empty() &&
        !fact.firstReferenceId.empty() && !fact.secondReferenceId.empty() ? fact.sameObject : Truth::Unknown;
}

bool OverlappingViews(const View& a, const View& b) noexcept
{
    if (a.key.process != b.key.process || a.key == b.key) return false;
    // 原事实接纳时已逐一检查端点；这里只做已验证范围的相交比较。
    return a.base < b.base + b.bytes && b.base < a.base + a.bytes;
}

// 内部存储辅助只服务这些具体事实。先保正文再报接纳；容量/分配失败不删除任何历史。
template<class Records, class Fact>
Status Append(Records& records, const Fact& fact, bool conflict) noexcept
{
    if (records.size() == records.max_size()) return Status::CapacityExceeded;
    try {
        typename Records::value_type record{fact};
        record.conflict = conflict;
        records.push_back(std::move(record));
        return conflict ? Status::Conflict : Status::Accepted;
    }
    catch (const std::length_error&) { return Status::CapacityExceeded; }
    catch (const std::bad_alloc&) { return Status::ResourceFailure; }
}

template<class Records, class Fact>
Status StoreByEvidence(Records& records, const Fact& fact) noexcept
{
    bool duplicate = false, conflict = false;
    for (auto& old : records) {
        if (!SameLocation(old.fact.evidence, fact.evidence)) continue;
        if (old.fact == fact) duplicate = true;
        else old.conflict = true;
        conflict = conflict || old.conflict;
    }
    if (conflict) {
        for (auto& old : records) {
            if (SameLocation(old.fact.evidence, fact.evidence)) old.conflict = true;
        }
    }
    if (duplicate) return conflict ? Status::Conflict : Status::Duplicate;
    return Append(records, fact, conflict);
}

bool StorageFailed(Status status) noexcept
{
    return status == Status::CapacityExceeded || status == Status::ResourceFailure;
}

Status Validate(const SampleScope& scope, const View& fact) noexcept
{
    if (!ValidRef(scope, fact.evidence) || !ValidKey(fact.key) || !fact.sourceSession ||
        !fact.mapSucceeded || !fact.base || !ValidTruth(fact.binding) || !ValidTruth(fact.continuity) ||
        !ValidTruth(fact.sharedBacking) || !ValidRef(scope, fact.bindingProof) ||
        !ValidRef(scope, fact.continuityProof) || !ValidRef(scope, fact.sharingProof) ||
        !ValidTime(scope, fact.mappedAt)) return Status::InvalidInput;
    const auto range = ValidRange(fact.base, fact.bytes);
    if (range != Status::Accepted) return range;
    return fact.sectionOffset ? ValidRange(*fact.sectionOffset, fact.bytes) : Status::Accepted;
}

// 数值投影与同对象证明分开：有offset也可能是不同节，不能从计算成功授予传播结论。
Status Project(NativeSectionAliasAssociation& out) noexcept
{
    if (!out.localView || !out.remoteView) return Status::Accepted;
    const auto& local = *out.localView;
    const auto& remote = *out.remoteView;
    if (!local.sectionOffset || !remote.sectionOffset) return Status::Accepted;
    std::uint64_t localEnd = 0, remoteEnd = 0, writeEnd = 0, remoteSectionEnd = 0;
    if (!Add(local.base, local.bytes, localEnd) || !Add(remote.base, remote.bytes, remoteEnd) ||
        !Add(out.write.address, out.write.bytes, writeEnd) ||
        !Add(*remote.sectionOffset, remote.bytes, remoteSectionEnd)) return Status::ArithmeticOverflow;
    std::uint64_t start = 0, end = 0;
    out.offsetProjection = Truth::No;
    out.executionOverlaps = Truth::No;
    if (!Intersect(local.base, localEnd, out.write.address, writeEnd, start, end)) return Status::Accepted;
    std::uint64_t sectionStart = 0, sectionEnd = 0;
    if (!Add(*local.sectionOffset, start - local.base, sectionStart) ||
        !Add(sectionStart, end - start, sectionEnd)) return Status::ArithmeticOverflow;
    if (!Intersect(sectionStart, sectionEnd, *remote.sectionOffset, remoteSectionEnd, start, end))
        return Status::Accepted;
    std::uint64_t localStart = 0, remoteStart = 0, projectedEnd = 0;
    if (!Add(local.base, start - *local.sectionOffset, localStart) ||
        !Add(remote.base, start - *remote.sectionOffset, remoteStart) ||
        !Add(remoteStart, end - start, projectedEnd)) return Status::ArithmeticOverflow;
    out.localIntersection = NativeSectionAliasRange{localStart, end - start};
    out.sectionIntersection = NativeSectionAliasRange{start, end - start};
    out.remoteIntersection = NativeSectionAliasRange{remoteStart, end - start};
    out.offsetProjection = Truth::Yes;
    const auto ip = out.execution.instructionAddress;
    out.executionOverlaps = ip >= remoteStart && ip < projectedEnd && ip < remoteEnd ? Truth::Yes : Truth::No;
    return Status::Accepted;
}

void Finish(NativeSectionAliasAssociation& out) noexcept
{
    auto note = [&](Truth truth, std::uint64_t bit) { if (truth == Truth::Unknown) out.gaps |= bit; };
    note(out.sameObject, SectionAliasObjectUnknown);
    note(out.offsetProjection, SectionAliasOffsetUnknown);
    note(out.sourceEvidence, SectionAliasUnvalidated);
    note(out.strongThreads, SectionAliasThreadUnknown);
    note(out.viewBinding, SectionAliasBindingUnknown);
    note(out.viewContinuity, SectionAliasContinuityUnknown);
    note(out.sharedBacking, SectionAliasSharingUnknown);
    note(out.ordered, SectionAliasClockUnknown);
    note(out.contentContinuity, SectionAliasContentUnknown);
    note(out.writeObserved, SectionAliasWriteUnknown);
    note(out.executionObserved, SectionAliasExecutionUnknown);
    if (out.instructionCompleted != Truth::Yes) out.gaps |= SectionAliasExecutionUnknown;
    if (out.conflicted) out.gaps |= SectionAliasConflict;
    if (out.ended) out.gaps |= SectionAliasEnded;
    Truth result = Truth::Yes;
    for (const auto fact : {out.sameObject, out.offsetProjection, out.executionOverlaps, out.sourceEvidence,
        out.strongThreads, out.viewBinding, out.viewContinuity, out.sharedBacking, out.ordered,
        out.contentContinuity, out.writeObserved, out.executionObserved, out.instructionCompleted}) {
        result = All(result, fact);
    }
    // 退役/冲突/不明重映射只撤资格，不倒写成“历史上绝未传播”。因果结论始终不由本模块授予。
    out.aliasPropagation = out.conflicted || out.ended || (out.gaps & SectionAliasAmbiguousRemap)
        ? Truth::Unknown : result;
}

} // namespace

NativeSectionAliasAssociations::NativeSectionAliasAssociations(SampleScope scope) : scope_(std::move(scope)) {}

Status NativeSectionAliasAssociations::ObserveView(const View& fact) noexcept
{
    if (historyStatus_ != Status::Accepted) return historyStatus_;
    const auto valid = Validate(scope_, fact);
    if (valid != Status::Accepted) return valid;
    bool duplicate = false, conflict = false;
    for (auto& old : views_) {
        if (old.fact.key != fact.key && !SameLocation(old.fact.evidence, fact.evidence)) continue;
        if (old.fact == fact) duplicate = true;
        else old.conflict = true;
        conflict = conflict || old.conflict;
    }
    if (conflict) {
        for (auto& old : views_) {
            if (old.fact.key == fact.key || SameLocation(old.fact.evidence, fact.evidence)) old.conflict = true;
        }
    }
    if (duplicate) return conflict ? Status::Conflict : Status::Duplicate;
    const auto status = Append(views_, fact, conflict);
    if (StorageFailed(status)) { historyStatus_ = status; return status; }
    auto& added = views_.back();
    for (const auto& end : ends_) {
        if (end.fact.view != added.fact.key) continue;
        added.ended = true;
        added.conflict = added.conflict || end.conflict;
    }
    for (auto& old : views_) {
        if (!OverlappingViews(old.fact, added.fact)) continue;
        if (old.fact.sourceValidated && added.fact.sourceValidated &&
            Before(old.fact.mappedAt, added.fact.mappedAt) == Truth::Yes) old.ended = true;
        else if (old.fact.sourceValidated && added.fact.sourceValidated &&
            Before(added.fact.mappedAt, old.fact.mappedAt) == Truth::Yes) added.ended = true;
        else { old.ambiguousRemap = true; added.ambiguousRemap = true; }
    }
    return status;
}

Status NativeSectionAliasAssociations::ObserveObject(const NativeSectionAliasObjectFact& fact) noexcept
{
    if (historyStatus_ != Status::Accepted) return historyStatus_;
    if (!ValidRef(scope_, fact.evidence) || !ValidKey(fact.first) || !ValidKey(fact.second) ||
        fact.first == fact.second || !fact.sourceSession || !ValidTruth(fact.sameObject)) return Status::InvalidInput;
    bool duplicate = false, conflict = false;
    const auto incoming = ObjectResult(fact);
    for (auto& old : objects_) {
        const bool sameLocation = SameLocation(old.fact.evidence, fact.evidence);
        const bool samePair = SamePair(old.fact, fact);
        if (!sameLocation && !samePair) continue;
        const auto previous = ObjectResult(old.fact);
        if (old.fact == fact) duplicate = true;
        if ((sameLocation && old.fact != fact) ||
            (samePair && previous != Truth::Unknown && incoming != Truth::Unknown && previous != incoming) ||
            (samePair && SameSource(old.fact.evidence, fact.evidence) && old.fact.sourceSession != fact.sourceSession))
            old.conflict = true;
        conflict = conflict || old.conflict;
    }
    if (conflict) {
        for (auto& old : objects_) {
            if (SamePair(old.fact, fact) || SameLocation(old.fact.evidence, fact.evidence)) old.conflict = true;
        }
    }
    if (duplicate) return conflict ? Status::Conflict : Status::Duplicate;
    const auto status = Append(objects_, fact, conflict);
    if (StorageFailed(status)) historyStatus_ = status;
    return status;
}

Status NativeSectionAliasAssociations::ObserveWrite(const NativeSectionAliasWriteFact& fact) noexcept
{
    if (historyStatus_ != Status::Accepted) return historyStatus_;
    if (!ValidRef(scope_, fact.evidence) || !ValidKey(fact.view) || fact.writer != fact.view.process ||
        !fact.sourceSession || !fact.address || !ValidTruth(fact.viewContinuity) ||
        !ValidRef(scope_, fact.continuityProof) || !ValidTime(scope_, fact.completedAt)) return Status::InvalidInput;
    const auto range = ValidRange(fact.address, fact.bytes);
    if (range != Status::Accepted) return range;
    const auto status = StoreByEvidence(writes_, fact);
    if (StorageFailed(status)) historyStatus_ = status;
    return status;
}

Status NativeSectionAliasAssociations::ObserveExecution(const NativeSectionAliasExecutionFact& fact) noexcept
{
    if (historyStatus_ != Status::Accepted) return historyStatus_;
    if (!ValidRef(scope_, fact.evidence) || !ValidKey(fact.view) || !fact.sourceSession || !fact.instructionAddress ||
        (fact.kind != NativeSectionAliasExecutionKind::EnterAttempt &&
         fact.kind != NativeSectionAliasExecutionKind::InstructionCompleted) ||
        !ValidTruth(fact.viewContinuity) || !ValidRef(scope_, fact.continuityProof) ||
        !ValidTime(scope_, fact.observedAt) || !ValidRef(scope_, fact.contentFromWrite) ||
        !ValidRef(scope_, fact.contentContinuityProof)) return Status::InvalidInput;
    const auto status = StoreByEvidence(executions_, fact);
    if (StorageFailed(status)) historyStatus_ = status;
    return status;
}

Status NativeSectionAliasAssociations::EndView(const NativeSectionAliasEndFact& fact) noexcept
{
    if (historyStatus_ != Status::Accepted) return historyStatus_;
    if (!ValidRef(scope_, fact.evidence) || !ValidKey(fact.view) || !fact.sourceSession || !fact.sourceValidated ||
        (fact.kind != NativeSectionAliasEndKind::Unmapped && fact.kind != NativeSectionAliasEndKind::Replaced &&
         fact.kind != NativeSectionAliasEndKind::ProcessExited && fact.kind != NativeSectionAliasEndKind::ObservationGap))
        return Status::InvalidInput;
    const auto status = StoreByEvidence(ends_, fact);
    if (StorageFailed(status)) { historyStatus_ = status; return status; }
    // End即使先于View到达也已持久留在索引，后续原map重发或换正文不能复活旧代次。
    for (auto& view : views_) {
        if (view.fact.key == fact.view) view.ended = true;
        for (const auto& end : ends_) {
            if (end.conflict && end.fact.view == view.fact.key) view.conflict = true;
        }
    }
    return status;
}

NativeSectionAliasQueryResult NativeSectionAliasAssociations::AssociateExecution(const EvidenceRef& execution) const noexcept
{
    NativeSectionAliasQueryResult result;
    if (historyStatus_ != Status::Accepted) { result.status = historyStatus_; return result; }
    if (!ValidRef(scope_, execution)) { result.status = Status::InvalidInput; return result; }
    bool exactReference = false, sameLocation = false;
    for (const auto& event : executions_) {
        exactReference = exactReference || event.fact.evidence == execution;
        sameLocation = sameLocation || SameLocation(event.fact.evidence, execution);
    }
    // 先核对调用方提供的是已保存的完整引用；核对通过后连同坐标矛盾版本一起返回供诊断。
    if (!exactReference) {
        result.gaps = sameLocation ? SectionAliasConflict : SectionAliasMissingExecution;
        return result;
    }
    try {
        for (const auto& event : executions_) {
            if (!SameLocation(event.fact.evidence, execution)) continue;
            if (writes_.empty()) result.gaps |= SectionAliasMissingWrite;
            for (const auto& write : writes_) {
                NativeSectionAliasAssociation out;
                out.write = write.fact;
                out.execution = event.fact;
                out.conflicted = write.conflict || event.conflict;
                out.sourceEvidence = write.fact.sourceValidated && event.fact.sourceValidated ? Truth::Yes : Truth::Unknown;
                out.strongThreads = write.fact.tid && write.fact.threadCreationFileTime &&
                    event.fact.tid && event.fact.threadCreationFileTime ? Truth::Yes : Truth::Unknown;
                out.writeObserved = write.fact.sourceValidated && write.fact.actualWriteObserved ? Truth::Yes : Truth::Unknown;
                out.executionObserved = event.fact.sourceValidated && event.fact.actualObservation ? Truth::Yes : Truth::Unknown;
                if (out.executionObserved == Truth::Yes &&
                    event.fact.kind == NativeSectionAliasExecutionKind::InstructionCompleted)
                    out.instructionCompleted = Truth::Yes;
                if (event.fact.sourceValidated && event.fact.contentContinuityVerified && event.fact.contentFromWrite &&
                    *event.fact.contentFromWrite == write.fact.evidence && event.fact.contentContinuityProof)
                    out.contentContinuity = Truth::Yes;

                for (const auto& view : views_) {
                    const bool local = view.fact.key == write.fact.view;
                    const bool remote = view.fact.key == event.fact.view;
                    if (!local && !remote) continue;
                    if (local && !out.localView) out.localView = view.fact;
                    if (remote && !out.remoteView) out.remoteView = view.fact;
                    out.conflicted = out.conflicted || view.conflict;
                    out.ended = out.ended || view.ended;
                    if (view.conflict) out.conflictingViews.push_back(view.fact);
                    if (view.ambiguousRemap) out.gaps |= SectionAliasAmbiguousRemap;
                    for (const auto& replacement : views_) {
                        if (OverlappingViews(view.fact, replacement.fact) && view.fact.sourceValidated &&
                            replacement.fact.sourceValidated && Before(view.fact.mappedAt, replacement.fact.mappedAt) == Truth::Yes)
                            out.lifecycleEvidence.push_back(replacement.fact.evidence);
                    }
                }
                for (const auto& end : ends_) {
                    if (end.fact.view != write.fact.view && end.fact.view != event.fact.view) continue;
                    out.ended = true;
                    out.conflicted = out.conflicted || end.conflict;
                    out.lifecycleEvidence.push_back(end.fact.evidence);
                }

                // 同来源epoch的不同session是矛盾，不要求两个独立Agent的session数字一致。
                auto checkSession = [&](const EvidenceRef& ref, std::uint64_t session) {
                    if ((SameSource(ref, write.fact.evidence) && session != write.fact.sourceSession) ||
                        (SameSource(ref, event.fact.evidence) && session != event.fact.sourceSession) ||
                        (out.localView && SameSource(ref, out.localView->evidence) && session != out.localView->sourceSession) ||
                        (out.remoteView && SameSource(ref, out.remoteView->evidence) && session != out.remoteView->sourceSession))
                        out.conflicted = true;
                };
                checkSession(write.fact.evidence, write.fact.sourceSession);
                checkSession(event.fact.evidence, event.fact.sourceSession);
                bool objectConflict = false;
                for (const auto& object : objects_) {
                    if (!IsPair(object.fact, write.fact.view, event.fact.view)) continue;
                    out.objectFacts.push_back(object.fact);
                    checkSession(object.fact.evidence, object.fact.sourceSession);
                    objectConflict = objectConflict || object.conflict;
                    const auto observed = ObjectResult(object.fact);
                    if (observed == Truth::Unknown) continue;
                    if (out.sameObject != Truth::Unknown && observed != out.sameObject) objectConflict = true;
                    else out.sameObject = observed;
                }
                out.conflicted = out.conflicted || objectConflict;
                if (objectConflict) out.sameObject = Truth::Unknown;

                if (!out.localView || !out.remoteView) out.gaps |= SectionAliasMissingView;
                else {
                    const auto& local = *out.localView;
                    const auto& remote = *out.remoteView;
                    checkSession(local.evidence, local.sourceSession);
                    checkSession(remote.evidence, remote.sourceSession);
                    if (!local.sourceValidated || !remote.sourceValidated) out.sourceEvidence = Truth::Unknown;
                    out.viewBinding = All(Proven(local.binding, local.bindingProof, local.sourceValidated),
                        Proven(remote.binding, remote.bindingProof, remote.sourceValidated));
                    out.viewContinuity = All(
                        All(Proven(local.continuity, local.continuityProof, local.sourceValidated),
                            Proven(remote.continuity, remote.continuityProof, remote.sourceValidated)),
                        All(Proven(write.fact.viewContinuity, write.fact.continuityProof, write.fact.sourceValidated),
                            Proven(event.fact.viewContinuity, event.fact.continuityProof, event.fact.sourceValidated)));
                    out.sharedBacking = All(Proven(local.sharedBacking, local.sharingProof, local.sourceValidated),
                        Proven(remote.sharedBacking, remote.sharingProof, remote.sourceValidated));
                    out.ordered = All(All(Before(local.mappedAt, write.fact.completedAt),
                        Before(remote.mappedAt, event.fact.observedAt)), Before(write.fact.completedAt, event.fact.observedAt));
                    const auto status = Project(out);
                    if (status != Status::Accepted) { result.status = status; result.associations.clear(); return result; }
                }
                Finish(out);
                result.gaps |= out.gaps;
                if (result.associations.size() == result.associations.max_size()) {
                    result.status = Status::CapacityExceeded;
                    result.associations.clear();
                    return result;
                }
                result.associations.push_back(std::move(out));
            }
        }
    }
    catch (const std::length_error&) { result.status = Status::CapacityExceeded; result.associations.clear(); }
    catch (const std::bad_alloc&) { result.status = Status::ResourceFailure; result.associations.clear(); }
    return result;
}

std::size_t NativeSectionAliasAssociations::ViewCount() const noexcept { return views_.size(); }
std::size_t NativeSectionAliasAssociations::WriteCount() const noexcept { return writes_.size(); }

} // namespace Ksword::BehaviorAnalysis::Detection
