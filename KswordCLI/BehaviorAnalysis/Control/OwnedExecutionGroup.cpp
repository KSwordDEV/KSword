#include "OwnedExecutionGroup.h"
#include "NativeImageWriteContinuity.h"
#include "NativeBreakpointImageIdentity.h"

#include "../Project/ProjectStorage.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>
#include <limits>
#include <set>
#include <stdexcept>

namespace ks::cli::behavior_analysis::control {
namespace {
namespace storage = Ksword::BehaviorAnalysis::ProjectStorage;

bool ValidSite(const ExecutionGroupSite& site)
{
    if (!site.pid || !site.creationFileTime) return false;
    if (site.expectedImageSite && (site.modulePath.empty() || !site.rva || site.waitForModule ||
        site.address || site.rangeBytes || site.observationOnly || site.initialThreadId ||
        site.expectedImageSite->rva != *site.rva)) return false;
    if (site.holdBreakpointExceptions && site.monitoredTid) return false;
    const auto coldPolicy = site.coldExecutionArm.boundaryPolicy;
    if ((coldPolicy != NativeColdBoundaryPolicy::Disabled && coldPolicy != NativeColdBoundaryPolicy::RetainCreate) ||
        (coldPolicy == NativeColdBoundaryPolicy::RetainCreate && (!site.observationOnly || site.monitoredTid ||
            site.initialThreadId || site.createdProcessHandle))) return false;
    if (site.imageWriteProcess && (!site.observationOnly || !site.imageWritePages || site.monitoredTid ||
        site.initialThreadId || site.createdProcessHandle || site.condition.valid() ||
        coldPolicy != NativeColdBoundaryPolicy::Disabled)) return false;
    if (site.imageWritePages && !site.imageWriteProcess && (!site.address || !site.rangeBytes || site.observationOnly)) return false;
    if (bool(site.monitoredTid) != bool(site.monitoredThreadCreation) || (site.monitoredTid && site.rangeBytes)) return false;
    if (site.observationOnly)
        return !site.address && !site.rangeBytes && site.modulePath.empty() && !site.rva &&
            site.exactExport.empty() && !site.imageSha256 && site.definitionId.empty();
    if (site.imageSha256 && !ValidNativeImageSha256(*site.imageSha256))
    {
        return false; // 所有成员在任何附加前核对约束格式，不把空值或大写隐式改写。
    }
    if (site.address) {
        return site.modulePath.empty() && !site.rva && site.exactExport.empty() && !site.imageSha256 && site.definitionId.empty() &&
            (!site.rangeBytes || (!(site.address % 4096) && !(site.rangeBytes % 4096) &&
                site.address <= UINT64_MAX - site.rangeBytes));
    }
    if (!site.definitionId.empty() && (!Ksword::BehaviorAnalysis::ProjectStorage::IsUuid(site.definitionId) || !site.rva))
    {
        return false; // 冻结定义只支持模块RVA，不把PDB符号或私有地址混入同一激活语义。
    }
    const auto& path = site.modulePath;
    return !site.rangeBytes && path.size() > 3 && path.size() <= 32767 &&
        ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) &&
        path[1] == L':' && path[2] == L'\\' && path.find_first_of(L"\"\r\n") == std::wstring::npos &&
        path.find(L'\0') == std::wstring::npos && (site.rva.has_value() != !site.exactExport.empty()) && (!site.rva || *site.rva) &&
        site.exactExport.size() <= 4096 && site.exactExport.find('\0') == std::string::npos;
}

bool SameInstance(const NativeControlResult& left, const NativeControlResult& right)
{
    return left.pid && left.pid == right.pid && left.processCreationTime &&
        left.processCreationTime == right.processCreationTime &&
        !left.processInstanceId.empty() && left.processInstanceId == right.processInstanceId;
}

// 输入完整显示快照与原回读，核对同一个活执行绑定；Held、Armed分别在后续分类。
bool SameBinding(const NativeControlResult& displayed, const NativeControlResult& current)
{
    return SameInstance(displayed, current) && displayed.attached && current.attached &&
        !displayed.clean && !current.clean && displayed.breakpoint && current.breakpoint &&
        !displayed.breakpoint->requestId.empty() && displayed.breakpoint->requestId == current.breakpoint->requestId &&
        displayed.breakpoint->address == current.breakpoint->address &&
        displayed.breakpoint->writeWatchBytes == current.breakpoint->writeWatchBytes &&
        displayed.breakpoint->pointerExportAddress == current.breakpoint->pointerExportAddress &&
        displayed.breakpoint->explicitPrivateAddress == current.breakpoint->explicitPrivateAddress &&
        displayed.breakpoint->memoryType == current.breakpoint->memoryType &&
        displayed.breakpoint->executePointerExport == current.breakpoint->executePointerExport &&
        displayed.breakpoint->explicitImageAddress == current.breakpoint->explicitImageAddress &&
        displayed.breakpoint->independentImageEntry == current.breakpoint->independentImageEntry &&
        (!current.breakpoint->independentImageEntry || (displayed.breakpoint->monitoredTid == current.breakpoint->monitoredTid &&
            displayed.breakpoint->monitoredThreadCreation == current.breakpoint->monitoredThreadCreation)) &&
        displayed.breakpoint->imageBindingRevision == current.breakpoint->imageBindingRevision &&
        displayed.breakpoint->imageEntryBytes == current.breakpoint->imageEntryBytes &&
        displayed.breakpoint->imageWritePages == current.breakpoint->imageWritePages &&
        SameNativeImageWriteWatch(displayed.breakpoint->retainedImageWriteWatch, current.breakpoint->retainedImageWriteWatch) &&
        displayed.breakpoint->imageSha256 == current.breakpoint->imageSha256 &&
        displayed.breakpoint->rangeBytes == current.breakpoint->rangeBytes &&
        displayed.breakpoint->executionRanges == current.breakpoint->executionRanges;
}

// 输入成员原回执，返回当前是否仍承担失败的恢复责任；clean后的首次失败只作历史保留。
// 此函数只聚合已有原生事实，不执行恢复，也不按错误文本推断资源已归还。
bool NeedsRecovery(const NativeControlResult& state)
{
    if (state.clean)
    {
        return false;
    }
    return state.status == NativeControlStatus::RecoveryRequired || state.firstRecoveryFailure.has_value() ||
        (state.breakpoint && state.breakpoint->state == NativeBreakpointState::RecoveryRequired) ||
        (state.step && state.step->state == NativeStepState::RecoveryRequired) ||
        (state.armedPause && state.armedPause->state == NativeArmedPauseState::RecoveryRequired) ||
        (state.coldExecutionState && state.coldExecutionState->recoveryRequired) ||
        (state.pending && state.pending->continuationIndeterminate) ||
        (state.executionRange && !state.executionRange->rollbackComplete) ||
        (state.executionFollow && !state.executionFollow->rollbackComplete) ||
        (state.imageExecutionFollow && !state.imageExecutionFollow->rollbackComplete);
}

// 明确恢复失败和未决清退不能被Held或运行状态覆盖；原控制回执和恢复责任原样保留。
bool Unresolved(const NativeControlResult& state)
{
    return NeedsRecovery(state) || state.status == NativeControlStatus::Rejected ||
        state.status == NativeControlStatus::ClosePending;
}

// 输入成员条件和完整Held回执，允许本事件同修订真/未知条件显式操作；假值仍自动继续。
bool ReleaseEligible(const ExecutionGroupSite& site, const NativeControlResult& state, const DataWatchConditionReport& condition)
{
    // 条件自动释放失败仍由原会话持有责任，不能因无条件回读恢复成Held而授予新动作。
    if (Unresolved(state) || (condition.last && condition.last->failureStage) ||
        !SameBinding(state, state) || !OwnedExecutionGroup::Matches(state, state))
    {
        return false;
    }
    if (NativeDebugThreadEntryHeld(state) || state.stopReason == NativeStopReason::ManualPause ||
        state.stopReason == NativeStopReason::BreakpointException || IsDataWatchStepStop(state) || !site.condition.valid())
    {
        return true;
    }
    const auto* stop = DataWatchHeldStop(state); // Matches已保证stop及group完整存在。
    const auto& last = condition.last; // 只接受本事件及修订实际求值的条件。
    return last && last->event == stop->event && last->groupId == stop->groupId &&
        last->stateRevision == state.group->stateRevision &&
        (last->evaluation.truth == Ksword::BehaviorAnalysis::Rules::Truth::True ||
            last->evaluation.truth == Ksword::BehaviorAnalysis::Rules::Truth::Unknown);
}
} // namespace

class OwnedExecutionGroup::Impl final {
public:
    struct Member {
        ExecutionGroupSite site;
        std::unique_ptr<OwnedDataWatchSession> session;
        NativeControlResult current;
        bool accepted = false;
        std::optional<NativeEventKey> peerHoldEvent; // 本成员已触发联停的事件；重复Query不重复Pause。
        std::optional<NativeExceptionRecordKey> lastExceptionAck; // 最后成功ACK精确键，重开后仍保留幂等资格。
        std::optional<NativeStackInstructionRecordKey> lastStackInstructionAck;
        std::shared_ptr<const NativeImageLoadEvidence> imageLoads;
        bool imageLoadsRead = false; // 仅clean&&!attached后冻结一次，活期不逐轮复制整份日志。
        std::set<std::string, std::less<>> releaseReadbacks; // 原group仍有调用方未消费的释放回读。
    };
    struct RetiredSession {
        OwnerIdentity owner; // 原session完整身份，不能借新成员相同PID路由。
        std::unique_ptr<OwnedDataWatchSession> session; // 有未ACK原项时保留原owner，不新建归档owner。
        NativeExceptionCoverage coverage; // 排空释放session后仍保留的原累计覆盖。
        std::size_t pendingRecords = 0; // 最近原队列读取确认的待归档记录数。
        std::optional<NativeExceptionRecordKey> lastExceptionAck; // 释放后仅该精确键可幂等确认。
        bool coverageDirty = false; // ACK后下一回读刷新原累计值，不在逐条ACK时复制整批队列。
        NativeStackInstructionCoverage stackCoverage;
        std::uint64_t pendingStackRecords = 0;
        std::optional<NativeStackInstructionRecordKey> lastStackInstructionAck;
        std::shared_ptr<const NativeImageLoadEvidence> imageLoads; // 原session销毁前冻结的最终来源。
        bool imageLoadsRead = false; // 真实null和未读取分开；失败不置true。
        std::set<std::string, std::less<>> releaseReadbacks;
    };
    storage::Handle publicationEvent{CreateEventW(nullptr, TRUE, FALSE, nullptr)}; // 先建后毁，覆盖所有原owner寿命。
    std::vector<Member> members;
    std::vector<RetiredSession> retiredSessions; // 只保留已clean旧控制session，不参与Observe/Close控制轮询。
    static void ReleaseRetiredIfDrained(RetiredSession& retired) {
        if (!retired.session) return;
        const auto exceptions = retired.session->ReadExceptionCoverage();
        const auto stacks = retired.session->ReadStackInstructionCoverage();
        retired.coverage = exceptions.coverage;
        retired.pendingRecords = exceptions.pendingRecords;
        retired.coverageDirty = false;
        retired.stackCoverage = stacks.coverage;
        retired.pendingStackRecords = stacks.pendingRecords;
        if (!retired.pendingRecords && !retired.pendingStackRecords && retired.releaseReadbacks.empty()) {
            if (!retired.imageLoadsRead) {
                auto source = retired.session->ReadImageLoadSource(); // 失败保留原session及未读取位，不能当作无来源。
                retired.imageLoads = std::move(source);
                retired.imageLoadsRead = true;
            }
            retired.session.reset();
        }
    }
    std::string collectionId;
    std::string sampleId; // 整个集合唯一采样；无项目时也生成一次，追加成员不另起采样。
    bool started = false;
    bool closing = false;
    bool keepAcceptingAfterClean = false; // 自动转移采样显式启用，普通手动集合保留全部清退后不追加的语义。
    std::optional<ExecutionGroupOperation> operation;
    bool holdPeersOnHit = false; // 显式Start策略，追加成员不能热改本轮行为。
    std::optional<ExecutionGroupPeerHold> peerHold; // 独立保留联停回执，不覆盖用户操作回执。

    // 由普通Query在条件处理之后调用；只对新保留的断点发起一次逐成员Pause，不重试或Continue。
    void HoldPeers()
    {
        if (!holdPeersOnHit || closing)
        {
            return;
        }
        Member* trigger = nullptr; // 本轮首个新断点作为回执关联源，其它新命中也在此轮登记。
        for (auto& member : members)
        {
            const auto* stop = DataWatchHeldStop(member.current); // 假条件已由原session继续，未知条件仍保持。
            if (member.current.stopReason != NativeStopReason::Breakpoint || !stop ||
                !OwnedExecutionGroup::Matches(member.current, member.current) ||
                member.peerHoldEvent == std::optional<NativeEventKey>{stop->event})
            {
                continue;
            }
            member.peerHoldEvent = stop->event;
            if (!trigger)
            {
                trigger = &member;
            }
        }
        if (!trigger)
        {
            return;
        }
        ExecutionGroupPeerHold receipt; // 先分配完整结果目录，再请求任何原生暂停。
        receipt.triggerOwner = trigger->session->Identity();
        receipt.triggerEvent = DataWatchHeldStop(trigger->current)->event;
        receipt.outcomes.reserve(members.size());
        for (auto& member : members)
        {
            const auto& state = member.current; // Observe已回读本轮原会话；Pause仍会核验实际绑定。
            const bool held = OwnedExecutionGroup::Matches(state, state); // 不替换已经持有的原始事件。
            if (held || state.clean || !OwnedExecutionGroup::MatchesPause(state, state))
            {
                receipt.outcomes.push_back({member.site.pid, member.site.creationFileTime, state, false,
                    held ? "already-held" : state.clean ? "member-clean" : "pause-unavailable"});
                continue;
            }
            member.current = member.session->Pause(state); // 唯一原owner登记pause/N；接纳后仍等后续Query确认Held。
            receipt.outcomes.push_back({member.site.pid, member.site.creationFileTime, member.current, true, "pause-requested"});
        }
        peerHold = std::move(receipt);
    }

    Member* Find(const NativeControlResult& state)
    {
        const auto found = std::find_if(members.begin(), members.end(), [&](const Member& member) {
            return member.site.pid == state.pid && member.site.creationFileTime == state.processCreationTime;
        });
        return found == members.end() ? nullptr : &*found;
    }

    void Observe(bool applyCondition = true, bool cached = false)
    {
        for (auto& member : members) {
            // 在原会话建立 owner 前拒绝的附加没有新的原生状态；保留其明确失败而非改成 idle。
            if (!member.session->Identity().backendInstanceId.empty()) {
                auto current = cached ? member.session->QueryCachedWithoutCondition() :
                    applyCondition ? member.session->Query() : member.session->QueryWithoutCondition();
                if (cached && current.cachedSnapshot && (!current.snapshotPublicationRevision || current.snapshotPublicationError)) {
                    // 未发布/发布失败保原命令真实回执，不用默认Idle/clean覆盖，也不把旧值称当前proof。
                    member.current.cachedSnapshot = true;
                    member.current.snapshotPublicationError = current.snapshotPublicationError;
                    if (!current.snapshotPublicationRevision) {
                        member.current.snapshotPublicationRevision = 0; member.current.snapshotPublishedQpc.reset();
                        member.current.snapshotQpcFrequency = 0; member.current.snapshotWorkerExited = false;
                    }
                    continue;
                }
                // 两种共享回读都保留原会话恢复失败，集合不维护第二份条件故障投影。
                if (current.status != NativeControlStatus::Idle || member.current.status != NativeControlStatus::Rejected)
                    member.current = std::move(current);
            }
        }
        // 退役owner控制已clean，只按需回读ACK后的覆盖值，不Query条件、Continue或再次Close。
        for (auto& retired : retiredSessions)
        {
            if (!retired.session || !retired.coverageDirty)
            {
                continue;
            }
            if (cached) {
                const auto state = retired.session->QueryCachedWithoutCondition();
                if (!state.snapshotPublicationRevision || state.snapshotPublicationError) continue;
                retired.coverage = state.exceptionCoverage; retired.pendingRecords = state.pendingExceptionRecords;
                retired.coverageDirty = false; continue;
            }
            const auto coverage = retired.session->ReadExceptionCoverage(); // 不复制待归档原项，失败仍保留dirty。
            retired.coverage = coverage.coverage;
            retired.pendingRecords = coverage.pendingRecords;
            retired.coverageDirty = false;
        }
    }

    bool Eligible(const Member& member) const
    {
        // UI与实际批次共用同一资格规则，不能因显示/调用两份逻辑漂移放行失败条件。
        return ReleaseEligible(member.site, member.current, member.session->ConditionReport());
    }

    ExecutionGroupResult Result() const
    {
        ExecutionGroupResult result;
        result.collectionId = collectionId;
        result.operation = operation;
        result.holdPeersOnHit = holdPeersOnHit;
        result.peerHold = peerHold;
        // 汇总以原owner为单位保留全部累计值；control.clean不代表记录已ACK或来源没有缺口。
        for (const auto& member : members)
        {
            result.exceptionCoverage.push_back({member.session->Identity(), member.current.exceptionCoverage,
                member.current.pendingExceptionRecords, false});
        }
        for (const auto& retired : retiredSessions)
        {
            result.exceptionCoverage.push_back({retired.owner, retired.coverage, retired.pendingRecords, true});
        }
        std::size_t held = 0;
        bool failure = false, recovery = false;
        for (const auto& member : members) {
            result.members.push_back({member.site, member.session->Identity(), member.current,
                member.session->ConditionReport(), member.accepted});
            result.clean = result.clean && member.current.clean;
            if (DataWatchHeldStop(member.current)) ++held;
            failure = failure || !member.accepted || member.current.status == NativeControlStatus::Rejected;
            // 嵌套步进、范围回滚及事件继续失败的责任优先于Held数量；历史错误在clean后不阻塞关闭。
            recovery = recovery || NeedsRecovery(member.current) ||
                (!member.current.clean && member.session->ConditionReport().last &&
                    member.session->ConditionReport().last->failureStage);
        }
        result.acceptingMembers = started && !closing && (!result.clean || keepAcceptingAfterClean);
        if (!started) result.state = closing ? ExecutionGroupState::Closed : ExecutionGroupState::Idle;
        else if (closing) result.state = result.clean ? ExecutionGroupState::Closed :
            recovery ? ExecutionGroupState::RecoveryRequired : ExecutionGroupState::Closing;
        else if (recovery) result.state = ExecutionGroupState::RecoveryRequired;
        else if (held == members.size()) result.state = ExecutionGroupState::HeldComplete;
        else if (held) result.state = ExecutionGroupState::HeldPartial;
        else if (failure) result.state = ExecutionGroupState::PartialFailure;
        else if (result.clean) result.state = ExecutionGroupState::Closed;
        else result.state = ExecutionGroupState::Active;
        return result;
    }

    ExecutionGroupResult Reject(ExecutionGroupAction action, const char* stage, std::uint32_t error)
    {
        operation = ExecutionGroupOperation{action, false, stage, error, {}};
        return Result();
    }

    void Outcome(Member& member, NativeControlResult state)
    {
        member.current = std::move(state);
        operation->outcomes.push_back({member.site.pid, member.site.creationFileTime, member.current});
        if (member.current.win32Error || member.current.status == NativeControlStatus::Rejected ||
            NeedsRecovery(member.current)) {
            operation->stage = "execution-group-partial-operation";
            if (!operation->win32Error) operation->win32Error = member.current.win32Error ?
                member.current.win32Error : ERROR_INVALID_STATE;
        }
    }

    // already结果只复制原当前状态，不调用原session，不生成新stop或继续回执。
    void Already(const Member& member, const char* disposition)
    {
        operation->outcomes.push_back({member.site.pid, member.site.creationFileTime, member.current, false, disposition});
    }

    // 输入已冻结的新成员，调用其唯一原session附加；回执及恢复责任始终保留在该成员中。
    void Attach(Member& member)
    {
        const auto& site = member.site; // 只使用入队时冻结的身份和站点，不从当前选择补值。
        auto state = (site.address || site.observationOnly) ? member.session->AttachPrivateAddress(site.pid, site.creationFileTime,
            site.address, 0, site.condition, sampleId, site.rangeBytes, site.observationOnly,
            site.monitoredTid, site.monitoredThreadCreation, site.imageWritePages, site.coldExecutionArm,
            site.retainDebugThreadEntries && !site.monitoredTid, site.holdBreakpointExceptions, site.imageWriteProcess) :
            member.session->AttachImageExecution(site.pid, site.creationFileTime, site.modulePath,
                site.rva, site.exactExport, site.condition, sampleId, site.imageSha256,
                site.waitForModule && !site.initialThreadId, site.initialThreadId, site.createdProcessHandle,
                site.monitoredTid, site.monitoredThreadCreation, site.retainDebugThreadEntries && !site.monitoredTid,
                site.holdBreakpointExceptions, site.expectedImageSite);
        if (!state.pid)
        {
            state.pid = site.pid;
            state.processCreationTime = site.creationFileTime;
        }
        member.accepted = !state.win32Error && state.status != NativeControlStatus::Rejected &&
            state.status != NativeControlStatus::RecoveryRequired;
        Outcome(member, std::move(state)); // 部分失败不删除失败项，也不清退此前成功成员。
    }
};

OwnedExecutionGroup::OwnedExecutionGroup() : impl_(std::make_unique<Impl>()) {}
OwnedExecutionGroup::~OwnedExecutionGroup() = default;
HANDLE OwnedExecutionGroup::PublicationEvent() const noexcept { return impl_->publicationEvent.get(); }

// 同一串行worker的只读控制快照；更新原成员事实，不推进任何成员的假条件释放。
ExecutionGroupResult OwnedExecutionGroup::QueryWithoutCondition()
{
    impl_->Observe(false);
    return impl_->Result();
}

ExecutionGroupResult OwnedExecutionGroup::QueryCachedWithoutCondition()
{
    impl_->Observe(false, true);
    return impl_->Result();
}

NativeControlResult OwnedExecutionGroup::QueryMemberWithoutCondition(const OwnerIdentity& owner)
{
    for (auto& member : impl_->members)
        if (member.session->Identity() == owner) return member.session->QueryWithoutCondition();
    NativeControlResult result;
    result.status = NativeControlStatus::Rejected;
    result.stage = "execution-group-current-owner-not-found";
    result.win32Error = ERROR_NOT_FOUND;
    result.ledgerResult = LedgerResult::IdentityMismatch;
    return result;
}

bool OwnedExecutionGroup::RetainReleaseReadback(const ExecutionGroupSessionEntry& displayed)
{
    if (!displayed.control.group || !displayed.control.pending ||
        !Matches(displayed.control, displayed.control)) return false;
    const auto retain = [&](auto& holder) {
        if (!holder.session) return false;
        const auto& frozen = *displayed.control.group;
        const auto actual = holder.session->QueryRelease(frozen.groupId, {});
        if (!actual.group || actual.pid != displayed.control.pid ||
            actual.processCreationTime != displayed.control.processCreationTime ||
            actual.processInstanceId != displayed.control.processInstanceId ||
            actual.group->sampleId != displayed.owner.sampleId ||
            actual.group->sessionId != displayed.owner.sessionId || actual.group->epoch != displayed.owner.epoch ||
            actual.group->groupId != frozen.groupId || actual.group->membershipRevision != frozen.membershipRevision ||
            actual.group->membershipSha256 != frozen.membershipSha256 ||
            actual.group->stateRevision < frozen.stateRevision) return false;
        // 原事件可能在刷盘前已退出；保留历史回读不要求最新停点仍Held，也不授予Continue资格。
        const auto [retained, inserted] = holder.releaseReadbacks.insert(frozen.groupId);
        if (!holder.session->RetainReleaseReadback(*retained, displayed.control.pending->event)) {
            if (inserted) holder.releaseReadbacks.erase(retained);
            return false;
        }
        return true;
    };
    for (auto& member : impl_->members) {
        if (member.session->Identity() != displayed.owner) continue;
        return retain(member);
    }
    for (auto& retired : impl_->retiredSessions)
        if (retired.owner == displayed.owner) return retain(retired);
    return false;
}

NativeControlResult OwnedExecutionGroup::QueryRelease(const OwnerIdentity& owner, std::string_view groupId,
    std::string_view requestId)
{
    for (auto& member : impl_->members)
        if (member.session->Identity() == owner) return member.session->QueryRelease(groupId, requestId);
    for (auto& retired : impl_->retiredSessions)
        if (retired.owner == owner && retired.session) return retired.session->QueryRelease(groupId, requestId);
    NativeControlResult result;
    result.status = NativeControlStatus::Rejected;
    result.stage = "execution-group-release-owner-not-found";
    result.win32Error = ERROR_NOT_FOUND;
    result.ledgerResult = LedgerResult::IdentityMismatch;
    return result;
}

bool OwnedExecutionGroup::AcknowledgeReleaseReadback(const OwnerIdentity& owner, std::string_view groupId)
{
    for (auto& member : impl_->members) {
        if (member.session->Identity() != owner) continue;
        const auto found = member.releaseReadbacks.find(groupId);
        if (found == member.releaseReadbacks.end()) return false;
        if (!member.session->AcknowledgeReleaseReadback(groupId)) return false;
        member.releaseReadbacks.erase(found);
        return true;
    }
    for (auto& retired : impl_->retiredSessions) {
        if (retired.owner != owner) continue;
        const auto found = retired.releaseReadbacks.find(groupId);
        if (found == retired.releaseReadbacks.end()) return false;
        if (!retired.session || !retired.session->AcknowledgeReleaseReadback(groupId)) return false;
        retired.releaseReadbacks.erase(found);
        Impl::ReleaseRetiredIfDrained(retired);
        return true;
    }
    return false;
}

// 仅从各原队列复制不可变项；当前成员先返回，退役项按重开顺序返回，不以序号跨owner重排。
std::vector<NativeExceptionBatch> OwnedExecutionGroup::ReadExceptionRecords(bool publishedPendingOnly)
{
    auto& self = *impl_; // 与控制操作共用原串行worker，但不调用Observe或条件求值。
    std::vector<NativeExceptionBatch> batches; // 按真实当前与退役数量预留，不设固定条数限制。
    if (self.members.size() > batches.max_size() ||
        self.retiredSessions.size() > batches.max_size() - self.members.size())
    {
        throw std::length_error("execution-group-exception-batch-capacity");
    }
    batches.reserve(self.members.size() + self.retiredSessions.size());
    for (auto& member : self.members)
    {
        if (publishedPendingOnly) {
            const auto value = member.session->ReadPublishedControl();
            if (!value.state || value.error || !value.state->pendingExceptionRecords) continue;
        }
        auto batch = member.session->ReadExceptionRecords(); // 原owner读取不删除，不用Query替代。
        member.current.exceptionCoverage = batch.coverage;
        member.current.pendingExceptionRecords = batch.records.size();
        batches.push_back(std::move(batch));
    }
    for (auto& retired : self.retiredSessions)
    {
        NativeExceptionBatch batch; // 已释放旧session仍有可归档的原覆盖摘要。
        if (retired.session)
        {
            if (publishedPendingOnly) {
                const auto value = retired.session->ReadPublishedControl();
                if (!value.state || value.error || !value.state->pendingExceptionRecords) continue;
            }
            batch = retired.session->ReadExceptionRecords();
            retired.coverage = batch.coverage;
            retired.pendingRecords = batch.records.size();
            retired.coverageDirty = false;
            if (batch.records.empty()) Impl::ReleaseRetiredIfDrained(retired);
        }
        else
        {
            batch.owner = retired.owner;
            batch.coverage = retired.coverage;
        }
        batches.push_back(std::move(batch));
    }
    return batches;
}

// 按完整原owner查找唯一队列；只转发精确键，不在每次ACK前后复制全部原队列。
std::vector<NativeExceptionCoverageSnapshot> OwnedExecutionGroup::ReadExceptionCoverage()
{
    auto& self = *impl_;
    std::vector<NativeExceptionCoverageSnapshot> snapshots;
    if (self.members.size() > snapshots.max_size() ||
        self.retiredSessions.size() > snapshots.max_size() - self.members.size())
        throw std::length_error("execution-group-exception-coverage-capacity");
    snapshots.reserve(self.members.size() + self.retiredSessions.size());
    for (auto& member : self.members)
    {
        auto snapshot = member.session->ReadExceptionCoverage();
        member.current.exceptionCoverage = snapshot.coverage;
        member.current.pendingExceptionRecords = snapshot.pendingRecords;
        snapshots.push_back(std::move(snapshot));
    }
    for (auto& retired : self.retiredSessions)
    {
        auto snapshot = retired.session ? retired.session->ReadExceptionCoverage() :
            NativeExceptionCoverageSnapshot{retired.owner, retired.coverage, retired.pendingRecords};
        retired.coverage = snapshot.coverage;
        retired.pendingRecords = snapshot.pendingRecords;
        retired.coverageDirty = false;
        snapshots.push_back(std::move(snapshot));
        if (!retired.pendingRecords) Impl::ReleaseRetiredIfDrained(retired);
    }
    return snapshots; // 不Query条件/Close；沿完整读取相同条件释放已clean且真实排空的退役session。
}

std::optional<std::vector<NativeExceptionCoverageSnapshot>> OwnedExecutionGroup::ReadPublishedExceptionCoverage()
{
    std::vector<NativeExceptionCoverageSnapshot> values;
    values.reserve(impl_->members.size() + impl_->retiredSessions.size());
    for (const auto& member : impl_->members) {
        const auto owner = member.session->Identity();
        if (owner.backendInstanceId.empty()) continue; // 原owner尚未创建，没有可读原生队列。
        const auto value = member.session->ReadPublishedControl();
        if (!value.state || value.error) return std::nullopt;
        values.push_back({owner, value.state->exceptionCoverage, value.state->pendingExceptionRecords});
    }
    for (const auto& retired : impl_->retiredSessions) {
        if (!retired.session) { values.push_back({retired.owner, retired.coverage, retired.pendingRecords}); continue; }
        const auto value = retired.session->ReadPublishedControl();
        if (!value.state || value.error) return std::nullopt;
        values.push_back({retired.owner, value.state->exceptionCoverage, value.state->pendingExceptionRecords});
    }
    return values; // 只读发布值，不能用此接口确认最终drain或释放原session。
}

std::vector<ExecutionGroupImageLoadSource> OwnedExecutionGroup::ReadImageLoadSources(bool published)
{
    auto& self = *impl_;
    std::vector<ExecutionGroupImageLoadSource> sources;
    if (self.members.size() > sources.max_size() || self.retiredSessions.size() > sources.max_size() - self.members.size())
        throw std::length_error("execution-group-image-load-source-capacity");
    sources.reserve(self.members.size() + self.retiredSessions.size());
    for (auto& member : self.members) {
        if (published) {
            const auto value = member.session->ReadPublishedControl();
            sources.push_back({member.session->Identity(), value.state && !value.error ? value.state->imageLoads : nullptr, false});
            continue; // cached只读事实增量，绝不冻结retired/null终态；终档仍须原实际reader。
        }
        // 原worker只读状态，不求条件/Gate/Continue；不能凭source.closed推断原控制责任已清。
        const auto control = member.session->QueryWithoutCondition();
        const bool retired = control.clean && !control.attached;
        if (retired && !member.imageLoadsRead) {
            auto source = member.session->ReadImageLoadSource();
            member.imageLoads = std::move(source);
            member.imageLoadsRead = true; // 只有真实读取返回才置位；worker失败不伪造null。
        }
        sources.push_back({member.session->Identity(), member.imageLoads, retired});
    }
    for (auto& retired : self.retiredSessions) {
        if (published && !retired.imageLoadsRead) {
            const auto value = retired.session ? retired.session->ReadPublishedControl() : NativeControlPublication{};
            sources.push_back({retired.owner, value.state && !value.error ? value.state->imageLoads : nullptr,
                false});
            continue;
        }
        if (!retired.imageLoadsRead) {
            if (!retired.session) throw std::logic_error("execution-group-retired-image-load-source-missing");
            auto source = retired.session->ReadImageLoadSource();
            retired.imageLoads = std::move(source);
            retired.imageLoadsRead = true;
        }
        sources.push_back({retired.owner, retired.imageLoads, true}); // Reopen只将实际clean且脱离的原session转入此目录。
    }
    return sources; // 一次完整遍历才返回；某原owner读取失败不发布部分成功目录。
}

// 按完整原owner查找唯一队列；只转发精确键，不在每次ACK前后复制全部原队列。
bool OwnedExecutionGroup::AcknowledgeExceptionRecord(const OwnerIdentity& owner, const NativeExceptionRecordKey& key)
{
    auto& self = *impl_; // 不回读控制或触发原Close，归档不消费停点票据。
    if (owner.backendInstanceId.empty())
    {
        return false;
    }
    for (auto& member : self.members)
    {
        if (member.session->Identity() != owner)
        {
            continue;
        }
        auto acknowledged = key; // 先复制幂等键；文本分配失败不会消费原队首。
        if (!member.session->AcknowledgeExceptionRecord(owner, key))
        {
            return false;
        }
        member.lastExceptionAck = std::move(acknowledged); // 成功后只移动已准备键，coverage由下一回读更新。
        return true;
    }
    for (auto& retired : self.retiredSessions)
    {
        if (retired.owner != owner)
        {
            continue;
        }
        if (!retired.session)
        {
            return retired.lastExceptionAck && *retired.lastExceptionAck == key;
        }
        auto acknowledged = key; // 分配先于原生ACK，不把已确认事实留在本层分配失败窗口。
        if (!retired.session->AcknowledgeExceptionRecord(owner, key))
        {
            return false;
        }
        retired.lastExceptionAck = std::move(acknowledged);
        retired.coverageDirty = true; // 下一Read/Query回读实际水位；只有显式Read发现排空才释放旧session。
        return true;
    }
    return false;
}

std::vector<NativeStackInstructionBatch> OwnedExecutionGroup::ReadStackInstructionRecords(bool publishedPendingOnly)
{
    auto& self = *impl_;
    std::vector<NativeStackInstructionBatch> batches;
    if (self.members.size() > batches.max_size() || self.retiredSessions.size() > batches.max_size() - self.members.size())
        throw std::length_error("execution-group-stack-instruction-batch-capacity");
    batches.reserve(self.members.size() + self.retiredSessions.size());
    for (auto& member : self.members) {
        if (publishedPendingOnly) {
            const auto value = member.session->ReadPublishedControl();
            if (!value.state || value.error || !value.state->pendingStackInstructionRecords) continue;
        }
        auto batch = member.session->ReadStackInstructionRecords();
        member.current.stackInstructionCoverage = batch.coverage;
        member.current.pendingStackInstructionRecords = static_cast<std::uint64_t>(batch.records.size());
        batches.push_back(std::move(batch));
    }
    for (auto& retired : self.retiredSessions) {
        if (publishedPendingOnly && retired.session) {
            const auto value = retired.session->ReadPublishedControl();
            if (!value.state || value.error || !value.state->pendingStackInstructionRecords) continue;
        }
        auto batch = retired.session ? retired.session->ReadStackInstructionRecords() :
            NativeStackInstructionBatch{retired.owner, {}, retired.stackCoverage, true};
        batch.retired = true;
        retired.stackCoverage = batch.coverage;
        retired.pendingStackRecords = static_cast<std::uint64_t>(batch.records.size());
        batches.push_back(std::move(batch));
        if (!retired.pendingStackRecords) Impl::ReleaseRetiredIfDrained(retired);
    }
    return batches;
}

std::vector<NativeStackInstructionCoverageSnapshot> OwnedExecutionGroup::ReadStackInstructionCoverage(bool published)
{
    auto& self = *impl_;
    std::vector<NativeStackInstructionCoverageSnapshot> snapshots;
    if (self.members.size() > snapshots.max_size() || self.retiredSessions.size() > snapshots.max_size() - self.members.size())
        throw std::length_error("execution-group-stack-instruction-coverage-capacity");
    snapshots.reserve(self.members.size() + self.retiredSessions.size());
    for (auto& member : self.members) {
        if (published) {
            if (member.session->Identity().backendInstanceId.empty()) continue;
            const auto value = member.session->ReadPublishedControl();
            if (!value.state || value.error) {
                auto actual = member.session->ReadStackInstructionCoverage(); // 发布失败不冒旧值；必要重核仍沿原owner。
                member.current.stackInstructionCoverage = actual.coverage;
                member.current.pendingStackInstructionRecords = actual.pendingRecords;
                snapshots.push_back(std::move(actual)); continue;
            }
            snapshots.push_back({member.session->Identity(), value.state->stackInstructionCoverage,
                value.state->pendingStackInstructionRecords, false});
            continue;
        }
        auto snapshot = member.session->ReadStackInstructionCoverage();
        member.current.stackInstructionCoverage = snapshot.coverage;
        member.current.pendingStackInstructionRecords = snapshot.pendingRecords;
        snapshots.push_back(std::move(snapshot));
    }
    for (auto& retired : self.retiredSessions) {
        if (published && retired.session) {
            const auto value = retired.session->ReadPublishedControl();
            if (!value.state || value.error) {
                auto actual = retired.session->ReadStackInstructionCoverage(); actual.retired = true;
                snapshots.push_back(std::move(actual)); continue;
            }
            snapshots.push_back({retired.owner, value.state->stackInstructionCoverage, value.state->pendingStackInstructionRecords, true});
            continue;
        }
        auto snapshot = retired.session ? retired.session->ReadStackInstructionCoverage() :
            NativeStackInstructionCoverageSnapshot{retired.owner, retired.stackCoverage, retired.pendingStackRecords, true};
        snapshot.retired = true;
        retired.stackCoverage = snapshot.coverage;
        retired.pendingStackRecords = snapshot.pendingRecords;
        snapshots.push_back(std::move(snapshot));
        if (!retired.pendingStackRecords) Impl::ReleaseRetiredIfDrained(retired);
    }
    return snapshots;
}

bool OwnedExecutionGroup::AcknowledgeStackInstructionRecord(const OwnerIdentity& owner, const NativeStackInstructionRecordKey& key)
{
    auto& self = *impl_;
    if (owner.backendInstanceId.empty()) return false;
    for (auto& member : self.members) {
        if (member.session->Identity() != owner) continue;
        auto acknowledged = key; // string allocation precedes the original queue mutation
        if (!member.session->AcknowledgeStackInstructionRecord(owner, key)) return false;
        member.lastStackInstructionAck = std::move(acknowledged);
        return true;
    }
    for (auto& retired : self.retiredSessions) {
        if (retired.owner != owner) continue;
        if (!retired.session) return retired.lastStackInstructionAck && *retired.lastStackInstructionAck == key;
        auto acknowledged = key;
        if (!retired.session->AcknowledgeStackInstructionRecord(owner, key)) return false;
        retired.lastStackInstructionAck = std::move(acknowledged);
        return true; // explicit Read refreshes both lanes before releasing a clean retired owner
    }
    return false;
}

ExecutionGroupResult OwnedExecutionGroup::Start(std::vector<ExecutionGroupSite> sites, bool explicitlyAuthorized,
    NativeTargetDisposition disposition, std::string_view sampleId, bool holdPeersOnHit, bool keepAcceptingAfterClean)
{
    auto& self = *impl_;
    if (self.started || self.closing)
        return self.Reject(ExecutionGroupAction::Start, "execution-group-already-used", ERROR_BUSY);
    if (!explicitlyAuthorized || disposition != NativeTargetDisposition::ResumeAndDetach ||
        sites.empty() || (!sampleId.empty() && !storage::IsUuid(sampleId)))
        return self.Reject(ExecutionGroupAction::Start, "execution-group-explicit-sites-required", ERROR_INVALID_PARAMETER);
    std::set<std::uint32_t> pids;
    for (const auto& site : sites) {
        if (!ValidSite(site) || !pids.insert(site.pid).second)
            return self.Reject(ExecutionGroupAction::Start, "execution-group-invalid-or-duplicate-site", ERROR_INVALID_PARAMETER);
    }
    if (!storage::NewId(self.collectionId))
        return self.Reject(ExecutionGroupAction::Start, "execution-group-identity-failed", ERROR_GEN_FAILURE);
    self.sampleId = sampleId;
    if (self.sampleId.empty() && !storage::NewId(self.sampleId))
        return self.Reject(ExecutionGroupAction::Start, "execution-group-sample-identity-failed", ERROR_GEN_FAILURE);
    // 先完成全部配置及会话的分配，再进行任何附加；启动失败也不覆盖既有成功 owner。
    std::vector<Impl::Member> frozen;
    frozen.reserve(sites.size());
    for (auto& site : sites)
    {
        // 每个集合成员由同一原会话保留Unknown，联停和归档才能看到该真实事件。
        frozen.push_back({std::move(site), std::make_unique<OwnedDataWatchSession>(true, impl_->publicationEvent.get()), {}, false, {}, {}, {}});
    }
    self.members = std::move(frozen);
    self.holdPeersOnHit = holdPeersOnHit;
    self.keepAcceptingAfterClean = keepAcceptingAfterClean;
    self.started = true;
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::Start, true, "execution-group-start-submitted", 0, {}};
    for (auto& member : self.members) {
        self.Attach(member);
    }
    return self.Result();
}

// 输入当前纯值快照，返回是否可显式追加；清退/恢复阶段不扩张原控制责任。
bool OwnedExecutionGroup::CanAppendMembers(const ExecutionGroupResult& current)
{
    return !current.collectionId.empty() && current.acceptingMembers &&
        (current.state == ExecutionGroupState::Active || current.state == ExecutionGroupState::HeldPartial ||
            current.state == ExecutionGroupState::HeldComplete || current.state == ExecutionGroupState::PartialFailure ||
            (current.clean && current.state == ExecutionGroupState::Closed));
}

// 新成员在任何附加前统一核对并分配；已有成员只无条件回读，保持原停点、条件和恢复资源。
ExecutionGroupResult OwnedExecutionGroup::AppendMembers(std::vector<ExecutionGroupSite> sites,
    bool explicitlyAuthorized, std::string_view collectionId)
{
    auto& self = *impl_; // 本端原串行worker唯一持有的集合。
    self.Observe(false);
    if (collectionId != self.collectionId || !CanAppendMembers(self.Result()))
    {
        return self.Reject(ExecutionGroupAction::AppendMembers, "execution-group-append-unavailable", ERROR_INVALID_STATE);
    }
    if (!explicitlyAuthorized || sites.empty())
    {
        return self.Reject(ExecutionGroupAction::AppendMembers, "execution-group-append-explicit-sites-required", ERROR_INVALID_PARAMETER);
    }
    // 先按容器真实剩余容量比较，后续reserve相加不会溢出；没有人为成员额度。
    if (sites.size() > self.members.max_size() - self.members.size())
    {
        return self.Reject(ExecutionGroupAction::AppendMembers, "execution-group-member-capacity-exhausted", ERROR_NOT_ENOUGH_MEMORY);
    }
    std::set<std::pair<std::uint32_t, std::uint64_t>> instances; // 保留旧代次的恢复账，新对象另加成员。
    std::set<std::uint32_t> requestedPids; // 同一批只接纳一个当前PID，不能先附加后才发现批内冲突。
    for (const auto& member : self.members)
    {
        instances.emplace(member.site.pid, member.site.creationFileTime);
    }
    for (const auto& site : sites)
    {
        if (!ValidSite(site) || !requestedPids.insert(site.pid).second ||
            !instances.emplace(site.pid, site.creationFileTime).second ||
            std::any_of(self.members.begin(), self.members.end(), [&](const auto& member) {
                return member.site.pid == site.pid && !member.current.clean;
            }))
        {
            return self.Reject(ExecutionGroupAction::AppendMembers, "execution-group-invalid-or-duplicate-site", ERROR_INVALID_PARAMETER);
        }
    }
    std::vector<Impl::Member> frozen; // 全部配置与session先分配，避免中途分配失败丢失已附加owner。
    frozen.reserve(sites.size());
    for (auto& site : sites)
    {
        frozen.push_back({std::move(site), std::make_unique<OwnedDataWatchSession>(true, impl_->publicationEvent.get()), {}, false, {}, {}, {}});
    }
    const auto first = self.members.size(); // 原目录索引保持稳定，新成员仅追加到末尾。
    self.members.reserve(first + frozen.size());
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::AppendMembers, true, "execution-group-append-submitted", 0, {}};
    self.operation->outcomes.reserve(frozen.size());
    for (auto& member : frozen)
    {
        self.members.push_back(std::move(member));
    }
    for (std::size_t index = first; index < self.members.size(); ++index)
    {
        self.Attach(self.members[index]); // 逐项原生结果，不承诺同时附加或同时冻结。
    }
    return self.Result();
}

ExecutionGroupResult OwnedExecutionGroup::Query()
{
    impl_->Observe();
    impl_->HoldPeers(); // 只由正常监控回读推进显式联停；保存/调查的QueryWithoutCondition不产生控制副作用。
    return impl_->Result();
}

bool OwnedExecutionGroup::Matches(const NativeControlResult& displayed, const NativeControlResult& current,
    const char** mismatch)
{
    if (mismatch) *mismatch = nullptr;
    const auto reject = [&](const char* stage) {
        if (mismatch) *mismatch = stage;
        return false;
    };
    const auto* selected = DataWatchHeldStop(displayed);
    const auto* live = DataWatchHeldStop(current);
    if (!SameBinding(displayed, current)) return reject("execution-stop-binding-changed");
    if (Unresolved(displayed) || Unresolved(current)) return reject("execution-stop-recovery-unresolved");
    if (displayed.status != NativeControlStatus::Held || current.status != NativeControlStatus::Held)
        return reject("execution-stop-no-longer-held");
    if (!selected || !displayed.pending) return reject("execution-stop-token-evidence-incomplete");
    if (!live || !current.pending) return reject("execution-stop-owner-evidence-incomplete");
    if (selected->event != live->event || selected->groupId != live->groupId || selected->stopId != live->stopId ||
        selected->actualEventThread != live->actualEventThread || selected->state != live->state ||
        selected->lastRequestId != live->lastRequestId || displayed.status != current.status ||
        displayed.stopReason != current.stopReason) return reject("execution-stop-event-changed");
    if (displayed.stopReason == NativeStopReason::ManualPause)
    {
        // 取消助手由原step请求和本事件授权，不另造pause/N，也不要求业务origin。
        const bool selectedCancel = IsDataWatchStepStop(displayed) && displayed.step->state == NativeStepState::Cancelled;
        const bool liveCancel = IsDataWatchStepStop(current) && current.step->state == NativeStepState::Cancelled;
        if (selectedCancel || liveCancel)
        {
            // stopToken只往返step身份；resourcesRestored是owner回读事实，不在票据投影中。
            // 两端仍须引用当前事件/组和完全相同的原请求；恢复未完成不能退回旧pause/N授权。
            if (!selectedCancel || !liveCancel || displayed.step->request != current.step->request ||
                !current.step->resourcesRestored) return reject("execution-stop-cancel-receipt-changed");
        }
        else if (!displayed.armedPause || !current.armedPause || displayed.armedPause->owner != current.armedPause->owner ||
            displayed.armedPause->request != current.armedPause->request ||
            displayed.armedPause->state != current.armedPause->state ||
            displayed.armedPause->event != current.armedPause->event ||
            displayed.armedPause->groupId != current.armedPause->groupId) return reject("execution-stop-pause-receipt-changed");
    }
    const auto& a = *displayed.group;
    const auto& b = *current.group;
    if (a.sampleId != b.sampleId || a.sessionId != b.sessionId || a.epoch != b.epoch || a.groupId != b.groupId ||
        a.stateRevision != b.stateRevision || a.membershipRevision != b.membershipRevision ||
        a.membershipSha256 != b.membershipSha256 || a.historical || b.historical ||
        a.state != b.state || a.members.size() != b.members.size() ||
        a.nativeEventState != b.nativeEventState || a.incidentalQuality != b.incidentalQuality ||
        a.incidentalThreadIds != b.incidentalThreadIds || a.origin.has_value() != b.origin.has_value())
        return reject("execution-stop-group-revision-changed");
    if (a.origin && (a.origin->threadId != b.origin->threadId || a.origin->phase != b.origin->phase || a.origin->hold != b.origin->hold))
        return reject("execution-stop-origin-changed");
    for (std::size_t i = 0; i < a.members.size(); ++i) {
        const auto& x = a.members[i];
        const auto& y = b.members[i];
        if (x.threadId != y.threadId || x.state != y.state || x.stopId != y.stopId || x.evidence != y.evidence)
            return reject("execution-stop-membership-changed");
    }
    const auto& x = *displayed.pending;
    const auto& y = *current.pending;
    if (displayed.debugThreadEntry != current.debugThreadEntry) return reject("execution-stop-debug-thread-source-changed");
    if (x != y ||
        displayed.frozenThreads.size() != current.frozenThreads.size()) return reject("execution-stop-pending-event-changed");
    if (displayed.breakpoint.has_value() != current.breakpoint.has_value() ||
        displayed.breakpointHit.has_value() != current.breakpointHit.has_value()) return reject("execution-stop-hit-kind-changed");
    if (displayed.breakpoint && (displayed.breakpoint->state != current.breakpoint->state ||
        displayed.breakpoint->address != current.breakpoint->address || displayed.breakpoint->rangeBytes != current.breakpoint->rangeBytes ||
        displayed.breakpoint->executionRanges != current.breakpoint->executionRanges)) return reject("execution-stop-binding-state-changed");
    if (displayed.breakpoint) {
        const auto& first = displayed.breakpoint->imageWrite;
        const auto& second = current.breakpoint->imageWrite;
        if (first.has_value() != second.has_value()) return reject("execution-stop-write-observation-changed");
        if (first && (first->sequence != second->sequence || first->instructionAddress != second->instructionAddress ||
            first->faultAddress != second->faultAddress || first->writeAddress != second->writeAddress ||
            first->tid != second->tid || first->threadCreation != second->threadCreation || first->before != second->before ||
            first->after != second->after || first->advanceSupported != second->advanceSupported ||
            first->completed != second->completed || first->decodeError != second->decodeError ||
            first->decodeEvidence != second->decodeEvidence))
            return reject("execution-stop-write-observation-changed");
    }
    if (displayed.breakpointHit && displayed.breakpointHit->address != current.breakpointHit->address)
        return reject("execution-stop-hit-address-changed");
    if (displayed.breakpointHit) {
        const auto& first = displayed.breakpointHit->dataChange;
        const auto& second = current.breakpointHit->dataChange;
        if (first.has_value() != second.has_value() || (first &&
            (first->watchedBytes != second->watchedBytes || first->changedByteMask != second->changedByteMask ||
                first->enrolledAfterStop != second->enrolledAfterStop)))
            return reject("execution-stop-data-change-changed");
    }
    for (std::size_t i = 0; i < displayed.frozenThreads.size(); ++i) {
        const auto& first = displayed.frozenThreads[i];
        const auto& second = current.frozenThreads[i];
        if (first.identity != second.identity || first.tid != second.tid || first.creationTime != second.creationTime)
            return reject("execution-stop-thread-instance-changed");
    }
    return true;
}

bool OwnedExecutionGroup::MatchesStep(const NativeControlResult& displayed, const NativeControlResult& current)
{
    return SameInstance(displayed, current) && displayed.step && current.step &&
        displayed.step->request == current.step->request;
}

// 输入显示会话及真实回读，输出活绑定是否仍可暂停；不要求旧停止组和事件。
bool OwnedExecutionGroup::MatchesPause(const NativeControlResult& displayed, const NativeControlResult& current)
{
    return SameBinding(displayed, current) && !Unresolved(displayed) && !Unresolved(current) && CanPauseDataWatchSession(displayed) &&
        CanPauseDataWatchSession(current) &&
        (displayed.status == NativeControlStatus::Accepted || displayed.status == NativeControlStatus::Released) &&
        (current.status == NativeControlStatus::Accepted || current.status == NativeControlStatus::Released);
}

bool OwnedExecutionGroup::CanPauseMember(const ExecutionGroupMember& member)
{
    const auto& state = member.control; // 混合暂停允许保留精确Held，无须重新提交Pause。
    return !(member.condition.last && member.condition.last->failureStage) && !Unresolved(state) && SameBinding(state, state) &&
        (Matches(state, state) || MatchesPause(state, state));
}

bool OwnedExecutionGroup::CanContinueMember(const ExecutionGroupMember& member)
{
    // 明确条件恢复责任不能因当前原生看似Armed就变成already-running。
    return !(member.condition.last && member.condition.last->failureStage) &&
        (ReleaseEligible(member.site, member.control, member.condition) || MatchesPause(member.control, member.control));
}

// 输入同一成员的配置、条件和当前回执，返回完整NX停点的追加资格；不查询或改变页保护。
bool OwnedExecutionGroup::CanAddRangeMember(const ExecutionGroupMember& member)
{
    const auto& state = member.control; // 仅原NX或无站点观察owner可准入；普通显式DR0绑定保持不变。
    return state.breakpoint && (state.breakpoint->rangeBytes || state.breakpoint->observationOnly) &&
        !state.breakpoint->writeWatchBytes && !state.breakpoint->imageWritePages &&
        !state.breakpoint->monitoredTid && !state.breakpoint->monitoredThreadCreation &&
        ReleaseEligible(member.site, state, member.condition);
}

// 新session表先核验全体原owner，不把裸PID转换为权威票据。后续旧接口再次回读并核对完整状态。
ExecutionGroupResult OwnedExecutionGroup::ApplySessions(std::span<const ExecutionGroupSessionEntry> sessions, bool all, bool pause,
    ExceptionDisposition disposition)
{
    std::vector<NativeControlResult> states; // 只复制调用方完整快照，不从当前状态补造stop。
    for (const auto& entry : sessions)
    {
        const auto* member = impl_->Find(entry.control); // PID+creation仅用于找原成员，完整owner必须一致。
        if (!member || entry.owner != member->session->Identity() || entry.owner.backendInstanceId.empty())
        {
            return impl_->Reject(pause ? ExecutionGroupAction::Pause : ExecutionGroupAction::Continue,
                "execution-group-foreign-owner", ERROR_INVALID_STATE);
        }
        states.push_back(entry.control);
    }
    return pause ? Pause(std::span<const NativeControlResult>(states), all) : Continue(std::span<const NativeControlResult>(states), all, disposition);
}

ExecutionGroupResult OwnedExecutionGroup::Pause(std::span<const ExecutionGroupSessionEntry> sessions, bool all)
{
    return ApplySessions(sessions, all, true); // 原owner全体核验后复用唯一串行混合实现。
}

ExecutionGroupResult OwnedExecutionGroup::PauseForImageProtection(const ExecutionGroupSessionEntry& displayed,
    const NativeImageProtectionRequest& protection)
{
    auto& self = *impl_;
    self.Observe(false);
    auto* member = self.Find(displayed.control);
    if (self.closing || !member || member->session->Identity() != displayed.owner ||
        !SameBinding(displayed.control, member->current) || !MatchesPause(displayed.control, member->current) ||
        !CanPauseDataWatchSession(member->current) || !member->current.breakpoint->imageWriteProcess)
        return self.Reject(ExecutionGroupAction::Pause, "execution-group-image-protection-pause-stale", ERROR_INVALID_STATE);
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::Pause, true, "execution-group-image-protection-pause", 0, {}};
    self.Outcome(*member, member->session->Pause(member->current, &protection));
    return self.Result();
}

ExecutionGroupResult OwnedExecutionGroup::Continue(std::span<const ExecutionGroupSessionEntry> sessions, bool all, ExceptionDisposition disposition)
{
    return ApplySessions(sessions, all, false, disposition); // 不创建新owner、不填充缺失成员。
}

// 全集或所选子集必须先全部通过准入，之后才逐成员调用同一个原session.Pause。
ExecutionGroupResult OwnedExecutionGroup::Pause(std::span<const NativeControlResult> displayedSessions, bool all)
{
    auto& self = *impl_; // 所有访问仍在调用方唯一串行worker。
    self.Observe(false); // 批次核验期间不让条件查询自动Continue任何成员。
    if (self.closing || !self.started || displayedSessions.empty() || displayedSessions.size() > self.members.size() ||
        (all && displayedSessions.size() != self.members.size()))
    {
        return self.Reject(ExecutionGroupAction::Pause, "execution-group-explicit-sessions-required", ERROR_INVALID_PARAMETER);
    }
    std::set<std::uint32_t> seen; // 重复/外来/重用PID在任何原生Pause调用前拒绝整个批次。
    for (const auto& state : displayedSessions)
    {
        const auto* member = self.Find(state); // 站点的PID+creation与原owner当前实例共同核对。
        if (!member || !seen.insert(state.pid).second || !SameBinding(state, member->current) ||
            Unresolved(state) || Unresolved(member->current) ||
            !(Matches(state, member->current) || MatchesPause(state, member->current)))
        {
            return self.Reject(ExecutionGroupAction::Pause, "execution-group-stale-or-foreign-session", ERROR_INVALID_STATE);
        }
    }
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::Pause, true, "execution-group-pause-submitted", 0, {}};
    for (const auto& state : displayedSessions)
    {
        auto& member = *self.Find(state); // 原session再次核对活绑定并分配自身pause/N，不创建第二owner。
        if (Matches(state, member.current))
        {
            self.Already(member, "already-held");
        }
        else
        {
            self.Outcome(member, member.session->Pause(state));
        }
    }
    return self.Result(); // 逐成员原回执分列；Pending与Held不混为同时冻结。
}

ExecutionGroupResult OwnedExecutionGroup::Continue(std::span<const NativeControlResult> displayedStops, bool all, ExceptionDisposition disposition)
{
    auto& self = *impl_;
    self.Observe(false); // 全部显示票据和分类核对之前不提交任何自动或手动释放。
    if (!ValidExceptionDisposition(disposition) || self.closing || !self.started || displayedStops.empty() || displayedStops.size() > self.members.size() ||
        (all && displayedStops.size() != self.members.size()))
        return self.Reject(ExecutionGroupAction::Continue, "execution-group-explicit-stops-required", ERROR_INVALID_PARAMETER);
    std::set<std::uint32_t> seen;
    for (const auto& stop : displayedStops) {
        const auto* member = self.Find(stop);
        if (disposition != ExceptionDisposition::Default && (!member ||
            member->current.stopReason != NativeStopReason::BreakpointException || !Matches(stop, member->current)))
            return self.Reject(ExecutionGroupAction::Continue, "exception-disposition-requires-each-breakpoint-exception", ERROR_INVALID_PARAMETER);
        if (!member || !seen.insert(stop.pid).second || !SameBinding(stop, member->current) ||
            Unresolved(stop) || Unresolved(member->current) ||
            !((Matches(stop, member->current) && self.Eligible(*member)) || MatchesPause(stop, member->current)))
            return self.Reject(ExecutionGroupAction::Continue, "execution-group-stale-or-foreign-stop", ERROR_INVALID_STATE);
    }
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::Continue, true, "execution-group-continue-submitted", 0, {}};
    // 前置核对不是跨进程事务；每个原会话仍在实际调用前再次核对自己的完整票据。
    for (const auto& stop : displayedStops) {
        auto& member = *self.Find(stop);
        if (MatchesPause(stop, member.current))
        {
            self.Already(member, "already-running");
        }
        else
        {
            self.Outcome(member, member.session->Continue(stop, disposition));
        }
    }
    return self.Result();
}

ExecutionGroupResult OwnedExecutionGroup::Step(const NativeControlResult& displayedStop, NativeStepMode mode)
{
    auto& self = *impl_;
    self.Observe(false); // 单成员动作只核对现状，失败准入不能触发其它成员条件自动继续。
    auto* member = self.Find(displayedStop);
    if (self.closing || !member || member->current.stopReason == NativeStopReason::ManualPause ||
        member->current.stopReason == NativeStopReason::BreakpointException ||
        !Matches(displayedStop, member->current) || !self.Eligible(*member) ||
        (mode != NativeStepMode::Into && mode != NativeStepMode::OverCall && mode != NativeStepMode::Out))
        return self.Reject(ExecutionGroupAction::Step, "execution-group-step-stale-stop", ERROR_INVALID_STATE);
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::Step, true, "execution-group-step-submitted", 0, {}};
    self.Outcome(*member, member->session->Step(displayedStop, mode));
    return self.Result();
}

ExecutionGroupResult OwnedExecutionGroup::CancelStep(const NativeControlResult& displayedStep)
{
    auto& self = *impl_;
    self.Observe(false); // 中止原成员步进时不替其它成员执行条件；控制副作用只属于明确目标。
    auto* member = self.Find(displayedStep);
    if (self.closing || !member || !MatchesStep(displayedStep, member->current))
        return self.Reject(ExecutionGroupAction::CancelStep, "execution-group-step-request-stale", ERROR_INVALID_STATE);
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::CancelStep, true, "execution-group-step-cancel-submitted", 0, {}};
    self.Outcome(*member, member->session->CancelStep(displayedStep));
    return self.Result();
}

// 输入点击时冻结的完整单成员停点和新范围，输出原范围事务回执；其它成员只作无条件回读。
bool OwnedExecutionGroup::AcknowledgeDebugThreadEntry(const ExecutionGroupSessionEntry& displayed) {
    auto& self = *impl_;
    self.Observe(false);
    auto* member = self.Find(displayed.control);
    return !self.closing && member && member->session->Identity() == displayed.owner &&
        SameBinding(displayed.control, member->current) && Matches(displayed.control, member->current) &&
        member->session->AcknowledgeDebugThreadEntry(displayed.control);
}

ExecutionGroupResult OwnedExecutionGroup::AddRange(const NativeControlResult& displayedStop,
    std::uint64_t address, std::uint64_t bytes)
{
    auto& self = *impl_; // 原集合的串行worker持有所有成员，不引入第二个owner。
    self.Observe(false); // 准入失败不能触发其它成员条件自动Continue。
    auto* member = self.Find(displayedStop); // 仅定位原成员，下面核对完整绑定、事件和修订。
    if (self.closing || !member || !SameBinding(displayedStop, member->current) ||
        !Matches(displayedStop, member->current) || !member->current.breakpoint ||
        (!member->current.breakpoint->rangeBytes && !member->current.breakpoint->observationOnly) ||
        member->current.breakpoint->writeWatchBytes || member->current.breakpoint->imageWritePages || !self.Eligible(*member))
    {
        return self.Reject(ExecutionGroupAction::AddRange, "execution-group-range-stale-stop", ERROR_INVALID_STATE);
    }
    if (!address || address % 4096 || !bytes || bytes % 4096 || address > UINT64_MAX - bytes)
    {
        return self.Reject(ExecutionGroupAction::AddRange, "execution-group-range-invalid-range", ERROR_INVALID_PARAMETER);
    }
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::AddRange, true, "execution-group-range-submitted", 0, {}};
    self.Outcome(*member, member->session->AddPrivateExecutionRange(displayedStop, address, bytes));
    return self.Result(); // 原生层负责实际页准入与新增页回滚，site保留Start时初始配置。
}

// 输入原成员身份及Held快照，只沿原session恢复保护；不释放任何手动或真实NX事件。
ExecutionGroupResult OwnedExecutionGroup::RearmPrivateExecutionPages(const ExecutionGroupSessionEntry& displayed,
    const NativeImageProtectionRequest* protection)
{
    auto& self = *impl_; // 原集合继续拥有成员及全部恢复责任。
    self.Observe(false); // 不对其它成员求条件或自动Continue。
    auto* member = self.Find(displayed.control); // 先定位，再核对完整owner与绑定。
    if (self.closing || !member || member->session->Identity() != displayed.owner ||
        !SameBinding(displayed.control, member->current) || !Matches(displayed.control, member->current) ||
        !member->current.breakpoint || (!member->current.breakpoint->rangeBytes &&
            !(protection && member->current.breakpoint->imageWriteProcess)) || !self.Eligible(*member))
    {
        return self.Reject(ExecutionGroupAction::Rearm, "execution-group-rearm-stale-stop", ERROR_INVALID_STATE);
    }
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::Rearm, true, "execution-group-rearm-submitted", 0, {}};
    self.Outcome(*member, member->session->RearmPrivateExecutionPages(displayed.control, protection));
    return self.Result(); // 同一停止组和票据原样保留，调用方再核对实际页保护。
}

ExecutionGroupResult OwnedExecutionGroup::FollowImageExecution(const ExecutionGroupSessionEntry& displayed,
    std::uint64_t address, bool retainExecutionPages)
{
    auto& self = *impl_; // 原集合只定位成员，不创建额外调试owner。
    self.Observe(false); // 不求条件、不隐式继续其它成员。
    auto* member = self.Find(displayed.control); // 强进程实例定位后核对完整owner及原Held票据。
    if (self.closing || !member || member->session->Identity() != displayed.owner || !address ||
        !SameBinding(displayed.control, member->current) || !Matches(displayed.control, member->current) ||
        !self.Eligible(*member))
    {
        return self.Reject(ExecutionGroupAction::FollowImage, "execution-group-image-follow-stale-stop", ERROR_INVALID_STATE);
    }
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::FollowImage, true,
        "execution-group-image-follow-submitted", 0, {}};
    self.Outcome(*member, member->session->FollowImageExecution(displayed.control, address, retainExecutionPages));
    return self.Result(); // 原配置保留，实际绑定和转换代次由同一control回执表达。
}

ExecutionGroupResult OwnedExecutionGroup::DeferExecution(const ExecutionGroupSessionEntry& displayed)
{
    auto& self = *impl_;
    self.Observe(false);
    auto* member = self.Find(displayed.control);
    if (self.closing || !member || member->session->Identity() != displayed.owner ||
        !SameBinding(displayed.control, member->current) || !Matches(displayed.control, member->current) || !self.Eligible(*member))
        return self.Reject(ExecutionGroupAction::Continue, "execution-group-defer-stale-stop", ERROR_INVALID_STATE);
    // 保留既有协议枚举；本操作的实际处置须读control.deferredExecution，不冒充普通Continue完成。
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::Continue, true, "execution-group-defer-submitted", 0, {}};
    self.Outcome(*member, member->session->DeferExecution(displayed.control));
    return self.Result();
}

ExecutionGroupResult OwnedExecutionGroup::ResumeDeferredExecution(const NativeDeferredExecutionKey& key)
{
    auto& self = *impl_;
    const auto found = std::find_if(self.members.begin(), self.members.end(), [&](const auto& member) {
        return member.session->Identity() == key.owner;
    });
    if (found == self.members.end() || !found->accepted)
        return self.Reject(ExecutionGroupAction::Continue, "execution-group-resume-deferred-foreign-owner", ERROR_INVALID_DATA);
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::Continue, true, "execution-group-resume-deferred-submitted", 0, {}};
    self.Outcome(*found, found->session->ResumeDeferredExecution(key));
    return self.Result(); // 未重投递前，结果中的旧停止组始终historical且无当前pending。
}

ExecutionGroupResult OwnedExecutionGroup::SubmitColdExecution(const NativeColdExecutionRequest& request)
{
    auto& self = *impl_;
    const auto found = std::find_if(self.members.begin(), self.members.end(), [&](const auto& member) {
        return member.session->Identity() == request.owner;
    });
    if (self.closing || found == self.members.end() || !found->accepted ||
        found->site.pid != request.pid || found->site.creationFileTime != request.processCreationTime)
        return self.Reject(ExecutionGroupAction::SubmitColdExecution, "execution-group-cold-foreign-instance", ERROR_INVALID_STATE);
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::SubmitColdExecution, true,
        "execution-group-cold-submit", 0, {}};
    self.Outcome(*found, found->session->SubmitColdExecution(request));
    return self.Result();
}

ExecutionGroupResult OwnedExecutionGroup::QueryColdExecution(const OwnerIdentity& owner, std::string_view requestId)
{
    auto& self = *impl_;
    const auto found = std::find_if(self.members.begin(), self.members.end(), [&](const auto& member) {
        return member.session->Identity() == owner;
    });
    if (found == self.members.end())
        return self.Reject(ExecutionGroupAction::QueryColdExecution, "execution-group-cold-foreign-owner", ERROR_INVALID_DATA);
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::QueryColdExecution, true,
        "execution-group-cold-query", 0, {}};
    self.Outcome(*found, found->session->QueryColdExecution(owner, requestId));
    return self.Result();
}

ExecutionGroupResult OwnedExecutionGroup::ReleaseColdExecutionBoundary(const NativeColdExecutionBoundaryToken& token)
{
    auto& self = *impl_;
    const auto found = std::find_if(self.members.begin(), self.members.end(), [&](const auto& member) {
        return member.session->Identity() == token.owner;
    });
    if (self.closing || found == self.members.end() || !found->accepted)
        return self.Reject(ExecutionGroupAction::ReleaseColdBoundary, "execution-group-cold-release-foreign-owner", ERROR_INVALID_DATA);
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::ReleaseColdBoundary, true,
        "execution-group-cold-release", 0, {}};
    self.Outcome(*found, found->session->ReleaseColdExecutionBoundary(token));
    return self.Result();
}

ExecutionGroupResult OwnedExecutionGroup::BindImageExecution(const ExecutionGroupSessionEntry& displayed,
    const std::wstring& modulePath, std::optional<std::uint32_t> rva, const std::string& exactExport)
{
    auto& self = *impl_;
    self.Observe(false);
    auto* member = self.Find(displayed.control);
    if (self.closing || !member || member->session->Identity() != displayed.owner ||
        !SameBinding(displayed.control, member->current) || !Matches(displayed.control, member->current) ||
        !self.Eligible(*member))
        return self.Reject(ExecutionGroupAction::BindImage, "execution-group-image-bind-stale-stop", ERROR_INVALID_STATE);
    if (modulePath.empty() || rva.has_value() == !exactExport.empty())
        return self.Reject(ExecutionGroupAction::BindImage, "execution-group-image-bind-invalid-selector", ERROR_INVALID_PARAMETER);
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::BindImage, true,
        "execution-group-image-bind-submitted", 0, {}};
    self.Outcome(*member, member->session->BindImageExecution(displayed.control, modulePath, rva, exactExport));
    return self.Result();
}

// 原集合只核对成员目录和精确事件；实际前后停点、强实例及逐页读取由原会话负责。
ProcessMemorySnapshotResult OwnedExecutionGroup::CaptureMemory(const ExecutionGroupSessionEntry& displayed,
    const memory::Plan& plan, const std::atomic_bool* cancel)
{
    auto& self = *impl_; // 必须由拥有原集合的同一个串行worker调用。
    self.Observe(false);
    auto* member = self.Find(displayed.control); // PID+创建时间定位，下面再核对完整原owner和停止身份。
    if (self.closing || !member || member->session->Identity() != displayed.owner ||
        !Matches(displayed.control, member->current))
    {
        ProcessMemorySnapshotResult rejected; // 拒绝也保留实际请求，不伪造空读取成功。
        rejected.request.plan = plan;
        rejected.request.source = ProcessMemorySource::HeldEvent;
        rejected.stage = "execution-group-memory-stale-stop";
        rejected.win32Error = ERROR_INVALID_STATE;
        return rejected;
    }
    return member->session->CaptureMemory(displayed.control, plan, cancel); // 不创建新暂停组或调试owner。
}

ExecutionGroupResult OwnedExecutionGroup::CloseMember(const OwnerIdentity& owner)
{
    auto& self = *impl_; // 调用方原worker串行执行，只接受集合实际持有的会话身份。
    const auto found = std::find_if(self.members.begin(), self.members.end(), [&](const auto& member) {
        return member.session->Identity() == owner;
    });
    if (!self.started || self.closing || owner.backendInstanceId.empty() || found == self.members.end())
    {
        return self.Reject(ExecutionGroupAction::Close, "execution-group-close-foreign-owner", ERROR_INVALID_STATE);
    }
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::Close, true,
        "execution-group-member-close-submitted", 0, {}};
    self.Outcome(*found, found->session->Close()); // 原会话恢复NX/TF/暂停；不删除尚未clean的对象。
    return self.Result();
}

std::uint32_t OwnedExecutionGroup::SetThreadTracking(const OwnerIdentity& owner, std::uint32_t tid,
    std::uint64_t creation, bool tracking)
{
    auto& self = *impl_;
    const auto found = std::find_if(self.members.begin(), self.members.end(), [&](const auto& member) {
        return member.session->Identity() == owner;
    });
    if (!self.started || self.closing || found == self.members.end() || !found->accepted)
        return ERROR_INVALID_STATE;
    const auto result = found->session->SetThreadTracking(tid, creation, tracking);
    found->current = found->session->QueryWithoutCondition(); // 不覆盖其它成员、不应用条件。
    return result.win32Error;
}

std::uint32_t OwnedExecutionGroup::RegisterAgentLoaderThread(const OwnerIdentity& owner, std::uintptr_t process, std::uintptr_t thread)
{
    for (auto& member : impl_->members) if (member.accepted && member.session->Identity() == owner)
        return member.session->RegisterAgentLoaderThread(process, thread);
    return ERROR_INVALID_STATE;
}

NativeControlResult OwnedExecutionGroup::BindObservationImageSite(const OwnerIdentity& owner, const NativeObservationImageSiteRequest& request)
{
    for (auto& member : impl_->members) if (member.accepted && member.session->Identity() == owner)
        return member.session->BindObservationImageSite(request);
    NativeControlResult result; result.win32Error = ERROR_INVALID_STATE; return result;
}
NativeControlResult OwnedExecutionGroup::RetireObservationImageSite(const OwnerIdentity& owner, std::string_view requestId)
{
    for (auto& member : impl_->members) if (member.accepted && member.session->Identity() == owner)
        return member.session->RetireObservationImageSite(requestId);
    NativeControlResult result; result.win32Error = ERROR_INVALID_STATE; return result;
}

NativeMappingCheckResult OwnedExecutionGroup::CheckMapping(const ExecutionGroupSessionEntry& displayed,
    NativeMappingSpan range, std::uint64_t generation)
{
    for (const auto& member : impl_->members) {
        if (member.session && member.session->Identity() == displayed.owner)
            return member.session->CheckMapping(displayed.owner, displayed.control, range, generation);
    }
    NativeMappingCheckResult result;
    result.win32Error = ERROR_NOT_FOUND;
    return result;
}

NativeMappingLifecycleReceipt OwnedExecutionGroup::ObserveMappingLifecycle(const OwnerIdentity& owner,
    std::uint32_t sourcePid, std::uint64_t sourceCreation, std::uint64_t sessionIdentity,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    for (const auto& member : impl_->members) {
        if (member.session && member.session->Identity() == owner)
            return member.session->ObserveMappingLifecycle(owner, sourcePid, sourceCreation, sessionIdentity, packet);
    }
    NativeMappingLifecycleReceipt result;
    result.win32Error = ERROR_NOT_FOUND;
    return result;
}

// 原worker传入清退完成的原owner与新的真实请求范围；不复用旧stop或旧NX目录。
ExecutionGroupResult OwnedExecutionGroup::ReopenCleanMember(const OwnerIdentity& owner,
    ExecutionGroupSite site, std::string_view collectionId)
{
    auto& self = *impl_; // 唯一原集合，没有第二个常驻会话或轮询源。
    self.Observe(false);
    const auto found = std::find_if(self.members.begin(), self.members.end(), [&](const auto& member) {
        return member.session->Identity() == owner;
    });
    if (!self.started || self.closing || !self.keepAcceptingAfterClean || collectionId != self.collectionId ||
        owner.backendInstanceId.empty() || owner.sampleId != self.sampleId ||
        !ValidSite(site) || found == self.members.end() || !found->current.clean || found->current.attached ||
        found->current.firstRecoveryFailure || site.pid != found->site.pid ||
        site.creationFileTime != found->site.creationFileTime)
    {
        return self.Reject(ExecutionGroupAction::AppendMembers, "execution-group-reopen-unavailable", ERROR_INVALID_STATE);
    }
    // 在任何替换前准备新session、旧流摘要及退役槽；分配失败仍由原成员持有全部未ACK记录。
    auto session = std::make_unique<OwnedDataWatchSession>(true, impl_->publicationEvent.get()); // 新准入沿既有Attach路径创建原owner。
    const auto coverage = found->session->ReadExceptionCoverage(); // control.clean绝不当作队列已排空。
    const auto stackCoverage = found->session->ReadStackInstructionCoverage();
    Impl::RetiredSession retired; // 完整原身份和coverage在释放旧session之后仍存在。
    retired.owner = found->session->Identity();
    retired.coverage = coverage.coverage;
    retired.pendingRecords = coverage.pendingRecords;
    retired.lastExceptionAck = found->lastExceptionAck;
    retired.stackCoverage = stackCoverage.coverage;
    retired.pendingStackRecords = stackCoverage.pendingRecords;
    retired.lastStackInstructionAck = found->lastStackInstructionAck;
    retired.imageLoads = found->imageLoadsRead ? found->imageLoads : found->session->ReadImageLoadSource();
    retired.imageLoadsRead = true;
    retired.releaseReadbacks = found->releaseReadbacks; // 先复制成功，再转移原session；失败不丢原回读责任。
    self.retiredSessions.push_back(std::move(retired)); // 先取得可拥有旧session的槽，不在替换之后分配。
    self.retiredSessions.back().session = std::move(found->session);
    found->session = std::move(session);
    found->lastExceptionAck.reset(); // 新owner独立ACK流，不能借用旧流最后键。
    found->lastStackInstructionAck.reset();
    found->imageLoads.reset();
    found->imageLoadsRead = false; // 新完整owner不继承旧终态来源。
    found->releaseReadbacks.clear();
    found->site = std::move(site);
    found->current = {};
    found->accepted = false;
    found->peerHoldEvent.reset(); // 旧事件留在原队列，新准入不得继承旧联停判据。
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::AppendMembers, true,
        "execution-group-member-reopen-submitted", 0, {}};
    self.Attach(*found); // 新强实例核验及NX安装仍由原Attach路径执行。
    return self.Result();
}

ExecutionGroupResult OwnedExecutionGroup::Close()
{
    auto& self = *impl_;
    self.closing = true; // 任何原生清退开始前关闭全部新控制准入。
    self.operation = ExecutionGroupOperation{ExecutionGroupAction::Close, true, "execution-group-close-submitted", 0, {}};
    for (auto& member : self.members) self.Outcome(member, member.session->Close());
    return self.Result();
}

} // namespace ks::cli::behavior_analysis::control
