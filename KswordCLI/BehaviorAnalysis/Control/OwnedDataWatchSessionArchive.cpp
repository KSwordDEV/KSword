#include "OwnedDataWatchSession.h"

#include "../Project/ProjectNativeExecution.h"
#include "../Project/ProjectStorage.h"

#include <utility>

namespace ks::cli::behavior_analysis::control {

ProcessMemorySnapshotResult OwnedDataWatchSession::CaptureMemory(const NativeControlResult& displayedStop,
    const memory::Plan& plan, const std::atomic_bool* cancel)
{
    ProcessMemorySnapshotRequest request;
    request.plan = plan;
    request.source = ProcessMemorySource::HeldEvent;
    const auto* stop = DataWatchHeldStop(displayedStop);
    if (stop && displayedStop.group) {
        request.stop = ProcessGroupStop{{displayedStop.pid, displayedStop.processCreationTime}, stop->groupId,
            stop->stopId, stop->event, displayedStop.group->stateRevision};
    }
    if (!owner_ || closing_ || !stop || !displayedStop.group ||
        displayedStop.group->sampleId != identity_.sampleId || displayedStop.group->sessionId != identity_.sessionId ||
        displayedStop.group->epoch != identity_.epoch || stop->event.backendInstanceId != identity_.backendInstanceId) {
        ProcessMemorySnapshotResult result;
        result.request = std::move(request);
        result.stage = "data-watch-memory-stale-stop";
        result.win32Error = ERROR_INVALID_STATE;
        return result;
    }
    // 不调用 ApplyCondition/Query：读取请求本身不会触发条件的自动继续。
    return CaptureNativeStopMemory(*owner_, identity_, request, cancel);
}

// 调查与项目写入单独编译，纯会话消费者仍只链接原有控制依赖。
Ksword::BehaviorAnalysis::ProjectResult OwnedDataWatchSession::SaveExecution(Ksword::BehaviorAnalysis::ProjectDocument& project,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence,
    const NativeControlResult& displayedStop, Ksword::BehaviorAnalysis::ProjectNativeExecutionReceipt& receipt)
{
    namespace storage = Ksword::BehaviorAnalysis::ProjectStorage;
    receipt = {};
    receipt.ordinal = ordinal;
    if (owner_ && displayedStop.selectedStack) {
        if (selectedEvidenceSaveReceipt_ &&
            (selectedEvidenceSaveFailed_ || !selectedEvidenceSaveAcknowledged_ || selectedEvidenceSaveReceipt_->ordinal == ordinal))
            return SaveSelectedStackEvidence(project, ordinal, previousSequence, receipt);
        // 回执属于原writer事务；同一ordinal的重复保存只回放已核验回执并补原ACK。
        const auto acknowledge = [&]() -> Ksword::BehaviorAnalysis::ProjectResult {
            receipt = *selectedSaveReceipt_;
            if (selectedSaveWriteFailed_ || !receipt.verified || !receipt.raw.flushed)
                return storage::Failure(Ksword::BehaviorAnalysis::ProjectError::RecoveryRequired, "selectedStackOriginalWriteBlocked");
            if (!selectedSaveAcknowledged_) {
                const auto& end = *receipt.raw.flushed;
                const NativeSelectedStackAckLocation location{receipt.ordinal, end.byteOffset, end.blockOrdinal,
                    end.lastSequence, receipt.sha256};
                const auto acknowledged = owner_->AcknowledgeSelectedStackRecord(*selectedSaveRecord_, location);
                if (!acknowledged.accepted || !acknowledged.recorded)
                    return storage::Failure(Ksword::BehaviorAnalysis::ProjectError::RecoveryRequired, "selectedStackExactAck");
                selectedSaveAcknowledged_ = true;
            }
            return {};
        };
        if (selectedSaveReceipt_) {
            if (selectedSaveProject_ != &project || !project.Info() || selectedSaveProjectId_ != project.Info()->projectId ||
                selectedSaveRecord_->owner != identity_ || selectedSaveRecord_->leaseId != displayedStop.selectedStack->leaseId)
                return storage::Failure(Ksword::BehaviorAnalysis::ProjectError::InvalidArgument, "selectedStackWriterMismatch");
            if (selectedSaveReceipt_->ordinal == ordinal && selectedSavePrevious_ == previousSequence)
                return acknowledge();
            if (!selectedSaveAcknowledged_ || selectedSaveWriteFailed_)
                return storage::Failure(Ksword::BehaviorAnalysis::ProjectError::RecoveryRequired, "selectedStackOriginalTransactionPending");
            if (ordinal <= selectedSaveReceipt_->ordinal)
                return storage::Failure(Ksword::BehaviorAnalysis::ProjectError::InvalidArgument, "selectedStackOrdinalNotAdvanced");
        }
        const auto batch = owner_->ReadSelectedStackRecords();
        if (batch.records.empty()) return SaveSelectedStackEvidence(project, ordinal, previousSequence, receipt);
        const auto& record = *batch.records.front();
        if (record.owner != identity_ || record.leaseId != displayedStop.selectedStack->leaseId)
            return storage::Failure(Ksword::BehaviorAnalysis::ProjectError::InvalidArgument, "selectedStackOwnerMismatch");
        if (!project.Info())
            return storage::Failure(Ksword::BehaviorAnalysis::ProjectError::NotOpen, "selectedStackProject");
        auto projectId = project.Info()->projectId; // 分配先于持久槽位和writer，不留下半个新事务。
        auto pendingReceipt = std::make_shared<Ksword::BehaviorAnalysis::ProjectNativeExecutionReceipt>();
        pendingReceipt->ordinal = ordinal; // 所有持久槽位先于writer；异常不得丢失已开始的事务。
        selectedSaveRecord_ = batch.records.front();
        selectedSaveReceipt_ = std::move(pendingReceipt);
        selectedSaveProject_ = &project;
        selectedSaveProjectId_.swap(projectId);
        selectedSavePrevious_ = previousSequence;
        selectedSaveAcknowledged_ = false;
        selectedSaveWriteFailed_ = true;
        const auto written = Ksword::BehaviorAnalysis::WriteNativeSelectedStackRecord(project, ordinal, previousSequence, record, *selectedSaveReceipt_);
        receipt = *selectedSaveReceipt_;
        if (!written) return written;
        selectedSaveWriteFailed_ = false;
        return acknowledge();
    }
    if (!owner_ || closing_) {
        return storage::Failure(Ksword::BehaviorAnalysis::ProjectError::InvalidArgument, "dataWatchExecutionUnavailable");
    }
    const auto current = QueryWithoutCondition(); // 保留会话既有恢复失败；不运行条件，不申请继续。
    const auto execution = NativeExecutionFromOwnedStop(current); // 当前停点的执行事实，不从旧显示快照重建。
    const auto imageWrite = NativeImageWriteFromOwnedStop(current); // 映像页写事务使用独立文档类型归档。
    if (!MatchesDisplayedStop(displayedStop, current) || (!execution && !imageWrite)) {
        return storage::Failure(Ksword::BehaviorAnalysis::ProjectError::InvalidArgument, "dataWatchExecutionStaleStop");
    }
    return Ksword::BehaviorAnalysis::WriteNativeExecution(project, identity_, ordinal, previousSequence, current, receipt);
}

Ksword::BehaviorAnalysis::ProjectResult OwnedDataWatchSession::SaveSelectedStackEvidence(
    Ksword::BehaviorAnalysis::ProjectDocument& project, std::uint64_t ordinal,
    std::optional<std::uint64_t> previousSequence, Ksword::BehaviorAnalysis::ProjectNativeExecutionReceipt& receipt) {
    namespace p = Ksword::BehaviorAnalysis;
    namespace storage = p::ProjectStorage;
    receipt = {};
    if (!owner_ || !project.Info()) return storage::Failure(p::ProjectError::NotOpen, "selectedStackEvidenceProject");
    if (selectedSaveReceipt_ && selectedSaveWriteFailed_)
        return storage::Failure(p::ProjectError::RecoveryRequired, "selectedStackOriginalTransactionPending");
    if (selectedSaveReceipt_ && ordinal <= selectedSaveReceipt_->ordinal)
        return storage::Failure(p::ProjectError::RecoveryRequired, "selectedStackOriginalOrdinalReserved");
    const auto acknowledge = [&]() -> p::ProjectResult {
        receipt = *selectedEvidenceSaveReceipt_;
        if (selectedEvidenceSaveFailed_ || !receipt.verified || !receipt.raw.flushed)
            return storage::Failure(p::ProjectError::RecoveryRequired, "selectedStackEvidenceOriginalWriteBlocked");
        if (!selectedEvidenceSaveAcknowledged_) {
            if (!owner_->AcknowledgeSelectedStackEvidence(identity_, selectedEvidenceSaveRecord_->sequence))
                return storage::Failure(p::ProjectError::RecoveryRequired, "selectedStackEvidenceExactDelivery");
            selectedEvidenceSaveAcknowledged_ = true;
        }
        return {};
    };
    if (selectedEvidenceSaveReceipt_) {
        if (selectedEvidenceSaveProject_ != &project || selectedEvidenceSaveProjectId_ != project.Info()->projectId ||
            selectedEvidenceSaveRecord_->anchor.owner != identity_)
            return storage::Failure(p::ProjectError::InvalidArgument, "selectedStackEvidenceWriterMismatch");
        if (selectedEvidenceSaveReceipt_->ordinal == ordinal && selectedEvidenceSavePrevious_ == previousSequence) return acknowledge();
        if (selectedEvidenceSaveFailed_ || !selectedEvidenceSaveAcknowledged_ || ordinal <= selectedEvidenceSaveReceipt_->ordinal)
            return storage::Failure(p::ProjectError::RecoveryRequired, "selectedStackEvidenceOriginalTransactionPending");
    }
    const auto batch = owner_->ReadSelectedStackEvidence();
    if (batch.incomplete) return storage::Failure(p::ProjectError::RecoveryRequired, "selectedStackEvidenceIncomplete");
    if (batch.records.empty()) return storage::Failure(p::ProjectError::InvalidArgument, "selectedStackNoPendingEvidence");
    if (batch.records.front()->anchor.owner != identity_)
        return storage::Failure(p::ProjectError::InvalidArgument, "selectedStackEvidenceOwnerMismatch");
    if (!selectedSaveRecord_ || batch.records.front()->anchor.sequence > selectedSaveRecord_->sequence)
        return storage::Failure(p::ProjectError::RecoveryRequired, "selectedStackEvidenceAnchorNotSaved");
    auto projectId = project.Info()->projectId;
    auto pending = std::make_shared<p::ProjectNativeExecutionReceipt>(); pending->ordinal = ordinal;
    selectedEvidenceSaveRecord_ = batch.records.front(); selectedEvidenceSaveReceipt_ = std::move(pending);
    selectedEvidenceSaveProject_ = &project; selectedEvidenceSaveProjectId_.swap(projectId);
    selectedEvidenceSavePrevious_ = previousSequence;
    selectedEvidenceSaveAcknowledged_ = false; selectedEvidenceSaveFailed_ = true;
    const auto written = p::WriteNativeSelectedStackEvidence(project, ordinal, previousSequence,
        *selectedEvidenceSaveRecord_, *selectedEvidenceSaveReceipt_);
    receipt = *selectedEvidenceSaveReceipt_;
    if (!written) return written;
    selectedEvidenceSaveFailed_ = false;
    return acknowledge();
}

} // namespace ks::cli::behavior_analysis::control
