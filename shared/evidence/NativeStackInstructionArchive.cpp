#include "NativeStackInstructionArchive.h"
#include <winerror.h>
#include <stdexcept>

namespace Ksword::Evidence {
namespace project = BehaviorAnalysis;

// 首次实际使用时冻结规则库；坏包同样冻结，后续Describe和重试不读文件。
void NativeStackInstructionArchive::Initialize()
{
    if (initialized_) return;
    rules_ = project::Detection::LoadStackBehaviorRuleDatabase();
    initialized_ = true;
}
// 输入同wrapper已有库，仅登记共享拥有权，不新读当前目录。
void NativeStackInstructionArchive::Initialize(std::shared_ptr<const project::Detection::StackBehaviorRuleDatabase> rules)
{
    if (initialized_) return;
    rules_ = std::move(rules);
    initialized_ = true;
}
// 项目模式必须实际观察空队列且无失败事务；明确无项目模式保持未归档并允许释放。
bool NativeStackInstructionArchive::ReadyToRelease() const noexcept
{
    return configurationKnown_ && (!configured_ || (observed_ && !failed_ && !pending_ && !HasPendingTransaction()));
}
// 汇总当前/退役owner的真实待确认数，计数溢出不能变成pending=0。
void NativeStackInstructionArchive::ObserveCoverage(std::vector<Coverage> snapshots, bool retired)
{
    std::uint64_t pending = 0;
    bool allRetired = !snapshots.empty(); // 集合按各原owner退役值判断，不借用当前选择。
    for (auto& snapshot : snapshots) {
        if (snapshot.pendingRecords > UINT64_MAX - pending) throw std::length_error("native-stack-pending-capacity");
        pending += snapshot.pendingRecords;
        snapshot.retired = snapshot.retired || retired;
        allRetired = allRetired && snapshot.retired;
        // Normal instruction gaps are retained Unknown evidence. Only actual
        // missing records/resource coverage and counter overflow mean loss.
        incomplete_ = incomplete_ || snapshot.coverage.missingRecords != 0 || snapshot.coverage.counterOverflow;
    }
    coverage_ = std::move(snapshots);
    pending_ = pending;
    observed_ = true;
    retired_ = retired_ || retired || allRetired;
}
// 沿同一冻结事务刷盘/读回，推进一次共享游标后精确ACK；失败不换原项或占新段。
bool NativeStackInstructionArchive::Finish(project::ProjectDocument& document, std::uint64_t& ordinal,
    std::optional<std::uint64_t>& previous, const std::function<bool(const Owner&, const Key&)>& acknowledge)
{
    if (!transaction_.Prepared()) {
        if (!ordinal || ordinal == UINT64_MAX) {
            result_ = {project::ProjectError::LimitExceeded, 0, "nativeStackOrdinalExhausted"};
            return false;
        }
        result_ = project::PrepareNativeStackInstructionAppend(document, ordinal, previous, *pendingRecord_, transaction_, rules_.get());
        if (!result_) return false;
        advanced_ = false;
    }
    result_ = project::WriteNativeStackInstruction(document, transaction_, receipt_);
    if (!result_) return false;
    if (!transaction_.Verified() || !receipt_.verified || !receipt_.raw.flushed) {
        result_ = {project::ProjectError::RecoveryRequired, 0, "nativeStackFlushUnconfirmed"};
        return false;
    }
    // 调用方必须沿用原共享游标；已确认但未ACK的段不能被其它writer越过。
    if ((!advanced_ && ordinal != receipt_.ordinal) ||
        (advanced_ && (ordinal != receipt_.ordinal + 1 || previous != receipt_.raw.flushed->lastSequence))) {
        result_ = {project::ProjectError::RecoveryRequired, 0, "nativeStackSharedCursorChanged"};
        return false;
    }
    if (!advanced_) {
        // The same transaction may be retried after ACK failed. The cursor
        // advances exactly once, even though ACK and write completion differ.
        previous = receipt_.raw.flushed->lastSequence;
        ++ordinal;
        ++verified_;
        advanced_ = true;
    }
    // 通知的全部分配先于ACK；失败仍有原记录/事务/游标，不能弹出后才发现无法交付。
    auto delivery = std::make_shared<NativeStackInstructionDelivery>();
    delivery->record = pendingRecord_;
    delivery->document = transaction_.VerifiedDocument();
    delivery->receipt = receipt_;
    if (!delivery->document) {
        result_ = {project::ProjectError::RecoveryRequired, 0, "nativeStackVerifiedDocumentMissing"};
        return false;
    }
    if (!acknowledge(pendingRecord_->owner, pendingRecord_->key)) {
        result_ = {project::ProjectError::RecoveryRequired, 0, "nativeStackAcknowledgeFailed"};
        return false;
    }
    delivery_ = std::move(delivery);
    pendingRecord_.reset();
    transaction_ = project::ProjectNativeStackInstructionAppend{};
    advanced_ = false;
    return true;
}
// 读轻量coverage后才取写入批次；普通轮询不恢复失败写入，显式Retry/Close只尝试一轮。
bool NativeStackInstructionArchive::DrainRecords(project::ProjectDocument* document, std::string_view sample,
    std::uint64_t& ordinal, std::optional<std::uint64_t>& previous,
    const std::function<std::vector<Batch>()>& read, const std::function<std::vector<Coverage>()>& readCoverage,
    const std::function<bool(const Owner&, const Key&)>& acknowledge, bool retry, bool retired, bool laneBlocked)
{
    configured_ = document != nullptr;
    configurationKnown_ = true;
    retired_ = retired_ || retired;
    observed_ = false; // a failed current coverage read cannot reuse an old empty snapshot
    try {
        ObserveCoverage(readCoverage(), retired);
        if (!document) {
            result_ = {project::ProjectError::NotOpen, 0, "nativeStackNotArchivedNoProject"};
            return true; // explicit unarchived mode never consumes queue items
        }
        if (failed_ && !retry) return false;
        failed_ = false;
        if (!pending_ && !HasPendingTransaction()) { result_ = {}; return true; }
        if (laneBlocked) {
            result_ = {project::ProjectError::RecoveryRequired, 0, "nativeStackSharedLaneBlocked"};
            failed_ = true;
            return false;
        }
        Initialize(); // 独立Handoff调用也沿用相同冻结语义，不要求调用方先手动初始化。
        // Always finish a previously frozen transaction before reading a new
        // batch; queue/selection changes cannot replace its owner or ACK key.
        if (pendingRecord_) {
            if (pendingRecord_->owner.sampleId != sample) {
                result_ = {project::ProjectError::InvalidArgument, 0, "nativeStackSampleChanged"};
                failed_ = true;
                return false;
            }
            failed_ = true;
            if (!Finish(*document, ordinal, previous, acknowledge)) return false;
            failed_ = false;
            ObserveCoverage(readCoverage(), retired);
        }
        if (pending_) {
            const auto batches = read();
            for (const auto& batch : batches) {
                if (batch.owner.sampleId != sample && !batch.records.empty()) {
                    result_ = {project::ProjectError::InvalidArgument, 0, "nativeStackSampleChanged"};
                    failed_ = true;
                    return false;
                }
                for (const auto& record : batch.records) {
                    if (!record || !record->facts || record->owner != batch.owner) {
                        result_ = {project::ProjectError::InvalidArgument, 0, "nativeStackQueueIdentity"};
                        failed_ = true;
                        return false;
                    }
                    pendingRecord_ = record;
                    failed_ = true; // exceptions preserve this record and stop automatic retry
                    if (!Finish(*document, ordinal, previous, acknowledge)) return false;
                    failed_ = false;
                }
            }
        }
        ObserveCoverage(readCoverage(), retired);
        result_ = {};
        return true; // newly arriving tail is left for the next normal drain
    } catch (...) {
        failed_ = true;
        result_ = {project::ProjectError::RecoveryRequired, ERROR_UNHANDLED_EXCEPTION, "nativeStackDrainException"};
        return false;
    }
}
// 输出原水位、同事务刷盘/SHA和ACK诊断，完全不读取目标或历史文件。
JsonValue NativeStackInstructionArchive::Describe() const
{
    const auto number = [](std::uint64_t n) { return JsonValue::makeString(std::to_string(n)); };
    const auto boundary = [&](const auto& b) {
        return b ? JsonValue::makeObject({{"byteOffset", number(b->byteOffset)}, {"blockOrdinal", number(b->blockOrdinal)},
            {"lastSequence", number(b->lastSequence)}}) : JsonValue{};
    };
    JsonArray coverage;
    for (const auto& snapshot : coverage_) coverage.push_back(project::NativeStackInstructionCoverageDocument(snapshot));
    return JsonValue::makeObject({{"configured", JsonValue::makeBool(configured_)}, {"queueObserved", JsonValue::makeBool(observed_)},
        {"archived", JsonValue::makeBool(receipt_.verified)}, {"complete", JsonValue::makeBool(configured_ && retired_ && ReadyToRelease())},
        {"writerReleaseReady", JsonValue::makeBool(ReadyToRelease())}, {"appendBlocked", JsonValue::makeBool(failed_)},
        {"transactionPending", JsonValue::makeBool(HasPendingTransaction())}, {"chainAdvanced", JsonValue::makeBool(advanced_)},
        {"coverageIncomplete", JsonValue::makeBool(incomplete_)}, {"coverage", JsonValue::makeArray(std::move(coverage))},
        {"pendingRecords", observed_ ? number(pending_) : JsonValue{}}, {"verifiedRecords", number(verified_)},
        {"ordinal", receipt_.ordinal ? number(receipt_.ordinal) : JsonValue{}},
        {"sha256", receipt_.sha256.empty() ? JsonValue{} : JsonValue::makeString(receipt_.sha256)},
        {"written", boundary(receipt_.raw.written)}, {"flushed", boundary(receipt_.raw.flushed)},
        {"error", result_ ? JsonValue{} : JsonValue::makeObject({{"errorId", JsonValue::makeString(project::ProjectErrorName(result_.error))},
            {"stage", JsonValue::makeString(result_.detail)}, {"win32Error", JsonValue::makeUInt(result_.nativeError)}})}});
}
} // namespace Ksword::Evidence
