#include "NativeExceptionArchive.h"
#include "../../KswordCLI/BehaviorAnalysis/Detection/StackBehaviorRules.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

namespace Ksword::Evidence {
namespace project = BehaviorAnalysis;

// 仅原串行worker首次进入时加载，缺包或异常保留未知库，不借用其它会话的成功结果。
void NativeExceptionArchive::Initialize()
{
    if (initialized_)
    {
        return;
    }
    rules_ = project::Detection::LoadStackBehaviorRuleDatabase();
    stackInstructions_.Initialize(rules_);
    initialized_ = true;
}

// writer释放与原生clean分别判断；项目模式必须已有原队列的实际空回读。
bool NativeExceptionArchive::ReadyToRelease() const noexcept
{
    return (configurationKnown_ && !configured_) || (observed_ && !failed_ && !pending_ &&
        !transaction_.Prepared() && stackInstructions_.ReadyToRelease() &&
        (!imageLoadConfigured_ || imageLoads_.ReadyToRelease()));
}

// 原队列每次读取不删除；同一待确认事务在精确ACK成功以前永远不被替换。
bool NativeExceptionArchive::DrainRecords(project::ProjectDocument* document, std::string_view sample,
    std::uint64_t& ordinal, std::optional<std::uint64_t>& previous,
    const std::function<NativeBatch()>& read,
    const std::function<NativeCoverage()>& readCoverage,
    const std::function<bool(const NativeOwner&, const NativeKey&)>& acknowledge,
    bool retry, bool retired, bool laneBlocked, bool pendingOnly)
{
    configured_ = document != nullptr;
    retired_ = retired_ || retired;
    observed_ = false; // 本轮读取失败不得沿用上一轮空队列快照。
    try
    {
        Initialize();
        const auto snapshot = readCoverage(); // 仅复制原owner覆盖及实际队列size，不借用整队列正文。
        owner_ = snapshot.owner;
        coverage_ = snapshot.coverage;
        pending_ = static_cast<std::uint64_t>(snapshot.pendingRecords);
        observed_ = true;
        if (!document)
        {
            result_ = {project::ProjectError::NotOpen, 0, "nativeExceptionNotArchivedNoProject"};
            return true; // 明确未归档，绝不ACK或伪造段号；本模式没有writer可释放。
        }
        if (failed_ && !retry)
        {
            return false; // 普通轮询仅更新coverage，不能无限重试失败写入或ACK。
        }
        failed_ = false;
        if (laneBlocked && (pending_ || transaction_.Prepared()))
        {
            result_ = {project::ProjectError::RecoveryRequired, 0, "nativeExceptionSharedLaneBlocked"};
            failed_ = true;
            return false; // 同lane执行坏尾不能被异常越过；空队列仍可按原生clean正常收尾。
        }
        if (owner_.sampleId != sample && (pending_ || transaction_.Prepared()))
        {
            result_ = {project::ProjectError::InvalidArgument, 0, "nativeExceptionSampleChanged"};
            failed_ = true;
            return false;
        }
        if (!pending_ && !transaction_.Prepared())
        {
            result_ = {};
            return true; // 真实空快照已满足本轮排空；稍后新事件留到下一轮，不再借完整队列回读水位。
        }
        // 通过写入门槛才取得完整无上限待写批次；同次批次身份和pending覆盖先前轻量快照。
        const auto batch = read(); // 读取不删除，不改变原事务冻结、刷盘读回或精确ACK语义。
        owner_ = batch.owner;
        coverage_ = batch.coverage;
        pending_ = static_cast<std::uint64_t>(batch.records.size());
        if (owner_.sampleId != sample && (!batch.records.empty() || transaction_.Prepared()))
        {
            result_ = {project::ProjectError::InvalidArgument, 0, "nativeExceptionSampleChanged"};
            failed_ = true;
            return false;
        }
        for (const auto& record : batch.records)
        {
            if (!record || !record->snapshot || record->snapshot->owner != batch.owner ||
                (transaction_.Prepared() && (record->key != key_ || batch.owner != transactionOwner_)))
            {
                result_ = {project::ProjectError::RecoveryRequired, 0, "nativeExceptionQueueChanged"};
                failed_ = true;
                return false;
            }
            if (!transaction_.Prepared())
            {
                // 下一段仍由调用方共享游标提供，末值不能加一绕回，也不能借执行保存先占段。
                if (ordinal == UINT64_MAX)
                {
                    result_ = {project::ProjectError::LimitExceeded, 0, "nativeExceptionOrdinalExhausted"};
                    failed_ = true;
                    return false;
                }
                key_ = record->key; // 在发布事务前完成可能分配的身份复制，失败不会留下无键事务。
                transactionOwner_ = batch.owner;
                const auto* predecessor = exceptionContext_.Prepare(*record); // 写前完成顺序状态分配，失败保留原队列。
                result_ = project::PrepareNativeExceptionAppend(*document, ordinal, previous, *record,
                    transaction_, rules_.get(), std::nullopt, predecessor);
                if (!result_)
                {
                    failed_ = true;
                    return false;
                }
                chainAdvanced_ = false;
            }
            result_ = project::WriteNativeException(*document, transaction_, receipt_);
            if (!result_ || !transaction_.Verified() || !receipt_.verified || !receipt_.raw.flushed)
            {
                if (result_)
                {
                    result_ = {project::ProjectError::RecoveryRequired, 0, "nativeExceptionFlushUnconfirmed"};
                }
                failed_ = true;
                return false;
            }
            if (!chainAdvanced_)
            {
                previous = receipt_.raw.flushed->lastSequence;
                ++ordinal;
                chainAdvanced_ = true; // ACK失败后同txn只返已保存坐标，不能再次推进。
            }
            if (!acknowledge(batch.owner, key_))
            {
                result_ = {project::ProjectError::RecoveryRequired, 0, "nativeExceptionAcknowledgeFailed"};
                failed_ = true;
                return false;
            }
            exceptionContext_.Commit(); // 无分配；ACK失败重试不重复消费前序或发布新来源。
            transaction_ = project::ProjectNativeExceptionAppend{}; // 精确ACK成功才释放冻结事务。
            chainAdvanced_ = false;
            --pending_;
            if (pendingOnly) break;
        }
        if (transaction_.Prepared())
        {
            result_ = {project::ProjectError::RecoveryRequired, 0, "nativeExceptionPendingTransactionMissing"};
            failed_ = true;
            return false;
        }
        observed_ = false; // ACK后的水位回读同样必须实际成功，不能借用初次快照。
        const auto remaining = readCoverage(); // ACK后仅取真实pending及累计coverage，新事件留到下一轮排空。
        owner_ = remaining.owner;
        coverage_ = remaining.coverage;
        pending_ = static_cast<std::uint64_t>(remaining.pendingRecords);
        observed_ = true;
        result_ = {};
        return true;
    }
    catch (...)
    {
        failed_ = true; // 已成功坐标、已推进标志和原事务全部保留，下一次显式关闭可重试。
        result_ = {project::ProjectError::RecoveryRequired, ERROR_UNHANDLED_EXCEPTION, "nativeExceptionDrainException"};
        return false;
    }
}

// 输出最近同源状态和实际成功坐标；未知刷盘端点保持null，不用文件存在性补证。
JsonValue NativeExceptionArchive::Describe() const
{
    // 协议坐标统一无损十进制字符串，缺少真实端点时维持null。
    const auto count = [](std::uint64_t value) {
        return JsonValue::makeString(std::to_string(value));
    };
    const auto boundary = [&](const auto& value) {
        return value ? JsonValue::makeObject({{"byteOffset", count(value->byteOffset)},
            {"blockOrdinal", count(value->blockOrdinal)}, {"lastSequence", count(value->lastSequence)}}) : JsonValue{};
    };
    return JsonValue::makeObject({
        {"configured", JsonValue::makeBool(configured_)},
        {"queueObserved", JsonValue::makeBool(observed_)},
        {"archived", JsonValue::makeBool(receipt_.verified)},
        {"complete", JsonValue::makeBool(configured_ && retired_ && ReadyToRelease())},
        {"writerReleaseReady", JsonValue::makeBool(ReadyToRelease())},
        {"appendBlocked", JsonValue::makeBool(failed_)},
        {"transactionPending", JsonValue::makeBool(transaction_.Prepared())},
        {"chainAdvanced", JsonValue::makeBool(chainAdvanced_)},
        {"stackInstructions", stackInstructions_.Describe()},
        {"imageLoadJournal", imageLoads_.Describe()},
        {"coverage", observed_ ? project::NativeExceptionCoverageDocument(owner_, coverage_, pending_, retired_) : JsonValue{}},
        {"ordinal", receipt_.ordinal ? count(receipt_.ordinal) : JsonValue{}},
        {"sha256", receipt_.sha256.empty() ? JsonValue{} : JsonValue::makeString(receipt_.sha256)},
        {"written", boundary(receipt_.raw.written)},
        {"flushed", boundary(receipt_.raw.flushed)},
        {"flushedSequence", receipt_.raw.flushed ? count(receipt_.raw.flushed->lastSequence) : JsonValue{}},
        {"flushedOffset", receipt_.raw.flushed ? count(receipt_.raw.flushed->byteOffset) : JsonValue{}},
        {"error", result_ ? JsonValue{} : JsonValue::makeObject({
            {"errorId", JsonValue::makeString(project::ProjectErrorName(result_.error))},
            {"stage", JsonValue::makeString(result_.detail)},
            {"win32Error", JsonValue::makeUInt(result_.nativeError)}})}
    });
}

} // namespace Ksword::Evidence
