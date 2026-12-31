#include "NativeImageLoadArchive.h"

namespace Ksword::Evidence {
namespace project = BehaviorAnalysis;

// 返回失败并同时保存首因与当前恢复错误；恢复成功也不抹去首因。
bool NativeImageLoadArchive::Fail(project::ProjectResult result) noexcept
{
    failed_ = true;
    result_ = result;
    if (!firstFailure_) firstFailure_ = result;
    return false;
}

bool NativeImageLoadArchive::ReadyToRelease() const noexcept
{
    return configurationKnown_ && (!configured_ || (!failed_ && (!retired_ || finalized_)));
}

bool NativeImageLoadArchive::Drain(project::ProjectDocument* document, std::string_view sample,
    std::uint64_t& nextOrdinal, std::optional<std::uint64_t>& previous,
    std::shared_ptr<const ks::cli::behavior_analysis::control::NativeImageLoadEvidence> source,
    bool retired, bool retry, bool laneBlocked)
{
    configurationKnown_ = true;
    configured_ = document != nullptr;
    retired_ = retired_ || retired;
    if (!document || !retired_ || finalized_) return true;
    if (failed_ && !retry) return false;
    try {
        failed_ = false;
        if (!source_ && !source) {
            finalized_ = true; // 原owner从未获得loader来源，不以其它记录或PID补造日志。
            result_ = {};
            return true;
        }
        if (!source_) source_ = std::move(source); // 失败和显式重试均保同一原不可变快照。
        if (source_->Identity().owner.sampleId != sample || !source_->Closed()) {
            return Fail({project::ProjectError::InvalidArgument, 0, "nativeImageLoadRetiredSource"});
        }
        if (laneBlocked || (!ordinal_ && nextOrdinal == UINT64_MAX)) {
            return Fail({project::ProjectError::RecoveryRequired, 0, "nativeImageLoadSharedLaneBlocked"});
        }
        if (!ordinal_) {
            ordinal_ = nextOrdinal;
            previous_ = previous;
        } else if (nextOrdinal != ordinal_ || previous != previous_) {
            return Fail({project::ProjectError::RecoveryRequired, 0, "nativeImageLoadCursorChanged"});
        }
        const bool resume = attempted_;
        // 仅实际Append入口锁存attempted；元数据/路径/前段校验失败没有写入过本段。
        // 一旦进入Append，异常或缺刷盘证明仍只允许回读，不能覆盖未知尾段。
        result_ = project::WriteNativeImageLoadJournal(*document, ordinal_, previous_, source_, receipt_, resume, &attempted_);
        if (!result_ || !receipt_.verified || !receipt_.raw.flushed) {
            if (result_) result_ = {project::ProjectError::RecoveryRequired, 0, "nativeImageLoadReadbackUnconfirmed"};
            return Fail(result_);
        }
        previous = receipt_.raw.flushed->lastSequence;
        ++nextOrdinal;
        finalized_ = true;
        return true;
    } catch (...) {
        return Fail({project::ProjectError::RecoveryRequired, ERROR_UNHANDLED_EXCEPTION, "nativeImageLoadArchiveException"});
    }
}

JsonValue NativeImageLoadArchive::Describe() const
{
    const auto error = [](const project::ProjectResult& result) {
        return result ? JsonValue::makeNull() : JsonValue::makeObject({
            {"errorId", JsonValue::makeString(project::ProjectErrorName(result.error))},
            {"stage", JsonValue::makeString(result.detail)}, {"win32Error", JsonValue::makeUInt(result.nativeError)}});
    };
    return JsonValue::makeObject({
        {"configured", JsonValue::makeBool(configured_)}, {"retired", JsonValue::makeBool(retired_)},
        {"finalized", JsonValue::makeBool(finalized_)}, {"sourceObserved", JsonValue::makeBool(source_ != nullptr)},
        {"journalComplete", source_ ? JsonValue::makeBool(source_->JournalComplete()) : JsonValue::makeNull()},
        {"archived", JsonValue::makeBool(receipt_.verified)}, {"appendBlocked", JsonValue::makeBool(failed_)},
        {"appendAttempted", JsonValue::makeBool(attempted_)},
        {"writerReleaseReady", JsonValue::makeBool(ReadyToRelease())},
        {"ordinal", receipt_.ordinal ? JsonValue::makeU64Text(receipt_.ordinal, U64Format::Decimal) : JsonValue::makeNull()},
        {"sha256", receipt_.sha256.empty() ? JsonValue::makeNull() : JsonValue::makeString(receipt_.sha256)},
        {"error", error(result_)}, {"firstError", firstFailure_ ? error(*firstFailure_) : JsonValue::makeNull()}
    });
}

} // namespace Ksword::Evidence
