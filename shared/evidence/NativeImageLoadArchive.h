#pragma once

#include "../../KswordCLI/BehaviorAnalysis/Project/ProjectNativeExecution.h"

namespace Ksword::Evidence {

// 单owner终态loader事务；复用调用方持有的writer/lane游标，不建立采集器或停止票据。
class NativeImageLoadArchive final {
public:
    bool Drain(BehaviorAnalysis::ProjectDocument* project, std::string_view sample,
        std::uint64_t& nextOrdinal, std::optional<std::uint64_t>& previous,
        std::shared_ptr<const ks::cli::behavior_analysis::control::NativeImageLoadEvidence> source,
        bool retired = false, bool retry = false, bool laneBlocked = false);
    bool ReadyToRelease() const noexcept;
    JsonValue Describe() const;

private:
    // 输入本次真实失败；锁存首错并保留最近错误，不释放原writer或改动段游标。
    bool Fail(BehaviorAnalysis::ProjectResult result) noexcept;
    bool configured_ = false, configurationKnown_ = false, retired_ = false;
    bool finalized_ = false, attempted_ = false, failed_ = false; // attempted仅表示已进入原Append调用。
    std::uint64_t ordinal_ = 0; // 首次归档保留的原段号，失败不得借重试换段。
    std::optional<std::uint64_t> previous_; // 与原段号共同冻结的前段sequence。
    std::shared_ptr<const ks::cli::behavior_analysis::control::NativeImageLoadEvidence> source_;
    BehaviorAnalysis::ProjectNativeExecutionReceipt receipt_;
    BehaviorAnalysis::ProjectResult result_;
    std::optional<BehaviorAnalysis::ProjectResult> firstFailure_;
};

} // namespace Ksword::Evidence
