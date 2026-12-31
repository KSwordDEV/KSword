#pragma once

#include "../../KswordCLI/ActionAnalyze/Project/ProjectNativeExecution.h"

namespace Ksword::Evidence {

// 单owner终态loader事务；复用调用方持有的writer/lane游标，不建立采集器或停止票据。
class NativeImageLoadArchive final {
public:
    bool Drain(ActionAnalyze::ProjectDocument* project, std::string_view sample,
        std::uint64_t& nextOrdinal, std::optional<std::uint64_t>& previous,
        std::shared_ptr<const ks::cli::action_analyze::control::NativeImageLoadEvidence> source,
        bool retired = false, bool retry = false, bool laneBlocked = false);
    bool ReadyToRelease() const noexcept;
    JsonValue Describe() const;

private:
    // 输入本次真实失败；锁存首错并保留最近错误，不释放原writer或改动段游标。
    bool Fail(ActionAnalyze::ProjectResult result) noexcept;
    bool configured_ = false, configurationKnown_ = false, retired_ = false;
    bool finalized_ = false, attempted_ = false, failed_ = false; // attempted仅表示已进入原Append调用。
    std::uint64_t ordinal_ = 0; // 首次归档保留的原段号，失败不得借重试换段。
    std::optional<std::uint64_t> previous_; // 与原段号共同冻结的前段sequence。
    std::shared_ptr<const ks::cli::action_analyze::control::NativeImageLoadEvidence> source_;
    ActionAnalyze::ProjectNativeExecutionReceipt receipt_;
    ActionAnalyze::ProjectResult result_;
    std::optional<ActionAnalyze::ProjectResult> firstFailure_;
};

} // namespace Ksword::Evidence
