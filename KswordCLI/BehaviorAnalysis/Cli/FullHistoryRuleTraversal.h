#pragma once

// CLI只读历史规则遍历；不由验证器模拟规则或扩大图展示页。
#include "../Project/ProjectApiCheckpoint.h"
#include "../Project/ProjectEtwCheckpoint.h"
#include "../Project/ProjectProcessStartCorrelation.h"
#include "../Rules/BehaviorPresets.h"
#include "../../../shared/usermode/backend/monitor/EtwRecordReplay.h"

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ks::cli::behavior_analysis {

// 一个串行只读项目适配器仅持有当前段。分页消费拥有型已核验快照，不重新读取raw/SHA。
// 与graph页独立；未分类API包仍推进游标，但不越过现有规则准入。
class FullHistoryRuleTraversal final {
public:
    explicit FullHistoryRuleTraversal(const std::filesystem::path& sourceRules = {}) : sourceRules_(sourceRules) {}
    void Reset() noexcept { state_ = {}; cache_ = {}; } // serial不重用，关闭/重新打开项目不能复活旧cursor。
    Ksword::BehaviorAnalysis::ProjectResult Read(const Ksword::BehaviorAnalysis::ProjectDocument& project,
        const Ksword::Evidence::JsonValue& params, Ksword::Evidence::JsonValue& out);

private:
    struct Row {
        std::uint64_t sequence = 0;
        std::unique_ptr<Ksword::Evidence::ArchivedApiMonitorClue> api;
        std::unique_ptr<ks::r3::monitor::EtwRecordReplay> etw;
        std::uint64_t block = 0, recordOffset = 0, packetOffset = 0;
        std::uint32_t packetBytes = 0;
    };
    struct State {
        bool active = false, api = false, loaded = false, final = false, complete = false;
        std::string token, projectId, sampleId, descriptionHash, stream, kind, details, profile;
        std::uint64_t generation = 0, ordinal = 1, through = 0, after = 0, previousEnd = 0;
        std::size_t index = 0;
        std::optional<Ksword::BehaviorAnalysis::ProjectApiCheckpoint> previousApi;
        Ksword::BehaviorAnalysis::EtwCheckpointPrefix prefix, recordsPrefix;
        std::uint64_t planSequence = 0;
        std::vector<Row> rows;
        std::vector<std::uint64_t> rawSequences;
        Ksword::Evidence::JsonValue bindings, terminal;
        std::optional<Ksword::Evidence::JsonStreamWriter> terminalWriter; // 同一完整已核验树的字节游标，不拼巨串。
        std::uint64_t terminalBytes = 0;
        std::size_t terminalOffset = 0; // 仅成功交付的终态字节推进；原包位置与此偏移独立。
        std::optional<Ksword::BehaviorAnalysis::CaptureScopeSnapshot> scope;
        bool protection = false, processMitigations = false, processMitigationThreads = false;
        std::shared_ptr<const Ksword::BehaviorAnalysis::Rules::ApiPresetDatabase> rules;
    };
    Ksword::BehaviorAnalysis::ProjectResult Load(const Ksword::BehaviorAnalysis::ProjectDocument& project,
        State& state, std::string_view expectedSha);
    std::filesystem::path sourceRules_; // 仅由离线启动参数指定，归档与请求不能选择外部文件。
    State state_;
    std::uint64_t serial_ = 0;
    Ksword::BehaviorAnalysis::Rules::ApiPresetLoadCache cache_;
};
} // namespace ks::cli::behavior_analysis
