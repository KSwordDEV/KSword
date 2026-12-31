#pragma once
#include "CooperativeApiCapture.h"
#include "ProjectApiCheckpoint.h"

namespace Ksword::BehaviorAnalysis {

// 原capture在全部来源清退后调用；只读本次已经发布的连续前缀，不加载另一份规则库。
inline void EvaluateCommittedApiRulesAfterCleanup(const ProjectDocument& document, std::string_view sampleId,
    std::uint64_t through, const Rules::ApiPresetDatabase& database, const std::atomic_bool& cancel,
    CooperativeApiRuleReceipt& rules) noexcept
{
    if (!rules.evaluationPending || rules.failed) return;
    try {
        ProjectApiCheckpoint previous;
        for (std::uint64_t ordinal = 1; ordinal <= through && !cancel.load(); ++ordinal) {
            std::vector<ks::winapi_monitor::ApiMonitorEventPacket> packets;
            std::vector<Evidence::ApiStackNamesPtr> names;
            ProjectApiCheckpoint read;
            const auto status = ReadApiCheckpoint(document, sampleId, ordinal,
                previous.ordinal ? &previous : nullptr, read, [&](const auto&, const auto&, const auto& records) {
                    for (const auto& record : records) {
                        const auto& raw = std::get<ks::cli::behavior_analysis::archive::RawRecordV1>(record.body);
                        if (auto row = ReadCommittedApiPacket(raw)) {
                            packets.push_back(row->packet);
                            names.push_back(std::move(row->stackNames));
                        }
                    }
                    return true;
                });
            if (!status || packets.size() != read.lastSourceSequence - read.previousSourceSequence) {
                rules.failed = true;
                break; // 严格读取未完成的暂存包不进入规则，保留此前成功前缀。
            }
            if (!packets.empty()) {
                auto evaluated = Rules::AnalyzeCommittedApiPresetBatch(database, packets,
                    read.packetRawSequences.front() - 1, read.previousSourceSequence, names);
                if (evaluated.error != Rules::ApiPresetError::None) {
                    rules.failed = true;
                    break;
                }
                rules.matchedRows += evaluated.matches.size();
                for (const auto& match : evaluated.matches) {
                    if (!match.behavior) continue;
                    ++rules.behaviorMatches;
                    if (rules.recentBehaviors.size() == 32) rules.recentBehaviors.erase(rules.recentBehaviors.begin());
                    rules.recentBehaviors.push_back({ordinal, match});
                }
                if (!evaluated.matches.empty()) {
                    rules.latestSegment = ordinal;
                    rules.latest = std::move(evaluated.matches.back());
                }
            }
            previous = std::move(read);
        }
        rules.evaluationPending = !rules.failed && previous.ordinal != through;
    } catch (...) {
        rules.failed = true;
        rules.evaluationPending = false;
    }
}

} // namespace Ksword::BehaviorAnalysis
