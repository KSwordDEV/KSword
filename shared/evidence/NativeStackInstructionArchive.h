#pragma once

#include "../../KswordCLI/BehaviorAnalysis/Project/ProjectNativeStackInstruction.h"
#include <functional>

namespace Ksword::Evidence {

// 与原writer/精确ACK绑定的最近一项通知；只保留一项，不建立第二队列或重算规则。
struct NativeStackInstructionDelivery {
    std::shared_ptr<const ks::cli::behavior_analysis::control::NativeStackInstructionRecord> record;
    std::shared_ptr<const JsonValue> document;
    BehaviorAnalysis::ProjectNativeExecutionReceipt receipt;
};

// 原owner不可变队列的串行消费者；调用方保留唯一writer及下一段游标，不创建旁路。
class NativeStackInstructionArchive final {
public:
    void Initialize();
    // 同一wrapper的异常/指令归档共用已冻结规则，避免重复读取规则包。
    void Initialize(std::shared_ptr<const BehaviorAnalysis::Detection::StackBehaviorRuleDatabase> rules);
    template<class Session>
    bool Drain(BehaviorAnalysis::ProjectDocument* project, std::string_view sample,
        std::uint64_t& nextOrdinal, std::optional<std::uint64_t>& previous, Session& session,
        bool retry = false, bool retired = false, bool laneBlocked = false)
    {
        return DrainRecords(project, sample, nextOrdinal, previous,
            [&session] { return std::vector<Batch>{session.ReadStackInstructionRecords()}; },
            [&session] { return std::vector<Coverage>{session.ReadStackInstructionCoverage()}; },
            [&session](const auto& owner, const auto& key) { return session.AcknowledgeStackInstructionRecord(owner, key); },
            retry, retired, laneBlocked);
    }
    template<class Group>
    bool DrainGroup(BehaviorAnalysis::ProjectDocument* project, std::string_view sample,
        std::uint64_t& nextOrdinal, std::optional<std::uint64_t>& previous, Group& group,
        bool retry = false, bool retired = false, bool laneBlocked = false, bool publishedPendingOnly = false)
    {
        return DrainRecords(project, sample, nextOrdinal, previous,
            [&group, publishedPendingOnly] {
                if constexpr (requires { group.ReadStackInstructionRecords(true); }) return group.ReadStackInstructionRecords(publishedPendingOnly);
                else return group.ReadStackInstructionRecords();
            },
            [&group, publishedPendingOnly] {
                if constexpr (requires { group.ReadStackInstructionCoverage(true); }) return group.ReadStackInstructionCoverage(publishedPendingOnly);
                else return group.ReadStackInstructionCoverage();
            },
            [&group](const auto& owner, const auto& key) { return group.AcknowledgeStackInstructionRecord(owner, key); },
            retry, retired, laneBlocked);
    }
    // 查询真实事务、漏采与释放资格；正常Unknown gap不被计算成漏采。
    bool HasPendingTransaction() const noexcept { return pendingRecord_ != nullptr || transaction_.Prepared(); }
    bool CoverageIncomplete() const noexcept { return incomplete_; }
    bool ReadyToRelease() const noexcept;
    // 只暴露当前已锁存的写入/ACK失败；等待新水位不被改写为失败，不触发重试。
    const BehaviorAnalysis::ProjectResult* ReleaseFailure() const noexcept {
        return configured_ && failed_ ? &result_ : nullptr;
    }
    JsonValue Describe() const;
    std::shared_ptr<const NativeStackInstructionDelivery> LastDelivery() const noexcept { return delivery_; }

private:
    using Owner = ks::cli::behavior_analysis::control::OwnerIdentity;
    using Key = ks::cli::behavior_analysis::control::NativeStackInstructionRecordKey;
    using Record = ks::cli::behavior_analysis::control::NativeStackInstructionRecord;
    using Batch = ks::cli::behavior_analysis::control::NativeStackInstructionBatch;
    using Coverage = ks::cli::behavior_analysis::control::NativeStackInstructionCoverageSnapshot;
    bool DrainRecords(BehaviorAnalysis::ProjectDocument* project, std::string_view sample,
        std::uint64_t& nextOrdinal, std::optional<std::uint64_t>& previous,
        const std::function<std::vector<Batch>()>& read,
        const std::function<std::vector<Coverage>()>& readCoverage,
        const std::function<bool(const Owner&, const Key&)>& acknowledge,
        bool retry, bool retired, bool laneBlocked);
    void ObserveCoverage(std::vector<Coverage> snapshots, bool retired);
    bool Finish(BehaviorAnalysis::ProjectDocument& project, std::uint64_t& nextOrdinal,
        std::optional<std::uint64_t>& previous, const std::function<bool(const Owner&, const Key&)>& acknowledge);

    bool initialized_ = false, configurationKnown_ = false, configured_ = false, observed_ = false, retired_ = false; // 规则/项目模式/实际水位是否已知。
    bool failed_ = false, advanced_ = false, incomplete_ = false; // 自动重试停止、游标已推进与累计真实漏采。
    std::uint64_t pending_ = 0, verified_ = 0; // 实际待ACK总数及本writer核验的新段数。
    std::vector<Coverage> coverage_; // 当前和退役原owner的同源水位，不持有整批正文。
    std::shared_ptr<const Record> pendingRecord_; // 准备失败也冻结原项，禁止后续队列/选择替换。
    BehaviorAnalysis::ProjectNativeStackInstructionAppend transaction_; // 唯一raw-native待确认事务。
    BehaviorAnalysis::ProjectNativeExecutionReceipt receipt_; // 当前或最近成功的真实坐标。
    BehaviorAnalysis::ProjectResult result_; // 独立归档/ACK诊断，不覆盖原生clean。
    std::shared_ptr<const BehaviorAnalysis::Detection::StackBehaviorRuleDatabase> rules_; // 会话冻结库，重试不换规则。
    std::shared_ptr<const NativeStackInstructionDelivery> delivery_; // 仅ACK成功后替换，失败保留原事务。
};
} // namespace Ksword::Evidence
