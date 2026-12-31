#pragma once

#include "NativeStackInstructionReplay.h"
#include "../../KswordCLI/BehaviorAnalysis/Project/ProjectNativeExecution.h"

#include <map>
#include <tuple>

namespace Ksword::BehaviorAnalysis::Detection { struct StackBehaviorRuleDatabase; }

namespace Ksword::Evidence {

// 同一步执行的最小强身份，只用于消除重复投影；不保留大份pre/post或执行JSON。
struct NativeStackHistoricalCompletion {
    ks::cli::behavior_analysis::control::NativeEventKey event; // 原完成事件。
    ks::cli::behavior_analysis::control::ThreadIdentity thread; // 原强线程UUID。
    std::uint64_t pid = 0, tid = 0; // 原操作系统对象编号。
    std::uint64_t processCreationTime = 0, threadCreationTime = 0; // 原对象创建代次。
    std::uint64_t startIp = 0, endIp = 0, sp = 0; // 原指令起止与完成SP。
    bool operator==(const NativeStackHistoricalCompletion&) const = default;
};

// 输入已经核验SHA/类型的raw-native正文，输出独立于原文的历史可信状态。
// 调用方按真实ordinal从1串行消费；中途跳页只能得到Unknown，不生成槽写资格。
class NativeStackHistoricalProjection final {
public:
    // 同一实例只属于一个项目/采样前缀；Reset由外部读取会话失效时调用。
    void Reset() noexcept;
    // record不可来自任意JSON；它必须是ReadNativeExecution本次已核验的结果。
    // 返回false表示派生与历史矛盾，readback仍保留Rejected的明确原因。
    // currentRules仅借用本次冻结库；Verified时在readback单独返回当前分析，绝不改record。
    bool Consume(const BehaviorAnalysis::ArchivedNativeExecution& record,
        std::uint64_t ordinal, JsonValue& readback,
        const BehaviorAnalysis::Detection::StackBehaviorRuleDatabase* currentRules = nullptr);
    std::uint64_t LastOrdinal() const noexcept { return ordinal_; }

private:
    using OwnerKey = std::tuple<std::string, std::string, std::string, std::string>;
    struct OwnerState {
        struct SelectedSource {
            ks::cli::behavior_analysis::control::NativeSelectedStackRecord record;
            std::uint64_t ordinal = 0;
            std::string sha256;
            ks::cli::behavior_analysis::archive::RawEvidenceBoundary end;
        };
        NativeStackInstructionReplay replay; // 只由本owner原始pre/post推进的纯状态。
        std::optional<NativeStackHistoricalCompletion> completed; // 最近已核验step的最小完成身份。
        std::optional<NativeStackHistoricalCompletion> pending; // 先出现的execution等待对应原post核对。
        bool pendingConflict = false; // 多个不同step不能借其中一个匹配越过缺口。
        std::uint64_t sequence = 0; // 原owner的stack队列序号，断号必须清退。
        std::uint64_t eventSerial = 0; // 连无原始快照的gap也保留历史水位，不能随后倒序认CALL。
        bool unknownPrefix = false; // 缺失前序时不沿后续记录补造帧资格。
        std::optional<ks::cli::behavior_analysis::control::NativeSelectedStackRecord> selectedStack;
        bool selectedStackRetired = false;
        std::map<std::uint64_t, SelectedSource> selectedSources;
        std::uint64_t selectedEvidenceSequence = 0, selectedEvidenceTick = 0;
        std::map<std::pair<std::uint32_t, std::uint64_t>, ks::cli::behavior_analysis::control::NativeSelectedStackRecovery> selectedRecovery;
        std::map<std::pair<std::uint64_t, bool>, ks::cli::behavior_analysis::control::NativeSelectedStackAckLocation> selectedAcks;
        bool selectedCleanupComplete = false;
    };
    std::map<OwnerKey, OwnerState> owners_; // 完整owner隔离，不按PID或backend单键合并。
    std::uint64_t ordinal_ = 0; // 已完整消费到的物理段号。
    bool completePrefix_ = true; // 首次跳页或物理缺口后整个余段只能Unknown。
};

// 单段详情没有历史实例时的安全包装；不执行空seed回放，不拒真实跨段槽写。
JsonValue NativeStackSingleSegmentReadback(const JsonValue& document);

} // namespace Ksword::Evidence
