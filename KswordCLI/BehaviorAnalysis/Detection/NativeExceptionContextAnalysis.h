#pragma once

#include "../Control/NativeDebugOwner.h"
#include "../Rules/FilterAst.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <map>
#include <tuple>

namespace Ksword::BehaviorAnalysis::Detection {

struct StackBehaviorEvidence;

// 原已归档继续回执的最小来源投影；不复制展开栈，也不生成恢复标记。
struct NativeExceptionContinuationSource {
    ks::cli::behavior_analysis::control::OwnerIdentity owner;
    ks::cli::behavior_analysis::control::NativeEventKey event;
    std::string processInstanceId;
    std::uint32_t pid = 0, tid = 0;
    std::uint64_t processCreationTime = 0, threadCreationTime = 0, recordSequence = 0;
    std::optional<std::uint32_t> exceptionCode;
    std::optional<std::uint64_t> exceptionAddress;
    std::optional<bool> firstChance;
    std::uint32_t disposition = 0, error = 0;
    bool continued = false;
};

inline constexpr unsigned NativeExceptionContextLegacy = 1;
inline constexpr unsigned NativeExceptionContextStackBoundary = 2;
// 修订3区分失败寄存器、已读TIB范围及完整分配查询；修订1/2保留原归档解释。
inline constexpr unsigned NativeExceptionContextReadQuality = 3;
// 修订4只追加同事件可信展开前缀的连续调用周期诊断；旧递归线索保持原解释。
inline constexpr unsigned NativeExceptionContextCallPeriod = 4;

struct NativeExceptionContextEvidence {
    unsigned analysisRevision = NativeExceptionContextCallPeriod;
    ks::cli::behavior_analysis::control::OwnerIdentity owner;
    std::uint64_t recordSequence = 0;
    std::optional<std::uint32_t> disposition, continueError;
    std::optional<bool> continued;
    std::optional<NativeExceptionContinuationSource> predecessor;
    bool contextReadSucceeded = false, boundsReadSucceeded = false;
    // 借用不可变原来源供修订4逐项核对；不作为额外归档事实，也不读取活进程。
    std::shared_ptr<const ks::cli::behavior_analysis::control::NativeExceptionSnapshot> snapshot;
    ks::cli::behavior_analysis::control::NativeEventKey recordEvent;
    // 仅初次绑定的原查询成功值；缺项不补零，不代表异常时配置。
    std::array<std::optional<std::uint32_t>, 4> initialPolicyFlags;
};

struct NativeExceptionCallPeriodAnalysis {
    Rules::Truth eligible = Rules::Truth::Unknown;
    Rules::Truth truth = Rules::Truth::Unknown; // 没有四个周期不否定递归。
    std::string_view reason = "trusted-unwind-receipt-unavailable";
    std::optional<bool> prefixComplete, observedAdjacentRepeat;
    std::optional<std::uint64_t> trustedFrames;
    std::optional<std::uint64_t> firstFrameIndex, lastFrameIndex, periodFrames, completePeriods, matchedFrames;
    std::optional<std::uint64_t> firstFrameSp, lastFrameSp, observedSpSpanBytes;
};

struct NativeExceptionContextAnalysis {
    std::optional<std::uint64_t> faultAddress;
    std::string_view accessKind = "unknown";
    Rules::Truth ipMatchesExceptionAddress = Rules::Truth::Unknown;
    Rules::Truth faultWithinCommittedStack = Rules::Truth::Unknown;
    Rules::Truth faultWithinAllocationEnvelope = Rules::Truth::Unknown;
    Rules::Truth guardOutsideAllocationEnvelope = Rules::Truth::Unknown;
    Rules::Truth continuationAccepted = Rules::Truth::Unknown;
    Rules::Truth sameThreadAfterAcceptedContinuation = Rules::Truth::Unknown;
    Rules::Truth repeatedSecondChance = Rules::Truth::Unknown;
    Rules::Truth initialDepEnabled = Rules::Truth::Unknown;
    Rules::Truth initialCfgEnabled = Rules::Truth::Unknown;
    Rules::Truth initialShadowStackEnabled = Rules::Truth::Unknown;
    // 同事件SP/TEB/VirtualQuery结果的地址关系，不认证保留区连续性或栈完整性。
    Rules::Truth spWithinAllocationEnvelope = Rules::Truth::Unknown;
    Rules::Truth spBelowStackLimit = Rules::Truth::Unknown;
    Rules::Truth guardWithinAllocationEnvelope = Rules::Truth::Unknown;
    std::string_view stackBoundaryAssessment = "unknown";
    NativeExceptionCallPeriodAnalysis repeatedCallSequence;
};

NativeExceptionContextEvidence MakeNativeExceptionContextEvidence(
    const ks::cli::behavior_analysis::control::NativeExceptionRecord& record,
    const NativeExceptionContinuationSource* predecessor,
    const Evidence::JsonValue* processMitigations);
NativeExceptionContextAnalysis AnalyzeNativeExceptionContext(const StackBehaviorEvidence& evidence,
    bool strongIdentity);
Evidence::JsonValue NativeExceptionContextDocument(const NativeExceptionContextEvidence& evidence,
    const NativeExceptionContextAnalysis& analysis);
// strict先恢复扩展中唯一额外来源，再从外层原异常/继续/策略逐项重算整个扩展。
bool ReadNativeExceptionContextPredecessor(const Evidence::JsonValue& value,
    std::optional<NativeExceptionContinuationSource>& predecessor);
bool ReadNativeExceptionContextRevision(const Evidence::JsonValue& value, unsigned& revision);

// 原串行writer的顺序索引；Prepare可分配，Commit在精确ACK后无分配推进。
// 只关联下一条同强线程异常，下一次观察提交即消耗旧回执；不授应用恢复。
class NativeExceptionContextJournal final {
public:
    const NativeExceptionContinuationSource* Prepare(
        const ks::cli::behavior_analysis::control::NativeExceptionRecord& record);
    void Commit() noexcept;
private:
    using Key = std::tuple<std::string, std::string, std::string, std::string,
        std::string, std::uint32_t, std::uint64_t, std::uint32_t, std::uint64_t>;
    std::map<Key, std::optional<NativeExceptionContinuationSource>> threads_;
    std::optional<NativeExceptionContinuationSource>* slot_ = nullptr;
    std::optional<NativeExceptionContinuationSource> pending_;
};

} // namespace Ksword::BehaviorAnalysis::Detection
