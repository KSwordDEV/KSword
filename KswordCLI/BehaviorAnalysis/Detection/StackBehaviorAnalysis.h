#pragma once

#include "../Control/NativeDebugOwner.h"
#include "../Control/NativeStackInstructionFacts.h"
#include "../Control/NativeStackVectorWriteEffects.h"
#include "../Rules/FilterAst.h"
#include "NativeExceptionContextAnalysis.h"
#include "NativeStackSlotContentBehavior.h"
#include "StackBehaviorRules.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <array>
#include <utility>
#include <type_traits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Ksword::BehaviorAnalysis::Detection {

struct StackBehaviorRuleDatabase; // 由目录/会话入口持有的只读规则库，此头不触发加载。

// Facts belong to one immutable source event. No target reads or control actions occur here.
template<class T> struct StackValue {
    Rules::Quality quality = Rules::Quality::NotCollected;
    T value{};
    static StackValue Known(T value) { return {Rules::Quality::Known, std::move(value)}; }
    bool known() const noexcept { return quality == Rules::Quality::Known; }
};

struct StackEventIdentity {
    std::string backendInstanceId;
    std::uint64_t eventSerial = 0;
    std::string processInstanceId;
    std::uint32_t pid = 0, tid = 0;
    std::uint64_t processCreationFileTime = 0, threadCreationFileTime = 0;
    // A thread ID alone never establishes identity. sampleId is provided by the enclosing archive.
};

enum class StackProtectionKind { Unknown, GsCookie, Cfg, Xfg, ShadowStack, EhContinuation };
struct StackProtectionEvidence {
    StackProtectionKind kind = StackProtectionKind::Unknown;
    std::string provider;
    // Set only by an independently validated protection adapter, never from a numeric exception code.
    bool validatedFailure = false;
    bool auditOnly = false;
};

struct StackSlotWriteEvidence {
    std::string stackInstanceId, frameInstanceId, regionVersion;
    std::uint64_t slotAddress = 0, slotBytes = 0, writeAddress = 0, writeBytes = 0;
    bool frameAliveAtWrite = false;
    bool actualWriteObserved = false; // Snapshot differences and API requests are insufficient.
};

struct StackTransferEvidence {
    StackValue<std::uint64_t> fromIp, toIp;
    std::string mechanism;
    bool actualTransferObserved = false;
    bool targetInvalidityValidated = false; // Ordinary returns/indirect calls are not failures.
    bool targetValidityValidated = false; // 独立来源已确认目标有效；与Unknown分开，不能从实际转移倒推。
    std::optional<bool> differsFromCallReturn; // 同一存活帧实际RET与原CALL返回地址比较；缺前序保持未知。
};

struct StackBehaviorEvidence {
    StackEventIdentity identity;
    std::string source = "native-debug-event";
    bool sourceEventObserved = false;
    StackValue<std::uint64_t> exceptionCode, exceptionFlags, exceptionAddress;
    StackValue<bool> firstChance;
    StackValue<std::uint64_t> parameterCount;
    std::array<std::uint64_t, 15> parameters{};
    StackValue<std::uint64_t> instructionPointer, stackPointer;
    StackValue<std::uint64_t> stackBase, stackLimit, stackAllocationBase;
    std::string rangeSource;
    // Explicitly known alternate-stack context explains only the range candidate, not protection failures.
    bool knownAlternateStack = false;
    std::shared_ptr<const ks::cli::behavior_analysis::control::NativeStopStack> stack;
    std::optional<StackProtectionEvidence> protection;
    std::optional<StackSlotWriteEvidence> slotWrite;
    std::optional<StackTransferEvidence> transfer;
    std::shared_ptr<const ks::cli::behavior_analysis::control::NativeStackVectorWriteEvidence> vectorWrite;
    std::optional<ks::cli::behavior_analysis::control::NativeStackVectorSlotIntersection> vectorSlot;
    std::string vectorBefore, vectorAfter; // Full operand hex; field views borrow these owning strings.
    std::optional<NativeExceptionContextEvidence> exceptionContext; // 仅新异常原档提供；旧档保持原形状。
    std::optional<StackSlotContentEvidence> slotContent; // 原账逐槽端点差异，与slotWrite完全独立。
    std::shared_ptr<const ks::cli::behavior_analysis::control::NativeSelectedStackRecord> selectedStack;
};

enum class StackFindingKind {
    Exhaustion, GuardPage, StackRangeCandidate, FastFailReported,
    ProtectionFailure, ReturnSlotWrite, InvalidControlTransfer, ReturnAddressMismatch,
    SavedAddressContentChanged, ReturnSlotContentChanged, SelectedStackConstraintViolation,
    ExhaustionWithRepeatedCallSequence
};
struct StackBehaviorFinding {
    StackFindingKind kind;
    std::string_view ruleId; // Stable rule identity, independent of localized display labels.
    std::string_view reason;
    Rules::Truth truth = Rules::Truth::Unknown;
};

struct StackBehaviorAnalysis {
    StackEventIdentity identity;
    Rules::Truth exhaustion = Rules::Truth::Unknown;
    Rules::Truth outsideDeclaredStack = Rules::Truth::Unknown;
    Rules::Truth guardPage = Rules::Truth::Unknown;
    Rules::Truth protectionFailure = Rules::Truth::Unknown;
    Rules::Truth returnSlotWrite = Rules::Truth::Unknown;
    Rules::Truth invalidTransfer = Rules::Truth::Unknown;
    Rules::Truth actualTransfer = Rules::Truth::Unknown; // 原指令真实完成与目标非法性分别判断。
    Rules::Truth returnAddressMismatch = Rules::Truth::Unknown; // 仅陈述同帧返回值偏离，不推断非法目标或恶意来源。
    Rules::Truth recursivePattern = Rules::Truth::Unknown; // Repeated unwind frames are a clue, not root cause.
    Rules::Truth exploitAttribution = Rules::Truth::Unknown;
    Rules::Truth savedAddressContentChanged = Rules::Truth::Unknown;
    Rules::Truth returnSlotContentChanged = Rules::Truth::Unknown;
    Rules::Truth selectedStackConstraintViolated = Rules::Truth::Unknown;
    StackValue<std::uint64_t> fastFailSubcode;
    std::string_view fastFailKind = "unknown";
    bool strongIdentity = false;
    bool matchingStack = false;
    std::vector<StackBehaviorFinding> findings;
    std::vector<std::string> gaps;
    NativeExceptionContextAnalysis exceptionContext;
};

inline constexpr std::string_view StackBehaviorAnalysisProfile = "stack-behavior-analysis-v1";
StackBehaviorAnalysis AnalyzeStackBehavior(const StackBehaviorEvidence& evidence);
// 输入同一事件事实及其分级，输出共享文档；可选冻结库只参与纯值求值，缺省明确load Unknown。
Evidence::JsonValue StackBehaviorDocument(const StackBehaviorEvidence& evidence,
    const StackBehaviorAnalysis& analysis, const StackBehaviorRuleDatabase* database = nullptr,
    std::size_t workLimit = Rules::MaxPredicateWork);

// Shared by CLI, Qt and Light. Inputs must be the original owner's immutable snapshot.
// Missing/older fields remain unknown. A last-unhandled exception never borrows a newer stop's stack.
StackBehaviorEvidence NativeStackBehaviorEvidence(
    const ks::cli::behavior_analysis::control::NativeControlResult& state,
    const ks::cli::behavior_analysis::control::NativePendingEvent& event,
    unsigned contextRevision = NativeExceptionContextCallPeriod);
Evidence::JsonValue NativeStackBehaviorDocument(
    const ks::cli::behavior_analysis::control::NativeControlResult& state,
    const ks::cli::behavior_analysis::control::NativePendingEvent& event,
    const StackBehaviorRuleDatabase* database = nullptr, std::size_t workLimit = Rules::MaxPredicateWork);
// 只消费原冻结声明与DR0事实；不读目标、不授控制、不借CALL帧或C++对象寿命。
Evidence::JsonValue NativeSelectedStackBehaviorDocument(
    const ks::cli::behavior_analysis::control::NativeSelectedStackRecord& record,
    const StackBehaviorRuleDatabase* database = nullptr, std::size_t workLimit = Rules::MaxPredicateWork);

// 原单步事实及有序历史回放共用：每个实际槽写单独求值，控制转移保留独立判断。
// 无原始事实的gap返回未知分析，不从当前停点或其它帧补齐；结果是完整分析数组。
// 修订1保留原归档解释；修订2追加decoder16的完整SSE2槽写，不追改缺修订的历史正文。
inline constexpr unsigned NativeStackBehaviorAnalysisLegacy = 1;
inline constexpr unsigned NativeStackBehaviorAnalysisSse2 = 2;
inline constexpr unsigned NativeStackBehaviorAnalysisSlotContent = 3;
Evidence::JsonValue NativeStackInstructionBehaviorDocument(
    const ks::cli::behavior_analysis::control::OwnerIdentity& owner,
    const ks::cli::behavior_analysis::control::NativeEventKey& event,
    const ks::cli::behavior_analysis::control::NativeStackFactResult& facts,
    const StackBehaviorRuleDatabase* database = nullptr, std::size_t workLimit = Rules::MaxPredicateWork,
    unsigned analysisRevision = NativeStackBehaviorAnalysisSlotContent);

std::span<const Rules::FieldBinding> StackBehaviorFieldCatalog(
    unsigned fieldViewRevision = StackBehaviorFieldsCurrent) noexcept;
// Returned string views borrow evidence/analysis. Keep both alive while evaluating shared predicates.
std::vector<Rules::FieldSample> ProjectStackBehaviorFields(
    const StackBehaviorEvidence& evidence, const StackBehaviorAnalysis& analysis,
    unsigned fieldViewRevision = StackBehaviorFieldsCurrent);

} // namespace Ksword::BehaviorAnalysis::Detection
