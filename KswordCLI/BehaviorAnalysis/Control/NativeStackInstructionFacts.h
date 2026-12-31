#pragma once

#include "NativeStep.h"
#include "NativeStackXmmFacts.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <optional>
#include <string>
#include <vector>

namespace ks::cli::behavior_analysis::control {

struct NativeStackEffectEvidence;
struct NativeStackVectorWriteEvidence;
struct NativeStackVectorWriteInput;
struct NativeStackStringInput;
struct NativeStackStringEvidence;
struct NativeStackSlotReads;
struct NativeStackSlotObservation;

// v2 容器内的纯值解码修订。旧 effects 正文无字段时只使用 Legacy；
// 新采集显式归档当前修订，不能用新支持重解释旧 Unsupported。
inline constexpr unsigned NativeStackEffectDecoderLegacy = 1;
inline constexpr unsigned NativeStackEffectDecoderCarry = 2;
inline constexpr unsigned NativeStackEffectDecoderMemoryArithmetic = 3;
inline constexpr unsigned NativeStackEffectDecoderRegisterExchange = 4;
inline constexpr unsigned NativeStackEffectDecoderConditional = 5;
inline constexpr unsigned NativeStackEffectDecoderNearJump = 6;
inline constexpr unsigned NativeStackEffectDecoderMemoryExchange = 7;
inline constexpr unsigned NativeStackEffectDecoderByteSwap = 8;
inline constexpr unsigned NativeStackEffectDecoderMixedByteSwap = 9;
inline constexpr unsigned NativeStackEffectDecoderExtendedLoads = 10;
inline constexpr unsigned NativeStackEffectDecoderDirectionFlags = 11;
inline constexpr unsigned NativeStackEffectDecoderShiftCounts = 12;
inline constexpr unsigned NativeStackEffectDecoderVectorLoads = 13;
inline constexpr unsigned NativeStackEffectDecoderImmediateMultiply = 14;
inline constexpr unsigned NativeStackEffectDecoderRotates = 15;
inline constexpr unsigned NativeStackEffectDecoderSse2Context = 16;
inline constexpr unsigned NativeStackVectorWriteLegacy = 1;
inline constexpr unsigned NativeStackVectorWriteCurrent = 2;

// Pure values supplied by the original owner. This module never authenticates an
// external JSON declaration, reads a target, or acquires execution/control rights.
enum class NativeStackGap {
    None, InvalidIdentity, NotExplicitInto, IncompleteCapture, CompletionUnproven,
    InstructionUnsupported, ArithmeticOverflow, MemoryUnavailable, ResultMismatch,
    MappingContinuityUnknown, StackChanged, IntervalBroken, FrameUnproven,
    Interrupted, ApplicationException, UncontrolledContinue, ThreadExit, ProcessExit,
    BudgetExceeded, ResourceFailure
};

struct NativeStackRegisters {
    std::uint64_t ip = 0;
    // AMD64 encoding order: RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8..R15.
    std::array<std::uint64_t, 16> gpr{};
    bool operator==(const NativeStackRegisters&) const = default;
};

struct NativeStackRegionFacts {
    std::string stackInstanceId, mappingLifetimeId, regionVersion;
    std::string lifetimeSource, lifetimeRecordId;
    NativeEventKey capturedEvent;
    // An independently verified mapping/stack lifecycle proof, NOT equality of
    // VirtualQueryEx attributes. Unknown continuity must leave verified=false.
    // This subset requires one committed MEM_PRIVATE RW/RWX region covering
    // every participating slot. Growth, region changes and fibers end it.
    bool lifetimeVerified = false;
    std::optional<NativeEventKey> continuousFromEvent;
    std::uint64_t allocationBase = 0, regionBase = 0, regionBytes = 0;
    std::uint64_t stackLimit = 0, stackBase = 0;
    std::uint32_t memoryState = 0, memoryType = 0, protection = 0;
    bool operator==(const NativeStackRegionFacts&) const = default;
};

struct NativeStackMemoryBytes {
    NativeEventKey event;
    std::uint64_t address = 0;
    std::array<std::uint8_t, 8> bytes{};
    std::size_t count = 0;
    bool complete = false;
};

// Independent capture metadata, not an ISA revision or a mapping/content witness.
// Unordered retains failed clock diagnostics; only Observed denotes a time window.
enum class NativeStackReadClockState { NotAttempted, Observed, Unavailable, Unordered };
struct NativeStackOperandRead {
    NativeStackMemoryBytes memory; // Original bytes/range, including an incomplete read.
    bool attempted = false, succeeded = false; // Actual RPM call and BOOL result.
    std::size_t transferredBytes = 0;
    std::uint32_t nativeError = 0; // Saved immediately after RPM, before the end QPC.
    std::optional<std::uint64_t> qpcFrequency, beginQpc, endQpc;
    NativeStackReadClockState clockState = NativeStackReadClockState::NotAttempted;
};
struct NativeStackOperandReadPhase {
    NativeEventKey event;
    std::string clockDomain; // Original owner backend scope, never a cross-source clock claim.
    std::array<NativeStackOperandRead, 2> reads;
    std::size_t count = 0;
};

struct NativeStackFrozenFacts {
    OwnerIdentity owner;
    NativeEventKey event;
    ThreadIdentity thread;
    std::uint32_t pid = 0, tid = 0;
    std::uint64_t processCreationTime = 0, threadCreationTime = 0;
    bool nativeAmd64 = false;
    bool registersComplete = false;
    NativeStackRegisters registers;
    NativeStackRegionFacts stack;
    // 当前标量 ISA 最多需要源操作数与目的前像两个窗口；v1 的 CALL 间接指针
    // 和返回槽保持原顺序。固定容量是效果上界，超范围/部分读取不能截断接纳。
    std::array<NativeStackMemoryBytes, 2> memory;
    std::size_t memoryCount = 0;
    // v2 原上下文真实 EFLAGS；尾部追加，保留既有聚合初始化顺序及 v1 解释。
    std::uint32_t flags = 0;
    bool flagsComplete = false;
    // Independent snapshot opt-in; old archives keep this absent.
    std::optional<NativeStackXmmFacts> xmm;
};

struct NativeStackPreFacts {
    NativeStepRequest request;
    NativeStackFrozenFacts frozen;
    std::array<std::uint8_t, 15> instruction{};
    // Exact original instruction length, not the length of a 15-byte fetch
    // buffer. Trailing bytes and unsupported prefix combinations are rejected.
    std::size_t instructionBytes = 0;
    bool heldEventVerified = false;
    // Original owner verified these exact instruction bytes at dispatch, after
    // preparing its actual single-instruction window. Never inferred on replay.
    bool instructionVerifiedAtDispatch = false;
    bool operandBytesVerifiedAtDispatch = false;
    // 默认保留 v1 纯值调用契约；正式采集显式选择 v2，不重新解释旧档。
    unsigned semanticVersion = 1;
    // v1 不使用；v2 从 effects.input.decoderRevision 持久化/严格读回。
    unsigned effectDecoderRevision = NativeStackEffectDecoderNearJump;
    // Absent for old archives. Dispatch is a separate actual read, never a
    // replacement for Prepare or a copy of its timing window.
    std::optional<NativeStackOperandReadPhase> operandPrepare, operandDispatch;
    // Explicit opt-in; absent in old archives, whose Unsupported stays unchanged.
    unsigned vectorWriteRevision = 0;
    std::vector<NativeStackMemoryBytes> vectorMemoryPrepare, vectorMemoryDispatch;
    std::vector<NativeStackOperandReadPhase> vectorReadPrepare, vectorReadDispatch;
    unsigned stringWriteRevision = 0; // Explicit opt-in; legacy Unsupported is not reinterpreted.
    // New independent capture extension. Old archives leave all three absent.
    std::shared_ptr<const NativeStackSlotReads> slotPrepare, slotDispatch;
};

enum class NativeStackTargetValidity { Unknown, Valid, Invalid };
struct NativeStackTargetValidation {
    NativeEventKey event;
    std::uint64_t targetIp = 0;
    NativeStackTargetValidity validity = NativeStackTargetValidity::Unknown;
    std::string source, recordId;
};

// An owning copy of the original receipt. NativeStepReceipt::stage is a borrowed
// const char*, so retaining NativeStepReceipt directly is not an immutable fact.
struct NativeStackCompletionFacts {
    NativeStepRequest request;
    NativeStepState state = NativeStepState::Interrupted;
    std::string stage;
    std::uint32_t win32Error = 0;
    std::uint64_t startIp = 0, startSp = 0;
    std::optional<std::uint64_t> destination, observedIp, observedSp;
    std::optional<NativeEventKey> observedEvent;
    std::optional<std::string> stopGroupId;
    bool resourcesRestored = false;
    std::optional<NativeStepPeerFailure> peerFailure;
    // Own the original diagnostic; a borrowed static pointer is not part of an
    // immutable replay input. Absence preserves older completion documents.
    std::optional<std::string> stackCaptureFailureStage;

    NativeStackCompletionFacts() = default;
    // Capture-time allocation can fail; the original owner must record that gap
    // and invalidate its interval. Observe itself catches allocation failures.
    explicit NativeStackCompletionFacts(const NativeStepReceipt& original);
};

struct NativeStackPostFacts {
    // Preserve the original receipt, including its exact start/observed state.
    // The module checks it rather than manufacturing an equivalent completion.
    NativeStackCompletionFacts completion;
    NativeStackFrozenFacts frozen;
    std::uint32_t eventCode = 0, exceptionCode = 0;
    bool firstChance = false;
    std::uint64_t observedDr6 = 0;
    bool ownSingleInstructionTrapVerified = false;
    // Real owner proof covering the entire advance, including newly created
    // target threads; a count of enrolled threads alone does not establish it.
    bool selectedThreadOnlyExecutionVerified = false;
    std::optional<NativeStackTargetValidation> targetValidation;
    std::optional<NativeStackOperandReadPhase> operandRead;
    std::vector<NativeStackMemoryBytes> vectorMemory;
    std::vector<NativeStackOperandReadPhase> vectorRead;
    std::shared_ptr<const NativeStackSlotReads> slotAfter;
};

enum class NativeStackInstructionKind { Unsupported, Call, Ret, MovStore, Nop, StackAdjust, ScalarEffect, VectorStore, StringStore, Sse2Effect };
struct NativeStackReadRange { std::uint64_t address = 0; std::size_t bytes = 0; };
struct NativeStackInstructionPlan {
    NativeStackInstructionKind kind = NativeStackInstructionKind::Unsupported;
    NativeStackGap gap = NativeStackGap::InstructionUnsupported;
    std::size_t instructionBytes = 0;
    std::uint64_t nextIp = 0, expectedSp = 0;
    std::uint64_t slotAddress = 0, writeAddress = 0;
    std::size_t writeBytes = 0;
    std::array<std::uint8_t, 8> storeBytes{};
    std::optional<std::uint64_t> callTarget;
    std::optional<std::uint64_t> indirectPointerAddress;
    std::array<NativeStackReadRange, 2> preReads{};
    std::size_t preReadCount = 0;
    std::array<NativeStackReadRange, 2> postReads{};
    std::size_t postReadCount = 0;
};

// Includes decoded near CALL E8/FF /2, RET C3/C2, scalar unconditional MOV
// 88/89/C6/C7/A2/A3, NOP 90 and immediate ADD/SUB RSP. Other instructions end
// this module's lifetime interval; it is not an all-instruction tracer.
NativeStackInstructionPlan PlanNativeStackInstruction(const NativeStackPreFacts& pre) noexcept;
// v2 统一采集/展示计划；精确操作与全部效果仍由 effects 正文表达。
NativeStackInstructionPlan PlanNativeStackInstructionV2(const NativeStackPreFacts& pre) noexcept;

// Structural identity is born at the actual CALL completion event. Address/SP
// reuse cannot recreate it; downstream archives may assign their own object ID.
struct NativeStackFrameKey {
    OwnerIdentity owner;
    ThreadIdentity thread;
    NativeEventKey callCompletedEvent;
    std::string stackInstanceId, mappingLifetimeId, regionVersion;
    std::uint64_t slotAddress = 0;
};
struct NativeStackFrameFact {
    NativeStackFrameKey key;
    NativeEventKey callStartEvent;
    std::string callRequestId;
    std::uint64_t callIp = 0, calleeIp = 0, returnIp = 0;
    std::array<std::uint8_t, 8> initialSlotBytes{};
};
struct NativeStackSlotWriteFact {
    NativeStackFrameFact frame;
    NativeEventKey event;
    std::uint64_t writeAddress = 0, overlapAddress = 0;
    std::size_t writeBytes = 0, overlapBytes = 0;
    // Full write operand bytes beginning at writeAddress, not slot-relative.
    // Only [0, writeBytes) is meaningful, including same-value actual stores.
    std::array<std::uint8_t, 8> before{}, after{};
    bool frameAliveAtWrite = false;
    bool actualWriteObserved = false;
};
struct NativeStackTransferFact {
    NativeStackInstructionKind kind = NativeStackInstructionKind::Unsupported;
    NativeEventKey fromEvent, completedEvent;
    std::uint64_t fromIp = 0, toIp = 0, fromSp = 0, toSp = 0;
    bool actualTransferObserved = false;
    // Mismatch with a previous CALL is recorded independently. It is not a
    // protection failure or, on its own, validated target invalidity.
    std::optional<bool> differsFromCallReturn;
    NativeStackTargetValidity targetValidity = NativeStackTargetValidity::Unknown;
    std::optional<NativeStackTargetValidation> validation;
};

struct NativeStackInstructionEvidence {
    NativeStackPreFacts pre;
    NativeStackPostFacts post;
    NativeStackInstructionPlan plan;
    std::shared_ptr<const NativeStackEffectEvidence> effects;
    std::shared_ptr<const NativeStackVectorWriteEvidence> vectorEffects;
    std::shared_ptr<const NativeStackStringEvidence> stringEffects;
};
struct NativeStackFactResult {
    bool instructionCompleted = false;
    bool iterationObserved = false; // v2 string revision 2 only; never instruction completion
    bool lifetimeContinuous = false;
    NativeStackGap gap = NativeStackGap::None;
    // Full original event identities, registers, encoding and captured bytes;
    // no archive reconstructs these from current process memory or later stops.
    // Present on semantic rejection too; instructionCompleted determines whether
    // the attempted raw input was accepted. Allocation failure may omit it.
    std::optional<NativeStackInstructionEvidence> evidence;
    std::size_t invalidatedFrames = 0;
    std::optional<NativeStackFrameFact> createdFrame, retiredFrame;
    std::vector<NativeStackSlotWriteFact> slotWrites;
    std::optional<NativeStackTransferFact> transfer;
    unsigned semanticVersion = 1;
    // Separate 16B operand facts: never widen/reinterpret old scalar slotWrites.
    struct Sse2SlotWrite {
        NativeStackFrameFact frame;
        NativeEventKey event;
        std::uint64_t writeAddress = 0, overlapAddress = 0;
        std::size_t overlapBytes = 0;
        NativeStackXmmValue before{}, after{}; // Complete original 16B write operand.
        bool frameAliveAtWrite = false, actualWriteObserved = false;
    };
    std::vector<Sse2SlotWrite> sse2SlotWrites;
    std::shared_ptr<const NativeStackSlotObservation> slotObservation;
};

struct NativeStackFactBudget {
    // Explicit caller resource budgets; no fixed frame/count coverage promise.
    std::size_t liveFrames = (std::numeric_limits<std::size_t>::max)();
    std::size_t slotWriteFacts = (std::numeric_limits<std::size_t>::max)();
};

// Called serially by the original owner. Unknown/failed lifecycle input clears
// all old frames; an independently proven CALL/RET transfer can still survive a
// lifetime gap. Budget/resource failure publishes no positive derived facts.
class NativeStackInstructionFacts final {
public:
    explicit NativeStackInstructionFacts(NativeStackFactBudget budget = {}) noexcept;
    NativeStackFactResult Observe(const NativeStackPreFacts& pre, const NativeStackPostFacts& post) noexcept;
    NativeStackFactResult ObserveVector(const NativeStackVectorWriteInput& input) noexcept;
    NativeStackFactResult ObserveString(const NativeStackStringInput& input) noexcept;
    NativeStackFactResult ObserveSlotWindow(const NativeStackPreFacts& pre, const NativeStackPostFacts& post,
        const NativeStackStringInput* stringInput = nullptr, const NativeStackVectorWriteInput* vectorInput = nullptr) noexcept;
    std::span<const NativeStackFrameFact> SlotCandidates() const noexcept { return frames_; }
    // Required before an uncontrolled Continue, exception/unwind, stack switch,
    // selected-object exit or any missing observation. No implicit OS cleanup.
    void Invalidate(NativeStackGap gap) noexcept;
    std::size_t LiveFrames() const noexcept { return slotHistoryOnly_ ? 0 : frames_.size(); }
    NativeStackGap LastGap() const noexcept { return lastGap_; }

private:
    NativeStackFactResult ObserveV2(const NativeStackPreFacts& pre, const NativeStackPostFacts& post) noexcept;
    NativeStackFactBudget budget_;
    std::vector<NativeStackFrameFact> frames_;
    std::optional<NativeStackFrozenFacts> last_;
    // Does not reset with frame invalidation: replaying an old CALL cannot
    // recreate a retired/invalidated frame. A new backend needs a new instance.
    std::optional<NativeEventKey> newestCompletion_;
    NativeStackGap lastGap_ = NativeStackGap::None;
    unsigned semanticVersion_ = 0; // 切换版本清退帧；不重置完成事件高水位。
    // Same container, either original live frames OR unqualified historical
    // addresses. Never feed the latter into the semantic ledger.
    bool slotHistoryOnly_ = false;
    std::optional<NativeStackFrozenFacts> slotLast_;
};

} // namespace ks::cli::behavior_analysis::control
