#pragma once

#include "InjectionDiscovery.h"
#include "../Control/StopLedger.h"
#include "../Control/NativeStackInstructionFacts.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <cstddef>
#include <string>
#include <vector>

namespace ks::cli::behavior_analysis::control { struct NativeStackFactResult; }

namespace Ksword::BehaviorAnalysis::Detection {

// Additive, read-only analysis. No target access, capture, control, rule changes,
// default clocks/versions, or implication of maliciousness.
enum class NativeStoreState { Unknown, Observed };
enum class NativeStoreGap {
    SourceUnverified, CoordinateIncomplete, IdentityMismatch, UnsupportedDocument,
    LegacySemantics, CompletionUnproven, UnsupportedInstruction, IntervalBroken,
    ReplayOrReordered, SourceReadUnproven, MappingVersionUnknown, TimeUnknown,
    TimeUnordered, MixedRegisterOrigins, ValueMismatch, ConflictingSource,
    ExplicitBoundary, ExecutionUnproven, ExecutionVersionUnknown, ContentVersionUnknown
};

// 原 controlled pre/post 经同一 Facts/Effects 重算的本地效果，不需要 machine/boot
// 或独立映射证书。supported 与 completed 分开：MOV 读寄存器也受支持但不是 store。
// XCHG 同时表达旧寄存器→完整内存写、原内存→寄存器，不认证跨线程或内容版本。
struct NativeStoreInstructionEffects {
    bool supported = false, completed = false, memoryExchange = false;
    std::optional<std::uint64_t> instructionAddress, destinationAddress;
    std::vector<std::uint8_t> before, after;
    std::optional<unsigned> sourceRegister, sourceRegisterShift;
    std::optional<std::uint64_t> sourceRegisterValue;
    std::optional<unsigned> destinationRegister, destinationRegisterShift, operandBytes;
    std::optional<std::uint64_t> destinationRegisterValue, sourceMemoryAddress;
    std::vector<std::uint8_t> sourceMemoryBytes;
};

// History 的本地投影与 Detection 共用；复用原生产验证器，不解析指令字节或猜来源。
NativeStoreInstructionEffects AnalyzeNativeStoreInstructionEffects(
    const ks::cli::behavior_analysis::control::NativeStackFactResult& facts);

// Pure copies of ArchivedNativeExecution::{recordOffset, blockOrdinal, end}.
// Keep the real record header and Stored block distinct from the segment end.
// The strict reader supplies these; an ordinal/receive time is not an offset.
struct NativeStoreArchivePosition {
    std::uint64_t recordOffset = 0, blockOrdinal = 0;
    std::uint64_t endByteOffset = 0, endBlockOrdinal = 0, endLastSequence = 0;
};

// Supplied only from an existing independently verified region/content ledger.
// Equality of address, protection, hash or bytes cannot construct this witness.
// contentVersion may be absent (zero) for propagation; execution association
// requires an actual nonzero after-write contentVersion on both sides.
struct NativeStoreVersionWitness {
    ObservationHeader source;
    std::string segmentSha256;
    NativeStoreArchivePosition archive;
    ks::cli::behavior_analysis::control::OwnerIdentity owner;
    ProcessBinding process;
    ks::cli::behavior_analysis::control::NativeEventKey event;
    RegionVersion region;
};

struct NativeStoreInput {
    // The caller first uses the existing strict raw-native reader. Validated
    // additionally means the ORIGINAL producer/scope is authenticated; a valid
    // SHA or structurally valid JSON does not upgrade RawOnly to Validated.
    ObservationHeader source;
    std::string segmentSha256;
    NativeStoreArchivePosition archive;
    Evidence::JsonValue document; // Whole original document, retained even on rejection.
    // Real capture intervals only. Existing stack archives lack these fields:
    // leave absent rather than deriving times from event serial/receive QPC.
    std::optional<FactTime> before, after;
    std::optional<NativeStoreVersionWitness> sourceAtRead, destinationBefore, destinationAfter;
    // Forward a missing record, exception, uncontrolled Continue, source gap,
    // lifecycle uncertainty, etc. Every such boundary ends register provenance.
    bool intervalBoundary = false;
};

struct NativeStorePropagationEdge {
    EvidenceRef sourceRead;
    std::size_t sourceInputIndex = 0;
    std::vector<EvidenceRef> registerPath; // 原 MOV/内存 XCHG 寄存器来源路径，保留顺序。
    EvidenceRef completedStore;
    ks::cli::behavior_analysis::control::OwnerIdentity owner;
    ThreadBinding thread;
    std::string processInstanceId, threadId;
    std::uint64_t sourceAddress = 0, destinationAddress = 0;
    std::vector<std::uint8_t> bytes; // 原读取字节，经已重算的 MOV/XCHG 寄存器流传递。
    NativeStoreVersionWitness sourceVersion, destinationVersion;
    FactTime sourceCapture, storeBefore, storeAfter;
};

// 原步骤内部的值来源证明，不是独立映射/内容版本证书或producer认证。
// 连续普通标量MOV链的store字节必须全部来自同一load；五个RPM各保原阶段，
// 每步post到下一pre均经完整受控完成/停点接续核验。中转没有额外RPM。
struct NativeStoreObservedMovRegisterMove {
    std::size_t inputIndex = 0;
    unsigned sourceRegisterEncoding = 0, destinationRegisterEncoding = 0;
    unsigned sourceRegisterShift = 0, destinationRegisterShift = 0, operandBytes = 0;
    std::uint64_t instructionAddress = 0, sourceRegisterValue = 0;
    std::uint64_t destinationBefore = 0, destinationAfter = 0;
    ks::cli::behavior_analysis::control::NativeEventKey preEvent, completedEvent;
};
struct NativeStoreObservedMovTransfer {
    std::size_t sourceInputIndex = 0;
    EvidenceRef sourceRead, completedStore;
    ks::cli::behavior_analysis::control::OwnerIdentity owner;
    ks::cli::behavior_analysis::control::ThreadIdentity thread;
    ks::cli::behavior_analysis::control::NativeEventKey readCompletedEvent, storeCompletedEvent;
    std::uint32_t pid = 0, tid = 0;
    std::uint64_t processCreationTime = 0, threadCreationTime = 0;
    std::uint64_t sourceAddress = 0, destinationAddress = 0, registerValue = 0;
    std::vector<std::uint8_t> bytes;
    ks::cli::behavior_analysis::control::NativeStackOperandRead sourcePrepare, sourceDispatch;
    ks::cli::behavior_analysis::control::NativeStackOperandRead destinationPrepare, destinationDispatch, destinationPost;
    // ISA GPR身份和load/store位段；sourceAddress是实际传播的源字节起点，
    // 原完整load范围另保在sourcePrepare/Dispatch，不将r32清高当内存来源。
    unsigned registerEncoding = 0, loadRegisterShift = 0, storeRegisterShift = 0;
    unsigned loadOperandBytes = 8, sourceByteOffset = 0;
    // 空集合保持原双步解释；有序中转均来自原归档，包含链内未贡献字节的MOV。
    std::vector<NativeStoreObservedMovRegisterMove> registerMoves;
    unsigned storeRegisterEncoding = 0;
    std::uint64_t storeRegisterValue = 0;
};

struct NativeStoreResult {
    std::size_t inputIndex = 0;
    std::optional<std::size_t> duplicateOf;
    bool conflictingSource = false;
    NativeStoreState storeCompleted = NativeStoreState::Unknown;
    NativeStoreState contentPropagation = NativeStoreState::Unknown;
    // Store completion is never execution of the stored content. The independent
    // association function below is the only execution-related entry point.
    NativeStoreState destinationExecution = NativeStoreState::Unknown;
    EvidenceRef store;
    std::optional<ks::cli::behavior_analysis::control::OwnerIdentity> owner;
    std::optional<ThreadBinding> writer;
    std::string processInstanceId, threadId;
    std::optional<ks::cli::behavior_analysis::control::NativeEventKey> completedEvent;
    std::optional<std::uint64_t> instructionAddress, destinationAddress;
    std::vector<std::uint8_t> before, after;
    std::optional<NativeStoreVersionWitness> destinationVersion;
    std::optional<NativeStorePropagationEdge> propagation;
    std::vector<NativeStoreGap> gaps;
    // 与原独立版本传播分开；RawOnly档可有内部受控值传播，但绝不因此升Validated。
    std::optional<NativeStoreObservedMovTransfer> observedMovTransfer;
};

struct NativeStoreAnalysis {
    SampleScope scope;
    std::vector<NativeStoreInput> inputs; // Complete ordered history; no eviction/truncation.
    std::vector<NativeStoreResult> records; // Exactly one result per original input.
};

// One pure transaction over the caller's ORIGINAL ordered history. No event/time
// sorting, address-based rebinding, frame seeding, size cap, or partial publishing.
// Same locator/full-body replay is idempotent; conflicting versions quarantine
// every occurrence before deriving any edge. Allocation/capacity exceptions escape
// without modifying input or a previous result: publish only after return.
NativeStoreAnalysis AnalyzeNativeStorePropagation(const SampleScope& scope,
    const std::vector<NativeStoreInput>& orderedHistory);

// Original strict/authenticated raw-native execution record. Header phase is
// Observation for both completed execution and fetch attempt, as in the existing
// InjectionDiscovery contract. State/IP/thread are decoded from document below;
// a caller cannot promote a store or a fetch attempt through an enum alone.
struct NativeStoreExecutionInput {
    ObservationHeader source;
    std::string segmentSha256;
    NativeStoreArchivePosition archive;
    Evidence::JsonValue document;
    std::optional<NativeStoreVersionWitness> versionAtExecution;
};

struct NativeStoreExecutionAssociation {
    NativeStoreExecutionInput input;
    ExecutionObservation observation; // Preserve executor and source separately from writer.
    ExecutionState execution = ExecutionState::Unknown;
    NativeStoreState sameStoredContentObserved = NativeStoreState::Unknown;
    std::optional<EvidenceRef> completedStore;
    std::vector<NativeStoreGap> gaps;
    bool causalityConfirmed = false; // Even an independent same-version observation is not causal attribution.
};

// Independent execution fact, not a conversion of a store/source address into
// execution. FetchAttempt stays FetchAttempt. A matching content association
// requires the same verified process/region/mapping/content version, full written
// range, original clock proof, and a distinct source record. Missing proof stays Unknown.
NativeStoreExecutionAssociation AssociateNativeStoreExecution(const NativeStoreAnalysis& analysis,
    std::size_t storeInputIndex, const NativeStoreExecutionInput& execution);

} // namespace Ksword::BehaviorAnalysis::Detection
