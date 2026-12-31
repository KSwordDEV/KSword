#pragma once

#include "NativeStackInstructionFacts.h"
#include <span>

namespace ks::cli::behavior_analysis::control {

inline constexpr unsigned NativeStackStringWriteRevision = 2;
inline constexpr unsigned NativeStackStringWriteLegacyRevision = 1;
[[nodiscard]] inline bool NativeStackStringRevisionSupported(unsigned revision) noexcept
{
    return revision == NativeStackStringWriteLegacyRevision || revision == NativeStackStringWriteRevision;
}
enum class NativeStackStringKind { Unknown, Movs, Stos };
enum class NativeStackStringGap {
    None, NotStringWrite, UnsupportedRevision, IncompleteRegisters, UnsupportedPrefix,
    InexactEncoding, AddressWrapUnsupported, InvalidIdentity, CompletionUnproven,
    CpuResultMismatch, StackContinuityUnknown, OutsideCurrentStack, CaptureFailed,
    CaptureBindingMismatch, PrepareDispatchMismatch, SourceResultMismatch,
    FrameUnproven, BudgetExceeded, ResourceFailure, RepeatProducerUnavailable
};
enum class NativeStackStringExtent { Unknown, InstructionCompleted, IterationObserved };

struct NativeStackStringPlan {
    NativeStackStringGap gap = NativeStackStringGap::NotStringWrite;
    NativeStackStringKind kind = NativeStackStringKind::Unknown;
    bool repeat = false, backwards = false;
    unsigned addressBits = 64, elementBytes = 0;
    std::uint64_t nextIp = 0, elements = 0, sourceStart = 0, destinationStart = 0;
    // Full potential footprint, never a page-unprotect request or completed range.
    NativeStackReadRange source, destination;
};
// CPU consistency/read selection only. Even a matching final RIP is not an execution certificate.
struct NativeStackStringProgress {
    NativeStackStringGap gap = NativeStackStringGap::CpuResultMismatch;
    std::uint64_t elements = 0;
    bool repeatPending = false;
    NativeStackReadRange source, destination;
};

// All bytes are actual calls from this phase, with original event and read clocks.
// These dynamic vectors reuse the existing <=8-byte capture primitive without a business size limit.
struct NativeStackStringWindows {
    NativeStackStringGap gap = NativeStackStringGap::CaptureFailed;
    std::uint32_t nativeError = 0;
    std::vector<NativeStackOperandReadPhase> destination, source;
};
struct NativeStackStringInput {
    unsigned revision = NativeStackStringWriteRevision;
    NativeStackPreFacts pre;
    NativeStackPostFacts post;
    NativeStackStringWindows prepare, dispatch, after;
};
struct NativeStackStringIntersection {
    NativeStackFrameFact frame;
    NativeStackStringGap gap = NativeStackStringGap::FrameUnproven;
    bool frameAliveAtWrite = false;
    std::uint64_t address = 0;
    std::vector<std::uint8_t> before, after;
};
struct NativeStackStringStore {
    std::uint64_t address = 0, elements = 0;
    std::vector<std::uint8_t> before, after, expected;
    bool sourceVerified = false;
};
struct NativeStackStringResult {
    NativeStackStringGap gap = NativeStackStringGap::NotStringWrite;
    NativeStackStringPlan plan;
    NativeStackStringProgress progress;
    NativeStackStringExtent extent = NativeStackStringExtent::Unknown;
    bool instructionCompleted = false, repeatPending = false;
    std::optional<NativeStackStringStore> store;
    std::vector<NativeStackStringIntersection> intersections;
};
struct NativeStackStringEvidence { NativeStackStringInput input; NativeStackStringResult result; };

[[nodiscard]] NativeStackStringPlan PlanNativeStackStringWrite(const NativeStackPreFacts& pre) noexcept;
[[nodiscard]] NativeStackStringProgress PlanNativeStackStringProgress(const NativeStackPreFacts& pre,
    const NativeStackFrozenFacts& post) noexcept;
[[nodiscard]] bool NativeStackStringDestinationInStack(const NativeStackFrozenFacts& frozen,
    NativeStackReadRange range) noexcept;
// Revision 1 always rejects REP. Revision 2 consumes only the original Into/BS/peer
// receipt; IterationObserved and Completed must match actual CPU progress. Zero count
// completes without a store. Neither planning nor a supplied boolean certifies execution.
[[nodiscard]] NativeStackStringResult AnalyzeNativeStackStringWrite(const NativeStackStringInput& input,
    std::span<const NativeStackFrameFact> liveFrames) noexcept;
[[nodiscard]] NativeStackGap NativeStackStringFactGap(NativeStackStringGap gap) noexcept;
[[nodiscard]] NativeStackInstructionPlan NativeStackStringInstructionPlan(const NativeStackPreFacts& pre) noexcept;

} // namespace ks::cli::behavior_analysis::control
