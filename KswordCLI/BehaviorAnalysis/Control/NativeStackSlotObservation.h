#pragma once

// Install destination: KswordCLI/BehaviorAnalysis/Control/. Source preparation only.
#include "NativeStackInstructionCapture.h"
#include <span>

namespace ks::cli::behavior_analysis::control {

// Qt的slots宏仅在这些纯值结构声明期间屏蔽，随后恢复；成员名及归档协议保持原样。
#pragma push_macro("slots")
#undef slots

// Each element is one ORIGINAL CaptureNativeStackOperands receipt (one 8B range).
// Dynamic cardinality follows the original ledger, never a sampled subset.
struct NativeStackSlotReads {
    NativeStackCaptureStatus status;
    std::vector<NativeStackOperandReadPhase> slots;
};

struct NativeStackSlotComparison {
    NativeStackFrameFact call;
    bool bytesComparable = false;
    bool prepareDispatchEqual = false;
    bool contentChanged = false;
    // True only when the original semantic ledger certified the whole lifetime.
    // Snapshot-only history can NEVER set this, even if bytes/SP return to old values.
    bool lifetimeCertified = false;
};

struct NativeStackSlotObservation {
    unsigned revision = 1;
    std::shared_ptr<const NativeStackSlotReads> prepare, dispatch, after;
    std::vector<NativeStackSlotComparison> slots;
    NativeStackGap gap = NativeStackGap::IncompleteCapture;
    bool originalWindowCertified = false;
    bool fullLedgerCaptured = false;
    bool historyOnlyAtEntry = false;
    bool historyOnlyAfter = false;
    bool maySubmitNextInto = false;
    // No write address, writer identity, maliciousness or memory-generation proof
    // is inferred from an endpoint difference. Existing semantic facts retain
    // their separate authority and remain unchanged.
};

#pragma pop_macro("slots")

NativeStackSlotReads CaptureNativeStackSlots(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& event,
    std::span<const NativeStackFrameFact> frames) noexcept;

bool NativeStackSlotDispatchEqual(const NativeStackSlotReads& prepare,
    const NativeStackSlotReads& dispatch) noexcept;

bool NativeStackSlotObservationAllowsNext(const NativeStackFactResult& result) noexcept;

} // namespace ks::cli::behavior_analysis::control
