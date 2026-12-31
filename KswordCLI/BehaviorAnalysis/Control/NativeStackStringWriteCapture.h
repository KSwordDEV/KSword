#pragma once

#include "NativeStackStringWrite.h"
#include "NativeStackInstructionCapture.h"

namespace ks::cli::behavior_analysis::control {

// Borrow the same retained handles/event/origin and cumulative budget as the existing
// stack capture. No OpenProcess, suspension, Continue, page changes or new collector.
// Revision 2 REP captures the full potential footprint before dispatch and only
// actual CPU progress afterward. This read selection never grants an iteration receipt.
[[nodiscard]] NativeStackStringWindows CaptureNativeStackStringBefore(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& heldEvent,
    const NativeStackPreFacts& pre, NativeStackCaptureBudget& budget) noexcept;
[[nodiscard]] NativeStackStringWindows CaptureNativeStackStringAfter(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& heldEvent,
    const NativeStackPreFacts& pre, const NativeStackFrozenFacts& post,
    NativeStackCaptureBudget& budget) noexcept;
// Compare real prepare/dispatch captures. This does not certify the held event,
// instruction fetch, registers or debug state; their original runtime checks remain mandatory.
[[nodiscard]] bool NativeStackStringDispatchMatches(const NativeStackPreFacts& pre,
    const NativeStackStringWindows& prepare, const NativeStackStringWindows& dispatch) noexcept;

} // namespace ks::cli::behavior_analysis::control
