#include "NativeStackSlotObservation.h"
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace ks::cli::behavior_analysis::control {
NativeStackSlotReads CaptureNativeStackSlots(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& event,
    std::span<const NativeStackFrameFact> frames) noexcept
{
    NativeStackSlotReads out;
    try {
        out.slots.reserve(frames.size());
        NativeStackCaptureBudget bytes{(std::numeric_limits<std::size_t>::max)(), 0};
        for (const auto& frame : frames) {
            const NativeStackReadRange range{frame.key.slotAddress, 8};
            auto captured = CaptureNativeStackOperands(process, thread, origin, event,
                std::span<const NativeStackReadRange>(&range, 1), bytes);
            out.slots.push_back(std::move(captured.readCapture));
            out.status = captured.status;
            if (!out.status.Complete()) return out;
        }
    } catch (const std::bad_alloc&) {
        out.status = {NativeStackGap::ResourceFailure, ERROR_NOT_ENOUGH_MEMORY, "stack-slots-allocation"};
    } catch (const std::length_error&) {
        out.status = {NativeStackGap::ResourceFailure, ERROR_NOT_ENOUGH_MEMORY, "stack-slots-capacity"};
    }
    return out;
}
}
