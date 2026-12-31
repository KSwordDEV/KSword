#pragma once
#include "NativeStackInstructionEffects.h"

namespace ks::cli::behavior_analysis::control {
bool NativeStackSse2Operation(NativeStackEffectOperation operation) noexcept;
// Called after the existing plan, exact two-window and GPR/flags checks.
// Mutates only new expectedXmm/sse2Write fields; no independent decoder/owner.
NativeStackGap ResolveNativeStackSse2(const NativeStackEffectPlan& plan,
    const NativeStackEffectSnapshot& pre, NativeStackEffectResolution& result) noexcept;
NativeStackGap CompareNativeStackSse2(const NativeStackEffectSnapshot& pre,
    const NativeStackEffectSnapshot& post, const NativeStackEffectResolution& result) noexcept;
} // namespace ks::cli::behavior_analysis::control
