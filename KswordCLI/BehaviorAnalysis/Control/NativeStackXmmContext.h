#pragma once
#include "NativeStackXmmFacts.h"
#include <Windows.h>
#include <cstring>

namespace ks::cli::behavior_analysis::control {
// Copies only state advertised by the SAME existing returned context. No capture API.
inline NativeStackXmmFacts NativeStackXmmFromContext(const CONTEXT& context, const NativeEventKey& event)
{
    NativeStackXmmFacts result;
    result.event = event;
#if defined(_M_X64)
    result.architecture = NativeStackXmmArchitecture::Amd64;
    result.contextFlags = context.ContextFlags;
    if ((context.ContextFlags & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT) {
        // FltSave.XmmRegisters is the documented AMD64 XMM save area. Do not index
        // adjacent named struct members or VectorRegister (which is not this area).
        static_assert(sizeof(context.FltSave.XmmRegisters[0]) == 16);
        for (std::size_t i = 0; i < result.registers.size(); ++i)
            std::memcpy(result.registers[i].data(), &context.FltSave.XmmRegisters[i], 16);
        result.validMask = 0xffff;
    }
#else
    (void)context;
#endif
    return result;
}
// Original WOW64 extended state, if an existing owner already has it. FXSAVE32:
// XMM0..7 at byte160, 16 bytes each. FloatingSave.RegisterArea is x87, not XMM.
// This helper does not enable WOW64 in the AMD64-only stack-effects decoder.
inline NativeStackXmmFacts NativeStackXmmFromWow64Context(const WOW64_CONTEXT& context, const NativeEventKey& event)
{
    NativeStackXmmFacts result;
    result.event = event;
    result.architecture = NativeStackXmmArchitecture::Wow64;
    result.contextFlags = context.ContextFlags;
    if ((context.ContextFlags & WOW64_CONTEXT_EXTENDED_REGISTERS) == WOW64_CONTEXT_EXTENDED_REGISTERS) {
        static_assert(sizeof(context.ExtendedRegisters) >= 160 + 8 * 16);
        for (std::size_t i = 0; i < 8; ++i)
            std::memcpy(result.registers[i].data(), context.ExtendedRegisters + 160 + i * 16, 16);
        result.validMask = 0xff;
    }
    return result;
}
} // namespace ks::cli::behavior_analysis::control
