#include "NativeStackSse2Effects.h"
#include <algorithm>

namespace ks::cli::behavior_analysis::control {
namespace {
using Op = NativeStackEffectOperation;
using Kind = NativeStackEffectOperandKind;
static_assert(static_cast<unsigned>(Op::MovdquStore) == 50 && static_cast<unsigned>(Op::MovdqaStore) == 51);
bool Read16(const NativeStackEffectSnapshot& snapshot, std::uint64_t address, NativeStackXmmValue& bytes) noexcept
{
    constexpr std::uint64_t userEnd = 0x0000800000000000ULL;
    if (!address || address >= userEnd || 16 > userEnd - address || snapshot.memoryCount != 2) return false;
    for (std::size_t i = 0; i < 2; ++i) {
        const auto& m = snapshot.memory[i];
        if (!m.complete || m.event != snapshot.event || m.address != address + 8 * i || m.count != 8) return false;
        std::copy_n(m.bytes.begin(), 8, bytes.begin() + 8 * i);
    }
    return true;
}
}
bool NativeStackSse2Operation(Op operation) noexcept
{
    return operation == Op::MovdquLoadOrCopy || operation == Op::MovdqaLoadOrCopy ||
        operation == Op::MovdquStore || operation == Op::MovdqaStore;
}
NativeStackGap ResolveNativeStackSse2(const NativeStackEffectPlan& plan,
    const NativeStackEffectSnapshot& pre, NativeStackEffectResolution& result) noexcept
{
    if (!NativeStackSse2Operation(plan.operation) || plan.operandBytes != 16) return NativeStackGap::InstructionUnsupported;
    if (!pre.xmm || !NativeStackXmmComplete(*pre.xmm, pre.event)) return NativeStackGap::IncompleteCapture;
    auto expected = pre.xmm->registers;
    NativeStackXmmValue source{};
    if (plan.source.kind == Kind::XmmRegister && plan.source.registerIndex < 16) {
        source = pre.xmm->registers[plan.source.registerIndex];
    } else if (plan.source.kind != Kind::Memory || !Read16(pre, plan.source.value, source)) {
        return NativeStackGap::MemoryUnavailable;
    }
    if (plan.destination.kind == Kind::XmmRegister && plan.destination.registerIndex < 16) {
        expected[plan.destination.registerIndex] = source;
    } else if (plan.destination.kind == Kind::Memory) {
        NativeStackSse2Write write;
        write.address = plan.destination.value;
        write.expected = source;
        if (!Read16(pre, write.address, write.before)) return NativeStackGap::MemoryUnavailable;
        result.sse2Write = write;
    } else return NativeStackGap::InstructionUnsupported;
    result.expectedXmm = expected; // All 16 observed XMM registers; no AVX upper-state claim.
    return NativeStackGap::None;
}
NativeStackGap CompareNativeStackSse2(const NativeStackEffectSnapshot& pre,
    const NativeStackEffectSnapshot& post, const NativeStackEffectResolution& result) noexcept
{
    if (!pre.xmm || !post.xmm || !NativeStackXmmComplete(*pre.xmm, pre.event) ||
        !NativeStackXmmComplete(*post.xmm, post.event) || !result.expectedXmm) return NativeStackGap::IncompleteCapture;
    if (post.xmm->registers != *result.expectedXmm) return NativeStackGap::ResultMismatch;
    if (result.sse2Write) {
        NativeStackXmmValue actual{};
        if (!Read16(post, result.sse2Write->address, actual)) return NativeStackGap::MemoryUnavailable;
        if (actual != result.sse2Write->expected) return NativeStackGap::ResultMismatch;
    }
    return NativeStackGap::None;
}
} // namespace ks::cli::behavior_analysis::control
