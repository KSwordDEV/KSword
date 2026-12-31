#include "NativeStackMemoryExchangeEffects.h"

namespace ks::cli::behavior_analysis::control {
namespace {
constexpr std::uint64_t UserEnd = 0x0000800000000000ULL; // 沿用原标量路径的用户地址上界。
// 与现有标量效果相同：保留所有有定义的架构 flags，排除调试交付 TF/RF 和保留位。
constexpr std::uint32_t PreservedFlags = 0x8d5 | 0x200 | 0x400 | 0x3000 | 0x4000 |
    0x20000 | 0x40000 | 0x80000 | 0x100000 | 0x200000;

// 输入具体缺项 gap，返回不含 write 或寄存器写掩码的失败结果。
NativeStackEffectResolution Fail(NativeStackGap gap) noexcept
{
    NativeStackEffectResolution result; // 失败事务不向调用者泄漏半完成效果。
    result.gap = gap;
    return result;
}

// 输入半开范围 address/bytes，检查完整范围是否位于原用户地址边界内。
bool Range(std::uint64_t address, std::size_t bytes) noexcept
{
    return address && address < UserEnd && bytes && bytes <= UserEnd - address;
}

// 输入共享 decoder 的 plan，仅核对交换值求解所需的操作数和完整读写窗口。
// 结构分类不解释原字节；严格解码仍只有既有共享 decoder 一个所有者。
bool ExchangePlan(const NativeStackEffectPlan& plan) noexcept
{
    using Kind = NativeStackEffectOperandKind; // 操作数分类的局部简写。
    using Phase = NativeStackEffectAddressPhase; // 原寄存器求址阶段的局部简写。
    const auto width = plan.operandBytes; // 两个交换端共同使用的字节宽度。
    const auto& memory = plan.destination; // 原 pre 求址的内存交换端。
    const auto& reg = plan.source; // 原 pre 冻结值中的寄存器交换端。
    return plan.gap == NativeStackGap::None && plan.operation == NativeStackEffectOperation::Xchg &&
        (width == 1 || width == 2 || width == 4 || width == 8) &&
        memory.kind == Kind::Memory && memory.addressPhase == Phase::Pre &&
        !memory.registerIndex && !memory.registerShift &&
        reg.kind == Kind::Register && reg.addressPhase == Phase::Pre && reg.registerIndex < 16 &&
        !reg.value && (!reg.registerShift ||
            (width == 1 && reg.registerShift == 8 && reg.registerIndex < 4)) &&
        (plan.addressBits == 32 || plan.addressBits == 64) &&
        (plan.addressBits != 32 || memory.value <= UINT32_MAX) &&
        plan.instructionBytes && plan.instructionBytes <= 15 && !plan.stackIncrement && !plan.conditionCode &&
        Range(memory.value, width) && plan.preReadCount == 1 && plan.postReadCount == 1 &&
        plan.preReads[0].address == memory.value && plan.preReads[0].bytes == width &&
        plan.postReads[0].address == memory.value && plan.postReads[0].bytes == width;
}
} // namespace

// 输入已解码计划，只返回 ISA 原子属性；不返回完成或跨线程排它结论。
NativeStackMemoryExchangeAtomicity ClassifyNativeStackMemoryExchangeAtomicity(
    const NativeStackEffectPlan& plan) noexcept
{
    return ExchangePlan(plan) ? NativeStackMemoryExchangeAtomicity::ImplicitLocked :
        NativeStackMemoryExchangeAtomicity::Unknown;
}

// 输入原计划 plan 和原快照 pre，返回两个真实源值决定的预期交换效果。
// 原 Evaluate/Post/Facts 仍负责值比较、完成证明、强身份与帧生命周期。
NativeStackEffectResolution ResolveNativeStackMemoryExchangeEffects(
    const NativeStackEffectPlan& plan, const NativeStackEffectSnapshot& pre) noexcept
{
    if (!ExchangePlan(plan) || plan.memoryExchangeAtomicity != NativeStackMemoryExchangeAtomicity::ImplicitLocked) {
        return Fail(NativeStackGap::InstructionUnsupported);
    }
    if (!pre.registersComplete || !pre.flagsComplete) {
        return Fail(NativeStackGap::IncompleteCapture);
    }
    if (!pre.event.serial || pre.event.backendInstanceId.empty()) {
        return Fail(NativeStackGap::InvalidIdentity);
    }
    if (!Range(pre.registers.ip, 1) || !Range(pre.registers.gpr[4], 1) ||
        plan.instructionBytes >= UserEnd - pre.registers.ip ||
        plan.nextIp != pre.registers.ip + plan.instructionBytes) {
        return Fail(NativeStackGap::ArithmeticOverflow);
    }
    // 只消费原计划的唯一完整 pre 窗口；额外/部分/错事件窗口均不补成源值。
    if (pre.memoryCount != 1) {
        return Fail(NativeStackGap::MemoryUnavailable);
    }
    const auto& memory = pre.memory[0]; // 同一原 pre 的内存源兼写前像。
    const auto width = plan.operandBytes; // 与原计划精确一致的完整内存宽度。
    if (!memory.complete || memory.event != pre.event || memory.address != plan.destination.value ||
        memory.count != width) {
        return Fail(NativeStackGap::MemoryUnavailable);
    }

    // 仅截取本条操作数；高字节寄存器的位移来自共享 decoder。
    const auto mask = width == 8 ? UINT64_MAX : (std::uint64_t{1} << (width * 8)) - 1;
    const auto& reg = plan.source; // 交换另一端的原寄存器源，不使用写后寄存器反推。
    // 从原 GPR 提取将写入内存的值，不引用 result 或写后窗口。
    const auto registerSource = (pre.registers.gpr[reg.registerIndex] >> reg.registerShift) & mask;
    std::uint64_t memorySource = 0; // 原完整内存字节的小端值，将写入寄存器交换端。
    NativeStackEffectWrite write; // 完整写前像与按寄存器源计算的完整写值。
    write.address = memory.address;
    write.bytes = width;
    for (unsigned offset = 0; offset < width; ++offset) { // 当前完整操作数内的字节偏移。
        memorySource |= std::uint64_t{memory.bytes[offset]} << (offset * 8);
        write.before[offset] = memory.bytes[offset];
        write.expected[offset] = static_cast<std::uint8_t>(registerSource >> (offset * 8));
    }

    NativeStackEffectResolution result; // 两个源均齐备后才建立肯定效果。
    result.expectedRegisters = pre.registers;
    result.expectedRegisters.ip = plan.nextIp;
    result.expectedFlags = pre.flags;
    result.flagsPreservedMask = PreservedFlags;
    result.gprWriteMask = std::uint32_t{1} << reg.registerIndex;
    auto& destination = result.expectedRegisters.gpr[reg.registerIndex]; // 预期写后的整个 GPR。
    if (width == 4 || width == 8) {
        destination = memorySource; // r32 目的清高半，r64 目的替换全值。
    } else {
        const auto shiftedMask = mask << reg.registerShift; // 仅替换原 GPR 的低字或高/低字节。
        destination = (destination & ~shiftedMask) | (memorySource << reg.registerShift);
    }
    result.write = write;
    if (reg.registerIndex == 4) {
        // EA 和内存写值始终取原 RSP；交换完成后的 RSP 再沿原阶段语义清退帧。
        result.spTransitions[0] = {destination, NativeStackEffectStage::Final};
        result.spTransitionCount = 1;
    }
    result.gap = NativeStackGap::None;
    return result;
}

} // namespace ks::cli::behavior_analysis::control
