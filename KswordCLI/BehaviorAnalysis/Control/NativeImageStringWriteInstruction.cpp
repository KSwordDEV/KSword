#include "NativeImageStringWriteInstruction.h"
#include "NativeStepRuntime.h" // 只复用冻结NativeInstructionFetch类型，不调用Runtime或系统API。

#include <cstddef>
#include <limits>

namespace ks::cli::behavior_analysis::control {
namespace {

// AMD64方向标志；MOVS/STOS及REP不修改该位。
constexpr std::uint64_t DirectionFlag = std::uint64_t{1} << 10;
// 原TF单步原因；硬件地址断点、调试寄存器访问及任务切换不能代替它。
constexpr std::uint64_t SingleStepCause = std::uint64_t{1} << 14;
// 原DR6可能同时存在多个原因，保守拒绝竞争原因，不检查固定/保留位。
constexpr std::uint64_t CompetingDebugCauses = 0xf | (std::uint64_t{1} << 13) | (std::uint64_t{1} << 15);

// 与现有映像写解码边界一致，只承认48位canonical地址；不推断目标是否启用LA57。
bool CanonicalAddress(std::uint64_t address) noexcept // address为待检查的纯地址值。
{
    return address <= 0x00007fffffffffffULL || address >= 0xffff800000000000ULL;
}

// 检查实际访问字节均位于同一canonical半区，不允许溢出或跨过地址空洞。
bool CanonicalRange(std::uint64_t address, std::uint32_t bytes) noexcept // address为首字节，bytes为原编码宽度。
{
    if (!bytes || !CanonicalAddress(address) ||
        address > (std::numeric_limits<std::uint64_t>::max)() - (bytes - 1)) return false;
    const auto last = address + bytes - 1; // 已检查无溢出的末字节地址。
    return CanonicalAddress(last) && (address >> 47) == (last >> 47);
}

// 隐式64位索引按架构模2^64更新；不对下一次尚未访问的索引提前要求canonical。
std::uint64_t AdvanceIndex(std::uint64_t index, std::uint32_t bytes, bool backwards) noexcept
// index为原索引，bytes为单元素宽度，backwards为原DF。
{
    return backwards ? index - bytes : index + bytes;
}

// 拒绝时不发布任何候选写范围，防止调用者忽略gap后误开放目的页。
NativeImageStringWritePlan RejectedPlan(NativeImageStringWriteGap gap) noexcept // gap为首个明确拒绝原因。
{
    NativeImageStringWritePlan rejected; // 全部范围保持默认零值。
    rejected.gap = gap;
    return rejected;
}

// 验证失败时实际完成字段保持零值；候选plan不能混入实际归档。
NativeImageStringWriteValidation Unknown(NativeImageStringWriteGap gap) noexcept // gap为不能确认完成的原因。
{
    NativeImageStringWriteValidation unknown; // 默认known=false，不发布实际写范围。
    unknown.gap = gap;
    return unknown;
}

} // namespace

// 纯解码当前元素和恰好推进一次的预期值，不读取内存、不消费RCX对应的其它元素。
NativeImageStringWritePlan PlanNativeImageStringWrite(
    const NativeInstructionFetch& fetch, // 原owner冻结的可用字节及真实取指地址。
    const NativeImageStringWriteRegisters& pre) noexcept // 原生AMD64完整pre寄存器。
{
    if (!fetch.length || fetch.length > fetch.bytes.size())
        return RejectedPlan(NativeImageStringWriteGap::IncompleteFetch);
    if (fetch.address != pre.rip)
        return RejectedPlan(NativeImageStringWriteGap::InstructionAddressMismatch);

    std::size_t cursor = 0; // 仅在冻结的15字节架构上限内前进。
    bool operand16 = false; // 唯一66；REX.W对宽操作数优先于它。
    bool repeat = false; // 唯一F3；F2不是本模块支持的REP。
    bool rexSeen = false; // REX必须紧邻opcode，不接受重复或被后续legacy前缀覆盖。
    bool rexWide = false; // 仅W影响隐式元素宽度，R/X/B对这四个opcode无操作数作用。
    for (; cursor < fetch.length; ++cursor) {
        const auto prefix = fetch.bytes[cursor]; // 当前冻结字节，仅可能作为一个受支持前缀消费。
        if (prefix == 0x66) {
            if (operand16 || rexSeen) return RejectedPlan(NativeImageStringWriteGap::UnsupportedPrefix);
            operand16 = true;
        } else if (prefix == 0xf3) {
            if (repeat || rexSeen) return RejectedPlan(NativeImageStringWriteGap::UnsupportedPrefix);
            repeat = true;
        } else if (prefix >= 0x40 && prefix <= 0x4f) {
            if (rexSeen) return RejectedPlan(NativeImageStringWriteGap::UnsupportedPrefix);
            rexSeen = true;
            rexWide = (prefix & 8) != 0;
        } else if (prefix == 0xf0 || prefix == 0xf2 || prefix == 0x67 || prefix == 0x26 ||
            prefix == 0x2e || prefix == 0x36 || prefix == 0x3e || prefix == 0x64 || prefix == 0x65) {
            return RejectedPlan(NativeImageStringWriteGap::UnsupportedPrefix);
        } else {
            break;
        }
    }
    if (cursor == fetch.length) return RejectedPlan(NativeImageStringWriteGap::IncompleteFetch);
    const auto opcode = fetch.bytes[cursor]; // 唯一隐式字符串opcode；后续字节不属于本指令。
    if (opcode != 0xa4 && opcode != 0xa5 && opcode != 0xaa && opcode != 0xab)
        return RejectedPlan(NativeImageStringWriteGap::UnsupportedOpcode);

    NativeImageStringWritePlan plan; // 先完成全部检查，成功返回时才发布单元素范围。
    plan.kind = opcode == 0xa4 || opcode == 0xa5 ? NativeImageStringWriteKind::Movs : NativeImageStringWriteKind::Stos;
    plan.repeat = repeat;
    plan.backwards = (pre.rflags & DirectionFlag) != 0;
    plan.zeroIterations = repeat && pre.rcx == 0;
    plan.instructionBytes = static_cast<std::uint32_t>(cursor + 1);
    // A4/AA固定字节宽度；A5/AB默认dword，66选word，REX.W优先选qword。
    plan.elementBytes = opcode == 0xa4 || opcode == 0xaa ? 1u : rexWide ? 8u : operand16 ? 2u : 4u;
    if (!CanonicalRange(pre.rip, plan.instructionBytes) ||
        pre.rip > (std::numeric_limits<std::uint64_t>::max)() - plan.instructionBytes ||
        !CanonicalAddress(pre.rip + plan.instructionBytes))
        return RejectedPlan(NativeImageStringWriteGap::UnsupportedAddress);
    plan.expectedPost = pre;
    plan.expectedPost.rip = pre.rip + plan.instructionBytes;
    if (!plan.zeroIterations) {
        if (!CanonicalRange(pre.rdi, plan.elementBytes) ||
            (plan.kind == NativeImageStringWriteKind::Movs && !CanonicalRange(pre.rsi, plan.elementBytes)))
            return RejectedPlan(NativeImageStringWriteGap::UnsupportedAddress);
        plan.writeAddress = pre.rdi;
        plan.writeBytes = plan.elementBytes;
        plan.expectedPost.rdi = AdvanceIndex(pre.rdi, plan.elementBytes, plan.backwards);
        if (plan.kind == NativeImageStringWriteKind::Movs) {
            plan.sourceAddress = pre.rsi;
            plan.sourceBytes = plan.elementBytes;
            plan.expectedPost.rsi = AdvanceIndex(pre.rsi, plan.elementBytes, plan.backwards);
        }
        if (repeat) {
            plan.expectedPost.rcx = pre.rcx - 1; // 只有非零REP在成功元素之后递减一次。
            plan.repeatPending = plan.expectedPost.rcx != 0;
            if (plan.repeatPending) plan.expectedPost.rip = pre.rip; // 中间迭代仍指向含全部前缀的原指令。
        }
    }
    plan.gap = NativeImageStringWriteGap::None;
    return plan;
}

// 官方依据：Intel SDM Vol.3B 253669-029US §18.3.1.1/.2/.4（印刷页18-11..18-13）。
// https://www.intel.com/content/dam/support/us/en/documents/processors/pentium4/sb/253669.pdf
// 文档区分中间/末次REP迭代的trap现场，记录旧P6 REP数据断点可延后，并明确外部中断可停止单步。
// AMD APM Vol.2 24593 Rev.3.11 Table 13-2（印刷页399）对Single Step的脚注同样仅声明：
// “Repeated operations (REP prefix) can breakpoint between iterations.”，并非保证每次只完成一轮。
// 原厂文档镜像：https://bluewaters.ncsa.illinois.edu/liferay-content/document-library/amd_2_24593.pdf
// 因而不把普通TF或数据断点解释成必定一个元素：必须有真实原TF/未中断窗口证明及完整post一致性。
// 此处只验证一次观测，不保证开页后实际执行上限；页保护、源/目的字节与原强线程身份仍属原事务。
NativeImageStringWriteValidation ValidateNativeImageStringWrite(
    const NativeInstructionFetch& fetch, // 同一次原pre捕获的取指跨度。
    const NativeImageStringWriteRegisters& pre, // 同一次原指令的完整寄存器。
    const NativeImageStringWritePost& post) noexcept // 原owner采集并认证的TF停止结果。
{
    const auto plan = PlanNativeImageStringWrite(fetch, pre); // 重新解码，拒绝外部伪造范围或预期值。
    if (plan.gap != NativeImageStringWriteGap::None) return Unknown(plan.gap);
    if (!post.registersComplete) return Unknown(NativeImageStringWriteGap::IncompletePost);
    if (!post.originalTfPostVerified || !post.uninterruptedWindowVerified ||
        !(post.observedDr6 & SingleStepCause) || (post.observedDr6 & CompetingDebugCauses))
        return Unknown(NativeImageStringWriteGap::CompletionUnproven);
    const auto& expected = plan.expectedPost; // 恰好一个元素或明确零迭代的唯一允许post。
    const auto& actual = post.registers; // 原post，不能用预期寄存器替代。
    if (actual.rip != expected.rip || actual.rdi != expected.rdi || actual.rsi != expected.rsi ||
        actual.rcx != expected.rcx || ((actual.rflags ^ expected.rflags) & DirectionFlag))
        return Unknown(NativeImageStringWriteGap::RegisterMismatch);

    NativeImageStringWriteValidation result; // 只在所有证明和纯值检查通过后发布实际单元素范围。
    result.known = true;
    result.gap = NativeImageStringWriteGap::None;
    result.completedElements = plan.zeroIterations ? 0u : 1u;
    result.writeAddress = plan.writeAddress;
    result.writeBytes = plan.writeBytes;
    result.nextRip = actual.rip;
    result.repeatPending = plan.repeatPending;
    return result;
}

} // namespace ks::cli::behavior_analysis::control
