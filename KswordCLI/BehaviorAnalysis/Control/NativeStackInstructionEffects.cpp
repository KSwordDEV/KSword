#include "NativeStackInstructionEffects.h"
#include "NativeStackMemoryExchangeEffects.h"
#include "NativeStackSse2Effects.h"

#include <algorithm>

namespace ks::cli::behavior_analysis::control {
namespace {
using Op = NativeStackEffectOperation;
using Kind = NativeStackEffectOperandKind;
using Operand = NativeStackEffectOperand;
using Phase = NativeStackEffectAddressPhase;
using Stage = NativeStackEffectStage;
static_assert(static_cast<unsigned>(Op::Not) == 19); // 旧归档枚举不能重排。
static_assert(static_cast<unsigned>(Op::Adc) == 20 && static_cast<unsigned>(Op::Sbb) == 21);
static_assert(static_cast<unsigned>(Op::Xchg) == 22);
static_assert(static_cast<unsigned>(Op::Jcc) == 23 && static_cast<unsigned>(Op::Setcc) == 25);
static_assert(static_cast<unsigned>(Op::Jmp) == 26);
static_assert(static_cast<unsigned>(Op::Bswap) == 27); // 只追加，旧归档操作编号不变。
static_assert(static_cast<unsigned>(Op::MovzxByte) == 28 && static_cast<unsigned>(Op::Movsxd) == 32);
static_assert(static_cast<unsigned>(Op::Imul) == 33);
static_assert(static_cast<unsigned>(Op::SignHigh) == 34);
static_assert(static_cast<unsigned>(Op::Sar) == 37);
static_assert(static_cast<unsigned>(Op::Jcxz) == 41);
static_assert(static_cast<unsigned>(Op::Cld) == 42 && static_cast<unsigned>(Op::Std) == 43);
static_assert(static_cast<unsigned>(Op::MovdquLoadOrCopy) == 44 && static_cast<unsigned>(Op::MovdqaLoadOrCopy) == 45);
static_assert(static_cast<unsigned>(Op::Rol) == 46 && static_cast<unsigned>(Op::Rcr) == 49);
constexpr std::uint64_t UserEnd = 0x0000800000000000ULL;
constexpr std::uint32_t CF = 1;
constexpr std::uint32_t PF = 4;
constexpr std::uint32_t AF = 16;
constexpr std::uint32_t ZF = 64;
constexpr std::uint32_t SF = 128;
constexpr std::uint32_t OF = 2048;
constexpr std::uint32_t DF = 0x400;
constexpr std::uint32_t StatusFlags = CF | PF | AF | ZF | SF | OF;
// 只消费本条原 pre 的架构标志；不由 post 的分支结果倒推条件。
bool Condition(unsigned code, std::uint32_t flags) noexcept
{
    const bool carry = (flags & CF) != 0;
    const bool zero = (flags & ZF) != 0;
    const bool sign = (flags & SF) != 0;
    const bool overflow = (flags & OF) != 0;
    const bool parity = (flags & PF) != 0;
    switch (code) {
    case 0: return overflow;
    case 1: return !overflow;
    case 2: return carry;
    case 3: return !carry;
    case 4: return zero;
    case 5: return !zero;
    case 6: return carry || zero;
    case 7: return !carry && !zero;
    case 8: return sign;
    case 9: return !sign;
    case 10: return parity;
    case 11: return !parity;
    case 12: return sign != overflow;
    case 13: return sign == overflow;
    case 14: return zero || sign != overflow;
    case 15: return !zero && sign == overflow;
    default: return false; // 调用前另行检查原条件码范围；缺值不能取得肯定效果。
    }
}
// 默认保持这些 flags；CLD/STD 单独将 DF 转为已定义位。TF/RF 不在此声明。
// DF 的变化也必须参与核验，不能仅比较常见算术位。
constexpr std::uint32_t UnaffectedFlags = 0x200 | 0x400 | 0x3000 | 0x4000 |
    0x20000 | 0x40000 | 0x80000 | 0x100000 | 0x200000;

// 输入半开访问范围，返回其是否完整落在可表达的用户地址空间。
bool Range(std::uint64_t at, std::size_t bytes) noexcept
{
    return at && at < UserEnd && bytes && bytes <= UserEnd - at;
}
// 输入已解码的 1/2/4/8 字节宽度，输出低位掩码。
std::uint64_t Mask(unsigned bytes) noexcept
{
    return bytes == 8 ? UINT64_MAX : (std::uint64_t{1} << (bytes * 8)) - 1;
}
// 按编码源宽度把立即数/位移符号扩展到 64 位无符号表示。
std::uint64_t SignExtend(std::uint64_t value, unsigned bytes) noexcept
{
    const auto sign = std::uint64_t{1} << (bytes * 8 - 1);
    return value & sign ? value | ~Mask(bytes) : value;
}
// 扩展加载的源宽度由操作编号确定，计划 operandBytes 始终表示目的宽度。
// 分开两种宽度，不能为了 r64 目的而额外读取 byte/word 源旁的未请求字节。
unsigned SourceBytes(Op operation, unsigned destinationBytes) noexcept
{
    switch (operation) {
    case Op::MovzxByte: case Op::MovsxByte: return 1;
    case Op::MovzxWord: case Op::MovsxWord: return 2;
    case Op::Movsxd: return 4;
    default: return destinationBytes;
    }
}
// 以下构造函数把立即数、求值后地址或寄存器编码投影为纯值操作数。
Operand Immediate(std::uint64_t value) noexcept
{
    return {Kind::Immediate, 0, 0, value, Phase::Pre};
}
Operand Memory(std::uint64_t value, Phase phase = Phase::Pre) noexcept
{
    return {Kind::Memory, 0, 0, value, phase};
}
Operand Register(unsigned code, unsigned bytes, bool rex) noexcept
{
    // 只有无 REX 的旧字节编码 4..7 表示 AH/CH/DH/BH。
    if (bytes == 1 && !rex && code >= 4 && code <= 7) {
        return {Kind::Register, code - 4, 8, 0, Phase::Pre};
    }
    return {Kind::Register, code, 0, 0, Phase::Pre};
}

// 只在已冻结的原指令中移动游标；不读取目标，不推定指令已经执行。
class Decoder final {
public:
    explicit Decoder(const NativeStackEffectInput& value) noexcept : input(value)
    {
    }
    const NativeStackEffectInput& input; // 调用期间借用的原输入。
    std::size_t at = 0; // 下一未消费字节的偏移。
    bool operand16 = false;
    bool address32 = false;
    bool hasRex = false;
    unsigned rex = 0; // REX 的 W/R/X/B 低四位。
    // 输入读取宽度；成功输出小端值并前进游标，越界返回 false。
    bool Read(unsigned bytes, std::uint64_t& value) noexcept
    {
        if (at > input.instructionBytes || bytes > input.instructionBytes - at) {
            return false;
        }
        value = 0;
        for (unsigned i = 0; i < bytes; ++i) {
            value |= std::uint64_t{input.instruction[at++]} << (i * 8);
        }
        return true;
    }
    // 消费明确支持的前缀，输出首 opcode；其余前缀由后续分支拒绝。
    bool Prefix(std::uint64_t& opcode) noexcept
    {
        if (!Read(1, opcode)) {
            return false;
        }
        while (opcode == 0x66 || opcode == 0x67) {
            if (opcode == 0x66) {
                if (operand16) {
                    return false;
                }
                operand16 = true;
            } else {
                if (address32) {
                    return false;
                }
                address32 = true;
            }
            if (!Read(1, opcode)) {
                return false;
            }
        }
        if (opcode >= 0x40 && opcode <= 0x4f) {
            hasRex = true;
            rex = static_cast<unsigned>(opcode & 15);
            if (!Read(1, opcode)) {
                return false;
            }
        }
        // 第二个 REX、REX 后旧前缀、LOCK/REP/段前缀不进入支持分支。
        // 不按助记符名称推定没有其它副作用。
        return true;
    }
    // 根据 byte 形式和已解析前缀输出普通整数操作数宽度。
    unsigned Width(bool byte = false) const noexcept
    {
        return byte ? 1u : (rex & 8) ? 8u : operand16 ? 2u : 4u;
    }
    // 输入 ModRM、指令末地址和对应阶段 RSP，输出按地址宽度回绕的 EA。
    bool Address(std::uint64_t modrm, std::uint64_t nextIp, std::uint64_t sp,
        std::uint64_t& address) noexcept
    {
        const auto mod = static_cast<unsigned>(modrm >> 6);
        const auto rm = static_cast<unsigned>(modrm & 7);
        if (mod == 3) {
            return false;
        }
        unsigned displacementBytes = mod == 1 ? 1u : mod == 2 ? 4u : 0u;
        std::uint64_t base = 0;
        std::uint64_t index = 0;
        const auto reg = [&](unsigned code) {
            const auto value = code == 4 ? sp : input.pre.registers.gpr[code];
            return address32 ? value & UINT32_MAX : value;
        };
        if (rm == 4) {
            std::uint64_t sib = 0;
            if (!Read(1, sib)) {
                return false;
            }
            const auto b = static_cast<unsigned>(sib & 7);
            const auto i = static_cast<unsigned>((sib >> 3) & 7);
            if (mod == 0 && b == 5) {
                displacementBytes = 4; // 无基址形式，不受 REX.B 改写。
            } else {
                base = reg(b + ((rex & 1) ? 8u : 0u));
            }
            if (i != 4 || (rex & 2)) {
                index = reg(i + ((rex & 2) ? 8u : 0u)) << (sib >> 6);
            }
        } else if (mod == 0 && rm == 5) {
            base = nextIp; // RIP/EIP 相对；67 将最终 EA 截为 32 位。
            displacementBytes = 4;
        } else {
            base = reg(rm + ((rex & 1) ? 8u : 0u));
        }
        std::uint64_t displacement = 0;
        if (displacementBytes && !Read(displacementBytes, displacement)) {
            return false;
        }
        // 地址运算按地址宽度回绕；实际访存才检查用户地址范围，LEA 仅计算数值。
        address = base + index + (displacementBytes ? SignExtend(displacement, displacementBytes) : 0);
        if (address32) {
            address &= UINT32_MAX;
        }
        return true;
    }
    // 输入 r/m 编码和求址阶段，输出寄存器或内存操作数。
    bool Rm(std::uint64_t modrm, unsigned width, std::uint64_t nextIp,
        std::uint64_t sp, Operand& result, Phase phase = Phase::Pre) noexcept
    {
        if ((modrm >> 6) == 3) {
            result = Register(static_cast<unsigned>(modrm & 7) + ((rex & 1) ? 8u : 0u), width, hasRex);
            return true;
        }
        std::uint64_t address = 0;
        if (!Address(modrm, nextIp, sp, address)) {
            return false;
        }
        result = Memory(address, phase);
        return true;
    }
    // 把 ModRM.reg 及 REX.R 投影为目的/源寄存器。
    Operand Reg(std::uint64_t modrm, unsigned width) const noexcept
    {
        return Register(static_cast<unsigned>((modrm >> 3) & 7) + ((rex & 4) ? 8u : 0u), width, hasRex);
    }
};

// 生成不带半成品效果的失败计划，保留明确 gap。
NativeStackEffectPlan Bad(NativeStackGap gap = NativeStackGap::InstructionUnsupported) noexcept
{
    NativeStackEffectPlan result;
    result.gap = gap;
    return result;
}
// 校验单操作数范围并追加到固定 ISA 容量；成功更新 ranges/count。
bool AddRead(std::array<NativeStackReadRange, 2>& ranges, std::size_t& count,
    std::uint64_t address, unsigned bytes) noexcept
{
    if (!Range(address, bytes) || bytes > 8 || count == ranges.size()) {
        return false;
    }
    ranges[count++] = {address, bytes};
    return true;
}
bool VectorLoadOrCopy(Op operation) noexcept
{
    return operation == Op::MovdquLoadOrCopy || operation == Op::MovdqaLoadOrCopy;
}
// 指令特定的legacy SSE2入口，不把F3推广为其它标量指令可忽略前缀。
// 66/F3二选一、67至多一个、REX最后；只支持W=0，显式未知组合保持Bad。
NativeStackEffectPlan PlanVectorLoadOrCopy(const NativeStackEffectInput& input) noexcept
{
    NativeStackEffectPlan p;
    Decoder d(input);
    std::uint64_t byte = 0;
    bool unaligned = false, aligned = false;
    if (!d.Read(1, byte)) return Bad();
    while (byte == 0x66 || byte == 0xf3 || byte == 0x67) {
        if (byte == 0x67) {
            if (d.address32) return Bad();
            d.address32 = true;
        } else {
            if (unaligned || aligned) return Bad();
            unaligned = byte == 0xf3; aligned = byte == 0x66;
        }
        if (!d.Read(1, byte)) return Bad();
    }
    if (!unaligned && !aligned) return Bad();
    if (byte >= 0x40 && byte <= 0x4f) {
        d.hasRex = true; d.rex = static_cast<unsigned>(byte & 15);
        // W is ignored by these legacy SSE2 encodings. Old revisions retain their restriction.
        if (((d.rex & 8) && input.decoderRevision < NativeStackEffectDecoderSse2Context) || !d.Read(1, byte)) return Bad();
    }
    if (byte != 0x0f || !d.Read(1, byte) || (byte != 0x6f && byte != 0x7f)) return Bad();
    const bool reverse = byte == 0x7f;
    std::uint64_t modrm = 0;
    if (!d.Read(1, modrm)) return Bad();
    const auto xmm = [](unsigned index) { return Operand{Kind::XmmRegister, index, 0, 0, Phase::Pre}; };
    auto reg = xmm(static_cast<unsigned>((modrm >> 3) & 7) + ((d.rex & 4) ? 8u : 0u));
    if ((modrm >> 6) == 3) {
        if (d.address32 && input.decoderRevision < NativeStackEffectDecoderSse2Context) return Bad();
        const auto rm = xmm(static_cast<unsigned>(modrm & 7) + ((d.rex & 1) ? 8u : 0u));
        p.destination = reverse ? rm : reg;
        p.source = reverse ? reg : rm;
    } else {
        if (reverse && input.decoderRevision < NativeStackEffectDecoderSse2Context) return Bad();
        if (!Range(input.pre.registers.ip, input.instructionBytes)) return Bad(NativeStackGap::ArithmeticOverflow);
        std::uint64_t address = 0;
        if (!d.Address(modrm, input.pre.registers.ip + input.instructionBytes, input.pre.registers.gpr[4], address)) return Bad();
        if (!Range(address, 16)) return Bad(NativeStackGap::ArithmeticOverflow);
        if (aligned && (address & 15)) return Bad(); // MOVDQA的16字节对齐是指令语义，不由完成声明替代。
        p.destination = reverse ? Memory(address) : reg;
        p.source = reverse ? reg : Memory(address);
        if (!AddRead(p.preReads, p.preReadCount, address, 8) ||
            !AddRead(p.preReads, p.preReadCount, address + 8, 8)) return Bad(NativeStackGap::ArithmeticOverflow);
        if (reverse && (!AddRead(p.postReads, p.postReadCount, address, 8) ||
            !AddRead(p.postReads, p.postReadCount, address + 8, 8))) return Bad(NativeStackGap::ArithmeticOverflow);
    }
    if (d.at != input.instructionBytes) return Bad();
    p.operation = unaligned ? Op::MovdquLoadOrCopy : Op::MovdqaLoadOrCopy;
    if (p.destination.kind == Kind::Memory) p.operation = unaligned ? Op::MovdquStore : Op::MovdqaStore;
    p.instructionBytes = input.instructionBytes; p.operandBytes = 16;
    p.addressBits = d.address32 ? 32 : 64;
    p.nextIp = input.pre.registers.ip + input.instructionBytes;
    p.gap = NativeStackGap::None;
    return p;
}
// 输入单事件快照，核对窗口完整性、身份及交叠字节一致性。
bool Windows(const NativeStackEffectSnapshot& snapshot) noexcept
{
    if (!snapshot.event.serial || snapshot.event.backendInstanceId.empty() || snapshot.memoryCount > snapshot.memory.size()) {
        return false;
    }
    for (std::size_t i = 0; i < snapshot.memoryCount; ++i) {
        const auto& a = snapshot.memory[i];
        if (!a.complete || a.event != snapshot.event || a.count > a.bytes.size() || !Range(a.address, a.count)) {
            return false;
        }
        for (std::size_t j = 0; j < i; ++j) {
            const auto& b = snapshot.memory[j];
            const auto first = (std::max)(a.address, b.address);
            const auto end = (std::min)(a.address + a.count, b.address + b.count);
            for (auto p = first; p < end; ++p) {
                if (a.bytes[static_cast<std::size_t>(p - a.address)] != b.bytes[static_cast<std::size_t>(p - b.address)]) {
                    return false;
                }
            }
        }
    }
    return true;
}
// 从已核对快照拼出指定范围，写入 output；缺任一字节即失败，不访问目标。
bool Read(const NativeStackEffectSnapshot& snapshot, std::uint64_t address, unsigned bytes,
    std::array<std::uint8_t, 8>& output) noexcept
{
    if (!Range(address, bytes) || bytes > output.size()) {
        return false;
    }
    for (unsigned i = 0; i < bytes; ++i) {
        bool found = false;
        for (std::size_t j = 0; j < snapshot.memoryCount; ++j) {
            const auto& m = snapshot.memory[j];
            if (address + i >= m.address && address + i - m.address < m.count) {
                output[i] = m.bytes[static_cast<std::size_t>(address + i - m.address)];
                found = true;
                break;
            }
        }
        if (!found) {
            return false;
        }
    }
    return true;
}
// 将完整操作数的小端字节转换为无符号数值。
std::uint64_t Number(const std::array<std::uint8_t, 8>& bytes, unsigned count) noexcept
{
    std::uint64_t value = 0;
    for (unsigned i = 0; i < count; ++i) {
        value |= std::uint64_t{bytes[i]} << (i * 8);
    }
    return value;
}
// 按 operand 类型从原 pre 取值，成功输出按 width 截取的数值。
bool Value(const Operand& operand, unsigned width, const NativeStackEffectSnapshot& pre, std::uint64_t& value) noexcept
{
    if (operand.kind == Kind::Immediate) {
        value = operand.value & Mask(width);
    } else if (operand.kind == Kind::Register) {
        value = (pre.registers.gpr[operand.registerIndex] >> operand.registerShift) & Mask(width);
    } else if (operand.kind == Kind::Memory) {
        std::array<std::uint8_t, 8> bytes{};
        if (!Read(pre, operand.value, width, bytes)) {
            return false;
        }
        value = Number(bytes, width);
    } else {
        return false;
    }
    return true;
}
// 更新 out 的预期目的 GPR 和写掩码：32 位写清高位，8/16 位合并原高位。
void SetRegister(NativeStackEffectResolution& out, const Operand& destination, unsigned width, std::uint64_t value) noexcept
{
    auto& reg = out.expectedRegisters.gpr[destination.registerIndex];
    value &= Mask(width);
    if (width == 8 || width == 4) {
        reg = value;
    } else {
        const auto mask = Mask(width) << destination.registerShift;
        reg = (reg & ~mask) | (value << destination.registerShift);
    }
    out.gprWriteMask |= std::uint32_t{1} << destination.registerIndex;
}
// 输入地址/宽度/写值，从 pre 取完整前像并输出 write；这不是实际写入凭据。
bool Write(NativeStackEffectResolution& out, const NativeStackEffectSnapshot& pre,
    std::uint64_t address, unsigned width, std::uint64_t value) noexcept
{
    NativeStackEffectWrite write;
    write.address = address;
    write.bytes = width;
    if (!Read(pre, address, width, write.before)) {
        return false;
    }
    for (unsigned i = 0; i < width; ++i) {
        write.expected[i] = static_cast<std::uint8_t>(value >> (i * 8));
    }
    out.write = write;
    return true;
}
// 按 ISA 顺序追加 RSP 阶段，并同步 out 的最终预期寄存器。
void Sp(NativeStackEffectResolution& out, std::uint64_t value, Stage stage) noexcept
{
    out.spTransitions[out.spTransitionCount++] = {value, stage};
    out.expectedRegisters.gpr[4] = value;
    out.gprWriteMask |= 1u << 4;
}
// 输入已截宽结果，输出 PF/ZF/SF；PF 只取最低字节偶校验。
std::uint32_t Pzs(std::uint64_t value, unsigned width) noexcept
{
    unsigned bits = 0;
    for (unsigned i = 0; i < 8; ++i) {
        bits += static_cast<unsigned>((value >> i) & 1);
    }
    return (!(bits & 1) ? PF : 0) | (!value ? ZF : 0) |
        ((value & (std::uint64_t{1} << (width * 8 - 1))) ? SF : 0);
}
// 输入运算、操作数和截宽结果，更新 out 的定义/保持/未定义掩码及预期 flags。
void ArithmeticFlags(NativeStackEffectResolution& out, Op operation, unsigned width,
    std::uint64_t left, std::uint64_t right, std::uint64_t value) noexcept
{
    const auto sign = std::uint64_t{1} << (width * 8 - 1);
    auto flags = Pzs(value, width);
    out.flagsDefinedMask = StatusFlags;
    out.flagsPreservedMask = UnaffectedFlags;
    if (operation == Op::And || operation == Op::Or || operation == Op::Xor || operation == Op::Test) {
        out.flagsUndefinedMask = AF;
        out.flagsDefinedMask &= ~AF;
    } else {
        const bool subtract = operation == Op::Sub || operation == Op::Sbb || operation == Op::Cmp ||
            operation == Op::Dec || operation == Op::Neg;
        // CF 只取本条指令冻结的 pre EFLAGS。不能先将 right+CF 截宽：
        // right==全1 且 CF==1 时会丢失进/借位；OF/AF 也必须使用原 right。
        const bool carry = (operation == Op::Adc || operation == Op::Sbb) && (out.expectedFlags & CF);
        if (subtract ? (left < right || (carry && left == right)) :
            (value < left || (carry && value == left))) {
            flags |= CF;
        }
        if ((left ^ right ^ value) & AF) {
            flags |= AF;
        }
        if ((subtract ? (left ^ right) & (left ^ value) : ~(left ^ right) & (left ^ value)) & sign) {
            flags |= OF;
        }
        if (operation == Op::Inc || operation == Op::Dec) {
            out.flagsDefinedMask &= ~CF;
            out.flagsPreservedMask |= CF;
        }
    }
    out.expectedFlags = (out.expectedFlags & ~out.flagsDefinedMask) | (flags & out.flagsDefinedMask);
}

// 返回完整访问区间是否同时处于栈界和本次已证明的映射区域。
bool InStack(const NativeStackRegionFacts& stack, std::uint64_t address, std::size_t bytes) noexcept
{
    return Range(address, bytes) && address >= stack.stackLimit && address < stack.stackBase &&
        bytes <= stack.stackBase - address && address >= stack.regionBase &&
        address - stack.regionBase < stack.regionBytes && bytes <= stack.regionBytes - (address - stack.regionBase);
}
// 核对冻结区域的原事件、生命周期声明和实际栈范围；不自行认证声明来源。
bool Region(const NativeStackFrozenFacts& facts) noexcept
{
    const auto& s = facts.stack;
    return s.lifetimeVerified && s.capturedEvent == facts.event && !s.stackInstanceId.empty() &&
        !s.mappingLifetimeId.empty() && !s.regionVersion.empty() && !s.lifetimeSource.empty() && !s.lifetimeRecordId.empty() &&
        s.allocationBase && s.allocationBase <= s.regionBase && s.regionBytes <= SIZE_MAX &&
        Range(s.regionBase, static_cast<std::size_t>(s.regionBytes)) &&
        s.stackLimit && s.stackLimit < s.stackBase && s.stackBase <= UserEnd && s.memoryState == 0x1000 &&
        s.memoryType == 0x20000 && (s.protection == 4 || s.protection == 0x40) && InStack(s, facts.registers.gpr[4], 1);
}
// 比较前后区域身份和属性；相同属性本身不授予生命周期连续资格。
bool SameRegion(const NativeStackRegionFacts& a, const NativeStackRegionFacts& b) noexcept
{
    return a.stackInstanceId == b.stackInstanceId && a.mappingLifetimeId == b.mappingLifetimeId &&
        a.regionVersion == b.regionVersion && a.lifetimeSource == b.lifetimeSource &&
        a.allocationBase == b.allocationBase && a.regionBase == b.regionBase && a.regionBytes == b.regionBytes &&
        a.stackLimit == b.stackLimit && a.stackBase == b.stackBase && a.memoryState == b.memoryState &&
        a.memoryType == b.memoryType && a.protection == b.protection;
}
// 将效果快照逐项绑定原 FrozenFacts 的事件/GPR/内存。
// v2 必须同时绑定原 EFLAGS 和完整性，CPU helper 的单独成功不提供帧资格。
bool Bound(const NativeStackEffectSnapshot& snapshot, const NativeStackFrozenFacts& frozen) noexcept
{
    if (snapshot.xmm != frozen.xmm) return false;
    if (!frozen.nativeAmd64 || !frozen.registersComplete || snapshot.event != frozen.event ||
        snapshot.registers != frozen.registers || !frozen.flagsComplete ||
        snapshot.flags != frozen.flags || snapshot.flagsComplete != frozen.flagsComplete ||
        snapshot.registersComplete != frozen.registersComplete || snapshot.memoryCount != frozen.memoryCount ||
        frozen.memoryCount > frozen.memory.size()) {
        return false;
    }
    for (std::size_t i = 0; i < frozen.memoryCount; ++i) {
        const auto& a = snapshot.memory[i];
        const auto& b = frozen.memory[i];
        if (a.event != b.event || a.address != b.address || a.count != b.count || a.complete != b.complete ||
            a.count > a.bytes.size() || !std::equal(a.bytes.begin(), a.bytes.begin() + a.count, b.bytes.begin())) {
            return false;
        }
    }
    return true;
}
} // namespace

// 输入原 FrozenFacts，复制事件、全部 GPR/flags 及窗口；不填补不完整事实。
NativeStackEffectSnapshot NativeStackEffectSnapshotFromFrozen(const NativeStackFrozenFacts& frozen)
{
    NativeStackEffectSnapshot snapshot;
    snapshot.event = frozen.event;
    snapshot.registers = frozen.registers;
    snapshot.flags = frozen.flags;
    snapshot.registersComplete = frozen.registersComplete;
    snapshot.flagsComplete = frozen.flagsComplete;
    snapshot.memory = frozen.memory;
    snapshot.memoryCount = frozen.memoryCount;
    snapshot.xmm = frozen.xmm;
    return snapshot;
}

// 输入原 pre，输出用于两阶段计划和严格重算的自持有 CPU 输入。
NativeStackEffectInput NativeStackEffectInputFromPre(const NativeStackPreFacts& pre)
{
    NativeStackEffectInput input;
    input.nativeAmd64 = pre.frozen.nativeAmd64;
    input.pre = NativeStackEffectSnapshotFromFrozen(pre.frozen);
    input.instruction = pre.instruction;
    input.instructionBytes = pre.instructionBytes;
    input.decoderRevision = pre.effectDecoderRevision;
    return input;
}

// 阶段一入口：由精确原字节和 pre 寄存器规划范围；不消费内存默认值。
NativeStackEffectPlan PlanNativeStackInstructionEffects(const NativeStackEffectInput& input) noexcept
{
    if (input.decoderRevision != NativeStackEffectDecoderLegacy && input.decoderRevision != NativeStackEffectDecoderCarry &&
        input.decoderRevision != NativeStackEffectDecoderMemoryArithmetic && input.decoderRevision != NativeStackEffectDecoderRegisterExchange &&
        input.decoderRevision != NativeStackEffectDecoderConditional && input.decoderRevision != NativeStackEffectDecoderNearJump &&
        input.decoderRevision != NativeStackEffectDecoderMemoryExchange && input.decoderRevision != NativeStackEffectDecoderByteSwap &&
        input.decoderRevision != NativeStackEffectDecoderMixedByteSwap && input.decoderRevision != NativeStackEffectDecoderExtendedLoads &&
        input.decoderRevision != NativeStackEffectDecoderDirectionFlags && input.decoderRevision != NativeStackEffectDecoderShiftCounts &&
        input.decoderRevision != NativeStackEffectDecoderVectorLoads &&
        input.decoderRevision != NativeStackEffectDecoderImmediateMultiply && input.decoderRevision != NativeStackEffectDecoderRotates &&
        input.decoderRevision != NativeStackEffectDecoderSse2Context) {
        return Bad(); // 未知修订不能借当前 decoder 取得肯定效果。
    }
    if (!input.nativeAmd64 || !input.pre.registersComplete || !Range(input.pre.registers.ip, 1) ||
        !Range(input.pre.registers.gpr[4], 1) || !input.instructionBytes || input.instructionBytes > input.instruction.size()) {
        return Bad(NativeStackGap::IncompleteCapture);
    }
    NativeStackEffectPlan p;
    p.instructionBytes = input.instructionBytes;
    if (input.instructionBytes >= UserEnd - input.pre.registers.ip) {
        return Bad(NativeStackGap::ArithmeticOverflow);
    }
    p.nextIp = input.pre.registers.ip + input.instructionBytes;
    if (input.decoderRevision >= NativeStackEffectDecoderVectorLoads) {
        const auto vector = PlanVectorLoadOrCopy(input);
        // 仅精确已识别的两种操作进入此分支；其它编码继续原decoder的Unknown路径。
        if (vector.gap == NativeStackGap::None) return vector;
    }
    Decoder d(input);
    std::uint64_t opcode = 0;
    std::uint64_t m = 0; // 当前 ModRM 编码。
    std::uint64_t immediate = 0;
    const bool endbr64 = input.decoderRevision >= NativeStackEffectDecoderExtendedLoads &&
        input.instructionBytes == 4 && input.instruction[0] == 0xf3 && input.instruction[1] == 0x0f &&
        input.instruction[2] == 0x1e && input.instruction[3] == 0xfa;
    if (endbr64) {
        // 不把 F3 泛化为可忽略前缀；只接纳完整精确的 ENDBR64 编码。
        opcode = 0x90;
        d.at = 4;
    } else if (!d.Prefix(opcode)) {
        return Bad();
    }
    p.addressBits = d.address32 ? 32 : 64;
    const auto oldSp = input.pre.registers.gpr[4];
    bool addressOperand = false; // 仅实际求址操作数允许使用 67。
    const auto rm = [&](unsigned width, Operand& operand, bool pop = false) {
        if (!d.Rm(m, width, p.nextIp, pop ? oldSp + width : oldSp, operand,
            pop ? Phase::AfterPopIncrement : Phase::Pre)) {
            return false;
        }
        addressOperand = addressOperand || operand.kind == Kind::Memory;
        return true;
    };
    if (opcode >= 0x50 && opcode <= 0x5f) {
        p.operandBytes = d.operand16 ? 2u : 8u;
        p.operation = opcode < 0x58 ? Op::Push : Op::Pop;
        const auto reg = Register(static_cast<unsigned>(opcode & 7) + ((d.rex & 1) ? 8u : 0u), p.operandBytes, d.hasRex);
        if (p.operation == Op::Push) {
            p.source = reg;
        } else {
            p.destination = reg;
        }
    } else if (opcode == 0x68 || opcode == 0x6a) {
        p.operation = Op::Push;
        p.operandBytes = d.operand16 ? 2u : 8u;
        const unsigned encoded = opcode == 0x6a ? 1u : d.operand16 ? 2u : 4u;
        if (!d.Read(encoded, immediate)) {
            return Bad();
        }
        p.source = Immediate(SignExtend(immediate, encoded) & Mask(p.operandBytes));
    } else if (opcode == 0x8f) {
        p.operation = Op::Pop;
        p.operandBytes = d.operand16 ? 2u : 8u;
        if (!d.Read(1, m) || ((m >> 3) & 7) != 0 || !rm(p.operandBytes, p.destination, true)) {
            return Bad();
        }
    } else if (opcode == 0xc9 && !d.operand16 && !d.hasRex) {
        p.operation = Op::Leave;
        p.operandBytes = 8;
        p.source = Memory(input.pre.registers.gpr[5]);
        p.destination = Register(5, 8, false);
    } else if (opcode == 0xe8 && !d.operand16 && !d.hasRex) {
        p.operation = Op::Call;
        p.operandBytes = 8;
        if (!d.Read(4, immediate)) {
            return Bad();
        }
        p.source = Immediate(p.nextIp + SignExtend(immediate, 4));
    } else if ((opcode == 0xc3 || opcode == 0xc2) && !d.operand16 && !d.hasRex) {
        p.operation = Op::Ret;
        p.operandBytes = 8;
        if (opcode == 0xc2 && !d.Read(2, immediate)) {
            return Bad();
        }
        p.stackIncrement = 8 + immediate;
    } else if (opcode == 0x90 && !d.operand16 && !d.hasRex) {
        p.operation = Op::Nop;
    } else if (input.decoderRevision >= NativeStackEffectDecoderDirectionFlags && (opcode == 0xfc || opcode == 0xfd) &&
        !d.operand16 && !d.address32 && !d.hasRex) {
        p.operation = opcode == 0xfc ? Op::Cld : Op::Std;
    } else if (input.decoderRevision >= NativeStackEffectDecoderExtendedLoads && opcode == 0x98) {
        p.operandBytes = d.Width();
        p.operation = p.operandBytes == 8 ? Op::Movsxd : p.operandBytes == 4 ? Op::MovsxWord : Op::MovsxByte;
        p.source = Register(0, SourceBytes(p.operation, p.operandBytes), d.hasRex);
        p.destination = Register(0, p.operandBytes, d.hasRex);
    } else if (input.decoderRevision >= NativeStackEffectDecoderExtendedLoads && opcode == 0x99) {
        p.operandBytes = d.Width();
        p.operation = Op::SignHigh;
        p.source = Register(0, p.operandBytes, d.hasRex);
        p.destination = Register(2, p.operandBytes, d.hasRex);
    } else if (input.decoderRevision >= NativeStackEffectDecoderRegisterExchange && opcode >= 0x90 && opcode <= 0x97) {
        const auto reg = static_cast<unsigned>(opcode & 7) + ((d.rex & 1) ? 8u : 0u);
        if (!reg) {
            // Intel SDM XCHG：90 的同累加器别名是真正 NOP，带 66/REX.W
            // 也不能误清 RAX 高位；REX.B 选到 R8 时则仍是真正交换。
            p.operation = Op::Nop;
        } else {
            p.operation = Op::Xchg;
            p.operandBytes = d.Width();
            p.destination = Register(0, p.operandBytes, d.hasRex);
            p.source = Register(reg, p.operandBytes, d.hasRex);
        }
    } else if (input.decoderRevision >= NativeStackEffectDecoderRegisterExchange && (opcode == 0x86 || opcode == 0x87)) {
        if (!d.Read(1, m) || ((m >> 6) != 3 && input.decoderRevision < NativeStackEffectDecoderMemoryExchange)) {
            return Bad(); // 旧修订内存 XCHG 保持 Unsupported；不重解释旧档。
        }
        p.operation = Op::Xchg;
        p.operandBytes = d.Width(opcode == 0x86);
        if (!rm(p.operandBytes, p.destination)) {
            return Bad();
        }
        p.source = d.Reg(m, p.operandBytes);
    } else if (input.decoderRevision >= NativeStackEffectDecoderExtendedLoads && opcode >= 0xe0 && opcode <= 0xe3 &&
        !d.operand16 && !d.hasRex) {
        if (!d.Read(1, immediate)) return Bad();
        p.operation = opcode == 0xe0 ? Op::Loopne : opcode == 0xe1 ? Op::Loope : opcode == 0xe2 ? Op::Loop : Op::Jcxz;
        p.operandBytes = 8; // 分支目标使用完整RIP；计数器宽度另取addressBits。
        p.source = Immediate(p.nextIp + SignExtend(immediate, 1));
        addressOperand = true; // 67在这些指令上选择ECX计数器，不是无用途前缀。
    } else if (input.decoderRevision >= NativeStackEffectDecoderNearJump && (opcode == 0xeb || opcode == 0xe9) &&
        !d.operand16 && !d.hasRex) {
        const auto encoded = opcode == 0xeb ? 1u : 4u;
        if (!d.Read(encoded, immediate)) {
            return Bad();
        }
        p.operation = Op::Jmp;
        p.operandBytes = 8;
        p.source = Immediate(p.nextIp + SignExtend(immediate, encoded));
    } else if (input.decoderRevision >= NativeStackEffectDecoderConditional && opcode >= 0x70 && opcode <= 0x7f &&
        !d.operand16 && !d.hasRex) {
        if (!d.Read(1, immediate)) {
            return Bad();
        }
        p.operation = Op::Jcc;
        p.conditionCode = static_cast<unsigned>(opcode & 15);
        p.operandBytes = 8; // 位移符号扩展后在完整 RIP 上运算，不按 rel8 截断目标。
        p.source = Immediate(p.nextIp + SignExtend(immediate, 1));
    } else if (input.decoderRevision >= NativeStackEffectDecoderConditional && opcode == 0x0f) {
        if (!d.Read(1, opcode)) {
            return Bad();
        }
        if (opcode >= 0x80 && opcode <= 0x8f && !d.operand16 && !d.hasRex) {
            if (!d.Read(4, immediate)) {
                return Bad();
            }
            p.operation = Op::Jcc;
            p.operandBytes = 8;
            p.source = Immediate(p.nextIp + SignExtend(immediate, 4));
        } else if (opcode >= 0x40 && opcode <= 0x4f) {
            p.operation = Op::Cmovcc;
            p.operandBytes = d.Width();
            if (!d.Read(1, m) || !rm(p.operandBytes, p.source)) {
                return Bad();
            }
            p.destination = d.Reg(m, p.operandBytes);
        } else if (opcode >= 0x90 && opcode <= 0x9f) {
            p.operation = Op::Setcc;
            p.operandBytes = 1;
            // SETcc 忽略 ModRM.reg（含 REX.R），不能沿用 /0 组限制。
            if (!d.Read(1, m) || !rm(1, p.destination)) {
                return Bad();
            }
        } else if (input.decoderRevision >= NativeStackEffectDecoderExtendedLoads &&
            (opcode == 0xb6 || opcode == 0xb7 || opcode == 0xbe || opcode == 0xbf)) {
            p.operation = opcode == 0xb6 ? Op::MovzxByte : opcode == 0xb7 ? Op::MovzxWord :
                opcode == 0xbe ? Op::MovsxByte : Op::MovsxWord;
            p.operandBytes = d.Width();
            const auto sourceBytes = SourceBytes(p.operation, p.operandBytes);
            if (p.operandBytes <= sourceBytes || !d.Read(1, m) || !rm(sourceBytes, p.source)) return Bad();
            p.destination = d.Reg(m, p.operandBytes);
        } else if (input.decoderRevision >= NativeStackEffectDecoderExtendedLoads && opcode == 0xaf) {
            p.operation = Op::Imul;
            p.operandBytes = d.Width();
            if (!d.Read(1, m) || !rm(p.operandBytes, p.source)) return Bad();
            p.destination = d.Reg(m, p.operandBytes);
        } else if (input.decoderRevision >= NativeStackEffectDecoderExtendedLoads && opcode == 0x1f) {
            Operand ignored;
            if (!d.Read(1, m) || ((m >> 3) & 7) != 0 || !rm(d.Width(), ignored)) return Bad();
            // NOP 的 ModRM/SIB/位移必须完整解码，但绝不规划虚构的内存读。
            p.operation = Op::Nop;
        } else if (input.decoderRevision >= NativeStackEffectDecoderByteSwap && opcode >= 0xc8 && opcode <= 0xcf &&
            (!d.operand16 || (input.decoderRevision >= NativeStackEffectDecoderMixedByteSwap && (d.rex & 8)))) {
            // BSWAP 使用 opcode 低三位和 REX.B 选 GPR；REX.W 选择 64 位。
            // Intel SDM BSWAP/2.2.1.2 与 AMD APM3 BSWAP/1.4.4：REX.W 选 r64，
            // 此普通整数指令的 66 被忽略。仅修订9开放；W=0 的16位结果仍未定义。
            // 不把本规则用于默认64位的 PUSH/POP/分支；无 ModRM 或内存形式。
            p.operation = Op::Bswap;
            p.operandBytes = d.Width();
            p.destination = Register(static_cast<unsigned>(opcode & 7) + ((d.rex & 1) ? 8u : 0u),
                p.operandBytes, d.hasRex);
        } else {
            return Bad();
        }
        if (p.operation == Op::Jcc || p.operation == Op::Cmovcc || p.operation == Op::Setcc) {
            p.conditionCode = static_cast<unsigned>(opcode & 15);
        }
    } else if (input.decoderRevision >= NativeStackEffectDecoderImmediateMultiply && (opcode == 0x69 || opcode == 0x6b)) {
        // 普通有符号缩放：目的=原r/m源*编码立即数，目的旧值不是乘数。
        // 只用原GPR/flags/完整源内存；默认32、66选16、REX.W选64。
        // 66+REX.W混合仍保守Unknown，不由其它指令的混合规则放开。
        if (d.operand16 && (d.rex & 8)) return Bad();
        p.operation = Op::Imul;
        p.operandBytes = d.Width();
        if (!d.Read(1, m) || !rm(p.operandBytes, p.source)) return Bad();
        p.destination = d.Reg(m, p.operandBytes);
        const auto encoded = opcode == 0x6b ? 1u : (std::min)(p.operandBytes, 4u);
        if (!d.Read(encoded, immediate)) return Bad();
        p.immediateMultiplier = SignExtend(immediate, encoded) & Mask(p.operandBytes);
    } else if (input.decoderRevision >= NativeStackEffectDecoderExtendedLoads && opcode == 0x63 && (d.rex & 8)) {
        p.operation = Op::Movsxd;
        p.operandBytes = 8;
        if (!d.Read(1, m) || !rm(4, p.source)) return Bad();
        p.destination = d.Reg(m, 8);
    } else if (opcode >= 0xb0 && opcode <= 0xbf) {
        p.operation = Op::Mov;
        p.operandBytes = d.Width(opcode < 0xb8);
        p.destination = Register(static_cast<unsigned>(opcode & 7) + ((d.rex & 1) ? 8u : 0u), p.operandBytes, d.hasRex);
        if (!d.Read(p.operandBytes, immediate)) {
            return Bad();
        }
        p.source = Immediate(immediate);
    } else if (opcode >= 0x88 && opcode <= 0x8b) {
        p.operation = Op::Mov;
        p.operandBytes = d.Width(!(opcode & 1));
        if (!d.Read(1, m)) {
            return Bad();
        }
        Operand operand;
        if (!rm(p.operandBytes, operand)) {
            return Bad();
        }
        p.destination = (opcode & 2) ? d.Reg(m, p.operandBytes) : operand;
        p.source = (opcode & 2) ? operand : d.Reg(m, p.operandBytes);
    } else if (opcode == 0xc6 || opcode == 0xc7) {
        p.operation = Op::Mov;
        p.operandBytes = d.Width(opcode == 0xc6);
        if (!d.Read(1, m) || ((m >> 3) & 7) || !rm(p.operandBytes, p.destination)) {
            return Bad();
        }
        const auto encoded = (std::min)(p.operandBytes, 4u);
        if (!d.Read(encoded, immediate)) {
            return Bad();
        }
        p.source = Immediate(p.operandBytes == 8 ? SignExtend(immediate, 4) : immediate);
    } else if (opcode >= 0xa0 && opcode <= 0xa3) {
        p.operation = Op::Mov;
        p.operandBytes = d.Width(!(opcode & 1));
        addressOperand = true;
        if (!d.Read(d.address32 ? 4u : 8u, immediate)) {
            return Bad();
        }
        p.destination = (opcode & 2) ? Memory(immediate) : Register(0, p.operandBytes, d.hasRex);
        p.source = (opcode & 2) ? Register(0, p.operandBytes, d.hasRex) : Memory(immediate);
    } else if (opcode == 0x8d) {
        p.operation = Op::Lea;
        p.operandBytes = d.Width();
        if (!d.Read(1, m) || (m >> 6) == 3 || !rm(p.operandBytes, p.source)) {
            return Bad();
        }
        p.destination = d.Reg(m, p.operandBytes);
        p.source.kind = Kind::Immediate; // 仅 EA 数值，不读内存；保留求址标记。
    } else if (opcode == 0xfe || opcode == 0xff || opcode == 0xf6 || opcode == 0xf7) {
        if (!d.Read(1, m)) {
            return Bad();
        }
        const auto group = static_cast<unsigned>((m >> 3) & 7);
        p.operandBytes = d.Width(opcode == 0xfe || opcode == 0xf6);
        const bool nearJump = input.decoderRevision >= NativeStackEffectDecoderNearJump && group == 4;
        if (opcode == 0xff && (group == 2 || group == 6 || nearJump)) {
            if (group != 6 && d.operand16) {
                return Bad();
            }
            p.operation = nearJump ? Op::Jmp : group == 2 ? Op::Call : Op::Push;
            p.operandBytes = group == 6 && d.operand16 ? 2u : 8u;
            if (!rm(p.operandBytes, p.source)) {
                return Bad();
            }
        } else {
            if ((m >> 6) != 3 && input.decoderRevision < NativeStackEffectDecoderMemoryArithmetic) {
                return Bad(); // Legacy/Carry 保留原内存算术 Unsupported。
            }
            if (opcode == 0xfe || opcode == 0xff) {
                if (group > 1) {
                    return Bad();
                }
                p.operation = group ? Op::Dec : Op::Inc;
            } else if (group == 2 || group == 3) {
                p.operation = group == 2 ? Op::Not : Op::Neg;
            } else if (!group) {
                p.operation = Op::Test;
            } else {
                return Bad();
            }
            if (!rm(p.operandBytes, p.destination)) {
                return Bad();
            }
            if (p.operation == Op::Test) {
                if (!d.Read((std::min)(p.operandBytes, 4u), immediate)) {
                    return Bad();
                }
                p.source = Immediate(p.operandBytes == 8 ? SignExtend(immediate, 4) : immediate);
            }
        }
    } else if (input.decoderRevision >= NativeStackEffectDecoderExtendedLoads &&
        (opcode == 0xc0 || opcode == 0xc1 || (opcode >= 0xd0 && opcode <= 0xd3))) {
        if (!d.Read(1, m)) return Bad();
        const auto group = static_cast<unsigned>((m >> 3) & 7);
        const bool rotate = input.decoderRevision >= NativeStackEffectDecoderRotates && group <= 3;
        if (!rotate && group != 4 && group != 5 && group != 7) return Bad();
        if (rotate) {
            // 不把其它指令的混合前缀结论带入本族；普通16/32/64和byte均支持。
            if (d.operand16 && (d.rex & 8)) return Bad();
            constexpr Op rotations[] = {Op::Rol, Op::Ror, Op::Rcl, Op::Rcr};
            p.operation = rotations[group];
        } else p.operation = group == 4 ? Op::Shl : group == 5 ? Op::Shr : Op::Sar;
        p.operandBytes = d.Width(!(opcode & 1));
        if (!rm(p.operandBytes, p.destination)) return Bad();
        std::uint64_t count = 1;
        if (opcode == 0xc0 || opcode == 0xc1) {
            if (!d.Read(1, count)) return Bad();
        } else if (opcode == 0xd2 || opcode == 0xd3) {
            count = input.pre.registers.gpr[1] & 0xff;
        }
        count &= p.operandBytes == 8 ? 63u : 31u;
        // 修订10/11的拒绝及默认Bad计划保持；仅显式12补齐计数语义。
        if (!rotate && input.decoderRevision < NativeStackEffectDecoderShiftCounts &&
            (!count || count >= p.operandBytes * 8)) return Bad();
        p.source = Immediate(count);
    } else if (opcode == 0x80 || opcode == 0x81 || opcode == 0x83) {
        if (!d.Read(1, m) || ((m >> 6) != 3 && input.decoderRevision < NativeStackEffectDecoderMemoryArithmetic)) {
            return Bad();
        }
        const auto group = static_cast<unsigned>((m >> 3) & 7);
        constexpr Op groups[] = {Op::Add, Op::Or, Op::Adc, Op::Sbb, Op::And, Op::Sub, Op::Xor, Op::Cmp};
        p.operation = groups[group];
        if (input.decoderRevision == NativeStackEffectDecoderLegacy && (p.operation == Op::Adc || p.operation == Op::Sbb)) {
            return Bad(); // 旧 v2 Unsupported 的全部默认计划字段也保持原样。
        }
        p.operandBytes = d.Width(opcode == 0x80);
        if (p.operation == Op::Unsupported || !rm(p.operandBytes, p.destination)) {
            return Bad();
        }
        const auto encoded = opcode == 0x83 ? 1u : (std::min)(p.operandBytes, 4u);
        if (!d.Read(encoded, immediate)) {
            return Bad();
        }
        p.source = Immediate(opcode == 0x83 || p.operandBytes == 8 ? SignExtend(immediate, encoded) : immediate);
    } else if ((opcode <= 0x3d && (opcode & 7) <= 5) || opcode == 0x84 || opcode == 0x85 || opcode == 0xa8 || opcode == 0xa9) {
        const bool test = opcode == 0x84 || opcode == 0x85 || opcode == 0xa8 || opcode == 0xa9;
        constexpr Op groups[] = {Op::Add, Op::Or, Op::Adc, Op::Sbb, Op::And, Op::Sub, Op::Xor, Op::Cmp};
        p.operation = test ? Op::Test : groups[(opcode >> 3) & 7];
        if (input.decoderRevision == NativeStackEffectDecoderLegacy && (p.operation == Op::Adc || p.operation == Op::Sbb)) {
            return Bad();
        }
        if (p.operation == Op::Unsupported) {
            return Bad();
        }
        p.operandBytes = d.Width(!(opcode & 1));
        const bool accumulator = test ? opcode >= 0xa8 : (opcode & 7) >= 4;
        if (accumulator) {
            p.destination = Register(0, p.operandBytes, d.hasRex);
            if (!d.Read((std::min)(p.operandBytes, 4u), immediate)) {
                return Bad();
            }
            p.source = Immediate(p.operandBytes == 8 ? SignExtend(immediate, 4) : immediate);
        } else {
            if (!d.Read(1, m) || ((m >> 6) != 3 && input.decoderRevision < NativeStackEffectDecoderMemoryArithmetic)) {
                return Bad();
            }
            Operand operand;
            if (!rm(p.operandBytes, operand)) {
                return Bad();
            }
            const bool reverse = !test && (opcode & 2);
            p.destination = reverse ? d.Reg(m, p.operandBytes) : operand;
            p.source = reverse ? operand : d.Reg(m, p.operandBytes);
        }
    } else {
        return Bad();
    }
    if (d.at != input.instructionBytes || (d.address32 && !addressOperand)) {
        return Bad();
    }
    if ((p.operation == Op::Push || p.operation == Op::Pop) && d.operand16 && (d.rex & 8)) {
        return Bad(); // 明确排除 66/REX.W 混合栈宽度形式。
    }

    if (p.operation == Op::Push || p.operation == Op::Call) {
        if (oldSp < p.operandBytes || !Range(oldSp - p.operandBytes, p.operandBytes)) {
            return Bad(NativeStackGap::ArithmeticOverflow);
        }
        p.destination = Memory(oldSp - p.operandBytes);
    } else if (p.operation == Op::Pop || p.operation == Op::Ret) {
        p.source = Memory(oldSp);
    }
    if (p.source.kind == Kind::Memory && !AddRead(p.preReads, p.preReadCount, p.source.value, SourceBytes(p.operation, p.operandBytes))) {
        return Bad(NativeStackGap::ArithmeticOverflow);
    }
    if (p.destination.kind == Kind::Memory) {
        if (!AddRead(p.preReads, p.preReadCount, p.destination.value, p.operandBytes) ||
            ((p.operation != Op::Cmp && p.operation != Op::Test) &&
                !AddRead(p.postReads, p.postReadCount, p.destination.value, p.operandBytes))) {
            return Bad(NativeStackGap::ArithmeticOverflow);
        }
    }
    p.gap = NativeStackGap::None;
    if (input.decoderRevision >= NativeStackEffectDecoderMemoryExchange) {
        // 完整计划求址/范围核验后才分类；F0 仍由原前缀框架拒绝。
        p.memoryExchangeAtomicity = ClassifyNativeStackMemoryExchangeAtomicity(p);
    }
    return p;
}

// 阶段二入口：重算 plan 后消费原 pre 字节，返回效果或明确失败原因。
NativeStackEffectResolution ResolveNativeStackInstructionEffects(const NativeStackEffectInput& input) noexcept
{
    NativeStackEffectResolution out;
    const auto p = PlanNativeStackInstructionEffects(input);
    out.gap = p.gap;
    if (p.gap != NativeStackGap::None) {
        return out;
    }
    const auto fail = [](NativeStackGap gap) {
        NativeStackEffectResolution r;
        r.gap = gap;
        return r;
    };
    const auto& pre = input.pre;
    if (!pre.flagsComplete || !Windows(pre)) {
        return fail(NativeStackGap::IncompleteCapture);
    }
    // 原采集按 Plan 的窗口逐项冻结；不借额外窗口或拼接字节掩盖缺失范围。
    if (pre.memoryCount != p.preReadCount) {
        return fail(NativeStackGap::MemoryUnavailable);
    }
    for (std::size_t i = 0; i < p.preReadCount; ++i) {
        if (pre.memory[i].address != p.preReads[i].address || pre.memory[i].count != p.preReads[i].bytes) {
            return fail(NativeStackGap::MemoryUnavailable);
        }
    }
    for (std::size_t i = 0; i < p.preReadCount; ++i) {
        std::array<std::uint8_t, 8> bytes{};
        if (!Read(pre, p.preReads[i].address, static_cast<unsigned>(p.preReads[i].bytes), bytes)) {
            return fail(NativeStackGap::MemoryUnavailable);
        }
    }
    if (p.operation == Op::Xchg && p.destination.kind == Kind::Memory) {
        // 交换值的两端来自同一完整原 pre；原 Evaluate 和 Facts 继续认证 post/完成/帧。
        return ResolveNativeStackMemoryExchangeEffects(p, pre);
    }
    out.expectedRegisters = pre.registers;
    out.expectedRegisters.ip = p.nextIp;
    out.expectedFlags = pre.flags;
    out.flagsPreservedMask = StatusFlags | UnaffectedFlags;
    if (input.decoderRevision >= NativeStackEffectDecoderSse2Context && NativeStackSse2Operation(p.operation)) {
        out.gap = ResolveNativeStackSse2(p, pre, out);
        if (out.gap != NativeStackGap::None) return fail(out.gap);
        return out;
    }
    const bool conditional = p.operation == Op::Jcc || p.operation == Op::Cmovcc || p.operation == Op::Setcc;
    if (conditional && (!p.conditionCode || *p.conditionCode > 15)) {
        return fail(NativeStackGap::InstructionUnsupported);
    }
    const bool condition = conditional && Condition(*p.conditionCode, pre.flags);
    const auto sp = pre.registers.gpr[4];
    std::uint64_t left = 0;
    std::uint64_t right = 0;
    std::uint64_t value = 0;
    if (!VectorLoadOrCopy(p.operation) && p.source.kind != Kind::None &&
        !Value(p.source, SourceBytes(p.operation, p.operandBytes), pre, right)) {
        return fail(NativeStackGap::MemoryUnavailable);
    }
    switch (p.operation) {
    case Op::MovdquLoadOrCopy:
    case Op::MovdqaLoadOrCopy:
        // pre内存16B已由原两个8B窗口完整核对，但不计算/缓存XMM值。
        // legacy SSE整数搬运不写GPR、flags或内存，上部向量保持亦未采集验证。
        // 原Evaluate仍检查所有已观察GPR/RIP/flags；原Facts另认证完成/排它/恢复。
        break;
    case Op::Nop:
        break;
    case Op::Cld:
    case Op::Std:
        out.flagsDefinedMask = DF;
        out.flagsPreservedMask &= ~DF;
        out.expectedFlags = p.operation == Op::Cld ? pre.flags & ~DF : pre.flags | DF;
        break;
    case Op::Bswap:
        if (!Value(p.destination, p.operandBytes, pre, left)) {
            return fail(NativeStackGap::IncompleteCapture);
        }
        for (unsigned i = 0; i < p.operandBytes; ++i) {
            value = (value << 8) | ((left >> (i * 8)) & 0xff);
        }
        SetRegister(out, p.destination, p.operandBytes, value); // r32 写入沿原入口清高半。
        if (p.destination.registerIndex == 4) {
            Sp(out, out.expectedRegisters.gpr[4], Stage::Final);
        }
        break;
    case Op::Imul: {
        if (p.immediateMultiplier) {
            if (input.decoderRevision < NativeStackEffectDecoderImmediateMultiply)
                return fail(NativeStackGap::InstructionUnsupported);
            left = right; // right已从同一原pre读取r/m源；即使目的/源重合也先取原值。
            right = *p.immediateMultiplier;
        } else if (!Value(p.destination, p.operandBytes, pre, left)) {
            return fail(NativeStackGap::IncompleteCapture);
        }
        const auto mask = Mask(p.operandBytes);
        const auto sign = std::uint64_t{1} << (p.operandBytes * 8 - 1);
        const bool leftNegative = (left & sign) != 0;
        const bool rightNegative = (right & sign) != 0;
        // 用无符号幅值和除法检查有符号截断溢出，不做有符号溢出运算，
        // 不依赖宿主128位扩展；最小负数的幅值同样可表示。
        const auto magnitudeLeft = leftNegative ? ((~left + 1) & mask) : left;
        const auto magnitudeRight = rightNegative ? ((~right + 1) & mask) : right;
        const auto limit = leftNegative != rightNegative ? sign : sign - 1;
        const bool overflow = magnitudeLeft != 0 && magnitudeRight > limit / magnitudeLeft;
        out.flagsDefinedMask = CF | OF;
        out.flagsUndefinedMask = PF | AF | ZF | SF;
        out.flagsPreservedMask = UnaffectedFlags;
        out.expectedFlags = (pre.flags & ~(CF | OF)) | (overflow ? CF | OF : 0);
        SetRegister(out, p.destination, p.operandBytes, (left * right) & mask);
        if (p.destination.registerIndex == 4) Sp(out, out.expectedRegisters.gpr[4], Stage::Final);
        break;
    }
    case Op::SignHigh:
        // CWD/CDQ/CQO只写高半寄存器；低半及全部flags保持。
        value = right & (std::uint64_t{1} << (p.operandBytes * 8 - 1)) ? Mask(p.operandBytes) : 0;
        SetRegister(out, p.destination, p.operandBytes, value);
        break;
    case Op::Rol:
    case Op::Ror:
    case Op::Rcl:
    case Op::Rcr: {
            if (!Value(p.destination, p.operandBytes, pre, left)) return fail(NativeStackGap::MemoryUnavailable);
            const auto bits = p.operandBytes * 8;
            const auto mask = Mask(p.operandBytes);
            const auto sign = std::uint64_t{1} << (bits - 1);
            const bool through = p.operation == Op::Rcl || p.operation == Op::Rcr;
            const bool toLeft = p.operation == Op::Rol || p.operation == Op::Rcl;
            // right是原CL/imm8/隐式1经ISA掩码后的计数，不能先按位宽模掉再判断OF。
            const auto steps = through ? (bits < 32 ? right % (bits + 1) : right) : right % bits;
            bool carry = (pre.flags & CF) != 0;
            value = left;
            for (std::uint64_t step = 0; step < steps; ++step) {
                const bool outgoing = toLeft ? (value & sign) != 0 : (value & 1) != 0;
                const bool incoming = through ? carry : outgoing;
                value = toLeft ? ((value << 1) & mask) | (incoming ? 1u : 0u) :
                    (value >> 1) | (incoming ? sign : 0);
                carry = outgoing;
            }
            if (right) {
                // ROL/ROR有效整圈为0时，CF仍由最终边界位定义。
                // RCL/RCR整圈保留同一环内CF值，但masked非0时OF仍未定义。
                if (!through) carry = p.operation == Op::Rol ? (value & 1) != 0 : (value & sign) != 0;
                out.flagsDefinedMask = CF | (right == 1 ? OF : 0);
                out.flagsUndefinedMask = right == 1 ? 0 : OF;
                out.flagsPreservedMask = (StatusFlags | UnaffectedFlags) & ~(CF | OF);
                const bool overflow = toLeft ? ((value & sign) != 0) != carry :
                    ((value & sign) != 0) != ((value & (sign >> 1)) != 0);
                const auto flags = (carry ? CF : 0) | (overflow ? OF : 0);
                out.expectedFlags = (pre.flags & ~out.flagsDefinedMask) | (flags & out.flagsDefinedMask);
            }
            // 无论masked/effective计数是否为0，原指令最终写回；r32清高半、内存全宽同值RMW。
            if (p.destination.kind == Kind::Memory) {
                if (!Write(out, pre, p.destination.value, p.operandBytes, value)) return fail(NativeStackGap::MemoryUnavailable);
            } else {
                SetRegister(out, p.destination, p.operandBytes, value);
                if (p.destination.registerIndex == 4) Sp(out, out.expectedRegisters.gpr[4], Stage::Final);
            }
            break;
    }
    case Op::Shl:
    case Op::Shr:
    case Op::Sar: {
        if (!Value(p.destination, p.operandBytes, pre, left)) return fail(NativeStackGap::MemoryUnavailable);
        const auto bits = p.operandBytes * 8;
        const auto sign = std::uint64_t{1} << (bits - 1);
        const auto mask = Mask(p.operandBytes);
        if (input.decoderRevision >= NativeStackEffectDecoderShiftCounts) {
            // Intel SDM SAL/SAR/SHL/SHR: tempDEST从原值开始，最终DEST无条件写回。
            // 即使计数为0，r32也清高半，内存仍是完整RMW；不能跳过写后窗口。
            value = left;
            bool carry = false;
            for (std::uint64_t count = 0; count < right; ++count) {
                carry = p.operation == Op::Shl ? (value & sign) != 0 : (value & 1) != 0;
                if (p.operation == Op::Shl) value = (value << 1) & mask;
                else value = (value >> 1) | (p.operation == Op::Sar ? value & sign : 0);
            }
            // 循环最多63步（ISA掩码），避免C++移位位数>=64及减法下溢。
            if (right) {
                const bool carryDefined = p.operation == Op::Sar || right < bits;
                out.flagsDefinedMask = PF | ZF | SF | (carryDefined ? CF : 0) | (right == 1 ? OF : 0);
                out.flagsUndefinedMask = AF | (carryDefined ? 0 : CF) | (right == 1 ? 0 : OF);
                out.flagsPreservedMask = UnaffectedFlags;
                const bool overflow = p.operation == Op::Shl ? ((value & sign) != 0) != carry :
                    p.operation == Op::Shr && (left & sign) != 0;
                const auto flags = Pzs(value, p.operandBytes) | (carry ? CF : 0) | (overflow ? OF : 0);
                // 未定义位保留原诊断位，但掩码明确不作结果声明或比较。
                out.expectedFlags = (pre.flags & ~out.flagsDefinedMask) | (flags & out.flagsDefinedMask);
            }
            if (p.destination.kind == Kind::Memory) {
                if (!Write(out, pre, p.destination.value, p.operandBytes, value)) return fail(NativeStackGap::MemoryUnavailable);
            } else {
                SetRegister(out, p.destination, p.operandBytes, value);
                if (p.destination.registerIndex == 4) Sp(out, out.expectedRegisters.gpr[4], Stage::Final);
            }
            break;
        }
        // 原修订10/11的非零小计数实现保持原样，包括旧正文未定义位的诊断值。
        const bool carry = p.operation == Op::Shl ? ((left >> (bits - right)) & 1) != 0 :
            ((left >> (right - 1)) & 1) != 0;
        value = p.operation == Op::Shl ? (left << right) & mask : left >> right;
        if (p.operation == Op::Sar && (left & sign)) value |= mask ^ (mask >> right);
        out.flagsDefinedMask = CF | PF | ZF | SF | (right == 1 ? OF : 0);
        out.flagsUndefinedMask = AF | (right == 1 ? 0 : OF);
        out.flagsPreservedMask = UnaffectedFlags;
        unsigned low = static_cast<unsigned>(value & 0xff);
        low ^= low >> 4; low ^= low >> 2; low ^= low >> 1;
        const bool overflow = p.operation == Op::Shl ? ((value & sign) != 0) != carry :
            p.operation == Op::Shr && (left & sign) != 0;
        const auto flags = (carry ? CF : 0) | (!(low & 1) ? PF : 0) | (!value ? ZF : 0) |
            (value & sign ? SF : 0) | (right == 1 && overflow ? OF : 0);
        out.expectedFlags = (pre.flags & ~out.flagsDefinedMask) | flags;
        if (p.destination.kind == Kind::Memory) {
            if (!Write(out, pre, p.destination.value, p.operandBytes, value)) return fail(NativeStackGap::MemoryUnavailable);
        } else {
            SetRegister(out, p.destination, p.operandBytes, value);
            if (p.destination.registerIndex == 4) Sp(out, out.expectedRegisters.gpr[4], Stage::Final);
        }
        break;
    }
    case Op::Jmp:
        if (!Range(right, 1)) {
            return fail(NativeStackGap::ArithmeticOverflow);
        }
        out.expectedRegisters.ip = right;
        out.transferTarget = right; // 仅记录原源值证明的跳转目标，不产生返回槽或 CALL/RET 回执。
        break;
    case Op::Loop:
    case Op::Loope:
    case Op::Loopne:
    case Op::Jcxz: {
        const auto counterBytes = p.addressBits == 32 ? 4u : 8u;
        auto counter = pre.registers.gpr[1] & Mask(counterBytes);
        bool taken = counter == 0;
        if (p.operation != Op::Jcxz) {
            counter = (counter - 1) & Mask(counterBytes);
            SetRegister(out, Register(1, counterBytes, true), counterBytes, counter);
            taken = counter != 0 && (p.operation == Op::Loop ||
                (p.operation == Op::Loope ? (pre.flags & ZF) != 0 : (pre.flags & ZF) == 0));
        }
        if (taken) {
            if (!Range(right, 1)) return fail(NativeStackGap::ArithmeticOverflow);
            out.expectedRegisters.ip = right;
        }
        // LOOP不写EFLAGS；JCXZ也不减计数器。二者均不创建CALL帧。
        break;
    }
    case Op::Jcc:
        if (condition) {
            if (!Range(right, 1)) {
                return fail(NativeStackGap::ArithmeticOverflow);
            }
            out.expectedRegisters.ip = right;
        }
        // 条件转移不消费/创建 CALL 帧，也不伪装为 CALL/RET transfer。
        break;
    case Op::Cmovcc:
        // 上方 Value 已无条件读取原源，包括假条件的内存源；未取得源不能视为 NOP。
        // Intel CMOVcc：假条件 r32 仍清目的高半；r16/r64 则保持整个原目的。
        if (condition || p.operandBytes == 4) {
            SetRegister(out, p.destination, p.operandBytes,
                condition ? right : pre.registers.gpr[p.destination.registerIndex]);
            if (p.destination.registerIndex == 4) {
                Sp(out, out.expectedRegisters.gpr[4], Stage::Final);
            }
        }
        break;
    case Op::Setcc:
        value = condition ? 1u : 0u;
        if (p.destination.kind == Kind::Memory) {
            if (!Write(out, pre, p.destination.value, 1, value)) {
                return fail(NativeStackGap::MemoryUnavailable);
            }
        } else {
            SetRegister(out, p.destination, 1, value);
            if (p.destination.registerIndex == 4) {
                Sp(out, out.expectedRegisters.gpr[4], Stage::Final);
            }
        }
        break;
    case Op::Xchg:
        if (!Value(p.destination, p.operandBytes, pre, left)) {
            return fail(NativeStackGap::IncompleteCapture);
        }
        // 两个源值必须先取自同一原 pre。AH/AL 等同一 GPR 的不交叠字节
        // 依次合并；32 位交换对两个目的都清高位，90 的 NOP 别名不走此分支。
        SetRegister(out, p.destination, p.operandBytes, right);
        SetRegister(out, p.source, p.operandBytes, left);
        if (p.destination.registerIndex == 4 || p.source.registerIndex == 4) {
            Sp(out, out.expectedRegisters.gpr[4], Stage::Final);
        }
        break;
    case Op::Push:
    case Op::Call:
        value = p.operation == Op::Call ? p.nextIp : right;
        Sp(out, p.destination.value, Stage::BeforeWrite);
        if (!Write(out, pre, p.destination.value, p.operandBytes, value)) {
            return fail(NativeStackGap::MemoryUnavailable);
        }
        if (p.operation == Op::Call) {
            if (!Range(right, 1)) {
                return fail(NativeStackGap::ArithmeticOverflow);
            }
            out.expectedRegisters.ip = right;
            out.transferTarget = right;
            out.returnSlot = p.destination.value;
        }
        break;
    case Op::Pop:
        Sp(out, sp + p.operandBytes, Stage::BeforeWrite);
        if (p.destination.kind == Kind::Memory) {
            if (!Write(out, pre, p.destination.value, p.operandBytes, right)) {
                return fail(NativeStackGap::MemoryUnavailable);
            }
        } else {
            SetRegister(out, p.destination, p.operandBytes, right);
            if (p.destination.registerIndex == 4) {
                Sp(out, out.expectedRegisters.gpr[4], Stage::Final);
            }
        }
        break;
    case Op::Leave:
        Sp(out, pre.registers.gpr[5], Stage::BeforeRead);
        SetRegister(out, p.destination, 8, right);
        Sp(out, pre.registers.gpr[5] + 8, Stage::Final);
        break;
    case Op::Ret:
        if (!Range(right, 1)) {
            return fail(NativeStackGap::ArithmeticOverflow);
        }
        out.expectedRegisters.ip = right;
        out.transferTarget = right;
        out.returnSlot = sp;
        Sp(out, sp + p.stackIncrement, Stage::Final);
        break;
    case Op::Mov:
    case Op::Lea:
    case Op::MovzxByte:
    case Op::MovzxWord:
    case Op::MovsxByte:
    case Op::MovsxWord:
    case Op::Movsxd:
        if (p.operation == Op::MovsxByte || p.operation == Op::MovsxWord || p.operation == Op::Movsxd) {
            right = SignExtend(right, SourceBytes(p.operation, p.operandBytes));
        }
        if (p.destination.kind == Kind::Memory) {
            if (!Write(out, pre, p.destination.value, p.operandBytes, right)) {
                return fail(NativeStackGap::MemoryUnavailable);
            }
        } else {
            SetRegister(out, p.destination, p.operandBytes, right);
            if (p.destination.registerIndex == 4) {
                Sp(out, out.expectedRegisters.gpr[4], Stage::Final);
            }
        }
        break;
    default:
        if (!Value(p.destination, p.operandBytes, pre, left)) {
            return fail(NativeStackGap::MemoryUnavailable);
        }
        switch (p.operation) {
        case Op::Add:
            value = left + right;
            break;
        case Op::Adc:
            value = left + right + ((pre.flags & CF) ? 1u : 0u);
            break;
        case Op::Sub:
        case Op::Cmp:
            value = left - right;
            break;
        case Op::Sbb:
            value = left - right - ((pre.flags & CF) ? 1u : 0u);
            break;
        case Op::And:
        case Op::Test:
            value = left & right;
            break;
        case Op::Or:
            value = left | right;
            break;
        case Op::Xor:
            value = left ^ right;
            break;
        case Op::Inc:
            right = 1;
            value = left + 1;
            break;
        case Op::Dec:
            right = 1;
            value = left - 1;
            break;
        case Op::Neg:
            right = left;
            left = 0;
            value = 0 - right;
            break;
        case Op::Not:
            value = ~left;
            break;
        default:
            return fail(NativeStackGap::InstructionUnsupported);
        }
        value &= Mask(p.operandBytes);
        if (p.operation != Op::Not) {
            ArithmeticFlags(out, p.operation, p.operandBytes, left, right, value);
        }
        if (p.operation != Op::Cmp && p.operation != Op::Test) {
            if (p.destination.kind == Kind::Memory) {
                // RMW 即使同值也必须保留完整前像及完整写值，不能仅写交叠字节。
                if (!Write(out, pre, p.destination.value, p.operandBytes, value)) {
                    return fail(NativeStackGap::MemoryUnavailable);
                }
            } else {
                SetRegister(out, p.destination, p.operandBytes, value);
                if (p.destination.registerIndex == 4) {
                    Sp(out, out.expectedRegisters.gpr[4], Stage::Final);
                }
            }
        }
        break;
    }
    // 整数结果可落在当前栈外；效果求值仍成立，另由生命周期分类清退帧。
    out.gap = NativeStackGap::None;
    return out;
}

// 阶段三入口：以真实 post 对照全部确定性效果，不替代原 owner 完成证明。
NativeStackEffectEvaluation EvaluateNativeStackInstructionEffects(const NativeStackEffectInput& input,
    const NativeStackEffectSnapshot& post) noexcept
{
    NativeStackEffectEvaluation out;
    out.plan = PlanNativeStackInstructionEffects(input);
    if (NativeStackSse2Operation(out.plan.operation))
        out.verificationScope = input.decoderRevision >= NativeStackEffectDecoderSse2Context ?
            NativeStackEffectEvaluation::VerificationScope::ObservedScalarAndSse2State :
            NativeStackEffectEvaluation::VerificationScope::StackRelatedStateOnlyVectorUnobserved;
    out.resolved = ResolveNativeStackInstructionEffects(input);
    out.gap = out.resolved.gap;
    if (out.gap != NativeStackGap::None) {
        return out;
    }
    if (!post.registersComplete || !post.flagsComplete || !Windows(post)) {
        out.gap = NativeStackGap::IncompleteCapture;
        return out;
    }
    // post 也只接纳原计划的精确写后窗口，不从任意归档快照补字节。
    if (post.memoryCount != out.plan.postReadCount) {
        out.gap = NativeStackGap::MemoryUnavailable;
        return out;
    }
    for (std::size_t i = 0; i < out.plan.postReadCount; ++i) {
        if (post.memory[i].address != out.plan.postReads[i].address || post.memory[i].count != out.plan.postReads[i].bytes) {
            out.gap = NativeStackGap::MemoryUnavailable;
            return out;
        }
    }
    if (post.event.backendInstanceId != input.pre.event.backendInstanceId || post.event.serial <= input.pre.event.serial) {
        out.gap = NativeStackGap::InvalidIdentity;
        return out;
    }
    const auto mask = out.resolved.flagsDefinedMask | out.resolved.flagsPreservedMask;
    if (post.registers != out.resolved.expectedRegisters || ((post.flags ^ out.resolved.expectedFlags) & mask)) {
        out.gap = NativeStackGap::ResultMismatch;
        return out;
    }
    for (std::size_t i = 0; i < out.plan.postReadCount; ++i) {
        std::array<std::uint8_t, 8> bytes{};
        if (!Read(post, out.plan.postReads[i].address, static_cast<unsigned>(out.plan.postReads[i].bytes), bytes)) {
            out.gap = NativeStackGap::MemoryUnavailable;
            return out;
        }
    }
    if (out.resolved.write) {
        const auto& write = *out.resolved.write;
        std::array<std::uint8_t, 8> bytes{};
        if (!Read(post, write.address, static_cast<unsigned>(write.bytes), bytes)) {
            out.gap = NativeStackGap::MemoryUnavailable;
            return out;
        }
        if (!std::equal(bytes.begin(), bytes.begin() + write.bytes, write.expected.begin())) {
            out.gap = NativeStackGap::ResultMismatch;
            return out;
        }
    }
    if (input.decoderRevision >= NativeStackEffectDecoderSse2Context && NativeStackSse2Operation(out.plan.operation)) {
        out.gap = CompareNativeStackSse2(input.pre, post, out.resolved);
        if (out.gap != NativeStackGap::None) return out;
    }
    out.postMatches = true;
    return out;
}

// 输入有序原 ledger 的帧和原事实；重算效果后分类写时/最终存活，不修改 ledger。
NativeStackEffectFrameDisposition ClassifyNativeStackEffectFrame(const NativeStackFrameFact& frame,
    const NativeStackPreFacts& pre, const NativeStackPostFacts& post,
    const NativeStackEffectEvidence& evidence) noexcept
{
    NativeStackEffectFrameDisposition out;
    const auto& before = pre.frozen;
    const auto& after = post.frozen;
    const auto& receipt = post.completion;
    const auto effects = EvaluateNativeStackInstructionEffects(evidence.input, evidence.post);
    if (!effects.postMatches || pre.semanticVersion != 2 || evidence.input.decoderRevision != pre.effectDecoderRevision ||
        !pre.heldEventVerified || !pre.instructionVerifiedAtDispatch ||
        (effects.plan.preReadCount && !pre.operandBytesVerifiedAtDispatch) ||
        pre.request.mode != NativeStepMode::Into || pre.request.release.owner != before.owner ||
        pre.request.release.event != before.event || pre.request.release.requestId.empty() ||
        pre.request.release.groupId.empty() || pre.request.release.stopId.empty() ||
        pre.request.thread != before.thread || pre.request.tid != before.tid ||
        pre.request.threadCreationTime != before.threadCreationTime || receipt.request != pre.request ||
        receipt.state != NativeStepState::Completed || receipt.win32Error || receipt.destination ||
        receipt.startIp != before.registers.ip || receipt.startSp != before.registers.gpr[4] ||
        receipt.observedIp != after.registers.ip || receipt.observedSp != after.registers.gpr[4] ||
        receipt.observedEvent != after.event || !receipt.stopGroupId || receipt.stopGroupId->empty() ||
        !receipt.resourcesRestored || post.eventCode != 1 || post.exceptionCode != 0x80000004 ||
        !post.firstChance || (post.observedDr6 & 0xe00f) != 0x4000 ||
        !post.ownSingleInstructionTrapVerified || !post.selectedThreadOnlyExecutionVerified) {
        out.gap = NativeStackGap::CompletionUnproven;
        return out;
    }
    if (!Bound(evidence.input.pre, before) || !Bound(evidence.post, after) || before.owner != after.owner ||
        before.owner.sampleId.empty() || before.owner.sessionId.empty() || before.owner.epoch.empty() ||
        before.owner.backendInstanceId != before.event.backendInstanceId || before.owner.backendInstanceId.empty() ||
        before.thread.threadId.empty() || before.thread.processInstanceId.empty() || !before.pid || !before.tid ||
        !before.processCreationTime || before.threadCreationTime < before.processCreationTime ||
        pre.instructionBytes != evidence.input.instructionBytes ||
        !std::equal(pre.instruction.begin(), pre.instruction.begin() + pre.instructionBytes, evidence.input.instruction.begin()) ||
        before.thread != after.thread || before.pid != after.pid || before.tid != after.tid ||
        before.processCreationTime != after.processCreationTime || before.threadCreationTime != after.threadCreationTime ||
        frame.key.owner != before.owner || frame.key.thread != before.thread ||
        frame.key.callCompletedEvent.backendInstanceId != before.event.backendInstanceId ||
        !frame.key.callCompletedEvent.serial || frame.key.callCompletedEvent.serial > before.event.serial) {
        out.gap = NativeStackGap::InvalidIdentity;
        return out;
    }
    if (!Region(before) || !Region(after) || !SameRegion(before.stack, after.stack) ||
        after.stack.continuousFromEvent != before.event || frame.key.stackInstanceId != before.stack.stackInstanceId ||
        frame.key.mappingLifetimeId != before.stack.mappingLifetimeId || frame.key.regionVersion != before.stack.regionVersion ||
        !InStack(before.stack, frame.key.slotAddress, 8)) {
        out.gap = NativeStackGap::MappingContinuityUnknown;
        return out;
    }
    bool alive = before.registers.gpr[4] <= frame.key.slotAddress;
    const bool hasWrite = effects.resolved.write.has_value() || effects.resolved.sse2Write.has_value();
    out.aliveAtWrite = alive && hasWrite;
    for (std::size_t i = 0; i < effects.resolved.spTransitionCount; ++i) {
        const auto& transition = effects.resolved.spTransitions[i];
        if (!InStack(before.stack, transition.value, 1)) {
            out.gap = NativeStackGap::StackChanged;
            out.aliveAtWrite = false;
            return out;
        }
        if (transition.value > frame.key.slotAddress) {
            alive = false; // 槽一旦被放弃，后续 RSP 回落也不复活。
        }
        if (transition.stage == Stage::BeforeRead || transition.stage == Stage::BeforeWrite) {
            out.aliveAtWrite = alive && hasWrite;
        }
    }
    if (effects.resolved.write) {
        const auto& w = *effects.resolved.write;
        const auto first = (std::max)(w.address, frame.key.slotAddress);
        const auto end = (std::min)(w.address + w.bytes, frame.key.slotAddress + 8);
        if (first < end) {
            if (!InStack(before.stack, w.address, w.bytes)) {
                out.gap = NativeStackGap::MappingContinuityUnknown;
                out.aliveAtWrite = false;
                return out;
            }
            out.overlapAddress = first;
            out.overlapBytes = static_cast<std::size_t>(end - first);
            if (effects.plan.operation == Op::Call) {
                out.gap = NativeStackGap::StackChanged;
                out.aliveAtWrite = false;
                return out;
            }
        }
    }
    out.aliveAfter = alive;
    if (effects.resolved.sse2Write) {
        const auto& write = *effects.resolved.sse2Write;
        const auto first = (std::max)(write.address, frame.key.slotAddress);
        const auto end = (std::min)(write.address + 16, frame.key.slotAddress + 8);
        if (first < end) {
            if (!InStack(before.stack, write.address, 16)) {
                out.gap = NativeStackGap::MappingContinuityUnknown;
                out.aliveAtWrite = out.aliveAfter = false;
                return out;
            }
            out.overlapAddress = first;
            out.overlapBytes = static_cast<std::size_t>(end - first);
        }
    }
    if (effects.plan.operation == Op::Ret && before.registers.gpr[4] == frame.key.slotAddress) {
        out.consumedByRet = true;
        out.differsFromCallReturn = after.registers.ip != frame.returnIp;
    }
    out.gap = alive || out.consumedByRet ? NativeStackGap::None : NativeStackGap::FrameUnproven;
    return out;
}

} // namespace ks::cli::behavior_analysis::control
