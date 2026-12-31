#include "NativeImageWriteDecoder.h"
#include "NativeStepRuntime.h" // 仅复用NativeInstructionFetch值类型，不调用Runtime。

#include <limits>

namespace ks::cli::behavior_analysis::control {
namespace {
#if defined(_M_X64)
bool Canonical(std::uint64_t address)
{
    return address <= 0x00007fffffffffffULL || address >= 0xffff800000000000ULL;
}

bool Add(std::uint64_t left, std::uint64_t right, std::uint64_t& result)
{
    if (left > (std::numeric_limits<std::uint64_t>::max)() - right) return false;
    result = left + right;
    return true;
}

bool Displace(std::uint64_t base, std::int64_t displacement, std::uint64_t& result)
{
    if (displacement >= 0) return Add(base, static_cast<std::uint64_t>(displacement), result);
    // 本解码器的位移至多为有符号32位，取反不会遇到INT64_MIN。
    const auto magnitude = static_cast<std::uint64_t>(-displacement);
    if (base < magnitude) return false;
    result = base - magnitude;
    return true;
}

std::uint64_t Register(const CONTEXT& context, unsigned index)
{
    switch (index) {
    case 0: return context.Rax;
    case 1: return context.Rcx;
    case 2: return context.Rdx;
    case 3: return context.Rbx;
    case 4: return context.Rsp;
    case 5: return context.Rbp;
    case 6: return context.Rsi;
    case 7: return context.Rdi;
    case 8: return context.R8;
    case 9: return context.R9;
    case 10: return context.R10;
    case 11: return context.R11;
    case 12: return context.R12;
    case 13: return context.R13;
    case 14: return context.R14;
    case 15: return context.R15;
    default: return 0; // 调用者只传入编码的4位寄存器号。
    }
}

// 仅解析调用方冻结的精确指令字节，不访问目标进程。
class Encoding final {
public:
    explicit Encoding(const NativeInstructionFetch& fetch) : fetch_(fetch) {}

    bool Read(unsigned count, std::uint64_t& value)
    {
        if (offset_ > fetch_.length || count > fetch_.length - offset_) return false;
        value = 0;
        for (unsigned index = 0; index < count; ++index)
            value |= static_cast<std::uint64_t>(fetch_.bytes[offset_++]) << (index * 8);
        return true;
    }

    bool Displacement(unsigned count, std::int64_t& value)
    {
        std::uint64_t encoded = 0;
        if (!Read(count, encoded)) return false;
        const auto sign = std::uint64_t{1} << (count * 8 - 1);
        value = (encoded & sign) ? static_cast<std::int64_t>(encoded) - static_cast<std::int64_t>(sign * 2)
                                : static_cast<std::int64_t>(encoded);
        return true;
    }

    bool Finished() const { return offset_ == fetch_.length; }

private:
    const NativeInstructionFetch& fetch_;
    std::size_t offset_ = 0;
};

// 输入完整opcode与ModRM扩展组，输出唯一内存目标的宽度和立即数长度。
// 只判定写访问范围；实际是否改值及标志位结果由目标执行后采集，不在控制器中模拟。
bool ScalarWriteForm(std::uint64_t opcode, bool extended, unsigned group, bool operand16,
    std::uint64_t rex, bool locked, std::uint32_t& width, unsigned& immediateBytes)
{
    const std::uint32_t operandBytes = (rex & 8) ? 8u : operand16 ? 2u : 4u; // 原整数操作数大小。
    bool byteOperand = false; // 编码是否固定写一个字节。
    bool allowsLock = false; // 只有架构允许的内存读改写形式可携带LOCK。
    immediateBytes = 0;
    if (extended)
    {
        if (opcode >= 0x90 && opcode <= 0x9f)
        {
            byteOperand = true; // SETcc的条件结果由真实执行确定，目标始终为一个字节。
        }
        else if (opcode == 0xb0 || opcode == 0xb1 || opcode == 0xc0 || opcode == 0xc1)
        {
            byteOperand = opcode == 0xb0 || opcode == 0xc0; // CMPXCHG/XADD不带额外内存目标。
            allowsLock = true;
        }
        else if (opcode == 0xc7 && group == 1)
        {
            // CMPXCHG8B/16B只写同一内存操作数，条件失败的未变字节由实际读回表示。
            width = (rex & 8) ? 16u : 8u;
            return true; // 此形式允许LOCK，66不改变其操作数宽度。
        }
        else if (opcode == 0xba && group >= 5)
        {
            // BTS/BTR/BTC r/m,imm8只写承载目标位的一个操作数宽度；BT /4 是只读。
            byteOperand = false;
            width = operandBytes;
            immediateBytes = 1;
            allowsLock = true;
        }
        else if (opcode == 0xc3)
        {
            if (locked || operand16) return false; // MOVNTI只定义32/64位内存存储。
            width = (rex & 8) ? 8u : 4u;
            return true;
        }
        else
        {
            return false;
        }
    }
    else if (opcode <= 0x31 && (opcode & 7) <= 1)
    {
        byteOperand = (opcode & 1) == 0; // ADD/OR/ADC/SBB/AND/SUB/XOR，方向必须是r/m目的。
        allowsLock = true;
    }
    else
    {
        switch (opcode)
        {
        case 0x88: case 0x89: case 0xa2: case 0xa3:
            byteOperand = opcode == 0x88 || opcode == 0xa2;
            break;
        case 0xc6: case 0xc7:
            if (group != 0) return false; // 保留MOV组的真实编码，不接纳XBEGIN等其它指令。
            byteOperand = opcode == 0xc6;
            immediateBytes = byteOperand ? 1u : operandBytes == 2 ? 2u : 4u;
            break;
        case 0x80: case 0x81: case 0x83:
            if (group == 7) return false; // CMP不写内存，不能取得页写开窗资格。
            byteOperand = opcode == 0x80;
            immediateBytes = opcode == 0x81 ? (operandBytes == 2 ? 2u : 4u) : 1u;
            allowsLock = true;
            break;
        case 0x86: case 0x87:
            byteOperand = opcode == 0x86; // XCHG内存形式本身为原子交换，不拆成读后写。
            allowsLock = true;
            break;
        case 0xf6: case 0xf7:
            if (group != 2 && group != 3) return false; // 只接NOT/NEG，排除TEST/MUL/DIV。
            byteOperand = opcode == 0xf6;
            allowsLock = true;
            break;
        case 0xfe: case 0xff:
            if (group > 1) return false; // 只接INC/DEC，CALL/JMP/PUSH不属于此写事务。
            byteOperand = opcode == 0xfe;
            allowsLock = true;
            break;
        case 0xc0: case 0xc1: case 0xd0: case 0xd1: case 0xd2: case 0xd3:
            byteOperand = (opcode & 1) == 0; // 移位/旋转只关注编码操作数范围，不猜有效位移次数。
            immediateBytes = opcode == 0xc0 || opcode == 0xc1 ? 1u : 0u;
            break;
        default:
            return false;
        }
    }
    if (locked && !allowsLock) return false;
    width = byteOperand ? 1u : operandBytes;
    return true;
}

// pp沿用VEX/EVEX编码：0=无，1=66，2=F3，3=F2。只接明确写向r/m的存储形式。
bool SimdWriteForm(std::uint64_t opcode, unsigned pp, unsigned vectorBytes,
    bool encodedVector, bool evex, bool rexW, std::uint32_t& width, unsigned& alignment)
{
    alignment = 1;
    switch (opcode) {
    case 0x11: // MOVUPS/UPD、MOVSS/SD；标量形式不能用向量长度扩大写范围。
        if (pp < 2) { width = vectorBytes; return true; }
        if (encodedVector && vectorBytes != 16) return false;
        width = pp == 2 ? 4u : 8u;
        return true;
    case 0x29: case 0x2b: // MOVAPS/APD及MOVNTPS/PD，目标对齐到实际向量宽度。
        if (pp >= 2) return false;
        width = alignment = vectorBytes;
        return true;
    case 0x7f: // MMX MOVQ、MOVDQA/DQU；EVEX的F2形式为MOVDQU8/16。
        if (!pp) { if (encodedVector) return false; width = 8; return true; }
        if (pp == 3 && !evex) return false;
        width = vectorBytes;
        if (pp == 1) alignment = vectorBytes;
        return true;
    case 0xe7: // MOVNTQ / MOVNTDQ，F2/F3不是该存储形式。
        if (pp > 1 || (!pp && encodedVector)) return false;
        width = pp ? vectorBytes : 8u;
        alignment = pp ? width : 1u; // MOVNTQ没有向量存储的16/32/64字节对齐要求。
        return true;
    case 0x13: case 0x17: // MOVLPS/LPD、MOVHPS/HPD，仅64位内存存储。
        if (evex || pp >= 2 || (encodedVector && vectorBytes != 16)) return false;
        width = 8;
        return true;
    case 0xd6: // 66 MOVQ m64,xmm；F2/F3是寄存器转换，不能取得内存写资格。
        if (pp != 1 || (encodedVector && vectorBytes != 16) || (evex && !rexW)) return false;
        width = 8;
        return true;
    case 0x7e: // MOVD/Q m32/64,mm/xmm；F3形式方向相反，是内存读取。
        if (pp > 1 || (encodedVector && (!pp || vectorBytes != 16))) return false;
        width = rexW ? 8u : 4u;
        return true;
    default:
        return false;
    }
}
DWORD ConsumeEncoding(const CONTEXT& context, const NativeInstructionFetch& fetch,
    NativeFrozenWriteDecode& result, NativeImageStringWritePlan* stringPlan)
{
    if (!Canonical(context.Rip)) return ERROR_INVALID_ADDRESS;
    if (!fetch.length || fetch.length > fetch.bytes.size()) return ERROR_INVALID_DATA;
    if (fetch.address != context.Rip) {
        result.gap = NativeFrozenWriteGap::InstructionAddressMismatch;
        return ERROR_INVALID_DATA;
    }
    const auto planned = PlanNativeImageStringWrite(fetch,
        {context.Rip, context.Rdi, context.Rsi, context.Rcx, context.EFlags});
    if (planned.gap == NativeImageStringWriteGap::None) {
        if (stringPlan) *stringPlan = planned;
        // 开页前拒绝全部REP，不把RCX乘宽度或普通TF当作有限迭代保证。
        if (planned.repeat || !planned.writeBytes || planned.instructionBytes != fetch.length) return ERROR_NOT_SUPPORTED;
        result.kind = NativeFrozenWriteKind::StringElement;
        result.writeAddress = planned.writeAddress;
        result.writeBytes = planned.writeBytes;
        result.nextIp = planned.expectedPost.rip;
        return ERROR_SUCCESS;
    }
    std::uint64_t nextRip = 0;
    if (!Add(context.Rip, fetch.length, nextRip) || !Canonical(nextRip) ||
        !Canonical(nextRip - 1)) return ERROR_INVALID_ADDRESS;

    Encoding encoding(fetch);
    bool operand16 = false;
    bool locked = false; // 冻结LOCK前缀，后续必须与实际opcode形式匹配。
    unsigned pp = 0;
    bool legacyMandatory = false;
    std::uint64_t rex = 0, opcode = 0;
    for (;;) {
        if (!encoding.Read(1, opcode)) return ERROR_NOT_SUPPORTED;
        if (opcode >= 0x40 && opcode <= 0x4f) {
            rex = opcode; // 连续REX仅最后一个生效。
        } else if (opcode == 0x66) {
            if (pp > 1) return ERROR_NOT_SUPPORTED;
            operand16 = true;
            pp = 1;
            legacyMandatory = true;
            rex = 0; // legacy前缀之前的REX不再生效。
        } else if (opcode == 0xf0) {
            if (locked) return ERROR_NOT_SUPPORTED;
            locked = true;
            rex = 0; // LOCK属于legacy前缀，之前的REX不生效。
        } else if (opcode == 0xf2 || opcode == 0xf3) {
            if (pp) return ERROR_NOT_SUPPORTED; // 不猜混合mandatory前缀的处理器相关含义。
            pp = opcode == 0xf3 ? 2u : 3u;
            legacyMandatory = true;
            rex = 0;
        } else if (opcode == 0x67 ||
            opcode == 0x26 || opcode == 0x2e || opcode == 0x36 || opcode == 0x3e ||
            opcode == 0x64 || opcode == 0x65) {
            return ERROR_NOT_SUPPORTED;
        } else break;
    }

    bool encodedVector = false, evex = false;
    unsigned vectorBytes = 16;
    unsigned sourceHigh = (rex & 4) ? 8u : 0u;
    bool extended = opcode == 0x0f;
    if (opcode == 0xc5 || opcode == 0xc4 || opcode == 0x62) {
        if (rex || locked || legacyMandatory) return ERROR_NOT_SUPPORTED;
        const auto lead = opcode;
        std::uint64_t first = 0, second = 0, third = 0;
        if (!encoding.Read(1, first)) return ERROR_INVALID_DATA;
        sourceHigh = (first & 0x80) ? 0u : 8u;
        if (lead == 0xc5) {
            second = first; // 二字节VEX隐含0F map、W=0及未扩展地址寄存器。
            rex = 0;
        } else {
            if (!encoding.Read(1, second)) return ERROR_INVALID_DATA;
            if ((first & (lead == 0x62 ? 15u : 31u)) != 1) return ERROR_NOT_SUPPORTED;
            rex = ((first & 0x20) ? 0u : 1u) | ((first & 0x40) ? 0u : 2u) |
                ((second & 0x80) ? 8u : 0u);
        }
        // 存储形式的vvvv保留位必须全1；不接受三操作数/保留编码。
        if ((second & 0x78) != 0x78) return ERROR_NOT_SUPPORTED;
        pp = static_cast<unsigned>(second & 3);
        if (lead == 0x62) {
            evex = true;
            if (!(second & 4) || !encoding.Read(1, third)) return ERROR_NOT_SUPPORTED;
            // 当前事务只接非掩码连续写；z/b、扩展vvvv及保留LL必须符合存储编码。
            if (third & 7) { result.gap = NativeFrozenWriteGap::MaskedEncoding; return ERROR_NOT_SUPPORTED; }
            if ((third & 0x90) || !(third & 8) || (third & 0x60) == 0x60) return ERROR_NOT_SUPPORTED;
            sourceHigh += (first & 0x10) ? 0u : 16u;
            vectorBytes = 16u << ((third >> 5) & 3);
        } else {
            vectorBytes = (second & 4) ? 32u : 16u;
        }
        if (!encoding.Read(1, opcode)) return ERROR_INVALID_DATA;
        encodedVector = extended = true;
    } else if (extended && !encoding.Read(1, opcode)) return ERROR_INVALID_DATA;
    std::uint32_t width = 0; // 由opcode及ModRM组共同确定的真实写宽度。
    unsigned alignment = 1;
    const bool simd = extended && SimdWriteForm(opcode, pp, vectorBytes,
        encodedVector, evex, (rex & 8) != 0, width, alignment);
    if ((encodedVector && !simd) || (simd && locked) || (!simd && pp > 1)) return ERROR_NOT_SUPPORTED;
    if (evex && (opcode == 0x11 || opcode == 0x29 || opcode == 0x2b) &&
        (((pp == 1 || pp == 3) ? 1u : 0u) != ((rex & 8) ? 1u : 0u)))
        return ERROR_NOT_SUPPORTED; // EVEX区分packed/scalar single与double的W位。
    if (evex && opcode == 0xe7 && (rex & 8)) return ERROR_NOT_SUPPORTED; // VMOVNTDQ为EVEX.W0。
    unsigned immediateBytes = 0; // 编码尾部立即数大小，不参与目标地址猜测。
    unsigned sourceRegister = 0;
    std::uint64_t address = 0;
    if (!extended && (opcode == 0xa2 || opcode == 0xa3)) {
        if (!ScalarWriteForm(opcode, false, 0, operand16, rex, locked, width, immediateBytes))
            return ERROR_NOT_SUPPORTED;
        // 地址尺寸固定64位；moffs不受66/REX.W影响。
        if (!encoding.Read(8, address)) return ERROR_INVALID_DATA;
    } else {
        std::uint64_t modrm = 0;
        if (!encoding.Read(1, modrm)) return ERROR_INVALID_DATA;
        const auto mod = static_cast<unsigned>(modrm >> 6);
        const auto rm = static_cast<unsigned>(modrm & 7);
        const auto group = static_cast<unsigned>((modrm >> 3) & 7); // opcode扩展位，不与REX.R合并。
        sourceRegister = group + sourceHigh;
        if (mod == 3 || (!simd && !ScalarWriteForm(opcode, extended, group, operand16, rex, locked, width, immediateBytes)))
            return ERROR_NOT_SUPPORTED;
        if (!simd && extended && opcode == 0xc7 && width == 16) alignment = 16;

        bool hasBase = true, hasIndex = false, ripRelative = false;
        std::uint64_t base = 0, index = 0;
        unsigned displacementBytes = mod == 1 ? 1u : mod == 2 ? 4u : 0u;
        if (rm == 4) {
            std::uint64_t sib = 0;
            if (!encoding.Read(1, sib)) return ERROR_INVALID_DATA;
            const auto baseNumber = static_cast<unsigned>(sib & 7);
            const auto indexNumber = static_cast<unsigned>((sib >> 3) & 7);
            const auto scale = static_cast<unsigned>(sib >> 6);
            // SIB的无基址形式优先于REX.B；REX.X可把无索引编码变为R12。
            hasBase = mod != 0 || baseNumber != 5;
            if (hasBase) base = Register(context, baseNumber + ((rex & 1) ? 8u : 0u));
            else displacementBytes = 4;
            hasIndex = indexNumber != 4 || (rex & 2) != 0;
            if (hasIndex) {
                index = Register(context, indexNumber + ((rex & 2) ? 8u : 0u));
                if (index > ((std::numeric_limits<std::uint64_t>::max)() >> scale))
                    return ERROR_INVALID_ADDRESS;
                index <<= scale;
            }
        } else if (mod == 0 && rm == 5) {
            // 此编码在64位地址模式始终为RIP-relative，REX.B不会选中R13。
            ripRelative = true;
            displacementBytes = 4;
            base = nextRip; // 包括本条完整指令的立即数，不能按ModRM结束位置计算。
        } else {
            base = Register(context, rm + ((rex & 1) ? 8u : 0u));
        }

        std::int64_t displacement = 0;
        if (displacementBytes && !encoding.Displacement(displacementBytes, displacement))
            return ERROR_INVALID_DATA;
        if (evex && displacementBytes == 1) displacement *= width; // EVEX存储使用实际内存tuple的压缩disp8。
        if (!hasBase && !hasIndex && !ripRelative) {
            // 无基址/索引的disp32是符号扩展的绝对地址，不是从零做减法。
            address = static_cast<std::uint64_t>(displacement);
        } else {
            if (!Add(base, index, address) || !Displace(address, displacement, address))
                return ERROR_INVALID_ADDRESS;
        }

        if (immediateBytes) {
            std::uint64_t immediate = 0; // 只消费完整编码，不模拟目标运算或条件写结果。
            if (!encoding.Read(immediateBytes, immediate)) return ERROR_INVALID_DATA;
            // BTS/BTR/BTC imm8由CPU按操作数位宽取模；高位不推进内存地址。
            // 汇编器表示更远的位时已把偏移编码到内存位移，不能在此重复叠加。
        }
    }
    if (!encoding.Finished()) return ERROR_INVALID_DATA;
    if (!NativeImageWriteWidth(width)) return ERROR_INVALID_DATA;
    if (address % alignment) { result.gap = NativeFrozenWriteGap::AlignmentInvalid; return ERROR_INVALID_DATA; }
    std::uint64_t last = 0;
    if (!Canonical(address) || !Add(address, width - 1, last) || !Canonical(last))
        return ERROR_INVALID_ADDRESS;
    result.writeAddress = address;
    result.writeBytes = width;
    result.nextIp = nextRip;
    if (simd && width >= 16) {
        result.kind = NativeFrozenWriteKind::PackedVector;
        result.sourceRegisterIndex = sourceRegister;
    }
    return ERROR_SUCCESS;
}
#endif
} // namespace

NativeFrozenWriteDecode ConsumeFrozenInstruction(const CONTEXT& context,
    const NativeInstructionFetch& fetch, NativeImageStringWritePlan* stringPlan) noexcept
{
    NativeFrozenWriteDecode result;
    if (stringPlan) *stringPlan = {};
#if defined(_M_X64)
    result.gap = NativeFrozenWriteGap::None;
    result.error = ConsumeEncoding(context, fetch, result, stringPlan);
    if (result.error && result.gap == NativeFrozenWriteGap::None) {
        result.gap = result.error == ERROR_INVALID_ADDRESS ? NativeFrozenWriteGap::InvalidAddress :
            result.error == ERROR_INVALID_DATA ? NativeFrozenWriteGap::InvalidEncoding : NativeFrozenWriteGap::UnsupportedEncoding;
    }
#else
    (void)context; (void)fetch;
#endif
    return result;
}

bool ValidNativeImageWriteDecodeEvidence(const NativeImageWriteDecodeEvidence& e,
    std::uint64_t instructionAddress, std::uint64_t faultAddress, DWORD error,
    bool advanceSupported, std::uint64_t writeAddress, std::size_t writeBytes) noexcept
{
    if (e.ip != instructionAddress || e.fetchedBytes > e.instruction.size() ||
        e.instructionLength > e.fetchedBytes || e.beforePrefix.size() > 64 ||
        static_cast<unsigned>(e.gap) > static_cast<unsigned>(NativeFrozenWriteGap::InvalidAddress)) return false;
    for (std::size_t i = e.fetchedBytes; i < e.instruction.size(); ++i) if (e.instruction[i]) return false;
    const bool candidate = e.candidateAddress && NativeImageWriteWidth(e.candidateBytes) &&
        e.candidateAddress <= UINT64_MAX - (e.candidateBytes - 1);
    const bool faultInside = candidate && faultAddress >= e.candidateAddress &&
        faultAddress - e.candidateAddress < e.candidateBytes;
    if ((!candidate && (e.candidateAddress || e.candidateBytes)) ||
        (!advanceSupported && (writeAddress || writeBytes || !error)) ||
        (advanceSupported && (error || e.stage != "image-write-ready" || !faultInside ||
            writeAddress != e.candidateAddress || writeBytes != e.candidateBytes))) return false;
    if (!e.decodeAttempted) {
        if (advanceSupported || candidate || e.gap != NativeFrozenWriteGap::None || !e.beforePrefix.empty() ||
            e.rejectedAddress || e.expectedAllocationBase || e.observedAllocationBase ||
            e.expectedMappingGeneration || e.observedMappingGeneration || e.instructionLength) return false;
        if (e.stage == "image-write-architecture-unsupported") return error == ERROR_NOT_SUPPORTED && !e.fetchAddress && !e.fetchedBytes;
        if (e.stage == "image-write-address-invalid") return error == ERROR_INVALID_ADDRESS && !e.fetchAddress && !e.fetchedBytes;
        if (e.fetchAddress != e.ip) return false;
        if (e.stage == "page-instruction-length-unsupported") return error == ERROR_NOT_SUPPORTED && e.fetchedBytes == 15;
        if (e.stage == "page-instruction-address-overflow") return error == ERROR_INVALID_ADDRESS;
        if (e.stage == "page-instruction-mapping-unreadable") return error == ERROR_NOACCESS;
        if (e.stage == "page-query-instruction-mapping" || e.stage == "page-read-instruction-byte")
            return error != ERROR_SUCCESS && e.fetchedBytes < e.instruction.size();
        return false;
    }
    if (!e.instructionLength || e.fetchAddress != e.ip || e.fetchedBytes != e.instructionLength) return false;
#if defined(_M_X64)
    CONTEXT context{};
    context.Rip = e.ip; context.EFlags = e.flags;
    context.Rax = e.gpr[0]; context.Rcx = e.gpr[1]; context.Rdx = e.gpr[2]; context.Rbx = e.gpr[3];
    context.Rsp = e.gpr[4]; context.Rbp = e.gpr[5]; context.Rsi = e.gpr[6]; context.Rdi = e.gpr[7];
    context.R8 = e.gpr[8]; context.R9 = e.gpr[9]; context.R10 = e.gpr[10]; context.R11 = e.gpr[11];
    context.R12 = e.gpr[12]; context.R13 = e.gpr[13]; context.R14 = e.gpr[14]; context.R15 = e.gpr[15];
    NativeInstructionFetch fetch{};
    fetch.address = e.fetchAddress; fetch.bytes = e.instruction;
    fetch.length = e.instructionLength; fetch.fetchedBytes = e.fetchedBytes;
    const auto decoded = ConsumeFrozenInstruction(context, fetch);
    if (decoded.gap != e.gap || (decoded.error ? candidate :
        (!candidate || decoded.writeAddress != e.candidateAddress || decoded.writeBytes != e.candidateBytes))) return false;
    if (decoded.error && (e.stage != "image-write-decode-rejected" || error != decoded.error)) return false;
    if (e.stage == "image-write-string-prepare-rejected" &&
        (decoded.kind != NativeFrozenWriteKind::StringElement ||
            (error != ERROR_INVALID_DATA && error != ERROR_NOT_SUPPORTED))) return false;
#else
    return false; // 此处没有AMD64上下文重放能力，不伪造已核验解码。
#endif
    const bool mappingFields = e.expectedAllocationBase || e.observedAllocationBase ||
        e.expectedMappingGeneration || e.observedMappingGeneration;
    if (e.stage == "image-write-decode-rejected") return !advanceSupported && !candidate &&
        !e.rejectedAddress && !mappingFields && e.beforePrefix.empty();
    if (e.gap != NativeFrozenWriteGap::None || !candidate) return false;
    if (e.stage == "image-write-fault-outside-operand") return !advanceSupported && !faultInside &&
        error == ERROR_INVALID_DATA && !e.rejectedAddress && !mappingFields && e.beforePrefix.empty();
    if (!faultInside || e.beforePrefix.size() > e.candidateBytes) return false;
    if (e.stage == "image-write-destination-page-missing" || e.stage == "image-write-allocation-mismatch" ||
        e.stage == "image-write-generation-mismatch" || e.stage == "image-write-mapping-ledger-rejected") {
        if (advanceSupported || error != ERROR_NOT_SUPPORTED || !e.beforePrefix.empty() || e.rejectedAddress < e.candidateAddress ||
            e.rejectedAddress - e.candidateAddress >= e.candidateBytes) return false;
        if (e.stage == "image-write-destination-page-missing") return !e.observedAllocationBase && !e.observedMappingGeneration &&
            (e.rejectedAddress != e.candidateAddress ? e.expectedAllocationBase != 0 :
                (!e.expectedAllocationBase && !e.expectedMappingGeneration));
        if (e.stage == "image-write-allocation-mismatch") return e.expectedAllocationBase &&
            e.observedAllocationBase && e.expectedAllocationBase != e.observedAllocationBase;
        if (e.stage == "image-write-generation-mismatch") return e.expectedAllocationBase &&
            e.expectedAllocationBase == e.observedAllocationBase && e.expectedMappingGeneration != e.observedMappingGeneration;
        return e.expectedAllocationBase && e.expectedAllocationBase == e.observedAllocationBase &&
            e.expectedMappingGeneration == e.observedMappingGeneration;
    }
    if (e.rejectedAddress || mappingFields) return false;
    if (e.stage == "image-write-before-read-failed") return !advanceSupported && error;
    if (!e.beforePrefix.empty()) return false;
    if (e.stage == "image-write-before-allocation-failed") return !advanceSupported && error == ERROR_NOT_ENOUGH_MEMORY;
    if (e.stage == "image-write-string-prepare-rejected") return !advanceSupported && error;
    return e.stage == "image-write-ready" && advanceSupported;
}

} // namespace ks::cli::behavior_analysis::control
