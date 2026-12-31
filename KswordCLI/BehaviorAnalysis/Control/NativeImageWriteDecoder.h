#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <cstdint>
#include <array>
#include <string>
#include <vector>
#include "NativeImageStringWriteInstruction.h"

namespace ks::cli::behavior_analysis::control {
struct NativeInstructionFetch;

enum class NativeFrozenWriteKind { Scalar, PackedVector, StringElement };
enum class NativeFrozenWriteGap {
    None, InvalidInput, InstructionAddressMismatch, InvalidEncoding, UnsupportedEncoding,
    MaskedEncoding, AlignmentInvalid, InvalidAddress
};
// 仅为冻结输入的确定性解码结果，不认证采集来源、实际执行或内存写成功。
struct NativeFrozenWriteDecode {
    DWORD error = ERROR_NOT_SUPPORTED;
    NativeFrozenWriteGap gap = NativeFrozenWriteGap::UnsupportedEncoding;
    NativeFrozenWriteKind kind = NativeFrozenWriteKind::Scalar;
    std::uint64_t writeAddress = 0, nextIp = 0;
    std::uint32_t writeBytes = 0;
    unsigned sourceRegisterIndex = 0; // 仅PackedVector有效，含REX/VEX/EVEX源扩展位。
};

// 同一写AV中的原始输入与失败位置。candidate只描述解码结果，不授予开页资格。
// GPR按RAX,RCX,RDX,RBX,RSP,RBP,RSI,RDI,R8..R15顺序保存。
struct NativeImageWriteDecodeEvidence {
    std::string stage;
    std::uint64_t ip = 0, fetchAddress = 0;
    std::uint32_t flags = 0, fetchedBytes = 0, instructionLength = 0;
    std::array<std::uint64_t, 16> gpr{};
    std::array<std::uint8_t, 15> instruction{};
    bool decodeAttempted = false;
    NativeFrozenWriteGap gap = NativeFrozenWriteGap::None;
    std::uint64_t candidateAddress = 0;
    std::uint32_t candidateBytes = 0;
    std::uint64_t rejectedAddress = 0, expectedAllocationBase = 0, observedAllocationBase = 0;
    std::uint64_t expectedMappingGeneration = 0, observedMappingGeneration = 0;
    std::vector<std::uint8_t> beforePrefix; // RPM实际返回的前缀；失败时不作为正式before。
    bool operator==(const NativeImageWriteDecodeEvidence&) const = default;
};

[[nodiscard]] bool ValidNativeImageWriteDecodeEvidence(const NativeImageWriteDecodeEvidence& evidence,
    std::uint64_t instructionAddress, std::uint64_t faultAddress, DWORD error,
    bool advanceSupported, std::uint64_t writeAddress, std::size_t writeBytes) noexcept;

// 单目标标量及非掩码SIMD存储的真实操作数宽度；不是采集数量或缓冲区上限。
inline constexpr bool NativeImageWriteWidth(std::uint64_t bytes) noexcept
{
    return bytes == 1 || bytes == 2 || bytes == 4 || bytes == 8 ||
        bytes == 16 || bytes == 32 || bytes == 64;
}

// 唯一EA/SIB/位移/宽度解码实现。context是原完整AMD64 GPR/flags；fetch.length须为精确
// 单条长度且fetch.address==context.Rip。不读进程，不接fault地址，不执行任何指令字节。
// 原映像入口和栈入口共同消费此函数；保留原编码/REP/地址尺寸/段前缀拒绝范围。
[[nodiscard]] NativeFrozenWriteDecode ConsumeFrozenInstruction(const CONTEXT& context,
    const NativeInstructionFetch& fetch, NativeImageStringWritePlan* stringPlan = nullptr) noexcept;
} // namespace ks::cli::behavior_analysis::control
