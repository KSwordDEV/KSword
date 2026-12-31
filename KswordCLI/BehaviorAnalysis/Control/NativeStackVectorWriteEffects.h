#pragma once

#include "NativeStackInstructionFacts.h"
#include "NativeStepRuntime.h"
#include "NativeImageWriteDecoder.h"

#include <span>

namespace ks::cli::behavior_analysis::control {

// 独立纯值扩展，不改变旧effects修订/Unsupported或原帧账。
enum class NativeStackVectorWriteGap {
    None, NotVectorStore, UnsupportedEncoding, MaskedEncoding, AlignmentInvalid,
    DecoderUnavailable, DecoderBindingMismatch, InvalidIdentity, IncompleteRegisters,
    CompletionUnproven, CpuResultMismatch, StackContinuityUnknown, OutsideCurrentStack,
    BeforeBytesUnavailable, AfterBytesUnavailable, SnapshotBindingMismatch, ConflictingBytes,
    SourceRegisterIncomplete, SourceResultMismatch, FrameUnproven, ResourceFailure, UnsupportedRevision
};
inline constexpr unsigned NativeStackVectorWriteRevision = NativeStackVectorWriteCurrent;

// 由DecodeNativeStackVectorWrite从原pre重算；仅解码值，不认证采集或执行。
// 无fault地址/外部success声明。Plan始终重算并比较，回执不能替代原pre和owner完成证明。
struct NativeStackVectorDecodeReceipt {
    NativeEventKey event;
    NativeStackRegisters registers;
    NativeInstructionFetch fetch;
    std::uint64_t writeAddress = 0, nextIp = 0;
    std::uint32_t writeBytes = 0, error = ERROR_NOT_SUPPORTED;
    NativeFrozenWriteGap decodeGap = NativeFrozenWriteGap::UnsupportedEncoding;
    NativeFrozenWriteKind kind = NativeFrozenWriteKind::Scalar;
    unsigned sourceRegisterIndex = 0;
};

struct NativeStackVectorWritePlan {
    NativeStackVectorWriteGap gap = NativeStackVectorWriteGap::UnsupportedEncoding;
    std::uint64_t address = 0, nextIp = 0;
    std::size_t bytes = 0;
    unsigned sourceRegisterIndex = 0; // 原编码XMM/YMM/ZMM索引，不是GPR索引。
    std::uint32_t decoderError = ERROR_NOT_SUPPORTED;
};

// 单条store完整目的快照，可由多个原8字节读取块拼合；不把旧8字节count改成64越界使用。
// 动态容器不设采样/历史/帧数上限。complete与request/event必须来自原owner实际读取回执。
struct NativeStackVectorMemoryBytes {
    NativeEventKey event;
    std::string requestId;
    std::uint64_t address = 0;
    std::vector<std::uint8_t> bytes;
    bool complete = false;
};
struct NativeStackVectorSourceBytes {
    NativeEventKey event;
    unsigned registerIndex = 0;
    // 完整原源寄存器的低store-width字节，不接受用post目的反填的“源”。
    std::vector<std::uint8_t> bytes;
    bool complete = false;
};
struct NativeStackVectorWriteInput {
    NativeStackPreFacts pre;
    NativeStackPostFacts post;
    NativeStackVectorDecodeReceipt decoded;
    std::vector<NativeStackVectorMemoryBytes> before, after;
    // 当前NativeStackRegisters只有GPR，缺XSTATE不造零。无源仍可保守报告原完成窗口的
    // store及完整目的变化，但sourceVerified=false，不能声称已验证源值/字节传播。
    std::optional<NativeStackVectorSourceBytes> source;
};
struct NativeStackVectorByteChange {
    std::size_t offset = 0;
    std::uint8_t before = 0, after = 0;
};
struct NativeStackVectorStoreFact {
    NativeEventKey fromEvent, completedEvent;
    std::uint64_t address = 0;
    std::vector<std::uint8_t> before, after; // 全写操作数，包含未变字节和同值store。
    std::vector<NativeStackVectorByteChange> changes; // 所有变化位置，不截断。
    bool actualStoreCompleted = false;
    bool sourceVerified = false;
    std::optional<std::vector<std::uint8_t>> expectedFromSource;
};
struct NativeStackVectorSlotIntersection {
    NativeStackFrameFact frame; // 调用方有序原ledger提供的live帧，不从地址重建CALL。
    NativeStackVectorWriteGap gap = NativeStackVectorWriteGap::FrameUnproven;
    std::uint64_t address = 0;
    std::size_t bytes = 0;
    std::vector<std::uint8_t> before, after; // 仅相交部分，完整写值在store。
    bool frameAliveAtWrite = false;
    // 不声明RET跳转、恶意、槽外未捕获字节或CALL返回地址是否已被改变。
};
// Qt调用方的slots关键字宏不能吞掉纯值成员名；仅声明期间屏蔽，随后恢复原宏。
#pragma push_macro("slots")
#undef slots
struct NativeStackVectorWriteResult {
    NativeStackVectorWriteGap gap = NativeStackVectorWriteGap::UnsupportedEncoding;
    NativeStackVectorWritePlan plan;
    std::uint32_t originalDecoderError = ERROR_NOT_SUPPORTED;
    std::optional<NativeStackVectorStoreFact> store;
    std::vector<NativeStackVectorSlotIntersection> slots; // 输入全部live帧逐个分类，无固定数量上限。
};
#pragma pop_macro("slots")

struct NativeStackVectorWriteEvidence {
    NativeStackVectorWriteInput input;
    NativeStackVectorWriteResult result;
};

// 原pre的完整GPR、IP、字节及精确长度直接进入唯一ConsumeFrozenInstruction，不读进程。
[[nodiscard]] NativeStackVectorDecodeReceipt DecodeNativeStackVectorWrite(const NativeStackPreFacts& pre) noexcept;
// packed类别/源寄存器/EA/SIB/disp/压缩disp均来自同一decoder；传入回执逐字段核对重算。
// scalar SIMD和其它标量保持NotVectorStore，不能用本结果覆盖原标量事实或旧Unknown。
[[nodiscard]] NativeStackVectorWritePlan PlanNativeStackVectorWrite(
    const NativeStackPreFacts& pre, const NativeStackVectorDecodeReceipt& decoded) noexcept;
[[nodiscard]] NativeStackVectorWritePlan PlanNativeStackVectorWrite(const NativeStackPreFacts& pre) noexcept;
// 同条完成、原强身份/Into/DR6、CPU不变语义、栈映射连续性和全部原前后字节齐才给正store。
// liveFrames由原ledger在本条执行前提供；不创建/消费/复活帧，不改变旧分析，调用者须保存原input。
[[nodiscard]] NativeStackVectorWriteResult AnalyzeNativeStackVectorWrite(
    const NativeStackVectorWriteInput& input, std::span<const NativeStackFrameFact> liveFrames) noexcept;

} // namespace ks::cli::behavior_analysis::control
