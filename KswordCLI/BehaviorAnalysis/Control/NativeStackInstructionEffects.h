#pragma once

#include "NativeStackInstructionFacts.h"

namespace ks::cli::behavior_analysis::control {

// 仅定义 v2 语义，不用于重新解释 v1 的 Unsupported 回执。
// Legacy 解码修订保持原 v2 范围；Carry 修订仅新增寄存器 ADC/SBB。
// MemoryArithmetic 修订新增同一标量算术集合的内存形式，不增加操作枚举。
// RegisterExchange 修订新增寄存器 XCHG；内存 XCHG 的隐式锁语义不在此范围。
// Conditional 修订新增 flags 条件 Jcc、CMOVcc、SETcc，并保留修订 4 的全部能力。
// NearJump 修订新增 rel8/rel32 及 r/m64 近 JMP；尾跳转不创建或消费 CALL 帧。
// MemoryExchange 修订新增无显式 LOCK 前缀的内存 XCHG，ISA 隐式锁定单独分类。
// ByteSwap 修订新增 BSWAP r32/r64，含 ESP/RSP；无内存写，不创建 CALL 帧。
// MixedByteSwap 仅放开 66+REX.W 的 BSWAP r64；旧修订及混合栈宽度不变。
// ExtendedLoads 新增 MOVZX/MOVSX 的 byte/word 源、REX.W MOVSXD、0F1F NOP
// 和精确 ENDBR64，以及双操作数 IMUL。NOP/ENDBR 只核 GPR/flags，
// 不据此确认 CET 保护状态；IMUL 对未定义 flags 不作结果声明。
// 旧修订10/11的SHL/SHR/SAR仅支持掩码后1..位宽减1，精确保留其flags分类。
// LOOP组与JCXZ支持原RCX及67选择的ECX；前者减计数器而不改flags，后者只读。
// DirectionFlags 仅追加无前缀 CLD/STD：改变 DF，其余已观察架构位保持。
// ShiftCounts（显式修订12）补齐上述三种移位的全部掩码后计数；旧1..11不重解释。
// 零计数flags保持，但目的仍写回：r32清高半，内存保留全宽同值RMW及post核验。
// 非零SHL/SHR计数>=位宽时CF未定义；SAR保持确定的符号填充和最后移出位。
// VectorLoads（显式13）仅追加legacy SSE2 MOVDQU/MOVDQA的load与寄存器搬运。
// 只核已观察GPR/RIP/flags及无栈写语义；XMM/XSTATE未观察，不授向量源值资格。
// ImmediateMultiply（显式14）追加69/6B三操作数IMUL；旧1..13不重解释。
// 复用Imul操作，immediateMultiplier明确区分双/三操作数，不读取旧目的作乘数。
// Rotates（显式15）完整追加ROL/ROR/RCL/RCR普通标量族；旧1..14不重解释。
// source.value保留masked count，Resolve另计算有效环计数；OF只由masked count==1定义。
// 输入输出均为自持有纯值；本模块不读取目标、不取得控制权，也不调用 owner。
// 支持标量 near CALL/RET、NOP、PUSH/POP（64 位及 66-16 位）、无前缀 LEAVE64、
// MOV（寄存器、立即数、标量读写）、LEA，以及整数算术；修订 3 支持内存
// 目的的读改写和寄存器目的的内存源，CMP/TEST 的内存操作数只读。
// 不覆盖显式 F0 LOCK、段/flags 栈操作、REP、其它向量算术或权限变化。
// 最多解析一个 66、一个 67 和末尾一个 REX；无用途的地址前缀及未实现的
// 混合栈宽度组合保持 Unknown。
enum class NativeStackEffectOperation {
    Unsupported, Call, Ret, Nop, Push, Pop, Leave, Mov, Lea,
    Add, Sub, And, Or, Xor, Cmp, Test, Inc, Dec, Neg, Not, Adc, Sbb, Xchg,
    Jcc, Cmovcc, Setcc, Jmp, Bswap,
    MovzxByte, MovzxWord, MovsxByte, MovsxWord, Movsxd, Imul, SignHigh, Shl, Shr, Sar,
    Loop, Loope, Loopne, Jcxz, Cld, Std, MovdquLoadOrCopy, MovdqaLoadOrCopy,
    Rol, Ror, Rcl, Rcr, MovdquStore, MovdqaStore
};
// XmmRegister不索引GPR；只描述原编码身份，不包含值或源验证声明。
enum class NativeStackEffectOperandKind { None, Register, Immediate, Memory, XmmRegister };
enum class NativeStackEffectAddressPhase { Pre, AfterPopIncrement };
// 仅为内存 XCHG 的 ISA 属性；不替代原 owner 完成或跨线程排它证明。
enum class NativeStackMemoryExchangeAtomicity { Unknown, ImplicitLocked };

struct NativeStackEffectOperand {
    NativeStackEffectOperandKind kind = NativeStackEffectOperandKind::None;
    unsigned registerIndex = 0; // Register为GPR；XmmRegister为XMM编码索引。
    unsigned registerShift = 0; // 高字节寄存器为 8，其余为 0。
    std::uint64_t value = 0; // 编码立即数或有效地址；Resolve 按操作数宽度截取。
    NativeStackEffectAddressPhase addressPhase = NativeStackEffectAddressPhase::Pre;
    bool operator==(const NativeStackEffectOperand&) const = default;
};

// 同一原事件采集的寄存器、真实 EFLAGS 与操作数字节；完整性单独标记。
struct NativeStackEffectSnapshot {
    NativeEventKey event;
    NativeStackRegisters registers;
    std::uint32_t flags = 0; // 保留原 EFLAGS，包括调试交付相关位。
    bool registersComplete = false;
    bool flagsComplete = false;
    // 标量源/目的或revision13完整16B只读源，最多两个既有8B窗口。
    std::array<NativeStackMemoryBytes, 2> memory{};
    std::size_t memoryCount = 0;
    std::optional<NativeStackXmmFacts> xmm; // decoder16 snapshot field version1.
};
// 第一阶段输入：原 pre 快照和精确指令字节；第二阶段补齐 pre 内存窗口。
struct NativeStackEffectInput {
    bool nativeAmd64 = false;
    NativeStackEffectSnapshot pre;
    std::array<std::uint8_t, 15> instruction{};
    std::size_t instructionBytes = 0; // 精确指令长度，不是缓冲区容量。
    // 原旧 v2 正文缺字段时固定 Legacy；新采集在原 Capture 显式选择修订。
    unsigned decoderRevision = NativeStackEffectDecoderNearJump;
};

// 解码输出：操作数、求址阶段及采集范围；不包含现场读取或执行资格。
struct NativeStackEffectPlan {
    NativeStackGap gap = NativeStackGap::InstructionUnsupported;
    NativeStackEffectOperation operation = NativeStackEffectOperation::Unsupported;
    std::size_t instructionBytes = 0;
    unsigned operandBytes = 0;
    unsigned addressBits = 64;
    std::uint64_t nextIp = 0;
    std::uint64_t stackIncrement = 0;
    NativeStackEffectOperand destination;
    NativeStackEffectOperand source;
    // 修订 5 起正文新增：条件指令的原 opcode 低四位；非条件操作保持缺值。
    std::optional<unsigned> conditionCode;
    std::array<NativeStackReadRange, 2> preReads{};
    std::array<NativeStackReadRange, 2> postReads{};
    std::size_t preReadCount = 0;
    std::size_t postReadCount = 0;
    // 修订 7 起持久化；其它操作和所有旧修订保持 Unknown，不改变旧字段集合。
    NativeStackMemoryExchangeAtomicity memoryExchangeAtomicity = NativeStackMemoryExchangeAtomicity::Unknown;
    // 仅revision14正文必存：69/6B的第二源，符号扩展并截为operandBytes；其它为null。
    std::optional<std::uint64_t> immediateMultiplier;
};

enum class NativeStackEffectStage { BeforeRead, BeforeWrite, AfterWrite, Final };
// RSP 的中间值及生效时机，供帧账按顺序判断槽是否已被放弃。
struct NativeStackEffectSpTransition {
    std::uint64_t value = 0;
    NativeStackEffectStage stage = NativeStackEffectStage::Final;
    bool operator==(const NativeStackEffectSpTransition&) const = default;
};
// 单条标量指令的完整写操作数；与各 live 返回槽分别求交叠。
struct NativeStackEffectWrite {
    std::uint64_t address = 0;
    std::size_t bytes = 0;
    std::array<std::uint8_t, 8> before{}; // 原 pre 目的字节，保留同值写的前像。
    std::array<std::uint8_t, 8> expected{}; // 按指令语义计算的完整写值。
};
// 第二阶段输出：全部预期寄存器、flags 分类、写值和有序 RSP 变化。
struct NativeStackSse2Write {
    std::uint64_t address = 0;
    NativeStackXmmValue before{}, expected{}; // Always full 16B, separate from scalar write.
};
struct NativeStackEffectResolution {
    NativeStackGap gap = NativeStackGap::InstructionUnsupported;
    NativeStackRegisters expectedRegisters;
    std::uint32_t expectedFlags = 0;
    // CF/PF/AF/ZF/SF/OF 按指令分类；DF/IF/IOPL 等未受影响位保持并比较。
    // TF/RF 和保留位仅作原始诊断，不进入比较掩码。
    std::uint32_t flagsDefinedMask = 0;
    std::uint32_t flagsPreservedMask = 0;
    std::uint32_t flagsUndefinedMask = 0;
    std::uint32_t gprWriteMask = 0; // 解释写目标；实际校验仍比较全部 16 个 GPR。
    // 固定容量表达当前 ISA 的阶段效果上界，不是样本/历史数量限制。
    std::array<NativeStackEffectSpTransition, 3> spTransitions{};
    std::size_t spTransitionCount = 0;
    std::optional<NativeStackEffectWrite> write;
    std::optional<std::uint64_t> transferTarget;
    std::optional<std::uint64_t> returnSlot;
    std::optional<std::array<NativeStackXmmValue, 16>> expectedXmm;
    std::optional<NativeStackSse2Write> sse2Write;
};
// 第三阶段输出：保留重算计划/效果及完整 post 比较的失败原因。
struct NativeStackEffectEvaluation {
    NativeStackEffectPlan plan;
    NativeStackEffectResolution resolved;
    NativeStackGap gap = NativeStackGap::InstructionUnsupported;
    // 仅表示verificationScope内已观察值一致；不认证完成、来源、实际写入、帧或owner窗口。
    bool postMatches = false;
    // 仅revision13正文新增字段；不是完整CPU/XSTATE验证或向量内容传播见证。
    enum class VerificationScope { ObservedScalarState, StackRelatedStateOnlyVectorUnobserved, ObservedScalarAndSse2State };
    VerificationScope verificationScope = VerificationScope::ObservedScalarState;
};
// 自持有正文：原输入、原 post 及待严格重算对照的派生结果。
struct NativeStackEffectEvidence {
    NativeStackEffectInput input;
    NativeStackEffectSnapshot post;
    NativeStackEffectEvaluation evaluation;
};

// 从原 FrozenFacts/PreFacts 复制 CPU 输入；含真实 flags，不合成缺失位。
// 事件字符串复制可能分配，调用方在原事实事务内处理失败。
NativeStackEffectSnapshot NativeStackEffectSnapshotFromFrozen(const NativeStackFrozenFacts& frozen);
NativeStackEffectInput NativeStackEffectInputFromPre(const NativeStackPreFacts& pre);

// 阶段一：输入原指令和 pre 寄存器，输出精确 pre/post 范围，无需操作数字节。
// 目的的 pre 范围是 before-image，不是 CPU 的架构读操作。
// LEA 的 source 是计算后 EA 的 Immediate，不请求内存读取。
NativeStackEffectPlan PlanNativeStackInstructionEffects(const NativeStackEffectInput& input) noexcept;
// 阶段二：重算 plan，消费完整、绑定原事件的 pre 窗口，输出确定性效果。
// 内存 PUSH 源和 POP 目的必须来自真实采集，不以默认零值补齐。
NativeStackEffectResolution ResolveNativeStackInstructionEffects(const NativeStackEffectInput& input) noexcept;
// 阶段三：输入原 pre/post，重算前两阶段并比较全部 GPR、RIP、定义/保持的
// flags 和完整写后窗口；支持同值写，结果仍只是 CPU 值一致性。
NativeStackEffectEvaluation EvaluateNativeStackInstructionEffects(
    const NativeStackEffectInput& input, const NativeStackEffectSnapshot& post) noexcept;

// 单个原 ledger 帧的分类输出；调用方负责应用清退，不能据此新建帧。
struct NativeStackEffectFrameDisposition {
    NativeStackGap gap = NativeStackGap::FrameUnproven;
    bool aliveAtWrite = false;
    bool aliveAfter = false;
    bool consumedByRet = false; // RET 精确消费当前槽，不代表目标合法。
    std::optional<bool> differsFromCallReturn; // 无可信对应 CALL 时保持缺值。
    std::uint64_t overlapAddress = 0; // 实际写操作数与槽的交叠起点。
    std::size_t overlapBytes = 0; // 零表示无交叠，不表示指令没有写操作。
};
// 输入帧必须来自调用方有序原 ledger，同时传入带 owner 窗口证明的原 pre/post。
// 输出区域身份/边界及各 RSP 阶段下的存活和交叠分类；不从 JSON 创建、复活或
// 清退 CALL 帧，也不自行认证生命周期来源。
// POP 在内存目的写入前递增 RSP；即使最终 RSP 回落，被消费帧也不再存活。
// consumedByRet 仅对应 pre-RSP 精确匹配槽。原 ledger 仍须检查最年轻帧、
// 负责清退，并在返回偏移或跳过外层槽时使外层帧失效；缺 CALL 保持 Unknown。
// v2 同时绑定 FrozenFacts 的真实 flags/完整性；即使绑定成功，帧资格仍需
// 来自完整有序前缀，不能仅靠本 helper 的 CPU 一致性结论。
NativeStackEffectFrameDisposition ClassifyNativeStackEffectFrame(
    const NativeStackFrameFact& frame, const NativeStackPreFacts& pre,
    const NativeStackPostFacts& post, const NativeStackEffectEvidence& evidence) noexcept;

} // namespace ks::cli::behavior_analysis::control
