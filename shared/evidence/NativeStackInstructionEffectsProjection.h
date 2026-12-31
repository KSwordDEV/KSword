#pragma once
// decoder16: independent XMM snapshot v1, full observed XMM0..15, store op50/51,
// scope2=observed scalar and SSE2 state only (no AVX/XSTATE/source authentication).
// Full 16B sse2Write/sse2SlotWrites are separate from legacy 8B write/slotWrites.
// 显式15追加旋转op46..49；JSON字段沿用14，masked count保留于plan.source.value。
// flags掩码、原pre/post、整宽RMW及scope由strict完整重算；旧1..14不升级。
// 显式decoder14：plan.immediateMultiplier必存(null或规范u64字符串)，69/6B使用原Imul操作。
// strict从原字节重算第三操作数；旧1..13禁止新增字段，不补解释旧Unsupported。

#include "EvidenceJson.h"
#include "../../KswordCLI/BehaviorAnalysis/Control/NativeStackInstructionEffects.h"

namespace Ksword::Evidence {

// 输入自持有 evidence，输出供 v2 facts 外层使用的独立正文；不输出或重解释 v1。
// 正文保留完整原 pre/post 快照、plan 和派生效果，不借用外部对象寿命。
// input.decoderRevision="2" 为 ADC/SBB 修订；旧字段缺失仅按 Legacy 解码，
// 重新序列化旧正文仍省略该字段，Unsupported 不升级为新支持。
// 修订 "3" 为标量内存算术；Carry 的内存 Unsupported 保持原义。所有修订
// 均重算原精确范围和完整效果，原样透传给整体 Facts/Replay。
// 修订 "4" 仅新增寄存器 XCHG 及其 NOP 别名；旧修订不接纳新操作枚举。
// 修订 "12" 只补齐SHL/SHR/SAR计数语义，不增字段或操作号；旧1..11原样重算。
// 修订 "13" 追加MOVDQU/MOVDQA load/register op44/45、XmmRegister kind4和
// evaluation.verificationScope：0原已观察标量状态；1仅栈相关状态/XMM未观察。
// postMatches在scope1下不表示完整CPU/XSTATE或向量结果/源值已验证；旧1..12不增字段。
// 容器计数无效或分配失败可抛异常；调用方负责原归档事务的失败处理。
JsonValue NativeStackInstructionEffectsDocument(
    const ks::cli::behavior_analysis::control::NativeStackEffectEvidence& evidence);

// 输入不可信正文，严格核对字段、类型、规范十进制字符串及小写字节编码；
// 即使 JsonValue 为手工构造，也拒绝重复键。重算 plan、resolve 和 post 比较，
// 要求全正文等价后输出自持有值；失败清空 output。
// 解码成功只表示原始值与派生结论严格一致，负结果也可合法读回；不提供原
// owner 证明、ledger 帧、实际写入凭据或目标合法性结论。整体 v2 Facts/Replay
// 仍须把正文逐项绑定原 FrozenFacts（含真实 EFLAGS）、回执和有序前缀。
// resourceFailure 可选输出本地分配/容量失败；整体 decoder 必须将其保留为 Unknown。
bool DecodeNativeStackInstructionEffectsDocument(const JsonValue& document,
    ks::cli::behavior_analysis::control::NativeStackEffectEvidence& output,
    bool* resourceFailure = nullptr) noexcept;

} // namespace Ksword::Evidence
