#pragma once

#include "NativeStackInstructionEffects.h"

namespace ks::cli::behavior_analysis::control {

// 内存 XCHG 的 ISA 语义是隐式锁定的读改写；这不是普通 MOV。
// 此分类不证明跨线程先后、系统内存版本、恶意行为或实际完成。
// 只识别共享 decoder 已求址的内存目的/寄存器源 XCHG 计划。
// 原字节、前缀和修订必须由 PlanNativeStackInstructionEffects 负责认证；
// 外来 JSON 或手工 plan 不能以本函数返回值取得解码/完成资格。
[[nodiscard]] NativeStackMemoryExchangeAtomicity ClassifyNativeStackMemoryExchangeAtomicity(
    const NativeStackEffectPlan& plan) noexcept;

// 阶段二的独立交换效果：原内存值进入寄存器，原寄存器值进入完整内存目的。
// 复用原 Plan/Snapshot/Resolution，不另建 decoder、采集器、帧账或完成窗口。
// 调用者先从精确原字节重算 plan；随后仍须走原 Evaluate 的全 GPR、flags、
// 完整写后窗口比较，以及 Facts 的原 owner/事件/Into/生命周期校验。
// 缺任一源值时不从 post 反填；保留具体 gap，不返回半完成的肯定效果。
[[nodiscard]] NativeStackEffectResolution ResolveNativeStackMemoryExchangeEffects(
    const NativeStackEffectPlan& plan, const NativeStackEffectSnapshot& pre) noexcept;

} // namespace ks::cli::behavior_analysis::control
