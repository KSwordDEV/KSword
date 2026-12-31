#pragma once

#include "EvidenceJson.h"
#include "../../KswordCLI/BehaviorAnalysis/Control/NativeStackInstructionFacts.h"
#include "../../KswordCLI/BehaviorAnalysis/Control/NativeStackVectorWriteEffects.h"

namespace Ksword::Evidence {

// 按 result.semanticVersion 输出 v1 原正文或含真实 flags/effects 的 v2 正文。
// 显式 vectorWriteRevision=1/2 保留动态捕获及各自原范围语义；vectorEffects 为独立可选正文，
// 与标量 effects 互斥。旧无修订/无向量字段的字段集合和 ISA 解释保持原样。
// 原owner冻结的单指令原始事实与派生事实的共同正文；不读现场、不获取控制资格。
// 此投影不认证外部JSON，也不以正文生成成功代替raw-native刷盘或历史生命周期核验。
JsonValue NativeStackInstructionDocument(
    const ks::cli::behavior_analysis::control::NativeStackFactResult& result);

// Full original vector input and all derived bytes/intersections; no frame authority.
JsonValue NativeStackVectorWriteDocument(
    const ks::cli::behavior_analysis::control::NativeStackVectorWriteEvidence& evidence);

} // namespace Ksword::Evidence
