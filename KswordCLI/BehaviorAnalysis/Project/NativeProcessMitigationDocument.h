#pragma once

#include "../Control/NativeProcessMitigations.h"
#include "../../../shared/evidence/EvidenceJson.h"

namespace Ksword::BehaviorAnalysis {

// 输入原owner冻结快照，输出唯一格式；null指针保留旧档完全没有可选字段的语义。
Evidence::JsonValue NativeProcessMitigationDocument(
    const ks::cli::behavior_analysis::control::NativeProcessMitigationSnapshot& snapshot);
Evidence::JsonValue WithNativeProcessMitigations(const Evidence::JsonValue& document,
    const std::shared_ptr<const ks::cli::behavior_analysis::control::NativeProcessMitigationSnapshot>& snapshot);

// 输入原native完整正文，校验可选快照的全部类型/状态/派生位及原owner、强进程绑定。
// 不查询系统；旧档缺字段返回true；结构合法与SHA均不认证生产者或保护检查失败。
bool ValidateNativeProcessMitigationExtension(const Evidence::JsonValue& document);

// strict已校验扩展后，仅给原格式校验器投递去除可选字段的副本；原归档正文不改变。
Evidence::JsonValue WithoutNativeProcessMitigations(const Evidence::JsonValue& document);

} // namespace Ksword::BehaviorAnalysis
