#pragma once

#include "../Control/NativeImageWriteProtection.h"
#include "../../../shared/evidence/EvidenceJson.h"

namespace Ksword::BehaviorAnalysis {

// 序列化同一原停点冻结的保护回执；null表示旧档或本次没有该事实。
Evidence::JsonValue NativeImageWriteProtectionDocument(const std::optional<
    ks::cli::behavior_analysis::control::NativeImageWriteProtectionObservation>& observation);

// 严格读取可空回执，并绑定原写序号、强线程身份和真实写范围；不授予控制资格。
bool ReadNativeImageWriteProtectionDocument(const Evidence::JsonValue* document,
    std::uint64_t sequence, DWORD tid, std::uint64_t threadCreation, std::uint64_t address,
    std::uint32_t bytes, std::optional<ks::cli::behavior_analysis::control::NativeImageWriteProtectionObservation>& out);

Evidence::JsonValue NativeImageWriteRestorationDocument(const std::optional<
    ks::cli::behavior_analysis::control::NativeImageWriteRestoration>& restoration);
// 缺失/null保留旧档缺证；新字段一旦出现必须完整核验，不借clean推exact。
bool ReadNativeImageWriteRestorationDocument(const Evidence::JsonValue* document,
    std::optional<ks::cli::behavior_analysis::control::NativeImageWriteRestoration>& out);

} // namespace Ksword::BehaviorAnalysis
