#pragma once

#include "../Control/NativeImageStoreEvidence.h"
#include "../../../shared/evidence/EvidenceJson.h"

namespace Ksword::BehaviorAnalysis {

Evidence::JsonValue NativeImageWriteLayoutDocument(const std::optional<
    ks::cli::behavior_analysis::control::NativeImageWriteLayout>& layout);
bool ReadNativeImageWriteLayoutDocument(const Evidence::JsonValue& document, std::optional<
    ks::cli::behavior_analysis::control::NativeImageWriteLayout>& layout);
Evidence::JsonValue NativeImageStoreAnalysisDocument(
    const ks::cli::behavior_analysis::control::NativeImageStoreAnalysis& analysis, std::uint32_t revision = 2);
Evidence::JsonValue NativeImageWriteDecodeEvidenceDocument(
    const ks::cli::behavior_analysis::control::NativeImageWriteDecodeEvidence& evidence);
// 缺字段保留旧档未知；存在时按原观察重放解码，不从参考文件补现场。
bool ReadNativeImageWriteDecodeEvidenceDocument(const Evidence::JsonValue* document,
    ks::cli::behavior_analysis::control::NativeImageWriteObservation& write);
Evidence::JsonValue NativeImageRangeContentDocument(
    const ks::cli::behavior_analysis::control::NativeImageWriteObservation& write);
bool ReadNativeImageRangeContentDocument(const Evidence::JsonValue* document,
    ks::cli::behavior_analysis::control::NativeImageWriteObservation& write);

// 在原文档强身份/范围/字节核验后调用。旧档同时缺两字段时保持旧语义；新档严格
// 绑定allocation/原写前事件和protection，然后从原完整字节重算派生结果逐字段核对。
// 输出不恢复活owner或Continue资格，不补造旧档布局/版本/执行事实。
bool ValidateNativeImageStoreExtension(const Evidence::JsonValue& write,
    std::uint64_t allocationBase, std::uint64_t eventSerial, std::uint32_t pid,
    ks::cli::behavior_analysis::control::NativeImageWriteObservation* observation = nullptr);
Evidence::JsonValue NativeImageWriteObservationDocument(const std::optional<
    ks::cli::behavior_analysis::control::NativeImageWriteObservation>& observation);
Evidence::JsonValue NativeImageContentExecutionDocument(
    const ks::cli::behavior_analysis::control::NativeImageContentExecution& execution);
bool ValidateNativeImageContentExecutionExtension(const Evidence::JsonValue& document);

} // namespace Ksword::BehaviorAnalysis
