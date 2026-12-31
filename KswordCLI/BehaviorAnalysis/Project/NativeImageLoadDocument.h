#pragma once

#include "../Control/NativeImageLoadEvidence.h"
#include "../../../shared/evidence/EvidenceJson.h"

namespace Ksword::BehaviorAnalysis {

Evidence::JsonValue NativeImageLoadDocument(const std::shared_ptr<const
    ks::cli::behavior_analysis::control::NativeImageLoadEvidence>& source);
Evidence::JsonValue NativeMappingInvalidationDocument(
    const ks::cli::behavior_analysis::control::NativeMappingInvalidationObservation& value);
Evidence::JsonValue NativeImageLoadWriteRelationDocument(const ks::cli::behavior_analysis::control::OwnerIdentity& owner,
    const ks::cli::behavior_analysis::control::NativeImageWriteEvidence& write);

// 原execution/image-write文档基础强身份/原字节核验之后调用；只重放本来源，
// 不恢复控制对象，不接受外来journal的Verified标记，不认证为新的collector。
// 可选typed输出只在整个验证成功后借出同次重放结果，供既有association循环消费明确失效。
// imageWrite=true时统一核验store/decode扩展（含loader缺失或null的旧档）；调用方不重复重算。
bool ValidateNativeImageLoadExtension(const Evidence::JsonValue& document, bool imageWrite,
    std::shared_ptr<const ks::cli::behavior_analysis::control::NativeImageLoadEvidence>* replayed = nullptr);

// 独立终态来源记录，不伪造执行/指令/线程停点；只保存原owner已关闭的日志。
Evidence::JsonValue NativeImageLoadJournalDocument(std::string_view projectId,
    const std::shared_ptr<const ks::cli::behavior_analysis::control::NativeImageLoadEvidence>& source);
bool ValidateNativeImageLoadJournalDocument(const Evidence::JsonValue& document,
    std::string_view projectId, std::string_view sampleId,
    std::shared_ptr<const ks::cli::behavior_analysis::control::NativeImageLoadEvidence>* replayed = nullptr);

} // namespace Ksword::BehaviorAnalysis
