#pragma once
#include "../../../shared/evidence/ApiCallerSnapshot.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include <optional>
#include <string_view>

namespace Ksword::BehaviorAnalysis::Rules {

// 只有原时窗/强身份完整且至少一个条件可知，才发布本批分析；原失败快照仍留在原包。
struct ApiCallerAnomaly {
    Evidence::ApiCallerSnapshotV1 original;
    std::optional<bool> nonImageContinuation, spOutsideDeclared, candidate;
    std::string_view tier = "unknown";
};
std::optional<ApiCallerAnomaly> AnalyzeApiCallerAnomaly(const Evidence::ApiCallerSnapshotV1& original) noexcept;
// 输入已核验的同包原快照；只有本批有实际可知条件才返回非null，不为旧档生成全Unknown文档。
Evidence::JsonValue ApiCallerAnomalyDocument(const ApiCallerAnomaly& analysis);

} // namespace Ksword::BehaviorAnalysis::Rules
