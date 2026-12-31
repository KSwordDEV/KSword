#pragma once
#include "../../CommandRegistry.h"
#include "../Project/ApiTargetAdmission.h"
#include "../../../shared/evidence/EvidenceJson.h"

namespace ks::cli::behavior_analysis {
// 纯输入/文档转换；不打开目标、不提交控制，供公开CLI和原离线差额共用。
void ApplyApiTargetImageSelector(const Args& args, Ksword::BehaviorAnalysis::ApiTargetRequest& request);
Json ApiTargetRequestJson(const Ksword::BehaviorAnalysis::ApiTargetRequest& request);
Ksword::BehaviorAnalysis::ApiTargetRequest ParseApiTargetRequest(const Ksword::Evidence::JsonValue& value);
} // namespace ks::cli::behavior_analysis
