#pragma once
#include "../../CommandRegistry.h"
#include "../Project/ApiTargetAdmission.h"
#include "../../../shared/evidence/EvidenceJson.h"

namespace ks::cli::action_analyze {
// 纯输入/文档转换；不打开目标、不提交控制，供公开CLI和原离线差额共用。
void ApplyApiTargetImageSelector(const Args& args, Ksword::ActionAnalyze::ApiTargetRequest& request);
Json ApiTargetRequestJson(const Ksword::ActionAnalyze::ApiTargetRequest& request);
Ksword::ActionAnalyze::ApiTargetRequest ParseApiTargetRequest(const Ksword::Evidence::JsonValue& value);
} // namespace ks::cli::action_analyze
