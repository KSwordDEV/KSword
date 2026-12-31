#pragma once

#include "../../CommandRegistry.h"
#include "../Project/ProjectApiCheckpoint.h"

namespace ks::cli::behavior_analysis {

// 输入只读项目、sample及独立Stored游标；返回覆盖原包页和严格检查点水位。
// 不加载业务规则、不应用API过滤器，也不把封段状态解释为完整覆盖。
Result ReplayApiCoverage(const Ksword::BehaviorAnalysis::ProjectDocument& document, const std::string& sample,
    std::uint64_t after, std::uint64_t limit, bool includePacket);

} // namespace ks::cli::behavior_analysis
