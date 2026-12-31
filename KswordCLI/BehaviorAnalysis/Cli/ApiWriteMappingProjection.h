#pragma once

#include "../../../shared/evidence/ApiInjectionFields.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include "../../CommandRegistry.h"

namespace ks::cli::behavior_analysis {

// 已核验MW1生成历史事实JSON，缺映射值为null；不读取当前进程或授予执行/接续资格。
Ksword::Evidence::JsonValue ApiWriteMappingJson(const Ksword::Evidence::ApiWriteMappingFieldsV1& fields);
// 完整原包生成CLI详情值；旧AAIP1或坏尾段返回null。
Json ApiWriteMappingCliJson(const ks::winapi_monitor::ApiMonitorEventPacket& packet);

} // namespace ks::cli::behavior_analysis
