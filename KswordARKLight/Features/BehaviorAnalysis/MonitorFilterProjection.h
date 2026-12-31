#pragma once
#include "StoredEvidence.h"
#include "../../../shared/ApiMonitorCliView.h"
#include "../../../shared/usermode/backend/monitor/TrafficFilter.h"
#include "../Monitor/EtwMonitorView.h"

namespace Ksword::Features::BehaviorAnalysis {

// 按原三路Post规则隐藏原行；不改写证据、类别、行为命中或归档坐标。
bool MatchesMonitorPostFilters(const EvidenceRecord& record,
    const ks::winapi_monitor::CliEventFilter& api,
    const std::vector<ks::r3::monitor::TrafficFilterGroup>& traffic,
    const std::optional<Monitor::EtwAppliedFilterSnapshot>& etw);

} // namespace Ksword::Features::BehaviorAnalysis
