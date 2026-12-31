#pragma once
#include "../../Core/Win32Lean.h"
#include "../../../shared/usermode/backend/monitor/TrafficFilter.h"
#include <memory>

namespace Ksword::Features::Network {

// 独立流量页与 BehaviorAnalysis 弹窗共用同一个设置对象、控件与规则编译器。
struct TrafficFilterSettings {
    std::vector<ks::r3::monitor::TrafficFilterDraft> drafts{1}; // 未应用草稿，关闭弹窗不丢失。
    std::vector<ks::r3::monitor::TrafficFilterGroup> active; // 显式应用后才替换活动规则。
    std::uint64_t revision = 0; // 供事件页观察已应用规则变化，不轮询文件。
};

// parent/bounds 指定嵌入宿主；settings 必须为共享对象，无采集副作用。
// 工程将本 cpp 登记后，普通页面和筛选器弹窗均调用这一入口。
HWND CreateTrafficFilterPage(HWND parent, const RECT& bounds,
    std::shared_ptr<TrafficFilterSettings> settings);

// 原生流量监控页工厂：独立于 BehaviorAnalysis 项目与采样，不自动启动采集。
HWND CreateTrafficMonitorPage(HWND parent, const RECT& bounds);

} // namespace Ksword::Features::Network
