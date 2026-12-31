#pragma once

#include "../../Core/Win32Lean.h"
#include <memory>

namespace Ksword::Features::BehaviorAnalysis {

struct BehaviorAnalysisWorkspace;

// Light行为分析宿主调用的原生工厂；仅创建页面，不自动采集或新建sample。
// parent为现有Tab宿主，bounds为其客户区；成功返回子页HWND，失败为空。
// 没有工作区时无法取得当前项目，页面只提示需要接入项目。
HWND CreateNetworkTrafficPage(HWND parent, const RECT& bounds);

// 接入工作区的工厂：项目统一取当前项目，采样从当前项目的采样列表中选择；
// 采集或读取成功后可“在行为分析中打开此采样”。
// 调用：CreateNetworkTrafficPage(host, area, workspace)；workspace 为空时与两参数版本相同。
HWND CreateNetworkTrafficPage(HWND parent, const RECT& bounds, std::shared_ptr<BehaviorAnalysisWorkspace> workspace);

} // namespace Ksword::Features::BehaviorAnalysis
