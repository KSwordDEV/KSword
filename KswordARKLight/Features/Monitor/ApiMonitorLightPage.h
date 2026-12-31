#pragma once

#include "../../Core/Win32Lean.h"

namespace Ksword::Features::Monitor {

// 独立API Monitor入口：输入父窗口和边界，返回使用共享采集器的真实页面。
HWND CreateApiMonitorLightPage(HWND parent, const RECT& bounds);

// 配置复用入口：输入父窗口和边界，返回与独立页共用筛选状态及原cfg格式的页面。
// BehaviorAnalysis只组合这个前端，不创建自己的筛选器或第二套规则状态。
HWND CreateApiMonitorLightFilterPage(HWND parent, const RECT& bounds);

} // namespace Ksword::Features::Monitor
