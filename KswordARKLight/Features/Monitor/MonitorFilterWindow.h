#pragma once
#include "../../Core/Win32Lean.h"

namespace Ksword::Features::Monitor {

inline constexpr UINT kMonitorFiltersChangedMessage = WM_APP + 1116; // 已应用规则变更，接收端只重做显示投影。

// 显示独立三路筛选工作区；API/ETW/流量均直接嵌入原编辑器和共享设置。
// 同一owner重复调用只显示已有窗口，不新建采集或规则状态。
void ShowMonitorFilterWindow(HWND owner);

// AA退出协议转交工具窗的真实子页；非零表示仍有在途配置事务。
LRESULT NotifyMonitorFilterWindow(HWND owner, UINT message);
// 真正owner销毁后关闭工具窗，普通关闭动作只隐藏以保留草稿。
void DestroyMonitorFilterWindow(HWND owner);

} // namespace Ksword::Features::Monitor
