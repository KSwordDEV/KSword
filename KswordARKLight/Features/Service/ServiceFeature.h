#pragma once

#include "../../Core/Win32Lean.h"

#include <string>

namespace Ksword::Features::Service {

// CreateServiceFeaturePage is the module facade for SCM service management.
// Inputs are the dock parent HWND and bounds; processing delegates to
// ServiceView and routes every mutation through ServiceActions; output is the
// child HWND or nullptr on failure.
HWND CreateServiceFeaturePage(HWND parent, const RECT& bounds);

// RequestServiceFeatureFocus 跨页定位服务的模块入口（App/MainWindow.cpp 的 ServiceManager 路由调用）。
// 入参：page 为服务模块页；serviceName 为服务名。返回页面是否接受。
bool RequestServiceFeatureFocus(HWND page, const std::wstring& serviceName);

} // namespace Ksword::Features::Service
