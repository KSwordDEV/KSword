#pragma once

#include "../../Core/Win32Lean.h"

#include <string>

namespace Ksword::Features::Service {

// CreateServiceView creates the service management page. Inputs are the dock
// parent HWND and initial bounds; processing registers the window class once and
// creates the child page; output is the page HWND or nullptr on failure.
HWND CreateServiceView(HWND parent, const RECT& bounds);

// RequestServiceViewFocus 定位一个服务：筛选框填入服务名并选中该行（列表未读到时读到后再选中）。
// 入参：view 为服务页；serviceName 为服务名（不是显示名）。返回页面是否接受。只改筛选与选中，不操作服务。
bool RequestServiceViewFocus(HWND view, const std::wstring& serviceName);

} // namespace Ksword::Features::Service
