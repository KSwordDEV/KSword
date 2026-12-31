#include "ServiceFeature.h"

#include "ServiceView.h"

namespace Ksword::Features::Service {

HWND CreateServiceFeaturePage(HWND parent, const RECT& bounds) {
    return CreateServiceView(parent, bounds);
}

bool RequestServiceFeatureFocus(HWND page, const std::wstring& serviceName) {
    // 模块页就是 ServiceView 本身，直接转发；MainWindow 不依赖页面内部消息号。
    return RequestServiceViewFocus(page, serviceName);
}

} // namespace Ksword::Features::Service
