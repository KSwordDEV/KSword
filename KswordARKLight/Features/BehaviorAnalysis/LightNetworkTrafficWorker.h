#pragma once

#include "../../Core/Win32Lean.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/NetworkTrafficRead.h"

namespace Ksword::Features::BehaviorAnalysis {

struct LightNetworkTrafficView {
    Ksword::BehaviorAnalysis::NetworkTrafficResult result; // 实际冻结请求及原采集/读端返回值。
    std::wstring text; // 同一结果的完整文本，搜索/复制/导出不另造副本来源。
};

// Light后台调用，独占正式ProjectDocument租约；输入不含HWND，返回前释放writer。
LightNetworkTrafficView RunLightNetworkTraffic(Ksword::BehaviorAnalysis::NetworkTrafficRequest request,
    const std::atomic_bool& cancelled);

} // namespace Ksword::Features::BehaviorAnalysis
