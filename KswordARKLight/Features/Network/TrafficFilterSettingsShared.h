#pragma once
#include "TrafficFilterPage.h"

namespace Ksword::Features::Network {

// 原独立流量页与AA筛选弹窗共用一份草稿及活动规则；不创建采集器或新配置格式。
inline std::shared_ptr<TrafficFilterSettings> SharedTrafficFilterSettings() {
    static const auto settings = std::make_shared<TrafficFilterSettings>(); // UI线程拥有和编辑的唯一设置。
    return settings;
}

} // namespace Ksword::Features::Network
