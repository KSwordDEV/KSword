#pragma once

#include "../../../KswordCLI/BehaviorAnalysis/Project/ApiTransferControl.h"
#include <QString>
#include <optional>

namespace ks::behavior_analysis
{
    // 原采集worker发布的完整值快照；项目和owner身份一起冻结，不从历史JSON补控制票据。
    struct CaptureExecutionSnapshot
    {
        QString manifest; // 原采样请求的项目清单路径。
        QString projectId; // 原采样请求的项目身份。
        ks::cli::behavior_analysis::control::ExecutionGroupSessionEntry entry; // 原owner及完整停止/运行状态。
        std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionState> operation; // 同backend最近一次意图及回执。
    };
}
