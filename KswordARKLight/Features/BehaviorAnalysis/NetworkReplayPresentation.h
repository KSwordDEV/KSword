#pragma once

#include "../../../KswordCLI/BehaviorAnalysis/Archive/NetworkEvidenceArchive.h"
#include "ProjectReplay.h"
#include "../../Ui/ExportUtil.h"

namespace Ksword::Features::BehaviorAnalysis {

// 将通过核验的网络流转换为虚拟列表摘要与可复制的只读正文。
std::wstring NetworkReplaySummary(const ks::cli::behavior_analysis::archive::NetworkStoredFlowPreview& record);
std::wstring NetworkReplayDetails(const ks::cli::behavior_analysis::archive::NetworkStoredFlowPreview& record);

// 原异步保存槽调用：输入冻结采样、非零原始坐标、格式与目的地，返回保存结果或原读侧失败。
std::wstring ExportNetworkReplayRecord(const ProjectReplayRequest& sample, std::uint64_t ordinal,
    std::uint64_t sequence, bool pcap, const Ui::TextExportDestination& destination);

} // namespace Ksword::Features::BehaviorAnalysis
