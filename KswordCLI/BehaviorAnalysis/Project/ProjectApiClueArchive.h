#pragma once

#include "ProjectRawEvidence.h"
#include "../../../shared/evidence/ApiMonitorClue.h"

namespace Ksword::BehaviorAnalysis {

// 将已核验的线索原包写入新采样的首段，按输入方式保存来源序号。
// 调用方持有项目写租约；成功后的刷盘边界从 receipt 读取。
ProjectResult WriteApiClueArchive(ProjectDocument& document, const SampleInfo& sample,
    std::span<const Evidence::ArchivedApiMonitorClue> rows, std::uint64_t sourceRows,
    Evidence::ApiMonitorArchiveSource source, ks::cli::behavior_analysis::archive::RawEvidenceReceipt& receipt,
    bool mixedEtw = false);

using ApiClueArchiveSource = std::function<ProjectResult(const std::function<ProjectResult(const Evidence::ArchivedApiMonitorClue&)>&)>;
// 来源在同一冻结文件句柄逐行枚举；只保留本块，不缓存全部业务行。
ProjectResult WriteApiClueArchiveStream(ProjectDocument& document, const SampleInfo& sample,
    const ApiClueArchiveSource& rows, std::uint64_t sourceRows, Evidence::ApiMonitorArchiveSource source,
    ks::cli::behavior_analysis::archive::RawEvidenceReceipt& receipt, bool mixedEtw = false);

} // namespace Ksword::BehaviorAnalysis
