#pragma once

#include "ProjectEtwCheckpoint.h"
#include "../Detection/InjectionDiscovery.h"
#include "../../../shared/usermode/backend/monitor/EtwKernelAttribution.h"

namespace Ksword::BehaviorAnalysis {

struct ProjectEtwKernelAttributionRequest {
    std::string projectId, sampleId, sourceEpoch;
    std::optional<ProjectEvidenceLane> lane; // 必须显式Primary/MixedEtw，不自动寻找其它流。
    std::uint64_t firstSegment = 0; // 明确来源起始段，不能是普通分页窗口的中间段。
    std::function<bool()> cancelled;
};

struct ProjectEtwKernelAttributionSegment {
    std::uint64_t ordinal = 0;
    ProjectEtwCheckpoint checkpoint; // 原raw/records SHA与边界，来自同次strict扫描。
};

struct ProjectEtwKernelSyscallEvidence {
    Detection::EvidenceRef evidence;
    std::string rawSha256;
    std::uint64_t blockOrdinal = 0, blockOffset = 0;
};

struct ProjectEtwKernelAttribution {
    std::string projectId, sampleId, sourceEpoch;
    std::optional<ProjectEvidenceLane> lane;
    std::uint64_t firstSegment = 0, boundarySegment = 0;
    // none表示适配器前提具备，具体CPU/QPC/调度结果仍须看analysis；不是来源认证或强actor。
    std::string sourceIssue = "not-read";
    ProjectResult readStatus; // strict/缺段/取消错误；有效的失败来源档可以是成功读取。
    bool terminalVerified = false;
    Evidence::JsonValue plan, terminal; // 原计划及原终记，不写回历史。
    std::vector<ProjectEtwKernelAttributionSegment> segments;
    ks::r3::monitor::EtwKernelAttributionSource source;
    ks::r3::monitor::EtwKernelAttributionAnalysis analysis;
    // 与analysis.syscalls严格同序；归档raw sequence不能被sourceSequence替换。
    std::vector<ProjectEtwKernelSyscallEvidence> syscallEvidence;
};

// 在调用方项目读取线程执行。只读显式单来源连续完整段链，每段一次ReadEtwCheckpoint；
// 起点>1另核前段终态/异epoch，证明不是截取本epoch中部。失败段的visitor草稿全部丢弃。
// 不提供after/limit/PID/时间筛选。终段缺失、未发布、来源失败或前提未知均不能产候选。
// 失败时out仍给具体边界与先前已核验记录的Unknown；调用方必须同时检查返回值和sourceIssue。
// 不启动来源/访问目标/补权限。无固定业务容量限制，标准分配/长度异常原样传播。
[[nodiscard]] ProjectResult ReadProjectEtwKernelAttribution(const ProjectDocument& project,
    const ProjectEtwKernelAttributionRequest& request, ProjectEtwKernelAttribution& out);

// 独立详情文档。输出可分页；输入分析始终核完整来源，不因输出窗口改变候选资格。
// 包括原终态、段SHA、每条原EvidenceRef与共享候选/facts文档。
[[nodiscard]] Evidence::JsonValue ProjectEtwKernelAttributionDocument(const ProjectEtwKernelAttribution& result,
    std::uint64_t after = 0, std::optional<std::uint64_t> limit = std::nullopt);

} // namespace Ksword::BehaviorAnalysis
