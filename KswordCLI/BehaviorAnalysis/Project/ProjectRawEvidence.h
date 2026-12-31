#pragma once

#include "ProjectDocument.h"
#include "ProjectRawContinuation.h"
#include "../Archive/RawEvidenceArchive.h"

namespace Ksword::BehaviorAnalysis {

// Observed at the existing predecessor-check call boundary only. These counts
// never grant continuation eligibility; that still comes solely from the pin.
struct ProjectRawPredecessorChecks {
    std::uint64_t pinAccepted = 0;
    std::uint64_t fullReadCalls = 0;
};

// 调用方在项目归档工作线程为已登记采样保留新的 raw 段号和前序。
// 后续段要求前段存在完整前缀且末序号经回读匹配。
struct ProjectRawEvidenceWrite {
    std::string_view projectId;
    std::string_view sampleId;
    std::uint64_t ordinal = 1;
    std::optional<std::uint64_t> previousSequence;
    // 回调期间借用写入器，按报告顺序写块。回调不得操作同一项目文档或保留写入器。
    // 对每次 Append 的失败，回调负责停止或按原错误纠正后重试。
    // 返回后同步收尾并刷盘。回调错误和刷盘回执同时返回，便于保留部分结果。
    std::function<ProjectResult(ks::cli::behavior_analysis::archive::RawEvidenceArchive&)> append;
    ProjectEvidenceLane lane = ProjectEvidenceLane::Primary;
    const ProjectRawContinuation* previousVerified = nullptr; // 可选的同文件固定证明；失配仍走原完整核验。
    ProjectRawPredecessorChecks* predecessorChecks = nullptr;
    bool compressMemoryBlocks = false; // 仅普通内存快照写入者显式启用。检查点始终使用存储端点。
};

// 指定段的扫描通过项目目录、固定路径和段头复核采样身份。
struct ProjectRawEvidenceRead {
    std::string_view projectId;
    std::string_view sampleId;
    std::uint64_t ordinal = 1;
    std::optional<std::uint64_t> endOffset; // 可传运行期持有的刷盘字节端点。
    std::optional<std::uint64_t> previousSequence;
    ks::cli::behavior_analysis::archive::SegmentBodyVisitor visitor;
    std::optional<std::uint64_t> maxFileBytes = std::nullopt; // 整段读取可附加文件大小上限。
    ProjectEvidenceLane lane = ProjectEvidenceLane::Primary;
    bool retainRawMetadata = false; // 仅回调借用本块严格解析结果，不形成跨段或跨请求缓存。
    const ProjectRawContinuation* nativeDirectoryOwner = nullptr; // 仅借用同原生流的已固定目录；新文件仍完整strict/SHA读取。
};

} // namespace Ksword::BehaviorAnalysis
