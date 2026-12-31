#pragma once

#include "ProjectRawEvidence.h"
#include "../Memory/SelectedMemorySnapshot.h"

namespace ks::cli::behavior_analysis::control { struct ProcessMemorySnapshotResult; }

namespace Ksword::BehaviorAnalysis {
struct ArchivedMemorySnapshot;
struct PageVerificationStats;

// Local diagnostics, never archived in selected-memory records or used as an
// evidence clock. Actual steady_clock elapsed microseconds and completed calls.
struct ProjectMemorySnapshotTimings {
    std::uint64_t prepareUs = 0, writeFlushUs = 0, readbackUs = 0;
    std::uint64_t prepareCalls = 0, writeFlushCalls = 0, readbackCalls = 0;
};

struct ProjectMemorySnapshotReceipt {
    ks::cli::behavior_analysis::archive::RawEvidenceReceipt raw; // 写入和刷盘独立回执，失败时仍保留实际端点。
    std::string sha256; // 同一核验读句柄上的整个已提交段散列。
    std::uint64_t ordinal = 0; // raw-memory 段号，由本采样串行写入者保留。
    std::uint64_t capturedBytes = 0; // 实际归档的完整成功子范围字节，不含任何填零缺口。
    std::uint64_t unavailablePages = 0; // 已访问但未形成完整字节样本的页数。
    bool completeRange = false; // 仅本次显式范围全读成功，不表示原子进程 Dump。
    bool verified = false; // 元数据、原字节、段端点及散列均已同步回读。
    std::uint64_t observedReadBytes = 0; // 独立保存的无稳定采样资格原读取前缀，不计capturedBytes。
    ProjectMemorySnapshotTimings timings;
    ProjectRawPredecessorChecks predecessorChecks; // Actual original writer decision/call counts; not eligibility.
};

// 将显式单轮快照写到采样专属 raw-memory/N，避免占用 API/ETW 的活采单写者。
// 调用者持项目写租约，并为每轮快照保留新段号和前序；旧停点不是本接口的执行凭据。
// 未实际访问任何页的拒绝/取消结果不创建段；实际失败页保留原诊断，允许没有成功字节。
ProjectResult WriteSelectedMemorySnapshot(ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence,
    const ks::cli::behavior_analysis::memory::SelectedMemorySnapshot& snapshot,
    ProjectMemorySnapshotReceipt& out);

// Scanner overload: combines exact writer-record readback and strict decoding
// on the SAME verified read handle, returning its decoded snapshot. The old
// overload and group-investigation writer retain their original behavior.
// decoded is empty and out.verified=false on failure/cancel; a flushed raw
// receipt remains diagnostic evidence and cannot advance the caller's cursor.
ProjectResult WriteSelectedMemorySnapshot(ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence,
    const ks::cli::behavior_analysis::memory::SelectedMemorySnapshot& snapshot,
    ProjectMemorySnapshotReceipt& out, ArchivedMemorySnapshot& decoded,
    const std::atomic_bool* cancel = nullptr,
    const ProjectRawContinuation* previousVerified = nullptr,
    ProjectRawContinuation* continuation = nullptr, bool parallelPageVerification = false,
    PageVerificationStats* stats = nullptr, bool compressMemoryBlocks = false);

// 保存集合调查的原读取模式和读前/读后停点。内存读取成功不替代停点保持的独立结论。
ProjectResult WriteProcessGroupMemorySnapshot(ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence,
    const ks::cli::behavior_analysis::control::ProcessMemorySnapshotResult& capture,
    ProjectMemorySnapshotReceipt& out);

} // namespace Ksword::BehaviorAnalysis
