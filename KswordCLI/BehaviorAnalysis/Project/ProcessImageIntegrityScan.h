#pragma once

#include "ProjectDocument.h"
#include "ProjectRawContinuation.h"
#include "MemorySnapshotReader.h"
#include "../Memory/PassiveDirtyMemory.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include <functional>
#include <map>
#include <vector>

namespace ks::cli::behavior_analysis::memory { struct SelectedMemorySnapshot; }

namespace Ksword::BehaviorAnalysis {
class FileArtifactWriter;
struct ProjectMemorySnapshotReceipt;

// Only invoked between closed allocation transactions on the original worker.
// The caller returns the memory cursor, services control and borrows the current
// cursor again. False stops the pass with partial coverage, never extends it.
using ProcessImageScanYield = std::function<bool()>;

// Address hints from strictly published sampled bytes, never loaded-image identities.
// Keep a hint across a deferred pass; remove it only after a complete inventory
// no longer selects that address. Each lane rotates independently after attempted work.
struct ProcessImageScanSchedule {
    // Reuse the memory sampler's 100ms work interval inside the existing 1000ms
    // resident cadence. A 32-transaction ceiling also bounds very cheap work.
    // Always attempt one candidate; never interrupt a complete allocation.
    static constexpr std::uint64_t allocationsPerRound = 32;
    static constexpr std::uint64_t workMsPerRound = 100;
    // Set only by a caller that knows this is round one. An empty baseline in
    // a later round is not an initial pass and must retain cross-round order.
    bool initialAddressOrder = false;
    // Deferred suffix from the last strictly published round. Existing queued
    // candidates precede fresh discoveries/priority hints until they are served.
    std::vector<std::uint64_t> pending;
    std::map<std::uint64_t, Evidence::JsonValue> baseline;
    // One bounded predecessor coordinate per allocation, retained with the
    // sampled baseline through deferred inventory passes. No page cache.
    std::map<std::uint64_t, Evidence::JsonValue> baselinePredecessor;
    // V4: latest three actual attempted-capture coordinates, including zero
    // byte captures; deferred passes retain them, missing captures reset them.
    std::map<std::uint64_t, Evidence::JsonValue> recentCaptureWindows;
    // Already committed API returns, grouped by their same-call post-return
    // MEM_IMAGE query. Hints do not certify mapping identity at write time.
    std::map<std::uint64_t, Evidence::JsonValue> observedWrites;
    std::map<std::uint64_t, std::uint64_t> observedWriteAfter;
    // Same worker only, consulted after inventory and allocation-boundary yield.
    // Null means no new committed return since the last boundary. The reader
    // never installs this callback or acquires live resources.
    std::function<const std::map<std::uint64_t, Evidence::JsonValue>*()> refreshObservedWrites;
    std::uint64_t revisitAfter = 0, discoveryAfter = 0;
    bool discoveryFirst = false;
};
std::vector<std::uint64_t> ProcessImageScanOrder(const std::vector<std::uint64_t>& inventory,
    const ProcessImageScanSchedule* schedule);
// Structural per-round validation, plus optional cross-round provenance/order validation.
// Legacy reports without scheduling metadata remain readable and seed actual samples.
ProjectResult ValidateProcessImageScanSchedule(const Evidence::JsonValue& scan,
    ProcessImageScanSchedule* historyState = nullptr);

// 借原writer、sample、已核验进程对象及取消位执行一次现有完整映像扫描。
// Without fileWriter: before first BeginAppend or after final drain only.
// With fileWriter: same-worker serial call; all references use that writer's cached cursor.
// cursor由同一raw-memory写者初始化并串行持有，不拥有第二项目写租约。
struct ProcessImageIntegrityCursor {
    std::uint64_t ordinal = 0; // 最后已严格核验的raw-memory段；空流为0。
    std::optional<std::uint64_t> previousSequence = 0;
    bool blocked = false; // 写入/回读失败后不得在本次扫描中越过失败段。
    ProjectRawContinuation previousVerified; // Latest complete strict/SHA read handle; never persisted or forged.
};

struct ProcessImageIntegrityScan {
    Evidence::JsonValue report; // 原live-image-memory-integrity-v1，不另造扫描协议。
    int exitCode = 3; // 0本次覆盖完整，6部分/取消，3实际失败；均不表示恶意性。
};

struct ProcessImageCaptureSink;
// Output of the original writer+strict decoder only. No mutable decoded-page
// accessor or constructor accepting caller-supplied decoded evidence exists.
class ProcessImageCaptureResult final {
public:
    const ArchivedMemorySnapshot& Snapshot() const noexcept { return archived_; }
private:
    friend class ProcessImageFollowScan;
    friend struct ProcessImageFollowArchiveFixture;
    friend ProcessImageIntegrityScan CaptureProcessImageIntegrity(ProjectDocument&, std::string_view, HANDLE,
        const ks::cli::behavior_analysis::memory::ProcessInstance&, ProcessImageIntegrityCursor&, const std::atomic_bool&,
        bool, std::uint64_t, FileArtifactWriter*, const ProcessImageScanYield&, ProcessImageScanSchedule*, ProcessImageCaptureSink*);
    ProjectResult Write(ProjectDocument&, std::string_view, std::uint64_t, ProcessImageIntegrityCursor&,
        const ks::cli::behavior_analysis::memory::SelectedMemorySnapshot&, ProjectMemorySnapshotReceipt&,
        PageVerificationStats* pageVerification = nullptr, bool compressMemoryBlocks = false);
    ArchivedMemorySnapshot archived_;
    ProjectRawContinuation pin_;
    std::uint64_t ordinal_ = 0;
    std::optional<std::uint64_t> previousSequence_;
};
// Export only; the producer invokes this after its existing allocation analysis.
// The callback cannot submit decoded pages to the producer or grant a token.
struct ProcessImageCaptureSink {
    void* context = nullptr;
    void (*output)(void*, ProcessImageCaptureResult&&) noexcept = nullptr;
    bool archiveIndexOnly = false;
    bool referenceTimings = false;
    PageVerificationStats* pageVerification = nullptr;
    bool compressMemoryBlocks = false;
    HANDLE controlWakeEvent = nullptr; // 本次调用借用；安全VAD边界遇原生快照通知立即服务原worker。
};

// 已有段逐段走正式strict reader；坏前链拒绝追加，实际未提交尾由原CREATE_NEW写者拒绝覆盖。
ProjectResult PrepareProcessImageIntegrityCursor(const ProjectDocument& project,
    std::string_view sampleId, ProcessImageIntegrityCursor& cursor);

// range=0枚举全部映像及可执行分配；非零是既有image-scan-live的单分配选项。
// 不按PID重开，不暂停/改保护/设断点，不要求函数、字节、源码插桩或重新启动。
ProcessImageIntegrityScan CaptureProcessImageIntegrity(ProjectDocument& project,
    std::string_view sampleId, HANDLE admittedProcess,
    const ks::cli::behavior_analysis::memory::ProcessInstance& target,
    ProcessImageIntegrityCursor& cursor, const std::atomic_bool& cancel,
    bool authorizedWholeProcess, std::uint64_t allocationBase = 0, FileArtifactWriter* fileWriter = nullptr,
    const ProcessImageScanYield& yield = {}, ProcessImageScanSchedule* schedule = nullptr,
    ProcessImageCaptureSink* captureSink = nullptr);

// API终段保留全部分配的真实坐标/完成度/计数；完整逐页差异由原档重算，
// 不将整幅内容的重复JSON塞入有单记录尺寸限制的API终段。
Evidence::JsonValue ProcessImageIntegrityArchiveIndex(const Evidence::JsonValue& report);

} // namespace Ksword::BehaviorAnalysis
