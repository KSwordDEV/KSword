#pragma once

#include "ProjectDocument.h"
#include "CaptureTargetScope.h"
#include "../Archive/NetworkEvidenceArchive.h"
#include <functional>

namespace Ksword::BehaviorAnalysis {

struct ProjectNetworkObservation {
    ks::cli::behavior_analysis::archive::NetworkFlowMetadata flow; // 原始流观测及明确归属强度；请求目标独立保存在检查点。
    ks::cli::behavior_analysis::archive::NetworkCapturedBytes capture = {}; // 可选正文借用到同步写入返回为止。
};

struct ProjectNetworkRecordLocation {
    std::uint64_t sequence = 0;
    std::uint64_t offset = 0;
};

struct ProjectNetworkEvidenceReceipt {
    ks::cli::behavior_analysis::archive::NetworkArchiveReceipt raw;
    std::vector<ProjectNetworkRecordLocation> locations;
};

// 采样期间实际接管过的进程实例窗口；PID 只是筛选目录身份，不能把弱端口线索升级为强归属。
struct ProjectNetworkTargetWindow {
    std::uint32_t pid = 0; // 已核验对象的数值PID，仅用于来源线索筛选。
    std::uint64_t creationFileTime = 0; // 准入时从持有句柄读回的创建时刻。
    std::uint64_t startUtc = 0; // 本会话接纳该对象的FILETIME，之前的包不补采。
    std::uint64_t endUtc = 0; // 窗口开放时为0，关闭后记录截止时刻；不等同于对象退出。
    bool root = false; // 区分原请求根与显式追加成员。
    std::string endReason = "active"; // 生命周期状态，退出时间不可读时与精确退出分开标记。
    std::optional<Evidence::CapturedProcessImage> processImage; // 原准入句柄查询的映像，历史读取不补当前PID。
};

// 配套采集的授权窗口只约束原PID线索的接纳，不提升网络记录中的归属强度。
struct ProjectNetworkScope {
    CaptureScopeSnapshot snapshot; // 本段冻结的纯值历史，离线读取不再查询现场对象。
    std::uint64_t filtered = 0; // 已移出原队列、确定不在授权范围的累计包数。
    std::uint64_t unknown = 0; // 缺少线程归属或完整时间桶边界的累计包数，拒绝入档。
    std::uint32_t resolution100ns = 1; // 原WFP为1，毫秒来源为10000。
};

// 原采样的网络附属流，与 API 的 raw/checkpoints 独立占用目录，保持同一项目写租约。
struct ProjectNetworkCheckpoint {
    std::uint64_t ordinal = 0; // 已发布的网络段号，零表示尚未提交。
    std::uint64_t endOffset = 0; // 完整、刷盘且回读通过的段末偏移。
    std::uint64_t lastSequence = 0; // 网络流自身序号，不借用主流序号。
    std::string sha256; // 当前网络段的已核验字节摘要。
    ks::cli::behavior_analysis::archive::NetworkEvidenceBinding source; // 本段真实来源代次及时钟。
    std::uint32_t requestedPid = 0; // 原请求根的过滤目录身份，不限制段内每条PID，不构成强归属。
    std::uint64_t requestedCreation = 0; // 请求目标的创建 FILETIME，不回填到端口表线索。
    std::string stopReason; // 本段来源的实际结束原因。
    std::vector<ProjectNetworkTargetWindow> targetWindows; // 本段已接管实例窗口快照，不改变旧 raw 记录格式。
    ks::cli::behavior_analysis::archive::NetworkLoss loss; // 从本段正文核验的损失，不从包数或目录标记推定。
    std::optional<ProjectNetworkScope> scope; // 旧档或独立网络采集可无此可选范围账。
};

// 只在原强实例/时间窗口唯一匹配时返回已采映像；弱PID包仍保持原有归属等级。
std::optional<Evidence::CapturedProcessImage> ReadNetworkProcessImage(const ProjectNetworkCheckpoint& checkpoint,
    const ks::cli::behavior_analysis::archive::NetworkFlowMetadata& observation);

// 向原 sample 的 raw-network 新增段，逐字节回读后发布 checkpoints-network/N.json。
// checkpoint 由上次成功提交或 LoadNetworkEvidenceTail 提供；失败不推进其水位。
ProjectResult CommitNetworkEvidence(ProjectDocument& project, std::string_view sampleId,
    const ks::cli::behavior_analysis::archive::NetworkEvidenceBinding& source,
    std::span<const ProjectNetworkObservation> observations,
    const ks::cli::behavior_analysis::archive::NetworkLoss& loss,
    ks::cli::behavior_analysis::archive::NetworkArchiveEnd end,
    std::uint32_t requestedPid, std::uint64_t requestedCreation, std::string_view stopReason,
    ProjectNetworkCheckpoint& checkpoint, ProjectNetworkEvidenceReceipt& out,
    std::span<const ProjectNetworkTargetWindow> targetWindows = {},
    const ProjectNetworkScope* scope = nullptr);

// 只读核验网络段、来源、摘要和前段链。visitor 内容在返回成功前不得发布给页面。
ProjectResult ReadNetworkEvidence(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, ProjectNetworkCheckpoint& out,
    const ks::cli::behavior_analysis::archive::NetworkFlowBlockVisitor& visitor = {});

// 顺序读取已提交网络链，返回可续写水位；坏尾保留原文件并拒绝自动跳过。
// isCanceled 每段询问一次；取消时返回成功，out 停在已经核验的最后一段，由调用者判断是否取消。
ProjectResult LoadNetworkEvidenceTail(const ProjectDocument& project, std::string_view sampleId,
    ProjectNetworkCheckpoint& out, const std::function<bool()>& isCanceled = {});

// 三端事件总览共用的网络回放值；水位只属于raw-network，不推进API或ETW检查点。
struct ProjectNetworkReplay {
    ProjectResult status; // 首个坏段的真实错误；未采集网络时成功且水位为零。
    ProjectNetworkCheckpoint checkpoint; // 最后完整核验的网络段及其损失信息。
    std::vector<ks::cli::behavior_analysis::archive::NetworkStoredFlowPreview> records; // 最近窗口的实际包前缀。
    std::uint64_t totalRecords = 0; // 全部已核验网络包数，独立于窗口条数。
    std::uint64_t eligibleRecords = 0; // 排他序号上界内已核验包数，用于判断更早窗口是否仍有记录。
    std::uint64_t failedOrdinal = 0; // 未能核验的网络段号；零表示未遇坏段。
    bool previewLimited = false; // 达到本次段预算，尚未确认后续提交。
    bool canceled = false; // 取消后不发布本次窗口。
};

// 输入已打开项目、sample和取消回调，输出连续已提交网络链与最近窗口；不读取未发布裸段。
// 观察者的record只生成段内草稿，verifiedSegment到达后才可发布；失败段不发提交回调。
struct ProjectNetworkReplayObserver {
    std::function<void(const ks::cli::behavior_analysis::archive::NetworkStoredFlowPreview&)> record; // 同步借用实际包，先于窗口裁剪。
    std::function<void()> verifiedSegment; // 整段及来源链通过后的提交通知。
};
ProjectNetworkReplay ReadProjectNetworkReplay(const ProjectDocument& project, std::string_view sampleId,
    const std::function<bool()>& isCanceled, std::uint64_t maxSegments = 0,
    std::size_t maxRows = 1024, std::optional<std::uint64_t> beforeSequence = std::nullopt,
    const ProjectNetworkReplayObserver& observer = {});

// 在项目写锁下写入新采样的第一条 raw 段。归档已归属的元数据与可选正文，刷盘后回读完整段。
// 此回执表示单段已核验，不发布跨流检查点。
ProjectResult WriteInitialNetworkEvidence(ProjectDocument& project, std::string_view sampleId,
    const ks::cli::behavior_analysis::archive::NetworkEvidenceBinding& source,
    std::span<const ProjectNetworkObservation> observations,
    const ks::cli::behavior_analysis::archive::NetworkLoss& sourceLoss,
    ks::cli::behavior_analysis::archive::NetworkArchiveEnd end, ProjectNetworkEvidenceReceipt& out);

} // namespace Ksword::BehaviorAnalysis
