#pragma once

#include "ProjectRawEvidence.h"
#include "ProjectApiCheckpoint.h"
#include <array>
#include <atomic>
#include <functional>

namespace Ksword::BehaviorAnalysis {
namespace FileArtifactDetail { struct ReferenceCache; }

// 文件容量由原固定对象真实EOF、磁盘与可分配资源决定；raw-file按原封装分块/跨段。

// 原来源的物理坐标和强实例；没有采到线程创建时间时保持null，不按TID猜代次。
struct FileArtifactSource {
    std::string stream = "raw"; // API为raw，既有ETW适配入口为raw-etw。
    std::uint64_t segmentOrdinal = 0; // 原API/ETW段，不是raw-file段。
    std::uint64_t recordSequence = 0; // 已核验原记录封装序号。
    std::uint64_t recordOffset = 0; // 同一原记录实际文件偏移。
    std::string segmentSha256; // 绑定已发布原检查点的字节前缀。
    std::uint64_t sourceSequence = 0; // 原生产者/合作管道序号。
    std::uint64_t timestamp100ns = 0; // 原事件时钟；API使用FILETIME。
    std::uint32_t pid = 0; // 原事件进程，不由路径反查。
    std::uint64_t processCreation100ns = 0; // 原worker已核验的进程强身份。
    std::uint32_t tid = 0; // 原事件线程号。
    std::optional<std::uint64_t> threadCreation100ns; // 原来源已采强身份，未知不补当前线程。
    std::uint64_t sessionIdentity = 0; // 原API管道会话，ETW可为0。
};

// 由同一文件句柄读取的身份；eventIdentity可仅有对象ID，identity为读取时完整快照。
struct FileArtifactIdentity {
    std::uint64_t volumeSerial = 0; // FILE_ID_INFO的卷序号。
    std::string fileId; // FILE_ID_128的32位小写十六进制。
    std::uint64_t size = 0; // 同一固定句柄的真实文件大小。
    std::uint64_t creation100ns = 0; // 文件创建时间，用于拒绝明显的事件后替换。
    std::uint64_t lastWrite100ns = 0; // 读取前后的写入时间必须一致。
    std::uint64_t change100ns = 0; // 读取前后的元数据变更时间必须一致。
    bool objectOnly = false; // 事件只采FileIdInfo时其余字段未知，JSON显式null。
    bool operator==(const FileArtifactIdentity&) const = default;
    bool MatchesSnapshot(const FileArtifactIdentity& snapshot) const {
        return objectOnly ? volumeSerial == snapshot.volumeSerial && fileId == snapshot.fileId : *this == snapshot;
    }
};

// 只接受已验证的成功写入/复制或真实ETW完成；打开请求不能调用此入口。
struct FileArtifactObservation {
    FileArtifactSource source; // 同sample已发布原证据定位。
    std::string operation; // write-file、copy-file、rename-file或etw-file-complete。
    std::string path; // 原包完整UTF-8绝对路径；未采路径时为空，禁止猜测。
    std::optional<std::uint64_t> completedBytes; // 成功WriteFile原包明确的完成字节数。
    std::optional<FileArtifactIdentity> eventIdentity; // 原来源实际采到时才有值。
    bool selectedReference = false; // 显式用户参考；不是成功写事件，source坐标未采。
};

// 图/CLI共用的拥有型读侧结构，内容来自检查点核验后的raw-file，不读取原磁盘文件。
struct FileArtifact {
    std::uint64_t ordinal = 0; // raw-file独立段号，也是本sample的文件证据ID。
    FileArtifactObservation observation; // 原成功事实及源坐标。
    std::string fileName; // 从已采完整路径取末段；路径未知则为空。
    std::string state; // sampled、path-unavailable、changed、too-large、unreadable等。
    std::uint32_t win32Error = 0; // 原读取失败码，不用0冒充未访问成功。
    std::uint64_t readBegin100ns = 0; // 本writer实际开始读取的UTC时刻。
    std::uint64_t readEnd100ns = 0; // 读取结束UTC时刻。
    std::optional<FileArtifactIdentity> identity; // 采样时固定句柄身份，不用同名路径替代。
    std::uint64_t sampledBytes = 0; // 完整64位真实读取长度；失败前缀不能导出。
    bool complete = false; // 全文件读取、前后身份/时间稳定、摘要与检查点核验均成立。
    bool eventIdentityVerified = false; // 原来源有文件ID且与固定对象相符时才成立。
    std::string contentSha256; // 原始完整快照字节摘要；不完整时为空。
    std::string bytes; // 只在detail/read时持有完整已归档字节，list不保留内容。
    std::string archiveSha256; // raw-file实际核验的完整前缀摘要。
    ks::cli::behavior_analysis::archive::RawEvidenceBoundary boundary; // 已发布并读回的raw-file端点。
    Evidence::JsonValue archiveDiagnostic; // 实际分段/提交/交付回执，不认证历史装载身份。
    std::uint64_t firstRawOrdinal = 0, lastRawOrdinal = 0; // 物理raw范围，独立于文件证据ordinal。
};

// Only completed CaptureReference calls publish these disjoint subintervals.
// A direct write can include an unsuccessful byte comparison with a cache entry.
struct FileReferenceCaptureTiming {
    bool linked = false;
    std::uint64_t elapsedUs = 0, sourceReadUs = 0, sourceHashUs = 0, compareUs = 0;
    std::uint64_t writeFlushUs = 0, strictReadbackUs = 0, publishUs = 0, cacheUs = 0;
};

// NeedsPromptFileCapture：这次调用是否刚刚把内容变成可以直接运行的文件（改名或复制成 .exe、.dll、.ps1 等）。
// 释放器常在运行后马上删除这类文件，采集端据此立即提交当前批次并读取内容，不等批次攒满。
bool NeedsPromptFileCapture(const ks::winapi_monitor::ApiMonitorEventPacket& packet);

// 同sample原worker栈上持有；所有方法均在原writer线程执行，不开新项目/线程/采集器。
class FileArtifactWriter final {
public:
    FileArtifactWriter(ProjectDocument& project, std::string sampleId,
        const std::atomic_bool* cancel = nullptr);
    // 首次事件前严格接续原参考前链，同writer只准备一次；坏尾锁存，不覆写参考。
    ProjectResult BeginAppend();
    // Same cached cursor as event files; no second writer or full-prefix rescan.
    ProjectResult CaptureReference(const std::wstring& path, FileArtifact& out,
        FileReferenceCaptureTiming* timing = nullptr);
    // Explicit opt-in for repeated selected file reads within one writer.
    void EnableReferenceReuse();
    bool ReferenceReuseEnabled() const noexcept { return referenceCache_ != nullptr; }
    // Counts from the raw writer, including physical parts of large files.
    ProjectRawPredecessorChecks PredecessorChecks() const noexcept { return predecessorChecks_; }
    // 输入连续已提交API检查点；内部按原记录偏移解码成功WriteFile/CopyFile，输出文件证据。
    ProjectResult AcceptApiSegment(const ProjectApiCheckpoint& checkpoint, const ProjectApiCheckpoint* previous);
    // 原ETW worker先核验真实完成记录，再传入拥有型观察；不解析请求或发起ETW会话。
    ProjectResult AcceptCompleted(const FileArtifactObservation& observation);
    // 已发布水位、预算及首次失败；消费者由此定位raw-file，不能据计数推断完整性。
    Evidence::JsonValue Status() const;
private:
    ProjectResult CaptureObservation(const FileArtifactObservation& observation, FileArtifact* delivery,
        FileReferenceCaptureTiming* timing = nullptr);
    ProjectDocument& project_; // 借用唯一写租约，不拥有第二ProjectDocument。
    std::string sampleId_; // 原采样UUID。
    std::uint64_t nextOrdinal_ = 1; // 只在完整写入/回读/标记发布后推进。
    std::uint64_t nextRawOrdinal_ = 1; // 文件证据ID与物理raw段独立；大文件跨多个原raw段。
    const std::atomic_bool* cancel_ = nullptr; // 借用原worker取消源至writer销毁。
    std::uint64_t previousSequence_ = 0; // 原文件流最后已提交封装序号。
    ProjectRawContinuation previousPart_; // 仅保留本写入器最近一次发布的末段。
    ProjectRawPredecessorChecks predecessorChecks_;
    std::shared_ptr<FileArtifactDetail::ReferenceCache> referenceCache_;
    std::uint64_t usedBytes_ = 0; // 含失败前缀的累计实际读取量，不作业务准入预算。
    std::uint64_t completeCount_ = 0; // 完整归档快照数，不等于成功落地观察数。
    ProjectResult failure_; // 首次归档故障封锁本lane，不覆盖原API采集清退。
    bool appendPrepared_ = false;
};

// 读取一个已发布文件证据，核验完整前链/标记/raw/blob摘要。失败时out不发布。
ProjectResult ReadFileArtifact(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, FileArtifact& out);
// 流式回调只收到候选字节；整体返回成功前不可发布；out.bytes为空。
using FileArtifactByteVisitor = std::function<ProjectResult(std::uint64_t offset, std::string_view bytes)>;
ProjectResult VisitFileArtifact(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, FileArtifact& out, const FileArtifactByteVisitor& visitor = {},
    const std::function<bool()>& cancel = {});
// 借唯一项目写租约追加用户显式选择的通用文件参考。成功out含strict归档重读的完整bytes。
// 失败out仅保实际归档回执，complete=false；不制造事件源坐标或历史装载认证。
ProjectResult CaptureSelectedFileReference(ProjectDocument& project, std::string_view sampleId,
    const std::wstring& path, FileArtifact& out, const std::atomic_bool* cancel = nullptr);
// 顺序读取已发布文件流；坏尾返回失败并保留先前已核验行，旧sample无文件流返回空列表。
ProjectResult ListFileArtifacts(const ProjectDocument& project, std::string_view sampleId,
    std::vector<FileArtifact>& out);
// 仅导出重新核验的完整归档字节；password为空为原字节，非空只接受ASCII ksword循环XOR。
// 同目录临时文件刷盘/散列后按句柄原子改名，已有目标拒绝；原归档始终不变。
ProjectResult ExportFileArtifact(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, const std::wstring& destination, std::string_view password, std::string& exportedSha256);
// 统一typed JSON投影，不含blob原字节；源坐标、身份、采样/缺口状态全部保留。
Evidence::JsonValue FileArtifactJson(const FileArtifact& artifact);

} // namespace Ksword::BehaviorAnalysis
