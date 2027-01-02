#include "ProjectNetworkEvidence.h"

#include "ProjectStorage.h"
#include "../Archive/SegmentInspection.h"
#include <deque>

namespace Ksword::BehaviorAnalysis {

// 与写入器共享同一私有访问桥，只借用项目已固定的目录，不取得写入权。
struct ProjectNetworkEvidenceAccess {
    static const ProjectStorage::Directory* Root(const ProjectDocument& project) { return project.RootForRead(); }
};

namespace {
namespace Archive = ks::cli::behavior_analysis::archive;
using namespace ProjectStorage;

// 读取网络专用检查点原文。目录与文件名完全由已校验 sample UUID 和正整数生成。
ProjectResult Marker(const Directory& root, std::string_view sampleId, std::uint64_t ordinal, JsonValue& out)
{
    return Read(root, {L"samples", WideAscii(sampleId), L"checkpoints-network"}, NumberFile(ordinal), {}, out);
}

// 将持久来源声明还原为原归档器的强类型绑定；不把历史声明升级为当前活采集权限。
bool Binding(const JsonValue& marker, const ProjectInfo& project, std::string_view sampleId,
    Archive::NetworkEvidenceBinding& out)
{
    std::string epoch; // 来源代次的 UUID 文本。
    std::uint64_t domain = 0; // 来源实际时钟域。
    if (!GetString(marker, "sourceId", out.sourceId) || !GetUuid(marker, "sourceEpoch", epoch) ||
        !GetString(marker, "clockId", out.clockId) || !GetString(marker, "bootId", out.bootId) ||
        !GetNumber(marker, "clockDomain", domain)) return false;
    out.project = UuidBytes(project.projectId);
    out.sample = UuidBytes(sampleId);
    out.sourceEpoch = UuidBytes(epoch);
    if (domain == static_cast<std::uint8_t>(Archive::NetworkTimeDomain::Qpc)) {
        std::uint64_t frequency = 0; // 只有 QPC 来源带频率。
        if (!GetNumber(marker, "frequencyHz", frequency) || !frequency) return false;
        out.frequencyHz = frequency;
    } else if (domain != static_cast<std::uint8_t>(Archive::NetworkTimeDomain::FileTime) ||
        !IsNull(marker, "frequencyHz")) return false;
    out.clockDomain = static_cast<Archive::NetworkTimeDomain>(domain);
    return true;
}

// v1检查点允许没有成员窗口；新字段只恢复筛选身份，不提升原包的归属等级。
bool TargetWindows(const JsonValue& marker, std::vector<ProjectNetworkTargetWindow>& out)
{
    const auto* value = marker.find("targetWindows"); // 旧单目标档没有该可选字段。
    if (!value)
    {
        return true;
    }
    const auto* windows = value->asArray(); // 新检查点中声明的全部已接管实例。
    if (!windows)
    {
        return false;
    }
    for (const auto& item : *windows)
    {
        ProjectNetworkTargetWindow window; // 逐项验证后才加入可发布快照。
        std::uint64_t pid = 0; // 无损读取后校验Win32 PID范围。
        const auto* root = item.find("root"); // 根成员标志必须是原生布尔值。
        if (!GetNumber(item, "pid", pid) || !pid || pid >= UINT32_MAX ||
            !GetNumber(item, "creationFileTime", window.creationFileTime) || !window.creationFileTime ||
            !GetNumber(item, "startUtc", window.startUtc) || !window.startUtc ||
            (!IsNull(item, "endUtc") && (!GetNumber(item, "endUtc", window.endUtc) ||
                !window.endUtc || window.endUtc < window.startUtc)) ||
            !root || !root->tryGetBool(window.root) ||
            !GetString(item, "endReason", window.endReason) || !IsText(window.endReason, 64))
        {
            return false;
        }
        window.pid = static_cast<std::uint32_t>(pid);
        if (const auto* image = item.find("processImage"); image && image->type() != Evidence::JsonType::Null)
        {
            window.processImage = Evidence::ReadCapturedProcessImage(*image, window.pid, window.creationFileTime);
            if (!window.processImage) return false;
        }
        for (const auto& previous : out)
        {
            if (previous.pid == window.pid && previous.creationFileTime == window.creationFileTime)
            {
                return false;
            }
        }
        out.push_back(std::move(window));
    }
    return true;
}
} // namespace

std::optional<Evidence::CapturedProcessImage> ReadNetworkProcessImage(const ProjectNetworkCheckpoint& checkpoint,
    const Archive::NetworkFlowMetadata& observation)
{
    if (!observation.processId) return {};
    const bool verified = observation.processAttribution == Archive::NetworkFlowMetadata::ProcessAttribution::VerifiedInstance;
    if (!verified && (checkpoint.source.clockDomain != Archive::NetworkTimeDomain::FileTime ||
        !observation.sourceTimestamp)) return {};
    const ProjectNetworkTargetWindow* matched = nullptr;
    for (const auto& window : checkpoint.targetWindows)
    {
        if (window.pid != observation.processId) continue;
        if (verified)
        {
            if (!observation.processCreatedUtc100ns || window.creationFileTime != observation.processCreatedUtc100ns) continue;
        }
        else
        {
            const auto resolution = checkpoint.scope ? checkpoint.scope->resolution100ns :
                observation.processAttribution == Archive::NetworkFlowMetadata::ProcessAttribution::EndpointTableHint ? 10000u : 1u;
            if (observation.sourceTimestamp < window.startUtc ||
                (window.endUtc && (observation.sourceTimestamp >= window.endUtc ||
                    window.endUtc - observation.sourceTimestamp < resolution))) continue;
        }
        if (matched) return {}; // 重叠窗口不靠名称或容器顺序选择实例。
        matched = &window;
    }
    return matched ? matched->processImage : std::nullopt;
}

// 校验标记、完整网络正文、前段序号与散列。回调借用字节，仅在本函数成功后才能对外发布。
ProjectResult ReadNetworkEvidence(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, ProjectNetworkCheckpoint& out, const Archive::NetworkFlowBlockVisitor& visitor)
{
    using namespace ProjectStorage;
    out = {};
    const auto* root = ProjectNetworkEvidenceAccess::Root(project); // 固定目录租约归原项目所有者。
    if (!root || !project.Info()) return Failure(ProjectError::NotOpen, "networkProject");
    if (!ordinal) return Failure(ProjectError::InvalidArgument, "networkOrdinal");
    SampleRecord sample; // 查询原 sample 冻结描述，避免把另一个采样的标记接过来。
    if (const auto status = project.ReadSample(sampleId, sample); !status) return status;
    JsonValue marker;
    if (const auto status = Marker(*root, sampleId, ordinal, marker); !status) return status;
    ProjectNetworkCheckpoint draft; // 失败不发布任何已读端点。
    std::uint64_t pid = 0;
    if (!IsString(marker, "kind", "network-archive-checkpoint-v1") ||
        !IsString(marker, "projectId", project.Info()->projectId) || !IsString(marker, "sampleId", sampleId) ||
        !IsString(marker, "descriptionHash", sample.info.descriptionHash) ||
        !GetNumber(marker, "ordinal", draft.ordinal) || draft.ordinal != ordinal ||
        !GetNumber(marker, "endOffset", draft.endOffset) || !GetNumber(marker, "lastSequence", draft.lastSequence) ||
        !GetHash(marker, "sha256", draft.sha256) || !GetNumber(marker, "requestedPid", pid) || !pid || pid >= UINT32_MAX ||
        !GetNumber(marker, "requestedCreation", draft.requestedCreation) || !draft.requestedCreation ||
        !GetString(marker, "stopReason", draft.stopReason) || !IsText(draft.stopReason, 64) ||
        !Binding(marker, *project.Info(), sampleId, draft.source) || !TargetWindows(marker, draft.targetWindows)) {
        return Failure(ProjectError::Corrupt, "networkCheckpointDocument");
    }
    draft.requestedPid = static_cast<std::uint32_t>(pid);
    if (const auto* frozen = marker.find("targetScopeSnapshot"))
    {
        ProjectNetworkScope scope; // 此值只核对历史筛选条件，不能授予实时控制权。
        const auto snapshot = CaptureScopeSnapshot::Read(*frozen);
        std::uint64_t resolution = 0, rejected = 0;
        if (!snapshot || !IsString(marker, "targetScope", "authorized-instance-header-windows") ||
            draft.source.clockDomain != Archive::NetworkTimeDomain::FileTime ||
            !GetNumber(marker, "scopeTimeResolution100ns", resolution) || (resolution != 1 && resolution != 10000) ||
            !GetNumber(marker, "scopeFiltered", scope.filtered) || !GetNumber(marker, "scopeUnknown", scope.unknown) ||
            !GetNumber(marker, "scopeRejected", rejected) || scope.unknown > UINT64_MAX - scope.filtered ||
            rejected != scope.filtered + scope.unknown)
            return Failure(ProjectError::Corrupt, "networkScopeSnapshot");
        scope.snapshot = *snapshot;
        scope.resolution100ns = static_cast<std::uint32_t>(resolution);
        draft.scope = std::move(scope);
    }

    // 每段绑定前一标记的摘要及末序号；顺序浏览者使用 LoadNetworkEvidenceTail 核验整条链。
    std::optional<std::uint64_t> previousSequence;
    if (ordinal > 1) {
        JsonValue previous;
        std::string previousHash;
        std::uint64_t sequence = 0;
        if (const auto status = Marker(*root, sampleId, ordinal - 1, previous); !status) {
            return Failure(ProjectError::RecoveryRequired, "networkPreviousCheckpoint", status.nativeError);
        }
        if (!GetHash(previous, "sha256", previousHash) || !IsString(marker, "previousSha256", previousHash) ||
            !IsString(previous, "projectId", project.Info()->projectId) || !IsString(previous, "sampleId", sampleId) ||
            !GetNumber(previous, "lastSequence", sequence) || !sequence) {
            return Failure(ProjectError::Corrupt, "networkCheckpointChain");
        }
        previousSequence = sequence;
    } else if (!IsNull(marker, "previousSha256")) {
        return Failure(ProjectError::Corrupt, "networkFirstCheckpoint");
    }
    const Archive::SegmentIdentity identity{Archive::StreamKind::Raw, ordinal,
        UuidBytes(project.Info()->projectId), UuidBytes(sampleId)};
    const auto name = Archive::NameInspectionSegment(identity); // 文件名沿用统一 Stored 段命名。
    Directory raw;
    if (const auto status = OpenDirectory(*root, {L"samples", WideAscii(sampleId), L"raw-network"}, raw); !status) return status;
    Handle file;
    if (!name) return Failure(ProjectError::Corrupt, "networkSegmentName");
    if (const auto status = OpenFile(raw, name->fileName, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, file); !status) return status;
    std::string hash; // 摘要只覆盖已发布前缀，未发布尾部不成为产品结果。
    if (const auto status = HashArchivePrefix(file.get(), draft.endOffset, hash); !status) return status;
    if (hash != draft.sha256) return Failure(ProjectError::Corrupt, "networkCheckpointHash");
    const auto framing = Archive::ScanOpenSegment(file.get(), {identity, draft.endOffset, previousSequence});
    if (framing.status != Archive::SegmentScanStatus::FramingComplete || framing.lastSequence != draft.lastSequence) {
        return Failure(ProjectError::Corrupt, "networkCheckpointFraming", framing.error.win32Error);
    }
    bool scopeMatches = true; // 原逐块读侧同时核验范围；调用者仍只在整段成功后发布草稿。
    const auto decoded = Archive::ScanOpenNetworkEvidence(file.get(), draft.source, ordinal, draft.endOffset,
        [&](const auto& block, const auto& flows, std::span<const Archive::RecordView> records)
        {
            if (draft.scope)
            {
                for (const auto& flow : flows)
                {
                    const auto& row = flow.observation;
                    if (!row.processId || draft.scope->snapshot.Evaluate(row.processId, 0, 0,
                        row.sourceTimestamp, draft.scope->resolution100ns) != CaptureScopeDecision::Accepted)
                        scopeMatches = false;
                }
            }
            if (scopeMatches && visitor) visitor(block, flows, records);
        });
    if (decoded.framing.status != Archive::SegmentScanStatus::FramingComplete || !decoded.eof ||
        decoded.checkedBytes != draft.endOffset || decoded.framing.lastSequence != draft.lastSequence || !scopeMatches) {
        return Failure(ProjectError::Corrupt, "networkCheckpointBody", decoded.framing.error.win32Error);
    }
    draft.loss = decoded.loss; // 只有整段正文、EOF和摘要均核验成功后才发布真实损失计数。
    out = std::move(draft);
    return {};
}

// 开始采集前只加载一次已有链；发现中断时保持现场，拒绝换段隐藏损坏材料。
ProjectResult LoadNetworkEvidenceTail(const ProjectDocument& project, std::string_view sampleId,
    ProjectNetworkCheckpoint& out, const std::function<bool()>& isCanceled)
{
    using namespace ProjectStorage;
    out = {};
    const auto* root = ProjectNetworkEvidenceAccess::Root(project);
    if (!root || !project.Info()) return Failure(ProjectError::NotOpen, "networkProject");
    SampleRecord sample;
    if (const auto status = project.ReadSample(sampleId, sample); !status) return status;
    for (std::uint64_t ordinal = 1;; ++ordinal) {
        if (isCanceled && isCanceled()) return {};
        JsonValue marker; // 先区分标记不存在与标记已存在但正文缺失。
        const auto found = Marker(*root, sampleId, ordinal, marker);
        if (found.error == ProjectError::NotFound) return {};
        if (!found) return found;
        ProjectNetworkCheckpoint checked;
        if (const auto status = ReadNetworkEvidence(project, sampleId, ordinal, checked); !status) return status;
        out = std::move(checked);
        if (ordinal == UINT64_MAX) return Failure(ProjectError::LimitExceeded, "networkOrdinalOverflow");
    }
}

// 顺序核验一次并保存最近窗口；单段失败只丢弃该段草稿，保留先前已核验前缀。
ProjectNetworkReplay ReadProjectNetworkReplay(const ProjectDocument& project, std::string_view sampleId,
    const std::function<bool()>& isCanceled, std::uint64_t maxSegments, std::size_t maxRows,
    std::optional<std::uint64_t> beforeSequence, const ProjectNetworkReplayObserver& observer)
{
    using namespace ProjectStorage;
    ProjectNetworkReplay out; // 本轮只读回放的独立结果。
    const auto* root = ProjectNetworkEvidenceAccess::Root(project); // 借用当前项目固定目录。
    if (!root || !project.Info())
    {
        out.status = Failure(ProjectError::NotOpen, "networkProject");
        return out;
    }
    std::deque<Archive::NetworkStoredFlowPreview> recent; // 跨段有界保留最近真实包。
    for (std::uint64_t ordinal = 1;; ++ordinal)
    {
        if (isCanceled && isCanceled())
        {
            out.canceled = true;
            return out;
        }
        JsonValue marker; // 只探测已发布标记，不根据裸文件猜测来源存在。
        out.status = Marker(*root, sampleId, ordinal, marker);
        if (out.status.error == ProjectError::NotFound)
        {
            out.status = {};
            break;
        }
        if (!out.status)
        {
            out.failedOrdinal = ordinal;
            break;
        }
        if (maxSegments && ordinal > maxSegments)
        {
            out.previewLimited = true;
            break;
        }

        // 回调内容先保存在段内草稿，摘要、正文和末记全部通过后才并入窗口。
        ProjectNetworkCheckpoint checked; // 当前段正式读侧输出的冻结来源绑定。
        std::deque<Archive::NetworkStoredFlowPreview> draft; // 当前段最近行，不持有扫描缓冲。
        std::uint64_t count = 0; // 当前段实际流记录数。
        std::uint64_t eligible = 0; // 当前段符合历史窗口的包数，整段验证成功后才发布。
        const Archive::SegmentIdentity identity{Archive::StreamKind::Raw, ordinal,
            UuidBytes(project.Info()->projectId), UuidBytes(sampleId)};
        out.status = ReadNetworkEvidence(project, sampleId, ordinal, checked,
            [&](const auto&, const auto& flows, std::span<const Archive::RecordView> records)
            {
                count += flows.size();
                for (const auto& record : records)
                {
                    auto preview = Archive::PreviewStoredNetworkFlow(identity, record); // 共用已校验正文投影。
                    if (preview && observer.record)
                    {
                        observer.record(*preview); // 回调先暂存活动点，当前段未验证不能发布。
                    }
                    if (!preview || (beforeSequence && preview->flow.recordSequence >= *beforeSequence))
                    {
                        continue;
                    }
                    ++eligible;
                    if (!maxRows)
                    {
                        continue; // 计数和完整核验独立于UI保留条数。
                    }
                    draft.push_back(std::move(*preview));
                    if (draft.size() > maxRows)
                    {
                        draft.pop_front();
                    }
                }
            });
        if (!out.status)
        {
            out.failedOrdinal = ordinal;
            break;
        }
        if (isCanceled && isCanceled())
        {
            out.canceled = true;
            return out;
        }

        // ReadNetworkEvidence已独立核验每条来源与检查点绑定，发布时保留此验证等级。
        if (count > UINT64_MAX - out.totalRecords || eligible > UINT64_MAX - out.eligibleRecords)
        {
            out.status = Failure(ProjectError::LimitExceeded, "networkReplayCountOverflow");
            out.failedOrdinal = ordinal;
            break;
        }
        out.totalRecords += count;
        out.eligibleRecords += eligible;
        out.checkpoint = std::move(checked);
        if (observer.verifiedSegment)
        {
            observer.verifiedSegment(); // 计数、完整段及来源验证通过后才提交摘要。
        }
        for (auto& row : draft)
        {
            row.sourceTrust = Archive::NetworkSourceTrust::MatchedVerifiedBinding;
            row.processImage = ReadNetworkProcessImage(out.checkpoint, row.flow.observation);
            recent.push_back(std::move(row));
            if (recent.size() > maxRows)
            {
                recent.pop_front();
            }
        }
        if (ordinal == UINT64_MAX)
        {
            out.status = Failure(ProjectError::LimitExceeded, "networkOrdinalOverflow");
            break;
        }
    }
    out.records.reserve(recent.size());
    for (auto& row : recent)
    {
        out.records.push_back(std::move(row));
    }
    return out;
}

} // namespace Ksword::BehaviorAnalysis
