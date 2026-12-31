#include "ProjectReplay.h"
#include "RecordedProcessNames.h"

#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectApiCheckpoint.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectEtwCheckpoint.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectStorage.h"
#include "../../../shared/usermode/backend/monitor/EtwRecordReplay.h"

#include <deque>
#include <filesystem>
#include <iterator>
#include <mutex>
#include <set>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis {

// 同一原异步读取槽的caller-owned状态；只保存native成功前缀，不重写API/ETW读侧。
class ProjectReplayReadSession final {
public:
    std::mutex mutex; // 取消旧请求和后续请求之间串行更新。
    ProjectReplayRequest identity; // manifest/project/sample/冻结描述共同判定原采样。
    Ksword::Evidence::ApiNativeExecutionReadCursor<EvidenceRecord> native; // 已成功Replay及既有展示窗口。
};

// 页面创建并持有读取会话；生命周期结束即释放原封段pin，不注册全局缓存。
std::shared_ptr<ProjectReplayReadSession> CreateProjectReplayReadSession()
{
    return std::make_shared<ProjectReplayReadSession>();
}

namespace {

namespace Project = Ksword::BehaviorAnalysis;
namespace Storage = Project::ProjectStorage;
namespace Archive = ks::cli::behavior_analysis::archive;
constexpr wchar_t kManifestName[] = L"project.ksaproj"; // 正式项目清单的固定名称。

// 将共享项目错误保留给桌面状态区，兼顾项目错误类型和具体失败步骤。
std::string ReplayDiagnostic(const Project::ProjectResult& result) {
    return std::string(Project::ProjectErrorName(result.error)) + "/" + result.detail;
}

// 校验并固定用户选择的本地项目根。只读打开期间保留其父目录身份。
Project::ProjectResult PinProjectRoot(const std::wstring& path, Storage::Directory& root) {
    const std::filesystem::path manifest(path); // 保留原始 UTF-16 路径。
    if (!manifest.is_absolute() || !IsProjectReplayManifest(path)) {
        return Storage::Failure(Project::ProjectError::InvalidArgument, "replayManifest");
    }
    return Storage::OpenRoot(manifest.parent_path().wstring(), false, false, root);
}

// 返回无法发布的新请求回执，控件层继续保留上次提交的数据和详情。
ProjectReplayEvidence ReplayFailure(const Project::ProjectResult& result) {
    ProjectReplayEvidence evidence; // 失败时没有段身份或预览行。
    evidence.raw.diagnostic = ReplayDiagnostic(result);
    evidence.raw.systemError = result.nativeError;
    evidence.windowReadFailed = true;
    return evidence;
}

// 只有专用读取器在同一只读句柄核验首尾和原包成功后，才投影这批单源线索。
ProjectReplayEvidence ReadCallbackProjectReplay(const Project::ProjectDocument& project, const ProjectReplayRequest& request,
    std::optional<std::uint64_t> beforeSequence) {
    Project::ProjectCallbackEvidenceReceipt receipt;
    if (const auto status = Project::ReadInitialCallbackEvidence(project, request.sampleId, receipt); !status) {
        return ReplayFailure(status);
    }

    ProjectReplayEvidence result;
    auto& raw = result.raw;
    raw.identity = SegmentIdentity{std::move(receipt.projectId), std::move(receipt.sampleId),
        static_cast<std::uint32_t>(Archive::StreamKind::Raw), receipt.segmentOrdinal};
    raw.fileBytes = raw.framedBytes = raw.decodedPrefixBytes = receipt.boundary.byteOffset;
    raw.lastBlockOrdinal = receipt.boundary.blockOrdinal;
    raw.lastSequence = receipt.boundary.lastSequence;
    raw.blocks = 1; // 专用格式仅允许一个完整块。
    raw.records = receipt.records.size() + 2; // 计划和尾记是帧记录，不是结果行。
    raw.rows.reserve(receipt.records.size());
    const auto hint = [](std::uint32_t id) { return id ? std::to_wstring(id) : L"未知"; };
    for (const auto& source : receipt.records) {
        if (beforeSequence && source.rawSequence >= *beforeSequence) continue;
        const auto& event = source.event;
        auto& row = raw.rows.emplace_back();
        row.sequence = source.rawSequence;
        row.offset = source.rawOffset;
        row.blockOrdinal = receipt.boundary.blockOrdinal;
        row.segmentOrdinal = receipt.segmentOrdinal;
        row.type = 3; // 专用读取器只接受 Stored RawRecord v1。
        row.schemaVersion = 1;
        row.payloadBytes = static_cast<std::uint32_t>(source.inlineOffset - source.rawOffset -
            Archive::kRecordHeaderBytes + sizeof(event));
        row.callback = CallbackReplayObservation{event.sequence, source.inlineOffset, static_cast<std::uint32_t>(sizeof(event)),
            event.originatingProcessId, event.originatingThreadId, event.targetProcessId, event.targetThreadId, event.timeUtc100ns};
        row.preview = L"回调上下文 PID/TID 提示：" + hint(row.callback->contextPid) + L" / " + hint(row.callback->contextTid) +
            L"\r\n目标 PID/TID 提示：" + hint(row.callback->targetPid) + L" / " + hint(row.callback->targetTid) +
            L"\r\n来源时间（FILETIME）：" + (event.timeUtc100ns > 0 ? std::to_wstring(event.timeUtc100ns) : L"未知") +
            L"\r\n内联原包字节偏移：" + std::to_wstring(row.callback->inlineOffset) +
            L"    原包长度：" + std::to_wstring(row.callback->inlineBytes) + L" B";
    }
    raw.eligibleRows = raw.rows.size();
    if (raw.rows.size() > kEvidenceRows) {
        raw.rows.erase(raw.rows.begin(), raw.rows.end() - kEvidenceRows);
    }
    result.callback = CallbackReplayBatch{std::move(receipt.plan), receipt.end, std::move(receipt.prefixSha256)};
    return result;
}

void AppendRecentRows(std::deque<EvidenceRecord>& recent, std::vector<EvidenceRecord>& segmentRows) {
    for (auto& row : segmentRows) {
        if (recent.size() == kEvidenceRows) recent.pop_front();
        recent.push_back(std::move(row));
    }
}

ProjectReplayEvidence ApiCheckpointUnavailable(bool legacy) {
    ProjectReplayEvidence result;
    result.checkpoint.kind = ReplayCheckpointKind::PassiveApi;
    result.checkpoint.state = legacy ? CheckpointState::NotPublished : CheckpointState::Pending;
    if (!legacy) result.checkpoint.pendingOrdinal = 1;
    result.raw.diagnostic = legacy ? "apiCheckpointLegacyUnpublished" : "checkpointPending";
    return result;
}

// 同一只读句柄内核验整个提交段，仅在校验成功后发布回调暂存的记录。
ProjectReplayEvidence ReadApiProjectReplay(const Project::ProjectDocument& project, const ProjectReplayRequest& request,
    ProjectReplayMode mode, std::optional<bool>& mixedEtw, std::optional<std::uint64_t> beforeSequence,
    const std::function<bool()>& isCanceled, Ksword::Evidence::ApiNativeExecutionReadCursor<EvidenceRecord>* nativeCursor) {
    ProjectReplayEvidence result;
    result.checkpoint.kind = ReplayCheckpointKind::PassiveApi;
    std::deque<EvidenceRecord> recent;
    Project::ProjectApiCheckpoint committed;
    Ksword::Evidence::ApiTransferCandidateWindow<EvidenceRecord> transfers(
        {request.projectId, request.sampleId, {}, {}}); // 全前缀共享有界链状态，独立于事件表窗口。
    std::string sourceEpoch; // 经首段计划核验的来源代次。

    for (std::uint64_t ordinal = 1; ordinal != 0; ++ordinal) {
        if (isCanceled && isCanceled()) return result;
        SegmentEvidence staged; // 本段核验失败时随迭代丢弃，保留已发布前缀。
        RecordedProcessNames stagedNames; // 本段所有普通API来源和创建目标，不受事件窗及候选窗裁剪。
        std::deque<EvidenceRecord> stagedRows; // 回调只保留当前段最近窗口，不暂存整段事件。
        auto stagedTransfers = transfers; // 本段未通过散列及检查点前不发布链路。
        auto stagedEpoch = sourceEpoch; // 来源声明同样随整段事务提交。
        const auto status = Project::ReadApiCheckpoint(project, request.sampleId, ordinal,
            committed.ordinal ? &committed : nullptr, committed,
            [&](const Archive::SegmentIdentity& identity, const Archive::BlockInfo& block,
                 const std::vector<Archive::DecodedRecord>& records) {
                if (isCanceled && isCanceled()) return false;
                ++staged.blocks;
                staged.records += records.size();
                for (const auto& record : records) {
                    const auto* raw = std::get_if<Archive::RawRecordV1>(&record.body);
                    if (!raw) return false;
                    const auto clue = Project::ReadCommittedApiPacket(*raw);
                    if (!clue)
                    {
                        const auto metadata = Ksword::Evidence::ParseJson(raw->metadataJson);
                        if (metadata.ok() && Storage::IsString(metadata.value, "kind", Project::kApiFollowDocumentPartKind))
                        {
                            continue; // 完整文档已由检查点消费，物理计数保留，不将片段作为事件行。
                        }
                    }
                    auto row = PreviewCommittedApiRecord(block, record, *raw, identity.ordinal);
                    stagedNames.rememberRecord(row); // 先收强资料；整个checkpoint回调成功前不写入旧前缀。
                    if (clue) {
                        if (clue->clue)
                        {
                            stagedTransfers.Accept(*clue, row, identity.ordinal, record.recordSequence, stagedEpoch);
                        }
                        else
                        {
                            stagedTransfers.ObserveUnclassifiedSectionView(*clue, identity.ordinal,
                                record.recordSequence, stagedEpoch); // 坏AASM2仍保原键，不能借分类失败抹去冲突。
                        }
                    }
                    if (!row.apiClue.empty()) ++staged.apiClues;
                    if (!beforeSequence || row.sequence < *beforeSequence) {
                        ++staged.eligibleRows;
                        if (stagedRows.size() == kEvidenceRows)
                        {
                            stagedRows.pop_front();
                        }
                        stagedRows.push_back(std::move(row));
                    }
                }
                return true;
            }, Project::ProjectEvidenceLane::Primary, [&](const Ksword::Evidence::JsonValue& plan) {
                return !(isCanceled && isCanceled()) && Storage::GetUuid(plan, "sourceEpoch", stagedEpoch);
            });

        if (!status) {
            result.checkpoint.state = status.error == Project::ProjectError::NotFound ? CheckpointState::Pending : CheckpointState::Partial;
            result.checkpoint.pendingOrdinal = ordinal;
            result.raw.diagnostic = ReplayDiagnostic(status);
            result.raw.systemError = status.nativeError;
            break;
        }

        mixedEtw = committed.mixedEtw; // 仅接受已核验的冻结计划声明。
        RecordedProcessNames committedNames; // 旧前缀优先，同实例只补已采路径。
        committedNames.merge(result.raw.processImages);
        committedNames.merge(stagedNames.images());
        staged.processImages = committedNames.images(); // 失败分支不会触及旧前缀的资料映射。
        staged.rows.assign(std::make_move_iterator(stagedRows.begin()), std::make_move_iterator(stagedRows.end()));
        // 先在独立草稿中完成来源段摘要；分配失败不触及此前已发布的候选前缀。
        stagedTransfers.CommitSegment(ordinal, committed.rawSha256, stagedEpoch);
        stagedTransfers.CommitSectionViews(committed, committed.terminalDocument); // 先完整strict，再发布同次节视图成功前缀。
        transfers = std::move(stagedTransfers);
        sourceEpoch = std::move(stagedEpoch);
        // 快照身份锚定采样，记录仍保留各自段号。线索总数覆盖所有已验证段。
        staged.identity = SegmentIdentity{request.projectId, request.sampleId, static_cast<std::uint32_t>(Archive::StreamKind::Raw), 1};
        staged.fileBytes = committed.rawFileBytes;
        staged.framedBytes = staged.decodedPrefixBytes = committed.rawEnd.byteOffset;
        staged.lastBlockOrdinal = committed.rawEnd.blockOrdinal;
        staged.lastSequence = committed.rawEnd.lastSequence;
        staged.apiClues += result.raw.apiClues;
        staged.eligibleRows += result.raw.eligibleRows;
        for (auto& row : staged.rows) {
            ApplyCommittedApiClueSource(row, committed.source);
        }
        AppendRecentRows(recent, staged.rows);
        result.raw = std::move(staged);
        result.checkpoint.lastVerifiedOrdinal = ordinal;
        result.checkpoint.rawEnd = committed.rawEnd.byteOffset;
        result.checkpoint.apiArchiveSource = committed.source;
        result.checkpoint.recordedRuleSourceSha256 = committed.ruleSourceSha256;
        result.apiSourcePackets = committed.lastSourceSequence;

        if (committed.finalSegment) {
            if (!committed.startup.isNull())
            {
                // 原回放worker在终段验证后冻结快照，不回查当前PID或调用Agent。
                result.checkpoint.apiStartupJson = Ksword::Evidence::WriteJson(committed.startup);
            }
            if (!committed.processExit.isNull())
            {
                result.checkpoint.apiProcessExitJson = Ksword::Evidence::WriteJson(committed.processExit);
            }
            if (!committed.termination.isNull())
            {
                result.checkpoint.apiTerminationJson = Ksword::Evidence::WriteJson(committed.termination);
            }
            if (!committed.captureIntegrity.isNull())
            {
                // 归档终段校验与采集缺口分别保存，空结果也不能丢掉原来源状态。
                result.checkpoint.apiCaptureIntegrityJson = Ksword::Evidence::WriteJson(committed.captureIntegrity);
            }
            result.checkpoint.state = CheckpointState::Verified;
            break;
        }
        if (mode == ProjectReplayMode::SelectionPreview) {
            result.checkpoint.state = CheckpointState::PreviewLimited;
            break;
        }
    }

    result.raw.rows.assign(std::make_move_iterator(recent.begin()), std::make_move_iterator(recent.end()));
    result.raw.transferCandidates.assign(transfers.Candidates().begin(), transfers.Candidates().end());
    result.raw.transferCandidateCount = transfers.CandidateCount();
    result.raw.apcTransferCandidates.assign(transfers.ApcCandidates().begin(), transfers.ApcCandidates().end());
    result.raw.apcTransferCandidateCount = transfers.ApcCandidateCount();
    result.raw.contextTransferCandidates.assign(transfers.ContextCandidates().begin(), transfers.ContextCandidates().end());
    result.raw.contextTransferCandidateCount = transfers.ContextCandidateCount();
    result.raw.sectionMapRequests = transfers.Requests();
    result.raw.evictedSectionMaps = transfers.EvictedRequests();
    for (auto& mapping : result.raw.sectionMapRequests) // 同一已核验前缀中的映射来源声明。
    {
        if (result.checkpoint.apiArchiveSource)
        {
            ApplyCommittedApiClueSource(mapping.row, *result.checkpoint.apiArchiveSource);
        }
    }
    for (auto& candidate : result.raw.contextTransferCandidates) // candidate 只属于已核验提交前缀。
    {
        if (result.checkpoint.apiArchiveSource)
        {
            ApplyCommittedApiClueSource(candidate.write, *result.checkpoint.apiArchiveSource);
            ApplyCommittedApiClueSource(candidate.context, *result.checkpoint.apiArchiveSource);
        }
    }
    result.raw.evictedTransferWrites = transfers.EvictedWrites();
    for (auto& candidate : result.raw.apcTransferCandidates) // 只给已提交前缀中的 APC 双方附来源。
    {
        if (result.checkpoint.apiArchiveSource)
        {
            ApplyCommittedApiClueSource(candidate.write, *result.checkpoint.apiArchiveSource);
            ApplyCommittedApiClueSource(candidate.queue, *result.checkpoint.apiArchiveSource);
        }
    }
    for (auto& candidate : result.raw.transferCandidates) {
        if (result.checkpoint.apiArchiveSource) {
            ApplyCommittedApiClueSource(candidate.write, *result.checkpoint.apiArchiveSource);
            ApplyCommittedApiClueSource(candidate.threadCreate, *result.checkpoint.apiArchiveSource);
        }
    }
    // 复用原后台读任务逐段消费完整前链；取消透传，展示窗口不限制原档核验范围。
    result.raw.nativeExecution = Ksword::Evidence::ReadApiNativeExecutionProjection<EvidenceRecord>(
        project, {request.projectId, request.sampleId, {}, {}}, result.raw.transferCandidates,
        result.raw.apcTransferCandidates, result.raw.contextTransferCandidates,
        result.raw.sectionMapRequests, result.raw.evictedSectionMaps, isCanceled, nativeCursor);
    return result;
}

// 通过固定目录句柄读取指定段。已发布段从同一文件句柄复核散列、身份和端点。
SegmentEvidence ReadRawSegment(const Storage::Directory& directory, const ProjectReplayRequest& request,
    std::uint64_t ordinal, std::optional<std::uint64_t> beforeSequence, const std::function<bool()>& isCanceled) {
    const auto digits = std::to_wstring(ordinal); // 规范段文件名的十进制编号。
    const auto name = std::wstring(20 - digits.size(), L'0') + digits + L".ksaseg"; // 项目内固定文件名。
    Storage::Handle file; // 禁止其它句柄在本次读回期间写入或删除文件。
    if (const auto status = Storage::OpenFile(directory, name, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, file); !status) {
        return ReplayFailure(status).raw;
    }
    const SegmentIdentity expected{request.projectId, request.sampleId, 1, ordinal}; // 正确的 raw 段头身份。
    auto result = ReadOpenStoredEvidence(file.get(), std::nullopt, &expected, StoredReadMode::LegacyProject,
        beforeSequence, isCanceled);
    std::string hash; // 仅旧导入沿原句柄取得已有映射摘要，正式ETW走同次checkpoint扫描。
    if (result.diagnostic.empty() && Storage::HashArchivePrefix(file.get(), result.decodedPrefixBytes, hash))
    {
        Ksword::Evidence::CommitApiTransferCandidateSegment(result.transferCandidates,
            result.apcTransferCandidates, result.contextTransferCandidates,
            {request.projectId, request.sampleId, {}, {}}, ordinal, hash);
        for (auto& mapping : result.sectionMapRequests)
        {
            Ksword::Evidence::CommitApiTransferEvidenceSha256({request.projectId, request.sampleId, {}, {}},
                mapping.evidence, ordinal, hash, {}, mapping.sha256);
        }
    }
    return result;
}

// 首标记缺失时识别专用段或旧档；持续计划等待首次发布。
ProjectReplayEvidence ReadBeforeFirstCheckpoint(const Project::ProjectDocument& project,
    const Storage::Directory& directory, const ProjectReplayRequest& request,
    std::optional<std::uint64_t> beforeSequence, const std::function<bool()>& isCanceled,
    Ksword::Evidence::ApiNativeExecutionReadCursor<EvidenceRecord>* nativeCursor) {
    ProjectReplayEvidence result; // 在项目回退与等待中只提交允许展示的内容。
    result.raw = ReadRawSegment(directory, request, 1, beforeSequence, isCanceled);
    if (result.raw.diagnostic == kCallbackProjectRequired) return ReadCallbackProjectReplay(project, request, beforeSequence);
    if (result.raw.diagnostic == kUnsupportedRawSource) return result;
    if (result.raw.identity && result.raw.blocks == 0 && result.raw.diagnostic.empty() && !result.raw.continuousEtwPlan) {
        // 裸段头不能证明已登记采样成功产出空批次；独立段诊断入口仍可显示段头。
        return ReplayFailure(Storage::Failure(Project::ProjectError::Corrupt, "replayRawHeaderOnly"));
    }
    if (result.raw.apiFollowRequiresCheckpoint.has_value()) {
        // 探测可能失败或看不到稍后出现的首段；回退句柄遇到跟随计划时不扫描剩余记录。
        return ApiCheckpointUnavailable(!*result.raw.apiFollowRequiresCheckpoint);
    }
    if (result.raw.continuousEtwPlan) {
        result.raw = {};
        result.raw.diagnostic = "checkpointPending";
        result.checkpoint.state = CheckpointState::Pending;
        result.checkpoint.pendingOrdinal = 1;
    } else {
        result.checkpoint.state = CheckpointState::NotPublished;
    }
    if (result.raw.diagnostic.empty() && !result.raw.continuousEtwPlan && !result.callback)
    {
        // 首检查点之前的旧档也沿同一流式读端，不提前持有全部原生正文。
        result.raw.nativeExecution = Ksword::Evidence::ReadApiNativeExecutionProjection<EvidenceRecord>(
            project, {request.projectId, request.sampleId, {}, {}}, result.raw.transferCandidates,
            result.raw.apcTransferCandidates, result.raw.contextTransferCandidates,
            result.raw.sectionMapRequests, result.raw.evictedSectionMaps, isCanceled, nativeCursor);
    }
    return result;
}

// 输入已固定项目、段号及窗口，复用同次检查点visitor；输出仅在整段及双侧引用通过后有效。
SegmentEvidence ReadCommittedEtwSegment(const Project::ProjectDocument& project, const Storage::Directory& root,
    Storage::Directory& rawDirectory, const ProjectReplayRequest& request,
    std::uint64_t ordinal, Project::ProjectEvidenceLane lane, std::optional<std::uint64_t> beforeSequence,
    const std::function<bool()>& isCanceled, Project::ProjectEtwCheckpoint& checkpoint,
    Project::ProjectResult& status, bool& missingMarker)
{
    SegmentEvidence staged; // 当前段自有行、计数和名称，失败时不发布。
    Storage::Handle pinnedFile; // visitor内取得同一只读文件pin，SHA返回后仍禁止写入和替换。
    Project::ProjectResult projectionStatus; // 保留固定句柄失败的真实存储错误。
    RecordedProcessNames stagedNames; // 本段名称不会在SHA通过前污染已提交映射。
    std::deque<EvidenceRecord> rows; // 本段展示滑窗，不按全档累计持有原包。
    Ksword::Evidence::JsonValue bindings; // 仅当前plan的关联声明，旧档缺字段保持空。
    std::optional<Project::CaptureScopeSnapshot> scope; // 同plan严格读取的冻结范围。
    std::set<std::uint64_t> declaredSequences; // 尚未找到原始记录的声明，坏坐标不能静默忽略。
    struct ProcessStartDraft
    {
        ks::r3::monitor::EtwProcessStartIdentity identity; // 同条模板/载荷身份，缺失以空值交正式读侧判定。
        std::uint32_t headerPid = 0; // 原来源报头PID，不充当子进程实例。
        std::uint32_t headerTid = 0; // 原来源报头TID，不补查当前现场。
        std::uint64_t sequence = 0; // 本条Stored原坐标。
    };
    std::vector<ProcessStartDraft> candidates; // 当前段全部候选，包含展示窗口外行。
    Project::ProjectEtwReadOptions options; // 同一次原扫描提供已解析JSON，保留全部原校验。
    options.cancelled = isCanceled;
    options.onPlan = [&](const Ksword::Evidence::JsonValue& metadata) {
        if (isCanceled && isCanceled()) return false;
        if (!pinnedFile)
        {
            if (rawDirectory.path.empty())
            {
                const auto sampleName = Storage::WideAscii(request.sampleId); // 原请求的规范采样目录名。
                projectionStatus = Storage::OpenDirectory(root,
                    {L"samples", sampleName, lane == Project::ProjectEvidenceLane::MixedEtw ? L"raw-etw" : L"raw"}, rawDirectory);
                if (!projectionStatus)
                {
                    return false;
                }
            }
            const auto digits = std::to_wstring(ordinal); // 原项目段号的固定宽度文件名。
            const auto name = std::wstring(20 - digits.size(), L'0') + digits + L".ksaseg"; // 同段身份，不扫描目录。
            projectionStatus = Storage::OpenFile(rawDirectory, name, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, pinnedFile);
            if (!projectionStatus)
            {
                return false;
            }
        }
        if (const auto* declared = metadata.find(Project::kProcessStartBindingsField))
        {
            const auto* frozen = metadata.find("targetScopeSnapshot"); // 不借用其它段或活采范围。
            scope = frozen ? Project::CaptureScopeSnapshot::Read(*frozen) : std::nullopt;
            if (declared->isNull() || (frozen && !scope))
            {
                return false; // 已保存坏范围必须失败；未保存时由正式读侧判定明确缺失状态。
            }
            const auto* records = declared->find("records"); // 本段声明目录，不扫描独立事实历史。
            const auto* entries = records ? records->asArray() : nullptr; // 正式版本要求完整数组。
            if (!Storage::IsString(*declared, "kind", "process-start-correlations-v1") || !entries)
            {
                return false;
            }
            for (const auto& entry : *entries)
            {
                std::uint64_t sequence = 0; // 正式目录中字符串形式的Stored坐标。
                if (!Storage::GetNumber(entry, "etwRecordSequence", sequence) ||
                    !sequence || !declaredSequences.insert(sequence).second)
                {
                    return false;
                }
            }
            bindings = *declared;
        }
        return true;
    };
    options.visitor = [&](const Archive::SegmentIdentity& identity, const Archive::BlockInfo& block,
        const Archive::DecodedRecord& record, const Ksword::Evidence::JsonValue& metadata)
    {
        if (isCanceled && isCanceled())
        {
            return false;
        }
        const auto& raw = std::get<Archive::RawRecordV1>(record.body); // 原检查点保证类型与实际字节范围。
        const bool declared = declaredSequences.contains(record.recordSequence); // 只有声明行才读取额外启动身份。
        const bool keep = !beforeSequence || record.recordSequence < *beforeSequence; // 本次请求冻结的翻页边界。
        std::optional<ks::r3::monitor::EtwProcessStartIdentity> processIdentity; // 本条可核验启动身份。
        std::uint32_t headerPid = 0; // 当前原记录报头PID，单独保留其来源语义。
        std::uint32_t headerTid = 0; // 当前原记录报头TID，不借用规则目标字段。
        std::optional<EvidenceRecord> row; // 展示投影与规则共用同次TDH结果。
        if (keep)
        {
            row = PreviewCommittedEtwRecord(block, record, raw, identity.ordinal, metadata,
                declared ? &processIdentity : nullptr);
            if (!row)
            {
                return false;
            }
            headerPid = row->headerPid.value_or(0);
            headerTid = row->headerTid.value_or(0);
        }
        else if (declared && Storage::IsString(metadata, "kind", "etw-observation-v1"))
        {
            const auto bytes = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(raw.inlineRawData.data()), raw.inlineRawData.size()); // 同条完整实存负载。
            const auto replay = ks::r3::monitor::ReadArchivedEtwReplayRecord(metadata, bytes); // 窗外只核身份，不调用TDH。
            if (!replay)
            {
                return false;
            }
            processIdentity = ks::r3::monitor::ReadCapturedEtwProcessStartIdentity(*replay);
            headerPid = replay->raw.headerPid;
            headerTid = replay->raw.headerTid;
        }
        if (declared && Storage::IsString(metadata, "kind", "etw-observation-v1"))
        {
            auto capturedIdentity = processIdentity.value_or(ks::r3::monitor::EtwProcessStartIdentity{}); // 缺模板不跳过正式关联读侧。
            declaredSequences.erase(record.recordSequence);
            candidates.push_back({std::move(capturedIdentity), headerPid, headerTid, record.recordSequence}); // 明确未采可空，坏associated必须报错。
        }
        if (row)
        {
            stagedNames.rememberRecord(*row);
            ++staged.eligibleRows; // 计数包含被展示滑窗淘汰的合格行。
            if (rows.size() == kEvidenceRows)
            {
                rows.pop_front();
            }
            rows.push_back(std::move(*row));
        }
        return true;
    };
    status = project.ReadEtwCheckpoint(request.sampleId, checkpoint, ordinal, lane, &options);
    missingMarker = status.error == Project::ProjectError::NotFound; // 只把检查点自身NotFound当缺标记，后续引用错误不得走旧档回退。
    if (!projectionStatus)
    {
        status = projectionStatus; // 不用visitorStopped掩盖真正的文件固定错误。
    }
    if (!status)
    {
        return {};
    }
    if (!declaredSequences.empty())
    {
        status = Storage::Failure(Project::ProjectError::Corrupt, "replayProcessStartBindingRecord");
        return {}; // 指向不存在或非ETW观察记录的声明不能发布，明确身份缺失交正式读侧判定。
    }
    const SegmentIdentity expected{request.projectId, request.sampleId,
        static_cast<std::uint32_t>(Archive::StreamKind::Raw), ordinal}; // 与原校验扫描相同的段头身份。
    auto header = ReadOpenStoredEvidence(pinnedFile.get(), Archive::kSegmentHeaderBytes, &expected,
        StoredReadMode::Default, std::nullopt, isCanceled); // 复用既有头部读取，正文及SHA均不再扫描。
    if (!header.diagnostic.empty())
    {
        status = Storage::Failure(Project::ProjectError::Corrupt, "replayRawHeader", header.systemError);
        return {};
    }
    for (const auto& candidate : candidates)
    {
        if (isCanceled && isCanceled())
        {
            status = Storage::Failure(Project::ProjectError::IoError, "checkpointReadCancelled", ERROR_OPERATION_ABORTED);
            return {};
        }
        std::optional<Project::ProcessStartRuleMaterial> material; // 同样本、同段最终SHA及双侧引用核验结果。
        status = Project::ReadProcessStartBinding(project, request.sampleId, bindings, scope ? &*scope : nullptr,
            candidate.identity, candidate.headerPid, candidate.headerTid, ordinal, candidate.sequence,
            lane == Project::ProjectEvidenceLane::MixedEtw ? "raw-etw" : "raw", checkpoint.raw.sha256, material);
        if (!status)
        {
            return {}; // 不发布已声明但读取失败的关联，也不推进本段计数。
        }
        const auto found = std::lower_bound(rows.begin(), rows.end(), candidate.sequence,
            [](const EvidenceRecord& row, std::uint64_t sequence) { return row.sequence < sequence; }); // 本段按原序号递增。
        if (material && found != rows.end() && found->sequence == candidate.sequence)
        {
            found->processStartMaterial = std::move(material);
        }
    }
    staged.identity = SegmentIdentity{request.projectId, request.sampleId,
        static_cast<std::uint32_t>(Archive::StreamKind::Raw), ordinal}; // 来自已核验同段项目身份。
    staged.fileBytes = checkpoint.rawFileBytes;
    staged.createdUtc100ns = header.createdUtc100ns; // 原始段创建时间保持真实值，不以采样时间替代。
    staged.fileIdentity = std::move(header.fileIdentity); // 翻页继续核对真实卷、文件和修改身份。
    staged.framedBytes = staged.decodedPrefixBytes = checkpoint.raw.end.byteOffset;
    staged.lastBlockOrdinal = checkpoint.raw.end.blockOrdinal;
    staged.lastSequence = checkpoint.raw.end.lastSequence;
    staged.blocks = checkpoint.raw.end.blockOrdinal;
    staged.records = checkpoint.raw.end.lastSequence - checkpoint.planRawSequence + 1;
    staged.processImages = stagedNames.images();
    staged.rows.assign(std::make_move_iterator(rows.begin()), std::make_move_iterator(rows.end()));
    return staged; // 段间连续性仍由原外层核对，成功前不并入历史窗口。
}

ProjectReplayEvidence ReadEtwProjectReplay(const Project::ProjectDocument& project, const Storage::Directory& root,
    const ProjectReplayRequest& request, ProjectReplayMode mode, Project::ProjectEvidenceLane lane,
    std::optional<std::uint64_t> beforeSequence, const std::function<bool()>& isCanceled,
    Ksword::Evidence::ApiNativeExecutionReadCursor<EvidenceRecord>* nativeCursor) {
    const bool mixed = lane == Project::ProjectEvidenceLane::MixedEtw;
    const auto sampleName = Storage::WideAscii(request.sampleId);
    Storage::Directory rawDirectory;
    const auto openRaw = [&] { return Storage::OpenDirectory(root,
        {L"samples", sampleName, mixed ? L"raw-etw" : L"raw"}, rawDirectory); };
    ProjectReplayEvidence result;
    if (mixed) result.checkpoint.kind = ReplayCheckpointKind::Etw;
    std::deque<EvidenceRecord> rows;
    std::uint64_t lastSequence = 0; // 仅在当前流中检查连续性，不与 API 序号做比较。
    for (std::uint64_t ordinal = 1; ordinal != 0; ++ordinal) {
        if (isCanceled && isCanceled()) return result;
        Project::ProjectEtwCheckpoint checkpoint;
        Project::ProjectResult status; // 原检查点及关联错误共用失败回执，不降低失败等级。
        bool missingMarker = false; // 关联侧NotFound仍是正式读失败，不触发旧档回退。
        auto segment = ReadCommittedEtwSegment(project, root, rawDirectory, request, ordinal, lane, beforeSequence,
            isCanceled, checkpoint, status, missingMarker);
        if (isCanceled && isCanceled()) return result; // 原取消不发布当前段展示或关联草稿。
        if (missingMarker && ordinal == 1 && !mixed) {
            if (const auto opened = openRaw(); !opened) return ReplayFailure(opened);
            return ReadBeforeFirstCheckpoint(project, rawDirectory, request, beforeSequence, isCanceled, nativeCursor);
        }
        if (status && (lastSequence == UINT64_MAX || checkpoint.planRawSequence != lastSequence + 1)) {
            status = Storage::Failure(Project::ProjectError::Corrupt, "replayRawSequence");
        }
        if (!status) segment = ReplayFailure(status).raw; // 正式检查点已在同次扫描完成展示草稿，禁止二次读段。
        if (!segment.diagnostic.empty()) {
            result.checkpoint.state = missingMarker ? CheckpointState::Pending : CheckpointState::Partial;
            result.checkpoint.pendingOrdinal = ordinal;
            result.raw.diagnostic = std::move(segment.diagnostic);
            result.raw.systemError = segment.systemError;
            result.raw.failureOffset = segment.failureOffset;
            break;
        }

        if (mixed) {
            for (auto& row : segment.rows) row.lane = RawEvidenceLane::MixedEtw;
        }
        RecordedProcessNames committedNames; // 当前段的散列、正文和checkpoint端点已经全部通过。
        committedNames.merge(result.raw.processImages);
        committedNames.merge(segment.processImages);
        segment.processImages = committedNames.images(); // 仅合并连续已核验段，坏下一段保留旧映射。
        AppendRecentRows(rows, segment.rows);
        segment.eligibleRows += result.raw.eligibleRows;
        lastSequence = checkpoint.raw.end.lastSequence;
        result.raw = std::move(segment);
        result.checkpoint.lastVerifiedOrdinal = ordinal;
        result.checkpoint.recordsEnd = checkpoint.records.end.byteOffset;
        result.checkpoint.kind = ReplayCheckpointKind::Etw;
        result.checkpoint.rawEnd = checkpoint.raw.end.byteOffset;
        if (checkpoint.finalSegment) {
            result.checkpoint.state = CheckpointState::Verified;
            break;
        }
        if (mode == ProjectReplayMode::SelectionPreview) {
            result.checkpoint.state = CheckpointState::PreviewLimited;
            break;
        }
    }
    if (result.raw.identity) {
        result.raw.identity->ordinal = 1; // 逻辑结果锚定整次采样，行内保留实际段号。
        result.raw.rows.assign(std::make_move_iterator(rows.begin()), std::make_move_iterator(rows.end()));
    }
    return result;
}

} // namespace

std::wstring CallbackReplayDetails(const CallbackReplayBatch& batch) {
    const auto ascii = [](std::string_view text) { return std::wstring(text.begin(), text.end()); };
    const auto count = [](std::optional<std::uint64_t> value) { return value ? std::to_wstring(*value) : L"未知"; };
    const auto& end = batch.end;
    using Project::CallbackBatchState;
    const wchar_t* state = L"未知";
    switch (end.state) {
    case CallbackBatchState::CaughtUp: state = L"已到本次快照上界"; break;
    case CallbackBatchState::MoreAvailable: state = L"还有后续记录"; break;
    case CallbackBatchState::SnapshotRace: state = L"快照竞态"; break;
    case CallbackBatchState::NotRead: break;
    }
    return L"来源（归档声明）：" + ascii(Project::kProjectCallbackSourceId) +
        L"    来源代次：" + ascii(batch.plan.sourceEpoch) +
        L"\r\n来源游标（请求后 / 下次 / 快照上界）：" + std::to_wstring(batch.plan.afterSequence) + L" / " +
        std::to_wstring(end.nextSequence) + L" / " + std::to_wstring(end.latestSequence) + L" · " + state +
        L"\r\n原生返回 / 请求上限：" + std::to_wstring(end.returnedCount) + L" / " + std::to_wstring(batch.plan.maxRecords) +
        L"    环覆盖丢失：" + count(end.lostBeforeFirst) + L"    环累计丢弃：" + count(end.droppedCount) +
        L"\r\n采集覆盖：未知。PID/TID 仅是提示；进程、线程实例以及写入、执行和跨进程归因均未核验。" +
        L"\r\nraw 段 SHA-256：" + ascii(batch.prefixSha256) + L"\r\n";
}

std::wstring ReplayDiagnosticText(const SegmentEvidence& evidence) {
    if (evidence.diagnostic == kCallbackProjectOnly) return L"请打开此回调归档所属的工程并选择对应采样";
    auto text = std::wstring(evidence.diagnostic.begin(), evidence.diagnostic.end()) + L" @ " +
        std::to_wstring(evidence.failureOffset) + L" B";
    if (evidence.systemError) text += L" (Win32 " + std::to_wstring(evidence.systemError) + L")";
    return text;
}

static std::wstring RawCheckpointExtent(const ReplayCheckpoint& checkpoint) {
    return L"raw/" + std::to_wstring(checkpoint.lastVerifiedOrdinal) + L" " + std::to_wstring(checkpoint.rawEnd) + L" B";
}

// 只有核验后的合作计划能够替换既有的被动 API 回放名称。
static const wchar_t* ApiCheckpointName(const ReplayCheckpoint& checkpoint) {
    return checkpoint.apiArchiveSource == Ksword::Evidence::ApiMonitorArchiveSource::CooperativePipe ? L"合作 API" : L"被动 API";
}

std::wstring DescribeReplayCheckpoint(const ReplayCheckpoint& checkpoint, const SegmentEvidence& evidence) {
    if (evidence.nativeHistoryOnly)
    {
        const bool chinese = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE; // 混合原生lane不统称执行历史。
        return chinese ? L"当前采样仅显示已核验的原生历史。" : L"This sample displays verified native history only.";
    }
    const bool api = checkpoint.kind == ReplayCheckpointKind::PassiveApi;
    if (checkpoint.state == CheckpointState::Verified) {
        auto status = api ? std::wstring(ApiCheckpointName(checkpoint)) + L" 终态检查点已验证 · " + RawCheckpointExtent(checkpoint) :
            L"终态检查点已验证 · records/" + std::to_wstring(checkpoint.lastVerifiedOrdinal) +
            L" " + std::to_wstring(checkpoint.recordsEnd) + L" B";
        if (evidence.fileBytes > evidence.decodedPrefixBytes) status += L" · raw 尾部未纳入";
        return status;
    }
    if (checkpoint.state == CheckpointState::Pending || checkpoint.state == CheckpointState::Partial) {
        auto status = L"已核验至第 " + std::to_wstring(checkpoint.lastVerifiedOrdinal) + L" 段 · 第 " +
            std::to_wstring(checkpoint.pendingOrdinal) +
            (checkpoint.state == CheckpointState::Pending ? L" 段检查点尚未发布" : L" 段核验失败 · " + ReplayDiagnosticText(evidence));
        if (api) status += std::wstring(L" · ") + ApiCheckpointName(checkpoint) + L" " + RawCheckpointExtent(checkpoint);
        return status;
    }
    return {};
}

std::wstring DescribeReplayPreview(const ReplayCheckpoint& checkpoint, const SegmentEvidence& evidence) {
    if (evidence.nativeHistoryOnly)
    {
        const bool chinese = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE; // 同一历史树保留异常和继续回执类型。
        return chinese ? L" · 原生历史，原始段坐标见下方历史树"
            : L" · Native history; original segment coordinates are shown in the history tree below";
    }
    std::wstring text;
    if (checkpoint.state == CheckpointState::PreviewLimited) {
        text = L" · 已核验首段，点击回放可读取后续段";
    } else if (checkpoint.state == CheckpointState::NotPublished) {
        text = evidence.apiClues ? L" · API 导入尾记已核验" : L" · 仅查看 raw 段，未发布终态检查点";
    } else if (checkpoint.state == CheckpointState::Verified) {
        text = L" · 首段终态检查点已核验";
    }
    if (checkpoint.kind == ReplayCheckpointKind::PassiveApi) {
        text += std::wstring(L" · ") + ApiCheckpointName(checkpoint) + L" " + RawCheckpointExtent(checkpoint);
    }
    if (!evidence.diagnostic.empty()) text += L" · 部分可读 · " + ReplayDiagnosticText(evidence);
    return text;
}

std::wstring DescribeMixedReplay(const ProjectReplayEvidence& evidence) {
    const bool hasNetwork = evidence.network &&
        (evidence.network->checkpoint.ordinal || !evidence.network->status);
    if (!evidence.mixedEtw && !hasNetwork) return {};
    const auto describe = [](const wchar_t* label, const wchar_t* path, const ReplayCheckpoint& checkpoint,
                             const SegmentEvidence& raw) {
        std::wstring text = label;
        if (checkpoint.lastVerifiedOrdinal) {
            text += std::wstring(L" · ") + path + L"/" + std::to_wstring(checkpoint.lastVerifiedOrdinal) + L" · " +
                std::to_wstring(checkpoint.rawEnd) + L" B";
        } else {
            text += L" · 无已核验段";
        }
        switch (checkpoint.state) {
        case CheckpointState::Verified: text += L" · 终态检查点已验证"; break;
        case CheckpointState::PreviewLimited: text += L" · 已核验首段"; break;
        case CheckpointState::Pending:
            text += L" · 第 " + std::to_wstring(checkpoint.pendingOrdinal) + L" 段检查点尚未发布"; break;
        case CheckpointState::Partial:
            text += L" · 第 " + std::to_wstring(checkpoint.pendingOrdinal) + L" 段核验失败 · " + ReplayDiagnosticText(raw); break;
        case CheckpointState::NotPublished: text += L" · 旧档未发布检查点"; break;
        default: break;
        }
        if (!raw.diagnostic.empty() && checkpoint.state != CheckpointState::Partial &&
            checkpoint.state != CheckpointState::Pending)
        {
            text += L" · " + ReplayDiagnosticText(raw);
        }
        if (raw.fileBytes > raw.decodedPrefixBytes) text += L" · 未纳入未提交尾部";
        return text;
    };
    const auto primaryName = evidence.checkpoint.kind == ReplayCheckpointKind::PassiveApi ?
        ApiCheckpointName(evidence.checkpoint) : L"主流";
    auto text = describe(primaryName, L"raw", evidence.checkpoint, evidence.raw);
    if (evidence.mixedEtw)
    {
        text += L"\r\n" + describe(L"ETW", L"raw-etw", evidence.mixedEtw->checkpoint, evidence.mixedEtw->raw);
    }
    return text;
}

// 网络段末记仅说明本段结束，不能替代 API/ETW 的采样终态或声明没有通信。
std::wstring DescribeNetworkReplay(const Project::ProjectNetworkReplay& evidence)
{
    const auto ascii = [](std::string_view text) { return std::wstring(text.begin(), text.end()); };
    const auto& checkpoint = evidence.checkpoint;
    const auto state = !evidence.status ? (checkpoint.ordinal ? L"部分可读" : L"核验失败") : evidence.previewLimited ? L"预览受限" :
        checkpoint.ordinal ? L"已核验" : L"未发布";
    std::wstring text = L"raw-network · " + std::wstring(state) + L" · " + std::to_wstring(checkpoint.ordinal) +
        L" / " + std::to_wstring(evidence.totalRecords);
    if (evidence.canceled)
    {
        return text + L" · 读取已取消，本次窗口未发布";
    }
    if (checkpoint.ordinal)
    {
        text += L" · " + std::to_wstring(checkpoint.endOffset) + L" B · 末序号 " +
            std::to_wstring(checkpoint.lastSequence) + L" · 窗口 " + std::to_wstring(evidence.records.size()) + L" · " +
            ascii(checkpoint.source.sourceId) + L" · " + ascii(checkpoint.stopReason) +
            L"\r\n最近网络段损失 · 队列丢弃 " +
            std::to_wstring(checkpoint.loss.queueDropped) + L" · 来源缺口 " +
            std::to_wstring(checkpoint.loss.sourceLost) + L" · 未量化来源丢失：" +
            (checkpoint.loss.sourceLossUnquantified ? L"是" : L"否");
        if (!evidence.totalRecords) text += L" · 已核验空网络归档，不证明目标没有通信";
        if (checkpoint.loss.queueCounterSaturated || checkpoint.loss.sourceCounterSaturated)
        {
            text += L" · 损失计数已饱和";
        }
    }
    else
    {
        text += L" · 无已核验提交（未采集或首段尚未发布）";
    }
    if (!evidence.status)
    {
        text += L"\r\n网络第 " + std::to_wstring(evidence.failedOrdinal) + L" 段核验失败 · " +
            ascii(ReplayDiagnostic(evidence.status)) + L" · Win32 " + std::to_wstring(evidence.status.nativeError);
    }
    if (evidence.previewLimited) text += L" · 已达到本次预览段上限，点击回放读取后续段";
    return text;
}

bool IsProjectReplayManifest(const std::wstring& path) {
    const auto name = std::filesystem::path(path).filename().wstring(); // 只比较最终分量。
    return CompareStringOrdinal(name.c_str(), -1, kManifestName, -1, TRUE) == CSTR_EQUAL;
}

ProjectReplayCatalog ReadProjectReplayCatalog(const std::wstring& manifestPath) {
    ProjectReplayCatalog catalog; // 只在全部页面通过项目校验后交付选择数据。
    catalog.manifestPath = manifestPath;
    Storage::Directory root; // 与后续文档打开同一已固定的项目根。
    Project::ProjectDocument project; // 后台线程独占的只读项目。
    auto status = PinProjectRoot(manifestPath, root); // 逐组件拒绝不安全路径。
    if (status) status = project.Open(manifestPath, Project::ProjectAccess::ReadOnly);
    if (status) {
        const auto& info = *project.Info(); // 此次目录所绑定的已提交项目代次。
        catalog.projectId = info.projectId;
        catalog.revisionId = info.revisionId;
        catalog.recoveredPrevious = info.recoveredPrevious;
        catalog.breakpointDefinitions = info.settings.breakpointDefinitions; // 与原目录共用已打开的项目快照，不在UI读文件。
        catalog.choices.reserve(static_cast<std::size_t>(info.sampleCount));
        while (catalog.choices.size() < info.sampleCount) {
            std::vector<Project::SampleInfo> page; // 共享目录支持的单页数据。
            status = project.ListSamples(catalog.choices.size(), Project::kProjectCatalogPageSize, page);
            if (!status) break;
            if (page.empty()) {
                status = Storage::Failure(Project::ProjectError::Corrupt, "replayCatalogCount");
                break;
            }
            for (auto& sample : page) {
                catalog.choices.push_back({std::move(sample.title), {manifestPath, info.projectId,
                    std::move(sample.sampleId), std::move(sample.descriptionHash)}});
            }
        }
    }

    // 目录任一页失败时丢弃草稿候选。旧结果仍由控件层持有。
    if (!status) {
        catalog.choices.clear();
        catalog.diagnostic = ReplayDiagnostic(status);
        catalog.systemError = status.nativeError;
    }
    return catalog;
}

ProjectReplayCatalog CreateProjectReplayCatalog(const std::wstring& directory) {
    ProjectReplayCatalog catalog;
    const std::filesystem::path root(directory);
    catalog.manifestPath = (root / kManifestName).wstring();
    Project::ProjectDocument project;
    const auto name = root.filename().u8string();
    const std::string title(reinterpret_cast<const char*>(name.data()), name.size());
    const auto status = root.is_absolute() ? project.Create(directory, {title, ""}) :
        Storage::Failure(Project::ProjectError::InvalidArgument, "replayProjectPath");
    if (status) {
        catalog.projectId = project.Info()->projectId;
        catalog.revisionId = project.Info()->revisionId;
    } else {
        catalog.diagnostic = ReplayDiagnostic(status);
        catalog.systemError = status.nativeError;
    }
    return catalog;
}

ProjectReplayEvidence ReadProjectReplay(const ProjectReplayRequest& request, ProjectReplayMode mode,
    const std::function<bool()>& isCanceled, const ReplayWindow& window,
    const std::shared_ptr<ProjectReplayReadSession>& session) {
    std::unique_lock<std::mutex> sessionLock; // 与旧异步任务共用显式会话，未通过请求只修改工作副本。
    std::optional<Ksword::Evidence::ApiNativeExecutionReadCursor<EvidenceRecord>> stagedNative;
    if (session && mode == ProjectReplayMode::Explicit && window == ReplayWindow{})
    {
        sessionLock = std::unique_lock<std::mutex>(session->mutex);
        if (session->identity != request)
        {
            session->native = {}; // 换路径/项目/采样/描述时旧前缀立即失效。
            session->identity = request;
        }
        stagedNative = session->native;
    }
    auto* nativeCursor = stagedNative ? &*stagedNative : nullptr; // 历史窗口或未传会话仍从首段核验。
    Storage::Directory root; // 固定清单所在的本地目录及祖先句柄。
    if (const auto status = PinProjectRoot(request.manifestPath, root); !status) return ReplayFailure(status);
    Project::ProjectDocument project; // 当前读取所绑定的已提交项目快照。
    if (const auto status = project.Open(request.manifestPath, Project::ProjectAccess::ReadOnly); !status) {
        return ReplayFailure(status);
    }
    if (request.projectId != project.Info()->projectId) {
        return ReplayFailure(Storage::Failure(Project::ProjectError::Corrupt, "replayProjectId"));
    }
    Project::SampleRecord sample; // 经过目录、描述散列及冻结配置校验的真实采样。
    if (const auto status = project.ReadSample(request.sampleId, sample); !status) return ReplayFailure(status);
    if (request.descriptionHash != sample.info.descriptionHash) {
        return ReplayFailure(Storage::Failure(Project::ProjectError::Corrupt, "replayDescriptionHash"));
    }

    // 所有主流返回路径都附上同一 sample 的独立网络结果，不用 API 的 ETW 开关裁掉网络。
    const auto withNetwork = [&](ProjectReplayEvidence result) {
        if (result.mixedEtw)
        {
            RecordedProcessNames names; // 主流与独立ETW流已核验前缀属于同一冻结sample。
            names.merge(result.raw.processImages);
            names.merge(result.mixedEtw->raw.processImages);
            result.raw.processImages = names.images(); // 表、图和详情随后消费同一份同采样资料。
        }
        result.network = Project::ReadProjectNetworkReplay(project, request.sampleId, isCanceled,
            mode == ProjectReplayMode::SelectionPreview ? 1 : 0, 1024, window.Before(RawEvidenceLane::NetworkTraffic));
        result.windowRows.eligible[0] = result.raw.eligibleRows;
        result.windowRows.eligible[1] = result.mixedEtw ? result.mixedEtw->raw.eligibleRows : 0;
        result.windowRows.eligible[2] = result.network->eligibleRecords;
        result.windowReadFailed = result.windowReadFailed || result.checkpoint.state == CheckpointState::Partial ||
            result.checkpoint.state == CheckpointState::PreviewLimited ||
            (!result.raw.diagnostic.empty() && result.checkpoint.state != CheckpointState::Pending) ||
            (result.mixedEtw && (result.mixedEtw->checkpoint.state == CheckpointState::Partial ||
                result.mixedEtw->checkpoint.state == CheckpointState::PreviewLimited)) ||
            !result.network->status || result.network->previewLimited || result.network->canceled;
        // 同一只读目录与已核验描述上读取文件lane，不访问observation.path指向的当前文件。
        if (!isCanceled || !isCanceled())
        {
            result.raw.fileArtifactsRead = true;
            const auto files = Project::ListFileArtifacts(project, request.sampleId, result.raw.fileArtifacts);
            if (!files)
            {
                result.raw.fileArtifactError = ReplayDiagnostic(files) + "/Win32 " + std::to_string(files.nativeError);
            }
            if (!result.raw.identity && (!result.raw.fileArtifacts.empty() || !result.raw.fileArtifactError.empty()))
            {
                result.raw.identity = SegmentIdentity{request.projectId, request.sampleId, 0, 1}; // 逻辑身份不冒充raw主流通过。
            }
        }
        if (stagedNative && !result.windowReadFailed && (!isCanceled || !isCanceled()) &&
            result.raw.nativeExecution.state == Ksword::Evidence::NativeHistoryState::Complete)
        {
            session->native = std::move(*stagedNative); // 网络/主流取消或失败不提交本轮native状态。
        }
        return result;
    };

    Project::ApiFollowArchiveKind api = Project::ApiFollowArchiveKind::Other;
    const bool hasApi = Project::ProbeApiFollowArchive(project, sample.info.sampleId, api) &&
        api != Project::ApiFollowArchiveKind::Other;
    std::optional<bool> expectsMixed;
    ProjectReplayEvidence primary;
    if (hasApi) {
        primary = api == Project::ApiFollowArchiveKind::Legacy ? ApiCheckpointUnavailable(true) :
            ReadApiProjectReplay(project, request, mode, expectsMixed, window.Before(RawEvidenceLane::Primary), isCanceled, nativeCursor);
        if (expectsMixed == false) return withNetwork(std::move(primary));
    }

    // API 首段不可用时仍尝试独立核验混采 ETW。专用流从不降级为无检查点的旧档预览。
    auto etw = ReadEtwProjectReplay(project, root, request, mode, Project::ProjectEvidenceLane::MixedEtw,
        window.Before(RawEvidenceLane::MixedEtw), isCanceled, nativeCursor);
    if (expectsMixed == true || etw.raw.identity) {
        if (!hasApi) {
            primary = ReadApiProjectReplay(project, request, mode, expectsMixed, window.Before(RawEvidenceLane::Primary), isCanceled, nativeCursor);
            if (expectsMixed == false) return withNetwork(std::move(primary));
        }
        primary.mixedEtw = MixedEtwReplay{std::move(etw.raw), etw.checkpoint};
        return withNetwork(std::move(primary));
    }
    if (hasApi) return withNetwork(std::move(primary));
    auto result = ReadEtwProjectReplay(project, root, request, mode, Project::ProjectEvidenceLane::Primary,
        window.Before(RawEvidenceLane::Primary), isCanceled, nativeCursor); // 原主流状态保留。
    if (!result.raw.identity && result.checkpoint.kind == ReplayCheckpointKind::None &&
        (result.raw.systemError == ERROR_FILE_NOT_FOUND || result.raw.systemError == ERROR_PATH_NOT_FOUND))
    {
        // 无API流仍完整核验独立原生历史，状态与正文均来自这一次可取消的后台读取。
        result.raw.nativeExecution = Ksword::Evidence::ReadApiNativeExecutionProjection<EvidenceRecord>(
            project, {request.projectId, request.sampleId, {}, {}}, {}, {}, {}, {}, 0, isCanceled, nativeCursor);
        const auto& native = result.raw.nativeExecution; // 借用投影状态，不再保留额外原文vector。
        if (native.state == Ksword::Evidence::NativeHistoryState::Failed)
        {
            // 首次打开和重读都沿原失败入口展示；坏链没有identity，不发布空成功树或旧字节。
            result.raw.diagnostic = ReplayDiagnostic(native.problem) + "/raw-native/" + std::to_string(native.failedOrdinal);
            result.raw.systemError = native.problem.nativeError;
            return withNetwork(std::move(result));
        }
        if (!result.raw.nativeExecution.observations.empty())
        {
            result.raw.nativeHistoryOnly = true;
            result.raw.identity = SegmentIdentity{request.projectId, request.sampleId, 0, 1}; // 逻辑采样锚点，不冒充raw段。
            result.raw.diagnostic.clear(); // 普通raw缺失是此独立历史采样的预期形态。
            result.raw.systemError = 0;
        }
    }
    return withNetwork(std::move(result));
}

// 输入完整冻结身份和菜单选择，重新核验原归档后原子导出；返回可供原状态/详情区显示的结果。
std::wstring ExportArchivedFile(const ProjectReplayRequest& request, const Project::FileArtifact& artifact,
    const std::wstring& destination, bool xorEncoded)
{
    Project::ProjectDocument project; // 只读打开，不获取采集写租约。
    auto status = project.Open(request.manifestPath, Project::ProjectAccess::ReadOnly);
    Project::SampleRecord sample; // 重新核对菜单打开前冻结的目录与描述身份。
    if (status && (project.Info()->projectId != request.projectId || !project.ReadSample(request.sampleId, sample) ||
        sample.info.descriptionHash != request.descriptionHash))
    {
        status = Storage::Failure(Project::ProjectError::Corrupt, "fileExportSampleIdentity");
    }
    Project::FileArtifact current; // 核验的原文件证据，不从同名磁盘路径补内容。
    if (status)
    {
        status = Project::ReadFileArtifact(project, request.sampleId, artifact.ordinal, current);
    }
    if (status && (!artifact.complete || !current.complete || artifact.archiveSha256 != current.archiveSha256 ||
        artifact.contentSha256 != current.contentSha256 || artifact.sampledBytes != current.sampledBytes))
    {
        status = Storage::Failure(Project::ProjectError::Corrupt, "fileExportArtifactIdentity");
    }
    std::string digest; // 导出字节的真实摘要；XOR后与原内容摘要分别呈现。
    if (status)
    {
        status = Project::ExportFileArtifact(project, request.sampleId, artifact.ordinal, destination,
            xorEncoded ? "ksword" : "", digest);
    }
    const auto source = L"采样 " + std::wstring(request.sampleId.begin(), request.sampleId.end()) +
        L" · raw-file/" + std::to_wstring(artifact.ordinal);
    if (!status)
    {
        const auto detail = ReplayDiagnostic(status);
        return source + L" · 导出失败：" + std::wstring(detail.begin(), detail.end()) +
            L" · Win32 " + std::to_wstring(status.nativeError);
    }
    return source + (xorEncoded ? L" · 已按ASCII ksword循环XOR导出：" : L" · 已导出原始归档字节：") +
        destination + L"\r\nSHA256：" + std::wstring(digest.begin(), digest.end());
}

} // namespace Ksword::Features::BehaviorAnalysis
