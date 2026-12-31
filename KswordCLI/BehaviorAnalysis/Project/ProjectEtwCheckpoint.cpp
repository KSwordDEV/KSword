#include "ProjectEtwCheckpoint.h"
#include "../Detection/ProcessMitigationEvent.h"

#include "ProjectRawEvidence.h"
#include "ProjectEtwEvidence.h"
#include "ProjectStorage.h"
#include "CaptureTargetScope.h"
#include "../Detection/ProtectionEventProjection.h"
#include "../../../shared/usermode/backend/monitor/EtwRecordReplay.h"
#include "../Archive/SegmentInspection.h"
#include "../../../shared/evidence/BehaviorAnalysisEtwProvider.h"
#include "../../../shared/evidence/ArchivedEtwObservation.h"
#include <algorithm>

namespace Ksword::BehaviorAnalysis {
namespace {

namespace Archive = ks::cli::behavior_analysis::archive;
using namespace ProjectStorage;
using Archive::EtwCoverageV1;

std::wstring_view CheckpointDirectory(ProjectEvidenceLane lane) {
    return lane == ProjectEvidenceLane::MixedEtw ? L"checkpoints-etw" : L"checkpoints";
}

std::wstring_view RecordsDirectory(ProjectEvidenceLane lane) {
    return lane == ProjectEvidenceLane::MixedEtw ? L"records-etw" : L"records";
}

std::wstring CheckpointFile(std::uint64_t ordinal) {
    const auto digits = std::to_wstring(ordinal);
    return std::wstring(20 - digits.size(), L'0') + digits + L".json";
}

JsonValue PrefixDocument(const EtwCheckpointPrefix& prefix, std::uint64_t ordinal) {
    return Object({{"ordinal", Number(ordinal)}, {"block", Number(prefix.end.blockOrdinal)},
        {"endOffset", Number(prefix.end.byteOffset)}, {"lastSequence", Number(prefix.end.lastSequence)},
        {"sha256", Text(prefix.sha256)}});
}

bool ReadPrefix(const JsonValue* doc, EtwCheckpointPrefix& prefix, std::uint64_t ordinal) {
    if (!doc || !Fields(*doc, {"ordinal", "block", "endOffset", "lastSequence", "sha256"})) return false;
    std::uint64_t actual = 0;
    return GetNumber(*doc, "ordinal", actual) && actual == ordinal && GetNumber(*doc, "block", prefix.end.blockOrdinal) &&
        prefix.end.blockOrdinal > 0 && GetNumber(*doc, "endOffset", prefix.end.byteOffset) &&
        prefix.end.byteOffset > Archive::kSegmentHeaderBytes &&
        GetNumber(*doc, "lastSequence", prefix.end.lastSequence) && prefix.end.lastSequence > 0 &&
        GetHash(*doc, "sha256", prefix.sha256);
}

bool MatchesCount(const JsonValue& doc, std::string_view key, std::uint64_t expected) {
    std::uint64_t actual = 0;
    return GetNumber(doc, key, actual) && actual == expected;
}

bool MatchesStatistic(const JsonValue& doc, std::string_view key, std::optional<std::uint32_t> expected) {
    if (!expected) return IsNull(doc, key);
    const auto* field = doc.find(key);
    std::uint64_t actual = 0;
    return field && field->type() == JsonType::UInt && field->tryGetU64(actual) && actual == *expected;
}

} // namespace

ProjectResult ProjectDocument::VerifyEtwRaw(const SampleRecord& sample, const EtwCoverageV1& coverage,
                          ProjectEtwCheckpoint& checkpoint, ProjectEvidenceLane lane,
                          const ProjectEtwReadOptions* options, ProjectRawContinuation* continuation) const {
    auto& prefix = checkpoint.raw; // 已刷盘端点与同一文件句柄读回的摘要。
    if (!coverage.rawSegmentOrdinal || !coverage.planRawSequence ||
        (coverage.rawSegmentOrdinal == 1 && coverage.planRawSequence != 1) ||
        coverage.endRawSequence != prefix.end.lastSequence || coverage.endRawSequence <= coverage.planRawSequence) {
        return Failure(ProjectError::Corrupt, "checkpointRawRange");
    }
    std::uint64_t headerPid = 0; // 兼容原单PID计划，仍保留根筛选身份。
    std::vector<std::uint32_t> headerPidFilters; // 新混合ETW计划实际登记的报头PID集合，不表示事件时创建身份。
    std::vector<std::string> providerIds; // 旧计划仅有锚点；新计划核验同一会话实际冻结的多Provider目录。
    std::optional<CaptureScopeSnapshot> targetScope; // 新计划冻结的授权历史；旧档不补当前实例或线程身份。
    bool continuous = false;
    bool protectionRouting = false, processMitigations = false, processMitigationThreads = false;
    bool kernelSyscall = false;
    bool cancelled = false; // 区分原取消与正文/散列损坏，不能把主动停读报告为坏档。
    bool visitorStopped = false; // 投影回调拒绝时不发布部分段或合成检查点成功。
    bool seenPlan = false, seenEnd = false;
    Archive::RawJsonDocumentReader documents; // 与API共用真实分片/连续坐标/摘要及增量JSON校验。
    const auto stopRequested = [&]() {
        cancelled = cancelled || (options && options->cancelled && options->cancelled());
        return cancelled;
    }; // 每条原记录与最终散列后检查同一取消来源。
    if (stopRequested()) return Failure(ProjectError::IoError, "checkpointReadCancelled", ERROR_CANCELLED);
    Archive::RawEvidenceScanResult scan;
    const ProjectRawEvidenceRead request{Info()->projectId, sample.info.sampleId,
        coverage.rawSegmentOrdinal, prefix.end.byteOffset, coverage.planRawSequence - 1,
        [&](const auto& identity, const auto& block, const auto& records) {
            for (const auto& record : records) {
                if (stopRequested()) return false;
                const auto& raw = std::get<Archive::RawRecordV1>(record.body);
                // 原A0完整严格解析已覆盖默认ParseJson条件；只借用同块结果，不接受外来AST或回退跳验。
                const auto* checkedMetadata = raw.checkedMetadata;
                if (!checkedMetadata) return false;
                const bool documentPart = IsString(*checkedMetadata, "kind", Archive::kRawJsonDocumentPartKind);
                std::optional<Archive::RawJsonDocument> complete;
                if (documentPart) {
                    if (!documents.Accept(raw, identity.ordinal, record.recordSequence, record.recordOffset, complete)) return false;
                    if (!complete) continue;
                } else if (documents.Active()) return false;
                const auto& doc = complete ? complete->value : *checkedMetadata;
                if (!seenPlan) {
                    if ((complete ? complete->first.recordSequence : record.recordSequence) != coverage.planRawSequence ||
                        (complete && complete->first.segmentOrdinal != coverage.rawSegmentOrdinal)) return false;
                    const auto* session = doc.find("session");
                    const auto* pid = doc.find("headerPid");
                    const auto* mixed = doc.find("mixedEtw");
                    bool mixedPlan = false;
                    if (lane == ProjectEvidenceLane::MixedEtw ?
                        (!mixed || !mixed->tryGetBool(mixedPlan) || !mixedPlan) : mixed != nullptr) return false;
                    if (lane == ProjectEvidenceLane::MixedEtw && coverage.providerId != ks::behavior_analysis::etw::kProviderId) {
                        const auto* only = doc.find("etwOnly");
                        bool etwOnly = false;
                        if (!only || !only->tryGetBool(etwOnly) || !etwOnly) return false;
                    }
                    if ((!documentPart && raw.inlineRawBytes) || !IsString(doc, "kind", "etw-capture-plan-v1") ||
                        !IsString(doc, "backend", "r3") || !session || !IsString(*session, "id", sample.info.sampleId) ||
                        !IsString(doc, "revisionId", sample.info.revisionId) ||
                        !IsString(doc, "snapshotId", sample.info.snapshotId) ||
                        !IsString(doc, "revisionHash", sample.revisionHash) ||
                        !IsString(doc, "configSemanticHash", sample.configSemanticHash) ||
                        !IsString(doc, "providerId", coverage.providerId) ||
                        !IsString(doc, "sourceEpoch", coverage.sourceEpoch) || !pid ||
                        !ReadKernelSyscallEtwPlan(doc, kernelSyscall)) return false;
                    if (!kernelSyscall)
                    {
                        if (pid->type() != JsonType::UInt || !pid->tryGetU64(headerPid) || !headerPid || headerPid > UINT32_MAX)
                            return false;
                        headerPidFilters.push_back(static_cast<std::uint32_t>(headerPid));
                    }
                    providerIds = {coverage.providerId};
                    if (const auto* providers = doc.find("providerIds"))
                    {
                        const auto* list = providers->asArray(); // 原计划中的目录必须完整、无重复并包含覆盖锚点。
                        if (!list || list->empty() ||
                            !IsString(doc, "coverageScope", "session")) return false;
                        providerIds.clear();
                        for (const auto& value : *list)
                        {
                            std::string guid; // 原计划的Provider UUID，使用共享JSON实际提供的字符串读取接口。
                            if (!value.tryGetString(guid) || !IsUuid(guid) ||
                                std::find(providerIds.begin(), providerIds.end(), guid) != providerIds.end()) return false;
                            providerIds.push_back(std::move(guid));
                        }
                        if (std::find(providerIds.begin(), providerIds.end(), coverage.providerId) == providerIds.end()) return false;
                    }
                    if (const auto* filters = doc.find("headerPidFilters"))
                    {
                        // 旧计划没有列表时严格维持根PID；新列表必须非空、无重复并包含根。
                        const auto* members = filters->asArray(); // 同段计划冻结的实际过滤成员。
                        if (lane != ProjectEvidenceLane::MixedEtw || !members || members->empty()) return false;
                        headerPidFilters.clear();
                        for (const auto& value : *members)
                        {
                            std::uint64_t memberPid = 0; // 逐项核对原JSON数值，不接纳字符串或零。
                            if (value.type() != JsonType::UInt || !value.tryGetU64(memberPid) || !memberPid ||
                                memberPid > UINT32_MAX || std::find(headerPidFilters.begin(), headerPidFilters.end(),
                                    static_cast<std::uint32_t>(memberPid)) != headerPidFilters.end()) return false;
                            headerPidFilters.push_back(static_cast<std::uint32_t>(memberPid));
                        }
                        if (std::find(headerPidFilters.begin(), headerPidFilters.end(), headerPid) == headerPidFilters.end()) return false;
                    }
                    const auto* duration = doc.find("durationMs");
                    std::uint64_t ms = 0;
                    continuous = duration && duration->type() == Evidence::JsonType::UInt && duration->tryGetU64(ms) && ms == 0;
                    if (const auto* segmented = doc.find("segmented"))
                    {
                        // 新配套来源有限时长也分段；旧计划仍按原duration语义读取。
                        bool enabled = false;
                        if (!segmented->tryGetBool(enabled) || !enabled) return false;
                        continuous = true;
                    }
                    if (coverage.rawSegmentOrdinal > 1 && !continuous) return false;
                    if (const auto* scope = doc.find("targetScopeSnapshot"))
                    {
                        targetScope = CaptureScopeSnapshot::Read(*scope);
                        if (!targetScope || !IsString(doc, "targetScope", "authorized-instance-header-windows")) return false;
                    }
                    if (!Detection::ReadProtectionRoutingPlan(doc, protectionRouting, &processMitigations, &processMitigationThreads) ||
                        ((protectionRouting || processMitigations) && !targetScope)) return false;
                    checkpoint.planDocument = doc;
                    seenPlan = true;
                    if (options && options->onPlan && !options->onPlan(doc)) { visitorStopped = true; return false; }
                } else if (record.recordSequence == coverage.endRawSequence) {
                    const auto* source = doc.find("source");
                    std::optional<EtwLocalQueueDiagnostics> localQueue;
                    if (!source || !ReadEtwLocalQueueDiagnostics(*source, localQueue)) return false;
                    if (continuous) {
                        const auto* final = doc.find("finalSegment"); // 区别普通分段与整次采样终止。
                        if (!source || !final || !final->tryGetBool(checkpoint.finalSegment) ||
                            checkpoint.finalSegment == IsString(doc, "stopReason", "segment-rotated") ||
                            (checkpoint.finalSegment && !MatchesCount(*source, "queued", 0))) return false;
                    }
                    if (seenEnd || (!documentPart && raw.inlineRawBytes) || !IsString(doc, "kind", "etw-capture-end-v1") || !source ||
                        !IsString(*source, "sourceEpoch", coverage.sourceEpoch) ||
                        (continuous ? !MatchesCount(doc, "segmentObservations", coverage.observationCount) :
                            (!MatchesCount(*source, "enqueued", coverage.observationCount) || !MatchesCount(*source, "queued", 0))) ||
                        !MatchesStatistic(*source, "eventsLost", coverage.eventsLost) ||
                        !MatchesStatistic(*source, "logBuffersLost", coverage.logBuffersLost) ||
                        !MatchesStatistic(*source, "realTimeBuffersLost", coverage.realTimeBuffersLost) ||
                        !MatchesCount(*source, "queueDropped", coverage.queueDropped) ||
                         !MatchesCount(*source, "payloadTruncated", coverage.payloadTruncated) ||
                          !MatchesCount(*source, "malformedPayload", coverage.malformedPayload)) return false;
                    if (kernelSyscall)
                    {
                        // 系统来源的真实请求/时钟回执与同段计划匹配；失败状态仍可归档，不冒启用成功。
                        const auto* clock = source->find("clientContext");
                        const auto* flags = source->find("systemEnableFlags");
                        const auto* rawClock = source->find("rawTimestamp");
                        std::uint64_t clientContext = 0, enableFlags = 0;
                        bool rawTimestamp = false;
                        if (!IsString(*source, "etwProfile", KernelSyscallEtwProfileId) ||
                            !IsString(*source, "captureScope", "system-kernel") ||
                            !IsString(*source, "timestampDomain", "qpc") ||
                            !clock || clock->type() != JsonType::UInt || !clock->tryGetU64(clientContext) || clientContext != 1 ||
                            !flags || flags->type() != JsonType::UInt || !flags->tryGetU64(enableFlags) ||
                            enableFlags != ks::r3::monitor::kKernelSyscallEnableFlags ||
                            !rawClock || !rawClock->tryGetBool(rawTimestamp) || !rawTimestamp) return false;
                    }
                    if (targetScope || kernelSyscall)
                    {
                        // 新范围统计与原队列逐项对账；拒绝不混作loss，也不允许丢弃后仍宣称已归档。
                        std::uint64_t filtered = 0, unknown = 0, rejected = 0, archived = 0, enqueued = 0, queued = 0;
                        if (!GetNumber(doc, "scopeFiltered", filtered) ||
                            !GetNumber(doc, "scopeUnknown", unknown) ||
                            !GetNumber(doc, "scopeRejected", rejected) ||
                            !GetNumber(doc, "archivedObservations", archived) ||
                            !GetNumber(*source, "enqueued", enqueued) || !GetNumber(*source, "queued", queued) ||
                            filtered > enqueued || unknown > enqueued - filtered || rejected != filtered + unknown ||
                            archived > enqueued - rejected || queued != enqueued - rejected - archived) return false;
                    }
                    checkpoint.terminalDocument = doc;
                    seenEnd = true;
                    if (options && options->onTerminal && !options->onTerminal(doc)) { visitorStopped = true; return false; }
                } else {
                    if (documentPart || seenEnd || record.recordSequence >= coverage.endRawSequence) return false;
                    const auto observation = Evidence::ReadArchivedEtwObservation(doc, raw.inlineRawBytes);
                    if (!observation || std::find(providerIds.begin(), providerIds.end(), observation->providerId) == providerIds.end() ||
                        observation->sourceEpoch != coverage.sourceEpoch) return false;
                    if (kernelSyscall)
                    {
                        const auto bytes = std::span<const std::uint8_t>(
                            reinterpret_cast<const std::uint8_t*>(raw.inlineRawData.data()), raw.inlineRawData.size());
                        const auto replay = ks::r3::monitor::ReadArchivedEtwReplayRecord(doc, bytes);
                        if (!replay || !replay->headerMetadataComplete || !replay->raw.bufferContext ||
                            !replay->raw.captureContext ||
                            !ks::r3::monitor::IsKernelSyscallSupportRecord(replay->raw)) return false;
                    }
                    else if ((protectionRouting && observation->providerId == Detection::WerDiagProtectionProviderId) ||
                        (processMitigations && observation->providerId == Detection::ProcessMitigationProviderId))
                    {
                        const auto bytes = std::span<const std::uint8_t>(
                            reinterpret_cast<const std::uint8_t*>(raw.inlineRawData.data()), raw.inlineRawData.size());
                        const auto replay = ks::r3::monitor::ReadArchivedEtwReplayRecord(doc, bytes);
                        if (!replay || !replay->headerMetadataComplete || !targetScope ||
                            Detection::EvaluateProtectionEventScope(replay->raw, *targetScope, protectionRouting,
                                processMitigations, processMitigationThreads) !=
                                CaptureScopeDecision::Accepted) return false;
                    }
                    else
                    {
                        if (std::find(headerPidFilters.begin(), headerPidFilters.end(), observation->headerPid) == headerPidFilters.end()) return false;
                        if (targetScope && targetScope->Evaluate(observation->headerPid, 0, observation->headerTid,
                            observation->fileTime) != CaptureScopeDecision::Accepted) return false;
                    }
                    checkpoint.observationRawSequences.push_back(record.recordSequence);
                }
                // 本行只交借用的原记录与同一解析结果；整段边界/SHA尚未通过，不授予发布资格。
                if (!documentPart && options && options->visitor && !options->visitor(identity, block, record, doc))
                {
                    visitorStopped = true;
                    return false;
                }
            }
            return true;
         }, std::nullopt, lane, true}; // 仅本次ETW严格回调借用JSON；完整正文、序号及SHA核验不变。
    std::string hash;
    // sample来自本次Read/PublishEtwCheckpoint的ReadSample，不重复读目录、描述及冻结修订。
    const auto result = ReadRawEvidenceSegmentImpl(request, scan, &hash, continuation, &sample);
    if (stopRequested()) return Failure(ProjectError::IoError, "checkpointReadCancelled", ERROR_CANCELLED);
    if (visitorStopped) return Failure(ProjectError::IoError, "checkpointVisitorStopped", ERROR_OPERATION_ABORTED);
    if (!result) return result;
    if (documents.Active() || !seenPlan || !seenEnd || checkpoint.observationRawSequences.size() != coverage.observationCount)
        return Failure(ProjectError::Corrupt, "checkpointRawDocuments");
    if (!scan.VerifiedBoundary(prefix.end) || hash.empty() || (!prefix.sha256.empty() && hash != prefix.sha256)) {
        return Failure(ProjectError::Corrupt, "checkpointRawPrefix");
    }
    prefix.sha256 = std::move(hash);
    checkpoint.rawFileBytes = scan.segment.framing.fileBytes; // 实际整文件长度与本次前缀端点分别保留。
    return {};
}

namespace {

ProjectResult VerifyRecords(const Directory& root, const Archive::SegmentIdentity& identity, std::string_view sampleId,
                            EtwCheckpointPrefix& prefix, EtwCoverageV1& coverage, ProjectEvidenceLane lane) {
    const auto name = Archive::NameInspectionSegment(identity);
    if (!name || prefix.end.blockOrdinal != 1 || prefix.end.lastSequence != identity.ordinal) {
        return Failure(ProjectError::Corrupt, "checkpointRecordsRange");
    }
    Directory directory;
    if (const auto result = OpenDirectory(root, {L"samples", WideAscii(sampleId), RecordsDirectory(lane)}, directory); !result) return result;
    Handle file;
    if (const auto result = OpenFile(directory, name->fileName, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, file); !result) return result;
    bool valid = false;
    const auto scan = Archive::ScanOpenSegmentBodies(file.get(), identity, prefix.end.byteOffset,
        [&](const auto&, const auto& block, const auto& records) {
            if (block.ordinal != 1 || records.size() != 1 || records.front().recordSequence != identity.ordinal) return false;
            if (const auto* body = std::get_if<EtwCoverageV1>(&records.front().body)) {
                coverage = *body;
                valid = true;
            }
            return valid;
        });
    if (!valid || scan.framing.status != Archive::SegmentScanStatus::FramingComplete ||
        scan.bodyFailure.issue != Archive::BodyIssue::None || scan.bodyCheckedBlocks != 1 ||
        scan.bodyCheckedBytes != prefix.end.byteOffset) {
        return Failure(ProjectError::Corrupt, "checkpointRecordsPrefix");
    }
    std::string hash;
    if (const auto result = HashArchivePrefix(file.get(), prefix.end.byteOffset, hash); !result) return result;
    if (!prefix.sha256.empty() && hash != prefix.sha256) return Failure(ProjectError::Corrupt, "checkpointRecordsHash");
    prefix.sha256 = std::move(hash);
    return {};
}

Archive::SegmentIdentity RecordsIdentity(const ProjectInfo& project, const SampleRecord& sample, std::uint64_t ordinal) {
    return {Archive::StreamKind::Records, ordinal, UuidBytes(project.projectId), UuidBytes(sample.info.sampleId)};
}

// 仅枚举原项目固定目录的正式文件；缺号、孤立正文/标记和短尾均交给恢复，不跳过后续段。
ProjectResult EtwOrdinals(const Directory& root, std::string_view sampleId, std::wstring_view directory,
    std::wstring_view extension, std::vector<std::uint64_t>& out)
{
    Directory pinned;
    const auto opened = OpenDirectory(root, {L"samples", WideAscii(sampleId), directory}, pinned);
    if (opened.error == ProjectError::NotFound) return {};
    if (!opened) return opened;
    WIN32_FIND_DATAW entry{};
    const HANDLE search = FindFirstFileW((pinned.path + L"\\*").c_str(), &entry);
    if (search == INVALID_HANDLE_VALUE) {
        const auto error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND ? ProjectResult{} : WinFailure("etwAppendDirectory", error);
    }
    ProjectResult result;
    do {
        const std::wstring_view name(entry.cFileName);
        if (name == L"." || name == L"..") continue;
        if ((entry.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
            name.size() != 20 + extension.size() || !name.ends_with(extension)) {
            result = Failure(ProjectError::RecoveryRequired, "etwAppendDirectoryEntry");
            break;
        }
        std::uint64_t ordinal = 0;
        for (const auto digit : name.substr(0, 20)) {
            if (digit < L'0' || digit > L'9' || ordinal > (UINT64_MAX - (digit - L'0')) / 10) {
                result = Failure(ProjectError::RecoveryRequired, "etwAppendOrdinal");
                break;
            }
            ordinal = ordinal * 10 + (digit - L'0');
        }
        if (!result) break;
        if (!ordinal) { result = Failure(ProjectError::RecoveryRequired, "etwAppendOrdinal"); break; }
        out.push_back(ordinal);
    } while (FindNextFileW(search, &entry));
    const auto error = GetLastError();
    FindClose(search);
    if (!result) return result;
    if (error != ERROR_NO_MORE_FILES) return WinFailure("etwAppendDirectory", error);
    std::sort(out.begin(), out.end());
    return {};
}

} // namespace

ProjectResult ProjectDocument::PublishEtwCheckpoint(std::string_view sampleId, const Archive::RawEvidenceBoundary& rawEnd,
                                                      const EtwCoverageV1& coverage, ProjectEtwCheckpoint& out,
                                                      ProjectEvidenceLane lane, ProjectRawContinuation* continuation) {
    out = {};
    if (continuation) continuation->reset();
    const auto* root = RootForRead();
    if (!root) return Failure(ProjectError::NotOpen, "project");
    if (Info()->access != ProjectAccess::ReadWrite) return Failure(ProjectError::ReadOnly, "project");
    SampleRecord sample;
    if (const auto result = ReadSample(sampleId, sample); !result) return result;
    std::vector<std::uint8_t> bytes;
    if (Archive::EncodeEtwCoverageV1(coverage, bytes) != Archive::BodyIssue::None) {
        return Failure(ProjectError::InvalidArgument, "checkpointCoverage");
    }
    ProjectEtwCheckpoint draft;
    draft.raw.end = rawEnd;

    const auto ordinal = coverage.rawSegmentOrdinal;
    const auto identity = RecordsIdentity(*Info(), sample, ordinal);
    const auto name = Archive::NameInspectionSegment(identity);
    if (!name) return Failure(ProjectError::InvalidArgument, "checkpointRecordsIdentity");
    const auto sampleDirectory = WideAscii(sample.info.sampleId);
    Directory records;
    const auto recordPath = {std::wstring_view(L"samples"), std::wstring_view(sampleDirectory), RecordsDirectory(lane)};
    auto directoryResult = OpenDirectory(*root, recordPath, records);
    if (directoryResult.error == ProjectError::NotFound) {
        directoryResult = OpenDirectory(*root, recordPath, records, true);
    }
    if (!directoryResult) return directoryResult;
    Archive::SegmentWriter writer(std::filesystem::path(records.path) / name->fileName, {identity, UtcNow()}, ordinal - 1);
    auto written = writer.AppendBlock({{Archive::kCoverageRecordType, 1, Archive::kRequiredRecord, ordinal, std::move(bytes)}});
    if (written.status == Archive::SegmentWriteStatus::Ok) written = writer.Flush();
    if (written.status == Archive::SegmentWriteStatus::Ok) written = writer.Close();
    if (written.status != Archive::SegmentWriteStatus::Ok) return Failure(ProjectError::IoError, "checkpointRecordsWrite", written.error.win32Error);
    draft.records.end = {writer.FlushedBytes(), 1, ordinal};
    draft.planRawSequence = coverage.planRawSequence;
    EtwCoverageV1 checked;
    if (const auto result = VerifyRecords(*root, identity, sampleId, draft.records, checked, lane); !result) return result;
    // 先核对小型覆盖记录完整读回，随后只对同一原始段做一次正文与散列扫描。
    // 原来发布前后各扫描一次相同正文，会在ETW突发期间阻塞原worker而无新增校验范围。
    if (checked != coverage) return Failure(ProjectError::Corrupt, "checkpointCoverageReadback");
    ProjectRawContinuation verified; // 标记发布成功后才交给原writer，不从失败事务授予续写资格。
    if (const auto result = VerifyEtwRaw(sample, checked, draft, lane, nullptr,
            continuation ? &verified : nullptr); !result) return result;

    Directory checkpoints;
    const auto markerPath = {std::wstring_view(L"samples"), std::wstring_view(sampleDirectory), CheckpointDirectory(lane)};
    directoryResult = OpenDirectory(*root, markerPath, checkpoints);
    if (directoryResult.error == ProjectError::NotFound) {
        directoryResult = OpenDirectory(*root, markerPath, checkpoints, true);
    }
    if (!directoryResult) return directoryResult;
    const auto document = Object({{"kind", Text("etw-terminal-checkpoint-v1")}, {"generation", Number(ordinal)},
        {"projectId", Text(Info()->projectId)}, {"sampleId", Text(sample.info.sampleId)},
        {"descriptionHash", Text(sample.info.descriptionHash)}, {"raw", PrefixDocument(draft.raw, ordinal)},
        {"records", PrefixDocument(draft.records, ordinal)}});
    if (const auto result = Publish(*root, markerPath, CheckpointFile(ordinal), document, false); !result) return result;
    out = std::move(draft);
    if (continuation) *continuation = std::move(verified);
    return {};
}

// 从项目快照读取采样描述与终态标记，只有标记缺失时返回 NotFound。
ProjectResult ProjectDocument::ReadEtwCheckpoint(std::string_view sampleId, ProjectEtwCheckpoint& out,
                                                 std::uint64_t ordinal, ProjectEvidenceLane lane,
                                                 const ProjectEtwReadOptions* options) const {
    out = {};
    if (options && options->cancelled && options->cancelled())
        return Failure(ProjectError::IoError, "checkpointReadCancelled", ERROR_CANCELLED);
    if (!ordinal) return Failure(ProjectError::InvalidArgument, "checkpointOrdinal");
    const auto* root = RootForRead(); // 当前项目持有的目录句柄。
    if (!root) return Failure(ProjectError::NotOpen, "project");
    SampleRecord sample; // 已登记采样及其冻结描述。
    if (const auto result = ReadSample(sampleId, sample); !result) {
        return result.error == ProjectError::NotFound ? Failure(ProjectError::Corrupt, "checkpointSampleMissing") : result;
    }
    JsonValue document; // 本次读取的检查点标记。
    if (const auto result = Read(*root, {L"samples", WideAscii(sample.info.sampleId), CheckpointDirectory(lane)},
            CheckpointFile(ordinal), {}, document); !result) return result;
    ProjectEtwCheckpoint checked;
    std::uint64_t generation = 0;
    if (!Fields(document, {"kind", "generation", "projectId", "sampleId", "descriptionHash", "raw", "records"}) ||
        !IsString(document, "kind", "etw-terminal-checkpoint-v1") || !GetNumber(document, "generation", generation) || generation != ordinal ||
        !IsString(document, "projectId", Info()->projectId) || !IsString(document, "sampleId", sample.info.sampleId) ||
        !IsString(document, "descriptionHash", sample.info.descriptionHash) ||
        !ReadPrefix(document.find("raw"), checked.raw, ordinal) || !ReadPrefix(document.find("records"), checked.records, ordinal)) {
        return Failure(ProjectError::Corrupt, "checkpointDocument");
    }
    EtwCoverageV1 coverage;
    if (const auto result = VerifyRecords(*root, RecordsIdentity(*Info(), sample, ordinal), sampleId, checked.records, coverage, lane); !result) {
        return result.error == ProjectError::NotFound ? Failure(ProjectError::Corrupt, "checkpointRecordsMissing") : result;
    }
    if (coverage.rawSegmentOrdinal != ordinal) return Failure(ProjectError::Corrupt, "checkpointOrdinalMismatch");
    if (const auto result = VerifyEtwRaw(sample, coverage, checked, lane, options); !result) {
        return result.error == ProjectError::NotFound ? Failure(ProjectError::Corrupt, "checkpointRawMissing") : result;
    }
    checked.planRawSequence = coverage.planRawSequence;
    out = std::move(checked);
    return {};
}

ProjectResult ProjectDocument::PrepareEtwAppend(std::string_view sampleId, ProjectEtwAppend& out) const
{
    const auto* root = RootForRead();
    if (!root) return Failure(ProjectError::NotOpen, "project");
    if (Info()->access != ProjectAccess::ReadWrite) return Failure(ProjectError::ReadOnly, "project");
    SampleRecord sample;
    if (const auto result = ReadSample(sampleId, sample); !result) return result;
    ProjectEtwAppend next;
    std::vector<std::uint64_t> raw, records, markers;
    const auto inventory = [&](ProjectEvidenceLane lane) -> ProjectResult {
        raw.clear(); records.clear(); markers.clear();
        if (const auto result = EtwOrdinals(*root, sampleId,
            lane == ProjectEvidenceLane::MixedEtw ? L"raw-etw" : L"raw", L".ksaseg", raw); !result) return result;
        if (const auto result = EtwOrdinals(*root, sampleId, RecordsDirectory(lane), L".ksaseg", records); !result) return result;
        return EtwOrdinals(*root, sampleId, CheckpointDirectory(lane), L".json", markers);
    };
    // 已有独立ETW流优先续写，不能在同一sample另起一条ETW序号空间。
    if (const auto result = inventory(ProjectEvidenceLane::MixedEtw); !result) return result;
    if (!raw.empty() || !records.empty() || !markers.empty()) next.lane = ProjectEvidenceLane::MixedEtw;
    else if (const auto result = inventory(next.lane); !result) return result;
    if (next.lane == ProjectEvidenceLane::Primary && !raw.empty()) {
        // raw已由API/其它原来源使用时，ETW复用既有raw-etw；未发布ETW不能伪装为其它来源绕过恢复。
        bool etw = false;
        bool classified = false;
        Archive::RawJsonDocumentReader documents;
        ks::cli::behavior_analysis::archive::RawEvidenceScanResult scan;
        const auto result = ReadRawEvidenceSegment({Info()->projectId, sampleId, raw.front(), {}, {},
            [&](const auto& identity, const auto&, const auto& rows) {
                for (const auto& row : rows) {
                    if (classified) break;
                    const auto& record = std::get<Archive::RawRecordV1>(row.body);
                    const auto parsed = Evidence::ParseJson(record.metadataJson);
                    if (!parsed.ok()) return false;
                    if (IsString(parsed.value, "kind", Archive::kRawJsonDocumentPartKind)) {
                        if (!documents.Active() && row.recordSequence != 1) return false;
                        Archive::RawJsonDocumentPart part;
                        if (!Archive::DecodeRawJsonDocumentPart(record, part)) return false;
                        if (!documents.Active() && part.documentKind != "etw-capture-plan-v1") {
                            // 仅选择独立ETW目录，不授予主流成功；API长计划可跨其后续段，
                            // 不能要求第一物理段包含其它来源的完整逻辑文档。
                            if (part.byteOffset) return false;
                            classified = true;
                            break;
                        }
                        std::optional<Archive::RawJsonDocument> complete;
                        if (!documents.Accept(record, identity.ordinal, row.recordSequence, row.recordOffset, complete)) return false;
                        if (!complete) continue;
                        etw = IsString(complete->value, "kind", "etw-capture-plan-v1");
                    } else {
                        if (documents.Active() || row.recordSequence != 1) return false;
                        etw = IsString(parsed.value, "kind", "etw-capture-plan-v1");
                    }
                    classified = true;
                }
                return true;
            }, std::nullopt}, scan);
        if (!result) return result;
        if (raw.front() != 1 || !classified || documents.Active() || !scan.checked || !scan.VerifiedBoundary(*scan.checked))
            return Failure(ProjectError::RecoveryRequired, "etwAppendUnpublishedPrimary");
        if (!etw) {
            // API也使用checkpoints目录；按已读主流计划分类，不能按标记目录存在误判为ETW。
            next.lane = ProjectEvidenceLane::MixedEtw;
            const auto mixedInventory = inventory(next.lane); // 独立目录核对回执，不遮蔽上方主流读取结果。
            if (!mixedInventory)
            {
                return mixedInventory;
            }
        }
    }
    if (raw != records || raw != markers)
        return Failure(ProjectError::RecoveryRequired, "etwAppendUnpublishedSegment");
    std::uint64_t previousSequence = 0;
    bool sourceRetired = false;
    for (const auto ordinal : markers) {
        if (ordinal != next.ordinal + 1 || ordinal == UINT64_MAX)
            return Failure(ProjectError::RecoveryRequired, "etwAppendSegmentGap");
        sourceRetired = false;
        ProjectEtwReadOptions options;
        options.onTerminal = [&](const JsonValue& metadata) {
            // 借用同次strict已核验的终态；整段正文、边界及SHA成功前只保存局部草稿。
            const auto* source = metadata.find("source");
            const auto* stopped = source ? source->find("nativeSessionStopped") : nullptr;
            const auto* start = source ? source->find("startWin32Error") : nullptr;
            bool retired = false;
            std::uint64_t startError = 0;
            sourceRetired = stopped && stopped->tryGetBool(retired) &&
                (retired || (start && start->type() == Evidence::JsonType::UInt &&
                    start->tryGetU64(startError) && startError != ERROR_SUCCESS));
            return true;
        };
        ProjectEtwCheckpoint checkpoint;
        if (const auto result = ReadEtwCheckpoint(sampleId, checkpoint, ordinal, next.lane, &options); !result) return result;
        if (checkpoint.planRawSequence != previousSequence + 1 || checkpoint.raw.end.lastSequence == UINT64_MAX)
            return Failure(ProjectError::RecoveryRequired, "etwAppendSequenceGap");
        // rawFileBytes来自上述正文/SHA共用且禁止写入/删除的原句柄。
        // 已验前缀须覆盖实际整文件；任何已追加字节（含合法块/短尾）仍拒绝，不必再重开重扫。
        if (checkpoint.rawFileBytes != checkpoint.raw.end.byteOffset)
            return Failure(ProjectError::RecoveryRequired, "etwAppendRawTail");
        previousSequence = checkpoint.raw.end.lastSequence;
        next.ordinal = ordinal;
        next.previous = std::move(checkpoint);
    }
    if (next.ordinal && (!next.previous.finalSegment || !sourceRetired))
        return Failure(ProjectError::RecoveryRequired, "etwAppendSessionUnfinished");
    out = std::move(next);
    return {};
}

} // namespace Ksword::BehaviorAnalysis
