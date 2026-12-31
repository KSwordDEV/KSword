#include "ProjectCommands.h"
#include "../Rules/ProcessMitigationRules.h"

#include "ArchivedCapture.h"
#include "ApiMemoryLifecycleProjection.h"
#include "ApiWriteMappingProjection.h"
#include "Controller.h"
#include "../Archive/NetworkEvidenceArchive.h"
#include "../Archive/SegmentInspection.h"
#include "../Detection/ArchivedEvidenceGraph.h"
#include "../Detection/EvidenceRelationTree.h"
#include "../Project/ProjectStorage.h"
#include "../Project/ProjectEtwKernelAttribution.h"
#include "../Rules/BehaviorPresets.h"
#include "../Rules/SandboxEventProjection.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"

#include <algorithm>
#include <charconv>
#include <iterator>
#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
using namespace Ksword::BehaviorAnalysis;
using namespace Ksword::BehaviorAnalysis::ProjectStorage;
using Ksword::Evidence::WriteJson;
using V = JsonValue;
using M = ProjectMethod;
namespace Detection = Ksword::BehaviorAnalysis::Detection;

constexpr auto kArchiveGraphPageRows = Detection::kArchivedGraphDefaultRows; // CLI 帧只容纳固定数量的来源观察。

constexpr ProjectCommand kMethods[] = {
    {M::Open, "project.open", "project open", "PATH [read-only|read-write]", "Open a saved project. Defaults to read-only. Close the current project before opening another. Read each command response error; a later session shutdown exit 0 does not make an earlier project command succeed.", true},
    {M::Query, "project.query", "project status", "", "Read the open project and its current saved revision.", false},
    {M::Close, "project.close", "project close", "", "Release the open project and its lock.", true},
    {M::Create, "project.create", "project create", "PATH TITLE [NOTES]", "Create and open a project. PATH must name a new nonexistent leaf under an already existing parent directory; parents are not created and existing directories are never overwritten. Close the current project first. A command error remains a failure even if the session later shuts down with exit 0.", true},
    {M::Save, "project.save", "project save", "TITLE [NOTES] | settings EXPECTED_REVISION QUOTED_JSON",
         "Save the project settings against its current revision. Full settings may include breakpointDefinitions with optional condition:{expressionProfile:predicate-expr-v3,source:TEXT}; omit condition for an unconditional definition.", true},
    {M::ListSamples, "sample.list", "sample list", "[START GENERATION [LIMIT]]", "List the samples at one project generation.", false},
    {M::QuerySample, "sample.query", "sample status", "SAMPLE_ID [capture [ORDINAL [AFTER [LIMIT [SOURCE [PID [NAME]]]]]]] [--api-ordinal N] [--etw-ordinal N] [--network-ordinal N] [--order source|time|sample-time] [--time-domain all|filetime-100ns|qpc] [--clock-id ID] [--source-epoch EPOCH] [--time-from N] [--time-to N] [--window SHA256]",
          "Read frozen settings and optional archived API/ETW/network events. ORDINAL defaults to 1; --api-ordinal/--etw-ordinal/--network-ordinal override each source independently, with 0 freezing a consumed source. AFTER is a filtered offset (default 0), LIMIT is 1..100 (default 50). SOURCE is all|api|etw|network; PID filters recorded identity; NAME also searches API module/detail and ETW summary. API events.rows[].apiPacket shares the api.detail raw packet document, including returnValueCaptured, returnValueBits and duration; captured zero values are retained. Capture options require capture. Inclusive bounds use raw ticks and require a time domain; QPC bounds also require a clock ID and source epoch copied from eventTime. Time order sorts selected segments within clock groups. sample-time merges up to two contiguous segments per source in one explicit time domain; QPC requires clock ID plus source epoch even without bounds. FILETIME shares one wall clock across sources. timeWindow reports the actual matching time envelope and partial prefix coverage; later windows may contain earlier events. page.nextCursor retains independent positions, filters, order and --window digest; forward every nonnull field. Nonzero AFTER in sample-time requires --window; stale-window returns no rows and requires restarting the same positions at AFTER=0 without --window. Failed sources remain at their unread boundary while other sources can continue. Kernel-Process event 1 includes reportedParent. A reported-root match binds the reported parent to the ETW-only root window. The actual creator, exit and subsequent activity remain unknown. History grants no live control.", false},
    {M::CreateSample, "sample.create", "sample create", "TITLE", "Save a sample descriptor and its frozen settings without collecting data.", true},
    {M::InspectArchive, "archive.inspect", "archive inspect",
        "SAMPLE_ID raw|records|control ORDINAL [END_OFFSET]\n"
        "archive inspect SAMPLE_ID raw|raw-etw ORDINAL rule-history api-follow|etw THROUGH_ORDINAL EXPECTED_SHA256 AFTER_SEQUENCE LIMIT [CURSOR [counts|api-behaviors|etw-behaviors grouped|by-category [MAX_RESULT_BYTES]]]\n"
        "archive inspect SAMPLE_ID raw|raw-etw ORDINAL graph [LIMIT [AFTER_SEQUENCE EXPECTED_SHA256]]\n"
        "archive inspect SAMPLE_ID raw ORDINAL network SEQUENCE RECORD_OFFSET\n"
        "archive inspect SAMPLE_ID raw|raw-etw FIRST_SEGMENT kernel-attribution SOURCE_EPOCH [AFTER [LIMIT]]",
           "Inspect Stored framing, a raw evidence graph page (API, ETW, or KSword callback), one archived network record, or complete-source kernel attribution. For mixed ETW use raw-etw; graph rows include same-record decoded fields, original-rule matches and unknown/unsupported diagnostics. Kernel attribution requires a canonical sourceEpoch and the source's first segment; it verifies the full source before paging syscall output. AFTER defaults to 0 and LIMIT to 10 (1..100). Read errors, sourceIssue, batchSourceIssue and per-event Unknown remain separate; candidate-only attribution grants no strong identity or live control. "
           "rule-history requires a read-only project, archiveKind api-follow|etw, frozen throughOrdinal, explicit prefix SHA256, AFTER_SEQUENCE and LIMIT 1..100 raw packet rows. Start at segment 1/after 0 without CURSOR; forward nextCursor exactly, binding the next segment's explicit SHA. One current-segment owned snapshot is verified once and paged in original order. API retains the previous successful checkpoint. JSONL details defaults to counts; details=api-behaviors returns the real API rule matches, typed qualifications and raw coordinates. details=etw-behaviors includes each evaluated ETW row with original coordinates, behaviors and diagnostics. profile defaults to by-category and also accepts grouped; details/profile and both rule SHA values are fixed for a cursor. MAX_RESULT_BYTES defaults to 260096, range 4096..260096; an actual JSON byte boundary yields a normal nextCursor, and an oversized first row returns an error without consuming it. A complete terminal that cannot fit is returned as terminalRead base64 UTF-8 JSON byte chunks (byteOffset/byteCount/totalBytes/data/nextOffset); append every chunk before parsing the original terminal. Its opaque cursor rotates on successful byte progress while ordinal/afterSequence can stay fixed. Forward all three cursor fields; consumed cursors cannot be revived by a fresh request ID. Small terminals stay inline. segmentExhausted and historyComplete require all original rows and the complete terminal to be delivered; finalSegment or row exhaustion alone is insufficient. rawCheckpointReads reports the actual Load call, including zero on terminal continuations. REPL uses '-' for absent CURSOR when specifying details/profile. A normal page is not incomplete/corrupt history. Counts include unclassified packets, which are not evaluated. Intermediate ETW terminals do not end the frozen range. YARA byte scans, native-stop, image and other streams are not covered. No live control or all-rule-family PASS is implied.", false},
    {M::InspectApi, "api.detail", "api detail", "SAMPLE_ID ORDINAL RECORD_SEQUENCE [EXPECTED_SHA256]",
           "APC1 apiProcessCreate retains same-packet creation identities, flags, handle bits and succeeded independently of ready=null and execution=null. "
            "AACT1 apiContext includes callerArchitecture, contextArchitecture, queried targetMachine, contextTargetMatched, contextStatus and contextError separately. Wow64SetThreadContext is caller 64/context 32, with missing CONTROL/registers retained as null; its accepted BOOL supports strong target observation only. Native execution qualification requires an actual matching AMD64 target and stable original identities, not request ABI or API success. Query failures and mismatches retain original returns and request values. Legacy 15-value records remain readable with not-recorded status and no execution qualification. No context application or execution is inferred. "
          "Read one verified archived API call, including unclassified calls. record.apiPacket shares the events.rows[].apiPacket document: raw packet text, status bits, recorded identity, returnValueCaptured, returnValueBits and duration, retaining captured zero values. Retain original coordinates; classified calls also include typed return/status/parameters and versioned fields such as AATR1. Rule admission still requires a nonempty clue. No live control or execution inference.", false},
    {M::QuerySampleNotes, "sample.notes.query", "sample notes", "SAMPLE_ID",
          "Read saved sample notes and their description hash. A legacy sample without notes returns an empty string.", false},
    {M::SaveSampleNotes, "sample.notes.save", "sample save-notes", "SAMPLE_ID DESCRIPTION_HASH EXPECTED_NOTES NOTES",
          "Save sample notes against the original description hash and exact previous notes. Requires a read-write project; use JSONL for multiline text with LF line endings.", true},
};

Reply Invalid(const char* message) {
    return {{}, {}, {"invalid-params", message}};
}

Fault StorageFault(const ProjectResult& result) {
    const char* id = "project-io-error";
    int code = 3;
    switch (result.error) {
    case ProjectError::None: return {};
    case ProjectError::InvalidArgument: id = "invalid-params"; code = 1; break;
    case ProjectError::AlreadyOpen: id = "project-already-open"; code = 1; break;
    case ProjectError::NotOpen: id = "project-not-open"; code = 1; break;
    case ProjectError::NotFound:
        id = "project-data-not-found";
        if (std::string_view(result.detail) == "archiveStreamUnavailable") id = "archive-stream-unavailable";
        if (std::string_view(result.detail) == "archiveSegmentUnavailable") id = "archive-segment-unavailable";
        code = 5;
        break;
    case ProjectError::AlreadyExists: id = "project-already-exists"; code = 1; break;
    case ProjectError::ReadOnly: id = "project-read-only"; code = 1; break;
    case ProjectError::WriterBusy: id = "project-writer-busy"; break;
    case ProjectError::StaleRevision: id = "stale-revision"; code = 1; break;
    case ProjectError::Unsupported: id = "project-unsupported"; code = 5; break;
    case ProjectError::RecoveryRequired: id = "project-recovery-required"; code = 6; break;
    case ProjectError::UnsafePath: id = "project-unsafe-path"; code = 1; break;
    case ProjectError::Corrupt: id = "project-corrupt"; code = 4; break;
    case ProjectError::LimitExceeded: id = "project-limit-exceeded"; code = 6; break;
    case ProjectError::IoError: break;
    }
    return {id, *result.detail ? result.detail : "Project operation failed", {}, code,
        result.nativeError ? "win32" : "cli", result.nativeError};
}

Reply FromError(const ProjectResult& result) { return {{}, {}, StorageFault(result)}; }

bool KnownKeys(const V& value, std::initializer_list<std::string_view> keys) {
    const auto* members = value.asObject();
    return members && std::all_of(members->begin(), members->end(), [&](const auto& field) {
        return std::find(keys.begin(), keys.end(), field.first) != keys.end();
    });
}

bool ReadPath(const V& params, std::wstring& out) {
    std::string value;
    if (!GetString(params, "path", value) || value.empty() || value.find('\0') != value.npos) return false;
    const auto length = static_cast<int>(value.size());
    const auto wideLength = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), length, nullptr, 0);
    if (!wideLength) return false;
    out.resize(wideLength);
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), length, out.data(), wideLength) == wideLength;
}

std::string ProjectPathText(std::wstring_view value)
{
    if (value.empty()) return {};
    const auto length = static_cast<int>(value.size());
    const int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), length, nullptr, 0, nullptr, nullptr);
    if (bytes <= 0) return "[path encoding unavailable]";
    std::string text(static_cast<std::size_t>(bytes), '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), length, text.data(), bytes, nullptr, nullptr))
        return "[path encoding unavailable]";
    return text;
}

// 错误帧同样受协议字节预算约束；正常路径保全文，超长请求明确截断且不切断UTF-8码点。
std::string ProjectDiagnosticText(std::string text)
{
    constexpr std::size_t limit = 8192;
    if (text.size() <= limit) return text;
    auto end = limit;
    while (end && (static_cast<unsigned char>(text[end]) & 0xc0u) == 0x80u) --end;
    text.resize(end);
    return text + " [truncated; complete path remains in the request]";
}

Reply ProjectPathFailure(const ProjectResult& result, const V& params, const std::wstring& path,
    bool create, const ProjectInfo* current)
{
    auto fault = StorageFault(result); // 原错误ID、nativeCode和退出语义均保留。
    std::string requested;
    (void)GetString(params, "path", requested);
    fault.message = std::string(create ? "project.create" : "project.open") + " failed at " + result.detail +
        "; requestedPath=" + ProjectDiagnosticText(requested);
    std::wstring absolute(32768, L'\0');
    const DWORD length = GetFullPathNameW(path.c_str(), static_cast<DWORD>(absolute.size()), absolute.data(), nullptr);
    if (length && length < absolute.size()) {
        absolute.resize(length);
        fault.message += "; resolvedRequestedPath=" + ProjectDiagnosticText(ProjectPathText(absolute));
        const auto slash = absolute.find_last_of(L"\\/");
        if (slash != absolute.npos) fault.message += "; requestedParent=" +
            ProjectDiagnosticText(ProjectPathText(std::wstring_view(absolute).substr(0, slash == 2 ? 3 : slash)));
    } else {
        fault.message += "; resolvedRequestedPath=[unavailable]";
    }
    if (result.nativeError) {
        fault.message += "; Win32=" + std::to_string(result.nativeError);
        wchar_t systemMessage[1024]{};
        const auto count = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            nullptr, result.nativeError, 0, systemMessage, static_cast<DWORD>(std::size(systemMessage)), nullptr);
        if (count) {
            auto reason = ProjectPathText({systemMessage, count});
            while (!reason.empty() && (reason.back() == '\r' || reason.back() == '\n')) reason.pop_back();
            fault.message += " (" + ProjectDiagnosticText(std::move(reason)) + ")";
        }
    }
    if (result.error == ProjectError::AlreadyOpen) {
        if (current) fault.message += "; currentProjectId=" + current->projectId;
        fault.message += ". Inspect project status, then project close before creating or opening another project.";
    } else if (create) {
        if (std::string_view(result.detail) == "createDirectory" &&
            (result.nativeError == ERROR_ALREADY_EXISTS || result.nativeError == ERROR_FILE_EXISTS))
            fault.message += ". The system reports that the destination leaf already exists. Choose a nonexistent leaf; use project open only for an existing valid project.";
        else if (std::string_view(result.detail) == "openDirectory" &&
            (result.nativeError == ERROR_FILE_NOT_FOUND || result.nativeError == ERROR_PATH_NOT_FOUND))
            fault.message += ". The system reports a missing path component. Establish the intended parent directory first, then create a new nonexistent leaf.";
        else
            fault.message += ". Check the reported path, access rights and system error. The parent must already exist and the leaf must not exist; inspect any partially created destination before retrying.";
    } else {
        fault.message += ". Verify the existing project path and access rights; this command does not create a missing project.";
    }
    fault.message += " A later session exit 0 reports session shutdown only; this command's error is still a failure.";
    return {{}, {}, std::move(fault)};
}

V ProjectJson(const ProjectInfo& info) {
    return Object({{"projectId", Text(info.projectId)}, {"createdUtc", Number(info.createdUtc)},
        {"settings", Settings(info.settings)}, {"revisionId", Text(info.revisionId)},
        {"revisionHash", Text(info.revisionHash)}, {"configSemanticHash", Text(info.configSemanticHash)},
        {"generation", Number(info.generation)}, {"sampleCount", Number(info.sampleCount)},
        {"access", Text(info.access == ProjectAccess::ReadWrite ? "read-write" : "read-only")},
        {"recoveredPrevious", V::makeBool(info.recoveredPrevious)}, {"primaryFailure", FaultJson(StorageFault(info.primaryFailure))}});
}

JsonObject SampleFields(const SampleInfo& sample) {
    return {{"sampleId", Text(sample.sampleId)}, {"title", Text(sample.title)}, {"createdUtc", Number(sample.createdUtc)},
        {"revisionId", Text(sample.revisionId)}, {"snapshotId", Text(sample.snapshotId)},
        {"descriptionHash", Text(sample.descriptionHash)}, {"status", Text(kOfflineSampleStatus)}};
}

V SampleResult(const ProjectInfo& info, const SampleInfo& sample, const RevisionSettings& settings,
                std::string_view revisionHash, std::string_view configSemanticHash,
                std::optional<V> capture = std::nullopt) {
    auto fields = SampleFields(sample);
    fields.emplace_back("projectId", Text(info.projectId));
    fields.emplace_back("generation", Number(info.generation));
    fields.emplace_back("frozenSettings", Settings(settings));
    fields.emplace_back("revisionHash", Text(revisionHash));
    fields.emplace_back("configSemanticHash", Text(configSemanticHash));
    if (capture) {
        fields.emplace_back("captureArchive", std::move(*capture)); // 仅按显式请求回读归档。
    }
    return Object(std::move(fields));
}

V PageJson(const ProjectInfo& info, std::uint64_t start, JsonArray rows) {
    const auto next = start + rows.size();
    return Object({{"projectId", Text(info.projectId)}, {"generation", Number(info.generation)},
        {"start", Number(start)}, {"sampleCount", Number(info.sampleCount)},
        {"nextStart", next < info.sampleCount ? Number(next) : V::makeNull()}, {"samples", V::makeArray(std::move(rows))}});
}

Reply Success(V result, bool effect = false) { return {std::move(result), {}, {}, false, effect}; }

std::optional<archive::StreamKind> ArchiveStream(std::string_view name) {
    if (name == "raw") return archive::StreamKind::Raw;
    if (name == "records") return archive::StreamKind::Records;
    if (name == "control") return archive::StreamKind::Control;
    return std::nullopt;
}

const char* FramingStatus(archive::SegmentScanStatus status) {
    using S = archive::SegmentScanStatus;
    switch (status) {
    case S::FramingComplete: return "framing-complete";
    case S::Truncated: return "truncated";
    case S::Corrupt: return "corrupt";
    case S::Unsupported: return "unsupported";
    case S::IoError: return "io-error";
    case S::Stopped: break; // 此检查没有可中断扫描的访问器。
    }
    throw std::logic_error("Unexpected archive inspection status");
}

const char* FramingReason(archive::SegmentIssue issue) {
    using I = archive::SegmentIssue;
    switch (issue) {
    case I::Magic: return "magic";
    case I::HeaderCrc: return "header-crc";
    case I::Version: return "version";
    case I::HeaderLength: return "header-length";
    case I::Flags: return "flags";
    case I::Reserved: return "reserved";
    case I::Stream: return "stream";
    case I::Identity: return "identity";
    case I::Ordinal: return "ordinal";
    case I::BlockLength: return "block-length";
    case I::RecordCount: return "record-count";
    case I::Sequence: return "sequence";
    case I::QpcRange: return "qpc-range";
    case I::Codec: return "codec";
    case I::StoredCrc: return "stored-crc";
    case I::DecodedCrc: return "decoded-crc";
    case I::RecordLength: return "record-length";
    case I::RecordPayloadCrc: return "record-payload-crc";
    case I::SegmentLimit: return "segment-limit";
    case I::EndOfFile: return "end-of-file";
    case I::FileSize: return "file-size";
    case I::FileRead: return "file-read";
    case I::None:
    case I::RecordSchema:
    case I::FileOpen:
    case I::FileWrite:
    case I::FileFlush:
    case I::FileClose: break;
    }
    throw std::logic_error("Unexpected archive inspection reason");
}

V OptionalNumber(std::optional<std::uint64_t> value) {
    return value ? Number(*value) : V::makeNull();
}

// 将读取失败与扫描质量分开。坏尾或未知格式仍可报告已经验证的封装前缀。
V ArchiveJson(const ProjectInfo& project, std::string_view sampleId, std::string_view stream,
              const archive::SegmentInspection& inspected) {
    const auto& coverage = inspected.framingCoverage;
    const auto& error = inspected.error;
    auto framingError = error.issue == archive::SegmentIssue::None ? V::makeNull() : Object({
        {"reason", Text(FramingReason(error.issue))}, {"offset", Number(error.offset)},
        {"win32Error", error.win32Error ? V::makeUInt(error.win32Error) : V::makeNull()}});
    return Object({{"projectId", Text(project.projectId)}, {"sampleId", Text(sampleId)},
        {"generation", Number(project.generation)}, {"stream", Text(stream)},
        {"ordinal", Number(inspected.expectedIdentity.ordinal)}, {"createdUtc100ns", OptionalNumber(inspected.createdUtc100ns)},
        {"framingStatus", Text(FramingStatus(inspected.framingStatus))}, {"framingError", std::move(framingError)},
        {"framingCoverage", Object({{"requestedEndOffset", OptionalNumber(coverage.requestedEndOffset)},
            {"fileBytes", OptionalNumber(coverage.fileBytes)}, {"scanLimitBytes", OptionalNumber(coverage.scanLimitBytes)},
            {"framedBytes", Number(coverage.framedBytes)}, {"blockCount", Number(coverage.blockCount)},
            {"lastBlockOrdinal", OptionalNumber(coverage.lastBlockOrdinal)}, {"lastSequence", OptionalNumber(coverage.lastSequence)}})},
        {"requiredRecordCount", Number(inspected.requiredRecordCount)},
        {"unsupportedOptionalRecords", Number(inspected.unsupportedOptionalRecords)},
        {"unsupportedRequiredRecords", Number(inspected.unsupportedRequiredRecords)},
        {"interpretedBytes", V::makeNull()}, {"durableBytes", V::makeNull()}});
}

// 将已支持归档格式的缺口转换为稳定的协议值。
const char* GraphGap(Detection::Issue issue) {
    using I = Detection::Issue;
    switch (issue) {
    case I::SourceUnverified: return "source-unverified";
    case I::LegacySummaryOnly: return "legacy-summary-only";
    case I::ActorInstanceUnknown: return "actor-instance-unknown";
    case I::TargetInstanceUnknown: return "target-instance-unknown";
    case I::OutcomeUnknown: return "outcome-unknown";
    case I::ActualWriteRangeUnknown: return "actual-write-range-unknown";
    case I::ThreadInstanceUnknown: return "thread-instance-unknown";
    case I::ExecutionUnknown: return "execution-unknown";
    case I::EtwContextOnly: return "etw-context-only";
    case I::InvalidNativeRecord: return "invalid-native-record";
    case I::SourcePayloadTruncated: return "source-payload-truncated";
    default: throw std::logic_error("Unexpected archived graph gap");
    }
}

// 来源提示与实际归档位置分别编码。当前归档输出上下文观察，角色及执行状态为未知。
V GraphObservationJson(const Detection::GraphObservation& observation,
                       const Detection::ArchivedGraphRecord& record,
                       const Detection::SectionViewReplayResult& sectionViews) {
    const auto& source = observation.evidence.value(); // 本路径的观察均有读侧核验过的原始锚点。
    JsonArray gaps; // 依来源保留原始缺口顺序。
    for (const auto gap : observation.gaps) {
        gaps.push_back(Text(GraphGap(gap)));
    }
    Ksword::Evidence::JsonObject fields{{"operation", Text(record.operation)},
        {"apiFamily", record.apiFamily.empty() ? V::makeNull() : Text(record.apiFamily)},
        {"apiCategory", record.apiCategory.empty() ? V::makeNull() : Text(record.apiCategory)},
        {"headerPid", record.headerPid ? V::makeUInt(*record.headerPid) : V::makeNull()},
        {"headerTid", record.headerTid ? V::makeUInt(*record.headerTid) : V::makeNull()},
        {"actorInstance", V::makeNull()}, {"targetInstance", V::makeNull()}, {"threadInstance", V::makeNull()},
        {"execution", V::makeNull()}, {"finding", V::makeNull()}, {"gaps", V::makeArray(std::move(gaps))},
        {"sourceId", Text(source.sourceId)}, {"sourceEpoch", Text(source.sourceEpoch)},
        {"sourceGroup", Text(source.sourceGroup)}, {"sourceSequence", OptionalNumber(source.sourceSequence)},
        {"eventOrdinal", OptionalNumber(source.eventOrdinal)},
        {"raw", Object({{"segmentOrdinal", Number(record.segmentOrdinal)}, {"blockOrdinal", Number(record.blockOrdinal)},
            {"recordSequence", Number(record.recordSequence)}, {"recordOffset", Number(record.recordOffset)},
             {"inlineOffset", Number(record.inlineOffset)}, {"inlineBytes", Number(record.inlineBytes)}})}};
    if (const auto& hints = record.callbackHints) { // 只对回调公开来源角色，不混用普通事件报头。
        fields.emplace_back("callbackHints", Object({
            {"originPid", hints->originPid ? V::makeUInt(*hints->originPid) : V::makeNull()},
             {"originTid", hints->originTid ? V::makeUInt(*hints->originTid) : V::makeNull()},
             {"targetPid", V::makeUInt(hints->targetPid)}, {"targetTid", V::makeUInt(hints->targetTid)},
              {"notificationUtc100ns", OptionalNumber(hints->notificationUtc100ns)}}));
    }
    if (const auto& returned = record.apiReturnObservation; returned)
    {
        JsonArray parameters; // 与规则使用同一严格解码参数；缺失值不按API名称或当前现场补造。
        for (const auto& parameter : returned->parameters)
        {
            const auto* number = std::get_if<std::uint64_t>(&parameter.value); // 有效零值与空字符串均保留原类型。
            parameters.push_back(Object({{"id", Text(parameter.id)},
                {"value", number ? Number(*number) : Text(std::get<std::string>(parameter.value))}}));
        }
        // 状态域明确区分DWORD旧挂起计数、Win32错误和NTSTATUS，api.detail与graph输出完全共用。
        fields.emplace_back("apiReturnObservation", Object({
            {"succeeded", V::makeBool(returned->succeeded)}, {"returnBits", Number(returned->returnBits)},
            {"statusDomain", Text(returned->statusDomain)},
            {"status", returned->status ? V::makeUInt(*returned->status) : V::makeNull()},
            {"parameters", V::makeArray(std::move(parameters))}}));
    }
    if (const auto& api = record.apiInjection) {
        // 内容来自显式版本化 API 包，身份解析结果与已认证的图角色分别保存。
        const auto optional = [&](std::uint64_t flag, std::uint64_t value) {
            return api->flags & flag ? Number(value) : V::makeNull();
        };
        using namespace Ksword::Evidence;
        const auto outcome = record.apiOutcome;
        fields.emplace_back("apiTransfer", Object({{"schema", Text("api-injection-fields-v1")},
            {"actorCreationFileTime", optional(ApiInjectionActorIdentity, api->actorCreationFileTime)},
            {"targetPid", optional(ApiInjectionTargetIdentity, api->targetPid)},
            {"targetCreationFileTime", optional(ApiInjectionTargetIdentity, api->targetCreationFileTime)},
            {"targetStable", V::makeBool((api->flags & ApiInjectionTargetStable) != 0)},
            {"targetTid", optional(ApiInjectionThreadIdentity, api->targetTid)},
            {"targetThreadCreationFileTime", optional(ApiInjectionThreadIdentity, api->targetThreadCreationFileTime)},
            {"address", optional(ApiInjectionAddress, api->address)}, {"requestedBytes", Number(api->requestedBytes)},
            {"completedBytes", optional(ApiInjectionCompletedLength, api->completedBytes)},
            {"requestedStartAddress", optional(ApiInjectionStartAddress, api->startAddress)},
            {"enterQpc", Number(api->enterQpc)}, {"returnQpc", Number(api->returnQpc)},
            {"inputHandle", Number(api->inputHandle)},
            {"outcome", Text(outcome == ApiInjectionOutcome::Succeeded ? "succeeded" :
                outcome == ApiInjectionOutcome::Failed ? "failed" : outcome == ApiInjectionOutcome::Partial ? "partial" : "unknown")}}));
    }
    if (record.apiWriteMapping) {
        fields.emplace_back("apiWriteMapping", ApiWriteMappingJson(*record.apiWriteMapping)); // 已归档同包映射前缀。
    }
    if (const auto& apc = record.apiApc) {
        // APC队列返回只提供源声明；不将接受状态翻译成投递或执行。
        const auto optional = [&](std::uint64_t flag, std::uint64_t value) {
            return apc->flags & flag ? Number(value) : V::makeNull();
        };
        using namespace Ksword::Evidence;
        fields.emplace_back("apiApc", Object({{"schema", Text("api-apc-fields-v1")},
            {"actorCreationFileTime", optional(ApiApcActorIdentity, apc->actorCreationFileTime)},
            {"targetPid", optional(ApiApcTargetIdentity, apc->targetPid)},
            {"targetCreationFileTime", optional(ApiApcTargetIdentity, apc->targetCreationFileTime)},
            {"targetTid", optional(ApiApcThreadIdentity, apc->targetTid)},
            {"targetThreadCreationFileTime", optional(ApiApcThreadIdentity, apc->targetThreadCreationFileTime)},
            {"targetStable", V::makeBool((apc->flags & ApiApcTargetStable) != 0)},
            {"requestedRoutineAddress", optional(ApiApcRoutineAddress, apc->routineAddress)},
            {"enterQpc", Number(apc->enterQpc)}, {"returnQpc", Number(apc->returnQpc)},
            {"inputThreadHandle", Number(apc->inputThreadHandle)}, {"argument1", Number(apc->argument1)},
            {"argument2", Number(apc->argument2)}, {"argument3", Number(apc->argument3)},
            {"reserveHandle", Number(apc->reserveHandle)},
            {"queueFlags", optional(ApiApcQueueFlags, apc->queueFlags)},
            {"queueOutcome", Text(record.apcOutcome == ApiApcQueueOutcome::Accepted ? "accepted" :
                record.apcOutcome == ApiApcQueueOutcome::Failed ? "failed" : "unknown")},
            {"delivery", V::makeNull()}, {"execution", V::makeNull()}}));
    }
    if (const auto& context = record.apiContext) {
        // 原包、CLI及两桌面读侧共用同一字段文档，不把WOW64请求当作AMD64现场。
        fields.emplace_back("apiContext", Ksword::Evidence::ApiContextSourceDocument(*context, record.contextOutcome));
    }
    if (record.apiContextRestore) {
        // api.detail与archive.inspect共用AACR1唯一字段源；EntryOnly和未知调用结果原样保留。
        fields.emplace_back("apiContextRestore", Ksword::Evidence::ApiContextRestoreSourceDocument(*record.apiContextRestore));
    }
    if (record.apiCallbackEntry) {
        // 原包详情与候选共用冻结projection；注册者和entry字段完整，结果仍Unknown。
        fields.emplace_back("apiCallbackEntry", Ksword::Evidence::ApiCallbackEntrySourceDocument(*record.apiCallbackEntry));
    }
    if (const auto& mapping = record.apiSectionMap) {
        // api.detail/archive.inspect复用三端唯一文档，不重解释旧输入offset或缺失输出。
        fields.emplace_back("apiSectionMap", Ksword::Evidence::ApiSectionMapSourceDocument(
            *mapping, record.apiSectionMapReturn, record.sectionMapOutcome, record.apiSectionMapPacket));
    }
    if (record.apiMemoryLifecycle && record.apiSourceSession) {
        // archive.inspect与api detail使用同一投影，保留原包来源，不从图节点反填身份。
        fields.emplace_back("apiMemoryLifecycle", ApiMemoryLifecycleJson(*record.apiMemoryLifecycle, *record.apiSourceSession));
    }
    if (record.apiNativeProcessCreate)
    {
        // 归档详情与API原包详情共用来源文档，原NTSTATUS零值保留成功语义。
        fields.emplace_back("apiNativeProcessCreate", Ksword::Evidence::ApiNativeProcessCreateSourceDocument(
            *record.apiNativeProcessCreate));
    }
    if (record.apiThreadResume) {
        // 无匹配也保留原AATR1字段；api.detail和archive.inspect graph共用同一规范原文。
        fields.emplace_back("apiThreadResume", Ksword::Evidence::ApiThreadResumeSourceDocument(
            *record.apiThreadResume, record.threadResumeOutcome));
    }
    if (record.apiProcessCreate) {
        // 创建事实沿原包坐标公开；与执行候选和后续Agent Ready独立。
        fields.emplace_back("apiProcessCreate", Ksword::Evidence::ApiProcessCreateSourceDocument(
            *record.apiProcessCreate, record.apiProcessCreateSucceeded));
    }
    if (record.apiPacket) fields.emplace_back("apiPacket", *record.apiPacket);
    auto document = V::makeObject(std::move(fields)); // 原包与图字段仍为同一来源文档，不另建节视图详情副本。
    if (record.apiSectionMap) {
        document = Detection::WithSectionViewMigrationCandidates(document, sectionViews, source);
    }
    return document;
}

// 输入为登记采样、raw段和明确记录序号；复用原读侧与详情投影，只返回精确命中的API。
Reply ReadArchiveApi(const ProjectDocument& document, std::string_view sampleId,
    std::uint64_t ordinal, std::uint64_t sequence, std::string_view expectedSha256)
{
    Detection::ArchivedGraphPage page; // 同一归档前缀核验后的最多一条记录。
    const auto status = Detection::ReadArchivedEvidenceGraph(document,
        {sampleId, ordinal, sequence - 1, 1, expectedSha256, ProjectEvidenceLane::Primary, true}, page); // 正序定位，不跨段猜测。
    if (!status)
    {
        return FromError(status);
    }
    // 非API记录、序号空洞或另一条记录均不能被当作请求的原包详情。
    if (page.records.empty() || page.records.front().recordSequence != sequence ||
        (page.records.front().apiFamily.empty() && !page.records.front().apiPacket))
    {
        return FromError(Failure(ProjectError::NotFound, "apiRecordNotFound"));
    }
    if (page.records.size() != 1 || page.graph.observations.size() != 1)
    {
        return FromError(Failure(ProjectError::Corrupt, "apiRecordProjection"));
    }
    // 返回原始坐标和实际前缀摘要，后续查询可显式绑定该摘要；字段仍由规范详情函数生成。
    return Success(Object({{"view", Text("api")}, {"projectId", Text(page.graph.scope.projectId)},
        {"sampleId", Text(page.graph.scope.sampleId)}, {"stream", Text("raw")}, {"ordinal", Number(ordinal)},
        {"sha256", Text(page.sha256)}, {"sourceCoverage", Text("unknown")},
        {"record", GraphObservationJson(page.graph.observations.front(), page.records.front(), page.sectionViewContinuity)}}));
}

// 从已打开项目查询一页已验证的 raw 归档。续页使用同一段和前缀摘要。
Reply ReadArchiveGraph(const ProjectDocument& document, std::string_view sampleId, std::uint64_t ordinal,
                       const V& params, bool mixedEtw, Rules::ApiPresetLoadCache& ruleCache) {
    std::uint64_t after = 0; // 首页从第一条观察开始。
    std::uint64_t limit = kArchiveGraphPageRows; // 本帧最多返回的观察数。
    std::string sha256; // 可由客户端提供上一页的前缀摘要。
    const auto* count = params.find("limit"); // 与项目列表相同，页大小使用 JSON 整数。
    const auto* hash = params.find("expectedSha256"); // 可选的规范 SHA-256 十六进制字符串。
    if ((params.find("afterSequence") && !GetNumber(params, "afterSequence", after)) ||
        (count && (count->type() != JsonType::UInt || !count->tryGetU64(limit) || !limit || limit > kArchiveGraphPageRows)) ||
        (hash && (!hash->tryGetString(sha256) || !IsHash(sha256))) || (after && !hash)) {
        return Invalid("Expected limit in 1..100, a decimal afterSequence and expectedSha256 for a continuation");
    }

    Detection::ArchivedGraphPage page; // 已通过来源读取器核验的快照。
    const auto status = Detection::ReadArchivedEvidenceGraph(document,
        {sampleId, ordinal, after, static_cast<std::size_t>(limit), sha256,
            mixedEtw ? ProjectEvidenceLane::MixedEtw : ProjectEvidenceLane::Primary}, page);
    if (!status) {
        return FromError(status);
    }
    if (!page.graph.nodes.empty() || !page.graph.edges.empty() || page.records.size() != page.graph.observations.size()) {
        throw std::logic_error("Unexpected archived graph projection");
    }
    JsonArray rows; // 坐标与观察按适配器的同一索引输出。
    rows.reserve(page.records.size());
    const auto loadedRules = page.source == Detection::ArchivedGraphSource::CommittedEtw
        ? Rules::LoadApiPresetDatabase(ruleCache) : nullptr; // 每页重读原字节，相同才复用不可变准备对象。
    const Rules::ApiPresetDatabase emptyRules;
    const auto& rules = loadedRules ? *loadedRules : emptyRules; // 不复制整库，不回退上页成功结果。
    for (std::size_t index = 0; index < page.records.size(); ++index) {
        auto observationDocument = GraphObservationJson(page.graph.observations[index], page.records[index],
            page.sectionViewContinuity); // 原观察与节视图均来自同次成功归档页，不另回放前缀。
        const auto& coordinate = page.records[index]; // 同页同索引的实际归档坐标。
        if (coordinate.etwEvent)
        {
            // 只消费本页正式读侧已核验的关联材料；旧档沿用原ETW投影，不补查现场。
            auto projection = Rules::IsProcessMitigationReport(coordinate.etwProtectionReport)
                ? Rules::ProjectProcessMitigationRuleEvent(coordinate.etwProtectionReport) : coordinate.processStartRuleMaterial
                ? Rules::ProjectSandboxCorrelatedProcessStartEvent(*coordinate.etwEvent, *coordinate.processStartRuleMaterial)
                : Rules::ProjectSandboxEtwEvent(*coordinate.etwEvent);
            const auto analysis = Rules::AnalyzeSandboxOriginalEvent(rules, projection.View()); // 未采字段继续Unknown。
            JsonObject values; // 已采文本供CLI读取，与原TDH/规则读取的是同一批字段。
            for (const auto& [name, value] : projection.data)
            {
                if (value.quality == Rules::Quality::Known) values.emplace_back(name, Text(value.value));
            }
            auto fields = *observationDocument.asObject(); // 保留既有图协议所有字段，追加可读观察和行为分析。
            fields.emplace_back("observedFields", Object(std::move(values)));
            fields.emplace_back("etwDecode", coordinate.etwDecodeStatus);
            if (coordinate.etwKernelFacts)
                fields.emplace_back("kernelEventFacts", ks::r3::monitor::EtwKernelEventFactsDocument(*coordinate.etwKernelFacts));
            fields.emplace_back("protectionReport", coordinate.etwProtectionReport);
            fields.emplace_back("processStartCorrelation", coordinate.processStartRuleMaterial
                ? coordinate.processStartRuleMaterial->evidence : V::makeNull());
            fields.emplace_back("behaviors", Rules::ApiPresetBehaviorsDocument(analysis.behaviors));
            fields.emplace_back("ruleDiagnostics", analysis.diagnostics);
            observationDocument = Object(std::move(fields));
        }
        rows.push_back(std::move(observationDocument));
    }
    const auto tree = Detection::ProjectEvidenceRelationTree(page.graph); // 本页只含候选和上下文观察。
    JsonArray candidates;
    for (const auto& candidate : tree.unresolvedCandidates) {
        candidates.push_back(Number(page.records[candidate.observation].recordSequence));
    }
    JsonArray context;
    for (const auto index : tree.contextObservations) {
        context.push_back(Number(page.records[index].recordSequence));
    }

    const bool etw = page.source == Detection::ArchivedGraphSource::CommittedEtw; // ETW 段通过双流核验。
    const bool apiFollow = page.source == Detection::ArchivedGraphSource::CommittedApiFollow; // 跟随段通过连续 raw 检查点核验。
    const bool callback = page.source == Detection::ArchivedGraphSource::CallbackBatch; // 终态仅说明一次回调读回。
    const auto finalSegment = etw ? page.etwFinalSegment : page.apiFinalSegment; // 回调和旧导入不报告采样终态。
    Ksword::Evidence::JsonObject fields{{"view", Text("graph")}, {"projectId", Text(page.graph.scope.projectId)},
        {"sampleId", Text(page.graph.scope.sampleId)}, {"generation", Number(document.Info()->generation)},
        {"stream", Text(mixedEtw ? "raw-etw" : "raw")}, {"ordinal", Number(page.segmentOrdinal)}, {"descriptionHash", Text(page.descriptionHash)},
        {"archiveSource", Text(etw ? "etw-checkpoint" : apiFollow ? "api-follow-checkpoint" :
            callback ? "ksword-callback-batch" : "api-import")},
        {"sourceCoverage", Text("unknown")},
        {"captureIntegrity", page.captureIntegrity}, // 仅同一已核验终段的原状态；前缀/其它来源保持null。
        {"machineId", V::makeNull()}, {"bootId", V::makeNull()},
        {"prefix", Object({{"sha256", Text(page.sha256)}, {"endOffset", Number(page.end.byteOffset)},
            {"lastBlockOrdinal", Number(page.end.blockOrdinal)}, {"lastSequence", Number(page.end.lastSequence)}})},
        {"finalSegment", finalSegment ? V::makeBool(*finalSegment) : V::makeNull()},
        {"observationCount", Number(page.observationCount)}, {"nextAfterSequence", OptionalNumber(page.nextAfterSequence)},
        {"tree", Object({{"unresolvedCandidates", V::makeArray(std::move(candidates))},
            {"contextObservations", V::makeArray(std::move(context))}})},
        {"nodes", V::makeArray({})}, {"relations", V::makeArray({})}, {"observations", V::makeArray(std::move(rows))}};
    // 保留 archiveSource 的既有分组；只有 API 页有需要解释的输入来源。
    if (!page.sectionViewContinuity.history.isNull())
    {
        // 仅新终档返回P08原历史及真实Compare判断；不改变旧档、普通图角色或活控制资格。
        fields.emplace_back("sectionViewContinuity", Detection::SectionViewReplayDocument(page.sectionViewContinuity));
    }
    if (!page.apiInputKind.empty()) {
        fields.emplace_back("apiInputKind", Text(page.apiInputKind));
        JsonArray links; // 链接两份真实 raw 坐标，候选关系不改变上面的强角色及执行状态。
        for (const auto& link : page.transferCandidates) {
            const auto raw = [](const Detection::EvidenceRef& ref) {
                return Object({{"segmentOrdinal", Number(ref.raw->segmentOrdinal)},
                    {"recordSequence", Number(ref.raw->sequence)}});
            };
            links.push_back(Object({{"kind", Text("write-to-requested-thread-entry")},
                {"write", raw(link.write)}, {"threadCreate", raw(link.threadCreate)},
                {"actorPid", V::makeUInt(link.actorPid)}, {"actorCreationFileTime", Number(link.actorCreationFileTime)},
                {"targetPid", V::makeUInt(link.targetPid)}, {"targetCreationFileTime", Number(link.targetCreationFileTime)},
                {"writtenAddress", Number(link.writtenAddress)}, {"writtenBytes", Number(link.writtenBytes)},
                {"requestedStartAddress", Number(link.requestedStartAddress)}, {"execution", V::makeNull()}}));
        }
        fields.emplace_back("apiTransferCandidates", Object({{"count", Number(page.transferCandidateCount)},
            {"evictedWrites", Number(page.evictedTransferWrites)},
            {"truncated", V::makeBool(page.transferCandidates.size() < page.transferCandidateCount)},
            {"links", V::makeArray(std::move(links))}}));
        JsonArray apcLinks; // 与线程创建候选分别公开，保留两端原包坐标。
        for (const auto& link : page.apcTransferCandidates) {
            const auto raw = [](const Detection::EvidenceRef& ref) {
                return Object({{"segmentOrdinal", Number(ref.raw->segmentOrdinal)},
                    {"recordSequence", Number(ref.raw->sequence)}});
            };
            apcLinks.push_back(Object({{"kind", Text("write-to-requested-apc-routine")},
                {"write", raw(link.write)}, {"apcQueue", raw(link.queue)},
                {"actorPid", V::makeUInt(link.actorPid)}, {"actorCreationFileTime", Number(link.actorCreationFileTime)},
                {"targetPid", V::makeUInt(link.targetPid)}, {"targetCreationFileTime", Number(link.targetCreationFileTime)},
                {"targetTid", V::makeUInt(link.targetTid)},
                {"targetThreadCreationFileTime", Number(link.targetThreadCreationFileTime)},
                {"writtenAddress", Number(link.writtenAddress)}, {"writtenBytes", Number(link.writtenBytes)},
                {"requestedRoutineAddress", Number(link.requestedRoutineAddress)},
                {"queueOutcome", Text("accepted")}, {"delivery", V::makeNull()}, {"execution", V::makeNull()}}));
        }
        fields.emplace_back("apiApcTransferCandidates", Object({{"count", Number(page.apcTransferCandidateCount)},
            {"evictedWrites", Number(page.evictedTransferWrites)},
            {"truncated", V::makeBool(page.apcTransferCandidates.size() < page.apcTransferCandidateCount)},
            {"links", V::makeArray(std::move(apcLinks))}}));
        JsonArray contextLinks; // 同一观察分页中的设置上下文请求，独立于APC和创建候选。
        for (const auto& link : page.contextTransferCandidates) {
            const auto raw = [](const Detection::EvidenceRef& reference) {
                return Object({{"segmentOrdinal", Number(reference.raw->segmentOrdinal)},
                    {"recordSequence", Number(reference.raw->sequence)}});
            }; // 输入原引用，输出可回查段号与原序号。
            contextLinks.push_back(Object({{"kind", Text("write-to-requested-context-ip")},
                {"write", raw(link.write)}, {"context", raw(link.context)},
                {"actorPid", V::makeUInt(link.actorPid)}, {"actorCreationFileTime", Number(link.actorCreationFileTime)},
                {"targetPid", V::makeUInt(link.targetPid)}, {"targetCreationFileTime", Number(link.targetCreationFileTime)},
                {"targetTid", V::makeUInt(link.targetTid)},
                {"targetThreadCreationFileTime", Number(link.targetThreadCreationFileTime)},
                {"writtenAddress", Number(link.writtenAddress)}, {"writtenBytes", Number(link.writtenBytes)},
                {"requestedIp", Number(link.requestedIp)}, {"requestedSp", Number(link.requestedSp)},
                {"contextArchitecture", Number(link.contextArchitecture)}, {"requestOutcome", Text("accepted")},
                {"contextApplied", V::makeNull()}, {"execution", V::makeNull()}}));
        }
        fields.emplace_back("apiContextTransferCandidates", Object({{"count", Number(page.contextTransferCandidateCount)},
            {"evictedWrites", Number(page.evictedTransferWrites)},
            {"truncated", V::makeBool(page.contextTransferCandidates.size() < page.contextTransferCandidateCount)},
            {"links", V::makeArray(std::move(contextLinks))}}));
    }
    if (const auto& batch = page.callbackBatch) {
        // 批次读回是源游标快照，与图分页和整个采样的覆盖状态无关。
        fields.emplace_back("callbackBatch", Object({
            {"sourceEpoch", Text(batch->plan.sourceEpoch)}, {"state", Text(CallbackBatchStateName(batch->end.state))},
            {"afterSequence", Number(batch->plan.afterSequence)}, {"maxRecords", Number(batch->plan.maxRecords)},
            {"nextSequence", Number(batch->end.nextSequence)}, {"latestSequence", Number(batch->end.latestSequence)},
            {"returnedCount", Number(batch->end.returnedCount)},
            {"lostBeforeFirst", OptionalNumber(batch->end.lostBeforeFirst)},
            {"droppedCount", OptionalNumber(batch->end.droppedCount)}}));
    }
    if (etw)
    {
        fields.emplace_back("rules", Object({{"presetSet", Text(rules.presetSet)},
            {"sourceSha256", Text(rules.sourceSha256)},
            {"configError", rules.error.empty() ? V::makeNull() : Text(rules.error)}})); // 规则文件失败不抹掉已核验原观察。
    }
    auto result = V::makeObject(std::move(fields)); // 在帧预算检查前完成所有字段。
    if (WriteJson(result).size() > kResultBytes) {
        return {{}, {}, {"response-too-large", "Archive graph page exceeds the response budget", {}, 6}};
    }
    return Success(std::move(result));
}

// 按原始序号及记录头位置定位网络证据。从项目固定句柄读取，仅发布完整校验块内的记录。
Reply ReadArchiveNetwork(const ProjectDocument& document, std::string_view projectId, std::string_view sampleId,
                         std::uint64_t ordinal, const V& params) {
    std::uint64_t sequence = 0; // 归档记录序号，独立于生产方序号。
    std::uint64_t offset = 0; // Stored 记录头的文件内坐标。
    if (!GetNumber(params, "recordSequence", sequence) || !sequence || !GetNumber(params, "recordOffset", offset) ||
        offset < archive::kSegmentHeaderBytes + archive::kBlockHeaderBytes ||
        offset > archive::kMaxSegmentBytes - archive::kRecordHeaderBytes) {
        return Invalid("Network view requires a positive recordSequence and a Stored recordOffset");
    }

    constexpr std::uint64_t kNetworkReadBytes = 64u << 20; // 与桌面段回放使用相同的读侧预算。
    constexpr std::string_view hexDigits = "0123456789abcdef"; // 按网络归档约定输出真实保留字节。
    ProjectResult located; // 保存精确定位后发现的正文或坐标错误。
    std::optional<V> result; // 只持有一个已核验网络流的完整回执。
    const ProjectRawEvidenceRead request{projectId, sampleId, ordinal, std::nullopt, std::nullopt,
        [&](const archive::SegmentIdentity& identity, const archive::BlockInfo& block,
            const std::vector<archive::DecodedRecord>& records) {
            for (const auto& record : records) {
                const bool matchesSequence = record.recordSequence == sequence; // 对账归档序号。
                const bool matchesOffset = record.recordOffset == offset; // 对账记录头位置。
                if (!matchesSequence && !matchesOffset) {
                    continue;
                }
                if (!matchesSequence || !matchesOffset) {
                    located = Failure(ProjectError::InvalidArgument, "networkRecordCoordinateMismatch");
                    return false;
                }

                const auto projection = archive::ProjectNetworkFlowRecord(identity, record); // 审核归档声明和长度。
                if (!projection) {
                    located = Failure(ProjectError::Unsupported, "networkFlowRecord");
                    return false;
                }
                const auto& raw = std::get<archive::RawRecordV1>(record.body); // 共享解码器已经确认正文类型。
                auto metadata = Ksword::Evidence::ParseJson(raw.metadataJson); // 回执保留网络原始字段及空值。
                if (!metadata.ok()) {
                    located = Failure(ProjectError::Corrupt, "networkFlowMetadata");
                    return false;
                }
                std::string bytesHex; // 拥有全部内联字节，脱离扫描块后仍有效。
                bytesHex.reserve(projection->inlineBytes.size() * 2);
                for (const unsigned char byte : projection->inlineBytes) {
                    bytesHex.push_back(hexDigits[byte >> 4]);
                    bytesHex.push_back(hexDigits[byte & 0xf]);
                }

                result = Object({{"view", Text("network")}, {"projectId", Text(projectId)},
                    {"sampleId", Text(sampleId)}, {"stream", Text("raw")}, {"ordinal", Number(ordinal)},
                    {"recordSequence", Number(sequence)}, {"recordOffset", Number(offset)},
                    {"verifiedBlockEnd", Number(block.endOffset)}, {"sourceTrust", Text("recorded-declaration")},
                    {"metadata", std::move(metadata.value)}, {"bytesHex", Text(bytesHex)}});
                return false;
            }
            return true;
        }, kNetworkReadBytes};

    // 底层仅在完整验证的块中调用回调。提前结束对应找到该块后的主动停止。
    archive::RawEvidenceScanResult scan; // 保留缺记录时的物理和正文失败情况。
    if (const auto status = document.ReadRawEvidenceSegment(request, scan); !status) {
        return FromError(status);
    }
    if (!located) {
        return FromError(located);
    }
    if (result) {
        return Success(std::move(*result));
    }
    const auto& framing = scan.segment.framing; // 区分系统读失败、损坏和合法的空结果。
    if (framing.status == archive::SegmentScanStatus::IoError) {
        return FromError(WinFailure("networkSegmentRead", framing.error.win32Error));
    }
    if (framing.status != archive::SegmentScanStatus::FramingComplete || scan.issue != archive::RawEvidenceScanIssue::None ||
        scan.segment.bodyFailure.issue != archive::BodyIssue::None) {
        return FromError(Failure(ProjectError::Corrupt, "networkSegmentPrefix"));
    }
    return FromError(Failure(ProjectError::NotFound, "networkRecordNotFound"));
}
} // namespace

std::span<const ProjectCommand> ProjectCommands::Catalog() noexcept { return kMethods; }

// 供独立备注适配模块调用，所有项目错误保持现有CLI错误码与恢复语义。
Reply ProjectCommands::ProjectErrorReply(const ProjectResult& result)
{
    return FromError(result);
}

bool ProjectCommands::CanClose(const V& params) const {
    const auto* info = document_.Info();
    return info && Fields(params, {"projectId"}) && IsString(params, "projectId", info->projectId);
}

Reply ProjectCommands::Dispatch(ProjectMethod method, const V& params) {
    if (method == M::Open || method == M::Create) {
        const bool create = method == M::Create;
        std::wstring path;
        if (!KnownKeys(params, create ? std::initializer_list<std::string_view>{"path", "settings"}
                                      : std::initializer_list<std::string_view>{"path", "access"}) || !ReadPath(params, path))
            return Invalid("Expected a nonempty project path and the declared project options");
        ProjectResult result;
        if (create) {
            RevisionSettings settings;
            const auto* draft = params.find("settings");
            if (!draft || !ParseSettings(*draft, settings)) return Invalid("Expected settings with a valid title and notes");
            result = document_.Create(path, settings);
        } else {
            ProjectAccess mode = ProjectAccess::ReadOnly;
            if (const auto* field = params.find("access")) {
                std::string access;
                if (!field->tryGetString(access) || (access != "read-only" && access != "read-write"))
                    return Invalid("access must be read-only or read-write");
                if (access == "read-write") mode = ProjectAccess::ReadWrite;
            }
            result = document_.Open(path, mode);
        }
        if (result) ruleHistory_.Reset();
        return result ? Success(ProjectJson(*document_.Info()), true) :
            ProjectPathFailure(result, params, path, create, document_.Info());
    }

    std::string projectId;
    if (!GetUuid(params, "projectId", projectId)) return Invalid("Expected a canonical projectId UUID");
    const auto* info = document_.Info();
    const auto checkProject = [&]() -> Fault {
        if (!info) return {"project-not-open", "No project is open"};
        if (info->projectId != projectId) return {"project-id-mismatch", "projectId does not match the open project"};
        return {};
    };

    switch (method) {
    case M::QuerySampleNotes:
    case M::SaveSampleNotes:
        if (const auto error = checkProject()) return {{}, {}, error};
        return DispatchSampleNotes(method, params);
    case M::Query:
        if (!Fields(params, {"projectId"})) return Invalid("Expected projectId only");
        if (const auto error = checkProject()) return {{}, {}, error};
        return Success(ProjectJson(*info));
    case M::Close:
        if (!Fields(params, {"projectId"})) return Invalid("Expected projectId only");
        if (const auto error = checkProject()) return {{}, {}, error};
        Close();
        return Success(Object({{"projectId", Text(projectId)}, {"closed", V::makeBool(true)}}), true);
    case M::Save: {
        RevisionSettings settings; // 完整草稿含可选的断点定义集合。
        std::string revision; // 用户明确采用的项目修订。
        const auto* draft = params.find("settings"); // 与项目身份及修订一起进入保存事务。
        if (!Fields(params, {"projectId", "expectedRevisionId", "settings"}) || !draft ||
            !ParseSettingsDraft(*draft, settings) || !GetUuid(params, "expectedRevisionId", revision)) {
            return Invalid("Expected projectId, expectedRevisionId and complete project settings");
        }
        if (const auto error = checkProject()) return {{}, {}, error};
        if (revision != info->revisionId) return FromError({ProjectError::StaleRevision, 0, "Project revision has changed"});
        const auto result = document_.Save(settings, revision); // 返回写入器实际发布的修订及定义。
        return result ? Success(ProjectJson(*document_.Info()), true) : FromError(result);
    }
    case M::CreateSample: {
        std::string revision, title;
        if (!Fields(params, {"projectId", "expectedRevisionId", "title"}) || !GetUuid(params, "expectedRevisionId", revision) ||
            !GetString(params, "title", title) || !IsText(title, kMaxTitleBytes))
            return Invalid("Expected projectId, expectedRevisionId and a valid title");
        if (const auto error = checkProject()) return {{}, {}, error};
        if (revision != info->revisionId) return FromError({ProjectError::StaleRevision, 0, "Project revision has changed"});
        SampleInfo sample;
        const auto result = document_.CreateSample(title, sample, revision);
        if (!result) return FromError(result);
        const auto& saved = *document_.Info();
        return Success(SampleResult(saved, sample, saved.settings, saved.revisionHash, saved.configSemanticHash), true);
    }
    case M::QuerySample: {
        std::string id; // 要读取的采样 UUID。
        const auto* option = params.find("includeCapture"); // 选择读取历史原始段。
        const auto* ordinalField = params.find("captureOrdinal"); // 未指定时仍读首段。
        const auto* apiOrdinalField = params.find("captureApiOrdinal"); // 统一事件页API独立段号，零冻结。
        const auto* etwOrdinalField = params.find("captureEtwOrdinal"); // 不同来源段号不表示时间对齐。
        const auto* networkOrdinalField = params.find("captureNetworkOrdinal"); // 网络使用自身原坐标。
        const auto* afterField = params.find("captureAfter"); // 统一事件页在当前来源窗口中的偏移。
        const auto* limitField = params.find("captureLimit"); // 同一事件页的有界行数。
        const auto* sourceField = params.find("captureSource"); // 可选来源筛选。
        const auto* pidField = params.find("capturePid"); // 可选原始PID筛选，不做现场查询。
        const auto* nameField = params.find("captureName"); // 可选事件名／已采进程名子串筛选。
        const auto* orderField = params.find("captureOrder"); // 默认坐标顺序，显式time才按原时间分组。
        const auto* domainField = params.find("captureTimeDomain"); // 时间范围只能落在明确的单位中。
        const auto* clockField = params.find("captureClockId"); // QPC原时钟身份，不向当前宿主补查。
        const auto* epochField = params.find("captureSourceEpoch"); // 与原时钟一起冻结的来源代次，不跨会话应用范围。
        const auto* fromField = params.find("captureTimeFrom"); // 闭区间下限，使用归档原始刻度。
        const auto* toField = params.find("captureTimeTo"); // 闭区间上限，使用归档原始刻度。
        const auto* windowField = params.find("captureWindow"); // 多段同钟窗口续页摘要。
        ArchivedCaptureTimeQuery timeQuery; // 与页游标共同冻结的排序和时间条件。
        ArchivedCaptureOrdinals sourceOrdinals; // 未显式选择的来源仍兼容旧ORDINAL默认值。
        std::uint64_t apiOrdinal = 0, etwOrdinal = 0, networkOrdinal = 0; // 零是合法的已消费来源标记。
        std::uint64_t from = 0, to = 0; // 仅在对应字段存在时赋予范围资格，零本身是合法边界。
        std::uint64_t ordinal = 1;
        std::uint64_t eventsAfter = 0, eventsLimit = 50, pidValue = 0;
        std::string sourceFilter = "all", nameFilter;
        bool includeCapture = false; // 默认只查询冻结配置。
        if (!KnownKeys(params, {"projectId", "sampleId", "includeCapture", "captureOrdinal", "captureAfter", "captureLimit",
                "captureApiOrdinal", "captureEtwOrdinal", "captureNetworkOrdinal",
                "captureSource", "capturePid", "captureName", "captureOrder", "captureTimeDomain",
                "captureClockId", "captureSourceEpoch", "captureTimeFrom", "captureTimeTo", "captureWindow"}) || !GetUuid(params, "sampleId", id) ||
            (option && !option->tryGetBool(includeCapture)) ||
            ((ordinalField || apiOrdinalField || etwOrdinalField || networkOrdinalField ||
                afterField || limitField || sourceField || pidField || nameField || orderField ||
                domainField || clockField || epochField || fromField || toField || windowField) && !includeCapture) ||
            (ordinalField && (!GetNumber(params, "captureOrdinal", ordinal) || !ordinal)) ||
            (apiOrdinalField && !GetNumber(params, "captureApiOrdinal", apiOrdinal)) ||
            (etwOrdinalField && !GetNumber(params, "captureEtwOrdinal", etwOrdinal)) ||
            (networkOrdinalField && !GetNumber(params, "captureNetworkOrdinal", networkOrdinal)) ||
            (afterField && !GetNumber(params, "captureAfter", eventsAfter)) ||
            (limitField && (!GetNumber(params, "captureLimit", eventsLimit) || !eventsLimit || eventsLimit > 100)) ||
            (sourceField && (!sourceField->tryGetString(sourceFilter) ||
                (sourceFilter != "all" && sourceFilter != "api" && sourceFilter != "etw" && sourceFilter != "network"))) ||
            (pidField && (!pidField->tryGetU64(pidValue) || !pidValue || pidValue > UINT32_MAX)) ||
            (nameField && (!GetString(params, "captureName", nameFilter) || !IsText(nameFilter, 256))) ||
            (orderField && (!orderField->tryGetString(timeQuery.order) ||
                (timeQuery.order != "source" && timeQuery.order != "time" && timeQuery.order != "sample-time"))) ||
            (domainField && (!domainField->tryGetString(timeQuery.domain) ||
                (timeQuery.domain != "all" && timeQuery.domain != "filetime-100ns" && timeQuery.domain != "qpc"))) ||
            (clockField && (!clockField->tryGetString(timeQuery.clockId) || timeQuery.clockId.empty() ||
                !IsText(timeQuery.clockId, 256) || timeQuery.domain != "qpc")) ||
            (epochField && (!epochField->tryGetString(timeQuery.sourceEpoch) || timeQuery.sourceEpoch.empty() ||
                !IsText(timeQuery.sourceEpoch, 256) || timeQuery.domain != "qpc" || timeQuery.clockId.empty())) ||
            (fromField && !GetNumber(params, "captureTimeFrom", from)) ||
            (toField && !GetNumber(params, "captureTimeTo", to)) ||
            (windowField && (!GetHash(params, "captureWindow", timeQuery.window) || timeQuery.order != "sample-time")) ||
            (timeQuery.order == "sample-time" && (timeQuery.domain == "all" ||
                (timeQuery.domain == "qpc" && (timeQuery.clockId.empty() || timeQuery.sourceEpoch.empty())) ||
                (eventsAfter && !windowField))) ||
            (fromField && toField && from > to) ||
            ((fromField || toField) && (timeQuery.domain == "all" ||
                (timeQuery.domain == "qpc" && (timeQuery.clockId.empty() || timeQuery.sourceEpoch.empty()))))) {
            return Invalid("Expected valid capture options: order source|time|sample-time; bounds require a single domain and from <= to. sample-time requires filetime-100ns or qpc; QPC bounds/sample-time require captureClockId plus captureSourceEpoch. sample-time with nonzero captureAfter requires the previous captureWindow SHA256; restart at zero without captureWindow after stale-window");
        }
        if (fromField) timeQuery.from = from;
        if (toField) timeQuery.to = to;
        if (apiOrdinalField) sourceOrdinals.api = apiOrdinal;
        if (etwOrdinalField) sourceOrdinals.etw = etwOrdinal;
        if (networkOrdinalField) sourceOrdinals.network = networkOrdinal;
        if (const auto error = checkProject()) return {{}, {}, error};
        SampleRecord sample; // 验证过的创建描述及冻结配置。
        const auto result = document_.ReadSample(id, sample); // 归档扫描依赖此采样已登记。
        if (!result) {
            return FromError(result);
        }
        std::optional<V> capture; // 仅在请求指定时返回归档回执。
        if (includeCapture) {
            const auto baseBytes = WriteJson(SampleResult(*info, sample.info, sample.frozenSettings, sample.revisionHash,
                sample.configSemanticHash)).size() + std::string_view(",\"captureArchive\":").size();
            capture = ReadArchivedCapture(document_, sample, ordinal, eventsAfter, eventsLimit, sourceFilter,
                pidValue ? std::optional{static_cast<std::uint32_t>(pidValue)} : std::nullopt, nameFilter,
                baseBytes < kResultBytes ? kResultBytes - baseBytes : 0, timeQuery, sourceOrdinals);
        }
        auto response = SampleResult(*info, sample.info, sample.frozenSettings, sample.revisionHash,
            sample.configSemanticHash, std::move(capture));
        if (WriteJson(response).size() > kResultBytes)
            return {{}, {}, {"response-too-large", "Sample settings and archive receipts exceed the response budget", {}, 6}};
        return Success(std::move(response));
    }
    case M::InspectApi: {
        std::string sampleId; // 明确选择的登记采样UUID。
        std::string expectedSha256; // 可选的同一原包前缀摘要。
        std::uint64_t ordinal = 0; // raw通道中的真实段号。
        std::uint64_t sequence = 0; // Stored记录序号，不能拿源流水号代替。
        if (!KnownKeys(params, {"projectId", "sampleId", "ordinal", "recordSequence", "expectedSha256"}) ||
            !GetUuid(params, "sampleId", sampleId) || !GetNumber(params, "ordinal", ordinal) || !ordinal ||
            !GetNumber(params, "recordSequence", sequence) || !sequence ||
            (params.find("expectedSha256") && (!GetString(params, "expectedSha256", expectedSha256) || !IsHash(expectedSha256))))
        {
            return Invalid("Expected sampleId, positive ordinal and recordSequence, and optional expectedSha256");
        }
        if (const auto error = checkProject())
        {
            return {{}, {}, error};
        }
        return ReadArchiveApi(document_, sampleId, ordinal, sequence, expectedSha256);
    }
    case M::InspectArchive: {
        const auto* view = params.find("view"); // 选择解释视图时，必须绑定明确的采样及 raw 段号。
        if (view) {
            if (IsString(params, "view", "rule-history")) {
                if (const auto error = checkProject()) return {{}, {}, error};
                V result;
                const auto status = ruleHistory_.Read(document_, params, result);
                if (!status && status.error == ProjectError::InvalidArgument &&
                    std::string_view(status.detail) == "ruleHistoryExplicitSourceUnavailable")
                    return {{}, {}, {"source-rules-unavailable", status.detail, {}, 4}};
                if (!status) return FromError(status);
                return Success(std::move(result));
            }
            std::string sampleId; // 要回读的登记采样。
            std::uint64_t ordinal = 0; // 显式选择的 raw 段号。
            if (IsString(params, "view", "kernel-attribution")) {
                std::string epoch;
                std::uint64_t after = 0, limit = 10;
                const auto* count = params.find("limit");
                const bool mixed = IsString(params, "stream", "raw-etw");
                if (!KnownKeys(params, {"projectId", "sampleId", "stream", "ordinal", "view", "sourceEpoch", "after", "limit"}) ||
                    !GetUuid(params, "sampleId", sampleId) || !GetUuid(params, "sourceEpoch", epoch) ||
                    (!mixed && !IsString(params, "stream", "raw")) || !GetNumber(params, "ordinal", ordinal) || !ordinal ||
                    (params.find("after") && !GetNumber(params, "after", after)) ||
                    (count && (count->type() != JsonType::UInt || !count->tryGetU64(limit) || !limit || limit > 100)))
                    return Invalid("Kernel attribution requires sampleId, raw or raw-etw, positive first ordinal, sourceEpoch UUID, optional decimal after and limit in 1..100");
                if (const auto error = checkProject()) return {{}, {}, error};
                ProjectEtwKernelAttribution analysis;
                // 完整单来源分析与输出分页分离；读取错误留在独立分析文档，不吞失败边界。
                (void)ReadProjectEtwKernelAttribution(document_, {projectId, sampleId, epoch,
                    mixed ? ProjectEvidenceLane::MixedEtw : ProjectEvidenceLane::Primary, ordinal, {}}, analysis);
                auto result = ProjectEtwKernelAttributionDocument(analysis, after, limit);
                if (WriteJson(result).size() > kResultBytes)
                    return {{}, {}, {"response-too-large", "Kernel attribution output exceeds the response budget; reduce limit", {}, 6}};
                return Success(std::move(result));
            }
            if (IsString(params, "view", "network")) {
                if (!Fields(params, {"projectId", "sampleId", "stream", "ordinal", "view", "recordSequence", "recordOffset"}) ||
                    !GetUuid(params, "sampleId", sampleId) || !IsString(params, "stream", "raw") ||
                    !GetNumber(params, "ordinal", ordinal) || !ordinal) {
                    return Invalid("Network view requires sampleId, stream raw, ordinal, recordSequence and recordOffset");
                }
                if (const auto error = checkProject()) {
                    return {{}, {}, error};
                }
                return ReadArchiveNetwork(document_, projectId, sampleId, ordinal, params);
            }
            const bool mixedEtw = IsString(params, "stream", "raw-etw");
            if (!KnownKeys(params, {"projectId", "sampleId", "stream", "ordinal", "view", "afterSequence", "limit", "expectedSha256"}) ||
                !GetUuid(params, "sampleId", sampleId) || !IsString(params, "view", "graph") ||
                (!mixedEtw && !IsString(params, "stream", "raw")) || !GetNumber(params, "ordinal", ordinal) || !ordinal) {
                return Invalid("Graph view requires sampleId, stream raw or raw-etw and a positive ordinal");
            }
            if (const auto error = checkProject()) {
                return {{}, {}, error};
            }
            return ReadArchiveGraph(document_, sampleId, ordinal, params, mixedEtw, graphRules_);
        }
        std::string sampleId, stream;
        std::uint64_t ordinal = 0, end = 0;
        const bool hasEnd = params.find("endOffset") != nullptr;
        if (!KnownKeys(params, {"projectId", "sampleId", "stream", "ordinal", "endOffset"}) ||
            !GetUuid(params, "sampleId", sampleId) || !GetString(params, "stream", stream) ||
            !GetNumber(params, "ordinal", ordinal) || ordinal == 0 ||
            (hasEnd && (!GetNumber(params, "endOffset", end) || end > archive::kMaxSegmentBytes))) {
            return Invalid("Expected sampleId, stream, a positive ordinal and optional endOffset in 0..1073741824");
        }
        const auto streamKind = ArchiveStream(stream);
        if (!streamKind) return Invalid("stream must be raw, records or control");
        if (const auto error = checkProject()) return {{}, {}, error};
        archive::SegmentInspection inspected;
        const auto result = document_.InspectSegment(projectId, sampleId, *streamKind, ordinal,
            hasEnd ? std::optional(end) : std::nullopt, inspected);
        return result ? Success(ArchiveJson(*info, sampleId, stream, inspected)) : FromError(result);
    }
    case M::ListSamples: {
        std::uint64_t start = 0, generation = 0, limit = kProjectCatalogPageSize;
        const auto* count = params.find("limit");
        const bool hasGeneration = params.find("generation") != nullptr;
        if (!KnownKeys(params, {"projectId", "generation", "start", "limit"}) ||
            (hasGeneration && !GetNumber(params, "generation", generation)) ||
            (params.find("start") && (!hasGeneration || !GetNumber(params, "start", start))) ||
            (count && (count->type() != JsonType::UInt || !count->tryGetU64(limit) || !limit || limit > kProjectCatalogPageSize)))
            return Invalid("Expected canonical generation/start strings, with generation required for start and limit in 1..256");
        if (const auto error = checkProject()) return {{}, {}, error};
        if (hasGeneration && generation != info->generation)
            return {{}, {}, {"stale-generation", "Project generation has changed. Restart sample paging."}};
        std::vector<SampleInfo> page;
        const auto result = document_.ListSamples(start, limit, page);
        if (!result) return FromError(result);
        JsonArray rows;
        // 预留行包络和 nextStart 的最大增量，只把实际可编码的完整样本放入本页。
        auto bytes = WriteJson(PageJson(*info, start, {})).size() + 24;
        for (const auto& item : page) {
            auto row = Object(SampleFields(item));
            const auto rowBytes = WriteJson(row).size() + 1;
            if (bytes + rowBytes > kResultBytes) break;
            bytes += rowBytes;
            rows.push_back(std::move(row));
        }
        if (!page.empty() && rows.empty()) return {{}, {}, {"response-too-large", "A sample row exceeds the response budget", {}, 6}};
        return Success(PageJson(*info, start, std::move(rows)));
    }
    case M::Open:
    case M::Create: break;
    }
    return Invalid("Unknown project command");
}

Reply ProjectCommands::DispatchRepl(ProjectMethod method, const JsonArray& args) {
    std::vector<std::string> words;
    for (const auto& item : args) {
        std::string word;
        if (!item.tryGetString(word)) return Invalid("Expected a REPL argument");
        words.push_back(std::move(word));
    }
    const auto* info = document_.Info();
    JsonObject fields;
    if (method != M::Open && method != M::Create) {
        if (!info) return FromError({ProjectError::NotOpen, 0, "No project is open"});
        fields.emplace_back("projectId", Text(info->projectId));
    }
    switch (method) {
    case M::QuerySampleNotes:
    case M::SaveSampleNotes: {
        const bool save = method == M::SaveSampleNotes; // REPL与JSONL共用同一份明确编辑基准。
        if (words.size() != (save ? 4U : 1U))
        {
            return Invalid(save ? "Usage: sample save-notes SAMPLE_ID DESCRIPTION_HASH EXPECTED_NOTES NOTES" :
                "Usage: sample notes SAMPLE_ID");
        }
        fields.emplace_back("sampleId", Text(words[0]));
        if (save)
        {
            fields.emplace_back("descriptionHash", Text(words[1]));
            fields.emplace_back("expectedNotes", Text(words[2]));
            fields.emplace_back("notes", Text(words[3]));
        }
        break;
    }
    case M::Open:
        if (words.empty() || words.size() > 2) return Invalid("Usage: project open PATH [read-only|read-write]");
        fields.emplace_back("path", Text(words[0]));
        if (words.size() == 2) fields.emplace_back("access", Text(words[1]));
        break;
    case M::Create:
    case M::Save: {
        const bool create = method == M::Create; // 项目创建使用旧双字段参数。
        if (!create && words.size() == 3 && words[0] == "settings") {
            // 显式修订和完整 JSON 草稿使用同一 JSONL 保存入口。
            auto parsed = Ksword::Evidence::ParseJson(words[2]); // 第三个参数是已去除 REPL 外层引号的 JSON。
            if (!parsed.ok() || !parsed.value.asObject()) {
                return Invalid("Expected a quoted JSON object for project settings");
            }
            fields.emplace_back("expectedRevisionId", Text(words[1]));
            fields.emplace_back("settings", std::move(parsed.value));
            break;
        }
        const std::size_t offset = create ? 1 : 0; // 项目路径占创建命令的第一个参数。
        if (words.size() < offset + 1 || words.size() > offset + 2) return Invalid("Expected a title and optional notes (plus path for project create)");
        if (create) fields.emplace_back("path", Text(words[0]));
        else fields.emplace_back("expectedRevisionId", Text(info->revisionId));
        fields.emplace_back("settings", Settings({words[offset], words.size() == offset + 2 ? words.back() : ""}));
        break;
    }
    case M::Query:
    case M::Close:
        if (!words.empty()) return Invalid("This command takes no arguments");
        break;
    case M::QuerySample: {
        // 旧位置参数保持不变；时间选项只能接在位置参数后，由同一Dispatch解释其单位与范围。
        std::size_t positional = words.size(); // 首个命名选项之前的位置参数数量。
        for (std::size_t index = 2; index < words.size(); ++index)
        {
            if (words[index].starts_with("--"))
            {
                positional = index;
                break;
            }
        }
        if (words.empty() || positional > 8 || (words.size() >= 2 && words[1] != "capture")) {
            return Invalid("Usage: sample status SAMPLE_ID [capture [ORDINAL [AFTER [LIMIT [SOURCE [PID [NAME]]]]]]] [--api-ordinal N] [--etw-ordinal N] [--network-ordinal N] [--order source|time|sample-time] [--time-domain all|filetime-100ns|qpc] [--clock-id ID] [--source-epoch EPOCH] [--time-from N] [--time-to N] [--window SHA256]");
        }
        fields.emplace_back("sampleId", Text(words[0]));
        if (positional >= 2) {
            fields.emplace_back("includeCapture", V::makeBool(true));
        }
        if (positional >= 3) fields.emplace_back("captureOrdinal", Text(words[2]));
        if (positional >= 4) fields.emplace_back("captureAfter", Text(words[3]));
        if (positional >= 5) fields.emplace_back("captureLimit", Text(words[4]));
        if (positional >= 6) fields.emplace_back("captureSource", Text(words[5]));
        if (positional >= 7) {
            std::uint64_t pid = 0;
            const auto& raw = words[6];
            const auto parsed = std::from_chars(raw.data(), raw.data() + raw.size(), pid);
            if (parsed.ec != std::errc{} || parsed.ptr != raw.data() + raw.size())
                return Invalid("PID must be a decimal integer");
            fields.emplace_back("capturePid", V::makeUInt(pid));
        }
        if (positional == 8) fields.emplace_back("captureName", Text(words[7]));
        for (auto index = positional; index < words.size(); index += 2)
        {
            if (index + 1 == words.size()) return Invalid("Capture options require a value");
            const auto& option = words[index]; // 原选项文本只映射到现有JSONL分发，不创建第二套验证。
            const char* key = option == "--api-ordinal" ? "captureApiOrdinal" :
                option == "--etw-ordinal" ? "captureEtwOrdinal" :
                option == "--network-ordinal" ? "captureNetworkOrdinal" :
                option == "--order" ? "captureOrder" :
                option == "--time-domain" ? "captureTimeDomain" :
                option == "--clock-id" ? "captureClockId" :
                option == "--source-epoch" ? "captureSourceEpoch" :
                option == "--time-from" ? "captureTimeFrom" :
                option == "--time-to" ? "captureTimeTo" :
                option == "--window" ? "captureWindow" : nullptr;
            if (!key) return Invalid("Unknown capture option");
            if (std::any_of(fields.begin(), fields.end(), [&](const auto& field) { return field.first == key; }))
                return Invalid("Duplicate capture option");
            fields.emplace_back(key, Text(words[index + 1]));
        }
        break;
    }
    case M::InspectApi:
        // REPL与JSONL进入同一分发，十进制规范与采样身份在Dispatch中统一核对。
        if (words.size() < 3 || words.size() > 4)
        {
            return Invalid("Usage: api detail SAMPLE_ID ORDINAL RECORD_SEQUENCE [EXPECTED_SHA256]");
        }
        fields.emplace_back("sampleId", Text(words[0]));
        fields.emplace_back("ordinal", Text(words[1]));
        fields.emplace_back("recordSequence", Text(words[2]));
        if (words.size() == 4)
        {
            fields.emplace_back("expectedSha256", Text(words[3]));
        }
        break;
    case M::InspectArchive:
        if (words.size() < 3) {
            return Invalid("See help archive inspect for framing, graph, network and kernel attribution usage");
        }
        fields.emplace_back("sampleId", Text(words[0]));
        fields.emplace_back("stream", Text(words[1]));
        fields.emplace_back("ordinal", Text(words[2]));
        if (words.size() >= 4 && words[3] == "rule-history") {
            if (words.size() != 9 && words.size() != 10 && words.size() != 12 && words.size() != 13)
                return Invalid("Usage: archive inspect SAMPLE_ID raw|raw-etw ORDINAL rule-history api-follow|etw THROUGH_ORDINAL EXPECTED_SHA256 AFTER_SEQUENCE LIMIT [CURSOR [counts|api-behaviors|etw-behaviors grouped|by-category [MAX_RESULT_BYTES]]]");
            fields.emplace_back("view", Text("rule-history"));
            fields.emplace_back("archiveKind", Text(words[4]));
            fields.emplace_back("throughOrdinal", Text(words[5]));
            fields.emplace_back("expectedSha256", Text(words[6]));
            fields.emplace_back("afterSequence", Text(words[7]));
            std::uint64_t limit = 0;
            const auto parsed = std::from_chars(words[8].data(), words[8].data() + words[8].size(), limit);
            if (parsed.ec != std::errc{} || parsed.ptr != words[8].data() + words[8].size()) return Invalid("LIMIT must be a decimal integer");
            fields.emplace_back("limit", V::makeUInt(limit));
            if (words.size() >= 10 && words[9] != "-") fields.emplace_back("cursor", Text(words[9]));
            if (words.size() >= 12) {
                fields.emplace_back("details", Text(words[10]));
                fields.emplace_back("profile", Text(words[11]));
            }
            if (words.size() == 13) {
                std::uint64_t bytes = 0;
                const auto parsedBytes = std::from_chars(words[12].data(), words[12].data() + words[12].size(), bytes);
                if (parsedBytes.ec != std::errc{} || parsedBytes.ptr != words[12].data() + words[12].size())
                    return Invalid("MAX_RESULT_BYTES must be a decimal integer");
                fields.emplace_back("maxResultBytes", V::makeUInt(bytes));
            }
        } else if (words.size() >= 4 && words[3] == "kernel-attribution") {
            if (words.size() < 5 || words.size() > 7)
                return Invalid("Usage: archive inspect SAMPLE_ID raw|raw-etw FIRST_SEGMENT kernel-attribution SOURCE_EPOCH [AFTER [LIMIT]]");
            fields.emplace_back("view", Text("kernel-attribution"));
            fields.emplace_back("sourceEpoch", Text(words[4]));
            if (words.size() >= 6) fields.emplace_back("after", Text(words[5]));
            if (words.size() == 7) {
                std::uint64_t limit = 0;
                const auto& text = words[6];
                const auto parsed = std::from_chars(text.data(), text.data() + text.size(), limit);
                if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size())
                    return Invalid("LIMIT must be a decimal integer");
                fields.emplace_back("limit", V::makeUInt(limit));
            }
        } else if (words.size() >= 4 && words[3] == "graph") {
            if (words.size() == 6 || words.size() > 7) {
                return Invalid("Usage: archive inspect SAMPLE_ID raw|raw-etw ORDINAL graph [LIMIT [AFTER_SEQUENCE EXPECTED_SHA256]]");
            }
            fields.emplace_back("view", Text("graph"));
            if (words.size() >= 5) {
                std::uint64_t limit = 0; // 用与 JSONL 相同的整数参数进入分发。
                const auto& raw = words[4]; // REPL 中尚未解析的页大小。
                const auto* end = raw.data() + raw.size(); // 十进制解析须消费整个参数。
                const auto parsed = std::from_chars(raw.data(), end, limit);
                if (parsed.ec != std::errc{} || parsed.ptr != end) {
                    return Invalid("LIMIT must be a decimal integer");
                }
                fields.emplace_back("limit", V::makeUInt(limit));
            }
            if (words.size() == 7) {
                fields.emplace_back("afterSequence", Text(words[5]));
                fields.emplace_back("expectedSha256", Text(words[6]));
            }
        } else if (words.size() >= 4 && words[3] == "network") {
            // REPL 原样转交两个十进制字符串，由统一命令入口校验坐标。
            if (words.size() != 6) {
                return Invalid("Usage: archive inspect SAMPLE_ID raw ORDINAL network SEQUENCE RECORD_OFFSET");
            }
            fields.emplace_back("view", Text("network"));
            fields.emplace_back("recordSequence", Text(words[4]));
            fields.emplace_back("recordOffset", Text(words[5]));
        } else if (words.size() == 4) {
            fields.emplace_back("endOffset", Text(words[3]));
        } else if (words.size() > 4) {
            return Invalid("Usage: archive inspect SAMPLE_ID raw|records|control ORDINAL [END_OFFSET]");
        }
        break;
    case M::CreateSample:
        if (words.size() != 1) return Invalid("Usage: sample create TITLE");
        fields.emplace_back("expectedRevisionId", Text(info->revisionId));
        fields.emplace_back("title", Text(words[0]));
        break;
    case M::ListSamples:
        if (words.size() == 1 || words.size() > 3) return Invalid("Usage: sample list [START GENERATION [LIMIT]]");
        if (!words.empty()) {
            fields.emplace_back("start", Text(words[0]));
            fields.emplace_back("generation", Text(words[1]));
        }
        if (words.size() == 3) {
            std::uint64_t limit = 0;
            const auto& raw = words[2];
            const auto end = raw.data() + raw.size();
            const auto parsed = std::from_chars(raw.data(), end, limit);
            if (parsed.ec != std::errc{} || parsed.ptr != end) return Invalid("LIMIT must be a decimal integer");
            fields.emplace_back("limit", V::makeUInt(limit));
        }
        break;
    }
    auto reply = Dispatch(method, Object(std::move(fields)));
    if (!reply.error) reply.text = WriteJson(reply.result);
    return reply;
}

} // namespace ks::cli::behavior_analysis
