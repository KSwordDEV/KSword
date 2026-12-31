#include "ArchivedCapture.h"
#include "../Detection/ProcessMitigationEvent.h"
#include "../Rules/ProcessMitigationRules.h"

#include "../Project/ProjectApiCheckpoint.h"
#include "../Project/ProjectEtwCheckpoint.h"
#include "../Project/ProjectEtwEvidence.h"
#include "../Project/ProjectEtwStream.h"
#include "../Project/ProjectRawEvidence.h"
#include "../Project/ProjectStorage.h"
#include "../Project/ProjectNetworkEvidence.h"
#include "../Detection/ArchivedEvidenceGraph.h"
#include "../Detection/ProtectionEventProjection.h"
#include "../../../shared/usermode/backend/monitor/EtwRecordReplay.h"
#include "../Rules/BehaviorPresets.h"
#include "../Rules/SandboxEventProjection.h"
#include "../../../shared/evidence/ArchivedEtwObservation.h"
#include "../../../shared/evidence/ApiMonitorClue.h"
#include "ApiMemoryLifecycleProjection.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"

#include <cstring>
#include <algorithm>
#include <span>
#include <vector>
#include <utility>
#include <bcrypt.h>

namespace ks::cli::behavior_analysis {
namespace {
using namespace Ksword::BehaviorAnalysis::ProjectStorage;
using V = JsonValue;


// 单独报告读取状态。缺失、格式不适用、损坏和限额均可与冻结设置同时返回。
JsonObject Status(const char* status, const char* checkpoint = nullptr)
{
    JsonObject fields{{"status", Text(status)}};
    if (checkpoint) fields.emplace_back("checkpoint", Text(checkpoint));
    return fields;
}

V FirstObservation(std::uint64_t ordinal, std::uint64_t rawSequence, std::uint64_t sourceSequence = 0)
{
    JsonObject fields{{"segmentOrdinal", Number(ordinal)}, {"rawSequence", Number(rawSequence)}};
    if (sourceSequence) fields.emplace_back("sourceSequence", Number(sourceSequence));
    return Object(std::move(fields));
}

struct Capture {
    std::string providerId; // 采集计划中的提供程序 GUID。
    std::vector<std::string> providerIds; // 多Provider时覆盖锚点不代表全部观察来自该Provider。
    std::string sourceEpoch; // 计划、观察和结束记录共用的来源代次。
    std::uint64_t headerPid = 0; // 按采集计划过滤的报头 PID。
    std::vector<std::uint32_t> headerPidFilters; // 混采目录保留多来源报头线索，不补造创建时间。
    std::uint64_t creationTime = 0; // 计划绑定的目标创建时间。
    std::uint64_t observations = 0; // 本次重开实际核对的 ETW 观察数。
    std::string reason; // 已归档的结束原因。
    bool nativeStopped = false; // 结束记录声明的原生会话清退结果。
    bool complete = false; // 结束记录已通过覆盖计数检查。
    bool continuous = false; // 分段计划的段尾使用段内计数，有限时长也可明确启用。
    bool finalSegment = true; // 旧单段采样默认就是整次采样的结尾。
    bool protectionRouting = false, processMitigations = false, processMitigationThreads = false;
    bool kernelSyscall = false;
    V attributionTarget = V::makeNull(); // 系统来源只保留计划中的强目标锚点，不冒报头筛选。
    V kernelSource = V::makeNull(); // 已核验终段的原系统来源回执，保留clock/flags/loss及失败原码。
    std::optional<Ksword::BehaviorAnalysis::CaptureScopeSnapshot> targetScope;

    // 核对计划身份和冻结配置。成功时保留后续观察所需字段。
    bool ReadPlan(const V& plan, const Ksword::BehaviorAnalysis::SampleRecord& sample)
    {
        const auto* session = plan.find("session"); // 计划中声明的原会话身份。
        const auto* pid = plan.find("headerPid"); // 原生事件头使用的数字 PID。
        const auto* duration = plan.find("durationMs"); // 归档计划用 0 表示未设时限。
        std::uint64_t milliseconds = 0;
        continuous = duration && duration->type() == Ksword::Evidence::JsonType::UInt &&
            duration->tryGetU64(milliseconds) && milliseconds == 0;
        if (const auto* segmented = plan.find("segmented"))
        {
            bool enabled = false; // 分段标记只能是明确true，坏类型不能降级为旧格式。
            if (!segmented->tryGetBool(enabled) || !enabled) return false;
            continuous = true;
        }
        headerPidFilters.clear();
        if (const auto* filters = plan.find("headerPidFilters"))
        {
            const auto* members = filters->asArray(); // 与检查点共用实际列表，不只接受根PID。
            if (!members || members->empty()) return false;
            for (const auto& member : *members)
            {
                std::uint64_t value = 0; // 数字PID按无损u32范围读取。
                if (member.type() != Ksword::Evidence::JsonType::UInt || !member.tryGetU64(value) ||
                    !value || value > UINT32_MAX || std::find(headerPidFilters.begin(), headerPidFilters.end(), value) !=
                        headerPidFilters.end()) return false;
                headerPidFilters.push_back(static_cast<std::uint32_t>(value));
            }
        }
        std::string epoch; // 仅校验原会话代次格式，不对外授予控制身份。
        const bool identityValid = IsString(plan, "backend", "r3") && session && IsString(*session, "id", sample.info.sampleId) &&
            GetUuid(*session, "epoch", epoch) && IsString(plan, "revisionId", sample.info.revisionId) &&
            IsString(plan, "snapshotId", sample.info.snapshotId) && IsString(plan, "revisionHash", sample.revisionHash) &&
            IsString(plan, "configSemanticHash", sample.configSemanticHash) && GetUuid(plan, "providerId", providerId) &&
            GetUuid(plan, "sourceEpoch", sourceEpoch) && pid &&
            Ksword::BehaviorAnalysis::ReadKernelSyscallEtwPlan(plan, kernelSyscall) &&
            (kernelSyscall || (pid->type() == Ksword::Evidence::JsonType::UInt &&
                pid->tryGetU64(headerPid) && headerPid > 0 && headerPid <= UINT32_MAX)) &&
            GetNumber(plan, "processCreationFileTime", creationTime) && creationTime > 0;
        if (!identityValid) return false;
        if (kernelSyscall) attributionTarget = *plan.find("attributionTarget"); // 公共计划校验已核完整组。
        providerIds = {providerId};
        if (const auto* providers = plan.find("providerIds")) {
            const auto* list = providers->asArray();
            if (!list || list->empty() || !IsString(plan, "coverageScope", "session")) return false;
            providerIds.clear();
            for (const auto& value : *list) {
                std::string id;
                if (!value.tryGetString(id) || !IsUuid(id) ||
                    std::find(providerIds.begin(), providerIds.end(), id) != providerIds.end()) return false;
                providerIds.push_back(std::move(id));
            }
            if (std::find(providerIds.begin(), providerIds.end(), providerId) == providerIds.end()) return false;
        }
        if (!Ksword::BehaviorAnalysis::Detection::ReadProtectionRoutingPlan(plan, protectionRouting, &processMitigations,
            &processMitigationThreads)) return false;
        if (const auto* snapshot = plan.find("targetScopeSnapshot"))
        {
            targetScope = Ksword::BehaviorAnalysis::CaptureScopeSnapshot::Read(*snapshot);
            if (!targetScope) return false;
        }
        return !(protectionRouting || processMitigations) || targetScope.has_value();
    }

    // 核对结束记录和段内计数。清退结果按归档声明保留。
    bool ReadEnd(const V& end)
    {
        const auto* source = end.find("source"); // 采集器在排空后记录的来源覆盖。
        const auto* stopped = source ? source->find("nativeSessionStopped") : nullptr; // 原生清退标志。
        std::uint64_t enqueued = 0; // 采集器声明的总入队条数。
        std::uint64_t queued = 0; // 收尾后应已排空的观察条数。
        const auto* final = end.find("finalSegment"); // 分段计划中明确标记整次采样的结尾。
        const bool countValid = continuous ? final && final->tryGetBool(finalSegment) &&
            GetNumber(end, "segmentObservations", enqueued) && enqueued == observations :
            source && GetNumber(*source, "enqueued", enqueued) && enqueued == observations;
        complete = source && IsString(*source, "sourceEpoch", sourceEpoch) &&
            countValid && GetNumber(*source, "queued", queued) && (!finalSegment || queued == 0) &&
            stopped && stopped->tryGetBool(nativeStopped) &&
            GetString(end, "stopReason", reason) && IsText(reason, 64);
        if (complete && kernelSyscall) kernelSource = *source;
        return complete;
    }
};

// 从首段开始核验指定 API 段。失败回执保留可信前序且不给出未提交段的内容。
JsonObject ReadApiCapture(const Ksword::BehaviorAnalysis::ProjectDocument& project, std::string_view sampleId,
    std::uint64_t requested, Ksword::BehaviorAnalysis::ApiFollowArchiveKind kind, std::optional<bool>& mixedEtw)
{
    using namespace Ksword::BehaviorAnalysis;
    namespace Monitor = ks::winapi_monitor;
    ProjectApiCheckpoint committed; // 在本次只读查询核验的最近连续段。
    const auto failure = [&](const char* status, std::uint64_t failedOrdinal) {
        JsonObject fields{{"kind", Text("api-archive-follow")}, {"status", Text(status)},
            {"requestedOrdinal", Number(requested)}, {"failedOrdinal", Number(failedOrdinal)},
            {"lastVerifiedOrdinal", Number(committed.ordinal)}, {"lastSourceSequence", Number(committed.lastSourceSequence)}};
        if (mixedEtw.value_or(false)) fields.emplace_back("sourceCoverage", Text("unknown"));
        return fields;
    };
    if (kind == ApiFollowArchiveKind::Legacy) {
        mixedEtw = false;
        return failure("legacy-unpublished", 1);
    }
    std::uint64_t firstApiSequence = 0; // 暂存坐标，只有所请求段成功核验后才公布。
    const archive::SegmentBodyVisitor noVisitor;
    const archive::SegmentBodyVisitor firstApi = [&](const auto&, const auto&, const auto& records) {
        if (firstApiSequence) return true;
        for (const auto& record : records) {
            const auto& raw = std::get<archive::RawRecordV1>(record.body);
            Monitor::ApiMonitorEventPacket packet;
            if (raw.inlineRawData.size() != sizeof(packet)) continue;
            std::memcpy(&packet, raw.inlineRawData.data(), sizeof(packet));
            const auto module = Ksword::Evidence::ApiMonitorPacketText(packet.moduleName);
            // 与活会话首条普通 API 调用的口径一致，不包括 Agent 内部包或覆盖包。
            if (packet.eventKind == static_cast<std::uint32_t>(Monitor::EventKind::ApiCall) &&
                packet.category != static_cast<std::uint32_t>(Monitor::EventCategory::Internal) &&
                !module.empty() && module != L"Agent" && !Ksword::Evidence::ApiMonitorPacketText(packet.apiName).empty()) {
                firstApiSequence = record.recordSequence;
                break;
            }
        }
        return true;
    };
    for (std::uint64_t ordinal = 1; ordinal <= requested;) {
        if (committed.finalSegment) {
            return failure("missing", ordinal);
        }
        const auto& visitor = ordinal == requested && mixedEtw != false ? firstApi : noVisitor;
        const auto result = ReadApiCheckpoint(project, sampleId, ordinal,
            committed.ordinal ? &committed : nullptr, committed, visitor); // 只传上次成功核验的同采样水位。
        switch (result.error) {
        case ProjectError::None:
            mixedEtw = committed.mixedEtw;
            break;
        case ProjectError::NotFound:
            return failure("pending", ordinal);
        case ProjectError::LimitExceeded:
            return failure("limit-exceeded", ordinal);
        case ProjectError::IoError:
            return failure("unavailable", ordinal);
        default:
            return failure("invalid", ordinal);
        }
        if (ordinal == requested) break; // 最大段号成功后不再递增，避免无符号回绕。
        ++ordinal;
    }

    // 源覆盖仍未知。终段回执描述的是本端停止跟随时观察到的状态。
    auto terminal = V::makeNull(); // 普通分段没有终态回执。
    if (committed.finalSegment) {
        terminal = Object({{"stopReason", Text(committed.stopReason)}, {"sourceState", Text(committed.sourceState)},
            {"startup", committed.startup},
            {"targetExit", committed.processExit}, {"termination", committed.termination},
            {"sourceCutoffReached", V::makeBool(committed.sourceCutoffReached)},
            {"partialLineBytes", Number(committed.partialLineBytes)}});
    }
    JsonObject fields{{"kind", Text("api-archive-follow")}, {"status", Text("readback-verified")},
        {"checkpoint", Text("verified")}, {"segmentOrdinal", Number(committed.ordinal)},
        {"checkedBytes", Number(committed.rawEnd.byteOffset)}, {"blockOrdinal", Number(committed.rawEnd.blockOrdinal)},
        {"planRawSequence", Number(committed.planRawSequence)}, {"lastSequence", Number(committed.rawEnd.lastSequence)},
        {"sha256", Text(committed.rawSha256)}, {"previousSourceSequence", Number(committed.previousSourceSequence)},
        {"lastSourceSequence", Number(committed.lastSourceSequence)}, {"finalSegment", V::makeBool(committed.finalSegment)},
        {"sourceCoverage", Text("unknown")}, {"terminal", std::move(terminal)}};
    if (committed.mixedEtw) {
        auto first = V::makeNull();
        if (firstApiSequence) {
            const auto found = std::find(committed.packetRawSequences.begin(), committed.packetRawSequences.end(), firstApiSequence);
            if (found != committed.packetRawSequences.end())
                first = FirstObservation(committed.ordinal, firstApiSequence, committed.previousSourceSequence +
                    static_cast<std::uint64_t>(found - committed.packetRawSequences.begin()) + 1);
        }
        fields.emplace_back("firstObservation", std::move(first));
    }
    return fields;
}

JsonObject ReadEtwCapture(const Ksword::BehaviorAnalysis::ProjectDocument& project,
    const Ksword::BehaviorAnalysis::SampleRecord& sample, std::uint64_t ordinal,
    Ksword::BehaviorAnalysis::ProjectEvidenceLane lane, const Ksword::BehaviorAnalysis::ProjectEtwCheckpoint& checkpoint,
    const Ksword::BehaviorAnalysis::ProjectResult& checkpointStatus)
{
    using namespace Ksword::BehaviorAnalysis;
    const bool mixed = lane == ProjectEvidenceLane::MixedEtw;
    if (!checkpointStatus && checkpointStatus.error != ProjectError::NotFound) {
        if (mixed && checkpointStatus.error == ProjectError::LimitExceeded) return Status("limit-exceeded");
        if (mixed && checkpointStatus.error == ProjectError::IoError) return Status("unavailable");
        return Status("invalid", "invalid");
    }
    // 只有旧单段格式允许无标记回退。连续段必须经过双流校验才能公布。
    if (!checkpointStatus && (mixed || ordinal != 1)) return Status("missing");
    Capture capture; // 同一次扫描内核对计划、观察和结束记录。
    bool recognized = false; // 完整计划来自同次strict；旧单记录回退仍读原plan。
    if (checkpointStatus) {
        recognized = capture.ReadPlan(checkpoint.planDocument, sample);
        if (!recognized) return Status("invalid");
    }
    JsonObject coverage; // 混采时只公布已与检查点覆盖记录交叉验证的统计。
    archive::RawEvidenceScanResult scan; // 段身份、CRC、序号和完整端点回执。
    const auto endOffset = checkpointStatus ? std::optional(checkpoint.raw.end.byteOffset) : std::nullopt;
    const auto firstSequence = checkpointStatus ? checkpoint.planRawSequence : 1;
    const ProjectRawEvidenceRead request{project.Info()->projectId, sample.info.sampleId, ordinal, endOffset, firstSequence - 1,
        [&](const archive::SegmentIdentity&, const archive::BlockInfo&, const std::vector<archive::DecodedRecord>& records) {
            for (const auto& record : records) {
                // Raw 扫描已确认正文类型，解析视图仅在本块回调中使用。
                const auto& raw = std::get<archive::RawRecordV1>(record.body); // 原始元数据和内联字节。
                const auto parsed = Ksword::Evidence::ParseJson(raw.metadataJson); // Stored 正文已过结构校验。
                if (!parsed.ok()) {
                    return false;
                }
                if (checkpointStatus && (IsString(parsed.value, "kind", archive::kRawJsonDocumentPartKind) ||
                    IsString(parsed.value, "kind", "etw-capture-plan-v1") || IsString(parsed.value, "kind", "etw-capture-end-v1"))) continue;
                if (record.recordSequence == firstSequence) {
                    recognized = IsString(parsed.value, "kind", "etw-capture-plan-v1");
                    if (!recognized || raw.inlineRawBytes || !capture.ReadPlan(parsed.value, sample) ||
                        (capture.kernelSyscall && !checkpointStatus)) {
                        return false;
                    }
                } else if (capture.complete) {
                    return false;
                } else if (IsString(parsed.value, "kind", "etw-capture-end-v1")) {
                    if (raw.inlineRawBytes || !capture.ReadEnd(parsed.value)) {
                        return false;
                    }
                    if (mixed) {
                        const auto* source = parsed.value.find("source");
                        if (!source) return false;
                        for (const char* key : {"eventsLost", "logBuffersLost", "realTimeBuffersLost", "queueDropped",
                                "payloadTruncated", "malformedPayload"}) {
                            const auto* value = source->find(key);
                            if (!value) return false;
                            coverage.emplace_back(key, *value);
                        }
                    }
                } else {
                    // 每条观察必须绑定同一来源及计划声明的范围，完整段的计数才能用于回执。
                    const auto observation = Ksword::Evidence::ReadArchivedEtwObservation(parsed.value, raw.inlineRawBytes);
                    if (!observation || std::find(capture.providerIds.begin(), capture.providerIds.end(),
                            observation->providerId) == capture.providerIds.end() ||
                         observation->sourceEpoch != capture.sourceEpoch || capture.observations == UINT64_MAX) {
                        return false;
                    }
                    ++capture.observations;
                    if (capture.kernelSyscall)
                    {
                        const auto replay = ks::r3::monitor::ReadArchivedEtwReplayRecord(parsed.value,
                            std::span(reinterpret_cast<const std::uint8_t*>(raw.inlineRawData.data()), raw.inlineRawData.size()));
                        if (!replay || !replay->headerMetadataComplete || !replay->raw.bufferContext ||
                            !replay->raw.captureContext || !ks::r3::monitor::IsKernelSyscallSupportRecord(replay->raw)) return false;
                    }
                    else if ((capture.protectionRouting && observation->providerId == Detection::WerDiagProtectionProviderId) ||
                        (capture.processMitigations && observation->providerId == Detection::ProcessMitigationProviderId))
                    {
                        const auto replay = ks::r3::monitor::ReadArchivedEtwReplayRecord(parsed.value,
                            std::span(reinterpret_cast<const std::uint8_t*>(raw.inlineRawData.data()), raw.inlineRawData.size()));
                        if (!replay || !capture.targetScope || Detection::EvaluateProtectionEventScope(replay->raw,
                            *capture.targetScope, capture.protectionRouting, capture.processMitigations,
                            capture.processMitigationThreads) != CaptureScopeDecision::Accepted) return false;
                    }
                    else if ((capture.headerPidFilters.empty() ? observation->headerPid != capture.headerPid :
                        std::find(capture.headerPidFilters.begin(), capture.headerPidFilters.end(), observation->headerPid) ==
                            capture.headerPidFilters.end()) ||
                        (capture.targetScope && capture.targetScope->Evaluate(observation->headerPid, 0, observation->headerTid,
                            observation->fileTime) != CaptureScopeDecision::Accepted)) return false;
                }
            }
            return true;
        }, {}, lane};

    std::string rawHash;
    const auto result = project.ReadRawEvidenceSegment(request, scan, checkpointStatus ? &rawHash : nullptr);
    if (checkpointStatus && (!result || rawHash != checkpoint.raw.sha256)) return Status("invalid", "invalid");
    if (!result) {
        switch (result.error) {
        case ProjectError::NotFound: return Status("missing");
        case ProjectError::LimitExceeded: return Status("limit-exceeded");
        default: return Status("unavailable");
        }
    }
    if (!recognized && scan.checked) {
        return Status("unrecognized");
    }
    if (checkpointStatus) {
        if (!capture.ReadEnd(checkpoint.terminalDocument)) return Status("invalid");
        if (mixed) {
            const auto* source = checkpoint.terminalDocument.find("source"); if (!source) return Status("invalid");
            for (const char* key : {"eventsLost", "logBuffersLost", "realTimeBuffersLost", "queueDropped", "payloadTruncated", "malformedPayload"}) {
                const auto* value = source->find(key); if (!value) return Status("invalid"); coverage.emplace_back(key, *value);
            }
        }
    }
    if (capture.continuous && !checkpointStatus) return Status("missing");
    if (!capture.complete || !scan.checked || !scan.VerifiedBoundary(*scan.checked)) {
        return Status("invalid");
    }

    // 只报告本次读到的完整段及归档声明，历史采样不会恢复任何会话状态。
    JsonArray providerIds;
    for (const auto& id : capture.providerIds) providerIds.push_back(Text(id));
    JsonObject plan{{"providerId", Text(capture.providerId)}, {"providerIds", V::makeArray(std::move(providerIds))},
        {"coverageScope", Text("session")}, {"sourceEpoch", Text(capture.sourceEpoch)},
        {"headerPid", capture.kernelSyscall ? V::makeNull() : V::makeUInt(capture.headerPid)},
        {"processCreationFileTime", Number(capture.creationTime)}};
    JsonObject terminal{{"stopReason", Text(capture.reason)}, {"nativeSessionStopped", V::makeBool(capture.nativeStopped)}};
    if (capture.kernelSyscall)
    {
        plan.emplace_back("etwProfile", Text(KernelSyscallEtwProfileId));
        plan.emplace_back("captureScope", Text("system-kernel"));
        plan.emplace_back("sourceClock", Text("local-qpc"));
        plan.emplace_back("receiveClock", Text("local-qpc"));
        plan.emplace_back("attributionTarget", std::move(capture.attributionTarget));
        terminal.emplace_back("source", std::move(capture.kernelSource));
    }
    JsonObject fields{{"status", Text("readback-verified")}, {"segmentOrdinal", Number(ordinal)},
        {"checkedBytes", Number(scan.checked->byteOffset)}, {"observationCount", Number(capture.observations)},
        {"plan", Object(std::move(plan))}, {"terminal", Object(std::move(terminal))}};
    if (checkpointStatus) fields.emplace_back("checkpoint", Text("verified"));
    if (capture.continuous) fields.emplace_back("finalSegment", V::makeBool(capture.finalSegment));
    if (mixed) {
        fields.emplace_back("blockOrdinal", Number(scan.checked->blockOrdinal));
        fields.emplace_back("planRawSequence", Number(firstSequence));
        fields.emplace_back("lastSequence", Number(scan.checked->lastSequence));
        fields.emplace_back("sha256", Text(rawHash));
        fields.emplace_back("firstObservation", capture.observations ? FirstObservation(ordinal, firstSequence + 1) : V::makeNull());
        fields.emplace_back("coverage", Object(std::move(coverage)));
    }
    return fields;
}
} // namespace

static JsonValue ReadArchivedPrimaryCapture(const Ksword::BehaviorAnalysis::ProjectDocument& project,
                              const Ksword::BehaviorAnalysis::SampleRecord& sample, std::uint64_t ordinal)
{
    using namespace Ksword::BehaviorAnalysis;
    const auto& sampleId = sample.info.sampleId;
    ApiFollowArchiveKind api = ApiFollowArchiveKind::Other;
    const bool hasApi = ProbeApiFollowArchive(project, sampleId, api) && api != ApiFollowArchiveKind::Other;
    std::optional<bool> mixedEtw; // 未核验 API 首段时，仍允许独立核验 ETW 专用流。
    JsonObject apiFields;
    if (hasApi) {
        apiFields = ReadApiCapture(project, sampleId, ordinal, api, mixedEtw);
    }

    constexpr auto lane = ProjectEvidenceLane::MixedEtw;
    ProjectEtwCheckpoint checkpoint;
    auto status = project.ReadEtwCheckpoint(sampleId, checkpoint, ordinal, lane);
    bool mixed = mixedEtw.value_or(false) || static_cast<bool>(status);
    if (!mixed && ordinal != 1) {
        ProjectEtwCheckpoint first;
        mixed = static_cast<bool>(project.ReadEtwCheckpoint(sampleId, first, 1, lane));
    }
    if (mixed) {
        auto etwFields = ReadEtwCapture(project, sample, ordinal, lane, checkpoint, status);
        etwFields.emplace_back("stream", Text("raw-etw"));
        if (!hasApi) {
            return Object({{"kind", Text("etw-only")}, {"requestedOrdinal", Number(ordinal)},
                {"etw", Object(std::move(etwFields))}});
        }
        if (!mixedEtw.has_value()) apiFields.emplace_back("sourceCoverage", Text("unknown"));
        apiFields.emplace_back("stream", Text("raw"));
        return Object({{"kind", Text("mixed-api-etw")}, {"requestedOrdinal", Number(ordinal)},
            {"api", Object(std::move(apiFields))}, {"etw", Object(std::move(etwFields))}});
    }
    if (hasApi) return Object(std::move(apiFields));

    status = project.ReadEtwCheckpoint(sampleId, checkpoint, ordinal);
    return Object(ReadEtwCapture(project, sample, ordinal, ProjectEvidenceLane::Primary, checkpoint, status));
}

// 历史与正式API回放共享的独立网络窗口；不把主流段号套用到网络段号。
JsonValue ReadArchivedNetworkCapture(const Ksword::BehaviorAnalysis::ProjectDocument& project,
    std::string_view sampleId)
{
    const auto network = Ksword::BehaviorAnalysis::ReadProjectNetworkReplay(project, sampleId,
        {}, 0, 256); // 完整核验发布链；仅保留256行展示预览，不截断分析段数。
    if (!network.checkpoint.ordinal && network.status && !network.previewLimited)
    {
        return V::makeNull();
    }
    Ksword::Evidence::JsonArray rows; // 同一网络检查点链内已核验的近期包坐标。
    for (const auto& packet : network.records)
    {
        const auto& flow = packet.flow.observation; // 保留原PID归属等级，不补造创建时间。
        const auto address = [&](const archive::NetworkEndpointMetadata& endpoint)
        {
            constexpr char digits[] = "0123456789abcdef"; // 网络字节序地址使用稳定十六进制编码。
            std::string hex; // IPv4为4字节，IPv6为16字节；不做DNS查询。
            const std::size_t count = flow.family == archive::NetworkFamily::IPv4 ? 4 : 16;
            for (std::size_t index = 0; index < count; ++index)
            {
                hex.push_back(digits[endpoint.address[index] >> 4]);
                hex.push_back(digits[endpoint.address[index] & 15]);
            }
            return Object({{"addressNetworkHex", Text(hex)},
                {"port", endpoint.port ? Number(*endpoint.port) : V::makeNull()}});
        };
        rows.push_back(Object({{"stream", Text("raw-network")}, {"segmentOrdinal", Number(packet.segmentOrdinal)},
            {"sequence", Number(packet.flow.recordSequence)}, {"recordOffset", Number(packet.flow.recordOffset)},
            {"sourceId", Text(packet.source.sourceId)}, {"pid", Number(flow.processId)},
            {"processName", packet.processImage ? Text(packet.processImage->name) : V::makeNull()},
            {"processNameStatus", Text(packet.processImage ? "recorded-target-window" : "not-collected")},
            {"processImage", Ksword::Evidence::CapturedProcessImageDocument(packet.processImage)},
            {"processCreationFileTime", flow.processCreatedUtc100ns ? Number(flow.processCreatedUtc100ns) : V::makeNull()},
            {"processAttribution", Text(flow.processAttribution == archive::NetworkFlowMetadata::ProcessAttribution::VerifiedInstance
                ? "verified-instance" : flow.processAttribution == archive::NetworkFlowMetadata::ProcessAttribution::EndpointTableHint
                    ? "endpoint-table-hint" : "native-pid-hint")},
            {"protocol", Text(flow.transport == archive::NetworkTransport::Tcp ? "tcp" : "udp")},
            {"direction", Text(flow.direction == archive::NetworkDirection::Outbound ? "outbound" : "inbound")},
            {"source", address(flow.sourceField)}, {"destination", address(flow.destinationField)},
            {"capturedLength", Number(packet.flow.capture.capturedLength)}}));
    }

    // 主流成功不覆盖网络坏段；未采集、空采集、已核验窗口及预算限制均有独立结果。
    return Object({{"stream", Text("raw-network")},
        {"status", Text(!network.status ? "readback-failed" : network.previewLimited ? "verified-prefix-only" : "readback-verified")},
        {"lastVerifiedOrdinal", Number(network.checkpoint.ordinal)}, {"verifiedRecords", Number(network.totalRecords)},
        {"failedOrdinal", Number(network.failedOrdinal)}, {"detail", Text(network.status.detail)},
        {"rows", V::makeArray(std::move(rows))}});
}

namespace {
using namespace Ksword::BehaviorAnalysis;
namespace Detection = Ksword::BehaviorAnalysis::Detection;
namespace Rules = Ksword::BehaviorAnalysis::Rules;

struct UnifiedEvent {
    std::string source;
    std::string name;
    std::uint32_t pid = 0;
    std::uint64_t ordinal = 0;
    std::uint64_t sequence = 0;
    V value;
    std::uint64_t timestamp = 0; // 排序索引；零表示无法在当前时钟身份下比较。
    std::string timeDomain, clockId, sourceEpoch; // 原行时间域、时钟与来源代次，不补查现场。
};

// 输入原始刻度和来源时钟，输出三路事件共用的时间对象；不转换QPC或推断跨时钟顺序。
V UnifiedEventTime(std::uint64_t timestamp, std::string_view domain, std::string_view clockId,
    std::string_view sourceEpoch)
{
    const bool observed = timestamp != 0; // observed只表示来源提供了非零刻度，不代表全局可比较。
    const bool supported = domain == "filetime-100ns" || domain == "qpc"; // 仅声明当前排序器理解的原始时间域。
    const bool clockComplete = domain != "qpc" || (!clockId.empty() && !sourceEpoch.empty()); // QPC必须有时钟与来源代次。
    return Object({{"value", observed ? Number(timestamp) : V::makeNull()},
        {"domain", observed ? Text(domain) : V::makeNull()},
        {"status", Text(observed ? "observed" : "unknown")},
        {"comparable", V::makeBool(observed && supported && clockComplete)},
        {"clockId", clockId.empty() ? V::makeNull() : Text(clockId)},
        {"sourceEpoch", sourceEpoch.empty() ? V::makeNull() : Text(sourceEpoch)}});
}

// 输入统一事件行，提取时间排序索引；旧顶层时间字段继续输出但不再作为筛选器的第二套来源。
void IndexEventTime(UnifiedEvent& row)
{
    const auto* eventTime = row.value.find("eventTime"); // 跨API、ETW、网络统一读取原始时间契约。
    if (!eventTime || !eventTime->asObject())
    {
        return; // 未提供新契约的行保留来源坐标顺序，不从旧别名补造时间资格。
    }
    GetString(*eventTime, "domain", row.timeDomain);
    GetString(*eventTime, "clockId", row.clockId);
    GetString(*eventTime, "sourceEpoch", row.sourceEpoch);
    if (!GetNumber(*eventTime, "value", row.timestamp)) return; // unknown时间不参与区间与排序。
    const auto* comparable = eventTime->find("comparable"); // 可比较资格由生成该行的来源身份冻结。
    bool canCompare = false; // 缺失或类型错误时默认保守地不跨事件比较。
    if (comparable) comparable->tryGetBool(canCompare);
    if (!canCompare) row.timestamp = 0;
}

const char* QualityText(Rules::Quality quality)
{
    switch (quality)
    {
    case Rules::Quality::Known: return "known";
    case Rules::Quality::Null: return "null";
    case Rules::Quality::Unsupported: return "unsupported";
    case Rules::Quality::AccessDenied: return "access-denied";
    case Rules::Quality::ReadFailed: return "read-failed";
    case Rules::Quality::Truncated: return "truncated";
    case Rules::Quality::DecodeFailed: return "decode-failed";
    case Rules::Quality::Redacted: return "redacted";
    default: return "not-collected";
    }
}

JsonValue ProjectionFields(const Rules::SandboxEventProjection& projection)
{
    JsonObject values; // 只公开同记录确实采到的规则字段。
    JsonObject quality{{"eventType", Text(QualityText(projection.eventType.quality))},
        {"path", Text(QualityText(projection.path.quality))},
        {"commandLine", Text(QualityText(projection.commandLine.quality))},
        {"processName", Text(QualityText(projection.processName.quality))},
        {"source", Text(QualityText(projection.source.quality))},
        {"eligible", Text(QualityText(projection.eligibleQuality))}};
    if (projection.eventType.quality == Rules::Quality::Known) values.emplace_back("eventType", Text(projection.eventType.value));
    if (projection.path.quality == Rules::Quality::Known) values.emplace_back("path", Text(projection.path.value));
    if (projection.commandLine.quality == Rules::Quality::Known) values.emplace_back("commandLine", Text(projection.commandLine.value));
    if (projection.processName.quality == Rules::Quality::Known) values.emplace_back("processName", Text(projection.processName.value));
    if (projection.source.quality == Rules::Quality::Known) values.emplace_back("source", Text(projection.source.value));
    for (const auto& [name, field] : projection.data)
    {
        quality.emplace_back(name, Text(QualityText(field.quality)));
        if (field.quality == Rules::Quality::Known) values.emplace_back(name, Text(field.value));
    }
    return Object({{"values", Object(std::move(values))}, {"quality", Object(std::move(quality))}});
}

JsonValue FirstBehavior(std::span<const Rules::ApiPresetBehavior> behaviors)
{
    return behaviors.empty() ? V::makeNull() : Rules::ApiPresetBehaviorDocument(behaviors.front());
}

std::string LowerAscii(std::string value)
{
    for (auto& ch : value) if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + ('a' - 'A'));
    return value;
}

std::string NetworkUuidText(const archive::ArchiveUuid& uuid)
{
    constexpr char hex[] = "0123456789abcdef";
    std::string text;
    text.reserve(36);
    for (std::size_t index = 0; index < uuid.size(); ++index)
    {
        if (index == 4 || index == 6 || index == 8 || index == 10) text.push_back('-');
        text.push_back(hex[uuid[index] >> 4]);
        text.push_back(hex[uuid[index] & 0x0f]);
    }
    return text;
}

std::optional<std::string> RecordedImageName(const V& metadata, std::uint32_t pid)
{
    std::uint64_t creation = 0; // 映像必须属于该包的原强实例，不能仅与映像对象自报身份比对。
    if (!GetNumber(metadata, "readerCreation100ns", creation) || !creation) return {};
    const auto verified = Ksword::Evidence::ReadRecordedProcessImage(metadata, pid, creation);
    return verified ? std::optional<std::string>{verified->name} : std::nullopt;
}

std::optional<std::string> RecordedClueImageName(const Ksword::Evidence::ArchivedApiMonitorClue& clue)
{
    return clue.processImage ? std::optional<std::string>{clue.processImage->name} : std::nullopt;
}

V ApiUnifiedEvent(std::uint64_t ordinal, std::uint64_t sequence, std::uint64_t offset,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const Ksword::Evidence::ArchivedApiMonitorClue* clue, const std::optional<std::string>& processName,
    std::string_view sourceEpoch, bool imported, std::uint64_t sourceSequence, std::uint64_t creation,
    const Rules::ApiPresetDatabase& database)
{
    const auto eventNameWide = Ksword::Evidence::ApiMonitorPacketText(packet.apiName);
    const auto moduleWide = Ksword::Evidence::ApiMonitorPacketText(packet.moduleName);
    const std::string eventName = ks::str::Utf16ToUtf8(std::wstring(eventNameWide));
    const std::string module = ks::str::Utf16ToUtf8(std::wstring(moduleWide));
    // 事件列表与精确详情使用同一原包投影；分类为空时仍保留已核验调用及强身份。
    Ksword::Evidence::ArchivedApiMonitorClue rawPacket;
    if (!clue)
    {
        rawPacket.packet = packet;
        rawPacket.sourceSequence = sourceSequence;
        rawPacket.readerCreation = creation;
    }
    auto packetDetails = Detection::ArchivedApiPacketDocument(clue ? *clue : rawPacket);
    const std::string sourceId = packet.sessionIdentity ?
        std::string(imported ? "api-monitor-import:" : "api-monitor-follow:") + std::to_string(packet.sessionIdentity) : std::string{};
    V behaviors = V::makeArray(Ksword::Evidence::JsonArray{});
    V behavior = V::makeNull();
    V diagnostics = Object({{"status", Text(database.error.empty() ? "not-classified" : "rules-unavailable")}});
    V classification = V::makeNull();
    V ruleFields = V::makeNull();
    if (clue && clue->clue)
    {
        const auto apiName = ks::str::Utf16ToUtf8(std::wstring(clue->clue->api));
        const auto returned = Ksword::Evidence::ReadApiMonitorMemoryWriteReturn(packet);
        const Rules::ArchivedApiObservation observation{sequence, clue->sourceSequence, apiName, clue->clue->family,
            returned ? std::optional{Rules::ArchivedApiMemoryWriteReturn{returned->returned, returned->statusCode}} : std::nullopt,
            Rules::ReadApiPresetEvidence(*clue)};
        const auto fields = Rules::ProjectApiPresetFields(observation.api, observation.family, returned, observation.evidence);
        ruleFields = ProjectionFields(Rules::ProjectSandboxApiEvent(fields));
        const auto report = Rules::AnalyzeVerifiedApiPresetPage(database,
            std::span<const Rules::ArchivedApiObservation>(&observation, 1), 1, Rules::ApiPresetProfile::ByCategory);
        if (report.error == Rules::ApiPresetError::None && report.matches.size() == 1)
        {
            const auto& match = report.matches.front();
            behaviors = Rules::ApiPresetBehaviorsDocument(match.behaviors);
            behavior = FirstBehavior(match.behaviors);
            diagnostics = match.diagnostics;
            classification = Text(match.ruleId);
        }
        else
        {
            diagnostics = Object({{"status", Text("evaluation-failed")}, {"error", Number(static_cast<std::uint32_t>(report.error))}});
        }
    }
    const auto nameStatus = processName ? "recorded-process-image" : "not-collected";
    return Object({{"source", Text("api")},
        {"coordinates", Object({{"stream", Text("raw")}, {"segmentOrdinal", Number(ordinal)},
            {"recordSequence", Number(sequence)}, {"recordOffset", Number(offset)},
            {"sourceSequence", sourceSequence ? Number(sourceSequence) : V::makeNull()}})},
        {"eventTime", UnifiedEventTime(packet.timestamp100ns, packet.timestamp100ns ? "filetime-100ns" : "",
            {}, sourceEpoch)},
        {"timestamp100ns", packet.timestamp100ns ? Number(packet.timestamp100ns) : V::makeNull()},
        {"timestampDomain", packet.timestamp100ns ? Text("filetime-100ns") : V::makeNull()},
        {"timestampStatus", Text(packet.timestamp100ns ? "observed" : "unknown")},
        {"sourceId", sourceId.empty() ? V::makeNull() : Text(sourceId)},
        {"sourceEpoch", sourceEpoch.empty() ? V::makeNull() : Text(sourceEpoch)},
        {"pid", packet.pid ? V::makeUInt(packet.pid) : V::makeNull()},
        {"processCreationFileTime", creation ? Number(creation) : V::makeNull()},
        {"tid", packet.tid ? V::makeUInt(packet.tid) : V::makeNull()},
        {"processName", processName ? Text(*processName) : V::makeNull()},
        {"processNameStatus", Text(nameStatus)},
        {"processImage", Ksword::Evidence::CapturedProcessImageDocument(clue ? clue->processImage : std::nullopt)},
        {"targetProcessImage", Ksword::Evidence::CapturedProcessImageDocument(clue ? clue->targetProcessImage : std::nullopt)},
        {"identityStatus", Text(creation ? "recorded-process-instance" : "record-header-only")},
        {"eventName", eventName.empty() ? V::makeNull() : Text(eventName)},
        {"eventType", Text("api")}, {"module", module.empty() ? V::makeNull() : Text(module)},
        {"eventKind", V::makeUInt(packet.eventKind)}, {"category", V::makeUInt(packet.category)},
        {"apiFamily", clue && clue->clue ? Text(clue->clue->family) : V::makeNull()},
        {"apiCategory", clue && clue->clue ? Text(Ksword::Evidence::ApiMonitorClueCategoryName(*clue->clue)) : V::makeNull()},
        {"classificationRuleId", std::move(classification)},
        {"apiMemoryLifecycleOwnerReceipt", clue ? ApiMemoryLifecycleReceiptForArchive(
            clue->mappingLifecycleReceipt, ordinal, sequence, clue->sourceSequence) : V::makeNull()},
        {"apiPacket", std::move(packetDetails)},
        {"observedFields", Object({{"apiName", eventName.empty() ? V::makeNull() : Text(eventName)},
            {"moduleName", module.empty() ? V::makeNull() : Text(module)},
            {"detailText", Ksword::Evidence::ApiMonitorPacketText(packet.detailText).empty() ? V::makeNull() :
                Text(ks::str::Utf16ToUtf8(std::wstring(Ksword::Evidence::ApiMonitorPacketText(packet.detailText))))},
            {"resultCode", V::makeInt(packet.resultCode)}})},
        {"ruleFields", std::move(ruleFields)}, {"behavior", std::move(behavior)}, {"behaviors", std::move(behaviors)},
        {"ruleDiagnostics", std::move(diagnostics)}});
}

void AppendApiEvents(const ProjectDocument& project, const SampleRecord& sample, std::uint64_t ordinal,
    const Rules::ApiPresetDatabase& database, std::vector<UnifiedEvent>& out, JsonObject& coverage)
{
    struct PacketRow {
        ks::winapi_monitor::ApiMonitorEventPacket packet{};
        std::string metadata;
        std::uint64_t sequence = 0, offset = 0;
    };
    std::vector<PacketRow> packetRows;
    ApiFollowArchiveKind kind = ApiFollowArchiveKind::Other;
    const auto probed = ProbeApiFollowArchive(project, sample.info.sampleId, kind);
    if (!probed)
    {
        coverage = Status("unavailable", probed.detail);
        return;
    }
    if (kind == ApiFollowArchiveKind::Legacy)
    {
        coverage = Status("legacy-unpublished");
        return;
    }
    std::string archiveSource = "unknown", sourceEpoch;
    std::string hash;
    std::uint64_t lastSequence = 0;
    bool finalSegment = true; // 旧导入档已整体关档；跟随档须使用原检查点的真实终段声明。
    V terminal = V::makeNull();
    if (kind == ApiFollowArchiveKind::Checkpointed)
    {
        ProjectApiCheckpoint committed;
        for (std::uint64_t current = 1; current <= ordinal;)
        {
            if (committed.finalSegment) {
                coverage = Status("not-published");
                return;
            }
            const auto previous = current > 1 ? std::optional<ProjectApiCheckpoint>{committed} : std::nullopt;
            ProjectApiCheckpoint next;
            const auto result = ReadApiCheckpoint(project, sample.info.sampleId, current,
                previous ? &*previous : nullptr, next,
                current == ordinal ? archive::SegmentBodyVisitor{[&](const auto&, const auto&, const auto& records) {
                    for (const auto& record : records)
                    {
                        const auto& raw = std::get<archive::RawRecordV1>(record.body);
                        const auto parsed = Ksword::Evidence::ParseJson(raw.metadataJson);
                        if (!parsed.ok()) return false;
                        if (IsString(parsed.value, "kind", kApiFollowEndKind)) terminal = parsed.value;
                        if (!IsString(parsed.value, "kind", kApiFollowPacketKind)) continue;
                        if (raw.inlineRawData.size() != sizeof(ks::winapi_monitor::ApiMonitorEventPacket)) return false;
                        PacketRow row;
                        std::memcpy(&row.packet, raw.inlineRawData.data(), sizeof(row.packet));
                        row.metadata.assign(raw.metadataJson);
                        row.sequence = record.recordSequence;
                        row.offset = record.recordOffset;
                        packetRows.push_back(std::move(row));
                    }
                    return true;
                }} : archive::SegmentBodyVisitor{});
            if (!result)
            {
                packetRows.clear();
                coverage = Status(result.error == ProjectError::NotFound ? "missing" :
                    result.error == ProjectError::LimitExceeded ? "limit-exceeded" : "invalid");
                return;
            }
            committed = std::move(next);
            if (current == ordinal) break; // UINT64_MAX也是合法请求，不递增回绕。
            ++current;
        }
        hash = committed.rawSha256;
        finalSegment = committed.finalSegment;
        lastSequence = committed.rawEnd.lastSequence;
        const auto& plan = committed.planDocument;
        if (plan.asObject())
        {
            GetString(plan, "archiveSource", archiveSource);
            GetUuid(plan, "sourceEpoch", sourceEpoch);
        }
        for (const auto& row : packetRows)
        {
            const auto parsed = Ksword::Evidence::ParseJson(row.metadata);
            if (!parsed.ok()) continue;
            auto clue = ReadCommittedApiPacket(archive::RawRecordV1{row.metadata, 0,
                static_cast<std::uint32_t>(sizeof(row.packet)), std::string_view(reinterpret_cast<const char*>(&row.packet), sizeof(row.packet))});
            if (clue && plan.asObject()) clue->processImage = ReadCommittedApiProcessImage(plan, *clue);
            std::uint64_t sourceSequence = 0, creation = 0;
            GetNumber(parsed.value, "sourceSequence", sourceSequence);
            GetNumber(parsed.value, "readerCreation100ns", creation);
            auto image = clue ? RecordedClueImageName(*clue) : RecordedImageName(parsed.value, row.packet.pid);
            if (!image && plan.asObject()) {
                const auto recorded = Ksword::Evidence::ReadRecordedProcessImage(plan, row.packet.pid, creation);
                if (recorded) image = recorded->name;
            }
            out.push_back({"api", ks::str::Utf16ToUtf8(std::wstring(Ksword::Evidence::ApiMonitorPacketText(row.packet.apiName))),
                row.packet.pid, ordinal, row.sequence,
                ApiUnifiedEvent(ordinal, row.sequence, row.offset, row.packet, clue ? &*clue : nullptr, image,
                    sourceEpoch, false, sourceSequence, creation, database)});
        }
    }
    else
    {
        // 关闭导入档由原图读者验证尾记，再读取同一Raw段以取得实际包时间和记录偏移。
        Detection::ArchivedGraphPage verified;
        const auto graph = Detection::ReadArchivedEvidenceGraph(project,
            {sample.info.sampleId, ordinal, 0, Detection::kArchivedGraphMaxRows, {}, ProjectEvidenceLane::Primary}, verified);
        if (!graph || verified.source != Detection::ArchivedGraphSource::ImportedApi)
        {
            coverage = Status(graph.error == ProjectError::NotFound ||
                (graph && verified.source != Detection::ArchivedGraphSource::ImportedApi) ? "not-published" :
                graph.error == ProjectError::LimitExceeded ? "limit-exceeded" : "invalid");
            return;
        }
        Ksword::Evidence::ApiMonitorClueReadback readback;
        archive::RawEvidenceScanResult scan;
        std::string actualHash;
        const ProjectRawEvidenceRead request{project.Info()->projectId, sample.info.sampleId, ordinal, std::nullopt, 0,
            [&](const auto&, const auto&, const auto& records) {
                for (const auto& record : records)
                {
                    const auto& raw = std::get<archive::RawRecordV1>(record.body);
                    const auto parsed = Ksword::Evidence::ParseJson(raw.metadataJson);
                    std::optional<Ksword::Evidence::ArchivedApiMonitorClue> clue;
                    if (!parsed.ok() || !readback.Accept(parsed.value, raw.inlineRawData, clue)) return false;
                    if (readback.ended) terminal = parsed.value;
                    if (!clue) continue;
                    PacketRow row{clue->packet, std::string(raw.metadataJson), record.recordSequence, record.recordOffset};
                    packetRows.push_back(std::move(row));
                }
                return true;
            }, {}};
        const auto result = project.ReadRawEvidenceSegment(request, scan, &actualHash);
        if (!result || !scan.checked || !scan.VerifiedBoundary(*scan.checked) || !readback.ended || actualHash != verified.sha256)
        {
            packetRows.clear();
            coverage = Status("invalid", "api-import-readback");
            return;
        }
        hash = actualHash;
        lastSequence = scan.checked->lastSequence;
        archiveSource = Ksword::Evidence::ApiMonitorArchiveSourceName(readback.source);
        for (const auto& row : packetRows)
        {
            const auto parsed = Ksword::Evidence::ParseJson(row.metadata);
            const auto clue = parsed.ok() ? Ksword::Evidence::ReadArchivedApiMonitorClue(parsed.value,
                std::string_view(reinterpret_cast<const char*>(&row.packet), sizeof(row.packet))) : std::nullopt;
            const auto image = clue && clue->processImage ? RecordedClueImageName(*clue) :
                (parsed.ok() ? RecordedImageName(parsed.value, row.packet.pid) : std::nullopt);
            const auto sourceSequence = clue ? clue->sourceSequence : 0;
            const auto creation = clue ? clue->readerCreation : 0;
            out.push_back({"api", ks::str::Utf16ToUtf8(std::wstring(Ksword::Evidence::ApiMonitorPacketText(row.packet.apiName))),
                row.packet.pid, ordinal, row.sequence, ApiUnifiedEvent(ordinal, row.sequence, row.offset,
                    row.packet, clue ? &*clue : nullptr, image, {}, true, sourceSequence, creation, database)});
        }
    }
    coverage = { {"status", Text("readback-verified")}, {"stream", Text("raw")},
        {"scope", Text("requested-segment-only")}, {"segmentOrdinal", Number(ordinal)},
        {"verifiedRecords", Number(packetRows.size())}, {"lastVerifiedSequence", Number(lastSequence)},
        {"sha256", hash.empty() ? V::makeNull() : Text(hash)}, {"source", Text(archiveSource)},
        {"sourceCoverage", Text("unknown")}, {"terminal", terminal}, {"finalSegment", V::makeBool(finalSegment)} };
}

void AppendEtwEvents(const ProjectDocument& project, const SampleRecord& sample, std::uint64_t ordinal,
    const Rules::ApiPresetDatabase& database, std::vector<UnifiedEvent>& out, JsonObject& coverage,
    std::optional<std::uint32_t> pidFilter)
{
    ProjectEtwCheckpoint checkpoint;
    ProjectEvidenceLane lane = ProjectEvidenceLane::Primary;
    auto status = project.ReadEtwCheckpoint(sample.info.sampleId, checkpoint, ordinal, ProjectEvidenceLane::MixedEtw);
    if (status)
    {
        lane = ProjectEvidenceLane::MixedEtw;
    }
    else if (status.error == ProjectError::NotFound)
    {
        ApiFollowArchiveKind api = ApiFollowArchiveKind::Other;
        const auto probed = ProbeApiFollowArchive(project, sample.info.sampleId, api);
        if (!probed || api != ApiFollowArchiveKind::Other)
        {
            coverage = Status(probed ? "not-published" : "readback-failed");
            return; // 主checkpoints属于API时，不能将它当作损坏的ETW标记。
        }
        status = project.ReadEtwCheckpoint(sample.info.sampleId, checkpoint, ordinal, ProjectEvidenceLane::Primary);
    }
    if (!status)
    {
        coverage = Status(status.error == ProjectError::NotFound ? "not-published" :
            status.error == ProjectError::LimitExceeded ? "limit-exceeded" : "readback-failed");
        return;
    }
    Detection::ArchivedGraphPage page;
    const auto read = Detection::ReadArchivedEvidenceGraph(project,
        {sample.info.sampleId, ordinal, 0, Detection::kArchivedGraphMaxRows, checkpoint.raw.sha256, lane}, page);
    if (!read || page.source != Detection::ArchivedGraphSource::CommittedEtw)
    {
        coverage = Status("readback-failed", read ? "unexpected-source" : read.detail);
        return;
    }
    // 原检查点已核对尾记录与覆盖计数；同摘要读取尾记以保留Provider失败、丢失及清退事实。
    const auto& terminal = checkpoint.terminalDocument;
    if (!terminal.asObject() || !IsString(terminal, "kind", "etw-capture-end-v1") || checkpoint.raw.sha256 != page.sha256) {
        coverage = Status("readback-failed"); return;
    }
    const auto& hash = checkpoint.raw.sha256;
    const auto firstOutput = out.size();
    const auto observationCount = page.observationCount;
    const auto lastSequence = page.end.lastSequence;
    std::uint64_t returnedRecords = 0;
    do {
    for (std::size_t i = 0; i < page.records.size(); ++i)
    {
        const auto& record = page.records[i];
        if (!record.etwEvent) continue;
        ++returnedRecords;
        const auto& event = *record.etwEvent;
        const bool mitigationReport = Rules::IsProcessMitigationReport(record.etwProtectionReport);
        const auto* affected = mitigationReport ? record.etwProtectionReport.find("affected") : nullptr;
        bool strongThread = false;
        if (affected && affected->find("strongThread")) affected->find("strongThread")->tryGetBool(strongThread);
        const auto* affectedTid = strongThread ? affected->find("reportedTid") : nullptr;
        const auto* affectedPid = affected ? affected->find("pid") : nullptr;
        std::uint64_t affectedPidNumber = 0;
        const bool hasAffectedPid = affectedPid && affectedPid->tryGetU64(affectedPidNumber) && affectedPidNumber <= UINT32_MAX;
        const auto displayedPid = mitigationReport ? (hasAffectedPid ? static_cast<std::uint32_t>(affectedPidNumber) : 0U) : event.processId;
        // 整段校验与覆盖计数保持完整；只跳过不会进入该PID结果页的展示投影。
        if (pidFilter && displayedPid != *pidFilter) continue;
        auto projection = mitigationReport ? Rules::ProjectProcessMitigationRuleEvent(record.etwProtectionReport) : record.processStartRuleMaterial
            ? Rules::ProjectSandboxCorrelatedProcessStartEvent(event, *record.processStartRuleMaterial)
            : Rules::ProjectSandboxEtwEvent(event);
        const auto analysis = Rules::AnalyzeSandboxOriginalEvent(database, projection.View());
        const auto provider = ks::str::Utf16ToUtf8(event.providerText);
        const auto headerName = event.filterFields.find("header_process_name"); // 只属于报头来源的冻结名称。
        const auto headerCreation = event.filterFields.find("header_process_creation"); // 原授权窗口强代次。
        const auto targetPid = event.filterFields.find("target_pid"); // payload可明确描述其它进程。
        const bool sameTarget = targetPid == event.filterFields.end() ||
            targetPid->second == std::to_wstring(event.processId); // 不能把目标名称放到来源PID旁。
        const bool hasHeaderName = !mitigationReport && headerName != event.filterFields.end() && !headerName->second.empty();
        const bool hasPayloadName = (mitigationReport || sameTarget) && projection.processName.quality == Rules::Quality::Known;
        const auto processName = hasHeaderName && !mitigationReport ? Text(ks::str::Utf16ToUtf8(headerName->second)) :
            hasPayloadName ? V::makeString(projection.processName.value) : V::makeNull();
        const auto eventName = provider.empty() ? std::string("ETW") : provider + "#" + std::to_string(event.eventId);
        const auto& evidence = page.graph.observations[i].evidence;
        JsonObject row{{"source", Text("etw")}, {"sourceId", evidence ? Text(evidence->sourceId) : V::makeNull()},
            {"sourceEpoch", evidence ? Text(evidence->sourceEpoch) : V::makeNull()},
            {"coordinates", Object({{"stream", Text(lane == ProjectEvidenceLane::MixedEtw ? "raw-etw" : "raw")},
                {"segmentOrdinal", Number(record.segmentOrdinal)}, {"recordSequence", Number(record.recordSequence)},
                {"recordOffset", Number(record.recordOffset)}, {"blockOrdinal", Number(record.blockOrdinal)}})},
            {"eventTime", UnifiedEventTime(event.timestamp, event.timestamp ? "filetime-100ns" : "",
                {}, evidence ? std::string_view(evidence->sourceEpoch) : std::string_view{})},
            {"timestamp100ns", event.timestamp ? Number(event.timestamp) : V::makeNull()},
            {"timestampDomain", event.timestamp ? Text("filetime-100ns") : V::makeNull()},
            {"timestampStatus", Text(event.timestamp ? "observed" : "unknown")},
            {"pid", displayedPid ? V::makeUInt(displayedPid) : V::makeNull()},
            {"tid", mitigationReport ? (affectedTid ? *affectedTid : V::makeNull()) : event.threadId ? V::makeUInt(event.threadId) : V::makeNull()},
            {"threadCreationFileTime", strongThread ? *affected->find("threadCreationFileTime") : V::makeNull()},
            {"processName", processName}, {"processNameStatus", Text(hasHeaderName ? "recorded-header-process-image" :
                hasPayloadName ? "recorded-field" : "not-collected")},
            {"processCreationFileTime", mitigationReport && affected ? *affected->find("creationFileTime") : headerCreation != event.filterFields.end() ?
                Text(ks::str::Utf16ToUtf8(headerCreation->second)) : V::makeNull()},
            {"identityStatus", mitigationReport && affected ? *affected->find("identityStatus") :
                Text(headerCreation != event.filterFields.end() ? "recorded-process-instance" : "record-header-only")},
            {"eventName", Text(eventName)},
            {"eventType", Text("etw")}, {"provider", event.providerText.empty() ? V::makeNull() : Text(provider)},
            {"eventId", V::makeUInt(event.eventId)}, {"version", V::makeUInt(event.version)},
            {"opcode", V::makeUInt(event.opcode)}, {"summary", event.summary.empty() ? V::makeNull() : Text(ks::str::Utf16ToUtf8(event.summary))},
            {"observedFields", ProjectionFields(projection)},
            {"processStartIdentity", record.etwProcessStartIdentity ? Object({
                {"processId", V::makeUInt(record.etwProcessStartIdentity->processId)},
                {"creationFileTime100ns", Number(record.etwProcessStartIdentity->creationFileTime100ns)},
                {"eventFileTime100ns", Number(record.etwProcessStartIdentity->eventFileTime100ns)},
                {"sourceEpoch", Text(record.etwProcessStartIdentity->sourceEpoch)}}) : V::makeNull()},
            {"processStartCorrelation", record.processStartRuleMaterial
                ? record.processStartRuleMaterial->evidence : V::makeNull()},
            {"etwDecode", record.etwDecodeStatus},
            {"kernelEventFacts", record.etwKernelFacts
                ? ks::r3::monitor::EtwKernelEventFactsDocument(*record.etwKernelFacts) : V::makeNull()},
            {"protectionReport", record.etwProtectionReport},
            {"behavior", FirstBehavior(analysis.behaviors)},
            {"behaviors", Rules::ApiPresetBehaviorsDocument(analysis.behaviors)},
            {"ruleDiagnostics", analysis.diagnostics}};
        if (!record.etwReportedParent.isNull()) row.emplace_back("reportedParent", record.etwReportedParent);
        out.push_back({"etw", eventName, displayedPid, ordinal, record.recordSequence, Object(std::move(row))});
    }
        if (!page.nextAfterSequence) break;
        Detection::ArchivedGraphPage next;
        const auto nextStatus = Detection::ReadArchivedEvidenceGraph(project,
            {sample.info.sampleId, ordinal, *page.nextAfterSequence, Detection::kArchivedGraphMaxRows, hash, lane}, next);
        if (!nextStatus || next.source != Detection::ArchivedGraphSource::CommittedEtw || next.records.empty()) {
            out.resize(firstOutput); // 该来源只发布同一摘要的完整窗口，已核验API保留。
            coverage = Status("readback-failed", "etw-page-readback");
            return;
        }
        page = std::move(next);
    } while (true);
    // 终段结束的是本次来源代次；同sample续采可能已经发布紧邻的下一来源代次。
    // 只看下一编号，不枚举或跳过缺段；检查点失败不否认当前已核验事件。
    V nextCheckpoint = V::makeNull(); // 非终段沿原游标建议续查，终段才需发现后续已发布会话。
    if (checkpoint.finalSegment && ordinal < UINT64_MAX)
    {
        ProjectEtwCheckpoint next; // 紧邻段的独立检查点，不借当前终段推断下次来源完整性。
        const auto continuation = project.ReadEtwCheckpoint(sample.info.sampleId, next, ordinal + 1, lane);
        nextCheckpoint = Object({{"ordinal", Number(ordinal + 1)},
            {"status", Text(continuation ? "readback-verified" :
                continuation.error == ProjectError::NotFound ? "not-published" : "readback-failed")},
            {"detail", continuation ? V::makeNull() : Text(continuation.detail)}});
    }
    coverage = {{"status", Text("readback-verified")}, {"stream", Text(lane == ProjectEvidenceLane::MixedEtw ? "raw-etw" : "raw")},
        {"scope", Text("requested-segment-only")}, {"segmentOrdinal", Number(ordinal)},
        {"verifiedRecords", Number(observationCount)}, {"returnedRecords", Number(returnedRecords)},
        {"lastVerifiedSequence", Number(lastSequence)}, {"sha256", Text(hash)}, {"terminal", terminal},
        {"sourceCoverage", Text("unknown")}, {"finalSegment", V::makeBool(checkpoint.finalSegment)},
        {"nextCheckpoint", std::move(nextCheckpoint)},
        {"windowLimited", V::makeBool(false)}};
}

void AppendNetworkEvents(const ProjectDocument& project, const SampleRecord& sample, std::uint64_t ordinal,
    const Rules::ApiPresetDatabase& database, std::vector<UnifiedEvent>& out, JsonObject& coverage)
{
    ProjectNetworkCheckpoint checkpoint;
    std::vector<archive::NetworkArchivedFlow> records;
    const auto status = ReadNetworkEvidence(project, sample.info.sampleId, ordinal, checkpoint,
        [&](const auto&, const auto& flows, auto) { records.insert(records.end(), flows.begin(), flows.end()); });
    if (!status)
    {
        coverage = Status(status.error == ProjectError::NotFound ? "not-published" :
            status.error == ProjectError::LimitExceeded ? "limit-exceeded" : "readback-failed");
        return;
    }
    for (const auto& flow : records)
    {
        const auto& observation = flow.observation;
        const auto image = ReadNetworkProcessImage(checkpoint, observation);
        const auto projection = Rules::ProjectSandboxNetworkEvent(observation, flow.capture);
        const auto analysis = Rules::AnalyzeSandboxOriginalEvent(database, projection.View());
        const auto protocol = observation.transport == archive::NetworkTransport::Tcp ? "tcp" : "udp";
        const char* timeDomain = checkpoint.source.clockDomain == archive::NetworkTimeDomain::FileTime ? "filetime-100ns" : "qpc";
        const bool timeKnown = observation.sourceTimestamp != 0;
        auto row = Object({{"source", Text("network")}, {"sourceId", Text(checkpoint.source.sourceId)},
            {"sourceEpoch", Text(NetworkUuidText(checkpoint.source.sourceEpoch))},
            {"coordinates", Object({{"stream", Text("raw-network")}, {"segmentOrdinal", Number(ordinal)},
                {"recordSequence", Number(flow.recordSequence)}, {"recordOffset", Number(flow.recordOffset)},
                {"producerSequence", observation.producerSequence ? Number(*observation.producerSequence) : V::makeNull()}})},
            {"eventTime", UnifiedEventTime(observation.sourceTimestamp, timeKnown ? timeDomain : "",
                checkpoint.source.clockId, NetworkUuidText(checkpoint.source.sourceEpoch))},
            {"timestamp", timeKnown ? Number(observation.sourceTimestamp) : V::makeNull()},
            {"timestampDomain", timeKnown ? Text(timeDomain) : V::makeNull()},
            {"timestampStatus", Text(timeKnown ? "observed" : "unknown")},
            {"clockId", checkpoint.source.clockId.empty() ? V::makeNull() : Text(checkpoint.source.clockId)},
            {"frequencyHz", checkpoint.source.frequencyHz ? Number(*checkpoint.source.frequencyHz) : V::makeNull()},
            {"pid", observation.processId ? V::makeUInt(observation.processId) : V::makeNull()},
            {"processCreationFileTime", observation.processCreatedUtc100ns ? Number(observation.processCreatedUtc100ns) : V::makeNull()},
            {"tid", V::makeNull()}, {"processName", image ? Text(image->name) : V::makeNull()},
            {"processNameStatus", Text(image ? "recorded-target-window" : "not-collected")},
            {"processImage", Ksword::Evidence::CapturedProcessImageDocument(image)},
            {"identityStatus", Text(observation.processAttribution == archive::NetworkFlowMetadata::ProcessAttribution::VerifiedInstance
                ? "verified-instance" : observation.processAttribution == archive::NetworkFlowMetadata::ProcessAttribution::EndpointTableHint
                    ? "endpoint-table-hint" : "native-pid-hint")},
            {"eventName", Text(std::string("network-") + protocol)}, {"eventType", Text("network-flow")},
            {"protocol", Text(protocol)}, {"direction", Text(observation.direction == archive::NetworkDirection::Outbound ? "outbound" : "inbound")},
            {"capturedLength", Number(flow.capture.capturedLength)}, {"observedFields", ProjectionFields(projection)},
            {"behavior", FirstBehavior(analysis.behaviors)}, {"behaviors", Rules::ApiPresetBehaviorsDocument(analysis.behaviors)},
            {"ruleDiagnostics", analysis.diagnostics}});
        out.push_back({"network", std::string("network-") + protocol, observation.processId, ordinal,
            flow.recordSequence, std::move(row)});
    }
    JsonObject loss{{"queueDropped", Number(checkpoint.loss.queueDropped)}, {"sourceLost", Number(checkpoint.loss.sourceLost)},
        {"sourceLossUnquantified", V::makeBool(checkpoint.loss.sourceLossUnquantified)},
        {"queueCounterSaturated", V::makeBool(checkpoint.loss.queueCounterSaturated)},
        {"sourceCounterSaturated", V::makeBool(checkpoint.loss.sourceCounterSaturated)}};
    coverage = {{"status", Text("readback-verified")}, {"stream", Text("raw-network")},
        {"scope", Text("requested-segment-only")}, {"segmentOrdinal", Number(ordinal)},
        {"verifiedRecords", Number(records.size())}, {"lastVerifiedSequence", Number(checkpoint.lastSequence)},
        {"sha256", Text(checkpoint.sha256)}, {"loss", Object(std::move(loss))},
        {"stopReason", Text(checkpoint.stopReason)}, {"sourceCoverage", Text("unknown")}};
}

// 只沿该lane的连续段前进。段号仅为读取坐标，合并后再用原事件时间形成同钟窗口。
bool CaptureContinues(const V& coverage)
{
    if (!IsString(coverage, "status", "readback-verified")) return false;
    if (const auto* next = coverage.find("nextCheckpoint"); next &&
        (IsString(*next, "status", "readback-verified") || IsString(*next, "status", "readback-failed"))) return true;
    if (const auto* final = coverage.find("finalSegment")) {
        bool ended = false;
        return final->tryGetBool(ended) && !ended;
    }
    return IsString(coverage, "stopReason", "segment-rotated");
}

// 每lane最多两个完整段；失败只留下已核验前缀和该失败段位置，不消费或跳过失败段。
template <typename AppendEvents>
void AppendTimeWindow(const ProjectDocument& project, const SampleRecord& sample, std::uint64_t first,
    const Rules::ApiPresetDatabase& database, AppendEvents append, std::vector<UnifiedEvent>& rows,
    JsonObject& coverage, std::uint64_t& nextOrdinal)
{
    constexpr std::uint64_t segmentBudget = 2;
    JsonArray segments;
    nextOrdinal = first;
    std::uint64_t verified = 0;
    bool failed = false, budgetReached = false;
    for (std::uint64_t count = 0; count < segmentBudget && nextOrdinal; ++count) {
        const auto current = nextOrdinal;
        const auto before = rows.size();
        JsonObject fields;
        append(project, sample, current, database, rows, fields);
        const auto receipt = Object(std::move(fields));
        segments.push_back(Object({{"requestedOrdinal", Number(current)}, {"receipt", receipt}}));
        if (!IsString(receipt, "status", "readback-verified")) {
            rows.resize(before);
            failed = !IsString(receipt, "status", "not-published") && !IsString(receipt, "status", "legacy-unpublished");
            break;
        }
        ++verified;
        if (!CaptureContinues(receipt)) {
            nextOrdinal = 0;
            break;
        }
        if (current == UINT64_MAX) { failed = true; break; }
        nextOrdinal = current + 1;
        budgetReached = count + 1 == segmentBudget;
    }
    coverage = {{"status", Text(failed ? (verified ? "partial" : "readback-failed") :
            verified ? "readback-verified" : "not-published")},
        {"scope", Text("contiguous-source-prefix")}, {"firstOrdinal", Number(first)},
        {"verifiedSegments", Number(verified)}, {"segmentBudget", Number(segmentBudget)},
        {"segmentBudgetReached", V::makeBool(budgetReached)}, {"nextOrdinal", Number(nextOrdinal)},
        {"segments", V::makeArray(std::move(segments))}};
}

// 窗口内偏移只有在段内容、边界状态、筛选和规则库未变时才能重用。
std::string TimeWindowDigest(std::string_view bytes)
{
    unsigned char digest[32]{};
    if (bytes.size() > UINT32_MAX || BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0,
            reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data())), static_cast<ULONG>(bytes.size()),
            digest, sizeof(digest)) < 0) return {};
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    for (const auto byte : digest) { result.push_back(hex[byte >> 4]); result.push_back(hex[byte & 15]); }
    return result;
}

V UnifiedEvents(const ProjectDocument& project, const SampleRecord& sample, std::uint64_t ordinal,
    std::uint64_t after, std::uint64_t limit, std::string_view sourceFilter,
    std::optional<std::uint32_t> pidFilter, std::string_view nameFilter, std::size_t resultBudget,
    const ArchivedCaptureTimeQuery& timeQuery, const ArchivedCaptureOrdinals& sourceOrdinals)
{
    const auto database = Rules::LoadApiPresetDatabase(); // 一次冻结规则库；规则不可用不影响原包读回。
    const auto apiOrdinal = sourceOrdinals.api.value_or(ordinal); // 旧调用按同号起步，续页独立推进。
    const auto etwOrdinal = sourceOrdinals.etw.value_or(ordinal); // 不按API终段推断ETW结束。
    const auto networkOrdinal = sourceOrdinals.network.value_or(ordinal); // 不将主流段号套用网络游标。
    const bool sampleTime = timeQuery.order == "sample-time";
    std::uint64_t windowNextApi = apiOrdinal, windowNextEtw = etwOrdinal, windowNextNetwork = networkOrdinal;
    std::vector<UnifiedEvent> all;
    JsonObject apiCoverage, etwCoverage, networkCoverage;
    if (sourceFilter == "all" || sourceFilter == "api")
    {
        if (apiOrdinal && sampleTime) AppendTimeWindow(project, sample, apiOrdinal, database,
            AppendApiEvents, all, apiCoverage, windowNextApi);
        else if (apiOrdinal) AppendApiEvents(project, sample, apiOrdinal, database, all, apiCoverage);
        else apiCoverage = Status("window-exhausted");
    }
    else apiCoverage = Status("filtered-out");
    if (sourceFilter == "all" || sourceFilter == "etw")
    {
        const auto appendEtw = [pidFilter](const ProjectDocument& document, const SampleRecord& record,
            std::uint64_t segment, const Rules::ApiPresetDatabase& rules,
            std::vector<UnifiedEvent>& rows, JsonObject& coverage) {
            AppendEtwEvents(document, record, segment, rules, rows, coverage, pidFilter);
        };
        if (etwOrdinal && sampleTime) AppendTimeWindow(project, sample, etwOrdinal, database,
            appendEtw, all, etwCoverage, windowNextEtw);
        else if (etwOrdinal) appendEtw(project, sample, etwOrdinal, database, all, etwCoverage);
        else etwCoverage = Status("window-exhausted");
    }
    else etwCoverage = Status("filtered-out");
    if (sourceFilter == "all" || sourceFilter == "network")
    {
        if (networkOrdinal && sampleTime) AppendTimeWindow(project, sample, networkOrdinal, database,
            AppendNetworkEvents, all, networkCoverage, windowNextNetwork);
        else if (networkOrdinal) AppendNetworkEvents(project, sample, networkOrdinal, database, all, networkCoverage);
        else networkCoverage = Status("window-exhausted");
    }
    else networkCoverage = Status("filtered-out");

    const auto rank = [](std::string_view source) { return source == "api" ? 0 : source == "etw" ? 1 : 2; };
    for (auto& row : all) IndexEventTime(row);
    std::stable_sort(all.begin(), all.end(), [&](const auto& left, const auto& right) {
        if (timeQuery.order == "time" || sampleTime)
        {
            if (bool(left.timestamp) != bool(right.timestamp)) return bool(left.timestamp);
            if (left.timestamp && right.timestamp)
            {
                if (left.timeDomain != right.timeDomain) return left.timeDomain < right.timeDomain;
                if (left.timeDomain == "qpc")
                {
                    if (left.clockId != right.clockId) return left.clockId < right.clockId;
                    if (left.sourceEpoch != right.sourceEpoch) return left.sourceEpoch < right.sourceEpoch;
                }
                if (left.timestamp != right.timestamp) return left.timestamp < right.timestamp;
            }
        }
        if (rank(left.source) != rank(right.source)) return rank(left.source) < rank(right.source);
        if (left.ordinal != right.ordinal) return left.ordinal < right.ordinal;
        return left.sequence < right.sequence;
    });
    const auto folded = LowerAscii(std::string(nameFilter));
    std::vector<const UnifiedEvent*> filtered;
    filtered.reserve(all.size());
    for (const auto& row : all)
    {
        if (pidFilter && row.pid != *pidFilter) continue;
        if (timeQuery.domain != "all" && (row.timeDomain != timeQuery.domain || !row.timestamp)) continue;
        if (!timeQuery.clockId.empty() && row.clockId != timeQuery.clockId) continue;
        if (!timeQuery.sourceEpoch.empty() && row.sourceEpoch != timeQuery.sourceEpoch)
        {
            continue; // 显式范围绑定原来源代次，不把同名时钟的新会话混入旧窗口。
        }
        if (timeQuery.from && (!row.timestamp || row.timestamp < *timeQuery.from)) continue;
        if (timeQuery.to && (!row.timestamp || row.timestamp > *timeQuery.to)) continue;
        if (!folded.empty())
        {
            std::string processName;
            if (const auto* value = row.value.find("processName")) value->tryGetString(processName);
            bool matches = LowerAscii(row.name).find(folded) != std::string::npos ||
                LowerAscii(processName).find(folded) != std::string::npos;
            if (!matches)
            {
                // 检索已采文字，不把结果码、坐标或规则JSON键名混作事件名称。
                for (const char* key : {"module", "summary"})
                {
                    std::string value;
                    if (GetString(row.value, key, value) && LowerAscii(value).find(folded) != std::string::npos)
                        matches = true;
                }
                if (const auto* packet = row.value.find("apiPacket"))
                {
                    std::string details;
                    if (GetString(*packet, "detailText", details) && LowerAscii(details).find(folded) != std::string::npos)
                        matches = true;
                }
            }
            if (!matches) continue;
        }
        filtered.push_back(&row);
    }
    const auto start = std::min<std::uint64_t>(after, filtered.size());
    const auto requestedEnd = start + std::min<std::uint64_t>(limit, filtered.size() - start);
    const auto verifiedPrefix = [](const JsonObject& fields) {
        const auto value = Object(fields);
        std::uint64_t segments = 0;
        return IsString(value, "status", "readback-verified") ||
            (GetNumber(value, "verifiedSegments", segments) && segments != 0);
    };
    const bool apiVerified = verifiedPrefix(apiCoverage);
    const bool etwVerified = verifiedPrefix(etwCoverage);
    const bool networkVerified = verifiedPrefix(networkCoverage);
    const bool anyVerified = apiVerified || etwVerified || networkVerified;
    const auto hasProblem = [](const JsonObject& coverage) {
        const auto value = V::makeObject(coverage);
        std::string status;
        if (!GetString(value, "status", status)) return false;
        if (const auto* next = value.find("nextCheckpoint"); next && IsString(*next, "status", "readback-failed"))
            return true; // 当前行仍可查看；该来源不越过坏续采段，其它来源可独立推进。
        return status != "readback-verified" && status != "filtered-out" &&
            status != "not-published" && status != "legacy-unpublished" && status != "window-exhausted";
    };
    const bool anyFailure = hasProblem(apiCoverage) || hasProblem(etwCoverage) || hasProblem(networkCoverage);
    // 下一段只是续查请求，不预先授予未读取段的核验或完整性结论。
    // API/ETW使用真实终段声明；网络的segment-rotated明确表示来源仍有后续。
    const auto needsNextSegment = [](const JsonObject& coverage)
    {
        const auto value = V::makeObject(coverage); // 各来源保持独立，不按其它来源的终段推断结束。
        if (!IsString(value, "status", "readback-verified"))
        {
            return false;
        }
        if (const auto* next = value.find("nextCheckpoint"); next &&
            (IsString(*next, "status", "readback-verified") || IsString(*next, "status", "readback-failed")))
            return true; // 坏续采只定位到该坏段，不越过；已消费的当前段不重复发布。
        if (const auto* final = value.find("finalSegment"))
        {
            bool ended = false; // 仅已知false的终段声明允许推进段号。
            return final->tryGetBool(ended) && !ended;
        }
        return IsString(value, "stopReason", "segment-rotated");
    };
    // 页内行全部消费后，只推进可续查来源；终段冻结为零，失败或未发布来源保留原边界。
    const auto nextOrdinal = [&](const JsonObject& coverage, std::uint64_t current)
    {
        if (!current) return current;
        const auto value = V::makeObject(coverage); // 仅已核验段可以改变该来源的位置。
        if (!IsString(value, "status", "readback-verified")) return current;
        if (needsNextSegment(coverage)) return current < UINT64_MAX ? current + 1 : current;
        return std::uint64_t{0}; // 到已发布前沿，不再重复读取该来源已消费终段。
    };
    const auto nextApiOrdinal = sampleTime ? windowNextApi : nextOrdinal(apiCoverage, apiOrdinal);
    const auto nextEtwOrdinal = sampleTime ? windowNextEtw : nextOrdinal(etwCoverage, etwOrdinal);
    const auto nextNetworkOrdinal = sampleTime ? windowNextNetwork : nextOrdinal(networkCoverage, networkOrdinal);
    const bool nextSegment = (nextApiOrdinal > apiOrdinal) || (nextEtwOrdinal > etwOrdinal) ||
        (nextNetworkOrdinal > networkOrdinal); // 只有真实推进才生成跨窗口请求，不自旋重试失败来源。
    const auto sourceCoverage = Object({{"api", Object(std::move(apiCoverage))}, {"etw", Object(std::move(etwCoverage))},
        {"network", Object(std::move(networkCoverage))}});
    const auto rules = Object({{"presetSet", database.presetSet.empty() ? V::makeNull() : Text(database.presetSet)},
        {"sourceSha256", database.sourceSha256.empty() ? V::makeNull() : Text(database.sourceSha256)},
        {"configError", database.error.empty() ? V::makeNull() : Text(database.error)}});
    const auto filters = Object({{"source", Text(sourceFilter)}, {"pid", pidFilter ? V::makeUInt(*pidFilter) : V::makeNull()},
        {"nameContains", nameFilter.empty() ? V::makeNull() : Text(std::string(nameFilter))},
        {"timeDomain", Text(timeQuery.domain)}, {"clockId", timeQuery.clockId.empty() ? V::makeNull() : Text(timeQuery.clockId)},
        {"sourceEpoch", timeQuery.sourceEpoch.empty() ? V::makeNull() : Text(timeQuery.sourceEpoch)},
        {"timeFrom", timeQuery.from ? Number(*timeQuery.from) : V::makeNull()},
        {"timeTo", timeQuery.to ? Number(*timeQuery.to) : V::makeNull()}});
    const auto windowDigest = sampleTime ? TimeWindowDigest(Ksword::Evidence::WriteJson(Object({
        {"projectId", Text(project.Info()->projectId)}, {"sampleId", Text(sample.info.sampleId)},
        {"coverage", sourceCoverage}, {"rules", rules}, {"filters", filters}}))) : std::string{};
    if (sampleTime && (windowDigest.empty() || (!timeQuery.window.empty() && timeQuery.window != windowDigest))) {
        return Object({{"status", Text(windowDigest.empty() ? "unavailable" : "stale-window")},
            {"scope", Text("bounded-same-clock-merge")}, {"coverage", sourceCoverage},
            {"detail", Text("Restart the same source positions with captureAfter=0 and no captureWindow")},
            {"page", Object({{"returned", Number(0)}, {"nextCursor", V::makeNull()}, {"sampleComplete", V::makeNull()}})},
            {"rows", V::makeArray(JsonArray{})}});
    }
    std::optional<std::uint64_t> windowFrom, windowTo;
    for (const auto* row : filtered) {
        if (!windowFrom || row->timestamp < *windowFrom) windowFrom = row->timestamp;
        if (!windowTo || row->timestamp > *windowTo) windowTo = row->timestamp;
    }
    const auto build = [&](const JsonArray& rows, std::uint64_t end, bool responseLimited, V blockedRecord) {
        const bool remainingRows = end < filtered.size(); // 页内未读完时绝不推进段号。
        const bool advanceSegment = !remainingRows && nextSegment;
        const auto nextCursor = remainingRows || advanceSegment
            ? Object({{"captureOrdinal", Number(advanceSegment && ordinal < UINT64_MAX ? ordinal + 1 : ordinal)},
                {"captureApiOrdinal", Number(advanceSegment ? nextApiOrdinal : apiOrdinal)},
                {"captureEtwOrdinal", Number(advanceSegment ? nextEtwOrdinal : etwOrdinal)},
                {"captureNetworkOrdinal", Number(advanceSegment ? nextNetworkOrdinal : networkOrdinal)},
                {"captureAfter", Number(advanceSegment ? 0 : end)}, {"captureSource", Text(sourceFilter)},
                {"capturePid", pidFilter ? V::makeUInt(*pidFilter) : V::makeNull()},
                {"captureName", nameFilter.empty() ? V::makeNull() : Text(std::string(nameFilter))},
                {"captureOrder", Text(timeQuery.order)}, {"captureTimeDomain", Text(timeQuery.domain)},
                {"captureClockId", timeQuery.clockId.empty() ? V::makeNull() : Text(timeQuery.clockId)},
                {"captureSourceEpoch", timeQuery.sourceEpoch.empty() ? V::makeNull() : Text(timeQuery.sourceEpoch)},
                {"captureTimeFrom", timeQuery.from ? Number(*timeQuery.from) : V::makeNull()},
                {"captureTimeTo", timeQuery.to ? Number(*timeQuery.to) : V::makeNull()},
                {"captureWindow", sampleTime && !advanceSegment ? Text(windowDigest) : V::makeNull()}})
            : V::makeNull(); // 保留筛选身份；调用方只转发非null可选参数。
        return Object({{"status", Text(!blockedRecord.isNull() ? "limit-exceeded" :
            anyFailure ? (anyVerified ? "partial" : "readback-failed") : anyVerified ? (sampleTime ? "partial" : "readback-verified") : "not-published")},
        {"ordering", Text(sampleTime ? "same-clock-ascending; bounded-contiguous-source-prefixes" : timeQuery.order == "time" ? "time-domain-groups; requested-segments-only" :
            "source-coordinate; not-global-chronological")},
        {"timeOrdering", Object({{"enabled", V::makeBool(timeQuery.order == "time" || sampleTime)}, {"direction", Text("ascending")},
            {"qpcGrouping", Text("clock-id-and-source-epoch")}, {"unknownTime", Text("after-timed-groups")},
            {"tieBreak", Text("source-coordinate")}, {"globalChronological", V::makeBool(false)}})},
        {"scope", Text(sampleTime ? "bounded-same-clock-merge" : "independent-source-segments; not-full-sample")},
        {"timeWindow", sampleTime ? Object({{"digest", Text(windowDigest)},
            {"domain", Text(timeQuery.domain)}, {"from", windowFrom ? Number(*windowFrom) : V::makeNull()},
            {"to", windowTo ? Number(*windowTo) : V::makeNull()}, {"segmentsPerSource", Number(2)},
            {"coverage", Text("verified-prefixes-only")}, {"laterWindowsMayContainEarlierEvents", V::makeBool(true)}}) : V::makeNull()},
        {"requestedOrdinal", Number(ordinal)},
        {"requestedOrdinals", Object({{"api", Number(apiOrdinal)}, {"etw", Number(etwOrdinal)},
            {"network", Number(networkOrdinal)}})}, {"sourceCoverage", Text("unknown")},
        {"coverage", sourceCoverage}, {"rules", rules}, {"filters", filters},
        {"page", Object({{"after", Number(after)}, {"limit", Number(limit)}, {"returned", Number(rows.size())},
            {"totalMatchingInRequestedSegments", Number(filtered.size())},
            {"totalMatchingInWindow", sampleTime ? Number(filtered.size()) : V::makeNull()},
            {"hasMore", V::makeBool(end < filtered.size())},
            {"responseLimited", V::makeBool(responseLimited)}, {"blockedRecord", std::move(blockedRecord)},
            {"nextAfter", end < filtered.size() ? Number(end) : V::makeNull()},
            {"nextCursor", nextCursor},
            {"continuationState", Text(remainingRows ? (sampleTime ? "same-time-window" : "same-segment") :
                advanceSegment ? (sampleTime ? "next-time-window-unverified" : "next-segment-unverified") : anyFailure ? "readback-blocked" : "at-published-frontier")},
            {"sampleComplete", V::makeNull()}})}, // 浏览到当前前缀末端不证明整次采样完成。
        {"rows", V::makeArray(rows)}});
    };
    // 预算包括固定回执及最坏页码/单记录超限坐标。只裁页长，不裁记录或跳过游标。
    const auto envelopeBytes = Ksword::Evidence::WriteJson(build({}, start, false, V::makeNull())).size() + 1024;
    std::size_t used = envelopeBytes;
    auto end = start;
    JsonArray rows;
    for (; end < requestedEnd; ++end)
    {
        const auto& row = filtered[static_cast<std::size_t>(end)]->value;
        const auto bytes = Ksword::Evidence::WriteJson(row).size() + 1;
        if (used > resultBudget || bytes > resultBudget - used) break;
        used += bytes;
        rows.push_back(row);
    }
    const bool responseLimited = end < requestedEnd;
    auto blocked = V::makeNull();
    if (responseLimited && rows.empty())
    {
        const auto& row = *filtered[static_cast<std::size_t>(end)];
        blocked = Object({{"source", Text(row.source)}, {"coordinates", *row.value.find("coordinates")},
            {"reason", Text("record-exceeds-response-budget")}});
    }
    return build(rows, end, responseLimited, std::move(blocked));
}
} // namespace

// 同一sample历史查询附带独立网络窗口；主流原状态和字段保持兼容。
JsonValue ReadArchivedCapture(const Ksword::BehaviorAnalysis::ProjectDocument& project,
    const Ksword::BehaviorAnalysis::SampleRecord& sample, std::uint64_t ordinal,
    std::uint64_t eventsAfter, std::uint64_t eventsLimit, std::string_view sourceFilter,
    std::optional<std::uint32_t> pidFilter, std::string_view nameFilter, std::size_t resultBudget,
    const ArchivedCaptureTimeQuery& timeQuery, const ArchivedCaptureOrdinals& sourceOrdinals)
{
    const auto primary = ReadArchivedPrimaryCapture(project, sample, ordinal); // 原API/ETW完整回执。
    JsonObject fields = primary.asObject() ? *primary.asObject() : JsonObject{}; // 网络只作为独立附属字段。
    auto network = ReadArchivedNetworkCapture(project, sample.info.sampleId); // 复用同一个核验与窗口实现。
    if (!network.isNull())
    {
        fields.emplace_back("network", std::move(network));
    }
    const auto existingBytes = Ksword::Evidence::WriteJson(Object(fields)).size() + std::string_view(",\"events\":").size();
    fields.emplace_back("events", UnifiedEvents(project, sample, ordinal, eventsAfter, eventsLimit,
        sourceFilter, pidFilter, nameFilter, existingBytes < resultBudget ? resultBudget - existingBytes : 0,
        timeQuery, sourceOrdinals));
    return Object(std::move(fields));
}

} // namespace ks::cli::behavior_analysis
