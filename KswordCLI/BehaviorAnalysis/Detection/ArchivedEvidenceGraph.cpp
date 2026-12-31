#include "ArchivedEvidenceGraph.h"
#include "ProcessMitigationEvent.h"
#include "ProtectionEventProjection.h"
#include "InjectionTelemetry.h"

#include "../Project/ProjectApiCheckpoint.h"
#include "../Project/ProjectEtwCheckpoint.h"
#include "../Project/ProjectStorage.h"
#include "../../../shared/evidence/ApiMonitorClue.h"
#include "../../../shared/evidence/ApiMemoryReadDocument.h"
#include "../../../shared/evidence/ApiContextReadDocument.h"
#include "../../../shared/evidence/ApiThreadSuspendDocument.h"
#include "../../../shared/evidence/ApiMemoryLifecycleDocument.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"
#include "../../../shared/evidence/ArchivedEtwObservation.h"
#include "../../../shared/evidence/BehaviorAnalysisEtwProvider.h"
#include "../../../shared/usermode/backend/monitor/EtwRecordReplay.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"

#include <utility>

namespace Ksword::BehaviorAnalysis::Detection {

Evidence::JsonValue ArchivedApiPacketDocument(const Evidence::ArchivedApiMonitorClue& row)
{
    using V = Evidence::JsonValue;
    namespace monitor = ks::winapi_monitor;
    const auto& packet = row.packet;
    const auto text = [](const auto& value) {
        return V::makeString(ks::str::Utf16ToUtf8(std::wstring(Evidence::ApiMonitorPacketText(value))));
    };
    const auto number = [](std::uint64_t value) { return V::makeString(std::to_string(value)); };
    const auto optionalNumber = [&](std::uint64_t value) { return value ? number(value) : V::makeNull(); };
    const bool call = packet.eventKind == static_cast<std::uint32_t>(monitor::EventKind::ApiCall);
    const bool returned = call && packet.snapshotIndex == monitor::kApiCallReturnValueMarker &&
        packet.resultKind != static_cast<std::uint32_t>(monitor::EventResultKind::EntryOnly);
    const auto processCreate = Evidence::ReadApiProcessCreateFields(packet); // 旧包与坏尾记保持null。
    const auto nativeProcessCreate = Evidence::ReadApiNativeProcessCreateFields(packet); // 精确原NTSTATUS与独立尾记。
    const auto contextRestore = Evidence::ReadApiContextRestoreFields(packet); // 独立入口请求，禁止借结果码0解释为成功。
    const auto context = Evidence::ReadApiContextFields(packet); // AACT1原生/WOW64请求，位宽不改caller身份。
    const auto callbackEntry = Evidence::ReadApiCallbackEntryHistory(packet); // 唯一正式AACB1历史读侧，不由摘要拼字段。
    const auto windowHook = Evidence::ReadApiWindowHookFields(packet);
    const auto injection = Evidence::ReadApiInjectionFields(packet);
    return V::makeObject({
        {"moduleName", text(packet.moduleName)}, {"apiName", text(packet.apiName)},
        {"detailText", text(packet.detailText)}, {"pid", V::makeUInt(packet.pid)}, {"tid", V::makeUInt(packet.tid)},
        {"timestamp100ns", optionalNumber(packet.timestamp100ns)},
        {"timestampDomain", packet.timestamp100ns ? V::makeString("filetime-100ns") : V::makeNull()},
        {"sessionIdentity", number(packet.sessionIdentity)}, {"processCreationFileTime", optionalNumber(row.readerCreation)},
        {"processName", row.processImage ? V::makeString(row.processImage->name) : V::makeNull()},
        {"processPath", row.processImage ? V::makeString(row.processImage->imagePath) : V::makeNull()},
        {"targetProcessImage", Evidence::CapturedProcessImageDocument(row.targetProcessImage)},
        {"eventKind", V::makeUInt(packet.eventKind)}, {"category", V::makeUInt(packet.category)},
        {"resultKind", V::makeUInt(packet.resultKind)}, {"resultCode", V::makeInt(packet.resultCode)},
        {"returnValueCaptured", V::makeBool(returned)},
        {"returnValueBits", returned ? number(packet.hookAddress) : V::makeNull()},
        {"duration100ns", call && packet.snapshotCount == monitor::kApiCallDurationMarker ?
            number(packet.snapshotRevision) : V::makeNull()},
        {"apiId", V::makeUInt(packet.apiId)}, {"hookKind", V::makeUInt(packet.hookKind)},
        {"coverageState", V::makeUInt(packet.coverageState)}, {"snapshotIndex", V::makeUInt(packet.snapshotIndex)},
        {"snapshotCount", V::makeUInt(packet.snapshotCount)}, {"snapshotRevision", number(packet.snapshotRevision)},
        {"operationId", number(packet.operationId)}, {"hookAddressBits", number(packet.hookAddress)},
        {"classificationStatus", V::makeString(row.clue ? "classified" : "not-classified")},
        {"apiWriteContent", injection && injection->writeContent ? Evidence::ApiWriteContentDocument(*injection->writeContent) : V{}},
        {"apiMemoryRead", Evidence::ApiMemoryReadDocument(packet)},
        {"apiContextRead", Evidence::ApiContextReadDocument(packet)},
        {"apiThreadSuspend", Evidence::ApiThreadSuspendDocument(packet)},
        {"apiMemoryLifecycle", Evidence::ApiMemoryLifecycleDocument(packet)}, // 与详情共享严格AAIM投影。
        {"apiContext", context ? Evidence::ApiContextSourceDocument(*context, Evidence::ApiContextCallOutcome(packet)) : V::makeNull()},
        {"apiContextRestore", contextRestore ? Evidence::ApiContextRestoreSourceDocument(*contextRestore) : V::makeNull()},
        {"apiCallbackEntry", callbackEntry ? Evidence::ApiCallbackEntrySourceDocument(*callbackEntry) : V::makeNull()},
        {"apiWindowHook", windowHook ? Evidence::ApiWindowHookSourceDocument(*windowHook) : V::makeNull()},
        {"apiNativeProcessCreate", nativeProcessCreate ? Evidence::ApiNativeProcessCreateSourceDocument(*nativeProcessCreate) : V::makeNull()},
        {"apiProcessCreate", processCreate ? Evidence::ApiProcessCreateSourceDocument(*processCreate,
            packet.hookAddress != 0 && packet.resultCode == 0) : V::makeNull()}});
}

namespace {

namespace Archive = ks::cli::behavior_analysis::archive;
using ProjectStorage::Failure;




// 在 Stored 扫描回调中取得真实 raw 坐标。帧与正文边界已由读取器核验。
ArchivedGraphRecord Location(const Archive::SegmentIdentity& identity, const Archive::BlockInfo& block,
    const Archive::DecodedRecord& record, const Archive::RawRecordV1& raw)
{
    ArchivedGraphRecord result; // 实际 Stored 块中的坐标，不从来源元数据回填。
    result.segmentOrdinal = identity.ordinal;
    result.recordSequence = record.recordSequence;
    result.recordOffset = record.recordOffset;
    result.blockOrdinal = block.ordinal;
    result.inlineOffset = record.recordOffset + Archive::kRecordHeaderBytes + raw.inlineRawOffsetInPayload;
    result.inlineBytes = raw.inlineRawBytes;
    return result;
}

// 只留一页投影，观察计数覆盖整个已核验段。
struct GraphPageDraft {
    ArchivedGraphPage page; // 归档读侧回执与本页原始坐标。
    std::vector<GraphEventInput> inputs; // 与原始坐标同序的证据图输入。
    bool more = false; // 本页之后还有已核验的观察。

    // 输入创建操作的全部候选，返回当前页有界保存的候选与真实计数。
    void AddTransfers(const ArchivedGraphRequest& request, const Archive::DecodedRecord& record,
        const std::vector<ApiTransferLink>& links)
    {
        if (record.recordSequence <= request.afterSequence || page.records.size() >= request.limit) {
            return;
        }
        page.transferCandidateCount += links.size();
        // 每页候选至多 128 条，防止重叠写入把普通观察页扩张成巨大响应。
        const auto capacity = (std::min)(request.limit, std::size_t{128});
        for (const auto& link : links) {
            if (page.transferCandidates.size() >= capacity) {
                break;
            }
            page.transferCandidates.push_back(link);
        }
    }

    // APC结果单独分页限额，不消耗已有线程创建候选的容量。
    void AddApcTransfers(const ArchivedGraphRequest& request, const Archive::DecodedRecord& record,
        const std::vector<ApiApcTransferLink>& links)
    {
        if (record.recordSequence <= request.afterSequence || page.records.size() >= request.limit) {
            return;
        }
        page.apcTransferCandidateCount += links.size();
        const auto capacity = (std::min)(request.limit, std::size_t{128}); // 与普通候选相同的响应边界。
        for (const auto& link : links) {
            if (page.apcTransferCandidates.size() >= capacity) {
                break;
            }
            page.apcTransferCandidates.push_back(link);
        }
    }

    // 输入本页原包和已形成候选，输出到独立上下文窗口；不改变观察分页游标。
    void AddContextTransfers(const ArchivedGraphRequest& request, const Archive::DecodedRecord& record,
        const std::vector<ApiContextTransferLink>& links)
    {
        if (record.recordSequence <= request.afterSequence || page.records.size() >= request.limit) {
            return;
        }
        page.contextTransferCandidateCount += links.size();
        const auto capacity = (std::min)(request.limit, std::size_t{128}); // 与其它候选组相同的响应上限。
        for (const auto& link : links) {
            if (page.contextTransferCandidates.size() >= capacity) {
                break;
            }
            page.contextTransferCandidates.push_back(link);
        }
    }

    template<class Projection>
    void AddObservation(const ArchivedGraphRequest& request, const Archive::SegmentIdentity& identity,
        const Archive::BlockInfo& block, const Archive::DecodedRecord& record, const Archive::RawRecordV1& raw,
        Projection makeContext)
    {
        ++page.observationCount;
        if (record.recordSequence <= request.afterSequence) {
            return;
        }
        if (page.records.size() == request.limit) {
            more = true;
            return;
        }
        auto coordinate = Location(identity, block, record, raw); // 使用扫描到的文件坐标。
        inputs.push_back(makeContext(coordinate));
        page.records.push_back(std::move(coordinate));
    }
};

// 已验证的位置与来源声明各自保存。当前 raw 行没有规范事件序号。
GraphEventInput Context(const SampleScope& scope, const ArchivedGraphRecord& coordinate,
    std::string sourceId, std::string sourceEpoch, std::string sourceGroup,
    std::optional<std::uint64_t> sourceSequence, std::vector<Issue> gaps)
{
    EvidenceRef evidence; // 目标为本段经核验的同一原始记录。
    evidence.projectId = scope.projectId;
    evidence.sampleId = scope.sampleId;
    evidence.sourceId = std::move(sourceId);
    evidence.sourceEpoch = std::move(sourceEpoch);
    evidence.raw = RawLocator{coordinate.segmentOrdinal, coordinate.recordSequence};
    evidence.sourceSequence = sourceSequence;
    evidence.sourceGroup = std::move(sourceGroup);

    EventProjection projection; // 缺原生强角色的来源只贡献位置和可解释的缺口。
    projection.gaps = std::move(gaps);
    return {std::move(projection), std::move(evidence), GraphArchiveContext{
        coordinate.headerPid, coordinate.headerTid, GraphApiClueFromFamily(coordinate.apiFamily)}};
}

// 未分类原包只贡献来源上下文，不构造传播角色或肯定的返回释义。
GraphEventInput UnclassifiedApiContext(const SampleScope& scope, const Evidence::ArchivedApiMonitorClue& row,
    ArchivedGraphRecord& coordinate, const std::string& sourceEpoch)
{
    coordinate.operation = ks::str::Utf16ToUtf8(std::wstring(Evidence::ApiMonitorPacketText(row.packet.apiName)));
    coordinate.headerPid = row.packet.pid;
    coordinate.headerTid = row.packet.tid;
    coordinate.processImage = row.processImage; // 未分类包也保留同包名称，不授予规则或关系资格。
    coordinate.targetProcessImage = row.targetProcessImage; // 只来自共享reader已核验的APC1目标。
    return Context(scope, coordinate, "api-monitor-follow:" + std::to_string(row.packet.sessionIdentity),
        sourceEpoch, "api-monitor", row.sourceSequence,
        {Issue::SourceUnverified, Issue::ActorInstanceUnknown, Issue::TargetInstanceUnknown});
}

// 返回一个 API 上下文。包内模块及 API 已通过共用精确分类器校验。
GraphEventInput ApiContext(const SampleScope& scope, const Evidence::ArchivedApiMonitorClue& clue,
    ArchivedGraphRecord& coordinate, const std::string& followEpoch = {})
{
    coordinate.processImage = clue.processImage; // 同包已采源资料；不按裸PID与其它记录合并。
    coordinate.targetProcessImage = clue.targetProcessImage; // 共享reader已核对APC1目标PID和创建代次。
    const auto api = clue.clue->api; // 分类器静态表中的 ASCII 导出名。
    coordinate.operation.reserve(api.size());
    for (const auto character : api) {
        coordinate.operation.push_back(static_cast<char>(character));
    }
    coordinate.headerPid = clue.packet.pid;
    coordinate.headerTid = clue.packet.tid;
    coordinate.apiFamily = clue.clue->family;
    coordinate.apiProcessCreate = Evidence::ReadApiProcessCreateFields(clue.packet); // 只接受共享头核验的同包尾记。
    coordinate.apiProcessCreateSucceeded = coordinate.apiProcessCreate &&
        clue.packet.hookAddress != 0 && clue.packet.resultCode == 0; // 创建成功与Ready/执行分开。
    coordinate.apiNativeProcessCreate = Evidence::ReadApiNativeProcessCreateFields(clue.packet); // 独立严格ANPC1读侧。
    if (coordinate.apiNativeProcessCreate)
    {
        coordinate.nativeProcessCreateOutcome = Evidence::ApiNativeProcessCreateCallOutcome(*coordinate.apiNativeProcessCreate);
    }
    coordinate.apiInjection = Evidence::ReadApiInjectionFields(clue.packet);
    coordinate.apiSourceSession = clue.packet.sessionIdentity;
    coordinate.apiWriteMapping = Evidence::ReadApiWriteMappingFields(clue.packet);
    if (coordinate.apiInjection) {
        coordinate.apiOutcome = Evidence::ApiInjectionCallOutcome(clue.packet, *coordinate.apiInjection);
    }
    coordinate.apiApc = Evidence::ReadApiApcFields(clue.packet);
    if (coordinate.apiApc) {
        coordinate.apcOutcome = Evidence::ApiApcCallOutcome(clue.packet); // 接受不等于实际投递。
    }
    coordinate.apiContext = Evidence::ReadApiContextFields(clue.packet);
    if (coordinate.apiContext) {
        coordinate.contextOutcome = Evidence::ApiContextCallOutcome(clue.packet); // 不把请求IP解释成实际RIP。
    }
    coordinate.apiContextRestore = Evidence::ReadApiContextRestoreFields(clue.packet);
    coordinate.apiCallbackEntry = Evidence::ReadApiCallbackEntryHistory(clue.packet); // 注册者与entry身份分别保留。
    coordinate.apiWindowHook = Evidence::ReadApiWindowHookFields(clue.packet);
    coordinate.apiWindowHookSucceeded = coordinate.apiWindowHook && clue.packet.hookAddress && !clue.packet.resultCode;
    if (coordinate.apiContextRestore) {
        coordinate.contextRestoreOutcome = Evidence::ApiContextRestoreCallOutcome(clue.packet); // EntryOnly，无返回或耗时。
    }
    coordinate.apiThreadResume = Evidence::ReadApiThreadResumeFields(clue.packet);
    if (coordinate.apiThreadResume) {
        coordinate.threadResumeOutcome = Evidence::ApiThreadResumeCallOutcome(clue.packet); // 仅原恢复调用返回。
    }
    const auto sectionMap = Evidence::ReadApiSectionMapEvidence(clue.packet); // 同一原包坐标、来源和时间不变。
    coordinate.apiSectionMap = sectionMap.common;
    coordinate.apiSectionMapReturn = sectionMap.returned;
    coordinate.apiSectionMapPacket = sectionMap.packet;
    coordinate.sectionMapOutcome = sectionMap.outcome;
    if (coordinate.apiSectionMap) {
        coordinate.apiSourceSession = clue.packet.sessionIdentity; // 只是来源声明，不授控制/对象资格。
    }
    coordinate.apiMemoryLifecycle = Evidence::ReadApiMemoryLifecycleFields(clue.packet);
    if (coordinate.apiMemoryLifecycle) {
        coordinate.apiSourceSession = clue.packet.sessionIdentity; // 保留原包会话，不迁移控制权。
    }
    // 原线索目录已覆盖注册表、进程、网络等；分类和返回都使用同一原包，不把非内存一律写成线程。
    coordinate.apiCategory = Evidence::ApiMonitorClueCategoryName(*clue.clue);
    coordinate.apiReturnObservation = Rules::ReadApiBehaviorObservation(clue.packet);

    const auto session = std::to_string(clue.packet.sessionIdentity); // 保留文件声明的采集会话。
    const bool imported = followEpoch.empty(); // 旧导入档使用采样派生的来源代次。
    std::vector<Issue> gaps{Issue::SourceUnverified}; // 完整性核对只认证存档内的一致性。
    if (imported) {
        gaps.push_back(Issue::LegacySummaryOnly);
    }
    // 结构字段保留源端解析结果；归档读侧不把内容自述升级成已认证的现场强角色。
    gaps.push_back(Issue::ActorInstanceUnknown);
    gaps.push_back(Issue::TargetInstanceUnknown);
    auto input = Context(scope, coordinate, (imported ? "api-monitor-import:" : "api-monitor-follow:") + session,
        imported ? "api-import:" + scope.sampleId : followEpoch, "api-monitor", clue.sourceSequence, std::move(gaps));
    if (coordinate.apiFamily == "memory-write") {
        input.event.gaps.push_back(Issue::ActualWriteRangeUnknown);
    }
    if (coordinate.apiFamily == "thread-create" || coordinate.apiFamily == "apc-queue") {
        input.event.gaps.push_back(Issue::ThreadInstanceUnknown);
        input.event.gaps.push_back(Issue::ExecutionUnknown);
    }
    if (coordinate.apiFamily == "thread-context" || coordinate.apiFamily == "thread-resume" ||
        coordinate.apiFamily == "context-restore-request" || coordinate.apiFamily == "callback-entry") {
        input.event.gaps.push_back(Issue::ThreadInstanceUnknown);
        input.event.gaps.push_back(Issue::ExecutionUnknown); // 仅请求上下文不能证明目标已沿该IP执行。
    }
    if (coordinate.apiFamily == "section-map") {
        input.event.gaps.push_back(Issue::ActualWriteRangeUnknown);
        input.event.gaps.push_back(Issue::ExecutionUnknown); // 映射范围不是写入范围或共享别名传播证据。
    }
    if (clue.packet.coverageState == Evidence::kApiInjectionFieldsMarker && !coordinate.apiInjection) {
        input.event.gaps.push_back(Issue::InvalidNativeRecord);
    }
    if (clue.packet.coverageState == Evidence::kApiApcFieldsMarker && !coordinate.apiApc) {
        input.event.gaps.push_back(Issue::InvalidNativeRecord); // 损坏的新格式仍保留原包，不猜测成旧字段。
    }
    if (clue.packet.coverageState == Evidence::kApiContextFieldsMarker && !coordinate.apiContext) {
        input.event.gaps.push_back(Issue::InvalidNativeRecord);
    }
    if (clue.packet.coverageState == Evidence::kApiContextRestoreFieldsMarker && !coordinate.apiContextRestore) {
        input.event.gaps.push_back(Issue::InvalidNativeRecord); // 坏AACR1保留原包，不猜测成AACT1。
    }
    if (clue.packet.coverageState == Evidence::kApiCallbackEntryFieldsMarker && !coordinate.apiCallbackEntry) {
        input.event.gaps.push_back(Issue::InvalidNativeRecord); // 坏AACB1不得退化成旧入口请求。
    }
    if (clue.packet.coverageState == Evidence::kApiThreadResumeFieldsMarker && !coordinate.apiThreadResume) {
        input.event.gaps.push_back(Issue::InvalidNativeRecord); // 声明AATR1但损坏时仍保留原包，拒绝猜IP或计数。
    }
    if (Evidence::DeclaresApiSectionMapReturn(clue.packet) && !coordinate.apiSectionMapReturn) {
        input.event.gaps.push_back(Issue::InvalidNativeRecord); // 损坏新包仍保留原来源，不降级旧输入/摘要。
    } else if (clue.packet.coverageState == Evidence::kApiSectionMapFieldsMarker && !coordinate.apiSectionMap) {
        input.event.gaps.push_back(Issue::InvalidNativeRecord);
    }
    if (Evidence::DeclaresApiMemoryLifecycle(clue.packet) && !coordinate.apiMemoryLifecycle) {
        input.event.gaps.push_back(Issue::InvalidNativeRecord); // 坏AAIM1仍保留原包，不按摘要猜范围。
    }
    return input;
}

// ETW 的头字段只是事件上下文。源时间和载荷可按 raw 坐标回查。
GraphEventInput EtwContext(const SampleScope& scope, const Evidence::ArchivedEtwObservation& observation,
    ArchivedGraphRecord& coordinate)
{
    coordinate.operation = "etw-observation-v1";
    namespace Agent = ks::behavior_analysis::etw;
    if (observation.providerId == Agent::kProviderId && observation.version == 1 && observation.opcode == 0 &&
        !observation.originalPayloadBytes && !observation.malformedPayload) {
        const auto operation = Agent::AgentOperation(static_cast<Agent::AgentEvent>(observation.eventId)); // 已登记的声明性操作名。
        if (!operation.empty()) {
            coordinate.operation = operation;
        }
    }
    coordinate.headerPid = observation.headerPid;
    coordinate.headerTid = observation.headerTid;

    std::vector<Issue> gaps{Issue::EtwContextOnly}; // 头部上下文与载荷错误分别保存。
    if (observation.malformedPayload) {
        gaps.push_back(Issue::InvalidNativeRecord);
    }
    if (coordinate.inlineBytes < observation.originalPayloadBytes) {
        gaps.push_back(Issue::SourcePayloadTruncated);
    }
    return Context(scope, coordinate, "etw:" + observation.providerId, observation.sourceEpoch,
        "etw:" + observation.providerId, std::nullopt, std::move(gaps));
}

// 复用项目层的连续链和同句柄核验。前段只验证水位，请求段的观察与坐标在核验回调中暂存。
ProjectResult ReadCommittedApiGraph(const ProjectDocument& project, const SampleScope& scope,
    const ArchivedGraphRequest& request, GraphPageDraft& draft)
{

    std::string sourceEpoch; // 从首段冻结且逐段相同的来源代次。
    Evidence::JsonValue capturedPlan; // 原已核验计划中的已采名称，仅供精确详情按强身份匹配。
    ApiTransferChain transfers(scope); // 连续核验前序段时也保留有界的先前写入，支持跨段关联。
    SectionViewContinuityReplay sectionViews(scope); // P08只复用本次连续读链中的原包和writer坐标。
    Evidence::JsonValue terminal; // 仅已读到的原终段正文，核验成功前不发布新历史判断。
    const Archive::SegmentBodyVisitor collect = [&](const Archive::SegmentIdentity& identity,
        const Archive::BlockInfo& block, const std::vector<Archive::DecodedRecord>& records) {
        for (const auto& record : records) {
            const auto& raw = std::get<Archive::RawRecordV1>(record.body);
            if (auto clue = ReadCommittedApiPacket(raw)) {
                clue->processImage = ReadCommittedApiProcessImage(capturedPlan, *clue); // 按PID+创建代次回读已采资料。
                if (!clue->clue) {
                    if (Evidence::DeclaresApiSectionMapReturn(clue->packet))
                    {
                        auto coordinate = Location(identity, block, record, raw); // 坏V2也保留同一真实路由位置。
                        const auto context = UnclassifiedApiContext(scope, *clue, coordinate, sourceEpoch); // 不借分类取得资格。
                        sectionViews.Observe(*context.contextEvidence, *clue);
                    }
                    if (request.apiPacketDetails && identity.ordinal == request.segmentOrdinal) {
                        draft.AddObservation(request, identity, block, record, raw, [&](auto& coordinate) {
                            coordinate.apiPacket = ArchivedApiPacketDocument(*clue);
                            return UnclassifiedApiContext(scope, *clue, coordinate, sourceEpoch);
                        });
                    }
                    continue;
                }
                auto coordinate = Location(identity, block, record, raw);
                const auto context = ApiContext(scope, *clue, coordinate, sourceEpoch);
                sectionViews.Observe(*context.contextEvidence, *clue); // 无新历史回执时仍只暂存RawOnly。
                const auto links = transfers.Accept(*context.contextEvidence, clue->packet);
                if (identity.ordinal != request.segmentOrdinal) continue; // 前序只供串链，不计入当前页。
                draft.AddTransfers(request, record, links);
                draft.AddApcTransfers(request, record, transfers.AcceptApc(*context.contextEvidence, clue->packet));
                draft.AddContextTransfers(request, record, transfers.AcceptContext(*context.contextEvidence, clue->packet));
                draft.AddObservation(request, identity, block, record, raw, [&](auto& coordinate) {
                    if (request.apiPacketDetails) coordinate.apiPacket = ArchivedApiPacketDocument(*clue);
                    return ApiContext(scope, *clue, coordinate, sourceEpoch);
                });
            }
            else
            {
                const auto metadata = Evidence::ParseJson(raw.metadataJson); // 沿同一核验回调读取原终态，不另开档案。
                if (metadata.ok() && ProjectStorage::IsString(metadata.value, "kind", kApiFollowEndKind))
                {
                    terminal = metadata.value;
                }
            }
        }
        return true;
    };

    ProjectApiCheckpoint committed; // 仅成功验证后才会替换上一段水位。
    for (std::uint64_t ordinal = 1; ordinal <= request.segmentOrdinal; ++ordinal) {
        if (committed.finalSegment) {
            return Failure(ProjectError::NotFound, "graphApiAfterFinalSegment");
        }
        const auto status = ReadApiCheckpoint(project, scope.sampleId, ordinal, ordinal == 1 ? nullptr : &committed,
            committed, collect, ProjectEvidenceLane::Primary, [&](const auto& plan) {
                capturedPlan = plan; return ProjectStorage::GetUuid(plan, "sourceEpoch", sourceEpoch);
            });
        if (!status) {
            return status;
        }
        if (ordinal == request.segmentOrdinal) break; // 真uint64末段不递增回绕。
    }
    terminal = committed.terminalDocument;
    draft.page.source = ArchivedGraphSource::CommittedApiFollow;
    draft.page.apiInputKind = committed.source == Evidence::ApiMonitorArchiveSource::CooperativePipe
        ? Evidence::ApiMonitorArchiveSourceName(committed.source) : "jsonl-follow";
    draft.page.end = committed.rawEnd;
    draft.page.sha256 = std::move(committed.rawSha256);
    draft.page.apiFinalSegment = committed.finalSegment;
    draft.page.captureIntegrity = std::move(committed.captureIntegrity); // 空观察终段也发布来源状态，不把0候选当完整未检出。
    draft.page.apiCheckpoint = ArchivedApiGraphCheckpoint{
        committed.previousSourceSequence, committed.lastSourceSequence};
    draft.page.evictedTransferWrites = transfers.EvictedWrites();
    transfers.ObserveTerminal(draft.page.captureIntegrity);
    transfers.BindCapturedEnvironment(committed.samplingEnvironment ? committed.samplingEnvironment->machineId : std::string{},
        committed.samplingEnvironment ? committed.samplingEnvironment->bootId : std::string{});
    transfers.ObserveProcessExit(committed.processExit);
    for (auto& link : draft.page.transferCandidates) link.content = transfers.ContentFor(link.write);
    for (auto& link : draft.page.apcTransferCandidates) link.content = transfers.ContentFor(link.write);
    for (auto& link : draft.page.contextTransferCandidates) link.content = transfers.ContentFor(link.write);
    draft.page.sectionViewContinuity = sectionViews.Finish(committed, terminal); // 仅在连续检查点全部成功后消费原历史流。
    return {};
}

// 读取并核验一次自有回调归档。只发布上下文提示，不能在图中建立角色实例或边。
ProjectResult ReadCallbackGraph(const ProjectDocument& project, const SampleScope& scope,
    const ArchivedGraphRequest& request, GraphPageDraft& draft)
{
    ProjectCallbackEvidenceReceipt batch; // 同一 raw/1 文件中核验过的源游标、终态、原包和坐标。
    if (const auto status = ReadInitialCallbackEvidence(project, scope.sampleId, batch); !status) {
        return status;
    }
    auto& page = draft.page; // 整段水位与分页无关。
    page.source = ArchivedGraphSource::CallbackBatch;
    page.end = batch.boundary;
    page.sha256 = std::move(batch.prefixSha256);
    page.observationCount = batch.records.size();
    for (const auto& record : batch.records) {
        if (record.rawSequence <= request.afterSequence) {
            continue;
        }
        if (page.records.size() == request.limit) {
            draft.more = true;
            break;
        }
        // 存储坐标与驱动源序号分别保留，不使用时间推测身份。
        ArchivedGraphRecord coordinate;
        coordinate.segmentOrdinal = batch.segmentOrdinal;
        coordinate.blockOrdinal = batch.boundary.blockOrdinal;
        coordinate.recordSequence = record.rawSequence;
        coordinate.recordOffset = record.rawOffset;
        coordinate.inlineOffset = record.inlineOffset;
        coordinate.inlineBytes = sizeof(record.event);
        coordinate.operation = "callback.thread.create.v1";
        const auto& event = record.event; // 专用读侧已经核验 v1 创建正文。
        const auto time = event.timeUtc100ns;
        coordinate.callbackHints = ArchivedCallbackHints{
            event.originatingProcessId ? std::optional<std::uint32_t>{event.originatingProcessId} : std::nullopt,
            event.originatingThreadId ? std::optional<std::uint32_t>{event.originatingThreadId} : std::nullopt,
            event.targetProcessId, event.targetThreadId,
            time > 0 ? std::optional{static_cast<std::uint64_t>(time)} : std::nullopt};
        EvidenceRef evidence;
        evidence.projectId = scope.projectId;
        evidence.sampleId = scope.sampleId;
        evidence.sourceId = kProjectCallbackSourceId;
        evidence.sourceEpoch = batch.plan.sourceEpoch;
        evidence.sourceGroup = kProjectCallbackSourceId;
        evidence.raw = RawLocator{coordinate.segmentOrdinal, coordinate.recordSequence};
        auto projected = ProjectArchivedCallbackThreadCreation(scope, evidence, event);
        if (projected.disposition != TelemetryDisposition::Projected) {
            return Failure(ProjectError::Corrupt, "graphCallbackObservation");
        }
        draft.inputs.push_back({std::move(projected.event), std::nullopt});
        page.records.push_back(std::move(coordinate));
    }
    page.callbackBatch = ArchivedCallbackBatch{std::move(batch.plan), batch.end};
    return {};
}

// 只在原段完整通过检查点后，按该段冻结的授权窗核对系统报告的父 PID。
// 不把报头上下文视为实际创建者，不借当前系统资料、其它段或其它来源补齐身份。
struct ParentDraft {
    std::size_t row;
    std::optional<ks::r3::monitor::EtwReportedParent> parent;
    std::optional<std::uint64_t> headerCreation;
};

Evidence::JsonValue ReportedParent(const ArchivedGraphRecord& record, const ParentDraft& draft,
    const Evidence::JsonValue& plan, const CaptureScopeSnapshot* scope)
{
    using V = Evidence::JsonValue;
    using namespace ProjectStorage;
    const auto& child = record.etwProcessStartIdentity;
    const auto& parent = draft.parent;
    std::uint64_t rootCreation = 0;
    const auto result = [&](const char* reason) {
        return Object({{"status", Text(reason ? "unknown" : "reported-root")},
            {"reason", reason ? Text(reason) : V{}},
            {"parentProcessId", parent ? V::makeUInt(parent->parentProcessId) : V{}},
            {"processSequenceNumber", parent ? Number(parent->processSequenceNumber) : V{}},
            {"rootCreationFileTime", reason ? V{} : Number(rootCreation)},
            {"actualCreator", V{}}, {"parentImage", V{}}, {"processExit", V{}},
            {"subsequentActivity", V{}}, {"automaticFollow", V{}}});
    };
    if (!child || !parent) return result("parent-fields-unavailable");
    const auto* session = plan.find("session");
    const auto* pid = plan.find("headerPid");
    const auto* only = plan.find("etwOnly");
    bool etwOnly = false;
    std::string epoch;
    std::uint64_t root = 0;
    if (!only || !only->tryGetBool(etwOnly) || !etwOnly || !session || !GetUuid(*session, "epoch", epoch) ||
        !IsUuid(child->sourceEpoch) ||
        !IsString(plan, "sourceEpoch", child->sourceEpoch) || !IsString(plan, "headerRole", "record-context") ||
        !IsString(plan, "sourceClock", "filetime-100ns") || !pid || pid->type() != Evidence::JsonType::UInt ||
        !pid->tryGetU64(root) || !root || root > UINT32_MAX ||
        !GetNumber(plan, "processCreationFileTime", rootCreation) || !rootCreation)
        return result("plan-unavailable");
    if (parent->parentProcessId != root || child->processId == root || record.headerPid.value_or(0) != root ||
        !record.headerTid.value_or(0) || (draft.headerCreation && *draft.headerCreation != rootCreation))
        return result("identity-mismatch");
    const auto created = child->creationFileTime100ns;
    const auto observed = child->eventFileTime100ns;
    if (rootCreation >= created || created > observed) return result("time-order");
    if (!scope || !scope->revision || scope->identityFailures ||
        !IsString(plan, "targetScope", "authorized-instance-header-windows"))
        return result("scope-unavailable");

    // A thread window or two disjoint authorizations cannot stand in for one
    // process window. A different generation with possible overlap is ambiguous.
    const CaptureScopeWindow* match = nullptr;
    for (const auto& window : scope->windows) {
        if (window.pid != root || window.fromUtc > observed || (window.closed && window.endUtc <= created)) continue;
        if (window.processCreation != rootCreation ||
            (window.excluded && window.tid == *record.headerTid)) return result("scope-conflict");
        if (window.tid) continue;
        if (match) return result("scope-conflict");
        match = &window;
    }
    if (!match || match->fromUtc > created || match->throughUtc < observed ||
        scope->Evaluate(parent->parentProcessId, rootCreation, *record.headerTid, created) != CaptureScopeDecision::Accepted ||
        scope->Evaluate(parent->parentProcessId, rootCreation, *record.headerTid, observed) != CaptureScopeDecision::Accepted)
        return result("outside-scope");
    return result(nullptr);
}

// 有 ETW 检查点时必须严格核验其内容；无检查点的首段按计划记录选择离线读侧。
ProjectResult ReadInitialOrEtwGraph(const ProjectDocument& project, const SampleScope& scope,
    const ArchivedGraphRequest& request, GraphPageDraft& draft)
{
    ProjectEtwCheckpoint checkpoint; // 已提交的同编号 raw 与 records 端点。
    bool committedEtw = true; // 先尝试同次checkpoint投影；仅首段确无标记时回退旧导入/回调入口。
    auto& page = draft.page;
    Evidence::ApiMonitorClueReadback api; // 核对整个导入段，含本页之外的行和尾记。
    ApiTransferChain transfers(scope); // 已关闭导入档同样支持显式字段；普通摘要不能参与关联。
    ProjectResult visitorStatus; // 保存回调拒绝原因，区分未支持格式和已识别格式损坏。
    bool callbackBatch = false; // 识别计划后停止通用扫描，交由回调专用读侧完整核验。
    std::optional<CaptureScopeSnapshot> protectionScope;
    bool protectionRouting = false, processMitigations = false, processMitigationThreads = false;
    Evidence::JsonValue archivedSource;
    Evidence::JsonValue processStartBindings; // 同段计划中的精确关联，缺字段旧档保持原路径。
    struct DeferredEtwReference {
        std::size_t row;
        ks::r3::monitor::PassiveEtwRecord raw; // 仅本页需SHA关联的拥有型原包；不借用回调JSON/载荷。
    };
    std::vector<DeferredEtwReference> deferred;
    std::vector<ParentDraft> parentDrafts;

    const auto visit = [&](const Archive::SegmentIdentity& identity, const Archive::BlockInfo& block,
        const Archive::DecodedRecord& record, const Evidence::JsonValue& metadata) {
        const auto& raw = std::get<Archive::RawRecordV1>(record.body); // 读取器已核对流和正文类型。
        if (ProjectStorage::IsString(metadata, "kind", Archive::kRawJsonDocumentPartKind)) return true;
        // 回调期out checkpoint尚未发布；只按同次strict已经核准的原记录类型分流。
        if (committedEtw && (ProjectStorage::IsString(metadata, "kind", "etw-capture-plan-v1") ||
                ProjectStorage::IsString(metadata, "kind", "etw-capture-end-v1"))) {
            if (ProjectStorage::IsString(metadata, "kind", "etw-capture-plan-v1")) {
                if (!ReadProtectionRoutingPlan(metadata, protectionRouting, &processMitigations, &processMitigationThreads)) return false;
                if (const auto* bindings = metadata.find(kProcessStartBindingsField)) processStartBindings = *bindings;
                if (protectionRouting || processMitigations || !processStartBindings.isNull()) {
                    const auto* snapshot = metadata.find("targetScopeSnapshot");
                    protectionScope = snapshot ? CaptureScopeSnapshot::Read(*snapshot) : std::nullopt;
                    if (!protectionScope) return false;
                }
            } else if (const auto* source = metadata.find("source")) archivedSource = *source;
            return true; // 草稿不授予发布资格，仍须等同次双流与完整SHA通过。
        }

        std::optional<Evidence::ArchivedEtwObservation> etw;
        std::optional<Evidence::ArchivedApiMonitorClue> clue;
        if (committedEtw) {
            etw = Evidence::ReadArchivedEtwObservation(metadata, raw.inlineRawBytes);
            if (!etw) {
                visitorStatus = Failure(ProjectError::Corrupt, "graphEtwObservation");
                return false;
            }
        } else {
            if (record.recordSequence == 1 && !Evidence::IsApiMonitorClueImport(metadata)) {
                if (ProjectStorage::IsString(metadata, "kind", kProjectCallbackPlanKind)) {
                    callbackBatch = true;
                } else if (ProjectStorage::IsString(metadata, "kind", "etw-capture-plan-v1")) {
                    visitorStatus = Failure(ProjectError::NotFound, "graphEtwCheckpointNotPublished");
                } else if (ProjectStorage::IsString(metadata, "kind", kApiFollowPlanKind) && metadata.find(kApiFollowCheckpointField)) {
                    visitorStatus = Failure(ProjectError::NotFound, "graphApiCheckpointNotPublished");
                } else {
                    visitorStatus = Failure(ProjectError::Unsupported, "graphArchiveSource");
                }
                return false;
            }
            if (!api.Accept(metadata, raw.inlineRawData, clue)) {
                visitorStatus = Failure(ProjectError::Corrupt, "graphApiImportTailOrRecord");
                return false;
            }
            if (!clue) return true; // 导入尾记只参与整段校验。
        }

        if (clue) {
            auto coordinate = Location(identity, block, record, raw);
            const auto context = ApiContext(scope, *clue, coordinate);
            draft.AddTransfers(request, record, transfers.Accept(*context.contextEvidence, clue->packet));
            draft.AddApcTransfers(request, record, transfers.AcceptApc(*context.contextEvidence, clue->packet));
            draft.AddContextTransfers(request, record, transfers.AcceptContext(*context.contextEvidence, clue->packet));
        }
        draft.AddObservation(request, identity, block, record, raw, [&](auto& coordinate) {
            if (!etw) {
                if (request.apiPacketDetails) coordinate.apiPacket = ArchivedApiPacketDocument(*clue);
                return ApiContext(scope, *clue, coordinate);
            }
            static const auto filters = ks::r3::monitor::EtwFilterModel{}.state(); // 原Provider目录，只读解码不应用显示筛选。
            const auto bytes = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(raw.inlineRawData.data()), raw.inlineRawData.size());
            const bool protectionRecord = (protectionRouting && etw->providerId == WerDiagProtectionProviderId) ||
                (processMitigations && etw->providerId == ProcessMitigationProviderId);
            auto replay = protectionRecord ? ks::r3::monitor::ReadArchivedEtwReplayRecord(metadata, bytes) :
                ks::r3::monitor::ReplayArchivedEtwRecord(metadata, bytes, filters);
            if (!replay) {
                visitorStatus = Failure(ProjectError::Corrupt, "graphEtwMetadata");
                return EtwContext(scope, *etw, coordinate);
            }
            using Value = Evidence::JsonValue;
            coordinate.etwDecodeStatus = Value::makeObject({
                {"headerMetadataComplete", Value::makeBool(replay->headerMetadataComplete)},
                {"payloadComplete", Value::makeBool(replay->payloadComplete)},
                {"extensionsComplete", Value::makeBool(replay->extensionsComplete)},
                {"layoutKnown", Value::makeBool(replay->layoutKnown)},
                {"decodeAttempted", Value::makeBool(replay->decodeAttempted)}});
            if (ks::r3::monitor::IsKernelSyscallSupportRecord(replay->raw)) {
                coordinate.etwKernelFacts = std::make_shared<const ks::r3::monitor::EtwKernelEventFacts>(
                    ks::r3::monitor::DecodeEtwKernelEventFacts(*replay));
            }
            if (replay->raw.descriptor.id == 1 && IsEqualGUID(replay->raw.provider, ks::r3::monitor::kKernelProcessProviderGuid)) {
                ParentDraft parent{page.records.size(), {}, {}};
                coordinate.etwProcessStartIdentity = ks::r3::monitor::ReadArchivedEtwProcessStart(*replay, parent.parent);
                if (replay->raw.headerProcessName) parent.headerCreation = replay->raw.headerProcessName->creationFileTime;
                parentDrafts.push_back(std::move(parent));
            }
            if ((protectionRouting && IsEqualGUID(replay->raw.provider, WerDiagProtectionProviderGuid)) ||
                (processMitigations && IsEqualGUID(replay->raw.provider, ProcessMitigationProviderGuid)) ||
                !processStartBindings.isNull()) {
                // 真实SHA只在checkpoint整体成功后可用；延后引用投影，不用expectedSha冒原档摘要。
                deferred.push_back({page.records.size(), std::move(replay->raw)});
            }
            coordinate.etwEvent = std::make_shared<const ks::r3::monitor::EtwEvent>(std::move(replay->event));
            return EtwContext(scope, *etw, coordinate);
        });
        return static_cast<bool>(visitorStatus); // 无效元字段不发布部分页，原完整性诊断保留。
    };

    ProjectEtwReadOptions options;
    options.onPlan = [&](const auto& plan) {
        if (!ReadProtectionRoutingPlan(plan, protectionRouting, &processMitigations, &processMitigationThreads)) return false;
        if (const auto* bindings = plan.find(kProcessStartBindingsField)) processStartBindings = *bindings;
        if (protectionRouting || processMitigations || !processStartBindings.isNull()) {
            const auto* snapshot = plan.find("targetScopeSnapshot");
            protectionScope = snapshot ? CaptureScopeSnapshot::Read(*snapshot) : std::nullopt;
            if (!protectionScope) return false;
        }
        return true;
    };
    options.onTerminal = [&](const auto& terminal) { if (const auto* source = terminal.find("source")) archivedSource = *source; return true; };
    options.visitor = [&](const auto& identity, const auto& block, const auto& record, const auto& metadata) {
        // 保留原先“先完整strict/SHA，再报告graph失败”的优先级。投影失败后停止投影但继续核验。
        // 页只控制返回量；完整原段仍逐块核验和消费。
        if (visitorStatus) {
            if (!visit(identity, block, record, metadata) && visitorStatus)
                visitorStatus = Failure(ProjectError::Corrupt, "graphArchivePrefix");
        }
        return true;
    };
    const auto checkpointStatus = project.ReadEtwCheckpoint(scope.sampleId, checkpoint,
        request.segmentOrdinal, request.lane, &options);
    if (checkpointStatus) {
        if (!visitorStatus) return visitorStatus;
        page.source = ArchivedGraphSource::CommittedEtw;
        page.etwFinalSegment = checkpoint.finalSegment;
        page.end = checkpoint.raw.end;
        page.sha256 = checkpoint.raw.sha256;
        if (!parentDrafts.empty()) {
            if (!protectionScope) {
                if (const auto* snapshot = checkpoint.planDocument.find("targetScopeSnapshot")) {
                    protectionScope = CaptureScopeSnapshot::Read(*snapshot);
                    if (!protectionScope) return Failure(ProjectError::Corrupt, "graphEtwScope");
                }
            }
            for (const auto& parent : parentDrafts) {
                auto& coordinate = page.records[parent.row];
                coordinate.etwReportedParent = ReportedParent(coordinate, parent, checkpoint.planDocument,
                    protectionScope ? &*protectionScope : nullptr);
            }
        }
        for (const auto& pending : deferred) {
            auto& coordinate = page.records[pending.row];
            if (processMitigations && protectionScope && IsEqualGUID(pending.raw.provider, ProcessMitigationProviderGuid)) {
                const ProtectionRawReference reference{scope.projectId, scope.sampleId,
                    request.lane == ProjectEvidenceLane::MixedEtw ? "raw-etw" : "raw", pending.raw.sourceEpoch,
                    coordinate.segmentOrdinal, coordinate.recordSequence, page.sha256};
                coordinate.etwProtectionReport = ProjectProcessMitigation(pending.raw, *protectionScope, reference,
                    archivedSource, processMitigationThreads);
            }
            if (protectionRouting && protectionScope && IsEqualGUID(pending.raw.provider, WerDiagProtectionProviderGuid)) {
                const ProtectionRawReference reference{scope.projectId, scope.sampleId,
                    request.lane == ProjectEvidenceLane::MixedEtw ? "raw-etw" : "raw", pending.raw.sourceEpoch,
                    coordinate.segmentOrdinal, coordinate.recordSequence, page.sha256};
                auto report = ProjectProtectionEvent(pending.raw, pending.raw.tdhSchema, *protectionScope, reference);
                if (report.status != ProtectionProjectionStatus::Reported)
                    return Failure(ProjectError::Corrupt, "graphEtwProtectionScope");
                coordinate.etwProtectionReport = std::move(report.document);
            }
            if (!processStartBindings.isNull()) {
                const auto identity = coordinate.etwProcessStartIdentity.value_or(ks::r3::monitor::EtwProcessStartIdentity{});
                const auto status = ReadProcessStartBinding(project, scope.sampleId, processStartBindings,
                    protectionScope ? &*protectionScope : nullptr, identity, pending.raw.headerPid, pending.raw.headerTid,
                    coordinate.segmentOrdinal, coordinate.recordSequence,
                    request.lane == ProjectEvidenceLane::MixedEtw ? "raw-etw" : "raw", page.sha256,
                    coordinate.processStartRuleMaterial);
                if (!status) return status;
            }
        }
    } else {
        if (request.lane == ProjectEvidenceLane::MixedEtw || checkpointStatus.error != ProjectError::NotFound ||
            request.segmentOrdinal != 1) return checkpointStatus;
        committedEtw = false; // 无首检查点的旧导入/回调仍走原完整raw读取，不能把坏ETW降级。
        page.source = ArchivedGraphSource::ImportedApi;
        const ProjectRawEvidenceRead read{scope.projectId, scope.sampleId, request.segmentOrdinal, {}, 0,
            [&](const auto& identity, const auto& block, const auto& records) {
                for (const auto& record : records) {
                    const auto& raw = std::get<Archive::RawRecordV1>(record.body);
                    const auto parsed = Evidence::ParseJson(raw.metadataJson);
                    if (!parsed.ok()) {
                        visitorStatus = Failure(ProjectError::Corrupt, "graphRecordMetadata");
                        return false;
                    }
                    if (!visit(identity, block, record, parsed.value)) return false;
                }
                return true;
            }, {}, request.lane};
        Archive::RawEvidenceScanResult scan;
        if (const auto status = project.ReadRawEvidenceSegment(read, scan, &page.sha256); !status) return status;
        if (callbackBatch) return ReadCallbackGraph(project, scope, request, draft);
        if (!visitorStatus) return visitorStatus;
        const auto& framing = scan.segment.framing;
        if (framing.status == Archive::SegmentScanStatus::IoError)
            return ProjectStorage::WinFailure("graphArchiveRead", framing.error.win32Error);
        if (framing.status == Archive::SegmentScanStatus::Unsupported)
            return Failure(ProjectError::Unsupported, "graphArchiveFraming");
        if (!scan.checked || !scan.VerifiedBoundary(*scan.checked) || page.sha256.empty() || !api.ended)
            return Failure(ProjectError::Corrupt, "graphArchivePrefix");
        page.end = *scan.checked;
    }
    for (auto& coordinate : page.records)
    {
        if (const auto* report = coordinate.etwProtectionReport.asObject())
        {
            auto fields = *report;
            fields.emplace_back("archivedSource", archivedSource); // 同一已核验段尾回执，Enable与session loss保持原口径。
            coordinate.etwProtectionReport = Evidence::JsonValue::makeObject(std::move(fields));
        }
    }
    // 只有整段和尾记通过后才发布输入方式；不把尾记当作历史生产者的认证。
    if (!committedEtw) {
        page.apiInputKind = Evidence::ApiMonitorArchiveSourceName(api.source);
        page.evictedTransferWrites = transfers.EvictedWrites();
        for (auto& link : page.transferCandidates) link.content = transfers.ContentFor(link.write);
        for (auto& link : page.apcTransferCandidates) link.content = transfers.ContentFor(link.write);
        for (auto& link : page.contextTransferCandidates) link.content = transfers.ContentFor(link.write);
    }
    return {};
}

} // namespace

ProjectResult ReadArchivedEvidenceGraph(const ProjectDocument& project, const ArchivedGraphRequest& request,
    ArchivedGraphPage& out)
{
    const auto* projectInfo = project.Info();
    if (!projectInfo) {
        return Failure(ProjectError::NotOpen, "project");
    }
    if (!request.segmentOrdinal || !request.limit || request.limit > kArchivedGraphMaxRows ||
        !ProjectStorage::IsUuid(request.sampleId) ||
        (!request.expectedSha256.empty() && !ProjectStorage::IsHash(request.expectedSha256))) {
        return Failure(ProjectError::InvalidArgument, "graphReadRequest");
    }

    SampleRecord sample; // 从已登记目录取得冻结采样身份与描述散列。
    if (const auto status = project.ReadSample(request.sampleId, sample); !status) {
        return status;
    }
    const SampleScope scope{projectInfo->projectId, sample.info.sampleId, {}, {}}; // API clock scope comes only from its own captured plan.

    ApiFollowArchiveKind apiKind = ApiFollowArchiveKind::Other; // 探测结果只用于选择读路径。
    if (request.lane == ProjectEvidenceLane::Primary) {
        if (const auto status = ProbeApiFollowArchive(project, scope.sampleId, apiKind); !status) {
            return status;
        }
    }
    if (apiKind == ApiFollowArchiveKind::Legacy) {
        return Failure(ProjectError::Unsupported, "graphApiLegacyUnpublished");
    }

    GraphPageDraft draft; // 完整性和续页摘要均通过后再替换调用方结果。
    draft.inputs.reserve(request.limit);
    auto& page = draft.page;
    page.records.reserve(request.limit);
    const auto status = apiKind == ApiFollowArchiveKind::Checkpointed
        ? ReadCommittedApiGraph(project, scope, request, draft)
        : ReadInitialOrEtwGraph(project, scope, request, draft);
    if (!status) {
        return status;
    }
    if (!request.expectedSha256.empty() && request.expectedSha256 != page.sha256) {
        return Failure(ProjectError::StaleRevision, "graphArchiveSha256");
    }

    page.descriptionHash = sample.info.descriptionHash;
    page.segmentOrdinal = request.segmentOrdinal;
    if (draft.more) {
        page.nextAfterSequence = page.records.back().recordSequence;
    }
    page.graph = BuildCrossProcessEvidenceGraph(scope, draft.inputs);
    out = std::move(page);
    return {};
}

} // namespace Ksword::BehaviorAnalysis::Detection
