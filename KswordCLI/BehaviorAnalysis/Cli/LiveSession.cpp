#include "LiveSession.h"
#include "LiveSessionApi.h" // 原API头固定Winsock2先于后续Windows依赖。
#include "../Detection/ProcessMitigationEvent.h"
#include "../Detection/ProtectionEventProjection.h"

#include "Controller.h"
#include "PassiveApiCapture.h"
#include "ApiTargetRequestCodec.h"
#include "ApiTargetCommand.h"
#include "../../CommandRegistry.h"
#include "../Project/ProjectEtwCheckpoint.h"
#include "../Project/ProjectEtwEvidence.h"
#include "../Project/ProjectEtwStream.h"
#include "../Project/ProjectRawEvidence.h"
#include "../Project/ProjectStorage.h"
#include "../../../shared/evidence/BehaviorAnalysisEtwProvider.h"
#include "../../../shared/evidence/PassiveApiSourceDiagnosis.h"
#include "../../../shared/usermode/backend/monitor/PassiveEtwSource.h"
#include "../../../shared/usermode/backend/monitor/EtwEventModel.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <objbase.h>

namespace ks::cli::behavior_analysis {
namespace {
using namespace Ksword::BehaviorAnalysis;
using namespace Ksword::BehaviorAnalysis::ProjectStorage;
using namespace ks::r3::monitor;
using Ksword::Evidence::WriteJson;
using V = JsonValue;
using Clock = std::chrono::steady_clock;
constexpr auto kFlushInterval = std::chrono::seconds(1);
constexpr std::string_view kSysmonProviderId = "5770385f-c22a-43e0-bf4c-06f5698ffbd9";

constexpr LiveCommand kCommands[] = {
    {LiveMethod::Open, "session.open", "open", "PID CREATION_FILETIME [all|PROVIDER_UUID] [DURATION_MS] TITLE [--sample UUID] [--etw-filter-file FILE] [--etw-profile kernel-syscall-v1]",
        "Explicit providerId=fae10392-f0af-4ac0-b8ff-9f4d920c3cdf selects the existing Security-Mitigations provider in this same requested ETW session. Its same-event TDH/raw report is analyzed after archive strict, with reporter and affected identities separate. New plans use security-mitigations-payload-thread-v2: ROP 19-24/v0 uses payload ThreadId for scope; a strong thread additionally requires one complete, unambiguous authorized thread-instance window. Process authorization or header TID cannot supply that identity. Legacy process-v1 plans retain process-only routing and reports. CET 25-28/v0,v1 has no target TID and stays process-scoped. Event 25 means allowed continuation with unknown audit mode; 26 reports termination intent, not observed exit. Unknown templates retain raw evidence and decode gaps within the original admitted scope. Inspect committed results with sample capture, archive inspect graph or rule-history; session.findings remains the existing API-only command. "
        "Start ETW-only with all existing ETW page providers by default; an explicit UUID selects the base provider. Explicit BehaviorAnalysis ETW requests also include WER-Diag CFG reports in the same session, using a frozen typed schema and authorized payload process instance; reporter PID/TID do not authorize the target. JSONL providerId is optional (or all); optional sampleId appends to that registered sample under the current project writer, and etwFilterFile imports the original Qt v1/v2 pre rules. Explicit etwProfile=kernel-syscall-v1 (--etw-profile in REPL) instead records system-wide kernel syscall, scheduling and lifecycle support events in the same archive lane; the pinned target controls capture lifetime, not a PID filter or permission to read/control other processes. This high-volume profile conflicts with a specific provider UUID, etwFilterFile and API archive mode; it does not prove direct syscalls, caller attribution or execution prevention. Existing samples retain their frozen configuration and need a verified, sealed ETW prefix. Omit duration to follow continuously. For a local API archive: open PID CREATION_FILETIME api=SESSION_ID ARCHIVE authorized [DURATION_MS] TITLE. Use api+etw=SESSION_ID for the same new sample with KSword ETW and CFG reports; sample/filter extensions apply to ETW-only."},
    {LiveMethod::Query, "session.query", "status", "[QUERY_JSON]", "Read concise actual state, Ready/Held, strong root identity, errors and cleanup. API details=targets|output paginates. details=held uses heldAfter/backend cursor and heldLimit; details=control-ticket with backendInstanceId returns the full original current SessionToken directly (large single tokens use snapshotRead). details=snapshot with snapshot=startup|launch|cleanup|transfers|ready|control|checkpoint|control-ticket returns exact base64 JSON byte chunks (snapshotOffset/snapshotBytes, then snapshotRevision; control-ticket also keeps backendInstanceId). The frozen snapshot remains until continuation completes; snapshotRead reports its cursor. resultOffset/resultBytes reads the frozen full terminal JSON. Status does not establish archive commit. Omit expected for query."},
    {LiveMethod::Findings, "session.findings", "findings", "", "Read rules evaluated on committed API records. ETW alone has no rules configured."},
    {LiveMethod::Stop, "session.stop", "stop", "", "Stop the local capture, verify Stored evidence and report the source-specific receipt."},
    {LiveMethod::Close, "session.close", "close", "", "Release a finalized sample. Stop it first if it is still active."},
    {LiveMethod::OpenApi, "session.api.open", "open-api", "API_CAPTURE_JSON TITLE",
        "Start launch/attach/cooperative on the existing writer worker. apiCapture requires mode and confirm:true; durationMs defaults to 0 continuous, positive uint32 is finite after Ready. launch requires exe or powerShellCommand; attach/cooperative require pid and creationFileTime. Launch stdio defaults pipe; stdio:console retains its own console and is required with explorerParent:true. Query status for actual Ready and stop explicitly; protocol stdin is never target input."},
    {LiveMethod::TargetInput, "session.target.input", "target-input", "TEXT [eof]",
        "Queue UTF-8 text to this Ready launch target; REPL appends a newline, JSONL text is exact. Optional eof closes its input after queued bytes. Accepted is not written; query targetStdio byte counts."},
    {LiveMethod::AddTarget, "session.target.add", "target-add", "TARGET_REQUEST_JSON",
        "Submit the existing ApiTargetRequest document through this session's original ApiTransferControl; status reports actual per-request Ready/cleanup."},
    {LiveMethod::ReleaseTarget, "session.target.release", "target-release", "REQUEST_ID",
        "Request release of the actual user-held target through the original control; query its original Ready/Held and release facts."},
};

Reply Reject(const char* id, const char* message, int code = 1, DWORD native = 0) {
    return {{}, {}, {id, message, {}, code, native ? "win32" : "cli", native, "live"}};
}

Reply Observation(V value, bool effect = false) {
    return {std::move(value), {}, {}, false, effect};
}

std::uint64_t FileTime(const FILETIME& time) {
    return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

std::optional<Reply> PinTarget(DWORD pid, std::uint64_t created, Handle& target) {
    const auto handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
    if (!handle) return Reject("target-unavailable", "OpenProcess failed", 5, GetLastError());
    Handle pin(handle);
    FILETIME creation{}, exit{}, kernel{}, user{};
    if (!GetProcessTimes(handle, &creation, &exit, &kernel, &user))
        return Reject("target-unavailable", "GetProcessTimes failed", 5, GetLastError());
    if (FileTime(creation) != created || WaitForSingleObject(handle, 0) != WAIT_TIMEOUT)
        return Reject("target-identity-mismatch", "PID and creation FILETIME do not identify a live instance", 5);
    target = std::move(pin);
    return std::nullopt;
}

std::string ProviderId(const GUID& guid) {
    const auto wide = GuidToString(guid);
    std::string id;
    for (auto ch : wide) {
        if (ch == L'{' || ch == L'}') continue;
        if (ch >= L'A' && ch <= L'Z') ch += L'a' - L'A';
        id.push_back(static_cast<char>(ch));
    }
    return id;
}

// 原ETW页配置只读导入并在回调中冻结；不把post显示规则用于原始入档拒收。
std::optional<Reply> ConfigureEtw(const JsonValue& params, bool all, std::string_view provider,
    PassiveEtwOptions& options, bool& filterConfigured)
{
    if (params.find("etwProfile"))
    {
        if (!IsString(params, "etwProfile", KernelSyscallEtwProfileId) || !all || params.find("etwFilterFile"))
            return Reject("invalid-params", "kernel-syscall-v1 requires providerId omitted/all and no etwFilterFile");
        ConfigureKernelSyscallEtwProfile(options);
        return std::nullopt;
    }
    auto filters = EtwFilterModel{}.state();
    if (all) {
        options.providers = filters.providers;
    } else {
        const auto wide = L"{" + WideAscii(provider) + L"}";
        if (FAILED(CLSIDFromString(wide.c_str(), &options.provider)))
            return Reject("invalid-params", "Invalid providerId");
    }
    if (params.find("etwFilterFile")) {
        std::string path;
        if (!GetString(params, "etwFilterFile", path) || !IsText(path, 32768))
            return Reject("invalid-params", "etwFilterFile must be a nonempty UTF-8 path");
        std::ifstream input(std::filesystem::path(ks::str::Utf8ToUtf16(path)), std::ios::binary);
        if (!input) return Reject("etw-filter-unavailable", "Cannot open etwFilterFile");
        Ksword::Evidence::JsonStreamParser parser;
        std::array<char, 65536> bytes{};
        bool first = true;
        while (input) {
            input.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
            auto chunk = std::string_view(bytes.data(), static_cast<std::size_t>(input.gcount()));
            if (first) { first = false; if (chunk.starts_with("\xef\xbb\xbf")) chunk.remove_prefix(3); }
            if (!chunk.empty() && !parser.Feed(chunk)) return Reject("invalid-etw-filter", "Invalid ETW filter JSON");
        }
        if (input.bad() || !input.eof()) return Reject("invalid-etw-filter", "etwFilterFile is unreadable");
        auto document = parser.Finish();
        std::wstring error;
        if (!document.ok() || !ParseEtwFilterConfig(document.value, filters.config, error) || !ValidateEtwFilterConfig(filters.config, error))
            return Reject("invalid-etw-filter", "Expected the existing Qt ETW v1/v2 filter configuration");
        filterConfigured = true;
        options.acceptRecord = [filters = std::move(filters)](const EVENT_RECORD& record) {
            return EventMatchesEtwConfig(DecodeEtwRecordSnapshot(record, filters), filters.config, false);
        };
    }
    Ksword::BehaviorAnalysis::Detection::ConfigureProtectionEtw(options); // BehaviorAnalysis显式ETW请求才追加。
    return std::nullopt;
}

} // namespace

struct LiveSession::State {
    std::unique_ptr<LiveSessionApi> liveApi; // 同一session的API来源，不创建第二controller或项目写者。
    std::string projectId, providerId, epoch;
    SampleInfo sample;
    std::string revisionHash, configSemanticHash;
    Handle target;
    std::unique_ptr<CaptureTargetScope> etwScope; // 原核验目标句柄的授权目录，不是采集器。
    std::uint32_t pid = 0;
    std::uint64_t created = 0;
    unsigned durationMs = 0;
    Clock::time_point deadline;
    Clock::time_point nextFlush;
    std::string reason;
    PassiveEtwSource source;
    ProjectEtwStream etwStream; // 持续采集与合作API复用同一分段写入及终段排空逻辑。
    std::unique_ptr<PassiveApiCapture> api;
    bool mixedEtw = false;
    bool apiFinished = false;
    PassiveEtwStatus terminal;
    archive::RawEvidenceReceipt raw;
    ProjectResult archiveResult;
    ProjectResult checkpointResult;
    bool cleanupPending = false;
    bool finalized = false;
    bool verified = false;
    std::uint64_t segmentOrdinal = 0;
    std::uint64_t recorded = 0;
    std::vector<std::string> providerIds;
    bool filterConfigured = false;
    bool kernelSyscall = false;
    std::size_t maxQueuedRecords = PassiveEtwOptions{}.maxQueuedRecords;
    std::size_t maxPayloadBytes = PassiveEtwOptions{}.maxPayloadBytes;
    bool segmented = false;
    bool reusedSample = false;
    std::uint64_t appendAfterOrdinal = 0;
    ProjectEvidenceLane etwLane = ProjectEvidenceLane::Primary;

    bool Continuous() const noexcept { return durationMs == 0; }
    bool Segmented() const noexcept { return Continuous() || segmented; }
    ProjectEvidenceLane EtwLane() const noexcept {
        return mixedEtw ? ProjectEvidenceLane::MixedEtw : etwLane;
    }

    // 复用查询回执的已提交规则结果；ETW 不参与 API 规则求值。
    V FindingsReport() const {
        if (api) {
            const auto rules = api->RulesReport(); // 当前检查点累计结果，不推进采集、归档或求值。
            return Object({{"session", Identity()}, {"sampleId", Text(sample.sampleId)},
                {"state", *rules.find("state")}, {"source", Text("api-archive-follow")},
                {"observations", *rules.find("matchedRows")}, {"latest", *rules.find("latest")}});
        }
        return Object({{"session", Identity()}, {"sampleId", Text(sample.sampleId)},
            {"state", Text("not-configured")}, {"source", V::makeNull()},
            {"observations", Number(0)}, {"latest", V::makeNull()}});
    }

    std::string_view SessionId() const noexcept { return liveApi ? std::string_view(liveApi->Id()) : std::string_view(sample.sampleId); }
    V Identity() const { return liveApi ? liveApi->Identity() : Object({{"id", Text(sample.sampleId)}, {"epoch", Text(epoch)}}); }
    std::uint64_t Revision() const noexcept { return liveApi ? liveApi->Revision() : finalized ? 3 : cleanupPending ? 2 : 1; }

    V Plan(const PassiveEtwStatus& status) const {
        JsonObject fields{{"kind", Text("etw-capture-plan-v1")}, {"backend", Text("r3")},
            {"session", Identity()}, {"sourceEpoch", Text(status.sourceEpoch)},
            {"revisionId", Text(sample.revisionId)}, {"snapshotId", Text(sample.snapshotId)},
            {"revisionHash", Text(revisionHash)}, {"configSemanticHash", Text(configSemanticHash)},
            {"providerId", Text(providerId)}, {"headerPid", kernelSyscall ? V::makeNull() : V::makeUInt(pid)},
            {"processCreationFileTime", Number(created)}, {"durationMs", V::makeUInt(durationMs)},
            {"headerRole", Text("record-context")}, {"sourceClock", Text(kernelSyscall ? "local-qpc" : "filetime-100ns")},
            {"receiveClock", Text("local-qpc")}, {"maxRecords", V::makeUInt(maxQueuedRecords)},
            {"maxPayloadBytes", V::makeUInt(maxPayloadBytes)}};
        if (kernelSyscall)
        {
            fields.emplace_back("etwProfile", Text(KernelSyscallEtwProfileId));
            fields.emplace_back("captureScope", Text("system-kernel"));
            fields.emplace_back("attributionTarget", Object({{"pid", V::makeUInt(pid)},
                {"creationFileTime", Number(created)}}));
        }
        if (EtwLane() == ProjectEvidenceLane::MixedEtw) fields.emplace_back("mixedEtw", V::makeBool(true));
        if (!api) fields.emplace_back("etwOnly", V::makeBool(true));
        if (!providerIds.empty()) {
            JsonArray providers;
            for (const auto& id : providerIds) providers.push_back(Text(id));
            fields.emplace_back("providerIds", V::makeArray(std::move(providers)));
            fields.emplace_back("coverageScope", Text("session"));
        }
        if (filterConfigured) {
            fields.emplace_back("eventPrefilter", V::makeBool(true));
            fields.emplace_back("etwFilterStage", Text("pre"));
        }
        if (etwScope)
        {
            fields.emplace_back("targetScope", Text("authorized-instance-header-windows"));
            fields.emplace_back("protectionProfile", Text(Detection::WerDiagCfgManifestProfile));
            if (std::find(providerIds.begin(), providerIds.end(), Detection::ProcessMitigationProviderId) != providerIds.end())
                fields.emplace_back("processMitigationProfile", Text(Detection::ProcessMitigationProfile));
        }
        if (Segmented()) fields.emplace_back("segmented", V::makeBool(true));
        if (!api) {
            fields.emplace_back("reusedSample", V::makeBool(reusedSample));
            fields.emplace_back("appendAfterOrdinal", Number(appendAfterOrdinal));
        }
        return Object(std::move(fields));
    }

    bool Partial() const noexcept {
        return cleanupPending || (finalized && (!verified || !checkpointResult || terminal.state != PassiveEtwState::Stopped ||
              std::any_of(terminal.native.providers.begin(), terminal.native.providers.end(),
                  [](const auto& provider) { return provider.status != ERROR_SUCCESS; }) ||
             !terminal.native.statisticsKnown || !terminal.native.processAttempted ||
             !terminal.native.processCompleted || terminal.native.processStatus != ERROR_SUCCESS ||
             terminal.native.tailDeliveryUnconfirmed || terminal.native.callbackFailed ||
            terminal.native.eventsLost || terminal.native.logBuffersLost ||
            terminal.native.realTimeBuffersLost || terminal.queueDropped || terminal.payloadTruncated ||
              terminal.malformedPayload || terminal.payloadLayoutUnknown || terminal.systemSequenceExhausted ||
              etwStream.scopeUnknown || etwStream.scopeIdentityFailures ||
             (Segmented() && (!etwStream.finalized || recorded + etwStream.scopeFiltered + etwStream.scopeUnknown != terminal.enqueued))));
    }

    V EtwArchiveReport() const {
        auto archiveStatus = JsonObject{
            {"status", Text(!archiveResult ? "failed" : verified ? "raw-verified" : finalized ? "failed" : "pending")},
            {"segmentOrdinal", Number(segmentOrdinal ? segmentOrdinal : appendAfterOrdinal + 1)},
            {"flushedBytes", raw.flushed ? Number(raw.flushed->byteOffset) : V::makeNull()},
            {"lastSequence", raw.flushed ? Number(raw.flushed->lastSequence) : V::makeNull()},
            {"error", archiveResult ? V::makeNull() : Text(archiveResult.detail)},
            {"win32Error", V::makeUInt(archiveResult.nativeError)},
            {"checkpoint", Object({{"status", Text(!archiveResult ? "raw-unavailable" : !checkpointResult ? "failed" :
                verified ? "verified" : finalized ? "raw-unavailable" : "pending")},
                {"error", checkpointResult ? V::makeNull() : Text(checkpointResult.detail)}})}};
        if (!api) {
            archiveStatus.emplace_back("rawStream", Text(EtwLane() == ProjectEvidenceLane::MixedEtw ? "raw-etw" : "raw"));
            archiveStatus.emplace_back("appendAfterOrdinal", Number(appendAfterOrdinal));
        }
        if (Segmented())
        {
            // 与配套ETW共用原游标的坐标文档；失败仍保留最后成功检查点，不扫描当前归档补值。
            archiveStatus.emplace_back("recordedObservations", Number(recorded));
            archiveStatus.emplace_back("published", verified ? etwStream.PublishedJson(EtwLane()) : V::makeNull());
            archiveStatus.emplace_back("scopeFiltered", Number(etwStream.scopeFiltered));
            archiveStatus.emplace_back("scopeUnknown", Number(etwStream.scopeUnknown));
            archiveStatus.emplace_back("scopeIdentityFailures", Number(etwStream.scopeIdentityFailures));
        }
        return Object(std::move(archiveStatus));
    }

    bool Incomplete() const noexcept {
        return (api && api->Incomplete()) || ((!api || mixedEtw) && Partial());
    }

    V Report() const {
        const auto phase = !finalized ? (cleanupPending ? "cleanup-pending" : "active") :
            (Incomplete() ? "partial" : "stopped");
        if (api) {
            JsonObject fields{{"session", Identity()}, {"projectId", Text(projectId)}, {"sampleId", Text(sample.sampleId)},
                {"stateRevision", Number(Revision())}, {"capture", Text(phase)},
                {"stopReason", reason.empty() ? V::makeNull() : Text(reason)}, {"plan", api->Plan()},
                {"source", api->SourceReport()}, {"archive", api->ArchiveReport()}, {"readiness", api->ReadinessReport()},
                {"rules", api->RulesReport()}};
            if (mixedEtw) {
                const auto status = finalized ? terminal : source.status();
                fields.emplace_back("etw", Object({{"rawStream", Text("raw-etw")}, {"plan", Plan(status)},
                     {"source", EtwSourceReceipt(status)}, {"archive", EtwArchiveReport()}}));
            }
            return Object(std::move(fields));
        }
        const auto status = finalized ? terminal : source.status();
        return Object({{"session", Identity()}, {"projectId", Text(projectId)}, {"sampleId", Text(sample.sampleId)},
            {"stateRevision", Number(Revision())}, {"capture", Text(phase)},
            {"stopReason", reason.empty() ? V::makeNull() : Text(reason)}, {"plan", Plan(status)},
              {"source", EtwSourceReceipt(status)}, {"archive", EtwArchiveReport()}});
    }

    // 原worker传入当前计划并发布共享游标；终段失败不能借前一普通段宣称完成。
    bool FlushContinuous(ProjectDocument& project, bool final)
    {
        const auto complete = etwStream.Flush(project, sample.sampleId, EtwLane(),
            Plan(source.status()), reason, source, final, etwScope.get()); // 写档及检查点均沿唯一项目租约。
        archiveResult = etwStream.archiveStatus;
        checkpointResult = etwStream.checkpointStatus;
        if (etwStream.ordinal > appendAfterOrdinal) {
            raw = etwStream.raw;
            segmentOrdinal = etwStream.ordinal;
        }
        recorded = etwStream.observations;
        verified = segmentOrdinal > appendAfterOrdinal;
        if (!complete) source.releaseQueueWait(); // 同步归档失败不能留下等待腾空的回调。
        return complete;
    }

    void Stop(ProjectDocument& project, std::string_view why) {
        if (finalized) return;
        if (reason.empty()) reason = why;
        if (api && !apiFinished) {
            api->Finish(project, sample.sampleId, reason);
            apiFinished = true;
        }
        if (api && !mixedEtw) {
            finalized = true;
            return;
        }
        try {
            cleanupPending = !source.stop(Segmented() ? std::function<void()>{[&] {
                FlushContinuous(project, false); // 原调用线程继续消费队列；清退线程不访问writer。
            }} : std::function<void()>{});
        } catch (...) {
            if (archiveResult) archiveResult = Failure(ProjectError::IoError, "etwStopWorkerException");
            if (etwStream.archiveStatus) etwStream.archiveStatus = archiveResult;
            // PassiveEtwSource先join原清退线程再传播异常；沿同一owner确认/重试原生清退。
            try { cleanupPending = !source.stop(); }
            catch (...) { cleanupPending = true; }
        }
        if (cleanupPending) return;
        terminal = source.status();
        if (Segmented()) {
            try { FlushContinuous(project, true); }
            catch (...) {
                if (archiveResult) archiveResult = Failure(ProjectError::IoError, "etwArchiveWorkerException");
            }
            terminal = source.status();
            target.reset();
            finalized = true;
            return;
        }
        segmentOrdinal = 1;
        // 有限采样与合作 Agent 复用同一 raw 封段和 ETW 检查点。
        archiveResult = CommitFiniteEtwEvidence(project, sample.sampleId, EtwLane(), Plan(terminal), reason,
            source, raw, checkpointResult);
        verified = static_cast<bool>(archiveResult);
        terminal = source.status();
        target.reset();
        finalized = true;
    }
};

LiveSession::LiveSession() = default;
LiveSession::~LiveSession() = default;
std::span<const LiveCommand> LiveSession::Catalog() noexcept { return kCommands; }
bool LiveSession::HasSample() const noexcept { return static_cast<bool>(state_); }
bool LiveSession::WriterBorrowed() const noexcept { return state_ && state_->liveApi && !state_->liveApi->Complete(); }
bool LiveSession::UncachedQuery() const noexcept { return state_ && (state_->liveApi || state_->api || state_->Segmented()); }
bool LiveSession::NeedsTick() const noexcept { return state_ && !state_->liveApi && !state_->finalized && !state_->cleanupPending; }
bool LiveSession::HasPendingDrain() const {
    return NeedsTick() && state_->Segmented() && (!state_->api || state_->mixedEtw) &&
        state_->source.queuedRecords() >= kPassiveEtwDrainNotifyRecords;
}
bool LiveSession::CleanupPending() const noexcept { return state_ && (state_->liveApi ? !state_->liveApi->Complete() : state_->cleanupPending); }
bool LiveSession::Incomplete() const noexcept {
    return state_ && (state_->liveApi ? state_->liveApi->Incomplete() : state_->Incomplete());
}
int LiveSession::ExitCode() const noexcept {
    return state_ && state_->liveApi ? state_->liveApi->ExitCode() : Incomplete() ? 6 : 0;
}

bool LiveSession::CanFinalize(LiveMethod method, const Request& request) const {
    if (!state_ || !request.session || request.session->id != state_->SessionId() ||
        request.session->epoch != state_->epoch || !Fields(request.params, {}) ||
        !request.expected || !Fields(*request.expected, {"stateRevision"})) return false;
    std::uint64_t revision = 0;
    if (!GetNumber(*request.expected, "stateRevision", revision) || revision != state_->Revision()) return false;
    const bool finalized = state_->liveApi ? state_->liveApi->Complete() : state_->finalized;
    return (method == LiveMethod::Stop && !finalized) || (method == LiveMethod::Close && finalized);
}

void LiveSession::Tick(ProjectDocument& project) {
    if (!NeedsTick()) return;
    const auto now = Clock::now();
    // API 只观察文件；混采仍由 ETW 侧观察被冻结的目标进程。
    if (state_->api) {
        if (!state_->Continuous() && now >= state_->deadline) {
            state_->Stop(project, "duration-limit");
        } else if (!state_->api->Tick(project, state_->sample.sampleId)) {
            state_->Stop(project, state_->api->FailureReason());
        }
        if (!state_->mixedEtw || !NeedsTick()) return;
    }
    if (!state_->Continuous() && now >= state_->deadline) state_->Stop(project, "duration-limit");
    else if (WaitForSingleObject(state_->target.get(), 0) == WAIT_OBJECT_0) state_->Stop(project, "target-exited");
    else {
        const auto status = state_->source.status();
        if (status.state != PassiveEtwState::Starting && status.state != PassiveEtwState::Running)
            state_->Stop(project, "source-unavailable");
        else if (state_->Segmented() && (now >= state_->nextFlush || status.queued >= kPassiveEtwDrainNotifyRecords)) {
            state_->nextFlush = now + kFlushInterval;
            if (!state_->FlushContinuous(project, false)) state_->Stop(project, "archive-unavailable");
        }
    }
}

JsonValue LiveSession::Finish(ProjectDocument& project, std::string_view reason) {
    if (!state_) return V::makeNull();
    if (state_->liveApi)
    {
        state_->liveApi->Stop();
        state_->liveApi->Wait(); // shutdown/EOF仍保留原writer，实际清退与worker退出前不能销毁document。
        return state_->liveApi->Report();
    }
    state_->Stop(project, reason);
    return state_->Report();
}

JsonValue LiveSession::BeginFinish(ProjectDocument& project, std::string_view reason) {
    if (state_ && state_->liveApi)
    {
        state_->liveApi->Stop();
        return state_->liveApi->Report(); // 原worker尚未完成时保持协议可查询/显式重试，不在输入线程join。
    }
    return Finish(project, reason);
}

Reply LiveSession::Dispatch(LiveMethod method, const Request& request, ProjectDocument& project) {
    if (method == LiveMethod::OpenApi || (method == LiveMethod::Open && request.params.find("apiCapture")))
        return OpenApiLive(request, project);
    if (method == LiveMethod::Open) {
        if (request.session || !request.expected || !Fields(*request.expected, {"revisionId"}))
            return Reject("invalid-session", "Open requires expected.revisionId and omits session");
        if (state_) return Reject("session-already-open", "Close the current sample before starting another");
        const auto* info = project.Info();
        if (!info) return Reject("project-not-open", "Open a writable project first");
        if (info->access != ProjectAccess::ReadWrite) return Reject("project-read-only", "Open a writable project first");
        if (request.params.find("apiArchive")) {
            return OpenApiArchive(request, project);
        }
        std::string projectId, revision, title, provider, sampleId;
        std::uint64_t pid = 0, created = 0, duration = 0;
        const auto& params = request.params;
        const auto* pidField = params.find("pid");
        const auto* durationField = params.find("durationMs");
        const auto* object = params.asObject();
        const bool fieldsValid = object && std::all_of(object->begin(), object->end(), [](const auto& field) {
            return field.first == "projectId" || field.first == "title" || field.first == "providerId" ||
                field.first == "pid" || field.first == "creationFileTime" || field.first == "durationMs" ||
                field.first == "sampleId" || field.first == "etwFilterFile" || field.first == "etwProfile";
        });
        if (durationField && (durationField->type() != JsonType::UInt || !durationField->tryGetU64(duration) || duration > MAXDWORD))
            return Reject("invalid-duration", "durationMs must be uint32: 0 continuous, positive finite");
        const bool allProviders = !params.find("providerId") || IsString(params, "providerId", "all");
        if (!fieldsValid ||
            !GetUuid(params, "projectId", projectId) || !GetUuid(*request.expected, "revisionId", revision) ||
            (!allProviders && !GetUuid(params, "providerId", provider)) ||
            (params.find("sampleId") && !GetUuid(params, "sampleId", sampleId)) ||
            !GetString(params, "title", title) || !IsText(title, kMaxTitleBytes) ||
            !GetNumber(params, "creationFileTime", created) || !created ||
            !pidField || pidField->type() != JsonType::UInt || !pidField->tryGetU64(pid) || !pid || pid > MAXDWORD)
            return Reject("invalid-params", "Expected projectId, title, PID, creation FILETIME; optional providerId (all or UUID), sampleId, etwFilterFile, etwProfile=kernel-syscall-v1 and durationMs uint32 (0 continuous, positive finite)");
        if (provider == kSysmonProviderId)
            return Reject("invalid-params", "Sysmon is not a supported BehaviorAnalysis provider");
        if (info->projectId != projectId || info->revisionId != revision)
            return Reject("stale-revision", "The open project or its saved revision changed");

        PassiveEtwOptions options;
        bool filterConfigured = false;
        if (auto failure = ConfigureEtw(params, allProviders, provider, options, filterConfigured)) return std::move(*failure);
        const bool kernelSyscall = params.find("etwProfile") != nullptr;
        if (!kernelSyscall) options.headerPid = static_cast<DWORD>(pid);
        if (kernelSyscall && options.providers.empty())
            return Reject("source-profile-unavailable", "Kernel syscall provider directory is unavailable", 5);
        Handle pin;
        if (auto failure = PinTarget(static_cast<DWORD>(pid), created, pin)) return std::move(*failure);

        auto next = std::make_unique<State>();
        next->etwStream.processStartCorrelation.lookup = ReadExistingProcessCreateFacts; // 显式装配只读原始事实接口。
        if (const auto result = NewId(next->epoch); !result)
            return Reject("session-create-failed", result.detail, 3, result.nativeError);
        next->target = std::move(pin);
        next->projectId = std::move(projectId);
        next->providerId = allProviders ? ProviderId(options.providers.front().providerGuid) : provider;
        if (!options.providers.empty()) {
            for (const auto& preset : options.providers) next->providerIds.push_back(ProviderId(preset.providerGuid));
        }
        next->filterConfigured = filterConfigured;
        next->kernelSyscall = kernelSyscall;
        next->pid = static_cast<std::uint32_t>(pid);
        next->created = created;
        next->durationMs = static_cast<unsigned>(duration);
        next->revisionHash = info->revisionHash;
        next->configSemanticHash = info->configSemanticHash;
        next->segmented = true; // 两种显式ETW来源共用原分段writer，范围语义由冻结计划区分。
        if (!kernelSyscall)
        {
            next->etwScope = std::make_unique<CaptureTargetScope>();
            if (!next->etwScope->Pin(next->target.get(), nullptr, next->pid, next->created) ||
                !next->etwScope->Authorize(next->pid, next->created))
                return Reject("target-unavailable", "Cannot freeze the authorized ETW process instance", 5);
        }
        if (next->segmented) options.maxQueuedRecords = ProjectEtwQueuedRecords;
        next->maxQueuedRecords = options.maxQueuedRecords;
        next->maxPayloadBytes = options.maxPayloadBytes;
        if (!sampleId.empty()) {
            SampleRecord sample;
            if (const auto result = project.ReadSample(sampleId, sample); !result)
                return Reject("sample-unavailable", result.detail, 3, result.nativeError);
            ProjectEtwAppend append;
            if (const auto result = project.PrepareEtwAppend(sampleId, append); !result)
                return Reject("etw-append-unavailable", result.detail, 3, result.nativeError);
            next->sample = sample.info;
            next->revisionHash = sample.revisionHash;
            next->configSemanticHash = sample.configSemanticHash;
            next->etwLane = append.lane;
            next->appendAfterOrdinal = append.ordinal;
            next->etwStream.ordinal = append.ordinal;
            if (append.ordinal) next->etwStream.raw.flushed = append.previous.raw.end;
            next->reusedSample = true;
        } else if (const auto result = project.CreateSample(title, next->sample, revision); !result) {
            return Reject("sample-create-failed", result.detail, 3, result.nativeError);
        }
        state_ = std::move(next);
        state_->deadline = Clock::now() + std::chrono::milliseconds(duration);
        state_->nextFlush = Clock::now() + kFlushInterval;
        options.queueReady = tickNotifier_;
        options.waitForQueueSpace = state_->kernelSyscall && static_cast<bool>(tickNotifier_);
        if (!state_->source.start(options)) state_->Stop(project, "source-unavailable");
        return Observation(state_->Report(), true);
    }

    if (!state_ || !request.session || request.session->id != state_->SessionId() ||
        request.session->epoch != state_->epoch)
        return Reject("session-id-mismatch", "The current controller does not own this session epoch");
    if (state_->liveApi)
    {
        auto& api = *state_->liveApi;
        if (method == LiveMethod::Query || method == LiveMethod::Findings)
        {
            if (request.expected) return Reject("invalid-expected", "Query omits expected");
            try { return Observation(api.Report(request.params)); }
            catch (const std::invalid_argument& error) { return Reject("invalid-api-query", error.what()); }
        }
        std::uint64_t revision = 0;
        if (!request.expected || !Fields(*request.expected, {"stateRevision"}) ||
            !GetNumber(*request.expected, "stateRevision", revision) || revision != api.Revision())
            return Reject("stale-state-revision", "Query this session's current stateRevision before submitting control");
        if (method == LiveMethod::Stop)
        {
            if (!Fields(request.params, {})) return Reject("invalid-params", "Stop requires empty params");
            api.Stop(); // 同一原cancel位；清退失败时新requestId的stop显式重试原责任。
            return Observation(api.Report(), true);
        }
        if (method == LiveMethod::Close)
        {
            if (!Fields(request.params, {})) return Reject("invalid-params", "Close requires empty params");
            if (!api.Complete()) return Reject("session-still-active", "Stop and wait for workerCompleted before closing");
            api.Wait();
            const auto result = Object({{"session", api.Identity()}, {"stateRevision", Number(4)}, {"closed", V::makeBool(true)}});
            state_.reset();
            return Observation(result, true);
        }
        if (method == LiveMethod::TargetInput)
        {
            std::string text;
            bool eof = false;
            const auto* input = request.params.find("text");
            const auto* end = request.params.find("eof");
            if (!request.params.asObject() || request.params.asObject()->size() != (input ? 1u : 0u) + (end ? 1u : 0u) ||
                (!input && !end) || (input && !input->tryGetString(text)) || (end && !end->tryGetBool(eof)))
                return Reject("invalid-target-input", "Use text:string and/or eof:bool");
            if (!api.Input(std::move(text), eof)) return Reject("target-input-unavailable", "Require the current Ready pipe launch and room in its 64KiB input queue");
            return Observation(Object({{"session", api.Identity()}, {"accepted", V::makeBool(true)},
                {"written", V::makeNull()}, {"stateRevision", Number(api.Revision())}}), true);
        }
        if (method == LiveMethod::AddTarget)
        {
            if (!Fields(request.params, {"target"})) return Reject("invalid-target-request", "Require target:ApiTargetRequest document");
            try
            {
                auto target = ParseApiTargetRequest(*request.params.find("target"));
                const auto id = target.requestId;
                if (!api.AddTarget(std::move(target))) return Reject("target-request-rejected", "Session closing, duplicate requestId or invalid target request");
                return Observation(Object({{"session", api.Identity()}, {"requestId", Number(id)},
                    {"accepted", V::makeBool(true)}, {"ready", V::makeBool(false)}}), true);
            }
            catch (const std::invalid_argument&) { return Reject("invalid-target-request", "Invalid ApiTargetRequest document"); }
        }
        if (method == LiveMethod::ReleaseTarget)
        {
            std::uint64_t id = 0;
            if (!Fields(request.params, {"requestId"}) || !GetNumber(request.params, "requestId", id) || !id)
                return Reject("invalid-target-request", "Require a positive requestId");
            if (!api.ReleaseTarget(id)) return Reject("target-release-rejected", "The exact active target is not held for user release");
            return Observation(Object({{"session", api.Identity()}, {"requestId", Number(id)}, {"accepted", V::makeBool(true)}}), true);
        }
        return Reject("unsupported-method", "Method is unavailable for a live API source");
    }
    if (method != LiveMethod::Query && method != LiveMethod::Findings && method != LiveMethod::Stop && method != LiveMethod::Close)
        return Reject("unsupported-method", "This method requires a live API source");
    if (!Fields(request.params, {})) return Reject("invalid-params", "This method requires empty params");
    if (method == LiveMethod::Query || method == LiveMethod::Findings) {
        if (request.expected) return Reject("invalid-expected", "Query omits expected");
        return Observation(method == LiveMethod::Query ? state_->Report() : state_->FindingsReport());
    }
    std::uint64_t revision = 0;
    if (!request.expected || !Fields(*request.expected, {"stateRevision"}) ||
        !GetNumber(*request.expected, "stateRevision", revision))
        return Reject("invalid-expected", "Stop and close require expected.stateRevision");
    if (revision != state_->Revision()) return Reject("stale-state-revision", "Query the current state before retrying");
    if (method == LiveMethod::Stop) {
        const bool wasActive = !state_->finalized;
        state_->Stop(project, "requested");
        return Observation(state_->Report(), wasActive);
    }
    if (!state_->finalized) return Reject("session-still-active", "Stop and finalize the sample before closing it");
    auto result = Object({{"session", state_->Identity()}, {"sampleId", Text(state_->sample.sampleId)},
        {"stateRevision", Number(4)}, {"closed", V::makeBool(true)}});
    state_.reset();
    return Observation(std::move(result), true);
}

Reply LiveSession::OpenApiLive(const Request& request, ProjectDocument& project)
{
    if (state_) return Reject("session-already-open", "Close the current sample before starting another");
    if (request.session || !request.expected || !Fields(*request.expected, {"revisionId"}))
        return Reject("invalid-session", "API open requires expected.revisionId and omits session");
    std::string projectId, revision, title;
    if (!Fields(request.params, {"projectId", "title", "apiCapture"}) ||
        !GetUuid(request.params, "projectId", projectId) || !GetUuid(*request.expected, "revisionId", revision) ||
        !GetString(request.params, "title", title) || !IsText(title, kMaxTitleBytes))
        return Reject("invalid-api-open", "Require projectId, title, apiCapture and expected.revisionId");
    const auto* info = project.Info();
    if (!info || info->access != ProjectAccess::ReadWrite) return Reject("project-not-open", "Open a writable project first");
    if (info->projectId != projectId || info->revisionId != revision)
        return Reject("stale-revision", "The open project or saved revision changed");
    Args args;
    std::string mode;
    try { args = ApiSessionArgs(request.params, mode); }
    catch (const std::invalid_argument& error)
    {
        if (std::string_view(error.what()) == "invalid-duration")
            return Reject("invalid-duration", "durationMs must be uint32: 0 continuous, positive finite");
        return Reject("invalid-api-open", error.what());
    }
    std::string id, epoch;
    if (!NewId(id) || !NewId(epoch)) return Reject("session-create-failed", "Could not allocate this controller session identity", 3);
    auto next = std::make_unique<State>();
    next->epoch = epoch;
    next->projectId = projectId;
    next->liveApi = std::make_unique<LiveSessionApi>(project, std::move(args), std::move(mode), id, epoch, projectId, tickNotifier_);
    state_ = std::move(next);
    try { state_->liveApi->Start(); }
    catch (...) { state_.reset(); return Reject("worker-start-failed", "Could not start the API capture worker", 3); }
    return Observation(state_->liveApi->Report(), true); // 受理不冒充Ready；真实里程碑由原worker回调发布。
}

Reply LiveSession::OpenApiArchive(const Request& request, ProjectDocument& project)
{
    const auto& params = request.params; // 只读取已有的一次授权输入描述。
    const auto& input = *params.find("apiArchive"); // 通过公开方法分支固定的对象。
    const auto* durationField = params.find("durationMs"); // 缺失表示持续跟随。
    const auto* pidField = params.find("pid"); // 授权提供的归档调用方 PID。
    const auto* authorization = input.find("authorized"); // 调用方必须作明确授权声明。
    const auto* providerField = params.find("providerId");
    const bool fieldsValid = providerField ? (durationField ?
        Fields(params, {"projectId", "title", "pid", "creationFileTime", "apiArchive", "durationMs", "providerId"}) :
        Fields(params, {"projectId", "title", "pid", "creationFileTime", "apiArchive", "providerId"})) : durationField ?
        Fields(params, {"projectId", "title", "pid", "creationFileTime", "apiArchive", "durationMs"}) :
        Fields(params, {"projectId", "title", "pid", "creationFileTime", "apiArchive"});
    std::string projectId, revision, title, path; // 冻结项目身份、标题及本地文件选择。
    std::uint64_t pid = 0, creation = 0, identity = 0, duration = 0; // 无损输入数值。
    bool authorized = false; // 显式确认前不打开任何源文件。
    if (durationField && (durationField->type() != JsonType::UInt || !durationField->tryGetU64(duration) || duration > MAXDWORD))
        return Reject("invalid-duration", "durationMs must be uint32: 0 continuous, positive finite");
    if (!fieldsValid || !Fields(input, {"path", "sessionIdentity", "authorized"}) ||
        !GetUuid(params, "projectId", projectId) || !GetUuid(*request.expected, "revisionId", revision) ||
        !GetString(params, "title", title) || !IsText(title, kMaxTitleBytes) || !GetString(input, "path", path) ||
        !pidField || pidField->type() != JsonType::UInt || !pidField->tryGetU64(pid) || !pid || pid > MAXDWORD ||
        !GetNumber(params, "creationFileTime", creation) || !creation || !GetNumber(input, "sessionIdentity", identity) ||
        !identity) {
        return Reject("invalid-params", "Expected projectId, title, PID, creation FILETIME and apiArchive with path, sessionIdentity and authorized");
    }
    if (!authorization || !authorization->tryGetBool(authorized) || !authorized) {
        return Reject("source-not-authorized", "apiArchive.authorized must affirm this existing local archive is authorized");
    }
    if (providerField && !IsString(params, "providerId", ks::behavior_analysis::etw::kProviderId)) {
        return Reject("invalid-params", "API and ETW together require the KSword-owned ETW provider");
    }

    const auto* info = project.Info(); // 已打开的唯一写项目，当前调用期间仍保持原租约。
    if (info->projectId != projectId || info->revisionId != revision) {
        return Reject("stale-revision", "The open project or its saved revision changed");
    }
    auto next = std::make_unique<State>(); // 所有资格检查通过后才发布的会话。
    next->etwStream.processStartCorrelation.lookup = ReadExistingProcessCreateFacts; // 不启动/停止驱动监控会话。
    next->api = std::make_unique<PassiveApiCapture>();
    PassiveEtwOptions options;
    if (providerField) {
        next->mixedEtw = true;
        next->providerId = ks::behavior_analysis::etw::kProviderId;
        next->pid = static_cast<std::uint32_t>(pid);
        next->created = creation;
        next->revisionHash = info->revisionHash;
        next->configSemanticHash = info->configSemanticHash;
        if (auto failure = PinTarget(next->pid, creation, next->target)) return std::move(*failure);
        const auto wide = L"{" + WideAscii(next->providerId) + L"}";
        if (FAILED(CLSIDFromString(wide.c_str(), &options.provider)))
            return Reject("invalid-params", "Invalid KSword ETW provider");
        options.headerPid = next->pid;
        Detection::ConfigureProtectionEtw(options);
        for (const auto& preset : options.providers) next->providerIds.push_back(ProviderId(preset.providerGuid));
        next->etwScope = std::make_unique<CaptureTargetScope>();
        if (!next->etwScope->Pin(next->target.get(), nullptr, next->pid, next->created) ||
            !next->etwScope->Authorize(next->pid, next->created))
            return Reject("target-unavailable", "Cannot freeze the authorized ETW process instance", 5);
        next->segmented = true;
    }
    const PassiveApiStartRequest capture{path, projectId, revision, title,
        {identity, static_cast<std::uint32_t>(pid), creation}, static_cast<unsigned>(duration), next->mixedEtw};
    PassiveApiStartStage failedStage{};
    if (const auto result = next->api->BeginProject(project, capture, next->sample, next->epoch, failedStage); !result) {
        if (failedStage == PassiveApiStartStage::Source) {
            const auto reason = Ksword::Evidence::PassiveApiOpenFailureName(result.nativeError);
            return Reject(reason.data(), result.detail, 5, result.nativeError);
        }
        const auto* error = failedStage == PassiveApiStartStage::Sample ? "sample-create-failed" : "session-create-failed";
        return Reject(error, result.detail, 3, result.nativeError);
    }

    // 已冻结的共享后端计划与采集写端一致，CLI 只持有本端调度周期。
    next->projectId = std::move(projectId);
    next->durationMs = static_cast<unsigned>(duration);
    next->deadline = Clock::now() + std::chrono::milliseconds(duration);
    next->nextFlush = Clock::now() + kFlushInterval;
    state_ = std::move(next);
    options.queueReady = tickNotifier_;
    if (state_->mixedEtw && !state_->source.start(options)) state_->Stop(project, "source-unavailable");
    return Observation(state_->Report(), true);
}

Reply LiveSession::DispatchRepl(LiveMethod method, const JsonArray& args, ProjectDocument& project) {
    Request request;
    request.params = Object({});
    if (method == LiveMethod::Open && state_)
        return Reject("session-already-open", "Close the current sample before starting another");
    if (method == LiveMethod::OpenApi)
    {
        if (state_) return Reject("session-already-open", "Close the current sample before starting another");
        if (!project.Info()) return Reject("project-not-open", "Open a writable project first");
        std::string json, title;
        if (args.size() != 2 || !args[0].tryGetString(json) || !args[1].tryGetString(title))
            return Reject("invalid-repl", "Usage: open-api API_CAPTURE_JSON TITLE");
        const auto parsed = Ksword::Evidence::ParseJson(json);
        if (!parsed.ok() || !parsed.value.asObject()) return Reject("invalid-api-open", "API_CAPTURE_JSON must be an object with mode and confirm:true");
        request.params = Object({{"projectId", Text(project.Info()->projectId)}, {"title", Text(title)}, {"apiCapture", parsed.value}});
        request.expected = Object({{"revisionId", Text(project.Info()->revisionId)}});
        auto reply = Dispatch(method, request, project);
        if (!reply.error) reply.text = WriteJson(reply.result);
        return reply;
    }
    if (state_ && state_->liveApi && method != LiveMethod::Open)
    {
        request.session = RequestSession{std::string(state_->SessionId()), state_->epoch};
        if (method != LiveMethod::Query && method != LiveMethod::Findings)
            request.expected = Object({{"stateRevision", Number(state_->Revision())}});
        if (method == LiveMethod::TargetInput)
        {
            std::string text, eof;
            if (args.empty() || args.size() > 2 || !args[0].tryGetString(text) ||
                (args.size() == 2 && (!args[1].tryGetString(eof) || eof != "eof")))
                return Reject("invalid-repl", "Usage: target-input TEXT [eof]; REPL appends a newline");
            text.push_back('\n');
            request.params = Object({{"text", Text(text)}, {"eof", V::makeBool(!eof.empty())}});
        }
        else if (method == LiveMethod::AddTarget)
        {
            std::string text;
            if (args.size() != 1 || !args[0].tryGetString(text)) return Reject("invalid-repl", "Usage: target-add TARGET_REQUEST_JSON");
            const auto parsed = ParseApiTargetControlDocument(text);
            if (!parsed.ok()) return Reject("invalid-target-request", "Invalid target JSON");
            request.params = Object({{"target", parsed.value}});
        }
        else if (method == LiveMethod::ReleaseTarget)
        {
            std::string id;
            if (args.size() != 1 || !args[0].tryGetString(id)) return Reject("invalid-repl", "Usage: target-release REQUEST_ID");
            request.params = Object({{"requestId", Text(id)}});
        }
        else if (!args.empty())
        {
            std::string json;
            if (method != LiveMethod::Query || args.size() != 1 || !args[0].tryGetString(json))
                return Reject("invalid-repl", "status optionally accepts a JSON cursor object; stop and close take no args");
            const auto parsed = Ksword::Evidence::ParseJson(json);
            if (!parsed.ok() || !parsed.value.asObject()) return Reject("invalid-api-query", "status cursor must be a JSON object");
            request.params = parsed.value;
        }
        auto reply = Dispatch(method, request, project);
        if (!reply.error) reply.text = WriteJson(reply.result);
        return reply;
    }
    if (method == LiveMethod::Open) {
        if (!project.Info()) return Reject("project-not-open", "Open a writable project first");
        auto positional = args;
        std::string sampleId, filterFile, etwProfile;
        bool sampleOption = false, filterOption = false, profileOption = false;
        while (positional.size() >= 5) {
            std::string option, value;
            if (!positional[positional.size() - 2].tryGetString(option) ||
                (option != "--sample" && option != "--etw-filter-file" && option != "--etw-profile")) break;
            if (!positional.back().tryGetString(value)) return Reject("invalid-params", "Usage: help open");
            if (option == "--sample") {
                if (sampleOption) return Reject("invalid-params", "Duplicate --sample");
                sampleOption = true; sampleId = std::move(value);
            } else if (option == "--etw-filter-file") {
                if (filterOption) return Reject("invalid-params", "Duplicate --etw-filter-file");
                filterOption = true; filterFile = std::move(value);
            } else {
                if (profileOption) return Reject("invalid-params", "Duplicate --etw-profile");
                profileOption = true; etwProfile = std::move(value);
            }
            positional.resize(positional.size() - 2);
        }
        std::string pidText, created, source, title;
        if (positional.size() < 3 || !positional[0].tryGetString(pidText) || !positional[1].tryGetString(created) ||
            !positional[2].tryGetString(source) || !positional.back().tryGetString(title))
            return Reject("invalid-params", "Usage: help open");
        const auto toUInt = [](const std::string& text) -> V {
            std::uint64_t value = 0;
            const auto end = text.data() + text.size();
            const auto parsed = std::from_chars(text.data(), end, value);
            return parsed.ec == std::errc{} && parsed.ptr == end ? V::makeUInt(value) : V::makeNull();
        };
        JsonObject fields{{"projectId", Text(project.Info()->projectId)}, {"title", Text(title)},
            {"pid", toUInt(pidText)}, {"creationFileTime", Text(created)}};
        const bool mixed = positional.size() >= 4 && source.starts_with("api+etw=");
        if (mixed || (positional.size() >= 4 && source.starts_with("api="))) {
            std::string path, authorization, duration;
            if (sampleOption || filterOption || profileOption || (positional.size() != 6 && positional.size() != 7) ||
                !positional[3].tryGetString(path) || !positional[4].tryGetString(authorization) ||
                (positional.size() == 7 && !positional[5].tryGetString(duration)))
                return Reject("invalid-params", "Usage: open PID CREATION_FILETIME api=SESSION_ID|api+etw=SESSION_ID ARCHIVE authorized [DURATION_MS] TITLE");
            fields.emplace_back("apiArchive", Object({{"path", Text(path)},
                {"sessionIdentity", Text(std::string_view(source).substr(mixed ? 8 : 4))},
                {"authorized", V::makeBool(authorization == "authorized")}}));
            if (mixed) fields.emplace_back("providerId", Text(ks::behavior_analysis::etw::kProviderId));
            if (positional.size() == 7) fields.emplace_back("durationMs", toUInt(duration));
        } else {
            std::string option;
            if (positional.size() > 5 || (positional.size() == 5 && !positional[3].tryGetString(option)))
                return Reject("invalid-params", "Usage: open PID CREATION_FILETIME [all|PROVIDER_UUID] [DURATION_MS] TITLE [--sample UUID] [--etw-filter-file FILE] [--etw-profile kernel-syscall-v1]");
            if (positional.size() >= 4) {
                if (positional.size() == 4 && toUInt(source).type() == JsonType::UInt)
                    fields.emplace_back("durationMs", toUInt(source));
                else fields.emplace_back("providerId", Text(source));
            }
            if (positional.size() == 5) fields.emplace_back("durationMs", toUInt(option));
            if (sampleOption) fields.emplace_back("sampleId", Text(sampleId));
            if (filterOption) fields.emplace_back("etwFilterFile", Text(filterFile));
            if (profileOption) fields.emplace_back("etwProfile", Text(etwProfile));
        }
        request.params = Object(std::move(fields));
        request.expected = Object({{"revisionId", Text(project.Info()->revisionId)}});
    } else {
        if (!args.empty()) return Reject("invalid-params", "This command takes no arguments");
        if (state_) {
            request.session = RequestSession{std::string(state_->SessionId()), state_->epoch};
            if (method != LiveMethod::Query && method != LiveMethod::Findings)
                request.expected = Object({{"stateRevision", Number(state_->Revision())}});
        }
    }
    auto reply = Dispatch(method, request, project);
    if (!reply.error) reply.text = WriteJson(reply.result);
    return reply;
}

} // namespace ks::cli::behavior_analysis
