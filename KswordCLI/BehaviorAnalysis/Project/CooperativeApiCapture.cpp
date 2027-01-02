#include "CooperativeApiCapture.h"
#include "../Detection/ProcessMitigationEvent.h"
#include "ProjectApiCoverage.h"
#include "ProjectApiCheckpoint.h"
#include "ProjectEtwEvidence.h"
#include "ProjectEtwStream.h"
#include "../Detection/ProtectionEventProjection.h"
#include "ProjectStorage.h"
#include "ApiTransferHandoff.h"
#include "ApiTransferEvidence.h"
#include "CapturedProcessImage.h"
#include "FileArtifact.h"
#include "WindowScreenshots.h"
#include "ProcessImageIntegrityScan.h"
#include "CooperativeApiRuleReplay.h"
#include "../Control/ApiStackSymbols.h"
#include <map>
#include <filesystem>
#include <set>
#include <stdexcept>
#include "NetworkTrafficRead.h"
#include "../../../shared/ApiMonitorPlatform.h"
#include "../../../shared/evidence/BehaviorAnalysisEtwProvider.h"
#include "../../../shared/evidence/ApiSectionMapReturnFields.h"
#include "../../../shared/evidence/ApiThreadResumeFields.h"
#include "../../../shared/evidence/ApiProcessCreateFields.h"
#include "../../../shared/evidence/ApiNativeProcessCreateFields.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"

namespace Ksword::BehaviorAnalysis {
// receipt保留本次原来源；API封段后解除外部回调，raw-native异常事务仍借用同一writer补完。
struct CooperativeApiRetainedSources {
    ProjectStorage::Handle etwTarget; // 原ETW准入句柄，清退确认前不释放。
    std::optional<ks::r3::monitor::PassiveEtwSource> etw;
    std::optional<NetworkTrafficSession> network;
    std::optional<ApiTransferHandoff> handoff;
    bool etwComplete = true; // start前置false，stop返回后更新，不由worker退出推断。
    std::exception_ptr exception; // 原恢复异常独立保留。

    // 同步返回前解除外部通知及API/ETW/网络归档回调；原document/cancel须活到CleanupTerminal。
    // Handoff的冻结异常事务保留原raw-native写入能力，不经已销毁的采集栈回调补写API终段。
    void Seal() noexcept
    {
        if (network) network->SealCleanup();
        if (etw) etw->sealCleanup();
        if (handoff) handoff->DetachCallbacks();
    }
};

// 既有原worker显式恢复；某个来源异常不能跳过其它原来源的清退。
bool CooperativeApiReceipt::RetryCleanup()
{
    std::exception_ptr failure; // 完整保留首个异常，处理其它责任后重新交给调用端。
    const auto attempt = [&](auto&& operation) {
        try { operation(); }
        catch (...) { if (!failure) failure = std::current_exception(); }
    };
    if (capture.cleanup && !capture.cleanup->Complete())
        attempt([&] { capture.cleanup->Retry(); });
    if (retainedSources)
    {
        auto& sources = *retainedSources; // 本次原来源，不使用后来的草稿与目标。
        if (sources.handoff && !sources.handoff->CleanupComplete())
            attempt([&] { sources.handoff->Close("retained-cleanup-retry"); });
        if (sources.network && !sources.network->Receipt().cleanupConfirmed)
            attempt([&] { sources.network->SealCleanup(); sources.network->RetryCleanup(); });
        if (sources.etw && !sources.etwComplete)
            attempt([&] { sources.etwComplete = sources.etw->stop(); });
        sources.exception = failure;
    }
    if (failure) std::rethrow_exception(failure);
    return CleanupComplete();
}

// 仅真实确认位参加判断，恢复成功不追认首次失败、部分结果或归档缺口。
bool CooperativeApiReceipt::CleanupComplete() const noexcept
{
    if (capture.cleanup ? !capture.cleanup->Complete() :
        !capture.cleanupComplete && (capture.configPublished || capture.agentLoadAttempted || capture.started)) return false;
    if (!retainedSources) return true;
    const auto& sources = *retainedSources; // 已封存来源只由显式恢复修改。
    return sources.etwComplete && (!sources.network || sources.network->Receipt().cleanupConfirmed) &&
        (!sources.handoff || sources.handoff->CleanupComplete());
}

// 不可重试的原归档输入错误可以失败结束；活资源与原事件/Query/ACK必须仍全部归还。
bool CooperativeApiReceipt::CleanupTerminal() const noexcept
{
    if (capture.cleanup ? !capture.cleanup->Complete() :
        !capture.cleanupComplete && (capture.configPublished || capture.agentLoadAttempted || capture.started)) return false;
    if (!retainedSources) return true;
    const auto& sources = *retainedSources;
    return sources.etwComplete && (!sources.network || sources.network->Receipt().cleanupConfirmed) &&
        (!sources.handoff || sources.handoff->CleanupTerminal());
}

// 当前责任单独投影；Describe只复制原Handoff缓存，不读盘，也不改写首次lifecycle/API终段。
Evidence::JsonValue CooperativeApiReceipt::CleanupJson() const
{
    using V = Evidence::JsonValue;
    const auto* sources = retainedSources.get(); // 只读本次原来源缓存。
    return V::makeObject({{"complete", V::makeBool(CleanupComplete())},
        {"terminal", V::makeBool(CleanupTerminal())},
        {"terminalFailure", V::makeBool(CleanupTerminal() && !CleanupComplete())},
        {"archiveIncomplete", V::makeBool(CleanupTerminal() && !CleanupComplete())},
        {"api", capture.cleanup ? ApiCaptureCleanupJson(capture.cleanup->Read()) : V::makeNull()},
        {"etwComplete", V::makeBool(!sources || sources->etwComplete)},
        {"networkComplete", V::makeBool(!sources || !sources->network || sources->network->Receipt().cleanupConfirmed)},
        {"handoffComplete", V::makeBool(!sources || !sources->handoff || sources->handoff->CleanupComplete())},
        {"handoff", sources && sources->handoff ? sources->handoff->Describe() : V::makeNull()},
        {"exceptionPending", V::makeBool(sources && sources->exception != nullptr)}});
}

namespace {

namespace Monitor = ks::winapi_monitor;
namespace Etw = ks::r3::monitor;
namespace AgentEtw = ks::behavior_analysis::etw;
namespace Archive = ks::cli::behavior_analysis::archive;
using namespace ProjectStorage;
constexpr std::size_t kApiBatchPackets = 2048; // 普通批次有界合并；创建/转移返回仍立即严格提交。
constexpr ULONGLONG kApiBatchMs = 1000; // 低频活动的待提交窗口。
constexpr std::size_t kApiBatchByteBudget = 2 * 1024 * 1024; // 同一批含原包及实际元数据，不限制总业务量。

// 输入四项Raw配置及其键名/内置名单，输出完整UTF8归档文本；转换和真实容量失败抛出，不伪造空值。
std::string Utf8(const std::wstring& text)
{
    std::string output; // 按块追加完整结果，空输入自然保留显式空串。
    std::size_t offset = 0; // 已转换的UTF16单元数，避免整值收窄到平台int。
    while (offset < text.size())
    {
        auto count = (std::min)(text.size() - offset, std::size_t{65536}); // 转换块不是总长度门槛。
        const auto last = text[offset + count - 1]; // 跨块代理对必须一起交给系统转换器。
        if (offset + count < text.size() && last >= 0xd800 && last <= 0xdbff) --count;
        const auto length = static_cast<int>(count); // 单块真实长度可由Win32 int表达。
        const auto bytes = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
            text.data() + offset, length, nullptr, 0, nullptr, nullptr);
        if (!bytes)
        {
            const auto error = ::GetLastError(); // 错误在其它调用前保存，不能返回空串冒充成功。
            throw std::system_error(static_cast<int>(error ? error : ERROR_NO_UNICODE_TRANSLATION),
                std::system_category(), "Raw archive UTF8 size");
        }
        if (static_cast<std::size_t>(bytes) > output.max_size() - output.size())
            throw std::length_error("Raw archive UTF8 exceeds container capacity");
        const auto start = output.size(); // 本块输出位置，分配失败沿原采集异常出口传播。
        output.resize(start + static_cast<std::size_t>(bytes));
        if (::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data() + offset, length,
            output.data() + start, bytes, nullptr, nullptr) != bytes)
        {
            const auto error = ::GetLastError();
            throw std::system_error(static_cast<int>(error ? error : ERROR_NO_UNICODE_TRANSLATION),
                std::system_category(), "Raw archive UTF8 conversion");
        }
        offset += count; // count不超过剩余长度，累计不会回绕。
    }
    return output;
}

// 由本端正式程序的映像路径派生，不接收外部提供的 DLL 路径。
std::wstring ResidentAgentPath()
{
    std::wstring path(32768, L'\0'); // Win32 映像绝对路径缓冲。
    const auto length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size())); // 实际字符数。
    if (!length || length >= path.size()) {
        return {};
    }
    path.resize(length);
    return Monitor::platformDirectory(path) + L"\\APIMonitor_x64.dll";
}

// 按实际项目、采样修订、管道会话和本次CaptureRequest生成冻结计划；选项仅声明请求，不代替Hook覆盖回执。
JsonValue ApiPlan(const ProjectInfo& project, const SampleRecord& sample, const CooperativeApiRequest& target,
    std::string_view epoch, std::uint64_t session, const Rules::ApiPresetDatabase& database,
    const std::optional<Evidence::CapturedProcessImage>& image, const Monitor::CaptureRequest& captureRequest,
    const SamplingEnvironment* environment, bool multiProcess)
{
    JsonObject fields{{"kind", Text(kApiFollowPlanKind)}, {kApiFollowCheckpointField, JsonValue::makeBool(true)},
        {"archiveSource", Text("cooperative-pipe")}, {"projectId", Text(project.projectId)},
        {"session", Object({{"id", Text(sample.info.sampleId)}, {"epoch", Text(epoch)}})},
        {"sourceEpoch", Text(epoch)}, {"revisionId", Text(sample.info.revisionId)},
        {"snapshotId", Text(sample.info.snapshotId)}, {"revisionHash", Text(sample.revisionHash)},
        {"configSemanticHash", Text(sample.configSemanticHash)}, {"durationMs", JsonValue::makeUInt(target.durationMs)},
        {"readerPid", JsonValue::makeUInt(target.pid)}, {"readerCreation100ns", Number(target.creationFileTime)},
         {"sessionIdentity", Number(session)}, {"processImage", Evidence::CapturedProcessImageDocument(image, true)}};
    if (environment) fields.emplace_back("samplingEnvironment", SamplingEnvironmentDocument(*environment));
    JsonObject rawOptions; // 保存实际交给INI发布器的五项原值；该历史字段名不把调用栈限为Raw。
    for (const auto* key : {L"enable_raw_fallback", L"raw_use_default_denylist", L"raw_modules", L"raw_denylist", L"capture_call_stack"})
    {
        rawOptions.emplace_back(Utf8(key), Text(Utf8(captureRequest.options.at(key))));
    }
    // 智能筛选名单与用户额外黑名单分开冻结；内置原文供未来读档解释，不写入用户raw_denylist。
    fields.emplace_back("rawCapture", Object({
        {"requestedIniOptions", Object(std::move(rawOptions))},
        {"builtinDenyList", Text(Utf8(Monitor::kDefaultRawHookDenyList))},
        {"filterScope", Text("raw-fallback-only")}
    }));
    if (target.mode == ApiCaptureMode::ExplicitAttachment) {
        fields.emplace_back("captureMode", Text("explicit-r3-attachment"));
    }
    if (multiProcess)
    {
        // 手动追加与自动发现均可接入多来源；原包身份仍逐条来自各自核验过的Agent管道。
        fields.emplace_back("multiProcessApi", JsonValue::makeBool(true));
    }
    if (target.autoTransfer)
    {
        // 自动接管选项保留原触发范围，不因手动多目标归档而启用自动发现。
        fields.emplace_back("holdBreakpointExceptions", JsonValue::makeBool(target.holdBreakpointExceptions));
        fields.emplace_back("captureKernelThreads", JsonValue::makeBool(target.captureKernelThreads));
    }
    if (!database.presetSet.empty()) {
        fields.emplace_back("rulePresetSet", Text(database.presetSet)); // 同一次采样的每段使用同一版本。
        fields.emplace_back("ruleSourceSha256", Text(database.sourceSha256)); // 与实际解析字节对应。
    }
    if (target.captureAgentEtw) {
        fields.emplace_back("mixedEtw", JsonValue::makeBool(true));
    }
    return Object(std::move(fields));
}

// 将本批普通包按连续源序号写入。空包批次只用于真实管道的终段。
ProjectResult CommitApiPackets(ProjectDocument& document, const SampleInfo& sample, const JsonValue& plan,
    std::span<const Monitor::ApiMonitorEventPacket> packets, std::span<const std::uint64_t> creations,
    const std::map<std::pair<DWORD, std::uint64_t>, std::optional<Evidence::CapturedProcessImage>>& images,
    std::span<const Evidence::ApiStackNamesPtr> stackNames, std::span<const JsonValue> mappingLifecycleReceipts,
    bool multiProcess, const JsonValue& end,
    ProjectApiCheckpoint& checkpoint, Archive::RawEvidenceReceipt& receipt)
{
    if (packets.size() != creations.size() || packets.size() != stackNames.size() ||
        packets.size() != mappingLifecycleReceipts.size())
    {
        return Failure(ProjectError::InvalidArgument, "apiPacketIdentityCount");
    }
    std::vector<std::string> metadata; // 原包的元数据由本次调用持有至读回完成。
    metadata.reserve(packets.size());
    std::vector<Archive::RawEvidenceInput> records; // 借用计划、元数据和未改写的原包字节。
    records.reserve(packets.size() + 2);
    records.push_back({{}, {}, &plan});
    auto sequence = checkpoint.lastSourceSequence; // 源序与封装序列使用各自坐标。
    std::set<std::pair<DWORD, std::uint64_t>> detailed; // 本批已写过进程详情的实例，每批每个进程只写一次。
    for (std::size_t index = 0; index < packets.size(); ++index) {
        const auto& packet = packets[index]; // 同一位置的原包与核验过的来源创建时间共同冻结。
        JsonObject identity{{"kind", Text(kApiFollowPacketKind)},
            {"sourceSequence", Number(++sequence)}, {"readerCreation100ns", Number(creations[index])}};
        // 名称来自同一强实例的采集缓存，不在逐包归档路径查询PID或进程句柄。
        const auto image = images.find({packet.pid, creations[index]}); // 原核验阶段冻结的可空资料。
        if (image != images.end() && image->second)
        {
            identity.emplace_back("processImage",
                Evidence::CapturedProcessImageDocument(image->second, detailed.insert(image->first).second));
        }
        // 创建目标资料来自原准入缓存；即使子对象没有API调用，也随父创建事件保留。
        const auto created = Evidence::ReadApiProcessCreateFields(packet); // 同包返回的子进程强身份。
        const auto nativeCreated = Evidence::ReadApiNativeProcessCreateFields(packet); // 独立ANPC1原NT输出。
        if (nativeCreated && (nativeCreated->flags & Evidence::NativeCreateTargetProcess))
        {
            const auto child = images.find({nativeCreated->targetPid, nativeCreated->targetCreationFileTime}); // 同代次缓存。
            if (child != images.end() && child->second)
            {
                identity.emplace_back("targetProcessImage", Evidence::CapturedProcessImageDocument(child->second, true));
            }
        }
        if (created && (created->flags & Evidence::ApiProcessCreateTargetIdentity))
        {
            const auto child = images.find({created->targetPid, created->targetCreationFileTime}); // 禁止仅按PID取名。
            if (child != images.end() && child->second)
            {
                identity.emplace_back("targetProcessImage", Evidence::CapturedProcessImageDocument(child->second, true));
            }
        }
        if (multiProcess)
        {
            identity.emplace_back("readerPid", JsonValue::makeUInt(packet.pid));
            identity.emplace_back("sessionIdentity", Number(packet.sessionIdentity));
        }
        if (stackNames[index])
        {
            identity.emplace_back("stackNames", Evidence::ApiStackNamesDocument(stackNames[index]));
        }
        if (!mappingLifecycleReceipts[index].isNull())
        {
            identity.emplace_back("mappingLifecycleReceipt", mappingLifecycleReceipts[index]);
        }
        metadata.push_back(Evidence::WriteJson(Object(std::move(identity))));
        records.push_back({metadata.back(), {reinterpret_cast<const char*>(&packet), sizeof(packet)}});
    }
    if (!end.isNull()) {
        records.push_back({{}, {}, &end});
    }
    return CommitApiCheckpoint(document, sample.sampleId, records, checkpoint, receipt);
}

// 用本次冻结的项目采样和 ETW 来源创建兼容的 Stored 计划。
JsonValue AgentEtwPlan(const SampleRecord& sample, const CooperativeApiRequest& target, std::string_view epoch,
    const Etw::PassiveEtwStatus& status, const Etw::PassiveEtwOptions& options)
{
    JsonArray filters; // 来源实际生效的报头PID筛选，不把根创建时间套到子来源事件上。
    for (const auto pid : status.headerPidFilters)
    {
        filters.push_back(JsonValue::makeUInt(pid));
    }
    JsonArray providers; // 与单一会话覆盖记录关联的真实Provider目录，逐条原始事件仍保留自身GUID。
    for (const auto& provider : options.providers)
    {
        if (!provider.enabled)
        {
            continue;
        }
        auto guid = Etw::GuidToString(provider.providerGuid); // 归档UUID沿原规范小写且不带大括号。
        std::string text;
        for (std::size_t index = 1; index + 1 < guid.size(); ++index)
        {
            const auto ch = guid[index]; // Provider GUID只有ASCII字符。
            text.push_back(static_cast<char>(ch >= L'A' && ch <= L'F' ? ch + (L'a' - L'A') : ch));
        }
        providers.push_back(Text(text));
    }
    auto plan = Object({{"kind", Text("etw-capture-plan-v1")}, {"backend", Text("r3")},
        {"session", Object({{"id", Text(sample.info.sampleId)}, {"epoch", Text(epoch)}})},
        {"sourceEpoch", Text(status.sourceEpoch)}, {"revisionId", Text(sample.info.revisionId)},
        {"snapshotId", Text(sample.info.snapshotId)}, {"revisionHash", Text(sample.revisionHash)},
        {"configSemanticHash", Text(sample.configSemanticHash)}, {"providerId", Text(AgentEtw::kProviderId)},
        {"providerIds", JsonValue::makeArray(std::move(providers))}, {"coverageScope", Text("session")},
        {"headerPid", JsonValue::makeUInt(target.pid)}, {"processCreationFileTime", Number(target.creationFileTime)},
        {"headerPidFilters", JsonValue::makeArray(std::move(filters))},
        {"targetScope", Text("authorized-instance-header-windows")},
        {"protectionProfile", Text(Detection::WerDiagCfgManifestProfile)},
        {"segmented", JsonValue::makeBool(true)},
        {"durationMs", JsonValue::makeUInt(target.durationMs)}, {"headerRole", Text("record-context")},
        {"sourceClock", Text("filetime-100ns")}, {"receiveClock", Text("local-qpc")},
        {"maxRecords", JsonValue::makeUInt(static_cast<std::uint32_t>(options.maxQueuedRecords))},
        {"maxPayloadBytes", JsonValue::makeUInt(static_cast<std::uint32_t>(options.maxPayloadBytes))},
        {"mixedEtw", JsonValue::makeBool(true)}});
    if (Detection::HasProcessMitigationProvider(plan)) {
        auto fields = *plan.asObject();
        fields.emplace_back("processMitigationProfile", Text(Detection::ProcessMitigationProfile));
        plan = JsonValue::makeObject(std::move(fields));
    }
    return plan;
}

} // namespace

bool CooperativeEtwReceipt::Incomplete() const noexcept
{
    const auto& native = source.native; // 队列和原生丢失分别判为缺口。
    return !setup || !started || !stopped || !archiveStatus || !checkpointStatus || !raw.flushed ||
        // 合法空区间也必须有已核验终段、已知损失和完整清退；不能仅因没有观察而把采集判失败。
        source.state != Etw::PassiveEtwState::Stopped || !native.statisticsKnown ||
        !native.processCompleted || native.processStatus != ERROR_SUCCESS || native.tailDeliveryUnconfirmed ||
        native.callbackFailed || native.eventsLost || native.logBuffersLost || native.realTimeBuffersLost ||
        source.queueDropped || source.payloadTruncated || source.malformedPayload || source.payloadLayoutUnknown ||
        !finalSegment || scopeUnknown || scopeIdentityFailures || scopeFiltered > source.enqueued ||
        scopeUnknown > source.enqueued - scopeFiltered ||
        archivedObservations != source.enqueued - scopeFiltered - scopeUnknown ||
        std::any_of(native.providers.begin(), native.providers.end(), [](const auto& provider) {
            return provider.status != ERROR_SUCCESS;
        }); // 部分Provider不可用保留不完整状态，已成功来源仍可正常封段和回放。
}

bool CooperativeApiReceipt::Incomplete() const noexcept
{
    // API成功不能覆盖同一采样的未清退资源、未写入包、规则失败或显式配套ETW缺口。
    // 网络/递归接管由各自所有者完成清退后折入capture.code，保留其独立详细回执，不在这里重查。
    return !CleanupComplete() || failureStage || !sampleStatus || !agentPathAvailable || capture.code != 0 || !capture.started ||
        !capture.cleanupComplete || !archiveStatus || !archive.flushed || !committedSegments ||
        archivedPackets != ordinaryPackets || omittedClues || rules.failed || rules.evaluationPending || !coverageArchiveStatus ||
        !coverageArchiveSealed || (etw && etw->Incomplete()) ||
        (imageIntegrityRequested && (imageIntegrityExitCode != 0 || imageFollowIncomplete));
}

// 输入本轮独立ETW终态；输出完整阶段和原生来源，历史回放不查询当前PID或新会话。
Evidence::JsonValue ApiCaptureEtwJson(const std::optional<CooperativeEtwReceipt>& receipt)
{
    if (!receipt)
    {
        return JsonValue::makeNull();
    }
    const auto result = [](const ProjectResult& status) { // 每个阶段保留自己的失败码和错误位置。
        return Object({{"ok", JsonValue::makeBool(static_cast<bool>(status))},
            {"error", Text(ProjectErrorName(status.error))}, {"detail", Text(status.detail)},
            {"nativeError", JsonValue::makeUInt(status.nativeError)}});
    };
    const auto& etw = *receipt; // 只借用同一次采集已清退的来源和已发布检查点。
    return Object({{"receiptAvailable", JsonValue::makeBool(true)}, {"source", EtwSourceReceipt(etw.source)},
        {"setup", result(etw.setup)}, {"started", JsonValue::makeBool(etw.started)},
        {"stopped", JsonValue::makeBool(etw.stopped)}, {"archive", result(etw.archiveStatus)},
        {"checkpoint", result(etw.checkpointStatus)}, {"flushed", JsonValue::makeBool(etw.raw.flushed.has_value())},
        {"segmentOrdinal", Number(etw.segmentOrdinal)}, {"archivedObservations", Number(etw.archivedObservations)},
        {"scopeFiltered", Number(etw.scopeFiltered)}, {"scopeUnknown", Number(etw.scopeUnknown)},
        {"scopeRejected", Number(etw.scopeFiltered + etw.scopeUnknown)},
        {"scopeIdentityFailures", Number(etw.scopeIdentityFailures)},
        {"targetScope", Text("authorized-instance-header-windows")},
        {"targetScopeSnapshot", etw.targetScopeSnapshot},
        {"finalSegment", JsonValue::makeBool(etw.finalSegment)},
        {"published", etw.published},
        {"incomplete", JsonValue::makeBool(etw.Incomplete())}});
}

Evidence::JsonValue ApiCaptureProcessExitJson(const ks::winapi_monitor::CaptureProcess& process)
{
    // 码值只说明已退出原对象的返回状态；不能单凭数值认定异常来源或是否由外部TerminateProcess造成。
    return Object({
        {"pid", JsonValue::makeUInt(process.pid)},
        {"creationFileTime", Number(process.creation)},
        {"exited", JsonValue::makeBool(process.exited)},
        {"exitCode", process.exited && process.exitCode ? JsonValue::makeUInt(*process.exitCode) : JsonValue::makeNull()},
        {"queryError", process.exitCodeError ? JsonValue::makeUInt(process.exitCodeError) : JsonValue::makeNull()}
    });
}

Evidence::JsonValue ApiCaptureTerminationJson(const Monitor::CaptureProcess& process)
{
    // 退出确认意味着该原对象不再有活动Hook；不据此补齐覆盖修订、正常EOF或成功卸钩ACK。
    return Object({
        {"pid", JsonValue::makeUInt(process.pid)},
        {"creationFileTime", Number(process.creation)},
        {"basis", Text(process.TerminationBasis())},
        {"hooksRemoved", JsonValue::makeBool(process.removed)},
        {"processExited", JsonValue::makeBool(process.exited)},
        {"hooksInactive", JsonValue::makeBool(process.HooksInactive())},
        {"connected", JsonValue::makeBool(process.connected)},
        {"pipeDisconnected", JsonValue::makeBool(process.pipeDisconnected)},
        {"cleanPipeEof", JsonValue::makeBool(process.cleanPipeEof)},
        {"cleanupSettled", JsonValue::makeBool(process.CleanupSettled())}
    });
}

Evidence::JsonValue ApiCaptureCleanupJson(const Monitor::CaptureCleanupStatus& status)
{
    const auto wide = [](const std::wstring& value) { // 路径和错误原文按UTF-8保存，转换失败明确为null。
        if (value.empty()) return Text("");
        const auto size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
        if (!size) return JsonValue::makeNull();
        std::string encoded(size, '\0'); // 原文UTF-8字节，不经本地代码页截断。
        if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), encoded.data(), size, nullptr, nullptr))
            return JsonValue::makeNull();
        return Text(encoded);
    };
    Evidence::JsonArray errors; // 本次恢复错误原文，与首次失败分开。
    for (const auto& error : status.errors) errors.push_back(wide(error));
    Evidence::JsonArray processes; // 原reader的当前停钩、EOF及强对象退出事实。
    for (const auto& process : status.processes)
    {
        processes.push_back(Object({{"pid", JsonValue::makeUInt(process.pid)},
            {"creationFileTime", Number(process.creation)}, {"sessionIdentity", Number(process.session)},
            {"readerAvailable", JsonValue::makeBool(process.readerAvailable)},
            {"hooksRemoved", JsonValue::makeBool(process.removed)},
            {"cleanPipeEof", JsonValue::makeBool(process.cleanPipeEof)},
            {"pipeError", JsonValue::makeUInt(process.pipeError)},
            {"targetExit", ApiCaptureProcessExitJson(process)},
            {"termination", ApiCaptureTerminationJson(process)}}));
    }
    return Object({{"sessionId", wide(status.sessionId)}, {"attempts", Number(status.attempts)},
        {"complete", JsonValue::makeBool(status.complete)}, {"stopMarkerWritten", JsonValue::makeBool(status.stopWritten)},
        {"latePacketsExcludedFromArchive", Number(status.latePackets)},
        {"brokerTransferPending", JsonValue::makeBool(status.brokerTransferPending)},
        {"exceptionPending", JsonValue::makeBool(status.exception != nullptr)},
        {"errors", JsonValue::makeArray(std::move(errors))}, {"processes", JsonValue::makeArray(std::move(processes))}});
}

namespace {
Evidence::JsonValue ApiCaptureWorkerTimingJson(const CooperativeApiReceipt& receipt)
{
    JsonArray intervals;
    const auto append = [&](const char* name, const Monitor::CaptureIntervalTiming& timing) {
        intervals.push_back(Object({{"stage", Text(name)}, {"calls", Number(timing.calls)},
            {"totalMs", Number(timing.totalMs)}, {"maxMs", Number(timing.maxMs)},
            {"maxBegin100ns", timing.calls ? Number(timing.maxBegin100ns) : JsonValue::makeNull()},
            {"maxEnd100ns", timing.calls ? Number(timing.maxEnd100ns) : JsonValue::makeNull()}}));
    };
    constexpr const char* captureStages[]{"control-poll", "scope-publication", "pipe-dispatch", "resident-poll"};
    constexpr const char* archiveStages[]{"coverage-archive", "stack-symbols", "api-archive", "api-derived"};
    for (std::size_t i = 0; i < receipt.workerTiming.size(); ++i) {
        append(captureStages[i], receipt.capture.workerTiming[i]);
        append(archiveStages[i], receipt.workerTiming[i]);
    }
    constexpr const char* residentStages[]{"resident-pending-commit", "resident-memory-borrow", "resident-image-capture",
        "resident-capture-service", "resident-description"};
    for (std::size_t i = 0; i < receipt.residentTiming.size(); ++i) append(residentStages[i], receipt.residentTiming[i]);
    constexpr const char* derivedStages[]{"api-derived-files", "api-derived-candidates", "api-derived-rules", "api-derived-notify"};
    for (std::size_t i = 0; i < receipt.derivedTiming.size(); ++i) append(derivedStages[i], receipt.derivedTiming[i]);
    return Object({{"kind", Text("api-capture-worker-timing-v1")},
        {"measurement", Text("inclusive-monotonic-elapsed-ms; FILETIME-only-correlates-longest-call")},
        {"intervals", JsonValue::makeArray(std::move(intervals))}});
}
}

Evidence::JsonValue ApiCaptureLifecycleJson(const CooperativeApiReceipt& receipt)
{
    const auto& capture = receipt.capture;
    const auto found = std::find_if(capture.processes.begin(), capture.processes.end(), [&](const auto& process) {
        return process.pid == receipt.requestedTarget.pid && process.creation == receipt.requestedTarget.creationFileTime;
    });
    const auto* root = found == capture.processes.end() ? nullptr : &*found;
    const char* outcome = receipt.cancelledBeforeStart ? "cancelled-before-start" :
        receipt.workerException ? "worker-exception" :
        receipt.failureStage && std::string_view(receipt.failureStage) == "api-agent-path-unavailable" ? "agent-path-unavailable" :
        receipt.failureStage ? "worker-failed" : !receipt.sampleStatus ? "sample-failed" :
        !receipt.agentPathAvailable ? "agent-path-unavailable" :
        capture.cancelled ? (capture.started ? "cancelled-after-ready" : "cancelled-before-ready") :
        root && root->exited ? (capture.started ? "target-exited" : "target-exited-before-ready") :
        !capture.started ? (capture.agentLoadAttempted && !capture.agentModuleVerified ? "agent-load-failed" :
            capture.agentModuleVerified || capture.reusedResident ? "ready-failed" : "admission-failed") :
        capture.completedInterval ? "duration-elapsed" : "capture-ended";
    return Object({{"outcome", Text(outcome)},
        {"pid", receipt.requestedTarget.pid ? JsonValue::makeUInt(receipt.requestedTarget.pid) : JsonValue::makeNull()},
        {"creationFileTime", receipt.requestedTarget.creationFileTime ? Number(receipt.requestedTarget.creationFileTime) : JsonValue::makeNull()},
        {"identityVerified", JsonValue::makeBool(capture.attachmentIdentityVerified || (capture.startup &&
            capture.startup->pid == receipt.requestedTarget.pid &&
            capture.startup->creationFileTime == receipt.requestedTarget.creationFileTime))},
        {"failureStage", receipt.failureStage ? Text(receipt.failureStage) : JsonValue::makeNull()},
        {"failureError", receipt.failureError ? JsonValue::makeUInt(receipt.failureError) : JsonValue::makeNull()},
        {"workerException", JsonValue::makeBool(receipt.workerException)},
        {"cancelled", JsonValue::makeBool(capture.cancelled)}, {"ready", JsonValue::makeBool(capture.started)},
        {"startup", ApiCaptureStartupJson(capture.startup)},
        {"coverageArchive", receipt.coverageArchive},
        {"workerTiming", ApiCaptureWorkerTimingJson(receipt)},
        {"targetExit", root ? ApiCaptureProcessExitJson(*root) : JsonValue::makeNull()},
        {"termination", root ? ApiCaptureTerminationJson(*root) : JsonValue::makeNull()},
        {"cleanupComplete", JsonValue::makeBool(capture.cleanupComplete)},
        {"stopMarkerWritten", JsonValue::makeBool(capture.stopWritten)},
        {"hooksRemoved", root && root->connected ? JsonValue::makeBool(root->removed) : JsonValue::makeNull()},
        {"cleanPipeEof", root && root->connected ? JsonValue::makeBool(root->cleanPipeEof) : JsonValue::makeNull()}});
}

Evidence::JsonValue ApiCaptureStartupJson(const std::optional<ks::winapi_monitor::CaptureStartupProgress>& startup)
{
    if (!startup)
    {
        return JsonValue::makeNull(); // 准入之前失败，没有到达任何实例核验阶段。
    }
    const auto& progress = *startup; // 只投影同一控制器冻结的启动值。
    return Object({
        {"stage", Text(Monitor::CaptureStartupStageName(progress.stage))},
        {"pid", JsonValue::makeUInt(progress.pid)},
        {"creationFileTime", Number(progress.creationFileTime)},
        {"elapsedMs", Number(progress.elapsedMs)},
        {"utc100ns", Number(progress.utc100ns)},
        {"qpc", progress.qpc ? Number(progress.qpc) : JsonValue::makeNull()},
        {"qpcFrequency", progress.qpcFrequency ? Number(progress.qpcFrequency) : JsonValue::makeNull()},
        {"sessionIdentity", progress.session ? Number(progress.session) : JsonValue::makeNull()},
        {"coverageRevision", progress.coverageRevision ? Number(progress.coverageRevision) : JsonValue::makeNull()},
        {"attachmentIdentityVerified", JsonValue::makeBool(progress.attachmentIdentityVerified)},
        {"agentLoadAttempted", JsonValue::makeBool(progress.agentLoadAttempted)},
        {"agentModuleVerified", JsonValue::makeBool(progress.agentModuleVerified)},
        {"reusedResident", JsonValue::makeBool(progress.reusedResident)},
        {"configPublished", JsonValue::makeBool(progress.configPublished)}
    });
}

// 网络与API共用原sample，回执保留弱PID线索边界及独立来源/归档/清退结果。
Evidence::JsonValue ApiCaptureNetworkJson(const std::optional<NetworkTrafficCaptureReceipt>& network)
{
    if (!network)
    {
        return JsonValue::makeNull();
    }
    const auto& receipt = *network; // 原worker当前已发布的网络结果，cleanupConfirmed仅在真实清退后成立。
    // 显式请求与已发布来源分开呈现；无回执值及非法枚举不能默认为Raw Socket。
    const auto backend = !receipt.requestedBackend ? JsonValue::makeNull() :
        *receipt.requestedBackend == NetworkTrafficBackend::RawSocket ? Text("raw-socket") :
        *receipt.requestedBackend == NetworkTrafficBackend::ExistingWfp ? Text("existing-wfp") : Text("invalid");
    JsonArray diagnostics; // 完整源诊断，不查询当前抓包服务补值。
    for (const auto& diagnostic : receipt.diagnostics)
    {
        diagnostics.push_back(Text(diagnostic));
    }
    JsonArray targets; // 原归档同步保存的强实例采集窗口，不给逐包PID线索补造创建身份。
    for (const auto& window : receipt.targets)
    {
        targets.push_back(Object({{"pid", JsonValue::makeUInt(window.pid)},
            {"creationFileTime", Number(window.creationFileTime)}, {"startUtc", Number(window.startUtc)},
            {"endUtc", window.endUtc ? Number(window.endUtc) : JsonValue::makeNull()},
            {"root", JsonValue::makeBool(window.root)}, {"endReason", Text(window.endReason)},
            {"processImage", Evidence::CapturedProcessImageDocument(window.processImage)}}));
    }
    // 本段损失只从最后成功检查点取值；来源观测累计与本段已归档增量分别保留。
    const auto& loss = receipt.checkpoint.loss; // 原网络读侧已核验的损失及计数饱和位。
    const auto publishedLoss = receipt.checkpoint.ordinal ? Object({
        {"queueDropped", Number(loss.queueDropped)},
        {"sourceLost", Number(loss.sourceLost)},
        {"sourceLossUnquantified", JsonValue::makeBool(loss.sourceLossUnquantified)},
        {"queueCounterSaturated", JsonValue::makeBool(loss.queueCounterSaturated)},
        {"sourceCounterSaturated", JsonValue::makeBool(loss.sourceCounterSaturated)}}) :
        JsonValue::makeNull();
    // 网络检查点自带独立序号及摘要，实时消费者不必误用API段号或等结束后扫描目录。
    const auto published = receipt.checkpoint.ordinal ? Object({
        {"stream", Text("raw-network")}, {"segmentOrdinal", Number(receipt.checkpoint.ordinal)},
        {"sourceId", Text(receipt.checkpoint.source.sourceId)},
        {"clockId", Text(receipt.checkpoint.source.clockId)},
        {"lastRawSequence", Number(receipt.checkpoint.lastSequence)},
        {"endOffset", Number(receipt.checkpoint.endOffset)}, {"sha256", Text(receipt.checkpoint.sha256)},
        {"loss", publishedLoss}}) :
        JsonValue::makeNull();
    return Object({
        {"requestedBackend", backend},
        {"status", Text(ProjectErrorName(receipt.status.error))},
        {"detail", Text(receipt.status.detail)},
        {"win32Error", JsonValue::makeUInt(receipt.status.nativeError)},
        {"reason", Text(receipt.reason)},
        {"sourceReady", JsonValue::makeBool(receipt.sourceReady)},
        // 网络初始化与已归档字节分别回读；零包不能被API采集成功或Ready提升为流量能力证明。
        {"trafficObserved", JsonValue::makeBool(receipt.HasCapturedTraffic())},
        {"sourceLossUnquantified", JsonValue::makeBool(true)},
        {"cleanupConfirmed", JsonValue::makeBool(receipt.cleanupConfirmed)},
        {"packets", Number(receipt.packets)},
        {"capturedBytes", Number(receipt.capturedBytes)},
        {"preFilteredPackets", Number(receipt.preFilteredPackets)},
        {"scopeFiltered", Number(receipt.scopeFilteredPackets)},
        {"scopeUnknown", Number(receipt.scopeUnknownPackets)},
        {"scopeRejected", Number(receipt.scopeFilteredPackets + receipt.scopeUnknownPackets)},
        {"scopeIdentityFailures", Number(receipt.scopeIdentityFailures)},
        {"targetScopeSnapshot", receipt.targetScopeSnapshot},
        {"queueDropped", Number(receipt.queueDropped)},
        {"sourceGap", Number(receipt.sourceGap)},
        {"unsupportedPackets", Number(receipt.unsupportedPackets)},
        {"segmentOrdinal", Number(receipt.checkpoint.ordinal)},
        {"published", published},
        {"targetScope", Text(!receipt.targetScopeSnapshot.isNull() ? "authorized-instance-header-windows" :
            receipt.targets.size() > 1 ? "registered-process-pid-hints" : "root-process-pid-hints")},
        {"targets", JsonValue::makeArray(std::move(targets))},
        {"eventTimeProcessIdentity", JsonValue::makeNull()},
        {"coverage", Text("unknown")},
        {"diagnostics", JsonValue::makeArray(std::move(diagnostics))}
    });
}

CooperativeApiReceipt CaptureCooperativeApi(ProjectDocument& document, const CooperativeApiRequest& target,
    const std::atomic_bool& cancel, const CooperativeApiReady& onReady, const CooperativeApiCommitted& onCommitted,
    const CooperativeApiTransferCommitted& onTransfers, const CooperativeApiStartup& onStartup,
    const CooperativeApiControlPoll& onControl, CooperativeApiReceipt* retainedReceipt)
{
    CooperativeApiReceipt local; // 兼容旧同步入口；持久接收槽在原生启动之前接收所有权。
    auto& out = retainedReceipt ? *retainedReceipt : local;
    out.capture.cleanupComplete = true; // 任何准入/初始化失败发生前都尚无原API责任。
    out.retainedSources = std::make_shared<CooperativeApiRetainedSources>();
    auto& sources = *out.retainedSources; // 任何后续结果复制/投影失败均不释放原来源。
    out.requestedTarget = {target.pid, target.creationFileTime};
    const auto failWorker = [&](const char* stage, DWORD error = ERROR_GEN_FAILURE) {
        if (!out.failureStage) { out.failureStage = stage; out.failureError = error; }
    };
    // 输入当前异常所属阶段；只保存首个异常，不分配诊断字符串，也不改变首次采集回执。
    const auto recordException = [&](const char* stage) noexcept {
        out.workerException = true;
        failWorker(stage);
        if (!sources.exception) sources.exception = std::current_exception();
    };
    std::uint64_t receivedClues = 0; // 异常返回也保留已接收但未提交的线索差额。
    try
    {
    if (cancel.load())
    {
        out.cancelledBeforeStart = true;
        out.capture.cancelled = true;
        out.capture.code = 6;
        out.capture.cleanupComplete = true; // 尚未发布配置或启动任何来源。
        out.sampleStatus = Failure(ProjectError::IoError, "apiCancelledBeforeStart", ERROR_CANCELLED);
        return out;
    }
    if (target.pid <= 4 || target.pid == GetCurrentProcessId() || !target.creationFileTime ||
        (target.boundSampleId.empty() && target.title.empty()) ||
        (!target.boundSampleId.empty() && target.captureAgentEtw) ||
        (target.holdBreakpointExceptions && !target.autoTransfer)) {
        out.sampleStatus = {ProjectError::InvalidArgument, ERROR_INVALID_PARAMETER, "cooperativeApiTarget"};
        return out;
    }

    Monitor::CaptureRequest request; // 显式附加仅用原 R3 装载器，不配置 R0、子进程或行为改写。
    request.options = FreezeApiRawCaptureOptions(target.rawOptions); // 根实际发布值亦供ApiPlan与所有递归Agent继承。
    request.captureCreatedProcessImages = true; // 复用原来源首次准入，为同包创建目标冻结名称；不授予子对象监控资格。
    request.agentPath = ResidentAgentPath();
    out.agentPathAvailable = !request.agentPath.empty();
    if (!out.agentPathAvailable) {
        failWorker("api-agent-path-unavailable", ERROR_FILE_NOT_FOUND);
        return out;
    }
    request.pid = target.pid;
    if (target.mode == ApiCaptureMode::ExplicitAttachment) {
        request.attachCreationFileTime = target.creationFileTime;
        request.attachConfirmed = true; // 仅显式附加封装完成授权准入后选择此模式。
        request.strictReadOnlyObservation = true;
    } else {
        request.residentCreationFileTime = target.creationFileTime;
    }
    request.durationMs = target.durationMs;
    request.eventLimit = 0; // 由项目端分段归档，不重复缓存旧展示数据。
    ApiTransferHandoff* activeHandoff = nullptr; // 仅借用稍后创建的服务，Ready回调不拥有其生命周期。
    auto targetControl = target.transferControl ? target.transferControl :
        (target.initialTarget ? std::make_shared<ApiTransferControl>() : std::shared_ptr<ApiTransferControl>{});
    const bool multiProcess = target.autoTransfer || targetControl; // 与实际handoff接纳能力一致，采样开始时冻结。
    const bool rootHasProcessScope = !target.initialTarget ||
        (target.initialTarget->kind != ApiTargetKind::Thread && target.initialTarget->kind != ApiTargetKind::Shellcode);
    out.imageIntegrityRequested = target.mode == ApiCaptureMode::ExplicitAttachment &&
        rootHasProcessScope && target.boundSampleId.empty();
    // 配套来源只消费原准入句柄冻结的值；普通API采集不承担额外的范围账开销。
    const auto captureScope = target.captureAgentEtw || target.networkTraffic || targetControl || target.autoTransfer || out.imageIntegrityRequested ?
        std::make_shared<CaptureTargetScope>() : std::shared_ptr<CaptureTargetScope>{};
    if (captureScope) request.threadScope = captureScope->AgentScope(target.pid, target.creationFileTime);
    request.retainProcessImageReadAccess = out.imageIntegrityRequested;
    bool initialSubmitted = false; // 初始目标只在真实根Ready后提交一次，同一原writer消费。
    std::uint64_t rootSession = 0; // 根Agent真实会话，子来源先有普通包时仍由它生成稳定段首计划。
    std::optional<ULONGLONG> readyAt; // 整条转移链沿根来源真实Ready计时，根退出不重新计时。
    bool workerCallbacksEnabled = true; // 首错后不在清退poll重入相同业务回调，原管道仍须排空。
    request.onResidentReady = [&](std::uint64_t session, std::uint64_t revision)
    {
        try
        {
            rootSession = session;
            readyAt = GetTickCount64();
            if (activeHandoff)
            {
                activeHandoff->OriginalSourceReady(session, revision);
                if (target.initialTarget && targetControl && !initialSubmitted)
                {
                    initialSubmitted = targetControl->SubmitTarget(*target.initialTarget);
                    if (!initialSubmitted)
                        out.archiveStatus = Failure(ProjectError::InvalidArgument, "apiInitialTargetAdmission");
                }
            }
            if (onReady) onReady(session, revision);
        }
        catch (...) {
            workerCallbacksEnabled = false;
            out.workerException = true;
            failWorker("api-ready-callback");
            throw std::runtime_error("api-ready-callback"); // 统一进入原控制器的停止/排空，不让非std异常越过它。
        }
    };
    request.onStartupProgress = [&](const Monitor::CaptureStartupProgress& progress)
    {
        out.capture.startup = progress; // 控制器意外退出时也保留最后真实身份/阶段。
        // 管道核验后即可冻结根会话；Hook安装期间出现首个转移也能绑定同一计划。
        if (progress.session)
        {
            rootSession = progress.session;
        }
        if (onStartup)
        {
            try { onStartup(progress); }
            catch (...) {
                workerCallbacksEnabled = false;
                out.workerException = true;
                failWorker("api-startup-callback");
                throw std::runtime_error("api-startup-callback");
            }
        }
    };

    out.rules.preparedDatabase = std::make_shared<const Rules::ApiPresetDatabase>(Rules::LoadApiPresetDatabase());
    const auto& database = *out.rules.preparedDatabase; // 采集、CLI窗口共用原准备结果，途中编辑不更换规则。
    out.rules.presetSet = database.presetSet;
    out.rules.sourceSha256 = database.sourceSha256;
    out.rules.configError = database.error;
    out.rules.failed = !database.error.empty();
    out.rules.evaluationPending = !out.rules.failed;

    SampleRecord apiSample; // 读回项目层为本采样冻结的配置身份。
    out.sampleStatus = document.FreezeLocalSamplingEnvironment(); // 原API/writer会话冻结，绑定旧sample也只用本次环境。
    if (!out.sampleStatus) return out;
    if (target.boundSampleId.empty()) {
        // 旧入口仍在本端项目写租约下创建独立采样，不改变桌面与既有 CLI 的默认行为。
        out.sampleStatus = document.CreateSample(target.title, out.sample, target.revisionId, document.FrozenSamplingEnvironment());
        if (out.sampleStatus) out.sampleStatus = document.ReadSample(out.sample.sampleId, apiSample);
    } else {
        // 原生停点会话借用同一项目对象，不申请第二写者、不创建新 sample 或迁移控制身份。
        out.sampleStatus = document.ReadSample(target.boundSampleId, apiSample);
        if (out.sampleStatus) {
            out.sample = apiSample.info;
            if (!target.revisionId.empty() && target.revisionId != apiSample.info.revisionId) {
                out.sampleStatus = Failure(ProjectError::InvalidArgument, "apiCaptureBoundRevisionMismatch");
            } else {
                out.sampleStatus = RequireUnusedApiArchive(document, target.boundSampleId);
            }
        }
    }
    std::string apiEpoch; // 归档计划中的样本代次，独立于管道会话数字。
    if (out.sampleStatus) {
        out.sampleStatus = NewId(apiEpoch);
    }
    if (!out.sampleStatus) {
        return out;
    }
    if (cancel.load())
    {
        out.cancelledBeforeStart = true;
        out.capture.cancelled = true;
        out.capture.code = 6;
        out.capture.cleanupComplete = true;
        return out; // sample已登记则保留其身份；不继续启动ETW、网络或Agent。
    }

    // 与普通API共用原writer，覆盖原包独立分段；旧目录不覆盖，准入失败不启动来源。
    ProjectApiCoverageArchive coverageArchive(document, out.sample.sampleId);
    out.coverageArchiveStatus = coverageArchive.Begin();
    if (!out.coverageArchiveStatus)
    {
        out.coverageArchive = coverageArchive.Describe();
        failWorker("api-coverage-archive", out.coverageArchiveStatus.nativeError);
        return out;
    }
    JsonValue coverageRootPlan; // 首个真实覆盖包绑定根会话，后续不重读设置。

    CooperativeApiControlProgress controlProgress; // 仅向当前worker发布真实现场成员，不进入历史归档。
    controlProgress.sample = out.sample;
    controlProgress.epoch = apiEpoch;
    bool notifyControl = static_cast<bool>(onControl); // 消费端异常不跳过原管道/调试清退。
    bool controlCallbackFailed = false; // capture返回值赋值后仍保留早期回调故障。
    std::array<Monitor::CaptureIntervalTiming, 4> presentationTiming{}; // 只量原同步边界，不增加现场查询或改变放行条件。
    const auto emitControl = [&]()
    {
        if (!notifyControl)
        {
            return;
        }
        try
        {
            const Monitor::CaptureIntervalScope interval(presentationTiming[0]);
            onControl(controlProgress); // 只在原worker串行调用，不把控制器交给显示线程。
        }
        catch (...)
        {
            notifyControl = false;
            controlCallbackFailed = true;
            out.workerException = true;
            failWorker("api-control-callback");
        }
    };
    const auto rememberControlTarget = [&](DWORD pid, std::uint64_t creation)
    {
        // 根来源来自已核验句柄；子目标来自handoff强实例及私有范围准入。
        if (pid && creation && std::none_of(controlProgress.targets.begin(), controlProgress.targets.end(),
            [&](const auto& member) { return member.pid == pid && member.creationFileTime == creation; }))
        {
            controlProgress.targets.push_back({pid, creation});
        }
    };

    // 配套来源在合作准入通过后启动，目标句柄跨过管道控制器退出保留到 ETW 停止。
    auto& etwTarget = sources.etwTarget; // 原receipt跨返回保留本次冻结的进程对象。
    auto& etwSource = sources.etw; // 仅在请求配套ETW时创建，不重建来源。
    SampleRecord etwSample; // ETW 计划所需的冻结项目散列。
    std::string etwEpoch; // 本次 ETW 归档的会话代次。
    Etw::PassiveEtwOptions etwOptions; // 使用既有目录；调用前同步追加已准入目标的报头PID。
    ProjectEtwStream etwStream; // 沿原writer累计已发布ETW段，不取得第二租约。
    etwStream.processStartCorrelation.lookup = ReadExistingProcessCreateFacts; // 原worker只读既有callback会话。
    auto etwNextFlush = GetTickCount64() + 1000; // 静默时每秒检查一次待写队列。
    if (target.captureAgentEtw) {
        auto& etw = out.etw.emplace(); // 配套流程的独立阶段回执。
        etw.setup = document.ReadSample(out.sample.sampleId, etwSample);
        if (etw.setup) {
            etw.setup = NewId(etwEpoch);
        }
        if (etw.setup) {
            etwOptions.provider = AgentEtw::kProviderGuid;
            etwOptions.providers = Etw::EtwFilterModel{}.state().providers; // 三端同一默认目录，不另造采集来源。
            etwOptions.providers.push_back({L"KSword BehaviorAnalysis Agent", AgentEtw::kProviderGuid,
                true, TRACE_LEVEL_VERBOSE, 0}); // 自有生命周期保留在同一会话。
            Detection::ConfigureProtectionEtw(etwOptions); // 仅本次显式配套ETW追加，不改其它业务默认目录。
            etwOptions.headerPid = target.pid;
            etwOptions.acceptRecord = target.etwAcceptRecord; // 同次启动固定原筛选器，不读取运行中草稿。
            etwOptions.maxPayloadBytes = Etw::kPassiveEtwMaxPayloadBytes; // 保存原负载供原页面解码及历史规则使用。
            // 多Provider短事件突发按实际记录与载荷计费，合计受原32MiB硬预算约束。
            // 队列是采样唯一来源所有，不按断点/Provider各建一份；满队列继续保留真实queueDropped。
            etwOptions.maxQueuedRecords = ProjectEtwQueuedRecords;
            etwSource.emplace();
            request.beforeResidentPublish = [&](HANDLE verifiedTarget) {
                HANDLE pinned = nullptr; // 复制合作控制器已核验的对象句柄。
                const auto current = GetCurrentProcess(); // 本地复制的源和目标句柄表。
                if (!DuplicateHandle(current, verifiedTarget, current, &pinned, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                    etw.setup = WinFailure("pinCooperativeEtwTarget", GetLastError());
                    return;
                }
                etwTarget = Handle(pinned);
                sources.etwComplete = false; // start异常也必须保留同一原来源清退。
                etw.started = etwSource->start(etwOptions);
            };
        }
    }

    // API与ETW共用原worker核验阶段冻结的映像缓存，不逐事件查询PID。
    std::map<std::pair<DWORD, std::uint64_t>, std::optional<Evidence::CapturedProcessImage>> processImages;
    using ImageInstance = std::pair<DWORD, std::uint64_t>; // 本采样内的进程强身份，禁止按PID单独关联。
    std::map<ImageInstance, Handle> imageSources; // 原根/准入句柄的副本，只供同包创建返回句柄复制。
    std::set<ImageInstance> createdImageAttempts; // 每个创建目标最多尝试一次，不对普通API行查询或重试。
    const auto pinImageSource = [&](HANDLE process, DWORD pid, std::uint64_t creation)
    {
        const ImageInstance key{pid, creation}; // 已核验来源的固定身份。
        if (imageSources.contains(key) || !CapturedProcessIdentityMatches(process, pid, creation))
        {
            return;
        }
        HANDLE pinned = nullptr; // 本worker拥有的原对象引用，随本次采样局部缓存销毁。
        const auto current = GetCurrentProcess(); // 复制已持有对象，不打开当前同PID对象。
        if (DuplicateHandle(current, process, current, &pinned, 0, FALSE, DUPLICATE_SAME_ACCESS))
        {
            imageSources.emplace(key, Handle(pinned));
        }
    };
    const EtwProcessImageLookup etwImages = [&](std::uint32_t pid, std::uint64_t creation)
        -> std::optional<Evidence::CapturedProcessImage>
    {
        const auto found = processImages.find({pid, creation}); // 原授权窗口确认的强实例。
        return found == processImages.end() ? std::nullopt : found->second;
    };
    // 同一writer在可能耗时的API解析/提交前也服务ETW，不等下一次控制轮询才排空来源。
    // 输入final及真实停止原因；更新原ETW游标和回执，不创建第二会话、线程或写租约。
    const auto flushEtw = [&](bool final, std::string_view reason)
    {
        if (!etwSource || !out.etw->started)
        {
            return;
        }
        auto& etw = *out.etw; // 每端及终段共用的独立ETW结果。
        const auto status = etwSource->status(); // 排空前冻结本段实际PID筛选。
        etw.source = status; // 未封段也回显真实队列及损失，不能滞留上一段数值。
        const auto now = GetTickCount64(); // 仅决定原封段频率，不参与事件时间或控制资格。
        if (!final && status.queued < 256 && now < etwNextFlush)
        {
            return;
        }
        etwNextFlush = now + 1000;
        etwStream.Flush(document, out.sample.sampleId, ProjectEvidenceLane::MixedEtw,
            AgentEtwPlan(etwSample, target, etwEpoch, status, etwOptions), reason, *etwSource, final,
            captureScope.get(), etwImages);
        etw.archiveStatus = etwStream.archiveStatus;
        etw.checkpointStatus = etwStream.checkpointStatus;
        etw.raw = etwStream.raw;
        etw.segmentOrdinal = etwStream.ordinal;
        etw.archivedObservations = etwStream.observations;
        etw.scopeFiltered = etwStream.scopeFiltered;
        etw.scopeUnknown = etwStream.scopeUnknown;
        etw.scopeIdentityFailures = etwStream.scopeIdentityFailures;
        etw.targetScopeSnapshot = etwStream.targetScopeSnapshot;
        etw.published = etwStream.PublishedJson(ProjectEvidenceLane::MixedEtw);
        etw.finalSegment = etwStream.finalized;
        etw.source = etwSource->status();
    };
    ProjectApiCheckpoint checkpoint; // 仅在刷盘、逐字节回读并发布标记后推进。
    FileArtifactWriter fileArtifacts(document, out.sample.sampleId, &cancel); // 原writer和取消源，完整分块归档，无新采集器。
    std::optional<WindowScreenshotRecorder> screenshots; // 请求了截图时才创建；离开本函数前一定停止。
    if (target.captureScreenshots)
    {
        try { screenshots.emplace(document, out.sample.sampleId); }
        catch (...) { out.screenshots = JsonValue::makeObject({{"error", JsonValue::makeString("thread-unavailable")}}); } // 线程建不起来时照常采集其它证据。
    }
    ProcessImageIntegrityCursor imageMemoryCursor; // Used only while handoff is absent or before its first payload.
    Detection::ApiTransferChain transferChain({document.Info()->projectId, out.sample.sampleId, {}, {}});
    JsonValue plan; // 由首个核验原包绑定实际管道会话。
    std::vector<Monitor::ApiMonitorEventPacket> pending; // 单批内存上限，包含分类和未分类原包。
    pending.reserve(kApiBatchPackets);
    std::vector<std::uint64_t> pendingCreations; // 与pending同索引，保持各实际来源的强实例身份。
    pendingCreations.reserve(kApiBatchPackets);
    std::vector<DWORD> pendingSourcePids; // 原根/递归回调的路由PID，不能在封段后从packet重新推导。
    pendingSourcePids.reserve(kApiBatchPackets);
    ks::cli::behavior_analysis::control::ApiStackSymbolSession stackSymbols; // 同一采样根/子来源各共享一次会话，不逐包初始化。
    std::vector<Evidence::ApiStackNamesPtr> pendingStackNames;
    pendingStackNames.reserve(kApiBatchPackets);
    std::vector<JsonValue> pendingMappingLifecycleReceipts;
    pendingMappingLifecycleReceipts.reserve(kApiBatchPackets);
    std::size_t pendingBytes = 0; // 同批原包、元数据及JSON转义的保守上界，不按名称数量扩大段上限。
    std::uint64_t pendingClues = 0; // 本批可从原包重新投影的线索数。
    bool pendingFileArtifacts = false; // 同批原分类器确认含文件写/复制；其它API没有文件派生输入。
    auto batchStarted = GetTickCount64(); // 当前批次开始缓冲的时间。
    bool notifyCommitted = static_cast<bool>(onCommitted); // 终态回执独立于实时通知。
    bool notifyTransfers = static_cast<bool>(onTransfers); // 消费端显示故障不停止原始采集清退。
    const auto commit = [&](const JsonValue& end, bool drainEtwBeforeCommit = true) {
        if (end.isNull() && drainEtwBeforeCommit) flushEtw(false, {}); // 终段前ETW已经独立封存，不能在API终段再次消费其晚包。
        std::optional<ProjectApiCheckpoint> previousFileSource;
        if (pendingFileArtifacts) previousFileSource = checkpoint; // 无文件候选的批次不复制整份计划/终态。
        {
            const Monitor::CaptureIntervalScope interval(out.workerTiming[2]);
            out.archiveStatus = CommitApiPackets(document, out.sample, plan, pending, pendingCreations, processImages,
                pendingStackNames, pendingMappingLifecycleReceipts, multiProcess, end, checkpoint, out.archive);
        }
        if (out.archiveStatus) {
            out.archivedPackets = checkpoint.lastSourceSequence;
            out.committedSegments = checkpoint.ordinal;
            out.retainedClues += pendingClues;
            // 输入同批原包及其位置，返回原检查点已确认的拥有型坐标；不把缓冲序号或入队当作归档。
            const auto archivedEvidence = [&](const Monitor::ApiMonitorEventPacket& packet, std::size_t index)
            {
                Detection::EvidenceRef evidence; // 与原候选派生共用相同来源、源序和raw位置，不另造SHA。
                evidence.projectId = document.Info()->projectId;
                evidence.sampleId = out.sample.sampleId;
                evidence.sourceId = "api-monitor-follow:" + std::to_string(packet.sessionIdentity);
                evidence.sourceEpoch = apiEpoch;
                evidence.raw = Detection::RawLocator{checkpoint.ordinal, checkpoint.packetRawSequences.at(index)};
                evidence.sourceSequence = checkpoint.previousSourceSequence + 1 + index;
                evidence.sourceGroup = "api-monitor";
                return evidence;
            };
            if (activeHandoff)
            {
                for (std::size_t index = 0; index < pending.size(); ++index)
                {
                    if (pendingMappingLifecycleReceipts[index].isNull()) continue;
                    const auto evidence = archivedEvidence(pending[index], index); // 严格回读后才绑定真实raw坐标。
                    if (!activeHandoff->BindArchivedMappingLifecycleReceipt(pendingSourcePids[index],
                        pendingCreations[index], pending[index], pendingMappingLifecycleReceipts[index], evidence))
                    {
                        out.workerException = true;
                        failWorker("api-mapping-lifecycle-archive-bind"); // 原包虽已提交，回执关联缺口仍使本轮不完整。
                    }
                }
            }
            // 此时原writer已逐字节严格回读并发布检查点；终批即使在Close后也交给同一仍存活的Handoff。
            // 单条通知失败只记原worker首错，不能覆盖已归档成功、阻断其它原包或跳过原清退。
            if (activeHandoff)
            {
                for (std::size_t index = 0; index < pending.size(); ++index)
                {
                    const auto& packet = pending[index]; // 即严格回读核对过的同一最终packet，含原栈尾。
                    const bool sectionMap = Evidence::DeclaresApiSectionMapReturn(packet);
                    const bool threadReturn = ReadApiTransferThreadReturn(packet).has_value() || Evidence::ReadApiWindowHookFields(packet).has_value() ||
                        Evidence::ReadApiProcessCreateFields(packet).has_value() || Evidence::ReadApiNativeProcessCreateFields(packet).has_value() ||
                        (Evidence::ReadApiInjectionFields(packet).has_value() &&
                            ReadApiProcessObservationTarget(packet, pendingCreations[index]).has_value());
                    if (!sectionMap && !threadReturn)
                    {
                        continue; // 旧AASM1保持原义；声明V2的坏正文仍会交receiver撤销同键旧资格。
                    }
                    try
                    {
                        const auto evidence = archivedEvidence(packet, index); // 字符串与可选坐标均由值拥有。
                        if (sectionMap) activeHandoff->BindArchivedSectionMapPacket(pendingSourcePids[index], pendingCreations[index],
                            packet, evidence);
                        if (threadReturn) activeHandoff->BindArchivedThreadPacket(pendingSourcePids[index], pendingCreations[index],
                            packet, evidence);
                    }
                    catch (...)
                    {
                        out.workerException = true;
                        failWorker(sectionMap ? "api-section-map-archive-bind" : "api-thread-return-archive-bind");
                    }
                }
            }
            // 原包检查点已落盘即发布水位；派生规则/文件整理不能延后读侧看到这一批。
            if (notifyCommitted) {
                const Monitor::CaptureIntervalScope interval(out.derivedTiming[3]);
                try { onCommitted(out.sample, checkpoint, out.rules); }
                catch (...) { notifyCommitted = false; }
            }
            try
            {
            // workerInterval：计量整段派生处理耗时；内层各 interval 分别计量单项派生耗时。
            const Monitor::CaptureIntervalScope workerInterval(out.workerTiming[3]);
            bool transfersChanged = pendingFileArtifacts;
            if (pendingFileArtifacts) {
                const Monitor::CaptureIntervalScope interval(out.derivedTiming[0]);
                fileArtifacts.AcceptApiSegment(checkpoint, previousFileSource->ordinal ? &*previousFileSource : nullptr);
                out.transfers.fileArtifacts = fileArtifacts.Status(); // 文件候选仍从原段严格回读，失败保持原lane责任。
            }
            // CommitApiCheckpoint 已逐字节验证同一批原包及元数据；这里只处理已经发布的精确坐标。
            {
            const Monitor::CaptureIntervalScope interval(out.derivedTiming[1]);
            for (std::size_t index = 0; index < pending.size(); ++index) {
                const auto& packet = pending[index]; // 同批次成功提交的普通包，没有接收时间推测。
                const auto evidence = archivedEvidence(packet, index); // 与已归档map通知使用完全相同的坐标构造。
                const auto links = transferChain.Accept(evidence, packet); // 跨段状态由本次采样独占。
                transfersChanged = transfersChanged || !links.empty();
                out.transfers.candidateCount += links.size();
                for (const auto& link : links) {
                    if (out.transfers.recent.size() == 32) {
                        out.transfers.recent.erase(out.transfers.recent.begin());
                    }
                    out.transfers.recent.push_back(link);
                }
                const auto apcLinks = transferChain.AcceptApc(evidence, packet); // 只消费已提交前缀，与线程创建共用写入状态。
                transfersChanged = transfersChanged || !apcLinks.empty();
                out.transfers.apcCandidateCount += apcLinks.size();
                for (const auto& link : apcLinks) {
                    if (out.transfers.recentApc.size() == 32) {
                        out.transfers.recentApc.erase(out.transfers.recentApc.begin());
                    }
                    out.transfers.recentApc.push_back(link);
                }
                const auto contextLinks = transferChain.AcceptContext(evidence, packet); // 复用同一迁移链完整实际写入历史，按真实身份与范围关联。
                transfersChanged = transfersChanged || !contextLinks.empty();
                out.transfers.contextCandidateCount += contextLinks.size();
                for (const auto& link : contextLinks) {
                    if (out.transfers.recentContext.size() == 32) {
                        out.transfers.recentContext.erase(out.transfers.recentContext.begin());
                    }
                    out.transfers.recentContext.push_back(link);
                }
            }
            transfersChanged = transfersChanged || out.transfers.evictedWrites != transferChain.EvictedWrites();
            out.transfers.evictedWrites = transferChain.EvictedWrites();
            }
            if (notifyTransfers && transfersChanged) {
                const Monitor::CaptureIntervalScope interval(out.derivedTiming[3]);
                try {
                    onTransfers(out.transfers);
                } catch (...) {
                    notifyTransfers = false; // 与原有规则通知一样，保留终态供调用方回查。
                }
            }
            // 规则不参与准入/ACK；留到原来源清退后逐段严格读回，不在内存积存历史原包。
            }
            catch (...) {
                out.workerException = true;
                failWorker("api-derived-worker");
                out.rules.failed = true;
                // 原包已经提交；派生失败仍结清本批缓冲，不重写原段或停止后续原包归档。
            }
        }
        // 写入失败后保留已发布前缀，继续读取和清退管道，避免重复发布失败段。
        pending.clear();
        pendingCreations.clear();
        pendingSourcePids.clear();
        pendingStackNames.clear();
        pendingMappingLifecycleReceipts.clear();
        pendingBytes = 0;
        pendingClues = 0;
        pendingFileArtifacts = false;
    };
    // 根管道与自动接管管道在原worker串行进入同一批次，不在Agent线程访问项目。
    const auto acceptPacket = [&](DWORD sourcePid, const Monitor::ApiMonitorEventPacket& packet, std::uint64_t creation,
        const JsonValue& mappingLifecycleReceipt) {
        // 原覆盖/诊断先于普通业务筛选入独立流；不进入规则、符号解析或普通API计数。
        if (Monitor::isCoverageEvent(packet.eventKind) || Evidence::DeclaresApiResumeProducerState(packet) ||
            IsCooperativeAgentDiagnostic(packet))
        {
            if (coverageRootPlan.isNull())
            {
                const auto session = rootSession ? rootSession : packet.pid == target.pid ? packet.sessionIdentity : 0;
                if (!session)
                {
                    out.coverageArchiveStatus = Failure(ProjectError::InvalidArgument, "apiCoverageRootSession");
                    failWorker("api-coverage-archive");
                    return;
                }
                const auto image = processImages.find({target.pid, target.creationFileTime});
                coverageRootPlan = ApiPlan(*document.Info(), apiSample, target, apiEpoch, session, database,
                    image == processImages.end() ? std::nullopt : image->second, request, document.FrozenSamplingEnvironment(), multiProcess);
            }
            if (out.coverageArchiveStatus) {
                const Monitor::CaptureIntervalScope interval(out.workerTiming[0]);
                out.coverageArchiveStatus = coverageArchive.Append(packet, creation, coverageRootPlan);
            }
            if (!out.coverageArchiveStatus) failWorker("api-coverage-archive");
            return;
        }
        if (!IsCooperativeApiCall(packet)) {
            return;
        }
        // 与普通 monitor api 相同：前置规则在普通包入档和派生求值前拒收。
        // 原管道仍处理全部控制/覆盖及调用前handoff；后置隐藏只属于读侧。
        const bool mappingLifecycle = Evidence::DeclaresApiMemoryLifecycle(packet);
        if (!mappingLifecycle && target.preFilter.excludes(packet)) {
            if (const auto api = Evidence::ApiThreadResumeDeclarationIndex(packet); api && sourcePid == target.pid)
                ++out.resumeRootPreFiltered[*api];
            ++out.preFilteredPackets;
            return;
        }
        ++out.ordinaryPackets;
        const auto* clue = Evidence::ClassifyApiMonitorClue(packet); // 原包仍按原字节存储。
        receivedClues += clue != nullptr;
        if (!out.archiveStatus) {
            return;
        }
        // 无需子Agent产生API或准入成功：父创建包的原返回句柄本身可提供真实目标名称。
        const auto createdImageFields = Evidence::ReadApiProcessCreateFields(packet); // 不解析摘要中的childPid/app文字。
        const auto nativeCreatedImageFields = Evidence::ReadApiNativeProcessCreateFields(packet); // 各自严格核验NT/Win32包。
        const bool nativeTarget = nativeCreatedImageFields &&
            (nativeCreatedImageFields->flags & Evidence::NativeCreateTargetProcess); // 无身份时不查询PID。
        if (nativeTarget || (createdImageFields && (createdImageFields->flags & Evidence::ApiProcessCreateTargetIdentity)))
        {
            const ImageInstance childKey{nativeTarget ? nativeCreatedImageFields->targetPid : createdImageFields->targetPid,
                nativeTarget ? nativeCreatedImageFields->targetCreationFileTime : createdImageFields->targetCreationFileTime}; // 同包实例。
            const auto knownImage = processImages.find(childKey); // 已准入资料优先，不重复查询同一目标。
            if ((knownImage == processImages.end() || !knownImage->second) && createdImageAttempts.insert(childKey).second)
            {
                const auto source = imageSources.find({packet.pid, creation}); // 原来源对象，不借弱PID提示。
                if (source != imageSources.end())
                {
                    auto captured = CaptureApiCreatedProcessImage(source->second.get(), creation, packet);
                    if (captured)
                    {
                        processImages.insert_or_assign(childKey, std::move(captured));
                    }
                }
            }
        }
        if (plan.isNull()) {
            const auto session = rootSession ? rootSession : packet.pid == target.pid ? packet.sessionIdentity : 0;
            if (!session)
            {
                out.archiveStatus = Failure(ProjectError::InvalidArgument, "apiRootSessionUnavailable");
                return;
            }
            const auto image = processImages.find({target.pid, target.creationFileTime}); // 原根对象核验时已采资料。
            plan = ApiPlan(*document.Info(), apiSample, target, apiEpoch, session, database,
                image == processImages.end() ? std::nullopt : image->second, request, document.FrozenSamplingEnvironment(), multiProcess);
        }
        // ETW已在本轮control回调优先控制之后排空，API封段前也会服务一次。
        // 不逐API包重复刷两段ETW，否则热API会把一个有界读包轮次扩成数百次同步混采归档。
        Evidence::ApiStackNamesPtr names;
        {
            const Monitor::CaptureIntervalScope interval(out.workerTiming[1]);
            names = stackSymbols.Resolve(packet, creation); // 仅活采解析，归档与规则复用同一不可变结果。
        }
        std::size_t packetBytes = sizeof(packet) + 1024; // 固定报头、来源身份及记录封装留量。
        const auto image = processImages.find({packet.pid, creation});
        if (image != processImages.end() && image->second)
        {
            packetBytes += image->second->imagePath.size() * 6; // JSON最坏转义，不低估较长路径。
        }
        // 子目标资料会与父创建包一起写入，纳入同一个原批次字节预算。
        const auto created = Evidence::ReadApiProcessCreateFields(packet); // 同包强身份，不解析摘要childPid。
        const auto nativeCreated = Evidence::ReadApiNativeProcessCreateFields(packet); // 原NT创建目标进入相同批次预算。
        if (nativeCreated && (nativeCreated->flags & Evidence::NativeCreateTargetProcess))
        {
            const auto child = processImages.find({nativeCreated->targetPid, nativeCreated->targetCreationFileTime}); // 已采资料。
            if (child != processImages.end() && child->second)
            {
                packetBytes += child->second->imagePath.size() * 6;
            }
        }
        if (created && (created->flags & Evidence::ApiProcessCreateTargetIdentity))
        {
            const auto child = processImages.find({created->targetPid, created->targetCreationFileTime}); // 原准入缓存。
            if (child != processImages.end() && child->second)
            {
                packetBytes += child->second->imagePath.size() * 6;
            }
        }
        if (names)
        {
            packetBytes += 512 + names->count * 256; // 名称文档身份、逐帧地址与模块范围。
            for (std::size_t index = 0; index < names->count; ++index)
            {
                const auto& frame = names->frames[index];
                packetBytes += (frame.module ? frame.module->size() * 6 : 0) +
                    (frame.symbol ? frame.symbol->size() * 6 : 0);
            }
        }
        if (!pending.empty() && packetBytes > kApiBatchByteBudget - (std::min)(pendingBytes, kApiBatchByteBudget))
        {
            commit({}); // 高名称密度时提前封原批次，不丢帧、不裁名称、不提高归档读侧额度。
            if (!out.archiveStatus) return;
        }
        if (pending.empty()) {
            batchStarted = GetTickCount64();
        }
        pending.push_back(packet);
        pendingCreations.push_back(creation);
        pendingSourcePids.push_back(sourcePid); // 冻结原路由身份，跟随同一封批成功/失败一起清理。
        pendingStackNames.push_back(std::move(names));
        pendingMappingLifecycleReceipts.push_back(mappingLifecycleReceipt);
        pendingBytes += packetBytes;
        pendingClues += clue != nullptr;
        const auto* call = clue ? clue : Evidence::ClassifyApiMonitorCall(packet); // 改名不在归档线索目录里，按业务目录识别。
        pendingFileArtifacts = pendingFileArtifacts || (call && (call->family == "file-write" || call->family == "file-copy" || call->family == "file-rename"));
        // 根/递归来源共用原worker：成功强线程/进程返回先封原批，避免短寿命来源先结束而丢失目的观察入队。
        // 这里只推进原writer检查点；BindArchivedThreadPacket仍独立核session、当前/历史scope及旧事务责任。
        // 不调用Poll/Continue、不装Agent、不授执行；关闭/取消/失败后的原门槛保持，末段归档仍沿原收尾。
        const bool observationCheckpoint = target.autoTransfer && activeHandoff &&
            (ReadApiTransferObservationTarget(packet, creation).has_value() ||
                ReadApiProcessObservationTarget(packet, creation).has_value() ||
                Evidence::ReadApiProcessCreateFields(packet).has_value() || Evidence::ReadApiNativeProcessCreateFields(packet).has_value());
        const bool fileCheckpoint = NeedsPromptFileCapture(packet); // 刚出现的可执行文件随时可能被删除，立即提交并读取内容。
        if (pending.size() == kApiBatchPackets || observationCheckpoint || fileCheckpoint)
        {
            commit({});
        }
    };
    request.onVerifiedPacket = [&](const Monitor::ApiMonitorEventPacket& packet)
    {
        try
        {
        // 根管道也在归档前核对实际包身份；不能让一个非根PID或空会话包借用根创建时间进入同一流。
        if (packet.pid != target.pid || !packet.sessionIdentity || (rootSession &&
            packet.sessionIdentity != rootSession))
        {
            out.archiveStatus = Failure(ProjectError::InvalidArgument, "apiRootPacketIdentity");
            return;
        }
        // 根与追加目标统一由原handoff范围账筛选，线程排除优先于进程授权。
        JsonValue mappingLifecycleReceipt = JsonValue::makeNull();
        if (activeHandoff && !activeHandoff->AcceptPacket(packet, target.creationFileTime, &mappingLifecycleReceipt)) {
            if (const auto api = Evidence::ApiThreadResumeDeclarationIndex(packet))
                ++out.resumeRootScopeRejected[*api];
            return;
        }
        acceptPacket(target.pid, packet, target.creationFileTime, mappingLifecycleReceipt);
        }
        catch (...) {
            workerCallbacksEnabled = false;
            out.workerException = true;
            failWorker("api-packet-worker");
            throw std::runtime_error("api-packet-worker");
        }
    };

    // network先构造，保证handoff清退及其登记回调结束后才销毁原网络会话。
    auto& network = sources.network; // 同一writer、原receipt保留原服务及强实例。
    std::uint64_t networkTargetFailures = 0; // 追加失败独立使网络结果不完整，不阻止原生目标清退。
    if (target.networkTraffic)
    {
        NetworkTrafficCapturePlan networkPlan; // 时长及整链退出由原API所有者控制。
        networkPlan.sampleId = out.sample.sampleId;
        networkPlan.bootId = ReadNetworkTrafficBootId();
        networkPlan.pid = target.pid;
        networkPlan.creationFileTime = target.creationFileTime;
        networkPlan.durationMs = 0;
        networkPlan.backend = *target.networkTraffic;
        networkPlan.keepAliveForAppendedTargets = multiProcess; // 手动追加目标沿同一网络会话生命周期，不随根提前结束。
        networkPlan.acceptPacket = target.networkAcceptPacket;
        networkPlan.captureScope = [captureScope] { return captureScope->Snapshot(); }; // 原writer冻结范围，不在来源线程读可变账。
        network.emplace(document, std::move(networkPlan), cancel);
        const auto beforePublish = request.beforeResidentPublish;
        request.beforeResidentPublish = [&, beforePublish](HANDLE verifiedTarget)
        {
            if (beforePublish) beforePublish(verifiedTarget);
            // 挂起启动主线程尚未放行；网络先于Agent Ready及根业务执行启动。
            network->Start();
        };
    }
    const auto beforeControlPublish = request.beforeResidentPublish; // 保留ETW/网络既有初始化链。
    request.beforeResidentPublish = [&, beforeControlPublish](HANDLE verifiedTarget)
    {
        try
        {
        // 此句柄已经原控制器核验创建时间；不从请求PID单独授予控制资格。
        if (verifiedTarget && GetProcessId(verifiedTarget) == target.pid)
        {
            pinImageSource(verifiedTarget, target.pid, target.creationFileTime); // 根来源句柄只复制一次。
            const auto key = std::make_pair(target.pid, target.creationFileTime); // 根实例只冻结一次路径。
            if (!processImages.contains(key))
            {
                processImages.emplace(key, CaptureVerifiedProcessImage(verifiedTarget, target.pid, target.creationFileTime));
            }
            if (out.imageIntegrityRequested && out.imageIntegrity.isNull())
            {
                // 根对象已核验、尚未发布配置；原事件文件writer尚未开始，参考可先占用原前链。
                // 不等待会话结束，持续附加靠取消停止也保留此次初始快照。
                out.imageIntegrity = Object({{"stage", Text("image-process-scan-not-started")},
                    {"win32Error", JsonValue::makeUInt(ERROR_NOT_READY)}});
                try
                {
                    const auto* environment = document.FrozenSamplingEnvironment();
                    if (environment && !environment->machineId.empty() && !environment->bootId.empty())
                    {
                        auto& memoryCursor = imageMemoryCursor;
                        const auto prepared = PrepareProcessImageIntegrityCursor(document, out.sample.sampleId, memoryCursor);
                        if (!prepared)
                        {
                            out.imageIntegrityExitCode = 3;
                            out.imageIntegrity = Object({{"stage", Text(prepared.detail)},
                                {"error", Text(ProjectErrorName(prepared.error))},
                                {"win32Error", JsonValue::makeUInt(prepared.nativeError)}});
                        }
                        else
                        {
                            const ks::cli::behavior_analysis::memory::ProcessInstance identity{environment->machineId,
                                environment->bootId, std::to_string(target.pid) + ":" + std::to_string(target.creationFileTime),
                                target.pid, target.creationFileTime};
                            ProcessImageScanSchedule initialSchedule;
                            initialSchedule.initialAddressOrder = true;
                            auto scan = CaptureProcessImageIntegrity(document, out.sample.sampleId, verifiedTarget,
                                identity, memoryCursor, cancel, true, 0, nullptr, {}, &initialSchedule);
                            out.imageIntegrityExitCode = scan.exitCode;
                            out.imageIntegrity = std::move(scan.report);
                        }
                    }
                }
                catch (...)
                {
                    out.imageIntegrityExitCode = 3;
                    out.imageIntegrity = Object({{"stage", Text("image-process-scan-worker-exception")},
                        {"win32Error", JsonValue::makeUInt(ERROR_GEN_FAILURE)}});
                }
                // 只接续一次已发布参考，失败封锁原file lane，不把未提交尾当空流覆盖。
                (void)fileArtifacts.BeginAppend();
                out.transfers.fileArtifacts = fileArtifacts.Status();
            }
            if (activeHandoff)
            {
                try
                {
                    activeHandoff->OriginalSourceProcess(verifiedTarget); // 原准入柄仅借本回调；不另OpenProcess或改变权限回退。
                }
                catch (...)
                {
                    // 可选节引用登记失败不能跳过原映像、范围或ETW/网络初始化；首错仍使最终回执不完整。
                    out.workerException = true;
                    failWorker("api-section-map-source-process");
                }
                activeHandoff->OriginalSourceImage(processImages.at(key));
            }
            rememberControlTarget(target.pid, target.creationFileTime);
            if (captureScope)
            {
                // 根句柄已核验；线程起点仅准备精确发送范围，正式历史授权仍等原job Ready。
                if (captureScope->Pin(verifiedTarget, nullptr, target.pid, target.creationFileTime) && rootHasProcessScope)
                {
                    captureScope->Authorize(target.pid, target.creationFileTime);
                }
                else if (target.initialTarget && target.initialTarget->kind == ApiTargetKind::Thread) {
                    const auto& threadTarget = target.initialTarget->target;
                    Handle selected(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, threadTarget.tid));
                    if (!selected.get() || !captureScope->Pin(verifiedTarget, selected.get(), target.pid, target.creationFileTime,
                        threadTarget.tid, threadTarget.threadCreation) || !captureScope->PrepareAgentScope(target.pid,
                            target.creationFileTime, threadTarget.tid, threadTarget.threadCreation))
                        throw std::runtime_error("api-initial-thread-scope-identity");
                }
                captureScope->SyncAgentScopes(); // 首份配置即为真实根范围，线程起点不会先发送全进程事件。
            }
        }
        if (beforeControlPublish)
        {
            beforeControlPublish(verifiedTarget);
        }
        }
        catch (...) {
            workerCallbacksEnabled = false;
            out.workerException = true;
            failWorker("api-source-startup");
            throw std::runtime_error("api-source-startup");
        }
    };
    // 此前只构造来源、没有启动；guard晚于归档借用数据且早于任何Start，异常先解除回调再销毁局部数据。
    struct SealOnExit {
        CooperativeApiRetainedSources& sources; // 原receipt已经登记的来源，不获取另一所有者。
        bool handoffAttempted = false; // 已经尝试的原来源必须等待显式恢复，异常退出不重复STOP。
        bool networkAttempted = false; // 独立网络首次清退不能被其它来源或诊断异常跳过。
        bool etwAttempted = false; // ETW未进入正常停止时才由退出兜底处理。
        ~SealOnExit()
        {
            sources.Seal(); // 必须在任何被借用的归档局部变量析构之前解除回调。
            const auto attempt = [&](auto&& operation) {
                try { operation(); }
                catch (...) { if (!sources.exception) sources.exception = std::current_exception(); }
            }; // 只首次收尾；每项异常独立保留，不能跳过后面的原责任。
            if (sources.handoff && !handoffAttempted)
                attempt([&] { sources.handoff->Close("capture-scope-exit"); });
            if (sources.network && !networkAttempted)
                attempt([&] { sources.network->RetryCleanup(); });
            if (sources.etw && !etwAttempted && !sources.etwComplete)
                attempt([&] { sources.etwComplete = sources.etw->stop(); });
        }
    } sealOnExit{sources};
    // 服务须晚于其回调借用的批次容器构造；保留到显式恢复结束，不在异常时销毁未清责任。
    auto& handoff = sources.handoff; // 原receipt保留已存在的接管owner，不建立替代链。
    if (target.autoTransfer || targetControl)
    {
        ApiExplicitTargets::RootScope rootScope{target.pid, target.creationFileTime, true}; // 原普通PE/Process根已具全进程观察授权。
        if (target.initialTarget && (target.initialTarget->kind == ApiTargetKind::Thread ||
            target.initialTarget->kind == ApiTargetKind::Shellcode))
        {
            // 线程起点只登记根实例；即使请求shellcode全进程，也必须等原job核验Ready后才新增授权。
            rootScope.wholeProcess = false;
        }
            handoff.emplace(document, out.sample.sampleId, target.pid, target.creationFileTime, cancel,
            request.agentPath, [&](DWORD pid, std::uint64_t creation, const Monitor::ApiMonitorEventPacket& packet,
                const JsonValue& mappingLifecycleReceipt)
            {
                // 回调只由handoff原worker排队交付；后台Agent采集线程不访问项目写者。
                if (pid != packet.pid || !creation)
                {
                    out.archiveStatus = Failure(ProjectError::InvalidArgument, "apiTransferPacketIdentity");
                    return;
                }
                acceptPacket(pid, packet, creation, mappingLifecycleReceipt);
            }, [&](DWORD pid, std::uint64_t creation, const std::optional<Evidence::CapturedProcessImage>& image,
                HANDLE verifiedProcess)
            {
                if (captureScope) captureScope->Pin(verifiedProcess, nullptr, pid, creation); // 准入只冻结身份，Ready后才授追踪范围。
                pinImageSource(verifiedProcess, pid, creation); // 后续子创建仍复用原来源句柄。
                const auto [storedImage, insertedImage] = processImages.try_emplace(std::make_pair(pid, creation), image);
                // 早先未能读取名称不阻止晚到的原准入资料补齐；已有真名不被空回执覆盖。
                if (!insertedImage && !storedImage->second && image)
                {
                    storedImage->second = image;
                }
                rememberControlTarget(pid, creation); // 只从真实准入登记，不消费已归档转移候选。
                // 在调用前交接期间登记，不能等目标首包到达后才开始保留网络流量。
                // 采集失败由networkTraffic独立回执报告，不撤销已承担恢复责任的原生owner。
                if (network && !network->AppendTarget(pid, creation))
                {
                    ++networkTargetFailures;
                }
                if (etwSource && !etwSource->appendHeaderPid(pid) && out.etw->setup)
                {
                    // 保留已归档来源及原生接管；追加失败只进入ETW独立的部分结果。
                    out.etw->setup = Failure(ProjectError::InvalidArgument, "appendCooperativeEtwTarget");
                }
            }, targetControl, target.autoTransfer, rootScope, captureScope, request.options, target.holdBreakpointExceptions,
            target.captureKernelThreads);
        activeHandoff = &*handoff;
        if (cancel.load())
        {
            out.cancelledBeforeStart = true;
            out.capture.cancelled = true;
            out.capture.code = 6;
            out.capture.cleanupComplete = true;
            return out; // 原API/配套来源尚未启动；不启动接续服务，也不装载目标。
        }
        if (!target.boundSampleId.empty() || !handoff->Start())
        {
            // 已有原生会话有自己的owner和执行流，不能在这里另起竞争者。
            out.sampleStatus = {ProjectError::InvalidArgument, ERROR_NOT_SUPPORTED, "autoTransferAdmission"};
            out.transferHandoff = handoff->Describe();
            return out;
        }
        // Handoff入口已消费本writer冻结环境；此处不借sample创建环境或apiEpoch再次初始化scope。
        // 环境缺项继续Unknown，原采集和endpoint保留，不授producer或内容版本资格。
        if (target.autoTransfer) request.transferHandoff = handoff->Endpoint(); // 显式服务不等于授权Hook自动接续。
        request.imageProtectionHandoff = handoff->Endpoint(); // 已有根owner的自身保护同步不依赖自动接续开关。
        request.imageProtectionSelfMainOnly = !target.initialTarget ||
            (target.initialTarget->kind == ApiTargetKind::Process && !target.initialTarget->address &&
                target.initialTarget->modulePath.empty()); // 与原观察site一致；显式模块/执行范围保留完整交接。
        request.controlWakeEvent = handoff->NativePublicationEvent();
    }
    // 接管及配套来源共用原writer回调；静默API期间也能看到真实网络/ETW水位，不另设采集轮询。
    ULONGLONG nextProgressPublish = 0; // 下一次允许发布不可变活动快照的时刻。
    std::string publishedProgress; // 上次已通知正文，无变化时不重发界面或重建字段文档。
    const auto publishProgress = [&](bool final)
    {
        if ((!handoff && !network && !out.etw) || !notifyTransfers)
        {
            return;
        }
        const auto now = GetTickCount64(); // 只控制展示频率，不参与Hook准入或保护判定。
        if (!final && now < nextProgressPublish)
        {
            return;
        }
        nextProgressPublish = now + 500;
        JsonValue snapshot;
        {
            const Monitor::CaptureIntervalScope interval(presentationTiming[1]);
            snapshot = handoff ? handoff->Describe() : JsonValue::makeNull(); // 原控制器值，无handoff不制造控制身份。
        }
        auto traffic = network ? ApiCaptureNetworkJson(network->Receipt()) : JsonValue::makeNull(); // 已提交网络段及来源状态。
        auto telemetry = ApiCaptureEtwJson(out.etw); // ETW沿原封段游标更新，绝不在通知路径读档或追加Flush。
        if (final && out.networkTraffic)
        {
            traffic = ApiCaptureNetworkJson(out.networkTraffic); // 最终追加目标失败也保留，不能被来源正常清退覆盖。
        }
        const auto encoded = [&] {
            const Monitor::CaptureIntervalScope interval(presentationTiming[2]);
            return ApiArchiveDocumentSha256(Object({{"handoff", snapshot},
                {"networkTraffic", traffic}, {"agentEtw", telemetry}})); // 组合检测，不让任一路变化被另一条静默掩盖。
        }();
        if (!final && encoded == publishedProgress)
        {
            return;
        }
        publishedProgress = encoded;
        out.transfers.handoff = std::move(snapshot);
        out.transfers.networkTraffic = std::move(traffic);
        out.transfers.agentEtw = std::move(telemetry);
        if (!out.sample.sampleId.empty())
        {
            out.transfers.handoffSample = out.sample;
        }
        try
        {
            const Monitor::CaptureIntervalScope interval(presentationTiming[3]);
            onTransfers(out.transfers);
        }
        catch (...)
        {
            notifyTransfers = false; // 展示失败不打断已承担的保护恢复及归档责任。
        }
    };
    ULONGLONG nextControlPublish = 0; // 使用原worker时钟限速，不新建轮询来源。
    request.onAgentLoaderThread = [&](HANDLE process, HANDLE thread) -> DWORD {
        if (!handoff) return ERROR_SUCCESS;
        Monitor::CaptureAgentLoaderThread identity;
        if (!Monitor::CaptureAgentLoaderIdentity(process, thread, identity)) return GetLastError();
        handoff->AgentLoaderThread(std::move(identity));
        return ERROR_SUCCESS;
    };
    request.onControlPoll = [&]
    {
        if (!workerCallbacksEnabled) return;
        try
        {
        const auto now = GetTickCount64(); // 先读文件意图，同一次handoff轮次即可消费新请求，不再落在混采长批之后。
        if (notifyControl && now >= nextControlPublish)
        {
            nextControlPublish = now + 250;
            emitControl();
            if (controlCallbackFailed) throw std::runtime_error("api-control-callback");
        }
        if (handoff)
        {
            handoff->Poll();
        }
        if (network)
        {
            network->Poll();
        }
        if (screenshots)
        {
            for (const auto& member : controlProgress.targets) screenshots->AddTarget(member.pid, member.creationFileTime); // 含后来接管的子进程。
            screenshots->Poll();
        }
        flushEtw(false, {});
        publishProgress(false); // 三路更新后发布同轮值；无API包也不需要额外线程或读盘。
        }
        catch (...)
        {
            workerCallbacksEnabled = false;
            out.workerException = true;
            failWorker("api-control-worker");
            throw std::runtime_error("api-control-worker");
        }
    };
    request.onResidentPoll = [&](const Monitor::CaptureServicePoll&) {
        if (!workerCallbacksEnabled) return;
        try {
        // 静默期间也及时提交此前的普通调用，终段仍在实际清退后写出。
        if (!pending.empty() && GetTickCount64() - batchStarted >= kApiBatchMs) {
            const Monitor::CaptureIntervalScope interval(out.residentTiming[0]);
            commit({});
        }
        // 活采只服务原包、接续与原生观察；周期性整进程快照留给显式内存命令。
        } catch (...) {
            workerCallbacksEnabled = false;
            out.workerException = true;
            failWorker("api-archive-worker");
            throw std::runtime_error("api-archive-worker");
        }
    };

    request.onBeforeCleanup = [&] {
        // API卸钩线程不能被同进程Held调试事件冻结。先由原handoff恢复根owner，
        // 共享控制器随后仍须独立读到HooksRemoved/EOF；其它进程继续原采样寿命。
        controlProgress.originalSourceStopping = true;
        if (handoff) handoff->OriginalSourceStopping();
        emitControl(); // 根停止与整链停止分开：启动交接撤放行资格，其它进程仍可继续原区间。
    };
    // 即使本轮提前结束，也先由原控制器清退，再尝试保存已收取的证据。
    const auto captureStarted = GetTickCount64(); // 包含根来源、后续来源以及全部清退的本轮耗时。
    try { (void)Monitor::captureApiMonitor(request, cancel, &out.capture); }
    catch (...) {
        workerCallbacksEnabled = false;
        out.workerException = true;
        failWorker("api-capture-worker");
        recordException("api-capture-worker"); // 持久槽可能已经保存最终事实；返回副本失败不改写首次回执。
    }
    if (handoff) {
        try {
        handoff->OriginalSourceFinished();
        handoff->Poll();
        const bool rootExited = !out.capture.processes.empty() && out.capture.processes.front().exited;
        if (out.capture.started && rootExited && readyAt)
        {
            // 根进程自然退出后仍保留已接管来源及在途准入，直到原区间结束、取消或整链退出。
            while (workerCallbacksEnabled && !cancel.load() && (target.durationMs == 0 || GetTickCount64() - *readyAt < target.durationMs) &&
                handoff->HasActiveAgents())
            {
                request.onControlPoll();
                request.onResidentPoll({}); // 原capture已结束，不保留其service回调或重开根reader。
                Sleep(5);
            }
            out.capture.cancelled = cancel.load();
            out.capture.intervalElapsedMs = GetTickCount64() - *readyAt;
            if (target.durationMs && !out.capture.cancelled && *out.capture.intervalElapsedMs >= target.durationMs)
            {
                out.capture.completedInterval = true;
            }
        }
        } catch (...) {
            workerCallbacksEnabled = false;
            recordException("api-transfer-worker");
        }
        // 全链结束后先关闭端侧新动作准入，清退失败仍由端侧原owner保留。
        controlProgress.closing = true;
        try { emitControl(); }
        catch (...) { recordException("api-closing-control"); }
        // 先停止并排空各子来源，最后一批仍经同一acceptPacket归档，随后才能封原API终段。
        try { if (captureScope) captureScope->Close(); }
        catch (...) { recordException("api-closing-scope"); }
        sealOnExit.handoffAttempted = true; // 清退即使抛出也不由析构偷偷再试。
        const bool rootExitedForClose = !out.capture.processes.empty() && out.capture.processes.front().exited;
        const char* closeReason = cancel.load() ? "capture-cancelled" : !workerCallbacksEnabled || out.workerException ?
            "capture-worker-failed" : out.capture.completedInterval ? "capture-duration-elapsed" :
            rootExitedForClose ? "root-exited-chain-ended" : "root-source-ended";
        try { handoff->Close(closeReason); }
        catch (...) {
            recordException("api-transfer-cleanup"); // 诊断分配不得跳过网络与ETW的独立停止。
        }
        out.capture.cancelled = out.capture.cancelled || cancel.load();
    }
    if (screenshots)
    {
        try
        {
            screenshots->Stop(); // 采集区间已经结束，写完剩余的图。
            out.screenshots = screenshots->Status();
        }
        catch (...) { recordException("window-screenshots"); }
    }
    if (!controlProgress.closing)
    {
        controlProgress.closing = true;
        try { emitControl(); }
        catch (...) { recordException("api-closing-control"); }
    }
    if (network)
    {
        try { if (captureScope) captureScope->Close(); } // 无handoff时也冻结尾包授权窗口。
        catch (...) { recordException("api-closing-scope"); }
        sealOnExit.networkAttempted = true; // 记录实际尝试，后续诊断失败不重复清退。
        try { network->Close(); } // 一个来源失败不能跳过其它来源的停止/排空。
        catch (...) {
            recordException("api-network-cleanup");
        }
        try
        {
        out.networkTraffic = network->Receipt();
        if (networkTargetFailures && out.networkTraffic->status)
        {
            // 来源可正常清退但下一目标未加入时仍报告部分结果；具体准入原因保留在diagnostics。
            out.networkTraffic->status = Failure(ProjectError::InvalidArgument, "networkTargetAdmission");
        }
        const auto& receipt = *out.networkTraffic; // 网络失败保留API已发布前缀并单独报告。
        // 显式请求网络时，来源Ready但零字节也属于网络部分结果；保留已成功归档的API证据。
        const bool failed = !receipt.status || !receipt.sourceReady || !receipt.cleanupConfirmed ||
            !receipt.HasCapturedTraffic() || receipt.queueDropped || receipt.sourceGap || receipt.unsupportedPackets ||
            receipt.scopeUnknownPackets || receipt.scopeIdentityFailures ||
            (receipt.reason != "cancelled" && receipt.reason != "target-exited" &&
                receipt.reason != "duration-elapsed" && receipt.reason != "stopped");
        if (failed)
        {
            if (out.capture.code == 0)
            {
                out.capture.code = 6;
            }
            out.capture.errors.emplace_back(L"network capture incomplete; inspect networkTraffic receipt");
        }
        }
        catch (...)
        {
            out.workerException = true;
            failWorker("api-network-receipt");
            recordException("api-network-receipt"); // 投影失败仍继续原ETW停止，不跳过独立来源。
        }
    }
    // 先清退和封存ETW，API终段才能冻结其独立结果；两路仍复用原worker串行写入。
    try { if (captureScope) captureScope->Close(); }
    catch (...) { recordException("api-closing-scope"); }
    if (etwSource && etwTarget) {
        auto& etw = *out.etw;
        bool drainFailed = false; // 排空已移出批次后发生异常，不再尝试终段或覆盖本次失败。
        sealOnExit.etwAttempted = true; // STOP/投影异常都保留原来源，下一次仅显式恢复。
        try {
            etw.stopped = etwSource->stop([&]
            {
                // STOP尾包仍由原writer排空；失败只停止归档回调，不能中断原来源的停止和join。
                if (drainFailed || !etw.archiveStatus || !etw.checkpointStatus)
                {
                    return;
                }
                try
                {
                    flushEtw(false, {});
                }
                catch (...)
                {
                    drainFailed = true;
                    recordException("api-etw-drain");
                    if (etw.archiveStatus)
                    {
                        etw.archiveStatus = Failure(ProjectError::IoError, "apiEtwDrainException", ERROR_GEN_FAILURE);
                    }
                }
            });
            sources.etwComplete = etw.stopped;
            etw.source = etwSource->status();
            if (etw.started && etw.stopped && !drainFailed && etw.archiveStatus && etw.checkpointStatus)
            {
                // 只有此前排空和发布均成功才封终段，避免缺失批次被后续成功掩盖。
                const auto* reason = out.capture.cancelled ? "cancelled" :
                    out.capture.completedInterval ? "duration-limit" : "cooperative-ended";
                flushEtw(true, reason);
                etw.source = etwSource->status();
            }
        } catch (...) {
            recordException("api-etw-cleanup");
            if (etw.archiveStatus)
            {
                etw.archiveStatus = Failure(ProjectError::IoError, "apiEtwCleanupException", ERROR_GEN_FAILURE);
            }
        }
    }
    sources.Seal(); // API终段之前关闭晚包回调；恢复可补同writer的raw-native异常事务，不再提交API原包。
    if (out.archiveStatus && !pending.empty())
    {
        // 终批map的原坐标必须先刷盘/读回并通知Handoff，再冻结终段中的全量关联历史。
        // 这次只封普通包前缀；不重消费已封存ETW，也不把计划坐标放进终态回执。
        commit({}, false);
    }
    if (out.rules.evaluationPending && out.capture.cleanupComplete && (!handoff || handoff->CleanupComplete())) {
        const Monitor::CaptureIntervalScope interval(out.derivedTiming[2]);
        EvaluateCommittedApiRulesAfterCleanup(document, out.sample.sampleId, checkpoint.ordinal, database, cancel, out.rules);
    }
    std::optional<bool> terminalHandoffIncomplete; // 只有真实最终Describe/Incomplete成功后才记录该独立事实。
    if (out.imageIntegrityRequested && out.imageIntegrityExitCode != 0 && out.capture.code == 0)
        out.capture.code = 6; // 原系统capture已经返回，冻结终段前才合并该独立不完整状态。
    if (handoff)
    {
        try
        {
            // 最终回执在解除借用之后冻结；历史终段与三端结束结果读取同一份真实清退状态。
            // 不以callbacksDetached代替清退成功，原准入失败、丢包和恢复错误仍由Incomplete保留。
            out.transferHandoff = handoff->Describe();
            // 最终源回执和stdout保留同一计时；旧workerTiming格式不变，现场值不回填旧档。
            JsonArray presentationIntervals;
            constexpr const char* presentationStages[]{"control-input", "progress-description", "progress-fingerprint", "progress-delivery"};
            for (std::size_t i = 0; i < presentationTiming.size(); ++i) {
                const auto& timing = presentationTiming[i];
                presentationIntervals.push_back(Object({{"stage", Text(presentationStages[i])},
                    {"calls", Number(timing.calls)}, {"totalMs", Number(timing.totalMs)}, {"maxMs", Number(timing.maxMs)},
                    {"maxBegin100ns", timing.calls ? Number(timing.maxBegin100ns) : JsonValue::makeNull()},
                    {"maxEnd100ns", timing.calls ? Number(timing.maxEnd100ns) : JsonValue::makeNull()}}));
            }
            auto handoffFields = *out.transferHandoff.asObject();
            handoffFields.emplace_back("capturePresentationTiming", Object({
                {"measurement", Text("inclusive-monotonic-elapsed-ms; nested intervals overlap; final source receipt only")},
                {"intervals", JsonValue::makeArray(std::move(presentationIntervals))}}));
            out.transferHandoff = Object(std::move(handoffFields));
            terminalHandoffIncomplete = handoff->Incomplete();
            if (*terminalHandoffIncomplete)
            {
                if (out.capture.code == 0) out.capture.code = 6;
                out.capture.errors.emplace_back(L"automatic transfer handoff incomplete; inspect transferHandoff receipt");
            }
        }
        catch (...)
        {
            recordException("api-transfer-receipt");
        }
    }
    if (!out.capture.processes.empty() && out.capture.processes.front().connected) {
        try {
        const auto& process = out.capture.processes.front(); // 合作入口固定单个进程实例。
        if (plan.isNull()) {
            const auto image = processImages.find({target.pid, target.creationFileTime}); // 零调用终段同样保留根已采资料。
            plan = ApiPlan(*document.Info(), apiSample, target, apiEpoch, process.session, database,
                image == processImages.end() ? std::nullopt : image->second, request, document.FrozenSamplingEnvironment(), multiProcess);
        }
        const auto* reason = out.capture.cancelled ? "cancelled" : out.capture.completedInterval ? "duration-limit" :
            process.exited ? "target-exited" : target.mode == ApiCaptureMode::ExplicitAttachment ?
            "attachment-ended" : "cooperative-ended"; // 停止原因独立于 Agent 丢失和 EOF。
        JsonObject endFields{{"kind", Text(kApiFollowEndKind)}, {"stopReason", Text(reason)},
            {"workerTiming", ApiCaptureWorkerTimingJson(out)},
            {"resumeRootAdmission", Object({
                {"ResumeThread", Object({{"scopeRejected", Number(out.resumeRootScopeRejected[0])},
                    {"preFiltered", Number(out.resumeRootPreFiltered[0])}})},
                {"NtResumeThread", Object({{"scopeRejected", Number(out.resumeRootScopeRejected[1])},
                    {"preFiltered", Number(out.resumeRootPreFiltered[1])}})}})},
            {"captureStatus", ApiCaptureStatusDocument(out.capture, terminalHandoffIncomplete)},
            {"startup", ApiCaptureStartupJson(out.capture.startup)},
            {"lifecycle", ApiCaptureLifecycleJson(out)},
            {"transferHandoff", out.transferHandoff},
            {"imageIntegrityIndex", ProcessImageIntegrityArchiveIndex(out.imageIntegrity)},
            {"imageFollow", out.imageFollow},
            {"imageIntegrityExitCode", out.imageIntegrityRequested ?
                JsonValue::makeUInt(out.imageIntegrityExitCode) : JsonValue::makeNull()},
            {"networkTraffic", ApiCaptureNetworkJson(out.networkTraffic)},
            {"agentEtw", ApiCaptureEtwJson(out.etw)},
            {"source", Object({{"kind", Text("cooperative-pipe")}, {"readerPid", JsonValue::makeUInt(process.pid)},
                {"readerCreation100ns", Number(process.creation)}, {"sessionIdentity", Number(process.session)},
                {"validatedRows", Number(out.ordinaryPackets)}, {"agentReportedDrops", Number(process.agentDropped)},
                {"invalidPackets", Number(out.capture.invalidPackets)},
                {"processExit", ApiCaptureProcessExitJson(process)},
                {"termination", ApiCaptureTerminationJson(process)},
                {"state", Text(process.cleanPipeEof ? "pipe-eof" : "unconfirmed-end")}})}};
        if (target.mode == ApiCaptureMode::ExplicitAttachment) {
            // 保存控制器当时的独立回执；重开归档不因此取得新的控制权或认证生产者。
            endFields.emplace_back("attachmentReceipt", Object({
                {"identityVerified", JsonValue::makeBool(out.capture.attachmentIdentityVerified)},
                {"agentLoadAttempted", JsonValue::makeBool(out.capture.agentLoadAttempted)},
                {"agentModuleVerified", JsonValue::makeBool(out.capture.agentModuleVerified)},
                {"agentReady", JsonValue::makeBool(out.capture.started)},
                {"hooksRemoved", JsonValue::makeBool(process.removed)},
                {"cleanPipeEof", JsonValue::makeBool(process.cleanPipeEof)},
                {"cleanupComplete", JsonValue::makeBool(out.capture.cleanupComplete)}}));
        }
        // 两流沿同一真实来源终态各自封段；覆盖流只使用自己的validatedRows计数。
        if (coverageRootPlan.isNull()) coverageRootPlan = plan;
        if (out.coverageArchiveStatus)
            out.coverageArchiveStatus = coverageArchive.Seal(coverageRootPlan, Object(endFields));
        out.coverageArchiveSealed = static_cast<bool>(out.coverageArchiveStatus);
        out.coverageArchive = coverageArchive.Describe();
        if (!out.coverageArchiveStatus) failWorker("api-coverage-archive");
        // 普通终档保存封段后的独立水位；不把终档summary变成覆盖原包证据。
        for (auto& [key, value] : endFields)
        {
            if (key == "lifecycle") value = ApiCaptureLifecycleJson(out);
        }
        if (out.archiveStatus) commit(Object(std::move(endFields)));
        } catch (...) {
            out.workerException = true;
            failWorker("api-terminal-archive");
            out.archiveStatus = Failure(ProjectError::IoError, "apiTerminalArchiveException", ERROR_GEN_FAILURE);
        }
    }
    if (controlCallbackFailed)
    {
        if (!out.capture.code)
        {
            out.capture.code = 6;
        }
        out.capture.errors.emplace_back(L"live control callback failed; original owner cleanup remains required");
    }
    out.omittedClues = receivedClues - out.retainedClues;
    // 最后一批原包提交和规则求值之后再汇总；共享终态供CLI、Qt、Light使用，不因端侧漏判而改写完成语义。
    // 原有非零采集码保持不变，存储错误仍由archiveStatus与独立ETW阶段报告，不折成普通成功。
    if (out.capture.code == 0 && (out.failureStage || out.Incomplete()))
    {
        out.capture.code = 6;
    }
    publishProgress(true); // 全部来源清退且最后API批次已处理后发布，最终候选不会仍指向前一段。
    out.capture.elapsedMs = GetTickCount64() - captureStarted; // 包含网络与ETW实际清退/封段；Ready区间仍用intervalElapsedMs。
    sources.Seal(); // API终段保持冻结；后续仅原责任恢复及同writer的raw-native异常归档，不交付晚包通知。
    }
    catch (...)
    {
        sources.Seal(); // 原来源仍在receipt内；投影异常不得销毁未清责任或保留悬空回调。
        if (!sources.exception)
        {
            sources.exception = std::current_exception(); // guard已先解除借用并尝试原来源清退。
        }
        out.workerException = true;
        failWorker("api-worker-exception");
        out.omittedClues = receivedClues - out.retainedClues;
        // 原capture可能已经发布；外层投影异常只记worker与独立异常，不改写首次采集事实。
    }
    return out; // 返回投影复制失败不改写已经冻结的首次结果；持久槽始终持有原责任。
}

} // namespace Ksword::BehaviorAnalysis
