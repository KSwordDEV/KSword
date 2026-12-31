#include "ProjectEtwEvidence.h"

#include "ProjectEtwCheckpoint.h"
#include "ProjectStorage.h"

#include <charconv>
#include <iterator>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace Archive = ks::cli::behavior_analysis::archive;
using namespace ks::r3::monitor;
using namespace ProjectStorage;
using V = Evidence::JsonValue;

constexpr std::array<std::string_view, static_cast<std::size_t>(PassiveEtwQueueDropReason::Count)> kDropReasonKeys{
    "recordCapacity", "byteCapacity", "waitTimeoutRecordCapacity", "waitTimeoutByteCapacity",
    "waitReleasedRecordCapacity", "waitReleasedByteCapacity", "recordExceedsByteBudget"};

// 按原生状态返回稳定的回执标识，供 CLI 和 Stored 尾记使用。
const char* SourceState(PassiveEtwState state)
{
    switch (state) {
    case PassiveEtwState::Idle: return "idle";
    case PassiveEtwState::Starting: return "starting";
    case PassiveEtwState::Running: return "running";
    case PassiveEtwState::Stopping: return "stopping";
    case PassiveEtwState::Stopped: return "stopped";
    case PassiveEtwState::AccessDenied: return "access-denied";
    case PassiveEtwState::ProviderUnavailable: return "provider-unavailable";
    case PassiveEtwState::CleanupPending: return "cleanup-pending";
    case PassiveEtwState::Failed: return "failed";
    }
    return "failed";
}

// 将原生启动中止阶段投影为稳定字符串，未中止时返回空值。
V StartupAbort(EtwStartupAbort stage)
{
    switch (stage) {
    case EtwStartupAbort::BeforeOpenTrace: return Text("before-open-trace");
    case EtwStartupAbort::BeforeProcessTrace: return Text("before-process-trace");
    case EtwStartupAbort::None: return V::makeNull();
    }
    return V::makeNull();
}

// 将本地 GUID 转为归档使用的小写无括号形式。
std::string GuidText(const GUID& guid)
{
    constexpr char digits[] = "0123456789abcdef"; // 与旧归档一致的小写无括号GUID。
    std::string text(36, '-'); // 固定格式直接填充，避免每条事件构造临时宽字符串。
    const auto hex = [&](std::size_t offset, std::uint64_t value, std::size_t length)
    {
        for (std::size_t index = 0; index < length; ++index)
        {
            text[offset + length - index - 1] = digits[value & 15];
            value >>= 4;
        }
    };
    hex(0, guid.Data1, 8);
    hex(9, guid.Data2, 4);
    hex(14, guid.Data3, 4);
    for (std::size_t index = 0; index < 8; ++index)
    {
        hex(index < 2 ? 19 + index * 2 : 24 + (index - 2) * 2, guid.Data4[index], 2);
    }
    return text;
}

// 向已有JSON正文追加无符号十进制；所有原生标量均在u64范围内，固定缓冲足够。
void AppendNumber(std::string& text, std::uint64_t value)
{
    char digits[32]{}; // 包含u64最多20位十进制字符，不分配临时字符串。
    const auto converted = std::to_chars(std::begin(digits), std::end(digits), value);
    text.append(digits, converted.ptr);
}

// 输入已复制事件和同批转义后的来源/Provider；输出沿原schema的JSON，载荷仍独立归档。
// 固定键、GUID与数值直接追加，来源代次和可选已采名称由共享JSON编码器转义。
std::string RecordMetadata(const PassiveEtwRecord& record, std::string_view epoch, std::string_view provider)
{
    const auto& desc = record.descriptor; // 保留所有事件描述符的原值。
    std::string text; // 本条拥有的正文只分配一次，不构造二十多个临时JsonValue及键字符串。
    text.reserve(record.captureContext ? 1280 : 896); // system上下文多出的固定字段也一次预留，避免逐条再次分配。
    text = "{\"kind\":\"etw-observation-v1\",\"sourceEpoch\":";
    text.append(epoch);
    text.append(",\"providerId\":\"");
    text.append(provider);
    text.append("\",\"descriptor\":{");
    const auto number = [&](std::string_view key, std::uint64_t value)
    {
        text.append(key);
        AppendNumber(text, value);
    };
    const auto count = [&](std::string_view key, std::uint64_t value)
    {
        // 归档既有u64字段以十进制字符串保存，优化不能把它们改成JSON数值。
        text.append(key);
        text.push_back('"');
        AppendNumber(text, value);
        text.push_back('"');
    };
    number("\"id\":", desc.id);
    number(",\"version\":", desc.version);
    number(",\"channel\":", desc.channel);
    number(",\"level\":", desc.level);
    number(",\"opcode\":", desc.opcode);
    number(",\"task\":", desc.task);
    count(",\"keyword\":", desc.keyword);
    text.push_back('}');

    // 不修改报头角色或时钟来源；缺接收时钟时两字段仍保存null。
    number(",\"headerPid\":", record.headerPid);
    number(",\"headerTid\":", record.headerTid);
    if (record.headerProcessName)
    {
        // 报头名称保留创建代次，不能与payload的目标名称混为同一身份。
        text.append(",\"headerProcessName\":");
        text.append(Evidence::WriteJson(Evidence::EtwCapturedProcessNameDocument(record.headerProcessName)));
    }
    number(",\"headerFlags\":", record.headerFlags);
    if (record.bufferContext) {
        const auto& context = *record.bufferContext;
        text.append(",\"bufferContext\":{\"layout\":\"");
        text.append(context.processorIndexLayout ? "index16" : "number8");
        number("\",\"processorData\":", context.processorData);
        number(",\"loggerId\":", context.loggerId);
        if (context.processorIndexLayout)
        {
            number(",\"processorIndex\":", context.processorData);
            text.append(",\"processorNumber\":null,\"alignment\":null}");
        }
        else
        {
            text.append(",\"processorIndex\":null");
            number(",\"processorNumber\":", context.processorData & 255u);
            number(",\"alignment\":", context.processorData >> 8);
            text.push_back('}');
        }
    }
    if (record.captureContext) {
        // 高频system记录不再逐条构造两棵JsonValue对象；键序、类型及null与原公共投影一致。
        const auto& context = *record.captureContext;
        text.append(",\"captureContext\":{\"profile\":\"kernel-syscall-v1\",\"clientContext\":1,"
            "\"timestampDomain\":\"qpc\",\"rawTimestamp\":true");
        count(",\"sourceTimestamp\":", context.sourceTimestamp);
        if (context.sourceQpcFrequencyHz) count(",\"sourceQpcFrequencyHz\":", *context.sourceQpcFrequencyHz);
        else text.append(",\"sourceQpcFrequencyHz\":null");
        count(",\"sourceSequence\":", context.sourceSequence);
        count(",\"queueDroppedBefore\":", context.queueDroppedBefore);
        text.push_back('}');
        text.append(",\"sourceFileTime100ns\":null"); // 原QPC未转换，不能冒FILETIME或以0表示已知时刻。
    } else {
        count(",\"sourceFileTime100ns\":", record.sourceFileTime100ns);
    }
    if (record.receivedQpc)
    {
        count(",\"receiveQpc\":", *record.receivedQpc);
        count(",\"qpcFrequencyHz\":", record.qpcFrequencyHz);
    }
    else
    {
        text.append(",\"receiveQpc\":null,\"qpcFrequencyHz\":null");
    }
    text.append(",\"activityId\":\"");
    text.append(GuidText(record.activityId));
    text.append("\",\"relatedActivityId\":");
    if (record.relatedActivityId)
    {
        text.push_back('"');
        text.append(GuidText(*record.relatedActivityId));
        text.push_back('"');
    }
    else
    {
        text.append("null");
    }

    // 扩展项、原长度、坏载荷和真正保存长度保留原字段及类型，不因编码优化补造内容。
    number(",\"extendedDataCount\":", record.extendedDataCount);
    number(",\"originalPayloadBytes\":", record.originalPayloadBytes);
    text.append(",\"malformedPayload\":");
    text.append(record.malformedPayload ? "true" : "false");
    count(",\"storedPayloadBytes\":", record.payloadPrefix.size());
    if (record.tdhSchemaStatus)
    {
        text.append(",\"tdhSchema\":{\"format\":\"trace-event-info-v1\",\"win32Error\":");
        AppendNumber(text, *record.tdhSchemaStatus);
        text.append(",\"bytesHex\":\"");
        constexpr char hex[] = "0123456789abcdef";
        for (const auto byte : record.tdhSchema)
        {
            text.push_back(hex[byte >> 4]);
            text.push_back(hex[byte & 15]);
        }
        text.append("\"}");
    }
    text.push_back('}');
    return text;
}

// 将 Stored 追加回执转换成项目错误，并保留底层 Win32 失败码。
ProjectResult AppendResult(const Archive::RawEvidenceReceipt& receipt)
{
    if (receipt.result.status == Archive::SegmentWriteStatus::Ok) return {};
    if (receipt.result.status == Archive::SegmentWriteStatus::IoError) {
        return WinFailure("archiveRawWrite", receipt.result.error.win32Error);
    }
    return Failure(ProjectError::InvalidArgument, "archiveRawInput");
}
} // namespace

bool ReadEtwLocalQueueDiagnostics(const Evidence::JsonValue& source, std::optional<EtwLocalQueueDiagnostics>& out)
{
    out.reset();
    const auto* group = source.find("localQueueDiagnostics");
    if (!group) return true; // 旧档缺字段Unknown，不把默认零当作历史事实。
    if (!Fields(*group, {"version", "dropReasons", "stopPumpFallbacks", "stopPumpFallbackDropped"})) return false;
    const auto* version = group->find("version");
    std::uint64_t revision = 0, dropped = 0;
    if (!version || version->type() != Evidence::JsonType::UInt || !version->tryGetU64(revision) || revision != 1 ||
        !GetNumber(source, "queueDropped", dropped)) return false;
    const auto* reasons = group->find("dropReasons");
    const auto* fields = reasons ? reasons->asObject() : nullptr;
    if (!fields || fields->size() != kDropReasonKeys.size()) return false;
    EtwLocalQueueDiagnostics parsed;
    for (std::size_t index = 0; index < kDropReasonKeys.size(); ++index)
        if (!GetNumber(*reasons, kDropReasonKeys[index], parsed.reasons.values[index])) return false;
    if (!parsed.reasons.AccountsFor(dropped) || !GetNumber(*group, "stopPumpFallbacks", parsed.stopPumpFallbacks) ||
        !GetNumber(*group, "stopPumpFallbackDropped", parsed.stopPumpFallbackDropped) ||
        parsed.stopPumpFallbackDropped > dropped || (!parsed.stopPumpFallbacks && parsed.stopPumpFallbackDropped)) return false;
    out = parsed;
    return true;
}

bool EtwLocalQueueDiagnosticsContinue(const Evidence::JsonValue& previous, const Evidence::JsonValue& current)
{
    std::optional<EtwLocalQueueDiagnostics> before, after;
    if (!ReadEtwLocalQueueDiagnostics(previous, before) || !ReadEtwLocalQueueDiagnostics(current, after)) return false;
    if (!before) return true;
    if (!after || after->stopPumpFallbacks < before->stopPumpFallbacks ||
        after->stopPumpFallbackDropped < before->stopPumpFallbackDropped) return false;
    for (std::size_t index = 0; index < before->reasons.values.size(); ++index)
        if (after->reasons.values[index] < before->reasons.values[index]) return false;
    return true;
}

Evidence::JsonValue EtwSourceReceipt(const PassiveEtwStatus& status)
{
    const auto& native = status.native; // 来源的实际原生状态。
    const auto& stop = native.stopStatuses; // 历次 STOP 的底层返回码。
    Evidence::JsonArray filters; // 与来源同锁冻结的真实PID筛选目录，空数组为未设置过滤。
    for (const auto pid : status.headerPidFilters)
    {
        filters.push_back(V::makeUInt(pid));
    }
    Evidence::JsonArray providers; // 每个Provider的实际启用结果，不能用首个成功掩盖其余失败。
    for (const auto& provider : native.providers)
    {
        std::string guid; // 原生回执GUID是ASCII，保留其原格式。
        for (const auto ch : provider.guid)
        {
            guid.push_back(static_cast<char>(ch));
        }
        Evidence::JsonObject receipt{{"providerId", Text(guid)}, {"enableWin32Error", V::makeUInt(provider.status)},
            {"payloadTargetRouting", V::makeBool(provider.payloadTargetRouting)},
            {"headerPidFilterApplied", V::makeBool(provider.headerPidFilterApplied)},
            {"headerPidFilterWin32Error", V::makeUInt(provider.headerPidFilterStatus)}};
        if (provider.systemEnableFlags) receipt.emplace_back("enableMethod", Text("system-enable-flags"));
        providers.push_back(V::makeObject(std::move(receipt)));
    }
    // 未尝试的操作或未知计数保留为空，避免与原生零值混淆。
    const auto optional = [](bool known, ULONG value) { return known ? V::makeUInt(value) : V::makeNull(); };
    Evidence::JsonObject receipt{{"state", Text(SourceState(status.state))}, {"sourceEpoch", Text(status.sourceEpoch)},
        {"headerPidFilters", V::makeArray(std::move(filters))},
        {"providers", V::makeArray(std::move(providers))},
        {"inputWin32Error", V::makeUInt(status.inputError)},
        {"startWin32Error", optional(native.startAttempted, native.startStatus)},
        {"enableWin32Error", native.providers.empty() ? V::makeNull() : V::makeUInt(native.providers.front().status)},
        {"openWin32Error", optional(native.openAttempted, native.openStatus)},
        {"startupAbort", StartupAbort(native.startupAbort)},
        {"processAttempted", V::makeBool(native.processAttempted)},
        {"processWin32Error", optional(native.processCompleted, native.processStatus)},
        {"tailDeliveryUnconfirmed", V::makeBool(native.tailDeliveryUnconfirmed)},
        {"closeWin32Error", optional(native.closeAttempted, native.closeStatus)},
        {"firstStopWin32Error", stop.empty() ? V::makeNull() : V::makeUInt(stop.front())},
        {"lastStopWin32Error", stop.empty() ? V::makeNull() : V::makeUInt(stop.back())},
        {"stopAttempts", Number(stop.size())}, {"nativeSessionStopped", V::makeBool(native.sessionStopped)},
        {"callbackFailed", V::makeBool(native.callbackFailed)},
        {"eventsLost", optional(native.statisticsKnown, native.eventsLost)},
        {"logBuffersLost", optional(native.statisticsKnown, native.logBuffersLost)},
        {"realTimeBuffersLost", optional(native.statisticsKnown, native.realTimeBuffersLost)},
        {"providerEvents", Number(status.providerEvents)}, {"headerFiltered", Number(status.headerFiltered)},
        {"preFiltered", Number(status.preFiltered)},
        {"enqueued", Number(status.enqueued)}, {"queued", Number(status.queued)},
        {"queuedBytes", Number(status.queuedBytes)},
        {"queueDropped", Number(status.queueDropped)}, {"payloadTruncated", Number(status.payloadTruncated)},
        {"payloadLayoutUnknown", Number(status.payloadLayoutUnknown)},
        {"payloadUnrelatedFiltered", Number(status.payloadUnrelatedFiltered)},
        {"malformedPayload", Number(status.malformedPayload)}};
    if (status.localQueueDiagnosticsKnown) {
        Evidence::JsonObject reasons;
        for (std::size_t index = 0; index < kDropReasonKeys.size(); ++index)
            reasons.emplace_back(std::string(kDropReasonKeys[index]), Number(status.queueDropReasons.values[index]));
        receipt.emplace_back("localQueueDiagnostics", Object({{"version", V::makeUInt(1)},
            {"dropReasons", V::makeObject(std::move(reasons))}, {"stopPumpFallbacks", Number(status.stopPumpFallbacks)},
            {"stopPumpFallbackDropped", Number(status.stopPumpFallbackDropped)}}));
    }
    if (native.profile == EtwTraceProfile::KernelSyscallV1) {
        receipt.emplace_back("etwProfile", Text("kernel-syscall-v1"));
        receipt.emplace_back("captureScope", Text("system-kernel"));
        receipt.emplace_back("clientContext", V::makeUInt(1));
        receipt.emplace_back("timestampDomain", Text("qpc"));
        receipt.emplace_back("rawTimestamp", V::makeBool(true));
        receipt.emplace_back("systemEnableFlags", V::makeUInt(native.systemEnableFlags));
        receipt.emplace_back("systemSupportReceived", Number(status.systemSupportReceived));
        receipt.emplace_back("systemSequenceExhausted", V::makeBool(status.systemSequenceExhausted));
    }
    return V::makeObject(std::move(receipt));
}

ProjectResult AppendEtwObservations(Archive::RawEvidenceArchive& writer, std::span<const PassiveEtwRecord> rows)
{
    std::vector<std::string> metadata; // 保留每条 JSON 到本批 Append 完成为止。
    std::vector<Archive::RawEvidenceInput> inputs; // 借用本批元数据与载荷。
    metadata.reserve(rows.size());
    inputs.reserve(rows.size());
    std::string sourceEpoch; // 仅缓存本批相邻相同来源，跨批释放，不建立随采样增长的目录。
    std::string encodedEpoch;
    GUID provider{}; // 相邻Provider复用格式化文本，GUID变化时立即替换。
    std::string providerText;
    for (const auto& row : rows) {
        if (encodedEpoch.empty() || sourceEpoch != row.sourceEpoch)
        {
            sourceEpoch = row.sourceEpoch;
            encodedEpoch = Evidence::WriteJson(Text(sourceEpoch));
        }
        if (providerText.empty() || !IsEqualGUID(provider, row.provider))
        {
            provider = row.provider;
            providerText = GuidText(provider);
        }
        metadata.push_back(RecordMetadata(row, encodedEpoch, providerText));
        const auto& bytes = row.payloadPrefix; // 本条实际保存的载荷前缀。
        inputs.push_back({metadata.back(), bytes.empty() ? std::string_view{} :
            std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size())});
    }
    return AppendResult(writer.Append(inputs));
}

ProjectResult CommitFiniteEtwEvidence(ProjectDocument& project, std::string_view sampleId,
    ProjectEvidenceLane lane, const V& plan, std::string_view reason, PassiveEtwSource& source,
    Archive::RawEvidenceReceipt& raw, ProjectResult& checkpoint)
{
    const auto* info = project.Info(); // 当前项目写租约对应的真实身份。
    auto status = source.status(); // 原生停止后，入队总数不再推进。
    std::string provider; // 冻结计划声明的唯一 provider。
    if (!info || !GetUuid(plan, "providerId", provider) || status.sourceEpoch.empty()) {
        return Failure(ProjectError::InvalidArgument, "archiveEtwPlan");
    }

    // 有限采样固定为首段。封段顺序为冻结计划、实际观察和排空后的尾记。
    const auto append = [&](Archive::RawEvidenceArchive& writer) -> ProjectResult {
        const auto planText = Evidence::WriteJson(plan); // 采样计划的 UTF-8 正文。
        const Archive::RawEvidenceInput head{planText, {}}; // 计划记录无原始字节。
        if (const auto result = AppendResult(writer.Append(std::span(&head, 1))); !result) return result;
        constexpr std::size_t batchSize = 32; // 每批限制元数据和暂存字节。
        for (auto rows = source.drain(batchSize); !rows.empty(); rows = source.drain(batchSize)) {
            if (const auto result = AppendEtwObservations(writer, rows); !result) return result;
        }
        status = source.status();
        const auto endText = Evidence::WriteJson(Object({{"kind", Text("etw-capture-end-v1")},
            {"stopReason", Text(reason)}, {"source", EtwSourceReceipt(status)}})); // 排空后的实际回执。
        const Archive::RawEvidenceInput tail{endText, {}}; // 终态记录无原始字节。
        return AppendResult(writer.Append(std::span(&tail, 1)));
    };
    const auto written = project.WriteRawEvidenceSegment({info->projectId, sampleId, 1, {}, append, lane}, raw);
    if (!written) return written;
    if (!raw.flushed || raw.flushed->lastSequence != status.enqueued + 2) {
        return Failure(ProjectError::Corrupt, "archiveRawVerification");
    }

    // 保留原始段独立核验。发布覆盖记录时再校验计数、来源和散列。
    Archive::RawEvidenceScanResult checked; // Stored 读侧实际验证的段边界。
    const auto read = project.ReadRawEvidenceSegment({info->projectId, sampleId, 1,
        raw.flushed->byteOffset, 0, {}, std::nullopt, lane}, checked);
    if (!read) return read;
    if (!checked.VerifiedBoundary(*raw.flushed)) return Failure(ProjectError::Corrupt, "archiveRawVerification");

    const auto statistic = [known = status.native.statisticsKnown](ULONG value) -> std::optional<std::uint32_t> {
        if (!known) return std::nullopt;
        return static_cast<std::uint32_t>(value);
    }; // 未知的原生统计不能写成零。
    const Archive::EtwCoverageV1 coverage{provider, status.sourceEpoch, 1, 1, raw.flushed->lastSequence,
        status.enqueued, statistic(status.native.eventsLost), statistic(status.native.logBuffersLost),
        statistic(status.native.realTimeBuffersLost), status.queueDropped, status.payloadTruncated, status.malformedPayload};
    ProjectEtwCheckpoint published; // 已提交的 raw／records 前缀，由项目保存。
    checkpoint = project.PublishEtwCheckpoint(sampleId, *raw.flushed, coverage, published, lane);
    return {};
}

} // namespace Ksword::BehaviorAnalysis
