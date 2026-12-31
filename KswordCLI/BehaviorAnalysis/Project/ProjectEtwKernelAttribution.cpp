#include "ProjectEtwKernelAttribution.h"

#include "ProjectEtwEvidence.h"
#include "ProjectStorage.h"
#include "../../../shared/usermode/backend/monitor/EtwRecordReplay.h"

#include <limits>
#include <algorithm>
#include <iterator>
#include <set>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace Monitor = ks::r3::monitor;
namespace Archive = ks::cli::behavior_analysis::archive;
using V = Evidence::JsonValue;
using namespace ProjectStorage;

bool Flag(const V& document, std::string_view key, bool expected)
{
    const auto* field = document.find(key);
    bool value = false;
    return field && field->tryGetBool(value) && value == expected;
}

std::optional<std::uint64_t> Count(const V& document, std::string_view key)
{
    std::uint64_t value = 0;
    const auto* field = document.find(key);
    if (!field || (field->type() == Evidence::JsonType::UInt ? !field->tryGetU64(value) : !GetNumber(document, key, value))) return {};
    return value;
}

bool EqualCount(const V& document, std::string_view key, std::uint64_t expected)
{
    const auto value = Count(document, key);
    return value && *value == expected;
}

bool IsSyscall(const Monitor::EtwKernelEventFacts& facts)
{
    return facts.kind == Monitor::EtwKernelEventKind::SyscallEnter || facts.kind == Monitor::EtwKernelEventKind::SyscallExit;
}

void CopySource(const V& terminal, Monitor::EtwKernelAttributionSource& source)
{
    const auto* receipt = terminal.find("source");
    if (!receipt) return;
    source.eventsLost = Count(*receipt, "eventsLost");
    source.logBuffersLost = Count(*receipt, "logBuffersLost");
    source.realTimeBuffersLost = Count(*receipt, "realTimeBuffersLost");
    source.queueDropped = Count(*receipt, "queueDropped");
    source.systemSupportReceived = Count(*receipt, "systemSupportReceived");
    source.systemSequenceExhausted.reset();
    const auto* exhausted = receipt->find("systemSequenceExhausted");
    bool value = false;
    if (exhausted && exhausted->tryGetBool(value)) source.systemSequenceExhausted = value;
}

// 原stopped是PassiveEtwSource完成stop/join后才公开的状态；同时要求真实消费/关闭/STOP回执，
// 不能只凭stopped或checkpoint的finalSegment推导消费尾部完整。
std::string TerminalIssue(const V& terminal, const Monitor::EtwKernelAttributionSource& source, std::uint64_t observations)
{
    const auto* receipt = terminal.find("source");
    if (!receipt) return "source-receipt-missing";
    const auto start = Count(*receipt, "startWin32Error");
    if (start && *start) return "source-unavailable"; // 包含原Win32 5/零观察失败档。
    if (!start) return "source-start-unknown";
    if (!IsNull(*receipt, "startupAbort")) return "source-startup-aborted-or-unknown";
    if (!EqualCount(*receipt, "inputWin32Error", 0) || !EqualCount(*receipt, "enableWin32Error", 0) ||
        !EqualCount(*receipt, "openWin32Error", 0)) return "source-start-or-enable-incomplete";
    const auto* providersValue = receipt->find("providers");
    const auto* providers = providersValue ? providersValue->asArray() : nullptr;
    if (!providers || providers->empty()) return "source-provider-results-missing";
    for (const auto& provider : *providers)
        if (!EqualCount(provider, "enableWin32Error", 0) || !IsString(provider, "enableMethod", "system-enable-flags") ||
            !Flag(provider, "headerPidFilterApplied", false)) return "source-provider-failed-or-unknown";
    if (!Flag(*receipt, "processAttempted", true) || !EqualCount(*receipt, "processWin32Error", 0))
        return "source-consumption-incomplete";
    if (!Flag(*receipt, "tailDeliveryUnconfirmed", false)) return "source-tail-delivery-unconfirmed-or-unknown";
    const auto close = Count(*receipt, "closeWin32Error");
    if (!close || (*close != ERROR_SUCCESS && *close != ERROR_CTX_CLOSE_PENDING && *close != ERROR_INVALID_HANDLE))
        return "source-consumer-close-incomplete";
    const auto stops = Count(*receipt, "stopAttempts");
    if (!stops || !*stops || !EqualCount(*receipt, "firstStopWin32Error", 0) ||
        !EqualCount(*receipt, "lastStopWin32Error", 0) || !Flag(*receipt, "nativeSessionStopped", true))
        return "source-stop-incomplete";
    if (!Flag(*receipt, "callbackFailed", false)) return "source-callback-failed-or-unknown";
    if (!IsString(*receipt, "state", "stopped")) return "source-not-cleanly-retired";
    if (!EqualCount(*receipt, "queued", 0) || !EqualCount(*receipt, "queuedBytes", 0)) return "source-queue-not-drained";
    const auto* filtersValue = receipt->find("headerPidFilters");
    const auto* filters = filtersValue ? filtersValue->asArray() : nullptr;
    if (!filters || !filters->empty()) return "source-header-pid-filtered-or-unknown";
    if (!source.eventsLost || !source.logBuffersLost || !source.realTimeBuffersLost) return "source-native-loss-unknown";
    if (*source.eventsLost || *source.logBuffersLost || *source.realTimeBuffersLost) return "source-native-loss-reported";
    if (!source.queueDropped) return "source-queue-loss-unknown";
    if (*source.queueDropped) return "source-queue-loss-reported";
    if (!source.systemSequenceExhausted) return "source-sequence-state-unknown";
    if (*source.systemSequenceExhausted) return "source-sequence-exhausted";
    if (!source.systemSupportReceived) return "source-support-count-unknown";
    if (*source.systemSupportReceived != observations || !EqualCount(*receipt, "enqueued", observations))
        return "source-support-count-mismatch";
    if (!EqualCount(terminal, "archivedObservations", observations) || !EqualCount(terminal, "scopeFiltered", 0) ||
        !EqualCount(terminal, "scopeUnknown", 0) || !EqualCount(terminal, "scopeRejected", 0))
        return "source-support-coverage-incomplete";
    return "none";
}

std::string ProviderUuid(const V& value)
{
    std::string uuid;
    if (!value.tryGetString(uuid)) return {};
    if (uuid.size() == 38 && uuid.front() == '{' && uuid.back() == '}') uuid = uuid.substr(1, 36);
    for (auto& letter : uuid) if (letter >= 'A' && letter <= 'F') letter = static_cast<char>(letter - 'A' + 'a');
    return IsUuid(uuid) ? uuid : std::string{};
}

bool CompleteProviderCatalog(const V& plan, const V& receipt)
{
    const std::set<std::string> expected{"ce1dbfb4-137e-4da6-87b0-3f59aa102cbc", "3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c",
        "3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c"};
    const auto catalog = [&](const V* field, bool receipts) {
        std::set<std::string> seen;
        const auto* rows = field ? field->asArray() : nullptr;
        if (!rows) return false;
        for (const auto& row : *rows) {
            const auto* id = receipts ? row.find("providerId") : &row;
            if (!id || !seen.insert(ProviderUuid(*id)).second) return false;
        }
        return seen == expected;
    };
    return catalog(plan.find("providerIds"), false) && catalog(receipt.find("providers"), true);
}

// 非终段可以尚未STOP，但已经发生的失败/过滤不能由后来的一张成功回执覆盖。
std::string ReceiptFailure(const V& receipt)
{
    for (const auto key : {"inputWin32Error", "startWin32Error", "enableWin32Error", "openWin32Error", "processWin32Error",
        "firstStopWin32Error", "lastStopWin32Error"}) {
        const auto code = Count(receipt, key);
        if (code && *code) return std::string("source-failure-in-segment:") + key;
    }
    if (Flag(receipt, "tailDeliveryUnconfirmed", true)) return "source-tail-delivery-unconfirmed";
    if (Flag(receipt, "callbackFailed", true)) return "source-callback-failed";
    const auto* abort = receipt.find("startupAbort");
    if (abort && !abort->isNull()) return "source-startup-aborted";
    if (IsString(receipt, "state", "failed") || IsString(receipt, "state", "access-denied") ||
        IsString(receipt, "state", "provider-unavailable")) return "source-failed-in-segment";
    const auto* providersValue = receipt.find("providers");
    if (const auto* providers = providersValue ? providersValue->asArray() : nullptr) {
        for (const auto& provider : *providers) {
            const auto code = Count(provider, "enableWin32Error");
            if ((code && *code) || Flag(provider, "headerPidFilterApplied", true)) return "source-provider-failed-or-filtered-in-segment";
        }
    }
    const auto* filtersValue = receipt.find("headerPidFilters");
    if (const auto* filters = filtersValue ? filtersValue->asArray() : nullptr; filters && !filters->empty())
        return "source-header-pid-filtered-in-segment";
    return {};
}

// 累计计数不能在同epoch中回退；已知原生loss也不能在后来消失。缺值留给终态Unknown处理。
bool CountersContinue(const V& previous, const V& current)
{
    if (!EtwLocalQueueDiagnosticsContinue(previous, current)) return false;
    for (const auto key : {"systemSupportReceived", "enqueued", "queueDropped", "payloadTruncated", "malformedPayload",
        "eventsLost", "logBuffersLost", "realTimeBuffersLost"}) {
        const auto before = Count(previous, key), after = Count(current, key);
        if (before && (!after || *after < *before)) return false;
    }
    if (Flag(previous, "systemSequenceExhausted", true) && !Flag(current, "systemSequenceExhausted", true)) return false;
    if (Flag(previous, "tailDeliveryUnconfirmed", true) && !Flag(current, "tailDeliveryUnconfirmed", true)) return false;
    if (Flag(previous, "callbackFailed", true) && !Flag(current, "callbackFailed", true)) return false;
    return true;
}

struct SegmentDraft {
    V plan, terminal;
    std::vector<Monitor::EtwKernelEventFacts> facts;
    std::vector<ProjectEtwKernelSyscallEvidence> syscalls;
    std::uint64_t planSequence = 0, endSequence = 0;
    std::string issue;
};

ProjectResult ReadSegment(const ProjectDocument& project, const ProjectEtwKernelAttributionRequest& request,
    std::uint64_t ordinal, SegmentDraft& draft, ProjectEtwCheckpoint& checkpoint, bool boundaryOnly = false)
{
    ProjectEtwReadOptions options;
    options.cancelled = request.cancelled;
    options.visitor = [&](const auto& identity, const auto& block, const auto& record, const V& metadata) {
        if (IsString(metadata, "kind", "etw-capture-plan-v1")) {
            draft.plan = metadata; draft.planSequence = record.recordSequence;
        } else if (IsString(metadata, "kind", "etw-capture-end-v1")) {
            draft.terminal = metadata; draft.endSequence = record.recordSequence;
        } else if (!boundaryOnly) {
            const auto& raw = std::get<Archive::RawRecordV1>(record.body);
            const auto bytes = std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(raw.inlineRawData.data()), raw.inlineRawData.size());
            const auto replay = Monitor::ReadArchivedEtwReplayRecord(metadata, bytes);
            if (!replay) { draft.issue = "observation-replay-invalid"; return false; }
            auto facts = Monitor::DecodeEtwKernelEventFacts(*replay);
            if (IsSyscall(facts)) {
                Detection::EvidenceRef evidence;
                evidence.projectId = request.projectId; evidence.sampleId = request.sampleId;
                std::string provider;
                if (!GetUuid(metadata, "providerId", provider)) { draft.issue = "observation-provider-invalid"; return false; }
                evidence.sourceId = "etw:" + provider;
                evidence.sourceGroup = evidence.sourceId; // 沿正式Graph的原ETW来源命名。
                evidence.sourceEpoch = facts.raw.sourceEpoch;
                evidence.raw = Detection::RawLocator{identity.ordinal, record.recordSequence};
                if (facts.raw.captureContext) evidence.sourceSequence = facts.raw.captureContext->sourceSequence;
                draft.syscalls.push_back({std::move(evidence), {}, block.ordinal, block.offset});
            }
            // 支持事件Unknown/截短亦保留；绝不按解码结果、PID、时间或只syscall裁剪输入。
            draft.facts.push_back(std::move(facts));
        }
        return true;
    };
    const auto result = project.ReadEtwCheckpoint(request.sampleId, checkpoint, ordinal, *request.lane, &options);
    if (result) {
        draft.plan = checkpoint.planDocument;
        draft.terminal = checkpoint.terminalDocument;
        draft.planSequence = checkpoint.planRawSequence;
        draft.endSequence = checkpoint.raw.end.lastSequence;
    }
    return result;
}

V Decimal(std::uint64_t value) { return Text(std::to_string(value)); }
V PrefixDocument(const EtwCheckpointPrefix& prefix)
{
    return Object({{"sha256", Text(prefix.sha256)}, {"byteOffset", Decimal(prefix.end.byteOffset)},
        {"blockOrdinal", Decimal(prefix.end.blockOrdinal)}, {"lastSequence", Decimal(prefix.end.lastSequence)}});
}
} // namespace

ProjectResult ReadProjectEtwKernelAttribution(const ProjectDocument& project,
    const ProjectEtwKernelAttributionRequest& request, ProjectEtwKernelAttribution& out)
{
    out = {};
    ProjectEtwKernelAttribution draft;
    draft.projectId = request.projectId; draft.sampleId = request.sampleId; draft.sourceEpoch = request.sourceEpoch;
    draft.lane = request.lane; draft.firstSegment = request.firstSegment;
    draft.source.sourceEpoch = request.sourceEpoch;
    std::vector<Monitor::EtwKernelEventFacts> facts;
    const auto finish = [&](std::string issue, ProjectResult status = {}) -> ProjectResult {
        draft.sourceIssue = std::move(issue); draft.readStatus = status;
        draft.source.coverage = draft.sourceIssue == "none" ? Monitor::EtwKernelSupportCoverage::Complete :
            Monitor::EtwKernelSupportCoverage::Incomplete;
        draft.analysis = Monitor::AttributeEtwKernelEvents(facts, draft.source);
        out = std::move(draft);
        return status;
    };
    if (!project.Info()) return finish("project-not-open", Failure(ProjectError::NotOpen, "project"));
    if (request.projectId != project.Info()->projectId || !IsUuid(request.sampleId) || !IsUuid(request.sourceEpoch) ||
        !request.firstSegment || !request.lane ||
        (*request.lane != ProjectEvidenceLane::Primary && *request.lane != ProjectEvidenceLane::MixedEtw))
        return finish("invalid-explicit-source-request", Failure(ProjectError::InvalidArgument, "kernelAttributionRequest"));
    SampleRecord sample;
    if (const auto read = project.ReadSample(request.sampleId, sample); !read) return finish("sample-unavailable", read);

    std::uint64_t previousSequence = 0;
    if (request.firstSegment > 1) {
        SegmentDraft previous;
        ProjectEtwCheckpoint checked;
        draft.boundarySegment = request.firstSegment - 1;
        if (const auto read = ReadSegment(project, request, draft.boundarySegment, previous, checked, true); !read)
            return finish("source-predecessor-unverified", read);
        const auto* receipt = previous.terminal.find("source");
        std::string epoch;
        if (checked.raw.end.byteOffset != checked.rawFileBytes || !checked.finalSegment || !receipt ||
            !GetUuid(*receipt, "sourceEpoch", epoch) || epoch == request.sourceEpoch)
            return finish("not-source-start", Failure(ProjectError::InvalidArgument, "kernelAttributionSourceStart"));
        const auto start = Count(*receipt, "startWin32Error");
        const auto opened = Count(*receipt, "openWin32Error");
        if ((!Flag(*receipt, "nativeSessionStopped", true) && !(start && *start)) ||
            IsString(*receipt, "state", "starting") || IsString(*receipt, "state", "running") ||
            IsString(*receipt, "state", "stopping") || IsString(*receipt, "state", "cleanup-pending") ||
            (Flag(*receipt, "processAttempted", true) && !Count(*receipt, "processWin32Error")) ||
            (opened && !*opened && !Count(*receipt, "closeWin32Error")))
            return finish("source-predecessor-not-retired", Failure(ProjectError::RecoveryRequired, "kernelAttributionPredecessor"));
        previousSequence = checked.raw.end.lastSequence;
    }

    std::string planText, earlierFailure;
    V previousReceipt;
    for (auto ordinal = request.firstSegment;;) {
        draft.boundarySegment = ordinal;
        SegmentDraft segment;
        ProjectEtwCheckpoint checked;
        if (const auto read = ReadSegment(project, request, ordinal, segment, checked); !read) {
            const auto issue = !segment.issue.empty() ? segment.issue :
                (read.nativeError == ERROR_CANCELLED ? "read-cancelled" :
                    (read.error == ProjectError::NotFound ? "segment-not-published-or-missing" : "strict-segment-read-failed"));
            return finish(issue, read);
        }
        if (checked.rawFileBytes != checked.raw.end.byteOffset)
            return finish("unpublished-raw-tail", Failure(ProjectError::RecoveryRequired, "kernelAttributionRawTail"));
        if (previousSequence == (std::numeric_limits<std::uint64_t>::max)() ||
            checked.planRawSequence != previousSequence + 1 || segment.planSequence != checked.planRawSequence ||
            segment.endSequence != checked.raw.end.lastSequence)
            return finish("raw-segment-sequence-discontinuity", Failure(ProjectError::Corrupt, "kernelAttributionRawSequence"));
        const auto* receipt = segment.terminal.find("source");
        if (!IsString(segment.plan, "sourceEpoch", request.sourceEpoch) || !receipt ||
            !IsString(*receipt, "sourceEpoch", request.sourceEpoch))
            return finish("source-epoch-changed", Failure(ProjectError::Corrupt, "kernelAttributionEpoch"));
        const auto text = Evidence::WriteJson(segment.plan);
        if (!planText.empty() && planText != text)
            return finish("source-plan-changed", Failure(ProjectError::Corrupt, "kernelAttributionPlan"));
        if (!previousReceipt.isNull() && !CountersContinue(previousReceipt, *receipt))
            return finish("source-counters-regressed", Failure(ProjectError::Corrupt, "kernelAttributionCounters"));
        if (planText.empty()) { planText = text; draft.plan = segment.plan; }
        previousReceipt = *receipt;
        previousSequence = checked.raw.end.lastSequence;
        for (auto& row : segment.syscalls) { row.rawSha256 = checked.raw.sha256; draft.syscallEvidence.push_back(std::move(row)); }
        facts.insert(facts.end(), std::make_move_iterator(segment.facts.begin()), std::make_move_iterator(segment.facts.end()));
        draft.segments.push_back({ordinal, checked});
        draft.terminal = segment.terminal;
        CopySource(segment.terminal, draft.source);
        bool enabled = false;
        if (!ReadKernelSyscallEtwPlan(segment.plan, enabled) || !enabled)
            return finish("unsupported-or-old-etw-profile");
        if (earlierFailure.empty()) earlierFailure = ReceiptFailure(*receipt);
        if (checked.finalSegment) {
            draft.terminalVerified = true;
            if (!std::in_range<std::uint64_t>(facts.size()))
                return finish("support-count-overflow", Failure(ProjectError::IoError, "kernelAttributionCountOverflow"));
            const auto issue = TerminalIssue(segment.terminal, draft.source, static_cast<std::uint64_t>(facts.size()));
            return finish(issue != "none" ? issue : !earlierFailure.empty() ? earlierFailure :
                CompleteProviderCatalog(draft.plan, *receipt) ? "none" : "source-provider-catalog-incomplete");
        }
        if (ordinal == (std::numeric_limits<std::uint64_t>::max)())
            return finish("segment-ordinal-exhausted", Failure(ProjectError::Corrupt, "kernelAttributionOrdinalOverflow"));
        ++ordinal;
    }
}

Evidence::JsonValue ProjectEtwKernelAttributionDocument(const ProjectEtwKernelAttribution& result,
    std::uint64_t after, std::optional<std::uint64_t> limit)
{
    Evidence::JsonArray segments, syscalls;
    // 复用Freeze模块的source与原因投影，零syscall的失败来源也保留完整前提；不另造枚举映射。
    Monitor::EtwKernelAttributionResult batch;
    batch.source = result.source;
    batch.reason = result.analysis.sourceIssue;
    const auto batchDocument = Monitor::EtwKernelAttributionDocument(batch);
    for (const auto& segment : result.segments)
        segments.push_back(Object({{"ordinal", Decimal(segment.ordinal)}, {"raw", PrefixDocument(segment.checkpoint.raw)},
            {"records", PrefixDocument(segment.checkpoint.records)}, {"finalSegment", V::makeBool(segment.checkpoint.finalSegment)}}));
    const auto total = static_cast<std::uint64_t>(result.analysis.syscalls.size());
    const auto begin = (std::min)(after, total);
    const auto count = (std::min)(limit.value_or(total - begin), total - begin);
    const auto end = begin + count;
    for (auto i = begin; i < end; ++i) {
        const auto& row = result.syscallEvidence.at(i);
        const auto& ref = row.evidence;
        const auto evidence = Object({{"projectId", Text(ref.projectId)}, {"sampleId", Text(ref.sampleId)},
            {"sourceId", Text(ref.sourceId)}, {"sourceGroup", Text(ref.sourceGroup)}, {"sourceEpoch", Text(ref.sourceEpoch)},
            {"sourceSequence", ref.sourceSequence ? Decimal(*ref.sourceSequence) : V::makeNull()},
            {"raw", ref.raw ? Object({{"segmentOrdinal", Decimal(ref.raw->segmentOrdinal)},
                {"sequence", Decimal(ref.raw->sequence)}}) : V::makeNull()}});
        syscalls.push_back(Object({{"evidence", evidence}, {"rawSha256", Text(row.rawSha256)},
            {"blockOrdinal", Decimal(row.blockOrdinal)}, {"blockOffset", Decimal(row.blockOffset)},
            {"attribution", Monitor::EtwKernelAttributionDocument(result.analysis.syscalls[i])}}));
    }
    const char* lane = !result.lane ? "unspecified" : *result.lane == ProjectEvidenceLane::Primary ? "primary" : "mixed-etw";
    const auto* sourceReceipt = result.terminal.find("source");
    const auto* localQueue = sourceReceipt ? sourceReceipt->find("localQueueDiagnostics") : nullptr;
    return Object({{"kind", Text("project-etw-kernel-attribution-v1")}, {"projectId", Text(result.projectId)},
        {"sampleId", Text(result.sampleId)}, {"lane", Text(lane)}, {"sourceEpoch", Text(result.sourceEpoch)},
        {"firstSegment", Decimal(result.firstSegment)}, {"boundarySegment", Decimal(result.boundarySegment)},
        {"sourceIssue", Text(result.sourceIssue)}, {"readSucceeded", V::makeBool(static_cast<bool>(result.readStatus))},
        {"readError", Text(ProjectErrorName(result.readStatus.error))}, {"readDetail", Text(result.readStatus.detail)},
        {"readWin32Error", V::makeUInt(result.readStatus.nativeError)}, {"terminalVerified", V::makeBool(result.terminalVerified)},
        {"batchSourceReady", V::makeBool(result.analysis.sourceIssue == Monitor::EtwKernelAttributionReason::None)},
        {"batchSourceIssue", *batchDocument.find("unknownReason")}, {"source", *batchDocument.find("source")},
        {"localQueueDiagnostics", localQueue ? *localQueue : V::makeNull()},
        {"plan", result.plan}, {"terminal", result.terminal}, {"segments", V::makeArray(std::move(segments))},
        {"page", Object({{"after", Decimal(after)}, {"total", Decimal(total)}, {"returned", Decimal(count)},
            {"nextAfter", end < total ? Decimal(end) : V::makeNull()}})},
        {"syscalls", V::makeArray(std::move(syscalls))}});
}

} // namespace Ksword::BehaviorAnalysis
