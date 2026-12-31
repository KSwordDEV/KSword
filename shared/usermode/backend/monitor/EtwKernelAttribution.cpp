#include "EtwKernelAttribution.h"

#include <limits>
#include <map>
#include <string_view>
#include <utility>

namespace ks::r3::monitor {
namespace {
using Reason = EtwKernelAttributionReason;
using Coordinate = EtwKernelEventCoordinate;
using V = Ksword::Evidence::JsonValue;

bool IsSyscall(const EtwKernelEventFacts& record)
{
    return record.kind == EtwKernelEventKind::SyscallEnter || record.kind == EtwKernelEventKind::SyscallExit;
}

bool CanonicalEpoch(std::string_view epoch)
{
    if (epoch.size() != 36) return false;
    for (std::size_t i = 0; i < epoch.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) { if (epoch[i] != '-') return false; }
        else if (!((epoch[i] >= '0' && epoch[i] <= '9') || (epoch[i] >= 'a' && epoch[i] <= 'f'))) return false;
    }
    return true;
}

std::optional<Coordinate> Position(const EtwKernelEventFacts& record)
{
    const auto& raw = record.raw;
    if (!raw.bufferContext || !raw.captureContext || !raw.captureContext->sourceQpcFrequencyHz) return {};
    const auto& capture = *raw.captureContext;
    return Coordinate{raw.sourceEpoch, capture.sourceSequence, capture.sourceTimestamp, *capture.sourceQpcFrequencyHz, *raw.bufferContext};
}

Reason SourceIssue(const EtwKernelAttributionSource& source, std::size_t inputCount)
{
    if (!CanonicalEpoch(source.sourceEpoch)) return Reason::MissingSourceEpoch;
    if (source.coverage == EtwKernelSupportCoverage::Unknown) return Reason::SourceCoverageUnknown;
    if (source.coverage != EtwKernelSupportCoverage::Complete) return Reason::SourceCoverageIncomplete;
    if (!source.eventsLost || !source.logBuffersLost || !source.realTimeBuffersLost) return Reason::NativeLossUnknown;
    if (*source.eventsLost || *source.logBuffersLost || *source.realTimeBuffersLost) return Reason::NativeLossReported;
    if (!source.queueDropped) return Reason::QueueLossUnknown;
    if (*source.queueDropped) return Reason::QueueLossReported;
    if (!source.systemSequenceExhausted) return Reason::SequenceStateUnknown;
    if (*source.systemSequenceExhausted) return Reason::SequenceExhausted;
    if (!source.systemSupportReceived) return Reason::SequenceCountUnknown;
    if (!std::in_range<std::uint64_t>(inputCount) || *source.systemSupportReceived != static_cast<std::uint64_t>(inputCount))
        return Reason::InputCountMismatch;
    return Reason::None;
}

Reason ContextIssue(const EtwKernelEventFacts& record, const EtwKernelAttributionSource& source)
{
    const auto& raw = record.raw;
    if (!CanonicalEpoch(raw.sourceEpoch)) return Reason::MissingSourceEpoch;
    if (raw.sourceEpoch != source.sourceEpoch) return Reason::SourceEpochMismatch;
    if (!record.headerMetadataComplete) return Reason::IncompleteHeader;
    if (!raw.bufferContext) return Reason::MissingCpuContext;
    if (raw.bufferContext->processorIndexLayout != ((raw.headerFlags & EVENT_HEADER_FLAG_PROCESSOR_INDEX) != 0))
        return Reason::CpuLayoutConflict;
    if (!raw.captureContext) return Reason::MissingQpcContext;
    const auto& capture = *raw.captureContext;
    if (!capture.sourceQpcFrequencyHz || !*capture.sourceQpcFrequencyHz) return Reason::UnknownQpcFrequency;
    if (raw.sourceFileTime100ns || raw.receivedQpc.has_value() != (raw.qpcFrequencyHz != 0)) return Reason::ClockContextConflict;
    if (capture.sourceTimestamp > static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)()))
        return Reason::InvalidQpcTimestamp;
    if (!capture.sourceSequence) return Reason::InvalidSequence;
    if (capture.queueDroppedBefore) return Reason::QueueLossReported;
    if (record.kind == EtwKernelEventKind::Unrelated) return Reason::UnrelatedInput;
    return Reason::None;
}

Reason ValidateInput(std::span<const EtwKernelEventFacts> records, const EtwKernelAttributionSource& source,
    std::optional<Coordinate>& invalidatedAt)
{
    if (const auto issue = SourceIssue(source, records.size()); issue != Reason::None) return issue;
    std::optional<Coordinate> previous;
    for (const auto& record : records) {
        if (const auto issue = ContextIssue(record, source); issue != Reason::None) {
            invalidatedAt = Position(record);
            return issue;
        }
        const auto now = *Position(record);
        Reason issue = Reason::None;
        if (!previous) {
            if (now.sourceSequence != 1) issue = Reason::SequenceGap;
        } else if (now.sourceSequence <= previous->sourceSequence) issue = Reason::SequenceRegression;
        else if (now.sourceSequence - previous->sourceSequence != 1) issue = Reason::SequenceGap;
        else if (now.sourceQpc < previous->sourceQpc) issue = Reason::QpcOutOfOrder;
        else if (now.qpcFrequencyHz != previous->qpcFrequencyHz) issue = Reason::QpcFrequencyChanged;
        else if (now.cpu.loggerId != previous->cpu.loggerId) issue = Reason::LoggerChanged;
        else if (now.cpu.processorIndexLayout != previous->cpu.processorIndexLayout) issue = Reason::CpuLayoutChanged;
        if (issue != Reason::None) { invalidatedAt = now; return issue; }
        previous = now;
    }
    return Reason::None;
}

std::uint32_t CpuId(const Coordinate& coordinate)
{
    return coordinate.cpu.processorIndexLayout ? coordinate.cpu.processorData : coordinate.cpu.processorData & 255u;
}

struct ProcessAnchor {
    EtwKernelProcessLifecycleFact fact;
    Coordinate coordinate;
};
struct ThreadAnchor {
    EtwKernelThreadLifecycleFact fact;
    Coordinate coordinate;
    std::optional<std::uint64_t> processSequence; // 本批具体process anchor，不用裸PID做跨代join。
};
struct Schedule {
    std::uint32_t tid = 0;
    std::optional<std::uint64_t> threadSequence;
    Coordinate coordinate;
};
struct CpuState {
    std::optional<Schedule> schedule;
    Reason reason = Reason::MissingSchedule;
    std::optional<Coordinate> invalidatedAt;
};

class AttributionState {
public:
    std::vector<EtwKernelAttributionResult>& results;
    explicit AttributionState(std::vector<EtwKernelAttributionResult>& output) : results(output) {}

    void invalidate(Reason reason, const Coordinate& coordinate)
    {
        processes.clear(); threads.clear(); cpus.clear(); runningThreads.clear();
        lastReason = reason;
        lastBreak = coordinate;
    }

    // 完整批次尚未返回。后续CSwitch矛盾会撤销其已矛盾调度区间内的先前候选。
    void revokeSchedule(const std::optional<Schedule>& schedule, Reason reason, const Coordinate& coordinate)
    {
        if (!schedule) return;
        for (auto& result : results) {
            if (result.candidate && result.candidate->contextSwitch.sourceSequence == schedule->coordinate.sourceSequence) {
                result.candidate.reset(); result.reason = reason; result.invalidatedAt = coordinate;
            }
        }
    }

    void retireThread(std::uint32_t tid, Reason reason, const Coordinate& coordinate)
    {
        const auto running = runningThreads.find(tid);
        if (running != runningThreads.end()) {
            auto& cpu = cpus.at(running->second);
            cpu.schedule.reset(); cpu.reason = reason; cpu.invalidatedAt = coordinate;
            runningThreads.erase(running);
        }
        threads.erase(tid);
    }

    void retireProcess(std::uint32_t pid, Reason reason, const Coordinate& coordinate)
    {
        for (auto it = threads.begin(); it != threads.end();) {
            if (it->second.fact.processId != pid) { ++it; continue; }
            const auto tid = it->first;
            ++it;
            retireThread(tid, reason, coordinate);
        }
        processes.erase(pid);
    }

    void process(const EtwKernelProcessLifecycleFact& fact, const Coordinate& coordinate)
    {
        const auto old = processes.find(fact.processId);
        const bool rundownStart = fact.phase == EtwKernelLifecyclePhase::DcStart;
        const bool rundownEnd = fact.phase == EtwKernelLifecyclePhase::DcEnd;
        const bool ended = fact.phase == EtwKernelLifecyclePhase::End;
        // 冲突快照不是带精确时刻的真实Start，不能据它保住先前一代的候选区间。
        if ((ended || rundownStart || rundownEnd) && old != processes.end() && fact.uniqueProcessKey && old->second.fact.uniqueProcessKey &&
            fact.uniqueProcessKey != old->second.fact.uniqueProcessKey) {
            for (auto& result : results) {
                if (result.candidate && result.candidate->processLifecycle.sourceSequence == old->second.coordinate.sourceSequence) {
                    result.candidate.reset(); result.reason = Reason::LifecycleIdentityConflict; result.invalidatedAt = coordinate;
                }
            }
            retireProcess(fact.processId, Reason::LifecycleIdentityConflict, coordinate);
            return;
        }
        // DCEnd仅撤回可用关联，不宣称进程退出，也不作为新的创建锚点。
        const auto reason = rundownEnd ? Reason::RundownEndBoundary : Reason::ProcessLifecycleRetired;
        retireProcess(fact.processId, reason, coordinate);
        if (!ended && !rundownEnd) processes.emplace(fact.processId, ProcessAnchor{fact, coordinate});
    }

    void thread(const EtwKernelThreadLifecycleFact& fact, const Coordinate& coordinate)
    {
        const auto old = threads.find(fact.threadId);
        const bool rundownStart = fact.phase == EtwKernelLifecyclePhase::DcStart;
        const bool rundownEnd = fact.phase == EtwKernelLifecyclePhase::DcEnd;
        const bool ended = fact.phase == EtwKernelLifecyclePhase::End;
        if ((ended || rundownStart || rundownEnd) && old != threads.end() && old->second.fact.processId != fact.processId) {
            for (auto& result : results) {
                if (result.candidate && result.candidate->threadLifecycle.sourceSequence == old->second.coordinate.sourceSequence) {
                    result.candidate.reset(); result.reason = Reason::LifecycleIdentityConflict; result.invalidatedAt = coordinate;
                }
            }
            retireThread(fact.threadId, Reason::LifecycleIdentityConflict, coordinate);
            return;
        }
        retireThread(fact.threadId, rundownEnd ? Reason::RundownEndBoundary : Reason::ThreadLifecycleRetired, coordinate);
        if (ended || rundownEnd) return;
        std::optional<std::uint64_t> processSequence;
        if (const auto found = processes.find(fact.processId); found != processes.end())
            processSequence = found->second.coordinate.sourceSequence;
        threads.emplace(fact.threadId, ThreadAnchor{fact, coordinate, processSequence});
    }

    void contextSwitch(const EtwKernelContextSwitchFact& fact, const Coordinate& coordinate)
    {
        const auto cpuId = CpuId(coordinate);
        auto& cpu = cpus[cpuId];
        if (cpu.schedule && cpu.schedule->tid != fact.oldThreadId) {
            revokeSchedule(cpu.schedule, Reason::SchedulerOldThreadMismatch, coordinate);
            invalidate(Reason::SchedulerOldThreadMismatch, coordinate);
            return; // 此条不再重新种下新候选，必须重新取得生命周期与调度锚点。
        }
        const auto other = runningThreads.find(fact.newThreadId);
        if (fact.newThreadId && other != runningThreads.end() && other->second != cpuId) {
            revokeSchedule(cpu.schedule, Reason::ThreadOnMultipleCpus, coordinate);
            revokeSchedule(cpus.at(other->second).schedule, Reason::ThreadOnMultipleCpus, coordinate);
            invalidate(Reason::ThreadOnMultipleCpus, coordinate);
            return;
        }
        if (cpu.schedule && cpu.schedule->tid) runningThreads.erase(cpu.schedule->tid);
        std::optional<std::uint64_t> threadSequence;
        if (const auto found = threads.find(fact.newThreadId); found != threads.end())
            threadSequence = found->second.coordinate.sourceSequence;
        cpu.schedule = Schedule{fact.newThreadId, threadSequence, coordinate};
        cpu.reason = Reason::None; cpu.invalidatedAt.reset();
        if (fact.newThreadId) runningThreads[fact.newThreadId] = cpuId;
    }

    void syscall(EtwKernelAttributionResult& result)
    {
        const auto& coordinate = *result.coordinate;
        const auto cpu = cpus.find(CpuId(coordinate));
        if (cpu == cpus.end()) { result.reason = lastReason; result.invalidatedAt = lastBreak; return; }
        if (!cpu->second.schedule) { result.reason = cpu->second.reason; result.invalidatedAt = cpu->second.invalidatedAt; return; }
        const auto& schedule = *cpu->second.schedule;
        if (!schedule.tid) { result.reason = Reason::IdleThread; return; }
        const auto threadFound = threads.find(schedule.tid);
        if (threadFound == threads.end()) { result.reason = Reason::MissingThreadLifecycle; result.invalidatedAt = lastBreak; return; }
        const auto& threadAnchor = threadFound->second;
        if (!schedule.threadSequence || *schedule.threadSequence != threadAnchor.coordinate.sourceSequence) {
            result.reason = Reason::LifecycleGenerationMismatch; return;
        }
        const auto processFound = processes.find(threadAnchor.fact.processId);
        if (processFound == processes.end()) { result.reason = Reason::MissingProcessLifecycle; result.invalidatedAt = lastBreak; return; }
        const auto& processAnchor = processFound->second;
        if (!threadAnchor.processSequence || *threadAnchor.processSequence != processAnchor.coordinate.sourceSequence) {
            result.reason = Reason::LifecycleGenerationMismatch; return;
        }
        result.candidate = EtwKernelActorCandidate{schedule.tid, threadAnchor.fact.processId, processAnchor.fact.uniqueProcessKey,
            processAnchor.fact.phase, threadAnchor.fact.phase, coordinate, schedule.coordinate, threadAnchor.coordinate, processAnchor.coordinate};
        result.reason = Reason::None;
    }

private:
    std::map<std::uint32_t, ProcessAnchor> processes;
    std::map<std::uint32_t, ThreadAnchor> threads;
    std::map<std::uint32_t, CpuState> cpus;
    std::map<std::uint32_t, std::uint32_t> runningThreads;
    Reason lastReason = Reason::MissingSchedule;
    std::optional<Coordinate> lastBreak;
};

bool DecodedSyscall(const EtwKernelEventFacts& record)
{
    if (record.status != EtwKernelFactsStatus::Decoded || record.raw.descriptor.version != 2) return false;
    return (record.kind == EtwKernelEventKind::SyscallEnter && std::holds_alternative<EtwKernelSyscallEnterFact>(record.fact)) ||
        (record.kind == EtwKernelEventKind::SyscallExit && std::holds_alternative<EtwKernelSyscallExitFact>(record.fact));
}

bool ConsumeSupport(AttributionState& state, const EtwKernelEventFacts& record)
{
    if (record.status == EtwKernelFactsStatus::Unknown) return false;
    const auto coordinate = *Position(record);
    const auto version = record.raw.descriptor.version;
    if (record.kind == EtwKernelEventKind::ContextSwitch && (version == 2 || version == 4) && record.status == EtwKernelFactsStatus::Decoded) {
        if (const auto* fact = std::get_if<EtwKernelContextSwitchFact>(&record.fact)) { state.contextSwitch(*fact, coordinate); return true; }
    } else if (record.kind == EtwKernelEventKind::ProcessLifecycle && version >= 2 && version <= 4) {
        if (const auto* fact = std::get_if<EtwKernelProcessLifecycleFact>(&record.fact)) { state.process(*fact, coordinate); return true; }
    } else if (record.kind == EtwKernelEventKind::ThreadLifecycle && (version == 2 || version == 3)) {
        if (const auto* fact = std::get_if<EtwKernelThreadLifecycleFact>(&record.fact)) { state.thread(*fact, coordinate); return true; }
    }
    return false;
}

V Text(std::string_view value) { return V::makeString(std::string(value)); }
V Decimal(std::uint64_t value) { return Text(std::to_string(value)); }
V OptionalDecimal(const std::optional<std::uint64_t>& value) { return value ? Decimal(*value) : V::makeNull(); }

const char* ReasonText(Reason reason)
{
    switch (reason) {
    case Reason::None: return "none";
    case Reason::MissingSourceEpoch: return "missing-or-invalid-source-epoch";
    case Reason::SourceEpochMismatch: return "source-epoch-mismatch";
    case Reason::SourceCoverageUnknown: return "source-coverage-unknown";
    case Reason::SourceCoverageIncomplete: return "source-coverage-incomplete";
    case Reason::NativeLossUnknown: return "native-loss-unknown";
    case Reason::NativeLossReported: return "native-loss-reported";
    case Reason::QueueLossUnknown: return "queue-loss-unknown";
    case Reason::QueueLossReported: return "queue-loss-reported";
    case Reason::SequenceStateUnknown: return "sequence-exhaustion-state-unknown";
    case Reason::SequenceExhausted: return "source-sequence-exhausted";
    case Reason::SequenceCountUnknown: return "source-sequence-count-unknown";
    case Reason::InputCountMismatch: return "input-count-does-not-match-source";
    case Reason::IncompleteHeader: return "incomplete-header";
    case Reason::MissingCpuContext: return "missing-cpu-context";
    case Reason::CpuLayoutConflict: return "cpu-layout-conflict";
    case Reason::MissingQpcContext: return "missing-qpc-context";
    case Reason::UnknownQpcFrequency: return "unknown-qpc-frequency";
    case Reason::ClockContextConflict: return "clock-context-conflict";
    case Reason::InvalidQpcTimestamp: return "invalid-qpc-timestamp";
    case Reason::LoggerChanged: return "logger-changed-within-epoch";
    case Reason::CpuLayoutChanged: return "cpu-layout-changed-within-epoch";
    case Reason::QpcFrequencyChanged: return "qpc-frequency-changed-within-epoch";
    case Reason::InvalidSequence: return "invalid-source-sequence";
    case Reason::SequenceGap: return "source-sequence-gap";
    case Reason::SequenceRegression: return "source-sequence-regression";
    case Reason::QpcOutOfOrder: return "source-qpc-out-of-order";
    case Reason::UnrelatedInput: return "unrelated-input-in-support-stream";
    case Reason::SyscallFactsUnknown: return "syscall-facts-unknown";
    case Reason::SupportFactsUnknown: return "support-facts-unknown";
    case Reason::SameTimestampAmbiguity: return "same-qpc-order-ambiguous";
    case Reason::MissingSchedule: return "missing-cpu-schedule";
    case Reason::MissingThreadLifecycle: return "missing-thread-lifecycle";
    case Reason::MissingProcessLifecycle: return "missing-process-lifecycle";
    case Reason::LifecycleGenerationMismatch: return "lifecycle-anchor-generation-mismatch";
    case Reason::ThreadLifecycleRetired: return "thread-lifecycle-retired";
    case Reason::ProcessLifecycleRetired: return "process-lifecycle-retired";
    case Reason::RundownEndBoundary: return "rundown-end-boundary-not-exit";
    case Reason::LifecycleIdentityConflict: return "lifecycle-identity-conflict";
    case Reason::SchedulerOldThreadMismatch: return "cswitch-old-tid-discontinuity";
    case Reason::ThreadOnMultipleCpus: return "thread-scheduled-on-multiple-cpus";
    case Reason::IdleThread: return "idle-tid-not-a-thread-instance";
    }
    return "unknown-reason";
}

const char* PhaseText(EtwKernelLifecyclePhase phase)
{
    switch (phase) {
    case EtwKernelLifecyclePhase::Start: return "start";
    case EtwKernelLifecyclePhase::End: return "end";
    case EtwKernelLifecyclePhase::DcStart: return "dcstart-snapshot";
    case EtwKernelLifecyclePhase::DcEnd: return "dcend-snapshot";
    }
    return "unknown";
}

V CoordinateDocument(const Coordinate& coordinate)
{
    return V::makeObject({{"sourceEpoch", Text(coordinate.sourceEpoch)}, {"sourceSequence", Decimal(coordinate.sourceSequence)},
        {"sourceQpc", Decimal(coordinate.sourceQpc)}, {"qpcFrequencyHz", Decimal(coordinate.qpcFrequencyHz)},
        {"bufferContext", Ksword::Evidence::EtwBufferContextDocument(coordinate.cpu)}});
}

V SourceDocument(const EtwKernelAttributionSource& source)
{
    const char* coverage = source.coverage == EtwKernelSupportCoverage::Complete ? "complete" :
        source.coverage == EtwKernelSupportCoverage::Incomplete ? "incomplete" : "unknown";
    return V::makeObject({{"sourceEpoch", source.sourceEpoch.empty() ? V::makeNull() : Text(source.sourceEpoch)},
        {"supportCoverage", Text(coverage)}, {"eventsLost", OptionalDecimal(source.eventsLost)},
        {"logBuffersLost", OptionalDecimal(source.logBuffersLost)}, {"realTimeBuffersLost", OptionalDecimal(source.realTimeBuffersLost)},
        {"queueDropped", OptionalDecimal(source.queueDropped)}, {"systemSupportReceived", OptionalDecimal(source.systemSupportReceived)},
        {"systemSequenceExhausted", source.systemSequenceExhausted ? V::makeBool(*source.systemSequenceExhausted) : V::makeNull()}});
}
} // namespace

EtwKernelAttributionAnalysis AttributeEtwKernelEvents(std::span<const EtwKernelEventFacts> records,
    const EtwKernelAttributionSource& source)
{
    EtwKernelAttributionAnalysis analysis;
    std::optional<Coordinate> invalidatedAt;
    analysis.sourceIssue = ValidateInput(records, source, invalidatedAt);
    AttributionState state(analysis.syscalls);
    for (std::size_t first = 0; first < records.size();) {
        std::size_t end = first + 1;
        if (analysis.sourceIssue == Reason::None) {
            while (end < records.size() && records[end].raw.captureContext->sourceTimestamp == records[first].raw.captureContext->sourceTimestamp) ++end;
        }
        bool ambiguous = false;
        if (analysis.sourceIssue == Reason::None && end - first > 1) {
            for (std::size_t i = first; i < end; ++i) if (!IsSyscall(records[i])) { ambiguous = true; break; }
            if (ambiguous) state.invalidate(Reason::SameTimestampAmbiguity, *Position(records[first]));
        }
        for (std::size_t i = first; i < end; ++i) {
            const auto& record = records[i];
            if (IsSyscall(record)) {
                EtwKernelAttributionResult result;
                result.event = record; result.source = source; result.coordinate = Position(record);
                if (analysis.sourceIssue != Reason::None) { result.reason = analysis.sourceIssue; result.invalidatedAt = invalidatedAt; }
                else if (!DecodedSyscall(record)) result.reason = Reason::SyscallFactsUnknown;
                else if (ambiguous) { result.reason = Reason::SameTimestampAmbiguity; result.invalidatedAt = Position(records[first]); }
                else state.syscall(result);
                analysis.syscalls.push_back(std::move(result));
            } else if (analysis.sourceIssue == Reason::None && !ambiguous && !ConsumeSupport(state, record)) {
                state.invalidate(Reason::SupportFactsUnknown, *Position(record));
            }
        }
        first = end;
    }
    return analysis;
}

Ksword::Evidence::JsonValue EtwKernelAttributionDocument(const EtwKernelAttributionResult& result)
{
    V candidate = V::makeNull();
    if (result.candidate && result.reason == Reason::None) {
        const auto& actor = *result.candidate;
        candidate = V::makeObject({{"threadId", V::makeUInt(actor.threadId)}, {"processId", V::makeUInt(actor.processId)},
            {"reportedUniqueProcessKey", Decimal(actor.reportedUniqueProcessKey)}, {"identityStrength", Text("candidate-only")},
            {"processCreationFileTime", V::makeNull()}, {"threadCreationFileTime", V::makeNull()},
            {"processLifecyclePhase", Text(PhaseText(actor.processPhase))}, {"threadLifecyclePhase", Text(PhaseText(actor.threadPhase))},
            {"syscallCoordinate", CoordinateDocument(actor.syscall)}, {"contextSwitch", CoordinateDocument(actor.contextSwitch)},
            {"threadLifecycle", CoordinateDocument(actor.threadLifecycle)}, {"processLifecycle", CoordinateDocument(actor.processLifecycle)}});
    }
    return V::makeObject({{"kind", Text("etw-kernel-attribution-v1")},
        {"status", Text(candidate.isNull() ? "unknown" : "candidate")},
        {"unknownReason", result.reason == Reason::None ? V::makeNull() : Text(ReasonText(result.reason))},
        {"coordinate", result.coordinate ? CoordinateDocument(*result.coordinate) : V::makeNull()},
        {"invalidatedAt", result.invalidatedAt ? CoordinateDocument(*result.invalidatedAt) : V::makeNull()},
        {"source", SourceDocument(result.source)}, {"candidate", std::move(candidate)},
        {"event", EtwKernelEventFactsDocument(result.event)}});
}

} // namespace ks::r3::monitor
