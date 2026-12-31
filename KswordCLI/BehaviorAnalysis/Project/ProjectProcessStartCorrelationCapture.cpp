#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "ProjectProcessStartCorrelation.h"
#include "ProjectStorage.h"

#include <limits>
#include <set>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {
using namespace ProjectStorage;
using V = Evidence::JsonValue;
namespace Monitor = ks::r3::monitor;

struct Candidate {
    const Monitor::PassiveEtwRecord* record = nullptr; // 仅借用本次移出队列的原ETW记录。
    std::optional<Monitor::EtwProcessStartIdentity> identity; // 同条模板确认的目标强代次。
    std::uint64_t sequence = 0; // 本段即将写入的原raw封装序号。
};

// 只恢复独立流的连续端点；每个原worker最多执行一次，不在逐页读侧扫描历史。
ProjectResult LoadFactCursor(const ProjectDocument& project, std::string_view sampleId,
    ProcessStartCorrelationCursor& cursor)
{
    if (cursor.factCursorLoaded)
    {
        return {};
    }
    for (;;)
    {
        if (cursor.factOrdinal == (std::numeric_limits<std::uint64_t>::max)())
        {
            return Failure(ProjectError::Corrupt, "processCreateOrdinalOverflow");
        }
        ProjectProcessCreateEvidenceReceipt previous; // 只恢复实际存在且已严格核验的连续端点。
        const auto status = ReadProcessCreateEvidence(project, sampleId, cursor.factOrdinal + 1, previous);
        if (!status)
        {
            if (status.error != ProjectError::NotFound)
            {
                return status;
            }
            cursor.factCursorLoaded = true;
            return {};
        }
        ++cursor.factOrdinal;
    }
}

// 同一目标强代次与创建者原报头必须一致；范围仅证明创建者操作归属，不授权新目标。
bool SameOperation(const Candidate& candidate, const KSWORD_ARK_PROCESS_CREATE_FACT_HEADER& fact,
    const CaptureScopeSnapshot& scope)
{
    if (!candidate.identity || !(fact.flags & KSWORD_ARK_PROCESS_CREATE_IDENTITY_PRESENT) || fact.timeUtc100ns <= 0)
    {
        return false;
    }
    const auto& raw = *candidate.record; // 原ETW报头是创建者上下文，不能冒充目标PID。
    return fact.targetProcessId == candidate.identity->processId &&
        fact.processCreationTime == candidate.identity->creationFileTime100ns &&
        raw.headerPid != 0 && raw.headerTid != 0 && fact.originatingProcessId == raw.headerPid &&
        fact.originatingThreadId == raw.headerTid &&
        scope.Evaluate(fact.originatingProcessId, 0, fact.originatingThreadId,
            static_cast<std::uint64_t>(fact.timeUtc100ns)) == CaptureScopeDecision::Accepted;
}
} // namespace

ProjectResult CaptureProcessStartBindings(ProjectDocument& project, std::string_view sampleId,
    const CaptureScopeSnapshot* scope, std::span<const Monitor::PassiveEtwRecord> records,
    std::uint64_t firstRecordSequence, ProcessStartCorrelationCursor& cursor, V& out)
{
    out = V::makeNull();
    std::vector<Candidate> candidates; // 只对本批原Kernel-Process启动事件准备关联索引。
    std::set<std::uint32_t> pids; // 仅用于缩小driver候选读取，不能单独证明身份。
    for (std::size_t index = 0; index < records.size(); ++index)
    {
        const auto& record = records[index]; // 由原worker在授权范围筛选后传入。
        if (!IsEqualGUID(record.provider, Monitor::kKernelProcessProviderGuid) || record.descriptor.id != 1)
        {
            continue;
        }
        if (index > (std::numeric_limits<std::uint64_t>::max)() - firstRecordSequence)
        {
            return Failure(ProjectError::Corrupt, "processCreateEtwSequenceOverflow");
        }
        auto identity = Monitor::ReadCapturedEtwProcessStartIdentity(Monitor::MakePassiveEtwReplayRecord(record));
        if (identity)
        {
            pids.insert(identity->processId);
        }
        candidates.push_back({&record, std::move(identity), firstRecordSequence + index});
    }
    if (candidates.empty())
    {
        return {};
    }
    ProcessCreateFactBatch batch; // 产品入口显式提供只读查询，fixture不会隐式打开设备。
    if (!scope)
    {
        batch.unavailable = "scope-unavailable";
    }
    else if (!cursor.lookup)
    {
        batch.unavailable = "driver-not-requested";
    }
    else if (!pids.empty())
    {
        const std::vector<std::uint32_t> candidatePids(pids.begin(), pids.end()); // 候选去重，不复制整份事件。
        batch = cursor.lookup(candidatePids);
    }
    Evidence::JsonArray bindings; // 仅把原坐标绑定写进本段计划，不把独立事实正文复制进ETW。
    for (const auto& candidate : candidates)
    {
        Evidence::JsonObject fields{{"etwRecordSequence", Number(candidate.sequence)},
            {"etwSourceEpoch", Text(candidate.record->sourceEpoch)}};
        const CapturedProcessCreateFact* selected = nullptr; // 一个原启动只接受唯一匹配的原callback事实。
        bool ambiguous = false; // 多份强身份匹配时不凭先后次序猜选。
        if (scope && candidate.identity && batch.unavailable.empty())
        {
            for (const auto& fact : batch.facts)
            {
                if (!SameOperation(candidate, fact.header, *scope))
                {
                    continue;
                }
                if (selected)
                {
                    ambiguous = true;
                    break;
                }
                selected = &fact;
            }
        }
        std::string_view status = !candidate.identity ? "etw-identity-unavailable" :
            !batch.unavailable.empty() ? std::string_view(batch.unavailable) : ambiguous ? "ambiguous-callback-fact" :
            selected ? "associated" : "callback-fact-unavailable";
        fields.emplace_back("status", Text(status));
        if (selected && !ambiguous)
        {
            if (const auto loaded = LoadFactCursor(project, sampleId, cursor); !loaded)
            {
                return loaded;
            }
            if (cursor.factOrdinal == (std::numeric_limits<std::uint64_t>::max)())
            {
                return Failure(ProjectError::Corrupt, "processCreateOrdinalOverflow");
            }
            ProjectProcessCreateEvidenceReceipt written; // 成功刷盘后才能将此原坐标绑定进ETW计划。
            const auto stored = WriteProcessCreateEvidence(project, sampleId, cursor.factOrdinal + 1,
                selected->header, selected->commandLineUtf16, written);
            if (!stored)
            {
                return stored;
            }
            cursor.factOrdinal = written.segmentOrdinal;
            fields.emplace_back("callbackSegmentOrdinal", Number(written.segmentOrdinal));
            fields.emplace_back("callbackRawSequence", Number(written.rawSequence));
            fields.emplace_back("callbackSha256", Text(written.prefixSha256));
        }
        bindings.push_back(V::makeObject(std::move(fields)));
    }
    out = Object({{"kind", Text("process-start-correlations-v1")}, {"records", V::makeArray(std::move(bindings))}});
    return {};
}
} // namespace Ksword::BehaviorAnalysis
