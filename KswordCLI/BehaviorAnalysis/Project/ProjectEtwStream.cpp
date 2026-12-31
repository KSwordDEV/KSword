#include "ProjectEtwStream.h"
#include "../Detection/ProcessMitigationEvent.h"
#include "ProjectEtwCheckpoint.h"
#include "ProjectStorage.h"
#include "../Detection/ProtectionEventProjection.h"

#include <algorithm>
#include <limits>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace Archive = ks::cli::behavior_analysis::archive;
using namespace ProjectStorage;

// 输入原writer的追加回执；返回项目层错误，保留实际Win32失败码。
ProjectResult Appended(const Archive::RawEvidenceReceipt& receipt)
{
    if (receipt.result.status == Archive::SegmentWriteStatus::Ok)
    {
        return {};
    }
    if (receipt.result.status == Archive::SegmentWriteStatus::IoError)
    {
        return WinFailure("archiveRawWrite", receipt.result.error.win32Error);
    }
    return Failure(ProjectError::InvalidArgument, "archiveRawInput");
}

// 输入已Accepted的同批快照及原worker资料回读器，将匹配实例的名称冻结到本条；不查询句柄/PID。
void FreezeHeaderProcessName(ks::r3::monitor::PassiveEtwRecord& record, const CaptureScopeSnapshot& snapshot,
    const EtwProcessImageLookup& imageLookup)
{
    record.headerProcessName.reset(); // 新采记录不得沿用与本次窗口无关的名称。
    if (!imageLookup)
    {
        return;
    }
    std::uint64_t creation = 0; // 只有唯一匹配代次才允许取名，重叠不同代次保持未知。
    for (const auto& window : snapshot.windows)
    {
        if (window.excluded || window.pid != record.headerPid || !window.processCreation ||
            (window.tid && window.tid != record.headerTid) || record.sourceFileTime100ns < window.fromUtc ||
            record.sourceFileTime100ns < window.processCreation || record.sourceFileTime100ns > window.throughUtc ||
            (window.closed && record.sourceFileTime100ns >= window.endUtc))
        {
            continue;
        }
        if (creation && creation != window.processCreation)
        {
            return; // 同号PID的两个实例窗口若矛盾，名称不任取一个。
        }
        creation = window.processCreation;
    }
    const auto image = creation ? imageLookup(record.headerPid, creation) : std::nullopt; // 只调用一次纯值回读。
    if (!image || image->pid != record.headerPid || image->creationFileTime != creation)
    {
        return;
    }
    auto name = Evidence::CapturedImageName(image->imagePath); // 只保留文件名，避免逐条复制完整长路径。
    if (name.empty() || name.size() > 1024 || name.find('\0') != std::string::npos ||
        Evidence::WriteJson(Text(name)).size() > 1100)
    {
        return; // 无可用原名称时留空，不使用PID字符串或当前系统资料代替。
    }
    record.headerProcessName = Evidence::EtwCapturedProcessName{creation, std::move(name)};
}
} // namespace

// 连续ETW与API配套ETW使用同一定位投影，不把主流和附属流的序号空间混在一起。
Evidence::JsonValue ProjectEtwStream::PublishedJson(ProjectEvidenceLane lane) const
{
    if (!ordinal || !raw.flushed)
    {
        return Evidence::JsonValue::makeNull();
    }
    return Object({{"stream", Text(lane == ProjectEvidenceLane::MixedEtw ? "raw-etw" : "raw")},
        {"segmentOrdinal", Number(ordinal)}, {"firstRawSequence", Number(planRawSequence)},
        {"lastRawSequence", Number(raw.flushed->lastSequence)},
        {"endOffset", Number(raw.flushed->byteOffset)}, {"sha256", Text(rawSha256)},
        {"finalSegment", Evidence::JsonValue::makeBool(finalized)}});
}

// 由原worker传入冻结计划及同一来源；返回本批写入/发布是否成功，游标只在发布后推进。
bool ProjectEtwStream::Flush(ProjectDocument& project, std::string_view sampleId,
    ProjectEvidenceLane lane, const Evidence::JsonValue& plan, std::string_view reason,
    ks::r3::monitor::PassiveEtwSource& source, bool final, CaptureTargetScope* scope,
    const EtwProcessImageLookup& imageLookup)
{
    if (finalized)
    {
        return true;
    }
    if (!archiveStatus || !checkpointStatus)
    {
        return false;
    }
    const auto* info = project.Info(); // 原写租约对应的项目身份。
    std::string provider; // 与计划、正文及覆盖记录一致的Provider。
    if (!info || !GetUuid(plan, "providerId", provider))
    {
        archiveStatus = Failure(ProjectError::InvalidArgument, "archiveEtwPlan");
        return false;
    }
    bool kernelSyscall = false;
    if (!ReadKernelSyscallEtwPlan(plan, kernelSyscall) || (kernelSyscall && scope))
    {
        archiveStatus = Failure(ProjectError::InvalidArgument, "archiveEtwKernelScope");
        return false;
    }
    bool protectionRouting = false, processMitigations = false, processMitigationThreads = false;
    if (!Detection::ReadProtectionRoutingPlan(plan, protectionRouting, &processMitigations, &processMitigationThreads) ||
        ((protectionRouting || processMitigations) && !scope))
    {
        archiveStatus = Failure(ProjectError::InvalidArgument, "archiveEtwProtectionScope");
        return false;
    }
    const auto finalStatus = final ? source.status() : ks::r3::monitor::PassiveEtwStatus{};
    // 原生失败与资源清退是两件事：已停止/未成功创建logger的失败来源也必须保留终段声明。
    const bool retired = finalStatus.state == ks::r3::monitor::PassiveEtwState::Stopped ||
        (finalStatus.state != ks::r3::monitor::PassiveEtwState::CleanupPending &&
            finalStatus.state != ks::r3::monitor::PassiveEtwState::Stopping &&
            (finalStatus.native.sessionStopped ||
                (finalStatus.native.startAttempted && !finalStatus.native.startSucceeded)));
    if (final && !retired)
    {
        archiveStatus = Failure(ProjectError::InvalidArgument, "archiveEtwSourceNotStopped");
        return false;
    }
    // 实时轮次排空进入本次刷新前已存在的积压，不只移走128条就留下已满队列。
    // 每轮最多两段且不超过此刻已有积压，随后新到事件留给下一轮，避免扩大队列后饿死API与控制。
    std::size_t pendingAtStart = final ? 0 : (std::min)(source.queuedRecords(), ProjectEtwRoundRecords);
    std::size_t publishedThisRound = 0; // 长载荷可能先达字节上限；条数预算不能代替真实封段次数。
    std::size_t drainedThisRound = 0; // 全部被范围拒绝的批次也占轮次预算，不能饿死API和控制。
    do
    {
        // 有名称时每条最多额外约1.2KiB，默认768条仍为原1MiB负载及完整范围计划预留元数据空间。
        const auto recordLimit = kernelSyscall ? ProjectEtwKernelSegmentRecords :
            (imageLookup ? std::size_t{768} : ProjectEtwSegmentRecords); // kernel不取报头名，沿原轮次条数合并短事件。
        const auto batchLimit = final ? recordLimit :
            (std::min)(recordLimit, pendingAtStart); // 不跨越本轮冻结积压预算。
        // 默认2048/kernel4096条均服从1MiB实存载荷预算；原strict逐块核验全部正文，不新增业务分析上限。
        // 单条最多16KiB载荷+64KiB冻结schema（hex计费），必能装入一批；Stored封装不变。
        auto rows = source.drain(batchLimit, ProjectEtwSegmentPayloadBytes);
        // 移出原批次之后才确认寿命，避免快照后新到事件被旧through误判；仍只每批查询一次。
        const auto snapshot = scope ? std::optional(scope->Snapshot()) : std::nullopt;
        if (snapshot)
        {
            scopeIdentityFailures = snapshot->identityFailures;
            targetScopeSnapshot = snapshot->Json();
        }
        if (rows.empty() && !final)
        {
            return true;
        }
        ++drainedThisRound;
        if (!final)
        {
            pendingAtStart -= rows.size(); // 按原队列实际移出数扣减，不按范围筛选后的保留数扣减。
        }
        if (kernelSyscall)
        {
            // 同一原始流保留调度/生命周期依赖，不能按报告者PID裁剪后再推导调用线程。
            rows.erase(std::remove_if(rows.begin(), rows.end(), [&](auto& row)
            {
                row.headerProcessName.reset(); // 系统报头上下文不继承根目标的名称/身份。
                if (ks::r3::monitor::IsKernelSyscallSupportRecord(row)) return false;
                ++scopeFiltered;
                return true;
            }), rows.end());
        }
        if (scope)
        {
            // 只读本轮已冻结的实例窗口；逐事件比较不打开PID/TID，也不访问handoff的可变jobs。
            rows.erase(std::remove_if(rows.begin(), rows.end(), [&](auto& row)
            {
                const auto decision = Detection::EvaluateProtectionEventScope(row, *snapshot, protectionRouting,
                    processMitigations, processMitigationThreads);
                if (decision == CaptureScopeDecision::Accepted)
                {
                    if ((protectionRouting && IsEqualGUID(row.provider, Detection::WerDiagProtectionProviderGuid)) ||
                        (processMitigations && IsEqualGUID(row.provider, Detection::ProcessMitigationProviderGuid)))
                        row.headerProcessName.reset(); // 报告者没有获得目标进程授权，不能借目标资料补报头名称。
                    else FreezeHeaderProcessName(row, *snapshot, imageLookup);
                    return false;
                }
                if (decision == CaptureScopeDecision::Unknown)
                {
                    ++scopeUnknown;
                }
                else
                {
                    ++scopeFiltered;
                }
                return true;
            }), rows.end());
            if (rows.empty() && !final)
            {
                if (pendingAtStart && drainedThisRound < 2)
                {
                    continue;
                }
                return true;
            }
        }
        const auto status = source.status(); // 本worker串行追加PID；排空后冻结本段目录及计数。
        const bool last = final && status.queued == 0; // 只有来源停止后的末批可以封终段。
        const auto previous = raw.flushed ? raw.flushed->lastSequence : 0; // 紧邻已发布前缀。
        if (previous > (std::numeric_limits<std::uint64_t>::max)() - rows.size() - 2)
        {
            archiveStatus = Failure(ProjectError::Corrupt, "archiveEtwSequenceOverflow");
            return false;
        }
        JsonValue processStartBindings;
        archiveStatus = CaptureProcessStartBindings(project, sampleId, snapshot ? &*snapshot : nullptr,
            rows, previous + 2, processStartCorrelation, processStartBindings);
        if (!archiveStatus) return false; // 真实独立归档失败不能继续声称来源已完整提交。
        JsonValue planDocument;
        std::uint64_t planRecords = 1;
        // 原callback只查询/落盘一次。按公共编码器实际物理片数重定位冻结关联；
        // 序号位数增大可能改变片数，直到同一实际序列化器得到稳定的完整布局。
        for (;;) {
            const auto* original = plan.asObject();
            if (!original) { archiveStatus = Failure(ProjectError::InvalidArgument, "archiveEtwScopePlan"); return false; }
            auto fields = *original;
            if (snapshot) fields.emplace_back("targetScopeSnapshot", targetScopeSnapshot);
            if (!processStartBindings.isNull()) {
                const auto* bindings = processStartBindings.find("records");
                const auto* members = bindings ? bindings->asArray() : nullptr;
                if (!members) { archiveStatus = Failure(ProjectError::Corrupt, "archiveEtwBindings"); return false; }
                Evidence::JsonArray rebased;
                rebased.reserve(members->size());
                for (const auto& member : *members) {
                    const auto* values = member.asObject();
                    std::uint64_t sequence = 0;
                    if (!values || !GetNumber(member, "etwRecordSequence", sequence) ||
                        sequence > UINT64_MAX - (planRecords - 1)) {
                        archiveStatus = Failure(ProjectError::Corrupt, "archiveEtwBindingSequenceOverflow"); return false;
                    }
                    auto adjusted = *values;
                    for (auto& field : adjusted) if (field.first == "etwRecordSequence") field.second = Number(sequence + planRecords - 1);
                    rebased.push_back(JsonValue::makeObject(std::move(adjusted)));
                }
                fields.emplace_back(kProcessStartBindingsField, Object({{"kind", Text("process-start-correlations-v1")},
                    {"records", JsonValue::makeArray(std::move(rebased))}}));
            }
            planDocument = JsonValue::makeObject(std::move(fields));
            const auto measured = Archive::MeasureRawJsonDocumentRecords(planDocument);
            if (!measured || measured < planRecords) {
                archiveStatus = Failure(ProjectError::Corrupt, "archiveEtwPlanLayout"); return false;
            }
            if (measured == planRecords) break;
            planRecords = measured;
        }
        const auto terminalDocument = Object({{"kind", Text("etw-capture-end-v1")},
            {"stopReason", Text(last ? reason : "segment-rotated")},
            {"finalSegment", Evidence::JsonValue::makeBool(last)},
            {"segmentObservations", Number(rows.size())}, {"source", EtwSourceReceipt(status)},
            {"archivedObservations", Number(this->observations + rows.size())},
            {"scopeFiltered", Number(scopeFiltered)}, {"scopeUnknown", Number(scopeUnknown)},
            {"scopeRejected", Number(scopeFiltered + scopeUnknown)}});
        const auto terminalRecords = Archive::MeasureRawJsonDocumentRecords(terminalDocument);
        if (!terminalRecords || planRecords > UINT64_MAX - previous ||
            rows.size() > UINT64_MAX - previous - planRecords ||
            terminalRecords > UINT64_MAX - previous - planRecords - rows.size()) {
            archiveStatus = Failure(ProjectError::Corrupt, "archiveEtwSequenceOverflow"); return false;
        }
        Archive::RawEvidenceReceipt next; // 本次候选端点，不覆盖旧的已发布回执。
        archiveStatus = project.WriteRawEvidenceSegment({info->projectId, sampleId, ordinal + 1, previous,
            [&](auto& writer) -> ProjectResult
            {
                const auto head = Archive::AppendRawJsonDocument(writer, planDocument);
                if (const auto result = Appended(head); !result)
                {
                    return result;
                }
                if (!head.written || head.written->lastSequence != previous + planRecords)
                    return Failure(ProjectError::Corrupt, "archiveEtwPlanCoordinates");
                const std::span observations(rows); // 借用本次移出的原始观察，不复制来源队列。
                const auto blockRecords = kernelSyscall ? ProjectEtwKernelObservationBlockRecords :
                    ProjectEtwObservationBlockRecords; // kernel摊薄Append/写系统调用，普通混采保持原分组。
                for (std::size_t index = 0; index < observations.size(); index += blockRecords)
                {
                    // kernel同段总payload/schema预算仍为1MiB；元字段来自固定报头，不携带名称或冻结schema。
                    // 合并不扩大原段实存负载预算，实际块仍由RawEvidenceArchive的8MiB上限完整核验后才写入。
                    if (const auto result = AppendEtwObservations(writer, observations.subspan(index,
                        (std::min)(blockRecords, observations.size() - index))); !result)
                    {
                        return result;
                    }
                }
                // 非终段计数仅覆盖本批；原生及队列累计丢失仍保留自己的含义。
                return Appended(Archive::AppendRawJsonDocument(writer, terminalDocument));
            }, lane, &previousVerified}, next);
        if (!archiveStatus)
        {
            return false;
        }
        if (!next.flushed || next.flushed->lastSequence <= previous ||
            next.flushed->lastSequence - previous != planRecords + rows.size() + terminalRecords)
        {
            archiveStatus = Failure(ProjectError::Corrupt, "archiveRawVerification");
            return false;
        }
        // 未取得统计时保留null；不能把未知丢失情况写成零。
        const auto statistic = [known = status.native.statisticsKnown](ULONG value) -> std::optional<std::uint32_t>
        {
            return known ? std::optional<std::uint32_t>(value) : std::nullopt;
        };
        const Archive::EtwCoverageV1 coverage{provider, status.sourceEpoch, ordinal + 1, previous + 1,
            next.flushed->lastSequence, rows.size(), statistic(status.native.eventsLost),
            statistic(status.native.logBuffersLost), statistic(status.native.realTimeBuffersLost),
            status.queueDropped, status.payloadTruncated, status.malformedPayload};
        ProjectEtwCheckpoint checkpoint; // 原发布函数完成字节/散列与覆盖核对。
        ProjectRawContinuation nextVerified; // 新段发布失败时保留原端点及只读pin。
        checkpointStatus = project.PublishEtwCheckpoint(sampleId, *next.flushed, coverage, checkpoint, lane, &nextVerified);
        if (!checkpointStatus)
        {
            return false;
        }
        // 成功发布之后才更新对外游标；失败不能消耗段号后继续跳段。
        raw = std::move(next);
        previousVerified = std::move(nextVerified);
        planRawSequence = checkpoint.planRawSequence;
        rawSha256 = std::move(checkpoint.raw.sha256);
        ++ordinal;
        observations += rows.size();
        finalized = last;
        if (last) previousVerified.reset(); // 已无续写责任，及时释放最终文件和父目录。
        ++publishedThisRound;
    } while (final ? !finalized : pendingAtStart != 0 && publishedThisRound < 2 && drainedThisRound < 2);
    return true;
}

} // namespace Ksword::BehaviorAnalysis
