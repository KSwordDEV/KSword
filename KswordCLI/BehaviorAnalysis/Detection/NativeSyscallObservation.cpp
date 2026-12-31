#include "NativeSyscallObservation.h"

#include "../Project/ProjectNativeExecution.h"
#include "../../../shared/evidence/ArchivedEtwObservation.h"
#include "../../../shared/usermode/backend/monitor/EtwRecordReplay.h"
#include "../../../shared/usermode/backend/monitor/EtwKernelEventFacts.h"

#include <algorithm>
#include <limits>
#include <string_view>
#include <utility>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
using Value = Evidence::JsonValue; // 沿用原无损JSON，不引入新的档案协议或解析依赖。
using Gap = NativeSyscallObservationGap; // 本模块的缺口类型，不与恶意性或来源认证合并。

// 输入原文本，返回是否为既有规范小写SHA格式；不计算散列，也不据此认证来源。
bool HashText(std::string_view text) noexcept
{
    return text.size() == 64 && std::all_of(text.begin(), text.end(), [](char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    });
}

// 输入当前范围和一条原引用，核对其真实raw位置；不同来源epoch可各自存在，不做跨源排序。
bool Located(const SampleScope& scope, const EvidenceRef& reference) noexcept
{
    return !scope.projectId.empty() && !scope.sampleId.empty() &&
        reference.projectId == scope.projectId && reference.sampleId == scope.sampleId &&
        !reference.sourceId.empty() && !reference.sourceEpoch.empty() && reference.raw &&
        reference.raw->segmentOrdinal != 0 && reference.raw->sequence != 0;
}

// 输入原对象/键和输出字符串，仅读取真实String，不把数值或摘要强转成身份。
bool Text(const Value& object, std::string_view key, std::string& output)
{
    const auto* field = object.find(key); // 当前原字段，不向对象写回默认值。
    return field && field->tryGetString(output);
}

// 输入原对象/键及输出数，读取原格式的规范十进制u64字符串，不经double或读端位宽。
bool Decimal(const Value& object, std::string_view key, std::uint64_t& output)
{
    std::string text; // 只为核对规范原字符串，零和UINT64_MAX均完整保留。
    const auto* field = object.find(key); // 不接受JSON数字替代原字符串字段。
    return field && field->tryGetString(text) && field->tryGetU64(output) && text == std::to_string(output);
}

// 输入对象/键和输出数，读取native原PID/TID的UInt类型；不接受字符串或截断值。
bool NativeId(const Value& object, std::string_view key, std::uint32_t& output) noexcept
{
    std::uint64_t value = 0; // 收窄前用u64检查真实范围。
    const auto* field = object.find(key); // 仅该记录自己的进程或线程编号。
    if (!field || field->type() != Evidence::JsonType::UInt || !field->tryGetU64(value) ||
        !value || value > (std::numeric_limits<std::uint32_t>::max)())
    {
        return false;
    }
    output = static_cast<std::uint32_t>(value);
    return true;
}

// 输入原对象/键和可选输出；明确null保留未知，其余必须是原规范数字，不能借用上条值。
bool OptionalDecimal(const Value& object, std::string_view key, std::optional<std::uint64_t>& output)
{
    output.reset();
    const auto* field = object.find(key); // 缺键不是已知零，与明确null分别由原严格读端处理。
    if (!field)
    {
        return false;
    }
    if (field->isNull())
    {
        return true;
    }
    std::uint64_t value = 0; // 成功时才提交可选值，包括合法零。
    if (!Decimal(object, key, value))
    {
        return false;
    }
    output = value;
    return true;
}

// 输入原归档上下文、查询及源类型；返回保留所有原值且缺失事实仍Unknown的新结果。
NativeSyscallObservation Begin(const NativeSyscallArchiveContext& archive,
    const NativeSyscallApiSearch& apiSearch, NativeSyscallRecordSource source)
{
    NativeSyscallObservation output; // 每条独立构造，不缓存或复用旧成功与旧身份。
    output.source = source;
    output.archive = archive;
    output.apiSearch = apiSearch;
    output.gaps.push_back(Gap::SyscallEntryNotEstablished);
    output.gaps.push_back(Gap::CallerOriginNotEstablished);
    if (archive.readState != NativeSyscallReadState::Verified)
    {
        output.gaps.push_back(Gap::ArchiveNotVerified);
    }
    if (!Located(archive.scope, archive.evidence) || !HashText(archive.segmentSha256))
    {
        output.gaps.push_back(Gap::InvalidArchiveLocation);
    }
    if (archive.scope.machineId.empty() || archive.scope.bootId.empty() || archive.scope.bootId == "live")
    {
        output.gaps.push_back(Gap::MachineBootNotBound);
    }
    // 完整读取不能补认证或完整覆盖；已报来源丢失也不归因到某次系统调用。
    if (!archive.sourceAuthenticated.has_value())
    {
        output.gaps.push_back(Gap::SourceAuthenticationUnknown);
    }
    if (!archive.collectionComplete.has_value())
    {
        output.gaps.push_back(Gap::SourceQualityUnknown);
    }
    else if (!*archive.collectionComplete)
    {
        output.gaps.push_back(Gap::SourceCollectionIncomplete);
    }
    if (archive.sourceLostEvents.value_or(0) != 0 || archive.queueDropped.value_or(0) != 0)
    {
        output.gaps.push_back(Gap::SourceLossReported);
    }

    // API扫描终态与Hook覆盖分别记录；任何分支都不填写same-call/bypass/malicious。
    switch (apiSearch.state)
    {
    case NativeSyscallApiSearchState::NotRequested:
        output.gaps.push_back(Gap::ApiSearchNotRequested);
        break;
    case NativeSyscallApiSearchState::Partial:
        output.gaps.push_back(Gap::ApiSearchIncomplete);
        break;
    case NativeSyscallApiSearchState::Failed:
        output.gaps.push_back(Gap::ApiSearchFailed);
        break;
    case NativeSyscallApiSearchState::Canceled:
        output.gaps.push_back(Gap::ApiSearchCanceled);
        break;
    case NativeSyscallApiSearchState::Complete:
        if (apiSearch.candidates.empty())
        {
            output.gaps.push_back(Gap::NoApiCandidateInSuppliedWindow);
        }
        break;
    }
    if (apiSearch.hookCoverageComplete != true)
    {
        output.gaps.push_back(Gap::ApiCoverageNotEstablished);
    }
    if (apiSearch.collectionGapReported)
    {
        output.gaps.push_back(Gap::ApiCollectionGapReported);
    }
    for (const auto& candidate : apiSearch.candidates) // 不截断、不淘汰，不把候选集当已证同一次调用。
    {
        if (!Located(archive.scope, candidate.evidence) || !HashText(candidate.segmentSha256))
        {
            output.gaps.push_back(Gap::ApiCandidateInvalid);
        }
    }
    if (!apiSearch.candidates.empty())
    {
        output.gaps.push_back(Gap::ApiSameCallNotProven);
    }
    return output;
}

// 原上下文未核验时禁止发布肯定操作；身份/时钟不足的原文仍完整保留供原读端回查。
bool Ready(const NativeSyscallArchiveContext& archive) noexcept
{
    return archive.readState == NativeSyscallReadState::Verified &&
        Located(archive.scope, archive.evidence) && HashText(archive.segmentSha256);
}
} // namespace

NativeSyscallObservation AnalyzeArchivedNativeSyscallObservation(const NativeSyscallArchiveContext& archive,
    const ArchivedNativeExecution& record, const NativeSyscallApiSearch& apiSearch)
{
    auto output = Begin(archive, apiSearch, NativeSyscallRecordSource::NativeExecution); // 本条结果拥有输入上下文。
    output.sourceDocument = record.document;
    if (!Ready(archive))
    {
        return output;
    }
    // 必须是同一原段、同一原记录；不能将整段末尾或其它版本的SHA嫁接到正文。
    if (archive.stream != "raw-native" || record.sha256 != archive.segmentSha256 ||
        record.end.lastSequence != archive.evidence.raw->sequence || record.recordOffset != archive.recordOffset ||
        record.blockOrdinal != archive.blockOrdinal)
    {
        output.gaps.push_back(Gap::InvalidArchiveLocation);
        return output;
    }
    const auto& document = record.document; // 原严格reader已认证结构；这里只核对本分析实际消费的字段。
    std::string kind, projectId, sampleId, epoch, source, observation; // 各自来自原文，不由上下文补造。
    if (!Text(document, "kind", kind) ||
        (kind != "native-execution-v1" && kind != "native-execution-v2" && kind != "native-execution-v3" &&
         kind != "native-execution-v4" && kind != "native-execution-v5"))
    {
        output.gaps.push_back(Gap::UnsupportedRecord);
        return output;
    }
    if (!Text(document, "projectId", projectId) || projectId != archive.scope.projectId ||
        !Text(document, "sampleId", sampleId) || sampleId != archive.scope.sampleId ||
        !Text(document, "epoch", epoch) || epoch != archive.evidence.sourceEpoch ||
        !Text(document, "source", source) || source != "native-debug-owner")
    {
        output.gaps.push_back(Gap::SourceIdentityMismatch);
        return output;
    }
    const auto* target = document.find("target"); // 原实际执行进程，非API目标请求。
    const auto* thread = document.find("thread"); // 原实际执行线程，非ETW上下文TID。
    const auto* event = document.find("event"); // 原后端事件，不从归档序号推导。
    NativeSyscallThreadInstance identity; // 全部原强实例字段一致才作为typed事实发布。
    std::string ownerProcess; // 线程原声明的所属实例，必须与target逐字相同。
    if (!target || !thread || !event || !NativeId(*target, "pid", identity.pid) ||
        !Decimal(*target, "creationFileTime", identity.processCreationFileTime) || !identity.processCreationFileTime ||
        !Text(*target, "processInstanceId", identity.processInstanceId) || identity.processInstanceId.empty() ||
        !NativeId(*thread, "tid", identity.tid) ||
        !Decimal(*thread, "creationFileTime", identity.threadCreationFileTime) ||
        identity.threadCreationFileTime < identity.processCreationFileTime ||
        !Text(*thread, "processInstanceId", ownerProcess) || ownerProcess != identity.processInstanceId ||
        !Text(*thread, "threadId", identity.threadId) || identity.threadId.empty() ||
        !Text(*event, "backendInstanceId", identity.backendInstanceId) || identity.backendInstanceId.empty() ||
        !Decimal(*event, "serial", identity.eventSerial) || !identity.eventSerial)
    {
        output.gaps.push_back(Gap::NativeIdentityInvalid);
        return output;
    }
    std::uint64_t address = 0, frequency = 0; // 不按本机指针宽度收窄地址或频率。
    if (!Decimal(document, "instructionAddress", address) || !address ||
        !Text(document, "observation", observation) ||
        (observation != "execution-enter-attempt" && observation != "instruction-completed") ||
        !OptionalDecimal(document, "nextInstructionAddress", output.nextInstructionAddress))
    {
        output.gaps.push_back(Gap::UnsupportedRecord);
        return output;
    }
    // 原执行尝试没有下一IP，原完成必须有实际下一IP；不因顶层标签就把缺失完成值当作已证。
    if ((observation == "instruction-completed" &&
            (!output.nextInstructionAddress || !*output.nextInstructionAddress)) ||
        (observation == "execution-enter-attempt" && output.nextInstructionAddress))
    {
        output.gaps.push_back(Gap::UnsupportedRecord);
        return output;
    }
    if (!OptionalDecimal(document, "observedQpc", output.times.observedQpc) ||
        !Decimal(document, "qpcFrequency", frequency) || (output.times.observedQpc && !frequency))
    {
        output.gaps.push_back(Gap::ClockInvalid);
        return output;
    }
    output.times.observedQpcFrequency = frequency;
    output.thread = std::move(identity);
    output.instructionAddress = address;
    output.operation = observation == "instruction-completed" ? NativeSyscallObservedOperation::InstructionCompleted :
        NativeSyscallObservedOperation::ExecutionEnterAttempt;
    output.observationIndependentOfApiPackets = true;
    // native执行地址不等于syscall转换地址；无服务号/转换/调用点来源证明，五项推断仍全为Unknown。
    return output;
}

NativeSyscallObservation AnalyzeArchivedEtwSyscallObservation(const NativeSyscallArchiveContext& archive,
    const Value& metadata, std::span<const std::uint8_t> inlinePayload, const NativeSyscallApiSearch& apiSearch)
{
    auto output = Begin(archive, apiSearch, NativeSyscallRecordSource::Etw); // 独立记录，不借native线程补ETW。
    output.sourceDocument = metadata;
    output.payload.assign(inlinePayload.begin(), inlinePayload.end());
    output.gaps.push_back(Gap::EtwThreadInstanceNotCollected);
    output.gaps.push_back(Gap::EtwExtendedStackNotCollected);
    if (!Ready(archive))
    {
        return output;
    }
    if (archive.stream != "raw" && archive.stream != "raw-etw")
    {
        output.gaps.push_back(Gap::InvalidArchiveLocation);
        return output;
    }
    const auto observed = Evidence::ReadArchivedEtwObservation(metadata, inlinePayload.size()); // 只读原meta/原长度。
    if (!observed)
    {
        output.gaps.push_back(Gap::UnsupportedRecord);
        return output;
    }
    if (observed->sourceEpoch != archive.evidence.sourceEpoch)
    {
        output.gaps.push_back(Gap::SourceIdentityMismatch);
        return output;
    }
    output.headerPid = observed->headerPid;
    output.headerTid = observed->headerTid;
    if (observed->fileTimeKnown) output.times.sourceFileTime100ns = observed->fileTime;
    if (observed->captureContext)
    {
        output.times.sourceQpc = observed->captureContext->sourceTimestamp;
        output.times.sourceQpcFrequency = observed->captureContext->sourceQpcFrequencyHz;
    }
    output.times.receiveQpc = observed->receiveQpc;
    output.times.receiveQpcFrequency = observed->qpcFrequencyHz;
    output.operation = NativeSyscallObservedOperation::EtwEventReported;
    output.observationIndependentOfApiPackets = true;
    if (observed->malformedPayload)
    {
        output.gaps.push_back(Gap::PayloadMalformed);
    }
    if (inlinePayload.size() < observed->originalPayloadBytes)
    {
        output.gaps.push_back(Gap::PayloadTruncated);
    }
    const auto replay = ks::r3::monitor::ReadArchivedEtwReplayRecord(metadata, inlinePayload);
    if (replay)
    {
        const auto facts = ks::r3::monitor::DecodeEtwKernelEventFacts(*replay);
        if (facts.kind != ks::r3::monitor::EtwKernelEventKind::Unrelated)
            output.kernelEventFacts = ks::r3::monitor::EtwKernelEventFactsDocument(facts);
        if (facts.status == ks::r3::monitor::EtwKernelFactsStatus::Decoded)
        {
            if (std::holds_alternative<ks::r3::monitor::EtwKernelSyscallEnterFact>(facts.fact))
            {
                output.syscallObserved = true;
                output.operation = NativeSyscallObservedOperation::EtwSyscallEnter;
                std::erase(output.gaps, Gap::SyscallEntryNotEstablished);
            }
            else if (std::holds_alternative<ks::r3::monitor::EtwKernelSyscallExitFact>(facts.fact))
            {
                output.syscallObserved = true;
                output.operation = NativeSyscallObservedOperation::EtwSyscallExit;
            }
        }
    }
    // 同条syscall字节事实不补调用者实例、用户调用点、API同次关系或绕Hook/恶意推断。
    return output;
}
} // namespace Ksword::BehaviorAnalysis::Detection
