#include "ProjectProcessStartCorrelation.h"
#include "ProjectStorage.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {
using namespace ProjectStorage;
using V = Evidence::JsonValue;

// 原生代次按原16字节保真显示，不把driver代次冒作ETW的UUID。
std::string EpochText(const unsigned char (&epoch)[16])
{
    constexpr char digits[] = "0123456789abcdef"; // 原字节按固定小写十六进制显示，不重排GUID字段。
    std::string text; // 当前代次的拥有型文本。
    text.reserve(32);
    for (const auto byte : epoch)
    {
        text.push_back(digits[byte >> 4]);
        text.push_back(digits[byte & 15]);
    }
    return text;
}

// 只转换完整原UTF-16；坏编码保持Unknown，不能用替换字符或部分正文形成规则命中。
std::optional<std::string> CommandLine(const ProjectProcessCreateEvidenceReceipt& fact)
{
    const auto& header = fact.header; // 已通过正式独立lane读侧核对的原生头。
    if (header.commandLineState != KSWORD_ARK_PROCESS_COMMAND_COMPLETE || header.copyStatus < 0 ||
        header.originalBytes != header.capturedBytes || fact.commandLineUtf16.size() != header.capturedBytes ||
        header.capturedBytes % sizeof(wchar_t))
    {
        return {};
    }
    if (!header.capturedBytes)
    {
        return std::string{};
    }
    std::wstring wide(header.capturedBytes / sizeof(wchar_t), L'\0'); // 对齐存储避免将字节指针强转为wchar_t。
    std::memcpy(wide.data(), fact.commandLineUtf16.data(), header.capturedBytes);
    const auto count = static_cast<int>(wide.size()); // 原协议长度为USHORT，字符数不会超过INT_MAX。
    const auto bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), count, nullptr, 0, nullptr, nullptr);
    if (bytes <= 0)
    {
        return {};
    }
    std::string text(static_cast<std::size_t>(bytes), '\0'); // 完整UTF-8正文保留显式NUL，不按C字符串截断。
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), count,
        text.data(), bytes, nullptr, nullptr) != bytes)
    {
        return {};
    }
    return text;
}
} // namespace

ProjectResult ReadProcessStartBinding(const ProjectDocument& project, std::string_view sampleId,
    const V& bindings, const CaptureScopeSnapshot* scope,
    const ks::r3::monitor::EtwProcessStartIdentity& identity, std::uint32_t headerPid, std::uint32_t headerTid,
    std::uint64_t segmentOrdinal, std::uint64_t recordSequence, std::string_view stream,
    std::string_view etwSha256, std::optional<ProcessStartRuleMaterial>& out)
{
    out.reset();
    if (bindings.isNull())
    {
        return {};
    }
    const auto* recordsValue = bindings.find("records"); // 本段计划冻结的原序号索引。
    const auto* records = recordsValue ? recordsValue->asArray() : nullptr;
    if (!IsString(bindings, "kind", "process-start-correlations-v1") || !records)
    {
        return Failure(ProjectError::Corrupt, "processStartBindings");
    }
    const V* selected = nullptr; // 同段内一个原记录只能声明一份关联。
    std::string selectedEpoch; // 只在关联已成功声明后与原模板身份核对。
    for (const auto& binding : *records)
    {
        std::uint64_t sequence = 0; // 原ETW封装序号，与driver序号独立。
        std::string epoch; // 原ETW采集代次，不是driver环代次。
        if (!GetNumber(binding, "etwRecordSequence", sequence) || !sequence ||
            !GetUuid(binding, "etwSourceEpoch", epoch))
        {
            return Failure(ProjectError::Corrupt, "processStartBindingIdentity");
        }
        if (sequence != recordSequence)
        {
            continue;
        }
        if (selected)
        {
            return Failure(ProjectError::Corrupt, "processStartBindingConflict");
        }
        selected = &binding;
        selectedEpoch = std::move(epoch);
    }
    if (!selected)
    {
        return {};
    }
    std::string state; // 明确缺失/资源失败与已关联不同，不把任意坏字符串当Unknown。
    if (!GetString(*selected, "status", state))
    {
        return Failure(ProjectError::Corrupt, "processStartBindingState");
    }
    if (state != "associated")
    {
        constexpr std::array<std::string_view, 9> unavailableStates{
            "scope-unavailable", "driver-not-requested", "driver-unavailable", "driver-capability-unavailable",
            "callback-read-unavailable", "callback-cursor-not-advancing", "etw-identity-unavailable",
            "ambiguous-callback-fact", "callback-fact-unavailable"};
        return std::find(unavailableStates.begin(), unavailableStates.end(), state) != unavailableStates.end()
            ? ProjectResult{} : Failure(ProjectError::Corrupt, "processStartBindingState");
    }

    std::uint64_t ordinal = 0; // 独立事实流段号，随后直接定位，不扫描全部历史。
    std::uint64_t sequence = 0; // 独立raw封装序号，不借用原callback环序号。
    std::string sha256; // 该事实完整已发布前缀的散列。
    if (!scope || !headerPid || !headerTid || !segmentOrdinal || !recordSequence ||
        !identity.processId || !identity.creationFileTime100ns || selectedEpoch != identity.sourceEpoch ||
        (stream != "raw" && stream != "raw-etw") || !IsHash(etwSha256) ||
        !GetNumber(*selected, "callbackSegmentOrdinal", ordinal) || !ordinal ||
        !GetNumber(*selected, "callbackRawSequence", sequence) || !sequence ||
        !GetHash(*selected, "callbackSha256", sha256))
    {
        return Failure(ProjectError::Corrupt, "processStartBindingReference");
    }
    ProjectProcessCreateEvidenceReceipt fact; // 正式独立读侧回执，其scope与坐标必须和计划一致。
    if (const auto read = ReadProcessCreateEvidence(project, sampleId, ordinal, fact); !read)
    {
        return read.error == ProjectError::NotFound ? Failure(ProjectError::Corrupt, "processStartFactMissing") : read;
    }
    const auto& header = fact.header; // 原命令行状态和回调所见CreationStatus不作成功推定。
    if (fact.rawSequence != sequence || fact.prefixSha256 != sha256 || fact.sampleId != sampleId ||
        header.availability != KSWORD_ARK_PROCESS_CREATE_FOUND ||
        !(header.flags & KSWORD_ARK_PROCESS_CREATE_IDENTITY_PRESENT) ||
        header.targetProcessId != identity.processId || header.processCreationTime != identity.creationFileTime100ns ||
        header.originatingProcessId != headerPid || header.originatingThreadId != headerTid || header.timeUtc100ns <= 0 ||
        scope->Evaluate(headerPid, 0, headerTid, static_cast<std::uint64_t>(header.timeUtc100ns)) != CaptureScopeDecision::Accepted)
    {
        return Failure(ProjectError::Corrupt, "processStartFactIdentityOrScope");
    }
    ProcessStartRuleMaterial material; // 只有本函数整体成功才发布给规则消费者。
    material.commandLine = CommandLine(fact);
    const auto driverEpoch = EpochText(header.captureEpoch); // 两侧代次分别显示，不能合并成一个来源。
    material.evidence = Object({{"kind", Text("etw-callback-process-start-evidence-v1")},
        {"processId", V::makeUInt(identity.processId)}, {"creationFileTime100ns", Number(identity.creationFileTime100ns)},
        {"etw", Object({{"projectId", Text(fact.projectId)}, {"sampleId", Text(fact.sampleId)},
            {"sourceId", Text("etw:22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716")},
            {"sourceGroup", Text("etw:22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716")},
            {"sourceEpoch", Text(identity.sourceEpoch)}, {"stream", Text(stream)},
            {"raw", Object({{"segmentOrdinal", Number(segmentOrdinal)}, {"sequence", Number(recordSequence)}})},
            {"segmentOrdinal", Number(segmentOrdinal)}, {"recordSequence", Number(recordSequence)},
            {"sha256", Text(etwSha256)}, {"eventFileTime100ns", Number(identity.eventFileTime100ns)}})},
        {"callback", Object({{"projectId", Text(fact.projectId)}, {"sampleId", Text(fact.sampleId)},
            {"sourceId", Text(kProjectProcessCreateSourceId)}, {"sourceEpoch", Text(driverEpoch)},
            {"sourceGroup", Text(kProjectProcessCreateSourceId)},
            {"stream", Text("raw-process-create")}, {"segmentOrdinal", Number(fact.segmentOrdinal)},
            {"raw", Object({{"segmentOrdinal", Number(fact.segmentOrdinal)}, {"sequence", Number(fact.rawSequence)}})},
            {"recordSequence", Number(fact.rawSequence)}, {"sha256", Text(fact.prefixSha256)},
            {"recordOffset", Number(fact.rawOffset)},
            {"inlineOffset", Number(fact.inlineOffset)}, {"commandLineOffset", Number(fact.inlineOffset + sizeof(header))},
            {"capturedBytes", Number(header.capturedBytes)}, {"originalBytes", Number(header.originalBytes)},
            {"sourceSequence", Number(header.sequence)},
            {"observedFileTime100ns", Number(static_cast<std::uint64_t>(header.timeUtc100ns))},
            {"commandLineState", V::makeUInt(header.commandLineState)},
            {"copyStatus", Text(std::to_string(header.copyStatus))},
            {"creationStatusAtNotify", Text(std::to_string(header.creationStatusAtNotify))}})},
        {"commandLineComplete", V::makeBool(material.commandLine.has_value())},
        {"targetTrackingAuthorized", V::makeBool(false)}});
    out = std::move(material);
    return {};
}
} // namespace Ksword::BehaviorAnalysis
