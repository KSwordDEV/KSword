#include "KernelThreadSource.h"
#include "KernelThreadObservation.h"
#include "ProjectStorage.h"

#include <cstring>
#include <limits>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace A = ks::cli::behavior_analysis::archive;
using namespace ProjectStorage;

// 共享正式Stored写入/flush/完整回读；调用者已冻结metadata和原wire，输出不携带控制票据。
ProjectResult Store(ProjectDocument& project, std::string_view sampleId, std::uint64_t ordinal,
    const std::string& metadata, const std::string& wire, KernelThreadSourceRef& out)
{
    out = {};
    const auto* info = project.Info(); // 本次writer持有的原项目身份。
    if (!info || info->access != ProjectAccess::ReadWrite || !ordinal)
        return Failure(ProjectError::InvalidArgument, "threadNotifyArchiveInput");
    const A::RawEvidenceInput input{metadata, wire}; // 借用至同步Append结束。
    const ProjectRawEvidenceWrite request{info->projectId, sampleId, ordinal, ordinal - 1,
        [&](A::RawEvidenceArchive& writer) {
            const auto appended = writer.Append(std::span(&input, 1)); // 原lane只写一条Stored记录。
            return appended.result.status == A::SegmentWriteStatus::Ok ? ProjectResult{} :
                Failure(ProjectError::IoError, "threadNotifyAppend", appended.result.error.win32Error);
        }, ProjectEvidenceLane::CallbackThreadNotify};
    A::RawEvidenceReceipt written; // 统一目录租约、CREATE_NEW、flush。
    if (const auto result = project.WriteRawEvidenceSegment(request, written); !result) return result;
    if (written.result.status != A::SegmentWriteStatus::Ok || !written.flushed)
        return Failure(ProjectError::IoError, "threadNotifyFlush", written.result.error.win32Error);
    bool decoded = false; // 不发布部分扫描结果。
    KernelThreadSourceRef checked;
    checked.segmentOrdinal = ordinal;
    A::RawEvidenceScanResult scan; // 原scanner核CRC、身份、序号及完整文件端点。
    const ProjectRawEvidenceRead read{info->projectId, sampleId, ordinal, std::nullopt, ordinal - 1,
        [&](const A::SegmentIdentity&, const A::BlockInfo& block, const std::vector<A::DecodedRecord>& rows) {
            if (decoded || block.ordinal != 1 || block.receiveQpc || rows.size() != 1) return false;
            const auto& row = rows.front(); // 原Stored记录及其精确位置。
            const auto* raw = std::get_if<A::RawRecordV1>(&row.body);
            if (!raw || row.flags || row.recordSequence != ordinal || raw->metadataJson != metadata || raw->inlineRawData != wire)
                return false;
            checked.rawSequence = row.recordSequence;
            checked.inlineOffset = row.recordOffset + A::kRecordHeaderBytes + raw->inlineRawOffsetInPayload;
            decoded = true;
            return true;
        }, std::nullopt, ProjectEvidenceLane::CallbackThreadNotify};
    if (const auto result = project.ReadRawEvidenceSegment(read, scan, &checked.prefixSha256); !result) return result;
    if (!decoded || scan.segment.framing.status != A::SegmentScanStatus::FramingComplete || !scan.checked ||
        !scan.VerifiedBoundary(*written.flushed) || !scan.segment.framing.fileSizeKnown ||
        scan.checked->byteOffset != scan.segment.framing.fileBytes || !IsHash(checked.prefixSha256))
        return Failure(ProjectError::Corrupt, "threadNotifyReadback");
    out = std::move(checked);
    return {};
}
}

// 原worker同步保存一批原生来源头及已授权子集；只有刷盘、同sample完整扫描和逐字节回读一致才输出坐标。
ProjectResult WriteKernelThreadSourceEvidence(ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, const KSWORD_ARK_THREAD_NOTIFY_HEADER& header,
    std::span<const KSWORD_ARK_THREAD_NOTIFY_FACT> selected, const Evidence::JsonValue& context,
    KernelThreadSourceRef& out)
{
    out = {}; // 失败不保留旧坐标。
    const auto* info = project.Info(); // 原独占writer的项目身份。
    if (!info || info->access != ProjectAccess::ReadWrite || !ordinal ||
        selected.size() > KSWORD_ARK_THREAD_NOTIFY_MAX_RECORDS)
    {
        return Failure(ProjectError::InvalidArgument, "threadNotifyArchiveInput");
    }
    SampleRecord sample; // 固定sample描述身份，不从裸路径拼目录。
    if (const auto result = project.ReadSample(sampleId, sample); !result) return result;
    std::string wire(sizeof(header) + selected.size_bytes(), '\0'); // 明确为原响应头加已选择原事实；不是完整IO响应重构。
    std::memcpy(wire.data(), &header, sizeof(header));
    if (!selected.empty()) std::memcpy(wire.data() + sizeof(header), selected.data(), selected.size_bytes());
    const auto metadata = Evidence::WriteJson(Object({ // 原段元数据区分子集、源状态和API/NX证据。
        {"kind", Text("kswordark-thread-notify-source-v1")},
        {"descriptionHash", Text(sample.info.descriptionHash)},
        {"selectedCount", Number(selected.size())},
        {"semantics", Text("post-notify-discovery-only")},
        {"context", context}}));
    return Store(project, sampleId, ordinal, metadata, wire, out);
}

// 新观察入口复用同一归档类型；与旧子集通过semantics/headerAvailable明确区分。
ProjectResult WriteKernelThreadObservation(ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, const std::optional<KSWORD_ARK_THREAD_NOTIFY_HEADER>& header,
    std::span<const KSWORD_ARK_THREAD_NOTIFY_FACT> facts, const Evidence::JsonValue& context,
    KernelThreadSourceRef& out)
{
    out = {};
    if ((!header && !facts.empty()) || (header && !ValidKernelThreadObservation(*header, facts, true)) ||
        !ValidKernelThreadObservationContext(context) ||
        (IsString(context, "phase", "terminal") == header.has_value()))
        return Failure(ProjectError::InvalidArgument, "threadNotifyObservationInput");
    SampleRecord sample; // 原描述散列与此sample冻结身份绑定。
    if (const auto status = project.ReadSample(sampleId, sample); !status) return status;
    std::string wire; // 无header检查点的正文为空，不伪造全零来源响应。
    if (header)
    {
        wire.resize(sizeof(*header) + facts.size_bytes());
        std::memcpy(wire.data(), &*header, sizeof(*header));
        if (!facts.empty()) std::memcpy(wire.data() + sizeof(*header), facts.data(), facts.size_bytes());
    }
    const auto metadata = Evidence::WriteJson(Object({ // 原kind及lane保持，新语义只观察不准入。
        {"kind", Text("kswordark-thread-notify-source-v1")}, {"descriptionHash", Text(sample.info.descriptionHash)},
        {"selectedCount", Number(facts.size())}, {"semantics", Text("thread-notify-observation-only")},
        {"headerAvailable", Evidence::JsonValue::makeBool(header.has_value())}, {"context", context}}));
    return Store(project, sampleId, ordinal, metadata, wire, out);
}
} // namespace Ksword::BehaviorAnalysis
