#include "ProjectProcessCreateEvidence.h"

#include "ProjectStorage.h"
#include "../../../shared/driver/KswordArkProcessCreateFactValidation.h"

#include <cstring>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {

namespace Archive = ks::cli::behavior_analysis::archive;
using namespace ProjectStorage;
constexpr auto kLane = ProjectEvidenceLane::CallbackProcessCreate; // 独立正式raw流，不改旧ETW或线程正文。

// 元数据只绑定固定采样描述与事实种类；所有原生身份/时间/失败语义来自inline原始wire。
std::string Metadata(const SampleRecord& sample)
{
    return Evidence::WriteJson(Object({{"kind", Text(kProjectProcessCreateFactKind)},
        {"sourceId", Text(kProjectProcessCreateSourceId)}, {"descriptionHash", Text(sample.info.descriptionHash)},
        {"semantics", Text("callback-observed-not-final-start")}}));
}

// 全段通过后才发布draft；expected仅用于本次写后逐字节对照，不替代实际段扫描或SHA。
ProjectResult Scan(const ProjectDocument& project, const SampleRecord& sample, std::uint64_t ordinal,
    std::string_view expected, ProjectProcessCreateEvidenceReceipt& out)
{
    if (ordinal == 0) {
        return Failure(ProjectError::InvalidArgument, "processCreateOrdinal");
    }
    ProjectProcessCreateEvidenceReceipt draft; // 校验中的临时结果，失败不外泄半条事实。
    draft.projectId = project.Info()->projectId;
    draft.sampleId = sample.info.sampleId;
    draft.descriptionHash = sample.info.descriptionHash;
    const auto metadata = Metadata(sample); // 使用同一固定采样描述，拒绝其它采样的元数据。
    bool decoded = false; // 每个正式段只允许一个块、一条原生事实。
    const ProjectRawEvidenceRead request{draft.projectId, draft.sampleId, ordinal, std::nullopt, ordinal - 1,
        [&](const Archive::SegmentIdentity&, const Archive::BlockInfo& block,
            const std::vector<Archive::DecodedRecord>& rows) {
            if (decoded || block.ordinal != 1 || block.receiveQpc || rows.size() != 1) {
                return false;
            }
            const auto& row = rows.front(); // 原raw记录，包含正式文件偏移和raw序号。
            const auto& raw = std::get<Archive::RawRecordV1>(row.body); // 公共raw扫描器已经核验记录kind。
            if (row.flags != 0 || row.recordSequence != ordinal || raw.metadataJson != metadata ||
                raw.inlineRawData.size() < sizeof(draft.header) ||
                raw.inlineRawData.size() > sizeof(draft.header) + KSWORD_ARK_PROCESS_CREATE_FACT_MAX_BYTES ||
                (!expected.empty() && raw.inlineRawData != expected)) {
                return false;
            }
            std::memcpy(&draft.header, raw.inlineRawData.data(), sizeof(draft.header));
            const auto bytes = raw.inlineRawData.size() - sizeof(draft.header); // 真实头外字节数，不用声明长度冒充完整性。
            if (!ksword::ark::process_create_fact::Valid(draft.header, bytes)) {
                return false;
            }
            // 原始字节可含NUL或异常Unicode；归档完整保存，规则层自行按来源资格解释。
            const auto* first = reinterpret_cast<const std::uint8_t*>(raw.inlineRawData.data() + sizeof(draft.header));
            draft.commandLineUtf16.assign(first, first + bytes);
            draft.rawSequence = row.recordSequence;
            draft.rawOffset = row.recordOffset;
            draft.inlineOffset = row.recordOffset + Archive::kRecordHeaderBytes + raw.inlineRawOffsetInPayload;
            decoded = true;
            return true;
        }, std::nullopt, kLane};
    Archive::RawEvidenceScanResult scan; // 同一固定读句柄完成公共framing与完整SHA。
    if (const auto status = project.ReadRawEvidenceSegment(request, scan, &draft.prefixSha256); !status) {
        return status;
    }
    const auto& framing = scan.segment.framing; // 原扫描结果，不从文件名推断已刷盘。
    if (framing.status == Archive::SegmentScanStatus::IoError) {
        return WinFailure("processCreateRawRead", framing.error.win32Error);
    }
    if (framing.status == Archive::SegmentScanStatus::Truncated) {
        return Failure(ProjectError::Corrupt, "processCreateRawTruncated");
    }
    if (!decoded || !scan.checked || !scan.VerifiedBoundary(*scan.checked) || !framing.fileSizeKnown ||
        scan.checked->byteOffset != framing.fileBytes || scan.checked->blockOrdinal != 1 ||
        scan.checked->lastSequence != ordinal || !IsHash(draft.prefixSha256)) {
        return Failure(ProjectError::Corrupt, "processCreateRawFact");
    }
    draft.segmentOrdinal = ordinal;
    draft.boundary = *scan.checked;
    out = std::move(draft);
    return {};
}

} // namespace

ProjectResult WriteProcessCreateEvidence(ProjectDocument& project, std::string_view sampleId,
    std::uint64_t segmentOrdinal, const KSWORD_ARK_PROCESS_CREATE_FACT_HEADER& header,
    std::span<const std::uint8_t> commandLineUtf16, ProjectProcessCreateEvidenceReceipt& out)
{
    out = {};
    const auto* info = project.Info(); // 已打开的正式项目身份和写权限。
    if (!info) {
        return Failure(ProjectError::NotOpen, "project");
    }
    if (info->access != ProjectAccess::ReadWrite) {
        return Failure(ProjectError::ReadOnly, "project");
    }
    if (segmentOrdinal == 0 || !ksword::ark::process_create_fact::Valid(header, commandLineUtf16.size())) {
        return Failure(ProjectError::InvalidArgument, "processCreateSourceFact");
    }
    SampleRecord sample; // 归档前核验本次采样身份和固定描述，不能借其它采样目录落盘。
    if (const auto status = project.ReadSample(sampleId, sample); !status) {
        return status;
    }
    std::string packet(sizeof(header) + commandLineUtf16.size(), '\0'); // 一份真实原生头和正文，不写展示值。
    std::memcpy(packet.data(), &header, sizeof(header));
    if (!commandLineUtf16.empty()) {
        std::memcpy(packet.data() + sizeof(header), commandLineUtf16.data(), commandLineUtf16.size());
    }
    const auto metadata = Metadata(sample); // 生命周期覆盖同步Append和实际回读。
    const Archive::RawEvidenceInput input{metadata, packet}; // 借用本函数稳定的原包及元数据。
    const ProjectRawEvidenceWrite request{info->projectId, sample.info.sampleId, segmentOrdinal, segmentOrdinal - 1,
        [&](Archive::RawEvidenceArchive& writer) {
            const auto appended = writer.Append(std::span<const Archive::RawEvidenceInput>(&input, 1));
            if (appended.result.status == Archive::SegmentWriteStatus::Ok) {
                return ProjectResult{};
            }
            return appended.result.error.win32Error ? WinFailure("processCreateRawAppend", appended.result.error.win32Error) :
                Failure(ProjectError::InvalidArgument, "processCreateRawAppend");
        }, kLane};
    Archive::RawEvidenceReceipt written; // 公共写入器负责目录、前序、完整写入和刷盘回执。
    if (const auto status = project.WriteRawEvidenceSegment(request, written); !status) {
        return status;
    }
    if (written.result.status != Archive::SegmentWriteStatus::Ok || !written.flushed) {
        return Failure(ProjectError::IoError, "processCreateRawFinish", written.result.error.win32Error);
    }
    ProjectProcessCreateEvidenceReceipt checked; // 只采用正式读侧实际核验的坐标，不返回内存拼造回执。
    if (const auto status = Scan(project, sample, segmentOrdinal, packet, checked); !status) {
        return status;
    }
    if (checked.boundary.byteOffset != written.flushed->byteOffset ||
        checked.boundary.blockOrdinal != written.flushed->blockOrdinal ||
        checked.boundary.lastSequence != written.flushed->lastSequence) {
        return Failure(ProjectError::Corrupt, "processCreateRawReadback");
    }
    out = std::move(checked);
    return {};
}

ProjectResult ReadProcessCreateEvidence(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t segmentOrdinal, ProjectProcessCreateEvidenceReceipt& out)
{
    out = {};
    if (!project.Info()) {
        return Failure(ProjectError::NotOpen, "project");
    }
    SampleRecord sample; // 老档缺流或当前样本缺事实都返回实际错误，不把missing改为空。
    if (const auto status = project.ReadSample(sampleId, sample); !status) {
        return status;
    }
    return Scan(project, sample, segmentOrdinal, {}, out);
}

} // namespace Ksword::BehaviorAnalysis
