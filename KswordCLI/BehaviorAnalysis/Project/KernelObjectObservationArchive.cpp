#include "KernelObjectObservation.h"
#include "ProjectStorage.h"
#include <cstring>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace A = ks::cli::behavior_analysis::archive;
using namespace ProjectStorage;
using V = Evidence::JsonValue;

// 读取单段全部Stored和精确位置；不借用writer内存，不读取设备或当前系统身份。
ProjectResult ReadSegment(ProjectDocument& project, std::string_view sample, std::uint64_t ordinal,
    const std::string& description, KernelObjectObservationBatch& out)
{
    KernelObjectObservationBatch draft; // 整段成功之前不公开部分事实。
    draft.evidence.segmentOrdinal = ordinal;
    bool decoded = false; // 每段恰好一条Stored。
    A::RawEvidenceScanResult scan; // 正式CRC/framing/项目及sample身份检查。
    const ProjectRawEvidenceRead request{project.Info()->projectId, sample, ordinal, std::nullopt, ordinal - 1,
        [&](const A::SegmentIdentity&, const A::BlockInfo& block, const std::vector<A::DecodedRecord>& rows) {
            if (decoded || block.ordinal != 1 || block.receiveQpc || rows.size() != 1) return false;
            const auto& row = rows.front(); // 原Stored及其位置。
            const auto* raw = std::get_if<A::RawRecordV1>(&row.body);
            if (!raw || row.flags || row.recordSequence != ordinal) return false;
            const auto metadata = Evidence::ParseJson(raw->metadataJson); // 拒损坏或重复键。
            std::uint64_t count = 0; // 正文事实数量。
            bool available = false; // 缺省头不重建为零头。
            if (!metadata.ok() || !Fields(metadata.value, {"kind", "descriptionHash", "count", "headerAvailable", "context"}) ||
                !IsString(metadata.value, "kind", "kswordark-object-handle-observation-v1") ||
                !IsString(metadata.value, "descriptionHash", description) ||
                !GetNumber(metadata.value, "count", count) || count > KSWORD_ARK_OBJECT_HANDLE_MAX_RECORDS ||
                !metadata.value.find("headerAvailable")->tryGetBool(available)) return false;
            draft.context = *metadata.value.find("context");
            if (!ValidKernelObjectContext(draft.context) ||
                IsString(draft.context, "phase", "terminal") == available ||
                (!available && count) || raw->inlineRawData.size() !=
                    (available ? sizeof(KSWORD_ARK_OBJECT_HANDLE_HEADER) : 0) + count * sizeof(KSWORD_ARK_OBJECT_HANDLE_FACT)) return false;
            if (available)
            {
                draft.header.emplace();
                std::memcpy(&*draft.header, raw->inlineRawData.data(), sizeof(*draft.header));
                draft.facts.resize(static_cast<std::size_t>(count));
                if (count) std::memcpy(draft.facts.data(), raw->inlineRawData.data() + sizeof(*draft.header),
                    draft.facts.size() * sizeof(KSWORD_ARK_OBJECT_HANDLE_FACT));
                if (!ksword::ark::object_handle::ValidBatch(*draft.header, draft.facts)) return false;
            }
            draft.recordOffset = row.recordOffset;
            draft.blockOrdinal = block.ordinal;
            draft.evidence.rawSequence = row.recordSequence;
            draft.evidence.inlineOffset = row.recordOffset + A::kRecordHeaderBytes + raw->inlineRawOffsetInPayload;
            decoded = true;
            return true;
        }, std::nullopt, ProjectEvidenceLane::CallbackObjectHandle};
    if (const auto status = project.ReadRawEvidenceSegment(request, scan, &draft.evidence.sha256); !status) return status;
    if (!decoded || !scan.checked || scan.segment.framing.status != A::SegmentScanStatus::FramingComplete ||
        !scan.segment.framing.fileSizeKnown || scan.checked->byteOffset != scan.segment.framing.fileBytes ||
        !scan.VerifiedBoundary(*scan.checked) || scan.checked->lastSequence != ordinal || !IsHash(draft.evidence.sha256))
        return Failure(ProjectError::Corrupt, "objectHandleStrictSegment");
    draft.endOffset = scan.checked->byteOffset;
    out = std::move(draft);
    return {};
}
}

// 请求窗口及派生状态的唯一元数据形状；loss与pending均允许未知。
bool ValidKernelObjectContext(const Evidence::JsonValue& c)
{
    if (!Fields(c, {"phase", "reason", "durationMs", "cursor", "events", "loss", "sourcePending",
        "error", "detail", "win32Error", "migrationEvidence"})) return false;
    std::string phase, reason, error, detail; // 元数据原文本。
    std::uint64_t duration = 0, cursor = 0, events = 0, native = 0; // 原请求及计数。
    bool value = false; // 类型校验临时值，不代替原三值。
    return GetString(c, "phase", phase) && (phase == "baseline" || phase == "batch" || phase == "terminal") &&
        GetString(c, "reason", reason) && !reason.empty() && GetString(c, "error", error) &&
        GetString(c, "detail", detail) && GetNumber(c, "durationMs", duration) && duration && duration <= MAXDWORD &&
        GetNumber(c, "cursor", cursor) && GetNumber(c, "events", events) && GetNumber(c, "win32Error", native) && native <= MAXDWORD &&
        (c.find("loss")->isNull() || c.find("loss")->tryGetBool(value)) &&
        (c.find("sourcePending")->isNull() || c.find("sourcePending")->tryGetBool(value)) &&
        c.find("migrationEvidence")->tryGetBool(value) && !value;
}

// 在原raw writer保存原头和全部返回事实；写入失败保留坏尾，不覆盖或重试旧序号。
ProjectResult WriteKernelObjectObservation(ProjectDocument& project, std::string_view sample,
    std::uint64_t ordinal, const std::optional<KSWORD_ARK_OBJECT_HANDLE_HEADER>& header,
    std::span<const KSWORD_ARK_OBJECT_HANDLE_FACT> facts, const Evidence::JsonValue& context,
    KernelObjectArchiveRef& out)
{
    out = {};
    const auto* info = project.Info(); // 独占原项目写租约。
    if (!info || info->access != ProjectAccess::ReadWrite || !ordinal || !ValidKernelObjectContext(context) ||
        IsString(context, "phase", "terminal") == header.has_value() || (!header && !facts.empty()) ||
        (header && !ksword::ark::object_handle::ValidBatch(*header, facts)))
        return Failure(ProjectError::InvalidArgument, "objectHandleArchiveInput");
    SampleRecord description; // 绑定真实已存在sample。
    if (const auto status = project.ReadSample(sample, description); !status) return status;
    std::string wire; // 终态没有伪造的原生响应。
    if (header)
    {
        wire.resize(sizeof(*header) + facts.size_bytes());
        std::memcpy(wire.data(), &*header, sizeof(*header));
        if (!facts.empty()) std::memcpy(wire.data() + sizeof(*header), facts.data(), facts.size_bytes());
    }
    const auto metadata = Evidence::WriteJson(Object({{"kind", Text("kswordark-object-handle-observation-v1")},
        {"descriptionHash", Text(description.info.descriptionHash)}, {"count", Number(facts.size())},
        {"headerAvailable", V::makeBool(header.has_value())}, {"context", context}}));
    const A::RawEvidenceInput input{metadata, wire}; // 同步Append借用的正文。
    const ProjectRawEvidenceWrite request{info->projectId, sample, ordinal, ordinal - 1,
        [&](A::RawEvidenceArchive& writer) {
            const auto appended = writer.Append(std::span(&input, 1)); // 原lane唯一Stored。
            return appended.result.status == A::SegmentWriteStatus::Ok ? ProjectResult{} :
                Failure(ProjectError::IoError, "objectHandleAppend", appended.result.error.win32Error);
        }, ProjectEvidenceLane::CallbackObjectHandle};
    A::RawEvidenceReceipt written; // CREATE_NEW、目录租约及真实flush。
    if (const auto status = project.WriteRawEvidenceSegment(request, written); !status) return status;
    if (written.result.status != A::SegmentWriteStatus::Ok || !written.flushed)
        return Failure(ProjectError::IoError, "objectHandleFlush", written.result.error.win32Error);
    KernelObjectObservationBatch checked; // 独立打开原段并严格读取。
    if (const auto status = ReadSegment(project, sample, ordinal, description.info.descriptionHash, checked); !status) return status;
    if (Evidence::WriteJson(checked.context) != Evidence::WriteJson(context) || checked.header.has_value() != header.has_value() ||
        (header && std::memcmp(&*checked.header, &*header, sizeof(*header))) || checked.facts.size() != facts.size() ||
        (!facts.empty() && std::memcmp(checked.facts.data(), facts.data(), facts.size_bytes())))
        return Failure(ProjectError::Corrupt, "objectHandleByteReadback");
    out = std::move(checked.evidence);
    return {};
}

// 按完整原链重算游标、事件数、缺口和请求身份；不能信任context自行宣称成功。
ProjectResult ReadKernelObjectObservation(ProjectDocument& project, std::string_view sample,
    std::uint64_t ordinal, std::string_view sha256, KernelObjectObservationBatch& out, std::uint64_t selected)
{
    out = {};
    if (!project.Info() || !ordinal || selected > ordinal || !IsHash(sha256))
        return Failure(ProjectError::InvalidArgument, "objectHandleReadInput");
    SampleRecord description; // 本次固定的sample描述。
    if (const auto status = project.ReadSample(sample, description); !status) return status;
    std::optional<KSWORD_ARK_OBJECT_HANDLE_HEADER> baseline; // 原probe，不补当前设备状态。
    std::optional<bool> loss, pending; // 按源响应重算的三值。
    std::uint64_t cursor = 0, events = 0, duration = 0; // 同一请求的游标、计数、时长。
    bool terminal = false; // 不接纳终态后的续段。
    KernelObjectObservationBatch selection; // 仅保留一个指定投影。
    for (std::uint64_t segment = 1; ; ++segment)
    {
        KernelObjectObservationBatch batch; // 本段完整成功才用于链状态。
        if (const auto status = ReadSegment(project, sample, segment, description.info.descriptionHash, batch); !status) return status;
        std::uint64_t storedDuration = 0, storedCursor = 0, storedEvents = 0; // 原元数据派生值。
        GetNumber(batch.context, "durationMs", storedDuration);
        if (terminal || (segment != 1 && duration != storedDuration)) return Failure(ProjectError::Corrupt, "objectHandleRequestChain");
        duration = storedDuration;
        terminal = IsString(batch.context, "phase", "terminal");
        if (IsString(batch.context, "phase", "baseline"))
        {
            if (segment != 1 || !batch.header || !ksword::ark::object_handle::EmptyEpoch(batch.header->requestedEpoch))
                return Failure(ProjectError::Corrupt, "objectHandleBaseline");
            baseline = batch.header;
            cursor = baseline->latestSequence;
            if (baseline->state == KSWORD_ARK_OBJECT_HANDLE_READY) { loss = false; pending = false; }
        }
        else if (!terminal)
        {
            if (!baseline || baseline->state != KSWORD_ARK_OBJECT_HANDLE_READY || !batch.header ||
                batch.header->requestedAfter != cursor || std::memcmp(batch.header->requestedEpoch, baseline->captureEpoch, 16))
                return Failure(ProjectError::Corrupt, "objectHandleCursorBinding");
            const auto& h = *batch.header; // 全部来源状态先保存，再按原字段推导。
            pending = h.state == KSWORD_ARK_OBJECT_HANDLE_READY ? std::optional<bool>(h.nextSequence < h.latestSequence) : std::nullopt;
            if (h.state != KSWORD_ARK_OBJECT_HANDLE_READY || h.droppedCount != baseline->droppedCount ||
                h.categoryRevision != baseline->categoryRevision || std::memcmp(h.captureEpoch, baseline->captureEpoch, 16) ||
                h.lostBeforeFirst || (h.responseFlags & (KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW |
                    KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE))) loss = true;
            cursor = h.nextSequence;
            events += batch.facts.size();
        }
        if (terminal && !IsString(batch.context, "error", "ok") && !loss.value_or(false)) loss.reset();
        bool stored = false; // 元数据中的三值只允许与原响应重算结果一致。
        if (!GetNumber(batch.context, "cursor", storedCursor) || storedCursor != cursor ||
            !GetNumber(batch.context, "events", storedEvents) || storedEvents != events ||
            (loss ? (!batch.context.find("loss")->tryGetBool(stored) || stored != *loss) : !batch.context.find("loss")->isNull()) ||
            (pending ? (!batch.context.find("sourcePending")->tryGetBool(stored) || stored != *pending) : !batch.context.find("sourcePending")->isNull()))
            return Failure(ProjectError::Corrupt, "objectHandleDerivedState");
        if (segment == ordinal && batch.evidence.sha256 != sha256) return Failure(ProjectError::Corrupt, "objectHandleShaMismatch");
        if (segment == selected) selection = std::move(batch);
        if (segment == ordinal)
        {
            out = selected ? std::move(selection) : std::move(batch);
            return {};
        }
    }
}
} // namespace Ksword::BehaviorAnalysis
