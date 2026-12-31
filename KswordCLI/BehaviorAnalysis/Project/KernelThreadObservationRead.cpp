#include "KernelThreadObservation.h"
#include "ProjectStorage.h"

#include <algorithm>
#include <cstring>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace A = ks::cli::behavior_analysis::archive;
using namespace ProjectStorage;
using V = Evidence::JsonValue;

// 输入原代次字节，输出无损十六进制；不创建替代epoch。
std::string Epoch(const unsigned char* bytes)
{
    constexpr char digits[] = "0123456789abcdef"; // 原字节显示表。
    std::string text; // 固定16字节的显示结果。
    for (std::size_t index = 0; index < 16; ++index)
    {
        text.push_back(digits[bytes[index] >> 4]);
        text.push_back(digits[bytes[index] & 15]);
    }
    return text;
}

// 输入身份与实际取得状态，输出全部原字段；弱身份零值不补齐。
V Fact(const KSWORD_ARK_THREAD_NOTIFY_FACT& f)
{
    return Object({
        {"sequence", Number(f.sequence)}, {"timeUtc100ns", Text(std::to_string(f.timeUtc100ns))},
        {"receiveQpc", Text(std::to_string(f.receiveQpc))}, {"qpcFrequency", Text(std::to_string(f.qpcFrequency))},
        {"sourcePid", V::makeUInt(f.sourcePid)}, {"sourceTid", V::makeUInt(f.sourceTid)},
        {"targetPid", V::makeUInt(f.targetPid)}, {"targetTid", V::makeUInt(f.targetTid)},
        {"sourceProcessCreation", Number(f.sourceProcessCreation)}, {"sourceThreadCreation", Number(f.sourceThreadCreation)},
        {"targetProcessCreation", Number(f.targetProcessCreation)}, {"targetThreadCreation", Number(f.targetThreadCreation)},
        {"operation", V::makeUInt(f.operation)}, {"flags", V::makeUInt(f.flags)},
        {"sourceStatus", V::makeInt(f.sourceStatus)}, {"targetStatus", V::makeInt(f.targetStatus)}});
}

// 输入完整原头，输出全部v3字段；size仍是原固定wire大小，不改成归档正文长度。
V Header(const KSWORD_ARK_THREAD_NOTIFY_HEADER& h)
{
    return Object({
        {"version", V::makeUInt(h.version)}, {"size", V::makeUInt(h.size)},
        {"state", V::makeUInt(h.state)}, {"returnedCount", V::makeUInt(h.returnedCount)},
        {"categoryMask", V::makeUInt(h.categoryMask)}, {"registeredMask", V::makeUInt(h.registeredMask)},
        {"responseFlags", V::makeUInt(h.responseFlags)}, {"reserved0", V::makeUInt(h.reserved0)},
        {"requestedAfter", Number(h.requestedAfter)}, {"firstAvailableSequence", Number(h.firstAvailableSequence)},
        {"latestSequence", Number(h.latestSequence)}, {"nextSequence", Number(h.nextSequence)},
        {"droppedCount", Number(h.droppedCount)}, {"lostBeforeFirst", Number(h.lostBeforeFirst)},
        {"categoryRevision", Number(h.categoryRevision)}, {"captureEpoch", Text(Epoch(h.captureEpoch))},
        {"requestedEpoch", Text(Epoch(h.requestedEpoch))}});
}
}

// 公开纯wire校验；输入完整批次或旧子集，输出是否满足实际协议及双侧身份一致性。
bool ValidKernelThreadObservation(const KSWORD_ARK_THREAD_NOTIFY_HEADER& h,
    std::span<const KSWORD_ARK_THREAD_NOTIFY_FACT> facts, bool complete) noexcept
{
    constexpr unsigned char empty[16]{}; // 首次probe请求的零代次。
    constexpr auto flags = KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW |
        KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_MORE_AVAILABLE | KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE;
    if (h.version != KSWORD_ARK_THREAD_NOTIFY_VERSION || h.size != sizeof(KSWORD_ARK_THREAD_NOTIFY_RESPONSE) ||
        h.state > KSWORD_ARK_THREAD_NOTIFY_EPOCH_CHANGED || h.reserved0 || (h.responseFlags & ~flags) ||
        h.returnedCount > KSWORD_ARK_THREAD_NOTIFY_MAX_RECORDS || facts.size() > h.returnedCount ||
        (complete && facts.size() != h.returnedCount)) return false;
    const bool probe = std::memcmp(h.requestedEpoch, empty, 16) == 0; // 真实probe，不由序号猜测。
    if (probe && (h.requestedAfter || h.returnedCount)) return false;
    if (h.state == KSWORD_ARK_THREAD_NOTIFY_READY)
    {
        if (std::memcmp(h.captureEpoch, empty, 16) == 0 ||
            !(h.categoryMask & KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD) ||
            !(h.registeredMask & KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD) ||
            (!probe && std::memcmp(h.requestedEpoch, h.captureEpoch, 16))) return false;
        // 原共享环包含其它类别，序号间隔不能按线程事实数解释为丢失。
        if (!probe && !(h.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE))
        {
            const auto first = !h.latestSequence ? 0 : h.latestSequence >= KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY
                ? h.latestSequence - KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY + 1 : 1;
            const auto lost = first && h.requestedAfter < first - 1 ? first - 1 - h.requestedAfter : 0;
            if (h.requestedAfter > h.latestSequence || h.firstAvailableSequence != first || h.lostBeforeFirst != lost ||
                h.nextSequence < h.requestedAfter + lost || h.nextSequence > h.latestSequence ||
                h.nextSequence - (h.requestedAfter + lost) > KSWORD_ARK_THREAD_NOTIFY_MAX_RECORDS ||
                h.returnedCount > h.nextSequence - (h.requestedAfter + lost) ||
                (!!lost != !!(h.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW)) ||
                ((h.nextSequence < h.latestSequence) != !!(h.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_MORE_AVAILABLE))) return false;
        }
    }
    else if (h.returnedCount || h.nextSequence != h.requestedAfter) return false;
    auto sequence = h.requestedAfter; // 本批原序列，不补数组下标。
    for (const auto& f : facts)
    {
        if (f.sequence <= sequence || f.sequence > h.nextSequence || f.timeUtc100ns <= 0 ||
            f.receiveQpc <= 0 || f.qpcFrequency <= 0 || !f.sourcePid || !f.sourceTid || !f.targetPid || !f.targetTid ||
            (f.operation != KSWORD_ARK_THREAD_NOTIFY_CREATE && f.operation != KSWORD_ARK_THREAD_NOTIFY_EXIT) ||
            (f.flags & ~(KSWORD_ARK_THREAD_NOTIFY_SOURCE_STRONG | KSWORD_ARK_THREAD_NOTIFY_TARGET_STRONG))) return false;
        const bool source = (f.flags & KSWORD_ARK_THREAD_NOTIFY_SOURCE_STRONG) != 0; // 实际取得位。
        const bool target = (f.flags & KSWORD_ARK_THREAD_NOTIFY_TARGET_STRONG) != 0; // 实际取得位。
        if ((source && (f.sourceStatus || !f.sourceProcessCreation || !f.sourceThreadCreation)) ||
            (target && (f.targetStatus || !f.targetProcessCreation || !f.targetThreadCreation))) return false;
        if (source && target && ((f.sourcePid == f.targetPid && f.sourceProcessCreation != f.targetProcessCreation) ||
            (f.sourceTid == f.targetTid && (f.sourcePid != f.targetPid || f.sourceThreadCreation != f.targetThreadCreation)))) return false;
        sequence = f.sequence;
    }
    return true;
}

// 严格匹配新观察context；64位文本通过共享无损读取器核验，loss保留null/false/true。
bool ValidKernelThreadObservationContext(const Evidence::JsonValue& context)
{
    if (!Fields(context, {"phase", "reason", "durationMs", "untilPid", "untilCreation", "cursor", "loss", "sourcePending",
        "error", "detail", "win32Error", "terminal", "events", "preExecutionBarrier"})) return false;
    std::string phase, reason, error, detail; // 原状态文本，不推导源身份。
    std::uint64_t duration = 0, pid = 0, creation = 0, cursor = 0, events = 0, win32 = 0; // 请求与计数。
    bool terminal = false, barrier = true, loss = false; // 原三值/只观察声明。
    const auto* lossValue = context.find("loss");
    const auto* pendingValue = context.find("sourcePending"); // 原响应待读槽状态，不与loss合并。
    const auto* terminalValue = context.find("terminal");
    const auto* barrierValue = context.find("preExecutionBarrier");
    return GetString(context, "phase", phase) && (phase == "baseline" || phase == "batch" || phase == "terminal") &&
        GetString(context, "reason", reason) && !reason.empty() && GetString(context, "error", error) &&
        GetString(context, "detail", detail) && context.find("durationMs")->type() == Evidence::JsonType::UInt &&
        context.find("durationMs")->tryGetU64(duration) && duration && duration <= MAXDWORD &&
        context.find("untilPid")->type() == Evidence::JsonType::UInt && context.find("untilPid")->tryGetU64(pid) &&
        pid <= MAXDWORD && GetNumber(context, "untilCreation", creation) &&
        (!!pid == !!creation) && GetNumber(context, "cursor", cursor) && GetNumber(context, "events", events) &&
        context.find("win32Error")->type() == Evidence::JsonType::UInt && context.find("win32Error")->tryGetU64(win32) &&
        win32 <= MAXDWORD && lossValue &&
        (lossValue->isNull() || lossValue->tryGetBool(loss)) && pendingValue &&
        (pendingValue->isNull() || pendingValue->tryGetBool(loss)) && terminalValue && terminalValue->tryGetBool(terminal) &&
        terminal == (phase == "terminal") && barrierValue && barrierValue->tryGetBool(barrier) && !barrier;
}

// 独立reader按正式原链逐段核验；不借writer内存、不打开设备、失败不泄漏半份结果。
ProjectResult ReadKernelThreadObservation(ProjectDocument& project, std::string_view sample,
    std::uint64_t ordinal, std::string_view expectedSha, KernelThreadObservationBatch& out,
    std::uint64_t selectedOrdinal)
{
    out = {};
    const auto* info = project.Info(); // 原项目已固定身份。
    if (!info || !ordinal || selectedOrdinal > ordinal || (!expectedSha.empty() && !IsHash(expectedSha)))
        return Failure(ProjectError::InvalidArgument, "threadNotifyReadInput");
    SampleRecord description; // metadata绑定sample的原description hash。
    if (const auto result = project.ReadSample(sample, description); !result) return result;
    std::optional<KSWORD_ARK_THREAD_NOTIFY_HEADER> baseline; // 原流baseline，不用当前主机填充。
    std::optional<bool> loss; // 逐段源响应重算的三值loss。
    std::optional<bool> pending; // 最后实际有效响应是否仍有未检查槽。
    std::uint64_t cursor = 0, events = 0; // 原环和实际保存事实数。
    std::optional<bool> legacy; // 不允许把旧发现子集与新全批观察混为一流。
    bool terminalSeen = false; // 终态后不接受继续写入的伪续段。
    std::string requestIdentity; // 本次窗口/退出条件不能在段间换身份。
    KernelThreadObservationBatch selected; // 只保留请求选段，不把全部历史复制为另一份归档。
    for (std::uint64_t segment = 1; ; ++segment)
    {
        KernelThreadObservationBatch draft; // 仅本段完整成功后发布。
        draft.evidence.segmentOrdinal = segment;
        bool decoded = false; // 每段只容许一条原Stored。
        A::RawEvidenceScanResult scan; // 原strict framing/CRC/序号/身份。
        const ProjectRawEvidenceRead request{info->projectId, sample, segment, std::nullopt, segment - 1,
            [&](const A::SegmentIdentity&, const A::BlockInfo& block, const std::vector<A::DecodedRecord>& rows) {
                if (decoded || block.ordinal != 1 || block.receiveQpc || rows.size() != 1) return false;
                const auto& row = rows.front(); // 实际原坐标。
                const auto* raw = std::get_if<A::RawRecordV1>(&row.body);
                if (!raw || row.flags || row.recordSequence != segment) return false;
                const auto parsed = Evidence::ParseJson(raw->metadataJson); // 拒重复键/损坏JSON。
                std::uint64_t count = 0; // 元数据声明的正文事实数。
                if (!parsed.ok() || !IsString(parsed.value, "kind", "kswordark-thread-notify-source-v1") ||
                    !IsString(parsed.value, "descriptionHash", description.info.descriptionHash) ||
                    !GetNumber(parsed.value, "selectedCount", count) || count > KSWORD_ARK_THREAD_NOTIFY_MAX_RECORDS) return false;
                draft.legacySubset = IsString(parsed.value, "semantics", "post-notify-discovery-only");
                if (!draft.legacySubset && !IsString(parsed.value, "semantics", "thread-notify-observation-only")) return false;
                if (draft.legacySubset ? !Fields(parsed.value, {"kind", "descriptionHash", "selectedCount", "semantics", "context"}) :
                    !Fields(parsed.value, {"kind", "descriptionHash", "selectedCount", "semantics", "headerAvailable", "context"})) return false;
                const auto* context = parsed.value.find("context"); // 原保存的状态，不从读档主机补采时间。
                if (!context || !context->asObject()) return false;
                draft.context = *context;
                bool available = true; // 旧档总有原header；新失败检查点可明确无header。
                if (!draft.legacySubset)
                {
                    const auto* value = parsed.value.find("headerAvailable");
                    if (!value || !value->tryGetBool(available)) return false;
                }
                if (raw->inlineRawData.size() != (available ? sizeof(KSWORD_ARK_THREAD_NOTIFY_HEADER) : 0) +
                    count * sizeof(KSWORD_ARK_THREAD_NOTIFY_FACT) || (!available && count)) return false;
                if (available)
                {
                    draft.header.emplace();
                    std::memcpy(&*draft.header, raw->inlineRawData.data(), sizeof(*draft.header));
                    draft.facts.resize(static_cast<std::size_t>(count));
                    if (count) std::memcpy(draft.facts.data(), raw->inlineRawData.data() + sizeof(*draft.header),
                        draft.facts.size() * sizeof(KSWORD_ARK_THREAD_NOTIFY_FACT));
                    if (!ValidKernelThreadObservation(*draft.header, draft.facts, !draft.legacySubset)) return false;
                }
                draft.evidence.rawSequence = row.recordSequence;
                draft.recordOffset = row.recordOffset;
                draft.blockOrdinal = block.ordinal;
                draft.evidence.inlineOffset = row.recordOffset + A::kRecordHeaderBytes + raw->inlineRawOffsetInPayload;
                decoded = true;
                return true;
            }, std::nullopt, ProjectEvidenceLane::CallbackThreadNotify};
        if (const auto result = project.ReadRawEvidenceSegment(request, scan, &draft.evidence.prefixSha256); !result) return result;
        if (!decoded || !scan.checked || scan.segment.framing.status != A::SegmentScanStatus::FramingComplete ||
            !scan.segment.framing.fileSizeKnown || scan.checked->byteOffset != scan.segment.framing.fileBytes ||
            !scan.VerifiedBoundary(*scan.checked) || scan.checked->lastSequence != segment || !IsHash(draft.evidence.prefixSha256))
            return Failure(ProjectError::Corrupt, "threadNotifyStrictRead");
        draft.endOffset = scan.checked->byteOffset;
        if ((legacy && *legacy != draft.legacySubset) || terminalSeen)
            return Failure(ProjectError::Corrupt, "threadNotifyStreamSemantics");
        legacy = draft.legacySubset;
        if (!draft.legacySubset)
        {
            if (!ValidKernelThreadObservationContext(draft.context))
                return Failure(ProjectError::Corrupt, "threadNotifyContext");
            // 请求身份取原context三个字段的规范JSON；只作同流一致性，不造目标权限。
            const auto identity = Evidence::WriteJson(Object({{"durationMs", *draft.context.find("durationMs")},
                {"untilPid", *draft.context.find("untilPid")}, {"untilCreation", *draft.context.find("untilCreation")}}));
            if (segment == 1) requestIdentity = identity;
            else if (identity != requestIdentity) return Failure(ProjectError::Corrupt, "threadNotifyRequestChanged");
            terminalSeen = IsString(draft.context, "phase", "terminal");
            if (terminalSeen == draft.header.has_value())
                return Failure(ProjectError::Corrupt, "threadNotifyCheckpointHeader");
            if (IsString(draft.context, "phase", "baseline"))
            {
                constexpr unsigned char empty[16]{}; // probe必须是实际零代次请求。
                if (segment != 1 || !draft.header || std::memcmp(draft.header->requestedEpoch, empty, 16))
                    return Failure(ProjectError::Corrupt, "threadNotifyBaseline");
                baseline = draft.header;
                cursor = baseline->latestSequence;
                if (baseline->state == KSWORD_ARK_THREAD_NOTIFY_READY)
                {
                    loss = false;
                    pending = false;
                }
            }
            else if (IsString(draft.context, "phase", "batch"))
            {
                if (!baseline || baseline->state != KSWORD_ARK_THREAD_NOTIFY_READY || !draft.header ||
                    draft.header->requestedAfter != cursor || std::memcmp(draft.header->requestedEpoch, baseline->captureEpoch, 16))
                    return Failure(ProjectError::Corrupt, "threadNotifyCursorBinding");
                const auto& h = *draft.header; // 全部来源状态用于重算loss，不信context布尔断言。
                pending = h.state == KSWORD_ARK_THREAD_NOTIFY_READY ?
                    std::optional<bool>(h.nextSequence < h.latestSequence) : std::nullopt;
                if (h.state != KSWORD_ARK_THREAD_NOTIFY_READY || h.droppedCount != baseline->droppedCount ||
                    h.categoryRevision != baseline->categoryRevision || std::memcmp(h.captureEpoch, baseline->captureEpoch, 16) ||
                    h.lostBeforeFirst || (h.responseFlags & (KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW |
                        KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE))) loss = true;
                cursor = h.nextSequence;
                events += draft.facts.size();
            }
            else if (segment != 1 && !baseline)
                return Failure(ProjectError::Corrupt, "threadNotifyMissingBaseline");
            // 无有效响应的失败尾无法认证最后一段连续性；已证true不被未知覆盖。
            if (terminalSeen && !IsString(draft.context, "error", "ok") && !loss.value_or(false)) loss.reset();
            std::uint64_t storedCursor = 0, storedEvents = 0; // 不借元数据重写原环游标。
            bool storedLoss = false;
            const auto* lossValue = draft.context.find("loss");
            const auto* pendingValue = draft.context.find("sourcePending"); // 不信任元数据对原backlog的断言。
            bool storedPending = false;
            if (!GetNumber(draft.context, "cursor", storedCursor) || storedCursor != cursor ||
                !GetNumber(draft.context, "events", storedEvents) || storedEvents != events ||
                (loss ? (!lossValue->tryGetBool(storedLoss) || storedLoss != *loss) : !lossValue->isNull()) ||
                (pending ? (!pendingValue->tryGetBool(storedPending) || storedPending != *pending) : !pendingValue->isNull()))
                return Failure(ProjectError::Corrupt, "threadNotifyDerivedState");
        }
        if (segment == ordinal && !expectedSha.empty() && expectedSha != draft.evidence.prefixSha256)
            return Failure(ProjectError::Corrupt, "threadNotifyShaMismatch");
        if (segment == selectedOrdinal) selected = std::move(draft);
        if (segment == ordinal)
        {
            out = selectedOrdinal ? std::move(selected) : std::move(draft);
            return {};
        }
    }
}

// 纯展示已strict的原正文与位置，所有64位值使用十进制文本避免JSON浮点损失。
Evidence::JsonValue KernelThreadObservationDocument(const KernelThreadObservationBatch& batch)
{
    Evidence::JsonArray facts; // 完整本段事实，无显示条数截断。
    for (const auto& fact : batch.facts) facts.push_back(Fact(fact));
    return Object({{"schema", Text("ksword-thread-notify-read-v1")},
        {"stream", Text("raw-thread-notify")}, {"segmentVerified", V::makeBool(true)},
        {"legacySubset", V::makeBool(batch.legacySubset)}, {"destinationExecutionQualified", V::makeBool(false)},
        {"segmentOrdinal", Number(batch.evidence.segmentOrdinal)}, {"rawSequence", Number(batch.evidence.rawSequence)},
        {"inlineOffset", Number(batch.evidence.inlineOffset)}, {"recordOffset", Number(batch.recordOffset)},
        {"blockOrdinal", Number(batch.blockOrdinal)}, {"endOffset", Number(batch.endOffset)},
        {"sha256", Text(batch.evidence.prefixSha256)}, {"context", batch.context},
        {"header", batch.header ? Header(*batch.header) : V{}}, {"facts", V::makeArray(std::move(facts))}});
}
} // namespace Ksword::BehaviorAnalysis
