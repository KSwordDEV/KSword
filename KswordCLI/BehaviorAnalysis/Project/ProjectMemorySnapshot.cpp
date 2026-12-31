#include "ProjectMemorySnapshot.h"

#include "ProjectStorage.h"
#include "MemorySnapshotReader.h"
#include "../Control/ProcessGroupMemorySnapshot.h"

#include "MemorySnapshotDigest.h"

#include <algorithm>
#include <array>
#include <limits>
#include <chrono>
#include <charconv>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace memory = ks::cli::behavior_analysis::memory;
namespace archive = ks::cli::behavior_analysis::archive;
using namespace ProjectStorage;
using V = Evidence::JsonValue;
using SteadyClock = std::chrono::steady_clock;
std::uint64_t ElapsedUs(SteadyClock::time_point start) {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(SteadyClock::now() - start).count());
}

// 所有地址、长度和 QPC 均以十进制字符串编码，不经 JSON 浮点数舍入。
V RangeJson(const memory::Range& range)
{
    return Object({{"base", Number(range.base)}, {"bytes", Number(range.length)}});
}

V MappingJson(const std::optional<memory::Mapping>& mapping)
{
    if (!mapping) return V::makeNull();
    return Object({{"region", RangeJson(mapping->region)}, {"allocationBase", Number(mapping->allocationBase)},
        {"state", V::makeUInt(mapping->state)}, {"type", V::makeUInt(mapping->type)},
        {"protection", V::makeUInt(mapping->protection)}, {"allocationProtection", V::makeUInt(mapping->allocationProtection)}});
}

V IssueJson(const memory::Issue& issue)
{
    // 原生错误和枚举阶段都留存；没有错误与未实际读取由页状态另外区分。
    return Object({{"stage", V::makeUInt(static_cast<std::uint32_t>(issue.stage))},
        {"win32Error", V::makeUInt(issue.win32Error)},
        {"ntStatus", issue.ntStatus ? V::makeInt(*issue.ntStatus) : V::makeNull()}});
}

const char* PageState(memory::PageStatus status)
{
    using enum memory::PageStatus;
    switch (status) {
    case NotCommitted: return "not-committed";
    case Guarded: return "guarded";
    case UnsafeReadAttributes: return "unsafe-read-attributes";
    case NotReadable: return "not-readable";
    case QueryFailed: return "query-failed";
    case ReadFailed: return "read-failed";
    case MappingUnstable: return "mapping-unstable";
    case HashFailed: return "hash-failed";
    case Sampled: return "sampled";
    }
    return "unknown";
}

void AppendDigest(std::string& text, const memory::Sha256& hash)
{
    constexpr char digits[] = "0123456789abcdef"; // 采样器计算的原字节摘要，保持原始算法与字节序。
    for (const auto byte : hash) {
        text.push_back(digits[byte >> 4]);
        text.push_back(digits[byte & 15]);
    }
}

std::string Digest(const memory::Sha256& hash)
{
    std::string text;
    text.reserve(hash.size() * 2);
    AppendDigest(text, hash);
    return text;
}

V PageJson(const memory::PageObservation& page)
{
    return Object({{"kind", Text("selected-memory-page-v1")}, {"pageBase", Number(page.pageBase)},
        {"range", RangeJson(page.sampledRange)}, {"state", Text(PageState(page.status))},
        {"mappingBefore", MappingJson(page.before)}, {"mappingAfter", MappingJson(page.after)},
        {"issue", IssueJson(page.issue)}, {"additionalIssue", page.additionalIssue ? IssueJson(*page.additionalIssue) : V::makeNull()},
        {"readBeginQpc", page.readQpc ? Number(page.readQpc->begin) : V::makeNull()},
        {"readEndQpc", page.readQpc ? Number(page.readQpc->end) : V::makeNull()},
        {"returnedBytes", page.returnedBytes ? Number(*page.returnedBytes) : V::makeNull()},
        {"sha256", page.content ? Text(Digest(page.content->sha256)) : V::makeNull()}});
}

// Common successful pages have only fixed literals, unsigned decimal fields
// and a hex digest. Emit the same JSON as PageJson without intermediate trees.
// EncodeRawRecordV1 and the strict reader still parse every serialized object.
std::string PageMetadata(const memory::PageObservation& page)
{
    if (page.status != memory::PageStatus::Sampled || !page.content || !page.before || page.before != page.after ||
        !page.readQpc || !page.returnedBytes || page.additionalIssue || page.issue.ntStatus)
        return Evidence::WriteJson(PageJson(page));

    std::string text;
    text.reserve(896);
    const auto decimal = [&](std::uint64_t number) {
        char digits[24];
        const auto result = std::to_chars(digits, digits + sizeof(digits), number);
        text.append(digits, result.ptr);
    };
    const auto range = [&](const memory::Range& span) {
        text += R"({"base":")"; decimal(span.base);
        text += R"(","bytes":")"; decimal(span.length);
        text += R"("})";
    };
    text += R"({"kind":"selected-memory-page-v1","pageBase":")"; decimal(page.pageBase);
    text += R"(","range":)"; range(page.sampledRange);
    text += R"(,"state":"sampled","mappingBefore":)";
    const auto begin = text.size();
    const auto& mapping = *page.before;
    text += R"({"region":)"; range(mapping.region);
    text += R"(,"allocationBase":")"; decimal(mapping.allocationBase);
    text += R"(","state":)"; decimal(mapping.state);
    text += R"(,"type":)"; decimal(mapping.type);
    text += R"(,"protection":)"; decimal(mapping.protection);
    text += R"(,"allocationProtection":)"; decimal(mapping.allocationProtection);
    text += '}';
    const auto size = text.size() - begin;
    text += R"(,"mappingAfter":)";
    text.append(text, begin, size);
    text += R"(,"issue":{"stage":)"; decimal(static_cast<std::uint32_t>(page.issue.stage));
    text += R"(,"win32Error":)"; decimal(page.issue.win32Error);
    text += R"(,"ntStatus":null},"additionalIssue":null,"readBeginQpc":")"; decimal(page.readQpc->begin);
    text += R"(","readEndQpc":")"; decimal(page.readQpc->end);
    text += R"(","returnedBytes":")"; decimal(*page.returnedBytes);
    text += R"(","sha256":")"; AppendDigest(text, page.content->sha256);
    text += R"("})";
    return text;
}

struct Row {
    std::string metadata; // 整段同步写入及回读期间保持稳定的元数据原文。
    std::string_view bytes; // 借用已冻结的快照字节，缺口记录为空。
};

ProjectResult PrepareRows(const ProjectDocument& project, const memory::SelectedMemorySnapshot& snapshot,
    std::vector<Row>& rows, ProjectMemorySnapshotReceipt& receipt, const V* readContext)
{
    const auto& plan = snapshot.plan; // 保存请求时身份，不能用写入时的当前选区替换。
    // 准入拒绝或读前取消没有页观察，不能刷成“已核验”的空内存段。
    // 实际访问但全部失败的页仍可归档诊断，不要求 captured 非空。
    if (!snapshot.round || snapshot.round->pages.empty()) {
        return Failure(ProjectError::InvalidArgument, "memorySnapshotNotObserved");
    }
    // 写入端与共享历史读取器使用相同后端词汇，避免发布自身无法重开的新计划。
    if (snapshot.readBackend != "r3" && snapshot.readBackend != "r0-verified")
    {
        return Failure(ProjectError::InvalidArgument, "memorySnapshotReadBackend");
    }
    if (!plan.range.base || !plan.range.length || !plan.target.pid || !plan.target.creationFileTime100ns ||
        plan.range.length > (std::numeric_limits<std::uint64_t>::max)() - plan.range.base) {
        return Failure(ProjectError::InvalidArgument, "memorySnapshotRange");
    }
    const auto identity = Object({{"machineId", Text(plan.target.machineId)}, {"bootId", Text(plan.target.bootId)},
        {"processInstanceId", Text(plan.target.processInstanceId)}, {"pid", V::makeUInt(plan.target.pid)},
        {"creationFileTime", Number(plan.target.creationFileTime100ns)}});
    Evidence::JsonObject fields{{"kind", Text("selected-memory-plan-v1")}, {"projectId", Text(project.Info()->projectId)},
        {"sampleId", Text(plan.sampleId)}, {"trackingEpoch", Text(plan.trackingEpoch)}, {"target", identity},
        {"range", RangeJson(plan.range)}, {"source", Text("read-only-memory-sample")},
        {"readBackend", Text(snapshot.readBackend)},
        {"atomicProcessSnapshot", V::makeBool(false)}, {"allocationGenerationVerified", V::makeBool(false)},
        {"qpcFrequency", Number(snapshot.status.qpcFrequency)}};
    if (readContext) fields.emplace_back("readContext", *readContext);
    if (!snapshot.readObservations.empty())
        fields.emplace_back("readObservationFormat", Text("separate-unqualified-prefix-v1"));
    rows.reserve(snapshot.round->pages.size() + snapshot.readObservations.size() + 2);
    rows.push_back({Evidence::WriteJson(Object(std::move(fields))), {}});

    std::size_t capturedIndex = 0; // 原字节只与对应成功页配对，不能按列表首行推断后续页。
    std::size_t observedIndex = 0;
    std::uint64_t nextAddress = plan.range.base; // 严格要求已访问页是所选范围的连续前缀。
    const PageDigestVerifier digest; // 每个捕获页重算摘要，拒绝字节与采样声明不一致的快照。
    if (snapshot.round) {
        if (snapshot.round->effectivePlan.target != plan.target || snapshot.round->effectivePlan.sampleId != plan.sampleId ||
            snapshot.round->effectivePlan.trackingEpoch != plan.trackingEpoch || snapshot.round->effectivePlan.range != plan.range) {
            return Failure(ProjectError::InvalidArgument, "memorySnapshotIdentity");
        }
        for (const auto& page : snapshot.round->pages) {
            const auto& range = page.sampledRange;
            if (range.base != nextAddress || !range.length || range.length > plan.range.base + plan.range.length - nextAddress) {
                return Failure(ProjectError::InvalidArgument, "memorySnapshotPageOrder");
            }
            nextAddress += range.length;
            std::string_view bytes; // 不成功的页只保留错误及区域元数据，无伪造的补齐字节。
            if (page.status == memory::PageStatus::Sampled && page.content) {
                if (capturedIndex == snapshot.captured.size()) return Failure(ProjectError::InvalidArgument, "memorySnapshotMissingBytes");
                const auto& captured = snapshot.captured[capturedIndex++];
                const std::string_view candidate{reinterpret_cast<const char*>(captured.bytes.data()),
                    captured.bytes.size()};
                if (captured.observation.sampledRange != range || !captured.observation.content ||
                    captured.observation.content->sha256 != page.content->sha256 ||
                    captured.bytes.size() != range.length || !digest.Matches(candidate, page.content->sha256)) {
                    return Failure(ProjectError::InvalidArgument, "memorySnapshotBytesMismatch");
                }
                bytes = candidate;
                receipt.capturedBytes += bytes.size();
            } else {
                ++receipt.unavailablePages;
            }
            rows.push_back({PageMetadata(page), bytes});
            if (observedIndex < snapshot.readObservations.size() &&
                snapshot.readObservations[observedIndex].observation.sampledRange == range) {
                const auto& observed = snapshot.readObservations[observedIndex++];
                const std::string_view prefix{reinterpret_cast<const char*>(observed.bytes.data()), observed.bytes.size()};
                memory::Sha256 observedHash{};
                const bool attemptedRead = page.status == memory::PageStatus::ReadFailed ||
                    page.status == memory::PageStatus::MappingUnstable || page.status == memory::PageStatus::HashFailed;
                if (!attemptedRead || page.content || !page.returnedBytes ||
                    prefix.empty() || prefix.size() != *page.returnedBytes || prefix.size() > range.length ||
                    Evidence::WriteJson(PageJson(observed.observation)) != Evidence::WriteJson(PageJson(page)))
                    return Failure(ProjectError::InvalidArgument, "memorySnapshotReadObservation");
                if (!digest.Calculate(prefix, observedHash))
                    return Failure(ProjectError::IoError, "memorySnapshotReadObservationHash");
                rows.push_back({Evidence::WriteJson(Object({{"kind", Text("selected-memory-read-observation-v1")},
                    {"qualification", Text("unqualified-read-prefix")}, {"page", PageJson(page)},
                    {"sha256", Text(Digest(observedHash))}})), prefix});
                receipt.observedReadBytes += prefix.size();
            }
        }
    }
    if (capturedIndex != snapshot.captured.size()) return Failure(ProjectError::InvalidArgument, "memorySnapshotExtraBytes");
    if (observedIndex != snapshot.readObservations.size())
        return Failure(ProjectError::InvalidArgument, "memorySnapshotExtraReadObservations");
    const bool complete = snapshot.round && snapshot.round->allPagesVisited && snapshot.round->endQpc &&
        nextAddress == plan.range.base + plan.range.length && receipt.unavailablePages == 0 &&
        receipt.capturedBytes == plan.range.length && snapshot.status.state == memory::State::Stopped;
    if (complete != snapshot.completeRange) return Failure(ProjectError::InvalidArgument, "memorySnapshotCompleteness");
    receipt.completeRange = complete;
    Evidence::JsonObject endFields{{"kind", Text("selected-memory-end-v1")}, {"completeRange", V::makeBool(complete)},
        {"capturedBytes", Number(receipt.capturedBytes)}, {"unavailablePages", Number(receipt.unavailablePages)},
        {"visitedPages", Number(snapshot.round ? snapshot.round->pages.size() : 0)},
        {"allPagesVisited", V::makeBool(snapshot.round && snapshot.round->allPagesVisited)},
        {"state", V::makeUInt(static_cast<std::uint32_t>(snapshot.status.state))}, {"issue", IssueJson(snapshot.status.issue)},
        {"beginQpc", snapshot.round ? Number(snapshot.round->beginQpc) : V::makeNull()},
        {"endQpc", snapshot.round && snapshot.round->endQpc ? Number(*snapshot.round->endQpc) : V::makeNull()}};
    if (!snapshot.readObservations.empty())
        endFields.emplace_back("observedReadBytes", Number(receipt.observedReadBytes));
    rows.push_back({Evidence::WriteJson(Object(std::move(endFields))), {}});
    return {};
}
} // namespace

static ProjectResult WriteSnapshot(ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence,
    const memory::SelectedMemorySnapshot& snapshot, ProjectMemorySnapshotReceipt& out, const V* readContext,
    ArchivedMemorySnapshot* decoded = nullptr, const std::atomic_bool* cancel = nullptr,
    const ProjectRawContinuation* previousVerified = nullptr, ProjectRawContinuation* continuation = nullptr,
    bool parallelPageVerification = false, PageVerificationStats* stats = nullptr, bool compressMemoryBlocks = false)
{
    if (stats) *stats = {};
    out = {};
    out.ordinal = ordinal;
    if (decoded) *decoded = {};
    // Input/output may be the same cursor field. Retain the immutable previous
    // state privately before clearing the output, including on early failure.
    const auto previousPin = previousVerified ? *previousVerified : ProjectRawContinuation{};
    if (continuation) continuation->reset();
    const auto canceled = [&] { return cancel && cancel->load(); };
    const auto cancellation = [] { return Failure(ProjectError::IoError, "memorySnapshotWriteCancelled", ERROR_CANCELLED); };
    if (canceled()) return cancellation();
    const auto* info = project.Info(); // 写入的项目和采样来自已打开的真实目录。
    if (!info) return Failure(ProjectError::NotOpen, "project");
    if (sampleId != snapshot.plan.sampleId) return Failure(ProjectError::InvalidArgument, "memorySnapshotSample");
    std::vector<Row> rows; // 保存本次实际访问的全部页记录及首尾，字节仍借用本次显式快照。
    const auto prepareBegin = SteadyClock::now();
    const auto prepared = PrepareRows(project, snapshot, rows, out, readContext);
    out.timings.prepareUs = ElapsedUs(prepareBegin); out.timings.prepareCalls = 1;
    if (!prepared) return prepared;
    if (canceled()) return cancellation();
    const auto append = [&](archive::RawEvidenceArchive& writer) -> ProjectResult {
        // One record per page, but amortize block headers and synchronous I/O.
        // The views borrow rows until Append returns. The raw writer also splits
        // at the decoded block limit and assigns each record its own sequence.
        std::array<archive::RawEvidenceInput, 64> batch;
        for (std::size_t first = 0; first < rows.size();) {
            const auto used = (std::min)(batch.size(), rows.size() - first);
            for (std::size_t i = 0; i < used; ++i) {
                const auto& row = rows[first + i];
                batch[i] = {row.metadata, row.bytes};
            }
            const auto receipt = writer.Append(std::span(batch.data(), used));
            // Finish propagates the original I/O failure, including CREATE_NEW
            // collisions. Input and capacity errors are local to this Append.
            using Status = archive::SegmentWriteStatus;
            if (receipt.result.status == Status::IoError) return {};
            if (receipt.result.status == Status::SegmentFull)
                return Failure(ProjectError::LimitExceeded, "memorySnapshotSegmentFull");
            if (receipt.result.status != Status::Ok)
                return Failure(ProjectError::InvalidArgument, "memorySnapshotAppend");
            first += used;
        }
        return {};
    };
    const ProjectRawEvidenceWrite write{info->projectId, sampleId, ordinal, previousSequence, append,
        ProjectEvidenceLane::MemorySnapshots, previousVerified ? &previousPin : nullptr, &out.predecessorChecks,
        compressMemoryBlocks};
    const auto writeBegin = SteadyClock::now();
    const auto written = project.WriteRawEvidenceSegment(write, out.raw);
    out.timings.writeFlushUs = ElapsedUs(writeBegin); out.timings.writeFlushCalls = 1;
    if (!written) return written;
    if (!out.raw.flushed) return Failure(ProjectError::IoError, "memorySnapshotFlush");
    if (canceled()) return cancellation();

    if (decoded) {
        std::vector<MemorySnapshotExpectedRecord> expected;
        expected.reserve(rows.size());
        for (const auto& row : rows) expected.push_back({row.metadata, row.bytes});
        ArchivedMemorySnapshot checked;
        ProjectRawContinuation checkedPin;
        PageVerificationStats measured;
        const auto readBegin = SteadyClock::now();
        const auto readback = ReadMemorySnapshotMatchingRecords(project, sampleId, ordinal, previousSequence,
            expected, *out.raw.flushed, checked, cancel, continuation ? &checkedPin : nullptr,
            parallelPageVerification, stats ? &measured : nullptr);
        out.timings.readbackUs = ElapsedUs(readBegin); out.timings.readbackCalls = 1;
        if (!readback) return readback;
        if (canceled()) return cancellation();
        // Both products originate in the same successful strict/matching read.
        out.sha256 = checked.sha256;
        *decoded = std::move(checked);
        if (continuation) *continuation = std::move(checkedPin);
        out.verified = true;
        if (stats) *stats = measured;
        return {};
    }

    std::size_t checkedRows = 0; // 同一读句柄回读原元数据与全部原字节，避免只检查文件存在。
    bool matches = true;
    const auto visitor = [&](const auto&, const auto&, const std::vector<archive::DecodedRecord>& records) {
        for (const auto& record : records) {
            const auto* body = std::get_if<archive::RawRecordV1>(&record.body);
            if (!body || checkedRows == rows.size() || body->metadataJson != rows[checkedRows].metadata ||
                body->inlineRawData != rows[checkedRows].bytes) {
                matches = false;
                return false;
            }
            ++checkedRows;
        }
        return true;
    };
    const ProjectRawEvidenceRead read{info->projectId, sampleId, ordinal, std::nullopt, previousSequence,
        visitor, std::nullopt, ProjectEvidenceLane::MemorySnapshots};
    archive::RawEvidenceScanResult checked;
    const auto readBegin = SteadyClock::now();
    const auto readback = project.ReadRawEvidenceSegment(read, checked, &out.sha256);
    out.timings.readbackUs = ElapsedUs(readBegin); out.timings.readbackCalls = 1;
    if (!readback) return readback;
    if (!matches || checkedRows != rows.size() || !checked.VerifiedBoundary(*out.raw.flushed) || !IsHash(out.sha256)) {
        return Failure(ProjectError::Corrupt, "memorySnapshotReadback");
    }
    out.verified = true;
    return {};
}

ProjectResult WriteSelectedMemorySnapshot(ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence,
    const memory::SelectedMemorySnapshot& snapshot, ProjectMemorySnapshotReceipt& out)
{
    return WriteSnapshot(project, sampleId, ordinal, previousSequence, snapshot, out, nullptr);
}

ProjectResult WriteSelectedMemorySnapshot(ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence,
    const memory::SelectedMemorySnapshot& snapshot, ProjectMemorySnapshotReceipt& out,
    ArchivedMemorySnapshot& decoded, const std::atomic_bool* cancel,
    const ProjectRawContinuation* previousVerified, ProjectRawContinuation* continuation,
    bool parallelPageVerification, PageVerificationStats* stats, bool compressMemoryBlocks)
{
    return WriteSnapshot(project, sampleId, ordinal, previousSequence, snapshot, out, nullptr, &decoded, cancel,
        previousVerified, continuation, parallelPageVerification, stats, compressMemoryBlocks);
}

ProjectResult WriteProcessGroupMemorySnapshot(ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence,
    const ks::cli::behavior_analysis::control::ProcessMemorySnapshotResult& capture,
    ProjectMemorySnapshotReceipt& out)
{
    namespace native = ks::cli::behavior_analysis::control;
    out = {};
    out.ordinal = ordinal;
    const auto& plan = capture.request.plan;
    if (!capture.snapshot || plan.sampleId != sampleId || capture.snapshot->plan.sampleId != plan.sampleId ||
        capture.snapshot->plan.trackingEpoch != plan.trackingEpoch || capture.snapshot->plan.target != plan.target ||
        capture.snapshot->plan.range != plan.range || !capture.stage || !*capture.stage || !IsText(capture.stage, 256))
        return Failure(ProjectError::InvalidArgument, "memorySnapshotReadContext");
    const auto stopJson = [](const std::optional<native::ProcessGroupStop>& stop) -> V {
        if (!stop) return V::makeNull();
        return Object({{"pid", V::makeUInt(stop->target.pid)}, {"creationFileTime", Number(stop->target.creationFileTime)},
            {"groupId", Text(stop->groupId)}, {"stopId", Text(stop->stopId)},
            {"backendInstanceId", Text(stop->event.backendInstanceId)}, {"eventSerial", Number(stop->event.serial)},
            {"stateRevision", Number(stop->stateRevision)}});
    };
    const bool held = capture.request.source == native::ProcessMemorySource::HeldEvent;
    if (held) {
        const auto& before = capture.before;
        if (!capture.request.stop || !before || *before != *capture.request.stop ||
            !IsUuid(before->groupId) || !IsUuid(before->stopId) || !IsUuid(before->event.backendInstanceId) ||
            !before->event.serial || !before->stateRevision ||
            before->target.pid != plan.target.pid || before->target.creationFileTime != plan.target.creationFileTime100ns ||
            (capture.after && (capture.after->target != before->target || !IsUuid(capture.after->groupId) ||
                !IsUuid(capture.after->stopId) || !IsUuid(capture.after->event.backendInstanceId) ||
                !capture.after->event.serial || !capture.after->stateRevision)) ||
            (capture.heldAtBothChecks && (!capture.after || *capture.after != *before)))
            return Failure(ProjectError::InvalidArgument, "memorySnapshotHeldContext");
    } else if (capture.request.source != native::ProcessMemorySource::LiveRead || capture.request.stop ||
        capture.before || capture.after || capture.heldAtBothChecks) {
        return Failure(ProjectError::InvalidArgument, "memorySnapshotLiveContext");
    }
    const auto context = Object({{"source", Text(held ? "held-event" : "live-read")}, {"stage", Text(capture.stage)},
        {"win32Error", V::makeUInt(capture.win32Error)}, {"before", stopJson(capture.before)},
        {"after", stopJson(capture.after)}, {"heldAtBothChecks", V::makeBool(capture.heldAtBothChecks)}});
    return WriteSnapshot(project, sampleId, ordinal, previousSequence, *capture.snapshot, out, &context);
}

} // namespace Ksword::BehaviorAnalysis
