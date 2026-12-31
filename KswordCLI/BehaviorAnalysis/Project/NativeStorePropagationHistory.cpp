#include "NativeStorePropagationHistory.h"
#include "../Control/NativeImageStoreEvidence.h"
#include "../Control/NativeStackInstructionEffects.h"
#include "ProjectStorage.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"
#include "../../../shared/evidence/NativeStackInstructionReplay.h"

#include <algorithm>
#include <map>
#include <new>
#include <stdexcept>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace n = ks::cli::behavior_analysis::control;
namespace d = Detection;
using V = Evidence::JsonValue;

// 比较原typed投影与对应归档body，不凭hash判定内容来源。
bool Same(const V& a, const V& b)
{
    return Evidence::WriteJson(a) == Evidence::WriteJson(b);
}
// 从原文读取固定字段，不对缺值设置默认身份。
bool Text(const V& value, std::string_view key, std::string_view expected)
{
    std::string text;
    const auto* field = value.find(key);
    return field && field->tryGetString(text) && text == expected;
}
// 精确核对无损数字字段，用于原writer回执绑定。
bool Number(const V& value, std::string_view key, std::uint64_t expected)
{
    std::uint64_t number = 0;
    const auto* field = value.find(key);
    return field && field->tryGetU64(number) && number == expected;
}
// 仅检查独立可信调用方scope是否可用，不从sample/epoch补机器身份。
bool ScopeKnown(const d::SampleScope& scope)
{
    return !scope.machineId.empty() && !scope.bootId.empty() && scope.bootId != "live";
}
// 原typed写回执的最小就绪条件；不作为离线历史必须保存的sidecar。
bool ReceiptReady(const ProjectInfo& project, const SampleRecord& sample,
    const ProjectNativeExecutionReceipt& receipt, const n::OwnerIdentity& owner)
{
    return !project.projectId.empty() && !sample.info.sampleId.empty() && !sample.info.descriptionHash.empty() &&
        sample.info.sampleId == owner.sampleId && !owner.sessionId.empty() && !owner.epoch.empty() &&
        !owner.backendInstanceId.empty() && receipt.verified && receipt.ordinal && receipt.sha256.size() == 64 &&
        receipt.raw.flushed && receipt.raw.flushed->byteOffset && receipt.raw.flushed->blockOrdinal &&
        receipt.raw.flushed->lastSequence;
}
// 规范缺证名称供三端共享文档与复制导出使用。
const char* GapName(NativeStoreHistoryGap gap)
{
    switch (gap) {
    case NativeStoreHistoryGap::OriginalSourceReceiptMissing: return "original-source-receipt-missing";
    case NativeStoreHistoryGap::SourceReceiptMismatch: return "original-source-receipt-mismatch";
    case NativeStoreHistoryGap::SourceReceiptConflict: return "original-source-receipt-conflict";
    case NativeStoreHistoryGap::MachineBootNotCollected: return "machine-boot-not-collected";
    case NativeStoreHistoryGap::CaptureUnavailable: return "operand-capture-unavailable";
    case NativeStoreHistoryGap::CaptureInvalid: return "operand-capture-invalid";
    case NativeStoreHistoryGap::CaptureClockMismatch: return "operand-capture-clock-mismatch";
    case NativeStoreHistoryGap::CaptureEventMismatch: return "operand-capture-event-mismatch";
    case NativeStoreHistoryGap::CaptureWindowUnordered: return "operand-capture-window-unordered";
    case NativeStoreHistoryGap::VectorUnsupported: return "vector-propagation-unsupported";
    case NativeStoreHistoryGap::UnsupportedRecord: return "non-store-interval-boundary";
    case NativeStoreHistoryGap::ControlledFactsUnavailable: return "archived-controlled-facts-unavailable";
    case NativeStoreHistoryGap::CompletionUnproven: return "archived-completion-unproven";
    case NativeStoreHistoryGap::ScalarInstructionUnsupported: return "scalar-propagation-instruction-unsupported";
    }
    return "unknown";
}
// 原传播器缺证保持原语义，只统一文档名称。
const char* GapName(d::NativeStoreGap gap)
{
    switch (gap) {
    case d::NativeStoreGap::SourceUnverified: return "source-unverified";
    case d::NativeStoreGap::CoordinateIncomplete: return "coordinate-incomplete";
    case d::NativeStoreGap::IdentityMismatch: return "identity-mismatch";
    case d::NativeStoreGap::UnsupportedDocument: return "unsupported-document";
    case d::NativeStoreGap::LegacySemantics: return "legacy-semantics";
    case d::NativeStoreGap::CompletionUnproven: return "completion-unproven";
    case d::NativeStoreGap::UnsupportedInstruction: return "unsupported-instruction";
    case d::NativeStoreGap::IntervalBroken: return "interval-broken";
    case d::NativeStoreGap::ReplayOrReordered: return "replay-or-reordered";
    case d::NativeStoreGap::SourceReadUnproven: return "source-read-unproven";
    case d::NativeStoreGap::MappingVersionUnknown: return "mapping-version-unknown";
    case d::NativeStoreGap::TimeUnknown: return "capture-time-unknown";
    case d::NativeStoreGap::TimeUnordered: return "capture-time-unordered";
    case d::NativeStoreGap::MixedRegisterOrigins: return "mixed-register-origins";
    case d::NativeStoreGap::ValueMismatch: return "value-mismatch";
    case d::NativeStoreGap::ConflictingSource: return "conflicting-source";
    case d::NativeStoreGap::ExplicitBoundary: return "explicit-boundary";
    case d::NativeStoreGap::ExecutionUnproven: return "execution-unproven";
    case d::NativeStoreGap::ExecutionVersionUnknown: return "execution-version-unknown";
    case d::NativeStoreGap::ContentVersionUnknown: return "content-version-unknown";
    }
    return "unknown";
}
// 全字节输出；不以diff或固定预览长度代替完整operand。
V Bytes(const std::vector<std::uint8_t>& bytes)
{
    Evidence::JsonArray values;
    for (const auto byte : bytes) values.push_back(V::makeUInt(byte));
    return V::makeArray(std::move(values));
}
// 64位时钟、地址与物理坐标统一无损序列化。
V U64(std::uint64_t value)
{
    return V::makeU64Text(value, Evidence::U64Format::Decimal);
}
// 真实RPM包络独立于事件观察时刻；缺证保持null。
V Time(const std::optional<d::FactTime>& time)
{
    return time ? V::makeObject({{"clockDomain", V::makeString(time->clockDomain)},
        {"earliest", U64(time->earliest)}, {"latest", U64(time->latest)}}) : V::makeNull();
}

// 复用生产完成验证器及effect计划，不复制decoder/EA/值计算或有状态帧算法。
NativeStoreLocalCompletion Local(const n::NativeStackFactResult& facts)
{
    return d::AnalyzeNativeStoreInstructionEffects(facts); // 本地效果与传播认证资格分别处理。
}

// 原strict已校验整条映像文档及controlled完成条件；这里只恢复原字节给既有纯值分析器。
bool ReadNumber(const V& document, std::string_view key, std::uint64_t& value)
{
    const auto* field = document.find(key);
    return field && field->tryGetU64(value);
}

// 恢复完整operand字节，不重造变化字节、不按同值推断store。
bool ReadBytes(const V* document, std::vector<std::uint8_t>& bytes)
{
    const auto* array = document ? document->asArray() : nullptr;
    if (!array)
        return false;
    bytes.reserve(array->size());
    for (const auto& item : *array) {
        std::uint64_t byte = 0; // 单个原字节的无损解析中间值。
        if (!item.tryGetU64(byte) || byte > UINT8_MAX)
            return false;
        bytes.push_back(static_cast<std::uint8_t>(byte));
    }
    return true;
}

// 映像本地完成复用AnalyzeNativeImageStoreValues，布局/权限继续由原storeAnalysis描述。
NativeStoreLocalCompletion ImageLocal(const V& document)
{
    NativeStoreLocalCompletion result;
    const auto* write = document.find("imageWrite"); // 同一strict记录已绑定的原写观察。
    if (!write)
        return result;
    n::NativeImageWriteObservation original; // 只恢复完成分析所需原值，不补造布局/时钟。
    std::uint64_t tid = 0, decodeError = 0; // DWORD字段解析后再检查窄化范围。
    const auto* supported = write->find("advanceSupported");
    const auto* completed = write->find("completed");
    if (!ReadNumber(*write, "sequence", original.sequence) ||
        !ReadNumber(*write, "instructionAddress", original.instructionAddress) ||
        !ReadNumber(*write, "faultAddress", original.faultAddress) ||
        !ReadNumber(*write, "tid", tid) || tid > UINT32_MAX ||
        !ReadNumber(*write, "threadCreationFileTime", original.threadCreation) ||
        !ReadNumber(*write, "decodeError", decodeError) || decodeError > UINT32_MAX ||
        !supported || !supported->tryGetBool(original.advanceSupported) ||
        !completed || !completed->tryGetBool(original.completed) || !original.advanceSupported ||
        !ReadNumber(*write, "writeAddress", original.writeAddress) ||
        !ReadBytes(write->find("before"), original.before) ||
        (original.completed && !ReadBytes(write->find("after"), original.after)))
        return result;
    original.tid = static_cast<std::uint32_t>(tid);
    original.decodeError = static_cast<std::uint32_t>(decodeError);
    const auto analysis = n::AnalyzeNativeImageStoreValues(original); // 原完成/full-width判定。
    if (std::find(analysis.gaps.begin(), analysis.gaps.end(), n::NativeImageStoreGap::ResourceFailure) != analysis.gaps.end())
        throw std::bad_alloc();
    if (analysis.completedStoreObserved) {
        result.completed = true;
        result.instructionAddress = original.instructionAddress;
        result.destinationAddress = analysis.range.base;
        result.operandBytes = static_cast<unsigned>(analysis.range.bytes);
        result.before = analysis.before;
        result.after = analysis.after;
    }
    return result;
}

// 当前记录转换为原传播器输入；原序及不支持/生命周期边界不能过滤。
d::NativeStoreInput StoreInput(const ArchivedNativeExecution& read, std::uint64_t ordinal,
    const d::SampleScope& scope, const NativeStorePropagationHistoryRecord& view)
{
    d::NativeStoreInput input; // 唯一完整正文副本由成功analysis.inputs持有。
    input.document = read.document;
    input.segmentSha256 = read.sha256;
    input.archive = {read.recordOffset, read.blockOrdinal, read.end.byteOffset, read.end.blockOrdinal, read.end.lastSequence};
    auto& header = input.source;
    header.evidence.projectId = scope.projectId;
    header.evidence.sampleId = scope.sampleId;
    header.evidence.raw = d::RawLocator{ordinal, read.end.lastSequence};
    header.phase = d::Phase::Complete;
    header.trust = d::InputTrust::RawOnly; // 内部MOV值传播可重算，但strict/owned窗口不认证外部producer。
    if (const auto* kind = read.document.find("kind"))
        kind->tryGetString(header.operation);
    if (const auto* epoch = read.document.find("epoch"))
        epoch->tryGetString(header.evidence.sourceEpoch);
    if (const auto* event = read.document.find("event")) {
        if (const auto* backend = event->find("backendInstanceId"))
            backend->tryGetString(header.evidence.sourceId);
    }
    header.evidence.sourceGroup = header.evidence.sourceId;
    input.intervalBoundary = header.operation != "native-stack-instruction-record-v2" &&
        header.operation != "native-image-write-v1";
    input.before = view.capture.prepare;
    input.after = view.capture.post;
    return input;
}
} // namespace

NativeStoreCaptureTimes NativeStoreOperandCaptureTimes(const n::NativeStackInstructionEvidence& evidence)
{
    NativeStoreCaptureTimes result; // 三个原采集阶段及共同QPF/domain。
    if (evidence.vectorEffects) {
        result.gaps.push_back(NativeStoreHistoryGap::VectorUnsupported);
        return result;
    }
    bool invalid = false; // 任一原读取不合法时不发布可比较包络。
    const auto phase = [&](const std::optional<n::NativeStackOperandReadPhase>& source,
        const n::NativeEventKey& event) -> std::optional<d::FactTime> {
        if (!source || !source->count) {
            result.gaps.push_back(NativeStoreHistoryGap::CaptureUnavailable);
            return {};
        }
        if (source->event != event || source->count > source->reads.size()) {
            invalid = true;
            result.gaps.push_back(NativeStoreHistoryGap::CaptureEventMismatch);
            return {};
        }
        if (source->clockDomain.empty() || source->clockDomain != event.backendInstanceId) {
            invalid = true;
            result.gaps.push_back(NativeStoreHistoryGap::CaptureClockMismatch);
            return {};
        }
        d::FactTime time; // 当前phase全部实际RPM调用的首begin到末end。
        for (std::size_t i = 0; i < source->count; ++i) {
            const auto& read = source->reads[i];
            if (!read.attempted || !read.succeeded || read.nativeError || !read.memory.complete ||
                read.memory.event != event || !read.memory.count || read.memory.count > read.memory.bytes.size() ||
                read.transferredBytes != read.memory.count || read.clockState != n::NativeStackReadClockState::Observed ||
                !read.qpcFrequency || !*read.qpcFrequency || !read.beginQpc || !*read.beginQpc || !read.endQpc ||
                *read.beginQpc > *read.endQpc || (i && time.latest > *read.beginQpc)) {
                invalid = true;
                result.gaps.push_back(NativeStoreHistoryGap::CaptureInvalid);
                return {};
            }
            if ((result.frequency && result.frequency != read.qpcFrequency) ||
                (!result.originalDomain.empty() && result.originalDomain != source->clockDomain)) {
                invalid = true;
                result.gaps.push_back(NativeStoreHistoryGap::CaptureClockMismatch);
                return {};
            }
            result.frequency = read.qpcFrequency;
            result.originalDomain = source->clockDomain;
            if (!i)
                time.earliest = *read.beginQpc;
            time.latest = *read.endQpc;
        }
        // 保留原QPC ticks，QPF也进入比较身份；不跨owner/machine/boot桥接时钟。
        time.clockDomain = "native-operand-qpc/" + result.originalDomain + "/" + std::to_string(*result.frequency);
        return time;
    };
    result.prepare = phase(evidence.pre.operandPrepare, evidence.pre.frozen.event);
    if (evidence.pre.operandDispatch)
        result.dispatch = phase(evidence.pre.operandDispatch, evidence.pre.frozen.event);
    result.post = phase(evidence.post.operandRead, evidence.post.frozen.event);
    if ((result.prepare && result.dispatch && result.prepare->latest >= result.dispatch->earliest) ||
        (result.prepare && result.post && result.prepare->latest >= result.post->earliest) ||
        (result.dispatch && result.post && result.dispatch->latest >= result.post->earliest)) {
        invalid = true;
        result.gaps.push_back(NativeStoreHistoryGap::CaptureWindowUnordered);
    }
    if (invalid) {
        result.prepare.reset();
        result.dispatch.reset();
        result.post.reset();
    }
    return result;
}

struct NativeStoreHistoryReceiptAccess {
    // 记录原writer的typed关联，仅用于可选内存诊断，不替代持久strict事实。
    static void Initialize(NativeStoreHistorySourceReceipt& out, const ProjectInfo& project,
        const SampleRecord& sample, const ProjectNativeExecutionReceipt& written, const n::OwnerIdentity& owner,
        const d::SampleScope* scope)
    {
        out.project_ = project.projectId;
        out.sample_ = sample.info.sampleId;
        out.descriptionHash_ = sample.info.descriptionHash;
        out.written_ = written;
        out.owner_ = owner;
        if (scope && ScopeKnown(*scope) && scope->projectId == out.project_ && scope->sampleId == out.sample_)
            out.scope_ = *scope; // 可选原可信scope；正式历史不从此内存对象恢复认证。
    }
    // 核对同一原记录的完整body及真实刷盘坐标，不读取文件。
    static bool Matches(const NativeStoreHistorySourceReceipt& source, const SampleRecord& sample,
        const ArchivedNativeExecution& read, std::uint64_t ordinal)
    {
        const auto& doc = read.document;
        const auto* event = doc.find("event");
        const auto* target = doc.find("target");
        const auto* thread = doc.find("thread");
        const auto* body = doc.find(source.kind_ == "native-image-write-v1" ? "imageWrite" : "facts");
        const auto& flushed = *source.written_.raw.flushed;
        return source.sample_ == sample.info.sampleId && source.descriptionHash_ == sample.info.descriptionHash &&
            source.written_.ordinal == ordinal && source.written_.sha256 == read.sha256 &&
            flushed.byteOffset == read.end.byteOffset && flushed.blockOrdinal == read.end.blockOrdinal &&
            flushed.lastSequence == read.end.lastSequence && read.recordOffset && read.recordOffset < read.end.byteOffset &&
            read.blockOrdinal && read.blockOrdinal <= read.end.blockOrdinal &&
            Text(doc, "projectId", source.project_) && Text(doc, "sampleId", source.sample_) &&
            Text(doc, "sessionId", source.owner_.sessionId) && Text(doc, "epoch", source.owner_.epoch) &&
            Text(doc, "kind", source.kind_) && Text(doc, "source", "native-debug-owner") &&
            event && Text(*event, "backendInstanceId", source.event_.backendInstanceId) && Number(*event, "serial", source.event_.serial) &&
            target && Number(*target, "pid", source.pid_) && Number(*target, "creationFileTime", source.processCreation_) &&
            Text(*target, "processInstanceId", source.thread_.processInstanceId) && thread &&
            Text(*thread, "processInstanceId", source.thread_.processInstanceId) && Text(*thread, "threadId", source.thread_.threadId) &&
            Number(*thread, "tid", source.tid_) && Number(*thread, "creationFileTime", source.threadCreation_) &&
            body && Same(*body, source.originalBody_) && (source.kind_ == "native-image-write-v1" ||
                (Number(doc, "recordSequence", source.recordSequence_) && Text(doc, "requestId", source.request_)));
    }
    // 返回原receipt真实段号，用于单次索引，不扫描来源集合。
    static std::uint64_t Ordinal(const NativeStoreHistorySourceReceipt& receipt)
    {
        return receipt.written_.ordinal;
    }
};

std::optional<NativeStoreHistorySourceReceipt> NativeStoreHistorySourceReceipt::FromOwnedInstruction(
    const ProjectInfo& project, const SampleRecord& sample, const ProjectNativeExecutionReceipt& written,
    const n::NativeStackInstructionRecord& original, const d::SampleScope* scope)
{
    if (!ReceiptReady(project, sample, written, original.owner) || !original.facts ||
        original.key.event.backendInstanceId != original.owner.backendInstanceId || !original.key.event.serial)
        return {};
    if (original.facts->evidence) {
        const auto& evidence = *original.facts->evidence;
        const auto bound = [&](const n::NativeStackFrozenFacts& frozen) {
            return frozen.owner == original.owner && frozen.thread == original.thread && frozen.pid == original.pid &&
                frozen.tid == original.tid && frozen.processCreationTime == original.processCreationTime &&
                frozen.threadCreationTime == original.threadCreationTime;
        };
        if (!bound(evidence.pre.frozen) || !bound(evidence.post.frozen) || evidence.post.frozen.event != original.key.event ||
            evidence.pre.request.release.owner != original.owner || evidence.pre.request.release.requestId != original.key.requestId)
            return {};
    }
    NativeStoreHistorySourceReceipt out;
    NativeStoreHistoryReceiptAccess::Initialize(out, project, sample, written, original.owner, scope);
    out.kind_ = original.facts->semanticVersion == 2 ? "native-stack-instruction-record-v2" : "native-stack-instruction-record-v1";
    out.event_ = original.key.event;
    out.recordSequence_ = original.key.sequence;
    out.request_ = original.key.requestId;
    out.thread_ = original.thread;
    out.pid_ = original.pid;
    out.tid_ = original.tid;
    out.processCreation_ = original.processCreationTime;
    out.threadCreation_ = original.threadCreationTime;
    out.originalBody_ = Evidence::NativeStackInstructionDocument(*original.facts);
    out.local_ = Local(*original.facts);
    return out;
}

std::optional<NativeStoreHistorySourceReceipt> NativeStoreHistorySourceReceipt::FromOwnedImageWrite(
    const ProjectInfo& project, const SampleRecord& sample, const ProjectNativeExecutionReceipt& written,
    const n::OwnerIdentity& owner, const n::NativeControlResult& original, const d::SampleScope* scope)
{
    if (!ReceiptReady(project, sample, written, owner) || !original.group || original.group->sampleId != owner.sampleId ||
        original.group->sessionId != owner.sessionId || original.group->epoch != owner.epoch)
        return {};
    const auto write = n::NativeImageWriteFromOwnedStop(original);
    if (!write || write->event.backendInstanceId != owner.backendInstanceId)
        return {};
    NativeStoreHistorySourceReceipt out;
    NativeStoreHistoryReceiptAccess::Initialize(out, project, sample, written, owner, scope);
    out.kind_ = "native-image-write-v1";
    out.event_ = write->event;
    out.thread_ = write->thread.identity;
    out.pid_ = write->pid;
    out.tid_ = write->thread.tid;
    out.processCreation_ = write->processCreationFileTime;
    out.threadCreation_ = write->thread.creationTime;
    out.originalBody_ = NativeImageWriteObservationDocument(write->binding.imageWrite);
    // 原纯值分析器负责完成和全宽语义；不重写指令完成算法。
    const auto local = n::AnalyzeNativeImageStoreValues(write->write);
    out.local_.completed = local.completedStoreObserved;
    if (local.completedStoreObserved) {
        out.local_.instructionAddress = write->write.instructionAddress;
        out.local_.destinationAddress = local.range.base;
        out.local_.before = local.before;
        out.local_.after = local.after;
    }
    return out;
}

NativeStorePropagationHistory ReadNativeStorePropagationHistory(const ProjectDocument& project,
    std::string_view sampleId, std::span<const NativeStoreHistorySourceReceipt> receipts,
    const std::function<bool()>& canceled)
{
    NativeStorePropagationHistory result;
    const auto* info = project.Info();
    if (!info) {
        result.state = Evidence::NativeHistoryState::Failed;
        result.problem = {ProjectError::NotOpen, 0, "nativeStoreHistoryProject"};
        return result;
    }
    SampleRecord sample;
    result.problem = project.ReadSample(sampleId, sample);
    if (!result.problem) {
        result.state = Evidence::NativeHistoryState::Failed;
        return result;
    }
    // 原Visit的唯一strict循环已经拥有Builder；此入口只复用其成功快照，不再双重消费。
    const auto history = Evidence::VisitNativeExecutionHistory(project, sampleId, {}, canceled);
    result.state = history.state;
    result.problem = history.problem;
    result.failedOrdinal = history.failedOrdinal;
    result.verifiedRecords = history.verifiedRecords;
    result.totalRecords = history.totalRecords;
    result.hasMore = history.hasMore;
    result.descriptionHash = sample.info.descriptionHash;
    const auto committed = history.storePropagationHistory;
    if (!committed) {
        if (canceled && canceled())
            result.state = Evidence::NativeHistoryState::Canceled;
        else if (history.state == Evidence::NativeHistoryState::Complete) {
            result.state = Evidence::NativeHistoryState::Failed;
            result.problem = {ProjectError::Corrupt, 0, "nativeStoreHistorySnapshotUnavailable"};
        }
        return result;
    }
    result = *committed;
    // 兼容既有可选typed来源参数；正式离线完成已由原档重算，不依赖该集合。
    // receipt只增加独立原producer的绑定，不改变持久档案的machine/boot或传播资格。
    std::map<std::uint64_t, const NativeStoreHistorySourceReceipt*> byOrdinal;
    for (const auto& receipt : receipts) {
        const auto ordinal = NativeStoreHistoryReceiptAccess::Ordinal(receipt);
        const auto [position, inserted] = byOrdinal.emplace(ordinal, &receipt);
        if (!inserted)
            position->second = nullptr;
    }
    for (const auto& [ordinal, receipt] : byOrdinal) {
        if (!ordinal || ordinal > result.records.size())
            continue;
        auto& view = result.records[static_cast<std::size_t>(ordinal - 1)];
        const auto& input = result.analysis.inputs[static_cast<std::size_t>(ordinal - 1)];
        ArchivedNativeExecution read; // 借用成功快照的坐标，不发起第二次读取。
        read.document = input.document;
        read.sha256 = input.segmentSha256;
        read.recordOffset = input.archive.recordOffset;
        read.blockOrdinal = input.archive.blockOrdinal;
        read.end = {input.archive.endByteOffset, input.archive.endBlockOrdinal, input.archive.endLastSequence};
        if (!receipt)
            view.gaps.push_back(NativeStoreHistoryGap::SourceReceiptConflict);
        else if (NativeStoreHistoryReceiptAccess::Matches(*receipt, sample, read, ordinal))
            view.originalSourceBound = true;
        else
            view.gaps.push_back(NativeStoreHistoryGap::SourceReceiptMismatch);
    }
    return result;
}

// 单段入口的调用前提是原reader严格成功，不能以外来JsonValue调用本函数认证来源。
NativeStorePropagationHistoryRecord ProjectNativeStoreHistoryRecord(const ArchivedNativeExecution& read,
    std::uint64_t ordinal)
{
    NativeStorePropagationHistoryRecord result;
    result.ordinal = ordinal;
    result.strictRecordBound = true;
    if (!ProjectStorage::ReadNativeSamplingScope(read.document, result.samplingEnvironment))
        throw std::invalid_argument("native-store-history-sampling-scope");
    const bool scalar = Text(read.document, "kind", "native-stack-instruction-record-v2");
    const bool image = Text(read.document, "kind", "native-image-write-v1");
    if (scalar) {
        n::NativeStackFactResult facts; // strict正文解码的原pre/post，不复审全量有序算法。
        const auto* body = read.document.find("facts");
        if (body && Evidence::DecodeNativeStackInstructionDocument(*body, facts) && facts.evidence) {
            result.capture = NativeStoreOperandCaptureTimes(*facts.evidence);
            result.local = Local(facts);
            if (facts.evidence->vectorEffects)
                result.gaps.push_back(NativeStoreHistoryGap::VectorUnsupported);
            else if (!facts.instructionCompleted)
                result.gaps.push_back(NativeStoreHistoryGap::CompletionUnproven);
            else if (!result.local.supported)
                result.gaps.push_back(NativeStoreHistoryGap::ScalarInstructionUnsupported);
        } else {
            result.gaps.push_back(NativeStoreHistoryGap::ControlledFactsUnavailable);
            result.gaps.push_back(NativeStoreHistoryGap::CaptureUnavailable);
        }
    } else if (image) {
        result.local = ImageLocal(read.document);
        result.gaps.push_back(NativeStoreHistoryGap::CaptureUnavailable); // 原imageWrite没有operand RPM采时。
        if (!result.local.completed)
            result.gaps.push_back(NativeStoreHistoryGap::CompletionUnproven);
    } else {
        result.gaps.push_back(NativeStoreHistoryGap::UnsupportedRecord);
    }
    if ((scalar || image) && (!result.samplingEnvironment || result.samplingEnvironment->machineId.empty() ||
        result.samplingEnvironment->bootId.empty()))
        result.gaps.push_back(NativeStoreHistoryGap::MachineBootNotCollected);
    return result;
}

// 开始事务只共享旧成功结果；目录pin的核验与换代仍归原reader负责。
NativeStorePropagationHistoryBuilder NativeStorePropagationHistoryBuilder::Begin(std::string projectId,
    std::string sampleId, std::string descriptionHash, NativeStoreHistorySnapshot previous)
{
    NativeStorePropagationHistoryBuilder result;
    result.scope_ = {std::move(projectId), std::move(sampleId), {}, {}};
    result.descriptionHash_ = std::move(descriptionHash);
    if (previous && previous->state == Evidence::NativeHistoryState::Complete &&
        previous->descriptionHash == result.descriptionHash_ &&
        previous->analysis.scope.projectId == result.scope_.projectId &&
        previous->analysis.scope.sampleId == result.scope_.sampleId)
        result.previous_ = std::move(previous);
    return result;
}

// 原成功前缀加本轮新增数量；只读常量时间，不触发分析。
std::uint64_t NativeStorePropagationHistoryBuilder::ConsumedRecords() const noexcept
{
    return (previous_ ? previous_->verifiedRecords : 0) + static_cast<std::uint64_t>(addedInputs_.size());
}

// strict每段成功后调用一次，保存本轮新增原文；分页是否展示不参与判断。
void NativeStorePropagationHistoryBuilder::Consume(const ArchivedNativeExecution& read, std::uint64_t ordinal)
{
    if (finalized_)
        throw std::logic_error("native-store-history-finalized");
    if (ordinal == 1 && addedInputs_.empty())
        previous_.reset(); // 原reader从首段回放，不能沿用上代目录/旧分析前缀。
    const auto consumed = ConsumedRecords(); // 已消费真实段号，不使用展示索引。
    if (consumed == UINT64_MAX || ordinal != consumed + 1)
        throw std::invalid_argument("native-store-history-order");
    if (!Text(read.document, "projectId", scope_.projectId) || !Text(read.document, "sampleId", scope_.sampleId))
        throw std::invalid_argument("native-store-history-scope");
    auto view = ProjectNativeStoreHistoryRecord(read, ordinal);
    auto input = StoreInput(read, ordinal, scope_, view);
    try {
        addedInputs_.push_back(std::move(input));
        addedRecords_.push_back(std::move(view));
    } catch (...) {
        finalized_ = true; // 分配失败后整轮作废，不能以不完整草稿调用Finalize。
        throw;
    }
}

const NativeStorePropagationHistoryRecord& NativeStorePropagationHistoryBuilder::LastConsumedRecord() const
{
    if (addedRecords_.empty()) {
        throw std::logic_error("native-store-history-no-new-record");
    }
    return addedRecords_.back(); // 借用只在下一Consume/Finalize前有效，消费者立即复制所需字节。
}

// 全部strict通过才一次batch；异常或取消不修改previous，调用方保留上次成功投影。
NativeStoreHistorySnapshot NativeStorePropagationHistoryBuilder::Finalize(
    const Evidence::NativeExecutionHistory& readStatus, const std::function<bool()>& canceled)
{
    if (finalized_)
        throw std::logic_error("native-store-history-finalized");
    finalized_ = true;
    if (readStatus.state != Evidence::NativeHistoryState::Complete || (canceled && canceled()))
        return {};
    if (readStatus.verifiedRecords == 0 && addedInputs_.empty())
        previous_.reset(); // 原目录换成合法空链也不能发布旧代结果。
    if (readStatus.verifiedRecords != ConsumedRecords() || addedInputs_.size() != addedRecords_.size())
        throw std::invalid_argument("native-store-history-watermark");
    if (previous_ && readStatus.reusedRecords != previous_->verifiedRecords)
        throw std::invalid_argument("native-store-history-prefix-not-reused");
    if (addedInputs_.empty() && previous_)
        return previous_; // 无变化轮次不复制/不重算/不更新既有来源。

    auto result = std::make_shared<NativeStorePropagationHistory>(); // 新结果发布前只有本轮局部所有权。
    std::vector<d::NativeStoreInput> ordered; // 兼容现batch只读vector接口的提交工作区。
    if (previous_) {
        ordered = previous_->analysis.inputs;
        result->records = previous_->records;
    }
    ordered.reserve(ordered.size() + addedInputs_.size());
    result->records.reserve(result->records.size() + addedRecords_.size());
    for (auto& input : addedInputs_)
        ordered.push_back(std::move(input));
    for (auto& record : addedRecords_)
        result->records.push_back(std::move(record));
    addedInputs_.clear();
    addedRecords_.clear();
    // 全部原记录同一完整环境时才给batch共同范围；混合/缺值只在各行保留，不拼接。
    std::optional<SamplingEnvironment> common;
    bool uniform = !result->records.empty(); // 空链与旧档没有可借用的环境。
    for (const auto& record : result->records) {
        const auto& environment = record.samplingEnvironment;
        if (!environment || environment->machineId.empty() || environment->bootId.empty() ||
            (common && *common != *environment)) {
            uniform = false;
            break;
        }
        common = environment;
    }
    if (uniform && common) {
        scope_.machineId = common->machineId;
        scope_.bootId = common->bootId;
    }
    result->analysis = d::AnalyzeNativeStorePropagation(scope_, ordered); // 仍为RawOnly，每轮一次batch。
    if (canceled && canceled())
        return {};
    result->state = readStatus.state;
    result->problem = readStatus.problem;
    result->failedOrdinal = readStatus.failedOrdinal;
    result->verifiedRecords = readStatus.verifiedRecords;
    result->totalRecords = readStatus.totalRecords;
    result->hasMore = readStatus.hasMore;
    result->descriptionHash = descriptionHash_;
    return result;
}

namespace {
// 借用原规范采集字段，不把同一RPM复制成独立版本见证，也不另造采集时钟。
V OperandCapture(const d::NativeStoreInput& input)
{
    const auto* facts = input.document.find("facts");
    const auto* evidence = facts ? facts->find("evidence") : nullptr;
    const auto* capture = evidence ? evidence->find("operandReadCapture") : nullptr;
    return capture ? *capture : V::makeNull();
}
// 各个原归档记录保留规范定位、摘要和物理Stored边界。
V MovSource(const d::NativeStoreInput& input)
{
    const auto& ref = input.source.evidence;
    return V::makeObject({{"sourceId", V::makeString(ref.sourceId)}, {"sourceEpoch", V::makeString(ref.sourceEpoch)},
        {"segmentOrdinal", ref.raw ? U64(ref.raw->segmentOrdinal) : V::makeNull()},
        {"rawSequence", ref.raw ? U64(ref.raw->sequence) : V::makeNull()},
        {"recordSequence", input.document.find("recordSequence") ? *input.document.find("recordSequence") : V::makeNull()},
        {"sha256", V::makeString(input.segmentSha256)}, {"recordOffset", U64(input.archive.recordOffset)},
        {"blockOrdinal", U64(input.archive.blockOrdinal)}, {"endByteOffset", U64(input.archive.endByteOffset)},
        {"endBlockOrdinal", U64(input.archive.endBlockOrdinal)}, {"endLastSequence", U64(input.archive.endLastSequence)}});
}
V ObservedMovTransfer(const d::NativeStoreAnalysis* analysis, const d::NativeStoreInput& input,
    const d::NativeStoreResult* derived)
{
    if (!analysis || !derived || !derived->observedMovTransfer) return V::makeNull();
    const auto& transfer = *derived->observedMovTransfer;
    if (transfer.sourceInputIndex >= analysis->inputs.size())
        throw std::logic_error("native-store-observed-mov-source-index");
    const auto& source = analysis->inputs[transfer.sourceInputIndex];
    auto fields = Evidence::JsonObject{{"revision", V::makeUInt(transfer.registerMoves.empty() ? 1 : 2)},
        {"basis", V::makeString(!transfer.registerMoves.empty() ? "consecutive-controlled-scalar-mov-register-path-values" :
            transfer.registerEncoding == 0 && transfer.loadOperandBytes == 8 &&
            transfer.bytes.size() == 8 ? "consecutive-controlled-mov-rax64-values" : "consecutive-controlled-scalar-mov-values")},
        {"sourceRead", MovSource(source)}, {"completedStore", MovSource(input)},
        {"owner", V::makeObject({{"sampleId", V::makeString(transfer.owner.sampleId)},
            {"sessionId", V::makeString(transfer.owner.sessionId)}, {"epoch", V::makeString(transfer.owner.epoch)},
            {"backendInstanceId", V::makeString(transfer.owner.backendInstanceId)}})},
        {"processInstanceId", V::makeString(transfer.thread.processInstanceId)},
        {"threadId", V::makeString(transfer.thread.threadId)},
        {"pid", V::makeUInt(transfer.pid)}, {"tid", V::makeUInt(transfer.tid)},
        {"processCreationFileTime", U64(transfer.processCreationTime)},
        {"threadCreationFileTime", U64(transfer.threadCreationTime)},
        {"readCompletedEvent", V::makeObject({{"backendInstanceId", V::makeString(transfer.readCompletedEvent.backendInstanceId)},
            {"serial", U64(transfer.readCompletedEvent.serial)}})},
        {"storeCompletedEvent", V::makeObject({{"backendInstanceId", V::makeString(transfer.storeCompletedEvent.backendInstanceId)},
            {"serial", U64(transfer.storeCompletedEvent.serial)}})},
        {"sourceOperandReadCapture", OperandCapture(source)}, {"destinationOperandReadCapture", OperandCapture(input)},
        {"sourceAddress", U64(transfer.sourceAddress)}, {"destinationAddress", U64(transfer.destinationAddress)},
        {"bytes", Bytes(transfer.bytes)}, {"registerEncoding", V::makeUInt(transfer.registerEncoding)},
        {"registerValue", U64(transfer.registerValue)},
        {"loadRegisterShift", V::makeUInt(transfer.loadRegisterShift)}, {"storeRegisterShift", V::makeUInt(transfer.storeRegisterShift)},
        {"loadOperandBytes", V::makeUInt(transfer.loadOperandBytes)}, {"storeOperandBytes", V::makeUInt(transfer.bytes.size())},
        {"sourceByteOffset", V::makeUInt(transfer.sourceByteOffset)},
        {"sourceAuthentication", V::makeNull()}, {"mappingContinuity", V::makeString("unknown")},
        {"currentContentContinuity", V::makeString("unknown")}, {"contentVersion", V::makeNull()},
        {"destinationExecution", V::makeString("unknown")}, {"malicious", V::makeNull()}};
    if (!transfer.registerMoves.empty()) {
        Evidence::JsonArray moves;
        for (const auto& move : transfer.registerMoves) {
            if (move.inputIndex >= analysis->inputs.size())
                throw std::logic_error("native-store-observed-mov-register-index");
            const auto& original = analysis->inputs[move.inputIndex];
            moves.push_back(V::makeObject({{"record", MovSource(original)},
                {"instructionAddress", U64(move.instructionAddress)},
                {"sourceRegisterEncoding", V::makeUInt(move.sourceRegisterEncoding)},
                {"destinationRegisterEncoding", V::makeUInt(move.destinationRegisterEncoding)},
                {"sourceRegisterShift", V::makeUInt(move.sourceRegisterShift)},
                {"destinationRegisterShift", V::makeUInt(move.destinationRegisterShift)},
                {"operandBytes", V::makeUInt(move.operandBytes)},
                {"sourceRegisterValue", U64(move.sourceRegisterValue)},
                {"destinationBefore", U64(move.destinationBefore)}, {"destinationAfter", U64(move.destinationAfter)},
                {"preEvent", V::makeObject({{"backendInstanceId", V::makeString(move.preEvent.backendInstanceId)},
                    {"serial", U64(move.preEvent.serial)}})},
                {"completedEvent", V::makeObject({{"backendInstanceId", V::makeString(move.completedEvent.backendInstanceId)},
                    {"serial", U64(move.completedEvent.serial)}})},
                // 原capture为空：复制只转移寄存器来源，绝不充作额外内存读取。
                {"operandReadCapture", OperandCapture(original)}}));
        }
        fields.emplace_back("registerMoves", V::makeArray(std::move(moves)));
        fields.emplace_back("storeRegisterEncoding", V::makeUInt(transfer.storeRegisterEncoding));
        fields.emplace_back("storeRegisterValue", U64(transfer.storeRegisterValue));
    }
    return V::makeObject(std::move(fields));
}
// 单条与全量共用同一投影；行文档不重复包含native正文，原SourceDocument持有它。
V DescribeRecord(const NativeStorePropagationHistoryRecord& view, const d::NativeStoreInput& input,
    const d::NativeStoreResult* derived, const d::NativeStoreAnalysis* analysis = nullptr)
{
    Evidence::JsonArray gaps, adapterGaps;
    if (derived) {
        for (const auto gap : derived->gaps)
            gaps.push_back(V::makeString(GapName(gap)));
    }
    for (const auto gap : view.gaps)
        adapterGaps.push_back(V::makeString(GapName(gap)));
    for (const auto gap : view.capture.gaps)
        adapterGaps.push_back(V::makeString(GapName(gap)));
    if (view.local.completed && !input.sourceAtRead && !input.destinationBefore && !input.destinationAfter)
        adapterGaps.push_back(V::makeString("independent-mapping-content-witnesses-unavailable"));
    const bool observed = view.strictRecordBound && view.local.completed; // 原档本地完成与独立传播分别输出。
    return V::makeObject({{"kind", V::makeString("native-store-history-record-v1")},
        {"ordinal", U64(view.ordinal)}, {"originalSourceBound", V::makeBool(view.originalSourceBound)},
        {"sourceBasis", V::makeString(input.intervalBoundary ? "strict-archived-record" : "strict-archived-controlled-facts")},
        {"producerAuthenticated", view.originalSourceBound ? V::makeBool(true) : V::makeNull()},
        {"machineId", !view.samplingEnvironment || view.samplingEnvironment->machineId.empty() ?
            V::makeNull() : V::makeString(view.samplingEnvironment->machineId)},
        {"bootId", !view.samplingEnvironment || view.samplingEnvironment->bootId.empty() ?
            V::makeNull() : V::makeString(view.samplingEnvironment->bootId)},
        {"samplingScope", input.document.find("samplingScope") ? *input.document.find("samplingScope") : V::makeNull()},
        {"analysisScopeBasis", V::makeString(!analysis ? "record-only" :
            ScopeKnown(analysis->scope) ? "uniform-archived-record-environments" : "unknown-missing-or-mixed-record-environments")},
        {"localStoreCompleted", observed ? V::makeBool(true) : V::makeNull()},
        {"storeCompleted", V::makeString(observed ? "observed" : "unknown")},
        {"contentPropagation", V::makeString(derived && derived->contentPropagation == d::NativeStoreState::Observed ? "observed" : "unknown")},
        {"observedValuePropagation", V::makeString(derived && derived->observedMovTransfer ? "observed" : "unknown")},
        {"observedValueTransfer", ObservedMovTransfer(analysis, input, derived)},
        {"destinationExecution", V::makeString("unknown")},
        {"analysisExtent", V::makeString(derived ? "ordered-prefix" : "record-only")},
        {"instructionAddress", view.local.instructionAddress ? U64(*view.local.instructionAddress) : V::makeNull()},
        {"destinationAddress", view.local.destinationAddress ? U64(*view.local.destinationAddress) : V::makeNull()},
        {"before", Bytes(view.local.before)}, {"after", Bytes(view.local.after)},
        {"sourceRegister", view.local.sourceRegister ? V::makeUInt(*view.local.sourceRegister) : V::makeNull()},
        {"sourceRegisterShift", view.local.sourceRegisterShift ? V::makeUInt(*view.local.sourceRegisterShift) : V::makeNull()},
        {"sourceRegisterValue", view.local.sourceRegisterValue ? U64(*view.local.sourceRegisterValue) : V::makeNull()},
        {"destinationRegister", view.local.destinationRegister ? V::makeUInt(*view.local.destinationRegister) : V::makeNull()},
        {"destinationRegisterShift", view.local.destinationRegisterShift ? V::makeUInt(*view.local.destinationRegisterShift) : V::makeNull()},
        {"destinationRegisterValue", view.local.destinationRegisterValue ? U64(*view.local.destinationRegisterValue) : V::makeNull()},
        {"memoryExchange", V::makeBool(view.local.memoryExchange)},
        {"operandBytes", view.local.operandBytes ? V::makeUInt(*view.local.operandBytes) : V::makeNull()},
        {"sourceMemoryAddress", view.local.sourceMemoryAddress ? U64(*view.local.sourceMemoryAddress) : V::makeNull()},
        {"sourceMemoryBytes", Bytes(view.local.sourceMemoryBytes)},
        {"prepareCapture", Time(view.capture.prepare)}, {"dispatchCapture", Time(view.capture.dispatch)}, {"postCapture", Time(view.capture.post)},
        {"qpcFrequency", view.capture.frequency ? U64(*view.capture.frequency) : V::makeNull()},
        {"sha256", V::makeString(input.segmentSha256)}, {"recordOffset", U64(input.archive.recordOffset)},
        {"blockOrdinal", U64(input.archive.blockOrdinal)}, {"endByteOffset", U64(input.archive.endByteOffset)},
        {"endBlockOrdinal", U64(input.archive.endBlockOrdinal)}, {"endLastSequence", U64(input.archive.endLastSequence)},
        {"gaps", V::makeArray(std::move(gaps))}, {"adapterGaps", V::makeArray(std::move(adapterGaps))}});
}
} // namespace

// 单条只处理一次当前段；供显式execution read等没有全链上下文的入口使用。
Evidence::JsonValue NativeStoreHistoryRecordDocument(const ArchivedNativeExecution& read, std::uint64_t ordinal)
{
    const auto view = ProjectNativeStoreHistoryRecord(read, ordinal);
    d::SampleScope scope; // 原项目/采样身份用于坐标投影，不制造machine/boot。
    if (const auto* project = read.document.find("projectId"))
        project->tryGetString(scope.projectId);
    if (const auto* sample = read.document.find("sampleId"))
        sample->tryGetString(scope.sampleId);
    const auto input = StoreInput(read, ordinal, scope, view);
    return DescribeRecord(view, input, nullptr);
}

// 真实ordinal对应完整分析索引；未消费或失败结果明确null，不按显示窗口下标取值。
Evidence::JsonValue DescribeNativeStorePropagationHistoryRecord(const NativeStorePropagationHistory& history,
    std::uint64_t ordinal)
{
    if (history.state != Evidence::NativeHistoryState::Complete || !ordinal || ordinal > history.records.size())
        return V::makeNull();
    const auto index = static_cast<std::size_t>(ordinal - 1);
    return DescribeRecord(history.records.at(index), history.analysis.inputs.at(index), &history.analysis.records.at(index), &history.analysis);
}

// 全分析/分页文档只投影显式请求范围；底层快照仍含完整已核验前缀。
Evidence::JsonValue DescribeNativeStorePropagationHistory(const NativeStorePropagationHistory& history,
    std::uint64_t originalAfter, std::uint64_t limit)
{
    Evidence::JsonArray records;
    const auto count = static_cast<std::uint64_t>(history.records.size());
    const auto begin = std::min(originalAfter, count);
    const auto end = begin + std::min(limit, count - begin);
    for (auto index = begin; index < end; ++index) {
        auto row = DescribeNativeStorePropagationHistoryRecord(history, index + 1);
        if (const auto* fields = row.asObject()) {
            auto withNative = *fields; // JsonValue共享只读底层节点，不复制原档字节树。
            withNative.emplace_back("native", history.analysis.inputs.at(static_cast<std::size_t>(index)).document);
            row = V::makeObject(std::move(withNative));
        }
        records.push_back(std::move(row));
    }
    return V::makeObject({{"kind", V::makeString("native-store-propagation-history-v1")},
        {"state", V::makeUInt(static_cast<unsigned>(history.state))}, {"verifiedRecords", U64(history.verifiedRecords)},
        {"failedOrdinal", U64(history.failedOrdinal)}, {"descriptionHash", V::makeString(history.descriptionHash)},
        {"totalRecords", U64(history.totalRecords)}, {"unreadAfterPrefix", V::makeBool(history.hasMore)},
        {"error", V::makeString(ProjectErrorName(history.problem.error))}, {"detail", V::makeString(history.problem.detail)},
        {"machineId", history.analysis.scope.machineId.empty() ? V::makeNull() : V::makeString(history.analysis.scope.machineId)},
        {"bootId", history.analysis.scope.bootId.empty() ? V::makeNull() : V::makeString(history.analysis.scope.bootId)},
        {"analysisScopeBasis", V::makeString(ScopeKnown(history.analysis.scope) ?
            "uniform-archived-record-environments" : "unknown-missing-or-mixed-record-environments")},
        {"analysisRecords", U64(count)}, {"after", U64(originalAfter)}, {"nextAfter", U64(end)},
        {"hasMore", V::makeBool(end < count)}, {"records", V::makeArray(std::move(records))}});
}
} // namespace Ksword::BehaviorAnalysis
