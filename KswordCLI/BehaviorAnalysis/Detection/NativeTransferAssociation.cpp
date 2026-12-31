#include "NativeTransferAssociation.h"

#include "../Project/ProjectStorage.h"
#include "../Project/NativeImageLoadDocument.h"
#include "NativeExecutionEntryRead.h"

#include <limits>
#include <map>
#include <tuple>
#include <stdexcept>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
using namespace ProjectStorage;

bool NativeId(const Evidence::JsonValue& object, std::string_view key, std::uint32_t expected)
{
    const auto* value = object.find(key);
    std::uint64_t number = 0;
    return value && value->type() == Evidence::JsonType::UInt && value->tryGetU64(number) && number == expected;
}
} // namespace

// 原生store和目的读取仅在完整owner及强进程实例内比较；不同线程允许，但各自身份必须保留。
struct NativeDestinationEntryHistory::State {
    using Key = std::tuple<std::string, std::string, std::string, std::string,
        std::uint64_t, std::uint64_t, std::string>;
    struct Store {
        Evidence::JsonValue source; // 原坐标、事件、writer线程及原QPC，不借入口线程覆盖。
        std::uint64_t ordinal = 0, eventSerial = 0, address = 0; // 段号、原事件序号及实际写入起点。
        std::vector<std::uint8_t> bytes; // 原已完成store的after，不借绑定基线或当前进程补值。
        std::optional<std::uint64_t> supersededBy; // 归档中后来重叠store撤销旧候选，不删除历史。
    };
    std::uint64_t consumed = 0; // 与reader严格连续段水位一致，无固定总数上限。
    std::map<Key, std::vector<Store>> stores; // 原owner/强进程内全部已完成store快照。
    std::map<std::uint64_t, Evidence::JsonValue> comparisons; // 按真实入口段号索引全部比较结果。
};

namespace {
// 输入当前strict原文，输出完整owner/强进程键和原事件号；缺字段不猜同PID/机器身份。
std::optional<NativeDestinationEntryHistory::State::Key> DestinationIdentity(
    const Evidence::JsonValue& document, std::uint64_t& eventSerial)
{
    const auto* target = document.find("target"); // 原强进程，不要求写线程等于执行线程。
    const auto* event = document.find("event"); // 同owner backend的真实事件顺序。
    std::string sample, session, epoch, backend, process; // 完整来源键的各个独立字段。
    std::uint64_t pid = 0, creation = 0; // 强进程PID与创建FILETIME，不靠相同地址关联。
    if (!target || !event || !GetString(document, "sampleId", sample) || sample.empty() ||
        !GetString(document, "sessionId", session) || session.empty() || !GetString(document, "epoch", epoch) || epoch.empty() ||
        !GetString(*event, "backendInstanceId", backend) || backend.empty() ||
        !GetString(*target, "processInstanceId", process) || process.empty() ||
        !NativeEntryUnsigned(*target, "pid", pid) || !pid || !GetNumber(*target, "creationFileTime", creation) || !creation ||
        !GetNumber(*event, "serial", eventSerial) || !eventSerial) return {};
    return NativeDestinationEntryHistory::State::Key{sample, session, epoch, backend, pid, creation, process};
}

// 输入单段原坐标及原文，输出最小完整回查来源；原字节另存，不复制整条stack正文。
Evidence::JsonValue DestinationSource(const ArchivedNativeExecution& record, std::uint64_t ordinal)
{
    using V = Evidence::JsonValue;
    const auto original = [&](std::string_view key) { // 缺值保持null，字段来源始终为本段。
        const auto* field = record.document.find(key);
        return field ? *field : V{};
    };
    return Object({{"stream", Text("raw-native")}, {"segmentOrdinal", Number(ordinal)},
        {"recordSequence", Number(record.end.lastSequence)}, {"recordOffset", Number(record.recordOffset)},
        {"blockOrdinal", Number(record.blockOrdinal)}, {"endByteOffset", Number(record.end.byteOffset)},
        {"endBlockOrdinal", Number(record.end.blockOrdinal)}, {"sha256", Text(record.sha256)},
        {"projectId", original("projectId")}, {"sampleId", original("sampleId")},
        {"sessionId", original("sessionId")}, {"epoch", original("epoch")},
        {"event", original("event")}, {"target", original("target")}, {"thread", original("thread")},
        {"observedQpc", original("observedQpc")}, {"qpcFrequency", original("qpcFrequency")}});
}

// 输入已验证字节快照，输出原顺序UInt数组，绝不补洞或将未读尾部写零。
Evidence::JsonValue DestinationBytes(const std::vector<std::uint8_t>& bytes)
{
    Evidence::JsonArray output; // 完整原字节，无业务上限裁剪。
    output.reserve(bytes.size());
    for (const auto byte : bytes) {
        output.push_back(Evidence::JsonValue::makeUInt(byte));
    }
    return Evidence::JsonValue::makeArray(std::move(output));
}
} // namespace

NativeDestinationEntryHistory::NativeDestinationEntryHistory(std::shared_ptr<const State> previous)
    : previous_(std::move(previous))
{
}

void NativeDestinationEntryHistory::Consume(const ArchivedNativeExecution& execution, std::uint64_t ordinal,
    const NativeStoreInstructionEffects& local)
{
    using V = Evidence::JsonValue;
    if (finalized_ || failed_) {
        throw std::logic_error("native-destination-history-finalized");
    }
    failed_ = true; // 本次Consume全部完成前任何异常都会保留失败锁。
    if (!staged_) { // 首次有新段时才复制成功前缀；异常由原reader资源错误路径处理。
        staged_ = previous_ ? std::make_shared<State>(*previous_) : std::make_shared<State>();
    }
    if (staged_->consumed == UINT64_MAX || ordinal != staged_->consumed + 1) {
        throw std::invalid_argument("native-destination-history-watermark");
    }
    std::uint64_t eventSerial = 0; // 不跨backend比较事件号或API QPC。
    const auto identity = DestinationIdentity(execution.document, eventSerial);
    if (identity && local.completed && local.destinationAddress && !local.after.empty() &&
        local.after.size() <= UINT64_MAX - *local.destinationAddress) {
        auto& stores = staged_->stores[*identity]; // 同强进程/原owner的已完成store历史。
        const auto address = *local.destinationAddress; // 生产分析重算的实际目的地址。
        const auto end = address + local.after.size(); // 进入分支前已检查溢出的半开终点。
        for (auto& prior : stores) {
            if (prior.address < end && address < prior.address + prior.bytes.size() && !prior.supersededBy) {
                prior.supersededBy = ordinal; // 原位置保留，后续入口不恢复旧覆盖资格。
            }
        }
        stores.push_back({DestinationSource(execution, ordinal), ordinal, eventSerial, address, local.after, {}});
    }

    // 执行入口读取才建立比较。完成事件单独保留其语义，不借前一次入口读取宣称CPU执行字节。
    if (identity && IsNativeExecutionDocument(execution.document) &&
        IsString(execution.document, "observation", "execution-enter-attempt")) {
        ks::cli::behavior_analysis::control::NativeExecutionEntryRead read; // 只恢复当前已验回执，不查询目标。
        const auto* field = execution.document.find("executionEntryRead");
        const char* readState = field ? "resource-failure" : "missing"; // 失败和旧档空源各自保留。
        Evidence::JsonArray comparisons; // 本次入口的全部相关store，不限制为最近512条。
        if (field && ReadNativeExecutionEntryReadDocument(*field, read)) {
            readState = read.queryError ? "query-failed" : !read.memory.succeeded ? "read-failed" :
                read.memory.transferredBytes == read.memory.requestedBytes ? "complete" : "partial";
            const auto found = staged_->stores.find(*identity);
            if (found != staged_->stores.end()) {
                for (const auto& store : found->second) {
                    if (store.eventSerial >= eventSerial || store.ordinal >= ordinal) continue;
                    // 请求范围相交就保留候选，零字节失败也有真实来源；覆盖量仍只计实际返回前缀。
                    const auto requestedEnd = (std::min)(store.address + store.bytes.size(),
                        read.memory.address + read.memory.requestedBytes);
                    const auto begin = (std::max)(store.address, read.memory.address); // 半开交集仅取实际RPM前缀。
                    const auto end = (std::min)(store.address + store.bytes.size(), read.memory.address + read.memory.transferredBytes);
                    if (requestedEnd <= begin) continue;
                    const auto overlap = end > begin ? end - begin : 0; // 不以无符号下溢补造覆盖字节。
                    std::uint64_t equal = 0, different = 0; // 实际逐字节比较，旧store被覆盖时不继续授阳性匹配。
                    if (!store.supersededBy) {
                        for (auto address = begin; address < end; ++address) {
                            if (store.bytes[static_cast<std::size_t>(address - store.address)] ==
                                read.memory.bytes[static_cast<std::size_t>(address - read.memory.address)]) ++equal;
                            else ++different;
                        }
                    }
                    const bool whole = begin == store.address && overlap == store.bytes.size();
                    comparisons.push_back(Object({{"store", store.source}, {"entry", DestinationSource(execution, ordinal)},
                        {"storeAddress", Number(store.address)}, {"storeBytes", DestinationBytes(store.bytes)},
                        {"entryRead", *field}, {"overlapAddress", overlap ? Number(begin) : V{}}, {"overlapBytes", Number(overlap)},
                        {"comparedBytes", Number(equal + different)}, {"matchedBytes", Number(equal)}, {"mismatchedBytes", Number(different)},
                        {"fullStoreCovered", V::makeBool(whole)},
                        {"status", Text(store.supersededBy ? "superseded-by-observed-store" : read.queryError ? "query-failed" :
                            !read.memory.succeeded ? "read-failed" : !overlap ? "read-empty" : different ? "mismatch" : whole ? "match" : "partial-match")},
                        {"entryReadSucceeded", V::makeBool(read.memory.succeeded)},
                        {"supersededByOrdinal", store.supersededBy ? Number(*store.supersededBy) : V{}},
                        {"sameContentVersionVerified", V::makeBool(false)}, {"mappingContinuityVerified", V::makeBool(false)},
                        {"bytesAtCpuFetchVerified", V::makeBool(false)}, {"sourceAuthenticated", V::makeBool(false)},
                        {"causalityConfirmed", V::makeBool(false)}}));
                }
            }
        }
        staged_->comparisons.emplace(ordinal, Object({{"revision", V::makeUInt(1)},
            {"basis", Text("archived-native-store-after-vs-held-entry-rpm")},
            {"entryReadState", Text(readState)}, {"entryRead", field ? *field : V{}},
            {"comparisons", V::makeArray(std::move(comparisons))}}));
    }
    staged_->consumed = ordinal; // 仅本段全部成功后推进工作副本水位。
    failed_ = false;
}

std::shared_ptr<const NativeDestinationEntryHistory::State> NativeDestinationEntryHistory::Finalize(std::uint64_t verifiedRecords)
{
    if (finalized_ || failed_) {
        throw std::logic_error("native-destination-history-finalized");
    }
    finalized_ = true; // 后续调用不得修改已经返回的只读shared_ptr内容。
    const auto snapshot = staged_ ? std::shared_ptr<const State>(staged_) : previous_; // 仅最终一次提交。
    if ((!snapshot && verifiedRecords) || (snapshot && snapshot->consumed != verifiedRecords)) {
        throw std::invalid_argument("native-destination-history-finalize-watermark");
    }
    return snapshot ? snapshot : std::make_shared<const State>();
}

Evidence::JsonValue NativeDestinationEntryHistory::WithComparison(const Evidence::JsonValue& source,
    const std::shared_ptr<const State>& snapshot, std::uint64_t ordinal)
{
    if (!snapshot || !source.asObject()) return source;
    const auto found = snapshot->comparisons.find(ordinal); // O(log N)查当前入口，完整历史不逐行重新扫描。
    if (found == snapshot->comparisons.end()) return source;
    auto fields = *source.asObject();
    for (auto& field : fields) {
        if (field.first == "destinationStoreByteComparison") {
            field.second = found->second;
            return Evidence::JsonValue::makeObject(std::move(fields));
        }
    }
    fields.emplace_back("destinationStoreByteComparison", found->second);
    return Evidence::JsonValue::makeObject(std::move(fields));
}

Evidence::JsonValue CompareApiWriteDestination(const SampleScope& scope,
    const EvidenceRef& write, const EvidenceRef& request, const std::optional<ApiWriteContentLineage>& content,
    const ArchivedGraphRecord& requestRecord, const ArchivedNativeExecution& execution)
{
    using V = Evidence::JsonValue;
    const auto reference = [](const EvidenceRef& ref) {
        return Object({{"projectId", Text(ref.projectId)}, {"sampleId", Text(ref.sampleId)}, {"sourceId", Text(ref.sourceId)},
            {"sourceEpoch", Text(ref.sourceEpoch)}, {"sourceGroup", Text(ref.sourceGroup)},
            {"segmentOrdinal", ref.raw ? Number(ref.raw->segmentOrdinal) : V{}},
            {"recordSequence", ref.raw ? Number(ref.raw->sequence) : V{}},
            {"sourceSequence", ref.sourceSequence ? Number(*ref.sourceSequence) : V{}}});
    };
    const auto control = ReadNativeExecutionRequest(requestRecord);
    const auto* field = execution.document.find("executionEntryRead");
    ks::cli::behavior_analysis::control::NativeExecutionEntryRead entry;
    const bool entryValid = field && ValidateNativeExecutionEntryReadExtension(execution.document) &&
        ReadNativeExecutionEntryReadDocument(*field, entry);
    std::optional<SamplingEnvironment> environment;
    const bool scopeValid = ProjectStorage::ReadNativeSamplingScope(execution.document, environment) && environment;
    const auto* target = execution.document.find("target");
    const auto* thread = execution.document.find("thread");
    std::uint64_t pid = 0, creation = 0, tid = 0, threadCreation = 0;
    const bool sameSource = content && control && HasArchivedApiLocation(scope, write) && HasArchivedApiLocation(scope, request) &&
        write.sourceId == request.sourceId && write.sourceEpoch == request.sourceEpoch &&
        request.raw->segmentOrdinal == requestRecord.segmentOrdinal && request.raw->sequence == requestRecord.recordSequence &&
        requestRecord.apiSourceSession == content->session && content->session &&
        control->actorPid == content->actorPid && control->actorCreationFileTime == content->actorCreation &&
        control->targetPid == content->targetPid && control->targetCreationFileTime == content->targetCreation &&
        IsString(execution.document, "projectId", scope.projectId) && IsString(execution.document, "sampleId", scope.sampleId) &&
        target && NativeEntryUnsigned(*target, "pid", pid) && pid == content->targetPid &&
        GetNumber(*target, "creationFileTime", creation) && creation == content->targetCreation &&
        thread && NativeEntryUnsigned(*thread, "tid", tid) && tid == control->tid && control->tid &&
        GetNumber(*thread, "creationFileTime", threadCreation) && threadCreation == control->threadCreationFileTime &&
        threadCreation && content->address && content->completedBytes && content->completedBytes <= UINT64_MAX - content->address;
    const auto* observed = content && content->read ? &*content->read : nullptr;
    const bool stableRead = observed && observed->status != Evidence::ApiWriteContentStatus::IdentityChanged;
    const bool commonClock = sameSource && entryValid && stableRead && scopeValid &&
        !content->machineId.empty() && !content->bootId.empty() && environment->machineId == content->machineId &&
        environment->bootId == content->bootId && observed->qpcFrequency &&
        entry.memory.qpcFrequency == observed->qpcFrequency &&
        entry.memory.clock == ks::cli::behavior_analysis::control::NativeImageEntryReadClock::Observed &&
        entry.memory.beginQpc && entry.memory.endQpc && *entry.memory.endQpc >= *entry.memory.beginQpc;
    const bool ordered = commonClock && observed->observedQpc && content->returnQpc &&
        observed->observedQpc >= content->returnQpc && observed->observedQpc < control->enterQpc &&
        entry.memory.beginQpc && control->enterQpc < *entry.memory.beginQpc;
    const char* status = !content ? "write-source-missing" : !sameSource ? "source-mismatch" : !observed ? "legacy-content-missing" :
        !stableRead ? "source-identity-changed" :
        !field ? "entry-read-missing" : !entryValid ? "entry-read-unavailable" : !commonClock ? "common-clock-unverified" :
        !ordered ? "time-unordered" : "ready";
    bool eligible = ordered;
    Evidence::JsonArray boundaries;
    if (content) for (const auto& boundary : content->boundaries) {
        // A boundary strictly after this original entry cannot rewrite its historical comparison.
        const bool later = commonClock && entry.memory.endQpc && boundary.enterQpc && boundary.enterQpc > *entry.memory.endQpc;
        if (!later) {
            eligible = false;
            if (ordered) status = boundary.returnQpc && entry.memory.beginQpc && boundary.returnQpc < *entry.memory.beginQpc ?
                "eligibility-withdrawn" : "boundary-unordered";
        }
        boundaries.push_back(Object({{"source", reference(boundary.source)}, {"reason", Text(boundary.reason)},
            {"enterQpc", boundary.enterQpc ? Number(boundary.enterQpc) : V{}},
            {"returnQpc", boundary.returnQpc ? Number(boundary.returnQpc) : V{}},
            {"terminalDocument", boundary.terminalDocument.empty() ? V{} : Text(boundary.terminalDocument)},
            {"strictlyAfterEntry", V::makeBool(later)}}));
    }
    std::uint64_t compared = 0, matched = 0, different = 0, overlapAddress = 0;
    if (eligible && observed) {
        const auto begin = (std::max)(content->address, entry.memory.address);
        const auto end = (std::min)(content->address + observed->transferred, entry.memory.address + entry.memory.transferredBytes);
        if (end > begin) {
            overlapAddress = begin;
            compared = end - begin;
            for (auto address = begin; address < end; ++address)
                if (observed->bytes[static_cast<std::size_t>(address - content->address)] ==
                    entry.memory.bytes[static_cast<std::size_t>(address - entry.memory.address)]) ++matched;
                else ++different;
        }
        status = entry.queryError ? "query-failed" : observed->status != Evidence::ApiWriteContentStatus::Observed || !entry.memory.succeeded ? "read-failed" :
            !compared ? "no-byte-overlap" : different ? "mismatch" : compared == content->completedBytes ? "match" : "partial-match";
    }
    return Object({{"revision", V::makeUInt(1)}, {"basis", Text("api-post-write-target-rpm-vs-held-entry-rpm")},
        {"status", Text(status)}, {"write", reference(write)}, {"request", reference(request)},
        {"source", observed ? Evidence::ApiWriteContentDocument(*observed) : V{}}, {"entryRead", field ? *field : V{}},
        {"actorPid", content ? V::makeUInt(content->actorPid) : V{}}, {"writerTid", content ? V::makeUInt(content->writerTid) : V{}},
        {"actorCreationFileTime", content ? Number(content->actorCreation) : V{}}, {"sessionIdentity", content ? Number(content->session) : V{}},
        {"writeAddress", content ? Number(content->address) : V{}}, {"completedWriteBytes", content ? Number(content->completedBytes) : V{}},
        {"writeReturnQpc", content ? Number(content->returnQpc) : V{}}, {"controlEnterQpc", control ? Number(control->enterQpc) : V{}},
        {"machineId", content ? Text(content->machineId) : V{}}, {"bootId", content ? Text(content->bootId) : V{}},
        {"commonClockVerified", V::makeBool(commonClock)}, {"ordered", V::makeBool(ordered)}, {"eligibleAtEntry", V::makeBool(eligible)},
        {"boundaries", V::makeArray(std::move(boundaries))}, {"overlapAddress", compared ? Number(overlapAddress) : V{}},
        {"comparedBytes", Number(compared)}, {"matchedBytes", Number(matched)}, {"mismatchedBytes", Number(different)},
        {"fullWriteCovered", V::makeBool(content && compared && compared == content->completedBytes)},
        {"sameContentVersionVerified", V::makeBool(false)}, {"mappingContinuityVerified", V::makeBool(false)},
        {"bytesAtCpuFetchVerified", V::makeBool(false)}, {"instructionCompleted", V::makeBool(false)}, {"sourceAuthenticated", V::makeBool(false)}});
}

std::optional<NativeTransferAssociation> AssociateNativeTransfer(const SampleScope& scope,
    const ApiTransferLink& transfer, const ArchivedGraphRecord& creation,
    const ArchivedNativeExecution& execution, std::uint64_t nativeSegmentOrdinal)
{
    if (!HasArchivedApiLocation(scope, transfer.write) || !HasArchivedApiLocation(scope, transfer.threadCreate) ||
        !transfer.threadCreate.raw || transfer.threadCreate.raw->segmentOrdinal != creation.segmentOrdinal ||
        transfer.threadCreate.raw->sequence != creation.recordSequence || !creation.apiInjection ||
        creation.apiOutcome != Evidence::ApiInjectionOutcome::Succeeded || !nativeSegmentOrdinal ||
        !execution.end.lastSequence || !IsHash(execution.sha256) || !transfer.writtenAddress ||
        !transfer.writtenBytes || transfer.writtenBytes > (std::numeric_limits<std::uint64_t>::max)() - transfer.writtenAddress)
        return {};
    const auto& fields = *creation.apiInjection;
    constexpr auto identities = Evidence::ApiInjectionActorIdentity | Evidence::ApiInjectionTargetIdentity |
        Evidence::ApiInjectionThreadIdentity | Evidence::ApiInjectionTargetStable | Evidence::ApiInjectionStartAddress;
    if (fields.operation != Evidence::ApiInjectionOperation::ThreadCreate || (fields.flags & identities) != identities ||
        creation.headerPid != transfer.actorPid || fields.actorCreationFileTime != transfer.actorCreationFileTime ||
        fields.targetPid != transfer.targetPid || fields.targetCreationFileTime != transfer.targetCreationFileTime ||
        fields.startAddress != transfer.requestedStartAddress || !fields.targetTid || fields.targetTid > UINT32_MAX ||
        !fields.targetThreadCreationFileTime || fields.targetThreadCreationFileTime < fields.targetCreationFileTime ||
        !fields.enterQpc || fields.returnQpc < fields.enterQpc) return {};

    const auto& doc = execution.document;
    if (!IsNativeExecutionDocument(doc) || !IsString(doc, "projectId", scope.projectId) ||
        !IsString(doc, "sampleId", scope.sampleId)) return {};
    const auto* target = doc.find("target");
    const auto* thread = doc.find("thread");
    std::uint64_t processCreated = 0, threadCreated = 0, address = 0, qpc = 0;
    if (!target || !thread || !NativeId(*target, "pid", transfer.targetPid) ||
        !NativeId(*thread, "tid", static_cast<std::uint32_t>(fields.targetTid)) ||
        !GetNumber(*target, "creationFileTime", processCreated) || processCreated != transfer.targetCreationFileTime ||
        !GetNumber(*thread, "creationFileTime", threadCreated) || threadCreated != fields.targetThreadCreationFileTime ||
        !GetNumber(doc, "instructionAddress", address) || address < transfer.writtenAddress ||
        address - transfer.writtenAddress >= transfer.writtenBytes) return {};
    // 两类档案尚未证明共同启动期时钟。尤其不能要求执行晚于创建返回：线程可能提前运行。
    std::string kind;
    if (!GetString(doc, "observation", kind) ||
        (kind != "execution-enter-attempt" && kind != "instruction-completed")) return {};
    NativeTransferAssociation result;
    result.transfer = transfer;
    result.nativeSegmentOrdinal = nativeSegmentOrdinal;
    result.nativeRecordSequence = execution.end.lastSequence;
    result.nativeSha256 = execution.sha256;
    result.observation = std::move(kind);
    result.instructionAddress = address;
    result.tid = static_cast<std::uint32_t>(fields.targetTid);
    result.threadCreationFileTime = threadCreated;
    if (GetNumber(doc, "observedQpc", qpc)) result.observedQpc = qpc;
    result.createEnterQpc = fields.enterQpc;
    return result;
}

std::optional<NativeApcTransferAssociation> AssociateNativeApcTransfer(const SampleScope& scope,
    const ApiApcTransferLink& transfer, const ArchivedGraphRecord& queue,
    const ArchivedNativeExecution& execution, std::uint64_t nativeSegmentOrdinal)
{
    if (!HasArchivedApiLocation(scope, transfer.write) || !HasArchivedApiLocation(scope, transfer.queue) ||
        !transfer.queue.raw || transfer.queue.raw->segmentOrdinal != queue.segmentOrdinal ||
        transfer.queue.raw->sequence != queue.recordSequence || !queue.apiApc || queue.apiFamily != "apc-queue" ||
        queue.apcOutcome != Evidence::ApiApcQueueOutcome::Accepted || !nativeSegmentOrdinal ||
        !execution.end.lastSequence || !IsHash(execution.sha256) || !transfer.writtenAddress ||
        !transfer.writtenBytes || transfer.writtenBytes > UINT64_MAX - transfer.writtenAddress) {
        return {};
    }
    const auto& fields = *queue.apiApc; // 已由AAAP1解析器核对的原请求和线程身份。
    constexpr auto identities = Evidence::ApiApcActorIdentity | Evidence::ApiApcTargetIdentity |
        Evidence::ApiApcThreadIdentity | Evidence::ApiApcRoutineAddress | Evidence::ApiApcTargetStable;
    if ((fields.flags & identities) != identities || queue.headerPid != transfer.actorPid ||
        fields.actorCreationFileTime != transfer.actorCreationFileTime || fields.targetPid != transfer.targetPid ||
        fields.targetCreationFileTime != transfer.targetCreationFileTime || fields.targetTid != transfer.targetTid ||
        fields.targetThreadCreationFileTime != transfer.targetThreadCreationFileTime ||
        !fields.targetTid || fields.targetThreadCreationFileTime < fields.targetCreationFileTime ||
        fields.routineAddress != transfer.requestedRoutineAddress || !fields.enterQpc || fields.returnQpc < fields.enterQpc) {
        return {};
    }
    const auto& doc = execution.document; // 历史原生事件仍不转换成活控制对象。
    if (!IsNativeExecutionDocument(doc) || !IsString(doc, "projectId", scope.projectId) ||
        !IsString(doc, "sampleId", scope.sampleId)) {
        return {};
    }
    const auto* target = doc.find("target"); // 实际执行事件的进程与线程身份。
    const auto* thread = doc.find("thread");
    std::uint64_t processCreated = 0; // 事件所属进程的创建FILETIME。
    std::uint64_t threadCreated = 0; // 事件实际线程的创建FILETIME。
    std::uint64_t address = 0; // 原生指令起点，不用下一RIP冒充入口。
    if (!target || !thread || !NativeId(*target, "pid", transfer.targetPid) ||
        !NativeId(*thread, "tid", transfer.targetTid) ||
        !GetNumber(*target, "creationFileTime", processCreated) || processCreated != transfer.targetCreationFileTime ||
        !GetNumber(*thread, "creationFileTime", threadCreated) || threadCreated != transfer.targetThreadCreationFileTime ||
        !GetNumber(doc, "instructionAddress", address) || address != fields.routineAddress ||
        address < transfer.writtenAddress || address - transfer.writtenAddress >= transfer.writtenBytes) {
        return {};
    }
    NativeApcTransferAssociation result; // 仅全部匹配后发布同线程同入口的一致性候选。
    if (!GetString(doc, "observation", result.observation) ||
        (result.observation != "execution-enter-attempt" && result.observation != "instruction-completed")) {
        return {};
    }
    result.transfer = transfer;
    result.nativeSegmentOrdinal = nativeSegmentOrdinal;
    result.nativeRecordSequence = execution.end.lastSequence;
    result.nativeSha256 = execution.sha256;
    result.instructionAddress = address;
    std::uint64_t qpc = 0; // 仅保存原生时钟，目标线程可能在队列API返回前执行。
    if (GetNumber(doc, "observedQpc", qpc)) {
        result.observedQpc = qpc;
    }
    return result;
}

// 输入已核验的历史段及上下文原包，输出一致性候选；任何缺失身份或地址矛盾返回空。
std::optional<NativeContextTransferAssociation> AssociateNativeContextTransfer(const SampleScope& scope,
    const ApiContextTransferLink& transfer, const ArchivedGraphRecord& context,
    const ArchivedNativeExecution& execution, std::uint64_t nativeSegmentOrdinal)
{
    if (!HasArchivedApiLocation(scope, transfer.write) || !HasArchivedApiLocation(scope, transfer.context) ||
        !transfer.context.raw || transfer.context.raw->segmentOrdinal != context.segmentOrdinal ||
        transfer.context.raw->sequence != context.recordSequence || !context.apiContext ||
        context.apiFamily != "thread-context" || context.contextOutcome != Evidence::ApiContextOutcome::Accepted ||
        !nativeSegmentOrdinal || !execution.end.lastSequence || !IsHash(execution.sha256) ||
        !transfer.writtenAddress || !transfer.writtenBytes ||
        transfer.writtenBytes > UINT64_MAX - transfer.writtenAddress) {
        return {};
    }
    const auto& fields = *context.apiContext; // 请求快照，不能解释为执行时寄存器快照。
    constexpr auto required = Evidence::ApiContextActorIdentity | Evidence::ApiContextTargetIdentity |
        Evidence::ApiContextThreadIdentity | Evidence::ApiContextFlags | Evidence::ApiContextControlRegisters |
        Evidence::ApiContextTargetStable; // 精确线程身份和已读取的CONTROL请求缺一不可。
    if ((fields.flags & required) != required || context.headerPid != transfer.actorPid ||
        fields.actorCreationFileTime != transfer.actorCreationFileTime || fields.targetPid != transfer.targetPid ||
        fields.targetCreationFileTime != transfer.targetCreationFileTime || fields.targetTid != transfer.targetTid ||
        fields.targetThreadCreationFileTime != transfer.targetThreadCreationFileTime || !fields.targetTid ||
        fields.targetThreadCreationFileTime < fields.targetCreationFileTime ||
        fields.requestedIp != transfer.requestedIp || fields.requestedSp != transfer.requestedSp ||
        !Evidence::ApiContextHasMatchedControlRequest(fields) ||
        fields.contextArchitecture != transfer.contextArchitecture || fields.contextArchitecture != 64 ||
        (fields.contextFlags & 0x100001ull) != 0x100001ull ||
        !fields.enterQpc || fields.returnQpc < fields.enterQpc) {
        return {};
    }
    const auto& doc = execution.document; // 原生产品目前只输出AMD64执行观察，拒绝用x86请求混配。
    if (!IsNativeExecutionDocument(doc) || !IsString(doc, "projectId", scope.projectId) ||
        !IsString(doc, "sampleId", scope.sampleId)) {
        return {};
    }
    const auto* target = doc.find("target"); // 执行事件的进程身份。
    const auto* thread = doc.find("thread"); // 执行事件的线程身份。
    std::uint64_t processCreated = 0; // 原生进程创建FILETIME。
    std::uint64_t threadCreated = 0; // 原生实际线程创建FILETIME。
    std::uint64_t address = 0; // 实际指令起点，不采用下一RIP。
    if (!target || !thread || !NativeId(*target, "pid", transfer.targetPid) ||
        !NativeId(*thread, "tid", transfer.targetTid) ||
        !GetNumber(*target, "creationFileTime", processCreated) || processCreated != transfer.targetCreationFileTime ||
        !GetNumber(*thread, "creationFileTime", threadCreated) || threadCreated != transfer.targetThreadCreationFileTime ||
        !GetNumber(doc, "instructionAddress", address) || address != fields.requestedIp ||
        address < transfer.writtenAddress || address - transfer.writtenAddress >= transfer.writtenBytes) {
        return {};
    }
    NativeContextTransferAssociation result; // 只在全部坐标、请求及实际事件匹配后构造结果。
    if (!GetString(doc, "observation", result.observation) ||
        (result.observation != "execution-enter-attempt" && result.observation != "instruction-completed")) {
        return {};
    }
    result.transfer = transfer;
    result.nativeSegmentOrdinal = nativeSegmentOrdinal;
    result.nativeRecordSequence = execution.end.lastSequence;
    result.nativeSha256 = execution.sha256;
    result.instructionAddress = address;
    std::uint64_t qpc = 0; // 仅保留原生原始时钟，不要求晚于设置上下文返回。
    if (GetNumber(doc, "observedQpc", qpc)) {
        result.observedQpc = qpc;
    }
    return result;
}

// 将入口原协议统一为匹配所需值；AACR1单独保留EntryOnly，其它协议核对原返回。
std::optional<NativeExecutionRequest> ReadNativeExecutionRequest(const ArchivedGraphRecord& request)
{
    using namespace Evidence;
    if ((request.apiCategory != "thread" && !(request.apiCategory == "window" && request.apiWindowHook)) ||
        !request.headerPid || !*request.headerPid)
    {
        return {};
    }
    NativeExecutionRequest result; // 仅全部字段核对后发布，不能补造原包缺失值。
    result.actorPid = *request.headerPid;
    const auto identities = [&](const auto& fields) {
        // 三个协议的同名身份字段语义一致；有效位仍由各自分支核对。
        result.flags = fields.flags;
        result.actorCreationFileTime = fields.actorCreationFileTime;
        result.targetPid = static_cast<std::uint32_t>(fields.targetPid);
        result.targetCreationFileTime = fields.targetCreationFileTime;
        result.tid = static_cast<std::uint32_t>(fields.targetTid);
        result.threadCreationFileTime = fields.targetThreadCreationFileTime;
        result.enterQpc = fields.enterQpc;
        result.returnQpc = fields.returnQpc;
        return fields.targetPid <= UINT32_MAX && fields.targetTid <= UINT32_MAX;
    };
    if (request.apiWindowHook && request.apiFamily == "window-hook" && request.apiCategory == "window" &&
        (request.operation == "SetWindowsHookExW" || request.operation == "SetWindowsHookExA") && request.apiWindowHookSucceeded)
    {
        const auto& fields = *request.apiWindowHook;
        if ((fields.flags & kWindowHookExecution) != kWindowHookExecution || !SupportedWindowHook(fields.hookId) ||
            !fields.hookHandle || !fields.registrationOperationId || !request.apiSourceSession || !*request.apiSourceSession ||
            !identities(fields)) return {};
        result.kind = 7;
        result.operationId = fields.registrationOperationId;
        // Zero until matching the independent native LOAD_DLL binding; never use sourceProcedure here.
        result.requestedAddress = 0;
    }
    else if (request.apiInjection && request.apiFamily == "thread-create" &&
        (request.operation == "CreateThread" || request.operation == "CreateRemoteThread" || request.operation == "CreateRemoteThreadEx" ||
            request.operation == "NtCreateThread" || request.operation == "NtCreateThreadEx" || request.operation == "RtlCreateUserThread") &&
        request.apiOutcome == ApiInjectionOutcome::Succeeded)
    {
        const auto& fields = *request.apiInjection; // AAIP1成功创建后的实际线程身份。
        constexpr auto required = ApiInjectionActorIdentity | ApiInjectionTargetIdentity |
            ApiInjectionThreadIdentity | ApiInjectionTargetStable | ApiInjectionStartAddress;
        if (fields.operation != ApiInjectionOperation::ThreadCreate ||
            (fields.flags & required) != required || !identities(fields))
        {
            return {};
        }
        result.kind = 0;
        result.requestedAddress = fields.startAddress;
    }
    else if (request.apiApc && request.apiFamily == "apc-queue" &&
        // Ex与特殊APC走同一AAAP1身份和入口核验，不按入队成功推定已经投递。
        (request.operation == "QueueUserAPC" || request.operation == "QueueUserAPC2" ||
            request.operation == "NtQueueApcThread" || request.operation == "NtQueueApcThreadEx" ||
            request.operation == "NtQueueApcThreadEx2") &&
        request.apcOutcome == ApiApcQueueOutcome::Accepted)
    {
        const auto& fields = *request.apiApc; // AAAP1只证明队列接受，不证明投递。
        constexpr auto required = ApiApcActorIdentity | ApiApcTargetIdentity |
            ApiApcThreadIdentity | ApiApcRoutineAddress | ApiApcTargetStable;
        if (fields.operation != ApiApcOperation::Queue ||
            (fields.flags & required) != required || !identities(fields))
        {
            return {};
        }
        result.kind = 1;
        result.requestedAddress = fields.routineAddress;
    }
    else if (request.apiContext && request.apiFamily == "thread-context" &&
        (request.operation == "SetThreadContext" || request.operation == "NtSetContextThread") &&
        request.contextOutcome == ApiContextOutcome::Accepted)
    {
        const auto& fields = *request.apiContext; // 原生执行当前只支持AMD64，拒绝混用WOW64请求。
        constexpr auto required = ApiContextActorIdentity | ApiContextTargetIdentity |
            ApiContextThreadIdentity | ApiContextFlags | ApiContextControlRegisters | ApiContextTargetStable;
        if (fields.operation != ApiContextOperation::Set || (fields.flags & required) != required ||
            !ApiContextHasMatchedControlRequest(fields) ||
            fields.contextArchitecture != 64 || (fields.contextFlags & 0x100001ull) != 0x100001ull ||
            !identities(fields))
        {
            return {};
        }
        result.kind = 2;
        result.requestedAddress = fields.requestedIp;
    }
    else if (request.apiCallbackEntry && request.apiFamily == "callback-entry")
    {
        const auto& history = *request.apiCallbackEntry; // 已严格解码的两套来源；只有entry线程参与native匹配。
        const auto& fields = history.fields; // callback地址来自原用户入口，不是wrapper或注册API地址。
        if (request.operation != "CallbackPreEntry" || fields.architecture != 64 ||
            fields.currentPid != result.actorPid || !request.headerTid || fields.currentTid != *request.headerTid ||
            !history.sessionIdentity || fields.registrationSessionIdentity != history.sessionIdentity)
        {
            return {}; // 32位原包仍可显示完整详情，但不与当前AMD64原生执行混配。
        }
        result.kind = 6; // 只追加AACB1，kind5仍为AACR1。
        result.actorCreationFileTime = fields.currentProcessCreationFileTime;
        result.targetPid = result.actorPid;
        result.targetCreationFileTime = fields.currentProcessCreationFileTime;
        result.tid = static_cast<std::uint32_t>(fields.currentTid);
        result.threadCreationFileTime = fields.currentThreadCreationFileTime;
        result.requestedAddress = fields.callbackAddress;
        result.enterQpc = fields.enterQpc; // 零是合法原值，不补时钟或跨源比较顺序。
        result.operationId = fields.operationId;
        result.entryOnly = true; // 只证明wrapper即将调用callback；不存在原返回时点。
    }
    else if (request.apiContextRestore && request.apiFamily == "context-restore-request")
    {
        const auto& fields = *request.apiContextRestore; // 原请求只作用于包头所指当前强线程。
        constexpr auto required = ApiContextRestoreContextFlags | ApiContextRestoreControlRegisters |
            ApiContextRestoreEnterQpc; // 原CONTROL输入及进入QPC齐全才可与AMD64原生入口匹配。
        const bool operationMatches = // 导出与AACR1 operation必须相符，不按家族名吞入其它接口。
            (fields.operation == ApiContextRestoreOperation::NtContinue && request.operation == "NtContinue") ||
            (fields.operation == ApiContextRestoreOperation::RtlRestoreContext && request.operation == "RtlRestoreContext");
        if (!operationMatches || (fields.flags & required) != required ||
            fields.contextArchitecture != 64 || (fields.contextFlags & 0x00ff0000ull) != 0x00100000ull ||
            (fields.contextFlags & 0x100001ull) != 0x100001ull || !fields.inputContextAddress ||
            fields.currentPid >= UINT32_MAX || fields.currentPid != result.actorPid ||
            !request.headerTid || fields.currentTid != *request.headerTid ||
            !fields.currentTid || fields.currentTid >= UINT32_MAX || !fields.operationId || !fields.enterQpc)
        {
            return {}; // 不使用输入IP推断RtlRestoreContext最终IP，不把缺CONTROL或时点的请求补齐。
        }
        result.kind = 5;
        result.flags = fields.flags;
        // 该协议没有远程句柄；actor/target显式使用同一原current进程，不从地址或当前现场推断。
        result.actorCreationFileTime = fields.currentProcessCreationFileTime;
        result.targetPid = result.actorPid;
        result.targetCreationFileTime = fields.currentProcessCreationFileTime;
        result.tid = static_cast<std::uint32_t>(fields.currentTid);
        result.threadCreationFileTime = fields.currentThreadCreationFileTime;
        result.requestedAddress = fields.requestedIp;
        result.enterQpc = fields.enterQpc;
        result.operationId = fields.operationId;
        result.entryOnly = true; // 保留缺失returnQpc，不按进入时点合成返回。
    }
    else if (request.apiThreadResume && request.apiFamily == "thread-resume" &&
        (request.operation == "ResumeThread" || request.operation == "NtResumeThread") &&
        request.threadResumeOutcome == ApiThreadResumeOutcome::Succeeded)
    {
        const auto& fields = *request.apiThreadResume; // AATR1记录恢复前IP，不是设置请求或原生实际执行。
        constexpr auto required = ApiThreadResumeActorIdentity | ApiThreadResumeTargetIdentity |
            ApiThreadResumeThreadIdentity | ApiThreadResumeTargetStable | ApiThreadResumeControlIp |
            ApiThreadResumePreviousSuspendCount | ApiThreadResumeContextTargetMatched;
        if ((fields.flags & required) != required || !ApiThreadResumeHasMatchedControlIp(fields) || fields.contextArchitecture != 64 ||
            fields.previousSuspendCount != 1 || !identities(fields))
        {
            return {}; // 0为未挂起，>1仍有挂起，缺计数则未知；均不构造最后一次挂起释放的候选。
        }
        result.kind = 4;
        result.requestedAddress = fields.observedIp;
    }
    else
    {
        return {};
    }
    // 本地新线程与本地APC同样可进入已登记私有范围；仍逐项核验强实例，
    // 不把同一PID但创建代次矛盾的归档、或仅同页的地址当作本地接续。
    result.sameProcess = result.targetPid == result.actorPid;
    if (!result.actorCreationFileTime || !result.targetPid ||
        !result.targetCreationFileTime || !result.tid || !result.threadCreationFileTime ||
        (result.sameProcess && result.actorCreationFileTime != result.targetCreationFileTime) ||
        (request.operation == "CreateThread" && !result.sameProcess) ||
        result.threadCreationFileTime < result.targetCreationFileTime || (!result.requestedAddress && result.kind != 7) ||
        (!result.enterQpc && result.kind != 6) || (!result.entryOnly && result.returnQpc < result.enterQpc))
    {
        return {};
    }
    return result;
}

// 精确核对两条历史来源，不要求写入，也不把请求返回时点当作执行先后证明。
std::optional<NativeExecutionRequest> AssociateNativeExecutionRequest(const SampleScope& scope,
    const EvidenceRef& evidence, const ArchivedGraphRecord& request, std::string_view requestSha256,
    const ArchivedNativeExecution& execution, std::uint64_t nativeSegmentOrdinal)
{
    if (!HasArchivedApiLocation(scope, evidence) || !evidence.raw ||
        evidence.raw->segmentOrdinal != request.segmentOrdinal || evidence.raw->sequence != request.recordSequence ||
        !IsHash(requestSha256) || !nativeSegmentOrdinal || !execution.end.lastSequence || !IsHash(execution.sha256))
    {
        return {};
    }
    auto normalized = ReadNativeExecutionRequest(request); // 原协议独立返回和有效位核验。
    const auto& document = execution.document; // 已核验原生文档，不能转成活停点。
    if (!normalized || !IsNativeExecutionDocument(document) ||
        !IsString(document, "projectId", scope.projectId) || !IsString(document, "sampleId", scope.sampleId))
    {
        return {};
    }
    const auto* target = document.find("target"); // 原生观察的真实所属进程。
    const auto* thread = document.find("thread"); // 原生实际事件线程，非API包头TID。
    std::uint64_t processCreated = 0; // 原生进程创建FILETIME。
    std::uint64_t threadCreated = 0; // 原生线程创建FILETIME。
    std::uint64_t address = 0; // 真实指令起点，不采用完成后的下一RIP。
    std::string observation; // 原生观察阶段，保留进入尝试与单条完成的区别。
    if (normalized->kind == 7) {
        const auto& fields = *request.apiWindowHook;
        const auto* hook = document.find("windowHook");
        const auto* binding = document.find("binding");
        const auto* event = document.find("event");
        std::uint64_t base = 0, rva = 0, span = 0, width = 0, serial = 0, sourceCreated = 0, sourceSession = 0;
        std::uint64_t operation = 0, hookId = 0, loadSerial = 0;
        std::string hash, session, epoch, backend, bindingId;
        std::shared_ptr<const ks::cli::behavior_analysis::control::NativeImageLoadEvidence> loader;
        if (!hook || !ValidateNativeWindowHookExtension(document) || !binding || !event ||
            !request.headerTid || !NativeId(*hook, "sourcePid", normalized->actorPid) ||
            !NativeId(*hook, "sourceTid", *request.headerTid) ||
            !GetNumber(*hook, "sourceCreationFileTime", sourceCreated) || sourceCreated != normalized->actorCreationFileTime ||
            !GetNumber(*hook, "sourceSession", sourceSession) || sourceSession != *request.apiSourceSession ||
            !GetNumber(*hook, "operationId", operation) || operation != fields.registrationOperationId ||
            !NativeEntryUnsigned(*hook, "hookId", hookId) || hookId != fields.hookId ||
            !GetNumber(*hook, "loadEventSerial", loadSerial) ||
            !IsString(document, "observation", "execution-enter-attempt") ||
            !GetString(document, "sessionId", session) || session.empty() || !GetString(document, "epoch", epoch) || epoch.empty() ||
            !GetString(*event, "backendInstanceId", backend) || backend.empty() || !GetNumber(*event, "serial", serial) || !serial ||
            !GetString(*binding, "requestId", bindingId) || bindingId.empty() ||
            !GetNumber(*binding, "moduleBase", base) || !base || !GetNumber(*binding, "rva", rva) || rva != fields.rva ||
            !GetNumber(*binding, "rangeBytes", span) || span || !NativeEntryUnsigned(*binding, "writeWatchBytes", width) || width ||
            !GetString(*binding, "imageSha256", hash) || hash != fields.imageSha256.data() ||
            rva > UINT64_MAX - base || !GetNumber(*binding, "address", address) || address != base + rva ||
            !ValidateNativeImageLoadExtension(document, false, &loader) || !loader || !loader->JournalComplete()) return {};
        const auto& owner = loader->Identity();
        if (owner.owner.sampleId != scope.sampleId || owner.owner.sessionId != session || owner.owner.epoch != epoch ||
            owner.owner.backendInstanceId != backend || owner.pid != normalized->targetPid ||
            owner.creationFileTime != normalized->targetCreationFileTime) return {};
        const auto load = loader->ObservedLoadAt(base);
        namespace n = ks::cli::behavior_analysis::control;
        if (!load || load->state != n::NativeImageLoadRecordState::EligibleInObservedStream ||
            load->load.kind != n::NativeImageLoadKind::ModuleLoad || load->load.debugEventCode != LOAD_DLL_DEBUG_EVENT ||
            load->load.file != n::NativeImageLoadFile::PresentInOriginalEvent ||
            load->load.source.event.backendInstanceId != backend || !load->load.source.event.serial ||
            load->load.source.event.serial != loadSerial || load->load.source.event.serial >= serial) return {};
        normalized->requestedAddress = address;
    }
    if (!target || !thread || !NativeId(*target, "pid", normalized->targetPid) ||
        !NativeId(*thread, "tid", normalized->tid) ||
        !GetNumber(*target, "creationFileTime", processCreated) || processCreated != normalized->targetCreationFileTime ||
        !GetNumber(*thread, "creationFileTime", threadCreated) || threadCreated != normalized->threadCreationFileTime ||
        !GetNumber(document, "instructionAddress", address) || address != normalized->requestedAddress ||
        !GetString(document, "observation", observation) ||
        (observation != "execution-enter-attempt" && observation != "instruction-completed"))
    {
        return {};
    }
    return normalized;
}

} // namespace Ksword::BehaviorAnalysis::Detection
