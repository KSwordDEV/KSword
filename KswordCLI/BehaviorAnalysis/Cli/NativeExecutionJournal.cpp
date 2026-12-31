#include "NativeExecutionJournal.h"
#include "../Project/NativeImageStoreDocument.h"

#include "../Project/ProjectStorage.h"
#include "../Project/SampleImageDefinition.h"
#include "../../../shared/evidence/NativeStackHistoricalProjection.h"

#include <algorithm>
#include <charconv>
#include <filesystem>
#include <new>
#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
namespace project = Ksword::BehaviorAnalysis;
namespace storage = project::ProjectStorage;
using V = JsonValue;

V Text(std::string_view value) { return V::makeString(std::string(value)); }
V Count(std::uint64_t value) { return Text(std::to_string(value)); }

V Boundary(const std::optional<archive::RawEvidenceBoundary>& value)
{
    return value ? V::makeObject({{"byteOffset", Count(value->byteOffset)},
        {"blockOrdinal", Count(value->blockOrdinal)}, {"lastSequence", Count(value->lastSequence)}}) : V::makeNull();
}

V Issue(const project::ProjectResult& status)
{
    return status ? V::makeNull() : V::makeObject({{"errorId", Text(project::ProjectErrorName(status.error))},
        {"stage", Text(status.detail)}, {"win32Error", V::makeUInt(status.nativeError)}});
}

NativeExecutionSaveReply Invalid(const char* id, const char* message)
{
    return {false, FaultJson({id, message, std::nullopt, 1, "cli", 0, "native-execution-save"})};
}

// 枚举实际固定目录，不能因中间缺段把更后的既有证据当作可覆盖的空档。
project::ProjectResult ExistingOrdinals(const std::wstring& path, std::string_view sample,
    std::wstring_view lane, std::uint64_t& count)
{
    auto rootPath = std::filesystem::path(path);
    const auto leaf = rootPath.filename().wstring();
    if (CompareStringOrdinal(leaf.c_str(), -1, L"project.ksaproj", -1, TRUE) == CSTR_EQUAL) {
        rootPath = rootPath.parent_path();
        if (rootPath.empty()) rootPath = L".";
    }
    storage::Directory root, raw;
    if (const auto status = storage::OpenRoot(rootPath.wstring(), false, false, root); !status) return status;
    const auto opened = storage::OpenDirectory(root, {L"samples", storage::WideAscii(sample), lane}, raw);
    if (opened.error == project::ProjectError::NotFound) return {};
    if (!opened) return opened;
    std::error_code error;
    std::uint64_t maximum = 0;
    std::filesystem::directory_iterator entry(raw.path, error), end;
    if (error) return storage::WinFailure("nativeExecutionDirectory", static_cast<DWORD>(error.value()));
    for (; entry != end; entry.increment(error)) {
        if (error) return storage::WinFailure("nativeExecutionDirectory", static_cast<DWORD>(error.value()));
        const auto name = entry->path().filename().wstring();
        if (name.size() != 27 || name.substr(20) != L".ksaseg")
            return storage::Failure(project::ProjectError::RecoveryRequired, "nativeExecutionSegmentName");
        std::uint64_t ordinal = 0;
        for (std::size_t index = 0; index < 20; ++index) {
            const auto digit = name[index];
            if (digit < L'0' || digit > L'9' || ordinal > (UINT64_MAX - (digit - L'0')) / 10)
                return storage::Failure(project::ProjectError::RecoveryRequired, "nativeExecutionSegmentName");
            ordinal = ordinal * 10 + (digit - L'0');
        }
        if (!ordinal || count == UINT64_MAX)
            return storage::Failure(project::ProjectError::LimitExceeded, "nativeExecutionSegmentCount");
        maximum = (std::max)(maximum, ordinal);
        ++count;
    }
    if (error) return storage::WinFailure("nativeExecutionDirectory", static_cast<DWORD>(error.value()));
    // 固定长度规范文件名一一对应段号；count==max 当且仅当从1起无缺口。
    return count == maximum ? project::ProjectResult{} :
        storage::Failure(project::ProjectError::RecoveryRequired, "nativeExecutionSegmentGap");
}
} // namespace

project::ProjectResult InspectNativeJournalLane(const std::wstring& path, std::string_view sample,
    std::wstring_view lane, std::uint64_t& count)
{
    count = 0;
    if (lane != L"raw-native" && lane != L"raw-memory")
        return storage::Failure(project::ProjectError::InvalidArgument, "nativeJournalLane");
    return ExistingOrdinals(path, sample, lane, count);
}

project::ProjectResult ReadNativeExecutionChain(const project::ProjectDocument& document,
    std::string_view sample, std::uint64_t ordinal, project::ArchivedNativeExecution& out,
    JsonValue* stackReplay, const project::Detection::StackBehaviorRuleDatabase* currentRules)
try {
    out = {};
    if (stackReplay) *stackReplay = {}; // 失败不沿用上一次调用的成功派生状态。
    if (!ordinal)
        return storage::Failure(project::ProjectError::InvalidArgument, "nativeExecutionOrdinal");
    std::optional<std::uint64_t> previous = 0;
    Ksword::Evidence::NativeStackHistoricalProjection stackHistory; // 同一原循环按owner从首段重放。
    for (std::uint64_t index = 1;; ++index) {
        if (const auto status = project::ReadNativeExecution(document, sample, index, previous, out); !status) {
            out = {};
            return status;
        }
        JsonValue projected; // 本段SHA已核验，只消费内存正文，不另读文件。
        if (!stackHistory.Consume(out, index, projected, index == ordinal ? currentRules : nullptr))
        {
            out = {};
            if (stackReplay) *stackReplay = std::move(projected);
            return storage::Failure(project::ProjectError::Corrupt, "nativeStackOrderedReplay");
        }
        previous = out.end.lastSequence;
        if (index == ordinal)
        {
            if (stackReplay) *stackReplay = std::move(projected);
            break;
        }
    }
    return {};
}
catch (const std::bad_alloc&) {
    out = {};
    return storage::Failure(project::ProjectError::LimitExceeded, "nativeExecutionReadResource", ERROR_NOT_ENOUGH_MEMORY);
}
catch (const std::length_error&) {
    out = {};
    return storage::Failure(project::ProjectError::LimitExceeded, "nativeExecutionReadCapacity", ERROR_NOT_ENOUGH_MEMORY);
}

project::ProjectResult NativeExecutionJournal::Open(const std::wstring& path, std::string_view sampleId)
try {
    exceptions_.Initialize(); // 本轮writer入口只加载一次栈规则，后续Describe不读包。
    if (const auto status = project_.Open(path, project::ProjectAccess::ReadWrite); !status) return status;
    if (const auto status = project_.FreezeLocalSamplingEnvironment(); !status) return status; // 本writer冻结一次，追加也不借旧sample。
    if (sampleId.empty()) {
        project::SampleInfo sample;
        const auto revision = project_.Info()->revisionId;
        if (const auto status = project_.CreateSample("Native execution evidence", sample, revision,
            project_.FrozenSamplingEnvironment()); !status) return status;
        sampleId_ = sample.sampleId;
    } else {
        project::SampleRecord sample;
        if (const auto status = project_.ReadSample(sampleId, sample); !status) return status;
        sampleId_ = sample.info.sampleId;
    }
    std::uint64_t count = 0;
    if (const auto status = InspectNativeJournalLane(path, sampleId_, L"raw-native", count); !status) return status;
    if (count == UINT64_MAX)
        return storage::Failure(project::ProjectError::LimitExceeded, "nativeExecutionOrdinalOverflow");
    for (std::uint64_t ordinal = 1; ordinal <= count; ++ordinal) {
        project::ArchivedNativeExecution checked;
        if (const auto status = project::ReadNativeExecution(project_, sampleId_, ordinal, previousSequence_, checked); !status)
            return status;
        previousSequence_ = checked.end.lastSequence;
        ++nextOrdinal_;
    }
    return memory_.Open(project_, path, sampleId_);
}
catch (const std::bad_alloc&) {
    return storage::Failure(project::ProjectError::LimitExceeded, "nativeExecutionOpenResource", ERROR_NOT_ENOUGH_MEMORY);
}
catch (const std::length_error&) {
    return storage::Failure(project::ProjectError::LimitExceeded, "nativeExecutionOpenCapacity", ERROR_NOT_ENOUGH_MEMORY);
}

V NativeExecutionJournal::Describe() const
{
    return V::makeObject({{"projectId", Text(project_.Info()->projectId)}, {"sampleId", Text(sampleId_)},
        {"breakpointDefinitionId", definitionId_.empty() ? V::makeNull() : Text(definitionId_)},
        {"stream", Text("raw-native")}, {"nextOrdinal", Count(nextOrdinal_)},
        {"sessionSaveLimit", V::makeNull()}, {"writerLeaseHeld", V::makeBool(true)},
        {"resourceFailure", V::makeBool(resourceFailure_)},
        {"memoryArchive", memory_.Describe()}, {"apiCleanup", DescribeApiCleanup()},
        {"exceptionArchive", exceptions_.Describe()},
        {"selectedStackArchive", V::makeObject({{"pending", V::makeBool(bool(selectedPending_))},
            {"failed", V::makeBool(selectedArchiveFailed_)}, {"incomplete", V::makeBool(selectedIncomplete_)},
            {"lossArchived", V::makeBool(selectedLossArchived_)}, {"error", Issue(selectedStatus_)},
            {"ordinal", Count(selectedReceipt_.ordinal)}, {"verified", V::makeBool(selectedReceipt_.verified)},
            {"sha256", Text(selectedReceipt_.sha256)}, {"flushed", Boundary(selectedReceipt_.raw.flushed)}})},
        {"selectedStackEvidenceArchive", V::makeObject({{"pending", V::makeBool(bool(selectedEvidencePending_))},
            {"waitingForAnchor", V::makeBool(selectedEvidenceWaitingForAnchor_)},
            {"failed", V::makeBool(selectedEvidenceFailed_)}, {"incomplete", V::makeBool(selectedEvidenceIncomplete_)},
            {"error", Issue(selectedEvidenceStatus_)}, {"records", V::makeArray(selectedEvidenceDelivered_)}})}});
}

// 同一CLI线程、原writer和原owner排空；不与execution-save共用事件去重表。
bool NativeExecutionJournal::DrainExceptions(control::NativeDebugOwner& owner, bool retry, bool retired)
{
    if ((selectedPending_ || selectedEvidencePending_) && !DrainSelectedStack(owner)) return false;
    if (!exceptions_.Drain(&project_, sampleId_, nextOrdinal_, previousSequence_, owner, retry, retired,
        failedWrite_.has_value() || resourceFailure_ || selectedArchiveFailed_ || bool(selectedPending_) ||
            selectedEvidenceFailed_ || bool(selectedEvidencePending_))) return false;
    return DrainSelectedStack(owner);
}

bool NativeExecutionJournal::DrainSelectedStack(control::NativeDebugOwner& owner) {
    try {
        if (selectedArchiveFailed_ || selectedEvidenceFailed_ || failedWrite_ || resourceFailure_) return false;
        if (selectedEvidencePending_ && !DrainSelectedStackEvidence(owner)) return false;
        for (;;) {
            const auto batch = owner.ReadSelectedStackRecords();
            selectedIncomplete_ = selectedIncomplete_ || batch.incomplete;
            if (batch.records.empty()) return DrainSelectedStackEvidence(owner) && !selectedPending_ && (!selectedIncomplete_ || selectedLossArchived_);
            const auto record = batch.records.front();
            if (record->owner.sampleId != sampleId_) {
                selectedStatus_ = storage::Failure(project::ProjectError::InvalidArgument, "selectedStackArchiveOwnerMismatch");
                selectedArchiveFailed_ = true; return false;
            }
            if (!selectedPending_) {
                selectedPending_ = record; selectedReceipt_ = {}; selectedChainAdvanced_ = false;
            } else if (selectedPending_ != record) {
                selectedStatus_ = storage::Failure(project::ProjectError::RecoveryRequired, "selectedStackArchiveHeadChanged");
                selectedArchiveFailed_ = true; return false;
            }
            if (!selectedReceipt_.verified) {
                if (nextOrdinal_ == UINT64_MAX) {
                    selectedStatus_ = storage::Failure(project::ProjectError::LimitExceeded, "selectedStackArchiveOrdinalOverflow");
                    selectedArchiveFailed_ = true; return false;
                }
                selectedStatus_ = project::WriteNativeSelectedStackRecord(project_, nextOrdinal_, previousSequence_, *record, selectedReceipt_);
                if (!selectedStatus_ || !selectedReceipt_.verified || !selectedReceipt_.raw.flushed) {
                    selectedArchiveFailed_ = true; return false; // 坏尾不重写，不让execution-save占号。
                }
            }
            if (!selectedChainAdvanced_) {
                previousSequence_ = selectedReceipt_.raw.flushed->lastSequence; ++nextOrdinal_; selectedChainAdvanced_ = true;
                selectedArchivedSequence_ = record->sequence;
            }
            const auto& end = *selectedReceipt_.raw.flushed;
            const control::NativeSelectedStackAckLocation location{selectedReceipt_.ordinal, end.byteOffset, end.blockOrdinal,
                end.lastSequence, selectedReceipt_.sha256};
            const auto ack = owner.AcknowledgeSelectedStackRecord(*record, location);
            if (!ack.accepted || !ack.recorded) {
                selectedStatus_ = storage::Failure(project::ProjectError::RecoveryRequired, "selectedStackExactAck");
                (void)DrainSelectedStackEvidence(owner); // 失败ACK正文也沿原writer保留，原段不重复追加。
                return false;
            }
            selectedStatus_ = {};
            if (record->streamLoss) selectedLossArchived_ = true;
            selectedPending_.reset(); // ACK失败保留同段回执，下次只重试ACK。
        }
    } catch (...) {
        selectedArchiveFailed_ = true;
        selectedStatus_ = storage::Failure(project::ProjectError::LimitExceeded, "selectedStackArchiveResource", ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
}

bool NativeExecutionJournal::DrainSelectedStackEvidence(control::NativeDebugOwner& owner) {
    try {
        if (selectedEvidenceFailed_ || failedWrite_ || resourceFailure_) return false;
        for (;;) {
            const auto batch = owner.ReadSelectedStackEvidence();
            selectedEvidenceIncomplete_ = selectedEvidenceIncomplete_ || batch.incomplete;
            selectedEvidenceWaitingForAnchor_ = false;
            if (batch.records.empty()) return !selectedEvidencePending_ && !selectedEvidenceIncomplete_;
            const auto record = batch.records.front();
            if (record->anchor.sequence > selectedArchivedSequence_) {
                // owner可在两次读队列之间主动退役；下一轮先保存原retire，不能让恢复记录抢先。
                selectedEvidenceWaitingForAnchor_ = true; return false;
            }
            if (record->anchor.owner.sampleId != sampleId_) {
                selectedEvidenceStatus_ = storage::Failure(project::ProjectError::InvalidArgument, "selectedStackEvidenceOwnerMismatch");
                selectedEvidenceFailed_ = true; return false;
            }
            if (!selectedEvidencePending_) {
                selectedEvidencePending_ = record; selectedEvidenceReceipt_ = {}; selectedEvidenceAdvanced_ = false;
            } else if (selectedEvidencePending_ != record) {
                selectedEvidenceStatus_ = storage::Failure(project::ProjectError::RecoveryRequired, "selectedStackEvidenceHeadChanged");
                return false;
            }
            if (!selectedEvidenceReceipt_.verified) {
                if (nextOrdinal_ == UINT64_MAX) {
                    selectedEvidenceFailed_ = true;
                    selectedEvidenceStatus_ = storage::Failure(project::ProjectError::LimitExceeded, "selectedStackEvidenceOrdinalOverflow"); return false;
                }
                selectedEvidenceStatus_ = project::WriteNativeSelectedStackEvidence(project_, nextOrdinal_, previousSequence_, *record, selectedEvidenceReceipt_);
                if (!selectedEvidenceStatus_ || !selectedEvidenceReceipt_.verified || !selectedEvidenceReceipt_.raw.flushed) {
                    selectedEvidenceFailed_ = true; return false;
                }
            }
            if (!selectedEvidenceAdvanced_) {
                previousSequence_ = selectedEvidenceReceipt_.raw.flushed->lastSequence; ++nextOrdinal_; selectedEvidenceAdvanced_ = true;
            }
            // 投影分配先于删除owner队首；失败重试仍使用同段严格回执，不重复写档。
            auto delivered = V::makeObject({{"record", project::NativeSelectedStackEvidenceDocument(project_.Info()->projectId, *record)},
                {"ordinal", Count(selectedEvidenceReceipt_.ordinal)}, {"sha256", Text(selectedEvidenceReceipt_.sha256)},
                {"flushed", Boundary(selectedEvidenceReceipt_.raw.flushed)}});
            selectedEvidenceDelivered_.push_back(std::move(delivered));
            if (!owner.AcknowledgeSelectedStackEvidence(record->anchor.owner, record->sequence)) {
                selectedEvidenceDelivered_.pop_back();
                selectedEvidenceStatus_ = storage::Failure(project::ProjectError::RecoveryRequired, "selectedStackEvidenceExactDelivery"); return false;
            }
            selectedEvidenceStatus_ = {}; selectedEvidencePending_.reset();
        }
    } catch (...) {
        selectedEvidenceStatus_ = storage::Failure(project::ProjectError::LimitExceeded, "selectedStackEvidenceArchiveResource", ERROR_NOT_ENOUGH_MEMORY);
        // 已刷盘段仍在缓存；异常不允许另一个事务占用当前物理游标。
        selectedEvidenceFailed_ = true; return false;
    }
}

// 从原sample的冻结配置查找定义，明确限制当前已支持的RVA入口，不把调试符号当PE导出。
project::ProjectResult NativeExecutionJournal::ResolveImageDefinition(std::string_view definitionId,
    const std::wstring& modulePath, std::uint32_t& rva, std::optional<std::string>& imageSha256,
    std::optional<project::BreakpointCondition>& condition)
{
    if (const auto status = project::ResolveSampleImageDefinition(project_, sampleId_, definitionId, modulePath,
        rva, &imageSha256, &condition); !status)
    {
        return status;
    }
    definitionId_ = definitionId; // 仅登记已真正解析到的冻结定义身份。
    return {};
}

NativeSessionApiReply NativeExecutionJournal::CaptureApi(const Request& request, bool jsonl,
    const control::OwnerIdentity& identity, control::NativeDebugOwner& owner, const std::atomic_bool& cancel)
{
    // 不另开writer；API错误或部分结果不改动执行/内存lane的游标及失败回执。
    auto retained = std::make_shared<project::NativeBoundApiResult>(); // 业务启动前分配持久槽，之后JSON异常不丢原会话。
    apiCaptures_.push_back(retained);
    return CaptureNativeSessionApi(project_, sampleId_, request, jsonl, identity, owner, *retained, cancel);
}

// 输入为既有关闭动作；每个未清原会话只尝试一次，不创建新采集。
bool NativeExecutionJournal::RetryApiCleanup()
{
    apiCleanupException_ = nullptr; // 本次显式恢复的异常与首次采集结果分开。
    for (const auto& capture : apiCaptures_)
    {
        try
        {
            if (!capture->receipt.CleanupComplete())
            {
                capture->receipt.RetryCleanup(); // API、ETW、网络及接管分别恢复，成功不覆盖首次回执。
            }
        }
        catch (...)
        {
            if (!apiCleanupException_)
            {
                apiCleanupException_ = std::current_exception(); // 继续其它原会话，状态正文明确报告本次异常。
            }
        }
    }
    return ApiCleanupComplete();
}

// 无输入；全部已接纳API会话的原缓存确认完成才允许关闭writer。
bool NativeExecutionJournal::ApiCleanupComplete() const
{
    for (const auto& capture : apiCaptures_)
    {
        if (!capture->receipt.CleanupComplete())
        {
            return false; // 配套来源未清不能借API成功归还writer。
        }
    }
    return true;
}

// 无输入；输出用于status/quit的同源恢复文档，不读取归档也不重新查询进程。
V NativeExecutionJournal::DescribeApiCleanup() const
{
    Ksword::Evidence::JsonArray states; // 每个原采集会话一份当前恢复快照。
    for (const auto& capture : apiCaptures_)
    {
        states.push_back(capture->receipt.CleanupJson()); // 同一原receipt全部来源的当前责任。
    }
    return V::makeObject({{"complete", V::makeBool(ApiCleanupComplete())},
        {"exceptionPending", V::makeBool(apiCleanupException_ != nullptr)},
        {"sessions", V::makeArray(std::move(states))}});
}

NativeExecutionSaveReply NativeExecutionJournal::Save(const Request& request, bool jsonl,
    const control::OwnerIdentity& identity, control::NativeDebugOwner& owner)
{
    bool writeStarted = false;
try {
    if (resourceFailure_)
        return Invalid("execution-save-resource-failed", "A native execution allocation failed; appending is blocked and the original writer is retained");
    if (!DrainExceptions(owner) || !ExceptionsComplete())
    {
        return {false, exceptions_.Describe()}; // 待确认异常事务不得被执行保存占号。
    }
    std::string stop, revision;
    if (jsonl) {
        const auto* params = request.params.asObject();
        const auto* expected = request.expected ? request.expected->asObject() : nullptr;
        const auto* stopField = request.expected ? request.expected->find("stopId") : nullptr;
        const auto* revisionField = request.expected ? request.expected->find("stateRevision") : nullptr;
        if (!request.session || request.session->id != identity.sessionId || request.session->epoch != identity.epoch ||
            !params || !params->empty() || !expected || expected->size() != 2 || !stopField || !revisionField ||
            !stopField->tryGetString(stop) || !revisionField->tryGetString(revision))
            return Invalid("invalid-execution-save", "Save requires the current session, empty params and expected stopId/stateRevision");
    } else {
        const auto* args = request.params.asArray();
        if (request.expected || !args || args->size() != 2 || !(*args)[0].tryGetString(stop) || !(*args)[1].tryGetString(revision))
            return Invalid("invalid-execution-save", "Usage: execution-save STOP_ID STATE_REVISION");
    }
    std::uint64_t expectedRevision = 0;
    const auto parsed = std::from_chars(revision.data(), revision.data() + revision.size(), expectedRevision);
    if (stop.empty() || stop.size() > kRequestIdBytes || !expectedRevision || parsed.ec != std::errc{} ||
        parsed.ptr != revision.data() + revision.size() || revision != std::to_string(expectedRevision))
        return Invalid("invalid-execution-save", "Invalid stopId or canonical revision");

    // 不采用上一轮投影或外来文档；Query 与保存均由当前串行控制线程发起。
    const auto state = owner.Query();
    const auto observed = control::NativeExecutionFromOwnedStop(state);
    const auto write = control::NativeImageWriteFromOwnedStop(state);
    if (!observed && !write)
        return Invalid("stale-execution-stop", "Query a current owned execution or image page write stop before saving");
    const auto& event = write ? write->event : observed->event;
    const auto& stopId = write ? write->stopId : observed->stopId;
    const auto stateRevision = write ? write->stateRevision : observed->stateRevision;
    if (stopId != stop || stateRevision != expectedRevision || identity.sampleId != sampleId_ ||
        event.backendInstanceId != identity.backendInstanceId)
        return Invalid("stale-execution-stop", "Query a current owned execution or image page write stop before saving");
    // 写前和写后具有独立event/stop；相同write.sequence不合并两次真实观察。
    if (const auto found = saved_.find(event.serial); found != saved_.end()) return {true, found->second};
    if (failedWrite_) return {false, *failedWrite_};
    if (nextOrdinal_ == UINT64_MAX)
        return Invalid("execution-save-ordinal-exhausted", "The next native execution ordinal cannot be advanced without uint64 overflow");

    project::ProjectNativeExecutionReceipt receipt;
    writeStarted = true; // 此后资源异常可能发生于已落盘但回执尚未保存时，必须锁住原lane。
    const auto written = project::WriteNativeExecution(project_, identity, nextOrdinal_, previousSequence_, state, receipt);
    auto report = V::makeObject({{"projectId", Text(project_.Info()->projectId)}, {"sampleId", Text(sampleId_)},
        {"stream", Text("raw-native")}, {"ordinal", Count(nextOrdinal_)}, {"segmentVerified", V::makeBool(receipt.verified)},
        {"sha256", receipt.sha256.empty() ? V::makeNull() : Text(receipt.sha256)},
        {"documentKind", Text(write ? "native-image-write-v1" : "native-execution-v5")},
        {"observation", Text(write ? (write->write.completed ? "image-page-write-completed" : "image-page-write-before") :
            observed->kind == control::NativeExecutionKind::InstructionCompleted ? "instruction-completed" : "execution-enter-attempt")},
        {"imageWrite", write ? project::NativeImageWriteObservationDocument(write->binding.imageWrite) : V::makeNull()},
        {"imageContentExecution", observed && observed->imageContentExecution ?
            project::NativeImageContentExecutionDocument(*observed->imageContentExecution) : V::makeNull()},
        {"event", V::makeObject({{"backendInstanceId", Text(event.backendInstanceId)}, {"serial", Count(event.serial)}})},
        {"stopId", Text(stop)}, {"stateRevision", Count(expectedRevision)},
        {"raw", V::makeObject({{"written", Boundary(receipt.raw.written)}, {"flushed", Boundary(receipt.raw.flushed)},
            {"status", V::makeUInt(static_cast<unsigned>(receipt.raw.result.status))},
            {"issue", V::makeUInt(static_cast<unsigned>(receipt.raw.result.error.issue))},
            {"errorOffset", Count(receipt.raw.result.error.offset)},
            {"win32Error", V::makeUInt(receipt.raw.result.error.win32Error)},
            {"inputIssue", V::makeUInt(static_cast<unsigned>(receipt.raw.inputIssue))},
            {"rejectedInput", receipt.raw.rejectedInput ? Count(*receipt.raw.rejectedInput) : V::makeNull()}})},
        {"error", Issue(written)}, {"appendBlocked", V::makeBool(!written)}});
    if (!written) {
        failedWrite_ = report; // 失败不跳段、不重写；保留首次真实写入与刷盘回执。
        return {false, std::move(report)};
    }
    previousSequence_ = receipt.raw.flushed->lastSequence;
    ++nextOrdinal_;
    saved_.emplace(event.serial, report);
    return {true, std::move(report)};
}
catch (const std::bad_alloc&) {
    resourceFailure_ = resourceFailure_ || writeStarted;
    return Invalid("execution-save-resource-failed", resourceFailure_ ?
        "Native execution allocation failed after write started; appending is blocked and the original writer is retained" :
        "Native execution allocation failed before archive write started");
}
catch (const std::length_error&) {
    resourceFailure_ = resourceFailure_ || writeStarted;
    return Invalid("execution-save-capacity-failed", resourceFailure_ ?
        "Native execution container capacity was exceeded after write started; appending is blocked and the original writer is retained" :
        "Native execution container capacity was exceeded before archive write started");
}
}
} // namespace ks::cli::behavior_analysis
