#include "NativeExceptionQueue.h"
#include "NativeImageWriteContinuity.h"
#include "NativeImageContentExecution.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <limits>
#include <new>
#include <stdexcept>

namespace ks::cli::behavior_analysis::control {
namespace {
bool ImageFailureIdentity(std::string_view value) noexcept
{
    if (value.size() != 36 || value == "00000000-0000-0000-0000-000000000000") return false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        const char c = value[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) { if (c != '-') return false; }
        else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

bool ImageReadPrefix(const NativeImageEntryRead& read) noexcept
{
    constexpr std::uint64_t userEnd = 0x0000800000000000ULL;
    if (!read.attempted || !read.address || read.address >= userEnd || !read.requestedBytes || read.requestedBytes > 16 ||
        read.requestedBytes > userEnd - read.address || read.transferredBytes > read.requestedBytes ||
        read.bytes.size() != read.transferredBytes || (read.succeeded && read.nativeError)) return false;
    const bool complete = read.qpcFrequency && read.beginQpc && read.endQpc;
    const bool reversed = read.beginQpc && read.endQpc && *read.endQpc < *read.beginQpc;
    if ((read.qpcFrequency && !*read.qpcFrequency) || (read.beginQpc && !*read.beginQpc) || (read.endQpc && !*read.endQpc)) return false;
    const bool clock = read.clock == NativeImageEntryReadClock::Observed ? complete && !reversed :
        read.clock == NativeImageEntryReadClock::Unavailable ? !complete && !reversed :
        read.clock == NativeImageEntryReadClock::Unordered && reversed;
    if (!clock) return false;
    if (read.initialImageWindow) {
        const auto& window = *read.initialImageWindow;
        if (!window.regionBase || window.regionBase >= userEnd || !window.regionBytes ||
            window.regionBytes > userEnd - window.regionBase || read.address < window.regionBase ||
            read.address - window.regionBase >= window.regionBytes) return false;
        const auto remaining = window.regionBytes - (read.address - window.regionBase);
        if (read.requestedBytes != (remaining < 16 ? remaining : 16)) return false;
    }
    return true;
}
} // namespace

// 计数仅在真实发生对应动作时增加；字段用尽保留饱和值和独立溢出标志。
void NativeExceptionQueue::Increment(std::uint64_t& count) noexcept
{
    if (count == (std::numeric_limits<std::uint64_t>::max)())
    {
        coverage_.counterOverflow = true;
        return;
    }
    ++count;
}

// 队列节点无法准备时仍保留首个缺口，不通过分配错误字符串来记录分配失败。
void NativeExceptionQueue::Missing(std::uint64_t event, bool continuation, std::uint32_t error) noexcept
{
    Increment(continuation ? coverage_.missingContinuations : coverage_.missingObservations);
    if (!coverage_.firstMissingEvent)
    {
        coverage_.firstMissingEvent = event;
        coverage_.firstError = error;
    }
}

// 仅在对应节点已预留时消耗单调序号；真实字段耗尽不创建重复或回绕的键。
bool NativeExceptionQueue::AssignSequence(NativeExceptionRecord& record) noexcept
{
    if (sequence_ == (std::numeric_limits<std::uint64_t>::max)())
    {
        coverage_.counterOverflow = true;
        return false;
    }
    record.key.sequence = ++sequence_;
    Increment(coverage_.queuedRecords);
    return true;
}

// 在Receive的同一冻结事件中复制事实；之前的未ACK记录与当前事件分别持有不可变正文。
void NativeExceptionQueue::Observe(const OwnerIdentity& owner, std::string_view processInstanceId,
    std::uint64_t processCreationTime, const NativePendingEvent& event,
    std::shared_ptr<const NativeStopStack> stack, std::uint32_t stackCaptureError,
    std::optional<std::uint64_t> observedQpc, std::uint64_t qpcFrequency,
    std::shared_ptr<const NativeProcessMitigationSnapshot> processMitigations) noexcept
{
    active_.reset(); // 事件准备失败不能让新Continue错误引用上一个异常。
    activeObservation_.reset();
    Increment(coverage_.observedEvents);
    try
    {
        auto snapshot = std::make_shared<NativeExceptionSnapshot>(); // 本次事实及同事件栈的唯一拥有对象。
        snapshot->owner = owner;
        snapshot->processInstanceId = processInstanceId;
        snapshot->processCreationTime = processCreationTime;
        snapshot->exception = event;
        snapshot->stack = std::move(stack);
        snapshot->stackCaptureError = stackCaptureError;
        snapshot->observedQpc = observedQpc;
        snapshot->qpcFrequency = qpcFrequency;
        snapshot->processMitigations = std::move(processMitigations); // 继续回执共享原对象，绝不重复查询。

        auto record = std::make_shared<NativeExceptionRecord>(); // 新事实项尚未向读侧发布。
        record->key.event = event.event;
        record->snapshot = snapshot;
        std::list<std::shared_ptr<const NativeExceptionRecord>> prepared; // 链表节点也先分配成功。
        prepared.push_back(record);
        if (!AssignSequence(*record))
        {
            Missing(event.event.serial, false, ERROR_ARITHMETIC_OVERFLOW);
            return;
        }
        records_.splice(records_.end(), prepared); // 节点和正文均已准备，无失败窗口。
        activeObservation_ = std::move(record);
        active_ = std::move(snapshot);
    }
    catch (const std::bad_alloc&)
    {
        Missing(event.event.serial, false, ERROR_NOT_ENOUGH_MEMORY);
    }
    catch (const std::length_error&)
    {
        Missing(event.event.serial, false, ERROR_ARITHMETIC_OVERFLOW);
    }
    catch (...)
    {
        Missing(event.event.serial, false, ERROR_INVALID_DATA);
    }
}

void NativeExceptionQueue::ObserveImageEntryFailure(const OwnerIdentity& owner, std::string_view processInstanceId,
    std::uint64_t processCreationTime, const NativePendingEvent& event, NativeImageEntryRead read,
    std::string_view bindingRequestId, std::uint64_t bindingRevision,
    std::string_view validationStage, std::uint32_t validationError) noexcept
{
    try
    {
        if (!ImageFailureIdentity(owner.sampleId) || !ImageFailureIdentity(owner.sessionId) ||
            !ImageFailureIdentity(owner.epoch) || !ImageFailureIdentity(owner.backendInstanceId) ||
            !ImageFailureIdentity(processInstanceId) || !processCreationTime || !event.pid || !event.tid || !event.event.serial ||
            event.event.backendInstanceId != owner.backendInstanceId || event.eventCode != EXCEPTION_DEBUG_EVENT ||
            read.owner != owner || read.event != event.event || read.pid != event.pid ||
            read.processCreationTime != processCreationTime || read.thread.tid != event.tid ||
            read.thread.identity.processInstanceId != processInstanceId || !ImageFailureIdentity(read.thread.identity.threadId) ||
            read.thread.creationTime < processCreationTime ||
            (event.exceptionThreadCreationTime && *event.exceptionThreadCreationTime != read.thread.creationTime) ||
            !ImageReadPrefix(read) || bindingRequestId.empty() || bindingRequestId.find('\0') != bindingRequestId.npos ||
            validationStage.empty() || validationStage.find('\0') != validationStage.npos || !validationError)
        {
            Missing(event.event.serial, false, ERROR_INVALID_DATA);
            return;
        }
        auto snapshot = std::make_shared<NativeExceptionSnapshot>();
        snapshot->owner = owner;
        snapshot->processInstanceId = processInstanceId;
        snapshot->processCreationTime = processCreationTime;
        snapshot->exception = event; // 原事件完整复制，不把RPM时钟当成异常接收时钟。
        auto failure = std::make_shared<NativeImageEntryVerificationFailure>();
        failure->read = std::move(read);
        failure->bindingRequestId = bindingRequestId;
        failure->bindingRevision = bindingRevision; // 已知0表示原owner尚未转换，不补造转换修订。
        failure->validationStage = validationStage;
        failure->validationError = validationError;
        auto record = std::make_shared<NativeExceptionRecord>();
        record->key.event = event.event;
        record->key.kind = NativeExceptionRecordKind::ImageEntryVerificationFailure;
        record->snapshot = std::move(snapshot);
        record->imageEntryFailure = std::move(failure);
        std::list<std::shared_ptr<const NativeExceptionRecord>> prepared;
        prepared.push_back(record);
        if (!AssignSequence(*record))
        {
            Missing(event.event.serial, false, ERROR_ARITHMETIC_OVERFLOW);
            return;
        }
        records_.splice(records_.end(), prepared); // 不触碰active_，原Continue仍引用原异常事实。
    }
    catch (const std::bad_alloc&) { Missing(event.event.serial, false, ERROR_NOT_ENOUGH_MEMORY); }
    catch (const std::length_error&) { Missing(event.event.serial, false, ERROR_ARITHMETIC_OVERFLOW); }
    catch (...) { Missing(event.event.serial, false, ERROR_INVALID_DATA); }
}

// 回执正文和节点均在系统调用前准备；不会在Continue成功后依赖一次新的分配。
bool NativeExceptionQueue::ObserveImageWriteContinuity(const NativePendingEvent& event,
    NativeImageWriteContinuity fact, const char* stage, const NativeImageWriteObservation* write) noexcept
{
    try {
        fact.stage = stage ? stage : "image-write-continuity";
        if (write) fact.write = *write;
        if (!ValidNativeImageWriteContinuity(fact) || event.event != fact.anchor || !fact.source ||
            event.pid != fact.source->pid || event.tid != fact.eventTid) {
            Missing(event.event.serial, false, ERROR_INVALID_DATA); return false;
        }
        auto snapshot = std::make_shared<NativeExceptionSnapshot>();
        snapshot->owner = fact.source->receipt.request.stop.owner;
        snapshot->processInstanceId = fact.source->processInstanceId;
        snapshot->processCreationTime = fact.source->processCreationTime;
        snapshot->exception = event; // 仅路由原事实，不改active_或应用异常的处置来源。
        snapshot->exception.exceptionThreadCreationTime = fact.eventThreadCreation;
        auto record = std::make_shared<NativeExceptionRecord>();
        record->key.event = fact.anchor;
        record->key.kind = NativeExceptionRecordKind::ImageWriteContinuity;
        record->snapshot = std::move(snapshot);
        record->imageWriteContinuity = std::make_shared<const NativeImageWriteContinuity>(std::move(fact));
        std::list<std::shared_ptr<const NativeExceptionRecord>> prepared;
        prepared.push_back(record);
        if (!AssignSequence(*record)) { Missing(event.event.serial, false, ERROR_ARITHMETIC_OVERFLOW); return false; }
        records_.splice(records_.end(), prepared);
        return true;
    } catch (const std::bad_alloc&) { Missing(event.event.serial, false, ERROR_NOT_ENOUGH_MEMORY); }
    catch (const std::length_error&) { Missing(event.event.serial, false, ERROR_ARITHMETIC_OVERFLOW); }
    catch (...) { Missing(event.event.serial, false, ERROR_INVALID_DATA); }
    return false;
}

bool NativeExceptionQueue::ObserveImageExecutionEnd(const OwnerIdentity& owner, std::string_view processInstanceId,
    std::uint64_t processCreationTime, const NativePendingEvent& event,
    std::shared_ptr<const NativeImageExecutionEnd> end) noexcept
{
    auto reservation = PrepareImageExecutionEnd(owner, processInstanceId, processCreationTime, event);
    return PublishImageExecutionEnd(reservation, std::move(end));
}

NativeExceptionQueue::ImageExecutionEndReservation NativeExceptionQueue::PrepareImageExecutionEnd(
    const OwnerIdentity& owner, std::string_view processInstanceId, std::uint64_t processCreationTime,
    const NativePendingEvent& event) noexcept
{
    try {
        if (!event.event.serial || owner.backendInstanceId != event.event.backendInstanceId || !event.pid || !event.tid ||
            processInstanceId.empty() || !processCreationTime || !ImageFailureIdentity(owner.sampleId) ||
            !ImageFailureIdentity(owner.sessionId) || !ImageFailureIdentity(owner.epoch) ||
            !ImageFailureIdentity(owner.backendInstanceId)) {
            Missing(event.event.serial, false, ERROR_INVALID_DATA); return {};
        }
        auto snapshot = std::make_shared<NativeExceptionSnapshot>();
        snapshot->owner = owner; snapshot->processInstanceId = processInstanceId;
        snapshot->processCreationTime = processCreationTime; snapshot->exception = event;
        auto record = std::make_shared<NativeExceptionRecord>();
        record->key.event = event.event; record->key.kind = NativeExceptionRecordKind::ImageExecutionEnd;
        record->snapshot = std::move(snapshot);
        ImageExecutionEndReservation reservation;
        reservation.node.push_back(record);
        reservation.record = std::move(record);
        return reservation;
    } catch (const std::bad_alloc&) { Missing(event.event.serial, false, ERROR_NOT_ENOUGH_MEMORY); }
    catch (const std::length_error&) { Missing(event.event.serial, false, ERROR_ARITHMETIC_OVERFLOW); }
    catch (...) { Missing(event.event.serial, false, ERROR_INVALID_DATA); }
    return {};
}

bool NativeExceptionQueue::PublishImageExecutionEnd(ImageExecutionEndReservation& reservation,
    std::shared_ptr<const NativeImageExecutionEnd> end) noexcept
{
    if (!reservation.record || reservation.node.size() != 1 || !end || !ValidNativeImageExecutionEnd(*end) ||
        reservation.record->key.event.serial != end->eventSerial ||
        (end->endedByProcessExit && reservation.record->snapshot->exception.eventCode != EXIT_PROCESS_DEBUG_EVENT)) return false;
    if (!AssignSequence(*reservation.record)) {
        Missing(end->eventSerial, false, ERROR_ARITHMETIC_OVERFLOW); return false;
    }
    reservation.record->imageExecutionEnd = std::move(end);
    records_.splice(records_.end(), reservation.node);
    reservation.record.reset();
    return true;
}

NativeExceptionQueue::ContinuationReservation NativeExceptionQueue::PrepareContinuation(
    const NativeEventKey& event, const ReleaseAttempt* release, const ThreadIdentity* eventThread) noexcept
{
    ContinuationReservation reservation; // 空值表示本次处置回执的明确覆盖缺口。
    if (!active_ || active_->exception.event != event || (release && (!eventThread ||
        release->request.owner != active_->owner || release->request.event != event ||
        eventThread->processInstanceId != active_->processInstanceId)))
    {
        Missing(event.serial, true, ERROR_NOT_FOUND);
        return reservation;
    }
    try
    {
        reservation.record = std::make_shared<NativeExceptionRecord>();
        reservation.record->key.event = event;
        reservation.record->key.kind = NativeExceptionRecordKind::Continuation;
        reservation.record->snapshot = active_;
        if (release) reservation.record->release = NativeExceptionRelease{*release, *eventThread};
        reservation.node.push_back(reservation.record);
    }
    catch (const std::bad_alloc&)
    {
        Missing(event.serial, true, ERROR_NOT_ENOUGH_MEMORY);
        reservation = {};
    }
    catch (const std::length_error&)
    {
        Missing(event.serial, true, ERROR_ARITHMETIC_OVERFLOW);
        reservation = {};
    }
    catch (...)
    {
        Missing(event.serial, true, ERROR_INVALID_DATA);
        reservation = {};
    }
    return reservation;
}

// 此时系统调用已经返回，只记录原结果；发布操作不调用系统、不分配、不改变控制账。
void NativeExceptionQueue::PublishContinuation(ContinuationReservation& reservation,
    std::uint32_t disposition, bool continued, std::uint32_t error) noexcept
{
    if (!reservation.record || reservation.node.empty())
    {
        return; // Prepare已保存缺口，不重复增加缺失次数。
    }
    auto& record = *reservation.record; // 发布前唯一可写视图，随后仅暴露const原项。
    record.continueDisposition = disposition;
    record.continued = continued;
    record.continueError = error;
    if (!AssignSequence(record))
    {
        Missing(record.key.event.serial, true, ERROR_ARITHMETIC_OVERFLOW);
        return;
    }
    records_.splice(records_.end(), reservation.node);
    reservation.record.reset();
}

// 只读复制shared_ptr，原队列保持不变；调用者的归档失败不会丢弃原始事实。
NativeExceptionBatch NativeExceptionQueue::Read(const OwnerIdentity& owner) const
{
    NativeExceptionBatch batch; // 该批读取的owner及覆盖快照，与后续新事件分别保留。
    batch.owner = owner;
    batch.coverage = coverage_;
    batch.records.assign(records_.begin(), records_.end());
    return batch;
}

// ACK严格从队首推进；已落盘但ACK响应丢失时可重交最后精确键，不创建第二份事实。
NativeExceptionCoverageSnapshot NativeExceptionQueue::ReadCoverage(const OwnerIdentity& owner) const
{
    return {owner, coverage_, records_.size()}; // list::size为常数复杂度；无records复制或引用计数操作。
}

// ACK严格从队首推进；已落盘但ACK响应丢失时可重交最后精确键，不创建第二份事实。
bool NativeExceptionQueue::Acknowledge(const NativeExceptionRecordKey& key) noexcept
{
    if (acknowledged_ && acknowledged_->key == key)
    {
        return true;
    }
    if (records_.empty() || records_.front()->key != key)
    {
        return false;
    }
    acknowledged_ = records_.front();
    records_.pop_front();
    Increment(coverage_.acknowledgedRecords);
    return true;
}

} // namespace ks::cli::behavior_analysis::control
