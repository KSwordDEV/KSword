#include "NativeExecutionEvidence.h"
#include "NativeImageContentExecution.h"
#include "NativeImageWriteInstruction.h"
#include "NativeImageWriteContinuity.h"

// 步进验收批次补入：控制头链路已不再传递 Windows.h，DEBUG 事件常量需要直接包含。
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>

namespace ks::cli::behavior_analysis::control {

const NativeExecutionRange* NativeExecutionRangeFor(const NativeBreakpointBinding& binding, std::uint64_t address,
    std::uint32_t tid, std::uint64_t threadCreation) noexcept
{
    const NativeExecutionRange* ordinary = nullptr;
    for (const auto& range : binding.executionRanges) {
        const bool hit = range.imageEntry ? address == range.imageEntry :
            range.base && range.bytes && address >= range.base && address - range.base < range.bytes;
        if (!hit) continue;
        if (!range.siteRequestId.empty()) {
            if (tid && threadCreation && range.monitoredTid == tid && range.monitoredThreadCreation == threadCreation)
                return &range;
        } else if (!range.monitoredTid && !range.monitoredThreadCreation && !ordinary) ordinary = &range;
    }
    return ordinary;
}

bool NativeExecutionAddressInBinding(const NativeBreakpointBinding& binding, std::uint64_t address,
    std::uint32_t tid, std::uint64_t threadCreation) noexcept
{
    if (binding.retainedImageWriteWatch)
        return binding.explicitImageAddress && binding.imageBindingRevision && address == binding.address;
    if (binding.imageWritePages) return false; // 撤W的范围不能作为执行准入范围。
    if (!binding.executionRanges.empty())
    {
        // 使用真正已接纳范围；失败且仍待恢复的新增页不在成功范围中，不生成执行证据。
        return NativeExecutionRangeFor(binding, address, tid, threadCreation) != nullptr;
    }
    if (binding.rangeBytes) return false; // 空目录不回退到已撤销/已释放的初始锚点。
    return binding.address && address >= binding.address &&
        (binding.rangeBytes ? address - binding.address < binding.rangeBytes : address == binding.address);
}

std::optional<NativeExecutionRange> NativeExecutionPayloadRange(const NativeExecutionEvidence& execution,
    std::uint32_t pageSize)
{
    if (execution.kind != NativeExecutionKind::EnterAttempt || !execution.binding) return {};
    const auto& binding = *execution.binding;
    if (binding.observationOnly || binding.writeWatchBytes || binding.imageWritePages) return {};
    if (binding.rangeBytes)
    {
        // observation owner转换的映像NX与原私有NX都已登记真实范围；顶层address/revision
        // 不能替代后来命中项，尤其追加第二个映像入口后仍可能命中第一个入口。
        const auto* found = NativeExecutionRangeFor(binding, execution.instructionAddress,
            execution.thread.tid, execution.thread.creationTime);
        if (found) return *found;
        return {}; // 缺目录不回退顶层区域，不扩大已登记读取范围。
    }
    if (!binding.explicitImageAddress || execution.instructionAddress != binding.address ||
        !binding.imageBindingRevision || !binding.regionBytes ||
        binding.regionBase > UINT64_MAX - binding.regionBytes || binding.address < binding.regionBase ||
        binding.address - binding.regionBase >= binding.regionBytes || !pageSize) return {};
    const auto pageBase = binding.address - binding.address % pageSize;
    NativeExecutionRange selected;
    selected.base = (std::max)(pageBase, binding.regionBase);
    selected.bytes = (std::min)(binding.regionBytes - (selected.base - binding.regionBase),
        static_cast<std::uint64_t>(pageSize) - (selected.base - pageBase));
    selected.allocationBase = binding.allocationBase;
    selected.imageEntry = binding.address;
    selected.imageRevision = binding.imageBindingRevision;
    selected.memoryType = binding.memoryType;
    return selected;
}

std::optional<NativeExecutionEvidence> NativeExecutionFromOwnedStop(const NativeControlResult& state)
{
    // 写前AV及内部写推进TF都属于页写事务，不能升级成执行进入或用户单步证据。
    // 同Held转为执行绑定后，当前模式已变但原停点写观察仍保留；只有后续新事件才可生成执行证据。
    if (!state.imageContentExecution && state.breakpoint && ((state.breakpoint->imageWritePages && !state.breakpoint->retainedImageWriteWatch) ||
        state.breakpoint->imageWrite)) return {};
    if (state.status != NativeControlStatus::Held || !state.attached || state.clean || !state.group ||
        state.group->historical || !state.pending || !state.pending->ledgerOwned ||
        state.pending->continuationIndeterminate || !state.responsibility ||
        state.responsibility->state != EventState::Held || state.responsibility->groupId != state.group->groupId ||
        state.responsibility->event != state.pending->event || !state.pid || !state.processCreationTime ||
        state.pending->pid != state.pid || state.pending->eventCode != EXCEPTION_DEBUG_EVENT ||
        state.pending->exceptionFirstChance != true) return {};
    const bool singleStep = state.pending->exceptionCode == EXCEPTION_SINGLE_STEP ||
        (state.breakpoint && state.breakpoint->independentImageEntry && state.pending->exceptionCapture &&
            state.pending->exceptionCapture->targetMachine == IMAGE_FILE_MACHINE_I386 && state.pending->exceptionCode == 0x4000001eU); // DR0或真实用户TF。
    const bool pageEntry = state.pending->exceptionCode == EXCEPTION_ACCESS_VIOLATION && state.breakpoint &&
        state.breakpoint->rangeBytes && state.breakpointHit && !state.breakpointHit->dataChange;
    if (!singleStep && !pageEntry) return {};

    const auto thread = std::find_if(state.frozenThreads.begin(), state.frozenThreads.end(), [&](const NativeFrozenThread& item) {
        return item.identity == state.responsibility->actualEventThread && item.tid == state.pending->tid &&
            item.creationTime >= state.processCreationTime && item.creationTime != 0;
    });
    if (thread == state.frozenThreads.end()) return {};

    NativeExecutionEvidence result; // 每个字段来自同一次所有者停止快照，不事后枚举补身份。
    result.pid = state.pid;
    result.processCreationFileTime = state.processCreationTime;
    result.thread = *thread;
    result.event = state.pending->event;
    result.groupId = state.group->groupId;
    result.stopId = state.responsibility->stopId;
    result.stateRevision = state.group->stateRevision;
    result.observedQpc = state.timing.eventObservedQpc;
    result.qpcFrequency = state.timing.qpcFrequency;
    result.processMitigations = state.processMitigations; // 原owner快照沿当前强进程传递，不查询现场。
    if (state.breakpoint && state.breakpoint->independentImageEntry) {
        const auto& debug = state.pending->exceptionDebugContext;
        if (!debug || state.pending->exceptionContextError || !state.pending->exceptionThreadInstructionPointer ||
            *state.pending->exceptionThreadInstructionPointer != state.breakpoint->address ||
            debug->dr0 != state.breakpoint->address || (debug->dr7 & 0xf0003) != 1 || (debug->dr6 & 0xe00f) != 1) return {};
        result.hardwareDebugContext = debug; result.hardwareExceptionCode = state.pending->exceptionCode.value_or(0);
        result.hardwareContextMachine = state.pending->exceptionCapture ? state.pending->exceptionCapture->targetMachine : IMAGE_FILE_MACHINE_AMD64;
    }
    result.binding = state.breakpoint; // 冻结成功纳入的当前范围，不从后续Query或参数草稿回填历史。
    if (result.binding && result.binding->retainedImageWriteWatch) {
        result.binding->executionRanges.clear(); // 原写范围不成为归档执行范围。
        result.binding->imageWritePages = false; // 活owner仍保留撤写责任。
    }
    if (state.imageLoads && state.imageLoads->ObservedThrough() == result.event &&
        state.imageLoads->Identity().pid == result.pid &&
        state.imageLoads->Identity().creationFileTime == result.processCreationFileTime)
        result.imageLoads = state.imageLoads;
    if (state.stack && state.stack->event == state.pending->event &&
        state.stack->thread.identity == thread->identity && state.stack->thread.tid == thread->tid &&
        state.stack->thread.creationTime == thread->creationTime)
    {
        result.stack = state.stack; // 仅认领与本执行事件和完整线程实例相同的不可变栈。
    }
    if (state.registers && state.registers->thread == thread->identity)
    {
        result.registers = state.registers; // 与实际执行阶段一起保存，Query不会补读现场。
    }
    if (const auto& enrolled = state.threadEnrollment; enrolled && enrolled->enrolledThreads &&
        enrolled->thread.identity == thread->identity && enrolled->thread.tid == thread->tid &&
        enrolled->thread.creationTime == thread->creationTime)
    {
        result.threadEnrollment = enrolled; // 不按TID单独认领，不用当前绑定数量重建原事件登记账。
    }

    if (state.imageContentExecution) {
        const auto& content = *state.imageContentExecution;
        // 内部TF没有用户step请求ID，owner按pageAdvance发布。只在精确内容分支消费，
        // 不能把任意内部续行提升为执行，也不能借后来runtime覆盖原停点回执。
        if (!state.pageAdvance || state.step) return {};
        const auto& advance = *state.pageAdvance;
        const auto& receipt = advance.receipt;
        if (!singleStep || !state.breakpoint || !state.breakpoint->imageWritePages ||
            state.breakpoint->imageWrite || !NativeImageContentExecutionMatches(content) ||
            content.sourceWrite.protection->pid != result.pid ||
            content.sourceWrite.threadCreation < result.processCreationFileTime ||
            content.tid != thread->tid || content.threadCreation != thread->creationTime ||
            content.completedEventSerial != state.pending->event.serial || !receipt.request.release.requestId.empty() ||
            (advance.observedDr6 & 0xe00f) != 0x4000 || advance.continuation != DBG_CONTINUE ||
            !NativeStepUsesSingleInstructionTrap(receipt) ||
            receipt.state != NativeStepState::Completed || !receipt.resourcesRestored ||
            receipt.observedEvent != state.pending->event || receipt.stopGroupId != state.group->groupId ||
            receipt.request.thread != thread->identity || receipt.request.tid != thread->tid ||
            receipt.request.threadCreationTime != thread->creationTime ||
            receipt.startIp != content.instructionAddress || receipt.observedIp != content.nextInstructionAddress)
            return {};
        result.kind = NativeExecutionKind::InstructionCompleted;
        result.instructionAddress = content.instructionAddress;
        result.nextInstructionAddress = content.nextInstructionAddress;
        result.imageContentExecution = state.imageContentExecution;
        result.binding.reset(); // The full write-page directory is not an execution binding.
        result.threadEnrollment.reset(); // This enrollment describes that write binding, not the content execution.
        return result;
    }

    // Into或非CALL步过的真实单条TF回执；CALL的DR1返回边界不能冒充单条指令完成。
    if (singleStep && state.step && NativeStepUsesSingleInstructionTrap(*state.step) &&
        state.step->state == NativeStepState::Completed && state.step->resourcesRestored &&
        state.step->observedEvent == state.pending->event && state.step->stopGroupId == state.group->groupId &&
        state.step->request.thread == thread->identity && state.step->request.tid == thread->tid &&
        state.step->request.threadCreationTime == thread->creationTime && state.step->startIp &&
        state.step->observedIp) {
        result.kind = NativeExecutionKind::InstructionCompleted;
        result.instructionAddress = state.step->startIp;
        result.nextInstructionAddress = state.step->observedIp;
        return result;
    }
    // REP may stop at the same IP after a verified iteration. That stop does not
    // provide a fresh execution entry and must not fall through to the old hit.
    if (state.step && state.step->state == NativeStepState::IterationObserved &&
        state.step->observedEvent == state.pending->event) return {};
    // 数据写入停点是 store 完成后的数据观测，不能冒充关注地址的执行证据。
    if (!state.breakpoint || !state.breakpointHit || state.breakpoint->writeWatchBytes ||
        state.breakpointHit->dataChange || state.breakpoint->state != NativeBreakpointState::Held ||
        !NativeExecutionAddressInBinding(*state.breakpoint, state.breakpointHit->address, thread->tid, thread->creationTime) ||
        !state.group->origin || state.group->origin->phase != StopPhase::ExecutionEnterAttempt ||
        state.group->origin->threadId != thread->identity.threadId) return {};
    result.kind = NativeExecutionKind::EnterAttempt;
    result.instructionAddress = state.breakpointHit->address;
    if (state.breakpointHit->mappingGeneration)
        result.mappingGeneration = state.breakpointHit->mappingGeneration; // 同事件hit原值，转换后binding不是来源。
    if (const auto& entry = state.executionEntryRead; entry) {
        const auto& read = entry->memory;
        if (entry->groupId != result.groupId || entry->stopId != result.stopId || entry->stateRevision != result.stateRevision ||
            entry->bindingRequestId != state.breakpoint->requestId || read.owner.sampleId != state.group->sampleId ||
            read.owner.sessionId != state.group->sessionId || read.owner.epoch != state.group->epoch ||
            read.owner.backendInstanceId != result.event.backendInstanceId || read.event != result.event ||
            read.pid != result.pid || read.processCreationTime != result.processCreationFileTime ||
            read.thread.identity != thread->identity || read.thread.tid != thread->tid ||
            read.thread.creationTime != thread->creationTime || read.address != result.instructionAddress) return {};
        result.executionEntryRead = entry;
    }
    result.executionEntryReadError = state.executionEntryReadError;
    if (const auto& read = state.imageEntryRead; read && state.group->sampleId == read->owner.sampleId &&
        state.group->sessionId == read->owner.sessionId && state.group->epoch == read->owner.epoch &&
        read->owner.backendInstanceId == result.event.backendInstanceId &&
        read->event == result.event && read->pid == result.pid &&
        read->processCreationTime == result.processCreationFileTime && read->thread.identity == thread->identity &&
        read->thread.tid == thread->tid && read->thread.creationTime == thread->creationTime &&
        read->address == result.instructionAddress)
        result.imageEntryRead = read;
    return result;
}

std::optional<NativeImageWriteEvidence> NativeImageWriteFromOwnedStop(const NativeControlResult& state)
{
    if (state.status != NativeControlStatus::Held || !state.attached || state.clean || !state.group ||
        state.group->historical || !state.pending || !state.pending->ledgerOwned ||
        state.pending->continuationIndeterminate || !state.responsibility ||
        state.responsibility->state != EventState::Held || state.responsibility->groupId != state.group->groupId ||
        state.responsibility->event != state.pending->event || !state.pid || !state.processCreationTime ||
        state.pending->pid != state.pid || state.pending->eventCode != EXCEPTION_DEBUG_EVENT ||
        state.pending->exceptionFirstChance != true || !state.breakpoint ||
        !state.breakpoint->imageWritePages || state.breakpoint->state != NativeBreakpointState::Held ||
        state.breakpoint->writeWatchBytes || !state.breakpoint->imageWrite) return {};
    const auto& binding = *state.breakpoint;
    const auto& write = *binding.imageWrite;
    if (binding.imageWriteProcess) {
        // 多映像owner必须携带本次实际写范围；初始锚点不能替代另一个模块的来源。
        const auto* range = NativeExecutionRangeFor(binding, write.faultAddress, write.tid, write.threadCreation);
        if (!range || !range->mappingGeneration || range->memoryType != MEM_IMAGE ||
            range->base != binding.address || range->bytes != binding.rangeBytes ||
            range->allocationBase != binding.allocationBase || range->mappingGeneration != binding.mappingGeneration)
            return {};
    }
    const auto within = [&](std::uint64_t address) {
        const auto base = binding.retainedImageWriteWatch ? binding.retainedImageWriteWatch->address : binding.address;
        const auto bytes = binding.retainedImageWriteWatch ? binding.retainedImageWriteWatch->bytes : binding.rangeBytes;
        return base && bytes && address >= base && address - base < bytes;
    };
    if (!write.sequence || !write.instructionAddress || !write.tid || !write.threadCreation ||
        write.tid != state.pending->tid || !within(write.faultAddress) ||
        state.pending->exceptionCode != (write.completed ? EXCEPTION_SINGLE_STEP : EXCEPTION_ACCESS_VIOLATION)) return {};
    if (write.advanceSupported) {
        const auto width = write.before.size();
        if (write.decodeError || !NativeImageWriteWidth(width) ||
            !within(write.writeAddress) || write.writeAddress > UINT64_MAX - (width - 1) ||
            !within(write.writeAddress + width - 1) || write.faultAddress < write.writeAddress ||
            write.faultAddress - write.writeAddress >= width ||
            (write.completed ? write.after.size() != width : !write.after.empty())) return {};
    } else if (write.completed || !write.decodeError || write.writeAddress || !write.before.empty() || !write.after.empty()) return {};
    if (write.decodeEvidence && !ValidNativeImageWriteDecodeEvidence(*write.decodeEvidence,
        write.instructionAddress, write.faultAddress, write.decodeError, write.advanceSupported,
        write.writeAddress, write.before.size())) return {};
    const auto thread = std::find_if(state.frozenThreads.begin(), state.frozenThreads.end(), [&](const auto& item) {
        return item.identity == state.responsibility->actualEventThread && item.tid == write.tid &&
            item.creationTime == write.threadCreation && item.creationTime >= state.processCreationTime &&
            item.identity.processInstanceId == state.processInstanceId;
    });
    if (thread == state.frozenThreads.end()) return {};
    NativeImageWriteEvidence result;
    result.pid = state.pid;
    result.processCreationFileTime = state.processCreationTime;
    result.thread = *thread;
    result.event = state.pending->event;
    result.groupId = state.group->groupId;
    result.stopId = state.responsibility->stopId;
    result.stateRevision = state.group->stateRevision;
    result.observedQpc = state.timing.eventObservedQpc;
    result.qpcFrequency = state.timing.qpcFrequency;
    result.processMitigations = state.processMitigations; // 页写与执行共用同一绑定快照。
    result.binding = binding;
    result.write = write;
    if (binding.retainedImageWriteWatch) {
        const auto& watch = *binding.retainedImageWriteWatch;
        result.binding.address = watch.address; result.binding.rangeBytes = watch.bytes;
        result.binding.allocationBase = watch.allocationBase; result.binding.regionBase = watch.regionBase;
        result.binding.regionBytes = watch.regionBytes; result.binding.regionProtection = watch.regionProtection;
    }
    if (state.imageLoads && state.imageLoads->ObservedThrough() == result.event &&
        state.imageLoads->Identity().pid == result.pid &&
        state.imageLoads->Identity().creationFileTime == result.processCreationFileTime)
        result.imageLoads = state.imageLoads;
    if (state.threadEnrollment && state.threadEnrollment->thread.identity == thread->identity &&
        state.threadEnrollment->thread.tid == thread->tid &&
        state.threadEnrollment->thread.creationTime == thread->creationTime)
        result.threadEnrollment = state.threadEnrollment;
    return result;
}

} // namespace ks::cli::behavior_analysis::control
