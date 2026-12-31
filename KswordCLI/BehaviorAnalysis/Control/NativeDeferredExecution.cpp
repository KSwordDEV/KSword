#include "NativeDeferredExecution.h"

#include <algorithm>

namespace ks::cli::behavior_analysis::control::native_owner_detail {
namespace {
NativeDebugError Error(const char* stage) noexcept {
    const auto error = GetLastError();
    return {stage, error ? error : ERROR_GEN_FAILURE};
}

bool SameKey(const NativeDeferredExecutionKey& a, const NativeDeferredExecutionKey& b) noexcept {
    return a.owner == b.owner && a.event == b.event && a.thread.identity == b.thread.identity &&
        a.thread.tid == b.thread.tid && a.thread.creationTime == b.thread.creationTime &&
        a.pid == b.pid && a.processCreationTime == b.processCreationTime && a.groupId == b.groupId &&
        a.stopId == b.stopId && a.bindingRequestId == b.bindingRequestId && a.bindingRevision == b.bindingRevision &&
        a.membershipRevision == b.membershipRevision && a.address == b.address;
}

NativeDebugError Identity(const NativeDeferredExecution::Entry& entry) noexcept {
    const auto handle = entry.thread.Get();
    const auto& key = entry.receipt.key;
    if (!handle || GetThreadId(handle) != key.thread.tid || GetProcessIdOfThread(handle) != key.pid)
        return {"deferred-thread-object-mismatch", ERROR_INVALID_HANDLE};
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetThreadTimes(handle, &created, &exited, &kernel, &user)) return Error("deferred-thread-identity");
    if (FileTime(created) != key.thread.creationTime) return {"deferred-thread-creation-mismatch", ERROR_INVALID_DATA};
    return {};
}

NativeDebugError ExitThreadIdentity(const NativeDeferredExecution::Entry& entry, const DEBUG_EVENT& event,
    const NativePendingEvent& actual, const OwnerIdentity& owner, HANDLE process, HANDLE lifecycleThread) noexcept {
    const auto& key = entry.receipt.key;
    if (key.owner != owner || actual.event.backendInstanceId != owner.backendInstanceId ||
        !actual.event.serial || actual.event.serial <= key.event.serial ||
        actual.eventCode != EXIT_THREAD_DEBUG_EVENT || actual.pid != event.dwProcessId || actual.tid != event.dwThreadId ||
        event.dwProcessId != key.pid || event.dwThreadId != key.thread.tid ||
        !key.processCreationTime || !key.thread.creationTime)
        return {"deferred-exit-event-identity-mismatch", ERROR_INVALID_DATA};
    if (!process || GetProcessId(process) != key.pid)
        return {"deferred-exit-process-object-mismatch", ERROR_INVALID_HANDLE};
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user))
        return Error("deferred-exit-process-identity");
    if (FileTime(created) != key.processCreationTime)
        return {"deferred-exit-process-creation-mismatch", ERROR_INVALID_DATA};
    if (const auto error = Identity(entry); error) return error;
    if (!lifecycleThread || !CompareObjectHandles(entry.thread.Get(), lifecycleThread) ||
        GetThreadId(lifecycleThread) != event.dwThreadId || GetProcessIdOfThread(lifecycleThread) != key.pid)
        return {"deferred-exit-thread-object-mismatch", ERROR_INVALID_HANDLE};
    if (!GetThreadTimes(lifecycleThread, &created, &exited, &kernel, &user))
        return Error("deferred-exit-thread-identity");
    if (FileTime(created) != key.thread.creationTime)
        return {"deferred-exit-thread-creation-mismatch", ERROR_INVALID_DATA};
    return {};
}

bool SameException(const DEBUG_EVENT& a, const DEBUG_EVENT& b) noexcept {
    if (a.dwDebugEventCode != EXCEPTION_DEBUG_EVENT || b.dwDebugEventCode != EXCEPTION_DEBUG_EVENT ||
        a.dwProcessId != b.dwProcessId || a.dwThreadId != b.dwThreadId ||
        a.u.Exception.dwFirstChance != b.u.Exception.dwFirstChance) return false;
    const auto& x = a.u.Exception.ExceptionRecord;
    const auto& y = b.u.Exception.ExceptionRecord;
    return x.ExceptionCode == y.ExceptionCode && x.ExceptionFlags == y.ExceptionFlags &&
        x.ExceptionRecord == y.ExceptionRecord && x.ExceptionAddress == y.ExceptionAddress && x.NumberParameters == y.NumberParameters &&
        x.NumberParameters <= EXCEPTION_MAXIMUM_PARAMETERS &&
        std::equal(x.ExceptionInformation, x.ExceptionInformation + x.NumberParameters, y.ExceptionInformation);
}
} // namespace

NativeDebugError CheckReplyLaterSupport() noexcept {
    // 官方要求Windows 10 1507+；不用受应用manifest影响的GetVersionEx。
    using Version = LONG(WINAPI*)(OSVERSIONINFOW*);
    const auto version = reinterpret_cast<Version>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion"));
    if (!version) return {"reply-later-version-unavailable", ERROR_NOT_SUPPORTED};
    OSVERSIONINFOW info{};
    info.dwOSVersionInfoSize = sizeof(info);
    if (version(&info) < 0 || info.dwMajorVersion < 10 ||
        (info.dwMajorVersion == 10 && info.dwBuildNumber < 10240))
        return {"reply-later-requires-windows-10-1507", ERROR_NOT_SUPPORTED};
    return {};
}

bool MatchesDeferredExecutionStop(const OwnerIdentity& owner, const NativeControlResult& displayed,
    const NativeControlResult& current) noexcept {
    const auto valid = [&](const NativeControlResult& s) {
        return s.attached && !s.clean && s.status == NativeControlStatus::Held && !s.win32Error &&
            !s.firstRecoveryFailure && s.group && !s.group->historical && s.group->state == GroupState::HeldComplete &&
            s.group->sampleId == owner.sampleId && s.group->sessionId == owner.sessionId && s.group->epoch == owner.epoch &&
            s.group->origin && s.group->origin->phase == StopPhase::ExecutionEnterAttempt &&
            s.responsibility && s.responsibility->state == EventState::Held && s.pending && s.pending->ledgerOwned &&
            !s.pending->continuationIndeterminate && s.responsibility->event == s.pending->event &&
            s.pending->event.backendInstanceId == owner.backendInstanceId &&
            s.responsibility->groupId == s.group->groupId && s.stopReason == NativeStopReason::Breakpoint &&
            s.breakpoint && s.breakpoint->state == NativeBreakpointState::Held && s.breakpoint->rangeBytes &&
            !s.breakpoint->writeWatchBytes && !s.breakpoint->imageWritePages && !s.breakpoint->observationOnly &&
            s.breakpointHit && !s.breakpointHit->dataChange && s.registers &&
            s.registers->thread == s.responsibility->actualEventThread &&
            (!s.armedPause || (s.armedPause->state != NativeArmedPauseState::Pending &&
                s.armedPause->state != NativeArmedPauseState::Held && s.armedPause->state != NativeArmedPauseState::RecoveryRequired));
    };
    if (!valid(displayed) || !valid(current)) return false;
    const auto& a = *displayed.breakpoint;
    const auto& b = *current.breakpoint;
    return displayed.pid == current.pid && displayed.processCreationTime == current.processCreationTime &&
        displayed.processInstanceId == current.processInstanceId && displayed.pending == current.pending &&
        displayed.group->groupId == current.group->groupId && displayed.group->stateRevision == current.group->stateRevision &&
        displayed.group->membershipRevision == current.group->membershipRevision &&
        displayed.group->membershipSha256 == current.group->membershipSha256 &&
        displayed.responsibility->stopId == current.responsibility->stopId &&
        displayed.responsibility->actualEventThread == current.responsibility->actualEventThread &&
        displayed.registers->rip == current.registers->rip && displayed.breakpointHit->address == current.breakpointHit->address &&
        a.requestId == b.requestId && a.address == b.address && a.rangeBytes == b.rangeBytes &&
        a.allocationBase == b.allocationBase && a.allocationProtection == b.allocationProtection &&
        a.memoryType == b.memoryType && a.executionRanges == b.executionRanges &&
        a.pointerExportAddress == b.pointerExportAddress && a.executePointerExport == b.executePointerExport &&
        a.explicitPrivateAddress == b.explicitPrivateAddress && a.imageSha256 == b.imageSha256 &&
        a.explicitImageAddress == b.explicitImageAddress && a.imageBindingRevision == b.imageBindingRevision &&
        a.imageEntryBytes == b.imageEntryBytes && a.monitoredTid == b.monitoredTid &&
        a.monitoredThreadCreation == b.monitoredThreadCreation &&
        displayed.frozenThreads.size() == current.frozenThreads.size() &&
        std::equal(displayed.frozenThreads.begin(), displayed.frozenThreads.end(), current.frozenThreads.begin(),
            [](const auto& x, const auto& y) {
                return x.identity == y.identity && x.tid == y.tid && x.creationTime == y.creationTime;
            });
}

NativeDeferredExecution::Entry& NativeDeferredExecution::Prepare(NativeDeferredExecutionKey key,
    HANDLE thread, const DEBUG_EVENT& event) {
    entries_.emplace_back(); // 所有会分配的身份及目录先准备；本函数尚无Suspend/Continue副作用。
    auto& entry = entries_.back();
    entry.receipt.key = std::move(key);
    entry.replayKey.backendInstanceId = entry.receipt.key.event.backendInstanceId;
    entry.original = event;
    HANDLE duplicate = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), thread, GetCurrentProcess(), &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
        const auto error = Error("deferred-duplicate-thread");
        Failed(entry, error);
    } else entry.thread.Reset(duplicate);
    last_ = &entry;
    return entry;
}

NativeDeferredExecution::Entry* NativeDeferredExecution::Find(const NativeDeferredExecutionKey& key) noexcept {
    // 复制句柄等无副作用准备失败可对同一仍Held事件重试；完整键相同时只认最后一次准备。
    const auto found = std::find_if(entries_.rbegin(), entries_.rend(), [&](const auto& entry) { return SameKey(entry.receipt.key, key); });
    return found == entries_.rend() ? nullptr : &*found;
}

bool NativeDeferredExecution::HasThread(DWORD pid, DWORD tid, std::uint64_t creation) const noexcept {
    return std::any_of(entries_.begin(), entries_.end(), [&](const auto& entry) {
        const auto& r = entry.receipt;
        return (r.suspendOwned || r.awaitingReplay) && r.key.pid == pid &&
            r.key.thread.tid == tid && r.key.thread.creationTime == creation;
    });
}

void NativeDeferredExecution::Failed(Entry& entry, NativeDebugError error) noexcept {
    auto& r = entry.receipt;
    r.stage = error.stage; r.win32Error = error.code;
    if (!r.firstError) { r.firstError = error.code; r.firstFailureStage = error.stage; }
    if (!r.suspendOwned && !r.awaitingReplay) entry.thread.Reset();
    last_ = &entry;
}

NativeDebugError NativeDeferredExecution::Suspend(Entry& entry) noexcept {
    if (const auto error = Identity(entry); error) { Failed(entry, error); return error; }
    if (WaitForSingleObject(entry.thread.Get(), 0) != WAIT_TIMEOUT) {
        const NativeDebugError error{"deferred-thread-not-live", ERROR_THREAD_NOT_IN_PROCESS};
        Failed(entry, error); return error;
    }
    if (SuspendThread(entry.thread.Get()) == static_cast<DWORD>(-1)) {
        const auto error = Error("deferred-suspend-thread"); Failed(entry, error); return error;
    }
    entry.receipt.suspendOwned = true; // 成功返回后立刻记债；不存外部挂起次数作为释放授权。
    entry.receipt.stage = "deferred-thread-suspend-owned";
    return {};
}

void NativeDeferredExecution::Deferred(Entry& entry) noexcept {
    entry.receipt.deferred = true;
    entry.receipt.awaitingReplay = true;
    entry.receipt.continueDisposition = DBG_REPLY_LATER;
    entry.receipt.stage = "execution-event-reply-later";
    last_ = &entry;
}

void NativeDeferredExecution::Retire(Entry& entry) noexcept {
    entry.receipt.suspendOwned = false;
    entry.receipt.awaitingReplay = false;
    entry.receipt.retiredOnExit = true;
    entry.receipt.stage = "deferred-thread-exited";
    entry.thread.Reset(); // 已核验原对象退出，挂起债不再存在；不是Resume成功。
    last_ = &entry;
}

NativeDebugError NativeDeferredExecution::Release(Entry& entry, bool rollback) noexcept {
    auto& r = entry.receipt;
    last_ = &entry;
    if (!r.suspendOwned) return {}; // 重复释放不再调用ResumeThread。
    if (const auto error = Identity(entry); error) { Failed(entry, error); return error; }
    const auto wait = WaitForSingleObject(entry.thread.Get(), 0);
    if (wait == WAIT_OBJECT_0) { Retire(entry); return {}; }
    if (wait != WAIT_TIMEOUT) {
        const auto error = Error("deferred-wait-thread"); Failed(entry, error); return error;
    }
    const auto previous = ResumeThread(entry.thread.Get()); // 仅归还本次成功Suspend取得的一次债。
    if (previous == static_cast<DWORD>(-1)) {
        const auto error = Error("deferred-resume-thread"); Failed(entry, error); return error;
    }
    r.suspendOwned = false;
    if (!previous) {
        // 外部已消耗挂起时不能再借下一次挂起偿债；停止重试并保留可见首错。
        const NativeDebugError error{"deferred-suspend-debt-lost", ERROR_INVALID_STATE};
        Failed(entry, error);
        if (!r.deferred) entry.thread.Reset();
        return error;
    }
    r.suspendReleased = true;
    r.stage = rollback ? "deferred-suspend-rolled-back" : "deferred-suspend-released-awaiting-event";
    if (!r.deferred) { r.awaitingReplay = false; entry.thread.Reset(); }
    return {};
}

NativeDebugError NativeDeferredExecution::ReleaseAll() noexcept {
    NativeDebugError first;
    for (auto& entry : entries_) {
        if (!entry.receipt.suspendOwned) continue;
        const auto error = Release(entry);
        if (!first && error) first = error; // 某项失败仍继续结清其它各自原债。
    }
    return first;
}

NativeDebugError NativeDeferredExecution::Observe(const DEBUG_EVENT& event, const NativePendingEvent& actual,
    const OwnerIdentity& owner, HANDLE process, HANDLE lifecycleThread) noexcept {
    NativeDebugError first;
    for (auto& entry : entries_) {
        auto& r = entry.receipt;
        if (!r.suspendOwned && !r.awaitingReplay) continue;
        if (event.dwProcessId != r.key.pid) continue;
        if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) { Retire(entry); continue; }
        // 原EXIT_THREAD及slot/债的同一强对象共同证明退出；Continue前句柄未必已signaled。
        if (event.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT && event.dwThreadId == r.key.thread.tid) {
            if (const auto error = ExitThreadIdentity(entry, event, actual, owner, process, lifecycleThread); error) {
                Failed(entry, error); if (!first) first = error;
            } else Retire(entry); // 只免除该原对象自己的债，不冒充Resume成功。
            continue;
        }
        if (actual.exceptionThreadCreationTime != r.key.thread.creationTime || !SameException(entry.original, event)) continue;
        if (r.suspendOwned) {
            const NativeDebugError error{"deferred-event-replayed-before-own-release", ERROR_INVALID_STATE};
            Failed(entry, error); if (!first) first = error;
            // 重投递本身证明该线程已不受本次挂起限制；不能再Resume一个可能属于外部的新计数。
            r.suspendOwned = false;
        }
        if (const auto error = Identity(entry); error) { Failed(entry, error); if (!first) first = error; continue; }
        if (actual.exceptionContextError || actual.exceptionThreadInstructionPointer != r.key.address) {
            const NativeDebugError error{"deferred-replayed-thread-context-changed",
                actual.exceptionContextError ? actual.exceptionContextError : ERROR_INVALID_DATA};
            Failed(entry, error); if (!first) first = error;
        }
        entry.replayKey.serial = actual.event.serial;
        r.replayedEvent.emplace(std::move(entry.replayKey));
        r.awaitingReplay = false;
        r.stage = "deferred-execution-event-replayed";
        entry.thread.Reset();
        last_ = &entry;
    }
    return first;
}

bool NativeDeferredExecution::HasObligations() const noexcept {
    return std::any_of(entries_.begin(), entries_.end(), [](const auto& entry) {
        return entry.receipt.suspendOwned || entry.receipt.awaitingReplay;
    });
}

bool NativeDeferredExecution::Replayed(const NativeEventKey& event) const noexcept {
    return std::any_of(entries_.begin(), entries_.end(), [&](const auto& entry) {
        return entry.receipt.replayedEvent && *entry.receipt.replayedEvent == event;
    });
}

void NativeDeferredExecution::Snapshot(NativeControlResult& result) const {
    if (last_) result.deferredExecution = last_->receipt;
    for (const auto& entry : entries_) {
        if (entry.receipt.suspendOwned || entry.receipt.awaitingReplay) result.deferredExecutions.push_back(entry.receipt);
    }
}

} // namespace ks::cli::behavior_analysis::control::native_owner_detail
