#include "NativeDebugAdmission.h"
#include "NativePrivateExecutionPage.h"
#include <TlHelp32.h>
#include <winternl.h>
#include <array>
#include <cstddef>
#include <algorithm>
#include <bcrypt.h>
#include <objbase.h>
#include <charconv>
#include <new>
#include <cstring>
#include <chrono>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ole32.lib")

namespace ks::cli::behavior_analysis::control::native_owner_detail {
namespace {
using Handle = NativeDebugHandle;
using NativeError = NativeDebugError;
class ThreadCaptureInterval final {
public:
    ThreadCaptureInterval(NativeOwnerTiming* timing, NativeOwnerTimingStage stage) noexcept
        : value_(timing ? &(*timing)[static_cast<std::size_t>(stage)] : nullptr),
          started_(std::chrono::steady_clock::now()) {}
    ~ThreadCaptureInterval() noexcept {
        if (!value_) return;
        const auto error = GetLastError();
        const auto elapsed = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - started_).count());
        ++value_->calls; value_->totalNs += elapsed; value_->maxNs = (std::max)(value_->maxNs, elapsed);
        SetLastError(error);
    }
private:
    NativeOwnerIntervalTiming* value_;
    std::chrono::steady_clock::time_point started_;
};
NativeError WinError(const char* stage) {
    const auto error = GetLastError();
    return {stage, error ? error : ERROR_GEN_FAILURE};
}
constexpr std::uint64_t kDr0Mask = 0x000f0003;
constexpr std::uint32_t kResumeFlag = 0x10000;
NativeRecoveryRegisters RecoveryRegisters(const NativeDebugRegisterContext& context) {
    return {context.addresses, context.dr6, context.dr7};
}
NativeRegisterContextSnapshot RegisterSnapshot(const NativeDebugRegisterContext& context, bool control = true) {
    return {control ? std::optional(context.ip) : std::nullopt,
        control ? std::optional(context.flags) : std::nullopt,
        context.addresses, context.dr6, context.dr7, context.wow64};
}
NativeError RegisterWriteError(NativeError error, const NativeRegisterWriteDiagnostic& diagnostic,
    const char* stage = nullptr) {
    if (stage) error.stage = stage;
    error.registerWrite = diagnostic;
    return error;
}
bool FitsWow64Registers(const NativeDebugRegisterContext& context) {
    return context.ip <= MAXDWORD && context.dr6 <= MAXDWORD && context.dr7 <= MAXDWORD &&
        std::all_of(context.addresses.begin(), context.addresses.end(), [](auto address) { return address <= MAXDWORD; });
}
NativeError DebugStateConflict(const char* stage, DWORD tid, std::uint64_t creation,
    const NativeDebugRegisterContext& context, DWORD code = ERROR_BUSY) {
    NativeThreadDebugConflict conflict;
    conflict.tid = tid;
    conflict.creationFileTime = creation;
    conflict.addresses = context.addresses;
    conflict.dr6 = context.dr6;
    conflict.dr7 = context.dr7;
    conflict.flags = context.flags;
    return {stage, code, conflict};
}
DWORD SuspendNativeSlot(NativeDebugSlot& slot) {
#if defined(_M_X64)
    if (slot.wow64) return Wow64SuspendThread(slot.thread.Get());
#else
    if (slot.wow64) { SetLastError(ERROR_NOT_SUPPORTED); return static_cast<DWORD>(-1); }
#endif
    return SuspendThread(slot.thread.Get());
}
NativeError ReleaseNativeSlotSuspend(NativeDebugSlot& slot, NativeSelectedStackRecovery* evidence = nullptr) {
    const auto previous = ResumeThread(slot.thread.Get()); // 只归还本端记录的一次，绝不循环清外部暂停。
    if (evidence) evidence->resumeReturn = previous;
    if (previous == static_cast<DWORD>(-1)) return WinError("resume-thread-scope-suspend");
    slot.scopeSuspendOwned = false;
    if (previous) ++slot.suspendReleases;
    return previous ? NativeError{} : NativeError{"thread-scope-owned-suspend-missing", ERROR_INVALID_STATE};
}
NativeError CheckUser(HANDLE target) {
    Handle ours;
    Handle theirs;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return WinError("open-owner-token");
    ours.Reset(token);
    if (!OpenProcessToken(target, TOKEN_QUERY, &token)) return WinError("open-target-token");
    theirs.Reset(token);
    struct UserBuffer { TOKEN_USER user; std::array<std::byte, SECURITY_MAX_SID_SIZE> sidStorage; } ourUser{}, targetUser{};
    DWORD bytes = 0;
    if (!GetTokenInformation(ours.Get(), TokenUser, &ourUser, sizeof(ourUser), &bytes) ||
        !GetTokenInformation(theirs.Get(), TokenUser, &targetUser, sizeof(targetUser), &bytes))
        return WinError("read-user-sid");
    if (!EqualSid(ourUser.user.User.Sid, targetUser.user.User.Sid)) return {"same-user-required", ERROR_ACCESS_DENIED};
    DWORD ourSession = 0;
    DWORD targetSession = 0;
    if (!GetTokenInformation(ours.Get(), TokenSessionId, &ourSession, sizeof(ourSession), &bytes) ||
        !GetTokenInformation(theirs.Get(), TokenSessionId, &targetSession, sizeof(targetSession), &bytes))
        return WinError("read-token-session");
    return ourSession == targetSession ? NativeError{} : NativeError{"same-session-required", ERROR_ACCESS_DENIED};
}
}

NativeDebugError ReadNativeDebugRegisterContext(HANDLE thread, bool wow64, NativeDebugRegisterContext& context,
    std::optional<NativeRegisterCallResult>* actualCall) {
    if (actualCall) actualCall->reset();
    NativeDebugRegisterContext read;
    read.wow64 = wow64;
    if (wow64) {
#if defined(_M_X64)
        WOW64_CONTEXT native{};
        constexpr DWORD requested = WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_DEBUG_REGISTERS;
        native.ContextFlags = requested;
        const bool succeeded = Wow64GetThreadContext(thread, &native) != FALSE;
        const auto error = succeeded ? NativeError{} : WinError("read-wow64-debug-register-context");
        if (actualCall) *actualCall = NativeRegisterCallResult{requested,
            succeeded ? std::optional<std::uint32_t>(native.ContextFlags) : std::nullopt, succeeded, error.code};
        if (error) return error;
        read.ip = native.Eip;
        read.flags = native.EFlags;
        read.addresses = {native.Dr0, native.Dr1, native.Dr2, native.Dr3};
        read.dr6 = native.Dr6;
        read.dr7 = native.Dr7;
#else
        return {"wow64-debug-register-owner-unsupported", ERROR_NOT_SUPPORTED};
#endif
    } else {
        CONTEXT native{};
        constexpr DWORD requested = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
        native.ContextFlags = requested;
        const bool succeeded = GetThreadContext(thread, &native) != FALSE;
        const auto error = succeeded ? NativeError{} : WinError("read-native-debug-register-context");
        if (actualCall) *actualCall = NativeRegisterCallResult{requested,
            succeeded ? std::optional<std::uint32_t>(native.ContextFlags) : std::nullopt, succeeded, error.code};
        if (error) return error;
        read.ip = InstructionPointer(native);
        read.flags = native.EFlags;
        read.addresses = {native.Dr0, native.Dr1, native.Dr2, native.Dr3};
        read.dr6 = native.Dr6;
        read.dr7 = native.Dr7;
    }
    context = read; // 失败时不把零值或其它架构上下文冒充成原线程事实。
    return {};
}

NativeDebugError WriteNativeDebugRegisterContext(HANDLE thread, const NativeDebugRegisterContext& context, bool writeControl,
    NativeRegisterWriteDiagnostic* diagnostic) {
    NativeRegisterWriteDiagnostic local;
    auto& actual = diagnostic ? *diagnostic : local;
    actual.controlReadBeforeWrite.reset();
    actual.submitted.reset(); actual.write.reset();
    actual.readback.reset(); actual.readbackRead.reset();
    const auto fail = [&](NativeError error) { return RegisterWriteError(std::move(error), actual); };
    if (context.wow64) {
        if (!FitsWow64Registers(context)) return fail({"wow64-debug-register-value-overflow", ERROR_ARITHMETIC_OVERFLOW});
#if defined(_M_X64)
        WOW64_CONTEXT native{};
        const DWORD requested = WOW64_CONTEXT_DEBUG_REGISTERS | (writeControl ? WOW64_CONTEXT_CONTROL : 0);
        native.ContextFlags = requested;
        if (writeControl) {
            const bool succeeded = Wow64GetThreadContext(thread, &native) != FALSE;
            const auto error = succeeded ? NativeError{} : WinError("read-wow64-debug-control-before-write");
            actual.controlReadBeforeWrite = NativeRegisterCallResult{requested,
                succeeded ? std::optional<std::uint32_t>(native.ContextFlags) : std::nullopt, succeeded, error.code};
            if (error) return fail(error);
            if (!actual.before) actual.before = NativeRegisterContextSnapshot{native.Eip, native.EFlags,
                {native.Dr0, native.Dr1, native.Dr2, native.Dr3}, native.Dr6, native.Dr7, true};
            if (((native.EFlags ^ context.flags) & ~kResumeFlag) != 0)
                return fail({"debug-control-only-resume-flag-supported", ERROR_INVALID_PARAMETER});
            native.EFlags = (native.EFlags & ~kResumeFlag) | (context.flags & kResumeFlag);
        }
        native.Dr0 = static_cast<DWORD>(context.addresses[0]);
        native.Dr1 = static_cast<DWORD>(context.addresses[1]);
        native.Dr2 = static_cast<DWORD>(context.addresses[2]);
        native.Dr3 = static_cast<DWORD>(context.addresses[3]);
        native.Dr6 = static_cast<DWORD>(context.dr6);
        native.Dr7 = static_cast<DWORD>(context.dr7);
        native.ContextFlags = requested;
        actual.submitted = RegisterSnapshot(context, writeControl);
        if (writeControl) { actual.submitted->ip = native.Eip; actual.submitted->flags = native.EFlags; }
        const bool succeeded = Wow64SetThreadContext(thread, &native) != FALSE;
        const auto error = succeeded ? NativeError{} : WinError("write-wow64-debug-register-context");
        actual.write = NativeRegisterCallResult{requested, std::nullopt, succeeded, error.code};
        if (error) return fail(error);
#else
        return fail({"wow64-debug-register-owner-unsupported", ERROR_NOT_SUPPORTED});
#endif
    } else {
#if defined(_M_IX86)
        if (!FitsWow64Registers(context)) return fail({"native-debug-register-value-overflow", ERROR_ARITHMETIC_OVERFLOW});
#endif
        CONTEXT native{};
        const DWORD requested = CONTEXT_DEBUG_REGISTERS | (writeControl ? CONTEXT_CONTROL : 0);
        native.ContextFlags = requested;
        if (writeControl) {
            const bool succeeded = GetThreadContext(thread, &native) != FALSE;
            const auto error = succeeded ? NativeError{} : WinError("read-native-debug-control-before-write");
            actual.controlReadBeforeWrite = NativeRegisterCallResult{requested,
                succeeded ? std::optional<std::uint32_t>(native.ContextFlags) : std::nullopt, succeeded, error.code};
            if (error) return fail(error);
            if (!actual.before) actual.before = NativeRegisterContextSnapshot{InstructionPointer(native), native.EFlags,
                {native.Dr0, native.Dr1, native.Dr2, native.Dr3}, native.Dr6, native.Dr7, false};
            if (((native.EFlags ^ context.flags) & ~kResumeFlag) != 0)
                return fail({"debug-control-only-resume-flag-supported", ERROR_INVALID_PARAMETER});
            native.EFlags = (native.EFlags & ~kResumeFlag) | (context.flags & kResumeFlag);
        }
        native.Dr0 = static_cast<decltype(native.Dr0)>(context.addresses[0]);
        native.Dr1 = static_cast<decltype(native.Dr1)>(context.addresses[1]);
        native.Dr2 = static_cast<decltype(native.Dr2)>(context.addresses[2]);
        native.Dr3 = static_cast<decltype(native.Dr3)>(context.addresses[3]);
        native.Dr6 = static_cast<decltype(native.Dr6)>(context.dr6);
        native.Dr7 = static_cast<decltype(native.Dr7)>(context.dr7);
        native.ContextFlags = requested;
        actual.submitted = RegisterSnapshot(context, writeControl);
        if (writeControl) { actual.submitted->ip = InstructionPointer(native); actual.submitted->flags = native.EFlags; }
        const bool succeeded = SetThreadContext(thread, &native) != FALSE;
        const auto error = succeeded ? NativeError{} : WinError("write-native-debug-register-context");
        actual.write = NativeRegisterCallResult{requested, std::nullopt, succeeded, error.code};
        if (error) return fail(error);
    }
    return {}; // ip从未提交；CONTROL来自同一冻结线程，SP和其余控制字段保持原值。
}

std::optional<DWORD64> DebugControl(std::uint32_t dataBytes) noexcept {
    constexpr DWORD64 write = 1ull << 16;
    switch (dataBytes) {
    case 0: return 1;
    case 1: return 1 | write;
    case 2: return 1 | write | (1ull << 18);
    case 4: return 1 | write | (3ull << 18);
    case 8: return 1 | write | (2ull << 18);
    default: return std::nullopt;
    }
}

std::uintptr_t InstructionPointer(const CONTEXT& context) noexcept {
#if defined(_M_X64)
    return context.Rip;
#else
    return context.Eip; // Win32仍可编译，原准入不放行该后端。
#endif
}

std::uint64_t FileTime(FILETIME value) noexcept {
    return (static_cast<std::uint64_t>(value.dwHighDateTime) << 32) | value.dwLowDateTime;
}

std::optional<std::uint64_t> ReadQpc() noexcept {
    LARGE_INTEGER counter{};
    if (!QueryPerformanceCounter(&counter) || counter.QuadPart < 0) return std::nullopt;
    return static_cast<std::uint64_t>(counter.QuadPart);
}

bool AbsoluteModulePath(std::wstring_view path) {
    return path.size() >= 4 && path.size() < MAX_PATH && path.find(L'\0') == path.npos &&
        ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) &&
        path[1] == L':' && path[2] == L'\\';
}

bool IsNativeRequestedInterrupt(HANDLE process, HANDLE thread, const DEBUG_EVENT& event,
    std::uint64_t breakpointAddress, bool wow64Breakpoint) {
    if (!thread || event.dwDebugEventCode != EXCEPTION_DEBUG_EVENT || !event.u.Exception.dwFirstChance ||
        (event.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT &&
            (!wow64Breakpoint || event.u.Exception.ExceptionRecord.ExceptionCode != 0x4000001fu)) ||
        reinterpret_cast<std::uintptr_t>(event.u.Exception.ExceptionRecord.ExceptionAddress) != breakpointAddress ||
        GetProcessId(process) != event.dwProcessId || GetThreadId(thread) != event.dwThreadId ||
        GetProcessIdOfThread(thread) != event.dwProcessId || WaitForSingleObject(thread, 0) != WAIT_TIMEOUT) return false;
    FILETIME created{}, exited{}, kernel{}, user{};
    return GetThreadTimes(thread, &created, &exited, &kernel, &user) && FileTime(created) != 0;
}

NativeDebugError CaptureNativeInterruptThread(NativeDebugHandle& heldThread, const DEBUG_EVENT& event) {
    const auto thread = event.u.CreateThread.hThread;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (GetThreadId(thread) != event.dwThreadId || GetProcessIdOfThread(thread) != event.dwProcessId ||
        !GetThreadTimes(thread, &created, &exited, &kernel, &user) || !FileTime(created))
        return {"interrupt-thread-identity-unavailable", ERROR_INVALID_DATA};
    if (heldThread && !CompareObjectHandles(heldThread.Get(), thread))
        return {"interrupt-thread-object-conflict", ERROR_INVALID_DATA};
    HANDLE duplicate = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), thread, GetCurrentProcess(), &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS))
        return WinError("hold-interrupt-thread");
    heldThread.Reset(duplicate);
    return {};
}

static NativeDebugError EnrollNativeBreakpointThreadImpl(NativeDebugSlots& slots, DWORD pid, DWORD tid, HANDLE eventThread,
    std::uint64_t address, DWORD64 control, std::uint64_t revision, bool pageMode, bool wow64, bool imageEntry) {
    constexpr auto mask = kDr0Mask;
    if (!pageMode && wow64 && (address > MAXDWORD || control > MAXDWORD))
        return {"wow64-breakpoint-value-overflow", ERROR_ARITHMETIC_OVERFLOW};
    if (const auto old = slots.find(tid); old != slots.end()) {
        if (!eventThread)
        {
            return {"breakpoint-thread-object-required", ERROR_INVALID_HANDLE};
        }
        if (CompareObjectHandles(old->second.thread.Get(), eventThread))
        {
            FILETIME created{}, exited{}, kernel{}, user{};
            if (GetThreadId(eventThread) != tid || GetProcessIdOfThread(eventThread) != pid ||
                !GetThreadTimes(eventThread, &created, &exited, &kernel, &user) ||
                !old->second.creationTime || FileTime(created) != old->second.creationTime)
                return {"breakpoint-thread-instance-mismatch", ERROR_INVALID_HANDLE};
            // 已登记不等于目前仍武装；安装失败或目标改写DR0后，不能让旧槽位掩盖覆盖缺口。
            if (pageMode)
            {
                return {}; // NX登记只保留线程对象，页保护由原owner统一核验。
            }
            if (old->second.wow64 != wow64 || old->second.scopeOnly)
                return {"breakpoint-thread-architecture-or-slot-mismatch", ERROR_INVALID_STATE};
            NativeRegisterWriteDiagnostic diagnostic;
            NativeDebugRegisterContext observed; // 只读原架构硬件槽位，不重写目标TF/IP或其它调试槽。
            if (const auto error = ReadNativeDebugRegisterContext(old->second.thread.Get(), old->second.wow64, observed,
                &diagnostic.beforeRead); error)
            {
                return RegisterWriteError(error, diagnostic, "read-enrolled-breakpoint-thread");
            }
            diagnostic.before = RegisterSnapshot(observed);
            if (imageEntry && (observed.dr6 & 0xe00f))
                return RegisterWriteError(DebugStateConflict("competing-thread-debug-state", tid,
                    old->second.creationTime, observed), diagnostic);
            if (observed.addresses[0] != address || (observed.dr7 & mask) != control)
            {
                return RegisterWriteError(DebugStateConflict("enrolled-breakpoint-thread-no-longer-armed", tid,
                    old->second.creationTime, observed, ERROR_INVALID_DATA), diagnostic);
            }
            return {}; // 同一强对象且实际槽位仍与当前绑定一致，重复登记没有写入副作用。
        }
        if (WaitForSingleObject(old->second.thread.Get(), 0) != WAIT_OBJECT_0)
            return {"breakpoint-thread-object-conflict", ERROR_INVALID_DATA};
        slots.erase(old); // 精确旧对象退出后才允许登记复用的TID。
    }
    if (slots.size() >= 1024) return {"breakpoint-thread-capacity", ERROR_BUFFER_OVERFLOW};
    NativeDebugHandle thread(OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION |
        THREAD_SUSPEND_RESUME | SYNCHRONIZE, FALSE, tid));
    if (!thread) return WinError("open-breakpoint-thread");
    if (GetProcessIdOfThread(thread.Get()) != pid || GetThreadId(thread.Get()) != tid ||
        !eventThread || !CompareObjectHandles(thread.Get(), eventThread))
        return {"breakpoint-thread-object-mismatch", ERROR_INVALID_DATA};
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetThreadTimes(thread.Get(), &created, &exited, &kernel, &user) || !FileTime(created))
        return {"breakpoint-thread-instance-unavailable", ERROR_INVALID_DATA};
    if (pageMode) {
        // NX由进程页保护触发；登记强线程身份即可，不占DR0，也不接管目标已有TF/DR状态。
        slots.emplace(tid, NativeDebugSlot{std::move(thread), 0, 0, revision,
            NativeFollowSlotState{control, std::nullopt, std::nullopt}, false, true});
        slots.at(tid).creationTime = FileTime(created);
        slots.at(tid).wow64 = wow64;
        return {};
    }
    NativeRegisterWriteDiagnostic diagnostic;
    NativeDebugRegisterContext context;
    if (const auto error = ReadNativeDebugRegisterContext(thread.Get(), wow64, context, &diagnostic.beforeRead); error)
        return RegisterWriteError(error, diagnostic, "read-breakpoint-thread-context");
    diagnostic.before = RegisterSnapshot(context);
    if ((context.dr7 & 0xff) || (context.flags & 0x100))
        return RegisterWriteError(DebugStateConflict("competing-thread-debug-state", tid, FileTime(created), context), diagnostic);
    // 精确映像槽需要后继纯B0归属；只检查下面实际安装所用的同一次原context，
    // 不清已有DR6、不另读一份上下文，也不把此要求加给旧通用硬件入口。
    if (imageEntry && (context.dr6 & 0xe00f))
        return RegisterWriteError(DebugStateConflict("competing-thread-debug-state", tid, FileTime(created), context), diagnostic);
    HANDLE duplicate = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), thread.Get(), GetCurrentProcess(), &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS))
        return RegisterWriteError(WinError("hold-breakpoint-thread"), diagnostic);
    slots.emplace(tid, NativeDebugSlot{NativeDebugHandle(duplicate), context.addresses[0], context.dr7 & mask, revision,
        NativeFollowSlotState{control, std::nullopt, std::nullopt}}); // 写入结果未知时原账也已在owner内。
    slots.at(tid).creationTime = FileTime(created);
    slots.at(tid).wow64 = wow64;
    slots.at(tid).originalRegisters = RecoveryRegisters(context);
    context.addresses[0] = address;
    context.dr7 = (context.dr7 & ~mask) | control;
    if (const auto error = WriteNativeDebugRegisterContext(thread.Get(), context, false, &diagnostic); error)
        return RegisterWriteError(error, diagnostic, "arm-breakpoint-thread");
    if (const auto error = ReadNativeDebugRegisterContext(thread.Get(), wow64, context, &diagnostic.readbackRead); error)
        return RegisterWriteError(error, diagnostic, "read-armed-breakpoint-thread");
    diagnostic.readback = RegisterSnapshot(context);
    // 本端只安装DR0及其控制位；其它原值保留在同次诊断，不要求OS逐位回显。
    if (context.addresses[0] != address || (context.dr7 & mask) != control)
        return RegisterWriteError(DebugStateConflict("verify-armed-breakpoint-thread", tid,
            FileTime(created), context, ERROR_INVALID_DATA), diagnostic);
    return {};
}

NativeDebugError EnrollNativeBreakpointThread(NativeDebugSlots& slots, DWORD pid, DWORD tid, HANDLE eventThread,
    std::uint64_t address, DWORD64 control, std::uint64_t revision, bool pageMode, bool wow64) {
    return EnrollNativeBreakpointThreadImpl(slots, pid, tid, eventThread, address, control, revision, pageMode, wow64, false);
}

NativeDebugError EnrollNativeImageBreakpointThread(NativeDebugSlots& slots, DWORD pid, DWORD tid, HANDLE eventThread,
    std::uint64_t address, std::uint64_t revision, bool wow64) {
    if (!address) return {"image-breakpoint-address-required", ERROR_INVALID_ADDRESS};
    return EnrollNativeBreakpointThreadImpl(slots, pid, tid, eventThread, address, 1, revision, false, wow64, true);
}

NativeDebugError RearmNativeInitialThread(NativeDebugSlots& slots, DWORD pid, DWORD tid,
    HANDLE initialThread, std::uint64_t address, DWORD64 control) {
    constexpr auto mask = kDr0Mask;
    const auto found = slots.find(tid);
    if (!initialThread || !address || found == slots.end() || found->second.scopeOnly ||
        GetThreadId(initialThread) != tid || GetProcessIdOfThread(initialThread) != pid ||
        !CompareObjectHandles(initialThread, found->second.thread.Get()))
        return {"image-loader-entry-thread-mismatch", ERROR_INVALID_HANDLE};
    auto& slot = found->second;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetThreadTimes(slot.thread.Get(), &created, &exited, &kernel, &user) ||
        !slot.creationTime || FileTime(created) != slot.creationTime)
        return {"image-loader-entry-thread-instance-mismatch", ERROR_INVALID_HANDLE};
    if (slot.wow64 && (address > MAXDWORD || control > MAXDWORD))
        return {"wow64-breakpoint-value-overflow", ERROR_ARITHMETIC_OVERFLOW};
    NativeRegisterWriteDiagnostic diagnostic;
    NativeDebugRegisterContext context;
    if (const auto error = ReadNativeDebugRegisterContext(slot.thread.Get(), slot.wow64, context, &diagnostic.beforeRead); error)
        return RegisterWriteError(error, diagnostic, "read-image-loader-entry-context");
    diagnostic.before = RegisterSnapshot(context);
    if (context.addresses[0] == address && (context.dr7 & mask) == control) return {};
    // 初始线程的loader可恢复原启动上下文；只接纳原安装前的DR0组合，绝不擦除新的外部槽位。
    if (context.addresses[0] != slot.originalAddress || (context.dr7 & mask) != slot.originalControl ||
        (context.dr7 & 0xff) || (context.flags & 0x100))
        return RegisterWriteError(DebugStateConflict("image-loader-entry-debug-conflict", tid, FileTime(created), context), diagnostic);
    context.addresses[0] = address;
    context.dr7 = (context.dr7 & ~mask) | control;
    if (const auto error = WriteNativeDebugRegisterContext(slot.thread.Get(), context, false, &diagnostic); error)
        return RegisterWriteError(error, diagnostic, "rearm-image-loader-entry-context");
    if (const auto error = ReadNativeDebugRegisterContext(slot.thread.Get(), slot.wow64, context, &diagnostic.readbackRead); error)
        return RegisterWriteError(error, diagnostic, "read-rearmed-image-loader-entry-context");
    diagnostic.readback = RegisterSnapshot(context);
    if (context.addresses[0] != address || (context.dr7 & mask) != control)
        return RegisterWriteError(DebugStateConflict("verify-rearmed-image-loader-entry-context", tid,
            slot.creationTime, context, ERROR_INVALID_DATA), diagnostic);
    return {};
}

static NativeDebugError RestoreNativeBreakpointThreadsImpl(NativeDebugSlots& slots, std::uint64_t address, DWORD selectedTid,
    NativeSelectedStackRecovery* evidence, const NativeDebugRegisterContext* alreadyRead = nullptr,
    const std::optional<NativeRegisterCallResult>* alreadyReadCall = nullptr) {
    constexpr auto mask = kDr0Mask;
    NativeDebugError first;
    for (auto it = slots.begin(); it != slots.end();) {
        if (selectedTid && it->first != selectedTid) { ++it; continue; }
        auto& slot = it->second;
        // 可选输出只冻结本次原调用，不增加查询、挂起或恢复。调用者预先分配记录。
        if (evidence) {
            evidence->scopeOnly = slot.scopeOnly;
            evidence->backup = slot.originalRegisters;
            evidence->suspendOwnedBefore = slot.scopeSuspendOwned;
            evidence->suspendIncrements = slot.suspendIncrements;
            evidence->suspendReleases = slot.suspendReleases;
            evidence->suspendReturn = slot.suspendReturn;
        }
        const auto thread = slot.thread.Get();
        NativeDebugError error;
        NativeRegisterWriteDiagnostic diagnostic;
        const auto wait = WaitForSingleObject(thread, 0);
        if (evidence) { evidence->lifetimeWait = wait; evidence->threadExited = wait == WAIT_OBJECT_0; }
        if (wait == WAIT_FAILED) error = WinError("check-breakpoint-thread-lifetime");
        else if (wait == WAIT_TIMEOUT && !slot.scopeOnly) {
            NativeDebugRegisterContext context;
            if (alreadyRead && selectedTid == it->first) {
                context = *alreadyRead;
                if (alreadyReadCall) diagnostic.beforeRead = *alreadyReadCall;
            }
            else if (const auto read = ReadNativeDebugRegisterContext(thread, slot.wow64, context, &diagnostic.beforeRead); read)
                error = {"read-breakpoint-restore-context", read.code};
            if (!error && context.wow64 != slot.wow64)
                error = {"breakpoint-restore-context-architecture-mismatch", ERROR_INVALID_DATA};
            if (!error) {
                diagnostic.before = RegisterSnapshot(context);
                if (evidence) evidence->before = RecoveryRegisters(context);
                if (context.addresses[0] != slot.originalAddress || (context.dr7 & mask) != slot.originalControl) {
                    const auto control = context.dr7 & mask; // 地址转换仅接受本端明确写过的地址/类型组合。
                    const bool expected = context.addresses[0] == address && (control == slot.followState.expectedControl ||
                        (!slot.followState.alternateAddress && slot.followState.alternateControl &&
                            control == *slot.followState.alternateControl)); // 原私有同址转换保留旧语义。
                    const bool alternate = slot.followState.alternateAddress && context.addresses[0] == *slot.followState.alternateAddress &&
                        control == slot.followState.alternateControl.value_or(slot.followState.expectedControl); // 映像转换另一种可能状态。
                    if (!expected && !alternate)
                        error = DebugStateConflict("breakpoint-slot-restore-conflict", it->first, slot.creationTime, context);
                    else {
                        context.addresses[0] = slot.originalAddress;
                        context.dr7 = (context.dr7 & ~mask) | slot.originalControl;
                        context.dr6 &= ~std::uint64_t{1};
                        const auto submitted = RecoveryRegisters(context);
                        const auto write = WriteNativeDebugRegisterContext(thread, context, false, &diagnostic);
                        const bool set = !write;
                        if (!set) error = {"restore-breakpoint-thread", write.code};
                        if (evidence) {
                            if (diagnostic.write) evidence->submitted = submitted;
                            evidence->setSucceeded = diagnostic.write
                                ? std::optional(diagnostic.write->succeeded) : std::nullopt;
                        }
                        if (set) {
                            if (const auto read = ReadNativeDebugRegisterContext(thread, slot.wow64, context, &diagnostic.readbackRead); read)
                                error = {"read-restored-breakpoint-thread", read.code};
                            else {
                                diagnostic.readback = RegisterSnapshot(context);
                                // 恢复责任只覆盖原DR0及本端控制位。完整原值仍保留作诊断，
                                // 不能把OS控制/保留位的回显差异升级为另一份槽或暂停债。
                                const bool matched = context.addresses[0] == slot.originalAddress &&
                                    (context.dr7 & mask) == slot.originalControl;
                                if (evidence) { evidence->readback = RecoveryRegisters(context); evidence->readbackMatched = matched; }
                                if (!matched) error = DebugStateConflict("verify-restored-breakpoint-thread", it->first,
                                    slot.creationTime, context, ERROR_INVALID_DATA);
                            }
                        }
                    }
                }
                // 已是原值时只保留before；没有Set后的Get，readback及其匹配仍为Unknown。
            }
        } else if (wait != WAIT_OBJECT_0 && wait != WAIT_TIMEOUT) error = {"check-breakpoint-thread-lifetime", ERROR_INVALID_DATA};
        if (slot.scopeSuspendOwned && !error) {
            if (wait == WAIT_OBJECT_0) slot.scopeSuspendOwned = false;
            else error = ReleaseNativeSlotSuspend(slot, evidence);
        }
        if (evidence) {
            evidence->suspendOwnedAfter = slot.scopeSuspendOwned;
            evidence->suspendReleases = slot.suspendReleases;
            evidence->slotRemaining = bool(error);
            evidence->error = error.code;
            evidence->stage = error ? error.stage : "original-thread-responsibility-settled";
        }
        if (error && (diagnostic.beforeRead || diagnostic.before || diagnostic.write))
            error = RegisterWriteError(std::move(error), diagnostic);
        if (error) { if (!first) first = error; ++it; }
        else it = slots.erase(it); // 逐项确认，单项失败不丢失责任，也不跳过其它线程。
    }
    return first;
}

NativeDebugError RestoreNativeBreakpointThreads(NativeDebugSlots& slots, std::uint64_t address, DWORD selectedTid,
    NativeSelectedStackRecovery* evidence) {
    return RestoreNativeBreakpointThreadsImpl(slots, address, selectedTid, evidence);
}

NativeDebugError RestoreNativeImageBreakpointThread(NativeDebugSlots& slots, DWORD pid, DWORD tid,
    std::uint64_t creation, std::uint64_t address, NativeImageBreakpointFreeze freeze, bool& raised,
    std::optional<NativeEventKey> frozenBy) {
    raised = false;
    const auto found = slots.find(tid);
    if (found == slots.end()) return {}; // 已实际结清的原槽不重复取得线程或暂停。
    auto& slot = found->second;
    const auto thread = slot.thread.Get();
    NativeRegisterWriteDiagnostic diagnostic;
    diagnostic.threadRestore.emplace();
    auto& restore = *diagnostic.threadRestore;
    restore.pid = pid; restore.tid = tid;
    restore.creationFileTime = creation; restore.address = address;
    restore.freeze = freeze; restore.frozenBy = std::move(frozenBy);
    bool strongInstance = false;
    const auto fail = [&](NativeError error) {
        // 保留原失败码；只用原slot句柄记录失败后的实际生存事实，不按错误5或裸TID推退出。
        if (strongInstance) {
            const auto after = WaitForSingleObject(thread, 0);
            restore.afterFailureLifetimeWait = after;
            if (after == WAIT_OBJECT_0) {
                FILETIME actualCreated{}, actualExited{}, kernel{}, user{};
                if (GetThreadTimes(thread, &actualCreated, &actualExited, &kernel, &user) &&
                    FileTime(actualCreated) == creation && FileTime(actualExited))
                    restore.exitFileTime = FileTime(actualExited);
            }
        }
        if (error.registerWrite) {
            error.registerWrite->threadRestore = restore;
            return error;
        }
        return RegisterWriteError(std::move(error), diagnostic);
    };
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!pid || !tid || !creation || !address || creation != slot.creationTime ||
        GetThreadId(thread) != tid || GetProcessIdOfThread(thread) != pid ||
        !GetThreadTimes(thread, &created, &exited, &kernel, &user) || FileTime(created) != creation)
        return fail({"image-breakpoint-restore-thread-instance-mismatch", ERROR_INVALID_HANDLE});
    strongInstance = true;
    if ((freeze != NativeImageBreakpointFreeze::None && freeze != NativeImageBreakpointFreeze::CoveredByOriginalDebugEvent &&
        freeze != NativeImageBreakpointFreeze::OwnedEntryDebugEvent) ||
        (freeze != NativeImageBreakpointFreeze::None && (!restore.frozenBy ||
            restore.frozenBy->backendInstanceId.empty() || !restore.frozenBy->serial)))
        return fail({"image-breakpoint-restore-freeze-source-missing", ERROR_INVALID_DATA});
    if (slot.scopeOnly || slot.followState.expectedControl != 1 || slot.followState.alternateAddress ||
        slot.followState.alternateControl)
        return fail({"image-breakpoint-restore-slot-mismatch", ERROR_INVALID_STATE});
    if (slot.wow64 && address > MAXDWORD)
        return fail({"wow64-breakpoint-value-overflow", ERROR_ARITHMETIC_OVERFLOW});
    const auto wait = WaitForSingleObject(thread, 0);
    const auto waitError = wait == WAIT_FAILED ? WinError("check-image-breakpoint-thread-lifetime") : NativeError{};
    restore.lifetimeWait = wait;
    if (waitError) return fail(waitError);
    if (wait != WAIT_OBJECT_0 && wait != WAIT_TIMEOUT)
        return fail({"check-image-breakpoint-thread-lifetime", ERROR_INVALID_DATA});
    if (freeze == NativeImageBreakpointFreeze::OwnedEntryDebugEvent || wait == WAIT_OBJECT_0) {
        // 仅原owner已认领的入口事件授予消费B0资格；已退出对象仍走原逐项清账。
        const auto error = RestoreNativeBreakpointThreads(slots, address, tid);
        return error ? fail(error) : error;
    }
    if (freeze == NativeImageBreakpointFreeze::None && !slot.scopeSuspendOwned) {
        restore.suspendCalled = true;
        const auto previous = SuspendNativeSlot(slot);
        const auto error = previous == static_cast<DWORD>(-1) ? WinError("suspend-image-breakpoint-restore-thread") : NativeError{};
        restore.suspendReturn = previous;
        if (error) {
            restore.suspendError = error.code;
            return fail(error); // 未取得增量，绝不为这次失败调用Resume。
        }
        slot.scopeSuspendOwned = true;
        slot.suspendReturn = previous;
        ++slot.suspendIncrements;
    }
    // CoveredByOriginalDebugEvent借用原覆盖，不新增Suspend，也不据此消费另一线程的在途B0。
    NativeDebugRegisterContext context;
    if (const auto error = ReadNativeDebugRegisterContext(thread, slot.wow64, context, &diagnostic.beforeRead); error)
        return fail(RegisterWriteError(error, diagnostic, "read-image-breakpoint-restore-context")); // 真正取得的暂停仍留原slot。
    diagnostic.before = RegisterSnapshot(context);
    constexpr std::uint64_t reasons = 0xe00f;
    if ((context.dr6 & reasons) == 1 && context.ip == address && context.addresses[0] == address &&
        (context.dr7 & kDr0Mask) == 1) {
        raised = true; // 同一真实暂停中读到原纯B0，不能先清槽或按地址吞掉待交付事件。
        if (slot.scopeSuspendOwned) {
            if (const auto error = ReleaseNativeSlotSuspend(slot); error) return fail(RegisterWriteError(error, diagnostic));
        }
        return RegisterWriteError({"image-breakpoint-debug-event-in-flight", ERROR_IO_PENDING}, diagnostic);
    }
    auto error = RestoreNativeBreakpointThreadsImpl(slots, address, tid, nullptr, &context, &diagnostic.beforeRead);
    return error ? fail(std::move(error)) : error;
}

NativeDebugError SetNativeBreakpointThreadTracking(NativeDebugSlots& slots, DWORD pid, DWORD tid,
    std::uint64_t creation, std::uint64_t address, DWORD64 control, std::uint64_t revision, bool tracking, bool frozen,
    bool wow64) {
    auto found = slots.find(tid);
    if (!tracking && found == slots.end()) return {};
    const bool contextWow64 = found == slots.end() ? wow64 : found->second.wow64;
    if (contextWow64 && (address > MAXDWORD || control > MAXDWORD))
        return {"wow64-breakpoint-value-overflow", ERROR_ARITHMETIC_OVERFLOW};
    NativeDebugHandle opened;
    if (found == slots.end()) {
        opened.Reset(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
            THREAD_SUSPEND_RESUME | SYNCHRONIZE, FALSE, tid));
        if (!opened) return WinError("open-thread-scope-instance");
    }
    const auto thread = found == slots.end() ? opened.Get() : found->second.thread.Get();
    FILETIME created{}, exited{}, kernel{}, user{};
    if (GetThreadId(thread) != tid || GetProcessIdOfThread(thread) != pid ||
        !creation || !GetThreadTimes(thread, &created, &exited, &kernel, &user) || FileTime(created) != creation ||
        (found != slots.end() && found->second.creationTime != creation))
        return {"thread-scope-instance-mismatch", ERROR_INVALID_HANDLE};
    if (WaitForSingleObject(thread, 0) != WAIT_TIMEOUT) return {"thread-scope-instance-ended", ERROR_PROCESS_ABORTED};
    const bool verifyExisting = tracking && found != slots.end();
    if (verifyExisting) {
        if (found->second.scopeOnly || found->second.scopeSuspendOwned)
            return {"thread-scope-recovery-pending", ERROR_INVALID_STATE};
    }
    if (tracking && !verifyExisting) {
        // 分配先于Suspend；后续每一步失败都有原slot结清挂起及可能写过的DR0。
        if (slots.size() >= 1024) return {"breakpoint-thread-capacity", ERROR_BUFFER_OVERFLOW};
        found = slots.emplace(tid, NativeDebugSlot{std::move(opened), 0, 0, revision,
            NativeFollowSlotState{control, std::nullopt, std::nullopt}, false, true}).first;
    }
    auto& slot = found->second;
    slot.creationTime = creation; // 已有原句柄/FILETIME核验，无额外查询。
    slot.wow64 = contextWow64;
    if (!frozen && !slot.scopeSuspendOwned) {
        const auto previous = SuspendNativeSlot(slot);
        if (previous == static_cast<DWORD>(-1)) {
            const auto error = WinError("suspend-thread-scope-instance");
            if (slot.scopeOnly) slots.erase(found);
            return error;
        }
        slot.scopeSuspendOwned = true;
        slot.suspendReturn = previous;
        ++slot.suspendIncrements;
    }
    if (!tracking) return RestoreNativeBreakpointThreads(slots, address, tid);
    constexpr auto mask = kDr0Mask;
    NativeDebugError error;
    if (verifyExisting) {
        // 重复追踪也须读取真实槽位；运行线程先取得上面的一次挂起，核对后仅归还自身责任。
        error = EnrollNativeBreakpointThread(slots, pid, tid, thread, address, control, revision, false, slot.wow64);
    } else {
        NativeRegisterWriteDiagnostic diagnostic;
        NativeDebugRegisterContext context;
        if (const auto read = ReadNativeDebugRegisterContext(thread, slot.wow64, context, &diagnostic.beforeRead); read)
            error = {"read-thread-scope-context", read.code};
        else {
            diagnostic.before = RegisterSnapshot(context);
            if ((context.dr7 & 0xff) || (context.flags & 0x100))
                error = DebugStateConflict("competing-thread-debug-state", tid, creation, context);
            else {
                slot.originalAddress = context.addresses[0];
                slot.originalControl = context.dr7 & mask;
                slot.creationTime = creation;
                slot.originalRegisters = RecoveryRegisters(context);
                slot.scopeOnly = false; // 在写入前移交恢复责任，Set失败也不能丢掉原值。
                context.addresses[0] = address;
                context.dr7 = (context.dr7 & ~mask) | control;
                if (const auto write = WriteNativeDebugRegisterContext(thread, context, false, &diagnostic); write)
                    error = {"arm-thread-scope-context", write.code};
                else if (const auto readback = ReadNativeDebugRegisterContext(thread, slot.wow64, context, &diagnostic.readbackRead); readback)
                    error = {"read-armed-thread-scope-context", readback.code};
                else {
                    diagnostic.readback = RegisterSnapshot(context);
                    if (context.addresses[0] != address || (context.dr7 & mask) != control)
                        error = DebugStateConflict("verify-armed-thread-scope-context", tid, creation, context, ERROR_INVALID_DATA);
                }
            }
        }
        if (error) {
            error = RegisterWriteError(std::move(error), diagnostic);
            const auto cleanup = RestoreNativeBreakpointThreads(slots, address, tid);
            (void)cleanup; // 首错返回；未确认责任仍在原slots，调用方据此进入恢复。
            return error;
        }
    }
    if (slot.scopeSuspendOwned) {
        const auto released = ReleaseNativeSlotSuspend(slot);
        if (!error) error = released;
    }
    return error;
}

NativeDebugError CheckProcessIdentity(HANDLE process, const NativePauseRequest& request) {
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) return WinError("get-process-times");
    if (GetProcessId(process) != request.pid || FileTime(created) != request.processCreationTime)
        return {"process-instance-mismatch", ERROR_INVALID_PARAMETER};
    return {};
}

NativeDebugError CheckAdmission(HANDLE process, const NativePauseRequest& request,
    bool observationOnly, std::uint32_t* targetMachine) {
    if (const auto error = CheckProcessIdentity(process, request); error) return error;
    const auto wait = WaitForSingleObject(process, 0);
    if (wait == WAIT_FAILED) return WinError("check-process-lifetime");
    if (wait != WAIT_TIMEOUT) return {"process-already-exited", ERROR_PROCESS_ABORTED};
    if (const auto error = CheckUser(process); error) return error;
    BOOL critical = FALSE;
    if (!IsProcessCritical(process, &critical)) return WinError("check-critical-process");
    if (critical) return {"critical-process-excluded", ERROR_ACCESS_DENIED};
    USHORT machine = IMAGE_FILE_MACHINE_UNKNOWN;
    USHORT native = IMAGE_FILE_MACHINE_UNKNOWN;
    if (!IsWow64Process2(GetCurrentProcess(), &machine, &native) ||
        machine != IMAGE_FILE_MACHINE_UNKNOWN || native != IMAGE_FILE_MACHINE_AMD64)
        return {"native-amd64-owner-required", ERROR_NOT_SUPPORTED};
    if (!IsWow64Process2(process, &machine, &native)) return WinError("check-target-architecture");
    if (native != IMAGE_FILE_MACHINE_AMD64 || (machine != IMAGE_FILE_MACHINE_UNKNOWN &&
        (!observationOnly || machine != IMAGE_FILE_MACHINE_I386)))
        return {"native-amd64-target-required", ERROR_NOT_SUPPORTED};
    if (targetMachine)
        *targetMachine = machine == IMAGE_FILE_MACHINE_UNKNOWN ? IMAGE_FILE_MACHINE_AMD64 : machine;
    BOOL debugging = FALSE;
    if (!CheckRemoteDebuggerPresent(process, &debugging)) return WinError("check-existing-debugger");
    return debugging ? NativeError{"debugger-already-present", ERROR_BUSY} : NativeError{};
}

NativeDebugError CheckOwnedChild(const NativePauseRequest& request) {
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user)) return WinError("get-owner-times");
    if (request.processCreationTime <= FileTime(created)) return {"direct-child-required", ERROR_ACCESS_DENIED};
    const Handle processes(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!processes) return WinError("snapshot-child-identity");
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(processes.Get(), &entry)) return WinError("enumerate-child-identity");
    do {
        if (entry.th32ProcessID == request.pid)
            return entry.th32ParentProcessID == GetCurrentProcessId() ? NativeError{} :
                NativeError{"direct-child-required", ERROR_ACCESS_DENIED};
    } while (Process32NextW(processes.Get(), &entry));
    return {"process-child-not-found", ERROR_NOT_FOUND};
}

std::string NewId() {
    GUID guid{};
    wchar_t text[39]{};
    if (FAILED(CoCreateGuid(&guid)) || StringFromGUID2(guid, text, 39) != 39) return {};
    std::string id;
    id.reserve(36);
    for (std::size_t i = 1; i <= 36; ++i) {
        const auto digit = text[i];
        id.push_back(static_cast<char>(digit >= L'A' && digit <= L'F' ? digit - L'A' + L'a' : digit));
    }
    return id;
}

// 以本次后端身份为命名空间；滚动历史淘汰后也不复用停止组/停点ID。
std::string BreakpointId(std::string_view backend, std::uint64_t revision, bool stop) {
    constexpr std::string_view hex = "0123456789abcdef";
    std::string id(backend);
    id[14] = '8';
    id[16] = hex[hex.find(id[16]) ^ static_cast<std::size_t>(stop)];
    id[19] = hex[8 | (hex.find(id[19]) & 3)];
    for (const auto i : {35, 34, 33, 32, 31, 30, 29, 28, 27, 26, 25, 24, 22, 21, 20, 17}) {
        id[i] = hex[hex.find(id[i]) ^ static_cast<std::size_t>(revision & 15)];
        revision >>= 4;
    }
    return id;
}

std::string MembershipHash(const std::vector<ThreadIdentity>& ordered) {
    std::string bytes = "ksword-behavior-analysis-native-members-v1\n";
    for (const auto& thread : ordered) {
        bytes += thread.threadId;
        bytes += ' ';
        bytes += thread.processInstanceId;
        bytes += '\n';
    }
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return {};
    std::array<UCHAR, 32> hash{};
    const NTSTATUS status = BCryptHash(algorithm, nullptr, 0, reinterpret_cast<PUCHAR>(bytes.data()),
        static_cast<ULONG>(bytes.size()), hash.data(), static_cast<ULONG>(hash.size()));
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (status < 0) return {};
    constexpr std::string_view hex = "0123456789abcdef";
    std::string result;
    result.reserve(hash.size() * 2);
    for (const auto byte : hash) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 15]);
    }
    return result;
}

NativeDebugError FreezeEnrolledThreads(DWORD pid, const std::string& processInstanceId,
    const NativeDebugThreadIds& priorIds, const NativeDebugSlots& slots,
    std::vector<NativeDebugFrozenThread>& threads, NativeOwnerTiming* timing) {
    ThreadCaptureInterval interval(timing, NativeOwnerTimingStage::ThreadObjects);
    std::vector<NativeDebugFrozenThread> frozen;
    if (slots.size() > 1024) return {"frozen-thread-capacity", ERROR_BUFFER_OVERFLOW};
    frozen.reserve(slots.size());
    for (const auto& [tid, slot] : slots) {
        const auto thread = slot.thread.Get();
        if (!thread || GetThreadId(thread) != tid || GetProcessIdOfThread(thread) != pid)
            return {"enrolled-thread-object-mismatch", ERROR_INVALID_HANDLE};
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!GetThreadTimes(thread, &created, &exited, &kernel, &user)) return WinError("get-enrolled-thread-times");
        const auto createdAt = FileTime(created);
        if (!createdAt || createdAt != slot.creationTime)
            return {"enrolled-thread-instance-mismatch", ERROR_INVALID_DATA};
        const auto wait = WaitForSingleObject(thread, 0);
        if (wait == WAIT_OBJECT_0) continue; // Preserve the original slot's cleanup responsibility.
        if (wait != WAIT_TIMEOUT) return WinError("check-enrolled-thread-lifetime");
        HANDLE retained = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), thread, GetCurrentProcess(), &retained, 0, FALSE, DUPLICATE_SAME_ACCESS))
            return WinError("retain-enrolled-thread");
        Handle handle(retained);
        const auto prior = priorIds.find({tid, createdAt});
        auto threadId = prior == priorIds.end() ? NewId() : prior->second;
        if (threadId.empty()) return {"create-thread-id", ERROR_GEN_FAILURE};
        frozen.push_back({std::move(handle), {{std::move(threadId), processInstanceId}, tid, createdAt}});
    }
    if (frozen.empty()) return {"no-strong-live-members", ERROR_NOT_FOUND};
    std::sort(frozen.begin(), frozen.end(), [](const auto& a, const auto& b) {
        return a.member.identity.threadId < b.member.identity.threadId;
    });
    threads = std::move(frozen); // An identity failure never publishes a partial membership.
    return {};
}

NativeDebugError CaptureThreads(DWORD pid, const std::string& processInstanceId, const NativeDebugThreadIds& priorIds,
    std::vector<NativeDebugFrozenThread>& threads, bool processSnapshot, NativeOwnerTiming* timing) {
    std::vector<DWORD> tids;
    if (processSnapshot) {
        ThreadCaptureInterval interval(timing, NativeOwnerTimingStage::ThreadQuerySystem);
        // 会话快照仍枚举目标会话内的全部进程/线程，包括无法OpenThread的活线程。
        // 每次重新查询；下方逐对象Open/创建时间/存活验证保持原样。
        // 不用会跳过拒绝访问项的逐句柄枚举，接口不支持时回退全系统快照。
        using Query = LONG (NTAPI*)(ULONG, PVOID, ULONG, PULONG);
        using ErrorCode = ULONG (WINAPI*)(LONG);
        struct SessionProcessQuery { ULONG sessionId; ULONG bufferBytes; PVOID buffer; };
        static const auto query = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
        static const auto errorCode = reinterpret_cast<ErrorCode>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlNtStatusToDosError"));
        if (!query) return {"snapshot-process-threads-unavailable", ERROR_PROC_NOT_FOUND};
        // 仅复用owner线程的容量，只读取本次used范围；不得复用前次成员集合。
        static thread_local std::vector<std::byte> buffer(1u << 20);
        DWORD sessionId = 0;
        bool sessionSnapshot = ProcessIdToSessionId(pid, &sessionId) != FALSE;
        ULONG used = 0;
        LONG status = 0;
        for (;;) {
            used = 0;
            if (sessionSnapshot) {
                // SystemSessionProcessInformation(53)的ReturnLength描述二级buffer，
                // 不是SessionProcessQuery本身。线程记录仍为SDK的SYSTEM_THREAD_INFORMATION。
                SessionProcessQuery input{sessionId, static_cast<ULONG>(buffer.size()), buffer.data()};
                status = query(53, &input, sizeof(input), &used);
            } else {
                status = query(5, buffer.data(), static_cast<ULONG>(buffer.size()), &used);
            }
            if (status == static_cast<LONG>(0xc0000004u) || status == static_cast<LONG>(0xc0000023u)) {
                constexpr std::size_t limit = 64u << 20;
                const auto size = (std::max)(buffer.size() * 2, static_cast<std::size_t>(used) + 65536);
                if (size > limit) return {"snapshot-process-threads-capacity", ERROR_BUFFER_OVERFLOW};
                buffer.resize(size);
                continue;
            }
            if (sessionSnapshot && status < 0) {
                sessionSnapshot = false; // 老系统/不可用接口不降低完整性，重取原全量来源。
                continue;
            }
            break;
        }
        if (status < 0) return {"snapshot-process-threads", errorCode ? errorCode(status) : ERROR_GEN_FAILURE};
        if (!used || used > buffer.size()) return {"snapshot-process-threads-size", ERROR_INVALID_DATA};
        std::size_t offset = 0;
        for (;;) {
            SYSTEM_PROCESS_INFORMATION entry{};
            if (used - offset < sizeof(entry)) return {"snapshot-process-threads-header", ERROR_INVALID_DATA};
            std::memcpy(&entry, buffer.data() + offset, sizeof(entry));
            const auto bytes = entry.NextEntryOffset ? entry.NextEntryOffset : used - offset;
            if (bytes < sizeof(entry) || bytes > used - offset) return {"snapshot-process-threads-range", ERROR_INVALID_DATA};
            if (reinterpret_cast<std::uintptr_t>(entry.UniqueProcessId) == pid) {
                if (entry.NumberOfThreads > (bytes - sizeof(entry)) / sizeof(SYSTEM_THREAD_INFORMATION))
                    return {"snapshot-process-threads-records", ERROR_INVALID_DATA};
                for (ULONG index = 0; index < entry.NumberOfThreads; ++index) {
                    SYSTEM_THREAD_INFORMATION item{};
                    std::memcpy(&item, buffer.data() + offset + sizeof(entry) + index * sizeof(item), sizeof(item));
                    const auto tid = reinterpret_cast<std::uintptr_t>(item.ClientId.UniqueThread);
                    if (reinterpret_cast<std::uintptr_t>(item.ClientId.UniqueProcess) != pid || !tid || tid > MAXDWORD)
                        return {"snapshot-process-thread-identity", ERROR_INVALID_DATA};
                    tids.push_back(static_cast<DWORD>(tid));
                }
                break;
            }
            if (!entry.NextEntryOffset) break;
            offset += entry.NextEntryOffset;
        }
    } else {
        ThreadCaptureInterval interval(timing, NativeOwnerTimingStage::ThreadQueryToolhelp);
        const Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
        if (!snapshot) return WinError("snapshot-threads");
        THREADENTRY32 entry{};
        entry.dwSize = sizeof(entry);
        if (!Thread32First(snapshot.Get(), &entry)) return WinError("read-threads");
        do {
            if (entry.th32OwnerProcessID == pid) tids.push_back(entry.th32ThreadID);
        } while (Thread32Next(snapshot.Get(), &entry));
        if (GetLastError() != ERROR_NO_MORE_FILES) return WinError("enumerate-threads");
    }
    ThreadCaptureInterval interval(timing, NativeOwnerTimingStage::ThreadObjects);
    for (const auto tid : tids) {
        Handle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, tid));
        if (!thread) {
            const auto error = WinError("open-frozen-thread");
            if (error.code == ERROR_INVALID_PARAMETER) continue;
            return error;
        }
        const auto threadPid = GetProcessIdOfThread(thread.Get());
        if (!threadPid) return WinError("get-thread-process-id");
        if (threadPid != pid) continue;
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!GetThreadTimes(thread.Get(), &created, &exited, &kernel, &user)) return WinError("get-thread-times");
        const auto wait = WaitForSingleObject(thread.Get(), 0);
        if (wait == WAIT_FAILED) return WinError("check-thread-lifetime");
        if (wait == WAIT_OBJECT_0) continue;
        if (threads.size() == 1024) return {"frozen-thread-capacity", ERROR_BUFFER_OVERFLOW};
        const auto createdAt = FileTime(created);
        if (!createdAt) return {"missing-thread-creation-time", ERROR_INVALID_DATA};
        const auto prior = priorIds.find({tid, createdAt});
        auto threadId = prior == priorIds.end() ? NewId() : prior->second;
        if (threadId.empty()) return {"create-thread-id", ERROR_GEN_FAILURE};
        threads.push_back({std::move(thread), {{std::move(threadId), processInstanceId}, tid, createdAt}});
    }
    if (threads.empty()) return {"no-strong-live-members", ERROR_NOT_FOUND};
    std::sort(threads.begin(), threads.end(), [](const auto& a, const auto& b) {
        return a.member.identity.threadId < b.member.identity.threadId;
    });
    return {};
}

// 供交接准入调用：用原装载下的完整页选择排除非执行数据保护请求；true只表示无需新暂停。
bool ExcludesOrdinaryImageDataProtection(const NativeBreakpointBinding& binding,
    const MEMORY_BASIC_INFORMATION& memory, NativeMappingSpan range,
    std::uint64_t loadSerial, DWORD requestedProtection) noexcept {
    // nonExecutable判定输入的完整保护值；仅接受普通数据的只读、读写或写时复制。
    const auto nonExecutable = [](DWORD protection) {
        return protection == PAGE_READONLY || protection == PAGE_READWRITE || protection == PAGE_WRITECOPY;
    };
    const auto base = reinterpret_cast<std::uint64_t>(memory.BaseAddress); // 本次查询区域起点。
    const auto allocation = reinterpret_cast<std::uint64_t>(memory.AllocationBase); // 原映像分配身份。
    if (!binding.imageWriteProcess || !loadSerial || !allocation || !range.base || !range.bytes ||
        range.base % 4096 || range.bytes % 4096 || range.bytes > UINT64_MAX - range.base ||
        memory.Type != MEM_IMAGE || memory.State != MEM_COMMIT ||
        !nonExecutable(memory.Protect) || !nonExecutable(requestedProtection) ||
        base > range.base || range.base - base > memory.RegionSize ||
        range.bytes > memory.RegionSize - (range.base - base)) return false;
    const auto end = range.base + range.bytes; // 已校验请求范围的半开终点。
    // tracked逐项检查已有监控责任；包含代码重写及已登记的显式选区时不得跳过。
    for (const auto& tracked : binding.executionRanges) {
        if (tracked.bytes > UINT64_MAX - tracked.base) return false;
        if (tracked.base < end && range.base < tracked.base + tracked.bytes) return false;
    }
    // page为原装载之后的页选择；后续代码／执行观察覆盖早期数据排除。
    // 早于本次LOAD的选择不得描述同地址重新装载的另一映像。
    for (const auto& page : binding.imageWriteSelection) {
        if (page.imageBase != allocation || page.eventSerial < loadSerial) continue;
        if (page.bytes > UINT64_MAX - page.address) return false;
        if (page.address >= end || page.address + page.bytes <= range.base) continue;
        if (page.error || page.selected || !page.stage ||
            std::string_view(page.stage) != "image-write-process-ordinary-data-excluded") return false;
    }
    // cursor为尚未证明已排除的位置；through为本轮连续数据选择覆盖到的终点。
    // 只复用已有选择证据，不查询线程或构造新的映像内容结论。
    for (auto cursor = range.base; cursor < end;) {
        auto through = cursor;
        for (const auto& page : binding.imageWriteSelection) {
            if (page.imageBase == allocation && page.eventSerial >= loadSerial && page.address <= cursor &&
                page.bytes <= UINT64_MAX - page.address && cursor < page.address + page.bytes)
                through = (std::max)(through, (std::min)(end, page.address + page.bytes));
        }
        if (through == cursor) return false; // 范围缺口保持未知，不能当作排除依据。
        cursor = through;
    }
    return true;
}

NativeControlResult NativeExecutionRangeHistory::Apply(const OwnerIdentity& owner, const NativeExecutionRangeRequest& request,
    NativeControlResult current, NativePrivateExecutionPage* page, HANDLE process,
    NativeDebugSlots* observationSlots, std::uint64_t membershipRevision,
    NativeBreakpointBinding* observationBinding) {
    const auto reject = [&](const char* stage, DWORD error, LedgerResult reason) {
        auto result = current;
        result.status = NativeControlStatus::Rejected;
        result.stage = stage;
        result.win32Error = error;
        result.ledgerResult = reason;
        result.executionRange = NativeExecutionRangeReceipt{request, current.group ? current.group->stateRevision : 0,
            false, true, stage, error};
        return result;
    };
    std::string_view id = request.stop.requestId;
    if (!id.starts_with("range/")) return reject("private-execution-range-id-required", ERROR_INVALID_PARAMETER, LedgerResult::InvalidEvidence);
    id.remove_prefix(6);
    std::uint64_t sequence = 0;
    const auto parsed = std::from_chars(id.data(), id.data() + id.size(), sequence);
    if (id.empty() || id.front() == '0' || !sequence || parsed.ec != std::errc{} || parsed.ptr != id.data() + id.size())
        return reject("private-execution-range-id-required", ERROR_INVALID_PARAMETER, LedgerResult::InvalidEvidence);
    if (const auto old = history_.find(sequence); old != history_.end()) {
        if (old->second.first != request)
            return reject("private-execution-range-request-conflict", ERROR_INVALID_PARAMETER, LedgerResult::Conflict);
        auto replay = old->second.second;
        replay.ledgerResult = LedgerResult::Duplicate;
        return replay;
    }
    if (sequence <= sequence_) return reject("private-execution-range-replay-expired", ERROR_NOT_FOUND, LedgerResult::ReplayExpired);
    auto& cached = history_.emplace(sequence, std::make_pair(request, NativeControlResult{})).first->second.second;
    sequence_ = sequence; // 失败也消费本票据，不能重用相同序号产生不同副作用。
    last_ = NativeExecutionRangeReceipt{request, current.group ? current.group->stateRevision : 0};
    const auto finish = [&](const char* stage, DWORD error, LedgerResult reason, bool rollback = true, bool recovery = false) {
        last_->stage = stage;
        last_->win32Error = error;
        last_->rollbackComplete = rollback;
        cached = error ? reject(stage, error, reason) : current;
        cached.ledgerResult = reason;
        cached.executionRange = last_;
        if (!rollback || recovery) {
            cached.status = NativeControlStatus::RecoveryRequired;
            if (cached.breakpoint) {
                cached.breakpoint->state = NativeBreakpointState::RecoveryRequired;
                cached.breakpoint->stage = stage;
                cached.breakpoint->win32Error = error;
            }
        }
        auto result = cached;
        while (history_.size() > 128) history_.erase(history_.begin());
        return result;
    };
    const auto& stop = request.stop;
    const auto& group = current.group;
    const auto& responsibility = current.responsibility;
    const bool observation = current.breakpoint && current.breakpoint->observationOnly;
    if (!page || !process || !current.breakpoint ||
        current.breakpoint->state != NativeBreakpointState::Held ||
        (observation ? (!observationSlots || !observationBinding || !observationSlots->empty() || current.breakpoint->address ||
            current.breakpoint->rangeBytes || !current.breakpoint->executionRanges.empty()) :
            (!current.breakpoint->rangeBytes || (!current.breakpoint->explicitPrivateAddress &&
                std::none_of(current.breakpoint->executionRanges.begin(), current.breakpoint->executionRanges.end(),
                    [](const auto& range) { return range.imageEntry && range.imageRevision; })))) ||
        current.breakpoint->writeWatchBytes || current.breakpoint->imageWritePages || current.breakpoint->executePointerExport ||
        current.breakpoint->monitoredTid || current.breakpoint->monitoredThreadCreation)
        return finish("private-execution-range-nx-owner-required", ERROR_INVALID_STATE, LedgerResult::InvalidTransition);
    if (stop.owner != owner || !group || group->sampleId != owner.sampleId || group->sessionId != owner.sessionId ||
        group->epoch != owner.epoch || !responsibility || !current.pending || stop.event.backendInstanceId != owner.backendInstanceId ||
        stop.groupId != group->groupId || stop.groupId != responsibility->groupId || stop.stopId != responsibility->stopId ||
        stop.event != responsibility->event || stop.event != current.pending->event || stop.expectedStateRevision != group->stateRevision)
        return finish("private-execution-range-stale-stop", ERROR_INVALID_DATA, LedgerResult::StaleRevision);
    if (current.status != NativeControlStatus::Held || !current.attached || current.clean || group->historical ||
        group->state != GroupState::HeldComplete || (group->origin && group->origin->hold != OriginHold::Held) ||
        responsibility->state != EventState::Held || !current.pending->ledgerOwned || current.pending->continuationIndeterminate ||
        (!NativeDebugThreadEntryHeld(current) && (current.pending->eventCode != EXCEPTION_DEBUG_EVENT || current.pending->exceptionFirstChance != true)) ||
        current.pending->pid != current.pid)
        return finish("private-execution-range-complete-held-stop-required", ERROR_INVALID_STATE, LedgerResult::InvalidTransition);
    const auto origin = std::find_if(current.frozenThreads.begin(), current.frozenThreads.end(), [&](const auto& member) {
        return member.tid == current.pending->tid && member.identity == responsibility->actualEventThread &&
            member.creationTime && member.identity.processInstanceId == current.processInstanceId;
    });
    if (origin == current.frozenThreads.end())
        return finish("private-execution-range-event-thread-not-frozen", ERROR_INVALID_DATA, LedgerResult::IdentityMismatch);
    const NativePauseRequest target{"", current.pid, current.processCreationTime, true, NativeTargetDisposition::ResumeAndDetach};
    if (const auto error = CheckProcessIdentity(process, target); error)
        return finish(error.stage, error.code, LedgerResult::IdentityMismatch);
    if (WaitForSingleObject(process, 0) != WAIT_TIMEOUT)
        return finish("private-execution-range-process-not-live", ERROR_PROCESS_ABORTED, LedgerResult::IdentityMismatch);
    if (observation)
    {
        // 首范围仍用原range/N事务；只接受无显式站点的观察owner，不替换用户DR或另行附加。
        if (const auto error = page->Resolve(process, current.pid, request.address, request.bytes))
            return finish("private-execution-range-first-resolve-failed", error, LedgerResult::InvalidEvidence);
        NativeBreakpointBinding binding; // 原观察绑定在保护事务成功前保持不变。
        NativeBreakpointBinding publishedBinding;
        try
        {
            binding = *current.breakpoint;
            binding.executionRanges = page->Ranges();
            for (const auto& member : current.frozenThreads)
            {
                NativeDebugHandle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, member.tid));
                FILETIME created{}, exited{}, kernel{}, user{};
                if (!thread || GetProcessIdOfThread(thread.Get()) != current.pid ||
                    !GetThreadTimes(thread.Get(), &created, &exited, &kernel, &user) ||
                    FileTime(created) != member.creationTime || WaitForSingleObject(thread.Get(), 0) != WAIT_TIMEOUT)
                    return finish("private-execution-range-first-thread-changed", ERROR_INVALID_HANDLE, LedgerResult::IdentityMismatch);
                // 页模式只登记原冻结线程的强句柄，不写DR、TF，不取得另一份暂停债。
                if (const auto error = EnrollNativeBreakpointThread(*observationSlots, current.pid, member.tid,
                    thread.Get(), request.address, 0, membershipRevision, true); error)
                    return finish(error.stage, error.code, LedgerResult::InvalidTransition);
            }
        }
        catch (const std::bad_alloc&)
        {
            return finish("private-execution-range-first-allocation-failed", ERROR_NOT_ENOUGH_MEMORY, LedgerResult::Capacity);
        }
        const auto& site = page->Site().site;
        binding.moduleBase = site.base;
        binding.address = site.address;
        binding.rva = site.rva;
        binding.allocationBase = site.allocationBase;
        binding.allocationProtection = page->Site().allocationProtection;
        binding.regionBase = site.regionBase;
        binding.regionBytes = site.regionBytes;
        binding.regionProtection = site.regionProtection;
        binding.rangeBytes = request.bytes;
        binding.explicitPrivateAddress = true;
        binding.observationOnly = false;
        binding.enrolledThreads = observationSlots->size();
        binding.stage = "private-execution-range-first-installed";
        binding.win32Error = ERROR_SUCCESS;
        try
        {
            publishedBinding = binding; // 返回快照和owner各自的目录存储均在NX生效前准备。
        }
        catch (const std::bad_alloc&)
        {
            return finish("private-execution-range-first-allocation-failed", ERROR_NOT_ENOUGH_MEMORY, LedgerResult::Capacity);
        }
        auto error = page->SetExecutable(process, false);
        if (!error) error = page->Verify(process);
        if (error)
        {
            // 即使首个Set失败也核对逐页回滚；失败保护留在原owner，不丢弃到局部对象析构。
            const auto restored = page->Restore(process);
            const bool rollback = !restored && !page->OwnsProtection();
            return finish("private-execution-range-first-install-failed", error, LedgerResult::InvalidTransition,
                rollback, !rollback);
        }
        *observationBinding = std::move(binding); // 先无分配发布真实owner，后续回执分配失败也不丢保护责任。
        *current.breakpoint = std::move(publishedBinding); // 原event/stop/group及暂停责任不动。
        current.stage = "private-execution-range-added";
        current.win32Error = ERROR_SUCCESS;
        last_->added = true;
        return finish("private-execution-range-added", ERROR_SUCCESS, LedgerResult::Applied);
    }
    if (const auto error = page->Verify(process))
        return finish("private-execution-range-existing-pages-changed", error, LedgerResult::IdentityMismatch, true, true);
    // 按本次实际目录预留下一项，解除64页限制后也保证保护事务之后不再扩容。
    auto& publishedRanges = current.breakpoint->executionRanges; // 仍发布原owner的完整范围目录。
    if (page->Ranges().size() >= publishedRanges.max_size())
        return finish("private-execution-range-capacity-exhausted", ERROR_NOT_ENOUGH_MEMORY, LedgerResult::Capacity);
    try
    {
        publishedRanges.reserve(page->Ranges().size() + 1);
    }
    catch (const std::bad_alloc&)
    {
        return finish("private-execution-range-allocation-failed", ERROR_NOT_ENOUGH_MEMORY, LedgerResult::Capacity);
    }
    bool rollback = true;
    const auto error = page->AddRange(process, current.pid, request.address, request.bytes, rollback, NativeDebugThreadEntryHeld(current));
    if (error) return finish("private-execution-range-add-failed", error,
        error == ERROR_NOT_ENOUGH_MEMORY ? LedgerResult::Capacity : LedgerResult::InvalidTransition, rollback,
        page->Verify(process) != ERROR_SUCCESS);
    current.breakpoint->executionRanges = page->Ranges();
    current.stage = "private-execution-range-added";
    current.win32Error = ERROR_SUCCESS;
    last_->added = true;
    return finish("private-execution-range-added", ERROR_SUCCESS, LedgerResult::Applied);
}

NativeControlResult NativeArmedPauseHistory::Begin(const OwnerIdentity& owner, const OwnerIdentity& requestedOwner,
    const NativePauseRequest& request, const NativeControlResult& current, bool available, bool& issue) {
    issue = false;
    auto result = current;
    const auto reject = [&](const char* stage, DWORD error, LedgerResult reason) {
        result.status = NativeControlStatus::Rejected;
        result.stage = stage;
        result.win32Error = error;
        result.ledgerResult = reason;
        result.armedPause = NativeArmedPauseReceipt{requestedOwner, request, NativeArmedPauseState::Rejected,
            {}, {}, stage, error};
        return result;
    };
    if (requestedOwner != owner) return reject("armed-pause-owner-mismatch", ERROR_INVALID_DATA, LedgerResult::IdentityMismatch);
    std::string_view id = request.requestId;
    if (!id.starts_with("pause/")) return reject("armed-pause-id-required", ERROR_INVALID_PARAMETER, LedgerResult::InvalidEvidence);
    id.remove_prefix(6);
    std::uint64_t sequence = 0;
    const auto parsed = std::from_chars(id.data(), id.data() + id.size(), sequence);
    if (id.empty() || id.front() == '0' || !sequence || parsed.ec != std::errc{} || parsed.ptr != id.data() + id.size())
        return reject("armed-pause-id-required", ERROR_INVALID_PARAMETER, LedgerResult::InvalidEvidence);
    if (const auto old = history_.find(sequence); old != history_.end()) {
        if (old->second.request != request) return reject("armed-pause-request-conflict", ERROR_INVALID_PARAMETER, LedgerResult::Conflict);
        result.armedPause = old->second;
        result.ledgerResult = LedgerResult::Duplicate;
        return result;
    }
    if (sequence <= sequence_) return reject("armed-pause-replay-expired", ERROR_NOT_FOUND, LedgerResult::ReplayExpired);
    NativeArmedPauseReceipt receipt{owner, request};
    if (!request.explicitlyAuthorized || !request.pid || !request.processCreationTime ||
        request.disposition != NativeTargetDisposition::ResumeAndDetach || request.pid != current.pid ||
        request.processCreationTime != current.processCreationTime) {
        result = reject("armed-pause-process-authorization-mismatch", ERROR_INVALID_PARAMETER, LedgerResult::IdentityMismatch);
        receipt = *result.armedPause;
    } else if (!available || pending_) {
        result = reject("armed-pause-owner-unavailable", ERROR_BUSY, LedgerResult::InvalidTransition);
        receipt = *result.armedPause;
    } else {
        issue = true;
        pending_ = sequence;
    }
    history_.emplace(sequence, receipt);
    sequence_ = sequence;
    last_ = receipt;
    result.armedPause = receipt;
    if (issue) { result.stage = receipt.stage; result.win32Error = 0; }
    while (history_.size() > 128) {
        auto oldest = history_.begin();
        if (pending_ && oldest->first == *pending_) ++oldest;
        history_.erase(oldest);
    }
    return result;
}

std::optional<NativeArmedPauseReceipt> NativeArmedPauseHistory::Find(std::string_view id) const {
    for (const auto& [sequence, receipt] : history_) {
        (void)sequence;
        if (receipt.request.requestId == id) return receipt;
    }
    return {};
}

void NativeArmedPauseHistory::Complete(NativeArmedPauseState state, const char* stage, DWORD error,
    std::optional<std::string> group, std::optional<NativeEventKey> event) {
    if (!pending_) return;
    auto& receipt = history_.at(*pending_);
    receipt.state = state;
    receipt.stage = stage;
    receipt.win32Error = error;
    receipt.groupId = std::move(group);
    receipt.event = std::move(event);
    last_ = receipt;
    pending_.reset(); // 中断排空责任仍由原owner持有，不随请求终态消失。
}

} // namespace ks::cli::behavior_analysis::control::native_owner_detail
