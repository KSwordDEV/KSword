#include "NativeStepRuntime.h"
#include "NativeStackRuntimeFacts.h"

#include <TlHelp32.h>
#include <limits>
#include <new>
#include <stdexcept>

namespace ks::cli::behavior_analysis::control {
namespace {
struct BorrowedCaptureHandle final {
    HANDLE value = nullptr;
    ~BorrowedCaptureHandle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
NativeStepError LastError(const char* stage) noexcept
{
    const auto error = GetLastError();
    return {stage, error ? error : ERROR_GEN_FAILURE};
}
bool SameEvent(const DEBUG_EVENT& a, const DEBUG_EVENT& b) noexcept
{
    if (a.dwDebugEventCode != b.dwDebugEventCode || a.dwProcessId != b.dwProcessId || a.dwThreadId != b.dwThreadId) return false;
    if (a.dwDebugEventCode == EXCEPTION_DEBUG_EVENT)
        return a.u.Exception.dwFirstChance == b.u.Exception.dwFirstChance &&
            a.u.Exception.ExceptionRecord.ExceptionCode == b.u.Exception.ExceptionRecord.ExceptionCode &&
            a.u.Exception.ExceptionRecord.ExceptionAddress == b.u.Exception.ExceptionRecord.ExceptionAddress;
    return true;
}
} // namespace

NativeStepError NativeStepRuntime::ConfigureStackFacts(const OwnerIdentity& owner, DWORD pid,
    std::uint64_t creation, const NativeStepRequest& request, const NativeEventKey& key,
    const DEBUG_EVENT& heldEvent, std::size_t readBudget)
{
    if (running_ || HasResources()) return {"stack-facts-step-already-active", ERROR_BUSY};
    stackConfigPending_ = false;
    try {
        if (!stackFacts_) stackFacts_ = std::make_unique<NativeStackRuntimeFacts>();
        if (!stackFacts_->Configure(owner, pid, creation, request, key, heldEvent, readBudget))
            return {"stack-facts-configuration-rejected", ERROR_INVALID_DATA};
        stackEventKey_ = key;
        stackEvent_ = heldEvent;
        stackConfigPending_ = true;
        stackActive_ = false;
        stackResumeFlagsAdded_ = 0;
        stackResumeDr6Cleared_ = 0;
        stackFallbackGap_ = NativeStackGap::IncompleteCapture;
        return {};
    } catch (const std::bad_alloc&) { InvalidateStackFacts(NativeStackGap::ResourceFailure); }
    catch (const std::length_error&) { InvalidateStackFacts(NativeStackGap::ResourceFailure); }
    return {"stack-facts-configuration-resource", ERROR_NOT_ENOUGH_MEMORY};
}

void NativeStepRuntime::InvalidateStackFacts(NativeStackGap gap, const char* stage) noexcept
{
    // 清退同一原运行时的旧 CALL 入口快照，防止普通 Continue 后复用 Out 资格。
    frame_.reset();
    stackFallbackGap_ = gap;
    stackConfigPending_ = stackActive_ = stackEventChain_ = stackAllPeers_ = false;
    stackOwnBs_ = stackPeersHeldAtTrap_ = stackNeedsContinue_ = false;
    stackResumeFlagsAdded_ = 0;
    stackResumeDr6Cleared_ = 0;
    if (stackFacts_) stackFacts_->Invalidate(gap, stage);
    // 同次Into的后续事件仍可撤销事实资格，但不能抹去已经返回的首个具体失败原因。
    // PrepareImpl重置整份receipt，下一次显式请求不会继承此诊断。
    if (!receipt_.stackCaptureFailureStage) {
        receipt_.stackCaptureFailureStage = stackFacts_ ? stackFacts_->FailureStage() : stage;
    }
}

std::shared_ptr<const NativeStackFactResult> NativeStepRuntime::StackFacts() const noexcept
{
    return stackFacts_ ? stackFacts_->Result() : NativeStackFactGap(stackFallbackGap_);
}

NativeStepError NativeStepRuntime::HoldAllStackFactPeers()
{
    if (!stackActive_ || !process_ || !selected_ || !stackFacts_) return {"stack-window-not-configured", ERROR_INVALID_STATE};
    BorrowedCaptureHandle snapshot{CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)};
    if (snapshot.value == INVALID_HANDLE_VALUE) return LastError("stack-window-enumerate-threads");
    THREADENTRY32 entry{};
    entry.dwSize = sizeof(entry);
    if (!Thread32First(snapshot.value, &entry)) return LastError("stack-window-first-thread");
    const auto pid = GetProcessId(process_);
    bool sawSelected = false;
    do {
        if (entry.th32OwnerProcessID == pid) {
            BorrowedCaptureHandle thread{OpenThread(THREAD_QUERY_LIMITED_INFORMATION | THREAD_SUSPEND_RESUME | SYNCHRONIZE,
                FALSE, entry.th32ThreadID)};
            if (!thread.value) return LastError("stack-window-open-exact-peer");
            ThreadObjectIdentity identity;
            if (const auto error = ReadThreadIdentity(thread.value, identity); error) return error;
            if (identity.processId != pid || identity.threadId != entry.th32ThreadID)
                return {"stack-window-enumerated-object-mismatch", ERROR_INVALID_DATA};
            if (CompareObjectHandles(thread.value, selected_)) {
                if (identity != selectedIdentity_) return {"stack-window-selected-instance-mismatch", ERROR_INVALID_DATA};
                sawSelected = true;
            } else if (const auto error = HoldPeer(thread.value, true); error) return error;
        }
        entry.dwSize = sizeof(entry);
    } while (Thread32Next(snapshot.value, &entry));
    const auto error = GetLastError();
    if (error != ERROR_NO_MORE_FILES) return {"stack-window-next-thread", error ? error : ERROR_GEN_FAILURE};
    if (!sawSelected) return {"stack-window-selected-not-in-snapshot", ERROR_INVALID_DATA};
    return StackFactPeersHeld() ? NativeStepError{} : NativeStepError{"stack-window-peer-debt-unproven", ERROR_INVALID_STATE};
}

bool NativeStepRuntime::StackFactPeersHeld() const noexcept
{
    for (const auto& hold : peers_) {
        if (hold.conflicted) return false;
        if (hold.debt || hold.terminating) continue;
        if (WaitForSingleObject(hold.thread, 0) != WAIT_OBJECT_0) return false;
    }
    return true;
}

void NativeStepRuntime::ObserveStackFactsEvent(const NativeEventKey& key, const DEBUG_EVENT& event) noexcept
{
    if (!stackActive_ || !running_ || !stackFacts_) {
        if (stackFacts_) InvalidateStackFacts(NativeStackGap::IntervalBroken);
        return;
    }
    if (key.backendInstanceId != stackEventKey_.backendInstanceId || !key.serial || key.serial <= stackEventKey_.serial ||
        event.dwProcessId != GetProcessId(process_)) {
        InvalidateStackFacts(NativeStackGap::InvalidIdentity);
        return;
    }
    if (stackNeedsContinue_ || stackEventKey_.serial == (std::numeric_limits<std::uint64_t>::max)() ||
        key.serial != stackEventKey_.serial + 1) stackEventChain_ = false;
    try {
        stackEventKey_ = key;
        stackEvent_ = event;
        stackNeedsContinue_ = true;
        // Mapping-changing/debugger control events end this supported-instruction
        // scope. CREATE_THREAD stays eligible only if its exact object is held
        // by EnrollCreated before the owner's next continuation certificate.
        if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT || event.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT)
            stackFacts_->Invalidate(NativeStackGap::MappingContinuityUnknown);
        // Snapshot candidates must not survive a new-thread/control boundary,
        // even when the original step safely holds that new object afterwards.
        if (event.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT || event.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT)
            stackFacts_->Invalidate(NativeStackGap::IntervalBroken);
    } catch (const std::bad_alloc&) { InvalidateStackFacts(NativeStackGap::ResourceFailure); }
    catch (const std::length_error&) { InvalidateStackFacts(NativeStackGap::ResourceFailure); }
}

// 输入原owner实际断点恢复的前后值；仅在原事件、强线程和Arm现场均一致时记住自有差额。
// 消费owner既有真实读改写回执，实际Continue前仍由RecheckDispatch重核，不新增重复上下文查询。
void NativeStepRuntime::RecordStackFactBreakpointResume(const NativeEventKey& key, HANDLE thread,
    const CONTEXT& before, const CONTEXT& after) noexcept
{
#if defined(_M_X64)
    if (!stackActive_ || !running_ || !stackFacts_) {
        return;
    }
    const auto* captured = stackFacts_->PreCapture(); // 原Prepare在同一Held事件内冻结的现场。
    if (!captured || !captured->status.Complete() || !captured->facts || stackFacts_->Gap() != NativeStackGap::None) {
        return; // 已存在的解码/捕获缺口保留，不覆盖成另一种恢复诊断。
    }
    const auto& original = captured->frozen.originalContext; // 原Arm之前的上下文，不晚读补造pre。
    constexpr DWORD rf = 0x10000; // 本端恢复同址执行断点时唯一可增加的标志。
    constexpr DWORD64 b0 = 1; // 原DR0命中原因；BS及其它槽原因不在此归还。
    constexpr DWORD64 slotControl = 0x00f0000c; // Arm自有DR1状态槽的完整控制位。
    const auto expectedDr7 = tfStatusSlot_ ? (original.Dr7 & ~slotControl) | DWORD64{4} : original.Dr7;
    const bool identity = key == stackEventKey_ && key == receipt_.request.release.event &&
        stackNeedsContinue_ && selected_ && thread && CompareObjectHandles(thread, selected_);
    const auto required = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS; // 前后回执均需真实包含比较字段。
    const auto flagsAdded = NativeStackComparableFlags(after.EFlags & ~before.EFlags); // 原owner实际增加的语义位，保留原上下文不改写。
    constexpr DWORD64 reasons = 0xe00f; // 仅用于原Set/Get窗口内的原因责任，非全局DR6比较掩码。
    const auto reasonsCleared = (before.Dr6 & ~after.Dr6) & reasons; // 原owner实际清除的受支持原因。
    const bool unchanged = before.Rip == after.Rip && before.Rsp == after.Rsp && before.SegCs == after.SegCs &&
        before.SegSs == after.SegSs && before.Dr0 == after.Dr0 && before.Dr1 == after.Dr1 &&
        before.Dr2 == after.Dr2 && before.Dr3 == after.Dr3 &&
        NativeStackComparableDr7(before.Dr7) == NativeStackComparableDr7(after.Dr7);
    const bool ownDelta = !(flagsAdded & ~rf) && !NativeStackComparableFlags(before.EFlags & ~after.EFlags) &&
        !(reasonsCleared & ~b0) && !((after.Dr6 & ~before.Dr6) & reasons) &&
        (!flagsAdded || (before.Rip == before.Dr0 && (before.Dr7 & 3) && !(before.Dr7 & 0xf0000)));
    const char* armMismatch = nullptr; // 原Arm现场首个不一致字段的静态名称。
    std::uint64_t armExpected = 0; // 与首个不一致字段配对的原始预期值。
    std::uint64_t armObserved = 0; // 同一字段从owner真实回读上下文中取得的值。
    // 输入同一字段的预期/回读值和名称；只记录首错，不改变原来的逐位相等判据。
    const auto checkArm = [&](std::uint64_t expected, std::uint64_t observed, const char* name) noexcept {
        if (!armMismatch && expected != observed) {
            armMismatch = name;
            armExpected = expected;
            armObserved = observed;
        }
    };
    checkArm(original.Rip, before.Rip, "stack-resume-arm-rip-mismatch");
    checkArm(original.Rsp, before.Rsp, "stack-resume-arm-rsp-mismatch");
    // CONTEXT的bit1不进入语义比较；若其它位仍有矛盾，诊断继续输出未归一化的原值。
    if (NativeStackComparableFlags(original.EFlags | DWORD{0x100}) != NativeStackComparableFlags(before.EFlags))
    {
        checkArm(original.EFlags | DWORD{0x100}, before.EFlags, "stack-resume-arm-flags-mismatch");
    }
    checkArm(original.Dr0, before.Dr0, "stack-resume-arm-dr0-mismatch");
    checkArm(tfStatusSlot_ ? 0 : original.Dr1, before.Dr1, "stack-resume-arm-dr1-mismatch");
    checkArm(original.Dr2, before.Dr2, "stack-resume-arm-dr2-mismatch");
    checkArm(original.Dr3, before.Dr3, "stack-resume-arm-dr3-mismatch");
    // 同EFLAGS保留位一样，仅排除实测的DR7 bit10；其它矛盾继续报告完整原值。
    if (NativeStackComparableDr7(expectedDr7) != NativeStackComparableDr7(before.Dr7))
    {
        checkArm(expectedDr7, before.Dr7, "stack-resume-arm-dr7-mismatch");
    }
    if (!stackFacts_->armedDr6_) {
        InvalidateStackFacts(NativeStackGap::IncompleteCapture, "stack-resume-arm-readback-missing");
        return;
    }
    checkArm(*stackFacts_->armedDr6_, before.Dr6, "stack-resume-arm-dr6-mismatch");
    // 失败位置随原步进回执返回，避免不同来源的ResultMismatch失去定位信息。
    const char* mismatch = nullptr;
    if ((before.ContextFlags & required) != required || (after.ContextFlags & required) != required)
        mismatch = "stack-resume-context-fields-missing";
    else if (!identity) mismatch = "stack-resume-identity-mismatch";
    else if (!unchanged) mismatch = "stack-resume-unowned-context-changed";
    else if (!ownDelta) mismatch = "stack-resume-unexpected-delta";
    else if (armMismatch) mismatch = armMismatch;
    else if (stackResumeFlagsAdded_ || stackResumeDr6Cleared_) mismatch = "stack-resume-already-recorded";
    if (mismatch) {
        InvalidateStackFacts(NativeStackGap::ResultMismatch, mismatch);
        if (mismatch == armMismatch) {
            receipt_.stackCaptureExpectedValue = armExpected;
            receipt_.stackCaptureObservedValue = armObserved;
        }
        return;
    }
    stackResumeFlagsAdded_ = flagsAdded; // 仅真实读改写与原事件核验全部通过后发布，下一分派仍会重新核验。
    stackResumeDr6Cleared_ = reasonsCleared;
    stackFacts_->dispatchDr6_ = after.Dr6; // 原恢复Set/Get已通过全部责任检查；下次分派仍逐位核此完整回读。
#else
    (void)key;
    (void)thread;
    (void)before;
    (void)after;
#endif
}

bool NativeStepRuntime::CertifyStackFactsContinue(const NativeEventKey& key, const DEBUG_EVENT& event) noexcept
{
    // 保留最早具体捕获/解码/结果缺口；不能把所有不可证分派统一覆盖成UncontrolledContinue。
    const auto invalidate = [&]() noexcept {
        const auto gap = stackFacts_ ? stackFacts_->Gap() : stackFallbackGap_;
        InvalidateStackFacts(gap == NativeStackGap::None ? NativeStackGap::UncontrolledContinue : gap);
    };
    if (!stackActive_ || !running_ || !stackFacts_) {
        invalidate();
        return false;
    }
    if (!stackNeedsContinue_ || key != stackEventKey_ || !SameEvent(stackEvent_, event)) {
        invalidate();
        return false;
    }
    bool certified = true;
    if (key == receipt_.request.release.event) {
        CONTEXT actual{};
        actual.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS;
        actual.ContextFlags |= CONTEXT_FLOATING_POINT; // Same pre-dispatch call, no second capture.
        if (!GetThreadContext(selected_, &actual) ||
            !stackFacts_->RecheckDispatch(process_, selected_, actual, tfStatusSlot_,
                stackResumeFlagsAdded_, stackResumeDr6Cleared_)) {
            certified = false;
        }
    }
    if (event.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT) {
        // Do not suspend a cancellation helper here: the original owner may
        // need it to execute its INT3. If that thread was intentionally allowed
        // to run, the window loses isolation rather than deadlocking cancellation.
        bool held = false;
        for (const auto& peer : peers_)
            if (CompareObjectHandles(peer.thread, event.u.CreateThread.hThread) && !peer.conflicted &&
                (peer.debt || peer.terminating)) { held = true; break; }
        if (!held) certified = false;
    }
    if (!StackFactPeersHeld()) certified = false;
    if (!certified || !stackEventChain_ || !stackAllPeers_) {
        invalidate();
        return false;
    }
    stackNeedsContinue_ = false;
    return true;
}

} // namespace ks::cli::behavior_analysis::control
