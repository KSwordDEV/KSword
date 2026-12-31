#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include "NativeStep.h"
#include "NativeStackInstructionFacts.h"
#include <array>
#include <memory>

namespace ks::cli::behavior_analysis::control {

class NativePrivateExecutionPage;
class NativeStackRuntimeFacts;

// The verified meaning of the native event that ended a step.
enum class NativeStepEventKind {
    None,
    StepCompleted,        // our own TF/DR1 single-step reached the destination
    CompetingBreakpoint,  // the user's own DR0 breakpoint fired before that
    ApplicationException, // the target raised an unrelated exception
    SelectedThreadExit,
    ProcessExit,
    IterationObserved,    // an owned BS window made verified REP progress; instruction is pending
};

struct NativeStepError {
    const char* stage = "step-ready";
    DWORD code = ERROR_SUCCESS;
    explicit operator bool() const noexcept { return code != ERROR_SUCCESS; }
};

// 原debug事件内读取的一条AMD64指令；长度只描述取指跨度，不预测执行后的RIP。
struct NativeInstructionFetch {
    std::uint64_t address = 0;
    std::array<std::uint8_t, 15> bytes{};
    std::size_t length = 0;
    std::size_t fetchedBytes = 0; // length失败时仍保留本次实际读取的原始前缀。
};

// Owned by NativeDebugOwner's existing debug thread. No second debug loop,
// target code patching, detached worker, or target-side cleanup dependency.
class NativeStepRuntime final {
public:
    NativeStepRuntime();
    ~NativeStepRuntime();
    NativeStepRuntime(const NativeStepRuntime&) = delete;
    NativeStepRuntime& operator=(const NativeStepRuntime&) = delete;

    [[nodiscard]] NativeStepError Prepare(HANDLE process, HANDLE selected, const NativeStepRequest& request,
        const std::vector<HANDLE>& peers, const NativePrivateExecutionPage* executionRange = nullptr);
    // 页Continue只取得TF/同伴责任；页尾长度仅用于开放取指页，不预测下一IP。空ID不发布用户step回执。
    [[nodiscard]] NativeStepError PreparePageAdvance(HANDLE process, HANDLE selected, NativeStepRequest request,
        const std::vector<HANDLE>& peers, const NativePrivateExecutionPage* executionRange = nullptr);
    [[nodiscard]] static NativeStepError DecodeInstructionFetch(HANDLE process, std::uint64_t rip, NativeInstructionFetch& fetch);
    // 用户Over/Out的DR1继续有效，临时叠加一条TF供页关注重设NX。
    [[nodiscard]] NativeStepError ArmPageTrap();
    // 原owner已先重设NX；仅消费所选线程本端BS，onlyAdvance表示用户步进尚未到DR1终点。
    [[nodiscard]] NativeStepError FinishPageTrap(const DEBUG_EVENT& event, bool& onlyAdvance);
    // 原owner收到事件后、重设页保护或写回上下文前冻结所选线程现场；Observe消费同一份原值。
    [[nodiscard]] NativeStepError CaptureEventContext(const DEBUG_EVENT& event);
    [[nodiscard]] bool PageTrapOwned() const noexcept { return pageTrapOwned_; }
    // 原owner在当前持有事件中枚举冻结对象；允许早于该对象CREATE_THREAD事件分派。
    [[nodiscard]] NativeStepError Enroll(HANDLE thread);
    // 调用方已核验本端NX及非入口取指；只暂停原事件的同伴对象，保留当前所选线程TF/DR与回执。
    [[nodiscard]] NativeStepError HoldPageFaultPeer(const DEBUG_EVENT& event, HANDLE thread);
    // 原owner当前尚未Continue的CREATE_THREAD事件，核验事件与强句柄后复用同套登记。
    [[nodiscard]] NativeStepError EnrollCreated(const DEBUG_EVENT& event);
    // 原owner刚按本次CREATE核验的系统助手；仅内部普通执行页窗口可归还其既有peer增量。
    // 不取得新暂停、不改TF/DR/保护，不放行其它同伴，也不接受用户Step/写监控窗口。
    [[nodiscard]] NativeStepError ReleasePageInterruptPeer(HANDLE thread);
    // eventThread为原owner按当前退出事件保留的强句柄；省略时在事件仍待处理期间解析。
    [[nodiscard]] NativeStepError RetireExitedThread(const DEBUG_EVENT& event, HANDLE eventThread = nullptr);
    [[nodiscard]] NativeStepError Restore(bool processExited = false, const DEBUG_EVENT* heldEvent = nullptr);
    // Called while the event is pending, before deciding its continuation.
    // A true return requires a new stop ledger entry (except process exit).
    // Page-content owner may finish protection/readback before returning TF and peer debts.
    [[nodiscard]] bool Observe(const DEBUG_EVENT& event, bool cancellationBreak, bool ownsDr0 = true,
        bool deferResourceRestore = false);
    // Verified meaning of the event that ended the last observed step.
    [[nodiscard]] NativeStepEventKind EventKind() const noexcept { return eventKind_; }
    // Debug status register as read at the verified single-step event, before
    // any context rewrite. Debug status bits are lost by a later write.
    [[nodiscard]] std::uint64_t ObservedDr6() const noexcept { return observedDr6_; }
    [[nodiscard]] DWORD ObservedFlags() const noexcept { return observedFlags_; }
    [[nodiscard]] std::uint64_t ObservedDr7() const noexcept { return observedDr7_; }
    void RequestCancel() noexcept { cancelRequested_ = true; }
    void RequestTimeout() noexcept { timeoutRequested_ = true; cancelRequested_ = true; }
    [[nodiscard]] bool CancellationRequested() const noexcept { return cancelRequested_; }
    [[nodiscard]] bool Running() const noexcept { return running_; }
    [[nodiscard]] bool HasResources() const noexcept;
    [[nodiscard]] const NativeStepReceipt& Receipt() const noexcept { return receipt_; }
    [[nodiscard]] DWORD Disposition() const noexcept { return disposition_; }
    void MarkFailure(NativeStepError error);
    // 真实CREATE抢占原用户/内部推进；只结束执行意图，不归还任何资源、不宣称指令完成。
    // 调用方仍须先关页，再Restore，并将取消回执绑定至新建的原CREATE停止组。
    [[nodiscard]] NativeStepError InterruptForThreadCreate(const DEBUG_EVENT& event);
    [[nodiscard]] NativeStepError InterruptForObservationImage(const DEBUG_EVENT& event);
    // 原非所选事件内核验尚未交付的本端纯BS；不写上下文、不另建pending或扩大超时。
    // true时TF/DR1与同伴债仍归原running窗口，调用方只继续当前事件，等真实#DB后恢复。
    [[nodiscard]] NativeStepError RaisedPageTrap(const DEBUG_EVENT& event, bool& raised);
    void BindStop(std::string groupId, NativeEventKey event);

    // 原 owner 输入当前 Held 的强身份、原事件、显式 Into 和读取预算；
    // 必须在 Prepare 前调用。内部页 TF 不消费该授权，正式事实自动使用 v2。
    [[nodiscard]] NativeStepError ConfigureStackFacts(const OwnerIdentity& owner, DWORD pid,
        std::uint64_t processCreationTime, const NativeStepRequest& request,
        const NativeEventKey& event, const DEBUG_EVENT& heldEvent, std::size_t readBudget);
    // 每个原事件先调用，再 CaptureEventContext；后者冻结恢复前全 GPR/EFLAGS。
    // 缺事件/Continue 清退资格，不由 Completed 或线程数量补证。
    void ObserveStackFactsEvent(const NativeEventKey& key, const DEBUG_EVENT& event) noexcept;
    // 初始释放和每个中间事件实际 Continue 前调用；CREATE_THREAD 先登记原对象。
    // false 只表示证据缺口，不执行/授权 Continue；原 Continue 失败必须另行失效。
    // 普通、冷态及 DBG_REPLY_LATER 三个实际 Continue 出口均适用；后者不证明指令完成。
    [[nodiscard]] bool CertifyStackFactsContinue(const NativeEventKey& key, const DEBUG_EVENT& event) noexcept;
    // 原owner完成同一Held事件的DR0恢复读写后调用；输入原线程及真实前后上下文，分派前沿原路径重核现场。
    // 只记录本次确实发生的RF增加/B0清除，不接受外部bool证书，也不执行或授权Continue。
    void RecordStackFactBreakpointResume(const NativeEventKey& key, HANDLE thread,
        const CONTEXT& before, const CONTEXT& after) noexcept;
    // 结束帧账、作用域及旧 CALL 入口快照；外部 Continue/异常/退出/取消不能复用 Out 资格。
    void InvalidateStackFacts(NativeStackGap gap, const char* stage = nullptr) noexcept;
    // 完成事件按 ObserveStackFactsEvent -> CaptureEventContext -> 原 Observe/Restore
    // -> BindStop 排序，恢复成功后才读取发布值。中间 RSP 与写时资格由 v2 帧账计算，
    // owner 不按末态 RSP、同值写或旧 CALL 快照补造肯定事实。
    [[nodiscard]] std::shared_ptr<const NativeStackFactResult> StackFacts() const noexcept;
    [[nodiscard]] const NativeStackRuntimeFacts* StackFactCapture() const noexcept { return stackFacts_.get(); }

private:
    NativeStepError PrepareImpl(HANDLE process, HANDLE selected, const NativeStepRequest& request,
        const std::vector<HANDLE>& peers, bool tfOnly, const NativePrivateExecutionPage* executionRange);
    struct ThreadObjectIdentity {
        DWORD processId = 0; // 强句柄查询的所属进程，不接受外部传入的TID作为身份。
        DWORD threadId = 0;
        std::uint64_t creationTime = 0;
        bool operator==(const ThreadObjectIdentity&) const = default;
    };
    struct Hold {
        HANDLE thread;
        bool debt;
        bool conflicted = false; // Resume返回0：本端暂停已不在可证明状态，不再盲目重减其它人的计数。
        ThreadObjectIdentity identity; // 与保留句柄绑定；TID复用不覆盖旧对象和旧债务。
        bool terminating = false; // 原暂停调用明确拒绝终止中的线程，没有取得暂停债。
    };
    static NativeStepError ReadThreadIdentity(HANDLE thread, ThreadObjectIdentity& identity);
    NativeStepError HoldPeer(HANDLE thread, bool preparing);
    NativeStepError RestoreSelectedContext();
    NativeStepError ReleaseHold(HANDLE thread, const ThreadObjectIdentity& identity, bool& debt, bool& conflicted,
        bool processExited, const char* stage);
    // 上下文恢复失败时的逐对象兜底：只按对象自身signaled退出证据免除债务，存活对象保留债务。
    static void DischargeExitedHold(HANDLE thread, bool& debt, bool& conflicted, NativeStepError& first);
    NativeStepError Arm(CONTEXT context, std::optional<std::uint64_t> destination);
    NativeStepError Read(std::uint64_t address, void* bytes, std::size_t count) const;
    NativeStepError Destination(const CONTEXT& context, std::optional<std::uint64_t>& destination);
    NativeStepError Executable(std::uint64_t address) const;
    NativeStepError CheckPageTrapInstruction(std::uint64_t address) const;
    NativeStepError HoldAllStackFactPeers();
    bool StackFactPeersHeld() const noexcept;
    NativeStepReceipt receipt_;
    HANDLE process_ = nullptr; // borrowed from owner; attachment outlives all step resources
    const NativePrivateExecutionPage* executionRange_ = nullptr; // 同owner冻结范围，寿命长于本次step。
    HANDLE selected_ = nullptr; // duplicate of the exact strong thread object
    ThreadObjectIdentity selectedIdentity_;
    std::vector<Hold> peers_;
    DWORD64 originalDr1_ = 0;
    DWORD64 originalDr7_ = 0;
    DWORD originalFlags_ = 0;
    std::uint64_t expectedSp_ = 0;
    bool contextOwned_ = false;
    bool pageTrapOwned_ = false; // DR1步进叠加TF，恢复时须额外归还该位。
    bool tfStatusSlot_ = false; // 内部TF临时启用空地址DR1，维持Windows调试寄存器状态回读。
    bool running_ = false;
    bool cancelRequested_ = false;
    bool timeoutRequested_ = false;
    bool selectedExited_ = false;
    bool selectedEventStopped_ = true; // false表示事件来自取消助手/其它线程，CONTROL修改须自行暂停selected。
    bool selectedSuspendDebt_ = false; // 在非所选线程的取消事件期间取得，保护控制现场读改写。
    bool selectedSuspendConflict_ = false;
    NativeStepEventKind eventKind_ = NativeStepEventKind::None;
    std::uint64_t observedDr6_ = 0;
    DWORD observedFlags_ = 0; // 异常交付时EFLAGS，区别于归档的入口取指异常现场。
    std::uint64_t observedDr7_ = 0; // 同一事件中的实际调试槽配置，不从恢复后现场推断。
    std::optional<CONTEXT> eventContext_; // 当前未Continue事件的原始线程现场，每次Receive重新冻结。
    DWORD disposition_ = DBG_CONTINUE;
    // Proof from this owner's immediately preceding CALL single-step. Valid only
    // at the observed callee entry and exact stack pointer/return-slot contents.
    struct EntryFrame { std::uint64_t ip; std::uint64_t sp; std::uint64_t returnIp; ThreadIdentity thread; };
    std::optional<EntryFrame> frame_;
    std::optional<std::uint64_t> callReturn_;
    // Frozen by Destination from the original held CONTEXT/fetch. Only explicit
    // Into on ordinary DR execution can acquire this producer; NX advancement
    // keeps its original REP refusal. No counters or target bytes are rewritten.
    std::optional<NativeStackPreFacts> repeatPre_;
    std::unique_ptr<NativeStackRuntimeFacts> stackFacts_;
    bool stackConfigPending_ = false, stackActive_ = false;
    bool stackAllPeers_ = false, stackEventChain_ = false, stackNeedsContinue_ = false;
    bool stackOwnBs_ = false, stackPeersHeldAtTrap_ = false;
    DWORD stackResumeFlagsAdded_ = 0; // 原owner在同一真实DR0恢复路径中实际增加的RF位。
    DWORD64 stackResumeDr6Cleared_ = 0; // 同一恢复路径实际清除的B0位，不容许其它调试原因差额。
    NativeStackGap stackFallbackGap_ = NativeStackGap::IncompleteCapture;
    NativeEventKey stackEventKey_;
    DEBUG_EVENT stackEvent_{};
};

} // namespace ks::cli::behavior_analysis::control
