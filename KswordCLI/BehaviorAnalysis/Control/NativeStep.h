#pragma once

#include "StopLedger.h"

namespace ks::cli::behavior_analysis::control {

enum class NativeStepMode { Into, OverCall, Out };
// Appended values preserve the numeric meaning of existing archived receipts.
// An iteration stop restores this window's resources but leaves REP at the same IP.
enum class NativeStepState { Running, Completed, Interrupted, Cancelled, Exited, RecoveryRequired, IterationObserved };

// Authorization applies to the exact held event and ledger revision. The selected
// thread must be that event's strong origin, never a TID-only lookup.
struct NativeStepRequest {
    ReleaseRequest release;
    ThreadIdentity thread;
    std::uint32_t tid = 0;
    std::uint64_t threadCreationTime = 0;
    NativeStepMode mode = NativeStepMode::Into;
    bool operator==(const NativeStepRequest&) const = default;
};

// 同伴暂停首错只记录原强句柄的即时查询；退出码不单独作为退出或免除暂停责任的依据。
struct NativeStepPeerFailure {
    std::uint32_t pid = 0; // 失败句柄的进程身份，区别于本次所选推进线程。
    std::uint32_t tid = 0;
    std::uint64_t creationTime = 0;
    bool preparing = false; // true为Prepare的既有同伴，false为运行期间补登记。
    std::uint32_t nativeStatus = 0; // 原NtSuspendThread返回值，保留Win32错误5丢失的原因。
    bool terminating = false; // 仅STATUS_THREAD_IS_TERMINATING证明无需新建暂停债。
    std::uint32_t waitResult = 0;
    std::uint32_t waitError = 0;
    std::optional<std::uint64_t> exitTime; // GetThreadTimes成功才有值；零仍表示没有退出时间。
    std::uint32_t timesError = 0;
    std::optional<std::uint32_t> exitCode; // 原句柄查询结果，不把STILL_ACTIVE解释为确定存活。
    std::uint32_t exitCodeError = 0;
    std::optional<std::uint32_t> resumePreviousCount; // 仅原ResumeThread返回冲突时保存；0证明当次没有暂停计数可减。
};

struct NativeStepReceipt {
    NativeStepRequest request;
    NativeStepState state = NativeStepState::Running;
    const char* stage = "step-running";
    std::uint32_t win32Error = 0;
    std::uint64_t startIp = 0;
    std::uint64_t startSp = 0;
    std::optional<std::uint64_t> destination;
    std::optional<std::uint64_t> observedIp;
    std::optional<std::uint64_t> observedSp;
    std::optional<NativeEventKey> observedEvent;
    std::optional<std::string> stopGroupId;
    bool resourcesRestored = false;
    std::optional<NativeStepPeerFailure> peerFailure; // 首个未恢复的暂停错误优先于终止中旁证，恢复不覆盖。
    const char* stackCaptureFailureStage = nullptr; // 静态诊断名；栈事实失败不改变原步进是否完成。
    std::optional<std::uint64_t> stackCaptureExpectedValue; // 首个上下文字段核验失败时的原预期值。
    std::optional<std::uint64_t> stackCaptureObservedValue; // 与预期值对应的真实回读值，不补造缺失字段。
};

// 输入receipt为已经准备的原步进回执，返回是否使用单条TF；OverCall只有非CALL分支不设DR1目的地。
// 这里只分类实际机制，完成、事件身份和资源恢复仍由原owner及证据投影分别核对。
inline bool NativeStepUsesSingleInstructionTrap(const NativeStepReceipt& receipt) noexcept
{
    return !receipt.destination && (receipt.request.mode == NativeStepMode::Into ||
        receipt.request.mode == NativeStepMode::OverCall);
}

} // namespace ks::cli::behavior_analysis::control
