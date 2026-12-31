#pragma once

#include "NativeColdExecutionTypes.h"
#include "NativeDebugAdmission.h"
#include "NativePrivateExecutionPage.h"

#include <map>
#include <string_view>

namespace ks::cli::behavior_analysis::control {

namespace native_owner_detail {

struct NativeColdExecutionDecision {
    LedgerResult result = LedgerResult::Applied;
    const char* stage = "cold-execution-accepted";
    std::uint32_t win32Error = 0;
    explicit operator bool() const noexcept { return win32Error == 0; }
};

// 原owner的目录和安装事务；不拥有事件/线程/页，不创建owner或Continue。
// ApplyPending只借用原owner的句柄与页账，caller须先核验仍持原CREATE及强身份。
class NativeColdExecutionAdmission final {
public:
    void RecordInitialEntryConsumed(std::uint64_t eventSerial, bool protectionRestored) noexcept {
        initialEntryConsumedEvent_ = eventSerial; initialEntryProtectionRestored_ = protectionRestored;
    }
    NativeColdExecutionAdmission(OwnerIdentity owner, std::uint32_t pid, std::uint64_t creation);
    [[nodiscard]] NativeColdExecutionDecision Submit(const NativeColdExecutionRequest& request);
    // caller已核验真实CREATE的hProcess/hThread及FILETIME；首次保留之前不能Continue该事件。
    [[nodiscard]] NativeColdExecutionDecision RetainCreateBoundary(NativeColdExecutionBoundaryToken token);
    // 只在尚未持有原事件时标记错过/禁用；不能撤销一个真实保留事件的Continue责任。
    void BoundaryUnavailable(std::uint32_t error) noexcept;
    // 复制完整回执/事件身份并消耗目录修订，在任何原生安装副作用之前完成。
    [[nodiscard]] NativeColdExecutionDecision PrepareInstall(std::string_view requestId);
    // caller把原Resolve/AddRange/AddImageEntry事务的真实结果提交；此方法不分配。
    [[nodiscard]] NativeColdExecutionDecision CompleteInstall(std::string_view requestId,
        std::uint64_t base, std::uint64_t bytes, std::uint64_t imageRevision,
        const char* stage, std::uint32_t error, bool rollbackComplete) noexcept;
    [[nodiscard]] const NativeColdExecutionReceipt* Query(std::string_view requestId) const noexcept;
    // 常规Query只复制水位/token；完整请求目录必须显式请求，不逐轮复制map。
    [[nodiscard]] NativeColdExecutionSnapshot Snapshot(bool includeRequests = false) const;
    [[nodiscard]] const NativeColdExecutionReceipt* Last() const noexcept { return last_; }
    [[nodiscard]] const std::optional<NativeColdExecutionBoundaryToken>& Boundary() const noexcept { return boundary_; }
    [[nodiscard]] bool HasObligations() const noexcept {
        return state_ == NativeColdBoundaryState::Retained || state_ == NativeColdBoundaryState::ReleasePending ||
            state_ == NativeColdBoundaryState::Indeterminate;
    }
    [[nodiscard]] bool Retained() const noexcept { return state_ == NativeColdBoundaryState::Retained; }
    [[nodiscard]] NativeDebugError ApplyPending(HANDLE process, const std::string& processInstance,
        const NativeDebugThreadIds& identities, NativeBreakpointBinding& binding, NativeDebugSlots& slots,
        std::optional<NativePrivateExecutionPage>& page, std::uint64_t membershipRevision);
    // 只预留解除；原owner须再次核验仍持同一真实事件、完整NX、无用户保留/恢复/安装在途。
    [[nodiscard]] NativeColdExecutionDecision BeginRelease(const NativeColdExecutionBoundaryToken& token) noexcept;
    // 显式Close专用：caller提交原页/槽/挂起全部恢复且核验的实际结果；失败不结债。
    [[nodiscard]] NativeColdExecutionDecision CompleteCleanup(const NativeColdExecutionBoundaryToken& token,
        std::uint32_t error) noexcept;
    // 必须已有CompleteCleanup成功，且无在途安装/未知Continue；不把失败请求改成成功。
    [[nodiscard]] NativeColdExecutionDecision BeginCleanupRelease(const NativeColdExecutionBoundaryToken& token) noexcept;
    // 原系统调用成功或失败各记一次；失败为Indeterminate，禁止自动重发Continue。
    void CompleteRelease(bool continued, std::uint32_t disposition, std::uint32_t error) noexcept;
    // 取消只结束Pending；已安装NX/已保留事件仍归原owner显式Close恢复，不靠析构。
    void CancelPending(std::uint32_t error) noexcept;
    void RetireOnProcessExit() noexcept; // caller确认原进程真实退出及事件责任已结清。

private:
    std::uint64_t initialEntryConsumedEvent_ = 0;
    bool initialEntryProtectionRestored_ = false;
    [[nodiscard]] bool SameProcess(const NativeColdExecutionRequest& request) const noexcept;
    [[nodiscard]] bool SameBoundary(const NativeColdExecutionBoundaryToken& token) const noexcept;
    [[nodiscard]] bool CanRelease() const noexcept;
    void Failure(const char* stage, std::uint32_t error) noexcept;
    [[nodiscard]] NativeDebugError Install(NativeColdExecutionReceipt& receipt, HANDLE process,
        const std::string& processInstance, const NativeDebugThreadIds& identities,
        NativeBreakpointBinding& binding, NativeDebugSlots& slots,
        std::optional<NativePrivateExecutionPage>& page, std::uint64_t membershipRevision);
    OwnerIdentity owner_;
    std::uint32_t pid_;
    std::uint64_t creation_;
    std::map<std::string, NativeColdExecutionReceipt, std::less<>> requests_;
    NativeColdExecutionReceipt* last_ = nullptr;
    std::optional<NativeColdExecutionBoundaryToken> boundary_;
    NativeColdBoundaryState state_ = NativeColdBoundaryState::Waiting;
    std::uint64_t revision_ = 0;
    std::size_t unfinishedRequests_ = 0;
    bool closing_ = false, recoveryRequired_ = false;
    bool cleanupConfirmed_ = false;
    const char* firstFailureStage_ = nullptr;
    std::uint32_t firstError_ = 0, disposition_ = 0;
};

} // namespace native_owner_detail
} // namespace ks::cli::behavior_analysis::control
