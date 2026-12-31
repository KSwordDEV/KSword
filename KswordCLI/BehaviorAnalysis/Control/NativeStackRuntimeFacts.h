#pragma once

#include "NativeStackInstructionCapture.h"
#include <memory>

namespace ks::cli::behavior_analysis::control {

class NativeStepRuntime;

// 输入Windows CONTEXT保留的原EFLAGS，输出仅用于前后语义比较的标志位。
// bit1是架构保留位，Windows上下文回读可清除此位；原采集值仍完整归档。
// 仅排除实测0x346/0x344的这一位，CF/PF/AF/ZF/SF/OF及TF/RF等位均保留。
inline constexpr std::uint32_t NativeStackComparableFlags(std::uint32_t flags) noexcept
{
    constexpr std::uint32_t reservedBitOne = 0x2; // 不代表程序执行效果的固定架构位。
    return flags & ~reservedBitOne;
}

// 输入原CONTEXT的DR7，输出用于比较的可变位；原始调试寄存器仍完整归档。
// Windows回读实测0x401/0x1只差架构保留bit10，所有槽使能、类型、长度及GD均保留。
inline constexpr std::uint64_t NativeStackComparableDr7(std::uint64_t dr7) noexcept
{
    constexpr std::uint64_t reservedBitTen = 0x400; // 固定架构位，不是本owner可取得的断点责任。
    return dr7 & ~reservedBitTen;
}

// Static immutable aliasing shared_ptr fallback; no allocation is required to
// publish a gap after an allocation failure. Its pointee has process lifetime.
std::shared_ptr<const NativeStackFactResult> NativeStackFactGap(NativeStackGap gap) noexcept;

// A certificate can only be minted by the original runtime's actual event,
// peer-debt and continuation paths. No public bool-based certification API.
class NativeStackWindowCertificate final {
    friend class NativeStepRuntime;
    friend class NativeStackRuntimeFacts;
    NativeStackWindowCertificate() = default;
    bool ownBs = false;
    bool allTargetPeersHeld = false;
    bool eventChainCertified = false;
};

// Optional evidence state owned by the existing NativeStepRuntime. No control
// loop, target handle ownership, thread suspension or continuation lives here.
class NativeStackRuntimeFacts final {
    friend class NativeStepRuntime;
public:
    std::shared_ptr<const NativeStackFactResult> Result() const noexcept { return result_; }
    const NativeStackPreCapture* PreCapture() const noexcept { return pre_ ? &*pre_ : nullptr; }
    const NativeStackFrozenCapture* PostFrozen() const noexcept { return postFrozen_ ? &*postFrozen_ : nullptr; }
    const NativeStackOperandCapture* PostOperands() const noexcept { return postOperands_ ? &*postOperands_ : nullptr; }
    NativeStackGap Gap() const noexcept { return gap_; }
    const char* FailureStage() const noexcept { return failureStage_; } // 返回本轮首个具体采集失败位置。

private:
    bool Configure(const OwnerIdentity& owner, DWORD pid, std::uint64_t processCreationTime,
        const NativeStepRequest& request, const NativeEventKey& event, const DEBUG_EVENT& held,
        std::size_t readBudget) noexcept;
    bool Matches(const NativeStepRequest& request) const noexcept;
    void Prepare(HANDLE process, HANDLE thread, const CONTEXT& originalContext) noexcept;
    // 仅消费原Arm成功Set之后的既有Get回执；DR6不能从写入请求推算Windows实际返回值。
    void FreezeArmDebugContext(const CONTEXT& context, bool ownsStatusSlot) noexcept;
    // 输入实际Arm后上下文、自有状态槽及原runtime已核验的断点恢复差额；外部不能直接铸造资格。
    bool RecheckDispatch(HANDLE process, HANDLE thread, const CONTEXT& originalContext,
        bool ownsStatusSlot, DWORD resumeFlagsAdded, DWORD64 resumeDr6Cleared) noexcept;
    void CapturePost(HANDLE process, HANDLE thread, const NativeEventKey& key,
        const DEBUG_EVENT& event, const CONTEXT& originalContext) noexcept;
    void Finalize(const NativeStepReceipt& receipt, const NativeStackWindowCertificate& proof) noexcept;
    void Invalidate(NativeStackGap gap, const char* stage = nullptr) noexcept;
    bool ApplyScopedLifetime(NativeStackPreFacts& pre, NativeStackPostFacts& post);

    NativeStackCaptureOrigin origin_;
    DEBUG_EVENT held_{};
    NativeStackCaptureBudget budget_;
    bool configured_ = false, dispatched_ = false, finalized_ = false;
    bool dispatchedStatusSlot_ = false; // dispatch 实际由 runtime 持有的 DR1 状态槽。
    NativeStackGap gap_ = NativeStackGap::None;
    const char* failureStage_ = nullptr; // 仅保存静态字符串，不为错误回执额外分配内存。
    std::optional<NativeStackPreCapture> pre_;
    std::optional<DWORD64> armedDr6_; // 原Arm的实际回读，保留完整值而非全局屏蔽DR6。
    std::optional<DWORD64> dispatchDr6_; // 原owner恢复成功后的实际回读；分派必须逐位相同。
    std::optional<NativeStackFrozenCapture> postFrozen_;
    std::optional<NativeStackOperandCapture> postOperands_;
    std::optional<NativeStackVectorOperandCapture> postVectorOperands_;
    std::optional<NativeStackStringWindows> dispatchStringOperands_, postStringOperands_;
    DEBUG_EVENT postEvent_{};
    NativeStackInstructionFacts facts_;
    std::shared_ptr<const NativeStackFactResult> result_ = NativeStackFactGap(NativeStackGap::IncompleteCapture);
    std::string scopeId_;
    std::optional<NativeStackFrozenFacts> scopeLast_;
    std::shared_ptr<const NativeStackSlotReads> slotPrepare_, slotDispatch_, slotAfter_;
};

} // namespace ks::cli::behavior_analysis::control
