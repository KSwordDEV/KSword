#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include "NativeDebugOwner.h"
#include "NativeWriteExecutionTransition.h"

#include <array>
#include <utility>
#include <map>
#include <string>
#include <vector>

namespace ks::cli::behavior_analysis::control { class NativePrivateExecutionPage; }

namespace ks::cli::behavior_analysis::control::native_owner_detail {

// 原owner与准入共用的精确句柄RAII；不转移或释放任何目标状态责任。
class NativeDebugHandle {
public:
    explicit NativeDebugHandle(HANDLE value = nullptr) noexcept : value_(value) {}
    ~NativeDebugHandle() { Reset(); }
    NativeDebugHandle(NativeDebugHandle&& other) noexcept : value_(std::exchange(other.value_, nullptr)) {}
    NativeDebugHandle& operator=(NativeDebugHandle&& other) noexcept { Reset(std::exchange(other.value_, nullptr)); return *this; }
    HANDLE Get() const noexcept { return value_; }
    explicit operator bool() const noexcept { return value_ && value_ != INVALID_HANDLE_VALUE; }
    void Reset(HANDLE value = nullptr) noexcept { if (*this) CloseHandle(value_); value_ = value; }
private:
    HANDLE value_;
};

struct NativeDebugError {
    const char* stage = "idle";
    DWORD code = ERROR_SUCCESS;
    std::optional<NativeThreadDebugConflict> debugConflict;
    std::optional<NativeRegisterWriteDiagnostic> registerWrite; // 原调用按值冻结，失败/未调用项不补值。
    explicit operator bool() const noexcept { return code != ERROR_SUCCESS; }
};

// 只包含原停点读取的事实；ip不是可写控制入口。调用者必须保持原debug事件
// 或本端真实挂起，直到读写及回读完成；函数不取得另一份暂停责任。
struct NativeDebugRegisterContext {
    std::uint64_t ip = 0;
    std::uint32_t flags = 0;
    std::array<std::uint64_t, 4> addresses{};
    std::uint64_t dr6 = 0, dr7 = 0;
    bool wow64 = false;
};
[[nodiscard]] NativeDebugError ReadNativeDebugRegisterContext(HANDLE thread, bool wow64,
    NativeDebugRegisterContext& context, std::optional<NativeRegisterCallResult>* actualCall = nullptr);
// 默认仅DEBUG_REGISTERS；writeControl只允许RF变化，保留实时IP/SP、TF及其它flags。
[[nodiscard]] NativeDebugError WriteNativeDebugRegisterContext(HANDLE thread,
    const NativeDebugRegisterContext& context, bool writeControl = false,
    NativeRegisterWriteDiagnostic* diagnostic = nullptr);

struct NativeDebugSlot {
    NativeDebugHandle thread;
    DWORD64 originalAddress;
    DWORD64 originalControl;
    std::uint64_t enrolledAfterStop;
    NativeFollowSlotState followState;
    bool scopeSuspendOwned = false; // 范围变更只取得一次挂起；失败仍留在原slot恢复账。
    bool scopeOnly = false; // 尚未写过DR0的范围准备项，清退只归还自身挂起。
    std::uint64_t creationTime = 0;
    std::optional<NativeRecoveryRegisters> originalRegisters;
    std::uint64_t suspendIncrements = 0, suspendReleases = 0;
    std::optional<DWORD> suspendReturn;
    bool wow64 = false; // 原强线程的上下文架构；恢复绝不回退到宿主CONTEXT。
};
using NativeDebugSlots = std::map<DWORD, NativeDebugSlot>;
// 句柄及恢复账由原owner持有；原debug事件或精确一次自有挂起中登记/恢复，不创建新所有者。
[[nodiscard]] NativeDebugError EnrollNativeBreakpointThread(NativeDebugSlots& slots, DWORD pid, DWORD tid,
    HANDLE eventThread, std::uint64_t address, DWORD64 control, std::uint64_t revision, bool pageMode,
    bool wow64 = false);
[[nodiscard]] NativeDebugError EnrollNativeImageBreakpointThread(NativeDebugSlots& slots, DWORD pid, DWORD tid,
    HANDLE eventThread, std::uint64_t address, std::uint64_t revision, bool wow64);
[[nodiscard]] NativeDebugError RestoreNativeBreakpointThreads(NativeDebugSlots& slots, std::uint64_t address,
    DWORD selectedTid = 0, NativeSelectedStackRecovery* evidence = nullptr);
// 原入口事件才可直接消费本槽；其它原debug事件只提供暂停覆盖，仍核原纯B0是否在途。
// 无事件覆盖才取得本端一次暂停，且只归还原slot实际拥有的增量。纯B0在途保槽并返回
// raised=true/ERROR_IO_PENDING，等原owner接住该入口事件后恢复。
[[nodiscard]] NativeDebugError RestoreNativeImageBreakpointThread(NativeDebugSlots& slots, DWORD pid, DWORD tid,
    std::uint64_t creation, std::uint64_t address, NativeImageBreakpointFreeze freeze, bool& raised,
    std::optional<NativeEventKey> frozenBy = std::nullopt);
// 仅原loader完成事件内使用；初始化上下文恢复了安装前值时重装同一入口，不覆盖外部调试状态。
[[nodiscard]] NativeDebugError RearmNativeInitialThread(NativeDebugSlots& slots, DWORD pid, DWORD tid,
    HANDLE initialThread, std::uint64_t address, DWORD64 control);
[[nodiscard]] NativeDebugError SetNativeBreakpointThreadTracking(NativeDebugSlots& slots, DWORD pid, DWORD tid,
    std::uint64_t creation, std::uint64_t address, DWORD64 control, std::uint64_t revision, bool tracking, bool frozen,
    bool wow64 = false);
[[nodiscard]] NativeDebugError CaptureNativeInterruptThread(NativeDebugHandle& heldThread, const DEBUG_EVENT& event);

[[nodiscard]] NativeDebugError CheckProcessIdentity(HANDLE process, const NativePauseRequest& request);
// 观察准入可接受x64宿主WOW64；其它控制仍要求原生AMD64。输出实际目标machine。
[[nodiscard]] NativeDebugError CheckAdmission(HANDLE process, const NativePauseRequest& request,
    bool observationOnly = false, std::uint32_t* targetMachine = nullptr);
[[nodiscard]] NativeDebugError CheckOwnedChild(const NativePauseRequest& request);
[[nodiscard]] std::optional<DWORD64> DebugControl(std::uint32_t dataBytes) noexcept;
[[nodiscard]] std::uintptr_t InstructionPointer(const CONTEXT& context) noexcept;
[[nodiscard]] std::uint64_t FileTime(FILETIME value) noexcept;
[[nodiscard]] std::optional<std::uint64_t> ReadQpc() noexcept;
[[nodiscard]] bool AbsoluteModulePath(std::wstring_view path);
[[nodiscard]] bool IsNativeRequestedInterrupt(HANDLE process, HANDLE thread, const DEBUG_EVENT& event,
    std::uint64_t breakpointAddress, bool wow64Breakpoint = false);
// 准入及停止组共同使用的强线程集合；仅采集身份，不获取目标运行控制权。
struct NativeDebugFrozenThread {
    NativeDebugHandle handle;
    NativeFrozenThread member;
};
using NativeDebugThreadIds = std::map<std::pair<DWORD, std::uint64_t>, std::string>;
// Freeze only the owner's enrolled objects, using their retained handles and fresh
// lifetime/identity reads. This does not discover new threads and cannot replace
// CaptureThreads immediately before a page write window is opened or continued.
[[nodiscard]] NativeDebugError FreezeEnrolledThreads(DWORD pid, const std::string& processInstanceId,
    const NativeDebugThreadIds& priorIds, const NativeDebugSlots& slots,
    std::vector<NativeDebugFrozenThread>& threads, NativeOwnerTiming* timing = nullptr);
[[nodiscard]] std::string NewId();
[[nodiscard]] std::string BreakpointId(std::string_view backend, std::uint64_t revision, bool stop);
[[nodiscard]] std::string MembershipHash(const std::vector<ThreadIdentity>& ordered);
[[nodiscard]] NativeDebugError CaptureThreads(DWORD pid, const std::string& processInstanceId,
    const NativeDebugThreadIds& priorIds, std::vector<NativeDebugFrozenThread>& threads,
    bool processSnapshot = false, NativeOwnerTiming* timing = nullptr);

// 保护交接调用：输入原绑定、当前完整内存区域、请求范围、原装载序号与请求保护；
// 仅在整个范围均由该装载的普通数据选择排除时返回true，不取得暂停或修改系统状态。
[[nodiscard]] bool ExcludesOrdinaryImageDataProtection(const NativeBreakpointBinding& binding,
    const MEMORY_BASIC_INFORMATION& memory, NativeMappingSpan range,
    std::uint64_t loadSerial, DWORD requestedProtection) noexcept;

// 原owner持有的独立range/N票据窗口；验证及事务均在原debug线程，绝不Continue。
class NativeExecutionRangeHistory final {
public:
    [[nodiscard]] NativeControlResult Apply(const OwnerIdentity& owner, const NativeExecutionRangeRequest& request,
        NativeControlResult current, NativePrivateExecutionPage* page, HANDLE process,
        NativeDebugSlots* observationSlots = nullptr, std::uint64_t membershipRevision = 0,
        NativeBreakpointBinding* observationBinding = nullptr);
    [[nodiscard]] const std::optional<NativeExecutionRangeReceipt>& Last() const noexcept { return last_; }
private:
    std::map<std::uint64_t, std::pair<NativeExecutionRangeRequest, NativeControlResult>> history_;
    std::uint64_t sequence_ = 0;
    std::optional<NativeExecutionRangeReceipt> last_;
};

// 保存独立pause/N回执，活动请求完成后仍保留幂等结果；不拥有调试附加或目标句柄。
class NativeArmedPauseHistory final {
public:
    [[nodiscard]] NativeControlResult Begin(const OwnerIdentity& owner, const OwnerIdentity& requestedOwner,
        const NativePauseRequest& request, const NativeControlResult& current, bool available, bool& issue);
    [[nodiscard]] std::optional<NativeArmedPauseReceipt> Find(std::string_view id) const;
    [[nodiscard]] const std::optional<NativeArmedPauseReceipt>& Last() const noexcept { return last_; }
    [[nodiscard]] bool Pending() const noexcept { return pending_.has_value(); }
    void Complete(NativeArmedPauseState state, const char* stage, DWORD error,
        std::optional<std::string> group = {}, std::optional<NativeEventKey> event = {});
private:
    std::map<std::uint64_t, NativeArmedPauseReceipt> history_;
    std::uint64_t sequence_ = 0;
    std::optional<std::uint64_t> pending_;
    std::optional<NativeArmedPauseReceipt> last_;
};

} // namespace ks::cli::behavior_analysis::control::native_owner_detail
