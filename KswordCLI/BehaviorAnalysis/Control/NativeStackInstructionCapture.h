#pragma once

// 统一先启用精简SDK头，避免上游槽观察首次包含Windows时引入旧WinSock声明。
#include "../../../shared/usermode/backend/Win32.h"

#include "NativeStackInstructionFacts.h"
#include "NativeStackStringWrite.h"

#include <array>
#include <optional>
#include <span>

namespace ks::cli::behavior_analysis::control {

// Borrow the original owner's retained handles, original DEBUG_EVENT and the
// original runtime CONTEXT. No OpenProcess/OpenThread, context synthesis,
// suspension, continuation, debugger attachment or protection changes occur.
struct NativeStackCaptureOrigin {
    OwnerIdentity owner;
    NativeEventKey event;
    NativeStepRequest request;
    std::uint32_t pid = 0;
    std::uint64_t processCreationTime = 0;
};

struct NativeStackCaptureBudget {
    // Explicit cumulative budget shared by frozen/encoding/operand captures.
    std::size_t remainingReadBytes = 0;
    std::size_t chargedReadBytes = 0;
    // Decoder has no read callback: reserve 15 before calling it, refund unused
    // bytes on success. A failed decoder keeps that conservative full charge.
};

struct NativeStackCaptureStatus {
    NativeStackGap gap = NativeStackGap::None;
    DWORD nativeError = ERROR_SUCCESS;
    const char* stage = "stack-capture-ready"; // literals owned by this module
    std::uint64_t address = 0;
    std::size_t requestedBytes = 0, transferredBytes = 0;
    bool Complete() const noexcept { return gap == NativeStackGap::None; }
};

struct NativeStackCaptureRead {
    std::uint64_t address = 0;
    std::size_t requestedBytes = 0, transferredBytes = 0;
    // The largest read is one NT_TIB; an AMD64 page-boundary crossing needs at
    // most two mappings. These are observations, never allocation generations.
    std::array<MEMORY_BASIC_INFORMATION, 2> before{}, after{};
    std::size_t beforeCount = 0, afterCount = 0;
    bool complete = false;
};

struct NativeStackFrozenCapture {
    NativeStackCaptureStatus status;
    std::optional<NativeStackFrozenFacts> facts;
    CONTEXT originalContext{}; // only ContextFlags-advertised fields are valid
    bool contextCaptured = false;
    bool tebQueryAttempted = false;
    LONG tebQueryStatus = 0;
    std::uint64_t tebAddress = 0;
    NT_TIB tib{};
    NativeStackCaptureRead tibRead;
    MEMORY_BASIC_INFORMATION stackLimitMapping{}, stackPointerMapping{};
};

struct NativeStackOperandCapture {
    NativeStackCaptureStatus status;
    std::array<NativeStackMemoryBytes, 2> memory{};
    std::array<NativeStackCaptureRead, 2> reads{};
    // Includes a failed attempted window. complete=false preserves Unknown;
    // partially copied bytes are diagnostics, never complete operand evidence.
    std::size_t memoryCount = 0;
    NativeStackOperandReadPhase readCapture; // Only this invocation's operand RPM calls.
};

struct NativeStackPreCapture {
    NativeStackCaptureStatus status;
    NativeStackFrozenCapture frozen;
    std::optional<NativeStackPreFacts> facts;
    NativeStackInstructionPlan plan;
    NativeStackOperandCapture operands;
    std::optional<NativeStackStringWindows> stringOperands;
};

struct NativeStackVectorOperandCapture {
    NativeStackCaptureStatus status;
    std::vector<NativeStackMemoryBytes> memory;
    std::vector<NativeStackOperandReadPhase> reads;
};

struct NativeStackPostCapture {
    NativeStackCaptureStatus status;
    NativeStackFrozenCapture frozen;
    std::optional<NativeStackPostFacts> facts;
    NativeStackOperandCapture operands;
    std::optional<NativeStackStringWindows> stringOperands;
};

// Validates actual handle PID/TID/creation times and native AMD64 architecture;
// projects INTEGER+CONTROL from the supplied original CONTEXT internally. TEB
// and MBI use the existing owner query/read path. Lifecycle IDs remain empty,
// lifetimeVerified=false, continuousFromEvent=nullopt, even on capture success.
[[nodiscard]] NativeStackFrozenCapture CaptureNativeStackFrozen(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& heldEvent,
    const CONTEXT& originalContext, NativeStackCaptureBudget& budget) noexcept;

// Reads exactly the plan ranges, without widening to pages, scanning stacks or
// turning byte differences into instruction completion. Handles are rechecked.
// Equal before/after MBI attributes establish neither atomicity nor lifecycle.
[[nodiscard]] NativeStackOperandCapture CaptureNativeStackOperands(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& heldEvent,
    std::span<const NativeStackReadRange> ranges, NativeStackCaptureBudget& budget) noexcept;

// Full vector destination, using the same identity/mapping/budget checked scalar reads.
[[nodiscard]] NativeStackVectorOperandCapture CaptureNativeStackVectorOperands(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& heldEvent,
    std::uint64_t address, std::size_t bytes, NativeStackCaptureBudget& budget) noexcept;

// 复用 DecodeInstructionFetch 取精确编码；正式采集显式选择 v2：
// 原上下文全 GPR/EFLAGS → Plan → 精确范围读取 → Resolve → 冻结最终计划。
// Held/dispatch 证明仍为 false；成功读取不提供执行授权或完成证明。
[[nodiscard]] NativeStackPreCapture CaptureNativeStackPre(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& heldEvent,
    const CONTEXT& originalContext, NativeStackCaptureBudget& budget,
    bool slotObservation = false) noexcept;

// 输入保存的 pre、原回执和恢复前原上下文，按原版本重算计划并只读 postReads。
// 输出自持有回执、全部 GPR/EFLAGS；有 DEBUG_REGISTERS 才保存原 DR6。
// ownBS/selectedOnly 保持 false；正式生产由原 runtime 的私有证书路径另行认证。
[[nodiscard]] NativeStackPostCapture CaptureNativeStackPost(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& heldEvent,
    const CONTEXT& originalContext, const NativeStackPreCapture& prepared,
    const NativeStepReceipt& originalReceipt, NativeStackCaptureBudget& budget) noexcept;

} // namespace ks::cli::behavior_analysis::control
