#include "NativeStackInstructionCapture.h"
#include "NativeStackInstructionEffects.h"
#include "NativeStackXmmContext.h"
#include "NativeStepRuntime.h"
#include "NativeStackStringWriteCapture.h"

#include <algorithm>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace ks::cli::behavior_analysis::control {
namespace {
constexpr std::uint64_t UserEnd = 0x0000800000000000ULL;

NativeStackCaptureStatus Fail(NativeStackGap gap, const char* stage, DWORD error,
    std::uint64_t address = 0, std::size_t requested = 0, std::size_t copied = 0) noexcept
{
    return {gap, error ? error : ERROR_INVALID_DATA, stage, address, requested, copied};
}
NativeStackCaptureStatus WinFailure(NativeStackGap gap, const char* stage) noexcept
{
    return Fail(gap, stage, GetLastError());
}
std::uint64_t Time(FILETIME time) noexcept
{
    return (std::uint64_t{time.dwHighDateTime} << 32) | time.dwLowDateTime;
}
bool Range(std::uint64_t base, std::size_t bytes) noexcept
{
    return base && base < UserEnd && bytes && bytes <= UserEnd - base &&
        base <= (std::numeric_limits<std::uintptr_t>::max)() &&
        bytes - 1 <= (std::numeric_limits<std::uintptr_t>::max)() - base;
}
bool Charge(NativeStackCaptureBudget& budget, std::size_t bytes) noexcept
{
    if (bytes > budget.remainingReadBytes || bytes > (std::numeric_limits<std::size_t>::max)() - budget.chargedReadBytes)
        return false;
    budget.remainingReadBytes -= bytes;
    budget.chargedReadBytes += bytes;
    return true;
}

NativeStackCaptureStatus CheckHandles(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& event) noexcept
{
#if !defined(_M_X64)
    (void)process; (void)thread; (void)origin; (void)event;
    return Fail(NativeStackGap::IncompleteCapture, "stack-capture-native-amd64-host-required", ERROR_NOT_SUPPORTED);
#else
    const auto& request = origin.request;
    if (!process || process == INVALID_HANDLE_VALUE || !thread || thread == INVALID_HANDLE_VALUE ||
        origin.owner.sampleId.empty() || origin.owner.sessionId.empty() || origin.owner.epoch.empty() ||
        origin.owner.backendInstanceId.empty() || origin.event.backendInstanceId != origin.owner.backendInstanceId ||
        !origin.event.serial || request.release.owner != origin.owner ||
        request.release.event.backendInstanceId != origin.owner.backendInstanceId || !request.release.event.serial ||
        request.release.requestId.empty() || request.release.groupId.empty() || request.release.stopId.empty() ||
        request.thread.processInstanceId.empty() || request.thread.threadId.empty() ||
        !origin.pid || !request.tid || !origin.processCreationTime ||
        request.threadCreationTime < origin.processCreationTime ||
        event.dwProcessId != origin.pid || event.dwThreadId != request.tid)
        return Fail(NativeStackGap::InvalidIdentity, "stack-capture-origin-mismatch", ERROR_INVALID_DATA);
    if (request.mode != NativeStepMode::Into)
        return Fail(NativeStackGap::NotExplicitInto, "stack-capture-explicit-into-required", ERROR_NOT_SUPPORTED);
    if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
        return Fail(NativeStackGap::ProcessExit, "stack-capture-process-exit", ERROR_PROCESS_ABORTED);
    if (event.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT)
        return Fail(NativeStackGap::ThreadExit, "stack-capture-thread-exit", ERROR_PROCESS_ABORTED);
    if (event.dwDebugEventCode != EXCEPTION_DEBUG_EVENT)
        return Fail(NativeStackGap::IncompleteCapture, "stack-capture-exception-context-required", ERROR_NOT_SUPPORTED);
    const auto pid = GetProcessId(process);
    if (!pid) return WinFailure(NativeStackGap::InvalidIdentity, "stack-capture-query-process-id");
    const auto threadPid = GetProcessIdOfThread(thread);
    if (!threadPid) return WinFailure(NativeStackGap::InvalidIdentity, "stack-capture-query-thread-process");
    const auto tid = GetThreadId(thread);
    if (!tid) return WinFailure(NativeStackGap::InvalidIdentity, "stack-capture-query-thread-id");
    if (pid != origin.pid || threadPid != pid || tid != request.tid)
        return Fail(NativeStackGap::InvalidIdentity, "stack-capture-handle-id-mismatch", ERROR_INVALID_DATA);
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user))
        return WinFailure(NativeStackGap::InvalidIdentity, "stack-capture-query-process-times");
    if (Time(created) != origin.processCreationTime)
        return Fail(NativeStackGap::InvalidIdentity, "stack-capture-process-instance-mismatch", ERROR_INVALID_DATA);
    if (Time(exited)) return Fail(NativeStackGap::ProcessExit, "stack-capture-process-ended", ERROR_PROCESS_ABORTED);
    if (!GetThreadTimes(thread, &created, &exited, &kernel, &user))
        return WinFailure(NativeStackGap::InvalidIdentity, "stack-capture-query-thread-times");
    if (Time(created) != request.threadCreationTime)
        return Fail(NativeStackGap::InvalidIdentity, "stack-capture-thread-instance-mismatch", ERROR_INVALID_DATA);
    if (Time(exited)) return Fail(NativeStackGap::ThreadExit, "stack-capture-thread-ended", ERROR_PROCESS_ABORTED);
    USHORT machine = IMAGE_FILE_MACHINE_UNKNOWN, native = IMAGE_FILE_MACHINE_UNKNOWN;
    if (!IsWow64Process2(GetCurrentProcess(), &machine, &native))
        return WinFailure(NativeStackGap::IncompleteCapture, "stack-capture-query-host-architecture");
    if (machine != IMAGE_FILE_MACHINE_UNKNOWN || native != IMAGE_FILE_MACHINE_AMD64)
        return Fail(NativeStackGap::IncompleteCapture, "stack-capture-native-amd64-host-required", ERROR_NOT_SUPPORTED);
    if (!IsWow64Process2(process, &machine, &native))
        return WinFailure(NativeStackGap::IncompleteCapture, "stack-capture-query-target-architecture");
    if (machine != IMAGE_FILE_MACHINE_UNKNOWN || native != IMAGE_FILE_MACHINE_AMD64)
        return Fail(NativeStackGap::IncompleteCapture, "stack-capture-native-amd64-target-required", ERROR_NOT_SUPPORTED);
    return {};
#endif
}

bool SameMapping(const MEMORY_BASIC_INFORMATION& a, const MEMORY_BASIC_INFORMATION& b) noexcept
{
    return a.BaseAddress == b.BaseAddress && a.AllocationBase == b.AllocationBase &&
        a.AllocationProtect == b.AllocationProtect && a.RegionSize == b.RegionSize &&
        a.State == b.State && a.Protect == b.Protect && a.Type == b.Type;
}
NativeStackCaptureStatus Query(HANDLE process, std::uint64_t address, MEMORY_BASIC_INFORMATION& mapping) noexcept
{
    if (!Range(address, 1)) return Fail(NativeStackGap::MemoryUnavailable, "stack-capture-address-invalid", ERROR_INVALID_ADDRESS, address);
    if (VirtualQueryEx(process, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)),
        &mapping, sizeof(mapping)) != sizeof(mapping))
        return Fail(NativeStackGap::MemoryUnavailable, "stack-capture-query-mapping", GetLastError(), address);
    const auto base = reinterpret_cast<std::uintptr_t>(mapping.BaseAddress);
    if (!mapping.RegionSize || base >= UserEnd || base > address ||
        mapping.RegionSize > UserEnd - base || address - base >= mapping.RegionSize)
        return Fail(NativeStackGap::MemoryUnavailable, "stack-capture-invalid-mapping", ERROR_INVALID_DATA, address);
    return {};
}
NativeStackCaptureStatus ReadMappings(HANDLE process, std::uint64_t address, std::size_t bytes,
    std::array<MEMORY_BASIC_INFORMATION, 2>& mappings, std::size_t& count) noexcept
{
    count = 0;
    if (!Range(address, bytes)) return Fail(NativeStackGap::MemoryUnavailable, "stack-capture-read-range-invalid", ERROR_INVALID_ADDRESS, address, bytes);
    auto cursor = address;
    const auto end = address + bytes;
    while (cursor < end) {
        if (count == mappings.size())
            return Fail(NativeStackGap::MemoryUnavailable, "stack-capture-read-mappings-unsupported", ERROR_NOT_SUPPORTED, cursor, bytes);
        auto& mapping = mappings[count];
        if (const auto status = Query(process, cursor, mapping); !status.Complete()) return status;
        ++count;
        const auto protection = mapping.Protect & 0xff;
        if (mapping.State != MEM_COMMIT || (mapping.Protect & PAGE_GUARD) ||
            (protection != PAGE_READONLY && protection != PAGE_READWRITE && protection != PAGE_WRITECOPY &&
                protection != PAGE_EXECUTE_READ && protection != PAGE_EXECUTE_READWRITE && protection != PAGE_EXECUTE_WRITECOPY))
            return Fail(NativeStackGap::MemoryUnavailable, "stack-capture-memory-unreadable", ERROR_NOACCESS, cursor, bytes);
        cursor = (std::min)(end, static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(mapping.BaseAddress)) + mapping.RegionSize);
    }
    return {};
}
NativeStackCaptureStatus ReadExact(HANDLE process, std::uint64_t address, void* output, std::size_t bytes,
    NativeStackCaptureBudget& budget, NativeStackCaptureRead& observation,
    NativeStackOperandRead* operandRead = nullptr) noexcept
{
    observation = {};
    observation.address = address;
    observation.requestedBytes = bytes;
    if (const auto status = ReadMappings(process, address, bytes, observation.before, observation.beforeCount); !status.Complete())
        return status;
    if (!Charge(budget, bytes))
        return Fail(NativeStackGap::BudgetExceeded, "stack-capture-read-budget", ERROR_NOT_ENOUGH_QUOTA, address, bytes);
    SIZE_T copied = 0;
    LARGE_INTEGER frequency{}, begin{}, end{};
    if (operandRead) {
        // This opt-in is used only by CaptureNativeStackOperands. Do not time
        // mapping queries, TIB reads or another invocation in place of this RPM.
        if (QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0)
            operandRead->qpcFrequency = static_cast<std::uint64_t>(frequency.QuadPart);
        if (QueryPerformanceCounter(&begin) && begin.QuadPart >= 0)
            operandRead->beginQpc = static_cast<std::uint64_t>(begin.QuadPart);
        operandRead->attempted = true;
    }
    const auto ok = ReadProcessMemory(process, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)), output, bytes, &copied);
    const auto error = ok ? ERROR_SUCCESS : GetLastError();
    if (operandRead) {
        // Preserve the RPM error above before any clock API can change last-error.
        if (QueryPerformanceCounter(&end) && end.QuadPart >= 0)
            operandRead->endQpc = static_cast<std::uint64_t>(end.QuadPart);
        operandRead->succeeded = ok != FALSE;
        operandRead->transferredBytes = copied;
        operandRead->nativeError = error;
        operandRead->clockState = !operandRead->qpcFrequency || !operandRead->beginQpc || !operandRead->endQpc ?
            NativeStackReadClockState::Unavailable : (*operandRead->beginQpc <= *operandRead->endQpc ?
                NativeStackReadClockState::Observed : NativeStackReadClockState::Unordered);
    }
    observation.transferredBytes = copied;
    if (!ok || copied != bytes)
        return Fail(NativeStackGap::MemoryUnavailable, "stack-capture-read-memory", ok ? ERROR_PARTIAL_COPY : error, address, bytes, copied);
    if (const auto status = ReadMappings(process, address, bytes, observation.after, observation.afterCount); !status.Complete())
        return status;
    if (observation.beforeCount != observation.afterCount)
        return Fail(NativeStackGap::MappingContinuityUnknown, "stack-capture-read-mapping-changed", ERROR_INVALID_DATA, address, bytes, copied);
    for (std::size_t i = 0; i < observation.beforeCount; ++i)
        if (!SameMapping(observation.before[i], observation.after[i]))
            return Fail(NativeStackGap::MappingContinuityUnknown, "stack-capture-read-mapping-changed", ERROR_INVALID_DATA, address, bytes, copied);
    observation.complete = true;
    return {};
}

#if defined(_M_X64)
NativeStackRegisters Registers(const CONTEXT& context) noexcept
{
    return {context.Rip, {context.Rax, context.Rcx, context.Rdx, context.Rbx,
        context.Rsp, context.Rbp, context.Rsi, context.Rdi,
        context.R8, context.R9, context.R10, context.R11,
        context.R12, context.R13, context.R14, context.R15}};
}
NativeStackCaptureStatus CaptureRegion(HANDLE process, HANDLE thread, const NativeStackCaptureOrigin& origin,
    NativeStackFrozenCapture& result, NativeStackCaptureBudget& budget) noexcept
{
    // Same ThreadBasicInformation(0) and NT_TIB path as CaptureExceptionStackBounds.
    struct ThreadBasicInformation {
        LONG exitStatus;
        void* teb;
        struct { HANDLE process, thread; } client;
        ULONG_PTR affinity;
        LONG priority, basePriority;
    } basic{};
    using QueryThread = LONG(NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
    const auto query = reinterpret_cast<QueryThread>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread"));
    if (!query) return Fail(NativeStackGap::MappingContinuityUnknown, "stack-capture-query-thread-entrypoint", ERROR_PROC_NOT_FOUND);
    result.tebQueryAttempted = true;
    result.tebQueryStatus = query(thread, 0, &basic, sizeof(basic), nullptr);
    if (result.tebQueryStatus < 0 || !basic.teb ||
        reinterpret_cast<ULONG_PTR>(basic.client.process) != origin.pid ||
        reinterpret_cast<ULONG_PTR>(basic.client.thread) != origin.request.tid)
        return Fail(NativeStackGap::MappingContinuityUnknown, "stack-capture-query-teb", ERROR_INVALID_DATA);
    result.tebAddress = reinterpret_cast<std::uintptr_t>(basic.teb);
    if (const auto status = ReadExact(process, result.tebAddress, &result.tib, sizeof(result.tib), budget, result.tibRead); !status.Complete())
        return status;
    const auto base = reinterpret_cast<std::uintptr_t>(result.tib.StackBase);
    const auto limit = reinterpret_cast<std::uintptr_t>(result.tib.StackLimit);
    if (!limit || limit >= base || base > UserEnd || result.tib.Self != basic.teb)
        return Fail(NativeStackGap::MappingContinuityUnknown, "stack-capture-invalid-tib", ERROR_INVALID_DATA, result.tebAddress);
    auto& stack = result.facts->stack;
    stack.stackBase = base;
    stack.stackLimit = limit;
    if (const auto status = Query(process, limit, result.stackLimitMapping); !status.Complete()) return status;
    const auto sp = result.facts->registers.gpr[4];
    if (const auto status = Query(process, sp, result.stackPointerMapping); !status.Complete()) return status;
    const auto& mapping = result.stackPointerMapping;
    stack.allocationBase = reinterpret_cast<std::uintptr_t>(mapping.AllocationBase);
    stack.regionBase = reinterpret_cast<std::uintptr_t>(mapping.BaseAddress);
    stack.regionBytes = mapping.RegionSize;
    stack.memoryState = mapping.State;
    stack.memoryType = mapping.Type;
    stack.protection = mapping.Protect;
    // Attributes are kept even on mismatch; they never mint a lifetime/version.
    if (sp < limit || sp >= base || !stack.allocationBase || stack.allocationBase > limit ||
        mapping.State != MEM_COMMIT || result.stackLimitMapping.State == MEM_FREE ||
        mapping.AllocationBase != result.stackLimitMapping.AllocationBase)
        return Fail(NativeStackGap::MappingContinuityUnknown, "stack-capture-stack-mapping-mismatch", ERROR_INVALID_DATA, sp);
    return {};
}
#endif
} // namespace

NativeStackFrozenCapture CaptureNativeStackFrozen(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& heldEvent,
    const CONTEXT& originalContext, NativeStackCaptureBudget& budget) noexcept
{
    NativeStackFrozenCapture result;
    result.status = CheckHandles(process, thread, origin, heldEvent);
    if (!result.status.Complete()) return result;
#if defined(_M_X64)
    if ((originalContext.ContextFlags & (CONTEXT_INTEGER | CONTEXT_CONTROL)) != (CONTEXT_INTEGER | CONTEXT_CONTROL)) {
        result.status = Fail(NativeStackGap::IncompleteCapture, "stack-capture-original-integer-control-required", ERROR_INVALID_DATA);
        return result;
    }
    try {
        NativeStackFrozenFacts facts;
        facts.owner = origin.owner;
        facts.event = origin.event;
        facts.thread = origin.request.thread;
        facts.pid = origin.pid;
        facts.tid = origin.request.tid;
        facts.processCreationTime = origin.processCreationTime;
        facts.threadCreationTime = origin.request.threadCreationTime;
        facts.nativeAmd64 = true;
        facts.registers = Registers(originalContext);
        facts.flags = originalContext.EFlags;
        facts.flagsComplete = true; // CONTEXT_CONTROL 已在上方检查，保留恢复前原值。
        facts.xmm = NativeStackXmmFromContext(originalContext, origin.event);
        if (!Range(facts.registers.ip, 1) || !Range(facts.registers.gpr[4], 1)) {
            result.status = Fail(NativeStackGap::IncompleteCapture, "stack-capture-original-control-invalid", ERROR_INVALID_ADDRESS);
            return result;
        }
        facts.registersComplete = true;
        facts.stack.capturedEvent = origin.event;
        result.facts = std::move(facts);
        result.originalContext = originalContext;
        result.contextCaptured = true;
        result.status = CaptureRegion(process, thread, origin, result, budget);
        if (result.status.Complete()) result.status = CheckHandles(process, thread, origin, heldEvent);
    } catch (const std::bad_alloc&) {
        result.status = Fail(NativeStackGap::ResourceFailure, "stack-capture-frozen-resource", ERROR_NOT_ENOUGH_MEMORY);
    } catch (const std::length_error&) {
        result.status = Fail(NativeStackGap::ResourceFailure, "stack-capture-frozen-capacity", ERROR_NOT_ENOUGH_MEMORY);
    }
#else
    (void)originalContext; (void)budget;
#endif
    return result;
}

NativeStackOperandCapture CaptureNativeStackOperands(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& heldEvent,
    std::span<const NativeStackReadRange> ranges, NativeStackCaptureBudget& budget) noexcept
{
    NativeStackOperandCapture result;
    result.status = CheckHandles(process, thread, origin, heldEvent);
    if (!result.status.Complete()) return result;
    if (ranges.size() > result.memory.size()) {
        result.status = Fail(NativeStackGap::IncompleteCapture, "stack-capture-operand-count", ERROR_NOT_SUPPORTED);
        return result;
    }
    try {
        result.readCapture.event = origin.event;
        result.readCapture.clockDomain = origin.owner.backendInstanceId;
        // Validate the entire request before any target-byte reads.
        for (const auto& range : ranges)
            if (!Range(range.address, range.bytes) || range.bytes > result.memory[0].bytes.size()) {
                result.status = Fail(NativeStackGap::IncompleteCapture, "stack-capture-operand-range", ERROR_INVALID_PARAMETER, range.address, range.bytes);
                return result;
            }
        for (std::size_t i = 0; i < ranges.size(); ++i) {
            auto& window = result.memory[i];
            window.event = origin.event;
            window.address = ranges[i].address;
            window.count = ranges[i].bytes;
            result.memoryCount = i + 1;
            result.readCapture.count = i + 1;
            auto& read = result.readCapture.reads[i];
            result.status = ReadExact(process, window.address, window.bytes.data(), window.count, budget, result.reads[i], &read);
            read.memory = window;
            if (!result.status.Complete()) return result;
            window.complete = true;
            read.memory.complete = true;
        }
        result.status = CheckHandles(process, thread, origin, heldEvent);
        if (!result.status.Complete()) for (std::size_t i = 0; i < result.memoryCount; ++i) {
            result.memory[i].complete = false;
            result.readCapture.reads[i].memory.complete = false;
        }
    } catch (const std::bad_alloc&) {
        result.status = Fail(NativeStackGap::ResourceFailure, "stack-capture-operands-resource", ERROR_NOT_ENOUGH_MEMORY);
        for (auto& window : result.memory) window.complete = false;
    } catch (const std::length_error&) {
        result.status = Fail(NativeStackGap::ResourceFailure, "stack-capture-operands-capacity", ERROR_NOT_ENOUGH_MEMORY);
        for (auto& window : result.memory) window.complete = false;
    }
    return result;
}

NativeStackVectorOperandCapture CaptureNativeStackVectorOperands(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& heldEvent,
    std::uint64_t address, std::size_t bytes, NativeStackCaptureBudget& budget) noexcept
{
    NativeStackVectorOperandCapture result;
    if ((bytes != 16 && bytes != 32 && bytes != 64) || !Range(address, bytes)) {
        result.status = Fail(NativeStackGap::IncompleteCapture, "stack-vector-capture-range", ERROR_INVALID_PARAMETER, address, bytes);
        return result;
    }
    try {
        for (std::size_t offset = 0; offset < bytes; offset += 16) {
            const std::array<NativeStackReadRange, 2> ranges{{{address + offset, 8}, {address + offset + 8, 8}}};
            auto chunk = CaptureNativeStackOperands(process, thread, origin, heldEvent, ranges, budget);
            result.memory.insert(result.memory.end(), chunk.memory.begin(), chunk.memory.begin() + chunk.memoryCount);
            result.reads.push_back(std::move(chunk.readCapture));
            result.status = chunk.status;
            if (!result.status.Complete()) return result;
        }
    } catch (const std::bad_alloc&) {
        result.status = Fail(NativeStackGap::ResourceFailure, "stack-vector-capture-resource", ERROR_NOT_ENOUGH_MEMORY);
    } catch (const std::length_error&) {
        result.status = Fail(NativeStackGap::ResourceFailure, "stack-vector-capture-capacity", ERROR_NOT_ENOUGH_MEMORY);
    }
    return result;
}

NativeStackPreCapture CaptureNativeStackPre(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& heldEvent,
    const CONTEXT& originalContext, NativeStackCaptureBudget& budget, bool slotObservation) noexcept
{
    NativeStackPreCapture result;
    if (origin.request.release.event != origin.event) {
        result.status = Fail(NativeStackGap::InvalidIdentity, "stack-capture-pre-event-mismatch", ERROR_INVALID_DATA);
        return result;
    }
    result.frozen = CaptureNativeStackFrozen(process, thread, origin, heldEvent, originalContext, budget);
    result.status = result.frozen.status;
    if (!result.status.Complete() || !result.frozen.facts) return result;
    try {
        result.facts.emplace();
        auto& pre = *result.facts;
        pre.semanticVersion = 2;
        pre.effectDecoderRevision = NativeStackEffectDecoderSse2Context; // Explicit16; old archives never upgrade.
        pre.vectorWriteRevision = NativeStackVectorWriteCurrent;
        pre.stringWriteRevision = NativeStackStringWriteRevision;
        pre.request = origin.request;
        pre.frozen = *result.frozen.facts;
        if (!Charge(budget, pre.instruction.size())) {
            result.status = Fail(NativeStackGap::BudgetExceeded, "stack-capture-instruction-budget", ERROR_NOT_ENOUGH_QUOTA);
            return result;
        }
        NativeInstructionFetch fetched;
        const auto error = NativeStepRuntime::DecodeInstructionFetch(process, pre.frozen.registers.ip, fetched);
        if (error) {
            pre.instruction = fetched.bytes; // diagnostic bytes only; no complete length
            result.status = Fail(error.code == ERROR_NOT_SUPPORTED ? NativeStackGap::InstructionUnsupported : NativeStackGap::MemoryUnavailable,
                error.stage, error.code, fetched.address);
            return result;
        }
        if (!fetched.length || fetched.length > pre.instruction.size() || fetched.address != pre.frozen.registers.ip) {
            result.status = Fail(NativeStackGap::IncompleteCapture, "stack-capture-invalid-instruction-fetch", ERROR_INVALID_DATA);
            return result;
        }
        const auto unused = pre.instruction.size() - fetched.length;
        budget.remainingReadBytes += unused;
        budget.chargedReadBytes -= unused;
        pre.instruction = fetched.bytes;
        pre.instructionBytes = fetched.length;
        // 阶段一只依赖原指令和寄存器，不能用尚未采集的默认内存求值。
        result.plan = PlanNativeStackInstructionV2(pre);
        if (result.plan.gap != NativeStackGap::None) {
            // Length fetch and runtime TF safety already succeeded independently.
            // Keep the real Unsupported plan; only raw slot capture can proceed.
            if (slotObservation && result.plan.gap == NativeStackGap::InstructionUnsupported) {
                // Keep a real zero-operand phase so the existing capture codec
                // can pair prepare/dispatch/post without manufacturing reads.
                result.operands = CaptureNativeStackOperands(process, thread, origin, heldEvent,
                    std::span<const NativeStackReadRange>{}, budget);
                pre.operandPrepare = result.operands.readCapture;
                result.status = result.operands.status;
                return result;
            }
            result.status = Fail(result.plan.gap, "stack-capture-instruction-not-in-fact-subset", ERROR_NOT_SUPPORTED, fetched.address);
            return result;
        }
        if (result.plan.kind == NativeStackInstructionKind::StringStore) {
            result.stringOperands = CaptureNativeStackStringBefore(process, thread, origin, heldEvent, pre, budget);
            result.status = result.stringOperands->gap == NativeStackStringGap::None ? NativeStackCaptureStatus{} :
                Fail(NativeStackStringFactGap(result.stringOperands->gap), "stack-string-pre-capture",
                    result.stringOperands->nativeError, result.plan.writeAddress, result.plan.writeBytes);
            return result;
        }
        if (result.plan.kind == NativeStackInstructionKind::VectorStore) {
            auto captured = CaptureNativeStackVectorOperands(process, thread, origin, heldEvent,
                result.plan.writeAddress, result.plan.writeBytes, budget);
            pre.vectorMemoryPrepare = std::move(captured.memory);
            pre.vectorReadPrepare = std::move(captured.reads);
            result.status = captured.status;
            return result;
        }
        result.operands = CaptureNativeStackOperands(process, thread, origin, heldEvent,
            std::span<const NativeStackReadRange>(result.plan.preReads.data(), result.plan.preReadCount), budget);
        pre.frozen.memory = result.operands.memory;
        pre.frozen.memoryCount = result.operands.memoryCount;
        pre.operandPrepare = result.operands.readCapture;
        result.status = result.operands.status;
        if (!result.status.Complete()) {
            return result;
        }
        // 阶段二读取齐备后才求值并冻结最终计划，分配/缺字节均明确失败。
        const auto resolved = ResolveNativeStackInstructionEffects(NativeStackEffectInputFromPre(pre));
        if (resolved.gap != NativeStackGap::None) {
            result.status = Fail(resolved.gap, "stack-capture-effect-resolve-failed", ERROR_INVALID_DATA);
            return result;
        }
        result.plan = PlanNativeStackInstructionV2(pre);
        if (result.plan.gap != NativeStackGap::None) {
            result.status = Fail(result.plan.gap, "stack-capture-resolved-plan-failed", ERROR_INVALID_DATA);
        }
    } catch (const std::bad_alloc&) {
        result.status = Fail(NativeStackGap::ResourceFailure, "stack-capture-pre-resource", ERROR_NOT_ENOUGH_MEMORY);
    } catch (const std::length_error&) {
        result.status = Fail(NativeStackGap::ResourceFailure, "stack-capture-pre-capacity", ERROR_NOT_ENOUGH_MEMORY);
    }
    return result;
}

NativeStackPostCapture CaptureNativeStackPost(HANDLE process, HANDLE thread,
    const NativeStackCaptureOrigin& origin, const DEBUG_EVENT& heldEvent,
    const CONTEXT& originalContext, const NativeStackPreCapture& prepared,
    const NativeStepReceipt& originalReceipt, NativeStackCaptureBudget& budget) noexcept
{
    NativeStackPostCapture result;
    if (!prepared.status.Complete() || !prepared.facts || !prepared.frozen.contextCaptured ||
        originalReceipt.request != origin.request ||
        prepared.facts->request != origin.request || originalReceipt.observedEvent != origin.event ||
        prepared.facts->frozen.event != origin.request.release.event ||
        prepared.facts->frozen.event.backendInstanceId != origin.event.backendInstanceId ||
        prepared.facts->frozen.event.serial >= origin.event.serial ||
        prepared.facts->frozen.owner != origin.owner || prepared.facts->frozen.pid != origin.pid ||
        prepared.facts->frozen.processCreationTime != origin.processCreationTime ||
        prepared.facts->frozen.thread != origin.request.thread ||
        prepared.facts->frozen.tid != origin.request.tid ||
        prepared.facts->frozen.threadCreationTime != origin.request.threadCreationTime) {
        result.status = Fail(NativeStackGap::InvalidIdentity, "stack-capture-post-origin-mismatch", ERROR_INVALID_DATA);
        return result;
    }
    try {
        result.facts.emplace();
        auto& post = *result.facts;
        post.completion = NativeStackCompletionFacts(originalReceipt);
        result.frozen = CaptureNativeStackFrozen(process, thread, origin, heldEvent, originalContext, budget);
        result.status = result.frozen.status;
        if (!result.frozen.facts) return result;
        post.frozen = *result.frozen.facts;
        if (!result.status.Complete()) return result;
        post.eventCode = heldEvent.dwDebugEventCode;
        post.exceptionCode = heldEvent.u.Exception.ExceptionRecord.ExceptionCode;
        post.firstChance = heldEvent.u.Exception.dwFirstChance != 0;
#if defined(_M_X64)
        if ((originalContext.ContextFlags & CONTEXT_DEBUG_REGISTERS) == CONTEXT_DEBUG_REGISTERS)
            post.observedDr6 = originalContext.Dr6;
#endif
        const auto& pre = *prepared.facts;
        if (originalReceipt.startIp != pre.frozen.registers.ip || originalReceipt.startSp != pre.frozen.registers.gpr[4] ||
            originalReceipt.observedIp != post.frozen.registers.ip || originalReceipt.observedSp != post.frozen.registers.gpr[4]) {
            result.status = Fail(NativeStackGap::ResultMismatch, "stack-capture-post-context-receipt-mismatch", ERROR_INVALID_DATA);
            return result;
        }
        const auto plan = pre.semanticVersion == 2 ? PlanNativeStackInstructionV2(pre) : PlanNativeStackInstruction(pre);
        if (plan.kind == NativeStackInstructionKind::StringStore && plan.gap == NativeStackGap::None) {
            result.stringOperands = CaptureNativeStackStringAfter(process, thread, origin, heldEvent, pre, post.frozen, budget);
            result.status = result.stringOperands->gap == NativeStackStringGap::None ? NativeStackCaptureStatus{} :
                Fail(NativeStackStringFactGap(result.stringOperands->gap), "stack-string-post-capture",
                    result.stringOperands->nativeError, plan.writeAddress, plan.writeBytes);
            return result; // ownBS/selectedOnly stay false; only the original runtime can certify them.
        }
        if (plan.gap != NativeStackGap::None) {
            result.status = Fail(plan.gap, "stack-capture-post-plan-unknown", ERROR_NOT_SUPPORTED);
            return result;
        }
        if (plan.kind == NativeStackInstructionKind::VectorStore) {
            auto captured = CaptureNativeStackVectorOperands(process, thread, origin, heldEvent,
                plan.writeAddress, plan.writeBytes, budget);
            post.vectorMemory = std::move(captured.memory);
            post.vectorRead = std::move(captured.reads);
            result.status = captured.status;
            return result;
        }
        result.operands = CaptureNativeStackOperands(process, thread, origin, heldEvent,
            std::span<const NativeStackReadRange>(plan.postReads.data(), plan.postReadCount), budget);
        post.frozen.memory = result.operands.memory;
        post.frozen.memoryCount = result.operands.memoryCount;
        post.operandRead = result.operands.readCapture;
        result.status = result.operands.status;
    } catch (const std::bad_alloc&) {
        result.status = Fail(NativeStackGap::ResourceFailure, "stack-capture-post-resource", ERROR_NOT_ENOUGH_MEMORY);
    } catch (const std::length_error&) {
        result.status = Fail(NativeStackGap::ResourceFailure, "stack-capture-post-capacity", ERROR_NOT_ENOUGH_MEMORY);
    }
    return result;
}

} // namespace ks::cli::behavior_analysis::control
