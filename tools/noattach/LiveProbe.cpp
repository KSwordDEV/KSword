#include <Windows.h>
#include "../../DebuggerBackend/KswordDebuggerApi.h"
#include "../../shared/driver/KswordArkHvmNoAttachIoctl.h"
#include "../../shared/driver/KswordArkKernelNoAttachIoctl.h"
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <stdexcept>
#include <string>

// Run only in the explicitly selected test VM. The target creates its own
// known instruction sequence; no code is injected into another application.
namespace
{
    struct Shared
    {
        volatile LONG ready, command, completed, quit;
        volatile LONG64 heartbeat;
        unsigned long pid, tid;
        unsigned long long code, value;
    };
    struct Handle
    {
        HANDLE value = nullptr;
        explicit Handle(HANDLE h = nullptr) : value(h) {}
        ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
        Handle(const Handle&) = delete;
        Handle& operator=(const Handle&) = delete;
    };
    using BackendCall = unsigned long (__stdcall*)(KSWORD_DEBUGGER_CALL*);
    using QueryProcess = LONG (NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
    BackendCall backendCall = nullptr;
    KSWORD_ARK_HVM_NOATTACH_RESPONSE current{};
    unsigned int checks = 0;
    bool kernelTransport = false;
    bool closeAtStop = false;
    bool processGateMode = false;
    constexpr unsigned char knownCode[]{0x48,0xB8,0x00,0x01,0,0,0,0,0,0, 0x48,0xFF,0xC0, 0x48,0x89,0x01, 0xC3};
    void check(bool condition, const char* description)
    {
        if (!condition) { std::fprintf(stderr, "FAIL %s (Win32=%lu)\n", description, GetLastError()); throw std::runtime_error(description); }
        ++checks; std::printf("PASS %s\n", description); std::fflush(stdout);
    }
    bool control(unsigned long operation, unsigned long long address = 0, unsigned long id = 0,
                 unsigned long pid = 0, unsigned long tid = 0, unsigned long long rax = 0,
                 unsigned long long staleStop = 0)
    {
        KSWORD_ARK_HVM_NOATTACH_REQUEST request{};
        request.version = kernelTransport ? KSWORD_ARK_KERNEL_NOATTACH_VERSION : KSWORD_ARK_HVM_NOATTACH_VERSION;
        request.size = sizeof(request); request.operation = operation;
        request.sessionId = current.sessionId; request.stopId = staleStop ? staleStop : current.stopId;
        request.flags = KSWORD_ARK_HVM_NOATTACH_CONFIRMED | (kernelTransport ? KSWORD_ARK_KERNEL_NOATTACH_HOOK_ACK : KSWORD_ARK_HVM_NOATTACH_ALLOW_NESTED);
        if (processGateMode) request.flags |= KSWORD_ARK_HVM_NOATTACH_PROCESS_USER_GATE;
        request.processId = pid; request.threadId = tid; request.address = address; request.breakpointId = id;
        if (operation == KSWORD_ARK_HVM_NOATTACH_SET_GPR) { request.registerMask = 1; request.registers.rax = rax; }
        KSWORD_ARK_HVM_NOATTACH_RESPONSE response{};
        KSWORD_DEBUGGER_CALL call{KSWORD_DEBUGGER_API_VERSION, sizeof(call), kernelTransport ? KSWORD_DEBUGGER_KERNEL_NOATTACH : KSWORD_DEBUGGER_NOATTACH, 0,
            reinterpret_cast<std::uintptr_t>(&request), reinterpret_cast<std::uintptr_t>(&response), sizeof(request), sizeof(response), 0, 0};
        if (operation != KSWORD_ARK_HVM_NOATTACH_QUERY)
        { std::printf("REQUEST op=%lu session=%llu stop=%llu\n", operation, request.sessionId, request.stopId); std::fflush(stdout); }
        const auto transport = backendCall(&call);
        if (operation != KSWORD_ARK_HVM_NOATTACH_QUERY || transport || response.status < 0 ||
            response.state != current.state || response.sessionId != current.sessionId || response.stopId != current.stopId ||
            response.capabilities != current.capabilities)
        {
            std::printf("CONTROL op=%lu transport=%lu NTSTATUS=%08lX state=%lu session=%llu stop=%llu capabilities=%lX\n", operation,
                transport, static_cast<unsigned long>(response.status), response.state, response.sessionId, response.stopId, response.capabilities);
            std::fflush(stdout);
        }
        if (transport || call.error || call.bytesReturned != sizeof(response) || response.version != request.version || response.size != sizeof(response)) return false;
        if (response.sessionId || response.status >= 0) current = response;
        return response.status >= 0;
    }
    template<class Predicate> bool wait(Predicate predicate, DWORD milliseconds = 10000)
    {
        const auto deadline = GetTickCount64() + milliseconds;
        do { if (predicate()) return true; Sleep(10); } while (GetTickCount64() < deadline);
        return false;
    }
    void stopped(unsigned long reason)
    {
        check(wait([reason]() { return control(KSWORD_ARK_HVM_NOATTACH_QUERY) && current.state == KSWORD_ARK_HVM_NOATTACH_STOPPED && current.stopReason == reason; }),
            "new real stop arrives within timeout");
        check(current.sessionId != 0 && current.stopId != 0, "stop has consumable session/stop identity");
    }
    void noDebugObject(HANDLE process)
    {
        const auto address = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
        QueryProcess query = nullptr; std::memcpy(&query, &address, sizeof(query));
        check(query != nullptr, "process debug relationship query is available");
        ULONG_PTR port = ~ULONG_PTR{0}; HANDLE object = reinterpret_cast<HANDLE>(~ULONG_PTR{0});
        check(query(process, 7, &port, sizeof(port), nullptr) >= 0 && port == 0, "target DebugPort remains zero");
        const auto status = query(process, 30, &object, sizeof(object), nullptr);
        check((status >= 0 || status == static_cast<LONG>(0xC0000353UL)) && object == nullptr, "target has no Windows Debug Object");
    }
    DWORD WINAPI heartbeat(void* data)
    {
        auto* shared = static_cast<Shared*>(data);
        while (!InterlockedCompareExchange(&shared->quit, 0, 0)) { InterlockedIncrement64(&shared->heartbeat); Sleep(1); }
        return 0;
    }
    // Ordinary compiled .text provides a countable instruction; no generated code is used in gate mode.
    __declspec(noinline) void gateIncrement(volatile LONG64* value)
    {
        InterlockedIncrement64(value);
    }
    int target(const wchar_t* name, bool gateTarget = false)
    {
        Handle mapping(OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name));
        if (!mapping.value) return 2;
        auto* shared = static_cast<Shared*>(MapViewOfFile(mapping.value, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(Shared)));
        if (!shared) return 3;
        void* executable = gateTarget ? reinterpret_cast<void*>(&gateIncrement) :
            VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!executable) return 4;
        DWORD old = 0;
        if (!gateTarget)
        {
            std::memcpy(executable, knownCode, sizeof(knownCode));
            if (!VirtualProtect(executable, 4096, PAGE_EXECUTE_READ, &old) || !FlushInstructionCache(GetCurrentProcess(), executable, sizeof(knownCode))) return 5;
        }
        using Function = void (*)(unsigned long long*);
        Function function = nullptr; std::memcpy(&function, &executable, sizeof(function));
        Handle other(CreateThread(nullptr, 0, heartbeat, shared, 0, nullptr));
        shared->pid = GetCurrentProcessId(); shared->tid = GetCurrentThreadId();
        shared->code = reinterpret_cast<std::uintptr_t>(executable);
        InterlockedExchange(&shared->ready, 1);
        while (!InterlockedCompareExchange(&shared->quit, 0, 0))
        {
            if (gateTarget) gateIncrement(reinterpret_cast<volatile LONG64*>(&shared->value));
            else if (InterlockedCompareExchange(&shared->command, 0, 0) == 1)
            {
                function(&shared->value);
                InterlockedExchange(&shared->command, 0);
                InterlockedIncrement(&shared->completed);
            }
            SwitchToThread();
        }
        WaitForSingleObject(other.value, 3000);
        if (!gateTarget) VirtualFree(executable, 0, MEM_RELEASE);
        UnmapViewOfFile(shared);
        return 0;
    }

    void processGateScenario(HANDLE child, Shared* shared)
    {
        constexpr auto scope = KSWORD_ARK_HVM_NOATTACH_SCOPE_PROCESS_USER_GATE;
        constexpr auto synchronized = KSWORD_ARK_HVM_NOATTACH_PROCESS_GATE_SYNCHRONIZED;
        check(control(KSWORD_ARK_HVM_NOATTACH_OPEN, 0, 0, shared->pid, shared->tid), "explicit flag4 OPEN succeeds");
        check((current.capabilities & (KSWORD_ARK_HVM_NOATTACH_CAP_PROCESS_USER_GATE | scope)) ==
              (KSWORD_ARK_HVM_NOATTACH_CAP_PROCESS_USER_GATE | scope), "support and selected process scope are distinct advertised bits");
        check((current.capabilities & synchronized) == 0, "running OPEN does not claim a synchronized stop");
        check(control(KSWORD_ARK_HVM_NOATTACH_QUERY) && !(current.capabilities & synchronized), "read-only QUERY does not synchronize a running session");
        const auto running = shared->heartbeat;
        const auto mainRunning = shared->value;
        Sleep(100);
        check(shared->heartbeat > running && shared->value > mainRunning, "both ordinary target counters run before PAUSE");
        check(control(KSWORD_ARK_HVM_NOATTACH_PAUSE), "process PAUSE requests a real rendezvous");
        stopped(KSWORD_ARK_HVM_NOATTACH_STOP_FETCH);
        check((current.capabilities & synchronized) != 0, "PAUSE reports synchronized process scope");
        const auto heldOther = shared->heartbeat;
        const auto heldMain = shared->value;
        Sleep(100);
        check(shared->heartbeat == heldOther && shared->value == heldMain, "both user counters stay held after synchronized PAUSE");
        check(control(KSWORD_ARK_HVM_NOATTACH_CONTINUE), "explicit CONTINUE releases both ordinary user threads");
        check(wait([&]() { return shared->heartbeat > heldOther && shared->value > heldMain; }, 3000),
              "both ordinary counters advance after explicit CONTINUE");
        check(control(KSWORD_ARK_HVM_NOATTACH_PAUSE), "PAUSE again before installing the count instruction stop");
        stopped(KSWORD_ARK_HVM_NOATTACH_STOP_FETCH);

        // Locate the actual compiler-emitted LOCK INC [RCX], instead of assuming an instruction offset.
        unsigned char text[32]{};
        SIZE_T read = 0;
        check(ReadProcessMemory(child, reinterpret_cast<void*>(shared->code), text, sizeof(text), &read) && read == sizeof(text),
              "ordinary compiled counter text is readable");
        unsigned long long increment = 0;
        for (SIZE_T offset = 0; offset + 4 <= sizeof(text); ++offset)
        {
            if (text[offset] == 0xF0 && text[offset + 1] == 0x48 && text[offset + 2] == 0xFF && text[offset + 3] == 0x01)
            { increment = shared->code + offset; break; }
        }
        check(increment != 0, "compiled counter contains the exact four-byte LOCK INC instruction");
        check(control(KSWORD_ARK_HVM_NOATTACH_RUN_TO, increment), "run-to releases counters until the ordinary count instruction");
        stopped(KSWORD_ARK_HVM_NOATTACH_STOP_BREAKPOINT);
        check(current.rip == increment, "primary thread stops before the ordinary increment");
        check(!(current.capabilities & synchronized) && control(KSWORD_ARK_HVM_NOATTACH_QUERY) && !(current.capabilities & synchronized),
              "QUERY cannot add synchronization to a breakpoint stop reached from running");
        check(control(KSWORD_ARK_HVM_NOATTACH_PAUSE) && (current.capabilities & synchronized), "resynchronize the exact breakpoint stop");
        const auto beforeStep = shared->value;
        const auto otherBeforeStep = shared->heartbeat;
        check(control(KSWORD_ARK_HVM_NOATTACH_STEP), "only the selected primary thread receives the step exception");
        stopped(KSWORD_ARK_HVM_NOATTACH_STOP_STEP);
        check(current.rip == increment + 4 && shared->value == beforeStep + 1 && shared->heartbeat == otherBeforeStep,
              "exactly the primary count instruction retires while the second counter stays held");
        const auto stepQualification = current.capabilities & synchronized;
        check(control(KSWORD_ARK_HVM_NOATTACH_QUERY) && (current.capabilities & synchronized) == stepQualification,
              "read-only QUERY preserves the actual synchronization qualification after STEP");
        check(control(KSWORD_ARK_HVM_NOATTACH_PAUSE) && (current.capabilities & synchronized), "explicit PAUSE synchronizes the new stop");
        check(control(KSWORD_ARK_HVM_NOATTACH_ADD_BREAKPOINT, increment), "register ordinary text mapping for the stale protection check");
        unsigned long breakpoint = 0;
        for (ULONG index = 0; index < current.breakpointCount; ++index)
            if (current.breakpoints[index].address == increment) breakpoint = current.breakpoints[index].id;
        check(breakpoint != 0, "mapping check has an explicit driver-assigned breakpoint ID");
        const auto stop = current.stopId;
        DWORD oldProtection = 0;
        check(VirtualProtectEx(child, reinterpret_cast<void*>(increment), 1, PAGE_READONLY, &oldProtection) != FALSE,
              "owned stopped ordinary text changes protection without modifying bytes");
        try
        {
            check(control(KSWORD_ARK_HVM_NOATTACH_QUERY), "QUERY observes mapping invalidation");
            bool stale = false;
            for (ULONG index = 0; index < current.breakpointCount; ++index)
                if (current.breakpoints[index].id == breakpoint) stale = (current.breakpoints[index].flags & KSWORD_ARK_HVM_NOATTACH_BP_STALE) != 0;
            check(stale && current.stopId == stop, "invalid mapping remains visible as STALE with the original stop");
            check(!control(KSWORD_ARK_HVM_NOATTACH_CONTINUE) && current.stopId == stop && current.state == KSWORD_ARK_HVM_NOATTACH_STOPPED,
                  "STALE refuses CONTINUE without consuming the stop");
        }
        catch (...)
        {
            DWORD ignored = 0;
            if (!VirtualProtectEx(child, reinterpret_cast<void*>(increment), 1, oldProtection, &ignored))
                std::fprintf(stderr, "RECOVERY_REQUIRED: owned text protection restoration failed\n");
            throw;
        }
        DWORD ignored = 0;
        check(VirtualProtectEx(child, reinterpret_cast<void*>(increment), 1, oldProtection, &ignored) != FALSE,
              "restore the owned ordinary text protection before release");
        check(control(KSWORD_ARK_HVM_NOATTACH_REMOVE_BREAKPOINT, 0, breakpoint), "explicitly remove the STALE breakpoint by ID");
        check(control(KSWORD_ARK_HVM_NOATTACH_CONTINUE), "CONTINUE succeeds after explicit stale retirement");
        const auto continued = shared->heartbeat;
        check(wait([&]() { return shared->heartbeat > continued && shared->value > beforeStep + 1; }, 3000),
              "both ordinary user counters resume after CONTINUE");
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc == 3 && std::wcscmp(argv[1], L"--target") == 0) return target(argv[2]);
    if (argc == 3 && std::wcscmp(argv[1], L"--process-gate-target") == 0) return target(argv[2], true);
    if (argc != 3 || (std::wcscmp(argv[1], L"--vm-confirmed") != 0 && std::wcscmp(argv[1], L"--kernel-vm-confirmed") != 0 &&
                     std::wcscmp(argv[1], L"--query-only") != 0 && std::wcscmp(argv[1], L"--kernel-query-only") != 0 &&
                     std::wcscmp(argv[1], L"--kernel-close-stopped-vm-confirmed") != 0 &&
                     std::wcscmp(argv[1], L"--close-stopped-vm-confirmed") != 0 &&
                     std::wcscmp(argv[1], L"--process-gate-vm-confirmed") != 0))
    { std::fprintf(stderr, "Use in the selected test VM: --vm-confirmed | --kernel-vm-confirmed | --query-only | --kernel-query-only | --process-gate-vm-confirmed <absolute backend DLL>\n"); return 2; }
    processGateMode = std::wcscmp(argv[1], L"--process-gate-vm-confirmed") == 0;
    kernelTransport = std::wcsstr(argv[1], L"kernel") != nullptr;
    closeAtStop = std::wcsstr(argv[1], L"close-stopped") != nullptr;
    HMODULE module = LoadLibraryExW(argv[2], nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if (!module) { std::fprintf(stderr, "Backend load error %lu\n", GetLastError()); return 3; }
    const auto exported = GetProcAddress(module, "KSwordDebuggerCall"); std::memcpy(&backendCall, &exported, sizeof(backendCall));
    if (!backendCall) return 4;
    if (std::wcsstr(argv[1], L"query-only") != nullptr)
    { const bool queried = control(KSWORD_ARK_HVM_NOATTACH_QUERY); FreeLibrary(module); return queried ? 0 : 1; }
    wchar_t path[32768]{}; GetModuleFileNameW(nullptr, path, _countof(path));
    const auto name = L"Local\\KSwordNoAttachProbe-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    Handle mapping(CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, sizeof(Shared), name.c_str()));
    if (!mapping.value) return 5;
    auto* shared = static_cast<Shared*>(MapViewOfFile(mapping.value, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(Shared)));
    if (!shared) return 6;
    std::wstring command = L"\"" + std::wstring(path) + (processGateMode ? L"\" --process-gate-target \"" : L"\" --target \"") + name + L"\"";
    STARTUPINFOW startup{}; startup.cb = sizeof(startup); PROCESS_INFORMATION process{};
    if (!CreateProcessW(path, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) return 7;
    Handle child(process.hProcess), childThread(process.hThread);
    bool passed = false, opened = false;
    try
    {
        check(wait([shared]() { return InterlockedCompareExchange(&shared->ready, 0, 0) != 0; }), "self-owned x64 target publishes identity/code");
        noDebugObject(child.value);
        opened = true; // An uncertain OPEN ACK still requires QUERY/CLOSE recovery.
        if (processGateMode) processGateScenario(child.value, shared);
        else
        {
        check(control(KSWORD_ARK_HVM_NOATTACH_OPEN, 0, 0, shared->pid, shared->tid), "selected independent backend opens in selected VM");
        std::printf("MECHANISM=%s\n", kernelTransport ? "KERNEL_TF_DR" :
            (current.capabilities & KSWORD_ARK_HVM_NOATTACH_CAP_VMX_TF) ? "VMX_TF_EPT" : "VMX_MTF_EPT");
        check(control(KSWORD_ARK_HVM_NOATTACH_PAUSE), "pause is requested explicitly"); stopped(KSWORD_ARK_HVM_NOATTACH_STOP_FETCH);
        check(current.processId == shared->pid && current.threadId == shared->tid, "stop is the requested process/thread");
        const auto ticks = shared->heartbeat; Sleep(100);
        check(shared->heartbeat > ticks, "other thread and local controller remain runnable while target is stopped");
        noDebugObject(child.value);
        const auto address = shared->code + 10;
        check(control(KSWORD_ARK_HVM_NOATTACH_ADD_BREAKPOINT, address), "execution breakpoint installs at known INC instruction");
        if (kernelTransport) stopped(KSWORD_ARK_HVM_NOATTACH_STOP_CONTEXT);
        InterlockedExchange(&shared->command, 1);
        check(control(KSWORD_ARK_HVM_NOATTACH_CONTINUE), "continue consumes original stop"); stopped(KSWORD_ARK_HVM_NOATTACH_STOP_BREAKPOINT);
        check(current.rip == address && current.rax == 0x100 && current.breakpointId != 0, "exact execution hit occurs before INC with original RAX");
        const auto breakpointId = current.breakpointId;
        const auto initialStop = current.stopId;
        check((current.rflags & 0x100) == 0, "owned TF is clear in the published stop");
        if (closeAtStop)
        {
            check(control(KSWORD_ARK_HVM_NOATTACH_CLOSE) && current.state == 0 && current.sessionId == 0,
                "close at a live backend stop confirms restoration and observer drain");
            check(wait([shared]() { return shared->completed == 1; }) && shared->value == 0x101,
                "formerly stopped instruction completes with original registers after close");
        }
        else
        {
        check(!control(KSWORD_ARK_HVM_NOATTACH_STEP, 0, 0, 0, 0, 0, initialStop + 1) && current.stopId == initialStop,
            "stale stop identity is rejected without consuming the real stop");
        check(control(KSWORD_ARK_HVM_NOATTACH_STEP), kernelTransport ? "ordinary-driver TF step is accepted" :
            (current.capabilities & KSWORD_ARK_HVM_NOATTACH_CAP_VMX_TF) ? "VMX TF step is accepted" : "MTF step is accepted"); stopped(KSWORD_ARK_HVM_NOATTACH_STOP_STEP);
        check(current.stopId > initialStop && current.rip == shared->code + 13 && current.rax == 0x101, "one known INC retires into a new hardware step stop");
        check((current.rflags & 0x100) == 0, "owned TF is clear after the actual hardware step");
        check(control(KSWORD_ARK_HVM_NOATTACH_SET_GPR, 0, 0, 0, 0, 0x777), "integer register edit is accepted");
        stopped(KSWORD_ARK_HVM_NOATTACH_STOP_CONTEXT);
        check(current.rax == 0x777 && current.rip == shared->code + 13, "new stop confirms register commit without executing STORE");
        check(control(KSWORD_ARK_HVM_NOATTACH_CONTINUE), "continue after register commit");
        check(wait([shared]() { return shared->completed == 1; }) && shared->value == 0x777, "actual target STORE uses edited register");
        InterlockedExchange(&shared->command, 1); stopped(KSWORD_ARK_HVM_NOATTACH_STOP_BREAKPOINT);
        check(current.rip == address && current.rax == 0x100, "persistent execution breakpoint rearms for second invocation");
        check(control(KSWORD_ARK_HVM_NOATTACH_REMOVE_BREAKPOINT, 0, breakpointId), "remove exact owned breakpoint");
        if (kernelTransport) stopped(KSWORD_ARK_HVM_NOATTACH_STOP_CONTEXT);
        check(control(KSWORD_ARK_HVM_NOATTACH_RUN_TO, shared->code + 13), "run-to installs one-shot before resuming");
        stopped(KSWORD_ARK_HVM_NOATTACH_STOP_BREAKPOINT);
        check(current.rip == shared->code + 13 && current.rax == 0x101, "run-to stops after known INC");
        check(current.breakpointCount == 1 && (current.breakpoints[0].flags & KSWORD_ARK_HVM_NOATTACH_BP_CONSUMED), "one-shot is reported consumed");
        check(control(KSWORD_ARK_HVM_NOATTACH_CONTINUE), "continue past consumed run-to");
        check(wait([shared]() { return shared->completed == 2; }) && shared->value == 0x101, "second invocation completes normally");
        InterlockedExchange(&shared->command, 1);
        check(wait([shared]() { return shared->completed == 3; }), "consumed breakpoint does not stop next invocation");
        }
        unsigned char actualCode[sizeof(knownCode)]{}; SIZE_T codeBytes = 0;
        check(ReadProcessMemory(child.value, reinterpret_cast<void*>(shared->code), actualCode, sizeof(actualCode), &codeBytes) &&
            codeBytes == sizeof(actualCode) && std::memcmp(actualCode, knownCode, sizeof(actualCode)) == 0,
            "target executable bytes remain unchanged");
        noDebugObject(child.value);
        }
        passed = true;
    }
    catch (const std::exception&) {}
    bool closed = true;
    if (opened)
    {
        // Recover a lost OPEN response through the same facade/control file.
        if (!current.sessionId) (void)control(KSWORD_ARK_HVM_NOATTACH_QUERY);
        closed = control(KSWORD_ARK_HVM_NOATTACH_CLOSE) && !current.sessionId &&
            (current.state == KSWORD_ARK_HVM_NOATTACH_CLOSED || current.state == KSWORD_ARK_HVM_NOATTACH_UNSUPPORTED);
    }
    if (closed)
    {
        InterlockedExchange(&shared->quit, 1);
        if (WaitForSingleObject(child.value, 5000) != WAIT_OBJECT_0)
        { passed = false; std::fprintf(stderr, "FAIL owned target did not exit after confirmed close\n"); }
        else
        {
            DWORD targetExit = 0;
            const bool cleanExit = GetExitCodeProcess(child.value, &targetExit) && targetExit == 0;
            std::printf("TARGET_EXIT=%08lX\n", targetExit);
            if (cleanExit) { ++checks; std::printf("PASS owned target exits normally after confirmed close\n"); }
            else { passed = false; std::fprintf(stderr, "FAIL owned target exit status is not success\n"); }
        }
    }
    else std::fprintf(stderr, "RECOVERY_REQUIRED: target remains alive; do not unload a resident driver\n");
    UnmapViewOfFile(shared); FreeLibrary(module);
    std::printf("NOATTACH_LIVE_%s checks=%u close_confirmed=%u\n", passed && closed ? "PASS" : "FAIL", checks, closed ? 1U : 0U);
    return passed && closed ? 0 : 1;
}
