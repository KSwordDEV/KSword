// Included inside HookTargets' implementation namespace. No alternate writer/queue.
struct WindowHookRegistrationLock {
    SRWLOCK value = SRWLOCK_INIT;
};
WindowHookRegistrationLock g_windowHookLock;
std::map<std::uint64_t, Ksword::Evidence::ApiWindowHookFieldsV1> g_windowHookRegistrations;
struct WindowHookLocked {
    WindowHookLocked() { AcquireSRWLockExclusive(&g_windowHookLock.value); }
    ~WindowHookLocked() { ReleaseSRWLockExclusive(&g_windowHookLock.value); }
};
struct WindowHookCallError {
    DWORD value = GetLastError();
    ~WindowHookCallError() { SetLastError(value); }
};
struct WindowHookModulePin {
    HMODULE value = nullptr;
    ~WindowHookModulePin() { if (value) FreeLibrary(value); }
};

bool ReadWindowHookMemory(std::uintptr_t address, void* output, SIZE_T bytes) noexcept
{
    SIZE_T read = 0;
    return ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<const void*>(address), output, bytes, &read) && read == bytes;
}

// Freeze the source module while the caller still owns hModule. Never use lpfn as a target VA.
DWORD FreezeWindowHookModule(HINSTANCE input, HOOKPROC procedure, int hookId,
    ks::winapi_monitor::WindowHookModule& out, WindowHookModulePin& pin)
{
    namespace m = ks::winapi_monitor;
    if (!input || !procedure) return ERROR_INVALID_PARAMETER;
    HMODULE pinned = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
        reinterpret_cast<LPCWSTR>(procedure), &pinned)) return GetLastError();
    pin.value = pinned; // Retain the same module through the original User32 call and packet freeze.
    if (pinned != input) return ERROR_INVALID_ADDRESS;
    const auto base = reinterpret_cast<std::uintptr_t>(input);
    const auto address = reinterpret_cast<std::uintptr_t>(procedure);
    if (address < base || address - base > MAXDWORD) return ERROR_INVALID_ADDRESS;
    MEMORY_BASIC_INFORMATION memory{};
    if (VirtualQuery(reinterpret_cast<const void*>(address), &memory, sizeof(memory)) != sizeof(memory) ||
        memory.AllocationBase != input || memory.Type != MEM_IMAGE || memory.State != MEM_COMMIT ||
        (memory.Protect & PAGE_GUARD)) return ERROR_INVALID_ADDRESS;
    const DWORD protection = memory.Protect & 0xff;
    if (protection != PAGE_EXECUTE && protection != PAGE_EXECUTE_READ &&
        protection != PAGE_EXECUTE_READWRITE && protection != PAGE_EXECUTE_WRITECOPY) return ERROR_INVALID_ADDRESS;
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadWindowHookMemory(base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew < sizeof(dos) || dos.e_lfanew > 0x100000 ||
        !ReadWindowHookMemory(base + dos.e_lfanew, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt.FileHeader.SizeOfOptionalHeader != sizeof(IMAGE_OPTIONAL_HEADER64) ||
        !(nt.FileHeader.Characteristics & IMAGE_FILE_DLL) || !nt.FileHeader.NumberOfSections ||
        nt.FileHeader.NumberOfSections > 96 || address - base >= nt.OptionalHeader.SizeOfImage) return ERROR_BAD_EXE_FORMAT;
    const DWORD rva = static_cast<DWORD>(address - base);
    bool code = false;
    for (unsigned index = 0; index != nt.FileHeader.NumberOfSections; ++index) {
        IMAGE_SECTION_HEADER section{};
        const auto offset = static_cast<std::uint64_t>(dos.e_lfanew) + sizeof(nt) + index * sizeof(section);
        if (offset > nt.OptionalHeader.SizeOfImage || sizeof(section) > nt.OptionalHeader.SizeOfImage - offset ||
            !ReadWindowHookMemory(base + static_cast<std::uintptr_t>(offset), &section, sizeof(section))) return ERROR_BAD_EXE_FORMAT;
        if (rva >= section.VirtualAddress && rva - section.VirtualAddress < section.Misc.VirtualSize &&
            rva - section.VirtualAddress < section.SizeOfRawData &&
            (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) && (section.Characteristics & IMAGE_SCN_CNT_CODE)) code = true;
    }
    if (!code) return ERROR_INVALID_ADDRESS;
    const auto chars = GetModuleFileNameW(input, out.path, static_cast<DWORD>(std::size(out.path)));
    if (!chars || chars >= std::size(out.path)) return ERROR_BAD_PATHNAME;
    HANDLE file = CreateFileW(out.path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return GetLastError();
    struct Close { HANDLE file; ~Close() { CloseHandle(file); } } close{file};
    const auto canonical = GetFinalPathNameByHandleW(file, out.path, static_cast<DWORD>(std::size(out.path)), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!canonical || canonical >= std::size(out.path)) return ERROR_BAD_PATHNAME;
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return ERROR_FILE_INVALID;
    out.hookId = static_cast<DWORD>(hookId); out.rva = rva; out.machine = nt.FileHeader.Machine;
    out.sourceModule = base; out.sourceProcedure = address;
    out.volume = info.dwVolumeSerialNumber;
    out.fileIndex = (std::uint64_t(info.nFileIndexHigh) << 32) | info.nFileIndexLow;
    out.fileBytes = (std::uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    out.lastWrite = (std::uint64_t(info.ftLastWriteTime.dwHighDateTime) << 32) | info.ftLastWriteTime.dwLowDateTime;
    const auto error = m::HashWindowHookFile(file, out.sha256);
    return error ? error : m::WindowHookFileIdentity(file, out) ? ERROR_SUCCESS : ERROR_FILE_INVALID;
}

Ksword::Evidence::ApiWindowHookFieldsV1 WindowHookIdentity(const ApiThreadTargetFields& identity)
{
    using namespace Ksword::Evidence;
    ApiWindowHookFieldsV1 fields{};
    if (identity.flags & ThreadTargetActor) fields.flags |= WindowHookActor;
    if (identity.flags & ThreadTargetProcess) fields.flags |= WindowHookProcess;
    if (identity.flags & ThreadTargetThread) fields.flags |= WindowHookThread;
    if (identity.flags & ThreadTargetStable) fields.flags |= WindowHookStable;
    fields.actorCreationFileTime = identity.actorCreationFileTime;
    fields.targetPid = identity.targetPid; fields.targetCreationFileTime = identity.targetCreationFileTime;
    fields.targetTid = identity.targetTid; fields.targetThreadCreationFileTime = identity.targetThreadCreationFileTime;
    fields.enterQpc = identity.enterQpc; fields.returnQpc = identity.returnQpc;
    return fields;
}

template<typename Original>
HHOOK InvokeWindowHook(Original original, const wchar_t* api, unsigned apiId,
    int hookId, HOOKPROC procedure, HINSTANCE input, DWORD tid)
{
    using namespace Ksword::Evidence;
    namespace m = ks::winapi_monitor;
    WindowHookCallError error;
    ScopedHookGuard guard;
    if (guard.bypass() || !CategoryEnabled(m::EventCategory::Window) || !CurrentThreadTracked()) {
        SetLastError(error.value);
        const auto result = original(hookId, procedure, input, tid);
        error.value = GetLastError();
        return result;
    }
    const DWORD entryError = error.value;
    WindowHookModulePin pin;
    HANDLE thread = tid ? OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, tid) : nullptr;
    ApiThreadTargetObservation identity(thread);
    ApiWindowHookFieldsV1 source{};
    source.hookId = static_cast<DWORD>(hookId);
    source.sourceModule = reinterpret_cast<std::uintptr_t>(input);
    source.sourceProcedure = reinterpret_cast<std::uintptr_t>(procedure);
    source.registrationOperationId = NextTransferOperationId();
    bool accepted = false;
    try {
        const auto& before = identity.fields();
        if (tid && SupportedWindowHook(source.hookId) && sizeof(void*) == 8 &&
            (before.flags & 7) == 7 && before.targetPid != GetCurrentProcessId() &&
            source.registrationOperationId && !ActiveConfig().transferHandoff.pipeName.empty()) {
            auto module = std::make_unique<m::WindowHookModule>();
            source.observationError = FreezeWindowHookModule(input, procedure, hookId, *module, pin);
            HANDLE target = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(before.targetPid));
            USHORT processMachine = 0, nativeMachine = 0;
            const bool amd64 = target && IsWow64Process2(target, &processMachine, &nativeMachine) &&
                processMachine == IMAGE_FILE_MACHINE_UNKNOWN && nativeMachine == IMAGE_FILE_MACHINE_AMD64 &&
                m::transferProcessCreation(target) == before.targetCreationFileTime;
            if (target) CloseHandle(target);
            if (!source.observationError) {
                source.flags |= WindowHookModule;
                source.rva = module->rva;
                std::copy(std::begin(module->sha256), std::end(module->sha256), source.imageSha256.begin());
                if (amd64) source.flags |= WindowHookAmd64;
                if (amd64) {
                    m::TransferHandoffRequest request{};
                    request.kind = static_cast<DWORD>(m::TransferHandoffKind::WindowHook);
                    request.operationId = source.registrationOperationId;
                    request.targetPid = static_cast<DWORD>(before.targetPid); request.targetCreation = before.targetCreationFileTime;
                    request.targetTid = tid; request.targetThreadCreation = before.targetThreadCreationFileTime;
                    m::TransferHandoffResponse response{};
                    accepted = m::requestTransferHandoff(ActiveConfig().transferHandoff, request, response, module.get());
                    if (!accepted) source.observationError = GetLastError();
                } else source.observationError = ERROR_NOT_SUPPORTED;
            }
        }
    } catch (const std::bad_alloc&) { source.observationError = ERROR_NOT_ENOUGH_MEMORY; }
      catch (...) { source.observationError = ERROR_GEN_FAILURE; }
    SetLastError(entryError);
    identity.MarkEntry();
    const auto timing = BeginApiCallClock();
    SetLastError(entryError);
    const HHOOK result = original(hookId, procedure, input, tid); // Exactly one original call.
    const DWORD returnedError = GetLastError();
    error.value = returnedError;
    source.originalLastError = returnedError;
    identity.MarkReturn();
    const ApiCallDuration duration = EndApiCallClock(timing);
    identity.Complete();
    const auto observed = WindowHookIdentity(identity.fields());
    source.flags |= observed.flags;
    source.actorCreationFileTime = observed.actorCreationFileTime;
    source.targetPid = observed.targetPid; source.targetCreationFileTime = observed.targetCreationFileTime;
    source.targetTid = observed.targetTid ? observed.targetTid : tid;
    source.targetThreadCreationFileTime = observed.targetThreadCreationFileTime;
    source.enterQpc = observed.enterQpc; source.returnQpc = observed.returnQpc;
    source.hookHandle = reinterpret_cast<std::uintptr_t>(result);
    if (accepted && (source.flags & kWindowHookIdentity) == kWindowHookIdentity) source.flags |= WindowHookWaitingAccepted;
    try {
        if (result) { WindowHookLocked lock; g_windowHookRegistrations[source.hookHandle] = source; }
        SendRawEventWithMetrics(m::EventCategory::Window, L"User32", api, result ? 0 : returnedError,
            L"", true, ApiReturnBits(result), duration, apiId, source.registrationOperationId,
            m::EventResultKind::StatusCode, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &source);
    } catch (...) { /* Reporting cannot replace the original User32 result. */ }
    if (thread) CloseHandle(thread);
    SetLastError(returnedError);
    return result;
}

HHOOK WINAPI HookedSetWindowsHookExW(int hookId, HOOKPROC hookProcPointer, HINSTANCE moduleHandle, DWORD threadId)
{ return InvokeWindowHook(g_setWindowsHookExWOriginal, L"SetWindowsHookExW", 377, hookId, hookProcPointer, moduleHandle, threadId); }
HHOOK WINAPI HookedSetWindowsHookExA(int hookId, HOOKPROC hookProcPointer, HINSTANCE moduleHandle, DWORD threadId)
{ return InvokeWindowHook(g_setWindowsHookExAOriginal, L"SetWindowsHookExA", 378, hookId, hookProcPointer, moduleHandle, threadId); }

BOOL WINAPI HookedUnhookWindowsHookEx(HHOOK hookHandle)
{
    using namespace Ksword::Evidence;
    namespace m = ks::winapi_monitor;
    WindowHookCallError error;
    ScopedHookGuard guard;
    if (guard.bypass()) {
        SetLastError(error.value);
        const auto result = g_unhookWindowsHookExOriginal(hookHandle);
        error.value = GetLastError();
        return result;
    }
    const DWORD entryError = error.value;
    ApiWindowHookFieldsV1 fields{};
    try { WindowHookLocked lock;
        const auto found = g_windowHookRegistrations.find(reinterpret_cast<std::uintptr_t>(hookHandle));
        if (found != g_windowHookRegistrations.end()) fields = found->second;
    } catch (...) {}
    fields.hookHandle = reinterpret_cast<std::uintptr_t>(hookHandle);
    fields.actorCreationFileTime = m::transferProcessCreation(GetCurrentProcess());
    if (fields.actorCreationFileTime) fields.flags |= WindowHookActor;
    const auto operation = NextTransferOperationId();
    LARGE_INTEGER qpc{}; QueryPerformanceCounter(&qpc); fields.enterQpc = qpc.QuadPart;
    SetLastError(entryError);
    const auto timing = BeginApiCallClock();
    SetLastError(entryError);
    const BOOL result = g_unhookWindowsHookExOriginal(hookHandle);
    const DWORD returnedError = GetLastError();
    error.value = returnedError;
    fields.originalLastError = returnedError;
    QueryPerformanceCounter(&qpc); fields.returnQpc = qpc.QuadPart;
    const ApiCallDuration duration = EndApiCallClock(timing);
    try {
        if (result) { WindowHookLocked lock; g_windowHookRegistrations.erase(fields.hookHandle); }
        // Even an excluded unhook caller must retire a registration already handed to the owner.
        SendRawEventWithMetrics(m::EventCategory::Window, L"User32", L"UnhookWindowsHookEx", result ? 0 : returnedError,
            L"", true, ApiReturnBits(result), duration, 379, operation, m::EventResultKind::StatusCode,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &fields);
    } catch (...) {}
    SetLastError(returnedError);
    return result; // Success retires future qualification, never certifies callback completion.
}
