#include "pch.h"
#include "ApiCallerObservation.h"
#include <psapi.h>

namespace apimon {
namespace {
std::uint64_t Time(const FILETIME& value) noexcept
{
    return (std::uint64_t{value.dwHighDateTime} << 32) | value.dwLowDateTime;
}
std::uint64_t Now() noexcept
{
    FILETIME value{};
    GetSystemTimePreciseAsFileTime(&value); // 与原队列包头同一FILETIME来源。
    return Time(value);
}
// SEH函数只持平凡值，不展开、不扫描栈，也不以TIB范围限制读取而隐藏合法切栈现场。
void ReadEntry(const void* slot, Ksword::Evidence::ApiCallerSnapshotV1& s) noexcept
{
    __try {
        s.returnAddress = *static_cast<const std::uint64_t*>(slot);
        s.flags |= Ksword::Evidence::CallerReturnRead;
    } __except (EXCEPTION_EXECUTE_HANDLER) { s.slotReadException = GetExceptionCode(); }
    __try {
        const auto* tib = reinterpret_cast<const NT_TIB*>(NtCurrentTeb());
        const auto low = reinterpret_cast<std::uintptr_t>(tib->StackLimit);
        const auto high = reinterpret_cast<std::uintptr_t>(tib->StackBase);
        s.stackLimit = low; s.stackBase = high;
        s.flags |= Ksword::Evidence::CallerBoundsRead; // 无效声明范围也保原值，不伪造成读取异常。
    } __except (EXCEPTION_EXECUTE_HANDLER) { s.boundsReadException = GetExceptionCode(); }
}
}

void CaptureApiCallerObservation(const void* originalReturnSlot) noexcept
{
    namespace e = Ksword::Evidence;
    g_currentHookCaller = {};
#if defined(_M_X64)
    const DWORD originalError = GetLastError();
    auto& s = g_currentHookCaller;
    s.captureStart = Now();
    s.pid = GetCurrentProcessId(); s.tid = GetCurrentThreadId();
    s.entrySp = reinterpret_cast<std::uintptr_t>(originalReturnSlot); // 编译器的原入口返回槽，即AMD64入口RSP。
    FILETIME born{}, exit{}, kernel{}, user{};
    if (GetProcessTimes(GetCurrentProcess(), &born, &exit, &kernel, &user)) {
        s.processCreation = Time(born); s.flags |= e::CallerProcessIdentity;
    } else s.processIdentityError = GetLastError();
    if (GetThreadTimes(GetCurrentThread(), &born, &exit, &kernel, &user)) {
        s.threadCreation = Time(born); s.flags |= e::CallerThreadIdentity;
    } else s.threadIdentityError = GetLastError();
    ReadEntry(originalReturnSlot, s);
    s.regionQueryError = ERROR_NOT_FOUND; s.moduleQueryError = ERROR_NOT_FOUND;
    if ((s.flags & e::CallerReturnRead) && s.returnAddress) {
        MEMORY_BASIC_INFORMATION region{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(s.returnAddress), &region, sizeof(region)) == sizeof(region)) {
            s.flags |= e::CallerRegionRead; s.regionQueryError = 0;
            s.regionBase = reinterpret_cast<std::uintptr_t>(region.BaseAddress);
            s.regionBytes = region.RegionSize;
            s.allocationBase = reinterpret_cast<std::uintptr_t>(region.AllocationBase);
            s.memoryState = region.State; s.memoryType = region.Type; s.protection = region.Protect;
            if (region.Type == MEM_IMAGE) {
                MODULEINFO info{};
                if (GetModuleInformation(GetCurrentProcess(), static_cast<HMODULE>(region.AllocationBase), &info, sizeof(info))) {
                    s.moduleBase = reinterpret_cast<std::uintptr_t>(info.lpBaseOfDll);
                    s.moduleBytes = info.SizeOfImage;
                    s.flags |= e::CallerModuleRead; s.moduleQueryError = 0;
                } else s.moduleQueryError = GetLastError();
            }
        } else s.regionQueryError = GetLastError();
    }
    s.captureEnd = Now(); // 顺序观察窗；不声称模块/内容原子快照或版本连续性。
    SetLastError(originalError);
#else
    (void)originalReturnSlot; // 本修订不把宿主位宽套到WOW64源，也不读取8字节的32位返回槽。
#endif
}
} // namespace apimon
