#include "pch.h"
#include "ApiMemoryLifecycleObservation.h"
#include "ApiInjectionObservation.h"
#include <limits>

namespace apimon {
namespace {
using namespace Ksword::Evidence;
// SafeRead：安全读取一个原输入/输出标量；读取失败时不发布有效位，成功门禁由调用方负责。
// 先排除已有guard及跨查询区间，避免观察消耗调用方的页状态；查询后的竞争仍由SEH收口。
template<class T>
bool SafeRead(const T* pointer, T& value) noexcept
{
    MEMORY_BASIC_INFORMATION region{}; // 原标量所在的现有区间，不读取调用方数据。
    if (!pointer || ::VirtualQuery(pointer, &region, sizeof(region)) != sizeof(region) ||
        region.State != MEM_COMMIT || (region.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
        return false;
    }
    const auto address = reinterpret_cast<std::uintptr_t>(pointer); // 本次完整标量的起点。
    const auto regionBase = reinterpret_cast<std::uintptr_t>(region.BaseAddress); // 查询区间起点。
    if (region.RegionSize < sizeof(T) || address < regionBase ||
        address - regionBase > region.RegionSize - sizeof(T)) {
        return false;
    }
    __try {
        value = *pointer;
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
}

// 冻结kind/process/base/size/type/protection原请求；身份复用AAIP1读取链，不编码或修改AAIP1字段。
ApiMemoryLifecycleObservation::ApiMemoryLifecycleObservation(Ksword::Evidence::ApiMemoryOperation kind,
    HANDLE process, PVOID const* base, const SIZE_T* size, ULONG type, ULONG protection) noexcept
    : process_(process)
{
    const DWORD error = ::GetLastError(); // 调用方原错误状态。
    fields_.operation = kind;
    fields_.encodingVersion = kind == ApiMemoryOperation::Free || kind == ApiMemoryOperation::UnmapEx ? 2 : 1;
    fields_.pointerBits = sizeof(void*) * 8;
    fields_.inputProcessHandle = reinterpret_cast<std::uintptr_t>(process);
    fields_.allocationType = kind == ApiMemoryOperation::Allocate ? type : 0;
    fields_.freeType = kind == ApiMemoryOperation::Free ? type : 0;
    fields_.unmapFlags = kind == ApiMemoryOperation::UnmapEx ? type : 0;
    fields_.newProtection = protection;
    // identity仅借用原强身份查询链；写入地址/长度为零且从不发送此临时AAIP1。
    ApiInjectionObservation identity(ApiInjectionOperation::MemoryWrite, process, 0, 0);
    const auto& original = identity.fields(); // 原路径产生的完整进程身份及有效位。
    if (original.flags & ApiInjectionActorIdentity) {
        fields_.actorCreationFileTime = original.actorCreationFileTime;
        fields_.flags |= ApiMemoryActorIdentity;
    }
    if (original.flags & ApiInjectionTargetIdentity) {
        fields_.targetPid = original.targetPid;
        fields_.targetCreationFileTime = original.targetCreationFileTime;
        fields_.flags |= ApiMemoryTargetIdentity;
    }
    PVOID requestedBase = nullptr; // 原输入基址。
    SIZE_T requestedBytes = 0; // 原输入长度，Free允许0。
    if (SafeRead(base, requestedBase)) {
        fields_.requestedBase = reinterpret_cast<std::uintptr_t>(requestedBase);
        fields_.flags |= ApiMemoryRequestedBase;
    }
    if (SafeRead(size, requestedBytes)) {
        fields_.requestedBytes = requestedBytes;
        fields_.flags |= ApiMemoryRequestedBytes;
    }
    ::SetLastError(error);
}

ApiMemoryLifecycleObservation::ApiMemoryLifecycleObservation(HANDLE process, PVOID base, SIZE_T size,
    ULONG protection) noexcept
    : ApiMemoryLifecycleObservation(ApiMemoryOperation::ProtectWin32, process, base, size, 0, protection)
{
}

ApiMemoryLifecycleObservation::ApiMemoryLifecycleObservation(ApiMemoryOperation kind, HANDLE process,
    PVOID base, SIZE_T size, ULONG type, ULONG protection) noexcept : process_(process)
{
    const DWORD error = ::GetLastError(); // 原API入口错误状态。
    fields_.operation = kind;
    fields_.encodingVersion = kind == ApiMemoryOperation::ProtectWin32 ? 3 : 4;
    fields_.pointerBits = sizeof(void*) * 8;
    fields_.inputProcessHandle = reinterpret_cast<std::uintptr_t>(process);
    fields_.allocationType = kind == ApiMemoryOperation::AllocateWin32 ? type : 0;
    fields_.freeType = kind == ApiMemoryOperation::FreeWin32 ? type : 0;
    fields_.newProtection = protection;
    fields_.requestedBase = reinterpret_cast<std::uintptr_t>(base);
    fields_.requestedBytes = size;
    fields_.flags |= ApiMemoryRequestedBase | ApiMemoryRequestedBytes;
    ApiInjectionObservation identity(ApiInjectionOperation::MemoryWrite, process, 0, 0);
    const auto& original = identity.fields();
    if (original.flags & ApiInjectionActorIdentity) {
        fields_.actorCreationFileTime = original.actorCreationFileTime;
        fields_.flags |= ApiMemoryActorIdentity;
    }
    if (original.flags & ApiInjectionTargetIdentity) {
        fields_.targetPid = original.targetPid;
        fields_.targetCreationFileTime = original.targetCreationFileTime;
        fields_.flags |= ApiMemoryTargetIdentity;
    }
    ::SetLastError(error);
}

// 进入/返回时点只计原调用；错误状态不被观察查询改变。
void ApiMemoryLifecycleObservation::MarkEntry() noexcept
{
    const DWORD error = ::GetLastError(); // 原LastError。
    LARGE_INTEGER qpc{}; // 本次计数输出。
    if (::QueryPerformanceCounter(&qpc) && qpc.QuadPart > 0) {
        fields_.enterQpc = static_cast<std::uint64_t>(qpc.QuadPart);
    }
    ::SetLastError(error);
}

// MarkReturn：原调用返回后立即记录，后续身份查询不计入耗时。
void ApiMemoryLifecycleObservation::MarkReturn() noexcept
{
    const DWORD error = ::GetLastError(); // 原LastError。
    LARGE_INTEGER qpc{}; // 本次计数输出。
    if (::QueryPerformanceCounter(&qpc) && qpc.QuadPart > 0) {
        fields_.returnQpc = static_cast<std::uint64_t>(qpc.QuadPart);
    }
    ::SetLastError(error);
}

// 按原NTSTATUS采输出；Free保实际返回值，Unmap无输出，不能用请求size=0推算全区。
void ApiMemoryLifecycleObservation::Complete(NTSTATUS status, PVOID const* base,
    const SIZE_T* size, const ULONG* oldProtection) noexcept
{
    const DWORD error = ::GetLastError(); // 原调用错误状态。
    fields_.status = status;
    fields_.returnValid = true;
    // 优先快照原调用输出，避免额外的身份查询延后对调用方内存的安全读取。
    PVOID outputBase = nullptr; // 成功后的真实输出基址。
    SIZE_T outputBytes = 0; // 成功后的真实输出长度。
    ULONG previous = 0; // 成功Protect的旧保护。
    if (status >= 0 && !IsApiMemoryUnmap(fields_)) {
        if (SafeRead(base, outputBase)) {
            fields_.outputBase = reinterpret_cast<std::uintptr_t>(outputBase);
            fields_.flags |= ApiMemoryOutputBase;
        }
        if (SafeRead(size, outputBytes)) {
            fields_.outputBytes = outputBytes;
            fields_.flags |= ApiMemoryOutputBytes;
        }
        if (fields_.operation == ApiMemoryOperation::Protect && SafeRead(oldProtection, previous)) {
            fields_.oldProtection = previous;
            fields_.flags |= ApiMemoryOldProtection;
        }
    }
    // 输出完成后复核原句柄；身份查询失败或不同均不标Stable，不回填PID或范围。
    RecheckTarget();
    ::SetLastError(error);
}

void ApiMemoryLifecycleObservation::CompleteWin32Protect(BOOL succeeded, DWORD lastError,
    DWORD oldProtection, bool oldProtectionKnown, DWORD pageBytes) noexcept
{
    const DWORD error = ::GetLastError(); // 保留原调用后状态。
    fields_.status = succeeded ? ERROR_SUCCESS : static_cast<std::int32_t>(lastError);
    fields_.returnValid = true;
    if (succeeded) {
        fields_.flags |= ApiMemoryWin32Succeeded;
        if (oldProtectionKnown) {
            fields_.oldProtection = oldProtection;
            fields_.flags |= ApiMemoryOldProtection;
        }
        const auto address = static_cast<std::uint64_t>(fields_.requestedBase);
        const auto bytes = fields_.requestedBytes;
        const auto maximum = static_cast<std::uint64_t>((std::numeric_limits<std::uintptr_t>::max)());
        if (pageBytes && bytes && address <= maximum && bytes <= maximum - address) {
            const auto begin = address - address % pageBytes;
            const auto end = address + bytes;
            const auto remainder = end % pageBytes;
            const auto padding = remainder ? pageBytes - remainder : 0;
            if (padding <= maximum - end) {
                const auto roundedEnd = end + padding;
                if (roundedEnd > begin) {
                    fields_.outputBase = begin;
                    fields_.outputBytes = roundedEnd - begin;
                    fields_.flags |= ApiMemoryOutputBase | ApiMemoryOutputBytes;
                }
            }
        }
    }
    RecheckTarget();
    ::SetLastError(error);
}

void ApiMemoryLifecycleObservation::CompleteWin32Allocation(PVOID returnedBase, DWORD lastError) noexcept
{
    if (returnedBase) {
        fields_.outputBase = reinterpret_cast<std::uintptr_t>(returnedBase);
        fields_.flags |= ApiMemoryOutputBase;
    }
    CompleteWin32Result(returnedBase != nullptr, lastError);
}

void ApiMemoryLifecycleObservation::CompleteWin32Free(BOOL succeeded, DWORD lastError) noexcept
{
    CompleteWin32Result(succeeded != FALSE, lastError);
}

void ApiMemoryLifecycleObservation::CompleteWin32Result(bool succeeded, DWORD lastError) noexcept
{
    const DWORD error = ::GetLastError(); // 身份复核不能改变原API错误。
    fields_.status = succeeded ? ERROR_SUCCESS : static_cast<std::int32_t>(lastError);
    fields_.returnValid = true;
    if (succeeded) fields_.flags |= ApiMemoryWin32Succeeded;
    RecheckTarget();
    ::SetLastError(error);
}

void ApiMemoryLifecycleObservation::RecheckTarget() noexcept
{
    ApiInjectionObservation identity(ApiInjectionOperation::MemoryWrite, process_, 0, 0); // 只查原句柄强身份。
    const auto& current = identity.fields();
    if ((fields_.flags & ApiMemoryTargetIdentity) && (current.flags & ApiInjectionTargetIdentity) &&
        fields_.targetPid == current.targetPid && fields_.targetCreationFileTime == current.targetCreationFileTime) {
        fields_.flags |= ApiMemoryTargetStable;
    }
}
} // namespace apimon
