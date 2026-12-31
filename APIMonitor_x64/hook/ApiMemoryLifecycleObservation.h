#pragma once
#include <Windows.h>
#include <winternl.h> // NTSTATUS由公开NT头提供，独立编译及x86/x64均不依赖包含顺序。
#include "../../shared/evidence/ApiMemoryLifecycleFields.h"

namespace apimon {
// Nt内存生命周期入口共用本次栈内观察，不开新流、不持有或复制目标句柄。
class ApiMemoryLifecycleObservation final {
public:
    // kind/process/base/size/type/protection为原请求；UnmapEx的type是原Flags，只安全读取输入和强实例。
    ApiMemoryLifecycleObservation(Ksword::Evidence::ApiMemoryOperation kind, HANDLE process,
        PVOID const* base, const SIZE_T* size, ULONG type, ULONG protection) noexcept;
    // Win32 VirtualProtect为值参数；构造时冻结原范围，CompleteWin32Protect按系统页舍入实际影响范围。
    ApiMemoryLifecycleObservation(HANDLE process, PVOID base, SIZE_T size, ULONG protection) noexcept;
    // Win32分配/释放为值参数，AAIM4保存请求，不模拟原生base/size输出。
    ApiMemoryLifecycleObservation(Ksword::Evidence::ApiMemoryOperation kind, HANDLE process,
        PVOID base, SIZE_T size, ULONG type, ULONG protection) noexcept;
    void MarkEntry() noexcept; // 原调用前取QPC并保留LastError，无返回值。
    void MarkReturn() noexcept; // 原调用后取QPC并保留LastError，无返回值。
    // status为原NTSTATUS；成功Allocate/Protect/Free读base/size，成功Protect才读oldProtection。
    void Complete(NTSTATUS status, PVOID const* base, const SIZE_T* size, const ULONG* oldProtection = nullptr) noexcept;
    // 保留VirtualProtect BOOL和LastError；只有成功时发布按系统页舍入范围与可用oldProtection。
    void CompleteWin32Protect(BOOL succeeded, DWORD lastError, DWORD oldProtection,
        bool oldProtectionKnown, DWORD pageBytes) noexcept;
    // 分配只有原返回指针；释放只有原BOOL。二者没有实际长度输出，不读目标内存。
    void CompleteWin32Allocation(PVOID returnedBase, DWORD lastError) noexcept;
    void CompleteWin32Free(BOOL succeeded, DWORD lastError) noexcept;
    // fields：返回本次只读值，发送端同步借用，不转移任何资源。
    const Ksword::Evidence::ApiMemoryLifecycleFieldsV1& fields() const noexcept
    {
        return fields_;
    }
private:
    void CompleteWin32Result(bool succeeded, DWORD lastError) noexcept;
    void RecheckTarget() noexcept;
    HANDLE process_ = nullptr; // 原请求句柄，只用于前后身份复核。
    Ksword::Evidence::ApiMemoryLifecycleFieldsV1 fields_{}; // 本次独立协议值。
};
} // namespace apimon
