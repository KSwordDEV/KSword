#include "pch.h"
#include "ApiContextObservation.h"
#include "HookEngine.h"
#include "../../shared/ApiMonitorPlatform.h"

namespace apimon {
namespace {
// ReadRequestedContext：SEH 安全读取 context 中本 ABI 的请求值，仅成功读取后设置 fields 有效位。
void ReadRequestedContext(const CONTEXT* context, Ksword::Evidence::ApiContextFieldsV1& fields) noexcept
{
    if (!context) {
        return;
    }
    __try {
        const DWORD flags = context->ContextFlags; // 调用方声明的寄存器分组及 ABI。
        fields.contextFlags = flags;
        fields.flags |= Ksword::Evidence::ApiContextFlags;
        // 只有包含本 ABI 的 CONTROL 组，IP/SP 才是此次请求的一部分。
        if ((flags & CONTEXT_CONTROL) != CONTEXT_CONTROL) {
            return;
        }
#if defined(_M_X64)
        const auto ip = context->Rip; // x64 请求指令指针，尚未声明读取成功。
        const auto sp = context->Rsp; // x64 请求栈指针，二者读取成功后共同生效。
#else
        const auto ip = context->Eip; // x86 请求指令指针，尚未声明读取成功。
        const auto sp = context->Esp; // x86 请求栈指针，二者读取成功后共同生效。
#endif
        fields.requestedIp = ip;
        fields.requestedSp = sp;
        fields.flags |= Ksword::Evidence::ApiContextControlRegisters;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // 不可读输入不应让观察代码崩溃；保留此前已成功读取的字段。
    }
}
#if defined(_M_X64)
// 不将WOW64_CONTEXT转为宿主CONTEXT；flags已读而寄存器不可读时只保留flags。
void ReadRequestedWow64Context(const WOW64_CONTEXT* context, Ksword::Evidence::ApiContextFieldsV1& fields) noexcept
{
    if (!context) return;
    __try {
        const DWORD flags = context->ContextFlags;
        fields.contextFlags = flags;
        fields.flags |= Ksword::Evidence::ApiContextFlags;
        if ((flags & WOW64_CONTEXT_CONTROL) != WOW64_CONTEXT_CONTROL) return;
        const DWORD ip = context->Eip;
        const DWORD sp = context->Esp;
        fields.requestedIp = ip;
        fields.requestedSp = sp;
        fields.flags |= Ksword::Evidence::ApiContextControlRegisters;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // 原请求照常交原API；不解引用目标内存、不合成缺失寄存器。
    }
}
#endif
}
// 冻结 context 的调用前请求快照；不修改输入，不获取目标句柄所有权。
ApiContextObservation::ApiContextObservation(HANDLE thread, const CONTEXT* context) noexcept : identity_(thread), thread_(thread)
{
    const DWORD error = ReadHookLastError(); // 安全读取前的调用方错误状态。
    fields_.contextArchitecture = sizeof(void*) * 8;
    fields_.inputContextAddress = reinterpret_cast<std::uintptr_t>(context);
    ReadRequestedContext(context, fields_);
    // 请求 IP 和目标强实例必须同时在调用前可见，供外部 owner 同步准备下一目标。
    CopyIdentity();
    QueryTarget();
    WriteHookLastError(error);
}
#if defined(_M_X64)
ApiContextObservation::ApiContextObservation(HANDLE thread, const WOW64_CONTEXT* context) noexcept : identity_(thread), thread_(thread)
{
    const DWORD error = ReadHookLastError();
    fields_.flags = Ksword::Evidence::ApiContextWow64Request;
    fields_.contextArchitecture = 32;
    fields_.inputContextAddress = reinterpret_cast<std::uintptr_t>(context);
    ReadRequestedWow64Context(context, fields_);
    CopyIdentity();
    QueryTarget();
    WriteHookLastError(error);
}
#endif
ApiContextObservation::~ApiContextObservation() noexcept
{
    const DWORD error = ReadHookLastError();
    const int wsa = ReadHookWsaError();
    if (process_) ::CloseHandle(process_);
    WriteHookWsaError(wsa); WriteHookLastError(error);
}
void ApiContextObservation::Unavailable(Ksword::Evidence::ApiContextTargetStatus status, DWORD error) noexcept
{
    fields_.flags &= ~Ksword::Evidence::ApiContextTargetMatched;
    fields_.contextStatus = status;
    fields_.contextError = error;
}
bool ApiContextObservation::VerifyTarget() noexcept
{
    using Status = Ksword::Evidence::ApiContextTargetStatus;
    FILETIME created{}, exited{}, kernel{}, user{};
    const auto creation = [](const FILETIME& value) {
        return (static_cast<std::uint64_t>(value.dwHighDateTime) << 32) | value.dwLowDateTime;
    };
    const DWORD pid = ::GetProcessId(process_);
    if (!pid || !::GetProcessTimes(process_, &created, &exited, &kernel, &user)) {
        Unavailable(Status::ProcessIdentityQueryFailed, ReadHookLastError());
        return false;
    }
    if (pid != fields_.targetPid || creation(created) != fields_.targetCreationFileTime) {
        Unavailable(Status::IdentityChanged);
        return false;
    }
    const DWORD tid = ::GetThreadId(thread_);
    if (!tid) { Unavailable(Status::ThreadIdentityQueryFailed, ReadHookLastError()); return false; }
    const DWORD threadPid = ::GetProcessIdOfThread(thread_);
    if (!threadPid || !::GetThreadTimes(thread_, &created, &exited, &kernel, &user)) {
        Unavailable(Status::ThreadIdentityQueryFailed, ReadHookLastError());
        return false;
    }
    if (threadPid != fields_.targetPid || tid != fields_.targetTid ||
        creation(created) != fields_.targetThreadCreationFileTime) {
        Unavailable(Status::IdentityChanged);
        return false;
    }
    return true;
}
void ApiContextObservation::QueryTarget() noexcept
{
    using namespace Ksword::Evidence;
    constexpr auto required = ApiContextTargetIdentity | ApiContextThreadIdentity;
    if ((fields_.flags & required) != required) { Unavailable(ApiContextTargetStatus::IdentityUnavailable); return; }
    process_ = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(fields_.targetPid));
    if (!process_) { Unavailable(ApiContextTargetStatus::ProcessOpenFailed, ReadHookLastError()); return; }
    if (!VerifyTarget()) return;
    USHORT machine = IMAGE_FILE_MACHINE_UNKNOWN;
    const bool queried = ks::winapi_monitor::queryProcessMachine(process_, &machine, nullptr);
    const DWORD error = queried ? ERROR_SUCCESS : ReadHookLastError();
    // machine只在查询两侧均为同一强目标时与请求一起发布；失败不删除原请求寄存器。
    if (!VerifyTarget()) return;
    fields_.targetMachine = machine;
    if (!queried) { Unavailable(ApiContextTargetStatus::ArchitectureQueryFailed, error); return; }
    const USHORT expected = fields_.contextArchitecture == 64 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386;
    if (machine != expected) { Unavailable(ApiContextTargetStatus::ArchitectureMismatch); return; }
    fields_.flags |= ApiContextTargetMatched;
    fields_.contextStatus = ApiContextTargetStatus::Matched;
}
// 把复核后的身份与计时追加到此前冻结的请求字段，保持请求和返回语义分离。
void ApiContextObservation::Complete() noexcept
{
    const DWORD error = ReadHookLastError();
    identity_.Complete();
    CopyIdentity();
    // machine在同一持有的进程对象内不变；原调用后仍须匹配原线程和创建代次。
    if (fields_.flags & Ksword::Evidence::ApiContextTargetMatched) {
        if (VerifyTarget() && !(fields_.flags & Ksword::Evidence::ApiContextTargetStable))
            Unavailable(Ksword::Evidence::ApiContextTargetStatus::IdentityChanged);
    }
    WriteHookLastError(error);
}
// 无输入输出参数；投影采集结果，保留构造时安全读取的原请求上下文及其有效位。
void ApiContextObservation::CopyIdentity() noexcept
{
    const auto& identity = identity_.fields(); // 本次调用的完整身份采集结果。
    using namespace Ksword::Evidence;
    if (identity.flags & ThreadTargetActor) {
        fields_.flags |= ApiContextActorIdentity;
    }
    if (identity.flags & ThreadTargetProcess) {
        fields_.flags |= ApiContextTargetIdentity;
    }
    if (identity.flags & ThreadTargetThread) {
        fields_.flags |= ApiContextThreadIdentity;
    }
    if (identity.flags & ThreadTargetStable) {
        fields_.flags |= ApiContextTargetStable;
    }
    fields_.actorCreationFileTime = identity.actorCreationFileTime;
    fields_.targetPid = identity.targetPid;
    fields_.targetCreationFileTime = identity.targetCreationFileTime;
    fields_.targetTid = identity.targetTid;
    fields_.targetThreadCreationFileTime = identity.targetThreadCreationFileTime;
    fields_.enterQpc = identity.enterQpc;
    fields_.returnQpc = identity.returnQpc;
    fields_.inputThreadHandle = identity.inputThreadHandle;
}
}
