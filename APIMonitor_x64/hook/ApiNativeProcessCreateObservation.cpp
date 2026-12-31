#include "pch.h"

// 实现原生创建输入／输出观察及 kind7 纯值构造，查询仅使用原句柄和当前 creator。
// 原函数调用与正式发送由后续接入方负责，本文件不建立新控制或采集通道。
#include "ApiNativeProcessCreateObservation.h"
#include "ApiInjectionObservation.h"
#include "ApiThreadTargetObservation.h"
#include "HookEngine.h"
#include <winternl.h>

namespace apimon {
namespace {
using namespace Ksword::Evidence;

struct RestoreErrors final {
    DWORD error; // 本段查询结束后恢复的原 LastError。
    int wsa; // 本段查询结束后恢复的原 WSA 错误。

    ~RestoreErrors() noexcept
    {
        WriteHookWsaError(wsa);
        WriteHookLastError(error);
    }
};

// 输入原地址，成功复制到 output；异常时输出原 SEH 码并返回 false。
// SEH 留在不含 C++ 析构对象的叶函数内，不写入用户内存。
template<typename T>
bool ReadOriginal(const T* input, T& output, std::uint32_t& exception) noexcept
{
    __try {
        output = *input;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        exception = static_cast<std::uint32_t>(GetExceptionCode());
        return false;
    }
}

// 输入借用句柄，输出当前 Agent 指针宽度的原位模式，不取得对象资格。
std::uint64_t HandleBits(HANDLE handle) noexcept
{
    return static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(handle));
}

// PS_ATTRIBUTE_LIST 使用观察者原生指针宽度，WOW64 同样按 32 位布局读取。
// parent 的 value 是句柄自身，不是指向另一个 HANDLE 的指针。
struct NativeAttribute {
    ULONG_PTR attribute; // 属性编号与输入／附加等标志。
    SIZE_T size; // 原属性值长度。
    ULONG_PTR value; // 原值位模式，parent 属性中为句柄。
    SIZE_T* returnLength; // 原返回长度地址，parent 输入应为空。
};
static_assert(sizeof(NativeAttribute) == 4 * sizeof(void*));

// 输入原创建参数；输出 parent 来源、读取错误和借用句柄，不查询新建子进程。
void ObserveParentInput(const ApiNativeProcessCreateInput& input, ApiNativeProcessCreateFieldsV1& f,
    HANDLE& parent) noexcept
{
    if (input.operation == ApiNativeProcessCreateOperation::NtCreateProcessEx ||
        input.operation == ApiNativeProcessCreateOperation::NtCreateProcess) {
        f.parentSource = ApiNativeProcessCreateParentSource::ExplicitHandle;
        parent = input.parentProcess;
        return;
    }
    if (!input.attributeList) {
        f.parentSource = ApiNativeProcessCreateParentSource::ImplicitCreator;
        parent = ::GetCurrentProcess();
        return;
    }
    std::uint32_t exception = 0; // 原属性内存读取的 SEH 码，失败统一记为观察侧不可访问。
    SIZE_T length = 0; // 原属性表声明的总字节数。
    if (!ReadOriginal(static_cast<const SIZE_T*>(input.attributeList), length, exception)) {
        f.parentReadError = ERROR_NOACCESS;
        return;
    }
    const auto base = reinterpret_cast<std::uintptr_t>(input.attributeList); // 原属性表地址。
    if (length < sizeof(SIZE_T) || (length - sizeof(SIZE_T)) % sizeof(NativeAttribute) ||
        length > UINTPTR_MAX - base) {
        f.parentReadError = ERROR_INVALID_DATA;
        return;
    }
    HANDLE candidate = nullptr; // 已读取到的 parent 属性句柄，尚未赋予强身份。
    bool found = false; // 是否已有 parent 属性，用于拒绝重复声明。
    for (SIZE_T offset = sizeof(SIZE_T); offset < length; offset += sizeof(NativeAttribute)) {
        NativeAttribute attribute{}; // 当前属性的安全复制值。
        if (!ReadOriginal(reinterpret_cast<const NativeAttribute*>(base + offset), attribute, exception)) {
            f.parentReadError = ERROR_NOACCESS;
            return;
        }
        if ((attribute.attribute & 0xffffu) != 0) {
            continue; // PsAttributeParentProcess 的属性编号为 0。
        }
        if (found || attribute.attribute != 0x00060000u || attribute.size != sizeof(HANDLE) ||
            attribute.returnLength) {
            f.parentReadError = ERROR_INVALID_DATA;
            return;
        }
        found = true;
        candidate = reinterpret_cast<HANDLE>(attribute.value);
    }
    // 回读总长度；格式错误或长度变化不解释为默认 creator parent。
    SIZE_T after = 0; // 遍历完成后的原表长度。
    if (!ReadOriginal(static_cast<const SIZE_T*>(input.attributeList), after, exception) || after != length) {
        f.parentReadError = ERROR_INVALID_DATA;
        return;
    }
    f.parentSource = found ? ApiNativeProcessCreateParentSource::AttributeHandle :
        ApiNativeProcessCreateParentSource::ImplicitCreator;
    parent = found ? candidate : ::GetCurrentProcess();
}

// 输入本次字段，输出当前 creator 的可查询身份；缺少创建代次保持未知。
void ObserveCreator(ApiNativeProcessCreateFieldsV1& f) noexcept
{
    f.creatorPid = ::GetCurrentProcessId();
    f.creatorTid = ::GetCurrentThreadId();
    const ApiThreadTargetObservation identity(::GetCurrentThread()); // 复用当前线程原句柄查询。
    const auto& current = identity.fields(); // 既有 observer 的冻结结果。
    if ((current.flags & ThreadTargetActor) && current.actorCreationFileTime) {
        f.creatorCreationFileTime = current.actorCreationFileTime;
        f.flags |= NativeCreateCreatorProcess;
    }
    if ((current.flags & (ThreadTargetProcess | ThreadTargetThread)) == (ThreadTargetProcess | ThreadTargetThread) &&
        (f.flags & NativeCreateCreatorProcess) && current.targetPid == f.creatorPid && current.targetTid == f.creatorTid &&
        current.targetCreationFileTime == f.creatorCreationFileTime &&
        current.targetThreadCreationFileTime >= f.creatorCreationFileTime) {
        f.creatorThreadCreationFileTime = current.targetThreadCreationFileTime;
        f.flags |= NativeCreateCreatorThread;
    }
}

// 输入调用前的 parent 借用句柄，输出请求 parent 的强身份；不替代内核继承关系事实。
void ObserveStrongParent(HANDLE parent, ApiNativeProcessCreateFieldsV1& f) noexcept
{
    if (f.parentSource == ApiNativeProcessCreateParentSource::ImplicitCreator) {
        // 此处只表示请求的默认 parent，不是独立的内核继承关系观察。
        if (f.flags & NativeCreateCreatorProcess) {
            f.parentPid = f.creatorPid;
            f.parentCreationFileTime = f.creatorCreationFileTime;
            f.flags |= NativeCreateParentProcess;
        }
        return;
    }
    f.inputParentHandle = HandleBits(parent); // 仅保存真实显式参数／属性中的句柄。
    if (!parent) {
        return;
    }
    // 复用原句柄查询和同句柄复核，不按 PID 调用 OpenProcess。
    ApiInjectionObservation identity(ApiInjectionOperation::ThreadCreate, parent, 0, 0);
    identity.CompleteThread(false, nullptr);
    const auto& observed = identity.fields(); // parent 原句柄的身份复核结果。
    constexpr auto required = ApiInjectionTargetIdentity | ApiInjectionTargetStable; // 强身份必需位。
    if ((observed.flags & required) == required && observed.targetPid && observed.targetPid < UINT32_MAX) {
        f.parentPid = static_cast<std::uint32_t>(observed.targetPid);
        f.parentCreationFileTime = observed.targetCreationFileTime;
        f.flags |= NativeCreateParentProcess;
    }
}

// 输入原输出地址，返回读取状态；成功输出句柄位模式，异常输出原 SEH 码。
ApiNativeProcessCreateOutputState ReadOutput(std::uint64_t address, HANDLE& handle,
    std::uint32_t& exception) noexcept
{
    if (!address) {
        return ApiNativeProcessCreateOutputState::NullPointer;
    }
    HANDLE copied = nullptr; // 原输出槽的安全复制结果，不取得所有权。
    if (!ReadOriginal(reinterpret_cast<const HANDLE*>(static_cast<std::uintptr_t>(address)), copied, exception)) {
        return ApiNativeProcessCreateOutputState::Unreadable;
    }
    handle = copied;
    return ApiNativeProcessCreateOutputState::Read;
}

// 精确 ProcessBasicInformation 布局；继承 parent 只提供 PID。
// 不在事后按该 PID 打开对象或补造 parent 的强创建代次。
struct NativeProcessBasicInformation {
    NTSTATUS exitStatus; // 原退出状态，布局占位。
    PVOID peb; // 原 PEB 地址，布局占位，不解引用。
    ULONG_PTR affinity; // 原亲和性，布局占位。
    LONG basePriority; // 原基础优先级，布局占位。
    ULONG_PTR pid; // 查询返回的进程 ID，用于核对目标。
    ULONG_PTR inheritedPid; // 查询返回的继承 parent PID，不含代次。
};
static_assert(sizeof(NativeProcessBasicInformation) == (sizeof(void*) == 8 ? 48 : 24));

// 输入原返回进程句柄；输出 PBI 查询状态及可核对的继承 parent PID。
void ObserveInheritedParent(HANDLE process, ApiNativeProcessCreateFieldsV1& f) noexcept
{
    using Query = NTSTATUS (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG); // 既有 ntdll 查询入口 ABI。
    const auto query = reinterpret_cast<Query>(::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"),
        "NtQueryInformationProcess"));
    if (!query) {
        return;
    }
    NativeProcessBasicInformation basic{}; // 从原进程句柄读取的基础信息。
    ULONG bytes = 0; // 查询实际返回长度，完整匹配后才使用 PID。
    f.inheritedParentQueryStatus = query(process, 0, &basic, sizeof(basic), &bytes);
    f.flags |= NativeCreateParentQueryAttempted;
    if (f.inheritedParentQueryStatus >= 0 && bytes == sizeof(basic) && basic.pid == f.targetPid &&
        basic.inheritedPid && basic.inheritedPid < UINT32_MAX) {
        f.inheritedParentPid = static_cast<std::uint32_t>(basic.inheritedPid);
        f.flags |= NativeCreateInheritedParentPid;
    }
}
} // namespace

ApiNativeProcessCreateObservation::ApiNativeProcessCreateObservation(const ApiNativeProcessCreateInput& input) noexcept
{
    const RestoreErrors restore{input.entryLastError, input.entryWsaError}; // 恢复调用前两类错误。
    const ScopedInlineHookInternalBypass bypass; // 仅本次观察查询抑制内部递归。
    auto& f = fields_; // 本次调用的独立冻结字段。
    const bool user = input.operation == ApiNativeProcessCreateOperation::NtCreateUserProcess; // 是否有初始线程输出。
    f.operation = input.operation;
    f.architecture = sizeof(void*) * 8;
    f.operationId = input.operationId; // 使用调用方原编号空间，不分配替代编号。
    f.requestedUtc = input.requestedUtc;
    if (input.requestedUtc) {
        f.flags |= NativeCreateRequestedUtc;
    }
    f.processFlags = input.processFlags;
    f.inheritObjectTable = input.operation == ApiNativeProcessCreateOperation::NtCreateProcess ?
        input.inheritObjectTable : 0; // 原字节无损提升，不把非零 BOOLEAN 改成 1。
    f.threadFlags = user ? input.threadFlags : 0;
    if (user && input.monitorSuspended) f.flags |= NativeCreateMonitorSuspended;
    f.processDesiredAccess = input.processDesiredAccess;
    f.threadDesiredAccess = user ? input.threadDesiredAccess : 0;
    f.processOutputAddress = reinterpret_cast<std::uintptr_t>(input.processOutput);
    f.threadOutputAddress = user ? reinterpret_cast<std::uintptr_t>(input.threadOutput) : 0;
    f.attributeListAddress = user ? reinterpret_cast<std::uintptr_t>(input.attributeList) : 0;
    ObserveCreator(f);
    HANDLE parent = nullptr; // 本次 parent 输入解析结果，仅借用。
    ObserveParentInput(input, f, parent);
    if (f.parentSource != ApiNativeProcessCreateParentSource::Unknown) {
        ObserveStrongParent(parent, f);
    }
}

void ApiNativeProcessCreateObservation::MarkEntry(std::uint64_t qpc, bool known) noexcept
{
    if (fields_.flags & (NativeCreateReturned | NativeCreateEnterQpc)) {
        return;
    }
    if (known) {
        fields_.enterQpc = qpc;
        fields_.flags |= NativeCreateEnterQpc;
    }
}

void ApiNativeProcessCreateObservation::Complete(const ApiNativeProcessCreateReturn& returned) noexcept
{
    const RestoreErrors restore{returned.lastError, returned.wsaError}; // 恢复原返回两类错误。
    const ScopedInlineHookInternalBypass bypass; // 只覆盖返回后的输出与身份查询。
    auto& f = fields_; // 首次原返回写入本次冻结字段。
    if (f.flags & NativeCreateReturned) {
        return; // 不用重复采集覆盖首次原返回与输出。
    }
    f.ntStatus = returned.ntStatus;
    f.flags |= NativeCreateReturned;
    if (returned.returnQpcKnown) {
        f.returnQpc = returned.returnQpc;
        f.flags |= NativeCreateReturnQpc;
    }
    if (f.ntStatus < 0) {
        return; // 原失败输出可能陈旧或无效，不读取。
    }

    HANDLE process = nullptr; // 原进程输出的安全复制值。
    HANDLE thread = nullptr; // 原初始线程输出的安全复制值，Process／Ex 始终为空。
    f.processOutputState = ReadOutput(f.processOutputAddress, process, f.processOutputException);
    if (f.processOutputState == ApiNativeProcessCreateOutputState::Read) {
        f.outputProcessHandle = HandleBits(process);
    }
    if (f.operation == ApiNativeProcessCreateOperation::NtCreateUserProcess) {
        f.threadOutputState = ReadOutput(f.threadOutputAddress, thread, f.threadOutputException);
        if (f.threadOutputState == ApiNativeProcessCreateOutputState::Read) {
            f.outputThreadHandle = HandleBits(thread);
        }
    }
    // 新建进程的真实返回句柄不能是当前进程伪句柄。
    if (!process || process == INVALID_HANDLE_VALUE) {
        return;
    }
    ApiInjectionObservation identity(ApiInjectionOperation::ThreadCreate, process, 0, 0);
    identity.CompleteThread(thread && thread != INVALID_HANDLE_VALUE, thread);
    const auto& observed = identity.fields(); // 原进程／线程句柄的首次身份观察。
    constexpr auto required = ApiInjectionTargetIdentity | ApiInjectionTargetStable; // 强目标必需位。
    if ((observed.flags & required) != required || !observed.targetPid || observed.targetPid >= UINT32_MAX ||
        observed.targetPid == f.creatorPid) {
        return;
    }
    f.targetPid = static_cast<std::uint32_t>(observed.targetPid);
    f.targetCreationFileTime = observed.targetCreationFileTime;
    f.flags |= NativeCreateTargetProcess;
    if ((observed.flags & ApiInjectionThreadIdentity) && observed.targetTid && observed.targetTid < UINT32_MAX &&
        observed.targetThreadCreationFileTime >= f.targetCreationFileTime) {
        // 再次复用原句柄查询并复核进程身份，变化中的线程句柄不成为 Cold 输入。
        // 双次观察一致不代表 OS 全时生命周期连续，也不证明目标线程执行。
        ApiInjectionObservation verified(ApiInjectionOperation::ThreadCreate, process, 0, 0);
        verified.CompleteThread(true, thread);
        const auto& after = verified.fields(); // 第二次同句柄身份观察，与首次值比较。
        if ((after.flags & (required | ApiInjectionThreadIdentity)) == (required | ApiInjectionThreadIdentity) &&
            after.targetPid == observed.targetPid && after.targetCreationFileTime == observed.targetCreationFileTime &&
            after.targetTid == observed.targetTid &&
            after.targetThreadCreationFileTime == observed.targetThreadCreationFileTime) {
            f.targetTid = static_cast<std::uint32_t>(observed.targetTid);
            f.targetThreadCreationFileTime = observed.targetThreadCreationFileTime;
            f.flags |= NativeCreateTargetThread;
        }
    }
    ObserveInheritedParent(process, f);
}

bool TryBuildApiNativeProcessCreateHandoff(const ApiNativeProcessCreateFieldsV1& f,
    ks::winapi_monitor::TransferHandoffRequest& out) noexcept
{
    namespace m = ks::winapi_monitor;
    out = {};
    constexpr auto required = NativeCreateCreatorProcess | NativeCreateCreatorThread | NativeCreateTargetProcess |
        NativeCreateRequestedUtc; // 构造 kind7 必须具有的源／目标强身份及原请求时刻。
    if (ApiNativeProcessCreateCallOutcome(f) != ApiNativeProcessCreateOutcome::Succeeded ||
        (f.flags & required) != required || f.targetPid <= 4 || f.targetPid == f.creatorPid) {
        return false;
    }
    out.kind = static_cast<DWORD>(m::TransferHandoffKind::ProcessCreate);
    out.sourceCreation = f.creatorCreationFileTime;
    out.sourceTid = f.creatorTid;
    out.sourceThreadCreation = f.creatorThreadCreationFileTime;
    out.targetPid = f.targetPid;
    out.targetCreation = f.targetCreationFileTime;
    out.operationId = f.operationId;
    out.requestedUtc = f.requestedUtc;
    if (f.flags & NativeCreateTargetThread) {
        out.targetTid = f.targetTid;
        out.targetThreadCreation = f.targetThreadCreationFileTime;
    }
    if (const auto cold = ApiNativeProcessCreateColdFlags(f)) {
        static_assert(CREATE_SUSPENDED == kNativeProcessCreateColdSuspended);
        out.creationFlags = *cold;
        out.creationFlagsKnown = 1; // 仅转换明确挂起语义，原 NT flags 保留在 ANPC1。
        if (f.flags & NativeCreateMonitorSuspended) out.reservedV6 = m::kProcessCreateMonitorSuspend;
    }
    return true;
}
} // namespace apimon
