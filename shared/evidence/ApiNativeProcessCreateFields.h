#pragma once

// ANPC1 原生子创建证据格式：保存原 NT 输入／返回及有效位，提供同包严格读写。
// 身份自洽只表示本次句柄观察，不提供 OS 全时生命周期或目标执行证明。
#include "../ApiMonitorCallStack.h"
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <optional>
#include <string_view>
#include <type_traits>

namespace Ksword::Evidence {
// ANPC1 独立于 Win32 APC1／BOOL 约定；保留原 1000 字节包、apiId、NTSTATUS 返回位和调用栈。
// detailText 字节 [80,296) 保存 ANPC1，[296,568)／[568,640) 分别留给 KST2／KST1。
inline constexpr std::uint32_t kApiNativeProcessCreateMagic = 0x43504e41u; // ANPC
inline constexpr std::size_t kApiNativeProcessCreateOffset = 40; // 以 wchar_t 为单位的尾记偏移。
inline constexpr std::uint32_t kNtInitialThreadCreateSuspended = 0x00000001u; // NT 初始线程创建挂起位。
inline constexpr std::uint32_t kNativeProcessCreateColdSuspended = 0x00000004u; // 仅表示 CREATE_SUSPENDED 语义。

enum class ApiNativeProcessCreateOperation : std::uint16_t {
    NtCreateUserProcess = 1,
    NtCreateProcessEx = 2,
    NtCreateProcess = 3,
};
enum class ApiNativeProcessCreateParentSource : std::uint32_t {
    Unknown = 0,
    ImplicitCreator = 1, // 属性表为空，或完整读取后没有 parent 覆盖。
    AttributeHandle = 2, // 精确 PS_ATTRIBUTE_PARENT_PROCESS 原输入。
    ExplicitHandle = 3, // NtCreateProcess／Ex 的 ParentProcess 原输入。
};
enum class ApiNativeProcessCreateOutputState : std::uint32_t {
    NotRead = 0, // 无成功原返回；Process／Ex 的线程输出也保持此状态。
    NullPointer = 1, // 原输出地址为空。
    Unreadable = 2, // 读取原输出地址时发生异常。
    Read = 3, // 已读包括 NULL／无效句柄；身份资格由独立有效位表示。
};
enum ApiNativeProcessCreateFlag : std::uint32_t {
    NativeCreateCreatorProcess = 1u << 0, // creator 进程创建代次有效。
    NativeCreateCreatorThread = 1u << 1, // creator 线程创建代次有效。
    NativeCreateParentProcess = 1u << 2, // 请求 parent 的强进程身份有效。
    NativeCreateTargetProcess = 1u << 3, // 原返回进程句柄的强身份有效。
    NativeCreateTargetThread = 1u << 4, // 原返回初始线程句柄的强身份有效。
    NativeCreateReturned = 1u << 5, // 已冻结原 NTSTATUS，允许成功零值。
    NativeCreateRequestedUtc = 1u << 6, // 原请求 FILETIME 有效。
    NativeCreateEnterQpc = 1u << 7, // 原调用前 QPC 有效，允许零值。
    NativeCreateReturnQpc = 1u << 8, // 原返回 QPC 有效，允许零值。
    NativeCreateInheritedParentPid = 1u << 9, // 子进程 PBI 的继承 parent PID 有效。
    NativeCreateParentQueryAttempted = 1u << 10, // 已调用 PBI 查询，原查询状态有效。
    NativeCreateMonitorSuspended = 1u << 11, // wrapper增加NT初始挂起位；threadFlags仍保存调用者原请求。
};

struct ApiNativeProcessCreateFieldsV1 {
    std::uint32_t magic = kApiNativeProcessCreateMagic; // 独立尾记标识。
    std::uint16_t version = 1; // ANPC1 版本。
    std::uint16_t size = 216; // 固定字段长度，不扩大原包 ABI。
    std::uint32_t flags = 0; // 上述有效位；无有效位的事实保持未知。
    // 原创建 API 种类，Process／Ex 不具备初始线程输出。
    ApiNativeProcessCreateOperation operation = ApiNativeProcessCreateOperation::NtCreateUserProcess;
    std::uint16_t architecture = 0; // 观察侧 Agent ABI，不按读档者 ABI 解释。
    std::int32_t ntStatus = 0; // 仅 NativeCreateReturned 有效时解释，不转为 Win32 结果。
    std::uint32_t processFlags = 0; // 原 NT 进程标志域；无此参数的 legacy Process 必须为零。
    std::uint32_t threadFlags = 0; // 原 NT 线程标志域，与 processFlags 分开。
    ApiNativeProcessCreateParentSource parentSource = ApiNativeProcessCreateParentSource::Unknown; // 请求 parent 的来源。
    std::uint32_t creatorPid = 0; // 原调用所在进程 PID。
    std::uint32_t creatorTid = 0; // 原调用所在的真实线程 TID。
    std::uint32_t targetPid = 0; // 原返回进程句柄解析的目标 PID。
    std::uint32_t targetTid = 0; // 原返回初始线程句柄解析的 TID。
    std::uint32_t parentPid = 0; // 原调用前冻结的请求 parent 强身份。
    std::uint32_t inheritedParentPid = 0; // 子进程 PBI 观察，仅 PID，无 parent 代次。
    std::uint32_t processDesiredAccess = 0; // 原进程访问权限请求。
    std::uint32_t threadDesiredAccess = 0; // 原线程访问权限请求。
    ApiNativeProcessCreateOutputState processOutputState = ApiNativeProcessCreateOutputState::NotRead; // 进程输出读取状态。
    ApiNativeProcessCreateOutputState threadOutputState = ApiNativeProcessCreateOutputState::NotRead; // 线程输出读取状态。
    std::uint32_t processOutputException = 0; // 原进程输出读取的 SEH 异常码。
    std::uint32_t threadOutputException = 0; // 原线程输出读取的 SEH 异常码。
    std::uint32_t parentReadError = 0; // 观察侧 Win32 读取错误，与原 NTSTATUS 无关。
    std::int32_t inheritedParentQueryStatus = 0; // 仅 ParentQueryAttempted 有效时解释。
    std::uint64_t operationId = 0; // 原包与接续请求共用的调用编号。
    std::uint64_t requestedUtc = 0; // 原请求 FILETIME，不借发送时间补造。
    std::uint64_t enterQpc = 0; // 原调用前 QPC。
    std::uint64_t returnQpc = 0; // 原返回 QPC，不含后续查询耗时。
    std::uint64_t creatorCreationFileTime = 0; // creator 进程创建代次。
    std::uint64_t creatorThreadCreationFileTime = 0; // creator 线程创建代次。
    std::uint64_t targetCreationFileTime = 0; // 原返回进程对象的创建代次。
    std::uint64_t targetThreadCreationFileTime = 0; // 原返回初始线程对象的创建代次。
    std::uint64_t parentCreationFileTime = 0; // 调用前请求 parent 的创建代次。
    std::uint64_t outputProcessHandle = 0; // 原返回进程句柄位模式，不取得所有权。
    std::uint64_t outputThreadHandle = 0; // 原返回线程句柄位模式，不证明执行。
    std::uint64_t inputParentHandle = 0; // 原显式／属性 parent 句柄位模式。
    std::uint64_t processOutputAddress = 0; // 原进程输出参数地址。
    std::uint64_t threadOutputAddress = 0; // 原线程输出参数地址，Process／Ex 为零。
    std::uint64_t attributeListAddress = 0; // 原属性表参数地址，Process／Ex 为零。
    std::uint32_t inheritObjectTable = 0; // legacy Process 原 BOOLEAN 字节，0..255；其它操作为零。
    std::uint32_t reserved = 0; // 剩余保留位必须为零；旧操作尾部八字节仍全零。
};
static_assert(sizeof(ApiNativeProcessCreateFieldsV1) == 216);
static_assert(offsetof(ApiNativeProcessCreateFieldsV1, operationId) == 88);
static_assert(offsetof(ApiNativeProcessCreateFieldsV1, inheritObjectTable) == 208);
static_assert(std::is_trivially_copyable_v<ApiNativeProcessCreateFieldsV1>);
static_assert(kApiNativeProcessCreateOffset * sizeof(wchar_t) + sizeof(ApiNativeProcessCreateFieldsV1) ==
    ks::winapi_monitor::kStackSnapshotStart * sizeof(wchar_t));

enum class ApiNativeProcessCreateOutcome {
    Unknown,
    Succeeded,
    Failed,
};

// 输入字段纯值，返回格式、有效位及已知／未知数据是否自洽；不访问现场对象。
// QPC 有有效位时允许零值，缺失时点不由发送时刻补造。
inline bool ValidApiNativeProcessCreateFields(const ApiNativeProcessCreateFieldsV1& f) noexcept
{
    constexpr std::uint32_t known = (1u << 12) - 1; // 当前版本允许的有效位集合。
    const auto has = [&](std::uint32_t bit) {
        return (f.flags & bit) != 0;
    };
    const bool user = f.operation == ApiNativeProcessCreateOperation::NtCreateUserProcess; // 是否允许线程输出。
    const bool legacy = f.operation == ApiNativeProcessCreateOperation::NtCreateProcess; // 独立八参数 BOOLEAN ABI。
    if (f.magic != kApiNativeProcessCreateMagic || f.version != 1 || f.size != sizeof(f) ||
        f.reserved || (f.flags & ~known) || (!user && !legacy && f.operation != ApiNativeProcessCreateOperation::NtCreateProcessEx) ||
        (legacy ? (f.processFlags || f.inheritObjectTable > UINT8_MAX) : f.inheritObjectTable != 0) ||
        (f.architecture != 32 && f.architecture != 64) || !f.operationId ||
        !f.creatorPid || !f.creatorTid || f.creatorPid == UINT32_MAX || f.creatorTid == UINT32_MAX ||
        (has(NativeCreateMonitorSuspended) && (!user || (f.threadFlags & kNtInitialThreadCreateSuspended))) ||
        (has(NativeCreateCreatorProcess) ? !f.creatorCreationFileTime : f.creatorCreationFileTime != 0) ||
        (has(NativeCreateCreatorThread) ? (!has(NativeCreateCreatorProcess) || !f.creatorThreadCreationFileTime ||
            f.creatorThreadCreationFileTime < f.creatorCreationFileTime) : f.creatorThreadCreationFileTime != 0) ||
        (has(NativeCreateParentProcess) ? (!f.parentPid || f.parentPid == UINT32_MAX || !f.parentCreationFileTime ||
            f.parentSource == ApiNativeProcessCreateParentSource::Unknown ||
            (f.parentSource != ApiNativeProcessCreateParentSource::ImplicitCreator && !f.inputParentHandle)) :
            (f.parentPid || f.parentCreationFileTime)) ||
        (has(NativeCreateRequestedUtc) ? !f.requestedUtc : f.requestedUtc != 0) ||
        (!has(NativeCreateEnterQpc) && f.enterQpc) || (!has(NativeCreateReturnQpc) && f.returnQpc) ||
        (has(NativeCreateEnterQpc) && has(NativeCreateReturnQpc) && f.returnQpc < f.enterQpc) ||
        (has(NativeCreateRequestedUtc) && has(NativeCreateCreatorThread) &&
            f.requestedUtc < f.creatorThreadCreationFileTime)) {
        return false;
    }

    const auto parent = f.parentSource; // 原请求 parent 的解析来源，与继承 parent 分开。
    if (parent != ApiNativeProcessCreateParentSource::Unknown &&
        parent != ApiNativeProcessCreateParentSource::ImplicitCreator &&
        parent != ApiNativeProcessCreateParentSource::AttributeHandle &&
        parent != ApiNativeProcessCreateParentSource::ExplicitHandle) {
        return false;
    }
    if ((!user && (f.threadFlags || f.threadDesiredAccess || f.threadOutputAddress || f.attributeListAddress ||
            parent != ApiNativeProcessCreateParentSource::ExplicitHandle)) ||
        (user && parent == ApiNativeProcessCreateParentSource::ExplicitHandle) ||
        (parent == ApiNativeProcessCreateParentSource::Unknown && (!f.parentReadError || f.inputParentHandle)) ||
        (parent != ApiNativeProcessCreateParentSource::Unknown && f.parentReadError) ||
        (parent == ApiNativeProcessCreateParentSource::ImplicitCreator && f.inputParentHandle) ||
        (parent == ApiNativeProcessCreateParentSource::AttributeHandle && !f.attributeListAddress) ||
        (parent == ApiNativeProcessCreateParentSource::ImplicitCreator && has(NativeCreateParentProcess) &&
            (!has(NativeCreateCreatorProcess) || f.parentPid != f.creatorPid ||
                f.parentCreationFileTime != f.creatorCreationFileTime))) {
        return false;
    }

    const bool success = has(NativeCreateReturned) && f.ntStatus >= 0; // 仅按原 NT 成功语义判断。
    // 输入单个输出槽状态及值，返回是否符合原成功条件和指针读取结果。
    const auto output = [&](ApiNativeProcessCreateOutputState state, std::uint64_t address,
        std::uint64_t handle, std::uint32_t exception, bool applicable) {
        if (!success || !applicable) {
            return state == ApiNativeProcessCreateOutputState::NotRead && !handle && !exception;
        }
        switch (state) {
        case ApiNativeProcessCreateOutputState::NullPointer:
            return !address && !handle && !exception;
        case ApiNativeProcessCreateOutputState::Unreadable:
            return address && !handle && exception;
        case ApiNativeProcessCreateOutputState::Read:
            return address && !exception;
        default:
            return false;
        }
    };
    if (!output(f.processOutputState, f.processOutputAddress, f.outputProcessHandle, f.processOutputException, true) ||
        !output(f.threadOutputState, f.threadOutputAddress, f.outputThreadHandle, f.threadOutputException, user) ||
        (!has(NativeCreateReturned) && (f.ntStatus || has(NativeCreateReturnQpc))) ||
        (has(NativeCreateTargetProcess) ? (!success || !f.targetPid || f.targetPid == UINT32_MAX ||
            f.targetPid == f.creatorPid ||
            !f.targetCreationFileTime || f.processOutputState != ApiNativeProcessCreateOutputState::Read ||
            !f.outputProcessHandle) : (f.targetPid || f.targetCreationFileTime)) ||
        (has(NativeCreateTargetThread) ? (!user || !has(NativeCreateTargetProcess) || !f.targetTid ||
            f.targetTid == UINT32_MAX || !f.targetThreadCreationFileTime ||
            f.targetThreadCreationFileTime < f.targetCreationFileTime ||
            f.threadOutputState != ApiNativeProcessCreateOutputState::Read || !f.outputThreadHandle) :
            (f.targetTid || f.targetThreadCreationFileTime)) ||
        (has(NativeCreateParentQueryAttempted) ? !has(NativeCreateTargetProcess) : f.inheritedParentQueryStatus != 0) ||
        (has(NativeCreateInheritedParentPid) ? (!has(NativeCreateParentQueryAttempted) ||
            f.inheritedParentQueryStatus < 0 || !f.inheritedParentPid || f.inheritedParentPid == UINT32_MAX) :
            f.inheritedParentPid != 0)) {
        return false;
    }
    return f.architecture != 32 || (f.outputProcessHandle <= UINT32_MAX && f.outputThreadHandle <= UINT32_MAX &&
        f.inputParentHandle <= UINT32_MAX && f.processOutputAddress <= UINT32_MAX &&
        f.threadOutputAddress <= UINT32_MAX && f.attributeListAddress <= UINT32_MAX);
}

// 输入字段，输出原调用成功／失败／未知；未观察原返回时不解释 ntStatus 的默认零值。
inline ApiNativeProcessCreateOutcome ApiNativeProcessCreateCallOutcome(const ApiNativeProcessCreateFieldsV1& f) noexcept
{
    if (!ValidApiNativeProcessCreateFields(f) || !(f.flags & NativeCreateReturned)) {
        return ApiNativeProcessCreateOutcome::Unknown;
    }
    return f.ntStatus >= 0 ? ApiNativeProcessCreateOutcome::Succeeded : ApiNativeProcessCreateOutcome::Failed;
}

// 输入有效原创建观察，仅将明确的 NT 初始线程挂起条件映射为既有 Cold 语义。
// 不位拷 NT flags；缺挂起位、Process／Ex 或缺强线程身份均输出未知。
inline std::optional<std::uint32_t> ApiNativeProcessCreateColdFlags(const ApiNativeProcessCreateFieldsV1& f) noexcept
{
    if (ApiNativeProcessCreateCallOutcome(f) != ApiNativeProcessCreateOutcome::Succeeded ||
        f.operation != ApiNativeProcessCreateOperation::NtCreateUserProcess ||
        !(f.flags & NativeCreateTargetThread) ||
        (!(f.threadFlags & kNtInitialThreadCreateSuspended) && !(f.flags & NativeCreateMonitorSuspended))) {
        return {};
    }
    return (f.flags & NativeCreateMonitorSuspended) ? 0u : kNativeProcessCreateColdSuspended;
}

namespace ApiNativeProcessCreateDetail {
// 输入固定包内文本数组，输出首个 NUL 前的有界视图；未终止时返回空视图。
template<std::size_t N>
inline std::wstring_view Text(const wchar_t (&value)[N]) noexcept
{
    const auto end = std::find(std::begin(value), std::end(value), L'\0'); // 包内文本终点。
    return end == std::end(value) ? std::wstring_view{} : std::wstring_view(value, end - std::begin(value));
}

// 输入原包与字段，核对 API／模块、原 NTSTATUS 返回位、源身份及调用编号的一致性。
inline bool Envelope(const ks::winapi_monitor::ApiMonitorEventPacket& p,
    const ApiNativeProcessCreateFieldsV1& f) noexcept
{
    namespace m = ks::winapi_monitor;
    const auto module = Text(p.moduleName); // 原包分类模块，不接受路径或额外前后缀。
    const auto moduleIs = [&](std::wstring_view expected) {
        return module.size() == expected.size() && std::equal(module.begin(), module.end(), expected.begin(),
            [](wchar_t a, wchar_t b) {
                return (a >= L'A' && a <= L'Z' ? a + L'a' - L'A' : a) == b;
            });
    };
    const auto api = Text(p.apiName); // 原包精确 API 名称。
    const auto raw = static_cast<std::uint32_t>(f.ntStatus); // 原 32 位 NTSTATUS 无损位模式。
    return ValidApiNativeProcessCreateFields(f) && (f.flags & NativeCreateReturned) &&
        p.size == sizeof(p) && p.version == m::kProtocolVersion &&
        p.eventKind == static_cast<std::uint32_t>(m::EventKind::ApiCall) &&
        p.category == static_cast<std::uint32_t>(m::EventCategory::Process) &&
        p.hookKind == static_cast<std::uint32_t>(m::HookKind::Strong) &&
        p.resultKind == static_cast<std::uint32_t>(m::EventResultKind::StatusCode) &&
        p.snapshotIndex == m::kApiCallReturnValueMarker && p.resultCode == f.ntStatus &&
        p.hookAddress == raw && // 既有 ApiReturnBits 只复制原始 32 位。
        p.pid == f.creatorPid && p.tid == f.creatorTid && p.operationId == f.operationId &&
        (!f.requestedUtc || (p.timestamp100ns && p.timestamp100ns >= f.requestedUtc)) &&
        (moduleIs(L"ntdll") || moduleIs(L"ntdll.dll")) &&
        api == (f.operation == ApiNativeProcessCreateOperation::NtCreateUserProcess ? L"NtCreateUserProcess" :
            f.operation == ApiNativeProcessCreateOperation::NtCreateProcessEx ? L"NtCreateProcessEx" : L"NtCreateProcess");
}
} // namespace ApiNativeProcessCreateDetail

// 输入已填原 API 包头／编号／返回／耗时／摘要的包与字段，成功写入同包 ANPC1 尾记。
// 摘要必须在 detailText[39] 以内结束；不裁剪原文腾空间，失败不改包。
// 调用栈写入可在本函数前后执行，不覆盖 ANPC1 区域。
inline bool StoreApiNativeProcessCreateFields(ks::winapi_monitor::ApiMonitorEventPacket& p,
    const ApiNativeProcessCreateFieldsV1& f) noexcept
{
    if (!ApiNativeProcessCreateDetail::Envelope(p, f) ||
        std::find(p.detailText, p.detailText + kApiNativeProcessCreateOffset, L'\0') ==
            p.detailText + kApiNativeProcessCreateOffset) {
        return false;
    }
    std::memcpy(p.detailText + kApiNativeProcessCreateOffset, &f, sizeof(f));
    return true;
}

// 输入原包，输出经严格核验的字段；旧包、坏格式和身份／返回矛盾均输出未知。
inline std::optional<ApiNativeProcessCreateFieldsV1> ReadApiNativeProcessCreateFields(
    const ks::winapi_monitor::ApiMonitorEventPacket& p) noexcept
{
    if (std::find(p.detailText, p.detailText + kApiNativeProcessCreateOffset, L'\0') ==
        p.detailText + kApiNativeProcessCreateOffset) {
        return {};
    }
    ApiNativeProcessCreateFieldsV1 f; // 先复制到对齐结构，再解释原始尾记字节。
    std::memcpy(&f, p.detailText + kApiNativeProcessCreateOffset, sizeof(f));
    return ApiNativeProcessCreateDetail::Envelope(p, f) ? std::optional{f} : std::nullopt;
}
} // namespace Ksword::Evidence
