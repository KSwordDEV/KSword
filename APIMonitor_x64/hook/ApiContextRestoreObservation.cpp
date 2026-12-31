#include "pch.h"
#include "ApiContextRestoreObservation.h"
#include "ApiThreadTargetObservation.h"
#include "HookEngine.h"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <type_traits>

namespace apimon {
namespace {
struct RestoreEntryLastError final {
    DWORD value;
    ~RestoreEntryLastError() noexcept { ::SetLastError(value); }
};

// 对原参数只做带溢出检查的整数地址计算，精确读取成员，不解引用调用方内存或触发自有SEH。
// 失败/部分读取不发布output；读取错误仅描述观察过程，不作为原API失败回执。
template<class T>
bool ReadContextMember(std::uintptr_t contextAddress, std::size_t offset, T& output, DWORD& error) noexcept
{
    static_assert(std::is_trivially_copyable_v<T>);
    if (!contextAddress || offset > UINTPTR_MAX - contextAddress ||
        sizeof(T) - 1 > UINTPTR_MAX - (contextAddress + offset)) {
        error = contextAddress ? ERROR_ARITHMETIC_OVERFLOW : ERROR_INVALID_ADDRESS;
        return false;
    }
    T value{};
    SIZE_T read = 0;
    if (!::ReadProcessMemory(::GetCurrentProcess(), reinterpret_cast<const void*>(contextAddress + offset),
        &value, sizeof(value), &read)) {
        error = ::GetLastError();
        if (!error) error = ERROR_PARTIAL_COPY;
        return false;
    }
    if (read != sizeof(value)) {
        error = ERROR_PARTIAL_COPY;
        return false;
    }
    output = value;
    error = ERROR_SUCCESS;
    return true;
}

void ObserveContext(const CONTEXT* context, Ksword::Evidence::ApiContextRestoreFieldsV1& fields,
    ApiContextRestoreReadState& state, DWORD& error) noexcept
{
    using namespace Ksword::Evidence;
    if (!context) {
        state = ApiContextRestoreReadState::NullContext;
        error = ERROR_INVALID_ADDRESS;
        return;
    }
#if defined(_M_X64) || defined(_M_IX86)
    const auto address = reinterpret_cast<std::uintptr_t>(context);
    DWORD flags = 0;
    if (!ReadContextMember(address, offsetof(CONTEXT, ContextFlags), flags, error)) {
        state = ApiContextRestoreReadState::FlagsUnreadable;
        return;
    }
    fields.contextFlags = flags;
    fields.flags |= ApiContextRestoreContextFlags;
#if defined(_M_X64)
    constexpr DWORD architecture = 0x00100000u;
    std::uint64_t ip = 0, sp = 0;
    constexpr auto ipOffset = offsetof(CONTEXT, Rip);
    constexpr auto spOffset = offsetof(CONTEXT, Rsp);
#else
    constexpr DWORD architecture = 0x00010000u;
    std::uint32_t ip = 0, sp = 0;
    constexpr auto ipOffset = offsetof(CONTEXT, Eip);
    constexpr auto spOffset = offsetof(CONTEXT, Esp);
#endif
    // 只读当前Agent的原生布局；64位Agent不把WOW64_CONTEXT指针解释为AMD64 CONTEXT。
    if ((flags & 0x00ff0000u) != architecture) {
        state = ApiContextRestoreReadState::AbiMismatch;
        error = ERROR_INVALID_DATA;
        return;
    }
    if ((flags & (architecture | 1u)) != (architecture | 1u)) {
        state = ApiContextRestoreReadState::ControlNotRequested;
        return;
    }
    if (!ReadContextMember(address, ipOffset, ip, error) ||
        !ReadContextMember(address, spOffset, sp, error)) {
        state = ApiContextRestoreReadState::ControlUnreadable;
        return;
    }
    DWORD flagsAfter = 0;
    if (!ReadContextMember(address, offsetof(CONTEXT, ContextFlags), flagsAfter, error)) {
        state = ApiContextRestoreReadState::ControlUnreadable;
        return;
    }
    if (flagsAfter != flags) {
        state = ApiContextRestoreReadState::FlagsChanged;
        error = ERROR_INVALID_DATA;
        return;
    }
    // flags复核不能把分次读取变成原子快照；原调用仍接收原指针，可能观察到后续修改。
    fields.requestedIp = ip;
    fields.requestedSp = sp;
    fields.flags |= ApiContextRestoreControlRegisters;
    state = ApiContextRestoreReadState::ControlRead;
#else
    (void)fields;
    state = ApiContextRestoreReadState::UnsupportedAbi;
    error = ERROR_NOT_SUPPORTED;
#endif
}
} // namespace

ApiContextRestoreObservation::ApiContextRestoreObservation(const ApiContextRestoreRequestInput& input) noexcept
    : entryLastError_(input.entryLastError)
{
    const RestoreEntryLastError restore{entryLastError_}; // caller必须已在guard前捕获原值。
    // 仅持有本函数的一层内部屏蔽；退出时只归还此层，未知外层guard和调用栈完全不动。
    const ScopedInlineHookInternalBypass bypass;
    fields_.operation = input.operation;
    fields_.operationId = input.operationId;
    fields_.inputContextAddress = reinterpret_cast<std::uintptr_t>(input.context);
#if defined(_M_X64)
    fields_.contextArchitecture = 64;
#elif defined(_M_IX86)
    fields_.contextArchitecture = 32;
#endif
    fields_.requestedUtc = input.requestedUtc;
    fields_.enterQpc = input.enterQpc;
    if (input.requestedUtc) fields_.flags |= Ksword::Evidence::ApiContextRestoreRequestedUtc;
    if (input.enterQpc) fields_.flags |= Ksword::Evidence::ApiContextRestoreEnterQpc;

    fields_.currentPid = ::GetCurrentProcessId();
    fields_.currentTid = ::GetCurrentThreadId();
    const ApiThreadTargetObservation identity(::GetCurrentThread()); // 借用当前线程伪句柄，不新开外部对象。
    const auto& observed = identity.fields();
    constexpr auto required = ThreadTargetActor | ThreadTargetProcess | ThreadTargetThread;
    strongIdentity_ = (observed.flags & required) == required &&
        observed.targetPid == fields_.currentPid && observed.targetTid == fields_.currentTid &&
        observed.actorCreationFileTime && observed.actorCreationFileTime == observed.targetCreationFileTime &&
        observed.targetThreadCreationFileTime >= observed.targetCreationFileTime;
    if (strongIdentity_) {
        fields_.currentProcessCreationFileTime = observed.targetCreationFileTime;
        fields_.currentThreadCreationFileTime = observed.targetThreadCreationFileTime;
    }
    // 不调用Complete/MarkReturn，不借调用前复核发布调用后Stable或最终取指。
    ObserveContext(input.context, fields_, contextReadState_, contextReadError_);
}

bool ApiContextRestoreObservation::TryBuildPacket(const ApiContextRestorePacketMetadata& metadata,
    ks::winapi_monitor::ApiMonitorEventPacket& out) const noexcept
{
    const RestoreEntryLastError restore{entryLastError_};
    if (!strongIdentity_ || !metadata.timestamp100ns || !metadata.sessionIdentity || !metadata.apiId ||
        metadata.definitionSha256.size() != 64 ||
        !std::all_of(metadata.definitionSha256.begin(), metadata.definitionSha256.end(), [](char value) {
            return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
        })) {
        return false;
    }
    namespace m = ks::winapi_monitor;
    m::ApiMonitorEventPacket packet{};
    packet.pid = static_cast<std::uint32_t>(fields_.currentPid);
    packet.tid = static_cast<std::uint32_t>(fields_.currentTid);
    packet.timestamp100ns = metadata.timestamp100ns;
    packet.sessionIdentity = metadata.sessionIdentity;
    packet.apiId = metadata.apiId;
    packet.operationId = fields_.operationId;
    packet.category = static_cast<std::uint32_t>(m::EventCategory::Thread);
    packet.hookKind = static_cast<std::uint32_t>(m::HookKind::Strong);
    packet.resultKind = static_cast<std::uint32_t>(m::EventResultKind::EntryOnly);
    const std::wstring_view module = L"ntdll";
    std::wstring_view api;
    switch (fields_.operation) {
    case Ksword::Evidence::ApiContextRestoreOperation::NtContinue: api = L"NtContinue"; break;
    case Ksword::Evidence::ApiContextRestoreOperation::RtlRestoreContext: api = L"RtlRestoreContext"; break;
    default: return false;
    }
    std::copy(module.begin(), module.end(), std::begin(packet.moduleName));
    std::copy(api.begin(), api.end(), std::begin(packet.apiName));
    std::copy(metadata.definitionSha256.begin(), metadata.definitionSha256.end(), std::begin(packet.definitionSha256));
    // 默认零包没有返回/耗时；共享协议严格校验时点、强身份、ABI、原值与operation编号。
    if (!Ksword::Evidence::StoreApiContextRestoreFields(packet, fields_)) return false;
    out = packet;
    return true;
}
} // namespace apimon
