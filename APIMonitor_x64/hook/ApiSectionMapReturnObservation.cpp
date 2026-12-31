#include "pch.h"
#include "ApiSectionMapReturnObservation.h"
#include "HookEngine.h"

namespace apimon {
namespace {
using namespace Ksword::Evidence;

struct RestoreErrors final {
    DWORD error;
    int wsa;
    ~RestoreErrors() noexcept { WriteHookWsaError(wsa); WriteHookLastError(error); }
};

// 先排除已有guard和不完整标量，避免观察消耗调用方页状态；预检拒绝不伪造SEH码。
// 查询后的竞争仍由不含C++析构对象的SEH叶函数处理，异常时不发布部分字段。
template<class T>
bool ReadOriginal(const T* pointer, T& out, std::uint32_t& exception) noexcept
{
    MEMORY_BASIC_INFORMATION region{};
    if (!pointer || ::VirtualQuery(pointer, &region, sizeof(region)) != sizeof(region) ||
        region.State != MEM_COMMIT || (region.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
        return false;
    }
    const auto address = reinterpret_cast<std::uintptr_t>(pointer);
    const auto regionBase = reinterpret_cast<std::uintptr_t>(region.BaseAddress);
    // 用差值验证完整T位于同一查询区间，避免端地址加法溢出及跨页先读后拒绝。
    if (region.RegionSize < sizeof(T) || address < regionBase ||
        address - regionBase > region.RegionSize - sizeof(T)) {
        return false;
    }
    __try {
        const T copied = *pointer;
        out = copied;
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        exception = static_cast<std::uint32_t>(GetExceptionCode());
        return false;
    }
}

template<class T>
ApiSectionMapReturnOutputState ReadOutput(const T* pointer, T& out, std::uint32_t& exception) noexcept
{
    if (!pointer) return ApiSectionMapReturnOutputState::NullPointer;
    return ReadOriginal(pointer, out, exception) ? ApiSectionMapReturnOutputState::Read :
        ApiSectionMapReturnOutputState::Unreadable;
}

std::uint64_t FileTimeBits(const FILETIME& time) noexcept
{
    return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

// 原句柄的同次查询；不按PID重开对象、不取得新引用。双读PID也不能证明整个窗口无ABA。
bool ProcessIdentity(HANDLE process, DWORD& pid, std::uint64_t& created) noexcept
{
    const DWORD before = ::GetProcessId(process);
    FILETIME creation{}, exit{}, kernel{}, user{};
    if (!before || before == UINT32_MAX || !::GetProcessTimes(process, &creation, &exit, &kernel, &user) ||
        !FileTimeBits(creation) || ::GetProcessId(process) != before) return false;
    pid = before;
    created = FileTimeBits(creation);
    return true;
}

void OutputFlag(ApiSectionMapReturnFieldsV2& f, ApiSectionMapReturnOutputState state,
    std::uint64_t read, std::uint64_t null, std::uint64_t unreadable) noexcept
{
    switch (state) {
    case ApiSectionMapReturnOutputState::Read: f.flags |= read; break;
    case ApiSectionMapReturnOutputState::NullPointer: f.flags |= null; break;
    case ApiSectionMapReturnOutputState::Unreadable: f.flags |= unreadable; break;
    default: break;
    }
}
} // namespace

ApiSectionMapReturnObservation::ApiSectionMapReturnObservation(const ApiSectionMapReturnInput& input) noexcept
    : process_(input.process), base_(input.base), offset_(input.offset), size_(input.size), operationId_(input.operationId)
{
    const RestoreErrors restore{input.entryLastError, input.entryWsaError};
    const ScopedInlineHookInternalBypass bypass; // 只覆盖本次观察查询，不跨原trampoline保存。
    auto& f = fields_;
    f.operation = input.operation;
    f.flags = sizeof(void*) == 4 ? ApiSectionMapReturnPointer32 : ApiSectionMapReturnPointer64;
    f.inputSectionHandle = reinterpret_cast<std::uintptr_t>(input.section);
    f.inputProcessHandle = reinterpret_cast<std::uintptr_t>(input.process);
    f.requestedProtection = input.protection;
    sourcePid_ = ::GetCurrentProcessId();
    sourceTid_ = ::GetCurrentThreadId();
    DWORD pid = 0;
    std::uint64_t created = 0;
    if (ProcessIdentity(::GetCurrentProcess(), pid, created) && pid == sourcePid_) {
        f.actorCreationFileTime = created;
        f.flags |= ApiSectionMapReturnActorIdentity;
    }
    if (ProcessIdentity(process_, pid, created)) {
        f.targetPid = pid;
        f.targetCreationFileTime = created;
        f.flags |= ApiSectionMapReturnTargetIdentity;
    }
    PVOID base = nullptr;
    SIZE_T bytes = 0;
    LARGE_INTEGER offset{};
    if (base_ && ReadOriginal(base_, base, diagnostics_.requestedBaseException)) {
        f.requestedBase = reinterpret_cast<std::uintptr_t>(base);
        f.flags |= ApiSectionMapReturnRequestedBase;
    }
    if (size_ && ReadOriginal(size_, bytes, diagnostics_.requestedBytesException)) {
        f.requestedBytes = bytes;
        f.flags |= ApiSectionMapReturnRequestedBytes;
    }
    if (offset_ && ReadOriginal(offset_, offset, diagnostics_.requestedOffsetException)) {
        f.sectionOffset = static_cast<std::uint64_t>(offset.QuadPart);
        f.flags |= ApiSectionMapReturnRequestedOffset;
    }
}

void ApiSectionMapReturnObservation::MarkEntry(std::uint64_t qpc, bool known) noexcept
{
    if (entryMarked_ || fields_.returnValid) return;
    entryMarked_ = true;
    if (known) { fields_.enterQpc = qpc; fields_.flags |= ApiSectionMapReturnEnterQpc; }
}

void ApiSectionMapReturnObservation::Complete(const ApiSectionMapReturnResult& result) noexcept
{
    const RestoreErrors restore{result.lastError, result.wsaError};
    const ScopedInlineHookInternalBypass bypass;
    auto& f = fields_;
    if (f.returnValid) return; // 重复Complete不覆盖首次冻结结果，但恢复这次调用传入的原错误状态。
    f.ntStatus = result.ntStatus;
    f.returnValid = true;
    returnedLastError_ = result.lastError;
    returnedWsaError_ = result.wsaError;
    if (result.returnQpcKnown) { f.returnQpc = result.returnQpc; f.flags |= ApiSectionMapReturnReturnQpc; }
    if (f.ntStatus >= 0) {
        // 成功后先预检并读原输出，再做额外身份查询；三槽独立，不能以输入或查询补出输出。
        PVOID base = nullptr;
        SIZE_T bytes = 0;
        LARGE_INTEGER offset{};
        const auto baseState = ReadOutput(base_, base, diagnostics_.mappedBaseException);
        const auto bytesState = ReadOutput(size_, bytes, diagnostics_.mappedBytesException);
        const auto offsetState = ReadOutput(offset_, offset, diagnostics_.actualOffsetException);
        OutputFlag(f, baseState, ApiSectionMapReturnMappedBase, ApiSectionMapReturnBaseNull, ApiSectionMapReturnBaseUnreadable);
        OutputFlag(f, bytesState, ApiSectionMapReturnMappedBytes, ApiSectionMapReturnBytesNull, ApiSectionMapReturnBytesUnreadable);
        OutputFlag(f, offsetState, ApiSectionMapReturnActualOffset, ApiSectionMapReturnOffsetNull, ApiSectionMapReturnOffsetUnreadable);
        if (baseState == ApiSectionMapReturnOutputState::Read) f.mappedBase = reinterpret_cast<std::uintptr_t>(base);
        if (bytesState == ApiSectionMapReturnOutputState::Read) f.mappedBytes = bytes;
        if (offsetState == ApiSectionMapReturnOutputState::Read)
            f.actualSectionOffset = static_cast<std::uint64_t>(offset.QuadPart); // x86也完整保存64位。
    }
    DWORD pid = 0;
    std::uint64_t created = 0;
    if ((f.flags & ApiSectionMapReturnTargetIdentity) && ProcessIdentity(process_, pid, created) &&
        pid == f.targetPid && created == f.targetCreationFileTime) f.flags |= ApiSectionMapReturnTargetStable;
    // 不再需要借用原地址；队列只接收下面TryBuildPacket构造的拥有型值。
    process_ = nullptr;
    base_ = nullptr;
    size_ = nullptr;
    offset_ = nullptr;
}

bool ApiSectionMapReturnObservation::TryBuildPacket(const Ksword::Evidence::ApiSectionMapReturnPacketMetadata& metadata,
    ks::winapi_monitor::ApiMonitorEventPacket& out) const noexcept
{
    if (!fields_.returnValid || metadata.pid != sourcePid_ || metadata.tid != sourceTid_ ||
        !operationId_ || metadata.operationId != operationId_) return false;
    return Ksword::Evidence::TryBuildApiSectionMapReturnPacket(fields_, metadata, out);
}

} // namespace apimon
