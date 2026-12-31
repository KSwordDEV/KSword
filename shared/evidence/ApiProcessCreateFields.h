#pragma once

#include "../ApiMonitorCallStack.h"
#include <algorithm>
#include <cstring>
#include <optional>
#include <string_view>

namespace Ksword::Evidence {

// APC1位于同一调用包的文本结束符之后，保留原参数摘要、返回位、耗时与KST1调用栈。
inline constexpr std::size_t kApiProcessCreateOffset = 244;
inline constexpr std::uint32_t kApiProcessCreateMagic = 0x31435041u;

enum ApiProcessCreateFieldFlag : std::uint32_t {
    ApiProcessCreateActorIdentity = 1u << 0, // 原调用方进程创建代次有效。
    ApiProcessCreateTargetIdentity = 1u << 1, // 原返回进程句柄与子PID核对成功。
    ApiProcessCreateThreadIdentity = 1u << 2, // 原返回线程句柄与所属子进程核对成功。
    ApiProcessCreateMonitorSuspended = 1u << 3, // 产品额外传入CREATE_SUSPENDED；creationFlags仍为调用者原值。
};

struct ApiProcessCreateFieldsV1 {
    std::uint32_t magic = kApiProcessCreateMagic; // 独立尾记存在标志。
    std::uint16_t version = 1; // 同包扩展版本，不改变原固定包ABI。
    std::uint16_t size = 64; // 固定布局字节数，读侧先核对再使用。
    std::uint32_t flags = 0; // 身份有效位；缺失值保持零。
    std::uint32_t targetPid = 0; // 原CreateProcess返回的子进程PID。
    std::uint32_t targetTid = 0; // 原CreateProcess返回的初始线程TID。
    std::uint32_t creationFlags = 0; // 原调用请求标志，包括CREATE_SUSPENDED。
    std::uint64_t actorCreationFileTime = 0; // 原调用方进程代次。
    std::uint64_t targetCreationFileTime = 0; // 原进程句柄读取的创建时间。
    std::uint64_t targetThreadCreationFileTime = 0; // 原线程句柄读取的创建时间。
    std::uint64_t inputProcessHandle = 0; // 原返回进程句柄位模式，不单独取得对象资格。
    std::uint64_t inputThreadHandle = 0; // 原返回初始线程句柄位模式，不表示已经执行。
};
static_assert(sizeof(ApiProcessCreateFieldsV1) == 64);
static_assert(kApiProcessCreateOffset * sizeof(wchar_t) + sizeof(ApiProcessCreateFieldsV1) <=
    ks::winapi_monitor::kStackTrailerStart * sizeof(wchar_t));

// 输入原包与同次创建观察；限制已有摘要后写固定尾记，不另发事件或重排返回字段。
inline void StoreApiProcessCreateFields(ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const ApiProcessCreateFieldsV1& fields) noexcept
{
    packet.detailText[kApiProcessCreateOffset - 1] = L'\0'; // 为尾记保留明确文本边界。
    std::memcpy(packet.detailText + kApiProcessCreateOffset, &fields, sizeof(fields));
}

// 只接受六个已接线Win32进程创建API及其真实模块返回包；旧包或坏尾记保持未知，不从摘要猜创建代次。
inline std::optional<ApiProcessCreateFieldsV1> ReadApiProcessCreateFields(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    namespace monitor = ks::winapi_monitor;
    const auto text = [](const auto& buffer) -> std::wstring_view {
        const auto* end = std::find(std::begin(buffer), std::end(buffer), L'\0'); // 包内文本终点。
        return end == std::end(buffer) ? std::wstring_view{} : std::wstring_view(buffer, end - buffer);
    };
    const auto api = text(packet.apiName); // 精确原导出名。
    const auto module = text(packet.moduleName); // 分类模块名，大小写无关但不接受路径。
    const auto moduleIs = [&](std::wstring_view expected) {
        return module.size() == expected.size() && std::equal(module.begin(), module.end(), expected.begin(),
            [](wchar_t value, wchar_t lower) {
                return (value >= L'A' && value <= L'Z' ? value + L'a' - L'A' : value) == lower;
            });
    }; // 模块比较使用有界视图，不依赖包内未终止字符串。
    const bool kernelModule = moduleIs(L"kernelbase") || moduleIs(L"kernelbase.dll") ||
        moduleIs(L"kernel32") || moduleIs(L"kernel32.dll");
    const bool advapiModule = moduleIs(L"advapi32") || moduleIs(L"advapi32.dll");
    const bool kernelCreate = kernelModule && (api == L"CreateProcessA" || api == L"CreateProcessW");
    const bool advapiCreate = advapiModule && (api == L"CreateProcessAsUserA" || api == L"CreateProcessAsUserW" ||
        api == L"CreateProcessWithTokenW" || api == L"CreateProcessWithLogonW");
    if (packet.size != sizeof(packet) || packet.version != monitor::kProtocolVersion ||
        packet.eventKind != static_cast<std::uint32_t>(monitor::EventKind::ApiCall) ||
        packet.category != static_cast<std::uint32_t>(monitor::EventCategory::Process) ||
        packet.hookKind != static_cast<std::uint32_t>(monitor::HookKind::Strong) ||
        packet.snapshotIndex != monitor::kApiCallReturnValueMarker ||
        packet.resultKind != static_cast<std::uint32_t>(monitor::EventResultKind::StatusCode) ||
        (!kernelCreate && !advapiCreate) ||
        packet.detailText[kApiProcessCreateOffset - 1] != L'\0') return {};

    ApiProcessCreateFieldsV1 fields; // 复制到对齐结构后才检查有效位与身份。
    std::memcpy(&fields, packet.detailText + kApiProcessCreateOffset, sizeof(fields));
    if (fields.magic != kApiProcessCreateMagic || fields.version != 1 || fields.size != sizeof(fields) ||
        (fields.flags & ~15u) ||
        ((fields.flags & ApiProcessCreateMonitorSuspended) &&
            (!(fields.flags & ApiProcessCreateThreadIdentity) ||
                (fields.creationFlags & (CREATE_SUSPENDED | DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS)) || !packet.hookAddress)) ||
        ((fields.flags & ApiProcessCreateActorIdentity) ? !fields.actorCreationFileTime : fields.actorCreationFileTime != 0) ||
        ((fields.flags & ApiProcessCreateTargetIdentity) ? (!fields.targetPid || !fields.targetCreationFileTime) :
            (fields.targetPid || fields.targetCreationFileTime)) ||
        ((fields.flags & ApiProcessCreateThreadIdentity) ? (!fields.targetTid || !fields.targetThreadCreationFileTime ||
            !(fields.flags & ApiProcessCreateTargetIdentity)) : (fields.targetTid || fields.targetThreadCreationFileTime)) ||
        (!packet.hookAddress && (fields.flags & (ApiProcessCreateTargetIdentity | ApiProcessCreateThreadIdentity))) ||
        (packet.hookAddress && packet.resultCode != 0)) return {};
    return fields;
}

} // namespace Ksword::Evidence
