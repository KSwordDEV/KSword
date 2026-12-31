#pragma once

#include "../WinApiMonitorProtocol.h"
#include "../ApiMonitorCallStack.h"
#include <algorithm>
#include <array>
#include <optional>
#include <string_view>

namespace Ksword::Evidence {

// AACQ1只记录原CONTEXT缓冲的请求/返回flags，不能当作寄存器执行或AACT1设置请求。
// 独立声明沿原1000字节包和详情槽归档，不授予目的观察、owner或执行资格。
inline constexpr std::uint32_t kApiContextReadMarker = 0x43515631u;
inline constexpr std::wstring_view kApiContextReadPrefix = L"AACQ1|";
enum ApiContextReadFlag : std::uint64_t {
    ApiContextReadActorIdentity = 1ull << 0,
    ApiContextReadTargetIdentity = 1ull << 1,
    ApiContextReadThreadIdentity = 1ull << 2,
    ApiContextReadTargetStable = 1ull << 3,
    ApiContextReadRequestFlagsKnown = 1ull << 4,
};
enum class ApiContextReadOutputState : std::uint64_t {
    NotObserved = 0,
    Known = 1,
    NullOutput = 2,
    UnreadableOutput = 3,
    CallFailed = 4,
};
struct ApiContextReadFieldsV1 {
    std::uint64_t flags = 0; // 各字段独立有效位。
    std::uint64_t pointerBits = 0; // 调用方缓冲ABI，不代表实际目标机器。
    std::uint64_t actorCreationFileTime = 0; // 包头源PID的创建代次。
    std::uint64_t targetPid = 0; // 输入线程句柄所属进程PID。
    std::uint64_t targetCreationFileTime = 0; // 目标进程创建代次。
    std::uint64_t targetTid = 0; // 原句柄对应的线程ID。
    std::uint64_t targetThreadCreationFileTime = 0; // 目标线程创建代次。
    std::uint64_t inputThreadHandle = 0; // 原句柄位模式，不单独作为对象身份。
    std::uint64_t inputContextAddress = 0; // 原CONTEXT指针位模式，包括非法输入。
    std::uint64_t requestedFlags = 0; // 仅RequestFlagsKnown有效时表示原调用前请求。
    std::uint64_t outputFlags = 0; // 仅outputState为Known时表示成功后安全读到的值。
    std::uint64_t enterQpc = 0; // 原trampoline调用前时点。
    std::uint64_t returnQpc = 0; // 原trampoline返回后时点。
    ApiContextReadOutputState outputState = ApiContextReadOutputState::NotObserved;
};
inline constexpr std::size_t kApiContextReadValueCount = 14;
inline constexpr std::size_t kApiContextReadTextLength = kApiContextReadPrefix.size() +
    kApiContextReadValueCount * 17 - 1;
static_assert(sizeof(ks::winapi_monitor::ApiMonitorEventPacket) == 1000);
static_assert(kApiContextReadTextLength < ks::winapi_monitor::kStackTrailerStart);

// 输出状态转稳定ASCII名称；state来自严格解码或本地观察器。
inline const char* ApiContextReadOutputStateName(ApiContextReadOutputState state) noexcept
{
    switch (state) {
    case ApiContextReadOutputState::Known: return "known";
    case ApiContextReadOutputState::NullOutput: return "null-output";
    case ApiContextReadOutputState::UnreadableOutput: return "unreadable-output";
    case ApiContextReadOutputState::CallFailed: return "call-failed";
    default: return "not-observed";
    }
}

// marker或前缀任一声明即须严格核验，缺一时不能回退成旧摘要。
inline bool DeclaresApiContextRead(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    return packet.coverageState == kApiContextReadMarker ||
        std::equal(kApiContextReadPrefix.begin(), kApiContextReadPrefix.end(), packet.detailText);
}

// 将fields同步存入packet详情槽；原返回位、会话和耗时槽保持其独立语义。
inline void StoreApiContextReadFields(ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const ApiContextReadFieldsV1& fields) noexcept
{
    const std::array<std::uint64_t, kApiContextReadValueCount> values{
        fields.flags, fields.pointerBits, fields.actorCreationFileTime, fields.targetPid,
        fields.targetCreationFileTime, fields.targetTid, fields.targetThreadCreationFileTime,
        fields.inputThreadHandle, fields.inputContextAddress, fields.requestedFlags, fields.outputFlags,
        fields.enterQpc, fields.returnQpc, static_cast<std::uint64_t>(fields.outputState)};
    std::fill(std::begin(packet.detailText), std::end(packet.detailText), L'\0');
    std::copy(kApiContextReadPrefix.begin(), kApiContextReadPrefix.end(), packet.detailText);
    std::size_t cursor = kApiContextReadPrefix.size();
    constexpr wchar_t digits[] = L"0123456789abcdef";
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index) packet.detailText[cursor++] = L'|';
        for (unsigned digit = 0; digit < 16; ++digit) {
            packet.detailText[cursor++] = digits[(values[index] >> ((15 - digit) * 4)) & 15];
        }
    }
    packet.coverageState = kApiContextReadMarker;
}

// 仅供ReadApiContextReadFields精确核验API/模块和返回位后判断原调用成功。
inline bool ApiContextReadSucceeded(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    const auto* end = std::find(std::begin(packet.apiName), std::end(packet.apiName), L'\0');
    if (end == std::end(packet.apiName)) return false;
    const auto api = std::wstring_view(packet.apiName, end - packet.apiName);
    return api == L"NtGetContextThread" ? packet.resultCode >= 0 :
        api == L"GetThreadContext" && packet.hookAddress != 0;
}

// 从完整packet严格解码；坏读取声明拒绝，不回退句柄摘要或上下文设置请求。
inline std::optional<ApiContextReadFieldsV1> ReadApiContextReadFields(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    namespace m = ks::winapi_monitor;
    if (packet.size != sizeof(packet) || packet.version != m::kProtocolVersion || !packet.pid || !packet.tid ||
        !packet.sessionIdentity || packet.eventKind != static_cast<std::uint32_t>(m::EventKind::ApiCall) ||
        packet.category != static_cast<std::uint32_t>(m::EventCategory::Thread) ||
        packet.hookKind != static_cast<std::uint32_t>(m::HookKind::Strong) ||
        packet.resultKind != static_cast<std::uint32_t>(m::EventResultKind::StatusCode) ||
        packet.snapshotIndex != m::kApiCallReturnValueMarker || packet.coverageState != kApiContextReadMarker ||
        !std::equal(kApiContextReadPrefix.begin(), kApiContextReadPrefix.end(), packet.detailText) ||
        packet.detailText[kApiContextReadTextLength] != L'\0') return {};
    const auto text = [](const auto& value) -> std::wstring_view {
        const auto* end = std::find(std::begin(value), std::end(value), L'\0');
        return end == std::end(value) ? std::wstring_view{} : std::wstring_view(value, end - value);
    };
    const auto module = text(packet.moduleName);
    const auto moduleIs = [&](std::wstring_view expected) {
        return module.size() == expected.size() && std::equal(module.begin(), module.end(), expected.begin(),
            [](wchar_t character, wchar_t lower) {
                return (character >= L'A' && character <= L'Z' ? character + (L'a' - L'A') : character) == lower;
            });
    };
    const auto api = text(packet.apiName);
    const bool native = api == L"NtGetContextThread" && (moduleIs(L"ntdll") || moduleIs(L"ntdll.dll"));
    const bool win32 = api == L"GetThreadContext" && (moduleIs(L"kernelbase") || moduleIs(L"kernelbase.dll") ||
        moduleIs(L"kernel32") || moduleIs(L"kernel32.dll"));
    if ((!native && !win32) || packet.hookAddress > UINT32_MAX ||
        (native && packet.hookAddress != static_cast<std::uint32_t>(packet.resultCode)) ||
        (win32 && packet.hookAddress && packet.resultCode != 0)) return {};

    // 先完整读取固定宽度字段，所有一致性检查通过后才返回结构化观察。
    std::array<std::uint64_t, kApiContextReadValueCount> values{};
    std::size_t cursor = kApiContextReadPrefix.size();
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index && packet.detailText[cursor++] != L'|') return {};
        for (unsigned digit = 0; digit < 16; ++digit) {
            const wchar_t c = packet.detailText[cursor++];
            if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return {};
            values[index] = (values[index] << 4) | static_cast<std::uint64_t>(c <= L'9' ? c - L'0' : c - L'a' + 10);
        }
    }
    // 身份有效位、原返回、缓冲地址和输出状态分别核验，未知值不得借零补全。
    const auto flags = values[0];
    const auto state = static_cast<ApiContextReadOutputState>(values[13]);
    const bool succeeded = ApiContextReadSucceeded(packet);
    constexpr auto targetIdentity = ApiContextReadTargetIdentity | ApiContextReadThreadIdentity;
    if ((flags & ~31ull) || (values[1] != 32 && values[1] != 64) ||
        values[3] > UINT32_MAX || values[5] > UINT32_MAX || values[9] > UINT32_MAX || values[10] > UINT32_MAX ||
        ((flags & ApiContextReadActorIdentity) ? !values[2] : values[2] != 0) ||
        ((flags & ApiContextReadTargetIdentity) ? (!values[3] || !values[4]) : (values[3] || values[4])) ||
        ((flags & ApiContextReadThreadIdentity) ? (!values[5] || !values[6]) : (values[5] || values[6])) ||
        ((flags & targetIdentity) == targetIdentity && values[6] < values[4]) ||
        ((flags & ApiContextReadTargetStable) && (flags & targetIdentity) != targetIdentity) ||
        ((flags & ApiContextReadRequestFlagsKnown) ? !values[8] : values[9] != 0) ||
        (values[11] && values[12] && values[12] < values[11]) ||
        values[13] < 1 || values[13] > 4 ||
        ((state == ApiContextReadOutputState::CallFailed) != !succeeded) ||
        (state != ApiContextReadOutputState::Known && values[10]) ||
        (state == ApiContextReadOutputState::NullOutput && values[8]) ||
        ((state == ApiContextReadOutputState::Known || state == ApiContextReadOutputState::UnreadableOutput) && !values[8])) return {};
    if (values[1] == 32 && (values[7] > UINT32_MAX || values[8] > UINT32_MAX)) return {};
    return ApiContextReadFieldsV1{values[0], values[1], values[2], values[3], values[4], values[5], values[6],
        values[7], values[8], values[9], values[10], values[11], values[12], state};
}
} // namespace Ksword::Evidence
