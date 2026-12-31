#pragma once

#include "../WinApiMonitorProtocol.h"
#include "../ApiMonitorCallStack.h"
#include <algorithm>
#include <array>
#include <optional>
#include <string_view>

namespace Ksword::Evidence {

// AATS1只保存两个原挂起调用的请求、原返回和安全取得的旧计数，不表示当前调度状态。
inline constexpr std::uint32_t kApiThreadSuspendMarker = 0x53555631u;
inline constexpr std::wstring_view kApiThreadSuspendPrefix = L"AATS1|";
enum ApiThreadSuspendFlag : std::uint64_t {
    ApiThreadSuspendActorIdentity = 1ull << 0,
    ApiThreadSuspendTargetIdentity = 1ull << 1,
    ApiThreadSuspendThreadIdentity = 1ull << 2,
    ApiThreadSuspendTargetStable = 1ull << 3,
};
enum class ApiThreadSuspendOutputState : std::uint64_t {
    NotObserved = 0,
    Known = 1,
    NullOutput = 2,
    UnreadableOutput = 3,
    CallFailed = 4,
};
struct ApiThreadSuspendFieldsV1 {
    std::uint64_t flags = 0; // 强身份与前后复核各有独立有效位。
    std::uint64_t pointerBits = 0; // 原输入指针ABI；计数固定为DWORD/ULONG。
    std::uint64_t actorCreationFileTime = 0;
    std::uint64_t targetPid = 0;
    std::uint64_t targetCreationFileTime = 0;
    std::uint64_t targetTid = 0;
    std::uint64_t targetThreadCreationFileTime = 0;
    std::uint64_t inputThreadHandle = 0; // 参数位模式，不是独立对象身份。
    std::uint64_t inputPreviousCountAddress = 0; // 仅NtSuspendThread有可选输出指针。
    std::uint64_t previousSuspendCount = 0; // 仅Known有效，零是合法旧计数。
    std::uint64_t enterQpc = 0;
    std::uint64_t returnQpc = 0;
    ApiThreadSuspendOutputState outputState = ApiThreadSuspendOutputState::NotObserved;
};
inline constexpr std::size_t kApiThreadSuspendValueCount = 13;
inline constexpr std::size_t kApiThreadSuspendTextLength = kApiThreadSuspendPrefix.size() +
    kApiThreadSuspendValueCount * 17 - 1;
static_assert(sizeof(ks::winapi_monitor::ApiMonitorEventPacket) == 1000);
static_assert(kApiThreadSuspendTextLength < ks::winapi_monitor::kStackTrailerStart);

// state由严格解码或本地观察器提供；返回稳定ASCII名称。
inline const char* ApiThreadSuspendOutputStateName(ApiThreadSuspendOutputState state) noexcept
{
    switch (state) {
    case ApiThreadSuspendOutputState::Known: return "known";
    case ApiThreadSuspendOutputState::NullOutput: return "null-output";
    case ApiThreadSuspendOutputState::UnreadableOutput: return "unreadable-output";
    case ApiThreadSuspendOutputState::CallFailed: return "call-failed";
    default: return "not-observed";
    }
}

// marker或前缀单独出现也算声明，坏声明不能退回普通线程摘要。
inline bool DeclaresApiThreadSuspend(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    return packet.coverageState == kApiThreadSuspendMarker ||
        std::equal(kApiThreadSuspendPrefix.begin(), kApiThreadSuspendPrefix.end(), packet.detailText);
}

// 原返回和调用栈仍由原包各自拥有；这里只覆盖互斥的结构化详情槽。
inline void StoreApiThreadSuspendFields(ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const ApiThreadSuspendFieldsV1& fields) noexcept
{
    const std::array<std::uint64_t, kApiThreadSuspendValueCount> values{
        fields.flags, fields.pointerBits, fields.actorCreationFileTime, fields.targetPid,
        fields.targetCreationFileTime, fields.targetTid, fields.targetThreadCreationFileTime,
        fields.inputThreadHandle, fields.inputPreviousCountAddress, fields.previousSuspendCount,
        fields.enterQpc, fields.returnQpc, static_cast<std::uint64_t>(fields.outputState)};
    std::fill(std::begin(packet.detailText), std::end(packet.detailText), L'\0');
    std::copy(kApiThreadSuspendPrefix.begin(), kApiThreadSuspendPrefix.end(), packet.detailText);
    std::size_t cursor = kApiThreadSuspendPrefix.size();
    constexpr wchar_t digits[] = L"0123456789abcdef";
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index) packet.detailText[cursor++] = L'|';
        for (unsigned digit = 0; digit < 16; ++digit) {
            packet.detailText[cursor++] = digits[(values[index] >> ((15 - digit) * 4)) & 15];
        }
    }
    packet.coverageState = kApiThreadSuspendMarker;
}

// 只在严格来源与原返回位核验之后使用；Win32的DWORD(-1)才表示失败。
inline bool ApiThreadSuspendSucceeded(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    const auto* end = std::find(std::begin(packet.apiName), std::end(packet.apiName), L'\0');
    if (end == std::end(packet.apiName)) return false;
    const auto api = std::wstring_view(packet.apiName, end - packet.apiName);
    return api == L"NtSuspendThread" ? packet.resultCode >= 0 :
        api == L"SuspendThread" && packet.hookAddress != UINT32_MAX;
}

// 完整原包、固定字段、原返回与独立输出状态都满足时才返回AATS1。
inline std::optional<ApiThreadSuspendFieldsV1> ReadApiThreadSuspendFields(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    namespace m = ks::winapi_monitor;
    if (packet.size != sizeof(packet) || packet.version != m::kProtocolVersion || !packet.pid || !packet.tid ||
        !packet.sessionIdentity || packet.eventKind != static_cast<std::uint32_t>(m::EventKind::ApiCall) ||
        packet.category != static_cast<std::uint32_t>(m::EventCategory::Thread) ||
        packet.hookKind != static_cast<std::uint32_t>(m::HookKind::Strong) ||
        packet.resultKind != static_cast<std::uint32_t>(m::EventResultKind::StatusCode) ||
        packet.snapshotIndex != m::kApiCallReturnValueMarker || packet.coverageState != kApiThreadSuspendMarker ||
        !std::equal(kApiThreadSuspendPrefix.begin(), kApiThreadSuspendPrefix.end(), packet.detailText) ||
        packet.detailText[kApiThreadSuspendTextLength] != L'\0') return {};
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
    const bool native = api == L"NtSuspendThread" && (moduleIs(L"ntdll") || moduleIs(L"ntdll.dll"));
    const bool win32 = api == L"SuspendThread" && (moduleIs(L"kernelbase") || moduleIs(L"kernelbase.dll") ||
        moduleIs(L"kernel32") || moduleIs(L"kernel32.dll"));
    if ((!native && !win32) || packet.hookAddress > UINT32_MAX ||
        (native && packet.hookAddress != static_cast<std::uint32_t>(packet.resultCode)) ||
        (win32 && packet.hookAddress != UINT32_MAX && packet.resultCode != 0)) return {};

    std::array<std::uint64_t, kApiThreadSuspendValueCount> values{};
    std::size_t cursor = kApiThreadSuspendPrefix.size();
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index && packet.detailText[cursor++] != L'|') return {};
        for (unsigned digit = 0; digit < 16; ++digit) {
            const wchar_t c = packet.detailText[cursor++];
            if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return {};
            values[index] = (values[index] << 4) | static_cast<std::uint64_t>(c <= L'9' ? c - L'0' : c - L'a' + 10);
        }
    }
    const auto flags = values[0];
    const auto state = static_cast<ApiThreadSuspendOutputState>(values[12]);
    const bool succeeded = ApiThreadSuspendSucceeded(packet);
    constexpr auto targetIdentity = ApiThreadSuspendTargetIdentity | ApiThreadSuspendThreadIdentity;
    if ((flags & ~15ull) || (values[1] != 32 && values[1] != 64) ||
        values[3] > UINT32_MAX || values[5] > UINT32_MAX || values[9] > UINT32_MAX ||
        ((flags & ApiThreadSuspendActorIdentity) ? !values[2] : values[2] != 0) ||
        ((flags & ApiThreadSuspendTargetIdentity) ? (!values[3] || !values[4]) : (values[3] || values[4])) ||
        ((flags & ApiThreadSuspendThreadIdentity) ? (!values[5] || !values[6]) : (values[5] || values[6])) ||
        ((flags & targetIdentity) == targetIdentity && values[6] < values[4]) ||
        ((flags & ApiThreadSuspendTargetStable) && (flags & targetIdentity) != targetIdentity) ||
        (values[10] && values[11] && values[11] < values[10]) || values[12] < 1 || values[12] > 4 ||
        ((state == ApiThreadSuspendOutputState::CallFailed) != !succeeded) ||
        (state != ApiThreadSuspendOutputState::Known && values[9])) return {};
    if (win32 && (values[8] || (succeeded &&
        (state != ApiThreadSuspendOutputState::Known || values[9] != packet.hookAddress)))) return {};
    if (native && ((state == ApiThreadSuspendOutputState::NullOutput && values[8]) ||
        ((state == ApiThreadSuspendOutputState::Known || state == ApiThreadSuspendOutputState::UnreadableOutput) &&
            !values[8]))) return {};
    if (values[1] == 32 && (values[7] > UINT32_MAX || values[8] > UINT32_MAX)) return {};
    return ApiThreadSuspendFieldsV1{values[0], values[1], values[2], values[3], values[4], values[5], values[6],
        values[7], values[8], values[9], values[10], values[11], state};
}
} // namespace Ksword::Evidence
