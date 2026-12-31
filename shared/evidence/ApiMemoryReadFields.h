#pragma once

#include "../WinApiMonitorProtocol.h"
#include "../ApiMonitorCallStack.h"

#include <algorithm>
#include <array>
#include <optional>
#include <string_view>

namespace Ksword::Evidence {

// AAMR1 records the caller's read request and independently queried process identity.
// It occupies the original packet detail slot; it never grants a destination owner.
inline constexpr std::uint32_t kApiMemoryReadMarker = 0x4d525631u;
inline constexpr std::wstring_view kApiMemoryReadPrefix = L"AAMR1|";
enum ApiMemoryReadFlag : std::uint64_t {
    ApiMemoryReadActorIdentity = 1ull << 0,
    ApiMemoryReadTargetIdentity = 1ull << 1,
    ApiMemoryReadTargetStable = 1ull << 2,
};
enum class ApiMemoryReadLengthState : std::uint64_t {
    NotObserved = 0,
    Known = 1,
    NullOutput = 2,
    UnreadableOutput = 3,
    ExceedsRequest = 4,
    CallFailed = 5,
};
struct ApiMemoryReadFieldsV1 {
    std::uint64_t flags = 0;
    std::uint64_t pointerBits = 0;
    std::uint64_t actorCreationFileTime = 0;
    std::uint64_t targetPid = 0;
    std::uint64_t targetCreationFileTime = 0;
    std::uint64_t address = 0; // Original remote address, including invalid requests.
    std::uint64_t buffer = 0; // Original local destination pointer; never dereferenced by observation.
    std::uint64_t requestedBytes = 0;
    std::uint64_t completedBytes = 0; // Meaningful only when lengthState == Known.
    std::uint64_t inputProcessHandle = 0;
    std::uint64_t enterQpc = 0;
    std::uint64_t returnQpc = 0;
    ApiMemoryReadLengthState lengthState = ApiMemoryReadLengthState::NotObserved;
};
inline constexpr std::size_t kApiMemoryReadValueCount = 13;
inline constexpr std::size_t kApiMemoryReadTextLength = kApiMemoryReadPrefix.size() +
    kApiMemoryReadValueCount * 17 - 1;
static_assert(sizeof(ks::winapi_monitor::ApiMonitorEventPacket) == 1000);
static_assert(kApiMemoryReadTextLength < ks::winapi_monitor::kStackTrailerStart);

inline const char* ApiMemoryReadLengthStateName(ApiMemoryReadLengthState state) noexcept
{
    switch (state) {
    case ApiMemoryReadLengthState::Known: return "known";
    case ApiMemoryReadLengthState::NullOutput: return "null-output";
    case ApiMemoryReadLengthState::UnreadableOutput: return "unreadable-output";
    case ApiMemoryReadLengthState::ExceedsRequest: return "exceeds-request";
    case ApiMemoryReadLengthState::CallFailed: return "call-failed";
    default: return "not-observed";
    }
}

inline bool DeclaresApiMemoryRead(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    return packet.coverageState == kApiMemoryReadMarker ||
        std::equal(kApiMemoryReadPrefix.begin(), kApiMemoryReadPrefix.end(), packet.detailText);
}

// Pack only the supplied observation, preserving the original return, session and clocks.
inline void StoreApiMemoryReadFields(ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const ApiMemoryReadFieldsV1& fields) noexcept
{
    const std::array<std::uint64_t, kApiMemoryReadValueCount> values{
        fields.flags, fields.pointerBits, fields.actorCreationFileTime, fields.targetPid,
        fields.targetCreationFileTime, fields.address, fields.buffer, fields.requestedBytes,
        fields.completedBytes, fields.inputProcessHandle, fields.enterQpc, fields.returnQpc,
        static_cast<std::uint64_t>(fields.lengthState)};
    std::fill(std::begin(packet.detailText), std::end(packet.detailText), L'\0');
    std::copy(kApiMemoryReadPrefix.begin(), kApiMemoryReadPrefix.end(), packet.detailText);
    std::size_t cursor = kApiMemoryReadPrefix.size();
    constexpr wchar_t digits[] = L"0123456789abcdef";
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index) packet.detailText[cursor++] = L'|';
        for (unsigned digit = 0; digit < 16; ++digit) {
            packet.detailText[cursor++] = digits[(values[index] >> ((15 - digit) * 4)) & 15];
        }
    }
    packet.coverageState = kApiMemoryReadMarker;
}

// The caller uses this only after exact API/module and return validation below.
inline bool ApiMemoryReadSucceeded(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    const auto* end = std::find(std::begin(packet.apiName), std::end(packet.apiName), L'\0');
    if (end == std::end(packet.apiName)) return false;
    const auto api = std::wstring_view(packet.apiName, end - packet.apiName);
    return api == L"NtReadVirtualMemory" ? packet.resultCode >= 0 :
        api == L"ReadProcessMemory" && packet.hookAddress != 0;
}

// Invalid declared observations remain corrupt; a handle or textual summary is not identity.
inline std::optional<ApiMemoryReadFieldsV1> ReadApiMemoryReadFields(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    namespace m = ks::winapi_monitor;
    if (packet.size != sizeof(packet) || packet.version != m::kProtocolVersion || !packet.pid || !packet.tid ||
        !packet.sessionIdentity || packet.eventKind != static_cast<std::uint32_t>(m::EventKind::ApiCall) ||
        packet.category != static_cast<std::uint32_t>(m::EventCategory::Memory) ||
        packet.hookKind != static_cast<std::uint32_t>(m::HookKind::Strong) ||
        packet.resultKind != static_cast<std::uint32_t>(m::EventResultKind::StatusCode) ||
        packet.snapshotIndex != m::kApiCallReturnValueMarker || packet.coverageState != kApiMemoryReadMarker ||
        !std::equal(kApiMemoryReadPrefix.begin(), kApiMemoryReadPrefix.end(), packet.detailText) ||
        packet.detailText[kApiMemoryReadTextLength] != L'\0') return {};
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
    const bool native = api == L"NtReadVirtualMemory" && (moduleIs(L"ntdll") || moduleIs(L"ntdll.dll"));
    const bool win32 = api == L"ReadProcessMemory" && (moduleIs(L"kernelbase") || moduleIs(L"kernelbase.dll") ||
        moduleIs(L"kernel32") || moduleIs(L"kernel32.dll"));
    if ((!native && !win32) || packet.hookAddress > UINT32_MAX ||
        (native && packet.hookAddress != static_cast<std::uint32_t>(packet.resultCode)) ||
        (win32 && packet.hookAddress && packet.resultCode != 0)) return {};

    std::array<std::uint64_t, kApiMemoryReadValueCount> values{};
    std::size_t cursor = kApiMemoryReadPrefix.size();
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index && packet.detailText[cursor++] != L'|') return {};
        for (unsigned digit = 0; digit < 16; ++digit) {
            const wchar_t c = packet.detailText[cursor++];
            if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return {};
            values[index] = (values[index] << 4) | static_cast<std::uint64_t>(c <= L'9' ? c - L'0' : c - L'a' + 10);
        }
    }
    const auto flags = values[0];
    const bool succeeded = native ? packet.resultCode >= 0 : packet.hookAddress != 0;
    const auto length = static_cast<ApiMemoryReadLengthState>(values[12]);
    if ((flags & ~7ull) || (values[1] != 32 && values[1] != 64) || values[3] > UINT32_MAX ||
        ((flags & ApiMemoryReadActorIdentity) ? !values[2] : values[2] != 0) ||
        ((flags & ApiMemoryReadTargetIdentity) ? (!values[3] || !values[4]) : (values[3] || values[4])) ||
        ((flags & ApiMemoryReadTargetStable) && !(flags & ApiMemoryReadTargetIdentity)) ||
        (values[10] && values[11] && values[11] < values[10]) ||
        values[12] < 1 || values[12] > 5 ||
        ((length == ApiMemoryReadLengthState::CallFailed) != !succeeded) ||
        (length == ApiMemoryReadLengthState::Known ? values[8] > values[7] : values[8] != 0)) return {};
    if (values[1] == 32 && (values[5] > UINT32_MAX || values[6] > UINT32_MAX || values[7] > UINT32_MAX ||
        values[8] > UINT32_MAX || values[9] > UINT32_MAX)) return {};
    return ApiMemoryReadFieldsV1{values[0], values[1], values[2], values[3], values[4], values[5], values[6],
        values[7], values[8], values[9], values[10], values[11], length};
}
} // namespace Ksword::Evidence
