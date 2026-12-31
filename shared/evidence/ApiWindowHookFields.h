#pragma once
#include "../WinApiMonitorProtocol.h"
#include "EvidenceJson.h"
#include <algorithm>
#include <array>
#include <optional>
#include <string_view>

namespace Ksword::Evidence {
// AAWH1 is the original User32 return, not a callback or execution notification.
inline constexpr std::uint32_t kApiWindowHookMarker = 0x31485741;
inline constexpr std::wstring_view kApiWindowHookPrefix = L"AAWH1|";
enum ApiWindowHookFlag : std::uint64_t {
    WindowHookActor = 1, WindowHookProcess = 2, WindowHookThread = 4,
    WindowHookStable = 8, WindowHookModule = 16, WindowHookAmd64 = 32,
    WindowHookWaitingAccepted = 64
};
struct ApiWindowHookFieldsV1 {
    std::uint64_t flags = 0, actorCreationFileTime = 0;
    std::uint64_t targetPid = 0, targetCreationFileTime = 0;
    std::uint64_t targetTid = 0, targetThreadCreationFileTime = 0; // targetTid also retains the input DWORD when identity is unavailable.
    std::uint64_t hookId = 0, sourceModule = 0, sourceProcedure = 0, rva = 0;
    std::uint64_t enterQpc = 0, returnQpc = 0;
    std::uint64_t hookHandle = 0, registrationOperationId = 0, observationError = 0;
    std::uint64_t originalLastError = 0;
    std::array<char, 65> imageSha256{}; // 原源DLL文件散列；目的端必须独立核验同一散列。
};
inline constexpr std::uint64_t kWindowHookIdentity = WindowHookActor | WindowHookProcess | WindowHookThread | WindowHookStable;
inline constexpr std::uint64_t kWindowHookExecution = kWindowHookIdentity | WindowHookModule | WindowHookAmd64 | WindowHookWaitingAccepted;
inline bool SupportedWindowHook(std::uint64_t id) noexcept { return id == 3 || id == 4 || id == 12; }
inline JsonValue ApiWindowHookSourceDocument(const ApiWindowHookFieldsV1& f)
{
    using V = JsonValue;
    const auto number = [](std::uint64_t value) { return V::makeString(std::to_string(value)); };
    const auto valid = [&](std::uint64_t flag, std::uint64_t value) { return f.flags & flag ? number(value) : V{}; };
    return V::makeObject({{"revision", V::makeUInt(1)}, {"flags", number(f.flags)},
        {"actorCreationFileTime", valid(WindowHookActor, f.actorCreationFileTime)},
        {"targetPid", f.flags & WindowHookProcess ? V::makeUInt(f.targetPid) : V{}},
        {"targetCreationFileTime", valid(WindowHookProcess, f.targetCreationFileTime)},
        {"targetTid", f.flags & WindowHookThread ? V::makeUInt(f.targetTid) : V{}},
        {"inputThreadId", V::makeUInt(f.targetTid)},
        {"targetThreadCreationFileTime", valid(WindowHookThread, f.targetThreadCreationFileTime)},
        {"hookId", V::makeUInt(f.hookId)}, {"sourceModule", number(f.sourceModule)},
        {"sourceProcedure", number(f.sourceProcedure)}, {"rva", valid(WindowHookModule, f.rva)},
        {"imageSha256", f.flags & WindowHookModule ? V::makeString(std::string(f.imageSha256.data(), 64)) : V{}},
        {"enterQpc", number(f.enterQpc)}, {"returnQpc", number(f.returnQpc)}, {"hookHandle", number(f.hookHandle)},
        {"registrationOperationId", number(f.registrationOperationId)}, {"observationError", V::makeUInt(f.observationError)},
        {"originalLastError", V::makeUInt(f.originalLastError)},
        {"waitingAccepted", V::makeBool((f.flags & WindowHookWaitingAccepted) != 0)},
        {"targetAddress", V{}}, {"callbackCompleted", V{}}});
}
inline constexpr std::size_t kWindowHookValueCount = 16;
inline constexpr std::size_t kWindowHookTextLength = kApiWindowHookPrefix.size() + 17 * kWindowHookValueCount - 1 - 24 + 65;
static_assert(kWindowHookTextLength < ks::winapi_monitor::kMaxDetailChars);
inline void StoreApiWindowHookFields(ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const ApiWindowHookFieldsV1& f) noexcept
{
    const std::array<std::uint64_t, kWindowHookValueCount> values{f.flags, f.actorCreationFileTime,
        f.targetPid, f.targetCreationFileTime, f.targetTid, f.targetThreadCreationFileTime,
        f.hookId, f.sourceModule, f.sourceProcedure, f.rva, f.enterQpc, f.returnQpc,
        f.hookHandle, f.registrationOperationId, f.observationError, f.originalLastError};
    std::fill(std::begin(packet.detailText), std::end(packet.detailText), L'\0');
    std::copy(kApiWindowHookPrefix.begin(), kApiWindowHookPrefix.end(), packet.detailText);
    auto cursor = kApiWindowHookPrefix.size();
    constexpr wchar_t digits[] = L"0123456789abcdef";
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i) packet.detailText[cursor++] = L'|';
        const unsigned width = i == 6 || i == 14 || i == 15 ? 8 : 16;
        for (unsigned d = 0; d != width; ++d) packet.detailText[cursor++] = digits[(values[i] >> (4 * (width - 1 - d))) & 15];
    }
    packet.detailText[cursor++] = L'|';
    for (unsigned i = 0; i != 64; ++i) packet.detailText[cursor++] = f.imageSha256[i] ? f.imageSha256[i] : L'0';
    packet.coverageState = kApiWindowHookMarker;
}
inline std::optional<ApiWindowHookFieldsV1> ReadApiWindowHookFields(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    namespace m = ks::winapi_monitor;
    if (packet.size != sizeof(packet) || packet.version != m::kProtocolVersion ||
        packet.category != static_cast<std::uint32_t>(m::EventCategory::Window) ||
        packet.eventKind != static_cast<std::uint32_t>(m::EventKind::ApiCall) ||
        packet.snapshotIndex != m::kApiCallReturnValueMarker || packet.coverageState != kApiWindowHookMarker ||
        packet.resultKind != static_cast<std::uint32_t>(m::EventResultKind::StatusCode) ||
        !packet.pid || !packet.sessionIdentity || !packet.operationId ||
        !std::equal(kApiWindowHookPrefix.begin(), kApiWindowHookPrefix.end(), packet.detailText) ||
        packet.detailText[kWindowHookTextLength]) return {};
    const auto text = [](const auto& value) -> std::wstring_view {
        const auto end = std::find(std::begin(value), std::end(value), L'\0');
        return end == std::end(value) ? std::wstring_view{} : std::wstring_view(value, end - value);
    };
    const auto module = text(packet.moduleName);
    if (!((module.size() == 6 && !_wcsnicmp(module.data(), L"user32", 6)) ||
        (module.size() == 10 && !_wcsnicmp(module.data(), L"user32.dll", 10)))) return {};
    const auto api = text(packet.apiName);
    const bool remove = api == L"UnhookWindowsHookEx";
    if (!remove && api != L"SetWindowsHookExW" && api != L"SetWindowsHookExA") return {};
    std::array<std::uint64_t, kWindowHookValueCount> v{};
    auto cursor = kApiWindowHookPrefix.size();
    for (std::size_t i = 0; i != v.size(); ++i) {
        if (i && packet.detailText[cursor++] != L'|') return {};
        const unsigned width = i == 6 || i == 14 || i == 15 ? 8 : 16;
        for (unsigned d = 0; d != width; ++d) {
            const auto c = packet.detailText[cursor++];
            if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return {};
            v[i] = (v[i] << 4) | (c <= L'9' ? c - L'0' : c - L'a' + 10);
        }
    }
    if (packet.detailText[cursor++] != L'|') return {};
    std::array<char, 65> hash{};
    bool nonzeroHash = false;
    for (unsigned i = 0; i != 64; ++i) {
        const auto c = packet.detailText[cursor++];
        if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return {};
        hash[i] = static_cast<char>(c);
        nonzeroHash = nonzeroHash || c != L'0';
    }
    if ((v[0] & ~127ull) || v[2] > UINT32_MAX || v[4] > UINT32_MAX || v[6] > UINT32_MAX ||
        v[9] > UINT32_MAX || v[14] > UINT32_MAX || v[15] > UINT32_MAX || !v[10] || v[11] < v[10] ||
        ((v[0] & WindowHookActor) ? !v[1] : v[1] != 0) ||
        ((v[0] & WindowHookProcess) ? (!v[2] || !v[3]) : (v[2] || v[3])) ||
        ((v[0] & WindowHookThread) ? (!v[4] || !v[5]) : v[5] != 0) ||
        ((v[0] & WindowHookStable) && (v[0] & 7) != 7) ||
        ((v[0] & WindowHookModule) ? !nonzeroHash : nonzeroHash) ||
        ((v[0] & WindowHookWaitingAccepted) && ((v[0] & 55) != 55 || !SupportedWindowHook(v[6]))) ||
        ((v[0] & WindowHookModule) && (!v[7] || !v[8] || v[8] < v[7] || v[8] - v[7] != v[9])) ||
        (!remove && (v[12] != packet.hookAddress || v[13] != packet.operationId)) ||
        (packet.hookAddress && packet.resultCode) ||
        (!packet.hookAddress && packet.resultCode != static_cast<std::int32_t>(v[15]))) return {};
    return ApiWindowHookFieldsV1{v[0],v[1],v[2],v[3],v[4],v[5],v[6],v[7],v[8],v[9],v[10],v[11],v[12],v[13],v[14],v[15],hash};
}
} // namespace Ksword::Evidence
