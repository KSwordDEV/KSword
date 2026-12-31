#pragma once
#include "../WinApiMonitorProtocol.h"
#include <algorithm>
#include <array>
#include <cstdint>
#include <iterator>
#include <optional>
#include <string_view>

namespace Ksword::Evidence {
// AACB1只证明原wrapper即将调用用户callback；真实取指、NX回执及范围发布分别由原owner证明。
inline constexpr std::uint32_t kApiCallbackEntryFieldsMarker = 0x43425631u;
inline constexpr std::wstring_view kApiCallbackEntryFieldsPrefix = L"AACB1|";

enum class ApiCallbackEntryMechanism : std::uint64_t {
    ThreadpoolWork = 1, ThreadpoolSimple = 2, ThreadpoolTimer = 3,
    ThreadpoolWait = 4, ThreadpoolIo = 5,
    VectoredException = 6, VectoredContinue = 7, FiberFirstEntry = 8,
    LegacyWork = 9, LegacyWait = 10, LegacyTimer = 11,
};

struct ApiCallbackEntryFieldsV1 {
    ApiCallbackEntryMechanism mechanism = ApiCallbackEntryMechanism::ThreadpoolWork;
    std::uint64_t architecture = 0; // 原Agent ABI，32或64，不按读档者ABI解释地址。
    std::uint64_t currentPid = 0, currentProcessCreationFileTime = 0;
    std::uint64_t currentTid = 0, currentThreadCreationFileTime = 0;
    std::uint64_t callbackAddress = 0; // 原用户callback，不是注册API或Agent thunk地址。
    std::uint64_t requestedUtc = 0, enterQpc = 0, operationId = 0; // 本次pre-entry的独立时点与编号。
    std::uint64_t registrationOperationId = 0, registrationUtc = 0, instanceId = 0;
    std::uint64_t registrationSessionIdentity = 0; // 必须仍为当前包会话；旧注册不迁入新会话。
    std::uint64_t registeringPid = 0, registeringProcessCreationFileTime = 0;
    std::uint64_t registeringTid = 0, registeringThreadCreationFileTime = 0;
};

inline constexpr std::size_t kApiCallbackEntryValueCount = 18;
inline constexpr std::size_t kApiCallbackEntryTextLength =
    kApiCallbackEntryFieldsPrefix.size() + kApiCallbackEntryValueCount * 17 - 1;
static_assert(kApiCallbackEntryTextLength < ks::winapi_monitor::kMaxDetailChars);

namespace ApiCallbackEntryDetail {
template<std::size_t N>
inline std::wstring_view Text(const wchar_t (&value)[N]) noexcept
{
    const auto end = std::find(std::begin(value), std::end(value), L'\0');
    return end == std::end(value) ? std::wstring_view{} :
        std::wstring_view(value, static_cast<std::size_t>(end - std::begin(value)));
}

inline bool Envelope(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    namespace m = ks::winapi_monitor;
    return packet.size == sizeof(packet) && packet.version == m::kProtocolVersion &&
        packet.eventKind == static_cast<std::uint32_t>(m::EventKind::ApiCall) &&
        packet.category == static_cast<std::uint32_t>(m::EventCategory::Thread) &&
        packet.hookKind == static_cast<std::uint32_t>(m::HookKind::Strong) &&
        packet.resultKind == static_cast<std::uint32_t>(m::EventResultKind::EntryOnly) &&
        packet.resultCode == 0 && packet.apiId == 0 && packet.snapshotIndex == 0 && packet.snapshotCount == 0 &&
        packet.snapshotRevision == 0 && packet.hookAddress == 0 &&
        Text(packet.moduleName) == L"BehaviorAnalysis" && Text(packet.apiName) == L"CallbackPreEntry";
}

inline bool Fields(const ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const ApiCallbackEntryFieldsV1& fields) noexcept
{
    const auto mechanism = static_cast<std::uint64_t>(fields.mechanism);
    if (mechanism < static_cast<std::uint64_t>(ApiCallbackEntryMechanism::ThreadpoolWork) ||
        mechanism > static_cast<std::uint64_t>(ApiCallbackEntryMechanism::LegacyTimer) ||
        (fields.architecture != 32 && fields.architecture != 64) ||
        !fields.currentPid || fields.currentPid >= UINT32_MAX || fields.currentPid != packet.pid ||
        !fields.currentTid || fields.currentTid >= UINT32_MAX || fields.currentTid != packet.tid ||
        !fields.currentProcessCreationFileTime || !fields.currentThreadCreationFileTime ||
        fields.currentThreadCreationFileTime < fields.currentProcessCreationFileTime ||
        !fields.callbackAddress || (fields.architecture == 32 && fields.callbackAddress > UINT32_MAX) ||
        !fields.operationId || fields.operationId != packet.operationId ||
        !fields.registrationOperationId || fields.operationId == fields.registrationOperationId ||
        !fields.instanceId || !fields.registrationSessionIdentity ||
        fields.registrationSessionIdentity != packet.sessionIdentity) {
        return false;
    }
    // 注册源与进入源属于同一强进程，线程可不同；注册者退出不抹去原已冻结身份。
    if (fields.registeringPid != fields.currentPid ||
        fields.registeringProcessCreationFileTime != fields.currentProcessCreationFileTime ||
        !fields.registeringTid || fields.registeringTid >= UINT32_MAX ||
        !fields.registeringThreadCreationFileTime ||
        fields.registeringThreadCreationFileTime < fields.registeringProcessCreationFileTime) {
        return false;
    }
    // 两个UTC均由各原入口冻结；新线程可晚于注册创建，不能用注册UTC核新线程代次。
    return fields.registrationUtc >= fields.registeringThreadCreationFileTime &&
        fields.requestedUtc >= fields.currentThreadCreationFileTime &&
        fields.registrationUtc <= fields.requestedUtc && packet.timestamp100ns >= fields.requestedUtc;
}
} // namespace ApiCallbackEntryDetail

// 调用方先填当前会话、API目录身份及EntryOnly包头；失败不修改包，不查询当前线程或新建队列。
inline bool StoreApiCallbackEntryFields(ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const ApiCallbackEntryFieldsV1& fields) noexcept
{
    if (!ApiCallbackEntryDetail::Envelope(packet) ||
        (packet.coverageState != 0 && packet.coverageState != kApiCallbackEntryFieldsMarker) ||
        !ApiCallbackEntryDetail::Fields(packet, fields)) return false;
    const std::array<std::uint64_t, kApiCallbackEntryValueCount> values{
        static_cast<std::uint64_t>(fields.mechanism), fields.architecture,
        fields.currentPid, fields.currentProcessCreationFileTime,
        fields.currentTid, fields.currentThreadCreationFileTime, fields.callbackAddress,
        fields.requestedUtc, fields.enterQpc, fields.operationId,
        fields.registrationOperationId, fields.registrationUtc, fields.instanceId,
        fields.registrationSessionIdentity, fields.registeringPid,
        fields.registeringProcessCreationFileTime, fields.registeringTid,
        fields.registeringThreadCreationFileTime,
    };
    std::fill(std::begin(packet.detailText), std::end(packet.detailText), L'\0');
    std::copy(kApiCallbackEntryFieldsPrefix.begin(), kApiCallbackEntryFieldsPrefix.end(), packet.detailText);
    constexpr wchar_t digits[] = L"0123456789abcdef";
    std::size_t cursor = kApiCallbackEntryFieldsPrefix.size();
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i) packet.detailText[cursor++] = L'|';
        for (unsigned digit = 0; digit < 16; ++digit)
            packet.detailText[cursor++] = digits[(values[i] >> ((15 - digit) * 4)) & 15];
    }
    packet.coverageState = kApiCallbackEntryFieldsMarker;
    return true;
}

// 精确长度及小写hex；正文后的独立栈尾部不当成字段。包内自洽不替代来源认证或执行事实。
inline std::optional<ApiCallbackEntryFieldsV1> ReadApiCallbackEntryFields(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    if (!ApiCallbackEntryDetail::Envelope(packet) ||
        packet.coverageState != kApiCallbackEntryFieldsMarker ||
        !std::equal(kApiCallbackEntryFieldsPrefix.begin(), kApiCallbackEntryFieldsPrefix.end(), packet.detailText) ||
        packet.detailText[kApiCallbackEntryTextLength] != L'\0') return std::nullopt;
    std::array<std::uint64_t, kApiCallbackEntryValueCount> values{};
    std::size_t cursor = kApiCallbackEntryFieldsPrefix.size();
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i && packet.detailText[cursor++] != L'|') return std::nullopt;
        for (unsigned digit = 0; digit < 16; ++digit) {
            const auto value = packet.detailText[cursor++];
            if (!((value >= L'0' && value <= L'9') || (value >= L'a' && value <= L'f')))
                return std::nullopt;
            values[i] = (values[i] << 4) | static_cast<std::uint64_t>(
                value <= L'9' ? value - L'0' : value - L'a' + 10);
        }
    }
    const ApiCallbackEntryFieldsV1 fields{
        static_cast<ApiCallbackEntryMechanism>(values[0]), values[1], values[2], values[3],
        values[4], values[5], values[6], values[7], values[8], values[9], values[10],
        values[11], values[12], values[13], values[14], values[15], values[16], values[17],
    };
    return ApiCallbackEntryDetail::Fields(packet, fields) ? std::optional{fields} : std::nullopt;
}
} // namespace Ksword::Evidence
