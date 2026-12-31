#pragma once

#include "ApiWriteMappingFields.h"
#include "EvidenceJson.h"
#include <array>
#include <algorithm>
#include <iterator>
#include <utility>

namespace Ksword::Evidence {

// AWC1 occupies only the 40 unused bytes after AMW1 and before KST1.
// The original AAIP1 text, AMW1 and stack trailer retain their exact layouts.
inline constexpr std::size_t kApiWriteContentOffset = kApiWriteMappingOffset * sizeof(wchar_t) + sizeof(ApiWriteMappingTrailerV1);
inline constexpr std::uint32_t kApiWriteContentMagic = 0x31435741u;
inline constexpr std::size_t kApiWriteContentLimit = 12;
enum class ApiWriteContentStatus : std::uint8_t {
    CallFailed = 1, LengthUnknown, IdentityUnknown, InvalidRange, Observed, ReadFailed, IdentityChanged
};
struct ApiWriteContentFieldsV1 {
    ApiWriteContentStatus status = ApiWriteContentStatus::LengthUnknown;
    std::uint8_t requested = 0, transferred = 0;
    std::uint32_t nativeError = 0;
    std::uint64_t observedQpc = 0, qpcFrequency = 0; // Completion of this read, never API completion or CPU fetch.
    std::array<std::uint8_t, kApiWriteContentLimit> bytes{};
    bool operator==(const ApiWriteContentFieldsV1&) const = default;
};
#pragma pack(push, 1)
struct ApiWriteContentTrailerV1 {
    std::uint32_t magic = kApiWriteContentMagic;
    std::uint8_t revision = 1, status = 0, requested = 0, transferred = 0;
    std::uint32_t nativeError = 0;
    std::uint64_t observedQpc = 0, qpcFrequency = 0;
    std::uint8_t bytes[kApiWriteContentLimit]{};
};
#pragma pack(pop)
static_assert(sizeof(ApiWriteContentTrailerV1) == 40);
static_assert(kApiWriteContentOffset + sizeof(ApiWriteContentTrailerV1) == ks::winapi_monitor::kStackTrailerStart * sizeof(wchar_t));

inline bool DeclaresApiWriteContent(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    if (packet.coverageState != 0x49505631u || packet.eventKind != static_cast<std::uint32_t>(ks::winapi_monitor::EventKind::ApiCall)) return false;
    std::uint32_t magic = 0;
    std::memcpy(&magic, reinterpret_cast<const unsigned char*>(packet.detailText) + kApiWriteContentOffset, sizeof(magic));
    return magic == kApiWriteContentMagic;
}
inline void StoreApiWriteContentFields(ks::winapi_monitor::ApiMonitorEventPacket& packet, const ApiWriteContentFieldsV1& f) noexcept
{
    ApiWriteContentTrailerV1 trailer;
    trailer.status = static_cast<std::uint8_t>(f.status);
    trailer.requested = f.requested;
    trailer.transferred = f.transferred;
    trailer.nativeError = f.nativeError;
    trailer.observedQpc = f.observedQpc;
    trailer.qpcFrequency = f.qpcFrequency;
    std::copy(f.bytes.begin(), f.bytes.end(), trailer.bytes);
    std::memcpy(reinterpret_cast<unsigned char*>(packet.detailText) + kApiWriteContentOffset, &trailer, sizeof(trailer));
}
// Layout validation only. AAIP1's reader additionally binds the outcome, identities and actual length.
inline std::optional<ApiWriteContentFieldsV1> ReadApiWriteContentExtension(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    if (!DeclaresApiWriteContent(packet)) return {};
    ApiWriteContentTrailerV1 t;
    std::memcpy(&t, reinterpret_cast<const unsigned char*>(packet.detailText) + kApiWriteContentOffset, sizeof(t));
    if (t.magic != kApiWriteContentMagic || t.revision != 1 || t.status < 1 || t.status > 7 ||
        t.requested > kApiWriteContentLimit || t.transferred > t.requested) return {};
    const bool attempted = t.status >= static_cast<std::uint8_t>(ApiWriteContentStatus::Observed);
    if ((!attempted && (t.requested || t.transferred || t.nativeError || t.observedQpc || t.qpcFrequency)) ||
        (attempted && !t.requested) || (t.status == static_cast<std::uint8_t>(ApiWriteContentStatus::Observed) &&
            (t.nativeError || t.transferred != t.requested))) return {};
    for (std::size_t i = t.transferred; i < kApiWriteContentLimit; ++i) if (t.bytes[i]) return {};
    ApiWriteContentFieldsV1 f;
    f.status = static_cast<ApiWriteContentStatus>(t.status);
    f.requested = t.requested;
    f.transferred = t.transferred;
    f.nativeError = t.nativeError;
    f.observedQpc = t.observedQpc;
    f.qpcFrequency = t.qpcFrequency;
    std::copy(std::begin(t.bytes), std::end(t.bytes), f.bytes.begin());
    return f;
}
inline JsonValue ApiWriteContentDocument(const ApiWriteContentFieldsV1& f)
{
    using V = JsonValue;
    const auto number = [](std::uint64_t v) { return V::makeString(std::to_string(v)); };
    JsonArray bytes;
    for (std::size_t i = 0; i < f.transferred; ++i) bytes.push_back(V::makeUInt(f.bytes[i]));
    const char* statuses[]{"invalid", "call-failed", "length-unknown", "identity-unknown", "invalid-range", "observed", "read-failed", "identity-changed"};
    return V::makeObject({{"revision", V::makeUInt(1)}, {"basis", V::makeString("post-write-target-rpm")},
        {"status", V::makeString(statuses[static_cast<unsigned>(f.status)])},
        {"requestedBytes", number(f.requested)}, {"transferredBytes", number(f.transferred)},
        {"nativeError", V::makeUInt(f.nativeError)}, {"bytes", V::makeArray(std::move(bytes))},
        {"observedQpc", f.observedQpc ? number(f.observedQpc) : V{}},
        {"qpcFrequency", f.qpcFrequency ? number(f.qpcFrequency) : V{}},
        {"captureLimit", V::makeUInt(kApiWriteContentLimit)}, {"inputBufferVerified", V::makeBool(false)}});
}
} // namespace Ksword::Evidence
