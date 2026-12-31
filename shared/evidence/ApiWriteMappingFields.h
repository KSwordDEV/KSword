#pragma once

#include "../WinApiMonitorProtocol.h"

#include "../ApiMonitorCallStack.h"

#include <cstring>
#include <optional>

namespace Ksword::Evidence {

// 沿用同包NUL后的版本尾记模式；原AAIP1文本不变，MW1只占原文与KST1之间的空闲区。
inline constexpr std::size_t kApiWriteMappingOffset = 244;
inline constexpr std::uint32_t kApiWriteMappingMagic = 0x31574d41u; // AMW1，独立于调用栈尾记。

enum class ApiWriteMappingStatus : std::uint64_t {
    CallFailed = 1, LengthUnknown, IdentityUnknown, InvalidRange,
    QueryFailed, Prefix, Complete, PrefixQueryFailed
};

struct ApiWriteMappingFieldsV1 {
    ApiWriteMappingStatus status = ApiWriteMappingStatus::LengthUnknown;
    std::uint64_t type = 0; // VirtualQueryEx原Type；COW映像仍为MEM_IMAGE，不能改称MEM_PRIVATE。
    std::uint64_t state = 0; // 同次原State。
    std::uint64_t allocationBase = 0; // 同次原AllocationBase，不按读端当前映像回填。
    std::uint64_t observedBytes = 0; // 实际完成范围中同一映射类型/分配基址的已观察前缀。
    std::uint64_t queryError = 0; // 查询失败的Win32错误；其它状态为零。
};

struct ApiWriteMappingTrailerV1 {
    std::uint32_t magic = kApiWriteMappingMagic; // 尾记存在标志，旧包空闲区没有此值。
    std::uint16_t version = 1; // 独立映射观察版本。
    std::uint16_t size = 40; // 固定布局字节数，不扩展1000B原包。
    std::uint32_t status = 0; // 上方明确查询状态。
    std::uint32_t type = 0; // 原DWORD内存类型。
    std::uint32_t state = 0; // 原DWORD内存状态。
    std::uint32_t queryError = 0; // 原DWORD查询错误。
    std::uint64_t allocationBase = 0; // 原句柄查询的分配基址。
    std::uint64_t observedBytes = 0; // 同映射身份实际完成前缀长度。
};
static_assert(sizeof(ApiWriteMappingTrailerV1) == 40);
static_assert(kApiWriteMappingOffset * sizeof(wchar_t) + sizeof(ApiWriteMappingTrailerV1) <=
    ks::winapi_monitor::kStackTrailerStart * sizeof(wchar_t));

// fields为源端同次查询结果；仅复制固定尾记，保留原AAIP1文本及KST1栈地址。
inline void StoreApiWriteMappingFields(ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const ApiWriteMappingFieldsV1& fields) noexcept
{
    ApiWriteMappingTrailerV1 trailer; // 对齐的本地结构，避免直接解引用包内未对齐位置。
    trailer.status = static_cast<std::uint32_t>(fields.status);
    trailer.type = static_cast<std::uint32_t>(fields.type);
    trailer.state = static_cast<std::uint32_t>(fields.state);
    trailer.queryError = static_cast<std::uint32_t>(fields.queryError);
    trailer.allocationBase = fields.allocationBase;
    trailer.observedBytes = fields.observedBytes;
    std::memcpy(packet.detailText + kApiWriteMappingOffset, &trailer, sizeof(trailer));
}

// 只解码尾段布局；调用者还须核验AAIP1原字段、API返回及完成范围的一致性。
inline std::optional<ApiWriteMappingFieldsV1> ReadApiWriteMappingExtension(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    if (packet.detailText[kApiWriteMappingOffset - 1] != L'\0') {
        return std::nullopt;
    }
    ApiWriteMappingTrailerV1 trailer; // 先复制固定大小，再核验标志和版本；旧空白尾部保持未采。
    std::memcpy(&trailer, packet.detailText + kApiWriteMappingOffset, sizeof(trailer));
    if (trailer.magic != kApiWriteMappingMagic || trailer.version != 1 || trailer.size != sizeof(trailer) ||
        trailer.status < 1 || trailer.status > 8) {
        return std::nullopt;
    }
    return ApiWriteMappingFieldsV1{static_cast<ApiWriteMappingStatus>(trailer.status),
        trailer.type, trailer.state, trailer.allocationBase, trailer.observedBytes, trailer.queryError};
}

} // namespace Ksword::Evidence
