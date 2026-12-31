#include "ApiWriteMappingProjection.h"

namespace ks::cli::behavior_analysis {

// fields为同包严格解码的MW1；返回独立事实对象，不按当前地址空间补未知值。
Ksword::Evidence::JsonValue ApiWriteMappingJson(const Ksword::Evidence::ApiWriteMappingFieldsV1& fields)
{
    using namespace Ksword::Evidence;
    using V = JsonValue;
    // 64位地址/长度按既有归档惯例用十进制字符串，避免JSON数值精度丢失。
    const auto number = [](std::uint64_t value)
    {
        return V::makeString(std::to_string(value));
    };
    const bool observed = fields.observedBytes != 0; // 非空前缀才携带映射身份，零长度不假造MEM_IMAGE。
    const bool queryFailed = fields.status == ApiWriteMappingStatus::QueryFailed ||
        fields.status == ApiWriteMappingStatus::PrefixQueryFailed;
    const char* status = "unknown"; // 稳定机器状态名；不与API本身的成败混用。
    switch (fields.status) {
    case ApiWriteMappingStatus::CallFailed: status = "call-failed"; break;
    case ApiWriteMappingStatus::LengthUnknown: status = "length-unknown"; break;
    case ApiWriteMappingStatus::IdentityUnknown: status = "identity-unknown"; break;
    case ApiWriteMappingStatus::InvalidRange: status = "invalid-range"; break;
    case ApiWriteMappingStatus::QueryFailed: status = "query-failed"; break;
    case ApiWriteMappingStatus::Prefix: status = "mapping-boundary-prefix"; break;
    case ApiWriteMappingStatus::Complete: status = "complete"; break;
    case ApiWriteMappingStatus::PrefixQueryFailed: status = "prefix-query-failed"; break;
    }
    // 映像COW后仍照录MEM_IMAGE；内容是否变化及是否执行均没有从映射查询中取得。
    return V::makeObject({{"schema", V::makeString("api-write-mapping-v1")},
        {"status", V::makeString(status)}, {"statusCode", V::makeUInt(static_cast<std::uint64_t>(fields.status))},
        {"observedPrefixBytes", observed || fields.status == ApiWriteMappingStatus::Complete ? number(fields.observedBytes) : V::makeNull()},
        {"type", observed ? number(fields.type) : V::makeNull()},
        {"state", observed ? number(fields.state) : V::makeNull()},
        {"allocationBase", observed ? number(fields.allocationBase) : V::makeNull()},
        {"queryError", queryFailed ? V::makeUInt(fields.queryError) : V::makeNull()}});
}

// packet为原归档包；输出沿既有CLI JSON外壳，无有效MW1时返回null。
Json ApiWriteMappingCliJson(const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    const auto fields = Ksword::Evidence::ReadApiWriteMappingFields(packet); // 只消费同一归档原包。
    if (!fields) {
        return {};
    }
    const auto serialized = Ksword::Evidence::WriteJson(ApiWriteMappingJson(*fields)); // 已生成的ASCII键与值。
    return {std::wstring(serialized.begin(), serialized.end()), L"AAIP1/MW1"};
}

} // namespace ks::cli::behavior_analysis
