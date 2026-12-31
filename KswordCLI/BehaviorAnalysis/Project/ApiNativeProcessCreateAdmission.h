#pragma once

// ANPC1来源关联只缓存已认证管道交来的原值，不持有控制对象或改变既有设防流程。
#include "../../../shared/ApiTransferHandoffProtocol.h"
#include "../../../shared/evidence/ApiNativeProcessCreateProjection.h"

#include <map>
#include <string>
#include <tuple>

namespace Ksword::BehaviorAnalysis {

// Local log only. The packet has already reached the native-create observer.
// These two points do not measure transport arrival or admission control.
struct ApiNativeProcessCreateTiming {
    std::uint64_t frequency = 0;
    std::uint64_t observerEnteredQpc = 0;
    std::uint64_t observerEnteredUtc100ns = 0;
    std::uint64_t observationProcessingQpc = 0;
};

// 一条原生创建返回观察；API成功、请求匹配和目标执行是分别成立的事实。
struct ApiNativeProcessCreateObservation {
    Evidence::ApiNativeProcessCreateFieldsV1 fields{}; // 严格同包读取的完整ANPC1原值。
    std::uint64_t sourceSession = 0; // 已认证来源对应的非零采集会话，不从kind7补造。
    bool conflict = false; // 同键合法原值或会话冲突后永久保持，重复原包不能解除。
    std::uint64_t reportTimestamp100ns = 0;
    ApiNativeProcessCreateTiming timing{};
};

// 由原worker串行拥有；只增加已观察历史，不另起采集、等待、清理或准入任务。
class ApiNativeProcessCreateAdmissions final {
public:
    // 输入完整原包、已认证来源PID/创建代次及非零会话；成功插入或幂等重发返回true。
    // 非法包不插入；合法同键矛盾永久标冲突并返回false。分配/容量异常交原worker处理。
    bool Observe(const ks::winapi_monitor::ApiMonitorEventPacket& packet,
        std::uint32_t sourcePid, std::uint64_t processCreation, std::uint64_t sourceSession,
        ApiNativeProcessCreateTiming timing = {});

    // 输入kind7关联的来源PID/创建代次/操作号；不存在返回nullptr，冲突项仍可供诊断。
    // 返回指针借用本缓存中的原观察，只在缓存所有者存活期间使用；不查询现场。
    const ApiNativeProcessCreateObservation* Find(std::uint32_t sourcePid,
        std::uint64_t processCreation, std::uint64_t operationId) const noexcept;

private:
    using Key = std::tuple<std::uint32_t, std::uint64_t, std::uint64_t>; // 强来源与原操作号，不以裸PID合并。
    std::map<Key, ApiNativeProcessCreateObservation> observations_; // 无固定淘汰上限，保留真实容器容量及失败。
};

bool ApiNativeProcessCreateTimingMatches(const ApiNativeProcessCreateObservation& observation,
    const ks::winapi_monitor::ApiMonitorEventPacket& archivedPacket) noexcept;

// Keep JSON dependencies out of the standalone admission-value tests.
inline Evidence::JsonValue ApiNativeProcessCreateTimingDocument(const ApiNativeProcessCreateObservation& observation,
    const ks::winapi_monitor::ApiMonitorEventPacket& archivedPacket)
{
    using V = Evidence::JsonValue;
    const auto& timing = observation.timing;
    if ((!timing.observerEnteredQpc && !timing.observerEnteredUtc100ns && !timing.observationProcessingQpc) ||
        !ApiNativeProcessCreateTimingMatches(observation, archivedPacket)) return V::makeNull();
    const auto reading = [](std::uint64_t value) {
        return value ? V::makeString(std::to_string(value)) : V::makeNull();
    };
    return V::makeObject({{"clock", V::makeString("qpc")}, {"frequency", reading(timing.frequency)},
        {"observerEnteredQpc", reading(timing.observerEnteredQpc)},
        {"observerEnteredUtc100ns", reading(timing.observerEnteredUtc100ns)},
        {"observationProcessingQpc", reading(timing.observationProcessingQpc)},
        // A terminal snapshot of the result has no decision-time observation.
        {"receiptDeterminedQpc", V::makeNull()}});
}

// 输入已缓存观察、已认证来源PID和kind7请求；仅返回原值及NT Cold转换是否精确对应。
// 端点认证、来源会话仍有效与否由调用方核验；本函数不读现场、不授scope、不等待或声明执行。
bool ApiNativeProcessCreateRequestMatches(const ApiNativeProcessCreateObservation& observation,
    std::uint32_t sourcePid, const ks::winapi_monitor::TransferHandoffRequest& request) noexcept;

} // namespace Ksword::BehaviorAnalysis
