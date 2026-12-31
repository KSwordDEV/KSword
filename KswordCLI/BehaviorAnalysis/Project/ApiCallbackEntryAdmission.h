#pragma once

#include "../../../shared/ApiTransferHandoffProtocol.h"
#include "../../../shared/evidence/ApiCallbackEntryProjection.h"
#include <map>
#include <string>
#include <tuple>

namespace Ksword::BehaviorAnalysis {

// 原worker持有的一条调用前观察；不包含owner票据，不把入队或注册解释成实际执行。
struct ApiCallbackEntryObservation {
    Evidence::ApiCallbackEntryHistory history; // 唯一严格读侧保留两套强身份、原会话及UTC。
    std::wstring body; // 原18字段正文，重复矛盾永久保留，不以后到包覆盖。
    bool conflict = false; // 同强来源/操作号出现不同原正文后，永不再授本项准入资格。
};

// 仅缓存已认证原Agent管道交来的AACB1；不另起采集、扫描、线程或后台清理。
// 宿主仍须核验注册时授权、当前排除、原owner、真实NX、原生归档及Ready/范围发布。
class ApiCallbackEntryAdmissions final {
public:
    // 输入已认证来源的创建代次和当前非零session，失败不插入伪观察，返回false。
    // 重复正文幂等；矛盾正文标记原项conflict并返回false。资源失败由原worker处理。
    bool Observe(const ks::winapi_monitor::ApiMonitorEventPacket& packet,
        std::uint32_t sourcePid, std::uint64_t processCreation, std::uint64_t sessionIdentity);

    // 输入同步handoff的原强来源和操作号；不存在返回nullptr，不从地址猜注册关系。
    const ApiCallbackEntryObservation* Find(std::uint32_t pid, std::uint64_t processCreation,
        std::uint64_t operationId) const noexcept;

private:
    using Key = std::tuple<std::uint32_t, std::uint64_t, std::uint64_t>;
    std::map<Key, ApiCallbackEntryObservation> observations_; // 全会话历史，受真实容器容量约束，不定数淘汰。
};

// 只比较两份原始输入，不查询现场、不授scope；请求必须指向本次进入的同一个强当前线程。
bool ApiCallbackEntryRequestMatches(const ApiCallbackEntryObservation& observation,
    std::uint32_t sourcePid, const ks::winapi_monitor::TransferHandoffRequest& request) noexcept;

}
