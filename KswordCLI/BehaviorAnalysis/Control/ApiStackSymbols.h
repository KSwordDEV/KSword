#pragma once

#include "../../../shared/evidence/ApiStackNames.h"

namespace ks::cli::behavior_analysis::control {

// 一次原API采集所有者共享，包含根及已核验子来源；历史读侧不构造此对象。
class ApiStackSymbolSession final {
public:
    ApiStackSymbolSession();
    ~ApiStackSymbolSession();
    ApiStackSymbolSession(const ApiStackSymbolSession&) = delete;
    ApiStackSymbolSession& operator=(const ApiStackSymbolSession&) = delete;
    Ksword::Evidence::ApiStackNamesPtr Resolve(const ks::winapi_monitor::ApiMonitorEventPacket& packet,
        std::uint64_t verifiedCreation);
private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace ks::cli::behavior_analysis::control
