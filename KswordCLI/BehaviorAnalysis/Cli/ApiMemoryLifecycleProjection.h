#pragma once
#include "../../../shared/evidence/ApiMemoryLifecycleFields.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include "../../CommandRegistry.h"

namespace ks::cli::behavior_analysis {
// fields为已核验AAIM1/2/3/4，session为同包会话；返回无损JSON，不授予图角色或region代次。
Ksword::Evidence::JsonValue ApiMemoryLifecycleJson(const Ksword::Evidence::ApiMemoryLifecycleFieldsV1& fields,
    std::uint64_t session);
// packet为完整原API包；无合法AAIM1/2/3/4时返回null，供api detail与monitor原输出共用。
Json ApiMemoryLifecycleCliJson(const ks::winapi_monitor::ApiMonitorEventPacket& packet);
Json ApiMemoryReadCliJson(const ks::winapi_monitor::ApiMonitorEventPacket& packet);
// 完整原包严格AACQ1投影；旧摘要或坏字段保持null，不解释成设置请求。
Json ApiContextReadCliJson(const ks::winapi_monitor::ApiMonitorEventPacket& packet);
// 严格AATS1共享投影；旧摘要不新增结构字段或线索计数。
Json ApiThreadSuspendCliJson(const ks::winapi_monitor::ApiMonitorEventPacket& packet);
// 仅在合作检查点完整strict读回后，把同记录owner回执投影绑定到已核验raw坐标。
Ksword::Evidence::JsonValue ApiMemoryLifecycleReceiptForArchive(
    const Ksword::Evidence::JsonValue& receipt, std::uint64_t segmentOrdinal,
    std::uint64_t recordSequence, std::uint64_t sourceSequence);
} // namespace ks::cli::behavior_analysis
