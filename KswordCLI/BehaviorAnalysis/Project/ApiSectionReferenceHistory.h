#pragma once

#include "ApiSectionReferencePresentation.h"
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace Ksword::BehaviorAnalysis {

// 只由原Handoff worker保存真实回执的历史副本；不拥有HANDLE、不恢复控制资格。
class ApiSectionReferenceHistory final {
public:
    // 输入原writer实际包、坐标及BindArchived返回值；资源失败锁存到Error，不妨碍原清退。
    void Archived(const ApiSectionAliasMapKey& key,
        const ks::winapi_monitor::ApiMonitorEventPacket& packet, const Detection::EvidenceRef& evidence,
        const ApiSectionReferenceAssociation& association, const ApiSectionReferenceReceiver& receiver) noexcept;
    // 输入同一receiver刚处理请求后的Lookup回执；仅绑定此前已保存的真实原包。
    void Received(const ApiSectionAliasMapKey& key, const ApiSectionReferenceAssociation& association,
        const ApiSectionReferenceReceiver& receiver) noexcept;
    // 输入receiver初始化时的实际scope，输出最终历史正文；本地顺序号不代表独立采集时钟。
    Evidence::JsonValue Document(const Detection::SampleScope& scope) const;
    DWORD Error() const noexcept { return error_; } // 首个真实保存失败，不因后续成功清除。

private:
    struct ArchivedPacket {
        ks::winapi_monitor::ApiMonitorEventPacket packet; // writer已经成功保存的原AASM2包。
        Detection::EvidenceRef evidence; // 同次writer返回的实际归档坐标。
    };
    // 输入一次原关联变化及可用原包，追加历史并保存仍由receiver真实比较的对象回执。
    void Append(const char* origin, const ApiSectionAliasMapKey& key,
        const ApiSectionReferenceAssociation& association, const ArchivedPacket* archived,
        const ApiSectionReferenceReceiver& receiver);

    std::map<ApiSectionAliasMapKey, ArchivedPacket> archives_; // 每键首份原包，矛盾输入另存于对应观察。
    std::map<ApiSectionAliasMapKey, std::string> lastObservation_; // 仅去除相邻重复，不逐轮重写完整历史。
    std::map<std::pair<std::string, std::uint64_t>, ApiSectionAliasMapKey> comparisonHeads_; // 对象ID仅选候选。
    std::set<std::pair<ApiSectionAliasMapKey, ApiSectionAliasMapKey>> compared_; // 已保存的真实双map比较。
    Evidence::JsonArray observations_; // 原调用顺序的拥有型回执，无固定条数淘汰。
    Evidence::JsonArray comparisons_; // 独立Compare返回值，不能由对象ID相等合成。
    mutable std::optional<Evidence::JsonValue> document_; // 仅退休后冻结，恢复阶段重复Describe不重新构造全历史。
    DWORD error_ = ERROR_SUCCESS; // 历史不完整时仍保留已经保存的原值。
};

} // namespace Ksword::BehaviorAnalysis
