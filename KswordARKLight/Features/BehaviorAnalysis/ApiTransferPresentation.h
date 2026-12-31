#pragma once

#include <string>
#include <string_view>
#include <span>
#include <memory>
#include <vector>
#include "../../Ui/VirtualListView.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include "../../../shared/evidence/CapturedProcessImage.h"

namespace Ksword::BehaviorAnalysis
{
    struct CooperativeApiRuleReceipt;
    struct CooperativeApiTransferReceipt;
    namespace Rules
    {
        struct ApiPresetMatch;
        struct ApiPresetBehavior;
    }
}

namespace Ksword::Features::BehaviorAnalysis
{
    struct EvidenceRecord;
    struct SegmentEvidence;
    struct NativeLiveRuleProjection;

    // 输入同一快照的原行、已求值规则和旧原生行，输出八列原行＋紧邻语义行；不采集或重新求值。
    std::shared_ptr<const std::vector<Ui::VirtualListRow>> ProjectMonitorEventRows(
        const SegmentEvidence& evidence, const NativeLiveRuleProjection& rules,
        const std::vector<Ui::VirtualListRow>& original, bool chinese);
    // 显示行映射在itemData中保留原行下标；后缀仅区分语义投影，不充当取证坐标。
    bool IsMonitorSemanticRow(const Ui::VirtualListRow& row);
    // 仅返回记录内强实例相符的已采资料，供名称和图标共用；没有资料时不查询现场。
    const Ksword::Evidence::CapturedProcessImage* MonitorRecordedImage(const EvidenceRecord& record);

    // 将当前归档行的版本化 API 字段写为详情文本；没有结构字段时返回空文本。
    std::wstring ApiTransferDetails(const EvidenceRecord& record);
    // 将 AAAP1 原行格式化为同一原生详情文本；未知身份不以零代替。
    std::wstring ApiApcDetails(const EvidenceRecord& record);
    // 输入已核验原行，返回 AACT1 请求和原调用结果文本；缺协议时为空，不查询现场。
    std::wstring ApiContextDetails(const EvidenceRecord& record);
    // 输入已核验原行，返回AASM1/AASM2共享规范文档字段；缺协议时为空，不建立别名身份。
    std::wstring ApiSectionMapDetails(const EvidenceRecord& record);
    // 从活采已发布回执生成候选摘要，保留累计数、淘汰数及最近双方的 raw 坐标。
    std::wstring ApiTransferProgress(const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt& receipt);
    // 输入原writer冻结的规则回执，返回进度及终态共用的行为窗口正文，不读档或再次求值。
    std::wstring ApiRuleProgress(const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt& receipt);
    // 全命中优先；旧版本只有behavior时返回同一拥有型match内的单元素视图。
    std::span<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior> ApiMatchBehaviors(
        const Ksword::BehaviorAnalysis::Rules::ApiPresetMatch& match);
    // 同一事件名称包含全部实际规则释义及原API；不复制原包或改变命中计数。
    std::wstring ApiBehaviorEventName(std::wstring_view api,
        std::span<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior> behaviors, bool chinese = true);
    // 沿现有详情正文展示全部命中及标准来源文档，保留双语、原规则和来源元数据。
    std::wstring ApiBehaviorDetails(std::span<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior> behaviors,
        bool chinese = true);
    // 被动JSONL回执复用原behaviors标准数组，空数组兼容旧behavior对象。
    std::wstring ApiMatchBehaviorDetails(const Ksword::Evidence::JsonValue& match, bool chinese = true);
    // 输入本轮冻结的接管JSON；返回分组字段正文，沿原详情宿主搜索/复制/导出，不访问目标。
    std::wstring ApiHandoffDetails(const Ksword::Evidence::JsonValue& receipt);
}
