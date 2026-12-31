#pragma once

#include <cstdint>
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

    // 输入同一快照的原行、已求值规则和旧原生行，输出八列原行＋紧邻行为行；不采集或重新求值。
    // chinese 参数仅为兼容旧调用保留，行为行统一中文。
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
    // chinese 参数仅为兼容旧调用保留：行为分析界面统一输出中文（规则缺中文名时退回英文原名）。
    std::wstring ApiBehaviorEventName(std::wstring_view api,
        std::span<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior> behaviors, bool chinese = true);
    // 每条命中写“命中规则：名称（规则 ID：…）”、说明与依据，最后附规则原文（保留原规则和来源元数据）。
    // chinese 参数仅为兼容旧调用保留，输出统一中文。
    std::wstring ApiBehaviorDetails(std::span<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior> behaviors,
        bool chinese = true);
    // 被动JSONL回执复用原behaviors标准数组，空数组兼容旧behavior对象；chinese 参数同上，仅为兼容保留。
    std::wstring ApiMatchBehaviorDetails(const Ksword::Evidence::JsonValue& match, bool chinese = true);
    // 输入本轮冻结的接管JSON；返回分组字段正文，沿原详情宿主搜索/复制/导出，不访问目标。
    std::wstring ApiHandoffDetails(const Ksword::Evidence::JsonValue& receipt);

    // ApiTransferSummary 只返回 ApiTransferDetails 的结论部分：发生了什么、哪个进程（名称 (PID) · 启动于 …）、
    // 结果与关键地址（0x 十六进制）。调用方式：text += ApiTransferSummary(record)；没有结构字段时返回空串。
    std::wstring ApiTransferSummary(const EvidenceRecord& record);
    // ApiTransferTechnical 只返回 ApiTransferDetails 的技术信息部分：有效位、句柄、计时器刻度、
    // FILETIME 原值、NTSTATUS 与 JSON 原文。调用方式：放进详情末尾的“技术信息”段落；没有结构字段时返回空串。
    std::wstring ApiTransferTechnical(const EvidenceRecord& record);

    // 详情里出现的一个地址，供页面做“在内存页打开地址”等跳转。
    struct ApiDetailAddress {
        std::wstring label; // 地址的用途，例如“写入起始地址”“请求线程入口”。
        std::uint64_t address = 0; // 地址值。
        std::uint32_t processId = 0; // 地址所属进程 PID；0 表示未知。
        std::uint64_t processCreation100ns = 0; // 所属进程的启动时间（FILETIME）；0 表示未知。
    };
    // ApiTransferAddresses 返回该记录详情里出现的全部已知地址（按详情中的顺序），没有时返回空。
    // 调用方式：for (const auto& a : ApiTransferAddresses(record)) menu.push_back(...)；只读，不访问目标。
    std::vector<ApiDetailAddress> ApiTransferAddresses(const EvidenceRecord& record);
    // ApiBehaviorRuleIds 返回命中行为里的规则 ID（去重、保持顺序），供页面做“打开规则”跳转。
    // 调用方式：ApiBehaviorRuleIds(rules->behaviors)；返回 UTF-8 规则 ID。
    std::vector<std::string> ApiBehaviorRuleIds(
        std::span<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior> behaviors);
}
