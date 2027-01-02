#pragma once

#include "SandboxBehaviorRules.h"
#include "../Archive/NetworkEvidenceArchive.h"
#include "../../../shared/usermode/backend/monitor/EtwEventModel.h"

#include <map>

namespace Ksword::BehaviorAnalysis { struct ProcessStartRuleMaterial; }
namespace ks::r3::monitor { struct EtwRecordReplay; }

namespace Ksword::BehaviorAnalysis::Rules {

// kCollectorOnlyFields：只有外部沙箱采集器才会写的字段。规则用它们排除采集器自身的噪声；
// 语义事件与报文事件由本机记录直接换算，明确没有这些字段。少列一个，引用它的规则就永远没有结论。
inline constexpr std::string_view kCollectorOnlyFields[] = {
    "producer", "component", "status", "vtStatus", "healthStatus", "message",
    "noise", "selfNoise", "collectorSelfNoise", "collectorNoise", "r0SelfNoise",
    "selfNoiseClass", "collectorNoiseClass", "behaviorCounted", "nonbehavior", "verdict",
    "sampleBehaviorCandidate", "pathTruncated", "filePathTruncated", "imagePathTruncated",
    "normalBehaviorBoundary", "sampleCorrelationBoundary", "systemModeImage"};

// 拥有一条事件的规范文本；View仅在同步匹配时建立借用索引，移动/复制后再次View即可。
// 本对象不采集或查询现场；显式关联投影仅接收正式读侧核验材料，其余缺失Data键不补造。
class SandboxEventProjection final {
public:
    struct Text {
        std::string value; // 当前记录真实文本的UTF-8表示，不做摘要解析。
        Quality quality = Quality::NotCollected; // 明确已知空值与未采集分开。
    };

    Text eventType, path, commandLine, processName, source; // 原规则顶部字段的独立完整性。
    bool processNamesComplete = false; // processName 已是这条记录涉及的全部进程名，排除条件可以据此得出否定结论。
    Text imageLoaded; // 与原始 TDH 属性绑定，筛选字段及报头不能补值。
    bool fileCreated = false; // 原专用事件身份与路径采集质量分开。
    bool fileCreationDescriptorMissing = false; // 由归档读侧的 headerMetadataComplete 明确区分旧档。
    Text targetFilename;
    RegistrySetState registrySet = RegistrySetState::Other;
    Text targetObject;
    Text registryDetails;
    bool eligible = false; // 上游已核验本条业务来源，不代表行为已确认。
    Quality eligibleQuality = Quality::NotCollected;
    std::map<std::string, Text, std::less<>> data; // 拥有原Data名及严格参数的文本值。
    Evidence::JsonValue sourceEvidence; // 严格读侧核定的关联依据，原ETW与callback各自保留坐标。

    // 输入拥有型事件，返回只在本对象下一次修改前有效的借用字段，不保存跨行指针。
    SandboxRuleEvent View() const;

private:
    mutable std::vector<SandboxRuleField> fields_; // 每次View重建索引并保留容量，避免返回自引用副本。
};

// 输入同一次ProjectApiPresetFields的真实结果，输出原api.call事件；无sandbox准入保持Unknown。
SandboxEventProjection ProjectSandboxApiEvent(std::span<const FieldSample> fields);

// 输入原TDH解码器的已采字段，输出同记录事件，不由报头PID补进程名称或目标身份。
SandboxEventProjection ProjectSandboxEtwEvent(const ks::r3::monitor::EtwEvent& event,
    bool headerMetadataComplete = true);

// 仅正式归档读回可同时核对完整载荷、位宽和同条 TDH 属性。实时入口不生成注册表值证据。
SandboxEventProjection ProjectSandboxArchivedEtwEvent(const ks::r3::monitor::EtwRecordReplay& replay);

// 输入同条原ETW及正式读侧核验的材料，输出显式关联来源；缺失命令行仍为未采集。
SandboxEventProjection ProjectSandboxCorrelatedProcessStartEvent(const ks::r3::monitor::EtwEvent& event,
    const ProcessStartRuleMaterial& material);

// 输入已通过原网络读侧校验的流元字段；不从包内容猜域名/HTTP，不把弱PID线索升级为强实例。
SandboxEventProjection ProjectSandboxNetworkEvent(
    const ks::cli::behavior_analysis::archive::NetworkFlowMetadata& flow,
    const ks::cli::behavior_analysis::archive::NetworkCaptureSummary& capture);

}
