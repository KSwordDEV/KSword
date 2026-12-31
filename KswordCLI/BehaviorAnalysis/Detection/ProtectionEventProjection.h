#pragma once

#include "../Project/CaptureTargetScope.h"
#include "../../../shared/usermode/backend/monitor/PassiveEtwSource.h"

#include <span>
#include <string_view>

namespace Ksword::BehaviorAnalysis::Detection {

inline constexpr GUID WerDiagProtectionProviderGuid{
    0xad8aa069, 0xa01b, 0x40a0, {0xba, 0x40, 0x94, 0x8d, 0x1d, 0x8d, 0xed, 0xc5}};
inline constexpr std::string_view WerDiagProtectionProviderId = "ad8aa069-a01b-40a0-ba40-948d1d8dedc5";
inline constexpr std::string_view WerDiagCfgManifestProfile = "wer-diag-cfg-5-v0-win10-17134";

// 仅原BehaviorAnalysis请求ETW时由调用方追加；不修改共享默认目录，也不启动会话。
ks::r3::monitor::EtwProviderPreset WerDiagProtectionProvider();
void ConfigureProtectionEtw(ks::r3::monitor::PassiveEtwOptions& options);
// 无marker为旧格式；存在则必须是首个严格profile，不能静默降级成报头授权。
bool ReadProtectionRoutingPlan(const Evidence::JsonValue& plan, bool& enabled, bool* processMitigations = nullptr,
    bool* processMitigationThreads = nullptr);
CaptureScopeDecision EvaluateProtectionEventScope(const ks::r3::monitor::PassiveEtwRecord& record,
    const CaptureScopeSnapshot& scope, bool protectionRouting, bool processMitigations = false,
    bool processMitigationThreads = false);

enum class ProtectionProjectionStatus {
    Unrelated,
    Decoded, // 仅DecodeProtectionEvent返回，尚未核授权及raw引用。
    UnsupportedLayout,
    SchemaUnavailable,
    TruncatedPayload,
    MalformedPayload,
    InvalidReference,
    ScopeUnknown,
    OutOfScope,
    Reported,
};

// 调用方必须从同一已核验raw段提供实际坐标和SHA；此结构本身不证明已归档。
// 不接受计划段号、队列序号或尚未刷盘的坐标；sourceEpoch必须与原记录一致。
struct ProtectionRawReference {
    std::string projectId;
    std::string sampleId;
    std::string stream; // 只接受原ETW所用raw或raw-etw。
    std::string sourceEpoch;
    std::uint64_t segmentOrdinal = 0;
    std::uint64_t recordSequence = 0;
    std::string segmentSha256;
};

struct ProtectionEventProjection {
    ProtectionProjectionStatus status = ProtectionProjectionStatus::Unrelated;
    std::string_view diagnostic = "unrelated-provider";
    // 非目标Provider为空。其余状态保留原引用/质量；只有Reported表示进程授权内的完整报告。
    // Reported也不代表真实保护检查已独立认证，不能据此设置validatedFailure。
    Evidence::JsonValue document;
};

// 仅表示模板及整条载荷已解码，不表示已授权、已归档或保护失败已认证。
// 原来源可在报头PID过滤前用此结果核payload目标，不需要伪造raw引用。
// 只有status==Decoded时才提供完整payload和目标字段；调用方仍须拒绝零身份及未知时间。
struct ProtectionEventDecode {
    ProtectionProjectionStatus status = ProtectionProjectionStatus::Unrelated;
    std::string_view diagnostic = "unrelated-provider";
    bool schemaChecked = false;
    unsigned reportPointerBytes = 0;
    std::optional<std::uint32_t> processId;
    std::optional<std::uint64_t> processCreationFileTime;
    Evidence::JsonValue payload;
};

ProtectionEventDecode DecodeProtectionEvent(
    const ks::r3::monitor::PassiveEtwRecord& record,
    std::span<const std::uint8_t> tdhSchema);

// 输入同条原始记录、原TDH层冻结的TRACE_EVENT_INFO完整字节、原句柄目录发布的范围及raw引用。
// 只按精确manifest profile读取原载荷；不调用TDH、不查现场、不枚举provider、不启动采集。
// schema必须来自同条事件的TdhGetEventInformation成功结果；缺失时明确SchemaUnavailable。
// 仅按payload ProcessId/ProcessStartTime及原来源时间核进程窗口，不借header TID扩大线程授权。
// sourceStatus可选，缺少或来源代次不符时来源回执为null，不据此推定Enable或无丢失。
ProtectionEventProjection ProjectProtectionEvent(
    const ks::r3::monitor::PassiveEtwRecord& record,
    std::span<const std::uint8_t> tdhSchema,
    const CaptureScopeSnapshot& scope,
    const ProtectionRawReference& raw,
    const ks::r3::monitor::PassiveEtwStatus* sourceStatus = nullptr);

} // namespace Ksword::BehaviorAnalysis::Detection
