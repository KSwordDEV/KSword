#pragma once

#include "FilterAst.h"
#include "ApiBehaviorObservation.h"
#include "ApiCallerAnomaly.h"
#include "../../../shared/ApiMonitorCallStack.h"
#include "../../../shared/evidence/ApiMonitorClue.h"
#include "../../../shared/evidence/ApiMemoryLifecycleFields.h"
#include "../../../shared/evidence/ApiInjectionFields.h"
#include "../../../shared/evidence/ApiApcFields.h"
#include "../../../shared/evidence/ApiContextFields.h"
#include "../../../shared/evidence/ApiContextReadFields.h"
#include "../../../shared/evidence/ApiThreadSuspendFields.h"
#include "../../../shared/evidence/ApiSectionMapFields.h"
#include "../../../shared/evidence/ApiSectionMapReturnFields.h"
#include "../../../shared/evidence/ApiThreadResumeFields.h"
#include "../../../shared/evidence/ApiProcessCreateFields.h"
#include "../../../shared/evidence/ApiNativeProcessCreateFields.h"

namespace Ksword::BehaviorAnalysis::Rules {

// 每行只保留已核验原包的值；归档声明不认证生产者，也不授予活控制资格。
struct ApiPresetEvidence {
    std::uint32_t actorPid = 0; // 同一原包的调用方 PID；零表示未提供。
    std::string actorImagePath; // 采集时冻结的调用方映像路径，与 actorPid 同一强实例；空表示未采。
    std::string targetImagePath; // 采集时冻结的创建目标映像路径，只在进程创建记录里有值；空表示未采。
    std::optional<std::string> targetCommandLine; // 采集时从新进程读到的完整命令行；被截断的不放进来。
    std::optional<Evidence::ApiInjectionFieldsV1> injection; // AAIP1原写入/线程请求。
    Evidence::ApiInjectionOutcome injectionOutcome = Evidence::ApiInjectionOutcome::Unknown; // 精确原调用返回，非映射或执行结果。
    std::optional<Evidence::ApiWriteMappingFieldsV1> writeMapping; // 同包MW1映射事实，不查询当前地址。
    std::optional<Evidence::ApiMemoryLifecycleFieldsV1> memory; // AAIM1 请求及返回。
    std::optional<Evidence::ApiApcFieldsV1> apc; // AAAP1 入队请求。
    Evidence::ApiApcQueueOutcome apcOutcome = Evidence::ApiApcQueueOutcome::Unknown; // 精确入队返回。
    std::optional<Evidence::ApiContextFieldsV1> context; // AACT1 请求寄存器。
    Evidence::ApiContextOutcome contextOutcome = Evidence::ApiContextOutcome::Unknown; // 精确上下文返回。
    std::optional<Evidence::ApiContextReadFieldsV1> contextRead; // 独立AACQ1读取请求/输出，不混入AACT1寄存器。
    std::optional<Evidence::ApiThreadSuspendFieldsV1> suspend; // AATS1原挂起返回，不当作恢复或调度状态。
    std::optional<Evidence::ApiSectionMapFieldsV1> map; // AASM1原值或AASM2公共范围投影。
    std::optional<Evidence::ApiSectionMapReturnFieldsV2> mapReturn; // 严格AASM2真实offset、位宽和独立读取状态。
    std::optional<Evidence::ApiSectionMapReturnPacketMetadata> mapPacket; // 同包操作号/会话/时间和定义快照。
    Evidence::ApiSectionMapOutcome mapOutcome = Evidence::ApiSectionMapOutcome::Unknown; // 精确映射返回。
    std::optional<Evidence::ApiThreadResumeFieldsV1> resume; // AATR1 恢复前 IP、身份及原挂起计数。
    Evidence::ApiThreadResumeOutcome resumeOutcome = Evidence::ApiThreadResumeOutcome::Unknown; // 精确恢复返回，不是执行事实。
    std::optional<Evidence::ApiProcessCreateFieldsV1> processCreate; // APC1原创建句柄身份与请求标志，不是Ready或执行。
    std::optional<Evidence::ApiNativeProcessCreateFieldsV1> nativeProcessCreate; // 独立ANPC1，不复用BOOL及Win32 flags。
    std::optional<ApiBehaviorObservation> behavior; // 同一原包的普通强类型返回与严格参数解码。
    std::optional<SandboxApiObservation> sandbox; // 自有 api.call 规范化；没有外部样本归属或系统 ETW 字段。
    std::optional<ks::winapi_monitor::CallStackSnapshot> stack; // 同包KST2或兼容KST1地址；不进行符号或模块查询。
    Evidence::ApiStackNamesPtr stackNames; // 已核对同包地址的EXE侧名称观察，字段求值只借用不可变文本。
    std::optional<ApiCallerAnomaly> caller; // 原入口快照的有限候选；不借用回溯帧或接收侧模块资料。
};

// 从完整原包调用各协议自己的严格读侧；缺少或无效协议不补造字段。
ApiPresetEvidence ReadApiPresetEvidence(const ks::winapi_monitor::ApiMonitorEventPacket& packet,
    Evidence::ApiStackNamesPtr stackNames = {});
ApiPresetEvidence ReadApiPresetEvidence(const Evidence::ArchivedApiMonitorClue& row);
// 写入同包已采的调用方与创建目标映像路径；指针为空表示未采，保持原值。
void SetApiPresetImages(ApiPresetEvidence& evidence, const Evidence::CapturedProcessImage* actor,
    const Evidence::CapturedProcessImage* target);
// 目录和实际投影共用稳定字段 ID，全部表示一次已归档的返回观察。
std::span<const FieldBinding> ApiPresetBehaviorFields();
// 目录说明借用静态文本，说明参数来源和缺失策略，不声称所有 API 都携带该字段。
std::string_view ApiPresetFieldSource(std::string_view id) noexcept;
// 为一次同步求值构造已排序字段；字符串均借用参数，调用期间须保持有效。
std::vector<FieldSample> ProjectApiPresetFields(std::string_view api, std::string_view family,
    std::optional<Evidence::ApiMonitorMemoryWriteReturn> returned, const ApiPresetEvidence& evidence);
// 批量求值复用调用方容器容量；替换上一行字段，文本仍借用本行参数，不发布未采值。
void ProjectApiPresetFields(std::string_view api, std::string_view family,
    std::optional<Evidence::ApiMonitorMemoryWriteReturn> returned, const ApiPresetEvidence& evidence,
    std::vector<FieldSample>& fields);
// 格式化生产投影器实际提交规则的已知字段；仅用于归档详情显示，不重新求值。
std::string FormatApiPresetFields(std::span<const FieldSample> fields);

} // namespace Ksword::BehaviorAnalysis::Rules
