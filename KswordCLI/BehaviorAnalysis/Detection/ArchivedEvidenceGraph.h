#pragma once

#include "CrossProcessEvidenceGraph.h"
#include "ApiTransferChain.h"
#include "SectionViewContinuityReplay.h"
#include "../Project/ProjectCallbackEvidence.h"
#include "../Project/ProjectProcessStartCorrelation.h"
#include "../Rules/ApiBehaviorObservation.h"
#include "../../../shared/evidence/ApiContextFields.h"
#include "../../../shared/evidence/ApiContextRestoreFields.h"
#include "../../../shared/evidence/ApiCallbackEntryProjection.h"
#include "../../../shared/evidence/ApiWindowHookFields.h"
#include "../../../shared/evidence/ApiSectionMapFields.h"
#include "../../../shared/evidence/ApiSectionMapReturnFields.h"
#include "../../../shared/evidence/ApiMemoryLifecycleFields.h"
#include "../../../shared/evidence/ApiThreadResumeFields.h"
#include "../../../shared/evidence/ApiProcessCreateFields.h"
#include "../../../shared/evidence/ApiNativeProcessCreateProjection.h"
#include "../../../shared/usermode/backend/monitor/EtwEventModel.h"
#include "../../../shared/usermode/backend/monitor/EtwKernelEventFacts.h"

namespace Ksword::BehaviorAnalysis::Detection {

// 页及扫描容量由读取适配器统一限制，避免读段后才裁剪图输入。
inline constexpr std::size_t kArchivedGraphMaxRows = 4096;
inline constexpr std::size_t kArchivedGraphDefaultRows = 100;


enum class ArchivedGraphSource { ImportedApi, CommittedEtw, CommittedApiFollow, CallbackBatch };

// 已核验原包的统一详情投影，供精确详情和事件工作台共用；未分类不取得规则资格。
[[nodiscard]] Evidence::JsonValue ArchivedApiPacketDocument(const Evidence::ArchivedApiMonitorClue& row);

// 已核验历史 API 的来源坐标不声明机器/启动身份；不能调用强对象证据的 machine/boot 门禁。
// 输入项目采样范围和原包引用，输出能否在该范围内精确回查；不授予来源认证或因果结论。
inline bool HasArchivedApiLocation(const SampleScope& scope, const EvidenceRef& evidence) noexcept
{
    return !scope.projectId.empty() && !scope.sampleId.empty() &&
        evidence.projectId == scope.projectId && evidence.sampleId == scope.sampleId &&
        !evidence.sourceId.empty() && !evidence.sourceEpoch.empty() && evidence.raw &&
        evidence.raw->segmentOrdinal != 0 && evidence.raw->sequence != 0;
}

// 游标使用本段的 raw 记录序号，有效观察序号为正数，首次读取传 0。
// 恢复页时可传上次回执的散列复核同一前缀。
struct ArchivedGraphRequest {
    std::string_view sampleId; // 目录中的规范采样 UUID。
    std::uint64_t segmentOrdinal = 0; // 明确选择的段号，从 1 开始。
    std::uint64_t afterSequence = 0; // 只返回大于此原始记录序号的观察。
    std::size_t limit = kArchivedGraphDefaultRows; // 本页保留的观察数上限。
    std::string_view expectedSha256; // 可选的既有 raw 前缀散列。
    ProjectEvidenceLane lane = ProjectEvidenceLane::Primary;
    bool apiPacketDetails = false; // 精确API详情包含未分类调用；普通图查询仍只投影原有线索。
};

// 回调 v1 通知中的弱角色提示，不能作为进程或线程实例使用。
struct ArchivedCallbackHints {
    std::optional<std::uint32_t> originPid, originTid; // 零表示来源没有该提示。
    std::uint32_t targetPid, targetTid; // 线程创建正文要求目标编号非零。
    std::optional<std::uint64_t> notificationUtc100ns; // 回调采时，不是线程创建时间；非正值作未知。
};

// 同一已核验读批的游标及计数。续页和完整空批也返回同一份回执。
struct ArchivedCallbackBatch {
    ProjectCallbackEvidencePlan plan;
    ProjectCallbackEvidenceEnd end;
};

// 从原始段扫描器复制实际坐标。行号与图 observations 下标逐项对应。
struct ArchivedGraphRecord {
    std::uint64_t segmentOrdinal = 0; // 核验过的 raw 段号。
    std::uint64_t recordSequence = 0; // 原始记录封装的序号。
    std::uint64_t recordOffset = 0; // 记录头的文件字节偏移。
    std::uint64_t blockOrdinal = 0; // 所属完整 Stored 块号。
    std::uint64_t inlineOffset = 0; // 原始字节的文件偏移，包含空载荷时的位置。
    std::uint32_t inlineBytes = 0; // 核验过的内联字节数。
    std::string operation; // 精确导出名或 ETW 上下文类别。
    std::optional<std::uint32_t> headerPid, headerTid; // 仅来源提示。
    std::string_view apiFamily; // 共用目录的稳定线索类别。视图指向静态文本，ETW 为空。
    std::string_view apiCategory; // 原包核对后的实际业务分类。视图指向静态文本，ETW 为空。
    std::optional<ArchivedCallbackHints> callbackHints; // 仅自有回调批次提供。
    std::optional<Evidence::ApiInjectionFieldsV1> apiInjection; // 显式版本化 API 字段，仍按来源声明展示。
    std::optional<Evidence::ApiWriteMappingFieldsV1> apiWriteMapping; // 原包MW1写后映射前缀，不赋予映像接续资格。
    Evidence::ApiInjectionOutcome apiOutcome = Evidence::ApiInjectionOutcome::Unknown; // 按精确返回约定解码。
    std::optional<Evidence::ApiApcFieldsV1> apiApc; // 独立AAAP1返回字段，不与AAIP1入口字段混用。
    Evidence::ApiApcQueueOutcome apcOutcome = Evidence::ApiApcQueueOutcome::Unknown; // 仅队列接受状态。
    std::optional<Evidence::ApiContextFieldsV1> apiContext; // 原上下文请求，不作为实际寄存器现场。
    Evidence::ApiContextOutcome contextOutcome = Evidence::ApiContextOutcome::Unknown; // 原接口是否接受请求。
    std::optional<Evidence::ApiContextRestoreFieldsV1> apiContextRestore; // AACR1当前强线程调用前请求；不含原返回。
    Evidence::ApiContextRestoreOutcome contextRestoreOutcome = Evidence::ApiContextRestoreOutcome::Unknown; // 始终未知，不借原生匹配改写。
    std::optional<Evidence::ApiCallbackEntryHistory> apiCallbackEntry; // AACB1注册/entry两套原身份；没有执行或返回结果。
    std::optional<Evidence::ApiWindowHookFieldsV1> apiWindowHook;
    bool apiWindowHookSucceeded = false; // Original HHOOK/BOOL result only; neither implies destination execution.
    std::optional<Evidence::ApiSectionMapFieldsV1> apiSectionMap; // 原映射请求和可读的成功输出。
    std::optional<Evidence::ApiSectionMapReturnFieldsV2> apiSectionMapReturn; // V2原值伴随公共投影，不丢实际offset。
    std::optional<Evidence::ApiSectionMapReturnPacketMetadata> apiSectionMapPacket; // 历史原会话/操作号/时间，不改原坐标。
    Evidence::ApiSectionMapOutcome sectionMapOutcome = Evidence::ApiSectionMapOutcome::Unknown; // 仅映射调用返回。
    std::optional<Evidence::ApiMemoryLifecycleFieldsV1> apiMemoryLifecycle; // AAIM1原请求/成功输出，非执行或region代次。
    std::optional<std::uint64_t> apiSourceSession; // 生命周期原包声明的会话，不补造认证身份。
    std::optional<Evidence::ApiThreadResumeFieldsV1> apiThreadResume; // AATR1原恢复前IP，非设置请求或实际执行。
    Evidence::ApiThreadResumeOutcome threadResumeOutcome = Evidence::ApiThreadResumeOutcome::Unknown; // 原恢复返回。
    std::optional<Evidence::ApiProcessCreateFieldsV1> apiProcessCreate; // APC1同包创建身份；不进入五类执行关联。
    bool apiProcessCreateSucceeded = false; // 仅APC1存在时解释原BOOL返回与错误码，不代表Ready。
    std::optional<Evidence::ApiNativeProcessCreateFieldsV1> apiNativeProcessCreate; // ANPC1独立原NT结果和身份。
    Evidence::ApiNativeProcessCreateOutcome nativeProcessCreateOutcome = Evidence::ApiNativeProcessCreateOutcome::Unknown; // 不解释为BOOL。
    std::optional<Rules::ApiBehaviorObservation> apiReturnObservation; // 同一原包的严格返回、错误域和已采参数，非行为结论。
    std::shared_ptr<const ks::r3::monitor::EtwEvent> etwEvent; // 本页ETW原字段拥有型解码；仅当前页解码一次，不扫描整档建副本。
    std::optional<ks::r3::monitor::EtwProcessStartIdentity> etwProcessStartIdentity; // 同条原模板和完整载荷核验的PID/100ns创建时间。
    Evidence::JsonValue etwReportedParent; // 仅 Kernel-Process #1。系统报告父进程与实际创建者分别保留。
    std::optional<ProcessStartRuleMaterial> processStartRuleMaterial; // 本段计划精确指向且双侧核验的命令行材料。
    Evidence::JsonValue etwDecodeStatus; // 同记录头/负载/扩展/布局完整性，独立于规则判断。
    std::shared_ptr<const ks::r3::monitor::EtwKernelEventFacts> etwKernelFacts; // 同条经典原包的typed事实；详情需要时才投影JSON。
    Evidence::JsonValue etwProtectionReport; // 同条已核验raw+冻结schema派生；进程级报告，不是强保护失败或线程事实。
    std::optional<Evidence::JsonValue> apiPacket; // 仅显式详情请求保留同包字段及采集身份，不扩大图分页正文。
    std::optional<Evidence::CapturedProcessImage> processImage; // 已采源强实例资料，仅供名称展示。
    std::optional<Evidence::CapturedProcessImage> targetProcessImage; // APC1同包目标强身份资料，不与源名称混用。
};

struct ArchivedApiGraphCheckpoint {
    std::uint64_t previousSourceSequence; // 本段之前最后提交的源序号。
    std::uint64_t lastSourceSequence; // 本段提交后的源序号，包含未分类包。
};

struct ArchivedGraphPage {
    ArchivedGraphSource source = ArchivedGraphSource::ImportedApi; // 实际通过核验的归档类型。
    EvidenceGraph graph; // 同一采样中本页的证据观察及关系。
    std::vector<ArchivedGraphRecord> records; // 同一索引的原始坐标与来源分类。
    std::uint64_t segmentOrdinal = 0; // 已验证的 raw 段号，空观察页仍保留。
    std::string descriptionHash; // 已登记的冻结采样描述散列。
    std::string sha256; // 同一实际读取句柄上核验的 raw 前缀摘要。
    ks::cli::behavior_analysis::archive::RawEvidenceBoundary end; // 本段已核验的完整块端点。
    std::uint64_t observationCount = 0; // 整个已核验段中的来源观察总数。
    std::optional<std::uint64_t> nextAfterSequence; // 仍有下一页时为本页最后一条坐标。
    std::optional<bool> etwFinalSegment; // ETW 检查点是否报告本段为终段。
    std::optional<bool> apiFinalSegment; // 已验证的 API 跟随检查点是否报告本段为终段。
    std::optional<ArchivedApiGraphCheckpoint> apiCheckpoint; // 本次已从首段连续验证的 API 水位。
    Evidence::JsonValue captureIntegrity = Evidence::JsonValue::makeNull(); // 原终段采集缺口，与前缀校验和候选正向事实分别保留。
    std::string_view apiInputKind; // API 输入方式及源序号口径，引用静态文本；非 API 页为空。
    std::optional<ArchivedCallbackBatch> callbackBatch; // 仅回调档提供，不代表整次采样覆盖。
    std::vector<ApiTransferLink> transferCandidates; // 当前页创建操作与先前实际写入的区间候选，非执行确认。
    std::uint64_t transferCandidateCount = 0; // 当前页创建操作的候选总数，超过候选容量时仍计数。
    std::uint64_t evictedTransferWrites = 0; // 链路状态达到容量后淘汰的旧写入数。
    std::vector<ApiApcTransferLink> apcTransferCandidates; // 当前页队列请求与先前写入的范围候选。
    std::uint64_t apcTransferCandidateCount = 0; // 独立于线程创建候选的完整页内计数。
    std::vector<ApiContextTransferLink> contextTransferCandidates; // 本页上下文请求与先前实际写入。
    std::uint64_t contextTransferCandidateCount = 0; // 独立上下文候选总数，不占用APC/创建窗口。
    SectionViewReplayResult sectionViewContinuity; // 仅原终档新历史流绑定实际raw后给出P08历史map/真实Compare投影。
};

// 从已登记的 raw 段读取一页。支持完整 API 导入、已提交的 API 跟随和 ETW、完整自有回调批次。
// 适配期间只读取档案。失败不替换 out，成功时 records 与 graph.observations 等长。
// ETW只借用本次checkpoint strict解析回调；正文/双流/SHA全通过后发布，绝不跨请求缓存归档资格。
[[nodiscard]] ProjectResult ReadArchivedEvidenceGraph(const ProjectDocument& project,
    const ArchivedGraphRequest& request, ArchivedGraphPage& out);

} // namespace Ksword::BehaviorAnalysis::Detection
