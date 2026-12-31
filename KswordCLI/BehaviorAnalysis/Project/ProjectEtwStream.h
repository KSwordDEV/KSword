#pragma once

#include "ProjectEtwEvidence.h"
#include "ProjectRawContinuation.h"
#include "CaptureTargetScope.h"
#include "ProjectProcessStartCorrelation.h"
#include "../../../shared/evidence/CapturedProcessImage.h"

#include <functional>

namespace Ksword::BehaviorAnalysis {

// 输入已被UTC授权窗口确认的PID/创建代次，只回读原worker已冻结资料；禁止在回调内按PID查询现场。
using EtwProcessImageLookup = std::function<std::optional<Evidence::CapturedProcessImage>(
    std::uint32_t, std::uint64_t)>;

// 三端混采共用的有界积压与封段预算。记录与实际载荷合计仍受来源32MiB硬上限约束。
inline constexpr std::size_t ProjectEtwQueuedRecords = 32768;
inline constexpr std::size_t ProjectEtwSegmentRecords = 2048;
// 每次Flush原有4096条控制额度不变；显式kernel把短事件合在一段，减少封段/刷盘/前段重读次数。
inline constexpr std::size_t ProjectEtwRoundRecords = ProjectEtwSegmentRecords * 2;
inline constexpr std::size_t ProjectEtwKernelSegmentRecords = ProjectEtwRoundRecords;
// 冻结schema的hex字节计入下方1MiB预算，元字段由原Stored块上限和strict完整校验，不限制全历史分析量。
// 短事件减少封段/刷盘/读回次数；长载荷先达字节预算，不能扩大来源32MiB队列。
inline constexpr std::size_t ProjectEtwSegmentPayloadBytes = 1U * 1024U * 1024U;
// 默认/混采保留原128条写块；显式kernel的短事件合并写块，每轮条数和段内负载额度不扩大。
inline constexpr std::size_t ProjectEtwObservationBlockRecords = 128;
inline constexpr std::size_t ProjectEtwKernelObservationBlockRecords = 1024;
static_assert(ProjectEtwQueuedRecords <= ks::r3::monitor::kPassiveEtwMaxQueuedRecords);
static_assert(ProjectEtwKernelObservationBlockRecords <= ProjectEtwKernelSegmentRecords);

// 原项目worker持有的分段游标；不拥有来源、线程或第二份项目写租约。
struct ProjectEtwStream {
    std::uint64_t ordinal = 0; // 最后成功发布检查点的独立ETW段号。
    std::uint64_t observations = 0; // 已发布段中的累计观察数。
    std::uint64_t scopeFiltered = 0; // 原队列移出后确定不在授权窗口的观察，不属于来源丢失。
    std::uint64_t scopeUnknown = 0; // 缺少可核验实例或时间范围的观察，拒绝入档并保留不完整状态。
    std::uint64_t scopeIdentityFailures = 0; // 最近批次冻结身份/寿命失败次数。
    Evidence::JsonValue targetScopeSnapshot; // 最近批次的真实授权历史，沿原worker对外发布。
    std::uint64_t planRawSequence = 0; // 最近已发布段的首条计划记录序号，不与API主流混用。
    std::string rawSha256; // 最近成功发布检查点核验的原始段摘要；失败不覆盖旧身份。
    ks::cli::behavior_analysis::archive::RawEvidenceReceipt raw; // 最近已发布段的刷盘边界。
    ProjectResult archiveStatus; // 首个原始段失败，失败后不再追加。
    ProjectResult checkpointStatus; // 原有覆盖与检查点发布结果。
    bool finalized = false; // 已发布唯一终段，不再消费来源。
    ProcessStartCorrelationCursor processStartCorrelation; // 同worker独立事实游标，不改变驱动会话。
    ProjectRawContinuation previousVerified; // 最近已发布完整段的只读pin，不缓存正文或跳过本段strict/SHA。

    // 输入本游标实际写入的流，返回最近已发布段的无损定位文档；尚未发布时返回null，不读盘。
    Evidence::JsonValue PublishedJson(ProjectEvidenceLane lane) const;

    // 一轮最多两段/4096条且只处理进入本轮前的积压，默认每段2048条，含名称时收敛为768条。
    // 显式kernel每段最多4096条，仍受同一1MiB负载额度及原strict/checkpoint约束，不增加轮次条数。
    // final只在来源停止且队列已完全排空的最后一段发布；失败后保留已提交前缀，不跳段。
    // 可选imageLookup仅在同条报头已通过scope强窗口后调用；须只读原worker已采资料，不得查询现场PID。
    bool Flush(ProjectDocument& project, std::string_view sampleId, ProjectEvidenceLane lane,
        const Evidence::JsonValue& plan, std::string_view reason,
        ks::r3::monitor::PassiveEtwSource& source, bool final,
        CaptureTargetScope* scope = nullptr, const EtwProcessImageLookup& imageLookup = {});
};

} // namespace Ksword::BehaviorAnalysis
