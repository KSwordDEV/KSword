#pragma once

#include "EtwKernelEventFacts.h"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace ks::r3::monitor {

enum class EtwKernelSupportCoverage { Unknown, Complete, Incomplete };

// 调用者从同epoch的正式终态来源回执与完整读回取得；不以readback-verified代替来源完整性。
// Complete还声明输入包含该来源全部必要支持记录（包括未知版本），不是筛选后的syscall列表。
// 默认所有未知。没有可读native loss/最终queue loss或序号终态，不能产出候选。
struct EtwKernelAttributionSource {
    std::string sourceEpoch;
    EtwKernelSupportCoverage coverage = EtwKernelSupportCoverage::Unknown;
    std::optional<std::uint64_t> eventsLost, logBuffersLost, realTimeBuffersLost;
    std::optional<std::uint64_t> queueDropped, systemSupportReceived;
    std::optional<bool> systemSequenceExhausted;
};

enum class EtwKernelAttributionReason {
    None, MissingSourceEpoch, SourceEpochMismatch, SourceCoverageUnknown, SourceCoverageIncomplete,
    NativeLossUnknown, NativeLossReported, QueueLossUnknown, QueueLossReported,
    SequenceStateUnknown, SequenceExhausted, SequenceCountUnknown, InputCountMismatch,
    IncompleteHeader, MissingCpuContext, CpuLayoutConflict, MissingQpcContext,
    UnknownQpcFrequency, ClockContextConflict, InvalidQpcTimestamp, LoggerChanged,
    CpuLayoutChanged, QpcFrequencyChanged, InvalidSequence, SequenceGap, SequenceRegression,
    QpcOutOfOrder, UnrelatedInput, SyscallFactsUnknown, SupportFactsUnknown, SameTimestampAmbiguity,
    MissingSchedule, MissingThreadLifecycle, MissingProcessLifecycle, LifecycleGenerationMismatch,
    ThreadLifecycleRetired, ProcessLifecycleRetired, RundownEndBoundary, LifecycleIdentityConflict,
    SchedulerOldThreadMismatch, ThreadOnMultipleCpus, IdleThread,
};

struct EtwKernelEventCoordinate {
    std::string sourceEpoch;
    std::uint64_t sourceSequence = 0, sourceQpc = 0, qpcFrequencyHz = 0;
    Ksword::Evidence::EtwBufferContext cpu; // 原四字节；number8布局不补处理器组。
};

// 全部是有支持事件坐标的候选；没有强进线程实例字段，也不把生命周期Start当创建FILETIME。
struct EtwKernelActorCandidate {
    std::uint32_t threadId = 0, processId = 0;
    std::uint64_t reportedUniqueProcessKey = 0; // 原生命周期弱键，不能当跨代唯一身份。
    EtwKernelLifecyclePhase processPhase = EtwKernelLifecyclePhase::Start;
    EtwKernelLifecyclePhase threadPhase = EtwKernelLifecyclePhase::Start;
    EtwKernelEventCoordinate syscall, contextSwitch, threadLifecycle, processLifecycle;
};

struct EtwKernelAttributionResult {
    EtwKernelEventFacts event; // 完整拥有型同条syscall来源；Unknown也保留，不改原raw/强身份。
    EtwKernelAttributionSource source; // 本次分析采用的终态条件，不在结果发布后升级。
    std::optional<EtwKernelEventCoordinate> coordinate;
    std::optional<EtwKernelActorCandidate> candidate;
    EtwKernelAttributionReason reason = EtwKernelAttributionReason::MissingSchedule;
    std::optional<EtwKernelEventCoordinate> invalidatedAt;
};

struct EtwKernelAttributionAnalysis {
    // 仅表示全批输入/来源前提是否具备，None不表示全部syscall均有候选或来源经过认证。
    EtwKernelAttributionReason sourceIssue = EtwKernelAttributionReason::SourceCoverageUnknown;
    std::vector<EtwKernelAttributionResult> syscalls; // 按输入顺序，含已识别类别但事实Unknown的syscall。
};

// 完整批次接口，不接时间窗口/分页子集。先核整批再分析，绝不先发布候选后发现乱序或尾部缺段。
// 精确消费Freeze事实版本；QPC非递减，绝不以sourceSequence为同刻事件排序依据。
// 一次调用一个epoch；换epoch重新调用，无共享缓存。所有容量由实际数据决定，分配/长度异常原样抛出。
[[nodiscard]] EtwKernelAttributionAnalysis AttributeEtwKernelEvents(
    std::span<const EtwKernelEventFacts> records, const EtwKernelAttributionSource& source);

// 可独立嵌入详情JSON；含同条event/source/coordinate及候选各支持坐标。
// 标识etw-kernel-attribution-v1，64位值为十进制字符串；强创建FILETIME始终null。
[[nodiscard]] Ksword::Evidence::JsonValue EtwKernelAttributionDocument(const EtwKernelAttributionResult& result);

} // namespace ks::r3::monitor
