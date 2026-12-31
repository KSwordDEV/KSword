#pragma once

#include "InjectionDiscovery.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace Ksword::BehaviorAnalysis::Detection {

// 本模块只保存调用方已冻结的拥有型事实；不认证原包、不访问句柄或目标，也不授予执行资格。
enum class NativeSectionAliasTruth { Unknown, Yes, No };
enum class NativeSectionAliasStatus {
    Accepted, Duplicate, Conflict, InvalidInput, ArithmeticOverflow, CapacityExceeded, ResourceFailure
};
enum class NativeSectionAliasExecutionKind { EnterAttempt, InstructionCompleted };
enum class NativeSectionAliasEndKind { Unmapped, Replaced, ProcessExited, ObservationGap };

// 进程强实例受索引的machineId/bootId约束；数字PID、base或名字不能替代创建代次。
struct NativeSectionAliasProcess {
    std::uint32_t pid = 0; // 原进程编号。
    std::uint64_t creationFileTime = 0; // 原进程创建代次。
    bool operator==(const NativeSectionAliasProcess&) const = default;
};

struct NativeSectionAliasViewKey {
    NativeSectionAliasProcess process; // 本视图实际所属的强进程实例。
    std::string instanceId; // 调用方分配的本次映射实例标识，不能由base单独生成。
    std::uint64_t generation = 0; // 映射代次，非零；数值大小不自行证明时间先后。
    bool operator==(const NativeSectionAliasViewKey&) const = default;
};

// 时钟范围是包含不确定性的闭区间。verified只可由原生产者/严格读侧给出，不从domain字符串猜。
struct NativeSectionAliasTime {
    std::string domain; // 已绑定机器/启动期的共同clock domain。
    std::uint64_t earliest = 0; // 最早可能时点，允许已知零值。
    std::uint64_t latest = 0; // 最晚可能时点，不小于earliest。
    bool verified = false; // 原clock domain和区间换算已有独立证据。
    std::optional<EvidenceRef> proof; // 上述证明的原坐标，不以收包时间补造。
    bool operator==(const NativeSectionAliasTime&) const = default;
};

struct NativeSectionAliasViewFact {
    EvidenceRef evidence; // 原映射观察位置；所有字符串和引用均自有。
    NativeSectionAliasViewKey key; // 原强进程及本次视图代次。
    std::uint64_t sourceSession = 0; // 该来源的采集会话，不与另一Agent的数字强求相等。
    bool sourceValidated = false; // 调用方已核验本来源、阶段与正文。
    bool mapSucceeded = false; // 只表示原映射成功，不表示写入或执行。
    std::uint64_t base = 0; // 成功返回的实际视图首地址。
    std::uint64_t bytes = 0; // 成功返回的实际视图长度。
    std::optional<std::uint64_t> sectionOffset; // 实际offset的独立有效位，缺失不补零。
    NativeSectionAliasTruth binding = NativeSectionAliasTruth::Unknown; // 原调用与被比较对象引用的绑定质量。
    NativeSectionAliasTruth continuity = NativeSectionAliasTruth::Unknown; // 原视图生命周期证明，不由属性相同推定。
    NativeSectionAliasTruth sharedBacking = NativeSectionAliasTruth::Unknown; // 明确普通共享后备；COW/私有为No。
    std::optional<EvidenceRef> bindingProof; // 绑定证明坐标。
    std::optional<EvidenceRef> continuityProof; // 视图连续性证明坐标。
    std::optional<EvidenceRef> sharingProof; // 普通共享而非COW的证明坐标。
    NativeSectionAliasTime mappedAt; // 原映射完成区间，不是worker接包时刻。
    bool operator==(const NativeSectionAliasViewFact&) const = default;
};

// 另一个pin模块提供此事实。此处没有HANDLE数字，也不比较对象名称、路径或字节hash。
struct NativeSectionAliasObjectFact {
    EvidenceRef evidence; // 实际对象引用比较的原坐标。
    NativeSectionAliasViewKey first; // 比较的第一视图绑定。
    NativeSectionAliasViewKey second; // 比较的第二视图绑定，方向不影响同对象判断。
    std::uint64_t sourceSession = 0; // 比较事实自身的已核验来源会话。
    bool sourceValidated = false; // 比较来源及正文已经核验。
    std::string referenceDomain; // 本轮引用登记所有者的命名域，不跨重启/控制器复用。
    std::string firstReferenceId; // 第一份被持有引用的标识，不能填原始句柄数字冒充证明。
    std::string secondReferenceId; // 第二份被持有引用的标识。
    bool heldReferencesCompared = false; // 由pin模块确认实际比较过两份所持引用。
    NativeSectionAliasTruth sameObject = NativeSectionAliasTruth::Unknown; // 明确比较结果，不能由区间重叠补值。
    bool operator==(const NativeSectionAliasObjectFact&) const = default;
};

struct NativeSectionAliasWriteFact {
    EvidenceRef evidence; // 本地实际写入的原坐标，不是尚未完成的请求。
    NativeSectionAliasViewKey view; // 写入目标视图的强实例及代次。
    NativeSectionAliasProcess writer; // 本模块的本地写入者，必须等于view.process。
    std::uint32_t tid = 0; // 原实际写入线程；缺强线程时只能保留Unknown。
    std::uint64_t threadCreationFileTime = 0; // 原线程创建代次。
    std::uint64_t sourceSession = 0; // 写入来源自己的会话。
    bool sourceValidated = false; // 写入来源与完成阶段已核验。
    std::uint64_t address = 0; // 实际完成写入首地址。
    std::uint64_t bytes = 0; // 实际完成连续长度，允许与视图只部分相交。
    bool actualWriteObserved = false; // 真实写入观察，不能由快照差分或API成功单独替代。
    NativeSectionAliasTruth viewContinuity = NativeSectionAliasTruth::Unknown; // 映射至本写入的连续性。
    std::optional<EvidenceRef> continuityProof; // 上述连续性独立证明。
    NativeSectionAliasTime completedAt; // 写入完成时点区间。
    bool operator==(const NativeSectionAliasWriteFact&) const = default;
};

struct NativeSectionAliasExecutionFact {
    EvidenceRef evidence; // 独立原生观察位置，沿用EvidenceRef的原始坐标。
    NativeSectionAliasViewKey view; // 实际执行所属的强视图实例。
    std::uint32_t tid = 0; // 原事件线程，不从写入或映射请求补造。
    std::uint64_t threadCreationFileTime = 0; // 原事件线程创建代次。
    std::uint64_t sourceSession = 0; // 原生来源自己的会话。
    bool sourceValidated = false; // 原生事实已经严格核验。
    std::uint64_t instructionAddress = 0; // 实际指令起点，不能使用下一RIP。
    NativeSectionAliasExecutionKind kind = NativeSectionAliasExecutionKind::EnterAttempt; // 进入尝试与完成分开。
    bool actualObservation = false; // 已观察到对应原生事件，API返回不能设置本位。
    NativeSectionAliasTruth viewContinuity = NativeSectionAliasTruth::Unknown; // 映射至本执行的连续性。
    std::optional<EvidenceRef> continuityProof; // 上述连续性证明坐标。
    NativeSectionAliasTime observedAt; // 原生观察的有证共同clock domain区间。
    // 内容连续性必须明确连接某条原写入与本执行；同对象/同字节值不构成此证明。
    bool contentContinuityVerified = false; // 区间内容从指定写入保持至本观察的证明。
    std::optional<EvidenceRef> contentFromWrite; // 被上述证明指定的原写入引用。
    std::optional<EvidenceRef> contentContinuityProof; // 原内容版本/连续性证明坐标。
    bool operator==(const NativeSectionAliasExecutionFact&) const = default;
};

struct NativeSectionAliasEndFact {
    EvidenceRef evidence; // 原解除、替换、退出或观测中断的坐标。
    NativeSectionAliasViewKey view; // 只撤销这个强视图实例，不按同base撤销其它进程。
    std::uint64_t sourceSession = 0; // 结束来源的会话。
    bool sourceValidated = false; // 只有经核验的结束事实才接纳。
    NativeSectionAliasEndKind kind = NativeSectionAliasEndKind::Unmapped; // 结束原因。
    bool operator==(const NativeSectionAliasEndFact&) const = default;
};

struct NativeSectionAliasRange {
    std::uint64_t base = 0; // 半开区间首地址/节内位置。
    std::uint64_t bytes = 0; // 半开区间长度，非零且base+bytes不溢出。
    bool operator==(const NativeSectionAliasRange&) const = default;
};

enum NativeSectionAliasGap : std::uint64_t {
    SectionAliasNoGap = 0, SectionAliasMissingView = 1ull << 0,
    SectionAliasMissingWrite = 1ull << 1, SectionAliasMissingExecution = 1ull << 2,
    SectionAliasObjectUnknown = 1ull << 3, SectionAliasOffsetUnknown = 1ull << 4,
    SectionAliasBindingUnknown = 1ull << 5, SectionAliasContinuityUnknown = 1ull << 6,
    SectionAliasClockUnknown = 1ull << 7, SectionAliasContentUnknown = 1ull << 8,
    SectionAliasUnvalidated = 1ull << 9, SectionAliasEnded = 1ull << 10,
    SectionAliasConflict = 1ull << 11, SectionAliasAmbiguousRemap = 1ull << 12,
    SectionAliasSharingUnknown = 1ull << 13, SectionAliasWriteUnknown = 1ull << 14,
    SectionAliasExecutionUnknown = 1ull << 15, SectionAliasThreadUnknown = 1ull << 16
};

// 各层事实独立输出。No表示有明确否定；缺证保持Unknown，不用false伪装已证无传播。
struct NativeSectionAliasAssociation {
    NativeSectionAliasWriteFact write; // 原写入拥有型副本。
    NativeSectionAliasExecutionFact execution; // 原执行拥有型副本。
    std::optional<NativeSectionAliasViewFact> localView, remoteView; // 缺视图时仍保留其余事实。
    std::vector<NativeSectionAliasViewFact> conflictingViews; // 保留参与视图的所有矛盾版本，首版不被覆盖。
    std::vector<NativeSectionAliasObjectFact> objectFacts; // 所有同对引用比较，含冲突原文。
    std::vector<EvidenceRef> lifecycleEvidence; // 显式结束或有证重映射的原坐标。
    std::optional<NativeSectionAliasRange> localIntersection; // 写入投影中最终参与的本地区间。
    std::optional<NativeSectionAliasRange> sectionIntersection; // 两视图共同的实际节内写入区间。
    std::optional<NativeSectionAliasRange> remoteIntersection; // 对应的远端虚拟地址区间。
    NativeSectionAliasTruth sameObject = NativeSectionAliasTruth::Unknown;
    NativeSectionAliasTruth offsetProjection = NativeSectionAliasTruth::Unknown; // 仅节内数值投影，同对象另证。
    NativeSectionAliasTruth executionOverlaps = NativeSectionAliasTruth::Unknown;
    NativeSectionAliasTruth sourceEvidence = NativeSectionAliasTruth::Unknown;
    NativeSectionAliasTruth strongThreads = NativeSectionAliasTruth::Unknown;
    NativeSectionAliasTruth viewBinding = NativeSectionAliasTruth::Unknown;
    NativeSectionAliasTruth viewContinuity = NativeSectionAliasTruth::Unknown;
    NativeSectionAliasTruth sharedBacking = NativeSectionAliasTruth::Unknown;
    NativeSectionAliasTruth ordered = NativeSectionAliasTruth::Unknown;
    NativeSectionAliasTruth writeObserved = NativeSectionAliasTruth::Unknown;
    NativeSectionAliasTruth executionObserved = NativeSectionAliasTruth::Unknown;
    NativeSectionAliasTruth instructionCompleted = NativeSectionAliasTruth::Unknown;
    NativeSectionAliasTruth contentContinuity = NativeSectionAliasTruth::Unknown;
    NativeSectionAliasTruth aliasPropagation = NativeSectionAliasTruth::Unknown;
    NativeSectionAliasTruth causality = NativeSectionAliasTruth::Unknown; // 本模块不证明唯一写入者/执行因果。
    bool conflicted = false; // 任一参与事实永久冲突。
    bool ended = false; // 任一参与视图永久结束。
    std::uint64_t gaps = SectionAliasNoGap; // 缺口位，和各独立事实同时保留。
};

struct NativeSectionAliasQueryResult {
    NativeSectionAliasStatus status = NativeSectionAliasStatus::Accepted; // 非成功时不返回部分候选。
    std::uint64_t gaps = SectionAliasNoGap; // 缺观察/写入时也有明确Unknown原因。
    std::vector<NativeSectionAliasAssociation> associations; // 包含不相交/否定/缺证结果，不截断历史。
};

// 原worker串行拥有；不提供外借指针/string_view，不淘汰旧事实，未接生产及普通mapped store采集。
class NativeSectionAliasAssociations final {
public:
    explicit NativeSectionAliasAssociations(SampleScope scope); // scope需绑定项目/采样/机器/启动期；构造分配可抛出。
    NativeSectionAliasStatus ObserveView(const NativeSectionAliasViewFact& fact) noexcept;
    NativeSectionAliasStatus ObserveObject(const NativeSectionAliasObjectFact& fact) noexcept;
    NativeSectionAliasStatus ObserveWrite(const NativeSectionAliasWriteFact& fact) noexcept;
    NativeSectionAliasStatus ObserveExecution(const NativeSectionAliasExecutionFact& fact) noexcept;
    NativeSectionAliasStatus EndView(const NativeSectionAliasEndFact& fact) noexcept;
    // 输入已保存执行的原引用，输出全部写入的独立事实及安全投影；包到达顺序不参与判断。
    NativeSectionAliasQueryResult AssociateExecution(const EvidenceRef& execution) const noexcept;
    std::size_t ViewCount() const noexcept; // 包含冲突正文的实际保存数。
    std::size_t WriteCount() const noexcept; // 实际保存写入数，无旧128门槛。

private:
    template<class Fact> struct Record {
        Fact fact; // 原事实拥有型正文，冲突时不覆盖首次原文。
        bool conflict = false; // 同键矛盾后永久保持。
    };
    struct ViewRecord {
        NativeSectionAliasViewFact fact; // 原映射完整正文。
        bool conflict = false; // 同视图/同原坐标矛盾永久撤资格。
        bool ended = false; // 显式结束或有证同址替换后永久撤资格。
        bool ambiguousRemap = false; // 重叠视图先后无证，不猜谁仍存活。
    };
    SampleScope scope_; // 唯一机器/启动期作用域，全部原引用必须匹配。
    std::vector<ViewRecord> views_; // 完整映射历史，不按地址覆盖。
    std::vector<Record<NativeSectionAliasObjectFact>> objects_; // 完整引用比较历史。
    std::vector<Record<NativeSectionAliasWriteFact>> writes_; // 完整已接纳写入历史。
    std::vector<Record<NativeSectionAliasExecutionFact>> executions_; // 完整原生观察历史。
    std::vector<Record<NativeSectionAliasEndFact>> ends_; // 允许结束包先到，旧代次不能重发复活。
    // 丢失任何待保存事实后永久停止正向查询，避免结束/冲突恰因资源失败而漏记后仍授资格。
    NativeSectionAliasStatus historyStatus_ = NativeSectionAliasStatus::Accepted;
};

} // namespace Ksword::BehaviorAnalysis::Detection
