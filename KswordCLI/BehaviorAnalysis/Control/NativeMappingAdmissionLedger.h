#pragma once

#include "StopLedger.h"
#include "../Detection/InjectionDiscovery.h"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <tuple>
#include <variant>
#include <vector>

namespace ks::cli::behavior_analysis::control {

// 本模块只处理拥有型事实，不查询目标、不写保护，也不代替原owner的暂停或恢复账。
struct NativeMappingProcessIdentity {
    std::string machineId; // 来自可信采样的机器身份，不由PID或路径推导。
    std::string bootId; // 与既有ProcessBinding相同的启动边界。
    std::uint32_t pid = 0; // 必须与非零创建时间配对。
    std::uint64_t creationFileTime = 0; // 强进程实例，不接受仅PID。
    bool operator==(const NativeMappingProcessIdentity&) const = default;
};

struct NativeMappingArchivedIdentity {
    std::string projectId; // 原EvidenceRef所属项目。
    OwnerIdentity owner; // 复用现有完整sample/session/epoch/backend身份。
    NativeMappingProcessIdentity process; // 本账本唯一目标强进程。
    bool operator==(const NativeMappingArchivedIdentity&) const = default;
};

// 只绑定本owner持有的强进程实例；没有project/machine/boot字段，不冒充外部归档身份。
struct NativeMappingOwnerLocalIdentity {
    OwnerIdentity owner; // 完整sample/session/epoch/backend，不接受只有backend的缩略键。
    std::uint32_t pid = 0; // 原owner实际核验的目标PID。
    std::uint64_t creationFileTime = 0; // 与原持有进程对象核对过的创建时间。
    bool operator==(const NativeMappingOwnerLocalIdentity&) const = default;
};

using NativeMappingLedgerIdentity = std::variant<NativeMappingArchivedIdentity,
    NativeMappingOwnerLocalIdentity>; // 两种身份即使字符串相同也不能互相代替。

// 原生事实坐标独立于EvidenceRef；querySequence不是raw/eventOrdinal，也不是接收计数。
struct NativeMappingOwnerLocalCoordinate {
    NativeEventKey event; // 原owner实际持有的DEBUG_EVENT身份。
    std::string requestId; // 原请求ID；无请求的生命周期事件保留空，不伪造请求。
    std::optional<std::uint64_t> requestRevision; // 原请求有修订才提供；缺失与真实0分开。
    std::optional<std::uint64_t> querySequence; // owner内实际核验查询流水；准入必须非零，重放不得递增。
    std::optional<Ksword::BehaviorAnalysis::Detection::FactTime> queryInterval; // 实际查询起止及可信域，缺失不给准入资格。
    bool operator==(const NativeMappingOwnerLocalCoordinate& other) const;
};

using NativeMappingFactCoordinate = std::variant<Ksword::BehaviorAnalysis::Detection::EvidenceRef,
    NativeMappingOwnerLocalCoordinate>; // 不进行raw与local坐标别名或自动来源补附。

enum class NativeMappingOwnerLocalTrust { Unverified, Verified }; // Verified仅表示原owner核验，不宣称外部sourceValidated。
using NativeMappingFactTrust = std::variant<Ksword::BehaviorAnalysis::Detection::InputTrust,
    NativeMappingOwnerLocalTrust>; // 归档只接受InputTrust::Validated，本地只接受OwnerLocalTrust::Verified。

struct NativeMappingSpan {
    std::uint64_t base = 0; // 非零半开区间起点，不进行页对齐扩张。
    std::uint64_t bytes = 0; // 实际核验长度，禁止用缺失长度补造范围。
    bool operator==(const NativeMappingSpan&) const = default;
};

// 数值沿用现有MEM_*，只作纯值比较；本头不引入Windows运行时或新公共协议。
enum class NativeMappingType : std::uint32_t {
    Private = 0x00020000,
    Mapped = 0x00040000,
    Image = 0x01000000
};

struct NativeMappingAdmissionFact {
    NativeMappingLedgerIdentity identity; // 已认证的原owner和强进程。
    NativeMappingSpan range; // 本次原生冻结内已核验的实际范围。
    NativeMappingType type = NativeMappingType::Private; // 真实Type，不能由调用入口猜测。
    std::uint64_t allocationBase = 0; // 本次核验的分配/视图起点，不是生命周期证明。
    std::optional<NativeMappingSpan> allocationExtent; // 若已冻结完整原allocation/view边界则保留，缺失不能后补猜测。
    std::uint64_t pageSize = 0; // 原owner已核验的页大小；0为未知，绝不默认4096。
    NativeMappingFactCoordinate evidence; // 拥有型原坐标；坐标类型必须匹配账本身份分支。
    Ksword::BehaviorAnalysis::Detection::FactTime time; // 仅归档分支的原事实闭区间；本地绝不拿此字段补查询时钟。
    NativeMappingFactTrust trust =
        Ksword::BehaviorAnalysis::Detection::InputTrust::RawOnly; // 必须匹配归档Validated或本地Verified分支。
    bool protectionRecoveryUnresolved = true; // 由原owner提供；本账本永远不替它免债。
};

enum class NativeMappingLifecycleKind {
    Release,
    Unmap,
    Decommit,
    LoaderUnload
};

struct NativeMappingLifecycleFact {
    NativeMappingLedgerIdentity identity; // 来源核验后绑定的原owner与目标强实例。
    NativeMappingLifecycleKind kind = NativeMappingLifecycleKind::Release;
    NativeMappingFactCoordinate evidence; // 保留失败/冲突版本原坐标，不能拿另一个坐标类型替换。
    Ksword::BehaviorAnalysis::Detection::FactTime time; // 仅归档原事实时间；本地只看coordinate.queryInterval。
    NativeMappingFactTrust trust =
        Ksword::BehaviorAnalysis::Detection::InputTrust::RawOnly;
    Ksword::BehaviorAnalysis::Detection::Outcome outcome =
        Ksword::BehaviorAnalysis::Detection::Outcome::Unknown; // 成功与未知效果分别处理。
    std::optional<NativeMappingSpan> actualRange; // 只有已核验的实际范围才填，不能填请求长度冒充。
    std::optional<std::uint64_t> allocationBase; // 原事实可证定位的旧allocation/视图；不能事后查询补认。
    std::optional<std::uint64_t> addressHint; // 原请求base；Unmap允许原view内任意地址。
    std::optional<std::uint64_t> requestedBytes; // 原Free输入长度，0与缺失不同；不是成功输出长度。
};

enum class NativeMappingQualification {
    Authorized,
    Invalidated,
    Unknown,
    Conflict,
    Rejected,
    NotFound
};

enum class NativeMappingReason {
    None,
    IdentityMismatch,
    UnverifiedFact,
    InvalidCoordinate,
    InvalidRange,
    Superseded,
    LifecycleEnded,
    UnorderedFact,
    OutcomeUnknown,
    ScopeUnknown,
    FactConflict,
    OutsideCurrentRange,
    GenerationNotFound,
    OperationFailed
};

enum class NativeMappingDecisionScope { None, ArchivedEvidence, OwnerLocal }; // 本地positive只在本owner内有效。

struct NativeMappingDecision {
    std::uint64_t generation = 0; // 仅owner本地准入流水，不是系统allocation generation。
    NativeMappingQualification qualification = NativeMappingQualification::NotFound;
    NativeMappingReason reason = NativeMappingReason::GenerationNotFound;
    bool executionAuthorized = false; // 三种资格仅在当前代和完整请求范围仍有效时成立。
    bool acknowledgementEligible = false;
    bool contentCacheEligible = false;
    bool protectionRecoveryUnresolved = false; // 失效/冲突不清除此独立责任。
    NativeMappingDecisionScope scope = NativeMappingDecisionScope::None; // OwnerLocal不能解释为已归档或外部来源认证。
};

struct NativeMappingAdmissionRecord {
    NativeMappingAdmissionFact fact; // 不改写原始正文或原范围。
    std::uint64_t generation = 0; // 被拒事实为0，合法准入尝试单调取得新代。
    std::vector<NativeMappingSpan> currentRanges; // 只从原范围扣除，不扩大或跨洞合并。
    bool uncertain = false; // 时序/定位缺证后旧代不能自动恢复。
    bool conflicted = false; // 同键冲突永久保留，旧版本重放不能清除。
    NativeMappingReason reason = NativeMappingReason::None;
};

struct NativeMappingInvalidation {
    NativeMappingSpan registeredIntersection; // 影响的原登记交集，不表示已知系统释放了这么多字节。
    NativeMappingDecision decision; // 决定与保护债分开输出。
};

struct NativeMappingLifecycleRecord {
    NativeMappingLifecycleFact fact; // 所有原始字段按值保留，包括未知范围和失败结果。
    NativeMappingQualification qualification = NativeMappingQualification::Unknown;
    NativeMappingReason reason = NativeMappingReason::None;
    std::vector<NativeMappingInvalidation> invalidations; // 本次接纳时影响的历史代，不借后来的结果补写。
};

struct NativeMappingAdmissionResult {
    NativeMappingDecision decision;
    bool duplicate = false; // 完全相同的原事实重放不构成一次重新准入。
};

struct NativeMappingLifecycleResult {
    std::size_t historyIndex = 0; // 对应本账本LifecycleHistory的稳定下标。
    bool duplicate = false;
};

struct NativeMappingContentKey {
    NativeMappingLedgerIdentity identity; // 不跨owner或进程复用。
    std::uint64_t generation = 0;
    NativeMappingSpan range; // 缓存必须与当时核验的完整子范围一致。
    bool operator==(const NativeMappingContentKey&) const = default;
};

// 单线程原owner本地纯值账；默认copy/move只含值，不持有句柄、指针或迭代器。
// 每次写入先在值副本完成，分配/真实容量/代次溢出异常不发布半笔状态。
// 事务失败保留的旧positive不能证明本次生命周期未发生；调用方须先关闭相关资格门，
// 异常后保持Unknown/停止ACK和缓存使用，直到原事实已处理且原owner完成必要重准入。
class NativeMappingAdmissionLedger final {
public:
    explicit NativeMappingAdmissionLedger(NativeMappingLedgerIdentity identity);
    // 新的事实坐标才是重新准入；完全相同重放幂等，同键异文永久冲突。
    NativeMappingAdmissionResult Admit(const NativeMappingAdmissionFact& fact);
    // 输入既有decoder及原owner已经认证的生命周期值，不接触原包或操作系统。
    NativeMappingLifecycleResult Observe(const NativeMappingLifecycleFact& fact);
    // 请求完整范围必须落在同一当前代的存活分片内；不能拼接不同代授资格。
    // 保护责任汇总所有相交历史代；NotFound也不表示可以免除旧恢复债。
    [[nodiscard]] NativeMappingDecision Current(const NativeMappingLedgerIdentity& identity,
        NativeMappingSpan range) const;
    [[nodiscard]] NativeMappingDecision Check(const NativeMappingLedgerIdentity& identity,
        std::uint64_t generation, NativeMappingSpan range) const;
    [[nodiscard]] std::optional<NativeMappingAdmissionRecord> HistoryGeneration(std::uint64_t generation) const;
    // 每次使用缓存仍需Check；已返回的值型key不是绕过后续失效的授权令牌。
    [[nodiscard]] std::optional<NativeMappingContentKey> ContentKey(const NativeMappingLedgerIdentity& identity,
        std::uint64_t generation, NativeMappingSpan range) const;
    // 容器只读视图不能跨Admit/Observe保留元素引用；跨调用保存请用值型快照。
    [[nodiscard]] const std::deque<NativeMappingAdmissionRecord>& AdmissionHistory() const noexcept;
    [[nodiscard]] const std::deque<NativeMappingLifecycleRecord>& LifecycleHistory() const noexcept;
    [[nodiscard]] std::uint64_t LastGeneration() const noexcept;

private:
    enum class CoordinateKind { ArchivedRaw, ArchivedEvent, OwnerLocalQuery, OwnerLocalEvent };
    using FactKey = std::tuple<CoordinateKind, std::string, std::string,
        std::uint64_t, std::uint64_t>; // 类型前缀防互认；本地按真实查询流水定位后核完整事件/请求正文。
    struct FactSlot {
        bool admission = false; // 定位两种正文容器之一，不保存容器地址。
        std::size_t index = 0;
        bool conflicted = false;
    };
    struct State {
        std::uint64_t generation = 0;
        std::uint64_t latestOwnerQuery = 0; // 原owner实际查询流水高水位；只用于识别迟到，不代替事实时钟。
        std::deque<NativeMappingAdmissionRecord> admissions;
        std::deque<NativeMappingLifecycleRecord> lifecycles;
        std::map<FactKey, FactSlot> facts; // 窄坐标命中后仍核全部正文和完整EvidenceRef。
        std::map<std::uint64_t, std::size_t> generations;
        void Swap(State& other) noexcept;
    };
    [[nodiscard]] std::optional<FactKey> Key(const NativeMappingFactCoordinate& evidence) const;
    [[nodiscard]] static NativeMappingDecision Decide(const NativeMappingAdmissionRecord& record,
        NativeMappingSpan range);
    static void Poison(State& state, const FactSlot& original,
        const NativeMappingAdmissionFact* admission, NativeMappingLifecycleRecord* lifecycle);
    NativeMappingLedgerIdentity identity_; // 构造后固定，外来实例只留下拒绝正文，不污染原代。
    State state_;
};

} // namespace ks::cli::behavior_analysis::control
