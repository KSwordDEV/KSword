#pragma once

#include "ProjectNativeExecution.h"
#include "ProjectNativeException.h"
#include "NativeBoundApiCapture.h"
#include "ProjectMemorySnapshot.h"
#include "ExecutionGroupImageLoadArchive.h"
#include "../../../shared/evidence/NativeStackInstructionArchive.h"
#include "../Control/OwnedExecutionGroup.h"

#include <map>
#include <memory>

namespace Ksword::BehaviorAnalysis {

// 一次保存的原执行或映像页写事件与独立存储结果；写入事实不升级为执行证据。
struct ExecutionGroupExecutionSave {
    ProjectResult status; // 本次核对或写入结果，不代表集合控制状态。
    ks::cli::behavior_analysis::control::OwnerIdentity owner; // 实际被保存成员的原owner。
    std::optional<ks::cli::behavior_analysis::control::NativeExecutionEvidence> observation; // 当前原事件。
    std::optional<ks::cli::behavior_analysis::control::NativeImageWriteEvidence> imageWriteObservation; // 当前原写前或写后事件，与执行证据互斥。
    std::optional<ProjectNativeExecutionReceipt> receipt; // 实际尝试的段号及刷盘/核验状态。
};

// 一次显式范围读取及其独立存储结果；后续读或选区变化不会改写已保存来源。
struct ExecutionGroupMemoryView {
    std::shared_ptr<const ks::cli::behavior_analysis::control::ProcessMemorySnapshotResult> capture; // 最新实际读取及原字节。
    std::shared_ptr<const ks::cli::behavior_analysis::control::ProcessMemorySnapshotResult> savedSource; // 最近实际写段的原读取。
    std::optional<ProjectMemorySnapshotReceipt> receipt; // 原raw-memory段的实际written/flushed/verified。
    ProjectResult status; // 最近显式读取或保存的准入/写入状态。
    bool appendBlocked = false; // 首次真实写入失败后停止追加，本采样不越过坏尾。
    bool duplicate = false; // 同一读取快照重复保存返回原段，不重新写入。
};
Evidence::JsonValue DescribeExecutionGroupMemory(const ExecutionGroupMemoryView& view); // 输入纯值，输出三端同源范围/停点/页状态及段回执。

// 单份异常事实或实际继续回执的保存状态；段号推进和原队列ACK分别记录，不借执行保存资格。
struct ExecutionGroupExceptionSave {
    ProjectResult status; // 本次准备、刷盘、完整回读或ACK失败；不覆盖原生控制状态。
    ks::cli::behavior_analysis::control::OwnerIdentity owner; // 记录所属完整原owner，包含退役session。
    std::shared_ptr<const ks::cli::behavior_analysis::control::NativeExceptionRecord> record; // 待归档原不可变项。
    std::optional<ProjectNativeExecutionReceipt> receipt; // 同一raw-native流水的真实段坐标及刷盘核验回执。
    bool sequenceAdvanced = false; // 完整核验后只推进一次共享ordinal，ACK重试不得重复推进。
    bool acknowledged = false; // 仅原owner精确ACK成功才置真，不以刷盘或control.clean代替。
};

// 异常流独立诊断；写入失败停自动尝试，显式关闭重试沿同一事务恢复，不重新建writer。
struct ExecutionGroupExceptionArchiveView {
    ProjectResult status; // 最新排空/准备/写入/ACK结果，未配置时明确NotOpen。
    std::shared_ptr<const ExecutionGroupExceptionSave> saved; // 最新实际事务，失败及待ACK回执继续保留。
    std::vector<ks::cli::behavior_analysis::control::ExecutionGroupExceptionCoverage> coverage; // 原owner逐流累计缺口。
    std::optional<std::uint64_t> pendingRecords; // 本次原队列实际未ACK总数，尚未回读保持unknown。
    std::uint64_t verifiedRecords = 0; // 本writer完整核验的新异常段数，不重复计ACK重试。
    bool stopped = false; // 首次失败后停止自动写入；读取coverage仍可继续，显式重试才解除。
    bool pendingAck = false; // 已核验但尚未确认原队首，期间执行writer仍不得取得共享ordinal。
    bool nativeClean = false; // 只表示原控制责任结清，与队列排空/覆盖缺口分别呈现。
};

// 三端共享的纯值投影；写租约、原集合和项目句柄不离开本端串行worker。
struct ExecutionGroupArchiveView {
    std::wstring directory; // Start前明确选择的项目目录，失败时也保留。
    std::string projectId; // 实际创建或打开的项目身份。
    std::string sampleId; // 本轮独立新采样，全部成员沿用同一sample。
    ProjectResult setup; // 项目和采样准备结果，未配置目录时不创建项目。
    std::optional<ProjectResult> memberSetup; // 最近显式追加的冻结定义解析结果；失败不影响已有采样和writer。
    std::shared_ptr<const ExecutionGroupExecutionSave> saved; // 最近一次显式保存回执。
    std::shared_ptr<const ExecutionGroupExecutionSave> firstFailure; // 首次追加失败，旧成功重放不覆盖。
    std::shared_ptr<const NativeBoundApiResult> api; // 本轮原writer的另一明确来源实例采集，不自动保存执行事件。
    std::vector<Evidence::JsonValue> apiCleanup; // 原API及配套来源的当前恢复值，与首次采集结果分开。
    bool apiCleanupException = false; // 最近恢复或状态发布异常，旧快照保留且writer仍按原确认位决定释放。
    ks::cli::behavior_analysis::control::OwnerIdentity apiOwner; // 此次API关联的原集合成员owner，选择变化不改写。
    ks::cli::behavior_analysis::control::NativeControlResult apiBefore, apiAfter; // 采集前后无条件回读，不能授予旧停点控制权。
    ExecutionGroupMemoryView memory; // 同轮原writer独立raw-memory流，不与执行段共用ordinal。
    bool configured = false; // 用户明确要求写项目，不从其它页面借用writer。
    bool writerHeld = false; // 原租约仍被本worker持有，只有clean后调用Close才能归还。
    bool duplicate = false; // 同一backend/serial返回原段坐标，没有重新写入。
    bool appendBlocked = false; // 一次真实写入失败后不跳段或覆盖坏尾。
    bool autoSaveExecution = false; // Start冻结的自动保存策略，默认不改变显式保存行为。
    bool autoSaveStopped = false; // 本策略首次失败后停止自动尝试，控制及手动保存仍独立可用。
    ProjectResult automaticStatus; // 自动保存本身的失败/中断，不污染手动saved和原生控制状态。
    std::uint64_t verifiedExecutionSaves = 0; // 本writer实际新写并核验通过的执行/映像页写事件总数，不计重放。
    std::vector<std::shared_ptr<const ExecutionGroupExecutionSave>> automatic; // 最近非空自动批次的原成员回执，不按固定成员数裁剪。
    ExecutionGroupExceptionArchiveView exceptions; // 全量异常事实与继续回执的独立归档状态，不受autoSaveExecution控制。
    Evidence::JsonValue stackInstructions; // original queue coverage and independent write/ACK transaction
    Evidence::JsonValue imageLoadJournals; // 逐原owner终态来源及本writer实际保存状态。
};

// 输入原worker纯值投影，输出同一规范JSON；三端正文、复制、导出与CLI响应共用字段。
Evidence::JsonValue DescribeExecutionGroupArchive(const ExecutionGroupArchiveView& view);

// 每个集合的原worker持有一份；CLI、Qt、Light复用相同新采样和执行保存语义。
class ExecutionGroupArchive final {
public:
    // 输入显式目录及新建/打开方式，输出准备结果；已有项目也只创建本轮新sample。
    bool Prepare(const std::wstring& directory, bool openExisting, bool autoSaveExecution = false);
    // 在任何成员附加前核对全部可选冻结定义；成功继承约束，失败保留原草稿并归还未使用writer。
    bool ResolveSites(std::vector<ks::cli::behavior_analysis::control::ExecutionGroupSite>& sites);
    // 输入新站点、授权及原集合ID，复用本轮冻结配置解析后追加；失败不关闭已有writer或成员。
    ks::cli::behavior_analysis::control::ExecutionGroupResult AppendMembers(
        ks::cli::behavior_analysis::control::OwnedExecutionGroup& group,
        std::vector<ks::cli::behavior_analysis::control::ExecutionGroupSite> sites,
        bool explicitlyAuthorized, std::string_view collectionId);
    // 在原worker借唯一writer采集另一明确来源，拒绝来源属于集合；前后回读不求条件或Continue。
    void CaptureApi(ks::cli::behavior_analysis::control::OwnedExecutionGroup& group,
        const ks::cli::behavior_analysis::control::ExecutionGroupSessionEntry& displayed,
        const NativeBoundApiRequest& request, const std::atomic_bool& cancel,
        const NativeBoundApiStartup& onStartup = {}, const CooperativeApiCommitted& onCommitted = {},
        const CooperativeApiTransferCommitted& onTransfers = {});
    // 用点击冻结的范围读取唯一成员；plan从原owner强身份构造，不打开第二个项目或owner。
    void CaptureMemory(ks::cli::behavior_analysis::control::OwnedExecutionGroup& group,
        const ks::cli::behavior_analysis::control::ExecutionGroupSessionEntry& displayed,
        std::uint64_t address, std::uint64_t bytes, const std::atomic_bool* cancel = nullptr);
    // 保存明确显示的原读取对象；旧快照不能替代当前读取，重复保存返回原坐标。
    void SaveMemory(const std::shared_ptr<const ks::cli::behavior_analysis::control::ProcessMemorySnapshotResult>& displayed);
    // 输入完整原成员owner/control；先无条件回读，匹配精确事件后写raw-native，不Continue。
    void Save(ks::cli::behavior_analysis::control::OwnedExecutionGroup& group,
        const ks::cli::behavior_analysis::control::ExecutionGroupSessionEntry& displayed);
    // 原worker在正常Query/Step回读后调用；保存新的执行或映像页写事件，不求条件、不Continue。
    void Observe(ks::cli::behavior_analysis::control::OwnedExecutionGroup& group,
        const ks::cli::behavior_analysis::control::ExecutionGroupResult& observed);
    // 原worker只读原异常队列并逐项刷盘/完整回读/精确ACK；失败停止自动写入，保留原事务及writer。
    bool DrainExceptionRecords(ks::cli::behavior_analysis::control::OwnedExecutionGroup& group);
    // 只由用户显式关闭/再次关闭触发一轮重试；沿原段与原ACK继续，不删除坏尾或重建项目。
    bool RetryExceptionArchive(ks::cli::behavior_analysis::control::OwnedExecutionGroup& group);
    // 配置归档时须已回读pending=0且无未决事务；未配置只允许控制生命周期结束，绝不声称已归档。
    bool ExceptionDrainComplete() const noexcept;
    // 返回不可变值投影供原详情与JSON响应使用；不访问目标，也不读取项目文件。
    const ExecutionGroupArchiveView& View() const noexcept { return view_; }
    // 仅在原集合确认clean且Drain确认排空后调用；API或异常责任未结清时保留项目租约及历史结果。
    void Close();
    bool RetryApiCleanup(); // 原worker收到显式Close时每份原会话重试一次，返回是否全清。
    bool ApiCleanupComplete() const; // 只读强owner缓存，不能用native clean代替API清退。

private:
    // 唯一异常事务占用共享raw-native流水；跨磁盘/ACK失败保留，不允许执行保存抢占下一段。
    struct PendingException {
        std::shared_ptr<ExecutionGroupExceptionSave> save; // 仅worker修改的事务回执；view发布独立const快照。
        ProjectNativeExceptionAppend transaction; // 稳定格式冻结正文及本事务实际刷盘证明。
    };
    // 回读当前和退役原owner的实际pending与coverage；不复制待写记录、不求条件或Continue。
    void ReadExceptionCoverage(
        ks::cli::behavior_analysis::control::OwnedExecutionGroup& group);
    // 同一冻结事务只推进一次共享流水，然后确认精确原队首；失败保留原事务供显式重试。
    bool FinishExceptionAppend(ks::cli::behavior_analysis::control::OwnedExecutionGroup& group);
    bool DrainExceptionRecordsOnly(ks::cli::behavior_analysis::control::OwnedExecutionGroup& group, bool pendingOnly = false);
    bool ExceptionRecordsDrained() const noexcept; // 异常/栈原门槛，内部排空不等待尚待本轮保存的loader。
    bool DrainImageLoadSources(ks::cli::behavior_analysis::control::OwnedExecutionGroup& group,
        bool retry = false, bool pendingOnly = false);
    // 共用唯一事件去重和写入链；published在写前发布，异常时保留真实中断回执，duplicate返回原段重用状态。
    void SaveEvent(ks::cli::behavior_analysis::control::OwnedExecutionGroup& group,
        const ks::cli::behavior_analysis::control::ExecutionGroupSessionEntry& displayed,
        std::shared_ptr<const ExecutionGroupExecutionSave>& published, bool& duplicate);
    bool ResolveSitesForSample(std::vector<ks::cli::behavior_analysis::control::ExecutionGroupSite>& sites,
        ProjectResult& status); // 事务式解析同一采样中的定义，输出独立状态，不关闭项目。
    std::optional<ProjectDocument> project_; // 原worker独占的项目写租约。
    ExecutionGroupArchiveView view_; // 本轮项目身份及最新保存回执。
    std::unique_ptr<PendingException> pendingException_; // 原写入事务或已验证待ACK项，归档成功前不替换。
    Detection::NativeExceptionContextJournal exceptionContext_; // 与单owner同源：只在原异常事务精确ACK后推进。
    std::shared_ptr<const Detection::StackBehaviorRuleDatabase> stackRules_; // Prepare时冻结一次，异常重试不读盘或换规则。
    Evidence::NativeStackInstructionArchive stackInstructions_;
    ExecutionGroupImageLoadArchive imageLoads_;
    std::vector<std::shared_ptr<NativeBoundApiResult>> apiCaptures_; // 采集前登记持久结果槽，后置异常/新结果不丢原责任。
    std::uint64_t ordinal_ = 1; // 新采样raw-native从第1段开始，不扫描或覆盖其它采样。
    std::optional<std::uint64_t> previousSequence_ = 0; // 本流上次成功刷盘的真实末序号。
    std::uint64_t memoryOrdinal_ = 1; // 新采样raw-memory独立递增段号。
    std::optional<std::uint64_t> memoryPrevious_ = 0; // 内存流真实刷盘末序号。
    // 不同成员原backend与serial成对去重，不能只凭事件流水号或PID。
    std::map<std::pair<std::string, std::uint64_t>, std::shared_ptr<const ExecutionGroupExecutionSave>> journal_;
};

} // namespace Ksword::BehaviorAnalysis
