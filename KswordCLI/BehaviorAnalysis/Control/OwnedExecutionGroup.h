#pragma once

#include "OwnedDataWatchSession.h"

#include <span>

namespace ks::cli::behavior_analysis::control {


// 一个显式进程实例只接一份执行站点。条件与站点在Start或显式追加时按值冻结。
struct ExecutionGroupSite {
    std::uint32_t pid = 0;
    std::uint64_t creationFileTime = 0;
    std::wstring modulePath; // 普通模块绝对 DOS 路径，与私有地址互斥。
    std::optional<std::uint32_t> rva;
    std::string exactExport; // 与 RVA 二选一，区分大小写的 PE 导出。
    std::uint64_t address = 0; // 私有执行地址；rangeBytes=0 时使用单地址执行断点。
    std::uint64_t rangeBytes = 0; // 非零时沿原 owner 的私有 NX 范围机制。
    std::wstring conditionSource; // 冻结原文，供端侧显示，不重新编译或热替换。
    Ksword::BehaviorAnalysis::Rules::PreparedPredicate condition;
    std::optional<std::string> imageSha256; // 可选模块文件SHA256约束，由原owner对装载事件文件核验；私有地址不接受。
    std::string definitionId; // 可选项目冻结RVA定义ID，启动前由原项目writer核对全部站点。
    bool observationOnly = false; // 可选断点未选择，持真实附加及控制账，不占执行站点。
    std::uint32_t monitoredTid = 0; // 0为进程范围，非零为真实强线程范围。
    std::uint64_t monitoredThreadCreation = 0;
    std::uint32_t initialThreadId = 0; // 原worker挂起创建的主线程，CREATE_PROCESS时先安装映像入口。
    std::uintptr_t createdProcessHandle = 0; // 调用方持有到原owner清退的真实创建句柄。
    bool imageWritePages = false; // 明确整页MEM_IMAGE写前关注；与私有NX使用同一owner且用途互斥。
    bool imageWriteProcess = false; // 普通进程观察在同owner选择自身主映像的可撤写页，不预告地址。
    NativeColdExecutionArmOptions coldExecutionArm; // 默认关闭；仅经真实创建事实认证的挂起观察显式启用。
    bool retainDebugThreadEntries = false; // 仅原项目worker具备来源归档/ACK时冻结启用；不扩展成员列表。
    bool holdBreakpointExceptions = false; // 仅此显式进程会话；普通断点需逐事件处置。
    bool waitForModule = true; // 既有行为默认等待；已有目标显式模块选择冻结为false，缺模块直接保原错误。
    std::optional<NativeImageSite> expectedImageSite; // 原API精确地址解析的当前事实，仅自动无owner首附加使用。
};

enum class ExecutionGroupState { Idle, Active, HeldPartial, HeldComplete, PartialFailure, RecoveryRequired, Closing, Closed };
enum class ExecutionGroupAction { Start, Continue, Step, CancelStep, Close, Pause, AddRange, AppendMembers, Rearm, FollowImage, BindImage,
    SubmitColdExecution, QueryColdExecution, ReleaseColdBoundary };

struct ExecutionGroupMember {
    ExecutionGroupSite site;
    OwnerIdentity owner; // 成员原生身份，绝不使用集合 ID 代替。
    NativeControlResult control; // 当前原会话回读，保留全部停止、步进和恢复字段。
    DataWatchConditionReport condition;
    bool attachAccepted = false; // 初次附加准入结果，不冒充后续 Armed 或命中。
};

struct ExecutionGroupOutcome {
    std::uint32_t pid = 0;
    std::uint64_t creationFileTime = 0;
    NativeControlResult control; // 本操作的原始回执，不被后续 Query 覆盖。
    bool actionAttempted = true; // 是否实际调用原session方法；already状态绝不冒充释放回执。
    const char* disposition = "action-attempted"; // action-attempted / already-held / already-running。
};

// 混合集合使用明确原owner与完整控制快照；运行成员无需旧stop，不允许按裸PID补票。
struct ExecutionGroupSessionEntry {
    OwnerIdentity owner; // 原成员sample/session/epoch/backend，必须与当前原session完全相同。
    NativeControlResult control; // 点击时显示值，包括活绑定或精确Held停止票据。
};

struct ExecutionGroupOperation {
    ExecutionGroupAction action = ExecutionGroupAction::Start;
    bool admitted = false; // 批次前置核对通过；不代表每个原生调用成功。
    const char* stage = "execution-group-idle";
    std::uint32_t win32Error = 0;
    std::vector<ExecutionGroupOutcome> outcomes; // 全部请求成员，分别标明实际动作与already状态。
};

// 命中联停保留触发事件与逐成员原始暂停回执；与用户最近一次显式操作分开。
struct ExecutionGroupPeerHold {
    OwnerIdentity triggerOwner; // 原命中成员身份，不以集合ID替代原生owner。
    NativeEventKey triggerEvent; // 原断点事件，只用于本轮关联，不授予释放资格。
    std::vector<ExecutionGroupOutcome> outcomes; // 接纳、已持有、不可暂停及已清退分别报告。
};

// 各原owner的累计异常覆盖；退役流即使队列已排空，资源缺口和ACK水位仍保留至集合销毁。
struct ExecutionGroupExceptionCoverage {
    OwnerIdentity owner; // 完整原身份，不能把不同backend的事件序号合并成一个水位。
    NativeExceptionCoverage coverage; // 原owner累计值，包括真实缺口、首错及计数溢出。
    std::size_t pendingRecords = 0; // 尚未ACK的事实与继续回执数量，与control.clean独立。
    bool retired = false; // 原控制session已被Reopen替换，不表示记录已归档。
};

// 逐原owner的真实loader读取结果；null是明确无来源，读取异常不转成此结构。
struct ExecutionGroupImageLoadSource {
    OwnerIdentity owner;
    std::shared_ptr<const NativeImageLoadEvidence> source;
    bool retired = false; // 仅原control.clean && !attached；不以Close请求或source.closed代替。
};

struct ExecutionGroupResult {
    std::string collectionId; // 本集合身份，与各成员 stop groupId 完全独立。
    ExecutionGroupState state = ExecutionGroupState::Idle;
    bool clean = true;
    bool acceptingMembers = false; // 原集合仍接收新实例；所有旧成员clean不一定意味着采样已关闭。
    std::vector<ExecutionGroupMember> members; // 原成员顺序不变，显式追加只加到末尾，不隐式增加后代。
    std::optional<ExecutionGroupOperation> operation; // 最近一次操作回执，与当前状态分别报告。
    bool holdPeersOnHit = false; // Start冻结的显式联停策略，默认保持各成员独立命中。
    std::optional<ExecutionGroupPeerHold> peerHold; // 最近一次新断点触发的联停请求，不代表同时冻结。
    std::vector<ExecutionGroupExceptionCoverage> exceptionCoverage; // 当前及退役原owner逐流汇总，不丢退役缺口。
};

// 全部方法和销毁均由调用方同一串行 worker 执行。每成员一份原 OwnedDataWatchSession。
// Query 是逐成员回读，不证明同时冻结。未 clean 的 Close 必须保留对象继续 Query/Close。
class OwnedExecutionGroup final {
public:
    OwnedExecutionGroup();
    ~OwnedExecutionGroup();
    OwnedExecutionGroup(const OwnedExecutionGroup&) = delete;
    OwnedExecutionGroup& operator=(const OwnedExecutionGroup&) = delete;
    // 借用手动复位event；仅消费者在本轮读快照之前Reset，未支持时为空并沿原服务节奏回退。
    [[nodiscard]] HANDLE PublicationEvent() const noexcept;

    // keepAcceptingAfterClean只供连续采样显式冻结；旧成员全clean后仍可追加，Close始终终止准入。
    [[nodiscard]] ExecutionGroupResult Start(std::vector<ExecutionGroupSite> sites, bool explicitlyAuthorized,
        NativeTargetDisposition disposition, std::string_view sampleId = {}, bool holdPeersOnHit = false,
        bool keepAcceptingAfterClean = false);
    // 输入新实例站点、显式授权及原集合ID；沿本轮sample追加独立owner，不释放或替换原成员。
    [[nodiscard]] ExecutionGroupResult AppendMembers(std::vector<ExecutionGroupSite> sites,
        bool explicitlyAuthorized, std::string_view collectionId);
    [[nodiscard]] static bool CanAppendMembers(const ExecutionGroupResult& current); // 当前集合仍活跃且无待恢复，无固定成员额度。
    [[nodiscard]] ExecutionGroupResult Query();
    // 仅回读原成员，不执行命中条件或自动Continue；用于显式保存/调查的前置核对。
    [[nodiscard]] ExecutionGroupResult QueryWithoutCondition();
    [[nodiscard]] ExecutionGroupResult QueryCachedWithoutCondition(); // 原worker发布值，不执行条件/变更/整组Invoke。
    // 保护调用准入只同步原完整owner；不等待其它成员，不求条件或自动Continue。
    [[nodiscard]] NativeControlResult QueryMemberWithoutCondition(const OwnerIdentity& owner);
    // 输入原完整Held票据，按原owner/group/event保留回读；容许该事件已退出，不授执行资格。重复登记幂等。
    [[nodiscard]] bool RetainReleaseReadback(const ExecutionGroupSessionEntry& displayed);
    // 完整owner路由当前或退役原session，不更新集合当前停点，不接受裸PID。
    [[nodiscard]] NativeControlResult QueryRelease(const OwnerIdentity& owner, std::string_view groupId,
        std::string_view requestId);
    // 调用方已消费原释放终态后归还保留；不表示原生Continue或ACK。
    [[nodiscard]] bool AcknowledgeReleaseReadback(const OwnerIdentity& owner, std::string_view groupId);
    // 按当前成员、退役原session顺序返回逐owner不可变批次；读取不删除，不Query条件或自动Continue。
    // 已排空并释放的退役session仍返回空records和原累计coverage，供归档保留缺口。
    [[nodiscard]] std::vector<NativeExceptionBatch> ReadExceptionRecords(bool publishedPendingOnly = false);
    // 当前、退役owner沿同一目录顺序返回，仅复制身份/累计值及原队列实际size。
    [[nodiscard]] std::vector<NativeExceptionCoverageSnapshot> ReadExceptionCoverage();
    [[nodiscard]] std::optional<std::vector<NativeExceptionCoverageSnapshot>> ReadPublishedExceptionCoverage();
    // 当前成员及原retired session的来源；已释放retired session只返释放前冻结的原值。
    [[nodiscard]] std::vector<ExecutionGroupImageLoadSource> ReadImageLoadSources(bool published = false);
    // 完整owner路由当前或退役原队列；只ACK精确队首，释放后的最后成功ACK仍幂等。
    // ACK不复制整批队列；coverage及待归档数量在下一ReadExceptionRecords/Query时回读原值。
    [[nodiscard]] bool AcknowledgeExceptionRecord(const OwnerIdentity& owner, const NativeExceptionRecordKey& key);
    [[nodiscard]] std::vector<NativeStackInstructionBatch> ReadStackInstructionRecords(bool publishedPendingOnly = false);
    [[nodiscard]] std::vector<NativeStackInstructionCoverageSnapshot> ReadStackInstructionCoverage(bool published = false);
    [[nodiscard]] bool AcknowledgeStackInstructionRecord(const OwnerIdentity& owner, const NativeStackInstructionRecordKey& key);
    [[nodiscard]] bool AcknowledgeDebugThreadEntry(const ExecutionGroupSessionEntry& displayed);
    // 原worker按完整owner路由至唯一session，只改变指定TID+creation的原生登记。
    [[nodiscard]] std::uint32_t SetThreadTracking(const OwnerIdentity& owner, std::uint32_t tid,
        std::uint64_t creation, bool tracking);
    [[nodiscard]] std::uint32_t RegisterAgentLoaderThread(const OwnerIdentity& owner, std::uintptr_t process, std::uintptr_t thread);
    [[nodiscard]] NativeControlResult BindObservationImageSite(const OwnerIdentity& owner, const NativeObservationImageSiteRequest& request);
    [[nodiscard]] NativeControlResult RetireObservationImageSite(const OwnerIdentity& owner, std::string_view requestId);
    // 主动暂停仍使用各成员原执行owner；输入活会话完整显示值，不要求已有stop。
    // 全体预核对通过后逐成员Pause，接纳不等于已持有ManualPause停点。
    [[nodiscard]] ExecutionGroupResult Pause(std::span<const NativeControlResult> displayedSessions, bool all);
    [[nodiscard]] ExecutionGroupResult Pause(std::span<const ExecutionGroupSessionEntry> displayedSessions, bool all);
    [[nodiscard]] ExecutionGroupResult PauseForImageProtection(const ExecutionGroupSessionEntry& displayed,
        const NativeImageProtectionRequest& protection);
    // all=true提供固定全集的完整成员快照；精确Held继续，已Armed运行者明确already-running。
    // 全部成员先通过身份/事件/修订核对才调用任一 Continue，调用阶段仍可能部分失败。
    [[nodiscard]] ExecutionGroupResult Continue(std::span<const NativeControlResult> displayedStops, bool all,
        ExceptionDisposition disposition = ExceptionDisposition::Default);
    [[nodiscard]] ExecutionGroupResult Continue(std::span<const ExecutionGroupSessionEntry> displayedSessions, bool all,
        ExceptionDisposition disposition = ExceptionDisposition::Default);
    [[nodiscard]] ExecutionGroupResult Step(const NativeControlResult& displayedStop, NativeStepMode mode);
    [[nodiscard]] ExecutionGroupResult CancelStep(const NativeControlResult& displayedStep);
    // 输入唯一成员的完整Held快照及明确整页范围，沿原session追加NX页；不继续或改变初始站点。
    [[nodiscard]] ExecutionGroupResult AddRange(const NativeControlResult& displayedStop,
        std::uint64_t address, std::uint64_t bytes);
    // 只路由原owner，不Query条件/自动继续；range与generation必须来自displayed原binding/range。
    [[nodiscard]] NativeMappingCheckResult CheckMapping(const ExecutionGroupSessionEntry& displayed,
        NativeMappingSpan range, std::uint64_t generation);
    // 已认证原SourcePacket在封段前即可撤相关旧代；源身份/会话须来自同一认证回调。
    [[nodiscard]] NativeMappingLifecycleReceipt ObserveMappingLifecycle(const OwnerIdentity& owner,
        std::uint32_t sourcePid, std::uint64_t sourceCreation, std::uint64_t sourceSessionIdentity,
        const ks::winapi_monitor::ApiMonitorEventPacket& packet);
    // 精确成员保持Held并恢复已有NX页，暂停票据及其它成员不发生执行动作。
    [[nodiscard]] ExecutionGroupResult RearmPrivateExecutionPages(const ExecutionGroupSessionEntry& displayed,
        const NativeImageProtectionRequest* protection = nullptr);
    // Ready前已归档的真实NX进入事件：原成员独立延后，不开启指令/授权scope，不影响其它owner。
    [[nodiscard]] ExecutionGroupResult DeferExecution(const ExecutionGroupSessionEntry& displayed);
    [[nodiscard]] ExecutionGroupResult ResumeDeferredExecution(const NativeDeferredExecutionKey& key);
    [[nodiscard]] ExecutionGroupResult SubmitColdExecution(const NativeColdExecutionRequest& request);
    [[nodiscard]] ExecutionGroupResult QueryColdExecution(const OwnerIdentity& owner, std::string_view requestId);
    [[nodiscard]] ExecutionGroupResult ReleaseColdExecutionBoundary(const NativeColdExecutionBoundaryToken& token);
    // 已有成员的精确Held映像转换，不增加成员或更换owner；第二活动执行site由原owner拒绝。
    [[nodiscard]] ExecutionGroupResult FollowImageExecution(const ExecutionGroupSessionEntry& displayed, std::uint64_t address,
        bool retainExecutionPages = false);
    [[nodiscard]] ExecutionGroupResult BindImageExecution(const ExecutionGroupSessionEntry& displayed,
        const std::wstring& modulePath, std::optional<std::uint32_t> rva, const std::string& exactExport);
    // 输入原owner、完整Held快照及冻结范围，复用该成员的原会话逐页读取；不求条件、不Continue。
    [[nodiscard]] ProcessMemorySnapshotResult CaptureMemory(const ExecutionGroupSessionEntry& displayed,
        const memory::Plan& plan, const std::atomic_bool* cancel = nullptr);
    [[nodiscard]] ExecutionGroupResult Close();
    // 输入集合内原owner，单独恢复并脱离该成员；保留成员和恢复账，不关闭其它目标或整个集合。
    [[nodiscard]] ExecutionGroupResult CloseMember(const OwnerIdentity& owner);
    // 旧成员必须完全clean；新的真实准入提供同强实例范围时才重开，不并存两个活动控制owner。
    // 本方法先保留旧owner未ACK队列与coverage，再沿同一集合/sample替换已关闭session并走原Attach。
    [[nodiscard]] ExecutionGroupResult ReopenCleanMember(const OwnerIdentity& owner,
        ExecutionGroupSite site, std::string_view collectionId);

    // 端侧可用于资格显示；实际操作还会回读并再次核对，不接受单独 stopId 或历史索引。
    // displayed可为往返票据投影；current必须是原owner回读，取消助手的恢复事实只由current确认。
    [[nodiscard]] static bool Matches(const NativeControlResult& displayed, const NativeControlResult& current,
        const char** mismatch = nullptr); // 同一核对返回实际拒绝项，调用侧不再把全部失配折叠成stale。
    [[nodiscard]] static bool MatchesStep(const NativeControlResult& displayed, const NativeControlResult& current);
    [[nodiscard]] static bool MatchesPause(const NativeControlResult& displayed, const NativeControlResult& current);
    [[nodiscard]] static bool CanPauseMember(const ExecutionGroupMember& member); // 精确Held或可暂停运行，混合按钮按全部成员评估。
    [[nodiscard]] static bool CanContinueMember(const ExecutionGroupMember& member); // 有资格的精确Held或明确Armed运行。
    [[nodiscard]] static bool CanAddRangeMember(const ExecutionGroupMember& member); // 完整Held的NX成员；手动暂停可追加。

private:
    class Impl;
    [[nodiscard]] ExecutionGroupResult ApplySessions(std::span<const ExecutionGroupSessionEntry> sessions, bool all, bool pause,
        ExceptionDisposition disposition = ExceptionDisposition::Default); // 先核验全部owner，再走同一混合执行路径。
    std::unique_ptr<Impl> impl_;
};

} // namespace ks::cli::behavior_analysis::control
