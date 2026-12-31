#pragma once

#include "NativeDebugOwner.h"
#include "NativeStopCondition.h"
#include "SuspendedImageLaunch.h"
#include "ProcessGroupMemorySnapshot.h"
#include "../Rules/RuleExpression.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace Ksword::BehaviorAnalysis { class ProjectDocument; struct ProjectResult; struct ProjectNativeExecutionReceipt; }

namespace ks::cli::behavior_analysis::control {

class CooperativeBreakpointGate; // 间接绑定启动许可，在本会话工作线程上串行推进。

// 检查快照是否持有本会话可控制的写入、私有执行或步进事件；不查询现场，也不授予旧令牌资格。
[[nodiscard]] const EventResponsibility* DataWatchHeldStop(const NativeControlResult& state) noexcept;
// 输入原会话已发布快照，仅判断主动暂停按钮资格；实际请求由原owner再次核验。
[[nodiscard]] bool CanPauseDataWatchSession(const NativeControlResult& state) noexcept;
// 仅当步进回执的原生事件与当前停止组一致时为真，原写入条件不作用于普通步进停点。
[[nodiscard]] bool IsDataWatchStepStop(const NativeControlResult& state) noexcept;
// 输入显示快照，返回同址私有写转执行按钮资格；只作界面提示，原owner仍核对现场和完整票据。
[[nodiscard]] bool CanFollowDataWatchPrivateExecution(const NativeControlResult& state) noexcept;

struct DataWatchConditionDecision {
    NativeEventKey event; // 已经求值的唯一原生事件。
    std::string groupId; // 求值时所属的冻结停止组。
    std::uint64_t stateRevision = 0; // 求值时的停止组修订。
    Ksword::BehaviorAnalysis::Rules::Evaluation evaluation; // 三值及求值故障，均来自同一冻结快照。
    std::optional<ReleaseResult> release; // 实际自动继续回执；集合保留Unknown时为空，旧单目标策略不变。
    const char* failureStage = nullptr; // 自动继续失败的诊断，要求显式清退。
    std::uint32_t releaseError = 0; // 自动继续失败时原生错误码。
};

struct DataWatchConditionReport {
    std::uint64_t trueCount = 0; // 条件为真并发布停点的次数。
    std::uint64_t falseCount = 0; // 条件为假的次数。
    std::uint64_t unknownCount = 0; // 字段未知或求值失败的次数。
    std::optional<DataWatchConditionDecision> last; // 最近一次求值，可能晚于最近一次手动停点。
};

// 在调用方已有的串行工作线程执行所有操作及销毁。一个实例只创建一个子进程。
// Close 可能返回尚未清退的原生状态。保留会话并 Query 或再次 Close，直到确认 clean。
class OwnedDataWatchSession final {
public:
    // 集合传true保留未知条件；默认false兼容旧单目标假/未知自动继续的已验语义。
    explicit OwnedDataWatchSession(bool holdUnknownCondition = false, HANDLE publicationEvent = nullptr);
    ~OwnedDataWatchSession();
    OwnedDataWatchSession(const OwnedDataWatchSession&) = delete;
    OwnedDataWatchSession& operator=(const OwnedDataWatchSession&) = delete;

    // 用户明确授权后调用。路径为本机非根目录下的绝对 DOS 路径，导出名区分大小写，宽度为 1/2/4/8 字节。
    // 先核对盘上标记和数据范围，再启动并提交原生绑定。可选条件通过 PrepareDataWatchCondition 编译。
    [[nodiscard]] NativeControlResult Start(const std::wstring& path, const std::string& exportName, std::uint32_t width,
        Ksword::BehaviorAnalysis::Rules::PreparedPredicate condition = {}, bool indirect = false,
        std::string_view sampleId = {});
    // 显式选择私有执行入口；输入8字节映像数据指针导出，返回原owner的武装/失败回执。
    // 不将零宽度解释为写入，不创建另一个owner；沿同一Ready/Gate启动链路。
    [[nodiscard]] NativeControlResult StartPrivateExecution(const std::wstring& path, const std::string& exportName,
        Ksword::BehaviorAnalysis::Rules::PreparedPredicate condition = {}, std::string_view sampleId = {});
    // 通用非合作EXE：创建挂起，原owner确认模块入口DR0后才归还初始一次挂起。
    // 省略rva使用PE AddressOfEntryPoint；入口命中后保持停止，继续/步进沿本会话原令牌。
    [[nodiscard]] NativeControlResult StartSuspendedImage(const std::wstring& path,
        std::optional<std::uint32_t> rva = {}, Ksword::BehaviorAnalysis::Rules::PreparedPredicate condition = {},
        std::string_view sampleId = {}, const SuspendedImageLaunchOptions& options = {});
    // 只读本轮真实启动阶段；TLS/loader覆盖与API Agent Ready分别报告，不凭Armed推断。
    [[nodiscard]] std::optional<SuspendedImageLaunchReceipt> LaunchReceipt() const;
    // 同一worker借用本会话新建进程的创建句柄；仅在会话存活期间有效，不能关闭或存入UI。
    [[nodiscard]] HANDLE LaunchedProcessHandle() const noexcept;
    // 两端后台可直接关注已运行实例的私有地址，无EXE导出或合作握手。
    // width=0为执行，1/2/4/8为写入；调用方显式授权后在原串行worker执行。
    [[nodiscard]] NativeControlResult AttachPrivateAddress(std::uint32_t pid, std::uint64_t creationFileTime,
        std::uint64_t address, std::uint32_t width,
        Ksword::BehaviorAnalysis::Rules::PreparedPredicate condition = {}, std::string_view sampleId = {},
        std::uint64_t privateRangeBytes = 0, bool observationOnly = false,
        std::uint32_t monitoredTid = 0, std::uint64_t monitoredThreadCreation = 0, bool imageWritePages = false,
        const NativeColdExecutionArmOptions& coldExecutionArm = {}, bool retainDebugThreadEntries = false,
        bool holdBreakpointExceptions = false, bool imageWriteProcess = false);
    [[nodiscard]] NativeControlResult AttachSelectedStack(std::uint32_t pid, std::uint64_t creationFileTime,
        std::uint32_t tid, std::uint64_t threadCreation, std::uint64_t address, std::uint32_t width,
        const NativeSelectedStackDeclaration& declaration, std::string_view sampleId);
    [[nodiscard]] NativeSelectedStackBatch ReadSelectedStackRecords();
    [[nodiscard]] NativeSelectedStackEvidenceBatch ReadSelectedStackEvidence();
    [[nodiscard]] bool AcknowledgeSelectedStackRecord(const OwnerIdentity& owner, std::string_view lease, std::uint64_t sequence);
    [[nodiscard]] NativeControlResult EndSelectedStackLease(std::string_view lease);
    // 在原worker附加已有实例的普通模块执行位置；RVA与精确PE导出二选一，不使用PDB符号。
    // 调用方冻结PID/创建时间、绝对模块路径与条件，结果仍由同一个NativeDebugOwner回读。
    [[nodiscard]] NativeControlResult AttachImageExecution(std::uint32_t pid, std::uint64_t creationFileTime,
        const std::wstring& modulePath, std::optional<std::uint32_t> rva, const std::string& exportName,
        Ksword::BehaviorAnalysis::Rules::PreparedPredicate condition = {}, std::string_view sampleId = {},
        std::optional<std::string> imageSha256 = std::nullopt,
        bool waitForModule = false, std::uint32_t initialThreadId = 0, std::uintptr_t createdProcessHandle = 0,
        std::uint32_t monitoredTid = 0, std::uint64_t monitoredThreadCreation = 0, bool retainDebugThreadEntries = false,
        bool holdBreakpointExceptions = false, std::optional<NativeImageSite> expectedImageSite = std::nullopt);
    // 回读原生状态。结果按值跨线程传递，诊断字符串具有静态存储期。
    [[nodiscard]] NativeControlResult Query();
    // 为同采样API等只读准入回读原owner；不应用条件、打开合作Gate或提交自动Continue。
    [[nodiscard]] NativeControlResult QueryWithoutCondition();
    [[nodiscard]] NativeControlResult QueryCachedWithoutCondition(); // 明确标记cached/未发布，不授当前proof。
    [[nodiscard]] NativeControlPublication ReadPublishedControl() const noexcept;
    // 精确回读原group/request释放账；关闭后仍可查询，不求条件、不Continue，也不借最新事件补票。
    [[nodiscard]] NativeControlResult QueryRelease(std::string_view groupId, std::string_view requestId);
    [[nodiscard]] bool RetainReleaseReadback(std::string_view groupId, const NativeEventKey& event);
    [[nodiscard]] bool AcknowledgeReleaseReadback(std::string_view groupId);
    // 只转发原owner的不可变异常队列；读取不删除、不求条件，也不触发Gate或Continue。
    [[nodiscard]] NativeExceptionBatch ReadExceptionRecords();
    [[nodiscard]] NativeExceptionCoverageSnapshot ReadExceptionCoverage();
    // 只读原owner的loader来源；关闭后仍转发，worker异常向调用方传播，null仅表示从未取得来源。
    [[nodiscard]] std::shared_ptr<const NativeImageLoadEvidence> ReadImageLoadSource();
    // 输入完整原owner及精确队首键；沿同一原生队列确认，最后成功ACK的重复请求幂等。
    [[nodiscard]] bool AcknowledgeExceptionRecord(const OwnerIdentity& owner, const NativeExceptionRecordKey& key);
    [[nodiscard]] NativeStackInstructionBatch ReadStackInstructionRecords();
    [[nodiscard]] NativeStackInstructionCoverageSnapshot ReadStackInstructionCoverage();
    [[nodiscard]] bool AcknowledgeStackInstructionRecord(const OwnerIdentity& owner, const NativeStackInstructionRecordKey& key);
    [[nodiscard]] bool AcknowledgeDebugThreadEntry(const NativeControlResult& displayedStop);
    [[nodiscard]] NativeControlResult SetThreadTracking(std::uint32_t tid, std::uint64_t creation, bool tracking);
    [[nodiscard]] std::uint32_t RegisterAgentLoaderThread(std::uintptr_t process, std::uintptr_t thread);
    [[nodiscard]] NativeControlResult BindObservationImageSite(const NativeObservationImageSiteRequest& request);
    [[nodiscard]] NativeControlResult RetireObservationImageSite(std::string_view requestId);
    // 输入点击时的原会话快照，在既有调试附加中请求主动下断；返回接受不代表已经停止。
    [[nodiscard]] NativeControlResult Pause(const NativeControlResult& displayedSession,
        const NativeImageProtectionRequest* protection = nullptr);
    // 将点击时展示的原生快照按值入队。使用其中的精确事件与修订继续，旧快照会被拒绝。
    [[nodiscard]] NativeControlResult Continue(const NativeControlResult& displayedStop,
        ExceptionDisposition disposition = ExceptionDisposition::Default);
    // 保留原写入事件和冻结条件，仅转换当前同址私有RWX起点；不继续、不重启目标、不创建owner。
    [[nodiscard]] NativeControlResult FollowPrivateExecution(const NativeControlResult& displayedStop);
    // 原会话完整Held下转换为精确映像地址；用户暂停票据和旧写入事实均不消费。
    [[nodiscard]] NativeControlResult FollowImageExecution(const NativeControlResult& displayedStop, std::uint64_t address,
        bool retainExecutionPages = false);
    // 原Held内按模块/RVA或精确导出重绑普通映像入口；保留线程范围和原停止令牌。
    [[nodiscard]] NativeControlResult BindImageExecution(const NativeControlResult& displayedStop,
        const std::wstring& modulePath, std::optional<std::uint32_t> rva, const std::string& exactExport);
    // 完整Held下纳入新的NX范围；输入点击时原停止快照及范围，不执行条件自动继续。
    [[nodiscard]] NativeControlResult AddPrivateExecutionRange(const NativeControlResult& displayedStop,
        std::uint64_t address, std::uint64_t bytes);
    [[nodiscard]] NativeMappingCheckResult CheckMapping(const OwnerIdentity& owner,
        const NativeControlResult& displayed, NativeMappingSpan range, std::uint64_t generation);
    [[nodiscard]] NativeMappingLifecycleReceipt ObserveMappingLifecycle(const OwnerIdentity& owner,
        std::uint32_t sourcePid, std::uint64_t sourceCreation, std::uint64_t sourceSessionIdentity,
        const ks::winapi_monitor::ApiMonitorEventPacket& packet);
    // 原停止令牌下重新武装已有NX页；不应用条件、不继续，也不新增范围或暂停责任。
    [[nodiscard]] NativeControlResult RearmPrivateExecutionPages(const NativeControlResult& displayedStop,
        const NativeImageProtectionRequest* protection = nullptr);
    [[nodiscard]] NativeControlResult DeferExecution(const NativeControlResult& displayedStop);
    [[nodiscard]] NativeControlResult ResumeDeferredExecution(const NativeDeferredExecutionKey& key);
    [[nodiscard]] NativeControlResult SubmitColdExecution(const NativeColdExecutionRequest& request);
    [[nodiscard]] NativeControlResult QueryColdExecution(const OwnerIdentity& owner, std::string_view requestId);
    [[nodiscard]] NativeControlResult ReleaseColdExecutionBoundary(const NativeColdExecutionBoundaryToken& token);
    // 用点击时快照中的精确事件线程提交原生步进；继续与步进共用单调释放序列。
    [[nodiscard]] NativeControlResult Step(const NativeControlResult& displayedStop, NativeStepMode mode);
    // 取消当前显示的步进请求。旧请求不能中止后来发起的步进；取消后仍回读实际停点。
    [[nodiscard]] NativeControlResult CancelStep(const NativeControlResult& displayedStep);
    // 请求原所有者清退并返回它的实际回执。
    [[nodiscard]] NativeControlResult Close();
    // 原会话串行读取显示时的精确停点；不触发条件自动继续、不改变停止令牌。
    [[nodiscard]] ProcessMemorySnapshotResult CaptureMemory(const NativeControlResult& displayedStop,
        const memory::Plan& plan, const std::atomic_bool* cancel = nullptr);
    // 输入当前显示停点并保存真实执行观测或受控映像写事务；普通数据写不生成证据。调用方持项目写租约。
    [[nodiscard]] Ksword::BehaviorAnalysis::ProjectResult SaveExecution(Ksword::BehaviorAnalysis::ProjectDocument& project,
        std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence,
        const NativeControlResult& displayedStop, Ksword::BehaviorAnalysis::ProjectNativeExecutionReceipt& receipt);
    // 原worker在Close后继续排空恢复/ACK，调用者沿原raw-native游标逐条保存，pending清零才结束writer。
    [[nodiscard]] Ksword::BehaviorAnalysis::ProjectResult SaveSelectedStackEvidence(Ksword::BehaviorAnalysis::ProjectDocument& project,
        std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence,
        Ksword::BehaviorAnalysis::ProjectNativeExecutionReceipt& receipt);
    // 只读身份供同线程项目归档绑定；历史档案不能替换该身份或本会话的原 owner。
    [[nodiscard]] const OwnerIdentity& Identity() const noexcept { return identity_; }
    // 与 Query/Continue/Close 同线程回读冻结的求值计数和最近判断，不执行新控制操作。
    [[nodiscard]] const DataWatchConditionReport& ConditionReport() const noexcept { return conditionReport_; }

private:
    struct AbortedLaunch;
    // 两个显式启动入口共用创建与身份核对；execute为真时仅接受间接执行和零写入宽度。
    [[nodiscard]] NativeControlResult StartBound(const std::wstring& path, const std::string& exportName,
        std::uint32_t width, Ksword::BehaviorAnalysis::Rules::PreparedPredicate condition, bool indirect,
        std::string_view sampleId, bool execute);
    // 只处理尚未交给调试所有者的失败启动，保留句柄直到确认退出。
    [[nodiscard]] NativeControlResult ObserveAbortedLaunch(bool requestTermination);
    // 使用新快照求值；假值自动继续，未知按构造策略保留或继续，真值保持原停点。
    [[nodiscard]] NativeControlResult ApplyCondition(NativeControlResult state);
    // 使用调用方已核验的原生令牌提交继续。自动和手动操作共享同一个序列。
    [[nodiscard]] NativeControlResult ReleaseWrite(const NativeControlResult& state, const EventResponsibility& stop,
        ExceptionDisposition disposition = ExceptionDisposition::Default);
    // 核对显示快照与当前快照的完整停止身份及条件资格，失败时保留当前回执。
    [[nodiscard]] bool MatchesDisplayedStop(const NativeControlResult& displayed, const NativeControlResult& current) const;

    OwnerIdentity identity_; // 本会话独立身份，继续提交给同一个原生账本。
    HANDLE publicationEvent_ = nullptr; // 只借用集合的通知event，寿命覆盖本会话的全部owner。
    std::unique_ptr<NativeDebugOwner> owner_; // 原生调试线程和清退责任的所有者。
    std::unique_ptr<SuspendedImageLaunch> imageLaunch_; // 在owner之前销毁，负责尚未归还的创建挂起。
    std::unique_ptr<AbortedLaunch> aborted_; // 首次执行前撤销的启动及其回执。
    std::unique_ptr<CooperativeBreakpointGate> launchGate_; // 仅间接私有内存模式等待初始化并控制业务放行。
    Ksword::BehaviorAnalysis::Rules::PreparedPredicate condition_; // 本次生效的冻结谓词。
    DataWatchConditionReport conditionReport_; // 不与页面的下一次输入草稿共享。
    std::uint64_t releaseSequence_ = 0; // 按原生滚动账本约定生成继续请求 ID。
    std::uint64_t followSequence_ = 0; // 独立follow/N票据，不消费继续和单步流水。
    std::uint64_t imageFollowSequence_ = 0; // 独立image-follow/N流水，不与私有转换或Continue复用。
    std::uint64_t rangeSequence_ = 0; // 独立range/N票据，不消费继续、步进或follow序列。
    std::uint64_t pauseSequence_ = 0; // 原执行owner主动暂停的独立pause/N流水。
    bool closing_ = false; // 关闭一经请求，停止接受继续和启动。
    // 原队首保存事务：已写段在精确ACK失败后只重试ACK，不重复追加或借其它项目占号。
    std::shared_ptr<const NativeSelectedStackRecord> selectedSaveRecord_;
    std::shared_ptr<Ksword::BehaviorAnalysis::ProjectNativeExecutionReceipt> selectedSaveReceipt_;
    const Ksword::BehaviorAnalysis::ProjectDocument* selectedSaveProject_ = nullptr;
    std::string selectedSaveProjectId_; // 原项目身份；同一对象后来重开其它项目也不能借旧回执。
    std::optional<std::uint64_t> selectedSavePrevious_;
    bool selectedSaveWriteFailed_ = false;
    bool selectedSaveAcknowledged_ = false;
    std::shared_ptr<const NativeSelectedStackEvidence> selectedEvidenceSaveRecord_;
    std::shared_ptr<Ksword::BehaviorAnalysis::ProjectNativeExecutionReceipt> selectedEvidenceSaveReceipt_;
    const Ksword::BehaviorAnalysis::ProjectDocument* selectedEvidenceSaveProject_ = nullptr;
    std::string selectedEvidenceSaveProjectId_;
    std::optional<std::uint64_t> selectedEvidenceSavePrevious_;
    bool selectedEvidenceSaveFailed_ = false, selectedEvidenceSaveAcknowledged_ = false;
    bool holdUnknownCondition_ = false; // 构造时冻结，集合未知条件可调查和显式继续，不热改旧单目标行为。
};

} // namespace ks::cli::behavior_analysis::control
