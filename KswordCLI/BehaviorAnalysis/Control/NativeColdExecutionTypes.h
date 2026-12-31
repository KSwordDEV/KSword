#pragma once

#include "StopLedger.h"

namespace ks::cli::behavior_analysis::control {

// 必须在原observation Arm前显式选择；不能为已Continue的CREATE补保留票据。
enum class NativeColdBoundaryPolicy { Disabled, RetainCreate };
struct NativeColdExecutionArmOptions {
    NativeColdBoundaryPolicy boundaryPolicy = NativeColdBoundaryPolicy::Disabled;
    bool operator==(const NativeColdExecutionArmOptions&) const = default;
};

enum class NativeColdExecutionKind { MemoryRange, ImageEntry };
enum class NativeColdExecutionState { PendingBoundary, Prepared, Installed, Rejected, Cancelled };
enum class NativeColdBoundaryState { Waiting, Retained, Unavailable, ReleasePending, Released, Indeterminate, RetiredOnExit };

struct NativeColdExecutionRequest {
    OwnerIdentity owner;
    std::string requestId; // 独立目录的非空幂等ID，无wire长度上限，不复用StopLedger释放ID格式。
    std::uint32_t pid = 0;
    std::uint64_t processCreationTime = 0;
    NativeColdExecutionKind kind = NativeColdExecutionKind::MemoryRange;
    std::uint64_t address = 0;
    std::uint64_t bytes = 0; // 当前AMD64自有页为4KiB；MemoryRange为整页范围，ImageEntry必须为0。
    bool operator==(const NativeColdExecutionRequest&) const = default;
};

struct NativeColdBoundaryThread {
    ThreadIdentity identity;
    std::uint32_t tid = 0;
    std::uint64_t creationTime = 0;
};

// 仅由原owner在真实CREATE_PROCESS事件内生成。不包含Held、release/N或执行授权。
struct NativeColdExecutionBoundaryToken {
    OwnerIdentity owner;
    NativeEventKey originalEvent;
    std::uint32_t pid = 0;
    std::uint64_t processCreationTime = 0;
    NativeColdBoundaryThread eventThread;
    std::uint64_t requestSetRevision = 0; // 新请求/安装准备使旧解除票据失效；原事件及强身份不变。
    std::uint64_t initialImageEntry = 0; // 原CREATE内按真实映像基址读取PE入口并核验执行节/映射。
    std::uint64_t initialImageBase = 0; // 原CREATE_PROCESS事件的lpBaseOfImage，不从loader列表补值。
    std::uint64_t initialThreadStartAddress = 0; // 原lpStartAddress独立保留，可为空，不冒充PE入口。
};

struct NativeColdExecutionReceipt {
    NativeColdExecutionRequest request;
    NativeColdExecutionState state = NativeColdExecutionState::PendingBoundary;
    std::optional<NativeColdExecutionBoundaryToken> boundary;
    bool installed = false;
    bool rollbackComplete = true;
    bool cancelRequested = false; // Prepared取消后仍须提交真实安装结果，再沿原Close恢复。
    std::uint64_t base = 0, bytes = 0, imageBindingRevision = 0;
    const char* stage = "cold-execution-pending-boundary";
    std::uint32_t win32Error = 0;
};

struct NativeColdExecutionSnapshot {
    NativeColdBoundaryState boundaryState = NativeColdBoundaryState::Waiting;
    std::optional<NativeColdExecutionBoundaryToken> boundary;
    std::optional<NativeColdExecutionBoundaryToken> releaseToken; // 仅完整请求集全部成功时提供；空请求集允许。
    std::vector<NativeColdExecutionReceipt> requests; // 仅显式Snapshot(true)填充，常规owner回读不遍历/复制目录。
    std::size_t requestCount = 0;
    std::size_t unfinishedRequests = 0; // 包含Pending/Prepared/Rejected/Cancelled；失败项不从水位消失。
    bool closing = false;
    bool recoveryRequired = false;
    bool cleanupConfirmed = false; // 原owner显式恢复并核验全部责任后的清退事实，非范围安装成功。
    std::uint64_t initialEntryConsumedEvent = 0; // 原PE入口正常Continue时消费；不冒充指令完成。
    bool initialEntryProtectionRestored = false; // false可表示同页仍有其它入口引用。
    const char* firstFailureStage = nullptr;
    std::uint32_t firstError = 0;
    std::uint32_t continueDisposition = 0; // 仅原owner实际Continue成功后发布。
};

// 原owner及Owned两层共享的Handoff接口契约：
// NativeDebugOwner/OwnedDataWatchSession（沿原Invoke，不应用条件）：
//   NativeControlResult SubmitColdExecution(const NativeColdExecutionRequest&);
//   NativeControlResult QueryColdExecution(const OwnerIdentity&, std::string_view requestId);
//   NativeControlResult ReleaseColdExecutionBoundary(const NativeColdExecutionBoundaryToken&);
// OwnedExecutionGroup（完整owner路由，不用Held Matches作冷态前置）：
//   ExecutionGroupResult SubmitColdExecution(const NativeColdExecutionRequest&);
//   ExecutionGroupResult QueryColdExecution(const OwnerIdentity&, std::string_view requestId);
//   ExecutionGroupResult ReleaseColdExecutionBoundary(const NativeColdExecutionBoundaryToken&);
// NativeControlResult新增字段：
//   optional<NativeColdExecutionSnapshot> coldExecutionState; // 边界/审计读取
//   optional<NativeColdExecutionReceipt> coldExecution;       // 本次精确requestId回执
// Arm选项：NativeBreakpointRequest/ExecutionGroupSite新增coldExecutionArm；
// AttachPrivateAddress末尾追加const NativeColdExecutionArmOptions& coldExecutionArm = {}。
// Disabled为普通旧入口。RetainCreate只接受observationOnly、全进程且无显式执行站点。
// 原owner接线须核验AMD64及真实系统页大小为4KiB，不能把本版页契约泛化为其它架构。
// 初次Arm后不得把Disabled升级为RetainCreate；缺原事件立即返回Unavailable/ERROR_NOT_SUPPORTED，
// 不新建owner、不调用Pause、不等下一事件、不在运行态更改保护。
//
// 接线时序（本文件不实现Owner/Owned*方法）：
// 1. Arm前冻结RetainCreate；CREATE内比对原hProcess对象/FILETIME和hThread对象/代次，
//    把原event_留在原debug线程。ledgerOwned=false，无FrozenStopGroup/命中/用户暂停票据。
//    ntdll尚未可解析不妨碍保留；原awaitingAttachBreak/awaitingLoaderBreak责任原样存在。
// 2. attached+真实Retained即可让创建观察退出同目标装页排队；不要求CanPause/Agent Ready。
//    Submit只有原边界仍在才Prepare/安装；PendingBoundary不等价于范围ACK。
//    成功回执必须精确匹配request/owner/进程代次且installed=true，NX实际核验成功。
//    cancelRequested或closing时不能发成功范围ACK；边界诊断字段不等于releaseToken。
// 3. 后续APC可在同一事件内提交更多范围；同request幂等，冲突拒绝，新请求使旧token失效。
//    不更改调用方初始Suspend计数，不在目录中创建scope或AgentReady。
// 4. 首次Resume入站沿最新完整token调用ReleaseColdExecutionBoundary；原owner复核无用户
//    保留/失败及全部NX后才Continue原CREATE(DBG_CONTINUE)。该接口绝不ResumeThread。
//    原API仍由Hook原路径执行；原生Continue失败不得给出边界解除成功。
//    无范围请求的首次Resume可直接解除真实CREATE；任一Pending/Prepared/Rejected/Cancelled
//    都禁止正常解除，不能从请求集删除或忽略失败项以取得新token。
// 5. CREATE保留期间暂停原附加等待计时；释放后恢复剩余附加等待，不假装助手/loader已完成。
//    原附加助手EXIT_THREAD及loader收尾按原request的观察责任核对，不能要求binding仍为观察。
//    已转换NX用VerifyBoundSite完成核验，不重新按旧观察请求安装/重置NX目录。
//    StartAgent仍只在真实CanPause时调用；首次入口NX且Ready未到沿现deferred/replay路径。
//    只允许确认为原CREATE入口且仅剩初始附加助手的责任；助手CREATE_THREAD身份已到仍可精确排空。
//    显式暂停、其它挂起债、step/page恢复责任和loader责任仍阻止defer。
// 6. Close先取消Pending、结清安装事务并恢复原owner所有保护/挂起，再继续原CREATE/脱离。
//    原native责任尚未结清时不得clean；不可用/失败回执不因清退被改成installed。
//    Prepared取消只记cancelRequested，不抹掉在途事务；必须CompleteInstall提交真实结果。
//    失败时原owner页对象保留全部恢复债，目录不重建/析构页对象、不清除旧成功范围。
//    原owner恢复及核验完毕后CompleteCleanup，再BeginCleanupRelease继续原CREATE；
//    该清退入口不授成功范围ACK，原首错/失败回执持续保留。
//
// 首版只支持真实CREATE，不接管LOAD：已Continue的CREATE/LOAD无法重建；RetainCreate在Arm前
// 已启用却仍错过CREATE，必须报Unavailable。普通旧owner继续原Held接口或明确报不支持冷态。
// 不能把等待下一LOAD/Pause/新owner作为首次Resume的前置，也不改变旧显式入口/用户暂停时序。
// 若将来接LOAD，必须另有Arm时冻结的文件/映射身份和当时尚未Continue的真实LOAD；本版无此能力。
// Group接入另设SubmitColdExecution/ReleaseColdBoundary动作值，不投影为普通Continue。

} // namespace ks::cli::behavior_analysis::control
