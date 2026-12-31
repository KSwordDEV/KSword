#pragma once

#include "StopLedger.h"
#include "NativeStep.h"
#include "NativeColdExecutionTypes.h"
#include "NativeStackInstructionRecords.h"
#include "NativeMappingAdmissionLedger.h"
#include "NativeImageWriteProtection.h"
#include "NativeWow64StackProbe.h"
#include "NativeImageWriteLayout.h"
#include "NativeImageRangeContent.h"
#include "NativeImageWriteDecoder.h"
#include "NativeImageLoadEvidence.h"
#include "NativeProcessMitigations.h"
#include "NativeBreakpointImage.h"
#include "../../../shared/evidence/ApiMemoryLifecycleFields.h"

#include <memory>
#include <array>
#include <algorithm>
#include <string_view>

namespace ks::cli::behavior_analysis::control {

// 一个 owner 只绑定一个显式授权的原生 AMD64 进程实例；不承诺 owner 异常退出后的恢复。
enum class NativeTargetDisposition { Unspecified, ResumeAndDetach };

// 显式声明的字节租约，不是编译器对象/函数帧生命周期证明。一个owner只接受一次登记。
struct NativeSelectedStackDeclaration {
    std::string declarationId;
    std::uint64_t leaseMs = 0, rspMinimum = 0, rspMaximum = 0;
    std::uint64_t objectBase = 0, objectBytes = 0; // 可选caller声明业务边界，两者同时给出。
    std::vector<std::uint8_t> expected;
    bool operator==(const NativeSelectedStackDeclaration&) const = default;
};

struct NativePauseRequest {
    std::string requestId;
    std::uint32_t pid = 0;
    std::uint64_t processCreationTime = 0; // Windows FILETIME, unsigned 100 ns ticks
    bool explicitlyAuthorized = false;
    NativeTargetDisposition disposition = NativeTargetDisposition::Unspecified;
    bool operator==(const NativePauseRequest&) const = default;
};

// 默认映像/指针入口仅接纳当前宿主直接创建的合作子进程；显式映像附加仅用于普通执行。
// 路径为完整 DOS 路径；显式映像入口可选择等待尚未加载的模块，等待不表示已设防。
// RVA 由调用方确认是指令边界；名称只解析区分大小写的 PE 导出，不接受转发导出。
// privateAddress入口允许显式授权的既有同用户AMD64进程，冻结单地址或privateRangeBytes指定的私有范围。
struct NativeBreakpointRequest {
    NativePauseRequest target;
    std::wstring modulePath;
    std::optional<std::uint32_t> rva;
    std::string exportName;
    std::uint32_t writeWatchBytes = 0; // 0 为执行停点。1、2、4、8 为合作映像的对齐可写数据范围。
    bool writeWatchPointerExport = false; // 数据导出内保存 AMD64 指针，实际关注其指向的私有区间。
    bool executePointerExport = false; // 数据导出内的 AMD64 指针选择私有可执行位置；writeWatchBytes 必须为 0。
    std::uint64_t privateAddress = 0; // 非零时与映像/导出/RVA/指针模式互斥；0宽度执行，1/2/4/8宽度写。
    std::uint64_t privateRangeBytes = 0; // 非零仅配privateAddress且writeWatchBytes=0；4096整数倍，同私有分配，无固定页数上限。
    bool imageWritePages = false; // 同一显式地址/范围选择MEM_IMAGE可写页，撤W而非撤X；不使用虚拟化。
    bool imageWriteProcess = false; // 显式PID/创建时间选择可撤写映像页；observationOnly时仅自身主映像。
    bool explicitImageAttachment = false; // 仅普通映像执行允许附加既有目标，仍须完整显式进程授权和准入。
    std::optional<std::string> imageSha256; // 冻结定义约束；必须核对实际装载事件文件，不能仅检查同名盘上文件。
    bool waitForModule = false; // 仅显式普通映像执行允许，沿原LOAD_DLL事件等待首次加载；不自动重绑已卸载模块。
    std::uint32_t initialThreadId = 0; // 本宿主挂起创建的原始线程；在CREATE_PROCESS先武装，不等附加助手断点。
    bool observationOnly = false; // 显式纳入且不选择断点时，仅持原调试附加及暂停/清退账，不占DR0。
    NativeColdExecutionArmOptions coldExecutionArm; // 仅调用方已证明挂起创建且尚未Resume时显式保留CREATE。
    std::uint32_t monitoredTid = 0; // 非零只为此强线程安装硬件执行点，不扩展到其它线程。
    std::uint64_t monitoredThreadCreation = 0; // 与monitoredTid同时提供；单线程范围不使用进程级NX页。
    std::uintptr_t createdProcessHandle = 0; // 显式同worker挂起创建的借用句柄，仅初始准入比对真实对象。
    bool retainDebugThreadEntries = false; // 原采样worker具备先归档后ACK责任时才启用；线程限定owner不得扩大范围。
    std::optional<NativeSelectedStackDeclaration> selectedStack;
    bool holdBreakpointExceptions = false; // 显式会话策略，仅普通STATUS_BREAKPOINT；默认仍交还应用。
    std::optional<NativeImageSite> expectedImageSite; // 自动首准入的原远程站点；安装前必须精确相符，不按路径重选。
    bool archiveApplicationExceptionsBeforeContinue = false; // 显式进程观察：原Observation完成归档ACK后，才按NOT_HANDLED交还应用。
    bool collectImageContentExecution = false; // 内部实验显式准入；正式PID-only入口默认仅撤W／内容观察。
    bool operator==(const NativeBreakpointRequest&) const = default;
};

enum class NativeBreakpointState { Installing, Armed, Held, Retiring, Retired, Rejected, RecoveryRequired };

// 临时占用原纯观察owner的空执行站点；原观察请求和清退责任保留，不覆盖其它实际站点。
struct NativeObservationImageSiteRequest {
    std::string requestId;
    std::wstring modulePath;
    std::uint32_t rva = 0, tid = 0;
    std::uint64_t threadCreation = 0;
    std::string imageSha256;
    bool operator==(const NativeObservationImageSiteRequest&) const = default;
};

struct NativeExecutionRange {
    std::uint64_t base = 0;
    std::uint64_t bytes = 0;
    std::uint64_t allocationBase = 0;
    std::uint64_t imageEntry = 0; // 非零仅授权该映像精确入口；页内其它取指仍由原NX事务放行。
    std::uint64_t imageRevision = 0; // 同owner追加入口的代次，不冒充系统映像装载代次。
    std::vector<std::uint8_t> imageEntryBytes; // Held时冻结的有限入口字节，供ACK及历史核对。
    std::uint32_t memoryType = 0; // 新采范围的真实MEM_PRIVATE/MEM_MAPPED/MEM_IMAGE；0仅保留旧档语义。
    std::uint64_t mappingGeneration = 0; // 原owner实际核验的准入代，旧快照不得按地址自动换代。
    std::string siteRequestId; // 非空为可独立撤权的自动临时入口；原出生范围保持空。
    std::uint32_t monitoredTid = 0;
    std::uint64_t monitoredThreadCreation = 0;
    std::string imageSha256;
    std::uint64_t imageLoadEventSerial = 0; // 本owner原LOAD_DLL坐标，不能按同路径重绑。
    bool automaticThreadEntry = false; // 仅原CREATE Held转换时设置；不从历史文档恢复控制资格。
    std::uint64_t threadEntryEventSerial = 0; // 独立DR0出生入口的原CREATE_THREAD事件，不借LOAD坐标。
    bool operator==(const NativeExecutionRange&) const = default;
};

// 原安装事件内实际读取的冲突状态；用于解释拒绝，不改变或接管外部调试状态。
struct NativeThreadDebugConflict {
    std::uint32_t tid = 0;
    std::uint64_t creationFileTime = 0;
    std::array<std::uint64_t, 4> addresses{};
    std::uint64_t dr6 = 0, dr7 = 0;
    std::uint32_t flags = 0;
};

// 同一次实际寄存器调用的冻结诊断；未请求/读取CONTROL时不填IP与flags。
struct NativeRegisterContextSnapshot {
    std::optional<std::uint64_t> ip;
    std::optional<std::uint32_t> flags;
    std::array<std::uint64_t, 4> addresses{};
    std::uint64_t dr6 = 0, dr7 = 0;
    bool wow64 = false;
};
struct NativeRegisterCallResult {
    std::uint32_t requestedContextFlags = 0;
    std::optional<std::uint32_t> returnedContextFlags;
    bool succeeded = false;
    std::uint32_t error = 0;
};
enum class NativeImageBreakpointFreeze { None, CoveredByOriginalDebugEvent, OwnedEntryDebugEvent };
struct NativeImageBreakpointRestoreDiagnostic {
    std::uint32_t pid = 0, tid = 0;
    std::uint64_t creationFileTime = 0, address = 0;
    NativeImageBreakpointFreeze freeze = NativeImageBreakpointFreeze::None;
    std::optional<NativeEventKey> frozenBy;
    std::optional<std::uint32_t> lifetimeWait, suspendReturn, suspendError, afterFailureLifetimeWait;
    std::optional<std::uint64_t> exitFileTime;
    bool suspendCalled = false;
};
struct NativeRegisterWriteDiagnostic {
    std::optional<NativeRegisterContextSnapshot> before, submitted, readback;
    std::optional<NativeRegisterCallResult> beforeRead, write, readbackRead, controlReadBeforeWrite;
    std::optional<NativeImageBreakpointRestoreDiagnostic> threadRestore;
};

// 页保护写异常与真实单步完成分别记录；字节来自同一原owner持有的目标。
struct NativeImageWriteObservation {
    std::uint64_t sequence = 0;
    std::uint64_t instructionAddress = 0;
    std::uint64_t faultAddress = 0;
    std::uint64_t writeAddress = 0;
    std::uint32_t tid = 0;
    std::uint64_t threadCreation = 0;
    std::vector<std::uint8_t> before, after;
    bool advanceSupported = false;
    bool completed = false; // 只在原TF完成且先恢复写保护、读回字节后为真。
    std::uint32_t decodeError = 0;
    std::optional<NativeImageWriteDecodeEvidence> decodeEvidence; // 旧档缺失保持未知，不从参考文件补证。
    std::optional<NativeImageWriteProtectionObservation> protection; // 同一原停点按值冻结；缺失不补造保护成功。
    std::optional<NativeImageWriteLayout> layout; // 原写前事件的只读PE头/节表；完成后仍保留原快照。
    std::optional<NativeImageRangeContent> rangeContent; // 原owner实读的精确operand基线与前次完成值。
};

// One actual instruction, completed by the original thread's TF transaction.
// The source operand version is local to this owner; it is not a whole-image version.
struct NativeImageContentExecution {
    NativeImageWriteObservation sourceWrite;
    std::uint64_t writeCompletedEventSerial = 0, faultEventSerial = 0, completedEventSerial = 0;
    std::uint64_t instructionAddress = 0, nextInstructionAddress = 0;
    std::uint32_t tid = 0;
    std::uint64_t threadCreation = 0;
    std::vector<std::uint8_t> instructionBytes, operandReadback;
    std::vector<NativeMappingSpan> changedIntersections;
};

// Ends optional NX observation only. Sources refer to archived completed stores;
// this receipt never proves execution or whole-image continuity.
struct NativeImageExecutionEnd {
    struct Source {
        std::uint64_t sequence = 0, completedEvent = 0;
        NativeMappingSpan range;
        std::uint64_t allocationBase = 0, mappingGeneration = 0, contentVersion = 0;
    };
    struct Page {
        std::uint64_t address = 0, allocationBase = 0, mappingGeneration = 0;
        std::uint32_t beforeProtection = 0, removeWriteProtection = 0;
    };
    std::vector<Source> sources;
    std::vector<Page> pages;
    std::string reason;
    std::uint64_t eventSerial = 0, startedTick = 0, endedTick = 0;
    std::uint32_t advances = 0;
    bool writeProtectionRestored = false;
    bool endedByCleanup = false; // Final original-protection/free-page cleanup; no continued remove-W coverage claim.
    bool endedByProcessExit = false; // The exact EXIT_PROCESS event retired the original address space.
};

struct NativeImageWriteFollowSource; // 原成功写后转换来源，定义在原receipt之后。
struct NativeImageWriteWatch;

// 原调试事件内的实际页选择结果；不是全进程连续覆盖或未发生写入的证明。
struct NativeImageWritePageSelection {
    std::uint64_t imageBase = 0, address = 0, bytes = 0, eventSerial = 0;
    std::uint32_t protection = 0, error = 0;
    const char* stage = "image-write-page-not-selected";
    bool selected = false;
};
struct NativeImageWriteContinuity;

struct NativeBreakpointBinding {
    std::string requestId;
    NativeBreakpointState state = NativeBreakpointState::Installing;
    std::uint64_t moduleBase = 0;
    std::uint64_t address = 0;
    std::uint32_t rva = 0;
    std::size_t enrolledThreads = 0;
    const char* stage = "breakpoint-installing";
    std::uint32_t win32Error = 0;
    std::uint32_t writeWatchBytes = 0; // 当前绑定的实际关注宽度。
    std::uint64_t pointerExportAddress = 0; // 非零表示间接绑定；address为硬件关注地址或rangeBytes页起点。
    std::uint64_t allocationBase = 0; // 绑定时回读的私有分配，不代表操作系统提供分配代次。
    std::uint64_t regionBase = 0;
    std::uint64_t regionBytes = 0;
    std::uint32_t regionProtection = 0; // 初始冻结保护；页模式临时NX不改写此来源。
    bool executePointerExport = false; // 间接执行绑定；不表示数据写入关注或分配代次证明。
    bool privateExecutionFollowAvailable = false; // 初次写入绑定冻结了同址RWX候选；仍须当前停点完整验证。
    bool explicitPrivateAddress = false; // 明确私有地址入口，无映像指针选择器，不证明分配代次。
    std::uint64_t rangeBytes = 0; // 0为单地址DR0；非零为整个NX范围字节数，address是4KiB对齐起点。
    std::vector<NativeExecutionRange> executionRanges; // 初始及成功新增范围；address/rangeBytes始终保留初始值。
    std::optional<std::string> imageSha256; // 原装载事件文件核验通过后的散列，不认证运行时页内容。
    bool waitingForModule = false; // 原owner已附加但精确模块尚未出现；address为0且无已安装断点。
    bool observationOnly = false; // 无断点的真实原owner附加，不冒充执行设防。
    std::uint32_t monitoredTid = 0; // 冻结的线程范围，0才表示整个进程。
    std::uint64_t monitoredThreadCreation = 0;
    bool monitoredThreadExited = false; // 原EXIT_THREAD事件确认选中线程终止，不随TID复用恢复。
    bool explicitImageAddress = false; // 原Held转换的精确MEM_IMAGE入口，不是私有范围或PE头推测入口。
    std::uint64_t imageBindingRevision = 0; // 同owner成功映像转换代次，不是操作系统装载代次。
    std::uint32_t allocationProtection = 0; // 精确映像入口首次冻结的分配保护。
    std::vector<std::uint8_t> imageEntryBytes; // 转换时有限入口字节；后续控制边界核验，非原子内容版本。
    std::optional<NativeThreadDebugConflict> debugConflict; // 安装失败时的原观察，清退后仍保留原因。
    bool imageWritePages = false;
    bool imageWriteProcess = false;
    std::vector<NativeImageWritePageSelection> imageWriteSelection;
    std::optional<NativeImageWriteObservation> imageWrite;
    std::uint32_t memoryType = 0; // 初始范围实际类型；不以explicitPrivateAddress旧入口名推断mapped为private。
    std::uint64_t mappingGeneration = 0; // 单站点原准入代；页目录逐range保存，不用imageRevision替代。
    NativeMappingSpan mappingRange; // 单站点实际核验的映射范围；不扩大原执行入口/线程授权。
    NativeMappingDecisionScope mappingScope = NativeMappingDecisionScope::None;
    std::optional<NativeMappingSpan> mappingAllocationExtent; // 准入查询实际遍历的原allocation/view边界。
    std::shared_ptr<const NativeImageWriteFollowSource> imageWriteFollow; // 随原精确绑定冻结，不是映射/内容版本证书。
    std::shared_ptr<const NativeImageWriteWatch> retainedImageWriteWatch; // 原撤写范围；与精确DR入口共存。
    bool independentImageEntry = false; // 原观察owner内独立强线程DR0责任；不改变主观察/CREATE范围。
};

// 原owner串行核对的资格及可选缓存键；返回键仍须在每次命中/ACK前重核。
struct NativeMappingCheckResult {
    NativeMappingDecision decision;
    std::optional<NativeMappingContentKey> contentKey;
    std::uint32_t win32Error = 0;
};

// 外部完整原包保留在原owner来源历史并随原loader终档保存；缺共同时间仍为Unknown，
// 不冒充本地查询、实际释放范围或可与native事件排序的操作发生坐标。
struct NativeImageProtectionRequest {
    NativeMappingSpan range;
    DWORD protection = 0;
    std::uint64_t operationId = 0;
    DWORD sourcePid = 0, sourceTid = 0;
    std::uint64_t sourceCreation = 0, sourceThreadCreation = 0;
    DWORD phase = 0; // kind11: successful return / before call / failed return.
    bool beforeCallRequired = false; // v8 terminal phases must close their authenticated begin.
    std::uint64_t imageLoadSerial = 0; // Original loader event, retained across all three phases.
    bool operator==(const NativeImageProtectionRequest&) const = default;
};

struct NativeImageProtectionReceipt {
    NativeImageProtectionRequest request;
    NativeEventKey event;
    std::string pauseRequestId;
    std::optional<std::uint64_t> appliedQpc;
};

struct NativeMappingLifecycleReceipt {
    bool accepted = false;
    bool duplicate = false;
    bool conflict = false;
    bool qualificationRevoked = false;
    bool protectionChange = false;
    bool protectionSucceeded = false;
    bool protectionWin32Api = false;
    bool protectionExtendedApi = false;
    bool imageWriteWatchOverlap = false;
    bool imageWriteCoverageLost = false;
    bool requestedProtectionAllowsWrite = false;
    std::uint64_t protectionBase = 0, protectionBytes = 0;
    std::uint64_t protectionPagesOverlapped = 0, protectionPagesVerified = 0, protectionPagesUnverified = 0;
    std::uint64_t firstUnverifiedProtectionPage = 0;
    std::int32_t protectionStatus = 0;
    bool protectionReturnValid = false;
    std::uint32_t oldProtection = 0, newProtection = 0, firstUnverifiedExpectedProtection = 0;
    std::uint32_t firstUnverifiedActualProtection = 0, protectionVerificationError = 0;
    bool firstUnverifiedActualProtectionKnown = false;
    std::uint32_t win32Error = 0;
};

// 一次写入停点时读到的变化区间，供三端对账。掩码第 n 位对应起点后第 n 字节。
struct NativeDataChange {
    std::uint32_t watchedBytes = 0;
    std::uint32_t changedByteMask = 0;
    std::uint64_t enrolledAfterStop = 0; // 首次停点前登记为 0，之后登记使用彼时的停点序号。
};

struct NativeBreakpointHit {
    std::string requestId;
    std::uint64_t address = 0;
    std::optional<NativeDataChange> dataChange; // 执行停点为空，写入停点只在实际字节变化时发布。
    std::uint64_t mappingGeneration = 0; // 命中时冻结的原准入代，后续转换不回写这项来源。
    NativeMappingSpan mappingRange; // 原事件实际命中/故障地址，续行不按同址新代补票。
};

enum class NativeControlStatus {
    Idle, Accepted, Held, Released, Detached, Ended, ClosePending, Closed,
    Rejected, RecoveryRequired
};

enum class NativeStopReason { None, Breakpoint, NativeStep, ManualPause, DebugThreadCreate, BreakpointException };
// Preempted保留抢先到达的真实命中；该请求发出的助手中断仍由原owner排空。
enum class NativeArmedPauseState { Pending, Held, Preempted, Rejected, Cancelled, Ended, RecoveryRequired };

struct NativeArmedPauseReceipt {
    OwnerIdentity owner;
    NativePauseRequest request;
    NativeArmedPauseState state = NativeArmedPauseState::Pending;
    std::optional<std::string> groupId;
    std::optional<NativeEventKey> event;
    const char* stage = "armed-pause-requested";
    std::uint32_t win32Error = 0;
};

// 修订1异常采集来源；缺对象表示旧档，不从地址宽度猜测旧档架构。
struct NativeExceptionCapture {
    unsigned revision = 1; // 当前可解释的冻结记录修订。
    std::uint32_t targetMachine = 0; // IsWow64Process2核验的实际目标机器类型。
    std::uint32_t contextMachine = 0; // 0表示本事件模式未确认，不能发布寄存器或栈界。
    std::uint32_t pointerBytes = 0; // 本事件已确认上下文的指针字节数。
    std::array<std::uint64_t, 8> gpr{}; // AX/CX/DX/BX/SP/BP/SI/DI原值；未知时不序列化。
    std::uint64_t ip = 0; // 同事件原IP，不以异常地址代替。
    std::uint32_t flags = 0; // 原EFlags。
    std::uint32_t cs = 0, fs = 0; // 原段选择子，用于模式及TEB32来源核验。
    std::uint32_t modeProof = 0; // 1=两份当前控制上下文一致；2=原异常地址等于PE32内的WOW64 EIP。
    std::optional<std::uint64_t> teb; // 原线程NT_TIB地址，WOW64来自FS描述符基址。
    std::uint32_t modeError = 0; // 模式/读取失败的原错误，未知不能补零现场。
    bool operator==(const NativeExceptionCapture&) const = default;
};

struct NativeExceptionDebugContext {
    std::uint32_t flags = 0;
    std::uint64_t dr0 = 0, dr1 = 0, dr2 = 0, dr3 = 0, dr6 = 0, dr7 = 0;
    bool operator==(const NativeExceptionDebugContext&) const = default;
};

struct NativePendingEvent {
    NativeEventKey event;
    std::uint32_t pid = 0;
    std::uint32_t tid = 0;
    std::uint32_t eventCode = 0;
    std::optional<std::uint32_t> exceptionCode;
    std::optional<bool> exceptionFirstChance;
    std::optional<std::uint32_t> exceptionFlags;
    bool ledgerOwned = false;
    bool continuationIndeterminate = false; // last observed event retained after a failed ContinueDebugEvent
    // Receive入口在任何TF/DR恢复前冻结；异常地址和同事件线程IP分别保存，不能互相替代。
    std::optional<std::uint64_t> exceptionAddress;
    std::optional<std::uint32_t> exceptionParameterCount;
    std::array<std::uint64_t, 15> exceptionInformation{}; // 仅前min(NumberParameters,15)项有效。
    std::optional<std::uint64_t> exceptionThreadCreationTime;
    std::optional<std::uint64_t> exceptionThreadInstructionPointer;
    std::uint32_t exceptionContextError = 0; // 非零表示同事件线程上下文未完整读取，不借其它线程补值。
    std::optional<std::uint64_t> exceptionThreadStackPointer;
    std::optional<std::uint64_t> exceptionStackBase, exceptionStackLimit, exceptionStackAllocationBase;
    std::uint32_t exceptionStackBoundsError = 0;
    // NT_TIB at this exception's verified thread TEB; allocation base is a separate VirtualQueryEx observation.
    // No undocumented DeallocationStack offset is read or inferred from AllocationBase.
    bool exceptionStackBoundsAttempted = false;
    std::optional<NativeExceptionCapture> exceptionCapture; // 新WOW64观察档显式保存，旧AMD64正文不变。
    std::optional<NativeExceptionDebugContext> exceptionDebugContext; // 同次原架构GetThreadContext原值；旧档缺失保持未知。
    bool operator==(const NativePendingEvent&) const = default;
};

struct NativeFrozenThread {
    ThreadIdentity identity;
    std::uint32_t tid = 0;
    std::uint64_t creationTime = 0; // Windows FILETIME, unsigned 100 ns ticks
    bool operator==(const NativeFrozenThread&) const = default;
};

// register/observed-write/retire，各自有单调队列序号；event缺失只允许owner计时器/显式关闭。
struct NativeSelectedStackRecord {
    OwnerIdentity owner;
    NativeFrozenThread thread;
    std::string processInstanceId, bindingRequestId, leaseId;
    NativeSelectedStackDeclaration declaration;
    std::uint32_t pid = 0, width = 0, error = 0, readError = 0, changedMask = 0;
    std::uint64_t processCreation = 0, sequence = 0, address = 0, mappingGeneration = 0;
    std::uint64_t stackBase = 0, stackLimit = 0, stackAllocation = 0, rsp = 0, rip = 0;
    std::uint64_t teb = 0, observedStackBase = 0, observedStackLimit = 0, observedStackAllocation = 0;
    std::uint32_t stackReadError = 0, contextReadError = 0;
    bool stackReadAttempted = false, stackReadSucceeded = false, contextReadAttempted = false;
    std::uint64_t dr0 = 0, dr6 = 0, dr7 = 0;
    std::uint64_t registeredTick = 0, deadlineTick = 0, observedTick = 0, observedQpc = 0, qpcFrequency = 0;
    std::uint64_t enrolledAfterStop = 0;
    std::optional<NativeEventKey> event;
    std::string kind, reason;
    std::uint32_t eventPid = 0, eventTid = 0, eventCode = 0, exceptionCode = 0;
    std::vector<std::uint8_t> baseline, before, after;
    bool qualified = false, readAttempted = false, readSucceeded = false, registersKnown = false;
    bool recoveryPending = true, streamLoss = false;
    bool operator==(const NativeSelectedStackRecord&) const = default;
};

// 实际after与事前expected比较；相同值写=false，不推断指令写范围、对象溢出或写者动机。
[[nodiscard]] inline std::optional<bool> SelectedStackConstraintViolated(const NativeSelectedStackRecord& r) {
    if (r.kind != "observed-write" || !r.qualified || r.streamLoss || !r.readAttempted || !r.readSucceeded || r.readError ||
        (r.width != 1 && r.width != 2 && r.width != 4 && r.width != 8) ||
        !r.address || r.address % r.width || !r.event || r.event->backendInstanceId != r.owner.backendInstanceId || !r.event->serial ||
        r.eventPid != r.pid || r.eventTid != r.thread.tid || r.eventCode != 1 || r.exceptionCode != 0x80000004 ||
        r.thread.identity.threadId.empty() || r.thread.identity.processInstanceId != r.processInstanceId ||
        r.owner.sampleId.empty() || r.owner.sessionId.empty() || r.owner.epoch.empty() || r.leaseId.empty() ||
        !r.pid || !r.thread.tid || r.declaration.declarationId.empty() ||
        !r.processCreation || r.thread.creationTime < r.processCreation || !r.mappingGeneration ||
        !r.registersKnown || !r.stackReadSucceeded || r.stackReadError || r.error || !r.teb ||
        r.dr0 != r.address || (r.dr6 & 0xe00f) != 1 ||
        (r.dr7 & 0xf0003) != (1ULL | (1ULL << 16) |
            ((r.width == 1 ? 0ULL : r.width == 2 ? 1ULL : r.width == 4 ? 3ULL : 2ULL) << 18)) ||
        !r.stackReadAttempted || !r.contextReadAttempted || r.contextReadError ||
        !r.stackLimit || r.stackLimit >= r.stackBase || r.stackBase > 0x0000800000000000ULL ||
        r.address < r.stackLimit || r.address >= r.stackBase ||
        r.width > r.stackBase - r.address || r.observedStackBase != r.stackBase || r.observedStackLimit != r.stackLimit ||
        !r.stackAllocation || r.observedStackAllocation != r.stackAllocation ||
        !r.declaration.rspMinimum || r.declaration.rspMinimum < r.stackLimit ||
        r.declaration.rspMinimum > r.declaration.rspMaximum || r.declaration.rspMaximum > r.address ||
        r.rsp < r.declaration.rspMinimum || r.rsp > r.declaration.rspMaximum ||
        !r.declaration.leaseMs || r.declaration.leaseMs > 60000 ||
        r.deadlineTick < r.registeredTick || r.deadlineTick - r.registeredTick != r.declaration.leaseMs ||
        r.observedTick < r.registeredTick || r.observedTick >= r.deadlineTick ||
        r.baseline != r.declaration.expected || r.before.size() != r.width ||
        r.after.size() != r.width || r.declaration.expected.size() != r.width) return {};
    return r.after != r.declaration.expected;
}
struct NativeSelectedStackBatch {
    std::vector<std::shared_ptr<const NativeSelectedStackRecord>> records;
    bool incomplete = false, active = false, clean = false;
    std::uint64_t acknowledged = 0;
};

// 原恢复事务实际读到/提交的调试寄存器；掩码只限定本owner拥有的DR0控制位。
struct NativeRecoveryRegisters {
    std::array<std::uint64_t, 4> address{};
    std::uint64_t dr6 = 0, dr7 = 0;
    bool operator==(const NativeRecoveryRegisters&) const = default;
};

struct NativeSelectedStackRecovery {
    NativeFrozenThread thread;
    std::optional<NativeRecoveryRegisters> backup, before, submitted, readback;
    std::optional<std::uint32_t> lifetimeWait, resumeReturn;
    std::optional<bool> setSucceeded, readbackMatched;
    bool scopeOnly = false, threadExited = false;
    bool suspendOwnedBefore = false, suspendOwnedAfter = false, slotRemaining = true;
    std::uint64_t suspendIncrements = 0, suspendReleases = 0;
    std::optional<std::uint32_t> suspendReturn;
    std::uint32_t error = 0;
    std::string stage = "not-attempted", exitSource;
};

// 坐标来自原writer严格回读；此键不包含任何可用于继续现场的控制票据。
struct NativeSelectedStackAckLocation {
    std::uint64_t ordinal = 0, byteOffset = 0, blockOrdinal = 0, lastSequence = 0;
    std::string sha256;
    bool operator==(const NativeSelectedStackAckLocation&) const = default;
};
struct NativeSelectedStackAck {
    NativeSelectedStackAckLocation location;
    bool accepted = false;
};
struct NativeSelectedStackEvidence {
    NativeSelectedStackRecord anchor; // 原事实按值冻结，retire的recoveryPending永不回写。
    std::uint64_t sequence = 0, tick = 0, qpc = 0, frequency = 0;
    std::string operationId, kind; // recovery / ack / complete，独立于原register/retire序号。
    std::optional<NativeSelectedStackRecovery> recovery;
    std::optional<NativeSelectedStackAck> ack;
    std::optional<bool> cleanupComplete;
};
struct NativeSelectedStackEvidenceBatch {
    std::vector<std::shared_ptr<const NativeSelectedStackEvidence>> records;
    bool incomplete = false;
};
struct NativeSelectedStackAckResult { bool accepted = false, recorded = false; };

// 活owner与纯值差额共用精确重放判定；只回放原成功结果，失败同键仍可沿原ACK重试。
[[nodiscard]] inline std::optional<NativeSelectedStackAckResult> SelectedStackAckReplay(
    const std::vector<std::shared_ptr<const NativeSelectedStackEvidence>>& history,
    const NativeSelectedStackRecord& record, const NativeSelectedStackAckLocation& location) {
    for (const auto& prior : history) {
        if (!prior->ack || prior->anchor.sequence != record.sequence) continue;
        if (prior->anchor != record || prior->ack->location != location) return NativeSelectedStackAckResult{};
        if (prior->ack->accepted) return NativeSelectedStackAckResult{true, true};
    }
    return {};
}

// 成功Set不是读回匹配；退出只结清原对象责任，不冒恢复成功。
[[nodiscard]] inline const char* SelectedStackRecoveryOutcome(const NativeSelectedStackRecovery& r) {
    if (r.error || r.slotRemaining || r.suspendOwnedAfter) return "unknown";
    if (r.threadExited) return "not-needed-exited";
    if (r.suspendIncrements != r.suspendReleases + (r.suspendOwnedAfter ? 1u : 0u)) return "unknown";
    if (r.scopeOnly && !r.suspendOwnedBefore) return "not-needed";
    if (!r.scopeOnly && !r.submitted && r.before && r.backup &&
        r.before->address[0] == r.backup->address[0] && (r.before->dr7 & 0xf0003) == (r.backup->dr7 & 0xf0003) &&
        !r.suspendOwnedBefore) return "not-needed-already-original";
    if ((!r.scopeOnly && r.readbackMatched != true) ||
        (r.suspendOwnedBefore && (!r.resumeReturn || !*r.resumeReturn || *r.resumeReturn == UINT32_MAX))) return "unknown";
    return "recovered";
}

enum class NativeImageEntryReadClock { NotAttempted, Observed, Unavailable, Unordered };

// Actual queries around one entry RPM; no mapping-instance continuity claim.
struct NativeEntryMappingQuery {
    std::uint64_t regionBase = 0, regionBytes = 0, allocationBase = 0;
    std::uint32_t allocationProtection = 0, state = 0, type = 0, protection = 0, error = 0;
    bool succeeded = false;
    std::optional<std::uint64_t> beginQpc, endQpc;
};

struct NativeInitialImageReadWindow {
    std::uint64_t regionBase = 0, regionBytes = 0; // 原普通image site已经验证的区域，不是follow基线。
};

// 本次enter持有事件内的实际RPM观察；与follow基线分开，不代表CPU取指瞬间。
struct NativeImageEntryRead {
    OwnerIdentity owner;
    NativeEventKey event;
    NativeFrozenThread thread;
    std::uint32_t pid = 0;
    std::uint64_t processCreationTime = 0;
    std::uint64_t address = 0, requestedBytes = 0, transferredBytes = 0;
    std::vector<std::uint8_t> bytes; // 仅实际返回部分，不把未读取尾部补零。
    bool attempted = false, succeeded = false;
    std::uint32_t nativeError = 0; // RPM返回后立即保存，失败时也不重写为推断错误。
    std::optional<std::uint64_t> qpcFrequency, beginQpc, endQpc;
    NativeImageEntryReadClock clock = NativeImageEntryReadClock::NotAttempted;
    std::optional<NativeInitialImageReadWindow> initialImageWindow; // 仅初始普通image读取；转换旧档不补此字段。
    std::optional<std::array<NativeEntryMappingQuery, 2>> mappingQueries; // before/after this RPM only; legacy absent.
};

// 原入口校验拒绝后的实际读取及首错；不构造停止组、执行进入或可继续令牌。
struct NativeImageEntryVerificationFailure {
    NativeImageEntryRead read;
    std::string bindingRequestId;
    std::uint64_t bindingRevision = 0;
    std::string validationStage;
    std::uint32_t validationError = 0;
};

// 所有原生执行入口共用的当次读取。区域属性仅为本次查询，不是映射/内容版本证明。
struct NativeExecutionEntryRead {
    NativeImageEntryRead memory;
    std::string groupId, stopId, bindingRequestId;
    std::uint64_t stateRevision = 0;
    std::uint64_t regionBase = 0, regionBytes = 0, allocationBase = 0;
    std::uint32_t memoryState = 0, memoryType = 0, protection = 0, queryError = 0;
    bool reusedImageRead = false;
};

// 与真实停止事件一起冻结的原owner登记账，不从API线程创建或后续枚举补造。
struct NativeThreadEnrollment {
    NativeFrozenThread thread; // 已与原登记强句柄核对的实际事件线程实例。
    std::uint64_t enrolledAfterStop = 0; // 登记时原owner已形成的停点数，首次停点前登记为0。
    std::uint64_t enrolledThreads = 0; // 该事件建组时原绑定已登记的线程数，不随后续Query变化。
};

// 只由原附加流程中的精确助手/loader事件成功Continue后发布，不由Armed、起点或通知推断。
enum class NativeDebugRelationshipCompletion : std::uint32_t {
    HelperBreakpoint = 1,
    HelperExit = 2,
    LoaderBreakpoint = 3
};

struct NativeDebugRelationshipBoundary {
    NativeEventKey event;
    NativeFrozenThread thread;
    NativeDebugRelationshipCompletion completion = NativeDebugRelationshipCompletion::HelperBreakpoint;
    bool operator==(const NativeDebugRelationshipBoundary& other) const {
        return event == other.event && thread.identity == other.thread.identity && thread.tid == other.thread.tid &&
            thread.creationTime == other.thread.creationTime && completion == other.completion;
    }
};

// 系统交付的目的线程创建事实；不是API调用、外部创建者或业务入口证明。
struct NativeDebugThreadEntry {
    NativeEventKey event;
    NativeFrozenThread thread;
    std::uint64_t reportedStartAddress = 0; // 原CREATE_THREAD.lpStartAddress，0明确表示系统未提供。
    std::optional<NativeDebugRelationshipBoundary> establishedRelationship; // 旧票据缺此项，不授新线程出生边界资格。
    bool operator==(const NativeDebugThreadEntry& other) const {
        return event == other.event && thread.identity == other.thread.identity && thread.tid == other.thread.tid &&
            thread.creationTime == other.thread.creationTime && reportedStartAddress == other.reportedStartAddress &&
            establishedRelationship == other.establishedRelationship;
    }
};

// 只记录原CREATE的一次实际ContinueDebugEvent返回；不是新的释放授权或执行证据。
// ReleaseAttempt复用原账本的owner/event/stop/expected修订与issued修订。
struct NativeDebugThreadContinue {
    ReleaseAttempt release{};
    NativeDebugThreadEntry source;
    std::string processInstanceId;
    std::uint32_t pid = 0;
    std::uint64_t processCreationTime = 0;
    std::uint32_t disposition = 0;
    bool sourceAcknowledged = false;
    bool called = false;
    bool succeeded = false;
    std::uint32_t nativeError = 0;
    std::optional<std::uint64_t> returnedQpc;
    std::optional<std::uint64_t> qpcFrequency;
};

// 栈地址与可选符号均来自同次事件；符号缺失不能隐藏真实地址或伪造模块归属。
inline constexpr std::size_t NativeStopStackFrameLimit = 0; // 仅作输出声明：0表示没有固定帧数上限，不表示未采集。
struct NativeStopStackFrame {
    std::uint64_t address = 0;
    std::uint64_t stackAddress = 0;
    std::optional<std::string> symbol; // UTF-8，只有SymFromAddrW成功才存在。
    std::optional<std::string> module; // 同地址SymGetModuleInfoW64成功且符号可解析才保存。
    std::optional<std::uint64_t> displacement;
};

// 异常原停点展开的独立采样回执；旧普通断点栈不补造这些来源字段。
inline constexpr std::uint64_t NativeExceptionUnwindFrames = 256;
inline constexpr std::uint64_t NativeExceptionUnwindBytes = 256 * 1024;
inline constexpr std::uint64_t NativeExceptionUnwindMs = 50;
enum class NativeExceptionUnwindStop {
    Complete, FrameLimit, ReadBudget, TimeBudget, Cancelled, LockBusy, Unsupported,
    ReadFailure, InvalidData, ResourceFailure, ContextUnavailable, ClockUnavailable
};
// 输入实际停止枚举，输出归档稳定值；不从错误码推测完整回溯。
inline std::string_view NativeExceptionUnwindStopId(NativeExceptionUnwindStop stop) noexcept
{
    switch (stop) {
    case NativeExceptionUnwindStop::Complete: return "complete";
    case NativeExceptionUnwindStop::FrameLimit: return "frame-limit";
    case NativeExceptionUnwindStop::ReadBudget: return "read-budget";
    case NativeExceptionUnwindStop::TimeBudget: return "time-budget";
    case NativeExceptionUnwindStop::Cancelled: return "cancelled";
    case NativeExceptionUnwindStop::LockBusy: return "dbghelp-busy";
    case NativeExceptionUnwindStop::Unsupported: return "unsupported";
    case NativeExceptionUnwindStop::ReadFailure: return "read-failure";
    case NativeExceptionUnwindStop::InvalidData: return "invalid-data";
    case NativeExceptionUnwindStop::ResourceFailure: return "resource-failure";
    case NativeExceptionUnwindStop::ClockUnavailable: return "clock-unavailable";
    default: return "context-unavailable";
    }
}
enum class NativeExceptionUnwindPhase {
    Lookup, WalkCall, FrameMode, FrameProgress, ZeroPc, ZeroReturn, FrameLimit
};
inline std::string_view NativeExceptionUnwindPhaseId(NativeExceptionUnwindPhase phase) noexcept
{
    switch (phase) {
    case NativeExceptionUnwindPhase::Lookup: return "lookup";
    case NativeExceptionUnwindPhase::WalkCall: return "stackwalk";
    case NativeExceptionUnwindPhase::FrameMode: return "frame-mode";
    case NativeExceptionUnwindPhase::FrameProgress: return "frame-progress";
    case NativeExceptionUnwindPhase::ZeroPc: return "zero-pc";
    case NativeExceptionUnwindPhase::ZeroReturn: return "zero-return";
    default: return "frame-limit";
    }
}
// Only the rejected WOW64 step carries a reason. A missing function table
// entry is distinct from rejecting an entry the reader actually returned.
enum class NativeWow64LookupStop {
    MetadataUnavailable, PdbTableMiss, ModuleUnavailable, Seh, FrameType, Prolog, FramePointer
};
inline constexpr std::array<std::string_view, 7> NativeWow64LookupStopNames{
    "metadata-unavailable", "pdb-table-miss", "module-unavailable", "seh", "frame-type", "prolog", "frame-pointer"
};
inline std::string_view NativeWow64LookupStopId(NativeWow64LookupStop reason) noexcept
{
    const auto index = static_cast<std::size_t>(reason);
    return index < NativeWow64LookupStopNames.size() ? NativeWow64LookupStopNames[index] : std::string_view{};
}
// 最后一次实际展开尝试；FALSE后的输出仅供诊断，不授予帧或终止资格。
struct NativeExceptionUnwindStep {
    NativeExceptionUnwindPhase phase = NativeExceptionUnwindPhase::Lookup;
    std::uint64_t inputPc = 0, inputSp = 0;
    std::optional<bool> advanced; // 尚未调用为null；保存BOOL语义而非LastError推测。
    std::uint64_t pc = 0, sp = 0, returnPc = 0;
    bool flat = false, returnFlat = false;
    std::optional<NativeWow64LookupStop> wow64LookupStop;
};
// 仅CodeView GUID/Age与实际加载PDB一致时记录；路径/名称本身不授予元数据资格。
struct NativeWow64PdbSource {
    std::uint64_t moduleBase = 0, moduleBytes = 0;
    std::string signature; // GUID原16字节的小写hex，保持CodeView与DbgHelp逐字节身份。
    std::uint32_t age = 0;
};
// 每条为本次目标PE32或精确匹配本地PDB的FRAME_NONFPO项和原EBP记录。
// 常规边经DbgHelp交叉核验；紧邻probe的限定序言边另带callerProlog原始指令及栈槽证明。
struct NativeWow64UnwindFrame {
    std::uint64_t functionStart = 0; // 目标映像基址加ulOffStart，不是本机模块地址。
    std::uint64_t functionBytes = 0; // 同项cbProcSize，界定当前PC适用范围。
    std::uint64_t prologBytes = 0; // cbProlog；未取得限定callerProlog证明的序言仍拒绝。
    std::uint64_t frameAddress = 0; // 本步原EBP，恰好读取保存EBP和返回PC两个DWORD。
    std::uint64_t savedFrame = 0; // 读取到的上一层EBP；零值本身不证明栈底。
    std::uint64_t returnAddress = 0; // 原槽返回PC；由成功DbgHelp或限定callerProlog语义核验。
    std::optional<NativeWow64PdbSource> pdb; // 旧映像内FPO正文保持原六字段形状。
};
struct NativeExceptionUnwind {
    std::uint32_t machine = 0; // 实际展开上下文架构，0为当前编译器不支持。
    std::uint32_t pointerBytes = 0; // 由上下文架构明确选择，不能按宿主指针强转。
    std::uint64_t trustedFrames = 0; // 原CONTEXT首帧及成功PE展开前缀；不含扫描猜测。
    std::uint64_t requestedBytes = 0; // 元数据及栈读取共用的实际累计请求量。
    std::uint64_t transferredBytes = 0; // ReadProcessMemory实际返回量，部分读也保留。
    std::optional<std::uint64_t> stackLower, stackUpper; // 本异常TEB提交范围，缺界限不展开。
    std::optional<std::uint64_t> beginQpc, endQpc; // 真实采样区间，不冒异常接收或Continue时间。
    std::uint64_t qpcFrequency = 0; // 同次QPC频率，缺失时明确停止。
    NativeExceptionUnwindStop stop = NativeExceptionUnwindStop::ContextUnavailable;
    std::optional<NativeExceptionUnwindStep> step; // 新AMD64/I386路径保留；旧档和未进入循环时缺省。
    std::optional<std::vector<NativeWow64UnwindFrame>> wow64Frames; // 新I386路径的真实边；旧首帧unsupported保持缺失。
    std::optional<NativeWow64StackProbe> wow64StackProbe; // 严格识别的原probe现场及精确返回槽，不冒FPO元数据。
};
struct NativeStopStack {
    NativeFrozenThread thread; // 原事件强对象核对后的线程身份。
    NativeEventKey event; // 防止下一事件错误复用旧栈。
    std::vector<NativeStopStackFrame> frames; // 保存实际展开的全部帧；自然栈底、读取失败、循环或资源失败结束展开。
    bool attempted = true;
    bool failed = false; // 展开失败；符号失败独立诊断，不影响地址事实。
    bool truncated = false;
    bool complete = false; // 只有已观察自然栈底且无错误/截断才为true。
    std::uint32_t walkWin32Error = 0;
    std::uint32_t symbolWin32Error = 0;
    std::optional<NativeExceptionUnwind> exceptionUnwind; // 仅新异常展开持有；旧档/普通符号栈保持缺省。
};

// 事实和继续回执使用不同记录，已发布的异常正文不会在Continue后原位改写。
enum class NativeExceptionRecordKind { Observation, Continuation, ImageEntryVerificationFailure, ImageWriteContinuity, ImageExecutionEnd };

struct NativeExceptionSnapshot {
    OwnerIdentity owner; // 原owner完整身份，不以PID/TID代替会话或backend代次。
    std::string processInstanceId; // 原准入生成的进程实例，与目标创建时间一起保留。
    std::uint64_t processCreationTime = 0; // 原持有进程句柄核验的创建FILETIME。
    NativePendingEvent exception; // Receive在恢复TF/DR前冻结的同一DEBUG_EVENT。
    std::shared_ptr<const NativeStopStack> stack; // 同事件仅内存展开的地址栈，缺失不借后来的停点。
    std::uint32_t stackCaptureError = 0; // 连栈结果对象也无法分配时保留原生错误。
    std::optional<std::uint64_t> observedQpc; // 原异常观察时钟，不使用发布或归档时间代替。
    std::uint64_t qpcFrequency = 0; // 与observedQpc配套的频率。
    std::shared_ptr<const NativeProcessMitigationSnapshot> processMitigations; // 初次绑定策略，非本次异常保护状态。
};

struct NativeExceptionRecordKey {
    std::uint64_t sequence = 0; // 原owner异常流单调序号，区别同事件的事实和处置回执。
    NativeEventKey event; // 精确backend及DEBUG_EVENT序号。
    NativeExceptionRecordKind kind = NativeExceptionRecordKind::Observation; // 不与执行观察去重键混用。
    bool operator==(const NativeExceptionRecordKey&) const = default;
};

struct NativeExceptionRelease {
    ReleaseAttempt attempt;
    ThreadIdentity eventThread;
};

struct NativeExceptionRecord {
    NativeExceptionRecordKey key; // ACK须逐字段匹配队首原记录。
    std::shared_ptr<const NativeExceptionSnapshot> snapshot; // 继续回执引用同一不可变事实，不重复读取目标。
    std::uint32_t continueDisposition = 0; // 仅Continuation读取，保存实际提交给系统的处置值。
    std::uint32_t continueError = 0; // 原ContinueDebugEvent失败值；失败不表示目标已运行。
    bool continued = false; // 只有系统调用实际成功才置真。
    std::optional<NativeExceptionRelease> release; // 新逐事件控制来源；旧自动分派没有stop token。
    std::shared_ptr<const NativeImageEntryVerificationFailure> imageEntryFailure; // 独立失败记录，不改已发布异常事实。
    std::shared_ptr<const NativeImageWriteContinuity> imageWriteContinuity; // 同原不可变队列及精确ACK。
    std::shared_ptr<const NativeImageExecutionEnd> imageExecutionEnd;
};

struct NativeExceptionCoverage {
    std::uint64_t observedEvents = 0; // 原owner实际收到的异常事件总数，不表示系统全局覆盖。
    std::uint64_t queuedRecords = 0; // 成功进入待归档队列的累计记录数。
    std::uint64_t acknowledgedRecords = 0; // 原串行归档者精确ACK后的累计记录数。
    std::uint64_t missingObservations = 0; // 真实资源失败而无法保留详细事实的次数。
    std::uint64_t missingContinuations = 0; // 无法预留处置回执的次数。
    std::uint64_t firstMissingEvent = 0; // 首次实际缺口的事件序号，0表示未观察到缺口。
    std::uint32_t firstError = 0; // 首次资源或序号容量错误，不被后续成功覆盖。
    bool counterOverflow = false; // 计数达到字段边界时显式饱和，不绕回零。
};

struct NativeExceptionBatch {
    OwnerIdentity owner; // 读取与确认必须沿同一原owner路由。
    std::vector<std::shared_ptr<const NativeExceptionRecord>> records; // 仅借用不可变队列项，读取不删除。
    NativeExceptionCoverage coverage; // 同次读取的累计覆盖状态，不与控制clean混为一谈。
};

struct NativeExceptionCoverageSnapshot {
    OwnerIdentity owner;
    NativeExceptionCoverage coverage;
    std::size_t pendingRecords = 0; // 原队列实际size，不由累计计数相减推算。
};

// 真实命中/步进事件形成时冻结，Query不重新读取已运行线程；零寄存器值仍是有效数据。
struct NativeStopRegisters {
    ThreadIdentity thread;
    std::uint64_t rip = 0;
    std::uint64_t rax = 0;
    std::uint64_t rsp = 0;
    std::uint64_t rbx = 0;
    std::uint64_t rcx = 0;
    std::uint64_t rdx = 0;
    std::uint64_t rbp = 0;
    std::uint64_t rsi = 0;
    std::uint64_t rdi = 0;
    std::uint64_t r8 = 0;
    std::uint64_t r9 = 0;
    std::uint64_t r10 = 0;
    std::uint64_t r11 = 0;
    std::uint64_t r12 = 0;
    std::uint64_t r13 = 0;
    std::uint64_t r14 = 0;
    std::uint64_t r15 = 0;
    std::uint64_t eflags = 0; // 原CONTEXT的32位EFlags零扩展，不读写目标标志。
};

struct NativeStopRegisterField {
    const char* name; // 三端回执共用的小写寄存器名。
    const char* conditionField; // 条件编译器使用的完整稳定字段ID。
    std::uint64_t NativeStopRegisters::* value; // 只读取原冻结快照中的对应成员。
};

// 名称按ASCII排序；条件、CLI及两端字段详情消费同一份冻结寄存器目录。
inline constexpr std::array<NativeStopRegisterField, 18> NativeStopRegisterFields{{
    {"eflags", "stop.thread.eflags", &NativeStopRegisters::eflags},
    {"r10", "stop.thread.r10", &NativeStopRegisters::r10},
    {"r11", "stop.thread.r11", &NativeStopRegisters::r11},
    {"r12", "stop.thread.r12", &NativeStopRegisters::r12},
    {"r13", "stop.thread.r13", &NativeStopRegisters::r13},
    {"r14", "stop.thread.r14", &NativeStopRegisters::r14},
    {"r15", "stop.thread.r15", &NativeStopRegisters::r15},
    {"r8", "stop.thread.r8", &NativeStopRegisters::r8},
    {"r9", "stop.thread.r9", &NativeStopRegisters::r9},
    {"rax", "stop.thread.rax", &NativeStopRegisters::rax},
    {"rbp", "stop.thread.rbp", &NativeStopRegisters::rbp},
    {"rbx", "stop.thread.rbx", &NativeStopRegisters::rbx},
    {"rcx", "stop.thread.rcx", &NativeStopRegisters::rcx},
    {"rdi", "stop.thread.rdi", &NativeStopRegisters::rdi},
    {"rdx", "stop.thread.rdx", &NativeStopRegisters::rdx},
    {"rip", "stop.thread.rip", &NativeStopRegisters::rip},
    {"rsi", "stop.thread.rsi", &NativeStopRegisters::rsi},
    {"rsp", "stop.thread.rsp", &NativeStopRegisters::rsp},
}};

struct NativeStopTiming {
    std::uint64_t qpcFrequency = 0;
    std::optional<std::uint64_t> attachSubmittedQpc;
    std::optional<std::uint64_t> eventObservedQpc;
    std::optional<std::uint64_t> continueReturnedQpc;
};

enum class NativeRetirementKind { Detached, ExitEventContinued };

struct NativeRetirementReceipt {
    NativeRetirementKind kind;
    OwnerIdentity owner;
    std::optional<NativeEventKey> exitEvent;
    std::optional<std::uint32_t> exitCode;
    bool operator==(const NativeRetirementReceipt&) const = default;
};

// 仅初次附加的既有DEBUG_EVENT诊断；不取得停止/执行授权，首错后不可改写。
struct NativeAttachEvent {
    std::uint64_t serial = 0;
    std::optional<std::uint64_t> observedQpc;
    std::uint32_t eventCode = 0, tid = 0;
    std::optional<std::uint64_t> threadCreationTime, threadStartAddress, moduleBase;
    std::optional<std::uint32_t> threadExitCode;
    std::uint32_t threadIdentityError = 0;
    std::optional<std::uint32_t> exceptionCode;
    std::optional<bool> exceptionFirstChance;
    std::optional<std::uint64_t> exceptionAddress, exceptionThreadInstructionPointer;
    std::uint32_t exceptionContextError = 0;
    bool interruptHelperSelected = false;
    std::optional<std::uint32_t> continueDisposition; // 仅ContinueDebugEvent真实成功后记录。
};
struct NativeAttachDiagnostic {
    std::vector<NativeAttachEvent> events; // 最多64个初次附加事件，超限显式标记，不随采集时间增长。
    bool eventsTruncated = false;
    bool processVerified = false, awaitingAttachBreak = false, awaitingLoaderBreak = false;
    bool interruptRequested = false, installed = false;
    std::uint64_t systemBreakAddress = 0, systemBreakThreadAddress = 0;
    std::uint32_t interruptTid = 0, loaderTid = 0;
    std::optional<std::uint64_t> failureObservedQpc, qpcFrequency;
};
// 原页验证/恢复失败时冻结的单次查询；actualKnown=false时不把零值冒作真实映射。
struct NativePageMappingFailure {
    std::optional<NativeEventKey> event;
    std::uint64_t address = 0, allocationBase = 0, mappingGeneration = 0;
    std::uint64_t registeredRegionBase = 0, registeredRegionBytes = 0;
    std::uint32_t memoryType = 0, allocationProtection = 0, originalProtection = 0, expectedProtection = 0;
    bool imageExecution = false, imageWrites = false;
    std::uint64_t queryReturnedBytes = 0;
    std::uint32_t queryError = 0, verificationError = 0;
    bool actualKnown = false;
    std::uint64_t actualBase = 0, actualBytes = 0, actualAllocationBase = 0;
    std::uint32_t actualState = 0, actualType = 0, actualProtection = 0, actualAllocationProtection = 0;
};
struct NativeRecoveryFailure {
    const char* stage;
    std::uint32_t win32Error;
    OwnerIdentity owner;
    std::optional<NativeEventKey> pendingEvent;
    std::optional<std::string> releaseRequestId;
    std::shared_ptr<const NativeAttachDiagnostic> attach; // 原owner首次附加失败时冻结，清退不覆盖。
    std::optional<NativePageMappingFailure> pageMapping;
    std::optional<NativeRegisterWriteDiagnostic> registerWrite;
};

// 观察附加可在已核验系统助手正常退出的原事件完成；这不是业务线程执行停点。
struct NativeObservationAttachReceipt {
    NativeEventKey event;
    std::uint32_t tid = 0;
    std::uint64_t threadCreationTime = 0;
    std::uint32_t exitCode = 0;
    std::uint32_t continueDisposition = 0; // 仅原EXIT_THREAD成功继续后发布回执。
};

// 显式把当前私有写关注切换为同址执行关注；stop仅作授权，不向释放账本提交Continue。
struct NativeExecutionFollowRequest {
    ReleaseRequest stop; // 完整owner/epoch/事件/修订及独立follow/N请求ID。
    std::uint64_t address = 0; // 必须与原写入地址及冻结执行候选完全相同。
    bool operator==(const NativeExecutionFollowRequest&) const = default;
};

// 转换回执不是执行证据，也不证明线程继续过；源事件仍然是DataWriteObserved。
struct NativeExecutionFollowReceipt {
    NativeExecutionFollowRequest request; // 本次请求的原始内容，供重放冲突核对。
    bool converted = false; // 所有活线程的DR0类型均已读回确认为执行。
    bool rollbackComplete = true; // 失败后原写关注是否全部恢复确认。
    const char* stage = "private-execution-follow-idle"; // 稳定诊断，非用户可见翻译文本。
    std::uint32_t win32Error = 0; // 首次失败的原生错误码。
};

struct NativeExecutionRangeRequest {
    ReleaseRequest stop; // 当前完整Held授权；独立range/N，不提交释放账本。
    std::uint64_t address = 0;
    std::uint64_t bytes = 0;
    bool operator==(const NativeExecutionRangeRequest&) const = default;
};

// 精确入口转换独立于继续票据；完整Held授权不会被此操作消费。
struct NativeImageExecutionRequest {
    ReleaseRequest stop; // 原owner、事件、组修订及独立image-follow/N请求。
    std::uint64_t address = 0; // 真实调度入口或显式代码地址，禁止用写范围起点补入。
    std::wstring modulePath; // 非空为显式重绑普通映像；地址必须为空，RVA/精确导出二选一。
    std::optional<std::uint32_t> rva;
    std::string exactExport;
    bool retainExecutionPages = false; // 自动接续保留入口并集；显式单站点绑定继续使用原DR事务。
    bool operator==(const NativeImageExecutionRequest&) const = default;
};

struct NativeImageExecutionReceipt {
    NativeImageExecutionRequest request; // 冲突重放按原始请求核对。
    bool converted = false; // 原DR事务或执行页事务已安装并读回后才为真。
    bool rollbackComplete = true; // 失败后旧绑定和槽恢复是否完整确认。
    std::uint64_t previousAddress = 0; // 原绑定地址，不将源写入命中改写为执行。
    // When a completed image-page write is converted in the same Held owner, retain
    // the source write identity for later execution correlation; this is not execution evidence.
    std::optional<std::uint64_t> sourceImageWriteSequence;
    std::optional<NativeEventKey> sourceImageWriteEvent;
    std::optional<std::uint32_t> sourceImageWriteTid;
    std::optional<std::uint64_t> sourceImageWriteThreadCreation;
    const char* stage = "image-execution-follow-idle"; // 稳定产品诊断。
    std::uint32_t win32Error = 0; // 首错，回滚失败不覆盖它。
};

// 只在原completed-page-write成功转换时构造；后续停点沿同绑定保留原Held票据。
// bindingRevision只定位本owner显式转换，不能证明系统映射连续性或内容版本。
struct NativeImageWriteFollowSource {
    NativeImageExecutionReceipt receipt;
    std::string bindingRequestId;
    std::uint64_t bindingRevision = 0;
    std::uint64_t entryAddress = 0, processCreationTime = 0;
    std::uint32_t pid = 0;
    std::string processInstanceId;
};

struct NativeExecutionRangeReceipt {
    NativeExecutionRangeRequest request;
    std::uint64_t stateRevision = 0; // 本次操作核验的当前停止组修订；操作不改原事件/修订。
    bool added = false;
    bool rollbackComplete = true;
    const char* stage = "private-execution-range-idle";
    std::uint32_t win32Error = 0;
};

// 内部NX续行的原生状态，不授予用户Step或释放资格。
// 内容执行另须精确版本、BS原因、同事件／强线程及恢复核验，普通内部推进不能独立证明执行。
struct NativePageAdvanceState {
    NativeStepReceipt receipt;
    std::uint64_t observedDr6 = 0;
    std::uint32_t continuation = 0;
    std::uint32_t observedFlags = 0; // 单步事件原始EFLAGS，不是入口AV的EFLAGS。
    std::uint64_t observedDr7 = 0; // 单步事件原始DR7，供解释TF-only与硬件槽状态。
};

// 延后只消费原DEBUG_EVENT，不放行故障指令。释放必须带回完整原键，禁止只按TID恢复。
struct NativeDeferredExecutionKey {
    OwnerIdentity owner;
    NativeEventKey event;
    NativeFrozenThread thread;
    std::uint32_t pid = 0;
    std::uint64_t processCreationTime = 0;
    std::string groupId, stopId, bindingRequestId;
    std::uint64_t bindingRevision = 0; // 原imageBindingRevision；普通NX可以为0。
    std::uint64_t membershipRevision = 0;
    std::uint64_t address = 0;
};

struct NativeDeferredExecutionReceipt {
    NativeDeferredExecutionKey key; // 原事件/强对象/绑定身份在Prepare后不变。
    bool deferred = false; // 仅ContinueDebugEvent(DBG_REPLY_LATER)实际成功后置真。
    bool suspendOwned = false; // 本项SuspendThread成功取得的一次债，绝不吸收外部计数。
    bool suspendReleased = false; // 原句柄一次ResumeThread确实归还该债。
    bool awaitingReplay = false; // 没有新DEBUG_EVENT前不表示Held。
    bool retiredOnExit = false; // 精确原对象退出，非按裸TID推断。
    std::optional<NativeEventKey> replayedEvent;
    std::uint32_t continueDisposition = 0; // 成功时为DBG_REPLY_LATER，不能称应用handled。
    const char* stage = "deferred-execution-prepared";
    std::uint32_t win32Error = 0;
    const char* firstFailureStage = nullptr;
    std::uint32_t firstError = 0;
};

// Frozen booleans from the exact DeferExecution rejection event. A generic
// ERROR_BUSY alone cannot distinguish the independent native obligations.
struct NativeDeferredExecutionRejection {
    NativeEventKey event; // exact DEBUG_EVENT whose defer admission was rejected.
    bool coldInitialEntry = false;
    bool coldEntryExceptionApplied = false;
    bool executionPageMissing = false;
    bool watchesImageWrites = false;
    bool retiring = false;
    bool notInstalled = false;
    bool pageAdvancing = false;
    bool internalPageAdvance = false;
    bool unobservedPageAdvance = false;
    bool advancingImageWrite = false;
    bool awaitingAttachBreak = false;
    bool interruptTidPresent = false;
    bool interruptThreadPresent = false;
    bool attachOrInterruptGateBlocked = false;
    bool awaitingLoaderBreak = false;
    bool loaderBreakGateBlocked = false;
    bool interruptRequested = false;
    bool initialEntryPatched = false;
    bool initialEntryProtectionOwned = false;
    bool initialEntryFlushPending = false;
    bool initialEntryRewindPending = false;
    bool retryEventContext = false;
    bool stepSubmitting = false;
    bool stepRunning = false;
    bool stepHasResources = false;
    bool stepPageTrapOwned = false;
    bool armedPausePending = false;
    bool currentEventContinueFailed = false;
    bool anyScopeSuspendOwned = false;
};

// Owner线程内的实际耗时；包含等待与嵌套，不用于控制资格或跨时钟排序。
enum class NativeOwnerTimingStage : std::size_t {
    ThreadSnapshot, ThreadCoverage, PageVerification, StopCapture, ResumePreparation,
    ControlPublication, ImageLoadSnapshot, EventWait, EventReceive,
    ThreadQuerySystem, ThreadQueryToolhelp, ThreadObjects,
    EventIdleWait, HeldCommandWait, ContinueCall, ContinuedEventHeld, Count
};
struct NativeOwnerIntervalTiming {
    std::uint64_t calls = 0, totalNs = 0, maxNs = 0;
};
using NativeOwnerTiming = std::array<NativeOwnerIntervalTiming,
    static_cast<std::size_t>(NativeOwnerTimingStage::Count)>;

struct NativeControlResult {
    NativeControlStatus status = NativeControlStatus::Idle;
    LedgerResult ledgerResult = LedgerResult::Applied;
    const char* stage = "idle";
    std::uint32_t win32Error = 0;
    std::string pauseRequestId;
    std::string processInstanceId;
    std::uint32_t pid = 0;
    std::uint64_t processCreationTime = 0;
    std::optional<StopGroupSnapshot> group;
    std::vector<NativeFrozenThread> frozenThreads;
    std::optional<EventResponsibility> responsibility;
    std::optional<NativePendingEvent> pending;
    std::optional<ReleaseRecord> release;
    std::optional<std::string> releaseRequestId;
    std::optional<NativeBreakpointBinding> breakpoint;
    std::optional<NativeBreakpointHit> breakpointHit;
    std::optional<NativeStepReceipt> step;
    std::optional<NativePageAdvanceState> pageAdvance;
    NativeStopTiming timing;
    std::optional<NativeImageProtectionReceipt> imageProtection;
    std::vector<NativeImageProtectionRequest> imageProtectionCalls;
    bool attached = false;
    bool clean = true; // no native obligations or attachment, not proof the target executed
    std::shared_ptr<const NativeImageLoadEvidence> imageLoads; // 原owner来源快照，不授予当前映像/内容版本资格。
    // OS evidence for the end of this attachment; admission refusal has no such receipt.
    std::optional<NativeRetirementReceipt> retirement;
    // First unresolved native failure for this record, retained even if a later Close succeeds.
    std::optional<NativeRecoveryFailure> firstRecoveryFailure;
    std::optional<NativeObservationAttachReceipt> observationAttach;
    std::optional<NativeExecutionFollowReceipt> executionFollow; // 原owner最近转换结果，不改写原写入命中。
    std::optional<NativeStopRegisters> registers; // 与该记录精确事件及冻结线程身份相同，读取失败为空。
    std::optional<NativeThreadEnrollment> threadEnrollment; // 同一事件的登记来源；缺失不能解释为未登记或计数0。
    std::optional<NativeDebugThreadEntry> debugThreadEntry; // 冻结于原CREATE事件；后续真实执行是另一独立事件。
    bool debugThreadEntryIncomplete = false; // 累计丢失/未ACK清退；后续成功或Close不能抹去。
    std::shared_ptr<const NativeStopStack> stack; // 同停点所有Query及条件共享不可变栈，不重新采现场。
    std::optional<NativeExecutionRangeReceipt> executionRange;
    std::optional<NativeImageExecutionReceipt> imageExecutionFollow; // 转换回执与执行证据分别保留。
    NativeStopReason stopReason = NativeStopReason::None;
    std::optional<NativeArmedPauseReceipt> armedPause; // 独立请求回执；只有Held+ManualPause才是本次主动中断。
    // 最近一次交还目标处理的异常原快照；不是当前pending、致命崩溃结论或执行证据，清退后仍可归档。
    std::optional<NativePendingEvent> lastUnhandledException;
    NativeExceptionCoverage exceptionCoverage; // 原异常流资源及ACK水位；clean仍只表示控制责任结清。
    std::size_t pendingExceptionRecords = 0; // 未确认落盘的记录数，普通Query不复制整个事实队列。
    std::optional<NativeDeferredExecutionReceipt> deferredExecution; // 最近一次原生延后/释放/重投递回执。
    std::vector<NativeDeferredExecutionReceipt> deferredExecutions; // 尚有自有债或待重投递的各线程，无固定条数。
    std::optional<NativeDeferredExecutionRejection> deferredExecutionRejection; // 当前原事件Defer拒绝的逐门布尔快照。
    std::optional<NativeColdExecutionSnapshot> coldExecutionState;
    std::optional<NativeColdExecutionReceipt> coldExecution;
    std::shared_ptr<const NativeStackFactResult> stackInstructionFacts; // same original step/stop; archive uses its queue
    NativeStackInstructionCoverage stackInstructionCoverage;
    std::uint64_t pendingStackInstructionRecords = 0;
    std::shared_ptr<const NativeImageEntryRead> imageEntryRead; // 尾部追加；本事件冻结，Query不重读或借基线补值。
    std::shared_ptr<const NativeProcessMitigationSnapshot> processMitigations; // 尾部追加；同原进程首次只读策略，Query不刷新。
    std::shared_ptr<const NativeExecutionEntryRead> executionEntryRead; // 尾部追加；本事件的完整入口读取。
    std::uint32_t executionEntryReadError = 0; // 分配失败不能静默变成旧档缺字段。
    std::shared_ptr<const NativeImageContentExecution> imageContentExecution;
    std::shared_ptr<const NativeSelectedStackRecord> selectedStack; // 最新不可变事实；完整历史在原owner待ACK队列。
    std::vector<std::shared_ptr<const NativeSelectedStackEvidence>> selectedStackEvidence;
    bool selectedStackEvidenceIncomplete = false;
    std::uint64_t pendingSelectedStackEvidence = 0;
    bool selectedStackIncomplete = false;
    std::uint64_t pendingSelectedStackRecords = 0;
    std::shared_ptr<const NativeDebugThreadContinue> debugThreadContinue; // 最近原CREATE实际返回，键在正文内；不随下一异常冒成该事件。
    std::optional<NativeBreakpointBinding> observationImageSite; // 自动NX目录中的独立临时入口；不替换主binding。
    std::vector<NativeBreakpointBinding> observationImageSites; // 同owner各原请求的独立DR0入口；退出/恢复后不再列为活站点。
    std::vector<std::string> observationImageProtectionPending; // 已撤入口但原页NX排空/恢复责任仍由owner持有。
    bool cachedSnapshot = false;
    std::uint64_t snapshotPublicationRevision = 0; // 0表示尚未发布，不代替原stop/state revision。
    std::optional<std::uint64_t> snapshotPublishedQpc;
    std::uint64_t snapshotQpcFrequency = 0;
    bool snapshotWorkerExited = false; // true只读历史，不能据此授权当前现场动作。
    std::uint32_t snapshotPublicationError = 0;
    NativeOwnerTiming ownerTiming{};
};

struct NativeControlPublication {
    std::shared_ptr<const NativeControlResult> state; // 原owner安全边界发布的全值拥有快照。
    std::uint32_t error = 0; // 最近发布失败独立于原动作返回；state可为旧值或未发布。
};

// May be called from the CLI controller. Commands run serially on the dedicated
// debug thread with no callbacks, I/O, or target-side acknowledgments. Pause
// accepts an attachment attempt; use Query to observe an actual pending event.
// Continue validates the full ledger request. Recover requires an earlier release
// request and returns its receipt or retries a provably separate detach failure.
// An indeterminate Continue stays visible for the owner. Close stops admission
// and may return before cleanup completes. The debug thread exits after a clean
// close, and the owner still serves receipt queries. Keep an unclean owner alive
// to query or retry verified cleanup. Destruction waits for the debug thread and
// may block while an OS responsibility remains unresolved.
class NativeDebugOwner final {
public:
    // 可选手动复位event由调用方持有至owner销毁；仅通知新快照，不转交调试事件或执行资格。
    explicit NativeDebugOwner(OwnerIdentity identity, HANDLE publicationEvent = nullptr);
    ~NativeDebugOwner();
    NativeDebugOwner(const NativeDebugOwner&) = delete;
    NativeDebugOwner& operator=(const NativeDebugOwner&) = delete;

    [[nodiscard]] NativeControlResult Pause(const NativePauseRequest& request);
    // 复用本owner已武装的调试附加；pause/N独立幂等流水，提交不等于已停止。
    // ManualPause无origin phase/hit/registers，不授予Step资格；Continue/快照沿原事件责任。
    [[nodiscard]] NativeControlResult PauseArmed(const OwnerIdentity& owner, const NativePauseRequest& request,
        const NativeImageProtectionRequest* protection = nullptr);
    [[nodiscard]] NativeControlResult QueryArmedPause(std::string_view requestId);
    // 仅接受一个持续绑定。命中历史滚动保留，Continue 采用递增的 continue/<序号> ID。
    // Query 确认接纳、武装或命中；Continue 不脱离；Close 清退整个绑定。
    [[nodiscard]] NativeControlResult ArmBreakpoint(const NativeBreakpointRequest& request);
    // 同owner串行撤销/重登记指定强线程DR0，不消费任何用户停点或外部挂起。
    [[nodiscard]] NativeControlResult SetThreadTracking(const OwnerIdentity& owner,
        std::uint32_t tid, std::uint64_t creation, bool tracking);
    [[nodiscard]] std::uint32_t RegisterAgentLoaderThread(const OwnerIdentity& owner, std::uintptr_t process, std::uintptr_t thread);
    // 原事件/ledger责任未结时返回Pending，调用方先归档ACK并Continue原票据，再重试本站点。
    [[nodiscard]] NativeControlResult BindObservationImageSite(const OwnerIdentity& owner, const NativeObservationImageSiteRequest& request);
    [[nodiscard]] NativeControlResult RetireObservationImageSite(const OwnerIdentity& owner, std::string_view requestId);
    // 仅修改原owner既有DR0类型；输入当前完整写入停点，输出转换/回滚回执，不Continue。
    [[nodiscard]] NativeControlResult FollowPrivateExecution(const NativeExecutionFollowRequest& request);
    // 原Held内安装唯一映像执行点；具名选择器可显式替换普通映像site，失败保持原事件和恢复账。
    [[nodiscard]] NativeControlResult FollowImageExecution(const NativeImageExecutionRequest& request);
    [[nodiscard]] NativeControlResult AddPrivateExecutionRange(const NativeExecutionRangeRequest& request);
    // 只确认原同事件来源已由既有writer完整刷盘回读；不授予执行或API来源身份。
    [[nodiscard]] bool AcknowledgeDebugThreadEntry(const OwnerIdentity& owner,
        const NativeControlResult& displayedStop);
    [[nodiscard]] NativeMappingCheckResult CheckMapping(const OwnerIdentity& owner,
        const NativeControlResult& displayed, NativeMappingSpan range, std::uint64_t generation);
    // 只供既有认证SourcePacket消费点；不需要伪造EvidenceRef，包内actor/target/session再按原值核对。
    [[nodiscard]] NativeMappingLifecycleReceipt ObserveMappingLifecycle(const OwnerIdentity& owner,
        std::uint32_t sourcePid, std::uint64_t sourceCreation, std::uint64_t sourceSessionIdentity,
        const ks::winapi_monitor::ApiMonitorEventPacket& packet);
    // 输入原owner和完整Held快照，只恢复既有页的NX；保留原事件、暂停票据及停止组修订。
    [[nodiscard]] NativeControlResult RearmPrivateExecutionPages(const OwnerIdentity& owner,
        const NativeControlResult& displayedStop, const NativeImageProtectionRequest* protection = nullptr);
    // 调用方已认证原生刷盘及未被用户保留；core重核完整Displayed、强身份及仍为NX的真实EnterAttempt。
    // 不准备TF、不开放X、不授scope；成功使旧Held票据退休，返回独立挂起债回执。
    [[nodiscard]] NativeControlResult DeferExecution(const OwnerIdentity& owner, const NativeControlResult& displayedStop);
    // 只沿原键/原句柄归还本项一次挂起，继续等待系统重投递，不制造当前Held。
    [[nodiscard]] NativeControlResult ResumeDeferredExecution(const NativeDeferredExecutionKey& key);
    [[nodiscard]] NativeControlResult SubmitColdExecution(const NativeColdExecutionRequest& request);
    [[nodiscard]] NativeControlResult QueryColdExecution(const OwnerIdentity& owner, std::string_view requestId);
    [[nodiscard]] NativeControlResult ReleaseColdExecutionBoundary(const NativeColdExecutionBoundaryToken& token);
    [[nodiscard]] NativeControlResult Query(std::string_view groupId = {}, std::string_view releaseRequestId = {});
    [[nodiscard]] NativeControlPublication ReadPublishedControl() const noexcept; // 不Invoke、不等待原debug worker。
    [[nodiscard]] bool RetainReleaseReadback(const OwnerIdentity& owner, std::string_view groupId, const NativeEventKey& event);
    [[nodiscard]] bool AcknowledgeReleaseReadback(const OwnerIdentity& owner, std::string_view groupId);
    // 输入原owner读取全部未ACK事实，不做条件、Continue或破坏性出队；关闭后仍可读取。
    [[nodiscard]] NativeExceptionBatch ReadExceptionRecords();
    // 轻量原队列水位；不遍历/复制records或shared_ptr，不触发条件与控制操作。
    [[nodiscard]] NativeExceptionCoverageSnapshot ReadExceptionCoverage();
    // 原worker只读最终装载日志；不依赖仍存在停止组，关闭后仍可归档。分配失败传播给writer。
    [[nodiscard]] std::shared_ptr<const NativeImageLoadEvidence> ReadImageLoadSource();
    // 仅在项目刷盘及完整回读成功后确认精确队首；同一最后ACK重试幂等，错owner/错序拒绝。
    // 显式应用异常前置归档策略下，当前Observation的ACK同时让原owner按NOT_HANDLED交还同事件；实际结果另读Continuation。
    [[nodiscard]] bool AcknowledgeExceptionRecord(const OwnerIdentity& owner, const NativeExceptionRecordKey& key);
    [[nodiscard]] NativeStackInstructionBatch ReadStackInstructionRecords();
    [[nodiscard]] NativeSelectedStackBatch ReadSelectedStackRecords();
    [[nodiscard]] NativeSelectedStackEvidenceBatch ReadSelectedStackEvidence();
    [[nodiscard]] bool AcknowledgeSelectedStackEvidence(const OwnerIdentity& owner, std::uint64_t sequence);
    [[nodiscard]] NativeSelectedStackAckResult AcknowledgeSelectedStackRecord(
        const NativeSelectedStackRecord& record, const NativeSelectedStackAckLocation& location);
    [[nodiscard]] bool AcknowledgeSelectedStackRecord(const OwnerIdentity& owner, std::string_view leaseId, std::uint64_t sequence);
    // 租约结束沿原Close恢复整个唯一绑定；不按裸PID/TID操作、不把历史声明变活控制。
    [[nodiscard]] NativeControlResult EndSelectedStackLease(const OwnerIdentity& owner, std::string_view leaseId);
    [[nodiscard]] NativeStackInstructionCoverageSnapshot ReadStackInstructionCoverage();
    [[nodiscard]] bool AcknowledgeStackInstructionRecord(const OwnerIdentity& owner, const NativeStackInstructionRecordKey& key);
    [[nodiscard]] NativeControlResult Continue(const ReleaseRequest& request);
    [[nodiscard]] NativeControlResult Recover(const ReleaseRequest& request);
    [[nodiscard]] NativeControlResult Step(const NativeStepRequest& request);
    [[nodiscard]] NativeControlResult QueryStep(std::string_view requestId);
    [[nodiscard]] NativeControlResult CancelStep(std::string_view requestId);
    [[nodiscard]] NativeControlResult Close();

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace ks::cli::behavior_analysis::control

namespace ks::cli::behavior_analysis::control {
// 先核原关系完成事件及其强实例，序号先后仅作同backend的一致性校验，不单独证明出生时序。
[[nodiscard]] inline bool NativeDebugThreadEntryHasBoundary(const NativeDebugThreadEntry& source,
    std::string_view processInstanceId, std::uint64_t processCreation) noexcept {
    if (!source.establishedRelationship || processInstanceId.empty() || !processCreation) return false;
    const auto& boundary = *source.establishedRelationship;
    const auto kind = boundary.completion;
    return (kind == NativeDebugRelationshipCompletion::HelperBreakpoint || kind == NativeDebugRelationshipCompletion::HelperExit ||
        kind == NativeDebugRelationshipCompletion::LoaderBreakpoint) &&
        !boundary.event.backendInstanceId.empty() && boundary.event.backendInstanceId == source.event.backendInstanceId &&
        boundary.event.serial && boundary.event.serial < source.event.serial && boundary.thread.tid &&
        boundary.thread.creationTime >= processCreation && !boundary.thread.identity.threadId.empty() &&
        boundary.thread.identity.processInstanceId == processInstanceId &&
        source.thread.identity.processInstanceId == processInstanceId && boundary.thread.identity != source.thread.identity &&
        (boundary.thread.tid != source.thread.tid || boundary.thread.creationTime != source.thread.creationTime);
}

[[nodiscard]] inline bool NativeDebugThreadContinueValid(const NativeDebugThreadContinue& receipt) noexcept {
    const auto& request = receipt.release.request;
    return receipt.called && receipt.pid && receipt.processCreationTime && !receipt.processInstanceId.empty() &&
        !request.owner.sampleId.empty() && !request.owner.sessionId.empty() && !request.owner.epoch.empty() &&
        !request.owner.backendInstanceId.empty() && request.owner.backendInstanceId == receipt.source.event.backendInstanceId &&
        request.event == receipt.source.event && !request.groupId.empty() && !request.stopId.empty() &&
        !request.requestId.empty() && request.expectedStateRevision && request.expectedStateRevision != UINT64_MAX &&
        receipt.release.issuedRevision == request.expectedStateRevision + 1 && receipt.disposition == DBG_CONTINUE &&
        receipt.source.thread.tid && receipt.source.thread.creationTime >= receipt.processCreationTime &&
        !receipt.source.thread.identity.threadId.empty() &&
        receipt.source.thread.identity.processInstanceId == receipt.processInstanceId &&
        NativeDebugThreadEntryHasBoundary(receipt.source, receipt.processInstanceId, receipt.processCreationTime) &&
        (!receipt.succeeded || receipt.nativeError == ERROR_SUCCESS) &&
        (!receipt.returnedQpc || *receipt.returnedQpc) && (!receipt.qpcFrequency || *receipt.qpcFrequency);
}

// 纯值核对；不读取目标，不把CREATE转换为异常、EnterAttempt或InstructionCompleted。
// 内联供原控制链和离线归档共同使用，无需链接活owner实现；全部资格条件保持同源。
[[nodiscard]] inline bool NativeDebugThreadEntryHeld(const NativeControlResult& state) noexcept {
    if (!state.debugThreadEntry || !NativeDebugThreadEntryHasBoundary(*state.debugThreadEntry, state.processInstanceId, state.processCreationTime) ||
        state.stopReason != NativeStopReason::DebugThreadCreate ||
        state.status != NativeControlStatus::Held || !state.attached || state.clean || state.firstRecoveryFailure || !state.group ||
        state.group->historical || state.group->state != GroupState::HeldComplete || state.group->origin ||
        state.group->nativeEventState != EventState::Held || !state.group->membershipRevision ||
        state.group->membershipSha256.empty() || !state.breakpoint || state.breakpoint->state != NativeBreakpointState::Held ||
        !state.responsibility || state.responsibility->state != EventState::Held || !state.pending ||
        !state.pending->ledgerOwned || state.pending->continuationIndeterminate ||
        state.pending->eventCode != CREATE_THREAD_DEBUG_EVENT || state.pending->pid != state.pid ||
        !state.processCreationTime || state.responsibility->groupId != state.group->groupId ||
        state.responsibility->event != state.pending->event || state.debugThreadEntry->event != state.pending->event ||
        state.responsibility->actualEventThread != state.debugThreadEntry->thread.identity ||
        state.pending->tid != state.debugThreadEntry->thread.tid ||
        !state.debugThreadEntry->thread.creationTime || state.debugThreadEntry->thread.creationTime < state.processCreationTime ||
        state.debugThreadEntry->thread.identity.threadId.empty() || state.processInstanceId.empty() || !state.pid ||
        !state.pending->event.serial || state.pending->event.backendInstanceId.empty() ||
        state.responsibility->stopId.empty() || state.group->groupId.empty() || !state.group->stateRevision ||
        state.breakpointHit || state.registers || state.breakpoint->monitoredTid || state.breakpoint->monitoredThreadCreation ||
        state.debugThreadEntry->thread.identity.processInstanceId != state.processInstanceId) return false;
    // 同一停止组的真实覆盖成员与冻结强对象均匹配，不能仅凭创建通知存在通过。
    return std::any_of(state.group->members.begin(), state.group->members.end(), [&](const auto& member) {
        return member.threadId == state.debugThreadEntry->thread.identity.threadId && member.state == MemberState::Held &&
            member.evidence == MemberEvidence::CoveredByEvent && member.stopId == state.responsibility->stopId;
    }) && std::any_of(state.frozenThreads.begin(), state.frozenThreads.end(), [&](const auto& thread) {
        return thread.identity == state.debugThreadEntry->thread.identity && thread.tid == state.debugThreadEntry->thread.tid &&
            thread.creationTime == state.debugThreadEntry->thread.creationTime;
    });
}
}
