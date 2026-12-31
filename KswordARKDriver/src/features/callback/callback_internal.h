#pragma once

#include <fltKernel.h>
#include <ntifs.h>
#include <ntstrsafe.h>
#include <wdf.h>

#include "ark/ark_callback.h"
#include "ark/ark_log.h"
#include "../../../../shared/driver/KswordArkObjectHandleIoctl.h" // R0/R3唯一对象完成事实协议。

#define KSWORD_ARK_CALLBACK_TAG_RUNTIME 'rCbK'
#define KSWORD_ARK_CALLBACK_TAG_SNAPSHOT 'sCbK'
#define KSWORD_ARK_CALLBACK_TAG_PENDING 'pCbK'
#define KSWORD_ARK_CALLBACK_TAG_EXTERNAL 'xCbK'

typedef struct _KSWORD_ARK_CALLBACK_MONITOR_SLOT
{
    volatile LONG64 CommitSequence;
    KSWORD_ARK_CALLBACK_MONITOR_EVENT Event;
    KSWORD_ARK_PROCESS_CREATE_FACT_HEADER ProcessFact; // 小型事实头，不把大命令行内嵌每条记录。
    KSWORD_ARK_THREAD_NOTIFY_FACT ThreadFact; // 原线程回调同槽强身份事实，无新队列或对象引用。
    KSWORD_ARK_OBJECT_HANDLE_FACT ObjectFact; // 原对象PostOperation同槽事实，不保留对象指针。
    PWCHAR ProcessCommandLine; // 原writer锁内管理的实际长度分配，覆盖/重置/卸载释放。
} KSWORD_ARK_CALLBACK_MONITOR_SLOT;

#define KSWORD_ARK_CALLBACK_REGISTERED_REGISTRY 0x00000001UL
#define KSWORD_ARK_CALLBACK_REGISTERED_PROCESS 0x00000002UL
#define KSWORD_ARK_CALLBACK_REGISTERED_THREAD 0x00000004UL
#define KSWORD_ARK_CALLBACK_REGISTERED_IMAGE 0x00000008UL
#define KSWORD_ARK_CALLBACK_REGISTERED_OBJECT 0x00000010UL
#define KSWORD_ARK_CALLBACK_REGISTERED_MINIFILTER 0x00000020UL

typedef struct _KSWORD_ARK_CALLBACK_RULE_SNAPSHOT KSWORD_ARK_CALLBACK_RULE_SNAPSHOT;
typedef struct _KSWORD_ARK_PENDING_DECISION KSWORD_ARK_PENDING_DECISION;

typedef struct _KSWORD_ARK_CALLBACK_MATCH_RESULT
{
    BOOLEAN Matched;
    ULONG CallbackType;
    ULONG RuleOperationMask;
    ULONG Action;
    ULONG MatchMode;
    ULONG AskTimeoutMs;
    ULONG AskDefaultDecision;
    ULONG GroupId;
    ULONG RuleId;
    ULONG GroupPriority;
    ULONG RulePriority;
    WCHAR GroupName[KSWORD_ARK_CALLBACK_EVENT_MAX_NAME_CHARS];
    WCHAR RuleName[KSWORD_ARK_CALLBACK_EVENT_MAX_NAME_CHARS];
    WCHAR RuleInitiatorPattern[KSWORD_ARK_CALLBACK_EVENT_MAX_PATTERN_CHARS];
    WCHAR RuleTargetPattern[KSWORD_ARK_CALLBACK_EVENT_MAX_PATTERN_CHARS];
} KSWORD_ARK_CALLBACK_MATCH_RESULT;

typedef struct _KSWORD_ARK_CALLBACK_EVENT_INPUT
{
    ULONG CallbackType;
    ULONG OperationType;
    ULONG OriginatingPid;
    ULONG OriginatingTid;
    ULONG SessionId;
    ULONG PathUnavailable;
    UNICODE_STRING InitiatorPath;
    UNICODE_STRING TargetPath;
    KSWORD_ARK_CALLBACK_MATCH_RESULT Match;
} KSWORD_ARK_CALLBACK_EVENT_INPUT;

typedef struct _KSWORD_ARK_RUNTIME_RULE
{
    ULONG GroupId;
    ULONG RuleId;
    ULONG GroupPriority;
    ULONG RulePriority;
    ULONG CallbackType;
    ULONG OperationMask;
    ULONG Action;
    ULONG MatchMode;
    ULONG AskTimeoutMs;
    ULONG AskDefaultDecision;
    UNICODE_STRING InitiatorPattern;
    UNICODE_STRING TargetPattern;
    UNICODE_STRING GroupName;
    UNICODE_STRING RuleName;
} KSWORD_ARK_RUNTIME_RULE;

typedef struct _KSWORD_ARK_CALLBACK_RULE_SNAPSHOT
{
    EX_RUNDOWN_REF RundownRef;
    ULONG GlobalFlags;
    ULONG GroupCount;
    ULONG RuleCount;
    ULONG ActiveRuleCount;
    ULONG StringPoolBytes;
    ULONG BucketStart[KSWORD_ARK_CALLBACK_TYPE_MINIFILTER + 1];
    ULONG BucketCount[KSWORD_ARK_CALLBACK_TYPE_MINIFILTER + 1];
    ULONG64 RuleVersion;
    LARGE_INTEGER AppliedAtUtc100ns;
    KSWORD_ARK_RUNTIME_RULE Rules[1];
} KSWORD_ARK_CALLBACK_RULE_SNAPSHOT;

// Ex2 is optional on older Windows 10. The public notify-type enum uses a 32-bit argument.
typedef NTSTATUS (NTAPI* KSWORD_ARK_SET_PROCESS_NOTIFY_EX2)(ULONG NotifyType, PVOID Callback, BOOLEAN Remove);

typedef struct _KSWORD_ARK_CALLBACK_RUNTIME
{
    WDFDEVICE Device;
    WDFQUEUE WaitQueue;

    EX_PUSH_LOCK SnapshotLock;
    KSWORD_ARK_CALLBACK_RULE_SNAPSHOT* ActiveSnapshot;

    EX_PUSH_LOCK PendingLock;
    LIST_ENTRY PendingDecisionList;
    volatile LONG PendingDecisionCount;
    // 卸载开始后拒绝创建新的等待项，确保注销回调前能够排空现有等待者。
    volatile LONG Stopping;
    volatile LONG64 EventSequence;

    LARGE_INTEGER RegistryCookie;
    PVOID ObRegistrationHandle;
    PFLT_FILTER MiniFilterHandle;
    BOOLEAN MiniFilterStarted;
    NTSTATUS MiniFilterRegisterStatus;
    NTSTATUS MiniFilterStartStatus;
    EX_PUSH_LOCK MiniFilterBypassPidLock;
    ULONG MiniFilterBypassPidCount;
    ULONG MiniFilterBypassPids[KSWORD_ARK_MINIFILTER_BYPASS_PID_MAX_COUNT];
    ULONG RegisteredCallbacksMask;
    KSWORD_ARK_SET_PROCESS_NOTIFY_EX2 SubsystemNotifyRegistration; // 保存实际成功的注册入口供卸载同步注销。
    // 遥测 ring 使用 try-lock 串行发布；争用宁可计数丢弃也不阻塞内核回调。
    volatile LONG MonitorWriterLock;
    volatile LONG64 MonitorControlSequence; // 控制修改前后各递增一次；偶数稳定，独立于会重置的环序号。
    volatile LONG MonitorCategoryMask;
    volatile LONG64 MonitorLatestSequence;
    volatile LONG64 MonitorDroppedCount;
    volatile LONG64 MonitorLifetimeLoss[KSWORD_ARK_CALLBACK_LOSS_REASON_COUNT]; // 驱动生命周期原因账，START不得清零。
    volatile LONG64 MonitorObjectBusyLoss[KSWORD_ARK_CALLBACK_LOSS_LOCK_REASON_COUNT]; // 发布争用中对象Post的真实子集。
    volatile LONG64 MonitorThreadRevision; // 原线程类别每次启停时递增，R3不能把隐蔽停采间隙当连续。
    volatile LONG64 MonitorObjectRevision; // 对象类别每次启停递增，拒绝旧在途操作跨修订发布。
    NTSTATUS MonitorLastStatus;
    UCHAR MonitorProcessEpoch[16]; // 精确事实读取的原生采集代次，零表示代次不可得。
    KSWORD_ARK_CALLBACK_MONITOR_SLOT MonitorSlots[KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY];
    // 每一类回调的原始注册状态。降级启动后 R3 靠它解释某项能力为何缺失，
    // 而不是只看到一个"驱动在线但功能不全"的模糊结论。
    NTSTATUS WaitQueueStatus;
    NTSTATUS RegistryRegisterStatus;
    NTSTATUS ProcessRegisterStatus;
    NTSTATUS ThreadRegisterStatus;
    NTSTATUS ImageRegisterStatus;
    NTSTATUS ObjectRegisterStatus;
    BOOLEAN Initialized;
} KSWORD_ARK_CALLBACK_RUNTIME;

typedef struct _KSWORD_ARK_PENDING_DECISION
{
    LIST_ENTRY Link;
    LONG RefCount;
    volatile LONG Answered;
    KSWORD_ARK_GUID128 EventGuid;
    KEVENT DecisionEvent;
    ULONG FinalDecision;
    ULONG DefaultDecision;
    ULONG CallbackType;
    ULONG OperationType;
    ULONG OriginatingPid;
    ULONG OriginatingTid;
    ULONG SessionId;
    ULONG PathUnavailable;
    ULONG TimeoutMs;
    LARGE_INTEGER CreatedAtUtc100ns;
    LARGE_INTEGER DeadlineUtc100ns;
    KSWORD_ARK_CALLBACK_MATCH_RESULT Match;
    WCHAR InitiatorPath[KSWORD_ARK_CALLBACK_EVENT_MAX_INITIATOR_CHARS];
    WCHAR TargetPath[KSWORD_ARK_CALLBACK_EVENT_MAX_TARGET_CHARS];
} KSWORD_ARK_PENDING_DECISION;

typedef struct _KSWORD_ARK_CALLBACK_ENUM_BUILDER
{
    // Entries 指向当前分页的实际输出数组，容量由 METHOD_BUFFERED 长度限定。
    KSWORD_ARK_CALLBACK_ENUM_ENTRY* Entries;
    ULONG EntryCapacity;
    // StartIndex 和计数器共同把全量逻辑枚举投影到当前分页。
    ULONG StartIndex;
    ULONG TotalCount;
    ULONG ReturnedCount;
    // Flags 与 LastStatus 汇总本页及完整快照状态。
    ULONG Flags;
    NTSTATUS LastStatus;
    // SnapshotRowCount 和 SnapshotHash 覆盖全部逻辑行，而不只覆盖当前页。
    ULONG SnapshotRowCount;
    ULONG64 SnapshotHash;
    // PendingEntry 在调用方填完一行后延迟计算身份哈希。
    KSWORD_ARK_CALLBACK_ENUM_ENTRY* PendingEntry;
    // 分页范围外的行在 ScratchEntry 中构建，使其仍能参与快照哈希。
    KSWORD_ARK_CALLBACK_ENUM_ENTRY ScratchEntry;
    // EX Object Callback 注销会在完整快照聚合期间匹配一条原始枚举行。
    const KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_EX_REQUEST* RemoveMatchRequest;
    ULONG RemoveMatchedFieldFlags;
    ULONG64 RemoveMatchedRegistrationAddress;
    ULONG64 RemoveMatchedContextAddress; // 保存重枚举的 API 上下文参数。
    ULONG RemoveMatchedRegistrationType; // 保存重枚举的注册子类型。
    NTSTATUS RemoveQueryStatus; // 保存目标类别的查询失败，避免后置复核把未读取当作已消失。
    BOOLEAN RemoveTargetContainerEmpty; // 已确认目标容器空，旧版 empty/unsupported 展示行不应否定这个证据。
    ULONG RemoveMatchCount;
    BOOLEAN RemoveMatchIdentity; // 前置复核完整身份；后置只检查注册仍存在。
} KSWORD_ARK_CALLBACK_ENUM_BUILDER;

typedef struct _KSWORD_ARK_CALLBACK_MODULE_ENTRY
{
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} KSWORD_ARK_CALLBACK_MODULE_ENTRY;

typedef struct _KSWORD_ARK_CALLBACK_MODULE_INFORMATION
{
    ULONG NumberOfModules;
    KSWORD_ARK_CALLBACK_MODULE_ENTRY Modules[1];
} KSWORD_ARK_CALLBACK_MODULE_INFORMATION;

typedef struct _KSWORD_ARK_CALLBACK_MODULE_CACHE
{
    KSWORD_ARK_CALLBACK_MODULE_INFORMATION* ModuleInfo;
    ULONG ModuleInfoBytes;
} KSWORD_ARK_CALLBACK_MODULE_CACHE;

EXTERN_C_START

// PreOperation冻结原身份到CallContext；PostOperation无论停采或失败均归还该上下文。
VOID KswordArkCallbackObjectEvidenceBegin(_Inout_ POB_PRE_OPERATION_INFORMATION Information);
VOID KswordArkCallbackObjectEvidenceEnd(_In_ PVOID RegistrationContext, _In_ POB_POST_OPERATION_INFORMATION Information);
// 同槽发布原完成事实；只接纳同一次PreOperation保存的epoch及类别修订。
VOID KswordArkCallbackMonitorPublishObject(_In_ const KSWORD_ARK_CALLBACK_MONITOR_EVENT_INPUT* Input,
    _In_ const KSWORD_ARK_OBJECT_HANDLE_FACT* Fact, _In_reads_(16) const UCHAR* Epoch, _In_ ULONGLONG Revision);
// 原READ显式v4有界读取；不停止monitor，不接收R3上传事实。
NTSTATUS KswordArkCallbackObjectEvidenceRead(_In_ const KSWORD_ARK_OBJECT_HANDLE_REQUEST* Request,
    _Out_ KSWORD_ARK_OBJECT_HANDLE_RESPONSE* Response, _Out_ size_t* BytesReturned);

// 复用原监控锁；事实读取需要同步指针生命周期，不建立第二管理会话。
BOOLEAN KswordArkCallbackMonitorTryAcquireWriterLockBounded(_Inout_ KSWORD_ARK_CALLBACK_RUNTIME* Runtime, _In_ LONG Owner); // Owner原子编码真实持锁路径。
// 锁值只在驱动内使用；失败方直接按CAS原返回值归因，不另读易变的owner字段。
#define KSWORD_ARK_MONITOR_LOCK_PUBLISHER 1L // 原发布者。
#define KSWORD_ARK_MONITOR_LOCK_CONTROL 2L // START/STOP控制。
#define KSWORD_ARK_MONITOR_LOCK_PROCESS_READ 3L // 原v2含指针正文读取。
#define KSWORD_ARK_MONITOR_LOCK_THREAD_READ 4L // 原v3线程事实读取。
// 输入真实拒绝原因与是否对象发布；输出仅更新累计，不改变原操作或等待回调。
VOID KswordArkCallbackMonitorRecordLoss(_Inout_ KSWORD_ARK_CALLBACK_RUNTIME* Runtime, _In_ ULONG Reason, _In_ BOOLEAN ObjectPublish);
// 原发布入口共用准入；TRUE交回已持原锁，FALSE已经归还或从未取得。
BOOLEAN KswordArkCallbackMonitorBeginPublish(_Inout_ KSWORD_ARK_CALLBACK_RUNTIME* Runtime,
    _In_ ULONG Category, _In_ BOOLEAN ObjectPublish, _In_reads_opt_(16) const UCHAR* ObjectEpoch, _In_ ULONGLONG ObjectRevision);
// QUERY扩展尾部的只读快照；输入完整容量，输出保留旧头及生命周期原因计数。
VOID KswordArkCallbackMonitorQueryLoss(_Inout_ KSWORD_ARK_CALLBACK_MONITOR_LOSS_RESPONSE* Response);
// 原锁内清理一槽；卸载时调用方已注销所有原监控回调。
VOID KswordArkCallbackProcessEvidenceClear(_Inout_ KSWORD_ARK_CALLBACK_MONITOR_SLOT* Slot);
// 原线程回调同步冻结身份；输入真实参数，输出拥有型事实，不保留内核对象指针。
VOID KswordArkCallbackThreadEvidenceCapture(_In_ HANDLE ProcessId, _In_ HANDLE ThreadId,
    _In_ BOOLEAN Create, _Out_ KSWORD_ARK_THREAD_NOTIFY_FACT* Fact);
// 仅原线程回调发布；由原ring分配序号及提交代次。
VOID KswordArkCallbackMonitorPublishThread(_In_ const KSWORD_ARK_CALLBACK_MONITOR_EVENT_INPUT* Input,
    _In_ const KSWORD_ARK_THREAD_NOTIFY_FACT* Fact);
// 原READ v3业务；固定有界输出，不拥有设备/会话/目标控制权。
NTSTATUS KswordArkCallbackThreadEvidenceRead(_In_ const KSWORD_ARK_THREAD_NOTIFY_REQUEST* Request,
    _Out_ KSWORD_ARK_THREAD_NOTIFY_RESPONSE* Response, _Out_ size_t* BytesReturned);
// 原锁内或回调全部注销后清理实际分配，不改旧线程wire。
VOID KswordArkCallbackProcessEvidenceReset(_Inout_ KSWORD_ARK_CALLBACK_RUNTIME* Runtime);
// 原writer锁内同步冻结原对象/原回调参数，字符串不跨回调存活。
VOID KswordArkCallbackProcessEvidenceCapture(_Inout_ KSWORD_ARK_CALLBACK_MONITOR_SLOT* Slot,
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* Runtime, _In_ PEPROCESS Process, _In_ PPS_CREATE_NOTIFY_INFO CreateInfo);
// 创建专用发布入口仍写原环，与旧发布入口共享序号、丢失计数和控制开关。
VOID KswordArkCallbackMonitorPublishProcessCreate(_In_ const KSWORD_ARK_CALLBACK_MONITOR_EVENT_INPUT* Input,
    _In_ PEPROCESS Process, _In_ PPS_CREATE_NOTIFY_INFO CreateInfo);
// 原READ IOCTL的v2适配只负责缓冲，业务由独立事实模块完成。
NTSTATUS KswordArkCallbackProcessEvidenceRead(_In_ const KSWORD_ARK_PROCESS_CREATE_FACT_REQUEST* Request,
    _Out_writes_bytes_(OutputBufferLength) KSWORD_ARK_PROCESS_CREATE_FACT_HEADER* Response,
    _In_ size_t OutputBufferLength, _Out_ size_t* BytesWrittenOut);
// handler在已识别v2后转交此模块，不修改dispatcher或新增IOCTL。
NTSTATUS KswordArkCallbackProcessEvidenceIoctlRead(_In_ WDFREQUEST Request,
    _In_ size_t InputBufferLength, _In_ size_t OutputBufferLength, _Out_ size_t* BytesReturned);

static __inline VOID KswordArkCallbackRecordRemoveQueryFailure( // 只记录目标类别读取失败，供后置确认使用。
    _Inout_ KSWORD_ARK_CALLBACK_ENUM_BUILDER* Builder, _In_ ULONG EnumClass, _In_ NTSTATUS Status
    ) // 结束参数。
{ // 开始目标错误记录。
    if (Builder != NULL && Builder->RemoveMatchRequest != NULL &&
        EnumClass == (Builder->RemoveMatchRequest->callbackClass == KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_OBJECT
            ? KSWORD_ARK_CALLBACK_ENUM_CLASS_OBJECT
            : Builder->RemoveMatchRequest->callbackClass == KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_REGISTRY
                ? KSWORD_ARK_CALLBACK_ENUM_CLASS_REGISTRY : Builder->RemoveMatchRequest->callbackClass)) { // 不受无关类别查询失败影响。
        if (NT_SUCCESS(Builder->RemoveQueryStatus)) { Builder->RemoveQueryStatus = Status; } // 保留第一个具体失败，不把读取失败当成目标不存在。
    } // 结束目标类别检查。
} // 结束错误记录。

BOOLEAN KswordArkCallbackRegistryLayoutValidated(_In_ ULONG64 Head); // 校准 Registry Cookie 前缀。
BOOLEAN KswordArkCallbackRegistryReadIdentity(_In_ ULONG64 Node, _Out_ ULONG64* Cookie, _Out_ ULONG64* Context, _Out_ ULONG64* Callback); // 有界读取校准前缀。
VOID KswordArkCallbackRegistryRemoved(_In_ ULONG64 Cookie); // 同步本驱动注册状态。

KSWORD_ARK_CALLBACK_RUNTIME*
KswordArkCallbackGetRuntime(
    VOID
    );

VOID
KswordArkCallbackLogFrame(
    _In_z_ PCSTR levelText,
    _In_z_ PCSTR messageText
    );

VOID
KswordArkCallbackLogFormat(
    _In_z_ PCSTR levelText,
    _In_z_ _Printf_format_string_ PCSTR formatText,
    ...
    );

// 初始化阶段必须使用显式 runtime 版本：全局 runtime 直到五类回调注册完毕
// 才会发布，用全局查找会让整段启动期日志被自己丢掉。
VOID
KswordArkCallbackLogFrameForRuntime(
    _In_opt_ KSWORD_ARK_CALLBACK_RUNTIME* runtime,
    _In_z_ PCSTR levelText,
    _In_z_ PCSTR messageText
    );

VOID
KswordArkCallbackLogFormatForRuntime(
    _In_opt_ KSWORD_ARK_CALLBACK_RUNTIME* runtime,
    _In_z_ PCSTR levelText,
    _In_z_ _Printf_format_string_ PCSTR formatText,
    ...
    );

VOID
KswordArkGetSystemTimeUtc100ns(
    _Out_ LARGE_INTEGER* utcOut
    );

VOID
KswordArkCopyUnicodeToFixedBuffer(
    _In_opt_ PCUNICODE_STRING sourceText,
    _Out_writes_(destinationChars) PWCHAR destinationBuffer,
    _In_ USHORT destinationChars
    );

VOID
KswordArkCopyWideStringToFixedBuffer(
    _In_opt_z_ PCWSTR sourceText,
    _Out_writes_(destinationChars) PWCHAR destinationBuffer,
    _In_ USHORT destinationChars
    );

BOOLEAN
KswordArkResolveProcessImagePath(
    _In_opt_ PEPROCESS processObject,
    _Out_writes_(destinationChars) PWCHAR destinationBuffer,
    _In_ USHORT destinationChars,
    _Out_opt_ BOOLEAN* pathUnavailableOut
    );

ULONG
KswordArkGetProcessSessionIdSafe(
    _In_opt_ PEPROCESS processObject
    );

BOOLEAN
KswordArkGuidEquals(
    _In_ const KSWORD_ARK_GUID128* leftGuid,
    _In_ const KSWORD_ARK_GUID128* rightGuid
    );

PVOID
KswordArkAllocateNonPaged(
    _In_ SIZE_T bytes,
    _In_ ULONG poolTag
    );

VOID
KswordArkCallbackEnumCopyWide(
    _Out_writes_(DestinationChars) PWCHAR Destination,
    _In_ ULONG DestinationChars,
    _In_opt_z_ PCWSTR Source
    );

VOID
KswordArkCallbackEnumCopyUnicode(
    _Out_writes_(DestinationChars) PWCHAR Destination,
    _In_ ULONG DestinationChars,
    _In_opt_ PCUNICODE_STRING Source
    );

VOID
KswordArkCallbackEnumInitModuleCache(
    _Out_ KSWORD_ARK_CALLBACK_MODULE_CACHE* ModuleCache
    );

VOID
KswordArkCallbackEnumFreeModuleCache(
    _Inout_ KSWORD_ARK_CALLBACK_MODULE_CACHE* ModuleCache
    );

_Must_inspect_result_
NTSTATUS
KswordArkCallbackEnumEnsureModuleCache(
    _Inout_ KSWORD_ARK_CALLBACK_MODULE_CACHE* ModuleCache
    );

_Must_inspect_result_
NTSTATUS
KswordArkCallbackEnumResolveModuleByAddressCached(
    _Inout_opt_ KSWORD_ARK_CALLBACK_MODULE_CACHE* ModuleCache,
    _In_ ULONG64 CallbackAddress,
    _Out_writes_(ModulePathChars) PWCHAR ModulePath,
    _In_ ULONG ModulePathChars,
    _Out_opt_ ULONG64* ModuleBaseOut,
    _Out_opt_ ULONG* ModuleSizeOut
    );

BOOLEAN
KswordArkCallbackEnumIsKernelModuleAddress(
    _Inout_ KSWORD_ARK_CALLBACK_MODULE_CACHE* ModuleCache,
    _In_ ULONG64 CandidateAddress
    );

BOOLEAN
KswordArkCallbackEnumReadMemory(
    _In_ const VOID* SourceAddress,
    _Out_writes_bytes_(BytesToRead) VOID* DestinationBuffer,
    _In_ SIZE_T BytesToRead
    );

KSWORD_ARK_CALLBACK_ENUM_ENTRY*
KswordArkCallbackEnumReserveEntry(
    _Inout_ KSWORD_ARK_CALLBACK_ENUM_BUILDER* Builder
    );

VOID
KswordArkCallbackEnumSnapshotBegin(
    _Inout_ KSWORD_ARK_CALLBACK_ENUM_BUILDER* Builder
    );

VOID
KswordArkCallbackEnumSnapshotCommitPending(
    _Inout_ KSWORD_ARK_CALLBACK_ENUM_BUILDER* Builder
    );

VOID
KswordArkCallbackEnumSnapshotFinalize(
    _Inout_ KSWORD_ARK_CALLBACK_ENUM_BUILDER* Builder
    );

VOID
KswordArkCallbackEnumFinalizeModuleCached(
    _Inout_ KSWORD_ARK_CALLBACK_MODULE_CACHE* ModuleCache,
    _Inout_ KSWORD_ARK_CALLBACK_ENUM_ENTRY* Entry
    );

VOID
KswordArkCallbackEnumAddUnsupportedRow(
    _Inout_ KSWORD_ARK_CALLBACK_ENUM_BUILDER* Builder,
    _In_ ULONG CallbackClass,
    _In_opt_z_ PCWSTR NameText,
    _In_opt_z_ PCWSTR DetailText
    );

VOID
KswordArkCallbackEnumAddMinifilters(
    _Inout_ KSWORD_ARK_CALLBACK_ENUM_BUILDER* Builder
    );

NTSTATUS
KswordArkMinifilterQueryFirstCallbackOwner(
    _In_ PFLT_FILTER FilterObject,
    _Out_writes_(ModulePathChars) PWCHAR ModulePath,
    _In_ ULONG ModulePathChars,
    _Out_opt_ ULONG64* ModuleBaseOut,
    _Out_opt_ ULONG* ModuleSizeOut
    );

VOID
KswordArkCallbackEnumAddPrivateCallbacks(
    _Inout_ KSWORD_ARK_CALLBACK_ENUM_BUILDER* Builder
    );

_Must_inspect_result_
NTSTATUS
KswordArkCallbackEnumRevalidateRemoveRequest(
    _In_ const KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_EX_REQUEST* RequestPacket,
    _In_ BOOLEAN RequireGenerationMatch,
    _In_ BOOLEAN MatchIdentity,
    _Out_ BOOLEAN* MatchPresentOut,
    _Out_opt_ ULONG* MatchedFieldFlagsOut,
    _Out_opt_ ULONG64* MatchedRegistrationAddressOut,
    _Out_opt_ ULONG64* CurrentGenerationOut,
    _Out_opt_ ULONG64* MatchedContextAddressOut,
    _Out_opt_ ULONG* MatchedRegistrationTypeOut
    );

// 注销扩展类别；只使用刚重新枚举得到的 API 参数。
NTSTATUS KswordArkCallbackRemoveProcessNotify( // 进程注销共用配对 API 分发。
    _In_ ULONG64 CallbackAddress, // 输入回调函数。
    _In_ ULONG RegistrationType, // 输入当前子类型或旧入口 UNKNOWN。
    _Out_ PCWSTR* ApiOut // 输出实际 API 名称。
    ); // 结束声明。

NTSTATUS KswordArkCallbackRemoveExtendedPublic(
    _In_ const KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_EX_REQUEST* RequestPacket,
    _Inout_ KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_EX_RESPONSE* ResponsePacket
    );

VOID
KswordArkGuidGenerate(
    _Out_ KSWORD_ARK_GUID128* guidOut
    );

NTSTATUS
KswordArkCallbackBuildSnapshotFromBlob(
    _In_reads_bytes_(blobBytes) const VOID* blobData,
    _In_ size_t blobBytes,
    _Outptr_ KSWORD_ARK_CALLBACK_RULE_SNAPSHOT** snapshotOut
    );

VOID
KswordArkCallbackFreeSnapshot(
    _In_opt_ KSWORD_ARK_CALLBACK_RULE_SNAPSHOT* snapshot
    );

NTSTATUS
KswordArkCallbackSwapSnapshot(
    _In_ KSWORD_ARK_CALLBACK_RULE_SNAPSHOT* newSnapshot
    );

VOID
KswordArkCallbackQueryRuntimeState(
    _Out_ KSWORD_ARK_CALLBACK_RUNTIME_STATE* runtimeStateOut
    );

NTSTATUS
KswordArkCallbackMatchRule(
    _In_ ULONG callbackType,
    _In_ ULONG operationType,
    _In_opt_ PCUNICODE_STRING initiatorPath,
    _In_opt_ PCUNICODE_STRING targetPath,
    _Out_ KSWORD_ARK_CALLBACK_MATCH_RESULT* matchResultOut
    );

NTSTATUS
KswordArkCallbackSetMinifilterBypassPids(
    _In_reads_opt_(PidCount) const ULONG* ProcessIds,
    _In_ ULONG PidCount
    );

NTSTATUS
KswordArkCallbackQueryMinifilterBypassPids(
    _Out_writes_bytes_(OutputBufferLength) PVOID OutputBuffer,
    _In_ size_t OutputBufferLength,
    _Out_ size_t* BytesWrittenOut
    );

BOOLEAN
KswordArkCallbackIsMinifilterBypassPid(
    _In_ ULONG ProcessId
    );

NTSTATUS
KswordArkCallbackWaiterInitialize(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    );

VOID
KswordArkCallbackWaiterUninitialize(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    );

NTSTATUS
KswordArkCallbackIoctlWaitEventInternal(
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _Out_ size_t* CompleteBytesOut
    );

NTSTATUS
KswordArkCallbackIoctlAnswerEventInternal(
    _In_ WDFREQUEST Request,
    _In_ size_t InputBufferLength,
    _Out_ size_t* CompleteBytesOut
    );

NTSTATUS
KswordArkCallbackCancelAllPendingInternal(
    VOID
    );

NTSTATUS
KswordArkCallbackCancelAllPendingForRuntime(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    );

NTSTATUS
KswordArkCallbackAskUserDecision(
    _In_ const KSWORD_ARK_CALLBACK_EVENT_INPUT* eventInput,
    _Out_ ULONG* decisionOut
    );

ULONG
KswordArkCallbackGetWaitingRequestCount(
    VOID
    );

ULONG
KswordArkCallbackGetPendingDecisionCount(
    VOID
    );

NTSTATUS
KswordArkRegistryCallbackRegister(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    );

VOID
KswordArkRegistryCallbackUnregister(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    );

NTSTATUS
KswordArkProcessCallbackRegister(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    );

VOID
KswordArkProcessCallbackUnregister(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    );

NTSTATUS
KswordArkThreadCallbackRegister(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    );

VOID
KswordArkThreadCallbackUnregister(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    );

NTSTATUS
KswordArkImageCallbackRegister(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    );

VOID
KswordArkImageCallbackUnregister(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    );

NTSTATUS
KswordArkObjectCallbackRegister(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    );

VOID
KswordArkObjectCallbackUnregister(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    );

VOID
KswordArkMinifilterCallbackUnregister(
    _In_ KSWORD_ARK_CALLBACK_RUNTIME* runtime
    );

VOID
KswordArkMinifilterCallbackUpdateState(
    _In_opt_ PFLT_FILTER FilterHandle,
    _In_ NTSTATUS RegisterStatus,
    _In_ NTSTATUS StartStatus,
    _In_ BOOLEAN Started
    );

FLT_PREOP_CALLBACK_STATUS
FLTAPI
KswordArkMinifilterPreOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID* CompletionContext
    );

FLT_POSTOP_CALLBACK_STATUS
FLTAPI
KswordArkMinifilterPostOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    );

FLT_PREOP_CALLBACK_STATUS
KswordArkMinifilterApplyRule(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ ULONG OperationType
    );

EXTERN_C_END
