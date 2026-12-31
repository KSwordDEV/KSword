#pragma once

#include "KswordArkDynDataIoctl.h"

// ============================================================
// KswordArkCallbackMonitorIoctl.h
// 作用：
// - 定义独立于回调规则/AskUser 的只读内核回调遥测协议；
// - R0 把六类回调事件写入固定环形缓冲区；
// - R3 使用独立游标读取，多个读取者不会相互消费事件。
// ============================================================

#ifndef FILE_READ_ACCESS
#define FILE_READ_ACCESS 0x0001
#endif

#ifndef FILE_WRITE_ACCESS
#define FILE_WRITE_ACCESS 0x0002
#endif

#define KSWORD_ARK_CALLBACK_MONITOR_PROTOCOL_VERSION 1UL

#define KSWORD_ARK_IOCTL_FUNCTION_CALLBACK_MONITOR_CONTROL 0x88AUL
#define KSWORD_ARK_IOCTL_FUNCTION_CALLBACK_MONITOR_QUERY   0x88BUL
#define KSWORD_ARK_IOCTL_FUNCTION_CALLBACK_MONITOR_READ    0x88CUL

#define IOCTL_KSWORD_ARK_CALLBACK_MONITOR_CONTROL \
    CTL_CODE( \
        KSWORD_ARK_IOCTL_DEVICE_TYPE, \
        KSWORD_ARK_IOCTL_FUNCTION_CALLBACK_MONITOR_CONTROL, \
        METHOD_BUFFERED, \
        FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#define IOCTL_KSWORD_ARK_CALLBACK_MONITOR_QUERY \
    CTL_CODE( \
        KSWORD_ARK_IOCTL_DEVICE_TYPE, \
        KSWORD_ARK_IOCTL_FUNCTION_CALLBACK_MONITOR_QUERY, \
        METHOD_BUFFERED, \
        FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#define IOCTL_KSWORD_ARK_CALLBACK_MONITOR_READ \
    CTL_CODE( \
        KSWORD_ARK_IOCTL_DEVICE_TYPE, \
        KSWORD_ARK_IOCTL_FUNCTION_CALLBACK_MONITOR_READ, \
        METHOD_BUFFERED, \
        FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#define KSWORD_ARK_CALLBACK_MONITOR_ACTION_START 1UL
#define KSWORD_ARK_CALLBACK_MONITOR_ACTION_STOP  2UL

#define KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_PROCESS    0x00000001UL
#define KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD     0x00000002UL
#define KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_IMAGE      0x00000004UL
#define KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_REGISTRY   0x00000008UL
#define KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT     0x00000010UL
#define KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_MINIFILTER 0x00000020UL
#define KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_CORE \
    (KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_PROCESS | \
     KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD | \
     KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_IMAGE | \
     KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_REGISTRY | \
     KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT)
#define KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_ALL \
    (KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_CORE | \
     KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_MINIFILTER)

// 进程规则协议只有创建操作；遥测额外记录不会参与规则匹配的退出操作。
#define KSWORD_ARK_CALLBACK_MONITOR_PROCESS_OP_EXIT 0x00000002UL

#define KSWORD_ARK_CALLBACK_MONITOR_RUNTIME_CAPTURING 0x00000001UL
#define KSWORD_ARK_CALLBACK_MONITOR_RUNTIME_DROPPED   0x00000002UL
#define KSWORD_ARK_CALLBACK_MONITOR_RUNTIME_STOPPING  0x00000004UL
#define KSWORD_ARK_CALLBACK_MONITOR_RUNTIME_SUBSYSTEM_NOTIFY 0x00000008UL
#define KSWORD_ARK_CALLBACK_MONITOR_RUNTIME_PROCESS_FACTS 0x00000010UL // 可选v2原始创建事实能力，v1尺寸保持不变。

#define KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW       0x00000001UL
#define KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_MORE_AVAILABLE 0x00000002UL
#define KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE  0x00000004UL

#define KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_PROCESS_NAME_PRESENT 0x00000001UL
#define KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_PROCESS_NAME_TRUNCATED 0x00000002UL
#define KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_PATH_PRESENT 0x00000004UL
#define KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_PATH_TRUNCATED 0x00000008UL
#define KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_STATUS_PRESENT 0x00000010UL
#define KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_ACCESS_PRESENT 0x00000020UL
#define KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_POST_OPERATION 0x00000040UL
#define KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_SYSTEM_PROCESS 0x00000080UL
#define KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_OBJECT_THREAD 0x00000100UL
#define KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_SUBSYSTEM_CREATE 0x00000200UL

#define KSWORD_ARK_CALLBACK_MONITOR_PROCESS_NAME_CHARS 64U
#define KSWORD_ARK_CALLBACK_MONITOR_PATH_CHARS 520U
#define KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY 2048U
#define KSWORD_ARK_CALLBACK_MONITOR_DEFAULT_READ_RECORDS 32U
#define KSWORD_ARK_CALLBACK_MONITOR_MAX_READ_RECORDS 64U

typedef struct _KSWORD_ARK_CALLBACK_MONITOR_CONTROL_REQUEST
{
    unsigned long version;
    unsigned long size;
    unsigned long action;
    unsigned long categoryMask;
    unsigned long flags;
    unsigned long reserved0;
} KSWORD_ARK_CALLBACK_MONITOR_CONTROL_REQUEST;

typedef struct _KSWORD_ARK_CALLBACK_MONITOR_STATUS_RESPONSE
{
    unsigned long version;
    unsigned long size;
    unsigned long runtimeFlags;
    unsigned long categoryMask;
    unsigned long registeredCategoryMask;
    unsigned long ringCapacity;
    unsigned long queuedCount;
    unsigned long reserved0;
    unsigned long long latestSequence;
    unsigned long long droppedCount;
    long lastStatus;
    long minifilterStartStatus;
} KSWORD_ARK_CALLBACK_MONITOR_STATUS_RESPONSE;

// QUERY按输出容量追加诊断；旧56字节响应和所有CONTROL/READ版本保持不变。
#define KSWORD_ARK_CALLBACK_MONITOR_LOSS_VERSION 1UL
#define KSWORD_ARK_CALLBACK_LOSS_PUBLISHER 0UL // CAS实际观察到其它发布者持锁。
#define KSWORD_ARK_CALLBACK_LOSS_CONTROL 1UL // CAS实际观察到START/STOP持锁。
#define KSWORD_ARK_CALLBACK_LOSS_PROCESS_READ 2UL // CAS实际观察到v2进程正文读取持锁。
#define KSWORD_ARK_CALLBACK_LOSS_THREAD_READ 3UL // CAS实际观察到v3线程事实读取持锁。
#define KSWORD_ARK_CALLBACK_LOSS_UNKNOWN_OWNER 4UL // 非本版锁值，保留未知而不猜测。
#define KSWORD_ARK_CALLBACK_LOSS_PRE_NO_MEMORY 5UL // Pre上下文真实分配失败。
#define KSWORD_ARK_CALLBACK_LOSS_PRE_CONTROL_BUSY 6UL // Pre遇到奇数控制版本。
#define KSWORD_ARK_CALLBACK_LOSS_PRE_CONTROL_CHANGED 7UL // Pre复制期间控制版本变化。
#define KSWORD_ARK_CALLBACK_LOSS_POST_GENERATION 8UL // Post原代次或类别修订不匹配。
#define KSWORD_ARK_CALLBACK_LOSS_REASON_COUNT 9UL
#define KSWORD_ARK_CALLBACK_LOSS_LOCK_REASON_COUNT 5UL

typedef struct _KSWORD_ARK_CALLBACK_MONITOR_LOSS_RESPONSE
{
    KSWORD_ARK_CALLBACK_MONITOR_STATUS_RESPONSE status; // 精确旧前缀，status.size仍为56。
    unsigned long lossVersion; // 本诊断尾部版本，不复用READ v2/v3/v4。
    unsigned long lossSize; // 整个扩展响应的实际字节数。
    unsigned long long controlBefore; // 查询开始时控制版本，奇数表示修改在途。
    unsigned long long controlAfter; // 查询结束时版本；相同偶数才是稳定控制快照。
    unsigned char captureEpoch[16]; // 仅控制稳定时可用于关联原采集代次。
    unsigned long long lifetimeLoss[KSWORD_ARK_CALLBACK_LOSS_REASON_COUNT]; // 自驱动初始化累计，START不清零。
    unsigned long long objectBusyLoss[KSWORD_ARK_CALLBACK_LOSS_LOCK_REASON_COUNT]; // 上述锁争用中实际为对象Post的子集，不能再次求和。
} KSWORD_ARK_CALLBACK_MONITOR_LOSS_RESPONSE;

typedef struct _KSWORD_ARK_CALLBACK_MONITOR_EVENT
{
    unsigned long version;
    unsigned long size;
    unsigned long long sequence;
    long long timeUtc100ns;
    unsigned long category;
    unsigned long operation;
    unsigned long flags;
    long resultStatus;
    unsigned long originatingProcessId;
    unsigned long originatingThreadId;
    unsigned long targetProcessId;
    unsigned long targetThreadId;
    unsigned long parentProcessId;
    unsigned long sessionId;
    unsigned long originalAccess;
    unsigned long desiredAccess;
    unsigned long objectType;
    // 注册表设置、删除、查询值时，为 path 中键路径的 UTF-16 码元数，不含分隔符和终止符。
    // 默认值的键路径占满 path 的有效内容；0 表示边界未知（含旧驱动）。其它类别语义不变。
    unsigned long detailCode;
    unsigned long long address;
    unsigned long long regionSize;
    wchar_t processName[KSWORD_ARK_CALLBACK_MONITOR_PROCESS_NAME_CHARS];
    wchar_t path[KSWORD_ARK_CALLBACK_MONITOR_PATH_CHARS];
} KSWORD_ARK_CALLBACK_MONITOR_EVENT;

typedef struct _KSWORD_ARK_CALLBACK_MONITOR_READ_REQUEST
{
    unsigned long version;
    unsigned long size;
    unsigned long maxRecords;
    unsigned long flags;
    unsigned long long afterSequence;
} KSWORD_ARK_CALLBACK_MONITOR_READ_REQUEST;

typedef struct _KSWORD_ARK_CALLBACK_MONITOR_READ_RESPONSE
{
    unsigned long version;
    unsigned long size;
    unsigned long runtimeFlags;
    unsigned long categoryMask;
    unsigned long returnedCount;
    unsigned long entrySize;
    unsigned long ringCapacity;
    unsigned long responseFlags;
    unsigned long long firstAvailableSequence;
    unsigned long long latestSequence;
    unsigned long long nextSequence;
    unsigned long long droppedCount;
    unsigned long long lostBeforeFirst;
    KSWORD_ARK_CALLBACK_MONITOR_EVENT records[1];
} KSWORD_ARK_CALLBACK_MONITOR_READ_RESPONSE;

// 同一READ IOCTL的显式v2请求；命令行只按原UNICODE_STRING实际长度保存，不扩大v1固定环记录。
#define KSWORD_ARK_PROCESS_CREATE_FACT_VERSION 2UL
#define KSWORD_ARK_PROCESS_CREATE_FACT_MAX_BYTES 65534UL // USHORT可表示的最大偶数字节长度，不是分析裁剪门槛。
#define KSWORD_ARK_PROCESS_CREATE_STATUS_ONLY 0UL
#define KSWORD_ARK_PROCESS_CREATE_FOUND 1UL
#define KSWORD_ARK_PROCESS_CREATE_NOT_RETAINED 2UL
#define KSWORD_ARK_PROCESS_CREATE_EPOCH_CHANGED 3UL
#define KSWORD_ARK_PROCESS_CREATE_NOT_PROCESS 4UL
#define KSWORD_ARK_PROCESS_CREATE_NO_EPOCH 5UL
#define KSWORD_ARK_PROCESS_COMMAND_UNKNOWN 0UL
#define KSWORD_ARK_PROCESS_COMMAND_COMPLETE 1UL
#define KSWORD_ARK_PROCESS_COMMAND_MISSING 2UL
#define KSWORD_ARK_PROCESS_COMMAND_INVALID 3UL
#define KSWORD_ARK_PROCESS_COMMAND_NO_MEMORY 4UL
#define KSWORD_ARK_PROCESS_COMMAND_READ_FAILED 5UL
#define KSWORD_ARK_PROCESS_COMMAND_TRUNCATED 6UL // 留存真实部分字节时使用；当前捕获不主动截断。
#define KSWORD_ARK_PROCESS_CREATE_IDENTITY_PRESENT 0x00000001UL

typedef struct _KSWORD_ARK_PROCESS_CREATE_FACT_REQUEST
{
    unsigned long version; // 显式v2，旧驱动不会把本请求当作v1读取。
    unsigned long size; // 请求精确字节数。
    unsigned long long sequence; // 零只查询源代次，正数精确读取原callback序号。
    unsigned char expectedEpoch[16]; // 正序号必须绑定先前实际读到的原生代次。
    unsigned long flags; // 当前必须为零。
    unsigned long reserved0; // 当前必须为零。
} KSWORD_ARK_PROCESS_CREATE_FACT_REQUEST;

typedef struct _KSWORD_ARK_PROCESS_CREATE_FACT_HEADER
{
    unsigned long version; // v2变长事实wire版本。
    unsigned long size; // 固定头加capturedBytes个原始UTF-16LE字节，不含终止符。
    unsigned long availability; // 不在环/跨代/非创建/无代次分别保留，不冒空命令行。
    unsigned long flags; // 仅已取得的强目标身份置位。
    unsigned char requestedEpoch[16]; // 原请求代次，失败回执也保留原请求身份。
    unsigned char captureEpoch[16]; // 原监控从停止到启动时的新代次。
    unsigned long long sequence; // 原环序号，缺失响应保留明确请求的序号。
    unsigned long long latestSequence; // 本次读取时的原生上界，不是覆盖承诺。
    unsigned long long droppedCount; // 原环争用丢失累计，覆盖由序号保留情况单独判断。
    long long timeUtc100ns; // 原创建回调采样时间，不是最终启动确认时间。
    long long receiveQpc; // 与UTC同次回调取得的QPC。
    long long qpcFrequency; // 本次QPC对应的频率。
    unsigned long long processCreationTime; // 直接读取原PEPROCESS创建代次，不按当前PID重开。
    unsigned long targetProcessId; // 原回调目标PID。
    unsigned long parentProcessId; // 原CreateInfo声明的父PID，不等于创建者。
    unsigned long originatingProcessId; // 原CreateInfo创建者PID。
    unsigned long originatingThreadId; // 原CreateInfo创建者TID。
    unsigned long commandLineState; // 完整、缺失、格式错、资源失败、读取失败和截断分别表示。
    long creationStatusAtNotify; // 仅原回调所见值，后续回调仍可否决创建。
    long copyStatus; // 实际命令行复制结果，失败不能解释为成功空字符串。
    unsigned long originalBytes; // 原CommandLine.Length；格式错误时也保留原长度。
    unsigned long capturedBytes; // 实际保存的字节数，正文紧随本固定头。
    unsigned long reserved0; // 必须为零。
} KSWORD_ARK_PROCESS_CREATE_FACT_HEADER;

// 原READ的显式v3：原线程通知的强对象事实；不接受R3上传事实或执行请求。
#define KSWORD_ARK_THREAD_NOTIFY_VERSION 3UL
#define KSWORD_ARK_THREAD_NOTIFY_MAX_RECORDS 64UL
#define KSWORD_ARK_THREAD_NOTIFY_READY 0UL
#define KSWORD_ARK_THREAD_NOTIFY_DISABLED 1UL
#define KSWORD_ARK_THREAD_NOTIFY_NO_EPOCH 2UL
#define KSWORD_ARK_THREAD_NOTIFY_EPOCH_CHANGED 3UL
#define KSWORD_ARK_THREAD_NOTIFY_SOURCE_STRONG 1UL
#define KSWORD_ARK_THREAD_NOTIFY_TARGET_STRONG 2UL
#define KSWORD_ARK_THREAD_NOTIFY_CREATE 1UL
#define KSWORD_ARK_THREAD_NOTIFY_EXIT 2UL

typedef struct _KSWORD_ARK_THREAD_NOTIFY_FACT
{
    unsigned long long sequence; // 与原callback环共用序号，非API operationId。
    long long timeUtc100ns; // 原线程通知内采样；不表示用户指令已执行。
    long long receiveQpc; // 同次系统QPC。
    long long qpcFrequency; // 同次QPC频率。
    unsigned long sourcePid; // 创建时的实际当前线程所属进程；退出时不解释为创建者。
    unsigned long sourceTid; // 实际当前线程编号。
    unsigned long targetPid; // 原线程通知参数。
    unsigned long targetTid; // 原线程通知参数。
    unsigned long long sourceProcessCreation; // 原PEPROCESS创建FILETIME。
    unsigned long long sourceThreadCreation; // 原PETHREAD创建FILETIME。
    unsigned long long targetProcessCreation; // 原目标线程所属进程创建FILETIME。
    unsigned long long targetThreadCreation; // 原目标PETHREAD创建FILETIME。
    unsigned long operation; // CREATE/EXIT，不携带API成功语义。
    unsigned long flags; // 两组身份分别声明实际取得。
    long sourceStatus; // 实际取对象/身份结果。
    long targetStatus; // 实际取目标对象/身份结果。
} KSWORD_ARK_THREAD_NOTIFY_FACT;

typedef struct _KSWORD_ARK_THREAD_NOTIFY_REQUEST
{
    unsigned long version; // 必须为v3。
    unsigned long size; // 必须为40。
    unsigned long long afterSequence; // 独立读游标，不消费其它读取者。
    unsigned char expectedEpoch[16]; // 首次探测为零；正式读取必须绑定实际原生代次。
    unsigned long maxRecords; // 1..64是本次最多检查的原环槽数；0仅探测。
    unsigned long flags; // 保留为零。
} KSWORD_ARK_THREAD_NOTIFY_REQUEST;

typedef struct _KSWORD_ARK_THREAD_NOTIFY_HEADER
{
    unsigned long version; // v3。
    unsigned long size; // 完整固定响应大小，含全部64个记录位置。
    unsigned long state; // READY/停采/缺代次/跨代。
    unsigned long returnedCount; // 实际线程记录数量，其它环类别只推进原游标。
    unsigned long categoryMask; // 读取时实际启用类别。
    unsigned long registeredMask; // 原runtime实际成功注册类别，按callback类别位表示。
    unsigned long responseFlags; // 沿用OVERFLOW/MORE_AVAILABLE/SNAPSHOT_RACE。
    unsigned long reserved0; // 零。
    unsigned long long requestedAfter; // 原请求游标。
    unsigned long long firstAvailableSequence; // 原环当前保留首序号。
    unsigned long long latestSequence; // 原锁内固定上界。
    unsigned long long nextSequence; // 最后检查的原环序号；绝不以返回线程数代替。
    unsigned long long droppedCount; // 原writer争用累计，独立于覆盖。
    unsigned long long lostBeforeFirst; // 本次游标遭覆盖的数量。
    unsigned long long categoryRevision; // 线程类别实际开关修订；避免非全停时漏掉停采区间。
    unsigned char captureEpoch[16]; // 原监控START代次，不在R3生成替代值。
    unsigned char requestedEpoch[16]; // 原请求代次。
} KSWORD_ARK_THREAD_NOTIFY_HEADER;

typedef struct _KSWORD_ARK_THREAD_NOTIFY_RESPONSE
{
    KSWORD_ARK_THREAD_NOTIFY_HEADER header; // 固定120B，独立保存覆盖及源状态。
    KSWORD_ARK_THREAD_NOTIFY_FACT records[KSWORD_ARK_THREAD_NOTIFY_MAX_RECORDS]; // 未使用位置保持零。
} KSWORD_ARK_THREAD_NOTIFY_RESPONSE;
