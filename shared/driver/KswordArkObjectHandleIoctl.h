#pragma once

#include "KswordArkCallbackMonitorIoctl.h"

// 原callback READ的显式v4；只读完成后的对象句柄事实，不新增设备或执行入口。
#define KSWORD_ARK_OBJECT_HANDLE_VERSION 4UL
#define KSWORD_ARK_OBJECT_HANDLE_MAX_RECORDS 32UL
#define KSWORD_ARK_OBJECT_HANDLE_READY 0UL
#define KSWORD_ARK_OBJECT_HANDLE_DISABLED 1UL
#define KSWORD_ARK_OBJECT_HANDLE_NO_EPOCH 2UL
#define KSWORD_ARK_OBJECT_HANDLE_EPOCH_CHANGED 3UL
#define KSWORD_ARK_OBJECT_HANDLE_ACTOR_STRONG 1UL
#define KSWORD_ARK_OBJECT_HANDLE_TARGET_STRONG 2UL
#define KSWORD_ARK_OBJECT_HANDLE_RECIPIENT_STRONG 4UL
#define KSWORD_ARK_OBJECT_HANDLE_DUPLICATE_SOURCE_STRONG 8UL
#define KSWORD_ARK_OBJECT_HANDLE_CREATE 1UL
#define KSWORD_ARK_OBJECT_HANDLE_DUPLICATE 2UL
#define KSWORD_ARK_OBJECT_HANDLE_PROCESS 1UL
#define KSWORD_ARK_OBJECT_HANDLE_THREAD 2UL

// 完成事实冻结原对象代次；失败也保存最终NTSTATUS，GrantedAccess仅成功时有定义。
typedef struct _KSWORD_ARK_OBJECT_HANDLE_FACT
{
    unsigned long long sequence; // 原callback环序号，不是句柄值或API操作号。
    long long timeUtc100ns; // 原PostOperation采样UTC。
    long long requestQpc; // 原PreOperation采样QPC。
    long long completionQpc; // 同一次PostOperation采样QPC。
    long long qpcFrequency; // 原QPC频率，不依赖读取主机。
    unsigned long sourcePid; // 发起操作线程实际所属进程。
    unsigned long sourceTid; // 发起操作线程。
    unsigned long targetPid; // 被访问对象所属进程。
    unsigned long targetTid; // 线程对象的TID；进程对象为零。
    unsigned long long sourceProcessCreation; // 来源原PEPROCESS代次。
    unsigned long long sourceThreadCreation; // 来源原PETHREAD代次。
    unsigned long long targetProcessCreation; // 目标原PEPROCESS代次。
    unsigned long long targetThreadCreation; // 线程对象代次；进程对象为零。
    unsigned long recipientPid; // 获得新句柄的进程；复制时不一定等于sourcePid。
    unsigned long duplicateSourcePid; // 复制来源句柄表进程；CREATE为零。
    unsigned long long recipientCreation; // 句柄接收者原PEPROCESS代次。
    unsigned long long duplicateSourceCreation; // 复制来源原PEPROCESS代次；CREATE为零。
    unsigned long operation; // CREATE或DUPLICATE，只证明句柄操作。
    unsigned long objectType; // PROCESS或THREAD。
    unsigned long flags; // 各组身份取得状态分列。
    unsigned long originalAccess; // 原回调系统OriginalDesiredAccess，不冒最终授权。
    unsigned long grantedAccess; // 成功PostOperation实际GrantedAccess，失败为零。
    long resultStatus; // 原PostOperation ReturnStatus，不制造迁移成功结论。
} KSWORD_ARK_OBJECT_HANDLE_FACT;

// 零额度探测实际代次；有界正式读取须绑定此前取得的代次。
typedef struct _KSWORD_ARK_OBJECT_HANDLE_REQUEST
{
    unsigned long version; // 必须v4。
    unsigned long size; // 必须40。
    unsigned long long afterSequence; // 原环独立游标。
    unsigned char expectedEpoch[16]; // 探测为零；正式读取必须非零。
    unsigned long maxRecords; // 每次最多检查32个原环槽；零仅探测。
    unsigned long flags; // 保留为零。
} KSWORD_ARK_OBJECT_HANDLE_REQUEST;

// 与其它来源共享原环和epoch；类别修订单独绑定对象类别的真实启停。
typedef struct _KSWORD_ARK_OBJECT_HANDLE_HEADER
{
    unsigned long version; // v4。
    unsigned long size; // 完整固定响应大小。
    unsigned long state; // READY/停采/缺代次/跨代。
    unsigned long returnedCount; // 实际完成事实数量，不含旧预操作事件。
    unsigned long categoryMask; // 本次实际启用类别。
    unsigned long registeredMask; // 对象回调实际注册类别位。
    unsigned long responseFlags; // 原OVERFLOW/MORE_AVAILABLE/SNAPSHOT_RACE。
    unsigned long reserved0; // 零。
    unsigned long long requestedAfter; // 原请求游标回显。
    unsigned long long firstAvailableSequence; // 原环保留下界。
    unsigned long long latestSequence; // 本次快照的原子已提交上界，控制版本及逐槽提交序号另行验证。
    unsigned long long nextSequence; // 最后检查的原环序号。
    unsigned long long droppedCount; // 发布争用、上下文分配失败及跨代丢弃累计。
    unsigned long long lostBeforeFirst; // 本次游标被覆盖的数量。
    unsigned long long categoryRevision; // 对象类别实际开关修订。
    unsigned char captureEpoch[16]; // 原监控START代次。
    unsigned char requestedEpoch[16]; // 原请求代次回显。
} KSWORD_ARK_OBJECT_HANDLE_HEADER;

typedef struct _KSWORD_ARK_OBJECT_HANDLE_RESPONSE
{
    KSWORD_ARK_OBJECT_HANDLE_HEADER header; // 完整来源状态头。
    KSWORD_ARK_OBJECT_HANDLE_FACT records[KSWORD_ARK_OBJECT_HANDLE_MAX_RECORDS]; // 全部未用槽为零。
} KSWORD_ARK_OBJECT_HANDLE_RESPONSE;
