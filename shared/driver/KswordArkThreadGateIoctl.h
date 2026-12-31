#pragma once

// 新线程准入持有只复用本项目控制设备；本头是R0/R3唯一wire声明。
#include "KswordArkCallbackMonitorIoctl.h"

// 独立版本和空闲功能号，不改变既有只读v3事实语义。
#define KSWORD_ARK_THREAD_GATE_VERSION 1UL
#define IOCTL_KSWORD_ARK_THREAD_GATE CTL_CODE(KSWORD_ARK_IOCTL_DEVICE_TYPE, 0x950UL, METHOD_BUFFERED, FILE_WRITE_ACCESS)
// 每个控制文件只允许一个根会话；容量耗尽必须报告，不能覆盖未归还的计数。
#define KSWORD_ARK_THREAD_GATE_CAPACITY 64UL
// 操作分别用于能力查询、根绑定、精确目标查询、完成准入和关闭整次会话。
#define KSWORD_ARK_THREAD_GATE_QUERY 0UL
#define KSWORD_ARK_THREAD_GATE_OPEN 1UL
#define KSWORD_ARK_THREAD_GATE_READ 2UL
#define KSWORD_ARK_THREAD_GATE_RELEASE 3UL
#define KSWORD_ARK_THREAD_GATE_STOP 4UL
// SCOPE仅更新已授权根或已准入目标线程的后续来源资格，不创建新目标。
#define KSWORD_ARK_THREAD_GATE_SCOPE 5UL
// 放行原因与是否授予递归来源范围分开；仅原准入成功可以新增精确线程来源。
#define KSWORD_ARK_THREAD_GATE_ADMITTED 1UL
#define KSWORD_ARK_THREAD_GATE_CANCELLED 2UL
#define KSWORD_ARK_THREAD_GATE_TIMEOUT 3UL
#define KSWORD_ARK_THREAD_GATE_SOURCE_ENDED 4UL
#define KSWORD_ARK_THREAD_GATE_FILE_CLOSED 5UL
#define KSWORD_ARK_THREAD_GATE_UNLOADING 6UL
// HELD只表示真实增加了一次原生挂起计数；首次业务覆盖仍需现场证明。
#define KSWORD_ARK_THREAD_GATE_CREATED 1UL
#define KSWORD_ARK_THREAD_GATE_ACQUIRING 2UL
#define KSWORD_ARK_THREAD_GATE_HELD 3UL
#define KSWORD_ARK_THREAD_GATE_RELEASING 4UL
#define KSWORD_ARK_THREAD_GATE_RELEASED 5UL
#define KSWORD_ARK_THREAD_GATE_BYPASSED 6UL

// 所有结构采用Windows固定整数宽度及8字节自然对齐，不包含内核地址或外部句柄。
typedef struct _KSWORD_ARK_THREAD_GATE_REQUEST
{
    unsigned long version; // 本头版本。
    unsigned long size; // 精确请求字节数。
    unsigned long operation; // QUERY/OPEN/READ/RELEASE/STOP。
    unsigned long reason; // 仅RELEASE接受ADMITTED或CANCELLED。
    unsigned long rootPid; // OPEN唯一输入的根对象编号；其它操作保持同根。
    unsigned long targetTid; // READ/RELEASE的原目标线程，禁止按当前TID补身份。
    unsigned long long rootCreation; // OPEN根进程强代次。
    unsigned long long session; // OPEN为零；后续必须匹配内核返回会话号。
    unsigned long targetPid; // READ/RELEASE的原目的进程编号。
    unsigned long reserved; // 必须为零。
    unsigned long long targetProcessCreation; // 原目的进程代次。
    unsigned long long targetThreadCreation; // 原目的线程代次。
    unsigned char captureEpoch[16]; // OPEN绑定实际v3来源代次，之后完整匹配。
} KSWORD_ARK_THREAD_GATE_REQUEST;

typedef struct _KSWORD_ARK_THREAD_GATE_RECORD
{
    KSWORD_ARK_THREAD_NOTIFY_FACT fact; // 同一创建者通知冻结的事实，sequence不代替原环序号。
    unsigned long state; // 实际生命周期状态。
    long acquireStatus; // 实际PsSuspendThread或不可用原因。
    long releaseStatus; // 实际PsResumeThread结果。
    unsigned long reason; // 实际放行原因，不能被之后的查询改写。
    unsigned long acquirePreviousCount; // 增加本方计数前的原生计数。
    unsigned long releasePreviousCount; // 归还本方一次计数前的原生计数。
    long long enteredQpc; // NonSystem通知实际进入时间。
    long long acquiredQpc; // 原生增加计数返回后时间。
    long long releasedQpc; // 原生归还一次计数返回后时间。
} KSWORD_ARK_THREAD_GATE_RECORD;

typedef struct _KSWORD_ARK_THREAD_GATE_RESPONSE
{
    unsigned long version; // 精确协议版本。
    unsigned long size; // 精确完整响应大小。
    long status; // 本操作真实NTSTATUS，独立于IO传输。
    unsigned long supported; // 当前完整映像、注册和真实例程全部可用才为1。
    unsigned long long session; // 内核生成的本控制文件会话。
    unsigned long created; // 本会话实际预约数量。
    unsigned long capacityMisses; // 没有取得预约的实际次数，不被成功记录清零。
    unsigned long holdMilliseconds; // 固定3000ms期限，调用者不能延长。
    unsigned long active; // 会话仍接受创建者来源。
    KSWORD_ARK_THREAD_GATE_RECORD record; // READ/RELEASE匹配的原记录；无记录时全零。
} KSWORD_ARK_THREAD_GATE_RESPONSE;
