#pragma once

#include "thread_gate.h"

// 截止时钟采用系统单调100ns，不受UTC校时影响。
#define KSW_GATE_HOLD_100NS 30000000ULL

// 每个槽在整次会话内不复用，禁止旧身份或迟到Release命中新目标。
typedef struct _KSW_GATE_SLOT
{
    KSWORD_ARK_THREAD_GATE_RECORD Record; // 可回读的真实操作记录。
    PETHREAD Thread; // 创建者通知中引用的精确目标；保持至整个会话退休。
    ULONGLONG Deadline; // 创建时固定3秒，任何READ都不能续期。
    BOOLEAN SourceAllowed; // 仅本槽真实准入后授予；撤权立即关闭后续递归持有。
} KSW_GATE_SLOT;

// 一个控制文件独占一次会话；原线程遥测环仍是唯一发现来源。
typedef struct _KSW_GATE_RUNTIME
{
    EX_PUSH_LOCK Lock; // 仅短期内核控制操作互斥，不覆盖任何用户态等待。
    KEVENT Wake; // 会话变更和卸载唤醒唯一恢复线程。
    HANDLE Worker; // 系统线程句柄，在注销完成后同步等待真实退出。
    volatile LONG Initialized; // 锁与Wake已建立，允许Cleanup与IO进入。
    BOOLEAN Supported; // 精确映像、第二通知与恢复线程全部成功。
    BOOLEAN Stopping; // 禁止新预约并要求恢复线程退出。
    BOOLEAN Active; // 当前文件是否仍接受来源。
    BOOLEAN RootAllowed; // 用户原根范围当前仍开放；暂停/撤权不会靠旧OPEN继续持有。
    WDFFILEOBJECT File; // 只比较真实文件身份，Cleanup内同步归零。
    PEPROCESS Owner; // 原IRP发起者引用，不从当前工作线程猜PID。
    PEPROCESS Root; // OPEN唯一用户来源；只授予此强进程及已准入目标线程。
    ULONGLONG Session; // 每次OPEN严格递增，停止后不回退。
    ULONG Created; // 本次已使用槽数，最大64，不覆盖旧记录。
    ULONG CapacityMisses; // 实际范围内预约失败次数。
    UCHAR Epoch[16]; // OPEN时原monitor真实START代次。
    KSW_THREAD_GATE_COUNT_ROUTINE Suspend; // 精确映像中实际两参挂起例程。
    KSW_THREAD_GATE_COUNT_ROUTINE Resume; // 同一映像的归还例程。
    KSW_GATE_SLOT Slots[KSWORD_ARK_THREAD_GATE_CAPACITY]; // 全部非分页静态槽，无回调分配。
} KSW_GATE_RUNTIME;

extern KSW_GATE_RUNTIME g_KswGate; // 生命周期由原thread callback注册/注销所有者管理。
// 进入短锁前禁止Normal APC，退出恢复原状态；NonSystem自身仍有系统guarded region。
VOID KswGateLock(VOID);
// 仅归还本模块短锁，不释放目标或等待Ready。
VOID KswGateUnlock(VOID);
// 锁内判断原monitor是否保持同一代次且线程类别仍开启。
BOOLEAN KswGateSourceLive(VOID);
// 锁内归还一次实际成功的持有；重复请求不再调用Resume。
VOID KswGateRelease(KSW_GATE_SLOT* Slot, ULONG Reason);
// 锁内停止本会话并归还全部自有计数；保留原回读记录。
VOID KswGateStop(ULONG Reason);
// 仅整个文件关闭或新OPEN前释放已结清槽的引用。
VOID KswGateClear(VOID);
// 系统新线程上下文只负责本线程计数；与原创建者事实严格匹配。
VOID KswGateNotify(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create);
