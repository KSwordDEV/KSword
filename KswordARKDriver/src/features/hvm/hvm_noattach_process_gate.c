#include "hvm_noattach.h"
#include "hvm_vmcs.h"

/* root 输入当前 VMCS，输出是否为目标用户地址空间；不枚举线程或读取用户页。 */
NTSTATUS KswordARKHvmNoAttachProcessUserTarget(BOOLEAN *Target)
{
    /* CS 仅保存本次真实退出的特权级。 */
    SIZE_T cs = 0U;
    /* 默认无资格，错误不能被当作其它进程而主动放宽门控。 */
    *Target = FALSE;
    /* 关闭后的引用仍保留到全核生命周期排空。 */
    if (!g_KswordNoAttach.ProcessUserGate ||
        InterlockedCompareExchange(&g_KswordNoAttach.Enabled, 0L, 0L) == 0L)
    {
        /* 未选进程模式时保持原单线程行为。 */
        return STATUS_SUCCESS;
    }
    /* PsGetCurrentProcess 是当前 APC 地址空间的非分页叶读取，不查询或锁定进程。 */
    if (PsGetCurrentProcess() != g_KswordNoAttach.Process)
    {
        /* 不按可复用的 PID、共享物理页或 CR3 低位扩大范围。 */
        return STATUS_SUCCESS;
    }
    /* 主机 GS 已指向该处理器 KPCR；用户特权级独立从当前 VMCS 读取。 */
    if (KswordARKHvmVmcsFieldLoad(0x0802UL, &cs) != 0U)
    {
        /* 调用方必须处理失败，不能借 FALSE 放行不明目标。 */
        return STATUS_HV_OPERATION_FAILED;
    }
    /* 内核中断、系统调用和调度器始终不属于用户执行门控范围。 */
    *Target = (cs & 3U) == 3U;
    /* 身份读取完整，不涉及 TEB 或其它线程的可释放字段。 */
    return STATUS_SUCCESS;
}

/* 普通控制面输入当前会话，输出全核同步状态；不等待休眠线程实际返回用户态。 */
NTSTATUS KswordARKHvmNoAttachSynchronizeProcessGate(VOID)
{
    /* 固定运行时提供实际参与全核同步的处理器集合。 */
    KSW_HVM_RUNTIME *runtime = KswordARKHvmGetRuntime();
    /* 与 root 暂停、继续及撤销共用同一原子状态。 */
    LONG state;
    /* 任一核失败均保留原始状态，不能拿主线程停止代替屏障。 */
    NTSTATUS status;
    /* 同步开始即撤销旧成功标志。 */
    InterlockedExchange(&g_KswordNoAttach.ProcessGateSynchronized, 0L);
    /* 既有 INVEPT 在没有 resident 时允许空操作成功，此处不能把它当作屏障。 */
    if (runtime == NULL || runtime->ProcessorCount == 0UL ||
        InterlockedCompareExchange(&runtime->ResidentProcessorCount, 0L, 0L) != (LONG)runtime->ProcessorCount)
    {
        /* 缺核或已停止的 VMM 都不能发布完整用户执行门控。 */
        return STATUS_DEVICE_NOT_READY;
    }
    /* 每核真实 VM-exit 使用既有派发器建立当前 UserGate 根。 */
    status = KswordARKHvmNoAttachRendezvous(runtime);
    /* 失败资源沿既有 Close 退出，不能发布全进程已受限。 */
    if (!NT_SUCCESS(status))
    {
        /* 保留准确的全核同步错误。 */
        return status;
    }
    /* 原单线程会话只需要原有同步，不增加进程保证。 */
    if (!g_KswordNoAttach.ProcessUserGate)
    {
        /* 单线程 PAUSE 保持原返回语义。 */
        return STATUS_SUCCESS;
    }
    /* 生命周期可在全核同步期间撤销，不能复活停止权。 */
    if (InterlockedCompareExchange(&g_KswordNoAttach.Enabled, 0L, 0L) == 0L)
    {
        /* 对象引用仍由全核退出后释放。 */
        return STATUS_CANCELLED;
    }
    /* 普通控制锁保证此时没有另一继续命令，root 仍可能发布主线程现场。 */
    state = InterlockedCompareExchange(&g_KswordNoAttach.State, 0L, 0L);
    /* 只有暂停及其发布过程保持全部目标用户线程受限。 */
    if (state != KSWORD_ARK_HVM_NOATTACH_PAUSE_PENDING &&
        state != KSWORD_ARK_HVM_NOATTACH_STOPPED &&
        state != KSWORD_ARK_HVM_NOATTACH_INTERRUPTED && state != KSW_NOATTACH_PUBLISHING)
    {
        /* 运行或恢复状态不发布完整屏障。 */
        return STATUS_INVALID_DEVICE_STATE;
    }
    /* 新线程首次返回用户态也经过同一不可变根，不依赖枚举后逐个挂起。 */
    InterlockedExchange(&g_KswordNoAttach.ProcessGateSynchronized, 1L);
    /* 查询仍复核 Enabled，避免采用并发撤销后的标志。 */
    return STATUS_SUCCESS;
}
