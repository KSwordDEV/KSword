// 文件绑定控制只操作已由真实通知建立的目标，不接受外部目的对象准入。
#include "thread_gate_internal.h"
#include "../hvm/hvm_noattach.h"

NTKERNELAPI LONGLONG NTAPI PsGetProcessCreateTimeQuadPart(PEPROCESS Process); // 根强代次导出。

// 调用前持短锁；来源撤权只取消由该精确来源尚未完成的持有。
static VOID KswGateRevokeSource(ULONG Pid, ULONGLONG Creation, ULONG Tid, ULONGLONG ThreadCreation)
{
    ULONG index; // 固定槽游标，不遍历系统进程。
    for (index = 0UL; index < g_KswGate.Created; ++index) { // 最多64条。
        KSW_GATE_SLOT* slot = &g_KswGate.Slots[index]; // 当前原来源事实。
        if (slot->Record.fact.sourcePid == Pid && slot->Record.fact.sourceProcessCreation == Creation &&
            (Tid == 0UL || (slot->Record.fact.sourceTid == Tid &&
                slot->Record.fact.sourceThreadCreation == ThreadCreation))) { // 进程根或已准入精确线程。
            KswGateRelease(slot, KSWORD_ARK_THREAD_GATE_SOURCE_ENDED); // 只归还本方一次计数。
        }
    }
}

// 输入已从WDF共享缓冲复制；owner为原IRP进程对象，不能由R3指定。
VOID KswThreadGateControl(const KSWORD_ARK_THREAD_GATE_REQUEST* Input,
    KSWORD_ARK_THREAD_GATE_RESPONSE* Output, PEPROCESS Owner, WDFFILEOBJECT File)
{
    PEPROCESS root = NULL; // OPEN本次lookup引用，只有成功发布才交给会话。
    NTSTATUS status = STATUS_SUCCESS; // 操作语义结果与IO传输分别返回。
    ULONG index; // 固定目标匹配游标。
    static const UCHAR empty[16] = { 0 }; // 零不代表合法START代次。
    RtlZeroMemory(Output, sizeof(*Output)); // 不泄露未初始化记录或内核地址。
    Output->version = KSWORD_ARK_THREAD_GATE_VERSION; // 独立版本不污染旧READ v3。
    Output->size = (ULONG)sizeof(*Output); // 固定完整wire。
    Output->holdMilliseconds = 3000UL; // 调用者不能配置或延长。
    if (InterlockedCompareExchange(&g_KswGate.Initialized, 0L, 0L) == 0L) { // 运行时尚未发布。
        Output->status = STATUS_DEVICE_NOT_READY; // 不能接受OPEN。
        return; // 仍返回固定诊断头。
    }
    KswGateLock(); // 与通知、恢复和Cleanup共用唯一计数责任锁。
    Output->supported = g_KswGate.Supported && !g_KswGate.Stopping ? 1UL : 0UL; // 真实三条件。
    if (Input->version != KSWORD_ARK_THREAD_GATE_VERSION || Input->size != sizeof(*Input) || Input->reserved != 0UL ||
        Input->operation > KSWORD_ARK_THREAD_GATE_SCOPE) { // 未知ABI不得猜测解释。
        status = STATUS_INVALID_PARAMETER; // 不发生任何计数变更。
    }
    else if (Input->operation == KSWORD_ARK_THREAD_GATE_QUERY) { // 能力查询无副作用且不回显其它文件记录。
        status = STATUS_SUCCESS; // supported为零仍是有效查询。
    }
    else if (!Output->supported) { // 不匹配映像不可用，绝不试调用。
        status = STATUS_NOT_SUPPORTED; // 原只读来源照常工作。
    }
    else if (Input->operation == KSWORD_ARK_THREAD_GATE_OPEN) { // 只允许用户选择原根A。
        if (g_KswGate.File != WDF_NO_HANDLE || Input->session != 0ULL || Input->reason != 0UL ||
            Input->rootPid <= 4UL || Input->rootCreation == 0ULL || Input->targetPid != 0UL || Input->targetTid != 0UL ||
            Input->targetProcessCreation != 0ULL || Input->targetThreadCreation != 0ULL ||
            RtlCompareMemory(Input->captureEpoch, empty, sizeof(empty)) == sizeof(empty) ||
            KswordARKHvmNoAttachFileContext(File) == NULL ||
            InterlockedCompareExchange(&KswordARKHvmNoAttachFileContext(File)->Closing, 0L, 0L) != 0L) { // 关闭文件不可重开。
            status = STATUS_INVALID_DEVICE_STATE; // 不覆盖另一文件会话。
        }
        else { // 根对象必须真实存在并具有同创建代次。
            status = PsLookupProcessByProcessId(ULongToHandle(Input->rootPid), &root); // 只打开A，不接收B/C身份。
            if (NT_SUCCESS(status) && ((ULONGLONG)PsGetProcessCreateTimeQuadPart(root) != Input->rootCreation ||
                PsGetProcessExitStatus(root) != STATUS_PENDING || PsGetProcessExitStatus(Owner) != STATUS_PENDING)) { // 防裸PID复用。
                status = STATUS_INVALID_CID; // 本次root引用在函数末尾归还。
            }
            if (NT_SUCCESS(status)) { // 原monitor代次和期限恢复线程仍需真实可用。
                RtlCopyMemory(g_KswGate.Epoch, Input->captureEpoch, sizeof(g_KswGate.Epoch)); // 暂存待核代次。
                if (!KswGateSourceLive() || g_KswGate.Session == MAXULONGLONG) { // 无来源或会话号耗尽不开放。
                    status = STATUS_DEVICE_NOT_READY; // 没有任何目标计数变更。
                }
                else { // 所有前提成立后一次发布会话身份。
                    g_KswGate.File = File; // 精确文件隔离，不按PID共享控制。
                    g_KswGate.Owner = Owner; // 原请求者真实对象。
                    ObReferenceObject(Owner); // 工作线程退出检查有稳定对象寿命。
                    g_KswGate.Root = root; // 转交唯一lookup引用。
                    root = NULL; // 函数末尾不重复释放。
                    ++g_KswGate.Session; // 不复用停止前会话号。
                    g_KswGate.RootAllowed = TRUE; // OPEN已由原worker确认根授权。
                    g_KswGate.Active = TRUE; // 最后才允许原创建者预约。
                }
            }
        }
    }
    else if (g_KswGate.File != File || g_KswGate.Owner != Owner || g_KswGate.Root == NULL ||
        Input->session != g_KswGate.Session || Input->rootPid != HandleToULong(PsGetProcessId(g_KswGate.Root)) ||
        Input->rootCreation != (ULONGLONG)PsGetProcessCreateTimeQuadPart(g_KswGate.Root) ||
        RtlCompareMemory(Input->captureEpoch, g_KswGate.Epoch, sizeof(g_KswGate.Epoch)) != sizeof(g_KswGate.Epoch)) { // 全部原身份匹配。
        status = STATUS_ACCESS_DENIED; // 不借同owner另一个文件操作会话。
    }
    else if (Input->operation == KSWORD_ARK_THREAD_GATE_STOP) { // 用户态取消整个本方根会话。
        KswGateStop(KSWORD_ARK_THREAD_GATE_CANCELLED); // 同步归还全部自有计数。
    }
    else if ((Input->operation == KSWORD_ARK_THREAD_GATE_RELEASE || Input->operation == KSWORD_ARK_THREAD_GATE_SCOPE) &&
        Input->reason != KSWORD_ARK_THREAD_GATE_ADMITTED && Input->reason != KSWORD_ARK_THREAD_GATE_CANCELLED) { // 不接受伪造系统原因。
        status = STATUS_INVALID_PARAMETER; // 不改变原回读原因。
    }
    else if (Input->operation == KSWORD_ARK_THREAD_GATE_SCOPE && Input->targetPid == 0UL && Input->targetTid == 0UL) { // 根资格同步。
        g_KswGate.RootAllowed = g_KswGate.Active && Input->reason == KSWORD_ARK_THREAD_GATE_ADMITTED; // STOP后不能复活。
        if (!g_KswGate.RootAllowed) { // 撤权时立即取消其尚未Ready的目标。
            KswGateRevokeSource(Input->rootPid, Input->rootCreation, 0UL, 0ULL); // 保持已独立Ready的目标范围不扩大。
        }
    }
    else { // READ、RELEASE及非根SCOPE只接受原通知已建立的完整强目标。
        status = STATUS_NOT_FOUND; // 未找到不能解释为已放行。
        for (index = 0UL; index < g_KswGate.Created; ++index) { // 有界64条。
            KSW_GATE_SLOT* slot = &g_KswGate.Slots[index]; // 当前原目标记录。
            if (slot->Record.fact.targetPid != Input->targetPid || slot->Record.fact.targetTid != Input->targetTid ||
                slot->Record.fact.targetProcessCreation != Input->targetProcessCreation ||
                slot->Record.fact.targetThreadCreation != Input->targetThreadCreation) { // 四身份完整匹配。
                continue; // 不用当前TID补身份。
            }
            status = STATUS_SUCCESS; // 找到原记录才允许下面有副作用操作。
            if (Input->operation == KSWORD_ARK_THREAD_GATE_RELEASE) { // 同一次准入的最终结果。
                if (Input->reason == KSWORD_ARK_THREAD_GATE_ADMITTED && slot->Record.state == KSWORD_ARK_THREAD_GATE_CREATED) { // 第二通知还未进入。
                    status = STATUS_PENDING; // 不能取消预约并声称首次执行屏障成功。
                }
                else { // 只有真实HELD才会调用一次Resume。
                    KswGateRelease(slot, Input->reason); // 超时或旧终态不再消耗计数。
                    slot->SourceAllowed = g_KswGate.Active && slot->Record.state == KSWORD_ARK_THREAD_GATE_RELEASED &&
                        slot->Record.reason == KSWORD_ARK_THREAD_GATE_ADMITTED && NT_SUCCESS(slot->Record.releaseStatus) &&
                        slot->Record.releasePreviousCount != 0UL; // 没有真实归还不授递归来源。
                }
            }
            if (Input->operation == KSWORD_ARK_THREAD_GATE_SCOPE) { // 已准入来源当前授权同步。
                slot->SourceAllowed = g_KswGate.Active && Input->reason == KSWORD_ARK_THREAD_GATE_ADMITTED &&
                    slot->Record.reason == KSWORD_ARK_THREAD_GATE_ADMITTED && NT_SUCCESS(slot->Record.releaseStatus) &&
                    slot->Record.releasePreviousCount != 0UL; // 撤权后重新开启仍须原实际准入。
                if (!slot->SourceAllowed) { // 当前源已暂停或撤权。
                    KswGateRevokeSource(Input->targetPid, Input->targetProcessCreation, Input->targetTid,
                        Input->targetThreadCreation); // 取消精确来源尚未结束的持有。
                }
            }
            Output->record = slot->Record; // 返回真实原生计数/时间，不返回对象指针。
            break; // 四强身份在本会话唯一。
        }
    }
    if (g_KswGate.File == File && g_KswGate.Owner == Owner) { // 只有当前文件可见自身计数。
        Output->session = g_KswGate.Session; // OPEN响应返回内核新会话号。
        Output->created = g_KswGate.Created; // 实际预约数量。
        Output->capacityMisses = g_KswGate.CapacityMisses; // 缺口永久保留。
        Output->active = g_KswGate.Active ? 1UL : 0UL; // 活跃不等于持有或首次业务成功。
    }
    Output->status = status; // 所有分支共用真实语义结果。
    KswGateUnlock(); // 不把短锁带回IO完成或对象释放。
    if (root != NULL) { // OPEN拒绝时归还本次lookup引用。
        ObDereferenceObject(root); // 成功已将root置空。
    }
    (VOID)KeSetEvent(&g_KswGate.Wake, IO_NO_INCREMENT, FALSE); // 更新唯一worker等待策略。
}
