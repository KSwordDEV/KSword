#include "callback_internal.h" // 显式v4只读原环，不增加控制或对象操作接口。

// 输入真实代次/游标；控制版本保护头、槽提交序号保护纯值正文，读取不占发布锁。
NTSTATUS KswordArkCallbackObjectEvidenceRead(_In_ const KSWORD_ARK_OBJECT_HANDLE_REQUEST* Request,
    _Out_ KSWORD_ARK_OBJECT_HANDLE_RESPONSE* Response, _Out_ size_t* BytesReturned)
{
    KSWORD_ARK_CALLBACK_RUNTIME* runtime = KswordArkCallbackGetRuntime(); // 原IOCTL生命周期保护的运行时。
    KSWORD_ARK_OBJECT_HANDLE_HEADER* header = &Response->header; // WDF已验证完整输出缓冲。
    static const UCHAR empty[16] = { 0 }; // 零代次只供能力探测。
    ULONG examined = 0UL; // 每检查一个原环槽消耗一个额度。
    BOOLEAN probe = Request->maxRecords == 0UL; // 零额度不返回历史事件。
    LONG64 controlSequence = 0LL; // 控制修改的单调版本，防止跨START拼接同序号槽。
    *BytesReturned = 0U; // 失败不公开半条响应。
    if (runtime == NULL || Request->version != KSWORD_ARK_OBJECT_HANDLE_VERSION ||
        Request->size != sizeof(*Request) || Request->flags != 0UL ||
        Request->maxRecords > KSWORD_ARK_OBJECT_HANDLE_MAX_RECORDS ||
        (probe && (Request->afterSequence != 0ULL || RtlCompareMemory(Request->expectedEpoch, empty, 16U) != 16U)) ||
        (!probe && RtlCompareMemory(Request->expectedEpoch, empty, 16U) == 16U)) { // 拒绝不明ABI或未绑定正式读取。
        return STATUS_INVALID_PARAMETER; // 不回退v1或v3。
    }
    RtlZeroMemory(Response, sizeof(*Response)); // 所有未用记录和保留字段明确为零。
    controlSequence = InterlockedCompareExchange64(&runtime->MonitorControlSequence, 0LL, 0LL); // 在读取任何可变控制字段前冻结版本。
    if ((controlSequence & 1LL) != 0LL) { // 控制修改尚未完整发布。
        return STATUS_DEVICE_BUSY; // 没有稳定来源头，不公开成功空结果。
    }
    header->version = KSWORD_ARK_OBJECT_HANDLE_VERSION; // 原显式v4。
    header->size = (ULONG)sizeof(*Response); // 完整固定wire大小。
    header->requestedAfter = Request->afterSequence; // 原请求游标。
    header->nextSequence = Request->afterSequence; // 失败状态不推进原游标。
    header->categoryMask = (ULONG)InterlockedCompareExchange(&runtime->MonitorCategoryMask, 0L, 0L); // 实际选中类别。
    header->registeredMask = (runtime->RegisteredCallbacksMask & KSWORD_ARK_CALLBACK_REGISTERED_OBJECT) != 0UL ?
        KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT : 0UL; // 只声明真实注册对象回调。
    header->latestSequence = (ULONGLONG)InterlockedCompareExchange64(&runtime->MonitorLatestSequence, 0LL, 0LL); // 本次原子冻结的已提交上界，后续发布不扩展本页。
    header->droppedCount = (ULONGLONG)InterlockedCompareExchange64(&runtime->MonitorDroppedCount, 0LL, 0LL); // 原累计缺口。
    header->categoryRevision = (ULONGLONG)InterlockedCompareExchange64(&runtime->MonitorObjectRevision, 0LL, 0LL); // 对象类别真实修订。
    header->firstAvailableSequence = header->latestSequence == 0ULL ? 0ULL :
        header->latestSequence >= KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY ?
        header->latestSequence - KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY + 1ULL : 1ULL; // 原环容量推导下界。
    RtlCopyMemory(header->captureEpoch, runtime->MonitorProcessEpoch, 16U); // 原START代次。
    RtlCopyMemory(header->requestedEpoch, Request->expectedEpoch, 16U); // 请求绑定回显。
    if (RtlCompareMemory(header->captureEpoch, empty, 16U) == 16U) { // 代次不可用不可认证历史。
        header->state = KSWORD_ARK_OBJECT_HANDLE_NO_EPOCH; // 明确来源不可用。
    }
    else if (!probe && RtlCompareMemory(header->captureEpoch, Request->expectedEpoch, 16U) != 16U) { // 监控已经重开。
        header->state = KSWORD_ARK_OBJECT_HANDLE_EPOCH_CHANGED; // 旧游标不得跨START拼接。
    }
    else if ((header->categoryMask & KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT) == 0UL ||
        header->registeredMask == 0UL || InterlockedCompareExchange(&runtime->Stopping, 0L, 0L) != 0L) { // 实际停采或未注册。
        header->state = KSWORD_ARK_OBJECT_HANDLE_DISABLED; // 不冒作成功空事件。
    }
    else if (!probe) { // 只有已绑定正式读取才检查原槽。
        if (Request->afterSequence > header->latestSequence) { // 同代游标超过原上界。
            header->responseFlags |= KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE; // 显式拒绝倒退。
        }
        else { // 正常游标或有明确原环覆盖。
            if (header->firstAvailableSequence != 0ULL && header->nextSequence < header->firstAvailableSequence - 1ULL) { // 原前缀已被覆盖。
                header->lostBeforeFirst = header->firstAvailableSequence - 1ULL - header->nextSequence; // 真实丢失数量。
                header->nextSequence = header->firstAvailableSequence - 1ULL; // 从保留边界继续，只报告已有槽。
                header->responseFlags |= KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW; // 不把覆盖混成writer争用。
            }
            while (header->nextSequence < header->latestSequence && examined < Request->maxRecords) { // 严格原环检查额度。
                ULONGLONG sequence = header->nextSequence + 1ULL; // 本次下一原槽。
                KSWORD_ARK_CALLBACK_MONITOR_SLOT* slot = &runtime->MonitorSlots[
                    (ULONG)((sequence - 1ULL) % KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY)]; // 原环索引。
                if ((ULONGLONG)InterlockedCompareExchange64(&slot->CommitSequence, 0LL, 0LL) != sequence) { // 原子读取提交序号，不跳过未提交或覆盖槽。
                    header->responseFlags |= KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE; // 当前响应明确不连续。
                    break; // 保留最后已检查位置。
                }
                if (slot->Event.category == KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT &&
                    (slot->Event.flags & KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_POST_OPERATION) != 0UL) { // 只复制候选完成事实，提交资格在复制后复核。
                    Response->records[header->returnedCount] = slot->ObjectFact; // 同槽原完成事实完整复制。
                }
                KeMemoryBarrier(); // 槽正文与类别读取必须先于第二次提交序号读取。
                if ((ULONGLONG)InterlockedCompareExchange64(&slot->CommitSequence, 0LL, 0LL) != sequence) { // 覆盖进行中或已复用都拒绝本槽。
                    RtlZeroMemory(&Response->records[header->returnedCount], sizeof(Response->records[0])); // 不发布候选半条正文。
                    header->responseFlags |= KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE; // 缺连续性仍如实交给strict消费者。
                    break; // 保留最后完整核验游标，不能跳过竞态槽。
                }
                if (Response->records[header->returnedCount].sequence == sequence) { // 只计同一提交序号下的原完成事实。
                    ++header->returnedCount; // 不超过本次检查额度32。
                }
                else { // 非对象槽或没有对应完成正文。
                    RtlZeroMemory(&Response->records[header->returnedCount], sizeof(Response->records[0])); // 未用记录始终为零。
                }
                header->nextSequence = sequence; // 其它类别与预操作也推进原游标。
                ++examined; // 每槽只消耗一次额度。
            }
            if (header->nextSequence < header->latestSequence) { // 仍有真实待读原槽。
                header->responseFlags |= KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_MORE_AVAILABLE; // 调用者沿原游标续读。
            }
        }
    }
    KeMemoryBarrier(); // 完成全部原槽和控制字段读取后再验证整个快照代次。
    if (InterlockedCompareExchange64(&runtime->MonitorControlSequence, 0LL, 0LL) != controlSequence) { // 控制变更包含环重置，即使槽序号相同也不能接纳。
        RtlZeroMemory(Response, sizeof(*Response)); // 失败不公开跨代或跨修订正文。
        return STATUS_DEVICE_BUSY; // 原请求游标由调用者保留，不冒成功空结果。
    }
    *BytesReturned = sizeof(*Response); // 只返回完整固定wire。
    return STATUS_SUCCESS; // 来源state与loss仍必须独立判断。
}
