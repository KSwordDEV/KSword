#pragma once

#include "KswordArkObjectHandleIoctl.h"
#include <cstddef>
#include <cstring>
#include <span>

// 实际设备读取及离线严格读侧共用同一协议校验；不为事实生成任何执行资格。
namespace ksword::ark::object_handle {

static_assert(sizeof(KSWORD_ARK_OBJECT_HANDLE_FACT) == 136U);
static_assert(sizeof(KSWORD_ARK_OBJECT_HANDLE_REQUEST) == 40U);
static_assert(sizeof(KSWORD_ARK_OBJECT_HANDLE_HEADER) == 120U);
static_assert(sizeof(KSWORD_ARK_OBJECT_HANDLE_RESPONSE) == 4472U);

// 输入原16字节代次，输出是否缺失；不以本地主机生成替代代次。
inline bool EmptyEpoch(const unsigned char* epoch) noexcept
{
    constexpr unsigned char empty[16]{}; // 原协议的未知代次。
    return std::memcmp(epoch, empty, sizeof(empty)) == 0;
}

// 核验单条原完成事实；同PID在同一次操作内不得绑定两个非零进程代次。
inline bool ValidFact(const KSWORD_ARK_OBJECT_HANDLE_FACT& f) noexcept
{
    if (!f.sequence || f.timeUtc100ns <= 0 || f.requestQpc <= 0 ||
        f.completionQpc < f.requestQpc || f.qpcFrequency <= 0 ||
        !f.sourcePid || !f.sourceTid || !f.targetPid || !f.recipientPid ||
        (f.flags & ~15UL) || (f.objectType != KSWORD_ARK_OBJECT_HANDLE_PROCESS &&
            f.objectType != KSWORD_ARK_OBJECT_HANDLE_THREAD) ||
        (f.operation != KSWORD_ARK_OBJECT_HANDLE_CREATE &&
            f.operation != KSWORD_ARK_OBJECT_HANDLE_DUPLICATE) ||
        (f.resultStatus < 0 && f.grantedAccess)) return false;
    const bool thread = f.objectType == KSWORD_ARK_OBJECT_HANDLE_THREAD; // 对象类型决定线程身份形状。
    const bool duplicate = f.operation == KSWORD_ARK_OBJECT_HANDLE_DUPLICATE; // CREATE没有来源句柄表。
    if ((!thread && (f.targetTid || f.targetThreadCreation)) || (thread && !f.targetTid) ||
        (!duplicate && (f.duplicateSourcePid || f.duplicateSourceCreation ||
            (f.flags & KSWORD_ARK_OBJECT_HANDLE_DUPLICATE_SOURCE_STRONG))) ||
        (duplicate && !f.duplicateSourcePid)) return false;
    if (!!(f.flags & KSWORD_ARK_OBJECT_HANDLE_ACTOR_STRONG) !=
            !!(f.sourceProcessCreation && f.sourceThreadCreation) ||
        !!(f.flags & KSWORD_ARK_OBJECT_HANDLE_TARGET_STRONG) !=
            !!(f.targetProcessCreation && (!thread || f.targetThreadCreation)) ||
        !!(f.flags & KSWORD_ARK_OBJECT_HANDLE_RECIPIENT_STRONG) != !!f.recipientCreation ||
        !!(f.flags & KSWORD_ARK_OBJECT_HANDLE_DUPLICATE_SOURCE_STRONG) != !!f.duplicateSourceCreation) return false;
    const unsigned long pids[]{f.sourcePid, f.targetPid, f.recipientPid, f.duplicateSourcePid}; // 四个独立角色。
    const unsigned long long times[]{f.sourceProcessCreation, f.targetProcessCreation,
        f.recipientCreation, f.duplicateSourceCreation}; // 原对象代次，零仍表示未知。
    for (std::size_t left = 0; left < 4; ++left)
        for (std::size_t right = left + 1; right < 4; ++right)
            if (pids[left] && pids[left] == pids[right] && times[left] && times[right] &&
                times[left] != times[right]) return false;
    return !thread || f.sourceTid != f.targetTid ||
        (f.sourcePid == f.targetPid && (!f.sourceThreadCreation || !f.targetThreadCreation ||
            f.sourceThreadCreation == f.targetThreadCreation));
}

// 完整批次校验包含原环覆盖、扫描额度及全部返回事实；不能把其它类别间隔算作丢失。
inline bool ValidBatch(const KSWORD_ARK_OBJECT_HANDLE_HEADER& h,
    std::span<const KSWORD_ARK_OBJECT_HANDLE_FACT> facts) noexcept
{
    constexpr auto flags = KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW |
        KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_MORE_AVAILABLE | KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE;
    if (h.version != KSWORD_ARK_OBJECT_HANDLE_VERSION || h.size != sizeof(KSWORD_ARK_OBJECT_HANDLE_RESPONSE) ||
        h.state > KSWORD_ARK_OBJECT_HANDLE_EPOCH_CHANGED || h.reserved0 || (h.responseFlags & ~flags) ||
        h.returnedCount > KSWORD_ARK_OBJECT_HANDLE_MAX_RECORDS || facts.size() != h.returnedCount) return false;
    const bool probe = EmptyEpoch(h.requestedEpoch); // 探测请求没有历史游标。
    const auto first = !h.latestSequence ? 0 : h.latestSequence >= KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY ?
        h.latestSequence - KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY + 1 : 1; // 共享环真实保留边界。
    if (h.firstAvailableSequence != first || (probe && (h.requestedAfter || h.returnedCount || h.nextSequence))) return false;
    if (h.state == KSWORD_ARK_OBJECT_HANDLE_READY)
    {
        if (EmptyEpoch(h.captureEpoch) || !(h.categoryMask & KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT) ||
            h.registeredMask != KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT ||
            (!probe && std::memcmp(h.requestedEpoch, h.captureEpoch, 16))) return false;
        if (!probe && !(h.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE))
        {
            const auto lost = first && h.requestedAfter < first - 1 ? first - 1 - h.requestedAfter : 0; // 原覆盖数量。
            if (h.requestedAfter > h.latestSequence || h.lostBeforeFirst != lost ||
                h.nextSequence < h.requestedAfter + lost || h.nextSequence > h.latestSequence ||
                h.nextSequence - (h.requestedAfter + lost) > KSWORD_ARK_OBJECT_HANDLE_MAX_RECORDS ||
                h.returnedCount > h.nextSequence - (h.requestedAfter + lost) ||
                (!!lost != !!(h.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW)) ||
                ((h.nextSequence < h.latestSequence) != !!(h.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_MORE_AVAILABLE))) return false;
        }
    }
    else if (h.returnedCount || h.nextSequence != h.requestedAfter || h.responseFlags || h.lostBeforeFirst) return false;
    if ((h.state == KSWORD_ARK_OBJECT_HANDLE_NO_EPOCH) != EmptyEpoch(h.captureEpoch)) return false;
    if (h.state == KSWORD_ARK_OBJECT_HANDLE_EPOCH_CHANGED &&
        (probe || std::memcmp(h.requestedEpoch, h.captureEpoch, 16) == 0)) return false;
    auto sequence = h.requestedAfter; // 原序列，不补数组下标。
    for (const auto& fact : facts)
    {
        if (!ValidFact(fact) || fact.sequence <= sequence || fact.sequence > h.nextSequence ||
            fact.sequence < h.firstAvailableSequence) return false;
        sequence = fact.sequence;
    }
    return true;
}
} // namespace ksword::ark::object_handle
