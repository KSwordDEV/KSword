#pragma once

#include "KswordArkCallbackMonitorIoctl.h"
#include <cstddef>
#include <cstring>

// R3实际IO和正式档案严格读侧共用wire语义，避免一侧接受失败空值、另一侧当命中材料。
namespace ksword::ark::process_create_fact {

static_assert(sizeof(KSWORD_ARK_PROCESS_CREATE_FACT_REQUEST) == 40U); // R0/R3共用同一ABI。
static_assert(sizeof(KSWORD_ARK_PROCESS_CREATE_FACT_HEADER) == 144U); // 正文起点不能受本地布局漂移影响。

inline bool EpochEmpty(const unsigned char* epoch) noexcept
{
    constexpr unsigned char empty[16]{}; // 零代次永远表示Unknown。
    return std::memcmp(epoch, empty, sizeof(empty)) == 0;
}

// bytes只描述头外真实正文长度；不转换Unicode，不把展示哨兵放进规则字段。
inline bool Valid(const KSWORD_ARK_PROCESS_CREATE_FACT_HEADER& fact, std::size_t bytes) noexcept
{
    if (fact.version != KSWORD_ARK_PROCESS_CREATE_FACT_VERSION ||
        fact.reserved0 != 0 || bytes > KSWORD_ARK_PROCESS_CREATE_FACT_MAX_BYTES ||
        fact.size != sizeof(fact) + bytes || fact.capturedBytes != bytes ||
        (bytes % 2) != 0 || fact.originalBytes > 65535UL ||
        (fact.flags & ~KSWORD_ARK_PROCESS_CREATE_IDENTITY_PRESENT) != 0) {
        return false;
    }
    if (fact.availability != KSWORD_ARK_PROCESS_CREATE_FOUND) {
        // 非FOUND必须没有伪造的对象、时间或正文；仍可保留请求序号、代次和真实丢失累计。
        if (bytes != 0 || fact.flags != 0 || fact.timeUtc100ns != 0 || fact.receiveQpc != 0 ||
            fact.qpcFrequency != 0 || fact.processCreationTime != 0 || fact.targetProcessId != 0 ||
            fact.parentProcessId != 0 || fact.originatingProcessId != 0 || fact.originatingThreadId != 0 ||
            fact.commandLineState != KSWORD_ARK_PROCESS_COMMAND_UNKNOWN || fact.creationStatusAtNotify != 0 ||
            fact.copyStatus != 0 || fact.originalBytes != 0) {
            return false;
        }
        switch (fact.availability) {
        case KSWORD_ARK_PROCESS_CREATE_STATUS_ONLY:
            return fact.sequence == 0 && !EpochEmpty(fact.captureEpoch);
        case KSWORD_ARK_PROCESS_CREATE_NO_EPOCH:
            return EpochEmpty(fact.captureEpoch);
        case KSWORD_ARK_PROCESS_CREATE_EPOCH_CHANGED:
            return fact.sequence != 0 && !EpochEmpty(fact.requestedEpoch) && !EpochEmpty(fact.captureEpoch) &&
                std::memcmp(fact.requestedEpoch, fact.captureEpoch, sizeof(fact.captureEpoch)) != 0;
        case KSWORD_ARK_PROCESS_CREATE_NOT_RETAINED:
        case KSWORD_ARK_PROCESS_CREATE_NOT_PROCESS:
            return fact.sequence != 0 && !EpochEmpty(fact.captureEpoch) &&
                std::memcmp(fact.requestedEpoch, fact.captureEpoch, sizeof(fact.captureEpoch)) == 0 &&
                (fact.availability != KSWORD_ARK_PROCESS_CREATE_NOT_PROCESS ||
                    (fact.sequence <= fact.latestSequence &&
                        fact.latestSequence - fact.sequence < KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY));
        default:
            return false;
        }
    }
    // FOUND只是原创建回调事实，不是最终启动成功；时间和强身份各自保持来源。
    if (fact.sequence == 0 || fact.sequence > fact.latestSequence ||
        fact.latestSequence - fact.sequence >= KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY || fact.targetProcessId == 0 ||
        fact.timeUtc100ns <= 0 || fact.receiveQpc < 0 || fact.qpcFrequency <= 0 ||
        EpochEmpty(fact.captureEpoch) || std::memcmp(fact.requestedEpoch, fact.captureEpoch, sizeof(fact.captureEpoch)) != 0 ||
        ((fact.flags & KSWORD_ARK_PROCESS_CREATE_IDENTITY_PRESENT) != 0) != (fact.processCreationTime != 0)) {
        return false;
    }
    switch (fact.commandLineState) {
    case KSWORD_ARK_PROCESS_COMMAND_COMPLETE:
        return fact.copyStatus == 0 && bytes == fact.originalBytes;
    case KSWORD_ARK_PROCESS_COMMAND_MISSING:
        return fact.copyStatus < 0 && fact.originalBytes == 0 && bytes == 0;
    case KSWORD_ARK_PROCESS_COMMAND_INVALID:
        return fact.copyStatus < 0 && bytes == 0;
    case KSWORD_ARK_PROCESS_COMMAND_NO_MEMORY:
    case KSWORD_ARK_PROCESS_COMMAND_READ_FAILED:
        return fact.copyStatus < 0 && bytes == 0 && fact.originalBytes != 0 && (fact.originalBytes % 2) == 0;
    case KSWORD_ARK_PROCESS_COMMAND_TRUNCATED:
        return bytes < fact.originalBytes && (fact.originalBytes % 2) == 0;
    default:
        return false;
    }
}

} // namespace ksword::ark::process_create_fact
