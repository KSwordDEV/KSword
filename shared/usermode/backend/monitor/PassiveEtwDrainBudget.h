#pragma once

#include <cstddef>

namespace ks::r3::monitor {

// 原队列按FIFO移出完整记录时使用的纯值预算；schema在既有metadata中按hex占两倍字节。
// 输入条数/字节上限及每条实存长度，成功才推进预算；失败不截短、不消费队首记录。
class PassiveEtwDrainBudget final {
public:
    constexpr PassiveEtwDrainBudget(std::size_t maxRecords, std::size_t maxPayloadBytes) noexcept
        : maxRecords_(maxRecords), maxPayloadBytes_(maxPayloadBytes)
    {
    }

    // 在减法已证实的剩余额度内计算，不先乘schema长度，避免溢出使完整事件绕过字节上限。
    constexpr bool TryConsume(std::size_t payloadBytes, std::size_t schemaBytes) noexcept
    {
        if (records_ == maxRecords_ || payloadBytes > maxPayloadBytes_ - payloadBytes_)
        {
            return false;
        }
        const auto remaining = maxPayloadBytes_ - payloadBytes_ - payloadBytes; // 本条payload之后可容纳的schema编码字节。
        if (schemaBytes > remaining / 2)
        {
            return false;
        }
        payloadBytes_ += payloadBytes + schemaBytes * 2;
        ++records_;
        return true;
    }

    // 返回已成功接纳的完整记录数，不以当前展示页长度代替。
    constexpr std::size_t records() const noexcept
    {
        return records_;
    }
    // 返回已消费的payload及schema hex字节，未接纳记录不改变此值。
    constexpr std::size_t payloadBytes() const noexcept
    {
        return payloadBytes_;
    }

private:
    std::size_t maxRecords_ = 0; // 本次移出队列的冻结条数额度。
    std::size_t maxPayloadBytes_ = 0; // 原封段负载/schema编码额度，不含固定JSON元字段。
    std::size_t records_ = 0; // 已接纳的完整记录数。
    std::size_t payloadBytes_ = 0; // 已接纳记录的实际预算消耗。
};

} // namespace ks::r3::monitor
