#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace Ksword::Evidence {

inline constexpr std::size_t ExceptionCallFrameLimit = 256;
inline constexpr std::size_t MinimumExceptionCallPeriods = 4;

struct ExceptionCallPeriod {
    std::size_t first = 0;
    std::size_t matched = 0;
    std::size_t period = 0;
    std::uint64_t stackSpanBytes = 0;
};

// 调用者须先核对同事件、线程、上下文与可信展开来源。
// nullopt 是帧数据无效。matched == 0 只表示在给定前缀内未见连续重复。
[[nodiscard]] inline std::optional<ExceptionCallPeriod> MeasureExceptionCallPeriod(
    std::span<const std::uint64_t> pcs, std::span<const std::uint64_t> sps,
    std::uint64_t lower, std::uint64_t upper, unsigned pointerBytes) noexcept
{
    if (pcs.empty() || pcs.size() != sps.size() || pcs.size() > ExceptionCallFrameLimit ||
        !lower || lower >= upper || (pointerBytes != 4 && pointerBytes != 8)) return std::nullopt;
    const auto addressLimit = pointerBytes == 4 ? std::uint64_t{UINT32_MAX} : std::uint64_t{0x00007fffffffffff};
    if (upper > addressLimit) return std::nullopt;
    for (std::size_t i = 0; i < pcs.size(); ++i) {
        if (!pcs[i] || pcs[i] > addressLimit || sps[i] < lower || sps[i] >= upper ||
            (i && sps[i] <= sps[i - 1])) return std::nullopt;
    }

    // 按周期从小到大、帧从早到晚枚举。长度相同保留先遇到的结果。
    // 相隔 p 的连续相等项加上第一组 p 帧，构成重复区间，去掉未满一个周期的尾部。
    ExceptionCallPeriod best;
    for (std::size_t p = 1; p <= pcs.size() / MinimumExceptionCallPeriods; ++p) {
        std::size_t equal = 0;
        for (std::size_t i = p; i < pcs.size(); ++i) {
            equal = pcs[i] == pcs[i - p] ? equal + 1 : 0;
            if (equal < (MinimumExceptionCallPeriods - 1) * p) continue;
            const auto length = equal + p;
            const auto full = length / p * p;
            if (full <= best.matched) continue;
            const auto first = i + 1 - length;
            best = {first, full, p, sps[first + full - 1] - sps[first]};
        }
    }
    return best;
}

} // namespace Ksword::Evidence
