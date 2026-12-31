#pragma once
#include <Windows.h>
#include <winternl.h>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>

namespace apimon::thread_target_detail {

// 原SystemProcessInformation到PID的前缀；指针宽度使用当前Agent ABI，不解引用ImageName。
struct ProcessPrefix {
    ULONG next;
    ULONG threadCount;
    LARGE_INTEGER workingSetPrivate;
    ULONG hardFaults;
    ULONG highWatermark;
    ULONGLONG cycleTime;
    LARGE_INTEGER creation;
    LARGE_INTEGER userTime;
    LARGE_INTEGER kernelTime;
    UNICODE_STRING imageName;
    LONG basePriority;
    HANDLE pid;
};
static_assert(offsetof(ProcessPrefix, creation) == 32);

// 只受ULONG查询长度及实际容器能力约束；初始容量/增长步长不是业务范围上限。
inline std::optional<std::size_t> NextProcessSnapshotCapacity(std::size_t current,
    std::uint32_t required, std::size_t storageMaximum) noexcept
{
    const auto maximum = (std::min)(storageMaximum,
        static_cast<std::size_t>((std::numeric_limits<std::uint32_t>::max)()));
    if (current >= maximum || required > maximum) return {};
    const auto step = (std::max)(current / 2, std::size_t{64 * 1024});
    const auto grown = current + (std::min)(step, maximum - current);
    return (std::max)(grown, static_cast<std::size_t>(required));
}

// 完整成功快照的记录链全部核对后才发布目标代次；早命中不掩盖后续截断/损坏。
inline std::uint64_t ProcessSnapshotCreation(const unsigned char* data, std::size_t bytes,
    std::uint32_t targetPid) noexcept
{
    if (!data || !targetPid || bytes < sizeof(ProcessPrefix)) return 0;
    std::size_t offset = 0;
    std::uint64_t creation = 0;
    bool found = false;
    for (;;) {
        const auto remaining = bytes - offset;
        if (remaining < sizeof(ProcessPrefix)) return 0;
        ProcessPrefix row{};
        std::memcpy(&row, data + offset, sizeof(row));
        if (reinterpret_cast<std::uintptr_t>(row.pid) == targetPid) {
            if (found || row.creation.QuadPart <= 0) return 0;
            found = true;
            creation = static_cast<std::uint64_t>(row.creation.QuadPart);
        }
        if (!row.next) return creation;
        if (row.next < sizeof(ProcessPrefix) || row.next > remaining - sizeof(ProcessPrefix)) return 0;
        offset += row.next; // 正向推进且下一前缀完全在本次实际返回长度内。
    }
}

// query只适配原NtQuerySystemInformation(5)；fixture替换返回值，不调用系统或制造新采集源。
// Buffer是原线程复用vector；资源/查询/格式失败统一返回0，不回用旧缓冲或部分记录的身份。
template<class Buffer, class Query>
std::uint64_t ReadProcessSnapshotCreation(Buffer& buffer, std::uint32_t targetPid, Query&& query) noexcept
{
    if (!targetPid) return 0;
    try {
        const auto maximum = (std::min)(buffer.max_size(),
            static_cast<std::size_t>((std::numeric_limits<std::uint32_t>::max)()));
        if (buffer.empty()) buffer.resize((std::min)(std::size_t{256 * 1024}, maximum));
        if (buffer.size() < sizeof(ProcessPrefix) || buffer.size() > maximum) return 0;
        for (;;) {
            ULONG returned = 0;
            const auto status = static_cast<std::int32_t>(query(buffer.data(),
                static_cast<ULONG>(buffer.size()), &returned));
            if (status == static_cast<std::int32_t>(0xc0000004u) || // STATUS_INFO_LENGTH_MISMATCH
                status == static_cast<std::int32_t>(0xc0000023u)) { // STATUS_BUFFER_TOO_SMALL
                const auto next = NextProcessSnapshotCapacity(buffer.size(), returned, maximum);
                if (!next) return 0;
                buffer.resize(*next); // 每次严格增长；并发快照增长可再次重试，无固定次数或8MiB门限。
                continue;
            }
            if (status < 0 || !returned || returned > buffer.size()) return 0;
            return ProcessSnapshotCreation(buffer.data(), returned, targetPid);
        }
    } catch (...) {
        return 0; // 包含分配/容器长度失败；原API仍由wrapper照常调用，强身份位保持未知。
    }
}
} // namespace apimon::thread_target_detail
