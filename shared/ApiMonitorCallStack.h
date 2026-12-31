#pragma once

#include "WinApiMonitorProtocol.h"
#include <array>
#include <cstring>

namespace ks::winapi_monitor
{
    // Optional trailer in otherwise unused bytes after detailText's NUL.  Old
    // readers see the unchanged string; the original packet is archived.
    // Never reduce the original detail text to make space for a stack.
    inline constexpr std::size_t kCallStackFrameLimit = 8;
    struct CallStackTrailer {
        std::uint32_t magic = 0x3154534bu; // KST1, little endian
        std::uint16_t version = 1;
        std::uint16_t count = 0;
        std::uint64_t frames[kCallStackFrameLimit]{};
    };
    static_assert(sizeof(CallStackTrailer) == 72);
    static_assert(sizeof(wchar_t) == 2);
    inline constexpr std::size_t kStackTrailerStart =
        (sizeof(ApiMonitorEventPacket::detailText) - sizeof(CallStackTrailer)) / sizeof(wchar_t);

    inline bool WriteCallStackTrailer(ApiMonitorEventPacket& packet, const CallStackTrailer& trailer) noexcept
    {
        if (packet.eventKind != static_cast<std::uint32_t>(EventKind::ApiCall)
            || packet.category == static_cast<std::uint32_t>(EventCategory::Internal)
            || trailer.magic != 0x3154534bu || trailer.version != 1
            || trailer.count == 0 || trailer.count > kCallStackFrameLimit) return false;
        std::size_t length = 0;
        while (length < kStackTrailerStart && packet.detailText[length]) ++length;
        if (length == kStackTrailerStart) return false;
        std::memcpy(reinterpret_cast<unsigned char*>(packet.detailText) + kStackTrailerStart * sizeof(wchar_t),
                    &trailer, sizeof(trailer));
        return true;
    }

    inline bool ReadCallStackTrailer(const ApiMonitorEventPacket& packet, CallStackTrailer& result) noexcept
    {
        if (packet.eventKind != static_cast<std::uint32_t>(EventKind::ApiCall)
            || packet.category == static_cast<std::uint32_t>(EventCategory::Internal)) return false;
        std::size_t length = 0;
        while (length < kStackTrailerStart && packet.detailText[length]) ++length;
        if (length == kStackTrailerStart) return false;
        CallStackTrailer value{};
        std::memcpy(&value, reinterpret_cast<const unsigned char*>(packet.detailText)
                    + kStackTrailerStart * sizeof(wchar_t), sizeof(value));
        if (value.magic != 0x3154534bu || value.version != 1 || !value.count
            || value.count > kCallStackFrameLimit) return false;
        for (std::size_t i = 0; i < value.count; ++i) if (!value.frames[i]) return false;
        result = value;
        return true;
    }

    // 扩展输入仍借用同一个原包的空闲尾部，不扩大包大小；旧读侧继续读取最后的KST1前8帧。
    // 每个线程仅一份固定快照，与规则数和断点数无关；预算不足时保留原文并回退旧尾记。
    inline constexpr std::size_t kCallStackCaptureFrameLimit = 32;
    inline constexpr std::uint32_t kStackCaptureAttempted = 1;
    inline constexpr std::uint32_t kStackCaptureFailed = 2;
    inline constexpr std::uint32_t kStackCaptureTruncated = 4;
    inline constexpr std::uint32_t kStackCaptureBudgetKnown = 8;
    struct CallStackSnapshot {
        std::uint32_t magic = 0x3254534bu; // KST2，独立于旧8帧格式。
        std::uint16_t version = 2;
        std::uint16_t count = 0; // 真正保存的地址数量，不把帧预算当作完整深度。
        std::uint16_t captureLimit = kCallStackCaptureFrameLimit;
        std::uint16_t reserved = 0;
        std::uint32_t flags = 0; // 是否尝试、失败、预算截断及是否知道预算状态分别表达。
        std::uint64_t frames[kCallStackCaptureFrameLimit]{}; // 只保存地址，不在目标DLL加载符号。
    };
    static_assert(sizeof(CallStackSnapshot) == 272);
    static_assert(sizeof(ApiMonitorEventPacket::detailText) >= sizeof(CallStackSnapshot) + sizeof(CallStackTrailer));
    inline constexpr std::size_t kStackSnapshotStart =
        (sizeof(ApiMonitorEventPacket::detailText) - sizeof(CallStackSnapshot) - sizeof(CallStackTrailer)) / sizeof(wchar_t);

    // 输入一份拥有型快照，输出其头部和地址是否满足当前有界协议；不访问目标进程或内存。
    inline bool ValidCallStackSnapshot(const CallStackSnapshot& value) noexcept
    {
        constexpr auto knownFlags = kStackCaptureAttempted | kStackCaptureFailed |
            kStackCaptureTruncated | kStackCaptureBudgetKnown; // 只解释当前版本声明的状态。
        if (value.magic != 0x3254534bu || value.version != 2 || value.reserved ||
            !(value.flags & kStackCaptureAttempted) || (value.flags & ~knownFlags) ||
            !value.captureLimit || value.captureLimit > kCallStackCaptureFrameLimit ||
            value.count > value.captureLimit) {
            return false;
        }
        if ((value.flags & kStackCaptureFailed) && value.count) {
            return false;
        }
        if ((value.flags & kStackCaptureTruncated) &&
            (!(value.flags & kStackCaptureBudgetKnown) || value.count != value.captureLimit)) {
            return false;
        }
        for (std::size_t index = 0; index < value.count; ++index) {
            if (!value.frames[index]) {
                return false;
            }
        }
        return true;
    }

    // 将扩展快照附到同包；原文本过长时只写可容纳的旧前8帧，绝不裁剪参数文本。
    inline bool WriteCallStackSnapshot(ApiMonitorEventPacket& packet, const CallStackSnapshot& snapshot) noexcept
    {
        if (!ValidCallStackSnapshot(snapshot) ||
            packet.eventKind != static_cast<std::uint32_t>(EventKind::ApiCall) ||
            packet.category == static_cast<std::uint32_t>(EventCategory::Internal)) {
            return false;
        }
        CallStackTrailer legacy{}; // 为既有详情和旧版本保留相同8帧入口。
        legacy.count = snapshot.count < kCallStackFrameLimit
            ? snapshot.count : static_cast<std::uint16_t>(kCallStackFrameLimit);
        for (std::size_t index = 0; index < legacy.count; ++index) {
            legacy.frames[index] = snapshot.frames[index];
        }
        const bool legacyWritten = WriteCallStackTrailer(packet, legacy);
        std::size_t textLength = 0; // 只检查已分配包内的原文，保持与旧读侧一致的边界。
        while (textLength < kStackSnapshotStart && packet.detailText[textLength]) {
            ++textLength;
        }
        if (textLength == kStackSnapshotStart) {
            return legacyWritten;
        }
        std::memcpy(reinterpret_cast<unsigned char*>(packet.detailText) + kStackSnapshotStart * sizeof(wchar_t),
            &snapshot, sizeof(snapshot));
        return true;
    }

    // 新读侧优先KST2；旧档仍读取KST1，但预算状态未知，不能将8帧当作完整栈或确认截断。
    inline bool ReadCallStackSnapshot(const ApiMonitorEventPacket& packet, CallStackSnapshot& result) noexcept
    {
        if (packet.eventKind != static_cast<std::uint32_t>(EventKind::ApiCall) ||
            packet.category == static_cast<std::uint32_t>(EventCategory::Internal)) {
            return false;
        }
        std::size_t textLength = 0; // 使用同一原包文本长度判断扩展区是否可用。
        while (textLength < kStackSnapshotStart && packet.detailText[textLength]) {
            ++textLength;
        }
        if (textLength < kStackSnapshotStart) {
            CallStackSnapshot snapshot{}; // 对齐到本地结构后再解释原始字节。
            std::memcpy(&snapshot, reinterpret_cast<const unsigned char*>(packet.detailText) +
                kStackSnapshotStart * sizeof(wchar_t), sizeof(snapshot));
            if (snapshot.magic == 0x3254534bu) {
                if (!ValidCallStackSnapshot(snapshot)) {
                    return false;
                }
                result = snapshot;
                return true;
            }
        }
        CallStackTrailer legacy{}; // 历史格式没有失败与截断标志，只能保留已采地址数。
        if (!ReadCallStackTrailer(packet, legacy)) {
            return false;
        }
        result = {};
        result.captureLimit = static_cast<std::uint16_t>(kCallStackFrameLimit);
        result.count = legacy.count;
        result.flags = kStackCaptureAttempted;
        for (std::size_t index = 0; index < legacy.count; ++index) {
            result.frames[index] = legacy.frames[index];
        }
        return true;
    }
}
