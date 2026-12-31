#pragma once

#include "NativeDebugOwner.h"

namespace ks::cli::behavior_analysis::control {

// 原写关注的冻结几何，精确入口的地址/region不能覆盖它。
struct NativeImageWriteWatch {
    std::uint64_t address = 0, bytes = 0, allocationBase = 0;
    std::uint64_t regionBase = 0, regionBytes = 0;
    std::uint32_t regionProtection = 0;
    bool operator==(const NativeImageWriteWatch&) const = default;
};

bool SameNativeImageWriteWatch(const std::shared_ptr<const NativeImageWriteWatch>& left,
    const std::shared_ptr<const NativeImageWriteWatch>& right) noexcept;

enum class NativeImageWriteContinuityKind {
    FollowInstalled, WriteBefore, WriteCompleted, EntryRead, ApplicationException,
    MappingInvalidated, ThreadExited, RecoveryRequired, Retiring, Restored, ContinueFailed,
    Cancelled, ProcessExited, WriteInterrupted
};

// 原owner内的控制来源与内容观察；不证明OS映射实例、CPU fetch或攻击意图。
// 使用原异常队列的sequence/ACK与raw-native事务，不另开collector或writer。
struct NativeImageWriteContinuity {
    NativeImageWriteContinuityKind kind = NativeImageWriteContinuityKind::FollowInstalled;
    std::shared_ptr<const NativeImageWriteFollowSource> source;
    NativeImageWriteWatch watch;
    NativeEventKey anchor; // 收到事实时原owner已见事件；API来源不冒充发生事件。
    std::uint32_t eventTid = 0;
    std::optional<std::uint64_t> eventThreadCreation;
    std::optional<NativeImageWriteObservation> write;
    std::shared_ptr<const NativeImageEntryRead> entry;
    std::string stage;
    std::uint32_t error = 0;
    bool protectionOwned = false, stepResourcesOwned = false, debugSlotsOwned = false;
};

const char* NativeImageWriteContinuityKindName(NativeImageWriteContinuityKind kind) noexcept;
bool NativeImageWriteContinuityKindFromName(std::string_view name, NativeImageWriteContinuityKind& out) noexcept;
// 仅纯值：检查原来源/范围及实际观察，绝不以历史基线相等作为保存新内容的条件。
bool ValidNativeImageWriteContinuity(const NativeImageWriteContinuity& value) noexcept;

} // namespace ks::cli::behavior_analysis::control
