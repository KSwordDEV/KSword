#pragma once

#include "NativeStackInstructionProjection.h"

namespace Ksword::Evidence {

// 按正文 kind 严格分流 v1/v2；v1 原解释不变，v2 逐项绑定原 pre/post 与 effects。
// 可选向量正文完整绑定动态块/时钟/纯值decoder；旧缺修订固定0，Unsupported不升级。
// 发布前检查规范数字、精确键、枚举和 ISA 容量；成功不认证 owner 声明或写资格，
// 后者还需归档来源绑定及从空帧开始的有序重放。失败清空，不借当前现场或帧种子。
bool DecodeNativeStackInstructionDocument(const JsonValue& document,
    ks::cli::behavior_analysis::control::NativeStackFactResult& output,
    bool* resourceFailure = nullptr) noexcept;

// Stateless owning decode: rebuild receipt/ranges/bytes/changes from original
// pre/post, and verify slot arithmetic. Claimed frames have no authority until
// NativeStackInstructionReplay observes the original ordered CALL prefix.
bool DecodeNativeStackVectorWriteDocument(const JsonValue& document,
    ks::cli::behavior_analysis::control::NativeStackVectorWriteEvidence& output,
    bool* resourceFailure = nullptr) noexcept;

enum class NativeStackReplayStatus { Verified, Unknown, Rejected };

// One instance per original ordered owner stream, starting with no frames.
// Observe compares the entire serializer document against a fresh pure Observe.
// Pass the original resource budget when available; a budget mismatch rejects.
// Resource failures cannot be recreated deterministically and remain Unknown.
// 无原始pre/post的规范gap-only也只清退生命周期并返回Unknown，不建立帧或派生事实。
// Rejection invalidates the interval; output then contains no claimed facts.
class NativeStackInstructionReplay final {
public:
    explicit NativeStackInstructionReplay(
        ks::cli::behavior_analysis::control::NativeStackFactBudget budget = {}) noexcept;
    NativeStackReplayStatus Observe(const JsonValue& document,
        ks::cli::behavior_analysis::control::NativeStackFactResult& output) noexcept;
    // Original missing-event/exception/uncontrolled-continue boundaries must be
    // forwarded here. This clears authority, never the pure module's high water.
    void Invalidate(ks::cli::behavior_analysis::control::NativeStackGap gap) noexcept;
    std::size_t LiveFrames() const noexcept { return facts_.LiveFrames(); }
    NativeStackReplayStatus LastStatus() const noexcept { return status_; }
    const char* LastError() const noexcept { return error_; }

private:
    ks::cli::behavior_analysis::control::NativeStackInstructionFacts facts_;
    std::optional<ks::cli::behavior_analysis::control::OwnerIdentity> owner_;
    std::uint64_t newestRawEvent_ = 0;
    unsigned semanticVersion_ = 0; // 混合版本清退帧，高水位/owner 保留。
    NativeStackReplayStatus status_ = NativeStackReplayStatus::Unknown;
    const char* error_ = "stack-replay-not-started";
};

} // namespace Ksword::Evidence
