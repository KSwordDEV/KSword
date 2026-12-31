#pragma once

#include "NativeExecutionJournal.h"
#include "../Control/NativeImageWriteMonitor.h"

namespace ks::cli::behavior_analysis {

// 原breakpoint session的持续调度，不持目标句柄/线程计数，不创建第二个native owner。
class ImageWriteMonitor final {
public:
    explicit ImageWriteMonitor(std::uint64_t durationMs) : durationMs_(durationMs) {}
    void Start(std::uint64_t now) noexcept; // 在原Arm之前启动有限会话时钟，启动与清退耗时另如实输出。
    // 每次仅保存并释放一个真实Held事件；saved返回原strict回执供原Transport输出。
    [[nodiscard]] const char* Pump(const control::NativeControlResult& state,
        control::NativeDebugOwner& owner, NativeExecutionJournal& journal,
        const control::OwnerIdentity& identity, std::uint64_t& releaseSequence,
        std::optional<JsonValue>& saved);
    void Stop(std::string_view reason) noexcept; // 只停止自动调度，真实恢复仍由原Close处理。
    [[nodiscard]] bool Expired(std::uint64_t now) const noexcept;
    [[nodiscard]] bool Incomplete() const noexcept { return incomplete_ || transactions_.Pending(); }
    [[nodiscard]] JsonValue Describe() const;

private:
    std::uint64_t completedContentExecutions_ = 0;
    control::NativeImageWriteMonitorState transactions_; // 与原before/completed档精确一一配对。
    std::uint64_t durationMs_ = 0; // 用户显式有限时长，毫秒；不是单指令恢复预算。
    std::uint64_t startedAt_ = 0; // 本机单调时钟，不写成目标事件发生时间。
    std::uint64_t stoppedAt_ = 0; // 首次停止时冻结，不把恢复耗时冒充监控时长。
    std::uint64_t lastAttemptedEvent_ = 0; // 保存/继续失败也不自动重复该事件。
    bool started_ = false; // 与计时值0分开，避免时钟起点被误认未启动。
    bool stopped_ = false; // 清退期间禁止重新开启自动推进。
    bool incomplete_ = false; // 首错和未完成写不会被后续清退成功覆盖。
    bool armedObserved_ = false; // 只表示原owner曾报告Armed/Held，不声称全程无空窗。
    std::string_view reason_ = "not-started"; // 只引用静态stage字符串，由本类和原CLI共同管理。
};

} // namespace ks::cli::behavior_analysis
