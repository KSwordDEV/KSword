#pragma once

#include "NativeDebugOwner.h"

namespace ks::cli::behavior_analysis::control {

// 持续模式的真实写事务配对；仅消费原owner事实，不调用目标API、不模拟指令结果。
class NativeImageWriteMonitorState final {
public:
    // 输入当前已strict保存的写观察和原事件；返回拒绝stage，nullptr才允许提交后继续。
    [[nodiscard]] const char* Check(const NativeImageWriteObservation& write,
        std::uint64_t eventSerial, std::uint32_t pid) const noexcept;
    // 只在Check成功且原writer已提交后调用；分配异常由原CLI关闭路径恢复，不自动重试。
    void Commit(const NativeImageWriteObservation& write, std::uint64_t eventSerial);
    [[nodiscard]] std::uint64_t BeforeCount() const noexcept { return beforeCount_; }
    [[nodiscard]] std::uint64_t CompletedCount() const noexcept { return completedCount_; }
    [[nodiscard]] bool Pending() const noexcept { return pending_.has_value(); }

private:
    std::optional<NativeImageWriteObservation> pending_; // 唯一已归档但尚未证明完成的写前事实。
    std::uint64_t lastEvent_ = 0; // 不允许同一原事件被自动重复释放。
    std::uint64_t lastWrite_ = 0; // 已接纳的最大写序号，独立于原生事件序号。
    std::uint64_t beforeCount_ = 0; // 实际保存且资格通过的写前数量。
    std::uint64_t completedCount_ = 0; // 与原写前精确配对且实际TF完成的数量。
};

} // namespace ks::cli::behavior_analysis::control
