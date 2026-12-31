#pragma once
#include "ApiTransferControl.h"
#include "CaptureTargetScope.h"
#include "../Control/OwnedExecutionGroup.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include <memory>

namespace Ksword::BehaviorAnalysis {

// 原handoff worker的线程票据账：借用同一成员目录，不创建native owner、采样、线程或定时器。
class ThreadControl final {
public:
    using Ready = std::function<std::uint32_t(std::uint32_t, std::uint64_t)>; // 借用原Agent Ready回读，不新建采样。
    using NativeTracking = std::function<std::uint32_t(const ApiTransferControl::ThreadTarget&, bool)>;
    ThreadControl(std::shared_ptr<ApiTransferControl> control, std::shared_ptr<CaptureTargetScope> scope,
        Ready ready, NativeTracking nativeTracking);
    ~ThreadControl(); // 调用方必须先Close并沿原循环结清全部挂起，再销毁本账。
    ThreadControl(const ThreadControl&) = delete;
    ThreadControl& operator=(const ThreadControl&) = delete;

    // 每轮原worker提供当前原集合；关闭/退出/owner变化时仅归还本账自己取得的一次挂起。
    void Poll(const ks::cli::behavior_analysis::control::ExecutionGroupResult& current, bool closing);
    bool Clean() const; // 无尚未归还的自有挂起，不将意图已发布当成恢复成功。
    bool Incomplete() const; // 真实动作失败历史与未归还票据均保留到最终回执。
    Evidence::JsonValue Describe() const; // 原活动/终段文档复用typed状态，不查询现场。
    // 输入来源双强身份，返回当前排除账是否允许其后续自动接续；不授予新的正向范围。
    bool TrackingAllowed(std::uint32_t pid, std::uint64_t creation, std::uint32_t tid, std::uint64_t threadCreation) const;
    // 输入原停止事件及强线程，返回是否为取消时保留的用户停点；恢复追踪不消费该事件。
    bool RetainsStop(std::uint32_t pid, std::uint64_t creation, std::uint32_t tid,
        std::uint64_t threadCreation, const ks::cli::behavior_analysis::control::NativeEventKey& event) const;

private:
    class Impl;
    std::unique_ptr<Impl> impl_; // 本轮原worker独占的强句柄及一次Suspend责任。
};

} // namespace Ksword::BehaviorAnalysis
