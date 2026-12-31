#pragma once

#include "OwnedProcessGroup.h"

namespace ks::cli::behavior_analysis::control {

// 单成员状态只描述本控制器自有策略，不代表系统其它规则允许联网。
struct NetworkIsolationMember {
    ProcessGroupTarget target; // 登记时固定的真实进程实例。
    std::wstring policyId; // 本控制器创建的唯一驱动策略；空值表示没有责任。
    bool exited = false; // 固定句柄已发出退出信号。
    bool known = true; // 自有策略状态是否经过完整驱动读回。
    bool blocked = false; // 自有双向全地址策略已读回为启用。
    std::uint32_t win32Error = 0; // 本成员最近的身份或策略读回错误。
};

struct NetworkIsolationResult {
    OwnerIdentity owner; // 当前活控制轮次，不从历史选择恢复控制权。
    std::uint64_t revision = 0; // 变更需要复制此值，旧请求不重复执行。
    bool success = false; // 本次请求或查询是否完成。
    bool clean = true; // 本控制器已没有需要撤销或核验的策略 ID。
    bool closing = false; // 关闭后只允许查询、恢复或再次关闭。
    const char* stage = "network-isolation-idle"; // 当前操作或读回阶段。
    std::uint32_t win32Error = 0; // 本次操作错误，不覆盖逐成员错误。
    std::vector<NetworkIsolationMember> members; // 登记顺序的冻结目标与策略状态。
};

// 三端共用的串行 worker 控制器。复用 NetworkPolicy/ArkDriverClient，
// 不使用映像路径防火墙规则，不暂停采集、不修改全局网卡或其它策略。
class OwnedNetworkIsolation final {
public:
    explicit OwnedNetworkIsolation(OwnerIdentity owner);
    ~OwnedNetworkIsolation();
    OwnedNetworkIsolation(const OwnedNetworkIsolation&) = delete;
    OwnedNetworkIsolation& operator=(const OwnedNetworkIsolation&) = delete;

    // 活采/调试所有者显式登记当前真实成员；全部固定成功才发布，不自动断网。
    [[nodiscard]] NetworkIsolationResult Enroll(std::span<const ProcessGroupTarget> targets,
        bool explicitlyAuthorized);
    // 输入冻结目标和最近回读修订；只为该成员创建一个双向全地址驱动策略。
    [[nodiscard]] NetworkIsolationResult Disconnect(const ProcessGroupTarget& target,
        std::uint64_t expectedRevision);
    // 只撤销本轮为该实例创建且内容仍一致的策略，允许目标已经退出。
    [[nodiscard]] NetworkIsolationResult Restore(const ProcessGroupTarget& target,
        std::uint64_t expectedRevision);
    [[nodiscard]] NetworkIsolationResult Query(); // 只读完整驱动目录及固定进程句柄。
    [[nodiscard]] NetworkIsolationResult Close(); // 关闭准入并撤销全部自有策略。

private:
    class Impl;
    std::unique_ptr<Impl> impl_; // 强实例句柄、自有策略及控制修订的唯一所有者。
};

} // namespace ks::cli::behavior_analysis::control
