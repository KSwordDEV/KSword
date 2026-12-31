#include "OwnedNetworkIsolation.h"

#include "../../../shared/usermode/backend/Common.h"
#include "../../../shared/usermode/backend/network/NetworkPolicy.h"
#include "../../../Ksword5.1/Ksword5.1/ArkDriverClient/ArkDriverNetworkPolicy.h"

#include <algorithm>
#include <utility>

namespace ks::cli::behavior_analysis::control {
namespace {
namespace net = ks::r3::network;
using ks::r3::common::UniqueHandle;

// 固定 PID/创建时间并持有句柄；不重新绑定复用 PID，不接受本控制进程。
DWORD Pin(const ProcessGroupTarget& target, UniqueHandle& output)
{
    if (!target.pid || target.pid == GetCurrentProcessId() || !target.creationFileTime) {
        return ERROR_INVALID_PARAMETER;
    }
    UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, target.pid)); // 待核验对象。
    if (!process.valid()) {
        return GetLastError();
    }
    FILETIME creation{}, exit{}, kernel{}, user{}; // 只使用 creation 比较强实例。
    if (!GetProcessTimes(process.get(), &creation, &exit, &kernel, &user)) {
        return GetLastError();
    }
    const auto actual = (static_cast<std::uint64_t>(creation.dwHighDateTime) << 32) | creation.dwLowDateTime; // 系统创建时间。
    if (actual != target.creationFileTime || WaitForSingleObject(process.get(), 0) != WAIT_TIMEOUT) {
        return ERROR_PROCESS_ABORTED;
    }
    output = std::move(process);
    return ERROR_SUCCESS;
}

// 撤销前确认策略仍是本轮双向、全地址、精确实例规则；禁用/退出不改变所有权。
bool Matches(const net::ManagedNetworkBlock& row, const NetworkIsolationMember& member)
{
    return row.policyId == member.policyId && row.complete && row.backend == net::PolicyBackend::Driver &&
        row.scope == net::PolicyScope::ProcessInstance && row.processId == member.target.pid &&
        row.creationTime100ns == member.target.creationFileTime && row.inbound && row.outbound &&
        row.remotePrefixes.empty();
}
} // namespace

class OwnedNetworkIsolation::Impl {
public:
    explicit Impl(OwnerIdentity owner) : owner_(std::move(owner)) {}

    struct Member {
        NetworkIsolationMember state; // 对外状态及仅本轮分配的策略 ID。
        UniqueHandle process; // 登记时固定的进程对象，退出后仍不绑定新 PID。
    };

    // 汇总完整读回；没有自有 ID 时不访问或更改任何系统策略。
    NetworkIsolationResult Read()
    {
        NetworkIsolationResult result; // 具有独立值身份的本次快照。
        result.owner = owner_;
        result.revision = revision_;
        result.closing = closing_;
        result.success = true;
        result.stage = "network-isolation-readback";
        const bool hasPolicy = std::any_of(members_.begin(), members_.end(), [](const Member& item) {
            return !item.state.policyId.empty();
        }); // 只在存在实际责任时需要驱动目录。
        const auto policies = hasPolicy ? net::ListNetworkBlocks() : net::NetworkBlockList{}; // 完整读回后才允许认定 ID 不存在。
        for (auto& member : members_) {
            auto& state = member.state; // 当前固定成员，不使用界面后来选中的目标。
            const auto waited = WaitForSingleObject(member.process.get(), 0); // 不等待运行线程。
            state.exited = waited == WAIT_OBJECT_0;
            state.win32Error = waited == WAIT_FAILED ? GetLastError() : 0;
            state.known = state.policyId.empty();
            state.blocked = false;
            if (!state.policyId.empty()) {
                if (!policies.driverAvailable || !policies.driverProcessInstanceAvailable) {
                    state.win32Error = ERROR_DEVICE_NOT_CONNECTED;
                } else {
                    const auto found = std::find_if(policies.entries.begin(), policies.entries.end(), [&](const auto& row) {
                        return row.policyId == state.policyId;
                    }); // 不收养其它 KSword 会话或防火墙规则。
                    if (found == policies.entries.end()) {
                        state.policyId.clear();
                        state.known = true;
                    } else if (!Matches(*found, state)) {
                        state.win32Error = ERROR_INVALID_DATA;
                    } else {
                        state.known = true;
                        state.blocked = found->enabled && !state.exited;
                    }
                }
            }
            result.clean = result.clean && state.policyId.empty();
            if (!state.known || state.win32Error) {
                result.success = false;
                result.win32Error = state.win32Error ? state.win32Error : ERROR_INVALID_DATA;
            }
            result.members.push_back(state);
        }
        return result;
    }

    // 失败也返回当前责任，不让错误回执丢失已创建但尚未核验的 ID。
    NetworkIsolationResult Result(const char* stage, DWORD error = ERROR_SUCCESS)
    {
        auto result = Read(); // 操作结果与当前读回分别保留。
        result.stage = stage;
        result.success = result.success && !error;
        if (error) {
            result.win32Error = error;
        }
        return result;
    }

    // 输入活所有者明确授权的实例集合，输出登记回执；不产生任何断网副作用。
    NetworkIsolationResult Enroll(std::span<const ProcessGroupTarget> targets, bool authorized)
    {
        if (closing_ || !authorized || targets.empty() || owner_.sampleId.empty() || owner_.sessionId.empty() ||
            owner_.epoch.empty() || owner_.backendInstanceId.empty() || revision_ == UINT64_MAX) {
            return Result("network-isolation-enrollment-rejected", ERROR_INVALID_PARAMETER);
        }
        std::vector<Member> prepared; // 全部核验后一起发布；重复已登记实例为幂等登记。
        for (const auto& target : targets) {
            const auto exists = std::find_if(members_.begin(), members_.end(), [&](const Member& item) {
                return item.state.target == target;
            }); // 已固定实例不能从历史重新解释。
            if (exists != members_.end()) {
                continue;
            }
            if (std::any_of(prepared.begin(), prepared.end(), [&](const Member& item) { return item.state.target == target; })) {
                continue;
            }
            Member member; // 待发布的新强实例。
            member.state.target = target;
            if (const auto error = Pin(target, member.process)) {
                return Result("network-isolation-target-rejected", error);
            }
            prepared.push_back(std::move(member));
        }
        members_.reserve(members_.size() + prepared.size()); // 分配在任何新登记发布前完成。
        for (auto& member : prepared) {
            members_.push_back(std::move(member));
        }
        if (!prepared.empty()) {
            ++revision_;
        }
        return Result("network-isolation-enrolled");
    }

    // 执行一个明确目标的期望状态变更；修订防止旧 Disconnect 在 Restore 后重放。
    NetworkIsolationResult Change(const ProcessGroupTarget& target, std::uint64_t expected, bool disconnect)
    {
        if (!revision_ || expected != revision_ || revision_ == UINT64_MAX || (closing_ && disconnect)) {
            return Result("network-isolation-stale-or-closed", ERROR_INVALID_STATE);
        }
        auto member = std::find_if(members_.begin(), members_.end(), [&](const Member& item) {
            return item.state.target == target;
        }); // 必须属于原活所有者登记的集合。
        if (member == members_.end()) {
            return Result("network-isolation-target-not-enrolled", ERROR_NOT_FOUND);
        }
        ++revision_;
        (void)Read(); // 撤销或判断幂等前核验实际 ID，不借 UI 状态猜测。
        auto& state = member->state; // 固定迭代器在串行 worker 调用期间稳定。
        if (!state.known || state.win32Error) {
            return Result("network-isolation-readback-required", state.win32Error ? state.win32Error : ERROR_INVALID_DATA);
        }
        if (!disconnect) {
            const auto error = Remove(*member); // 仅撤销选中成员，完整回读仍会报告其它未决项。
            return Result(error ? "network-isolation-restore-failed" : "network-isolation-restored", error);
        }
        if (state.exited) {
            return Result("network-isolation-target-exited", ERROR_PROCESS_ABORTED);
        }
        if (!state.policyId.empty()) {
            return Result(state.blocked ? "network-isolation-already-blocked" : "network-isolation-restore-required",
                state.blocked ? ERROR_SUCCESS : ERROR_INVALID_STATE);
        }
        net::NetworkBlockRequest request; // 仅使用已有强实例驱动后端，空前缀为该实例全部地址。
        request.backend = net::PolicyBackend::Driver;
        request.scope = net::PolicyScope::ProcessInstance;
        request.target.processId = target.pid;
        request.target.creationTime100ns = target.creationFileTime;
        ksword::ark::InstallDriverNetworkPolicies();
        auto created = net::CreateNetworkBlock(request); // 已有后端分配本次唯一 GUID。
        state.policyId = std::move(created.policyId); // 不再分配内存；失败也保留可能已生效的 ID。
        auto result = Result("network-isolation-disconnect-readback", created.success ? 0 : (created.nativeError ? created.nativeError : ERROR_GEN_FAILURE));
        if (result.success && !state.blocked) {
            result.success = false;
            result.win32Error = ERROR_INVALID_STATE;
            result.stage = "network-isolation-not-active";
        }
        if (result.success) {
            result.stage = "network-isolation-disconnected";
        }
        return result;
    }

    // 只撤销已知且内容一致的自有策略。成功后仍由完整回读确认消失。
    DWORD Remove(Member& member)
    {
        if (member.state.policyId.empty()) {
            return ERROR_SUCCESS;
        }
        if (!member.state.known) {
            return member.state.win32Error ? member.state.win32Error : ERROR_INVALID_DATA;
        }
        const auto removed = net::RemoveNetworkBlock(member.state.policyId); // 不关闭全局策略引擎。
        const auto observed = Read(); // 保留 ID 直到目录确认其不存在。
        if (!observed.success || !member.state.policyId.empty()) {
            return removed.nativeError ? removed.nativeError : (observed.win32Error ? observed.win32Error : ERROR_INVALID_STATE);
        }
        return ERROR_SUCCESS;
    }

    // 输入无参数；关闭准入并逐项撤销，失败保留原责任以供当前所有者重试。
    NetworkIsolationResult Close()
    {
        if (!closing_ && revision_ != UINT64_MAX) {
            ++revision_;
        }
        closing_ = true;
        (void)Read(); // 进程退出不代替策略撤销，先读回每项责任。
        DWORD firstError = ERROR_SUCCESS; // 多成员失败继续处理其它自有项。
        for (auto& member : members_) {
            const auto error = Remove(member); // 内容冲突/驱动缺失时保留该项供原控制器重试。
            if (error && !firstError) {
                firstError = error;
            }
        }
        return Result(firstError ? "network-isolation-close-pending" : "network-isolation-closed", firstError);
    }

private:
    OwnerIdentity owner_; // 本轮活所有者身份。
    std::vector<Member> members_; // 强进程对象与策略责任。
    std::uint64_t revision_ = 0; // 单调控制修订，不与原生停点票据混用。
    bool closing_ = false; // 关闭准入后只允许恢复。
};

OwnedNetworkIsolation::OwnedNetworkIsolation(OwnerIdentity owner) : impl_(std::make_unique<Impl>(std::move(owner))) {}
OwnedNetworkIsolation::~OwnedNetworkIsolation()
{
    // 正常关闭必须先显式 Close 到 clean；析构仅作一次尽力清退，不承诺异常进程死亡恢复。
    try {
        (void)impl_->Close();
    } catch (...) {
        // 析构不得抛异常；调用者必须在显式 Close 失败时继续保留原对象。
    }
}
NetworkIsolationResult OwnedNetworkIsolation::Enroll(std::span<const ProcessGroupTarget> targets, bool authorized)
{
    return impl_->Enroll(targets, authorized);
}
NetworkIsolationResult OwnedNetworkIsolation::Disconnect(const ProcessGroupTarget& target, std::uint64_t expectedRevision)
{
    return impl_->Change(target, expectedRevision, true);
}
NetworkIsolationResult OwnedNetworkIsolation::Restore(const ProcessGroupTarget& target, std::uint64_t expectedRevision)
{
    return impl_->Change(target, expectedRevision, false);
}
NetworkIsolationResult OwnedNetworkIsolation::Query()
{
    return impl_->Read();
}
NetworkIsolationResult OwnedNetworkIsolation::Close()
{
    return impl_->Close();
}

} // namespace ks::cli::behavior_analysis::control
