#pragma once

#include "ApiTransferControl.h"
#include "CaptureTargetScope.h"
#include "KernelThreadSource.h"
#include "ApiTransferEvidence.h"
#include "../Detection/InjectionDiscovery.h"
#include "../Control/OwnedExecutionGroup.h"
#include "../../../shared/WinApiMonitorProtocol.h"
#include "../../../shared/ApiTransferHandoffProtocol.h"
#include <atomic>
#include <functional>
#include <memory>
#include <optional>

namespace Ksword::BehaviorAnalysis {

// 原handoff worker的显式目标处理段；借用唯一集合、sample和原Agent入口，不拥有另一个控制器。
class ApiExplicitTargets final {
public:
    // 原capture已准入的根范围；线程起点只登记根实例，实际线程授权仍等待原请求Ready。
    struct RootScope {
        std::uint32_t pid = 0; // 根来源的真实进程编号。
        std::uint64_t processCreation = 0; // 根进程创建代次，禁止按裸PID合并。
        bool wholeProcess = false; // 原本已有的全进程授权，不被后来的线程请求窄化。
    };

    // 返回SUCCESS才是实际Ready；IO_PENDING表示沿原Agent会话继续等待，其他值为真实失败。
    using EnsureAgent = std::function<std::uint32_t(std::uint32_t, std::uint64_t)>;
    using Allowed = std::function<bool(std::uint32_t, std::uint64_t)>;
    using Retired = std::function<void(const ks::cli::behavior_analysis::control::ExecutionGroupMember&)>;
    // 清退仍由原Handoff先核对Held归档；显式job不能直接绕过写停点/冻结writer责任。
    using CloseOwner = std::function<bool(const ks::cli::behavior_analysis::control::OwnerIdentity&)>;
    // 仅读原Handoff停跟/恢复意图；只有其正常detach的原owner可供新归档返回重新准入。
    using ApiObservationReadmission = std::function<bool(const ks::cli::behavior_analysis::control::ExecutionGroupMember&,
        std::uint64_t)>; // 第二参数为原API返回QPC，拒绝恢复意图之前已经返回的迟到包。
    ApiExplicitTargets(ks::cli::behavior_analysis::control::OwnedExecutionGroup& group,
        ks::cli::behavior_analysis::control::ExecutionGroupResult& current, std::string sample,
        const std::atomic_bool& cancel, std::shared_ptr<ApiTransferControl> control,
        EnsureAgent ensureAgent, Allowed allowed, Allowed paused, Retired retired, RootScope rootScope,
        std::shared_ptr<CaptureTargetScope> captureScope, ApiObservationReadmission apiObservationReadmission, CloseOwner closeOwner,
        bool holdBreakpointExceptions = false);
    ~ApiExplicitTargets();
    void AcceptSubmittedRequests(); // 原worker先接收已提交job；不推进现场、不授Ready或owner资格。
    void Poll(); // 每次只推进原循环中的一个阶段，不嵌套等待Ready、不新建轮询。
    // 只返回该强进程尚未终态的原显式Process观察job；失败清退仍未结束时也不让自动来源抢owner。
    std::optional<std::uint64_t> PendingProcessObservation(std::uint32_t pid, std::uint64_t creation) const;
    // 原worker投交正式归档的真实驱动建线程事实；独立来源类型，不走SubmitTarget/Prepare或API认证。
    DWORD SubmitKernelThread(const KernelThreadAdmission& source, KernelThreadSource::Eligibility eligibility);
    DWORD KernelThreadAdmissionState(const KSWORD_ARK_THREAD_NOTIFY_FACT& fact) const; // 只读同事实job的实际Ready/等待/失败。
    Evidence::JsonValue DescribeKernelThreads() const; // 同事实坐标和原job真实Ready/退出/清退结果。
    // 已严格归档的普通API返回；只观察同原包强线程，地址/原API成功均不授执行屏障。
    struct ApiThreadObservation {
        ks::winapi_monitor::ApiMonitorEventPacket packet{};
        std::uint64_t sourceCreation = 0;
        Detection::EvidenceRef evidence;
    };
    using ApiThreadEligibility = std::function<bool(const ApiThreadObservation&)>;
    DWORD SubmitApiThread(const ApiThreadObservation& source, ApiThreadEligibility eligibility);
    Evidence::JsonValue DescribeApiThreads() const;
    // 成功映射或已确认完成的写入只准入目的进程观察，不推测线程或创建执行站点。
    struct ApiProcessObservation {
        ks::winapi_monitor::ApiMonitorEventPacket packet{};
        std::uint64_t sourceCreation = 0;
        Detection::EvidenceRef evidence;
        std::uint32_t targetPid = 0;
        std::uint64_t targetCreation = 0;
    };
    using ApiProcessEligibility = std::function<bool(const ApiProcessObservation&)>;
    DWORD SubmitApiProcess(const ApiProcessObservation& source, ApiProcessEligibility eligibility);
    // 原认证管道的写前／系统启动桩恢复前请求；只准备观察，成功返回仍由严格原包独立接纳。
    DWORD PrepareApiObservation(std::uint32_t sourcePid, std::uint64_t sourceSession,
        const ks::winapi_monitor::TransferHandoffRequest& request, std::function<bool()> eligibility);
    Evidence::JsonValue DescribeApiPreparations(ks::winapi_monitor::TransferHandoffKind kind) const;
    // 仅读同一原包所创建的观察job；不提交目标、不重试附加，Ready还须实际Agent范围已应用。
    DWORD ConfirmSectionObservation(std::uint32_t sourcePid, std::uint64_t sourceCreation,
        std::uint32_t sourceTid, std::uint64_t sourceThreadCreation, std::uint64_t sourceSession,
        std::uint64_t operationId, std::uint32_t targetPid, std::uint64_t targetCreation) const;
    Evidence::JsonValue DescribeApiProcesses(ApiProcessObservationKind kind) const;
    void BeginClose(); // 取消未完成请求，仅终止本次自建且未放行的映像/线程；后续Poll结清实际退出与分配。
    bool HasPending() const; // 生命周期加入原handoff等待条件，不能在显式请求尚未完成时封段。
    bool Incomplete() const; // 明确目标失败或仍有自有资源未归还时，原终段必须保留部分结果。
    // 原worker输入已认证包及源进程创建代次；返回根范围与已就绪请求并集是否接受，控制包始终保留。
    bool AcceptPacket(const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::uint64_t creation) const;
    bool AllowsAutomaticSource(std::uint32_t pid, std::uint64_t creation,
        std::uint32_t tid, std::uint64_t threadCreation, std::uint64_t requestedUtc = 0) const; // 同进程强线程及原调用时刻限定后续接续。
    // 原handoff准入已核验的待完成目标只登记身份，不授范围，保留用户显式Process授权。
    void RememberAutomaticProcess(std::uint32_t pid, std::uint64_t creation);
    // 已严格归档的成功创建返回及kind7双强身份由Handoff匹配；只授API观察，不授执行资格。
    bool AuthorizeCreatedProcessObservation(std::uint32_t pid, std::uint64_t creation, HANDLE originalProcess);
    void RetireCreatedProcessObservation(std::uint32_t pid, std::uint64_t creation);
    // 仅原owner实际执行停点可调用；自动接续不授予目标全进程范围。
    bool AuthorizeAutomaticThread(std::uint32_t pid, std::uint64_t creation,
        std::uint32_t tid, std::uint64_t threadCreation);
    void RefreshScopes(); // 原worker在owner/追踪状态变化后聚合撤销或重授权，不做每事件Snapshot。
    bool RetainsPause(const ks::cli::behavior_analysis::control::ExecutionGroupMember& member) const;
private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace Ksword::BehaviorAnalysis
