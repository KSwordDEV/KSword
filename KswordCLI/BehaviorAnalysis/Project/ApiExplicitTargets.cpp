#include "ApiExplicitTargets.h"
#include "../../../shared/ApiMonitorCapture.h"
#include "ProjectApiCheckpoint.h"
#include "ApiTransferEvidence.h"
#include "ApiTargetImageSite.h"
#include "../Control/NativeDebugAdmission.h"
#include "../../../shared/ApiTransferHandoffProtocol.h"
#include "../../../shared/evidence/ApiSectionMapReturnFields.h"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>
#include <cstring>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace n = ks::cli::behavior_analysis::control;
namespace detail = n::native_owner_detail;
using Handle = detail::NativeDebugHandle;

// 只以对象已发信号确认退出；等待失败保留原Win32错误，不写成正常退休。
DWORD ReadObservationObjectExit(HANDLE object, bool& exited)
{
    exited = false;
    if (!object) return ERROR_INVALID_HANDLE;
    const DWORD result = WaitForSingleObject(object, 0);
    if (result == WAIT_TIMEOUT) return ERROR_SUCCESS;
    if (result == WAIT_OBJECT_0) { exited = true; return ERROR_SUCCESS; }
    return result == WAIT_FAILED ? GetLastError() : ERROR_INVALID_DATA;
}

// 从真实线程对象读取创建代次；失败保留0，不能将TID拼成强身份。
std::uint64_t ThreadCreation(HANDLE thread)
{
    FILETIME created{}, exited{}, kernel{}, user{};
    return GetThreadTimes(thread, &created, &exited, &kernel, &user) ? detail::FileTime(created) : 0;
}

// 输入原请求，返回是否只授权其真实线程；不从状态中存在TID推断进程范围。
bool OnlyThread(const ApiTargetRequest& request)
{
    return request.kind == ApiTargetKind::Thread ||
        (request.kind == ApiTargetKind::Shellcode && !request.wholeProcess);
}

// 输入TID并核验双创建代次；可将同一次打开的只查询线程转交job，不增加一次OpenThread。
bool ResolveThreadIdentity(std::uint32_t tid, ApiTargetIdentity& identity, std::uint32_t& error, Handle* pinnedThread)
{
    identity = {};
    error = ERROR_SUCCESS;
    Handle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, tid));
    if (!thread)
    {
        error = GetLastError();
        return false;
    }
    const auto pid = GetProcessIdOfThread(thread.Get()); // 所属进程只取实际线程句柄，不接受外部猜测。
    const auto creation = ThreadCreation(thread.Get());
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid));
    const auto processCreation = process ? ks::winapi_monitor::transferProcessCreation(process.Get()) : 0;
    if (!pid || !creation || !processCreation || WaitForSingleObject(thread.Get(), 0) != WAIT_TIMEOUT ||
        WaitForSingleObject(process.Get(), 0) != WAIT_TIMEOUT)
    {
        error = ERROR_INVALID_HANDLE;
        return false;
    }
    identity = {pid, processCreation, tid, creation};
    if (pinnedThread)
    {
        *pinnedThread = std::move(thread);
    }
    return true;
}
}

bool ResolveApiTargetThread(std::uint32_t tid, ApiTargetIdentity& identity, std::uint32_t& error)
{
    return ResolveThreadIdentity(tid, identity, error, nullptr);
}

class ApiExplicitTargets::Impl {
public:
    struct ApiPreparation {
        std::uint32_t sourcePid = 0;
        std::uint64_t sourceSession = 0;
        ks::winapi_monitor::TransferHandoffRequest request; // 真实写前／恢复前请求，不构造成功返回包。
        std::function<bool()> eligible; // 原worker在就绪前复核来源、范围及停止意图。
    };
    struct Job {
        ApiTargetRequest request; // 端侧原始输入，开始后不修改用户字节或目标范围。
        std::optional<KernelThreadAdmission> kernelSource; // 有值仅为真实驱动建线程，不携带API operationId或用户请求授权。
        KernelThreadSource::Eligibility kernelEligibility; // 仅准入完成前复核原来源scope；不因来源自然退出撤销已有效跟踪。
        std::int64_t kernelQueuedQpc = 0, kernelReadyQpc = 0, kernelQpcFrequency = 0; // 原通知、入队、实际Ready分别测时。
        bool discoveryFinished = false; // 已Ready既有线程自然结束后的清退，不伪造来源调用失败。
        ApiTargetState state; // 本次实际进展及强线程/分配结果。
        Handle process; // 已经原准入核验的同一进程对象，贯穿分配、设防与放行。
        std::uint32_t machine = 0; // 原强进程准入的真实架构；WOW64纯观察不进入x64主动写页模式。
        Handle thread; // 仅shellcode新建线程持有终止与一次初始挂起的责任。
        Handle scopeThread; // 既有Thread同次准入保留的query/sync句柄，绝不参与Terminate/Resume。
        std::optional<ApiThreadObservation> apiSource; // 首个正式归档API返回，保留既有job身份与兼容条件。
        std::vector<ApiThreadObservation> apiHistory; // 同一强目的线程的每条已准入迁移来源，共用观察job。
        ApiThreadEligibility apiEligibility;
        std::optional<ApiProcessObservation> apiSectionMapSource; // 映射/已完成写入共用目的进程观察和原恢复账。
        std::vector<ApiPreparation> apiPreparations; // 调用前请求与返回后正式坐标分存，共用唯一目的观察job。
        std::vector<ApiProcessObservation> apiSectionMapHistory; // 保留各触发原包及坐标，展示按真实来源分流。
        ApiProcessEligibility apiSectionMapEligibility;
        std::optional<n::NativeRetirementReceipt> apiObservationRetirement; // 原正常detach回执，保留旧job已结清而非借新owner追认。
        void* allocation = nullptr; // 自有分配；未放行失败才可在确认线程终止后释放。
        bool attached = false; // 本请求实际新建/重开成员，不将既有owner冒充自有清退对象。
        bool pauseOwned = false; // 精确范围追加引入的独立手动暂停责任。
        std::string pauseRequest; // 归还时匹配原暂停票据，不消费用户暂停或其它Admission票据。
        bool addingRange = false; // 已有NX成员的同owner范围追加。
        bool replacing = false; // 仅无断点owner升级，旧owner必须clean后才重开。
        bool scopePrepared = false; // Agent已Ready后先发布精确发送范围，避免附加冻结Agent后才等范围应用。
        bool done = false;
        bool failed = false;
        std::optional<Evidence::JsonValue> failureContext; // 首次失败时原job/owner快照；不补查询或改变准入。
        ApiTargetStage failureStage = ApiTargetStage::Failed;
        ULONGLONG started = 0; // 首次实际推进才开始安装预算；等待同实例前序请求不消耗自己的时限。
        ULONGLONG lastTick = 0; // 暂停/用户hold只扣原循环经过时间，不创建计时器或另一轮查询。
        std::optional<n::SuspendedImageLaunchReceipt> launch; // 仅本次自有映像创建结果，失败可精确终止。
        std::optional<n::NativeImageSite> selectedImage; // 原强进程实际模块/RVA解析结果，与owner独立解析的真实绑定核对。
        std::optional<n::OwnerIdentity> reusedOwner; // 已核验的原集合owner；后续不准换代或改为新附加。
        unsigned launchPhase = 0; // 创建→入口设防→真实入口→原owner清退→最终owner，均在原循环推进。
    };
    n::OwnedExecutionGroup& group; // 原handoff唯一成员集合。
    n::ExecutionGroupResult& current; // 原worker正在使用的实际回读。
    std::string sample; // 原项目writer已经创建的sample，禁止另建采样。
    const std::atomic_bool& cancel;
    std::shared_ptr<ApiTransferControl> control;
    EnsureAgent ensureAgent;
    Allowed allowed;
    Allowed paused;
    Retired retired;
    CloseOwner closeOwner;
    ApiObservationReadmission apiObservationReadmission; // 原Handoff显式停跟已清退、恢复意图仍有效的只读准入门。
    const RootScope rootScope; // 构造时冻结的原根授权，与后续jobs共同组成API范围。
    const bool holdBreakpointExceptions; // 本轮显式策略，只传进程范围站点，不扩线程owner。
    bool rootScopeActive = false; // 普通根保留原观察授权；停跟后锁存失效，恢复须重新核对来源Ready。
    std::shared_ptr<CaptureTargetScope> captureScope; // 同worker身份/授权历史，空指针仍维持API并集。
    using ProcessKey = std::pair<std::uint32_t, std::uint64_t>; // 自动授权的强进程身份。
    using ScopeKey = std::tuple<std::uint32_t, std::uint64_t, std::uint32_t, std::uint64_t>; // 进程或线程授权键。
    struct AutomaticScope {
        std::string sessionId; // 实际执行停点授权时的真实owner会话。
        std::string epoch; // owner代次，不能借下一次重开延续旧授权。
        std::string backendInstanceId; // 原生owner实例身份。
        bool active = true; // 生命周期失效后须新的真实执行停点重新授予，不凭迟到包恢复。
    };
    std::set<ProcessKey> automaticProcesses; // 目标出现即保持受限；安装Agent和范围设防不授予业务范围。
    std::set<ProcessKey> createdProcessObservations; // 真实成功创建及原strict坐标授权的API观察；不依赖native执行资格。
    std::map<ScopeKey, AutomaticScope> automaticScopes; // 只有真实执行停点登记的双强线程。
    std::set<ScopeKey> publishedScopes; // 本处理器已向共享账发布的scope，按全部授权者聚合撤销。
    std::vector<std::unique_ptr<Job>> jobs; // 用户请求或原worker明确提交的typed来源，不从候选图反向创建。
    bool closing = false;

    Impl(n::OwnedExecutionGroup& owner, n::ExecutionGroupResult& result, std::string sampleId,
        const std::atomic_bool& cancellation, std::shared_ptr<ApiTransferControl> input,
        EnsureAgent agent, Allowed eligibility, Allowed pause, Retired oldOwner, RootScope root,
        std::shared_ptr<CaptureTargetScope> scope, ApiObservationReadmission readmission, CloseOwner close, bool holdExceptions)
        : group(owner), current(result), sample(std::move(sampleId)), cancel(cancellation), control(std::move(input)),
          ensureAgent(std::move(agent)), allowed(std::move(eligibility)), paused(std::move(pause)),
          retired(std::move(oldOwner)), closeOwner(std::move(close)), apiObservationReadmission(std::move(readmission)), rootScope(root),
          holdBreakpointExceptions(holdExceptions), rootScopeActive(root.wholeProcess), captureScope(std::move(scope))
    {
        // 根授权由原capture在发布前Pin/Authorize；这里只登记撤销责任，不另开对象或原生owner。
        if (captureScope && rootScope.wholeProcess && rootScope.pid && rootScope.processCreation)
        {
            publishedScopes.insert({rootScope.pid, rootScope.processCreation, 0, 0});
        }
    }

    const n::ExecutionGroupMember* Member(const Job& job) const
    {
        const auto found = std::find_if(current.members.begin(), current.members.end(), [&](const auto& member) {
            return member.site.pid == job.state.target.pid &&
                member.site.creationFileTime == job.state.target.processCreation;
        });
        return found == current.members.end() ? nullptr : &*found;
    }

    // 正式返回可先于下一轮Poll到达；提交入口也先消费已知清退事实，不能误合并到旧Ready。
    bool FinishInactiveObservation(Job& job)
    {
        if (!job.done || job.state.stage != ApiTargetStage::Ready || job.discoveryFinished ||
            (!job.kernelSource && !job.apiSource && !job.apiSectionMapSource && job.apiPreparations.empty())) return false;
        const auto* member = Member(job);
        const bool ownerChanged = member && (member->owner.sampleId != job.state.sampleId ||
            member->owner.sessionId != job.state.sessionId ||
            member->owner.epoch != job.state.epoch || member->owner.backendInstanceId != job.state.backendInstanceId);
        const bool ownerEnded = !member || ownerChanged || member->control.clean || !member->control.attached ||
            member->control.retirement || !member->control.breakpoint ||
            (member->control.breakpoint->state != n::NativeBreakpointState::Armed &&
                member->control.breakpoint->state != n::NativeBreakpointState::Held);
        if (member && !ownerChanged && (member->control.firstRecoveryFailure || member->control.win32Error))
        {
            const auto error = member->control.firstRecoveryFailure ? member->control.firstRecoveryFailure->win32Error :
                member->control.win32Error;
            Fail(job, error); // 原owner故障不能被自然退休写成成功Ready，也不允许后继job自动重试。
            job.done = false;
            job.scopePrepared = false;
            return true;
        }
        bool threadEnded = false, processEnded = false;
        DWORD waitError = ERROR_SUCCESS;
        if (job.kernelSource || job.apiSource || (!job.apiPreparations.empty() && OnlyThread(job.request)))
            waitError = ReadObservationObjectExit(job.scopeThread.Get(), threadEnded);
        if (!waitError && (job.apiSectionMapSource || !job.apiPreparations.empty()))
            waitError = ReadObservationObjectExit(job.process.Get(), processEnded);
        if (waitError)
        {
            Fail(job, waitError);
            job.done = false;
            job.scopePrepared = false;
            return true;
        }
        const bool scopeStopped = captureScope && (job.kernelSource || job.apiSource || job.apiSectionMapSource || !job.apiPreparations.empty()) &&
            !captureScope->ThreadTrackingAllowed(job.state.target.pid, job.state.target.processCreation,
                OnlyThread(job.request) ? job.state.target.tid : 0,
                OnlyThread(job.request) ? job.state.target.threadCreation : 0);
        if (!threadEnded && !processEnded && !ownerEnded &&
            allowed(job.state.target.pid, job.state.target.processCreation) && !scopeStopped) return false;
        job.discoveryFinished = true;
        job.state.active = false;
        job.scopePrepared = false;
        job.done = false;
        job.failureStage = ApiTargetStage::Ready; // 已完成的准入事实保留，清退不回写成调用失败。
        return true;
    }

    // 原worker输入请求当前状态；只有同sample、同强实例、同owner的真实Ready才提供新授权。
    bool ScopeReady(const Job& job) const
    {
        const bool sourceRequiresThread = job.kernelSource || job.apiSource || (!job.apiPreparations.empty() && OnlyThread(job.request));
        if ((sourceRequiresThread || job.apiSectionMapSource || !job.apiPreparations.empty()) && (job.discoveryFinished || !job.process ||
            (sourceRequiresThread && !job.scopeThread) ||
            (job.scopeThread && WaitForSingleObject(job.scopeThread.Get(), 0) != WAIT_TIMEOUT) ||
            WaitForSingleObject(job.process.Get(), 0) != WAIT_TIMEOUT))
            return false; // 线程来源保留双柄；节映射来源只保持真实目的进程柄。
        if (closing || cancel.load() || job.failed || job.state.error || !job.state.active || !job.state.ownerReady || !job.state.agentReady ||
            job.state.sampleId != sample || !job.state.target.pid || !job.state.target.processCreation ||
            job.request.target.pid != job.state.target.pid ||
            job.request.target.processCreation != job.state.target.processCreation) return false;
        const auto* member = Member(job); // 借用原集合最近回读，不额外查询目标或创建owner。
        if (OnlyThread(job.request) && member && member->control.breakpoint &&
            member->control.breakpoint->monitoredTid == job.state.target.tid &&
            member->control.breakpoint->monitoredThreadExited) return false;
        if (job.selectedImage && (!member || !member->control.breakpoint ||
            !ApiTargetImageBindingMatches(*job.selectedImage, *member->control.breakpoint,
                OnlyThread(job.request) ? job.state.target.tid : 0,
                OnlyThread(job.request) ? job.state.target.threadCreation : 0))) return false;
        return member && member->owner.sampleId == sample && member->control.attached && !member->control.clean &&
            !member->control.retirement && member->control.breakpoint &&
            (member->control.breakpoint->state == n::NativeBreakpointState::Armed ||
                member->control.breakpoint->state == n::NativeBreakpointState::Held) &&
            !member->control.firstRecoveryFailure && !member->control.win32Error &&
            member->owner.sessionId == job.state.sessionId && member->owner.epoch == job.state.epoch &&
            member->owner.backendInstanceId == job.state.backendInstanceId &&
            allowed(job.state.target.pid, job.state.target.processCreation);
    }

    // 输入成功登记的自动scope，返回当前原owner是否仍有效；仅读原回执，不逐API查询系统。
    bool AutomaticReady(const ScopeKey& key, const AutomaticScope& scope) const
    {
        const auto [pid, creation, tid, threadCreation] = key;
        if (!scope.active || !tid || !threadCreation || closing || cancel.load() || !allowed(pid, creation)) return false;
        const auto member = std::find_if(current.members.begin(), current.members.end(), [&](const auto& item) {
            return item.site.pid == pid && item.site.creationFileTime == creation;
        }); // 强实例匹配本sample的实际集合成员。
        return member != current.members.end() && member->owner.sampleId == sample && member->control.attached &&
            !member->control.clean && !member->control.firstRecoveryFailure && !member->control.win32Error &&
            !member->control.retirement && member->control.breakpoint &&
            (member->control.breakpoint->state == n::NativeBreakpointState::Armed ||
                member->control.breakpoint->state == n::NativeBreakpointState::Held) &&
            member->owner.sessionId == scope.sessionId && member->owner.epoch == scope.epoch &&
            member->owner.backendInstanceId == scope.backendInstanceId;
    }

    // 输入原job，按原请求语义返回scope键；Process不借状态中的主线程身份变窄。
    ScopeKey KeyFor(const Job& job) const
    {
        return {job.state.target.pid, job.state.target.processCreation,
            OnlyThread(job.request) ? job.state.target.tid : 0,
            OnlyThread(job.request) ? job.state.target.threadCreation : 0};
    }

    // 根的初次观察授权不依赖原生owner；停跟后即使意图恢复，也先保持失效直到重新发布范围。
    bool RootProcessScopeAllowed() const
    {
        return rootScope.wholeProcess && rootScopeActive &&
            allowed(rootScope.pid, rootScope.processCreation);
    }

    // 停跟后的根只借原Agent回调核对来源Ready；根分支仅读现有状态，不打开句柄或创建owner。
    void RestoreRootScope()
    {
        if (!rootScope.wholeProcess || rootScopeActive || !rootScope.pid || !rootScope.processCreation ||
            !allowed(rootScope.pid, rootScope.processCreation) ||
            ensureAgent(rootScope.pid, rootScope.processCreation) != ERROR_SUCCESS)
        {
            return;
        }
        // Authorize沿已有pin从当前时刻重开，不能把停止追踪期间补回旧窗口。
        if (captureScope && !captureScope->Authorize(rootScope.pid, rootScope.processCreation))
        {
            return;
        }
        rootScopeActive = true;
        if (captureScope)
        {
            publishedScopes.insert({rootScope.pid, rootScope.processCreation, 0, 0});
        }
    }

    // 输入scope，返回根、自动Thread或任一实际Ready job是否仍需它；合并相同强身份。
    bool ScopeNeeded(const ScopeKey& key) const
    {
        const auto [pid, creation, tid, threadCreation] = key; // 当前待聚合的强scope身份。
        if (!tid && !threadCreation && !closing && !cancel.load() && allowed(pid, creation) &&
            createdProcessObservations.contains({pid, creation})) return true;
        if (!tid && !threadCreation && rootScope.wholeProcess && rootScope.pid == pid &&
            rootScope.processCreation == creation)
        {
            // 取消和全局关闭保留原capture的最终截止；普通停跟则与其它授权者共同参与撤销判断。
            if (closing || cancel.load() || RootProcessScopeAllowed())
            {
                return true;
            }
        }
        const auto automatic = automaticScopes.find(key);
        if (automatic != automaticScopes.end() && AutomaticReady(automatic->first, automatic->second)) return true;
        return !closing && std::any_of(jobs.begin(), jobs.end(), [&](const auto& job) {
            return KeyFor(*job) == key && (ScopeReady(*job) ||
                (job->scopePrepared && !closing && !cancel.load() && !job->failed && !job->done &&
                    job->state.active && allowed(pid, creation)));
        });
    }

    // 原worker按并集撤销已发布区间，保留共享账历史；根全局关闭由capture负责。
    void RevokeUnusedScopes()
    {
        // API并集同样记录停跟，即使未请求配套来源、没有共享范围账，也不能凭恢复意图直接放宽。
        if (!closing && !cancel.load() && rootScope.wholeProcess &&
            !allowed(rootScope.pid, rootScope.processCreation))
        {
            rootScopeActive = false;
        }
        if (!captureScope) return;
        for (auto scope = publishedScopes.begin(); scope != publishedScopes.end();)
        {
            if (ScopeNeeded(*scope))
            {
                ++scope;
                continue;
            }
            const auto [pid, creation, tid, threadCreation] = *scope; // 仅撤无其它授权者的强scope。
            captureScope->Revoke(pid, creation, tid, threadCreation);
            scope = publishedScopes.erase(scope);
        }
    }

    // Agent已Ready且强实例已核验后准备发送范围；正式归档资格仍由ScopeReady控制。
    bool PublishScope(const Job& job, bool preparing = false)
    {
        if (!captureScope) return true;
        const auto key = KeyFor(job); // 原请求决定进程/线程范围。
        const auto [pid, creation, tid, threadCreation] = key; // 只使用准入已经核验的强身份。
        const auto thread = job.scopeThread ? job.scopeThread.Get() : job.thread.Get(); // 既有Thread与自建线程分开持有。
        if (!captureScope->Pin(job.process.Get(), tid ? thread : nullptr, pid, creation, tid, threadCreation) ||
            !(preparing ? captureScope->PrepareAgentScope(pid, creation, tid, threadCreation) :
                captureScope->Authorize(pid, creation, tid, threadCreation))) return false;
        publishedScopes.insert(key);
        return true;
    }

    // 输入已认证来源的强进程身份；根或原请求出现即为受限范围，排队/失败不能回落为全进程。
    bool HasExplicitScope(std::uint32_t pid, std::uint64_t creation) const
    {
        if (rootScope.pid == pid && rootScope.processCreation == creation) return true;
        if (automaticProcesses.contains({pid, creation})) return true;
        return std::any_of(jobs.begin(), jobs.end(), [&](const auto& job) {
            return job->request.target.pid == pid && job->request.target.processCreation == creation;
        });
    }

    // 输入同一强实例，返回并集中是否已有全进程授权；先检查全部Process授权再考虑线程。
    bool HasProcessScope(std::uint32_t pid, std::uint64_t creation) const
    {
        if (!closing && !cancel.load() && allowed(pid, creation) && createdProcessObservations.contains({pid, creation})) return true;
        if (rootScope.pid == pid && rootScope.processCreation == creation && RootProcessScopeAllowed())
        {
            return true;
        }
        return std::any_of(jobs.begin(), jobs.end(), [&](const auto& job) {
            return job->request.target.pid == pid && job->request.target.processCreation == creation &&
                !OnlyThread(job->request) && ScopeReady(*job);
        });
    }

    void Fail(Job& job, DWORD error)
    {
        if (!job.failureContext && job.apiSource)
        {
            using V = Evidence::JsonValue;
            const auto* member = Member(job);
            const auto* binding = member && member->control.breakpoint ? &*member->control.breakpoint : nullptr;
            job.failureContext = V::makeObject({
                {"stage", V::makeUInt(static_cast<unsigned>(job.state.stage))},
                {"reusedOwner", job.reusedOwner ? V::makeObject({
                    {"sampleId", V::makeString(job.reusedOwner->sampleId)},
                    {"sessionId", V::makeString(job.reusedOwner->sessionId)},
                    {"epoch", V::makeString(job.reusedOwner->epoch)},
                    {"backendInstanceId", V::makeString(job.reusedOwner->backendInstanceId)}}) : V::makeNull()},
                {"member", member ? V::makeObject({
                    {"sampleId", V::makeString(member->owner.sampleId)},
                    {"sessionId", V::makeString(member->owner.sessionId)},
                    {"epoch", V::makeString(member->owner.epoch)},
                    {"backendInstanceId", V::makeString(member->owner.backendInstanceId)},
                    {"attachAccepted", V::makeBool(member->attachAccepted)},
                    {"attached", V::makeBool(member->control.attached)},
                    {"clean", V::makeBool(member->control.clean)},
                    {"retired", V::makeBool(member->control.retirement.has_value())},
                    {"recoveryFailure", V::makeBool(member->control.firstRecoveryFailure.has_value())},
                    {"error", V::makeUInt(member->control.win32Error)},
                    {"binding", binding ? V::makeObject({
                        {"state", V::makeUInt(static_cast<unsigned>(binding->state))},
                        {"requestId", V::makeString(binding->requestId)},
                        {"monitoredTid", V::makeUInt(binding->monitoredTid)},
                        {"monitoredThreadCreation", V::makeString(std::to_string(binding->monitoredThreadCreation))},
                        {"monitoredThreadExited", V::makeBool(binding->monitoredThreadExited)},
                        {"independentImageEntry", V::makeBool(binding->independentImageEntry)},
                        {"observationOnly", V::makeBool(binding->observationOnly)},
                        {"address", V::makeString(std::to_string(binding->address))}}) : V::makeNull()}}) : V::makeNull()}});
        }
        job.failed = true;
        job.state.error = error ? error : ERROR_GEN_FAILURE;
        job.state.active = false;
        job.state.stage = error == ERROR_OPERATION_ABORTED ? ApiTargetStage::Cancelled : ApiTargetStage::Failed;
        job.failureStage = job.state.stage;
        RevokeUnusedScopes(); // 先按全体授权者收紧区间，再执行本job原有失败清退。
        // 自有线程从未执行过才可终止；不终止用户选择的既有进程或既有TID。
        if (job.launch && !job.state.entryHoldReleased && job.process &&
            WaitForSingleObject(job.process.Get(), 0) == WAIT_TIMEOUT)
        {
            if (!TerminateProcess(job.process.Get(), ERROR_OPERATION_ABORTED)) job.state.error = GetLastError();
        }
        else if (job.thread && !job.state.initialSuspendReleased && WaitForSingleObject(job.thread.Get(), 0) == WAIT_TIMEOUT)
        {
            if (!TerminateThread(job.thread.Get(), ERROR_OPERATION_ABORTED)) job.state.error = GetLastError();
        }
        job.state.cleanupComplete = !job.thread || job.state.initialSuspendReleased ||
            WaitForSingleObject(job.thread.Get(), 0) == WAIT_OBJECT_0;
        if (!job.state.cleanupComplete) job.state.stage = ApiTargetStage::CleanupPending;
    }

    bool Resolve(Job& job)
    {
        const auto& request = job.request;
        job.state.target = request.target;
        if (request.kind == ApiTargetKind::Thread)
        {
            ApiTargetIdentity actual;
            std::uint32_t error = 0;
            if (!ResolveThreadIdentity(request.target.tid, actual, error, &job.scopeThread) || actual.pid != request.target.pid ||
                actual.processCreation != request.target.processCreation || actual.threadCreation != request.target.threadCreation)
            {
                Fail(job, error ? error : ERROR_INVALID_HANDLE);
                return false;
            }
        }
        DWORD access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE;
        if (request.kind == ApiTargetKind::Shellcode) access |= PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE;
        job.process.Reset(OpenProcess(access, FALSE, request.target.pid));
        n::NativePauseRequest admission; // 重用原owner同用户/强实例准入，分配注入前先核验。
        admission.pid = request.target.pid;
        admission.processCreationTime = request.target.processCreation;
        admission.explicitlyAuthorized = true;
        admission.disposition = n::NativeTargetDisposition::ResumeAndDetach;
        if (!job.process)
        {
            Fail(job, GetLastError());
            return false;
        }
        // 已归档API/内核来源的普通观察没有执行站点；沿既有WOW64观察准入，不能误用默认AMD64执行门。
        // 用户执行请求、分配/写入及非零站点保持原门槛，实际owner仍独立复核自身观察模式。
        const bool apiObservationOnly = (((job.kernelSource || job.apiSource || !job.apiPreparations.empty()) && request.kind == ApiTargetKind::Thread) ||
            request.kind == ApiTargetKind::Process) && !request.address && !request.bytes && request.modulePath.empty();
        const auto admissionError = detail::CheckAdmission(job.process.Get(), admission, apiObservationOnly, &job.machine);
        const bool ownedCandidate = admissionError.code == ERROR_BUSY && admissionError.stage &&
            std::strcmp(admissionError.stage, "debugger-already-present") == 0 &&
            (apiObservationOnly || (!request.modulePath.empty() &&
                (request.kind == ApiTargetKind::Process || request.kind == ApiTargetKind::Thread)));
        if (admissionError && !ownedCandidate)
        {
            Fail(job, admissionError.code);
            return false;
        }
        job.state.address = request.address;
        job.state.bytes = request.bytes;
        if (!request.modulePath.empty())
        {
            n::NativeImageSite selected;
            if (const auto error = n::ResolveNativeImageSite(job.process.Get(), request.target.pid,
                request.modulePath, request.executionRva, {}, selected))
            {
                Fail(job, error); // 缺模块/错PE/非执行RVA保原错误，不转私有或等待未来装载。
                return false;
            }
            job.selectedImage = selected;
            job.state.address = selected.address;
            job.state.moduleBase = selected.base;
        }
        if (ownedCandidate)
        {
            // 公共准入已经完成身份/同用户/critical/实际架构检查，仅最后debugger门有冲突。
            // 只查询原集合；普通API观察可共用兼容owner，显式映像仍须原Ready请求的同scope证明。
            current = group.QueryWithoutCondition();
            const auto* member = Member(job);
            const bool reusable = member && !closing && !cancel.load() &&
                member->owner.sampleId == sample && !member->control.retirement && !member->control.win32Error &&
                allowed(job.state.target.pid, job.state.target.processCreation) &&
                !paused(job.state.target.pid, job.state.target.processCreation) &&
                (!OnlyThread(request) || (job.scopeThread &&
                    WaitForSingleObject(job.scopeThread.Get(), 0) == WAIT_TIMEOUT &&
                    (apiObservationOnly || !captureScope || captureScope->ThreadAuthorized(job.state.target.pid,
                        job.state.target.processCreation, job.state.target.tid, job.state.target.threadCreation)))) &&
                Bound(job, *member) && (apiObservationOnly || std::any_of(jobs.begin(), jobs.end(), [&](const auto& prior) {
                    return prior.get() != &job && KeyFor(*prior) == KeyFor(job) &&
                        prior->process && WaitForSingleObject(prior->process.Get(), 0) == WAIT_TIMEOUT &&
                        (!OnlyThread(prior->request) || (prior->scopeThread &&
                            WaitForSingleObject(prior->scopeThread.Get(), 0) == WAIT_TIMEOUT)) &&
                        ScopeReady(*prior) && ApiTargetImageOwnerMatches(prior->state, *member, job.state.target, sample);
                }));
            if (!reusable)
            {
                Fail(job, admissionError.code); // 外部debugger/旧owner/不兼容站点仍保原170。
                return false;
            }
            job.reusedOwner = member->owner;
        }
        return true;
    }

    bool CreateUserThread(Job& job)
    {
        // 与既有R3 InjectShellcodeBuffer相同的分配/写入链，但必须CREATE_SUSPENDED并等待原owner。
        const auto& bytes = job.request.shellcode;
        job.allocation = VirtualAllocEx(job.process.Get(), nullptr, bytes.size(), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!job.allocation)
        {
            Fail(job, GetLastError());
            return false;
        }
        SIZE_T written = 0;
        DWORD previous = 0;
        if (!WriteProcessMemory(job.process.Get(), job.allocation, bytes.data(), bytes.size(), &written) || written != bytes.size() ||
            !VirtualProtectEx(job.process.Get(), job.allocation, bytes.size(), PAGE_EXECUTE_READ, &previous) ||
            !FlushInstructionCache(job.process.Get(), job.allocation, bytes.size()))
        {
            Fail(job, GetLastError());
            return false;
        }
        DWORD tid = 0; // 真实新线程编号，随后立即从句柄读取创建FILETIME。
        job.thread.Reset(CreateRemoteThread(job.process.Get(), nullptr, 0,
            reinterpret_cast<LPTHREAD_START_ROUTINE>(job.allocation), nullptr, CREATE_SUSPENDED, &tid));
        if (!job.thread)
        {
            Fail(job, GetLastError());
            return false;
        }
        job.state.target.tid = tid;
        job.state.target.threadCreation = ThreadCreation(job.thread.Get());
        job.state.address = reinterpret_cast<std::uint64_t>(job.allocation);
        job.state.cleanupComplete = false;
        if (!job.state.target.threadCreation)
        {
            Fail(job, ERROR_INVALID_HANDLE);
            return false;
        }
        if (job.request.wholeProcess)
        {
            MEMORY_BASIC_INFORMATION memory{}; // 进程范围使用实际提交的页范围，不把输入长度冒充页长度。
            if (!VirtualQueryEx(job.process.Get(), job.allocation, &memory, sizeof(memory)))
            {
                Fail(job, GetLastError());
                return false;
            }
            job.state.bytes = memory.RegionSize;
        }
        return true;
    }

    // 只处理本请求引入的暂停/新owner清退；失败后的保护恢复仍沿唯一原集合完成。
    void Cleanup(Job& job)
    {
        const auto* member = Member(job);
        if ((job.kernelSource || job.apiSource || job.apiSectionMapSource || !job.apiPreparations.empty()) && job.attached && member && !member->control.clean)
        {
            // 原owner被其它请求升级或共享后，不由发现源撤它；统一Handoff仍保留完整恢复账。
            const auto* binding = member->control.breakpoint ? &*member->control.breakpoint : nullptr;
            const bool sameOwner = member->owner.sessionId == job.state.sessionId &&
                member->owner.epoch == job.state.epoch && member->owner.backendInstanceId == job.state.backendInstanceId;
            const auto shared = std::find_if(jobs.begin(), jobs.end(), [&](const auto& other) {
                return other.get() != &job && other->state.target.pid == job.state.target.pid &&
                    other->state.target.processCreation == job.state.target.processCreation && ScopeReady(*other);
            });
            if (sameOwner && binding && binding->observationOnly && shared != jobs.end() &&
                ((*shared)->kernelSource || (*shared)->apiSource || (*shared)->apiSectionMapSource || !(*shared)->apiPreparations.empty()))
            {
                // 最后一个仍有效的观察job继承同一owner的清退责任；只转责任，不改任何监控范围。
                (*shared)->attached = true;
            }
            if ((!job.state.backendInstanceId.empty() && !sameOwner) || shared != jobs.end() ||
                !binding || !binding->observationOnly) job.attached = false;
        }
        if (!closing && job.attached && member && !member->control.clean)
        {
            const auto owner = member->owner;
            closeOwner(owner); // 原Handoff保留未保存的写停点，后续Poll继续本job的原清退。
            member = Member(job);
        }
        if (job.pauseOwned && member && !member->control.clean && !closing &&
            !paused(job.state.target.pid, job.state.target.processCreation) && member->control.armedPause &&
            member->control.armedPause->request.requestId == job.pauseRequest &&
            member->control.stopReason == n::NativeStopReason::ManualPause && n::OwnedExecutionGroup::CanContinueMember(*member))
        {
            const n::ExecutionGroupSessionEntry entry{member->owner, member->control};
            current = group.Continue(std::span(&entry, 1), false);
            member = Member(job);
        }
        const bool ownerClean = !job.attached || !member || member->control.clean;
        const bool pauseOutstanding = job.pauseOwned && member && !member->control.clean && member->control.armedPause &&
            member->control.armedPause->request.requestId == job.pauseRequest &&
            (member->control.armedPause->state == n::NativeArmedPauseState::Pending ||
                member->control.armedPause->state == n::NativeArmedPauseState::Held);
        const bool threadEnded = !job.thread || job.state.initialSuspendReleased ||
            WaitForSingleObject(job.thread.Get(), 0) == WAIT_OBJECT_0;
        const bool processEnded = !job.launch || job.state.entryHoldReleased || !job.process ||
            WaitForSingleObject(job.process.Get(), 0) == WAIT_OBJECT_0;
        if (job.allocation && job.process && WaitForSingleObject(job.process.Get(), 0) == WAIT_OBJECT_0)
            job.allocation = nullptr; // 原进程对象已终止，其私有地址空间已销毁，无需向失效地址重发释放。
        if (job.allocation && !job.state.initialSuspendReleased && ownerClean && threadEnded)
        {
            if (VirtualFreeEx(job.process.Get(), job.allocation, 0, MEM_RELEASE)) job.allocation = nullptr;
            else job.state.error = GetLastError();
        }
        // 自建映像的主线程退出不等于整个创建对象已退出；未放行失败必须结清原进程句柄。
        job.state.cleanupComplete = ownerClean && !pauseOutstanding && threadEnded && processEnded &&
            (!job.allocation || job.state.initialSuspendReleased);
        // 保存本job原owner的真实正常detach回执；后续owner换代不能令旧成功历史重新占用目标。
        if ((job.kernelSource || job.apiSource || job.apiSectionMapSource || !job.apiPreparations.empty()) && job.discoveryFinished && job.state.cleanupComplete && member && member->control.clean &&
            !member->control.attached && !member->control.pending && !member->control.firstRecoveryFailure &&
            !member->control.win32Error && member->owner.sessionId == job.state.sessionId &&
            member->owner.epoch == job.state.epoch && member->owner.backendInstanceId == job.state.backendInstanceId &&
            member->control.retirement && member->control.retirement->owner == member->owner &&
            member->control.retirement->kind == n::NativeRetirementKind::Detached)
        {
            job.apiObservationRetirement = member->control.retirement;
        }
        if (threadEnded && processEnded) job.state.heldForUser = false;
        job.state.allocationRetained = job.allocation != nullptr;
        job.done = job.state.cleanupComplete;
        job.state.stage = job.done ? job.failureStage : ApiTargetStage::CleanupPending;
    }

    n::ExecutionGroupSite Site(const Job& job) const
    {
        n::ExecutionGroupSite site; // 原请求冻结站点，线程范围严格不使用进程级NX。
        site.retainDebugThreadEntries = !OnlyThread(job.request); // 同一个Handoff writer处理明确进程范围；线程owner仍不扩围。
        site.holdBreakpointExceptions = holdBreakpointExceptions && !OnlyThread(job.request);
        site.pid = job.state.target.pid;
        site.creationFileTime = job.state.target.processCreation;
        site.address = job.state.address;
        site.rangeBytes = job.state.bytes;
        site.observationOnly = !site.address;
        // 只有用户明确选择的普通进程入口承担自身主映像写页；自动线程/节映射来源及冷态创建保持原路径。
        if (site.observationOnly && job.machine == IMAGE_FILE_MACHINE_AMD64 && job.request.modulePath.empty() &&
            job.request.kind == ApiTargetKind::Process && !job.request.controlOnly && !OnlyThread(job.request) &&
            !job.kernelSource && !job.apiSource && !job.apiSectionMapSource && job.apiPreparations.empty() &&
            job.request.target.pid == rootScope.pid && job.request.target.processCreation == rootScope.processCreation) {
            site.imageWritePages = true;
            site.imageWriteProcess = true;
        }
        if (!job.request.modulePath.empty())
        {
            site.observationOnly = false;
            site.address = 0; // 地址只作回读结果；入场必须沿原模块解析而非私有地址入口。
            site.modulePath = job.request.modulePath;
            site.rva = job.request.executionRva;
            site.waitForModule = false;
        }
        if (job.launch && job.request.executionRva)
        {
            site.observationOnly = false;
            site.address = 0;
            site.rangeBytes = 0;
            site.modulePath = job.launch->executable;
            site.rva = job.request.executionRva; // 最终可选站点与内部loader入口分别保留。
        }
        if (OnlyThread(job.request))
        {
            site.monitoredTid = job.state.target.tid;
            site.monitoredThreadCreation = job.state.target.threadCreation;
        }
        return site;
    }

    bool Bound(const Job& job, const n::ExecutionGroupMember& member, DWORD* imageError = nullptr,
        bool requireRetainedOwner = true) const
    {
        if (!member.attachAccepted || !member.control.attached || member.control.clean || member.control.retirement ||
            member.control.firstRecoveryFailure || member.control.win32Error || !member.control.breakpoint) return false;
        const auto& binding = *member.control.breakpoint;
        if (requireRetainedOwner && job.reusedOwner && (member.owner.sampleId != job.reusedOwner->sampleId ||
            member.owner.sessionId != job.reusedOwner->sessionId || member.owner.epoch != job.reusedOwner->epoch ||
            member.owner.backendInstanceId != job.reusedOwner->backendInstanceId || member.control.retirement)) return false;
        if (binding.state != n::NativeBreakpointState::Armed && binding.state != n::NativeBreakpointState::Held) return false;
        const auto site = Site(job);
        // 普通返回的只观察job可借同进程已有owner；不替换用户站点、不改原监测线程或增加NX范围。
        if ((job.kernelSource || job.apiSource || job.apiSectionMapSource || !job.apiPreparations.empty()) && site.observationOnly && !binding.monitoredTid) return true;
        if (binding.monitoredTid != site.monitoredTid || binding.monitoredThreadCreation != site.monitoredThreadCreation ||
            binding.monitoredThreadExited) return false;
        if (site.imageWriteProcess)
            return binding.imageWriteProcess && binding.imageWritePages && !binding.observationOnly &&
                ((!binding.executionRanges.empty() && binding.address) ||
                    (binding.executionRanges.empty() && !binding.imageWriteSelection.empty())); // Empty code watch waits for supported protects.
        if (site.observationOnly) return binding.observationOnly || binding.address != 0;
        if (!site.modulePath.empty())
        {
            n::NativeImageSite resolved;
            // 兼容旧owner前再核当前请求路径的实际模块；只Query原地址属性不能排除同址另一模块。
            // 原LaunchImage同样只读判等，不改写job或声称两次查询之间存在装卸连续性。
            if (const auto error = n::ResolveNativeImageSite(job.process.Get(), job.state.target.pid,
                site.modulePath, site.rva, {}, resolved))
            {
                if (imageError) *imageError = error;
                return false;
            }
            const auto* selected = job.selectedImage ? &*job.selectedImage : &resolved;
            const auto error = n::VerifyNativeImageExecutionSite(job.process.Get(), *selected);
            const bool matches = ApiTargetImageBindingMatches(*selected, binding,
                site.monitoredTid, site.monitoredThreadCreation) &&
                ApiTargetImageBindingMatches(resolved, binding, site.monitoredTid, site.monitoredThreadCreation);
            if (imageError) *imageError = error ? error : matches ? ERROR_SUCCESS : ERROR_INVALID_ADDRESS;
            return matches && !error;
        }
        if (!site.rangeBytes) return binding.address == site.address && !binding.rangeBytes;
        return std::any_of(binding.executionRanges.begin(), binding.executionRanges.end(), [&](const auto& range) {
            return site.address >= range.base && site.address - range.base <= range.bytes &&
                site.rangeBytes <= range.bytes - (site.address - range.base);
        });
    }

    // 原owner正在保存另一个强线程的独立入口时，Query返回该停点的冻结绑定。
    // 仅已核复用的只观察job等待原事件恢复；不把临时线程绑定借给当前目标，不切换owner。
    bool WaitingForReusedObservation(const Job& job, const n::ExecutionGroupMember& member) const
    {
        if (!job.reusedOwner || member.owner != *job.reusedOwner ||
            (!job.kernelSource && !job.apiSource && !job.apiSectionMapSource && job.apiPreparations.empty()) ||
            !Site(job).observationOnly || !member.attachAccepted || !member.control.attached ||
            member.control.clean || member.control.retirement || member.control.firstRecoveryFailure ||
            member.control.win32Error || !member.control.breakpoint) return false;
        const auto& binding = *member.control.breakpoint;
        return binding.independentImageEntry && binding.state == n::NativeBreakpointState::Held &&
            !binding.monitoredThreadExited;
    }

    // 新来源可排在正在正常清退的旧job后面；Poll仍先结旧恢复账，不将新来源合入退出中的job。
    // 已清退的历史还须原Handoff当前恢复窗口；新job在实际重开前再次核验原返回与scope。
    bool ApiObservationCanQueueSuccessor(const Job& job, const ks::winapi_monitor::ApiMonitorEventPacket& packet) const
    {
        if ((!job.kernelSource && !job.apiSource && !job.apiSectionMapSource && job.apiPreparations.empty()) || !job.discoveryFinished || job.failed || job.state.active ||
            job.state.error || !job.state.ownerReady || !job.state.agentReady || job.state.sampleId != sample ||
            job.pauseOwned || job.scopePrepared || job.thread || job.allocation || job.launch ||
            !job.process || ((job.kernelSource || job.apiSource) && !job.scopeThread))
        {
            return false;
        }
        // 只核原query/sync句柄的实际存活，不Open裸PID/TID，也不把线程退出当作可恢复的暂停。
        if ((job.scopeThread && WaitForSingleObject(job.scopeThread.Get(), 0) != WAIT_TIMEOUT) ||
            WaitForSingleObject(job.process.Get(), 0) != WAIT_TIMEOUT)
        {
            return false;
        }
        if (!job.done) return job.failureStage == ApiTargetStage::Ready;
        if (job.state.stage != ApiTargetStage::Ready || !job.state.cleanupComplete) return false;
        const auto* member = Member(job); // 借原集合当前回执，兼容范围和原owner身份必须同时保持。
        if (!member || member->owner.sampleId != sample || member->control.win32Error) return false;
        const bool sameOwner = member->owner.sessionId == job.state.sessionId && member->owner.epoch == job.state.epoch &&
            member->owner.backendInstanceId == job.state.backendInstanceId; // 同代共享与已存原detach历史分别核验。
        if (!sameOwner && !job.apiObservationRetirement) return false;
        if (member->control.clean) return ApiObservationCanReopen(*member, packet);
        return (!sameOwner || !job.attached) && Bound(job, *member, nullptr, false);
    }

    // 输入原集合clean成员；仅明确正常detach、无未恢复停点且Handoff允许新请求时可重开。
    // 不调用owner、不打开对象；目标仍由新job Resolve及每轮原query/sync句柄独立核验。
    bool ApiObservationCanReopen(const n::ExecutionGroupMember& member,
        const ks::winapi_monitor::ApiMonitorEventPacket& packet) const
    {
        const auto& state = member.control; // 原owner真实清退回执，不把clean当作detach来源证明。
        std::uint64_t returnQpc = 0; // 只接受同一正式返回包中的原QPC，不用采集/归档时钟补造。
        if (const auto returned = ReadApiTransferThreadReturn(packet)) returnQpc = returned->returnQpc;
        else
        {
            const auto mapping = Evidence::ReadApiSectionMapEvidence(packet);
            if (mapping.returned && mapping.outcome == Evidence::ApiSectionMapOutcome::Accepted &&
                (mapping.returned->flags & Evidence::ApiSectionMapReturnReturnQpc))
                returnQpc = mapping.returned->returnQpc;
        }
        return !closing && !cancel.load() && member.owner.sampleId == sample && state.clean &&
            !state.attached && !state.pending && !state.firstRecoveryFailure && !state.win32Error &&
            state.retirement && state.retirement->kind == n::NativeRetirementKind::Detached &&
            state.retirement->owner == member.owner && returnQpc && apiObservationReadmission &&
            apiObservationReadmission(member, returnQpc);
    }

    bool ApiObservationCanReopen(const n::ExecutionGroupMember& member, const Job& job) const
    {
        // 合并来源各自保留返回时刻；最早来源早于恢复意图时，不能遮掉后来合法的新返回。
        if (job.apiSource && job.apiEligibility)
            return std::any_of(job.apiHistory.begin(), job.apiHistory.end(), [&](const auto& source) {
                return job.apiEligibility(source) && ApiObservationCanReopen(member, source.packet);
            });
        if (job.apiSectionMapSource && job.apiSectionMapEligibility)
            return std::any_of(job.apiSectionMapHistory.begin(), job.apiSectionMapHistory.end(), [&](const auto& source) {
                return job.apiSectionMapEligibility(source) && ApiObservationCanReopen(member, source.packet);
            });
        return false;
    }

    // 在原集合完成映像入口引导；loader/TLS仍沿原启动语义，入口停点后保留主线程到最终Ready。
    void AdvanceLaunch(Job& job)
    {
        if (closing || cancel.load())
        {
            Fail(job, ERROR_OPERATION_ABORTED);
            return;
        }
        if (job.launchPhase == 0)
        {
            auto path = job.request.executable;
            auto options = job.request.launchOptions;
            options.inheritCooperativeSession = false; // 追加目标同样由显式附加发布配置，不等待合作启用。
            if (job.request.kind == ApiTargetKind::PowerShell)
            {
                if (const auto error = n::PreparePowerShellLaunch(job.request.powerShellCommand, path, options))
                {
                    Fail(job, error);
                    return;
                }
            }
            PROCESS_INFORMATION created{};
            n::SuspendedImageLaunchReceipt receipt;
            const auto error = n::CreateAnalysisImageSuspended(path, options, created, receipt);
            if (error)
            {
                Fail(job, error);
                return;
            }
            job.process.Reset(created.hProcess);
            job.thread.Reset(created.hThread);
            job.launch = receipt; // 从此失败只终止本次创建对象，不按PID重开也不终止既有目标。
            job.state.target = {receipt.pid, receipt.creationFileTime, receipt.initialThreadId, ThreadCreation(job.thread.Get())};
            job.request.target = job.state.target; // 映像创建前没有PID；后续请求统一冻结本次实际强实例。
            job.state.cleanupComplete = false;
            job.state.active = true;
            if (receipt.win32Error || !job.state.target.processCreation || !job.state.target.threadCreation)
            {
                Fail(job, receipt.win32Error ? receipt.win32Error : ERROR_INVALID_HANDLE);
                return;
            }
            n::ExecutionGroupSite site;
            site.pid = receipt.pid;
            site.creationFileTime = receipt.creationFileTime;
            site.modulePath = receipt.executable;
            site.rva = receipt.entryRva;
            site.initialThreadId = receipt.initialThreadId;
            // 内部引导只等待原主线程入口，不是用户的进程级执行监控。
            // loader/系统助手不执行此引导任务；最终Site仍按用户请求单独建立覆盖范围。
            site.monitoredTid = job.state.target.tid;
            site.monitoredThreadCreation = job.state.target.threadCreation;
            site.createdProcessHandle = reinterpret_cast<std::uintptr_t>(job.process.Get());
            if (current.collectionId.empty())
                current = group.Start({site}, true, n::NativeTargetDisposition::ResumeAndDetach, sample, false, true);
            else current = group.AppendMembers({site}, true, current.collectionId);
            if (!current.operation || !current.operation->admitted)
            {
                Fail(job, current.operation && current.operation->win32Error ? current.operation->win32Error : ERROR_INVALID_STATE);
                return;
            }
            job.attached = true;
            job.launchPhase = 1;
            job.state.stage = ApiTargetStage::WaitingOwner;
            return;
        }
        if (!allowed(job.state.target.pid, job.state.target.processCreation))
        {
            Fail(job, ERROR_OPERATION_ABORTED);
            return;
        }
        if (WaitForSingleObject(job.process.Get(), 0) != WAIT_TIMEOUT || GetTickCount64() - job.started > 30000)
        {
            Fail(job, ERROR_TIMEOUT);
            return;
        }
        const auto* member = Member(job);
        if (!member || member->control.firstRecoveryFailure || member->control.win32Error ||
            (job.launchPhase != 3 && member->control.clean))
        {
            Fail(job, member && member->control.win32Error ? member->control.win32Error : ERROR_INVALID_STATE);
            return;
        }
        if (paused(job.state.target.pid, job.state.target.processCreation)) return;
        if (job.launchPhase == 1)
        {
            if (!member->control.breakpoint || !member->control.attached || member->control.clean ||
                member->control.breakpoint->state != n::NativeBreakpointState::Armed ||
                !member->control.breakpoint->enrolledThreads) return;
            if (ResumeThread(job.thread.Get()) == static_cast<DWORD>(-1))
            {
                Fail(job, GetLastError());
                return;
            }
            job.state.bootstrapSuspendReleased = true; // 只启动loader到已武装入口，尚未授予Agent Ready。
            job.launchPhase = 2;
            return;
        }
        if (job.launchPhase == 2)
        {
            if (member->control.status != n::NativeControlStatus::Held || !member->control.pending ||
                member->control.pending->tid != job.state.target.tid || !member->control.breakpointHit ||
                !member->control.breakpoint || member->control.breakpointHit->address != member->control.breakpoint->address) return;
            if (SuspendThread(job.thread.Get()) == static_cast<DWORD>(-1))
            {
                Fail(job, GetLastError());
                return;
            }
            job.launchPhase = 3; // 原入口仍Held时新增一份明确主线程保留，再清退临时DR0 owner。
            const auto owner = member->owner;
            closeOwner(owner);
            return;
        }
        if (job.launchPhase == 3)
        {
            if (!member->control.clean) { closeOwner(member->owner); return; }
            const auto prior = *member;
            const auto site = Site(job); // 用户最终可选断点；空选项是无断点观察owner。
            current = group.ReopenCleanMember(prior.owner, site, current.collectionId);
            if (!current.operation || !current.operation->admitted)
            {
                Fail(job, current.operation && current.operation->win32Error ? current.operation->win32Error : ERROR_INVALID_STATE);
                return;
            }
            retired(prior);
            job.launchPhase = 5;
            job.state.stage = ApiTargetStage::WaitingOwner;
            return;
        }
    }

    void Advance(Job& job)
    {
        if (job.done) return;
        if (job.discoveryFinished) { Cleanup(job); return; } // 自然结束只结原恢复账，不重新安装Agent或重开目标。
        const auto now = GetTickCount64();
        if (!job.lastTick) job.started = job.lastTick = now;
        if (job.state.heldForUser || paused(job.state.target.pid, job.state.target.processCreation))
            job.started += now - job.lastTick;
        job.lastTick = now;
        if (job.failed)
        {
            Cleanup(job);
            return;
        }
        if (closing)
        {
            // Ready只是准入完成，不能替代结束分析后的owner清退确认。
            // BeginClose保留成功结果，此处与失败请求共用原资源账和关闭预算。
            Cleanup(job);
            return;
        }
        const bool launching = job.request.kind == ApiTargetKind::LaunchImage || job.request.kind == ApiTargetKind::PowerShell;
        if (launching && job.launchPhase < 5)
        {
            AdvanceLaunch(job);
            return;
        }
        if (closing || cancel.load() || !allowed(job.request.target.pid, job.request.target.processCreation))
        {
            Fail(job, ERROR_OPERATION_ABORTED);
            Cleanup(job);
            return;
        }
        if (!job.state.heldForUser && !paused(job.request.target.pid, job.request.target.processCreation) &&
            GetTickCount64() - job.started > 30000)
        {
            Fail(job, ERROR_TIMEOUT);
            return;
        }
        if (job.state.stage == ApiTargetStage::Queued)
        {
            job.state.stage = ApiTargetStage::Resolving;
            if (!Resolve(job)) return;
            job.state.active = true;
            job.state.stage = ApiTargetStage::Attaching;
            return;
        }
        bool processEnded = false;
        const DWORD processWaitError = ReadObservationObjectExit(job.process.Get(), processEnded);
        if (processWaitError || processEnded)
        {
            Fail(job, processWaitError ? processWaitError : ERROR_PROCESS_ABORTED);
            return;
        }
        const bool kernelEligible = job.kernelSource && job.kernelEligibility && job.kernelEligibility(job.kernelSource->fact);
        const bool apiEligible = job.apiSource && job.apiEligibility &&
            std::any_of(job.apiHistory.begin(), job.apiHistory.end(), [&](const auto& source) {
                return job.apiEligibility(source);
            });
        const bool preparationEligible = std::any_of(job.apiPreparations.begin(), job.apiPreparations.end(), [](const auto& source) {
            return source.eligible && source.eligible();
        });
        bool threadEnded = false;
        const bool preparedThread = !job.apiPreparations.empty() && OnlyThread(job.request);
        const DWORD threadWaitError = (job.kernelSource || job.apiSource || preparedThread) ?
            ReadObservationObjectExit(job.scopeThread.Get(), threadEnded) : ERROR_SUCCESS;
        if ((job.kernelSource || job.apiSource || preparedThread) &&
            (threadWaitError || threadEnded || (!kernelEligible && !apiEligible && !preparationEligible)))
        {
            Fail(job, threadWaitError ? threadWaitError : ERROR_OPERATION_ABORTED);
            return; // 原目标线程退出，或全部来源撤权后，只清退本job，不恢复/终止既有线程。
        }
        if (job.apiSectionMapSource && (!job.apiSectionMapEligibility || job.apiSectionMapHistory.empty() ||
            std::none_of(job.apiSectionMapHistory.begin(), job.apiSectionMapHistory.end(), [&](const auto& source) {
                return job.apiSectionMapEligibility(source);
            })))
        {
            Fail(job, ERROR_OPERATION_ABORTED);
            return; // 任一仍有效映射来源均可支撑此目的观察；全部撤权后才清退原job。
        }
        if (!job.apiSource && !job.apiSectionMapSource && !job.apiPreparations.empty() && !preparationEligible)
        {
            Fail(job, ERROR_OPERATION_ABORTED);
            return; // 写前来源已失效；不能凭先前Pending继续加载或发布scope。
        }
        if (job.state.stage == ApiTargetStage::Attaching)
        {
            if (job.reusedOwner)
            {
                const auto* owned = Member(job);
                if (!owned || !Bound(job, *owned))
                {
                    if (owned && WaitingForReusedObservation(job, *owned)) return;
                    Fail(job, ERROR_BUSY); // 已核复用请求不能在owner消失/换代后转为新的Attach。
                    return;
                }
            }
            if (job.kernelSource || job.apiSource || job.apiSectionMapSource || !job.apiPreparations.empty())
            {
                const auto* existing = Member(job);
                if (paused(job.state.target.pid, job.state.target.processCreation) ||
                    (existing && !existing->control.clean && !n::CanPauseDataWatchSession(existing->control))) return;
                // 已有真实停点不启动加载helper；等原owner按自己的归档/用户策略继续。
            }
            if (job.request.kind != ApiTargetKind::Shellcode) {
                if (!PublishScope(job, true)) { Fail(job, ERROR_INVALID_HANDLE); return; }
                job.scopePrepared = true;
            }
            // 先让原Agent就绪，再创建自有挂起线程，避免已有NX阻住加载helper造成Ready死锁。
            const auto ready = ensureAgent(job.state.target.pid, job.state.target.processCreation);
            if (ready == ERROR_IO_PENDING) return;
            if (ready)
            {
                Fail(job, ready);
                return;
            }
            job.state.agentReady = true;
            if (job.request.kind == ApiTargetKind::Shellcode && !job.thread && !CreateUserThread(job)) return;
            if (!PublishScope(job, true)) { Fail(job, ERROR_INVALID_HANDLE); return; }
            job.scopePrepared = true;
            if (captureScope && !captureScope->AgentScope(job.state.target.pid, job.state.target.processCreation)->Applied()) return;
            const auto site = Site(job);
            auto* member = Member(job);
            if (member && !member->control.clean && Bound(job, *member))
            {
                job.state.stage = ApiTargetStage::WaitingOwner;
                return;
            }
            if (member && !member->control.clean)
            {
                if (member->control.breakpoint && member->control.breakpoint->observationOnly &&
                    (site.address || (!site.modulePath.empty() &&
                        member->control.breakpoint->monitoredTid == site.monitoredTid &&
                        member->control.breakpoint->monitoredThreadCreation == site.monitoredThreadCreation)))
                {
                    // 无断点显式纳入可升级到真实范围；先清退旧owner，绝不并存第二原生附加。
                    job.replacing = true;
                    const auto owner = member->owner;
                    closeOwner(owner);
                    return;
                }
                if (site.rangeBytes && !site.monitoredTid && member->control.breakpoint &&
                    member->control.breakpoint->rangeBytes && !member->control.breakpoint->monitoredTid)
                {
                    job.addingRange = true;
                    if (!job.pauseOwned && n::CanPauseDataWatchSession(member->control))
                    {
                        const n::ExecutionGroupSessionEntry entry{member->owner, member->control};
                        current = group.Pause(std::span(&entry, 1), false);
                        member = Member(job);
                        if (member && member->control.armedPause &&
                            (member->control.armedPause->state == n::NativeArmedPauseState::Pending ||
                                member->control.armedPause->state == n::NativeArmedPauseState::Held))
                        {
                            job.pauseRequest = member->control.armedPause->request.requestId;
                            job.pauseOwned = !job.pauseRequest.empty();
                        }
                    }
                    if (!member || !n::OwnedExecutionGroup::CanAddRangeMember(*member)) return;
                    const auto stop = member->control;
                    current = group.AddRange(stop, site.address, site.rangeBytes);
                    const auto* updated = Member(job);
                    if (!updated || !Bound(job, *updated))
                    {
                        Fail(job, updated && updated->control.win32Error ? updated->control.win32Error : ERROR_INVALID_STATE);
                        return;
                    }
                    job.state.stage = ApiTargetStage::WaitingOwner;
                    return;
                }
                Fail(job, ERROR_BUSY); // 已有不同线程/单地址绑定不能偷偷扩成进程或替换用户站点。
                return;
            }
            if (member)
            {
                const auto old = *member;
                const bool apiReadmission = site.observationOnly && ApiObservationCanReopen(old, job);
                if ((!job.replacing && !apiReadmission) || old.control.firstRecoveryFailure ||
                    (old.control.retirement && old.control.retirement->kind == n::NativeRetirementKind::ExitEventContinued))
                {
                    Fail(job, ERROR_INVALID_STATE);
                    return;
                }
                current = group.ReopenCleanMember(old.owner, site, current.collectionId);
                if (current.operation && current.operation->admitted) retired(old);
            }
            else if (current.collectionId.empty())
                current = group.Start({site}, true, n::NativeTargetDisposition::ResumeAndDetach, sample, false, true);
            else current = group.AppendMembers({site}, true, current.collectionId);
            if (!current.operation || !current.operation->admitted)
            {
                Fail(job, current.operation && current.operation->win32Error ? current.operation->win32Error : ERROR_INVALID_STATE);
                return;
            }
            job.attached = true;
            job.state.cleanupComplete = false;
            job.state.stage = ApiTargetStage::WaitingOwner;
            return;
        }
        if (job.state.stage == ApiTargetStage::WaitingOwner)
        {
            const auto* member = Member(job);
            if (!member || member->control.clean || member->control.firstRecoveryFailure || member->control.win32Error)
            {
                Fail(job, member && member->control.win32Error ? member->control.win32Error : ERROR_INVALID_STATE);
                return;
            }
            DWORD imageError = ERROR_SUCCESS;
            if (!Bound(job, *member, &imageError))
            {
                if (!imageError && WaitingForReusedObservation(job, *member)) return;
                if (imageError || job.reusedOwner) Fail(job, imageError ? imageError : ERROR_BUSY);
                return;
            }
            job.state.sessionId = member->owner.sessionId;
            job.state.epoch = member->owner.epoch;
            job.state.backendInstanceId = member->owner.backendInstanceId;
            job.state.ownerReady = true;
            if (job.selectedImage)
            {
                job.state.address = job.selectedImage->address;
                job.state.moduleBase = job.selectedImage->base;
            }
            job.state.executionArmed = job.state.address != 0;
            if (job.launch) job.state.executionArmed = job.request.executionRva.has_value();
            if (job.launch)
            {
                if (!PublishScope(job, true)) { Fail(job, ERROR_INVALID_HANDLE); return; }
                job.scopePrepared = true;
                const auto ready = ensureAgent(job.state.target.pid, job.state.target.processCreation);
                if (ready == ERROR_IO_PENDING) return;
                if (ready)
                {
                    Fail(job, ready);
                    return;
                }
                job.state.agentReady = true;
            }
            // 原owner与Agent均已Ready；确认准备范围及其应用修订，首次放行不能等后续drain补记。
            if (!ScopeReady(job)) return;
            if (!PublishScope(job))
            {
                Fail(job, ERROR_INVALID_HANDLE);
                return;
            }
            if (captureScope) {
                captureScope->SyncAgentScopes();
                if (!captureScope->AgentScope(job.state.target.pid, job.state.target.processCreation)->Applied()) return;
            }
            if (job.pauseOwned)
            {
                if (paused(job.state.target.pid, job.state.target.processCreation)) return;
                if (member->control.armedPause && member->control.armedPause->request.requestId == job.pauseRequest &&
                    member->control.stopReason == n::NativeStopReason::ManualPause && n::OwnedExecutionGroup::CanContinueMember(*member))
                {
                    const n::ExecutionGroupSessionEntry entry{member->owner, member->control};
                    current = group.Continue(std::span(&entry, 1), false);
                    return;
                }
                if (member->control.pending) return;
                job.pauseOwned = false;
            }
            if (job.thread && !job.state.initialSuspendReleased)
            {
                if (paused(job.state.target.pid, job.state.target.processCreation)) return;
                job.state.heldForUser = job.request.hold && !control->TargetReleaseRequested(job.request.requestId);
                if (job.state.heldForUser) return; // Ready后保留自有一次挂起，不消费用户全局/成员暂停。
                if (ThreadCreation(job.thread.Get()) != job.state.target.threadCreation ||
                    GetProcessIdOfThread(job.thread.Get()) != job.state.target.pid)
                {
                    Fail(job, ERROR_INVALID_HANDLE);
                    return;
                }
                const auto previous = ResumeThread(job.thread.Get()); // 只归还本次CREATE_SUSPENDED的一次，不循环恢复外部挂起。
                if (previous == static_cast<DWORD>(-1))
                {
                    Fail(job, GetLastError());
                    return;
                }
                job.state.initialSuspendReleased = true;
                job.state.allocationRetained = job.allocation != nullptr;
                if (job.launch) job.state.entryHoldReleased = true;
            }
            job.state.cleanupComplete = true; // 本次创建挂起已归还，后续恢复责任仍由原成员账持有。
            job.state.stage = ApiTargetStage::Ready;
            if (job.kernelSource && !job.kernelReadyQpc)
            {
                LARGE_INTEGER qpc{}; // 原线程job真正Ready时刻；不是入队、Agent存在或执行完成。
                if (QueryPerformanceCounter(&qpc)) job.kernelReadyQpc = qpc.QuadPart;
            }
            job.done = true;
        }
    }
};

ApiExplicitTargets::ApiExplicitTargets(n::OwnedExecutionGroup& group, n::ExecutionGroupResult& current,
    std::string sample, const std::atomic_bool& cancel, std::shared_ptr<ApiTransferControl> control,
    EnsureAgent ensureAgent, Allowed allowed, Allowed paused, Retired retired, RootScope rootScope,
    std::shared_ptr<CaptureTargetScope> captureScope, ApiObservationReadmission apiObservationReadmission,
    CloseOwner closeOwner, bool holdBreakpointExceptions)
    : impl_(std::make_unique<Impl>(group, current, std::move(sample), cancel, std::move(control),
        std::move(ensureAgent), std::move(allowed), std::move(paused), std::move(retired), rootScope,
        std::move(captureScope), std::move(apiObservationReadmission), std::move(closeOwner), holdBreakpointExceptions)) {}

ApiExplicitTargets::~ApiExplicitTargets() = default; // 原handoff Close先处理自有线程，再统一group.Close。

// 原worker明确授权的typed驱动来源；先保存原生坐标，再复核来源双强身份和本sample原范围。
DWORD ApiExplicitTargets::SubmitKernelThread(const KernelThreadAdmission& source,
    KernelThreadSource::Eligibility eligibility)
{
    auto& self = *impl_;
    const auto& f = source.fact; // 原回调事实，不允许调用方改为API请求包。
    if (self.closing || self.cancel.load()) return ERROR_OPERATION_ABORTED;
    if (source.source.version != KSWORD_ARK_THREAD_NOTIFY_VERSION ||
        source.source.state != KSWORD_ARK_THREAD_NOTIFY_READY ||
        f.operation != KSWORD_ARK_THREAD_NOTIFY_CREATE || f.sourcePid == f.targetPid ||
        f.sourcePid <= 4 || f.targetPid <= 4 || !f.sourceTid || !f.targetTid ||
        f.flags != (KSWORD_ARK_THREAD_NOTIFY_SOURCE_STRONG | KSWORD_ARK_THREAD_NOTIFY_TARGET_STRONG) ||
        f.sourceStatus || f.targetStatus || !f.sourceProcessCreation || !f.sourceThreadCreation ||
        !f.targetProcessCreation || !f.targetThreadCreation || !f.sequence ||
        f.sequence <= source.source.requestedAfter || f.sequence > source.source.nextSequence ||
        !source.evidence.segmentOrdinal || !source.evidence.rawSequence || !source.evidence.inlineOffset ||
        source.evidence.prefixSha256.size() != 64 || !eligibility || !eligibility(f)) return ERROR_ACCESS_DENIED;
    // 先核全部原事实身份及归档坐标；目标历史不能遮住同一epoch/sequence的正文矛盾。
    for (const auto& job : self.jobs)
    {
        if (!job->kernelSource) continue;
        const auto& prior = *job->kernelSource;
        const bool sameFact = prior.fact.sequence == f.sequence &&
            std::memcmp(prior.source.captureEpoch, source.source.captureEpoch, 16) == 0;
        const bool sameCoordinate = prior.evidence.segmentOrdinal == source.evidence.segmentOrdinal &&
            prior.evidence.rawSequence == source.evidence.rawSequence && prior.evidence.inlineOffset == source.evidence.inlineOffset;
        if (!sameFact && !sameCoordinate) continue;
        if (sameFact && std::memcmp(&prior.fact, &f, sizeof(f)) == 0 &&
            (!sameCoordinate || prior.evidence.prefixSha256 == source.evidence.prefixSha256)) return ERROR_SUCCESS;
        self.Fail(*job, ERROR_INVALID_DATA);
        job->done = false;
        return ERROR_INVALID_DATA;
    }
    for (const auto& job : self.jobs)
    {
        if (job->request.target.pid != f.targetPid || job->request.target.processCreation != f.targetProcessCreation ||
            job->request.target.tid != f.targetTid || job->request.target.threadCreation != f.targetThreadCreation) continue;
        if (self.FinishInactiveObservation(*job)) self.RevokeUnusedScopes();
        if (job->apiSource && !job->kernelSource && !job->failed && !job->discoveryFinished &&
            job->state.stage != ApiTargetStage::CleanupPending &&
            (!job->done || (job->state.stage == ApiTargetStage::Ready && job->state.active)))
        {
            job->kernelSource = source; // 原CREATE与API返回分别保坐标，同一强线程只建立一个观察job。
            job->kernelEligibility = std::move(eligibility);
            LARGE_INTEGER qpc{}, frequency{};
            job->kernelQueuedQpc = QueryPerformanceCounter(&qpc) ? qpc.QuadPart : 0;
            job->kernelQpcFrequency = QueryPerformanceFrequency(&frequency) ? frequency.QuadPart : 0;
            if (job->done) job->kernelReadyQpc = job->kernelQueuedQpc; // 此来源加入已有Ready的真实时点。
            return ERROR_SUCCESS;
        }
        return ERROR_ALREADY_EXISTS; // 用户请求、失败/清退job及另一原CREATE均不被新事实覆盖或自动重试。
    }
    auto job = std::make_unique<Impl::Job>(); // 仍由原唯一ExplicitTargets持有恢复责任。
    job->kernelSource = source;
    job->kernelEligibility = std::move(eligibility);
    LARGE_INTEGER qpc{}, frequency{}; // 同系统QPC，不能与CPU精确取指混用。
    job->kernelQueuedQpc = QueryPerformanceCounter(&qpc) ? qpc.QuadPart : 0;
    job->kernelQpcFrequency = QueryPerformanceFrequency(&frequency) ? frequency.QuadPart : 0;
    job->request.kind = ApiTargetKind::Thread; // 仅复用已有只读既有线程准入；绝不走Shellcode/Launch/进程范围。
    job->request.target = {f.targetPid, f.targetProcessCreation, f.targetTid, f.targetThreadCreation};
    job->state.target = job->request.target;
    job->state.sampleId = self.sample;
    self.jobs.push_back(std::move(job)); // requestId保持0；它是驱动原epoch+sequence，不伪造端侧或API流水。
    return ERROR_SUCCESS; // 仅入队；Ready、执行和清退均须后续原回执。
}

// 首次持有控制只消费同原事实准入结果；不在查询中推进、重开或自动Continue任何owner。
DWORD ApiExplicitTargets::KernelThreadAdmissionState(const KSWORD_ARK_THREAD_NOTIFY_FACT& fact) const
{
    if (impl_->closing || impl_->cancel.load()) return ERROR_OPERATION_ABORTED;
    for (const auto& job : impl_->jobs)
    {
        if (!job->kernelSource || std::memcmp(&job->kernelSource->fact, &fact, sizeof(fact)) != 0) continue;
        if (job->failed || job->state.error || job->discoveryFinished)
            return job->state.error ? job->state.error : ERROR_OPERATION_ABORTED;
        return job->done && job->state.stage == ApiTargetStage::Ready && impl_->ScopeReady(*job) ?
            ERROR_SUCCESS : ERROR_IO_PENDING; // Agent、owner和已应用scope都沿原准入定义。
    }
    return ERROR_IO_PENDING; // 原source刚选中但尚未投交，不能提前放行。
}

// 独立呈现真实驱动来源及原线程job；不把观察owner/Agent Ready标成目的执行。
Evidence::JsonValue ApiExplicitTargets::DescribeKernelThreads() const
{
    using V = Evidence::JsonValue;
    Evidence::JsonArray rows;
    for (const auto& job : impl_->jobs)
    {
        if (!job->kernelSource) continue;
        const auto& source = *job->kernelSource; // 冻结原事实和正式坐标。
        const auto& state = job->state; // 原线程准入实际推进结果。
        std::string nativeEpoch;
        constexpr char digits[] = "0123456789abcdef";
        for (const auto byte : source.source.captureEpoch) {
            nativeEpoch += digits[byte >> 4];
            nativeEpoch += digits[byte & 15];
        }
        rows.push_back(V::makeObject({
            {"sourceKind", V::makeString("kswordark-thread-notify")},
            {"nativeEpoch", V::makeString(std::move(nativeEpoch))},
            {"sourcePid", V::makeUInt(source.fact.sourcePid)},
            {"sourceTid", V::makeUInt(source.fact.sourceTid)},
            {"sourceCreation", V::makeString(std::to_string(source.fact.sourceProcessCreation))},
            {"sourceThreadCreation", V::makeString(std::to_string(source.fact.sourceThreadCreation))},
            {"sourceSequence", V::makeString(std::to_string(source.fact.sequence))},
            {"notificationQpc", V::makeString(std::to_string(source.fact.receiveQpc))},
            {"notificationQpcFrequency", V::makeString(std::to_string(source.fact.qpcFrequency))},
            {"queuedQpc", V::makeString(std::to_string(job->kernelQueuedQpc))},
            {"readyQpc", V::makeString(std::to_string(job->kernelReadyQpc))},
            {"qpcFrequency", V::makeString(std::to_string(job->kernelQpcFrequency))},
            {"sourceSegment", V::makeString(std::to_string(source.evidence.segmentOrdinal))},
            {"sourceRawSequence", V::makeString(std::to_string(source.evidence.rawSequence))},
            {"sourceInlineOffset", V::makeString(std::to_string(source.evidence.inlineOffset))},
            {"sourceSha256", V::makeString(source.evidence.prefixSha256)},
            {"pid", V::makeUInt(state.target.pid)}, {"tid", V::makeUInt(state.target.tid)},
            {"processCreation", V::makeString(std::to_string(state.target.processCreation))},
            {"threadCreation", V::makeString(std::to_string(state.target.threadCreation))},
            {"stage", V::makeUInt(static_cast<unsigned>(state.stage))},
            {"active", V::makeBool(state.active)}, {"agentReady", V::makeBool(state.agentReady)},
            {"ownerReady", V::makeBool(state.ownerReady)}, {"executionArmed", V::makeBool(state.executionArmed)},
            {"cleanupComplete", V::makeBool(state.cleanupComplete)}, {"error", V::makeUInt(state.error)},
            {"sessionId", V::makeString(state.sessionId)}, {"epoch", V::makeString(state.epoch)},
            {"backendInstanceId", V::makeString(state.backendInstanceId)},
            {"preExecutionBarrier", V::makeBool(false)}}));
    }
    return V::makeArray(std::move(rows));
}

DWORD ApiExplicitTargets::SubmitApiThread(const ApiThreadObservation& source, ApiThreadEligibility eligibility)
{
    auto& self = *impl_;
    if (self.closing || self.cancel.load()) return ERROR_OPERATION_ABORTED;
    const auto target = ReadApiTransferObservationTarget(source.packet, source.sourceCreation);
    const auto& ref = source.evidence;
    if (!target || ref.projectId.empty() || ref.sampleId != self.sample || ref.sourceId.empty() ||
        ref.sourceEpoch.empty() || !ref.raw || !ref.raw->segmentOrdinal || !ref.raw->sequence ||
        !ref.sourceSequence || !*ref.sourceSequence || !eligibility || !eligibility(source)) return ERROR_ACCESS_DENIED;
    for (const auto& prior : self.jobs)
    {
        for (const auto& earlier : prior->apiHistory)
        {
            if (earlier.evidence != ref) continue;
            if (earlier.sourceCreation == source.sourceCreation &&
                std::memcmp(&earlier.packet, &source.packet, sizeof(source.packet)) == 0) return ERROR_SUCCESS;
            self.Fail(*prior, ERROR_INVALID_DATA);
            prior->done = false; // 同一正式坐标矛盾保首错，仍由原job清退实际资源。
            return ERROR_INVALID_DATA;
        }
    }
    // 先核全部正式坐标幂等/冲突，再判断目标占用；旧目标历史不能遮掉后面的原坐标矛盾。
    for (const auto& prior : self.jobs)
    {
        if (prior->request.target.pid == target->targetPid &&
            prior->request.target.processCreation == target->targetCreationFileTime &&
            prior->request.target.tid == target->targetTid &&
            prior->request.target.threadCreation == target->targetThreadCreationFileTime)
        {
            if (self.FinishInactiveObservation(*prior)) self.RevokeUnusedScopes();
            if ((prior->apiSource || prior->kernelSource || !prior->apiPreparations.empty()) && !prior->failed && !prior->discoveryFinished &&
                prior->state.stage != ApiTargetStage::CleanupPending &&
                (!prior->done || (prior->state.stage == ApiTargetStage::Ready && prior->state.active)))
            {
                if (!prior->apiSource) {
                    prior->apiSource = source;
                    prior->apiEligibility = std::move(eligibility);
                }
                prior->apiHistory.push_back(source); // 一条原目的线程观察承接多条严格归档的触发来源。
                return ERROR_SUCCESS;
            }
            // 已清退的成功观察历史仍保留；只有新坐标可重新走原Resolve/Ready，不复活旧job或重试失败。
            if (self.ApiObservationCanQueueSuccessor(*prior, source.packet)) continue;
            return ERROR_ALREADY_EXISTS;
        }
    }
    auto job = std::make_unique<Impl::Job>();
    job->apiSource = source;
    job->apiHistory.push_back(source);
    job->apiEligibility = std::move(eligibility);
    job->request.kind = ApiTargetKind::Thread;
    job->request.target = {static_cast<std::uint32_t>(target->targetPid), target->targetCreationFileTime,
        static_cast<std::uint32_t>(target->targetTid), target->targetThreadCreationFileTime};
    job->state.target = job->request.target;
    job->state.sampleId = self.sample;
    self.jobs.push_back(std::move(job)); // 地址保持0，requestId保持0；只复用既有Thread观察准入。
    return ERROR_SUCCESS;
}

Evidence::JsonValue ApiExplicitTargets::DescribeApiThreads() const
{
    using V = Evidence::JsonValue;
    Evidence::JsonArray rows;
    for (const auto& job : impl_->jobs)
    {
        const auto& state = job->state;
        for (const auto& source : job->apiHistory)
        {
            const auto& ref = source.evidence;
            rows.push_back(V::makeObject({
            {"sourceKind", V::makeString("api-thread-return")},
            {"sourcePid", V::makeUInt(source.packet.pid)},
            {"sourceCreation", V::makeString(std::to_string(source.sourceCreation))},
            {"sourceTid", V::makeUInt(source.packet.tid)},
            {"sourceSession", V::makeString(std::to_string(source.packet.sessionIdentity))},
            {"operationId", V::makeString(std::to_string(source.packet.operationId))},
            {"projectId", V::makeString(ref.projectId)}, {"sampleId", V::makeString(ref.sampleId)},
            {"sourceId", V::makeString(ref.sourceId)}, {"sourceEpoch", V::makeString(ref.sourceEpoch)},
            {"sourceSequence", V::makeString(std::to_string(*ref.sourceSequence))},
            {"sourceSegment", V::makeString(std::to_string(ref.raw->segmentOrdinal))},
            {"sourceRawSequence", V::makeString(std::to_string(ref.raw->sequence))},
            {"pid", V::makeUInt(state.target.pid)}, {"tid", V::makeUInt(state.target.tid)},
            {"processCreation", V::makeString(std::to_string(state.target.processCreation))},
            {"threadCreation", V::makeString(std::to_string(state.target.threadCreation))},
            {"stage", V::makeUInt(static_cast<unsigned>(state.stage))},
            {"active", V::makeBool(state.active)}, {"agentReady", V::makeBool(state.agentReady)},
            {"ownerReady", V::makeBool(state.ownerReady)}, {"executionArmed", V::makeBool(state.executionArmed)},
            {"cleanupComplete", V::makeBool(state.cleanupComplete)}, {"error", V::makeUInt(state.error)},
            {"sessionId", V::makeString(state.sessionId)}, {"epoch", V::makeString(state.epoch)},
            {"backendInstanceId", V::makeString(state.backendInstanceId)},
            {"preExecutionBarrier", V::makeBool(false)},
            {"admissionFailure", job->failureContext.value_or(V::makeNull())}}));
        }
    }
    return V::makeArray(std::move(rows));
}

DWORD ApiExplicitTargets::SubmitApiProcess(const ApiProcessObservation& source,
    ApiProcessEligibility eligibility)
{
    auto& self = *impl_;
    if (self.closing || self.cancel.load()) return ERROR_OPERATION_ABORTED;
    const auto target = ReadApiProcessObservationTarget(source.packet, source.sourceCreation);
    const auto& ref = source.evidence;
    if (!target || target->pid != source.targetPid || target->creation != source.targetCreation ||
        source.packet.pid == source.targetPid || !source.sourceCreation || !source.targetPid || !source.targetCreation ||
        ref.projectId.empty() || ref.sampleId != self.sample || ref.sourceId.empty() || ref.sourceEpoch.empty() ||
        !ref.raw || !ref.raw->segmentOrdinal || !ref.raw->sequence || !ref.sourceSequence || !*ref.sourceSequence ||
        !eligibility || !eligibility(source)) return ERROR_ACCESS_DENIED;

    for (const auto& prior : self.jobs)
    {
        for (const auto& earlier : prior->apiSectionMapHistory)
        {
            if (earlier.evidence != ref) continue;
            if (earlier.sourceCreation == source.sourceCreation && earlier.targetPid == source.targetPid &&
                earlier.targetCreation == source.targetCreation &&
                std::memcmp(&earlier.packet, &source.packet, sizeof(source.packet)) == 0) return ERROR_SUCCESS;
            self.Fail(*prior, ERROR_INVALID_DATA);
            prior->done = false; // 同一正式坐标矛盾保留首错，并沿原job结清已取得资源。
            return ERROR_INVALID_DATA;
        }
    }
    for (const auto& prior : self.jobs)
    {
        if ((!prior->apiSectionMapSource && prior->apiPreparations.empty()) || OnlyThread(prior->request) ||
            prior->request.target.pid != source.targetPid || prior->request.target.processCreation != source.targetCreation) continue;
        if (self.FinishInactiveObservation(*prior)) self.RevokeUnusedScopes();
        if (!prior->failed && !prior->discoveryFinished && prior->state.stage != ApiTargetStage::CleanupPending &&
            (!prior->done || (prior->state.stage == ApiTargetStage::Ready && prior->state.active)))
        {
            if (!prior->apiSectionMapSource) {
                prior->apiSectionMapSource = source;
                prior->apiSectionMapEligibility = eligibility;
            }
            prior->apiSectionMapHistory.push_back(source); // 同一进程共用观察job，原映射坐标仍逐一可回读。
            return ERROR_SUCCESS;
        }
        if (self.ApiObservationCanQueueSuccessor(*prior, source.packet)) continue;
        return ERROR_ALREADY_EXISTS; // 失败或没有恢复窗口的旧观察保留原结果，不以新job自动重试。
    }

    auto job = std::make_unique<Impl::Job>();
    job->apiSectionMapSource = source;
    job->apiSectionMapHistory.push_back(source);
    job->apiSectionMapEligibility = std::move(eligibility);
    job->request.kind = ApiTargetKind::Process;
    job->request.target = {source.targetPid, source.targetCreation, 0, 0};
    job->state.target = job->request.target;
    job->state.sampleId = self.sample;
    self.jobs.push_back(std::move(job));
    return ERROR_SUCCESS;
}

DWORD ApiExplicitTargets::PrepareApiObservation(std::uint32_t sourcePid, std::uint64_t sourceSession,
    const ks::winapi_monitor::TransferHandoffRequest& request, std::function<bool()> eligibility)
{
    auto& self = *impl_;
    if (self.closing || self.cancel.load()) return ERROR_OPERATION_ABORTED;
    const bool resume = request.kind == static_cast<DWORD>(ks::winapi_monitor::TransferHandoffKind::ThreadResume);
    const bool write = request.kind == static_cast<DWORD>(ks::winapi_monitor::TransferHandoffKind::WriteObservationPrepare);
    if (!sourcePid || !sourceSession || !request.sourceCreation || !request.sourceTid || !request.sourceThreadCreation ||
        !request.operationId || !request.requestedUtc || (!resume && !write) ||
        (write && (request.address || request.targetTid || request.version < 10)) ||
        (resume && (!request.address || !request.targetTid || !request.targetThreadCreation || request.version < 6)) ||
        sourcePid == request.targetPid || !request.targetPid || !request.targetCreation ||
        !eligibility || !eligibility()) return ERROR_ACCESS_DENIED;
    Impl::Job* selected = nullptr;
    for (const auto& job : self.jobs) {
        for (const auto& prior : job->apiPreparations) {
            if (prior.sourcePid != sourcePid || prior.sourceSession != sourceSession ||
                prior.request.sourceCreation != request.sourceCreation || prior.request.operationId != request.operationId) continue;
            if (std::memcmp(&prior.request, &request, sizeof(request)) != 0) return ERROR_INVALID_DATA;
            selected = job.get();
        }
    }
    if (!selected) {
        for (const auto& job : self.jobs) {
            if ((resume ? (!job->apiSource && job->apiPreparations.empty()) :
                    (!job->apiSectionMapSource && job->apiPreparations.empty())) ||
                job->request.target.pid != request.targetPid || job->request.target.processCreation != request.targetCreation ||
                job->request.target.tid != request.targetTid || job->request.target.threadCreation != request.targetThreadCreation) continue;
            selected = job.get();
            break; // 既有失败或清退也返回其原结果，不建立第二会话重试。
        }
        if (!selected) {
            auto job = std::make_unique<Impl::Job>();
            job->request.kind = resume ? ApiTargetKind::Thread : ApiTargetKind::Process;
            job->request.target = {request.targetPid, request.targetCreation, request.targetTid, request.targetThreadCreation};
            job->state.target = job->request.target;
            job->state.sampleId = self.sample;
            selected = job.get();
            self.jobs.push_back(std::move(job));
        }
        selected->apiPreparations.push_back({sourcePid, sourceSession, request, std::move(eligibility)});
    }
    if (self.FinishInactiveObservation(*selected)) self.RevokeUnusedScopes();
    if (selected->failed || selected->state.error) return selected->state.error ? selected->state.error : ERROR_INVALID_STATE;
    if (selected->discoveryFinished || selected->state.stage == ApiTargetStage::CleanupPending) return ERROR_OPERATION_ABORTED;
    if (!selected->done || selected->state.stage != ApiTargetStage::Ready || !self.ScopeReady(*selected)) return ERROR_IO_PENDING;
    const auto scope = self.captureScope ? self.captureScope->AgentScope(request.targetPid, request.targetCreation) : nullptr;
    return scope && scope->Applied() ? ERROR_SUCCESS : ERROR_IO_PENDING;
}

Evidence::JsonValue ApiExplicitTargets::DescribeApiPreparations(ks::winapi_monitor::TransferHandoffKind kind) const
{
    using V = Evidence::JsonValue;
    Evidence::JsonArray rows;
    for (const auto& job : impl_->jobs) for (const auto& source : job->apiPreparations) {
        const auto& r = source.request;
        if (r.kind != static_cast<DWORD>(kind)) continue;
        const auto& s = job->state;
        rows.push_back(V::makeObject({
            {"sourcePid", V::makeUInt(source.sourcePid)}, {"sourceCreation", V::makeString(std::to_string(r.sourceCreation))},
            {"sourceTid", V::makeUInt(r.sourceTid)}, {"sourceThreadCreation", V::makeString(std::to_string(r.sourceThreadCreation))},
            {"sourceSession", V::makeString(std::to_string(source.sourceSession))},
            {"operationId", V::makeString(std::to_string(r.operationId))}, {"requestedUtc", V::makeString(std::to_string(r.requestedUtc))},
            {"targetPid", V::makeUInt(r.targetPid)}, {"targetCreation", V::makeString(std::to_string(r.targetCreation))},
            {"targetTid", V::makeUInt(r.targetTid)}, {"targetThreadCreation", V::makeString(std::to_string(r.targetThreadCreation))},
            {"agentReady", V::makeBool(s.agentReady)}, {"ownerReady", V::makeBool(s.ownerReady)},
            {"active", V::makeBool(s.active)}, {"cleanupComplete", V::makeBool(s.cleanupComplete)}, {"error", V::makeUInt(s.error)},
            {"backendInstanceId", V::makeString(s.backendInstanceId)},
            {"writeCompleted", V::makeBool(false)}, {"executionClaimed", V::makeBool(false)}}));
    }
    return V::makeArray(std::move(rows));
}

DWORD ApiExplicitTargets::ConfirmSectionObservation(std::uint32_t sourcePid, std::uint64_t sourceCreation,
    std::uint32_t sourceTid, std::uint64_t sourceThreadCreation, std::uint64_t sourceSession,
    std::uint64_t operationId, std::uint32_t targetPid, std::uint64_t targetCreation) const
{
    const auto& self = *impl_;
    if (self.closing || self.cancel.load()) return ERROR_OPERATION_ABORTED;
    if (!sourcePid || !sourceCreation || !sourceTid || !sourceThreadCreation || !sourceSession ||
        !operationId || !targetPid || !targetCreation || sourcePid == targetPid) return ERROR_INVALID_PARAMETER;
    for (const auto& job : self.jobs) for (const auto& source : job->apiSectionMapHistory) {
        const auto& packet = source.packet;
        if (packet.pid != sourcePid || source.sourceCreation != sourceCreation || packet.tid != sourceTid ||
            packet.sessionIdentity != sourceSession || packet.operationId != operationId) continue;
        const auto target = ReadApiProcessObservationTarget(packet, sourceCreation);
        if (!target || target->kind != ApiProcessObservationKind::SectionMap || target->pid != targetPid ||
            target->creation != targetCreation || packet.timestamp100ns < sourceThreadCreation)
            return ERROR_INVALID_DATA;
        if (job->state.error || job->failed) return job->state.error ? job->state.error : ERROR_INVALID_STATE;
        if (job->discoveryFinished || job->state.stage == ApiTargetStage::CleanupPending) return ERROR_OPERATION_ABORTED;
        if (!job->done || job->state.stage != ApiTargetStage::Ready || !self.ScopeReady(*job)) return ERROR_IO_PENDING;
        if (!self.captureScope) return ERROR_INVALID_STATE;
        const auto scope = self.captureScope->AgentScope(targetPid, targetCreation);
        return scope && scope->Applied() ? ERROR_SUCCESS : ERROR_IO_PENDING;
    }
    return ERROR_IO_PENDING; // 原成功包仍在原队列或严格归档中；不能以目标曾经Ready提前ACK。
}

Evidence::JsonValue ApiExplicitTargets::DescribeApiProcesses(ApiProcessObservationKind kind) const
{
    using V = Evidence::JsonValue;
    Evidence::JsonArray rows;
    for (const auto& job : impl_->jobs)
    {
        if (!job->apiSectionMapSource) continue;
        const auto& state = job->state;
        for (const auto& source : job->apiSectionMapHistory)
        {
            const auto target = ReadApiProcessObservationTarget(source.packet, source.sourceCreation);
            if (!target || target->kind != kind) continue;
            const auto& ref = source.evidence;
            rows.push_back(V::makeObject({
            {"sourceKind", V::makeString(kind == ApiProcessObservationKind::SectionMap ?
                "api-section-map-return" : "api-memory-write-return")},
            {"sourcePid", V::makeUInt(source.packet.pid)},
            {"sourceCreation", V::makeString(std::to_string(source.sourceCreation))},
            {"sourceTid", V::makeUInt(source.packet.tid)},
            {"sourceSession", V::makeString(std::to_string(source.packet.sessionIdentity))},
            {"operationId", V::makeString(std::to_string(source.packet.operationId))},
            {"projectId", V::makeString(ref.projectId)}, {"sampleId", V::makeString(ref.sampleId)},
            {"sourceId", V::makeString(ref.sourceId)}, {"sourceEpoch", V::makeString(ref.sourceEpoch)},
            {"sourceSequence", V::makeString(std::to_string(*ref.sourceSequence))},
            {"sourceSegment", V::makeString(std::to_string(ref.raw->segmentOrdinal))},
            {"sourceRawSequence", V::makeString(std::to_string(ref.raw->sequence))},
            {"targetPid", V::makeUInt(state.target.pid)},
            {"targetCreation", V::makeString(std::to_string(state.target.processCreation))},
            {"stage", V::makeUInt(static_cast<unsigned>(state.stage))},
            {"active", V::makeBool(state.active)}, {"agentReady", V::makeBool(state.agentReady)},
            {"ownerReady", V::makeBool(state.ownerReady)}, {"executionArmed", V::makeBool(state.executionArmed)},
            {"cleanupComplete", V::makeBool(state.cleanupComplete)}, {"error", V::makeUInt(state.error)},
            {"sessionId", V::makeString(state.sessionId)}, {"epoch", V::makeString(state.epoch)},
            {"backendInstanceId", V::makeString(state.backendInstanceId)},
            {"observationOnly", V::makeBool(true)}, {"executionClaimed", V::makeBool(false)}}));
        }
    }
    return V::makeArray(std::move(rows));
}

void ApiExplicitTargets::AcceptSubmittedRequests()
{
    auto& self = *impl_;
    if (self.control && !self.closing && !self.cancel.load())
    {
        for (auto& request : self.control->TakeTargetRequests())
        {
            auto job = std::make_unique<Impl::Job>();
            job->state.requestId = request.requestId;
            job->state.target = request.target;
            job->state.sampleId = self.sample;
            job->state.modulePath = request.modulePath;
            job->state.executionRva = request.executionRva;
            job->request = std::move(request);
            self.jobs.push_back(std::move(job));
        }
    }
}

std::optional<std::uint64_t> ApiExplicitTargets::PendingProcessObservation(std::uint32_t pid, std::uint64_t creation) const
{
    if (!pid || !creation || impl_->closing || impl_->cancel.load()) return {};
    for (const auto& job : impl_->jobs) {
        if (!job->done && !job->kernelSource && !job->apiSource && !job->apiSectionMapSource && job->apiPreparations.empty() &&
            job->request.kind == ApiTargetKind::Process && !job->request.address && job->request.modulePath.empty() &&
            job->request.target.pid == pid && job->request.target.processCreation == creation)
            return job->request.requestId;
    }
    return {};
}

void ApiExplicitTargets::Poll()
{
    auto& self = *impl_;
    self.RevokeUnusedScopes(); // 在推进新的Ready前先关闭已观察到失效的旧窗口。
    AcceptSubmittedRequests();
    for (auto& job : self.jobs)
    {
        if (job->done && job->state.stage == ApiTargetStage::Ready)
        {
            if (self.FinishInactiveObservation(*job))
            {
                self.RevokeUnusedScopes();
                self.Cleanup(*job);
            }
            const auto* member = self.Member(*job); // Ready历史不跨退出、清退或新owner授权。
            job->state.active = !job->failed && !job->discoveryFinished && !self.closing && !self.cancel.load() && member && !member->control.clean &&
                member->control.attached && !member->control.retirement && !member->control.firstRecoveryFailure &&
                !member->control.win32Error && member->owner.sampleId == job->state.sampleId &&
                member->control.breakpoint && (member->control.breakpoint->state == n::NativeBreakpointState::Armed ||
                    member->control.breakpoint->state == n::NativeBreakpointState::Held) &&
                member->owner.sessionId == job->state.sessionId && member->owner.epoch == job->state.epoch &&
                member->owner.backendInstanceId == job->state.backendInstanceId &&
                self.allowed(job->state.target.pid, job->state.target.processCreation) &&
                (!job->selectedImage || (member->owner.sampleId == job->state.sampleId &&
                    member->owner.sessionId == job->state.sessionId && member->owner.epoch == job->state.epoch &&
                    member->control.attached && !member->control.firstRecoveryFailure && !member->control.win32Error &&
                    (!job->reusedOwner || !member->control.retirement) &&
                    member->control.breakpoint && ApiTargetImageBindingMatches(
                    *job->selectedImage, *member->control.breakpoint,
                    OnlyThread(job->request) ? job->state.target.tid : 0,
                    OnlyThread(job->request) ? job->state.target.threadCreation : 0)));
        }
        else if (!job->done)
        {
            // 同一强实例请求严格串行；不同目标仍可在原循环中独立等待Ready。
            bool reached = false; // 按真实提交顺序串行，不把任意用户requestId数值当队列顺序。
            const bool prior = std::any_of(self.jobs.begin(), self.jobs.end(), [&](const auto& other) {
                if (other.get() == job.get()) reached = true;
                return !reached && !other->done &&
                    other->request.target.pid == job->request.target.pid &&
                    other->request.target.processCreation == job->request.target.processCreation;
            });
            if (!prior) self.Advance(*job);
        }
        if (self.control && !job->kernelSource && !job->apiSource && !job->apiSectionMapSource && job->apiPreparations.empty())
            self.control->PublishTargetState(job->state); // 自动事实不冒端侧SubmitTarget请求。
    }
    RefreshScopes(); // 同scope先合并全体Ready，再决定撤销或重新授权。
}

void ApiExplicitTargets::BeginClose()
{
    auto& self = *impl_;
    if (self.closing) return;
    self.closing = true;
    if (self.control)
    {
        for (const auto& request : self.control->TakeTargetRequests())
        {
            ApiTargetState state; // 尚未消费的请求没有现场副作用，但必须向本轮用户报告取消。
            state.requestId = request.requestId;
            state.target = request.target;
            state.sampleId = self.sample;
            state.modulePath = request.modulePath;
            state.executionRva = request.executionRva;
            state.stage = ApiTargetStage::Cancelled;
            state.error = ERROR_OPERATION_ABORTED;
            self.control->PublishTargetState(std::move(state));
        }
    }
    for (auto& job : self.jobs)
    {
        job->state.active = false;
        if (job->done && job->state.stage == ApiTargetStage::Ready)
        {
            // 已运行目标不再终止；把原成员的实际恢复责任交回统一Close循环。
            // 保存Ready作为最终准入结果，清退完成前以CleanupPending发布。
            job->done = false;
            job->failureStage = ApiTargetStage::Ready;
            job->state.cleanupComplete = false;
            job->state.stage = ApiTargetStage::CleanupPending;
        }
        else if (!job->done && !job->failed) self.Fail(*job, ERROR_OPERATION_ABORTED);
        // 清退开始即撤销端侧资格；已经失败的请求保留首错，下一Poll继续原恢复账。
        if (self.control && !job->kernelSource && !job->apiSource && !job->apiSectionMapSource && job->apiPreparations.empty())
            self.control->PublishTargetState(job->state);
    }
    RefreshScopes(); // 只关闭本处理器失效授权；共享账的root全局Close留给原capture。
}

bool ApiExplicitTargets::HasPending() const
{
    return std::any_of(impl_->jobs.begin(), impl_->jobs.end(), [](const auto& job) { return !job->done; });
}

bool ApiExplicitTargets::Incomplete() const
{
    if (std::any_of(impl_->jobs.begin(), impl_->jobs.end(), [](const auto& job) {
        return job->failed || !job->done || !job->state.cleanupComplete;
    })) return true;
    if (!impl_->control) return false;
    const auto states = impl_->control->ReadTargets(); // 包括结束前仍在原队列、尚未形成Job的已接纳请求。
    return std::any_of(states.begin(), states.end(), [](const auto& state) {
        return state.stage != ApiTargetStage::Ready || state.error || !state.cleanupComplete;
    });
}

bool ApiExplicitTargets::AcceptPacket(const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::uint64_t creation) const
{
    if (!IsCooperativeApiCall(packet)) return true; // 原SessionReady/覆盖/诊断包不受业务线程范围筛选。
    if (impl_->captureScope && impl_->HasExplicitScope(packet.pid, creation))
    {
        // 停跟、取消或线程退出只关闭未来授权，不能把已授权时刻的尾包按当前状态抹掉。
        // 同一账保留原对象与历次窗口，PID/TID复用及停跟期间的包仍被拒绝。
        return impl_->captureScope->EvaluatePacket(packet.pid, creation, packet.tid, packet.timestamp100ns) ==
            CaptureScopeDecision::Accepted;
    }
    // 根Process或任一已就绪Process覆盖所有TID，不受jobs提交顺序及后续线程请求影响。
    if (impl_->HasProcessScope(packet.pid, creation)) return true;
    for (const auto& job : impl_->jobs)
    {
        if (job->request.target.pid != packet.pid || job->request.target.processCreation != creation) continue;
        if (!OnlyThread(job->request) || !impl_->ScopeReady(*job) || !job->state.target.tid ||
            !job->state.target.threadCreation || packet.tid != job->state.target.tid ||
            packet.timestamp100ns < job->state.target.threadCreation) continue;
        // 仅线程授权仍沿原OpenThread核验真实创建代次；多份已就绪线程授权取并集。
        Handle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, packet.tid));
        if (thread && GetProcessIdOfThread(thread.Get()) == packet.pid &&
            ThreadCreation(thread.Get()) == job->state.target.threadCreation) return true;
    }
    return !impl_->HasExplicitScope(packet.pid, creation); // 非显式来源沿原已认证自动接续，不把待Ready根当全进程。
}

bool ApiExplicitTargets::AllowsAutomaticSource(std::uint32_t pid, std::uint64_t creation,
    std::uint32_t tid, std::uint64_t threadCreation, std::uint64_t requestedUtc) const
{
    // 输入由原协议句柄核验的进程/线程强身份；线程授权精确匹配已Ready请求，不升格成Process。
    if (!pid || !creation) return false;
    if (impl_->captureScope && !impl_->captureScope->ThreadHandoffAllowed(pid, creation, tid, threadCreation, requestedUtc)) return false;
    if (impl_->HasProcessScope(pid, creation) || !impl_->HasExplicitScope(pid, creation)) return true;
    if (!tid || !threadCreation) return false; // 旧协议只保留已有Process授权，不扩展线程限定来源。
    const auto automatic = impl_->automaticScopes.find({pid, creation, tid, threadCreation});
    if (automatic != impl_->automaticScopes.end() && impl_->AutomaticReady(automatic->first, automatic->second) &&
        (!impl_->captureScope || impl_->captureScope->ThreadAuthorized(pid, creation, tid, threadCreation))) return true;
    return std::any_of(impl_->jobs.begin(), impl_->jobs.end(), [&](const auto& job) {
        return job->request.target.pid == pid && job->request.target.processCreation == creation &&
            OnlyThread(job->request) && impl_->ScopeReady(*job) &&
            job->state.target.tid == tid && job->state.target.threadCreation == threadCreation;
    });
}

bool ApiExplicitTargets::AuthorizeCreatedProcessObservation(std::uint32_t pid, std::uint64_t creation,
    HANDLE originalProcess)
{
    auto& self = *impl_;
    if (self.closing || self.cancel.load() || !self.captureScope || !self.allowed(pid, creation) ||
        !originalProcess || GetProcessId(originalProcess) != pid ||
        ks::winapi_monitor::transferProcessCreation(originalProcess) != creation ||
        WaitForSingleObject(originalProcess, 0) != WAIT_TIMEOUT) return false;
    const auto inserted = self.createdProcessObservations.emplace(pid, creation).second;
    bool scopeInserted = false;
    try { scopeInserted = self.publishedScopes.emplace(pid, creation, 0, 0).second; }
    catch (...) { if (inserted) self.createdProcessObservations.erase({pid, creation}); throw; }
    if (!self.captureScope->Pin(originalProcess, nullptr, pid, creation) || !self.captureScope->Authorize(pid, creation)) {
        if (inserted) self.createdProcessObservations.erase({pid, creation});
        if (scopeInserted) self.publishedScopes.erase({pid, creation, 0, 0});
        return false;
    }
    return true;
}

void ApiExplicitTargets::RetireCreatedProcessObservation(std::uint32_t pid, std::uint64_t creation)
{
    impl_->createdProcessObservations.erase({pid, creation});
    impl_->RevokeUnusedScopes();
}

void ApiExplicitTargets::RememberAutomaticProcess(std::uint32_t pid, std::uint64_t creation)
{
    if (!pid || !creation || impl_->closing || impl_->cancel.load()) return;
    impl_->automaticProcesses.emplace(pid, creation); // 待准入/失败目标均不能回落成全进程。
}

bool ApiExplicitTargets::AuthorizeAutomaticThread(std::uint32_t pid, std::uint64_t creation,
    std::uint32_t tid, std::uint64_t threadCreation)
{
    auto& self = *impl_;
    const auto member = std::find_if(self.current.members.begin(), self.current.members.end(), [&](const auto& item) {
        return item.site.pid == pid && item.site.creationFileTime == creation;
    }); // 输入已由handoff核验的目标，在同集合再次核对实际owner生命周期。
    if (!tid || !threadCreation || self.closing || self.cancel.load() || !self.allowed(pid, creation) || member == self.current.members.end() ||
        member->owner.sampleId != self.sample || !member->control.attached || member->control.clean ||
        member->control.firstRecoveryFailure || member->control.win32Error) return false;
    if (self.HasProcessScope(pid, creation)) return true; // 保留用户原有根/显式进程授权，不另造冗余线程窗口。
    self.RevokeUnusedScopes(); // 新授权不能延续已失效owner留下的开放区间。
    const Impl::ScopeKey key{pid, creation, tid, threadCreation};
    const auto prior = self.automaticScopes.find(key);
    if (prior != self.automaticScopes.end() && self.AutomaticReady(key, prior->second) &&
        self.captureScope && self.captureScope->ThreadAuthorized(pid, creation, tid, threadCreation)) return true;
    Handle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, tid));
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid));
    if (!thread || !process || GetProcessIdOfThread(thread.Get()) != pid ||
        ThreadCreation(thread.Get()) != threadCreation ||
        ks::winapi_monitor::transferProcessCreation(process.Get()) != creation ||
        WaitForSingleObject(thread.Get(), 0) != WAIT_TIMEOUT || WaitForSingleObject(process.Get(), 0) != WAIT_TIMEOUT) return false;
    if (!self.captureScope || !self.captureScope->ThreadTrackingAllowed(pid, creation, tid, threadCreation) ||
        !self.captureScope->Pin(process.Get(), thread.Get(), pid, creation, tid, threadCreation) ||
        !self.captureScope->Authorize(pid, creation, tid, threadCreation)) return false;
    self.automaticProcesses.emplace(pid, creation);
    self.automaticScopes[key] = {member->owner.sessionId, member->owner.epoch, member->owner.backendInstanceId, true};
    if (self.captureScope)
    {
        self.publishedScopes.insert(key);
    }
    return true;
}

void ApiExplicitTargets::RefreshScopes()
{
    auto& self = *impl_;
    for (auto& [key, scope] : self.automaticScopes)
    {
        if (!self.AutomaticReady(key, scope)) scope.active = false; // 失效后仅下一次真实执行停点可重新授权。
    }
    self.RevokeUnusedScopes();
    if (self.closing || self.cancel.load())
    {
        return;
    }
    self.RestoreRootScope(); // 原来源Ready且仍允许时，从新时刻恢复根Process观察授权。
    if (!self.captureScope)
    {
        return;
    }
    for (auto& job : self.jobs)
    {
        if (self.ScopeReady(*job) && !self.PublishScope(*job))
        {
            self.Fail(*job, ERROR_INVALID_HANDLE);
            job->done = false; // 重新授权失败仍沿原job清退，不给旧Ready历史新增范围。
            if (self.control && !job->kernelSource && !job->apiSource && !job->apiSectionMapSource && job->apiPreparations.empty())
                self.control->PublishTargetState(job->state);
        }
    }
}

bool ApiExplicitTargets::RetainsPause(const n::ExecutionGroupMember& member) const
{
    return std::any_of(impl_->jobs.begin(), impl_->jobs.end(), [&](const auto& job) {
        if (job->done || job->failed || member.site.pid != job->state.target.pid ||
            member.site.creationFileTime != job->state.target.processCreation) return false;
        if (job->launch && (job->launchPhase == 3 ||
            (job->launchPhase == 2 && member.control.status == n::NativeControlStatus::Held &&
                member.control.stopReason == n::NativeStopReason::Breakpoint && member.control.pending &&
                member.control.pending->tid == job->state.target.tid && member.control.breakpointHit &&
                member.control.breakpoint && member.control.breakpointHit->address == member.control.breakpoint->address))) return true;
        if (job->state.heldForUser && job->thread && !job->state.initialSuspendReleased) return true;
        return job->pauseOwned && member.control.armedPause &&
            member.control.armedPause->request.requestId == job->pauseRequest;
    }); // 全局Resume不消费显式追加范围的原暂停票据。
}

} // namespace Ksword::BehaviorAnalysis
