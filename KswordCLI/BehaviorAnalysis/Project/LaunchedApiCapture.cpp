#include "LaunchedApiCapture.h"
#include "../Control/OwnedDataWatchSession.h"
#include "ProjectStorage.h"

#include <algorithm>
#include <stdexcept>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace Native = ks::cli::behavior_analysis::control;
using Json = Evidence::JsonValue;

// 原owner的停止/退役状态随启动事实回传，三端不再把入口失败显示成等待Agent。
Json EntryState(const Native::NativeControlResult& state)
{
    const auto number = [](std::uint64_t value) { return Json::makeString(std::to_string(value)); };
    auto breakpoint = Json::makeNull();
    if (state.breakpoint)
    {
        const auto& bound = *state.breakpoint;
        auto conflict = Json::makeNull();
        if (bound.debugConflict)
        {
            const auto& observed = *bound.debugConflict;
            conflict = Json::makeObject({{"tid", Json::makeUInt(observed.tid)},
                {"creationFileTime", number(observed.creationFileTime)},
                {"dr0", number(observed.addresses[0])}, {"dr1", number(observed.addresses[1])},
                {"dr2", number(observed.addresses[2])}, {"dr3", number(observed.addresses[3])},
                {"dr6", number(observed.dr6)}, {"dr7", number(observed.dr7)}, {"flags", number(observed.flags)}});
        }
        breakpoint = Json::makeObject({{"state", Json::makeUInt(static_cast<unsigned>(bound.state))},
            {"stage", Json::makeString(bound.stage)}, {"error", Json::makeUInt(bound.win32Error)},
            {"address", number(bound.address)}, {"rva", Json::makeUInt(bound.rva)},
            {"enrolledThreads", Json::makeUInt(bound.enrolledThreads)}, {"debugConflict", std::move(conflict)}});
    }
    return Json::makeObject({{"status", Json::makeUInt(static_cast<unsigned>(state.status))},
        {"stage", Json::makeString(state.stage)}, {"error", Json::makeUInt(state.win32Error)},
        {"attached", Json::makeBool(state.attached)}, {"clean", Json::makeBool(state.clean)},
        {"stopReason", Json::makeUInt(static_cast<unsigned>(state.stopReason))},
        {"breakpoint", std::move(breakpoint)},
        {"pendingTid", state.pending ? Json::makeUInt(state.pending->tid) : Json::makeNull()},
        {"pendingEvent", state.pending ? Json::makeUInt(state.pending->eventCode) : Json::makeNull()},
        {"rip", state.registers ? number(state.registers->rip) : Json::makeNull()},
        {"groupState", state.group ? Json::makeUInt(static_cast<unsigned>(state.group->state)) : Json::makeNull()}});
}

// 将Windows时间转换为原生身份使用的无符号100ns时间，不接受日期文本。
std::uint64_t FileTimeValue(const FILETIME& value)
{
    return (static_cast<std::uint64_t>(value.dwHighDateTime) << 32) | value.dwLowDateTime;
}

// 仅将已冻结的本地路径投影成UTF-8；不解析命令行或重新查询目标文件。
std::string ExecutableText(std::wstring_view value)
{
    const auto count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr); // 原路径的UTF-8字节数。
    if (count <= 0)
    {
        return {};
    }
    std::string text(static_cast<std::size_t>(count), '\0'); // 单一JSON文档持有路径副本。
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()),
        text.data(), count, nullptr, nullptr))
    {
        return {};
    }
    return text;
}

// 将显式PowerShell起点转换为同一PE启动请求；编码避免命令引号被外层Windows命令行再次解释。
DWORD ResolvePowerShellRequest(LaunchedApiRequest& request)
{
    if (request.powerShellCommand.empty())
    {
        return ERROR_SUCCESS;
    }
    if (const auto error = Native::PreparePowerShellLaunch(request.powerShellCommand, request.exe, request.launchOptions))
    {
        return error;
    }
    request.optionalRva.reset(); // PowerShell沿系统映像真实入口，不沿用PE模式的RVA草稿。
    return ERROR_SUCCESS;
}

// 同一worker持有原debug会话、精确创建对象和独立主线程挂起；失败清退完成前不交还调用方。
class EntryBootstrap final {
public:
    // 回执和回调均由CaptureLaunchedApi栈持有，整个交接在调用端原worker同步执行。
    EntryBootstrap(LaunchedApiReceipt& receipt, const LaunchedApiLaunchProgress& progress)
        : out_(receipt), progress_(progress)
    {
    }

    // 异常退出仍必须终止本次自有对象并排空owner；不能把未clean局部对象交给析构等待。
    ~EntryBootstrap()
    {
        if (started_ && !finished_)
        {
            Cleanup();
        }
    }

    // 发布已完成事实；显示回调失败不能打断恢复账。回调不访问项目写者。
    void Publish(const char* stage) noexcept
    {
        out_.stage = stage;
        try
        {
            if (progress_)
            {
                progress_(out_);
            }
        }
        catch (...)
        {
            // GUI值回投异常不转移进程、线程及owner责任。
        }
    }

    // 保留首个实际故障，后续清退事实独立报告，不用成功脱离覆盖启动失败原因。
    void Fail(const char* stage, DWORD error) noexcept
    {
        if (!out_.error)
        {
            out_.error = error ? error : ERROR_GEN_FAILURE;
            Publish(stage);
        }
    }

    // 原会话创建并武装入口；等待确切主线程命中后，在OS debug事件仍被持有时额外挂起一次。
    bool Start(const LaunchedApiRequest& request, const std::atomic_bool& cancel)
    {
        if (cancel.load())
        {
            Fail("launched-api-cancelled-before-create", ERROR_CANCELLED);
            return false; // 取消在创建请求前已可见时，不创建任何目标对象。
        }
        started_ = true;
        Publish("launched-api-creating-suspended-image");
        auto launchOptions = request.launchOptions;
        launchOptions.inheritCooperativeSession = false; // 本路径固定走ExplicitAttachment，不继承控制端合作会话。
        state_ = session_.StartSuspendedImage(request.exe, request.optionalRva, {}, {}, launchOptions);
        out_.entryState = EntryState(state_);
        out_.launch = session_.LaunchReceipt();
        process_ = session_.LaunchedProcessHandle(); // 原始CreateProcess对象，不按PID再次打开。
        Publish("launched-api-wait-entry");
        if (!out_.launch || !out_.launch->initialSuspendReleased || !process_)
        {
            Fail("launched-api-create-or-arm", state_.win32Error ? state_.win32Error : ERROR_INVALID_STATE);
            return false;
        }
        FILETIME creation{}, exited{}, kernel{}, user{}; // 从仍保留的创建对象读取实例身份。
        if (!GetProcessTimes(process_, &creation, &exited, &kernel, &user))
        {
            Fail("launched-api-query-process-identity", GetLastError());
            return false;
        }
        if (GetProcessId(process_) != out_.launch->pid || FileTimeValue(creation) != out_.launch->creationFileTime)
        {
            Fail("launched-api-process-identity", ERROR_INVALID_DATA);
            return false;
        }
        out_.identityVerified = true;
        if (request.onProcessCreated)
        {
            if (const auto error = request.onProcessCreated(process_))
            {
                Fail("launched-api-standard-streams", error);
                return false;
            }
        }
        const auto deadline = GetTickCount64() + 30000; // TLS/loader可能耗时，超时只终止本次自有启动。
        while (!cancel.load())
        {
            if (request.onLaunchPoll) request.onLaunchPoll();
            const auto previousStatus = state_.status;
            const auto previousError = state_.win32Error;
            const std::string previousStage = state_.stage;
            state_ = session_.QueryWithoutCondition();
            out_.entryState = EntryState(state_);
            if (ExactEntry())
            {
                out_.entryHeld = true; // 入口命中是独立事实，不等到后续Suspend成功才报告。
                Publish("launched-api-entry-held");
                break;
            }
            // 退役/脱离不能再产生入口命中；完整的其它停止也不会自行变成所需入口。
            // 保留owner的原原因，立即转失败恢复，不等Ready或目标自己退出。
            if (state_.win32Error || !state_.attached || state_.clean ||
                state_.status == Native::NativeControlStatus::Held ||
                (state_.breakpoint && (state_.breakpoint->state == Native::NativeBreakpointState::Retired ||
                    state_.breakpoint->state == Native::NativeBreakpointState::Rejected)))
            {
                Fail(state_.win32Error ? state_.stage : "launched-api-entry-owner-unavailable",
                    state_.win32Error ? state_.win32Error : ERROR_INVALID_STATE);
                return false;
            }
            if (state_.status != previousStatus || state_.win32Error != previousError || state_.stage != previousStage)
                Publish("launched-api-wait-entry");
            const auto processWait = WaitForSingleObject(process_, 0); // 退出、等待失败与启动超时分别保留原生原因。
            const auto waitError = processWait == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
            if (state_.status == Native::NativeControlStatus::Rejected ||
                state_.status == Native::NativeControlStatus::RecoveryRequired ||
                processWait != WAIT_TIMEOUT || GetTickCount64() >= deadline)
            {
                Fail(processWait == WAIT_OBJECT_0 ? "launched-api-target-exited-before-entry" : "launched-api-entry-not-held",
                    state_.win32Error ? state_.win32Error : waitError ? waitError :
                    processWait == WAIT_OBJECT_0 ? ERROR_PROCESS_ABORTED : ERROR_TIMEOUT);
                return false;
            }
            Sleep(10); // 原worker限速回读，不在GUI线程枚举或等待。
        }
        if (cancel.load())
        {
            Fail("launched-api-cancelled", ERROR_CANCELLED);
            return false;
        }
        const auto tid = out_.launch->initialThreadId; // 只接受CREATE_PROCESS核验过的原始主线程。
        const auto frozen = std::find_if(state_.frozenThreads.begin(), state_.frozenThreads.end(), [&](const auto& item) {
            return item.tid == tid && item.identity == state_.responsibility->actualEventThread;
        });
        const auto openedThread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            FALSE, tid); // OpenThread失败返回null，不能当作存储层的有效句柄。
        if (!openedThread)
        {
            Fail("launched-api-open-main-thread", GetLastError());
            return false;
        }
        thread_ = ProjectStorage::Handle(openedThread);
        if (!GetThreadTimes(thread_.get(), &creation, &exited, &kernel, &user))
        {
            Fail("launched-api-query-main-thread-identity", GetLastError());
            return false;
        }
        if (frozen == state_.frozenThreads.end() || !frozen->creationTime ||
            GetProcessIdOfThread(thread_.get()) != out_.launch->pid ||
            FileTimeValue(creation) != frozen->creationTime || WaitForSingleObject(thread_.get(), 0) != WAIT_TIMEOUT)
        {
            Fail("launched-api-main-thread-identity", ERROR_INVALID_DATA);
            return false;
        }
        const auto previous = SuspendThread(thread_.get()); // OS事件不计入显式挂起计数，预期原值0。
        mainHold_ = previous != static_cast<DWORD>(-1); // 即使原计数冲突，本次取得的责任也不能丢失。
        if (!mainHold_ || previous != 0)
        {
            Fail("launched-api-main-suspend-conflict", mainHold_ ? ERROR_INVALID_STATE : GetLastError());
            return false;
        }
        Publish("launched-api-entry-held-main-suspended");
        state_ = session_.Close(); // 原owner先恢复DR0及账本，再脱离；主线程仍持独立一次挂起。
        out_.entryState = EntryState(state_);
        while (!state_.clean || state_.attached)
        {
            if (cancel.load() || state_.status == Native::NativeControlStatus::RecoveryRequired || GetTickCount64() >= deadline)
            {
                Fail("launched-api-bootstrap-detach", state_.win32Error ? state_.win32Error :
                    cancel.load() ? ERROR_CANCELLED : ERROR_TIMEOUT);
                return false;
            }
            Sleep(10);
            state_ = session_.QueryWithoutCondition();
            out_.entryState = EntryState(state_);
        }
        out_.bootstrapClean = true;
        Publish("launched-api-bootstrap-clean-main-suspended");
        return true;
    }

    // 只有原控制器已核验的Ready、会话和有效覆盖全部成立，才归还交接所持的一次主线程挂起。
    bool ResumeMain(std::uint64_t session, std::uint64_t revision,
        const std::optional<ks::winapi_monitor::CaptureStartupProgress>& startup, const std::atomic_bool& cancel,
        bool holdForUser = false)
    {
        if (cancel.load() || !mainHold_ || !out_.bootstrapClean || !session || !revision || !startup ||
            startup->stage != ks::winapi_monitor::CaptureStartupStage::Ready || startup->session != session ||
            startup->coverageRevision != revision || startup->pid != out_.launch->pid ||
            startup->creationFileTime != out_.launch->creationFileTime)
        {
            Fail("launched-api-ready-handoff-rejected", cancel.load() ? ERROR_CANCELLED : ERROR_INVALID_STATE);
            return false;
        }
        out_.agentReadyBeforeMainResume = true;
        out_.launch->apiAgentReady = true; // 仅此真实Ready回调改变API字段，TLS覆盖始终为false。
        Publish("launched-api-agent-ready-main-suspended");
        if (holdForUser)
        {
            out_.mainHeldForUser = true; // 可选保留真实一次挂起，Agent和归档仍可工作。
            Publish("launched-api-ready-user-hold");
            return true;
        }
        if (cancel.load())
        {
            Fail("launched-api-cancelled-before-main-resume", ERROR_CANCELLED);
            return false;
        }
        return ReleaseMain();
    }

    // 原采样回调消费根放行意图；暂停判断和release资格由调用方从同一control读取，不修改其它责任。
    bool ContinueMain(bool paused, bool releaseRequested)
    {
        return !out_.mainHeldForUser || paused || !releaseRequested || ReleaseMain();
    }

    // 本轮独占主线程句柄，继续和正常结束都只归还自己取得的挂起，不循环Resume到零。
    bool ReleaseMain()
    {
        if (!mainHold_)
        {
            return out_.initialMainSuspendReleased;
        }
        const auto previous = ResumeThread(thread_.get()); // 不Resume到零，只归还自己取得的一次。
        if (previous != static_cast<DWORD>(-1) && previous > 0)
        {
            mainHold_ = false;
            out_.initialMainSuspendReleased = true;
            out_.mainHeldForUser = false;
        }
        if (previous != 1)
        {
            Fail("launched-api-main-resume-conflict", previous == static_cast<DWORD>(-1) ? GetLastError() : ERROR_INVALID_STATE);
            return false;
        }
        Publish("launched-api-main-resumed");
        return true;
    }

    // 非Ready、取消或启动失败只终止尚未放行的创建对象；已放行后与追加目标一样恢复并脱离。
    // 清退失败保留worker并重试，绝不局部析构遗留挂起。
    void Cleanup() noexcept
    {
        if (finished_)
        {
            ObserveExit(); // CLI标准流普通EOF可能在owner已清退后才让原创建对象退出。
            return;
        }
        out_.cleanupAttempted = true;
        if (!started_)
        {
            out_.bootstrapClean = true; // 尚未创建启动对象，无owner/挂起责任需要清退。
            out_.cleanupComplete = true;
            finished_ = true;
            if (out_.error)
            {
                Publish(out_.stage);
            }
            return;
        }
        // 结束监控不是用户Continue：所有尚未放行的自有创建对象都必须退出，不能在失败收尾自动Resume。
        bool terminate = !out_.initialMainSuspendReleased;
        if (process_ && WaitForSingleObject(process_, 0) == WAIT_OBJECT_0)
        {
            ObserveExit();
            mainHold_ = false; // 原对象退出已结清挂起，不对退出线程Resume。
        }
        if (!terminate && mainHold_ && !ReleaseMain())
        {
            // previous>1时本方挂起已经归还，不能因外部剩余挂起而终止已经放行的目标。
            terminate = !out_.initialMainSuspendReleased;
        }
        bool firstClose = true; // 首轮先请求原owner恢复，随后才终止精确自有对象。
        while (true)
        {
            try
            {
                if (!out_.launch) out_.launch = session_.LaunchReceipt();
                if (!process_)
                {
                    process_ = session_.LaunchedProcessHandle(); // Start异常时仍只取原owner保留的创建对象。
                }
                if (firstClose)
                {
                    state_ = session_.Close();
                    firstClose = false;
                }
                const bool created = out_.launch && out_.launch->createdSuspended;
                const auto waited = process_ ? WaitForSingleObject(process_, 0) : WAIT_FAILED;
                const bool exited = process_ && waited == WAIT_OBJECT_0;
                if (exited) ObserveExit();
                if (process_ && waited == WAIT_FAILED && !out_.cleanupError) out_.cleanupError = GetLastError();
                if (terminate && process_ && !exited && !out_.terminationSucceeded)
                {
                    out_.terminationRequested = true;
                    if (!TerminateProcess(process_, ERROR_PROCESS_ABORTED))
                    {
                        const auto error = GetLastError();
                        if (!out_.cleanupError) out_.cleanupError = error;
                        Fail("launched-api-termination-pending", error);
                    }
                    else out_.terminationSucceeded = true;
                }
                if (state_.clean && !state_.attached && (!terminate || exited || (!created && !process_)))
                {
                    mainHold_ = false; // 正常路径已Resume；异常路径以精确对象退出结清挂起责任。
                    out_.mainHeldForUser = false;
                    out_.bootstrapClean = true;
                    out_.cleanupComplete = true;
                    finished_ = true;
                    if (!out_.error)
                    {
                        Publish("launched-api-bootstrap-complete"); // 只报告交接已结清，API成功仍看原完整回执。
                    }
                    else
                    {
                        Publish(out_.stage); // 终态重新发布clean事实，保留首错stage。
                    }
                    return;
                }
                state_ = session_.Close();
            }
            catch (...)
            {
                terminate = !out_.initialMainSuspendReleased; // 异常不把结束监控升级为终止已放行进程。
                if (!out_.cleanupError) out_.cleanupError = ERROR_GEN_FAILURE;
                Fail("launched-api-cleanup-pending", ERROR_GEN_FAILURE);
            }
            Sleep(100); // 没有恢复证据就保持原worker活着；循环重试不递归积累栈。
        }
    }

private:
    void ObserveExit() noexcept
    {
        if (!process_ || WaitForSingleObject(process_, 0) != WAIT_OBJECT_0) return;
        out_.processExited = true;
        DWORD code = 0;
        if (GetExitCodeProcess(process_, &code)) { out_.exitCode = code; out_.exitQueryError = ERROR_SUCCESS; }
        else if (!out_.exitQueryError) out_.exitQueryError = GetLastError();
    }

    // 快照必须证明同一请求、精确地址、原主线程与完整OS停止；普通Pause或旧命中不能充当入口。
    bool ExactEntry() const
    {
        return state_.status == Native::NativeControlStatus::Held && state_.attached &&
            state_.pid == out_.launch->pid && state_.processCreationTime == out_.launch->creationFileTime &&
            state_.breakpoint && state_.breakpoint->state == Native::NativeBreakpointState::Held &&
            state_.breakpoint->rva == out_.launch->entryRva &&
            state_.breakpointHit && state_.breakpointHit->requestId == state_.breakpoint->requestId &&
            state_.breakpointHit->address == state_.breakpoint->address && state_.registers &&
            state_.registers->rip == state_.breakpoint->address && state_.pending && state_.pending->ledgerOwned &&
            state_.pending->pid == out_.launch->pid && state_.pending->tid == out_.launch->initialThreadId && state_.responsibility &&
            state_.responsibility->state == Native::EventState::Held &&
            state_.responsibility->event == state_.pending->event && state_.group &&
            !state_.group->historical && state_.group->state == Native::GroupState::HeldComplete &&
            state_.registers->thread == state_.responsibility->actualEventThread &&
            state_.stopReason == Native::NativeStopReason::Breakpoint;
    }

    LaunchedApiReceipt& out_; // 本次原worker的值回执。
    const LaunchedApiLaunchProgress& progress_; // 不持有UI或另一个项目写者。
    Native::OwnedDataWatchSession session_; // 复用原owner及其调试事件恢复账。
    Native::NativeControlResult state_; // 最近一次真实回读。
    HANDLE process_ = nullptr; // session内SuspendedImageLaunch跨Close保留原创建句柄，直到本对象销毁。
    ProjectStorage::Handle thread_; // 经冻结线程创建时间核验后的原始主线程对象。
    bool mainHold_ = false; // 独立于debug owner的一次Suspend责任。
    bool started_ = false; // 区分尚未创建与需要清退的启动。
    bool finished_ = false; // 确认owner清退且挂起责任已经结束。
};
} // namespace

// 所有启动事实由同一文档投影；uint64身份使用无损十进制字符串，不查询现场。
Evidence::JsonValue LaunchedApiProgressJson(const LaunchedApiProgress& progress)
{
    const auto* launch = progress.launch ? &*progress.launch : nullptr; // 失败在创建前时身份保持null。
    return Json::makeObject({
        {"pid", launch ? Json::makeUInt(launch->pid) : Json::makeNull()},
        {"executable", launch ? Json::makeString(ExecutableText(launch->executable)) : Json::makeNull()},
        {"creationFileTime", launch ? Json::makeString(std::to_string(launch->creationFileTime)) : Json::makeNull()},
        {"initialThreadId", launch ? Json::makeUInt(launch->initialThreadId) : Json::makeNull()},
        {"entryRva", launch ? Json::makeUInt(launch->entryRva) : Json::makeNull()},
        {"launchStage", launch ? Json::makeString(launch->stage) : Json::makeNull()},
        {"launchError", launch ? Json::makeUInt(launch->win32Error) : Json::makeNull()},
        {"creationStep", launch ? Json::makeString(launch->creationStep) : Json::makeNull()},
        {"tokenSource", launch ? Json::makeString(launch->tokenSource) : Json::makeNull()},
        {"linkedTokenError", launch && launch->linkedTokenError ? Json::makeUInt(*launch->linkedTokenError) : Json::makeNull()},
        {"threadContextRestoreError", launch && launch->threadContextRestoreError ? Json::makeUInt(*launch->threadContextRestoreError) : Json::makeNull()},
        {"createAsUserError", launch && launch->createAsUserError ? Json::makeUInt(*launch->createAsUserError) : Json::makeNull()},
        {"createWithTokenError", launch && launch->createWithTokenError ? Json::makeUInt(*launch->createWithTokenError) : Json::makeNull()},
        {"createdSuspended", Json::makeBool(launch && launch->createdSuspended)},
        {"ownerAttachedBeforeResume", Json::makeBool(launch && launch->ownerAttachedBeforeResume)},
        {"breakpointArmedBeforeResume", Json::makeBool(launch && launch->breakpointArmedBeforeResume)},
        {"initialSuspendReleased", Json::makeBool(launch && launch->initialSuspendReleased)},
        {"earliestTlsCovered", Json::makeBool(false)},
        {"apiAgentReady", launch && launch->apiAgentReady ? Json::makeBool(*launch->apiAgentReady) : Json::makeNull()},
        {"entryHeld", Json::makeBool(progress.entryHeld)},
        {"agentReadyBeforeMainResume", Json::makeBool(progress.agentReadyBeforeMainResume)},
        {"initialMainSuspendReleased", Json::makeBool(progress.initialMainSuspendReleased)},
        {"mainHeldForUser", Json::makeBool(progress.mainHeldForUser)},
        {"requestedParentPid", launch ? Json::makeUInt(launch->requestedParentPid) : Json::makeNull()},
        {"parentCreationFileTime", launch ? Json::makeString(std::to_string(launch->parentCreationFileTime)) : Json::makeNull()},
        {"administrator", launch ? Json::makeBool(launch->administrator) : Json::makeNull()},
        {"bootstrapClean", Json::makeBool(progress.bootstrapClean)},
        {"identityVerified", Json::makeBool(progress.identityVerified)},
        {"cleanupAttempted", Json::makeBool(progress.cleanupAttempted)},
        {"cleanupComplete", Json::makeBool(progress.cleanupComplete)},
        {"terminationRequested", Json::makeBool(progress.terminationRequested)},
        {"terminationSucceeded", Json::makeBool(progress.terminationSucceeded)},
        {"processExited", Json::makeBool(progress.processExited)},
        {"exitCode", progress.processExited && progress.exitCode ? Json::makeUInt(*progress.exitCode) : Json::makeNull()},
        {"exitQueryError", progress.exitQueryError ? Json::makeUInt(progress.exitQueryError) : Json::makeNull()},
        {"cleanupError", progress.cleanupError ? Json::makeUInt(progress.cleanupError) : Json::makeNull()},
        {"entryState", progress.entryState},
        {"stage", Json::makeString(progress.stage)},
        {"error", Json::makeUInt(progress.error)}
    });
}

// 在原writer线程串行推进入口debug交接和原API采集；全部回调保持现有签名及同步时序。
LaunchedApiReceipt CaptureLaunchedApi(ProjectDocument& document, const LaunchedApiRequest& request,
    const std::atomic_bool& cancel, const CooperativeApiReady& onReady, const CooperativeApiCommitted& onCommitted,
    const CooperativeApiTransferCommitted& onTransfers, const CooperativeApiStartup& onStartup,
    const LaunchedApiLaunchProgress& onLaunchProgress, const CooperativeApiControlPoll& onControl,
    CooperativeApiReceipt* retainedReceipt)
{
    LaunchedApiReceipt out; // 启动、管道和归档结果保持独立。
    EntryBootstrap bootstrap(out, onLaunchProgress); // 析构前必须实际结清入口恢复责任。
    auto control = request.transferControl ? request.transferControl : std::make_shared<ApiTransferControl>(); // 根和追加目标共享本轮意图。
    ApiTargetRequest rootTarget; // 本次显式创建的根沿原集合纳入；固定编号1不授予第二次创建或owner权限。
    rootTarget.requestId = 1;
    const auto publishRootHold = [&] {
        control->PublishBootstrapTarget(rootTarget.requestId, rootTarget.target, out.mainHeldForUser,
            out.initialMainSuspendReleased, out.error);
    }; // 异常收尾同样发布真实挂起结清事实，不让控制目录遗留可释放资格。
    const auto bootstrapFailure = [&](ProjectError error) {
        if (out.launch) out.api.requestedTarget = {out.launch->pid, out.launch->creationFileTime};
        out.api.failureStage = out.stage;
        out.api.failureError = out.error;
        out.api.cancelledBeforeStart = cancel.load() || out.error == ERROR_CANCELLED;
        out.api.capture.cancelled = out.api.cancelledBeforeStart;
        out.api.capture.code = out.api.capture.cancelled ? 6 : 3;
        out.api.capture.cleanupComplete = true; // API控制器尚未启动；创建对象清退仍只看launch。
        out.api.sampleStatus = {error, out.error, out.stage};
    };
    try
    {
        auto effective = request; // 同次调用持有启动参数副本，不修改界面草稿或调用者对象。
        effective.rawOptions = FreezeApiRawCaptureOptions(request.rawOptions); // 创建目标前校验四键并冻结缺省值。
        const auto prepareError = ResolvePowerShellRequest(effective);
        if (prepareError)
        {
            bootstrap.Fail("launched-api-powershell-command", prepareError);
            bootstrap.Cleanup();
            bootstrapFailure(ProjectError::InvalidArgument);
            return out;
        }
        if (!document.Info() || document.Info()->access != ProjectAccess::ReadWrite || request.title.empty() ||
            effective.exe.empty() || (effective.optionalRva && !*effective.optionalRva) ||
            (!request.revisionId.empty() && document.Info()->revisionId != request.revisionId))
        {
            bootstrap.Fail("launched-api-invalid-request", ERROR_INVALID_PARAMETER);
            bootstrap.Cleanup();
            bootstrapFailure(ProjectError::InvalidArgument);
            return out;
        }
        if (!bootstrap.Start(effective, cancel))
        {
            bootstrap.Fail("launched-api-cancelled", ERROR_CANCELLED);
            bootstrap.Cleanup();
            bootstrapFailure(ProjectError::IoError); // API未启动，不能沿用默认成功状态。
            return out;
        }
        std::optional<ks::winapi_monitor::CaptureStartupProgress> startup; // 保存控制器实际Ready阶段用于交接核验。
        const auto initialControlRevision = control->Read().revision; // 兼容旧全局Continue，启动挂起本身不再发布全局Pause。
        if (control->ReadTargetState(rootTarget.requestId))
        {
            bootstrap.Fail("launched-api-root-request-conflict", ERROR_ALREADY_EXISTS);
            bootstrap.Cleanup();
            bootstrapFailure(ProjectError::InvalidArgument);
            return out; // 根请求固定保留1，不能静默换号后让release-target 1指向其它对象。
        }
        rootTarget.kind = ApiTargetKind::Process;
        rootTarget.target.pid = out.launch->pid;
        rootTarget.target.processCreation = out.launch->creationFileTime;
        const auto rootPaused = [&](const ApiTransferControl::Intent& intent) {
            return intent.paused || std::any_of(intent.members.begin(), intent.members.end(), [&](const auto& member) {
                return member.pid == rootTarget.target.pid && member.creationFileTime == rootTarget.target.processCreation && member.paused;
            }); // 根放行只等待自己的成员暂停；其它进程的成员Pause不归本次入口控制。
        };
        out.api = CaptureCooperativeApi(document,
            {out.launch->pid, out.launch->creationFileTime, request.durationMs, request.title, request.revisionId,
                request.captureAgentEtw, ApiCaptureMode::ExplicitAttachment, {}, request.autoTransfer,
                  request.networkTraffic, control, request.preFilter, request.networkAcceptPacket,
                   request.etwAcceptRecord, rootTarget, effective.rawOptions, request.holdBreakpointExceptions,
                   request.captureKernelThreads, request.captureScreenshots}, cancel,
            [&](std::uint64_t session, std::uint64_t revision) {
                if (!bootstrap.ResumeMain(session, revision, startup, cancel,
                    request.holdAtStart || rootPaused(control->Read())))
                {
                    bootstrap.Cleanup();
                    throw std::runtime_error("launched-api-ready-handoff"); // 原采集器捕获后沿既有管道清退。
                }
                publishRootHold(); // initialTarget已由原Ready链提交，此处只关联根挂起，不重新创建目标或owner。
                if (onReady)
                {
                    onReady(session, revision);
                }
            }, onCommitted, onTransfers, [&](const ks::winapi_monitor::CaptureStartupProgress& progress) {
                startup = progress;
                if (onStartup)
                {
                    onStartup(progress);
                }
            }, [&](const CooperativeApiControlProgress& progress) {
                publishRootHold(); // 先交付真实heldForUser，CLI原target-control回调才能核验release-target资格。
                if (onControl)
                {
                    onControl(progress);
                }
                if (progress.closing || progress.originalSourceStopping || cancel.load())
                {
                    if (!out.initialMainSuspendReleased)
                        bootstrap.Fail(out.mainHeldForUser ? "launched-api-user-hold-cancelled" :
                            "launched-api-agent-not-ready", cancel.load() ? ERROR_CANCELLED :
                            out.mainHeldForUser ? ERROR_OPERATION_ABORTED : ERROR_NOT_READY);
                    bootstrap.Cleanup();
                    publishRootHold();
                    return;
                }
                const auto intent = control->Read(); // 消费端可能刚发布新意图，回到原worker后再核对独立暂停责任。
                const auto rootState = control->ReadTargetState(rootTarget.requestId); // 发布意图不等于原执行owner已设防。
                if (out.mainHeldForUser && rootState && rootState->error)
                {
                    bootstrap.Fail("launched-api-root-target-failed", rootState->error);
                    bootstrap.Cleanup();
                    publishRootHold();
                    return;
                }
                const bool rootReady = rootState && rootState->active && rootState->ownerReady &&
                    rootState->agentReady && rootState->stage == ApiTargetStage::Ready;
                const bool releaseRequested = !request.holdAtStart || control->TargetReleaseRequested(rootTarget.requestId) ||
                    intent.revision > initialControlRevision;
                if (!bootstrap.ContinueMain(rootPaused(intent) || !rootReady, releaseRequested))
                {
                    bootstrap.Cleanup();
                    publishRootHold();
                    throw std::runtime_error("launched-api-user-continue");
                }
                publishRootHold();
            }, retainedReceipt); // 直接交给原cooperative采集器，启动前登记；返回投影不能覆盖调用端持久槽。
        if (!out.initialMainSuspendReleased || !out.agentReadyBeforeMainResume || cancel.load())
        {
            bootstrap.Fail(cancel.load() ? "launched-api-cancelled" : "launched-api-agent-not-ready",
                cancel.load() ? ERROR_CANCELLED : ERROR_NOT_READY);
        }
        if (!out.initialMainSuspendReleased) bootstrap.Cleanup(); // 未放行对象先沿原失败清退，不让stdio等待一条仍挂起的主线程。
        if (request.beforeCleanup) request.beforeCleanup();
        bootstrap.Cleanup();
        publishRootHold(); // 失败/停止后的真实归还结果保留到同一control，不能遗留可释放的历史根状态。
    }
    catch (...)
    {
        bootstrap.Fail("launched-api-worker-exception", ERROR_GEN_FAILURE);
        if (!out.initialMainSuspendReleased) bootstrap.Cleanup();
        try { if (request.beforeCleanup) request.beforeCleanup(); } catch (...) {}
        bootstrap.Cleanup();
        publishRootHold();
        out.api.workerException = true;
        if (!out.api.failureStage) {
            out.api.failureStage = "launched-api-worker-exception";
            out.api.failureError = ERROR_GEN_FAILURE;
        }
        out.api.capture.cancelled = out.api.capture.cancelled || cancel.load();
        if (!out.api.capture.code) out.api.capture.code = 3;
        if (out.api.sample.sampleId.empty())
        {
            out.api.sampleStatus = {ProjectError::IoError, out.error, out.stage};
        }
    }
    return out;
}

} // namespace Ksword::BehaviorAnalysis
