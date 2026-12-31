#include "LightExecutionGroupSession.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectApiCheckpoint.h" // make_shared复制原检查点纯值，显式包含完整类型定义。
#include "../../Ui/BackgroundWork.h"
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <thread>

namespace Ksword::Features::BehaviorAnalysis {
namespace {
std::uint64_t NowFileTime()
{
    FILETIME time{};
    ::GetSystemTimeAsFileTime(&time);
    return (std::uint64_t{time.dwHighDateTime} << 32) | time.dwLowDateTime;
}
}

struct LightExecutionGroupSession::Shared {
    std::mutex mutex;
    std::condition_variable changed;
    LightExecutionGroupSnapshot status;
    std::optional<LightExecutionGroupRequest> pending;
    std::weak_ptr<Ui::BackgroundCleanup> retirement;
    std::uint64_t closeRequested = 0, closeTaken = 0, closeConclusions = 0;
    bool released = true;
    bool stopping = false;
    std::atomic_bool apiCancel = false; // 原会话关闭立即取消API；清退仍等原worker串行完成。

    void Publish(execution_native::ExecutionGroupResult result, bool explicitOperation = false,
        const Ksword::BehaviorAnalysis::ExecutionGroupArchiveView* archive = nullptr)
    {
        std::lock_guard lock(mutex);
        status.result = std::move(result);
        if (archive) status.archive = *archive; // 本轮控制及存储值原子发布，不查询另一个writer。
        status.observedFileTime = NowFileTime();
        if (explicitOperation) status.operationFileTime = status.observedFileTime;
        status.diagnostic.clear();
        ++status.revision;
    }

    // 清退登记只发请求并等待本次结论；原生Close仍由原worker执行。
    bool Retire()
    {
        std::unique_lock lock(mutex);
        if (released) return true;
        const auto attempt = ++closeRequested; // 本次显式清退必须等待自己的真实终态或失败，不能消费上轮结论。
        status.closing = true;
        apiCancel.store(true); // 退出登记等待前先通知正在采集的唯一服务。
        changed.notify_all();
        changed.wait(lock, [&] { return released || closeConclusions >= attempt || !status.active; });
        return released;
    }

    void Run()
    {
        std::unique_ptr<execution_native::OwnedExecutionGroup> group;
        std::unique_ptr<Ksword::BehaviorAnalysis::ExecutionGroupArchive> archive; // 每次显式Start新建，clean之前不替换。
        std::uint64_t attemptedClose = 0; // 原worker已消费的显式关闭代次，持续回读不改写操作时间或重复恢复。
        const auto publishObserved = [&](execution_native::ExecutionGroupResult result, bool explicitOperation = false) {
            if (group && archive)
            {
                archive->Observe(*group, result); // 只在正常查询/步进回读使用；调查和关闭不隐式归档。
            }
            Publish(std::move(result), explicitOperation, archive ? &archive->View() : nullptr);
        }; // 原worker同回合发布控制和自动保存回执，没有新增后台执行者。
        for (;;) {
            std::optional<LightExecutionGroupRequest> request;
            bool close = false;
            std::uint64_t closingRevision = 0; // 锁内冻结本轮关闭代次，锁外只操作原集合与原writer。
            {
                std::unique_lock lock(mutex);
                changed.wait_for(lock, std::chrono::milliseconds(250), [&] {
                    return pending.has_value() || closeRequested > closeTaken || (stopping && released);
                });
                if (status.closing && !released) {
                    close = true;
                    closingRevision = closeRequested;
                    closeTaken = closingRevision;
                    pending.reset(); // 清退优先取消未执行草稿，不产生迟到Start或Continue。
                } else if (pending) {
                    request = std::move(pending);
                    pending.reset();
                } else if (stopping && released) {
                    // 已确认clean的集合也只在原worker上析构。
                    group.reset();
                    status.active = false;
                    changed.notify_all();
                    return;
                }
                status.busy = request.has_value() || close || group != nullptr;
            }
            try {
                if (close) {
                    const bool explicitClose = closingRevision > attemptedClose; // 新关闭请求与250ms终态回读分开。
                    const auto result = group ? (explicitClose ? group->Close() : group->QueryWithoutCondition())
                        : execution_native::ExecutionGroupResult{}; // 等待只回读，不隐式重发控制Close。
                    if (explicitClose) {
                        attemptedClose = closingRevision;
                        if (archive) archive->RetryApiCleanup(); // 每次显式关闭仅触发一次原API恢复。
                        if (archive && group) archive->RetryExceptionArchive(*group); // 同一事务显式重试，ACK失败不重复写段。
                    }
                    if (archive && group) archive->DrainExceptionRecords(*group); // 收齐原Close实际生成的最后处置回执。
                    const bool apiClean = !archive || archive->ApiCleanupComplete(); // 后续回合只读取原恢复结果。
                    const bool archiveClean = !archive || archive->ExceptionDrainComplete(); // 独立于原控制clean的异常排空确认。
                    const bool cleanupReady = result.clean && apiClean && archiveClean;
                    if (cleanupReady && archive) archive->Close();
                    const bool clean = cleanupReady && (!archive || !archive->View().writerHeld); // 磁盘失败不得销毁对象或释放lease。
                    Publish(result, explicitClose, archive ? &archive->View() : nullptr);
                    if (clean) group.reset();
                    std::lock_guard lock(mutex);
                    released = clean;
                    status.closedClean = clean;
                    status.canStart = clean;
                    status.closing = !clean;
                    if (clean) closeTaken = closeRequested; // clean覆盖回读期间到达的关闭意图，避免空组被旧代次唤醒忙循环。
                    if (clean || !apiClean || !archiveClean || result.state == execution_native::ExecutionGroupState::RecoveryRequired) {
                        closeConclusions = closingRevision; // Closing/clean=false仍在途，不提前把清退登记判成失败。
                    }
                } else if (request) {
                    switch (request->command) {
                    case LightExecutionGroupCommand::Start: {
                        // 只有显式清退确认后才能替换；部分Start失败不会重建成功owner。
                        if (!group) {
                            group = std::make_unique<execution_native::OwnedExecutionGroup>();
                            archive = std::make_unique<Ksword::BehaviorAnalysis::ExecutionGroupArchive>();
                            if (archive->Prepare(request->projectDirectory, request->openExistingProject, request->autoSaveExecution) && archive->ResolveSites(request->sites))
                            {
                                // 真实sample在附加前创建，全部成员共享身份而不共享调试owner。
                                Publish(group->Start(std::move(request->sites), request->authorized,
                                    execution_native::NativeTargetDisposition::ResumeAndDetach, archive->View().sampleId,
                                    request->holdPeersOnHit),
                                    true, &archive->View());
                            }
                            else
                            {
                                Publish(group->QueryWithoutCondition(), true, &archive->View());
                            }
                        }
                        break;
                    }
                    case LightExecutionGroupCommand::Query:
                        if (group) publishObserved(group->Query());
                        break;
                    case LightExecutionGroupCommand::AppendMembers:
                        if (group && archive)
                        {
                            Publish(archive->AppendMembers(*group, std::move(request->sites), request->authorized,
                                request->collectionId), true, &archive->View()); // 原writer和采样，旧成员不重启。
                        }
                        break;
                    case LightExecutionGroupCommand::Continue:
                        // 保留Held与已运行成员的原owner/control，原group整批核对后决定实际释放。
                        if (group) Publish(group->Continue(request->sessions, request->all), true);
                        break;
                    case LightExecutionGroupCommand::Pause:
                        // 原group核对整批owner/PIDcreation，已Held成员原样进入already-held回执。
                        if (group) Publish(group->Pause(request->sessions, request->all), true);
                        break;
                    case LightExecutionGroupCommand::Step:
                        if (group && request->stops.size() == 1)
                            publishObserved(group->Step(request->stops.front(), request->stepMode), true);
                        break;
                    case LightExecutionGroupCommand::CancelStep:
                        if (group && request->stops.size() == 1)
                            publishObserved(group->CancelStep(request->stops.front()), true);
                        break;
                    case LightExecutionGroupCommand::AddRange:
                        // 只调用原集合、原成员；追加不Continue，也不创建新的调试owner。
                        if (group && request->stops.size() == 1)
                            Publish(group->AddRange(request->stops.front(), request->address, request->bytes), true);
                        break;
                    case LightExecutionGroupCommand::SaveExecution:
                        if (group && archive && request->sessions.size() == 1)
                        {
                            archive->Save(*group, request->sessions.front()); // 不解析PID草稿，不求条件或释放同伴。
                            Publish(group->QueryWithoutCondition(), true, &archive->View());
                        }
                        break;
                    case LightExecutionGroupCommand::CaptureApi:
                        if (group && archive && request->sessions.size() == 1)
                        {
                            archive->CaptureApi(*group, request->sessions.front(), request->api, apiCancel,
                                [this](const Ksword::BehaviorAnalysis::NativeBoundApiProgress& progress) {
                                    auto value = std::make_shared<const Ksword::BehaviorAnalysis::NativeBoundApiProgress>(progress); // 阶段只传纯值。
                                    std::lock_guard lock(mutex); // 不持状态锁执行采集或原生回读。
                                    status.apiStartup = std::move(value);
                                    ++status.revision;
                                },
                                [this](const Ksword::BehaviorAnalysis::SampleInfo& sample,
                                    const Ksword::BehaviorAnalysis::ProjectApiCheckpoint& checkpoint,
                                    const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt& rules) {
                                    // 原writer已回读检查点才发布；不读取UI草稿，不查询或继续native成员。
                                    auto savedCheckpoint = std::make_shared<const Ksword::BehaviorAnalysis::ProjectApiCheckpoint>(checkpoint);
                                    auto savedRules = std::make_shared<const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt>(rules);
                                    std::lock_guard lock(mutex); // 仅替换两份不可变值，完整归档仍由原worker负责。
                                    if (sample.sampleId != status.archive.sampleId)
                                    {
                                        return; // 不把旧采样的迟到回调挂到下一轮集合。
                                    }
                                    status.apiCheckpoint = std::move(savedCheckpoint);
                                    status.apiRules = std::move(savedRules);
                                    ++status.revision;
                                },
                                [this](const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt& transfers) {
                                    // 回调来自同一有限采集，候选匹配已由原writer完成，不另开观察器。
                                    auto value = std::make_shared<const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt>(transfers);
                                    std::lock_guard lock(mutex); // 仅复制有界纯值，原生控制与归档均不在此锁内执行。
                                    status.apiTransfers = std::move(value);
                                    ++status.revision;
                                });
                            Publish(group->QueryWithoutCondition(), true, &archive->View()); // 不求值同伴条件或Continue。
                        }
                        break;
                    case LightExecutionGroupCommand::ReadMemory:
                        if (group && archive && request->sessions.size() == 1)
                        {
                            archive->CaptureMemory(*group, request->sessions.front(), request->address, request->bytes, &apiCancel); // 原成员会话负责读前后停点。
                            Publish(group->QueryWithoutCondition(), true, &archive->View());
                        }
                        break;
                    case LightExecutionGroupCommand::SaveMemory:
                        if (group && archive)
                        {
                            archive->SaveMemory(request->memorySource); // 保存明确显示的原读取，不调用Continue。
                            Publish(group->QueryWithoutCondition(), true, &archive->View());
                        }
                        break;
                    case LightExecutionGroupCommand::Identify: {
                        FILETIME created{}, exited{}, kernel{}, user{};
                        std::uint64_t creation = 0;
                        DWORD error = ERROR_SUCCESS;
                        const HANDLE process = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, request->identityPid);
                        if (!process) error = ::GetLastError();
                        else {
                            if (::GetProcessTimes(process, &created, &exited, &kernel, &user))
                                creation = (std::uint64_t{created.dwHighDateTime} << 32) | created.dwLowDateTime;
                            else error = ::GetLastError();
                            ::CloseHandle(process);
                        }
                        std::lock_guard lock(mutex);
                        status.identityPid = request->identityPid;
                        status.identityCreation = creation;
                        status.identityError = error;
                        ++status.identityRevision;
                        ++status.revision;
                        break;
                    }
                    }
                } else if (group) {
                    // 事件推进复用同一worker，不新增定时查询任务或目标所有者。
                    publishObserved(group->Query());
                }
            } catch (...) {
                std::lock_guard lock(mutex);
                if (archive) status.archive = archive->View(); // 写入异常保留中断段及阻止追加状态，旧成功不覆盖。
                status.diagnostic = L"后台操作异常；原集合及未决清退责任仍保留，请刷新或再次清退。";
                if (close) closeConclusions = closingRevision; // 异常才结束本轮等待，仍保留同一owner供显式重试。
                ++status.revision;
            }
            {
                std::lock_guard lock(mutex);
                status.busy = false;
                status.apiCapturing = false;
            }
            changed.notify_all();
        }
    }
};

LightExecutionGroupSession::~LightExecutionGroupSession()
{
    BeginRetirement();
    if (shared_) {
        std::lock_guard lock(shared_->mutex);
        shared_->stopping = true;
        shared_->changed.notify_all();
    }
}

DWORD LightExecutionGroupSession::StartWorker()
{
    if (shared_ || retiring_) return ERROR_BUSY;
    try {
        auto lease = Ui::TryAcceptBackgroundWork();
        if (!lease) return ERROR_OPERATION_ABORTED;
        auto state = std::make_shared<Shared>();
        state->status.active = true;
        std::thread([state, lease = std::move(lease)] { state->Run(); }).detach();
        shared_ = std::move(state);
        return ERROR_SUCCESS;
    } catch (...) {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
}

bool LightExecutionGroupSession::Submit(LightExecutionGroupRequest request)
{
    if (!shared_ || retiring_) return false;
    std::lock_guard lock(shared_->mutex);
    if (!shared_->status.active || shared_->status.busy || shared_->pending ||
        (shared_->status.closing && request.command != LightExecutionGroupCommand::Query)) return false;
    if (request.command == LightExecutionGroupCommand::Start) {
        if (!shared_->status.canStart) return false;
        if (const auto cleanup = shared_->retirement.lock(); cleanup && !cleanup->complete()) return false;
        shared_->released = false;
        shared_->status.closedClean = false;
        shared_->status.canStart = false;
        shared_->status.apiStartup.reset(); // 新采样不沿用上轮采集阶段。
        shared_->status.apiCheckpoint.reset();
        shared_->status.apiRules.reset(); // 规则释义与检查点作为同一份结果一起换代。
        shared_->status.apiTransfers.reset();
    }
    if (request.command == LightExecutionGroupCommand::CaptureApi || request.command == LightExecutionGroupCommand::ReadMemory)
    {
        shared_->apiCancel.store(false); // 已通过关闭/单在途准入后才归属本请求。
        shared_->status.apiStartup.reset();
        if (request.command == LightExecutionGroupCommand::CaptureApi)
        {
            shared_->status.apiCheckpoint.reset();
            shared_->status.apiRules.reset(); // 新API请求不沿用上次结果；普通内存读取不清除API水位。
            shared_->status.apiTransfers.reset();
        }
    }
    shared_->pending = std::move(request);
    shared_->status.apiCapturing = shared_->pending->command == LightExecutionGroupCommand::CaptureApi;
    shared_->status.busy = true;
    shared_->changed.notify_all();
    return true;
}

void LightExecutionGroupSession::StopApi()
{
    if (!shared_) return;
    std::lock_guard lock(shared_->mutex);
    if (shared_->status.apiCapturing) shared_->apiCancel.store(true);
}

void LightExecutionGroupSession::Close()
{
    if (!shared_) return;
    const auto state = shared_;
    {
        std::lock_guard lock(state->mutex);
        if (state->released) return;
        state->status.closing = true;
        state->apiCancel.store(true); // 用户清退入口不等待采集或后台登记后再取消。
    }
    // 失败登记保留原state；再次清退重试同一登记，不转移或丢弃owner。
    const auto previous = state->retirement.lock();
    if (!previous || previous->complete())
        state->retirement = Ui::RunBackgroundRetirement([state] { return state->Retire(); });
    else Ui::BackgroundWorkRegistry::global().retry(true);
}

void LightExecutionGroupSession::BeginRetirement()
{
    retiring_ = true;
    Close();
    if (shared_) {
        std::lock_guard lock(shared_->mutex);
        // shell先等后台登记归零再销毁页面；结清后让唯一worker归还登记。
        shared_->stopping = true;
        shared_->changed.notify_all();
    }
}

void LightExecutionGroupSession::CancelRetirement()
{
    retiring_ = false;
    if (!shared_) return;
    bool restart = false;
    {
        std::lock_guard lock(shared_->mutex);
        shared_->stopping = false;
        restart = !shared_->status.active;
    }
    if (restart) {
        // 只有旧worker已clean退出才允许新worker；保留原结果用于查看。
        const auto previous = ReadStatus();
        shared_.reset();
        if (StartWorker() == ERROR_SUCCESS) {
            std::lock_guard lock(shared_->mutex);
            shared_->status.result = previous.result;
            shared_->status.archive = previous.archive; // 重建已clean的展示worker也保留历史保存坐标。
            shared_->status.apiStartup = previous.apiStartup;
            shared_->status.apiCheckpoint = previous.apiCheckpoint;
            shared_->status.apiRules = previous.apiRules; // 已clean展示worker重建时保留结果原身份。
            shared_->status.apiTransfers = previous.apiTransfers;
            shared_->status.observedFileTime = previous.observedFileTime;
            shared_->status.operationFileTime = previous.operationFileTime;
            shared_->status.revision = previous.revision + 1;
        }
    }
}

bool LightExecutionGroupSession::Ready() const
{
    if (!shared_) return true;
    std::lock_guard lock(shared_->mutex);
    return shared_->released;
}

LightExecutionGroupSnapshot LightExecutionGroupSession::ReadStatus() const
{
    if (!shared_) return {};
    if (const auto cleanup = shared_->retirement.lock(); cleanup &&
        cleanup->failure() == Ui::BackgroundWorkRegistry::Failure::ThreadCreation)
        Ui::BackgroundWorkRegistry::global().retry();
    std::lock_guard lock(shared_->mutex);
    auto snapshot = shared_->status;
    if (const auto cleanup = shared_->retirement.lock(); cleanup && !cleanup->complete()) snapshot.canStart = false;
    return snapshot;
}
}
