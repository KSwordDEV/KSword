#include "LightNativeStopArchive.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/SampleImageDefinition.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include <utility>

namespace Ksword::Features::BehaviorAnalysis {

bool LightNativeStopArchive::Prepare(const std::wstring& directory, bool openExisting)
{
    exceptions_.Initialize(); // 本轮同worker加载一次规则；Describe和逐例归档不重新读包。
    imageSha256_.reset(); // 新一轮sample不得继承上次定义的映像约束。
    if (directory.empty()) {
        if (openExisting) {
            view_.projectResult = {project::ProjectError::InvalidArgument, 0, "lightNativeExistingProjectRequired"};
            return false;
        }
        return true; // 无项目时读取仍走原owner，保存保持禁用。
    }
    view_.projectDirectory = directory; // 失败也保留用户请求路径。
    try {
        project_.emplace();
        view_.projectResult = openExisting
            ? project_->Open(directory, project::ProjectAccess::ReadWrite)
            : project_->Create(directory, {"Native stop observations", "Explicit memory and execution observations"});
        if (view_.projectResult) view_.projectResult = project_->FreezeLocalSamplingEnvironment(); // 本轮writer环境不由读侧恢复。
        if (view_.projectResult) {
            project::SampleInfo sample; // 必须早于Start和任何读取生成真实采样。
            const auto revision = project_->Info()->revisionId; // 明确冻结当前已提交配置，不沿用历史sample或stop。
            view_.projectResult = project_->CreateSample("Native stop observations", sample, revision, project_->FrozenSamplingEnvironment());
            if (view_.projectResult) {
                view_.sampleId = sample.sampleId;
            }
        }
    } catch (...) {
        view_.projectResult = {project::ProjectError::IoError, 0, "lightNativeStopProjectException"};
    }
    if (!view_.projectResult && project_) {
        project_->Close(); // 未Start前释放半创建项目租约，保留路径和失败回执。
    }
    return static_cast<bool>(view_.projectResult);
}

const std::string& LightNativeStopArchive::SampleId() const
{
    return view_.sampleId;
}

bool LightNativeStopArchive::ValidateImageDefinition(std::string_view definitionId, std::string_view definitionProjectId,
    const std::wstring& modulePath, std::optional<std::uint32_t> draftRva,
    std::wstring& conditionSource, project::Rules::PreparedPredicate& condition)
{
    imageSha256_.reset(); // 手工定义和核验失败都不得留下此前成功定义的散列。
    if (definitionId.empty()) {
        return true; // 手工输入模块位置不借用历史定义权限。
    }
    if (!project_ || !project_->Info() || SampleId().empty() || !draftRva || !*draftRva ||
        definitionProjectId.empty() || definitionProjectId != ProjectId()) {
        view_.projectResult = {project::ProjectError::InvalidArgument, 0, "lightNativeSampleDefinitionProject"};
        return false;
    }
    try {
        std::uint32_t frozenRva = 0; // 仅采用本轮sample的共享解析结果，不以UI旧值代替。
        std::optional<std::string> frozenImageSha256;
        std::optional<project::BreakpointCondition> frozenCondition; // 条件与RVA都来自相同采样修订。
        view_.projectResult = project::ResolveSampleImageDefinition(*project_, SampleId(), definitionId,
            modulePath, frozenRva, &frozenImageSha256, &frozenCondition);
        if (view_.projectResult && frozenRva != *draftRva) {
            view_.projectResult = {project::ProjectError::StaleRevision, 0, "lightNativeSampleDefinitionRva"};
        }
        if (view_.projectResult)
        {
            view_.projectResult = project::PrepareSampleImageCondition(frozenCondition, conditionSource, condition);
        }
        if (view_.projectResult)
        {
            imageSha256_ = std::move(frozenImageSha256); // 项目身份、冻结定义和RVA全部通过后才发布。
        }
    } catch (...) {
        view_.projectResult = {project::ProjectError::IoError, 0, "lightNativeSampleDefinitionException"};
    }
    return static_cast<bool>(view_.projectResult);
}

const std::optional<std::string>& LightNativeStopArchive::ImageSha256() const
{
    return imageSha256_;
}

std::string LightNativeStopArchive::ProjectId() const {
    return project_ && project_->Info() ? project_->Info()->projectId : std::string{};
}

void LightNativeStopArchive::ReadExecutionCandidates(const LightPrivateExecutionCandidatesRequest& request) {
    LightPrivateExecutionCandidatesView next;
    next.request = request;
    next.projectDirectory = view_.projectDirectory;
    if (candidates_) {
        next.page = candidates_->page;
        next.pageProjectDirectory = candidates_->pageProjectDirectory;
    }
    if (!project_ || !project_->Info() || request.projectId != project_->Info()->projectId ||
        request.sampleId != SampleId() || request.sampleId.empty()) {
        next.result = {project::ProjectError::InvalidArgument, 0, "lightPrivateCandidatesOriginalProjectSample"};
    } else if (!request.throughOrdinal || request.throughOrdinal > 128 ||
        request.after.has_value() != !request.expectedSnapshot.empty() ||
        (request.after && (!candidates_ || !candidates_->page ||
            candidates_->page->scope.projectId != request.projectId || candidates_->page->scope.sampleId != request.sampleId ||
            candidates_->page->throughOrdinal != request.throughOrdinal || candidates_->page->snapshot != request.expectedSnapshot ||
            candidates_->page->nextAfter != request.after))) {
        next.result = {project::ProjectError::StaleRevision, 0, "lightPrivateCandidatesCursorSnapshot"};
    } else {
        try {
            private_execution::PrivateExecutionCandidatesPage page;
            next.result = private_execution::ReadPrivateExecutionCandidates(*project_,
                {request.sampleId, request.throughOrdinal, request.after, private_execution::kPrivateCandidateMaxPage, request.expectedSnapshot}, page);
            if (next.result) {
                next.page = std::make_shared<const private_execution::PrivateExecutionCandidatesPage>(std::move(page));
                next.pageProjectDirectory = view_.projectDirectory;
            }
        } catch (...) {
            next.result = {project::ProjectError::IoError, 0, "lightPrivateCandidatesReadException"};
        }
    }
    candidates_ = std::make_shared<const LightPrivateExecutionCandidatesView>(std::move(next));
}

std::shared_ptr<const LightPrivateExecutionCandidatesView> LightNativeStopArchive::CandidateView() const {
    return candidates_;
}

void LightNativeStopArchive::CloseProject()
{
    if (project_ && ExceptionsComplete()) {
        project_->Close(); // 结束状态发布前归还本端writer，下一轮Start不会碰到旧租约。
    }
}

void LightNativeStopArchive::Capture(process_group_native::OwnedDataWatchSession& session,
    const process_group_native::NativeControlResult& stop,
    const ks::cli::behavior_analysis::memory::Plan& plan)
{
    memory_ = std::make_shared<const process_group_native::ProcessMemorySnapshotResult>(
        session.CaptureMemory(stop, plan)); // 原owner前后回读及完整sample/session/epoch核对。
    if (!view_.archiveBlocked) {
        view_.archive.reset(); // 新结果不抹掉旧坏尾回执。
        view_.archiveSource.reset();
    }
}

void LightNativeStopArchive::SaveMemory(
    const std::shared_ptr<const process_group_native::ProcessMemorySnapshotResult>& shown)
{
    if (view_.archiveBlocked) {
        return; // 保留首次失败的真实回执，不越过坏尾。
    }
    if (!project_ || !project_->Info() || !shown || shown != memory_ || !shown->snapshot ||
        !shown->snapshot->round || shown->snapshot->round->pages.empty() ||
        shown->request.plan.sampleId != view_.sampleId) {
        view_.projectResult = {project::ProjectError::InvalidArgument, 0, "lightNativeMemorySelection"};
        return;
    }
    project::ProjectMemorySnapshotReceipt receipt; // 异常路径仍保留已知端点。
    view_.archiveSource = shown;
    try {
        view_.projectResult = project::WriteProcessGroupMemorySnapshot(*project_, view_.sampleId,
            memoryOrdinal_, memoryPrevious_, *shown, receipt);
        if (view_.projectResult && receipt.verified && receipt.raw.flushed) {
            memoryPrevious_ = receipt.raw.flushed->lastSequence;
            ++memoryOrdinal_;
        } else {
            view_.archiveBlocked = true;
        }
    } catch (...) {
        view_.archiveBlocked = true; // 无法确认尾段时禁止覆盖或跳段。
        view_.projectResult = {project::ProjectError::RecoveryRequired, 0, "lightNativeMemoryWrite"};
    }
    view_.archive = std::move(receipt);
}

void LightNativeStopArchive::SaveExecution(process_group_native::OwnedDataWatchSession& session,
    const process_group_native::NativeControlResult& stop)
{
    if (!DrainExceptions(session) || !ExceptionsComplete())
    {
        return; // 同lane待确认异常或坏尾尚未恢复，执行保存不能占号。
    }
    const auto observed = process_group_native::NativeExecutionFromOwnedStop(stop); // 执行证据继续使用原资格。
    const auto imageWrite = process_group_native::NativeImageWriteFromOwnedStop(stop); // 只接受owner完整发布的映像写事务。
    const auto* event = imageWrite ? &imageWrite->event : observed ? &observed->event : nullptr; // 统一原事件身份与去重键。
    if (!project_ || !project_->Info() || !event || session.Identity().sampleId != view_.sampleId ||
        event->backendInstanceId != session.Identity().backendInstanceId) {
        if (executionBlocked_) return; // 后续无效请求不能覆盖首次坏尾现场。
        execution_ = {};
        execution_.result = {project::ProjectError::InvalidArgument, 0, "lightNativeExecutionOwner"};
        return;
    }
    const auto key = event->backendInstanceId + "/" + std::to_string(event->serial); // 写前/写后不同事件，不合并事务。
    if (const auto found = journal_.find(key); found != journal_.end()) {
        execution_ = found->second; // 原坐标重放不改变流级坏尾状态。
        execution_.duplicate = true;
        execution_.blocked = executionBlocked_;
        execution_.blockedFailure = executionFailure_;
        return;
    }
    if (executionBlocked_) {
        return;
    }
    if (journal_.size() >= 4096) {
        execution_ = {};
        execution_.result = {project::ProjectError::LimitExceeded, 0, "lightNativeExecutionSaveLimit"};
        return; // 显式会话保存预算有界，不影响原控制和清退。
    }
    project::ProjectNativeExecutionReceipt receipt; // 所有落盘结果均保留原坐标。
    execution_.observation = observed;
    execution_.imageWriteObservation = imageWrite; // 与执行观测分栏保存，不伪装成执行完成。
    try {
        execution_.result = session.SaveExecution(*project_, executionOrdinal_, executionPrevious_, stop, receipt);
        if (execution_.result && receipt.verified && receipt.raw.flushed) {
            executionPrevious_ = receipt.raw.flushed->lastSequence; // 新建sample空链为0，后续O(1)推进。
            ++executionOrdinal_;
        } else {
            executionBlocked_ = true;
        }
    } catch (...) {
        executionBlocked_ = true;
        execution_.result = {project::ProjectError::RecoveryRequired, 0, "lightNativeExecutionWrite"};
    }
    execution_.receipt = std::move(receipt);
    execution_.blocked = executionBlocked_;
    execution_.duplicate = false;
    if (executionBlocked_) {
        executionFailure_ = std::make_shared<const LightNativeExecutionView>(execution_);
        execution_.blockedFailure = executionFailure_; // 独立失败快照留给历史重放，不形成引用环。
    }
    journal_.emplace(key, execution_); // 同事件返回原结果，失败不重复写。
}

LightProcessGroupMemoryProjectView LightNativeStopArchive::ProjectView() const
{
    return view_;
}

LightNativeExecutionView LightNativeStopArchive::ExecutionView() const
{
    auto view = execution_; // 保留执行原事件回执，只追加当前同源异常状态。
    view.exceptionArchive = exceptions_.Describe();
    return view;
}

// 原session串行排空，不创建writer或owner，不调用条件Query和Continue。
bool LightNativeStopArchive::DrainExceptions(process_group_native::OwnedDataWatchSession& session,
    bool retry, bool retired)
{
    return exceptions_.Drain(project_ ? &*project_ : nullptr, SampleId(),
        executionOrdinal_, executionPrevious_, session, retry, retired, executionBlocked_);
}

std::shared_ptr<const process_group_native::ProcessMemorySnapshotResult> LightNativeStopArchive::Latest() const
{
    return memory_;
}

// 原串行worker调用；API停止与清退不接触原native owner及事件责任。
void LightNativeStopArchive::CaptureApi(const project::NativeBoundApiRequest& request,
    const project::NativeBoundApiTarget& nativeTarget, const std::atomic_bool& cancel,
    const project::NativeBoundApiStartup& onStartup,
    const project::CooperativeApiCommitted& onCommitted,
    const project::CooperativeApiTransferCommitted& onTransfers)
{
    // 原会话关闭可提前结束有限区间，采集器仍负责停钩和排空后返回本worker。
    if (project_)
    {
        api_ = std::make_shared<const project::NativeBoundApiResult>(
            project::CaptureNativeBoundApi(*project_, SampleId(), request, nativeTarget, cancel,
                onStartup, onCommitted, onTransfers));
        return;
    }
    project::NativeBoundApiResult rejected; // 无项目失败保留本次请求，禁止新开采样。
    rejected.request = request;
    rejected.nativeTarget = nativeTarget;
    rejected.sampleId = SampleId();
    rejected.rejection = project::NativeBoundApiRejection::ProjectUnavailable;
    rejected.admission = {project::ProjectError::NotOpen, 0, "nativeBoundApiWriter"};
    api_ = std::make_shared<const project::NativeBoundApiResult>(std::move(rejected));
}

// UI仅复制本值快照，无归档读取、控制权或后台查询。
std::shared_ptr<const project::NativeBoundApiResult> LightNativeStopArchive::ApiView() const
{
    return api_;
}

std::wstring FormatLightNativeExecution(const LightNativeExecutionView& view)
{
    const std::wstring exceptionText = view.exceptionArchive.isNull() ? std::wstring{}
        : L"\r\n" + ks::r3::process::Utf8ToWide(Evidence::WriteJson(view.exceptionArchive, 2)); // 原详情文本保留完整JSON。
    if (!view.receipt && view.result) {
        return exceptionText; // 未保存执行也必须显示异常coverage和明确未归档状态。
    }
    const std::string_view detail(view.result.detail); // 稳定ASCII诊断不翻译为成功。
    std::wstring text = exceptionText + L"\r\n原生停点证据归档回执\r\n诊断：" + std::wstring(detail.begin(), detail.end());
    text += L"\r\nWin32：" + std::to_wstring(view.result.nativeError);
    text += view.blocked ? L"\r\n停点证据追加停止：是" : L"\r\n停点证据追加停止：否";
    text += view.duplicate ? L"\r\n同事件原坐标：是" : L"\r\n同事件原坐标：否";
    if (view.duplicate && view.blockedFailure) {
        const auto& failure = *view.blockedFailure; // 旧成功坐标不能遮蔽后来停止追加的真实原因。
        const std::string_view reason(failure.result.detail);
        text += L"\r\n首次停点证据阻断：" + std::wstring(reason.begin(), reason.end()) +
            L" / Win32 " + std::to_wstring(failure.result.nativeError);
        if (failure.receipt) {
            text += L"\r\n阻断段号：" + std::to_wstring(failure.receipt->ordinal);
            for (const auto* boundary : {&failure.receipt->raw.written, &failure.receipt->raw.flushed}) {
                text += boundary == &failure.receipt->raw.written
                    ? L"\r\n停点证据阻断写入坐标：" : L"\r\n停点证据阻断刷盘坐标：";
                text += *boundary ? std::to_wstring((*boundary)->byteOffset) + L" / " +
                    std::to_wstring((*boundary)->blockOrdinal) + L" / " + std::to_wstring((*boundary)->lastSequence) : L"未取得";
            }
        }
    }
    if (view.observation) {
        const auto& event = *view.observation; // 当前UI停点可改变，归档来源仍绑定原事件。
        text += L"\r\n原生事件：" + std::wstring(event.event.backendInstanceId.begin(), event.event.backendInstanceId.end()) +
            L" / " + std::to_wstring(event.event.serial);
        text += L"\r\n目标 PID：" + std::to_wstring(event.pid) + L" / " + std::to_wstring(event.processCreationFileTime);
        text += L"\r\n执行线程 TID：" + std::to_wstring(event.thread.tid) + L" / " + std::to_wstring(event.thread.creationTime);
        text += event.kind == process_group_native::NativeExecutionKind::InstructionCompleted
            ? L"\r\n观测：单指令已完成" : L"\r\n观测：执行入口尝试";
        text += L"\r\n指令地址：" + std::to_wstring(event.instructionAddress);
    }
    if (view.imageWriteObservation) {
        const auto& event = *view.imageWriteObservation; // 原事件身份与写字节均来自保存时冻结的owner快照。
        const auto& write = event.write; // 写前与写后分别归档，保留其事务序号。
        text += L"\r\n映像写事务归档\r\n原生事件：" +
            std::wstring(event.event.backendInstanceId.begin(), event.event.backendInstanceId.end()) +
            L" / " + std::to_wstring(event.event.serial);
        text += L"\r\n目标 PID：" + std::to_wstring(event.pid) + L" / " + std::to_wstring(event.processCreationFileTime);
        text += L"\r\n写入线程 TID：" + std::to_wstring(event.thread.tid) + L" / " + std::to_wstring(event.thread.creationTime);
        text += L"\r\n写事务序号：" + std::to_wstring(write.sequence);
        text += write.completed ? L"\r\n阶段：写后字节已读取" : L"\r\n阶段：写入之前";
        text += L"\r\n指令地址：" + std::to_wstring(write.instructionAddress) +
            L" · 故障地址：" + std::to_wstring(write.faultAddress);
        text += write.advanceSupported ? L"\r\n实际写入地址：" + std::to_wstring(write.writeAddress) : L"\r\n实际写入地址：未知";
        const auto appendBytes = [&](const wchar_t* label, const std::vector<std::uint8_t>& bytes) {
            text += label; // 原字节顺序完整呈现，未采或写前阶段不伪造值。
            if (bytes.empty()) {
                text += L"未知/无可用字节";
                return;
            }
            wchar_t value[4]{}; // 暂存一个大写十六进制字节。
            for (const auto byte : bytes) {
                swprintf_s(value, L"%02X ", static_cast<unsigned int>(byte));
                text += value;
            }
        };
        if (write.advanceSupported) {
            appendBytes(L"\r\n写前字节：", write.before);
            if (write.completed) appendBytes(L"\r\n写后字节：", write.after);
        }
        text += L"\r\n此记录是映像页写事务，不是执行进入或单步完成证据。";
    }
    if (view.receipt) {
        const auto& receipt = *view.receipt; // 写入/刷盘/核验分别呈现。
        text += L"\r\nraw-native 段号：" + std::to_wstring(receipt.ordinal);
        text += receipt.verified ? L"\r\n同步回读核验：是" : L"\r\n同步回读核验：否";
        text += L"\r\nSHA-256：" + std::wstring(receipt.sha256.begin(), receipt.sha256.end());
        for (const auto* boundary : {&receipt.raw.written, &receipt.raw.flushed}) {
            text += boundary == &receipt.raw.written ? L"\r\n写入坐标：" : L"\r\n刷盘坐标：";
            text += *boundary ? std::to_wstring((*boundary)->byteOffset) + L" / " +
                std::to_wstring((*boundary)->blockOrdinal) + L" / " + std::to_wstring((*boundary)->lastSequence) : L"未取得";
        }
    }
    return text;
}
}
