#include "ExecutionGroupArchive.h"
#include "ProjectStorage.h"
#include "SampleImageDefinition.h"
#include "../Detection/StackBehaviorRules.h"

#include <algorithm>
#include <stdexcept>

namespace Ksword::BehaviorAnalysis {
namespace native = ks::cli::behavior_analysis::control;
namespace {
using V = Evidence::JsonValue;

// 输入Windows项目路径，输出严格UTF-8 JSON文本；转换失败保持null而不截断目录身份。
V Path(const std::wstring& path)
{
    if (path.empty())
    {
        return V::makeString({});
    }
    const auto bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(),
        static_cast<int>(path.size()), nullptr, 0, nullptr, nullptr); // 完整路径需要的UTF-8字节数。
    if (!bytes)
    {
        return V::makeNull();
    }
    std::string text(static_cast<std::size_t>(bytes), '\0'); // 本次目录的无损编码结果。
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), static_cast<int>(path.size()),
        text.data(), bytes, nullptr, nullptr) ? V::makeString(std::move(text)) : V::makeNull();
}

// 输入独立项目结果，输出明确的错误或null；不以集合当前Held代替存储成功。
V Issue(const ProjectResult& status)
{
    return status ? V::makeNull() : V::makeObject({
        {"errorId", V::makeString(ProjectErrorName(status.error))},
        {"stage", V::makeString(status.detail)}, {"win32Error", V::makeUInt(status.nativeError)}});
}

// 输入独立写入边界，输出无损原坐标；无刷盘边界保持null。
V Boundary(const std::optional<ks::cli::behavior_analysis::archive::RawEvidenceBoundary>& boundary)
{
    return boundary ? V::makeObject({{"byteOffset", ProjectStorage::Number(boundary->byteOffset)},
        {"blockOrdinal", ProjectStorage::Number(boundary->blockOrdinal)},
        {"lastSequence", ProjectStorage::Number(boundary->lastSequence)}}) : V::makeNull();
}

// 输入最近保存或首次失败值，输出原事件与存储回执；不输出可用作Continue的停止票据。
V Saved(const std::shared_ptr<const ExecutionGroupExecutionSave>& saved)
{
    if (!saved)
    {
        return V::makeNull();
    }
    const auto& owner = saved->owner; // 此保存实际所属的原成员身份。
    const auto& observation = saved->observation; // 未构成执行证据时保持null。
    const auto& write = saved->imageWriteObservation; // 原owner的写前/写后观察，不能套用执行事件名称。
    const auto& receipt = saved->receipt; // 未实际尝试写入时没有段坐标。
    V event = V::makeNull(); // 原执行事件只作历史定位，不制造新的控制请求。
    if (observation)
    {
        event = V::makeObject({{"backendInstanceId", V::makeString(observation->event.backendInstanceId)},
            {"serial", ProjectStorage::Number(observation->event.serial)},
            {"pid", V::makeUInt(observation->pid)},
            {"creationFileTime", ProjectStorage::Number(observation->processCreationFileTime)},
            {"instructionAddress", ProjectStorage::Number(observation->instructionAddress)},
            {"observation", V::makeString(observation->kind == native::NativeExecutionKind::InstructionCompleted
                ? "instruction-completed" : "execution-enter-attempt")}});
    }
    else if (write)
    {
        event = V::makeObject({{"backendInstanceId", V::makeString(write->event.backendInstanceId)},
            {"serial", ProjectStorage::Number(write->event.serial)},
            {"pid", V::makeUInt(write->pid)},
            {"creationFileTime", ProjectStorage::Number(write->processCreationFileTime)},
            {"observation", V::makeString(write->write.completed
                ? "image-page-write-completed" : "image-page-write-before")}});
    }
    // 写入与刷盘状态全部独立保留；已核验坐标不掩盖后续首次追加失败。
    return V::makeObject({{"owner", V::makeObject({{"sampleId", V::makeString(owner.sampleId)},
        {"sessionId", V::makeString(owner.sessionId)}, {"epoch", V::makeString(owner.epoch)},
        {"backendInstanceId", V::makeString(owner.backendInstanceId)}})},
        {"error", Issue(saved->status)}, {"event", std::move(event)},
        {"documentKind", write ? V::makeString("native-image-write-v1") :
            observation ? V::makeString("native-execution-v5") : V::makeNull()},
        {"imageWrite", write ? NativeImageWriteObservationDocument(write->binding.imageWrite) : V::makeNull()},
        {"ordinal", receipt ? ProjectStorage::Number(receipt->ordinal) : V::makeNull()},
        {"segmentVerified", V::makeBool(receipt && receipt->verified)},
        {"sha256", receipt && !receipt->sha256.empty() ? V::makeString(receipt->sha256) : V::makeNull()},
        {"written", receipt ? Boundary(receipt->raw.written) : V::makeNull()},
        {"flushed", receipt ? Boundary(receipt->raw.flushed) : V::makeNull()},
        {"rawStatus", receipt ? V::makeUInt(static_cast<unsigned>(receipt->raw.result.status)) : V::makeNull()},
        {"rawIssue", receipt ? V::makeUInt(static_cast<unsigned>(receipt->raw.result.error.issue)) : V::makeNull()},
        {"rawErrorOffset", receipt ? ProjectStorage::Number(receipt->raw.result.error.offset) : V::makeNull()},
        {"rawWin32Error", receipt ? V::makeUInt(receipt->raw.result.error.win32Error) : V::makeNull()}});
}

// 投影单份原异常事务和精确ACK状态；只有原receipt能提供刷盘、段号和SHA，不推断成功。
V ExceptionSaved(const std::shared_ptr<const ExecutionGroupExceptionSave>& saved)
{
    if (!saved) return V::makeNull();
    const auto& owner = saved->owner; // 归档事务冻结的完整原身份。
    const auto& record = saved->record; // 同一事实或继续回执的原队列项。
    const auto& receipt = saved->receipt; // 失败也保留原written/flushed水位。
    return V::makeObject({{"owner", V::makeObject({{"sampleId", V::makeString(owner.sampleId)},
        {"sessionId", V::makeString(owner.sessionId)}, {"epoch", V::makeString(owner.epoch)},
        {"backendInstanceId", V::makeString(owner.backendInstanceId)}})},
        {"recordSequence", record ? ProjectStorage::Number(record->key.sequence) : V::makeNull()},
        {"eventSerial", record ? ProjectStorage::Number(record->key.event.serial) : V::makeNull()},
        {"recordKind", record ? V::makeString(record->key.kind == native::NativeExceptionRecordKind::Observation
            ? "observation" : record->key.kind == native::NativeExceptionRecordKind::Continuation
                ? "continuation" : record->key.kind == native::NativeExceptionRecordKind::ImageWriteContinuity
                    ? "image-write-continuity" : record->key.kind == native::NativeExceptionRecordKind::ImageExecutionEnd
                        ? "image-execution-end" : "image-entry-verification-failure") : V::makeNull()},
        {"error", Issue(saved->status)}, {"ordinal", receipt ? ProjectStorage::Number(receipt->ordinal) : V::makeNull()},
        {"segmentVerified", V::makeBool(receipt && receipt->verified)},
        {"sha256", receipt && !receipt->sha256.empty() ? V::makeString(receipt->sha256) : V::makeNull()},
        {"written", receipt ? Boundary(receipt->raw.written) : V::makeNull()},
        {"flushed", receipt ? Boundary(receipt->raw.flushed) : V::makeNull()},
        {"rawStatus", receipt ? V::makeUInt(static_cast<unsigned>(receipt->raw.result.status)) : V::makeNull()},
        {"rawIssue", receipt ? V::makeUInt(static_cast<unsigned>(receipt->raw.result.error.issue)) : V::makeNull()},
        {"rawErrorOffset", receipt ? ProjectStorage::Number(receipt->raw.result.error.offset) : V::makeNull()},
        {"rawWin32Error", receipt ? V::makeUInt(receipt->raw.result.error.win32Error) : V::makeNull()},
        {"sequenceAdvanced", V::makeBool(saved->sequenceAdvanced)}, {"acknowledged", V::makeBool(saved->acknowledged)}});
}
} // namespace

// 同一份文档服务三端历史回执；路径严格转UTF-8，数字保持无损字符串。
Evidence::JsonValue DescribeExecutionGroupArchive(const ExecutionGroupArchiveView& view)
{
    Evidence::JsonArray automatic; // 仅投影最近非空自动批次，完整历史仍读raw-native而非不断膨胀响应。
    Evidence::JsonArray apiCleanup; // 当前恢复只投影到控制回执，永不追加旧归档。
    for (const auto& state : view.apiCleanup) apiCleanup.push_back(state);
    for (const auto& saved : view.automatic)
    {
        automatic.push_back(Saved(saved));
    }
    Evidence::JsonArray coverage; // 每份原owner独立保留缺口，原生clean不覆盖累计来源损失。
    const auto& exceptions = view.exceptions; // 逐异常归档与执行autoSave策略独立。
    for (const auto& item : exceptions.coverage)
    {
        coverage.push_back(NativeExceptionCoverageDocument(item.owner, item.coverage,
            item.pendingRecords, item.retired || exceptions.nativeClean));
    }
    return V::makeObject({{"configured", V::makeBool(view.configured)},
        {"directory", Path(view.directory)},
        {"projectId", V::makeString(view.projectId)}, {"sampleId", V::makeString(view.sampleId)},
        {"setupError", Issue(view.setup)}, {"writerLeaseHeld", V::makeBool(view.writerHeld)},
        {"memberSetupError", view.memberSetup ? Issue(*view.memberSetup) : V::makeNull()},
        {"apiOwner", view.api ? V::makeObject({{"sampleId", V::makeString(view.apiOwner.sampleId)},
            {"sessionId", V::makeString(view.apiOwner.sessionId)}, {"epoch", V::makeString(view.apiOwner.epoch)},
            {"backendInstanceId", V::makeString(view.apiOwner.backendInstanceId)}}) : V::makeNull()},
        {"apiAdmissionError", view.api ? Issue(view.api->admission) : V::makeNull()},
        {"apiCleanup", V::makeArray(std::move(apiCleanup))},
        {"apiCleanupException", V::makeBool(view.apiCleanupException)},
        {"stream", V::makeString("raw-native")}, {"duplicate", V::makeBool(view.duplicate)},
        {"appendBlocked", V::makeBool(view.appendBlocked)}, {"saved", Saved(view.saved)},
        {"firstFailure", Saved(view.firstFailure)},
        {"autoSaveExecution", V::makeBool(view.autoSaveExecution)}, {"autoSaveStopped", V::makeBool(view.autoSaveStopped)},
        {"automaticError", Issue(view.automaticStatus)},
        {"verifiedExecutionSaves", ProjectStorage::Number(view.verifiedExecutionSaves)},
        {"automatic", V::makeArray(std::move(automatic))},
        {"stackInstructions", view.stackInstructions},
        {"imageLoadJournals", view.imageLoadJournals},
        {"exceptions", V::makeObject({{"archival", V::makeString(!view.configured ? "not-configured" :
            exceptions.stopped ? "stopped" : exceptions.pendingRecords && !*exceptions.pendingRecords &&
                !exceptions.pendingAck ? "drained" : "pending")},
            {"error", Issue(exceptions.status)}, {"stopped", V::makeBool(exceptions.stopped)},
            {"pendingAck", V::makeBool(exceptions.pendingAck)}, {"nativeClean", V::makeBool(exceptions.nativeClean)},
            {"pendingRecords", exceptions.pendingRecords ? ProjectStorage::Number(*exceptions.pendingRecords) : V::makeNull()},
            {"verifiedRecords", ProjectStorage::Number(exceptions.verifiedRecords)},
            {"saved", ExceptionSaved(exceptions.saved)}, {"coverage", V::makeArray(std::move(coverage))}})}});
}

// 输入内存读取/归档纯值，输出全部实际页状态；每页只预览32个原字节，完整字节仍在原快照和归档。
Evidence::JsonValue DescribeExecutionGroupMemory(const ExecutionGroupMemoryView& view)
{
    const auto stop = [](const std::optional<native::ProcessGroupStop>& value) {
        return value ? V::makeObject({{"pid", V::makeUInt(value->target.pid)},
            {"creationFileTime", ProjectStorage::Number(value->target.creationFileTime)},
            {"groupId", V::makeString(value->groupId)}, {"stopId", V::makeString(value->stopId)},
            {"backendInstanceId", V::makeString(value->event.backendInstanceId)},
            {"serial", ProjectStorage::Number(value->event.serial)},
            {"stateRevision", ProjectStorage::Number(value->stateRevision)}}) : V::makeNull();
    }; // 真实读前/读后停点保持独立；无后置确认时保持null。
    const auto source = [](const std::shared_ptr<const native::ProcessMemorySnapshotResult>& value) {
        if (!value)
        {
            return V::makeNull();
        }
        const auto& plan = value->request.plan; // 结果只绑定读取时冻结的真实身份与范围。
        return V::makeObject({{"sampleId", V::makeString(plan.sampleId)},
            {"trackingEpoch", V::makeString(plan.trackingEpoch)}, {"pid", V::makeUInt(plan.target.pid)},
            {"creationFileTime", ProjectStorage::Number(plan.target.creationFileTime100ns)},
            {"processInstanceId", V::makeString(plan.target.processInstanceId)},
            {"address", ProjectStorage::Number(plan.range.base)}, {"bytes", ProjectStorage::Number(plan.range.length)}});
    };
    V read = V::makeNull(); // 未读取不能冒充成功空快照。
    if (view.capture)
    {
        const auto& capture = *view.capture; // 请求、读前后停点和实际页来自同一次原会话读取。
        Evidence::JsonArray pages; // 实际页状态，失败页也保留诊断，不补零字节。
        if (capture.snapshot && capture.snapshot->round)
        {
            for (const auto& page : capture.snapshot->round->pages)
            {
                pages.push_back(V::makeObject({{"base", ProjectStorage::Number(page.pageBase)},
                    {"address", ProjectStorage::Number(page.sampledRange.base)}, {"bytes", ProjectStorage::Number(page.sampledRange.length)},
                    {"status", V::makeUInt(static_cast<unsigned>(page.status))}, {"win32Error", V::makeUInt(page.issue.win32Error)},
                    {"returnedBytes", page.returnedBytes ? ProjectStorage::Number(*page.returnedBytes) : V::makeNull()}}));
            }
        }
        Evidence::JsonArray previews; // 每个成功子范围最多32字节，完整内容不截断写入raw-memory。
        if (capture.snapshot)
        {
            constexpr char hex[] = "0123456789abcdef"; // 十六进制预览不借系统代码页解释原字节。
            for (const auto& page : capture.snapshot->captured)
            {
                std::string text; // 本页成功字节的有界预览；失败页不会出现空白填充。
                const auto count = (std::min)(page.bytes.size(), std::size_t{32});
                for (std::size_t index = 0; index < count; ++index)
                {
                    text.push_back(hex[page.bytes[index] >> 4]);
                    text.push_back(hex[page.bytes[index] & 15]);
                }
                previews.push_back(V::makeObject({{"address", ProjectStorage::Number(page.observation.sampledRange.base)},
                    {"capturedBytes", ProjectStorage::Number(page.bytes.size())}, {"previewHex", V::makeString(std::move(text))}}));
            }
        }
        read = V::makeObject({{"source", source(view.capture)}, {"stage", V::makeString(capture.stage)},
            {"win32Error", V::makeUInt(capture.win32Error)}, {"heldAtBothChecks", V::makeBool(capture.heldAtBothChecks)},
            {"before", stop(capture.before)}, {"after", stop(capture.after)},
            {"completeRange", V::makeBool(capture.snapshot && capture.snapshot->completeRange)},
            {"samplerState", capture.snapshot ? V::makeUInt(static_cast<unsigned>(capture.snapshot->status.state)) : V::makeNull()},
            {"pages", V::makeArray(std::move(pages))}, {"previews", V::makeArray(std::move(previews))}});
    }
    const auto& receipt = view.receipt; // 存储坐标属于savedSource，不能贴到后来新读取上。
    return V::makeObject({{"read", std::move(read)}, {"error", Issue(view.status)},
        {"appendBlocked", V::makeBool(view.appendBlocked)}, {"duplicate", V::makeBool(view.duplicate)},
        {"savedSource", source(view.savedSource)}, {"stream", V::makeString("raw-memory")},
        {"ordinal", receipt ? ProjectStorage::Number(receipt->ordinal) : V::makeNull()},
        {"segmentVerified", V::makeBool(receipt && receipt->verified)},
        {"sha256", receipt ? V::makeString(receipt->sha256) : V::makeNull()},
        {"written", receipt ? Boundary(receipt->raw.written) : V::makeNull()},
        {"flushed", receipt ? Boundary(receipt->raw.flushed) : V::makeNull()}});
}

// 准备只在集合Start前执行；失败没有原生责任，不保留无用writer租约。
bool ExecutionGroupArchive::Prepare(const std::wstring& directory, bool openExisting, bool autoSaveExecution)
{
    if (project_ || view_.configured)
    {
        view_.setup = {ProjectError::InvalidArgument, 0, "executionGroupArchiveAlreadyUsed"};
        return false;
    }
    view_.directory = directory;
    view_.configured = !directory.empty();
    view_.autoSaveExecution = autoSaveExecution;
    view_.exceptions.pendingRecords = 0; // 尚未附加任何owner，允许准备失败归还未使用的writer。
    view_.exceptions.nativeClean = true;
    if (directory.empty())
    {
        view_.exceptions.status = {ProjectError::NotOpen, 0, "executionGroupExceptionArchiveNotConfigured"};
        view_.setup = (openExisting || autoSaveExecution)
            ? ProjectResult{ProjectError::InvalidArgument, 0, "executionGroupProjectDirectoryRequired"} : ProjectResult{};
        return static_cast<bool>(view_.setup);
    }

    // 项目模式在请求时冻结，不以目录是否存在来猜新建还是打开。
    project_.emplace();
    view_.setup = openExisting ? project_->Open(directory, ProjectAccess::ReadWrite)
        : project_->Create(directory, {"Execution group observations", "Explicit member execution evidence"});
    if (view_.setup) view_.setup = project_->FreezeLocalSamplingEnvironment(); // 全部本地成员共用同次writer环境。
    if (view_.setup)
    {
        view_.projectId = project_->Info()->projectId;
        SampleInfo sample; // 所有成员附加前创建本轮采样，失败不启动任一目标。
        view_.setup = project_->CreateSample("Execution group observations", sample, {}, project_->FrozenSamplingEnvironment());
        if (view_.setup)
        {
            view_.sampleId = sample.sampleId;
            view_.writerHeld = true;
        }
    }
    if (!view_.setup)
    {
        project_->Close();
        project_.reset(); // 保留实际失败和已创建项目身份，但归还尚未使用的writer。
    }
    if (view_.setup && view_.writerHeld)
    {
        stackRules_ = Detection::LoadStackBehaviorRuleDatabase(); // 会话入口只加载一次；缺包在每份原文中保留load Unknown。
        stackInstructions_.Initialize(stackRules_);
    }
    return static_cast<bool>(view_.setup);
}

// 输入Start冻结的完整目录；先解析副本再统一提交，任何定义错误都在首个附加前停止。
bool ExecutionGroupArchive::ResolveSites(std::vector<native::ExecutionGroupSite>& sites)
{
    if (!ResolveSitesForSample(sites, view_.setup))
    {
        // Start之前尚无任何owner/队列；定义准入失败直接归还未使用租约。
        // 活集合追加不走本入口，不能借此跳过已有排空责任。
        if (project_)
        {
            project_->Close();
            project_.reset();
        }
        view_.writerHeld = false;
        return false;
    }
    return true;
}

// 输入本轮新增目录和独立状态槽；全部成功才替换目录，失败保留原站点和原项目租约。
bool ExecutionGroupArchive::ResolveSitesForSample(std::vector<native::ExecutionGroupSite>& sites, ProjectResult& status)
{
    status = {};
    auto resolved = sites; // 失败时不把部分成员的继承散列写回原目录。
    for (auto& site : resolved)
    {
        if (site.definitionId.empty())
        {
            continue; // 手工站点保持原语义，不要求必须存在项目定义。
        }
        if (!project_ || !view_.writerHeld || site.address || !site.rva || !site.exactExport.empty())
        {
            status = {ProjectError::InvalidArgument, 0, "executionGroupDefinitionProjectRvaRequired"};
            break;
        }
        std::uint32_t rva = 0; // 仅由本轮sample冻结配置解析，不读取项目后来修订。
        std::optional<std::string> hash; // 冻结的期望映像约束，由原native核验实际文件。
        std::optional<BreakpointCondition> condition; // 定义条件与映像约束一起由同一冻结sample读取。
        status = ResolveSampleImageDefinition(*project_, view_.sampleId, site.definitionId, site.modulePath, rva, &hash, &condition);
        if (!status)
        {
            break;
        }
        if (*site.rva != rva || (site.imageSha256 && hash && site.imageSha256 != hash))
        {
            status = {ProjectError::InvalidArgument, 0, "executionGroupDefinitionSiteMismatch"};
            break; // 手工输入不能覆盖冻结RVA或弱化已保存的映像散列。
        }
        if (hash)
        {
            site.imageSha256 = std::move(hash); // 未手填散列时继承冻结定义，不从磁盘同名文件补值。
        }
        status = PrepareSampleImageCondition(condition, site.conditionSource, site.condition);
        if (!status)
        {
            break; // 仍在目录副本中准备，任何失败都不附加本批新成员。
        }
    }
    if (!status)
    {
        return false;
    }
    sites = std::move(resolved);
    return true;
}

// 输入明确追加请求，沿原worker和冻结sample解析；不创建第二writer，也不改写已有成员目录。
native::ExecutionGroupResult ExecutionGroupArchive::AppendMembers(native::OwnedExecutionGroup& group,
    std::vector<native::ExecutionGroupSite> sites, bool explicitlyAuthorized, std::string_view collectionId)
{
    auto current = group.QueryWithoutCondition(); // 不求条件或继续任何已有成员。
    view_.memberSetup.reset();
    if (!explicitlyAuthorized || collectionId != current.collectionId || !native::OwnedExecutionGroup::CanAppendMembers(current))
    {
        return group.AppendMembers(std::move(sites), explicitlyAuthorized, collectionId); // 核心统一返回真实准入拒绝。
    }
    view_.memberSetup.emplace(); // 与初次setup分开，错误不阻塞已有成员保存/清退。
    if (!ResolveSitesForSample(sites, *view_.memberSetup))
    {
        // 没有可提交的完整目录；让原集合保留一份真实拒绝回执，定义失败细节独立留在memberSetup。
        return group.AppendMembers({}, explicitlyAuthorized, collectionId);
    }
    return group.AppendMembers(std::move(sites), explicitlyAuthorized, collectionId);
}

// 输入本次原成员和明确来源请求，输出独立API回执；原调试线程继续持有全部停止责任。
void ExecutionGroupArchive::CaptureApi(native::OwnedExecutionGroup& group,
    const native::ExecutionGroupSessionEntry& displayed, const NativeBoundApiRequest& request,
    const std::atomic_bool& cancel, const NativeBoundApiStartup& onStartup,
    const CooperativeApiCommitted& onCommitted, const CooperativeApiTransferCommitted& onTransfers)
{
    auto result = std::make_shared<NativeBoundApiResult>(); // 先公布本次身份，任何拒绝不能沿用上轮成功。
    result->request = request;
    result->sampleId = view_.sampleId;
    result->projectId = view_.projectId;
    apiCaptures_.push_back(result); // 替换最近API结果前保留原责任，业务调用之后无需再分配拥有权槽。
    view_.api = result;
    view_.apiOwner = displayed.owner;
    view_.apiBefore = {};
    view_.apiAfter = {};
    if (!project_ || !view_.writerHeld || !view_.setup)
    {
        result->rejection = NativeBoundApiRejection::ProjectUnavailable;
        result->admission = {ProjectError::NotOpen, 0, "executionGroupApiProjectRequired"};
        return;
    }
    const auto before = group.QueryWithoutCondition(); // 无条件回读全部成员，不自动释放同伴假条件。
    const auto member = std::find_if(before.members.begin(), before.members.end(), [&](const auto& item) {
        return item.owner == displayed.owner;
    }); // 只认本集合原owner，不从PID草稿或列表首行生成目标。
    if (member == before.members.end() || member->owner.sampleId != view_.sampleId ||
        member->control.pid != displayed.control.pid ||
        member->control.processCreationTime != displayed.control.processCreationTime ||
        !member->control.attached || !displayed.control.attached)
    {
        result->rejection = NativeBoundApiRejection::NativeUnavailable;
        result->admission = {ProjectError::InvalidArgument, 0, "executionGroupApiMemberChanged"};
        return;
    }
    view_.apiBefore = member->control;
    result->nativeTarget = {member->control.pid, member->control.processCreationTime, member->control.attached};
    const bool sourceIsMember = std::any_of(before.members.begin(), before.members.end(), [&](const auto& item) {
        return item.site.pid == request.sourcePid;
    }); // 任一集合目标都不能成为本次装载来源，避免在另一个已暂停owner内等待Agent。
    if (sourceIsMember)
    {
        result->rejection = NativeBoundApiRejection::SourceIsNativeTarget;
        result->admission = {ProjectError::InvalidArgument, 0, "executionGroupApiSourceIsMember"};
        return;
    }
    result->admission = {ProjectError::IoError, 0, "executionGroupApiCaptureInterrupted"}; // 异常路径不留下默认成功诊断。
    // 原项目与成员身份准入完成后才发布运行通知，不以输入草稿构造已提交水位。
    (void)CaptureNativeBoundApi(*project_, view_.sampleId, request, result->nativeTarget, cancel,
        onStartup, onCommitted, onTransfers, result.get());
    view_.apiCleanup.push_back(result->receipt.CleanupJson()); // 原来源先登记，投影失败也不丢责任。
    const auto after = group.QueryWithoutCondition(); // API清退后只回读，不Continue、不保存成员执行事件。
    const auto current = std::find_if(after.members.begin(), after.members.end(), [&](const auto& item) {
        return item.owner == displayed.owner;
    }); // 后置丢失保持空值，不能把前置快照当作仍持有的确认。
    if (current != after.members.end())
    {
        view_.apiAfter = current->control;
    }
}

// 输入唯一原成员与明确范围，输出逐页读取；失败不降级为实时读取，也不沿用旧成功字节。
void ExecutionGroupArchive::CaptureMemory(native::OwnedExecutionGroup& group,
    const native::ExecutionGroupSessionEntry& displayed, std::uint64_t address, std::uint64_t bytes,
    const std::atomic_bool* cancel)
{
    namespace memory = ks::cli::behavior_analysis::memory;
    memory::Plan plan; // 身份来自冻结原成员，不从当前输入框或候选对象补值。
    plan.sampleId = displayed.owner.sampleId;
    plan.target = {displayed.owner.sessionId, displayed.owner.epoch, displayed.control.processInstanceId,
        displayed.control.pid, displayed.control.processCreationTime}; // 无项目的控制场景保留会话局部标签。
    // 配置项目时，native和memory必须消费同一writer已冻结的真实环境；不另查询或借旧sample。
    const auto* environment = project_ ? project_->FrozenSamplingEnvironment() : nullptr;
    if (environment)
    {
        plan.target.machineId = environment->machineId;
        plan.target.bootId = environment->bootId;
    }
    plan.range = {address, bytes};
    plan.rounds = 2; // 单次CaptureSelectedMemory只实际读取首轮；复用共享Plan的最小轮数约定。
    plan.authorizedOwnedProcess = true; // 仅原集合Start明确授权过的精确成员能通过后续owner核对。
    auto rejected = std::make_shared<native::ProcessMemorySnapshotResult>(); // 参数失败也公布此次范围，旧结果不冒充新读取。
    rejected->request.plan = plan;
    rejected->request.source = native::ProcessMemorySource::HeldEvent;
    view_.memory.capture = rejected;
    view_.memory.duplicate = false;
    if ((project_ && !environment) || !address || !bytes || address > UINT64_MAX - bytes ||
        !ProjectStorage::NewId(plan.trackingEpoch))
    {
        rejected->stage = "execution-group-memory-invalid-range";
        rejected->win32Error = ERROR_INVALID_PARAMETER;
        return;
    }
    view_.memory.capture = std::make_shared<const native::ProcessMemorySnapshotResult>(group.CaptureMemory(displayed, plan, cancel));
}

// 输入当前实际读取对象，独立追加raw-memory；先占段状态，异常或坏尾不能被后续保存越过。
void ExecutionGroupArchive::SaveMemory(const std::shared_ptr<const native::ProcessMemorySnapshotResult>& displayed)
{
    auto& memory = view_.memory; // 保存状态和读取状态分别保留，后续Capture不覆盖首次追加失败。
    memory.duplicate = false;
    if (memory.appendBlocked)
    {
        return;
    }
    if (!project_ || !view_.writerHeld || !displayed || displayed != memory.capture ||
        displayed->request.plan.sampleId != view_.sampleId || !displayed->snapshot ||
        !displayed->snapshot->round || displayed->snapshot->round->pages.empty())
    {
        memory.status = {ProjectError::InvalidArgument, 0, "executionGroupMemorySnapshotRequired"};
        return;
    }
    if (displayed == memory.savedSource)
    {
        memory.duplicate = true;
        memory.status = {};
        return;
    }
    if (memoryOrdinal_ == UINT64_MAX)
    {
        memory.status = {ProjectError::LimitExceeded, 0, "executionGroupMemoryOrdinalLimit"};
        return;
    }
    memory.savedSource = displayed;
    memory.receipt.emplace();
    memory.status = {ProjectError::IoError, 0, "executionGroupMemoryWriteInterrupted"};
    memory.appendBlocked = true; // 即使写入器抛异常，catch发布时也能看见真实未决追加。
    memory.status = WriteProcessGroupMemorySnapshot(*project_, view_.sampleId, memoryOrdinal_, memoryPrevious_, *displayed, *memory.receipt);
    if (memory.status && memory.receipt->verified && memory.receipt->raw.flushed)
    {
        memoryPrevious_ = memory.receipt->raw.flushed->lastSequence;
        ++memoryOrdinal_;
        memory.appendBlocked = false;
    }
}

// 输入唯一成员的完整显示停点，保存原执行事件；内存读取本身不产生执行证据。
void ExecutionGroupArchive::Save(native::OwnedExecutionGroup& group,
    const native::ExecutionGroupSessionEntry& displayed)
{
    DrainExceptionRecords(group); // 显式执行保存也不能越过未决异常事务或借用它的共享段号。
    SaveEvent(group, displayed, view_.saved, view_.duplicate); // 手动保存不被后台自动批次覆盖。
}

// 只回读原控制与队列覆盖；无论是否配置项目都保留累计缺口，不ACK、不执行条件。
void ExecutionGroupArchive::ReadExceptionCoverage(native::OwnedExecutionGroup& group)
{
    auto& view = view_.exceptions; // 单独发布队列覆盖，不能从上次执行保存成功推断异常已归档。
    view.pendingRecords.reset(); // 本次回读失败不得沿用旧pending=0的关闭资格。
    view.nativeClean = false;
    const auto current = group.QueryWithoutCondition(); // 仅取得原控制结清状态及逐owner退役标记。
    const auto snapshots = group.ReadExceptionCoverage(); // 当前和退役原owner的轻量快照，不复制未ACK队列。
    std::vector<native::ExecutionGroupExceptionCoverage> coverage; // 完成摘要集合后才发布，失败不覆盖旧缺口。
    coverage.reserve(snapshots.size());
    std::uint64_t pending = 0; // 实际队列条数求和，不用可能饱和的queued-acknowledged推算。
    for (const auto& snapshot : snapshots)
    {
        if (snapshot.pendingRecords > UINT64_MAX - pending)
        {
            throw std::length_error("execution-group-exception-pending-capacity");
        }
        pending += snapshot.pendingRecords;
        const auto found = std::find_if(current.exceptionCoverage.begin(), current.exceptionCoverage.end(),
            [&](const auto& item) { return item.owner == snapshot.owner; }); // 按完整身份找原退役语义，不使用PID。
        coverage.push_back({snapshot.owner, snapshot.coverage, snapshot.pendingRecords,
            found != current.exceptionCoverage.end() && found->retired});
    }
    view.coverage = std::move(coverage);
    view.pendingRecords = pending;
    view.nativeClean = current.clean;
}

// 重试始终沿同一冻结事务；原刷盘/读回成功后推进一次流水，再精确ACK原队首。
bool ExecutionGroupArchive::FinishExceptionAppend(native::OwnedExecutionGroup& group)
{
    auto& view = view_.exceptions; // 原事务回执即使失败也由同一view持续引用。
    auto& pending = *pendingException_; // 只由Drain在原串行worker内建立和调用。
    auto& saved = *pending.save; // 原owner、原项及原receipt不能从当前选择替换。
    const bool complete = [&]() { // 每次尝试结束再复制发布，已公布快照不参与后续重试修改。
        if (!pending.transaction.Prepared())
        {
            const auto* predecessor = exceptionContext_.Prepare(*saved.record); // 各完整owner/强线程分别索引，不借当前选择。
            saved.status = PrepareNativeExceptionAppend(*project_, ordinal_, previousSequence_, *saved.record,
                pending.transaction, stackRules_.get(), std::nullopt, predecessor); // 可空image保持未采，不能从别的成员补名称。
            view.status = saved.status;
            if (!saved.status)
            {
                return false;
            }
        }
        saved.status = {ProjectError::IoError, 0, "executionGroupExceptionWriteInterrupted"};
        view.status = saved.status;
        ProjectNativeExecutionReceipt receipt; // 输出单独暂存；Write抛异常不能清掉上次实际receipt。
        saved.status = WriteNativeException(*project_, pending.transaction, receipt);
        saved.receipt = std::move(receipt); // 本事务内部保留真实水位，ACK重试只返已验坐标。
        view.status = saved.status;
        if (!saved.status)
        {
            return false; // 无本事务flushed证明的RecoveryRequired不补刷盘或忽略。
        }
        if (!pending.transaction.Verified() || !saved.receipt->verified || !saved.receipt->raw.flushed)
        {
            saved.status = {ProjectError::RecoveryRequired, 0, "executionGroupExceptionVerificationRequired"};
            view.status = saved.status;
            return false;
        }
        if (!saved.sequenceAdvanced)
        {
            previousSequence_ = saved.receipt->raw.flushed->lastSequence;
            ++ordinal_; // 建事务前核对真实段号边界；ACK失败不再次推进。
            ++view.verifiedRecords;
            saved.sequenceAdvanced = true;
        }
        view.pendingAck = true; // 执行writer在精确ACK成功之前不能越过这个异常事务。
        saved.status = {ProjectError::RecoveryRequired, 0, "executionGroupExceptionAckPending"};
        view.status = saved.status;
        if (!group.AcknowledgeExceptionRecord(saved.owner, saved.record->key))
        {
            return false; // 保留原事务/receipt/已推进位；显式重试不重复写入。
        }
        saved.acknowledged = true;
        exceptionContext_.Commit(); // 无分配；后续快照发布失败时原幂等ACK重试不会二次消费前序。
        saved.status = {};
        view.status = {};
        view.pendingAck = false;
        return true;
    }();
    view.saved = std::make_shared<const ExecutionGroupExceptionSave>(saved); // UI读取的旧修订永久保持原值。
    if (complete)
    {
        pendingException_.reset(); // ACK后快照发布成功才释放；分配失败仍可用同一幂等ACK恢复。
    }
    return complete;
}

// Observe及关闭均从这里排空；一轮只消费实际读取批次，实时新尾由下一轮读回，不创建忙循环。
bool ExecutionGroupArchive::DrainExceptionRecords(native::OwnedExecutionGroup& group)
{
    if (!DrainImageLoadSources(group, false, true)) return false; // 原终态事务不得被异常/栈的新段越过。
    // 已冻结异常先完成原事务；准备前失败也须先回读coverage并返回停止，禁止新栈记录越过。
    // 无项目模式不借未归档pending阻止原控制生命周期释放。
    if ((pendingException_ || (view_.configured && view_.exceptions.stopped)) &&
        !DrainExceptionRecordsOnly(group, true)) return false;
    const bool stacked = stackInstructions_.DrainGroup(project_ ? &*project_ : nullptr, view_.sampleId,
        ordinal_, previousSequence_, group, false, false, view_.appendBlocked);
    view_.stackInstructions = stackInstructions_.Describe();
    if (!stacked) return false;
    const bool exceptions = DrainExceptionRecordsOnly(group);
    if (!exceptions && view_.configured) return false;
    const bool images = DrainImageLoadSources(group);
    return exceptions && images;
}

bool ExecutionGroupArchive::DrainImageLoadSources(native::OwnedExecutionGroup& group, bool retry, bool pendingOnly)
{
    const auto project = project_ ? &*project_ : nullptr;
    const bool drained = pendingOnly ? imageLoads_.ResumePending(project, view_.sampleId, ordinal_, previousSequence_,
        retry, view_.appendBlocked) : imageLoads_.DrainGroup(project, view_.sampleId, ordinal_, previousSequence_, group,
            retry, view_.appendBlocked);
    view_.imageLoadJournals = imageLoads_.Describe();
    return drained;
}

bool ExecutionGroupArchive::DrainExceptionRecordsOnly(native::OwnedExecutionGroup& group, bool pendingOnly)
{
    auto& view = view_.exceptions; // 异常存储状态独立于执行自动保存策略及原控制状态。
    try
    {
        ReadExceptionCoverage(group); // 停止自动写入或无项目时仅取实际pending和永久覆盖缺口。
        if (!view_.configured)
        {
            view.status = {ProjectError::NotOpen, 0, "executionGroupExceptionArchiveNotConfigured"};
            return false; // 控制模式不ACK原项，不把未配置档案伪装为已归档。
        }
        if (view.stopped) return false; // 失败必须用户显式Retry；正常250ms回读不重试磁盘或ACK。
        if (!project_ || !view_.writerHeld || !view_.setup)
        {
            if (view.pendingRecords && !*view.pendingRecords && !pendingException_)
            {
                return true; // 未附加准备失败或已经正式关闭后没有新的待归档责任。
            }
            view.status = {ProjectError::NotOpen, 0, "executionGroupExceptionWriterRequired"};
            view.stopped = true;
            return false;
        }
        if (view.pendingRecords && !*view.pendingRecords && !pendingException_)
        {
            view.status = {};
            return true; // 执行坏尾无异常待写时仍允许结束；不把旧执行失败变成虚假的异常未排空。
        }
        if (view_.appendBlocked)
        {
            view.status = {ProjectError::RecoveryRequired, 0, "executionGroupNativeLaneAppendBlocked"};
            view.stopped = true;
            return false; // 执行writer已有坏尾，异常同lane不能跳过它占用下一段。
        }
        if (pendingException_)
        {
            view.stopped = true; // 事务抛异常时仍停止自动尝试，保留原项及刷盘证据。
            if (!FinishExceptionAppend(group)) return false;
            view.stopped = false;
            ReadExceptionCoverage(group); // ACK重试成功仅回读水位，随后另取真实新队首。
            if (pendingOnly) return true;
            if (view.pendingRecords && !*view.pendingRecords)
            {
                view.status = {};
                return ExceptionRecordsDrained(); // loader由外层同lane排空，避免clean时相互等待。
            }
        }
        const auto batches = group.ReadExceptionRecords(); // 仅实际写入路径取得完整无上限批次，不重复处理已ACK旧项。
        for (const auto& batch : batches)
        {
            for (const auto& record : batch.records)
            {
                if (!record || !record->snapshot || record->snapshot->owner != batch.owner ||
                    batch.owner.sampleId != view_.sampleId)
                {
                    view.status = {ProjectError::InvalidArgument, 0, "executionGroupExceptionOwnerMismatch"};
                    view.stopped = true;
                    return false;
                }
                if (ordinal_ == UINT64_MAX)
                {
                    view.status = {ProjectError::LimitExceeded, 0, "executionGroupExceptionOrdinalLimit"};
                    view.stopped = true;
                    return false;
                }
                auto pending = std::make_unique<PendingException>(); // 写前先取得持久拥有权，任何失败不删除原队首。
                pending->save = std::make_shared<ExecutionGroupExceptionSave>();
                pending->save->owner = batch.owner;
                pending->save->record = record;
                pending->save->status = {ProjectError::IoError, 0, "executionGroupExceptionPrepareInterrupted"};
                view.saved = std::make_shared<const ExecutionGroupExceptionSave>(*pending->save); // 写前独立冻结，重试不修改读侧旧快照。
                pendingException_ = std::move(pending);
                view.stopped = true;
                if (!FinishExceptionAppend(group)) return false;
                view.stopped = false;
            }
        }
        ReadExceptionCoverage(group); // 实际ACK后回读累计水位和新尾；clean之后也要取得真实pending=0。
        view.status = {};
        return ExceptionRecordsDrained();
    }
    catch (...)
    {
        view.stopped = true; // 读队列、分配、刷盘或ACK异常均保留原对象及租约，不触发业务Continue。
        view.status = {ProjectError::IoError, 0, "executionGroupExceptionDrainInterrupted"};
        if (pendingException_)
        {
            pendingException_->save->status = view.status;
            try
            {
                view.saved = std::make_shared<const ExecutionGroupExceptionSave>(*pendingException_->save); // 尽力发布实际中断回执。
            }
            catch (...)
            {
                // 资源不足时保留旧快照和stopped；原事务仍完整留在worker，不假装本次已保存。
            }
        }
        return false;
    }
}

// 显式关闭/再次关闭只允许一次新尝试；失败会重新置停止位，后台轮询不得解除它。
bool ExecutionGroupArchive::RetryExceptionArchive(native::OwnedExecutionGroup& group)
{
    if (!DrainImageLoadSources(group, true, true)) return false;
    view_.exceptions.stopped = false;
    if (pendingException_ && !DrainExceptionRecordsOnly(group, true)) return false;
    const bool stacked = stackInstructions_.DrainGroup(project_ ? &*project_ : nullptr, view_.sampleId,
        ordinal_, previousSequence_, group, true, false, view_.appendBlocked);
    view_.stackInstructions = stackInstructions_.Describe();
    if (!stacked) return false;
    const bool exceptions = DrainExceptionRecordsOnly(group);
    if (!exceptions && view_.configured) return false;
    const bool images = DrainImageLoadSources(group, true);
    return exceptions && images;
}

// 只读生命周期门槛；未配置模式可结束控制，但独立view始终保留未归档诊断且不ACK原项。
bool ExecutionGroupArchive::ExceptionDrainComplete() const noexcept
{
    return ExceptionRecordsDrained() && !imageLoads_.HasPendingTransaction() && !imageLoads_.Failed() &&
        (!view_.configured || !view_.writerHeld || !view_.exceptions.nativeClean || imageLoads_.ReadyToRelease());
}

bool ExecutionGroupArchive::ExceptionRecordsDrained() const noexcept
{
    return !view_.configured || (!view_.exceptions.stopped && !pendingException_ &&
        view_.exceptions.pendingRecords && *view_.exceptions.pendingRecords == 0 && stackInstructions_.ReadyToRelease());
}

// 输入正常条件处理后的集合快照，先排异常再保存执行及映像页写；不借执行资格保存应用异常。
void ExecutionGroupArchive::Observe(native::OwnedExecutionGroup& group, const native::ExecutionGroupResult& observed)
{
    if (!DrainExceptionRecords(group)) return; // 必须先于autoSave门槛；异常事实不借执行事件保存资格。
    if (!view_.autoSaveExecution || view_.autoSaveStopped || !view_.writerHeld || !view_.setup)
    {
        return;
    }
    try
    {
        bool startedBatch = false; // 无新事件时保留上次自动回执，而不是每250ms抹成空成功。
        for (const auto& member : observed.members)
        {
            const auto execution = native::NativeExecutionFromOwnedStop(member.control); // 普通数据写与手动暂停没有执行证据。
            const auto write = native::NativeImageWriteFromOwnedStop(member.control); // 页写前后分别由原owner发布事件。
            const auto* event = write ? &write->event : execution ? &execution->event : nullptr; // 按事件去重，不合并同一写事务的前后阶段。
            if (!event || journal_.contains({event->backendInstanceId, event->serial}))
            {
                continue;
            }
            if (!startedBatch)
            {
                view_.automatic.clear();
                startedBatch = true;
            }
            view_.automatic.emplace_back(); // 先保留发布位置，写入异常也不会仅显示旧成功。
            bool duplicate = false; // 共用保存器二次回读时仍以完整事件核验，不依赖上次GUI投影。
            view_.autoSaveStopped = true; // 仅当本次完整成功后复位；异常及存储失败不循环重试。
            SaveEvent(group, {member.owner, member.control}, view_.automatic.back(), duplicate);
            view_.automaticStatus = view_.automatic.back()->status;
            if (!view_.automaticStatus)
            {
                return; // 不Continue、不重建writer；原成员的停止和恢复责任保持原样。
            }
            view_.autoSaveStopped = false;
        }
    }
    catch (...)
    {
        view_.autoSaveStopped = true;
        view_.automaticStatus = {ProjectError::IoError, 0, "executionGroupAutomaticSaveInterrupted"};
        // 可选归档失败不传播成主会话Close；写入器已有appendBlocked及firstFailure仍保留原坏尾责任。
    }
}

// 手动与自动保存共用原写入链和原生核验；published指向各自回执，不相互覆盖最近操作。
void ExecutionGroupArchive::SaveEvent(native::OwnedExecutionGroup& group,
    const native::ExecutionGroupSessionEntry& displayed,
    std::shared_ptr<const ExecutionGroupExecutionSave>& published, bool& duplicate)
{
    auto saved = std::make_shared<ExecutionGroupExecutionSave>(); // 本次所有失败路径均有独立回执。
    saved->owner = displayed.owner;
    published = saved;
    duplicate = false;
    if (!project_ || !view_.writerHeld || !view_.setup || view_.sampleId.empty())
    {
        saved->status = {ProjectError::NotOpen, 0, "executionGroupArchiveRequired"};
        return;
    }
    const auto current = group.QueryWithoutCondition(); // 不处理其它成员的假条件或合作Gate。
    const auto member = std::find_if(current.members.begin(), current.members.end(), [&](const auto& item) {
        return item.owner == displayed.owner;
    });
    if (member == current.members.end() || member->owner.sampleId != view_.sampleId ||
        !native::OwnedExecutionGroup::Matches(displayed.control, member->control))
    {
        saved->status = {ProjectError::InvalidArgument, 0, "executionGroupExecutionStopChanged"};
        return;
    }
    saved->observation = native::NativeExecutionFromOwnedStop(member->control);
    saved->imageWriteObservation = native::NativeImageWriteFromOwnedStop(member->control);
    if (!saved->observation && !saved->imageWriteObservation)
    {
        saved->status = {ProjectError::InvalidArgument, 0, "executionGroupExecutionEvidenceRequired"};
        return; // ManualPause或普通数据写入不伪造执行/映像页写观察。
    }

    // backend/serial在成员间独立；旧事件重放即使遇到后来坏尾也只能返回原坐标。
    const auto& event = saved->imageWriteObservation ? saved->imageWriteObservation->event :
        saved->observation->event; // 本次原owner事件，不使用客户端索引或写事务sequence。
    const auto key = std::make_pair(event.backendInstanceId, event.serial); // 原成员事件唯一键。
    if (const auto found = journal_.find(key); found != journal_.end())
    {
        published = found->second;
        duplicate = true;
        return;
    }
    if (view_.appendBlocked)
    {
        saved->status = {ProjectError::IoError, 0, "executionGroupExecutionAppendBlocked"};
        return;
    }
    if (!ExceptionDrainComplete())
    {
        saved->status = {ProjectError::RecoveryRequired, 0, "executionGroupExceptionTransactionPending"};
        return; // 已验证但ACK失败也继续占住通道，不允许执行writer越过未确认原项。
    }
    if (ordinal_ == UINT64_MAX)
    {
        saved->status = {ProjectError::LimitExceeded, 0, "executionGroupExecutionSaveLimit"};
        return;
    }

    // 在写入前分配去重节点，异常后不能以同一事件重试覆盖可能已写的段。
    journal_.emplace(key, saved);
    saved->status = {ProjectError::IoError, 0, "executionGroupExecutionWriteInterrupted"};
    view_.appendBlocked = true;
    view_.firstFailure = saved;
    saved->receipt.emplace();
    saved->status = WriteNativeExecution(*project_, member->owner, ordinal_, previousSequence_, member->control, *saved->receipt);
    if (!saved->status)
    {
        return; // 原始写入/刷盘/核验失败留在本回执，不跳段追加。
    }
    previousSequence_ = saved->receipt->raw.flushed->lastSequence;
    ++ordinal_;
    ++view_.verifiedExecutionSaves;
    view_.appendBlocked = false;
    view_.firstFailure.reset();
}

// 调用方已确认全体原owner clean；项目释放不会抹去最后保存坐标及失败诊断。
void ExecutionGroupArchive::Close()
{
    if (!ApiCleanupComplete()) return; // native clean仅清除原生责任，原API未清时继续持有同一writer。
    if (!ExceptionDrainComplete()) return; // 有未确认异常尾或未决事务时不归还原writer租约。
    if (project_)
    {
        project_->Close();
        project_.reset();
    }
    view_.writerHeld = false;
}

// 输入为原worker显式Close；先更新每份原会话，再一次性发布当前恢复值。
bool ExecutionGroupArchive::RetryApiCleanup()
{
    view_.apiCleanupException = false; // 一次显式动作独立记录，不重写首次归档或失败。
    for (const auto& capture : apiCaptures_)
    {
        try
        {
            if (!capture->receipt.CleanupComplete())
            {
                capture->receipt.RetryCleanup(); // 某来源失败仍尝试本次其它原来源。
            }
        }
        catch (...)
        {
            view_.apiCleanupException = true; // 异常明确投影，原receipt继续持有责任。
        }
    }
    try
    {
        std::vector<Evidence::JsonValue> snapshots; // 先完成整批投影，再替换上次有效快照。
        for (const auto& capture : apiCaptures_)
        {
            snapshots.push_back(capture->receipt.CleanupJson());
        }
        view_.apiCleanup = std::move(snapshots);
    }
    catch (...)
    {
        view_.apiCleanupException = true; // 状态复制失败不再次STOP，也不清空已有诊断。
    }
    return ApiCleanupComplete();
}

// 无输入；只读原会话缓存并输出全清确认，文件消失和raw PID不参与判断。
bool ExecutionGroupArchive::ApiCleanupComplete() const
{
    for (const auto& capture : apiCaptures_)
    {
        if (!capture->receipt.CleanupComplete())
        {
            return false; // 任一原API/配套来源未确认，都保留唯一writer。
        }
    }
    return true;
}

} // namespace Ksword::BehaviorAnalysis
