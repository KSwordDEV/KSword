#include "OwnedDataWatchSession.h"
#include "NativeImageWriteContinuity.h"
#include "NativeStopCondition.h"
#include "CooperativeBreakpointGate.h"
#include "NativeExecutionEvidence.h"

#include "../Project/ProjectStorage.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/file/pe_analyzer.h"

#include <algorithm>
#include <limits>
#include <optional>
#include <utility>

namespace ks::cli::behavior_analysis::control {
namespace {

namespace storage = Ksword::BehaviorAnalysis::ProjectStorage;
namespace rules = Ksword::BehaviorAnalysis::Rules;
constexpr std::string_view kOptInExport = "KSwordBehaviorAnalysisDataWatchV1";

// 写入变化与执行进入尝试均属观测；字段目录按键排序，未采集字段保持未知。
constexpr auto kConditionPhase = rules::Phase::Observation;

// 将本端拒绝原因附在已有快照上，避免把先前的继续回执归给本次请求。
NativeControlResult Reject(NativeControlResult result, const char* stage, DWORD error, LedgerResult reason)
{
    result.status = NativeControlStatus::Rejected;
    result.stage = stage;
    result.win32Error = error;
    result.ledgerResult = reason;
    result.release.reset();
    result.releaseRequestId.reset();
    return result;
}

// 启动入口只接普通本机 EXE 路径、单一 ASCII 导出和支持的硬件范围。
bool ValidStart(const std::wstring& path, const std::string& name, std::uint32_t width, bool execute)
{
    return path.size() > 7 && path.size() < MAX_PATH &&
        ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) &&
        path[1] == L':' && path[2] == L'\\' && path.find_last_of(L'\\') > 2 && path.find(L'\0') == path.npos &&
        path.find_first_of(L"\"\r\n:/", 2) == path.npos &&
        CompareStringOrdinal(path.data() + path.size() - 4, 4, L".exe", 4, TRUE) == CSTR_EQUAL &&
        !name.empty() && name.size() <= 255 && name != kOptInExport &&
        std::all_of(name.begin(), name.end(), [](char c) { return c >= 0x21 && c <= 0x7e; }) &&
        (execute ? width == 0 : (width == 1 || width == 2 || width == 4 || width == 8));
}

// 在已有 PE 解析结果中查找唯一的精确导出。拒绝序号别名重复及转发导出。
std::uint32_t ExportRva(const ks::file::PeExportSummary& exports, const std::wstring& name)
{
    std::uint32_t rva = 0;
    for (const auto& symbol : exports.symbols) {
        const auto matches = std::count(symbol.names.begin(), symbol.names.end(), name);
        if (!matches) {
            continue;
        }
        if (matches != 1 || rva || symbol.isForwarder || !symbol.rva) {
            return 0;
        }
        rva = symbol.rva;
    }
    return rva;
}

// 找到完整包含范围的单一映像段。偏移和长度均使用 PE 的 RVA 坐标。
const ks::file::PeSectionSummary* ImageSection(const ks::file::PeAnalysisResult& image,
    std::uint32_t rva, std::uint32_t width)
{
    if (!rva || rva >= image.sizeOfImage || width > image.sizeOfImage - rva) {
        return nullptr;
    }
    const ks::file::PeSectionSummary* found = nullptr;
    for (const auto& section : image.sections) {
        if (rva >= section.virtualAddress && width <= section.virtualSize &&
            rva - section.virtualAddress <= section.virtualSize - width) {
            if (found) {
                return nullptr;
            }
            found = &section;
        }
    }
    return found;
}

// 调用者持有目录和文件固定句柄。复用 Qt-free 文件读取和导出解析，返回盘上准入失败原因。
std::optional<NativeControlResult> CheckImage(const std::wstring& path, const std::string& exportName,
    std::uint32_t width, bool indirect, bool execute)
{
    DWORD binaryType = 0;
    if (!GetBinaryTypeW(path.c_str(), &binaryType) || binaryType != SCS_64BIT_BINARY) {
        return Reject({}, "data-watch-requires-executable", ERROR_BAD_EXE_FORMAT, LedgerResult::InvalidEvidence);
    }
    const auto image = ks::file::AnalyzePeFileShared(path, false);
    if (!image || !image->success || !image->isPe64 || image->machine != IMAGE_FILE_MACHINE_AMD64 ||
        !image->exports.complete || !image->exports.namesComplete ||
        (image->subsystem != IMAGE_SUBSYSTEM_WINDOWS_GUI && image->subsystem != IMAGE_SUBSYSTEM_WINDOWS_CUI)) {
        return Reject({}, "data-watch-requires-amd64-image", ERROR_BAD_EXE_FORMAT, LedgerResult::InvalidEvidence);
    }

    // 标记只用作合作声明。执行selector可在只读或可写映像数据段，写模式仍要求可写。
    const auto marker = ExportRva(image->exports, storage::WideAscii(kOptInExport));
    if (!ImageSection(*image, marker, 1)) {
        return Reject({}, "data-watch-opt-in-export-required", ERROR_PROC_NOT_FOUND, LedgerResult::InvalidEvidence);
    }
    const auto site = ExportRva(image->exports, storage::WideAscii(exportName));
    const auto exportBytes = indirect ? 8u : width; // 指针导出本身总是一个完整的 AMD64 指针。
    const auto* section = ImageSection(*image, site, exportBytes);
    if (!section || site % exportBytes ||
        !(section->characteristics & (execute ? IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE : IMAGE_SCN_MEM_WRITE)) ||
        (section->characteristics & IMAGE_SCN_MEM_EXECUTE)) {
        return Reject({}, "data-watch-aligned-data-export-required", ERROR_INVALID_ADDRESS, LedgerResult::InvalidEvidence);
    }
    return std::nullopt;
}

// 按返回的进程对象查询架构，宿主和子进程均要求原生 AMD64。
bool IsNativeAmd64(HANDLE process)
{
    USHORT machine = IMAGE_FILE_MACHINE_UNKNOWN;
    USHORT native = IMAGE_FILE_MACHINE_UNKNOWN;
    return IsWow64Process2(process, &machine, &native) && machine == IMAGE_FILE_MACHINE_UNKNOWN &&
        native == IMAGE_FILE_MACHINE_AMD64;
}

} // namespace

struct OwnedDataWatchSession::AbortedLaunch {
    storage::Handle process; // 创建时取得的自有子进程句柄。
    NativeControlResult failure; // 原始启动拒绝原因，退出确认后回读。
    bool terminationRequested = false; // Win32 是否已接受撤销这次启动。
    DWORD terminationError = ERROR_SUCCESS;
};

OwnedDataWatchSession::OwnedDataWatchSession(bool holdUnknownCondition, HANDLE publicationEvent)
    : publicationEvent_(publicationEvent), holdUnknownCondition_(holdUnknownCondition)
{
    // 策略属于原会话，所有Query/Continue/Step复用同一求值与资格路径。
}
OwnedDataWatchSession::~OwnedDataWatchSession() = default;

NativeControlResult OwnedDataWatchSession::Start(const std::wstring& requestedPath, const std::string& exportName,
    std::uint32_t width, rules::PreparedPredicate condition, bool indirect, std::string_view sampleId)
{
    // 旧API保持写入语义，零宽度仍由公共准入拒绝。
    return StartBound(requestedPath, exportName, width, std::move(condition), indirect, sampleId, false);
}

NativeControlResult OwnedDataWatchSession::StartPrivateExecution(const std::wstring& path, const std::string& exportName,
    rules::PreparedPredicate condition, std::string_view sampleId)
{
    // 明确的执行入口使用8字节selector，但不向原生层申请任何数据写入范围。
    return StartBound(path, exportName, 0, std::move(condition), true, sampleId, true);
}

// 通用EXE启动只使用原owner，不经过合作标记、指针导出或Ready/Gate链路。
NativeControlResult OwnedDataWatchSession::StartSuspendedImage(const std::wstring& path,
    std::optional<std::uint32_t> rva, rules::PreparedPredicate condition, std::string_view sampleId,
    const SuspendedImageLaunchOptions& options)
{
    if (owner_ || aborted_ || imageLaunch_ || closing_)
    {
        return Reject(Query(), "data-watch-session-already-used", ERROR_BUSY, LedgerResult::InvalidTransition);
    }
    if ((!sampleId.empty() && !storage::IsUuid(sampleId)) || (rva && !*rva))
    {
        return Reject({}, "image-launch-invalid-sample-or-rva", ERROR_INVALID_PARAMETER, LedgerResult::InvalidEvidence);
    }
    NativeBreakpointRequest request; // 原sample、session和backend身份在任何创建副作用前准备。
    if (!sampleId.empty())
    {
        identity_.sampleId = sampleId;
    }
    if ((sampleId.empty() && !storage::NewId(identity_.sampleId)) || !storage::NewId(identity_.sessionId) ||
        !storage::NewId(identity_.epoch) || !storage::NewId(identity_.backendInstanceId) ||
        !storage::NewId(request.target.requestId))
    {
        return Reject({}, "data-watch-allocate-identities", ERROR_GEN_FAILURE, LedgerResult::InvalidEvidence);
    }
    request.target.explicitlyAuthorized = true;
    request.target.disposition = NativeTargetDisposition::ResumeAndDetach;
    request.rva = rva;
    condition_ = std::move(condition); // 初始入口可带条件，后续命中仍按同一冻结谓词处理。
    owner_ = std::make_unique<NativeDebugOwner>(identity_, publicationEvent_);
    imageLaunch_ = std::make_unique<SuspendedImageLaunch>();
    return ApplyCondition(imageLaunch_->Start(*owner_, std::move(request), path, options));
}

std::optional<SuspendedImageLaunchReceipt> OwnedDataWatchSession::LaunchReceipt() const
{
    return imageLaunch_ ? std::optional{imageLaunch_->Receipt()} : std::nullopt;
}

NativeControlResult OwnedDataWatchSession::AttachPrivateAddress(std::uint32_t pid, std::uint64_t creationFileTime,
    std::uint64_t address, std::uint32_t width, rules::PreparedPredicate condition, std::string_view sampleId,
    std::uint64_t privateRangeBytes, bool observationOnly,
    std::uint32_t monitoredTid, std::uint64_t monitoredThreadCreation, bool imageWritePages,
    const NativeColdExecutionArmOptions& coldExecutionArm, bool retainDebugThreadEntries, bool holdBreakpointExceptions,
    bool imageWriteProcess)
{
    if (owner_ || aborted_ || closing_)
        return Reject(Query(), "data-watch-session-already-used", ERROR_BUSY, LedgerResult::InvalidTransition);
    if (!pid || !creationFileTime || (!address && !observationOnly) ||
        (width != 0 && width != 1 && width != 2 && width != 4 && width != 8) || (privateRangeBytes && width) ||
        (imageWritePages && !imageWriteProcess && (!privateRangeBytes || observationOnly || monitoredTid)) ||
        (imageWriteProcess && (!imageWritePages || !observationOnly || address || privateRangeBytes || width || monitoredTid ||
            coldExecutionArm.boundaryPolicy != NativeColdBoundaryPolicy::Disabled)) ||
        (!sampleId.empty() && !storage::IsUuid(sampleId)))
        return Reject({}, "data-watch-private-address-required", ERROR_INVALID_PARAMETER, LedgerResult::InvalidEvidence);
    if (imageWritePages && condition.valid())
        return Reject({}, "image-write-condition-unsupported", ERROR_NOT_SUPPORTED, LedgerResult::InvalidEvidence);

    NativeBreakpointRequest request;
    if (!sampleId.empty()) identity_.sampleId = sampleId;
    if ((sampleId.empty() && !storage::NewId(identity_.sampleId)) || !storage::NewId(identity_.sessionId) ||
        !storage::NewId(identity_.epoch) || !storage::NewId(identity_.backendInstanceId) ||
        !storage::NewId(request.target.requestId))
        return Reject({}, "data-watch-allocate-identities", ERROR_GEN_FAILURE, LedgerResult::InvalidEvidence);
    request.target.pid = pid;
    request.target.processCreationTime = creationFileTime;
    request.target.explicitlyAuthorized = true;
    request.target.disposition = NativeTargetDisposition::ResumeAndDetach;
    request.privateAddress = address;
    request.privateRangeBytes = privateRangeBytes; // 非零使用原owner的NX范围机制，单地址仍保持DR0。
    request.imageWritePages = imageWritePages; // 映像范围复用页账，但撤W并保留原执行权限。
    request.imageWriteProcess = imageWriteProcess;
    request.writeWatchBytes = width;
    request.observationOnly = observationOnly; // 可选断点不选时仍沿原owner附加，不制造占位站点。
    request.coldExecutionArm = coldExecutionArm;
    request.holdBreakpointExceptions = holdBreakpointExceptions;
    request.retainDebugThreadEntries = retainDebugThreadEntries && !monitoredTid;
    request.monitoredTid = monitoredTid;
    request.monitoredThreadCreation = monitoredThreadCreation;
    condition_ = std::move(condition);
    // 同一owner处理真实附加、已有线程和后续CREATE_THREAD，不建立另一条暂停链。
    owner_ = std::make_unique<NativeDebugOwner>(identity_, publicationEvent_);
    auto state = owner_->ArmBreakpoint(request);
    if (!state.pid) {
        state.pid = pid;
        state.processCreationTime = creationFileTime;
    }
    return ApplyCondition(std::move(state));
}

NativeControlResult OwnedDataWatchSession::AttachSelectedStack(std::uint32_t pid, std::uint64_t creationFileTime,
    std::uint32_t tid, std::uint64_t threadCreation, std::uint64_t address, std::uint32_t width,
    const NativeSelectedStackDeclaration& declaration, std::string_view sampleId) {
    if (owner_ || aborted_ || closing_ || !storage::IsUuid(sampleId))
        return Reject(QueryWithoutCondition(), "selected-stack-new-session-and-sample-required", ERROR_INVALID_PARAMETER, LedgerResult::InvalidTransition);
    identity_.sampleId = sampleId;
    NativeBreakpointRequest request;
    if (!storage::NewId(identity_.sessionId) || !storage::NewId(identity_.epoch) ||
        !storage::NewId(identity_.backendInstanceId) || !storage::NewId(request.target.requestId))
        return Reject({}, "selected-stack-identity-allocation", ERROR_NOT_ENOUGH_MEMORY, LedgerResult::InvalidEvidence);
    request.target.pid = pid; request.target.processCreationTime = creationFileTime;
    request.target.explicitlyAuthorized = true; request.target.disposition = NativeTargetDisposition::ResumeAndDetach;
    request.privateAddress = address; request.writeWatchBytes = width;
    request.monitoredTid = tid; request.monitoredThreadCreation = threadCreation; request.selectedStack = declaration;
    owner_ = std::make_unique<NativeDebugOwner>(identity_, publicationEvent_);
    return owner_->ArmBreakpoint(request); // 不应用条件、不消费不可变待ACK事实。
}
NativeSelectedStackBatch OwnedDataWatchSession::ReadSelectedStackRecords() {
    return owner_ ? owner_->ReadSelectedStackRecords() : NativeSelectedStackBatch{};
}
NativeSelectedStackEvidenceBatch OwnedDataWatchSession::ReadSelectedStackEvidence() {
    return owner_ ? owner_->ReadSelectedStackEvidence() : NativeSelectedStackEvidenceBatch{};
}
bool OwnedDataWatchSession::AcknowledgeSelectedStackRecord(const OwnerIdentity& owner, std::string_view lease, std::uint64_t sequence) {
    return owner_ && owner_->AcknowledgeSelectedStackRecord(owner, lease, sequence);
}
NativeControlResult OwnedDataWatchSession::EndSelectedStackLease(std::string_view lease) {
    return owner_ ? owner_->EndSelectedStackLease(identity_, lease) : NativeControlResult{};
}

NativeControlResult OwnedDataWatchSession::StartBound(const std::wstring& requestedPath, const std::string& exportName,
    std::uint32_t width, rules::PreparedPredicate condition, bool indirect, std::string_view sampleId, bool execute)
{
    if (owner_ || aborted_ || closing_) {
        return Reject(Query(), "data-watch-session-already-used", ERROR_BUSY, LedgerResult::InvalidTransition);
    }
    if (!sampleId.empty() && !storage::IsUuid(sampleId)) {
        return Reject({}, "data-watch-invalid-sample", ERROR_INVALID_PARAMETER, LedgerResult::InvalidEvidence);
    }
    // 文件选择器可能返回正斜线。转换分隔符后按同一普通 DOS 路径规则核对。
    auto selectedPath = requestedPath;
    std::replace(selectedPath.begin(), selectedPath.end(), L'/', L'\\');
    if (!ValidStart(selectedPath, exportName, width, execute) || (execute && !indirect)) {
        return Reject({}, "data-watch-explicit-start-required", ERROR_INVALID_PARAMETER, LedgerResult::InvalidEvidence);
    }
    if (!IsNativeAmd64(GetCurrentProcess())) {
        return Reject({}, "data-watch-native-amd64-host-required", ERROR_NOT_SUPPORTED, LedgerResult::InvalidEvidence);
    }

    // 固定本机目录链及实际文件。读权限共享，写入、替换及重解析均不可通过此路径发生。
    const auto separator = selectedPath.find_last_of(L'\\');
    const auto name = std::wstring_view(selectedPath).substr(separator + 1);
    storage::Directory directory;
    auto pinned = storage::OpenRoot(selectedPath.substr(0, separator), false, false, directory);
    storage::Handle executable;
    if (pinned) {
        pinned = storage::OpenReadOnlyImage(directory, name, executable); // 只读映像允许合法硬链接，不套项目正文写入约束。
    }
    if (!pinned) {
        return Reject({}, "data-watch-pin-image", pinned.nativeError ? pinned.nativeError : ERROR_BAD_PATHNAME,
            LedgerResult::InvalidEvidence);
    }
    const std::wstring folder = directory.path.substr(4); // 去掉固定目录的扩展 DOS 前缀，供实时映像解析。
    const std::wstring path = folder + L"\\" + std::wstring(name);
    if (path.size() >= MAX_PATH) {
        return Reject({}, "data-watch-image-path-too-long", ERROR_FILENAME_EXCED_RANGE, LedgerResult::InvalidEvidence);
    }
    if (auto failure = CheckImage(path, exportName, width, indirect, execute)) {
        return std::move(*failure);
    }

    // 复用 CLI 的 ID 生成入口。由 NativeDebugOwner 检查子进程的真实身份并武装关注点。
    NativeBreakpointRequest breakpoint;
    if (!sampleId.empty()) identity_.sampleId = sampleId;
    if ((sampleId.empty() && !storage::NewId(identity_.sampleId)) || !storage::NewId(identity_.sessionId) ||
        !storage::NewId(identity_.epoch) || !storage::NewId(identity_.backendInstanceId) ||
        !storage::NewId(breakpoint.target.requestId)) {
        return Reject({}, "data-watch-allocate-identities", ERROR_GEN_FAILURE, LedgerResult::InvalidEvidence);
    }
    breakpoint.target.explicitlyAuthorized = true;
    breakpoint.target.disposition = NativeTargetDisposition::ResumeAndDetach;
    breakpoint.modulePath = path;
    breakpoint.exportName = exportName;
    breakpoint.writeWatchBytes = width;
    breakpoint.writeWatchPointerExport = indirect && !execute;
    breakpoint.executePointerExport = execute; // 原生解析器验证MEM_PRIVATE及EXECUTE/RX/RWX和绑定变化。
    auto owner = std::make_unique<NativeDebugOwner>(identity_, publicationEvent_);
    auto launch = std::make_unique<AbortedLaunch>();

    // 固定句柄覆盖解析和进程创建。先挂起创建，再用返回的句柄核对实际映像与创建时间。
    STARTUPINFOEXW startup{}; // 两种路径共用创建身份核对，间接模式只继承私有合作句柄。
    startup.StartupInfo.cb = sizeof(STARTUPINFOW);
    PROCESS_INFORMATION created{};
    auto command = L"\"" + path + L"\"";
    if (indirect) {
        launchGate_ = std::make_unique<CooperativeBreakpointGate>();
        if (const auto error = launchGate_->Prepare(startup, command)) {
            launchGate_.reset();
            return Reject({}, "data-watch-prepare-private-gate", error, LedgerResult::InvalidEvidence);
        }
    }
    const DWORD flags = DETACHED_PROCESS | CREATE_SUSPENDED | (indirect ? EXTENDED_STARTUPINFO_PRESENT : 0);
    if (!CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, indirect, flags,
            nullptr, nullptr, &startup.StartupInfo, &created)) {
        const auto error = GetLastError(); // 关闭启动句柄前保留创建调用的原始错误。
        launchGate_.reset();
        return Reject({}, "data-watch-create-process", error, LedgerResult::InvalidEvidence);
    }
    launch->process = storage::Handle(created.hProcess);
    const storage::Handle initialThread(created.hThread);
    // 失败时保留创建所得句柄。清理只针对这个仍未恢复执行的子进程。
    const auto abort = [&](const char* stage, DWORD error) {
        if (launchGate_) launchGate_->Close(); // 未交付调试所有者时，只撤销本次自有启动。
        launch->failure = Reject({}, stage, error, LedgerResult::IdentityMismatch);
        launch->failure.pid = created.dwProcessId;
        aborted_ = std::move(launch);
        return ObserveAbortedLaunch(true);
    };
    const auto child = launch->process.get();
    wchar_t observedPath[MAX_PATH]{};
    DWORD length = MAX_PATH;
    if (!QueryFullProcessImageNameW(child, 0, observedPath, &length)) {
        return abort("data-watch-query-child-image", GetLastError());
    }
    if (CompareStringOrdinal(observedPath, static_cast<int>(length), path.data(),
            static_cast<int>(path.size()), TRUE) != CSTR_EQUAL || GetProcessId(child) != created.dwProcessId ||
        !IsNativeAmd64(child)) {
        return abort("data-watch-child-identity-mismatch", ERROR_INVALID_DATA);
    }

    // 用创建句柄读取 FILETIME。稍后原生所有者会独立核对 PID、时间、架构、用户与父进程。
    FILETIME createdAt{}, exitedAt{}, kernel{}, user{};
    if (!GetProcessTimes(child, &createdAt, &exitedAt, &kernel, &user)) {
        return abort("data-watch-query-child-times", GetLastError());
    }
    breakpoint.target.pid = created.dwProcessId;
    breakpoint.target.processCreationTime = (static_cast<std::uint64_t>(createdAt.dwHighDateTime) << 32) |
        createdAt.dwLowDateTime;
    if (!breakpoint.target.processCreationTime) {
        return abort("data-watch-child-creation-time-missing", ERROR_INVALID_DATA);
    }
    if (ResumeThread(initialThread.get()) == static_cast<DWORD>(-1)) {
        return abort("data-watch-resume-child", GetLastError());
    }
    if (launchGate_) {
        if (const auto error = launchGate_->AwaitReady(child)) {
            return abort("data-watch-private-target-not-ready", error);
        }
    }
    condition_ = std::move(condition); // 此后只求值这份启动时冻结的条件。
    owner_ = std::move(owner);
    auto state = owner_->ArmBreakpoint(breakpoint);
    // 原生准入可在建立账目之前拒绝。此时启动结果仍带实际创建的 PID 和时间。
    if (!state.pid) {
        state.pid = breakpoint.target.pid;
        state.processCreationTime = breakpoint.target.processCreationTime;
    }
    return ApplyCondition(std::move(state));
}

// 输入已有实例和模块内位置，提交原owner的执行DR0绑定；不启动目标，不创建合作Gate。
NativeControlResult OwnedDataWatchSession::AttachImageExecution(std::uint32_t pid, std::uint64_t creationFileTime,
    const std::wstring& modulePath, std::optional<std::uint32_t> rva, const std::string& exportName,
    rules::PreparedPredicate condition, std::string_view sampleId, std::optional<std::string> imageSha256,
    bool waitForModule, std::uint32_t initialThreadId, std::uintptr_t createdProcessHandle,
    std::uint32_t monitoredTid, std::uint64_t monitoredThreadCreation, bool retainDebugThreadEntries, bool holdBreakpointExceptions,
    std::optional<NativeImageSite> expectedImageSite)
{
    if (owner_ || aborted_ || closing_)
    {
        return Reject(Query(), "data-watch-session-already-used", ERROR_BUSY, LedgerResult::InvalidTransition);
    }
    if (!pid || !creationFileTime || modulePath.empty() || rva.has_value() == !exportName.empty() ||
        (rva && !*rva) || (!sampleId.empty() && !storage::IsUuid(sampleId)))
    {
        return Reject({}, "image-execution-instance-and-site-required", ERROR_INVALID_PARAMETER, LedgerResult::InvalidEvidence);
    }

    NativeBreakpointRequest request; // 仅新入口设置显式已有映像准入，原合作启动规则保持原默认。
    if (!sampleId.empty())
    {
        identity_.sampleId = sampleId;
    }
    if ((sampleId.empty() && !storage::NewId(identity_.sampleId)) || !storage::NewId(identity_.sessionId) ||
        !storage::NewId(identity_.epoch) || !storage::NewId(identity_.backendInstanceId) ||
        !storage::NewId(request.target.requestId))
    {
        return Reject({}, "data-watch-allocate-identities", ERROR_GEN_FAILURE, LedgerResult::InvalidEvidence);
    }
    request.target.pid = pid;
    request.target.processCreationTime = creationFileTime;
    request.target.explicitlyAuthorized = true;
    request.target.disposition = NativeTargetDisposition::ResumeAndDetach;
    request.explicitImageAttachment = true;
    request.expectedImageSite = std::move(expectedImageSite);
    request.waitForModule = waitForModule; // 由调用入口冻结；后续查询不改变等待策略。
    request.initialThreadId = initialThreadId; // 新建映像入口先设防，原Debug线程比对创建对象。
    request.createdProcessHandle = createdProcessHandle;
    request.holdBreakpointExceptions = holdBreakpointExceptions;
    request.retainDebugThreadEntries = retainDebugThreadEntries && !monitoredTid;
    request.monitoredTid = monitoredTid;
    request.monitoredThreadCreation = monitoredThreadCreation;
    request.imageSha256 = std::move(imageSha256); // 保留原sample约束，不在桌面端按同名路径伪造核验结果。
    request.modulePath = modulePath;
    std::replace(request.modulePath.begin(), request.modulePath.end(), L'/', L'\\');
    request.rva = rva;
    request.exportName = exportName;
    condition_ = std::move(condition);

    // NativeDebugOwner完成真实模块/线程/映像执行区核验，回执不由表单或磁盘符号假定成功。
    owner_ = std::make_unique<NativeDebugOwner>(identity_, publicationEvent_);
    auto state = owner_->ArmBreakpoint(request); // 所有后续Continue/Step/Close仍使用这个唯一owner。
    if (!state.pid)
    {
        state.pid = pid;
        state.processCreationTime = creationFileTime;
    }
    return ApplyCondition(std::move(state));
}

// 入口到API交接保留精确自有对象；没有启动普通EXE时返回空，不回退到PID打开。
HANDLE OwnedDataWatchSession::LaunchedProcessHandle() const noexcept
{
    return imageLaunch_ ? imageLaunch_->ProcessHandle() : nullptr;
}

NativeControlResult OwnedDataWatchSession::ObserveAbortedLaunch(bool requestTermination)
{
    auto& launch = *aborted_;
    if (!launch.process) {
        return launch.failure;
    }
    // TerminateProcess 的成功只确认请求已接受。以同一进程句柄被触发为退出证据。
    if (requestTermination && !launch.terminationRequested) {
        launch.terminationRequested = TerminateProcess(launch.process.get(), ERROR_PROCESS_ABORTED) != FALSE;
        launch.terminationError = launch.terminationRequested ? ERROR_SUCCESS : GetLastError();
    }
    const auto wait = WaitForSingleObject(launch.process.get(), 0);
    if (wait == WAIT_OBJECT_0) {
        launch.process.reset();
        return launch.failure;
    }
    auto state = launch.failure;
    state.clean = false;
    if (wait == WAIT_FAILED || !launch.terminationRequested) {
        state.status = NativeControlStatus::RecoveryRequired;
        state.stage = "data-watch-abort-launch-failed";
        state.win32Error = wait == WAIT_FAILED ? GetLastError() : launch.terminationError;
    } else {
        state.status = NativeControlStatus::ClosePending;
        state.stage = "data-watch-abort-launch-pending";
    }
    return state;
}

// 从活写入快照借用事件责任，供 Continue 核对两份快照及其修订。
static const EventResponsibility* LiveWrite(const NativeControlResult& control)
{
    const auto& group = control.group;
    const auto& pending = control.pending;
    const auto& responsibility = control.responsibility;
    if (control.attached && group && !group->historical && group->origin &&
        group->origin->phase == StopPhase::DataWriteObserved && control.breakpointHit && control.breakpointHit->dataChange &&
        pending && pending->ledgerOwned && !pending->continuationIndeterminate && responsibility &&
        (responsibility->state == EventState::Held || responsibility->state == EventState::Retryable) &&
        responsibility->event == pending->event && responsibility->groupId == group->groupId) {
        return &*responsibility;
    }
    return nullptr;
}

// 输入已返回的原生快照，识别私有执行进入尝试；输出责任指针，不伪造DataWrite变化。
static const EventResponsibility* LiveExecution(const NativeControlResult& control)
{
    const auto& binding = control.breakpoint; // 同owner当前执行绑定，不接受历史或写入绑定。
    const auto& hit = control.breakpointHit; // 执行事件没有字节变化字段。
    if (control.group && control.group->origin &&
        control.group->origin->phase == StopPhase::ExecutionEnterAttempt && binding &&
        !binding->writeWatchBytes && binding->address &&
        binding->state == NativeBreakpointState::Held && hit && !hit->dataChange &&
        NativeExecutionAddressInBinding(*binding, hit->address, control.pending ? control.pending->tid : 0,
            control.pending ? control.pending->exceptionThreadCreationTime.value_or(0) : 0) && control.responsibility) {
        return &*control.responsibility;
    }
    return nullptr;
}

bool IsDataWatchStepStop(const NativeControlResult& state) noexcept
{
    // 原生步进停点必须由同一回执明确引用，不能把旧 Completed 回执套在后续事件上。
    return state.stopReason != NativeStopReason::BreakpointException && state.step && state.pending && state.group && state.step->observedEvent &&
        *state.step->observedEvent == state.pending->event && state.step->stopGroupId &&
        *state.step->stopGroupId == state.group->groupId && !state.breakpointHit;
}

const EventResponsibility* DataWatchHeldStop(const NativeControlResult& state) noexcept
{
    const auto& responsibility = state.responsibility; // 与原生待继续事件共同核对的责任记录。
    if (!state.attached || !state.group || state.group->historical ||
        !state.pending || !state.pending->ledgerOwned || state.pending->continuationIndeterminate || !responsibility ||
        (responsibility->state != EventState::Held && responsibility->state != EventState::Retryable) ||
        responsibility->event != state.pending->event || responsibility->groupId != state.group->groupId) {
        return nullptr;
    }
    const bool manual = state.stopReason == NativeStopReason::ManualPause && state.armedPause &&
        state.armedPause->state == NativeArmedPauseState::Held && state.armedPause->event &&
        *state.armedPause->event == state.pending->event && state.armedPause->groupId == state.group->groupId;
    // FollowImage在同一Held内只转换绑定用途；原写事件仍按原责任/强线程核验，不能因mode=false失去继续资格。
    const bool imageWrite = state.breakpoint && state.breakpoint->imageWrite &&
        (state.breakpoint->imageWritePages || (state.breakpoint->explicitImageAddress &&
            state.breakpoint->imageBindingRevision && !state.breakpoint->imageEntryBytes.empty() && state.breakpoint->imageWrite->completed)) &&
        state.status == NativeControlStatus::Held && !state.clean && state.pid && state.processCreationTime &&
        state.group->state == GroupState::HeldComplete && !state.group->origin &&
        (!state.breakpointHit || (!state.breakpoint->imageWrite->completed && !state.breakpointHit->dataChange &&
            state.breakpointHit->address == state.breakpoint->imageWrite->instructionAddress)) &&
        state.pending->pid == state.pid && state.pending->eventCode == EXCEPTION_DEBUG_EVENT &&
        state.pending->exceptionFirstChance == true && state.breakpoint->imageWrite->sequence &&
        state.breakpoint->imageWrite->instructionAddress &&
        state.pending->exceptionCode == (state.breakpoint->imageWrite->completed ? EXCEPTION_SINGLE_STEP : EXCEPTION_ACCESS_VIOLATION) &&
        state.breakpoint->state == NativeBreakpointState::Held &&
        std::any_of(state.frozenThreads.begin(), state.frozenThreads.end(), [&](const auto& thread) {
            const auto& write = *state.breakpoint->imageWrite; // 本事件原线程身份，不能从地址或相邻执行停点借资格。
            return write.tid && write.threadCreation && thread.tid == write.tid && thread.creationTime == write.threadCreation &&
                thread.creationTime >= state.processCreationTime && thread.identity.processInstanceId == state.processInstanceId &&
                responsibility->actualEventThread == thread.identity && state.pending->tid == thread.tid;
        });
    const bool exception = state.stopReason == NativeStopReason::BreakpointException &&
        state.status == NativeControlStatus::Held && !state.clean && state.pid && state.processCreationTime &&
        state.group->state == GroupState::HeldComplete && !state.group->origin && !state.breakpointHit &&
        state.breakpoint && state.breakpoint->state == NativeBreakpointState::Held &&
        state.pending->eventCode == EXCEPTION_DEBUG_EVENT && state.pending->exceptionCode == EXCEPTION_BREAKPOINT &&
        state.pending->pid == state.pid && state.pending->exceptionThreadCreationTime &&
        std::any_of(state.frozenThreads.begin(), state.frozenThreads.end(), [&](const auto& thread) {
            return thread.identity == responsibility->actualEventThread && thread.tid == state.pending->tid &&
                thread.identity.processInstanceId == state.processInstanceId &&
                thread.creationTime >= state.processCreationTime &&
                thread.creationTime == *state.pending->exceptionThreadCreationTime;
        });
    return NativeDebugThreadEntryHeld(state) || LiveWrite(state) || LiveExecution(state) || IsDataWatchStepStop(state) || manual || imageWrite || exception ? &*responsibility : nullptr;
}

// 仅使用原owner发布状态，暂停请求不能抢占当前停点、步进或未决恢复。
bool CanPauseDataWatchSession(const NativeControlResult& state) noexcept
{
    return state.attached && !state.clean && state.pid && state.processCreationTime && state.breakpoint &&
        (state.breakpoint->state == NativeBreakpointState::Armed ||
            (state.breakpoint->state == NativeBreakpointState::Installing && state.breakpoint->waitingForModule &&
                !state.breakpoint->address)) && !state.pending &&
        state.status != NativeControlStatus::Held && state.status != NativeControlStatus::Rejected &&
        state.status != NativeControlStatus::RecoveryRequired && state.status != NativeControlStatus::ClosePending &&
        (!state.step || state.step->state != NativeStepState::Running) &&
        (!state.pageAdvance || state.pageAdvance->receipt.state != NativeStepState::Running ||
            state.pageAdvance->receipt.resourcesRestored) && // 内部页TF同样持有上下文与同伴责任，不能抢先请求Pause。
        (!state.armedPause || state.armedPause->state != NativeArmedPauseState::Pending);
}

bool CanFollowDataWatchPrivateExecution(const NativeControlResult& state) noexcept
{
    const auto& binding = state.breakpoint; // 只判断已公布的冻结候选，不在UI线程查询目标。
    return state.status == NativeControlStatus::Held && DataWatchHeldStop(state) && state.group &&
        state.group->state == GroupState::HeldComplete && state.group->origin &&
        state.group->origin->phase == StopPhase::DataWriteObserved && state.breakpointHit &&
        state.breakpointHit->dataChange && binding && binding->writeWatchBytes &&
        binding->privateExecutionFollowAvailable && !binding->executePointerExport &&
        (binding->pointerExportAddress || binding->explicitPrivateAddress) && binding->address == binding->regionBase;
}

// 输入同owner的冻结命中快照和谓词，输出三值判断；执行事件的数据变化字段保持NotCollected。
static rules::Evaluation EvaluateWrite(const rules::PreparedPredicate& condition, const NativeControlResult& state)
{
    return EvaluateNativeStopCondition(condition, kConditionPhase, state);
}

NativeControlResult OwnedDataWatchSession::ApplyCondition(NativeControlResult state)
{
    if (!condition_.valid() || closing_) {
        return state;
    }
    auto& last = conditionReport_.last; // 继续失败后保持恢复状态，不重复提交或暴露手动继续。
    if (last && last->failureStage && !state.clean) {
        state = Reject(std::move(state), last->failureStage, last->releaseError, LedgerResult::InvalidTransition);
        state.status = NativeControlStatus::RecoveryRequired;
        return state;
    }
    if (state.status != NativeControlStatus::Held) {
        return state;
    }
    // 显式步进产生的新停点需要用户处置，不按数据变化条件自动放行或重复计数。
    if (NativeDebugThreadEntryHeld(state) || IsDataWatchStepStop(state) || state.stopReason == NativeStopReason::ManualPause ||
        state.stopReason == NativeStopReason::BreakpointException) {
        return state;
    }
    const auto* stop = DataWatchHeldStop(state); // 只对真实写入或私有执行进入事件求值，普通step已跳过。
    if (!stop) {
        state = Reject(std::move(state), "data-watch-condition-stop-unverified", ERROR_INVALID_DATA, LedgerResult::InvalidEvidence);
        state.status = NativeControlStatus::RecoveryRequired;
        return state;
    }
    if (last && last->event == stop->event) {
        return state; // 同一事件的回读不重复求值，也不重复计数。
    }

    const auto evaluation = EvaluateWrite(condition_, state); // 保留真假未知及求值故障。
    last = DataWatchConditionDecision{stop->event, stop->groupId, state.group->stateRevision, evaluation, std::nullopt};
    if (evaluation.truth == rules::Truth::True) {
        ++conditionReport_.trueCount;
        return state;
    }
    if (evaluation.truth == rules::Truth::False) {
        ++conditionReport_.falseCount;
    } else {
        ++conditionReport_.unknownCount;
        if (holdUnknownCondition_)
        {
            // 集合Unknown保留原事件，供联停、自动归档、读取和显式恢复；不制造自动释放失败。
            return state;
        }
    }

    // 提交前记录待核实状态。即使原生调用抛出异常，下次回读也不会重发同一事件。
    last->failureStage = "data-watch-condition-release-unconfirmed";
    last->releaseError = ERROR_INVALID_DATA;
    auto released = ReleaseWrite(state, *stop); // 本次自动继续的原生结果。
    // 拒绝或过期令牌可能带另一笔历史回执，只接受账本为本次请求登记的结果。
    if (released.ledgerResult == LedgerResult::Applied && released.release && released.release->receipt) {
        last->release = released.release->receipt->result;
    }
    if (last->release == ReleaseResult::Continued && released.status != NativeControlStatus::RecoveryRequired) {
        last->failureStage = nullptr;
        last->releaseError = ERROR_SUCCESS;
        return released;
    }
    if (released.win32Error) {
        last->failureStage = released.stage;
        last->releaseError = released.win32Error;
    }
    released.stage = last->failureStage;
    released.win32Error = last->releaseError;
    released.status = NativeControlStatus::RecoveryRequired;
    return released;
}

NativeControlResult OwnedDataWatchSession::Query()
{
    if (closing_)
    {
        return QueryWithoutCondition(); // 清退后的回读只观察；不能再次运行Gate失败分支调用原Close。
    }
    if (aborted_) {
        return ObserveAbortedLaunch(false);
    }
    if (!owner_) return {};
    auto state = owner_->Query(); // 原生武装状态来自原所有者，不由合作 Ready 自述代替。
    if (imageLaunch_)
    {
        state = imageLaunch_->Observe(std::move(state)); // 创建挂起失败仍保留精确子进程的退出确认责任。
    }
    if (launchGate_) {
        if (const auto error = launchGate_->Observe(state)) {
            (void)owner_->Close(); // 业务许可写失败后清退原绑定，保留查询恢复入口。
            return Reject(std::move(state), "data-watch-private-gate-release", error, LedgerResult::InvalidTransition);
        }
    }
    return ApplyCondition(std::move(state));
}

NativeControlResult OwnedDataWatchSession::Continue(const NativeControlResult& displayedStop, ExceptionDisposition disposition)
{
    auto current = Query();
    if (closing_) {
        return Reject(std::move(current), "data-watch-session-closing", ERROR_INVALID_STATE, LedgerResult::InvalidTransition);
    }
    if (!MatchesDisplayedStop(displayedStop, current)) {
        if (current.status == NativeControlStatus::RecoveryRequired) {
            return current; // 假/未知未确认释放时保留原恢复诊断和 Close 入口。
        }
        return Reject(std::move(current), "data-watch-stale-stop", ERROR_INVALID_DATA, LedgerResult::StaleRevision);
    }
    const auto* live = DataWatchHeldStop(current); // MatchesDisplayedStop 已核对非空且属于同一事件。
    if (!ValidExceptionDisposition(disposition) || (disposition != ExceptionDisposition::Default &&
        current.stopReason != NativeStopReason::BreakpointException))
        return Reject(std::move(current), "exception-disposition-requires-breakpoint-exception", ERROR_INVALID_PARAMETER, LedgerResult::InvalidTransition);
    return ReleaseWrite(current, *live, disposition);
}

// 输入为当前会话；输出原生owner值快照，调用方不得借此绕过条件授予手动继续资格。
NativeControlResult OwnedDataWatchSession::QueryRelease(std::string_view groupId, std::string_view requestId)
{
    if (!owner_ || groupId.empty())
        return Reject({}, "data-watch-release-query-unavailable", ERROR_INVALID_PARAMETER, LedgerResult::InvalidEvidence);
    return owner_->Query(groupId, requestId); // 空request只读原group最近清退账；非空核精确请求，均不启动Gate或改变关闭状态。
}

bool OwnedDataWatchSession::RetainReleaseReadback(std::string_view groupId, const NativeEventKey& event)
{
    return owner_ && owner_->RetainReleaseReadback(identity_, groupId, event);
}

bool OwnedDataWatchSession::AcknowledgeReleaseReadback(std::string_view groupId)
{
    return owner_ && owner_->AcknowledgeReleaseReadback(identity_, groupId);
}

NativeControlResult OwnedDataWatchSession::QueryWithoutCondition()
{
    if (aborted_)
    {
        return ObserveAbortedLaunch(false); // 与普通回读一致，只观察退出，不重新请求终止。
    }
    auto state = owner_ ? owner_->Query() : NativeControlResult{}; // 只回读原owner，不求值、不放行合作Gate。
    if (imageLaunch_)
    {
        state = imageLaunch_->Observe(std::move(state)); // 同样保留未完成启动的退出确认。
    }
    const auto& decision = conditionReport_.last; // 已发生的自动继续失败属于原会话，不能被原生Held快照抹掉。
    if (!state.clean && decision && decision->failureStage)
    {
        state.status = NativeControlStatus::RecoveryRequired;
        state.stage = decision->failureStage;
        state.win32Error = decision->releaseError;
    }
    return state;
}

NativeControlResult OwnedDataWatchSession::QueryCachedWithoutCondition()
{
    if (aborted_) return ObserveAbortedLaunch(false); // 原异常启动清退只观察，仍按既有终态恢复链。
    const auto publication = owner_ ? owner_->ReadPublishedControl() : NativeControlPublication{};
    auto state = publication.state ? *publication.state : NativeControlResult{};
    state.cachedSnapshot = true;
    state.snapshotPublicationError = publication.error ? publication.error : publication.state ? 0 : ERROR_IO_PENDING;
    if (imageLaunch_) state = imageLaunch_->Observe(std::move(state));
    const auto& decision = conditionReport_.last;
    if (!state.clean && decision && decision->failureStage) {
        state.status = NativeControlStatus::RecoveryRequired;
        state.stage = decision->failureStage; state.win32Error = decision->releaseError;
    }
    return state; // 缓存的原owner快照不能跳过任何后续动作的现场票据核验。
}

NativeControlPublication OwnedDataWatchSession::ReadPublishedControl() const noexcept
{
    return owner_ ? owner_->ReadPublishedControl() : NativeControlPublication{};
}

// 队列读取直接沿既有原owner串行转发；没有owner表示从未产生原生异常流。
NativeExceptionBatch OwnedDataWatchSession::ReadExceptionRecords()
{
    if (owner_)
    {
        return owner_->ReadExceptionRecords();
    }
    NativeExceptionBatch batch; // 空会话仍保留本层真实身份，不冒充其它owner的队列。
    batch.owner = identity_;
    return batch;
}

// 清退不撤销归档资格；只有完整身份相等才把精确键交给原owner队首ACK实现。
NativeExceptionCoverageSnapshot OwnedDataWatchSession::ReadExceptionCoverage()
{
    return owner_ ? owner_->ReadExceptionCoverage() : NativeExceptionCoverageSnapshot{identity_, {}, 0};
}

std::shared_ptr<const NativeImageLoadEvidence> OwnedDataWatchSession::ReadImageLoadSource()
{
    return owner_ ? owner_->ReadImageLoadSource() : nullptr; // 不用Query旧投影代替真实来源，不吞worker失败。
}

// 清退不撤销归档资格；只有完整身份相等才把精确键交给原owner队首ACK实现。
bool OwnedDataWatchSession::AcknowledgeExceptionRecord(const OwnerIdentity& owner, const NativeExceptionRecordKey& key)
{
    return owner_ && owner == identity_ && owner_->AcknowledgeExceptionRecord(owner, key);
}

NativeStackInstructionBatch OwnedDataWatchSession::ReadStackInstructionRecords()
{
    return owner_ ? owner_->ReadStackInstructionRecords() : NativeStackInstructionBatch{identity_, {}, {}, false};
}

NativeStackInstructionCoverageSnapshot OwnedDataWatchSession::ReadStackInstructionCoverage()
{
    return owner_ ? owner_->ReadStackInstructionCoverage() : NativeStackInstructionCoverageSnapshot{identity_, {}, 0, false};
}

bool OwnedDataWatchSession::AcknowledgeStackInstructionRecord(const OwnerIdentity& owner, const NativeStackInstructionRecordKey& key)
{
    return owner_ && owner == identity_ && owner_->AcknowledgeStackInstructionRecord(owner, key);
}

// 强线程范围沿原owner命令队列串行应用，不使用显示停点票据或暂停旁路。
NativeControlResult OwnedDataWatchSession::SetThreadTracking(std::uint32_t tid, std::uint64_t creation, bool tracking)
{
    if (!owner_ || closing_) {
        auto result = QueryWithoutCondition();
        result.win32Error = ERROR_INVALID_STATE;
        result.stage = "thread-scope-session-unavailable";
        return result;
    }
    return owner_->SetThreadTracking(identity_, tid, creation, tracking); // 不求条件、不隐式Continue。
}

std::uint32_t OwnedDataWatchSession::RegisterAgentLoaderThread(std::uintptr_t process, std::uintptr_t thread)
{
    return owner_ && !closing_ ? owner_->RegisterAgentLoaderThread(identity_, process, thread) : ERROR_INVALID_STATE;
}

NativeControlResult OwnedDataWatchSession::BindObservationImageSite(const NativeObservationImageSiteRequest& request)
{
    if (owner_ && !closing_) return owner_->BindObservationImageSite(identity_, request);
    auto result = QueryWithoutCondition(); result.win32Error = ERROR_INVALID_STATE; return result;
}
NativeControlResult OwnedDataWatchSession::RetireObservationImageSite(std::string_view requestId)
{
    if (owner_ && !closing_) return owner_->RetireObservationImageSite(identity_, requestId);
    auto result = QueryWithoutCondition(); result.win32Error = ERROR_INVALID_STATE; return result;
}

// 点击时冻结原实例和绑定票据；工作线程只在同一个owner中请求下断，不创建暂停会话。
NativeControlResult OwnedDataWatchSession::Pause(const NativeControlResult& displayedSession,
    const NativeImageProtectionRequest* protection)
{
    if (!owner_ || closing_)
    {
        return Reject({}, "data-watch-pause-owner-unavailable", ERROR_INVALID_STATE, LedgerResult::InvalidTransition);
    }
    auto current = QueryWithoutCondition(); // 不触发条件自动Continue，也不打开合作Gate。
    if (current.status == NativeControlStatus::RecoveryRequired)
    {
        return current; // 条件恢复责任仍归原会话，只保留原Close恢复入口。
    }
    if (!CanPauseDataWatchSession(displayedSession) || !CanPauseDataWatchSession(current) ||
        displayedSession.pid != current.pid || displayedSession.processCreationTime != current.processCreationTime ||
        displayedSession.processInstanceId != current.processInstanceId ||
        displayedSession.breakpoint->requestId != current.breakpoint->requestId)
    {
        return Reject(std::move(current), "data-watch-pause-stale-session", ERROR_INVALID_DATA, LedgerResult::StaleRevision);
    }
    if (pauseSequence_ == (std::numeric_limits<std::uint64_t>::max)())
    {
        return Reject(std::move(current), "data-watch-pause-id-exhausted", ERROR_ARITHMETIC_OVERFLOW, LedgerResult::Capacity);
    }
    NativePauseRequest request; // 主动暂停不占继续、单步和新增范围的序号。
    request.requestId = "pause/" + std::to_string(++pauseSequence_);
    request.pid = current.pid;
    request.processCreationTime = current.processCreationTime;
    request.explicitlyAuthorized = true;
    request.disposition = NativeTargetDisposition::ResumeAndDetach;
    return owner_->PauseArmed(identity_, request, protection);
}

NativeControlResult OwnedDataWatchSession::FollowPrivateExecution(const NativeControlResult& displayedStop)
{
    if (!owner_ || closing_)
    {
        return Reject({}, "data-watch-follow-owner-unavailable", ERROR_INVALID_STATE, LedgerResult::InvalidTransition);
    }
    auto current = QueryWithoutCondition(); // 只回读原owner，不让该转换动作触发条件自动Continue。
    if (current.status == NativeControlStatus::RecoveryRequired)
    {
        return current;
    }
    if (!MatchesDisplayedStop(displayedStop, current) || !CanFollowDataWatchPrivateExecution(current))
    {
        return Reject(std::move(current), "data-watch-follow-stale-stop", ERROR_INVALID_DATA, LedgerResult::StaleRevision);
    }
    if (followSequence_ == std::numeric_limits<std::uint64_t>::max())
    {
        return Reject(std::move(current), "data-watch-follow-id-exhausted", ERROR_ARITHMETIC_OVERFLOW, LedgerResult::Capacity);
    }
    const auto& stop = *DataWatchHeldStop(current); // 本事件仍是写入，原真条件及停止资格保持不变。
    NativeExecutionFollowRequest request; // 独立票据只转换类型，不送入释放账本。
    request.stop = {identity_, stop.groupId, stop.stopId, stop.event,
        "follow/" + std::to_string(++followSequence_), current.group->stateRevision};
    request.address = current.breakpoint->address;
    return owner_->FollowPrivateExecution(request); // 后续真实执行命中由原Query应用本轮冻结条件。
}

NativeControlResult OwnedDataWatchSession::FollowImageExecution(const NativeControlResult& displayedStop,
    std::uint64_t address, bool retainExecutionPages)
{
    if (!owner_ || closing_)
    {
        return Reject({}, "data-watch-image-follow-owner-unavailable", ERROR_INVALID_STATE, LedgerResult::InvalidTransition);
    }
    auto current = QueryWithoutCondition(); // 转换不触发原条件自动Continue。
    if (current.status == NativeControlStatus::RecoveryRequired)
    {
        return current;
    }
    if (!address || !MatchesDisplayedStop(displayedStop, current))
    {
        return Reject(std::move(current), "data-watch-image-follow-stale-stop", ERROR_INVALID_DATA, LedgerResult::StaleRevision);
    }
    if (imageFollowSequence_ == (std::numeric_limits<std::uint64_t>::max)())
    {
        return Reject(std::move(current), "data-watch-image-follow-id-exhausted", ERROR_ARITHMETIC_OVERFLOW, LedgerResult::Capacity);
    }
    const auto& held = *DataWatchHeldStop(current); // 原事件和修订只作本事务授权。
    NativeImageExecutionRequest request; // 独立请求不进入释放账本。
    request.stop = {identity_, held.groupId, held.stopId, held.event,
        "image-follow/" + std::to_string(++imageFollowSequence_), current.group->stateRevision};
    request.address = address;
    request.retainExecutionPages = retainExecutionPages;
    return owner_->FollowImageExecution(request);
}

NativeControlResult OwnedDataWatchSession::BindImageExecution(const NativeControlResult& displayedStop,
    const std::wstring& modulePath, std::optional<std::uint32_t> rva, const std::string& exactExport)
{
    if (!owner_ || closing_)
        return Reject({}, "data-watch-image-bind-owner-unavailable", ERROR_INVALID_STATE, LedgerResult::InvalidTransition);
    auto current = QueryWithoutCondition();
    if (current.status == NativeControlStatus::RecoveryRequired) return current;
    if (modulePath.empty() || rva.has_value() == !exactExport.empty() || !MatchesDisplayedStop(displayedStop, current))
        return Reject(std::move(current), "data-watch-image-bind-stale-stop", ERROR_INVALID_DATA, LedgerResult::StaleRevision);
    if (imageFollowSequence_ == (std::numeric_limits<std::uint64_t>::max)())
        return Reject(std::move(current), "data-watch-image-bind-id-exhausted", ERROR_ARITHMETIC_OVERFLOW, LedgerResult::Capacity);
    const auto& held = *DataWatchHeldStop(current);
    NativeImageExecutionRequest request;
    request.stop = {identity_, held.groupId, held.stopId, held.event,
        "image-follow/" + std::to_string(++imageFollowSequence_), current.group->stateRevision};
    request.modulePath = modulePath;
    request.rva = rva;
    request.exactExport = exactExport;
    return owner_->FollowImageExecution(request);
}

bool OwnedDataWatchSession::AcknowledgeDebugThreadEntry(const NativeControlResult& displayed) {
    if (!owner_ || closing_) return false;
    const auto current = QueryWithoutCondition();
    return NativeDebugThreadEntryHeld(current) && MatchesDisplayedStop(displayed, current) &&
        current.debugThreadEntry == displayed.debugThreadEntry && owner_->AcknowledgeDebugThreadEntry(identity_, current);
}

bool OwnedDataWatchSession::MatchesDisplayedStop(const NativeControlResult& displayed, const NativeControlResult& current) const
{
    if (conditionReport_.last && conditionReport_.last->failureStage)
    {
        return false; // 手动暂停、步进或归档不能绕过同一会话尚未结算的自动继续失败。
    }
    const auto* selected = DataWatchHeldStop(displayed); // UI 点击时冻结的原生事件。
    if (bool(displayed.breakpoint) != bool(current.breakpoint) || (displayed.breakpoint &&
        !SameNativeImageWriteWatch(displayed.breakpoint->retainedImageWriteWatch, current.breakpoint->retainedImageWriteWatch)))
        return false;
    const auto* live = DataWatchHeldStop(current); // 所有者刚回读的同一停止责任。
    if (!selected || !live || selected->event != live->event || selected->groupId != live->groupId ||
        selected->stopId != live->stopId || displayed.group->stateRevision != current.group->stateRevision) {
        return false;
    }
    const auto& decision = conditionReport_.last; // 精确事件的真值或集合保留的未知值可显式继续；普通step独立。
    return NativeDebugThreadEntryHeld(current) || IsDataWatchStepStop(current) || current.stopReason == NativeStopReason::ManualPause ||
        current.stopReason == NativeStopReason::BreakpointException || !condition_.valid() ||
        (decision && decision->event == live->event && decision->groupId == live->groupId &&
            decision->stateRevision == current.group->stateRevision &&
            (decision->evaluation.truth == rules::Truth::True ||
                (holdUnknownCondition_ && decision->evaluation.truth == rules::Truth::Unknown)));
}

// 在原串行worker核验点击时停止身份；原观察owner可接首范围，失败保留原native恢复账。
NativeControlResult OwnedDataWatchSession::AddPrivateExecutionRange(const NativeControlResult& displayedStop,
    std::uint64_t address, std::uint64_t bytes)
{
    if (!owner_ || closing_)
    {
        return Reject({}, "data-watch-range-owner-unavailable", ERROR_INVALID_STATE, LedgerResult::InvalidTransition);
    }
    auto current = QueryWithoutCondition(); // 追加不是Query条件操作，不因条件为假或未知而释放原停点。
    if (current.status == NativeControlStatus::RecoveryRequired)
    {
        return current;
    }
    if (!MatchesDisplayedStop(displayedStop, current) || !current.breakpoint ||
        (!current.breakpoint->rangeBytes && !current.breakpoint->observationOnly) ||
        current.breakpoint->writeWatchBytes || current.breakpoint->imageWritePages)
    {
        return Reject(std::move(current), "data-watch-range-stale-stop", ERROR_INVALID_DATA, LedgerResult::StaleRevision);
    }
    if (rangeSequence_ == (std::numeric_limits<std::uint64_t>::max)())
    {
        return Reject(std::move(current), "data-watch-range-id-exhausted", ERROR_ARITHMETIC_OVERFLOW, LedgerResult::Capacity);
    }
    const auto& stop = *DataWatchHeldStop(current); // 原事件身份不被新增范围替换。
    NativeExecutionRangeRequest request; // 控制范围事务独立于继续和步进票据。
    request.stop = {identity_, stop.groupId, stop.stopId, stop.event,
        "range/" + std::to_string(++rangeSequence_), current.group->stateRevision};
    request.address = address;
    request.bytes = bytes;
    return owner_->AddPrivateExecutionRange(request); // 页保护核验、回滚及责任保留只由原owner完成。
}

NativeMappingCheckResult OwnedDataWatchSession::CheckMapping(const OwnerIdentity& owner,
    const NativeControlResult& displayed, NativeMappingSpan range, std::uint64_t generation)
{
    if (owner_ && owner == identity_) return owner_->CheckMapping(owner, displayed, range, generation);
    NativeMappingCheckResult result;
    result.win32Error = ERROR_INVALID_STATE;
    return result;
}

NativeMappingLifecycleReceipt OwnedDataWatchSession::ObserveMappingLifecycle(const OwnerIdentity& owner,
    std::uint32_t sourcePid, std::uint64_t sourceCreation, std::uint64_t sessionIdentity,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    if (owner_ && owner == identity_)
        return owner_->ObserveMappingLifecycle(owner, sourcePid, sourceCreation, sessionIdentity, packet);
    NativeMappingLifecycleReceipt result;
    result.win32Error = ERROR_INVALID_STATE;
    return result;
}

// 输入同一会话的Held快照，返回原owner恢复保护后的回读；条件和停止身份保持不变。
NativeControlResult OwnedDataWatchSession::RearmPrivateExecutionPages(const NativeControlResult& displayedStop,
    const NativeImageProtectionRequest* protection)
{
    if (!owner_ || closing_)
    {
        return Reject({}, "data-watch-rearm-owner-unavailable", ERROR_INVALID_STATE, LedgerResult::InvalidTransition);
    }
    auto current = QueryWithoutCondition(); // 重设NX不触发条件为假时的隐式继续。
    if (current.status == NativeControlStatus::RecoveryRequired)
    {
        return current;
    }
    // 进程代码监控可以尚无主动页；受认证保护事务仍须在同一Held事件完成，
    // 不能把等待受支持转换误判为旧停止。普通范围重设防仍要求非空选区。
    if (!MatchesDisplayedStop(displayedStop, current) || !current.breakpoint ||
        (!current.breakpoint->rangeBytes && !(protection && current.breakpoint->imageWriteProcess)))
    {
        return Reject(std::move(current), "data-watch-rearm-stale-stop", ERROR_INVALID_DATA, LedgerResult::StaleRevision);
    }
    return owner_->RearmPrivateExecutionPages(identity_, current, protection);
}

NativeControlResult OwnedDataWatchSession::Step(const NativeControlResult& displayedStop, NativeStepMode mode)
{
    auto current = Query(); // 与 Continue 相同，先处理条件，再核对显示快照是否仍有效。
    if (closing_ || !MatchesDisplayedStop(displayedStop, current) || current.stopReason == NativeStopReason::ManualPause ||
        current.stopReason == NativeStopReason::BreakpointException) {
        return Reject(std::move(current), "data-watch-step-stale-stop", ERROR_INVALID_STATE, LedgerResult::StaleRevision);
    }
    const auto& stop = *DataWatchHeldStop(current); // 同一停止事件的精确来源线程。
    const auto thread = std::find_if(current.frozenThreads.begin(), current.frozenThreads.end(), [&](const auto& member) {
        return member.identity == stop.actualEventThread && member.tid == current.pending->tid && member.creationTime;
    });
    if (thread == current.frozenThreads.end()) {
        return Reject(std::move(current), "data-watch-step-thread-unverified", ERROR_INVALID_DATA, LedgerResult::IdentityMismatch);
    }
    if (releaseSequence_ == std::numeric_limits<std::uint64_t>::max()) {
        return Reject(std::move(current), "data-watch-continue-id-exhausted", ERROR_ARITHMETIC_OVERFLOW, LedgerResult::Capacity);
    }
    // 原生层再次校验释放序列及线程对象；请求不借用页面当前选区或裸 TID。
    const auto requestId = std::string(kSequencedReleasePrefix) + std::to_string(++releaseSequence_);
    NativeStepRequest request;
    request.release = {identity_, stop.groupId, stop.stopId, stop.event, requestId, current.group->stateRevision};
    request.thread = thread->identity;
    request.tid = thread->tid;
    request.threadCreationTime = thread->creationTime;
    request.mode = mode;
    return ApplyCondition(owner_->Step(request));
}

NativeControlResult OwnedDataWatchSession::DeferExecution(const NativeControlResult& displayedStop)
{
    if (!owner_ || closing_)
        return Reject({}, "data-watch-defer-owner-unavailable", ERROR_INVALID_STATE, LedgerResult::InvalidTransition);
    auto current = QueryWithoutCondition(); // 不求条件或自动Continue，用户保留由调用方认证。
    if (!MatchesDisplayedStop(displayedStop, current))
        return Reject(std::move(current), "data-watch-defer-stale-stop", ERROR_INVALID_DATA, LedgerResult::StaleRevision);
    return owner_->DeferExecution(identity_, displayedStop); // 原Invoke再核Displayed、真实NX及强线程句柄。
}

NativeControlResult OwnedDataWatchSession::ResumeDeferredExecution(const NativeDeferredExecutionKey& key)
{
    if (!owner_ || key.owner != identity_)
        return Reject({}, "data-watch-resume-deferred-foreign-owner", ERROR_INVALID_DATA, LedgerResult::IdentityMismatch);
    // Close仍可显式归还原债；没有新DEBUG_EVENT前不会生成Held资格或调用普通Continue。
    return owner_->ResumeDeferredExecution(key);
}

NativeControlResult OwnedDataWatchSession::SubmitColdExecution(const NativeColdExecutionRequest& request)
{
    if (!owner_ || closing_ || aborted_ || request.owner != identity_)
        return Reject(QueryWithoutCondition(), "cold-execution-session-unavailable", ERROR_INVALID_STATE, LedgerResult::IdentityMismatch);
    return owner_->SubmitColdExecution(request); // 不要求Held、不求条件、不暂停或放行合作Gate。
}

NativeControlResult OwnedDataWatchSession::QueryColdExecution(const OwnerIdentity& owner, std::string_view requestId)
{
    if (!owner_ || owner != identity_)
        return Reject(QueryWithoutCondition(), "cold-execution-foreign-session", ERROR_INVALID_DATA, LedgerResult::IdentityMismatch);
    return owner_->QueryColdExecution(owner, requestId);
}

NativeControlResult OwnedDataWatchSession::ReleaseColdExecutionBoundary(const NativeColdExecutionBoundaryToken& token)
{
    if (!owner_ || closing_ || aborted_ || token.owner != identity_)
        return Reject(QueryWithoutCondition(), "cold-execution-session-unavailable", ERROR_INVALID_STATE, LedgerResult::IdentityMismatch);
    return owner_->ReleaseColdExecutionBoundary(token); // 只消费原CREATE；不调用ResumeThread。
}

NativeControlResult OwnedDataWatchSession::CancelStep(const NativeControlResult& displayedStep)
{
    auto current = Query(); // 取消只指向用户看到的请求，完成后不取消下一笔请求。
    if (closing_ || !owner_ || !displayedStep.step || !current.step ||
        displayedStep.step->request != current.step->request ||
        displayedStep.step->request.release.owner != identity_) {
        return Reject(std::move(current), "data-watch-step-request-stale", ERROR_INVALID_DATA, LedgerResult::StaleRevision);
    }
    return ApplyCondition(owner_->CancelStep(current.step->request.release.requestId));
}

NativeControlResult OwnedDataWatchSession::ReleaseWrite(const NativeControlResult& state, const EventResponsibility& stop,
    ExceptionDisposition disposition)
{
    if (releaseSequence_ == std::numeric_limits<std::uint64_t>::max()) {
        return Reject(state, "data-watch-continue-id-exhausted", ERROR_ARITHMETIC_OVERFLOW, LedgerResult::Capacity);
    }
    // 使用求值或点击时已核验的令牌。原生账本再次校验身份和修订后才允许继续。
    const auto requestId = std::string(kSequencedReleasePrefix) + std::to_string(++releaseSequence_);
    return owner_->Continue({identity_, stop.groupId, stop.stopId, stop.event, requestId, state.group->stateRevision, disposition});
}

NativeControlResult OwnedDataWatchSession::Close()
{
    closing_ = true;
    if (imageLaunch_)
    {
        imageLaunch_->CancelUnreleased(); // 只撤销尚未完成启动的自有进程，正常目标仍走原detach。
    }
    if (launchGate_) launchGate_->Close(); // EOF 取消未放行业务，不产生任何额外 Resume。
    if (aborted_) {
        return ObserveAbortedLaunch(true);
    }
    auto state = owner_ ? owner_->Close() : NativeControlResult{};
    return imageLaunch_ ? imageLaunch_->Observe(std::move(state)) : state;
}

} // namespace ks::cli::behavior_analysis::control
