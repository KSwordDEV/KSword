#include "ApiMonitorEvidenceCommand.h"
#include "ApiCoverageReplay.h"
#include "ApiTargetCommand.h"
#include "ExecutionGroupProtocol.h"
#include "ApiMemoryLifecycleProjection.h"
#include "ApiWriteMappingProjection.h"
#include "ApiCaptureProgress.h"
#include "LaunchedTargetStdio.h"
#include "ArchivedCapture.h"
#include "NetworkTrafficCommand.h"

#include "../../CommandRegistry.h"
#include "../../ApiMonitorFilterImport.h"
#include "../Project/CooperativeApiCapture.h"
#include "../Project/AttachedApiCapture.h"
#include "../Project/LaunchedApiCapture.h"
#include "../Project/ProjectEtwEvidence.h"
#include "../Project/ProjectApiClueArchive.h"
#include "../Project/ProjectApiCheckpoint.h"
#include "../Project/ArchivedProcessCreationHistory.h"
#include "../Project/ProjectStorage.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"
#include "../../../shared/usermode/backend/monitor/EtwFilterModel.h"
#include "../../../shared/usermode/backend/monitor/EtwSessionController.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <iostream>
#include <map>
#include <mutex>
#include <thread>
#include <wincrypt.h>

#pragma comment(lib, "Crypt32.lib")

namespace ks::cli::behavior_analysis {
namespace {
namespace project = Ksword::BehaviorAnalysis;
namespace evidence = Ksword::Evidence;
namespace monitor = ks::winapi_monitor;
using Packet = monitor::ApiMonitorEventPacket;

constexpr std::size_t kReadBytes = 64u << 10; // 顺序读的固定块大小。
constexpr std::uint64_t kPageRows = 100; // 单份 CLI 回执最多包含的线索数。

// 一轮命令仅有一个读者，不访问项目writer或原生owner；析构先停止并join再释放共享控制。
class TransferControlReader final {
public:
    TransferControlReader(std::wstring path, std::shared_ptr<project::ApiTransferControl> control)
        : path_(std::move(path)), control_(std::move(control))
    {
        if (!control_) return;
        Poll(); // 初始文件在进入任何启动/附加路径之前发布。
        worker_ = std::thread([this] {
            std::unique_lock lock(mutex_);
            while (!wake_.wait_for(lock, std::chrono::milliseconds(100), [this] { return stopped_; })) {
                lock.unlock();
                Poll();
                lock.lock();
            }
        });
    }

    ~TransferControlReader() { Stop(); }

    void Stop()
    {
        {
            const std::lock_guard lock(mutex_);
            stopped_ = true;
        }
        wake_.notify_one();
        if (worker_.joinable()) worker_.join();
    }

    // 仅Stop/join后读取；这只是输入接纳诊断，实际暂停回执仍由transferHandoff提供。
    Json Report() const
    {
        if (!control_) return {};
        std::vector<Json> members; // 文件中已由同一控制对象接纳的成员意图摘要，不表示worker已经应用。
        members.reserve(publishedMembers_.size());
        for (const auto& member : publishedMembers_)
        {
            members.push_back(Json::object({{L"pid", Json::number(member.pid)},
                {L"creationFileTime", Json::count(member.creationFileTime)},
                {L"revision", Json::count(member.revision)}, {L"action", Json::string(member.action)}}));
        }
        std::vector<Json> threads; // 只列本reader实际接纳的线程输入，不把worker状态当作文件接纳回执。
        threads.reserve(publishedThreads_.size());
        for (const auto& request : publishedThreads_)
        {
            const auto& target = request.target; // 文件冻结的完整采样/owner和双强身份。
            threads.push_back(Json::object({
                {L"sampleId", Json::string(ks::str::Utf8ToUtf16(target.sampleId))},
                {L"sessionId", Json::string(ks::str::Utf8ToUtf16(target.sessionId))},
                {L"epoch", Json::string(ks::str::Utf8ToUtf16(target.epoch))},
                {L"backendInstanceId", Json::string(ks::str::Utf8ToUtf16(target.backendInstanceId))},
                {L"pid", Json::number(target.pid)}, {L"processCreation", Json::count(target.processCreation)},
                {L"tid", Json::number(target.tid)}, {L"threadCreation", Json::count(target.threadCreation)},
                {L"revision", Json::count(request.revision)}, {L"action", Json::string(ThreadActionName(request.action))}}));
        }
        std::vector<Json> executions;
        for (const auto& [backend, request] : publishedExecutions_) {
            executions.push_back(Json::object({{L"backendInstanceId", Json::string(execution_group::Wide(backend))},
                {L"revision", Json::count(request.revision)}, {L"action", Json::string(
                    execution_group::Wide(project::ApiTransferControl::ExecutionActionName(request.action)))},
                {L"exceptionDisposition", Json::string(execution_group::Wide(control::ExceptionDispositionName(request.exceptionDisposition)))}}));
        }
        return Json::object({{L"path", Json::string(path_)},
            {L"publishedRevision", publishedRevision_ ? Json::count(publishedRevision_) : Json{}},
            {L"publishedMembers", members.empty() ? Json{} : Json::array(members)},
            {L"publishedThreads", threads.empty() ? Json{} : Json::array(threads)},
            {L"publishedExecutions", executions.empty() ? Json{} : Json::array(executions)},
            {L"invalidChanges", Json::count(invalidChanges_)},
            {L"lastError", lastError_.empty() ? Json{} : Json::string(lastError_)},
            {L"lastWin32Error", lastWin32Error_ ? Json::number(lastWin32Error_) : Json{}}});
    }

    bool HasErrors() const { return invalidChanges_ != 0; }

private:
    // 输入共享线程动作枚举，返回CLI接纳回执的稳定名称；不推断动作是否已经应用。
    static const wchar_t* ThreadActionName(project::ApiTransferControl::ThreadAction action)
    {
        using Action = project::ApiTransferControl::ThreadAction;
        switch (action)
        {
        case Action::Pause: return L"Pause";
        case Action::Resume: return L"Resume";
        case Action::StopTracking: return L"StopTracking";
        case Action::ResumeTracking: return L"ResumeTracking";
        default: return L"Query";
        }
    }

    struct PendingMember {
        std::uint32_t pid = 0; // 文件中声明的目标PID，发布时仍与创建代次配对。
        std::uint64_t creationFileTime = 0; // 文件中声明的目标进程实例创建FILETIME。
        std::uint64_t revision = 0; // 此PID+创建代次独立递增的成员修订。
        project::ApiTransferControl::MemberAction action = project::ApiTransferControl::MemberAction::Pause;
        std::wstring actionName; // 回执中使用的稳定动作标识。
        bool publish = true; // 未变化成员作为快照保留，不重复发布。
    };

    struct PublishedMember {
        std::uint32_t pid = 0; // 已被同一ApiTransferControl接纳的成员PID。
        std::uint64_t creationFileTime = 0; // 已接纳成员的强实例创建代次。
        std::uint64_t revision = 0; // 已接纳成员意图修订，不是worker应用修订。
        std::wstring action; // 已接纳动作名称，不推断Held或清退完成。
    };

    void Reject(const wchar_t* reason, DWORD error = 0)
    {
        ++invalidChanges_;
        lastError_ = reason;
        lastWin32Error_ = error;
    }

    void Poll()
    {
        struct File {
            HANDLE value;
            ~File() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
        } file{CreateFileW(path_.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
        if (file.value == INVALID_HANDLE_VALUE) {
            const auto error = GetLastError();
            if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
                lastReadError_ = 0;
                return; // 缺文件不发布任何意图，也不撤销已接纳的暂停。
            }
            if (error != lastReadError_) Reject(L"transfer-control-open-failed", error);
            lastReadError_ = error;
            return;
        }
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(file.value, &size) || size.QuadPart < 0 || size.QuadPart > (3u << 20)) {
            Reject(L"transfer-control-document-too-large");
            return;
        }
        std::vector<char> bytes(static_cast<std::size_t>(size.QuadPart) + 1); // 目标字节有界；成员/全局文档仍限4KiB。
        DWORD read = 0;
        if (GetFileType(file.value) != FILE_TYPE_DISK) {
            if (lastReadError_ != ERROR_INVALID_HANDLE) Reject(L"transfer-control-not-disk-file", ERROR_INVALID_HANDLE);
            lastReadError_ = ERROR_INVALID_HANDLE;
            return;
        }
        if (!ReadFile(file.value, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr)) {
            const auto error = GetLastError();
            if (error != lastReadError_) Reject(L"transfer-control-read-failed", error);
            lastReadError_ = error;
            return;
        }
        lastReadError_ = 0;
        const std::string input(bytes.data(), read);
        if (seenInput_ && input == lastInput_) return;
        seenInput_ = true;
        lastInput_ = input;
        std::string_view json(input);
        if (json.substr(0, 3) == "\xef\xbb\xbf") json.remove_prefix(3);
        const auto parsed = ParseApiTargetControlDocument(json); // 共用严格解析，原成员文档后续仍限4KiB。
        if (!parsed.ok() || !parsed.value.asObject()) {
            Reject(L"transfer-control-invalid-json");
            return;
        }
        if ((parsed.value.find("request") || parsed.value.find("releaseTarget")) &&
            !parsed.value.find("revision") && !parsed.value.find("paused") && !parsed.value.find("members") && !parsed.value.find("threads") && !parsed.value.find("execution"))
            return; // 同采样目标命令交给原worker的ApiTargetControlInput，成员控制区域保持原职责。
        if (const auto* execution = parsed.value.find("execution")) {
            // 完整停止组可能超过原4KiB意图槽；此独立文档只容纳一个原owner动作。
            if (read > 65536 || parsed.value.asObject()->size() != 1 || !execution->asObject()) {
                Reject(L"transfer-control-invalid-execution-document"); return;
            }
            project::ApiTransferControl::ExecutionRequest request;
            std::string action, module;
            const auto* rev = execution->find("revision");
            const auto* name = execution->find("action");
            const auto* token = execution->find("sessionToken");
            if (!rev || !rev->tryGetU64(request.revision) || !request.revision || !name ||
                !name->tryGetString(action) || !token || !execution_group::ParseSessionToken(*token, request.displayed)) {
                Reject(L"transfer-control-invalid-execution-entry"); return;
            }
            if (action == "BindImage") {
                request.action = project::ApiTransferControl::ExecutionAction::BindImage;
                const auto* path = execution->find("modulePath");
                const auto* rva = execution->find("rva");
                const auto* symbol = execution->find("exactExport");
                std::uint64_t number = 0;
                if (!path || !path->tryGetString(module) || module.empty() || module.find('\0') != std::string::npos ||
                    (rva != nullptr) == (symbol != nullptr) || execution->asObject()->size() != 5 ||
                    (rva && (!rva->tryGetU64(number) || !number || number > MAXDWORD)) ||
                    (symbol && (!symbol->tryGetString(request.exactExport) || request.exactExport.empty() ||
                        request.exactExport.find('\0') != std::string::npos))) {
                    Reject(L"transfer-control-invalid-image-binding"); return;
                }
                request.modulePath = execution_group::Wide(module);
                if (rva) request.rva = static_cast<std::uint32_t>(number);
            } else if (execution->asObject()->size() == 3 ||
                (action == "Resume" && execution->asObject()->size() == 4 && execution->find("exceptionDisposition"))) {
                // 非绑定动作只接收完整票据，不从额外位置字段或CLI当前选区生成步进目标。
                using Action = project::ApiTransferControl::ExecutionAction;
                if (action == "Resume") request.action = Action::Resume;
                else if (action == "StepInto") request.action = Action::StepInto;
                else if (action == "StepOver") request.action = Action::StepOver;
                else if (action == "StepOut") request.action = Action::StepOut;
                else if (action == "CancelStep") request.action = Action::CancelStep;
                else { Reject(L"transfer-control-invalid-execution-action"); return; }
                if (const auto* field = execution->find("exceptionDisposition")) {
                    std::string disposition;
                    if (!field->tryGetString(disposition)) { Reject(L"transfer-control-invalid-exception-disposition"); return; }
                    const auto parsedDisposition = control::ParseExceptionDisposition(disposition);
                    if (!parsedDisposition) { Reject(L"transfer-control-invalid-exception-disposition"); return; }
                    request.exceptionDisposition = *parsedDisposition;
                }
            } else { Reject(L"transfer-control-invalid-execution-action"); return; }
            request.sessionTokenSignature = evidence::WriteJson(execution_group::SessionToken(request.displayed));
            // 原文件重复内容已去重；修订按原backend递增，只有同一在途step的CancelStep可并存。
            if (!control_->PublishExecution(request)) Reject(L"transfer-control-execution-publish-rejected");
            else publishedExecutions_.insert_or_assign(request.displayed.owner.backendInstanceId, std::move(request));
            return;
        }
        if (read > 4096) {
            Reject(L"transfer-control-document-too-large");
            return;
        }

        const auto parseU64 = [](const evidence::JsonValue* field, std::uint64_t& value)
        {
            if (!field) return false;
            if (field->type() == evidence::JsonType::String)
            {
                std::string decimal;
                if (!field->tryGetString(decimal) || decimal.empty() ||
                    decimal.find_first_not_of("0123456789") != std::string::npos) return false;
                const auto converted = std::from_chars(decimal.data(), decimal.data() + decimal.size(), value);
                return converted.ec == std::errc{} && converted.ptr == decimal.data() + decimal.size();
            }
            return field->tryGetU64(value);
        };

        const auto* revision = parsed.value.find("revision"); // 旧格式的全局暂停修订，可与members同时存在。
        const auto* paused = parsed.value.find("paused"); // 旧格式全局意图；缺一字段即拒绝整个文档。
        const auto* memberList = parsed.value.find("members"); // 新格式逐PID+创建代次成员意图。
        const bool hasGlobal = revision || paused;
        std::uint64_t globalRevision = 0;
        bool globalPaused = false;
        if (hasGlobal && (!revision || !paused || !parseU64(revision, globalRevision) || !globalRevision ||
            !paused->tryGetBool(globalPaused)))
        {
            Reject(L"transfer-control-invalid-json-revision-or-paused");
            return;
        }

        std::vector<PendingMember> pending;
        if (memberList)
        {
            const auto* values = memberList->asArray();
            if (!values || values->empty())
            {
                Reject(L"transfer-control-invalid-members-array");
                return;
            }
            pending.reserve(values->size());
            for (const auto& item : *values)
            {
                if (!item.asObject())
                {
                    Reject(L"transfer-control-invalid-member-entry");
                    return;
                }
                const auto* pidField = item.find("pid");
                const auto* creationField = item.find("creationFileTime");
                const auto* memberRevisionField = item.find("revision");
                const auto* actionField = item.find("action");
                std::uint64_t pid = 0;
                PendingMember member;
                std::string action;
                if (!pidField || !pidField->tryGetU64(pid) || pid <= 4 || pid > MAXDWORD ||
                    !parseU64(creationField, member.creationFileTime) || !member.creationFileTime ||
                    !parseU64(memberRevisionField, member.revision) || !member.revision ||
                    !actionField || !actionField->tryGetString(action))
                {
                    Reject(L"transfer-control-invalid-member-entry");
                    return;
                }
                member.pid = static_cast<std::uint32_t>(pid);
                if (action == "Pause" || action == "pause")
                {
                    member.action = project::ApiTransferControl::MemberAction::Pause;
                    member.actionName = L"Pause";
                }
                else if (action == "Resume" || action == "resume")
                {
                    member.action = project::ApiTransferControl::MemberAction::Resume;
                    member.actionName = L"Resume";
                }
                else if (action == "StopTracking" || action == "stop-tracking")
                {
                    member.action = project::ApiTransferControl::MemberAction::StopTracking;
                    member.actionName = L"StopTracking";
                }
                else if (action == "ResumeTracking" || action == "resume-tracking")
                {
                    member.action = project::ApiTransferControl::MemberAction::ResumeTracking;
                    member.actionName = L"ResumeTracking";
                }
                else
                {
                    Reject(L"transfer-control-invalid-member-action");
                    return;
                }
                if (std::any_of(pending.begin(), pending.end(), [&member](const PendingMember& previous)
                    { return previous.pid == member.pid && previous.creationFileTime == member.creationFileTime; }))
                {
                    Reject(L"transfer-control-duplicate-member");
                    return;
                }
                pending.push_back(std::move(member));
            }
        }
        std::vector<project::ApiTransferControl::ThreadIntent> threads; // 全部解析通过才投递原worker，不执行线程系统调用。
        if (const auto* list = parsed.value.find("threads"))
        {
            const auto* values = list->asArray(); // 可与原global/members并存，每个线程必须带完整owner和双强身份。
            if (!values || values->empty())
            {
                Reject(L"transfer-control-invalid-threads-array");
                return;
            }
            for (const auto& item : *values)
            {
                project::ApiTransferControl::ThreadIntent request; // 冻结文件声明的原对象，不从当前PID推导owner。
                auto& target = request.target;
                std::uint64_t pid = 0, tid = 0; // 先检查边界，再收窄为Windows编号。
                std::string action; // 线程动作名称与进程动作相同，但永不互相回退。
                const auto text = [&](const char* key, std::string& out) {
                    const auto* field = item.find(key);
                    return field && field->tryGetString(out) && !out.empty();
                };
                if (!item.asObject() || !parseU64(item.find("pid"), pid) || pid <= 4 || pid > MAXDWORD ||
                    !parseU64(item.find("tid"), tid) || !tid || tid > MAXDWORD ||
                    !parseU64(item.find("processCreation"), target.processCreation) || !target.processCreation ||
                    !parseU64(item.find("threadCreation"), target.threadCreation) || !target.threadCreation ||
                    !parseU64(item.find("revision"), request.revision) || !request.revision ||
                    !text("sampleId", target.sampleId) || !text("sessionId", target.sessionId) ||
                    !text("epoch", target.epoch) || !text("backendInstanceId", target.backendInstanceId) || !text("action", action))
                {
                    Reject(L"transfer-control-invalid-thread-entry");
                    return;
                }
                target.pid = static_cast<std::uint32_t>(pid);
                target.tid = static_cast<std::uint32_t>(tid);
                using Action = project::ApiTransferControl::ThreadAction;
                if (action == "Query" || action == "query") request.action = Action::Query;
                else if (action == "Pause" || action == "pause") request.action = Action::Pause;
                else if (action == "Resume" || action == "resume") request.action = Action::Resume;
                else if (action == "StopTracking" || action == "stop-tracking") request.action = Action::StopTracking;
                else if (action == "ResumeTracking" || action == "resume-tracking") request.action = Action::ResumeTracking;
                else
                {
                    Reject(L"transfer-control-invalid-thread-action");
                    return;
                }
                if (std::any_of(threads.begin(), threads.end(), [&](const auto& previous) {
                    return project::ApiTransferControl::Key(previous.target) == project::ApiTransferControl::Key(target);
                }))
                {
                    Reject(L"transfer-control-duplicate-thread");
                    return;
                }
                threads.push_back(std::move(request));
            }
        }
        if (!hasGlobal && pending.empty() && threads.empty())
        {
            Reject(L"transfer-control-empty-document");
            return;
        }

        const auto current = control_->Read(); // 用同一控制对象的内存快照预检每个独立成员修订。
        for (auto& member : pending)
        {
            const auto found = std::find_if(current.members.begin(), current.members.end(), [&member](const auto& intent)
                { return intent.pid == member.pid && intent.creationFileTime == member.creationFileTime; });
            if (found == current.members.end()) continue;
            if (member.revision < found->revision)
            {
                Reject(L"transfer-control-member-revision-not-increasing");
                return;
            }
            if (member.revision == found->revision)
            {
                const auto accepted = std::find_if(publishedMembers_.begin(), publishedMembers_.end(), [&member](const PublishedMember& value)
                    { return value.pid == member.pid && value.creationFileTime == member.creationFileTime; });
                if (accepted == publishedMembers_.end() || accepted->revision != member.revision || accepted->action != member.actionName)
                {
                    Reject(L"transfer-control-member-revision-not-increasing");
                    return;
                }
                member.publish = false;
            }
        }
        const bool sameGlobal = hasGlobal && globalRevision == current.revision && globalPaused == current.paused;
        if (hasGlobal && globalRevision < current.revision)
        {
            Reject(L"transfer-control-revision-not-increasing");
            return;
        }
        if (hasGlobal && globalRevision == current.revision && !sameGlobal)
        {
            Reject(L"transfer-control-revision-not-increasing");
            return;
        }

        // 线程修订先预检，重复文件快照保持幂等；同修订不同动作不允许覆盖。
        const auto threadIntents = control_->ReadThreadIntents();
        for (const auto& request : threads)
        {
            const auto& target = request.target; // 任一线程的owner资格无效时，整个文档在发布前拒绝。
            const auto member = control_->ReadMemberState(target.pid, target.processCreation);
            if (!member || !member->active || !member->tracking || !member->trackingRequested || member->cleanupPending ||
                member->sampleId != target.sampleId || member->sessionId != target.sessionId || member->epoch != target.epoch ||
                member->backendInstanceId != target.backendInstanceId)
            {
                Reject(L"transfer-control-thread-owner-unavailable");
                return;
            }
            const auto previous = std::find_if(threadIntents.begin(), threadIntents.end(), [&](const auto& value) {
                return project::ApiTransferControl::Key(value.target) == project::ApiTransferControl::Key(request.target);
            });
            if (previous != threadIntents.end() && (request.revision < previous->revision ||
                (request.revision == previous->revision && request.action != previous->action)))
            {
                Reject(L"transfer-control-thread-revision-not-increasing");
                return;
            }
        }
        for (const auto& request : threads)
        {
            const auto previous = std::find_if(threadIntents.begin(), threadIntents.end(), [&](const auto& value) {
                return project::ApiTransferControl::Key(value.target) == project::ApiTransferControl::Key(request.target);
            });
            if (previous != threadIntents.end() && request.revision == previous->revision) continue;
            if (!control_->PublishThread(request.revision, request.target, request.action))
            {
                Reject(L"transfer-control-thread-publish-rejected");
                return;
            }
            const auto published = std::find_if(publishedThreads_.begin(), publishedThreads_.end(), [&](const auto& value) {
                return project::ApiTransferControl::Key(value.target) == project::ApiTransferControl::Key(request.target);
            }); // 逐次成功即记录，关闭竞争造成后续拒绝时也不隐藏已接纳输入。
            if (published == publishedThreads_.end()) publishedThreads_.push_back(request);
            else *published = request;
        }
        // 解析与修订预检全部通过后才向唯一控制对象发布；发布仍只表示意图被接纳。
        for (const auto& member : pending)
        {
            if (!member.publish) continue;
            if (!control_->PublishMember(member.revision, member.pid, member.creationFileTime, member.action))
            {
                Reject(L"transfer-control-member-publish-rejected");
                return;
            }
        }
        if (hasGlobal && !sameGlobal && !control_->Publish(globalRevision, globalPaused))
        {
            Reject(L"transfer-control-revision-not-increasing");
            return;
        }
        if (hasGlobal) publishedRevision_ = globalRevision;
        for (const auto& member : pending)
        {
            if (!member.publish) continue;
            const auto found = std::find_if(publishedMembers_.begin(), publishedMembers_.end(), [&member](const PublishedMember& value)
                { return value.pid == member.pid && value.creationFileTime == member.creationFileTime; });
            const PublishedMember accepted{member.pid, member.creationFileTime, member.revision, member.actionName};
            if (found == publishedMembers_.end()) publishedMembers_.push_back(accepted);
            else *found = accepted;
        }
    }

    std::wstring path_;
    std::shared_ptr<project::ApiTransferControl> control_;
    std::mutex mutex_;
    std::condition_variable wake_;
    std::thread worker_;
    bool stopped_ = false;
    bool seenInput_ = false;
    std::string lastInput_;
    std::uint64_t publishedRevision_ = 0;
    std::vector<PublishedMember> publishedMembers_; // 最近成功解析并发布的members数组摘要。
    std::vector<project::ApiTransferControl::ThreadIntent> publishedThreads_; // 本reader接纳的完整线程动作，未确认现场应用。
    std::map<std::string, project::ApiTransferControl::ExecutionRequest> publishedExecutions_; // 发布与worker应用回执分开。
    std::uint64_t invalidChanges_ = 0;
    std::wstring lastError_;
    DWORD lastWin32Error_ = 0;
    DWORD lastReadError_ = 0;
};

// 输入共享JSON纯值和原文字摘要，返回CLI外壳JSON；先解码UTF-8，保留中文路径与诊断。
Json CaptureReceiptJson(const evidence::JsonValue& value, const wchar_t* display = L"unavailable")
{
    std::wstring output;
    std::string pending;
    evidence::WriteJsonToSink(value, [&](std::string_view bytes) {
        pending.append(bytes);
        auto complete = pending.size();
        if (complete) {
            auto start = complete - 1;
            while (start && (static_cast<unsigned char>(pending[start]) & 0xc0) == 0x80) --start;
            const auto lead = static_cast<unsigned char>(pending[start]);
            const auto expected = lead >= 0xf0 ? 4u : lead >= 0xe0 ? 3u : lead >= 0xc0 ? 2u : 1u;
            if (complete - start < expected) complete = start;
        }
        if (complete) { output.append(ks::str::Utf8ToUtf16(pending.substr(0, complete))); pending.erase(0, complete); }
        return true;
    });
    if (!pending.empty()) output.append(ks::str::Utf8ToUtf16(pending));
    return Json{std::move(output), display};
}

// 用只读且排斥写入者的磁盘句柄冻结归档。按行调用 visitor，返回 Win32 状态或首个损坏行号。
struct ArchiveScan {
    DWORD error = ERROR_SUCCESS; // 文件系统错误，或超出输入配额。
    std::uint64_t rows = 0; // 输入已完整处理的行数。
    bool invalid = false; // 数据错误发生在下一个行号，即 rows + 1。
};

template<class Visitor>
ArchiveScan ScanClosedArchive(HANDLE file, Visitor&& visit)
{
    if (GetFileType(file) != FILE_TYPE_DISK) return {ERROR_INVALID_DATA};
    LARGE_INTEGER begin{};
    if (!SetFilePointerEx(file, begin, nullptr, FILE_BEGIN)) return {GetLastError()};
    // 先检查配额。此后写入者无法在读取中追加或替换源文件。
    LARGE_INTEGER size{}; // 从持有句柄读取的文件长度。
    if (!GetFileSizeEx(file, &size)) {
        return {GetLastError()};
    }
    if (size.QuadPart < 0) {
        return {ERROR_FILE_TOO_LARGE};
    }
    ArchiveScan result; // 行验证与读取故障各自保留。
    std::array<char, kReadBytes> block; // 复用 I/O 缓冲，不复制当前块中已完整的行。
    evidence::JsonStreamParser parser;
    std::uint64_t pending = 0;
    auto remaining = static_cast<std::uint64_t>(size.QuadPart); // 冻结文件的剩余字节。
    while (remaining) {
        DWORD read = 0; // 本次读到的实际字节数。
        if (!ReadFile(file, block.data(), static_cast<DWORD>((std::min)(remaining, static_cast<std::uint64_t>(block.size()))), &read, nullptr)) {
            result.error = GetLastError();
            return result;
        }
        if (!read) {
            result.error = ERROR_HANDLE_EOF;
            return result;
        }
        remaining -= read;
        std::string_view chunk(block.data(), read); // 只借用本次成功读取的内容。

        // 每次从当前块找下一换行。只有跨块数据进入 pending，且总长受行上限约束。
        while (!chunk.empty()) {
            const auto end = chunk.find('\n'); // 当前块中下一个行边界。
            auto line = chunk.substr(0, end); // 当前块中的行或后半部分。
            if (!parser.Feed(line) || line.size() > UINT64_MAX - pending) { result.invalid = true; return result; }
            pending += line.size();
            if (end == chunk.npos) break;
            auto parsed = parser.Finish();
            if (!parsed.ok() || result.rows == UINT64_MAX || !visit(parsed.value, result.rows + 1)) { result.invalid = true; return result; }
            ++result.rows;
            pending = 0; parser = evidence::JsonStreamParser{};
            chunk.remove_prefix(end + 1);
        }
    }
    result.invalid = pending != 0; // EOF 只能出现在完整 JSON 行之后。
    return result;
}

// 从注册表命令参数接收 UTF-16 标题。输出 UTF-8，非法字符或空标题由项目参数校验拒绝。
std::string Utf8Title(const std::wstring& title)
{
    if (title.empty() || title.size() > 4096) {
        return {};
    }
    const auto length = static_cast<int>(title.size()); // 传给 Win32 转换的 UTF-16 单元数。
    const int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, title.data(), length, nullptr, 0, nullptr, nullptr);
    if (!bytes) {
        return {};
    }
    std::string output(bytes, '\0'); // 接收准确长度的 UTF-8。
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, title.data(), length, output.data(), bytes, nullptr, nullptr);
    return output;
}

// 不信任 JSON 摘要中的 API 名称。校验源序号、读者 PID、协议版本及原包，再返回解码结果。
bool DecodeArchiveLine(const evidence::JsonValue& document, std::uint64_t expectedSequence, evidence::ArchivedApiMonitorClue& row)
{
    const auto* sequence = document.find("sequence"); // 写入器生成的连续归档行号。
    const auto* reader = document.find("readerPid"); // 管道读取者绑定的数字 PID。
    const auto* field = document.find("packetBase64"); // 完整、未经解释的原始包。
    auto& packet = row.packet; // 只写入本地副本。
    std::uint64_t readerPid = 0; // 校验后必须与包头 PID 一致。
    std::string base64; // 文本只在当前行解码期间使用。
    if (!sequence || !sequence->tryGetU64(row.sourceSequence) || row.sourceSequence != expectedSequence ||
        !reader || !reader->tryGetU64(readerPid) || !readerPid || !field || !field->tryGetString(base64) ||
        base64.size() != ((sizeof(packet) + 2) / 3) * 4) {
        return false;
    }

    DWORD bytes = sizeof(packet); // 解码缓冲区上限，解码后再次检查精确大小。
    if (!CryptStringToBinaryA(base64.data(), static_cast<DWORD>(base64.size()), CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT,
            reinterpret_cast<BYTE*>(&packet), &bytes, nullptr, nullptr) || bytes != sizeof(packet) ||
        packet.size != sizeof(packet) || packet.version != monitor::kProtocolVersion ||
        !packet.sessionIdentity || readerPid != packet.pid) {
        return false;
    }
    if (const auto* creation = document.find("processCreation100ns")) { // 可缺失的调用方创建时间声明。
        if (!creation->tryGetU64(row.readerCreation) || !row.readerCreation) {
            return false;
        }
    }
    row.clue = evidence::ClassifyApiMonitorClue(packet);
    return true;
}

// 统一输出失败阶段、原始行号或存储错误。样本若已登记，始终将其 ID 随失败一起返回。
Result Failure(int code, const wchar_t* status, std::uint64_t sequence = 0,
    DWORD native = 0, const std::string& sample = {}, const char* detail = "", const Json& progress = {},
    const Json& transferInput = {}, const Json& lifecycle = {}, const Json& launch = {}, const Json& targetStdio = {})
{
    std::vector<std::pair<std::wstring, Json>> fields{{L"status", Json::string(status)},
        {L"sourceSequence", sequence ? Json::count(sequence) : Json{}},
        {L"win32Error", native ? Json::number(native) : Json{}},
        {L"sampleId", sample.empty() ? Json{} : Json::string({sample.begin(), sample.end()})},
        {L"detail", Json::string(std::wstring(detail, detail + std::char_traits<char>::length(detail)))}};
    if (transferInput.text != L"null") fields.emplace_back(L"transferControlInput", transferInput);
    if (lifecycle.text != L"null") fields.emplace_back(L"lifecycle", lifecycle);
    if (launch.text != L"null") fields.emplace_back(L"launch", launch);
    if (targetStdio.text != L"null") fields.emplace_back(L"targetStdio", targetStdio);
    if (progress.text != L"null")
    {
        fields.emplace_back(L"captureProgress", progress); // 只对已订阅且已创建输出通道的调用附加交付事实。
    }
    return {code, Json::object(fields), {status}};
}

// 输入当前原包的同一份规则字段投影，输出带类型的已采事实，缺字段不补零或空字符串。
Json ReplayObservedFields(const project::Rules::ArchivedApiObservation& observation,
    const std::optional<evidence::ApiMonitorMemoryWriteReturn>& returned)
{
    const auto fields = project::Rules::ProjectApiPresetFields(observation.api, observation.family,
        returned, observation.evidence); // 与生产谓词求值使用相同目录和缺值语义。
    std::vector<Json> values; // 本行拥有的 JSON 值，不保留投影器借用的字符串视图。
    values.reserve(fields.size());
    for (const auto& field : fields)
    {
        if (const auto* names = std::get_if<project::Rules::TextCollection>(&field.value))
        {
            std::vector<Json> items; // 保存帧顺序，null表示该帧没有已采名称。
            for (const auto name : names->values)
            {
                items.push_back(name.empty() ? Json{} : Json::string(ks::str::Utf8ToUtf16(std::string(name))));
            }
            values.push_back(Json::object({
                {L"id", Json::string(ks::str::Utf8ToUtf16(std::string(field.id)))},
                {L"type", Json::string(L"text-list")}, {L"value", Json::array(items)},
                {L"complete", Json::boolean(names->complete)}}));
            continue;
        }
        Json value; // 仅由真实已采类型分支赋值，未知值不作为已知事实发布。
        const wchar_t* type = nullptr; // 字段实际类型，数值序列化为十进制字符串以保全 u64。
        if (const auto* boolean = std::get_if<bool>(&field.value))
        {
            value = Json::boolean(*boolean);
            type = L"bool";
        }
        else if (const auto* number = std::get_if<std::uint64_t>(&field.value))
        {
            value = Json::count(*number);
            type = L"u64";
        }
        else if (const auto* text = std::get_if<std::string_view>(&field.value))
        {
            value = Json::string(ks::str::Utf8ToUtf16(std::string(*text)));
            type = L"text";
        }
        // 当前生产投影只添加 Known；不让未来新增的缺值质量意外落入已知值分支。
        if (field.quality != project::Rules::Quality::Known || !type)
        {
            continue;
        }
        values.push_back(Json::object({
            {L"id", Json::string(ks::str::Utf8ToUtf16(std::string(field.id)))},
            {L"type", Json::string(type)}, {L"value", value}}));
    }
    return Json::array(values);
}

// 输入本页冻结规则库和已核验原包坐标，返回本条分类、行为及同一原包的已采规则输入。
Json ReplayRuleJson(const project::Rules::ApiPresetDatabase& database,
    const evidence::ArchivedApiMonitorClue& row, std::uint64_t rawSequence)
{
    // 单条沿生产页投影器求值，不从API名称、预览文本或活采latest推导历史行为。
    const auto api = ks::str::Utf16ToUtf8(std::wstring(row.clue->api)); // 同步求值期间持有精确API名。
    const auto returned = evidence::ReadApiMonitorMemoryWriteReturn(row.packet); // 独立的真实返回证据。
    const project::Rules::ArchivedApiObservation observation{
        rawSequence, row.sourceSequence, api, row.clue->family,
        returned ? std::optional{project::Rules::ArchivedApiMemoryWriteReturn{
            returned->returned, returned->statusCode}} : std::nullopt,
        project::Rules::ReadApiPresetEvidence(row)}; // 同记录已采名称进入条件，历史不查询PID。
    const auto observed = ReplayObservedFields(observation, returned); // 规则坏配置也保留原包可解释的已采值。
    if (!database.error.empty())
    {
        return Json::object({{L"status", Json::string(L"configuration-failed")},
            {L"error", Json::string(ks::str::Utf8ToUtf16(database.error))},
            {L"ruleId", Json{}}, {L"behavior", Json{}},
            {L"observedFields", observed}});
    }
    const auto report = project::Rules::AnalyzeVerifiedApiPresetPage(database,
        std::span<const project::Rules::ArchivedApiObservation>(&observation, 1), 1,
        project::Rules::ApiPresetProfile::ByCategory);
    if (report.error != project::Rules::ApiPresetError::None || report.matches.size() != 1)
    {
        return Json::object({{L"status", Json::string(L"evaluation-failed")},
            {L"error", Json::number(static_cast<std::uint32_t>(report.error))},
            {L"ruleId", Json{}}, {L"behavior", Json{}},
            {L"observedFields", observed}});
    }
    const auto& match = report.matches.front(); // 同一原包的拥有型分类及可选行为释义。
    Json behavior; // 普通分类未附行为时保持null，不冒充无意义的空释义。
    if (match.behavior)
    {
        const auto& hit = *match.behavior; // 规则文件实际提供的双语文本与证据强度。
        behavior = Json::object({
            {L"ruleId", Json::string(ks::str::Utf8ToUtf16(hit.ruleId))},
            {L"evidence", Json::string(ks::str::Utf8ToUtf16(hit.evidence))},
            {L"summary", Json::string(ks::str::Utf8ToUtf16(hit.summary))},
            {L"summaryZh", Json::string(ks::str::Utf8ToUtf16(hit.summaryZh))}});
    }
    return Json::object({{L"status", Json::string(L"evaluated")},
        {L"ruleId", Json::string(ks::str::Utf8ToUtf16(match.ruleId))},
        {L"observedFields", observed},
        {L"behavior", behavior},
        {L"behaviors", CaptureReceiptJson(project::Rules::ApiPresetBehaviorsDocument(match.behaviors))}});
}

// 输入本页规则库及可选的已核验采集计划，输出回放与采集两份身份及内容比较结果。
Json ReplayRuleProfile(const project::Rules::ApiPresetDatabase& database,
    const project::ProjectApiCheckpoint* checkpoint = nullptr)
{
    const bool recorded = checkpoint && !checkpoint->ruleSourceSha256.empty(); // 旧导入档没有规则内容身份。
    const bool replayKnown = database.error.empty() && !database.sourceSha256.empty(); // 配置失败不能当作已知不匹配。
    return Json::object({
        {L"presetSet", database.presetSet.empty() ? Json{} :
            Json::string(ks::str::Utf8ToUtf16(database.presetSet))},
        {L"sourceSha256", database.sourceSha256.empty() ? Json{} :
            Json::string(ks::str::Utf8ToUtf16(database.sourceSha256))},
        {L"recordedPresetSet", checkpoint && !checkpoint->rulePresetSet.empty() ?
            Json::string(ks::str::Utf8ToUtf16(checkpoint->rulePresetSet)) : Json{}},
        {L"recordedSourceSha256", recorded ?
            Json::string(ks::str::Utf8ToUtf16(checkpoint->ruleSourceSha256)) : Json{}},
        {L"matchesRecordedRules", recorded && replayKnown ?
            Json::boolean(checkpoint->ruleSourceSha256 == database.sourceSha256) : Json{}},
        {L"configError", database.error.empty() ? Json{} :
            Json::string(ks::str::Utf8ToUtf16(database.error))}});
}

// 将原包事实和未知项投影成 CLI 值。原包序号与 Stored 序号分别引用。
Json ClueJson(const evidence::ArchivedApiMonitorClue& row, std::uint64_t rawSequence, bool includePacket,
    std::uint64_t rawSegment = 1, const project::Rules::ApiPresetDatabase* database = nullptr)
{
    const auto& packet = row.packet; // 原始调用来源头与回包字段。
    const auto family = row.clue->family; // 稳定线索类别。
    const bool hasReturn = packet.snapshotIndex == monitor::kApiCallReturnValueMarker &&
        (packet.resultKind == static_cast<std::uint32_t>(monitor::EventResultKind::StatusCode) ||
         packet.resultKind == static_cast<std::uint32_t>(monitor::EventResultKind::StatusUnknown));
    const wchar_t* phase = hasReturn ? L"return" : packet.resultKind ==
        static_cast<std::uint32_t>(monitor::EventResultKind::EntryOnly) ? L"entry" : L"observation";
    std::vector<std::pair<std::wstring, Json>> fields{
        {L"rawSegment", Json::count(rawSegment)}, {L"rawSequence", Json::count(rawSequence)},
        {L"sourceSequence", Json::count(row.sourceSequence)},
        {L"family", Json::string({family.begin(), family.end()})}, {L"api", Json::string(std::wstring(row.clue->api))},
        {L"pid", Json::number(packet.pid)}, {L"tid", Json::number(packet.tid)},
        {L"sourceSessionIdentity", Json::count(packet.sessionIdentity)}, {L"time100ns", Json::count(packet.timestamp100ns)},
        {L"archivedCallerCreation100ns", row.readerCreation ? Json::count(row.readerCreation) : Json{}},
        {L"phase", Json::string(phase)}, {L"reportedReturnBits", hasReturn ? Json::hex(packet.hookAddress) : Json{}},
        {L"reportedStatusCode", packet.resultKind == static_cast<std::uint32_t>(monitor::EventResultKind::StatusCode)
            ? Json::signedNumber(packet.resultCode) : Json{}},
        {L"targetIdentity", Json{}}, {L"completedWriteBytes", Json{}}, {L"executed", Json{}}, {L"attribution", Json{}},
        {L"apiMemoryLifecycle", ks::cli::behavior_analysis::ApiMemoryLifecycleCliJson(packet)}, // 生命周期原请求和成功输出。
        {L"apiMemoryRead", ks::cli::behavior_analysis::ApiMemoryReadCliJson(packet)},
        {L"apiContextRead", ks::cli::behavior_analysis::ApiContextReadCliJson(packet)},
        {L"apiThreadSuspend", ks::cli::behavior_analysis::ApiThreadSuspendCliJson(packet)},
        {L"apiMemoryLifecycleOwnerReceipt", CaptureReceiptJson(ApiMemoryLifecycleReceiptForArchive(
            row.mappingLifecycleReceipt, rawSegment, rawSequence, row.sourceSequence))}, // strict读回绑定到同operationId原包。
        {L"apiWriteMapping", ks::cli::behavior_analysis::ApiWriteMappingCliJson(packet)}, // 写后原映射前缀，失败/未知保持独立。
    }; // 未知字段显式为空，旧摘要不会升级成跨进程事实。
    if (database)
    {
        fields.emplace_back(L"rule", ReplayRuleJson(*database, row, rawSequence)); // 行为与原行共用坐标，不另读档。
    }
    if (includePacket) {
        const auto* begin = reinterpret_cast<const std::uint8_t*>(&packet); // 已核对的原包字节范围。
        fields.emplace_back(L"packet", Json::bytes({begin, begin + sizeof(packet)}, sizeof(packet)));
    }
    return Json::object(fields);
}

// 重开项目中指定样本的 raw/1。先扫完整段和导入尾记，再发布本次页或明确失败。
Result Replay(const project::ProjectDocument& document, const std::string& sample, std::uint64_t after,
    std::uint64_t limit, bool includePacket, const archive::RawEvidenceBoundary* expected = nullptr,
    const monitor::CliEventFilter* postFilter = nullptr)
{
    const auto database = project::Rules::LoadApiPresetDatabase(); // 一页内固定同一规则内容身份。
    std::vector<Json> page; // 流扫描时只保存本页范围。
    evidence::ApiMonitorClueReadback readback; // 线索与尾记语义由三端共用的读状态校验。
    std::uint64_t lastShown = after; // 上一个已显示的原始序号。
    const auto visitor = [&](const archive::SegmentIdentity&, const archive::BlockInfo&,
                             const std::vector<archive::DecodedRecord>& records) {
        for (const auto& record : records) {
            const auto* raw = std::get_if<archive::RawRecordV1>(&record.body); // 只读已校验 raw 正文。
            if (!raw) {
                return false;
            }
            const auto parsed = evidence::ParseJson(raw->metadataJson); // 单条来源元数据。
            std::optional<evidence::ArchivedApiMonitorClue> row; // 合法尾记无行可显示。
            if (!parsed.ok() || !readback.Accept(parsed.value, raw->inlineRawData, row)) {
                return false;
            }
            if (row && record.recordSequence > after && page.size() < limit &&
                (!postFilter || !postFilter->excludes(row->packet))) {
                page.push_back(ClueJson(*row, record.recordSequence, includePacket, 1, &database));
                lastShown = record.recordSequence;
            }
        }
        return true;
    };

    archive::RawEvidenceScanResult scan; // Stored 封装、CRC、序列和段端点。
    const auto io = document.ReadRawEvidenceSegment({document.Info()->projectId, sample, 1, {}, 0,
        visitor, {}}, scan);
    if (!io) {
        return Failure(io.error == project::ProjectError::NotFound ? 5 : 3, L"archive-unavailable", 0,
            io.nativeError, sample, io.detail);
    }
    if (!readback.ended || !scan.checked || !scan.VerifiedBoundary(expected ? *expected : *scan.checked)) {
        return Failure(4, L"archive-invalid-or-incomplete", 0, 0, sample);
    }
    const auto source = evidence::ApiMonitorArchiveSourceName(readback.source); // 完整核验后才公布尾记声明。
    return {0, Json::object({{L"status", Json::string(L"readback-verified")},
        {L"sampleId", Json::string({sample.begin(), sample.end()})}, {L"rawSegment", Json::count(1)},
        {L"archiveSource", Json::string({source.begin(), source.end()})},
        {L"mixedEtw", Json::boolean(readback.mixedEtw)},
        {L"sourceRows", Json::count(readback.sourceRows)}, {L"clueRows", Json::count(readback.clues)},
        {L"coverage", Json::string(L"unknown")},
        {L"ruleProfile", ReplayRuleProfile(database)},
        {L"network", CaptureReceiptJson(ReadArchivedNetworkCapture(document, sample))},
        {L"nextAfter", !page.empty() && lastShown < readback.clues ? Json::count(lastShown) : Json{}},
        {L"rows", Json::array(page)}}), {}};
}

// 逐段回查合作管道检查点。只在本段完全核验后发布记录，坏段保留此前有效前缀。
std::optional<Result> ReplayCooperative(const project::ProjectDocument& document, const std::string& sample,
    std::uint64_t after, std::uint64_t limit, bool includePacket, std::uint64_t through = 0,
    const monitor::CliEventFilter* postFilter = nullptr)
{
    const auto database = project::Rules::LoadApiPresetDatabase(); // 各段沿本次回放冻结库，不读取采集时latest。
    project::ProjectApiCheckpoint checkpoint; // 上一次完整核验的有效水位。
    std::vector<Json> page; // 本页只保留有限条分类线索。
    std::uint64_t clues = 0; // 连续前缀中的线索数。
    std::uint64_t lastShown = after; // 当前页可用于翻页的最后一条原始序号。
    bool more = false; // 还有本页以后的已核验线索。
    project::ProjectResult status; // 首个未通过的检查点或待读终段。
    for (std::uint64_t ordinal = 1; ordinal; ++ordinal) {
        std::vector<Json> rows; // 暂存单段候选，直到标记、原包和散列通过。
        std::uint64_t segmentClues = 0; // 当前段中的线索计数。
        auto segmentLast = lastShown; // 当前段候选翻页位置。
        bool segmentMore = false; // 当前段内有窗口之外的分类线索。
        status = project::ReadApiCheckpoint(document, sample, ordinal, checkpoint.ordinal ? &checkpoint : nullptr,
            checkpoint, [&](const auto&, const auto&, const auto& records) {
                for (const auto& record : records) {
                    const auto& raw = std::get<archive::RawRecordV1>(record.body); // 共用验证器确认正文格式。
                    const auto clue = project::ReadCommittedApiClue(raw); // 未分类包仍属于已提交的原始流。
                    if (!clue) {
                        continue;
                    }
                    ++segmentClues;
                    if (postFilter && postFilter->excludes(clue->packet)) continue; // 只隐藏当前输出，原段仍完整核验。
                    if (record.recordSequence > after) {
                        if (page.size() + rows.size() < limit) {
                            rows.push_back(ClueJson(*clue, record.recordSequence, includePacket, ordinal, &database));
                            segmentLast = record.recordSequence;
                        } else {
                            segmentMore = true;
                        }
                    }
                }
                return true;
            });
        if (!status) {
            break;
        }
        if (checkpoint.source != evidence::ApiMonitorArchiveSource::CooperativePipe) {
            return std::nullopt;
        }
        // 只有已发布段的结果进入累计计数和调用者可见的页。
        clues += segmentClues;
        more |= segmentMore;
        lastShown = segmentLast;
        page.insert(page.end(), std::make_move_iterator(rows.begin()), std::make_move_iterator(rows.end()));
        if (checkpoint.finalSegment || ordinal == through) {
            break;
        }
    }
    // 结束回执有写端已确认的水位；在这个范围内缺检查点同样是回读故障。
    const bool invalid = !status && (status.error != project::ProjectError::NotFound || checkpoint.ordinal < through);
    if (!checkpoint.ordinal) {
        return Failure(invalid ? 4 : 5,
            L"archive-invalid-or-incomplete", 0, status.nativeError, sample, status.detail);
    }
    return Result{invalid ? 4 : 0, Json::object({{L"status", Json::string(checkpoint.finalSegment ? L"readback-verified" : L"readback-prefix")},
        {L"sampleId", Json::string({sample.begin(), sample.end()})}, {L"rawSegment", Json::count(1)},
        {L"committedSegments", Json::count(checkpoint.ordinal)}, {L"finalSegment", Json::boolean(checkpoint.finalSegment)},
        {L"archiveSource", Json::string(L"cooperative-pipe")}, {L"mixedEtw", Json::boolean(checkpoint.mixedEtw)},
        {L"sourceRows", Json::count(checkpoint.lastSourceSequence)}, {L"clueRows", Json::count(clues)},
         {L"coverage", Json::string(L"unknown")}, {L"sourceState", checkpoint.sourceState.empty() ? Json{} :
             Json::string(project::ProjectStorage::WideAscii(checkpoint.sourceState))},
         {L"targetExit", CaptureReceiptJson(checkpoint.processExit)},
          {L"termination", CaptureReceiptJson(checkpoint.termination)},
          {L"captureIntegrity", CaptureReceiptJson(checkpoint.captureIntegrity)}, // 原终段缺口独立于readback校验和局部命中。
        {L"ruleProfile", ReplayRuleProfile(database, &checkpoint)},
        {L"network", CaptureReceiptJson(ReadArchivedNetworkCapture(document, sample))},
        {L"failedSegment", invalid ? Json::count(checkpoint.ordinal + 1) : Json{}},
        {L"nextAfter", !page.empty() && more ? Json::count(lastShown) : Json{}}, {L"rows", Json::array(page)}}), {}};
}

// 先完整验证已关闭的事件文件，成功后按项目修订创建新样本并进行刷盘回读。
Result Import(const Args& args)
{
    const auto filters = args.has(L"--filter-file") ? loadApiFilters(args.require(L"--filter-file")) : ImportedApiFilters{}; // 原文件不修改，冻结本次导入的线索范围。
    const auto title = Utf8Title(args.require(L"--title")); // 冻结到新样本的标题。
    const auto path = args.require(L"--project"); // 用户现有项目目录或清单。
    struct SourceFile { HANDLE value = INVALID_HANDLE_VALUE; ~SourceFile() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); } } sourceFile;
    sourceFile.value = CreateFileW(args.require(L"--archive").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (sourceFile.value == INVALID_HANDLE_VALUE) return Failure(3, L"archive-unavailable", 0, GetLastError());
    std::uint64_t selectedRows = 0;
    const auto source = ScanClosedArchive(sourceFile.value, [&](const auto& line, std::uint64_t sequence) {
        evidence::ArchivedApiMonitorClue row; // 当前候选原包，不匹配的行随回调返回丢弃。
        if (!DecodeArchiveLine(line, sequence, row)) {
            return false;
        }
        if (row.clue && !filters.pre.excludes(row.packet)) {
            ++selectedRows;
        }
        return true;
    });
    if (source.error != ERROR_SUCCESS) {
        return Failure(3, L"source-unavailable", 0, source.error);
    }
    if (source.invalid) {
        return Failure(4, L"source-invalid-or-truncated", source.rows + 1);
    }
    if (!selectedRows) {
        return {0, Json::object({{L"status", Json::string(L"no-clues")}, {L"sourceRows", Json::count(source.rows)},
            {L"clueRows", Json::count(0)}, {L"coverage", Json::string(L"unknown")}}), {}};
    }

    // 只打开已存在项目，写锁串行登记样本和写入 raw 段。
    project::ProjectDocument document; // 本次导入期间独占项目写入租约。
    if (const auto open = document.Open(path, project::ProjectAccess::ReadWrite); !open) {
        return Failure(3, L"project-unavailable", 0, open.nativeError, {}, open.detail);
    }
    const auto revision = document.Info()->revisionId; // 冻结本次明确打开并核验的写入项目修订。
    project::SampleInfo sample; // 项目服务分配的新采样身份。
    if (const auto create = document.CreateSample(title, sample, revision); !create) {
        return Failure(3, L"sample-create-failed", 0, create.nativeError, {}, create.detail);
    }
    archive::RawEvidenceReceipt receipt; // 同一写入器确认的刷盘边界。
    const auto written = project::WriteApiClueArchiveStream(document, sample, [&](const auto& accept) -> project::ProjectResult {
        project::ProjectResult status;
        const auto scanned = ScanClosedArchive(sourceFile.value, [&](const auto& line, std::uint64_t sequence) {
            evidence::ArchivedApiMonitorClue row;
            if (!DecodeArchiveLine(line, sequence, row)) return false;
            if (row.clue && !filters.pre.excludes(row.packet)) { status = accept(row); return static_cast<bool>(status); }
            return true;
        });
        if (!status) return status;
        if (scanned.error || scanned.invalid || scanned.rows != source.rows)
            return {project::ProjectError::Corrupt, scanned.error, "apiImportSourceReadback"};
        return {};
    }, source.rows, evidence::ApiMonitorArchiveSource::ClosedJsonl, receipt);
    if (!written || !receipt.flushed) {
        return Failure(3, L"archive-write-failed", 0, written.nativeError, sample.sampleId, written.detail);
    }
    return Replay(document, sample.sampleId, 0, 0, false, &*receipt.flushed, &filters.post);
}

// 将已提交段的累计规则结果投影至 CLI；空结果明确返回 null，失败时保留此前命中。
Json CooperativeRulesReport(const project::CooperativeApiRuleReceipt& rules)
{
    using project::ProjectStorage::WideAscii;
    const auto shared = ApiCaptureRulesJson(rules); // 行为窗口沿实时及原生同一投影，不再维护第四份坐标/双语转换。
    Json latest; // 最近命中及原始坐标；没有命中时为空。
    if (rules.latest) {
        const auto& match = *rules.latest; // 已提交原包中的末条匹配结果。
        std::vector<std::pair<std::wstring, Json>> fields{{L"ruleId", Json::string(ks::str::Utf8ToUtf16(match.ruleId))},
            {L"segmentOrdinal", Json::count(rules.latestSegment)}, {L"rawSequence", Json::count(match.rawSequence)},
            {L"sourceSequence", Json::count(match.sourceSequence)}};
        if (match.behavior) {
            fields.emplace_back(L"behavior", Json::object({{L"ruleId", Json::string(ks::str::Utf8ToUtf16(match.behavior->ruleId))},
                {L"evidence", Json::string(WideAscii(match.behavior->evidence))},
                {L"summary", Json::string(ks::str::Utf8ToUtf16(match.behavior->summary))},
                {L"summaryZh", match.behavior->summaryZh.empty() ? Json{} :
                    Json::string(ks::str::Utf8ToUtf16(match.behavior->summaryZh))}}));
        }
        fields.emplace_back(L"behaviors", CaptureReceiptJson(
            Ksword::BehaviorAnalysis::Rules::ApiPresetBehaviorsDocument(match.behaviors)));
        fields.emplace_back(L"ruleDiagnostics", CaptureReceiptJson(match.diagnostics)); // 兼容终态不丢弃共享报告已保留的未知诊断。
        latest = Json::object(fields);
    }
    return Json::object({{L"presetSet", rules.presetSet.empty() ? Json{} : Json::string(WideAscii(rules.presetSet))},
        {L"sourceSha256", rules.sourceSha256.empty() ? Json{} : Json::string(WideAscii(rules.sourceSha256))},
        // 外置规则错误可含用户规则ID及路径；与双语释义相同按UTF-8解码，不逐字节扩宽。
        {L"configError", rules.configError.empty() ? Json{} : Json::string(ks::str::Utf8ToUtf16(rules.configError))},
        {L"profile", Json::string(L"by-category")}, {L"coverage", Json::string(L"unknown")},
        {L"state", Json::string(rules.failed ? L"evaluation-failed" : rules.evaluationPending ? L"evaluation-pending" : L"ready")},
        {L"evaluationPending", Json::boolean(rules.evaluationPending)},
        {L"matchedRows", Json::count(rules.matchedRows)}, {L"latest", std::move(latest)},
        {L"behaviorMatches", CaptureReceiptJson(*shared.find("behaviorMatches"))},
        {L"behaviorWindowTruncated", CaptureReceiptJson(*shared.find("behaviorWindowTruncated"))},
        {L"recentBehaviors", CaptureReceiptJson(*shared.find("recentBehaviors"))}});
}

// 输入共享候选文档与种类，输出原命令的兼容外壳；原坐标、身份和请求值只有一处投影所有者。
Json CooperativeTransfersReport(const evidence::JsonValue& candidates, unsigned kind)
{
    // 固定三类窗口分别对应原有apiTransfers/apiApcTransfers/apiContextTransfers，不改变顶层接口。
    constexpr const char* counts[] = {"candidateCount", "apcCandidateCount", "contextCandidateCount"};
    constexpr const char* truncated[] = {"windowTruncated", "apcWindowTruncated", "contextWindowTruncated"};
    constexpr const char* windows[] = {"recent", "recentApc", "recentContext"};
    constexpr const wchar_t* sources[] = {L"reported-api-write-to-thread-create",
        L"reported-api-write-to-apc-queue", L"reported-api-write-to-context-request"};
    // 输入只由ApiCaptureTransferCandidatesJson生成，固定成员包含64位十进制字符串，不再逐字段扩宽重建。
    std::vector<std::pair<std::wstring, Json>> fields{
        {L"evidence", Json::string(sources[kind])},
        {L"candidateCount", CaptureReceiptJson(*candidates.find(counts[kind]))},
        {L"evictedWrites", CaptureReceiptJson(*candidates.find("evictedWrites"))},
        {L"windowTruncated", CaptureReceiptJson(*candidates.find(truncated[kind]))},
        {L"recent", CaptureReceiptJson(*candidates.find(windows[kind]))}};
    if (kind == 0)
    {
        fields.emplace_back(L"execution", Json::string(L"unknown")); // 保留线程创建候选原有的外层未知表示。
    }
    else
    {
        fields.emplace_back(kind == 1 ? L"delivery" : L"contextApplied", Json{}); // 接受请求不等于投递或上下文采用。
        fields.emplace_back(L"execution", Json{});
    }
    return Json::object(fields);
}

// 读取并冻结 Qt 同格式 ETW 前置规则；无配置时维持共享默认规则。
std::function<bool(const EVENT_RECORD&)> LoadEtwAcceptRecord(const Args& args)
{
    const bool enabled = !args.has(L"--agent-etw") || args.get(L"--agent-etw") == L"1"; // 默认与正式Qt起点一致开启原ETW来源。
    if (args.has(L"--agent-etw") && args.get(L"--agent-etw") != L"0" && args.get(L"--agent-etw") != L"1")
    {
        throw std::invalid_argument("--agent-etw expects 0 or 1");
    }
    if (args.has(L"--etw-filter-file") && !enabled)
    {
        throw std::invalid_argument("--etw-filter-file conflicts with --agent-etw 0");
    }
    if (!enabled)
    {
        return {};
    }

    namespace monitor = ks::r3::monitor;
    auto state = monitor::EtwFilterModel{}.state(); // Provider目录和默认状态与原ETW页一致。
    if (args.has(L"--etw-filter-file"))
    {
        const auto path = args.require(L"--etw-filter-file"); // 用户选择的原配置文件。
        std::ifstream input(std::filesystem::path(path), std::ios::binary); // 配置只读，不改写原文件。
        if (!input)
        {
            throw std::invalid_argument("cannot open --etw-filter-file");
        }
        const std::string text((std::istreambuf_iterator<char>(input)), {}); // 原UTF-8 JSON全文。
        std::wstring error; // 共享解析器或验证器返回的诊断。
        if (input.bad() || !monitor::ParseEtwFilterConfig(text, state.config, error) ||
            !monitor::ValidateEtwFilterConfig(state.config, error))
        {
            throw std::invalid_argument("invalid --etw-filter-file; expected Qt ETW v1/v2 rule configuration");
        }
    }
    return [state = std::move(state)](const EVENT_RECORD& record)
    {
        const auto event = monitor::DecodeEtwRecordSnapshot(record, state); // 复用原记录解码与冻结Provider目录。
        return monitor::EventMatchesEtwConfig(event, state.config, false); // 采集前只应用原pre规则。
    };
}

// 原同步采集worker的退出守卫；正常返回和异常展开都须先等原receipt清退终态，保持栈上writer/cancel有效。
class CooperativeCleanupWait final {
public:
    // 输入启动前登记的原回执、既有控制台停止位及进度出口；不持有第二writer或创建线程。
    CooperativeCleanupWait(project::CooperativeApiReceipt& receipt, std::atomic_bool& cancel, ApiCaptureProgress& progress,
        const ApiEvidenceSessionHooks* hooks = nullptr)
        : receipt_(receipt), cancel_(cancel), progress_(progress), hooks_(hooks) {}

    ~CooperativeCleanupWait()
    {
        Wait(); // 调用或返回值投影异常也不能先析构原receipt，继而悬空Handoff借用的ProjectDocument。
    }

    // 仅新一次Ctrl+C/Ctrl+Break请求触发RetryCleanup；等待和状态投影不重试磁盘或ACK。
    void Wait() noexcept
    {
        if (receipt_.CleanupTerminal())
        {
            if (hooks_) Publish(); // session状态来自原receipt真值，早退/零采样也不靠worker结束猜clean。
            return;
        }
        bool cancelled = cancel_.exchange(false); // 消费已完成采集的停止位，之后只认新的显式控制台请求。
        Publish();
        while (!receipt_.CleanupTerminal())
        {
            ::Sleep(100); // 原worker停放，只观察用户请求与原来源缓存，不循环写坏盘。
            if (!cancel_.exchange(false))
            {
                continue;
            }
            cancelled = true;
            try
            {
                receipt_.RetryCleanup(); // 同一原事务/来源一轮显式恢复；失败仍由原receipt和writer保留。
            }
            catch (...)
            {
                // RetryCleanup已保留各来源当前错误；继续等待下一次显式请求，不自动重发。
            }
            Publish();
        }
        if (cancelled)
        {
            cancel_.store(true); // 保留既有退出原因读取语义，不改写原采集或API终段的cancelled事实。
        }
    }

private:
    // 当前恢复只从缓存生成独立进度；首次terminal和已发布API终段不随恢复改写。
    void Publish() noexcept
    {
        try
        {
            const auto value = evidence::JsonValue::makeObject({
                {"kind", evidence::JsonValue::makeString("api-capture-cleanup")},
                {"sampleId", evidence::JsonValue::makeString(receipt_.sample.sampleId)},
                {"cleanup", receipt_.CleanupJson()}});
            progress_.Publish(value);
            if (hooks_ && hooks_->publish) hooks_->publish(value);
            if (!hooks_ && !receipt_.CleanupTerminal())
            {
                const auto console = GetStdHandle(STD_ERROR_HANDLE);
                DWORD mode = 0;
                if (console && console != INVALID_HANDLE_VALUE && GetConsoleMode(console, &mode))
                {
                    constexpr wchar_t notice[] = L"Cleanup pending. Press Ctrl+C or Ctrl+Break to retry.\r\n";
                    DWORD written = 0;
                    (void)WriteConsoleW(console, notice, static_cast<DWORD>(std::size(notice) - 1), &written, nullptr);
                } // 重定向stderr仅走原非阻塞进度队列，停读的消费者不能挡住清退worker。
            }
        }
        catch (...)
        {
            // 输出故障不改变清退资格，也不能使退出守卫释放仍被借用的原writer。
        }
    }

    project::CooperativeApiReceipt& receipt_; // 启动前登记且在本守卫之后析构的原拥有型回执。
    std::atomic_bool& cancel_; // 既有控制台处理器设置的停止位；只在采集返回后消费新请求。
    ApiCaptureProgress& progress_; // 原stderr出口，失败不影响原worker的事务恢复。
    const ApiEvidenceSessionHooks* hooks_ = nullptr;
};

struct SessionCaptureContext {
    project::ProjectDocument& document;
    std::atomic_bool& stop;
    std::shared_ptr<project::ApiTransferControl> control;
    const ApiEvidenceSessionHooks& hooks;
};

struct TargetStdioFinish {
    std::shared_ptr<LaunchedTargetStdio>& value;
    const ApiEvidenceSessionHooks* hooks = nullptr;
    ~TargetStdioFinish()
    {
        if (!value) return;
        value->Finish(); // session持有共享输入队列也不能延长这些原管道/线程的实际寿命。
        try
        {
            if (hooks && hooks->publish) hooks->publish(evidence::JsonValue::makeObject({
                {"kind", evidence::JsonValue::makeString("stdio")}, {"payload", value->Report()}}));
        }
        catch (...) {} // 显示失败不撤销已完成的真实关闭。
    }
};

Result CaptureEvidence(const Args& args, bool attached, bool launch = false, SessionCaptureContext* session = nullptr)
{
    // 在创建采样或启动目标之前验证配置，坏配置不能留下已启动的业务副作用。
    const auto filters = args.has(L"--filter-file") ? loadApiFilters(args.require(L"--filter-file")) : ImportedApiFilters{};
    const auto rawOptions = args.has(L"--options-file") ? project::LoadApiRawCaptureOptions(args.require(L"--options-file")) :
        project::FreezeApiRawCaptureOptions({}); // 显式INI仅导入四项Raw观察值，先于项目写租约和Agent副作用冻结。
    const auto networkFilter = args.has(L"--network-filter-file") ? LoadTrafficPacketFilter(args.require(L"--network-filter-file")) :
        std::function<bool(const ks::network::PacketRecord&)>{}; // 只绑定同采样已经明确选择的网络来源。
    if (networkFilter && !args.has(L"--network-traffic")) throw std::invalid_argument("--network-filter-file requires --network-traffic");
    const auto etwFilter = LoadEtwAcceptRecord(args); // 在项目写租约或进程启动前验证并冻结。
    const auto title = Utf8Title(args.require(L"--title")); // 冻结到项目的新采样标题。
    DWORD duration = 0;
    try
    {
        const auto value = args.integer(L"--duration-ms", 3000);
        if (value > MAXDWORD) return Failure(1, L"invalid-duration", 0, ERROR_INVALID_PARAMETER, {}, "duration-ms must be uint32; 0 means continuous");
        duration = static_cast<DWORD>(value);
    }
    catch (const std::invalid_argument&)
    {
        return Failure(1, L"invalid-duration", 0, ERROR_INVALID_PARAMETER, {}, "duration-ms must be uint32; 0 means continuous");
    }
    const auto initialTarget = attached && !launch ? LoadInitialApiTarget(args) : std::optional<project::ApiTargetRequest>{};
    auto pid = launch ? DWORD{0} : initialTarget ? static_cast<DWORD>(initialTarget->target.pid) : args.u32(L"--pid");
    auto creation = launch ? std::uint64_t{0} : initialTarget ? initialTarget->target.processCreation : args.integer(L"--creation-filetime");
    if (!args.has(L"--confirm") || (!launch && (pid <= 4 || pid == GetCurrentProcessId() || !creation)) ||
         title.empty() ||
        (args.has(L"--startup-progress") && args.get(L"--startup-progress") != L"1") ||
        (args.has(L"--capture-progress") && args.get(L"--capture-progress") != L"1") ||
        (args.has(L"--agent-etw") && args.get(L"--agent-etw") != L"0" && args.get(L"--agent-etw") != L"1")) {
        return Failure(1, attached ? L"invalid-attachment-scope" : L"invalid-resident-capture-scope");
    }
    std::optional<std::uint32_t> entryRva; // 启动时省略使用PE入口；显式零值不能偷偷退回默认。
    if (launch && args.has(L"--rva"))
    {
        entryRva = args.u32(L"--rva");
        if (!*entryRva)
        {
            return Failure(1, L"invalid-launch-rva");
        }
    }

    std::wstring launchExecutable; // PE启动路径；PowerShell模式由后端替换为系统路径。
    std::wstring powerShellCommand; // 用户明确选择的PowerShell脚本正文。
    ks::cli::behavior_analysis::control::SuspendedImageLaunchOptions launchOptions; // 新起点的参数、令牌和父进程选项。
    bool holdAtStart = false; // 是否在Agent Ready后继续保持入口主线程挂起。
    bool pipeStdio = false; // session桥只接显式消息，Transport始终保持协议stdin唯一所有权。
    if (launch)
    {
        const bool hasExecutable = args.has(L"--exe"); // 传统PE起点是否由调用者提供。
        const bool hasPowerShell = args.has(L"--powershell-command"); // 是否选择系统PowerShell起点。
        if (hasExecutable == hasPowerShell || (hasPowerShell && args.has(L"--arguments")))
        {
            return Failure(1, L"launch-executable-and-powershell-are-mutually-exclusive");
        }
        if (hasExecutable)
        {
            launchExecutable = args.require(L"--exe"); // 保留旧PE路径语义。
        }
        else
        {
            powerShellCommand = args.require(L"--powershell-command"); // 后端负责系统PowerShell路径及编码。
        }
        launchOptions.arguments = args.has(L"--arguments") ? args.require(L"--arguments") : std::wstring{};
        launchOptions.administrator = args.has(L"--administrator");
        launchOptions.explorerParent = args.has(L"--explorer-parent");
        holdAtStart = args.has(L"--hold-at-start");
        launchOptions.explicitIdentity = true; // 不带管理员选项时也主动降权，与Qt/Win32同一权限语义。
        const auto stdio = args.get(L"--stdio", L"pipe");
        if (stdio != L"pipe" && stdio != L"console") return Failure(1, L"invalid-launch-stdio");
        pipeStdio = stdio == L"pipe";
        if (pipeStdio && launchOptions.explorerParent)
            return Failure(1, L"explorer-parent-requires-stdio-console");
    }

    const bool autoTransfer = args.has(L"--auto-transfer");
    if (args.has(L"--kernel-thread-source") &&
        args.get(L"--kernel-thread-source") != L"0" && args.get(L"--kernel-thread-source") != L"1")
        return Failure(1, L"invalid-kernel-thread-source");
    if (args.has(L"--kernel-thread-source") && !autoTransfer)
        return Failure(1, L"kernel-thread-source-requires-auto-transfer");
    const bool captureKernelThreads = args.has(L"--kernel-thread-source") && args.get(L"--kernel-thread-source") == L"1";
    if (args.has(L"--screenshots") && args.get(L"--screenshots") != L"0" && args.get(L"--screenshots") != L"1")
        return Failure(1, L"invalid-screenshots");
    const bool captureScreenshots = args.has(L"--screenshots") && args.get(L"--screenshots") == L"1"; // 目标窗口截图，默认关闭。
    const bool holdBreakpointExceptions = args.has(L"--hold-breakpoint-exceptions");
    if (holdBreakpointExceptions && !autoTransfer)
        return Failure(1, L"hold-breakpoint-exceptions-requires-auto-transfer");
    if (args.has(L"--transfer-control") && !autoTransfer) {
        return Failure(1, L"transfer-control-requires-auto-transfer");
    }
    const auto transferPath = args.has(L"--transfer-control") ? args.require(L"--transfer-control") : std::wstring{};
    const auto targetPath = args.has(L"--target-control") ? args.require(L"--target-control") : transferPath;
    if (args.has(L"--target-control") && (targetPath.empty() || (!transferPath.empty() &&
        std::filesystem::absolute(targetPath).lexically_normal() == std::filesystem::absolute(transferPath).lexically_normal())))
        return Failure(1, L"target-control-requires-a-separate-file");
    project::ProjectDocument ownedDocument;
    auto& document = session ? session->document : ownedDocument; // session原writer借给唯一worker；不重新打开项目。
    if (!session) if (const auto opened = document.Open(args.require(L"--project"), project::ProjectAccess::ReadWrite); !opened) {
        return Failure(3, L"project-unavailable", 0, opened.nativeError, {}, opened.detail);
    }
    std::optional<project::NetworkTrafficBackend> networkTraffic; // 省略时不抓包，显式来源不静默回退。
    if (args.has(L"--network-traffic"))
    {
        const auto source = args.require(L"--network-traffic"); // 原网络页提供的两种实际来源。
        if (source == L"raw-socket")
        {
            networkTraffic = project::NetworkTrafficBackend::RawSocket;
        }
        else if (source == L"existing-wfp")
        {
            networkTraffic = project::NetworkTrafficBackend::ExistingWfp;
        }
        else
        {
            return Failure(1, L"invalid-network-traffic-source");
        }
    }
    const auto revision = document.Info()->revisionId; // 采集启动之前冻住当前保存的修订。
    auto consoleCancel = session ? std::unique_ptr<Cancellation>{} : std::make_unique<Cancellation>();
    auto& cancel = session ? session->stop : *consoleCancel->token;
    const auto publishSession = [&](const char* kind, evidence::JsonValue value) {
        if (session && session->hooks.publish) session->hooks.publish(evidence::JsonValue::makeObject({
            {"kind", evidence::JsonValue::makeString(kind)}, {"payload", std::move(value)}}));
    };
    const bool captureEtw = !args.has(L"--agent-etw") || args.get(L"--agent-etw") == L"1"; // 默认同采样订阅原Provider目录，0只关闭ETW。
    ApiCaptureProgress progressOutput(!session && (pipeStdio || args.has(L"--startup-progress") || args.has(L"--capture-progress")),
        document.Info()->projectId, args.has(L"--capture-progress") ? &document : nullptr); // 三个采集入口复用原worker文档，仅运行进度开启读侧预览。
    std::shared_ptr<LaunchedTargetStdio> targetStdio;
    TargetStdioFinish targetStdioFinish{targetStdio, session ? &session->hooks : nullptr};
    if (pipeStdio)
    {
        targetStdio = std::make_shared<LaunchedTargetStdio>([&](const evidence::JsonValue& frame) {
            return session ? session->hooks.output && session->hooks.output(frame) : progressOutput.TryPublish(frame);
        });
        if (const auto error = targetStdio->Prepare(launchOptions, session != nullptr))
        {
            targetStdio->Finish();
            const auto delivery = progressOutput.Finish();
            return Failure(3, L"launch-standard-streams-unavailable", 0, error, {}, "", CaptureReceiptJson(delivery),
                {}, {}, {}, CaptureReceiptJson(targetStdio->Report()));
        }
        if (session && session->hooks.stdio) session->hooks.stdio(targetStdio);
    }
    ULONGLONG nextStdioPublish = 0;
    const auto pollTargetStdio = [&](bool stopping) {
        if (!targetStdio) return;
        targetStdio->Poll(stopping || targetStdio->InputFailed());
        if (targetStdio->InputFailed()) cancel.store(true); // 输入读取故障沿现有取消/清退链收口，不无限等待0时长。
        const auto now = GetTickCount64();
        if (session && now >= nextStdioPublish)
        {
            nextStdioPublish = now + 100;
            publishSession("stdio", targetStdio->Report());
        }
    };
    project::CooperativeApiCommitted onCommitted; // 仅用户选择运行进度时订阅已核验检查点。
    project::CooperativeApiTransferCommitted onTransfers; // 直接使用原控制器的活动快照，不增设轮询。
    if (args.has(L"--capture-progress") || session)
    {
        onCommitted = [&](const project::SampleInfo& sample, const project::ProjectApiCheckpoint& checkpoint,
            const project::CooperativeApiRuleReceipt& rules)
        {
            progressOutput.Committed(sample, checkpoint, rules);
            publishSession("checkpoint", evidence::JsonValue::makeObject({
                {"sampleId", evidence::JsonValue::makeString(sample.sampleId)},
                {"ordinal", evidence::JsonValue::makeString(std::to_string(checkpoint.ordinal))},
                {"lastSourceSequence", evidence::JsonValue::makeString(std::to_string(checkpoint.lastSourceSequence))},
                {"finalSegment", evidence::JsonValue::makeBool(checkpoint.finalSegment)},
                {"rules", ApiCaptureRulesJson(rules)}}));
        };
        onTransfers = [&](const project::CooperativeApiTransferReceipt& transfers)
        {
            progressOutput.Transfers(transfers);
            publishSession("transfers", evidence::JsonValue::makeObject({
                {"sampleId", transfers.handoffSample ? evidence::JsonValue::makeString(transfers.handoffSample->sampleId) : evidence::JsonValue::makeNull()},
                {"transferHandoff", transfers.handoff}, {"networkTraffic", transfers.networkTraffic},
                {"agentEtw", transfers.agentEtw}, {"fileArtifacts", transfers.fileArtifacts},
                {"candidates", ApiCaptureTransferCandidatesJson(transfers)}}));
        };
    }
    project::CooperativeApiStartup onStartup; // 显式选择才向stderr输出，不改变stdout最终单JSON文档。
    if (args.has(L"--startup-progress") || session)
    {
        onStartup = [&](const monitor::CaptureStartupProgress& progress) {
            // 一阶段一行，输出原快照；用户可在采样未结束时分辨装载与真正Ready。
            const auto value = project::ApiCaptureStartupJson(progress); // 使用归档与原生响应相同字段。
            progressOutput.Publish(value);
            publishSession("startup", value);
        };
    }
    const auto transferControl = session ? session->control : transferPath.empty() && targetPath.empty() && !initialTarget ? std::shared_ptr<project::ApiTransferControl>{} :
        std::make_shared<project::ApiTransferControl>();
    TransferControlReader transferReader(transferPath, transferPath.empty() ? nullptr : transferControl);
    ApiTargetControlInput targetInput(targetPath, transferControl);
    project::CooperativeApiReceipt run; // 同一原worker接收槽；query只看下面发布的纯值。
    const project::CooperativeApiReady onReady = [&](std::uint64_t identity, std::uint64_t coverage) {
        publishSession("ready", evidence::JsonValue::makeObject({
            {"sampleId", evidence::JsonValue::makeString(run.sample.sampleId)},
            {"sessionIdentity", evidence::JsonValue::makeString(std::to_string(identity))},
            {"coverageRevision", evidence::JsonValue::makeString(std::to_string(coverage))}}));
    };
    const project::CooperativeApiControlPoll onControl = [&](const project::CooperativeApiControlProgress& progress) {
        targetInput.Poll(progress);
        pollTargetStdio(progress.closing || cancel.load());
        publishSession("control", evidence::JsonValue::makeObject({
            {"sampleId", evidence::JsonValue::makeString(progress.sample.sampleId)},
            {"epoch", evidence::JsonValue::makeString(progress.epoch)},
            {"closing", evidence::JsonValue::makeBool(progress.closing)},
            {"originalSourceStopping", evidence::JsonValue::makeBool(progress.originalSourceStopping)}}));
    };
    CooperativeCleanupWait cleanupWait(run, cancel, progressOutput, session ? &session->hooks : nullptr);
    std::optional<project::LaunchedApiReceipt> launched; // 自有启动的入口交接责任独立于Agent采集。
    if (launch)
    {
        project::LaunchedApiLaunchProgress onLaunch; // 只有明确选择进度时才写stderr阶段回执。
        if (args.has(L"--startup-progress") || session)
        {
            onLaunch = [&](const project::LaunchedApiProgress& progress)
            {
                progressOutput.Publish(project::LaunchedApiProgressJson(progress));
                publishSession("launch", project::LaunchedApiProgressJson(progress));
            };
        }
        project::LaunchedApiRequest request{launchExecutable, entryRva, duration, title, revision,
            autoTransfer, networkTraffic, captureEtw};
        request.transferControl = transferControl;
        request.preFilter = filters.pre;
        request.networkAcceptPacket = networkFilter;
        request.etwAcceptRecord = etwFilter;
        request.launchOptions = std::move(launchOptions);
        request.holdAtStart = holdAtStart;
        request.powerShellCommand = std::move(powerShellCommand);
        request.rawOptions = rawOptions; // PE及PowerShell沿相同启动封装传递，不能丢回Agent默认。
        request.holdBreakpointExceptions = holdBreakpointExceptions;
        request.captureKernelThreads = captureKernelThreads;
        request.captureScreenshots = captureScreenshots;
        if (targetStdio)
        {
            request.onProcessCreated = [&](HANDLE process) { return targetStdio->Start(process); };
            request.onLaunchPoll = [&] { pollTargetStdio(cancel.load()); };
            request.beforeCleanup = [&] { targetStdio->Finish(); }; // 原创建句柄保留到普通EOF退出事实已回读。
        }
        launched = project::CaptureLaunchedApi(document, request,
            cancel, onReady, onCommitted, onTransfers, onStartup, onLaunch, onControl, &run);
        if (targetStdio) targetStdio->Finish(); // 创建前拒绝和bootstrap早退同样关闭自有端与输入worker。
        if (targetStdio) publishSession("stdio", targetStdio->Report());
        if (launched->launch)
        {
            pid = launched->launch->pid;
            creation = launched->launch->creationFileTime;
        }
        if (!run.retainedSources)
        {
            run = std::move(launched->api); // 仅未进入cooperative核心的启动拒绝需搬运；已登记原来源不被返回值替换。
        }
        if (!launched->agentReadyBeforeMainResume && run.sample.sampleId.empty())
        {
            // 尚未登记采样的入口故障仍保留启动阶段，不能仅报成项目创建失败。
            std::vector<std::pair<std::wstring, Json>> failureFields{
                {L"status", Json::string(L"launch-bootstrap-incomplete")},
                {L"lifecycle", CaptureReceiptJson(project::ApiCaptureLifecycleJson(run))},
                {L"launch", CaptureReceiptJson(project::LaunchedApiProgressJson(*launched))}};
            if (targetStdio) failureFields.emplace_back(L"targetStdio", CaptureReceiptJson(targetStdio->Report()));
            transferReader.Stop();
            cleanupWait.Wait(); // 提前失败也须先确认原receipt清退终态，再结束通知并归还writer。
            if (transferControl) failureFields.emplace_back(L"transferControlInput", transferReader.Report());
            if (!targetPath.empty()) failureFields.emplace_back(L"targetControlInput", targetInput.Report());
            const auto delivery = progressOutput.Finish(); // 恢复返回后排空；无订阅时不改变旧响应字段。
            if (!delivery.isNull())
            {
                failureFields.emplace_back(L"captureProgress", CaptureReceiptJson(delivery));
            }
            return {cancel.load() ? 6 : 3, Json::object(failureFields), {}};
        }
    }
    else if (attached)
    {
        project::AttachedApiRequest request{pid, creation, true, false, duration, title, revision, {},
            autoTransfer, networkTraffic, captureEtw};
        request.transferControl = transferControl;
        request.preFilter = filters.pre;
        request.networkAcceptPacket = networkFilter;
        request.etwAcceptRecord = etwFilter;
        request.initialTarget = initialTarget;
        request.rawOptions = rawOptions; // 根实际发布并沿Handoff继承，不仅写入计划metadata。
        request.holdBreakpointExceptions = holdBreakpointExceptions;
        request.captureKernelThreads = captureKernelThreads;
        request.captureScreenshots = captureScreenshots;
        (void)project::CaptureAttachedApi(document, request,
            cancel, onReady, onCommitted, onTransfers, onStartup, onControl, &run); // 返回值复制失败仍由原槽持有来源。
    }
    else
    {
        (void)project::CaptureCooperativeApi(document, {pid, creation, duration, title, revision, captureEtw,
            project::ApiCaptureMode::CooperativeResident, {}, autoTransfer, networkTraffic, transferControl, filters.pre, networkFilter,
            etwFilter, {}, rawOptions, holdBreakpointExceptions, captureKernelThreads, captureScreenshots},
            cancel, onReady, onCommitted, onTransfers, onStartup, onControl, &run);
    }
    transferReader.Stop();
    cleanupWait.Wait(); // 原writer活到完整清退或资源已归还的失败终态；未归档错误不冒成功。
    const auto progressDelivery = progressOutput.Finish(); // 原采集及恢复已返回后才有限排空旁路通知。
    const auto deliveryJson = progressDelivery.isNull() ? Json{} :
        CaptureReceiptJson(progressDelivery);
    if (!run.sampleStatus) {
        return Failure(run.capture.cancelled ? 6 : 3,
            run.cancelledBeforeStart ? L"capture-cancelled-before-start" : L"sample-create-failed",
            0, run.sampleStatus.nativeError, run.sample.sampleId, run.sampleStatus.detail,
            deliveryJson, transferReader.Report(), CaptureReceiptJson(project::ApiCaptureLifecycleJson(run)),
            launched ? CaptureReceiptJson(project::LaunchedApiProgressJson(*launched)) : Json{},
            targetStdio ? CaptureReceiptJson(targetStdio->Report()) : Json{});
    }
    if (run.cancelledBeforeStart) {
        return Failure(6, L"capture-cancelled-before-start", 0, ERROR_CANCELLED, run.sample.sampleId, "",
            deliveryJson, transferReader.Report(), CaptureReceiptJson(project::ApiCaptureLifecycleJson(run)),
            launched ? CaptureReceiptJson(project::LaunchedApiProgressJson(*launched)) : Json{},
            targetStdio ? CaptureReceiptJson(targetStdio->Report()) : Json{});
    }
    if (!run.agentPathAvailable && !run.workerException) {
        return Failure(3, L"agent-path-unavailable", 0, run.failureError, run.sample.sampleId, "", deliveryJson, transferReader.Report(),
            CaptureReceiptJson(project::ApiCaptureLifecycleJson(run)),
            launched ? CaptureReceiptJson(project::LaunchedApiProgressJson(*launched)) : Json{},
            targetStdio ? CaptureReceiptJson(targetStdio->Report()) : Json{});
    }
    const auto& sample = run.sample; // 成功登记的实际采样，而不是当前 UI 选择。
    const auto& captured = run.capture; // 从冻结目标的真实管道回执投影。
    const auto root = std::find_if(captured.processes.begin(), captured.processes.end(), [&](const auto& process) {
        return process.pid == pid && process.creation == creation;
    }); // 只有被冻结身份的实际安装回执可作为就绪证据。
    const bool ready = captured.started; // 同一会话的安装与有效覆盖均在启动阶段确认。
    Result archiveResult; // 保存独立的已提交回执或最早的存储故障。
    const bool apiArchived = run.committedSegments != 0; // 零线索时仍可回读原包或合法终段。
    if (apiArchived) {
        archiveResult = ReplayCooperative(document, sample.sampleId, 0, 1, false, run.committedSegments, &filters.post).value_or(
            Failure(4, L"archive-invalid-or-incomplete", 0, 0, sample.sampleId));
    }
    if (!run.archiveStatus) {
        archiveResult.diagnostics.emplace_back(L"archive-write-failed");
    }

    const auto* etw = run.etw ? &*run.etw : nullptr; // 仅请求时公开独立的 ETW 活采回执。
    const bool etwWriteFailed = etw && (!etw->archiveStatus || !etw->checkpointStatus); // 区分存储故障和来源缺口。
    const bool incomplete = transferReader.HasErrors() || targetInput.HasErrors() || run.Incomplete() ||
        (targetStdio && targetStdio->Incomplete()) ||
        (launched && (!launched->bootstrapClean || !launched->cleanupComplete || !launched->agentReadyBeforeMainResume ||
            !launched->initialMainSuspendReleased || launched->error)); // 启动交接不完整同样保留部分结果。
    const int captureCode = captured.code == 0 && incomplete ? 6 : captured.code; // 保留原 API 错误码。
    const int code = archiveResult.code ? archiveResult.code : !run.archiveStatus || etwWriteFailed ||
        (run.imageIntegrityRequested && (run.imageIntegrityExitCode == 3 || run.imageFollowExitCode == 3)) ? 3 : captureCode;
    const auto* target = root == captured.processes.end() ? nullptr : &*root; // 只投影已绑定的目标实例回执。
    const bool connected = target && target->connected; // 没有连接证据时不发布生产方的会话或丢失值。
    // 目标退出也能完成清退，但不能代替生产方的停钩及完整排空回执。
    const bool hooksRemoved = connected && target->removed;
    const bool cleanPipeEof = connected && target->cleanPipeEof;
    const auto candidates = ApiCaptureTransferCandidatesJson(run.transfers); // 三类旧响应和实时/原生响应共用同一原坐标文档。
    std::vector<std::pair<std::wstring, Json>> fields{
        {L"status", Json::string(code == 0 ? L"capture-complete" : code == 6 ? L"capture-partial" : L"capture-failed")},
        {L"sampleId", Json::string({sample.sampleId.begin(), sample.sampleId.end()})},
        {L"revisionId", Json::string({revision.begin(), revision.end()})},
        {L"pid", Json::number(pid)}, {L"creationFileTime", Json::count(creation)},
        {L"lifecycle", CaptureReceiptJson(project::ApiCaptureLifecycleJson(run))},
        {L"cleanup", CaptureReceiptJson(run.CleanupJson())},
        {L"transferHandoff", CaptureReceiptJson(run.transferHandoff)},
        {L"imageIntegrity", CaptureReceiptJson(run.imageIntegrity)},
        {L"imageFollow", CaptureReceiptJson(run.imageFollow)},
        {L"imageIntegrityExitCode", run.imageIntegrityRequested ? Json::number(run.imageIntegrityExitCode) : Json{}},
        {L"networkTraffic", CaptureReceiptJson(project::ApiCaptureNetworkJson(run.networkTraffic))},
        {L"screenshots", CaptureReceiptJson(run.screenshots)},
        {L"residentVerified", Json::boolean(captured.reusedResident)},
        {L"captureMode", Json::string(launch ? L"launched-r3-attachment" : attached ? L"explicit-r3-attachment" : L"cooperative-resident")},
        {L"launch", launched ? CaptureReceiptJson(project::LaunchedApiProgressJson(*launched)) : Json{}},
        {L"targetStdio", targetStdio ? CaptureReceiptJson(targetStdio->Report()) : Json{}},
        {L"attachmentIdentityVerified", attached ? Json::boolean(captured.attachmentIdentityVerified) : Json{}},
        {L"agentLoadAttempted", attached ? Json::boolean(captured.agentLoadAttempted) : Json{}},
        {L"agentModuleVerified", attached ? Json::boolean(captured.agentModuleVerified) : Json{}},
        {L"agentPath", attached && !captured.agentPath.empty() ? Json::string(captured.agentPath) : Json{}},
        {L"configPublished", Json::boolean(captured.configPublished)},
        {L"startup", CaptureReceiptJson(project::ApiCaptureStartupJson(captured.startup), L"startup")},
        {L"connected", Json::boolean(connected)}, {L"agentReady", Json::boolean(ready)},
        {L"sessionReady", connected ? Json::boolean(target->sessionReady) : Json{}},
        {L"hooksInstalled", connected ? Json::boolean(target->installed) : Json{}},
        {L"sourceSessionIdentity", connected ? Json::count(target->session) : Json{}},
        {L"completedInterval", Json::boolean(captured.completedInterval)},
         {L"cancelled", Json::boolean(captured.cancelled)}, {L"targetExited", Json::boolean(target && target->exited)},
         {L"targetExit", target ? CaptureReceiptJson(project::ApiCaptureProcessExitJson(*target)) : Json{}},
         {L"termination", target ? CaptureReceiptJson(project::ApiCaptureTerminationJson(*target)) : Json{}},
        {L"cleanupComplete", Json::boolean(captured.cleanupComplete)},
        {L"stopMarkerWritten", Json::boolean(captured.stopWritten)},
        {L"hooksRemoved", connected ? Json::boolean(hooksRemoved) : Json{}},
        {L"cleanPipeEof", connected ? Json::boolean(cleanPipeEof) : Json{}},
        {L"coverageRevision", connected && target->coverageComplete ? Json::count(target->revision) : Json{}},
        {L"requiredFinalCoverageRevision", hooksRemoved && target->finalRevision ? Json::count(target->finalRevision) : Json{}},
        {L"elapsedMs", Json::count(captured.elapsedMs)},
        {L"readyAfterMs", captured.readyAfterMs ? Json::count(*captured.readyAfterMs) : Json{}},
        {L"readyCoverageRevision", captured.readyCoverageRevision ? Json::count(*captured.readyCoverageRevision) : Json{}},
        {L"intervalElapsedMs", captured.intervalElapsedMs ? Json::count(*captured.intervalElapsedMs) : Json{}},
        {L"invalidPackets", Json::count(captured.invalidPackets)},
        {L"ordinaryPackets", Json::count(run.ordinaryPackets)}, {L"archivedPackets", Json::count(run.archivedPackets)},
        {L"preFilteredPackets", Json::count(run.preFilteredPackets)},
        {L"omittedClues", Json::count(run.omittedClues)},
        {L"archiveError", run.archiveStatus ? Json{} : Json::object({
            {L"stage", Json::string(project::ProjectStorage::WideAscii(run.archiveStatus.detail))},
            {L"win32Error", Json::number(run.archiveStatus.nativeError)}})},
        {L"agentReportedDrops", connected ? Json::count(target->agentDropped) : Json{}},
        {L"partialHooks", target ? Json::boolean(target->partialHooks) : Json{}},
        {L"coverageSnapshotCurrent", target ? Json::boolean(target->coverageComplete && !target->coverageStale) : Json{}},
        {L"pipeError", target && target->pipeError ? Json::number(target->pipeError) : Json{}},
        {L"archive", apiArchived ? archiveResult.data : Json{}},
        {L"rules", apiArchived ? CooperativeRulesReport(run.rules) : Json{}},
        {L"apiTransfers", apiArchived ? CooperativeTransfersReport(candidates, 0) : Json{}},
        {L"apiApcTransfers", apiArchived ? CooperativeTransfersReport(candidates, 1) : Json{}},
        {L"apiContextTransfers", apiArchived ? CooperativeTransfersReport(candidates, 2) : Json{}},
        {L"errors", Json::strings(captured.errors)}
    };
    if (transferControl) fields.emplace_back(L"transferControlInput", transferReader.Report());
    if (!targetPath.empty()) fields.emplace_back(L"targetControlInput", targetInput.Report());
    if (!progressDelivery.isNull())
    {
        fields.emplace_back(L"captureProgress", deliveryJson);
    }
    if (etw) {
        // 原生来源回执只含 ASCII 字段和值。封段与检查点错误各自保留本地阶段。
        const auto status = evidence::WriteJson(project::EtwSourceReceipt(etw->source)); // 活采的原生来源快照。
        const auto error = [](const project::ProjectResult& result) {
            return result ? Json{} : Json::object({
                {L"stage", Json::string(project::ProjectStorage::WideAscii(result.detail))},
                {L"win32Error", Json::number(result.nativeError)}});
        };
        fields.emplace_back(L"etw", Json::object({{L"rawStream", Json::string(L"raw-etw")},
            {L"started", Json::boolean(etw->started)}, {L"stopped", Json::boolean(etw->stopped)},
            {L"source", Json{project::ProjectStorage::WideAscii(status), L"ETW"}},
            {L"setupError", error(etw->setup)}, {L"archiveError", error(etw->archiveStatus)},
             {L"checkpointError", error(etw->checkpointStatus)},
             {L"segmentOrdinal", Json::count(etw->segmentOrdinal)},
              {L"archivedObservations", Json::count(etw->archivedObservations)},
              {L"scopeFiltered", Json::count(etw->scopeFiltered)},
              {L"scopeUnknown", Json::count(etw->scopeUnknown)},
              {L"scopeRejected", Json::count(etw->scopeFiltered + etw->scopeUnknown)},
              {L"scopeIdentityFailures", Json::count(etw->scopeIdentityFailures)},
              {L"targetScopeSnapshot", Json{project::ProjectStorage::WideAscii(evidence::WriteJson(etw->targetScopeSnapshot)), L"ETW scope"}},
             {L"finalSegment", Json::boolean(etw->finalSegment)},
            {L"verified", Json::boolean(etw->archiveStatus && etw->checkpointStatus && etw->raw.flushed)}}));
    }
    return {code, Json::object(fields), std::move(archiveResult.diagnostics)};
}

// 从只读项目回放指定样本，按 Stored raw 序号翻页，或回读某条线索的原始包。
// 只查同一份采样内的归档。后续调用与创建分别列出，不能从中推算接续状态。
Result RunProcessHistory(const Args& args)
{
    const auto sample = ks::str::Utf16ToUtf8(args.require(L"--sample"));
    if (!project::ProjectStorage::IsUuid(sample)) return Failure(1, L"invalid-sample-id");
    if (args.get(L"--after").find_first_not_of(L"0123456789") != std::wstring::npos ||
        args.get(L"--limit").find_first_not_of(L"0123456789") != std::wstring::npos)
        return Failure(1, L"invalid-page-options");
    const auto after = args.integer(L"--after");
    const auto limit = args.integer(L"--limit", 32);
    if (!limit || limit > 128) return Failure(1, L"invalid-page-options");

    project::ProjectDocument document;
    if (const auto open = document.Open(args.require(L"--project"), project::ProjectAccess::ReadOnly); !open) {
        return Failure(3, L"project-unavailable", 0, open.nativeError, sample, open.detail);
    }
    Cancellation cancel;
    evidence::JsonValue page;
    const auto read = project::ReadArchivedProcessCreationHistory(document, sample, after, limit, page,
        cancel.token.get(), args.has(L"--lineage"), args.has(L"--controller-timing"));
    if (!read) {
        if (read.nativeError == ERROR_CANCELLED) return Failure(6, L"cancelled", 0, read.nativeError, sample, read.detail);
        if (read.error == project::ProjectError::NotFound) return Failure(3, L"archive-not-found", 0, read.nativeError, sample, read.detail);
        if (read.error == project::ProjectError::Unsupported) return Failure(5, L"archive-unsupported", 0, read.nativeError, sample, read.detail);
        return Failure(4, L"process-history-read-failed", 0, read.nativeError, sample, read.detail);
    }
    bool complete = false;
    const auto* seal = page.find("archiveComplete");
    if (!seal || !seal->tryGetBool(complete)) return Failure(4, L"missing-archive-state", 0, ERROR_INVALID_DATA, sample);
    auto result = CaptureReceiptJson(page);
    if (!args.has(L"--json")) result.display = result.text;
    if (!complete) return {6, std::move(result), {L"verified-prefix-only"}};
    return {0, std::move(result), {}};
}

Result RunReplay(const Args& args)
{
    const auto filters = args.has(L"--filter-file") ? loadApiFilters(args.require(L"--filter-file")) : ImportedApiFilters{};
    const auto sample = args.require(L"--sample"); // 项目层将验证规范 UUID，路径不能由其自由构造。
    if (sample.size() != 36 || sample.find_first_not_of(L"0123456789abcdef-") != sample.npos) {
        return Failure(1, L"invalid-sample-id");
    }
    const auto after = args.integer(L"--after", 0); // 上一页最后一个原始序号。
    const auto limit = args.integer(L"--limit", 25); // 调用者指定的页大小。
    if (!limit || limit > kPageRows || (args.has(L"--packet") && args.integer(L"--packet") != 1)) {
        return Failure(1, L"invalid-page-options");
    }
    if (args.has(L"--coverage") && (args.get(L"--coverage") != L"1" || args.has(L"--filter-file")))
    {
        return Failure(1, L"invalid-coverage-options"); // 覆盖原包不接受业务隐藏规则。
    }
    project::ProjectDocument document; // 按冻结的项目目录只读回放。
    if (const auto open = document.Open(args.require(L"--project")); !open) {
        return Failure(3, L"project-unavailable", 0, open.nativeError, {}, open.detail);
    }
    // 上方已经限定 ASCII UUID 字符，按单字节编码转给项目层。
    std::string id; // 项目接口消费的 UUID 字符串。
    id.reserve(sample.size());
    for (const auto ch : sample) {
        id.push_back(static_cast<char>(ch));
    }
    if (args.has(L"--coverage")) return ReplayApiCoverage(document, id, after, limit, args.has(L"--packet"));
    project::ApiFollowArchiveKind kind; // 首探测只分派格式，实际读取仍需逐段校验。
    const auto probe = project::ProbeApiFollowArchive(document, id, kind);
    if (probe && kind == project::ApiFollowArchiveKind::Checkpointed) {
        if (auto result = ReplayCooperative(document, id, after, limit, args.has(L"--packet"), 0, &filters.post)) {
            return std::move(*result);
        }
    }
    return Replay(document, id, after, limit, args.has(L"--packet"), nullptr, &filters.post);
}

} // namespace

Result RunAttachedApiEvidence(const Args& args)
{
    return CaptureEvidence(args, true);
}

Result RunSessionApiEvidence(project::ProjectDocument& document, const Args& args, std::string_view mode,
    std::atomic_bool& stop, std::shared_ptr<project::ApiTransferControl> control, const ApiEvidenceSessionHooks& hooks)
{
    if (mode != "launch" && mode != "attach" && mode != "cooperative")
        return Failure(1, L"invalid-api-mode");
    SessionCaptureContext context{document, stop, std::move(control), hooks};
    return CaptureEvidence(args, mode != "cooperative", mode == "launch", &context);
}

std::wstring ApiThreadControlNotes()
{
    // 与全局/成员控制共用原4KiB文件槽；八字段必须来自本轮实际worker状态。
    return L" --screenshots 1 saves pictures of the target's own visible windows into the same sample, default 0. Only uncovered windows of authorized targets are copied from the screen, no message is sent to them, and at most 60 changed pictures are kept; read them with analyze screenshot."
        L" --kernel-thread-source 0|1 requires --auto-transfer. Default 0 uses API-based discovery and reports transferHandoff.captureKernelThreads=false, without kernel notification coverage or backfilling missed API calls. Explicit 1 additionally requests the existing kernel thread notification source; driver unavailability then remains incomplete. It does not change --agent-etw or other completeness checks. "
        L"--hold-breakpoint-exceptions requires --auto-transfer and explicitly freezes ordinary STATUS_BREAKPOINT retention for this capture's process-scoped owners before creation. Default is false, including when --auto-transfer is enabled. Thread-scoped owners keep their original scope; bootstrap, loader, helper and Ready checks are unchanged. targets[].holdBreakpointExceptions reports the actual site policy. Ordinary breakpoint exceptions remain Held until an explicit execution Resume or original Close; automatic trace and global/member Resume never consume them. "
        L"The same --transfer-control document also accepts a threads array. Each entry requires sampleId, sessionId, epoch, backendInstanceId, pid, processCreation, tid, threadCreation, revision and action. Read sampleId/sessionId/epoch/backendInstanceId together from one live transferHandoff.targets entry, mapping targetPid/targetCreationFileTime to pid/processCreation; pair it with the verified tid/threadCreation from that same process instance. "
        L"The owner fields come from the original native member, including while running; do not combine explicitTargets, retiredTargets, memberControls or a controller/Agent session to fill missing fields. Native execution-group control.query already returns each original identity in members[].owner and sessionToken.owner; it is not a separate owner for an API capture. "
        L"Actions are Query, Pause, Resume, StopTracking and ResumeTracking; revisions increase independently for each full thread/owner identity. Query can establish the initial strong-thread status. "
        L"StopTracking opens a timed exclusion that overrides whole-process authorization and denies subsequent automatic handoff from that thread; it preserves archives, other authorizations and user stops. ResumeTracking rechecks the same live instance and original source Ready before closing the exclusion, without backfilling the gap. "
        L"Pause/Resume and tracking are independent intents; publication is acknowledged only in transferControlInput.publishedThreads. Inspect transferHandoff.threadControls requestRevision/appliedRevision, trackingRequestRevision/trackingAppliedRevision, trackingRequested/tracking/trackingExcluded, trackingError/trackingStage and can fields for actual application. "
        L"Handoff protocol v5 freezes each call's UTC across retries and rejects requests preceding the latest thread exclusion end. Older v2-v4 clients remain readable, but requests without an original UTC cannot cross a tracking gap; resuming automatic handoff requires the matching v5 Agent. Control files are prechecked, then published sequentially; a concurrent close can reject later entries after earlier entries were accepted. "
        L"Agent strong-thread source filtering is confirmed only after authenticated ThreadScopeApplied consumption; native DR0 withdrawal/restoration stays with the original owner. Shared NX/image-page protection cannot be withdrawn per thread. ETW/network records without TID overlapping an exclusion have unknown scope. sourceScopeIncomplete retains these gaps; restoring tracking does not erase them. "
        L"The same file also accepts a separate execution-only document up to 64 KiB: {\"execution\":{\"revision\":1,\"action\":\"BindImage\",\"sessionToken\":TOKEN,\"modulePath\":\"C:\\\\owned\\\\target.exe\",\"exactExport\":\"TrackedEntry\"}}. Copy TOKEN intact from one current transferHandoff.targets[].sessionToken, including binding purpose and hit dataChange; choose exactly one nonzero uint32 rva or exactExport. BindImage tolerates automatic event progression only within the same live process instance, original owner and unchanged binding. It rejects historical tokens, pauses that owner asynchronously when needed, waits for freshly read complete Held, binds ordinary MEM_IMAGE code and retains Held. Resume and step still require the exact current stop event and revisions. It does not create a target, capture or owner, or expand its strong-thread scope. "
        L"Explicit continuation uses {\"execution\":{\"revision\":2,\"action\":\"Resume\",\"sessionToken\":TOKEN}} with the latest complete Held token after binding or a subsequent stop. Revisions increase per backendInstanceId; an unfinished request excludes other actions except its matching CancelStep. Resume waits for the actual execution event archive and original source Ready; stale tokens and independent pauses are rejected. A root bootstrap user hold remains owned by release-target. User function stops stay explicit after Resume and are not released by automatic observation or member/global Resume. "
        L"Resume alone accepts an optional fourth field exceptionDisposition with exactly default, handled or unhandled as a JSON string. Omission is default. Non-default requires the current ordinary breakpoint-exception Held with its own complete event/token/revision and strong owner, and is rejected for all other stop reasons. BindImage/Step/CancelStep reject this field even when default. This passes the finite selection to the original group Continue; it does not create a debugger or swallow exceptions automatically. Identical normalized token/action/selection/revision replays return the original request without another dispatch; changed selection or token at the same revision is a conflict. publishedExecutions and executionControls retain exceptionDisposition; executionControls also keeps the original sessionToken and actual release requestId/issuedRevision/result/win32Error, null when absent. Application-exception and accepted-continuation records are archived by the original writer/queue ACK and strict reader, separately from execution evidence. "
        L"The same three-field execution shape accepts StepInto, StepOver (native OverCall), StepOut and CancelStep, without modulePath, rva, exactExport or other position arguments. Step uses the frozen complete Held token and rejects ManualPause; StepOut retains the existing canStepOut restriction against image-write-before stops. CancelStep uses MatchesStep for a running step, or Matches plus the same step request when Held. Only CancelStep for that submitted running step may coexist with an unfinished execution request; both revisions remain readable. "
        L"executionControls[].step and targets[].step expose the original native receipt including state, requestId, mode, observed event and resourcesRestored. A submitted/running step remains completed=false; only the native terminal receipt, restored resources and actual new Held stop (with any supported execution event archived first) close it. Cancelled/interrupted/failed results are distinct from instruction completion. New function/step stops remain explicit; Close cancels unfinished revisions before clearing current entries. "
        L"Execution documents cannot mix other control forms. transferControlInput.publishedExecutions acknowledges reader publication only; transferHandoff.executionControls reports revision/action/completed/error/stage, while targets[].sessionToken is the actual latest owner snapshot. Normal global/member/thread control documents retain their 4 KiB limit. "
        L"After capture returns internally, unresolved cleanup keeps the command and original project writer alive. A new Ctrl+C or Ctrl+Break requests one cleanup retry; waiting never retries a failed disk transaction. Recovery appends pending raw-native exceptions through the original transaction without rewriting the API terminal or first transferHandoff. cleanup reports current recovery separately; subscribed progress emits api-capture-cleanup snapshots.";
}

void RegisterApiMonitorEvidenceCommands()
{
    RegisterApiTargetCommands();
    Command ingest; // 导入已结束的 API Monitor 原文件，创建独立项目采样。
    ingest.path = L"analyze api-evidence import";
    ingest.syntax = L"KswordCLI.exe analyze api-evidence import --archive EVENTS_JSONL --project PATH --title TITLE [--json]";
    ingest.syntax += L" [--filter-file PATH]";
    ingest.options = L"Required: --archive, --project and --title.";
    ingest.options += L" --filter-file PATH freezes the existing API pre rules for selected clues; the original source file and total source row count remain unchanged.";
    ingest.summary = L"Import injection-related clues from a closed WinAPI events.jsonl into a new sample.";
    ingest.notes = L"The source retains its original bytes. Coverage and target identity are unknown.";
    ingest.run = Import;
    addCommand(std::move(ingest));

    Command capture; // 合作目标的真实管道和项目归档入口。
    capture.path = L"analyze api-evidence capture";
    capture.syntax = L"KswordCLI.exe analyze api-evidence capture --project PATH --title TITLE --pid PID --creation-filetime VALUE --confirm [--auto-transfer] [--transfer-control PATH] [--network-traffic raw-socket|existing-wfp] [--agent-etw 0|1] [--duration-ms MS] [--startup-progress 1] [--capture-progress 1] [--json]";
    capture.syntax += L" [--filter-file PATH] [--network-filter-file PATH] [--etw-filter-file FILE] [--target-control FILE]";
    capture.syntax += L" [--options-file PATH] [--hold-breakpoint-exceptions] [--kernel-thread-source 0|1] [--screenshots 0|1]";
    capture.options = L"Requires an existing project, an explicitly selected cooperative target with the resident product Agent, "
                       L"and its private KSWORD_APIMON_COOPERATIVE_SESSION_V1 directory.";
    capture.options += L" --options-file PATH freezes only [monitor] enable_raw_fallback, raw_use_default_denylist, raw_modules, raw_denylist and capture_call_stack for the root and every recursive Agent. Missing keys use dedicated typed hooks, disable export-wide Raw fallback and call stacks, and keep smart filtering configured. Set enable_raw_fallback=1 explicitly for Raw coverage; capture_call_stack accepts only 0 or 1. Explicit values and empty lists are preserved. Other INI options are not imported.";
    capture.options += L" Raw INI values have no fixed character limit; use UTF-16LE with BOM or system ANSI. Invalid input, allocation/capacity exhaustion and file I/O errors fail explicitly.";
    capture.options += L" --filter-file PATH imports Qt API pre (reject) rules before archival; use the same file on replay for post (hide) rules. --network-filter-file PATH requires --network-traffic and applies Qt wireshark.cfg before packet archival. ETW is enabled by default for all existing providers; --agent-etw 0 disables it. --etw-filter-file FILE imports the existing Qt ETW v1/v2 configuration and conflicts with --agent-etw 0; its pre rules reject records before same-sample archival, while omission accepts all events.";
    capture.summary = L"Collect WinAPI evidence from a cooperative target's resident Agent into a new project sample.";
    capture.notes = L"--duration-ms accepts uint32 milliseconds: 0 is continuous, positive values are finite after Ready (default 3,000). There is no 120-second capture limit. "
                      L"Startup and cleanup timeouts still apply. Continuous capture never reports completedInterval=true; cancellation or target exit returns partial (6). "
                      L"All verified ordinary calls are committed in bounded segments. "
                     L"API rules from profiles/behavior_analysis_api_rules.json run on committed segments; "
                     L"the result includes their cumulative count and latest source location. "
                          L"ETW defaults to --agent-etw 1 and subscribes to the existing provider catalogue plus Agent lifecycle events in raw-etw with an independent checkpoint; --agent-etw 0 opts out. With --auto-transfer, target header PIDs join the same ETW source before the handoff ACK; header PIDs remain hints. After queue drain, verified authorization/lifetime windows filter header PID/TID; unknown identity or time is excluded and counted separately from source loss. "
                        L"--network-traffic selects the existing packet source and archives PID hints and retained bytes to raw-network in the same sample. With --auto-transfer, admitted target instances join this source before the handoff ACK and remain in scope after the root exits; packet attribution stays a PID hint. Sources without TID require a whole-process authorization covering the complete source timestamp bucket; thread-only records remain unknown and are excluded. It uses the original writer and does not decrypt HTTPS. "
                      L"--startup-progress 1 writes one JSON line per verified startup stage to stderr; stdout retains the final result. "
                      L"The final startup snapshot retains the last reached stage and its elapsedMs, including failed starts.";
    capture.run = [](const Args& args) { return CaptureEvidence(args, false); };
    capture.notes += L" --target-control FILE accepts sample-bound add-target/release-target commands through the current worker; it is separate from --transfer-control and does not require --auto-transfer. --capture-progress 1 exposes actual explicitTargets readiness and cleanup.";
    capture.notes += L" --transfer-control PATH requires --auto-transfer and reads UTF-8 JSON about every 100 ms (4 KiB maximum). The legacy global form {\"revision\":1,\"paused\":true} remains supported; revision is a nonzero increasing uint64 integer or decimal string and paused is a JSON boolean. The member form {\"members\":[{\"pid\":1234,\"creationFileTime\":\"133700000000000000\",\"revision\":1,\"action\":\"Pause\"}]} publishes per-instance Pause, Resume, StopTracking or ResumeTracking intents; each member revision is independent and the PID must stay paired with its creation FILETIME. A document may contain both forms. Missing files publish nothing; removal does not resume an accepted intent. Invalid changes retain prior intent and report transferControlInput errors, making an otherwise successful capture partial (6). Input publication is not native acknowledgement; inspect transferHandoff controlRevision/appliedControlRevision/memberControls/targets.";
    capture.notes += L" --capture-progress 1 emits committed API checkpoints, latest rule explanations, candidate coordinates and live transferHandoff/network/Agent-ETW snapshots as UTF-8 stderr JSONL. Source snapshots are checked for changes at most every 500 ms on the existing worker; this is not a latency guarantee. Unchanged handoff bodies are omitted with transferHandoffProgress.state=unchanged and snapshotProgressSequence referencing the earlier enqueued same-sample snapshot. Changed snapshots retain complete control tickets, target identities, Ready, Held and cleanup state. Non-control history/provider/behavior previews declare availableCount, previewCount, omittedCount and details; omitted large bodies have progressPreviewOmitted=true. These omissions are independent of archive/source loss. The bounded queue never waits for free space on the capture worker; final captureProgress distinguishes enqueue/drop/drain and unchangedHandoffBodiesOmitted from product completion. Progress and final rules retain up to 32 recentBehaviors with original coordinates, behaviorMatches and behaviorWindowTruncated; final stdout and original archives retain full details.";
    capture.notes += L" source-rule-preview progress frames add independent sourceRulePreview ETW/network windows: at most 8 observations from the latest published segment per lane, using the API worker's prepared rules without reloading. Lane/sample/ordinal/rawSequence, archive SHA, rules SHA, behaviors, diagnostics and skipped segment ranges remain separate from API rules. This is a recent committed window, not full-session rule accumulation; preview errors do not fail capture, and the final stdout does not include this preview.";
    capture.notes += L" Each source window normally displays the first 2 row bodies, additionally retaining input-unavailable, Unknown and budget rows. rowsProgressPreview reports display omissions; inputRawSequences, windowRows, unpreviewedSegmentRows and window diagnostic/behavior totals refer to all actual inputs (up to 8), independently of displayed rows. Full source observations and rule inputs remain available through the original lane/sample/ordinal/raw coordinates and SHA.";
    capture.notes += L" targetExit retains the original process object's pid, creationFileTime, exited, exitCode and queryError. The code is read only after the retained handle is signaled; unknown or failed reads remain null, and valid zero or 259 codes are preserved. It does not identify natural exit, forced termination or an exception cause. API terminal source.processExit preserves the same document for offline replay; handoff source process receipts retain exitCode/exitCodeError separately from hooksRemoved and cleanup.";
    capture.notes += L" lifecycle separately reports cancellation before start/Ready, Agent-load or Ready failure, target exit, worker exception and cleanup. Requested PID+creation remain distinct from identityVerified. Callback faults stop business polling while the original controller drains; existing attached targets are never terminated by this recovery. Connected terminal archives retain lifecycle; absent or unsealed history stays unknown.";
    capture.notes += L" transferHandoff.memoryPayloads archives execution-stop snapshots through raw-memory, not every WriteProcessMemory/NtWriteVirtualMemory buffer. Private NX ranges are captured once per registered owner/range; a converted exact image binding captures its entry page intersected with the frozen image region once per binding revision. rangeOrigin, imageBindingRevision and contentObservation preserve that distinction. Each chunk retains actual captured/archive bytes, gaps and its native-stop coordinates. Writes without a captured execution stop and overwritten intermediate versions are not preserved by this policy; API write records retain call/range facts separately.";
    capture.notes += ApiThreadControlNotes(); // 三个入口使用相同线程协议，不另增命令或worker。
    capture.notes += L" Ordinary API batches retain at most 2048 packets or 2 MiB of packet/metadata data; process creation and transfer returns still commit immediately before admission. API rule evaluation runs after source cleanup against the strictly reread original segments and the frozen database. Live rule snapshots declare evaluationPending=true; pending results do not mean zero matches. Final results retain original segment/raw/source coordinates; cancellation, failed strict reads or incomplete cleanup leave rules pending or failed.";
    addCommand(std::move(capture));

    Command launch; // 普通EXE自动创建、入口交接和附加，复用现有采集结果及回放入口。
    launch.path = L"analyze api-evidence launch";
    launch.syntax = L"KswordCLI.exe analyze api-evidence launch --project PATH --title TITLE [--exe PATH | --powershell-command TEXT] [--arguments TEXT] [--administrator] [--explorer-parent] [--hold-at-start] --confirm [--rva RVA] [--auto-transfer] [--transfer-control PATH] [--network-traffic raw-socket|existing-wfp] [--agent-etw 0|1] [--duration-ms MS] [--startup-progress 1] [--capture-progress 1] [--json]";
    launch.syntax += L" [--filter-file PATH] [--network-filter-file PATH] [--etw-filter-file FILE] [--target-control FILE]";
    launch.syntax += L" [--options-file PATH] [--hold-breakpoint-exceptions] [--kernel-thread-source 0|1] [--screenshots 0|1] [--stdio pipe|console]";
    launch.summary = L"Launch an AMD64 EXE or system PowerShell suspended, hand its entry stop to the product Agent, then archive API calls.";
    launch.options = L"Select an existing project and a plain EXE, or use --powershell-command TEXT to start the system PowerShell with an encoded command. --exe and --powershell-command are mutually exclusive. Without --administrator, actively launch with a non-elevated token even when KSwordCLI is elevated; failure to obtain this token rejects the launch. Optional --arguments TEXT, --administrator, --explorer-parent and --hold-at-start select arguments, elevation, the real Explorer parent and user-retained suspension. Optional nonzero --rva overrides PE AddressOfEntryPoint. No cooperative exports or manually supplied PID are required. Duration: uint32 milliseconds, 0 until cancellation or exit and positive values finite after Ready (default 3,000); no 120-second cap.";
    launch.options += L" --filter-file PATH freezes Qt API pre (reject) rules before startup; replay applies post (hide) rules. --network-filter-file PATH requires --network-traffic and imports Qt wireshark.cfg. ETW is enabled by default for all existing providers; --agent-etw 0 disables it. --etw-filter-file FILE uses the existing Qt ETW v1/v2 pre rules before same-sample archival and conflicts with --agent-etw 0; omission accepts all events.";
    launch.options += L" --options-file PATH freezes only [monitor] enable_raw_fallback, raw_use_default_denylist, raw_modules, raw_denylist and capture_call_stack before PE or PowerShell startup; the root and every recursive Agent inherit the same values. Missing keys use dedicated typed hooks, disable export-wide Raw fallback and call stacks, and keep smart filtering configured. Set enable_raw_fallback=1 explicitly for Raw coverage; capture_call_stack accepts only 0 or 1. Explicit values and empty lists are preserved. Other INI options are not imported.";
    launch.options += L" Raw INI values have no fixed character limit; use UTF-16LE with BOM or system ANSI. Invalid input, allocation/capacity exhaustion and file I/O errors fail explicitly.";
    launch.options += L" PowerShell accepts up to 10,000 UTF-16 code units without embedded NUL. First launch and add-target use a fixed short EncodedCommand bootstrap and a child-only environment value for the original script, avoiding the 1,024-character CreateProcessWithTokenW command-line limit. The bootstrap removes the transport value before calling the script. No temporary script file or execution-policy override is used.";
    launch.options += L" --stdio pipe (default) forwards this direct command's stdin to the target. Target stdout/stderr are bounded launch-target-output JSONL frames on stderr, even without progress options; stdout remains the final result JSON. Each frame preserves exact bytes as base64 data plus stream/byteOffset/byteCount; text is present only when that chunk is valid UTF-8. Concatenate decoded data by stream for complete byte output. --stdio console retains the original independent target console and does not consume this command's stdin. --explorer-parent requires --stdio console because inherited handles belong to the selected parent.";
    launch.notes = L"The native owner arms entry DR0 before releasing the creation suspension. At the actual main-thread entry stop, the bootstrap takes one explicit main-thread suspension and detaches the debugger. It releases that suspension only after the real Agent Ready and coverage barrier. TLS and earlier loader execution remain outside this entry-based path. --auto-transfer enables automatic private-range discovery and recursive Agent handoff for the same sample. --network-traffic starts the selected existing packet source before Agent Ready releases the main thread. With --auto-transfer, admitted target instances join the same source before the handoff ACK and remain in scope after the root exits; packet attribution stays a PID hint, without HTTPS decryption. Startup failure terminates only this exact newly created process. --startup-progress 1 emits completed bootstrap and Agent stages to stderr. Replay uses analyze api-evidence replay; saved packet bytes use analyze network-read.";
    launch.notes += L" ETW defaults to --agent-etw 1 and starts the existing provider catalogue plus Agent lifecycle provider before main-thread release, saving events in raw-etw; --agent-etw 0 opts out. Automatic handoff adds target header PIDs to that same source before ACK. Header PIDs remain hints.";
    launch.notes += L" --capture-progress 1 emits committed API checkpoints, latest rule explanations, candidate coordinates and live transferHandoff/network/Agent-ETW snapshots as UTF-8 stderr JSONL. Source snapshots are checked for changes at most every 500 ms on the existing worker; this is not a latency guarantee. Unchanged handoff bodies are omitted with transferHandoffProgress.state=unchanged and snapshotProgressSequence referencing the earlier enqueued same-sample snapshot. Changed snapshots retain complete control tickets, target identities, Ready, Held and cleanup state. Non-control history/provider/behavior previews declare availableCount, previewCount, omittedCount and details; omitted large bodies have progressPreviewOmitted=true. These omissions are independent of archive/source loss. The bounded queue never waits for free space on the capture worker; final captureProgress distinguishes enqueue/drop/drain and unchangedHandoffBodiesOmitted from product completion. Progress and final rules retain up to 32 recentBehaviors with original coordinates, behaviorMatches and behaviorWindowTruncated; final stdout and original archives retain full details.";
    launch.notes += L" source-rule-preview frames expose separate ETW/network sourceRulePreview windows of at most 8 observations from each latest published segment, with lane/sample/raw coordinates, archive and rules SHA, behaviors, diagnostics and skipped segment ranges. They reuse the prepared rules, do not accumulate full-session rules, and never turn preview failure into capture failure; the preview is progress-only.";
    launch.notes += L" Each source window normally displays the first 2 row bodies, additionally retaining input-unavailable, Unknown and budget rows. rowsProgressPreview reports display omissions; inputRawSequences, windowRows, unpreviewedSegmentRows and window diagnostic/behavior totals refer to all actual inputs (up to 8), independently of displayed rows. Full source observations and rule inputs remain available through the original lane/sample/ordinal/raw coordinates and SHA.";
    launch.run = [](const Args& args) { return CaptureEvidence(args, true, true); };
    launch.notes += L" --target-control FILE accepts same-sample add-target/release-target through the original worker; no --auto-transfer is required. Initial PE/PowerShell launch reserves requestId 1, as initial attach does; use requestIds 2 and above for additions. With --hold-at-start, wait for root explicitTargets requestId 1 to report active=true, ownerReady=true, agentReady=true and heldForUser=true, then use release-target --target-control FILE --sample UUID --request-id 1 --confirm. Only the original bootstrap returns its one main-thread suspension, after global and root-member pauses are clear. The existing higher --transfer-control revision with paused=false also requests root Continue (that input requires --auto-transfer); root release never clears either pause intent.";
    launch.notes += L" --transfer-control PATH requires --auto-transfer. It reads UTF-8 JSON about every 100 ms (4 KiB maximum). The legacy global form {\"revision\":1,\"paused\":true} remains supported. The member form uses {\"members\":[{\"pid\":1234,\"creationFileTime\":\"133700000000000000\",\"revision\":1,\"action\":\"Pause\"}]} with independent per-instance revisions and actions Pause, Resume, StopTracking or ResumeTracking; PID and creation FILETIME identify one exact process instance. Both forms may be present. Missing files publish nothing and do not resume an accepted intent. Invalid changes preserve prior intent, report transferControlInput errors and make an otherwise successful capture partial (6). Actual acknowledgements remain in transferHandoff controlRevision/appliedControlRevision/memberControls/targets.";
    launch.notes += L" targetExit retains the original process object's pid, creationFileTime, exited, exitCode and queryError; unknown exit codes stay null. API terminal source.processExit archives the same facts without inferring exit cause or Hook removal.";
    launch.notes += L" Cancellation before creation creates no target. On cancellation, Agent/Ready failure or worker exception, an unreleased created target is terminated through the retained creation handle and exit is confirmed; an already released target is resumed/detached without termination. Ending a user-held launch does not implicitly Continue it. launch preserves identityVerified, cleanupAttempted/cleanupComplete, terminationRequested/terminationSucceeded, processExited/exitCode/exitQueryError and cleanupError independently from its first error/stage and Agent lifecycle.";
    launch.notes += L" Pipe stdin EOF and Ctrl+C close only this bridge's input writer, allowing a cooperative target to finish normally. The input worker is cancelled and joined; output is drained for up to 5 seconds while the retained process object is queried. A target that ignores EOF is not terminated: targetStdio reports processExited=false and outputDrainTimedOut, and an otherwise successful command is partial (6). targetStdio keeps input errors, exact byte counts, output EOF, queue acceptance/drops, exit facts and joined/closed resources separately; captureProgress reports actual stderr delivery. Output loss never stops pipe draining or changes archived capture facts. analyze session REPL/JSONL retains protocol stdin. Its session.api.open live API source uses session.target.input for target bytes and session.query for Ready/status; the direct launch entry remains available.";
    launch.notes += L" If CreateProcessAsUserW fails, the already validated same primary token is tried once through CreateProcessWithTokenW with the same executable, desktop, environment and suspension semantics. Its plain STARTUPINFOW keeps the three standard handles and omits the AsUser-only attribute list/EXTENDED flag. Explorer-parent requests retain their real parent and do not take this plain fallback. createAsUserError preserves the first error (including 575), createWithTokenError preserves the fallback result and creationStep names the actual last API; neither failure permits an elevated-identity fallback.";
    launch.notes += ApiThreadControlNotes();
    launch.notes += L" API rule evaluation runs after source cleanup against the strictly reread original segments and frozen database. Live checkpoints declare evaluationPending=true; final rule results retain original coordinates. Ordinary batches use the same 2048-packet/2-MiB limits; creation and transfer returns still commit immediately before admission.";
    addCommand(std::move(launch));

    Command history;
    history.path = L"analyze api-evidence process-history";
    history.syntax = L"KswordCLI.exe analyze api-evidence process-history --project PATH --sample UUID [--after SEQUENCE] [--limit N] [--lineage] [--controller-timing] [--json]";
    history.summary = L"Read ordinary process creation records and later child API observations from one archived sample.";
    history.options = L"Use decimal values. --after excludes the given raw record sequence and all earlier records (default 0). Pass nextAfter while hasMore is true. --limit selects 1 to 128 creation records (default 32).";
    history.options += L" --lineage traces unique successful creator reports across pages in this sealed sample. "
        L"observedCreationCount includes this row. The earliest observed creator may have an unobserved predecessor. "
        L"Ambiguous, incomplete or out-of-order chains have no count or edges. See followup separately for calls and admission receipts.";
    history.options += L" --controller-timing adds archived observer entry and observation processing times to matched admission receipts. "
        L"FILETIME and QPC intervals use separate endpoints in 100 ns units. Observer entry does not establish transport arrival or admission completion.";
    history.notes = L"Reads primary API checkpoints offline. Each page verifies the archive independently. A verified prefix without a final checkpoint returns exit 6. "
        L"Separate diagnostics compare API packet FILETIME with object creation and the parent creation report, and compare raw/source record order. "
        L"beforeCreationCount and before-creation-observed retain the legacy combined rejection meaning; first/last use archive order. "
        L"FILETIME differences describe packet observations. admissionReceipt binds the final controller report to one verified native creation record. "
        L"Later observations do not establish automatic handoff, initial thread execution or complete capture.";
    history.defaultBackend = L"offline";
    history.supportsR3 = false;
    history.run = RunProcessHistory;
    addCommand(std::move(history));

    Command replay; // 只读重开相同采样，可按序号翻页并选读原包。
    replay.path = L"analyze api-evidence replay";
    replay.syntax = L"KswordCLI.exe analyze api-evidence replay --project PATH --sample UUID [--after SEQUENCE] [--limit N] [--packet 1] [--filter-file PATH] [--coverage 1] [--json]";
    replay.options = L"Required: --project and --sample. Optional: --after, --limit (1-100) and --packet 1.";
    replay.options += L" --filter-file reads Qt winapi-filter.cfg v1/v2 and applies only post (hide) rules to returned rows; archived packets and validation remain unchanged.";
    replay.options += L" --coverage 1 reads the independent raw-api-coverage/coverage-checkpoints stream, including original CoverageBegin/Item/End packets, with its own Stored cursor. It conflicts with --filter-file. Missing old coverage archives remain unavailable; finalSegment verifies archive sealing, not per-source snapshot completeness or a filter cause.";
    replay.summary = L"Read a verified page of archived WinAPI clues.";
    replay.notes = L"Use the returned nextAfter as the next page's --after value. Each row.rule contains classification, optional bilingual behavior, all known-true behaviors with individual source metadata and typed observedFields from the verified packet; omitted fields remain uncollected. ruleProfile identifies current and recorded rules; matchesRecordedRules is null when either identity is unavailable. Rule errors do not prevent reading archived packets or observed fields. Successful and verified-prefix responses include the same sample's independent network status/rows/watermarks, or null when unpublished; network readback-failed does not change API watermarks or its exit code.";
    replay.notes += L" targetExit is the same verified terminal source.processExit document retained during capture, checked against the archived PID and creation identity. It remains null for old archives or an unsealed prefix and never queries a live process.";
    replay.notes += L" ResumeProducerState/ARPS1 rows in the coverage stream retain independently sampled cumulative counters for ResumeThread or NtResumeThread: entry, TLS/internal/reentry bypass, observation, category/stop/pause/scope rejection, packet build/format, strong-return wait eligibility, enqueue/rejection, completed write/failure and unconfirmed drain. producerState decodes the strictly verified original packet; these counters do not assert an OS call, exact loss or complete delivery. Missing rows remain unknown. Ordinary API terminal captureIntegrity.captureStatus.processes[].resumeReceiver independently reports actual received, verifiedCallbackReturned and preFiltered counts; captureIntegrity.resumeRootAdmission reports actual root scope rejection and writer pre-filter rejection. Declared AATR1 transport counts include malformed payloads and do not establish valid or successful API returns. Callback return does not prove scope acceptance or archive commitment. Old archives without these fields retain unknown diagnostics.";
    replay.notes += L" AATR1 source documents retain the CONTEXT ABI separately from targetMachine and contextTargetMatched; contextStatus/contextError describe the pre-resume observation independently of the original API result. Unverified legacy IPs, architecture mismatch or query failure do not grant resume execution eligibility; successful original returns and strong-identity observation remain readable.";
    replay.run = RunReplay;
    addCommand(std::move(replay));
}

} // namespace ks::cli::behavior_analysis
