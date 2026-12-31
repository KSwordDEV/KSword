#include "ExecutionGroupCommand.h"
#include "ApiCaptureProgress.h"

#include "ExecutionGroupProtocol.h"
#include "NativeSessionApiCapture.h"
#include "Transport.h"
#include "../Project/ProjectStorage.h"
#include "../Project/ExecutionGroupArchive.h"
#include "../../CommandRegistry.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <charconv>
#include <algorithm>
#include <iostream>
#include <future>
#include <map>
#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
namespace n = control;
namespace p = execution_group;
using V = JsonValue;
V Text(std::string_view text) { return V::makeString(std::string(text)); }
V Count(std::uint64_t number) { return Text(std::to_string(number)); }

// 输入范围参数原文，输出规范正十进制u64；拒绝符号、溢出、前导零和尾随字符。
bool RangeNumber(std::string_view text, std::uint64_t& number)
{
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), number); // 直接保留64位精度。
    return number && parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() && text == std::to_string(number);
}

class ExecutionGroupSession final {
public:
    ExecutionGroupSession(bool jsonl, n::OwnerIdentity identity, std::vector<n::ExecutionGroupSite> sites,
        std::wstring projectDirectory, bool openExisting, bool holdPeersOnHit, bool autoSaveExecution)
        : jsonl_(jsonl), identity_(std::move(identity)), sites_(std::move(sites)),
          projectDirectory_(std::move(projectDirectory)), openExisting_(openExisting), holdPeersOnHit_(holdPeersOnHit),
          autoSaveExecution_(autoSaveExecution) {}

    ~ExecutionGroupSession()
    {
        apiCancel_.store(true);
        if (apiTask_.valid()) apiTask_.wait(); // 原集合与writer始终晚于API借用结束。
    }

    int Run()
    {
        if (const auto fault = transport_.Start(jsonl_)) { std::cerr << fault.message << '\n'; return fault.code; }
        try {
            if (!archive_.Prepare(projectDirectory_, openExisting_, autoSaveExecution_) || !archive_.ResolveSites(sites_))
            {
                // 项目或采样失败在任何附加前报告，原集合仍为空，不创建隐式替代项目。
                (void)Emit("error", {}, Ksword::BehaviorAnalysis::DescribeExecutionGroupArchive(archive_.View()));
                return End("project-setup-failed", 3);
            }
            if (!archive_.View().sampleId.empty())
            {
                identity_.sampleId = archive_.View().sampleId; // 全体原成员沿用本轮真实新采样。
            }
            const auto started = group_.Start(std::move(sites_), true, n::NativeTargetDisposition::ResumeAndDetach,
                identity_.sampleId, holdPeersOnHit_); // 显式启动策略沿整个会话冻结，重放不重配。
            collectionId_ = started.collectionId; // 仅校验包络用，不因校验或请求重放触发条件Query。
            if (!Emit("hello", {}, V::makeObject({{"sampleId", Text(identity_.sampleId)}, {"control", Report(started)},
                {"protocol", V::makeObject({{"maxMembers", V::makeNull()},
                    {"mutationRequestId", Text("execution/<strictly increasing canonical positive uint64>")},
                     {"replayEntries", V::makeUInt(128)}, {"stopToken", Text("Mixed pause/continue copy complete member.sessionToken entries; legacy lists combine pauseToken for running members and stopToken for Held; step/cancel retain stopToken/stepToken")},
                    {"pauseScope", Text("all/selected validate every explicit session first; exact Held is already-held; Armed bindings call original Pause")},
                    {"continueScope", Text("all/selected validate every explicit session first; exact Held calls Continue; Armed running is already-running")},
                     {"sessionTable", Text("expected:{collectionId,sessions:[complete owner+control sessionToken]}; legacy stops tokens remain accepted")},
                       {"rangeAdd", Text("control.execution.range.add params:{address,bytes} canonical decimal strings; expected:{collectionId,stops:[one complete current NX Held token]}; never Continue")},
                       {"executionRearm", Text("control.execution.rearm params:{}; expected:{collectionId,stops:[one complete current NX Held stopToken]}; rearm original private execution pages, never Continue")},
                       {"followImage", Text("control.execution.follow-image params:{address:canonical-positive-decimal-string}; expected:{collectionId,stops:[one complete current Held stopToken]}; original owner converts to one exact MEM_IMAGE execution address, never Continue")},
                      {"executionSave", Text("control.execution.save params:{}; expected:{collectionId,stops:[one current execution stopToken]}; requires configured project; never Continue")},
                      {"memoryRead", Text("control.memory.read params:{address:decimal-string,bytes:decimal-string}; expected:{collectionId,stops:[one complete stopToken]}; no automatic save or Continue")},
                      {"memorySave", Text("control.memory.save params:{}; expected:{collectionId,trackingEpoch}; save the current original read to raw-memory, independent of member selection")},
                       {"apiCapture", Text("control.api.capture requires one complete sessionToken in expected.sessions and a confirmed explicit source outside all members; shared sample writer, never Continue")},
                       {"membersAppend", Text("control.members.append params:{sites:UTF-8-config-path,confirm:true}; expected:{collectionId}; append explicit new instances to the same sample, no fixed member limit")},
                    {"outcomes", Text("Every requested member has actionAttempted and disposition; already-held/already-running never fabricate a release")},
                    {"membersShareOwner", V::makeBool(false)}, {"simultaneousFreeze", V::makeBool(false)}})}}))) return End("output-lost", 3);
            // 部分启动失败仍进入命令循环，保留成功附加者供状态、继续、步进及清退。
            if (started.members.empty()) return End("configuration-rejected", 1);
            return Loop();
        } catch (...) { return End("execution-group-processing-failed", 6); }
    }

private:
    struct Saved { std::string signature; V result; };

    // 正常查询处理条件与联停后再沿原writer归档；调查入口仍保留QueryWithoutCondition无自动保存语义。
    n::ExecutionGroupResult Query()
    {
        auto result = cleanupOnly_ ? group_.QueryWithoutCondition() : group_.Query(); // 关闭期间查询不继续条件或重试清退。
        if (!cleanupOnly_)
        {
            archive_.Observe(group_, result); // 清退阶段只恢复原责任，不因状态查询继续写入。
        }
        else
        {
            archive_.DrainExceptionRecords(group_); // 原控制clean后仍收异常尾；失败停止写入，不因Tick自动重试。
        }
        return result;
    }

    V ApiTaskReport() const
    {
        return V::makeObject({{"running", V::makeBool(apiTask_.valid())},
            {"stopRequested", V::makeBool(apiCancel_.load())},
            {"requestId", Text(apiRequestId_)}, {"result", apiReply_},
            {"cleanup", apiTask_.valid() ? V::makeNull() : apiCleanup_}});
    }

    V ActiveApiReport() const
    {
        auto fields = *apiControl_.asObject(); // 仅发布启动前的原成员快照，不与worker并读writer。
        for (auto& field : fields) if (field.first == "sessionCleanupComplete") field.second = V::makeBool(false);
        fields.emplace_back("controlSnapshotRole", Text("before-api-capture"));
        fields.emplace_back("apiCaptureTask", ApiTaskReport());
        return V::makeObject(std::move(fields));
    }

    bool CollectApi(bool wait = false)
    {
        if (!apiTask_.valid()) return true;
        if (!wait && apiTask_.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready) return true;
        try { apiReply_ = apiTask_.get(); }
        catch (...) { apiReply_ = FaultJson({"api-capture-worker-failed", "Original API receipt and cleanup responsibility are retained", std::nullopt, 6, "cli", 0, "execution-group"}); }
        apiCleanup_ = V::makeObject({{"complete", V::makeBool(archive_.ApiCleanupComplete())},
            {"exceptionPending", V::makeBool(archive_.View().apiCleanupException)},
            {"sessions", V::makeArray(archive_.View().apiCleanup)}});
        if (const auto found = saved_.find(apiMutationNumber_); found != saved_.end()) found->second.result = apiReply_;
        return Emit("api-capture-complete", apiRequestId_, apiReply_);
    }

    // 原集合投影追加同一writer的归档值；不改变控制令牌形状或成员原owner身份。
    V Report(const n::ExecutionGroupResult& result) const
    {
        const auto report = p::Report(result, !jsonl_); // 控制回执与存储回执各自保留。
        auto fields = *report.asObject(); // JSON对象只提供只读视图，复制值字段后追加归档投影。
        fields.emplace_back("executionArchive", Ksword::BehaviorAnalysis::DescribeExecutionGroupArchive(archive_.View()));
        fields.emplace_back("sessionCleanupComplete", V::makeBool(result.clean && archive_.ApiCleanupComplete() &&
            archive_.ExceptionDrainComplete())); // 原生、API和已配置异常归档分别确认。
        fields.emplace_back("memory", Ksword::BehaviorAnalysis::DescribeExecutionGroupMemory(archive_.View().memory)); // 内存结果独立保留读取与保存身份。
        const auto& view = archive_.View(); // API结果携带采集时冻结的成员身份，不随后来选择漂移。
        fields.emplace_back("apiCapture", view.api ? DescribeNativeSessionApi(*view.api, view.apiBefore, view.apiAfter) : V::makeNull());
        fields.emplace_back("apiOwner", view.api ? V::makeObject({{"sampleId", Text(view.apiOwner.sampleId)},
            {"sessionId", Text(view.apiOwner.sessionId)}, {"epoch", Text(view.apiOwner.epoch)},
            {"backendInstanceId", Text(view.apiOwner.backendInstanceId)}}) : V::makeNull());
        return V::makeObject(std::move(fields));
    }

    bool Emit(std::string_view type, std::string_view id, V result)
    {
        auto text = Ksword::Evidence::WriteJson(V::makeObject({{"schemaVersion", V::makeUInt(1)}, {"type", Text(type)},
            {"session", V::makeObject({{"id", Text(identity_.sessionId)}, {"epoch", Text(identity_.epoch)}})},
            {"streamSequence", Count(sequence_ + 1)}, {"requestId", id.empty() ? V::makeNull() : Text(id)}, {"result", std::move(result)}}));
        if (text.size() + 1 > kOutputBytes) {
            // 硬输出上限不能静默裁掉控制票据。简短诊断后按正式路径清退全部原 owner。
            text = Ksword::Evidence::WriteJson(V::makeObject({{"schemaVersion", V::makeUInt(1)}, {"type", Text("error")},
                {"errorId", Text("execution-group-output-limit")}, {"message", Text("Full member report exceeds 256 KiB; original owners are closing")}}));
            (void)transport_.Send(text + '\n');
            return false;
        }
        if (!transport_.Send(std::move(text) + '\n')) return false;
        ++sequence_;
        return true;
    }

    bool Invalid(const Request& request, const char* id, const char* message)
    {
        return Emit("error", request.id, FaultJson({id, message, std::nullopt, 1, "cli", 0, "execution-group"}));
    }

    bool Empty(const Request& request) const
    {
        return jsonl_ ? request.params.asObject() && request.params.asObject()->empty() :
            request.params.asArray() && request.params.asArray()->empty();
    }

    // 请求签名含完整 expected。重放只返回本次原回执，永远不重新选择当前成员或重新 Continue。
    template<class Action>
    bool Mutate(const Request& request, std::string id, std::string signature, Action&& action)
    {
        if (!id.starts_with("execution/")) return Invalid(request, "invalid-request-id", "Mutation requires execution/N");
        const auto text = std::string_view(id).substr(10);
        std::uint64_t number = 0;
        const auto parsed = std::from_chars(text.data(), text.data() + text.size(), number);
        if (!number || parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || text != std::to_string(number))
            return Invalid(request, "invalid-request-id", "Mutation requires execution/<canonical positive uint64>");
        if (const auto found = saved_.find(number); found != saved_.end()) {
            if (found->second.signature != signature) return Invalid(request, "request-id-conflict", "Request ID already names different arguments");
            return Emit("response", request.id, found->second.result);
        }
        if (number <= highWater_) return Invalid(request, "replay-expired", "Original receipt is no longer retained; no action attempted");
        // 先占用代次，异常也不能让同 ID 再次触发原生动作。
        highWater_ = number;
        auto [position, inserted] = saved_.emplace(number, Saved{std::move(signature), V::makeObject({
            {"stage", Text("execution-group-request-interrupted")}, {"readbackRequired", V::makeBool(true)}})});
        (void)inserted;
        if (saved_.size() > 128) saved_.erase(saved_.begin());
        position->second.result = action();
        return Emit("response", request.id, position->second.result);
    }

    // 输入单个原成员sessionToken与有限来源草稿，在同一修改流水内采集；不创建第二writer或调试owner。
    bool CaptureApi(const Request& request)
    {
        if (apiTask_.valid()) return Invalid(request, "api-capture-active", "Use api-status or api-stop while the original API capture owns the writer");
        if (cleanupOnly_)
        {
            return Invalid(request, "cleanup-pending", "Original owners are closing");
        }
        Request parameters = request; // REPL只调整值参数供共用解析器，不修改原请求签名。
        std::string id = request.id; // 所有修改仍使用execution/N递增和原128条回执窗口。
        n::ExecutionGroupSessionEntry member; // 客户端必须复制原成员完整owner+control。
        if (jsonl_)
        {
            const auto* expected = request.expected ? request.expected->asObject() : nullptr;
            const auto* collection = request.expected ? request.expected->find("collectionId") : nullptr;
            const auto* sessions = request.expected ? request.expected->find("sessions") : nullptr;
            std::string collectionId; // 包络集合与成员owner分别核对，不以一个替代另一个。
            if (!request.session || !expected || expected->size() != 2 || !collection ||
                !collection->tryGetString(collectionId) || collectionId != collectionId_ || !sessions ||
                !sessions->asArray() || sessions->asArray()->size() != 1 ||
                !p::ParseSessionToken(sessions->asArray()->front(), member))
            {
                return Invalid(request, "invalid-api-member", "Require current session and expected:{collectionId,sessions:[one complete member.sessionToken]}");
            }
        }
        else
        {
            const auto* args = request.params.asArray(); // 原六参数后可独立选择启动与运行进度。
            std::string tokenText;
            V token; // 完整sessionToken只从用户复制的字节解析，不补造现场字段。
            if (request.expected || !args || args->size() < 6 || args->size() > 8 ||
                !(*args)[0].tryGetString(id) || !(*args)[5].tryGetString(tokenText) ||
                !p::ParseTokenText(tokenText, token) || !p::ParseSessionToken(token, member))
            {
                return Invalid(request, "invalid-api-member", "Use api-capture execution/N PID FILETIME DURATION confirm REPLSESSIONTOKEN [progress] [capture-progress]");
            }
            JsonArray values(args->begin() + 1, args->begin() + 5); // 去掉修改流水和目标令牌，复用来源参数语法。
            for (std::size_t index = 6; index < args->size(); ++index)
            {
                values.push_back((*args)[index]); // 两个可选参数统一交原单目标解析器，避免集合另设语法。
            }
            parameters.params = V::makeArray(std::move(values));
        }
        const auto input = PrepareNativeSessionApi(parameters, jsonl_); // 与单目标入口使用完全相同的来源限制。
        if (!input.capture)
        {
            return Emit("error", request.id, input.error);
        }
        const auto signature = CanonicalParams(V::makeObject({{"action", Text("api-capture")},
            {"params", request.params}, {"expected", request.expected ? *request.expected : V::makeNull()}})); // 令牌和来源均纳入重放冲突判定。
        return Mutate(request, std::move(id), signature, [&] {
            apiControl_ = Report(group_.QueryWithoutCondition());
            apiCancel_.store(false);
            apiReply_ = V::makeNull();
            apiRequestId_ = request.id.empty() ? "execution/" + std::to_string(highWater_) : request.id;
            apiMutationNumber_ = highWater_;
            apiTask_ = std::async(std::launch::async, [this, input, member] {
            ApiCaptureProgress progressOutput(input.startupProgress || input.captureProgress,
                archive_.View().projectId); // 使用原writer项目身份，不从当前成员草稿生成新sample。
            Ksword::BehaviorAnalysis::CooperativeApiCommitted onCommitted; // 本次有限采集的已提交水位订阅。
            Ksword::BehaviorAnalysis::CooperativeApiTransferCommitted onTransfers; // 原回执计数，不新增归档写者。
            if (input.captureProgress)
            {
                onCommitted = [&](const Ksword::BehaviorAnalysis::SampleInfo& sample,
                    const Ksword::BehaviorAnalysis::ProjectApiCheckpoint& checkpoint,
                    const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt& rules)
                {
                    progressOutput.Committed(sample, checkpoint, rules);
                };
                onTransfers = [&](const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt& transfers)
                {
                    progressOutput.Transfers(transfers);
                };
            }
            Ksword::BehaviorAnalysis::NativeBoundApiStartup onStartup; // 显式订阅时仅向stderr输出真实阶段。
            if (input.startupProgress)
            {
                onStartup = [&](const Ksword::BehaviorAnalysis::NativeBoundApiProgress& progress) {
                    const auto value = V::makeObject({{"projectId", Text(progress.projectId)},
                        {"sampleId", Text(progress.sampleId)}, {"sourcePid", V::makeUInt(progress.request.sourcePid)},
                        {"sourceCreationFileTime", Count(progress.request.sourceCreationFileTime)},
                        {"nativePid", V::makeUInt(progress.nativeTarget.pid)},
                        {"nativeCreationFileTime", Count(progress.nativeTarget.creationFileTime)},
                        {"startup", Ksword::BehaviorAnalysis::ApiCaptureStartupJson(progress.startup)}}); // 不生成stdout控制ACK。
                    progressOutput.Publish(value); // 不等待stderr消费，完整控制ACK仍走原Transport。
                };
            }
            archive_.CaptureApi(group_, member, *input.capture, apiCancel_, onStartup, onCommitted, onTransfers);
            return progressOutput.AttachDelivery(Report(group_.QueryWithoutCondition())); // 不处理同伴条件，不Continue或自动保存执行观察。
            });
            return ApiTaskReport();
        });
    }

    // 保存已读取的当前快照，不要求仍持有旧停点；trackingEpoch精确指定原字节，不能用当前行号代替。
    bool SaveMemory(const Request& request)
    {
        std::string id = request.id, epoch; // 存储请求仍沿execution/N原重放流水。
        if (cleanupOnly_)
        {
            return Invalid(request, "cleanup-pending", "Original owners are closing");
        }
        if (jsonl_)
        {
            const auto* fields = request.expected ? request.expected->asObject() : nullptr;
            const auto* collection = request.expected ? request.expected->find("collectionId") : nullptr;
            const auto* source = request.expected ? request.expected->find("trackingEpoch") : nullptr;
            std::string collectionId; // 校验本集合及原读取身份，保存不接收stopToken。
            if (!request.session || !Empty(request) || !fields || fields->size() != 2 || !collection ||
                !collection->tryGetString(collectionId) || collectionId != collectionId_ || !source || !source->tryGetString(epoch))
            {
                return Invalid(request, "invalid-memory-source", "Require params:{} and expected:{collectionId,trackingEpoch}");
            }
        }
        else
        {
            const auto* args = request.params.asArray(); // REPL显式复制最新读取的trackingEpoch。
            if (request.expected || !args || args->size() != 2 || !(*args)[0].tryGetString(id) || !(*args)[1].tryGetString(epoch))
            {
                return Invalid(request, "invalid-memory-source", "Use memory-save execution/N TRACKING_EPOCH");
            }
        }
        const auto source = archive_.View().memory.capture; // 完整字节只保留在原worker，不让协议补造内存样本。
        const auto signature = CanonicalParams(V::makeObject({{"action", Text("memory-save")}, {"trackingEpoch", Text(epoch)}}));
        return Mutate(request, std::move(id), signature, [&] {
            if (!source || source->request.plan.trackingEpoch != epoch)
            {
                return FaultJson({"stale-memory-source", "Copy the current memory.read.source.trackingEpoch",
                    std::nullopt, 1, "cli", 0, "execution-group-memory"}); // 重放先命中原回执，新请求才核对当前读取。
            }
            archive_.SaveMemory(source);
            return Report(group_.QueryWithoutCondition()); // 保存原字节不释放任何停止组。
        });
    }

    // 输入已确认的新站点配置文件及原集合身份；重放先命中原回执，不重读变化后的配置或重复附加。
    bool AppendMembers(const Request& request)
    {
        if (cleanupOnly_)
        {
            return Invalid(request, "cleanup-pending", "Original owners are closing");
        }
        std::string id = request.id, path, collectionId; // 配置路径只用于本次显式追加，不改启动参数。
        bool confirmed = false; // 每次追加必须明确确认控制新实例。
        if (jsonl_)
        {
            const auto* fields = request.params.asObject(); // 此动作只接受文件路径与显式授权。
            const auto* sites = request.params.find("sites");
            const auto* confirm = request.params.find("confirm");
            const auto* expected = request.expected ? request.expected->asObject() : nullptr;
            const auto* collection = request.expected ? request.expected->find("collectionId") : nullptr;
            if (!request.session || !fields || fields->size() != 2 || !sites || !sites->tryGetString(path) ||
                !confirm || !confirm->tryGetBool(confirmed) || !confirmed || !expected || expected->size() != 1 ||
                !collection || !collection->tryGetString(collectionId) || collectionId != collectionId_)
            {
                return Invalid(request, "invalid-append-members", "Require params:{sites:PATH,confirm:true}, expected:{collectionId} and current session");
            }
        }
        else
        {
            const auto* args = request.params.asArray(); // REPL显式带集合ID，不能依当前界面索引猜身份。
            std::string confirmation; // 原文必须为confirm，不接受任意非空值。
            if (request.expected || !args || args->size() != 4 || !(*args)[0].tryGetString(id) ||
                !(*args)[1].tryGetString(path) || !(*args)[2].tryGetString(confirmation) || confirmation != "confirm" ||
                !(*args)[3].tryGetString(collectionId) || collectionId != collectionId_)
            {
                return Invalid(request, "invalid-append-members", "Use members-append execution/N SITES_PATH confirm COLLECTION_ID");
            }
            confirmed = true;
        }
        if (path.empty() || path.size() > 32767 || path.find('\0') != std::string::npos)
        {
            return Invalid(request, "invalid-sites-path", "Require a nonempty configuration file path");
        }
        const auto signature = CanonicalParams(V::makeObject({{"action", Text("members-append")},
            {"sites", Text(path)}, {"collectionId", Text(collectionId)}, {"confirm", V::makeBool(confirmed)}}));
        return Mutate(request, std::move(id), signature, [&] {
            std::vector<n::ExecutionGroupSite> sites; // 原ReadSites一次冻结文件字节、字段与条件。
            try
            {
                sites = p::ReadSites(p::Wide(path));
            }
            catch (const std::invalid_argument& error)
            {
                return FaultJson({"invalid-append-sites", error.what(), std::nullopt, 1, "cli", 0, "execution-group"});
            }
            return Report(archive_.AppendMembers(group_, std::move(sites), confirmed, collectionId));
        });
    }

    bool Dispatch(const Request& request, bool& closed)
    {
        if (request.session && (request.session->id != identity_.sessionId || request.session->epoch != identity_.epoch))
            return Invalid(request, "wrong-session", "Use the current hello session and epoch");
        const auto& method = request.method;
        const bool apiStop = method == "api-stop" || method == "control.api.stop";
        const bool apiQuery = method == "api-status" || method == "control.api.query";
        if (apiStop || apiQuery) {
            if (!Empty(request) || request.expected || (jsonl_ && !request.session))
                return Invalid(request, "invalid-api-control", "Require current session, empty params and no expected");
            if (apiStop) {
                apiCancel_.store(true);
                if (!apiTask_.valid()) {
                    archive_.RetryApiCleanup(); // 只恢复原API清退，不关闭任何native成员。
                    apiCleanup_ = V::makeObject({{"complete", V::makeBool(archive_.ApiCleanupComplete())},
                        {"exceptionPending", V::makeBool(archive_.View().apiCleanupException)},
                        {"sessions", V::makeArray(archive_.View().apiCleanup)}});
                }
            }
            return Emit("response", request.id, ApiTaskReport());
        }
        if (apiTask_.valid() && method != "status" && method != "control.query" && method != "quit" &&
            method != "close" && method != "controller.shutdown" && method != "help")
            return Invalid(request, "api-capture-active", "API capture owns the writer; use api-status, api-stop, status or quit");
        if (apiTask_.valid() && (method == "status" || method == "control.query") && Empty(request) && !request.expected)
            return Emit("response", request.id, ActiveApiReport());
        if (apiTask_.valid() && method == "help" && Empty(request))
            return Emit("response", request.id, Text("api-status | api-stop | status | quit. API stop preserves all native members; completion reports actual archive and cleanup results."));
        if (method == "members-append" || method == "control.members.append")
        {
            return AppendMembers(request); // 共享execution/N流水，先核对hello身份再读取新配置。
        }
        if (method == "api-capture" || method == "control.api.capture")
        {
            return CaptureApi(request); // 此路径仍受上方hello身份核对及原修改流水约束。
        }
        if (method == "memory-save" || method == "control.memory.save")
        {
            return SaveMemory(request);
        }
        const bool query = method == "status" || method == "control.query";
        const bool close = method == "quit" || method == "close" || method == "controller.shutdown";
        const bool resume = method == "continue" || method == "control.continue";
        const bool pause = method == "pause" || method == "control.pause"; // 同一原执行owner内主动暂停，非新附加。
        const bool scoped = resume || pause;
        const bool step = method == "step" || method == "control.step";
        const bool cancel = method == "step-cancel" || method == "control.step.cancel";
        const bool range = method == "execution-range-add" || method == "control.execution.range.add"; // 原成员显式追加NX页。
        const bool rearm = method == "rearm" || method == "control.execution.rearm";
        const bool followImage = method == "follow-image" || method == "control.execution.follow-image";
        const bool readMemory = method == "memory-read" || method == "control.memory.read"; // 单成员Held范围读取，不自动保存。
        const bool rangeInput = range || readMemory; // 两种动作共用数值输入，但内存读取不要求整页对齐。
        const bool save = method == "execution-save" || method == "control.execution.save"; // 原事件显式归档，不释放成员。
        if (!jsonl_ && method == "help" && Empty(request)) return Emit("response", {}, Text(
            "status | members-append execution/N SITES_PATH confirm COLLECTION_ID | pause execution/N all|selected TOKENHEX[,TOKENHEX...] | continue execution/N all|selected TOKENHEX[,TOKENHEX...] [default|handled|unhandled] | step execution/N into|over-call|out TOKENHEX | step-cancel execution/N TOKENHEX | execution-range-add execution/N ADDRESS BYTES TOKENHEX | rearm execution/N TOKENHEX | follow-image execution/N ADDRESS TOKENHEX | execution-save execution/N TOKENHEX | memory-read execution/N ADDRESS BYTES TOKENHEX | memory-save execution/N TRACKING_EPOCH | api-capture execution/N PID FILETIME DURATION confirm REPLSESSIONTOKEN [progress] [capture-progress] | api-status | api-stop | quit"));
        if (query && Empty(request) && !request.expected) return Emit("response", request.id, Report(Query()));
        if (jsonl_ && !request.session) return Invalid(request, "session-required", "Control requires the current hello session identity");
        if (close && Empty(request) && !request.expected) {
            apiCancel_.store(true);
            (void)CollectApi(true); // 原API启动/清退独立限时；返回writer后才关闭原成员。
            cleanupOnly_ = true; // 首次关闭即撤业务动作；恢复或投影异常不能重新开放集合。
            n::ExecutionGroupResult result{}; // 原生异常时无有效全清确认。
            std::exception_ptr failure; // API仍独立尝试，再把首个异常交回原入口。
            try { result = group_.Close(); }
            catch (...) { failure = std::current_exception(); }
            const bool apiClean = archive_.RetryApiCleanup(); // 既有显式关闭一轮只尝试一次原API清退。
            if (failure) std::rethrow_exception(failure);
            archive_.RetryExceptionArchive(group_); // 显式quit重试同一异常事务，失败不放弃原队列或writer。
            archive_.DrainExceptionRecords(group_); // 原Close产生的真实处置尾也须刷盘、完整读回及精确ACK。
            const bool cleanupReady = result.clean && apiClean && archive_.ExceptionDrainComplete();
            if (cleanupReady) archive_.Close(); // 全部原责任及异常尾已确认后才归还writer。
            closed = cleanupReady && !archive_.View().writerHeld;
            cleanupOnly_ = !closed;
            return Emit("response", request.id, Report(result));
        }
        if (!pause && !resume && !step && !cancel && !range && !rearm && !followImage && !save && !readMemory) return Invalid(request, "unsupported-method", "Use help for execution and memory commands");
        if (cleanupOnly_) return Invalid(request, "cleanup-pending", "Original owners are closing; status and quit remain available");
        std::string id = request.id, scope, mode;
        std::string dispositionText = "default";
        std::string addressText, bytesText; // 范围原文参与请求签名，不从当前绑定补造。
        std::uint64_t address = 0, bytes = 0; // 解析后按值提交原成员，实际私有页或映像地址仍由native核对。
        std::vector<n::NativeControlResult> stops;
        std::vector<n::ExecutionGroupSessionEntry> sessions; // 新混合格式显式携带每个原owner。
        JsonArray tokens;
        bool sessionTable = false; // 单个批次不能混入旧裸control与新owner表，避免含糊范围。
        const auto* fields = request.params.asObject();
        const auto* args = request.params.asArray();
        if (jsonl_) {
            const auto* expected = request.expected ? request.expected->asObject() : nullptr;
            const auto* collection = request.expected ? request.expected->find("collectionId") : nullptr;
            const auto* stopValues = request.expected ? request.expected->find("stops") : nullptr;
            const auto* sessionValues = request.expected ? request.expected->find("sessions") : nullptr;
            std::string collectionId;
            if (!expected || expected->size() != 2 || !collection || !collection->tryGetString(collectionId) ||
                collectionId != collectionId_ || (stopValues != nullptr) == (sessionValues != nullptr) ||
                (sessionValues && (!scoped || !sessionValues->asArray())) || (stopValues && !stopValues->asArray()))
                return Invalid(request, "invalid-expected", "Require expected:{collectionId,sessions:[owner+control tokens]} for pause/continue or legacy stops:[complete tokens]");
            sessionTable = sessionValues != nullptr;
            tokens = *(sessionTable ? sessionValues : stopValues)->asArray();
            const auto* disposition = request.params.find("exceptionDisposition");
            if (!fields || (scoped ? fields->size() != 1 + (resume && disposition ? 1 : 0) ||
                (disposition && (!resume || !disposition->tryGetString(dispositionText))) ||
                !request.params.find("scope") || !request.params.find("scope")->tryGetString(scope) :
                step ? fields->size() != 1 || !request.params.find("mode") || !request.params.find("mode")->tryGetString(mode) :
                followImage ? fields->size() != 1 || !request.params.find("address") || !request.params.find("address")->tryGetString(addressText) :
                rangeInput ? fields->size() != 2 || !request.params.find("address") || !request.params.find("address")->tryGetString(addressText) ||
                    !request.params.find("bytes") || !request.params.find("bytes")->tryGetString(bytesText) : !fields->empty()))
                return Invalid(request, "invalid-params", "Pause/continue require scope; step requires mode; follow-image requires address string; range-add/memory-read require address and bytes strings; step-cancel/rearm/save require empty params");
        } else {
            std::string tokenText;
            if (request.expected || !args ||
                (args->size() != (rangeInput ? 4 : cancel || rearm || save ? 2 : 3) && !(resume && args->size() == 4)) ||
                !(*args)[0].tryGetString(id) ||
                !(resume && args->size() == 4 ? (*args)[2].tryGetString(tokenText) && (*args)[3].tryGetString(dispositionText) : args->back().tryGetString(tokenText)) ||
                (rangeInput ? !(*args)[1].tryGetString(addressText) || !(*args)[2].tryGetString(bytesText) :
                     followImage ? !(*args)[1].tryGetString(addressText) :
                     !cancel && !rearm && !save && !(*args)[1].tryGetString(scoped ? scope : mode)))
                return Invalid(request, "invalid-repl", "Use help; include execution/N and complete TOKENHEX");
            for (;;) {
                const auto at = tokenText.find(',');
                V token;
                if (!p::ParseTokenText(std::string_view(tokenText).substr(0, at), token))
                    return Invalid(request, "invalid-stop-token", "TOKENHEX must contain the complete reported token bytes");
                tokens.push_back(std::move(token));
                if (at == std::string::npos) break;
                tokenText.erase(0, at + 1);
            }
        }
        const auto disposition = n::ParseExceptionDisposition(dispositionText);
        if (!disposition)
            return Invalid(request, "invalid-exception-disposition", "exceptionDisposition must be default, handled or unhandled");
        // 范围先完成协议校验再消费execution/N；只有NX追加要求整页，内存读取保留精确字节子范围。
        if (followImage && !RangeNumber(addressText, address))
        {
            return Invalid(request, "invalid-image-address", "Require a canonical positive decimal uint64 address");
        }
        if (rangeInput && (!RangeNumber(addressText, address) || !RangeNumber(bytesText, bytes) ||
            (range && (address % 4096 || bytes % 4096)) || address > UINT64_MAX - bytes))
        {
            return Invalid(request, "invalid-execution-range", range
                ? "Require positive aligned address, whole pages and no uint64 overflow"
                : "Require positive decimal address and byte count with no uint64 overflow");
        }
        if (tokens.empty() || (!scoped && tokens.size() != 1) ||
            (scoped && scope != "all" && scope != "selected") || (step && mode != "into" && mode != "over-call" && mode != "out"))
            return Invalid(request, "invalid-selection", "Provide explicit nonempty stops and valid scope or mode; single-member actions require exactly one complete token");
        // 输入完整批次令牌；输出只含同一种形状的值数组，不借用现场状态补票。
        for (const auto& token : tokens)
        {
            if (scoped && (sessionTable || token.find("owner")))
            {
                n::ExecutionGroupSessionEntry entry; // 原样解析完整owner与control，不补现场数据。
                if (!p::ParseSessionToken(token, entry))
                {
                    return Invalid(request, "invalid-session-token", "Copy complete member.sessionToken");
                }
                sessions.push_back(std::move(entry));
                continue;
            }
            n::NativeControlResult state; // 兼容旧完整control列表，仍严格解析全部停止和绑定字段。
            if (!p::ParseStopToken(token, state))
            {
                return Invalid(request, "invalid-stop-token", "Copy each complete current member token");
            }
            stops.push_back(std::move(state));
        }
        if (!sessions.empty() && !stops.empty())
        {
            return Invalid(request, "mixed-token-shapes", "Use one complete session table or one legacy token list");
        }
        const auto signature = CanonicalParams(V::makeObject({{"action", Text(pause ? "pause" : resume ? "continue" : step ? "step" : range ? "range-add" : rearm ? "rearm" : followImage ? "follow-image" : readMemory ? "memory-read" : save ? "execution-save" : "step-cancel")},
            {"scope", Text(scope)}, {"mode", Text(mode)}, {"exceptionDisposition", Text(dispositionText)},
            {"address", Text(addressText)}, {"bytes", Text(bytesText)}, {"stops", V::makeArray(tokens)}}));
        return Mutate(request, std::move(id), signature, [&] {
            n::ExecutionGroupResult result; // 一次幂等修改仅派发一个原集合动作，并保存其全部成员结果。
            if (pause)
            {
                result = sessions.empty() ? group_.Pause(stops, scope == "all") : group_.Pause(sessions, scope == "all");
            }
            else if (resume)
            {
                result = sessions.empty() ? group_.Continue(stops, scope == "all", *disposition) : group_.Continue(sessions, scope == "all", *disposition);
            }
            else if (cancel)
            {
                result = group_.CancelStep(stops.front());
            }
            else if (range)
            {
                result = group_.AddRange(stops.front(), address, bytes); // 不附加、不继续，成员原session分配独立range/N。
            }
            else if (save || readMemory || rearm || followImage)
            {
                const auto current = group_.QueryWithoutCondition(); // 无条件回读不自动释放其它成员。
                const auto member = std::find_if(current.members.begin(), current.members.end(), [&](const auto& item) {
                    return item.control.pid == stops.front().pid &&
                        item.control.processCreationTime == stops.front().processCreationTime;
                });
                n::ExecutionGroupSessionEntry entry; // 原owner只能从当前集合取得，客户端不能补造。
                entry.control = stops.front();
                if (member != current.members.end()) entry.owner = member->owner;
                if (rearm)
                {
                    return Report(group_.RearmPrivateExecutionPages(entry)); // 原集合核对完整Held与NX资格，不Continue。
                }
                if (followImage)
                {
                    return Report(group_.FollowImageExecution(entry, address)); // 原owner负责转换、拒绝与回滚，不隐式放行。
                }
                if (readMemory)
                {
                    archive_.CaptureMemory(group_, entry, address, bytes); // 原会话再次核对前后停点，ManualPause可读取。
                }
                else
                {
                    archive_.Save(group_, entry); // 存储层再次核对完整当前事件，拒绝ManualPause和旧停点。
                }
                result = group_.QueryWithoutCondition();
            }
            else
            {
                const auto stepMode = mode == "into" ? n::NativeStepMode::Into :
                    mode == "over-call" ? n::NativeStepMode::OverCall : n::NativeStepMode::Out; // 已校验的三种单成员步进。
                result = group_.Step(stops.front(), stepMode);
            }
            if (step || cancel)
            {
                archive_.Observe(group_, result); // 真实步进回执可能已完成，返回给调用方前先保存新事件。
            }
            return Report(result);
        });
    }

    int End(std::string_view reason, int code)
    {
        apiCancel_.store(true);
        (void)CollectApi(true);
        cleanupOnly_ = true;
        decltype(group_.Close()) state{}; // 初始化无清退确认；异常不能销毁原集合或writer。
        bool nativeClean = false; // 默认值和上次快照不能替代本次成功读回。
        try
        {
            state = group_.Close();
            nativeClean = state.clean;
        }
        catch (...)
        {
            std::cerr << "execution-group-cleanup-command-failed: original owners retained\n";
        }
        archive_.RetryApiCleanup(); // 原生Close异常也必须独立尝试API责任；此调用逐会话容纳异常。
        archive_.DrainExceptionRecords(group_); // EOF/输出丢失也沿同一writer排空一次，不自动解除失败停止位。
        while (!nativeClean || !archive_.ApiCleanupComplete() || !archive_.ExceptionDrainComplete()) {
            // 原 Close 会中止成员步进并归还停止责任；未 clean 不退出、不销毁其原 owner。
            const auto input = transport_.Next(true);
            if (input.kind == InputKind::Line) {
                try {
                    const auto decoded = jsonl_ ? DecodeJsonLine(input.line, RequestProfile::Live) : DecodeReplLine(input.line);
                    bool closed = false;
                    if (decoded.error) (void)Emit("error", decoded.request.id, FaultJson(decoded.error));
                    else if (!decoded.request.method.empty()) (void)Dispatch(decoded.request, closed);
                } catch (...) { std::cerr << "execution-group-cleanup-command-failed: original owners retained\n"; }
            } else if (input.kind != InputKind::Tick) Sleep(100);
            try
            {
                state = group_.QueryWithoutCondition(); // 等待只回读原责任；只有显式quit才能再次发起清退。
                nativeClean = state.clean;
                archive_.DrainExceptionRecords(group_); // 自动等待只处理新尾或读覆盖，磁盘失败须显式quit重试。
            }
            catch (...)
            {
                nativeClean = false; // 查询失败不得借旧clean快照归还writer。
                std::cerr << "execution-group-cleanup-query-failed: original owners retained\n";
            }
        }
        archive_.Close(); // 所有原owner clean，项目租约可以归还，存储失败回执仍可读。
        const bool sent = Emit("summary", {}, V::makeObject({{"reason", Text(reason)}, {"exitCode", V::makeUInt(code)},
            {"control", Report(state)}}));
        return sent && transport_.Finish() ? code : 3;
    }

    int Loop()
    {
        for (;;) {
            if (!CollectApi()) return End("output-lost", 3);
            const auto input = transport_.Next();
            if (input.kind == InputKind::Tick)
            {
                if (!apiTask_.valid()) (void)Query(); // API在途仅原调试事件线程消费事件，writer不并发。
                continue;
            }
            if (input.kind != InputKind::Line) return End(input.kind == InputKind::Eof ? "eof" :
                input.kind == InputKind::Break ? "ctrl-break" : input.kind == InputKind::OutputLost ? "output-lost" : "input-failed",
                input.kind == InputKind::Eof ? 0 : 3);
            const auto decoded = jsonl_ ? DecodeJsonLine(input.line, RequestProfile::Live) : DecodeReplLine(input.line);
            if (decoded.error) { if (!Emit("error", decoded.request.id, FaultJson(decoded.error))) return End("output-lost", 3); continue; }
            if (decoded.request.method.empty()) continue;
            bool closed = false;
            if (!Dispatch(decoded.request, closed)) return End("output-lost", 3);
            if (closed) return End("requested", 0);
        }
    }

    bool jsonl_;
    n::OwnerIdentity identity_; // 仅 CLI 包络的身份，成员原身份由各 session 独立创建。
    std::vector<n::ExecutionGroupSite> sites_;
    Transport transport_;
    n::OwnedExecutionGroup group_;
    Ksword::BehaviorAnalysis::ExecutionGroupArchive archive_; // 与原集合共用控制线程，clean后关闭。
    std::atomic_bool apiCancel_{false};
    std::future<V> apiTask_; // 单个API任务借原writer，主Transport不被持续观察占住。
    std::string apiRequestId_;
    std::uint64_t apiMutationNumber_ = 0;
    V apiControl_ = V::makeObject({});
    V apiReply_ = V::makeNull();
    V apiCleanup_ = V::makeNull();
    std::wstring projectDirectory_; // 启动时冻结的明确项目目录。
    bool openExisting_ = false; // 不从文件是否存在推断项目模式。
    bool holdPeersOnHit_ = false; // 命中联停仅由启动参数授权，默认不影响原独立成员行为。
    bool autoSaveExecution_ = false; // 仅Start冻结，正常Query/步进新事件自动保存，不自动Continue。
    std::string collectionId_; // 本活集合固定包络身份，不参与成员owner替换。
    bool cleanupOnly_ = false;
    std::uint64_t sequence_ = 0, highWater_ = 0;
    std::map<std::uint64_t, Saved> saved_;
};

int Run(const Args& args)
{
    const auto input = args.get(L"--input", L"repl");
    if (!args.has(L"--confirm") || args.get(L"--disposition") != L"resume-detach" ||
        (input != L"repl" && input != L"jsonl") || (args.has(L"--backend") && args.get(L"--backend") != L"r3"))
        throw std::invalid_argument("Require --confirm --disposition resume-detach --input repl|jsonl (R3 only)");
    auto sites = p::ReadSites(args.require(L"--sites")); // 全部配置及条件先读入，任何错误都在附加前拒绝。
    n::OwnerIdentity identity;
    using Ksword::BehaviorAnalysis::ProjectStorage::NewId;
    if (!NewId(identity.sampleId) || !NewId(identity.sessionId) || !NewId(identity.epoch) || !NewId(identity.backendInstanceId)) return 3;
    if (args.has(L"--open-project") && !args.has(L"--project"))
        throw std::invalid_argument("--open-project requires --project PATH");
    if (args.has(L"--auto-save-execution") && args.get(L"--project").empty())
        throw std::invalid_argument("--auto-save-execution requires --project PATH");
    return ExecutionGroupSession(input == L"jsonl", std::move(identity), std::move(sites),
        args.get(L"--project"), args.has(L"--open-project"), args.has(L"--hold-peers-on-hit"),
        args.has(L"--auto-save-execution")).Run();
}
} // namespace

void RegisterExecutionGroupCommand()
{
    Command command;
    command.path = L"analyze execution-group session";
    command.syntax = L"KswordCLI.exe analyze execution-group session --sites PATH --confirm --disposition resume-detach [--input repl|jsonl] [--backend r3] [--project PATH [--open-project] [--auto-save-execution]] [--hold-peers-on-hit]";
    command.summary = L"Attach an explicit execution or exception-observation site per process instance, with independent native owners.";
    command.options = L"--sites is a UTF-8 JSON disk file without BOM, at most 128 KiB: {schemaVersion:1,sites:[...]}. "
        L"Exception observation accepts {pid:NUMBER,creationFileTime:DECIMAL_STRING,observationOnly:true} with optional holdBreakpointExceptions:boolean. "
        L"On an x64 host this includes WOW64 targets; wait for the actual observation owner Ready before triggering business. "
        L"WOW64 observation rejects manual pause, Into/Over/Out, breakpoints, NX ranges, image conversion and cold execution at the native owner. "
        L"It archives original exception/continuation facts with WOW64 context, FS-derived TEB32 and same-event I386 stack quality; "
        L"unknown mode or missing unwind metadata stays unknown/partial. It does not authenticate protection failures. "
        L"One or more distinct PIDs, without a fixed member limit; each item requires numeric pid and canonical positive decimal-string creationFileTime. "
        L"Image: absolute DOS module plus exactly one numeric uint32 rva or case-sensitive exactExport. "
        L"An absent exact-path image waits in the original owner until a LOAD_DLL event permits full resolution and thread enrollment. control.breakpoint.waitingForModule distinguishes waiting from armed; no breakpoint covers the waiting interval. Close cancels waiting, and unload after activation retires the binding instead of rebinding. "
        L"Optional imageSha256 is exactly 64 lowercase hex characters; the original member owner verifies the actual debug-load event file before arming DR0. Private sites reject this field. "
        L"Private: decimal-string address and rangeBytes (0 for one DR0 site, otherwise aligned 4 KiB multiples without address overflow or a fixed page limit). "
        L"Optional boolean imageWritePages:true selects image-page write-before monitoring with address and rangeBytes only: both must be positive canonical decimal strings, the base and length must be 4096-byte aligned without overflow. It excludes module, rva, exactExport, imageSha256 and definitionId. The original member owner admits MEM_IMAGE RW/RWX pages; false or omission retains the original private address/range semantics. Start and members-append share ReadSites and this schema. "
        L"Optional condition uses the shared typed data-watch expression compiler; configuration is frozen before attach. "
        L"A referenced frozen definition may supply condition:{expressionProfile:predicate-expr-v3,source:TEXT}. An empty site condition inherits it; a different manual condition rejects the new batch before attach. "
        L"Optional definitionId requires module+rva and --project. Every referenced enabled RVA definition is verified in the new sample's frozen settings before any member attaches, inheriting its image SHA256 constraint. "
        L"--project creates a project and new sample before attach; --open-project opens an existing project but still creates a new sample. Omit both for control without archival. "
        L"--hold-peers-on-hit freezes a per-session policy: after a new retained breakpoint, query requests Pause on each eligible running peer once. "
        L"False conditions continue normally; unknown conditions remain held and trigger peer hold. Manual pauses and step stops do not trigger it. "
        L"peerHold retains the trigger owner/event and per-member original receipts separately from operation; acceptance is not simultaneous freeze. "
        L"Explicit selected Continue is respected: querying the same trigger does not pause peers again. Use Pause all to retry unavailable members. "
        L"--auto-save-execution requires --project and freezes automatic archival of new retained execution observations or owned image-page write-before/completed observations after normal query or step readback. "
        L"It reuses the original member owner, writer, event journal and raw-native ordinal; image writes use native-image-write-v1 and never become execution evidence. Manual pauses never produce execution evidence. "
        L"executionArchive.automatic retains the last nonempty member batch, verifiedExecutionSaves counts unique verified writes, autoSaveStopped reports the first automatic failure. No automatic Continue or retry; manual saved remains independent. hello.protocol.maxMembers is null, meaning no fixed member limit; transport byte budgets remain independent.";
    command.notes = L"over-call steps over decoded CALLs at their return boundary and performs one TF step for supported non-CALL instructions, retaining the original requested mode and destination:null. "
        L"REPL: status; pause execution/N all|selected TOKENHEX[,TOKENHEX...]; continue execution/N all|selected TOKENHEX[,TOKENHEX...]; step execution/N into|over-call|out TOKENHEX; "
        L"members-append execution/N SITES_PATH confirm COLLECTION_ID; step-cancel execution/N TOKENHEX; execution-range-add execution/N ADDRESS BYTES TOKENHEX; execution-save execution/N TOKENHEX; "
        L"rearm execution/N TOKENHEX; follow-image execution/N ADDRESS TOKENHEX; "
        L"memory-read execution/N ADDRESS BYTES TOKENHEX; memory-save execution/N TRACKING_EPOCH; "
        L"api-capture execution/N PID FILETIME DURATION confirm REPLSESSIONTOKEN [progress] [capture-progress]; quit. Copy full replToken bytes, never a member index. "
        L"JSONL: control.query; control.pause params:{scope:all|selected}; control.continue params:{scope:all|selected}; control.step params:{mode:into|over-call|out}; "
        L"control.step.cancel params:{}; control.execution.range.add params:{address,bytes} (canonical positive decimal strings); control.execution.save params:{} with one complete current execution or image-page write stop; controller.shutdown params:{}. "
        L"control.execution.rearm params:{}; control.execution.follow-image params:{address:canonical-positive-decimal-string} require exactly one complete current Held stopToken. Mutations require current hello session id/epoch, "
        L"execution/N request IDs, and expected:{collectionId,stops:[complete current member.pauseToken, stopToken or stepToken]}. "
        L"Mixed pause/continue also accept expected:{collectionId,sessions:[complete member.sessionToken owner+control objects]}; REPL accepts replSessionToken lists. "
        L"Member control.breakpoint.imageWritePages reports the actual image-page write mode; control.breakpoint.imageWrite preserves the original owner's write observation, not an execution observation. "
        L"StopToken.breakpoint includes imageWritePages, the complete nullable imageWrite observation, explicitImageAddress, imageBindingRevision and imageEntryBytes (an array of at most 16 UInt bytes). Write sequence, instruction/fault/write addresses, actual thread identity, before/after bytes and completion/decode state round-trip unchanged and are compared with the current owner event. A completed write remains the same Held write observation after image conversion; only a later actual execution hit is execution evidence. Copy a fresh complete token for Continue or Save. Legacy token shapes remain parseable, but missing write observations or binding baselines are never inferred and cannot authorize a current image stop that requires them. "
        L"All/selected validate the entire explicit set first; Pause reports already-held, Continue reports already-running, without native calls for those members. "
        L"Every outcome includes actionAttempted and disposition; unclear/recovery/foreign states reject the batch without clearing responsibility. "
        L"Pause checks all selected live owner/PID/creation/binding request IDs before original session.Pause; no old stop is required. "
        L"ManualPause receipts remain separate; exact Held ManualPause can continue but cannot step in this version. "
        L"Range-add requires exactly one complete current NX Held stopToken, including ManualPause; canAddRange reports eligibility. "
        L"It uses the original member owner, adds only explicit 4 KiB pages without a fixed page limit, and never continues the target. "
        L"Rearm restores the original member's existing private NX page protections while retaining Held; imageWritePages is not private NX and retains the original owner's rejection. "
        L"Follow-image asks the original Held member owner to convert to one explicitly selected executable MEM_IMAGE address. The original owner checks mapping, live threads and competing execution sites, and retains its rollback/recovery responsibility; no new owner or admission path is created. "
        L"After a completed image-page write, the original write watcher remains installed alongside exact-entry DR0 tracking. retainedImageWriteWatch identifies the original watched span in the current token; a token missing that span cannot authorize the mixed binding. Later writes keep independent before/completed records, and entry bytes come from that entry event's fresh read even when different from the follow baseline. native-image-write-continuity-v1 uses the original raw-native queue, strict reader and exact ACK; archive or ACK failure retains the pending transaction for explicit retry. These observations do not certify an OS mapping instance, CPU fetch bytes or malicious intent. "
        L"Neither action calls Continue or Step, evaluates peer conditions or automatically saves the held event. operation.action reports rearm/follow-image separately from the original site and current binding. "
        L"Conversion preserves the original held observation's meaning; a later execution stop requires an explicit Continue and an actual execution hit. Copy the new complete token, including image binding baselines, before the next action. imageWritePages monitors writes and grants no image execution authority. "
        L"Execution-save writes the current original member event to the configured project's new sample raw-native stream, preserving registers and event-time binding. "
        L"For imageWritePages:true, manual execution-save and --auto-save-execution share the original raw-native writer and event journal: write-before and completed Held are separate native-image-write-v1 events linked by the owner's write sequence. Save before advancing to retain write-before; neither path reconstructs an unsaved old event. Supported single-destination 1/2/4/8-byte MOV, integer read-modify-write and exchange forms, plus 1-byte SETcc, advance with Continue or supported Into/Over. SSE/VEX/unmasked-EVEX stores also preserve actual 16/32/64-byte operands; scalar SIMD forms keep their scalar width. Direction, alignment, EVEX disp8 tuple scaling and the full registered write range are verified. Non-temporal stores and CMPXCHG8B/16B use the same byte evidence path. u64 stop conditions do not truncate vector before/after bytes. Unknown instructions stay Held; actual TF completion and protection re-arming create a new Held stop, and a separate Continue runs it. Pending writes reject Out. No execution-enter-attempt or instruction-completed evidence, arbitrary-instruction/COW coverage or window-free guarantee across cores is implied. "
        L"ManualPause is not execution evidence. executionArchive reports saved/firstFailure, written/flushed/verified separately; duplicate events reuse the original ordinal. "
        L"Memory read uses one complete current stopToken, positive decimal address and byte count without a fixed page quota; ManualPause is allowed. It checks the original owner before and after reading without Continue. "
        L"control.memory.save params:{} expected:{collectionId,trackingEpoch} saves the displayed original snapshot to raw-memory. memory reports source, page states, bounded hex previews and separate write/flush/verification. "
        L"API capture uses control.api.capture params:{sourcePid:UInt,sourceCreationFileTime:decimal-string,durationMs:UInt,confirm:true,startupProgress?:bool,captureProgress?:bool}, expected:{collectionId,sessions:[one complete sessionToken]}. "
        L"capture-progress emits committed API checkpoint/rule/candidate snapshots to stderr through a bounded queue; progress/startupProgress independently selects startup stages. Both may be combined; final captureProgress reports delivery, not target execution. "
        L"Source must be outside every execution group member; duration is 0..4294967295 ms after Ready (0 until stop/exit, positive finite), with independently finite startup/drain timeouts. The original writer/sample is reused. "
        L"Capture returns a running receipt; type=api-capture-complete publishes the terminal original result. REPL api-status/api-stop and JSONL control.api.query/control.api.stop require empty params, current session and no expected. Stop requests API cancellation and preserves every native member. While capture owns the writer, status returns the frozen member snapshot plus apiCaptureTask and other mutations are rejected. Zero-duration never sets completedInterval=true. Progress remains stderr JSONL; apiCapture reports independent admission/capture/archive/cleanup and before/after member state. "
        L"site retains initial configuration; control.breakpoint.executionRanges and control.executionRange show actual ranges and the native range/N receipt. "
        L"control.breakpoint.imageExecution reports an exact image conversion using the same bindingRevision, frozen region/protection, entryBytes and visible-attributes-only mapping boundary as raw-native history; null means no exact image conversion. It grants no additional stop or follow authority. "
        L"control.breakpoint.debugConflict retains the original rejected thread identity and DR/EFlags observation; hardwareSlotsEnabled/trapFlagSet distinguish the competing admission state without clearing it or retrying. "
        L"128 replay receipts, strictly increasing IDs; replay returns original result and does not repeat actions. "
        L"All stop identities/events/revisions are checked before any selected continue; actual calls remain sequential and may partly fail. "
        L"control.members.append uses params:{sites:PATH,confirm:true}, expected:{collectionId}, current session and execution/N. "
        L"It reads the same sites schema once, including optional imageWritePages, appends new distinct PIDs to the same sample without a fixed member limit, and retains all original owners/stops. "
        L"Frozen definitions resolve against the current sample; definition failures preserve the existing writer and memberSetupError. "
        L"Partial attach and continue retain successful members and original responsibility. No automatic descendants or system-wide attachment. "
        L"Close/EOF/break/output loss close admission, cancel steps and retain original owners until clean; owner-death recovery is not promised. "
        L"See docs/cli/behavior-analysis-execution-group.md for schema and protocol examples.";
    command.runStreaming = Run;
    command.options += L" Each explicit site may set holdBreakpointExceptions:true (default false), including observationOnly sites. This freezes ordinary STATUS_BREAKPOINT Held control for that process-scoped native session after attach/loader completion; internal/helper/DR/NX/TF events keep original ownership. A new breakpoint-exception stop has stopReason=5, its own event/stop/revision and no execution origin or hit; it does not trigger breakpoint conditions or peer hold. JSONL control.continue params:{scope:all|selected,exceptionDisposition:default|handled|unhandled}; exceptionDisposition is optional. REPL continue execution/N all|selected TOKENHEX[,TOKENHEX...] [default|handled|unhandled]. Default retains each original policy. Explicit handled/unhandled requires every selected member to be the exact current ordinary breakpoint-exception Held; mixed execution/CREATE/manual/running selections reject before any call. The same original owner, queue, raw-native writer and strict reader retain actual BOOL/error and the same-event release token. Request signatures include disposition, duplicates replay without another Continue, and failed Continue retains original responsibility. Close never implicitly handles external breakpoints. No GUI control or new sampling session is added.";
    // 现有查询与退出命令承担恢复；首次采集、归档与当前清退分别报告。
    command.notes += L" executionArchive.apiCleanup and apiCleanupException report current recovery separately from first capture/archive facts; sessionCleanupComplete requires native cleanup, API cleanup and drainage of the configured exception archive. "
        L"executionArchive.exceptions reports archival, pendingRecords, pendingAck, saved and per-owner coverage independently from control.clean. Application exception facts and actual continuation receipts use the same raw-native writer and ordinal as execution observations, regardless of --auto-save-execution. "
        L"Each exception record requires its original transaction's flush proof and complete readback before ordinal advancement and exact queue ACK. A failed write or ACK retains the transaction, receipt, original owners and writer; execution writes cannot pass it. Missing coverage remains visible after drainage. Without --project, archival is not-configured and queue records are never ACKed as archived. "
        L"While closing, use status/control.query or explicit quit/controller.shutdown to retry cleanup and the same exception transaction; EOF, output loss and idle ticks do not retry failed API cleanup or exception writes/ACKs. Closing drains the final actual continuation receipts without business Continue. Recovery never starts replacement capture or appends late packets to a sealed archive.";
    command.supportsR3 = true;
    command.defaultBackend = L"r3";
    addCommand(std::move(command));
}
} // namespace ks::cli::behavior_analysis
