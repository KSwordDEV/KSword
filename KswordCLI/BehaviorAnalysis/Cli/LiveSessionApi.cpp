#include "LiveSessionApi.h"
#include "LaunchedTargetStdio.h"
#include "ExecutionGroupProtocol.h"
#include "../Project/ProjectStorage.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"

#include <wincrypt.h>
#include <atomic>
#include <algorithm>
#include <deque>
#include <mutex>
#include <thread>
#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
using V = JsonValue;
using namespace Ksword::BehaviorAnalysis;
V Text(std::string_view value) { return V::makeString(std::string(value)); }
V Count(std::uint64_t value) { return Text(std::to_string(value)); }
V Field(const V& value, const char* key) { const auto* field = value.find(key); return field ? *field : V::makeNull(); }
V SummaryField(const V& value, const char* key)
{
    const auto field = Field(value, key);
    std::string text;
    if (field.tryGetString(text) && text.size() > 2048)
        return V::makeObject({{"availableBytes", V::makeUInt(text.size())},
            {"details", V::makeString("resultOffset/resultBytes")}});
    return field;
}
std::string String(const V& value, const char* key)
{
    std::string result;
    if (const auto* field = value.find(key)) field->tryGetString(result);
    return result;
}
std::uint64_t Number(const V& object, const char* key, std::uint64_t fallback = 0)
{
    const auto* value = object.find(key);
    if (!value) return fallback;
    std::uint64_t number = 0;
    if (value->tryGetU64(number)) return number;
    std::string text;
    if (value->tryGetString(text) && !text.empty() && text.find_first_not_of("0123456789") == text.npos)
    {
        Args args;
        args.values[L"--value"] = ks::str::Utf8ToUtf16(text);
        return args.integer(L"--value");
    }
    throw std::invalid_argument("query cursor must be an unsigned integer or decimal string");
}
std::string Base64(std::string_view bytes)
{
    if (bytes.empty()) return {};
    DWORD count = 0;
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(bytes.data()), static_cast<DWORD>(bytes.size()),
        CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &count)) throw std::runtime_error("base64 size");
    std::string output(count, '\0');
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(bytes.data()), static_cast<DWORD>(bytes.size()),
        CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, output.data(), &count)) throw std::runtime_error("base64 data");
    output.resize(count && output[count - 1] == '\0' ? count - 1 : count);
    return output;
}
V Target(const ApiTargetState& state, bool full = true)
{
    return V::makeObject({{"requestId", Count(state.requestId)}, {"pid", V::makeUInt(state.target.pid)},
        {"creationFileTime", Count(state.target.processCreation)}, {"tid", V::makeUInt(state.target.tid)},
        {"threadCreationFileTime", Count(state.target.threadCreation)}, {"stage", V::makeUInt(static_cast<unsigned>(state.stage))},
        {"sampleId", Text(state.sampleId)}, {"sessionId", Text(state.sessionId)}, {"epoch", Text(state.epoch)},
        {"backendInstanceId", Text(state.backendInstanceId)}, {"active", V::makeBool(state.active)},
        {"ownerReady", V::makeBool(state.ownerReady)}, {"agentReady", V::makeBool(state.agentReady)},
        {"executionArmed", V::makeBool(state.executionArmed)}, {"heldForUser", V::makeBool(state.heldForUser)},
        {"initialSuspendReleased", V::makeBool(state.initialSuspendReleased)},
        {"entryHoldReleased", V::makeBool(state.entryHoldReleased)}, {"cleanupComplete", V::makeBool(state.cleanupComplete)},
        {"bootstrapSuspendReleased", V::makeBool(state.bootstrapSuspendReleased)},
        {"bootstrapOwnsSuspend", V::makeBool(state.bootstrapOwnsSuspend)},
        {"allocationRetained", V::makeBool(state.allocationRetained)},
        {"address", Count(state.address)}, {"bytes", Count(state.bytes)},
        {"modulePath", full ? Text(ks::str::Utf16ToUtf8(state.modulePath)) : V::makeNull()},
        {"executionRva", state.executionRva ? V::makeUInt(*state.executionRva) : V::makeNull()},
        {"moduleBase", Count(state.moduleBase)},
        {"error", V::makeUInt(state.error)}});
}
}

Args ApiSessionArgs(const V& params, std::string& mode)
{
    const auto* api = params.find("apiCapture");
    if (!api || !api->asObject()) throw std::invalid_argument("apiCapture must be an object");
    mode = String(*api, "mode");
    if (mode != "launch" && mode != "attach" && mode != "cooperative")
        throw std::invalid_argument("apiCapture.mode must be launch, attach or cooperative");
    const auto title = String(params, "title");
    if (title.empty()) throw std::invalid_argument("title is required");
    Args args;
    args.values[L"--title"] = ks::str::Utf8ToUtf16(title);
    args.values[L"--confirm"] = L"";
    args.values[L"--duration-ms"] = L"0";
    args.values[L"--stdio"] = L"pipe";
    bool confirm = false;
    const auto* confirmation = api->find("confirm");
    if (!confirmation || !confirmation->tryGetBool(confirm) || !confirm)
        throw std::invalid_argument("apiCapture.confirm must be true");
    const std::map<std::string, std::wstring> strings{
        {"exe", L"--exe"}, {"powerShellCommand", L"--powershell-command"}, {"arguments", L"--arguments"},
        {"creationFileTime", L"--creation-filetime"}, {"threadCreationFileTime", L"--thread-creation-filetime"},
        {"targetKind", L"--target-kind"}, {"address", L"--address"}, {"module", L"--module"},
        {"filterFile", L"--filter-file"}, {"optionsFile", L"--options-file"},
        {"stdio", L"--stdio"},
        {"networkTraffic", L"--network-traffic"}, {"networkFilterFile", L"--network-filter-file"},
        {"etwFilterFile", L"--etw-filter-file"}};
    const std::map<std::string, std::wstring> integers{
        {"pid", L"--pid"}, {"tid", L"--tid"}, {"rva", L"--rva"}, {"durationMs", L"--duration-ms"}};
    const std::map<std::string, std::wstring> flags{
        {"administrator", L"--administrator"}, {"explorerParent", L"--explorer-parent"},
        {"holdAtStart", L"--hold-at-start"}, {"autoTransfer", L"--auto-transfer"},
        {"holdBreakpointExceptions", L"--hold-breakpoint-exceptions"}};
    const std::map<std::string, std::wstring> booleans{
        {"captureAgentEtw", L"--agent-etw"}, {"captureKernelThreads", L"--kernel-thread-source"},
        {"captureScreenshots", L"--screenshots"}};
    for (const auto& [key, value] : *api->asObject())
    {
        if (key == "mode" || key == "confirm") continue;
        if (const auto found = strings.find(key); found != strings.end())
        {
            std::string text;
            if (!value.tryGetString(text) || text.find('\0') != text.npos)
                throw std::invalid_argument("API string option has wrong type or embedded NUL");
            args.values[found->second] = ks::str::Utf8ToUtf16(text);
        }
        else if (const auto found = integers.find(key); found != integers.end())
        {
            std::uint64_t number = 0;
            if (value.type() != Ksword::Evidence::JsonType::UInt || !value.tryGetU64(number) || number > MAXDWORD)
                throw std::invalid_argument(key == "durationMs" ? "invalid-duration" : "API integer must fit uint32");
            args.values[found->second] = std::to_wstring(number);
        }
        else if (const auto found = flags.find(key); found != flags.end())
        {
            bool enabled = false;
            if (!value.tryGetBool(enabled)) throw std::invalid_argument("API flag must be boolean");
            if (enabled) args.values[found->second] = L"";
        }
        else if (const auto found = booleans.find(key); found != booleans.end())
        {
            bool enabled = false;
            if (!value.tryGetBool(enabled)) throw std::invalid_argument("API source switch must be boolean");
            args.values[found->second] = enabled ? L"1" : L"0";
        }
        else throw std::invalid_argument("unknown apiCapture field");
    }
    if (mode == "launch")
    {
        if (args.has(L"--exe") == args.has(L"--powershell-command")) throw std::invalid_argument("launch requires exactly one EXE or PowerShell command");
        if (args.has(L"--explorer-parent") && args.get(L"--stdio") != L"console")
            throw std::invalid_argument("Explorer parent requires stdio:console");
        if (args.has(L"--pid") || args.has(L"--creation-filetime") || args.has(L"--tid") ||
            args.has(L"--thread-creation-filetime") || args.has(L"--target-kind") ||
            args.has(L"--address") || args.has(L"--module"))
            throw std::invalid_argument("launch cannot select an existing process");
    }
    else
    {
        if (!args.has(L"--pid") || !args.has(L"--creation-filetime")) throw std::invalid_argument("API source requires pid and creationFileTime");
        if (args.has(L"--exe") || args.has(L"--powershell-command") || args.has(L"--arguments") ||
            args.has(L"--administrator") || args.has(L"--explorer-parent") || api->find("stdio") ||
            (mode == "cooperative" && args.has(L"--hold-at-start")))
            throw std::invalid_argument("launch options do not apply to this API source");
        if (mode == "cooperative" && (args.has(L"--target-kind") || args.has(L"--tid") ||
            args.has(L"--thread-creation-filetime") || args.has(L"--address") || args.has(L"--module") || args.has(L"--rva")))
            throw std::invalid_argument("cooperative source does not accept attachment execution selectors");
    }
    return args;
}

struct LiveSessionApi::Impl {
    ProjectDocument& document;
    const Args args;
    const std::string mode, id, epoch, projectId;
    const std::function<void()> notify;
    std::shared_ptr<ApiTransferControl> control = std::make_shared<ApiTransferControl>();
    std::thread worker;
    std::atomic_bool stop{false}, stopping{false}, complete{false}, cleanupPending{false};
    std::atomic<int> code{0};
    std::atomic<DWORD> projectionError{0};
    mutable std::mutex mutex;
    std::shared_ptr<LaunchedTargetStdio> stdio;
    V launch, startup, checkpoint, ready, controlState, stdioState, cleanup, transfers, terminal;
    bool barrierReady = false;
    std::string sampleId, result;
    std::string snapshotName, snapshotBytes;
    std::string snapshotBackend;
    std::uint64_t snapshotRevision = 0; // 只保本次详情读取的拥有型快照；跨块不能混入后来的状态。
    bool snapshotInProgress = false;
    struct Output { std::uint64_t sequence; V frame; };
    std::deque<Output> output;
    std::uint64_t outputSequence = 0, outputDropped = 0;

    Impl(ProjectDocument& doc, Args input, std::string source, std::string sessionId, std::string sessionEpoch,
        std::string project, std::function<void()> wake)
        : document(doc), args(std::move(input)), mode(std::move(source)), id(std::move(sessionId)),
          epoch(std::move(sessionEpoch)), projectId(std::move(project)), notify(std::move(wake)) {}

    void Notify() noexcept { try { if (notify) notify(); } catch (...) {} }
    void Publish(const V& value) noexcept
    {
        try
        {
            const auto kind = String(value, "kind");
            const auto* payload = value.find("payload");
            const std::lock_guard lock(mutex);
            if (kind == "api-capture-cleanup")
            {
                cleanup = Field(value, "cleanup");
                bool clean = false, terminalCleanup = false;
                if (const auto* field = cleanup.find("complete")) field->tryGetBool(clean);
                if (const auto* field = cleanup.find("terminal")) field->tryGetBool(terminalCleanup);
                cleanupPending.store(!clean && !terminalCleanup); // 失败终态仍complete=false，不再冒充可恢复活资源。
                stopping.store(true);
            }
            else if (payload)
            {
                const auto sample = String(*payload, "sampleId");
                if (!sample.empty()) sampleId = sample;
                if (kind == "launch") launch = *payload;
                else if (kind == "startup") startup = *payload;
                else if (kind == "checkpoint") checkpoint = *payload;
                else if (kind == "stdio") stdioState = *payload;
                else if (kind == "transfers") transfers = *payload;
                else if (kind == "ready") { ready = *payload; barrierReady = true; }
                else if (kind == "control")
                {
                    controlState = *payload;
                    bool closing = false;
                    if (const auto* field = payload->find("closing")) field->tryGetBool(closing);
                    if (closing) stopping.store(true);
                }
            }
        }
        catch (...) { projectionError.store(ERROR_NOT_ENOUGH_MEMORY); }
        Notify();
    }
    bool OutputFrame(const V& value) noexcept
    {
        try
        {
            const std::lock_guard lock(mutex);
            const auto sequence = ++outputSequence;
            if (output.size() >= 64) { ++outputDropped; return false; }
            output.push_back({sequence, value});
        }
        catch (...) { projectionError.store(ERROR_NOT_ENOUGH_MEMORY); return false; }
        Notify();
        return true;
    }
    bool Ready() const
    {
        if (!barrierReady || stopping.load() || complete.load()) return false;
        if (mode == "cooperative") return true;
        const auto root = control->ReadTargetState(1);
        return root && root->active && root->ownerReady && root->agentReady && root->stage == ApiTargetStage::Ready;
    }
    void Run() noexcept
    {
        try
        {
            const ApiEvidenceSessionHooks hooks{
                [this](const V& value) { Publish(value); },
                [this](const V& value) { return OutputFrame(value); },
                [this](std::shared_ptr<LaunchedTargetStdio> value) { const std::lock_guard lock(mutex); stdio = std::move(value); }};
            const auto receipt = RunSessionApiEvidence(document, args, mode, stop, control, hooks);
            code.store(receipt.code);
            const auto serialized = Json::object({{L"exitCode", Json::signedNumber(receipt.code)},
                {L"data", receipt.data}, {L"diagnostics", Json::strings(receipt.diagnostics)}});
            auto bytes = ks::str::Utf16ToUtf8(serialized.text);
            { const std::lock_guard lock(mutex); result = std::move(bytes); }
            try
            {
                const auto parsed = Ksword::Evidence::ParseJson(ks::str::Utf16ToUtf8(receipt.data.text));
                V summary = V::makeObject({{"status", parsed.ok() ? Field(parsed.value, "status") : V::makeNull()},
                    {"win32Error", parsed.ok() ? Field(parsed.value, "win32Error") : V::makeNull()},
                    {"failureStage", parsed.ok() ? Field(parsed.value, "failureStage") : V::makeNull()},
                    {"detail", parsed.ok() ? SummaryField(parsed.value, "detail") : V::makeNull()}});
                const std::lock_guard lock(mutex);
                terminal = std::move(summary);
            }
            catch (...) { projectionError.store(ERROR_NOT_ENOUGH_MEMORY); } // 完整原终态已保留，摘要失败单列。
        }
        catch (const std::invalid_argument& error)
        {
            code.store(1);
            try {
                const std::lock_guard lock(mutex);
                const auto full = V::makeObject({{"status", Text("invalid-api-options")}, {"message", Text(error.what())}});
                terminal = V::makeObject({{"status", Text("invalid-api-options")}, {"message", SummaryField(full, "message")}});
                result = Ksword::Evidence::WriteJson(V::makeObject({{"exitCode", V::makeUInt(1)}, {"error", full}}));
            } catch (...) {}
        }
        catch (...)
        {
            code.store(3);
            projectionError.store(ERROR_GEN_FAILURE);
            try { const std::lock_guard lock(mutex); terminal = V::makeObject({{"status", Text("api-worker-exception")},
                {"win32Error", V::makeUInt(ERROR_GEN_FAILURE)}}); } catch (...) {}
        }
        {
            const std::lock_guard lock(mutex);
            stdio.reset();
        }
        // RunSessionApiEvidence的原清退守卫归还后才结束，任何失败均不能提前释放writer借用。
        complete.store(true);
        cleanupPending.store(false);
        Notify();
    }
};

LiveSessionApi::LiveSessionApi(ProjectDocument& document, Args args, std::string mode, std::string id,
    std::string epoch, std::string projectId, std::function<void()> notify)
    : impl_(std::make_unique<Impl>(document, std::move(args), std::move(mode), std::move(id),
        std::move(epoch), std::move(projectId), std::move(notify))) {}
LiveSessionApi::~LiveSessionApi() { Stop(); Wait(); }
void LiveSessionApi::Start() { impl_->worker = std::thread([state = impl_.get()] { state->Run(); }); }
void LiveSessionApi::Stop() noexcept { if (!Complete()) { impl_->stopping.store(true); impl_->stop.store(true); impl_->Notify(); } }
void LiveSessionApi::Wait() { if (impl_->worker.joinable()) impl_->worker.join(); }
bool LiveSessionApi::Complete() const noexcept { return impl_->complete.load(); }
bool LiveSessionApi::CleanupPending() const noexcept { return impl_->cleanupPending.load(); }
bool LiveSessionApi::Incomplete() const noexcept { return impl_->projectionError.load() || (Complete() && impl_->code.load() != 0); }
int LiveSessionApi::ExitCode() const noexcept {
    if (!Complete()) return 6;
    const auto code = impl_->code.load();
    return code ? code : impl_->projectionError.load() ? 6 : 0;
}
std::uint64_t LiveSessionApi::Revision() const noexcept { return Complete() ? 3 : impl_->stopping.load() ? 2 : 1; }
const std::string& LiveSessionApi::Id() const noexcept { return impl_->id; }
const std::string& LiveSessionApi::Epoch() const noexcept { return impl_->epoch; }
V LiveSessionApi::Identity() const { return V::makeObject({{"id", Text(Id())}, {"epoch", Text(Epoch())}}); }

V LiveSessionApi::Report(const V& params)
{
    const auto* fields = params.asObject();
    if (!fields) throw std::invalid_argument("query params must be an object");
    for (const auto& [name, value] : *fields)
        if (name != "outputAfter" && name != "outputLimit" && name != "targetAfter" && name != "targetLimit" &&
            name != "resultOffset" && name != "resultBytes" && name != "details" && name != "snapshot" &&
            name != "snapshotOffset" && name != "snapshotBytes" && name != "snapshotRevision" &&
            name != "heldAfter" && name != "heldLimit" && name != "backendInstanceId")
            throw std::invalid_argument("unknown API status cursor");
    const auto details = params.find("details") ? String(params, "details") : "summary";
    if (details != "summary" && details != "targets" && details != "output" && details != "snapshot" &&
        details != "held" && details != "control-ticket")
        throw std::invalid_argument("details must be summary, targets, output, held, control-ticket or snapshot");
    const bool wantOutput = details == "output" || params.find("outputAfter") || params.find("outputLimit");
    const bool wantTargets = details == "targets" || params.find("targetAfter") || params.find("targetLimit");
    if (static_cast<unsigned>(wantOutput) + static_cast<unsigned>(wantTargets) +
        static_cast<unsigned>(details == "snapshot") + static_cast<unsigned>(params.find("resultOffset") != nullptr) > 1)
        throw std::invalid_argument("request one of output, targets, snapshot or final result per status page");
    if ((details != "snapshot" && (params.find("snapshot") || params.find("snapshotOffset") ||
        params.find("snapshotBytes") || params.find("snapshotRevision"))) ||
        (params.find("resultBytes") && !params.find("resultOffset")))
        throw std::invalid_argument("detail cursor requires its matching snapshot or resultOffset request");
    if ((details != "held" && (params.find("heldAfter") || params.find("heldLimit"))) ||
        ((details != "control-ticket" && !(details == "snapshot" && String(params, "snapshot") == "control-ticket")) &&
            params.find("backendInstanceId")) ||
        ((details == "held" || details == "control-ticket") && (wantOutput || wantTargets || params.find("resultOffset"))))
        throw std::invalid_argument("held/control-ticket cursors require their matching detail request");
    const auto after = Number(params, "outputAfter"), limit = Number(params, "outputLimit", 4);
    const auto targetAfter = Number(params, "targetAfter"), targetLimit = Number(params, "targetLimit", 16);
    const auto resultOffset = Number(params, "resultOffset"), resultBytes = Number(params, "resultBytes", 16384);
    if (!limit || limit > 4 || !targetLimit || targetLimit > 32 || !resultBytes || resultBytes > 16384)
        throw std::invalid_argument("outputLimit 1..4, targetLimit 1..32 and resultBytes 1..16384 required");
    auto& state = *impl_;
    const auto targets = state.control->ReadTargets();
    auto entries = state.control->ReadExecutionEntries(); // 原worker发布的typed当前值；不调用owner、不查档案或现场。
    std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) { return a.owner.backendInstanceId < b.owner.backendInstanceId; });
    JsonArray held;
    std::uint64_t heldCount = 0;
    const auto heldAfter = String(params, "heldAfter");
    const auto heldLimit = Number(params, "heldLimit", 16);
    if (!heldLimit || heldLimit > 32 || (params.find("heldAfter") && params.find("heldAfter")->type() != Ksword::Evidence::JsonType::String))
        throw std::invalid_argument("heldAfter must be a backend string and heldLimit 1..32");
    std::string nextHeld;
    bool moreHeld = false;
    for (const auto& entry : entries)
    {
        const auto& native = entry.control;
        if (native.clean || native.status != control::NativeControlStatus::Held) continue;
        ++heldCount;
        if (details != "held" || entry.owner.backendInstanceId <= heldAfter) continue;
        if (held.size() >= heldLimit) { moreHeld = true; continue; }
        held.push_back(V::makeObject({{"owner", V::makeObject({{"sampleId", Text(entry.owner.sampleId)},
            {"sessionId", Text(entry.owner.sessionId)}, {"epoch", Text(entry.owner.epoch)},
            {"backendInstanceId", Text(entry.owner.backendInstanceId)}})}, {"pid", V::makeUInt(native.pid)},
            {"creationFileTime", Count(native.processCreationTime)}, {"held", V::makeBool(true)},
            {"stopReason", V::makeUInt(static_cast<unsigned>(native.stopReason))},
            {"stateRevision", native.group ? Count(native.group->stateRevision) : V::makeNull()},
            {"stage", native.stage ? Text(native.stage) : V::makeNull()}, {"error", V::makeUInt(native.win32Error)}}));
        nextHeld = entry.owner.backendInstanceId;
    }
    const auto ticket = [&](const std::string& backend) {
        const auto found = std::find_if(entries.begin(), entries.end(), [&](const auto& entry) { return entry.owner.backendInstanceId == backend; });
        if (backend.empty() || found == entries.end()) throw std::invalid_argument("backendInstanceId is not in this session's current published control entries");
        return execution_group::SessionToken(*found); // 原完整owner+control票据，沿既有动作核验，不重建字段。
    };
    JsonArray targetRows;
    V root;
    std::uint64_t activeTargets = 0, heldTargets = 0, uncleanTargets = 0;
    std::uint64_t nextTarget = targetAfter;
    std::size_t targetBytes = 0;
    bool moreTargets = false;
    for (const auto& target : targets)
    {
        if (target.requestId == 1) root = Target(target, false);
        if (target.active) ++activeTargets;
        if (target.heldForUser) ++heldTargets;
        if (!target.cleanupComplete) ++uncleanTargets;
        if (!wantTargets) continue;
        if (target.requestId <= targetAfter) continue;
        if (targetRows.size() >= targetLimit) { moreTargets = true; continue; }
        auto row = Target(target);
        const auto bytes = Ksword::Evidence::WriteJson(row).size();
        if (targetBytes + bytes > (128u << 10))
        {
            if (targetRows.empty()) throw std::invalid_argument("target row exceeds page byte budget; read transfers snapshot");
            moreTargets = true;
            continue;
        }
        if (moreTargets) continue; // 字节/条数边界后的请求留给下一页，不能跳过中间强身份。
        targetBytes += bytes;
        targetRows.push_back(std::move(row));
        nextTarget = target.requestId;
    }
    const std::lock_guard lock(state.mutex);
    const auto freezeSnapshot = [&](const std::string& name, std::string bytes, const std::string& backend = std::string{}) {
        if (state.snapshotInProgress) throw std::invalid_argument("snapshot read is in progress; continue the reported snapshotRead revision before selecting another");
        state.snapshotName = name;
        state.snapshotBytes = std::move(bytes);
        state.snapshotBackend = backend;
        ++state.snapshotRevision;
    };
    if (after > state.outputSequence) throw std::invalid_argument("outputAfter exceeds this session's published output sequence");
    if (wantOutput) while (!state.output.empty() && state.output.front().sequence <= after) state.output.pop_front();
    JsonArray outputs;
    auto nextOutput = after;
    for (const auto& item : state.output)
    {
        if (!wantOutput) break;
        if (outputs.size() >= limit) break;
        outputs.push_back(V::makeObject({{"sequence", Count(item.sequence)}, {"frame", item.frame}}));
        nextOutput = item.sequence;
    }
    if (wantOutput && outputs.empty()) nextOutput = state.outputSequence; // 已声明丢失的序号没有正文，游标仍可结束，不伪造帧。
    V chunk;
    if (params.find("resultOffset"))
    {
        if (!Complete()) throw std::invalid_argument("final result is not available before worker completion");
        if (resultOffset > state.result.size()) throw std::invalid_argument("resultOffset exceeds final UTF-8 result bytes");
        const auto size = (std::min<std::uint64_t>)(resultBytes, state.result.size() - resultOffset);
        chunk = V::makeObject({{"byteOffset", Count(resultOffset)}, {"byteCount", Count(size)},
            {"totalBytes", Count(state.result.size())}, {"encoding", Text("base64")},
            {"data", Text(Base64(std::string_view(state.result).substr(static_cast<std::size_t>(resultOffset), static_cast<std::size_t>(size))))},
            {"nextOffset", resultOffset + size < state.result.size() ? Count(resultOffset + size) : V::makeNull()}});
    }
    V snapshotChunk, controlTicket;
    std::uint64_t controlTicketBytes = 0;
    if (details == "control-ticket")
    {
        auto original = ticket(String(params, "backendInstanceId"));
        auto bytes = Ksword::Evidence::WriteJson(original);
        controlTicketBytes = bytes.size();
        if (bytes.size() <= (128u << 10)) controlTicket = std::move(original);
        else
        {
            freezeSnapshot("control-ticket", std::move(bytes), String(params, "backendInstanceId"));
            state.snapshotInProgress = true; // 极大单票据仍单独续取，不要求消费者先解析完整Handoff。
        }
    }
    if (details == "snapshot")
    {
        const auto name = String(params, "snapshot");
        const V* source = name == "startup" ? &state.startup : name == "launch" ? &state.launch :
            name == "cleanup" ? &state.cleanup : name == "transfers" ? &state.transfers :
            name == "ready" ? &state.ready : name == "control" ? &state.controlState :
            name == "checkpoint" ? &state.checkpoint : nullptr;
        if (!source && name != "control-ticket") throw std::invalid_argument("unknown snapshot name");
        const auto offset = Number(params, "snapshotOffset"), bytes = Number(params, "snapshotBytes", 16384);
        if (!bytes || bytes > 16384) throw std::invalid_argument("snapshotBytes must be 1..16384");
        if (!offset && !params.find("snapshotRevision"))
        {
            const auto backend = name == "control-ticket" ? String(params, "backendInstanceId") : std::string{};
            auto serialized = Ksword::Evidence::WriteJson(source ? *source : ticket(backend));
            freezeSnapshot(name, std::move(serialized), backend);
        }
        else if (name != state.snapshotName || !params.find("snapshotRevision") ||
            Number(params, "snapshotRevision") != state.snapshotRevision ||
            (name == "control-ticket" && String(params, "backendInstanceId") != state.snapshotBackend))
            throw std::invalid_argument("snapshot revision is stale; restart this detail at byte zero");
        if (offset > state.snapshotBytes.size()) throw std::invalid_argument("snapshotOffset exceeds snapshot bytes");
        const auto count = (std::min<std::uint64_t>)(bytes, state.snapshotBytes.size() - offset);
        snapshotChunk = V::makeObject({{"name", Text(name)}, {"revision", Count(state.snapshotRevision)},
            {"byteOffset", Count(offset)}, {"byteCount", Count(count)}, {"totalBytes", Count(state.snapshotBytes.size())},
            {"encoding", Text("base64")},
            {"data", Text(Base64(std::string_view(state.snapshotBytes).substr(static_cast<std::size_t>(offset), static_cast<std::size_t>(count))))},
            {"nextOffset", offset + count < state.snapshotBytes.size() ? Count(offset + count) : V::makeNull()}});
        state.snapshotInProgress = offset + count < state.snapshotBytes.size();
    }
    const auto* rules = state.checkpoint.find("rules");
    const auto checkpoint = V::makeObject({{"sampleId", Field(state.checkpoint, "sampleId")},
        {"ordinal", Field(state.checkpoint, "ordinal")}, {"lastSourceSequence", Field(state.checkpoint, "lastSourceSequence")},
        {"finalSegment", Field(state.checkpoint, "finalSegment")}});
    return V::makeObject({{"session", Identity()}, {"stateRevision", Count(Revision())}, {"projectId", Text(state.projectId)},
        {"source", Text("live-api")}, {"mode", Text(state.mode)},
        {"sampleId", state.sampleId.empty() ? V::makeNull() : Text(state.sampleId)},
        {"capture", Text(Complete() ? "completed" : state.cleanupPending.load() ? "cleanup-pending" : state.stopping.load() ? "closing" : state.Ready() ? "ready" : "starting")},
        {"ready", V::makeBool(state.Ready())}, {"agentBarrierReady", V::makeBool(state.barrierReady)},
        {"rootTarget", std::move(root)},
        {"sourceTarget", V::makeObject({{"pid", Field(state.startup, "pid")},
            {"creationFileTime", Field(state.startup, "creationFileTime")},
            {"attachmentIdentityVerified", Field(state.startup, "attachmentIdentityVerified")}})},
        {"startupStage", Field(state.startup, "stage")}, {"launchStage", Field(state.launch, "stage")},
        {"launchError", Field(state.launch, "error")}, {"createAsUserError", Field(state.launch, "createAsUserError")},
        {"createWithTokenError", Field(state.launch, "createWithTokenError")}, {"checkpoint", checkpoint},
        {"ruleSummary", rules ? V::makeObject({{"state", Field(*rules, "state")}, {"matchedRows", Field(*rules, "matchedRows")},
            {"behaviorMatches", Field(*rules, "behaviorMatches")}}) : V::makeNull()},
        {"targetStdio", state.stdioState},
        {"cleanup", state.cleanup.isNull() ? V::makeNull() : V::makeObject({{"complete", Field(state.cleanup, "complete")},
            {"etwComplete", Field(state.cleanup, "etwComplete")}, {"networkComplete", Field(state.cleanup, "networkComplete")},
            {"handoffComplete", Field(state.cleanup, "handoffComplete")}, {"exceptionPending", Field(state.cleanup, "exceptionPending")}})},
        {"cleanupPending", V::makeBool(CleanupPending())},
        {"workerCompleted", V::makeBool(Complete())}, {"writerBorrowReleased", V::makeBool(Complete())},
        {"exitCode", Complete() ? V::makeInt(ExitCode()) : V::makeNull()}, {"terminal", state.terminal},
        {"projectionError", V::makeUInt(state.projectionError.load())},
        {"details", Text(details)}, {"targets", wantTargets ? V::makeArray(std::move(targetRows)) : V::makeNull()},
        {"nextTargetAfter", moreTargets ? Count(nextTarget) : V::makeNull()},
        {"targetCount", Count(targets.size())}, {"activeTargetCount", Count(activeTargets)},
        {"heldTargetCount", Count(heldTargets)}, {"uncleanTargetCount", Count(uncleanTargets)},
        {"nativeControlSnapshotRole", Text("current-worker-published")},
        {"nativeHeldCount", Count(heldCount)}, {"currentControlCount", Count(entries.size())},
        {"held", details == "held" ? V::makeArray(std::move(held)) : V::makeNull()},
        {"nextHeldAfter", moreHeld ? Text(nextHeld) : V::makeNull()},
        {"controlTicket", std::move(controlTicket)}, {"controlTicketBytes", Count(controlTicketBytes)},
        {"output", wantOutput ? V::makeArray(std::move(outputs)) : V::makeNull()},
        {"nextOutputAfter", wantOutput ? Count(nextOutput) : V::makeNull()}, {"outputLastSequence", Count(state.outputSequence)},
        {"outputFramesDropped", Count(state.outputDropped)}, {"outputPendingFrames", Count(state.output.size())},
        {"resultTotalBytes", Count(state.result.size())}, {"resultChunk", std::move(chunk)},
        {"snapshotChunk", std::move(snapshotChunk)},
        {"snapshotRead", V::makeObject({{"name", Text(state.snapshotName)}, {"revision", Count(state.snapshotRevision)},
            {"backendInstanceId", Text(state.snapshotBackend)}, {"totalBytes", Count(state.snapshotBytes.size())},
            {"inProgress", V::makeBool(state.snapshotInProgress)}})},
        {"archiveQualification", Text("status-does-not-establish-archive-commit")}});
}

bool LiveSessionApi::Input(std::string bytes, bool eof)
{
    auto& state = *impl_;
    std::shared_ptr<LaunchedTargetStdio> input;
    {
        const std::lock_guard lock(state.mutex);
        if (!state.Ready() || !state.stdio) return false;
        input = state.stdio;
    }
    return input->SubmitInput(std::move(bytes), eof);
}
bool LiveSessionApi::AddTarget(ApiTargetRequest request)
{
    if (Complete() || impl_->stopping.load() || request.requestId < 2) return false; // 原根编号1不允许在启动前被抢占。
    return impl_->control->SubmitTarget(std::move(request));
}
bool LiveSessionApi::ReleaseTarget(std::uint64_t request)
{
    if (Complete() || impl_->stopping.load()) return false;
    return impl_->control->ReleaseTarget(request);
}

} // namespace ks::cli::behavior_analysis
