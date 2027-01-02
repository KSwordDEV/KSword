#include "Commands.h"
#include "ApiMonitorEvidenceCommand.h"
#include "AttachedApiCaptureCommand.h"
#include "ApiRuleReplayCommand.h"
#include "BreakpointCommand.h"
#include "ApplicationExceptionCommand.h"
#include "DirtyMemoryCommand.h"
#include "MemoryWatch.h"
#include "MemorySnapshotCommand.h"
#include "ImageMemoryIntegrityCommand.h"
#include "ImageProcessScanCommand.h"
#include "FileArtifactCommand.h"
#include "ScreenshotCommand.h"
#include "NetworkCaptureCommand.h"
#include "NativeExecutionCommand.h"
#include "NativeSectionMapCommand.h"
#include "KernelThreadNotifyCommand.h"
#include "KernelObjectHandleCommand.h"
#include "PrivateExecutionCandidateCommand.h"
#include "ProcessGroupCommand.h"
#include "ExecutionGroupCommand.h"

#include "../../CommandRegistry.h"
#include "Controller.h"
#include "Transport.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <iostream>
#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
using V = JsonValue;

std::wstring Wide(std::string_view text) {
    if (text.empty()) return {};
    const auto count = static_cast<int>(text.size());
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), count, nullptr, 0);
    if (!size) throw std::runtime_error("BehaviorAnalysis produced invalid UTF-8");
    std::wstring wide(size, L'\0');
    (void)MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), count, wide.data(), size);
    return wide;
}

std::string ControllerId() {
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user))
        throw std::runtime_error("Could not read the controller creation time");
    const auto started = (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
    return "aa-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(started);
}

// 一个会话独占标准输出。只有成功排队的完整记录才会让序号前进。
class Session {
public:
    Session(bool jsonl, bool live, const std::filesystem::path& sourceRules)
        : jsonl_(jsonl), live_(live), id_(ControllerId()), controller_(live, sourceRules) {}

    int Run() {
        if (const auto error = transport_.Start(jsonl_)) {
            std::wcerr << L"error: " << Wide(error.message) << L'\n';
            return error.code;
        }
        try {
            if (!Emit("hello", {{"capabilities", Controller::Capabilities(live_)}}, live_ ?
                "BehaviorAnalysis (R3 capture). Type help for commands." : "BehaviorAnalysis (offline). Type help for commands."))
                return 3;
            return Loop();
        } catch (const std::exception&) {
            return Complete("internal-error", 3, {"internal-error", "Controller failed", std::nullopt, 3});
        }
    }

private:
    bool Emit(const char* type, JsonObject fields, std::string text) {
        if (jsonl_) {
            JsonObject message{{"schemaVersion", V::makeUInt(kSchemaVersion)}, {"type", V::makeString(type)},
                {"controllerId", V::makeString(id_)}, {"streamSequence", V::makeString(std::to_string(sequence_ + 1))}};
            for (auto& field : fields) message.push_back(std::move(field));
            text = Ksword::Evidence::WriteJson(V::makeObject(std::move(message)));
        }
        if (text.empty() || text.back() != '\n') text.push_back('\n');
        if (!transport_.Send(std::move(text))) return false;
        ++sequence_;
        return true;
    }

    bool Issue(const Fault& error) {
        return Emit("protocolError", {{"requestId", V::makeNull()},
            {"inputSequence", V::makeString(std::to_string(inputSequence_))}, {"error", FaultJson(error)}},
            std::string("error: ") + error.message);
    }

    int Complete(const char* reason, int code, const Fault& error = {}) {
        auto report = controller_.Finish(reason);
        const auto* archive = report.find("archive");
        auto archiveReport = archive ? *archive : V::makeNull();
        const bool pending = controller_.CleanupPending();
        const auto captureCode = controller_.ExitCode();
        if (!code || (captureCode && captureCode != 6)) code = captureCode;
        const bool queued = Emit("summary", {{"reason", V::makeString(reason)}, {"exitCode", V::makeUInt(code)},
            {"clean", V::makeBool(!pending)}, {"liveSession", report}, {"archive", std::move(archiveReport)},
            {"unresolvedResponsibilities", V::makeArray(pending ? JsonArray{V::makeString("capture-cleanup")} : JsonArray{})},
            {"error", FaultJson(error)}}, std::string("Session closed: ") + reason +
                (report.asObject() ? "\n" + Ksword::Evidence::WriteJson(report) : ""));
        return queued && transport_.Finish() ? code : 3;
    }

    int OutputLost() {
        controller_.Finish("output-lost");
        return 3;
    }

    bool BeginClose(const char* reason, int code, const Fault& error = {}) {
        closing_ = true;
        closeReason_ = reason;
        closeCode_ = code;
        closeError_ = error;
        auto report = controller_.BeginFinish(reason);
        if (!controller_.CleanupPending()) return true;
        return Emit("closing", {{"reason", V::makeString(reason)}, {"liveSession", std::move(report)},
            {"clean", V::makeBool(false)}, {"inputEof", V::makeBool(std::string_view(reason) == "eof")}},
            std::string_view(reason) == "eof" ?
                "Input reached EOF; capture cleanup continues on the original worker. Ctrl+Break explicitly retries pending cleanup." :
                "Capture closing; while input remains open, status and stop remain available. Ctrl+Break explicitly retries pending cleanup.");
    }

    int Loop() {
        controller_.SetTickNotifier(transport_.TickNotifier());
        bool prompt = true;
        for (;;) {
            if (closing_ && !controller_.CleanupPending()) return Complete(closeReason_, closeCode_, closeError_);
            if (prompt && !closing_ && !jsonl_ && transport_.Interactive() && !transport_.Send("action> ")) return OutputLost();
            auto input = transport_.Next(closing_ || controller_.NeedsTick(), controller_.HasPendingDrain());
            prompt = input.kind != InputKind::Tick;
            switch (input.kind) {
            case InputKind::Eof:
                if (!BeginClose("eof", 0)) return OutputLost();
                continue;
            case InputKind::Break:
                if (!BeginClose("ctrl-break", 6)) return OutputLost();
                continue;
            case InputKind::OutputLost: return OutputLost();
            case InputKind::Tick: controller_.Tick(); continue;
            case InputKind::Fatal:
                ++inputSequence_;
                if (!Issue(input.fault)) return OutputLost();
                return Complete(input.fault.code == 1 ? "protocol-failed" : "input-failed", input.fault.code, input.fault);
            case InputKind::Line: break;
            }
            controller_.Tick();
            ++inputSequence_;
            auto decoded = jsonl_ ? DecodeJsonLine(input.line, live_ ? RequestProfile::Live : RequestProfile::Offline)
                                  : DecodeReplLine(input.line);
            if (decoded.error && decoded.request.id.empty()) {
                if (!Issue(decoded.error)) return OutputLost();
                continue;
            }
            if (!jsonl_ && decoded.request.method.empty()) continue;
            const auto requestId = decoded.request.id;
            const auto reply = decoded.error ? Reply{{}, {}, decoded.error, false}
                                             : controller_.Dispatch(std::move(decoded.request), !jsonl_);
            const bool sent = Emit("response", {{"requestId", V::makeString(requestId)},
                {"phase", V::makeString("completed")}, {"effectPhase", V::makeString(reply.shutdown || reply.observed ? "observed" : "not-applicable")},
                {"result", reply.result}, {"error", FaultJson(reply.error)}},
                reply.error ? std::string("error: ") + reply.error.message : reply.text);
            if (!sent) return OutputLost();
            if (reply.shutdown && !BeginClose("shutdown", 0)) return OutputLost();
        }
    }

    bool jsonl_;
    bool live_;
    bool closing_ = false;
    const char* closeReason_ = "shutdown";
    int closeCode_ = 0;
    Fault closeError_;
    std::string id_;
    std::uint64_t sequence_ = 0;
    std::uint64_t inputSequence_ = 0;
    Transport transport_;
    Controller controller_; // 先析构来源并join，再销毁Transport；通知本身亦使用弱引用。
};

int RunSession(const Args& args) {
    const auto input = args.get(L"--input", L"repl");
    const auto output = args.get(L"--output", L"text");
    const bool jsonl = input == L"jsonl" && output == L"jsonl";
    if (!jsonl && (input != L"repl" || output != L"text"))
        throw std::invalid_argument("supported combinations are repl/text and jsonl/jsonl");
    const bool live = args.get(L"--backend", L"offline") == L"r3";
    const auto sourceRules = args.get(L"--source-rules");
    if (args.has(L"--source-rules") && (live || sourceRules.empty()))
        throw std::invalid_argument("--source-rules requires a file and the offline backend");
    return Session(jsonl, live, sourceRules).Run();
}
} // namespace

void RegisterCommands() {
    addFamily(L"analyze", L"BehaviorAnalysis projects, passive sources and bounded memory observation.");
    RegisterMemoryWatch();
    RegisterDirtyMemoryCommand();
    RegisterMemorySnapshotCommands();
    RegisterImageMemoryIntegrityCommand();
    RegisterImageProcessScanCommand();
    RegisterFileArtifactCommands();
    RegisterScreenshotCommands();
    RegisterBreakpointCommand();
    RegisterApplicationExceptionCommand();
    RegisterProcessGroupCommand();
    RegisterExecutionGroupCommand();
    RegisterApiMonitorEvidenceCommands();
    RegisterAttachedApiCaptureCommand();
    RegisterApiRuleReplayCommand();
    RegisterNetworkCaptureCommand();
    RegisterNativeExecutionCommands();
    RegisterNativeSectionMapCommands();
    RegisterKernelThreadNotifyCommands(); // 独立只观察v3线程来源，不进入Handoff授权。
    RegisterKernelObjectHandleCommands(); // 原对象完成事实只观察，不把访问能力冒迁移。
    RegisterPrivateExecutionCandidateCommand(); // AAIM1只读候选目录，不改变执行组或native owner。
    Command capabilities;
    capabilities.path = L"analyze capabilities";
    capabilities.syntax = L"KswordCLI.exe analyze capabilities [--json] [--backend offline|r3]";
    capabilities.summary = L"Report the methods and limits of the selected controller.";
    capabilities.options = L"Optional: --json, --backend offline|r3. Defaults to offline.";
    capabilities.notes = L"Queries the CLI implementation. Does not open a project or start capture.";
    capabilities.run = [](const Args& args) -> Result {
        const bool live = args.get(L"--backend", L"offline") == L"r3";
        const auto data = Controller::Capabilities(live);
        return {0, Json{Wide(Ksword::Evidence::WriteJson(data)),
            Wide(Controller::CapabilitiesText(live))}, {}};
    };
    capabilities.supportsR3 = true;
    capabilities.defaultBackend = L"offline";
    addCommand(std::move(capabilities));

    Command session;
    session.path = L"analyze session";
    session.syntax = L"KswordCLI.exe analyze session [--input repl|jsonl --output text|jsonl] [--backend offline|r3] [--source-rules PATH]";
    session.summary = L"Keep one project controller alive. R3 supports ETW, authorized archive following and worker-owned API launch/attach/cooperative sessions.";
    session.options = L"Default: --input repl --output text --backend offline. JSONL requires UTF-8 byte streams. Optional --source-rules selects a converted local package only for offline ETW rule-history. Other views keep published defaults.";
    session.notes = L"JSONL requires LF or CRLF. Use help in the REPL and quit to close. EOF also closes the controller.";
    session.notes += L" R3 session.api.open (REPL open-api) accepts apiCapture.mode launch|attach|cooperative and confirm:true. Query session.query/status for concise actual Ready/Held, strong root identity, errors, stdio and cleanup, then session.stop/stop, wait workerCompleted, session.close/close. Target input uses session.target.input/target-input; protocol stdin is never read as target bytes. Explicit details=targets|output paginates targetAfter/targetLimit or outputAfter/outputLimit. details=snapshot, snapshot=startup|launch|cleanup|transfers|ready|control|checkpoint and snapshotOffset/snapshotBytes reads a frozen exact JSON snapshot; continue with its snapshotRevision. final resultOffset/resultBytes returns exact terminal UTF-8 JSON bytes encoded as base64. Default status does not include output or full Handoff bodies. Use current session id/epoch and expected.stateRevision for control. The single API worker borrows the open writer; project operations remain busy until it completes. EOF requests stop and keeps actual worker cleanup/ticks alive; a physically closed stdin cannot issue further queries. Ctrl+Break is an explicit cleanup retry signal.";
    session.notes += L" details=held paginates current worker-published native Held owners via heldAfter/heldLimit. details=control-ticket plus the exact backendInstanceId returns that owner's complete existing SessionToken, without reading Handoff history. A single ticket above 128KiB uses only its own snapshot=control-ticket byte chunks with the same backendInstanceId. snapshotRead preserves each active frozen revision until continuation finishes, independently of worker updates; it also allows recovery after a lost reply. These status values do not establish archive commit, and existing action/epoch/event/revision checks remain authoritative.";
    session.runStreaming = RunSession;
    session.supportsR3 = true;
    session.defaultBackend = L"offline";
    addCommand(std::move(session));
}

} // namespace ks::cli::behavior_analysis
