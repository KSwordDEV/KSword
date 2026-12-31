#include "ApplicationExceptionCommand.h"
#include "NativeExecutionJournal.h"
#include "Transport.h"
#include "../Project/ProjectStorage.h"
#include "../../CommandRegistry.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <iostream>
#include <set>
#include <stdexcept>
#include <utility>

namespace ks::cli::behavior_analysis {
namespace {
namespace p = Ksword::BehaviorAnalysis;
namespace n = control;
using V = JsonValue;
V Text(std::string_view value) { return V::makeString(std::string(value)); }
V Count(std::uint64_t value) { return Text(std::to_string(value)); }
V Event(const n::NativeEventKey& key) {
    return V::makeObject({{"backendInstanceId", Text(key.backendInstanceId)}, {"serial", Count(key.serial)}});
}
V Key(const n::NativeExceptionRecordKey& key) {
    return V::makeObject({{"event", Event(key.event)}, {"sequence", Count(key.sequence)},
        {"kind", Text(key.kind == n::NativeExceptionRecordKind::Observation ? "observation" : "continuation")}});
}
V Control(const n::NativeControlResult& state) {
    V pending;
    if (state.pending) {
        const auto& event = *state.pending;
        pending = V::makeObject({{"event", Event(event.event)}, {"pid", V::makeUInt(event.pid)},
            {"tid", V::makeUInt(event.tid)}, {"eventCode", V::makeUInt(event.eventCode)},
            {"exceptionCode", event.exceptionCode ? Count(*event.exceptionCode) : V{}},
            {"threadCreationFileTime", event.exceptionThreadCreationTime ? Count(*event.exceptionThreadCreationTime) : V{}},
            {"ledgerOwned", V::makeBool(event.ledgerOwned)},
            {"continuationIndeterminate", V::makeBool(event.continuationIndeterminate)}});
    }
    return V::makeObject({{"pid", V::makeUInt(state.pid)}, {"creationFileTime", Count(state.processCreationTime)},
        {"attached", V::makeBool(state.attached)}, {"clean", V::makeBool(state.clean)},
        {"stage", Text(state.stage)}, {"win32Error", V::makeUInt(state.win32Error)},
        {"recoveryRequired", V::makeBool(state.status == n::NativeControlStatus::RecoveryRequired)},
        {"stopReasonNone", V::makeBool(state.stopReason == n::NativeStopReason::None)},
        {"hasUserStop", V::makeBool(state.responsibility.has_value() || state.group.has_value())},
        {"observationOnly", V::makeBool(state.breakpoint && state.breakpoint->observationOnly)},
        {"armed", V::makeBool(state.breakpoint && state.breakpoint->state == n::NativeBreakpointState::Armed)},
        {"pendingEvent", std::move(pending)}});
}

// This consumer owns one normal project writer. All transactions, strict reads and
// ordered ACKs remain in NativeExceptionArchive; this adapter only records the
// real boundary immediately before that archive calls the original owner ACK.
class Journal final {
public:
    p::ProjectResult Open(const std::wstring& path) {
        archive_.Initialize();
        if (const auto result = project_.Open(path, p::ProjectAccess::ReadWrite); !result) return result;
        if (const auto result = project_.FreezeLocalSamplingEnvironment(); !result) return result;
        p::SampleInfo sample;
        const auto revision = project_.Info()->revisionId;
        if (const auto result = project_.CreateSample("Application exception observation", sample, revision,
            project_.FrozenSamplingEnvironment()); !result) return result;
        sample_ = sample.sampleId; // A new sample never reuses an earlier run's evidence.
        return {};
    }
    const std::string& Sample() const { return sample_; }
    const std::string& Project() const { return project_.Info()->projectId; }
    V Describe() const { return archive_.Describe(); }
    bool Ready() const { return archive_.ReadyToRelease(); }

    template<class Emit>
    bool Drain(n::NativeDebugOwner& owner, Emit&& emit, bool retry, bool retired) {
        struct Adapter {
            Journal& journal;
            n::NativeDebugOwner& owner;
            Emit& emit;
            auto ReadExceptionRecords() { return owner.ReadExceptionRecords(); }
            auto ReadExceptionCoverage() { return owner.ReadExceptionCoverage(); }
            auto ReadStackInstructionRecords() { return owner.ReadStackInstructionRecords(); }
            auto ReadStackInstructionCoverage() { return owner.ReadStackInstructionCoverage(); }
            auto ReadImageLoadSource() { return owner.ReadImageLoadSource(); }
            bool AcknowledgeStackInstructionRecord(const n::OwnerIdentity& id, const n::NativeStackInstructionRecordKey& key) {
                return owner.AcknowledgeStackInstructionRecord(id, key);
            }
            bool AcknowledgeExceptionRecord(const n::OwnerIdentity& id, const n::NativeExceptionRecordKey& key) {
                if (key.kind == n::NativeExceptionRecordKind::Observation) {
                    const auto state = owner.Query(); // The original event must still be pending BEFORE ACK.
                    const auto& event = state.pending;
                    if (!state.attached || state.clean || !state.breakpoint || !state.breakpoint->observationOnly ||
                        state.responsibility || state.group || !event || event->event != key.event ||
                        event->eventCode != EXCEPTION_DEBUG_EVENT || event->ledgerOwned ||
                        event->continuationIndeterminate || !event->exceptionThreadCreationTime ||
                         state.stopReason != n::NativeStopReason::None ||
                         state.status != n::NativeControlStatus::Accepted || state.win32Error != ERROR_IO_PENDING ||
                        std::string_view(state.stage) != "application-exception-archive-pending")
                        return false;
                    const auto written = journal.archive_.Describe();
                    bool verified = false;
                    const auto* archived = written.find("archived");
                    const auto* flushed = written.find("flushed");
                    const auto* ordinal = written.find("ordinal");
                    const auto* sha = written.find("sha256");
                    if (!archived || !archived->tryGetBool(verified) || !verified || !flushed ||
                        flushed->type() == Ksword::Evidence::JsonType::Null || !ordinal || !sha) return false;
                    LARGE_INTEGER qpc{}, frequency{};
                    const bool clock = QueryPerformanceCounter(&qpc) && QueryPerformanceFrequency(&frequency) &&
                        qpc.QuadPart > 0 && frequency.QuadPart > 0;
                    // Prepare all allocating evidence before the ACK can release the actual event.
                    auto checkpoint = V::makeObject({{"kind", Text("application-exception-pre-ack-v1")},
                        {"projectId", Text(journal.Project())}, {"sampleId", Text(id.sampleId)},
                        {"sessionId", Text(id.sessionId)}, {"epoch", Text(id.epoch)}, {"key", Key(key)},
                        {"control", Control(state)}, {"ordinal", *ordinal}, {"sha256", *sha},
                        {"flushed", *flushed}, {"strictVerified", V::makeBool(true)},
                        {"ackCalled", V::makeBool(false)},
                        {"qpc", clock ? Count(static_cast<std::uint64_t>(qpc.QuadPart)) : V{}},
                        {"qpcFrequency", clock ? Count(static_cast<std::uint64_t>(frequency.QuadPart)) : V{}}});
                    // Output failure does not turn off the original flush/strict/ACK cleanup path.
                     (void)emit("pre-ack", {}, std::move(checkpoint));
                }
                // bool certifies queue ACK only. Continue success is read from its own original record.
                return owner.AcknowledgeExceptionRecord(id, key);
            }
        } adapter{*this, owner, emit};
        return archive_.Drain(&project_, sample_, ordinal_, previous_, adapter, retry, retired);
    }
private:
    p::ProjectDocument project_;
    std::string sample_;
    std::uint64_t ordinal_ = 1;
    std::optional<std::uint64_t> previous_ = 0;
    Ksword::Evidence::NativeExceptionArchive archive_;
};

class Session final {
public:
    Session(Journal& journal, n::OwnerIdentity id) : journal_(journal), id_(std::move(id)), owner_(id_) {}
    int Run(n::NativeBreakpointRequest request) {
        if (const auto fault = transport_.Start(true)) { std::cerr << fault.message << '\n'; return fault.code; }
        try {
            const auto accepted = owner_.ArmBreakpoint(request);
            (void)Emit("hello", {}, Snapshot(accepted));
            if (accepted.status == n::NativeControlStatus::Rejected) { failed_ = true; closing_ = true; }
        } catch (...) { failed_ = true; closing_ = true; }
        for (;;) {
            try {
                const auto state = owner_.Query();
                auto emit = [this](std::string_view type, std::string_view requestId, V result) {
                    return Emit(type, requestId, std::move(result));
                };
                // No raw queue ACK exists elsewhere in this consumer. The frozen
                // original transaction survives write/strict/ACK failure for explicit retry.
                const bool retired = state.clean && !state.attached;
                bool archived = journal_.Drain(owner_, emit, std::exchange(retry_, false), retired);
                if (!archived) failed_ = true;
                if (closing_ && archived && !closeAttempted_) {
                    closeAttempted_ = true; // One Close; the Owner retains and settles its own original event.
                    const auto first = owner_.Close();
                    // Preserve the direct return separately from any later Query.
                    firstClose_ = V::makeObject({
                        {"closed", V::makeBool(first.status == n::NativeControlStatus::Closed)},
                        {"pending", V::makeBool(first.status == n::NativeControlStatus::ClosePending)},
                        {"control", Control(first)}});
                }
                const auto current = owner_.Query();
                if (current.status == n::NativeControlStatus::RecoveryRequired) failed_ = true;
                if (closing_ && current.clean && !current.attached && !retired) {
                    // Close may retire the owner in this iteration. Archive its final
                    // coverage and image-load journal before releasing the writer.
                    archived = journal_.Drain(owner_, emit, false, true);
                    if (!archived) failed_ = true;
                }
                if (closing_ && archived && current.clean && !current.attached && journal_.Ready()) {
                    (void)Emit("summary", shutdownId_, Snapshot(current, true));
                    const bool delivered = transport_.Finish();
                    return delivered && outputOk_ ? (failed_ ? 6 : 0) : 3;
                }
                const auto input = transport_.Next(true);
                if (input.kind == InputKind::Tick) continue;
                if (input.kind != InputKind::Line) {
                    closing_ = true;
                    if (input.kind != InputKind::Eof) failed_ = true;
                    // EOF/output loss never discards an unarchived event or destroys its writer.
                    if (!archived) Sleep(100);
                    continue;
                }
                const auto decoded = DecodeJsonLine(input.line, RequestProfile::Live);
                const auto& cmd = decoded.request;
                if (decoded.error) { (void)Emit("error", cmd.id, FaultJson(decoded.error)); continue; }
                const auto* fields = cmd.params.asObject();
                if (!cmd.session || cmd.session->id != id_.sessionId || cmd.session->epoch != id_.epoch ||
                    cmd.expected || !fields || !fields->empty()) {
                    (void)Emit("error", cmd.id, FaultJson({"invalid-params", "Use the original session and empty params; no stop token"}));
                    continue;
                }
                if (cmd.method == "control.status") {
                    (void)Emit("response", cmd.id, Snapshot(current));
                } else if (cmd.method == "archive.retry") {
                    if (retryIds_.insert(cmd.id).second) retry_ = true;
                    (void)Emit("response", cmd.id, Snapshot(current));
                } else if (cmd.method == "controller.shutdown") {
                    closing_ = true;
                    if (shutdownId_.empty()) shutdownId_ = cmd.id;
                    (void)Emit("response", cmd.id, V::makeObject({{"shutdown", V::makeBool(true)},
                        {"closePending", V::makeBool(true)}}));
                } else {
                    (void)Emit("error", cmd.id, FaultJson({"unsupported-method", "Use control.status, archive.retry or controller.shutdown"}));
                }
            } catch (...) {
                failed_ = true;
                closing_ = true;
                // Keep the exact owner and writer. No alternate Continue, detach or target termination.
                Sleep(100);
            }
        }
    }
private:
    V Snapshot(const n::NativeControlResult& state, bool terminal = false) const {
        return V::makeObject({{"projectId", Text(journal_.Project())}, {"sampleId", Text(journal_.Sample())},
            {"archiveApplicationExceptionsBeforeContinue", V::makeBool(true)}, {"control", Control(state)},
            {"exceptionArchive", journal_.Describe()}, {"closePending", V::makeBool(closing_ && !terminal)},
            {"closeRequested", V::makeBool(closing_)}, {"firstClose", firstClose_},
            {"archiveRetryRequests", Count(retryIds_.size())},
            {"incomplete", V::makeBool(failed_)}});
    }
    bool Emit(std::string_view type, std::string_view requestId, V result) {
        auto frame = V::makeObject({{"schemaVersion", V::makeUInt(1)}, {"type", Text(type)},
            {"session", V::makeObject({{"id", Text(id_.sessionId)}, {"epoch", Text(id_.epoch)}})},
            {"streamSequence", Count(sequence_ + 1)}, {"requestId", requestId.empty() ? V{} : Text(requestId)},
            {"result", std::move(result)}});
        const bool sent = transport_.Send(Ksword::Evidence::WriteJson(frame) + '\n');
        if (sent) ++sequence_; else { outputOk_ = false; closing_ = true; }
        return sent;
    }
    Journal& journal_; // Caller destroys this only after the original owner has really settled.
    n::OwnerIdentity id_;
    Transport transport_;
    n::NativeDebugOwner owner_;
    std::uint64_t sequence_ = 0;
    bool closing_ = false, closeAttempted_ = false, retry_ = false, failed_ = false, outputOk_ = true;
    V firstClose_; // null until Close actually returns, including exceptional failures.
    std::string shutdownId_;
    std::set<std::string> retryIds_;
};

int Run(const Args& args) {
    static const std::set<std::wstring> allowed{L"--pid", L"--creation-filetime", L"--project", L"--confirm",
        L"--disposition", L"--input", L"--archive-before-continue", L"--backend"};
    for (const auto& [name, value] : args.values) {
        (void)value;
        if (!allowed.contains(name)) throw std::invalid_argument("Unsupported application exception observer option");
    }
    if (!args.tail.empty() || !args.has(L"--confirm") || !args.has(L"--archive-before-continue") ||
        args.get(L"--disposition") != L"resume-detach" || args.get(L"--input") != L"jsonl" ||
        args.get(L"--backend", L"r3") != L"r3")
        throw std::invalid_argument("Require explicit application exception archival, resume-detach and JSONL");
    n::NativeBreakpointRequest request;
    request.target.pid = args.u32(L"--pid");
    request.target.processCreationTime = args.integer(L"--creation-filetime");
    if (!request.target.pid || !request.target.processCreationTime)
        throw std::invalid_argument("Require a nonzero PID and original process creation FILETIME");
    request.target.explicitlyAuthorized = true;
    request.target.disposition = n::NativeTargetDisposition::ResumeAndDetach;
    request.explicitImageAttachment = true;
    request.observationOnly = true;
    request.archiveApplicationExceptionsBeforeContinue = true; // Coordinator-owned Owner opt-in contract.
    Journal journal;
    if (const auto result = journal.Open(args.require(L"--project")); !result) {
        std::cerr << p::ProjectErrorName(result.error) << ": " << result.detail << " (" << result.nativeError << ")\n";
        return 3;
    }
    n::OwnerIdentity id;
    id.sampleId = journal.Sample();
    if (!p::ProjectStorage::NewId(id.sessionId) || !p::ProjectStorage::NewId(id.epoch) ||
        !p::ProjectStorage::NewId(id.backendInstanceId) || !p::ProjectStorage::NewId(request.target.requestId)) return 3;
    return Session(journal, std::move(id)).Run(std::move(request));
}
} // namespace

void RegisterApplicationExceptionCommand() {
    Command command;
    command.path = L"analyze exception session";
    command.syntax = L"KswordCLI.exe analyze exception session --pid PID --creation-filetime N --project PATH --archive-before-continue --confirm --disposition resume-detach --input jsonl";
    command.summary = L"Archive original application exceptions before returning them to the application.";
    command.options = L"Explicit R3 observation-only attachment. Creates one new sample in the existing writable project. No breakpoint, selected thread, cold boundary, user handled disposition or Step. NativeExceptionArchive flushes and strictly reads each observation before the original exact ACK; the owner then continues with DBG_EXCEPTION_NOT_HANDLED. pre-ack frames identify the actual pending event and verified segment immediately before ACK. ACK is not a Continue-success receipt; the same event's continuation and final coverage are authoritative.";
    command.notes = L"JSONL requires the original session id/epoch and empty params. Methods: control.status, archive.retry (explicit recovery only), controller.shutdown. Shutdown and EOF retain an unarchived original event and writer; failed writes are not silently retried. The shutdown response acknowledges the request. firstClose retains the actual first owner Close result and archiveRetryRequests counts distinct explicit retry requests. The summary clears closePending only after native cleanup and archive release are both confirmed. This observes application exception facts; it does not prove stack exhaustion, memory corruption or mitigation attacks.";
    command.runStreaming = Run;
    addCommand(std::move(command));
}
} // namespace ks::cli::behavior_analysis
