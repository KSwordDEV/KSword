#include "NativeStackSlotContentBehavior.h"
#include "StackBehaviorAnalysis.h"

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using V = Evidence::JsonValue;
using Rules::Truth;
V Text(std::string_view value) { return V::makeString(std::string(value)); }
V Number(std::uint64_t value) { return V::makeU64Text(value, Evidence::U64Format::Decimal); }
V OptionalNumber(const std::optional<std::uint64_t>& value) { return value ? Number(*value) : V::makeNull(); }
V Event(const n::NativeEventKey& event) {
    return V::makeObject({{"backendInstanceId", Text(event.backendInstanceId)}, {"serial", Number(event.serial)}});
}
std::string_view TruthId(Truth value) {
    return value == Truth::True ? "true" : value == Truth::False ? "false" : "unknown";
}
const n::NativeStackSlotComparison* Slot(const StackSlotContentEvidence& e) {
    return e.observation && e.index && *e.index < e.observation->slots.size() ?
        &e.observation->slots[*e.index] : nullptr;
}
// 按原槽索引取本次捕获，名称与检测阶段枚举分开；缺失不借用其它槽。
const n::NativeStackOperandReadPhase* SlotReadPhase(const std::shared_ptr<const n::NativeStackSlotReads>& reads,
    const std::optional<std::size_t>& index) {
    return reads && index && *index < reads->slots.size() ? &reads->slots[*index] : nullptr;
}
bool Complete(const n::NativeStackOperandReadPhase* phase, const n::NativeEventKey& event, std::uint64_t address) {
    if (!phase || phase->event != event || phase->clockDomain != event.backendInstanceId || phase->count != 1) return false;
    const auto& read = phase->reads[0];
    return read.attempted && read.succeeded && !read.nativeError && read.transferredBytes == 8 &&
        read.memory.complete && read.memory.count == 8 && read.memory.address == address && read.memory.event == event;
}
std::string Bytes(const n::NativeStackOperandReadPhase& phase) {
    constexpr char digits[] = "0123456789abcdef";
    std::string text;
    for (const auto byte : phase.reads[0].memory.bytes) { text.push_back(digits[byte >> 4]); text.push_back(digits[byte & 15]); }
    return text;
}
V Capture(const std::shared_ptr<const n::NativeStackSlotReads>& capture, const std::optional<std::size_t>& index) {
    if (!capture) return V::makeNull();
    const auto& status = capture->status;
    V read = V::makeNull();
    if (const auto* phase = SlotReadPhase(capture, index)) {
        Evidence::JsonArray reads;
        for (std::size_t i = 0; i < phase->count && i < phase->reads.size(); ++i) {
            const auto& r = phase->reads[i];
            reads.push_back(V::makeObject({{"address", Number(r.memory.address)}, {"attempted", V::makeBool(r.attempted)},
                {"succeeded", V::makeBool(r.succeeded)}, {"nativeError", Number(r.nativeError)},
                {"transferredBytes", Number(r.transferredBytes)}, {"memoryComplete", V::makeBool(r.memory.complete)},
                {"memoryCount", Number(r.memory.count)}, {"clockState", Number(static_cast<unsigned>(r.clockState))},
                {"beginQpc", OptionalNumber(r.beginQpc)}, {"endQpc", OptionalNumber(r.endQpc)},
                {"qpcFrequency", OptionalNumber(r.qpcFrequency)}}));
        }
        read = V::makeObject({{"event", Event(phase->event)}, {"clockDomain", Text(phase->clockDomain)},
            {"count", Number(phase->count)}, {"reads", V::makeArray(std::move(reads))}});
    }
    return V::makeObject({{"gap", Number(static_cast<unsigned>(status.gap))}, {"nativeError", Number(status.nativeError)},
        // The original raw slot codec deliberately does not persist this borrowed
        // live diagnostic pointer. Analysis must use only replayable evidence:
        // keep stage unavailable in both the writer and strict reconstruction.
        {"stage", Text("")}, {"address", Number(status.address)},
        {"requestedBytes", Number(status.requestedBytes)}, {"transferredBytes", Number(status.transferredBytes)},
        {"capturedSlots", Number(capture->slots.size())}, {"slotRead", std::move(read)}});
}
bool Bound(const n::OwnerIdentity& owner, const n::NativeEventKey& event, const n::NativeStackFactResult& facts) {
    if (!facts.evidence) return false;
    const auto& pre = facts.evidence->pre; const auto& post = facts.evidence->post;
    const auto& a = pre.frozen; const auto& b = post.frozen;
    return a.owner == owner && b.owner == owner && b.event == event && event.backendInstanceId == owner.backendInstanceId &&
        a.event.backendInstanceId == event.backendInstanceId && a.event.serial && a.event.serial < event.serial &&
        a.thread == b.thread && a.pid == b.pid && a.tid == b.tid &&
        a.processCreationTime == b.processCreationTime && a.threadCreationTime == b.threadCreationTime &&
        pre.request.release.owner == owner && pre.request.release.event == a.event &&
        post.completion.observedEvent == event && post.completion.request == pre.request;
}
} // namespace

void AnalyzeNativeStackSlotContent(const StackBehaviorEvidence& e, StackBehaviorAnalysis& a) {
    if (!e.slotContent) return;
    const auto& content = *e.slotContent;
    const auto* slot = Slot(content);
    if (content.observation && content.observation->gap != n::NativeStackGap::None)
        a.gaps.push_back("slot-observation-gap/" + std::to_string(static_cast<unsigned>(content.observation->gap)));
    if (content.factGap != n::NativeStackGap::None)
        a.gaps.push_back("native-instruction-fact-gap/" + std::to_string(static_cast<unsigned>(content.factGap)));
    if (!a.strongIdentity || !e.sourceEventObserved || !content.sourceBound || !slot || !content.bytesComparable) {
        a.gaps.emplace_back("slot-endpoint-bytes-or-source-unavailable");
        return; // Missing bytes, cancellation and capture failures never turn into False.
    }
    // An endpoint fact does not require ISA write semantics or a surviving frame.
    // An original gap stays visible; it cannot erase a verified byte difference.
    a.savedAddressContentChanged = content.before != content.after ? Truth::True : Truth::False;
    if (a.savedAddressContentChanged == Truth::True)
        a.findings.push_back({StackFindingKind::SavedAddressContentChanged, "ks.stack.saved-address-content.v1",
            "dispatch-post-endpoint-bytes-differ", Truth::True});
    if (slot->lifetimeCertified) {
        a.returnSlotContentChanged = a.savedAddressContentChanged;
        if (a.returnSlotContentChanged == Truth::True)
            a.findings.push_back({StackFindingKind::ReturnSlotContentChanged, "ks.stack.return-slot-content.v1",
                "endpoint-bytes-differ-in-original-certified-call-slot", Truth::True});
    } else a.gaps.emplace_back("call-address-historical-or-lifetime-unproven");
}

V NativeStackSlotContentBehaviorDocument(const StackSlotContentEvidence& e, const StackBehaviorAnalysis& a) {
    const auto& observation = *e.observation; // Only the adapter installs this optional evidence.
    const auto* slot = Slot(e);
    V call = V::makeNull();
    if (slot) {
        const auto& key = slot->call.key;
        call = V::makeObject({{"completedEvent", Event(key.callCompletedEvent)}, {"stackInstanceId", Text(key.stackInstanceId)},
            {"recordedRegionVersion", Text(key.regionVersion)}, {"slotAddress", Number(key.slotAddress)},
            {"slotBytes", Number(slot->call.initialSlotBytes.size())}});
    }
    return V::makeObject({{"kind", Text("native-stack-slot-content-behavior-v1")},
        {"slotIndex", e.index ? Number(*e.index) : V::makeNull()}, {"totalSlots", Number(observation.slots.size())},
        {"call", std::move(call)}, {"dispatchEvent", Event(e.dispatchEvent)}, {"postEvent", Event(e.postEvent)},
        {"sourceBound", V::makeBool(e.sourceBound)}, {"bytesComparable", V::makeBool(e.bytesComparable)},
        {"before", e.before.empty() ? V::makeNull() : Text(e.before)}, {"after", e.after.empty() ? V::makeNull() : Text(e.after)},
        {"savedAddressContentChanged", Text(TruthId(a.savedAddressContentChanged))},
        {"returnSlotContentChanged", Text(TruthId(a.returnSlotContentChanged))},
        {"lifetimeCertified", slot ? V::makeBool(slot->lifetimeCertified) : V::makeNull()},
        {"addressRole", Text(!slot ? "no-slot" : slot->lifetimeCertified ? "certified-return-slot" : "historical-call-address")},
        {"prepareDispatchEqual", slot ? V::makeBool(slot->prepareDispatchEqual) : V::makeNull()},
        {"reportedContentChanged", slot ? V::makeBool(slot->contentChanged) : V::makeNull()},
        {"originalWindowCertified", V::makeBool(observation.originalWindowCertified)},
        {"fullLedgerCaptured", V::makeBool(observation.fullLedgerCaptured)},
        {"historyOnlyAtEntry", V::makeBool(observation.historyOnlyAtEntry)},
        {"historyOnlyAfter", V::makeBool(observation.historyOnlyAfter)},
        {"observationGap", Number(static_cast<unsigned>(observation.gap))}, {"factGap", Number(static_cast<unsigned>(e.factGap))},
        {"prepareCapture", Capture(observation.prepare, e.index)}, {"dispatchCapture", Capture(observation.dispatch, e.index)},
        {"postCapture", Capture(observation.after, e.index)},
        {"interveningWriteObserved", V::makeNull()}, {"writerAttributed", V::makeNull()},
        {"maliciousnessDetermined", V::makeNull()}, {"osMappingGenerationVerified", V::makeNull()},
        {"noInterveningWriteProven", V::makeNull()}});
}

void AppendNativeStackSlotContentBehaviors(const n::OwnerIdentity& owner, const n::NativeEventKey& event,
    const n::NativeStackFactResult& facts, const StackBehaviorRuleDatabase* database, std::size_t workLimit,
    Evidence::JsonArray& documents) {
    if (!facts.slotObservation) return; // No revision/profile guess for old captures.
    const auto& observation = *facts.slotObservation;
    const bool bound = Bound(owner, event, facts);
    const auto append = [&](std::optional<std::size_t> index) {
        StackBehaviorEvidence e;
        e.source = "native-owner-slot-dispatch-post";
        e.identity.backendInstanceId = event.backendInstanceId; e.identity.eventSerial = event.serial;
        if (bound) {
            const auto& at = facts.evidence->post.frozen;
            e.identity = {event.backendInstanceId, event.serial, at.thread.processInstanceId,
                at.pid, at.tid, at.processCreationTime, at.threadCreationTime};
        }
        e.sourceEventObserved = bound; // Endpoint observations, independent of instructionCompleted.
        StackSlotContentEvidence content;
        content.observation = facts.slotObservation; content.index = index; content.factGap = facts.gap;
        content.sourceBound = bound && observation.revision == 1;
        content.postEvent = event;
        if (facts.evidence) content.dispatchEvent = facts.evidence->pre.frozen.event;
        const auto* slot = Slot(content);
        if (slot && bound) {
            const auto* before = SlotReadPhase(observation.dispatch, index);
            const auto* after = SlotReadPhase(observation.after, index);
            const auto& key = slot->call.key;
            content.sourceBound = content.sourceBound && key.owner == owner && key.thread == facts.evidence->post.frozen.thread &&
                key.callCompletedEvent.backendInstanceId == event.backendInstanceId && key.callCompletedEvent.serial &&
                key.callCompletedEvent.serial <= content.dispatchEvent.serial;
            const bool beforeComplete = Complete(before, content.dispatchEvent, key.slotAddress);
            const bool afterComplete = Complete(after, event, key.slotAddress);
            if (beforeComplete) content.before = Bytes(*before);
            if (afterComplete) content.after = Bytes(*after);
            content.bytesComparable = content.sourceBound && slot->bytesComparable && beforeComplete && afterComplete;
        }
        e.slotContent = std::move(content);
        auto analysis = AnalyzeStackBehavior(e); // Same production classifier and shared rule expression engine.
        documents.push_back(StackBehaviorDocument(e, analysis, database, workLimit));
    };
    for (std::size_t i = 0; i < observation.slots.size(); ++i) append(i);
    if (observation.slots.empty()) append(std::nullopt); // Empty ledger is distinct from a missing/failed observation.
}
} // namespace Ksword::BehaviorAnalysis::Detection
