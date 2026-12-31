#include "NativeStackInstructionProjection.h"
#include "NativeStackSlotObservationProjection.h"
#include "NativeStackStringProjection.h"
#include "NativeStackInstructionEffectsProjection.h"
#include "NativeStackXmmProjection.h"

#include <stdexcept>

namespace Ksword::Evidence {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using V = JsonValue;
V Text(std::string_view value) { return V::makeString(std::string(value)); }
V Number(std::uint64_t value) { return V::makeU64Text(value, U64Format::Decimal); }
template<class T> V OptionalNumber(const std::optional<T>& value)
{
    return value ? Number(*value) : V::makeNull();
}
V Event(const n::NativeEventKey& event)
{
    return V::makeObject({{"backendInstanceId", Text(event.backendInstanceId)}, {"serial", Number(event.serial)}});
}
V OptionalEvent(const std::optional<n::NativeEventKey>& event) { return event ? Event(*event) : V::makeNull(); }
V Owner(const n::OwnerIdentity& owner)
{
    return V::makeObject({{"sampleId", Text(owner.sampleId)}, {"sessionId", Text(owner.sessionId)},
        {"epoch", Text(owner.epoch)}, {"backendInstanceId", Text(owner.backendInstanceId)}});
}
V Thread(const n::ThreadIdentity& thread)
{
    return V::makeObject({{"threadId", Text(thread.threadId)}, {"processInstanceId", Text(thread.processInstanceId)}});
}
V Request(const n::NativeStepRequest& request)
{
    const auto& r = request.release;
    return V::makeObject({{"release", V::makeObject({{"owner", Owner(r.owner)}, {"groupId", Text(r.groupId)},
        {"stopId", Text(r.stopId)}, {"event", Event(r.event)}, {"requestId", Text(r.requestId)},
        {"expectedStateRevision", Number(r.expectedStateRevision)}})},
        {"thread", Thread(request.thread)}, {"tid", Number(request.tid)},
        {"threadCreationTime", Number(request.threadCreationTime)}, {"mode", Number(static_cast<unsigned>(request.mode))}});
}
template<std::size_t N> V Bytes(const std::array<std::uint8_t, N>& bytes, std::size_t count)
{
    if (count > bytes.size()) throw std::invalid_argument("stack-fact-byte-count");
    constexpr char Hex[] = "0123456789abcdef";
    std::string text;
    text.reserve(count * 2);
    for (std::size_t i = 0; i < count; ++i) {
        text.push_back(Hex[bytes[i] >> 4]);
        text.push_back(Hex[bytes[i] & 15]);
    }
    return Text(text);
}
V Region(const n::NativeStackRegionFacts& s)
{
    return V::makeObject({{"stackInstanceId", Text(s.stackInstanceId)}, {"mappingLifetimeId", Text(s.mappingLifetimeId)},
        {"regionVersion", Text(s.regionVersion)}, {"lifetimeSource", Text(s.lifetimeSource)},
        {"lifetimeRecordId", Text(s.lifetimeRecordId)}, {"capturedEvent", Event(s.capturedEvent)},
        {"lifetimeVerified", V::makeBool(s.lifetimeVerified)}, {"continuousFromEvent", OptionalEvent(s.continuousFromEvent)},
        {"allocationBase", Number(s.allocationBase)}, {"regionBase", Number(s.regionBase)}, {"regionBytes", Number(s.regionBytes)},
        {"stackLimit", Number(s.stackLimit)}, {"stackBase", Number(s.stackBase)},
        {"memoryState", Number(s.memoryState)}, {"memoryType", Number(s.memoryType)}, {"protection", Number(s.protection)}});
}
V VectorMemory(const std::vector<n::NativeStackMemoryBytes>& blocks)
{
    JsonArray values;
    for (const auto& m : blocks) values.push_back(V::makeObject({{"event", Event(m.event)}, {"address", Number(m.address)},
        {"bytes", Bytes(m.bytes, m.count)}, {"count", Number(m.count)}, {"complete", V::makeBool(m.complete)}}));
    return V::makeArray(std::move(values));
}
V VectorReads(const std::vector<n::NativeStackOperandReadPhase>& phases);
V Frozen(const n::NativeStackFrozenFacts& facts, bool version2)
{
    if (facts.memoryCount > facts.memory.size()) throw std::invalid_argument("stack-fact-memory-count");
    JsonArray registers, memory;
    for (const auto value : facts.registers.gpr) registers.push_back(Number(value));
    for (std::size_t i = 0; i < facts.memoryCount; ++i) {
        const auto& m = facts.memory[i];
        memory.push_back(V::makeObject({{"event", Event(m.event)}, {"address", Number(m.address)},
            {"bytes", Bytes(m.bytes, m.count)}, {"count", Number(m.count)}, {"complete", V::makeBool(m.complete)}}));
    }
    auto document = V::makeObject({{"owner", Owner(facts.owner)}, {"event", Event(facts.event)}, {"thread", Thread(facts.thread)},
        {"pid", Number(facts.pid)}, {"tid", Number(facts.tid)}, {"processCreationTime", Number(facts.processCreationTime)},
        {"threadCreationTime", Number(facts.threadCreationTime)}, {"nativeAmd64", V::makeBool(facts.nativeAmd64)},
        {"registersComplete", V::makeBool(facts.registersComplete)},
        {"registers", V::makeObject({{"ip", Number(facts.registers.ip)}, {"gpr", V::makeArray(std::move(registers))}})},
        {"stack", Region(facts.stack)}, {"memory", V::makeArray(std::move(memory))}});
    if (version2) {
        auto fields = *document.asObject();
        fields.emplace_back("flags", Number(facts.flags));
        fields.emplace_back("flagsComplete", V::makeBool(facts.flagsComplete));
        if (facts.xmm) fields.emplace_back("xmm", NativeStackXmmDocument(*facts.xmm));
        document = V::makeObject(std::move(fields));
    }
    return document;
}
V PeerFailure(const std::optional<n::NativeStepPeerFailure>& value)
{
    if (!value) return V::makeNull();
    const auto& p = *value;
    JsonObject fields{{"pid", Number(p.pid)}, {"tid", Number(p.tid)}, {"creationTime", Number(p.creationTime)},
        {"preparing", V::makeBool(p.preparing)}, {"nativeStatus", Number(p.nativeStatus)},
        {"terminating", V::makeBool(p.terminating)}, {"waitResult", Number(p.waitResult)}, {"waitError", Number(p.waitError)},
        {"exitTime", OptionalNumber(p.exitTime)}, {"timesError", Number(p.timesError)},
        {"exitCode", OptionalNumber(p.exitCode)}, {"exitCodeError", Number(p.exitCodeError)}};
    if (p.resumePreviousCount) fields.emplace_back("resumePreviousCount", Number(*p.resumePreviousCount));
    return V::makeObject(std::move(fields));
}
V Completion(const n::NativeStackCompletionFacts& c, bool version2)
{
    auto document = V::makeObject({{"request", Request(c.request)}, {"state", Number(static_cast<unsigned>(c.state))},
        {"stage", Text(c.stage)}, {"win32Error", Number(c.win32Error)}, {"startIp", Number(c.startIp)}, {"startSp", Number(c.startSp)},
        {"destination", OptionalNumber(c.destination)}, {"observedIp", OptionalNumber(c.observedIp)},
        {"observedSp", OptionalNumber(c.observedSp)}, {"observedEvent", OptionalEvent(c.observedEvent)},
        {"stopGroupId", c.stopGroupId ? Text(*c.stopGroupId) : V::makeNull()},
        {"resourcesRestored", V::makeBool(c.resourcesRestored)}, {"peerFailure", PeerFailure(c.peerFailure)}});
    if (version2 && c.stackCaptureFailureStage) {
        auto fields = *document.asObject();
        fields.emplace_back("stackCaptureFailureStage", Text(*c.stackCaptureFailureStage));
        document = V::makeObject(std::move(fields));
    }
    return document;
}
V TargetValidation(const std::optional<n::NativeStackTargetValidation>& validation)
{
    if (!validation) return V::makeNull();
    const auto& v = *validation;
    return V::makeObject({{"event", Event(v.event)}, {"targetIp", Number(v.targetIp)},
        {"validity", Number(static_cast<unsigned>(v.validity))}, {"source", Text(v.source)}, {"recordId", Text(v.recordId)}});
}
V Pre(const n::NativeStackPreFacts& pre, bool version2)
{
    if (!pre.vectorWriteRevision && (!pre.vectorMemoryPrepare.empty() || !pre.vectorMemoryDispatch.empty() ||
        !pre.vectorReadPrepare.empty() || !pre.vectorReadDispatch.empty()))
        throw std::invalid_argument("stack-vector-capture-without-revision");
    auto fields = JsonObject{{"request", Request(pre.request)}, {"frozen", Frozen(pre.frozen, version2)},
        {"instruction", Bytes(pre.instruction, pre.instructionBytes)}, {"instructionBytes", Number(pre.instructionBytes)},
        {"heldEventVerified", V::makeBool(pre.heldEventVerified)},
        {"instructionVerifiedAtDispatch", V::makeBool(pre.instructionVerifiedAtDispatch)},
        {"operandBytesVerifiedAtDispatch", V::makeBool(pre.operandBytesVerifiedAtDispatch)}};
    if (pre.vectorWriteRevision) {
        if (!version2 || pre.vectorWriteRevision > n::NativeStackVectorWriteCurrent) throw std::invalid_argument("stack-vector-revision");
        fields.emplace_back("vectorWriteRevision", Number(pre.vectorWriteRevision));
        fields.emplace_back("vectorMemoryPrepare", VectorMemory(pre.vectorMemoryPrepare));
        fields.emplace_back("vectorMemoryDispatch", VectorMemory(pre.vectorMemoryDispatch));
        fields.emplace_back("vectorReadPrepare", VectorReads(pre.vectorReadPrepare));
        fields.emplace_back("vectorReadDispatch", VectorReads(pre.vectorReadDispatch));
    }
    if (pre.stringWriteRevision) {
        if (!version2 || pre.stringWriteRevision > n::NativeStackStringWriteRevision) throw std::invalid_argument("stack-string-revision");
        fields.emplace_back("stringWriteRevision", Number(pre.stringWriteRevision));
    }
    return V::makeObject(std::move(fields));
}
V Post(const n::NativeStackPostFacts& post, bool version2)
{
    auto fields = JsonObject{{"completion", Completion(post.completion, version2)}, {"frozen", Frozen(post.frozen, version2)},
        {"eventCode", Number(post.eventCode)}, {"exceptionCode", Number(post.exceptionCode)},
        {"firstChance", V::makeBool(post.firstChance)}, {"observedDr6", Number(post.observedDr6)},
        {"ownSingleInstructionTrapVerified", V::makeBool(post.ownSingleInstructionTrapVerified)},
        {"selectedThreadOnlyExecutionVerified", V::makeBool(post.selectedThreadOnlyExecutionVerified)},
        {"targetValidation", TargetValidation(post.targetValidation)}};
    if (!post.vectorMemory.empty() || !post.vectorRead.empty()) {
        if (!version2) throw std::invalid_argument("stack-vector-post-version");
        fields.emplace_back("vectorMemory", VectorMemory(post.vectorMemory));
        fields.emplace_back("vectorRead", VectorReads(post.vectorRead));
    }
    return V::makeObject(std::move(fields));
}
V OperandReadPhase(const std::optional<n::NativeStackOperandReadPhase>& phase)
{
    if (!phase) return V::makeNull();
    if (phase->count > phase->reads.size()) throw std::invalid_argument("operand-read-count");
    JsonArray reads;
    for (std::size_t i = 0; i < phase->count; ++i) {
        const auto& r = phase->reads[i];
        const auto& m = r.memory;
        reads.push_back(V::makeObject({{"operandIndex", Number(i)},
            {"memory", V::makeObject({{"event", Event(m.event)}, {"address", Number(m.address)},
                {"bytes", Bytes(m.bytes, m.count)}, {"count", Number(m.count)}, {"complete", V::makeBool(m.complete)}})},
            {"attempted", V::makeBool(r.attempted)}, {"succeeded", V::makeBool(r.succeeded)},
            {"transferredBytes", Number(r.transferredBytes)}, {"nativeError", Number(r.nativeError)},
            {"clockState", Number(static_cast<unsigned>(r.clockState))},
            {"qpcFrequency", OptionalNumber(r.qpcFrequency)},
            {"beginQpc", OptionalNumber(r.beginQpc)}, {"endQpc", OptionalNumber(r.endQpc)}}));
    }
    return V::makeObject({{"event", Event(phase->event)}, {"clockDomain", Text(phase->clockDomain)},
        {"reads", V::makeArray(std::move(reads))}});
}
V VectorReads(const std::vector<n::NativeStackOperandReadPhase>& phases)
{
    JsonArray values;
    for (const auto& phase : phases) values.push_back(OperandReadPhase(phase));
    return V::makeArray(std::move(values));
}
bool HasOperandReadCapture(const n::NativeStackInstructionEvidence& evidence)
{
    return evidence.pre.operandPrepare || evidence.pre.operandDispatch || evidence.post.operandRead;
}
V OperandReadCapture(const n::NativeStackInstructionEvidence& evidence)
{
    if (!evidence.pre.operandPrepare || !evidence.post.operandRead)
        throw std::invalid_argument("operand-read-incomplete-container");
    return V::makeObject({{"revision", Number(1u)}, {"prepare", OperandReadPhase(evidence.pre.operandPrepare)},
        {"dispatch", OperandReadPhase(evidence.pre.operandDispatch)}, {"post", OperandReadPhase(evidence.post.operandRead)}});
}
template<std::size_t N> V Reads(const std::array<n::NativeStackReadRange, N>& ranges, std::size_t count)
{
    if (count > ranges.size()) throw std::invalid_argument("stack-fact-read-count");
    JsonArray reads;
    for (std::size_t i = 0; i < count; ++i)
        reads.push_back(V::makeObject({{"address", Number(ranges[i].address)}, {"bytes", Number(ranges[i].bytes)}}));
    return V::makeArray(std::move(reads));
}
V Plan(const n::NativeStackInstructionPlan& p)
{
    return V::makeObject({{"kind", Number(static_cast<unsigned>(p.kind))}, {"gap", Number(static_cast<unsigned>(p.gap))},
        {"instructionBytes", Number(p.instructionBytes)}, {"nextIp", Number(p.nextIp)}, {"expectedSp", Number(p.expectedSp)},
        {"slotAddress", Number(p.slotAddress)}, {"writeAddress", Number(p.writeAddress)}, {"writeBytes", Number(p.writeBytes)},
        {"storeBytes", Bytes(p.storeBytes, (p.kind == n::NativeStackInstructionKind::VectorStore ||
            p.kind == n::NativeStackInstructionKind::StringStore || p.kind == n::NativeStackInstructionKind::Sse2Effect) ? 0 : p.writeBytes)},
        {"callTarget", OptionalNumber(p.callTarget)},
        {"indirectPointerAddress", OptionalNumber(p.indirectPointerAddress)},
        {"preReads", Reads(p.preReads, p.preReadCount)}, {"postReads", Reads(p.postReads, p.postReadCount)}});
}
V Frame(const n::NativeStackFrameFact& f)
{
    const auto& k = f.key;
    return V::makeObject({{"key", V::makeObject({{"owner", Owner(k.owner)}, {"thread", Thread(k.thread)},
        {"callCompletedEvent", Event(k.callCompletedEvent)}, {"stackInstanceId", Text(k.stackInstanceId)},
        {"mappingLifetimeId", Text(k.mappingLifetimeId)}, {"regionVersion", Text(k.regionVersion)},
        {"slotAddress", Number(k.slotAddress)}})}, {"callStartEvent", Event(f.callStartEvent)},
        {"callRequestId", Text(f.callRequestId)}, {"callIp", Number(f.callIp)}, {"calleeIp", Number(f.calleeIp)},
        {"returnIp", Number(f.returnIp)}, {"initialSlotBytes", Bytes(f.initialSlotBytes, f.initialSlotBytes.size())}});
}
V Transfer(const std::optional<n::NativeStackTransferFact>& value)
{
    if (!value) return V::makeNull();
    const auto& t = *value;
    return V::makeObject({{"kind", Number(static_cast<unsigned>(t.kind))}, {"fromEvent", Event(t.fromEvent)},
        {"completedEvent", Event(t.completedEvent)}, {"fromIp", Number(t.fromIp)}, {"toIp", Number(t.toIp)},
        {"fromSp", Number(t.fromSp)}, {"toSp", Number(t.toSp)}, {"actualTransferObserved", V::makeBool(t.actualTransferObserved)},
        {"differsFromCallReturn", t.differsFromCallReturn ? V::makeBool(*t.differsFromCallReturn) : V::makeNull()},
        {"targetValidity", Number(static_cast<unsigned>(t.targetValidity))}, {"validation", TargetValidation(t.validation)}});
}
} // namespace

JsonValue NativeStackVectorWriteDocument(const n::NativeStackVectorWriteEvidence& evidence)
{
    const auto bytes = [](const std::vector<std::uint8_t>& data) {
        constexpr char hex[] = "0123456789abcdef";
        std::string text;
        for (const auto value : data) { text.push_back(hex[value >> 4]); text.push_back(hex[value & 15]); }
        return Text(text);
    };
    const auto memory = [&](const std::vector<n::NativeStackVectorMemoryBytes>& windows) {
        JsonArray values;
        for (const auto& w : windows) values.push_back(V::makeObject({{"event", Event(w.event)},
            {"requestId", Text(w.requestId)}, {"address", Number(w.address)}, {"bytes", bytes(w.bytes)},
            {"complete", V::makeBool(w.complete)}}));
        return V::makeArray(std::move(values));
    };
    const auto& in = evidence.input;
    const auto& d = in.decoded;
    JsonArray registers;
    for (const auto value : d.registers.gpr) registers.push_back(Number(value));
    V source;
    if (in.source) source = V::makeObject({{"event", Event(in.source->event)},
        {"registerIndex", Number(in.source->registerIndex)}, {"bytes", bytes(in.source->bytes)},
        {"complete", V::makeBool(in.source->complete)}});
    auto input = V::makeObject({{"pre", Pre(in.pre, true)}, {"post", Post(in.post, true)},
        {"semanticVersion", Number(in.pre.semanticVersion)}, {"effectDecoderRevision", Number(in.pre.effectDecoderRevision)},
        {"decoded", V::makeObject({{"event", Event(d.event)},
            {"registers", V::makeObject({{"ip", Number(d.registers.ip)}, {"gpr", V::makeArray(std::move(registers))}})},
            {"fetch", V::makeObject({{"address", Number(d.fetch.address)}, {"bytes", Bytes(d.fetch.bytes, d.fetch.length)},
                {"length", Number(d.fetch.length)}})},
            {"writeAddress", Number(d.writeAddress)}, {"nextIp", Number(d.nextIp)},
            {"writeBytes", Number(d.writeBytes)}, {"error", Number(d.error)},
            {"decodeGap", Number(static_cast<unsigned>(d.decodeGap))}, {"kind", Number(static_cast<unsigned>(d.kind))},
            {"sourceRegisterIndex", Number(d.sourceRegisterIndex)}})},
        {"before", memory(in.before)}, {"after", memory(in.after)}, {"source", std::move(source)}});
    n::NativeStackInstructionEvidence capture{in.pre, in.post, {}};
    if (HasOperandReadCapture(capture)) {
        auto fields = *input.asObject();
        fields.emplace_back("operandReadCapture", OperandReadCapture(capture));
        input = V::makeObject(std::move(fields));
    }
    const auto& r = evidence.result;
    const auto& p = r.plan;
    V store;
    if (r.store) {
        const auto& s = *r.store;
        JsonArray changes;
        for (const auto& c : s.changes) changes.push_back(V::makeObject({{"offset", Number(c.offset)},
            {"before", Number(c.before)}, {"after", Number(c.after)}}));
        store = V::makeObject({{"fromEvent", Event(s.fromEvent)}, {"completedEvent", Event(s.completedEvent)},
            {"address", Number(s.address)}, {"before", bytes(s.before)}, {"after", bytes(s.after)},
            {"changes", V::makeArray(std::move(changes))}, {"actualStoreCompleted", V::makeBool(s.actualStoreCompleted)},
            {"sourceVerified", V::makeBool(s.sourceVerified)},
            {"expectedFromSource", s.expectedFromSource ? bytes(*s.expectedFromSource) : V::makeNull()}});
    }
    JsonArray slots;
    for (const auto& s : r.slots) slots.push_back(V::makeObject({{"frame", Frame(s.frame)},
        {"gap", Number(static_cast<unsigned>(s.gap))}, {"address", Number(s.address)}, {"bytes", Number(s.bytes)},
        {"before", bytes(s.before)}, {"after", bytes(s.after)}, {"frameAliveAtWrite", V::makeBool(s.frameAliveAtWrite)}}));
    return V::makeObject({{"revision", Number(1)}, {"input", std::move(input)},
        {"result", V::makeObject({{"gap", Number(static_cast<unsigned>(r.gap))},
            {"originalDecoderError", Number(r.originalDecoderError)},
            {"plan", V::makeObject({{"gap", Number(static_cast<unsigned>(p.gap))}, {"address", Number(p.address)},
                {"nextIp", Number(p.nextIp)}, {"bytes", Number(p.bytes)}, {"sourceRegisterIndex", Number(p.sourceRegisterIndex)},
                {"decoderError", Number(p.decoderError)}})},
            {"store", std::move(store)}, {"slots", V::makeArray(std::move(slots))}})}});
}

JsonValue NativeStackInstructionDocument(const n::NativeStackFactResult& result)
{
    if (result.semanticVersion != 1 && result.semanticVersion != 2) {
        throw std::invalid_argument("stack-fact-semantic-version");
    }
    const bool version2 = result.semanticVersion == 2;
    const bool sse2Format = version2 && result.evidence && result.evidence->effects &&
        result.evidence->pre.effectDecoderRevision >= n::NativeStackEffectDecoderSse2Context;
    if (!sse2Format && !result.sse2SlotWrites.empty()) throw std::invalid_argument("stack-sse2-slots-without-revision");
    const bool stringIterationFormat = version2 && result.evidence && result.evidence->stringEffects &&
        result.evidence->pre.stringWriteRevision >= 2;
    if (result.iterationObserved && (!stringIterationFormat || result.instructionCompleted))
        throw std::invalid_argument("stack-fact-iteration-version-binding");
    JsonArray writes;
    for (const auto& w : result.slotWrites) {
        writes.push_back(V::makeObject({{"frame", Frame(w.frame)}, {"event", Event(w.event)},
            {"writeAddress", Number(w.writeAddress)}, {"overlapAddress", Number(w.overlapAddress)},
            {"writeBytes", Number(w.writeBytes)}, {"overlapBytes", Number(w.overlapBytes)},
            {"before", Bytes(w.before, w.writeBytes)}, {"after", Bytes(w.after, w.writeBytes)},
            {"frameAliveAtWrite", V::makeBool(w.frameAliveAtWrite)}, {"actualWriteObserved", V::makeBool(w.actualWriteObserved)}}));
    }
    V input;
    if (result.evidence) {
        const auto& e = *result.evidence;
        if (!e.pre.vectorWriteRevision && (!e.post.vectorMemory.empty() || !e.post.vectorRead.empty()))
            throw std::invalid_argument("stack-vector-post-without-revision");
        if (e.pre.semanticVersion != result.semanticVersion ||
            (version2 && (unsigned(bool(e.effects)) + unsigned(bool(e.vectorEffects)) + unsigned(bool(e.stringEffects)) != 1)) ||
            (!version2 && (e.effects || e.vectorEffects || e.stringEffects))) {
            throw std::invalid_argument("stack-fact-effect-version-binding");
        }
        if (version2 && e.effects && e.pre.effectDecoderRevision != e.effects->input.decoderRevision) {
            throw std::invalid_argument("stack-fact-effect-decoder-revision-binding");
        }
        if (!version2 && HasOperandReadCapture(e))
            throw std::invalid_argument("operand-read-requires-v2");
        input = V::makeObject({{"pre", Pre(e.pre, version2)}, {"post", Post(e.post, version2)}, {"plan", Plan(e.plan)}});
        if (version2) {
            auto fields = *input.asObject();
            if (e.effects) fields.emplace_back("effects", NativeStackInstructionEffectsDocument(*e.effects));
            // Absence is preserved exactly: never add a revision/null field to
            // old v2, and never reinterpret its ISA decoder revision.
            if (HasOperandReadCapture(e)) fields.emplace_back("operandReadCapture", OperandReadCapture(e));
            if (e.vectorEffects) fields.emplace_back("vectorEffects", NativeStackVectorWriteDocument(*e.vectorEffects));
            if (e.stringEffects) fields.emplace_back("stringEffects", NativeStackStringWriteDocument(*e.stringEffects));
            input = V::makeObject(std::move(fields));
        }
    }
    auto document = V::makeObject({{"kind", Text(version2 ? "native-stack-instruction-v2" : "native-stack-instruction-v1")},
        {"instructionCompleted", V::makeBool(result.instructionCompleted)},
        {"lifetimeContinuous", V::makeBool(result.lifetimeContinuous)}, {"gap", Number(static_cast<unsigned>(result.gap))},
        {"invalidatedFrames", Number(result.invalidatedFrames)}, {"evidence", std::move(input)},
        {"createdFrame", result.createdFrame ? Frame(*result.createdFrame) : V::makeNull()},
        {"retiredFrame", result.retiredFrame ? Frame(*result.retiredFrame) : V::makeNull()},
        {"slotWrites", V::makeArray(std::move(writes))}, {"transfer", Transfer(result.transfer)}});
    // Revision 1 documents retain their exact field set. Revision 2 strings
    if (sse2Format) {
        JsonArray wide;
        for (const auto& w : result.sse2SlotWrites) {
            wide.push_back(V::makeObject({{"frame", Frame(w.frame)}, {"event", Event(w.event)},
                {"writeAddress", Number(w.writeAddress)}, {"writeBytes", Number(16)},
                {"overlapAddress", Number(w.overlapAddress)}, {"overlapBytes", Number(w.overlapBytes)},
                {"before", Bytes(w.before, 16)}, {"after", Bytes(w.after, 16)},
                {"frameAliveAtWrite", V::makeBool(w.frameAliveAtWrite)}, {"actualWriteObserved", V::makeBool(w.actualWriteObserved)}}));
        }
        auto fields = *document.asObject();
        fields.emplace_back("sse2SlotWrites", V::makeArray(std::move(wide)));
        document = V::makeObject(std::move(fields));
    }
    // explicitly distinguish a successful iteration from instruction completion.
    if (stringIterationFormat) {
        auto fields = *document.asObject();
        fields.emplace_back("iterationObserved", V::makeBool(result.iterationObserved));
        document = V::makeObject(std::move(fields));
    }
    if (result.slotObservation) {
        if (!version2 || !result.evidence) throw std::invalid_argument("stack-slots-requires-v2-evidence");
        auto fields = *document.asObject();
        fields.emplace_back("slotObservation", NativeStackSlotObservationDocument(*result.slotObservation));
        document = V::makeObject(std::move(fields));
    }
    return document;
}

namespace NativeStackStringCodec {
JsonValue Pre(const n::NativeStackPreFacts& v) {
    return V::makeObject({{"decoderRevision", Number(v.effectDecoderRevision)}, {"pre", ::Ksword::Evidence::Pre(v, true)}});
}
JsonValue Post(const n::NativeStackPostFacts& v) { return ::Ksword::Evidence::Post(v, true); }
JsonValue Phase(const n::NativeStackOperandReadPhase& v) { return OperandReadPhase(v); }
JsonValue Frame(const n::NativeStackFrameFact& v) { return ::Ksword::Evidence::Frame(v); }
}
} // namespace Ksword::Evidence
