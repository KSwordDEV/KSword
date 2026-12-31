#include "NativeStorePropagation.h"

#include "../Control/NativeStackInstructionEffects.h"
#include "../../../shared/evidence/NativeStackInstructionReplay.h"

#include <algorithm>
#include <array>
#include <limits>
#include <map>
#include <memory>
#include <new>
#include <set>
#include <tuple>
#include <utility>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using V = Evidence::JsonValue;
using Op = n::NativeStackEffectOperation;
using Operand = n::NativeStackEffectOperandKind;
using SourceKey = std::tuple<std::string, std::string, std::string, std::string,
    unsigned, std::uint64_t, std::uint64_t>;
using StreamKey = std::tuple<std::string, std::string, std::string, std::string,
    std::string, std::string, std::uint32_t, std::uint64_t, std::uint32_t, std::uint64_t>;
using OwnerKey = std::tuple<std::string, std::string, std::string, std::string>;

bool Range(std::uint64_t base, std::uint64_t bytes) noexcept {
    return base && bytes && bytes <= UINT64_MAX - base;
}
bool Contains(std::uint64_t base, std::uint64_t bytes, std::uint64_t address, std::uint64_t count) noexcept {
    return Range(base, bytes) && Range(address, count) && address >= base && count <= bytes && address - base <= bytes - count;
}
bool Time(const FactTime& value) noexcept {
    return !value.clockDomain.empty() && value.earliest && value.earliest <= value.latest;
}
bool Encloses(const FactTime& outer, const FactTime& inner) noexcept {
    return Time(outer) && Time(inner) && outer.clockDomain == inner.clockDomain &&
        outer.earliest <= inner.earliest && inner.latest <= outer.latest;
}
bool Earlier(const FactTime& first, const FactTime& second) noexcept {
    return Time(first) && Time(second) && first.clockDomain == second.clockDomain && first.latest < second.earliest;
}
bool Sha(std::string_view value) noexcept {
    return value.size() == 64 && std::all_of(value.begin(), value.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    });
}
bool FullRef(const SampleScope& scope, const EvidenceRef& ref) noexcept {
    return HasEvidenceLocation(scope, ref) && !ref.sourceId.empty() && !ref.sourceEpoch.empty() &&
        !ref.sourceGroup.empty() && (!ref.eventOrdinal || *ref.eventOrdinal) &&
        (!ref.sourceSequence || *ref.sourceSequence) &&
        (!ref.raw || (ref.raw->segmentOrdinal && ref.raw->sequence));
}
bool ArchivePosition(const NativeStoreArchivePosition& value, const EvidenceRef& ref) noexcept {
    return ref.raw && value.recordOffset && value.blockOrdinal && value.recordOffset < value.endByteOffset &&
        value.blockOrdinal <= value.endBlockOrdinal && ref.raw->sequence <= value.endLastSequence;
}
bool SameLocation(const EvidenceRef& a, const EvidenceRef& b) noexcept {
    // One common original coordinate is sufficient to reject wrapper-based
    // independence. A changed sourceId/group does not mint another raw record.
    return a.projectId == b.projectId && a.sampleId == b.sampleId &&
        ((a.raw && a.raw == b.raw) || (a.eventOrdinal && a.eventOrdinal == b.eventOrdinal));
}
SourceKey Locator(const EvidenceRef& ref) {
    // A raw locator is authoritative when present. Other declarations remain in
    // the full signature, so changing sourceSequence/group cannot hide conflict.
    return {ref.projectId, ref.sampleId, ref.sourceId, ref.sourceEpoch, ref.raw ? 1u : 2u,
        ref.raw ? ref.raw->segmentOrdinal : ref.eventOrdinal.value_or(0), ref.raw ? ref.raw->sequence : 0};
}
bool SameProcess(const ProcessBinding& a, const ProcessBinding& b) noexcept {
    return a.machineId == b.machineId && a.instance.bootId == b.instance.bootId &&
        a.instance.pid == b.instance.pid && a.instance.createTime100ns == b.instance.createTime100ns;
}
bool SameMapping(const RegionVersion& a, const RegionVersion& b) noexcept {
    return !a.regionId.empty() && a.regionId == b.regionId && a.mappingGeneration &&
        a.mappingGeneration == b.mappingGeneration && a.base == b.base && a.length == b.length && Range(a.base, a.length);
}
bool Text(const V& value, std::string_view key, std::string& out) {
    const auto* field = value.find(key);
    return field && field->tryGetString(out) && !out.empty();
}
bool Number(const V& value, std::string_view key, std::uint64_t& out) noexcept {
    const auto* field = value.find(key);
    return field && field->tryGetU64(out);
}
bool Flag(const V& value, std::string_view key, bool expected) noexcept {
    const auto* field = value.find(key);
    bool actual = false;
    return field && field->tryGetBool(actual) && actual == expected;
}
bool Is(const V& value, std::string_view key, std::string_view expected) {
    std::string text;
    return Text(value, key, text) && text == expected;
}
bool Dword(const V& value, std::string_view key, std::uint32_t& out) noexcept {
    const auto* field = value.find(key);
    std::uint64_t number = 0;
    if (!field || field->type() != Evidence::JsonType::UInt || !field->tryGetU64(number) || !number || number > UINT32_MAX) return false;
    out = static_cast<std::uint32_t>(number);
    return true;
}
V T(std::string value) { return V::makeString(std::move(value)); }
V U(std::uint64_t value) { return V::makeUInt(value); }
V OptionalNumber(const std::optional<std::uint64_t>& value) { return value ? U(*value) : V::makeNull(); }
V Ref(const EvidenceRef& value) {
    return V::makeObject({{"project", T(value.projectId)}, {"sample", T(value.sampleId)}, {"source", T(value.sourceId)},
        {"epoch", T(value.sourceEpoch)}, {"event", OptionalNumber(value.eventOrdinal)},
        {"raw", value.raw ? V::makeArray({U(value.raw->segmentOrdinal), U(value.raw->sequence)}) : V::makeNull()},
        {"sourceSequence", OptionalNumber(value.sourceSequence)}, {"group", T(value.sourceGroup)}});
}
V Clock(const std::optional<FactTime>& value) {
    return value ? V::makeArray({T(value->clockDomain), U(value->earliest), U(value->latest)}) : V::makeNull();
}
V Header(const ObservationHeader& value) {
    return V::makeObject({{"ref", Ref(value.evidence)}, {"trust", U(static_cast<unsigned>(value.trust))},
        {"phase", U(static_cast<unsigned>(value.phase))}, {"time", Clock(value.time)}, {"operation", T(value.operation)},
        {"return", OptionalNumber(value.returnBits)}, {"errorDomain", T(value.errorDomain)},
        {"nativeError", value.nativeError ? U(*value.nativeError) : V::makeNull()}});
}
V Owner(const n::OwnerIdentity& value) {
    return V::makeArray({T(value.sampleId), T(value.sessionId), T(value.epoch), T(value.backendInstanceId)});
}
V Position(const NativeStoreArchivePosition& value) {
    return V::makeArray({U(value.recordOffset), U(value.blockOrdinal), U(value.endByteOffset),
        U(value.endBlockOrdinal), U(value.endLastSequence)});
}
V Witness(const std::optional<NativeStoreVersionWitness>& value) {
    if (!value) return V::makeNull();
    const auto& p = value->process.instance;
    const auto& r = value->region;
    return V::makeObject({{"source", Header(value->source)}, {"sha256", T(value->segmentSha256)},
        {"archive", Position(value->archive)}, {"owner", Owner(value->owner)},
        {"process", V::makeArray({T(value->process.machineId), T(p.bootId),
            p.pid.present ? U(p.pid.value) : V::makeNull(), p.createTime100ns.present ? U(p.createTime100ns.value) : V::makeNull(),
            p.eprocessAddress.present ? U(p.eprocessAddress.value) : V::makeNull(), T(p.imageName)})},
        {"event", V::makeArray({T(value->event.backendInstanceId), U(value->event.serial)})},
        {"region", V::makeArray({T(r.regionId), U(r.mappingGeneration), U(r.contentVersion), U(r.base), U(r.length)})}});
}
std::string Signature(const NativeStoreInput& input) {
    return Evidence::WriteJson(V::makeObject({{"source", Header(input.source)}, {"sha256", T(input.segmentSha256)},
        {"archive", Position(input.archive)},
        {"document", input.document}, {"before", Clock(input.before)}, {"after", Clock(input.after)},
        {"sourceAtRead", Witness(input.sourceAtRead)}, {"destinationBefore", Witness(input.destinationBefore)},
        {"destinationAfter", Witness(input.destinationAfter)}, {"boundary", V::makeBool(input.intervalBoundary)}}));
}

struct Identity {
    n::OwnerIdentity owner;
    n::NativeEventKey event;
    ThreadBinding thread;
    std::string processInstanceId, threadId;
};
bool IdentityFromDocument(const SampleScope& scope, const V& document, Identity& id) {
    const auto* event = document.find("event");
    const auto* target = document.find("target");
    const auto* thread = document.find("thread");
    std::string project, targetInstance, threadInstance;
    if (!event || !target || !thread || !Text(document, "projectId", project) || project != scope.projectId ||
        !Text(document, "sampleId", id.owner.sampleId) || id.owner.sampleId != scope.sampleId ||
        !Text(document, "sessionId", id.owner.sessionId) || !Text(document, "epoch", id.owner.epoch) ||
        !Text(*event, "backendInstanceId", id.owner.backendInstanceId) || !Number(*event, "serial", id.event.serial) || !id.event.serial ||
        !Is(document, "source", "native-debug-owner") || !Flag(document, "historical", true) ||
        !Text(*target, "processInstanceId", targetInstance) || !Text(*thread, "processInstanceId", threadInstance) ||
        targetInstance != threadInstance || !Text(*thread, "threadId", id.threadId)) return false;
    std::uint32_t pid = 0;
    std::uint64_t created = 0;
    if (!Dword(*target, "pid", pid) || !Dword(*thread, "tid", id.thread.tid) ||
        !Number(*target, "creationFileTime", created) || !created ||
        !Number(*thread, "creationFileTime", id.thread.creationFileTime) || id.thread.creationFileTime < created) return false;
    id.event.backendInstanceId = id.owner.backendInstanceId;
    id.processInstanceId = std::move(targetInstance);
    id.thread.owner.machineId = scope.machineId; // Only the caller's trusted sampling scope, never a synthetic fallback.
    id.thread.owner.instance.bootId = scope.bootId;
    id.thread.owner.instance.pid = Evidence::OptionalU64::of(pid);
    id.thread.owner.instance.createTime100ns = Evidence::OptionalU64::of(created);
    return IsBoundProcess(scope, id.thread.owner);
}
bool Matches(const Identity& id, const n::NativeStackFrozenFacts& facts) noexcept {
    return facts.owner == id.owner && facts.pid == id.thread.owner.instance.pid.value &&
        facts.processCreationTime == id.thread.owner.instance.createTime100ns.value && facts.tid == id.thread.tid &&
        facts.threadCreationTime == id.thread.creationFileTime && facts.thread.threadId == id.threadId &&
        facts.thread.processInstanceId == id.processInstanceId;
}
OwnerKey OwnerId(const Identity& id) {
    return {id.owner.sampleId, id.owner.sessionId, id.owner.epoch, id.owner.backendInstanceId};
}
StreamKey Stream(const Identity& id) {
    return {id.owner.sampleId, id.owner.sessionId, id.owner.epoch, id.owner.backendInstanceId,
        id.processInstanceId, id.threadId, static_cast<std::uint32_t>(id.thread.owner.instance.pid.value),
        id.thread.owner.instance.createTime100ns.value, id.thread.tid, id.thread.creationFileTime};
}
void ResultIdentity(NativeStoreResult& result, const Identity& id) {
    result.owner = id.owner;
    result.writer = id.thread;
    result.completedEvent = id.event;
    result.processInstanceId = id.processInstanceId;
    result.threadId = id.threadId;
}
bool Version(const SampleScope& scope, const std::optional<NativeStoreVersionWitness>& witness,
    const Identity& id, const n::NativeEventKey& event, const std::optional<FactTime>& capture,
    std::uint64_t address, std::uint64_t bytes, const std::set<SourceKey>& conflictedWitnesses) {
    return witness && capture && Time(*capture) && witness->source.time &&
        Encloses(*capture, *witness->source.time) && witness->source.trust == InputTrust::Validated &&
        !witness->source.operation.empty() && FullRef(scope, witness->source.evidence) && Sha(witness->segmentSha256) &&
        ArchivePosition(witness->archive, witness->source.evidence) && witness->source.phase == Phase::Observation &&
        witness->owner == id.owner && witness->event == event && IsBoundProcess(scope, witness->process) &&
        !conflictedWitnesses.contains(Locator(witness->source.evidence)) &&
        SameProcess(witness->process, id.thread.owner) && !witness->region.regionId.empty() && witness->region.mappingGeneration &&
        Contains(witness->region.base, witness->region.length, address, bytes);
}
const n::NativeStackMemoryBytes* Window(const n::NativeStackFrozenFacts& facts, std::uint64_t address, std::size_t bytes) noexcept {
    if (facts.memoryCount > facts.memory.size()) return nullptr;
    for (std::size_t i = 0; i < facts.memoryCount; ++i) {
        const auto& memory = facts.memory[i];
        if (memory.complete && memory.event == facts.event && memory.count <= memory.bytes.size() &&
            Contains(memory.address, memory.count, address, bytes)) return &memory;
    }
    return nullptr;
}
// 仅分类已由原 Observe/strict 重算的计划；旧修订与寄存器 XCHG 保持原 unsupported。
bool MemoryExchange(const n::NativeStackEffectEvidence& effects) noexcept {
    const auto& plan = effects.evaluation.plan;
    return effects.input.decoderRevision == n::NativeStackEffectDecoderMemoryExchange &&
        plan.operation == Op::Xchg && plan.destination.kind == Operand::Memory &&
        plan.source.kind == Operand::Register &&
        plan.memoryExchangeAtomicity == n::NativeStackMemoryExchangeAtomicity::ImplicitLocked;
}

// 只投影原重算结果，既不另造 decoder，也不把全寄存器相等视作完成证明。
NativeStoreInstructionEffects InstructionEffects(const n::NativeStackFactResult& checked) {
    NativeStoreInstructionEffects result;
    if (!checked.instructionCompleted || !checked.evidence || !checked.evidence->effects) return result;
    const auto& evidence = *checked.evidence;
    const auto& effects = *evidence.effects;
    const auto& evaluation = effects.evaluation;
    const auto& plan = evaluation.plan;
    const bool exchange = MemoryExchange(effects);
    if ((plan.operation != Op::Mov && !exchange) || evaluation.gap != n::NativeStackGap::None ||
        evaluation.resolved.gap != n::NativeStackGap::None || !evaluation.postMatches) return result;
    result.supported = true;
    result.memoryExchange = exchange;
    result.operandBytes = plan.operandBytes;
    const auto& destination = exchange ? plan.source : plan.destination;
    if (destination.kind == Operand::Register) {
        result.destinationRegister = destination.registerIndex;
        result.destinationRegisterShift = destination.registerShift;
        result.destinationRegisterValue = evidence.post.frozen.registers.gpr[destination.registerIndex];
    }
    if (plan.source.kind == Operand::Register) {
        result.sourceRegister = plan.source.registerIndex;
        result.sourceRegisterShift = plan.source.registerShift;
        result.sourceRegisterValue = evidence.pre.frozen.registers.gpr[plan.source.registerIndex];
    }
    const auto& memorySource = exchange ? plan.destination : plan.source;
    if (memorySource.kind == Operand::Memory) {
        if (const auto* memory = Window(evidence.pre.frozen, memorySource.value, plan.operandBytes)) {
            const auto first = memory->bytes.begin() + static_cast<std::ptrdiff_t>(memorySource.value - memory->address);
            result.sourceMemoryAddress = memorySource.value;
            result.sourceMemoryBytes.assign(first, first + plan.operandBytes);
        }
    }
    const auto& write = evaluation.resolved.write;
    if (!write || !write->bytes || write->bytes > write->before.size()) return result;
    result.completed = true;
    result.instructionAddress = evidence.pre.frozen.registers.ip;
    result.destinationAddress = write->address;
    result.before.assign(write->before.begin(), write->before.begin() + write->bytes);
    result.after.assign(write->expected.begin(), write->expected.begin() + write->bytes);
    return result;
}
bool ByteArray(const V& value, std::string_view key, std::uint64_t count, std::vector<std::uint8_t>& output) {
    const auto* field = value.find(key);
    const auto* values = field ? field->asArray() : nullptr;
    if (!values || values->size() != count) return false;
    output.reserve(values->size());
    for (const auto& item : *values) {
        std::uint64_t byte = 0;
        if (item.type() != Evidence::JsonType::UInt || !item.tryGetU64(byte) || byte > 255) return false;
        output.push_back(static_cast<std::uint8_t>(byte));
    }
    return true;
}

struct ReadOrigin {
    std::size_t index = 0;
    EvidenceRef evidence;
    std::uint64_t address = 0;
    std::vector<std::uint8_t> bytes;
    NativeStoreVersionWitness version;
    FactTime capture;
    bool requiresContentVersion = false; // 新 XCHG 路径不沿旧 MOV 的缺内容版本宽限产生正边。
};
struct ByteOrigin {
    std::shared_ptr<const ReadOrigin> read;
    std::size_t offset = 0;
    std::optional<std::size_t> path;
};
// Index-based persistent paths avoid both per-MOV prefix copies and recursive
// shared_ptr-chain destruction on arbitrarily long histories.
struct PathNode { std::size_t inputIndex = 0; std::optional<std::size_t> previous; };
using Register = std::array<std::optional<ByteOrigin>, 8>;
struct Flow {
    std::array<Register, 16> registers{}; // AMD64 ISA widths, not analysis/history limits.
    std::optional<n::NativeStackFrozenFacts> last;
    std::optional<FactTime> lastAfter;
};
bool Continuous(const Flow& flow, const n::NativeStackFrozenFacts& pre) noexcept {
    return flow.last && flow.last->event == pre.event && flow.last->registers == pre.registers &&
        flow.last->flagsComplete && pre.flagsComplete && !((flow.last->flags ^ pre.flags) & ~std::uint32_t{0x10100});
}
bool RegisterOperand(const n::NativeStackEffectOperand& operand, unsigned bytes) noexcept {
    return operand.kind == Operand::Register && operand.registerIndex < 16 && operand.registerShift % 8 == 0 &&
        bytes && bytes <= 8 && operand.registerShift / 8 <= 8 - bytes;
}
Register SourceRegister(const Flow& flow, const n::NativeStackEffectOperand& source, unsigned bytes) {
    Register result{};
    if (!RegisterOperand(source, bytes)) return result;
    for (unsigned i = 0; i < bytes; ++i) result[i] = flow.registers[source.registerIndex][source.registerShift / 8 + i];
    return result;
}
void MoveRegisters(Flow& flow, const n::NativeStackEffectPlan& plan, Register source,
    std::size_t inputIndex, std::vector<PathNode>& paths) {
    if (!RegisterOperand(plan.destination, plan.operandBytes)) { flow = {}; return; }
    auto& destination = flow.registers[plan.destination.registerIndex];
    const auto start = plan.destination.registerShift / 8;
    // MOV 与 XCHG 的 r32 目的均清高半；零字节不继承任何旧来源。
    if (plan.operandBytes == 4 && !start) destination = {};
    for (unsigned i = 0; i < plan.operandBytes; ++i) {
        if (source[i]) {
            paths.push_back({inputIndex, source[i]->path});
            source[i]->path = paths.size() - 1;
        }
        destination[start + i] = std::move(source[i]);
    }
}

// 两类指令共用原内存读取来源算法；只消费原窗口、实际时间及独立见证。
Register ReadMemoryOrigin(const SampleScope& scope, const NativeStoreInput& input, const Identity& id,
    const n::NativeStackFrozenFacts& pre, const n::NativeStackEffectOperand& operand, unsigned width,
    bool exchange, const std::set<SourceKey>& conflictedWitnesses, NativeStoreResult& result) {
    Register source{};
    const auto* memory = Window(pre, operand.value, width);
    if (!memory) result.gaps.push_back(NativeStoreGap::SourceReadUnproven);
    else if (!input.before || !input.after || !Earlier(*input.before, *input.after))
        result.gaps.push_back(NativeStoreGap::TimeUnknown);
    else if (!Version(scope, input.sourceAtRead, id, pre.event, input.before, operand.value, width, conflictedWitnesses))
        result.gaps.push_back(NativeStoreGap::MappingVersionUnknown);
    else if (exchange && !input.sourceAtRead->region.contentVersion)
        result.gaps.push_back(NativeStoreGap::ContentVersionUnknown);
    else {
        ReadOrigin read;
        read.index = result.inputIndex;
        read.evidence = input.source.evidence;
        read.address = operand.value;
        const auto first = memory->bytes.begin() + static_cast<std::size_t>(operand.value - memory->address);
        read.bytes.assign(first, first + width);
        read.version = *input.sourceAtRead;
        read.capture = *input.before;
        read.requiresContentVersion = exchange;
        auto shared = std::make_shared<const ReadOrigin>(std::move(read));
        for (unsigned i = 0; i < width; ++i) source[i] = ByteOrigin{shared, i, {}};
    }
    return source;
}

void Propagate(const NativeStoreInput& input, const Identity& id, const Register& source,
    const std::vector<PathNode>& paths, const std::vector<NativeStoreInput>& history,
    bool exchangeStore, NativeStoreResult& result) {
    const auto bytes = result.after.size();
    if (!bytes || bytes > source.size() || !source[0]) {
        result.gaps.push_back(NativeStoreGap::SourceReadUnproven);
        return;
    }
    const auto& original = *source[0]->read;
    const auto offset = source[0]->offset;
    for (std::size_t i = 0; i < bytes; ++i) {
        if (!source[i] || source[i]->read != source[0]->read || source[i]->offset != offset + i) {
            result.gaps.push_back(NativeStoreGap::MixedRegisterOrigins);
            return;
        }
    }
    if (offset > original.bytes.size() || bytes > original.bytes.size() - offset ||
        !std::equal(result.after.begin(), result.after.end(), original.bytes.begin() + offset)) {
        result.gaps.push_back(NativeStoreGap::ValueMismatch);
        return;
    }
    if (!input.before || !input.after || !Time(*input.before) || !Time(*input.after)) {
        result.gaps.push_back(NativeStoreGap::TimeUnknown);
        return;
    }
    if (!Earlier(original.capture, *input.before) || !Earlier(*input.before, *input.after)) {
        result.gaps.push_back(NativeStoreGap::TimeUnordered);
        return;
    }
    const auto destination = *result.destinationAddress;
    if (!result.destinationVersion) {
        result.gaps.push_back(NativeStoreGap::MappingVersionUnknown);
        return;
    }
    if ((exchangeStore || original.requiresContentVersion) &&
        (!original.version.region.contentVersion || !result.destinationVersion->region.contentVersion ||
            !input.destinationBefore || !input.destinationBefore->region.contentVersion)) {
        result.gaps.push_back(NativeStoreGap::ContentVersionUnknown);
        return;
    }
    NativeStorePropagationEdge edge;
    edge.sourceRead = original.evidence;
    edge.sourceInputIndex = original.index;
    std::set<std::size_t> contributing;
    for (std::size_t i = 0; i < bytes; ++i)
        for (auto path = source[i]->path; path; path = paths[*path].previous) contributing.insert(paths[*path].inputIndex);
    for (const auto index : contributing) edge.registerPath.push_back(history[index].source.evidence);
    edge.completedStore = result.store;
    edge.owner = id.owner;
    edge.thread = id.thread;
    edge.processInstanceId = id.processInstanceId;
    edge.threadId = id.threadId;
    edge.sourceAddress = original.address + offset;
    edge.destinationAddress = destination;
    edge.bytes = result.after;
    edge.sourceVersion = original.version;
    edge.destinationVersion = *result.destinationVersion;
    edge.sourceCapture = original.capture;
    edge.storeBefore = *input.before;
    edge.storeAfter = *input.after;
    result.propagation = std::move(edge);
    result.contentPropagation = NativeStoreState::Observed;
}

void AnalyzeStep(const SampleScope& scope, const NativeStoreInput& input, const Identity& id,
    std::map<StreamKey, Flow>& flows, std::map<OwnerKey, std::uint64_t>& highWater,
    std::vector<PathNode>& paths, const std::vector<NativeStoreInput>& history,
    const std::set<SourceKey>& conflictedWitnesses, NativeStoreResult& result) {
    const auto* rawFacts = input.document.find("facts");
    n::NativeStackFactResult facts;
    std::uint64_t sequence = 0;
    std::string request;
    const auto* owner = input.document.find("owner");
    if (!owner || !Is(*owner, "sampleId", id.owner.sampleId) || !Is(*owner, "sessionId", id.owner.sessionId) ||
        !Is(*owner, "epoch", id.owner.epoch) || !Is(*owner, "backendInstanceId", id.owner.backendInstanceId) ||
        !Number(input.document, "recordSequence", sequence) || !sequence || !Text(input.document, "requestId", request) ||
        !rawFacts || !Evidence::DecodeNativeStackInstructionDocument(*rawFacts, facts) || facts.semanticVersion != 2 ||
        !facts.instructionCompleted || !facts.evidence || !facts.evidence->effects) {
        flows.clear();
        result.gaps.push_back(NativeStoreGap::CompletionUnproven);
        return;
    }
    const auto& evidence = *facts.evidence;
    const auto& pre = evidence.pre.frozen;
    const auto& post = evidence.post.frozen;
    if (!Matches(id, pre) || !Matches(id, post) || post.event != id.event ||
        pre.event.backendInstanceId != id.owner.backendInstanceId || !pre.event.serial ||
        evidence.pre.request.release.requestId != request || !evidence.post.selectedThreadOnlyExecutionVerified) {
        flows.clear();
        result.gaps.push_back(NativeStoreGap::IdentityMismatch);
        return;
    }
    // 只验证原指令事实；普通数据 MOV/XCHG 不授 CALL 帧或映射版本权威。
    n::NativeStackInstructionFacts verifier;
    const auto verified = verifier.Observe(evidence.pre, evidence.post);
    if (verified.gap == n::NativeStackGap::ResourceFailure) throw std::bad_alloc();
    if (!verified.instructionCompleted || !verified.evidence || !verified.evidence->effects) {
        flows.clear();
        result.gaps.push_back(NativeStoreGap::CompletionUnproven);
        return;
    }
    auto& newest = highWater[OwnerId(id)];
    if (pre.event.serial < newest || id.event.serial <= newest) {
        flows.clear();
        result.gaps.push_back(NativeStoreGap::ReplayOrReordered);
        return;
    }
    newest = id.event.serial;
    auto& flow = flows[Stream(id)];
    if (!Continuous(flow, pre)) {
        if (flow.last) result.gaps.push_back(NativeStoreGap::IntervalBroken);
        flow = {};
    }
    const bool timed = input.before && input.after && Earlier(*input.before, *input.after);
    if (!timed || (flow.lastAfter && !Earlier(*flow.lastAfter, *input.before))) {
        flow.registers = {};
        result.gaps.push_back(timed ? NativeStoreGap::TimeUnordered : NativeStoreGap::TimeUnknown);
    }
    const auto& evaluation = verified.evidence->effects->evaluation;
    const auto& plan = evaluation.plan;
    const bool exchange = MemoryExchange(*verified.evidence->effects);
    auto local = InstructionEffects(verified); // 与 History 公开入口共用完整本地效果投影。
    if (!local.supported && plan.operation != Op::Nop) {
        flow = {};
        result.gaps.push_back(NativeStoreGap::UnsupportedInstruction);
        return;
    }
    if (plan.operation == Op::Nop) { flow.last = post; flow.lastAfter = timed ? input.after : std::nullopt; return; }

    Register source{};
    if (plan.source.kind == Operand::Register) source = SourceRegister(flow, plan.source, plan.operandBytes);
    else if (plan.source.kind == Operand::Memory && plan.destination.kind == Operand::Register) {
        source = ReadMemoryOrigin(scope, input, id, pre, plan.source, plan.operandBytes, false, conflictedWitnesses, result);
    }
    // 捕获原寄存器来源在先；不能用交换后的寄存器来源给本条 store 回填。
    Register exchangedMemory{};
    if (exchange) exchangedMemory = ReadMemoryOrigin(scope, input, id, pre, plan.destination,
        plan.operandBytes, true, conflictedWitnesses, result);
    if (plan.destination.kind == Operand::Memory) {
        const auto& write = evaluation.resolved.write;
        if (!local.completed || !write || write->address != plan.destination.value || !Range(write->address, write->bytes) ||
            !write->bytes || write->bytes > write->expected.size()) {
            flow = {};
            result.gaps.push_back(NativeStoreGap::CompletionUnproven);
            return;
        }
        result.storeCompleted = NativeStoreState::Observed;
        result.instructionAddress = local.instructionAddress;
        result.destinationAddress = local.destinationAddress;
        result.before = std::move(local.before);
        result.after = std::move(local.after); // 原 Evaluate 已逐字节核完整 observed post。
        if (timed && Version(scope, input.destinationBefore, id, pre.event, input.before, write->address, write->bytes, conflictedWitnesses) &&
            Version(scope, input.destinationAfter, id, post.event, input.after, write->address, write->bytes, conflictedWitnesses) &&
            SameMapping(input.destinationBefore->region, input.destinationAfter->region))
            result.destinationVersion = input.destinationAfter;
        Propagate(input, id, source, paths, history, exchange, result);
    } else if (plan.destination.kind == Operand::Register) {
        MoveRegisters(flow, plan, std::move(source), result.inputIndex, paths);
    } else {
        flow = {};
        result.gaps.push_back(NativeStoreGap::UnsupportedInstruction);
        return;
    }
    if (exchange) {
        auto registerPlan = plan; // 原交换寄存器是写目标；不改变原计划或再解码。
        registerPlan.destination = plan.source;
        MoveRegisters(flow, registerPlan, std::move(exchangedMemory), result.inputIndex, paths);
    }
    flow.last = post;
    flow.lastAfter = timed ? input.after : std::nullopt;
}

void AnalyzeImageWrite(const NativeStoreInput& input, const Identity& id, NativeStoreResult& result) {
    const auto* write = input.document.find("imageWrite");
    const auto* binding = input.document.find("binding");
    std::uint64_t address = 0, width = 0, instruction = 0, actualInstruction = 0, creation = 0, sequence = 0, error = 0, base = 0, bytes = 0;
    std::uint32_t tid = 0;
    if (!write || !binding || !Is(input.document, "observation", "image-page-write-completed") ||
        !Flag(*write, "advanceSupported", true) || !Flag(*write, "completed", true) ||
        !Number(*write, "decodeError", error) || error || !Number(*write, "sequence", sequence) || !sequence ||
        !Number(*write, "writeAddress", address) || !Number(*write, "writeBytes", width) || !Range(address, width) ||
        !Number(input.document, "instructionAddress", instruction) || !instruction ||
        !Number(*write, "instructionAddress", actualInstruction) || instruction != actualInstruction ||
        !Dword(*write, "tid", tid) || tid != id.thread.tid || !Number(*write, "threadCreationFileTime", creation) ||
        creation != id.thread.creationFileTime || !Number(*binding, "address", base) || !Number(*binding, "rangeBytes", bytes) ||
        !Contains(base, bytes, address, width) || !ByteArray(*write, "before", width, result.before) ||
        !ByteArray(*write, "after", width, result.after)) {
        result.before.clear(); result.after.clear();
        result.gaps.push_back(NativeStoreGap::CompletionUnproven);
        return;
    }
    result.storeCompleted = NativeStoreState::Observed;
    result.instructionAddress = instruction;
    result.destinationAddress = address;
    result.gaps.push_back(NativeStoreGap::SourceReadUnproven); // No source address/operand in this archive schema.
    // This completed schema does not bind a separate pre-write event. An
    // after-only mapping snapshot cannot prove this store's content lifetime.
}

// 只消费原strict正文中的内部受控证据；不把RawOnly变成独立来源认证。
struct ObservedMovStep {
    std::size_t index = 0;
    std::uint64_t sequence = 0;
    n::NativeStackInstructionEvidence evidence;
    NativeStoreInstructionEffects local;
    bool load = false;
    bool copy = false;
};

// 原owner内的归档坐标；只供内部值关系，不绕用要求machine/boot的独立来源资格。
bool ObservedMovRef(const SampleScope& scope, const EvidenceRef& ref) noexcept {
    return !scope.projectId.empty() && !scope.sampleId.empty() && ref.projectId == scope.projectId &&
        ref.sampleId == scope.sampleId && !ref.sourceId.empty() && !ref.sourceEpoch.empty() &&
        !ref.sourceGroup.empty() && ref.raw && ref.raw->segmentOrdinal && ref.raw->sequence &&
        (!ref.eventOrdinal || *ref.eventOrdinal) && (!ref.sourceSequence || *ref.sourceSequence);
}
using ObservedMovEvent = std::tuple<OwnerKey, std::uint64_t>;
// 即使machine/boot未采集，也按原owner/event撤矛盾历史的资格；不认证外部来源。
std::optional<ObservedMovEvent> MovEvent(const SampleScope& scope, const NativeStoreInput& input) {
    const auto* event = input.document.find("event");
    std::string sample, session, epoch, backend;
    std::uint64_t serial = 0;
    if (!event || !Is(input.document, "kind", "native-stack-instruction-record-v2") ||
        !Is(input.document, "projectId", scope.projectId) ||
        !Text(input.document, "sampleId", sample) || sample != scope.sampleId ||
        !Text(input.document, "sessionId", session) || !Text(input.document, "epoch", epoch) ||
        !Text(*event, "backendInstanceId", backend) || !Number(*event, "serial", serial) || !serial) return {};
    return ObservedMovEvent{OwnerKey{sample, session, epoch, backend}, serial};
}

// 复用strict的阶段/字节绑定后，还要求本接点实际发生过完整、可比较的RPM。
bool TimedMovRead(const std::optional<n::NativeStackOperandReadPhase>& phase,
    const n::NativeStackFrozenFacts& frozen, unsigned width, std::uint64_t& frequency,
    std::uint64_t& previousEnd) noexcept {
    if (!phase || phase->event != frozen.event || phase->clockDomain != frozen.owner.backendInstanceId ||
        phase->count != 1 || frozen.memoryCount != 1) return false;
    const auto& read = phase->reads[0];
    const auto& memory = frozen.memory[0];
    if (!read.attempted || !read.succeeded || read.nativeError || read.transferredBytes != width ||
        !read.memory.complete || read.memory.count != width || !memory.complete || memory.count != width ||
        read.memory.event != frozen.event || read.memory.address != memory.address ||
        read.memory.bytes != memory.bytes || read.clockState != n::NativeStackReadClockState::Observed ||
        !read.qpcFrequency || !*read.qpcFrequency || !read.beginQpc || !*read.beginQpc || !read.endQpc ||
        *read.beginQpc > *read.endQpc || (frequency && frequency != *read.qpcFrequency) ||
        (previousEnd && previousEnd >= *read.beginQpc)) return false;
    frequency = *read.qpcFrequency;
    previousEnd = *read.endQpc;
    return true;
}

// 寄存器复制和纯load-post没有RPM；只接原capture明确保存的空阶段，不造时钟。
bool EmptyMovRead(const std::optional<n::NativeStackOperandReadPhase>& phase,
    const n::NativeStackFrozenFacts& frozen) noexcept {
    return phase && !phase->count && !frozen.memoryCount && phase->event == frozen.event &&
        phase->clockDomain == frozen.owner.backendInstanceId;
}

std::optional<ObservedMovStep> ReadObservedMov(const SampleScope& scope,
    const NativeStoreInput& input, std::size_t index) {
    if (input.intervalBoundary || input.source.phase != Phase::Complete ||
        !ObservedMovRef(scope, input.source.evidence) ||
        !Sha(input.segmentSha256) || !ArchivePosition(input.archive, input.source.evidence) ||
        input.source.operation != "native-stack-instruction-record-v2" ||
        !Is(input.document, "kind", input.source.operation) || !Is(input.document, "projectId", scope.projectId) ||
        !Is(input.document, "sampleId", scope.sampleId) || !Is(input.document, "source", "native-debug-owner") ||
        !Flag(input.document, "historical", true) || !Flag(input.document, "orderedReplayRequired", true)) return {};
    n::NativeStackFactResult facts;
    const auto* body = input.document.find("facts");
    bool resourceFailure = false;
    const bool decoded = body && Evidence::DecodeNativeStackInstructionDocument(*body, facts, &resourceFailure);
    if (resourceFailure) throw std::bad_alloc();
    if (!decoded || !facts.instructionCompleted ||
        facts.semanticVersion != 2 || !facts.evidence || !facts.evidence->effects || facts.evidence->vectorEffects) return {};
    const auto& original = *facts.evidence;
    n::NativeStackInstructionFacts verifier;
    const auto checked = verifier.Observe(original.pre, original.post);
    if (checked.gap == n::NativeStackGap::ResourceFailure) throw std::bad_alloc();
    if (!checked.instructionCompleted || !checked.evidence || !checked.evidence->effects ||
        !original.post.selectedThreadOnlyExecutionVerified) return {};
    const auto& pre = original.pre.frozen;
    const auto& post = original.post.frozen;
    const auto* owner = input.document.find("owner");
    const auto* target = input.document.find("target");
    const auto* thread = input.document.find("thread");
    const auto* event = input.document.find("event");
    std::uint64_t sequence = 0, number = 0;
    if (!owner || !target || !thread || !event || pre.owner != post.owner || pre.thread != post.thread ||
        pre.pid != post.pid || pre.tid != post.tid || pre.processCreationTime != post.processCreationTime ||
        pre.threadCreationTime != post.threadCreationTime || pre.owner.sampleId != scope.sampleId ||
        !Is(input.document, "sessionId", pre.owner.sessionId) || !Is(input.document, "epoch", pre.owner.epoch) ||
        !Is(*owner, "sampleId", pre.owner.sampleId) || !Is(*owner, "sessionId", pre.owner.sessionId) ||
        !Is(*owner, "epoch", pre.owner.epoch) || !Is(*owner, "backendInstanceId", pre.owner.backendInstanceId) ||
        input.source.evidence.sourceId != pre.owner.backendInstanceId || input.source.evidence.sourceEpoch != pre.owner.epoch ||
        !Is(*target, "processInstanceId", pre.thread.processInstanceId) ||
        !Number(*target, "pid", number) || number != pre.pid ||
        !Number(*target, "creationFileTime", number) || number != pre.processCreationTime ||
        !Is(*thread, "processInstanceId", pre.thread.processInstanceId) || !Is(*thread, "threadId", pre.thread.threadId) ||
        !Number(*thread, "tid", number) || number != pre.tid ||
        !Number(*thread, "creationFileTime", number) || number != pre.threadCreationTime ||
        !Is(*event, "backendInstanceId", post.event.backendInstanceId) ||
        !Number(*event, "serial", number) || number != post.event.serial ||
        !Number(input.document, "recordSequence", sequence) || !sequence ||
        !Is(input.document, "requestId", original.pre.request.release.requestId)) return {};
    const auto& plan = checked.evidence->effects->evaluation.plan;
    if (plan.operation != Op::Mov || (plan.operandBytes != 1 && plan.operandBytes != 2 &&
        plan.operandBytes != 4 && plan.operandBytes != 8) ||
        (plan.addressBits != 32 && plan.addressBits != 64)) return {};
    const bool load = plan.source.kind == Operand::Memory && plan.destination.kind == Operand::Register &&
        RegisterOperand(plan.destination, plan.operandBytes) && !plan.postReadCount;
    const bool store = plan.destination.kind == Operand::Memory && plan.source.kind == Operand::Register &&
        RegisterOperand(plan.source, plan.operandBytes) && plan.postReadCount == 1;
    const bool copy = RegisterOperand(plan.source, plan.operandBytes) &&
        RegisterOperand(plan.destination, plan.operandBytes) && !plan.preReadCount && !plan.postReadCount;
    if ((!load && !store && !copy) || (!copy && plan.preReadCount != 1)) return {};
    const auto local = InstructionEffects(checked);
    if (!local.supported || (store && (!local.completed || local.after.size() != plan.operandBytes)) ||
        (load && (!local.sourceMemoryAddress || local.sourceMemoryBytes.size() != plan.operandBytes))) return {};
    std::uint64_t frequency = 0, previousEnd = 0;
    if (copy) {
        if (!EmptyMovRead(original.pre.operandPrepare, pre) || !EmptyMovRead(original.pre.operandDispatch, pre) ||
            !EmptyMovRead(original.post.operandRead, post)) return {};
    } else if (!TimedMovRead(original.pre.operandPrepare, pre, plan.operandBytes, frequency, previousEnd) ||
        !TimedMovRead(original.pre.operandDispatch, pre, plan.operandBytes, frequency, previousEnd)) return {};
    if (store) {
        if (!TimedMovRead(original.post.operandRead, post, plan.operandBytes, frequency, previousEnd)) return {};
    } else if (load && !EmptyMovRead(original.post.operandRead, post)) return {};
    return ObservedMovStep{index, sequence, original, local, load, copy};
}

bool ConsecutiveMov(const std::vector<NativeStoreInput>& history,
    const ObservedMovStep& previous, const ObservedMovStep& next) noexcept {
    const auto& from = previous.evidence.post.frozen;
    const auto& to = next.evidence.pre.frozen;
    const auto& fromLocation = *history[previous.index].source.evidence.raw;
    const auto& toLocation = *history[next.index].source.evidence.raw;
    return previous.sequence != UINT64_MAX && next.sequence == previous.sequence + 1 &&
        fromLocation.segmentOrdinal != UINT64_MAX && toLocation.segmentOrdinal == fromLocation.segmentOrdinal + 1 &&
        from.owner == to.owner && from.thread == to.thread && from.pid == to.pid && from.tid == to.tid &&
        from.processCreationTime == to.processCreationTime && from.threadCreationTime == to.threadCreationTime &&
        from.event == to.event && from.registers == to.registers && from.flagsComplete && to.flagsComplete &&
        !((from.flags ^ to.flags) & ~std::uint32_t{0x10100}) &&
        previous.evidence.pre.request.release.requestId != next.evidence.pre.request.release.requestId;
}

struct ObservedMovFlow {
    ObservedMovStep read, previous;
    // 16x8是ISA字节位置，不是历史容量限制；值为本次load中确切的源字节偏移。
    std::array<std::array<std::optional<unsigned>, 8>, 16> registers{};
    std::vector<NativeStoreObservedMovRegisterMove> moves;
    explicit ObservedMovFlow(ObservedMovStep load) : read(load), previous(std::move(load)) {
        const auto& plan = read.evidence.effects->evaluation.plan;
        for (unsigned i = 0; i < plan.operandBytes; ++i)
            registers[plan.destination.registerIndex][plan.destination.registerShift / 8 + i] = i;
    }
    void Copy(const ObservedMovStep& step) {
        const auto& plan = step.evidence.effects->evaluation.plan;
        const auto& from = plan.source;
        const auto& to = plan.destination;
        std::array<std::optional<unsigned>, 8> source{};
        // 先取原source，后写destination；自复制/高低字节别名不能受覆盖顺序影响。
        for (unsigned i = 0; i < plan.operandBytes; ++i)
            source[i] = registers[from.registerIndex][from.registerShift / 8 + i];
        auto& destination = registers[to.registerIndex];
        if (plan.operandBytes == 4) destination = {}; // r32清高：已知零不充当源内存字节。
        for (unsigned i = 0; i < plan.operandBytes; ++i) destination[to.registerShift / 8 + i] = source[i];
        moves.push_back({step.index, from.registerIndex, to.registerIndex, from.registerShift, to.registerShift,
            plan.operandBytes, step.evidence.pre.frozen.registers.ip,
            step.evidence.pre.frozen.registers.gpr[from.registerIndex],
            step.evidence.pre.frozen.registers.gpr[to.registerIndex], step.evidence.post.frozen.registers.gpr[to.registerIndex],
            step.evidence.pre.frozen.event, step.evidence.post.frozen.event});
        previous = step;
    }
};

std::optional<NativeStoreObservedMovTransfer> JoinObservedMov(const NativeStoreInput& readInput,
    const ObservedMovFlow& flow, const NativeStoreInput& writeInput, const ObservedMovStep& write) {
    const auto& read = flow.read;
    const auto& from = read.evidence.post.frozen;
    const auto& to = write.evidence.pre.frozen;
    const auto& loadPlan = read.evidence.effects->evaluation.plan;
    const auto& storePlan = write.evidence.effects->evaluation.plan;
    const auto& loaded = loadPlan.destination;
    const auto& stored = storePlan.source;
    const auto& source = flow.registers[stored.registerIndex];
    const auto begin = stored.registerShift / 8;
    if (!source[begin]) return {};
    const auto offset = *source[begin];
    if (offset > loadPlan.operandBytes || storePlan.operandBytes > loadPlan.operandBytes - offset) return {};
    for (unsigned i = 0; i < storePlan.operandBytes; ++i)
        if (!source[begin + i] || *source[begin + i] != offset + i) return {};
    if (!std::equal(write.local.after.begin(), write.local.after.end(), read.local.sourceMemoryBytes.begin() + offset)) return {};
    // 只比较原同backend的实际RPM时钟；load的post没有RPM，不为它合成时间。
    std::uint64_t frequency = 0, previousEnd = 0;
    if (!TimedMovRead(read.evidence.pre.operandPrepare, read.evidence.pre.frozen, loadPlan.operandBytes, frequency, previousEnd) ||
        !TimedMovRead(read.evidence.pre.operandDispatch, read.evidence.pre.frozen, loadPlan.operandBytes, frequency, previousEnd) ||
        !TimedMovRead(write.evidence.pre.operandPrepare, to, storePlan.operandBytes, frequency, previousEnd) ||
        !TimedMovRead(write.evidence.pre.operandDispatch, to, storePlan.operandBytes, frequency, previousEnd) ||
        !TimedMovRead(write.evidence.post.operandRead, write.evidence.post.frozen, storePlan.operandBytes, frequency, previousEnd)) return {};
    NativeStoreObservedMovTransfer result;
    result.sourceInputIndex = read.index;
    result.sourceRead = readInput.source.evidence;
    result.completedStore = writeInput.source.evidence;
    result.owner = from.owner;
    result.thread = from.thread;
    result.pid = from.pid;
    result.tid = from.tid;
    result.processCreationTime = from.processCreationTime;
    result.threadCreationTime = from.threadCreationTime;
    result.readCompletedEvent = from.event;
    result.storeCompletedEvent = write.evidence.post.frozen.event;
    result.sourceAddress = *read.local.sourceMemoryAddress + offset; // 原有效读取范围内的确切字节子区间。
    result.destinationAddress = *write.local.destinationAddress;
    result.registerValue = from.registers.gpr[loaded.registerIndex];
    result.registerEncoding = loaded.registerIndex;
    result.loadRegisterShift = loaded.registerShift;
    result.storeRegisterShift = stored.registerShift;
    result.loadOperandBytes = loadPlan.operandBytes;
    result.sourceByteOffset = offset;
    result.registerMoves = flow.moves;
    result.storeRegisterEncoding = stored.registerIndex;
    result.storeRegisterValue = to.registers.gpr[stored.registerIndex];
    result.bytes = write.local.after;
    result.sourcePrepare = read.evidence.pre.operandPrepare->reads[0];
    result.sourceDispatch = read.evidence.pre.operandDispatch->reads[0];
    result.destinationPrepare = write.evidence.pre.operandPrepare->reads[0];
    result.destinationDispatch = write.evidence.pre.operandDispatch->reads[0];
    result.destinationPost = write.evidence.post.operandRead->reads[0];
    return result;
}
}

NativeStoreInstructionEffects AnalyzeNativeStoreInstructionEffects(const n::NativeStackFactResult& facts) {
    if (facts.semanticVersion != 2 || !facts.instructionCompleted || !facts.evidence || facts.evidence->vectorEffects)
        return {};
    n::NativeStackInstructionFacts verifier;
    const auto checked = verifier.Observe(facts.evidence->pre, facts.evidence->post);
    if (checked.gap == n::NativeStackGap::ResourceFailure) throw std::bad_alloc();
    return InstructionEffects(checked);
}

NativeStoreAnalysis AnalyzeNativeStorePropagation(const SampleScope& scope, const std::vector<NativeStoreInput>& orderedHistory) {
    NativeStoreAnalysis analysis;
    analysis.scope = scope;
    analysis.inputs = orderedHistory;
    analysis.records.reserve(orderedHistory.size());
    struct Seen { std::string signature; std::size_t first = 0; bool conflict = false; };
    std::map<SourceKey, Seen> seen;
    std::map<SourceKey, std::string> witnesses;
    std::set<SourceKey> conflictedWitnesses;
    using OriginalEvent = std::tuple<OwnerKey, std::string, std::uint64_t>;
    std::map<OriginalEvent, Seen> originalEvents;
    std::map<ObservedMovEvent, Seen> observedMovEvents;
    // Detect conflicts over the whole transaction BEFORE publishing any relation.
    // Hash equality is never used to authenticate data or to infer propagation.
    for (std::size_t i = 0; i < orderedHistory.size(); ++i) {
        const auto& input = orderedHistory[i];
        const auto signature = Signature(input);
        const auto [found, inserted] = seen.try_emplace(Locator(input.source.evidence), Seen{signature, i, false});
        if (!inserted && found->second.signature != signature) found->second.conflict = true;
        if (const auto key = MovEvent(scope, input)) {
            const auto [event, fresh] = observedMovEvents.try_emplace(*key, Seen{signature, i, false});
            if (!fresh && event->second.signature != signature) event->second.conflict = true;
        }
        Identity id;
        std::string kind;
        if (Text(input.document, "kind", kind) && IdentityFromDocument(scope, input.document, id)) {
            const auto [event, newEvent] = originalEvents.try_emplace(OriginalEvent{OwnerId(id), kind, id.event.serial}, Seen{signature, i, false});
            if (!newEvent && event->second.signature != signature) event->second.conflict = true;
        }
        for (const auto* proof : {&input.sourceAtRead, &input.destinationBefore, &input.destinationAfter}) {
            if (!*proof) continue;
            const auto body = Evidence::WriteJson(Witness(*proof));
            const auto key = Locator((*proof)->source.evidence);
            const auto [old, fresh] = witnesses.try_emplace(key, body);
            if (!fresh && old->second != body) conflictedWitnesses.insert(key);
        }
    }
    std::map<StreamKey, Flow> flows;
    std::map<OwnerKey, std::uint64_t> highWater;
    std::vector<PathNode> paths;
    std::optional<ObservedMovFlow> observedMovFlow; // 单load起源+连续显式reg MOV；其它边界立即断开。
    std::map<OwnerKey, std::pair<std::uint64_t, std::uint64_t>> observedMovHighWater;
    for (std::size_t i = 0; i < orderedHistory.size(); ++i) {
        const auto& input = orderedHistory[i];
        NativeStoreResult result;
        result.inputIndex = i;
        result.store = input.source.evidence;
        const auto& prior = seen.find(Locator(input.source.evidence))->second;
        Identity originalId;
        std::string originalKind;
        const bool eventConflict = Text(input.document, "kind", originalKind) && IdentityFromDocument(scope, input.document, originalId) &&
            originalEvents.find(OriginalEvent{OwnerId(originalId), originalKind, originalId.event.serial})->second.conflict;
        if (prior.conflict || eventConflict) {
            flows.clear();
            result.conflictingSource = true;
            result.gaps.push_back(NativeStoreGap::ConflictingSource);
        } else if (prior.first != i) {
            result = analysis.records[prior.first];
            result.inputIndex = i;
            result.duplicateOf = prior.first;
        } else if (input.intervalBoundary) {
            flows.clear();
            result.gaps.push_back(NativeStoreGap::ExplicitBoundary);
        } else if (!FullRef(scope, input.source.evidence) || !Sha(input.segmentSha256) ||
            !ArchivePosition(input.archive, input.source.evidence)) {
            flows.clear();
            result.gaps.push_back(NativeStoreGap::CoordinateIncomplete);
        } else if (input.source.trust != InputTrust::Validated || input.source.phase != Phase::Complete) {
            flows.clear();
            result.gaps.push_back(NativeStoreGap::SourceUnverified);
        } else {
            Identity id;
            std::string kind;
            if (!Text(input.document, "kind", kind) || kind != input.source.operation || !IdentityFromDocument(scope, input.document, id)) {
                flows.clear();
                result.gaps.push_back(NativeStoreGap::IdentityMismatch);
            } else {
                ResultIdentity(result, id);
                if (kind == "native-stack-instruction-record-v2")
                    AnalyzeStep(scope, input, id, flows, highWater, paths, orderedHistory, conflictedWitnesses, result);
                else {
                    flows.clear(); // A page write, legacy record or other boundary is not a controlled register-flow step.
                    if (kind == "native-image-write-v1") AnalyzeImageWrite(input, id, result);
                    else result.gaps.push_back(kind == "native-stack-instruction-record-v1" ?
                        NativeStoreGap::LegacySemantics : NativeStoreGap::UnsupportedDocument);
                }
            }
        }
        std::optional<ObservedMovStep> currentMov;
        const auto movEvent = MovEvent(scope, input);
        const bool movConflict = movEvent && observedMovEvents.find(*movEvent)->second.conflict;
        if (!prior.conflict && !eventConflict && !movConflict && prior.first == i)
            currentMov = ReadObservedMov(scope, input, i);
        if (movEvent) {
            auto& watermark = observedMovHighWater[std::get<0>(*movEvent)];
            std::uint64_t sequence = 0;
            Number(input.document, "recordSequence", sequence);
            const auto serial = std::get<1>(*movEvent);
            if (serial <= watermark.first || sequence <= watermark.second) currentMov.reset();
            watermark.first = (std::max)(watermark.first, serial);
            watermark.second = (std::max)(watermark.second, sequence);
        }
        if (!currentMov) observedMovFlow.reset();
        else if (currentMov->load) observedMovFlow.emplace(std::move(*currentMov));
        else if (observedMovFlow) {
            if (!ConsecutiveMov(orderedHistory, observedMovFlow->previous, *currentMov)) observedMovFlow.reset();
            else if (currentMov->copy) observedMovFlow->Copy(*currentMov);
            else {
                result.observedMovTransfer = JoinObservedMov(orderedHistory[observedMovFlow->read.index], *observedMovFlow, input, *currentMov);
                observedMovFlow.reset(); // store关闭本链；不跨后续内存操作延续寄存器资格。
            }
        }
        analysis.records.push_back(std::move(result));
    }
    return analysis;
}

NativeStoreExecutionAssociation AssociateNativeStoreExecution(const NativeStoreAnalysis& analysis,
    std::size_t storeInputIndex, const NativeStoreExecutionInput& input) {
    NativeStoreExecutionAssociation result;
    result.input = input;
    auto& execution = result.observation;
    execution.header = input.source;
    Identity executor;
    std::string kind, observation;
    std::uint64_t instruction = 0, nextInstruction = 0;
    if (input.source.trust != InputTrust::Validated || input.source.phase != Phase::Observation ||
        !FullRef(analysis.scope, input.source.evidence) || !Sha(input.segmentSha256) ||
        !ArchivePosition(input.archive, input.source.evidence) || !Text(input.document, "kind", kind) ||
        (kind != "native-execution-v1" && kind != "native-execution-v2" && kind != "native-execution-v3" &&
            kind != "native-execution-v4" && kind != "native-execution-v5") || input.source.operation != kind ||
        !IdentityFromDocument(analysis.scope, input.document, executor) ||
        !Text(input.document, "observation", observation) ||
        (observation != "instruction-completed" && observation != "execution-enter-attempt") ||
        !Number(input.document, "instructionAddress", instruction) || !instruction ||
        (observation == "instruction-completed" &&
            (!Number(input.document, "nextInstructionAddress", nextInstruction) || !nextInstruction))) {
        result.gaps.push_back(NativeStoreGap::ExecutionUnproven);
        return result;
    }
    execution.observedThread = executor.thread;
    execution.instructionPointer = instruction; // The instruction start, never the TF post RIP.
    execution.state = observation == "instruction-completed" ? ExecutionState::Executed : ExecutionState::FetchAttempt;
    bool versionKnown = Version(analysis.scope, input.versionAtExecution, executor, executor.event,
        input.source.time, instruction, 1, {});
    if (versionKnown) {
        const auto signature = Evidence::WriteJson(Witness(input.versionAtExecution));
        for (const auto& original : analysis.inputs) {
            for (const auto* proof : {&original.sourceAtRead, &original.destinationBefore, &original.destinationAfter}) {
                if (*proof && SameLocation((*proof)->source.evidence, input.versionAtExecution->source.evidence) &&
                    Evidence::WriteJson(Witness(*proof)) != signature) versionKnown = false;
            }
        }
    }
    if (versionKnown)
        execution.regionAtExecution = input.versionAtExecution->region;
    result.execution = execution.state; // Independent execution fact can survive missing propagation/version proof.
    if (storeInputIndex >= analysis.records.size() || storeInputIndex >= analysis.inputs.size()) {
        result.gaps.push_back(NativeStoreGap::CompletionUnproven);
        return result;
    }
    const auto& store = analysis.records[storeInputIndex];
    const auto& original = analysis.inputs[storeInputIndex];
    if (store.storeCompleted != NativeStoreState::Observed || store.conflictingSource || !store.writer ||
        !store.destinationAddress || !SameProcess(store.writer->owner, execution.observedThread->owner) ||
        !Contains(*store.destinationAddress, store.after.size(), *execution.instructionPointer, 1) ||
        SameLocation(store.store, execution.header.evidence) ||
        (store.completedEvent && *store.completedEvent == executor.event)) {
        result.gaps.push_back(NativeStoreGap::ExecutionUnproven);
        return result;
    }
    if (!store.destinationVersion || !execution.regionAtExecution || !store.destinationVersion->region.contentVersion ||
        !execution.regionAtExecution->contentVersion ||
        store.destinationVersion->region != *execution.regionAtExecution) {
        result.gaps.push_back(NativeStoreGap::ExecutionVersionUnknown);
        return result;
    }
    if (!original.after || !execution.header.time || !Earlier(*original.after, *execution.header.time)) {
        result.gaps.push_back(NativeStoreGap::TimeUnordered);
        return result;
    }
    if (execution.state == ExecutionState::Executed) {
        result.sameStoredContentObserved = NativeStoreState::Observed;
        result.completedStore = store.store;
    }
    return result;
}
} // namespace Ksword::BehaviorAnalysis::Detection
