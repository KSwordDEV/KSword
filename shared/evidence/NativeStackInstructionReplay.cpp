#include "NativeStackInstructionReplay.h"
#include "NativeStackInstructionEffectsProjection.h"
#include "NativeStackXmmProjection.h"
#include "NativeStackStringProjection.h"
#include "NativeStackSlotObservationProjection.h"

#include <algorithm>
#include <charconv>
#include <initializer_list>
#include <limits>
#include <new>
#include <stdexcept>
#include <string_view>
#include <type_traits>
#include <utility>

namespace Ksword::Evidence {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using V = JsonValue;
// Numeric IDs are the existing serializer contract and the companion schema.
static_assert(static_cast<unsigned>(n::NativeStackGap::BudgetExceeded) == 18);
static_assert(static_cast<unsigned>(n::NativeStackGap::ResourceFailure) == 19);

[[noreturn]] void Invalid() { throw std::invalid_argument("invalid-native-stack-instruction"); }
void Require(bool condition) { if (!condition) Invalid(); }

// Also rejects duplicate members in manually constructed JsonValue objects;
// ParseJson's duplicate-key rejection alone is not the decoder's boundary.
void Object(const V& value, std::initializer_list<std::string_view> keys)
{
    const auto* object = value.asObject();
    Require(object && object->size() == keys.size());
    for (const auto key : keys) {
        std::size_t count = 0;
        for (const auto& member : *object) if (member.first == key) ++count;
        Require(count == 1);
    }
}
void OptionalObject(const V& value, std::initializer_list<std::string_view> required,
    std::initializer_list<std::string_view> optional)
{
    const auto* object = value.asObject();
    Require(object != nullptr);
    for (const auto key : required) Require(value.find(key) != nullptr);
    for (const auto& member : *object) {
        Require(std::find(required.begin(), required.end(), member.first) != required.end() ||
            std::find(optional.begin(), optional.end(), member.first) != optional.end());
        Require(std::count_if(object->begin(), object->end(), [&](const auto& other) {
            return other.first == member.first;
        }) == 1);
    }
}
const V& Field(const V& value, std::string_view name)
{
    const auto* field = value.find(name);
    Require(field != nullptr);
    return *field;
}
std::string Text(const V& value)
{
    std::string text;
    Require(value.type() == JsonType::String && value.tryGetString(text));
    return text;
}
bool Boolean(const V& value)
{
    bool result = false;
    Require(value.type() == JsonType::Bool && value.tryGetBool(result));
    return result;
}
template<class T = std::uint64_t> T Number(const V& value)
{
    static_assert(std::is_unsigned_v<T>);
    const auto text = Text(value);
    Require(!text.empty() && (text.size() == 1 || text.front() != '0'));
    for (const char c : text) Require(c >= '0' && c <= '9');
    std::uint64_t result = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), result);
    Require(parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() &&
        result <= (std::numeric_limits<T>::max)());
    return static_cast<T>(result);
}
template<class T> std::optional<T> OptionalNumber(const V& value)
{
    return value.isNull() ? std::nullopt : std::optional<T>{Number<T>(value)};
}
template<class E> E Enum(const V& value, E last)
{
    const auto number = Number(value);
    Require(number <= static_cast<std::uint64_t>(last));
    return static_cast<E>(number);
}
const JsonArray& Array(const V& value)
{
    const auto* array = value.asArray();
    Require(array != nullptr);
    return *array;
}
unsigned Nibble(char c)
{
    if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
    Invalid();
}
template<std::size_t N> void Bytes(const V& value, std::array<std::uint8_t, N>& bytes, std::size_t count)
{
    Require(count <= N);
    const auto text = Text(value);
    Require(text.size() == count * 2);
    for (std::size_t i = 0; i < count; ++i)
        bytes[i] = static_cast<std::uint8_t>((Nibble(text[2 * i]) << 4) | Nibble(text[2 * i + 1]));
}
n::NativeEventKey Event(const V& value)
{
    Object(value, {"backendInstanceId", "serial"});
    return {Text(Field(value, "backendInstanceId")), Number(Field(value, "serial"))};
}
std::optional<n::NativeEventKey> OptionalEvent(const V& value)
{
    return value.isNull() ? std::nullopt : std::optional<n::NativeEventKey>{Event(value)};
}
n::OwnerIdentity Owner(const V& value)
{
    Object(value, {"sampleId", "sessionId", "epoch", "backendInstanceId"});
    return {Text(Field(value, "sampleId")), Text(Field(value, "sessionId")),
        Text(Field(value, "epoch")), Text(Field(value, "backendInstanceId"))};
}
n::ThreadIdentity Thread(const V& value)
{
    Object(value, {"threadId", "processInstanceId"});
    return {Text(Field(value, "threadId")), Text(Field(value, "processInstanceId"))};
}
n::NativeStepRequest Request(const V& value)
{
    Object(value, {"release", "thread", "tid", "threadCreationTime", "mode"});
    const auto& release = Field(value, "release");
    Object(release, {"owner", "groupId", "stopId", "event", "requestId", "expectedStateRevision"});
    n::NativeStepRequest result;
    result.release = {Owner(Field(release, "owner")), Text(Field(release, "groupId")),
        Text(Field(release, "stopId")), Event(Field(release, "event")), Text(Field(release, "requestId")),
        Number(Field(release, "expectedStateRevision"))};
    result.thread = Thread(Field(value, "thread"));
    result.tid = Number<std::uint32_t>(Field(value, "tid"));
    result.threadCreationTime = Number(Field(value, "threadCreationTime"));
    result.mode = Enum(Field(value, "mode"), n::NativeStepMode::Out);
    return result;
}
n::NativeStackRegionFacts Region(const V& value)
{
    Object(value, {"stackInstanceId", "mappingLifetimeId", "regionVersion", "lifetimeSource", "lifetimeRecordId",
        "capturedEvent", "lifetimeVerified", "continuousFromEvent", "allocationBase", "regionBase", "regionBytes",
        "stackLimit", "stackBase", "memoryState", "memoryType", "protection"});
    n::NativeStackRegionFacts result;
    result.stackInstanceId = Text(Field(value, "stackInstanceId"));
    result.mappingLifetimeId = Text(Field(value, "mappingLifetimeId"));
    result.regionVersion = Text(Field(value, "regionVersion"));
    result.lifetimeSource = Text(Field(value, "lifetimeSource"));
    result.lifetimeRecordId = Text(Field(value, "lifetimeRecordId"));
    result.capturedEvent = Event(Field(value, "capturedEvent"));
    result.lifetimeVerified = Boolean(Field(value, "lifetimeVerified"));
    result.continuousFromEvent = OptionalEvent(Field(value, "continuousFromEvent"));
    result.allocationBase = Number(Field(value, "allocationBase"));
    result.regionBase = Number(Field(value, "regionBase"));
    result.regionBytes = Number(Field(value, "regionBytes"));
    result.stackLimit = Number(Field(value, "stackLimit"));
    result.stackBase = Number(Field(value, "stackBase"));
    result.memoryState = Number<std::uint32_t>(Field(value, "memoryState"));
    result.memoryType = Number<std::uint32_t>(Field(value, "memoryType"));
    result.protection = Number<std::uint32_t>(Field(value, "protection"));
    return result;
}
n::NativeStackFrozenFacts Frozen(const V& value, bool version2)
{
    if (version2) {
        OptionalObject(value, {"owner", "event", "thread", "pid", "tid", "processCreationTime", "threadCreationTime",
            "nativeAmd64", "registersComplete", "registers", "stack", "memory", "flags", "flagsComplete"}, {"xmm"});
    } else {
        Object(value, {"owner", "event", "thread", "pid", "tid", "processCreationTime", "threadCreationTime",
            "nativeAmd64", "registersComplete", "registers", "stack", "memory"});
    }
    n::NativeStackFrozenFacts result;
    result.owner = Owner(Field(value, "owner"));
    result.event = Event(Field(value, "event"));
    result.thread = Thread(Field(value, "thread"));
    result.pid = Number<std::uint32_t>(Field(value, "pid"));
    result.tid = Number<std::uint32_t>(Field(value, "tid"));
    result.processCreationTime = Number(Field(value, "processCreationTime"));
    result.threadCreationTime = Number(Field(value, "threadCreationTime"));
    result.nativeAmd64 = Boolean(Field(value, "nativeAmd64"));
    result.registersComplete = Boolean(Field(value, "registersComplete"));
    if (version2) {
        result.flags = Number<std::uint32_t>(Field(value, "flags"));
        result.flagsComplete = Boolean(Field(value, "flagsComplete"));
        if (const auto* xmm = value.find("xmm")) {
            result.xmm = ReadNativeStackXmmDocument(*xmm);
            Require(result.xmm->event == result.event);
        }
    }
    const auto& registers = Field(value, "registers");
    Object(registers, {"ip", "gpr"});
    result.registers.ip = Number(Field(registers, "ip"));
    const auto& gpr = Array(Field(registers, "gpr"));
    Require(gpr.size() == result.registers.gpr.size());
    for (std::size_t i = 0; i < gpr.size(); ++i) result.registers.gpr[i] = Number(gpr[i]);
    result.stack = Region(Field(value, "stack"));
    const auto& memory = Array(Field(value, "memory"));
    Require(memory.size() <= result.memory.size());
    result.memoryCount = memory.size();
    for (std::size_t i = 0; i < memory.size(); ++i) {
        const auto& item = memory[i];
        Object(item, {"event", "address", "bytes", "count", "complete"});
        auto& m = result.memory[i];
        m.event = Event(Field(item, "event"));
        m.address = Number(Field(item, "address"));
        m.count = Number<std::size_t>(Field(item, "count"));
        Bytes(Field(item, "bytes"), m.bytes, m.count);
        m.complete = Boolean(Field(item, "complete"));
        Require(m.count <= (std::numeric_limits<std::uint64_t>::max)() - m.address);
        // A contradictory duplicate cannot choose which raw byte gets replayed.
        for (std::size_t j = 0; j < i; ++j) {
            const auto& previous = result.memory[j];
            if (previous.event != m.event) continue;
            const auto begin = (std::max)(previous.address, m.address);
            const auto end = (std::min)(previous.address + previous.count, m.address + m.count);
            for (auto at = begin; at < end; ++at)
                Require(previous.bytes[static_cast<std::size_t>(at - previous.address)] ==
                    m.bytes[static_cast<std::size_t>(at - m.address)]);
        }
    }
    return result;
}
std::optional<n::NativeStepPeerFailure> PeerFailure(const V& value)
{
    if (value.isNull()) return std::nullopt;
    OptionalObject(value, {"pid", "tid", "creationTime", "preparing", "nativeStatus", "terminating", "waitResult",
        "waitError", "exitTime", "timesError", "exitCode", "exitCodeError"}, {"resumePreviousCount"});
    n::NativeStepPeerFailure result;
    result.pid = Number<std::uint32_t>(Field(value, "pid"));
    result.tid = Number<std::uint32_t>(Field(value, "tid"));
    result.creationTime = Number(Field(value, "creationTime"));
    result.preparing = Boolean(Field(value, "preparing"));
    result.nativeStatus = Number<std::uint32_t>(Field(value, "nativeStatus"));
    result.terminating = Boolean(Field(value, "terminating"));
    result.waitResult = Number<std::uint32_t>(Field(value, "waitResult"));
    result.waitError = Number<std::uint32_t>(Field(value, "waitError"));
    result.exitTime = OptionalNumber<std::uint64_t>(Field(value, "exitTime"));
    result.timesError = Number<std::uint32_t>(Field(value, "timesError"));
    result.exitCode = OptionalNumber<std::uint32_t>(Field(value, "exitCode"));
    result.exitCodeError = Number<std::uint32_t>(Field(value, "exitCodeError"));
    if (const auto* previous = value.find("resumePreviousCount")) {
        result.resumePreviousCount = Number<std::uint32_t>(*previous);
        Require(*result.resumePreviousCount == 0 && result.pid && result.tid && result.creationTime &&
            !result.preparing && !result.nativeStatus && !result.terminating);
    }
    return result;
}
n::NativeStackCompletionFacts Completion(const V& value)
{
    OptionalObject(value, {"request", "state", "stage", "win32Error", "startIp", "startSp", "destination", "observedIp",
        "observedSp", "observedEvent", "stopGroupId", "resourcesRestored", "peerFailure"}, {"stackCaptureFailureStage"});
    n::NativeStackCompletionFacts result;
    result.request = Request(Field(value, "request"));
    result.state = Enum(Field(value, "state"), n::NativeStepState::IterationObserved);
    result.stage = Text(Field(value, "stage"));
    result.win32Error = Number<std::uint32_t>(Field(value, "win32Error"));
    result.startIp = Number(Field(value, "startIp"));
    result.startSp = Number(Field(value, "startSp"));
    result.destination = OptionalNumber<std::uint64_t>(Field(value, "destination"));
    result.observedIp = OptionalNumber<std::uint64_t>(Field(value, "observedIp"));
    result.observedSp = OptionalNumber<std::uint64_t>(Field(value, "observedSp"));
    result.observedEvent = OptionalEvent(Field(value, "observedEvent"));
    if (!Field(value, "stopGroupId").isNull()) result.stopGroupId = Text(Field(value, "stopGroupId"));
    result.resourcesRestored = Boolean(Field(value, "resourcesRestored"));
    result.peerFailure = PeerFailure(Field(value, "peerFailure"));
    if (const auto* failure = value.find("stackCaptureFailureStage")) result.stackCaptureFailureStage = Text(*failure);
    return result;
}
std::optional<n::NativeStackTargetValidation> Validation(const V& value)
{
    if (value.isNull()) return std::nullopt;
    Object(value, {"event", "targetIp", "validity", "source", "recordId"});
    return n::NativeStackTargetValidation{Event(Field(value, "event")), Number(Field(value, "targetIp")),
        Enum(Field(value, "validity"), n::NativeStackTargetValidity::Invalid),
        Text(Field(value, "source")), Text(Field(value, "recordId"))};
}
void VectorMemory(const V& value, std::vector<n::NativeStackMemoryBytes>& output)
{
    for (const auto& item : Array(value)) {
        Object(item, {"event", "address", "bytes", "count", "complete"});
        n::NativeStackMemoryBytes m;
        m.event = Event(Field(item, "event")); m.address = Number(Field(item, "address"));
        m.count = Number<std::size_t>(Field(item, "count"));
        Bytes(Field(item, "bytes"), m.bytes, m.count);
        m.complete = Boolean(Field(item, "complete"));
        output.push_back(std::move(m));
    }
}
n::NativeStackOperandReadPhase OperandReadPhase(const V& value);
void VectorReads(const V& value, std::vector<n::NativeStackOperandReadPhase>& output)
{
    for (const auto& item : Array(value)) output.push_back(OperandReadPhase(item));
}
n::NativeStackPreFacts Pre(const V& value, bool version2)
{
    OptionalObject(value, {"request", "frozen", "instruction", "instructionBytes", "heldEventVerified",
        "instructionVerifiedAtDispatch", "operandBytesVerifiedAtDispatch"}, {"vectorWriteRevision", "vectorMemoryPrepare",
        "vectorMemoryDispatch", "vectorReadPrepare", "vectorReadDispatch", "stringWriteRevision"});
    n::NativeStackPreFacts result;
    result.semanticVersion = version2 ? 2u : 1u;
    if (const auto* revision = value.find("stringWriteRevision")) {
        const auto parsedRevision = Number<unsigned>(*revision);
        Require(version2 && parsedRevision >= 1 && parsedRevision <= n::NativeStackStringWriteRevision);
        result.stringWriteRevision = parsedRevision;
    }
    if (const auto* revision = value.find("vectorWriteRevision")) {
        const auto parsedRevision = Number<unsigned>(*revision);
        Require(version2 && parsedRevision >= n::NativeStackVectorWriteLegacy && parsedRevision <= n::NativeStackVectorWriteCurrent);
        result.vectorWriteRevision = parsedRevision;
        VectorMemory(Field(value, "vectorMemoryPrepare"), result.vectorMemoryPrepare);
        VectorMemory(Field(value, "vectorMemoryDispatch"), result.vectorMemoryDispatch);
        VectorReads(Field(value, "vectorReadPrepare"), result.vectorReadPrepare);
        VectorReads(Field(value, "vectorReadDispatch"), result.vectorReadDispatch);
    } else {
        Require(!value.find("vectorMemoryPrepare") && !value.find("vectorMemoryDispatch") &&
            !value.find("vectorReadPrepare") && !value.find("vectorReadDispatch"));
    }
    result.request = Request(Field(value, "request"));
    result.frozen = Frozen(Field(value, "frozen"), version2);
    result.instructionBytes = Number<std::size_t>(Field(value, "instructionBytes"));
    Bytes(Field(value, "instruction"), result.instruction, result.instructionBytes);
    result.heldEventVerified = Boolean(Field(value, "heldEventVerified"));
    result.instructionVerifiedAtDispatch = Boolean(Field(value, "instructionVerifiedAtDispatch"));
    result.operandBytesVerifiedAtDispatch = Boolean(Field(value, "operandBytesVerifiedAtDispatch"));
    return result;
}
n::NativeStackPostFacts Post(const V& value, bool version2)
{
    OptionalObject(value, {"completion", "frozen", "eventCode", "exceptionCode", "firstChance", "observedDr6",
        "ownSingleInstructionTrapVerified", "selectedThreadOnlyExecutionVerified", "targetValidation"}, {"vectorMemory", "vectorRead"});
    n::NativeStackPostFacts result;
    result.completion = Completion(Field(value, "completion"));
    Require(version2 || result.completion.state != n::NativeStepState::IterationObserved);
    Require(version2 || !result.completion.stackCaptureFailureStage);
    result.frozen = Frozen(Field(value, "frozen"), version2);
    result.eventCode = Number<std::uint32_t>(Field(value, "eventCode"));
    result.exceptionCode = Number<std::uint32_t>(Field(value, "exceptionCode"));
    result.firstChance = Boolean(Field(value, "firstChance"));
    result.observedDr6 = Number(Field(value, "observedDr6"));
    result.ownSingleInstructionTrapVerified = Boolean(Field(value, "ownSingleInstructionTrapVerified"));
    result.selectedThreadOnlyExecutionVerified = Boolean(Field(value, "selectedThreadOnlyExecutionVerified"));
    result.targetValidation = Validation(Field(value, "targetValidation"));
    if (value.find("vectorMemory") || value.find("vectorRead")) {
        Require(version2);
        VectorMemory(Field(value, "vectorMemory"), result.vectorMemory);
        VectorReads(Field(value, "vectorRead"), result.vectorRead);
    }
    return result;
}
n::NativeStackOperandReadPhase OperandReadPhase(const V& value)
{
    Object(value, {"event", "clockDomain", "reads"});
    n::NativeStackOperandReadPhase result;
    result.event = Event(Field(value, "event"));
    result.clockDomain = Text(Field(value, "clockDomain"));
    Require(!result.clockDomain.empty() && result.event.serial &&
        result.clockDomain == result.event.backendInstanceId);
    const auto& reads = Array(Field(value, "reads"));
    Require(reads.size() <= result.reads.size());
    result.count = reads.size();
    for (std::size_t i = 0; i < reads.size(); ++i) {
        const auto& item = reads[i];
        Object(item, {"operandIndex", "memory", "attempted", "succeeded", "transferredBytes", "nativeError",
            "clockState", "qpcFrequency", "beginQpc", "endQpc"});
        Require(Number<std::size_t>(Field(item, "operandIndex")) == i);
        auto& r = result.reads[i];
        auto& m = r.memory;
        const auto& memory = Field(item, "memory");
        Object(memory, {"event", "address", "bytes", "count", "complete"});
        m.event = Event(Field(memory, "event"));
        m.address = Number(Field(memory, "address"));
        m.count = Number<std::size_t>(Field(memory, "count"));
        Bytes(Field(memory, "bytes"), m.bytes, m.count);
        m.complete = Boolean(Field(memory, "complete"));
        Require(m.event == result.event && m.address && m.count &&
            m.count <= (std::numeric_limits<std::uint64_t>::max)() - m.address);
        r.attempted = Boolean(Field(item, "attempted"));
        r.succeeded = Boolean(Field(item, "succeeded"));
        r.transferredBytes = Number<std::size_t>(Field(item, "transferredBytes"));
        r.nativeError = Number<std::uint32_t>(Field(item, "nativeError"));
        r.clockState = Enum(Field(item, "clockState"), n::NativeStackReadClockState::Unordered);
        r.qpcFrequency = OptionalNumber<std::uint64_t>(Field(item, "qpcFrequency"));
        r.beginQpc = OptionalNumber<std::uint64_t>(Field(item, "beginQpc"));
        r.endQpc = OptionalNumber<std::uint64_t>(Field(item, "endQpc"));
        constexpr auto maxQpc = static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)());
        Require(!r.qpcFrequency || (*r.qpcFrequency > 0 && *r.qpcFrequency <= maxQpc));
        Require((!r.beginQpc || *r.beginQpc <= maxQpc) && (!r.endQpc || *r.endQpc <= maxQpc));
        Require(r.transferredBytes <= m.count && (!r.succeeded || (r.attempted && !r.nativeError)));
        Require(!m.complete || (r.attempted && r.succeeded && r.transferredBytes == m.count));
        const bool allClock = r.qpcFrequency && r.beginQpc && r.endQpc;
        if (!r.attempted) {
            Require(!r.succeeded && !r.transferredBytes && !r.nativeError && !m.complete &&
                !r.qpcFrequency && !r.beginQpc && !r.endQpc &&
                r.clockState == n::NativeStackReadClockState::NotAttempted);
        } else if (!allClock) {
            Require(r.clockState == n::NativeStackReadClockState::Unavailable);
        } else {
            // A reversed pair is only raw Unordered diagnostics, never a
            // validated time window. Clock failure cannot undo the RPM result.
            Require(r.clockState == (*r.beginQpc <= *r.endQpc ?
                n::NativeStackReadClockState::Observed : n::NativeStackReadClockState::Unordered));
        }
    }
    return result;
}
void BindOperandPhase(const n::NativeStackOperandReadPhase& phase, const n::NativeStackFrozenFacts& frozen,
    bool exact)
{
    Require(phase.event == frozen.event && phase.clockDomain == frozen.owner.backendInstanceId &&
        phase.count <= frozen.memoryCount && (!exact || phase.count == frozen.memoryCount));
    for (std::size_t i = 0; i < phase.count; ++i) {
        const auto& a = phase.reads[i].memory;
        const auto& b = frozen.memory[i];
        Require(a.event == b.event && a.address == b.address && a.count == b.count);
        if (exact) Require(a.complete == b.complete &&
            std::equal(a.bytes.begin(), a.bytes.begin() + a.count, b.bytes.begin()));
    }
}
void ReadOperandCapture(const V& value, n::NativeStackInstructionEvidence& evidence)
{
    Object(value, {"revision", "prepare", "dispatch", "post"});
    Require(Number(Field(value, "revision")) == 1);
    auto& pre = evidence.pre;
    auto& post = evidence.post;
    Require(pre.frozen.owner == post.frozen.owner); // No cross-owner clock normalization.
    pre.operandPrepare = OperandReadPhase(Field(value, "prepare"));
    post.operandRead = OperandReadPhase(Field(value, "post"));
    if (!Field(value, "dispatch").isNull()) pre.operandDispatch = OperandReadPhase(Field(value, "dispatch"));
    Require(!pre.operandBytesVerifiedAtDispatch || pre.operandDispatch.has_value());
    BindOperandPhase(*pre.operandPrepare, pre.frozen, true);
    BindOperandPhase(*post.operandRead, post.frozen, true);
    if (pre.operandDispatch) BindOperandPhase(*pre.operandDispatch, pre.frozen, pre.operandBytesVerifiedAtDispatch);
    // QPF is recorded from each invocation. Sharing the owner domain requires
    // consistent units; it does not establish cross-source comparability.
    std::optional<std::uint64_t> frequency, previousEnd;
    const auto checkOrder = [&](const n::NativeStackOperandReadPhase& phase) {
        for (std::size_t i = 0; i < phase.count; ++i) {
            const auto& read = phase.reads[i];
            if (read.qpcFrequency) {
                Require(!frequency || *frequency == *read.qpcFrequency);
                frequency = read.qpcFrequency;
            }
            if (read.clockState == n::NativeStackReadClockState::Observed) {
                Require(!previousEnd || *previousEnd <= *read.beginQpc);
                previousEnd = read.endQpc;
            }
        }
    };
    checkOrder(*pre.operandPrepare);
    if (pre.operandDispatch) checkOrder(*pre.operandDispatch);
    checkOrder(*post.operandRead);
}
void BindVectorCapture(const n::NativeStackPreFacts& pre, const n::NativeStackPostFacts& post)
{
    const auto bind = [&](const std::vector<n::NativeStackOperandReadPhase>& phases,
        const std::vector<n::NativeStackMemoryBytes>& blocks, const n::NativeStackFrozenFacts& frozen) {
        std::size_t index = 0;
        for (const auto& phase : phases) {
            Require(phase.event == frozen.event && phase.clockDomain == frozen.owner.backendInstanceId);
            for (std::size_t i = 0; i < phase.count; ++i) {
                Require(index < blocks.size());
                const auto& a = phase.reads[i].memory;
                const auto& b = blocks[index++];
                Require(a.event == b.event && a.address == b.address && a.count == b.count && a.complete == b.complete &&
                    std::equal(a.bytes.begin(), a.bytes.begin() + a.count, b.bytes.begin()));
            }
        }
        Require(index == blocks.size());
    };
    bind(pre.vectorReadPrepare, pre.vectorMemoryPrepare, pre.frozen);
    bind(pre.vectorReadDispatch, pre.vectorMemoryDispatch, pre.frozen);
    bind(post.vectorRead, post.vectorMemory, post.frozen);
    std::optional<std::uint64_t> frequency, previousEnd;
    const auto order = [&](const std::vector<n::NativeStackOperandReadPhase>& phases) {
        for (const auto& phase : phases) for (std::size_t i = 0; i < phase.count; ++i) {
            const auto& read = phase.reads[i];
            if (read.qpcFrequency) {
                Require(!frequency || *frequency == *read.qpcFrequency);
                frequency = read.qpcFrequency;
            }
            if (read.clockState == n::NativeStackReadClockState::Observed) {
                Require(!previousEnd || *previousEnd <= *read.beginQpc);
                previousEnd = read.endQpc;
            }
        }
    };
    order(pre.vectorReadPrepare); order(pre.vectorReadDispatch); order(post.vectorRead);
}
template<std::size_t N> void Reads(const V& value, std::array<n::NativeStackReadRange, N>& ranges, std::size_t& count)
{
    const auto& array = Array(value);
    Require(array.size() <= ranges.size());
    count = array.size();
    for (std::size_t i = 0; i < count; ++i) {
        Object(array[i], {"address", "bytes"});
        ranges[i] = {Number(Field(array[i], "address")), Number<std::size_t>(Field(array[i], "bytes"))};
        Require(ranges[i].bytes <= 8 && ranges[i].bytes <=
            (std::numeric_limits<std::uint64_t>::max)() - ranges[i].address);
    }
}
n::NativeStackInstructionPlan Plan(const V& value, bool version2)
{
    Object(value, {"kind", "gap", "instructionBytes", "nextIp", "expectedSp", "slotAddress", "writeAddress",
        "writeBytes", "storeBytes", "callTarget", "indirectPointerAddress", "preReads", "postReads"});
    n::NativeStackInstructionPlan result;
    result.kind = Enum(Field(value, "kind"), version2 ? n::NativeStackInstructionKind::Sse2Effect : n::NativeStackInstructionKind::StackAdjust);
    result.gap = Enum(Field(value, "gap"), n::NativeStackGap::ResourceFailure);
    result.instructionBytes = Number<std::size_t>(Field(value, "instructionBytes"));
    Require(result.instructionBytes <= 15);
    result.nextIp = Number(Field(value, "nextIp"));
    result.expectedSp = Number(Field(value, "expectedSp"));
    result.slotAddress = Number(Field(value, "slotAddress"));
    result.writeAddress = Number(Field(value, "writeAddress"));
    result.writeBytes = Number<std::size_t>(Field(value, "writeBytes"));
    Bytes(Field(value, "storeBytes"), result.storeBytes,
        (result.kind == n::NativeStackInstructionKind::VectorStore || result.kind == n::NativeStackInstructionKind::StringStore ||
            result.kind == n::NativeStackInstructionKind::Sse2Effect) ? 0 : result.writeBytes);
    result.callTarget = OptionalNumber<std::uint64_t>(Field(value, "callTarget"));
    result.indirectPointerAddress = OptionalNumber<std::uint64_t>(Field(value, "indirectPointerAddress"));
    Reads(Field(value, "preReads"), result.preReads, result.preReadCount);
    Reads(Field(value, "postReads"), result.postReads, result.postReadCount);
    return result;
}
n::NativeStackFrameFact Frame(const V& value)
{
    Object(value, {"key", "callStartEvent", "callRequestId", "callIp", "calleeIp", "returnIp", "initialSlotBytes"});
    const auto& key = Field(value, "key");
    Object(key, {"owner", "thread", "callCompletedEvent", "stackInstanceId", "mappingLifetimeId", "regionVersion", "slotAddress"});
    n::NativeStackFrameFact result;
    result.key = {Owner(Field(key, "owner")), Thread(Field(key, "thread")), Event(Field(key, "callCompletedEvent")),
        Text(Field(key, "stackInstanceId")), Text(Field(key, "mappingLifetimeId")), Text(Field(key, "regionVersion")),
        Number(Field(key, "slotAddress"))};
    result.callStartEvent = Event(Field(value, "callStartEvent"));
    result.callRequestId = Text(Field(value, "callRequestId"));
    result.callIp = Number(Field(value, "callIp"));
    result.calleeIp = Number(Field(value, "calleeIp"));
    result.returnIp = Number(Field(value, "returnIp"));
    Bytes(Field(value, "initialSlotBytes"), result.initialSlotBytes, result.initialSlotBytes.size());
    return result;
}
std::optional<n::NativeStackFrameFact> OptionalFrame(const V& value)
{
    return value.isNull() ? std::nullopt : std::optional<n::NativeStackFrameFact>{Frame(value)};
}
n::NativeStackSlotWriteFact Write(const V& value)
{
    Object(value, {"frame", "event", "writeAddress", "overlapAddress", "writeBytes", "overlapBytes", "before", "after",
        "frameAliveAtWrite", "actualWriteObserved"});
    n::NativeStackSlotWriteFact result;
    result.frame = Frame(Field(value, "frame"));
    result.event = Event(Field(value, "event"));
    result.writeAddress = Number(Field(value, "writeAddress"));
    result.overlapAddress = Number(Field(value, "overlapAddress"));
    result.writeBytes = Number<std::size_t>(Field(value, "writeBytes"));
    result.overlapBytes = Number<std::size_t>(Field(value, "overlapBytes"));
    Bytes(Field(value, "before"), result.before, result.writeBytes);
    Bytes(Field(value, "after"), result.after, result.writeBytes);
    Require(result.writeBytes && result.overlapBytes && result.overlapBytes <= result.writeBytes);
    result.frameAliveAtWrite = Boolean(Field(value, "frameAliveAtWrite"));
    result.actualWriteObserved = Boolean(Field(value, "actualWriteObserved"));
    return result;
}
std::optional<n::NativeStackTransferFact> Transfer(const V& value)
{
    if (value.isNull()) return std::nullopt;
    Object(value, {"kind", "fromEvent", "completedEvent", "fromIp", "toIp", "fromSp", "toSp", "actualTransferObserved",
        "differsFromCallReturn", "targetValidity", "validation"});
    n::NativeStackTransferFact result;
    result.kind = Enum(Field(value, "kind"), n::NativeStackInstructionKind::StackAdjust);
    Require(result.kind == n::NativeStackInstructionKind::Call || result.kind == n::NativeStackInstructionKind::Ret);
    result.fromEvent = Event(Field(value, "fromEvent"));
    result.completedEvent = Event(Field(value, "completedEvent"));
    result.fromIp = Number(Field(value, "fromIp"));
    result.toIp = Number(Field(value, "toIp"));
    result.fromSp = Number(Field(value, "fromSp"));
    result.toSp = Number(Field(value, "toSp"));
    result.actualTransferObserved = Boolean(Field(value, "actualTransferObserved"));
    if (!Field(value, "differsFromCallReturn").isNull())
        result.differsFromCallReturn = Boolean(Field(value, "differsFromCallReturn"));
    result.targetValidity = Enum(Field(value, "targetValidity"), n::NativeStackTargetValidity::Invalid);
    result.validation = Validation(Field(value, "validation"));
    return result;
}

// Serializer object ordering is not JSON meaning. Arrays (including GPRs,
// reads and writes) remain ordered and every scalar type/value is exact.
bool Equal(const V& a, const V& b)
{
    if (a.type() != b.type()) return false;
    switch (a.type()) {
    case JsonType::Null: return true;
    case JsonType::Bool: return Boolean(a) == Boolean(b);
    case JsonType::String: return Text(a) == Text(b);
    case JsonType::Array: {
        const auto& left = Array(a);
        const auto& right = Array(b);
        if (left.size() != right.size()) return false;
        for (std::size_t i = 0; i < left.size(); ++i) if (!Equal(left[i], right[i])) return false;
        return true;
    }
    case JsonType::Object: {
        const auto& left = *a.asObject();
        const auto& right = *b.asObject();
        if (left.size() != right.size()) return false;
        for (const auto& item : left) {
            if (std::count_if(left.begin(), left.end(), [&](const auto& other) { return item.first == other.first; }) != 1)
                return false;
            const auto* other = b.find(item.first);
            if (!other || !Equal(item.second, *other)) return false;
        }
        return true;
    }
    default: return false; // The serializer emits no JSON numeric scalars.
    }
}
bool Negative(const n::NativeStackFactResult& result) noexcept
{
    return !result.instructionCompleted && !result.iterationObserved && !result.lifetimeContinuous &&
        !result.createdFrame && !result.retiredFrame && result.slotWrites.empty() && result.sse2SlotWrites.empty() && !result.transfer;
}

std::vector<std::uint8_t> VectorBytes(const V& value)
{
    const auto text = Text(value);
    Require(text.size() % 2 == 0);
    std::vector<std::uint8_t> result(text.size() / 2);
    for (std::size_t i = 0; i < result.size(); ++i)
        result[i] = static_cast<std::uint8_t>((Nibble(text[i * 2]) << 4) | Nibble(text[i * 2 + 1]));
    return result;
}
n::NativeStackVectorWriteEvidence VectorEvidence(const V& value)
{
    Object(value, {"revision", "input", "result"});
    Require(Number(Field(value, "revision")) == 1);
    const auto& input = Field(value, "input");
    OptionalObject(input, {"pre", "post", "semanticVersion", "effectDecoderRevision", "decoded", "before", "after", "source"},
        {"operandReadCapture"});
    n::NativeStackVectorWriteEvidence result;
    auto& in = result.input;
    Require(Number(Field(input, "semanticVersion")) == 2);
    in.pre = Pre(Field(input, "pre"), true);
    in.post = Post(Field(input, "post"), true);
    in.pre.effectDecoderRevision = Number<unsigned>(Field(input, "effectDecoderRevision"));
    Require(in.pre.vectorWriteRevision >= n::NativeStackVectorWriteLegacy &&
        in.pre.vectorWriteRevision <= n::NativeStackVectorWriteCurrent && in.pre.effectDecoderRevision >= n::NativeStackEffectDecoderLegacy &&
        in.pre.effectDecoderRevision <= n::NativeStackEffectDecoderSse2Context);
    if (const auto* capture = input.find("operandReadCapture")) {
        n::NativeStackInstructionEvidence raw{in.pre, in.post, {}};
        ReadOperandCapture(*capture, raw);
        in.pre = std::move(raw.pre); in.post = std::move(raw.post);
    }
    BindVectorCapture(in.pre, in.post);
    const auto& decoded = Field(input, "decoded");
    Object(decoded, {"event", "registers", "fetch", "writeAddress", "nextIp", "writeBytes", "error", "decodeGap", "kind", "sourceRegisterIndex"});
    auto& d = in.decoded;
    d.event = Event(Field(decoded, "event"));
    const auto& registers = Field(decoded, "registers");
    Object(registers, {"ip", "gpr"});
    d.registers.ip = Number(Field(registers, "ip"));
    const auto& gpr = Array(Field(registers, "gpr"));
    Require(gpr.size() == d.registers.gpr.size());
    for (std::size_t i = 0; i < gpr.size(); ++i) d.registers.gpr[i] = Number(gpr[i]);
    const auto& fetch = Field(decoded, "fetch");
    Object(fetch, {"address", "bytes", "length"});
    d.fetch.address = Number(Field(fetch, "address"));
    d.fetch.length = Number<std::size_t>(Field(fetch, "length"));
    Bytes(Field(fetch, "bytes"), d.fetch.bytes, d.fetch.length);
    d.writeAddress = Number(Field(decoded, "writeAddress"));
    d.nextIp = Number(Field(decoded, "nextIp"));
    d.writeBytes = Number<std::uint32_t>(Field(decoded, "writeBytes"));
    d.error = Number<std::uint32_t>(Field(decoded, "error"));
    d.decodeGap = Enum(Field(decoded, "decodeGap"), n::NativeFrozenWriteGap::InvalidAddress);
    d.kind = Enum(Field(decoded, "kind"), n::NativeFrozenWriteKind::StringElement);
    d.sourceRegisterIndex = Number<unsigned>(Field(decoded, "sourceRegisterIndex"));
    const auto windows = [&](const V& values, std::vector<n::NativeStackVectorMemoryBytes>& out) {
        for (const auto& item : Array(values)) {
            Object(item, {"event", "requestId", "address", "bytes", "complete"});
            out.push_back({Event(Field(item, "event")), Text(Field(item, "requestId")), Number(Field(item, "address")),
                VectorBytes(Field(item, "bytes")), Boolean(Field(item, "complete"))});
        }
    };
    windows(Field(input, "before"), in.before); windows(Field(input, "after"), in.after);
    const auto& source = Field(input, "source");
    if (!source.isNull()) {
        Object(source, {"event", "registerIndex", "bytes", "complete"});
        in.source = n::NativeStackVectorSourceBytes{Event(Field(source, "event")), Number<unsigned>(Field(source, "registerIndex")),
            VectorBytes(Field(source, "bytes")), Boolean(Field(source, "complete"))};
    }
    // Single-document validation checks claimed frames only for internal consistency.
    // ObserveVector later supplies the actual ordered ledger, never these frame seeds.
    std::vector<n::NativeStackFrameFact> frames;
    const auto& claimed = Field(value, "result");
    for (const auto& slot : Array(Field(claimed, "slots"))) frames.push_back(Frame(Field(slot, "frame")));
    in.decoded = n::DecodeNativeStackVectorWrite(in.pre);
    in.before.clear(); in.after.clear();
    const auto originalBlocks = [&](const std::vector<n::NativeStackMemoryBytes>& blocks,
        std::vector<n::NativeStackVectorMemoryBytes>& windows) {
        for (const auto& block : blocks) {
            Require(block.count <= block.bytes.size());
            windows.push_back({block.event, in.pre.request.release.requestId, block.address,
                std::vector<std::uint8_t>(block.bytes.begin(), block.bytes.begin() + block.count),
                block.complete && block.count != 0});
        }
    };
    originalBlocks(in.pre.vectorMemoryPrepare, in.before);
    originalBlocks(in.post.vectorMemory, in.after);
    result.result = n::AnalyzeNativeStackVectorWrite(in, frames);
    if (result.result.gap == n::NativeStackVectorWriteGap::ResourceFailure) throw std::bad_alloc();
    Require(Equal(value, NativeStackVectorWriteDocument(result)));
    return result;
}

n::NativeStackFactResult Decode(const V& value)
{
    OptionalObject(value, {"kind", "instructionCompleted", "lifetimeContinuous", "gap", "invalidatedFrames", "evidence",
        "createdFrame", "retiredFrame", "slotWrites", "transfer"}, {"iterationObserved", "sse2SlotWrites", "slotObservation"});
    const auto kind = Text(Field(value, "kind"));
    Require(kind == "native-stack-instruction-v1" || kind == "native-stack-instruction-v2");
    const bool version2 = kind == "native-stack-instruction-v2";
    n::NativeStackFactResult result;
    result.semanticVersion = version2 ? 2u : 1u;
    result.instructionCompleted = Boolean(Field(value, "instructionCompleted"));
    if (const auto* iteration = value.find("iterationObserved")) {
        Require(version2);
        result.iterationObserved = Boolean(*iteration);
    }
    result.lifetimeContinuous = Boolean(Field(value, "lifetimeContinuous"));
    result.gap = Enum(Field(value, "gap"), n::NativeStackGap::ResourceFailure);
    result.invalidatedFrames = Number<std::size_t>(Field(value, "invalidatedFrames"));
    const auto& evidence = Field(value, "evidence");
    if (!evidence.isNull()) {
        if (version2) {
            OptionalObject(evidence, {"pre", "post", "plan"}, {"effects", "operandReadCapture", "vectorEffects", "stringEffects"});
            Require(unsigned(evidence.find("effects") != nullptr) + unsigned(evidence.find("vectorEffects") != nullptr) +
                unsigned(evidence.find("stringEffects") != nullptr) == 1);
        } else {
            Object(evidence, {"pre", "post", "plan"});
        }
        result.evidence = n::NativeStackInstructionEvidence{Pre(Field(evidence, "pre"), version2),
            Post(Field(evidence, "post"), version2), Plan(Field(evidence, "plan"), version2)};
        if (version2 && evidence.find("operandReadCapture"))
            ReadOperandCapture(Field(evidence, "operandReadCapture"), *result.evidence);
        if (version2 && evidence.find("stringEffects")) {
            n::NativeStackStringEvidence string;
            bool resource = false;
            const bool decoded = DecodeNativeStackStringWriteDocument(Field(evidence, "stringEffects"), string, &resource);
            if (resource) throw std::bad_alloc();
            Require(decoded);
            result.evidence->pre.effectDecoderRevision = string.input.pre.effectDecoderRevision;
            Require(Equal(NativeStackStringCodec::Pre(result.evidence->pre), NativeStackStringCodec::Pre(string.input.pre)) &&
                Equal(NativeStackStringCodec::Post(result.evidence->post), NativeStackStringCodec::Post(string.input.post)));
            result.evidence->stringEffects = std::make_shared<const n::NativeStackStringEvidence>(std::move(string));
        }
        if (version2) BindVectorCapture(result.evidence->pre, result.evidence->post);
        if (version2 && evidence.find("effects")) {
            n::NativeStackEffectEvidence claimed;
            bool resourceFailure = false; // 内部 owning 解码的资源失败不能伪装成坏归档。
            const bool decoded = DecodeNativeStackInstructionEffectsDocument(Field(evidence, "effects"), claimed, &resourceFailure);
            if (resourceFailure) {
                throw std::bad_alloc();
            }
            Require(decoded);
            // 修订由已严格解码的原 effects 选择。缺字段固定 Legacy；必须在
            // 从外层 pre 重建 effects 及重算通用 plan/ledger 之前透传。
            result.evidence->pre.effectDecoderRevision = claimed.input.decoderRevision;
            // 单独 effects 自洽不足：必须从外层原 pre/post（含 EFLAGS）重建，
            // 全正文对照原事件、全部寄存器、内存、编码及所有派生效果。
            n::NativeStackEffectEvidence bound;
            bound.input = n::NativeStackEffectInputFromPre(result.evidence->pre);
            bound.post = n::NativeStackEffectSnapshotFromFrozen(result.evidence->post.frozen);
            bound.evaluation = n::EvaluateNativeStackInstructionEffects(bound.input, bound.post);
            Require(Equal(Field(evidence, "effects"), NativeStackInstructionEffectsDocument(bound)));
            result.evidence->effects = std::make_shared<const n::NativeStackEffectEvidence>(std::move(bound));
        }
        if (version2) {
            if (const auto* vector = evidence.find("vectorEffects")) {
                auto decodedVector = VectorEvidence(*vector);
                result.evidence->pre.effectDecoderRevision = decodedVector.input.pre.effectDecoderRevision;
                // Compare every raw field, flags, request, completion and capture phase
                // by regenerating with the outer evidence's owning pre/post.
                auto outer = decodedVector;
                outer.input.pre = result.evidence->pre;
                outer.input.post = result.evidence->post;
                Require(Equal(*vector, NativeStackVectorWriteDocument(outer)));
                result.evidence->vectorEffects = std::make_shared<const n::NativeStackVectorWriteEvidence>(std::move(decodedVector));
            }
        }
    }
    result.createdFrame = OptionalFrame(Field(value, "createdFrame"));
    result.retiredFrame = OptionalFrame(Field(value, "retiredFrame"));
    for (const auto& write : Array(Field(value, "slotWrites"))) result.slotWrites.push_back(Write(write));
    result.transfer = Transfer(Field(value, "transfer"));
    const bool sse2Format = version2 && result.evidence && result.evidence->effects &&
        result.evidence->pre.effectDecoderRevision >= n::NativeStackEffectDecoderSse2Context;
    Require(bool(value.find("sse2SlotWrites")) == sse2Format);
    if (sse2Format) {
        for (const auto& item : Array(Field(value, "sse2SlotWrites"))) {
            Object(item, {"frame", "event", "writeAddress", "writeBytes", "overlapAddress", "overlapBytes",
                "before", "after", "frameAliveAtWrite", "actualWriteObserved"});
            n::NativeStackFactResult::Sse2SlotWrite write;
            write.frame = Frame(Field(item, "frame")); write.event = Event(Field(item, "event"));
            write.writeAddress = Number(Field(item, "writeAddress"));
            Require(Number(Field(item, "writeBytes")) == 16 && write.writeAddress && write.writeAddress <= UINT64_MAX - 16);
            write.overlapAddress = Number(Field(item, "overlapAddress"));
            write.overlapBytes = Number<std::size_t>(Field(item, "overlapBytes"));
            Require(write.overlapBytes && write.overlapBytes <= 8 && write.overlapAddress >= write.writeAddress &&
                write.overlapAddress - write.writeAddress < 16 && write.overlapBytes <= 16 - (write.overlapAddress - write.writeAddress));
            Bytes(Field(item, "before"), write.before, 16); Bytes(Field(item, "after"), write.after, 16);
            write.frameAliveAtWrite = Boolean(Field(item, "frameAliveAtWrite"));
            write.actualWriteObserved = Boolean(Field(item, "actualWriteObserved"));
            result.sse2SlotWrites.push_back(std::move(write));
        }
    }
    const bool stringIterationFormat = version2 && result.evidence && result.evidence->stringEffects &&
        result.evidence->pre.stringWriteRevision >= 2;
    Require(bool(value.find("iterationObserved")) == stringIterationFormat);
    if (result.iterationObserved) {
        const auto& string = result.evidence->stringEffects->result;
        Require(!result.instructionCompleted && result.lifetimeContinuous && result.gap == n::NativeStackGap::None &&
            !result.createdFrame && !result.retiredFrame && !result.transfer &&
            string.gap == n::NativeStackStringGap::None && string.repeatPending && !string.instructionCompleted &&
            string.extent == n::NativeStackStringExtent::IterationObserved &&
            result.evidence->post.completion.state == n::NativeStepState::IterationObserved);
    } else if (!result.instructionCompleted) Require(Negative(result) && result.gap != n::NativeStackGap::None);
    if (result.evidence && result.evidence->post.completion.state == n::NativeStepState::IterationObserved)
        Require(stringIterationFormat); // Ordinary/v1 facts cannot claim the new producer.
    if (result.gap == n::NativeStackGap::BudgetExceeded || result.gap == n::NativeStackGap::ResourceFailure)
        Require(Negative(result));
    // Configure/采集/取消在原pre/post形成前即可失败。只接纳原runtime的
    // 规范gap哨兵：无帧、槽写、转移，失效计数为0，不补造evidence。
    Require(result.evidence || (result.gap != n::NativeStackGap::None &&
        Negative(result) && result.invalidatedFrames == 0));
    // Re-derive the stateless plan now. Do not accept an archived plan that
    // changes the interpretation of the raw instruction/operands/registers.
    if (result.evidence) {
        result.evidence->plan = version2 ? n::PlanNativeStackInstructionV2(result.evidence->pre) :
            n::PlanNativeStackInstruction(result.evidence->pre);
    }
    if (const auto* slots = value.find("slotObservation")) {
        Require(version2 && result.evidence.has_value());
        auto observation = std::make_shared<const n::NativeStackSlotObservation>(ReadNativeStackSlotObservation(*slots));
        result.evidence->pre.slotPrepare = observation->prepare;
        result.evidence->pre.slotDispatch = observation->dispatch;
        result.evidence->post.slotAfter = observation->after;
        result.slotObservation = std::move(observation);
    }
    Require(Equal(value, NativeStackInstructionDocument(result)));
    return result;
}
} // namespace
namespace NativeStackStringCodec {
n::NativeStackPreFacts ReadPre(const V& v) {
    Object(v, {"decoderRevision", "pre"});
    auto result = ::Ksword::Evidence::Pre(Field(v, "pre"), true);
    result.effectDecoderRevision = Number<unsigned>(Field(v, "decoderRevision"));
    Require(result.effectDecoderRevision >= n::NativeStackEffectDecoderLegacy &&
        result.effectDecoderRevision <= n::NativeStackEffectDecoderSse2Context);
    return result;
}
n::NativeStackPostFacts ReadPost(const V& v) { return ::Ksword::Evidence::Post(v, true); }
n::NativeStackOperandReadPhase ReadPhase(const V& v) { return OperandReadPhase(v); }
n::NativeStackFrameFact ReadFrame(const V& v) { return ::Ksword::Evidence::Frame(v); }
bool Equivalent(const V& left, const V& right) { return Equal(left, right); }
}

bool DecodeNativeStackVectorWriteDocument(const V& document, n::NativeStackVectorWriteEvidence& output,
    bool* resourceFailure) noexcept
{
    output = {};
    if (resourceFailure) *resourceFailure = false;
    try {
        output = VectorEvidence(document);
        return true;
    } catch (const std::bad_alloc&) {
        if (resourceFailure) *resourceFailure = true;
    } catch (const std::length_error&) {
        if (resourceFailure) *resourceFailure = true;
    } catch (const std::exception&) {
    }
    return false;
}

bool DecodeNativeStackInstructionDocument(const V& document, n::NativeStackFactResult& output,
    bool* resourceFailure) noexcept
{
    output = {};
    if (resourceFailure) *resourceFailure = false;
    try {
        auto decoded = Decode(document);
        output = std::move(decoded);
        return true;
    } catch (const std::bad_alloc&) {
        if (resourceFailure) *resourceFailure = true;
    } catch (const std::length_error&) {
        if (resourceFailure) *resourceFailure = true;
    } catch (const std::exception&) {
    }
    return false;
}

NativeStackInstructionReplay::NativeStackInstructionReplay(n::NativeStackFactBudget budget) noexcept : facts_(budget) {}

void NativeStackInstructionReplay::Invalidate(n::NativeStackGap gap) noexcept
{
    facts_.Invalidate(gap);
    status_ = NativeStackReplayStatus::Unknown;
    error_ = "stack-replay-interval-invalidated";
}

NativeStackReplayStatus NativeStackInstructionReplay::Observe(const V& document, n::NativeStackFactResult& output) noexcept
{
    output = {};
    const auto originalLiveFrames = facts_.LiveFrames();
    const auto reject = [this](const char* error) noexcept {
        facts_.Invalidate(n::NativeStackGap::IntervalBroken);
        error_ = error;
        return status_ = NativeStackReplayStatus::Rejected;
    };
    try {
        auto decoded = Decode(document);
        if (semanticVersion_ && semanticVersion_ != decoded.semanticVersion) {
            facts_.Invalidate(n::NativeStackGap::IntervalBroken);
        }
        semanticVersion_ = decoded.semanticVersion;
        if (!decoded.evidence) {
            // 原owner的gap-only不含可回放CPU事实；原始缺口仍然清退全部生命周期。
            facts_.Invalidate(decoded.gap);
            output = std::move(decoded);
            error_ = "stack-replay-original-gap-without-raw-unknown";
            return status_ = NativeStackReplayStatus::Unknown;
        }
        if (decoded.evidence) {
            const auto& before = decoded.evidence->pre.frozen;
            const auto& after = decoded.evidence->post.frozen;
            if (owner_ && before.owner != *owner_)
                return reject("stack-replay-owner-stream-mismatch");
            if (!owner_) owner_ = before.owner;
            if (before.event.backendInstanceId != owner_->backendInstanceId ||
                before.event.serial < newestRawEvent_)
                return reject("stack-replay-history-order-mismatch");
            newestRawEvent_ = (std::max)(newestRawEvent_, before.event.serial);
            // A negative receipt may contain the original wrong target/event.
            // Do not let it supply a later identity; track only this backend.
            if (after.event.backendInstanceId == owner_->backendInstanceId)
                newestRawEvent_ = (std::max)(newestRawEvent_, after.event.serial);
        }
        if (decoded.gap == n::NativeStackGap::ResourceFailure) {
            // Resource exhaustion is not reproducible from raw CPU facts. Only
            // an exact negative receipt can survive, and it clears all authority.
            if (!Negative(decoded) || decoded.invalidatedFrames != facts_.LiveFrames())
                return reject("stack-replay-resource-receipt-mismatch");
            facts_.Invalidate(n::NativeStackGap::ResourceFailure);
            output = std::move(decoded);
            error_ = "stack-replay-original-resource-failure-unknown";
            return status_ = NativeStackReplayStatus::Unknown;
        }
        // Production pre/post hold all original capture blocks. The same owning
        // ledger rebuilds decoder receipt, full write and slot intersections.
        auto replayed = facts_.ObserveSlotWindow(decoded.evidence->pre, decoded.evidence->post,
            decoded.evidence->stringEffects ? &decoded.evidence->stringEffects->input : nullptr,
            decoded.evidence->vectorEffects ? &decoded.evidence->vectorEffects->input : nullptr);
        if (replayed.gap == n::NativeStackGap::ResourceFailure) {
            // Local allocation failure cannot establish archive equivalence.
            facts_.Invalidate(n::NativeStackGap::ResourceFailure);
            output = std::move(replayed);
            error_ = "stack-replay-local-resource-failure-unknown";
            return status_ = NativeStackReplayStatus::Unknown;
        }
        if (!Equal(document, NativeStackInstructionDocument(replayed)))
            return reject("stack-replay-result-mismatch");
        output = std::move(replayed);
        if (output.gap == n::NativeStackGap::BudgetExceeded) {
            error_ = "stack-replay-budget-exceeded-unknown";
            return status_ = NativeStackReplayStatus::Unknown;
        }
        error_ = "";
        return status_ = NativeStackReplayStatus::Verified;
    } catch (const std::bad_alloc&) {
        facts_.Invalidate(n::NativeStackGap::ResourceFailure);
        output = {};
        output.gap = n::NativeStackGap::ResourceFailure;
        output.semanticVersion = semanticVersion_ == 2 ? 2u : 1u;
        output.invalidatedFrames = originalLiveFrames;
        error_ = "stack-replay-local-resource-failure-unknown";
        return status_ = NativeStackReplayStatus::Unknown;
    } catch (const std::length_error&) {
        facts_.Invalidate(n::NativeStackGap::ResourceFailure);
        output = {};
        output.gap = n::NativeStackGap::ResourceFailure;
        output.semanticVersion = semanticVersion_ == 2 ? 2u : 1u;
        output.invalidatedFrames = originalLiveFrames;
        error_ = "stack-replay-local-resource-failure-unknown";
        return status_ = NativeStackReplayStatus::Unknown;
    } catch (const std::exception&) {
        return reject("stack-replay-invalid-document");
    }
}

} // namespace Ksword::Evidence
