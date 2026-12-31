#include "NativeImageEntryByteComparison.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <algorithm>
#include <limits>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using V = Evidence::JsonValue;
using Clock = n::NativeImageEntryReadClock;

V Text(std::string_view value) { return V::makeString(std::string(value)); }
V Number(std::uint64_t value) { return V::makeU64Text(value, Evidence::U64Format::Decimal); }
V Optional(const std::optional<std::uint64_t>& value) { return value ? Number(*value) : V{}; }
bool Shape(const V& value, std::initializer_list<std::string_view> fields)
{
    const auto* object = value.asObject();
    if (!object || object->size() != fields.size()) return false;
    for (const auto field : fields) if (!value.find(field)) return false;
    return true;
}
bool String(const V& value, std::string_view field, std::string& output)
{
    const auto* item = value.find(field);
    return item && item->tryGetString(output) && !output.empty();
}
bool Number(const V& value, std::string_view field, std::uint64_t& output)
{
    const auto* item = value.find(field);
    return item && item->tryGetU64(output);
}
bool Small(const V& value, std::string_view field, std::uint32_t& output)
{
    std::uint64_t raw = 0;
    const auto* item = value.find(field);
    if (!item || item->type() != Evidence::JsonType::UInt || !item->tryGetU64(raw) ||
        raw > (std::numeric_limits<std::uint32_t>::max)()) return false;
    output = static_cast<std::uint32_t>(raw);
    return true;
}
bool Flag(const V& value, std::string_view field, bool& output)
{
    const auto* item = value.find(field);
    return item && item->tryGetBool(output);
}
bool Optional(const V& value, std::string_view field, std::optional<std::uint64_t>& output)
{
    const auto* item = value.find(field);
    if (!item) return false;
    if (item->isNull()) return true;
    std::uint64_t raw = 0;
    if (!item->tryGetU64(raw) || !raw) return false;
    output = raw;
    return true;
}
bool Range(std::uint64_t address, std::uint64_t bytes)
{
    constexpr std::uint64_t userEnd = 0x0000800000000000ULL;
    return address && address < userEnd && bytes && bytes <= userEnd - address;
}
const char* ClockName(Clock clock)
{
    switch (clock) {
    case Clock::NotAttempted: return "not-attempted";
    case Clock::Observed: return "observed";
    case Clock::Unavailable: return "unavailable";
    case Clock::Unordered: return "unordered";
    }
    return "unavailable";
}
V Owner(const n::OwnerIdentity& owner)
{
    return V::makeObject({{"sampleId", Text(owner.sampleId)}, {"sessionId", Text(owner.sessionId)},
        {"epoch", Text(owner.epoch)}, {"backendInstanceId", Text(owner.backendInstanceId)}});
}
V Event(const n::NativeEventKey& event)
{
    return V::makeObject({{"backendInstanceId", Text(event.backendInstanceId)}, {"serial", Number(event.serial)}});
}
V Bytes(const std::vector<std::uint8_t>& bytes)
{
    Evidence::JsonArray result;
    for (const auto byte : bytes) result.push_back(V::makeUInt(byte));
    return V::makeArray(std::move(result));
}
V Archive(const NativeImageAssociationArchive& value)
{
    return V::makeObject({{"ordinal", Number(value.ordinal)}, {"sequence", Number(value.sequence)},
        {"recordOffset", Number(value.recordOffset)}, {"blockOrdinal", Number(value.blockOrdinal)},
        {"endByteOffset", Number(value.endByteOffset)}, {"endBlockOrdinal", Number(value.endBlockOrdinal)},
        {"sha256", Text(value.sha256)}});
}
V MappingQuery(const n::NativeEntryMappingQuery& query)
{
    return V::makeObject({{"regionBase", Number(query.regionBase)}, {"regionBytes", Number(query.regionBytes)},
        {"allocationBase", Number(query.allocationBase)}, {"allocationProtection", V::makeUInt(query.allocationProtection)},
        {"state", V::makeUInt(query.state)}, {"type", V::makeUInt(query.type)}, {"protection", V::makeUInt(query.protection)},
        {"error", V::makeUInt(query.error)}, {"succeeded", V::makeBool(query.succeeded)},
        {"beginQpc", Optional(query.beginQpc)}, {"endQpc", Optional(query.endQpc)}});
}
bool MappingQuery(const V& value, std::uint64_t address, n::NativeEntryMappingQuery& query)
{
    if (!Shape(value, {"regionBase", "regionBytes", "allocationBase", "allocationProtection", "state", "type",
        "protection", "error", "succeeded", "beginQpc", "endQpc"}) ||
        !Number(value, "regionBase", query.regionBase) || !Number(value, "regionBytes", query.regionBytes) ||
        !Number(value, "allocationBase", query.allocationBase) || !Small(value, "allocationProtection", query.allocationProtection) ||
        !Small(value, "state", query.state) || !Small(value, "type", query.type) || !Small(value, "protection", query.protection) ||
        !Small(value, "error", query.error) || !Flag(value, "succeeded", query.succeeded) ||
        !Optional(value, "beginQpc", query.beginQpc) || !Optional(value, "endQpc", query.endQpc)) return false;
    if (!query.succeeded)
        return query.error && !query.regionBase && !query.regionBytes && !query.allocationBase &&
            !query.allocationProtection && !query.state && !query.type && !query.protection;
    return !query.error && query.regionBase <= address && query.regionBytes &&
        query.regionBytes <= UINT64_MAX - query.regionBase && address - query.regionBase < query.regionBytes &&
        query.allocationBase <= query.regionBase &&
        (query.state == MEM_COMMIT || query.state == MEM_RESERVE || query.state == MEM_FREE) &&
        (!query.type || query.type == MEM_IMAGE || query.type == MEM_MAPPED || query.type == MEM_PRIVATE);
}
bool Valid(const n::NativeImageEntryRead& read)
{
    if (read.owner.sampleId.empty() || read.owner.sessionId.empty() || read.owner.epoch.empty() ||
        read.owner.backendInstanceId.empty() || read.event.backendInstanceId != read.owner.backendInstanceId || !read.event.serial ||
        !read.pid || !read.processCreationTime || !read.thread.tid || read.thread.creationTime < read.processCreationTime ||
        read.thread.identity.threadId.empty() || read.thread.identity.processInstanceId.empty() ||
        !Range(read.address, read.requestedBytes) || read.requestedBytes > 16 || read.transferredBytes > read.requestedBytes ||
        read.bytes.size() != read.transferredBytes || (read.succeeded && (!read.attempted || read.nativeError))) return false;
    if (!read.attempted)
        return !read.transferredBytes && !read.nativeError && !read.succeeded && !read.qpcFrequency &&
            !read.beginQpc && !read.endQpc && !read.mappingQueries && read.clock == Clock::NotAttempted;
    const bool reversed = read.beginQpc && read.endQpc && *read.endQpc < *read.beginQpc;
    const bool complete = read.qpcFrequency && read.beginQpc && read.endQpc;
    if ((read.qpcFrequency && !*read.qpcFrequency) || (read.beginQpc && !*read.beginQpc) || (read.endQpc && !*read.endQpc)) return false;
    switch (read.clock) {
    case Clock::Observed: return complete && !reversed;
    case Clock::Unavailable: return !complete && !reversed;
    case Clock::Unordered: return reversed;
    case Clock::NotAttempted: return false;
    }
    return false;
}
bool SameRead(const NativeImageWriteExecutionAssociation& value, const n::NativeImageEntryRead& read)
{
    return Valid(read) && value.entryEvent && value.entryAddress && read.owner == value.owner &&
        read.event == *value.entryEvent && read.address == *value.entryAddress && read.pid == value.pid &&
        read.processCreationTime == value.processCreation && read.thread.identity.processInstanceId == value.processInstanceId &&
        read.thread.identity.threadId == value.executorThreadId && read.thread.tid == value.executorTid &&
        read.thread.creationTime == value.executorCreation;
}
} // namespace

V NativeImageEntryReadDocument(const n::NativeImageEntryRead& read)
{
    auto fields = Evidence::JsonObject{{"revision", V::makeUInt(1)}, {"owner", Owner(read.owner)}, {"event", Event(read.event)},
        {"pid", V::makeUInt(read.pid)}, {"processCreationFileTime", Number(read.processCreationTime)},
        {"thread", V::makeObject({{"threadId", Text(read.thread.identity.threadId)},
            {"processInstanceId", Text(read.thread.identity.processInstanceId)}, {"tid", V::makeUInt(read.thread.tid)},
            {"creationFileTime", Number(read.thread.creationTime)}})},
        {"address", Number(read.address)}, {"requestedBytes", Number(read.requestedBytes)},
        {"transferredBytes", Number(read.transferredBytes)}, {"bytes", Bytes(read.bytes)},
        {"attempted", V::makeBool(read.attempted)}, {"succeeded", V::makeBool(read.succeeded)},
        {"nativeError", V::makeUInt(read.nativeError)}, {"clockState", Text(ClockName(read.clock))},
        {"qpcFrequency", Optional(read.qpcFrequency)}, {"beginQpc", Optional(read.beginQpc)}, {"endQpc", Optional(read.endQpc)},
        {"observationTiming", Text("held-event-memory-read-not-cpu-fetch")}};
    if (read.initialImageWindow) {
        fields.emplace_back("initialImageWindow", V::makeObject({{"regionBase", Number(read.initialImageWindow->regionBase)},
            {"regionBytes", Number(read.initialImageWindow->regionBytes)}}));
    }
    if (read.mappingQueries) {
        fields.emplace_back("mappingQueries", V::makeObject({{"before", MappingQuery((*read.mappingQueries)[0])},
            {"after", MappingQuery((*read.mappingQueries)[1])}}));
    }
    return V::makeObject(std::move(fields));
}

bool ReadNativeImageEntryReadDocument(const V& document, n::NativeImageEntryRead& output)
{
    n::NativeImageEntryRead read;
    std::uint32_t revision = 0;
    std::string clock, timing;
    auto originalFields = document.asObject();
    if (!originalFields) return false;
    auto baseFields = *originalFields;
    const auto* mappingQueries = document.find("mappingQueries");
    if (mappingQueries && std::erase_if(baseFields, [](const auto& field) { return field.first == "mappingQueries"; }) != 1)
        return false;
    const auto* initialWindow = document.find("initialImageWindow");
    if (initialWindow) {
        if (std::erase_if(baseFields, [](const auto& field) { return field.first == "initialImageWindow"; }) != 1) return false;
        n::NativeInitialImageReadWindow window;
        if (!Shape(*initialWindow, {"regionBase", "regionBytes"}) ||
            !Number(*initialWindow, "regionBase", window.regionBase) || !Number(*initialWindow, "regionBytes", window.regionBytes)) return false;
        read.initialImageWindow = window;
    }
    if (!Shape(V::makeObject(std::move(baseFields)), {"revision", "owner", "event", "pid", "processCreationFileTime", "thread", "address", "requestedBytes",
        "transferredBytes", "bytes", "attempted", "succeeded", "nativeError", "clockState", "qpcFrequency", "beginQpc", "endQpc", "observationTiming"}) ||
        !Small(document, "revision", revision) || revision != 1) return false;
    const auto* owner = document.find("owner");
    const auto* event = document.find("event");
    const auto* thread = document.find("thread");
    if (!owner || !event || !thread || !Shape(*owner, {"sampleId", "sessionId", "epoch", "backendInstanceId"}) ||
        !String(*owner, "sampleId", read.owner.sampleId) || !String(*owner, "sessionId", read.owner.sessionId) ||
        !String(*owner, "epoch", read.owner.epoch) || !String(*owner, "backendInstanceId", read.owner.backendInstanceId) ||
        !Shape(*event, {"backendInstanceId", "serial"}) || !String(*event, "backendInstanceId", read.event.backendInstanceId) ||
        !Number(*event, "serial", read.event.serial) || !Shape(*thread, {"threadId", "processInstanceId", "tid", "creationFileTime"}) ||
        !String(*thread, "threadId", read.thread.identity.threadId) || !String(*thread, "processInstanceId", read.thread.identity.processInstanceId) ||
        !Small(*thread, "tid", read.thread.tid) || !Number(*thread, "creationFileTime", read.thread.creationTime) ||
        !Small(document, "pid", read.pid) || !Number(document, "processCreationFileTime", read.processCreationTime) ||
        !Number(document, "address", read.address) || !Number(document, "requestedBytes", read.requestedBytes) ||
        !read.requestedBytes || read.requestedBytes > 16 ||
        !Number(document, "transferredBytes", read.transferredBytes) || !Flag(document, "attempted", read.attempted) ||
        !Flag(document, "succeeded", read.succeeded) || !Small(document, "nativeError", read.nativeError) ||
        !String(document, "clockState", clock) || !Optional(document, "qpcFrequency", read.qpcFrequency) ||
        !Optional(document, "beginQpc", read.beginQpc) || !Optional(document, "endQpc", read.endQpc) ||
        !String(document, "observationTiming", timing) || timing != "held-event-memory-read-not-cpu-fetch") return false;
    if (clock == "not-attempted") read.clock = Clock::NotAttempted;
    else if (clock == "observed") read.clock = Clock::Observed;
    else if (clock == "unavailable") read.clock = Clock::Unavailable;
    else if (clock == "unordered") read.clock = Clock::Unordered;
    else return false;
    const auto* bytes = document.find("bytes")->asArray();
    if (!bytes || bytes->size() != read.transferredBytes || read.transferredBytes > read.requestedBytes) return false;
    for (const auto& byte : *bytes) {
        std::uint64_t raw = 0;
        if (byte.type() != Evidence::JsonType::UInt || !byte.tryGetU64(raw) || raw > 255) return false;
        read.bytes.push_back(static_cast<std::uint8_t>(raw));
    }
    if (!Valid(read)) return false;
    if (mappingQueries) {
        std::array<n::NativeEntryMappingQuery, 2> queries;
        if (!read.attempted || !Shape(*mappingQueries, {"before", "after"}) ||
            !MappingQuery(*mappingQueries->find("before"), read.address, queries[0]) ||
            !MappingQuery(*mappingQueries->find("after"), read.address, queries[1])) return false;
        read.mappingQueries = std::move(queries);
    }
    if (read.initialImageWindow) {
        const auto& window = *read.initialImageWindow;
        if (!Range(window.regionBase, window.regionBytes) || read.address < window.regionBase ||
            read.address - window.regionBase >= window.regionBytes || read.requestedBytes !=
                (std::min)(std::uint64_t{16}, window.regionBytes - (read.address - window.regionBase))) return false;
    }
    output = std::move(read);
    return true;
}

bool ValidateNativeImageEntryReadExtension(const V& execution)
{
    const auto* field = execution.find("imageEntryRead");
    if (!field) return true; // 旧档没有本次读取，不从基线或当前现场补值。
    n::NativeImageEntryRead read;
    std::string kind, observation, text;
    std::uint64_t address = 0, creation = 0;
    std::uint32_t pid = 0;
    if (!ReadNativeImageEntryReadDocument(*field, read) || !String(execution, "kind", kind) || kind != "native-execution-v5" ||
        !String(execution, "observation", observation) || observation != "execution-enter-attempt" ||
        !Number(execution, "instructionAddress", address) || address != read.address) return false;
    const auto* target = execution.find("target");
    const auto* thread = execution.find("thread");
    const auto* event = execution.find("event");
    const auto* binding = execution.find("binding");
    const auto* image = binding ? binding->find("imageExecution") : nullptr;
    const auto* baseline = image ? image->find("entryBytes") : nullptr;
    const auto* bytes = baseline ? baseline->asArray() : nullptr;
    if (!target || !thread || !event || !binding ||
        !Number(*binding, "address", address) || address != read.address ||
        !Small(*target, "pid", pid) || pid != read.pid || !Number(*target, "creationFileTime", creation) || creation != read.processCreationTime ||
        !String(*target, "processInstanceId", text) || text != read.thread.identity.processInstanceId) return false;
    if (read.initialImageWindow) {
        // 普通image自身的原site窗口，不借转换的entryBytes或制造bindingRevision。
        std::uint32_t memoryType = 0;
        std::uint64_t rangeBytes = 0, watchBytes = 0, moduleBase = 0, rva = 0;
        if (image || execution.find("imageWriteFollow") || !Small(*binding, "memoryType", memoryType) || memoryType != MEM_IMAGE ||
            !Number(*binding, "rangeBytes", rangeBytes) || rangeBytes || !Number(*binding, "writeWatchBytes", watchBytes) || watchBytes ||
            !Number(*binding, "moduleBase", moduleBase) || !moduleBase || !Number(*binding, "rva", rva) ||
            rva > MAXDWORD || rva > UINT64_MAX - moduleBase || moduleBase + rva != read.address ||
            moduleBase > read.initialImageWindow->regionBase) return false;
    } else if (!bytes || bytes->size() != read.requestedBytes) return false; // 转换档原义不变。
    const auto sameText = [&](std::string_view key, const std::string& expected) {
        return String(execution, key, text) && text == expected;
    };
    if (!sameText("sampleId", read.owner.sampleId) || !sameText("sessionId", read.owner.sessionId) || !sameText("epoch", read.owner.epoch) ||
        !String(*event, "backendInstanceId", text) || text != read.event.backendInstanceId ||
        !Number(*event, "serial", creation) || creation != read.event.serial ||
        !String(*thread, "processInstanceId", text) || text != read.thread.identity.processInstanceId ||
        !String(*thread, "threadId", text) || text != read.thread.identity.threadId ||
        !Small(*thread, "tid", pid) || pid != read.thread.tid ||
        !Number(*thread, "creationFileTime", creation) || creation != read.thread.creationTime) return false;
    return true;
}

const char* NativeImageEntryMappingGap(const n::NativeImageEntryRead& read, std::uint64_t expectedAllocation) noexcept
{
    if (!read.mappingQueries) return "entry-mapping-queries-missing";
    const auto& before = (*read.mappingQueries)[0];
    const auto& after = (*read.mappingQueries)[1];
    if (!before.succeeded || !after.succeeded || before.error || after.error) return "entry-mapping-query-failed";
    if (read.clock != Clock::Observed || !read.beginQpc || !read.endQpc ||
        !before.beginQpc || !before.endQpc || !after.beginQpc || !after.endQpc ||
        !*before.beginQpc || !*before.endQpc || !*after.beginQpc || !*after.endQpc ||
        *before.beginQpc > *before.endQpc || *before.endQpc > *read.beginQpc ||
        *read.beginQpc > *read.endQpc || *read.endQpc > *after.beginQpc || *after.beginQpc > *after.endQpc)
        return "entry-mapping-read-windows-unordered-or-unavailable";
    for (const auto* query : {&before, &after}) {
        if (query->state != MEM_COMMIT || query->type != MEM_IMAGE || !query->allocationBase ||
            (expectedAllocation && query->allocationBase != expectedAllocation)) return "entry-image-query-mismatch";
        if (!query->regionBytes || query->regionBytes > UINT64_MAX - query->regionBase ||
            read.address < query->regionBase || read.address - query->regionBase >= query->regionBytes ||
            read.transferredBytes > query->regionBytes - (read.address - query->regionBase))
            return "entry-read-outside-queried-image-region";
    }
    if (before.regionBase != after.regionBase || before.regionBytes != after.regionBytes ||
        before.allocationBase != after.allocationBase || before.allocationProtection != after.allocationProtection ||
        before.protection != after.protection) return "entry-mapping-attributes-changed";
    return nullptr;
}

NativeImageEntryByteComparison CompareNativeImageEntryBytes(const NativeImageWriteExecutionAssociation& value)
{
    NativeImageEntryByteComparison result;
    // 普通image/缺follow/失效关系仍保留本次读取状态，缺关系不得冒充未读或隐藏读取失败。
    if (value.entryRead) {
        const auto& read = *value.entryRead;
        if (!SameRead(value, read)) { result.status = "source-mismatch"; return result; }
        result.readState = !read.attempted ? "not-attempted" : !read.succeeded ? "failed" :
            read.transferredBytes < read.requestedBytes ? "partial" : "complete";
        result.mappingGap = NativeImageEntryMappingGap(read, value.sourceModuleBase);
    }
    if ((!value.associated && !value.controlSourceLinked) || !value.writeCompleted || value.before.size() != value.after.size() ||
        !Range(value.writeAddress, value.after.size())) return result;
    for (std::size_t i = 0; i < value.after.size(); ++i)
        if (value.before[i] != value.after[i]) ++result.changedBytes;
    result.status = "bytes-missing";
    if (!value.entryRead) return result;
    const auto& read = *value.entryRead;
    if (!read.attempted) return result;
    const auto first = (std::max)(value.writeAddress, read.address);
    const auto last = (std::min)(value.writeAddress + value.after.size(), read.address + read.bytes.size());
    if (last > first) {
        result.overlapAddress = first;
        result.comparedBytes = last - first;
        // 完整交集逐byte消费，无业务截断；未覆盖部分只进入未覆盖计数。
        for (std::uint64_t address = first; address < last; ++address) {
            const auto wi = static_cast<std::size_t>(address - value.writeAddress);
            const auto ri = static_cast<std::size_t>(address - read.address);
            const bool matched = value.after[wi] == read.bytes[ri];
            if (matched) ++result.matchedBytes; else ++result.mismatchedBytes;
            if (value.before[wi] != value.after[wi]) {
                ++result.changedCovered;
                if (matched) ++result.changedMatched; else ++result.changedMismatched;
            }
        }
        result.coveredComparison = result.mismatchedBytes ? "mismatch" : "match";
        result.fullWriteCovered = result.comparedBytes == value.after.size();
    }
    result.status = !read.succeeded ? "read-failed" : !result.comparedBytes ? "no-overlap" :
        !value.associated ? "association-invalidated" :
        result.mappingGap ? "image-mapping-unqualified" :
        !result.fullWriteCovered || read.transferredBytes < read.requestedBytes ? "partial" : result.coveredComparison;
    return result;
}

V DescribeNativeImageEntryByteComparison(const NativeImageWriteExecutionAssociation& value)
{
    const auto result = CompareNativeImageEntryBytes(value);
    Evidence::JsonArray intersection;
    if (result.comparedBytes && value.entryRead) {
        const auto& read = *value.entryRead;
        for (std::uint64_t offset = 0; offset < result.comparedBytes; ++offset) {
            const auto address = result.overlapAddress + offset;
            const auto wi = static_cast<std::size_t>(address - value.writeAddress);
            const auto ri = static_cast<std::size_t>(address - read.address);
            intersection.push_back(V::makeObject({{"address", Number(address)}, {"writeOffset", Number(wi)}, {"readOffset", Number(ri)},
                {"before", V::makeUInt(value.before[wi])}, {"after", V::makeUInt(value.after[wi])}, {"current", V::makeUInt(read.bytes[ri])},
                {"previouslyChanged", V::makeBool(value.before[wi] != value.after[wi])}, {"matchesAfter", V::makeBool(value.after[wi] == read.bytes[ri])}}));
        }
    }
    return V::makeObject({{"revision", V::makeUInt(1)}, {"comparison", Text(result.status)}, {"readState", Text(result.readState)},
        {"entryMappingQualified", V::makeBool(result.mappingGap == nullptr)},
        {"entryMappingGap", result.mappingGap ? Text(result.mappingGap) : V{}},
        {"coveredComparison", Text(result.coveredComparison)}, {"owner", Owner(value.owner)},
        {"pid", V::makeUInt(value.pid)}, {"processCreationFileTime", Number(value.processCreation)}, {"processInstanceId", Text(value.processInstanceId)},
        {"writeSource", value.writeSource ? Archive(*value.writeSource) : V{}}, {"entrySource", Archive(value.current)},
        {"writeSequence", Optional(value.writeSequence)}, {"writeEvent", value.writeEvent ? Event(*value.writeEvent) : V{}},
        {"entryEvent", value.entryEvent ? Event(*value.entryEvent) : V{}}, {"writeAddress", Number(value.writeAddress)},
        {"before", Bytes(value.before)}, {"after", Bytes(value.after)},
        {"entryRead", value.entryRead ? NativeImageEntryReadDocument(*value.entryRead) : V{}},
        {"overlapAddress", result.comparedBytes ? Number(result.overlapAddress) : V{}}, {"comparedBytes", Number(result.comparedBytes)},
        {"matchedBytes", Number(result.matchedBytes)}, {"mismatchedBytes", Number(result.mismatchedBytes)},
        {"fullWriteCovered", V::makeBool(result.fullWriteCovered)},
        {"uncoveredWriteBytes", Number(value.after.size() - result.comparedBytes)}, {"changedBytes", Number(result.changedBytes)},
        {"changedCovered", Number(result.changedCovered)}, {"changedMatched", Number(result.changedMatched)},
        {"changedMismatched", Number(result.changedMismatched)}, {"changedUncovered", Number(result.changedBytes - result.changedCovered)},
        {"intersection", V::makeArray(std::move(intersection))}, {"observationTiming", Text("held-event-memory-read-not-cpu-fetch")},
        {"mappingContinuity", Text("unknown")}, {"executedWrittenContentVersion", Text("unknown")}, {"malicious", V{}}});
}
} // namespace Ksword::BehaviorAnalysis::Detection
