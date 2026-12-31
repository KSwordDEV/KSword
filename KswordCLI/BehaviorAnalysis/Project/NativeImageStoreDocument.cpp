#include "NativeImageStoreDocument.h"
#include "NativeImageWriteProtectionDocument.h"
#include "../Control/NativeImageWriteDecoder.h"
#include "../Control/NativeImageContentExecution.h"

#include <initializer_list>
#include <limits>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using V = Evidence::JsonValue;
bool Shape(const V& value, std::initializer_list<std::string_view> keys)
{
    const auto* object = value.asObject();
    if (!object || object->size() != keys.size()) return false;
    for (const auto key : keys) if (!value.find(key)) return false;
    return true;
}
bool Number(const V* value, std::uint64_t& number) {
    if (!value || !value->tryGetU64(number)) return false;
    if (value->type() == Evidence::JsonType::UInt) return true;
    std::string text;
    return value->tryGetString(text) && text == std::to_string(number);
}
V Wide(std::uint64_t value) { return V::makeString(std::to_string(value)); }
template<class T> bool Small(const V* value, T& number)
{
    std::uint64_t raw = 0;
    if (!value || value->type() != Evidence::JsonType::UInt || !value->tryGetU64(raw) ||
        raw > (std::numeric_limits<T>::max)()) return false;
    number = static_cast<T>(raw); return true;
}
bool Flag(const V* value, bool& flag) { return value && value->tryGetBool(flag); }
V Bytes(const std::vector<std::uint8_t>& bytes)
{
    Evidence::JsonArray items;
    for (const auto byte : bytes) items.push_back(V::makeUInt(byte));
    return V::makeArray(std::move(items));
}
V Name(const std::string& name)
{
    return Bytes(std::vector<std::uint8_t>(name.begin(), name.end()));
}
bool ReadBytes(const V* value, std::vector<std::uint8_t>& bytes)
{
    const auto* items = value ? value->asArray() : nullptr;
    if (!items) return false;
    for (const auto& item : *items) {
        std::uint8_t byte = 0;
        if (!Small(&item, byte)) return false;
        bytes.push_back(byte);
    }
    return true;
}
template<class T> V Optional(const std::optional<T>& value)
{
    return value ? V::makeUInt(*value) : V::makeNull();
}
V OptionalWide(const std::optional<std::uint64_t>& value) { return value ? Wide(*value) : V::makeNull(); }
V OptionalFlag(const std::optional<bool>& value)
{
    return value ? V::makeBool(*value) : V::makeNull();
}
bool Same(const V& a, const V& b, std::string_view key = {})
{
    // Legacy small-integer documents retain their meaning; only declared u64 fields
    // accept the new archive-safe decimal string representation.
    if (key == "address" || key == "bytes" || key == "writeAddress" || key == "writeBytes" ||
        key == "observedAllocationBase" || key == "ownerLocalMappingGeneration") {
        if (a.isNull() || b.isNull()) return a.isNull() && b.isNull();
        std::uint64_t left = 0, right = 0;
        return Number(&a, left) && Number(&b, right) && left == right;
    }
    if (a.type() != b.type()) return false;
    if (const auto* object = a.asObject()) {
        if (!b.asObject() || b.asObject()->size() != object->size()) return false;
        for (const auto& [memberKey, value] : *object) {
            const auto* other = b.find(memberKey);
            if (!other || !Same(value, *other, memberKey)) return false;
        }
        return true;
    }
    if (const auto* array = a.asArray()) {
        const auto* other = b.asArray();
        if (!other || array->size() != other->size()) return false;
        for (std::size_t i = 0; i < array->size(); ++i) if (!Same((*array)[i], (*other)[i])) return false;
        return true;
    }
    // 已声明的u64字段在上方保留旧整数兼容；其它字段按原类型精确比较。
    switch (a.type()) {
    case Evidence::JsonType::Null: return true;
    case Evidence::JsonType::Bool: {
        bool left = false, right = false;
        return a.tryGetBool(left) && b.tryGetBool(right) && left == right;
    }
    case Evidence::JsonType::UInt: {
        std::uint64_t left = 0, right = 0;
        return a.tryGetU64(left) && b.tryGetU64(right) && left == right;
    }
    case Evidence::JsonType::Int: {
        std::int64_t left = 0, right = 0;
        return a.tryGetI64(left) && b.tryGetI64(right) && left == right;
    }
    case Evidence::JsonType::String:
    case Evidence::JsonType::Decimal: return a.textView() == b.textView();
    default: return false;
    }
}
bool ReadLayout(const V& document, std::optional<n::NativeImageWriteLayout>& result)
{
    if (document.isNull()) return true;
    n::NativeImageWriteLayout layout;
    if (!Small(document.find("revision"), layout.revision) || (layout.revision != 1 && layout.revision != 2)) return false;
    const bool shape = layout.revision == 1 ? Shape(document, {"revision", "writeEventSerial", "allocationBase", "error", "machine",
        "sizeOfImage", "sizeOfHeaders", "sectionCount", "sections"}) :
        Shape(document, {"revision", "writeEventSerial", "allocationBase", "error", "machine", "sizeOfImage",
            "sizeOfHeaders", "sectionCount", "sections", "loadEventSerial", "layoutEventSerial"});
    if (!shape ||
        !Number(document.find("writeEventSerial"), layout.writeEventSerial) || !layout.writeEventSerial ||
        !Number(document.find("allocationBase"), layout.allocationBase) || !layout.allocationBase || layout.allocationBase % 4096 ||
        !Small(document.find("error"), layout.error) || !Small(document.find("machine"), layout.header.machine) ||
        !Small(document.find("sizeOfImage"), layout.header.sizeOfImage) ||
        !Small(document.find("sizeOfHeaders"), layout.header.sizeOfHeaders) ||
        !Small(document.find("sectionCount"), layout.header.sectionCount)) return false;
    if (layout.revision == 2 && (!Number(document.find("loadEventSerial"), layout.loadEventSerial) || !layout.loadEventSerial ||
        !Number(document.find("layoutEventSerial"), layout.layoutEventSerial) || layout.layoutEventSerial < layout.loadEventSerial ||
        layout.layoutEventSerial > layout.writeEventSerial || layout.error)) return false;
    const auto* sections = document.find("sections")->asArray();
    if (!sections || sections->size() != layout.header.sectionCount || sections->size() > 96) return false;
    if (layout.error && (layout.header.machine || layout.header.sizeOfImage || layout.header.sizeOfHeaders || !sections->empty())) return false;
    if (!layout.error && (layout.header.machine != IMAGE_FILE_MACHINE_AMD64 || !layout.header.sizeOfImage ||
        !layout.header.sizeOfHeaders || layout.header.sizeOfHeaders > layout.header.sizeOfImage || sections->empty())) return false;
    for (const auto& item : *sections) {
        Evidence::SectionMap section;
        std::vector<std::uint8_t> name;
        if (!Shape(item, {"nameBytes", "virtualAddress", "virtualSize", "sizeOfRawData", "effectiveVirtualSize", "characteristics"}) ||
            !ReadBytes(item.find("nameBytes"), name) || name.size() > 8 ||
            !Small(item.find("virtualAddress"), section.virtualAddress) || !Small(item.find("virtualSize"), section.virtualSize) ||
            !Small(item.find("sizeOfRawData"), section.sizeOfRawData) ||
            !Small(item.find("effectiveVirtualSize"), section.effectiveVirtualSize) ||
            section.effectiveVirtualSize != (section.virtualSize ? section.virtualSize : section.sizeOfRawData) ||
            !Small(item.find("characteristics"), section.characteristics)) return false;
        section.name.assign(name.begin(), name.end());
        layout.sections.push_back(std::move(section));
    }
    result = std::move(layout);
    return true;
}
} // namespace

bool ReadNativeImageWriteLayoutDocument(const V& document, std::optional<n::NativeImageWriteLayout>& layout)
{
    layout.reset();
    return ReadLayout(document, layout);
}

V NativeImageRangeContentDocument(const n::NativeImageWriteObservation& write)
{
    if (!write.rangeContent) return V::makeNull();
    const auto& c = *write.rangeContent;
    const bool linked = n::NativeImageRangePreviousMatches(c, write.before);
    const auto beforeVersion = n::NativeImageRangeBeforeVersion(c, write.before);
    const bool changed = write.completed && write.before != write.after;
    return V::makeObject({{"revision", V::makeUInt(1)}, {"scope", V::makeString("owner-exact-range-observations")},
        {"address", Wide(c.range.base)}, {"bytes", Wide(c.range.bytes)}, {"allocationBase", Wide(c.allocationBase)},
        {"ownerLocalMappingGeneration", Wide(c.mappingGeneration)}, {"baselineSequence", Wide(c.baselineSequence)},
        {"previousSequence", c.previousSequence ? Wide(c.previousSequence) : V::makeNull()},
        {"previousVersion", c.previousSequence ? Wide(c.previousVersion) : V::makeNull()},
        {"baseline", Bytes(c.baseline)}, {"previousAfter", c.previousSequence ? Bytes(c.previousAfter) : V::makeNull()},
        {"beforeMatchesPrevious", c.previousSequence ? V::makeBool(linked) : V::makeNull()},
        {"beforeVersion", Wide(beforeVersion)},
        {"afterVersion", write.completed ? Wide(beforeVersion + (changed ? 1 : 0)) : V::makeNull()},
        {"afterMatchesBaseline", write.completed ? V::makeBool(write.after == c.baseline) : V::makeNull()},
        {"restoredBaseline", write.completed ? V::makeBool(write.before != c.baseline && write.after == c.baseline) : V::makeNull()}});
}

bool ReadNativeImageRangeContentDocument(const V* document, n::NativeImageWriteObservation& write)
{
    write.rangeContent.reset();
    if (!document) return true; // Absent in original archives; never infer a baseline.
    n::NativeImageRangeContent c;
    std::uint32_t revision = 0;
    std::string scope;
    if (!Shape(*document, {"revision", "scope", "address", "bytes", "allocationBase", "ownerLocalMappingGeneration",
            "baselineSequence", "previousSequence", "previousVersion", "baseline", "previousAfter", "beforeMatchesPrevious",
            "beforeVersion", "afterVersion", "afterMatchesBaseline", "restoredBaseline"}) ||
        !Small(document->find("revision"), revision) || revision != 1 ||
        !document->find("scope")->tryGetString(scope) || scope != "owner-exact-range-observations" ||
        !Number(document->find("address"), c.range.base) || !Number(document->find("bytes"), c.range.bytes) ||
        !c.range.base || c.range.base != write.writeAddress || c.range.bytes != write.before.size() ||
        !write.advanceSupported || write.decodeError || !write.sequence || !n::NativeImageWriteWidth(c.range.bytes) ||
        c.range.bytes > 64 || c.range.bytes > UINT64_MAX - c.range.base ||
        !Number(document->find("allocationBase"), c.allocationBase) || !c.allocationBase ||
        c.allocationBase % 4096 || c.allocationBase > c.range.base ||
        !Number(document->find("ownerLocalMappingGeneration"), c.mappingGeneration) || !c.mappingGeneration ||
        !Number(document->find("baselineSequence"), c.baselineSequence) || !c.baselineSequence ||
        c.baselineSequence > write.sequence || !ReadBytes(document->find("baseline"), c.baseline) ||
        c.baseline.size() != c.range.bytes || (write.completed ? write.after.size() != c.range.bytes : !write.after.empty())) return false;
    const auto* previous = document->find("previousSequence");
    if (!previous->isNull()) {
        if (!Number(previous, c.previousSequence) || !c.previousSequence || c.previousSequence >= write.sequence ||
            !Number(document->find("previousVersion"), c.previousVersion) || !c.previousVersion ||
            !ReadBytes(document->find("previousAfter"), c.previousAfter) || c.previousAfter.size() != c.range.bytes) return false;
        if (c.previousAfter == write.before) {
            if (c.baselineSequence > c.previousSequence ||
                (c.baselineSequence == c.previousSequence && c.previousVersion > 2)) return false;
        } else if (c.baselineSequence != write.sequence || c.baseline != write.before) return false;
    } else if (!document->find("previousVersion")->isNull() || !document->find("previousAfter")->isNull() ||
        c.baselineSequence != write.sequence || c.baseline != write.before) return false;
    if (write.completed && write.before != write.after && n::NativeImageRangeBeforeVersion(c, write.before) == UINT64_MAX) return false;
    if (!write.protection || write.protection->invalidated || !write.protection->pageCount ||
        write.protection->pageCount > write.protection->pages.size()) return false;
    auto cursor = c.range.base;
    while (cursor < c.range.base + c.range.bytes) {
        const n::NativeImageWriteProtectionPage* matched = nullptr;
        for (std::size_t index = 0; index < write.protection->pageCount; ++index) {
            const auto& page = write.protection->pages[index];
            if (cursor >= page.address && cursor - page.address < 4096) {
                if (matched) return false;
                matched = &page;
            }
        }
        if (!matched || matched->allocationBase != c.allocationBase || matched->mappingGeneration != c.mappingGeneration ||
            matched->memoryType != MEM_IMAGE) return false;
        cursor = (std::min)(c.range.base + c.range.bytes, matched->address + 4096);
    }
    write.rangeContent = std::move(c);
    if (!Same(*document, NativeImageRangeContentDocument(write))) { write.rangeContent.reset(); return false; }
    return true;
}

V NativeImageWriteDecodeEvidenceDocument(const n::NativeImageWriteDecodeEvidence& e)
{
    Evidence::JsonArray registers, instruction;
    for (const auto value : e.gpr) registers.push_back(Wide(value));
    for (std::size_t i = 0; i < e.fetchedBytes && i < e.instruction.size(); ++i)
        instruction.push_back(V::makeUInt(e.instruction[i]));
    return V::makeObject({{"revision", V::makeUInt(1)}, {"stage", V::makeString(e.stage)},
        {"ip", Wide(e.ip)}, {"fetchAddress", Wide(e.fetchAddress)}, {"flags", V::makeUInt(e.flags)},
        {"gpr", V::makeArray(std::move(registers))}, {"instruction", V::makeArray(std::move(instruction))},
        {"fetchedBytes", V::makeUInt(e.fetchedBytes)}, {"instructionLength", V::makeUInt(e.instructionLength)},
        {"decodeAttempted", V::makeBool(e.decodeAttempted)}, {"gap", V::makeUInt(static_cast<unsigned>(e.gap))},
        {"candidateAddress", Wide(e.candidateAddress)}, {"candidateBytes", V::makeUInt(e.candidateBytes)},
        {"rejectedAddress", Wide(e.rejectedAddress)}, {"expectedAllocationBase", Wide(e.expectedAllocationBase)},
        {"observedAllocationBase", Wide(e.observedAllocationBase)},
        {"expectedMappingGeneration", Wide(e.expectedMappingGeneration)},
        {"observedMappingGeneration", Wide(e.observedMappingGeneration)}, {"beforePrefix", Bytes(e.beforePrefix)}});
}

bool ReadNativeImageWriteDecodeEvidenceDocument(const V* document, n::NativeImageWriteObservation& write)
{
    write.decodeEvidence.reset();
    if (!document) return true;
    if ((!write.advanceSupported && (write.completed || write.writeAddress || !write.before.empty() ||
            !write.after.empty() || write.protection || write.layout || !write.decodeError)) ||
        (write.advanceSupported && (write.decodeError ||
            (write.completed ? write.after.size() != write.before.size() : !write.after.empty())))) return false;
    n::NativeImageWriteDecodeEvidence e;
    std::uint32_t revision = 0, gap = 0;
    if (!Shape(*document, {"revision", "stage", "ip", "fetchAddress", "flags", "gpr", "instruction",
        "fetchedBytes", "instructionLength", "decodeAttempted", "gap", "candidateAddress", "candidateBytes",
        "rejectedAddress", "expectedAllocationBase", "observedAllocationBase", "expectedMappingGeneration",
        "observedMappingGeneration", "beforePrefix"}) ||
        !Small(document->find("revision"), revision) || revision != 1 ||
        !document->find("stage")->tryGetString(e.stage) || e.stage.empty() || e.stage.find('\0') != e.stage.npos ||
        !Number(document->find("ip"), e.ip) || !Number(document->find("fetchAddress"), e.fetchAddress) ||
        !Small(document->find("flags"), e.flags) || !Small(document->find("fetchedBytes"), e.fetchedBytes) ||
        !Small(document->find("instructionLength"), e.instructionLength) ||
        !Flag(document->find("decodeAttempted"), e.decodeAttempted) || !Small(document->find("gap"), gap) ||
        gap > static_cast<unsigned>(n::NativeFrozenWriteGap::InvalidAddress) ||
        !Number(document->find("candidateAddress"), e.candidateAddress) || !Small(document->find("candidateBytes"), e.candidateBytes) ||
        !Number(document->find("rejectedAddress"), e.rejectedAddress) ||
        !Number(document->find("expectedAllocationBase"), e.expectedAllocationBase) ||
        !Number(document->find("observedAllocationBase"), e.observedAllocationBase) ||
        !Number(document->find("expectedMappingGeneration"), e.expectedMappingGeneration) ||
        !Number(document->find("observedMappingGeneration"), e.observedMappingGeneration)) return false;
    const auto* registers = document->find("gpr")->asArray();
    const auto* instruction = document->find("instruction")->asArray();
    const auto* prefix = document->find("beforePrefix")->asArray();
    if (!registers || registers->size() != e.gpr.size() || !instruction ||
        instruction->size() != e.fetchedBytes || e.fetchedBytes > e.instruction.size() ||
        !prefix || prefix->size() > 64) return false;
    for (std::size_t i = 0; i < e.gpr.size(); ++i) if (!Number(&(*registers)[i], e.gpr[i])) return false;
    for (std::size_t i = 0; i < instruction->size(); ++i)
        if (!Small(&(*instruction)[i], e.instruction[i])) return false;
    if (!ReadBytes(document->find("beforePrefix"), e.beforePrefix)) return false;
    e.gap = static_cast<n::NativeFrozenWriteGap>(gap);
    if (!n::ValidNativeImageWriteDecodeEvidence(e, write.instructionAddress, write.faultAddress,
        write.decodeError, write.advanceSupported, write.writeAddress, write.before.size())) return false;
    write.decodeEvidence = std::move(e);
    return true;
}

V NativeImageWriteLayoutDocument(const std::optional<n::NativeImageWriteLayout>& fact)
{
    if (!fact) return V::makeNull();
    const auto& layout = *fact;
    Evidence::JsonArray sections;
    for (const auto& section : layout.sections)
        sections.push_back(V::makeObject({{"nameBytes", Name(section.name)}, {"virtualAddress", V::makeUInt(section.virtualAddress)},
            {"virtualSize", V::makeUInt(section.virtualSize)}, {"sizeOfRawData", V::makeUInt(section.sizeOfRawData)},
            {"effectiveVirtualSize", V::makeUInt(section.effectiveVirtualSize)}, {"characteristics", V::makeUInt(section.characteristics)}}));
    Evidence::JsonObject fields{{"revision", V::makeUInt(layout.revision)}, {"writeEventSerial", Wide(layout.writeEventSerial)},
        {"allocationBase", Wide(layout.allocationBase)}, {"error", V::makeUInt(layout.error)},
        {"machine", V::makeUInt(layout.header.machine)}, {"sizeOfImage", V::makeUInt(layout.header.sizeOfImage)},
        {"sizeOfHeaders", V::makeUInt(layout.header.sizeOfHeaders)}, {"sectionCount", V::makeUInt(layout.header.sectionCount)},
        {"sections", V::makeArray(std::move(sections))}};
    if (layout.revision == 2) {
        fields.emplace_back("loadEventSerial", Wide(layout.loadEventSerial));
        fields.emplace_back("layoutEventSerial", Wide(layout.layoutEventSerial));
    }
    return V::makeObject(std::move(fields));
}

V NativeImageStoreAnalysisDocument(const n::NativeImageStoreAnalysis& result, std::uint32_t revision)
{
    Evidence::JsonArray changes, intersections, gaps;
    for (const auto& change : result.changes)
        changes.push_back(V::makeObject({{"offset", V::makeUInt(change.offset)}, {"before", V::makeUInt(change.before)},
            {"after", V::makeUInt(change.after)}}));
    for (const auto& part : result.intersections)
        intersections.push_back(V::makeObject({{"address", Wide(part.range.base)}, {"bytes", Wide(part.range.bytes)},
            {"area", V::makeString(n::NativeImageStoreAreaName(part.area))}, {"sectionIndex", Optional(part.sectionIndex)},
            {"sectionNameBytes", Name(part.sectionName)}, {"sectionCharacteristics", Optional(part.sectionCharacteristics)},
            {"sectionExecutable", OptionalFlag(part.sectionExecutable)}, {"sectionWritable", OptionalFlag(part.sectionWritable)},
            {"observedRearmedProtection", Optional(part.observedRearmedProtection)},
            {"ownerLocalMappingGeneration", OptionalWide(part.ownerLocalMappingGeneration)},
            {"before", Bytes(part.before)}, {"after", Bytes(part.after)}}));
    for (const auto gap : result.gaps) gaps.push_back(V::makeString(n::NativeImageStoreGapName(gap)));
    Evidence::JsonObject fields{{"revision", V::makeUInt(revision)}, {"completedStoreObserved", V::makeBool(result.completedStoreObserved)},
        {"writeAddress", result.completedStoreObserved ? Wide(result.range.base) : V::makeNull()},
        {"writeBytes", result.completedStoreObserved ? Wide(result.range.bytes) : V::makeNull()},
        {"before", Bytes(result.before)}, {"after", Bytes(result.after)}, {"changes", V::makeArray(std::move(changes))},
        {"intersections", V::makeArray(std::move(intersections))}, {"observedAllocationBase", OptionalWide(result.observedAllocationBase)},
        {"imageInstanceId", V::makeNull()}, {"contentVersion", V::makeNull()}, {"destinationExecution", V::makeString("unknown")},
        {"gaps", V::makeArray(std::move(gaps))}};
    if (revision == 2) {
        Evidence::JsonArray ranges;
        for (const auto& changed : result.changedRanges)
            ranges.push_back(V::makeObject({{"address", Wide(changed.range.base)}, {"bytes", Wide(changed.range.bytes)},
                {"area", V::makeString(n::NativeImageStoreAreaName(changed.area))},
                {"sectionIndex", Optional(changed.sectionIndex)}, {"sectionExecutable", OptionalFlag(changed.sectionExecutable)}}));
        fields.emplace_back("contentChange", V::makeObject({
            {"status", V::makeString(!result.completedStoreObserved ? "unavailable" : result.changes.empty() ? "unchanged" : "changed")},
            {"executableSectionContentChanged", result.completedStoreObserved &&
                (result.changedExecutableSectionBytes || !result.changedUnclassifiedBytes) ?
                V::makeBool(result.changedExecutableSectionBytes != 0) : V::makeNull()},
            {"sectionClassificationComplete", result.completedStoreObserved ?
                V::makeBool(result.changedUnclassifiedBytes == 0) : V::makeNull()},
            {"changedExecutableSectionBytes", V::makeUInt(result.changedExecutableSectionBytes)},
            {"changedNonExecutableSectionBytes", V::makeUInt(result.changedNonExecutableSectionBytes)},
            {"changedHeaderBytes", V::makeUInt(result.changedHeaderBytes)},
            {"changedUnclassifiedBytes", V::makeUInt(result.changedUnclassifiedBytes)},
            {"ranges", V::makeArray(std::move(ranges))}}));
    }
    return V::makeObject(std::move(fields));
}

bool ValidateNativeImageStoreExtension(const V& document, std::uint64_t allocationBase,
    std::uint64_t eventSerial, std::uint32_t pid, n::NativeImageWriteObservation* observation)
{
    if (observation) *observation = {};
    const auto* layout = document.find("layout");
    const auto* analysis = document.find("storeAnalysis");
    const bool store = layout && analysis;
    if (bool(layout) != bool(analysis)) return false;
    if (!store && !document.find("decodeEvidence") && !document.find("rangeContent")) return true; // 旧档不重释/回填。
    n::NativeImageWriteObservation write;
    if (!Number(document.find("sequence"), write.sequence) || !Number(document.find("instructionAddress"), write.instructionAddress) ||
        !Number(document.find("faultAddress"), write.faultAddress) || !Small(document.find("tid"), write.tid) ||
        !Number(document.find("threadCreationFileTime"), write.threadCreation) ||
        !Flag(document.find("advanceSupported"), write.advanceSupported) || !Flag(document.find("completed"), write.completed) ||
        !Small(document.find("decodeError"), write.decodeError) || (store && !ReadLayout(*layout, write.layout))) return false;
    if (write.layout && (!write.advanceSupported || write.layout->allocationBase != allocationBase ||
        write.layout->writeEventSerial > eventSerial || (!write.completed && write.layout->writeEventSerial != eventSerial))) return false;
    if (write.advanceSupported) {
        std::uint64_t width = 0;
        if (!Number(document.find("writeAddress"), write.writeAddress) || !Number(document.find("writeBytes"), width) ||
            !write.writeAddress || write.writeAddress > UINT64_MAX - (width ? width - 1 : 0) || write.decodeError ||
            !n::NativeImageWriteWidth(width) || !ReadBytes(document.find("before"), write.before) || write.before.size() != width ||
            write.faultAddress < write.writeAddress || write.faultAddress - write.writeAddress >= width ||
            (write.completed && (!ReadBytes(document.find("after"), write.after) || write.after.size() != width)) ||
            (!write.completed && (!document.find("after") || !document.find("after")->isNull())) ||
            !ReadNativeImageWriteProtectionDocument(document.find("protection"), write.sequence, write.tid, write.threadCreation,
                write.writeAddress, static_cast<std::uint32_t>(width), write.protection)) return false;
        if (write.protection) {
            if (write.protection->pid != pid || write.protection->writeEventSerial > eventSerial ||
                (!write.completed && write.protection->writeEventSerial != eventSerial) ||
                (write.layout && write.protection->writeEventSerial != write.layout->writeEventSerial)) return false;
            for (std::size_t p = 0; p < write.protection->pageCount; ++p)
                if (write.protection->pages[p].allocationBase != allocationBase) return false;
        }
    } else {
        // 解码候选和失败RPM前缀只能来自decodeEvidence，不能变成正式写范围或完成事实。
        for (const auto key : {"writeAddress", "writeBytes", "before", "after"}) {
            const auto* value = document.find(key);
            if (!value || !value->isNull()) return false;
        }
        const auto* protection = document.find("protection");
        if (write.completed || !write.decodeError || write.layout || (protection && !protection->isNull())) return false;
    }
    if (!ReadNativeImageWriteDecodeEvidenceDocument(document.find("decodeEvidence"), write)) return false;
    if (!ReadNativeImageRangeContentDocument(document.find("rangeContent"), write)) return false;
    if (!store) return observation == nullptr;
    std::uint32_t revision = 0;
    if (!Small(analysis->find("revision"), revision) || (revision != 1 && revision != 2) ||
        !Same(*analysis, NativeImageStoreAnalysisDocument(n::AnalyzeNativeImageStoreValues(write), revision))) return false;
    if (observation) *observation = std::move(write);
    return true;
}

V NativeImageWriteObservationDocument(const std::optional<n::NativeImageWriteObservation>& observation)
{
    if (!observation) return V::makeNull();
    const auto& write = *observation;
    Evidence::JsonObject fields{{"sequence", Wide(write.sequence)}, {"instructionAddress", Wide(write.instructionAddress)},
        {"faultAddress", Wide(write.faultAddress)}, {"writeAddress", write.writeAddress ? Wide(write.writeAddress) : V::makeNull()},
        {"writeBytes", write.advanceSupported ? Wide(write.before.size()) : V::makeNull()},
        {"tid", V::makeUInt(write.tid)}, {"threadCreationFileTime", Wide(write.threadCreation)},
        {"before", write.before.empty() ? V::makeNull() : Bytes(write.before)},
        {"after", write.after.empty() ? V::makeNull() : Bytes(write.after)},
        {"advanceSupported", V::makeBool(write.advanceSupported)}, {"completed", V::makeBool(write.completed)},
        {"decodeError", V::makeUInt(write.decodeError)}, {"protection", NativeImageWriteProtectionDocument(write.protection)},
        {"layout", NativeImageWriteLayoutDocument(write.layout)},
        {"storeAnalysis", NativeImageStoreAnalysisDocument(n::AnalyzeNativeImageStoreValues(write))}};
    if (write.decodeEvidence) fields.emplace_back("decodeEvidence", NativeImageWriteDecodeEvidenceDocument(*write.decodeEvidence));
    if (write.rangeContent) fields.emplace_back("rangeContent", NativeImageRangeContentDocument(write));
    return V::makeObject(std::move(fields));
}

V NativeImageContentExecutionDocument(const n::NativeImageContentExecution& execution)
{
    Evidence::JsonArray intersections;
    for (const auto& range : execution.changedIntersections)
        intersections.push_back(V::makeObject({{"address", Wide(range.base)}, {"bytes", Wide(range.bytes)}}));
    return V::makeObject({{"revision", V::makeUInt(1)}, {"scope", V::makeString("owner-exact-range-observations")},
        {"sourceWrite", NativeImageWriteObservationDocument(execution.sourceWrite)},
        {"writeCompletedEventSerial", Wide(execution.writeCompletedEventSerial)},
        {"faultEventSerial", Wide(execution.faultEventSerial)}, {"completedEventSerial", Wide(execution.completedEventSerial)},
        {"instructionAddress", Wide(execution.instructionAddress)}, {"nextInstructionAddress", Wide(execution.nextInstructionAddress)},
        {"tid", V::makeUInt(execution.tid)}, {"threadCreationFileTime", Wide(execution.threadCreation)},
        {"instructionBytes", Bytes(execution.instructionBytes)}, {"operandReadback", Bytes(execution.operandReadback)},
        {"changedIntersections", V::makeArray(std::move(intersections))}});
}

bool ValidateNativeImageContentExecutionExtension(const V& document)
{
    const auto* value = document.find("imageContentExecution");
    if (!value) return true;
    const auto stringIs = [](const V* item, std::string_view expected) {
        std::string actual; return item && item->tryGetString(actual) && actual == expected;
    };
    if (!stringIs(document.find("kind"), "native-execution-v5") ||
        !stringIs(document.find("observation"), "instruction-completed") ||
        !document.find("binding") || !document.find("binding")->isNull() ||
        !Shape(*value, {"revision", "scope", "sourceWrite", "writeCompletedEventSerial", "faultEventSerial", "completedEventSerial",
            "instructionAddress", "nextInstructionAddress", "tid", "threadCreationFileTime", "instructionBytes", "operandReadback", "changedIntersections"}) ||
        !stringIs(value->find("scope"), "owner-exact-range-observations")) return false;
    std::uint32_t revision = 0, pid = 0, tid = 0;
    std::uint64_t allocation = 0, instruction = 0, next = 0, serial = 0, creation = 0, processCreation = 0;
    const auto* target = document.find("target");
    const auto* thread = document.find("thread");
    const auto* event = document.find("event");
    const auto* source = value->find("sourceWrite");
    const auto* range = source ? source->find("rangeContent") : nullptr;
    std::string processId, threadProcessId, threadId, backendId;
    if (!target || !thread || !event || !range || !Small(value->find("revision"), revision) || revision != 1 ||
        !target->find("processInstanceId") || !target->find("processInstanceId")->tryGetString(processId) || processId.empty() ||
        !thread->find("processInstanceId") || !thread->find("processInstanceId")->tryGetString(threadProcessId) || threadProcessId != processId ||
        !thread->find("threadId") || !thread->find("threadId")->tryGetString(threadId) || threadId.empty() ||
        !event->find("backendInstanceId") || !event->find("backendInstanceId")->tryGetString(backendId) || backendId.empty() ||
        !Small(target->find("pid"), pid) || !pid || !Small(thread->find("tid"), tid) || !tid ||
        !Number(target->find("creationFileTime"), processCreation) || !processCreation ||
        !Number(thread->find("creationFileTime"), creation) || creation < processCreation ||
        !Number(event->find("serial"), serial) || !Number(range->find("allocationBase"), allocation) ||
        !Number(document.find("instructionAddress"), instruction) || !Number(document.find("nextInstructionAddress"), next)) return false;
    n::NativeImageContentExecution execution;
    if (!Number(value->find("writeCompletedEventSerial"), execution.writeCompletedEventSerial) ||
        !Number(value->find("faultEventSerial"), execution.faultEventSerial) ||
        !Number(value->find("completedEventSerial"), execution.completedEventSerial) || execution.completedEventSerial != serial ||
        !Number(value->find("instructionAddress"), execution.instructionAddress) || execution.instructionAddress != instruction ||
        !Number(value->find("nextInstructionAddress"), execution.nextInstructionAddress) || execution.nextInstructionAddress != next ||
        !Small(value->find("tid"), execution.tid) || execution.tid != tid ||
        !Number(value->find("threadCreationFileTime"), execution.threadCreation) || execution.threadCreation != creation ||
        !ReadBytes(value->find("instructionBytes"), execution.instructionBytes) ||
        !ReadBytes(value->find("operandReadback"), execution.operandReadback) ||
        !ValidateNativeImageStoreExtension(*source, allocation, execution.writeCompletedEventSerial, pid, &execution.sourceWrite) ||
         execution.sourceWrite.threadCreation < processCreation) return false;
    const auto* intersections = value->find("changedIntersections")->asArray();
    if (!intersections) return false;
    for (const auto& item : *intersections) {
        n::NativeMappingSpan span;
        if (!Shape(item, {"address", "bytes"}) || !Number(item.find("address"), span.base) || !Number(item.find("bytes"), span.bytes)) return false;
        execution.changedIntersections.push_back(span);
    }
    // Canonical full source fields reject extra keys; derived store/range values
    // and exact instruction intersections are recomputed from archived originals.
    return n::NativeImageContentExecutionMatches(execution) && Same(*value, NativeImageContentExecutionDocument(execution));
}
} // namespace Ksword::BehaviorAnalysis
