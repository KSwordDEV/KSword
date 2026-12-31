#include "ImageMemoryIntegrity.h"
#include "ImageHeaderDifference.h"
#include "ImageRuleOverlap.h"
#include "../Project/ArchivedSourceRuleAnalysis.h"
#include "../Project/ProjectStorage.h"
#include "../../../shared/evidence/PeImageMap.h"

#include <algorithm>
#include <cstring>
#include <chrono>
#include <future>
#include <limits>
#include <map>
#include <new>
#include <set>
#include <stdexcept>

namespace Ksword::BehaviorAnalysis::Detection {
#ifdef DELTA_FULL_FREEZE
static thread_local ImageIntegrityDiagnostics integrityDiagnostics;
void ResetImageIntegrityDiagnostics() noexcept { integrityDiagnostics = {}; }
ImageIntegrityDiagnostics GetImageIntegrityDiagnostics() noexcept { return integrityDiagnostics; }
#endif
namespace {
using namespace ProjectStorage;
using V = Evidence::JsonValue;
using A = Evidence::JsonArray;
using R = Evidence::RvaRange;
namespace M = ks::cli::behavior_analysis::memory;

bool Canceled(const std::atomic_bool* cancel)
{
    return cancel && cancel->load(std::memory_order_relaxed);
}
ProjectResult Cancel()
{
    return Failure(ProjectError::RecoveryRequired, "imageIntegrityCanceled", ERROR_CANCELLED);
}
V Bool(bool value) { return V::makeBool(value); }
V Array(A values) { return V::makeArray(std::move(values)); }
V Field(const V& value, std::string_view key)
{
    const auto* field = value.find(key);
    return field ? *field : V{};
}
bool NumberField(const V& value, std::string_view key, std::uint64_t& out)
{
    const auto* field = value.find(key);
    return field && (field->tryGetU64(out) || GetNumber(value, key, out));
}
bool Valid(M::Range range)
{
    return range.base && range.length && range.length <= UINT64_MAX - range.base;
}
V Range(M::Range range)
{
    return Object({{"address", Number(range.base)}, {"bytes", Number(range.length)}});
}
V Ranges(const std::vector<R>& ranges, std::uint64_t base)
{
    A rows;
    for (auto range : ranges) rows.push_back(Range({base + range.rva, range.length}));
    return Array(std::move(rows));
}
std::string Hex(std::string_view bytes)
{
    constexpr char alphabet[] = "0123456789abcdef";
    std::string text;
    if (bytes.size() > text.max_size() / 2) throw std::length_error("imageIntegrityHex");
    text.reserve(bytes.size() * 2);
    for (unsigned char value : bytes) {
        text.push_back(alphabet[value >> 4]);
        text.push_back(alphabet[value & 15]);
    }
    return text;
}
bool Executable(std::uint64_t protection)
{
    const auto basic = protection & 0xff;
    return basic == PAGE_EXECUTE || basic == PAGE_EXECUTE_READ ||
        basic == PAGE_EXECUTE_READWRITE || basic == PAGE_EXECUTE_WRITECOPY;
}
bool Writable(std::uint64_t protection)
{
    const auto basic = protection & 0xff;
    return basic == PAGE_READWRITE || basic == PAGE_WRITECOPY ||
        basic == PAGE_EXECUTE_READWRITE || basic == PAGE_EXECUTE_WRITECOPY;
}
bool Supported(const Evidence::PeHeaderFacts& header)
{
    return (header.machine == IMAGE_FILE_MACHINE_I386 && header.optionalMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC &&
            header.pointerWidth == 32) ||
        (header.machine == IMAGE_FILE_MACHINE_AMD64 && header.optionalMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
            header.pointerWidth == 64);
}
bool ImageRangeFits(const Evidence::PeHeaderFacts& header, std::uint64_t base)
{
    if (header.pointerWidth == 32)
        return base < 0x100000000ULL && header.sizeOfImage <= 0x100000000ULL - base;
    return header.pointerWidth == 64 && header.sizeOfImage <= UINT64_MAX - base;
}
struct Page {
    const ArchivedMemoryPage* original = nullptr;
    std::uint64_t allocation = 0, type = 0, protection = 0, state = 0;
    bool stable = false, sampled = false;
};
struct Allocation {
    std::uint64_t base = 0;
    std::vector<const Page*> pages;
    A findings, selectedRanges;
    bool image = false, executable = false;
};

bool DecodePage(const ArchivedMemoryPage& original, Page& out)
{
    out.original = &original;
    const auto* before = original.metadata.find("mappingBefore");
    const auto* after = original.metadata.find("mappingAfter");
    out.sampled = IsString(original.metadata, "state", "sampled");
    if (out.sampled && original.bytes.size() != original.range.length) return false;
    if (!out.sampled && !original.bytes.empty()) return false;
    if (original.readObservation) {
        std::uint64_t returned = 0;
        const auto& observed = *original.readObservation;
        const auto* source = observed.metadata.find("page");
        if (out.sampled || observed.bytes.empty() || observed.bytes.size() > original.range.length ||
            !NumberField(original.metadata, "returnedBytes", returned) || observed.bytes.size() != returned ||
            !IsString(observed.metadata, "kind", "selected-memory-read-observation-v1") ||
            !IsString(observed.metadata, "qualification", "unqualified-read-prefix") || !source ||
            Evidence::WriteJson(*source) != Evidence::WriteJson(original.metadata)) return false;
    }
    if (!before || before->isNull()) return !out.sampled;
    if (!NumberField(*before, "allocationBase", out.allocation) ||
        !NumberField(*before, "state", out.state) || !NumberField(*before, "type", out.type) ||
        !NumberField(*before, "protection", out.protection)) return false;
    out.stable = after && SameArchivedMemoryMapping(*before, *after);
    return !out.sampled || (out.stable && out.allocation && out.allocation <= original.range.base && out.state == MEM_COMMIT);
}
V PageSource(const Page& page)
{
    const auto& original = *page.original;
    return Object({{"range", Range(original.range)}, {"sequence", Number(original.sequence)},
        {"recordOffset", Number(original.offset)}, {"sampled", Bool(page.sampled)},
        {"mappingStableAtChecks", Bool(page.stable)}, {"observation", original.metadata},
        {"readObservation", original.readObservation ? original.readObservation->metadata : V{}},
        {"observedReadBytes", Number(original.readObservation ? original.readObservation->bytes.size() : 0)},
        {"readObservationSequence", original.readObservation ? Number(original.readObservation->sequence) : V{}},
        {"readObservationRecordOffset", original.readObservation ? Number(original.readObservation->offset) : V{}}});
}
V Finding(const char* kind, M::Range range, const Page* source = nullptr)
{
    return Object({{"kind", Text(kind)}, {"range", Range(range)},
        {"memorySequence", source ? Number(source->original->sequence) : V{}},
        {"memoryRecordOffset", source ? Number(source->original->offset) : V{}}});
}
bool U32(std::string_view bytes, std::uint64_t offset, std::uint32_t& out)
{
    if (offset > bytes.size() || bytes.size() - static_cast<std::size_t>(offset) < 4) return false;
    out = 0;
    for (unsigned i = 0; i != 4; ++i)
        out |= std::uint32_t{static_cast<unsigned char>(bytes[static_cast<std::size_t>(offset) + i])} << (8 * i);
    return true;
}

// Directory access AFTER the repository's sole PE mapper validated the optional
// header and directory count. No independent DOS/NT/section parser is added.
bool Directory(const Evidence::PeImageMap& map, std::string_view raw, unsigned index, R& range)
{
    range = {};
    if (index >= map.header.dataDirectoryCount) return true; // actual absent directory
    const auto at = map.header.dataDirectoryFileOffset + std::uint64_t{index} * 8;
    if (!U32(raw, at, range.rva) || !U32(raw, at + 4, range.length)) return false;
    if (!range.rva && !range.length) return true;
    return range.rva && range.length && range.endExclusive() <= map.header.sizeOfImage;
}
V Header(const Evidence::PeImageMap& map)
{
    if (!map.valid()) return Object({{"status", Text(Evidence::PeParseStatusName(map.status))},
        {"detail", Text(map.errorDetail)}});
    A sections;
    for (const auto& section : map.sections)
        sections.push_back(Object({{"nameHex", Text(Hex(section.name))}, {"rva", Number(section.virtualAddress)},
            {"virtualBytes", Number(section.effectiveVirtualSize)}, {"rawBytes", Number(section.sizeOfRawData)},
            {"characteristics", V::makeUInt(section.characteristics)}}));
    return Object({{"status", Text(map.header.pointerWidth == 32 ? "parsed-pe32" : "parsed-pe32-plus")},
        {"machine", V::makeUInt(map.header.machine)}, {"optionalMagic", V::makeUInt(map.header.optionalMagic)},
        {"pointerWidth", V::makeUInt(map.header.pointerWidth)},
        {"sizeOfImage", Number(map.header.sizeOfImage)}, {"sizeOfHeaders", Number(map.header.sizeOfHeaders)},
        {"entryPointRva", Number(map.header.entryPointRva)}, {"timestamp", Number(map.header.timeDateStamp)},
        {"sections", Array(std::move(sections))}});
}

// Both consumers need the status and declared header fields of the exact
// captured prefix. Only the detailed report also renders section rows.
struct ObservedHeader {
    Evidence::PeParseStatus status = Evidence::PeParseStatus::EmptyInput;
    Evidence::PeHeaderFacts header;
    bool valid() const noexcept { return status == Evidence::PeParseStatus::Ok; }
};
ObservedHeader MemoryHeader(const Allocation& allocation, std::string& prefix, const std::atomic_bool* cancel,
    Evidence::PeImageMap* full)
{
    Evidence::PeMapOptions options;
    options.applyRelocations = false;
    auto next = allocation.base;
    for (const auto* page : allocation.pages) {
        if (Canceled(cancel)) return {};
        if (page->original->range.base != next || !page->sampled || !page->stable) break;
        prefix.append(page->original->bytes);
        next += page->original->range.length;
        if (prefix.size() >= 2 && (prefix[0] != 'M' || prefix[1] != 'Z')) break;
        // Only determine the input extent here. All PE validation remains in
        // the shared header parser. Do not concatenate an entire multi-GiB allocation to
        // parse a few header pages; inherit the mapper's existing image budget.
        std::uint32_t nt = 0, headers = 0;
        if (U32(prefix, 0x3c, nt)) {
            if (nt > options.maxImageBytes || nt < 64) break;
            if (U32(prefix, std::uint64_t{nt} + 24 + 60, headers) &&
                (headers > options.maxImageBytes || headers <= prefix.size())) break;
        }
    }
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(prefix.data());
    if (full) {
#ifdef DELTA_FULL_FREEZE
        ++integrityDiagnostics.fullHeaders;
#endif
        *full = Evidence::BuildPeImageMap(bytes, prefix.size(), allocation.base, options);
        return {full->status, full->header};
    }
    ObservedHeader result;
    result.status = Evidence::InspectPeHeader(bytes, prefix.size(), allocation.base, result.header, options);
#ifdef DELTA_FULL_FREEZE
    ++integrityDiagnostics.summaryHeaders;
    if (result.valid()) integrityDiagnostics.avoidedImageBytes += result.header.sizeOfImage;
#endif
    return result;
}

// Runtime mutable locations are identified from the SELECTED FILE, never from
// potentially overwritten memory headers. A bounded IAT is classified, not
// removed from the difference report. Unmodeled loader/runtime patches remain
// candidates for review rather than being labelled malicious.
struct Reference {
    Evidence::PeImageMap map;
    std::vector<R> requested, comparable, iat;
    bool importExtentKnown = true;
    bool rangeValid = false;
};
Reference PrepareReference(const FileArtifact& file, std::uint64_t base)
{
    Reference result;
    if (!file.complete) return result;
    result.map = Evidence::BuildPeImageMap(reinterpret_cast<const std::uint8_t*>(file.bytes.data()), file.bytes.size(), base);
    if (!result.map.valid() || !Supported(result.map.header)) return result;
    auto& map = result.map;
    result.rangeValid = ImageRangeFits(map.header, base);
    if (!result.rangeValid) return result;
    // Headers and ALL sections, including writable and zero-filled sections.
    result.requested = map.rawBackedRanges;
    result.requested.insert(result.requested.end(), map.zeroFillRanges.begin(), map.zeroFillRanges.end());
    result.requested.insert(result.requested.end(), map.notComparableRanges.begin(), map.notComparableRanges.end());
    result.requested = Evidence::NormalizeRvaRanges(std::move(result.requested));
    result.comparable = Evidence::SubtractRvaRanges(result.requested, map.notComparableRanges);
    R imports;
    result.importExtentKnown = Directory(map, file.bytes, IMAGE_DIRECTORY_ENTRY_IAT, imports);
    if (result.importExtentKnown && !imports.empty()) {
        const auto slotBytes = map.header.pointerWidth / 8;
        result.importExtentKnown = imports.rva % slotBytes == 0 && imports.length % slotBytes == 0;
    }
    if (result.importExtentKnown && !imports.empty()) result.iat.push_back(imports);
    // Delay-loaded IAT, TLS and load-config runtime changes are not silently
    // suppressed. The report lists this limitation and preserves every delta.
    return result;
}
const Evidence::SectionMap* SectionAt(const Evidence::PeImageMap& map, std::uint32_t rva)
{
    const auto index = Evidence::SectionIndexForRva(map, rva);
    return map.sectionAt(index);
}
const char* Area(const Reference& reference, std::uint32_t rva)
{
    if (Evidence::RvaRangesContain(reference.iat, rva)) return "import-address-slot";
    const auto* section = SectionAt(reference.map, rva);
    if (!section) return "headers";
    if (section->writable()) return "writable-section";
    if (section->executable()) return "executable-section";
    return "readonly-section";
}
bool CandidateArea(const char* area)
{
    return std::string_view(area) != "writable-section" && std::string_view(area) != "import-address-slot";
}

// Between two of these endpoints all three tests used by the detailed
// difference walk (area, zero-fill and section index) are constant. Keep
// the original section lookup order even for malformed or unordered input.
std::uint64_t NextAreaBoundary(const Reference& reference, std::uint32_t rva)
{
    std::uint64_t end = reference.map.header.sizeOfImage;
    const auto limit = [&](R span) {
        if (span.empty()) return;
        if (span.rva > rva) end = (std::min)(end, std::uint64_t{span.rva});
        else if (span.endExclusive() > rva) end = (std::min)(end, span.endExclusive());
    };
    for (const auto& section : reference.map.sections)
        if (section.status == Evidence::SectionMapStatus::Mapped) limit(section.virtualRange());
    for (const auto& range : reference.iat) limit(range);
    // The mapper normalizes and subtracts exclusions from zero-fill ranges.
    const auto& zeros = reference.map.zeroFillRanges;
    const auto next = std::lower_bound(zeros.begin(), zeros.end(), rva,
        [](R span, std::uint32_t start) { return span.endExclusive() <= start; });
    if (next != zeros.end()) limit(*next);
    return end;
}

// These inputs are individual, already bounded ranges in the validated image.
// Keep half-open endpoints wide, including a range ending exactly at 2^32.
R Overlap(R left, R right)
{
    const auto begin = (std::max)(left.rva, right.rva);
    const auto end = (std::min)(left.endExclusive(), right.endExclusive());
    return begin < end ? R{begin, static_cast<std::uint32_t>(end - begin)} : R{};
}

// Permissions use the original page observation and reference layout even when
// content normalization has exclusions. Header permissions have no section
// flags; executable/writable header pages are candidates, not an invariant that
// overrides page sharing, legitimate initialization or debugger controls.
void ComparePermissions(const Page& page, const Evidence::PeImageMap& map, R span, A& findings)
{
    if (!Executable(page.protection) && !Writable(page.protection)) return;
    if (const auto part = Overlap(span, {0, map.header.sizeOfHeaders}); !part.empty()) {
        if (Executable(page.protection)) findings.push_back(Finding("executable-image-header-page",
            {map.loadedBase + part.rva, part.length}, &page));
        if (Writable(page.protection)) findings.push_back(Finding("writable-image-header-page",
            {map.loadedBase + part.rva, part.length}, &page));
    }
    for (const auto& section : map.sections) {
        if (section.status != Evidence::SectionMapStatus::Mapped) continue;
        if (const auto part = Overlap(span, section.virtualRange()); !part.empty()) {
            if (Executable(page.protection) && !(section.characteristics & IMAGE_SCN_MEM_EXECUTE))
                findings.push_back(Finding("executable-page-over-non-executable-reference-section",
                    {map.loadedBase + part.rva, part.length}, &page));
            if (Writable(page.protection) && !section.writable())
                findings.push_back(Finding("writable-page-over-non-writable-reference-section",
                    {map.loadedBase + part.rva, part.length}, &page));
        }
    }
}

// Only the explicit offline rule analysis retains this index. Entries come
// directly from the stable page comparison, never from a serialized report.
struct RuleReference {
    const FileArtifact* file = nullptr;
    std::vector<M::Range> compared, differences;
};
using RuleReferences = std::map<std::uint64_t, RuleReference>;

V Compare(const Allocation& allocation, const ImageMemoryReference& selected, const Reference& reference,
    const ObservedHeader& memoryHeader, A& findings, std::uint64_t& candidateBytes,
    bool& comparisonComplete, const std::atomic_bool* cancel, bool details, bool readObservationOnly = false,
    RuleReference* ruleReference = nullptr)
{
    const auto& file = *selected.file;
    const auto& map = reference.map;
    A differences, coverage, gaps;
    const ImageHeaderByteReader readHeader = [&](std::uint32_t rva, std::uint32_t length, std::string& out) {
        out.clear();
        if (readObservationOnly || !reference.rangeValid || rva > map.header.sizeOfHeaders ||
            length > map.header.sizeOfHeaders - rva) return false;
        auto address = allocation.base + rva;
        const auto end = address + length;
        for (const auto* page : allocation.pages) {
            const auto& original = *page->original;
            const auto pageEnd = original.range.base + original.range.length;
            if (pageEnd <= address) continue;
            if (original.range.base > address || !page->stable || !page->sampled || page->state != MEM_COMMIT) {
                out.clear(); return false;
            }
            const auto take = (std::min)(end, pageEnd) - address;
            out.append(original.bytes, static_cast<std::size_t>(address - original.range.base), static_cast<std::size_t>(take));
            address += take;
            if (address == end) return true;
        }
        out.clear(); return false;
    };
    std::uint64_t comparedBytes = 0, changedBytes = 0, eligibleBytes = 0;
    comparisonComplete = false;
    if (map.valid() && Supported(map.header) && file.complete && reference.rangeValid) {
        std::vector<R> sampledRanges;
        // SubtractRvaRanges has already normalized the reference. Pages are
        // ordered, so a single cursor gives all the same per-page intersections.
        auto firstEligible = reference.comparable.begin();
        const bool countsOnly = !details && !ruleReference;
        std::uint64_t areaEnd = 0;
        bool areaCandidate = false;
        for (const auto* page : allocation.pages) {
            if (Canceled(cancel)) return {};
            const auto& original = *page->original;
            if (readObservationOnly ? !original.readObservation : !page->stable || page->state != MEM_COMMIT) continue;
            const auto& bytes = readObservationOnly ? original.readObservation->bytes : original.bytes;
            const auto sequence = readObservationOnly ? original.readObservation->sequence : original.sequence;
            const auto recordOffset = readObservationOnly ? original.readObservation->offset : original.offset;
            if (original.range.base < allocation.base || original.range.base - allocation.base >= map.header.sizeOfImage) continue;
            const auto rva = static_cast<std::uint32_t>(original.range.base - allocation.base);
            const auto length = static_cast<std::uint32_t>((std::min)(readObservationOnly ?
                static_cast<std::uint64_t>(bytes.size()) : original.range.length,
                std::uint64_t{map.header.sizeOfImage} - rva));
            if (!readObservationOnly) ComparePermissions(*page, map, {rva, length}, findings);
            if (!readObservationOnly && !page->sampled) continue; // permissions do not manufacture unavailable bytes
            const R span{rva, length};
            while (firstEligible != reference.comparable.end() && firstEligible->endExclusive() <= rva) ++firstEligible;
            for (auto it = firstEligible; it != reference.comparable.end() && it->rva < span.endExclusive(); ++it) {
                const auto range = Overlap(*it, span);
                if (range.empty()) continue;
                sampledRanges.push_back(range);
                if (ruleReference) ruleReference->compared.push_back({allocation.base + range.rva, range.length});
                if (details) coverage.push_back(Object({{"range", Range({allocation.base + range.rva, range.length})},
                    {"memorySequence", Number(sequence)}, {"memoryRecordOffset", Number(recordOffset)}}));
                comparedBytes += range.length;
#ifdef DELTA_FULL_FREEZE
                if (countsOnly) integrityDiagnostics.summaryComparedBytes += range.length;
#endif
                auto at = std::uint64_t{range.rva};
                auto checkedUntil = at;
                while (at < range.endExclusive()) {
                    if (Canceled(cancel)) return {};
                    const auto offset = static_cast<std::size_t>(allocation.base + at - original.range.base);
                    // Probe each equal span once. A mismatch still goes through
                    // the original byte and region boundaries, even across spans.
                    if (at >= checkedUntil) {
                        const auto count = (std::min<std::uint64_t>)(range.endExclusive() - at, 256);
                        checkedUntil = at + count;
                        if (std::memcmp(bytes.data() + offset, map.image.data() + at, static_cast<std::size_t>(count)) == 0) {
                            at = checkedUntil;
                            continue;
                        }
                    }
                    if (static_cast<std::uint8_t>(bytes[offset]) == map.image[static_cast<std::size_t>(at)]) { ++at; continue; }
                    const auto first = at;
                    if (countsOnly) {
                        // The current file is still mapped, normalized and checked
                        // in full. Reuse only the classification of this RVA span.
                        if (at >= areaEnd) {
                            const auto position = static_cast<std::uint32_t>(at);
                            areaEnd = NextAreaBoundary(reference, position);
                            areaCandidate = !readObservationOnly && CandidateArea(Area(reference, position));
#ifdef DELTA_FULL_FREEZE
                            ++integrityDiagnostics.summaryAreaLookups;
#endif
                        }
                        const auto stop = (std::min)(areaEnd, range.endExclusive());
                        do { ++at; } while (at < stop &&
                            static_cast<std::uint8_t>(bytes[static_cast<std::size_t>(allocation.base + at - original.range.base)]) !=
                                map.image[static_cast<std::size_t>(at)]);
                        changedBytes += at - first;
                        if (areaCandidate) candidateBytes += at - first;
#ifdef DELTA_FULL_FREEZE
                        integrityDiagnostics.summaryChangedBytes += at - first;
#endif
                        continue;
                    }
                    const auto* area = Area(reference, static_cast<std::uint32_t>(at));
                    const bool zeroFill = Evidence::RvaRangesContain(map.zeroFillRanges, static_cast<std::uint32_t>(at));
                    const auto sectionIndex = Evidence::SectionIndexForRva(map, static_cast<std::uint32_t>(at));
                    // A run ends at page, section, mutability or equality boundary.
                    do {
                        ++at;
                    } while (at < range.endExclusive() &&
                        std::string_view(Area(reference, static_cast<std::uint32_t>(at))) == area &&
                        Evidence::RvaRangesContain(map.zeroFillRanges, static_cast<std::uint32_t>(at)) == zeroFill &&
                        Evidence::SectionIndexForRva(map, static_cast<std::uint32_t>(at)) == sectionIndex &&
                        static_cast<std::uint8_t>(bytes[static_cast<std::size_t>(allocation.base + at - original.range.base)]) !=
                            map.image[static_cast<std::size_t>(at)]);
                    const auto count = static_cast<std::size_t>(at - first);
                    const bool candidate = !readObservationOnly && CandidateArea(area);
                    changedBytes += count;
                    if (ruleReference) ruleReference->differences.push_back({allocation.base + first, count});
                    if (candidate) candidateBytes += count;
                    if (!details) continue;
#ifdef DELTA_FULL_FREEZE
                    ++integrityDiagnostics.detailRanges;
#endif
                    const auto actual = std::string_view(bytes).substr(
                        static_cast<std::size_t>(allocation.base + first - original.range.base), count);
                    const auto expected = std::string_view(reinterpret_cast<const char*>(map.image.data()) + first, count);
                    differences.push_back(Object({{"range", Range({allocation.base + first, count})},
                        {"rva", Number(first)}, {"area", Text(area)}, {"reviewCandidate", Bool(candidate)},
                        {"expectedOrigin", Text(zeroFill ? "pe-zero-fill-initial-value" : "relocated-file-bytes")},
                        {"sectionIndex", sectionIndex == Evidence::kInvalidSectionIndex ? V{} : Number(sectionIndex)},
                        {"expectedHex", Text(Hex(expected))}, {"observedHex", Text(Hex(actual))},
                        {"headerFields", !readObservationOnly && first < map.header.sizeOfHeaders ?
                            ExplainImageHeaderDifference(map, static_cast<std::uint32_t>(first),
                                static_cast<std::uint32_t>(count), readHeader) : V{}},
                        {"memorySequence", Number(sequence)}, {"memoryRecordOffset", Number(recordOffset)}}));
                }
            }
        }
        const auto missing = Evidence::SubtractRvaRanges(reference.comparable, sampledRanges);
        const auto unsupported = Evidence::IntersectRvaRanges(reference.requested, map.notComparableRanges);
        eligibleBytes = Evidence::RvaRangesTotalBytes(reference.comparable);
        comparisonComplete = !readObservationOnly && missing.empty() && unsupported.empty() && reference.importExtentKnown && eligibleBytes != 0;
        if (!missing.empty()) gaps.push_back(Object({{"kind", Text("memory-unavailable-or-outside-selection")},
            {"ranges", Ranges(missing, allocation.base)}}));
        if (!unsupported.empty()) gaps.push_back(Object({{"kind", Text("normalization-or-layout-not-comparable")},
            {"ranges", Ranges(unsupported, allocation.base)}}));
        if (!reference.importExtentKnown) gaps.push_back(Object({{"kind", Text("invalid-iat-directory")}}));
        if (!readObservationOnly && memoryHeader.valid() && (memoryHeader.header.machine != map.header.machine ||
            memoryHeader.header.optionalMagic != map.header.optionalMagic ||
            memoryHeader.header.sizeOfImage != map.header.sizeOfImage ||
            memoryHeader.header.entryPointRva != map.header.entryPointRva ||
            memoryHeader.header.sectionCount != map.header.sectionCount))
            findings.push_back(Finding("pe-layout-differs-from-selected-reference", {allocation.base, map.header.sizeOfHeaders}));
        for (const auto* page : allocation.pages) {
            if (readObservationOnly || !page->stable || page->state != MEM_COMMIT || page->type == MEM_IMAGE) continue;
            findings.push_back(Finding("selected-image-reference-not-image-backed", page->original->range, page));
        }
    } else {
        gaps.push_back(Object({{"kind", Text(!file.complete ? "reference-file-incomplete" :
            !map.valid() ? "reference-pe-unavailable-or-unsupported" :
            !Supported(map.header) ? "reference-machine-unsupported" : "reference-address-range-overflow")},
            {"parseStatus", Text(Evidence::PeParseStatusName(map.status))}, {"detail", Text(map.errorDetail)}}));
    }
    if (!details) return {};
    return Object({{"binding", Text("explicitly-selected-comparison-reference")},
        {"byteQualification", Text(readObservationOnly ? "unqualified-read-prefix" : "stable-sampled-bytes")},
        {"allocationBindingVerified", V{}},
        {"historicalModuleFileBindingVerified", V{}}, {"source", FileArtifactJson(file)},
        {"header", Header(map)}, {"relocationStatus", Text(Evidence::RelocationStatusName(map.relocation.status))},
        {"dynamicRelocationStatus", Text(Evidence::DvrtStatusName(map.dynamicRelocation.status))},
        {"requestedRanges", Ranges(reference.requested, allocation.base)},
        {"eligibleRanges", Ranges(reference.comparable, allocation.base)},
        {"unmodeledImageRanges", reference.rangeValid ? Ranges(Evidence::SubtractRvaRanges(
            {{0, map.header.sizeOfImage}}, reference.requested), allocation.base) : Array({})},
        {"requestedBytes", Number(Evidence::RvaRangesTotalBytes(reference.requested))},
        {"eligibleBytes", Number(eligibleBytes)}, {"comparedBytes", Number(comparedBytes)},
        {"changedBytes", Number(changedBytes)}, {"candidateBytes", Number(candidateBytes)},
        {"differenceObserved", Bool(changedBytes != 0)}, {"comparisonComplete", Bool(comparisonComplete)},
        {"result", Text(readObservationOnly ? "unqualified-read-comparison" : changedBytes ? "reference-differences-observed" :
            comparisonComplete ? "no-difference-in-requested-reference-ranges" : "incomplete-comparison")},
        {"coverage", Array(std::move(coverage))}, {"differences", Array(std::move(differences))},
        {"gaps", Array(std::move(gaps))},
        {"runtimePatchInterpretation", Text("IAT-and-writable-differences-retained;delay-IAT-TLS-CLR-WOW64-hotpatch-effects-not-certified")}});
}

struct PageInventory {
    std::vector<Page> pages;
    std::map<std::uint64_t, Allocation> allocations;
    A pageRows, unassigned;
    std::uint64_t next = 0, sampledBytes = 0, committedBytes = 0, imageBytes = 0;
    std::uint64_t nonImageExecutableBytes = 0, observedReadBytes = 0;
};

ProjectResult PreparePages(const ArchivedMemorySnapshot& memory, std::uint64_t memoryOrdinal,
    const std::atomic_bool* cancel, PageInventory& inventory, bool details)
try {
    if (!memoryOrdinal || !Valid(memory.range) || !IsHash(memory.sha256) || memory.pages.empty())
        return Failure(ProjectError::InvalidArgument, "imageIntegrityMemorySource");
    auto& [pages, allocations, pageRows, unassigned, next, sampledBytes, committedBytes,
        imageBytes, nonImageExecutableBytes, observedReadBytes] = inventory;
    pages.reserve(memory.pages.size()); // stable addresses for allocation groups
    if (details) pageRows.reserve(memory.pages.size());
    next = memory.range.base;
    for (const auto& original : memory.pages) {
        if (Canceled(cancel)) return Cancel();
        if (!Valid(original.range) || original.range.base != next ||
            original.range.base + original.range.length > memory.range.base + memory.range.length)
            return Failure(ProjectError::Corrupt, "imageIntegrityPageRange");
        Page page;
        if (!DecodePage(original, page)) return Failure(ProjectError::Corrupt, "imageIntegrityPageSource");
        next += original.range.length;
        if (page.sampled) sampledBytes += original.range.length;
        if (original.readObservation) observedReadBytes += original.readObservation->bytes.size();
        if (page.stable && page.state == MEM_COMMIT) {
            committedBytes += original.range.length;
            if (page.type == MEM_IMAGE) imageBytes += original.range.length;
            else if (Executable(page.protection)) nonImageExecutableBytes += original.range.length;
        }
        pages.push_back(page);
        if (details) pageRows.push_back(PageSource(page));
        if (page.allocation && page.allocation <= original.range.base) {
            auto& allocation = allocations[page.allocation];
            allocation.base = page.allocation;
            allocation.pages.push_back(&pages.back());
        } else if (details) unassigned.push_back(Range(original.range));
    }
    for (auto& [base, allocation] : allocations) {
        if (Canceled(cancel)) return Cancel();
        if (details) allocation.selectedRanges.reserve(allocation.pages.size());
        for (const auto* page : allocation.pages) {
            if (details) allocation.selectedRanges.push_back(Range(page->original->range));
            if (!page->stable || page->state != MEM_COMMIT) continue;
            allocation.image |= page->type == MEM_IMAGE;
            allocation.executable |= Executable(page->protection);
            if (page->type != MEM_IMAGE && Executable(page->protection))
                allocation.findings.push_back(Finding("non-image-executable-region", page->original->range, page));
            if (Executable(page->protection) && Writable(page->protection))
                allocation.findings.push_back(Finding("writable-executable-region", page->original->range, page));
        }
    }
    return {};
}
catch (const std::bad_alloc&) {
    return Failure(ProjectError::LimitExceeded, "imageIntegrityResources", ERROR_NOT_ENOUGH_MEMORY);
}
catch (const std::length_error&) {
    return Failure(ProjectError::LimitExceeded, "imageIntegrityCapacity", ERROR_NOT_ENOUGH_MEMORY);
}

ProjectResult ComparePages(const ArchivedMemorySnapshot& memory, std::uint64_t memoryOrdinal,
    const std::vector<ImageMemoryReference>& references, PageInventory& inventory,
    V& out, const std::atomic_bool* cancel, bool details, RuleReferences* index = nullptr)
try {
    auto& [pages, allocations, pageRows, unassigned, next, sampledBytes, committedBytes,
        imageBytes, nonImageExecutableBytes, observedReadBytes] = inventory;
    A allocationRows;
    std::map<std::uint64_t, const ImageMemoryReference*> selected;
    for (const auto& reference : references) {
        if (!reference.allocationBase || !reference.file ||
            (reference.file->complete ? reference.file->bytes.size() != reference.file->sampledBytes ||
                !IsHash(reference.file->contentSha256) :
                !reference.file->bytes.empty()) || !IsHash(reference.file->archiveSha256) ||
            !allocations.contains(reference.allocationBase) || !selected.emplace(reference.allocationBase, &reference).second)
            return Failure(ProjectError::InvalidArgument, "imageIntegrityReference");
    }
    std::uint64_t findingCount = 0, candidateBytes = 0, referenceCount = 0, incompleteReferences = 0, unreferencedImages = 0;
    std::uint64_t incompleteHeaderChecks = 0;
    for (auto& [base, allocation] : allocations) {
        if (Canceled(cancel)) return Cancel();
        auto& findings = allocation.findings;
        auto& selectedRanges = allocation.selectedRanges;
        const bool image = allocation.image, executable = allocation.executable;
        const auto reference = selected.find(base);
        // All pages are inventoried, but PE parsing is relevant for image,
        // executable, or explicitly referenced allocations only.
        if (!image && !executable && reference == selected.end()) continue;
        std::string prefix;
        Evidence::PeImageMap fullHeader;
        const auto header = MemoryHeader(allocation, prefix, cancel, details ? &fullHeader : nullptr);
        if (Canceled(cancel)) return Cancel();
        bool comparisonComplete = false;
        V comparison, readComparison;
        if (reference != selected.end()) {
            std::uint64_t localCandidates = 0;
            auto prepared = PrepareReference(*reference->second->file, allocation.base);
            auto* evidence = index ? &(*index)[allocation.base] : nullptr;
            if (evidence) evidence->file = reference->second->file;
            comparison = Compare(allocation, *reference->second, prepared, header, findings, localCandidates,
                comparisonComplete, cancel, details, false, evidence);
            if (Canceled(cancel)) return Cancel();
            candidateBytes += localCandidates;
            ++referenceCount;
            if (!comparisonComplete) ++incompleteReferences;
            if (std::any_of(allocation.pages.begin(), allocation.pages.end(), [](const Page* page) {
                    return page->original->readObservation.has_value(); })) {
                bool ignoredComplete = false;
                std::uint64_t ignoredCandidates = 0;
                A ignoredFindings;
                readComparison = Compare(allocation, *reference->second, prepared, header, ignoredFindings,
                    ignoredCandidates, ignoredComplete, cancel, details, true);
                if (Canceled(cancel)) return Cancel();
            }
            if (auto* bytes = reference->second->historyBytes) {
                *bytes = {};
                if (prepared.rangeValid && prepared.importExtentKnown) {
                    // comparableRanges already excludes unsupported layout and dynamic
                    // relocations. Also exclude slots changed by successful rebasing.
                    auto excluded = std::move(prepared.map.relocation.touchedRanges);
                    excluded.insert(excluded.end(), prepared.iat.begin(), prepared.iat.end());
                    const auto& headerFacts = prepared.map.header;
                    if (allocation.base != headerFacts.preferredImageBase) {
                        // The optional header's preferred ImageBase may also differ on rebasing.
                        const bool pe32 = headerFacts.pointerWidth == 32;
                        const auto offset = headerFacts.ntHeadersFileOffset + 24 + (pe32 ? 28u : 24u);
                        excluded.push_back({static_cast<std::uint32_t>(offset), pe32 ? 4u : 8u});
                    }
                    for (const auto range : Evidence::SubtractRvaRanges(prepared.map.comparableRanges, excluded))
                        bytes->ranges.push_back({allocation.base + range.rva, range.length});
                    bytes->image = std::move(prepared.map.image);
                }
            }
        } else if (image) ++unreferencedImages;
        const bool missingHeader = prefix.size() < 64;
        // Supported PE32/I386 and PE32+/AMD64 are distinguished per image;
        // a WOW64 process can contain both. Do not infer width from its PID.
        const bool unsupported = header.status == Evidence::PeParseStatus::UnsupportedOptionalMagic ||
            (header.valid() && !Supported(header.header));
        const bool invalidHeader = header.status == Evidence::PeParseStatus::BadDosSignature ||
            header.status == Evidence::PeParseStatus::BadNtSignature ||
            header.status == Evidence::PeParseStatus::InvalidAlignment ||
            header.status == Evidence::PeParseStatus::MachineOptionalMagicMismatch ||
            header.status == Evidence::PeParseStatus::ImageAddressRangeOverflow ||
            header.status == Evidence::PeParseStatus::SectionTableExceedsHeaders;
        if (image && ((!header.valid() && !invalidHeader) || unsupported)) ++incompleteHeaderChecks;
        if (image && !missingHeader && invalidHeader)
            findings.push_back(Finding("image-header-invalid-in-captured-prefix", {base, prefix.size()}));
        if (!image && header.valid())
            findings.push_back(Finding("pe-header-in-non-image-executable-allocation", {base, header.header.sizeOfHeaders}));
        findingCount += findings.size();
        if (!details) continue;
        allocationRows.push_back(Object({{"allocationBase", Number(base)}, {"imageBackedObserved", Bool(image)},
            {"executableObserved", Bool(executable)}, {"selectedRanges", Array(std::move(selectedRanges))},
            {"headerPrefixBytes", Number(prefix.size())},
            {"memoryHeaderStatus", Text(missingHeader ? "unavailable-or-selection-starts-after-base" :
                unsupported ? "unsupported-machine-or-optional-format" : header.valid() ? "parsed" : "invalid-or-incomplete-prefix")},
            {"memoryHeader", Header(fullHeader)}, {"referenceComparison", std::move(comparison)},
            {"unqualifiedReadComparison", std::move(readComparison)},
            {"findings", Array(std::move(findings))},
            {"exceptionFilters", Text("CLR-JIT-WOW64-and-legitimate-patches-not-automatically-suppressed")}}));
    }
    const bool allVisited = next == memory.range.base + memory.range.length;
    out = Object({{"kind", Text("image-memory-integrity-v1")}, {"revision", V::makeUInt(1)},
        {"scope", Text("all-archived-pages-in-selected-range")},
        {"source", Object({{"stream", Text("raw-memory")}, {"ordinal", Number(memoryOrdinal)},
            {"sha256", Text(memory.sha256)}, {"endOffset", Number(memory.boundary.byteOffset)},
            {"lastSequence", Number(memory.boundary.lastSequence)}, {"blockOrdinal", Number(memory.boundary.blockOrdinal)},
            {"plan", memory.plan}, {"end", memory.end},
            {"readBackend", memory.readBackend ? Text(*memory.readBackend) : V{}}})},
        {"selectedRange", Range(memory.range)}, {"allSelectedPagesVisited", Bool(allVisited)},
        {"snapshotCompleteRange", Bool(memory.completeRange)}, {"sampledBytes", Number(sampledBytes)},
        {"observedReadBytes", Number(observedReadBytes)},
        {"stableCommittedBytes", Number(committedBytes)}, {"stableImageBytes", Number(imageBytes)},
        {"nonImageExecutableBytes", Number(nonImageExecutableBytes)},
        {"findingCount", Number(findingCount)}, {"referenceCandidateBytes", Number(candidateBytes)},
        {"referencesCompared", Number(referenceCount)}, {"incompleteReferences", Number(incompleteReferences)},
        {"imageAllocationsWithoutReference", Number(unreferencedImages)},
        {"incompleteImageHeaderChecks", Number(incompleteHeaderChecks)},
        {"contentComparisonScope", Text(referenceCount ? "explicitly-selected-references-only" : "no-reference-content-comparison")},
        {"reviewCandidateObserved", Bool(findingCount != 0 || candidateBytes != 0)},
        {"result", Text(findingCount || candidateBytes ? "review-candidates-observed" :
            !memory.completeRange || incompleteReferences || incompleteHeaderChecks ? "incomplete-scan" : "no-candidate-in-evaluated-checks")},
        {"pages", details ? Array(std::move(pageRows)) : V{}}, {"unassignedRanges", details ? Array(std::move(unassigned)) : V{}},
        {"allocations", details ? Array(std::move(allocationRows)) : V{}},
        {"attribution", Object({{"writer", V{}}, {"writeBeforeCapture", V{}}, {"mappingContinuity", V{}},
            {"contentContinuity", V{}}, {"execution", V{}}, {"cpuFetch", V{}}, {"malicious", V{}}})},
        {"atomicProcessSnapshot", Bool(false)}, {"fullProcessCoverage", Bool(false)}});
    return {};
}
catch (const std::bad_alloc&) {
    out = {}; return Failure(ProjectError::LimitExceeded, "imageIntegrityResources", ERROR_NOT_ENOUGH_MEMORY);
}
catch (const std::length_error&) {
    out = {}; return Failure(ProjectError::LimitExceeded, "imageIntegrityCapacity", ERROR_NOT_ENOUGH_MEMORY);
}

// A matching string may span several pages. The entire occurrence must
// belong to one sampled allocation in this exact snapshot before attributing
// any comparison to a selected file. Page order and contiguity were checked
// by PreparePages, including all unsuccessful pages.
std::uint64_t HitAllocation(const PageInventory& inventory, M::Range hit)
{
    auto page = std::upper_bound(inventory.pages.begin(), inventory.pages.end(), hit.base,
        [](std::uint64_t address, const Page& p) { return address < p.original->range.base; });
    if (page == inventory.pages.begin()) return 0;
    --page;
    const auto allocation = page->allocation;
    const auto end = hit.base + hit.length;
    for (; page != inventory.pages.end(); ++page) {
        if (!page->sampled || !page->stable || page->state != MEM_COMMIT ||
            page->allocation != allocation) return 0;
        const auto& range = page->original->range;
        if (range.base + range.length >= end) return allocation;
    }
    return 0;
}

ProjectResult AppendRuleEvidence(const ArchivedMemorySnapshot& memory, std::uint64_t ordinal,
    const PageInventory& inventory, const RuleReferences& index, const Rules::SourceRuleDatabase& rules,
    std::size_t occurrencesPerString, bool usePairIndex, V& report, const std::atomic_bool* cancel)
{
    // Never rescan changed fragments. The rule input and all its boundary
    // checks are exactly those of 'memory read' on the full selected snapshot.
    // DecodePage rejects unstable sampled pages. The selector must also certify
    // that these pages cover the whole input before EvaluateContent builds the index.
    const auto analysis = AnalyzeArchivedSourceMemory(memory, ordinal, rules,
        [cancel] { return Canceled(cancel); }, ArchivedSourceRuleWorkLimit, occurrencesPerString, usePairIndex);
    if (analysis.canceled || Canceled(cancel)) return Cancel();
    if (!analysis.error.empty() && rules.error.empty())
        return Failure(ProjectError::LimitExceeded, "imageRuleAnalysisResources", ERROR_NOT_ENOUGH_MEMORY);
    if (!analysis.selection && analysis.selection.error != ProjectError::RecoveryRequired)
        return analysis.selection;
    const bool multiple = occurrencesPerString > 1;
    std::size_t extraHits = 0, extraWork = 0, incompleteChecks = 0;
    A matches;
    for (const auto& match : analysis.matches) {
        if (Canceled(cancel)) return Cancel();
        A ranges;
        bool observed = false;
        for (const auto& hit : match.byteHits) {
            if (Canceled(cancel)) return Cancel();
            const auto range = ImageRuleHitRange(memory.range, hit.offset, hit.bytes);
            if (!range) return Failure(ProjectError::Corrupt, "imageRuleHitRange");
            const auto allocation = index.empty() ? 0 : HitAllocation(inventory, *range);
            const auto entry = index.find(allocation);
            const auto* reference = entry == index.end() ? nullptr : &entry->second;
            ImageRuleOverlap intersection;
            if (reference)
                intersection = IntersectImageRuleRange(*range, reference->compared, reference->differences);
            observed = observed || intersection.differentBytes != 0;
            ranges.push_back(Object({{"stringId", Text(hit.stringId)}, {"wide", Bool(hit.wide)},
                {"offset", Number(hit.offset)}, {"address", Number(range->base)}, {"bytes", Number(range->length)},
                {"allocationBase", reference ? Number(allocation) : V{}},
                {"fileOrdinal", reference ? Number(reference->file->ordinal) : V{}},
                {"fileArchiveSha256", reference ? Text(reference->file->archiveSha256) : V{}},
                {"comparedBytes", Number(intersection.comparedBytes)},
                {"differentBytes", Number(intersection.differentBytes)}, {"status", Text(intersection.status)}}));
        }
        // Only positive intersections generalize to the rule. An unvisited
        // branch, later occurrence or a true condition without a string cannot
        // establish absence of overlap.
        Evidence::JsonObject row{{"matchIndex", Number(matches.size())}, {"ruleId", Text(match.ruleId)},
            {"status", Text(observed ? "overlaps-difference" : "unknown")}, {"ranges", Array(std::move(ranges))}};
        if (multiple) {
            A checks;
            std::size_t first = 0;
            for (const auto& check : match.occurrenceChecks) {
                if (!check.reported || check.reported > match.byteHits.size() - first)
                    return Failure(ProjectError::Corrupt, "imageRuleOccurrenceCount");
                checks.push_back(Object({{"stringId", Text(match.byteHits[first].stringId)},
                    {"reported", Number(check.reported)}, {"workUsed", Number(check.workUsed)},
                    {"complete", Bool(check.reason.empty())},
                    {"reason", check.reason.empty() ? V{} : Text(check.reason)}}));
                extraHits += check.reported - 1;
                extraWork += check.workUsed;
                if (!check.reason.empty()) ++incompleteChecks;
                first += check.reported;
            }
            if (first != match.byteHits.size()) return Failure(ProjectError::Corrupt, "imageRuleOccurrenceGroups");
            row.emplace_back("occurrenceChecks", Array(std::move(checks)));
        }
        matches.push_back(V::makeObject(std::move(row)));
    }
    auto fields = *report.asObject();
    fields.emplace_back("sourceRuleAnalysis", ArchivedSourceRuleAnalysisDocument(analysis));
    if (usePairIndex) fields.emplace_back("sourceRuleIndex", ArchivedSourceRuleIndexDocument(analysis.pairIndex));
    Evidence::JsonObject overlap{
        {"profile", Text("ksword-image-rule-overlap-v1")}, {"memoryOrdinal", Number(ordinal)},
        {"memorySha256", Text(memory.sha256)}, {"sourceSha256", Text(analysis.sourceSha256)},
        {"scope", Text(multiple ? "bounded-occurrences-per-evaluated-string-in-true-rules" :
            "first-reported-hit-per-evaluated-string-in-true-rules")},
        {"comparison", Text("stable-sampled-bytes-vs-explicitly-selected-mapped-reference")},
        {"allOccurrencesEnumerated", Bool(false)}, {"historicalModuleFileBindingVerified", V{}},
        {"matches", Array(std::move(matches))}};
    if (multiple) {
        overlap.emplace_back("occurrenceLimitPerString", Number(occurrencesPerString));
        overlap.emplace_back("additionalOccurrenceLimit", Number(Rules::SourceOccurrenceBudget::MaxAdditionalHits));
        overlap.emplace_back("additionalOccurrences", Number(extraHits));
        overlap.emplace_back("occurrenceWorkLimit", Number(Rules::SourceOccurrenceBudget::MaxAdditionalWork));
        overlap.emplace_back("occurrenceWorkUsed", Number(extraWork));
        overlap.emplace_back("incompleteOccurrenceChecks", Number(incompleteChecks));
    }
    fields.emplace_back("sourceRuleOverlap", V::makeObject(std::move(overlap)));
    report = V::makeObject(std::move(fields));
    return {};
}

ProjectResult AppendReferenceRuleEvidence(const RuleReferences& references, const Rules::SourceRuleDatabase& rules,
    std::string_view projectId, std::string_view sampleId, bool useFilePairIndex, V& report, const std::atomic_bool* cancel)
{
    // ComparePages has already validated the allocation bases. Group only the
    // exact same archived ordinal in this sample, never files with similar names.
    struct Group {
        const FileArtifact* file = nullptr;
        A bases;
    };
    std::map<std::uint64_t, Group> groups;
    for (const auto& [base, reference] : references) {
        if (Canceled(cancel)) return Cancel();
        if (!reference.file || !reference.file->ordinal)
            return Failure(ProjectError::Corrupt, "imageRuleReferenceMissing");
        auto& group = groups[reference.file->ordinal];
        if (group.file && group.file != reference.file)
            return Failure(ProjectError::Corrupt, "imageRuleReferenceConflict");
        group.file = reference.file;
        group.bases.push_back(Number(base));
    }
    A files;
    files.reserve(groups.size());
    const auto canceled = [cancel] { return Canceled(cancel); };
    for (auto& [ordinal, group] : groups) {
        if (canceled()) return Cancel();
        // Use original archived content, including non-mapped data. The
        // normalized image and any selected memory bytes are different inputs.
        const auto analysis = AnalyzeArchivedSourceFile(*group.file, rules, canceled, ArchivedSourceRuleWorkLimit,
            useFilePairIndex);
        if (analysis.canceled || canceled()) return Cancel();
        if (!analysis.error.empty() && rules.error.empty())
            return Failure(ProjectError::LimitExceeded, "imageReferenceRuleResources", ERROR_NOT_ENOUGH_MEMORY);
        auto row = ArchivedSourceFileFields(*group.file, projectId, sampleId, analysis);
        row.emplace_back("fileOrdinal", Number(ordinal));
        row.emplace_back("allocationBases", Array(std::move(group.bases)));
        row.emplace_back("historicalModuleFileBindingVerified", V{});
        const auto& counts = analysis.requiresCompleteFile;
        row.emplace_back("requiresCompleteFile", Object({
            {"candidateRules", Number(counts.candidate)}, {"evaluatedRules", Number(counts.evaluated)},
            {"matchedRules", Number(counts.matched)}, {"notMatchedRules", Number(counts.notMatched)},
            {"unknownRules", Number(counts.candidate - counts.matched - counts.notMatched)},
            {"budgetRules", Number(counts.budget)}}));
        files.push_back(V::makeObject(std::move(row)));
    }
    if (canceled()) return Cancel();
    auto fields = *report.asObject();
    fields.emplace_back("referenceRuleAnalysis", Object({{"scope", Text("distinct-archived-reference-files")},
        {"distinctFiles", Number(groups.size())}, {"files", Array(std::move(files))}}));
    report = V::makeObject(std::move(fields));
    return {};
}

} // namespace

ProjectResult AnalyzeImageMemoryIntegrity(const ArchivedMemorySnapshot& memory,
    std::uint64_t memoryOrdinal, const std::vector<ImageMemoryReference>& references,
    V& out, const std::atomic_bool* cancel, ImageIntegrityOutput output)
{
    out = {};
    PageInventory inventory;
    const bool details = output != ImageIntegrityOutput::ArchiveIndex;
    if (const auto status = PreparePages(memory, memoryOrdinal, cancel, inventory, details); !status) return status;
    return ComparePages(memory, memoryOrdinal, references, inventory, out, cancel, details);
}

ProjectResult AnalyzeImageMemoryIntegrityDuring(const ArchivedMemorySnapshot& memory,
    std::uint64_t memoryOrdinal, const std::vector<ImageMemoryReference>& references,
    V& out, const std::atomic_bool* cancel, const std::function<void()>& capture,
    ImageAnalysisOverlap& timing, ImageIntegrityOutput output)
{
    using Clock = std::chrono::steady_clock;
    const auto micros = [](Clock::time_point start, Clock::time_point end) -> std::uint64_t {
        return end <= start ? 0 : std::chrono::duration_cast<std::chrono::microseconds>(end - start).count();
    };
    out = {};
    timing = {};
    if (!capture) return Failure(ProjectError::InvalidArgument, "imageIntegrityCapture");
    PageInventory inventory;
    const bool details = output != ImageIntegrityOutput::ArchiveIndex;
    Clock::time_point begin, end;
    const auto prepare = [&] {
        begin = Clock::now();
        auto status = PreparePages(memory, memoryOrdinal, cancel, inventory, details);
        end = Clock::now();
        return status;
    };
    // An async future joins even if the owner throws during capture.
    // No cursor, reference vector, project or process handle enters prepare.
    std::future<ProjectResult> pending;
    try {
        pending = std::async(std::launch::async, prepare);
    } catch (const std::system_error&) {
        // Resource pressure only changes scheduling. Capture still runs once.
    } catch (const std::bad_alloc&) {
    }
    timing.parallel = pending.valid();
    const auto captureBegin = Clock::now();
    capture();
    const auto captureEnd = Clock::now();
    timing.captureUs = micros(captureBegin, captureEnd);
    const auto status = pending.valid() ? pending.get() : prepare();
    timing.prepareUs = micros(begin, end);
    timing.overlapUs = micros((std::max)(begin, captureBegin), (std::min)(end, captureEnd));
    if (!status) return status;
    if (Canceled(cancel)) return Cancel();
    return ComparePages(memory, memoryOrdinal, references, inventory, out, cancel, details);
}

ProjectResult ReadImageMemoryIntegrity(const ProjectDocument& project,
    std::string_view sampleId, const ImageMemoryIntegrityRequest& request, V& out, const std::atomic_bool* cancel)
try {
    out = {};
    if (!project.Info()) return Failure(ProjectError::NotOpen, "project");
    if (!IsUuid(sampleId) || !request.memoryOrdinal)
        return Failure(ProjectError::InvalidArgument, "imageIntegrityRequest");
    if (request.usePairIndex && !request.sourceRules)
        return Failure(ProjectError::InvalidArgument, "imageRuleIndexRequiresSourceRules");
    if (request.referenceRules && (!request.sourceRules || request.references.empty()))
        return Failure(ProjectError::InvalidArgument, "imageReferenceRulesRequireFilesAndSourceRules");
    if (request.useFilePairIndex && !request.referenceRules)
        return Failure(ProjectError::InvalidArgument, "imageFileIndexRequiresReferenceRules");
    if (!request.occurrencesPerString || request.occurrencesPerString > Rules::SourceOccurrenceBudget::MaxPerString ||
        (request.occurrencesPerString > 1 && !request.sourceRules))
        return Failure(ProjectError::InvalidArgument, "imageRuleOccurrenceLimit");
    ArchivedMemorySnapshot memory;
    std::optional<std::uint64_t> previous = 0;
    for (std::uint64_t ordinal = 1;; ++ordinal) {
        if (Canceled(cancel)) return Cancel();
        if (const auto status = ReadMemorySnapshot(project, sampleId, ordinal, previous, memory); !status) return status;
        previous = memory.boundary.lastSequence;
        if (ordinal == request.memoryOrdinal) break; // no UINT64_MAX wrap
    }
    if (!memory.imageFollowIndex.isNull()) return Failure(ProjectError::Unsupported, "imageFollowIndexHasNoMemoryBytes");
    std::map<std::uint64_t, FileArtifact> files;
    std::set<std::uint64_t> bases;
    std::vector<ImageMemoryReference> references;
    for (const auto& reference : request.references) {
        if (Canceled(cancel)) return Cancel();
        if (!reference.allocationBase || !reference.fileOrdinal || !bases.insert(reference.allocationBase).second)
            return Failure(ProjectError::InvalidArgument, "imageIntegrityReferenceRequest");
        auto found = files.find(reference.fileOrdinal);
        if (found == files.end()) {
            FileArtifact file;
            const auto status = request.referenceRules
                ? ReadArchivedSourceFile(project, sampleId, reference.fileOrdinal, file, [cancel] { return Canceled(cancel); })
                : ReadFileArtifact(project, sampleId, reference.fileOrdinal, file);
            if (!status) return request.referenceRules && Canceled(cancel) ? Cancel() : status;
            found = files.emplace(reference.fileOrdinal, std::move(file)).first;
        }
        references.push_back({reference.allocationBase, &found->second});
    }
    if (!request.sourceRules)
        return AnalyzeImageMemoryIntegrity(memory, request.memoryOrdinal, references, out, cancel);
    PageInventory inventory;
    RuleReferences index;
    V draft;
    if (const auto status = PreparePages(memory, request.memoryOrdinal, cancel, inventory, true); !status) return status;
    if (const auto status = ComparePages(memory, request.memoryOrdinal, references, inventory, draft, cancel, true, &index);
        !status) return status;
    if (const auto status = AppendRuleEvidence(memory, request.memoryOrdinal, inventory, index, *request.sourceRules,
        request.occurrencesPerString, request.usePairIndex, draft, cancel); !status) return status;
    if (request.referenceRules) {
        if (index.size() != request.references.size()) return Failure(ProjectError::Corrupt, "imageRuleReferenceCount");
        if (const auto status = AppendReferenceRuleEvidence(index, *request.sourceRules,
            project.Info()->projectId, sampleId, request.useFilePairIndex, draft, cancel); !status) return status;
    }
    out = std::move(draft);
    return {};
}
catch (const std::bad_alloc&) {
    out = {}; return Failure(ProjectError::LimitExceeded, "imageIntegrityReadResources", ERROR_NOT_ENOUGH_MEMORY);
}
catch (const std::length_error&) {
    out = {}; return Failure(ProjectError::LimitExceeded, "imageIntegrityReadCapacity", ERROR_NOT_ENOUGH_MEMORY);
}
} // namespace Ksword::BehaviorAnalysis::Detection
