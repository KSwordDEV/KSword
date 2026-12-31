#include "NativeImageStoreEvidence.h"
#include "NativeImageWriteDecoder.h"
#include "../Memory/PassiveDirtyMemory.h"

#include <algorithm>

namespace ks::cli::behavior_analysis::control {
namespace {
using Gap = NativeImageStoreGap;
constexpr std::uint64_t UserEnd = 0x0000800000000000ULL;
constexpr std::uint64_t PageBytes = 4096;
bool Range(NativeMappingSpan range) noexcept
{
    return range.base && range.base < UserEnd && range.bytes && range.bytes <= UserEnd - range.base;
}
bool Contains(NativeMappingSpan outer, NativeMappingSpan inner) noexcept
{
    return Range(outer) && Range(inner) && inner.base >= outer.base &&
        inner.base - outer.base < outer.bytes && inner.bytes <= outer.bytes - (inner.base - outer.base);
}
void GapOnce(NativeImageStoreAnalysis& out, Gap gap)
{
    if (std::find(out.gaps.begin(), out.gaps.end(), gap) == out.gaps.end()) out.gaps.push_back(gap);
}
bool Layout(const NativeImageWriteLayout& layout, NativeMappingSpan range) noexcept
{
    if ((layout.revision != 1 && layout.revision != 2) || layout.error || !layout.writeEventSerial ||
        (layout.revision == 2 && (!layout.loadEventSerial || layout.layoutEventSerial < layout.loadEventSerial ||
            layout.layoutEventSerial > layout.writeEventSerial)) ||
        layout.header.machine != IMAGE_FILE_MACHINE_AMD64 || !layout.header.sizeOfHeaders ||
        layout.header.sizeOfHeaders > layout.header.sizeOfImage ||
        layout.header.sectionCount != layout.sections.size() || layout.sections.empty() ||
        !Contains({layout.allocationBase, layout.header.sizeOfImage}, range)) return false;
    for (const auto& s : layout.sections)
        if (!s.effectiveVirtualSize || s.virtualAddress < layout.header.sizeOfHeaders ||
            s.virtualAddress >= layout.header.sizeOfImage ||
            s.effectiveVirtualSize > layout.header.sizeOfImage - s.virtualAddress) return false;
    return true;
}
void Cut(std::vector<std::uint64_t>& cuts, NativeMappingSpan operand, NativeMappingSpan other)
{
    const auto first = (std::max)(operand.base, other.base);
    const auto end = (std::min)(operand.base + operand.bytes, other.base + other.bytes);
    if (first < end) { cuts.push_back(first); cuts.push_back(end); }
}
bool Protection(const NativeImageWriteObservation& write) noexcept
{
    if (!write.protection) return false;
    const auto& p = *write.protection;
    return !p.invalidated && p.sequence == write.sequence && p.writeEventSerial && p.pid &&
        p.tid == write.tid && p.threadCreation == write.threadCreation &&
        p.writeAddress == write.writeAddress && p.writeBytes == write.before.size() &&
        p.pageCount && p.pageCount <= p.pages.size() &&
        (!write.layout || p.writeEventSerial == write.layout->writeEventSerial);
}
} // namespace

NativeImageStoreAnalysis AnalyzeNativeImageStoreValues(const NativeImageWriteObservation& write) noexcept
{
    NativeImageStoreAnalysis out;
    try {
        if (!write.sequence || !write.tid || !write.threadCreation || !write.instructionAddress ||
            !write.advanceSupported || write.decodeError || !NativeImageWriteWidth(write.before.size()) ||
            !Range({write.writeAddress, write.before.size()}) || write.faultAddress < write.writeAddress ||
            write.faultAddress - write.writeAddress >= write.before.size()) {
            GapOnce(out, Gap::SourceUnavailable); return out;
        }
        if (!write.completed || write.after.size() != write.before.size()) {
            GapOnce(out, Gap::CompletionUnproven); return out;
        }
        out.completedStoreObserved = true;
        out.range = {write.writeAddress, write.before.size()};
        out.before = write.before; out.after = write.after;
        for (std::size_t i = 0; i < write.before.size(); ++i)
            if (write.before[i] != write.after[i]) out.changes.push_back({i, write.before[i], write.after[i]});
        const bool layoutKnown = write.layout && Layout(*write.layout, out.range);
        if (!layoutKnown) GapOnce(out, write.layout ? Gap::LayoutInvalid : Gap::LayoutUnavailable);
        if (write.layout && write.layout->allocationBase) out.observedAllocationBase = write.layout->allocationBase;
        const bool protectionKnown = Protection(write);
        GapOnce(out, Gap::ImageInstanceUnavailable);
        GapOnce(out, Gap::ContentVersionUnavailable);
        std::vector<std::uint64_t> cuts{out.range.base, out.range.base + out.range.bytes};
        if (layoutKnown) {
            const auto& layout = *write.layout;
            Cut(cuts, out.range, {layout.allocationBase, layout.header.sizeOfHeaders});
            for (const auto& section : layout.sections)
                Cut(cuts, out.range, {layout.allocationBase + section.virtualAddress, section.effectiveVirtualSize});
        }
        if (protectionKnown)
            for (std::size_t p = 0; p < write.protection->pageCount; ++p)
                if (Range({write.protection->pages[p].address, PageBytes}))
                    Cut(cuts, out.range, {write.protection->pages[p].address, PageBytes});
        std::sort(cuts.begin(), cuts.end()); cuts.erase(std::unique(cuts.begin(), cuts.end()), cuts.end());
        for (std::size_t i = 1; i < cuts.size(); ++i) {
            NativeImageStoreIntersection part;
            part.range = {cuts[i - 1], cuts[i] - cuts[i - 1]};
            if (layoutKnown) {
                const auto& layout = *write.layout;
                part.area = Contains({layout.allocationBase, layout.header.sizeOfHeaders}, part.range) ?
                    NativeImageStoreArea::Headers : NativeImageStoreArea::ImageGap;
                for (std::size_t s = 0; s < layout.sections.size(); ++s) {
                    const auto& section = layout.sections[s];
                    if (!Contains({layout.allocationBase + section.virtualAddress, section.effectiveVirtualSize}, part.range)) continue;
                    if (part.sectionIndex) { part.area = NativeImageStoreArea::Ambiguous; break; }
                    part.area = NativeImageStoreArea::Section; part.sectionIndex = s;
                    part.sectionName = section.name; part.sectionCharacteristics = section.characteristics;
                    part.sectionExecutable = (section.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
                    part.sectionWritable = (section.characteristics & IMAGE_SCN_MEM_WRITE) != 0;
                }
                if (part.area == NativeImageStoreArea::Ambiguous) {
                    part.sectionIndex.reset(); part.sectionName.clear(); part.sectionCharacteristics.reset();
                    part.sectionExecutable.reset(); part.sectionWritable.reset(); GapOnce(out, Gap::SectionAmbiguous);
                }
            }
            bool conflict = false;
            if (protectionKnown) for (std::size_t p = 0; p < write.protection->pageCount; ++p) {
                const auto& page = write.protection->pages[p];
                const auto& rearm = page.rearm;
                if (page.memoryType != MEM_IMAGE || !page.allocationBase || page.address % PageBytes ||
                    !Contains({page.address, PageBytes}, part.range) ||
                    (out.observedAllocationBase && page.allocationBase != *out.observedAllocationBase) ||
                    !rearm.attempted || !rearm.verified || rearm.error || rearm.queryError ||
                    !rearm.observedAfter) continue;
                if (part.observedRearmedProtection) { conflict = true; continue; }
                part.observedRearmedProtection = *rearm.observedAfter;
                if (page.mappingGeneration) part.ownerLocalMappingGeneration = page.mappingGeneration;
                if (!out.observedAllocationBase) out.observedAllocationBase = page.allocationBase;
            }
            if (conflict) {
                part.observedRearmedProtection.reset(); part.ownerLocalMappingGeneration.reset();
                GapOnce(out, Gap::PermissionsConflict);
            } else if (!part.observedRearmedProtection) GapOnce(out, Gap::PermissionsUnavailable);
            const auto offset = static_cast<std::size_t>(part.range.base - out.range.base);
            const auto count = static_cast<std::size_t>(part.range.bytes);
            part.before.assign(write.before.begin() + offset, write.before.begin() + offset + count);
            part.after.assign(write.after.begin() + offset, write.after.begin() + offset + count);
            const auto difference = memory::CompareContentBytes(part.before, part.after, {part.range.base, part.range.bytes});
            for (const auto& changed : difference.ranges)
                out.changedRanges.push_back({{changed.base, changed.length}, part.area, part.sectionIndex, part.sectionExecutable});
            if (part.area == NativeImageStoreArea::Section && part.sectionExecutable.has_value()) {
                if (*part.sectionExecutable) out.changedExecutableSectionBytes += difference.changedBytes;
                else out.changedNonExecutableSectionBytes += difference.changedBytes;
            } else if (part.area == NativeImageStoreArea::Headers) out.changedHeaderBytes += difference.changedBytes;
            else out.changedUnclassifiedBytes += difference.changedBytes;
            out.intersections.push_back(std::move(part));
        }
    } catch (...) {
        out = {};
        try { out.gaps.push_back(Gap::ResourceFailure); } catch (...) {}
    }
    return out;
}

const char* NativeImageStoreGapName(Gap value) noexcept
{
    switch (value) {
    case Gap::SourceUnavailable: return "source-unavailable";
    case Gap::IdentityMismatch: return "identity-mismatch";
    case Gap::CompletionUnproven: return "completion-unproven";
    case Gap::LayoutUnavailable: return "layout-unavailable";
    case Gap::LayoutInvalid: return "layout-invalid";
    case Gap::SectionAmbiguous: return "section-ambiguous";
    case Gap::PermissionsUnavailable: return "permissions-unavailable";
    case Gap::PermissionsConflict: return "permissions-conflict";
    case Gap::ImageInstanceUnavailable: return "image-instance-unavailable";
    case Gap::ContentVersionUnavailable: return "content-version-unavailable";
    case Gap::ResourceFailure: return "resource-failure";
    }
    return "source-unavailable";
}
const char* NativeImageStoreAreaName(NativeImageStoreArea value) noexcept
{
    switch (value) {
    case NativeImageStoreArea::Unknown: return "unknown";
    case NativeImageStoreArea::Headers: return "headers";
    case NativeImageStoreArea::Section: return "section";
    case NativeImageStoreArea::ImageGap: return "image-gap";
    case NativeImageStoreArea::Ambiguous: return "ambiguous";
    }
    return "unknown";
}
} // namespace ks::cli::behavior_analysis::control
