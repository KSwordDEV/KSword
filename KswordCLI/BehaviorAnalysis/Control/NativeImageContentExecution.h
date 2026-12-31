#pragma once

#include "NativeImageStoreEvidence.h"
#include <algorithm>

namespace ks::cli::behavior_analysis::control {

inline bool ValidNativeImageExecutionEnd(const NativeImageExecutionEnd& end) noexcept
{
    if (!end.eventSerial || end.endedTick < end.startedTick || end.advances > 64 ||
        unsigned(end.writeProtectionRestored) + unsigned(end.endedByCleanup) + unsigned(end.endedByProcessExit) != 1 ||
        end.pages.empty() || end.endedByProcessExit != (end.reason == "process-exited")) return false;
    if (end.reason == "advance-budget") { if (end.advances != 64) return false; }
    else if (end.reason == "elapsed-budget") { if (end.endedTick - end.startedTick < 50) return false; }
    else if (end.reason == "sources-exhausted") { if (!end.sources.empty()) return false; }
    else if (end.reason == "process-exited") { if (!end.endedByProcessExit) return false; }
    else if (end.reason != "execution-interrupted" && end.reason != "execution-to-write") return false;
    for (std::size_t i = 0; i < end.sources.size(); ++i) {
        const auto& source = end.sources[i];
        if (!source.sequence || !source.completedEvent || source.completedEvent > end.eventSerial ||
            !source.range.base || !source.range.bytes || source.range.bytes > 64 ||
            source.range.base >= 0x0000800000000000ULL || source.range.bytes > 0x0000800000000000ULL - source.range.base ||
            !source.allocationBase || source.allocationBase > source.range.base || !source.mappingGeneration ||
            source.contentVersion < 2) return false;
        for (std::size_t j = 0; j < i; ++j) if (end.sources[j].sequence == source.sequence) return false;
    }
    for (std::size_t i = 0; i < end.pages.size(); ++i) {
        const auto& page = end.pages[i];
        DWORD nx = 0, readonlyProtection = 0;
        if (!page.address || page.address % 4096 || page.address >= 0x0000800000000000ULL ||
            !page.allocationBase || page.allocationBase > page.address || !page.mappingGeneration ||
            !NativeImageExecutionNxProtection(MEM_IMAGE, page.removeWriteProtection, nx) ||
            (page.removeWriteProtection != PAGE_EXECUTE && page.removeWriteProtection != PAGE_EXECUTE_READ) ||
            (page.beforeProtection != nx && page.beforeProtection != page.removeWriteProtection &&
                !((end.endedByCleanup || end.endedByProcessExit) &&
                    NativeImageWriteReadonlyProtection(page.beforeProtection, readonlyProtection) &&
                    readonlyProtection == page.removeWriteProtection))) return false;
        for (std::size_t j = 0; j < i; ++j) if (end.pages[j].address == page.address) return false;
    }
    return true;
}

// Recompute from actual changed bytes and the original PE section snapshot.
// Mere membership in an executable page does not qualify an instruction.
inline std::vector<NativeMappingSpan> NativeImageContentIntersections(
    const NativeImageWriteObservation& write, std::uint64_t instruction, std::size_t bytes)
{
    std::vector<NativeMappingSpan> result;
    if (!write.completed || !write.rangeContent || !write.layout || !bytes || bytes > 15 ||
        bytes > UINT64_MAX - instruction) return result;
    const auto analysis = AnalyzeNativeImageStoreValues(write);
    for (const auto& changed : analysis.changedRanges) {
        if (changed.area != NativeImageStoreArea::Section || changed.sectionExecutable != true) continue;
        const auto begin = (std::max)(instruction, changed.range.base);
        const auto end = (std::min)(instruction + bytes, changed.range.base + changed.range.bytes);
        if (begin < end) result.push_back({begin, end - begin});
    }
    return result;
}

inline bool NativeImageContentExecutionMatches(const NativeImageContentExecution& execution)
{
    const auto& source = execution.sourceWrite;
    if (!source.completed || !source.advanceSupported || !source.rangeContent || !source.layout ||
        !source.sequence || !source.rangeContent->mappingGeneration || !source.rangeContent->allocationBase ||
        source.before.empty() || source.before.size() > 64 || source.before.size() != source.after.size() ||
        source.rangeContent->range.base != source.writeAddress || source.rangeContent->range.bytes != source.after.size() ||
        source.before == source.after || execution.operandReadback != source.after ||
        source.layout->allocationBase != source.rangeContent->allocationBase ||
        !source.protection || !NativeImageWriteProtectionSpanMatches(*source.protection, true) || source.decodeError ||
        !source.tid || !source.threadCreation || !source.instructionAddress ||
        source.protection->sequence != source.sequence || source.protection->tid != source.tid ||
        source.protection->threadCreation != source.threadCreation ||
        source.protection->writeAddress != source.writeAddress || source.protection->writeBytes != source.after.size() ||
        source.protection->writeEventSerial != source.layout->writeEventSerial ||
        !execution.writeCompletedEventSerial || source.layout->writeEventSerial >= execution.writeCompletedEventSerial ||
        execution.writeCompletedEventSerial >= execution.faultEventSerial ||
        execution.faultEventSerial >= execution.completedEventSerial || !execution.nextInstructionAddress ||
        !execution.tid || !execution.threadCreation || execution.instructionBytes.empty() ||
        execution.instructionBytes.size() > 15) return false;
    for (std::size_t i = 0; i < source.protection->pageCount; ++i) {
        const auto& page = source.protection->pages[i];
        if (page.mappingGeneration != source.rangeContent->mappingGeneration ||
            page.allocationBase != source.rangeContent->allocationBase) return false;
    }
    const auto expected = NativeImageContentIntersections(source, execution.instructionAddress, execution.instructionBytes.size());
    if (expected.empty() || expected.size() != execution.changedIntersections.size()) return false;
    for (std::size_t i = 0; i < expected.size(); ++i) {
        if (expected[i].base != execution.changedIntersections[i].base ||
            expected[i].bytes != execution.changedIntersections[i].bytes) return false;
        for (std::uint64_t offset = 0; offset < expected[i].bytes; ++offset) {
            const auto address = expected[i].base + offset;
            if (execution.instructionBytes[static_cast<std::size_t>(address - execution.instructionAddress)] !=
                source.after[static_cast<std::size_t>(address - source.writeAddress)]) return false;
        }
    }
    return true;
}

} // namespace ks::cli::behavior_analysis::control
