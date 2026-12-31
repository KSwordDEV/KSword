#pragma once

#include "../../../shared/evidence/PeImageMap.h"
#include <set>

namespace ks::cli::behavior_analysis::control {

// Revision 1 reads the current mapped headers at the write stop. Revision 2 retains
// an earlier layout under the observed load coordinates. Neither is a disk baseline,
// an OS image-instance certificate or an atomic content version; errors publish no sections.
struct NativeImageWriteLayout {
    unsigned revision = 1;
    std::uint64_t writeEventSerial = 0;
    std::uint64_t allocationBase = 0;
    std::uint32_t error = 0;
    // Revision 2 retains layout read under the original observed load identity.
    // writeEventSerial remains this write; these coordinates describe the earlier read.
    std::uint64_t loadEventSerial = 0;
    std::uint64_t layoutEventSerial = 0;
    Ksword::Evidence::PeHeaderFacts header;
    std::vector<Ksword::Evidence::SectionMap> sections;
};

struct NativeImageCodeSelection {
    NativeImageWriteLayout layout;
    std::set<std::uint64_t> executablePages;

    void ObserveProtection(std::uint64_t page, std::uint32_t protection) {
        const auto access = protection & 0xff;
        if (!(protection & 0x100) && (access == 0x10 || access == 0x20 || access == 0x40 || access == 0x80))
            executablePages.insert(page);
    }
    bool CodePage(std::uint64_t page) const noexcept {
        if (page < layout.allocationBase) return false;
        if (executablePages.contains(page)) return true;
        const auto rva = page - layout.allocationBase;
        for (const auto& section : layout.sections)
            if ((section.characteristics & 0x20000000u) && rva < std::uint64_t{section.virtualAddress} +
                section.effectiveVirtualSize && section.virtualAddress < rva + 4096) return true;
        return false;
    }
    bool SharedWritablePage(std::uint64_t page) const noexcept {
        if (page < layout.allocationBase) return false;
        const auto rva = page - layout.allocationBase;
        for (const auto& section : layout.sections)
            if ((section.characteristics & 0x90000000u) == 0x90000000u &&
                rva < std::uint64_t{section.virtualAddress} + section.effectiveVirtualSize &&
                section.virtualAddress < rva + 4096) return true;
        return false;
    }
};

} // namespace ks::cli::behavior_analysis::control
