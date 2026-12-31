#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <array>
#include <cstdint>
#include <optional>

namespace ks::cli::behavior_analysis::control {

// Raw values from this frozen event's VirtualQueryEx/PE32 reads. imageBytes is
// zero for the private stack allocation; no filename supplies mapping identity.
struct NativeWow64ProbeMapping {
    std::uint64_t allocationBase = 0, imageBytes = 0;
    std::uint64_t regionBase = 0, regionBytes = 0;
    std::uint32_t state = 0, type = 0, protect = 0;
};

// Actual bytes for the one supported established-EBP prefix immediately before
// the interrupted probe CALL. metadata is a copied real FPO_DATA table value;
// it is not fabricated to make DbgHelp accept an unfinished prolog.
struct NativeWow64ProbeProlog {
    std::array<std::uint8_t, 13> prefixCode{};
    std::array<std::uint8_t, 16> metadata{};
    std::array<std::uint8_t, 8> frameBytes{};
    NativeWow64ProbeMapping codeMapping, stackMapping, returnMapping;
};

// One initial edge only, independent of FPO metadata. These are actual target
// bytes, not a synthetic frame table or a claim that the CALL really executed.
struct NativeWow64StackProbe {
    std::uint64_t helperAddress = 0, callAddress = 0, stackAddress = 0;
    std::array<std::uint8_t, 43> helperCode{};
    std::array<std::uint8_t, 5> callCode{};
    std::array<std::uint8_t, 8> stackBytes{};
    NativeWow64ProbeMapping helperMapping, callMapping, returnMapping, stackMapping;
    std::optional<NativeWow64ProbeProlog> callerProlog;
};

// This exact i386 probe helper saves ECX, probes downward in 4 KiB steps, then
// relocates the return slot on normal completion. Only the faulting TEST stage
// below is supported. No symbol, image hash or fixed RVA grants this contract.
inline constexpr std::array<std::uint8_t, 43> NativeWow64ProbeCode{
    0x51,0x8d,0x4c,0x24,0x04,0x2b,0xc8,0x1b,0xc0,0xf7,0xd0,0x23,0xc8,
    0x8b,0xc4,0x25,0x00,0xf0,0xff,0xff,0x3b,0xc8,0x72,0x0a,0x8b,0xc1,
    0x59,0x94,0x8b,0x00,0x89,0x04,0x24,0xc3,0x2d,0x00,0x10,0x00,0x00,
    0x85,0x00,0xeb,0xe9
};
inline constexpr std::uint64_t NativeWow64ProbeTestOffset = 39;
inline constexpr std::uint64_t NativeWow64ProbeReadBytes = 43 + 5 + 8;
inline constexpr std::uint64_t NativeWow64ProbePrologCodeBytes = 13;

inline std::uint32_t NativeWow64ProbeDword(const std::uint8_t* p) noexcept
{
    return std::uint32_t(p[0]) | (std::uint32_t(p[1]) << 8) |
        (std::uint32_t(p[2]) << 16) | (std::uint32_t(p[3]) << 24);
}
inline bool NativeWow64ProbeMappingValid(const NativeWow64ProbeMapping& m,
    std::uint64_t address, std::uint64_t bytes, bool image) noexcept
{
    constexpr std::uint64_t limit = 0x100000000ULL;
    if (!address || !bytes || address >= limit || bytes > limit - address ||
        !m.allocationBase || m.allocationBase >= limit || !m.regionBytes ||
        m.regionBase < m.allocationBase || m.regionBase >= limit ||
        m.regionBytes > limit - m.regionBase || address < m.regionBase ||
        address - m.regionBase >= m.regionBytes || bytes > m.regionBytes - (address - m.regionBase) ||
        m.state != MEM_COMMIT || m.type != static_cast<std::uint32_t>(image ? MEM_IMAGE : MEM_PRIVATE) ||
        (m.protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
    const auto access = m.protect & 0xffu;
    if (access != PAGE_READONLY && access != PAGE_READWRITE && access != PAGE_WRITECOPY &&
        access != PAGE_EXECUTE && access != PAGE_EXECUTE_READ && access != PAGE_EXECUTE_READWRITE &&
        access != PAGE_EXECUTE_WRITECOPY) return false;
    if (!image) return !m.imageBytes;
    return m.imageBytes && m.imageBytes <= limit - m.allocationBase &&
        address >= m.allocationBase && address - m.allocationBase < m.imageBytes &&
        bytes <= m.imageBytes - (address - m.allocationBase) &&
        (access == PAGE_EXECUTE || access == PAGE_EXECUTE_READ ||
            access == PAGE_EXECUTE_READWRITE || access == PAGE_EXECUTE_WRITECOPY);
}
inline bool NativeWow64ProbeRegistersValid(std::uint64_t sp,
    std::uint64_t probe, std::uint64_t target) noexcept
{
    // At TEST, SUB EAX,1000h has run after the preceding unsigned JB. ESP still
    // includes exactly the helper's PUSH ECX. Do not simulate a completed probe.
    return sp && sp <= UINT32_MAX - 8 && probe && probe <= UINT32_MAX - 0x1000 &&
        !(probe & 0xfff) && probe + 0x1000 <= (sp & ~std::uint64_t{0xfff}) &&
        target <= sp + 4 && target < probe + 0x1000;
}
inline bool NativeWow64StackProbeValid(const NativeWow64StackProbe& p,
    std::uint64_t pc, std::uint64_t sp, std::uint64_t probe, std::uint64_t target,
    std::uint64_t lower, std::uint64_t upper, std::uint64_t allocation) noexcept
{
    if (pc < NativeWow64ProbeTestOffset || p.helperAddress != pc - NativeWow64ProbeTestOffset ||
        p.helperCode != NativeWow64ProbeCode || p.stackAddress != sp ||
        !NativeWow64ProbeRegistersValid(sp, probe, target) || !lower || lower >= upper ||
        upper > UINT32_MAX || sp < lower || sp >= upper || 8 >= upper - sp ||
        p.stackMapping.allocationBase != allocation ||
        !NativeWow64ProbeMappingValid(p.helperMapping, p.helperAddress, p.helperCode.size(), true) ||
        !NativeWow64ProbeMappingValid(p.callMapping, p.callAddress, p.callCode.size(), true) ||
        !NativeWow64ProbeMappingValid(p.stackMapping, sp, p.stackBytes.size(), false)) return false;
    const auto caller = NativeWow64ProbeDword(p.stackBytes.data() + 4);
    if (caller < 5 || p.callAddress != caller - 5 || p.callCode[0] != 0xe8) return false;
    // The return PC can start the next executable region. Its own queried
    // mapping is evidence, even though no target byte is read at that address.
    if (!NativeWow64ProbeMappingValid(p.returnMapping, caller, 1, true) ||
        p.returnMapping.allocationBase != p.callMapping.allocationBase ||
        p.returnMapping.imageBytes != p.callMapping.imageBytes) return false;
    if (p.helperMapping.allocationBase == p.callMapping.allocationBase &&
        p.helperMapping.imageBytes != p.callMapping.imageBytes) return false;
    const auto raw = NativeWow64ProbeDword(p.callCode.data() + 1);
    const auto displacement = raw <= INT32_MAX ? std::int64_t(raw) : std::int64_t(raw) - 0x100000000LL;
    const auto destination = std::int64_t(caller) + displacement;
    return destination > 0 && destination <= UINT32_MAX &&
        std::uint64_t(destination) == p.helperAddress;
}

inline bool NativeWow64ProbePrologValid(const NativeWow64StackProbe& probe,
    const NativeWow64ProbeProlog& p, std::uint64_t function, std::uint64_t functionBytes,
    std::uint64_t prologBytes, std::uint64_t frame, std::uint64_t savedFrame, std::uint64_t caller,
    std::uint64_t originalTarget, std::uint64_t lower, std::uint64_t upper,
    std::uint64_t allocation) noexcept
{
    const auto inputPc = NativeWow64ProbeDword(probe.stackBytes.data() + 4);
    if (probe.stackAddress > UINT32_MAX - 8 || !function || function > UINT32_MAX - p.prefixCode.size() || !functionBytes ||
        functionBytes > 0x100000000ULL - function || prologBytes <= p.prefixCode.size() ||
        prologBytes > functionBytes || inputPc != function + p.prefixCode.size() ||
        probe.callAddress != function + 8 || frame != probe.stackAddress + 8 ||
        (frame & 3) || frame > UINT32_MAX - 24 || !lower || lower >= upper || upper > UINT32_MAX ||
        frame < lower || frame >= upper || 8 >= upper - frame || !savedFrame ||
        savedFrame > UINT32_MAX || savedFrame <= frame || (savedFrame & 3) || savedFrame >= upper ||
        NativeWow64ProbeDword(p.frameBytes.data()) != savedFrame ||
        NativeWow64ProbeDword(p.frameBytes.data() + 4) != caller || !caller || caller > UINT32_MAX ||
        p.prefixCode[0] != 0x55 || p.prefixCode[1] != 0x8b || p.prefixCode[2] != 0xec ||
        p.prefixCode[3] != 0xb8 ||
        !NativeWow64ProbeMappingValid(p.codeMapping, function, p.prefixCode.size(), true) ||
        p.codeMapping.allocationBase != probe.callMapping.allocationBase ||
        p.codeMapping.imageBytes != probe.callMapping.imageBytes ||
        !NativeWow64ProbeMappingValid(p.stackMapping, frame, p.frameBytes.size(), false) ||
        p.stackMapping.allocationBase != allocation ||
        !NativeWow64ProbeMappingValid(p.returnMapping, caller, 1, true)) return false;
    for (std::size_t i = 0; i < probe.callCode.size(); ++i)
        if (p.prefixCode[8 + i] != probe.callCode[i]) return false;
    const auto requested = NativeWow64ProbeDword(p.prefixCode.data() + 4);
    const auto entrySp = probe.stackAddress + 4;
    const auto target = entrySp >= requested ? entrySp - requested : 0;
    // Real FPO_DATA layout: three DWORDs, parameter WORD, prolog BYTE, flags
    // BYTE (SEH bit 3, reserved bit 5, frame kind bits 6..7). The NONFPO value
    // is 3. This merely checks the copied table; the code establishes this stage.
    return requested && target == originalTarget &&
        function >= p.codeMapping.allocationBase &&
        function - p.codeMapping.allocationBase < p.codeMapping.imageBytes &&
        functionBytes <= p.codeMapping.imageBytes - (function - p.codeMapping.allocationBase) &&
        NativeWow64ProbeDword(p.metadata.data()) == function - p.codeMapping.allocationBase &&
        NativeWow64ProbeDword(p.metadata.data() + 4) == functionBytes && p.metadata[14] == prologBytes &&
        !(p.metadata[15] & (0x08u | 0x20u)) && (p.metadata[15] >> 6) == 3;
}

} // namespace ks::cli::behavior_analysis::control
