#pragma once
#include "NativeStep.h"
#include <array>
#include <cstdint>

namespace ks::cli::behavior_analysis::control {
// Independent snapshot-field version, not an ISA/decoder revision.
inline constexpr unsigned NativeStackXmmSnapshotVersion = 1;
enum class NativeStackXmmArchitecture { Unknown, Amd64, Wow64 };
using NativeStackXmmValue = std::array<std::uint8_t, 16>;
struct NativeStackXmmFacts {
    unsigned version = NativeStackXmmSnapshotVersion;
    NativeEventKey event;
    NativeStackXmmArchitecture architecture = NativeStackXmmArchitecture::Unknown;
    std::uint32_t contextFlags = 0; // Actual returned CONTEXT flags, not requested flags.
    std::uint32_t validMask = 0; // Unobserved registers serialize as null, never zero values.
    std::array<NativeStackXmmValue, 16> registers{};
    bool operator==(const NativeStackXmmFacts&) const = default;
};
// No OS call. Unknown/missing state cannot acquire vector-result qualification.
inline bool NativeStackXmmComplete(const NativeStackXmmFacts& facts, const NativeEventKey& event) noexcept
{
    return facts.version == NativeStackXmmSnapshotVersion && facts.event == event &&
        facts.architecture == NativeStackXmmArchitecture::Amd64 && facts.validMask == 0xffff &&
        (facts.contextFlags & 0x00100008u) == 0x00100008u;
}
} // namespace ks::cli::behavior_analysis::control
