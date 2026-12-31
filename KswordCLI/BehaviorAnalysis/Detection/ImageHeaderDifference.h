#pragma once

#include "../../../shared/evidence/PeImageMap.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include <functional>

namespace Ksword::BehaviorAnalysis::Detection {

// The caller supplies ONLY bytes already admitted by the strict reader and the
// scanner's stable/sampled-page checks. No target access or reference parsing.
using ImageHeaderByteReader = std::function<bool(std::uint32_t rva, std::uint32_t length, std::string& out)>;

// Field coordinates come exclusively from the selected, validated reference
// map. A damaged observed e_lfanew/magic/section count cannot relocate this
// explanation. Values describe independent non-atomic archived observations;
// they neither authenticate the original loaded file nor classify intent.
Evidence::JsonValue ExplainImageHeaderDifference(const Evidence::PeImageMap& reference,
    std::uint32_t changedRva, std::uint32_t changedLength, const ImageHeaderByteReader& read);

} // namespace Ksword::BehaviorAnalysis::Detection
