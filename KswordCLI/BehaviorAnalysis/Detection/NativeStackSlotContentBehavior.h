#pragma once

// Install in KswordCLI/BehaviorAnalysis/Detection/. No ledger or target access.
#include "../Control/NativeStackSlotObservation.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <optional>
#include <string>

namespace Ksword::BehaviorAnalysis::Detection {
struct StackBehaviorEvidence;
struct StackBehaviorAnalysis;
struct StackBehaviorRuleDatabase;

// Borrows one immutable ORIGINAL observation, never a second CALL/frame ledger.
// A missing index is an observation-level failure/empty-ledger diagnostic row.
struct StackSlotContentEvidence {
    std::shared_ptr<const ks::cli::behavior_analysis::control::NativeStackSlotObservation> observation;
    std::optional<std::size_t> index;
    ks::cli::behavior_analysis::control::NativeStackGap factGap = ks::cli::behavior_analysis::control::NativeStackGap::IncompleteCapture;
    ks::cli::behavior_analysis::control::NativeEventKey dispatchEvent, postEvent;
    bool sourceBound = false, bytesComparable = false;
    std::string before, after; // Complete endpoint bytes only; predicate views borrow these strings.
};

void AnalyzeNativeStackSlotContent(const StackBehaviorEvidence& evidence, StackBehaviorAnalysis& analysis);
Evidence::JsonValue NativeStackSlotContentBehaviorDocument(const StackSlotContentEvidence& evidence,
    const StackBehaviorAnalysis& analysis);
// All rows, in original ledger order. Allocation/capacity failures propagate to
// the original transaction boundary; never publish a successful truncated prefix.
void AppendNativeStackSlotContentBehaviors(
    const ks::cli::behavior_analysis::control::OwnerIdentity& owner,
    const ks::cli::behavior_analysis::control::NativeEventKey& event,
    const ks::cli::behavior_analysis::control::NativeStackFactResult& facts,
    const StackBehaviorRuleDatabase* database, std::size_t workLimit, Evidence::JsonArray& documents);
} // namespace Ksword::BehaviorAnalysis::Detection
