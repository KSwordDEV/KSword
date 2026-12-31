#pragma once
#include "EvidenceJson.h"
#include "../../KswordCLI/BehaviorAnalysis/Control/NativeStackXmmFacts.h"
#include <optional>

namespace Ksword::Evidence {
// Exact versioned shape. Unknown registers are null, complete values are 32 hex chars.
JsonValue NativeStackXmmDocument(const ks::cli::behavior_analysis::control::NativeStackXmmFacts& facts);
ks::cli::behavior_analysis::control::NativeStackXmmFacts ReadNativeStackXmmDocument(const JsonValue& document);
} // namespace Ksword::Evidence
