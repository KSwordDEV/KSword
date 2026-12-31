#pragma once

#include "../Rules/RuleExpression.h"
#include "../Project/ProjectStorage.h"

#include <span>
#include <string>
#include <vector>

namespace Ksword::BehaviorAnalysis::Detection {

inline constexpr char PassiveImageBehaviorVersion[] = "ksword-passive-image-observations-v1";

// Compiled own-rule configuration: declarations are copied and prepared by the
// existing expression parser/FilterAst. No second JSON/rule parser or disk loader.
struct PassiveImageBehaviorRuleSpec {
    std::string_view id, condition, finding;
};
struct PassiveImageBehaviorRule {
    std::string id, condition, finding;
    Rules::ExpressionPreparation preparation;
};
struct PassiveImageBehaviorDatabase {
    std::string version, sha256, error;
    Evidence::JsonValue configuration;
    std::vector<PassiveImageBehaviorRule> rules;
};

std::span<const Rules::FieldBinding> PassiveImageBehaviorFields();
PassiveImageBehaviorDatabase PreparePassiveImageBehaviorRules(std::string_view version,
    std::span<const PassiveImageBehaviorRuleSpec> declarations);
PassiveImageBehaviorDatabase LoadCurrentPassiveImageBehaviorRules();

// report must be the unchanged successful Analyze/ReadPassiveImageContent output.
// This is a current read-side analysis, not a strict archive reader or producer
// authenticator. Missing original source/fields stay NotCollected. Known means
// an observation in that report, never authenticated provenance or CPU fetch.
Evidence::JsonValue EvaluatePassiveImageBehaviorRules(const Evidence::JsonValue& report,
    const PassiveImageBehaviorDatabase& database, std::size_t workLimit = Rules::MaxPredicateWork);

// Adds/replaces only the optional currentImageBehaviorAnalysis extension. The
// original report revision/status/sources/facts are preserved byte-for-byte as
// JSON values. No archive writer or old archived behavior body is modified.
Evidence::JsonValue WithCurrentPassiveImageBehaviorRules(const Evidence::JsonValue& report,
    const PassiveImageBehaviorDatabase& database, std::size_t workLimit = Rules::MaxPredicateWork);

} // namespace Ksword::BehaviorAnalysis::Detection
