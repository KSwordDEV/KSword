#pragma once
// Install in KswordCLI/ActionAnalyze/Rules/.
#include "SandboxEventProjection.h"
namespace Ksword::ActionAnalyze::Rules {
struct SandboxOriginalAnalysis;
bool IsProcessMitigationReport(const Evidence::JsonValue& report);
// Report must come from ProjectProcessMitigation after original strict/SHA.
// Generic ETW strings never acquire this dedicated source by matching field names.
SandboxEventProjection ProjectProcessMitigationRuleEvent(const Evidence::JsonValue& report);
void AppendProcessMitigationBehaviors(const SandboxRuleEvent& event, SandboxOriginalAnalysis& analysis);
}
