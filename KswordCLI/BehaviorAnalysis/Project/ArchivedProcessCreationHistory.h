#pragma once

#include "ProjectDocument.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <atomic>

namespace Ksword::BehaviorAnalysis {

// Read only the contiguous, verified Primary cooperative API archive. after is
// an exclusive raw recordSequence, limit is 1..128. Failure leaves out unchanged.
// A missing next checkpoint preserves an explicitly incomplete verified prefix.
// lineage adds verified creator chains across pages only for sealed archives.
// controllerTiming projects optional observations only for already matched receipts.
ProjectResult ReadArchivedProcessCreationHistory(const ProjectDocument& project,
    std::string_view sample, std::uint64_t after, std::uint64_t limit,
    Evidence::JsonValue& out, const std::atomic_bool* cancel = nullptr, bool lineage = false,
    bool controllerTiming = false);

} // namespace Ksword::BehaviorAnalysis
