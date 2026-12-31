#pragma once

#include "NativeStackInstructionFacts.h"
#include "NativeProcessMitigations.h"

#include <memory>
#include <string_view>

namespace ks::cli::behavior_analysis::control {

struct NativeStackInstructionRecordKey {
    std::uint64_t sequence = 0;
    NativeEventKey event;
    std::string requestId;
    bool operator==(const NativeStackInstructionRecordKey&) const = default;
};

struct NativeStackInstructionRecord {
    OwnerIdentity owner;
    NativeStackInstructionRecordKey key;
    std::uint32_t pid = 0, tid = 0;
    std::uint64_t processCreationTime = 0, threadCreationTime = 0;
    ThreadIdentity thread;
    std::shared_ptr<const NativeStackFactResult> facts;
    std::shared_ptr<const NativeProcessMitigationSnapshot> processMitigations; // 原owner绑定快照，不随步骤重查策略。
};

struct NativeStackInstructionCoverage {
    std::uint64_t observedRecords = 0, queuedRecords = 0, acknowledgedRecords = 0, missingRecords = 0;
    std::uint64_t firstMissingEvent = 0;
    std::uint32_t firstError = 0;
    bool counterOverflow = false;
};

struct NativeStackInstructionBatch {
    OwnerIdentity owner;
    std::vector<std::shared_ptr<const NativeStackInstructionRecord>> records;
    NativeStackInstructionCoverage coverage;
    bool retired = false;
};

struct NativeStackInstructionCoverageSnapshot {
    OwnerIdentity owner;
    NativeStackInstructionCoverage coverage;
    std::uint64_t pendingRecords = 0;
    bool retired = false;
    // Runtime-only ACK identity. Coverage counters alone cannot show that the
    // current event was queued and saved after an allocation failure.
    std::optional<NativeStackInstructionRecordKey> lastAcknowledged;
    [[nodiscard]] bool Acknowledges(const NativeEventKey& event, std::string_view requestId) const noexcept
    {
        return !pendingRecords && lastAcknowledged && lastAcknowledged->sequence &&
            lastAcknowledged->event == event && lastAcknowledged->requestId == requestId;
    }
};

} // namespace ks::cli::behavior_analysis::control
