#pragma once
// Install destination: shared/evidence/.
#include "NativeStackStringProjection.h"
#include "../../KswordCLI/BehaviorAnalysis/Control/NativeStackSlotObservation.h"

namespace Ksword::Evidence {
JsonValue NativeStackSlotObservationDocument(
    const ks::cli::behavior_analysis::control::NativeStackSlotObservation& value);
// Structural decode preserves full raw reads and claimed derived rows. It never
// seeds a ledger: the existing ordered replay must reconstruct all CALL origins.
ks::cli::behavior_analysis::control::NativeStackSlotObservation ReadNativeStackSlotObservation(
    const JsonValue& value);
}
