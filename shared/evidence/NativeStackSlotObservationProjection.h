#pragma once
// Install destination: shared/evidence/.
#include "NativeStackStringProjection.h"
#include "../../KswordCLI/ActionAnalyze/Control/NativeStackSlotObservation.h"

namespace Ksword::Evidence {
JsonValue NativeStackSlotObservationDocument(
    const ks::cli::action_analyze::control::NativeStackSlotObservation& value);
// Structural decode preserves full raw reads and claimed derived rows. It never
// seeds a ledger: the existing ordered replay must reconstruct all CALL origins.
ks::cli::action_analyze::control::NativeStackSlotObservation ReadNativeStackSlotObservation(
    const JsonValue& value);
}
