#pragma once

#include "EvidenceJson.h"
#include "../../KswordCLI/BehaviorAnalysis/Control/NativeStackStringWrite.h"

namespace Ksword::Evidence {

JsonValue NativeStackStringWriteDocument(
    const ks::cli::behavior_analysis::control::NativeStackStringEvidence& evidence);
// Strict structural decode and pure recomputation. A claimed frame in this document
// cannot establish a live CALL: ordered replay must call the original ledger's ObserveString.
// The v1 document kind carries an explicit semantic revision: 1 rejects all REP,
// 2 strictly recomputes partial/final/zero-count receipts and actual write ranges.
bool DecodeNativeStackStringWriteDocument(const JsonValue& document,
    ks::cli::behavior_analysis::control::NativeStackStringEvidence& output,
    bool* resourceFailure = nullptr) noexcept;

// Minimal shared codec exports implemented by coordinator hunks in the existing
// serializer/strict decoder. Each uses the original private helper, without a second format.
namespace NativeStackStringCodec {
JsonValue Pre(const ks::cli::behavior_analysis::control::NativeStackPreFacts& value);
JsonValue Post(const ks::cli::behavior_analysis::control::NativeStackPostFacts& value);
JsonValue Phase(const ks::cli::behavior_analysis::control::NativeStackOperandReadPhase& value);
JsonValue Frame(const ks::cli::behavior_analysis::control::NativeStackFrameFact& value);
ks::cli::behavior_analysis::control::NativeStackPreFacts ReadPre(const JsonValue& value);
ks::cli::behavior_analysis::control::NativeStackPostFacts ReadPost(const JsonValue& value);
ks::cli::behavior_analysis::control::NativeStackOperandReadPhase ReadPhase(const JsonValue& value);
ks::cli::behavior_analysis::control::NativeStackFrameFact ReadFrame(const JsonValue& value);
bool Equivalent(const JsonValue& left, const JsonValue& right);
}
} // namespace Ksword::Evidence
