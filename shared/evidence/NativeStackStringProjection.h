#pragma once

#include "EvidenceJson.h"
#include "../../KswordCLI/ActionAnalyze/Control/NativeStackStringWrite.h"

namespace Ksword::Evidence {

JsonValue NativeStackStringWriteDocument(
    const ks::cli::action_analyze::control::NativeStackStringEvidence& evidence);
// Strict structural decode and pure recomputation. A claimed frame in this document
// cannot establish a live CALL: ordered replay must call the original ledger's ObserveString.
// The v1 document kind carries an explicit semantic revision: 1 rejects all REP,
// 2 strictly recomputes partial/final/zero-count receipts and actual write ranges.
bool DecodeNativeStackStringWriteDocument(const JsonValue& document,
    ks::cli::action_analyze::control::NativeStackStringEvidence& output,
    bool* resourceFailure = nullptr) noexcept;

// Minimal shared codec exports implemented by coordinator hunks in the existing
// serializer/strict decoder. Each uses the original private helper, without a second format.
namespace NativeStackStringCodec {
JsonValue Pre(const ks::cli::action_analyze::control::NativeStackPreFacts& value);
JsonValue Post(const ks::cli::action_analyze::control::NativeStackPostFacts& value);
JsonValue Phase(const ks::cli::action_analyze::control::NativeStackOperandReadPhase& value);
JsonValue Frame(const ks::cli::action_analyze::control::NativeStackFrameFact& value);
ks::cli::action_analyze::control::NativeStackPreFacts ReadPre(const JsonValue& value);
ks::cli::action_analyze::control::NativeStackPostFacts ReadPost(const JsonValue& value);
ks::cli::action_analyze::control::NativeStackOperandReadPhase ReadPhase(const JsonValue& value);
ks::cli::action_analyze::control::NativeStackFrameFact ReadFrame(const JsonValue& value);
bool Equivalent(const JsonValue& left, const JsonValue& right);
}
} // namespace Ksword::Evidence
