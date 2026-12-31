#include "NativeStackSlotObservationProjection.h"
#include <charconv>
#include <limits>
#include <stdexcept>
#include <utility>

namespace Ksword::Evidence {
namespace {
namespace n = ks::cli::behavior_analysis::control;
namespace c = NativeStackStringCodec;
using V = JsonValue;
V Number(std::uint64_t v) { return V::makeU64Text(v, U64Format::Decimal); }
void Require(bool v) { if (!v) throw std::invalid_argument("invalid-stack-slot-observation"); }
const V& Field(const V& v, std::string_view key) { const auto* p = v.find(key); Require(p != nullptr); return *p; }
std::uint64_t ReadNumber(const V& v) {
    std::string text; Require(v.type() == JsonType::String && v.tryGetString(text) && !text.empty() &&
        (text.size() == 1 || text.front() != '0'));
    for (const auto ch : text) Require(ch >= '0' && ch <= '9');
    std::uint64_t out = 0; const auto parsed = std::from_chars(text.data(), text.data() + text.size(), out);
    Require(parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size()); return out;
}
std::size_t Size(const V& v) { const auto out = ReadNumber(v); Require(out <= SIZE_MAX); return static_cast<std::size_t>(out); }
std::uint32_t Dword(const V& v) { const auto out = ReadNumber(v); Require(out <= UINT32_MAX); return static_cast<std::uint32_t>(out); }
bool Flag(const V& v) { bool out = false; Require(v.type() == JsonType::Bool && v.tryGetBool(out)); return out; }
n::NativeStackGap Gap(const V& v) {
    const auto out = ReadNumber(v); Require(out <= static_cast<unsigned>(n::NativeStackGap::ResourceFailure));
    return static_cast<n::NativeStackGap>(out);
}
V Reads(const std::shared_ptr<const n::NativeStackSlotReads>& p) {
    if (!p) return V::makeNull();
    JsonArray slots; for (const auto& slot : p->slots) slots.push_back(c::Phase(slot));
    // stage is a borrowed static diagnostic in live capture. The stable gap,
    // native error and exact range are persisted; no borrowed string is retained.
    return V::makeObject({{"gap", Number(static_cast<unsigned>(p->status.gap))},
        {"nativeError", Number(p->status.nativeError)}, {"address", Number(p->status.address)},
        {"requested", Number(p->status.requestedBytes)}, {"copied", Number(p->status.transferredBytes)},
        {"slots", V::makeArray(std::move(slots))}});
}
std::shared_ptr<const n::NativeStackSlotReads> ReadReads(const V& v) {
    if (v.isNull()) return {};
    auto out = std::make_shared<n::NativeStackSlotReads>();
    out->status.gap = Gap(Field(v, "gap")); out->status.nativeError = Dword(Field(v, "nativeError"));
    out->status.address = ReadNumber(Field(v, "address")); out->status.requestedBytes = Size(Field(v, "requested"));
    out->status.transferredBytes = Size(Field(v, "copied"));
    const auto* list = Field(v, "slots").asArray(); Require(list != nullptr); out->slots.reserve(list->size());
    for (const auto& row : *list) out->slots.push_back(c::ReadPhase(row));
    Require(c::Equivalent(v, Reads(out))); return out; // exact keys/duplicates/types
}
}
JsonValue NativeStackSlotObservationDocument(const n::NativeStackSlotObservation& v) {
    JsonArray rows;
    for (const auto& row : v.slots) rows.push_back(V::makeObject({{"call", c::Frame(row.call)},
        {"bytesComparable", V::makeBool(row.bytesComparable)}, {"prepareDispatchEqual", V::makeBool(row.prepareDispatchEqual)},
        {"contentChanged", V::makeBool(row.contentChanged)}, {"lifetimeCertified", V::makeBool(row.lifetimeCertified)}}));
    return V::makeObject({{"kind", V::makeString("native-stack-slot-observation-v1")}, {"revision", Number(v.revision)},
        {"prepare", Reads(v.prepare)}, {"dispatch", Reads(v.dispatch)}, {"after", Reads(v.after)},
        {"gap", Number(static_cast<unsigned>(v.gap))}, {"originalWindowCertified", V::makeBool(v.originalWindowCertified)},
        {"fullLedgerCaptured", V::makeBool(v.fullLedgerCaptured)}, {"historyOnlyAtEntry", V::makeBool(v.historyOnlyAtEntry)},
        {"historyOnlyAfter", V::makeBool(v.historyOnlyAfter)}, {"maySubmitNextInto", V::makeBool(v.maySubmitNextInto)},
        {"mappingGenerationVerified", V::makeBool(false)}, {"writerAttributed", V::makeBool(false)},
        {"maliciousnessDetermined", V::makeBool(false)}, {"slots", V::makeArray(std::move(rows))}});
}
n::NativeStackSlotObservation ReadNativeStackSlotObservation(const V& v) {
    n::NativeStackSlotObservation out;
    Require(ReadNumber(Field(v, "revision")) == 1);
    out.prepare = ReadReads(Field(v, "prepare")); out.dispatch = ReadReads(Field(v, "dispatch"));
    out.after = ReadReads(Field(v, "after")); out.gap = Gap(Field(v, "gap"));
    out.originalWindowCertified = Flag(Field(v, "originalWindowCertified"));
    out.fullLedgerCaptured = Flag(Field(v, "fullLedgerCaptured"));
    out.historyOnlyAtEntry = Flag(Field(v, "historyOnlyAtEntry"));
    out.historyOnlyAfter = Flag(Field(v, "historyOnlyAfter")); out.maySubmitNextInto = Flag(Field(v, "maySubmitNextInto"));
    const auto* rows = Field(v, "slots").asArray(); Require(rows != nullptr); out.slots.reserve(rows->size());
    for (const auto& value : *rows) {
        n::NativeStackSlotComparison row; row.call = c::ReadFrame(Field(value, "call"));
        row.bytesComparable = Flag(Field(value, "bytesComparable")); row.prepareDispatchEqual = Flag(Field(value, "prepareDispatchEqual"));
        row.contentChanged = Flag(Field(value, "contentChanged")); row.lifetimeCertified = Flag(Field(value, "lifetimeCertified"));
        out.slots.push_back(std::move(row));
    }
    Require(c::Equivalent(v, NativeStackSlotObservationDocument(out)));
    return out;
}
} // namespace Ksword::Evidence
