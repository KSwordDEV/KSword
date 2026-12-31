#include "NativeStackStringProjection.h"

#include <charconv>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace Ksword::Evidence {
namespace {
namespace n = ks::cli::behavior_analysis::control;
namespace c = NativeStackStringCodec;
using V = JsonValue;
V Number(std::uint64_t value) { return V::makeU64Text(value, U64Format::Decimal); }
V Text(std::string_view value) { return V::makeString(std::string(value)); }
V Bytes(const std::vector<std::uint8_t>& bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string text;
    if (bytes.size() > text.max_size() / 2) throw std::length_error("string-hex-capacity");
    text.reserve(bytes.size() * 2);
    for (const auto b : bytes) { text.push_back(digits[b >> 4]); text.push_back(digits[b & 15]); }
    return Text(text);
}
V Range(n::NativeStackReadRange r)
{
    return V::makeObject({{"address", Number(r.address)}, {"bytes", Number(r.bytes)}});
}
V Plan(const n::NativeStackStringPlan& p)
{
    return V::makeObject({{"gap", Number(static_cast<unsigned>(p.gap))}, {"kind", Number(static_cast<unsigned>(p.kind))},
        {"repeat", V::makeBool(p.repeat)}, {"backwards", V::makeBool(p.backwards)}, {"addressBits", Number(p.addressBits)},
        {"elementBytes", Number(p.elementBytes)}, {"nextIp", Number(p.nextIp)}, {"elements", Number(p.elements)},
        {"sourceStart", Number(p.sourceStart)}, {"destinationStart", Number(p.destinationStart)},
        {"source", Range(p.source)}, {"destination", Range(p.destination)}});
}
V Progress(const n::NativeStackStringProgress& p)
{
    return V::makeObject({{"gap", Number(static_cast<unsigned>(p.gap))}, {"elements", Number(p.elements)},
        {"repeatPending", V::makeBool(p.repeatPending)}, {"source", Range(p.source)}, {"destination", Range(p.destination)}});
}
V Phases(const std::vector<n::NativeStackOperandReadPhase>& phases)
{
    JsonArray values;
    for (const auto& phase : phases) values.push_back(c::Phase(phase));
    return V::makeArray(std::move(values));
}
V Windows(const n::NativeStackStringWindows& w)
{
    return V::makeObject({{"gap", Number(static_cast<unsigned>(w.gap))}, {"nativeError", Number(w.nativeError)},
        {"destination", Phases(w.destination)}, {"source", Phases(w.source)}});
}
void Require(bool value) { if (!value) throw std::invalid_argument("invalid-stack-string-write"); }
const V& Field(const V& v, std::string_view key)
{
    const auto* value = v.find(key); Require(value != nullptr); return *value;
}
std::uint64_t ReadNumber(const V& v)
{
    std::string text; Require(v.tryGetString(text) && !text.empty() && (text.size() == 1 || text.front() != '0'));
    for (const char ch : text) Require(ch >= '0' && ch <= '9');
    std::uint64_t result = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), result);
    Require(parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size()); return result;
}
bool Equal(const V& left, const V& right)
{
    // Reuse existing strict equality: object order is immaterial, array order and
    // scalar types are exact, and duplicate/extra fields cannot disappear.
    return c::Equivalent(left, right);
}
std::vector<n::NativeStackOperandReadPhase> ReadPhases(const V& value)
{
    const auto* list = value.asArray(); Require(list != nullptr);
    std::vector<n::NativeStackOperandReadPhase> result;
    result.reserve(list->size());
    for (const auto& phase : *list) result.push_back(c::ReadPhase(phase));
    return result;
}
n::NativeStackStringWindows ReadWindows(const V& value)
{
    n::NativeStackStringWindows out;
    const auto gap = ReadNumber(Field(value, "gap"));
    const auto error = ReadNumber(Field(value, "nativeError"));
    Require(gap <= static_cast<unsigned>(n::NativeStackStringGap::RepeatProducerUnavailable) && error <= UINT32_MAX);
    out.gap = static_cast<n::NativeStackStringGap>(gap); out.nativeError = static_cast<std::uint32_t>(error);
    out.destination = ReadPhases(Field(value, "destination")); out.source = ReadPhases(Field(value, "source"));
    Require(Equal(value, Windows(out))); return out;
}
} // namespace

JsonValue NativeStackStringWriteDocument(const n::NativeStackStringEvidence& e)
{
    const auto& r = e.result;
    JsonArray intersections;
    for (const auto& i : r.intersections) intersections.push_back(V::makeObject({{"frame", c::Frame(i.frame)},
        {"gap", Number(static_cast<unsigned>(i.gap))}, {"frameAliveAtWrite", V::makeBool(i.frameAliveAtWrite)},
        {"address", Number(i.address)}, {"before", Bytes(i.before)}, {"after", Bytes(i.after)}}));
    V store = V::makeNull();
    if (r.store) store = V::makeObject({{"address", Number(r.store->address)}, {"elements", Number(r.store->elements)},
        {"before", Bytes(r.store->before)}, {"after", Bytes(r.store->after)}, {"expected", Bytes(r.store->expected)},
        {"sourceVerified", V::makeBool(r.store->sourceVerified)}});
    return V::makeObject({{"kind", Text("native-stack-string-write-v1")}, {"revision", Number(e.input.revision)},
        {"input", V::makeObject({{"pre", c::Pre(e.input.pre)}, {"post", c::Post(e.input.post)},
            {"prepare", Windows(e.input.prepare)}, {"dispatch", Windows(e.input.dispatch)}, {"after", Windows(e.input.after)}})},
        {"result", V::makeObject({{"gap", Number(static_cast<unsigned>(r.gap))}, {"plan", Plan(r.plan)},
            {"progress", Progress(r.progress)}, {"extent", Number(static_cast<unsigned>(r.extent))},
            {"instructionCompleted", V::makeBool(r.instructionCompleted)}, {"repeatPending", V::makeBool(r.repeatPending)},
            {"store", std::move(store)}, {"intersections", V::makeArray(std::move(intersections))}})}});
}

bool DecodeNativeStackStringWriteDocument(const V& document, n::NativeStackStringEvidence& output,
    bool* resourceFailure) noexcept
{
    output = {};
    if (resourceFailure) *resourceFailure = false;
    try {
        n::NativeStackStringEvidence e;
        const auto revision = ReadNumber(Field(document, "revision"));
        Require(revision <= UINT32_MAX && n::NativeStackStringRevisionSupported(static_cast<unsigned>(revision)));
        e.input.revision = static_cast<unsigned>(revision);
        const auto& input = Field(document, "input");
        e.input.pre = c::ReadPre(Field(input, "pre")); e.input.post = c::ReadPost(Field(input, "post"));
        e.input.prepare = ReadWindows(Field(input, "prepare")); e.input.dispatch = ReadWindows(Field(input, "dispatch"));
        e.input.after = ReadWindows(Field(input, "after"));
        Require(Equal(Field(input, "pre"), c::Pre(e.input.pre)) && Equal(Field(input, "post"), c::Post(e.input.post)));
        const auto* rows = Field(Field(document, "result"), "intersections").asArray(); Require(rows != nullptr);
        std::vector<n::NativeStackFrameFact> frames;
        for (const auto& row : *rows) frames.push_back(c::ReadFrame(Field(row, "frame")));
        e.result = n::AnalyzeNativeStackStringWrite(e.input, frames);
        Require(Equal(document, NativeStackStringWriteDocument(e)));
        output = std::move(e); return true;
    } catch (const std::bad_alloc&) { if (resourceFailure) *resourceFailure = true; }
    catch (const std::length_error&) { if (resourceFailure) *resourceFailure = true; }
    catch (const std::exception&) {}
    return false;
}
} // namespace Ksword::Evidence
