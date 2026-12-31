#include "NativeStackXmmProjection.h"
#include <charconv>
#include <initializer_list>
#include <stdexcept>
#include <string_view>

namespace Ksword::Evidence {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using V = JsonValue;
void Require(bool ok) { if (!ok) throw std::invalid_argument("native-stack-xmm-v1"); }
void Object(const V& value, std::initializer_list<std::string_view> keys)
{
    const auto* object = value.asObject();
    Require(object && object->size() == keys.size());
    for (const auto key : keys) {
        std::size_t found = 0;
        for (const auto& item : *object) if (item.first == key) ++found;
        Require(found == 1);
    }
}
const V& Field(const V& value, std::string_view key)
{
    const auto* field = value.find(key); Require(field != nullptr); return *field;
}
std::string Text(const V& value)
{
    std::string text; Require(value.type() == JsonType::String && value.tryGetString(text)); return text;
}
std::uint64_t Number(const V& value)
{
    const auto text = Text(value);
    Require(!text.empty() && (text.size() == 1 || text[0] != '0'));
    for (const auto c : text) Require(c >= '0' && c <= '9');
    std::uint64_t result = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), result);
    Require(parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size());
    return result;
}
V Number(std::uint64_t value) { return V::makeString(std::to_string(value)); }
void Shape(const n::NativeStackXmmFacts& facts)
{
    Require(facts.version == 1 && static_cast<unsigned>(facts.architecture) <= 2);
    if (facts.architecture == n::NativeStackXmmArchitecture::Amd64) {
        Require(facts.validMask == 0 || (facts.validMask == 0xffff &&
            (facts.contextFlags & 0x00100008u) == 0x00100008u));
    } else if (facts.architecture == n::NativeStackXmmArchitecture::Wow64) {
        Require(facts.validMask == 0 || (facts.validMask == 0xff &&
            (facts.contextFlags & 0x00010020u) == 0x00010020u));
    } else Require(facts.validMask == 0);
    for (std::size_t i = 0; i < facts.registers.size(); ++i)
        if (!(facts.validMask & (1u << i)))
            for (const auto byte : facts.registers[i]) Require(byte == 0); // canonical absent backing storage
}
}
JsonValue NativeStackXmmDocument(const n::NativeStackXmmFacts& facts)
{
    Shape(facts);
    constexpr char hex[] = "0123456789abcdef";
    JsonArray registers;
    for (std::size_t i = 0; i < facts.registers.size(); ++i) {
        if (!(facts.validMask & (1u << i))) { registers.push_back(V{}); continue; }
        std::string text;
        for (const auto byte : facts.registers[i]) { text.push_back(hex[byte >> 4]); text.push_back(hex[byte & 15]); }
        registers.push_back(V::makeString(std::move(text)));
    }
    return V::makeObject({{"version", Number(facts.version)},
        {"event", V::makeObject({{"backendInstanceId", V::makeString(facts.event.backendInstanceId)}, {"serial", Number(facts.event.serial)}})},
        {"architecture", Number(static_cast<unsigned>(facts.architecture))}, {"contextFlags", Number(facts.contextFlags)},
        {"validMask", Number(facts.validMask)}, {"registers", V::makeArray(std::move(registers))}});
}
n::NativeStackXmmFacts ReadNativeStackXmmDocument(const JsonValue& document)
{
    Object(document, {"version", "event", "architecture", "contextFlags", "validMask", "registers"});
    n::NativeStackXmmFacts result;
    Require(Number(Field(document, "version")) == 1);
    const auto& event = Field(document, "event");
    Object(event, {"backendInstanceId", "serial"});
    result.event = {Text(Field(event, "backendInstanceId")), Number(Field(event, "serial"))};
    const auto architecture = Number(Field(document, "architecture")); Require(architecture <= 2);
    result.architecture = static_cast<n::NativeStackXmmArchitecture>(architecture);
    const auto flags = Number(Field(document, "contextFlags")); Require(flags <= UINT32_MAX);
    result.contextFlags = static_cast<std::uint32_t>(flags);
    const auto mask = Number(Field(document, "validMask")); Require(mask <= 0xffff);
    result.validMask = static_cast<std::uint32_t>(mask);
    const auto* registers = Field(document, "registers").asArray(); Require(registers && registers->size() == 16);
    const auto nibble = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return unsigned(c - '0');
        if (c >= 'a' && c <= 'f') return unsigned(c - 'a' + 10);
        throw std::invalid_argument("native-stack-xmm-hex");
    };
    for (std::size_t i = 0; i < 16; ++i) {
        if (!(result.validMask & (1u << i))) { Require((*registers)[i].isNull()); continue; }
        const auto text = Text((*registers)[i]); Require(text.size() == 32);
        for (std::size_t j = 0; j < 16; ++j)
            result.registers[i][j] = static_cast<std::uint8_t>((nibble(text[2 * j]) << 4) | nibble(text[2 * j + 1]));
    }
    Shape(result);
    return result;
}
} // namespace Ksword::Evidence
