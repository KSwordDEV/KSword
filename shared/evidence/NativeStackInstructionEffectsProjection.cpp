#include "NativeStackInstructionEffectsProjection.h"
#include "NativeStackXmmProjection.h"

#include <charconv>
#include <exception>
#include <initializer_list>
#include <limits>
#include <new>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace Ksword::Evidence {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using V = JsonValue;
// 标量编码：无符号整数/枚举统一为规范十进制字符串，缺值保留 JSON null。
V Number(std::uint64_t value)
{
    return V::makeString(std::to_string(value));
}
V Boolean(bool value)
{
    return V::makeBool(value);
}
template<class E> V EnumValue(E value)
{
    return Number(static_cast<std::uint64_t>(value));
}
V OptionalNumber(const std::optional<std::uint64_t>& value)
{
    return value ? Number(*value) : V{};
}
// 严格读侧内部统一失败出口；最外层捕获后清空输出并返回 false。
[[noreturn]] void Invalid()
{
    throw std::invalid_argument("invalid-native-stack-effects-v2");
}
void Require(bool condition)
{
    if (!condition) {
        Invalid();
    }
}
// 输入原事件键，输出完整后端代次和事件序号。
V Event(const n::NativeEventKey& value)
{
    return V::makeObject({{"backendInstanceId", V::makeString(value.backendInstanceId)}, {"serial", Number(value.serial)}});
}
// 输入有效字节及数量，输出小写十六进制；超容量不截断。
template<std::size_t N> V Bytes(const std::array<std::uint8_t, N>& bytes, std::size_t count)
{
    Require(count <= bytes.size());
    constexpr char hex[] = "0123456789abcdef";
    std::string text;
    text.reserve(count * 2);
    for (std::size_t i = 0; i < count; ++i) {
        text.push_back(hex[bytes[i] >> 4]);
        text.push_back(hex[bytes[i] & 15]);
    }
    return V::makeString(std::move(text));
}
// 输入寄存器纯值，输出 RIP 和完整编码顺序的 16 项 GPR。
V Registers(const n::NativeStackRegisters& value)
{
    JsonArray gpr;
    for (const auto reg : value.gpr) {
        gpr.push_back(Number(reg));
    }
    return V::makeObject({{"ip", Number(value.ip)}, {"gpr", V::makeArray(std::move(gpr))}});
}
// 序列化原快照，保留 flags/完整性及每个内存窗口的独立事件身份。
V Snapshot(const n::NativeStackEffectSnapshot& value, bool sse2)
{
    Require(value.memoryCount <= value.memory.size());
    JsonArray memory;
    for (std::size_t i = 0; i < value.memoryCount; ++i) {
        const auto& m = value.memory[i];
        memory.push_back(V::makeObject({{"event", Event(m.event)}, {"address", Number(m.address)},
            {"bytes", Bytes(m.bytes, m.count)}, {"count", Number(m.count)}, {"complete", Boolean(m.complete)}}));
    }
    auto document = V::makeObject({{"event", Event(value.event)}, {"registers", Registers(value.registers)},
        {"flags", Number(value.flags)}, {"registersComplete", Boolean(value.registersComplete)},
        {"flagsComplete", Boolean(value.flagsComplete)}, {"memory", V::makeArray(std::move(memory))}});
    if (sse2) {
        auto fields = *document.asObject();
        fields.emplace_back("xmm", value.xmm ? NativeStackXmmDocument(*value.xmm) : V{});
        document = V::makeObject(std::move(fields));
    } else Require(!value.xmm);
    return document;
}
// 输出原架构声明、pre 和精确指令字节，供读侧重新解码。
V Input(const n::NativeStackEffectInput& value)
{
    Require(value.decoderRevision == n::NativeStackEffectDecoderLegacy || value.decoderRevision == n::NativeStackEffectDecoderCarry ||
        value.decoderRevision == n::NativeStackEffectDecoderMemoryArithmetic || value.decoderRevision == n::NativeStackEffectDecoderRegisterExchange ||
        value.decoderRevision == n::NativeStackEffectDecoderConditional || value.decoderRevision == n::NativeStackEffectDecoderNearJump ||
        value.decoderRevision == n::NativeStackEffectDecoderMemoryExchange || value.decoderRevision == n::NativeStackEffectDecoderByteSwap ||
        value.decoderRevision == n::NativeStackEffectDecoderMixedByteSwap || value.decoderRevision == n::NativeStackEffectDecoderExtendedLoads ||
        value.decoderRevision == n::NativeStackEffectDecoderDirectionFlags || value.decoderRevision == n::NativeStackEffectDecoderShiftCounts ||
        value.decoderRevision == n::NativeStackEffectDecoderVectorLoads ||
        value.decoderRevision == n::NativeStackEffectDecoderImmediateMultiply || value.decoderRevision == n::NativeStackEffectDecoderRotates ||
        value.decoderRevision == n::NativeStackEffectDecoderSse2Context);
    auto document = V::makeObject({{"nativeAmd64", Boolean(value.nativeAmd64)},
        {"pre", Snapshot(value.pre, value.decoderRevision >= n::NativeStackEffectDecoderSse2Context)},
        {"instruction", Bytes(value.instruction, value.instructionBytes)}, {"instructionBytes", Number(value.instructionBytes)}});
    if (value.decoderRevision != n::NativeStackEffectDecoderLegacy) {
        auto fields = *document.asObject();
        fields.emplace_back("decoderRevision", Number(value.decoderRevision));
        document = V::makeObject(std::move(fields));
    }
    return document; // Legacy 原正文不新增字段，保留旧规范序列化。
}
// 输出已求值操作数及求址阶段，不以字段声明代替重算。
V Operand(const n::NativeStackEffectOperand& value)
{
    return V::makeObject({{"kind", EnumValue(value.kind)}, {"registerIndex", Number(value.registerIndex)},
        {"registerShift", Number(value.registerShift)}, {"value", Number(value.value)}, {"addressPhase", EnumValue(value.addressPhase)}});
}
// 输入固定 ISA 容量内的范围，输出保持原顺序的数组。
template<std::size_t N> V Reads(const std::array<n::NativeStackReadRange, N>& ranges, std::size_t count)
{
    Require(count <= ranges.size());
    JsonArray result;
    for (std::size_t i = 0; i < count; ++i) {
        result.push_back(V::makeObject({{"address", Number(ranges[i].address)}, {"bytes", Number(ranges[i].bytes)}}));
    }
    return V::makeArray(std::move(result));
}
// 输出全部派生计划字段，strict 读回必须与原字节重算结果一致。
V Plan(const n::NativeStackEffectPlan& value, unsigned decoderRevision)
{
    auto document = V::makeObject({{"gap", EnumValue(value.gap)}, {"operation", EnumValue(value.operation)},
        {"instructionBytes", Number(value.instructionBytes)}, {"operandBytes", Number(value.operandBytes)},
        {"addressBits", Number(value.addressBits)}, {"nextIp", Number(value.nextIp)}, {"stackIncrement", Number(value.stackIncrement)},
        {"destination", Operand(value.destination)}, {"source", Operand(value.source)},
        {"preReads", Reads(value.preReads, value.preReadCount)}, {"postReads", Reads(value.postReads, value.postReadCount)}});
    if (decoderRevision >= n::NativeStackEffectDecoderConditional) {
        auto fields = *document.asObject();
        fields.emplace_back("conditionCode", value.conditionCode ? Number(*value.conditionCode) : V{});
        document = V::makeObject(std::move(fields));
    }
    if (decoderRevision >= n::NativeStackEffectDecoderMemoryExchange) {
        auto fields = *document.asObject();
        fields.emplace_back("memoryExchangeAtomicity", EnumValue(value.memoryExchangeAtomicity));
        document = V::makeObject(std::move(fields));
    }
    if (decoderRevision >= n::NativeStackEffectDecoderImmediateMultiply) {
        auto fields = *document.asObject();
        fields.emplace_back("immediateMultiplier", OptionalNumber(value.immediateMultiplier));
        document = V::makeObject(std::move(fields));
    }
    return document; // 旧1..13计划字段及规范正文不增本字段。
}
// 输出完整预期值、flags 掩码、RSP 阶段及写前像/写值，保留缺值语义。
V Resolution(const n::NativeStackEffectResolution& value, unsigned decoderRevision)
{
    Require(value.spTransitionCount <= value.spTransitions.size());
    JsonArray transitions;
    for (std::size_t i = 0; i < value.spTransitionCount; ++i) {
        const auto& t = value.spTransitions[i];
        transitions.push_back(V::makeObject({{"value", Number(t.value)}, {"stage", EnumValue(t.stage)}}));
    }
    V write;
    if (value.write) {
        const auto& w = *value.write;
        write = V::makeObject({{"address", Number(w.address)}, {"bytes", Number(w.bytes)},
            {"before", Bytes(w.before, w.bytes)}, {"expected", Bytes(w.expected, w.bytes)}});
    }
    auto document = V::makeObject({{"gap", EnumValue(value.gap)}, {"expectedRegisters", Registers(value.expectedRegisters)},
        {"expectedFlags", Number(value.expectedFlags)}, {"flagsDefinedMask", Number(value.flagsDefinedMask)},
        {"flagsPreservedMask", Number(value.flagsPreservedMask)}, {"flagsUndefinedMask", Number(value.flagsUndefinedMask)},
        {"gprWriteMask", Number(value.gprWriteMask)}, {"spTransitions", V::makeArray(std::move(transitions))},
        {"write", std::move(write)}, {"transferTarget", OptionalNumber(value.transferTarget)}, {"returnSlot", OptionalNumber(value.returnSlot)}});
    if (decoderRevision >= n::NativeStackEffectDecoderSse2Context) {
        V expected, wide;
        if (value.expectedXmm) {
            JsonArray registers;
            for (const auto& bytes : *value.expectedXmm) registers.push_back(Bytes(bytes, 16));
            expected = V::makeArray(std::move(registers));
        }
        if (value.sse2Write) {
            const auto& w = *value.sse2Write;
            wide = V::makeObject({{"address", Number(w.address)}, {"bytes", Number(16)},
                {"before", Bytes(w.before, 16)}, {"expected", Bytes(w.expected, 16)}});
        }
        auto fields = *document.asObject();
        fields.emplace_back("expectedXmm", std::move(expected));
        fields.emplace_back("sse2Write", std::move(wide));
        document = V::makeObject(std::move(fields));
    } else Require(!value.expectedXmm && !value.sse2Write);
    return document;
}
// 输出派生比较结果，包括合法的负结果；不认证原生执行。
V Evaluation(const n::NativeStackEffectEvaluation& value, unsigned decoderRevision)
{
    auto document = V::makeObject({{"plan", Plan(value.plan, decoderRevision)}, {"resolved", Resolution(value.resolved, decoderRevision)},
        {"gap", EnumValue(value.gap)}, {"postMatches", Boolean(value.postMatches)}});
    if (decoderRevision >= n::NativeStackEffectDecoderVectorLoads) {
        auto fields = *document.asObject();
        fields.emplace_back("verificationScope", EnumValue(value.verificationScope));
        document = V::makeObject(std::move(fields));
    }
    return document;
}

// 输入对象及精确字段集合；拒绝缺字段、多字段和手工 JsonValue 的重复键。
void Object(const V& value, std::initializer_list<std::string_view> keys)
{
    const auto* object = value.asObject();
    Require(object && object->size() == keys.size());
    for (const auto key : keys) {
        std::size_t count = 0;
        for (const auto& item : *object) {
            if (item.first == key) {
                ++count;
            }
        }
        Require(count == 1);
    }
}
// 取已核对对象的必需字段；返回借用引用，仅供本次解码使用。
const V& Field(const V& object, std::string_view key)
{
    const auto* value = object.find(key);
    Require(value);
    return *value;
}
// 以下标量读取器不做类型强转；成功返回自持有值，失败走统一出口。
std::string Text(const V& value)
{
    std::string result;
    Require(value.type() == JsonType::String && value.tryGetString(result));
    return result;
}
bool Flag(const V& value)
{
    bool result = false;
    Require(value.type() == JsonType::Bool && value.tryGetBool(result));
    return result;
}
// 只接受无前导零的十进制字符串，并检查目标整数类型容量。
template<class T = std::uint64_t> T Unsigned(const V& value)
{
    static_assert(std::is_unsigned_v<T>);
    const auto text = Text(value);
    Require(!text.empty() && (text.size() == 1 || text.front() != '0'));
    for (const auto c : text) {
        Require(c >= '0' && c <= '9');
    }
    std::uint64_t result = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), result);
    Require(parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() && result <= (std::numeric_limits<T>::max)());
    return static_cast<T>(result);
}
// null 和数值零分别返回缺值与有值，禁止混同。
std::optional<std::uint64_t> Optional(const V& value)
{
    return value.isNull() ? std::nullopt : std::optional<std::uint64_t>{Unsigned(value)};
}
// 输入枚举字符串和当前契约末值；未知枚举不下转为已知值。
template<class E> E ReadEnum(const V& value, E last)
{
    const auto result = Unsigned(value);
    Require(result <= static_cast<std::uint64_t>(last));
    return static_cast<E>(result);
}
// 返回本次解码期间的数组借用；最终输出不保留该引用。
const JsonArray& Array(const V& value)
{
    const auto* result = value.asArray();
    Require(result);
    return *result;
}
// 仅解析小写十六进制字符，输出单个半字节。
unsigned Nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return static_cast<unsigned>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<unsigned>(c - 'a' + 10);
    }
    Invalid();
}
// 要求文本长度精确等于 count*2，成功把全部字节写入 out，不截断。
template<std::size_t N> void ReadBytes(const V& value, std::array<std::uint8_t, N>& out, std::size_t count)
{
    Require(count <= out.size());
    const auto text = Text(value);
    Require(text.size() == count * 2);
    for (std::size_t i = 0; i < count; ++i) {
        out[i] = static_cast<std::uint8_t>((Nibble(text[i * 2]) << 4) | Nibble(text[i * 2 + 1]));
    }
}
// 严格读回事件身份，返回自持有后端键。
n::NativeEventKey ReadEvent(const V& value)
{
    Object(value, {"backendInstanceId", "serial"});
    return {Text(Field(value, "backendInstanceId")), Unsigned(Field(value, "serial"))};
}
// 要求 GPR 恰好 16 项，返回完整寄存器纯值。
n::NativeStackRegisters ReadRegisters(const V& value)
{
    Object(value, {"ip", "gpr"});
    n::NativeStackRegisters result;
    result.ip = Unsigned(Field(value, "ip"));
    const auto& gpr = Array(Field(value, "gpr"));
    Require(gpr.size() == result.gpr.size());
    for (std::size_t i = 0; i < gpr.size(); ++i) {
        result.gpr[i] = Unsigned(gpr[i]);
    }
    return result;
}
// 读回原快照及完整窗口，保留失败状态；矛盾的同事件交叠字节直接拒绝。
n::NativeStackEffectSnapshot ReadSnapshot(const V& value, bool sse2)
{
    if (sse2) Object(value, {"event", "registers", "flags", "registersComplete", "flagsComplete", "memory", "xmm"});
    else Object(value, {"event", "registers", "flags", "registersComplete", "flagsComplete", "memory"});
    n::NativeStackEffectSnapshot result;
    result.event = ReadEvent(Field(value, "event"));
    if (sse2 && !Field(value, "xmm").isNull()) {
        result.xmm = ReadNativeStackXmmDocument(Field(value, "xmm"));
        Require(result.xmm->event == result.event);
    }
    result.registers = ReadRegisters(Field(value, "registers"));
    result.flags = Unsigned<std::uint32_t>(Field(value, "flags"));
    result.registersComplete = Flag(Field(value, "registersComplete"));
    result.flagsComplete = Flag(Field(value, "flagsComplete"));
    const auto& memory = Array(Field(value, "memory"));
    Require(memory.size() <= result.memory.size());
    result.memoryCount = memory.size();
    for (std::size_t i = 0; i < memory.size(); ++i) {
        const auto& item = memory[i];
        Object(item, {"event", "address", "bytes", "count", "complete"});
        auto& m = result.memory[i];
        m.event = ReadEvent(Field(item, "event"));
        m.address = Unsigned(Field(item, "address"));
        m.count = Unsigned<std::size_t>(Field(item, "count"));
        ReadBytes(Field(item, "bytes"), m.bytes, m.count);
        m.complete = Flag(Field(item, "complete"));
        Require(m.count <= UINT64_MAX - m.address);
        // 原失败窗口保留为诊断；即使最终比较为负，也不接纳同事件矛盾字节。
        for (std::size_t j = 0; j < i; ++j) {
            const auto& b = result.memory[j];
            if (b.event != m.event) {
                continue;
            }
            const auto first = m.address > b.address ? m.address : b.address;
            const auto end = m.address + m.count < b.address + b.count ? m.address + m.count : b.address + b.count;
            for (auto at = first; at < end; ++at) {
                Require(m.bytes[static_cast<std::size_t>(at - m.address)] == b.bytes[static_cast<std::size_t>(at - b.address)]);
            }
        }
    }
    return result;
}
// 读回精确原输入，指令容量仅为 ISA 的 15 字节上限。
n::NativeStackEffectInput ReadInput(const V& value)
{
    const auto* revision = value.find("decoderRevision");
    unsigned decoderRevision = n::NativeStackEffectDecoderLegacy;
    if (revision) {
        Object(value, {"nativeAmd64", "pre", "instruction", "instructionBytes", "decoderRevision"});
        decoderRevision = Unsigned<unsigned>(*revision);
        Require(decoderRevision == n::NativeStackEffectDecoderCarry || decoderRevision == n::NativeStackEffectDecoderMemoryArithmetic ||
            decoderRevision == n::NativeStackEffectDecoderRegisterExchange || decoderRevision == n::NativeStackEffectDecoderConditional ||
            decoderRevision == n::NativeStackEffectDecoderNearJump || decoderRevision == n::NativeStackEffectDecoderMemoryExchange ||
            decoderRevision == n::NativeStackEffectDecoderByteSwap || decoderRevision == n::NativeStackEffectDecoderMixedByteSwap ||
            decoderRevision == n::NativeStackEffectDecoderExtendedLoads || decoderRevision == n::NativeStackEffectDecoderDirectionFlags ||
            decoderRevision == n::NativeStackEffectDecoderShiftCounts || decoderRevision == n::NativeStackEffectDecoderVectorLoads ||
            decoderRevision == n::NativeStackEffectDecoderImmediateMultiply || decoderRevision == n::NativeStackEffectDecoderRotates ||
            decoderRevision == n::NativeStackEffectDecoderSse2Context);
    } else {
        Object(value, {"nativeAmd64", "pre", "instruction", "instructionBytes"});
    }
    n::NativeStackEffectInput result;
    result.decoderRevision = decoderRevision; // 透传实际修订，不把新正文下转为 Carry。
    result.nativeAmd64 = Flag(Field(value, "nativeAmd64"));
    result.pre = ReadSnapshot(Field(value, "pre"), decoderRevision >= n::NativeStackEffectDecoderSse2Context);
    result.instructionBytes = Unsigned<std::size_t>(Field(value, "instructionBytes"));
    ReadBytes(Field(value, "instruction"), result.instruction, result.instructionBytes);
    return result;
}
// 读回操作数声明并检查类型/寄存器范围；有效语义另与重新解码结果对照。
n::NativeStackEffectOperand ReadOperand(const V& value, unsigned decoderRevision)
{
    Object(value, {"kind", "registerIndex", "registerShift", "value", "addressPhase"});
    n::NativeStackEffectOperand result;
    result.kind = ReadEnum(Field(value, "kind"), decoderRevision >= n::NativeStackEffectDecoderVectorLoads ?
        n::NativeStackEffectOperandKind::XmmRegister : n::NativeStackEffectOperandKind::Memory);
    result.registerIndex = Unsigned<unsigned>(Field(value, "registerIndex"));
    Require(result.registerIndex < 16);
    result.registerShift = Unsigned<unsigned>(Field(value, "registerShift"));
    Require(result.registerShift == 0 || result.registerShift == 8);
    result.value = Unsigned(Field(value, "value"));
    result.addressPhase = ReadEnum(Field(value, "addressPhase"), n::NativeStackEffectAddressPhase::AfterPopIncrement);
    return result;
}
// 输入范围数组，按固定 ISA 容量检查后写入 out/count；不容许越界截断。
template<std::size_t N> void ReadRanges(const V& value, std::array<n::NativeStackReadRange, N>& out, std::size_t& count)
{
    const auto& ranges = Array(value);
    Require(ranges.size() <= out.size());
    count = ranges.size();
    for (std::size_t i = 0; i < count; ++i) {
        Object(ranges[i], {"address", "bytes"});
        out[i] = {Unsigned(Field(ranges[i], "address")), Unsigned<std::size_t>(Field(ranges[i], "bytes"))};
        Require(out[i].bytes && out[i].bytes <= 8 && out[i].bytes <= UINT64_MAX - out[i].address);
    }
}
// 逐项解析待核验计划，不跳过负结果中的字段。
n::NativeStackEffectPlan ReadPlan(const V& value, unsigned decoderRevision)
{
    if (decoderRevision >= n::NativeStackEffectDecoderImmediateMultiply) {
        Object(value, {"gap", "operation", "instructionBytes", "operandBytes", "addressBits", "nextIp", "stackIncrement",
            "destination", "source", "preReads", "postReads", "conditionCode", "memoryExchangeAtomicity", "immediateMultiplier"});
    } else if (decoderRevision >= n::NativeStackEffectDecoderMemoryExchange) {
        Object(value, {"gap", "operation", "instructionBytes", "operandBytes", "addressBits", "nextIp", "stackIncrement",
            "destination", "source", "preReads", "postReads", "conditionCode", "memoryExchangeAtomicity"});
    } else if (decoderRevision >= n::NativeStackEffectDecoderConditional) {
        Object(value, {"gap", "operation", "instructionBytes", "operandBytes", "addressBits", "nextIp", "stackIncrement",
            "destination", "source", "preReads", "postReads", "conditionCode"});
    } else {
        Object(value, {"gap", "operation", "instructionBytes", "operandBytes", "addressBits", "nextIp", "stackIncrement",
            "destination", "source", "preReads", "postReads"});
    }
    n::NativeStackEffectPlan result;
    result.gap = ReadEnum(Field(value, "gap"), n::NativeStackGap::ResourceFailure);
    result.operation = ReadEnum(Field(value, "operation"), decoderRevision == n::NativeStackEffectDecoderLegacy ?
        n::NativeStackEffectOperation::Not : decoderRevision >= n::NativeStackEffectDecoderSse2Context ?
        n::NativeStackEffectOperation::MovdqaStore : decoderRevision >= n::NativeStackEffectDecoderRotates ?
        n::NativeStackEffectOperation::Rcr : decoderRevision >= n::NativeStackEffectDecoderVectorLoads ?
        n::NativeStackEffectOperation::MovdqaLoadOrCopy : decoderRevision >= n::NativeStackEffectDecoderDirectionFlags ?
        n::NativeStackEffectOperation::Std : decoderRevision >= n::NativeStackEffectDecoderExtendedLoads ?
        n::NativeStackEffectOperation::Jcxz : decoderRevision >= n::NativeStackEffectDecoderByteSwap ?
        n::NativeStackEffectOperation::Bswap : decoderRevision >= n::NativeStackEffectDecoderNearJump ?
        n::NativeStackEffectOperation::Jmp : decoderRevision == n::NativeStackEffectDecoderConditional ?
        n::NativeStackEffectOperation::Setcc : decoderRevision == n::NativeStackEffectDecoderRegisterExchange ?
        n::NativeStackEffectOperation::Xchg : n::NativeStackEffectOperation::Sbb);
    if (decoderRevision >= n::NativeStackEffectDecoderConditional) {
        const auto& condition = Field(value, "conditionCode");
        if (!condition.isNull()) {
            result.conditionCode = Unsigned<unsigned>(condition);
            Require(*result.conditionCode <= 15);
        }
        const bool conditional = result.operation == n::NativeStackEffectOperation::Jcc ||
            result.operation == n::NativeStackEffectOperation::Cmovcc || result.operation == n::NativeStackEffectOperation::Setcc;
        Require(conditional == result.conditionCode.has_value());
    }
    result.instructionBytes = Unsigned<std::size_t>(Field(value, "instructionBytes"));
    Require(result.instructionBytes <= 15);
    result.operandBytes = Unsigned<unsigned>(Field(value, "operandBytes"));
    Require(result.operandBytes == 0 || result.operandBytes == 1 || result.operandBytes == 2 || result.operandBytes == 4 || result.operandBytes == 8 ||
        (decoderRevision >= n::NativeStackEffectDecoderVectorLoads && result.operandBytes == 16));
    result.addressBits = Unsigned<unsigned>(Field(value, "addressBits"));
    Require(result.addressBits == 32 || result.addressBits == 64);
    result.nextIp = Unsigned(Field(value, "nextIp"));
    result.stackIncrement = Unsigned(Field(value, "stackIncrement"));
    result.destination = ReadOperand(Field(value, "destination"), decoderRevision);
    result.source = ReadOperand(Field(value, "source"), decoderRevision);
    ReadRanges(Field(value, "preReads"), result.preReads, result.preReadCount);
    ReadRanges(Field(value, "postReads"), result.postReads, result.postReadCount);
    if (decoderRevision >= n::NativeStackEffectDecoderMemoryExchange) {
        result.memoryExchangeAtomicity = ReadEnum(Field(value, "memoryExchangeAtomicity"),
            n::NativeStackMemoryExchangeAtomicity::ImplicitLocked);
    }
    if (decoderRevision >= n::NativeStackEffectDecoderImmediateMultiply) {
        result.immediateMultiplier = Optional(Field(value, "immediateMultiplier"));
        if (result.immediateMultiplier) {
            Require(result.operation == n::NativeStackEffectOperation::Imul &&
                (result.operandBytes == 2 || result.operandBytes == 4 || result.operandBytes == 8));
            Require(result.operandBytes == 8 || *result.immediateMultiplier < (std::uint64_t{1} << (result.operandBytes * 8)));
        }
    }
    return result;
}
// 读回全部预期效果并校验掩码互斥/容量；不把归档声明当作证明。
n::NativeStackEffectResolution ReadResolution(const V& value, unsigned decoderRevision)
{
    if (decoderRevision >= n::NativeStackEffectDecoderSse2Context)
        Object(value, {"gap", "expectedRegisters", "expectedFlags", "flagsDefinedMask", "flagsPreservedMask", "flagsUndefinedMask",
            "gprWriteMask", "spTransitions", "write", "transferTarget", "returnSlot", "expectedXmm", "sse2Write"});
    else Object(value, {"gap", "expectedRegisters", "expectedFlags", "flagsDefinedMask", "flagsPreservedMask", "flagsUndefinedMask",
        "gprWriteMask", "spTransitions", "write", "transferTarget", "returnSlot"});
    n::NativeStackEffectResolution result;
    result.gap = ReadEnum(Field(value, "gap"), n::NativeStackGap::ResourceFailure);
    result.expectedRegisters = ReadRegisters(Field(value, "expectedRegisters"));
    result.expectedFlags = Unsigned<std::uint32_t>(Field(value, "expectedFlags"));
    result.flagsDefinedMask = Unsigned<std::uint32_t>(Field(value, "flagsDefinedMask"));
    result.flagsPreservedMask = Unsigned<std::uint32_t>(Field(value, "flagsPreservedMask"));
    result.flagsUndefinedMask = Unsigned<std::uint32_t>(Field(value, "flagsUndefinedMask"));
    Require(!(result.flagsDefinedMask & result.flagsPreservedMask) && !(result.flagsDefinedMask & result.flagsUndefinedMask) &&
        !(result.flagsPreservedMask & result.flagsUndefinedMask));
    result.gprWriteMask = Unsigned<std::uint32_t>(Field(value, "gprWriteMask"));
    Require(result.gprWriteMask <= 0xffff);
    const auto& transitions = Array(Field(value, "spTransitions"));
    Require(transitions.size() <= result.spTransitions.size());
    result.spTransitionCount = transitions.size();
    for (std::size_t i = 0; i < transitions.size(); ++i) {
        Object(transitions[i], {"value", "stage"});
        result.spTransitions[i] = {Unsigned(Field(transitions[i], "value")),
            ReadEnum(Field(transitions[i], "stage"), n::NativeStackEffectStage::Final)};
    }
    const auto& write = Field(value, "write");
    if (!write.isNull()) {
        Object(write, {"address", "bytes", "before", "expected"});
        n::NativeStackEffectWrite w;
        w.address = Unsigned(Field(write, "address"));
        w.bytes = Unsigned<std::size_t>(Field(write, "bytes"));
        Require(w.bytes && w.bytes <= 8 && w.bytes <= UINT64_MAX - w.address);
        ReadBytes(Field(write, "before"), w.before, w.bytes);
        ReadBytes(Field(write, "expected"), w.expected, w.bytes);
        result.write = w;
    }
    result.transferTarget = Optional(Field(value, "transferTarget"));
    result.returnSlot = Optional(Field(value, "returnSlot"));
    if (decoderRevision >= n::NativeStackEffectDecoderSse2Context) {
        const auto& expected = Field(value, "expectedXmm");
        if (!expected.isNull()) {
            const auto& registers = Array(expected); Require(registers.size() == 16);
            result.expectedXmm.emplace();
            for (std::size_t i = 0; i < 16; ++i) ReadBytes(registers[i], (*result.expectedXmm)[i], 16);
        }
        const auto& wide = Field(value, "sse2Write");
        if (!wide.isNull()) {
            Object(wide, {"address", "bytes", "before", "expected"});
            Require(Unsigned(Field(wide, "bytes")) == 16);
            n::NativeStackSse2Write w;
            w.address = Unsigned(Field(wide, "address")); Require(w.address && w.address <= UINT64_MAX - 16);
            ReadBytes(Field(wide, "before"), w.before, 16); ReadBytes(Field(wide, "expected"), w.expected, 16);
            result.sse2Write = w;
        }
    }
    return result;
}
// 解析归档中的比较结论，供最外层以重算正文完整对照。
n::NativeStackEffectEvaluation ReadEvaluation(const V& value, unsigned decoderRevision)
{
    if (decoderRevision >= n::NativeStackEffectDecoderVectorLoads)
        Object(value, {"plan", "resolved", "gap", "postMatches", "verificationScope"});
    else Object(value, {"plan", "resolved", "gap", "postMatches"});
    n::NativeStackEffectEvaluation result{ReadPlan(Field(value, "plan"), decoderRevision), ReadResolution(Field(value, "resolved"), decoderRevision),
        ReadEnum(Field(value, "gap"), n::NativeStackGap::ResourceFailure), Flag(Field(value, "postMatches"))};
    if (decoderRevision >= n::NativeStackEffectDecoderVectorLoads)
        result.verificationScope = ReadEnum(Field(value, "verificationScope"),
            decoderRevision >= n::NativeStackEffectDecoderSse2Context ?
                n::NativeStackEffectEvaluation::VerificationScope::ObservedScalarAndSse2State :
                n::NativeStackEffectEvaluation::VerificationScope::StackRelatedStateOnlyVectorUnobserved);
    return result;
}
// 按 JSON 含义完整比较：对象键序无关，数组顺序、标量类型和字段值必须一致。
// 本契约所有对象已先核对固定键集合，不能用此比较跳过重复键检查。
bool Equal(const V& a, const V& b)
{
    if (a.type() != b.type()) {
        return false;
    }
    switch (a.type()) {
    case JsonType::Null:
        return true;
    case JsonType::Bool:
        return Flag(a) == Flag(b);
    case JsonType::String:
        return Text(a) == Text(b);
    case JsonType::Array: {
        const auto& aa = Array(a);
        const auto& bb = Array(b);
        if (aa.size() != bb.size()) {
            return false;
        }
        for (std::size_t i = 0; i < aa.size(); ++i) {
            if (!Equal(aa[i], bb[i])) {
                return false;
            }
        }
        return true;
    }
    case JsonType::Object: {
        if (a.asObject()->size() != b.asObject()->size()) {
            return false;
        }
        for (const auto& item : *a.asObject()) {
            const auto* other = b.find(item.first);
            if (!other || !Equal(item.second, *other)) {
                return false;
            }
        }
        return true;
    }
    default:
        return false; // 本正文不使用 JSON number 标量。
    }
}
} // namespace

// 写侧入口：序列化调用方的完整 evidence，不在此授予执行/帧资格。
JsonValue NativeStackInstructionEffectsDocument(const n::NativeStackEffectEvidence& evidence)
{
    return V::makeObject({{"kind", V::makeString("native-stack-instruction-effects-v2")}, {"input", Input(evidence.input)},
        {"post", Snapshot(evidence.post, evidence.input.decoderRevision >= n::NativeStackEffectDecoderSse2Context)},
        {"evaluation", Evaluation(evidence.evaluation, evidence.input.decoderRevision)}});
}

// 读侧入口：先严格解析声明，再从原快照重算并完整对照，成功才交出自持有值。
bool DecodeNativeStackInstructionEffectsDocument(const JsonValue& document, n::NativeStackEffectEvidence& output,
    bool* resourceFailure) noexcept
{
    output = {};
    if (resourceFailure) {
        *resourceFailure = false;
    }
    try {
        Object(document, {"kind", "input", "post", "evaluation"});
        Require(Text(Field(document, "kind")) == "native-stack-instruction-effects-v2");
        n::NativeStackEffectEvidence decoded;
        decoded.input = ReadInput(Field(document, "input"));
        decoded.post = ReadSnapshot(Field(document, "post"), decoded.input.decoderRevision >= n::NativeStackEffectDecoderSse2Context);
        // 先解析全部声明字段；仅重算会漏过枚举、容量、重复键和精确结构检查。
        decoded.evaluation = ReadEvaluation(Field(document, "evaluation"), decoded.input.decoderRevision);
        decoded.evaluation = n::EvaluateNativeStackInstructionEffects(decoded.input, decoded.post);
        Require(Equal(document, NativeStackInstructionEffectsDocument(decoded)));
        output = std::move(decoded);
        return true;
    } catch (const std::bad_alloc&) {
        if (resourceFailure) {
            *resourceFailure = true;
        }
        return false;
    } catch (const std::length_error&) {
        if (resourceFailure) {
            *resourceFailure = true;
        }
        return false;
    } catch (const std::exception&) {
        return false;
    }
}

} // namespace Ksword::Evidence
