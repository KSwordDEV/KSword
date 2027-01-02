#include "SourceRules.h"
#include "SourceRuleRelease.h"

#include <algorithm>
#include <array>
#include <fstream>
#include <initializer_list>
#include <limits>
#include <map>
#include <new>
#include <optional>
#include <set>
#include <stdexcept>
#include <tuple>
#include <utility>

#if defined(_M_X64) && !defined(_M_ARM64EC)
#include <emmintrin.h>
#endif

#ifndef NOMINMAX
#define NOMINMAX // 本单元使用标准库容量推导，避免Windows宏替换min/max。
#endif
#include <Windows.h>
#include <bcrypt.h>

#pragma comment(lib, "bcrypt.lib")

namespace Ksword::BehaviorAnalysis::Rules {
namespace source_rule_detail {

// 装载期把合法IR准备为固定种类节点，运行时不以未知字符串默认成OR。
enum class Op { Field, String, ReadUInt, FileSize, And, Or, Not, AtLeast };
enum class SigmaEvent { ProcessStart, ImageLoad, FileCreation, RegistrySet };
enum class TokenKind : std::uint8_t { Literal, Any, Star, WinDash };
using Scalar = std::array<wchar_t, 2>; // 一个 Unicode 标量。补充平面保留完整代理对，NUL 是有效字面值。
struct Token {
    TokenKind kind = TokenKind::Literal;
    Scalar units{};
};
struct Expected {
    bool null = false; // 显式JSON null，不与空字符串合并。
    bool literalContains = false;
    bool deviceReference = false; // 设备命名空间不能拿盘符原文反证。
    bool registryAlias = false; // 其它根名称写法不借 HKLM 字面差异推导否定。
    std::vector<Token> tokens; // 已处理Sigma转义及匹配模式的通配序列。
};
struct Node {
    Op op = Op::And; // 已验证的精确操作。
    std::string field, mode; // Sigma字段和模式，或固定整数读取的格式和比较符。
    bool all = false, cased = false, windash = false;
    bool literalList = false; // 长 contains 列表中有可以按首字符查询的字面条件。
    std::uint64_t offset = 0;
    std::uint32_t expectedInteger = 0;
    std::uint64_t expectedFileSize = 0;
    unsigned width = 0;
    bool bigEndian = false;
    std::size_t count = 0, stringIndex = 0; // 量词阈值或YARA字符串索引。
    std::vector<Expected> values; // Sigma已准备的标量条件。
    std::vector<Node> args; // 原AST子节点，不展开量词为重复副本。
};
struct Pattern {
    std::vector<std::uint8_t> values, masks; // 每个模式字节及其有效nibble掩码。
    std::array<std::array<std::uint8_t, 2>, 8> requiredPairs{}; // ASCII 中相邻且完全确定的前八对。
    std::size_t pairCount = 0;
    bool ascii = true, wide = false, nocase = false, fullword = false; // 原修饰符。
};
struct Plan {
    Node root; // 已校验的根条件。
    SigmaEvent sigmaEvent = SigmaEvent::ProcessStart; // 仅 Sigma 使用，经原 logsource 验证。
    std::vector<Pattern> patterns; // YARA按声明顺序准备的字节模式。
    bool requiresCompleteFile = false; // 任意分支含file-size时，内存入口整条保持Unknown。
};
} // namespace source_rule_detail

namespace {
using V = Evidence::JsonValue;
using namespace source_rule_detail;

// 输入仅在本函数复制；调用方需要非空字符串时单独校验，不能把类型错当空值。
std::string Text(const V* value)
{
    std::string result; // 返回拥有型原文本。
    if (value) value->tryGetString(result);
    return result;
}

// 严格读取非空文本，用于来源身份和必需声明；失败交给整库错误路径。
std::string Required(const V& value, std::string_view key)
{
    const auto* member = value.find(key); // 当前对象的实际成员。
    if (!member || member->type() != Evidence::JsonType::String || Text(member).empty())
        throw std::invalid_argument("missing-text:" + std::string(key));
    return Text(member);
}

// 布尔修饰符可省略为契约默认值，但已存在的错类型不能静默回退。
bool Flag(const V& value, std::string_view key, bool fallback = false)
{
    const auto* member = value.find(key); // 原可选修饰符。
    bool result = fallback; // 缺省时沿既有IR默认语义。
    if (member && !member->tryGetBool(result))
        throw std::invalid_argument("invalid-bool:" + std::string(key));
    return result;
}

// 非负整数必须仍是JSON number，不能以字符串或负数冒充版本及数量。
std::uint64_t Number(const V* value)
{
    std::uint64_t result = 0; // 无损读取的整数。
    if (!value || (value->type() != Evidence::JsonType::UInt && value->type() != Evidence::JsonType::Int) ||
        !value->tryGetU64(result))
        throw std::invalid_argument("invalid-unsigned-number");
    return result;
}

// 只对IR操作对象检查成员集合，来源元数据允许保留其它可追溯字段。
void Keys(const V& value, std::initializer_list<std::string_view> allowed)
{
    const auto* object = value.asObject(); // 当前IR节点的原成员表。
    if (!object) throw std::invalid_argument("expected-object");
    for (const auto& [key, unused] : *object)
    {
        (void)unused;
        if (std::find(allowed.begin(), allowed.end(), key) == allowed.end())
            throw std::invalid_argument("unsupported-member:" + key);
    }
}

// 解析一个十六进制nibble；仅问号表示通配，其它非法字符由调用者拒绝。
int Nibble(char byte)
{
    if (byte >= '0' && byte <= '9') return byte - '0';
    if (byte >= 'a' && byte <= 'f') return byte - 'a' + 10;
    if (byte >= 'A' && byte <= 'F') return byte - 'A' + 10;
    return -1;
}

// SHA字段保留原字符串，但必须恰为256位十六进制；不把它当签名或来源认证。
bool ValidSha(std::string_view text)
{
    return text.size() == 64 && std::all_of(text.begin(), text.end(), [](char byte) {
        return Nibble(byte) >= 0;
    });
}

// 流式计算实际完整原字节的摘要，单次HashData长度受平台ULONG表示能力约束。
std::string Sha256(std::string_view bytes)
{
    BCRYPT_ALG_HANDLE algorithm = nullptr; // 本次CNG算法句柄。
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
        throw std::runtime_error("source-rules-hash-open");
    BCRYPT_HASH_HANDLE hash = nullptr; // 可分块更新的散列状态。
    auto status = BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0); // CNG拥有对象缓冲。
    std::size_t offset = 0; // 已加入摘要的字节数。
    while (status >= 0 && offset < bytes.size())
    {
        const auto count = static_cast<ULONG>(std::min(bytes.size() - offset,
            static_cast<std::size_t>(std::numeric_limits<ULONG>::max()))); // 本轮平台可表示长度。
        status = BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data() + offset)), count, 0);
        offset += count;
    }
    std::array<UCHAR, 32> digest{}; // SHA256固定输出，并非输入包大小限制。
    if (status >= 0) status = BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0);
    if (hash) BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (status < 0) throw std::runtime_error("source-rules-hash");
    constexpr char digits[] = "0123456789abcdef"; // 输出规范小写十六进制。
    std::string result; // 完整摘要文本。
    for (const auto byte : digest)
    {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 15]);
    }
    return result;
}

// 分块读取整个文件，不设规则条数或32MiB文件上限；容量和分配失败单独报告。
std::string Read(const std::filesystem::path& path)
{
    std::ifstream input(SourceRuleFileReadPath(path), std::ios::binary); // 描述符/原IR也使用同一长路径只读入口。
    if (!input) throw std::runtime_error("source-rules-unavailable");
    std::string bytes; // 返回实际读到的完整包原字节。
    std::array<char, 65536> block{}; // IO块大小，不限制文件总大小。
    while (input)
    {
        input.read(block.data(), static_cast<std::streamsize>(block.size()));
        const auto count = static_cast<std::size_t>(input.gcount()); // 本轮实际读取字节数。
        if (input.bad()) throw std::runtime_error("source-rules-read");
        if (count > bytes.max_size() - bytes.size()) throw std::length_error("source-rules-capacity");
        bytes.append(block.data(), count);
    }
    if (!input.eof()) throw std::runtime_error("source-rules-read");
    if (bytes.empty()) throw std::runtime_error("source-rules-empty");
    return bytes;
}

// 容器、字符串和节点容量由实际输入及类型可表示容量推导，不改全局JSON默认。
Evidence::JsonLimits ParseLimits(std::size_t bytes)
{
    Evidence::JsonLimits limits; // 保留默认的独立语法深度限制。
    limits.maxStringBytes = std::min(bytes, std::string{}.max_size());
    limits.maxContainerItems = std::min({bytes, Evidence::JsonArray{}.max_size(), Evidence::JsonObject{}.max_size()});
    limits.maxTotalNodes = bytes; // 每个JSON值至少占一个输入字节。
    limits.maxTotalBytes = bytes;
    const auto maximum = std::numeric_limits<std::size_t>::max(); // 饱和推导避免乘法溢出。
    limits.maxEstimatedNodeBytes = bytes > maximum / sizeof(V) ? maximum : bytes * sizeof(V);
    return limits;
}

// UTF-8 lengths for the five Sigma windash alternatives only. Use one
// character class per position instead of materializing a cartesian product.
std::size_t WinDashBytes(std::string_view text, std::size_t index)
{
    if (text[index] == '-' || text[index] == '/') return 1;
    if (text.size() - index < 3 || text[index] != '\xE2' || text[index + 1] != '\x80') return 0;
    const auto tail = static_cast<unsigned char>(text[index + 2]);
    return tail >= 0x93 && tail <= 0x95 ? 3 : 0;
}

std::size_t ScalarBytes(unsigned char lead)
{
    return lead < 0x80 ? 1 : lead >= 0xC2 && lead <= 0xDF ? 2 :
        lead >= 0xE0 && lead <= 0xEF ? 3 : lead >= 0xF0 && lead <= 0xF4 ? 4 : 0;
}

// 调用方给出单个标量的边界。显式长度也适用于内嵌 NUL。
bool DecodeScalar(std::string_view text, Scalar& units)
{
    if (text.size() == 1 && static_cast<unsigned char>(text.front()) < 0x80)
    {
        units[0] = static_cast<wchar_t>(text.front());
        return true;
    }
    return ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), units.data(), static_cast<int>(units.size())) > 0;
}

// 按Sigma规则处理反斜杠、星号和问号；模式附加的星号不改变原转义。
Expected PrepareExpected(const V& value, std::string_view mode, bool windash)
{
    Expected expected; // 本次值对应的已准备条件。
    if (windash && value.type() != Evidence::JsonType::String)
        throw std::invalid_argument("invalid-windash-value");
    if (value.isNull())
    {
        if (mode != "equals") throw std::invalid_argument("unsupported-null-mode");
        expected.null = true;
        return expected;
    }
    std::string text; // 保留字符串或无损标量的规范文本。
    if (value.type() == Evidence::JsonType::String) text = Text(&value);
    else if (value.type() == Evidence::JsonType::Bool)
    {
        bool boolean = false; // 原布尔标量的值，不构造中间JSON对象。
        value.tryGetBool(boolean);
        text = boolean ? "true" : "false";
    }
    else if (value.type() == Evidence::JsonType::UInt || value.type() == Evidence::JsonType::Int)
        text = Evidence::WriteJson(value);
    else throw std::invalid_argument("unsupported-sigma-value");
    const auto addStar = [&] {
        if (expected.tokens.empty() || expected.tokens.back().kind != TokenKind::Star)
            expected.tokens.push_back({TokenKind::Star});
    }; // 合并相邻星号，避免无语义重复工作。
    if (mode == "contains" || mode == "endswith") addStar();
    for (std::size_t index = 0; index < text.size(); ++index)
    {
        const auto byte = static_cast<unsigned char>(text[index]); // 原模式字节。
        if (windash) {
            if (const auto length = WinDashBytes(text, index)) {
                expected.tokens.push_back({TokenKind::WinDash});
                index += length - 1;
                continue;
            }
        }
        if (byte == '\\' && index + 1 < text.size() &&
            (text[index + 1] == '*' || text[index + 1] == '?' || text[index + 1] == '\\'))
            expected.tokens.push_back({TokenKind::Literal, {static_cast<wchar_t>(text[++index])}});
        else if (byte == '*') addStar();
        else if (byte == '?') expected.tokens.push_back({TokenKind::Any});
        else
        {
            const auto length = ScalarBytes(byte);
            Token literal;
            if (!length || length > text.size() - index ||
                !DecodeScalar(std::string_view(text).substr(index, length), literal.units))
                throw std::invalid_argument("invalid-sigma-literal-utf8");
            expected.tokens.push_back(literal);
            index += length - 1;
        }
    }
    if (mode == "contains" || mode == "startswith") addStar();
    return expected;
}

// 准备YARA字节及掩码；不支持的hex组合必须显式拒绝，不能放宽为任意字节。
Pattern PreparePattern(const SourceRule::ByteString& string)
{
    Pattern pattern; // 原模式的只读执行形式。
    pattern.ascii = string.ascii;
    pattern.wide = string.wide;
    pattern.nocase = string.nocase;
    pattern.fullword = string.fullword;
    if (string.hex.empty() || string.hex.size() % 2 || (!string.ascii && !string.wide))
        throw std::invalid_argument("invalid-byte-pattern");
    bool masked = false; // 掩码与文本修饰符混用不在现有转换契约内。
    for (std::size_t index = 0; index < string.hex.size(); index += 2)
    {
        unsigned value = 0, mask = 0; // 当前模式字节和有效位。
        for (std::size_t part = 0; part < 2; ++part)
        {
            const auto byte = string.hex[index + part]; // 当前nibble原字符。
            const auto digit = Nibble(byte); // 问号之外的字符必须合法。
            if (digit < 0 && byte != '?') throw std::invalid_argument("invalid-hex-nibble");
            value = (value << 4) | static_cast<unsigned>(digit < 0 ? 0 : digit);
            mask = (mask << 4) | (digit < 0 ? 0u : 15u);
            masked = masked || digit < 0;
        }
        pattern.values.push_back(static_cast<std::uint8_t>(value));
        pattern.masks.push_back(static_cast<std::uint8_t>(mask));
        const auto last = pattern.values.size() - 1;
        if (pattern.ascii && pattern.pairCount < pattern.requiredPairs.size() && last &&
            mask == 0xFF && pattern.masks[last - 1] == 0xFF)
            pattern.requiredPairs[pattern.pairCount++] = {pattern.values[last - 1], pattern.values[last]};
    }
    if (masked && (string.wide || string.nocase || string.fullword))
        throw std::invalid_argument("unsupported-masked-string-modifier");
    if (string.wide && pattern.values.size() > std::numeric_limits<std::size_t>::max() / 2)
        throw std::length_error("wide-pattern-capacity");
    return pattern;
}

// 递归检查整个AST并准备节点；深度由本地JSON语法限制独立约束。
Node PrepareNode(const V& value, const SourceRule& rule, std::set<std::string>& fields,
    bool& requiresCompleteFile)
{
    Node node; // 本节点只有完整合法后才返回给父节点。
    const auto op = Required(value, "op"); // 不为缺失或未知操作设置执行默认。
    if (op == "field" && rule.kind == "sigma")
    {
        Keys(value, {"op", "field", "mode", "all", "cased", "windash", "values"});
        node.op = Op::Field;
        node.field = Required(value, "field");
        node.mode = Required(value, "mode");
        if (node.mode != "equals" && node.mode != "contains" && node.mode != "startswith" && node.mode != "endswith")
            throw std::invalid_argument("unsupported-field-mode:" + node.mode);
        node.all = Flag(value, "all");
        node.cased = Flag(value, "cased");
        node.windash = Flag(value, "windash");
        const auto* values = value.find("values"); // 原值列表必须存在且非空。
        if (!values || !values->asArray() || values->asArray()->empty())
            throw std::invalid_argument("invalid-field-values");
        for (const auto& item : *values->asArray())
        {
            auto expected = PrepareExpected(item, node.mode, node.windash);
            if ((node.field == "TargetFilename" || node.field == "TargetObject") &&
                item.type() == Evidence::JsonType::String)
            {
                auto text = Text(&item);
                for (auto& c : text) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
                expected.deviceReference = text.starts_with("\\device\\");
                expected.registryAlias = text.find("\\registry\\") != text.npos ||
                    text.find("hkey_") != text.npos || text.find("hklm:") != text.npos;
            }
            node.values.push_back(std::move(expected));
        }
        if (node.mode == "contains" && node.values.size() >= 16)
        {
            for (auto& expected : node.values)
            {
                const auto& tokens = expected.tokens;
                expected.literalContains = tokens.size() >= 3 && tokens.front().kind == TokenKind::Star &&
                    tokens.back().kind == TokenKind::Star &&
                    std::all_of(tokens.begin() + 1, tokens.end() - 1,
                        [](const Token& token) { return token.kind == TokenKind::Literal; });
                node.literalList |= expected.literalContains;
            }
        }
        fields.insert(node.field);
        return node;
    }
    if (op == "file-size")
    {
        if (rule.kind != "yara-bytes") throw std::invalid_argument("file-size-requires-yara-rule");
        Keys(value, {"op", "comparison", "value"});
        node.op = Op::FileSize;
        node.mode = Required(value, "comparison");
        if (node.mode != "==" && node.mode != "!=" && node.mode != "<" && node.mode != "<=" &&
            node.mode != ">" && node.mode != ">=") throw std::invalid_argument("unsupported-file-size-comparison");
        node.expectedFileSize = Number(value.find("value"));
        if (node.expectedFileSize > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
            throw std::invalid_argument("out-of-range-file-size-condition");
        requiresCompleteFile = true;
        return node;
    }
    if (op == "read-uint" && rule.kind == "yara-bytes")
    {
        Keys(value, {"op", "format", "offset", "comparison", "value"});
        node.op = Op::ReadUInt;
        node.field = Required(value, "format");
        node.mode = Required(value, "comparison");
        if (node.field == "uint8" || node.field == "uint8be") node.width = 1;
        else if (node.field == "uint16" || node.field == "uint16be") node.width = 2;
        else if (node.field == "uint32" || node.field == "uint32be") node.width = 4;
        else throw std::invalid_argument("unsupported-uint-format");
        node.bigEndian = node.field.ends_with("be");
        if (node.mode != "==" && node.mode != "!=" && node.mode != "<" && node.mode != "<=" &&
            node.mode != ">" && node.mode != ">=") throw std::invalid_argument("unsupported-uint-comparison");
        node.offset = Number(value.find("offset"));
        const auto expected = Number(value.find("value"));
        if (node.offset > INT64_MAX || expected >= (std::uint64_t{1} << (8 * node.width)))
            throw std::invalid_argument("out-of-range-uint-condition");
        node.expectedInteger = static_cast<std::uint32_t>(expected);
        return node;
    }
    if (op == "string" && rule.kind == "yara-bytes")
    {
        Keys(value, {"op", "id"});
        node.op = Op::String;
        const auto id = Required(value, "id"); // 精确区分大小写的YARA字符串引用。
        const auto found = std::find_if(rule.strings.begin(), rule.strings.end(), [&](const auto& string) {
            return string.id == id;
        });
        if (found == rule.strings.end()) throw std::invalid_argument("unknown-string-reference:" + id);
        node.stringIndex = static_cast<std::size_t>(found - rule.strings.begin());
        return node;
    }
    Keys(value, {"op", "args", "count"});
    if (op == "and") node.op = Op::And;
    else if (op == "or") node.op = Op::Or;
    else if (op == "not") node.op = Op::Not;
    else if (op == "atleast") node.op = Op::AtLeast;
    else throw std::invalid_argument("unsupported-ast:" + op);
    const auto* args = value.find("args"); // 布尔与量词都保留原非空操作数组。
    if (!args || !args->asArray() || args->asArray()->empty() ||
        (node.op == Op::Not && args->asArray()->size() != 1))
        throw std::invalid_argument("invalid-ast-arguments");
    if (node.op == Op::AtLeast)
    {
        const auto count = Number(value.find("count")); // 阈值可为零，不能截断成size_t。
        if (count > std::numeric_limits<std::size_t>::max()) throw std::length_error("count-capacity");
        node.count = static_cast<std::size_t>(count);
    }
    else if (value.find("count")) throw std::invalid_argument("unexpected-ast-count");
    for (const auto& child : *args->asArray())
        node.args.push_back(PrepareNode(child, rule, fields, requiresCompleteFile));
    return node;
}

// 从一条原IR构造规则和准备结果，原始source/ast仍完整保留以供归档详情。
SourceRule PrepareRule(const V& value)
{
    Keys(value, {"ruleId", "kind", "title", "titleZh", "summary", "summaryZh", "source", "ast", "fields", "strings", "originalCondition"});
    SourceRule rule; // 只在全部字段、引用及语义通过后发布。
    rule.ruleId = Required(value, "ruleId");
    rule.kind = Required(value, "kind");
    rule.title = Required(value, "title");
    rule.titleZh = Text(value.find("titleZh"));
    rule.summary = Text(value.find("summary"));
    rule.summaryZh = Text(value.find("summaryZh"));
    for (const auto key : {"titleZh", "summary", "summaryZh"})
        if (const auto* text = value.find(key); text && text->type() != Evidence::JsonType::String)
            throw std::invalid_argument("invalid-display-text");
    const auto* source = value.find("source"); // 原来源对象必须具备可核对的身份。
    const auto* ast = value.find("ast"); // 缺AST绝不准备一个默认真节点。
    if (!source || !source->asObject() || !ast) throw std::invalid_argument("invalid-rule-source-or-ast");
    rule.source = *source;
    rule.ast = *ast;
    const auto sourceId = Required(*source, "id"); // 种类与来源必须一致。
    Required(*source, "version");
    Required(*source, "path");
    Required(*source, "ruleId");
    if (!ValidSha(Required(*source, "fileSha256"))) throw std::invalid_argument("invalid-source-file-sha256");
    SigmaEvent sigmaEvent = SigmaEvent::ProcessStart;
    if (rule.kind == "sigma")
    {
        const auto* log = source->find("logsource");
        if (sourceId != "sigma" || !log || Required(*log, "product") != "windows")
            throw std::invalid_argument("unsupported-sigma-logsource");
        const auto category = Required(*log, "category");
        if (category == "image_load") sigmaEvent = SigmaEvent::ImageLoad;
        else if (category == "file_event") sigmaEvent = SigmaEvent::FileCreation;
        else if (category == "registry_set") sigmaEvent = SigmaEvent::RegistrySet;
        else if (category != "process_creation")
            throw std::invalid_argument("unsupported-sigma-logsource");
        Keys(*log, {"product", "category", "definition"});
        if (const auto* definition = log->find("definition"); definition && definition->type() != Evidence::JsonType::String)
            throw std::invalid_argument("invalid-logsource-definition");
        const auto* names = value.find("fields"); // 声明集合必须与实际AST读取集合相符。
        if (!names || !names->asArray()) throw std::invalid_argument("invalid-sigma-fields");
        for (const auto& name : *names->asArray())
        {
            if (name.type() != Evidence::JsonType::String || Text(&name).empty())
                throw std::invalid_argument("invalid-sigma-field-name");
            rule.fields.push_back(Text(&name));
        }
        if (value.find("strings")) throw std::invalid_argument("unexpected-sigma-strings");
    }
    else if (rule.kind == "yara-bytes")
    {
        if (sourceId != "yara-forge") throw std::invalid_argument("invalid-yara-source");
        if (value.find("fields")) throw std::invalid_argument("unexpected-yara-fields");
        if (const auto* condition = value.find("originalCondition"); condition && condition->type() != Evidence::JsonType::String)
            throw std::invalid_argument("invalid-original-condition");
        if (!ValidSha(Required(*source, "ruleSha256"))) throw std::invalid_argument("invalid-source-rule-sha256");
        const auto* strings = value.find("strings"); // 原字符串列表不能丢项或重复ID。
        if (!strings || !strings->asArray() || strings->asArray()->empty())
            throw std::invalid_argument("invalid-yara-strings");
        std::set<std::string> ids; // 按YARA语义精确区分大小写。
        for (const auto& item : *strings->asArray())
        {
            Keys(item, {"id", "hex", "ascii", "wide", "nocase", "fullword"});
            SourceRule::ByteString string; // 当前独立字符串声明。
            string.id = Required(item, "id");
            string.hex = Required(item, "hex");
            const auto identifier = [](unsigned char byte) { // YARA标识符的首字符集合。
                return (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') || byte == '_';
            };
            if (string.id.front() != '$' || string.id.size() < 2 || !identifier(static_cast<unsigned char>(string.id[1])) ||
                !std::all_of(string.id.begin() + 2, string.id.end(), [&](unsigned char byte) {
                    return identifier(byte) || (byte >= '0' && byte <= '9');
                }) || !ids.insert(string.id).second)
                throw std::invalid_argument("invalid-or-duplicate-string-id:" + string.id);
            string.ascii = Flag(item, "ascii", true);
            string.wide = Flag(item, "wide");
            string.nocase = Flag(item, "nocase");
            string.fullword = Flag(item, "fullword");
            rule.strings.push_back(std::move(string));
        }
    }
    else throw std::invalid_argument("unsupported-rule-kind:" + rule.kind);
    auto plan = std::make_shared<Plan>(); // 准备结果在发布后只读共享。
    for (const auto& string : rule.strings) plan->patterns.push_back(PreparePattern(string));
    std::set<std::string> fields; // AST实际读取的字段集合。
    plan->root = PrepareNode(rule.ast, rule, fields, plan->requiresCompleteFile);
    const std::set<std::string> declared(rule.fields.begin(), rule.fields.end()); // 去重只用于检查，不改原声明。
    if (rule.kind == "sigma" && (declared != fields || declared.size() != rule.fields.size()))
        throw std::invalid_argument("sigma-field-set-mismatch");
    if (sigmaEvent == SigmaEvent::ImageLoad && !fields.contains("ImageLoaded"))
        throw std::invalid_argument("sigma-image-load-without-loaded-path");
    if (sigmaEvent == SigmaEvent::FileCreation && !fields.contains("TargetFilename"))
        throw std::invalid_argument("sigma-file-event-without-target-filename");
    if (sigmaEvent == SigmaEvent::RegistrySet && !fields.contains("TargetObject"))
        throw std::invalid_argument("sigma-registry-set-without-target-object");
    plan->sigmaEvent = sigmaEvent;
    rule.prepared = std::move(plan);
    return rule;
}

// 每条规则独立计费，额度不足立即标记；调用者仍为该规则发布Unknown。
struct Work {
    std::size_t limit = 0, used = 0; // 本规则预算及实际已完成工作量。
    bool exhausted = false; // 单独区分缺字段与预算不足。
    bool Spend(std::size_t amount = 1)
    {
        if (exhausted || amount > limit - used)
        {
            exhausted = true;
            return false;
        }
        used += amount;
        return true;
    }
};

// ASCII 快速路径，也用于 YARA 原字节比较。
unsigned char Fold(unsigned char byte)
{
    return byte >= 'A' && byte <= 'Z' ? static_cast<unsigned char>(byte + ('a' - 'A')) : byte;
}

// 比较Windows来源字段名；计费覆盖实际检查过的名字字节。
bool SameName(std::string_view first, std::string_view second, Work& work)
{
    if (!work.Spend() || first.size() != second.size()) return false;
    for (std::size_t index = 0; index < first.size(); ++index)
        if (!work.Spend() || Fold(static_cast<unsigned char>(first[index])) != Fold(static_cast<unsigned char>(second[index])))
            return false;
    return true;
}

struct FieldValue {
    std::string_view text; // 仅借用本次事件的原文本。
    Quality quality = Quality::NotCollected; // 不以空文本伪造已采质量。
};

// 原字段优先，随后查有明确进程创建语义的canonical字段；不从名称或当前PID补值。
FieldValue FindField(const SandboxRuleEvent& event, std::string_view name, Work& work)
{
    if (event.eventType == "registry.etw")
    {
        // 只接收归档投影核验过的值，不把 TDH 二进制显示文本或事件摘要当成 Details。
        if (name == "TargetObject" && event.registrySet == RegistrySetState::Succeeded)
            return {event.targetObject, event.targetObjectQuality};
        if (name == "Details" && event.registrySet == RegistrySetState::Succeeded)
            return {event.registryDetails, event.registryDetailsQuality};
        return {};
    }
    if (event.eventType == "file.etw")
    {
        // 原文件事件无可信进程映像、命令行或用户字段，不能落入通用别名查询。
        if (name == "TargetFilename" && event.fileCreated)
            return {event.targetFilename, event.targetFilenameQuality};
        return {};
    }
    if (event.eventType == "image.load")
    {
        // 只有模块路径有原始来源。Image 是宿主进程，不能落入下方进程创建别名。
        if (name == "ImageLoaded") return {event.imageLoaded, event.imageLoadedQuality};
        return {};
    }
    const auto find = [&](std::string_view key) -> std::optional<FieldValue> {
        for (const auto& field : event.fields)
        {
            if (SameName(field.name, key, work)) return FieldValue{field.value, field.quality};
            if (work.exhausted) break;
        }
        return std::nullopt;
    }; // 借用同一事件字段，不复制或查现场。
    if (const auto value = find(name)) return *value;
    static constexpr std::pair<std::string_view, std::string_view> aliases[] = {
        {"CommandLine", "process.commandLine"}, {"CommandLine", "process.command_line"},
        {"Image", "process.image.path"}, {"Image", "process.imagePath"}, {"Image", "ImageName"},
        {"Image", "ImageFileName"}, {"Image", "image_path"},
        {"ParentImage", "process.parent.image.path"}, {"ParentImage", "parent.image.path"},
        {"ParentCommandLine", "process.parent.commandLine"}}; // 静态生命周期，不借用临时列表。
    for (const auto& [field, alias] : aliases)
    {
        if (work.exhausted) return {};
        if (field != name) continue;
        if (const auto value = find(alias)) return *value;
    }
    if (name == "CommandLine") return {event.commandLine, event.commandLineQuality};
    if (name == "Image") return {event.path, event.pathQuality}; // 仅在真正process.start事件准入后调用。
    return {};
}

// 跳过恰好一个合法UTF-8字符，问号及星号回退不能把多字节字符切成多个字符。
std::size_t NextCharacter(std::string_view text, std::size_t offset, Work& work, std::string& reason)
{
    if (offset >= text.size() || !work.Spend()) return offset;
    const auto lead = static_cast<unsigned char>(text[offset]); // 原UTF-8首字节。
    const auto length = ScalarBytes(lead);
    if (!length || length > text.size() - offset)
    {
        reason = "invalid-field-utf8";
        return offset;
    }
    for (std::size_t index = 1; index < length; ++index)
    {
        if (!work.Spend()) return offset;
        const auto byte = static_cast<unsigned char>(text[offset + index]); // 当前延续字节。
        if (byte < 0x80 || byte > 0xBF || (index == 1 &&
            ((lead == 0xE0 && byte < 0xA0) || (lead == 0xED && byte > 0x9F) ||
             (lead == 0xF0 && byte < 0x90) || (lead == 0xF4 && byte > 0x8F))))
        {
            reason = "invalid-field-utf8";
            return offset;
        }
    }
    return offset + length;
}

// Windows 序数忽略大小写，既不规范化也不展开多个字符。调用方已计入一次标量比较。
Truth EqualScalar(const Scalar& actual, const Scalar& expected, bool cased, Work& work, std::string& reason)
{
    if (actual == expected) return Truth::True;
    if (cased) return Truth::False;
    if (actual[0] < 0x80 && expected[0] < 0x80)
    {
        return Fold(static_cast<unsigned char>(actual[0])) == Fold(static_cast<unsigned char>(expected[0]))
            ? Truth::True : Truth::False;
    }
    if (!work.Spend()) return Truth::Unknown;
    const int order = ::CompareStringOrdinal(actual.data(), actual[1] ? 2 : 1,
        expected.data(), expected[1] ? 2 : 1, TRUE);
    if (!order)
    {
        reason = "unicode-ordinal-comparison-failed";
        return Truth::Unknown;
    }
    return order == CSTR_EQUAL ? Truth::True : Truth::False;
}

Truth MatchLiteral(std::string_view text, std::size_t& position, const Scalar& expected,
    bool cased, Work& work, std::string& reason)
{
    const auto lead = static_cast<unsigned char>(text[position]);
    const auto length = ScalarBytes(lead);
    if (!work.Spend(length - 1)) return Truth::Unknown; // 首字节已在 glob 主循环计费。
    Scalar actual{};
    if (!DecodeScalar(text.substr(position, length), actual))
    {
        reason = "unicode-scalar-conversion-failed";
        return Truth::Unknown;
    }
    const auto result = EqualScalar(actual, expected, cased, work, reason);
    if (result == Truth::True) position += length;
    return result;
}

// 带预算的Sigma glob；星号回退也计费，避免输入把匹配工作藏在单个AST节点后。
Truth Glob(std::string_view text, const Expected& expected, bool cased, Work& work, std::string& reason)
{
    // 保留不区分大小写模式的逐 token 基础预算，避免为此前的 ASCII 输入放宽预算。
    if (!cased && !work.Spend(expected.tokens.size())) return Truth::Unknown;
    std::size_t position = 0, tokenIndex = 0, retry = 0; // 输入、模式及最近星号回退位置。
    auto star = std::numeric_limits<std::size_t>::max(); // 未遇到星号时不允许重试。
    while (position < text.size())
    {
        if (!work.Spend()) return Truth::Unknown;
        if (tokenIndex < expected.tokens.size())
        {
            const auto& token = expected.tokens[tokenIndex]; // 当前模式token。
            if (token.kind == TokenKind::Star)
            {
                star = tokenIndex++;
                retry = position;
                continue;
            }
            if (token.kind == TokenKind::Any)
            {
                const auto next = NextCharacter(text, position, work, reason); // 问号恰好消费一个字符。
                if (next == position) return Truth::Unknown;
                position = next;
                ++tokenIndex;
                continue;
            }
            if (token.kind == TokenKind::WinDash)
            {
                const auto bytes = WinDashBytes(text, position);
                if (bytes) {
                    if (!work.Spend(bytes - 1)) return Truth::Unknown;
                    position += bytes;
                    ++tokenIndex;
                    continue;
                }
            }
            if (token.kind == TokenKind::Literal)
            {
                const auto match = MatchLiteral(text, position, token.units, cased, work, reason);
                if (match == Truth::Unknown) return match;
                if (match == Truth::True)
                {
                    ++tokenIndex;
                    continue;
                }
            }
        }
        if (star == std::numeric_limits<std::size_t>::max()) return Truth::False;
        const auto next = NextCharacter(text, retry, work, reason); // 星号按字符扩大匹配，而非截断UTF-8。
        if (next == retry) return Truth::Unknown;
        position = retry = next;
        tokenIndex = star + 1;
    }
    while (tokenIndex < expected.tokens.size())
    {
        if (!work.Spend()) return Truth::Unknown;
        if (expected.tokens[tokenIndex++].kind != TokenKind::Star) return Truth::False;
    }
    return Truth::True;
}

// 统一处理布尔和量词三值；叶节点由事件或内容调用方提供，同一AST不另写近似逻辑。
template<class Leaf>
Truth Evaluate(const Node& node, Work& work, Leaf& leaf)
{
    if (!work.Spend()) return Truth::Unknown;
    if (node.op == Op::Field || node.op == Op::String || node.op == Op::ReadUInt || node.op == Op::FileSize) return leaf(node);
    if (node.op == Op::Not)
    {
        const auto result = Evaluate(node.args.front(), work, leaf); // NOT保留未知。
        return result == Truth::Unknown ? result : result == Truth::True ? Truth::False : Truth::True;
    }
    if (node.op == Op::AtLeast && node.count == 0) return Truth::True;
    if (node.op == Op::AtLeast && node.count > node.args.size()) return Truth::False;
    std::size_t count = 0, unknown = 0, remaining = node.args.size(); // 已确认真、未知及尚未读取数量。
    for (const auto& child : node.args)
    {
        const auto result = Evaluate(child, work, leaf); // 只求值原条件实际需要的分支。
        if (work.exhausted) return Truth::Unknown;
        --remaining;
        count += result == Truth::True;
        unknown += result == Truth::Unknown;
        if (node.op == Op::And && result == Truth::False) return Truth::False;
        if (node.op == Op::Or && result == Truth::True) return Truth::True;
        if (node.op == Op::AtLeast && count >= node.count) return Truth::True;
        if (node.op == Op::AtLeast && count + unknown + remaining < node.count) return Truth::False;
    }
    if (unknown) return Truth::Unknown;
    if (node.op == Op::And) return Truth::True;
    if (node.op == Op::Or) return Truth::False;
    return count >= node.count ? Truth::True : Truth::False;
}

// 一个字段的值列表按原all/OR组合；Unknown只在已知值不能决定整体时保留。
// 只在当前规则求值期间借用已验证的节点和事件。原样计费，待结果确定后再构造需要保留的 JSON。
struct FieldComparison {
    const Node* node;
    FieldValue actual;
    Truth truth;
    bool invalidUtf8 = false;
};

// 按字段实际出现的标量建立有序位置表，查询工作量不随候选值中不同首字符的数量增长。
// 位置表仅属于当前字段比较，所有位置均保留，后缀失配不会跳过重叠起点。
struct LiteralSearch {
    struct Bucket {
        Scalar head;
        std::vector<std::size_t> positions;
    };
    std::vector<Scalar> text;
    std::vector<Bucket> index;

    // 排序和查询使用同一种序数语义。返回插入位置及是否找到相等标量。
    std::optional<std::pair<std::size_t, bool>> Locate(const Scalar& key, bool cased,
        Work& work, std::string& reason) const
    {
        std::size_t low = 0, high = index.size();
        while (low < high)
        {
            if (!work.Spend(2)) return std::nullopt; // 一次位置查询和一次系统比较。
            const auto middle = low + (high - low) / 2;
            const auto& head = index[middle].head;
            const auto order = ::CompareStringOrdinal(head.data(), head[1] ? 2 : 1,
                key.data(), key[1] ? 2 : 1, cased ? FALSE : TRUE);
            if (!order)
            {
                reason = "unicode-ordinal-comparison-failed";
                return std::nullopt;
            }
            if (order == CSTR_EQUAL) return std::pair{middle, true};
            if (order == CSTR_LESS_THAN) low = middle + 1;
            else high = middle;
        }
        return std::pair{low, false};
    }

    Truth Contains(const Expected& expected, bool cased, Work& work, std::string& reason)
    {
        const auto pattern = std::span(expected.tokens).subspan(1, expected.tokens.size() - 2);
        if (pattern.size() > text.size()) return Truth::False;
        if (index.empty())
        {
            for (std::size_t i = 0; i < text.size(); ++i)
            {
                const auto slot = Locate(text[i], cased, work, reason);
                if (!slot) { index.clear(); return Truth::Unknown; }
                const auto [position, found] = *slot;
                if (!work.Spend(1 + (found ? 0 : index.size() - position))) return Truth::Unknown;
                if (!found) index.insert(index.begin() + position, Bucket{text[i], {}});
                index[position].positions.push_back(i);
            }
        }
        const auto slot = Locate(pattern.front().units, cased, work, reason);
        if (!slot) return Truth::Unknown;
        if (!slot->second) return Truth::False;
        for (const auto start : index[slot->first].positions)
        {
            if (!work.Spend()) return Truth::Unknown;
            if (start > text.size() - pattern.size()) break;
            std::size_t i = 1;
            for (; i < pattern.size(); ++i)
            {
                if (!work.Spend()) return Truth::Unknown;
                const auto match = EqualScalar(text[start + i], pattern[i].units, cased, work, reason);
                if (match == Truth::Unknown) return match;
                if (match == Truth::False) break;
            }
            if (i == pattern.size()) return Truth::True;
        }
        return Truth::False;
    }
};

Truth CompareField(const Node& node, const SandboxRuleEvent& event, Work& work,
    std::string& reason, std::vector<FieldComparison>& comparisons)
{
    const auto actual = FindField(event, node.field, work); // 只借用当前已准入事件。
    if (work.exhausted) return Truth::Unknown;
    const bool target = event.eventType == "file.etw" && node.field == "TargetFilename" &&
        actual.quality == Quality::Known;
    const bool devicePath = target && actual.text.starts_with('\\');
    std::string_view input = actual.text; // 依据仍保存完整原文，比较只借用有资格的范围。
    if (devicePath)
    {
        if (!work.Spend(input.size())) return Truth::Unknown;
        const auto slash = input.find('\\', std::string_view("\\Device\\").size());
        if (slash == input.npos) { reason = "unknown-file-volume"; return Truth::Unknown; }
        input.remove_prefix(slash);
    }
    std::size_t inputScalars = 0;
    std::optional<LiteralSearch> search;
    if (actual.quality == Quality::Known)
    {
        if (node.literalList) search.emplace();
        std::string validationReason;
        for (std::size_t offset = 0; offset < input.size();)
        {
            const auto next = NextCharacter(input, offset, work, validationReason);
            if (work.exhausted) return Truth::Unknown; // 未读完整前不能比较或复制任何原文本。
            if (next == offset)
            {
                reason = validationReason;
                // 上游Known质量保持原值；非法文本既不复制也不替换，以独立原因明确拒绝。
                comparisons.push_back({&node, actual, Truth::Unknown, true});
                return Truth::Unknown;
            }
            if (search)
            {
                if (!work.Spend()) return Truth::Unknown;
                Scalar scalar{};
                if (!DecodeScalar(input.substr(offset, next - offset), scalar))
                {
                    reason = "unicode-scalar-conversion-failed";
                    return Truth::Unknown;
                }
                search->text.push_back(scalar);
            }
            ++inputScalars;
            offset = next;
        }
    }
    Truth result = node.all ? Truth::True : Truth::False; // AND/OR各自的初始值。
    for (const auto& expected : node.values)
    {
        if (!work.Spend()) return Truth::Unknown;
        Truth value = Truth::Unknown; // 未采质量永远不能自动变成False。
        const auto& tokens = expected.tokens;
        // 设备卷无法证明盘符或锚定前缀。只允许前导星号跨过未知卷；
        // 尾部命中有直接依据，未命中仅在固定后缀完全落在已知范围时可判 False。
        if (event.eventType == "registry.etw" && node.field == "TargetObject" &&
            actual.quality == Quality::Known && expected.registryAlias)
            reason = "unknown-registry-root-alias";
        else if (target && !expected.null && (expected.deviceReference ||
            (devicePath && (tokens.empty() || tokens.front().kind != TokenKind::Star))))
            reason = "unknown-file-volume";
        else if (search && expected.literalContains)
            value = search->Contains(expected, node.cased, work, reason);
        else if (actual.quality == Quality::Known)
            value = expected.null ? Truth::False : Glob(input, expected, node.cased, work, reason);
        else if (actual.quality == Quality::Null)
            value = expected.null ? Truth::True : Truth::False;
        else if (reason.empty()) reason = "unknown-field";
        if (work.exhausted) return Truth::Unknown;
        if (devicePath && !expected.null && value == Truth::False)
        {
            if (!work.Spend(tokens.size())) return Truth::Unknown;
            if (tokens.size() - 1 > inputScalars || std::any_of(tokens.begin() + 1, tokens.end(),
                    [](const Token& token) { return token.kind == TokenKind::Star; }))
            {
                value = Truth::Unknown;
                reason = "unknown-file-volume";
            }
        }
        if ((node.all && value == Truth::False) || (!node.all && value == Truth::True))
        {
            result = value;
            break;
        }
        if (value == Truth::Unknown) result = Truth::Unknown;
    }
    if (actual.quality == Quality::Known && !work.Spend(actual.text.size())) return Truth::Unknown; // 拥有型文本复制同样计费。
    comparisons.push_back({&node, actual, result});
    return result;
}

V ComparisonBasis(const FieldComparison& item)
{
    const auto& node = *item.node;
    const auto& actual = item.actual;
    Evidence::JsonObject comparison{{"field", V::makeString(node.field)}, {"mode", V::makeString(node.mode)},
        {"value", !item.invalidUtf8 && actual.quality == Quality::Known ? V::makeString(std::string(actual.text)) : V::makeNull()},
        {"quality", V::makeUInt(static_cast<std::uint64_t>(actual.quality))},
        {"truth", V::makeString(item.truth == Truth::True ? "true" : item.truth == Truth::False ? "false" : "unknown")}};
    if (item.invalidUtf8)
    {
        comparison.emplace_back("reason", V::makeString("invalid-field-utf8"));
        comparison.emplace_back("valueBytes", V::makeUInt(actual.text.size()));
    }
    else if (node.windash) comparison.emplace_back("windash", V::makeBool(true));
    return V::makeObject(std::move(comparison));
}

// YARA fullword定义的词字符是ASCII字母或数字，不能由当前C运行时区域改变。
bool Word(std::uint8_t byte)
{
    return (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9');
}

// 两个独立的 16 位键空间，无哈希碰撞。大小写折叠与完整扫描使用同一函数。
std::size_t PairBit(std::uint8_t first, std::uint8_t second, bool nocase)
{
    if (nocase) return 65536u + 256u * Fold(first) + Fold(second);
    return 256u * first + second;
}

struct ByteResult {
    Truth truth = Truth::Unknown; // 完整扫描无匹配才为False。
    std::size_t offset = 0; // True时为本次输入span内的偏移，不冒充归档绝对地址。
    bool wide = false; // 记录实际命中的编码形式。
};

// 按指定编码扫描字节，字符、wide零字节、边界检查与候选推进均使用真实预算。
ByteResult ScanPattern(const Pattern& pattern, bool wide, std::span<const std::uint8_t> bytes, Work& work,
    std::size_t start = 0)
{
    const std::size_t stride = wide ? 2 : 1; // wide逐字节插入零，不使用UTF-16替换转换。
    const auto length = pattern.values.size() * stride; // 装载时已检查wide乘法容量。
    if (length > bytes.size() || start > bytes.size() - length) return {Truth::False, 0, wide};
    const auto last = bytes.size() - length; // 最后可容纳完整模式的候选位置。
#if defined(_M_X64) && !defined(_M_ARM64EC)
    // x64 基线 SSE2。仅 ASCII 字母可忽略大小写位，标点和非 ASCII 字节仍须精确比较。
    const auto first = pattern.values.front();
    const auto folded = Fold(first);
    const auto mask = pattern.nocase && folded >= 'a' && folded <= 'z' ? 0xDF : pattern.masks.front();
    const auto masks = _mm_set1_epi8(static_cast<char>(mask));
    const auto wanted = _mm_set1_epi8(static_cast<char>(first & mask));
#endif
    // 模式非空，last 必小于 SIZE_MAX。wide 同样逐字节尝试起点。
    for (std::size_t offset = start; offset <= last;)
    {
#if defined(_M_X64) && !defined(_M_ARM64EC)
        // 只在完整的 16 个起点上筛一次。首字节全部失败时每处恰好消耗起点及首字节各 1。
        // 有候选或预算不足则走原循环，保留命中顺序、奇数预算末步和边界检查的扣费。
        if ((offset - start) % 16 == 0 && last - offset >= 15 && !work.exhausted && work.limit - work.used >= 32)
        {
            const auto block = _mm_loadu_si128(reinterpret_cast<const __m128i*>(bytes.data() + offset));
            if (!_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_and_si128(block, masks), wanted)))
            {
                work.Spend(32);
                offset += 16;
                continue;
            }
        }
#endif
        if (!work.Spend()) return {};
        bool equal = true; // 只有所有模式字节均满足才能进入边界检查。
        for (std::size_t index = 0; index < pattern.values.size(); ++index)
        {
            if (!work.Spend()) return {};
            const auto actual = bytes[offset + index * stride]; // 当前已核验输入字节。
            const auto expected = pattern.values[index]; // 已准备字面值。
            if ((pattern.nocase ? Fold(actual) != Fold(expected) : (actual & pattern.masks[index]) != expected))
            {
                equal = false;
                break;
            }
            if (wide)
            {
                if (!work.Spend()) return {};
                if (bytes[offset + index * stride + 1] != 0)
                {
                    equal = false;
                    break;
                }
            }
        }
        if (equal && pattern.fullword)
        {
            if (offset >= stride)
            {
                if (!work.Spend(stride)) return {};
                equal = !Word(bytes[offset - stride]) || (wide && bytes[offset - 1] != 0);
            }
            if (equal && bytes.size() - (offset + length) >= stride)
            {
                if (!work.Spend(stride)) return {};
                equal = !Word(bytes[offset + length]) || (wide && bytes[offset + length + 1] != 0);
            }
        }
        if (equal) return {Truth::True, offset, wide};
        ++offset;
    }
    return {Truth::False, 0, wide};
}

// 同一字符串的ascii/wide按OR组合；前一种扫描未完成时不能宣称整体False。
ByteResult MatchPattern(const Pattern& pattern, std::span<const std::uint8_t> bytes, Work& work, SourcePairIndex* index)
{
    const auto scan = [&](bool wide) -> ByteResult {
        if (index && pattern.values.size() <= bytes.size() / (wide ? 2u : 1u))
        {
            // wide 不允许掩码，每个字符及其紧邻的零都是必要条件。两种编码分别证明排除。
            const auto count = wide ? (std::min)(pattern.values.size(), pattern.requiredPairs.size()) : pattern.pairCount;
            for (std::size_t i = 0; i < count; ++i)
            {
                if (!work.Spend()) return {};
                const auto first = wide ? pattern.values[i] : pattern.requiredPairs[i][0];
                const auto second = wide ? std::uint8_t{0} : pattern.requiredPairs[i][1];
                if (index->excludes(first, second, pattern.nocase)) return {Truth::False, 0, wide};
            }
        }
        return ScanPattern(pattern, wide, bytes, work);
    };
    ByteResult result{Truth::False, 0, false}; // 未启用的形式不参与匹配。
    if (pattern.ascii)
    {
        result = scan(false);
        if (result.truth != Truth::False) return result;
    }
    if (pattern.wide) result = scan(true);
    return result;
}

// 只延续已求值为真的声明。仍对完整选区调用原匹配器，避免在续查位置制造 fullword 边界。
// 各声明按原 ASCII、wide 顺序报告；ASCII 已经查完才可能以 wide 作为原首处。
void ContinueByteHits(const SourceRule& rule, std::span<const std::uint8_t> bytes, std::size_t ruleRemaining,
    SourceOccurrenceBudget& budget, SourceRuleMatch& match)
{
    const auto reason = budget.remainingWork < ruleRemaining ? "total-budget" : "rule-budget";
    Work work{(std::min)(ruleRemaining, budget.remainingWork)};
    auto initial = std::move(match.byteHits);
    match.byteHits.clear();
    match.byteHits.reserve(initial.size());
    match.occurrenceChecks.reserve(initial.size());
    for (auto& first : initial)
    {
        const auto index = first.patternIndex;
        const auto& pattern = rule.prepared->patterns[index];
        const auto& id = rule.strings[index].id;
        auto wide = first.wide;
        auto start = first.offset + 1; // 非空模式的命中起点必小于输入长度。允许重叠。
        match.byteHits.push_back(std::move(first));
        auto& check = match.occurrenceChecks.emplace_back();
        const auto before = work.used;
        for (;;)
        {
            const auto next = ScanPattern(pattern, wide, bytes, work, start);
            if (next.truth == Truth::Unknown)
            {
                check.reason = reason;
                break;
            }
            if (next.truth == Truth::False)
            {
                if (wide || !pattern.wide) break;
                wide = true;
                start = 0;
                continue;
            }
            // 多查到一处才确认截断。预算先耗尽时只报告对应预算原因。
            if (check.reported == budget.perString || !budget.remainingHits)
            {
                check.reason = check.reported == budget.perString ? "occurrence-limit" : "total-limit";
                break;
            }
            if (!work.Spend(id.size())) // 复制声明名也受追加工作上限约束。
            {
                check.reason = reason;
                break;
            }
            match.byteHits.push_back({id, next.offset, pattern.values.size() * (wide ? 2u : 1u), wide, index});
            --budget.remainingHits;
            ++check.reported;
            start = next.offset + 1;
        }
        check.workUsed = work.used - before;
    }
    budget.remainingWork -= work.used;
}

// This is a standalone, already selected buffer. Its beginning is offset
// zero. Never follow an offset into the source file or a live address space.
Truth CompareUnsigned(const Node& node, std::span<const std::uint8_t> bytes, Work& work,
    std::string& reason, Evidence::JsonArray& basis)
{
    const bool available = node.offset <= bytes.size() && node.width <= bytes.size() - node.offset;
    std::uint32_t observed = 0;
    Truth result = Truth::Unknown;
    if (!available) reason = "input-range-unavailable";
    else {
        if (!work.Spend(node.width)) return Truth::Unknown;
        const auto input = bytes.subspan(static_cast<std::size_t>(node.offset), node.width);
        for (unsigned i = 0; i < node.width; ++i) {
            const auto octet = input[node.bigEndian ? i : node.width - i - 1];
            observed = (observed << 8) | octet;
        }
        const auto expected = node.expectedInteger;
        const bool match = node.mode == "==" ? observed == expected : node.mode == "!=" ? observed != expected :
            node.mode == "<" ? observed < expected : node.mode == "<=" ? observed <= expected :
            node.mode == ">" ? observed > expected : observed >= expected;
        result = match ? Truth::True : Truth::False;
    }
    basis.push_back(V::makeObject({{"op", V::makeString("read-uint")}, {"format", V::makeString(node.field)},
        {"offset", V::makeUInt(node.offset)}, {"comparison", V::makeString(node.mode)},
        {"value", V::makeUInt(node.expectedInteger)}, {"observed", available ? V::makeUInt(observed) : V::makeNull()},
        {"truth", V::makeString(!available ? "unknown" : result == Truth::True ? "true" : "false")}}));
    return result;
}

// 仅完整已校验文件入口允许调用，长度来自同次完整span，不读取其它文件或现场。
Truth CompareFileSize(const Node& node, std::span<const std::uint8_t> bytes, Work& work,
    Evidence::JsonArray& basis)
{
    if (!work.Spend()) return Truth::Unknown;
    const auto actual = static_cast<std::uint64_t>(bytes.size());
    const auto expected = node.expectedFileSize;
    const bool matched = node.mode == "==" ? actual == expected : node.mode == "!=" ? actual != expected :
        node.mode == "<" ? actual < expected : node.mode == "<=" ? actual <= expected :
        node.mode == ">" ? actual > expected : actual >= expected;
    const auto truth = matched ? Truth::True : Truth::False;
    basis.push_back(V::makeObject({{"op", V::makeString("file-size")}, {"actual", V::makeUInt(actual)},
        {"comparison", V::makeString(node.mode)}, {"value", V::makeUInt(expected)},
        {"truth", V::makeString(matched ? "true" : "false")}}));
    return truth;
}

// 对所有调用端使用同一结果身份和来源，后续只附加本次求值真值及依据。
SourceRuleMatch MakeMatch(const SourceRule& rule)
{
    SourceRuleMatch match; // 返回拥有型显示字段和只读共享的原来源JSON。
    match.ruleId = rule.ruleId;
    match.kind = rule.kind;
    match.title = rule.title;
    match.titleZh = rule.titleZh;
    match.sourceId = Text(rule.source.find("id"));
    match.sourceRuleId = Text(rule.source.find("ruleId"));
    match.source = rule.source;
    return match;
}

// 来源类别由规则决定，不能由字段同名、API 请求或事件显示名称推导。
Truth EligibleEvent(const SandboxRuleEvent& event, SigmaEvent category, Work& work, std::string& reason)
{
    if (!work.Spend()) return Truth::Unknown;
    if (event.eventTypeQuality != Quality::Known)
    {
        reason = "unknown-event-type";
        return Truth::Unknown;
    }
    if (!work.Spend(event.eventType.size())) return Truth::Unknown;
    const auto type = category == SigmaEvent::RegistrySet ? "registry.etw" :
        category == SigmaEvent::FileCreation ? "file.etw" :
        category == SigmaEvent::ImageLoad ? "image.load" : "process.start";
    if (event.eventType != type) return Truth::False;
    if (event.sourceQuality != Quality::Known || event.eligibleQuality != Quality::Known)
    {
        reason = "unknown-event-source-or-eligibility";
        return Truth::Unknown;
    }
    if (!work.Spend(event.source.size())) return Truth::Unknown;
    if (category == SigmaEvent::RegistrySet)
    {
        const auto status = SourceRegistrySetEligibility(event);
        if (status == Truth::Unknown)
            reason = event.registrySet == RegistrySetState::DescriptorUnknown ?
                "unknown-registry-set-descriptor" : "unknown-registry-set-status";
        return status;
    }
    if (category == SigmaEvent::FileCreation)
    {
        const auto status = SourceFileCreationEligibility(event);
        if (status == Truth::Unknown) reason = "unknown-file-creation-descriptor";
        return status; // 不执行条件树，否定、零量词均不能把旧档缺组变成命中。
    }
    const bool eligible = category == SigmaEvent::ImageLoad ? IsSourceImageLoadEvent(event) : IsSourceProcessStartEvent(event);
    return eligible ? Truth::True : Truth::False;
}
} // namespace

// 两个消费入口共用同一来源判据；关联材料由正式归档读侧核验后才可投影。
bool IsSourceProcessStartEvent(const SandboxRuleEvent& event)
{
    if (event.eventTypeQuality != Quality::Known || event.sourceQuality != Quality::Known ||
        event.eligibleQuality != Quality::Known || event.eventType != "process.start" || !event.eligible)
    {
        return false;
    }
    if (event.source == "ksword-etw-v1") return true;
    return event.source == kCorrelatedProcessStartSource && event.sourceEvidence &&
        Text(event.sourceEvidence->find("kind")) == "etw-callback-process-start-evidence-v1";
}

bool IsSourceImageLoadEvent(const SandboxRuleEvent& event)
{
    return event.eventTypeQuality == Quality::Known && event.eventType == "image.load" &&
        event.sourceQuality == Quality::Known && event.source == "ksword-etw-v1" &&
        event.eligibleQuality == Quality::Known && event.eligible;
}

Truth SourceFileCreationEligibility(const SandboxRuleEvent& event)
{
    if (event.eventTypeQuality != Quality::Known || event.sourceQuality != Quality::Known ||
        event.eligibleQuality != Quality::Known) return Truth::Unknown;
    if (event.eventType != "file.etw" || event.source != "ksword-etw-v1" || !event.eligible)
        return Truth::False;
    if (event.fileCreationDescriptorMissing) return Truth::Unknown;
    return event.fileCreated ? Truth::True : Truth::False;
}

Truth SourceRegistrySetEligibility(const SandboxRuleEvent& event)
{
    if (event.eventTypeQuality != Quality::Known || event.sourceQuality != Quality::Known ||
        event.eligibleQuality != Quality::Known) return Truth::Unknown;
    if (event.eventType != "registry.etw" || event.source != "ksword-etw-v1" || !event.eligible)
        return Truth::False;
    if (event.registrySet == RegistrySetState::Other || event.registrySet == RegistrySetState::Failed)
        return Truth::False;
    return event.registrySet == RegistrySetState::Succeeded ? Truth::True : Truth::Unknown;
}

// 读取并准备完整实际包；任何无效行或真实重复都使整库显式失败，不发布部分成功。
std::shared_ptr<const SourceRuleDatabase> LoadSourceRuleDatabase(const std::filesystem::path& path)
{
    return LoadSourceRuleDatabase(path, {}); // 旧入口不要求调用方维护缓存。
}

// 同一调用方可传上一冻结库；每轮仍读全部原字节，相同才复用已有准备结果。
std::shared_ptr<const SourceRuleDatabase> LoadSourceRuleDatabase(const std::filesystem::path& path,
    const std::shared_ptr<const SourceRuleDatabase>& previous, bool requirePublished)
{
    auto database = std::make_shared<SourceRuleDatabase>(); // 错误与实际文件SHA仍通过同一对象返回。
    std::size_t row = 0; // 出错时定位实际原规则序号，零表示顶层校验阶段。
    try
    {
        auto input = Read(path); // 每轮实际读取的完整原字节，不用时间戳或摘要代替读取。
        if (!requirePublished && previous && previous->error.empty() && previous->releaseManifestSha256.empty() &&
            previous->bytes && *previous->bytes == input) return previous;
        database->bytes = std::make_shared<const std::string>(std::move(input)); // 转移所有权，不再复制整包。
        const auto& bytes = *database->bytes; // 摘要、解析和缓存共用同一冻结原字节。
        database->sourceSha256 = Sha256(bytes);
        const auto parsed = Evidence::ParseJson(bytes, ParseLimits(bytes.size())); // 仅本入口推导容量。
        if (!parsed.ok())
            throw std::runtime_error(std::string("source-rules-json:") + Evidence::JsonParseStatusName(parsed.status) +
                "@" + std::to_string(parsed.errorOffset));
        // 正式描述符每轮重核manifest与资料，不能因指针字节未变绕过缺notice校验。
        if (Text(parsed.value.find("profile")) == "ksword-source-release-v1")
            return LoadSourceRuleRelease(path, parsed.value, previous);
        if (requirePublished) throw std::invalid_argument("release-descriptor-required");
        Keys(parsed.value, {"schemaVersion", "profile", "sources", "counts", "rules"});
        if (Number(parsed.value.find("schemaVersion")) != 1 || Required(parsed.value, "profile") != "ksword-source-ir-v1")
            throw std::invalid_argument("unsupported-source-profile");
        database->profile = Text(parsed.value.find("profile"));
        const auto* sources = parsed.value.find("sources"); // 包级冻结来源版本与摘要。
        const auto* counts = parsed.value.find("counts"); // 导入统计，不充当逐事件匹配数量。
        const auto* rules = parsed.value.find("rules"); // 完整规则数组，容量来自原输入。
        if (!sources || !sources->asArray() || !counts || !counts->asObject() || !rules || !rules->asArray())
            throw std::invalid_argument("invalid-source-package-shape");
        std::map<std::string, std::string> versions; // 区分大小写的包来源ID与冻结版本。
        std::map<std::string, std::uint64_t> converted; // 实际准备的各来源规则数量。
        for (const auto& source : *sources->asArray())
        {
            const auto id = Required(source, "id"); // 每个包级来源必须唯一且在本引擎支持范围内。
            if ((id != "sigma" && id != "yara-forge") || !versions.emplace(id, Required(source, "version")).second ||
                !ValidSha(Required(source, "sha256")) || !ValidSha(Required(source, "licenseSha256")))
                throw std::invalid_argument("invalid-or-duplicate-package-source:" + id);
            Required(source, "url");
            Required(source, "licenseFile");
            const auto* count = counts->find(id); // 统计对象必须为同一已声明来源。
            if (!count || !count->asObject()) throw std::invalid_argument("missing-source-count:" + id);
            Keys(*count, {"converted", "unsupported"});
            Number(count->find("converted"));
            const auto unsupported = Number(count->find("unsupported")); // 不支持计数累加前检查溢出。
            if (unsupported > std::numeric_limits<std::uint64_t>::max() - database->unsupported)
                throw std::overflow_error("unsupported-count-overflow");
            database->unsupported += unsupported;
            converted.emplace(id, 0);
        }
        if (versions.empty() || counts->asObject()->size() != versions.size())
            throw std::invalid_argument("source-count-set-mismatch");
        std::set<std::tuple<std::string, std::string, std::string>> identities; // source+path+原ID，严格区分大小写。
        std::vector<SourceRule> prepared; // 全部成功后才一次发布，不修改原规则包。
        bool hasImageLoadRules = false;
        bool hasFileEventRules = false;
        bool hasRegistrySetRules = false;
        prepared.reserve(rules->asArray()->size());
        for (const auto& value : *rules->asArray())
        {
            ++row;
            auto rule = PrepareRule(value); // 失败保留行号及具体形状/未实现语义原因。
            const auto id = Required(rule.source, "id"); // 当前行的完整来源身份。
            const auto version = versions.find(id); // 必须引用同一包声明的版本。
            if (version == versions.end() || version->second != Required(rule.source, "version"))
                throw std::invalid_argument("source-version-mismatch");
            const auto pathText = Required(rule.source, "path"); // 原包相对路径，不用于现场文件访问。
            const auto originalId = Required(rule.source, "ruleId"); // 原名称保持大小写。
            const auto identity = std::make_tuple(id, pathText, originalId); // 真正独立的来源规则身份。
            if (!identities.insert(identity).second)
                throw std::invalid_argument("duplicate-source-rule:" + id + "|" + pathText + "|" + originalId);
            if (converted[id] == std::numeric_limits<std::uint64_t>::max())
                throw std::overflow_error("converted-count-overflow");
            ++converted[id];
            hasImageLoadRules = hasImageLoadRules || rule.prepared->sigmaEvent == SigmaEvent::ImageLoad;
            hasFileEventRules = hasFileEventRules || rule.prepared->sigmaEvent == SigmaEvent::FileCreation;
            hasRegistrySetRules = hasRegistrySetRules || rule.prepared->sigmaEvent == SigmaEvent::RegistrySet;
            prepared.push_back(std::move(rule));
        }
        for (const auto& [id, count] : converted)
            if (count != Number(counts->find(id)->find("converted")))
                throw std::invalid_argument("converted-count-mismatch:" + id);
        database->rules = std::move(prepared);
        const auto sigma = converted.find("sigma");
        database->preparedSigmaCount = sigma == converted.end() ? 0 : static_cast<std::size_t>(sigma->second);
        database->hasImageLoadRules = hasImageLoadRules;
        database->hasFileEventRules = hasFileEventRules;
        database->hasRegistrySetRules = hasRegistrySetRules;
    }
    catch (const std::bad_alloc&)
    {
        database->error = "source-rules-allocation-failed"; // 实际分配失败，不冒充人为包大小上限。
    }
    catch (const std::length_error&)
    {
        database->error = "source-rules-capacity-overflow"; // 标准容器/平台的可表示容量耗尽。
    }
    catch (const std::exception& error)
    {
        database->error = "source-rules-load:row=" + std::to_string(row) + ":" + error.what();
    }
    return database;
}

// 规则选择器去掉停用规则后重算类别统计；只统计已准备好的 Sigma 规则，与整包加载时同一口径。
void RecountSourceRuleCategories(SourceRuleDatabase& database)
{
    if (!database.preparedSigmaCount)
    {
        return; // 手工构造的子集本来就按实际内容计数，不补一个整包统计。
    }
    std::size_t sigma = 0; // 剩下的 Sigma 规则条数。
    bool hasImageLoadRules = false; // 剩下的规则里有没有映像加载类。
    bool hasFileEventRules = false; // 有没有文件创建类。
    bool hasRegistrySetRules = false; // 有没有注册表写入类。
    for (const auto& rule : database.rules)
    {
        if (rule.kind != "sigma")
        {
            continue;
        }
        ++sigma;
        if (!rule.prepared)
        {
            continue;
        }
        hasImageLoadRules = hasImageLoadRules || rule.prepared->sigmaEvent == SigmaEvent::ImageLoad;
        hasFileEventRules = hasFileEventRules || rule.prepared->sigmaEvent == SigmaEvent::FileCreation;
        hasRegistrySetRules = hasRegistrySetRules || rule.prepared->sigmaEvent == SigmaEvent::RegistrySet;
    }
    database.preparedSigmaCount = sigma;
    database.hasImageLoadRules = hasImageLoadRules;
    database.hasFileEventRules = hasFileEventRules;
    database.hasRegistrySetRules = hasRegistrySetRules;
}

// 保留原默认入口，路径缓冲由Windows模块路径的可表示范围决定，与规则包容量无关。
std::shared_ptr<const SourceRuleDatabase> LoadSourceRuleDatabase()
{
    std::wstring image(32768, L'\0'); // Windows模块映像绝对路径缓冲。
    const auto size = GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size())); // 实际返回长度。
    if (!size || size >= image.size())
    {
        auto result = std::make_shared<SourceRuleDatabase>(); // 明确路径失败，不加载工作目录下的替代文件。
        result->error = "source-rules-path";
        return result;
    }
    image.resize(size);
    return LoadSourceRuleDatabase(std::filesystem::path(image).parent_path() / L"profiles/behavior_analysis_source_rules.json", {}, true);
}

namespace {
void CountUnknownComparisons(SourceEventSummary& summary, const std::vector<FieldComparison>& comparisons)
{
    for (const auto& comparison : comparisons)
    {
        if (comparison.truth != Truth::Unknown) continue;
        const auto& field = comparison.node->field;
        if (field.size() <= MaxKeyBytes)
        {
            auto key = std::pair{field, comparison.actual.quality};
            if (summary.unknownComparisons.size() < 32 || summary.unknownComparisons.contains(key))
            {
                ++summary.unknownComparisons[std::move(key)];
                continue;
            }
        }
        ++summary.unknownComparisonsOmitted;
    }
}

// 两条消费路径使用同一求值和预算。明细返回所有行，归档汇总只为真值创建拥有型行。
std::vector<SourceRuleMatch> EvaluateSourceEvents(const SourceRuleDatabase& database,
    const SandboxRuleEvent& event, std::size_t workLimit, SourceEventSummary* summary)
{
    std::vector<SourceRuleMatch> output;
    std::vector<FieldComparison> comparisons;
    std::string reason;
    for (const auto& rule : database.rules)
    {
        if (rule.kind != "sigma") continue;
        comparisons.clear();
        reason.clear();
        Truth truth = Truth::Unknown;
        Work work{workLimit}; // 沿原接口按每条规则计费。
        if (!database.error.empty()) reason = database.error;
        else if (!rule.prepared) reason = "unsupported-unprepared-rule";
        else
        {
            truth = EligibleEvent(event, rule.prepared->sigmaEvent, work, reason);
            if (truth == Truth::True)
            {
                auto leaf = [&](const Node& node) { return CompareField(node, event, work, reason, comparisons); };
                truth = Evaluate(rule.prepared->root, work, leaf);
                // 量词可在读取任何叶子前短路。没有原路径时，连这种规则也不能靠报头作判断。
                if ((rule.prepared->sigmaEvent == SigmaEvent::FileCreation &&
                     (event.targetFilenameQuality != Quality::Known || event.targetFilename.empty())) ||
                    (rule.prepared->sigmaEvent == SigmaEvent::RegistrySet &&
                     (event.targetObjectQuality != Quality::Known || event.targetObject.empty())))
                {
                    truth = Truth::Unknown;
                    reason = "unknown-field";
                }
            }
        }
        if (work.exhausted)
        {
            truth = Truth::Unknown;
            reason = "budget";
        }
        else if (truth != Truth::Unknown) reason.clear();
        else if (reason.empty()) reason = "unknown-field";
        if (summary && truth != Truth::True)
        {
            if (truth == Truth::False) ++summary->falseRules;
            else
            {
                ++summary->unknownRules;
                ++summary->unknownReasons[reason];
                summary->budgetRules += reason == "budget";
                summary->unsupportedRules += reason.starts_with("unsupported");
                CountUnknownComparisons(*summary, comparisons);
            }
            continue;
        }
        auto match = MakeMatch(rule);
        match.truth = truth;
        match.reason = reason;
        Evidence::JsonArray basis;
        basis.reserve(comparisons.size() + (truth == Truth::True && event.sourceEvidence ? 1 : 0));
        for (const auto& item : comparisons) basis.push_back(ComparisonBasis(item));
        if (truth == Truth::True && event.sourceEvidence)
        {
            basis.push_back(*event.sourceEvidence); // 命中随原实际条件保留两份引用，不冒同一采集来源。
        }
        match.basis = V::makeArray(std::move(basis));
        match.workUsed = work.used;
        output.push_back(std::move(match));
    }
    return output;
}
} // namespace

std::vector<SourceRuleMatch> AnalyzeSourceEvent(const SourceRuleDatabase& database,
    const SandboxRuleEvent& event, std::size_t workLimit)
{
    return EvaluateSourceEvents(database, event, workLimit, nullptr);
}

SourceEventSummary SummarizeSourceEvent(const SourceRuleDatabase& database,
    const SandboxRuleEvent& event, std::size_t workLimit)
{
    SourceEventSummary summary;
    summary.hits = EvaluateSourceEvents(database, event, workLimit, &summary);
    return summary;
}

SourcePairIndex::SourcePairIndex(std::span<const std::uint8_t> bytes, const std::function<bool()>& shouldCancel)
    : input_(bytes)
{
    if (bytes.size() > InputLimit)
    {
        stats_.status = "input-limit";
        return;
    }
    stats_.status = "canceled"; // 所有相邻对都已登记后才可查询。
    if (shouldCancel && shouldCancel()) return;
    bits_.resize(TableBytes / sizeof(std::uint64_t));
    const auto record = [&](std::size_t bit) {
        bits_[bit / 64] |= std::uint64_t{1} << (bit % 64);
    };
    for (std::size_t i = 1; i < bytes.size(); ++i)
    {
        record(PairBit(bytes[i - 1], bytes[i], false));
        record(PairBit(bytes[i - 1], bytes[i], true));
        stats_.buildWorkUsed += 2;
        if (i % 65536 == 0 && shouldCancel && shouldCancel()) return;
    }
    if (shouldCancel && shouldCancel()) return;
    stats_.indexedBytes = bytes.size();
    stats_.status = "ready";
}

bool SourcePairIndex::covers(std::span<const std::uint8_t> bytes) const
{
    return stats_.status == "ready" && bits_.size() == TableBytes / sizeof(std::uint64_t) &&
        bytes.data() == input_.data() && bytes.size() == input_.size();
}

bool SourcePairIndex::excludes(std::uint8_t first, std::uint8_t second, bool nocase)
{
    if (!covers(input_)) return false;
    const auto bit = PairBit(first, second, nocase);
    ++stats_.lookupWorkUsed;
    if (bits_[bit / 64] & (std::uint64_t{1} << (bit % 64))) return false;
    ++stats_.excludedEncodings;
    return true;
}

bool SourceRuleRequiresCompleteFile(const SourceRule& rule)
{
    return rule.kind == "yara-bytes" && rule.prepared && rule.prepared->requiresCompleteFile;
}

// 文件与内存共用原字节求值体；完整文件资格只由独立公开入口给出，不从选区或AST猜测。
static SourceRuleMatch AnalyzeSourceBytesRule(const SourceRuleDatabase& database, const SourceRule& rule,
    std::span<const std::uint8_t> bytes, std::size_t workLimit, bool completeFile, bool retainByteHits = false,
    SourcePairIndex* index = nullptr)
{
    auto match = MakeMatch(rule); // 结果仍拥有原来源JSON，不借用临时视图。
    if (index && !index->covers(bytes)) index = nullptr; // 只查本次输入的完整索引，不能跨文件或选区复用。
    Work work{workLimit}; // 每条规则共享其所有字符串和AST的预算。
    Evidence::JsonArray basis; // 本次实际扫描过的字符串证据。
    if (!database.error.empty()) match.reason = database.error;
    else if (rule.kind != "yara-bytes") match.reason = "unsupported-rule-kind";
    else if (!rule.prepared) match.reason = "unsupported-unprepared-rule";
    else if (!completeFile && SourceRuleRequiresCompleteFile(rule))
        match.reason = "file-size-requires-complete-file";
    else
    {
        std::vector<std::optional<ByteResult>> results(rule.prepared->patterns.size()); // 同规则内复用扫描结果。
        auto leaf = [&](const Node& node) {
            if (node.op == Op::ReadUInt) return CompareUnsigned(node, bytes, work, match.reason, basis);
            if (node.op == Op::FileSize) return CompareFileSize(node, bytes, work, basis);
            auto& result = results[node.stringIndex]; // 装载时已核验引用索引。
            if (!result)
            {
                const auto& pattern = rule.prepared->patterns[node.stringIndex];
                result = MatchPattern(pattern, bytes, work, index);
                if (retainByteHits && result->truth == Truth::True)
                {
                    // 与 ScanPattern 相同的已校验长度。fullword 的边界探查不属于模式字节。
                    match.byteHits.push_back({rule.strings[node.stringIndex].id, result->offset,
                        pattern.values.size() * (result->wide ? 2u : 1u), result->wide, node.stringIndex});
                }
                basis.push_back(V::makeObject({{"stringId", V::makeString(rule.strings[node.stringIndex].id)},
                    {"truth", V::makeString(result->truth == Truth::True ? "true" : result->truth == Truth::False ? "false" : "unknown")},
                    {"offset", result->truth == Truth::True ? V::makeUInt(result->offset) : V::makeNull()},
                    {"wide", V::makeBool(result->wide)}}));
            }
            return result->truth;
        }; // 懒扫描只访问AST真正需要的字符串，NOT与量词仍使用同一三值逻辑。
        match.truth = Evaluate(rule.prepared->root, work, leaf);
    }
    if (work.exhausted)
    {
        match.truth = Truth::Unknown;
        match.reason = "budget";
    }
    else if (match.truth != Truth::Unknown) match.reason.clear();
    else if (match.reason.empty()) match.reason = "unsupported-byte-pattern";
    match.basis = V::makeArray(std::move(basis));
    match.workUsed = work.used;
    return match;
}

// 同一求值体供整库和可取消归档逐规则调用；只借用原规则，不复制AST、字符串或prepared计划。
SourceRuleMatch AnalyzeSourceMemoryRule(const SourceRuleDatabase& database, const SourceRule& rule,
    std::span<const std::uint8_t> bytes, std::size_t workLimit, bool retainByteHits, SourceOccurrenceBudget* occurrences,
    SourcePairIndex* index)
{
    auto match = AnalyzeSourceBytesRule(database, rule, bytes, workLimit, false, retainByteHits, index);
    if (occurrences && occurrences->perString > 1 && occurrences->perString <= SourceOccurrenceBudget::MaxPerString &&
        match.truth == Truth::True && !match.byteHits.empty())
        ContinueByteHits(rule, bytes, workLimit - match.workUsed, *occurrences, match);
    return match;
}

SourceRuleMatch AnalyzeSourceFileRule(const SourceRuleDatabase& database, const SourceRule& rule,
    std::span<const std::uint8_t> bytes, std::size_t workLimit, SourcePairIndex* index)
{
    return AnalyzeSourceBytesRule(database, rule, bytes, workLimit, true, false, index);
}

// 对已核验输入字节求值YARA AST；每个字符串最多扫描一次，不把内容匹配变成执行结论。
std::vector<SourceRuleMatch> AnalyzeSourceMemory(const SourceRuleDatabase& database,
    std::span<const std::uint8_t> bytes, std::size_t workLimit)
{
    std::vector<SourceRuleMatch> output; // 同样保留False及Unknown，不偷偷丢规则。
    for (const auto& rule : database.rules)
    {
        if (rule.kind != "yara-bytes") continue;
        output.push_back(AnalyzeSourceMemoryRule(database, rule, bytes, workLimit));
    }
    return output;
}
} // namespace Ksword::BehaviorAnalysis::Rules
