#include "EvidenceJson.h"

#include <limits>
#include <optional>
#include <unordered_set>
#include <algorithm>
#include <stdexcept>
#include <type_traits>

namespace Ksword::Evidence {
namespace {

constexpr char kHexDigitsLower[] = "0123456789abcdef";

// 检查完整JSON十进制语法，且必须含小数点或指数；不做数值舍入或区域化转换。
bool DecimalToken(std::string_view token)
{
    std::size_t position = 0; // 当前原token字节偏移。
    const auto digits = [&]()
    {
        const auto begin = position; // 至少一位十进制数才允许小数及指数结束。
        while (position < token.size() && token[position] >= '0' && token[position] <= '9') ++position;
        return position != begin;
    };
    if (position < token.size() && token[position] == '-') ++position;
    const auto integerBegin = position; // JSON整数部分不能为空或带前导零。
    if (!digits() || (position - integerBegin > 1 && token[integerBegin] == '0')) return false;
    bool decimal = false; // 普通整数继续走原UInt/Int路径。
    if (position < token.size() && token[position] == '.')
    {
        decimal = true;
        ++position;
        if (!digits()) return false;
    }
    if (position < token.size() && (token[position] == 'e' || token[position] == 'E'))
    {
        decimal = true;
        ++position;
        if (position < token.size() && (token[position] == '+' || token[position] == '-')) ++position;
        if (!digits()) return false;
    }
    return decimal && position == token.size(); // 不接受NaN/Infinity/空格/尾随JSON或第二个小数点。
}

// ---------------------------------------------------------------------------
// 解析器
// ---------------------------------------------------------------------------
class Parser final {
public:
    Parser(std::string_view text, const JsonLimits& limits) noexcept
        : text_(text), limits_(limits) {}

    JsonParseResult run() {
        skipWhitespace();
        if (pos_ >= text_.size()) {
            return fail(JsonParseStatus::Empty);
        }
        JsonValue value;
        if (!parseValue(value, 0U)) {
            return fail(status_);
        }
        skipWhitespace();
        if (pos_ != text_.size()) {
            return fail(JsonParseStatus::TrailingData);
        }
        JsonParseResult result;
        result.status = JsonParseStatus::Ok;
        result.value = std::move(value);
        return result;
    }

private:
    JsonParseResult fail(JsonParseStatus status) const {
        JsonParseResult result;
        result.status = status == JsonParseStatus::Ok ? JsonParseStatus::Syntax : status;
        result.errorOffset = pos_;
        return result;
    }

    void skipWhitespace() noexcept {
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool consume(char expected) noexcept {
        if (pos_ < text_.size() && text_[pos_] == expected) {
            ++pos_;
            return true;
        }
        status_ = JsonParseStatus::Syntax;
        return false;
    }

    bool literal(std::string_view word) noexcept {
        if (text_.size() - pos_ < word.size() || text_.compare(pos_, word.size(), word) != 0) {
            status_ = JsonParseStatus::Syntax;
            return false;
        }
        pos_ += word.size();
        return true;
    }

    bool countNode() noexcept {
        if (++nodes_ > limits_.maxTotalNodes) {
            status_ = JsonParseStatus::NodeLimit;
            return false;
        }
        // F-07 / Q-12：节点个数管不住内存放大 —— 4 个各 100 万元素的数组只有 7.6 MB
        // 输入，却按 sizeof(JsonValue) 撑出几百 MB。这里按估算字节数再卡一道。
        // 用除法而不是乘法，避免 nodes_ * sizeof 自己先溢出。
        if (limits_.maxEstimatedNodeBytes != 0U &&
            nodes_ > limits_.maxEstimatedNodeBytes / sizeof(JsonValue)) {
            status_ = JsonParseStatus::SizeLimit;
            return false;
        }
        return true;
    }

    bool parseValue(JsonValue& out, std::size_t depth) {
        if (depth > limits_.maxDepth) {
            status_ = JsonParseStatus::DepthLimit;
            return false;
        }
        if (!countNode()) {
            return false;
        }
        skipWhitespace();
        if (pos_ >= text_.size()) {
            status_ = JsonParseStatus::Syntax;
            return false;
        }
        switch (text_[pos_]) {
        case 'n':
            if (!literal("null")) {
                return false;
            }
            out = JsonValue::makeNull();
            return true;
        case 't':
            if (!literal("true")) {
                return false;
            }
            out = JsonValue::makeBool(true);
            return true;
        case 'f':
            if (!literal("false")) {
                return false;
            }
            out = JsonValue::makeBool(false);
            return true;
        case '"': {
            std::string text;
            if (!parseString(text)) {
                return false;
            }
            out = JsonValue::makeString(std::move(text));
            return true;
        }
        case '[':
            return parseArray(out, depth);
        case '{':
            return parseObject(out, depth);
        default:
            return parseNumber(out);
        }
    }

    bool parseArray(JsonValue& out, std::size_t depth) {
        if (!consume('[')) {
            return false;
        }
        JsonArray items;
        skipWhitespace();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            ++pos_;
            out = JsonValue::makeArray(std::move(items));
            return true;
        }
        for (;;) {
            if (items.size() >= limits_.maxContainerItems) {
                status_ = JsonParseStatus::SizeLimit;
                return false;
            }
            JsonValue item;
            if (!parseValue(item, depth + 1U)) {
                return false;
            }
            items.push_back(std::move(item));
            skipWhitespace();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                ++pos_;
                continue;
            }
            break;
        }
        if (!consume(']')) {
            return false;
        }
        out = JsonValue::makeArray(std::move(items));
        return true;
    }

    bool parseObject(JsonValue& out, std::size_t depth) {
        if (!consume('{')) {
            return false;
        }
        JsonObject members;
        // Q-12：重复键检测必须是均摊 O(1)。早先用 any_of 线性扫已收成员，导入侧
        // 就多了一条 O(n²) 的 DoS 通道：128,000 个成员（1.4 MB）实测要 15 秒，按
        // 默认成员上限外推约 17 分钟，而全程 status=Ok，UI 只会看起来挂死。
        std::unordered_set<std::string> seenNames;
        skipWhitespace();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            ++pos_;
            out = JsonValue::makeObject(std::move(members));
            return true;
        }
        for (;;) {
            if (members.size() >= limits_.maxContainerItems) {
                status_ = JsonParseStatus::SizeLimit;
                return false;
            }
            skipWhitespace();
            std::string name;
            if (!parseString(name)) {
                return false;
            }
            // Q-12：重复 id / 重复键必须拒绝，不能让后写的悄悄覆盖前一个。
            if (!seenNames.insert(name).second) {
                status_ = JsonParseStatus::DuplicateKey;
                return false;
            }
            skipWhitespace();
            if (!consume(':')) {
                return false;
            }
            JsonValue value;
            if (!parseValue(value, depth + 1U)) {
                return false;
            }
            members.emplace_back(std::move(name), std::move(value));
            skipWhitespace();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                ++pos_;
                continue;
            }
            break;
        }
        if (!consume('}')) {
            return false;
        }
        out = JsonValue::makeObject(std::move(members));
        return true;
    }

    bool appendUtf8(std::string& out, std::uint32_t codepoint) {
        if (codepoint < 0x80U) {
            out.push_back(static_cast<char>(codepoint));
        } else if (codepoint < 0x800U) {
            out.push_back(static_cast<char>(0xC0U | (codepoint >> 6U)));
            out.push_back(static_cast<char>(0x80U | (codepoint & 0x3FU)));
        } else if (codepoint < 0x10000U) {
            out.push_back(static_cast<char>(0xE0U | (codepoint >> 12U)));
            out.push_back(static_cast<char>(0x80U | ((codepoint >> 6U) & 0x3FU)));
            out.push_back(static_cast<char>(0x80U | (codepoint & 0x3FU)));
        } else if (codepoint <= 0x10FFFFU) {
            out.push_back(static_cast<char>(0xF0U | (codepoint >> 18U)));
            out.push_back(static_cast<char>(0x80U | ((codepoint >> 12U) & 0x3FU)));
            out.push_back(static_cast<char>(0x80U | ((codepoint >> 6U) & 0x3FU)));
            out.push_back(static_cast<char>(0x80U | (codepoint & 0x3FU)));
        } else {
            status_ = JsonParseStatus::Syntax;
            return false;
        }
        return true;
    }

    bool parseHex4(std::uint32_t& out) noexcept {
        if (text_.size() - pos_ < 4U) {
            status_ = JsonParseStatus::Syntax;
            return false;
        }
        std::uint32_t value = 0U;
        for (std::size_t i = 0U; i < 4U; ++i) {
            const char c = text_[pos_ + i];
            std::uint32_t digit = 0U;
            if (c >= '0' && c <= '9') {
                digit = static_cast<std::uint32_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                digit = static_cast<std::uint32_t>(c - 'a') + 10U;
            } else if (c >= 'A' && c <= 'F') {
                digit = static_cast<std::uint32_t>(c - 'A') + 10U;
            } else {
                status_ = JsonParseStatus::Syntax;
                return false;
            }
            value = (value << 4U) | digit;
        }
        pos_ += 4U;
        out = value;
        return true;
    }

    bool parseString(std::string& out) {
        if (!consume('"')) {
            return false;
        }
        out.clear();
        for (;;) {
            if (pos_ >= text_.size()) {
                status_ = JsonParseStatus::Syntax;
                return false;
            }
            if (out.size() > limits_.maxStringBytes) {
                status_ = JsonParseStatus::SizeLimit;
                return false;
            }
            const char c = text_[pos_];
            if (c == '"') {
                ++pos_;
                return true;
            }
            if (c == '\\') {
                ++pos_;
                if (pos_ >= text_.size()) {
                    status_ = JsonParseStatus::Syntax;
                    return false;
                }
                const char esc = text_[pos_++];
                switch (esc) {
                case '"':  out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/'); break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    std::uint32_t code = 0U;
                    if (!parseHex4(code)) {
                        return false;
                    }
                    if (code >= 0xD800U && code <= 0xDBFFU) {
                        // 高代理必须紧跟低代理，否则是坏数据。
                        if (text_.size() - pos_ < 6U || text_[pos_] != '\\' || text_[pos_ + 1U] != 'u') {
                            status_ = JsonParseStatus::Syntax;
                            return false;
                        }
                        pos_ += 2U;
                        std::uint32_t low = 0U;
                        if (!parseHex4(low)) {
                            return false;
                        }
                        if (low < 0xDC00U || low > 0xDFFFU) {
                            status_ = JsonParseStatus::Syntax;
                            return false;
                        }
                        code = 0x10000U + ((code - 0xD800U) << 10U) + (low - 0xDC00U);
                    } else if (code >= 0xDC00U && code <= 0xDFFFU) {
                        status_ = JsonParseStatus::Syntax;
                        return false;
                    }
                    if (!appendUtf8(out, code)) {
                        return false;
                    }
                    break;
                }
                default:
                    status_ = JsonParseStatus::Syntax;
                    return false;
                }
                continue;
            }
            if (static_cast<unsigned char>(c) < 0x20U) {
                status_ = JsonParseStatus::Syntax;  // 裸控制字符不合法
                return false;
            }
            out.push_back(c);
            ++pos_;
        }
    }

    bool parseNumber(JsonValue& out) {
        const std::size_t start = pos_;
        const bool negative = pos_ < text_.size() && text_[pos_] == '-';
        if (negative) {
            ++pos_;
        }
        const std::size_t digitStart = pos_;
        while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
            ++pos_;
        }
        if (pos_ == digitStart) {
            status_ = JsonParseStatus::Syntax;
            pos_ = start;
            return false;
        }
        // 默认仍拒绝浮点；原规则入口仅保留原数字token，不转为double或整数。
        if (pos_ < text_.size() && (text_[pos_] == '.' || text_[pos_] == 'e' || text_[pos_] == 'E')) {
            if (!limits_.preserveDecimalTokens) {
                status_ = JsonParseStatus::FloatingPointRejected;
                return false;
            }
            while (pos_ < text_.size() && std::string_view{"0123456789.eE+-"}.find(text_[pos_]) != std::string_view::npos) {
                ++pos_;
            }
            if (pos_ - start > limits_.maxStringBytes) {
                status_ = JsonParseStatus::SizeLimit;
                return false;
            }
            out = JsonValue::makeDecimalToken(std::string(text_.substr(start, pos_ - start)));
            if (out.isNull()) {
                status_ = JsonParseStatus::Syntax;
                return false;
            }
            return true;
        }
        const std::string_view digits = text_.substr(digitStart, pos_ - digitStart);
        std::uint64_t magnitude = 0U;
        if (!ParseU64(digits, magnitude)) {
            status_ = JsonParseStatus::IntegerOverflow;
            return false;
        }
        if (!negative) {
            out = JsonValue::makeUInt(magnitude);
            return true;
        }
        constexpr std::uint64_t kPositiveMax =
            static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)());
        if (magnitude > kPositiveMax + 1ULL) {
            status_ = JsonParseStatus::IntegerOverflow;
            return false;
        }
        if (magnitude == kPositiveMax + 1ULL) {
            out = JsonValue::makeInt((std::numeric_limits<std::int64_t>::min)());
            return true;
        }
        out = JsonValue::makeInt(-static_cast<std::int64_t>(magnitude));
        return true;
    }

    std::string_view text_;
    JsonLimits limits_;
    std::size_t pos_ = 0;
    std::size_t nodes_ = 0;
    JsonParseStatus status_ = JsonParseStatus::Syntax;
};

} // namespace

// ---------------------------------------------------------------------------
// JsonValue
// ---------------------------------------------------------------------------
JsonValue JsonValue::makeNull() {
    JsonValue value;
    value.type_ = JsonType::Null;
    return value;
}

JsonValue JsonValue::makeBool(bool flag) {
    JsonValue value;
    value.type_ = JsonType::Bool;
    value.bool_ = flag;
    return value;
}

// 唯一十进制原token工厂，非法语法不产生可写出的任意JSON片段。
JsonValue JsonValue::makeDecimalToken(std::string token) {
    JsonValue value; // 默认Null表示未通过词法校验。
    if (DecimalToken(token)) {
        value.type_ = JsonType::Decimal;
        value.string_ = std::move(token);
    }
    return value;
}

// 仅十进制token消费者可读取原文；整数/字符串/地址读取路径不会接受此类型。
bool JsonValue::tryGetDecimalToken(std::string& out) const {
    if (type_ != JsonType::Decimal) return false;
    out = string_;
    return true;
}

JsonValue JsonValue::makeUInt(std::uint64_t number) {
    JsonValue value;
    value.type_ = JsonType::UInt;
    value.uint_ = number;
    return value;
}

JsonValue JsonValue::makeInt(std::int64_t number) {
    JsonValue value;
    value.type_ = JsonType::Int;
    value.int_ = number;
    return value;
}

JsonValue JsonValue::makeString(std::string text) {
    JsonValue value;
    value.type_ = JsonType::String;
    value.string_ = std::move(text);
    return value;
}

JsonValue JsonValue::makeArray(JsonArray items) {
    JsonValue value;
    value.type_ = JsonType::Array;
    value.array_ = std::make_shared<JsonArray>(std::move(items));
    return value;
}

JsonValue JsonValue::makeObject(JsonObject members) {
    JsonValue value;
    value.type_ = JsonType::Object;
    value.object_ = std::make_shared<JsonObject>(std::move(members));
    return value;
}

JsonValue JsonValue::makeU64Text(std::uint64_t number, U64Format format) {
    return makeString(FormatU64(number, format));
}

JsonValue JsonValue::makeOptionalU64Text(const OptionalU64& number, U64Format format) {
    if (!number.present) {
        return makeNull();  // F-08：空值写 null，读回仍是空值，不变成 0
    }
    return makeString(FormatU64(number.value, format));
}

bool JsonValue::tryGetBool(bool& out) const noexcept {
    if (type_ != JsonType::Bool) {
        return false;
    }
    out = bool_;
    return true;
}

bool JsonValue::tryGetU64(std::uint64_t& out) const noexcept {
    if (type_ == JsonType::UInt) {
        out = uint_;
        return true;
    }
    if (type_ == JsonType::Int) {
        if (int_ < 0) {
            return false;
        }
        out = static_cast<std::uint64_t>(int_);
        return true;
    }
    if (type_ == JsonType::String) {
        return ParseU64(string_, out);
    }
    return false;
}

bool JsonValue::tryGetI64(std::int64_t& out) const noexcept {
    if (type_ == JsonType::Int) {
        out = int_;
        return true;
    }
    if (type_ == JsonType::UInt) {
        constexpr std::uint64_t kMax =
            static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)());
        if (uint_ > kMax) {
            return false;
        }
        out = static_cast<std::int64_t>(uint_);
        return true;
    }
    if (type_ == JsonType::String) {
        return ParseI64(string_, out);
    }
    return false;
}

bool JsonValue::tryGetString(std::string& out) const {
    if (type_ != JsonType::String) {
        return false;
    }
    out = string_;
    return true;
}

std::string_view JsonValue::textView() const noexcept {
    return type_ == JsonType::String || type_ == JsonType::Decimal ? std::string_view(string_) : std::string_view{};
}

bool JsonValue::tryGetOptionalU64(OptionalU64& out) const noexcept {
    if (type_ == JsonType::Null) {
        out = OptionalU64::unset();
        return true;
    }
    std::uint64_t number = 0U;
    if (!tryGetU64(number)) {
        return false;
    }
    out = OptionalU64::of(number);
    return true;
}

const JsonArray* JsonValue::asArray() const noexcept {
    return (type_ == JsonType::Array && array_) ? array_.get() : nullptr;
}

const JsonObject* JsonValue::asObject() const noexcept {
    return (type_ == JsonType::Object && object_) ? object_.get() : nullptr;
}

const JsonValue* JsonValue::find(std::string_view name) const noexcept {
    const JsonObject* members = asObject();
    if (members == nullptr) {
        return nullptr;
    }
    for (const auto& member : *members) {
        if (member.first == name) {
            return &member.second;
        }
    }
    return nullptr;
}

std::string WriteJson(const JsonValue& value, unsigned indent) {
    std::string out;
    WriteJsonToSink(value, [&](std::string_view bytes) { out.append(bytes); return true; }, indent);
    return out;
}

bool WriteJsonToSink(const JsonValue& value, const std::function<bool(std::string_view)>& sink, unsigned indent) {
    if (!sink) return false;
    if (!indent) {
        JsonStreamWriter writer(value);
        while (!writer.Done()) { const auto bytes = writer.Read(65536); if (!bytes.empty() && !sink(bytes)) return false; }
        return true;
    }
    struct Stopped {};
    struct Output {
        const std::function<bool(std::string_view)>& sink;
        std::string buffer;
        void flush() { if (!buffer.empty()) { if (!sink(buffer)) throw Stopped{}; buffer.clear(); } }
        void append(std::string_view text) {
            while (!text.empty()) {
                const auto count = (std::min)(text.size(), std::size_t{65536} - buffer.size());
                buffer.append(text.data(), count); text.remove_prefix(count);
                if (buffer.size() == 65536) flush();
            }
        }
        void append(std::size_t count, char ch) { while (count--) push_back(ch); }
        void push_back(char ch) { buffer.push_back(ch); if (buffer.size() == 65536) flush(); }
    } output{sink, {}};
    try {
        JsonStreamWriter writer(value);
        std::size_t depth = 0;
        bool inString = false, escaped = false, opening = false;
        const auto newline = [&] {
            output.push_back('\n');
            if (depth > (std::numeric_limits<std::size_t>::max)() / indent) throw std::length_error("json-indentation-overflow");
            output.append(depth * indent, ' ');
        };
        while (!writer.Done()) {
            const auto bytes = writer.Read(65536);
            for (char c : bytes) {
                if (inString) {
                    output.push_back(c);
                    if (escaped) escaped = false;
                    else if (c == '\\') escaped = true;
                    else if (c == '"') inString = false;
                    continue;
                }
                if (c == '}' || c == ']') {
                    --depth;
                    if (!opening) newline();
                    opening = false; output.push_back(c); continue;
                }
                if (opening) { newline(); opening = false; }
                if (c == '"') inString = true;
                if (c == '{' || c == '[') { output.push_back(c); ++depth; opening = true; }
                else if (c == ',') { output.push_back(c); newline(); }
                else if (c == ':') output.append(": ");
                else output.push_back(c);
            }
        }
        output.flush(); return true;
    } catch (const Stopped&) { return false; }
}

const char* JsonParseStatusName(JsonParseStatus status) noexcept {
    switch (status) {
    case JsonParseStatus::Ok:                    return "Ok";
    case JsonParseStatus::Empty:                 return "Empty";
    case JsonParseStatus::Syntax:                return "Syntax";
    case JsonParseStatus::DepthLimit:            return "DepthLimit";
    case JsonParseStatus::SizeLimit:             return "SizeLimit";
    case JsonParseStatus::NodeLimit:             return "NodeLimit";
    case JsonParseStatus::FloatingPointRejected: return "FloatingPointRejected";
    case JsonParseStatus::IntegerOverflow:       return "IntegerOverflow";
    case JsonParseStatus::TrailingData:          return "TrailingData";
    case JsonParseStatus::DuplicateKey:          return "DuplicateKey";
    }
    return "Syntax";
}

// UntrustedJsonLimits：返回读外来文件用的 Q-12 上限档（取值见头文件说明）。
// 调用方式：JsonLimits limits = UntrustedJsonLimits(); 无参数。
JsonLimits UntrustedJsonLimits() noexcept {
    JsonLimits limits;                                    // limits：从缺省值出发逐项收紧。
    limits.maxDepth = 64U;                                // 嵌套深度上限。
    limits.maxStringBytes = 1u << 20;                     // 单个字符串 1 MiB。
    limits.maxContainerItems = 1u << 20;                  // 单个数组/对象成员上限。
    limits.maxTotalNodes = 1u << 19;                      // 524,288 个节点。
    limits.maxTotalBytes = 32u * 1024u * 1024u;           // 32 MiB 输入。
    limits.maxEstimatedNodeBytes = 64u * 1024u * 1024u;   // nodes * sizeof(JsonValue) 的预算。
    return limits;
}

JsonParseResult ParseJson(std::string_view text, const JsonLimits& limits) {
    // 只有调用者明确提供的输入预算生效；实际语法/UTF-8/整数验证由增量解析器完成。
    if (limits.maxTotalBytes != 0U && text.size() > limits.maxTotalBytes) {
        JsonParseResult result;
        result.status = JsonParseStatus::SizeLimit;
        result.errorOffset = limits.maxTotalBytes;
        return result;
    }
    JsonStreamParser parser(limits);
    parser.Feed(text);
    return parser.Finish();
}


struct JsonStreamWriter::State {
    struct Frame { unsigned kind = 0, phase = 0; const JsonValue* value = nullptr; std::string_view text; std::size_t index = 0; };
    JsonValue root;
    std::vector<Frame> stack;
    std::string pending;
    std::size_t pendingIndex = 0;
    explicit State(JsonValue value) : root(std::move(value)) { stack.push_back({0, 0, &root, {}, 0}); }
    State(const State& other) : root(other.root), stack(other.stack), pending(other.pending), pendingIndex(other.pendingIndex) {
        for (auto& frame : stack) {
            if (frame.value == &other.root) frame.value = &root;
            if ((other.root.type() == JsonType::String || other.root.type() == JsonType::Decimal) && frame.text.data() == other.root.textView().data()) frame.text = root.textView();
        }
    }
    std::string next() {
        while (!stack.empty()) {
            auto& frame = stack.back();
            if (frame.kind == 0) {
                const auto* value = frame.value;
                if (value->type() == JsonType::Array) { frame.kind = 1; continue; }
                if (value->type() == JsonType::Object) { frame.kind = 2; continue; }
                if (value->type() == JsonType::String) { frame.kind = 3; frame.text = value->textView(); continue; }
                stack.pop_back();
                if (value->type() == JsonType::Null) return "null";
                if (value->type() == JsonType::Bool) { bool v = false; value->tryGetBool(v); return v ? "true" : "false"; }
                if (value->type() == JsonType::UInt) { std::uint64_t v = 0; value->tryGetU64(v); return FormatU64(v, U64Format::Decimal); }
                if (value->type() == JsonType::Int) { std::int64_t v = 0; value->tryGetI64(v); return FormatI64(v); }
                return std::string(value->textView());
            }
            if (frame.kind == 3) {
                if (!frame.phase) { frame.phase = 1; return "\""; }
                if (frame.index == frame.text.size()) { stack.pop_back(); return "\""; }
                const auto c = static_cast<unsigned char>(frame.text[frame.index++]);
                switch (c) {
                case '"': return "\\\""; case '\\': return "\\\\";
                case '\b': return "\\b"; case '\f': return "\\f"; case '\n': return "\\n"; case '\r': return "\\r"; case '\t': return "\\t";
                default: if (c < 32) { std::string text = "\\u00"; text.push_back(kHexDigitsLower[c >> 4]); text.push_back(kHexDigitsLower[c & 15]); return text; } return std::string(1, static_cast<char>(c));
                }
            }
            const bool object = frame.kind == 2;
            const auto size = object ? frame.value->asObject()->size() : frame.value->asArray()->size();
            if (!frame.phase) { frame.phase = 1; return object ? "{" : "["; }
            if (frame.phase == 1) {
                if (frame.index == size) { stack.pop_back(); return object ? "}" : "]"; }
                frame.phase = 2; if (frame.index) return ",";
            }
            if (object) {
                const auto& field = frame.value->asObject()->at(frame.index);
                if (frame.phase == 2) { frame.phase = 3; stack.push_back({3, 0, nullptr, field.first, 0}); continue; }
                if (frame.phase == 3) { frame.phase = 4; return ":"; }
                frame.phase = 1; ++frame.index; stack.push_back({0, 0, &field.second, {}, 0});
            } else {
                const auto* child = &frame.value->asArray()->at(frame.index++); frame.phase = 1; stack.push_back({0, 0, child, {}, 0});
            }
        }
        return {};
    }
};
JsonStreamWriter::JsonStreamWriter(JsonValue value) : state_(std::make_unique<State>(std::move(value))) {}
JsonStreamWriter::~JsonStreamWriter() = default;
JsonStreamWriter::JsonStreamWriter(const JsonStreamWriter& other) : state_(std::make_unique<State>(*other.state_)) {}
JsonStreamWriter& JsonStreamWriter::operator=(const JsonStreamWriter& other) { if (this != &other) state_ = std::make_unique<State>(*other.state_); return *this; }
JsonStreamWriter::JsonStreamWriter(JsonStreamWriter&&) noexcept = default;
JsonStreamWriter& JsonStreamWriter::operator=(JsonStreamWriter&&) noexcept = default;
bool JsonStreamWriter::Done() const noexcept { return state_->stack.empty() && state_->pendingIndex == state_->pending.size(); }
std::string JsonStreamWriter::Read(std::size_t maximumBytes) {
    std::string result;
    auto& state = *state_;
    while (result.size() < maximumBytes) {
        if (state.pendingIndex == state.pending.size() && !state.stack.empty()) {
            auto& frame = state.stack.back();
            if (frame.kind == 3 && frame.phase == 1 && frame.index < frame.text.size()) {
                const auto tail = frame.text.substr(frame.index);
                const auto end = std::find_if(tail.begin(), tail.end(), [](unsigned char c) { return c < 32 || c == '"' || c == '\\'; });
                const auto count = (std::min)(maximumBytes - result.size(), static_cast<std::size_t>(end - tail.begin()));
                if (count) { result.append(tail.data(), count); frame.index += count; continue; }
            }
        }
        if (state.pendingIndex == state.pending.size()) { state.pending = state.next(); state.pendingIndex = 0; if (state.pending.empty()) break; }
        const auto count = (std::min)(maximumBytes - result.size(), state.pending.size() - state.pendingIndex);
        result.append(state.pending.data() + state.pendingIndex, count); state.pendingIndex += count;
    }
    return result;
}

namespace {
// Validation still consumes every value and charges every original limit.
// Only decoded object names and array sizes are needed without an output tree.
template<bool BuildTree>
struct JsonReadState {
    struct Frame {
        bool object = false;
        unsigned phase = 0; // object:0/1 key,2 colon,3 value,4 comma; array:5/6 value,7 comma
        std::conditional_t<BuildTree, JsonArray, std::size_t> items{};
        using Member = std::conditional_t<BuildTree, JsonObject::value_type, std::string>;
        std::vector<Member> members;
        std::optional<std::unordered_set<std::string>> keys;
        std::string key;
        static const std::string& nameOf(const Member& member) {
            if constexpr (BuildTree) return member.first;
            else return member;
        }
        bool uniqueKey() {
            // At most 15 comparisons per decoded key. Promote once on the
            // 17th key and retain amortized constant lookup on wide objects.
            constexpr std::size_t smallKeys = 16;
            if (members.size() < smallKeys)
                return std::none_of(members.cbegin(), members.cend(),
                    [&](const auto& member) { return nameOf(member) == key; });
            if (!keys) {
                keys.emplace();
                keys->reserve(smallKeys * 2);
                for (const auto& member : members) keys->insert(nameOf(member));
            }
            return keys->insert(key).second;
        }
    };
    JsonLimits limits;
    std::vector<Frame> stack;
    JsonParseResult result;
    std::string token;
    bool string = false, escaped = false, done = false, failed = false, finished = false;
    unsigned unicodeDigits = 0, surrogatePhase = 0, utf8Remaining = 0;
    std::uint32_t unicodeValue = 0, highSurrogate = 0, utf8Value = 0, utf8Minimum = 0;
    std::size_t bytes = 0, nodes = 0;
    explicit JsonReadState(JsonLimits value) : limits(value) {}
    bool fail(JsonParseStatus status = JsonParseStatus::Syntax) {
        failed = true; result.status = status; result.value = JsonValue{}; result.errorOffset = bytes; return false;
    }
    bool whitespace(char c) const { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
    bool valueExpected() const { return stack.empty() ? !done : stack.back().phase == 3 || stack.back().phase == 5 || stack.back().phase == 6; }
    bool accept(JsonValue&& value) {
        if (stack.size() > limits.maxDepth) return fail(JsonParseStatus::DepthLimit);
        if (++nodes > limits.maxTotalNodes || (limits.maxEstimatedNodeBytes && nodes > limits.maxEstimatedNodeBytes / sizeof(JsonValue))) return fail(JsonParseStatus::NodeLimit);
        if (stack.empty()) { if (done) return fail(JsonParseStatus::TrailingData); result.value = std::move(value); done = true; return true; }
        auto& frame = stack.back();
        if (frame.object) {
            if (frame.phase != 3) return fail();
            if (frame.members.size() >= limits.maxContainerItems) return fail(JsonParseStatus::SizeLimit);
            if constexpr (BuildTree) frame.members.emplace_back(std::move(frame.key), std::move(value));
            else frame.members.emplace_back(std::move(frame.key));
            frame.phase = 4;
        } else {
            if (frame.phase != 5 && frame.phase != 6) return fail();
            if constexpr (BuildTree) {
                if (frame.items.size() >= limits.maxContainerItems) return fail(JsonParseStatus::SizeLimit);
                frame.items.push_back(std::move(value));
            } else {
                if (frame.items >= limits.maxContainerItems) return fail(JsonParseStatus::SizeLimit);
                ++frame.items;
            }
            frame.phase = 7;
        }
        return true;
    }
    bool finishString(std::string_view asciiTail = {}) {
        string = false;
        if (!stack.empty() && stack.back().object && (stack.back().phase == 0 || stack.back().phase == 1)) {
            auto& frame = stack.back();
            if (token.empty() && !asciiTail.empty()) frame.key.assign(asciiTail);
            else {
                if (!asciiTail.empty()) token.append(asciiTail);
                frame.key = std::move(token);
                token.clear();
            }
            if (!frame.uniqueKey()) return fail(JsonParseStatus::DuplicateKey);
            frame.phase = 2; return true;
        }
        if constexpr (BuildTree) {
            if (!asciiTail.empty()) token.append(asciiTail);
            auto value = JsonValue::makeString(std::move(token));
            token.clear();
            return accept(std::move(value));
        } else {
            token.clear();
            return accept({});
        }
    }
    bool scalar() {
        // token仅为数字或true/false/null；容器及字符串绝不回到递归解析器。
        Parser scalarParser(token, limits);
        auto parsed = scalarParser.run(); token.clear();
        if (!parsed.ok()) return fail(parsed.status);
        return accept(std::move(parsed.value));
    }
    bool character(char c) {
        if (token.size() >= limits.maxStringBytes) return fail(JsonParseStatus::SizeLimit);
        token.push_back(c); return true;
    }
    bool codepoint(std::uint32_t value) {
        if (value < 0x80) return character(static_cast<char>(value));
        if (value < 0x800) return character(static_cast<char>(0xc0 | (value >> 6))) && character(static_cast<char>(0x80 | (value & 63)));
        if (value < 0x10000) return character(static_cast<char>(0xe0 | (value >> 12))) && character(static_cast<char>(0x80 | ((value >> 6) & 63))) && character(static_cast<char>(0x80 | (value & 63)));
        return character(static_cast<char>(0xf0 | (value >> 18))) && character(static_cast<char>(0x80 | ((value >> 12) & 63))) &&
            character(static_cast<char>(0x80 | ((value >> 6) & 63))) && character(static_cast<char>(0x80 | (value & 63)));
    }
    bool stringByte(unsigned char c) {
        if (unicodeDigits) {
            unsigned digit;
            if (c >= '0' && c <= '9') digit = c - '0';
            else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
            else return fail();
            unicodeValue = (unicodeValue << 4) | digit;
            if (--unicodeDigits) return true;
            if (highSurrogate) {
                if (unicodeValue < 0xdc00 || unicodeValue > 0xdfff) return fail();
                const auto value = 0x10000 + ((highSurrogate - 0xd800) << 10) + unicodeValue - 0xdc00;
                highSurrogate = 0; return codepoint(value);
            }
            if (unicodeValue >= 0xd800 && unicodeValue <= 0xdbff) { highSurrogate = unicodeValue; surrogatePhase = 1; return true; }
            if (unicodeValue >= 0xdc00 && unicodeValue <= 0xdfff) return fail();
            return codepoint(unicodeValue);
        }
        if (surrogatePhase) {
            if (surrogatePhase == 1) { if (c != '\\') return fail(); surrogatePhase = 2; return true; }
            if (c != 'u') return fail(); surrogatePhase = 0; unicodeValue = 0; unicodeDigits = 4; return true;
        }
        if (utf8Remaining) {
            if ((c & 0xc0) != 0x80) return fail();
            utf8Value = (utf8Value << 6) | (c & 63);
            if (!character(static_cast<char>(c))) return false;
            if (!--utf8Remaining && (utf8Value < utf8Minimum || utf8Value > 0x10ffff || (utf8Value >= 0xd800 && utf8Value <= 0xdfff))) return fail();
            return true;
        }
        if (escaped) {
            escaped = false;
            switch (c) {
            case '"': case '\\': case '/': return character(static_cast<char>(c));
            case 'b': return character('\b'); case 'f': return character('\f'); case 'n': return character('\n'); case 'r': return character('\r'); case 't': return character('\t');
            case 'u': unicodeValue = 0; unicodeDigits = 4; return true;
            default: return fail();
            }
        }
        if (c == '"') return finishString();
        if (c == '\\') { escaped = true; return true; }
        if (c < 32) return fail();
        if (c >= 0x80) {
            if (c >= 0xc2 && c <= 0xdf) { utf8Remaining = 1; utf8Value = c & 31; utf8Minimum = 0x80; }
            else if (c >= 0xe0 && c <= 0xef) { utf8Remaining = 2; utf8Value = c & 15; utf8Minimum = 0x800; }
            else if (c >= 0xf0 && c <= 0xf4) { utf8Remaining = 3; utf8Value = c & 7; utf8Minimum = 0x10000; }
            else return fail();
        }
        return character(static_cast<char>(c));
    }
    bool feed(std::string_view input) {
        if (failed || finished) return false;
        for (std::size_t i = 0; i < input.size();) {
            // Only plain ASCII within this feed and both remaining limits.
            // The ordinary byte path owns all boundary errors and offsets.
            if (string && !escaped && !unicodeDigits && !surrogatePhase && !utf8Remaining) {
                const auto total = limits.maxTotalBytes ? limits.maxTotalBytes : (std::numeric_limits<std::size_t>::max)();
                const auto count = (std::min)({input.size() - i, total - bytes, limits.maxStringBytes - token.size()});
                const auto begin = i;
                while (i - begin < count) {
                    const auto ch = static_cast<unsigned char>(input[i]);
                    if (ch < 32 || ch >= 128 || ch == '"' || ch == '\\') break;
                    ++i;
                }
                if (i != begin) {
                    bytes += i - begin;
                    // A complete, bounded ASCII tail can go directly to the
                    // decoded key or value. A split/escaped tail still buffers.
                    if (i < input.size() && input[i] == '"' && bytes < total) {
                        const auto tail = input.substr(begin, i - begin);
                        ++i;
                        ++bytes;
                        if (!finishString(tail)) return false;
                        continue;
                    }
                    token.append(input.data() + begin, i - begin);
                    if (i == input.size()) break;
                }
            }
            const char c = input[i++];
            if (bytes == (std::numeric_limits<std::size_t>::max)()) return fail(JsonParseStatus::SizeLimit);
            ++bytes;
            if (limits.maxTotalBytes && bytes > limits.maxTotalBytes) return fail(JsonParseStatus::SizeLimit);
            if (string) { if (!stringByte(static_cast<unsigned char>(c))) return false; continue; }
            if (!token.empty()) {
                if (!whitespace(c) && c != ',' && c != ']' && c != '}') { token.push_back(c); continue; }
                if (!scalar()) return false;
            }
            if (whitespace(c)) continue;
            if (done && stack.empty()) return fail(JsonParseStatus::TrailingData);
            if (c == '"') {
                const bool key = !stack.empty() && stack.back().object && (stack.back().phase == 0 || stack.back().phase == 1);
                if (!key && !valueExpected()) return fail();
                token.clear(); string = true; escaped = false; unicodeDigits = surrogatePhase = utf8Remaining = 0; highSurrogate = 0; continue;
            }
            if (c == '{' || c == '[') {
                if (!valueExpected()) return fail();
                if (stack.size() > limits.maxDepth) return fail(JsonParseStatus::DepthLimit);
                auto& frame = stack.emplace_back();
                frame.object = c == '{'; frame.phase = frame.object ? 0 : 5; continue;
            }
            if (c == '}' || c == ']') {
                if (stack.empty()) return fail();
                auto& frame = stack.back();
                if (frame.object != (c == '}') || (frame.object ? frame.phase != 0 && frame.phase != 4 : frame.phase != 5 && frame.phase != 7)) return fail();
                JsonValue value;
                if constexpr (BuildTree)
                    value = frame.object ? JsonValue::makeObject(std::move(frame.members)) : JsonValue::makeArray(std::move(frame.items));
                stack.pop_back(); if (!accept(std::move(value))) return false; continue;
            }
            if (c == ':') { if (stack.empty() || !stack.back().object || stack.back().phase != 2) return fail(); stack.back().phase = 3; continue; }
            if (c == ',') {
                if (stack.empty()) return fail(); auto& frame = stack.back();
                if (frame.object ? frame.phase != 4 : frame.phase != 7) return fail();
                frame.phase = frame.object ? 1 : 6; continue;
            }
            if (!valueExpected() || !((c >= '0' && c <= '9') || c == '-' || c == 't' || c == 'f' || c == 'n')) return fail();
            token.assign(1, c);
        }
        return true;
    }
    JsonParseResult finish() {
        if (!failed && !token.empty() && !string) scalar();
        if (!failed && (string || !stack.empty() || !done)) fail(bytes ? JsonParseStatus::Syntax : JsonParseStatus::Empty);
        if (!failed) result.status = JsonParseStatus::Ok;
        finished = true;
        return std::move(result);
    }
};
} // namespace

JsonParseStatus ValidateJsonObject(std::string_view text, const JsonLimits& limits) {
    if (limits.maxTotalBytes && text.size() > limits.maxTotalBytes) return JsonParseStatus::SizeLimit;
    JsonReadState<false> state(limits);
    state.feed(text);
    const auto status = state.finish().status;
    if (status != JsonParseStatus::Ok) return status;
    const auto first = text.find_first_not_of(" \t\r\n");
    return first != text.npos && text[first] == '{' ? JsonParseStatus::Ok : JsonParseStatus::Syntax;
}

struct JsonStreamParser::State : JsonReadState<true> {
    using JsonReadState<true>::JsonReadState;
};
JsonStreamParser::JsonStreamParser(JsonLimits limits) : state_(std::make_unique<State>(limits)) {}
JsonStreamParser::~JsonStreamParser() = default;
JsonStreamParser::JsonStreamParser(JsonStreamParser&&) noexcept = default;
JsonStreamParser& JsonStreamParser::operator=(JsonStreamParser&&) noexcept = default;
bool JsonStreamParser::Feed(std::string_view bytes) { return state_->feed(bytes); }
JsonParseResult JsonStreamParser::Finish() {
    return state_->finish();
}

} // namespace Ksword::Evidence
