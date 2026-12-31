#pragma once

// 无损 JSON 编解码 —— F-08，并被 T-09 / D-06 / Q-12 的会话持久化复用。
//
// 关键约束：
//   * 默认JSON number只解析为int64/uint64，拒绝小数/指数，避免地址和ID降精度。
//     原规则文档可显式选择保留十进制number原token；不经double，不进入整数读取器。
//   * 64 位地址/ID/计数一律以带格式说明的字符串写出（见 LosslessValue.h）。
//   * null 与 0、空串是三个不同的值，读回后不合并。
//   * 缺省只保留嵌套深度上限（树的释放与遍历按层级递归）；容量预算由调用者提供，
//     归档文档可跨块完整消费。读外来文件用 UntrustedJsonLimits()（Q-12）。

#include "LosslessValue.h"

#include <cstddef>
#include <cstdint>
#include <map>
#include <functional>
#include <limits>
#include <string_view>
#include <memory>
#include <string>
#include <vector>

namespace Ksword::Evidence {

enum class JsonType {
    Null,
    Bool,
    UInt,
    Int,
    String,
    Array,
    Object,
    Decimal, // 显式准入的原十进制token，保留数字类型和原精度；不是二进制浮点。
};

class JsonValue;

using JsonArray = std::vector<JsonValue>;
using JsonObject = std::vector<std::pair<std::string, JsonValue>>;  // 保序，导出可复核

class JsonValue final {
public:
    JsonValue() = default;

    static JsonValue makeNull();
    static JsonValue makeBool(bool value);
    static JsonValue makeUInt(std::uint64_t value);
    static JsonValue makeInt(std::int64_t value);
    static JsonValue makeString(std::string value);
    static JsonValue makeArray(JsonArray value);
    static JsonValue makeObject(JsonObject value);
    // 输入完整合法小数/指数token，原样保留；非法JSON数字返回Null，不允许注入任意JSON正文。
    static JsonValue makeDecimalToken(std::string token);

    // 无损地址/计数字段的标准写法：写成字符串，读回用 tryGetU64。
    static JsonValue makeU64Text(std::uint64_t value, U64Format format);
    static JsonValue makeOptionalU64Text(const OptionalU64& value, U64Format format);

    JsonType type() const noexcept { return type_; }
    bool isNull() const noexcept { return type_ == JsonType::Null; }

    bool tryGetBool(bool& out) const noexcept;
    bool tryGetU64(std::uint64_t& out) const noexcept;      // 接受 UInt 或可解析的 String
    bool tryGetI64(std::int64_t& out) const noexcept;
    bool tryGetString(std::string& out) const;
    bool tryGetDecimalToken(std::string& out) const; // 仅Decimal成功，不把数字冒充原String。
    std::string_view textView() const noexcept; // 原字符串/decimal借用，不复制长字段。
    // null -> unset 且返回 true；非法内容返回 false。
    bool tryGetOptionalU64(OptionalU64& out) const noexcept;

    const JsonArray* asArray() const noexcept;
    const JsonObject* asObject() const noexcept;

    // 只在 Object 上查找；找不到返回 nullptr（不是插入）。
    const JsonValue* find(std::string_view name) const noexcept;

private:
    JsonType type_ = JsonType::Null;
    bool bool_ = false;
    std::uint64_t uint_ = 0;
    std::int64_t int_ = 0;
    std::string string_;
    std::shared_ptr<JsonArray> array_;
    std::shared_ptr<JsonObject> object_;
};

// 序列化。indent=0 输出紧凑单行。
std::string WriteJson(const JsonValue& value, unsigned indent = 0);
// 小缓冲仅是交付调度；返回false立即停止，完整文档没有总字节上限。
bool WriteJsonToSink(const JsonValue& value, const std::function<bool(std::string_view)>& sink, unsigned indent = 0);

struct JsonLimits final {
    // 缺省没有业务容量预算；明确的输入/响应预算由调用者提供。
    // 深度例外：解析器本身是迭代的，但解析出的树在释放时按层级递归（JsonValue
    // 用默认析构，子节点挂在 shared_ptr<vector> 里），读取方的遍历也多是递归。
    // 深度不设上限时一份全是 '[' 的文件就能打穿调用栈，所以缺省保留 64 层。
    std::size_t maxDepth = 64;
    std::size_t maxStringBytes = (std::numeric_limits<std::size_t>::max)();
    std::size_t maxContainerItems = (std::numeric_limits<std::size_t>::max)();
    std::size_t maxTotalNodes = (std::numeric_limits<std::size_t>::max)();
    std::size_t maxTotalBytes = 0;
    std::size_t maxEstimatedNodeBytes = 0;
    bool preserveDecimalTokens = false; // 仅原规则文档显式启用；其它现有入口仍拒绝小数与指数。
};

// Q-12：读外来文件（用户选择的导入文件、时间线会话等）用的上限档。
// 用途：节点上限按"个数"管不住内存 —— 每个 JsonValue 有几十字节固定开销，
// 几 MB 输入就能撑出几百 MB 常驻，所以输入字节、节点个数、节点字节三条一起卡。
// 调用方式：JsonLimits limits = UntrustedJsonLimits(); 需要时再单独调整某一项。
// 返回：64 层 / 1 MiB 字符串 / 1,048,576 成员 / 524,288 节点 / 32 MiB 输入 / 64 MiB 节点预算。
JsonLimits UntrustedJsonLimits() noexcept;

enum class JsonParseStatus {
    Ok,
    Empty,
    Syntax,
    DepthLimit,
    SizeLimit,
    NodeLimit,
    FloatingPointRejected,   // 明确拒绝浮点，而不是悄悄降精度
    IntegerOverflow,
    TrailingData,
    DuplicateKey,
};

const char* JsonParseStatusName(JsonParseStatus status) noexcept;

struct JsonParseResult final {
    JsonParseStatus status = JsonParseStatus::Empty;
    JsonValue value;
    std::size_t errorOffset = 0;

    bool ok() const noexcept { return status == JsonParseStatus::Ok; }
};

JsonParseResult ParseJson(std::string_view text, const JsonLimits& limits = JsonLimits{});
// Same incremental grammar, limits and decoded-key uniqueness as ParseJson.
// Returns Syntax for a well-formed non-object root. No output tree is retained.
JsonParseStatus ValidateJsonObject(std::string_view text, const JsonLimits& limits = JsonLimits{});

// 可复制的紧凑JSON输出游标。Read只物化请求字节，成功交付后才提交游标副本。
class JsonStreamWriter final {
public:
    explicit JsonStreamWriter(JsonValue value);
    ~JsonStreamWriter();
    JsonStreamWriter(const JsonStreamWriter&);
    JsonStreamWriter& operator=(const JsonStreamWriter&);
    JsonStreamWriter(JsonStreamWriter&&) noexcept;
    JsonStreamWriter& operator=(JsonStreamWriter&&) noexcept;
    std::string Read(std::size_t maximumBytes);
    bool Done() const noexcept;
private:
    struct State;
    std::unique_ptr<State> state_;
};

// 增量JSON文档：Feed借用当前原字节，容器以显式栈构建，不拼完整输入巨串。
// 字符串跨块、转义、UTF-8、重复键及无损数字均沿原语义核验。
class JsonStreamParser final {
public:
    explicit JsonStreamParser(JsonLimits limits = {});
    ~JsonStreamParser();
    JsonStreamParser(JsonStreamParser&&) noexcept;
    JsonStreamParser& operator=(JsonStreamParser&&) noexcept;
    bool Feed(std::string_view bytes);
    JsonParseResult Finish();
private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace Ksword::Evidence
