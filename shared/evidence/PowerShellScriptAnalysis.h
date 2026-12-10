#pragma once

// PS 模块：PowerShell 样本静态分析（脚本行为鉴定记录）。
//
// 这一层回答的是"这份脚本**写了什么行为**"，不是"它运行起来会做什么"：
//   PS-01 文本解码：UTF-8/UTF-16/无 BOM 启发式/ANSI 回退/调用方已解码文本，全部落到 UTF-16 码元坐标
//   PS-02 词法：注释、单双引号、here-string、反引号转义、行续接、变量、参数
//   PS-03 结构：命令位置、调用、参数、常量赋值；别名归一化（iex → invoke-expression）
//   PS-04 常量表达式：字符串拼接、-f、-join、[char]、[Convert]::FromBase64String、
//         [Text.Encoding]::UTF8.GetString —— 只求值**编译期常量**，不模拟运行时
//   PS-05 编码载荷：-EncodedCommand / -enc 的 base64 → UTF-16LE，按层递归（有界）
//   PS-06 规则：执行、下载、持久化、防御规避、凭据访问、横向、载荷、外传、混淆
//   PS-07 指示物：URL/IPv4/域名/注册表路径/文件路径/哈希，全部带层号与 UTF-16 偏移
//
// 刻意不提供的东西，同样是判据的一部分：
//   * 不执行脚本，不调用 PowerShell，不访问网络。`IEX` 的语义是"运行时才可知"，
//     本层只能记录"这里出现了 IEX 与一个常量/编码载荷"，不猜它最终执行了什么。
//   * 没有 score / weight / 百分比。危险行为按 ruleId + 证据位置记录；级别只有
//     Informational / Suspicious / HighRisk 三档，由规则本身声明，不是相加得到的。
//   * 没有 isMalicious / isClean。结论沿用 F-05 四态：没有证据、未发现差异、
//     发现差异、无法判定；"未发现差异"不等于"安全"。
//   * 没有"还原一切混淆"。只做常量折叠与已识别的编码链；变量多次赋值、循环拼接、
//     运行时解密、外部输入都不求值，遇到就如实留在 coverage 里。
//
// C++20、Qt-free、Win32-free。文本坐标统一为 UTF-16 码元（与 PowerShell/.NET 字符串
// 一致），证据导出时才转 UTF-8；这样 UTF-16 输入不会因为转码把偏移算错。

#include "EvidenceEnvelope.h"
#include "EvidenceJson.h"
#include "LosslessValue.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Ksword::Evidence {

// 规则集版本。每条 finding 都按这一版的规则语义解释，导出与回溯必须带上。
inline constexpr std::uint32_t kPowerShellRuleSetVersion = 1U;

// 默认只读前 4 MiB。脚本样本极少接近这个量级；超过即截断并进入 Partial。
inline constexpr std::size_t kPowerShellDefaultMaxInputBytes = 4U * 1024U * 1024U;

// ---------------------------------------------------------------------------
// PS-01：文本解码
// ---------------------------------------------------------------------------

enum class ScriptTextEncoding : std::uint8_t {
    Empty,
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
    AnsiBytes,  // 非法 UTF-8 且不像 UTF-16：按单字节映射，只保证 ASCII 语义
    TextOnly,   // 调用方已提供 UTF-16 文本，没有原始字节可判定编码
};

const char* ScriptTextEncodingName(ScriptTextEncoding encoding) noexcept;

struct ScriptText final {
    std::u16string text;             // 规范化后的脚本文本（UTF-16 码元）
    ScriptTextEncoding encoding = ScriptTextEncoding::Empty;
    std::uint64_t sourceBytes = 0;   // 实际读入的字节数（截断后）
    bool hadBom = false;
    bool truncated = false;          // 输入超过 maxBytes
    std::uint32_t replacementCount = 0;  // 解码时写入的 U+FFFD 个数（不代表原文）
    bool oddTrailingByte = false;    // UTF-16 输入字节数为奇数，末字节被丢弃
};

// 只做解码；不做任何行尾/空白规范化，偏移与输入严格对应。
ScriptText DecodePowerShellText(std::span<const std::uint8_t> bytes,
                                std::size_t maxBytes = kPowerShellDefaultMaxInputBytes);

// ---------------------------------------------------------------------------
// PS-06：规则与行为分类
// ---------------------------------------------------------------------------

enum class ScriptBehaviorCategory : std::uint8_t {
    Execution,
    Download,
    Persistence,
    DefenseEvasion,
    CredentialAccess,
    LateralMovement,
    Discovery,
    Payload,
    Exfiltration,
    Obfuscation,
};

const char* ScriptBehaviorCategoryName(ScriptBehaviorCategory category) noexcept;

// 规则自带的分档，不是运行时算出来的分数：
//   Informational —— 结构事实或弱指示（出现编码命令、长 base64、主机侦察）；
//   Suspicious    —— 常见于攻击脚本，但也有明确的管理员用途（IEX、远程会话、计划任务）；
//   HighRisk      —— 在普通运维脚本里几乎没有正当解释（AMSI 绕过、删除卷影、读 lsass）。
enum class ScriptBehaviorClass : std::uint8_t {
    Informational,
    Suspicious,
    HighRisk,
};

const char* ScriptBehaviorClassName(ScriptBehaviorClass classification) noexcept;

enum class ScriptFindingBasis : std::uint8_t {
    Command,          // 命令位置本身（含别名归一化）
    Parameter,        // 参数名/参数值
    Literal,          // 字符串字面量中的指示物
    DecodedConstant,  // 常量折叠/编码解码后得到的命令或字符串
};

const char* ScriptFindingBasisName(ScriptFindingBasis basis) noexcept;

struct ScriptRuleInfo final {
    std::string_view id;
    ScriptBehaviorCategory category;
    ScriptBehaviorClass classification;
    std::string_view title;
    std::string_view explanation;
};

// 规则目录。顺序稳定，供文档、导出和 UI 共用；不在分析结果里重复标题。
std::span<const ScriptRuleInfo> ScriptRuleCatalog() noexcept;

// 按稳定 ruleId 取规则元数据；未知 id 返回 nullptr。
const ScriptRuleInfo* FindScriptRule(std::string_view id) noexcept;

// ---------------------------------------------------------------------------
// PS-05：解码层
// ---------------------------------------------------------------------------

enum class ScriptDecodeKind : std::uint8_t {
    EncodedCommand,       // powershell.exe -EncodedCommand <base64>
    Base64String,         // [Convert]::FromBase64String(...) + Encoding.GetString
    CharacterCode,        // [char]65 / [char[]](...) / -join
    StringConcatenation,  // 'Inv'+'oke-Expression'
    FormatString,         // '{0}{1}' -f 'Inv','oke'
    EncodingCast,         // [Text.Encoding]::UTF8.GetString(...)
    VariableSubstitution, // 单次常量赋值后作为命令名/参数使用
};

const char* ScriptDecodeKindName(ScriptDecodeKind kind) noexcept;

struct ScriptDecodedLayer final {
    ScriptDecodeKind kind = ScriptDecodeKind::EncodedCommand;
    std::uint32_t depth = 1;          // 1 = 第一层解码
    std::uint32_t originOffset = 0;   // 在父层文本中的 UTF-16 偏移
    std::uint32_t originLength = 0;   // 父层中被解码的那段长度
    std::uint64_t textUnits = 0;      // 解码后的 UTF-16 长度
    std::string preview;              // UTF-8 预览（有界），仅供人读
    std::u16string text;              // 完整解码文本（受 maxDecodedUnits 约束）
};

// ---------------------------------------------------------------------------
// PS-06/PS-07：发现与指示物
// ---------------------------------------------------------------------------

struct ScriptFinding final {
    std::string ruleId;
    ScriptBehaviorCategory category = ScriptBehaviorCategory::Execution;
    ScriptBehaviorClass classification = ScriptBehaviorClass::Informational;
    ScriptFindingBasis basis = ScriptFindingBasis::Command;
    std::uint32_t layer = 0;      // 0 = 原文；>0 = 解码层
    std::uint32_t offset = 0;     // 所在层文本的 UTF-16 偏移
    std::uint32_t length = 0;
    std::string evidence;         // UTF-8 证据片段（有界，控制字符由 JSON 层转义）
};

struct ScriptIndicator final {
    std::string kind;   // 例如 "long-base64" / "decode-stub"
    std::string value;  // UTF-8
    std::uint32_t layer = 0;
    std::uint32_t offset = 0;
    std::uint32_t length = 0;
};

enum class ScriptIocKind : std::uint8_t {
    Url,
    Ipv4,
    Domain,
    RegistryPath,
    FilePath,
    Hash,
};

const char* ScriptIocKindName(ScriptIocKind kind) noexcept;

struct ScriptIoc final {
    ScriptIocKind kind = ScriptIocKind::Url;
    std::string value;   // 统一小写用于去重，但保留原始大小写形式
    std::uint32_t layer = 0;
    std::uint32_t offset = 0;
};

// ---------------------------------------------------------------------------
// 预算与覆盖
// ---------------------------------------------------------------------------

struct ScriptAnalysisOptions final {
    std::size_t maxInputBytes = kPowerShellDefaultMaxInputBytes;
    std::size_t maxTokens = 200000;
    std::size_t maxFindings = 256;
    std::size_t maxIndicators = 512;
    std::size_t maxIocs = 512;
    std::size_t maxDecodeDepth = 4;
    std::size_t maxDecodedUnits = 2U * 1024U * 1024U;  // 所有解码层合计
    std::size_t maxExpressionTokens = 256;
};

struct ScriptCoverage final {
    bool textComplete = false;
    bool tokenLimited = false;
    bool decodeLimited = false;      // 命中解码层数/字节预算
    bool findingsLimited = false;
    bool indicatorsLimited = false;
    bool iocsLimited = false;
    std::uint64_t tokenCount = 0;
    std::uint32_t unterminatedConstructs = 0;  // 未闭合字符串/注释/here-string
    std::uint32_t decodeFailures = 0;
    std::uint32_t layers = 0;

    // 完整覆盖需要正面证据：文本没有截断、词法没有撞上限、没有结构错误，
    // 且各结果列表没有被预算截断。空集合不等于完整覆盖。
    bool complete() const noexcept {
        return textComplete && !tokenLimited && !decodeLimited && !findingsLimited
            && !indicatorsLimited && !iocsLimited && unterminatedConstructs == 0
            && decodeFailures == 0;
    }
};

struct ScriptAnalysisResult final {
    AnalysisConclusion conclusion = AnalysisConclusion::NoEvidence;
    CollectionOutcome collection;
    ScriptText source;
    std::vector<ScriptDecodedLayer> layers;
    std::vector<ScriptFinding> findings;
    std::vector<ScriptIndicator> indicators;
    std::vector<ScriptIoc> iocs;
    ScriptCoverage coverage;
};

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------

// 从原始字节开始：解码 → 词法 → 结构 → 规则 → 解码层递归。
ScriptAnalysisResult AnalyzePowerShellScript(std::span<const std::uint8_t> bytes,
                                             const ScriptAnalysisOptions& options = {});

// 已经有 UTF-16 文本时使用（例如从事件/编辑器取得的内容）。
ScriptAnalysisResult AnalyzePowerShellText(std::u16string_view text,
                                           const ScriptAnalysisOptions& options = {});

// 稳定 JSON 导出。字符串是 UTF-8；64 位计数按 LosslessValue 约定写成十进制字符串。
// 不包含脚本正文，只包含结论、覆盖、解码层预览、证据片段和指示物。
JsonValue BuildPowerShellAnalysisJson(const ScriptAnalysisResult& result);

} // namespace Ksword::Evidence
