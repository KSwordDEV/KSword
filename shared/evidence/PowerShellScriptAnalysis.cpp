#include "PowerShellScriptAnalysis.h"

#include <algorithm>
#include <array>
#include <iterator>
#include <cctype>
#include <limits>
#include <optional>
#include <set>
#include <string>
#include <utility>

namespace Ksword::Evidence {
namespace {

using U16 = std::u16string;
using U16View = std::u16string_view;

// ---------------------------------------------------------------------------
// 基础文本工具（只做 ASCII 语义；非 ASCII 一律原样保留）
// ---------------------------------------------------------------------------

constexpr char16_t kReplacement = u'\uFFFD';

bool IsSpace(const char16_t ch) noexcept {
    return ch == u' ' || ch == u'\t' || ch == u'\f' || ch == u'\v' || ch == u'\u00A0';
}

bool IsDigit(const char16_t ch) noexcept {
    return ch >= u'0' && ch <= u'9';
}

bool IsHexDigit(const char16_t ch) noexcept {
    return IsDigit(ch) || (ch >= u'a' && ch <= u'f') || (ch >= u'A' && ch <= u'F');
}

char16_t LowerAscii(const char16_t ch) noexcept {
    return (ch >= u'A' && ch <= u'Z') ? static_cast<char16_t>(ch - u'A' + u'a') : ch;
}

bool IsAsciiAlpha(const char16_t ch) noexcept {
    const char16_t lower = LowerAscii(ch);
    return lower >= u'a' && lower <= u'z';
}

bool IsAsciiAlphaNumeric(const char16_t ch) noexcept {
    return IsDigit(ch) || IsAsciiAlpha(ch);
}

U16 LowerAsciiCopy(const U16View text) {
    U16 out;
    out.reserve(text.size());
    for (const char16_t ch : text) {
        out.push_back(LowerAscii(ch));
    }
    return out;
}

bool EqualsInsensitive(const U16View left, const U16View right) noexcept {
    if (left.size() != right.size()) {
        return false;
    }
    for (std::size_t i = 0; i < left.size(); ++i) {
        if (LowerAscii(left[i]) != LowerAscii(right[i])) {
            return false;
        }
    }
    return true;
}

bool StartsWithInsensitive(const U16View text, const U16View prefix) noexcept {
    if (text.size() < prefix.size()) {
        return false;
    }
    return EqualsInsensitive(text.substr(0, prefix.size()), prefix);
}

bool ContainsInsensitive(const U16View text, const U16View needle) noexcept {
    if (needle.empty() || text.size() < needle.size()) {
        return false;
    }
    const std::size_t last = text.size() - needle.size();
    for (std::size_t i = 0; i <= last; ++i) {
        if (EqualsInsensitive(text.substr(i, needle.size()), needle)) {
            return true;
        }
    }
    return false;
}

U16View TrimAscii(const U16View text) noexcept {
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && IsSpace(text[begin])) {
        ++begin;
    }
    while (end > begin && IsSpace(text[end - 1])) {
        --end;
    }
    return text.substr(begin, end - begin);
}

void AppendUtf8CodePoint(std::string& out, const std::uint32_t codePoint) {
    if (codePoint < 0x80U) {
        out.push_back(static_cast<char>(codePoint));
    } else if (codePoint < 0x800U) {
        out.push_back(static_cast<char>(0xC0U | (codePoint >> 6U)));
        out.push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
    } else if (codePoint < 0x10000U) {
        out.push_back(static_cast<char>(0xE0U | (codePoint >> 12U)));
        out.push_back(static_cast<char>(0x80U | ((codePoint >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xF0U | (codePoint >> 18U)));
        out.push_back(static_cast<char>(0x80U | ((codePoint >> 12U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((codePoint >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
    }
}

std::string ToUtf8(const U16View text) {
    std::string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        std::uint32_t codePoint = text[i];
        if (codePoint >= 0xD800U && codePoint <= 0xDBFFU && i + 1 < text.size()) {
            const std::uint32_t low = text[i + 1];
            if (low >= 0xDC00U && low <= 0xDFFFU) {
                codePoint = 0x10000U + ((codePoint - 0xD800U) << 10U) + (low - 0xDC00U);
                ++i;
            } else {
                codePoint = kReplacement;
            }
        } else if (codePoint >= 0xDC00U && codePoint <= 0xDFFFU) {
            codePoint = kReplacement;
        }
        AppendUtf8CodePoint(out, codePoint);
    }
    return out;
}

void AppendUtf16FromUtf8(const std::string_view bytes, U16& out, std::uint32_t& replacements) {
    std::size_t i = 0;
    while (i < bytes.size()) {
        const unsigned char lead = static_cast<unsigned char>(bytes[i]);
        std::uint32_t codePoint = kReplacement;
        std::size_t length = 1;
        bool valid = false;
        if (lead < 0x80U) {
            codePoint = lead;
            valid = true;
        } else if ((lead & 0xE0U) == 0xC0U) {
            length = 2;
            if (i + 1 < bytes.size()) {
                const unsigned char b1 = static_cast<unsigned char>(bytes[i + 1]);
                if ((b1 & 0xC0U) == 0x80U) {
                    const std::uint32_t value = (static_cast<std::uint32_t>(lead & 0x1FU) << 6U)
                        | static_cast<std::uint32_t>(b1 & 0x3FU);
                    if (value >= 0x80U) {
                        codePoint = value;
                        valid = true;
                    }
                }
            }
        } else if ((lead & 0xF0U) == 0xE0U) {
            length = 3;
            if (i + 2 < bytes.size()) {
                const unsigned char b1 = static_cast<unsigned char>(bytes[i + 1]);
                const unsigned char b2 = static_cast<unsigned char>(bytes[i + 2]);
                if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U) {
                    const std::uint32_t value = (static_cast<std::uint32_t>(lead & 0x0FU) << 12U)
                        | (static_cast<std::uint32_t>(b1 & 0x3FU) << 6U)
                        | static_cast<std::uint32_t>(b2 & 0x3FU);
                    if (value >= 0x800U && (value < 0xD800U || value > 0xDFFFU)) {
                        codePoint = value;
                        valid = true;
                    }
                }
            }
        } else if ((lead & 0xF8U) == 0xF0U) {
            length = 4;
            if (i + 3 < bytes.size()) {
                const unsigned char b1 = static_cast<unsigned char>(bytes[i + 1]);
                const unsigned char b2 = static_cast<unsigned char>(bytes[i + 2]);
                const unsigned char b3 = static_cast<unsigned char>(bytes[i + 3]);
                if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U && (b3 & 0xC0U) == 0x80U) {
                    const std::uint32_t value = (static_cast<std::uint32_t>(lead & 0x07U) << 18U)
                        | (static_cast<std::uint32_t>(b1 & 0x3FU) << 12U)
                        | (static_cast<std::uint32_t>(b2 & 0x3FU) << 6U)
                        | static_cast<std::uint32_t>(b3 & 0x3FU);
                    if (value >= 0x10000U && value <= 0x10FFFFU) {
                        codePoint = value;
                        valid = true;
                    }
                }
            }
        }
        if (!valid) {
            ++replacements;
            out.push_back(kReplacement);
            ++i;
            continue;
        }
        if (codePoint >= 0x10000U) {
            const std::uint32_t adjusted = codePoint - 0x10000U;
            out.push_back(static_cast<char16_t>(0xD800U + (adjusted >> 10U)));
            out.push_back(static_cast<char16_t>(0xDC00U + (adjusted & 0x3FFU)));
        } else {
            out.push_back(static_cast<char16_t>(codePoint));
        }
        i += length;
    }
}

bool LooksLikeUtf8(const std::string_view bytes) noexcept {
    std::size_t i = 0;
    while (i < bytes.size()) {
        const unsigned char lead = static_cast<unsigned char>(bytes[i]);
        if (lead < 0x80U) {
            ++i;
            continue;
        }
        if ((lead & 0xE0U) == 0xC0U) {
            if (i + 1 >= bytes.size()) return false;
            if ((static_cast<unsigned char>(bytes[i + 1]) & 0xC0U) != 0x80U) return false;
            i += 2;
        } else if ((lead & 0xF0U) == 0xE0U) {
            if (i + 2 >= bytes.size()) return false;
            if ((static_cast<unsigned char>(bytes[i + 1]) & 0xC0U) != 0x80U) return false;
            if ((static_cast<unsigned char>(bytes[i + 2]) & 0xC0U) != 0x80U) return false;
            i += 3;
        } else if ((lead & 0xF8U) == 0xF0U) {
            if (i + 3 >= bytes.size()) return false;
            if ((static_cast<unsigned char>(bytes[i + 1]) & 0xC0U) != 0x80U) return false;
            if ((static_cast<unsigned char>(bytes[i + 2]) & 0xC0U) != 0x80U) return false;
            if ((static_cast<unsigned char>(bytes[i + 3]) & 0xC0U) != 0x80U) return false;
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

U16 Utf16FromLittleEndianBytes(const std::span<const std::uint8_t> bytes, bool& odd, std::uint32_t& replacements) {
    U16 out;
    odd = (bytes.size() % 2U) != 0U;
    const std::size_t usable = bytes.size() - (odd ? 1U : 0U);
    out.reserve(usable / 2U);
    for (std::size_t i = 0; i + 1 < usable; i += 2) {
        const char16_t unit = static_cast<char16_t>(bytes[i] | (static_cast<std::uint16_t>(bytes[i + 1]) << 8U));
        if (unit >= 0xD800U && unit <= 0xDBFFU) {
            const bool hasLow = i + 3 < usable;
            const char16_t low = hasLow
                ? static_cast<char16_t>(bytes[i + 2] | (static_cast<std::uint16_t>(bytes[i + 3]) << 8U))
                : 0;
            if (hasLow && low >= 0xDC00U && low <= 0xDFFFU) {
                out.push_back(unit);
                out.push_back(low);
                i += 2;
            } else {
                ++replacements;
                out.push_back(kReplacement);
            }
        } else if (unit >= 0xDC00U && unit <= 0xDFFFU) {
            ++replacements;
            out.push_back(kReplacement);
        } else {
            out.push_back(unit);
        }
    }
    return out;
}

U16 Utf16FromBigEndianBytes(const std::span<const std::uint8_t> bytes, bool& odd, std::uint32_t& replacements) {
    U16 out;
    odd = (bytes.size() % 2U) != 0U;
    const std::size_t usable = bytes.size() - (odd ? 1U : 0U);
    out.reserve(usable / 2U);
    for (std::size_t i = 0; i + 1 < usable; i += 2) {
        const char16_t unit = static_cast<char16_t>((static_cast<std::uint16_t>(bytes[i]) << 8U) | bytes[i + 1]);
        if (unit >= 0xD800U && unit <= 0xDBFFU) {
            const bool hasLow = i + 3 < usable;
            const char16_t low = hasLow
                ? static_cast<char16_t>((static_cast<std::uint16_t>(bytes[i + 2]) << 8U) | bytes[i + 3])
                : 0;
            if (hasLow && low >= 0xDC00U && low <= 0xDFFFU) {
                out.push_back(unit);
                out.push_back(low);
                i += 2;
            } else {
                ++replacements;
                out.push_back(kReplacement);
            }
        } else if (unit >= 0xDC00U && unit <= 0xDFFFU) {
            ++replacements;
            out.push_back(kReplacement);
        } else {
            out.push_back(unit);
        }
    }
    return out;
}

// 没有 BOM 的 UTF-16 只能启发式判断：ASCII 文本里一半字节是 0。
bool LooksLikeUtf16(const std::span<const std::uint8_t> bytes, bool& littleEndian) noexcept {
    const std::size_t sample = std::min<std::size_t>(bytes.size(), 4096U);
    if (sample < 8U) {
        return false;
    }
    std::size_t evenZero = 0;
    std::size_t oddZero = 0;
    std::size_t pairs = 0;
    for (std::size_t i = 0; i + 1 < sample; i += 2) {
        ++pairs;
        if (bytes[i] == 0) ++evenZero;
        if (bytes[i + 1] == 0) ++oddZero;
    }
    if (pairs == 0) {
        return false;
    }
    const double evenRatio = static_cast<double>(evenZero) / static_cast<double>(pairs);
    const double oddRatio = static_cast<double>(oddZero) / static_cast<double>(pairs);
    if (oddRatio > 0.30 && evenRatio < 0.05) {
        littleEndian = true;
        return true;
    }
    if (evenRatio > 0.30 && oddRatio < 0.05) {
        littleEndian = false;
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Base64
// ---------------------------------------------------------------------------

int Base64Value(const char16_t ch) noexcept {
    if (ch >= u'A' && ch <= u'Z') return static_cast<int>(ch - u'A');
    if (ch >= u'a' && ch <= u'z') return static_cast<int>(ch - u'a') + 26;
    if (ch >= u'0' && ch <= u'9') return static_cast<int>(ch - u'0') + 52;
    if (ch == u'+') return 62;
    if (ch == u'/') return 63;
    return -1;
}

bool DecodeBase64(const U16View text, std::vector<std::uint8_t>& out, std::size_t maxBytes) {
    out.clear();
    U16 cleaned;
    cleaned.reserve(text.size());
    for (const char16_t ch : text) {
        if (IsSpace(ch) || ch == u'\r' || ch == u'\n') {
            continue;
        }
        if (ch == u'=') {
            cleaned.push_back(ch);
            continue;
        }
        if (Base64Value(ch) < 0) {
            return false;
        }
        cleaned.push_back(ch);
    }
    if (cleaned.empty() || cleaned.size() % 4U == 1U) {
        return false;
    }
    while (cleaned.size() % 4U != 0U) {
        cleaned.push_back(u'=');
    }
    const std::size_t padding = (cleaned.size() >= 2U && cleaned[cleaned.size() - 1U] == u'=')
        + (cleaned.size() >= 2U && cleaned[cleaned.size() - 2U] == u'=');
    if (padding > 2U) {
        return false;
    }
    for (std::size_t i = 0; i < cleaned.size(); i += 4) {
        int values[4] = {0, 0, 0, 0};
        int validCount = 0;
        for (std::size_t j = 0; j < 4; ++j) {
            const char16_t ch = cleaned[i + j];
            if (ch == u'=') {
                // 只在末尾允许填充。
                if (i + 4U != cleaned.size() || j < 2U) {
                    return false;
                }
                values[j] = 0;
            } else {
                const int value = Base64Value(ch);
                if (value < 0) {
                    return false;
                }
                values[j] = value;
                ++validCount;
            }
        }
        (void)validCount;
        out.push_back(static_cast<std::uint8_t>((values[0] << 2) | (values[1] >> 4)));
        if (out.size() > maxBytes) {
            return false;
        }
        if (cleaned[i + 2] != u'=') {
            out.push_back(static_cast<std::uint8_t>(((values[1] & 0x0F) << 4) | (values[2] >> 2)));
            if (out.size() > maxBytes) {
                return false;
            }
        }
        if (cleaned[i + 3] != u'=') {
            out.push_back(static_cast<std::uint8_t>(((values[2] & 0x03) << 6) | values[3]));
            if (out.size() > maxBytes) {
                return false;
            }
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// 名字归一化
// ---------------------------------------------------------------------------

struct AliasEntry final {
    U16View alias;
    U16View canonical;
};

constexpr AliasEntry kAliases[] = {
    {u"iex", u"invoke-expression"},
    {u"icm", u"invoke-command"},
    {u"iwr", u"invoke-webrequest"},
    {u"irm", u"invoke-restmethod"},
    {u"ipmo", u"import-module"},
    {u"gcm", u"get-command"},
    {u"gm", u"get-member"},
    {u"gci", u"get-childitem"},
    {u"gc", u"get-content"},
    {u"ni", u"new-item"},
    {u"ri", u"remove-item"},
    {u"cp", u"copy-item"},
    {u"mv", u"move-item"},
    {u"rm", u"remove-item"},
    {u"ls", u"get-childitem"},
    {u"dir", u"get-childitem"},
    {u"cat", u"get-content"},
    {u"curl", u"invoke-webrequest"},
    {u"wget", u"invoke-webrequest"},
    {u"start", u"start-process"},
    {u"saps", u"start-process"},
    {u"kill", u"stop-process"},
    {u"ps", u"get-process"},
    {u"sleep", u"start-sleep"},
};

U16 NormalizeCommandName(const U16View raw) {
    U16 cleaned;
    cleaned.reserve(raw.size());
    bool inSingle = false;
    bool inDouble = false;
    for (const char16_t ch : raw) {
        if (ch == u'\'' && !inDouble) {
            inSingle = !inSingle;
            continue;
        }
        if (ch == u'"' && !inSingle) {
            inDouble = !inDouble;
            continue;
        }
        if (ch == u'`') {
            continue;  // 反引号转义：Inv`oke-Expression
        }
        cleaned.push_back(LowerAscii(ch));
    }
    // 去掉调用符和首尾包装。
    while (!cleaned.empty() && (cleaned.front() == u'&' || cleaned.front() == u'.' || IsSpace(cleaned.front()))) {
        cleaned.erase(cleaned.begin());
    }
    // 路径调用：取最后一段。
    const std::size_t slash = cleaned.find_last_of(u"\\/");
    if (slash != U16::npos) {
        cleaned = cleaned.substr(slash + 1U);
    }
    // 去掉常见可执行后缀，方便规则统一。
    for (const U16View suffix : {U16View(u".exe"), U16View(u".com"), U16View(u".cmd"), U16View(u".bat")}) {
        if (cleaned.size() > suffix.size()
            && EqualsInsensitive(U16View(cleaned).substr(cleaned.size() - suffix.size()), suffix)) {
            cleaned.resize(cleaned.size() - suffix.size());
            break;
        }
    }
    for (const AliasEntry& alias : kAliases) {
        if (EqualsInsensitive(cleaned, alias.alias)) {
            return U16(alias.canonical);
        }
    }
    return cleaned;
}

bool IsPowerShellHost(const U16View name) noexcept {
    return EqualsInsensitive(name, u"powershell") || EqualsInsensitive(name, u"pwsh");
}

// ---------------------------------------------------------------------------
// 词法
// ---------------------------------------------------------------------------

enum class TokenKind : std::uint8_t {
    End,
    NewLine,
    Comment,
    Word,
    StringSingle,
    StringDouble,
    HereString,
    Variable,
    Number,
    Operator,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semicolon,
    Pipe,
    Ampersand,
    Dot,
    Subexpression,
};

struct Token final {
    TokenKind kind = TokenKind::End;
    std::uint32_t offset = 0;
    std::uint32_t length = 0;
    U16 value;          // 字符串/变量/单词的解码值或原文
    bool expandable = false;  // 双引号/双引号 here-string
    bool startsDash = false;  // Word 以 '-' 开头（参数或运算符）
    bool quoted = false;
};

bool IsWordDelimiter(const char16_t ch) noexcept {
    switch (ch) {
    case u' ': case u'\t': case u'\f': case u'\v':
    case u'\r': case u'\n':
    case u'|': case u';': case u'(': case u')': case u'{': case u'}':
    case u'[': case u']': case u',': case u'<': case u'>': case u'&':
    case u'"': case u'\'':
        return true;
    default:
        return false;
    }
}

class Lexer final {
public:
    Lexer(const U16View text, const std::size_t maxTokens) : text_(text), maxTokens_(maxTokens) {}

    std::vector<Token> Run() {
        std::vector<Token> tokens;
        std::size_t pos = 0;
        const std::size_t size = text_.size();
        while (pos < size) {
            if (tokens.size() >= maxTokens_) {
                limited_ = true;
                break;
            }
            const char16_t ch = text_[pos];
            if (IsSpace(ch)) {
                ++pos;
                continue;
            }
            if (ch == u'\r' || ch == u'\n') {
                const std::size_t start = pos;
                if (ch == u'\r' && pos + 1 < size && text_[pos + 1] == u'\n') {
                    pos += 2;
                } else {
                    ++pos;
                }
                Add(tokens, TokenKind::NewLine, start, static_cast<std::uint32_t>(pos - start));
                continue;
            }
            if (ch == u'`') {
                // 行续接：反引号后紧跟换行（允许 \r\n）时整段跳过。
                std::size_t cursor = pos + 1;
                if (cursor < size && text_[cursor] == u'\r') ++cursor;
                if (cursor < size && text_[cursor] == u'\n') {
                    pos = cursor + 1;
                    continue;
                }
            }
            if (ch == u'#') {
                const std::size_t start = pos;
                while (pos < size && text_[pos] != u'\r' && text_[pos] != u'\n') {
                    ++pos;
                }
                Add(tokens, TokenKind::Comment, start, static_cast<std::uint32_t>(pos - start));
                continue;
            }
            if (ch == u'<' && pos + 1 < size && text_[pos + 1] == u'#') {
                const std::size_t start = pos;
                pos += 2;
                bool closed = false;
                while (pos + 1 < size) {
                    if (text_[pos] == u'#' && text_[pos + 1] == u'>') {
                        pos += 2;
                        closed = true;
                        break;
                    }
                    ++pos;
                }
                if (!closed) {
                    pos = size;
                    ++unterminated_;
                }
                Add(tokens, TokenKind::Comment, start, static_cast<std::uint32_t>(pos - start));
                continue;
            }
            if (ch == u'\'') {
                LexSingleQuoted(tokens, pos);
                continue;
            }
            if (ch == u'"') {
                LexDoubleQuoted(tokens, pos);
                continue;
            }
            if (ch == u'@' && pos + 1 < size && (text_[pos + 1] == u'\'' || text_[pos + 1] == u'"')) {
                LexHereString(tokens, pos);
                continue;
            }
            if (ch == u'$') {
                LexVariable(tokens, pos);
                continue;
            }
            if (ch == u'@' && pos + 1 < size && text_[pos + 1] == u'(') {
                const std::size_t start = pos;
                pos += 2;
                Add(tokens, TokenKind::Subexpression, start, static_cast<std::uint32_t>(pos - start));
                continue;
            }
            if (IsDigit(ch)) {
                LexNumber(tokens, pos);
                continue;
            }
            switch (ch) {
            case u'(':
                Add(tokens, TokenKind::LParen, pos, 1);
                ++pos;
                continue;
            case u')':
                Add(tokens, TokenKind::RParen, pos, 1);
                ++pos;
                continue;
            case u'{':
                Add(tokens, TokenKind::LBrace, pos, 1);
                ++pos;
                continue;
            case u'}':
                Add(tokens, TokenKind::RBrace, pos, 1);
                ++pos;
                continue;
            case u'[':
                Add(tokens, TokenKind::LBracket, pos, 1);
                ++pos;
                continue;
            case u']':
                Add(tokens, TokenKind::RBracket, pos, 1);
                ++pos;
                continue;
            case u',':
                Add(tokens, TokenKind::Comma, pos, 1);
                ++pos;
                continue;
            case u';':
                Add(tokens, TokenKind::Semicolon, pos, 1);
                ++pos;
                continue;
            case u'|':
                if (pos + 1 < size && text_[pos + 1] == u'|') {
                    AddOperator(tokens, pos, 2);
                    pos += 2;
                } else {
                    Add(tokens, TokenKind::Pipe, pos, 1);
                    ++pos;
                }
                continue;
            case u'&':
                if (pos + 1 < size && text_[pos + 1] == u'&') {
                    AddOperator(tokens, pos, 2);
                    pos += 2;
                } else {
                    Add(tokens, TokenKind::Ampersand, pos, 1);
                    ++pos;
                }
                continue;
            case u'.':
                Add(tokens, TokenKind::Dot, pos, 1);
                ++pos;
                continue;
            case u':':
                if (pos + 1 < size && text_[pos + 1] == u':') {
                    AddOperator(tokens, pos, 2);
                    pos += 2;
                } else {
                    AddOperator(tokens, pos, 1);
                    ++pos;
                }
                continue;
            case u'=':
            case u'+':
            case u'-':
            case u'*':
            case u'/':
            case u'%':
            case u'!': {
                const std::size_t start = pos;
                if ((ch == u'-' || ch == u'/') && pos + 1 < size && IsAsciiAlpha(text_[pos + 1])) {
                    // -join / -f / -eq 与 /create 这类开关：交给 Word 分支。
                    LexWord(tokens, pos);
                    continue;
                }
                if (pos + 1 < size && text_[pos + 1] == u'=') {
                    pos += 2;
                } else {
                    ++pos;
                }
                AddOperator(tokens, start, static_cast<std::uint32_t>(pos - start));
                continue;
            }
            default:
                break;
            }
            LexWord(tokens, pos);
        }
        Token end;
        end.kind = TokenKind::End;
        end.offset = static_cast<std::uint32_t>(std::min<std::size_t>(pos, size));
        tokens.push_back(std::move(end));
        return tokens;
    }

    bool limited() const noexcept { return limited_; }
    std::uint32_t unterminated() const noexcept { return unterminated_; }

private:
    static void Add(std::vector<Token>& tokens, const TokenKind kind, const std::size_t offset,
                    const std::uint32_t length) {
        Token token;
        token.kind = kind;
        token.offset = static_cast<std::uint32_t>(offset);
        token.length = length;
        tokens.push_back(std::move(token));
    }

    void AddOperator(std::vector<Token>& tokens, const std::size_t offset, const std::uint32_t length) {
        Token token;
        token.kind = TokenKind::Operator;
        token.offset = static_cast<std::uint32_t>(offset);
        token.length = length;
        token.value = U16(text_.substr(offset, length));
        tokens.push_back(std::move(token));
    }

    static void AddWithValue(std::vector<Token>& tokens, const TokenKind kind, const std::size_t offset,
                             const std::uint32_t length, U16 value) {
        Token token;
        token.kind = kind;
        token.offset = static_cast<std::uint32_t>(offset);
        token.length = length;
        token.value = std::move(value);
        tokens.push_back(std::move(token));
    }

    void LexSingleQuoted(std::vector<Token>& tokens, std::size_t& pos) {
        const std::size_t start = pos;
        ++pos;
        U16 value;
        bool closed = false;
        while (pos < text_.size()) {
            const char16_t ch = text_[pos];
            if (ch == u'\'') {
                if (pos + 1 < text_.size() && text_[pos + 1] == u'\'') {
                    value.push_back(u'\'');
                    pos += 2;
                    continue;
                }
                ++pos;
                closed = true;
                break;
            }
            value.push_back(ch);
            ++pos;
        }
        if (!closed) {
            ++unterminated_;
        }
        Token token;
        token.kind = TokenKind::StringSingle;
        token.offset = static_cast<std::uint32_t>(start);
        token.length = static_cast<std::uint32_t>(pos - start);
        token.value = std::move(value);
        token.quoted = true;
        tokens.push_back(std::move(token));
    }

    static void AppendEscape(U16& value, const char16_t escaped) {
        switch (escaped) {
        case u'n': value.push_back(u'\n'); break;
        case u't': value.push_back(u'\t'); break;
        case u'r': value.push_back(u'\r'); break;
        case u'0': value.push_back(u'\0'); break;
        case u'a': value.push_back(u'\a'); break;
        case u'b': value.push_back(u'\b'); break;
        case u'f': value.push_back(u'\f'); break;
        case u'v': value.push_back(u'\v'); break;
        default: value.push_back(escaped); break;
        }
    }

    void LexDoubleQuoted(std::vector<Token>& tokens, std::size_t& pos) {
        const std::size_t start = pos;
        ++pos;
        U16 value;
        bool expandable = false;
        bool closed = false;
        while (pos < text_.size()) {
            const char16_t ch = text_[pos];
            if (ch == u'`' && pos + 1 < text_.size()) {
                AppendEscape(value, text_[pos + 1]);
                pos += 2;
                continue;
            }
            if (ch == u'"') {
                if (pos + 1 < text_.size() && text_[pos + 1] == u'"') {
                    value.push_back(u'"');
                    pos += 2;
                    continue;
                }
                ++pos;
                closed = true;
                break;
            }
            if (ch == u'$') {
                expandable = true;
            }
            value.push_back(ch);
            ++pos;
        }
        if (!closed) {
            ++unterminated_;
        }
        Token token;
        token.kind = TokenKind::StringDouble;
        token.offset = static_cast<std::uint32_t>(start);
        token.length = static_cast<std::uint32_t>(pos - start);
        token.value = std::move(value);
        token.expandable = expandable;
        token.quoted = true;
        tokens.push_back(std::move(token));
    }

    void LexHereString(std::vector<Token>& tokens, std::size_t& pos) {
        const std::size_t start = pos;
        const bool expandable = text_[pos + 1] == u'"';
        pos += 2;
        // @' 之后必须是换行（允许行尾空格）。
        while (pos < text_.size() && (text_[pos] == u' ' || text_[pos] == u'\t')) {
            ++pos;
        }
        if (pos < text_.size() && text_[pos] == u'\r') ++pos;
        if (pos < text_.size() && text_[pos] == u'\n') ++pos;
        U16 value;
        bool closed = false;
        while (pos < text_.size()) {
            const std::size_t lineStart = pos;
            std::size_t lineEnd = pos;
            while (lineEnd < text_.size() && text_[lineEnd] != u'\r' && text_[lineEnd] != u'\n') {
                ++lineEnd;
            }
            U16View line = U16View(text_).substr(lineStart, lineEnd - lineStart);
            line = TrimAscii(line);
            if (!line.empty() && line.size() >= 2U
                && line[0] == (expandable ? u'"' : u'\'') && line[1] == u'@'
                && TrimAscii(line.substr(2)).empty()) {
                closed = true;
                pos = lineEnd;
                if (pos < text_.size() && text_[pos] == u'\r') ++pos;
                if (pos < text_.size() && text_[pos] == u'\n') ++pos;
                break;
            }
            for (std::size_t i = lineStart; i < lineEnd; ++i) {
                value.push_back(text_[i]);
            }
            if (lineEnd < text_.size()) {
                if (text_[lineEnd] == u'\r') {
                    value.push_back(u'\r');
                    ++lineEnd;
                }
                if (lineEnd < text_.size() && text_[lineEnd] == u'\n') {
                    value.push_back(u'\n');
                    ++lineEnd;
                }
            }
            pos = lineEnd;
        }
        if (!closed) {
            ++unterminated_;
        }
        if (expandable) {
            U16 processed;
            processed.reserve(value.size());
            for (std::size_t i = 0; i < value.size(); ++i) {
                if (value[i] == u'`' && i + 1 < value.size()) {
                    AppendEscape(processed, value[i + 1]);
                    ++i;
                } else {
                    processed.push_back(value[i]);
                }
            }
            value = std::move(processed);
        } else {
            U16 processed;
            processed.reserve(value.size());
            for (std::size_t i = 0; i < value.size(); ++i) {
                if (value[i] == u'\'' && i + 1 < value.size() && value[i + 1] == u'\'') {
                    processed.push_back(u'\'');
                    ++i;
                } else {
                    processed.push_back(value[i]);
                }
            }
            value = std::move(processed);
        }
        Token token;
        token.kind = TokenKind::HereString;
        token.offset = static_cast<std::uint32_t>(start);
        token.length = static_cast<std::uint32_t>(pos - start);
        token.value = std::move(value);
        token.expandable = expandable;
        token.quoted = true;
        tokens.push_back(std::move(token));
    }

    void LexVariable(std::vector<Token>& tokens, std::size_t& pos) {
        const std::size_t start = pos;
        ++pos;
        if (pos < text_.size() && text_[pos] == u'(') {
            ++pos;
            Add(tokens, TokenKind::Subexpression, start, static_cast<std::uint32_t>(pos - start));
            return;
        }
        U16 value;
        if (pos < text_.size() && text_[pos] == u'{') {
            ++pos;
            while (pos < text_.size() && text_[pos] != u'}') {
                value.push_back(text_[pos]);
                ++pos;
            }
            if (pos < text_.size()) {
                ++pos;
            } else {
                ++unterminated_;
            }
        } else {
            while (pos < text_.size()) {
                const char16_t ch = text_[pos];
                if (IsAsciiAlpha(ch) || IsDigit(ch) || ch == u'_' || ch == u':' || ch == u'?' || ch == u'$' || ch == u'^') {
                    value.push_back(ch);
                    ++pos;
                } else {
                    break;
                }
            }
        }
        AddWithValue(tokens, TokenKind::Variable, start, static_cast<std::uint32_t>(pos - start), std::move(value));
    }

    void LexNumber(std::vector<Token>& tokens, std::size_t& pos) {
        const std::size_t start = pos;
        if (pos + 1 < text_.size() && text_[pos] == u'0' && (text_[pos + 1] == u'x' || text_[pos + 1] == u'X')) {
            pos += 2;
            while (pos < text_.size() && (IsHexDigit(text_[pos]) || text_[pos] == u'_')) {
                ++pos;
            }
        } else {
            bool seenDot = false;
            while (pos < text_.size()) {
                const char16_t ch = text_[pos];
                if (IsDigit(ch) || ch == u'_') {
                    ++pos;
                } else if (ch == u'.' && !seenDot) {
                    seenDot = true;
                    ++pos;
                } else if ((ch == u'e' || ch == u'E') && pos + 1 < text_.size()
                           && (IsDigit(text_[pos + 1]) || text_[pos + 1] == u'+' || text_[pos + 1] == u'-')) {
                    pos += 2;
                } else {
                    break;
                }
            }
        }
        // 数字后缀（l/d/u）一并吃掉。
        while (pos < text_.size() && (LowerAscii(text_[pos]) == u'l' || LowerAscii(text_[pos]) == u'd'
                                       || LowerAscii(text_[pos]) == u'u')) {
            ++pos;
        }
        Token token;
        token.kind = TokenKind::Number;
        token.offset = static_cast<std::uint32_t>(start);
        token.length = static_cast<std::uint32_t>(pos - start);
        token.value = U16(text_.substr(start, pos - start));
        tokens.push_back(std::move(token));
    }

    void LexWord(std::vector<Token>& tokens, std::size_t& pos) {
        const std::size_t start = pos;
        U16 value;
        const bool memberContext = !tokens.empty()
            && ((tokens.back().kind == TokenKind::Operator && EqualsInsensitive(tokens.back().value, u"::"))
                || tokens.back().kind == TokenKind::Dot);
        while (pos < text_.size()) {
            const char16_t ch = text_[pos];
            if (IsWordDelimiter(ch)) {
                break;
            }
            // 成员访问：::Type.Member 与 $x.Member 里的点在词法层切开。
            if (ch == u'.' && memberContext && !value.empty()) {
                break;
            }
            if (ch == u'`' && pos + 1 < text_.size()) {
                // 反引号是转义：保留原始字符，去掉反引号本身。
                value.push_back(text_[pos + 1]);
                pos += 2;
                continue;
            }
            if (ch == u'#' && pos != start) {
                value.push_back(ch);
                ++pos;
                continue;
            }
            value.push_back(ch);
            ++pos;
        }
        if (pos == start) {
            // 未识别的单字符：吞掉，避免死循环。
            value.push_back(text_[pos]);
            ++pos;
        }
        Token token;
        token.kind = TokenKind::Word;
        token.offset = static_cast<std::uint32_t>(start);
        token.length = static_cast<std::uint32_t>(pos - start);
        token.startsDash = !value.empty() && value.front() == u'-';
        token.value = std::move(value);
        tokens.push_back(std::move(token));
    }

    U16View text_;
    std::size_t maxTokens_ = 0;
    bool limited_ = false;
    std::uint32_t unterminated_ = 0;
};

// ---------------------------------------------------------------------------
// 常量表达式求值（PS-04）
// ---------------------------------------------------------------------------

struct EvalValue final {
    enum class Kind : std::uint8_t { Invalid, String, Bytes, List, Integer, Encoding, Type };
    Kind kind = Kind::Invalid;
    U16 text;
    std::vector<std::uint8_t> bytes;
    std::vector<EvalValue> items;
    std::int64_t integer = 0;
    U16 typeName;  // Encoding: "utf8"/"unicode"/"ascii"/"bigendianunicode"；Type: 归一化类型名
};

EvalValue MakeString(U16 text) {
    EvalValue value;
    value.kind = EvalValue::Kind::String;
    value.text = std::move(text);
    return value;
}

EvalValue MakeInteger(const std::int64_t integer) {
    EvalValue value;
    value.kind = EvalValue::Kind::Integer;
    value.integer = integer;
    return value;
}

U16 IntegerToText(const std::int64_t value) {
    if (value == 0) {
        return U16(u"0");
    }
    const bool negative = value < 0;
    std::uint64_t magnitude = negative ? static_cast<std::uint64_t>(-(value + 1)) + 1U : static_cast<std::uint64_t>(value);
    U16 digits;
    while (magnitude != 0U) {
        digits.push_back(static_cast<char16_t>(u'0' + (magnitude % 10U)));
        magnitude /= 10U;
    }
    if (negative) {
        digits.push_back(u'-');
    }
    std::reverse(digits.begin(), digits.end());
    return digits;
}

bool ParseIntegerText(const U16View text, std::int64_t& out) {
    const U16View trimmed = TrimAscii(text);
    if (trimmed.empty()) {
        return false;
    }
    bool negative = false;
    std::size_t index = 0;
    if (trimmed[0] == u'-') {
        negative = true;
        ++index;
    } else if (trimmed[0] == u'+') {
        ++index;
    }
    int base = 10;
    if (index + 1 < trimmed.size() && trimmed[index] == u'0'
        && (trimmed[index + 1] == u'x' || trimmed[index + 1] == u'X')) {
        base = 16;
        index += 2;
    }
    if (index >= trimmed.size()) {
        return false;
    }
    std::uint64_t value = 0;
    for (; index < trimmed.size(); ++index) {
        const char16_t ch = trimmed[index];
        if (ch == u'_') {
            continue;
        }
        int digit = -1;
        if (ch >= u'0' && ch <= u'9') {
            digit = static_cast<int>(ch - u'0');
        } else if (base == 16 && ch >= u'a' && ch <= u'f') {
            digit = static_cast<int>(ch - u'a') + 10;
        } else if (base == 16 && ch >= u'A' && ch <= u'F') {
            digit = static_cast<int>(ch - u'A') + 10;
        }
        if (digit < 0 || digit >= base) {
            return false;
        }
        if (value > (std::numeric_limits<std::uint64_t>::max() - static_cast<std::uint64_t>(digit)) / static_cast<std::uint64_t>(base)) {
            return false;
        }
        value = value * static_cast<std::uint64_t>(base) + static_cast<std::uint64_t>(digit);
    }
    if (value > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return false;
    }
    out = negative ? -static_cast<std::int64_t>(value) : static_cast<std::int64_t>(value);
    return true;
}

U16 NormalizeTypeName(const U16View text) {
    U16 out;
    out.reserve(text.size());
    for (const char16_t ch : text) {
        if (IsSpace(ch)) {
            continue;
        }
        out.push_back(LowerAscii(ch));
    }
    // 保留数组标记（char[]），去掉其余方括号。
    const bool array = out.find(u"[]") != U16::npos;
    U16 compact;
    compact.reserve(out.size());
    for (const char16_t ch : out) {
        if (ch != u'[' && ch != u']') {
            compact.push_back(ch);
        }
    }
    out = std::move(compact);
    if (StartsWithInsensitive(out, u"system.")) {
        out.erase(0, 7);
    }
    if (array) {
        out += u"[]";
    }
    return out;
}

U16 DecodeBytesToString(const std::vector<std::uint8_t>& bytes, const U16View encodingName) {
    if (EqualsInsensitive(encodingName, u"unicode") || EqualsInsensitive(encodingName, u"utf16")
        || EqualsInsensitive(encodingName, u"utf-16") || EqualsInsensitive(encodingName, u"bigendianunicode")) {
        bool odd = false;
        std::uint32_t replacements = 0;
        if (EqualsInsensitive(encodingName, u"bigendianunicode")) {
            return Utf16FromBigEndianBytes(bytes, odd, replacements);
        }
        return Utf16FromLittleEndianBytes(bytes, odd, replacements);
    }
    if (EqualsInsensitive(encodingName, u"ascii")) {
        U16 out;
        out.reserve(bytes.size());
        for (const std::uint8_t value : bytes) {
            out.push_back(value < 0x80U ? static_cast<char16_t>(value) : kReplacement);
        }
        return out;
    }
    // 默认按 UTF-8。
    U16 out;
    std::uint32_t replacements = 0;
    std::string utf8;
    utf8.reserve(bytes.size());
    for (const std::uint8_t value : bytes) {
        utf8.push_back(static_cast<char>(value));
    }
    AppendUtf16FromUtf8(utf8, out, replacements);
    return out;
}

class ConstantEvaluator final {
public:
    ConstantEvaluator(const std::vector<Token>& tokens, const std::size_t begin, const std::size_t end,
                      const std::size_t maxTokens, const std::vector<std::pair<U16, U16>>& symbols)
        : tokens_(tokens), begin_(begin), end_(end), maxTokens_(maxTokens), symbols_(symbols) {}

    std::optional<U16> Evaluate() {
        if (end_ <= begin_ || end_ - begin_ > maxTokens_) {
            return std::nullopt;
        }
        position_ = begin_;
        depth_ = 0;
        const EvalValue value = ParseExpression();
        if (value.kind == EvalValue::Kind::String) {
            return value.text;
        }
        if (value.kind == EvalValue::Kind::Integer) {
            return IntegerToText(value.integer);
        }
        return std::nullopt;
    }

private:
    const Token& Peek() const { return tokens_[position_ < end_ ? position_ : end_ - 1U]; }
    bool AtEnd() const { return position_ >= end_; }
    void Advance() { if (position_ < end_) ++position_; }

    bool IsOperator(const U16View text) const {
        if (AtEnd()) return false;
        const Token& token = tokens_[position_];
        return token.kind == TokenKind::Operator && EqualsInsensitive(token.value, text);
    }

    bool IsDashWord(const U16View text) const {
        if (AtEnd()) return false;
        const Token& token = tokens_[position_];
        return token.kind == TokenKind::Word && token.startsDash
            && EqualsInsensitive(U16View(token.value).substr(1), text);
    }

    EvalValue ParseExpression() {
        if (++depth_ > 24) {
            --depth_;
            return {};
        }
        EvalValue left = ParseAdditive();
        --depth_;
        return left;
    }

    EvalValue ParseAdditive() {
        if (++depth_ > 24) {
            --depth_;
            return {};
        }
        EvalValue left = ParseUnary();
        while (!AtEnd()) {
            if (IsOperator(u"+")) {
                Advance();
                EvalValue right = ParseUnary();
                left = CombineAdd(left, right);
                continue;
            }
            if (IsDashWord(u"join")) {
                Advance();
                EvalValue right = ParseUnary();
                left = CombineJoin(left, right);
                continue;
            }
            if (IsDashWord(u"f")) {
                Advance();
                EvalValue right = ParseFormatArguments();
                left = CombineFormat(left, right);
                continue;
            }
            break;
        }
        --depth_;
        return left;
    }

    EvalValue ParseFormatArguments() {
        std::vector<EvalValue> items;
        EvalValue first = ParseUnary();
        if (first.kind == EvalValue::Kind::Invalid) {
            return {};
        }
        items.push_back(std::move(first));
        while (!AtEnd() && tokens_[position_].kind == TokenKind::Comma) {
            Advance();
            EvalValue next = ParseUnary();
            if (next.kind == EvalValue::Kind::Invalid) {
                return {};
            }
            items.push_back(std::move(next));
        }
        if (items.size() == 1U) {
            return items.front();
        }
        EvalValue list;
        list.kind = EvalValue::Kind::List;
        list.items = std::move(items);
        return list;
    }

    EvalValue ParseUnary() {
        if (++depth_ > 24) {
            --depth_;
            return {};
        }
        if (IsDashWord(u"join")) {
            Advance();
            EvalValue operand = ParseUnary();
            --depth_;
            return JoinSingle(operand);
        }
        EvalValue value = ParsePrimary();
        --depth_;
        return value;
    }

    EvalValue ParsePrimary() {
        if (AtEnd() || ++depth_ > 24) {
            if (!AtEnd()) --depth_;
            return {};
        }
        EvalValue result;
        const Token& token = tokens_[position_];
        switch (token.kind) {
        case TokenKind::StringSingle:
            result = MakeString(token.value);
            Advance();
            break;
        case TokenKind::StringDouble:
        case TokenKind::HereString:
            result = MakeString(SubstituteVariables(token.value));
            Advance();
            break;
        case TokenKind::Number: {
            std::int64_t integer = 0;
            if (ParseIntegerText(token.value, integer)) {
                result = MakeInteger(integer);
            }
            Advance();
            break;
        }
        case TokenKind::Variable: {
            const U16 name = LowerAsciiCopy(StripVariablePrefix(token.value));
            for (const auto& [symbolName, symbolValue] : symbols_) {
                if (EqualsInsensitive(name, symbolName)) {
                    result = MakeString(symbolValue);
                    break;
                }
            }
            Advance();
            break;
        }
        case TokenKind::LParen:
        case TokenKind::Subexpression: {
            Advance();
            result = ParseExpression();
            if (!AtEnd() && tokens_[position_].kind == TokenKind::Comma) {
                std::vector<EvalValue> items;
                if (result.kind != EvalValue::Kind::Invalid) {
                    items.push_back(result);
                }
                while (!AtEnd() && tokens_[position_].kind == TokenKind::Comma) {
                    Advance();
                    EvalValue item = ParseExpression();
                    if (item.kind == EvalValue::Kind::Invalid) {
                        items.clear();
                        break;
                    }
                    items.push_back(std::move(item));
                }
                EvalValue list;
                list.kind = EvalValue::Kind::List;
                list.items = std::move(items);
                result = std::move(list);
            }
            if (!AtEnd() && tokens_[position_].kind == TokenKind::RParen) {
                Advance();
            }
            break;
        }
        case TokenKind::LBracket:
            result = ParseTypeExpression();
            break;
        default:
            break;
        }
        // 后缀：::成员 / .方法 / 索引
        while (!AtEnd()) {
            if (tokens_[position_].kind == TokenKind::Operator
                && EqualsInsensitive(tokens_[position_].value, u"::")) {
                Advance();
                if (AtEnd() || tokens_[position_].kind != TokenKind::Word) {
                    break;
                }
                const U16 member = LowerAsciiCopy(tokens_[position_].value);
                Advance();
                result = ApplyStaticMember(std::move(result), member);
                continue;
            }
            if (tokens_[position_].kind == TokenKind::Dot) {
                Advance();
                if (AtEnd() || tokens_[position_].kind != TokenKind::Word) {
                    break;
                }
                const U16 member = LowerAsciiCopy(tokens_[position_].value);
                Advance();
                result = ApplyInstanceMember(std::move(result), member);
                continue;
            }
            break;
        }
        --depth_;
        return result;
    }

    EvalValue ParseTypeExpression() {
        // [Type] 或 [Type[]]：读取到匹配的 ']'。空的 [] 作为数组标记保留。
        Advance();  // [
        U16 typeText;
        int depth = 1;
        while (!AtEnd()) {
            const TokenKind kind = tokens_[position_].kind;
            if (kind == TokenKind::LBracket) {
                if (depth == 1 && position_ + 1 < end_ && tokens_[position_ + 1].kind == TokenKind::RBracket) {
                    typeText += u"[]";
                    position_ += 2;
                    continue;
                }
                ++depth;
                Advance();
                continue;
            }
            if (kind == TokenKind::RBracket) {
                --depth;
                Advance();
                if (depth == 0) {
                    break;
                }
                continue;
            }
            typeText += tokens_[position_].value;
            Advance();
        }
        const U16 typeName = NormalizeTypeName(typeText);
        // 后面如果直接跟着一个值，按强制转换处理。
        if (!AtEnd() && tokens_[position_].kind != TokenKind::Operator
            && tokens_[position_].kind != TokenKind::Dot
            && tokens_[position_].kind != TokenKind::RParen
            && tokens_[position_].kind != TokenKind::Comma) {
            EvalValue operand = ParsePrimary();
            return CastValue(typeName, std::move(operand));
        }
        EvalValue value;
        value.kind = EvalValue::Kind::Type;
        value.typeName = typeName;
        return value;
    }

    EvalValue ApplyStaticMember(EvalValue base, const U16& member) {
        if (base.kind == EvalValue::Kind::Type) {
            // [Text.Encoding]::UTF8
            if (base.typeName == u"text.encoding" || base.typeName == u"encoding") {
                EvalValue value;
                value.kind = EvalValue::Kind::Encoding;
                value.typeName = member;
                return value;
            }
            // [Convert]::FromBase64String(...)
            if (base.typeName == u"convert") {
                return CallStaticFunction(member);
            }
            if (base.typeName == u"string" || base.typeName == u"char") {
                return CallStaticFunction(member);
            }
            return {};
        }
        if (base.kind == EvalValue::Kind::Encoding) {
            if (member == u"getstring" || member == u"getbytes") {
                return CallEncodingMethod(std::move(base), member);
            }
        }
        return {};
    }

    EvalValue ApplyInstanceMember(EvalValue base, const U16& member) {
        if (base.kind == EvalValue::Kind::Encoding) {
            if (member == u"getstring" || member == u"getbytes") {
                return CallEncodingMethod(std::move(base), member);
            }
            return {};
        }
        if (base.kind == EvalValue::Kind::String) {
            if (member == u"tostring" || member == u"trim" || member == u"tolower"
                || member == u"toupper" || member == u"replace") {
                return CallStringMethod(std::move(base), member);
            }
            if (member == u"length") {
                return MakeInteger(static_cast<std::int64_t>(base.text.size()));
            }
        }
        return {};
    }

    EvalValue CallStaticFunction(const U16& member) {
        std::vector<EvalValue> args = ParseArguments();
        if (member == u"frombase64string" && args.size() == 1U && args[0].kind == EvalValue::Kind::String) {
            std::vector<std::uint8_t> bytes;
            if (DecodeBase64(args[0].text, bytes, 16U * 1024U * 1024U)) {
                EvalValue value;
                value.kind = EvalValue::Kind::Bytes;
                value.bytes = std::move(bytes);
                return value;
            }
            return {};
        }
        if (member == u"join" && args.size() == 2U && args[0].kind == EvalValue::Kind::String) {
            return JoinValue(args[1], args[0].text);
        }
        if (member == u"concat") {
            U16 text;
            for (const EvalValue& arg : args) {
                if (arg.kind == EvalValue::Kind::String) {
                    text += arg.text;
                } else if (arg.kind == EvalValue::Kind::Integer) {
                    text += IntegerToText(arg.integer);
                } else {
                    return {};
                }
            }
            return MakeString(std::move(text));
        }
        if (member == u"toint32" && !args.empty() && args[0].kind == EvalValue::Kind::String) {
            std::int64_t value = 0;
            if (ParseIntegerText(args[0].text, value)) {
                return MakeInteger(value);
            }
        }
        (void)args;
        return {};
    }

    EvalValue CallEncodingMethod(EvalValue base, const U16& member) {
        std::vector<EvalValue> args = ParseArguments();
        if (member == u"getstring" && args.size() == 1U && args[0].kind == EvalValue::Kind::Bytes) {
            return MakeString(DecodeBytesToString(args[0].bytes, base.typeName));
        }
        if (member == u"getbytes" && args.size() == 1U && args[0].kind == EvalValue::Kind::String) {
            std::vector<std::uint8_t> bytes;
            if (EqualsInsensitive(base.typeName, u"unicode") || EqualsInsensitive(base.typeName, u"utf16")) {
                for (const char16_t unit : args[0].text) {
                    bytes.push_back(static_cast<std::uint8_t>(unit & 0xFFU));
                    bytes.push_back(static_cast<std::uint8_t>((unit >> 8U) & 0xFFU));
                }
            } else {
                const std::string utf8 = ToUtf8(args[0].text);
                bytes.assign(utf8.begin(), utf8.end());
            }
            EvalValue value;
            value.kind = EvalValue::Kind::Bytes;
            value.bytes = std::move(bytes);
            return value;
        }
        return {};
    }

    EvalValue CallStringMethod(EvalValue base, const U16& member) {
        std::vector<EvalValue> args = ParseArguments();
        if (member == u"tostring") {
            return base;
        }
        if (member == u"tolower") {
            return MakeString(LowerAsciiCopy(base.text));
        }
        if (member == u"toupper") {
            U16 text;
            text.reserve(base.text.size());
            for (const char16_t ch : base.text) {
                text.push_back(ch >= u'a' && ch <= u'z' ? static_cast<char16_t>(ch - u'a' + u'A') : ch);
            }
            return MakeString(std::move(text));
        }
        if (member == u"trim") {
            return MakeString(U16(TrimAscii(base.text)));
        }
        if (member == u"replace" && args.size() == 2U && args[0].kind == EvalValue::Kind::String
            && args[1].kind == EvalValue::Kind::String) {
            if (args[0].text.empty()) {
                return base;
            }
            U16 out;
            std::size_t pos = 0;
            while (pos < base.text.size()) {
                if (pos + args[0].text.size() <= base.text.size()
                    && EqualsInsensitive(U16View(base.text).substr(pos, args[0].text.size()), args[0].text)) {
                    out += args[1].text;
                    pos += args[0].text.size();
                } else {
                    out.push_back(base.text[pos]);
                    ++pos;
                }
            }
            return MakeString(std::move(out));
        }
        return {};
    }

    std::vector<EvalValue> ParseArguments() {
        std::vector<EvalValue> args;
        if (AtEnd() || tokens_[position_].kind != TokenKind::LParen) {
            return args;
        }
        Advance();
        if (!AtEnd() && tokens_[position_].kind == TokenKind::RParen) {
            Advance();
            return args;
        }
        while (!AtEnd()) {
            EvalValue value = ParseExpression();
            if (value.kind == EvalValue::Kind::Invalid) {
                args.clear();
                // 吃到此参数表结束，避免外层错位。
                int depth = 1;
                while (!AtEnd() && depth > 0) {
                    if (tokens_[position_].kind == TokenKind::LParen) ++depth;
                    if (tokens_[position_].kind == TokenKind::RParen) --depth;
                    Advance();
                }
                return args;
            }
            args.push_back(std::move(value));
            if (!AtEnd() && tokens_[position_].kind == TokenKind::Comma) {
                Advance();
                continue;
            }
            break;
        }
        if (!AtEnd() && tokens_[position_].kind == TokenKind::RParen) {
            Advance();
        }
        return args;
    }

    EvalValue CastValue(const U16& typeName, EvalValue operand) {
        if (typeName == u"char") {
            if (operand.kind == EvalValue::Kind::Integer && operand.integer >= 0 && operand.integer <= 0x10FFFF) {
                const std::uint32_t code = static_cast<std::uint32_t>(operand.integer);
                U16 text;
                if (code >= 0x10000U) {
                    text.push_back(static_cast<char16_t>(0xD800U + ((code - 0x10000U) >> 10U)));
                    text.push_back(static_cast<char16_t>(0xDC00U + ((code - 0x10000U) & 0x3FFU)));
                } else {
                    text.push_back(static_cast<char16_t>(code));
                }
                return MakeString(std::move(text));
            }
            if (operand.kind == EvalValue::Kind::String && operand.text.size() == 1U) {
                return operand;
            }
            return {};
        }
        if (typeName == u"char[]") {
            U16 text;
            if (operand.kind == EvalValue::Kind::List) {
                for (const EvalValue& item : operand.items) {
                    if (item.kind == EvalValue::Kind::Integer) {
                        text.push_back(static_cast<char16_t>(item.integer & 0xFFFF));
                    } else if (item.kind == EvalValue::Kind::String) {
                        text += item.text;
                    } else {
                        return {};
                    }
                }
                return MakeString(std::move(text));
            }
            if (operand.kind == EvalValue::Kind::String) {
                return operand;
            }
            return {};
        }
        if (typeName == u"string") {
            if (operand.kind == EvalValue::Kind::String) return operand;
            if (operand.kind == EvalValue::Kind::Integer) return MakeString(IntegerToText(operand.integer));
            return {};
        }
        if (typeName == u"byte" || typeName == u"int" || typeName == u"int32" || typeName == u"long") {
            if (operand.kind == EvalValue::Kind::Integer) return operand;
            if (operand.kind == EvalValue::Kind::String) {
                std::int64_t value = 0;
                if (ParseIntegerText(operand.text, value)) return MakeInteger(value);
            }
            return {};
        }
        return {};
    }

    EvalValue CombineAdd(EvalValue left, EvalValue right) {
        if (left.kind == EvalValue::Kind::Integer && right.kind == EvalValue::Kind::Integer) {
            return MakeInteger(left.integer + right.integer);
        }
        U16 text;
        if (left.kind == EvalValue::Kind::String) text += left.text;
        else if (left.kind == EvalValue::Kind::Integer) text += IntegerToText(left.integer);
        else return {};
        if (right.kind == EvalValue::Kind::String) text += right.text;
        else if (right.kind == EvalValue::Kind::Integer) text += IntegerToText(right.integer);
        else return {};
        return MakeString(std::move(text));
    }

    EvalValue CombineJoin(EvalValue left, EvalValue right) {
        // a -join b：left 是集合，right 是分隔符。
        U16 separator;
        if (right.kind == EvalValue::Kind::String) {
            separator = right.text;
        } else if (right.kind == EvalValue::Kind::Integer) {
            separator = IntegerToText(right.integer);
        } else if (right.kind != EvalValue::Kind::Invalid) {
            return {};
        }
        if (left.kind == EvalValue::Kind::List) {
            return JoinValue(left, separator);
        }
        if (left.kind == EvalValue::Kind::String) {
            return left;
        }
        return {};
    }

    EvalValue JoinValue(const EvalValue& value, const U16View separator) {
        U16 text;
        if (value.kind == EvalValue::Kind::List) {
            bool first = true;
            for (const EvalValue& item : value.items) {
                if (!first) text += separator;
                first = false;
                if (item.kind == EvalValue::Kind::String) {
                    text += item.text;
                } else if (item.kind == EvalValue::Kind::Integer) {
                    text += IntegerToText(item.integer);
                } else {
                    return {};
                }
            }
            return MakeString(std::move(text));
        }
        if (value.kind == EvalValue::Kind::String) {
            return value;
        }
        return {};
    }

    EvalValue JoinSingle(const EvalValue& value) {
        return JoinValue(value, U16View(u""));
    }

    EvalValue CombineFormat(EvalValue left, EvalValue right) {
        if (left.kind != EvalValue::Kind::String) {
            return {};
        }
        std::vector<EvalValue> args;
        if (right.kind == EvalValue::Kind::List) {
            args = right.items;
        } else if (right.kind != EvalValue::Kind::Invalid) {
            args.push_back(right);
        }
        U16 out;
        for (std::size_t i = 0; i < left.text.size(); ++i) {
            const char16_t ch = left.text[i];
            if (ch == u'{') {
                if (i + 1 < left.text.size() && left.text[i + 1] == u'{') {
                    out.push_back(u'{');
                    ++i;
                    continue;
                }
                std::size_t end = i + 1;
                std::size_t index = 0;
                bool valid = false;
                while (end < left.text.size() && IsDigit(left.text[end])) {
                    index = index * 10U + static_cast<std::size_t>(left.text[end] - u'0');
                    valid = true;
                    ++end;
                }
                if (valid && end < left.text.size() && left.text[end] == u'}') {
                    if (index >= args.size()) {
                        return {};
                    }
                    const EvalValue& arg = args[index];
                    if (arg.kind == EvalValue::Kind::String) {
                        out += arg.text;
                    } else if (arg.kind == EvalValue::Kind::Integer) {
                        out += IntegerToText(arg.integer);
                    } else {
                        return {};
                    }
                    i = end;
                    continue;
                }
            }
            out.push_back(ch);
        }
        return MakeString(std::move(out));
    }

    U16 SubstituteVariables(const U16View text) const {
        // 只替换"单次常量赋值"的变量；遇到未知变量就放弃整个字面量。
        U16 out;
        for (std::size_t i = 0; i < text.size(); ++i) {
            if (text[i] != u'$' || i + 1 >= text.size()) {
                out.push_back(text[i]);
                continue;
            }
            std::size_t end = i + 1;
            while (end < text.size()) {
                const char16_t ch = text[end];
                if (IsAsciiAlpha(ch) || IsDigit(ch) || ch == u'_' || ch == u':') {
                    ++end;
                } else {
                    break;
                }
            }
            if (end == i + 1) {
                out.push_back(text[i]);
                continue;
            }
            const U16 name = LowerAsciiCopy(text.substr(i + 1, end - i - 1));
            bool found = false;
            for (const auto& [symbolName, symbolValue] : symbols_) {
                if (EqualsInsensitive(name, symbolName)) {
                    out += symbolValue;
                    found = true;
                    break;
                }
            }
            if (!found) {
                return U16(text);  // 不能确定就保留原文（不是"已展开"）
            }
            i = end - 1;
        }
        return out;
    }

    static U16 StripVariablePrefix(const U16View text) {
        U16View name = text;
        if (!name.empty() && name.front() == u'$') {
            name.remove_prefix(1);
        }
        return U16(name);
    }

    const std::vector<Token>& tokens_;
    std::size_t begin_ = 0;
    std::size_t end_ = 0;
    std::size_t position_ = 0;
    std::size_t maxTokens_ = 0;
    int depth_ = 0;
    const std::vector<std::pair<U16, U16>>& symbols_;
};

// ---------------------------------------------------------------------------
// 规则目录（PS-06）
// ---------------------------------------------------------------------------

constexpr ScriptRuleInfo kRules[] = {
    {"ps.exec.invoke-expression", ScriptBehaviorCategory::Execution, ScriptBehaviorClass::Suspicious,
     "Dynamic expression execution (Invoke-Expression / iex)",
     "IEX evaluates a string as code. Common in loaders and download cradles, but also used by installers."},
    {"ps.exec.encoded-command", ScriptBehaviorCategory::Execution, ScriptBehaviorClass::Suspicious,
     "Encoded command line (-EncodedCommand / -enc)",
     "Base64/UTF-16 encoded PowerShell command. Legitimate automation exists, but it hides the real command line."},
    {"ps.exec.execution-policy-bypass", ScriptBehaviorCategory::Execution, ScriptBehaviorClass::Suspicious,
     "Execution policy bypass",
     "Bypassing or changing the execution policy removes a local safety prompt; administrators also do this in scripts."},
    {"ps.exec.hidden-window", ScriptBehaviorCategory::Execution, ScriptBehaviorClass::Suspicious,
     "Hidden window style",
     "A hidden PowerShell window suppresses user-visible evidence of execution."},
    {"ps.exec.dynamic-command", ScriptBehaviorCategory::Execution, ScriptBehaviorClass::Suspicious,
     "Dynamically constructed command name",
     "The command name is assembled from constants/decoding instead of being written literally."},
    {"ps.exec.lolbin", ScriptBehaviorCategory::Execution, ScriptBehaviorClass::Suspicious,
     "Living-off-the-land binary execution",
     "mshta/rundll32/regsvr32/certutil-class binaries execute script or download payloads without a PowerShell command line."},
    {"ps.download.web-request", ScriptBehaviorCategory::Download, ScriptBehaviorClass::Suspicious,
     "Remote content retrieval",
     "Invoke-WebRequest/WebClient/BITS/certutil download content from the network. The URL is reported separately."},
    {"ps.download.cradle", ScriptBehaviorCategory::Download, ScriptBehaviorClass::HighRisk,
     "Download-and-execute cradle",
     "A download primitive and dynamic execution occur in the same analysed text. This is the classic fileless loader shape."},
    {"ps.persistence.registry-run", ScriptBehaviorCategory::Persistence, ScriptBehaviorClass::HighRisk,
     "Run-key persistence",
     "Writing under CurrentVersion\\Run starts an arbitrary command at user logon."},
    {"ps.persistence.scheduled-task", ScriptBehaviorCategory::Persistence, ScriptBehaviorClass::Suspicious,
     "Scheduled task persistence",
     "Registering a scheduled task is a standard persistence and privilege mechanism; task content decides intent."},
    {"ps.persistence.service", ScriptBehaviorCategory::Persistence, ScriptBehaviorClass::Suspicious,
     "Service persistence",
     "Creating a service installs a long-running privileged component."},
    {"ps.persistence.wmi-subscription", ScriptBehaviorCategory::Persistence, ScriptBehaviorClass::HighRisk,
     "WMI event subscription persistence",
     "__EventFilter + CommandLineEventConsumer is a fileless, registry-free persistence mechanism."},
    {"ps.defense.amsi-bypass", ScriptBehaviorCategory::DefenseEvasion, ScriptBehaviorClass::HighRisk,
     "AMSI bypass indicators",
     "amsiInitFailed/AmsiUtils patching is used to blind PowerShell's script-block scanning."},
    {"ps.defense.defender-tamper", ScriptBehaviorCategory::DefenseEvasion, ScriptBehaviorClass::HighRisk,
     "Defender exclusion or disabling",
     "Adding exclusions or disabling real-time protection suppresses the built-in antivirus."},
    {"ps.defense.log-clear", ScriptBehaviorCategory::DefenseEvasion, ScriptBehaviorClass::HighRisk,
     "Event log clearing",
     "wevtutil cl / Clear-EventLog removes the audit trail."},
    {"ps.defense.shadow-copy-delete", ScriptBehaviorCategory::DefenseEvasion, ScriptBehaviorClass::HighRisk,
     "Shadow copy deletion",
     "Deleting volume shadow copies destroys backup/recovery points and is a ransomware precursor."},
    {"ps.credential.lsass-access", ScriptBehaviorCategory::CredentialAccess, ScriptBehaviorClass::HighRisk,
     "LSASS memory access",
     "Dumping or reading lsass memory yields account credentials and hashes."},
    {"ps.credential.mimikatz", ScriptBehaviorCategory::CredentialAccess, ScriptBehaviorClass::HighRisk,
     "Mimikatz / sekurlsa usage",
     "Mimikatz-style credential extraction is unambiguously offensive tooling."},
    {"ps.lateral.remote-session", ScriptBehaviorCategory::LateralMovement, ScriptBehaviorClass::Suspicious,
     "Remote PowerShell session",
     "Enter-PSSession/New-PSSession/Invoke-Command execute commands on other hosts; administrators use them heavily."},
    {"ps.discovery.host-recon", ScriptBehaviorCategory::Discovery, ScriptBehaviorClass::Informational,
     "Host reconnaissance command",
     "whoami/net user/systeminfo-class commands enumerate the local environment. Common in both admin and attacker scripts."},
    {"ps.discovery.domain-recon", ScriptBehaviorCategory::Discovery, ScriptBehaviorClass::Suspicious,
     "Domain reconnaissance",
     "Get-ADUser/Get-ADComputer/BloodHound-class enumeration maps Active Directory for lateral movement."},
    {"ps.payload.reflective-load", ScriptBehaviorCategory::Payload, ScriptBehaviorClass::HighRisk,
     "Reflective assembly load",
     "[Reflection.Assembly]::Load loads a .NET assembly from memory without touching disk."},
    {"ps.payload.pinvoke-native", ScriptBehaviorCategory::Payload, ScriptBehaviorClass::Suspicious,
     "Native memory API declaration",
     "A single VirtualAlloc/WriteProcessMemory declaration may be a DllImport for legitimate tooling; pairs are reported separately."},
    {"ps.payload.pinvoke-memory", ScriptBehaviorCategory::Payload, ScriptBehaviorClass::HighRisk,
     "P/Invoke memory-execution APIs",
     "VirtualAlloc/WriteProcessMemory/CreateRemoteThread-class declarations indicate native shellcode work."},
    {"ps.exfil.upload", ScriptBehaviorCategory::Exfiltration, ScriptBehaviorClass::Suspicious,
     "HTTP upload / exfiltration primitive",
     "WebClient.Upload*/POST requests send local data to a remote endpoint."},
    {"ps.obfuscation.backtick-command", ScriptBehaviorCategory::Obfuscation, ScriptBehaviorClass::Informational,
     "Backtick-obfuscated command name",
     "Backticks inside a command name (Inv`oke-Expression) defeat naive string matching."},
    {"ps.obfuscation.character-code", ScriptBehaviorCategory::Obfuscation, ScriptBehaviorClass::Suspicious,
     "Character-code string construction",
     "[char]65 / [char[]](...) builds strings without literal text."},
    {"ps.obfuscation.base64-literal", ScriptBehaviorCategory::Obfuscation, ScriptBehaviorClass::Informational,
     "Long base64 literal",
     "A long base64 blob may be a certificate, a key, or an encoded payload."},
    {"ps.obfuscation.string-concatenation", ScriptBehaviorCategory::Obfuscation, ScriptBehaviorClass::Informational,
     "Concatenated command name",
     "The command name is split into multiple string literals and joined at runtime."},
};

const ScriptRuleInfo* FindRule(const std::string_view id) {
    for (const ScriptRuleInfo& rule : kRules) {
        if (rule.id == id) {
            return &rule;
        }
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// 结构（PS-03）
// ---------------------------------------------------------------------------

struct ParameterUse final {
    U16 name;              // 不含 '-'，小写
    std::uint32_t offset = 0;
    std::uint32_t length = 0;
    bool hasValue = false;
    U16 valueText;         // 常量值（字符串或单词）
    std::uint32_t valueOffset = 0;
    std::uint32_t valueLength = 0;
};

struct Invocation final {
    U16 name;              // 归一化命令名
    U16 rawName;
    std::uint32_t nameOffset = 0;
    std::uint32_t nameLength = 0;
    bool dynamic = false;
    bool fromBacktick = false;
    bool fromConcatenation = false;
    bool fromCharacterCode = false;
    U16 decodedText;
    ScriptDecodeKind decodeKind = ScriptDecodeKind::StringConcatenation;
    std::vector<ParameterUse> parameters;
    U16 flattened;         // 小写、空格折叠的片段（有界）
    std::uint32_t startOffset = 0;
    std::uint32_t endOffset = 0;
};

U16 FlattenTokens(const std::vector<Token>& tokens, const std::size_t begin, const std::size_t end) {
    U16 out;
    for (std::size_t i = begin; i < end && out.size() < 2048U; ++i) {
        const Token& token = tokens[i];
        if (token.kind == TokenKind::Comment || token.kind == TokenKind::NewLine) {
            continue;
        }
        U16 piece;
        switch (token.kind) {
        case TokenKind::StringSingle:
        case TokenKind::StringDouble:
        case TokenKind::HereString:
            piece = token.value;
            break;
        case TokenKind::Word:
        case TokenKind::Number:
        case TokenKind::Variable:
        case TokenKind::Operator:
            piece = token.value;
            break;
        default:
            continue;
        }
        if (!out.empty()) {
            out.push_back(u' ');
        }
        out += LowerAsciiCopy(piece);
    }
    return out;
}

bool IsStatementSeparator(const TokenKind kind) noexcept {
    return kind == TokenKind::NewLine || kind == TokenKind::Semicolon
        || kind == TokenKind::LBrace || kind == TokenKind::RBrace;
}

bool IsKeyword(const U16View name) noexcept {
    static constexpr U16View kKeywords[] = {
        u"if", u"else", u"elseif", u"foreach", u"for", u"while", u"do", u"switch",
        u"function", u"filter", u"try", u"catch", u"finally", u"trap", u"return",
        u"throw", u"break", u"continue", u"param", u"begin", u"process", u"end",
        u"class", u"enum", u"using", u"workflow", u"in", u"data", u"dynamicparam",
    };
    for (const U16View keyword : kKeywords) {
        if (EqualsInsensitive(name, keyword)) {
            return true;
        }
    }
    return false;
}

std::vector<std::pair<U16, U16>> CollectConstantSymbols(const std::vector<Token>& tokens,
                                                        const std::size_t maxExpressionTokens) {
    struct VariableState final {
        U16 name;
        std::size_t assignments = 0;
        std::size_t rhsBegin = 0;
        std::size_t rhsEnd = 0;
    };
    std::vector<VariableState> states;
    const auto findState = [&states](const U16& name) -> VariableState* {
        for (VariableState& state : states) {
            if (EqualsInsensitive(state.name, name)) {
                return &state;
            }
        }
        return nullptr;
    };
    for (std::size_t i = 0; i + 2 < tokens.size(); ++i) {
        if (tokens[i].kind != TokenKind::Variable || tokens[i + 1].kind != TokenKind::Operator
            || !EqualsInsensitive(tokens[i + 1].value, u"=")) {
            continue;
        }
        U16 name = tokens[i].value;
        if (!name.empty() && name.front() == u'$') {
            name.erase(name.begin());
        }
        name = LowerAsciiCopy(name);
        if (name.empty()) {
            continue;
        }
        std::size_t rhsEnd = i + 2;
        int depth = 0;
        while (rhsEnd < tokens.size() && tokens[rhsEnd].kind != TokenKind::End) {
            const TokenKind kind = tokens[rhsEnd].kind;
            if (depth == 0 && (kind == TokenKind::NewLine || kind == TokenKind::Semicolon
                               || kind == TokenKind::RBrace || kind == TokenKind::Comment)) {
                break;
            }
            if (kind == TokenKind::LParen || kind == TokenKind::LBracket || kind == TokenKind::Subexpression) ++depth;
            if (kind == TokenKind::RParen || kind == TokenKind::RBracket) --depth;
            ++rhsEnd;
        }
        VariableState* state = findState(name);
        if (state == nullptr) {
            VariableState fresh;
            fresh.name = name;
            states.push_back(std::move(fresh));
            state = &states.back();
        }
        ++state->assignments;
        state->rhsBegin = i + 2;
        state->rhsEnd = rhsEnd;
    }
    std::vector<std::pair<U16, U16>> symbols;
    for (const VariableState& state : states) {
        if (state.assignments != 1U || state.rhsEnd <= state.rhsBegin) {
            continue;
        }
        ConstantEvaluator evaluator(tokens, state.rhsBegin, state.rhsEnd, maxExpressionTokens, symbols);
        if (const std::optional<U16> value = evaluator.Evaluate()) {
            symbols.emplace_back(state.name, *value);
        }
    }
    return symbols;
}

std::vector<Invocation> BuildInvocations(const std::vector<Token>& tokens,
                                         const std::vector<std::pair<U16, U16>>& symbols,
                                         const std::size_t maxExpressionTokens,
                                         const U16View sourceText) {
    std::vector<Invocation> invocations;
    std::size_t segmentBegin = 0;
    int parenDepth = 0;
    int bracketDepth = 0;
    const auto flush = [&](const std::size_t segmentEnd) {
        std::size_t begin = segmentBegin;
        while (begin < segmentEnd && tokens[begin].kind == TokenKind::Comment) {
            ++begin;
        }
        if (begin >= segmentEnd) {
            return;
        }
        std::size_t commandIndex = begin;
        bool callOperator = false;
        if (tokens[commandIndex].kind == TokenKind::Ampersand || tokens[commandIndex].kind == TokenKind::Dot) {
            callOperator = true;
            ++commandIndex;
            while (commandIndex < segmentEnd && tokens[commandIndex].kind == TokenKind::Comment) {
                ++commandIndex;
            }
            if (commandIndex >= segmentEnd) {
                return;
            }
        }
        // 赋值：$x = <command>。只有右侧以命令词开头时才当作调用，
        // 否则是纯表达式赋值（字符串/字符码/base64 解码），交给常量表处理。
        bool assignment = false;
        if (!callOperator && commandIndex + 1 < segmentEnd
            && tokens[commandIndex].kind == TokenKind::Variable
            && tokens[commandIndex + 1].kind == TokenKind::Operator
            && EqualsInsensitive(tokens[commandIndex + 1].value, u"=")) {
            assignment = true;
            commandIndex += 2;
            while (commandIndex < segmentEnd && tokens[commandIndex].kind == TokenKind::Comment) {
                ++commandIndex;
            }
            if (commandIndex >= segmentEnd) {
                return;
            }
            if (tokens[commandIndex].kind != TokenKind::Word) {
                return;
            }
        }
        (void)assignment;
        Invocation invocation;
        invocation.startOffset = tokens[begin].offset;
        invocation.endOffset = tokens[segmentEnd - 1].offset + tokens[segmentEnd - 1].length;
        invocation.flattened = FlattenTokens(tokens, begin, segmentEnd);
        const Token& command = tokens[commandIndex];
        if (command.kind == TokenKind::Word && !command.startsDash) {
            invocation.rawName = command.value;
            invocation.name = NormalizeCommandName(command.value);
            invocation.nameOffset = command.offset;
            invocation.nameLength = command.length;
        } else if (command.kind == TokenKind::StringSingle || command.kind == TokenKind::StringDouble
                   || command.kind == TokenKind::HereString) {
            invocation.rawName = command.value;
            invocation.name = NormalizeCommandName(command.value);
            invocation.nameOffset = command.offset;
            invocation.nameLength = command.length;
            invocation.dynamic = true;
        } else if (command.kind == TokenKind::Variable || command.kind == TokenKind::LParen
                   || command.kind == TokenKind::Subexpression || command.kind == TokenKind::LBracket
                   || command.kind == TokenKind::Number) {
            // 表达式命令：只取命令表达式本身，后面的 token 是参数。
            std::size_t expressionEnd = commandIndex;
            const auto scanBalanced = [&](const std::size_t start) {
                std::size_t cursor = start;
                int nesting = 0;
                do {
                    const TokenKind kind = tokens[cursor].kind;
                    if (kind == TokenKind::LParen || kind == TokenKind::Subexpression
                        || kind == TokenKind::LBracket) {
                        ++nesting;
                    } else if (kind == TokenKind::RParen || kind == TokenKind::RBracket) {
                        --nesting;
                    }
                    ++cursor;
                } while (cursor < segmentEnd && nesting > 0);
                return cursor;
            };
            if (command.kind == TokenKind::LParen || command.kind == TokenKind::Subexpression) {
                expressionEnd = scanBalanced(commandIndex);
            } else if (command.kind == TokenKind::LBracket) {
                expressionEnd = scanBalanced(commandIndex);
            } else {
                expressionEnd = commandIndex + 1U;
            }
            // 允许 [Type]::Member(...) / (...).Method(...) 这样的链式调用。
            while (expressionEnd < segmentEnd) {
                if (tokens[expressionEnd].kind == TokenKind::Operator
                    && EqualsInsensitive(tokens[expressionEnd].value, u"::")
                    && expressionEnd + 1 < segmentEnd && tokens[expressionEnd + 1].kind == TokenKind::Word) {
                    expressionEnd += 2;
                    if (expressionEnd < segmentEnd && tokens[expressionEnd].kind == TokenKind::LParen) {
                        expressionEnd = scanBalanced(expressionEnd);
                    }
                    continue;
                }
                if (tokens[expressionEnd].kind == TokenKind::Dot
                    && expressionEnd + 1 < segmentEnd && tokens[expressionEnd + 1].kind == TokenKind::Word) {
                    expressionEnd += 2;
                    if (expressionEnd < segmentEnd && tokens[expressionEnd].kind == TokenKind::LParen) {
                        expressionEnd = scanBalanced(expressionEnd);
                    }
                    continue;
                }
                break;
            }
            ConstantEvaluator evaluator(tokens, commandIndex, expressionEnd, maxExpressionTokens, symbols);
            if (const std::optional<U16> value = evaluator.Evaluate()) {
                invocation.rawName = *value;
                invocation.name = NormalizeCommandName(*value);
                invocation.decodedText = *value;
                invocation.decodeKind = command.kind == TokenKind::Variable
                    ? ScriptDecodeKind::VariableSubstitution
                    : ScriptDecodeKind::StringConcatenation;
                invocation.dynamic = true;
            } else {
                invocation.dynamic = true;
            }
            invocation.nameOffset = command.offset;
            invocation.nameLength = command.length;
            // 结构标记：多 token 的表达式视为"拼接构造"；出现 [char] 记为字符码构造。
            const bool multipleTokens = expressionEnd > commandIndex + 1U;
            if (multipleTokens) {
                invocation.fromConcatenation = true;
            }
            if (expressionEnd > commandIndex && command.offset + command.length <= sourceText.size()) {
                const std::size_t sliceEnd = tokens[expressionEnd - 1].offset + tokens[expressionEnd - 1].length;
                if (sliceEnd <= sourceText.size()) {
                    const U16View rawSlice = sourceText.substr(command.offset, sliceEnd - command.offset);
                    if (ContainsInsensitive(rawSlice, u"[char]")) {
                        invocation.fromCharacterCode = true;
                    }
                }
            }
        } else {
            return;
        }
        if (IsKeyword(invocation.name)) {
            return;
        }
        // 参数
        for (std::size_t i = commandIndex + 1; i < segmentEnd; ++i) {
            const Token& token = tokens[i];
            if (token.kind != TokenKind::Word || !token.startsDash || token.value.size() < 2U
                || !IsAsciiAlpha(token.value[1])) {
                continue;
            }
            ParameterUse parameter;
            parameter.name = LowerAsciiCopy(U16View(token.value).substr(1));
            parameter.offset = token.offset;
            parameter.length = token.length;
            if (i + 1 < segmentEnd) {
                const Token& next = tokens[i + 1];
                if (next.kind == TokenKind::StringSingle || next.kind == TokenKind::StringDouble
                    || next.kind == TokenKind::HereString || next.kind == TokenKind::Word
                    || next.kind == TokenKind::Number) {
                    if (!next.startsDash) {
                        parameter.hasValue = true;
                        parameter.valueText = next.kind == TokenKind::Word ? next.value : next.value;
                        parameter.valueOffset = next.offset;
                        parameter.valueLength = next.length;
                    }
                }
            }
            invocation.parameters.push_back(std::move(parameter));
        }
        // 反引号混淆证据：看源文本里的命令 token（LexWord 已把反引号去掉）。
        if (command.kind == TokenKind::Word && command.offset + command.length <= sourceText.size()) {
            const U16View rawSlice = sourceText.substr(command.offset, command.length);
            if (rawSlice.find(u'`') != U16View::npos) {
                invocation.fromBacktick = true;
            }
        }
        invocations.push_back(std::move(invocation));
    };
    for (std::size_t i = 0; i < tokens.size(); ++i) {
        const TokenKind kind = tokens[i].kind;
        if (kind == TokenKind::End) {
            flush(i);
            break;
        }
        if (kind == TokenKind::LParen || kind == TokenKind::Subexpression) ++parenDepth;
        if (kind == TokenKind::RParen) { if (parenDepth > 0) --parenDepth; }
        if (kind == TokenKind::LBracket) ++bracketDepth;
        if (kind == TokenKind::RBracket) { if (bracketDepth > 0) --bracketDepth; }
        const bool atTop = parenDepth == 0 && bracketDepth == 0;
        if (atTop && (IsStatementSeparator(kind) || kind == TokenKind::Pipe)) {
            flush(i);
            segmentBegin = i + 1;
        }
    }
    return invocations;
}

// ---------------------------------------------------------------------------
// 分析器
// ---------------------------------------------------------------------------

constexpr std::size_t kEvidencePreviewUnits = 160U;
constexpr std::size_t kLayerPreviewUnits = 600U;

class Analyzer final {
public:
    Analyzer(ScriptAnalysisResult& result, const ScriptAnalysisOptions& options)
        : result_(result), options_(options) {}

    void Run() {
        if (result_.source.text.empty()) {
            result_.collection = CollectionOutcome::success();
            result_.coverage.textComplete = !result_.source.truncated
                && result_.source.replacementCount == 0U && !result_.source.oddTrailingByte;
            result_.conclusion = AnalysisConclusion::NoEvidence;
            return;
        }
        result_.collection = result_.source.truncated
            ? CollectionOutcome::failure(CollectionStatus::Partial, "", 0, "input truncated")
            : CollectionOutcome::success();
        result_.coverage.textComplete = !result_.source.truncated
            && result_.source.replacementCount == 0U && !result_.source.oddTrailingByte;
        AnalyzeLayer(result_.source.text, 0, 0, static_cast<std::uint32_t>(result_.source.text.size()),
                     ScriptDecodeKind::EncodedCommand, false);
        Finalize();
    }

private:
    struct LayerContext final {
        U16View text;
        std::vector<Token> tokens;
        std::vector<Invocation> invocations;
        std::uint32_t depth = 0;
        bool textTruncated = false;
    };

    void Finalize() {
        const bool behavior = !result_.findings.empty();
        if (!StatusCarriesObservation(result_.collection.status)) {
            result_.conclusion = AnalysisConclusion::NoEvidence;
        } else if (behavior) {
            result_.conclusion = AnalysisConclusion::DifferenceObserved;
        } else if (result_.coverage.complete()) {
            result_.conclusion = AnalysisConclusion::NoDifferenceObserved;
        } else {
            result_.conclusion = AnalysisConclusion::Indeterminate;
        }
    }

    void AnalyzeLayer(const U16 text, const std::uint32_t depth, const std::uint32_t originOffset,
                      const std::uint32_t originLength, const ScriptDecodeKind kind, const bool recordLayer) {
        if (depth > options_.maxDecodeDepth) {
            result_.coverage.decodeLimited = true;
            return;
        }
        if (recordLayer) {
            if (result_.coverage.layers >= options_.maxDecodeDepth + 1U
                || decodedUnits_ + text.size() > options_.maxDecodedUnits) {
                result_.coverage.decodeLimited = true;
                return;
            }
            decodedUnits_ += text.size();
            ScriptDecodedLayer layer;
            layer.kind = kind;
            layer.depth = depth;
            layer.originOffset = originOffset;
            layer.originLength = originLength;
            layer.textUnits = text.size();
            layer.preview = ToUtf8(U16View(text).substr(0, std::min<std::size_t>(text.size(), kLayerPreviewUnits)));
            layer.text = text;
            result_.layers.push_back(std::move(layer));
            ++result_.coverage.layers;
        }
        Lexer lexer(U16View(text), options_.maxTokens);
        std::vector<Token> tokens = lexer.Run();
        result_.coverage.tokenCount += tokens.size();
        if (lexer.limited()) {
            result_.coverage.tokenLimited = true;
        }
        if (lexer.unterminated() > 0) {
            result_.coverage.unterminatedConstructs += lexer.unterminated();
        }
        const std::vector<std::pair<U16, U16>> symbols =
            CollectConstantSymbols(tokens, options_.maxExpressionTokens);
        const std::vector<Invocation> invocations =
            BuildInvocations(tokens, symbols, options_.maxExpressionTokens, U16View(text));
        LayerContext context{U16View(text), tokens, invocations, depth, lexer.limited()};

        RunCommandRules(context, symbols);
        RunLiteralRules(context);
        ExtractIocs(context);
        FindEncodedPayloads(context, symbols, depth);
        ExpandDecodedCommandLayers(context, depth);

        // 逐层结论：文本被截断时，只有找到真实行为才允许 DifferenceObserved；
        // 否则 Finalize 会把覆盖不足压到 Indeterminate。
    }

    void AddFinding(const ScriptRuleInfo& rule, const ScriptFindingBasis basis, const std::uint32_t offset,
                    const std::uint32_t length, const std::uint32_t layer, const U16View layerText,
                    std::optional<std::string> evidenceOverride = std::nullopt) {
        if (result_.findings.size() >= options_.maxFindings) {
            result_.coverage.findingsLimited = true;
            return;
        }
        const std::string key = std::string(rule.id) + "#" + std::to_string(layer) + "#" + std::to_string(offset);
        if (!findingKeys_.insert(key).second) {
            return;
        }
        ScriptFinding finding;
        finding.ruleId = std::string(rule.id);
        finding.category = rule.category;
        finding.classification = rule.classification;
        finding.basis = basis;
        finding.layer = layer;
        finding.offset = offset;
        finding.length = length;
        if (evidenceOverride.has_value()) {
            finding.evidence = std::move(*evidenceOverride);
        } else {
            const std::size_t safeOffset = std::min<std::size_t>(offset, layerText.size());
            const std::size_t safeLength = std::min<std::size_t>(length, layerText.size() - safeOffset);
            const U16View slice = layerText.substr(safeOffset, std::min<std::size_t>(safeLength, kEvidencePreviewUnits));
            finding.evidence = ToUtf8(slice);
        }
        result_.findings.push_back(std::move(finding));
    }

    void AddFindingById(const std::string_view ruleId, const ScriptFindingBasis basis, const std::uint32_t offset,
                        const std::uint32_t length, const std::uint32_t layer, const U16View layerText,
                        std::optional<std::string> evidenceOverride = std::nullopt) {
        if (const ScriptRuleInfo* rule = FindRule(ruleId)) {
            AddFinding(*rule, basis, offset, length, layer, layerText, std::move(evidenceOverride));
        }
    }

    void AddIndicator(const std::string_view kind, const U16View value, const std::uint32_t layer,
                      const std::uint32_t offset, const std::uint32_t length) {
        if (result_.indicators.size() >= options_.maxIndicators) {
            result_.coverage.indicatorsLimited = true;
            return;
        }
        ScriptIndicator indicator;
        indicator.kind = std::string(kind);
        indicator.value = ToUtf8(value.substr(0, std::min<std::size_t>(value.size(), 256U)));
        indicator.layer = layer;
        indicator.offset = offset;
        indicator.length = length;
        result_.indicators.push_back(std::move(indicator));
    }

    void AddIoc(const ScriptIocKind kind, const U16View value, const std::uint32_t layer,
                const std::uint32_t offset) {
        if (result_.iocs.size() >= options_.maxIocs) {
            result_.coverage.iocsLimited = true;
            return;
        }
        const std::string key = std::string(ScriptIocKindName(kind)) + "#" + ToUtf8(LowerAsciiCopy(value));
        if (!iocKeys_.insert(key).second) {
            return;
        }
        ScriptIoc ioc;
        ioc.kind = kind;
        ioc.value = ToUtf8(value.substr(0, std::min<std::size_t>(value.size(), 512U)));
        ioc.layer = layer;
        ioc.offset = offset;
        result_.iocs.push_back(std::move(ioc));
    }

    // --- 命令规则 ---------------------------------------------------------

    static bool LayerContainsToken(const LayerContext& context, const U16View needle) {
        for (const Token& token : context.tokens) {
            if (token.kind == TokenKind::StringSingle || token.kind == TokenKind::StringDouble
                || token.kind == TokenKind::HereString || token.kind == TokenKind::Word
                || token.kind == TokenKind::Variable) {
                if (ContainsInsensitive(token.value, needle)) {
                    return true;
                }
            }
        }
        return false;
    }

    bool LayerHasRule(const std::uint32_t layer, const std::string_view ruleId) const {
        for (const ScriptFinding& finding : result_.findings) {
            if (finding.layer == layer && finding.ruleId == ruleId) {
                return true;
            }
        }
        return false;
    }

    void RunCommandRules(const LayerContext& context, const std::vector<std::pair<U16, U16>>& symbols) {
        const std::uint32_t layer = context.depth;
        const U16View text = context.text;
        for (const Invocation& invocation : context.invocations) {
            const U16View name = invocation.name;
            const U16View raw = invocation.rawName;
            if (name.empty()) {
                continue;
            }
            // 编码命令 + 隐藏窗口 + 执行策略
            if (IsPowerShellHost(name)) {
                for (const ParameterUse& parameter : invocation.parameters) {
                    const U16View param = parameter.name;
                    if (param == u"encodedcommand" || param == u"enc" || param == u"ec"
                        || (param == u"e" && parameter.hasValue)) {
                        AddFindingById("ps.exec.encoded-command", ScriptFindingBasis::Parameter,
                                       parameter.offset, parameter.length, layer, text);
                    }
                    if ((param == u"executionpolicy" || param == u"ep") && parameter.hasValue
                        && (EqualsInsensitive(parameter.valueText, u"bypass")
                            || EqualsInsensitive(parameter.valueText, u"unrestricted"))) {
                        AddFindingById("ps.exec.execution-policy-bypass", ScriptFindingBasis::Parameter,
                                       parameter.offset, parameter.length, layer, text);
                    }
                    if ((param == u"windowstyle" || param == u"w") && parameter.hasValue
                        && EqualsInsensitive(parameter.valueText, u"hidden")) {
                        AddFindingById("ps.exec.hidden-window", ScriptFindingBasis::Parameter,
                                       parameter.offset, parameter.length, layer, text);
                    }
                }
            }
            // 命令名混淆/构造
            if (invocation.fromBacktick) {
                AddFindingById("ps.obfuscation.backtick-command", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            if (invocation.fromCharacterCode) {
                AddFindingById("ps.obfuscation.character-code", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            if (invocation.fromConcatenation) {
                AddFindingById("ps.obfuscation.string-concatenation", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            if (invocation.dynamic && !name.empty()
                && (invocation.fromConcatenation || invocation.fromCharacterCode)) {
                AddFindingById("ps.exec.dynamic-command", ScriptFindingBasis::DecodedConstant,
                               invocation.nameOffset, invocation.nameLength, layer, text,
                               ToUtf8(invocation.name));
            }
            if (EqualsInsensitive(name, u"invoke-expression")) {
                std::optional<std::string> evidence;
                if (invocation.dynamic && !name.empty()) {
                    evidence = ToUtf8(invocation.name);
                }
                AddFindingById("ps.exec.invoke-expression", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text, std::move(evidence));
            }
            if (EqualsInsensitive(name, u"add-type")) {
                bool typeDefinition = false;
                for (const ParameterUse& parameter : invocation.parameters) {
                    if (parameter.name == u"typedefinition" || parameter.name == u"type") {
                        typeDefinition = true;
                        break;
                    }
                }
                if (typeDefinition && ContainsInsensitive(invocation.flattened, u"add-type")) {
                    // Add-Type 本身只是编译代码；P/Invoke 规则会在字面量层单独报。
                }
            }
            if (EqualsInsensitive(name, u"set-executionpolicy")) {
                if (ContainsInsensitive(invocation.flattened, u"bypass")
                    || ContainsInsensitive(invocation.flattened, u"unrestricted")) {
                    AddFindingById("ps.exec.execution-policy-bypass", ScriptFindingBasis::Command,
                                   invocation.nameOffset, invocation.nameLength, layer, text);
                }
            }
            // 下载
            bool download = false;
            if (EqualsInsensitive(name, u"invoke-webrequest") || EqualsInsensitive(name, u"invoke-restmethod")
                || EqualsInsensitive(name, u"start-bitstransfer")) {
                download = true;
            }
            if (download) {
                AddFindingById("ps.download.web-request", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            if (EqualsInsensitive(name, u"certutil")
                && (ContainsInsensitive(invocation.flattened, u"-urlcache")
                    || ContainsInsensitive(invocation.flattened, u"-decode")
                    || ContainsInsensitive(invocation.flattened, u"-verifyctl"))) {
                AddFindingById("ps.download.web-request", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            if (EqualsInsensitive(name, u"bitsadmin")
                && ContainsInsensitive(invocation.flattened, u"/transfer")) {
                AddFindingById("ps.download.web-request", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            // 持久化
            if (EqualsInsensitive(name, u"new-itemproperty") || EqualsInsensitive(name, u"set-itemproperty")
                || EqualsInsensitive(name, u"reg")) {
                if (ContainsInsensitive(invocation.flattened, u"currentversion\\run")
                    || ContainsInsensitive(invocation.flattened, u"currentversion\\runonce")
                    || ContainsInsensitive(invocation.flattened, u"\\runonce")
                    || ContainsInsensitive(invocation.flattened, u"\\runservices")) {
                    AddFindingById("ps.persistence.registry-run", ScriptFindingBasis::Command,
                                   invocation.nameOffset, invocation.nameLength, layer, text);
                }
            }
            if (EqualsInsensitive(name, u"register-scheduledtask")
                || EqualsInsensitive(name, u"new-scheduledtaskaction")
                || (EqualsInsensitive(name, u"schtasks") && ContainsInsensitive(invocation.flattened, u"/create"))) {
                AddFindingById("ps.persistence.scheduled-task", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            if (EqualsInsensitive(name, u"new-service")
                || (EqualsInsensitive(name, u"sc") && ContainsInsensitive(invocation.flattened, u"create"))) {
                AddFindingById("ps.persistence.service", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            // 防御规避
            if (EqualsInsensitive(name, u"set-mppreference") || EqualsInsensitive(name, u"add-mppreference")) {
                if (ContainsInsensitive(invocation.flattened, u"exclusion")
                    || ContainsInsensitive(invocation.flattened, u"disable")) {
                    AddFindingById("ps.defense.defender-tamper", ScriptFindingBasis::Command,
                                   invocation.nameOffset, invocation.nameLength, layer, text);
                }
            }
            if (EqualsInsensitive(name, u"wevtutil")
                && StartsWithInsensitive(invocation.flattened, u"wevtutil cl")) {
                AddFindingById("ps.defense.log-clear", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            if (EqualsInsensitive(name, u"clear-eventlog")) {
                AddFindingById("ps.defense.log-clear", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            if (EqualsInsensitive(name, u"vssadmin")
                && ContainsInsensitive(invocation.flattened, u"delete")
                && ContainsInsensitive(invocation.flattened, u"shadows")) {
                AddFindingById("ps.defense.shadow-copy-delete", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            if (EqualsInsensitive(name, u"wmic")
                && ContainsInsensitive(invocation.flattened, u"shadowcopy")
                && ContainsInsensitive(invocation.flattened, u"delete")) {
                AddFindingById("ps.defense.shadow-copy-delete", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            // 凭据
            if (EqualsInsensitive(name, u"procdump")
                && LayerContainsToken(context, u"lsass")) {
                AddFindingById("ps.credential.lsass-access", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            if (EqualsInsensitive(name, u"invoke-mimikatz")
                || EqualsInsensitive(name, u"mimikatz")) {
                AddFindingById("ps.credential.mimikatz", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            // 横向
            if (EqualsInsensitive(name, u"enter-pssession") || EqualsInsensitive(name, u"new-pssession")
                || EqualsInsensitive(name, u"invoke-command")) {
                AddFindingById("ps.lateral.remote-session", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            // 侦察
            if (EqualsInsensitive(name, u"whoami") || EqualsInsensitive(name, u"systeminfo")
                || EqualsInsensitive(name, u"nltest") || EqualsInsensitive(name, u"quser")
                || EqualsInsensitive(name, u"gpresult")
                || (EqualsInsensitive(name, u"net") && (StartsWithInsensitive(invocation.flattened, u"net user")
                                                        || StartsWithInsensitive(invocation.flattened, u"net group")
                                                        || StartsWithInsensitive(invocation.flattened, u"net localgroup")))
                || (EqualsInsensitive(name, u"ipconfig") && ContainsInsensitive(invocation.flattened, u"/all"))) {
                AddFindingById("ps.discovery.host-recon", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            if (EqualsInsensitive(name, u"get-aduser") || EqualsInsensitive(name, u"get-adcomputer")
                || EqualsInsensitive(name, u"get-addomain") || EqualsInsensitive(name, u"get-adgroup")
                || EqualsInsensitive(name, u"get-adgroupmember") || EqualsInsensitive(name, u"bloodhound")
                || EqualsInsensitive(name, u"sharphound")) {
                AddFindingById("ps.discovery.domain-recon", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            // LOLBin
            if (EqualsInsensitive(name, u"mshta") || EqualsInsensitive(name, u"rundll32")
                || EqualsInsensitive(name, u"regsvr32") || EqualsInsensitive(name, u"msbuild")
                || EqualsInsensitive(name, u"installutil")
                || (EqualsInsensitive(name, u"wmic") && ContainsInsensitive(invocation.flattened, u"process")
                    && ContainsInsensitive(invocation.flattened, u"call")
                    && ContainsInsensitive(invocation.flattened, u"create"))) {
                AddFindingById("ps.exec.lolbin", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            // 远程上传
            if ((EqualsInsensitive(name, u"invoke-webrequest") || EqualsInsensitive(name, u"invoke-restmethod"))
                && (ContainsInsensitive(invocation.flattened, u"post")
                    || ContainsInsensitive(invocation.flattened, u"put"))) {
                AddFindingById("ps.exfil.upload", ScriptFindingBasis::Command,
                               invocation.nameOffset, invocation.nameLength, layer, text);
            }
            (void)raw;
            (void)symbols;
        }
        // 方法级下载/反射/上传检测（不依赖调用切分）
        ScanMemberPatterns(context);
        // 下载 + 执行组合：同一层里既有 IEX 又有下载原语。
        const ScriptFinding* iex = nullptr;
        for (const ScriptFinding& finding : result_.findings) {
            if (finding.layer == layer && finding.ruleId == "ps.exec.invoke-expression") {
                iex = &finding;
                break;
            }
        }
        if (iex != nullptr && LayerHasRule(layer, "ps.download.web-request")) {
            AddFindingById("ps.download.cradle", ScriptFindingBasis::DecodedConstant,
                           iex->offset, iex->length, layer, text);
        }
    }

    void ScanMemberPatterns(const LayerContext& context) {
        const std::uint32_t layer = context.depth;
        const std::vector<Token>& tokens = context.tokens;
        for (std::size_t i = 0; i + 1 < tokens.size(); ++i) {
            // .Method(...)
            if (tokens[i].kind == TokenKind::Dot && tokens[i + 1].kind == TokenKind::Word) {
                const U16& member = tokens[i + 1].value;
                if (EqualsInsensitive(member, u"downloadstring") || EqualsInsensitive(member, u"downloaddata")
                    || EqualsInsensitive(member, u"downloadfile")) {
                    AddFindingById("ps.download.web-request", ScriptFindingBasis::Command,
                                   tokens[i + 1].offset, tokens[i + 1].length, layer, context.text);
                }
                if (EqualsInsensitive(member, u"uploadstring") || EqualsInsensitive(member, u"uploadfile")
                    || EqualsInsensitive(member, u"uploaddata") || EqualsInsensitive(member, u"uploadvalues")) {
                    AddFindingById("ps.exfil.upload", ScriptFindingBasis::Command,
                                   tokens[i + 1].offset, tokens[i + 1].length, layer, context.text);
                }
            }
            // [Reflection.Assembly]::Load
            if (tokens[i].kind == TokenKind::LBracket) {
                std::size_t end = i + 1;
                U16 typeText;
                while (end < tokens.size() && tokens[end].kind != TokenKind::RBracket && end - i < 16U) {
                    typeText += tokens[end].value;
                    ++end;
                }
                if (end < tokens.size() && tokens[end].kind == TokenKind::RBracket
                    && (ContainsInsensitive(typeText, u"reflection.assembly"))) {
                    if (end + 2 < tokens.size() && tokens[end + 1].kind == TokenKind::Operator
                        && EqualsInsensitive(tokens[end + 1].value, u"::")
                        && tokens[end + 2].kind == TokenKind::Word
                        && (EqualsInsensitive(tokens[end + 2].value, u"load")
                            || EqualsInsensitive(tokens[end + 2].value, u"loadfrom")
                            || EqualsInsensitive(tokens[end + 2].value, u"loadfile")
                            || EqualsInsensitive(tokens[end + 2].value, u"loadwithpartialname"))) {
                        AddFindingById("ps.payload.reflective-load", ScriptFindingBasis::Command,
                                       tokens[end + 2].offset, tokens[end + 2].length, layer, context.text);
                    }
                }
            }
        }
    }

    // --- 字面量规则 -------------------------------------------------------

    void RunLiteralRules(const LayerContext& context) {
        const std::uint32_t layer = context.depth;
        bool hasLsass = false;
        bool hasMiniDump = false;
        bool hasMimikatz = false;
        bool hasAmsi = false;
        bool pinvokeAllocSet = false;
        bool pinvokeWriteSet = false;
        std::uint32_t pinvokeAllocOffset = 0;
        std::uint32_t pinvokeAllocLength = 0;
        for (const Token& token : context.tokens) {
            if (token.kind != TokenKind::StringSingle && token.kind != TokenKind::StringDouble
                && token.kind != TokenKind::HereString) {
                continue;
            }
            const U16View value = token.value;
            if (value.empty()) {
                continue;
            }
            // AMSI 绕过
            if (ContainsInsensitive(value, u"amsiinitfailed") || ContainsInsensitive(value, u"amsiutils")
                || (ContainsInsensitive(value, u"amsi")
                    && (ContainsInsensitive(value, u"setvalue") || ContainsInsensitive(value, u"getfield")
                        || ContainsInsensitive(value, u"nonpublic") || ContainsInsensitive(value, u"patch")
                        || ContainsInsensitive(value, u"context")))) {
                if (!hasAmsi) {
                    AddFindingById("ps.defense.amsi-bypass", ScriptFindingBasis::Literal,
                                   token.offset, token.length, layer, context.text);
                    hasAmsi = true;
                }
            }

            // 凭据素材
            if (ContainsInsensitive(value, u"lsass")) {
                hasLsass = true;
            }
            if (ContainsInsensitive(value, u"minidump") || ContainsInsensitive(value, u"comsvcs")) {
                hasMiniDump = true;
            }
            if (ContainsInsensitive(value, u"mimikatz") || ContainsInsensitive(value, u"sekurlsa")) {
                hasMimikatz = true;
            }
            // P/Invoke 内存执行
            const bool virtualAlloc = ContainsInsensitive(value, u"virtualalloc");
            const bool remoteWrite = ContainsInsensitive(value, u"writeprocessmemory")
                || ContainsInsensitive(value, u"createremotethread")
                || ContainsInsensitive(value, u"ntcreatethread")
                || ContainsInsensitive(value, u"rtlmovememory");
            if (virtualAlloc) {
                if (!pinvokeAllocSet) {
                    pinvokeAllocSet = true;
                    pinvokeAllocOffset = token.offset;
                    pinvokeAllocLength = token.length;
                }
            }
            if (remoteWrite) {
                pinvokeWriteSet = true;
            }
            if (virtualAlloc && remoteWrite) {
                AddFindingById("ps.payload.pinvoke-memory", ScriptFindingBasis::Literal,
                               token.offset, token.length, layer, context.text);
            } else if (virtualAlloc || ContainsInsensitive(value, u"writeprocessmemory")) {
                AddFindingById("ps.payload.pinvoke-native", ScriptFindingBasis::Literal,
                               token.offset, token.length, layer, context.text);
            }
            // 长 base64 字面量
            if (value.size() >= 100U && LooksLikeBase64Blob(value)) {
                AddFindingById("ps.obfuscation.base64-literal", ScriptFindingBasis::Literal,
                               token.offset, token.length, layer, context.text);
                AddIndicator("long-base64", value, layer, token.offset, token.length);
            }
            // 解码桩
            if (ContainsInsensitive(value, u"frombase64string")
                || ContainsInsensitive(value, u"gzipstream") || ContainsInsensitive(value, u"deflatestream")) {
                AddIndicator("decode-stub", value, layer, token.offset, token.length);
            }
            // 直接写出的 mimikatz 字符串
            if (ContainsInsensitive(value, u"mimikatz") || ContainsInsensitive(value, u"sekurlsa::")) {
                AddFindingById("ps.credential.mimikatz", ScriptFindingBasis::Literal,
                               token.offset, token.length, layer, context.text);
            }
        }
        if (pinvokeAllocSet && pinvokeWriteSet
            && !LayerHasRule(layer, "ps.payload.pinvoke-memory")) {
            AddFindingById("ps.payload.pinvoke-memory", ScriptFindingBasis::Literal,
                           pinvokeAllocOffset, pinvokeAllocLength, layer, context.text,
                           std::string("VirtualAlloc and remote-write APIs are declared in the same layer"));
        }
        // WMI 订阅：类名通常是不带引号的裸词。
        bool wmiFilter = false;
        bool wmiConsumer = false;
        for (const Token& token : context.tokens) {
            if (token.kind != TokenKind::Word && token.kind != TokenKind::StringSingle
                && token.kind != TokenKind::StringDouble) {
                continue;
            }
            if (ContainsInsensitive(token.value, u"__eventfilter")) {
                wmiFilter = true;
            }
            if (ContainsInsensitive(token.value, u"commandlineeventconsumer")
                || ContainsInsensitive(token.value, u"filtertoconsumerbinding")) {
                wmiConsumer = true;
            }
        }
        if (wmiConsumer || (wmiFilter && wmiConsumer)) {
            AddFindingById("ps.persistence.wmi-subscription", ScriptFindingBasis::Literal, 0, 0, layer, context.text);
        }
        if (hasLsass && (hasMiniDump || hasMimikatz)
            && !LayerHasRule(layer, "ps.credential.lsass-access")) {
            AddFindingById("ps.credential.lsass-access", ScriptFindingBasis::Literal, 0, 0, layer, context.text,
                           std::string("lsass referenced with dump tooling in the same layer"));
        }
    }

    static bool LooksLikeBase64Blob(const U16View value) noexcept {
        std::size_t count = 0;
        for (const char16_t ch : value) {
            if (IsSpace(ch)) continue;
            if (Base64Value(ch) >= 0 || ch == u'=') {
                ++count;
            } else {
                return false;
            }
        }
        return count >= 100U;
    }

    // --- IOC --------------------------------------------------------------

    void ExtractIocs(const LayerContext& context) {
        const std::uint32_t layer = context.depth;
        for (const Token& token : context.tokens) {
            if (token.kind != TokenKind::StringSingle && token.kind != TokenKind::StringDouble
                && token.kind != TokenKind::HereString && token.kind != TokenKind::Word) {
                continue;
            }
            const U16View value = token.value;
            if (value.empty()) {
                continue;
            }
            ExtractUrlsAndHosts(value, layer, token.offset);
            ExtractIpv4(value, layer, token.offset);
            ExtractRegistryPaths(value, layer, token.offset);
            ExtractFilePaths(value, layer, token.offset);
            ExtractHashes(value, layer, token.offset);
        }
    }

    void ExtractUrlsAndHosts(const U16View value, const std::uint32_t layer, const std::uint32_t baseOffset) {
        static constexpr U16View kSchemes[] = {u"http://", u"https://", u"ftp://", u"ftps://"};
        for (const U16View scheme : kSchemes) {
            std::size_t pos = 0;
            while (pos + scheme.size() <= value.size()) {
                bool matched = true;
                for (std::size_t i = 0; i < scheme.size(); ++i) {
                    if (LowerAscii(value[pos + i]) != scheme[i]) {
                        matched = false;
                        break;
                    }
                }
                if (!matched) {
                    ++pos;
                    continue;
                }
                std::size_t end = pos + scheme.size();
                while (end < value.size()) {
                    const char16_t ch = value[end];
                    if (IsSpace(ch) || ch == u'"' || ch == u'\'' || ch == u')' || ch == u']'
                        || ch == u'}' || ch == u',' || ch == u';' || ch == u'>' || ch == u'<') {
                        break;
                    }
                    ++end;
                }
                const U16View url = value.substr(pos, end - pos);
                AddIoc(ScriptIocKind::Url, url, layer, baseOffset + static_cast<std::uint32_t>(pos));
                // 域名：scheme 之后到 '/' 或 ':' 之前。
                std::size_t hostEnd = pos + scheme.size();
                while (hostEnd < end && value[hostEnd] != u'/' && value[hostEnd] != u':'
                       && value[hostEnd] != u'?' && value[hostEnd] != u'#') {
                    ++hostEnd;
                }
                const U16View host = value.substr(pos + scheme.size(), hostEnd - (pos + scheme.size()));
                if (host.find(u'.') != U16View::npos) {
                    AddIoc(ScriptIocKind::Domain, host, layer, baseOffset + static_cast<std::uint32_t>(pos + scheme.size()));
                }
                pos = end;
            }
        }
    }

    static bool ParseIpv4(const U16View text, std::size_t begin, std::size_t end) noexcept {
        int index = 0;
        std::size_t cursor = begin;
        while (cursor < end && index < 4) {
            int value = 0;
            std::size_t digits = 0;
            while (cursor < end && IsDigit(text[cursor])) {
                value = value * 10 + static_cast<int>(text[cursor] - u'0');
                if (value > 255) return false;
                ++digits;
                ++cursor;
            }
            if (digits == 0 || digits > 3) return false;
            ++index;
            if (index < 4) {
                if (cursor >= end || text[cursor] != u'.') return false;
                ++cursor;
            }
        }
        return index == 4 && cursor == end;
    }

    void ExtractIpv4(const U16View value, const std::uint32_t layer, const std::uint32_t baseOffset) {
        std::size_t pos = 0;
        while (pos < value.size()) {
            if (!IsDigit(value[pos])) {
                ++pos;
                continue;
            }
            const std::size_t start = pos;
            while (pos < value.size() && (IsDigit(value[pos]) || value[pos] == u'.')) {
                ++pos;
            }
            std::size_t end = pos;
            while (end > start && value[end - 1] == u'.') {
                --end;
            }
            if (end > start && ParseIpv4(value, start, end)) {
                AddIoc(ScriptIocKind::Ipv4, value.substr(start, end - start), layer,
                       baseOffset + static_cast<std::uint32_t>(start));
            }
        }
    }

    void ExtractRegistryPaths(const U16View value, const std::uint32_t layer, const std::uint32_t baseOffset) {
        static constexpr U16View kPrefixes[] = {
            u"hklm:\\", u"hkcu:\\", u"hkcr:\\", u"hku:\\",
            u"hkey_local_machine\\", u"hkey_current_user\\",
            u"hkey_classes_root\\", u"hkey_users\\",
        };
        for (const U16View prefix : kPrefixes) {
            const std::size_t pos = FindInsensitive(value, prefix);
            if (pos == U16View::npos) {
                continue;
            }
            std::size_t end = pos;
            while (end < value.size() && value[end] != u'"' && value[end] != u'\''
                   && value[end] != u'\r' && value[end] != u'\n' && !IsSpace(value[end])) {
                ++end;
            }
            AddIoc(ScriptIocKind::RegistryPath, value.substr(pos, end - pos), layer,
                   baseOffset + static_cast<std::uint32_t>(pos));
        }
    }

    void ExtractFilePaths(const U16View value, const std::uint32_t layer, const std::uint32_t baseOffset) {
        // 盘符路径
        for (std::size_t i = 0; i + 2 < value.size(); ++i) {
            if (IsAsciiAlpha(value[i]) && value[i + 1] == u':' && (value[i + 2] == u'\\' || value[i + 2] == u'/')) {
                if (i > 0 && (IsAsciiAlpha(value[i - 1]) || IsDigit(value[i - 1]))) {
                    continue;
                }
                std::size_t end = i + 2;
                while (end < value.size() && value[end] != u'"' && value[end] != u'\''
                       && value[end] != u'\r' && value[end] != u'\n' && value[end] != u'|'
                       && value[end] != u';' && value[end] != u',') {
                    ++end;
                }
                AddIoc(ScriptIocKind::FilePath, value.substr(i, end - i), layer,
                       baseOffset + static_cast<std::uint32_t>(i));
                i = end - 1;
            }
        }
        // UNC
        for (std::size_t i = 0; i + 1 < value.size(); ++i) {
            if (value[i] == u'\\' && value[i + 1] == u'\\') {
                std::size_t end = i + 2;
                while (end < value.size() && value[end] != u'"' && value[end] != u'\''
                       && value[end] != u'\r' && value[end] != u'\n' && !IsSpace(value[end])) {
                    ++end;
                }
                if (end > i + 2) {
                    AddIoc(ScriptIocKind::FilePath, value.substr(i, end - i), layer,
                           baseOffset + static_cast<std::uint32_t>(i));
                }
                i = end - 1;
            }
        }
    }

    void ExtractHashes(const U16View value, const std::uint32_t layer, const std::uint32_t baseOffset) {
        std::size_t pos = 0;
        while (pos < value.size()) {
            if (!IsHexDigit(value[pos])) {
                ++pos;
                continue;
            }
            const std::size_t start = pos;
            while (pos < value.size() && IsHexDigit(value[pos])) {
                ++pos;
            }
            const std::size_t length = pos - start;
            if (length == 32U || length == 40U || length == 64U) {
                const bool leftOk = start == 0 || !IsAsciiAlphaNumeric(value[start - 1]);
                const bool rightOk = pos == value.size() || !IsAsciiAlphaNumeric(value[pos]);
                if (leftOk && rightOk) {
                    AddIoc(ScriptIocKind::Hash, value.substr(start, length), layer,
                           baseOffset + static_cast<std::uint32_t>(start));
                }
            }
        }
    }

    static std::size_t FindInsensitive(const U16View text, const U16View needle) noexcept {
        if (needle.empty() || text.size() < needle.size()) {
            return U16View::npos;
        }
        for (std::size_t i = 0; i + needle.size() <= text.size(); ++i) {
            if (EqualsInsensitive(text.substr(i, needle.size()), needle)) {
                return i;
            }
        }
        return U16View::npos;
    }

    // --- 编码载荷 ---------------------------------------------------------

    static bool LooksLikeScriptText(const U16View text) noexcept {
        if (text.find(u'\n') != U16View::npos || text.find(u'\r') != U16View::npos
            || text.find(u';') != U16View::npos || text.find(u'|') != U16View::npos
            || text.find(u'(') != U16View::npos || text.find(u')') != U16View::npos) {
            return true;
        }
        const std::size_t space = text.find(u' ');
        if (space == U16View::npos) {
            return false;
        }
        const U16 first = LowerAsciiCopy(text.substr(0, space));
        return EqualsInsensitive(first, u"iex") || EqualsInsensitive(first, u"invoke-expression")
            || EqualsInsensitive(first, u"powershell") || EqualsInsensitive(first, u"pwsh")
            || EqualsInsensitive(first, u"cmd") || EqualsInsensitive(first, u"start-process");
    }

    void ExpandDecodedCommandLayers(const LayerContext& context, const std::uint32_t depth) {
        if (depth >= options_.maxDecodeDepth) {
            return;
        }
        for (const Invocation& invocation : context.invocations) {
            if (invocation.decodedText.empty() || !LooksLikeScriptText(invocation.decodedText)) {
                continue;
            }
            const std::string key = std::to_string(depth) + "#"
                + std::to_string(invocation.nameOffset) + "#" + ToUtf8(invocation.decodedText);
            if (!decodedCommandKeys_.insert(key).second) {
                continue;
            }
            AnalyzeLayer(invocation.decodedText, depth + 1U, invocation.nameOffset,
                         invocation.nameLength, invocation.decodeKind, true);
        }
    }

    void FindEncodedPayloads(const LayerContext& context, const std::vector<std::pair<U16, U16>>& symbols,
                             const std::uint32_t depth) {
        for (const Invocation& invocation : context.invocations) {
            if (!IsPowerShellHost(invocation.name)) {
                continue;
            }
            for (const ParameterUse& parameter : invocation.parameters) {
                const U16View param = parameter.name;
                if (!(param == u"encodedcommand" || param == u"enc" || param == u"ec"
                      || (param == u"e" && parameter.hasValue))) {
                    continue;
                }
                U16 valueText = parameter.valueText;
                if (!parameter.hasValue) {
                    continue;
                }
                // 值可能是变量：查常量表。
                if (!parameter.valueText.empty() && parameter.valueText.front() == u'$') {
                    const U16 name = LowerAsciiCopy(U16View(parameter.valueText).substr(1));
                    bool resolved = false;
                    for (const auto& [symbolName, symbolValue] : symbols) {
                        if (EqualsInsensitive(name, symbolName)) {
                            valueText = symbolValue;
                            resolved = true;
                            break;
                        }
                    }
                    if (!resolved) {
                        continue;
                    }
                }
                EmitEncodedLayer(valueText, depth, parameter.valueOffset, parameter.valueLength);
            }
        }
    }

    void EmitEncodedLayer(const U16View base64Text, const std::uint32_t parentDepth,
                          const std::uint32_t originOffset, const std::uint32_t originLength) {
        const std::string key = std::to_string(parentDepth) + "#" + std::to_string(originOffset) + "#"
            + ToUtf8(base64Text.substr(0, 128));
        if (!encodedKeys_.insert(key).second) {
            return;
        }
        std::vector<std::uint8_t> bytes;
        if (!DecodeBase64(base64Text, bytes, options_.maxDecodedUnits * 2U)) {
            ++result_.coverage.decodeFailures;
            return;
        }
        if (bytes.empty()) {
            return;
        }
        bool odd = false;
        std::uint32_t replacements = 0;
        U16 decoded = Utf16FromLittleEndianBytes(bytes, odd, replacements);
        if (decoded.empty()) {
            ++result_.coverage.decodeFailures;
            return;
        }
        const std::uint32_t nextDepth = parentDepth + 1U;
        if (nextDepth > options_.maxDecodeDepth) {
            result_.coverage.decodeLimited = true;
            return;
        }
        if (decodedUnits_ + decoded.size() > options_.maxDecodedUnits) {
            result_.coverage.decodeLimited = true;
            return;
        }
        decodedUnits_ += decoded.size();
        AnalyzeLayer(std::move(decoded), nextDepth, originOffset, originLength,
                     ScriptDecodeKind::EncodedCommand, true);
    }

    ScriptAnalysisResult& result_;
    const ScriptAnalysisOptions& options_;
    std::size_t decodedUnits_ = 0;
    std::set<std::string> decodedCommandKeys_;
    std::set<std::string> encodedKeys_;
    std::set<std::string> findingKeys_;
    std::set<std::string> iocKeys_;
};

// ---------------------------------------------------------------------------
// 名称
// ---------------------------------------------------------------------------

const char* ScriptTextEncodingNameImpl(const ScriptTextEncoding encoding) noexcept {
    switch (encoding) {
    case ScriptTextEncoding::Empty: return "empty";
    case ScriptTextEncoding::Utf8: return "utf-8";
    case ScriptTextEncoding::Utf8Bom: return "utf-8-bom";
    case ScriptTextEncoding::Utf16Le: return "utf-16le";
    case ScriptTextEncoding::Utf16Be: return "utf-16be";
    case ScriptTextEncoding::AnsiBytes: return "ansi-bytes";
    case ScriptTextEncoding::TextOnly: return "text-only";
    }
    return "unknown";
}

} // namespace

// ---------------------------------------------------------------------------
// 公开实现
// ---------------------------------------------------------------------------

const char* ScriptTextEncodingName(const ScriptTextEncoding encoding) noexcept {
    return ScriptTextEncodingNameImpl(encoding);
}

const char* ScriptBehaviorCategoryName(const ScriptBehaviorCategory category) noexcept {
    switch (category) {
    case ScriptBehaviorCategory::Execution: return "execution";
    case ScriptBehaviorCategory::Download: return "download";
    case ScriptBehaviorCategory::Persistence: return "persistence";
    case ScriptBehaviorCategory::DefenseEvasion: return "defense-evasion";
    case ScriptBehaviorCategory::CredentialAccess: return "credential-access";
    case ScriptBehaviorCategory::LateralMovement: return "lateral-movement";
    case ScriptBehaviorCategory::Discovery: return "discovery";
    case ScriptBehaviorCategory::Payload: return "payload";
    case ScriptBehaviorCategory::Exfiltration: return "exfiltration";
    case ScriptBehaviorCategory::Obfuscation: return "obfuscation";
    }
    return "unknown";
}

const char* ScriptBehaviorClassName(const ScriptBehaviorClass classification) noexcept {
    switch (classification) {
    case ScriptBehaviorClass::Informational: return "informational";
    case ScriptBehaviorClass::Suspicious: return "suspicious";
    case ScriptBehaviorClass::HighRisk: return "high-risk";
    }
    return "unknown";
}

const char* ScriptFindingBasisName(const ScriptFindingBasis basis) noexcept {
    switch (basis) {
    case ScriptFindingBasis::Command: return "command";
    case ScriptFindingBasis::Parameter: return "parameter";
    case ScriptFindingBasis::Literal: return "literal";
    case ScriptFindingBasis::DecodedConstant: return "decoded-constant";
    }
    return "unknown";
}

const char* ScriptDecodeKindName(const ScriptDecodeKind kind) noexcept {
    switch (kind) {
    case ScriptDecodeKind::EncodedCommand: return "encoded-command";
    case ScriptDecodeKind::Base64String: return "base64-string";
    case ScriptDecodeKind::CharacterCode: return "character-code";
    case ScriptDecodeKind::StringConcatenation: return "string-concatenation";
    case ScriptDecodeKind::FormatString: return "format-string";
    case ScriptDecodeKind::EncodingCast: return "encoding-cast";
    case ScriptDecodeKind::VariableSubstitution: return "variable-substitution";
    }
    return "unknown";
}

const char* ScriptIocKindName(const ScriptIocKind kind) noexcept {
    switch (kind) {
    case ScriptIocKind::Url: return "url";
    case ScriptIocKind::Ipv4: return "ipv4";
    case ScriptIocKind::Domain: return "domain";
    case ScriptIocKind::RegistryPath: return "registry-path";
    case ScriptIocKind::FilePath: return "file-path";
    case ScriptIocKind::Hash: return "hash";
    }
    return "unknown";
}

std::span<const ScriptRuleInfo> ScriptRuleCatalog() noexcept {
    return {kRules, std::size(kRules)};
}

const ScriptRuleInfo* FindScriptRule(const std::string_view id) noexcept {
    return FindRule(id);
}

ScriptText DecodePowerShellText(const std::span<const std::uint8_t> bytes, const std::size_t maxBytes) {
    ScriptText result;
    const std::size_t limit = maxBytes == 0U ? bytes.size() : std::min(bytes.size(), maxBytes);
    result.sourceBytes = limit;
    result.truncated = limit < bytes.size();
    const std::span<const std::uint8_t> view = bytes.first(limit);
    if (view.empty()) {
        result.encoding = ScriptTextEncoding::Empty;
        return result;
    }
    // BOM
    if (view.size() >= 3U && view[0] == 0xEFU && view[1] == 0xBBU && view[2] == 0xBFU) {
        result.hadBom = true;
        result.encoding = ScriptTextEncoding::Utf8Bom;
        const std::string payload(reinterpret_cast<const char*>(view.data() + 3), view.size() - 3U);
        std::uint32_t replacements = 0;
        AppendUtf16FromUtf8(payload, result.text, replacements);
        result.replacementCount = replacements;
        return result;
    }
    if (view.size() >= 2U && view[0] == 0xFFU && view[1] == 0xFEU) {
        result.hadBom = true;
        result.encoding = ScriptTextEncoding::Utf16Le;
        bool odd = false;
        std::uint32_t replacements = 0;
        result.text = Utf16FromLittleEndianBytes(view.subspan(2), odd, replacements);
        result.oddTrailingByte = odd;
        result.replacementCount = replacements;
        return result;
    }
    if (view.size() >= 2U && view[0] == 0xFEU && view[1] == 0xFFU) {
        result.hadBom = true;
        result.encoding = ScriptTextEncoding::Utf16Be;
        bool odd = false;
        std::uint32_t replacements = 0;
        result.text = Utf16FromBigEndianBytes(view.subspan(2), odd, replacements);
        result.oddTrailingByte = odd;
        result.replacementCount = replacements;
        return result;
    }
    // 无 BOM 的 UTF-16 里 0x00 是合法 UTF-8 字节，必须先做 UTF-16 启发式，
    // 否则 "i\0e\0x\0" 会被当成带 NUL 的 UTF-8。
    bool littleEndian = true;
    if (LooksLikeUtf16(view, littleEndian)) {
        result.encoding = littleEndian ? ScriptTextEncoding::Utf16Le : ScriptTextEncoding::Utf16Be;
        bool odd = false;
        std::uint32_t replacements = 0;
        result.text = littleEndian ? Utf16FromLittleEndianBytes(view, odd, replacements)
                                   : Utf16FromBigEndianBytes(view, odd, replacements);
        result.oddTrailingByte = odd;
        result.replacementCount = replacements;
        return result;
    }
    const std::string raw(reinterpret_cast<const char*>(view.data()), view.size());
    if (LooksLikeUtf8(raw)) {
        result.encoding = ScriptTextEncoding::Utf8;
        std::uint32_t replacements = 0;
        AppendUtf16FromUtf8(raw, result.text, replacements);
        result.replacementCount = replacements;
        return result;
    }
    result.encoding = ScriptTextEncoding::AnsiBytes;
    result.text.reserve(view.size());
    for (const std::uint8_t value : view) {
        result.text.push_back(static_cast<char16_t>(value));
    }
    return result;
}

ScriptAnalysisResult AnalyzePowerShellScript(const std::span<const std::uint8_t> bytes,
                                             const ScriptAnalysisOptions& options) {
    ScriptAnalysisResult result;
    result.source = DecodePowerShellText(bytes, options.maxInputBytes);
    Analyzer analyzer(result, options);
    analyzer.Run();
    return result;
}

ScriptAnalysisResult AnalyzePowerShellText(const std::u16string_view text, const ScriptAnalysisOptions& options) {
    ScriptAnalysisResult result;
    result.source.text = U16(text.substr(0, options.maxInputBytes / 2U));
    result.source.sourceBytes = 0;
    result.source.encoding = ScriptTextEncoding::TextOnly;
    result.source.truncated = text.size() > result.source.text.size();
    Analyzer analyzer(result, options);
    analyzer.Run();
    return result;
}

JsonValue BuildPowerShellAnalysisJson(const ScriptAnalysisResult& result) {
    JsonObject root;
    root.emplace_back("schemaVersion", JsonValue::makeUInt(1U));
    root.emplace_back("ruleSetVersion", JsonValue::makeUInt(kPowerShellRuleSetVersion));
    root.emplace_back("conclusion", JsonValue::makeString(AnalysisConclusionName(result.conclusion)));
    root.emplace_back("collection", JsonValue::makeObject({
        {"status", JsonValue::makeString(CollectionStatusName(result.collection.status))},
        {"nativeCode", result.collection.nativeCode.present
            ? JsonValue::makeU64Text(result.collection.nativeCode.value, U64Format::Decimal)
            : JsonValue::makeNull()},
        {"message", JsonValue::makeString(result.collection.message)},
    }));
    root.emplace_back("source", JsonValue::makeObject({
        {"encoding", JsonValue::makeString(ScriptTextEncodingName(result.source.encoding))},
        {"sizeBytes", JsonValue::makeU64Text(result.source.sourceBytes, U64Format::Decimal)},
        {"textUnits", JsonValue::makeU64Text(result.source.text.size(), U64Format::Decimal)},
        {"truncated", JsonValue::makeBool(result.source.truncated)},
        {"hadBom", JsonValue::makeBool(result.source.hadBom)},
        {"replacementUnits", JsonValue::makeUInt(result.source.replacementCount)},
        {"oddTrailingByte", JsonValue::makeBool(result.source.oddTrailingByte)},
    }));
    root.emplace_back("coverage", JsonValue::makeObject({
        {"textComplete", JsonValue::makeBool(result.coverage.textComplete)},
        {"tokenLimited", JsonValue::makeBool(result.coverage.tokenLimited)},
        {"decodeLimited", JsonValue::makeBool(result.coverage.decodeLimited)},
        {"findingsLimited", JsonValue::makeBool(result.coverage.findingsLimited)},
        {"indicatorsLimited", JsonValue::makeBool(result.coverage.indicatorsLimited)},
        {"iocsLimited", JsonValue::makeBool(result.coverage.iocsLimited)},
        {"tokenCount", JsonValue::makeU64Text(result.coverage.tokenCount, U64Format::Decimal)},
        {"unterminatedConstructs", JsonValue::makeUInt(result.coverage.unterminatedConstructs)},
        {"decodeFailures", JsonValue::makeUInt(result.coverage.decodeFailures)},
        {"layers", JsonValue::makeUInt(result.coverage.layers)},
        {"complete", JsonValue::makeBool(result.coverage.complete())},
    }));

    JsonArray layers;
    for (const ScriptDecodedLayer& layer : result.layers) {
        layers.push_back(JsonValue::makeObject({
            {"kind", JsonValue::makeString(ScriptDecodeKindName(layer.kind))},
            {"depth", JsonValue::makeUInt(layer.depth)},
            {"originOffset", JsonValue::makeUInt(layer.originOffset)},
            {"originLength", JsonValue::makeUInt(layer.originLength)},
            {"textUnits", JsonValue::makeU64Text(layer.textUnits, U64Format::Decimal)},
            {"preview", JsonValue::makeString(layer.preview)},
        }));
    }
    root.emplace_back("layers", JsonValue::makeArray(std::move(layers)));

    JsonArray findings;
    for (const ScriptFinding& finding : result.findings) {
        const ScriptRuleInfo* rule = FindScriptRule(finding.ruleId);
        findings.push_back(JsonValue::makeObject({
            {"ruleId", JsonValue::makeString(finding.ruleId)},
            {"title", JsonValue::makeString(rule != nullptr ? std::string(rule->title) : std::string())},
            {"category", JsonValue::makeString(ScriptBehaviorCategoryName(finding.category))},
            {"class", JsonValue::makeString(ScriptBehaviorClassName(finding.classification))},
            {"basis", JsonValue::makeString(ScriptFindingBasisName(finding.basis))},
            {"layer", JsonValue::makeUInt(finding.layer)},
            {"offset", JsonValue::makeUInt(finding.offset)},
            {"length", JsonValue::makeUInt(finding.length)},
            {"evidence", JsonValue::makeString(finding.evidence)},
        }));
    }
    root.emplace_back("findings", JsonValue::makeArray(std::move(findings)));

    JsonArray indicators;
    for (const ScriptIndicator& indicator : result.indicators) {
        indicators.push_back(JsonValue::makeObject({
            {"kind", JsonValue::makeString(indicator.kind)},
            {"value", JsonValue::makeString(indicator.value)},
            {"layer", JsonValue::makeUInt(indicator.layer)},
            {"offset", JsonValue::makeUInt(indicator.offset)},
            {"length", JsonValue::makeUInt(indicator.length)},
        }));
    }
    root.emplace_back("indicators", JsonValue::makeArray(std::move(indicators)));

    JsonArray urls;
    JsonArray ips;
    JsonArray domains;
    JsonArray registryPaths;
    JsonArray filePaths;
    JsonArray hashes;
    for (const ScriptIoc& ioc : result.iocs) {
        JsonValue value = JsonValue::makeObject({
            {"value", JsonValue::makeString(ioc.value)},
            {"layer", JsonValue::makeUInt(ioc.layer)},
            {"offset", JsonValue::makeUInt(ioc.offset)},
        });
        switch (ioc.kind) {
        case ScriptIocKind::Url: urls.push_back(std::move(value)); break;
        case ScriptIocKind::Ipv4: ips.push_back(std::move(value)); break;
        case ScriptIocKind::Domain: domains.push_back(std::move(value)); break;
        case ScriptIocKind::RegistryPath: registryPaths.push_back(std::move(value)); break;
        case ScriptIocKind::FilePath: filePaths.push_back(std::move(value)); break;
        case ScriptIocKind::Hash: hashes.push_back(std::move(value)); break;
        }
    }
    root.emplace_back("iocs", JsonValue::makeObject({
        {"urls", JsonValue::makeArray(std::move(urls))},
        {"ipv4", JsonValue::makeArray(std::move(ips))},
        {"domains", JsonValue::makeArray(std::move(domains))},
        {"registryPaths", JsonValue::makeArray(std::move(registryPaths))},
        {"filePaths", JsonValue::makeArray(std::move(filePaths))},
        {"hashes", JsonValue::makeArray(std::move(hashes))},
    }));
    return JsonValue::makeObject(std::move(root));
}

} // namespace Ksword::Evidence
