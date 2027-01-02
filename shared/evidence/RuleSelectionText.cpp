#include "RuleSelectionText.h"

#include "EvidenceJson.h"

#include <algorithm>
#include <cstddef>

// ============================================================
// RuleSelectionText.cpp
// 作用：在规则文件 JSON 文本里定位根对象某个键的值，只替换这段文本。
// 做法：先用共享 JSON 解析器确认整份文本是有效对象并读出当前数组；
//       再用一个识别字符串与转义的扫描器找到根对象这一层的键与值的字节范围；
//       改完重新解析一次，确认结果仍是有效 JSON 才返回。
// ============================================================

namespace Ksword::Evidence::RuleSelection
{
namespace
{
    // SkipWhitespace：跳过 JSON 空白，返回第一个非空白字符位置。
    std::size_t SkipWhitespace(std::string_view text, std::size_t position)
    {
        while (position < text.size() &&
            (text[position] == ' ' || text[position] == '\t' || text[position] == '\r' || text[position] == '\n'))
        {
            ++position;
        }
        return position;
    }

    // StringEnd：position 指向字符串开头的引号，返回结束引号之后的位置；字符串未闭合返回 npos。
    std::size_t StringEnd(std::string_view text, std::size_t position)
    {
        for (std::size_t index = position + 1; index < text.size(); ++index)
        {
            if (text[index] == '\\')
            {
                ++index; // 跳过被转义的字符。
                continue;
            }
            if (text[index] == '"')
            {
                return index + 1;
            }
        }
        return std::string_view::npos;
    }

    // ValueEnd：position 指向一个 JSON 值的第一个字符，返回值结束后的位置；格式不对返回 npos。
    std::size_t ValueEnd(std::string_view text, std::size_t position)
    {
        if (position >= text.size())
        {
            return std::string_view::npos;
        }
        if (text[position] == '"')
        {
            return StringEnd(text, position);
        }
        if (text[position] == '[' || text[position] == '{')
        {
            int depth = 0; // 嵌套层数。
            for (std::size_t index = position; index < text.size(); ++index)
            {
                const char ch = text[index]; // 当前字符。
                if (ch == '"')
                {
                    const auto end = StringEnd(text, index);
                    if (end == std::string_view::npos)
                    {
                        return end;
                    }
                    index = end - 1;
                    continue;
                }
                if (ch == '[' || ch == '{')
                {
                    ++depth;
                }
                else if (ch == ']' || ch == '}')
                {
                    --depth;
                    if (depth == 0)
                    {
                        return index + 1;
                    }
                }
            }
            return std::string_view::npos;
        }
        // 数字、true、false、null：到下一个逗号、右括号或空白为止。
        std::size_t index = position; // 扫描位置。
        while (index < text.size() && text[index] != ',' && text[index] != '}' && text[index] != ']' &&
            text[index] != ' ' && text[index] != '\t' && text[index] != '\r' && text[index] != '\n')
        {
            ++index;
        }
        return index;
    }

    // RootStart：根对象左花括号的位置（跳过 UTF-8 BOM 与空白）；不是对象返回 npos。
    std::size_t RootStart(std::string_view text)
    {
        std::size_t position = 0; // 扫描位置。
        if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF &&
            static_cast<unsigned char>(text[1]) == 0xBB && static_cast<unsigned char>(text[2]) == 0xBF)
        {
            position = 3;
        }
        position = SkipWhitespace(text, position);
        return position < text.size() && text[position] == '{' ? position : std::string_view::npos;
    }

    // FindTopLevelValue：在根对象这一层找 key，输出其值的字节范围 [start, end)；找不到返回 false。
    bool FindTopLevelValue(std::string_view text, std::string_view key, std::size_t& start, std::size_t& end)
    {
        const std::size_t root = RootStart(text); // 根对象左花括号。
        if (root == std::string_view::npos)
        {
            return false;
        }
        std::size_t position = SkipWhitespace(text, root + 1); // 第一个成员或右花括号。
        while (position < text.size() && text[position] != '}')
        {
            // 成员：键字符串 : 值 [,]
            if (text[position] != '"')
            {
                return false;
            }
            const std::size_t keyEnd = StringEnd(text, position); // 键字符串结束位置。
            if (keyEnd == std::string_view::npos)
            {
                return false;
            }
            const std::string_view keyText = text.substr(position + 1, keyEnd - position - 2); // 键原文（不含引号）。
            std::size_t colon = SkipWhitespace(text, keyEnd); // 冒号位置。
            if (colon >= text.size() || text[colon] != ':')
            {
                return false;
            }
            const std::size_t valueStart = SkipWhitespace(text, colon + 1); // 值开头。
            const std::size_t valueEnd = ValueEnd(text, valueStart); // 值结束。
            if (valueEnd == std::string_view::npos)
            {
                return false;
            }
            if (keyText == key)
            {
                start = valueStart;
                end = valueEnd;
                return true;
            }
            position = SkipWhitespace(text, valueEnd);
            if (position < text.size() && text[position] == ',')
            {
                position = SkipWhitespace(text, position + 1);
            }
        }
        return false;
    }

    // Quote：把字符串写成 JSON 字符串字面量（转义引号、反斜杠与控制字符）。
    std::string Quote(std::string_view value)
    {
        std::string out = "\""; // 结果。
        for (const char ch : value)
        {
            if (ch == '"' || ch == '\\')
            {
                out += '\\';
                out += ch;
            }
            else if (static_cast<unsigned char>(ch) < 0x20)
            {
                static const char kHex[] = "0123456789abcdef"; // 十六进制字符。
                out += "\\u00";
                out += kHex[(static_cast<unsigned char>(ch) >> 4) & 0xF];
                out += kHex[static_cast<unsigned char>(ch) & 0xF];
            }
            else
            {
                out += ch;
            }
        }
        out += '"';
        return out;
    }

    // ArrayText：字符串数组写成单行 ["a", "b"]。
    std::string ArrayText(const std::vector<std::string>& values)
    {
        std::string out = "["; // 结果。
        for (std::size_t index = 0; index < values.size(); ++index)
        {
            if (index != 0)
            {
                out += ", ";
            }
            out += Quote(values[index]);
        }
        out += ']';
        return out;
    }
}

StringListRead ReadTopLevelStringList(std::string_view jsonText, std::string_view key)
{
    StringListRead result; // 返回值。
    std::string_view body = jsonText; // 去掉 UTF-8 BOM 后的正文。
    const std::size_t root = RootStart(jsonText); // 根对象位置（已跳过 BOM）。
    if (root != std::string_view::npos && root >= 3 && static_cast<unsigned char>(jsonText[0]) == 0xEF)
    {
        body.remove_prefix(3);
    }
    const auto parsed = ParseJson(body); // 整份文本。
    if (!parsed.ok() || parsed.value.asObject() == nullptr)
    {
        result.valid = false;
        return result;
    }
    const auto* value = parsed.value.find(key); // 键对应的值。
    if (value == nullptr)
    {
        return result;
    }
    result.present = true;
    const auto* items = value->asArray(); // 必须是数组。
    if (items == nullptr)
    {
        result.valid = false;
        return result;
    }
    for (const auto& item : *items)
    {
        std::string text; // 数组元素。
        if (!item.tryGetString(text))
        {
            result.valid = false;
            result.values.clear();
            return result;
        }
        result.values.push_back(std::move(text));
    }
    return result;
}

std::optional<std::string> UpdateTopLevelStringList(std::string_view jsonText, std::string_view key,
    const std::vector<std::string>& add, const std::vector<std::string>& remove)
{
    const auto current = ReadTopLevelStringList(jsonText, key); // 当前数组。
    if (!current.valid)
    {
        return std::nullopt;
    }

    // 新数组：先去掉 remove 里的值，再把 add 里没出现过的值追加到末尾。
    std::vector<std::string> values; // 修改后的数组。
    for (const auto& value : current.values)
    {
        const bool removed = std::find(remove.begin(), remove.end(), value) != remove.end(); // 是否移出。
        const bool duplicate = std::find(values.begin(), values.end(), value) != values.end(); // 是否重复。
        if (!removed && !duplicate)
        {
            values.push_back(value);
        }
    }
    for (const auto& value : add)
    {
        const bool removed = std::find(remove.begin(), remove.end(), value) != remove.end(); // 同时要求移出时以移出为准。
        if (!removed && std::find(values.begin(), values.end(), value) == values.end())
        {
            values.push_back(value);
        }
    }

    std::string result(jsonText); // 修改后的全文。
    std::size_t start = 0; // 原值开头。
    std::size_t end = 0; // 原值结束。
    if (current.present)
    {
        if (!FindTopLevelValue(jsonText, key, start, end))
        {
            return std::nullopt;
        }
        result.replace(start, end - start, ArrayText(values));
    }
    else
    {
        // 键不存在：插在根对象左花括号之后，换行与缩进沿用文件自己的写法。
        const std::size_t root = RootStart(jsonText); // 根对象左花括号。
        if (root == std::string_view::npos)
        {
            return std::nullopt;
        }
        const std::string newline = jsonText.find("\r\n") != std::string_view::npos ? "\r\n" : "\n"; // 换行符。
        std::string indent = "  "; // 缩进，默认两个空格。
        const std::size_t lineStart = jsonText.find('\n', root); // 第一个成员所在行的开头。
        if (lineStart != std::string_view::npos)
        {
            std::size_t cursor = lineStart + 1; // 扫描缩进。
            std::string detected; // 实际缩进。
            while (cursor < jsonText.size() && (jsonText[cursor] == ' ' || jsonText[cursor] == '\t'))
            {
                detected += jsonText[cursor++];
            }
            if (!detected.empty())
            {
                indent = detected;
            }
        }
        const std::size_t next = SkipWhitespace(jsonText, root + 1); // 根对象第一个非空白字符。
        const bool emptyObject = next < jsonText.size() && jsonText[next] == '}'; // 根对象是否为空。
        const std::string member = newline + indent + Quote(key) + ": " + ArrayText(values) + (emptyObject ? newline : ","); // 新成员。
        result.insert(root + 1, member);
    }

    // 改完重新解析，确认仍是有效 JSON 对象且数组内容正确。
    const auto check = ReadTopLevelStringList(result, key); // 复核。
    if (!check.valid || !check.present || check.values != values)
    {
        return std::nullopt;
    }
    return result;
}
}
