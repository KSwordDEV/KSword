#include "DetailFieldText.h"

#include <algorithm>
#include <cstddef>
#include <iterator>
#include <optional>
#include <utility>

// 详情文字 → 字段分组的实现：只按行做文字整理，不读取业务数据，不改变原文内容。

namespace Ksword::Ui {
namespace {

// kColon 是全角冒号“：”，详情文字里名称与值的分隔符（JSON 原文用半角冒号，不会被误认）。
constexpr wchar_t kColon = L'\xFF1A';
// kPeriod 是全角句号“。”，出现在名称或标题里说明这一行是一句话。
constexpr wchar_t kPeriod = L'\x3002';
// kMaxLabelLength 是字段名的最长字符数；更长的“……：……”视为一句普通文字。
constexpr std::size_t kMaxLabelLength = 32;
// kMaxHeadingLength 是分组标题或多行字段名的最长字符数。
constexpr std::size_t kMaxHeadingLength = 40;
// kMaxLeadingSpaces 是缩进的“名称：值”行最多允许的前导空格数（例如“  最近一条：……”）。
constexpr std::size_t kMaxLeadingSpaces = 4;
// kTechnicalTitle 是技术信息分组的标题，单独成行时开始默认折叠的分组。
constexpr wchar_t kTechnicalTitle[] = L"技术信息";
// kInlineSeparator 是同一行里隔开多个“名称：值”的四个空格。
constexpr wchar_t kInlineSeparator[] = L"    ";
// kInlineSeparatorLength 是 kInlineSeparator 的字符数。
constexpr std::size_t kInlineSeparatorLength = 4;

// SplitLines 按 \n 拆行并去掉行尾的 \r。调用：SplitLines(text)。返回：全部行（空文字返回一个空行）。
std::vector<std::wstring> SplitLines(const std::wstring& text)
{
    std::vector<std::wstring> lines; // 拆出的行。
    std::size_t start = 0;           // 当前行的起始位置。
    while (true) {
        const std::size_t end = text.find(L'\n', start); // 当前行的结束位置（不含）。
        std::wstring line = text.substr(start, end == std::wstring::npos ? std::wstring::npos : end - start);
        if (!line.empty() && line.back() == L'\r') {
            line.pop_back();
        }
        lines.push_back(std::move(line));
        if (end == std::wstring::npos) {
            break;
        }
        start = end + 1;
    }
    return lines;
}

// TrimRight 去掉行尾空白。调用：TrimRight(line)。返回：去掉行尾空格、制表符后的文字。
std::wstring TrimRight(std::wstring value)
{
    while (!value.empty() && (value.back() == L' ' || value.back() == L'\t' || value.back() == L'\r')) {
        value.pop_back();
    }
    return value;
}

// TrimLeft 去掉行首空白。调用：TrimLeft(value)。返回：去掉行首空格、制表符后的文字。
std::wstring TrimLeft(const std::wstring& value)
{
    const std::size_t first = value.find_first_not_of(L" \t"); // 第一个非空白字符位置。
    return first == std::wstring::npos ? std::wstring() : value.substr(first);
}

// StartsLikeText 判断一行是否以普通文字开头：以空白、引号、括号开头的多半是 JSON 或代码片段。
// 调用：StartsLikeText(line)。返回：可作为字段名或标题开头时为 true。
bool StartsLikeText(const std::wstring& value)
{
    if (value.empty()) {
        return false;
    }
    const wchar_t first = value.front(); // 首字符。
    return first != L' ' && first != L'\t' && first != L'"' && first != L'\'' && first != L'{' && first != L'}' &&
        first != L'[' && first != L']' && first != L'(' && first != L'<';
}

// IsLabel 判断冒号前的文字能否作为字段名：不为空、不过长、以普通文字开头、不含句号。
bool IsLabel(const std::wstring& label)
{
    return !label.empty() && label.size() <= kMaxLabelLength && StartsLikeText(label) &&
        label.find(kPeriod) == std::wstring::npos;
}

// ParseField 把“名称：值”一行拆成名称与值。
// 调用：ParseField(line, allowIndent)。入参：line 一行文字；allowIndent 为 true 时允许最多四个前导空格。
// 返回：能拆出有效名称时返回（名称, 值），值可能为空；否则返回空。
std::optional<std::pair<std::wstring, std::wstring>> ParseField(const std::wstring& line, bool allowIndent)
{
    std::size_t begin = 0; // 名称的起始位置（跳过允许的缩进）。
    if (allowIndent) {
        while (begin < line.size() && begin < kMaxLeadingSpaces && line[begin] == L' ') {
            ++begin;
        }
    }
    const std::size_t colon = line.find(kColon, begin); // 第一个全角冒号位置。
    if (colon == std::wstring::npos) {
        return std::nullopt;
    }
    std::wstring label = TrimRight(line.substr(begin, colon - begin)); // 冒号前的名称。
    if (!IsLabel(label)) {
        return std::nullopt;
    }
    return std::make_pair(std::move(label), TrimLeft(line.substr(colon + 1)));
}

// MakeField 生成一个字段。调用：MakeField(L"结果", L"成功")。返回：只填名称与值的字段。
FieldEntry MakeField(std::wstring name, std::wstring value)
{
    FieldEntry entry; // 新字段；复制值与跳转保持默认。
    entry.name = std::move(name);
    entry.value = std::move(value);
    return entry;
}

// InlineFields 处理同一行里用四个空格隔开的多个“名称：值”（例如“记录序号：3    段号：1”）。
// 调用：InlineFields(label, value)。入参：第一个字段的名称与冒号后的全部文字。
// 返回：能全部拆成“名称：值”时返回多个字段，否则原样返回一个字段。
std::vector<FieldEntry> InlineFields(std::wstring label, std::wstring value)
{
    std::vector<std::wstring> parts; // 按四个空格拆出的片段。
    std::size_t start = 0;           // 当前片段起始位置。
    while (true) {
        const std::size_t found = value.find(kInlineSeparator, start); // 下一个分隔位置。
        parts.push_back(value.substr(start, found == std::wstring::npos ? std::wstring::npos : found - start));
        if (found == std::wstring::npos) {
            break;
        }
        start = found + kInlineSeparatorLength;
    }
    // 第二个片段起每一段都必须是“名称：值”，否则这些空格只是值里的正常空白。
    bool split = parts.size() > 1;                                // 是否按多个字段拆开。
    std::vector<std::pair<std::wstring, std::wstring>> following; // 第二个片段起拆出的字段。
    for (std::size_t index = 1; split && index < parts.size(); ++index) {
        auto parsed = ParseField(TrimLeft(parts[index]), false); // 本片段拆出的名称与值。
        if (!parsed) {
            split = false;
        } else {
            following.push_back(std::move(*parsed));
        }
    }
    std::vector<FieldEntry> fields; // 返回的字段。
    if (!split) {
        fields.push_back(MakeField(std::move(label), std::move(value)));
        return fields;
    }
    fields.push_back(MakeField(std::move(label), TrimRight(parts.front())));
    for (auto& item : following) {
        fields.push_back(MakeField(std::move(item.first), std::move(item.second)));
    }
    return fields;
}

} // namespace

std::vector<FieldGroup> ParseDetailFieldText(const std::wstring& text, const DetailFieldTextOptions& options)
{
    std::vector<FieldGroup> groups; // 整理出的分组，最后一个为当前分组。
    // startGroup 开始一个新分组；technical 为 true 时默认折叠。
    const auto startGroup = [&groups](std::wstring title, bool collapsed) {
        FieldGroup group; // 新分组。
        group.title = std::move(title);
        group.collapsible = collapsed;
        group.collapsedByDefault = collapsed;
        groups.push_back(std::move(group));
    };
    startGroup(options.title, options.technical);
    bool technical = options.technical; // 当前是否已进入技术信息（之后出现的小标题同样默认折叠）。
    const std::wstring freeName = options.freeTextName.empty() ? std::wstring(L"说明") : options.freeTextName; // 说明行字段名。

    const auto lines = SplitLines(text);  // 全部行。
    std::optional<std::size_t> block;     // 正在收集多行值的字段在当前分组里的下标。
    std::optional<std::size_t> freeText;  // 正在合并的说明字段在当前分组里的下标。
    bool sectionStart = true;             // 当前行是否处在段首（文字开头或空行之后）。

    // closeBlock 结束多行值的收集；一行内容都没收集到的字段不保留。
    const auto closeBlock = [&groups, &block]() {
        if (!block) {
            return;
        }
        auto& fields = groups.back().fields; // 当前分组的字段。
        if (*block < fields.size() && fields[*block].value.empty()) {
            fields.erase(fields.begin() + static_cast<std::ptrdiff_t>(*block));
        }
        block.reset();
    };
    // openBlock 在当前分组追加一个多行字段并开始收集它的值。
    const auto openBlock = [&groups, &block, &freeText](std::wstring name) {
        groups.back().fields.push_back(MakeField(std::move(name), std::wstring()));
        block = groups.back().fields.size() - 1;
        freeText.reset();
    };

    for (std::size_t index = 0; index < lines.size(); ++index) {
        const std::wstring line = TrimRight(lines[index]); // 当前行（去掉行尾空白）。
        // 空行：结束多行值与说明行的合并，下一行处在段首。
        if (line.empty()) {
            closeBlock();
            freeText.reset();
            sectionStart = true;
            continue;
        }
        // “技术信息”单独一行：开始默认折叠的技术信息分组。
        if (line == kTechnicalTitle) {
            closeBlock();
            freeText.reset();
            technical = true;
            startGroup(kTechnicalTitle, true);
            sectionStart = false;
            continue;
        }
        // 正在收集多行值：不是顶格“名称：值”的行都并入这个值（JSON、十六进制预览等保持原缩进）。
        if (block) {
            if (!ParseField(line, false)) {
                auto& entry = groups.back().fields[*block]; // 正在收集的字段。
                if (!entry.value.empty()) {
                    entry.value += L"\r\n";
                }
                entry.value += line;
                continue;
            }
            closeBlock();
        }
        // “名称：值”行：值为空时开始收集多行值，否则按四个空格拆成一个或多个字段。
        if (auto parsed = ParseField(line, true)) {
            freeText.reset();
            sectionStart = false;
            if (parsed->second.empty()) {
                openBlock(std::move(parsed->first));
            } else {
                for (auto& entry : InlineFields(std::move(parsed->first), std::move(parsed->second))) {
                    groups.back().fields.push_back(std::move(entry));
                }
            }
            continue;
        }
        // 段首的短标题：下一行是“名称：值”时作为分组标题，下一行是普通文字时作为多行字段名。
        const std::wstring next = index + 1 < lines.size() ? TrimRight(lines[index + 1]) : std::wstring(); // 下一行。
        const bool headingLike = sectionStart && line.size() <= kMaxHeadingLength && StartsLikeText(line) &&
            line.back() != kPeriod; // 以句号结尾的是一句话，不当标题。
        if (headingLike && !next.empty() && next != kTechnicalTitle) {
            sectionStart = false;
            if (ParseField(next, true)) {
                freeText.reset();
                startGroup(line, technical);
            } else {
                openBlock(line);
            }
            continue;
        }
        // 其余普通文字：同一段里连续的行合并成一个说明字段。
        if (freeText) {
            auto& entry = groups.back().fields[*freeText]; // 正在合并的说明字段。
            entry.value += L"\r\n";
            entry.value += line;
        } else {
            groups.back().fields.push_back(MakeField(freeName, line));
            freeText = groups.back().fields.size() - 1;
        }
        sectionStart = false;
    }
    closeBlock();
    // 没有字段的分组（例如只有标题）不返回。
    static_cast<void>(std::erase_if(groups, [](const FieldGroup& group) { return group.fields.empty(); }));
    return groups;
}

void MergeFieldGroupsByTitle(std::vector<FieldGroup>& groups)
{
    std::vector<FieldGroup> merged; // 合并后的分组，按标题第一次出现的顺序排列。
    for (auto& group : groups) {
        const auto found = std::find_if(merged.begin(), merged.end(), [&group](const FieldGroup& existing) {
            return existing.title == group.title;
        }); // 已有的同名分组。
        if (found == merged.end()) {
            merged.push_back(std::move(group));
            continue;
        }
        found->fields.insert(found->fields.end(), std::make_move_iterator(group.fields.begin()),
            std::make_move_iterator(group.fields.end()));
    }
    // 默认折叠的分组（技术信息）放在最后，首屏先看结论。
    static_cast<void>(std::stable_partition(merged.begin(), merged.end(), [](const FieldGroup& group) {
        return !group.collapsedByDefault;
    }));
    groups = std::move(merged);
}

} // namespace Ksword::Ui
