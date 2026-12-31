// 在规则草稿原文中定位某条规则的条件字符串（predicate）。
// 只做最小的 JSON 结构扫描：字符串（含转义）、对象 / 数组嵌套与键名；
// 不重排、不重写整份文件，编辑条件时只替换这一个字符串，保持规则文件其余内容原样。

#include "BehaviorRulesCatalog.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"

#include <utility>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis::behavior_rules {
namespace {

// 解析从 text[begin] 开始的 JSON 字符串（begin 指向起始引号）。
// 调用：ScanJsonString(text, begin, end, decoded)；
// 成功返回 true，end 为结束引号之后的位置，decoded 为解码后的文字；格式错误返回 false。
bool ScanJsonString(const std::wstring& text, std::size_t begin, std::size_t& end, std::wstring& decoded)
{
    decoded.clear();
    if (begin >= text.size() || text[begin] != L'"') {
        return false;
    }
    std::size_t index = begin + 1; // 当前扫描位置。
    while (index < text.size()) {
        const wchar_t character = text[index];
        if (character == L'"') {
            end = index + 1;
            return true;
        }
        if (character < 0x20) {
            return false; // JSON 字符串里不允许裸控制字符。
        }
        if (character != L'\\') {
            decoded.push_back(character);
            ++index;
            continue;
        }
        // 转义序列。
        if (index + 1 >= text.size()) {
            return false;
        }
        const wchar_t escape = text[index + 1];
        index += 2;
        switch (escape) {
        case L'"':
        case L'\\':
        case L'/':
            decoded.push_back(escape);
            break;
        case L'b':
            decoded.push_back(L'\b');
            break;
        case L'f':
            decoded.push_back(L'\f');
            break;
        case L'n':
            decoded.push_back(L'\n');
            break;
        case L'r':
            decoded.push_back(L'\r');
            break;
        case L't':
            decoded.push_back(L'\t');
            break;
        case L'u': {
            // \uXXXX：四位十六进制；代理对两半分别写入即可还原 UTF-16。
            if (index + 4 > text.size()) {
                return false;
            }
            unsigned int value = 0; // 解出的码元。
            for (std::size_t digit = 0; digit < 4; ++digit) {
                const wchar_t hex = text[index + digit];
                unsigned int nibble = 0; // 单个十六进制位的值。
                if (hex >= L'0' && hex <= L'9') {
                    nibble = static_cast<unsigned int>(hex - L'0');
                } else if (hex >= L'a' && hex <= L'f') {
                    nibble = static_cast<unsigned int>(hex - L'a') + 10U;
                } else if (hex >= L'A' && hex <= L'F') {
                    nibble = static_cast<unsigned int>(hex - L'A') + 10U;
                } else {
                    return false;
                }
                value = value * 16U + nibble;
            }
            index += 4;
            decoded.push_back(static_cast<wchar_t>(value));
            break;
        }
        default:
            return false;
        }
    }
    return false;
}

// ScanFrame 是扫描 JSON 时的一层容器（对象或数组）。
struct ScanFrame {
    bool object = false;            // true 为对象，false 为数组。
    std::wstring name;              // 本容器在父对象中的键名（数组元素与根为空）。
    std::wstring key;               // 对象里最近读到的键。
    bool expectKey = false;         // 对象里下一个字符串是否是键。
    bool hasRuleId = false;         // 对象是否有 ruleId。
    std::wstring ruleId;            // ruleId 的值。
    bool hasPredicate = false;      // 对象是否有 predicate。
    PredicateLocation predicate;    // predicate 字符串的位置与内容。
};

// 判断刚关闭的对象是否位于期望的规则列表里（父容器是期望名称的数组，层级也一致）。
// 调用：InExpectedList(stack, parent, array)；stack 为关闭该对象之后的容器栈。
bool InExpectedList(const std::vector<ScanFrame>& stack, const std::wstring& parent, const std::wstring& array)
{
    if (stack.empty() || stack.back().object || stack.back().name != array) {
        return false;
    }
    if (parent.empty()) {
        return stack.size() == 2 && stack[0].object;
    }
    return stack.size() == 3 && stack[0].object && stack[1].object && stack[1].name == parent;
}

} // namespace

bool FindRulePredicate(const std::wstring& draft, RuleListKind list, const std::string& ruleId,
    PredicateLocation& location, std::wstring* error)
{
    // 失败时写原因。
    const auto fail = [error](const std::wstring& text) {
        if (error) {
            *error = text;
        }
        return false;
    };
    std::wstring parent; // 规则列表的父对象键名（根对象为空）。
    std::wstring array;  // 规则列表的数组键名。
    switch (list) {
    case RuleListKind::ProfileGrouped:
        parent = L"profiles";
        array = L"grouped";
        break;
    case RuleListKind::ProfileByCategory:
        parent = L"profiles";
        array = L"by-category";
        break;
    case RuleListKind::BehaviorRules:
        array = L"behaviorRules";
        break;
    case RuleListKind::SandboxRules:
        array = L"sandboxRules";
        break;
    default:
        return fail(L"这条规则的条件不能在这里修改。");
    }
    const std::wstring target = ks::r3::process::Utf8ToWide(ruleId); // 要找的 ruleId。
    std::vector<ScanFrame> stack;             // 当前嵌套的容器。
    std::size_t matches = 0;                  // 找到的匹配规则数。
    std::size_t index = 0;                    // 扫描位置。
    std::wstring value;                       // 最近解码的字符串。
    while (index < draft.size()) {
        const wchar_t character = draft[index];
        if (character == L'"') {
            std::size_t end = 0; // 字符串结束位置。
            if (!ScanJsonString(draft, index, end, value)) {
                return fail(L"草稿的 JSON 格式有误，请在原文中检查（位置 " + std::to_wstring(index) + L"）。");
            }
            // 对象里的字符串：要么是键，要么是 ruleId / predicate 的值。
            if (!stack.empty() && stack.back().object) {
                auto& current = stack.back();
                if (current.expectKey) {
                    current.key = value;
                    current.expectKey = false;
                } else if (current.key == L"ruleId") {
                    current.ruleId = value;
                    current.hasRuleId = true;
                } else if (current.key == L"predicate") {
                    current.hasPredicate = true;
                    current.predicate = PredicateLocation{index, end, value};
                }
            }
            index = end;
            continue;
        }
        if (character == L'{' || character == L'[') {
            if (stack.size() >= 64) {
                return fail(L"草稿嵌套层级过深，请在原文中检查。");
            }
            ScanFrame opened; // 新打开的容器。
            opened.object = character == L'{';
            opened.expectKey = opened.object;
            if (!stack.empty() && stack.back().object) {
                opened.name = stack.back().key;
            }
            stack.push_back(std::move(opened));
        } else if (character == L'}' || character == L']') {
            if (stack.empty()) {
                return fail(L"草稿的 JSON 格式有误，请在原文中检查（位置 " + std::to_wstring(index) + L"）。");
            }
            ScanFrame closed = std::move(stack.back());
            stack.pop_back();
            if (closed.object && closed.hasRuleId && closed.hasPredicate && closed.ruleId == target &&
                InExpectedList(stack, parent, array)) {
                ++matches;
                location = closed.predicate;
            }
        } else if (character == L',' && !stack.empty() && stack.back().object) {
            stack.back().expectKey = true;
        }
        ++index; // 冒号、空白、数字、true/false/null 直接跳过。
    }
    if (!stack.empty()) {
        return fail(L"草稿的 JSON 不完整，请在原文中检查括号是否成对。");
    }
    if (matches == 0) {
        return fail(L"草稿中找不到这条规则，它可能已在原文中被删除或改名。");
    }
    if (matches > 1) {
        return fail(L"草稿中有多条规则使用同一个 ID，请在原文中修改。");
    }
    return true;
}

} // namespace Ksword::Features::BehaviorAnalysis::behavior_rules
