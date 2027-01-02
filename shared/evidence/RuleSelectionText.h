#pragma once

// ============================================================
// RuleSelectionText.h
// 作用：规则选择器对规则文件 JSON 文本的最小改动：
//   读取或修改根对象上的字符串数组（disabledRules / disabledSources），只替换这一个数组的文本，
//   其余内容（顺序、缩进、换行、其它规则）逐字节保持不变；键不存在时插在根对象开头。
// 用途：规则管理页勾选“启用”时改草稿，不把用户整份规则文件重新排版。
// 约束：纯计算，不依赖 Qt 与 Win32；输入必须是完整有效的 JSON 对象，否则不做任何修改。
// ============================================================

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Ksword::Evidence::RuleSelection
{
    // kDisabledRulesKey / kDisabledSourcesKey：规则文件根对象上的两个停用列表键。
    inline constexpr std::string_view kDisabledRulesKey = "disabledRules";
    inline constexpr std::string_view kDisabledSourcesKey = "disabledSources";

    // StringListRead：读取根对象字符串数组的结果。
    struct StringListRead
    {
        bool present = false;            // 根对象上有这个键。
        bool valid = true;               // 键存在时值是字符串数组；键不存在时为 true。
        std::vector<std::string> values; // 数组里的字符串（文件顺序）。
    };

    // ReadTopLevelStringList：
    // - 作用：读取根对象上 key 对应的字符串数组；
    // - 传入 jsonText：规则文件全文；key：根对象键名；
    // - 传出：present/valid/values；文本不是有效 JSON 对象时 present=false、valid=false。
    StringListRead ReadTopLevelStringList(std::string_view jsonText, std::string_view key);

    // UpdateTopLevelStringList：
    // - 作用：把 add 里的值加入、把 remove 里的值移出根对象上 key 对应的字符串数组；
    //   已存在的值不重复加入，原有顺序保留，新值追加在末尾；数组变空时保留 “key: []”；
    // - 传入 jsonText：规则文件全文；key：根对象键名；add/remove：要加入与移出的值；
    // - 传出：修改后的全文；文本不是有效 JSON 对象、键的值不是字符串数组或改完不能解析时返回空。
    std::optional<std::string> UpdateTopLevelStringList(std::string_view jsonText, std::string_view key,
        const std::vector<std::string>& add, const std::vector<std::string>& remove);
}
