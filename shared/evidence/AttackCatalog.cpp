#include "AttackCatalog.h"

#include <algorithm>
#include <array>
#include <string>

// ============================================================
// AttackCatalog.cpp
// 作用：实现 AttackCatalog.h 的查询；数据在 AttackCatalogData.cpp。
// ============================================================

namespace Ksword::Evidence::Attack
{
    namespace
    {
        // TacticText：战术的稳定键与官方编号。
        struct TacticText
        {
            std::string_view key; // 稳定键。
            std::string_view id;  // 官方编号。
        };

        // kTactics：下标与 Tactic 数值一致。
        constexpr std::array<TacticText, kTacticCount> kTactics{{
            {"reconnaissance", "TA0043"},
            {"resource-development", "TA0042"},
            {"initial-access", "TA0001"},
            {"execution", "TA0002"},
            {"persistence", "TA0003"},
            {"privilege-escalation", "TA0004"},
            {"stealth", "TA0005"},
            {"defense-impairment", "TA0112"},
            {"credential-access", "TA0006"},
            {"discovery", "TA0007"},
            {"lateral-movement", "TA0008"},
            {"collection", "TA0009"},
            {"command-and-control", "TA0011"},
            {"exfiltration", "TA0010"},
            {"impact", "TA0040"}}};

        // Normalize：去掉首尾空白并把字母转成大写；长度不可能是技术编号时返回空串。
        std::string Normalize(std::string_view id)
        {
            while (!id.empty() && (id.front() == ' ' || id.front() == '\t'))
            {
                id.remove_prefix(1);
            }
            while (!id.empty() && (id.back() == ' ' || id.back() == '\t'))
            {
                id.remove_suffix(1);
            }
            if (id.size() != 5 && id.size() != 9)
            {
                return {}; // 只有 T1055 与 T1055.012 两种长度。
            }
            std::string result(id); // 规范化结果。
            result.front() = result.front() == 't' ? 'T' : result.front();
            return result.front() == 'T' ? result : std::string();
        }

        // Lookup：在按编号升序的目录里二分查找。
        const Technique* Lookup(const std::string_view id)
        {
            const auto all = Techniques(); // 全部技术。
            const auto found = std::lower_bound(all.begin(), all.end(), id,
                [](const Technique& item, const std::string_view value) { return item.id < value; });
            return found != all.end() && found->id == id ? &*found : nullptr;
        }
    }

    std::string_view TacticKey(const Tactic value)
    {
        const auto index = static_cast<std::size_t>(value); // 枚举下标。
        return index < kTactics.size() ? kTactics[index].key : std::string_view();
    }

    std::string_view TacticId(const Tactic value)
    {
        const auto index = static_cast<std::size_t>(value); // 枚举下标。
        return index < kTactics.size() ? kTactics[index].id : std::string_view();
    }

    const Technique* FindTechnique(const std::string_view id)
    {
        const auto text = Normalize(id); // 规范编号。
        if (text.empty())
        {
            return nullptr;
        }
        // 1) 已撤销的编号先换成现行编号。
        std::string_view wanted = text; // 实际查找的编号。
        for (const auto& item : RevokedTechniques())
        {
            if (item.id == wanted)
            {
                wanted = item.current;
                break;
            }
        }
        // 2) 精确查找；子技术不存在时退回父技术。
        if (const auto* exact = Lookup(wanted))
        {
            return exact;
        }
        return wanted.size() > 5 ? Lookup(wanted.substr(0, 5)) : nullptr;
    }

    const Technique* ParentTechnique(const Technique& technique)
    {
        return technique.id.size() > 5 ? Lookup(technique.id.substr(0, 5)) : nullptr;
    }
}
