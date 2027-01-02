#include "RuleSelection.h"

#include <algorithm>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// ============================================================
// RuleSelection.cpp
// 作用：读取规则文件的 disabledRules / disabledSources，把停用落到各类规则上。
// 原则：目录保持完整（停用的规则照常列出），求值只看启用的规则；
//       一切写错的地方只记提示，不让整份规则文件失效。
// ============================================================

namespace Ksword::BehaviorAnalysis::Rules
{
namespace
{
    // kOriginalPrefix：原规则在统一规则 ID 空间里的前缀；停用列表里写原 ID 或带前缀的 ID 都认。
    constexpr std::string_view kOriginalPrefix = "ksword.sandbox.original.";

    // ReadIdList：读根对象上 key 对应的字符串数组；类型不对时记提示并返回空列表。
    // 返回的列表已去重、去掉空串，保持文件顺序。
    std::vector<std::string> ReadIdList(const Evidence::JsonValue& root, std::string_view key,
        std::vector<std::string>& warnings)
    {
        std::vector<std::string> values; // 读到的 ID。
        const auto* list = root.find(key); // 键对应的值。
        if (list == nullptr)
        {
            return values;
        }
        const auto* items = list->asArray(); // 必须是数组。
        if (items == nullptr)
        {
            warnings.push_back("rules-profile-invalid-disabled-list/" + std::string(key));
            return values;
        }
        std::set<std::string> seen; // 去重。
        for (const auto& item : *items)
        {
            std::string text; // 当前元素。
            if (!item.tryGetString(text))
            {
                // 数组里混了非字符串：整张列表作废，避免只停用一半。
                warnings.push_back("rules-profile-invalid-disabled-list/" + std::string(key));
                return {};
            }
            if (!text.empty() && seen.insert(text).second)
            {
                values.push_back(std::move(text));
            }
        }
        return values;
    }

    // Contains：有序小列表里查一个值（停用列表通常只有几条到几十条）。
    bool Contains(const std::vector<std::string>& values, std::string_view value)
    {
        return std::find(values.begin(), values.end(), value) != values.end();
    }

    // OriginalSourceId：原规则组的来源 ID（sandboxOriginalRules.source.sourceId）。
    std::string OriginalSourceId(const ApiPresetDatabase& database)
    {
        std::string text; // 来源 ID。
        if (const auto* value = database.sandboxOriginalSource.find("sourceId"))
        {
            value->tryGetString(text);
        }
        return text;
    }

    // RuleSourceId：来源规则包里一条规则的来源 ID（source.id，如 sigma）。
    std::string RuleSourceId(const SourceRule& rule)
    {
        std::string text; // 来源 ID。
        if (const auto* value = rule.source.find("id"))
        {
            value->tryGetString(text);
        }
        return text;
    }

    // OriginalDisabled：一条原规则是否被停用（按原 ID、带前缀的 ID 或来源 ID）。
    bool OriginalDisabled(const ApiPresetDatabase& database, const SandboxBehaviorRulePtr& rule, const std::string& sourceId)
    {
        const auto& id = rule->identity().id; // 原 ID。
        return Contains(database.disabledRules, id) ||
            Contains(database.disabledRules, std::string(kOriginalPrefix) + id) ||
            (!sourceId.empty() && Contains(database.disabledSources, sourceId));
    }

    // KnownApiRuleId：ID 是否对应规则文件里的某条检测规则（不含分类规则）。
    bool KnownApiRuleId(const ApiPresetDatabase& database, std::string_view id)
    {
        const auto matches = [id](const ApiPresetDefinition& definition) {
            return definition.description.ruleId == id;
        };
        if (std::any_of(database.behaviorRules.begin(), database.behaviorRules.end(), matches) ||
            std::any_of(database.sandboxRules.begin(), database.sandboxRules.end(), matches))
        {
            return true;
        }
        if (!database.sandboxOriginalCatalog)
        {
            return false;
        }
        return std::any_of(database.sandboxOriginalCatalog->begin(), database.sandboxOriginalCatalog->end(),
            [id](const SandboxBehaviorRulePtr& rule) {
                const auto& original = rule->identity().id; // 原 ID。
                return original == id || std::string(kOriginalPrefix) + original == id;
            });
    }

    // KnownApiSourceId：来源 ID 是否对应规则文件里至少一条检测规则。
    bool KnownApiSourceId(const ApiPresetDatabase& database, std::string_view id)
    {
        const auto matches = [id](const ApiPresetDefinition& definition) {
            return definition.description.sourceId == id;
        };
        return std::any_of(database.behaviorRules.begin(), database.behaviorRules.end(), matches) ||
            std::any_of(database.sandboxRules.begin(), database.sandboxRules.end(), matches) ||
            (database.sandboxOriginalCatalog && !database.sandboxOriginalCatalog->empty() && OriginalSourceId(database) == id);
    }
}

void ApplyApiRuleSelection(const Evidence::JsonValue& root, ApiPresetDatabase& database)
{
    // 完整原规则列表先留一份给目录；没有停用时两者是同一个列表。
    database.sandboxOriginalCatalog = database.sandboxOriginalRules;
    database.disabledRules = ReadIdList(root, "disabledRules", database.warnings);
    database.disabledSources = ReadIdList(root, "disabledSources", database.warnings);
    database.disabledRuleCount = 0;

    // 分类规则决定每条调用归到哪一类，停用后会有调用找不到分类：忽略并提示。
    std::vector<std::string> effective; // 去掉分类规则后的停用 ID。
    effective.reserve(database.disabledRules.size());
    for (auto& id : database.disabledRules)
    {
        bool classification = false; // 这个 ID 是否是分类规则。
        for (const auto& profile : database.profiles)
        {
            classification = classification || std::any_of(profile.begin(), profile.end(),
                [&id](const ApiPresetDefinition& definition) { return definition.description.ruleId == id; });
        }
        if (classification)
        {
            database.warnings.push_back("rules-profile-disable-classification/" + id);
            continue;
        }
        effective.push_back(std::move(id));
    }
    database.disabledRules = std::move(effective);
    if (database.disabledRules.empty() && database.disabledSources.empty())
    {
        return;
    }

    // 释义规则与沙箱规则：标记 enabled，目录仍完整。
    for (auto* list : {&database.behaviorRules, &database.sandboxRules})
    {
        for (auto& definition : *list)
        {
            const bool disabled = Contains(database.disabledRules, definition.description.ruleId) ||
                (!definition.description.sourceId.empty() && Contains(database.disabledSources, definition.description.sourceId)); // 是否停用。
            definition.enabled = !disabled;
            database.disabledRuleCount += disabled ? 1U : 0U;
        }
    }

    // 原规则：求值列表只留启用的，完整列表在 sandboxOriginalCatalog。
    if (database.sandboxOriginalCatalog)
    {
        const auto sourceId = OriginalSourceId(database); // 原规则组的来源 ID。
        auto running = std::make_shared<std::vector<SandboxBehaviorRulePtr>>(); // 启用的原规则。
        running->reserve(database.sandboxOriginalCatalog->size());
        for (const auto& rule : *database.sandboxOriginalCatalog)
        {
            if (OriginalDisabled(database, rule, sourceId))
            {
                ++database.disabledRuleCount;
                continue;
            }
            running->push_back(rule);
        }
        if (running->size() != database.sandboxOriginalCatalog->size())
        {
            database.sandboxOriginalRules = std::move(running);
        }
    }
}

void ApplySourceRuleSelection(ApiPresetDatabase& database, std::shared_ptr<const SourceRuleDatabase> loaded)
{
    database.sourceRulesLoaded = loaded;
    database.sourceRules = loaded;
    std::set<std::string> matchedRules; // 在来源规则包里对上的停用规则 ID。
    std::set<std::string> matchedSources; // 在来源规则包里对上的停用来源 ID。
    const bool hasSelection = !database.disabledRules.empty() || !database.disabledSources.empty(); // 是否有停用项。
    if (hasSelection && loaded && loaded->error.empty())
    {
        std::vector<SourceRule> kept; // 启用的来源规则。
        kept.reserve(loaded->rules.size());
        std::size_t removed = 0; // 去掉的条数。
        for (const auto& rule : loaded->rules)
        {
            const auto sourceId = RuleSourceId(rule); // 这条规则的来源 ID。
            const bool byRule = Contains(database.disabledRules, rule.ruleId); // 按规则 ID 停用。
            const bool bySource = !sourceId.empty() && Contains(database.disabledSources, sourceId); // 按来源停用。
            if (byRule)
            {
                matchedRules.insert(rule.ruleId);
            }
            if (bySource)
            {
                matchedSources.insert(sourceId);
            }
            if (byRule || bySource)
            {
                ++removed;
                continue;
            }
            kept.push_back(rule);
        }
        if (removed != 0)
        {
            // 复制整包的身份与发布信息，只换规则列表并重算类别统计。
            auto filtered = std::make_shared<SourceRuleDatabase>(*loaded); // 去掉停用规则的副本。
            filtered->rules = std::move(kept);
            RecountSourceRuleCategories(*filtered);
            database.sourceRules = std::move(filtered);
            database.disabledRuleCount += removed;
        }
    }

    // 两边都没对上的 ID：多半是写错或规则已被删掉，提示但不影响运行。
    // 来源规则包没读成功时无从核对，不报“找不到”。
    if (!loaded || !loaded->error.empty())
    {
        return;
    }
    for (const auto& id : database.disabledRules)
    {
        if (!matchedRules.contains(id) && !KnownApiRuleId(database, id))
        {
            database.warnings.push_back("rules-profile-disabled-rule-unknown/" + id);
        }
    }
    for (const auto& id : database.disabledSources)
    {
        if (!matchedSources.contains(id) && !KnownApiSourceId(database, id))
        {
            database.warnings.push_back("rules-profile-disabled-source-unknown/" + id);
        }
    }
}
}
