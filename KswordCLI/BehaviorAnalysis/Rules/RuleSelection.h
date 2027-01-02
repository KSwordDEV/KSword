#pragma once

// ============================================================
// RuleSelection.h
// 作用：规则选择器的加载端。规则文件根对象上可写：
//   "disabledRules":   ["规则ID", ...]   停用这些规则；
//   "disabledSources": ["来源ID", ...]   停用这些来源的全部规则（如 sigma、ksword-sandbox）。
// 停用的规则仍留在目录里（管理页与 CLI 目录照常列出），只是不参与求值。
// 宽松处理：列表类型写错、ID 没有对应规则、想停用分类规则时都只记提示（warnings），
//           不拒绝整份规则文件。分类规则决定每条调用归到哪一类，不能停用。
// ============================================================

#include "BehaviorPresets.h"

#include <memory>

namespace Ksword::BehaviorAnalysis::Rules
{
    // ApplyApiRuleSelection：
    // - 作用：读取规则文件根对象上的两个停用列表，标记 behaviorRules / sandboxRules 的 enabled，
    //   并把停用的原规则从 sandboxOriginalRules（求值列表）里去掉，完整列表留在 sandboxOriginalCatalog；
    // - 调用：ParseApiPresetDatabase 读完全部规则后调用一次；
    // - 传入 root：规则文件根对象；database：刚解析完的规则库；
    // - 传出：database.disabledRules / disabledSources / disabledRuleCount / warnings 被填写。
    void ApplyApiRuleSelection(const Evidence::JsonValue& root, ApiPresetDatabase& database);

    // ApplySourceRuleSelection：
    // - 作用：把同一停用列表应用到旁置的 Sigma/YARA 来源规则包：
    //   完整包留在 sourceRulesLoaded，去掉停用规则的副本放进 sourceRules；
    //   最后对两边都没对上的规则 ID 记提示 rules-profile-disabled-rule-unknown/<ID>；
    // - 调用：LoadApiPresetDatabase 读完来源包后调用一次；
    // - 传入 database：已解析的规则库；loaded：实际读到的来源包（可为空）；
    // - 传出：database.sourceRules / sourceRulesLoaded / disabledRuleCount / warnings 被更新。
    void ApplySourceRuleSelection(ApiPresetDatabase& database, std::shared_ptr<const SourceRuleDatabase> loaded);
}
