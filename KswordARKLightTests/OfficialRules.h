#pragma once

// ============================================================
// OfficialRules.h
// 作用：让多个测试套件用随程序发布的正式规则文件求值，不另造测试规则。
// ============================================================

#include "../KswordCLI/BehaviorAnalysis/Rules/SandboxBehaviorRules.h"

#include <Windows.h>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <vector>

namespace KswordTests
{
// ReadOfficialGroup：读取仓库里的正式规则文件，返回其中的原文规则组；读取失败时为 null。
// 测试程序固定输出在 KswordARKLightTests/x64/<配置>/，由它向上四级找到仓库根目录。
inline Ksword::Evidence::JsonValue ReadOfficialGroup()
{
    std::wstring image(32768, L'\0'); // 测试程序路径。
    image.resize(GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size())));
    const auto root = std::filesystem::path(image).parent_path().parent_path().parent_path().parent_path(); // 仓库根目录。
    std::ifstream input(root / L"Ksword5.1/Ksword5.1/profiles/behavior_analysis_api_rules.json", std::ios::binary);
    const std::string bytes{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()}; // 规则文件原文。
    Ksword::Evidence::JsonLimits limits; // 规则文件约 1.4 MB，按文件大小放宽容量。
    limits.maxStringBytes = bytes.size();
    limits.maxContainerItems = bytes.size();
    limits.maxTotalNodes = bytes.size();
    limits.maxTotalBytes = bytes.size();
    limits.maxEstimatedNodeBytes = bytes.size() * sizeof(Ksword::Evidence::JsonValue);
    limits.preserveDecimalTokens = true;
    const auto parsed = Ksword::Evidence::ParseJson(bytes, limits); // 解析结果。
    const auto* group = parsed.ok() ? parsed.value.find("sandboxOriginalRules") : nullptr; // 原文规则组。
    return group ? *group : Ksword::Evidence::JsonValue();
}

// ReadOfficialRules：准备正式规则文件里的全部原文规则。
inline std::vector<Ksword::BehaviorAnalysis::Rules::SandboxBehaviorRulePtr> ReadOfficialRules()
{
    using namespace Ksword::BehaviorAnalysis::Rules;
    const auto group = ReadOfficialGroup(); // 原文规则组。
    std::vector<SandboxBehaviorRulePtr> rules; // 已准备的规则。
    const auto* document = group.find("document"); // 来源文档。
    const auto* list = document ? document->find("rules") : nullptr;
    if (list && list->asArray())
    {
        for (const auto& rule : *list->asArray())
        {
            rules.push_back(PrepareSandboxBehaviorRule(rule));
        }
    }
    return rules;
}

// ReadOfficialSeverity：规则 ID → 产品里的级别。规则文件调整过的用调整后的级别，其余用来源级别。
inline std::map<std::string, std::string> ReadOfficialSeverity()
{
    std::map<std::string, std::string> out; // 输出。
    const auto group = ReadOfficialGroup(); // 原文规则组。
    for (const auto& rule : ReadOfficialRules())
    {
        out[rule->identity().id] = rule->identity().severity;
    }
    if (const auto* overrides = group.find("severityOverrides"); overrides && overrides->asObject())
    {
        for (const auto& [id, value] : *overrides->asObject())
        {
            value.tryGetString(out[id]);
        }
    }
    return out;
}
}
