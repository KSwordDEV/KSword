#include "BehaviorRuleSeverity.h"

#include <string>

// ============================================================
// BehaviorRuleSeverity.cpp
// 作用：实现 BehaviorRuleSeverity.h 的级别判定；只读规则原文，不修改命中、不访问界面。
// ============================================================

namespace ks::behavior_analysis
{
namespace
{
    namespace json = Ksword::Evidence;

    // FindMemberInsensitive：
    // - 作用：在 JSON 对象里按不区分大小写的键名查找第一个同名成员；
    // - 入参 object：要查找的 JSON 值；name：键名；
    // - 返回：成员指针；object 不是对象或没有该成员时返回 nullptr。
    const json::JsonValue* FindMemberInsensitive(const json::JsonValue& object, const QString& name)
    {
        const auto* members = object.asObject(); // 只读成员列表；不是对象时为空。
        if (!members)
        {
            return nullptr;
        }
        for (const auto& [key, value] : *members)
        {
            // 逐个比较键名，找到第一个同名成员即返回。
            if (QString::fromStdString(key).compare(name, Qt::CaseInsensitive) == 0)
            {
                return &value;
            }
        }
        return nullptr;
    }
}

// 级别字符串换算编号：先去掉两端空白并转小写，再按固定表映射。
int BehaviorRuleSeverityFromText(const QString& level)
{
    const auto normalized = level.trimmed().toLower(); // 规范化后的级别原文。
    if (normalized == QStringLiteral("critical") || normalized == QStringLiteral("high"))
    {
        return 3;
    }
    if (normalized == QStringLiteral("medium"))
    {
        return 2;
    }
    return normalized == QStringLiteral("low") ? 1 : 0;
}

// 先读规则原文的 severity；没有或不是字符串时读 Sigma 的 level；两者都没有时返回 0。
int BehaviorRuleSeverity(const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior, QString* rawText)
{
    if (rawText)
    {
        rawText->clear();
    }
    const auto* original = behavior.sourceMetadata.find("originalRule"); // 同次命中保留的规则原文。
    if (!original || !original->asObject())
    {
        return 0;
    }
    std::string text; // 采用的原级别字符串；非字符串级别不推断。
    const auto* severity = FindMemberInsensitive(*original, QStringLiteral("severity")); // 规则自带的级别成员。
    if (!severity || !severity->tryGetString(text))
    {
        // sigmaLevel：Sigma 规则的级别成员（informational / low / medium / high / critical）。
        const auto* sigmaLevel = FindMemberInsensitive(*original, QStringLiteral("level"));
        if (!sigmaLevel || !sigmaLevel->tryGetString(text))
        {
            return 0;
        }
    }
    const auto level = QString::fromStdString(text); // 原级别字符串（保留大小写，供详情显示）。
    if (rawText)
    {
        *rawText = level;
    }
    return BehaviorRuleSeverityFromText(level);
}
}
