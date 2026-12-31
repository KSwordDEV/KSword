#include "BehaviorRuleHitsModel.h"
#include "../Internationalization/LanguageManager.h"

#include <QHash>

#include <algorithm>

namespace ks::behavior_analysis::rule_hits
{
namespace
{
    using ks::i18n::sourceText;

    // IsChinese：当前界面是否为简体中文。
    bool IsChinese()
    {
        return ks::i18n::LanguageManager::instance().currentLanguageId()
            .compare(QStringLiteral("zh-CN"), Qt::CaseInsensitive) == 0;
    }

    // CountLabel：统计项名称按当前语言取值，没有名称时用规则 ID。
    QString CountLabel(const PresetReplayCount& count)
    {
        if (IsChinese() && !count.labelZh.isEmpty())
        {
            return count.labelZh;
        }
        return count.label.isEmpty() ? count.ruleId : count.label;
    }

    // LabelMap：规则 ID → 当前语言名称。
    QHash<QString, QString> LabelMap(const std::vector<PresetReplayCount>& counts)
    {
        QHash<QString, QString> labels; // 结果。
        for (const auto& count : counts)
        {
            labels.insert(count.ruleId, CountLabel(count));
        }
        return labels;
    }
}

// 统计：行为命中按规则聚合，分类与汇总直接取回执计数；0 次不列出。
QVector<StatRow> BuildStats(const PresetReplayResult& result)
{
    QVector<StatRow> rows; // 结果。
    // 1) 行为命中：一条记录可命中多条规则，逐条计数。
    QHash<QString, int> behaviorIndex; // 规则 ID → rows 下标。
    for (const auto& match : result.report.matches)
    {
        std::vector<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior*> behaviors; // 本条记录的全部行为命中。
        for (const auto& behavior : match.behaviors)
        {
            behaviors.push_back(&behavior);
        }
        if (behaviors.empty() && match.behavior)
        {
            behaviors.push_back(&*match.behavior);
        }
        for (const auto* behavior : behaviors)
        {
            const auto ruleId = QString::fromStdString(behavior->ruleId); // 规则 ID。
            const auto found = behaviorIndex.constFind(ruleId); // 已有统计行。
            if (found != behaviorIndex.constEnd())
            {
                ++rows[found.value()].count;
                continue;
            }
            behaviorIndex.insert(ruleId, static_cast<int>(rows.size()));
            rows.append({StatKind::Behavior, ruleId, MakeBehaviorRuleRef(*behavior).title, 1});
        }
    }
    // 2) 调用分类与调用汇总。
    for (const auto& count : result.categoryCounts)
    {
        if (count.matches)
        {
            rows.append({StatKind::Category, count.ruleId, CountLabel(count), count.matches});
        }
    }
    for (const auto& count : result.groupedCounts)
    {
        if (count.matches)
        {
            rows.append({StatKind::Grouped, count.ruleId, CountLabel(count), count.matches});
        }
    }
    // 3) 行为命中排前面，同类按次数从多到少。
    std::stable_sort(rows.begin(), rows.end(), [](const StatRow& left, const StatRow& right)
    {
        if (left.kind != right.kind)
        {
            return static_cast<int>(left.kind) < static_cast<int>(right.kind);
        }
        return left.count > right.count;
    });
    return rows;
}

// 明细：每条分析过的记录一行，分类名称来自同一回执的规则表。
QVector<HitRow> BuildHits(const PresetReplayResult& result)
{
    const auto categoryLabels = LabelMap(result.categoryCounts); // 分类名称。
    const auto groupLabels = LabelMap(result.groupedCounts); // 汇总名称。
    QVector<HitRow> rows; // 结果。
    rows.reserve(static_cast<qsizetype>(result.report.matches.size()));
    for (std::size_t position = 0; position < result.report.matches.size(); ++position)
    {
        const auto& match = result.report.matches[position]; // 本条记录的分类结果。
        HitRow row; // 明细行。
        row.position = static_cast<int>(position);
        row.segment = position < result.matchSegments.size() ? result.matchSegments[position] : 0;
        row.rawSequence = match.rawSequence;
        row.sourceSequence = match.sourceSequence;
        row.api = QString::fromStdString(match.api);
        row.categoryRuleId = QString::fromStdString(match.ruleId);
        row.categoryLabel = categoryLabels.value(row.categoryRuleId, row.categoryRuleId);
        row.groupRuleId = position < result.groupRuleIds.size() ? result.groupRuleIds[position] : QString();
        row.groupLabel = groupLabels.value(row.groupRuleId, row.groupRuleId);
        for (const auto& behavior : match.behaviors)
        {
            row.behaviors.append(MakeBehaviorRuleRef(behavior));
        }
        if (row.behaviors.isEmpty() && match.behavior)
        {
            row.behaviors.append(MakeBehaviorRuleRef(*match.behavior));
        }
        rows.append(std::move(row));
    }
    return rows;
}

// 统计种类文字。
QString StatKindText(StatKind kind)
{
    switch (kind)
    {
    case StatKind::Behavior: return sourceText(QStringLiteral("行为命中"));
    case StatKind::Category: return sourceText(QStringLiteral("调用分类"));
    default: return sourceText(QStringLiteral("调用汇总"));
    }
}

// 统计表：平面三列。
int StatsModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : static_cast<int>(rows.size());
}

// 统计表列数：规则、类型、次数。
int StatsModel::columnCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : 3;
}

// 统计表单元格。
QVariant StatsModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid() || index.row() >= rows.size())
    {
        return {};
    }
    const auto& row = rows[index.row()]; // 统计行。
    if (role == Qt::UserRole)
    {
        return index.row();
    }
    if (role == Qt::TextAlignmentRole && index.column() == 2)
    {
        return static_cast<int>(Qt::AlignRight | Qt::AlignVCenter);
    }
    if (role != Qt::DisplayRole && role != Qt::ToolTipRole)
    {
        return {};
    }
    switch (index.column())
    {
    case 0: return row.label;
    case 1: return StatKindText(row.kind);
    default: return QString::number(row.count);
    }
}

// 统计表标题。
QVariant StatsModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    return orientation == Qt::Horizontal && role == Qt::DisplayRole ? headings.value(section) : QVariant();
}

// 替换统计行。
void StatsModel::publish(QVector<StatRow> source)
{
    beginResetModel();
    rows = std::move(source);
    endResetModel();
}

// 明细表行数：当前筛选下可见的记录数。
int HitsModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : static_cast<int>(visible.size());
}

// 明细表列数：记录号、API、调用分类、行为命中。
int HitsModel::columnCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : 4;
}

// 明细表单元格。
QVariant HitsModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid() || index.row() >= visible.size())
    {
        return {};
    }
    const auto& row = all[visible[index.row()]]; // 明细行。
    if (role == Qt::UserRole)
    {
        return visible[index.row()];
    }
    if (role != Qt::DisplayRole && role != Qt::ToolTipRole)
    {
        return {};
    }
    switch (index.column())
    {
    case 0: return QString::number(row.rawSequence);
    case 1: return row.api;
    case 2: return row.categoryLabel;
    default:
    {
        QStringList titles; // 行为命中名称。
        for (const auto& behavior : row.behaviors)
        {
            titles << behavior.title;
        }
        return titles.join(QStringLiteral(" · ")); // 中性分隔符，中英文界面都适用。
    }
    }
}

// 明细表标题。
QVariant HitsModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    return orientation == Qt::Horizontal && role == Qt::DisplayRole ? headings.value(section) : QVariant();
}

// 替换全部记录并显示全部。
void HitsModel::publish(QVector<HitRow> source)
{
    beginResetModel();
    all = std::move(source);
    visible.clear();
    visible.reserve(all.size());
    for (int index = 0; index < all.size(); ++index)
    {
        visible.append(index);
    }
    endResetModel();
}

// 记录是否命中统计行对应的规则。
bool HitsModel::matches(const HitRow& row, const StatRow& rule)
{
    switch (rule.kind)
    {
    case StatKind::Behavior:
        return std::any_of(row.behaviors.cbegin(), row.behaviors.cend(),
            [&rule](const BehaviorRuleRef& behavior) { return behavior.ruleId == rule.ruleId; });
    case StatKind::Category:
        return row.categoryRuleId == rule.ruleId;
    default:
        return row.groupRuleId == rule.ruleId;
    }
}

// 按统计行筛选；空指针显示全部。
void HitsModel::filter(const StatRow* rule)
{
    beginResetModel();
    visible.clear();
    for (int index = 0; index < all.size(); ++index)
    {
        if (!rule || matches(all[index], *rule))
        {
            visible.append(index);
        }
    }
    endResetModel();
}
}
