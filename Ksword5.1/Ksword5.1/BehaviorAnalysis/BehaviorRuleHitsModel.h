#pragma once

// ============================================================
// BehaviorRuleHitsModel.h
// 作用：“规则命中”页的两张表模型。
// - StatsModel：命中统计（规则、类型、次数），按次数从多到少，0 次不显示；
// - HitsModel：命中明细（记录号、API、调用分类、行为命中），可按统计行筛选；
// - 行数据由 BuildStats / BuildHits 从一次分析回执整理，只在 UI 线程调用（规则名称随界面语言）。
// ============================================================

#include "BehaviorPresetReplay.h"
#include "OfflineSegmentBehaviorPresentation.h"

#include <QAbstractTableModel>
#include <QList>
#include <QStringList>
#include <QVector>

namespace ks::behavior_analysis::rule_hits
{
    // StatKind：统计行对应的规则种类。
    enum class StatKind { Behavior, Category, Grouped };

    // StatRow：一行命中统计。
    struct StatRow
    {
        StatKind kind = StatKind::Behavior; // 规则种类。
        QString ruleId; // 规则 ID。
        QString label; // 当前语言的规则名称。
        quint64 count = 0; // 本页命中次数。
    };

    // HitRow：一条分析过的记录。
    struct HitRow
    {
        int position = 0; // 在回执 report.matches 中的下标。
        quint64 segment = 0; // 采样数据段号（技术信息）。
        quint64 rawSequence = 0; // 记录号。
        quint64 sourceSequence = 0; // 源行号或合作流水号（技术信息）。
        QString api; // API 名称。
        QString categoryRuleId; // 调用分类规则 ID。
        QString categoryLabel; // 调用分类名称。
        QString groupRuleId; // 调用汇总规则 ID。
        QString groupLabel; // 调用汇总名称。
        QList<BehaviorRuleRef> behaviors; // 行为命中（含来源署名）。
    };

    // BuildStats：整理命中统计；按次数从多到少，0 次不列出。
    QVector<StatRow> BuildStats(const PresetReplayResult& result);
    // BuildHits：整理全部分析过的记录，保持原顺序。
    QVector<HitRow> BuildHits(const PresetReplayResult& result);
    // StatKindText：统计种类的界面文字（行为命中 / 调用分类 / 调用汇总）。
    QString StatKindText(StatKind kind);

    // StatsModel：命中统计表模型。
    class StatsModel final : public QAbstractTableModel
    {
    public:
        using QAbstractTableModel::QAbstractTableModel;
        QVector<StatRow> rows; // 统计行。
        QStringList headings; // 三列标题。

        int rowCount(const QModelIndex& parent = {}) const override;
        int columnCount(const QModelIndex& parent = {}) const override;
        // data：DisplayRole 返回文字，UserRole 返回行下标，次数列右对齐。
        QVariant data(const QModelIndex& index, int role) const override;
        QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
        // publish：替换全部统计行。
        void publish(QVector<StatRow> source);
    };

    // HitsModel：命中明细表模型；筛选只重排可见下标。
    class HitsModel final : public QAbstractTableModel
    {
    public:
        using QAbstractTableModel::QAbstractTableModel;
        QVector<HitRow> all; // 全部记录。
        QVector<int> visible; // 当前筛选下可见的下标。
        QStringList headings; // 四列标题。

        int rowCount(const QModelIndex& parent = {}) const override;
        int columnCount(const QModelIndex& parent = {}) const override;
        // data：DisplayRole/ToolTipRole 返回文字，UserRole 返回 all 中的下标。
        QVariant data(const QModelIndex& index, int role) const override;
        QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
        // publish：替换全部记录并清除筛选。
        void publish(QVector<HitRow> source);
        // filter：只显示命中指定规则的记录；filter == nullptr 时显示全部。
        void filter(const StatRow* rule);
        // matches：某条记录是否命中统计行对应的规则。
        static bool matches(const HitRow& row, const StatRow& rule);
    };
}
