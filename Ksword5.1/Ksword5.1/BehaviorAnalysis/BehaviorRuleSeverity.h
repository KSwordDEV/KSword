#pragma once

// ============================================================
// BehaviorRuleSeverity.h
// 作用：行为规则命中的级别判定，事件表着色与报告导出共用同一套规则：
// 1) 先看规则原文（sourceMetadata.originalRule）里的 severity；
// 2) 没有 severity、或它不是字符串时，读 Sigma 规则的 level；
// 3) critical / high → 3，medium → 2，low → 1，其它（informational、缺失、无法识别）→ 0。
// 键名与取值都不区分大小写，取值两端的空白忽略。
// 线程：任意线程可用；不访问界面、不调用 LanguageManager。
// ============================================================

#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h"

#include <QString>

namespace ks::behavior_analysis
{
    // BehaviorRuleSeverity：
    // - 作用：返回一条命中规则的级别 0..3（事件表里依次对应绿、黄、橙、红）；
    // - 调用方式：事件表规则释义行的底色（OfflineSegmentOverview.cpp）直接调用；
    //   报告导出可以用它替换 BehaviorReportModel.cpp 里的 ReportSeverityOf，两边结果一致；
    // - 入参 behavior：规则引擎冻结的命中；
    // - 出参 rawText（可为空）：实际采用的原级别字符串（未改大小写），没有级别时清空；
    // - 返回：级别编号 0..3。
    int BehaviorRuleSeverity(const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior,
        QString* rawText = nullptr);

    // BehaviorRuleSeverityFromText：
    // - 作用：把一个级别字符串映射为 0..3，规则同上（不区分大小写、忽略两端空白）；
    // - 调用方式：已经取到级别原文、只需要换算编号时调用；
    // - 入参 level：级别原文，如 "High"、"medium"；
    // - 返回：级别编号 0..3。
    int BehaviorRuleSeverityFromText(const QString& level);
}
