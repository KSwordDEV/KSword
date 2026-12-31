#pragma once

#include "OfflineSegmentBehavior.h"

#include <QList>

namespace ks::ui
{
    struct FieldDocument;
}

namespace ks::behavior_analysis
{
    struct SegmentRow;

    // BehaviorRuleRef：一条规则命中在界面上需要的全部文字，含来源署名。
    // 来源规则（Sigma/YARA）须显示原作者、许可和原文链接。
    struct BehaviorRuleRef
    {
        QString ruleId; // 命中规则 ID，“在规则管理中查看”用它定位。
        QString title; // 当前语言的规则名称。
        QString summary; // 当前语言的说明；与名称相同时为空。
        QString evidence; // 证据级别（已按术语表翻译）。
        QString sourceName; // 来源名称：KSword 自带 / Sigma / YARA Forge 等。
        QString originalTitle; // 原规则标题（来源规则才有）。
        QString author; // 原作者。
        QString license; // 许可。
        QString url; // 原规则链接（http/https），没有时为空。
    };

    // MakeBehaviorRuleRef：
    // - 作用：把一条行为命中整理为界面文字；只在 UI 线程调用（读取当前语言）；
    // - 入参 behavior：规则引擎冻结的命中；
    // - 返回：BehaviorRuleRef 值。
    BehaviorRuleRef MakeBehaviorRuleRef(const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior);

    // AppendBehaviorRuleRefFields：
    // - 作用：把一条命中追加到详情文档：名称、说明、证据级别、来源署名，规则 ID 放进折叠的技术信息；
    // - 入参 document：详情文档；ref：命中文字；
    // - 返回：无。调用后文档最后一个分区是“技术信息”（默认折叠）。
    void AppendBehaviorRuleRefFields(ks::ui::FieldDocument& document, const BehaviorRuleRef& ref);

    // SegmentBehaviorRulesForRow：
    // - 作用：返回某条记录在本页命中的全部规则（按引擎原顺序），供详情和“在规则管理中查看/查看原规则”菜单使用；
    // - 入参 snapshot：本页快照；row：选中记录；
    // - 返回：命中列表；规则没有运行或这条记录没有命中时为空。
    QList<BehaviorRuleRef> SegmentBehaviorRulesForRow(const SegmentSnapshot& snapshot, const SegmentRow& row);

    // SegmentBehaviorFailureText：
    // - 作用：行为规则没有运行时返回真实原因（“发生了什么，怎么办（码）”）；规则正常时返回空字符串；
    // - 调用方式：总览状态区在原因非空时同时提供“打开规则管理”和“重新读取”入口。
    QString SegmentBehaviorFailureText(const SegmentBehaviorProjection& projection);

    // 输入后台冻结结果，输出当前语言文案；不加载规则、不重新求值。
    QString SegmentBehaviorSummary(const SegmentBehaviorMatch& match);
    QString SegmentBehaviorStatus(const SegmentBehaviorProjection& projection);
    QString SegmentBehaviorRowText(const SegmentBehaviorMatch& match);

    // 将原包对应的行为字段追加到共享规范文档，原详情、搜索、复制和导出共用。
    void AppendSegmentBehaviorFields(ks::ui::FieldDocument& document,
        const SegmentSnapshot& snapshot, const SegmentRow& row);
}
