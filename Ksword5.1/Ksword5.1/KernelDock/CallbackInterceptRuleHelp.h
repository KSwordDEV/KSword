#pragma once

// ============================================================
// CallbackInterceptRuleHelp.h
// 作用：
// 1) 为“内核 > 驱动回调”六类规则表（注册表/进程创建/线程/镜像/对象/微过滤器）提供
//    表头、单元格与行内下拉框的悬停说明；
// 2) 匹配模式、动作、超时决策三个行内下拉框按当前选项显示一句说明，
//    下拉列表中的每个选项也带自己的说明；
// 3) 只改悬停说明，不改表格编辑模型、选项取值或任何业务信号。
//
// 调用方式：
//   ruleTable->horizontalHeaderItem(column)->setToolTip(
//       ksword::callback_intercept::CallbackRuleFieldToolTip(CallbackRuleField::Action));
//   ksword::callback_intercept::ApplyRuleComboOptionHelp(actionCombo,
//       &ksword::callback_intercept::CallbackActionHelpText,
//       ksword::callback_intercept::CallbackRuleFieldToolTip(CallbackRuleField::Action));
// ============================================================

#include <QString>
#include <QtGlobal>

#include <functional>

class QComboBox;

namespace ksword::callback_intercept
{
    // CallbackRuleField：规则表的字段；与表格列一一对应，用于取表头与单元格说明。
    enum class CallbackRuleField
    {
        Enabled,                 // 启用勾选。
        RuleId,                  // 规则编号。
        GroupId,                 // 所属规则组。
        RuleName,                // 规则名称。
        OperationMask,           // 操作类型位。
        MatchMode,               // 匹配模式。
        Action,                  // 命中动作。
        TimeoutMs,               // 询问超时（毫秒）。
        TimeoutDefaultDecision,  // 超时决策。
        Priority                 // 规则优先级。
    };

    // CallbackRuleFieldToolTip：返回字段的一句话说明（已按当前语言翻译）。
    // 输入：field 字段；输出：说明文字，未知字段返回空字符串。
    QString CallbackRuleFieldToolTip(CallbackRuleField field);

    // CallbackMatchModeHelpText：返回匹配模式取值（KSWORD_ARK_MATCH_MODE_*）的说明；未知取值返回空字符串。
    QString CallbackMatchModeHelpText(quint32 matchMode);

    // CallbackActionHelpText：返回命中动作取值（KSWORD_ARK_RULE_ACTION_*）的说明；未知取值返回空字符串。
    QString CallbackActionHelpText(quint32 action);

    // CallbackDecisionHelpText：返回超时决策取值（KSWORD_ARK_DECISION_*）的说明；未知取值返回空字符串。
    QString CallbackDecisionHelpText(quint32 decision);

    // ApplyRuleComboOptionHelp：为行内下拉框写入逐项说明，并让下拉框悬停说明跟随当前选项。
    // 调用方式：下拉框选项全部添加后调用一次；选项数据必须是 quint32 取值（addItem 的 userData）。
    // 输入：combo 目标下拉框（空指针直接返回）；helpForValue 取值到说明的映射；
    //       fieldToolTip 字段说明，放在悬停说明第一行。
    // 输出：无。只写 Qt::ToolTipRole 与控件 toolTip，不改变当前选项与 currentIndexChanged 的业务处理。
    void ApplyRuleComboOptionHelp(
        QComboBox* combo,
        const std::function<QString(quint32)>& helpForValue,
        const QString& fieldToolTip);
}
