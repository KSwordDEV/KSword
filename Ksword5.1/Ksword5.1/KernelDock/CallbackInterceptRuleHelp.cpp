#include "CallbackInterceptRuleHelp.h"

// ============================================================
// CallbackInterceptRuleHelp.cpp
// 作用：集中维护驱动回调规则表的悬停说明文字。
// 说明依据（与驱动规则匹配实现一致）：
// - 规则按“回调类型 → 规则组优先级 → 规则优先级 → 组 ID → 规则 ID”升序排序，第一条命中的规则生效；
// - 精确/前缀匹配不区分大小写，通配符匹配支持 * 与 ?，模式留空表示匹配全部；
// - 正则匹配在驱动侧先放行到询问流程，由用户态按正则确认；
// - 询问超时只对“询问用户”动作有效，其它动作的超时为 0。
// ============================================================

#include "KernelDock.h"
#include "../ArkDriverClient/ArkDriverTypes.h"

#include <QComboBox>
#include <QVariant>

using ksword::kernel_dock_internal::kernelText;

namespace ksword::callback_intercept
{
    QString CallbackRuleFieldToolTip(const CallbackRuleField field)
    {
        // 每个字段一句话：做什么 + 前提或后果。
        switch (field)
        {
        case CallbackRuleField::Enabled:
            return kernelText("kernel.callback.intercept.rule.help.enabled",
                QStringLiteral("勾选后规则参与匹配，取消则保留但不生效"));
        case CallbackRuleField::RuleId:
            return kernelText("kernel.callback.intercept.rule.help.rule_id",
                QStringLiteral("规则编号，命中事件会记录此编号"));
        case CallbackRuleField::GroupId:
            return kernelText("kernel.callback.intercept.rule.help.group_id",
                QStringLiteral("所属规则组，先按组优先级再按规则优先级匹配"));
        case CallbackRuleField::RuleName:
            return kernelText("kernel.callback.intercept.rule.help.rule_name",
                QStringLiteral("规则名称，命中事件会显示此名称"));
        case CallbackRuleField::OperationMask:
            return kernelText("kernel.callback.intercept.rule.help.operation",
                QStringLiteral("勾选要匹配的操作，自定义掩码可补充其它位"));
        case CallbackRuleField::MatchMode:
            return kernelText("kernel.callback.intercept.rule.help.match_mode",
                QStringLiteral("发起程序与目标程序的匹配方式，留空匹配全部"));
        case CallbackRuleField::Action:
            return kernelText("kernel.callback.intercept.rule.help.action",
                QStringLiteral("命中后执行的动作，第一条命中的规则生效"));
        case CallbackRuleField::TimeoutMs:
            return kernelText("kernel.callback.intercept.rule.help.timeout",
                QStringLiteral("询问用户的等待时间，单位毫秒；其它动作为 0"));
        case CallbackRuleField::TimeoutDefaultDecision:
            return kernelText("kernel.callback.intercept.rule.help.timeout_decision",
                QStringLiteral("询问超时仍无人回应时采用的决策"));
        case CallbackRuleField::Priority:
            return kernelText("kernel.callback.intercept.rule.help.priority",
                QStringLiteral("先比较规则组优先级，再比较本值，越小越先匹配"));
        default:
            return QString();
        }
    }

    QString CallbackMatchModeHelpText(const quint32 matchMode)
    {
        // 匹配模式说明与驱动 KswordArkCallbackTextMatch 的行为一致。
        switch (matchMode)
        {
        case KSWORD_ARK_MATCH_MODE_EXACT:
            return kernelText("kernel.callback.intercept.rule.help.match_exact",
                QStringLiteral("整串相同才命中，不区分大小写"));
        case KSWORD_ARK_MATCH_MODE_PREFIX:
            return kernelText("kernel.callback.intercept.rule.help.match_prefix",
                QStringLiteral("以模式开头即命中，不区分大小写"));
        case KSWORD_ARK_MATCH_MODE_WILDCARD:
            return kernelText("kernel.callback.intercept.rule.help.match_wildcard",
                QStringLiteral("支持 * 和 ? 通配符，不区分大小写"));
        case KSWORD_ARK_MATCH_MODE_REGEX:
            return kernelText("kernel.callback.intercept.rule.help.match_regex",
                QStringLiteral("仅配合“询问用户”，由用户态按正则确认"));
        default:
            return QString();
        }
    }

    QString CallbackActionHelpText(const quint32 action)
    {
        // 动作说明：写明命中后的后果。
        switch (action)
        {
        case KSWORD_ARK_RULE_ACTION_ALLOW:
            return kernelText("kernel.callback.intercept.rule.help.action_allow",
                QStringLiteral("命中后放行，不再匹配后续规则"));
        case KSWORD_ARK_RULE_ACTION_DENY:
            return kernelText("kernel.callback.intercept.rule.help.action_deny",
                QStringLiteral("命中后阻止该操作"));
        case KSWORD_ARK_RULE_ACTION_ASK_USER:
            return kernelText("kernel.callback.intercept.rule.help.action_ask",
                QStringLiteral("命中后弹窗询问，超时按超时决策处理"));
        case KSWORD_ARK_RULE_ACTION_LOG_ONLY:
            return kernelText("kernel.callback.intercept.rule.help.action_log",
                QStringLiteral("只记录事件，不影响操作"));
        case KSWORD_ARK_RULE_ACTION_STRIP_ACCESS:
            return kernelText("kernel.callback.intercept.rule.help.action_strip",
                QStringLiteral("命中后削减句柄权限，句柄仍可打开"));
        default:
            return QString();
        }
    }

    QString CallbackDecisionHelpText(const quint32 decision)
    {
        // 超时决策只在“询问用户”超时后使用。
        switch (decision)
        {
        case KSWORD_ARK_DECISION_ALLOW:
            return kernelText("kernel.callback.intercept.rule.help.decision_allow",
                QStringLiteral("询问超时后放行"));
        case KSWORD_ARK_DECISION_DENY:
            return kernelText("kernel.callback.intercept.rule.help.decision_deny",
                QStringLiteral("询问超时后阻止"));
        default:
            return QString();
        }
    }

    void ApplyRuleComboOptionHelp(
        QComboBox* const combo,
        const std::function<QString(quint32)>& helpForValue,
        const QString& fieldToolTip)
    {
        if (combo == nullptr || !helpForValue)
        {
            return;
        }

        // 1) 逐项说明：下拉列表悬停某一项时显示该项的后果。
        for (int itemIndex = 0; itemIndex < combo->count(); ++itemIndex)
        {
            const quint32 optionValue = combo->itemData(itemIndex).toUInt();
            const QString optionHelp = helpForValue(optionValue);
            if (!optionHelp.isEmpty())
            {
                combo->setItemData(itemIndex, optionHelp, Qt::ToolTipRole);
            }
        }

        // 2) 控件说明：第一行写字段用途，第二行写当前选项的后果，随选项变化刷新。
        const std::function<QString(quint32)> helpCopy = helpForValue;
        const auto refreshToolTip = [combo, helpCopy, fieldToolTip]()
        {
            const QString optionHelp = helpCopy(combo->currentData().toUInt());
            if (optionHelp.isEmpty())
            {
                combo->setToolTip(fieldToolTip);
                return;
            }
            combo->setToolTip(fieldToolTip.isEmpty()
                ? optionHelp
                : fieldToolTip + QLatin1Char('\n') + optionHelp);
        };
        refreshToolTip();
        QObject::connect(combo, &QComboBox::currentIndexChanged, combo, refreshToolTip);
    }
}
