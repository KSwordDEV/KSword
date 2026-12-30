#include "StartupDock.Internal.h"
#include "StartupEntryDetail.h"
#include "StartupVerdict.h"

// ============================================================
// StartupEntryDetail.cpp
// 作用：启动项字段文档的唯一实现，原先写在 StartupDock.Detail.cpp 的匿名命名空间里，
//      现整体移到这里，供右键详情弹窗与页内详情（StartupDock.DetailPane.cpp）共用。
// 约定：字段名、字段顺序与取值写法保持原样，只在条目文档最前面加一段“判定 / 原因 / 建议”；
//      只读取缓存记录与树节点，不发起查询；只在界面线程调用。
// ============================================================

using namespace startup_dock_detail;

namespace
{
    // boolText：
    // - 作用：把布尔值统一转换成中文“是/否”（当前语言）；
    // - 调用：启动项字段文档拼装时复用；
    // - 传入 value：要显示的布尔值；
    // - 传出：“是”或“否”的当前语言文字。
    QString boolText(const bool value)
    {
        return value
            ? startupText("startup.value.yes", QStringLiteral("是"))
            : startupText("startup.value.no", QStringLiteral("否"));
    }

    // emptyValueText：
    // - 作用：字段没有内容时显示的占位文字（当前语言）；
    // - 调用：条目文档里各个可能为空的字段共用；
    // - 传出：“<空>”的当前语言文字。
    QString emptyValueText()
    {
        return startupText("startup.value.empty", QStringLiteral("<空>"));
    }

    // startupRiskLevelText：
    // - 作用：把后端风险等级转换成显示文字（当前语言）；
    // - 调用：条目文档“风险等级”字段使用；
    // - 传入 riskLevel：后端记录的风险等级；
    // - 传出：普通 / 严重 / 较高之一，未知等级按“较高”显示（与原弹窗一致）。
    QString startupRiskLevelText(const ks::startup::StartupRiskLevel riskLevel)
    {
        switch (riskLevel)
        {
        case ks::startup::StartupRiskLevel::Normal:
            return startupText("startup.risk_level.normal", QStringLiteral("普通"));
        case ks::startup::StartupRiskLevel::Critical:
            return startupText("startup.risk_level.critical", QStringLiteral("严重"));
        case ks::startup::StartupRiskLevel::Elevated:
        default:
            return startupText("startup.risk_level.elevated", QStringLiteral("较高"));
        }
    }
}

ks::ui::FieldDocument startup_dock_detail::BuildStartupEntryDetailDocument(const StartupDock::StartupEntry& entry)
{
    // detailText：返回的字段文档；所有字段保留在同一份文档内，复制全部和导出覆盖整个启动项。
    ks::ui::FieldDocument detailText;

    // 判定段：判定、原因与建议和判定列、说明条同源（StartupVerdict），本文件不另写判定规则。
    // verdictKind：按后端记录算出的判定类别；guidance：被标出条目的“原因 / 建议”，可信与未知条目为空。
    const ks::startup_ui::StartupVerdictKind verdictKind =
        ks::startup_ui::ClassifyStartupEntry(entry.backendEntry);
    const ks::startup_ui::StartupVerdictGuidance guidance =
        ks::startup_ui::BuildStartupVerdictGuidance(verdictKind, entry.backendEntry);
    detailText.section(QStringLiteral("判定"));
    detailText.field(QStringLiteral("判定"), ks::startup_ui::StartupVerdictText(verdictKind));
    // 原因与建议只在有内容时列出，正常条目只显示判定一行。
    if (!guidance.why.isEmpty())
    {
        detailText.field(QStringLiteral("原因"), guidance.why);
    }
    if (!guidance.advice.isEmpty())
    {
        detailText.field(QStringLiteral("建议"), guidance.advice);
    }

    // 常规信息：对象摘要，直接展示原记录值，不解析报告文本（以下字段与原弹窗逐字相同）。
    detailText.section(QStringLiteral("常规信息"));
    detailText.field(QStringLiteral("名称"), QStringLiteral("%1").arg(entry.itemNameText));
    detailText.field(QStringLiteral("分类"), QStringLiteral("%1").arg(ks::i18n::sourceText(entry.categoryText)));
    detailText.field(QStringLiteral("发布者"), QStringLiteral("%1").arg(entry.publisherText.isEmpty() ? emptyValueText() : entry.publisherText));
    detailText.field(QStringLiteral("镜像路径"), QStringLiteral("%1").arg(entry.imagePathText.isEmpty() ? emptyValueText() : entry.imagePathText));
    detailText.field(QStringLiteral("命令"), QStringLiteral("%1").arg(entry.commandText.isEmpty() ? emptyValueText() : entry.commandText));

    // 来源位置：注册表键、文件夹或任务路径，以及删除时使用的真实值名。
    detailText.section(QStringLiteral("来源位置"));
    detailText.field(QStringLiteral("来源位置"), QStringLiteral("%1").arg(entry.locationText.isEmpty() ? emptyValueText() : entry.locationText));
    detailText.field(QStringLiteral("分组位置"), QStringLiteral("%1").arg(entry.locationGroupText.isEmpty() ? emptyValueText() : entry.locationGroupText));
    detailText.field(QStringLiteral("注册表值名"), QStringLiteral("%1").arg(entry.registryValueNameText.isEmpty() ? emptyValueText() : entry.registryValueNameText));
    detailText.field(QStringLiteral("用户/上下文"), QStringLiteral("%1").arg(entry.userText.isEmpty() ? emptyValueText() : ks::i18n::sourceText(entry.userText)));
    detailText.field(QStringLiteral("类型"), QStringLiteral("%1").arg(entry.sourceTypeText.isEmpty() ? emptyValueText() : ks::i18n::sourceText(entry.sourceTypeText)));

    // 状态：启停状态、可执行的动作与后端给出的风险说明。
    detailText.section(QStringLiteral("状态"));
    detailText.field(QStringLiteral("状态"), QStringLiteral("%1").arg(buildStatusText(entry.backendEntry)));
    detailText.field(QStringLiteral("可启用"), QStringLiteral("%1").arg(boolText(entry.backendEntry.canEnable)));
    detailText.field(QStringLiteral("可禁用"), QStringLiteral("%1").arg(boolText(entry.backendEntry.canDisable)));
    // actionAvailable：是否有任何可执行的启停或删除动作，决定“修改策略”字段的文字。
    const bool actionAvailable = entry.backendEntry.canEnable
        || entry.backendEntry.canDisable
        || entry.canDelete;
    detailText.field(QStringLiteral("修改策略"), QStringLiteral("%1").arg(actionAvailable
            ? startupText("startup.value.warning_gated", QStringLiteral("警告后允许"))
            : startupText("startup.value.action_unavailable", QStringLiteral("没有可执行的来源定位器"))));
    detailText.field(QStringLiteral("风险提示"), QStringLiteral("%1").arg(startupRiskReasonText(entry.backendEntry)));
    detailText.field(QStringLiteral("风险等级"), QStringLiteral("%1").arg(startupRiskLevelText(entry.backendEntry.riskLevel)));

    // 补充说明与各项能力标记，最后是缓存定位用的唯一标识。
    detailText.field(QStringLiteral("补充说明"), QStringLiteral("%1").arg(entry.detailText.isEmpty() ? emptyValueText() : startupLocalizedDetailText(entry.detailText)));
    detailText.field(QStringLiteral("可打开文件位置"), QStringLiteral("%1").arg(boolText(entry.canOpenFileLocation)));
    detailText.field(QStringLiteral("可打开注册表位置"), QStringLiteral("%1").arg(boolText(entry.canOpenRegistryLocation)));
    detailText.field(QStringLiteral("可删除"), QStringLiteral("%1").arg(boolText(entry.canDelete)));
    detailText.field(QStringLiteral("删除整棵注册表子键"), QStringLiteral("%1").arg(boolText(entry.deleteRegistryTree)));
    detailText.field(QStringLiteral("唯一标识"), QStringLiteral("%1").arg(entry.uniqueIdText.isEmpty() ? QStringLiteral("<空>") : entry.uniqueIdText));
    return detailText;
}

ks::ui::FieldDocument startup_dock_detail::BuildStartupRegistryNodeDetailDocument(const QTreeWidgetItem* treeItem)
{
    // 没有节点：返回一条“空节点”说明，调用方不必另判空。
    if (treeItem == nullptr)
    {
        return ks::ui::FieldDocument{}.note(startupText("startup.detail.node.empty", QStringLiteral("<空节点>")));
    }

    // nodeKind：节点类型（位置节点 / 条目节点 / 占位节点），由落表时写入的节点角色读取。
    const StartupTreeNodeKind nodeKind = static_cast<StartupTreeNodeKind>(
        treeItem->data(0, kStartupTreeNodeKindRole).toInt());
    // kindText：节点类型的显示文字。
    const QString kindText =
        nodeKind == StartupTreeNodeKind::Group
        ? startupText("startup.detail.node.registry_group", QStringLiteral("注册表位置节点"))
        : (nodeKind == StartupTreeNodeKind::Placeholder
            ? startupText("startup.detail.node.placeholder", QStringLiteral("占位节点"))
            : startupText("startup.detail.node.entry", QStringLiteral("条目节点")));

    // detailText：返回的节点字段文档，字段与原弹窗逐字相同。
    ks::ui::FieldDocument detailText;
    detailText.field(QStringLiteral("节点类型"), QStringLiteral("%1").arg(kindText));
    detailText.field(QStringLiteral("显示文本"), QStringLiteral("%1").arg(treeItem->text(StartupDock::toStartupColumn(StartupDock::StartupColumn::Name))));
    detailText.field(QStringLiteral("注册表位置"), QStringLiteral("%1").arg(treeItem->data(0, kStartupTreeLocationRole).toString()));
    detailText.field(QStringLiteral("详情列"), QStringLiteral("%1").arg(treeItem->text(StartupDock::toStartupColumn(StartupDock::StartupColumn::Detail))));
    detailText.field(QStringLiteral("子节点数量"), QStringLiteral("%1").arg(treeItem->childCount()));
    return detailText;
}
