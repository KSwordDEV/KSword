#pragma once

class QString;
class QWidget;

namespace ks::behavior_analysis
{
    // CreateApiBehaviorRulesManager：
    // - 作用：创建嵌入式规则管理页；页面拥有草稿和异步文件事务，不另开管理窗口；
    // - 入参 parent：页签宿主；
    // - 返回：可直接加入规则页导航的控件。保存后的规则只影响新开始的监控，已有采样不变。
    QWidget* CreateApiBehaviorRulesManager(QWidget* parent);

    // SelectApiBehaviorRule：
    // - 作用：在规则管理页中定位并选中一条规则（可编辑规则、导入的原规则或来源规则）；
    // - 入参 manager：CreateApiBehaviorRulesManager 返回的控件；ruleId：命中结果里的规则 ID，
    //   导入原规则的 ksword.sandbox.original.<ID> 前缀会自动去掉；
    // - 返回：已选中或规则目录仍在读取（读完后自动选中）时返回 true；找不到时返回 false。
    bool SelectApiBehaviorRule(QWidget* manager, const QString& ruleId);
}
