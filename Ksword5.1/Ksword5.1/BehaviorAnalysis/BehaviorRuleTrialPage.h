#pragma once

class QWidget;

namespace ks::behavior_analysis
{
    // CreateBehaviorRuleTrialPage：
    // - 作用：创建“规则试验”页——写一条规则并用示例事件试运行，结果只在本页显示，不写入正式规则；
    // - 入参 parent：规则页的页签宿主；
    // - 返回：页面控件，所有权交给 parent。页面只读写用户明确选择的草稿文件。
    QWidget* CreateBehaviorRuleTrialPage(QWidget* parent);
}
