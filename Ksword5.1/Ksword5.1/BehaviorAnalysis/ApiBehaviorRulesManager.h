#pragma once

class QWidget;

namespace ks::behavior_analysis
{
    // 创建嵌入式正式规则管理页；parent拥有草稿和异步文件事务，不另开管理窗口。
    // 返回可直接加入规则页导航的控件，不改变正在运行采样的冻结规则。
    QWidget* CreateApiBehaviorRulesManager(QWidget* parent);
}
