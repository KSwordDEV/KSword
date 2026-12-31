#pragma once

#include "BehaviorRulesPage.h"

#include <functional>

class QString;
class QWidget;

namespace ks::behavior_analysis
{
    // CreateBehaviorRuleHitsPage：
    // - 作用：创建“规则命中”页——从项目采样里选一个，用当前规则分析，显示命中统计、命中明细与详情；
    // - 入参 parent：规则页页签宿主；busyChanged：开始/结束分析时通知（true 表示正在分析）；
    //   showRule：用户点“在规则管理中查看”时调用，入参为规则 ID；
    // - 返回：页面控件，所有权交给 parent。
    QWidget* CreateBehaviorRuleHitsPage(QWidget* parent, std::function<void(bool)> busyChanged,
        std::function<void(const QString&)> showRule);

    // ReplaySampleOnHitsPage：
    // - 作用：分析项目页选中的采样（项目页“用规则回放采样”调用）；
    // - 入参 hitsPage：CreateBehaviorRuleHitsPage 返回的控件；sample：冻结的采样身份；
    // - 返回：是否受理（正在分析时返回 false）。
    bool ReplaySampleOnHitsPage(QWidget* hitsPage, const SampleRequest& sample);

    // SetBehaviorRuleHitsLinks：
    // - 作用：设置列出采样、打开采样记录两个入口；未设置时对应按钮禁用并写明原因；
    // - 入参 hitsPage：CreateBehaviorRuleHitsPage 返回的控件；links：入口集合。
    void SetBehaviorRuleHitsLinks(QWidget* hitsPage, BehaviorRulesPageLinks links);
}
