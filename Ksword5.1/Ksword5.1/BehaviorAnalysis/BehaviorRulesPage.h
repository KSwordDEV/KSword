#pragma once

#include "OfflineProjectReader.h"

#include <QList>
#include <QString>

#include <functional>

class QWidget;

namespace ks::behavior_analysis
{
    struct SampleRequest;
    struct SampleSensitiveClue;
    using ReplaySamplePresets = std::function<bool(const SampleRequest&)>; // 提交冻结采样，返回是否受理。

    // BehaviorRulesPageLinks：工作台提供给规则页的入口；未设置的入口对应按钮会禁用并写明原因。
    struct BehaviorRulesPageLinks
    {
        // listSamples：返回当前项目已登记的采样（项目目录顺序）；没有打开项目时返回空列表。
        std::function<QList<SampleRequest>()> listSamples;
        // openSample：打开采样记录并定位到指定 API 记录（clue 可空，表示只打开采样）；返回是否受理。
        std::function<bool(const SampleRequest&, const SampleSensitiveClue*)> openSample;
    };

    // CreateBehaviorRulesPage：
    // - 作用：创建“行为规则”子页，内含三个页签：管理行为规则 / 规则命中 / 规则试验；
    // - 入参 parent：工作台子导航；replay：输出参数，工作台用它把项目页选中的采样交给“规则命中”页分析；
    //   busyChanged：“规则命中”页开始或结束分析时通知工作台（true 表示正在分析）；
    // - 返回：可直接挂进子导航的控件。
    QWidget* CreateBehaviorRulesPage(QWidget* parent, ReplaySamplePresets& replay, std::function<void(bool)> busyChanged);

    // SetBehaviorRulesPageLinks：
    // - 作用：设置工作台入口（列出采样、打开采样记录）；可在创建后任意时刻调用，重复调用覆盖旧值；
    // - 入参 rulesPage：CreateBehaviorRulesPage 返回的控件；links：入口集合。
    void SetBehaviorRulesPageLinks(QWidget* rulesPage, BehaviorRulesPageLinks links);

    // ShowBehaviorRuleInManager：
    // - 作用：切到“管理行为规则”页签并选中指定规则（命中详情里的“在规则管理中查看”调用）；
    // - 入参 rulesPage：CreateBehaviorRulesPage 返回的控件；ruleId：命中结果里的规则 ID，空字符串表示只打开规则管理；
    // - 返回：找到规则（或规则目录仍在读取、读完后自动选中）或 ruleId 为空时返回 true；调用方随后把子导航切到 rulesPage。
    bool ShowBehaviorRuleInManager(QWidget* rulesPage, const QString& ruleId);
}
