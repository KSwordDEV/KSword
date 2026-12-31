#pragma once

// ============================================================
// BehaviorAnalysisWorkspaceNavigation.h
// 作用：行为分析各子页之间的轻量跳转入口，调用方不必包含工作台的完整头文件，也不必等工作台接回调。
// 调用方式（例如“监控与事件”页命中详情里的“在规则管理中查看”）：
//   ks::behavior_analysis::RequestShowBehaviorRule(this, ruleId);
// 实现在 BehaviorAnalysisWorkspace.Pages.cpp：沿 origin 的父控件链找到所属工作台后切到“行为规则”页。
// ============================================================

#include <QString>

class QWidget;

namespace ks::behavior_analysis
{
    // RequestShowBehaviorRule 作用：切到所属工作台的“行为规则 › 管理行为规则”页签并选中指定规则。
    // 入参 origin：发起跳转的控件（须在工作台内部，或其所在窗口以工作台内控件为父）；
    //      ruleId：命中结果里的规则 ID，空字符串表示只打开规则管理。
    // 返回：找到工作台并已切页时返回 true；origin 不属于任何工作台时返回 false。
    bool RequestShowBehaviorRule(QWidget* origin, const QString& ruleId);
}
