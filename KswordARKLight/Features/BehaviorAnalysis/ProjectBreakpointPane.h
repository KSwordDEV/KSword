#pragma once

#include "DataWatchPage.h"
#include "ProjectReplay.h"
#include <functional>

namespace Ksword::Features::BehaviorAnalysis {

// 输入父窗口、边界及原实时编辑器工厂，返回断点定义/实时编辑的唯一页面。
// 项目定义复用ParameterWorkspace和RuleConditionInput；单个按需异步槽持原项目写租约，
// 创建/编辑/保存只发布新revision，不改变冻结sample或活动目标，不拥有第二个原生会话。
HWND CreateProjectBreakpointPane(HWND parent, const RECT& bounds,
    std::function<HWND(HWND, const RECT&)> createEditor);
void SetProjectBreakpointCatalog(HWND pane, const ProjectReplayCatalog& catalog);
HWND ProjectBreakpointEditor(HWND pane);
// 原项目页成功发布目录时同步向其明确祖先宿主传值，失败不覆盖上次有效目录。
void PublishProjectBreakpointCatalog(HWND source, const ProjectReplayCatalog& catalog);

}
