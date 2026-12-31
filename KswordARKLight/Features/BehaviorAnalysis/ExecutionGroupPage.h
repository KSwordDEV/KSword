#pragma once
#include "../../Core/Win32Lean.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"

namespace Ksword::Features::BehaviorAnalysis {
HWND CreateExecutionGroupPage(HWND parent, const RECT& bounds);
// 主程序兼容工厂直接进入四页工作区，不再创建执行集合导航。
HWND CreateBehaviorAnalysisExecutionWorkspace(HWND parent, const RECT& bounds);
// 从当前归档页沿同一工作台导航，把纯值草稿加入未启动的原集合页；不附加或覆盖输入。
bool PrepareExecutionGroupEvidenceDraft(HWND source, const Ksword::Evidence::NativeExecutionSiteDraft& draft);
}
