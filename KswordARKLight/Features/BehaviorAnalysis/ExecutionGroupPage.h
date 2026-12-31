#pragma once
#include "../../Core/Win32Lean.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"
#include <memory>

namespace Ksword::Features::BehaviorAnalysis {
struct BehaviorAnalysisWorkspace;

// 创建执行组页（没有工作区：不能使用当前项目与断点定义下拉）。
HWND CreateExecutionGroupPage(HWND parent, const RECT& bounds);
// 创建执行组页并接入工作区：保存位置可一键使用当前项目，断点定义从当前项目的已保存定义中选择。
// 调用：CreateExecutionGroupPage(host, area, workspace)；workspace 为空时与两参数版本相同。
HWND CreateExecutionGroupPage(HWND parent, const RECT& bounds, std::shared_ptr<BehaviorAnalysisWorkspace> workspace);
// 主程序兼容工厂直接进入四页工作区，不再创建执行集合导航。
HWND CreateBehaviorAnalysisExecutionWorkspace(HWND parent, const RECT& bounds);
// 从当前归档页沿同一工作区导航，把纯值草稿加入未启动的执行组页；不附加或覆盖输入。
bool PrepareExecutionGroupEvidenceDraft(HWND source, const Ksword::Evidence::NativeExecutionSiteDraft& draft);
// 已知执行组页窗口时直接加入草稿（按窗口类名核对）；调用方负责切换到该页签。
bool PrepareExecutionGroupEvidenceDraftOnPage(HWND page, const Ksword::Evidence::NativeExecutionSiteDraft& draft);
}
