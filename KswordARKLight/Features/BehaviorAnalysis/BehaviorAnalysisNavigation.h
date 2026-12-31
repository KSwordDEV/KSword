#pragma once

#include "../../Core/Win32Lean.h"

#include <memory>

namespace Ksword::Features::BehaviorAnalysis {

class LightNativeControlPort;

// 行为分析顶层工作区的页签 ID（Ui::WorkspaceTabDescriptor::id）。
// 1–4 沿用摊平前的含义：1 项目、2 原“行为分析”（现名“监控与事件”）、3 原“断点编辑”（现名“断点”）、4 行为规则；
// 5–7 是摊平后新增的顶层页。显示顺序：项目 / 监控与事件 / 网络流量 / 断点 / 进程集合 / 执行组 / 行为规则。
inline constexpr int kBehaviorAnalysisTabProject = 1;        // 项目：新建或打开项目，选择采样。
inline constexpr int kBehaviorAnalysisTabMonitor = 2;        // 监控与事件：原“行为分析”页本身（不再是嵌套宿主）。
inline constexpr int kBehaviorAnalysisTabBreakpoints = 3;    // 断点：断点定义列表与实时断点页。
inline constexpr int kBehaviorAnalysisTabRules = 4;          // 行为规则。
inline constexpr int kBehaviorAnalysisTabNetwork = 5;        // 网络流量（原“行为分析”内层第 2 页）。
inline constexpr int kBehaviorAnalysisTabProcessGroup = 7;   // 进程集合。
inline constexpr int kBehaviorAnalysisTabExecutionGroup = 6; // 执行组（与 ExecutionGroupPage.cpp 里的编号一致）。

// 行为分析顶层工作区页签控件的 ID；ExecutionGroupPage 等按它在祖先链上识别工作区。
inline constexpr int kBehaviorAnalysisTabControlId = 58400;

// FindBehaviorAnalysisWorkspace 从任一子窗口沿父链找到行为分析顶层工作区（Ui::WorkspaceHost）。
// 调用方式：HWND workspace = FindBehaviorAnalysisWorkspace(page.hwnd);
// 入参 source：工作区内任一窗口（含工作区自身）；返回工作区句柄，找不到返回 nullptr。
HWND FindBehaviorAnalysisWorkspace(HWND source);

// ActivateBehaviorAnalysisTab 切换到行为分析的某个顶层页签（必要时同步创建该页）。
// 调用方式：ActivateBehaviorAnalysisTab(page.hwnd, kBehaviorAnalysisTabProject);
// 入参 source：工作区内任一窗口；tabId：上面的页签 ID。返回 true 表示已切换。
bool ActivateBehaviorAnalysisTab(HWND source, int tabId);

// BehaviorAnalysisTabPage 返回某个顶层页签的页面窗口。
// 调用方式：HWND rules = BehaviorAnalysisTabPage(page.hwnd, kBehaviorAnalysisTabRules, true);
// 入参 source：工作区内任一窗口；tabId：页签 ID；materialize：页面尚未创建时是否立即创建。
// 返回页面句柄；找不到工作区或创建失败返回 nullptr。
HWND BehaviorAnalysisTabPage(HWND source, int tabId, bool materialize);

// CreateBehaviorAnalysisFlatWorkspace 创建摊平后的七页工作区（不含外层浮动控制条容器）。
// 调用方式：由 CreateBehaviorAnalysisWorkspace 在浮动控制条总览内部调用；
// 入参 parent/bounds：宿主与初始区域；port：同一工作区的控制条端口。返回工作区句柄，失败返回 nullptr。
HWND CreateBehaviorAnalysisFlatWorkspace(HWND parent, const RECT& bounds, const std::shared_ptr<LightNativeControlPort>& port);

} // namespace Ksword::Features::BehaviorAnalysis
