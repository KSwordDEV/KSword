#pragma once

#include "../../Core/Win32Lean.h"
#include <cstdint>
#include <memory>
#include <string>

namespace Ksword::Evidence {
struct NativeExecutionSiteDraft;
}

namespace Ksword::Features::BehaviorAnalysis {

class LightNativeControlPort;
struct BehaviorAnalysisWorkspace;

struct LightImageExecutionDraft {
    std::wstring modulePath;
    std::uint32_t rva = 0;
    std::string definitionId;
    std::wstring projectPath; // 原后台目录发布的project.ksaproj，准备时选择打开，不在UI读盘。
    std::string projectId; // 原定义项目身份，Start后还须匹配真实打开项目。
    std::uint32_t processId = 0; // 可选：用户在载入时选好的进程 PID；0 表示不改断点页的进程选择。
    std::uint64_t processCreationTime100ns = 0; // 可选：该进程的启动时间，与 PID 一起锁定进程。
};
// 纯UI准备：拒绝活owner，确认已有位置替换；保留实例、条件和旧结果，不Arm。
bool PrepareDataWatchImageExecutionDraft(HWND page, const LightImageExecutionDraft& draft);
bool PrepareDataWatchEvidenceDraft(HWND page, const Ksword::Evidence::NativeExecutionSiteDraft& draft);

// CreateDataWatchPage 创建实时断点页（断点页右侧的参数区 + 结果区）。
// 调用方式：由 ProjectBreakpointPane 的编辑器工厂调用；
// 入参 parent/bounds：宿主与初始区域；port：同一工作区的控制条端口；workspace：工作区共享引用（读取当前项目，可为空）。
// 返回页面句柄，失败返回 nullptr。
HWND CreateDataWatchPage(HWND parent, const RECT& bounds, const std::shared_ptr<LightNativeControlPort>& port,
    const std::shared_ptr<BehaviorAnalysisWorkspace>& workspace);

// NotifyDataWatchProjectChanged 在当前项目目录变化后刷新断点页的“项目”一行。
// 调用方式：NotifyDataWatchProjectChanged(ProjectBreakpointEditor(pane))；入参 page：CreateDataWatchPage 返回的窗口。
void NotifyDataWatchProjectChanged(HWND page);

// 七个顶层页面共用原业务实例；外层浮动控制条总览包住摊平后的工作区（实现在 BehaviorAnalysisNavigation.cpp）。
HWND CreateBehaviorAnalysisWorkspace(HWND parent, const RECT& bounds);
// 兼容入口：与 CreateBehaviorAnalysisWorkspace 相同。
HWND CreateBehaviorAnalysisControlWorkspace(HWND parent, const RECT& bounds);

} // namespace Ksword::Features::BehaviorAnalysis
