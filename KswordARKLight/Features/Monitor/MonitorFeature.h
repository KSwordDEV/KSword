#pragma once

#include "../../Core/Win32Lean.h"
#include "EtwMonitorView.h"

namespace Ksword::Features::Monitor {

// 创建API Monitor、ETW、内核回调和行为分析工作区；子页保持各自唯一采集所有者。
HWND CreateMonitorFeaturePage(HWND parent, const RECT& bounds);

// 从BehaviorAnalysis项目入口激活所属Monitor工作区中的既有独立API Monitor页。
bool ActivateApiMonitorFromBehaviorAnalysis(HWND behaviorAnalysisPage);

bool RequestMonitorFeatureProcess(HWND page, DWORD processId);

// AA筛选器复用独立ETW页的原入口；只物化原页面，不启动第二采集会话。
bool RequestSharedMonitorEtwFilter();
// UI线程物化原ETW owner并读取已应用值；不启动采集。
std::optional<EtwAppliedFilterSnapshot> SharedMonitorEtwFilters();
std::uint64_t SharedMonitorEtwFilterRevision(); // UI定时回读原owner修订，未创建时为0。
// 原编辑器直接嵌入三路筛选窗，确认时回到原owner应用。
HWND CreateSharedMonitorEtwFilterPage(HWND parent, const RECT& bounds);
bool ExcludeSharedMonitorEtwEvent(const std::wstring& providerGuid, int eventId);

} // namespace Ksword::Features::Monitor
