#pragma once

#include "../../Core/Win32Lean.h"
#include <memory>
#include <string>

namespace Ksword::Features::ActionAnalyze {

struct ProjectReplayCatalog;
struct ProjectReplayRequest;
class LightNativeControlPort;

// 同一工作区的纯UI引用；采集、读取及原生owner仍由原业务页面独占。
struct ActionAnalyzeWorkspace {
    HWND host = nullptr;
    HWND analysis = nullptr;
    HWND project = nullptr;
    HWND breakpoints = nullptr;
    std::shared_ptr<LightNativeControlPort> controlPort; // 原总览工具条的纯UI端口。
    std::shared_ptr<const ProjectReplayCatalog> catalog;
    std::wstring projectStatus;
    bool catalogBusy = false;
};

HWND CreateActionAnalyzePage(HWND parent, const RECT& bounds,
    std::shared_ptr<ActionAnalyzeWorkspace> workspace = {});
HWND CreateActionAnalyzeProjectPage(HWND parent, const RECT& bounds,
    std::shared_ptr<ActionAnalyzeWorkspace> workspace);
HWND CreateActionAnalyzeRulesPage(HWND parent, const RECT& bounds);
void RefreshActionAnalyzeProjectPage(const std::shared_ptr<ActionAnalyzeWorkspace>& workspace);
// 项目页只向原页面提交用户动作，复用原文件选择、单个异步读槽与冻结sample身份。
void ChooseActionAnalyzeProject(HWND analysis, bool create);
void ReplayActionAnalyzeProjectSample(HWND analysis, const ProjectReplayRequest& request);
void PrepareActionAnalyzeCapture(HWND analysis);

} // namespace Ksword::Features::ActionAnalyze
