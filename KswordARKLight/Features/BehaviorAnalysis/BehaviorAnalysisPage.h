#pragma once

#include "../../Core/Win32Lean.h"
#include <memory>
#include <string>

namespace Ksword::Features::BehaviorAnalysis {

struct ProjectReplayCatalog;
struct ProjectReplayRequest;
class LightNativeControlPort;

// 同一工作区的纯UI引用；采集、读取及原生owner仍由原业务页面独占。
struct BehaviorAnalysisWorkspace {
    HWND host = nullptr;
    HWND analysis = nullptr;
    HWND project = nullptr;
    HWND breakpoints = nullptr;
    std::shared_ptr<LightNativeControlPort> controlPort; // 原总览工具条的纯UI端口。
    std::shared_ptr<const ProjectReplayCatalog> catalog;
    std::wstring projectStatus;
    bool catalogBusy = false;
    // 最近一次打开/新建项目失败的用户文案（原因 + 建议，内部码在末尾括号里）；空表示没有失败。
    std::wstring projectFailure;
    // 失败对应的路径（项目清单或新建目录），项目页用它说明是哪个项目。
    std::wstring projectFailurePath;
    // true：同一路径重试可能成功（占用、权限等），项目页显示“重试”；false：只给“重新选择”。
    bool projectFailureCanRetry = false;
    // true：失败的是“新建项目”；false：打开或读取项目。
    bool projectFailureCreating = false;
};

HWND CreateBehaviorAnalysisPage(HWND parent, const RECT& bounds,
    std::shared_ptr<BehaviorAnalysisWorkspace> workspace = {});
HWND CreateBehaviorAnalysisProjectPage(HWND parent, const RECT& bounds,
    std::shared_ptr<BehaviorAnalysisWorkspace> workspace);
HWND CreateBehaviorAnalysisRulesPage(HWND parent, const RECT& bounds);
void RefreshBehaviorAnalysisProjectPage(const std::shared_ptr<BehaviorAnalysisWorkspace>& workspace);
// 项目页只向原页面提交用户动作，复用原文件选择、单个异步读槽与冻结sample身份。
void ChooseBehaviorAnalysisProject(HWND analysis, bool create);
void ReplayBehaviorAnalysisProjectSample(HWND analysis, const ProjectReplayRequest& request);
void PrepareBehaviorAnalysisCapture(HWND analysis);
// 项目页“重试”：按最近一次失败的同一路径重新打开项目。
// 调用：RetryBehaviorAnalysisProject(workspace->analysis)；入参 analysis：监控与事件页窗口；无返回值。
void RetryBehaviorAnalysisProject(HWND analysis);
// 行为规则页定位到某条规则（命中详情“在行为规则中查看”使用）。
// 调用：ShowBehaviorAnalysisRule(rulesPage, ruleId)；入参 rulesPage：CreateBehaviorAnalysisRulesPage 返回的窗口，
//      ruleId：规则 ID（UTF-8）。返回：找到并选中该规则为 true；窗口不是规则页或规则不存在为 false。
// 实现在 BehaviorRulesPage.cpp；规则还在读取时会先记下请求并返回 true，读完后再定位。
bool ShowBehaviorAnalysisRule(HWND rulesPage, const std::string& ruleId);

} // namespace Ksword::Features::BehaviorAnalysis
