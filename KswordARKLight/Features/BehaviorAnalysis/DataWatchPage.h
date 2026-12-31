#pragma once

#include "../../Core/Win32Lean.h"
#include <cstdint>
#include <string>

namespace Ksword::Evidence {
struct NativeExecutionSiteDraft;
}

namespace Ksword::Features::BehaviorAnalysis {

struct LightImageExecutionDraft {
    std::wstring modulePath;
    std::uint32_t rva = 0;
    std::string definitionId;
    std::wstring projectPath; // 原后台目录发布的project.ksaproj，准备时选择打开，不在UI读盘。
    std::string projectId; // 原定义项目身份，Start后还须匹配真实打开项目。
};
// 纯UI准备：拒绝活owner，确认已有位置替换；保留实例、条件和旧结果，不Arm。
bool PrepareDataWatchImageExecutionDraft(HWND page, const LightImageExecutionDraft& draft);
bool PrepareDataWatchEvidenceDraft(HWND page, const Ksword::Evidence::NativeExecutionSiteDraft& draft);

// 四个顶层页面共用原业务实例；兼容工厂不再创建额外导航层。
HWND CreateBehaviorAnalysisWorkspace(HWND parent, const RECT& bounds);
// 同一工作区保留原控制端口，项目、行为分析、断点编辑和行为规则各有唯一实际入口。
HWND CreateBehaviorAnalysisControlWorkspace(HWND parent, const RECT& bounds);

} // namespace Ksword::Features::BehaviorAnalysis
