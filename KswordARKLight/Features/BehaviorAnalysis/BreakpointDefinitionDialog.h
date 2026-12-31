#pragma once

#include "../../Core/Win32Lean.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectDocument.h"

#include <string>

namespace Ksword::Features::BehaviorAnalysis {

// BreakpointDefinitionDialogOptions 是断点定义编辑窗口的显示选项。
struct BreakpointDefinitionDialogOptions {
    std::wstring title = L"新建断点定义"; // 窗口标题：“新建断点定义”或“编辑断点定义”。
    std::wstring projectText;              // 定义所属项目（只显示，不可改）。
    std::wstring correction;               // 上次保存失败的原因；非空时打开窗口就显示在状态行。
};

// ShowBreakpointDefinitionDialog 以模态窗口编辑一条项目断点定义（模块、位置、启用、停下条件）。
// 调用方式：
//   Ksword::BehaviorAnalysis::BreakpointDefinition definition = existing;   // 新建时用默认值
//   if (ShowBreakpointDefinitionDialog(pane.hwnd, definition, options)) RequestSave(definition);
// 入参：owner 所属窗口（对话框期间禁用其顶层窗口）；definition 进入时为初始值；options 标题与说明。
// 出参：definition 确认后写回校验通过的定义（保留原定义编号、修订和同模块的映像散列/PDB 信息）。
// 返回：true 表示用户点了“保存定义”且内容有效；取消或关闭返回 false，definition 不变。
// 说明：只编辑草稿，不读写项目文件；保存由调用方在后台完成。
bool ShowBreakpointDefinitionDialog(HWND owner, Ksword::BehaviorAnalysis::BreakpointDefinition& definition,
    const BreakpointDefinitionDialogOptions& options);

} // namespace Ksword::Features::BehaviorAnalysis
