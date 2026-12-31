#pragma once

#include "../../Core/Win32Lean.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/RuleVariableCatalog.h"
#include <string>

namespace Ksword::Features::BehaviorAnalysis {

// 创建基本单行条件框；WM_GETTEXT/WM_SETTEXT始终读写完整原文，多行草稿只在基本框中只读预览。
// parent/id沿原页面字段身份，context选择真实目录；返回控件HWND，失败返回空。
HWND CreateRuleConditionInput(HWND parent, int id, Ksword::BehaviorAnalysis::Rules::RuleVariableContext context);

// 展开一个多行草稿编辑窗，复用系统RichEdit与TextFindSupport；只有“保留草稿”才更新source。
// 基本/展开共用语法着色，颜色不代表条件验证通过；改动草稿仍遵守8192 UTF-8字节预算。
// 单次窗口只持一份目录和一个补全列表，不求值、不读取样本、不应用后台规则；取消返回false。
bool EditRuleConditionText(HWND owner, std::wstring& source, Ksword::BehaviorAnalysis::Rules::RuleVariableContext context,
    const std::wstring& correction = {});

} // namespace Ksword::Features::BehaviorAnalysis
