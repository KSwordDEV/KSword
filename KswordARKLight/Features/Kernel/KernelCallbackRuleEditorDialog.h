#pragma once

#include "../../Core/Win32Lean.h"

#include <cstdint>
#include <string>

namespace Ksword::Features::Kernel {

// CallbackRuleEditorValues 是规则编辑对话框读写的字段。
// 输入为规则当前值；用户保存后写回新值，文字与规则列表、配置文件使用同一套写法。
struct CallbackRuleEditorValues {
    int typeIndex = 0;                 // 回调类型页签序号，0 到 5；对话框只读取，不修改。
    std::wstring action;               // 动作：记录、允许、拒绝、询问用户、降权拦截。
    std::wstring matchMode;            // 匹配模式：通配、精确、前缀、正则。
    std::wstring initiatorPattern;     // 发起程序匹配。
    std::wstring targetPattern;        // 目标程序匹配。
    std::uint32_t timeoutMs = 5000;    // 询问用户的等待时间，单位毫秒。
    std::wstring timeoutDefault;       // 询问超时后的决策：允许、拒绝。
};

// ShowCallbackRuleEditor 打开模态的规则编辑对话框。
// 输入为所属页面、窗口标题、规则说明文字和当前字段值；
// 用户点击“保存规则”且校验通过时写回 values 并返回 true，取消或关闭时返回 false 且不修改 values。
// 调用方需要在返回后确认页面窗口仍然存在，因为主窗口可能在对话框打开期间被关闭。
bool ShowCallbackRuleEditor(
    HWND parent,
    const std::wstring& title,
    const std::wstring& ruleSummary,
    CallbackRuleEditorValues& values);

} // namespace Ksword::Features::Kernel
