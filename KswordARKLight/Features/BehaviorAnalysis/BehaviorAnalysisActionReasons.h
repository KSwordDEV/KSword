#pragma once

// “监控与事件”页灰显按钮的原因提示（lg1-25）。
// 灰显的按钮收不到鼠标消息，原因通过 DisabledButtonTips 登记在页面上（按按钮矩形显示），
// 与菜单灰显项用同一套短句；开始按钮的原因同时写进它旁边的参数区状态行。
// 原因只读取现有可用性条件（UpdateLiveControls / UpdateStatus / UpdateProjectControls 里的启用条件），不改变它们。
// 网络导出、断点草稿、视图入口与筛选区的原因由各自文件在设置可用性时同时登记。

#include "BehaviorAnalysisPageCore.h"

namespace Ksword::Features::BehaviorAnalysis::AnalysisPage {

// CreateActionReasons 创建灰显原因提示窗口与开始按钮旁的状态行。
// 调用：CreateControls 开头（其它控件登记原因之前）调用一次。返回：成功为 true。
bool CreateActionReasons(Page& page);

// RefreshActionReasons 按各按钮当前的可用性重新写入灰显原因（可用时撤下提示），并刷新开始按钮状态行。
// 调用：UpdateLiveControls、UpdateStatus、UpdateProjectControls 末尾调用；布局后调用以更新提示矩形。
void RefreshActionReasons(Page& page);

// RefreshActionReasonPlacement 只按控件新位置刷新提示矩形（Layout 末尾调用）。
void RefreshActionReasonPlacement(Page& page);

// DestroyActionReasons 销毁灰显原因提示窗口。调用：WM_DESTROY。
void DestroyActionReasons(Page& page);

} // namespace Ksword::Features::BehaviorAnalysis::AnalysisPage
