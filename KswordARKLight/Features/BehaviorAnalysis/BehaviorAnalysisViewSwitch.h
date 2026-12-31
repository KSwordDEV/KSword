#pragma once

// “监控与事件”页的两个固定文字视图入口（lg1-16）：“监控设置”与“查看采样”。
// 原先一个随状态改字的切换按钮拆成两个按下式按钮：文字不再变化，当前所在视图的按钮显示为按下（选中）。
// 点击当前视图的按钮不做任何事；切换仍走原来的 ToggleView / ReplayLiveApi。

#include "BehaviorAnalysisPageCore.h"

namespace Ksword::Features::BehaviorAnalysis::AnalysisPage {

// CreateViewSwitch 创建两个视图入口并登记悬停释义。调用：CreateControls 中、page.tooltip 创建之后。返回：成功为 true。
bool CreateViewSwitch(Page& page);

// SyncViewSwitch 按 page.liveView 更新两个入口的按下状态。调用：视图切换后。
void SyncViewSwitch(Page& page);

// EnableViewSwitch 启用或灰显两个入口（读取项目期间灰显），并登记灰显原因。
void EnableViewSwitch(Page& page, bool enabled);

// CurrentViewButton 返回当前视图对应的入口按钮（灰显控件需要交出焦点时使用）。
HWND CurrentViewButton(const Page& page);

// HandleViewSwitchCommand 处理两个入口的点击。返回：属于视图入口的命令为 true。
bool HandleViewSwitchCommand(Page& page, WPARAM wp);

} // namespace Ksword::Features::BehaviorAnalysis::AnalysisPage
