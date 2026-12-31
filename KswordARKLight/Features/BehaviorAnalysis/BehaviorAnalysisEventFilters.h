#pragma once

// “监控与事件”页的筛选区（lg1-28）：类别栏、共享筛选框（Ui::CreateFilterBar）、API/ETW/流量三个来源开关
// 与“监控筛选…”入口。筛选只影响显示，不改变采集、归档或规则求值。

#include "BehaviorAnalysisPageCore.h"

#include <vector>

namespace Ksword::Features::BehaviorAnalysis::AnalysisPage {

// CreateEventFilterControls 创建筛选区控件并登记悬停释义；来源开关默认全部勾选。
// 调用：CreateControls 中、page.tooltip 创建之后、键盘遍历子类登记之前调用一次。
// 返回：全部控件创建成功为 true。
bool CreateEventFilterControls(Page& page);

// LayoutEventFilters 摆放筛选区：第一行类别栏，第二行筛选框 + 来源开关（窄窗时来源换到第三行）。
// 入参 left/right：可用的左右边界（页面客户区坐标）；top：第一行顶部。返回：筛选区占用的总高度（含与下方的间距）。
int LayoutEventFilters(Page& page, int left, int top, int right);

// ApplyFilter 按筛选框文字（可切换正则）、来源开关、类别、时间范围与三路监控筛选重新计算可见事件，
// 并刷新事件表、时间线与状态。调用：筛选条件或显示数据变化后调用。
void ApplyFilter(Page& page);

// UpdateEventFilterAvailability 按当前数据启用或灰显类别栏与来源开关（灰显原因同时登记）。
// 调用：发布新的事件数据后调用。
void UpdateEventFilterAvailability(Page& page);

// SaveEventFilterDraft 把筛选框文字存进当前视图（监控设置 / 查看采样）各自的草稿。
// 调用：切换视图前调用。
void SaveEventFilterDraft(Page& page);

// LoadEventFilterDraft 把新视图的草稿写回筛选框，不触发重新筛选通知（调用方随后自己刷新结果）。
// 调用：切换视图后调用。
void LoadEventFilterDraft(Page& page);

// FocusEventFilter 把键盘焦点交给筛选框的输入框。调用：当前焦点控件即将隐藏或灰显时。
void FocusEventFilter(const Page& page);

// HandleEventFilterCommand 处理筛选区的 WM_COMMAND（筛选文字变化、来源开关、“监控筛选…”）。
// 入参 wp：WM_COMMAND 的 WPARAM。返回：属于筛选区的命令为 true（调用方直接返回 0）。
bool HandleEventFilterCommand(Page& page, WPARAM wp);

// EventFilterTabStops 返回筛选区参与页面 Tab 遍历的控件（按显示顺序，含筛选框内部的输入框和按钮）。
std::vector<HWND> EventFilterTabStops(const Page& page);

} // namespace Ksword::Features::BehaviorAnalysis::AnalysisPage
