#pragma once

// “监控与事件”页的关系入口（lg1-29）：关系图（RelationshipCanvas）是唯一入口。
// 隐藏的关系树（ApiTransferCandidateTree）只作为画布的数据模型，拥有节点身份、选择与动作资格；
// 原先的“按类别浏览 / 类别中的事件”两个下拉框和“定位事件”按钮已删除。
// 键盘：Tab 聚焦画布，方向键/Home/End 选择节点，回车定位到对应事件，应用键或 Shift+F10 打开节点菜单。

#include "BehaviorAnalysisPageCore.h"

#include <optional>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis::AnalysisPage {

// BehaviorTreeState 是关系树里“命中的行为规则”分组在重建前的展开与选择状态。
struct BehaviorTreeState {
    bool expanded = true;                    // 分组是否展开。
    bool groupSelected = false;              // 分组节点本身是否被选中。
    std::optional<BehaviorTreeKey> selected; // 被选中的规则叶子。
};

// CreateRelationControls 创建关系树（隐藏的数据模型）、关系图画布及其缩放按钮、两个断点草稿动作，并登记悬停释义。
// 调用：CreateControls 中、page.tooltip 创建之后调用一次。返回：成功为 true。
bool CreateRelationControls(Page& page);

// CaptureBehaviorTreeState 记录重建前的分组展开与选择；换采样（sameScope=false）时不沿用旧节点身份。
BehaviorTreeState CaptureBehaviorTreeState(const Page& page, bool sameScope);

// ProjectBehaviorTree 把当前快照里真实带行为命中的记录追加到关系树的“命中的行为规则”分组。
// 入参 archive：历史采样（实时视图传空，改用实时预览的规则结果）；state：要恢复的展开与选择。
void ProjectBehaviorTree(Page& page, const Snapshot* archive, const BehaviorTreeState& state);

// SelectedBehaviorRecord 返回当前选中的规则叶子对应的事件记录（再次核对坐标与命中）；没有时为空。
const EvidenceRecord* SelectedBehaviorRecord(const Page& page);

// LocateTransferCandidate 按关系树当前选择更新详情；activate=true（回车、双击）时，窗口外记录会读取它所在的页。
void LocateTransferCandidate(Page& page, bool activate);

// RelationAreaVisible 判断关系图区域当前是否显示（有采样，或实时视图里有命中规则）。
bool RelationAreaVisible(const Page& page);

// LayoutRelationArea 在 area 内摆放关系图（有执行记录时上方再放两个断点草稿动作），并更新 page.graph。
// 入参 visible：RelationAreaVisible 的结果；不显示时隐藏画布与动作，焦点在画布里时交回筛选框。
void LayoutRelationArea(Page& page, const RECT& area, bool visible);

// UpdateRelationActions 按关系树当前选择启用或灰显“在此地址/范围设断点…”，并登记灰显原因。
void UpdateRelationActions(Page& page);

// HandleRelationCommand 处理关系图相关按钮（适应窗口、100%、两个断点草稿动作）的 WM_COMMAND。
// 返回：属于关系图的命令为 true。
bool HandleRelationCommand(Page& page, WPARAM wp);

// HandleRelationNotify 处理关系树的通知（选择变化、双击、回车）。
// 返回：需要窗口过程直接返回 0 时为 true；选择变化处理后仍返回 false，沿原路径继续。
bool HandleRelationNotify(Page& page, const NMHDR& notice, LPARAM lp);

// RelationTabStops 返回关系区参与页面 Tab 遍历的控件：两个断点草稿动作、画布缩放按钮、画布本身。
std::vector<HWND> RelationTabStops(const Page& page);

} // namespace Ksword::Features::BehaviorAnalysis::AnalysisPage
