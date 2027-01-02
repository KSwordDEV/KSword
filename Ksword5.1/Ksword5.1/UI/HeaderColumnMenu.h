#pragma once

// ============================================================
// HeaderColumnMenu.h
// 作用：给表格装上“右键表头逐列勾选显示/隐藏”的菜单。
// 用途：列表页把大部分行都相同的列（检测来源、状态、补充说明）默认隐藏、放进右侧详情后，
//       用户仍能从表头右键把需要的列勾回来。
// 调用方式：列创建之后调用一次 ks::ui::InstallHeaderColumnMenu(table)。
// 规则：
// - 表头已经是 CustomContextMenu（页面自己的表头菜单）时什么都不做，保留页面原有菜单；
// - 菜单按当前列的显示顺序列出全部列，至少保留一列可见；
// - 菜单显式使用不透明背景与各状态文字色（KswordTheme::ContextMenuStyle）。
// 线程：只在 GUI 线程调用。
// ============================================================

class QTableView;

namespace ks::ui
{
    // InstallHeaderColumnMenu：
    // - 作用：在 table 的水平表头上安装逐列显隐菜单；
    // - 传入 table：目标表格，为空时什么都不做；
    // - 传出：无。重复调用不会重复安装。
    void InstallHeaderColumnMenu(QTableView* table);
}
