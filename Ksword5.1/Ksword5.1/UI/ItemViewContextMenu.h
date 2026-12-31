#pragma once

// ============================================================
// ItemViewContextMenu.h
// 作用：
// - 在表格或树的当前行打开该视图原有的右键菜单（与按菜单键相同的键盘方式）；
// - 无鼠标模式的菜单键（MouselessNavigation）与右侧详情面板的“更多操作”按钮共用这一实现。
// 为什么发键盘原因的菜单事件而不是直接发 customContextMenuRequested：
// - 应用级表格过滤器只认 QEvent::ContextMenu，据此登记来源、在菜单显示时补上复制项并开启刷新屏障；
//   直接发信号会绕开这三件事。键盘原因时过滤器把当前格当作右键单元格。
// ============================================================

class QAbstractItemView;

namespace ks::ui
{
    // OpenItemViewContextMenuAtCurrent 作用：向视图的视口发送一次键盘原因的右键菜单事件，打开该页原有菜单。
    // - 有当前行：先滚动到当前格并在它的中心发送；当前列被隐藏（格子没有可见矩形）时退到同一行第一个可见列；
    // - 没有当前行：在 (-1, -1) 发送，页面按空白处处理（不会挑一个任意行）。
    // 入参 view：目标表格或树，可为空。返回：view 为空时 false；其余情况 true（含滚动途中视图被销毁）。
    // 调用方式：只在 GUI 线程调用；调用期间页面菜单以模态方式运行，返回后调用方不要假定 view 仍然存活。
    bool OpenItemViewContextMenuAtCurrent(QAbstractItemView* view);

    // ItemViewOffersContextMenu 作用：判断对视图发右键菜单事件时是否一定会出现菜单（用于决定要不要显示“更多操作”）。
    // - CustomContextMenu：页面接了 customContextMenuRequested，算有菜单；
    // - ActionsContextMenu：视图挂了动作才算有菜单；
    // - DefaultContextMenu：只有表格算有菜单（应用级表格过滤器会弹出带复制项的通用菜单），树等其它视图没有默认菜单；
    // - NoContextMenu / PreventContextMenu：没有菜单。
    // 入参 view：目标表格或树，可为空。返回：true 表示会出现菜单；view 为空时 false。
    // 调用方式：只在 GUI 线程调用；只读查询，不改视图状态。
    bool ItemViewOffersContextMenu(const QAbstractItemView* view);
}
