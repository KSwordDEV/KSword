#pragma once
#include "StoredEvidence.h"
#include "../../Ui/VirtualListView.h"

namespace Ksword::Features::BehaviorAnalysis {

// 菜单返回明确规则意图；复制在已冻结行上执行，函数/模块动作由原规则存储异步保存。
enum class MonitorEventAction { None, HideFunction, HideModule, RejectFunction, RejectModule,
    HideEtwProvider, HideEtwEvent, ExportNetworkPcap, ExportNetworkJsonLines, Details };
MonitorEventAction ShowMonitorEventMenu(HWND owner, POINT point, const EvidenceRecord& record,
    const Ui::VirtualListRow& row, int column, bool canEdit, bool canExportNetwork = false);

// 输入菜单打开前冻结的完整正文，创建只读详情；刷新和草稿编辑不能改写此窗口的数据归属。
bool ShowMonitorEventDetails(HWND owner, std::wstring title, std::wstring text);

} // namespace Ksword::Features::BehaviorAnalysis
