#pragma once
#include "StoredEvidence.h"
#include "../../Ui/VirtualListView.h"

#include <cstdint>
#include <string>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis {

// 菜单返回需要页面继续处理的动作；复制与跳转在菜单内直接完成。
enum class MonitorEventAction { None, HideFunction, HideModule, RejectFunction, RejectModule,
    HideEtwProvider, HideEtwEvent, ExportNetworkPcap, ExportNetworkJsonLines, Details, ShowRule, Message };

// 事件里可以跳转的对象；由 CollectMonitorEventTargets 从已保存的记录里取，页面再补规则 ID。
struct MonitorEventAddress {
    std::wstring label;              // 地址用途，例如“写入起始地址”。
    std::uint64_t address = 0;       // 地址值。
    std::uint32_t processId = 0;     // 地址所属进程 PID；0 表示未知。
};
struct MonitorEventTargets {
    std::uint32_t processId = 0;            // 事件所属进程 PID；0 表示事件没有进程。
    std::uint64_t processCreation100ns = 0; // 进程启动时间（FILETIME）；0 表示没有记录。
    std::wstring processName;               // 事件里记录的进程名。
    std::wstring imagePath;                 // 进程映像路径；空表示没有记录。
    std::wstring filePath;                  // 事件涉及的文件路径（ETW 文件事件）。
    std::wstring registryKey;               // 事件涉及的注册表键（已换成 HKEY_… 写法）。
    std::wstring serviceName;               // 事件涉及的服务名。
    bool network = false;                   // 是否网络记录（可打开该进程的网络连接）。
    std::vector<MonitorEventAddress> addresses; // 事件里的内存地址（最多列出前几个）。
    std::vector<std::string> ruleIds;       // 命中的规则 ID（页面填写）。
};

// 菜单结果：动作 + 附带数据。
struct MonitorEventMenuResult {
    MonitorEventAction action = MonitorEventAction::None; // 需要页面处理的动作。
    std::string ruleId;                                   // ShowRule 时要定位的规则 ID。
    std::wstring message;                                 // Message 时要显示在消息条的一行结果。
    bool messageIsError = false;                          // message 是否失败结果。
};

// 从已保存的事件记录里取出可跳转的对象（进程、文件、注册表、服务、地址）。
// 调用：auto targets = CollectMonitorEventTargets(record)；只读，不查询当前系统。
// 入参 record：事件记录。返回：可跳转对象，取不到的项为空/0。
MonitorEventTargets CollectMonitorEventTargets(const EvidenceRecord& record);

// 显示事件表右键菜单。复制、跳转在菜单内完成；规则编辑、导出、详情、在规则页查看交回页面。
// 调用：ShowMonitorEventMenu(hwnd, screenPoint, record, row, column, canEdit, canExport, targets)。
// 入参 owner：页面窗口；point：屏幕坐标；record/row：右键所在行；column：右键所在列；
//      canEdit：筛选规则能否保存；canExportNetwork：网络记录能否导出；targets：可跳转对象。
// 返回：菜单结果。
MonitorEventMenuResult ShowMonitorEventMenu(HWND owner, POINT point, const EvidenceRecord& record,
    const Ui::VirtualListRow& row, int column, bool canEdit, bool canExportNetwork, const MonitorEventTargets& targets);

} // namespace Ksword::Features::BehaviorAnalysis
