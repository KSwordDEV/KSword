#pragma once

// “监控与事件”页的详情区（lg1-27）：事件详情正文是共享字段视图 Ui::DetailFieldPane（搜索框 + “名称 / 值”字段），
// 接入 Light 共享的 Ui::DetailLayoutHost，位置跟随全局“详细信息位置”（右侧 / 下方折叠 / 独立窗口），
// 宿主的查找跳到字段搜索框，复制全部、导出输出全部字段。
// 同时负责选中网络记录的导出动作，以及从选中事件取地址给内存窗口预填（lg1-19）。

#include "BehaviorAnalysisPageCore.h"
#include "ArchivedMemoryPayloadWindow.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis::AnalysisPage {

// CreateEventDetails 创建详情正文、详情宿主的主区域占位窗口、网络导出按钮，并把正文交给共享详情宿主。
// 调用：CreateControls 中、page.tooltip 创建之后、键盘遍历子类登记之前调用一次。返回：成功为 true。
bool CreateEventDetails(Page& page);

// LayoutEventDetails 让详情宿主在 area 内分出详情区，返回留给事件表、时间线与关系图的主区域（页面客户区坐标）。
// 调用：Layout 计算出结果区后调用。宿主不存在时直接返回 area。
RECT LayoutEventDetails(Page& page, const RECT& area);

// UpdateDetails 按当前选择生成详情字段（事件 → 规则命中 → 原始内容 → 采样概况 → 技术信息）并写进详情字段视图；
// 同时刷新网络导出按钮的资格。调用：选择、发布或语言变化后调用。
void UpdateDetails(Page& page);

// ShowEventDetails 展开详情区（下方折叠时展开，独立窗口时显示）并把键盘焦点交给详情正文。
// 调用：双击、回车或菜单“查看详情”后调用。
void ShowEventDetails(Page& page);

// SetEventDetailsPageVisible 告诉详情宿主页面是否可见（只影响独立窗口方案的显隐）。
void SetEventDetailsPageVisible(Page& page, bool visible);

// DestroyEventDetails 先撤下共享详情宿主（归还正文、关闭独立窗口），再由页面销毁正文。调用：WM_DESTROY。
void DestroyEventDetails(Page& page);

// EventDetailTabStops 返回详情区参与页面 Tab 遍历的控件：详情宿主的按钮（展开/收起、查找、复制、导出），
// 最后是字段视图内部的搜索框、正则开关、清除按钮与字段列表。
std::vector<HWND> EventDetailTabStops(const Page& page);

// NetworkExportSample 返回当前详情对应的已发布采样（网络记录导出用）；目录草稿与实时行没有导出身份时为空。
std::optional<ProjectReplayRequest> NetworkExportSample(const Page& page);

// UpdateNetworkExportActions 按当前详情与后台槽状态启用或灰显“导出 PCAP / JSONL”，并登记灰显原因。
void UpdateNetworkExportActions(Page& page);

// ExportNetworkRecord 选择保存位置后在后台导出一条网络记录的全部已存字节（PCAP 或 JSONL）。
// 入参 sample：点击时冻结的采样；record：记录副本；pcap：true 导出 PCAP，false 导出 JSONL。
void ExportNetworkRecord(Page& page, ProjectReplayRequest sample, EvidenceRecord record, bool pcap);

// HandleEventDetailCommand 处理详情区按钮（网络导出）的 WM_COMMAND。返回：属于详情区的命令为 true。
bool HandleEventDetailCommand(Page& page, WPARAM wp);

// SelectedEventPayloadPrefill 从选中事件取出已知地址（能确定时连同长度），给内存载荷窗口预填。
// 优先“实际返回的内存区域”（分配/保护），其次“实际写入的区域”，再次详情里第一个已知地址（不带长度）。
// 返回：没有选中事件或事件没有地址时为空，调用方沿用不预填的旧入口。
std::optional<ArchivedMemoryPayloadPrefill> SelectedEventPayloadPrefill(const Page& page);

// EventAddress 是事件详情里属于某个进程的一个地址及其用途。
struct EventAddress {
    std::uint64_t address = 0; // 地址值。
    std::wstring label;        // 地址用途，例如“写入起始地址”。
};

// EventAddressForProcess 在 preferred 记录（通常是关系图节点对应的记录）和当前选中事件里，
// 找属于同一进程（PID 与启动时间都相同）的第一个已知地址，给现场内存导出窗口预填起始地址。
// 入参 pid/creation：导出目标进程的身份（启动时间为 0 时不预填）。返回：没有找到时为空。
std::optional<EventAddress> EventAddressForProcess(const Page& page, const EvidenceRecord* preferred,
    std::uint32_t pid, std::uint64_t creation);

} // namespace Ksword::Features::BehaviorAnalysis::AnalysisPage
