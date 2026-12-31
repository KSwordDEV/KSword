#pragma once

#include "LightDataWatchSession.h"
#include "../../Ui/FieldListView.h"

#include <cstdint>
#include <string>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis {

// 断点页（DataWatchPage）的结果呈现：只把监控会话发布的快照转换成文字和字段，
// 不读控件、不提交请求，也不查询目标进程。

// DataWatchStateText 返回会话状态的一句结论，例如“已停在函数入口”。
// 调用方式：DataWatchStateText(page.shown)；入参 status：会话快照；返回状态文字。
std::wstring DataWatchStateText(const LightDataWatchSnapshot& status);

// DataWatchImageSiteText 返回本次请求的位置说明：“模块内偏移 0x1234”“导出函数 CreateFileW”“程序入口点”。
// 入参 request：本次启动冻结的请求；返回位置文字。
std::wstring DataWatchImageSiteText(const LightDataWatchRequest& request);

// DataWatchProcessText 返回进程身份：“PID 1234 · 启动于 2026-01-01 12:00:00”；pid 为 0 时返回“尚未接入进程”。
std::wstring DataWatchProcessText(std::uint32_t pid, std::uint64_t creation);

// DataWatchRegisters 是停下位置的三个常用寄存器（同一命中线程的冻结值）。
struct DataWatchRegisters {
    std::uint64_t rip = 0; // 指令地址。
    std::uint64_t rsp = 0; // 栈顶。
    std::uint64_t rax = 0; // 返回值寄存器。
};

// DataWatchStopRegisters 取当前停下位置的寄存器。
// 调用方式：DataWatchRegisters r; if (DataWatchStopRegisters(page.shown, r)) …；
// 入参 result：会话快照；出参 registers；返回 false 表示没有当前停下位置或没取到同一线程的寄存器。
bool DataWatchStopRegisters(const LightDataWatchSnapshot& result, DataWatchRegisters& registers);

// BuildDataWatchRecordText 生成独立监视会话的完整记录正文；“完整记录”页签、复制和导出用同一份。
// 入参 result：会话快照；返回多行文本（\r\n 分隔），不含页面上的输入错误。
std::wstring BuildDataWatchRecordText(const LightDataWatchSnapshot& result);

// BuildDataWatchSummaryGroups 生成“概要”页签的字段：结论在前，内部编号放进默认折叠的“技术信息”组。
// 入参 result：会话快照；lastMessage：最近一次操作的结果或错误（可空）；返回字段分组。
std::vector<Ui::FieldGroup> BuildDataWatchSummaryGroups(const LightDataWatchSnapshot& result, const std::wstring& lastMessage);

// DataWatchCaptureMemberText 返回当前采样成员的身份：“PID 1234 · 启动于 …”。
std::wstring DataWatchCaptureMemberText(const ks::cli::behavior_analysis::control::ExecutionGroupSessionEntry& entry);
// DataWatchCaptureTechnicalText 返回采样成员的内部编号（采样、会话、代次、后端），只用于完整记录和技术信息。
std::wstring DataWatchCaptureTechnicalText(const ks::cli::behavior_analysis::control::ExecutionGroupSessionEntry& entry);
// DataWatchCaptureStopText 返回成员停下位置的内部编号（停止组、修订、事件、停点），每行以 \r\n 开头。
std::wstring DataWatchCaptureStopText(const ks::cli::behavior_analysis::control::NativeControlResult& control);
// DataWatchCaptureStepText 返回一次单步的结果说明，每行以 \r\n 开头；地址一律十六进制。
std::wstring DataWatchCaptureStepText(const ks::cli::behavior_analysis::control::NativeStepReceipt& step);
// DataWatchCaptureActionText 返回采样成员控制动作的中文名称。
const wchar_t* DataWatchCaptureActionText(Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionAction action);

} // namespace Ksword::Features::BehaviorAnalysis
