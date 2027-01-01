#pragma once

#include "../../Core/Win32Lean.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/NativeBoundApiCapture.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectApiCheckpoint.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/CooperativeApiCapture.h"
#include <string>

namespace Ksword::Features::BehaviorAnalysis {

// 供原页面字段调用的纯值准备：输入十进制草稿与worker公布的原目标，不访问进程/项目。
// 成功输出confirmed=false请求，失败保留out；reason返回用户可读错误。
bool PrepareLightNativeSessionApi(const std::wstring& pid, const std::wstring& creation,
    const std::wstring& duration, const Ksword::BehaviorAnalysis::NativeBoundApiTarget& nativeTarget,
    Ksword::BehaviorAnalysis::NativeBoundApiRequest& out, std::wstring& reason);

// 输入原页三个EDIT（PID、启动时间原值、毫秒）和调试目标，校验后显示确认框。
// 返回true才允许后台派发API采集；取消时返回false且reason为空。保留给仍在用手填输入的页面。
bool CollectLightNativeSessionApi(HWND parent, HWND pid, HWND creation, HWND duration,
    const Ksword::BehaviorAnalysis::NativeBoundApiTarget& nativeTarget,
    Ksword::BehaviorAnalysis::NativeBoundApiRequest& out, std::wstring& reason);

// CollectLightNativeSessionApiFromPicker 用选进程控件和“时长（秒）”输入框准备一次 API 采集，并显示“注入 Agent 并采集”确认框。
// 调用方式：CollectLightNativeSessionApiFromPicker(page.hwnd, page.apiPicker, page.apiDuration, target, projectDir, request, reason)；
// 入参：parent 确认框所属窗口；processPicker 由 Ui::CreateProcessPicker 创建；durationSeconds 时长输入框（十进制秒，0 表示一直记录）；
//       nativeTarget 当前调试目标；projectDirectory 记录写入的项目（只用于确认框说明）。
// 出参：out 确认后的请求；reason 失败原因（中文），用户取消时为空。返回 true 表示已确认。
bool CollectLightNativeSessionApiFromPicker(HWND parent, HWND processPicker, HWND durationSeconds,
    const Ksword::BehaviorAnalysis::NativeBoundApiTarget& nativeTarget, const std::wstring& projectDirectory,
    Ksword::BehaviorAnalysis::NativeBoundApiRequest& out, std::wstring& reason);

// 输入原worker不可变回执，返回原详情文档追加文本；不读取归档文件或当前UI条件。
std::wstring FormatLightNativeSessionApi(const Ksword::BehaviorAnalysis::NativeBoundApiResult& result);

// 输入原worker当前在途启动值，返回原详情正文；完整回执继续使用上面的独立格式化入口。
std::wstring FormatLightNativeSessionApiProgress(const Ksword::BehaviorAnalysis::NativeBoundApiProgress& progress);

// 输入同一writer发布的checkpoint与规则纯值，返回共用详情文本；不重新匹配或推断规则。
std::wstring FormatLightNativeSessionApiCheckpoint(const Ksword::BehaviorAnalysis::ProjectApiCheckpoint& checkpoint,
    const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt& rules);

// LightCaptureErrorText 把共享采集代码写进 capture.errors 的英文错误换成界面用的中文说明。
// 调用方式：text += L"采集错误：" + LightCaptureErrorText(capture.errors.front());
// 入参 raw：一条英文错误原文，例如“open capture target 1234; error=5”。
// 返回：认出时写“发生了什么。怎么办。（PID 1234 · 错误 5）”，参数放在末尾括号；
//       认不出时写“监控过程中出错（原文）”；原文为空白时返回空串。不访问进程或文件。
std::wstring LightCaptureErrorText(const std::wstring& raw);

} // namespace Ksword::Features::BehaviorAnalysis
