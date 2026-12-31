#pragma once

// 采样读取状态与诊断的界面文案。
// 把读取器返回的内部诊断码（如 "corrupt/replayRawSequence"、"block.storedCrc"）和检查点状态
// 翻译成“发生了什么 + 能做什么”，内部码、段号与字节偏移只放在末尾括号或“技术信息”里。
// ProjectReplay.h 中声明的 CallbackReplayDetails、ReplayDiagnosticText、DescribeReplay*、DescribeNetworkReplay
// 也在本模块的 .cpp 里实现，读取与校验逻辑仍留在 ProjectReplay.cpp。

#include "ProjectReplay.h"

#include <cstdint>
#include <string>
#include <string_view>

namespace Ksword::Features::BehaviorAnalysis {

// 一条读取诊断的三段描述。
struct ReplayDiagnosticDescription {
    std::wstring summary;   // 发生了什么，例如“采样数据校验失败，可能已损坏”。
    std::wstring advice;    // 用户能做什么，例如“已确认的部分仍可查看”；可为空。
    std::wstring technical; // 内部诊断码、字节偏移与 Win32 错误码，例如“block.storedCrc，偏移 4096 字节”。
};

// DescribeReplayDiagnostic 把读取诊断映射成用户文案。
// 调用方式：DescribeReplayDiagnostic(evidence.diagnostic, evidence.failureOffset, evidence.systemError)。
// 入参：diagnostic 为读取器的 ASCII 诊断串（空串表示没有问题）；failureOffset 为出错位置（0 表示未知）；
//       systemError 为 Win32 错误码（0 表示没有）。
// 返回：三段描述；diagnostic 为空时三段都为空。
ReplayDiagnosticDescription DescribeReplayDiagnostic(std::string_view diagnostic, std::uint64_t failureOffset,
    std::uint32_t systemError);

// FormatReplayDiagnostic 把三段描述拼成一行：“summary：advice（technical）”。
// 调用方式：FormatReplayDiagnostic(DescribeReplayDiagnostic(...))；summary 为空时返回空串。
std::wstring FormatReplayDiagnostic(const ReplayDiagnosticDescription& description);

// ReplayDiagnosticTechnical 只返回某次读取诊断的技术信息（诊断码、偏移、Win32 码），没有诊断时返回空串。
// 调用方式：详情或技术信息段落里写 L"诊断：" + ReplayDiagnosticTechnical(evidence)。
std::wstring ReplayDiagnosticTechnical(const SegmentEvidence& evidence);

// ReplayTechnicalDetails 返回一次采样读取的完整技术信息（多行）：各来源已确认的段号、字节端点、
// 检查点状态、诊断码与网络段的来源、停止原因和丢失计数。状态行只显示结论，这些内容供详情的“技术信息”段落使用。
// 调用方式：text += L"\r\n\r\n技术信息\r\n" + ReplayTechnicalDetails(replay)；只读，不访问文件。
std::wstring ReplayTechnicalDetails(const ProjectReplayEvidence& evidence);

} // namespace Ksword::Features::BehaviorAnalysis
