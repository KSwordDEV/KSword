#pragma once

// 行为分析项目打开/新建失败的用户文案映射。
// 输入是 ProjectReplay 返回的内部诊断串（形如 "notFound/replayManifest"）和 Win32 错误码，
// 输出“发生了什么 + 用户能做什么”，内部码只放在末尾括号里，供项目页和监控页共用。

#include <cstdint>
#include <string>
#include <string_view>

namespace Ksword::Features::BehaviorAnalysis {

// 项目失败的三段描述。
struct ProjectFailureDescription {
    std::wstring summary;   // 发生了什么，例如“找不到项目文件”。
    std::wstring advice;    // 用户能做什么，例如“确认文件夹仍然存在，或重新选择项目”。
    std::wstring technical; // 原始内部码与 Win32 错误码，例如“notFound/replayManifest，错误 2”。
    bool canRetry = true;   // true：同一路径重试可能成功（占用、权限、正在写入）；false：应重新选择。
};

// 把项目诊断映射为用户文案。
// 调用：DescribeProjectFailure(catalog.diagnostic, catalog.systemError, creating)。
// 入参 diagnostic：ProjectReplay 的 ASCII 诊断串；systemError：Win32 错误码（0 表示没有）；
//      creating：true 表示新建项目失败，false 表示打开/读取项目失败。
// 返回：三段描述；diagnostic 为空时 summary 为空。
ProjectFailureDescription DescribeProjectFailure(std::string_view diagnostic, std::uint32_t systemError, bool creating);

// 拼成一行：“summary：advice（technical）”。
// 调用：FormatProjectFailure(DescribeProjectFailure(...))。
// 入参 description：DescribeProjectFailure 的结果。
// 返回：可直接放进消息条或状态行的一行文字。
std::wstring FormatProjectFailure(const ProjectFailureDescription& description);

} // namespace Ksword::Features::BehaviorAnalysis
