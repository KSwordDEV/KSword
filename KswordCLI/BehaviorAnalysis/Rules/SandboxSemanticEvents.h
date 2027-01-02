#pragma once

// ============================================================
// SandboxSemanticEvents.h
// 作用：把一条已核验记录（API 调用或 ETW 事件）按它的实际含义换成规则库使用的事件类型：
//   process.start / registry.set / registry.create / registry.delete / file.created / file.modified /
//   file.deleted / file.renamed / http.request / dns.query / network.tcp / service.created /
//   process.remote_thread / process.write_memory。
// 背景：沙箱规则库大部分规则按这些类型声明，而 API 记录只发布 api.call、ETW 记录只发布 *.etw，
//       没有这一步，进程启动、自启动、落地文件、外联类规则永远轮不到求值。
// 约束：
// - 只用同一条记录里已经采到的字段，只对成功的调用生成事件，不跨记录拼接、不查询现场；
// - 缺少的字段保持“未采集”，由规则引擎按三值逻辑处理，不补造；
// - 外部采集器专用的噪声标记字段写成“明确不存在”，排除条件才能得出结论。
// ============================================================

#include "SandboxEventProjection.h"

#include <string>
#include <string_view>
#include <vector>

namespace Ksword::BehaviorAnalysis::Rules {

// kSandboxSemanticSource：语义事件的来源标识，命中依据里用它区分直接记录与换算出的事件。
inline constexpr char kSandboxSemanticSource[] = "ksword-semantic-v1";

// SandboxCreatedImage：一次进程创建请求实际启动的映像。
struct SandboxCreatedImage {
    std::string path; // 完整路径；请求只给了文件名时为空。
    std::string name; // 映像文件名；无法唯一确定时为空。
};

// ResolveCreatedImage：按 CreateProcess 的规则确定启动的映像。
// 传入 application：lpApplicationName 原文，可空；commandLine：lpCommandLine 原文，可空。
// 传出：application 非空时直接采用；否则取命令行第一个词（带引号时取引号内全文）。
//       没加引号且路径可能含空格时有多种解释，返回空值，不猜测。
SandboxCreatedImage ResolveCreatedImage(std::string_view application, std::string_view commandLine);

// DeriveSandboxSemanticEvents：输入一条规则事件视图，输出由它换算出的语义事件（0 到 1 条）。
// 调用方式：规则引擎在原事件求值之后，对每条返回的事件再求值一次；event 只在调用期间借用。
std::vector<SandboxEventProjection> DeriveSandboxSemanticEvents(const SandboxRuleEvent& event);

} // namespace Ksword::BehaviorAnalysis::Rules
