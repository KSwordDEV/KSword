#pragma once

// ============================================================
// BehaviorInputFormat.h
// 作用：
// 1) 行为分析断点页共用的输入解析与人话呈现：地址/RVA 默认十六进制、输入旁的解析回显；
// 2) 进程实例统一写成“进程名 (PID n) · 启动于 本地时间”，FILETIME 原值只留给技术信息；
// 3) 原生诊断阶段码、API 采集启动阶段、原生步进状态翻译成中文短语。
// 调用方式：直接调用下列自由函数；全部函数只做字符串处理，除 SameInstanceProcessName 外不访问系统。
// ============================================================

#include <QString>
#include <cstdint>
#include <optional>

namespace ks::winapi_monitor
{
    enum class CaptureStartupStage; // API 采集启动阶段（定义见 shared/ApiMonitorCapture.h）。
}

namespace ks::cli::behavior_analysis::control
{
    enum class NativeStepState; // 原生步进状态（定义见 KswordCLI/.../Control/NativeStep.h）。
}

namespace Ksword::BehaviorAnalysis
{
    enum class ProjectError; // 项目存储错误（定义见 KswordCLI/.../Project/ProjectDocument.h）。
    struct ProjectResult; // 项目存储回执：错误、Win32 码与阶段名。
}

namespace ks::behavior_analysis
{
    // ProjectErrorText：
    // - 作用：项目存储错误 → “发生了什么。怎么办”的中文源文；
    // - 入参 error：存储层返回的错误枚举；
    // - 返回：中文源文，None 返回“成功”。
    QString ProjectErrorText(Ksword::BehaviorAnalysis::ProjectError error);

    // ProjectFailureText：
    // - 作用：在 ProjectErrorText 后追加原始阶段名与 Win32 码（放在末尾括号里）；
    // - 入参 result：存储层回执；
    // - 返回：已翻译、可直接显示的完整提示；成功时返回“成功”。
    QString ProjectFailureText(const Ksword::BehaviorAnalysis::ProjectResult& result);

    // ParseHexAddressText：
    // - 作用：把地址或 RVA 输入解释成数值；默认按十六进制解析，可带 0x/0X 前缀；
    // - 入参 text：输入框原文，首尾空白会被忽略；
    // - 返回：成功返回数值（允许 0，由调用方决定是否接受）；空串、非十六进制字符或超过 64 位返回空。
    std::optional<std::uint64_t> ParseHexAddressText(const QString& text);

    // HexAddressEchoText：
    // - 作用：生成输入框旁的解析回显，让用户确认输入被理解成哪个数；
    // - 入参 text：输入框原文；
    // - 返回：空输入返回空串；可解析时返回“= 0x…”；无法解析时返回“无法识别的十六进制数”。
    QString HexAddressEchoText(const QString& text);

    // FormatProcessStartTime：
    // - 作用：把进程创建时间（FILETIME，100ns）转换成本地时间文本；
    // - 入参 creationFileTime：FILETIME 原值；
    // - 返回："yyyy-MM-dd HH:mm:ss"；0 或早于 1970 年时返回“未知”。
    QString FormatProcessStartTime(std::uint64_t creationFileTime);

    // FormatProcessInstance：
    // - 作用：统一的进程身份文本“进程名 (PID n) · 启动于 时间”；
    // - 入参 pid / creationFileTime：进程编号与创建时间；name：进程名，空串时省略名称；
    // - 返回：可直接显示的文本；pid 为 0 时返回“未选择进程”。
    QString FormatProcessInstance(std::uint32_t pid, std::uint64_t creationFileTime, const QString& name = QString());

    // SameInstanceProcessName：
    // - 作用：现场读取 PID 当前实例的创建时间，与给定值一致时返回其进程名，用于补全显示；
    // - 入参 pid / creationFileTime：要核对的进程实例；
    // - 返回：进程名；进程已退出、PID 被复用或无权读取时返回空串。只读查询，不打开调试会话。
    QString SameInstanceProcessName(std::uint32_t pid, std::uint64_t creationFileTime);

    // NativeFailureText：
    // - 作用：把原生控制返回的诊断阶段码翻译成“发生了什么。怎么办”，原始码放在末尾括号；
    // - 入参 stage：诊断阶段码（可为空指针）；win32Error：Win32 错误码，0 表示无；
    // - 返回：完整的一句错误提示。
    QString NativeFailureText(const char* stage, std::uint32_t win32Error);

    // CaptureStartupStageText：
    // - 作用：API 采集启动阶段 → 中文短语（如“正在注入采集组件”）；
    // - 入参 stage：采集线程发布的最后阶段；
    // - 返回：中文源文，经 sourceText 翻译后可直接显示。
    QString CaptureStartupStageText(ks::winapi_monitor::CaptureStartupStage stage);

    // NativeStepStateText：
    // - 作用：原生步进状态 → 中文短词（运行中、已完成、已取消……）；
    // - 入参 state：步进回执中的状态；
    // - 返回：中文源文，经 sourceText 翻译后可直接显示。
    QString NativeStepStateText(ks::cli::behavior_analysis::control::NativeStepState state);
}
