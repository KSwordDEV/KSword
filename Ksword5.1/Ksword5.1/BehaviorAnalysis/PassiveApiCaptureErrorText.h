#pragma once

// ============================================================
// PassiveApiCaptureErrorText.h
// 作用：把采样控制器回执里的内部诊断串（阶段名、函数名、项目错误名、Win32 码、
//       共享采集代码写出的英文错误）翻成用户能看懂的“发生了什么。怎么办。”，
//       认不出的原文与错误码放在末尾括号里，便于反馈。
// 调用方式：开始面板状态行、失败提示框和会话详情共用 DescribeCaptureError，保证同一错误各处说法一致；
//           逐条列出采集错误的详情页用 DescribeCaptureDiagnostic。
// 后端字符串本身不改（它们也写进存档和 CLI 输出），只在主程序显示时对照翻译。
// ============================================================

#include <QString>

namespace ks::behavior_analysis
{
    // DescribeCaptureError 作用：返回当前语言的错误说明。
    // 入参 raw：PassiveApiCaptureReceipt::error 等原始诊断（可能是用“ · ”连起来的几段）；
    // 返回：空输入返回空串，其它为“发生了什么。怎么办。（阶段名 · 错误码 · 认不出的原文）”。
    QString DescribeCaptureError(const QString& raw);

    // DescribeCaptureDiagnostic 作用：只翻译共享采集代码写出的英文错误（一条或用“ · ”连起来的几条），
    // 不按阶段归类、不补默认建议。入参 raw：一条采集错误原文；
    // 返回：认出时为中文说明加末尾括号里的参数，认不出时原样返回，空输入返回空串。
    QString DescribeCaptureDiagnostic(const QString& raw);
}
