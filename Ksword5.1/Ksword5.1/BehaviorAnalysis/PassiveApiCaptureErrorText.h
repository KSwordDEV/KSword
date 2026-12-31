#pragma once

// ============================================================
// PassiveApiCaptureErrorText.h
// 作用：把采样控制器回执里的内部诊断串（阶段名、函数名、项目错误名、Win32 码）
//       翻成用户能看懂的“发生了什么。怎么办。”，原始诊断放在末尾括号里，便于反馈。
// 调用方式：开始面板状态行、失败提示框和会话详情共用，保证同一错误各处说法一致。
// ============================================================

#include <QString>

namespace ks::behavior_analysis
{
    // DescribeCaptureError 作用：返回当前语言的错误说明。
    // 入参 raw：PassiveApiCaptureReceipt::error 等原始诊断；返回：空输入返回空串，其它为完整说明。
    QString DescribeCaptureError(const QString& raw);
}
