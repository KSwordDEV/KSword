#pragma once

#include <QString>
#include <QVector>

// ============================================================
// CaptureEndState.h
// 作用：“行为分析 › 监控与事件”结束监控时的显示状态。
// 1) CaptureEndPhase：结束所处的阶段（正在结束、收尾待重试、正在重试收尾）；
// 2) CaptureCleanupItem：一条没完成的收尾项（类别 + 用户能懂的说明，错误码在末尾括号里）；
// 3) DescribeCaptureCleanupJson：把采集后端已发布的收尾说明 JSON 翻成收尾项列表。
// 调用方式：PassiveApiCapturePane 计算阶段与收尾项，OfflineSegmentOverview 的按钮、进度行、
//          收尾说明区与空态共用同一份结果。本文件只做纯值转换，不访问后台、不查询现场。
// ============================================================

namespace ks::behavior_analysis
{
    // 结束监控所处的阶段；运行屏的进度行、收尾说明区和“结束监控”按钮共用同一判定。
    enum class CaptureEndPhase
    {
        None,            // 没有在结束：监控进行中、已经结束，或从没开始。
        Stopping,        // 已请求结束或监控自行结束，采集还在停止、等待目标归还或写入记录。
        CleanupPending,  // 监控已停止，还有收尾没完成，等待用户点“重试收尾”。
        CleanupRetrying  // 正在重试收尾。
    };

    // 一条没完成的收尾项；运行屏逐行显示“类别：说明”，会话详情按“类别 → 说明”列字段。
    struct CaptureCleanupItem
    {
        QString category; // 已翻译的类别名，例如“API 采集”“交接模块”。
        QString detail;   // 已翻译的说明；有错误码时放在末尾括号里。

        bool operator==(const CaptureCleanupItem&) const = default;
    };

    // DescribeCaptureCleanupJson 作用：读取采集后端发布的收尾说明（API 采集、ETW、网络记录、交接模块等），
    //                             返回其中没完成的项。
    // 调用方式：PassiveApiCapturePane 在收尾待重试时按回执文本调用，结果可按文本缓存。
    // 传入：cleanupJson 为回执中的收尾说明原文（JSON 对象文本）。
    // 传出：没完成的收尾项；文本为空、无法解析或全部完成时返回空列表。
    QVector<CaptureCleanupItem> DescribeCaptureCleanupJson(const QString& cleanupJson);

    // CaptureCleanupItemLine 作用：把一条收尾项拼成运行屏显示的一行“类别：说明”。
    // 传入：item 为收尾项；传出：已翻译的一行文字。
    QString CaptureCleanupItemLine(const CaptureCleanupItem& item);

    // AppendCaptureErrorCode 作用：有错误码时在说明末尾追加“（错误 N）”。
    // 传入：text 为已翻译的说明；error 为 Win32 错误码，0 表示没有。
    // 传出：拼好的说明文字。
    QString AppendCaptureErrorCode(const QString& text, quint64 error);
}
