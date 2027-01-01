#pragma once

// ============================================================
// BehaviorReportCollector.h
// 作用：后台读取一个采样并汇总成 ReportData（概要、目标、进程树、规则命中、时间线、IOC、行为汇总）。
// 线程：只能在后台线程调用（同步文件 I/O、逐段核验、ETW 解码、规则求值、文件哈希）；
//      不访问 QObject，不调用 LanguageManager。
// ============================================================

#include "BehaviorReportExport.h"
#include "BehaviorReportModel.h"

#include <functional>

namespace ks::behavior_analysis::report
{
    // ReportStage：后台阶段，供进度显示（阶段序号与 AsyncOperationToken::reportProgress 对应）。
    enum class ReportStage
    {
        ReadSample,      // 读取并核验采样（同时逐行汇总 IOC）。
        ReadEarlierHits, // 命中超过单次读取保留的条数时，继续读更早的命中。
        HashFiles,       // 对目标映像现算 SHA-256 与签名。
        Render,          // 生成 JSON 与 HTML。
        Write,           // 写入两份文件。
        Count            // 阶段数量，不是真实阶段。
    };

    // ReportProgress：进度回调（工作线程调用，不得访问 QObject）；rowsRead 为本阶段已核验条数或页数。
    using ReportProgress = std::function<void(ReportStage stage, quint64 rowsRead)>;

    // CollectBehaviorReport：后台读取并汇总一个采样。
    // - 取消时返回 data.canceled = true；采样完全读不出时返回 data.readFailed = true（coverage 里带原因）；
    // - 采样未结束、某条通道没读完等情况照常生成，并在 coverage 与 incomplete 里如实标出。
    ReportData CollectBehaviorReport(const ReportRequest& request, const CancelCheck& isCanceled,
        const ReportProgress& progress = {});
}
