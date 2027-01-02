#pragma once

// ============================================================
// BehaviorReportFiles.h
// 作用：报告里的文件部分：
// - CollectReportFiles：整理落地文件（哈希、类型、PE 静态信息），并把哈希加入 IOC；
// - MarkExecutedFiles：标出运行过的落地文件；
// - ReportIndicators：把值得分享的 IOC 整理成统一格式，供 CSV 与 STIX 2.1 下载。
// 线程：只在报告的后台线程调用；不访问界面、不调用翻译。
// ============================================================

#include "BehaviorReportExport.h"
#include "BehaviorReportIoc.h"
#include "BehaviorReportModel.h"
#include "../../../shared/evidence/StixExport.h"

#include <QByteArray>

#include <vector>

namespace ks::behavior_analysis::report
{
    // CollectReportFiles：读取并分析落地文件，写入 data.droppedFiles；必须在进程树生成之后调用。
    // 返回：false 表示用户取消。采样没有落地文件时直接返回 true。
    bool CollectReportFiles(const ReportRequest& request, const SegmentSnapshot& snapshot, const CancelCheck& isCanceled,
        ReportIocCollector& collector, ReportData& data);

    // MarkExecutedFiles：与进程树对照，标出运行过的落地文件；必须在 RefineReportPaths 之后调用，那时设备路径才能换成盘符。
    void MarkExecutedFiles(ReportData& data);

    // ReportIndicators：公网地址、域名、网址、文件哈希、自启动注册表项与互斥体，按报告里的顺序排列。
    std::vector<Ksword::Evidence::Stix::Indicator> ReportIndicators(const ReportData& data);

    // ReportIocCsv：IOC 的 CSV 内容。
    QByteArray ReportIocCsv(const ReportData& data);

    // ReportStixBundle：IOC 与 ATT&CK 技术的 STIX 2.1 内容。
    QByteArray ReportStixBundle(const ReportData& data);
}
