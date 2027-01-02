#pragma once

// ============================================================
// BehaviorReportPackets.h
// 作用：把采样里保存的网络报文并入报告：
// - CollectReportPackets：解码全部报文，用规则库求值，把命中、域名与网址加入报告；
// - MergePacketNames：网络清单生成之后，把报文里的域名解析、TLS 服务器名和 HTTP 主机补到对端与域名清单；
// - SaveReportCapture：把全部 IP 报文写成 pcapng 文件，和报告放在一起，可以用 Wireshark 打开。
// 线程：只在报告的后台线程调用；不访问界面、不调用翻译。
// ============================================================

#include "BehaviorReportExport.h"
#include "BehaviorReportIoc.h"
#include "BehaviorReportModel.h"

#include <QSaveFile>

namespace ks::behavior_analysis::report
{
    // CollectReportPackets：解码网络报文并写入 data.packets，命中追加到 data.hits。
    // 入参 request：导出请求；snapshot：已核验的快照，提供进程映像与规则状态；collector：IOC 聚合器。
    // 返回：false 表示用户取消。采样没有网络报文时直接返回 true。
    bool CollectReportPackets(const ReportRequest& request, const SegmentSnapshot& snapshot, const CancelCheck& isCanceled,
        ReportIocCollector& collector, ReportData& data);

    // MergePacketNames：把报文里的名字并入 data.network；必须在 ReportIocCollector::finish 之后调用。
    void MergePacketNames(ReportData& data);

    // ReportCaptureResult：写抓包文件的结果。
    struct ReportCaptureResult
    {
        quint64 packets = 0;   // 写出的报文数，0 表示没有可写的内容。
        bool failed = false;   // 读取或写入失败，文件没有保存。
        bool canceled = false; // 用户取消。
    };

    // SaveReportCapture：把全部 IP 报文写进 file（已经打开、尚未提交）。由调用方决定提交还是放弃。
    ReportCaptureResult SaveReportCapture(const ReportRequest& request, QSaveFile& file, const CancelCheck& isCanceled);
}
