#pragma once

// ============================================================
// BehaviorReportRowFacts.h
// 作用：从一条已投影的采样记录（SegmentRow）提取报告需要的语言无关事实：
// - 事件摘要（时间、进程、事件名、对象）；
// - 行为汇总用的类别与原操作键；
// - 是否进入时间线及去重键；
// - IOC 观察（文件、注册表、域名、IP、URL、进程、命令行、服务、模块）。
// 线程：读取工作线程内调用；不访问 QObject，不调用 LanguageManager。
// ============================================================

#include "BehaviorReportModel.h"

#include <QString>
#include <QtGlobal>

#include <vector>

namespace ks::behavior_analysis::report
{
    // ReportIocObservation：一条记录里的一项 IOC。
    struct ReportIocObservation
    {
        ReportIocKind kind = ReportIocKind::File; // 种类。
        QString value;                            // 原文（路径、键、地址等）。
        QString operation;                        // 操作键（API 分类、ETW 事件、tcp-outbound 等）。
        QString detail;                           // 附加信息（端口、服务映像路径等），可空。
        quint32 pid = 0;                          // 涉及的进程 PID，0 表示未知。
        bool weakPid = false;                     // PID 只是推测（端口表或原生 PID 线索）。
    };

    // ReportRowFacts：一条记录提取出的全部事实。
    struct ReportRowFacts
    {
        ReportEventRef event;                   // 事件摘要。
        QString summaryCategory;                // 行为汇总类别键。
        QString summaryOperation;               // 行为汇总原操作键。
        bool timelineCandidate = false;         // 是否属于关键行为（进入时间线候选）。
        QString timelineKey;                    // 时间线去重键（同一进程、同一事件、同一对象）。
        std::vector<ReportIocObservation> iocs; // IOC 观察。
        quint32 commandPid = 0;                 // 命令行所属的新进程 PID，0 表示本记录没有命令行。
        quint64 commandCreation = 0;            // 新进程创建时间，0 表示未知。
        QString commandLine;                    // 新进程命令行。
        bool etwUndecoded = false;              // ETW 记录没能解码字段，只有报头。
        bool networkFlow = false;               // 本记录是网络流记录。
    };

    // ExtractReportRowFacts：提取一条记录的全部事实。
    // 调用方式：读取旁路观察者的 stage 回调、或对快照里的行逐条调用；row 只在调用期间借用。
    ReportRowFacts ExtractReportRowFacts(const SegmentRow& row);

    // MakeReportEventRef：只提取事件摘要（命中证据使用）。
    ReportEventRef MakeReportEventRef(const SegmentRow& row);

    // ReportLooksLikeIp：文本是否为 IPv4 或 IPv6 字面量（不做网络解析）。
    bool ReportLooksLikeIp(const QString& text);
}
