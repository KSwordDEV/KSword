#pragma once

// ============================================================
// BehaviorReportRowFacts.h
// 作用：从一条已投影的采样记录（SegmentRow）提取报告需要的语言无关事实：
// - 事件摘要（时间、进程、事件名、对象、操作类、跨进程目标）；
// - 行为汇总用的类别与原操作键，以及这条记录的关注程度（值得关注 / 常见系统活动 / 监控自身）；
// - 是否进入时间线及去重键（常见系统活动与监控自身的记录不进入）；
// - IOC 观察（文件、注册表、域名、IP、URL、进程、命令行、服务、模块），每项带操作类、来源与关注程度；
// - 网络事实（连接、打开请求、发送、域名解析、对端），供网络汇总按句柄关联主机与请求。
// 线程：读取工作线程内调用；不访问 QObject，不调用 LanguageManager。
// ============================================================

#include "BehaviorReportModel.h"
#include "../../../shared/evidence/BehaviorMemoryChain.h"

#include <QString>
#include <QtGlobal>

#include <optional>
#include <vector>

namespace ks::behavior_analysis::report
{
    // ReportRelevanceLevel：关注程度（与 shared/evidence 的 Relevance 取值一致）。
    enum class ReportRelevanceLevel : int
    {
        Notable = 0,        // 值得关注。
        Routine = 1,        // 常见系统活动。
        Instrumentation = 2 // KSword 监控自身。
    };

    // ReportIocObservation：一条记录里的一项 IOC。
    struct ReportIocObservation
    {
        ReportIocKind kind = ReportIocKind::File; // 种类。
        QString value;                            // 原文（路径、键、地址等）。
        QString operation;                        // 原操作键（API 分类、ETW 事件、tcp-outbound 等）。
        QString operationClass;                   // 操作类键（read / write / open …）。
        QString source;                           // 来源键：api / etw / network / file-artifact / process-image / export。
        QString detail;                           // 附加信息（端口、服务映像路径等），可空。
        quint32 pid = 0;                          // 涉及的进程 PID，0 表示未知。
        bool weakPid = false;                     // PID 只是推测（端口表或原生 PID 线索）。
        ReportRelevanceLevel relevance = ReportRelevanceLevel::Notable; // 关注程度。
        QString reason;                           // 折叠原因键（常见系统活动或监控自身时）。
        QString scope;                            // 地址范围键（只用于 IP）。
        bool persistence = false;                 // 注册表：自启动、服务或劫持类位置的改动。
    };

    // ReportNetworkFactKind：网络事实种类。
    enum class ReportNetworkFactKind : int
    {
        None = 0,    // 不是网络事实。
        Connect,     // 建立到主机的连接（WinHttpConnect、InternetConnect），返回连接句柄。
        OpenRequest, // 在连接上打开请求（WinHttpOpenRequest、HttpOpenRequest），返回请求句柄。
        Send,        // 发送请求（WinHttpSendRequest、HttpSendRequest）。
        Dns,         // 域名解析（getaddrinfo 等）。
        Endpoint     // 对端地址（ETW 网络事件、网络流记录）。
    };

    // ReportNetworkFact：一条记录里的网络事实（句柄只在同一进程内关联）。
    struct ReportNetworkFact
    {
        ReportNetworkFactKind kind = ReportNetworkFactKind::None; // 种类。
        QString api;           // 原导出名。
        QString host;          // 主机或地址（Connect、Dns、Endpoint）。
        quint32 port = 0;      // 端口，0 表示未知。
        QString method;        // 请求方法（OpenRequest）。
        QString path;          // 请求路径（OpenRequest）。
        quint64 handle = 0;    // 本次调用返回的句柄（Connect 的连接句柄、OpenRequest 的请求句柄），0 表示未知。
        quint64 parent = 0;    // 本次调用使用的句柄（OpenRequest 的连接句柄、Send 的请求句柄），0 表示未知。
        quint64 bodyBytes = 0; // 发送的正文字节数（Send）。
        QStringList addresses; // 解析得到的地址（Dns）。
        QString protocol;      // 协议键（Endpoint）：tcp / udp，未知为空。
        QString direction;     // 方向键（Endpoint）：outbound / inbound，未知为空。
        QString source;        // 来源键：api / etw / network。
        bool weakPid = false;  // 进程归属只是推测。
    };

    // ReportRowFacts：一条记录提取出的全部事实。
    struct ReportRowFacts
    {
        ReportEventRef event;                   // 事件摘要。
        QString summaryCategory;                // 行为汇总类别键。
        QString summaryOperation;               // 行为汇总原操作键。
        ReportRelevanceLevel relevance = ReportRelevanceLevel::Notable; // 这条记录主对象的关注程度。
        QString reason;                         // 折叠原因键。
        bool timelineCandidate = false;         // 是否属于关键行为（进入时间线候选）。
        QString timelineKey;                    // 时间线去重键（同一进程、同一事件、同一对象）。
        std::vector<ReportIocObservation> iocs; // IOC 观察。
        ReportNetworkFact network;              // 网络事实。
        quint32 commandPid = 0;                 // 命令行所属的新进程 PID，0 表示本记录没有命令行。
        quint64 commandCreation = 0;            // 新进程创建时间，0 表示未知。
        QString commandLine;                    // 新进程命令行。
        bool etwUndecoded = false;              // ETW 记录没能解码字段，只有报头。
        bool networkFlow = false;               // 本记录是网络流记录。
        int relationKind = -1;                  // 同一进程或跨进程操作的关系种类（PropagationRelation::kind），-1 表示没有。
        // memory：内存与执行类调用（分配、改保护、释放、映射、建线程、恢复上下文）的已采参数，
        // 供内存加载链分析按区域串起来；其它记录为空。
        std::optional<Ksword::Evidence::MemoryChain::MemoryEvent> memory;
    };

    // ExtractReportRowFacts：提取一条记录的全部事实。
    // 调用方式：读取旁路观察者的 stage 回调、或对快照里的行逐条调用；row 只在调用期间借用。
    ReportRowFacts ExtractReportRowFacts(const SegmentRow& row);

    // MakeReportEventRef：只提取事件摘要（命中证据使用）。
    ReportEventRef MakeReportEventRef(const SegmentRow& row);

    // ReportLooksLikeIp：文本是否为 IPv4 或 IPv6 字面量（不做网络解析）。
    bool ReportLooksLikeIp(const QString& text);

    // ReportRelevanceKey：关注程度转稳定键 notable / routine / instrumentation。
    QString ReportRelevanceKey(ReportRelevanceLevel level);
}
