#pragma once

#include "../../../KswordCLI/BehaviorAnalysis/Project/NetworkTrafficRead.h"
#include "../UI/StructuredFieldView.h"

#include <QString>

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace ks::behavior_analysis {

// NetworkPacketRow：数据包表的一行（后台生成的纯值，不持窗口）。
// 需要翻译的短词（方向、协议等）在界面线程由表格模型翻译；字段详情使用源文，显示时翻译。
struct NetworkPacketRow {
    std::uint64_t sequence = 0;          // 记录序号，双击读取该报文全部字节时使用。
    QString time;                        // 本地时间 HH:mm:ss.zzz；来源时间无效时为空。
    bool outbound = false;               // true 为发出，false 为接收。
    QString localEndpoint;               // 本地地址:端口。
    QString remoteEndpoint;              // 远端地址:端口。
    QString protocol;                    // TCP / UDP。
    std::uint64_t length = 0;            // 原始长度；未知时为已保存字节数。
    std::uint32_t pid = 0;               // 报文记录的 PID（可能只是线索）。
    std::uint64_t creationFileTime = 0;  // 已确认进程实例时的启动时间；0 表示未确认。
    bool verifiedInstance = false;       // PID 是否已确认到具体进程实例。
    QString processName;                 // 已采集的进程名，可空。
    QString imagePath;                   // 已采集的映像路径，可空。
    ks::ui::FieldDocument fields;        // 本报文的字段详情（源文）。
    QString hex;                         // 已保存字节的十六进制预览。
};

struct NetworkTrafficView {
    Ksword::BehaviorAnalysis::NetworkTrafficResult result; // 原请求、写入与读取结果。
    ks::ui::FieldDocument fields;                          // 采集与读取摘要的规范字段文档（源文）。
    std::vector<NetworkPacketRow> packets;                 // 数据包表的全部行。
};

// NetworkSampleChoice：采样下拉框一项。
struct NetworkSampleChoice {
    std::string sampleId;          // 采样 UUID，提交时原样发送。
    QString title;                 // 采样标题，可空。
    std::uint64_t createdUtc = 0;  // 采样创建时间（FILETIME）。
};

// NetworkSampleList：后台读取项目采样列表的结果。
struct NetworkSampleList {
    Ksword::BehaviorAnalysis::ProjectResult status; // 打开项目或列出采样的结果。
    std::vector<NetworkSampleChoice> samples;       // 按创建时间从新到旧排列。
};

// Qt后台事务调用，输入冻结值和独立取消位，输出可直接发布的同源字段与数据包行。
// worker独占正式ProjectDocument写租约，返回前释放；不访问任何窗口。
NetworkTrafficView RunNetworkTraffic(Ksword::BehaviorAnalysis::NetworkTrafficRequest request,
    const std::atomic_bool& cancelled);

// 后台只读打开项目并列出全部采样（最多 4096 个）；不访问任何窗口。
NetworkSampleList ReadNetworkSamples(const std::wstring& projectPath);

} // namespace ks::behavior_analysis
