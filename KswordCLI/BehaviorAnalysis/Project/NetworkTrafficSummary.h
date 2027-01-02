#pragma once

// ============================================================
// NetworkTrafficSummary.h
// 作用：读取一个采样的全部网络报文，给出两种结果：
// - SummarizeNetworkTraffic：归并成会话，附 HTTP、TLS、DNS 内容与 JA3/JA4 指纹；
// - WriteNetworkCapture：把全部 IP 报文写成一个 PCAP 或 pcapng 文件，可以直接用 Wireshark 打开。
// 规则：
// - 逐段核验后才使用该段内容；遇到损坏的段时停止，已核验的前面部分仍然有效，status 说明原因；
// - 只读项目，不访问仍在运行的进程，不改变归档；
// - 报文按归档里的内容写出，被截断的保持截断并写明原长度，不补数据。
// 线程：在调用方的工作线程同步执行；isCanceled 在每段之间查询。
// ============================================================

#include "ProjectNetworkEvidence.h"
#include "../../../shared/evidence/NetworkConversations.h"

#include <cstdint>
#include <functional>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace Ksword::BehaviorAnalysis {

// NetworkTrafficSummary：会话汇总。
struct NetworkTrafficSummary {
    ProjectResult status;                                // 首个不能核验的段的错误；没有抓过网络时为成功且没有会话。
    Evidence::Net::NetworkConversations conversations;   // 会话与域名解析。
    std::map<std::pair<std::uint32_t, std::uint64_t>, std::string> images; // PID 与创建时间 → 采集时保存的映像路径。
    std::uint64_t segments = 0;                          // 已核验的段数。
    std::uint64_t lostPackets = 0;                       // 采集时已知丢失的报文数（队列与来源合计）。
    bool lossUnknown = false;                            // 来源报告过丢失但没有给出数量。
    bool canceled = false;                               // 用户取消。
};

// SummarizeNetworkTraffic：读取并归并全部网络报文。
// 传入 project、sampleId：已打开的项目与采样 UUID；isCanceled：取消查询，可空。
NetworkTrafficSummary SummarizeNetworkTraffic(const ProjectDocument& project, std::string_view sampleId,
    const std::function<bool()>& isCanceled = {});

// NetworkCaptureFormat：导出的文件格式。
enum class NetworkCaptureFormat {
    Pcap,   // 经典 PCAP 2.4，时间精度为微秒。
    PcapNg, // pcapng，时间精度为 100 纳秒，每个报文带方向和所属进程的注释。
};

// NetworkCaptureExport：导出结果。
struct NetworkCaptureExport {
    ProjectResult status;            // 读取或写入错误；写入错误时文件内容不完整，由调用方删除。
    std::uint64_t packets = 0;       // 写出的报文数。
    std::uint64_t skipped = 0;       // 没有原始 IP 字节或时间无法换算而没有写出的记录数。
    std::uint64_t truncated = 0;     // 写出的报文里抓包时已被截断的个数。
    std::uint64_t bytes = 0;         // 文件字节数。
    bool canceled = false;           // 用户取消。
};

// CaptureSink：接收文件内容，按顺序多次调用；返回 false 表示写入失败，导出随即停止。
using CaptureSink = std::function<bool(std::span<const std::uint8_t>)>;

// WriteNetworkCapture：把全部 IP 报文编码后交给 sink。
// 没有任何可写出的报文时不调用 sink，调用方据 packets 为 0 判断，不要留下空文件。
NetworkCaptureExport WriteNetworkCapture(const ProjectDocument& project, std::string_view sampleId,
    NetworkCaptureFormat format, const CaptureSink& sink, const std::function<bool()>& isCanceled = {});

} // namespace Ksword::BehaviorAnalysis
