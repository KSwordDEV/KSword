#pragma once

// ============================================================
// SandboxNetworkEvents.h
// 作用：把归并后的网络会话换成规则库使用的报文事件，再用同一套沙箱规则求值：
//   pcap.http（一次请求）、pcap.tls（一次握手）、pcap.dns（一个域名）、pcap.flow（一个远端端点）。
// 背景：规则库有约 70 条按报文内容声明的规则，以前没有任何来源会产生这些事件。
// 约束：
// - 只写从报文里实际读到的字段；没有的字段保持“未采集”；
// - 规则把域名长度、熵、固定间隔这类字段当作“已经判定为异常”的标记，所以只在达到阈值时才写；
// - 同一进程与同一远端端点的多个连接合并成一条 pcap.flow，避免同一结论重复几百次。
// ============================================================

#include "SandboxEventProjection.h"
#include "../../../shared/evidence/NetworkConversations.h"

#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace Ksword::BehaviorAnalysis::Rules {

// SandboxNetworkEvent：一条报文事件与它对应的会话或域名，报告据此给出命中的位置。
struct SandboxNetworkEvent {
    SandboxEventProjection event;            // 规则事件。
    std::optional<std::size_t> conversation; // conversations 下标；域名事件没有。
    std::optional<std::size_t> dns;          // dns 下标；其它事件没有。
    std::uint32_t pid = 0;                   // 归属进程。
    std::uint64_t time = 0;                  // 第一次出现的时间。
    Evidence::Net::PacketRef source;         // 对应的归档报文。
    std::string target;                      // 显示用的对象：网址、服务器名、域名或远端端点。
};

// BeaconPattern：同一远端被按固定间隔访问。
struct BeaconPattern {
    double intervalSeconds = 0; // 间隔中位数，秒。
    double jitterPercent = 0;   // 相对中位数的平均偏离，百分比。
};

// FindBeacon：判断一组时间是否为固定间隔。
// 传入 times：各次访问的开始时间（FILETIME），顺序不限。
// 传出：至少 5 次、间隔中位数不小于 2 秒且平均偏离不超过 20% 时返回结果，否则为空。
std::optional<BeaconPattern> FindBeacon(std::vector<std::uint64_t> times);

// DeriveSandboxNetworkEvents：输入归并结果，输出全部报文事件。
// 传入 imagePath：按（PID、创建时间）查询采集时保存的进程映像路径，查不到返回空串。
std::vector<SandboxNetworkEvent> DeriveSandboxNetworkEvents(const Evidence::Net::NetworkConversations& network,
    const std::function<std::string(std::uint32_t, std::uint64_t)>& imagePath);

} // namespace Ksword::BehaviorAnalysis::Rules
