#pragma once

// ============================================================
// BehaviorReportNetwork.h
// 作用：报告的网络活动汇总器：
// - 按“连接句柄 → 打开请求 → 发送”在同一进程内关联 WinHTTP / WinINet 调用，还原出
//   “POST 127.0.0.1:9999/register，正文 561 字节”这样的请求；
// - 汇总网络对端（API 连接、ETW 网络事件、网络流记录）与域名解析。
// 关联规则：句柄只在同一进程内查找，并且总是取该句柄最近一次的返回；缺少连接记录时主机留空，
//          不跨进程、不按相似路径猜测（主机来源写在 hostSource 里）。
// 线程：读取工作线程内使用，不加锁；只在记录通过段核验、提交时调用 observe。
// ============================================================

#include "BehaviorReportRowFacts.h"

#include <QString>

#include <map>
#include <tuple>
#include <utility>
#include <vector>

namespace ks::behavior_analysis::report
{
    class ReportNetworkCollector final
    {
    public:
        // observe：并入一条已提交记录的网络事实。
        // 入参 facts：行事实；wallUtc：记录的 FILETIME，0 表示未知。
        // 返回：时间线上该记录应显示的对象（已关联主机的 “主机:端口/路径”）；不需要改写时返回空串。
        QString observe(const ReportRowFacts& facts, quint64 wallUtc);

        // finish：输出请求、对端、域名解析（各自按首次时间排序，超过上限时截断并标记）。
        void finish(ReportNetwork& out);

    private:
        // Connection：一个连接句柄对应的主机与端口。
        struct Connection
        {
            QString host;     // 主机。
            quint32 port = 0; // 端口。
        };

        // RequestText：请求的显示对象（主机:端口 + 路径；没有主机时只有路径）。
        static QString RequestText(const ReportNetworkRequest& request);

        // addEndpoint：并入一个对端。
        void addEndpoint(const QString& address, quint32 port, const QString& protocol, const QString& direction,
            const QString& source, quint32 pid, bool weakPid, quint64 wallUtc);

        std::map<std::pair<quint32, quint64>, Connection> m_connections;     // (PID, 连接句柄) → 主机。
        std::map<std::pair<quint32, quint64>, std::size_t> m_requestHandles; // (PID, 请求句柄) → 请求下标。
        std::map<std::tuple<quint32, QString, QString, quint32, QString>, std::size_t> m_requestIndex; // (PID, 方法, 主机, 端口, 路径) → 请求下标。
        std::vector<ReportNetworkRequest> m_requests;                        // 请求。
        std::map<std::pair<QString, quint32>, ReportNetworkEndpoint> m_endpoints; // (小写地址, 端口) → 对端。
        std::map<QString, ReportDnsQuery> m_dns;                             // 小写名字 → 解析请求。
        bool m_truncated = false;                                            // 有清单达到上限。
    };
}
