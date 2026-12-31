#pragma once
#include "TrafficFilterPage.h"
#include <deque>
#include <mutex>
#include <optional>

namespace Ksword::Features::Network {

// 显式选择既有采集后端；existing-WFP 只读已有来源，不取得全局启停所有权。
enum class TrafficMonitorBackend { RawSocket, ExistingWfp };

// 原包与来源证据共同保留，不用投影后的 PID 猜测原生 PID 是否存在。
struct TrafficMonitorPacket {
    ks::network::PacketRecord packet; // 原网络页共用的端点、包长和完整保留前缀。
    std::uint64_t generation = 0; // 本页采集会话编号，与原来源序号共同解释历史记录。
    bool nativePidHint = false; // WFP 原行有 PID；仍非创建代次核验。
    std::optional<std::uint64_t> sourceFileTime; // WFP 原始 100ns 时间，R3 仅有毫秒时不补造。
};

// 后台会话复用自有 TrafficMonitorService 或 ArkDriverClient 已有 WFP reader。
// 两者使用相同邮箱、筛选、列表和停止回投，不包含限速或断网操作。
struct TrafficMonitorSession {
    TrafficMonitorBackend backend = TrafficMonitorBackend::RawSocket; // 请求开始时冻结，worker 期间不再改写。
    std::uint64_t generation = 0; // 开始时冻结的页面会话编号，不随来源重启复用。
    std::mutex mutex; // 保护后台包队列及状态文字。
    std::deque<TrafficMonitorPacket> packets; // 既有采集器交付的原包及来源证据。
    std::wstring diagnostic; // 采集器最后原诊断。
    std::atomic_bool stop{false}; // 显式停止/宿主退出共同请求停止。
    std::atomic_bool ready{false}; // 真实 socket 或 WFP 查询就绪，不表示覆盖率完整。
    std::uint64_t dropped = 0; // 本页队列容量损失，不冒充源损失。
    std::uint64_t sourceGap = 0; // WFP 本 reader 游标不可恢复的缺口。
    std::uint64_t sourceOverwritten = 0; // WFP 全局 ring 累计覆盖，不归因给某 PID。
    bool cleaned = false; // R3 已停止或 WFP 本 reader 已结束；后台终态时设置。
};

// 由单个 AsyncSnapshotTask 调用，返回前完成来源停止；不保存 HWND。
bool RunTrafficMonitorSession(const std::shared_ptr<TrafficMonitorSession>& session);

} // namespace Ksword::Features::Network
