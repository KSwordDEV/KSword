#pragma once

// 本地 R3 GUI 桥协议：与驱动 IOCTL 无关，sidecar 只使用固定 JSON 方法。
namespace ks::mcp
{
    inline constexpr int SchemaVersion = 1; // 应用层响应版本，不是 MCP 协议版本。
    inline constexpr int MaxRequestBytes = 64 * 1024; // 单次 UTF-8 请求及换行的上限。
    inline constexpr int MaxResponseBytes = 2 * 1024 * 1024; // 单次 UTF-8 响应及换行的上限。
    inline constexpr int MaxConnections = 8; // 同时存在的本地请求连接上限。
    inline constexpr int ConnectionTimeoutMs = 15000; // 未完成连接的总存活时间上限。
    inline constexpr int MaxActivityLogLines = 1000; // 本次主程序生命周期内保留的操作日志条数。
    // 管理员实例确认普通权限客户端授权的等待上限；超时即作废。sidecar 的 UAC_CLIENT_CONSENT_TIMEOUT 与之一致。
    inline constexpr int UacClientConsentTimeoutMs = 60000;
    inline constexpr char EndpointPrefix[] = "ksword-mcp-"; // 后接当前主程序 PID。
}
