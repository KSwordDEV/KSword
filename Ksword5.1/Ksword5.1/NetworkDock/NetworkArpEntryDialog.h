#pragma once

// ============================================================
// NetworkArpEntryDialog.h
// 作用：
// 1) 网络页“ARP 缓存”新增静态项的参数对话框：IPv4 地址、MAC 地址与接口索引在同一个窗口填写；
// 2) 字段用 ParameterForm 排列并各带一行说明，接口索引使用十进制 NumericValueEdit；
// 3) 点“新增”时就地校验，格式不对的字段下方显示原因，窗口保持打开；校验通过才返回结果。
// 写入 ARP 表（CreateIpNetEntry）、权限提示与日志仍由 NetworkDock::addArpCacheEntry 完成。
//
// 调用方式：
//   network_arp_dialog::ArpEntryRequest request;
//   if (network_arp_dialog::ExecAddArpEntryDialog(this, &request)) { ...用 request 写入... }
// ============================================================

#include <QString>

#include <cstdint>
#include <vector>

class QWidget;

namespace network_arp_dialog
{
    // ArpEntryRequest：对话框确认后输出的已校验参数。
    struct ArpEntryRequest
    {
        QString ipText;                      // ipText：用户填写的 IPv4 原文（已去掉首尾空白），用于日志。
        QString macText;                     // macText：用户填写的 MAC 原文（已去掉首尾空白），用于日志。
        std::uint32_t ipv4HostOrder = 0;     // ipv4HostOrder：解析后的 IPv4 地址（主机序）。
        std::vector<std::uint8_t> macBytes;  // macBytes：解析后的 MAC 字节（6 字节）。
        std::uint32_t interfaceIndex = 1;    // interfaceIndex：目标网卡接口索引（ifIndex），1 ~ INT_MAX。
    };

    // ExecAddArpEntryDialog：
    // - 作用：模态显示“新增ARP”参数对话框，确认时校验三项输入；
    // - 传入：parent 父窗口；requestOut 输出参数，不能为空；
    // - 传出：用户确认且三项输入都合法时返回 true 并写入 requestOut；取消或 requestOut 为空返回 false。
    bool ExecAddArpEntryDialog(QWidget* parent, ArpEntryRequest* requestOut);
}
