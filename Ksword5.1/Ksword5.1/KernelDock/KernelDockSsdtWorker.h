#pragma once

#include "KernelDock.h"

#include <QColor>
#include <QString>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace ksword::kernel_progress { class ThrottledProgressRelay; } // 工作线程侧进度节流投递器。

// kSsdtSnapshotStageCount：SSDT 快照分两个阶段——读取服务表、比对磁盘基线；页面据此创建进度投递器。
inline constexpr int kSsdtSnapshotStageCount = 2;

// runSsdtSnapshotTask：
// - 作用：通过驱动 IOCTL 获取 SSDT 遍历快照。
// - 调用：在后台线程调用，禁止在 UI 线程直接长时间执行。
// - 入参 rowsOut：输出 SSDT 行列表（函数内会先清空后写入）。
// - 入参 errorTextOut：失败原因文本（成功时会清空）。
// - 入参 progressRelay：页内进度节流投递器（可空，空时不报告进度）；按 kSsdtSnapshotStageCount 个阶段报告。
// - 返回：true 表示成功，false 表示失败。
bool runSsdtSnapshotTask(
    std::vector<KernelSsdtEntry>& rowsOut,
    QString& errorTextOut,
    ksword::kernel_progress::ThrottledProgressRelay* progressRelay = nullptr);

// ================================================================
// 以下函数由 SSDT 与 ShadowSSDT 两页共用，实现位于 KernelDock.Ssdt.cpp。
// ================================================================

// resolveSsdtDiskComparison：
// - 作用：确定整张表每一行与磁盘映像的比对结论，写回 cleanBaselineAvailable、cleanBaselineDiffers、
//   cleanTableValueIsOffset、cleanBaselineStatus、statusText 与详情里的“基线状态”。
//   磁盘上的服务表可能保存映像内偏移，内存里保存相对表基址的编码值，两者先换算成服务例程地址再比较。
// - 调用：在后台线程取得全部行之后、提交到页面之前调用一次。
// - 入参 rows：同一张服务表的全部行；imageBase：服务表所在映像的加载基址，未知时传 0。
// - 返回：无；槽位未读到、磁盘映像不可用或磁盘保存方式无法识别的行标为无法比对，不标为一致。
void resolveSsdtDiskComparison(std::vector<KernelSsdtEntry>& rows, std::uint64_t imageBase);

// SsdtDiskComparisonCounts：状态栏使用的比对计数；两个计数互斥，其余行为一致。
struct SsdtDiskComparisonCounts
{
    std::size_t differing = 0U;   // differing：与磁盘映像不同的行数。
    std::size_t unavailable = 0U; // unavailable：无法比对的行数。
};

// countSsdtDiskComparison：
// - 作用：统计快照中与磁盘不同、无法比对的行数。
// - 入参 rows：已经过 resolveSsdtDiskComparison 的快照行。
// - 返回：两项计数。
SsdtDiskComparisonCounts countSsdtDiskComparison(const std::vector<KernelSsdtEntry>& rows);

// ssdtDiskComparisonText：
// - 作用：返回“与磁盘比对”列的单元格文字（一致/不同/无法比对），表格、复制与筛选共用。
// - 入参 entry：一条快照行。
// - 返回：当前语言下的短文本。
QString ssdtDiskComparisonText(const KernelSsdtEntry& entry);

// ssdtDiskComparisonColor：
// - 作用：返回“与磁盘比对”列的文字颜色，与 Inline Hook 页的磁盘差异列一致。
// - 入参 entry：一条快照行。
// - 返回：不同为错误色，无法比对为警告色，一致为成功色。
QColor ssdtDiskComparisonColor(const KernelSsdtEntry& entry);

// ssdtSlotCanRestore：
// - 作用：判断一条槽位能否按磁盘字节恢复，恢复按钮、右键菜单与执行入口共用。
// - 入参 entry：一条快照行。
// - 返回：与磁盘不同、槽位地址有效且磁盘字节与内存采用同一编码时为 true。
bool ssdtSlotCanRestore(const KernelSsdtEntry& entry);

// ssdtRestoreEncodingToolTip：
// - 作用：返回磁盘槽值与内存编码不同时的悬停说明，解释恢复动作不可用的原因。
// - 返回：当前语言下的一句话说明。
QString ssdtRestoreEncodingToolTip();
