#pragma once

#include "KernelDock.h"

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

