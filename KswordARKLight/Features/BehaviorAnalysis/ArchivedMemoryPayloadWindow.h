#pragma once

#include "ProjectReplay.h"

#include <cstdint>
#include <optional>

namespace Ksword::Features::BehaviorAnalysis {

// 打开冻结采样的内存载荷工具；不创建采集、不读取当前PID。
bool ShowArchivedMemoryPayloadWindow(HWND owner, const ProjectReplayRequest& sample);

// 打开窗口时预先填好的参数；未设置的项保持默认（选第一段、导出整段）。
struct ArchivedMemoryPayloadPrefill {
    std::optional<std::uint64_t> ordinal; // 预选的内存段号（从 1 开始）；该段不存在时选第一段。
    std::optional<std::uint64_t> base;    // 预填的起始地址（窗口里以 0x 十六进制显示）。
    std::optional<std::uint64_t> length;  // 预填的长度（字节，窗口里以十进制显示）；需与 base 同时给出才有意义。
};

// 带预填参数的入口：调用方已知某个地址（如事件详情里的写入地址）时使用。
// 调用方式：ArchivedMemoryPayloadPrefill p; p.base = address; p.length = bytes;
//           ShowArchivedMemoryPayloadWindow(hwnd, sample, p)；
// 入参：owner 所属窗口；sample 冻结的采样身份；prefill 预填值。返回：窗口是否创建成功。
bool ShowArchivedMemoryPayloadWindow(HWND owner, const ProjectReplayRequest& sample,
    const ArchivedMemoryPayloadPrefill& prefill);

}
