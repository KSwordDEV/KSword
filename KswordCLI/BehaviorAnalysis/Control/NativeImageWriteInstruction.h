#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <cstdint>
#include "NativeImageWriteDecoder.h"

namespace ks::cli::behavior_analysis::control {

struct NativeInstructionFetch;

// 原owner冻结的AMD64现场；只读取完整指令，不读写目标数据或修改现场/页保护。
// 成功才发布唯一写范围，且faultAddress必须属于该范围；失败时范围输出为0。
// 支持单目标标量MOV、整数读改写、交换、SETcc及SSE/VEX/非掩码EVEX存储；
// 写范围由实际编码决定，不模拟运算结果，由原TF停点读回。
// MOVS/STOS复用纯值Plan，仅支持无REP单元素；拒绝REP/其它多目标、段基址和32位地址形式。
// stringPlan成功时保存正式取指与pre解出的单元素计划；默认参数保持旧标量/SIMD调用形式。
[[nodiscard]] DWORD DecodeNativeImageWrite(HANDLE process, const CONTEXT& context,
    std::uint64_t faultAddress, NativeInstructionFetch& fetch,
    std::uint64_t& writeAddress, std::uint32_t& writeBytes,
    NativeImageStringWritePlan* stringPlan = nullptr,
    NativeImageWriteDecodeEvidence* evidence = nullptr);

} // namespace ks::cli::behavior_analysis::control
