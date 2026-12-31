#pragma once

// ============================================================
// KswordMemoryDumpParser.h
// 作用：
// - 声明 KSword 自有进程内存转储（KMDUMP1，扩展名 .kmdump）的识别与解析函数；
// - 该格式由内存页进程表右键“Dump内存到文件”写出（MemoryDock::dumpProcessMemoryToFile），
//   只包含导出时可读的已提交内存区域，不含模块、线程与寄存器；
// - 解析产物沿用转储分析页的格式中立模型：区域进“内存区域”表，
//   区域字节登记为可按虚拟地址重读的捕获范围，供“内存查看器”的十六进制视图使用。
// 文件布局（小端，与写入方逐字段一致）：
// - 文件头 32 字节：magic[8]="KMDUMP1\0"、version(u32)=1、pid(u32)、
//   timestamp100ns(u64，导出时刻的 UTC FILETIME)、regionCount(u32)、reserved(u32)；
// - 之后依次排列区域：区域头 40 字节（baseAddress、declaredRegionSize、dumpedBytes 三个 u64，
//   protect、state、type、reserved 四个 u32），紧跟 dumpedBytes 字节的原始内存。
// 调用方式：
// - 仅由 MinidumpParser.cpp 的 ParseDumpFile 在映射文件后调用；
// - 文件视为不可信输入：所有长度、偏移与区域数都经过 DumpFileView 边界检查与上限限制。
// ============================================================

#include "MinidumpFormat.h"

namespace ks::minidump
{
    // IsKswordMemoryDump 作用：判断文件前 8 字节是否为 KMDUMP1 签名（"KMDUMP1" 加结尾 0 字节）。
    // 调用方式：ParseDumpFile 判别格式时调用；
    // 传入 view：只读文件视图；返回 true 表示应交给 ParseKswordMemoryDump 解析。
    bool IsKswordMemoryDump(const DumpFileView& view);

    // ParseKswordMemoryDump 作用：解析 KMDUMP1 进程内存转储，填充概览、内存区域与捕获范围。
    // 调用方式：IsKswordMemoryDump 返回 true 后调用；result 需由调用方预置 filePath/fileSize。
    // 传入 view：只读文件视图；result：输出结构。
    // 传出：result.success 指示能否展示；截断、重叠等非致命问题写进 result.diagnostics，
    //       无法读取时 result.errorText 给出原因（中文规范文本）。
    void ParseKswordMemoryDump(const DumpFileView& view, DumpParseResult& result);
}
