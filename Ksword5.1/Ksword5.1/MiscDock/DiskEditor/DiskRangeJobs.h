#pragma once

// ============================================================
// DiskRangeJobs.h
// 作用：
// 1) 磁盘范围工具（搜索、哈希、镜像导出/导入、文件对比、坏道读扫）的“可报告进度、可停止”版本；
// 2) 读写算法、块大小、错误文字与 DiskRangeTools 保持一致：同样的输入得到同样的磁盘读写效果，
//    区别只在于每处理一个块会报告一次进度，并在块边界检查停止请求；
// 3) 写盘（导入）停止时只会停在完整写完的块之后，结果中精确报告已写入的字节数和范围；
// 4) 所有函数同步执行，调用方放进后台线程；函数内部不访问任何 Qt 控件。
// ============================================================

#include "DiskAdvancedModels.h"
#include "DiskRangeTools.h"
#include "DiskTaskProgress.h"

#include <QCryptographicHash>
#include <QString>

#include <cstdint>

namespace ks::misc
{
    // DiskRangeJobOutcome 作用：
    // - 在原有 DiskRangeTaskResult 之外补充“是否被用户停止”和写盘字节数；
    // - canceled 为 true 时 result.errorText 为空，summary/detailLines 写明停止位置。
    struct DiskRangeJobOutcome
    {
        DiskRangeTaskResult result;     // result：与原范围工具相同的结果结构。
        bool canceled = false;          // canceled：用户在完成前请求停止并已停在块边界。
        std::uint64_t totalBytes = 0;   // totalBytes：本次计划处理的总字节数（打开文件前未知时为 0）。
        std::uint64_t bytesWritten = 0; // bytesWritten：导入任务实际写入磁盘的字节数，其它任务为 0。
    };

    // DiskRangeJobs 说明：
    // - 输入：物理磁盘路径、范围、文件路径、模式参数，以及 DiskJobControl 控制句柄；
    // - 处理逻辑：按 1 MiB（读扫按用户块大小）顺序处理，每块报告进度并检查停止；
    // - 返回行为：DiskRangeJobOutcome，失败时 result.errorText 非空。
    class DiskRangeJobs final
    {
    public:
        // searchRange：在范围内搜索字节模式；达到 maxResults 或用户停止时提前结束并保留已命中的结果。
        static DiskRangeJobOutcome searchRange(
            const QString& devicePath,
            std::uint64_t offsetBytes,
            std::uint64_t lengthBytes,
            const QString& patternText,
            DiskSearchPatternMode mode,
            int maxResults,
            const DiskJobControl& control);

        // hashRange：计算范围哈希；用户停止时不输出摘要（部分数据的哈希没有意义）。
        static DiskRangeJobOutcome hashRange(
            const QString& devicePath,
            std::uint64_t offsetBytes,
            std::uint64_t lengthBytes,
            QCryptographicHash::Algorithm algorithm,
            const DiskJobControl& control);

        // exportRangeToFile：把范围导出为镜像文件；用户停止时保留已写出的部分并标明文件不完整。
        static DiskRangeJobOutcome exportRangeToFile(
            const QString& devicePath,
            std::uint64_t offsetBytes,
            std::uint64_t lengthBytes,
            const QString& filePath,
            const DiskJobControl& control);

        // importFileToRange：把文件写入磁盘；停止只发生在完整写完的块之后，
        // 结果写明已写入字节数与绝对范围，已写入部分不会还原。
        static DiskRangeJobOutcome importFileToRange(
            const QString& devicePath,
            std::uint64_t offsetBytes,
            const QString& filePath,
            std::uint32_t bytesPerSector,
            bool requireSectorAligned,
            const DiskJobControl& control);

        // compareRangeWithFile：逐块对比磁盘范围与文件；用户停止时报告已对比部分的差异。
        static DiskRangeJobOutcome compareRangeWithFile(
            const QString& devicePath,
            std::uint64_t offsetBytes,
            std::uint64_t lengthBytes,
            const QString& filePath,
            int maxDifferences,
            const DiskJobControl& control);

        // scanReadableBlocks：以 blockBytes 为单位读扫；用户停止时报告已扫描部分的失败块。
        static DiskRangeJobOutcome scanReadableBlocks(
            const QString& devicePath,
            std::uint64_t offsetBytes,
            std::uint64_t lengthBytes,
            std::uint32_t blockBytes,
            const DiskJobControl& control);
    };
}
