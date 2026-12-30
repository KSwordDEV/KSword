#pragma once

// ============================================================
// DiskRawFileTransfer.h
// 作用：
// 1) 文件系统取证页“导出选中文件”与“分析原始 PE”两条长耗时读取的可报告进度、可停止版本；
// 2) exportFile 的读取方式、块大小、错误文字与 DiskRawFileSystemBrowser::exportFile 一致，
//    额外在每块之后报告进度，并在块边界检查停止；停止时放弃临时文件，不留下半个导出文件；
// 3) readWholeFile 搬自取证面板原有的 PE 分块读取循环，读取方式与截断判定不变；
// 4) 所有函数同步执行，调用方放进后台线程；函数内部不访问任何 Qt 控件。
// ============================================================

#include "DiskRawFileSystemBrowser.h"
#include "DiskTaskProgress.h"

#include <QString>

#include <cstdint>
#include <vector>

namespace ks::misc
{
    // RawFileExportOutcome 作用：原导出结果 + 是否被用户停止。
    struct RawFileExportOutcome
    {
        RawFileExportResult result; // result：与原导出接口相同的结果；停止时 errorText 为空。
        bool canceled = false;      // canceled：用户停止，临时文件已放弃，目标路径未被改动。
    };

    // RawFileReadOutcome 作用：整文件读取结果。
    struct RawFileReadOutcome
    {
        std::vector<std::uint8_t> bytes; // bytes：成功时为完整文件字节；失败或停止时为已读部分。
        QString errorText;               // errorText：读取失败原因，成功或停止时为空。
        bool canceled = false;           // canceled：用户在读完前请求停止。
    };

    // DiskRawFileTransfer 说明：
    // - 输入：取证选择（磁盘、后端、分区范围、扇区大小）、文件系统类型、分区内路径与控制句柄；
    // - 处理逻辑：按块读取未挂载分区中的文件，每块报告一次进度；
    // - 返回行为：带停止标记的结果结构。
    class DiskRawFileTransfer final
    {
    public:
        // exportFile：把分区内文件导出到本地 destinationPath。
        // 传入：expectedSizeBytes 为目录列表中记录的文件大小，读到第一块前用作进度总量。
        static RawFileExportOutcome exportFile(
            int diskIndex,
            unsigned long backend,
            std::uint64_t partitionOffset,
            std::uint64_t partitionLength,
            std::uint32_t logicalSectorSize,
            ForensicFileSystemKind fileSystem,
            const QString& sourcePath,
            const QString& destinationPath,
            std::uint64_t expectedSizeBytes,
            const DiskJobControl& control);

        // readWholeFile：通过单个读取会话按 chunkBytes 读取完整文件。
        // 传入：fileSizeBytes 为要读取的总长度；chunkBytes 为每块长度。
        static RawFileReadOutcome readWholeFile(
            int diskIndex,
            unsigned long backend,
            std::uint64_t partitionOffset,
            std::uint64_t partitionLength,
            std::uint32_t logicalSectorSize,
            ForensicFileSystemKind fileSystem,
            const QString& sourcePath,
            std::uint64_t fileSizeBytes,
            std::uint32_t chunkBytes,
            const DiskJobControl& control);
    };
}
