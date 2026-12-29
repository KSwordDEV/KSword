#include "DiskRawFileTransfer.h"

// ============================================================
// DiskRawFileTransfer.cpp
// 作用：
// 1) 实现带进度与停止的原始文件导出（逐块 readFile + QSaveFile，与原导出接口相同）；
// 2) 实现带进度与停止的整文件读取（单个读取会话分块读取，与原 PE 分析读取循环相同）。
// ============================================================

#include "DiskRawFileSystemInternal.h"

#include <QFileInfo>
#include <QSaveFile>

#include <algorithm>

namespace ks::misc
{
    RawFileExportOutcome DiskRawFileTransfer::exportFile(
        const int diskIndex,
        const unsigned long backend,
        const std::uint64_t partitionOffset,
        const std::uint64_t partitionLength,
        const std::uint32_t logicalSectorSize,
        const ForensicFileSystemKind fileSystem,
        const QString& sourcePath,
        const QString& destinationPath,
        const std::uint64_t expectedSizeBytes,
        const DiskJobControl& control)
    {
        // 规范化源路径与目标路径，空目标直接失败（文字与原接口相同）。
        RawFileExportOutcome outcome;
        RawFileExportResult& result = outcome.result;
        result.filePath = rawfs::normalizePath(sourcePath);
        result.destinationPath = QFileInfo(destinationPath).absoluteFilePath();
        if (destinationPath.trimmed().isEmpty())
        {
            result.errorText = QStringLiteral("导出目标路径为空。");
            return outcome;
        }

        // QSaveFile 先写临时文件，提交成功才替换目标；失败或停止时放弃临时文件。
        QSaveFile destination(result.destinationPath);
        if (!destination.open(QIODevice::WriteOnly))
        {
            result.errorText = QStringLiteral("无法创建导出文件：%1")
                .arg(destination.errorString());
            return outcome;
        }

        // 逐块读取：每次重新按路径读取一块，与原接口相同。
        std::uint64_t offset = 0;
        std::uint64_t totalBytes = expectedSizeBytes;
        control.reportProgress(0, totalBytes);
        for (;;)
        {
            if (control.cancelRequested())
            {
                destination.cancelWriting();
                outcome.canceled = true;
                return outcome;
            }
            const RawFileReadResult chunk = DiskRawFileSystemBrowser::readFile(
                diskIndex,
                backend,
                partitionOffset,
                partitionLength,
                logicalSectorSize,
                fileSystem,
                result.filePath,
                offset,
                rawfs::kExportChunkBytes);
            if (!chunk.success)
            {
                destination.cancelWriting();
                result.errorText = chunk.errorText;
                return outcome;
            }

            // 以文件系统实际报告的长度作为进度总量。
            result.fileSizeBytes = chunk.fileSizeBytes;
            totalBytes = chunk.fileSizeBytes;
            if (!chunk.bytes.isEmpty())
            {
                const qint64 written = destination.write(chunk.bytes);
                if (written != static_cast<qint64>(chunk.bytes.size()))
                {
                    destination.cancelWriting();
                    result.errorText = QStringLiteral(
                        "写入导出文件失败：%1")
                        .arg(destination.errorString());
                    return outcome;
                }
                offset += static_cast<std::uint64_t>(chunk.bytes.size());
                result.bytesWritten = offset;
            }
            control.reportProgress(offset, totalBytes);
            if (chunk.endOfFile || chunk.bytes.isEmpty())
            {
                break;
            }
        }

        // 提交临时文件；提交失败时目标保持原状。
        if (!destination.commit())
        {
            result.errorText = QStringLiteral("提交导出文件失败：%1")
                .arg(destination.errorString());
            return outcome;
        }
        result.success = true;
        return outcome;
    }

    RawFileReadOutcome DiskRawFileTransfer::readWholeFile(
        const int diskIndex,
        const unsigned long backend,
        const std::uint64_t partitionOffset,
        const std::uint64_t partitionLength,
        const std::uint32_t logicalSectorSize,
        const ForensicFileSystemKind fileSystem,
        const QString& sourcePath,
        const std::uint64_t fileSizeBytes,
        const std::uint32_t chunkBytes,
        const DiskJobControl& control)
    {
        // 预留完整长度，并建立只服务本次读取的会话。
        RawFileReadOutcome outcome;
        outcome.bytes.reserve(static_cast<std::size_t>(fileSizeBytes));
        std::uint64_t offset = 0U;
        const auto readSession = DiskRawFileSystemBrowser::createReadSession(
            diskIndex, backend, partitionOffset,
            partitionLength, logicalSectorSize, fileSystem, sourcePath);
        control.reportProgress(0, fileSizeBytes);

        // 分块读取；任何一块失败或长度不足都视为截断。
        while (offset < fileSizeBytes)
        {
            if (control.cancelRequested())
            {
                outcome.canceled = true;
                return outcome;
            }
            const std::uint32_t length =
                static_cast<std::uint32_t>(
                    std::min<std::uint64_t>(
                        chunkBytes,
                        fileSizeBytes - offset));
            RawFileReadResult chunk = readSession(offset, length);
            if (!chunk.success
                || chunk.bytes.size()
                    != static_cast<qsizetype>(length))
            {
                outcome.errorText = chunk.errorText.isEmpty()
                    ? QStringLiteral(
                        "原始文件读取在 0x%1 处被截断。")
                        .arg(
                            static_cast<qulonglong>(offset),
                            0,
                            16)
                    : chunk.errorText;
                return outcome;
            }

            // 追加本块字节并报告进度。
            const auto* chunkBegin =
                reinterpret_cast<const std::uint8_t*>(
                    chunk.bytes.constData());
            outcome.bytes.insert(
                outcome.bytes.end(),
                chunkBegin,
                chunkBegin + static_cast<std::size_t>(chunk.bytes.size()));
            offset += length;
            control.reportProgress(offset, fileSizeBytes);
        }
        return outcome;
    }
}
