#include "DiskRangeJobs.h"

// ============================================================
// DiskRangeJobs.cpp
// 作用：
// 1) 实现可报告进度、可停止的磁盘范围工具；
// 2) 每个函数的读写顺序、块大小、错误文字与 DiskRangeTools.cpp 中的同名函数一致，
//    只在每块处理后调用 DiskJobControl::reportProgress，并在块边界检查停止请求；
// 3) 所有磁盘写入仍经由 DiskEditorBackend::writeBytes 执行，参数与原实现相同。
// ============================================================

#include "DiskEditorBackend.h"
#include "DiskEditorFormat.h"

#include <QElapsedTimer>
#include <QFile>
#include <QStringList>

#include <algorithm>
#include <limits>

namespace
{
    using ks::misc::DiskRangeJobOutcome;
    using ks::misc::DiskRangeTaskResult;
    using ks::misc::DiskSearchPatternMode;
    using ks::misc::DiskSearchResult;
    using ks::misc::diskeditor_detail::HexOffsetText;

    // kIoChunkBytes：范围工具默认顺序处理块大小，与 DiskRangeTools 相同。
    constexpr std::uint32_t kIoChunkBytes = 1024U * 1024U;

    // kPreviewBeforeBytes：搜索命中预览前置字节数。
    constexpr int kPreviewBeforeBytes = 16;

    // kPreviewAfterBytes：搜索命中预览后置字节数。
    constexpr int kPreviewAfterBytes = 32;

    // kMaxScanFailureLines：读扫失败块最多记录的明细行数，与原实现一致。
    constexpr int kMaxScanFailureLines = 128;

    // failOutcome：
    // - 填充失败结果（与原 appendError 相同：summary 等于错误文字）；
    // - outcome 为待返回结果，errorText 为失败文字；
    // - 返回 outcome 引用便于调用处直接 return。
    DiskRangeJobOutcome& failOutcome(DiskRangeJobOutcome& outcome, const QString& errorText)
    {
        outcome.result.success = false;
        outcome.result.errorText = errorText;
        outcome.result.summary = errorText;
        return outcome;
    }

    // formatHexDigest：把哈希摘要转为空格分隔的大写 HEX。
    QString formatHexDigest(const QByteArray& digest)
    {
        return QString::fromLatin1(digest.toHex(' ')).toUpper();
    }

    // estimateSpeed：
    // - 根据计时器和字节数计算 MiB/s；
    // - timer 为已启动计时器，bytes 为处理字节数；
    // - 返回吞吐速度。
    double estimateSpeed(const QElapsedTimer& timer, const std::uint64_t bytes)
    {
        const qint64 elapsedMs = std::max<qint64>(1, timer.elapsed());
        return (static_cast<double>(bytes) / 1048576.0) / (static_cast<double>(elapsedMs) / 1000.0);
    }

    // safeToUInt32：把 64 位长度夹取到 DWORD 可表达范围内。
    std::uint32_t safeToUInt32(const std::uint64_t value)
    {
        return static_cast<std::uint32_t>(std::min<std::uint64_t>(
            value,
            static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max())));
    }

    // parseHexPattern：
    // - 解析 AA BB ?? 形式的十六进制搜索模式（规则与 DiskRangeTools 相同）；
    // - patternOut 接收字节模板，maskOut 接收掩码（0 表示通配，0xFF 表示精确匹配）；
    // - errorTextOut 返回失败说明；返回 true 表示解析成功。
    bool parseHexPattern(
        const QString& patternText,
        QByteArray& patternOut,
        QByteArray& maskOut,
        QString& errorTextOut)
    {
        patternOut.clear();
        maskOut.clear();
        errorTextOut.clear();

        // 统一分隔符：去掉 0x 前缀，逗号/分号/制表符都视为空格。
        QString normalized = patternText.trimmed();
        if (normalized.isEmpty())
        {
            errorTextOut = QStringLiteral("搜索模式为空。");
            return false;
        }
        normalized.replace(QStringLiteral("0x"), QString(), Qt::CaseInsensitive);
        normalized.replace(QChar(','), QChar(' '));
        normalized.replace(QChar(';'), QChar(' '));
        normalized.replace(QChar('\t'), QChar(' '));

        // 有分隔符时逐个 token 解析，每个 token 必须是两位 HEX 或 ?/??。
        const bool hasSeparators = normalized.contains(QChar(' '));
        if (hasSeparators)
        {
            const QStringList tokens = normalized.split(QChar(' '), Qt::SkipEmptyParts);
            for (const QString& token : tokens)
            {
                if (token == QStringLiteral("?") || token == QStringLiteral("??"))
                {
                    patternOut.append('\0');
                    maskOut.append('\0');
                    continue;
                }
                if (token.size() != 2)
                {
                    errorTextOut = QStringLiteral("HEX 模式 token 长度必须为 2：%1").arg(token);
                    return false;
                }
                bool ok = false;
                const int value = token.toInt(&ok, 16);
                if (!ok || value < 0 || value > 0xFF)
                {
                    errorTextOut = QStringLiteral("HEX 模式包含非法字节：%1").arg(token);
                    return false;
                }
                patternOut.append(static_cast<char>(value));
                maskOut.append(static_cast<char>(0xFF));
            }
        }
        else
        {
            // 连续 HEX 串按两位一组切分，长度必须为偶数。
            normalized.remove(QChar(' '));
            if ((normalized.size() % 2) != 0)
            {
                errorTextOut = QStringLiteral("连续 HEX 字符串长度必须为偶数。");
                return false;
            }
            for (int index = 0; index < normalized.size(); index += 2)
            {
                const QString token = normalized.mid(index, 2);
                if (token == QStringLiteral("??"))
                {
                    patternOut.append('\0');
                    maskOut.append('\0');
                    continue;
                }
                bool ok = false;
                const int value = token.toInt(&ok, 16);
                if (!ok || value < 0 || value > 0xFF)
                {
                    errorTextOut = QStringLiteral("HEX 模式包含非法字节：%1").arg(token);
                    return false;
                }
                patternOut.append(static_cast<char>(value));
                maskOut.append(static_cast<char>(0xFF));
            }
        }

        // 全部 token 都被跳过时同样视为空模式。
        if (patternOut.isEmpty())
        {
            errorTextOut = QStringLiteral("搜索模式为空。");
            return false;
        }
        return true;
    }

    // buildPattern：
    // - 按搜索模式构建字节模板和掩码；
    // - mode 控制 HEX/ASCII/UTF-16（ASCII 使用本地编码，UTF-16 使用 Qt 内部 UTF-16LE）；
    // - 返回 true 表示解析成功。
    bool buildPattern(
        const QString& patternText,
        const DiskSearchPatternMode mode,
        QByteArray& patternOut,
        QByteArray& maskOut,
        QString& errorTextOut)
    {
        if (mode == DiskSearchPatternMode::HexBytes)
        {
            return parseHexPattern(patternText, patternOut, maskOut, errorTextOut);
        }
        if (mode == DiskSearchPatternMode::AsciiText)
        {
            patternOut = patternText.toLocal8Bit();
            maskOut = QByteArray(patternOut.size(), static_cast<char>(0xFF));
        }
        else
        {
            patternOut = QByteArray(
                reinterpret_cast<const char*>(patternText.utf16()),
                patternText.size() * static_cast<int>(sizeof(char16_t)));
            maskOut = QByteArray(patternOut.size(), static_cast<char>(0xFF));
        }

        if (patternOut.isEmpty())
        {
            errorTextOut = QStringLiteral("搜索模式为空。");
            return false;
        }
        return true;
    }

    // matchesAt：检查 buffer 指定偏移是否匹配模式；mask 为 0 的位置表示通配。
    bool matchesAt(
        const QByteArray& buffer,
        const int offset,
        const QByteArray& pattern,
        const QByteArray& mask)
    {
        if (offset < 0 || offset + pattern.size() > buffer.size())
        {
            return false;
        }
        for (int index = 0; index < pattern.size(); ++index)
        {
            const auto maskValue = static_cast<unsigned char>(mask.at(index));
            if (maskValue == 0)
            {
                continue;
            }
            const auto left = static_cast<unsigned char>(buffer.at(offset + index));
            const auto right = static_cast<unsigned char>(pattern.at(index));
            if ((left & maskValue) != (right & maskValue))
            {
                return false;
            }
        }
        return true;
    }

    // readChunk：使用 DiskEditorBackend 读取一个块（Windows 存储栈，与原实现相同）。
    bool readChunk(
        const QString& devicePath,
        const std::uint64_t offsetBytes,
        const std::uint32_t bytesToRead,
        QByteArray& bytesOut,
        QString& errorTextOut)
    {
        return ks::misc::DiskEditorBackend::readBytes(
            devicePath,
            offsetBytes,
            bytesToRead,
            bytesOut,
            errorTextOut);
    }

    // writtenRangeLine：
    // - 生成“已写入多少字节、绝对范围是多少”的明细文字；
    // - offsetBytes 为导入起点，writtenBytes 为已经完整写入的字节数；
    // - 返回写给用户看的一行说明。
    QString writtenRangeLine(const std::uint64_t offsetBytes, const std::uint64_t writtenBytes)
    {
        if (writtenBytes == 0)
        {
            return QStringLiteral("未写入任何数据。");
        }
        return QStringLiteral("已写入 %1 字节，范围 %2 - %3。")
            .arg(static_cast<qulonglong>(writtenBytes))
            .arg(HexOffsetText(offsetBytes))
            .arg(HexOffsetText(offsetBytes + writtenBytes - 1));
    }
}

namespace ks::misc
{
    DiskRangeJobOutcome DiskRangeJobs::searchRange(
        const QString& devicePath,
        const std::uint64_t offsetBytes,
        const std::uint64_t lengthBytes,
        const QString& patternText,
        const DiskSearchPatternMode mode,
        const int maxResults,
        const DiskJobControl& control)
    {
        DiskRangeJobOutcome outcome;
        DiskRangeTaskResult& result = outcome.result;
        outcome.totalBytes = lengthBytes;
        if (lengthBytes == 0)
        {
            return failOutcome(outcome, QStringLiteral("搜索长度为 0。"));
        }

        // 先解析模式，解析失败不读盘。
        QByteArray pattern;
        QByteArray mask;
        QString parseError;
        if (!buildPattern(patternText, mode, pattern, mask, parseError))
        {
            return failOutcome(outcome, parseError);
        }
        const int patternSize = pattern.size();
        if (patternSize <= 0)
        {
            return failOutcome(outcome, QStringLiteral("搜索模式为空。"));
        }

        // carry 保存上一块末尾 patternSize-1 字节，保证跨块命中不丢失。
        QElapsedTimer timer;
        timer.start();
        QByteArray carry;
        std::uint64_t processed = 0;
        const int resultLimit = std::max(1, maxResults);
        control.reportProgress(0, lengthBytes);

        while (processed < lengthBytes && static_cast<int>(result.searchResults.size()) < resultLimit)
        {
            // 块边界检查停止请求，已命中的结果保留。
            if (control.cancelRequested())
            {
                outcome.canceled = true;
                break;
            }

            // 读取下一块，失败立即返回原错误文字。
            const std::uint64_t remaining = lengthBytes - processed;
            const std::uint32_t requestBytes = safeToUInt32(std::min<std::uint64_t>(remaining, kIoChunkBytes));
            QByteArray chunk;
            QString errorText;
            if (!readChunk(devicePath, offsetBytes + processed, requestBytes, chunk, errorText))
            {
                return failOutcome(outcome, QStringLiteral("搜索读取失败 @ %1：%2")
                    .arg(offsetBytes + processed)
                    .arg(errorText));
            }
            if (chunk.isEmpty())
            {
                break;
            }

            // 在 carry + 本块中逐字节匹配，直到达到结果上限。
            const QByteArray scanBuffer = carry + chunk;
            const std::uint64_t scanBase = offsetBytes + processed - static_cast<std::uint64_t>(carry.size());
            const int maxScanOffset = scanBuffer.size() - patternSize;
            for (int index = 0; index <= maxScanOffset && static_cast<int>(result.searchResults.size()) < resultLimit; ++index)
            {
                if (!matchesAt(scanBuffer, index, pattern, mask))
                {
                    continue;
                }

                const int previewStart = std::max(0, index - kPreviewBeforeBytes);
                const int previewEnd = std::min<int>(
                    static_cast<int>(scanBuffer.size()),
                    index + patternSize + kPreviewAfterBytes);
                DiskSearchResult hit;
                hit.offsetBytes = scanBase + static_cast<std::uint64_t>(index);
                hit.preview = scanBuffer.mid(previewStart, previewEnd - previewStart);
                result.searchResults.push_back(std::move(hit));
            }

            // 更新 carry 与已处理字节，并报告进度。
            const int carryBytes = std::min<int>(
                std::max(patternSize - 1, 0),
                static_cast<int>(scanBuffer.size()));
            carry = scanBuffer.right(carryBytes);
            processed += static_cast<std::uint64_t>(chunk.size());
            control.reportProgress(processed, lengthBytes);
        }

        // 汇总：停止时写明停止位置，完成时沿用原摘要文字。
        result.bytesProcessed = processed;
        result.mibPerSecond = estimateSpeed(timer, processed);
        result.detailLines << QStringLiteral("模式长度：%1 字节").arg(patternSize);
        if (outcome.canceled)
        {
            result.success = false;
            result.summary = QStringLiteral("搜索已停止：处理 %1 / %2，命中 %3 条。")
                .arg(DiskEditorBackend::formatBytes(processed))
                .arg(DiskEditorBackend::formatBytes(lengthBytes))
                .arg(static_cast<int>(result.searchResults.size()));
            return outcome;
        }
        result.success = true;
        result.summary = QStringLiteral("搜索完成：处理 %1，命中 %2 条，速度 %3 MiB/s。")
            .arg(DiskEditorBackend::formatBytes(processed))
            .arg(static_cast<int>(result.searchResults.size()))
            .arg(result.mibPerSecond, 0, 'f', 2);
        if (static_cast<int>(result.searchResults.size()) >= resultLimit)
        {
            result.detailLines << QStringLiteral("已达到最大结果数 %1，搜索提前停止。").arg(resultLimit);
        }
        return outcome;
    }

    DiskRangeJobOutcome DiskRangeJobs::hashRange(
        const QString& devicePath,
        const std::uint64_t offsetBytes,
        const std::uint64_t lengthBytes,
        const QCryptographicHash::Algorithm algorithm,
        const DiskJobControl& control)
    {
        DiskRangeJobOutcome outcome;
        DiskRangeTaskResult& result = outcome.result;
        outcome.totalBytes = lengthBytes;
        if (lengthBytes == 0)
        {
            return failOutcome(outcome, QStringLiteral("哈希长度为 0。"));
        }

        // 顺序读取并累加到哈希器。
        QCryptographicHash hasher(algorithm);
        QElapsedTimer timer;
        timer.start();
        std::uint64_t processed = 0;
        control.reportProgress(0, lengthBytes);
        while (processed < lengthBytes)
        {
            // 停止时不输出摘要：部分范围的哈希不能用于校验。
            if (control.cancelRequested())
            {
                outcome.canceled = true;
                break;
            }
            const std::uint64_t remaining = lengthBytes - processed;
            const std::uint32_t requestBytes = safeToUInt32(std::min<std::uint64_t>(remaining, kIoChunkBytes));
            QByteArray chunk;
            QString errorText;
            if (!readChunk(devicePath, offsetBytes + processed, requestBytes, chunk, errorText))
            {
                return failOutcome(outcome, QStringLiteral("哈希读取失败 @ %1：%2")
                    .arg(offsetBytes + processed)
                    .arg(errorText));
            }
            if (chunk.isEmpty())
            {
                break;
            }
            hasher.addData(chunk);
            processed += static_cast<std::uint64_t>(chunk.size());
            control.reportProgress(processed, lengthBytes);
        }

        // 汇总：完成时输出摘要与原明细，停止时只报告读取进度。
        result.bytesProcessed = processed;
        result.mibPerSecond = estimateSpeed(timer, processed);
        if (outcome.canceled)
        {
            result.success = false;
            result.summary = QStringLiteral("哈希已停止：已读取 %1 / %2，未得到哈希值。")
                .arg(DiskEditorBackend::formatBytes(processed))
                .arg(DiskEditorBackend::formatBytes(lengthBytes));
            return outcome;
        }
        result.success = true;
        result.digestBytes = hasher.result();
        result.summary = QStringLiteral("哈希完成：%1，速度 %2 MiB/s。")
            .arg(formatHexDigest(result.digestBytes))
            .arg(result.mibPerSecond, 0, 'f', 2);
        result.detailLines << QStringLiteral("处理范围：offset=%1 length=%2")
            .arg(offsetBytes)
            .arg(lengthBytes);
        return outcome;
    }

    DiskRangeJobOutcome DiskRangeJobs::exportRangeToFile(
        const QString& devicePath,
        const std::uint64_t offsetBytes,
        const std::uint64_t lengthBytes,
        const QString& filePath,
        const DiskJobControl& control)
    {
        DiskRangeJobOutcome outcome;
        DiskRangeTaskResult& result = outcome.result;
        outcome.totalBytes = lengthBytes;
        if (lengthBytes == 0)
        {
            return failOutcome(outcome, QStringLiteral("导出长度为 0。"));
        }
        QFile output(filePath);
        if (!output.open(QIODevice::WriteOnly | QIODevice::Truncate))
        {
            return failOutcome(outcome, QStringLiteral("无法打开导出文件：%1").arg(output.errorString()));
        }

        // 顺序读取磁盘块并写入镜像文件。
        QElapsedTimer timer;
        timer.start();
        std::uint64_t processed = 0;
        control.reportProgress(0, lengthBytes);
        while (processed < lengthBytes)
        {
            // 停止时保留已写出的部分，摘要会标明文件不完整。
            if (control.cancelRequested())
            {
                outcome.canceled = true;
                break;
            }
            const std::uint64_t remaining = lengthBytes - processed;
            const std::uint32_t requestBytes = safeToUInt32(std::min<std::uint64_t>(remaining, kIoChunkBytes));
            QByteArray chunk;
            QString errorText;
            if (!readChunk(devicePath, offsetBytes + processed, requestBytes, chunk, errorText))
            {
                output.close();
                return failOutcome(outcome, QStringLiteral("导出读取失败 @ %1：%2")
                    .arg(offsetBytes + processed)
                    .arg(errorText));
            }
            if (chunk.isEmpty())
            {
                break;
            }
            if (output.write(chunk) != chunk.size())
            {
                output.close();
                return failOutcome(outcome, QStringLiteral("写入导出文件失败：%1").arg(output.errorString()));
            }
            processed += static_cast<std::uint64_t>(chunk.size());
            control.reportProgress(processed, lengthBytes);
        }
        output.close();

        // 汇总：停止时写明已写出的字节数，完成时沿用原摘要文字。
        result.bytesProcessed = processed;
        result.mibPerSecond = estimateSpeed(timer, processed);
        if (outcome.canceled)
        {
            result.success = false;
            result.summary = QStringLiteral("导出已停止：已写出 %1 / %2，文件 %3 不完整。")
                .arg(DiskEditorBackend::formatBytes(processed))
                .arg(DiskEditorBackend::formatBytes(lengthBytes))
                .arg(filePath);
            return outcome;
        }
        result.success = true;
        result.summary = QStringLiteral("导出完成：%1 -> %2，速度 %3 MiB/s。")
            .arg(DiskEditorBackend::formatBytes(processed))
            .arg(filePath)
            .arg(result.mibPerSecond, 0, 'f', 2);
        return outcome;
    }

    DiskRangeJobOutcome DiskRangeJobs::importFileToRange(
        const QString& devicePath,
        const std::uint64_t offsetBytes,
        const QString& filePath,
        const std::uint32_t bytesPerSector,
        const bool requireSectorAligned,
        const DiskJobControl& control)
    {
        DiskRangeJobOutcome outcome;
        DiskRangeTaskResult& result = outcome.result;
        QFile input(filePath);
        if (!input.open(QIODevice::ReadOnly))
        {
            return failOutcome(outcome, QStringLiteral("无法打开导入文件：%1").arg(input.errorString()));
        }

        // 写盘前的全部校验与原实现一致，任何一项失败都不会写入磁盘。
        const std::uint64_t fileBytes = static_cast<std::uint64_t>(input.size());
        const std::uint32_t sectorSize = bytesPerSector == 0 ? 512U : bytesPerSector;
        outcome.totalBytes = fileBytes;
        if (fileBytes == 0)
        {
            return failOutcome(outcome, QStringLiteral("导入文件为空。"));
        }
        if (requireSectorAligned
            && ((offsetBytes % sectorSize) != 0 || (fileBytes % sectorSize) != 0))
        {
            return failOutcome(outcome, QStringLiteral("导入被拒绝：偏移和文件长度必须按 %1 字节扇区对齐。").arg(sectorSize));
        }
        if (requireSectorAligned && (kIoChunkBytes % sectorSize) != 0)
        {
            return failOutcome(outcome, QStringLiteral("导入被拒绝：内部块大小不能被 %1 字节扇区整除。").arg(sectorSize));
        }

        // 按 1 MiB 块写入；停止只在一块完整写入之后生效。
        QElapsedTimer timer;
        timer.start();
        std::uint64_t processed = 0;
        control.reportProgress(0, fileBytes);
        while (!input.atEnd())
        {
            if (control.cancelRequested())
            {
                outcome.canceled = true;
                break;
            }
            QByteArray chunk = input.read(kIoChunkBytes);
            if (chunk.isEmpty())
            {
                break;
            }

            // 写入失败时精确报告失败前已写入的范围，失败的这一块状态未知。
            QString errorText;
            if (!DiskEditorBackend::writeBytes(
                devicePath,
                offsetBytes + processed,
                chunk,
                bytesPerSector,
                false,
                errorText))
            {
                outcome.bytesWritten = processed;
                result.bytesProcessed = processed;
                failOutcome(outcome, QStringLiteral("导入写入失败 @ %1：%2")
                    .arg(offsetBytes + processed)
                    .arg(errorText));
                result.detailLines << writtenRangeLine(offsetBytes, processed);
                result.detailLines << QStringLiteral("失败的这一块（%1 起，%2 字节）可能已部分写入；已写入部分不会还原。")
                    .arg(HexOffsetText(offsetBytes + processed))
                    .arg(chunk.size());
                return outcome;
            }
            processed += static_cast<std::uint64_t>(chunk.size());
            outcome.bytesWritten = processed;
            control.reportProgress(processed, fileBytes);
        }

        // 汇总：无论完成还是停止都写明实际写入的字节数与范围。
        result.bytesProcessed = processed;
        result.mibPerSecond = estimateSpeed(timer, processed);
        if (outcome.canceled)
        {
            result.success = false;
            result.summary = QStringLiteral("导入已停止：已写入 %1 / %2 字节，其余未写入。")
                .arg(static_cast<qulonglong>(processed))
                .arg(static_cast<qulonglong>(fileBytes));
            result.detailLines << writtenRangeLine(offsetBytes, processed);
            result.detailLines << QStringLiteral("已写入部分不会还原，请重新读取磁盘确认内容。");
            return outcome;
        }
        result.success = true;
        result.summary = QStringLiteral("导入完成：%1 -> offset %2，速度 %3 MiB/s。")
            .arg(filePath)
            .arg(offsetBytes)
            .arg(result.mibPerSecond, 0, 'f', 2);
        result.detailLines << writtenRangeLine(offsetBytes, processed);
        return outcome;
    }

    DiskRangeJobOutcome DiskRangeJobs::compareRangeWithFile(
        const QString& devicePath,
        const std::uint64_t offsetBytes,
        const std::uint64_t lengthBytes,
        const QString& filePath,
        const int maxDifferences,
        const DiskJobControl& control)
    {
        DiskRangeJobOutcome outcome;
        DiskRangeTaskResult& result = outcome.result;
        QFile input(filePath);
        if (!input.open(QIODevice::ReadOnly))
        {
            return failOutcome(outcome, QStringLiteral("无法打开对比文件：%1").arg(input.errorString()));
        }

        // 只对比范围与文件长度的交集。
        const std::uint64_t compareBytes = std::min<std::uint64_t>(
            lengthBytes,
            static_cast<std::uint64_t>(input.size()));
        outcome.totalBytes = compareBytes;
        if (compareBytes == 0)
        {
            return failOutcome(outcome, QStringLiteral("对比长度为 0。"));
        }

        QElapsedTimer timer;
        timer.start();
        std::uint64_t processed = 0;
        int differences = 0;
        const int differenceLimit = std::max(1, maxDifferences);
        control.reportProgress(0, compareBytes);
        while (processed < compareBytes)
        {
            // 停止时保留已对比部分的差异计数与明细。
            if (control.cancelRequested())
            {
                outcome.canceled = true;
                break;
            }

            // 读取磁盘块，再从文件读取同样长度。
            const std::uint64_t remaining = compareBytes - processed;
            const std::uint32_t requestBytes = safeToUInt32(std::min<std::uint64_t>(remaining, kIoChunkBytes));
            QByteArray diskBytes;
            QString errorText;
            if (!readChunk(devicePath, offsetBytes + processed, requestBytes, diskBytes, errorText))
            {
                return failOutcome(outcome, QStringLiteral("对比读取失败 @ %1：%2")
                    .arg(offsetBytes + processed)
                    .arg(errorText));
            }
            const QByteArray fileBytes = input.read(diskBytes.size());
            const int compareSize = std::min(diskBytes.size(), fileBytes.size());

            // 逐字节比较，超过记录上限后只计数不再写明细。
            for (int index = 0; index < compareSize; ++index)
            {
                if (diskBytes.at(index) == fileBytes.at(index))
                {
                    continue;
                }
                ++differences;
                if (result.detailLines.size() < differenceLimit)
                {
                    result.detailLines << QStringLiteral("差异 @ %1：磁盘=%2 文件=%3")
                        .arg(offsetBytes + processed + static_cast<std::uint64_t>(index))
                        .arg(static_cast<unsigned int>(static_cast<unsigned char>(diskBytes.at(index))), 2, 16, QChar('0'))
                        .arg(static_cast<unsigned int>(static_cast<unsigned char>(fileBytes.at(index))), 2, 16, QChar('0'))
                        .toUpper();
                }
            }
            processed += static_cast<std::uint64_t>(compareSize);
            control.reportProgress(processed, compareBytes);
            if (compareSize == 0)
            {
                break;
            }
        }

        // 汇总：停止与完成分别给出摘要，长度不一致提示保持原文字。
        result.bytesProcessed = processed;
        result.failureCount = differences;
        result.mibPerSecond = estimateSpeed(timer, processed);
        if (outcome.canceled)
        {
            result.success = false;
            result.summary = QStringLiteral("对比已停止：已对比 %1 / %2，发现 %3 处字节差异。")
                .arg(DiskEditorBackend::formatBytes(processed))
                .arg(DiskEditorBackend::formatBytes(compareBytes))
                .arg(differences);
        }
        else
        {
            result.success = true;
            result.summary = differences == 0
                ? QStringLiteral("对比完成：完全一致，处理 %1。").arg(DiskEditorBackend::formatBytes(processed))
                : QStringLiteral("对比完成：发现 %1 处字节差异，处理 %2。").arg(differences).arg(DiskEditorBackend::formatBytes(processed));
        }
        if (static_cast<std::uint64_t>(input.size()) != lengthBytes)
        {
            result.detailLines << QStringLiteral("提示：文件长度 %1 与指定长度 %2 不一致，仅对比交集。")
                .arg(input.size())
                .arg(lengthBytes);
        }
        return outcome;
    }

    DiskRangeJobOutcome DiskRangeJobs::scanReadableBlocks(
        const QString& devicePath,
        const std::uint64_t offsetBytes,
        const std::uint64_t lengthBytes,
        const std::uint32_t blockBytes,
        const DiskJobControl& control)
    {
        DiskRangeJobOutcome outcome;
        DiskRangeTaskResult& result = outcome.result;
        outcome.totalBytes = lengthBytes;
        if (lengthBytes == 0)
        {
            return failOutcome(outcome, QStringLiteral("扫描长度为 0。"));
        }

        // 块大小夹取到 512 B ~ 8 MiB，与原实现相同。
        const std::uint32_t effectiveBlockBytes = std::clamp<std::uint32_t>(
            blockBytes == 0 ? kIoChunkBytes : blockBytes,
            512U,
            kIoChunkBytes * 8U);
        QElapsedTimer timer;
        timer.start();
        std::uint64_t processed = 0;
        int failedBlocks = 0;
        control.reportProgress(0, lengthBytes);

        while (processed < lengthBytes)
        {
            // 停止时保留已扫描部分的失败块统计。
            if (control.cancelRequested())
            {
                outcome.canceled = true;
                break;
            }

            // 读取失败的块计数并跳过，继续扫描后面的块。
            const std::uint64_t remaining = lengthBytes - processed;
            const std::uint32_t requestBytes = safeToUInt32(std::min<std::uint64_t>(remaining, effectiveBlockBytes));
            QByteArray chunk;
            QString errorText;
            if (!readChunk(devicePath, offsetBytes + processed, requestBytes, chunk, errorText))
            {
                ++failedBlocks;
                if (result.detailLines.size() < kMaxScanFailureLines)
                {
                    result.detailLines << QStringLiteral("读取失败块 @ %1 length=%2：%3")
                        .arg(offsetBytes + processed)
                        .arg(requestBytes)
                        .arg(errorText);
                }
                processed += requestBytes;
                control.reportProgress(processed, lengthBytes);
                continue;
            }
            processed += static_cast<std::uint64_t>(chunk.size());
            control.reportProgress(processed, lengthBytes);
            if (chunk.isEmpty())
            {
                break;
            }
        }

        // 汇总：停止时写明已扫描部分，完成时沿用原摘要文字。
        result.bytesProcessed = processed;
        result.failureCount = failedBlocks;
        result.mibPerSecond = estimateSpeed(timer, processed);
        if (outcome.canceled)
        {
            result.success = false;
            result.summary = QStringLiteral("读扫已停止：已扫描 %1 / %2，发现 %3 个读取失败块。")
                .arg(DiskEditorBackend::formatBytes(processed))
                .arg(DiskEditorBackend::formatBytes(lengthBytes))
                .arg(failedBlocks);
            return outcome;
        }
        result.success = failedBlocks == 0;
        result.summary = failedBlocks == 0
            ? QStringLiteral("读扫完成：未发现读取失败块，速度 %1 MiB/s。").arg(result.mibPerSecond, 0, 'f', 2)
            : QStringLiteral("读扫完成：发现 %1 个读取失败块，速度 %2 MiB/s。").arg(failedBlocks).arg(result.mibPerSecond, 0, 'f', 2);
        return outcome;
    }
}
