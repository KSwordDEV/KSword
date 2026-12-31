#pragma once

#include "SegmentFormat.h"

#include <filesystem>
#include <functional>
#include <memory>

namespace ks::cli::behavior_analysis::archive {

enum class SegmentScanStatus {
    FramingComplete,
    Truncated,
    Corrupt,
    Unsupported,
    IoError,
    Stopped,
};

// Output only. The reader supplies the exact bytes read from its original
// handle, never a caller-supplied replacement for the segment.
using SegmentSnapshotVisitor = std::function<void(std::shared_ptr<const std::uint8_t[]>, std::size_t)>;

struct SegmentScanOptions {
    std::optional<SegmentIdentity> expectedIdentity;
    // 调用方可传 checkpoint 的段内字节端点。省略时以打开后的文件大小为扫描边界。
    std::optional<std::uint64_t> endOffset;
    std::optional<std::uint64_t> previousSequence;
    const SegmentSnapshotVisitor* snapshot = nullptr;
};

struct SegmentScanResult {
    SegmentScanStatus status = SegmentScanStatus::FramingComplete;
    SegmentError error;
    std::optional<SegmentHeader> header;
    bool fileSizeKnown = false;
    std::uint64_t fileBytes = 0;
    std::uint64_t framedBytes = 0;
    // 本层只检查封装，始终为 nullopt。语义可读端点由调用方独立验证和维护。
    std::optional<std::uint64_t> interpretedBytes;
    std::uint64_t blockCount = 0;
    std::optional<std::uint64_t> lastBlockOrdinal;
    std::optional<std::uint64_t> lastSequence;
    std::uint64_t requiredRecordCount = 0;
    // 仅统计目录外的编号或 v1 以外的版本。目录内的必需记录也需要语义验证。
    std::uint64_t unsupportedOptionalRecords = 0;
    std::uint64_t unsupportedRequiredRecords = 0;
    std::uint64_t snapshotBytes = 0; // Live I/O statistic only. Never qualifies a block or boundary.
};

// 整块验证后回调。RecordView 及 payload 有效期至回调返回，返回 false 可停止扫描。
// 所有 RecordView 均为原字节。调用方验证 RawRecord/CanonicalEvent v1 正文，并核对必需类型是否确有解码器。
using SegmentBlockVisitor = std::function<bool(const BlockInfo&, const std::vector<RecordView>&)>;

// 从段头只读扫描，在首个无法校验封装的块终止。FramingComplete 表示给定边界的字节封装完整。
SegmentScanResult ScanSegment(const std::filesystem::path& path,
                              const SegmentScanOptions& options = {},
                              const SegmentBlockVisitor& visitor = {});

// 借用调用方已验证的同步 Win32 文件句柄。扫描从文件头开始并推进文件位置。
// 调用方保持文件打开，并保证扫描期间独占使用此句柄的文件位置。
SegmentScanResult ScanOpenSegment(void* fileHandle,
                                  const SegmentScanOptions& options = {},
                                  const SegmentBlockVisitor& visitor = {});

} // namespace ks::cli::behavior_analysis::archive
