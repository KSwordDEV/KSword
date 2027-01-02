#pragma once

// ============================================================
// DroppedFiles.h
// 作用：把采样里保存的落地文件整理成“每个文件一项”的清单，附哈希、类型与 PE 静态信息。
// 背景：程序分多次写同一个文件时，归档里会有多份中间内容；分析人员关心的是最后写成的样子。
// 规则：
// - 同一进程写的同一路径合并成一项，取最后一份完整内容，versions 说明一共保存过几份；
// - 内容只取自归档，不读磁盘上的当前文件；超过 kStaticFileLimit 的文件只列出归档时算好的 SHA-256；
// - 归档后段损坏时，前面已核验的文件照常返回，status 说明原因。
// 线程：在调用方的后台线程同步执行。
// ============================================================

#include "FileArtifact.h"
#include "StaticFileFacts.h"

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Ksword::BehaviorAnalysis {

// DroppedFile：一个落地文件。
struct DroppedFile {
    FileArtifact artifact;                 // 采用的那一份记录，不含内容。
    std::string path;                      // 显示用路径：去掉 \\?\ 前缀，没有采到时为空。
    std::uint32_t versions = 1;            // 归档里保存过的份数。
    std::uint64_t first = 0;               // 第一次写入的时间。
    std::optional<StaticFileFacts> facts;  // 静态信息；没有分析时为空。
    std::string skipped;                   // 没有分析的原因键：incomplete（没有完整内容）、too-large、read-failed。
};

// DroppedFileList：清单。
struct DroppedFileList {
    ProjectResult status;           // 首个读取错误；采样没有落地文件时为成功且清单为空。
    std::vector<DroppedFile> files; // 按第一次写入时间排列。
    bool canceled = false;          // 用户取消。
};

// CollectDroppedFiles：读取并分析一个采样的落地文件。
// 传入 artifacts：ListFileArtifacts 的结果，空指针表示由本函数读取；isCanceled：取消查询，可空。
DroppedFileList CollectDroppedFiles(const ProjectDocument& project, std::string_view sampleId,
    const std::vector<FileArtifact>* artifacts = nullptr, const std::function<bool()>& isCanceled = {});

} // namespace Ksword::BehaviorAnalysis
