#pragma once

// ============================================================
// DiskRawPeAnalysisDialog.h
// 作用：
// - 文件系统取证页“分析并反汇编原始 PE…”的结果窗口；
// - 原先内联在取证面板的回投 lambda 中，为给进度与停止逻辑腾出位置而独立成模块，
//   窗口内容、按钮与反汇编入口的行为保持不变。
// ============================================================

#include "../../ksword/file/pe_analyzer.h"

#include <QString>

#include <cstdint>
#include <vector>

class QWidget;

namespace ks::misc
{
    // showRawPeAnalysisDialog：
    // - 调用方式：主线程在原始 PE 读取并解析完成后调用，函数内部模态显示窗口直到用户关闭；
    // - 传入：parent 为父控件；sourcePath 为分区内原始文件路径；fileBytes 为完整文件字节；
    //   analysis 为 AnalyzePeBytes 的解析结果；
    // - 返回：无。入口点合法时提供“反汇编入口点”按钮，最多反汇编 64 KiB。
    void showRawPeAnalysisDialog(
        QWidget* parent,
        const QString& sourcePath,
        const std::vector<std::uint8_t>& fileBytes,
        const ks::file::PeAnalysisResult& analysis);
}
