#pragma once

// ============================================================
// FileAnalysisResultWindow.h
// 作用：
// - 文件页右键“计算哈希值 / 计算熵值”完成（或中途停止）后，
//   把逐文件结果展示在独立结果窗口里；
// - 每个文件一行：路径、状态、各算法的哈希值或熵值、失败原因；
// - 结果表沿用共享表格操作条（复制全部 / 导出）与右键复制菜单。
// ============================================================

#include <QString>
#include <QStringList>

#include <cstdint>
#include <vector>

class QWidget;

namespace ks::fileui
{
    // FileAnalysisRecord：单个文件的计算结果，由后台计算线程按值填写。
    struct FileAnalysisRecord
    {
        QString path;                // path：文件完整路径（原生分隔符，原样展示，不翻译）。
        bool succeeded = false;      // succeeded：true 表示已算完；false 表示读取失败。
        QStringList values;          // values：哈希模式依次为 MD5 / SHA-1 / SHA-256 十六进制；熵值模式为一个保留 4 位小数的数。
        std::uint32_t errorCode = 0; // errorCode：失败时的 Win32 错误码；成功时为 0。
        QString systemMessage;       // systemMessage：失败时系统给出的错误说明（随系统语言，已去掉末尾句号），可能为空。
    };

    // FileAnalysisOutcome：一轮右键计算的全部结果，完成回调在界面线程交给结果窗口。
    struct FileAnalysisOutcome
    {
        bool hash = true;                        // hash：true 为哈希值，false 为熵值。
        bool canceled = false;                   // canceled：用户中途点了停止。
        int requestedCount = 0;                  // requestedCount：本轮右键选中的项目总数（含文件夹）。
        int skippedCount = 0;                    // skippedCount：跳过的文件夹或已不存在的项目数。
        std::vector<FileAnalysisRecord> records; // records：按计算顺序排列的逐文件结果（只含已算完或已确认失败的文件）。
    };

    // ShowFileAnalysisResultWindow 作用：打开非模态的结果窗口，展示本轮逐文件结果。
    // 调用方式：只在界面线程调用，例如右键计算的完成回调里：
    //           ks::fileui::ShowFileAnalysisResultWindow(this, outcome);
    // 传入 owner：父窗口（文件页），父窗口销毁时结果窗口一并销毁；outcome：本轮结果。
    // 传出：无；窗口关闭时自行释放。
    void ShowFileAnalysisResultWindow(QWidget* owner, const FileAnalysisOutcome& outcome);
}
