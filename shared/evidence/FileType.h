#pragma once

// ============================================================
// FileType.h
// 作用：按文件内容识别类型，并提供落地文件处理用到的扩展名工具。
// 只看开头的固定标记，不看扩展名：改过扩展名的可执行文件仍会识别成可执行文件。
// 约束：纯计算，不依赖 Qt 与 Win32。
// ============================================================

#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace Ksword::Evidence
{
    // IdentifyFileType：识别文件类型，返回稳定键：
    //   pe、elf、zip、rar、7z、gzip、cab、pdf、ole（旧版 Office 与 MSI）、lnk、png、jpeg、gif、sqlite、
    //   registry-hive、evtx、script（以 #! 开头）、text、empty、unknown。
    // 传入 head：文件开头，至少给 512 字节，文件更短时给全部。
    std::string_view IdentifyFileType(std::span<const std::uint8_t> head);

    // FileExtension：取小写扩展名（含点），没有扩展名时返回空串。
    std::string FileExtension(std::string_view path);

    // IsExecutableExtension：扩展名是否可以直接运行（exe、dll、sys、scr、bat、cmd、ps1、vbs、js 等）。
    // 传入 lowerExtension：FileExtension 的结果。
    bool IsExecutableExtension(std::string_view lowerExtension);
}
