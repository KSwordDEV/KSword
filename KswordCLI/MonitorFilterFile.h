#pragma once

#include "CommandRegistry.h"
#include <Windows.h>
#include <filesystem>
#include <fstream>
#include <stdexcept>

namespace ks::cli {

// 默认配置与正式程序共用 exe/config；显式路径由命令调用方提供。
inline std::filesystem::path monitorFilterPath(const Args& args, const wchar_t* name)
{
    if (args.has(L"--path")) return std::filesystem::absolute(args.require(L"--path"));
    std::wstring executable(32768, L'\0'); // 正式 CLI 的所在目录。
    const auto length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
    if (!length || length >= executable.size()) throw std::runtime_error("CLI path unavailable");
    executable.resize(length);
    return std::filesystem::path(executable).parent_path() / L"config" / name;
}

// 读取既有配置原字节；后续调用原编解码器校验，不生成另一套配置格式。
inline std::string readMonitorFilterFile(const std::filesystem::path& path)
{
    std::error_code error; // 文件大小读取错误不得被解释为空配置。
    const auto size = std::filesystem::file_size(path, error);
    if (error || !size || size > 4u * 1024u * 1024u) throw std::invalid_argument("filter file must be 1..4 MiB");
    std::ifstream file(path, std::ios::binary); // 固定本次输入快照。
    std::string data(static_cast<std::size_t>(size), '\0');
    if (!file || !file.read(data.data(), static_cast<std::streamsize>(data.size())) ||
        file.peek() != std::char_traits<char>::eof()) throw std::invalid_argument("cannot read complete filter file");
    return data;
}

// 导入/导出复制已经完整校验的原格式快照；同目录临时文件成功关闭后才替换目的文件。
inline void writeMonitorFilterFile(const std::filesystem::path& path, const std::string& data)
{
    std::filesystem::create_directories(path.parent_path());
    auto temporary = path; // 仅本次命令使用的同目录原子发布文件。
    temporary += L".cli-" + std::to_wstring(GetCurrentProcessId()) + L".tmp";
    const auto file = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) throw std::runtime_error("cannot create filter publication file");
    DWORD written = 0; // Windows 实际写入字节数。
    const bool saved = WriteFile(file, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) &&
        written == data.size() && FlushFileBuffers(file);
    const bool closed = CloseHandle(file) != FALSE;
    if (!saved || !closed || !MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(temporary.c_str());
        throw std::runtime_error("cannot publish filter file");
    }
}

// 查询以 JSON 原对象返回，宽字符转换只影响输出，不修改配置字节。
inline Json monitorFilterDocument(std::string data)
{
    if (data.size() >= 3 && data.compare(0, 3, "\xef\xbb\xbf") == 0) data.erase(0, 3);
    const auto count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data.data(), static_cast<int>(data.size()), nullptr, 0);
    if (!count) throw std::invalid_argument("invalid filter UTF-8");
    Json result; // 调用方已经用原格式解析器确认它是有效 JSON 对象。
    result.text.resize(count);
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data.data(), static_cast<int>(data.size()), result.text.data(), count);
    result.display = result.text;
    return result;
}

} // namespace ks::cli
