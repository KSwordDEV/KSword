#include "FileType.h"

#include <algorithm>
#include <array>
#include <utility>

namespace Ksword::Evidence
{
std::string_view IdentifyFileType(std::span<const std::uint8_t> head)
{
    using namespace std::string_view_literals;
    if (head.empty())
    {
        return "empty";
    }
    constexpr std::array<std::pair<std::string_view, std::string_view>, 17> signatures{{{"\x7F" "ELF"sv, "elf"}, {"PK\x03\x04"sv, "zip"},
        {"Rar!\x1A\x07"sv, "rar"}, {"7z\xBC\xAF\x27\x1C"sv, "7z"}, {"\x1F\x8B\x08"sv, "gzip"}, {"MSCF"sv, "cab"}, {"%PDF-"sv, "pdf"},
        {"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"sv, "ole"}, {"\x4C\x00\x00\x00\x01\x14\x02\x00"sv, "lnk"}, {"\x89PNG\r\n\x1A\n"sv, "png"},
        {"\xFF\xD8\xFF"sv, "jpeg"}, {"GIF87a"sv, "gif"}, {"GIF89a"sv, "gif"}, {"SQLite format 3\x00"sv, "sqlite"}, {"regf"sv, "registry-hive"},
        {"ElfFile\x00"sv, "evtx"}, {"#!"sv, "script"}}}; // 开头标记与类型。
    const std::string_view text(reinterpret_cast<const char*>(head.data()), head.size()); // 按字符比较。
    for (const auto& [prefix, type] : signatures)
    {
        if (text.starts_with(prefix))
        {
            return type;
        }
    }
    // PE：MZ 开头并且偏移 0x3C 指向 PE 标记；给出的内容不够长时只凭 MZ 判断。
    if (text.starts_with("MZ"))
    {
        if (head.size() < 0x40)
        {
            return "pe";
        }
        const std::size_t offset = head[0x3C] | head[0x3D] << 8 | head[0x3E] << 16 | static_cast<std::size_t>(head[0x3F]) << 24; // PE 头位置。
        return offset + 4 > head.size() || text.substr(offset, 4) == "PE\0\0"sv ? "pe" : "unknown";
    }
    // 文本：UTF-16 标记，或者没有空字符且几乎没有控制字符。
    if (text.starts_with("\xFF\xFE"sv) || text.starts_with("\xFE\xFF"sv) || text.starts_with("\xEF\xBB\xBF"sv))
    {
        return "text";
    }
    const auto sample = head.first((std::min)(head.size(), std::size_t{512})); // 判断用的前一段。
    const auto control = std::count_if(sample.begin(), sample.end(), [](std::uint8_t c)
    {
        return c < 0x20 && c != '\t' && c != '\r' && c != '\n'; // 正常文本里不出现的控制字符。
    });
    return control == 0 ? "text" : "unknown";
}

std::string FileExtension(std::string_view path)
{
    const auto name = path.substr(path.find_last_of("\\/") + 1); // 文件名；找不到分隔符时 npos + 1 等于 0。
    const auto dot = name.rfind('.');
    std::string extension{dot == name.npos ? std::string_view() : name.substr(dot)}; // 含点的扩展名。
    std::transform(extension.begin(), extension.end(), extension.begin(), [](char c)
    {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c;
    });
    return extension;
}

bool IsExecutableExtension(std::string_view lowerExtension)
{
    constexpr std::array<std::string_view, 22> extensions{".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".msi", ".bat",
        ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".jar", ".reg", ".msc"}; // 双击或由宿主直接执行的类型。
    return std::find(extensions.begin(), extensions.end(), lowerExtension) != extensions.end();
}
}
