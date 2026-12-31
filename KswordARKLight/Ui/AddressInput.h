#pragma once

#include "../Core/Win32Lean.h"

#include <cstdint>
#include <limits>
#include <string>

namespace Ksword::Ui {

// AddressParseOptions 控制地址解析规则。
// 统一约定：地址一律按十六进制解析，可带 0x 前缀；如确需十进制，写成 WinDbg 风格的“0n123”。
struct AddressParseOptions {
    bool allowZero = false;            // 是否允许 0 地址；读写内存的起点一般不允许。
    bool allowDecimalPrefix = true;    // 是否接受“0n”前缀表示十进制。
    std::wstring fieldName = L"地址";  // 错误提示里的字段名，例如“起始地址”“断点地址”。
};

// ParseAddressText 解析地址文本。
// 调用方式：
//   std::uint64_t address = 0; std::wstring error;
//   if (!ParseAddressText(ReadText(edit), address, &error)) { SetStatus(error); return; }
// 入参：text 为用户输入（允许前后空格、0x 前缀、WinDbg 的 ` 分隔符与 _ 分隔符）；
//       value 接收结果；error 非空时接收中文错误原因；options 为解析规则。
// 返回：成功为 true；失败为 false 且 value 不变。
bool ParseAddressText(const std::wstring& text, std::uint64_t& value, std::wstring* error = nullptr,
    const AddressParseOptions& options = {});

// FormatAddress 把地址写成“0x7FF6A1B2C3D4”（大写、无补零）。
std::wstring FormatAddress(std::uint64_t value);

// FormatAddressPadded 把地址写成固定 16 位“0x00007FF6A1B2C3D4”，用于需要列对齐的表格。
std::wstring FormatAddressPadded(std::uint64_t value);

// FormatAddressEcho 生成输入框旁的回显“= 0x7FF6A1B2C3D4”。
std::wstring FormatAddressEcho(std::uint64_t value);

// CountParseOptions 控制数量（字节数、条数等）解析规则。
// 统一约定：数量按十进制解析；显式写 0x 前缀时才按十六进制。
struct CountParseOptions {
    std::uint64_t minimum = 1;                                              // 允许的最小值（含）。
    std::uint64_t maximum = (std::numeric_limits<std::uint64_t>::max)();    // 允许的最大值（含）。
    std::wstring fieldName = L"字节数";                                      // 错误提示里的字段名。
    bool allowHexPrefix = true;                                             // 是否接受 0x 前缀。
};

// ParseDecimalCount 解析数量文本。
// 调用方式：
//   CountParseOptions options; options.maximum = 1024 * 1024; options.fieldName = L"读取长度";
//   if (!ParseDecimalCount(ReadText(edit), bytes, &error, options)) { ... }
// 入参：text 允许前后空格与千位分隔符“,”“_”；value 接收结果；error 接收中文错误原因。
// 返回：成功且在 [minimum, maximum] 内为 true。
bool ParseDecimalCount(const std::wstring& text, std::uint64_t& value, std::wstring* error = nullptr,
    const CountParseOptions& options = {});

// FormatCount 把数量写成带千位分隔符的十进制，例如“4,096”。
std::wstring FormatCount(std::uint64_t value);

// FormatCountEcho 生成数量回显“= 4,096 字节（0x1000）”；unit 为空时不写单位。
std::wstring FormatCountEcho(std::uint64_t value, const std::wstring& unit = L"字节");

// FormatReadableSize 把字节数写成易读大小：小于 1 KB 写“512 字节”，小于 1 MB 写“12.5 KB”，更大写“1.94 MB”/“2.10 GB”。
// 用于模块大小、区域大小等展示；精确值请另用 FormatCount 或 FormatAddress。
std::wstring FormatReadableSize(std::uint64_t bytes);

// ReadControlText 读取任意窗口的完整文本（不截断）。入参为空句柄时返回空串。
std::wstring ReadControlText(HWND control);

// UpdateAddressEcho 读取地址输入框并把回显或错误写到旁边的标签。
// 调用方式：在页面 WM_COMMAND 收到该输入框 EN_CHANGE 时调用
//   UpdateAddressEcho(page.addressEdit, page.addressEcho);
// 入参：edit 为地址输入框；echoLabel 为回显标签（可为空）；options 为解析规则。
// 返回：当前文本能否解析；输入为空时标签清空并返回 false。
bool UpdateAddressEcho(HWND edit, HWND echoLabel, const AddressParseOptions& options = {});

// UpdateCountEcho 与 UpdateAddressEcho 相同，用于数量输入框；unit 为回显单位。
bool UpdateCountEcho(HWND edit, HWND echoLabel, const CountParseOptions& options = {},
    const std::wstring& unit = L"字节");

} // namespace Ksword::Ui
