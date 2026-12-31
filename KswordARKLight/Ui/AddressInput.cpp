#include "AddressInput.h"

#include <cstdio>
#include <cwctype>
#include <cwchar>
#include <iterator>
#include <utility>

namespace Ksword::Ui {
namespace {

// kMaxUnsigned 是 64 位无符号整数上限，用于溢出检查。
constexpr std::uint64_t kMaxUnsigned = (std::numeric_limits<std::uint64_t>::max)();

// TrimText 去掉首尾空白字符。入参为原文本；返回裁剪后的新文本。
std::wstring TrimText(const std::wstring& text)
{
    std::size_t begin = 0;            // 第一个非空白字符位置。
    std::size_t end = text.size();    // 最后一个非空白字符之后的位置。
    while (begin < end && std::iswspace(text[begin]) != 0) {
        ++begin;
    }
    while (end > begin && std::iswspace(text[end - 1U]) != 0) {
        --end;
    }
    return text.substr(begin, end - begin);
}

// HexDigitValue 把一个字符换算成十六进制数值。
// 入参：ch 为待检查字符；返回 0-15，非十六进制字符返回 -1。
int HexDigitValue(const wchar_t ch)
{
    if (ch >= L'0' && ch <= L'9') {
        return static_cast<int>(ch - L'0');
    }
    if (ch >= L'a' && ch <= L'f') {
        return static_cast<int>(ch - L'a') + 10;
    }
    if (ch >= L'A' && ch <= L'F') {
        return static_cast<int>(ch - L'A') + 10;
    }
    return -1;
}

// StartsWithPrefix 判断文本是否以两字符前缀开头（大小写不敏感）。
// 入参：text 为输入；lower 为小写前缀（如 L"0x"）；返回是否匹配。
bool StartsWithPrefix(const std::wstring& text, const wchar_t* lower)
{
    return text.size() >= 2U && text[0] == lower[0] &&
        static_cast<wchar_t>(std::towlower(text[1])) == lower[1];
}

// DigitParseResult 表示底层数字扫描的三种结果。
enum class DigitParseResult {
    Ok,        // 成功得到数值。
    Invalid,   // 出现非法字符或没有任何数字。
    Overflow   // 数值超过 64 位。
};

// ParseDigits 按指定进制扫描数字串，跳过允许的分隔符。
// 入参：digits 为不含前缀的数字串；radix 为 10 或 16；separators 为可跳过的分隔字符集合；
//       value 接收结果。返回：扫描结果枚举。
DigitParseResult ParseDigits(const std::wstring& digits, const unsigned radix, const wchar_t* separators,
    std::uint64_t& value)
{
    std::uint64_t accumulated = 0;  // 已累计的数值。
    bool anyDigit = false;          // 是否至少出现过一个有效数字。
    for (const wchar_t ch : digits) {
        // 分隔符只用于阅读，不参与数值计算。
        if (separators && std::wcschr(separators, ch) != nullptr) {
            continue;
        }
        const int digit = radix == 16U ? HexDigitValue(ch) : (ch >= L'0' && ch <= L'9' ? static_cast<int>(ch - L'0') : -1);
        if (digit < 0) {
            return DigitParseResult::Invalid;
        }
        // 乘法与加法前分别检查是否会越过 64 位上限。
        if (accumulated > (kMaxUnsigned - static_cast<std::uint64_t>(digit)) / radix) {
            return DigitParseResult::Overflow;
        }
        accumulated = accumulated * radix + static_cast<std::uint64_t>(digit);
        anyDigit = true;
    }
    if (!anyDigit) {
        return DigitParseResult::Invalid;
    }
    value = accumulated;
    return DigitParseResult::Ok;
}

// SetError 在 error 非空时写入错误文字，统一处理可选输出参数。
void SetError(std::wstring* error, std::wstring message)
{
    if (error) {
        *error = std::move(message);
    }
}

} // namespace

bool ParseAddressText(const std::wstring& text, std::uint64_t& value, std::wstring* error,
    const AddressParseOptions& options)
{
    const std::wstring trimmed = TrimText(text); // 去掉首尾空白后的输入。
    if (trimmed.empty()) {
        SetError(error, L"请输入" + options.fieldName + L"（十六进制，可带 0x 前缀）");
        return false;
    }

    std::uint64_t parsed = 0;                         // 解析出的数值，成功后才写回 value。
    DigitParseResult result = DigitParseResult::Ok;   // 底层扫描结果。
    // 显式“0n”前缀按十进制解析；其余一律按十六进制（0x 前缀可省略）。
    if (options.allowDecimalPrefix && StartsWithPrefix(trimmed, L"0n")) {
        result = ParseDigits(trimmed.substr(2), 10U, L"`_", parsed);
        if (result == DigitParseResult::Invalid) {
            SetError(error, options.fieldName + L"在 0n 之后只能是十进制数字");
            return false;
        }
    } else {
        const std::wstring digits = StartsWithPrefix(trimmed, L"0x") ? trimmed.substr(2) : trimmed;
        result = ParseDigits(digits, 16U, L"`_", parsed);
        if (result == DigitParseResult::Invalid) {
            SetError(error, options.fieldName + L"只能包含十六进制数字 0-9、A-F，可带 0x 前缀");
            return false;
        }
    }
    if (result == DigitParseResult::Overflow) {
        SetError(error, options.fieldName + L"超出 64 位范围");
        return false;
    }
    if (parsed == 0U && !options.allowZero) {
        SetError(error, options.fieldName + L"不能为 0");
        return false;
    }
    value = parsed;
    return true;
}

std::wstring FormatAddress(const std::uint64_t value)
{
    wchar_t buffer[24] = {}; // “0x” + 最多 16 位十六进制 + 结尾 0。
    const int written = std::swprintf(buffer, std::size(buffer), L"0x%llX", static_cast<unsigned long long>(value));
    return written > 0 ? std::wstring(buffer, static_cast<std::size_t>(written)) : L"0x0";
}

std::wstring FormatAddressPadded(const std::uint64_t value)
{
    wchar_t buffer[24] = {}; // 固定 16 位补零的地址缓冲。
    const int written = std::swprintf(buffer, std::size(buffer), L"0x%016llX", static_cast<unsigned long long>(value));
    return written > 0 ? std::wstring(buffer, static_cast<std::size_t>(written)) : L"0x0000000000000000";
}

std::wstring FormatAddressEcho(const std::uint64_t value)
{
    return L"= " + FormatAddress(value);
}

bool ParseDecimalCount(const std::wstring& text, std::uint64_t& value, std::wstring* error,
    const CountParseOptions& options)
{
    const std::wstring trimmed = TrimText(text); // 去掉首尾空白后的输入。
    if (trimmed.empty()) {
        SetError(error, L"请输入" + options.fieldName);
        return false;
    }

    std::uint64_t parsed = 0;                         // 解析出的数值。
    DigitParseResult result = DigitParseResult::Ok;   // 底层扫描结果。
    // 只有显式 0x 前缀才按十六进制，避免“10”被误读成 16。
    if (options.allowHexPrefix && StartsWithPrefix(trimmed, L"0x")) {
        result = ParseDigits(trimmed.substr(2), 16U, L"`_", parsed);
        if (result == DigitParseResult::Invalid) {
            SetError(error, options.fieldName + L"在 0x 之后只能是十六进制数字 0-9、A-F");
            return false;
        }
    } else {
        result = ParseDigits(trimmed, 10U, L",_", parsed);
        if (result == DigitParseResult::Invalid) {
            SetError(error, options.allowHexPrefix
                ? options.fieldName + L"只能是十进制整数；十六进制请加 0x 前缀"
                : options.fieldName + L"只能是十进制整数");
            return false;
        }
    }
    if (result == DigitParseResult::Overflow) {
        SetError(error, options.fieldName + L"超出范围");
        return false;
    }

    // 范围检查：没有设置上限时只提示下限，避免出现一长串 64 位上限数字。
    if (parsed < options.minimum || parsed > options.maximum) {
        if (options.maximum == kMaxUnsigned) {
            SetError(error, options.fieldName + L"不能小于 " + FormatCount(options.minimum));
        } else {
            SetError(error, options.fieldName + L"必须在 " + FormatCount(options.minimum) + L" 到 " +
                FormatCount(options.maximum) + L" 之间");
        }
        return false;
    }
    value = parsed;
    return true;
}

std::wstring FormatCount(const std::uint64_t value)
{
    const std::wstring digits = std::to_wstring(value); // 不含分隔符的十进制文本。
    std::wstring grouped;                               // 插入千位分隔符后的文本。
    grouped.reserve(digits.size() + digits.size() / 3U);
    // 从左到右复制，每当剩余位数是 3 的倍数（且不在开头）时插入逗号。
    for (std::size_t index = 0; index < digits.size(); ++index) {
        if (index != 0U && (digits.size() - index) % 3U == 0U) {
            grouped.push_back(L',');
        }
        grouped.push_back(digits[index]);
    }
    return grouped;
}

std::wstring FormatCountEcho(const std::uint64_t value, const std::wstring& unit)
{
    std::wstring text = L"= " + FormatCount(value); // 十进制主值。
    if (!unit.empty()) {
        text += L" " + unit;
    }
    // 括号里附十六进制，方便和地址、偏移对照。
    text += L"（" + FormatAddress(value) + L"）";
    return text;
}

std::wstring FormatReadableSize(const std::uint64_t bytes)
{
    constexpr double kKilo = 1024.0;                 // 1 KB 的字节数。
    constexpr double kMega = 1024.0 * 1024.0;        // 1 MB 的字节数。
    constexpr double kGiga = 1024.0 * 1024.0 * 1024.0; // 1 GB 的字节数。
    const double value = static_cast<double>(bytes); // 浮点形式的字节数。
    wchar_t buffer[48] = {};                         // 格式化缓冲。
    int written = 0;                                 // 实际写入字符数。
    // 按量级选单位：字节用整数，KB 保留一位小数，MB/GB 保留两位小数。
    if (bytes < 1024U) {
        return std::to_wstring(bytes) + L" 字节";
    }
    if (value < kMega) {
        written = std::swprintf(buffer, std::size(buffer), L"%.1f KB", value / kKilo);
    } else if (value < kGiga) {
        written = std::swprintf(buffer, std::size(buffer), L"%.2f MB", value / kMega);
    } else {
        written = std::swprintf(buffer, std::size(buffer), L"%.2f GB", value / kGiga);
    }
    return written > 0 ? std::wstring(buffer, static_cast<std::size_t>(written)) : std::to_wstring(bytes) + L" 字节";
}

std::wstring ReadControlText(HWND control)
{
    if (!control) {
        return {};
    }
    const int length = ::GetWindowTextLengthW(control); // 文本长度（不含结尾 0）。
    if (length <= 0) {
        return {};
    }
    std::wstring text(static_cast<std::size_t>(length) + 1U, L'\0'); // 读取缓冲，多留结尾 0。
    const int copied = ::GetWindowTextW(control, text.data(), length + 1);
    text.resize(static_cast<std::size_t>(copied > 0 ? copied : 0));
    return text;
}

bool UpdateAddressEcho(HWND edit, HWND echoLabel, const AddressParseOptions& options)
{
    const std::wstring text = ReadControlText(edit); // 当前输入框文本。
    if (TrimText(text).empty()) {
        // 空输入不报错，只清掉旧回显，避免刚打开页面就看到红字。
        if (echoLabel) {
            ::SetWindowTextW(echoLabel, L"");
        }
        return false;
    }
    std::uint64_t value = 0;  // 解析结果。
    std::wstring error;       // 解析失败原因。
    const bool ok = ParseAddressText(text, value, &error, options);
    if (echoLabel) {
        ::SetWindowTextW(echoLabel, ok ? FormatAddressEcho(value).c_str() : error.c_str());
    }
    return ok;
}

bool UpdateCountEcho(HWND edit, HWND echoLabel, const CountParseOptions& options, const std::wstring& unit)
{
    const std::wstring text = ReadControlText(edit); // 当前输入框文本。
    if (TrimText(text).empty()) {
        if (echoLabel) {
            ::SetWindowTextW(echoLabel, L"");
        }
        return false;
    }
    std::uint64_t value = 0;  // 解析结果。
    std::wstring error;       // 解析失败原因。
    const bool ok = ParseDecimalCount(text, value, &error, options);
    if (echoLabel) {
        ::SetWindowTextW(echoLabel, ok ? FormatCountEcho(value, unit).c_str() : error.c_str());
    }
    return ok;
}

} // namespace Ksword::Ui
