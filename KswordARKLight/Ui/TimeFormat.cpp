#include "TimeFormat.h"

#include <cmath>
#include <cstdio>
#include <cwchar>
#include <iterator>

namespace Ksword::Ui {
namespace {

// kUnknownText 是所有时间格式化函数在“值为 0 / 无法换算”时统一返回的文字。
constexpr wchar_t kUnknownText[] = L"未知";

// ToLocalSystemTime 把 100ns UTC 计数换算成本地 SYSTEMTIME。
// 入参：fileTime100ns 为 UTC FILETIME 计数；output 接收本地时间。
// 返回：换算成功为 true；0 或系统换算失败为 false。
// 说明：SystemTimeToTzSpecificLocalTime(nullptr, …) 用当前时区的夏令时规则判断“该时刻”是否处于夏令时，
// 夏令时与标准时之间的时间不会被“现在”的偏移量带偏一小时（规则本身按当前时区设置，不区分年份）。
bool ToLocalSystemTime(const std::uint64_t fileTime100ns, SYSTEMTIME& output)
{
    if (fileTime100ns == 0U) {
        return false;
    }
    FILETIME utcFileTime{}; // 拆回 FILETIME 结构供系统 API 使用。
    utcFileTime.dwLowDateTime = static_cast<DWORD>(fileTime100ns & 0xFFFFFFFFULL);
    utcFileTime.dwHighDateTime = static_cast<DWORD>(fileTime100ns >> 32U);

    SYSTEMTIME utcSystemTime{}; // UTC 日历时间，作为时区换算输入。
    if (::FileTimeToSystemTime(&utcFileTime, &utcSystemTime) == FALSE) {
        return false;
    }
    // 第一个参数传 nullptr 表示使用当前系统时区及其夏令时规则。
    return ::SystemTimeToTzSpecificLocalTime(nullptr, &utcSystemTime, &output) != FALSE;
}

// FormatSystemTime 把 SYSTEMTIME 写成固定宽度文本。
// 入参：time 为本地时间；withMilliseconds 决定是否追加“.fff”；返回格式化文本。
std::wstring FormatSystemTime(const SYSTEMTIME& time, const bool withMilliseconds)
{
    wchar_t buffer[40] = {}; // 足够容纳“yyyy-MM-dd HH:mm:ss.fff”与结尾 0。
    int written = 0;         // swprintf 实际写入的字符数，负数表示失败。
    if (withMilliseconds) {
        written = std::swprintf(buffer, std::size(buffer), L"%04u-%02u-%02u %02u:%02u:%02u.%03u",
            time.wYear, time.wMonth, time.wDay, time.wHour, time.wMinute, time.wSecond, time.wMilliseconds);
    } else {
        written = std::swprintf(buffer, std::size(buffer), L"%04u-%02u-%02u %02u:%02u:%02u",
            time.wYear, time.wMonth, time.wDay, time.wHour, time.wMinute, time.wSecond);
    }
    if (written <= 0) {
        return kUnknownText;
    }
    return std::wstring(buffer, static_cast<std::size_t>(written));
}

// FormatFixed 把浮点数按指定小数位写成文本，去掉无意义的末尾 0。
// 入参：value 为非负数值；decimals 为最多保留的小数位；返回如“12.3”“4”的文本。
std::wstring FormatFixed(const double value, const int decimals)
{
    wchar_t buffer[64] = {}; // 数值文本缓冲。
    const int written = std::swprintf(buffer, std::size(buffer), L"%.*f", decimals, value);
    if (written <= 0) {
        return L"0";
    }
    std::wstring text(buffer, static_cast<std::size_t>(written)); // 待裁剪的原始文本。
    // 只在包含小数点时去掉末尾的 0，再去掉孤立的小数点。
    if (text.find(L'.') != std::wstring::npos) {
        while (!text.empty() && text.back() == L'0') {
            text.pop_back();
        }
        if (!text.empty() && text.back() == L'.') {
            text.pop_back();
        }
    }
    return text;
}

} // namespace

std::uint64_t FileTimeValue(const FILETIME& fileTime)
{
    // 高 32 位左移后与低 32 位合并，得到 100ns 计数。
    return (static_cast<std::uint64_t>(fileTime.dwHighDateTime) << 32U) |
        static_cast<std::uint64_t>(fileTime.dwLowDateTime);
}

std::wstring FormatFileTimeLocal(const std::uint64_t fileTime100ns)
{
    SYSTEMTIME local{}; // 换算后的本地时间。
    if (!ToLocalSystemTime(fileTime100ns, local)) {
        return kUnknownText;
    }
    return FormatSystemTime(local, false);
}

std::wstring FormatFileTimeLocal(const FILETIME& fileTime)
{
    return FormatFileTimeLocal(FileTimeValue(fileTime));
}

std::wstring FormatFileTimeLocalPrecise(const std::uint64_t fileTime100ns)
{
    SYSTEMTIME local{}; // 换算后的本地时间（含毫秒）。
    if (!ToLocalSystemTime(fileTime100ns, local)) {
        return kUnknownText;
    }
    return FormatSystemTime(local, true);
}

std::wstring FormatStartedAt(const std::uint64_t fileTime100ns)
{
    SYSTEMTIME local{}; // 换算后的本地启动时间。
    if (!ToLocalSystemTime(fileTime100ns, local)) {
        return L"启动时间未知";
    }
    return L"启动于 " + FormatSystemTime(local, false);
}

std::wstring FormatProcessIdentity(const std::wstring& imageName, const std::uint32_t processId,
    const std::uint64_t creationTime100ns)
{
    // 名称为空时用“PID n”代替，避免出现“ (1234)”这种缺主语的写法。
    std::wstring text = imageName.empty()
        ? L"PID " + std::to_wstring(processId)
        : imageName + L" (" + std::to_wstring(processId) + L")";
    text += L" · ";
    text += FormatStartedAt(creationTime100ns);
    return text;
}

std::wstring FormatFileTimeRaw(const std::uint64_t fileTime100ns)
{
    return std::to_wstring(fileTime100ns);
}

std::wstring FormatDurationMilliseconds(const double milliseconds)
{
    if (!std::isfinite(milliseconds)) {
        return kUnknownText;
    }
    const bool negative = milliseconds < 0.0;          // 记录符号，按绝对值格式化。
    const double absolute = std::fabs(milliseconds);    // 绝对值毫秒数。
    std::wstring body;                                  // 不含符号的正文。

    // 三档单位：毫秒 / 秒 / 分+秒，每档只保留对阅读有意义的精度。
    if (absolute < 1000.0) {
        body = FormatFixed(absolute, absolute < 10.0 ? 3 : 1) + L" 毫秒";
    } else if (absolute < 60000.0) {
        body = FormatFixed(absolute / 1000.0, 2) + L" 秒";
    } else {
        const auto totalSeconds = static_cast<std::uint64_t>(absolute / 1000.0); // 向下取整的总秒数。
        body = std::to_wstring(totalSeconds / 60U) + L" 分 " + std::to_wstring(totalSeconds % 60U) + L" 秒";
    }
    return negative ? L"-" + body : body;
}

std::wstring FormatQpcOffset(const std::int64_t deltaTicks, const std::int64_t frequency)
{
    if (frequency <= 0) {
        return kUnknownText;
    }
    // 先换算成毫秒再复用时长格式；正数显式加“+”，便于和起点对照。
    const double milliseconds = static_cast<double>(deltaTicks) * 1000.0 / static_cast<double>(frequency);
    const std::wstring text = FormatDurationMilliseconds(milliseconds);
    return milliseconds >= 0.0 ? L"+" + text : text;
}

} // namespace Ksword::Ui
