#pragma once

#include "../Core/Win32Lean.h"

#include <cstdint>
#include <string>

namespace Ksword::Ui {

// FileTimeValue 把 FILETIME 结构拼成 100ns 计数。
// 调用方式：FileTimeValue(ft)；入参是系统 API 返回的 FILETIME；返回 64 位计数，0 表示未知。
std::uint64_t FileTimeValue(const FILETIME& fileTime);

// FormatFileTimeLocal 把 UTC FILETIME（100ns 计数）转换成本地时间“yyyy-MM-dd HH:mm:ss”。
// 调用方式：FormatFileTimeLocal(row.creationTime100ns)；
// 入参为 0 或无法转换时返回“未知”；按该时刻所在日期的时区规则换算（含夏令时）。
std::wstring FormatFileTimeLocal(std::uint64_t fileTime100ns);

// FormatFileTimeLocal 的 FILETIME 结构重载，行为与上面相同。
std::wstring FormatFileTimeLocal(const FILETIME& fileTime);

// FormatFileTimeLocalPrecise 与 FormatFileTimeLocal 相同，但带毫秒“yyyy-MM-dd HH:mm:ss.fff”，
// 用于事件时间等需要区分先后顺序的场景；0 返回“未知”。
std::wstring FormatFileTimeLocalPrecise(std::uint64_t fileTime100ns);

// FormatStartedAt 生成“启动于 yyyy-MM-dd HH:mm:ss”的写法，用于进程/线程标识。
// 调用方式：label += L" · " + FormatStartedAt(creation)；入参为 0 时返回“启动时间未知”。
std::wstring FormatStartedAt(std::uint64_t fileTime100ns);

// FormatProcessIdentity 生成“名称 (PID) · 启动于 …”的统一进程写法。
// 入参：映像名（可空，空时写“PID n”）、PID、创建时间（0 表示未知）；返回一行中文文本。
std::wstring FormatProcessIdentity(const std::wstring& imageName, std::uint32_t processId,
    std::uint64_t creationTime100ns);

// FormatFileTimeRaw 返回 FILETIME 原值的十进制文本，只用于“技术信息”、复制和导出。
// 入参为 0 时返回“0”；不做时区换算。
std::wstring FormatFileTimeRaw(std::uint64_t fileTime100ns);

// FormatDurationMilliseconds 把毫秒数写成易读的时长：小于 1 秒写“12.3 毫秒”，
// 小于 1 分钟写“4.56 秒”，更长写“3 分 12 秒”；负数按绝对值处理并加“-”。
std::wstring FormatDurationMilliseconds(double milliseconds);

// FormatQpcOffset 把两个 QPC 刻度的差值写成相对时间“+12.345 毫秒 / +1.234 秒”。
// 入参：差值刻度（可为负）、QPC 频率（每秒刻度数，0 时返回“未知”）；返回带正负号的文本。
std::wstring FormatQpcOffset(std::int64_t deltaTicks, std::int64_t frequency);

} // namespace Ksword::Ui
